//! Retrohunt: when new indicators arrive, search the stored history for them.

use crate::matcher::Snapshot;
use crate::model::{Ioc, IocType, url_host};
use secops_core::{Alert, Entity, EntityKind, QueryEngine, QueryError, Row, Severity, TimeRange};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use uuid::Uuid;

pub const RULE_ID: &str = "intel.retrohunt";

#[derive(Debug, Clone)]
pub struct RetrohuntOptions {
    /// How far back to search; the store keeps 30 days.
    pub lookback: time::Duration,
    /// Indicators per query.
    pub batch_size: usize,
    /// Rows a query may return.
    pub row_limit: usize,
}

impl Default for RetrohuntOptions {
    fn default() -> Self {
        RetrohuntOptions {
            lookback: time::Duration::days(30),
            batch_size: 25,
            row_limit: 1000,
        }
    }
}

/// A secops-query query and the indicators it looks for.
#[derive(Debug, Clone, PartialEq)]
pub struct HuntQuery {
    pub text: String,
    pub iocs: Vec<Ioc>,
}

/// A bare word stays bare; anything else is quoted so the query parses it as one value.
fn term(v: &str) -> String {
    if !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        v.to_owned()
    } else {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// The search clauses that find one indicator in event fields.
fn clauses(i: &Ioc) -> Vec<String> {
    let v = term(&i.value);
    let fields: &[&str] = match i.ioc_type {
        IocType::Ip => &["src_ip", "dst_ip"],
        IocType::Domain => secops_core::entity::DOMAIN_FIELDS,
        IocType::Url => &["url", "url.full", "http.url"],
        IocType::Hash => &["hash", "file.sha256", "file.sha1", "file.md5"],
        IocType::Email => &["email", "email.from", "email.to", "email.sender"],
        IocType::Fingerprint => crate::matcher::FINGERPRINT_FIELDS,
        IocType::Cidr => &[],
    };
    fields.iter().map(|f| format!("{f}={v}")).collect()
}

/// One query per batch of up to `batch_size` indicators: `src_ip=1.2.3.4 OR dst_ip=1.2.3.4 OR
/// domain=x ...`. Address ranges cannot be matched by equality, so they get their own queries
/// that filter with `cidrmatch`.
pub fn build_queries(iocs: &[Ioc], batch_size: usize) -> Vec<HuntQuery> {
    let size = batch_size.max(1);
    let (ranges, exact): (Vec<&Ioc>, Vec<&Ioc>) =
        iocs.iter().partition(|i| i.ioc_type == IocType::Cidr);
    let mut out = Vec::new();
    for batch in exact.chunks(size) {
        let text = batch
            .iter()
            .flat_map(|i| clauses(i))
            .collect::<Vec<_>>()
            .join(" OR ");
        out.push(HuntQuery {
            text,
            iocs: batch.iter().map(|i| (*i).clone()).collect(),
        });
    }
    for batch in ranges.chunks(size) {
        let tests = batch
            .iter()
            .flat_map(|i| {
                let c = format!("\"{}\"", i.value);
                [
                    format!("cidrmatch({c}, src_ip)"),
                    format!("cidrmatch({c}, dst_ip)"),
                ]
            })
            .collect::<Vec<_>>()
            .join(" OR ");
        out.push(HuntQuery {
            text: format!("(src_ip=* OR dst_ip=*) | where {tests}"),
            iocs: batch.iter().map(|i| (*i).clone()).collect(),
        });
    }
    out
}

fn risk_for(s: Severity) -> u32 {
    match s {
        Severity::Critical => 80,
        Severity::High => 60,
        Severity::Medium => 40,
        Severity::Low => 20,
        Severity::Info | Severity::Debug => 10,
    }
}

fn cell(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// The entity an indicator stands for, where core has a kind for it.
fn ioc_entity(i: &Ioc) -> Option<Entity> {
    match i.ioc_type {
        IocType::Ip => Some(Entity::new(EntityKind::Ip, &i.value)),
        IocType::Domain => Some(Entity::new(EntityKind::Domain, &i.value)),
        IocType::Hash => Some(Entity::new(EntityKind::Hash, &i.value)),
        IocType::Url => url_host(&i.value).map(|h| Entity::new(EntityKind::Domain, &h)),
        IocType::Cidr | IocType::Email | IocType::Fingerprint => None,
    }
}

/// What the hunt found for one indicator: sample rows and the full count.
struct Found {
    ioc: Ioc,
    rows: Vec<Row>,
    total: usize,
}

/// Searches `lookback` of history for the indicators and returns one `intel.retrohunt` alert
/// per indicator that appears, listing the events (up to 100) and the hosts they came from.
/// A failed query stops the hunt with its error so a gap is never mistaken for a clean result.
pub fn retrohunt(
    engine: &dyn QueryEngine,
    iocs: &[Ioc],
    now: OffsetDateTime,
    opts: &RetrohuntOptions,
) -> Result<Vec<Alert>, QueryError> {
    let range = TimeRange {
        from: now - opts.lookback,
        to: now,
    };
    let mut found: BTreeMap<i64, Found> = BTreeMap::new();
    for q in build_queries(iocs, opts.batch_size) {
        let result = engine.run(&q.text, range, opts.row_limit)?;
        let snap = Snapshot::from_iocs(&q.iocs);
        for row in &result.rows {
            let get = |f: &str| row.get(f).and_then(cell);
            // A row naming the same indicator in two fields still counts once.
            let mut ids: Vec<i64> = snap.matches(&get).iter().map(|h| h.ioc_id).collect();
            ids.sort_unstable();
            ids.dedup();
            for id in ids {
                let Some(ioc) = q.iocs.iter().find(|i| i.id == id) else {
                    continue;
                };
                let entry = found.entry(ioc.id).or_insert_with(|| Found {
                    ioc: ioc.clone(),
                    rows: Vec::new(),
                    total: 0,
                });
                entry.total += 1;
                if entry.rows.len() < 100 {
                    entry.rows.push(row.clone());
                }
            }
        }
    }
    let mut alerts = Vec::new();
    for Found { ioc, rows, total } in found.into_values() {
        let mut entities: Vec<Entity> = ioc_entity(&ioc).into_iter().collect();
        let mut event_ids = Vec::new();
        for r in &rows {
            if let Some(h) = r.get("host").and_then(cell).filter(|h| !h.is_empty()) {
                entities.push(Entity::new(EntityKind::Host, &h));
            }
            if let Some(id) = r
                .get("_id")
                .and_then(cell)
                .and_then(|s| Uuid::parse_str(&s).ok())
            {
                event_ids.push(id);
            }
        }
        entities.sort();
        entities.dedup();
        alerts.push(Alert {
            id: Uuid::now_v7(),
            time: now,
            rule_id: RULE_ID.to_owned(),
            title: format!(
                "Retrohunt: {} {} seen in stored events",
                ioc.ioc_type.as_str(),
                ioc.value
            ),
            severity: ioc.severity,
            risk: risk_for(ioc.severity),
            techniques: Vec::new(),
            entities,
            event_ids,
            summary: format!(
                "{total} stored event(s) in the last {} days involve {} {} from {} (confidence {})",
                opts.lookback.whole_days(),
                ioc.ioc_type.as_str(),
                ioc.value,
                ioc.source,
                ioc.confidence
            ),
            server_name: None,
            incident_id: None,
        });
    }
    Ok(alerts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_core::QueryResult;
    use std::sync::Mutex;

    fn ioc(id: i64, t: IocType, v: &str) -> Ioc {
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        Ioc {
            id,
            ioc_type: t,
            value: v.into(),
            source: "feed".into(),
            confidence: 70,
            severity: Severity::High,
            tags: vec![],
            description: String::new(),
            first_seen: t0,
            last_seen: t0,
            expires: None,
            hits: 0,
        }
    }

    struct Fake {
        rows: Vec<Row>,
        seen: Mutex<Vec<(String, TimeRange, usize)>>,
    }

    impl QueryEngine for Fake {
        fn run(&self, q: &str, r: TimeRange, limit: usize) -> Result<QueryResult, QueryError> {
            self.seen.lock().unwrap().push((q.to_owned(), r, limit));
            Ok(QueryResult {
                rows: self.rows.clone(),
                ..Default::default()
            })
        }
    }

    fn row(pairs: &[(&str, &str)]) -> Row {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string())))
            .collect()
    }

    #[test]
    fn query_strings_cover_each_type_and_quote_odd_values() {
        let qs = build_queries(
            &[
                ioc(1, IocType::Ip, "1.2.3.4"),
                ioc(2, IocType::Domain, "evil.example"),
                ioc(3, IocType::Url, "http://evil.example/a b"),
                ioc(4, IocType::Ip, "2001:db8::1"),
            ],
            10,
        );
        assert_eq!(qs.len(), 1);
        let t = &qs[0].text;
        assert!(
            t.starts_with("src_ip=1.2.3.4 OR dst_ip=1.2.3.4 OR domain=evil.example OR "),
            "{t}"
        );
        assert!(t.contains("url=\"http://evil.example/a b\""), "{t}");
        assert!(t.contains("dns.question.name=evil.example"), "{t}");
        assert!(t.contains("src_ip=\"2001:db8::1\""), "{t}");
        assert!(!t.contains(" AND "));
    }

    #[test]
    fn batches_split_and_ranges_get_their_own_query() {
        let iocs: Vec<Ioc> = (0..5)
            .map(|i| ioc(i, IocType::Ip, &format!("10.0.0.{i}")))
            .collect();
        assert_eq!(build_queries(&iocs, 2).len(), 3);
        let mixed = [
            ioc(1, IocType::Ip, "1.1.1.1"),
            ioc(2, IocType::Cidr, "10.0.0.0/8"),
        ];
        let qs = build_queries(&mixed, 10);
        assert_eq!(qs.len(), 2);
        assert!(qs[1].text.contains("cidrmatch(\"10.0.0.0/8\", src_ip)"));
        assert!(build_queries(&[], 10).is_empty());
        assert_eq!(
            build_queries(&iocs, 0).len(),
            5,
            "a zero batch size still progresses"
        );
    }

    #[test]
    fn alerts_are_per_indicator_with_hosts_and_event_ids() {
        let id = Uuid::now_v7().to_string();
        let eng = Fake {
            rows: vec![
                row(&[("src_ip", "1.2.3.4"), ("host", "Web1"), ("_id", &id)]),
                row(&[("dst_ip", "1.2.3.4"), ("host", "db1")]),
                row(&[("domain", "c2.evil.example"), ("host", "pc1")]),
                row(&[("src_ip", "9.9.9.9"), ("host", "noise")]),
            ],
            seen: Mutex::new(Vec::new()),
        };
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let alerts = retrohunt(
            &eng,
            &[
                ioc(1, IocType::Ip, "1.2.3.4"),
                ioc(2, IocType::Domain, "evil.example"),
                ioc(3, IocType::Ip, "8.8.8.8"),
            ],
            now,
            &RetrohuntOptions::default(),
        )
        .unwrap();
        assert_eq!(alerts.len(), 2, "nothing for 8.8.8.8 or the unrelated row");
        let a = alerts.iter().find(|a| a.title.contains("1.2.3.4")).unwrap();
        assert_eq!(a.rule_id, "intel.retrohunt");
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.risk, 60);
        assert!(a.summary.starts_with("2 stored event(s)"), "{}", a.summary);
        assert!(a.entities.contains(&Entity::new(EntityKind::Ip, "1.2.3.4")));
        assert!(a.entities.contains(&Entity::new(EntityKind::Host, "web1")));
        assert!(a.entities.contains(&Entity::new(EntityKind::Host, "db1")));
        assert_eq!(a.event_ids.len(), 1);
        let (_, range, limit) = eng.seen.lock().unwrap()[0].clone();
        assert_eq!(range.to - range.from, time::Duration::days(30));
        assert_eq!(limit, 1000);
    }

    #[test]
    fn cidr_indicators_match_rows_in_range() {
        let eng = Fake {
            rows: vec![
                row(&[("src_ip", "10.1.2.3"), ("host", "h")]),
                row(&[("src_ip", "11.0.0.1")]),
            ],
            seen: Mutex::new(Vec::new()),
        };
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let alerts = retrohunt(
            &eng,
            &[ioc(1, IocType::Cidr, "10.0.0.0/8")],
            now,
            &RetrohuntOptions::default(),
        )
        .unwrap();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].summary.starts_with("1 stored event(s)"));
    }

    #[test]
    fn a_row_with_the_same_indicator_in_two_fields_counts_once() {
        let eng = Fake {
            rows: vec![row(&[("src_ip", "1.2.3.4"), ("dst_ip", "1.2.3.4")])],
            seen: Mutex::new(Vec::new()),
        };
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let alerts = retrohunt(
            &eng,
            &[ioc(1, IocType::Ip, "1.2.3.4")],
            now,
            &RetrohuntOptions::default(),
        )
        .unwrap();
        assert!(alerts[0].summary.starts_with("1 stored event(s)"));
    }

    #[test]
    fn a_query_error_is_returned_not_swallowed() {
        struct Down;
        impl QueryEngine for Down {
            fn run(&self, _: &str, _: TimeRange, _: usize) -> Result<QueryResult, QueryError> {
                Err(QueryError::Storage("down".into()))
            }
        }
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        assert!(
            retrohunt(
                &Down,
                &[ioc(1, IocType::Ip, "1.1.1.1")],
                now,
                &RetrohuntOptions::default()
            )
            .is_err()
        );
        assert!(
            retrohunt(&Down, &[], now, &RetrohuntOptions::default())
                .unwrap()
                .is_empty()
        );
    }
}
