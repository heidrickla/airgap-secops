//! The indicator view: an IOC with its score, evidence, sources, sightings and status, the
//! set the matcher loads, and entity enrichment.

use crate::error::Result;
use crate::graph::{ACTOR_TYPES, Node, SOFTWARE_TYPES};
use crate::model::{Ioc, IocType, detect, url_host};
use crate::score::{Evidence, Observation, SightingCounts};
use crate::sightings::{Sighting, SightingQuery};
use crate::store::{COLS, IocStore, from_ts, ioc_ref, row_to_ioc, ts};
use crate::warninglist::WarnHit;
use rusqlite::params_from_iter;
use rusqlite::types::Value as Sql;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use time::OffsetDateTime;

/// An indicator row with its score, evidence JSON and scoring time.
type ScoredRow = (Ioc, u8, String, Option<i64>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Active,
    BelowFloor,
    Expired,
    Warninglisted,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Indicator {
    #[serde(flatten)]
    pub ioc: Ioc,
    pub score: u8,
    pub evidence: Vec<Evidence>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub scored: Option<OffsetDateTime>,
    pub status: Status,
    pub warninglist: Option<WarnHit>,
    pub sources: Vec<Observation>,
    pub sightings: SightingCounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusFilter {
    Active,
    Inactive,
    #[default]
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sort {
    Score,
    #[default]
    LastSeen,
}

#[derive(Debug, Clone, Default)]
pub struct IndicatorQuery {
    pub q: Option<String>,
    pub ioc_type: Option<IocType>,
    pub source: Option<String>,
    pub status: StatusFilter,
    pub min_score: Option<u8>,
    pub sort: Sort,
    pub limit: usize,
}

/// What the matcher loads for one indicator.
#[derive(Debug, Clone)]
pub struct Matchable {
    pub ioc: Ioc,
    pub score: u8,
    pub sources: Vec<String>,
}

fn status_of(
    ioc: &Ioc,
    score: u8,
    warn: &Option<WarnHit>,
    floor: u8,
    now: OffsetDateTime,
) -> Status {
    if ioc.expires.is_some_and(|e| e <= now) {
        Status::Expired
    } else if warn.is_some() {
        Status::Warninglisted
    } else if score < floor {
        Status::BelowFloor
    } else {
        Status::Active
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EnrichSightings {
    pub total: u64,
    pub true_positive: u64,
    pub false_positive: u64,
    pub recent: Vec<Sighting>,
}

/// Everything known about one value, for the entity page and API.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Enrichment {
    pub value: String,
    #[serde(rename = "type")]
    pub ioc_type: Option<IocType>,
    pub indicator: Option<Indicator>,
    /// Address ranges containing an address, parent domains of a domain, the host of a URL.
    pub covering: Vec<Indicator>,
    pub warninglist: Option<WarnHit>,
    pub sightings: EnrichSightings,
    pub actors: Vec<Node>,
    pub malware: Vec<Node>,
    pub reports: Vec<Node>,
}

impl IocStore {
    /// Rows of `intel_iocs` with their stored score columns.
    fn scored_rows(&self, filter: &str, args: Vec<Sql>, tail: &str) -> Result<Vec<ScoredRow>> {
        let n = COLS.split(',').count();
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS}, score, evidence, scored FROM intel_iocs i WHERE {filter} {tail}"
        ))?;
        let rows = stmt.query_map(params_from_iter(args.iter()), |r| {
            Ok((
                row_to_ioc(r)?,
                r.get::<_, i64>(n)?.clamp(0, 99) as u8,
                r.get::<_, String>(n + 1)?,
                r.get::<_, Option<i64>>(n + 2)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn to_indicator(
        &self,
        (ioc, score, evidence, scored): ScoredRow,
        floor: u8,
        now: OffsetDateTime,
    ) -> Result<Indicator> {
        let warn = self.warninglisted(ioc.ioc_type, &ioc.value)?;
        let (total, tp, fp) = self.sighting_counts(ioc.id)?;
        Ok(Indicator {
            status: status_of(&ioc, score, &warn, floor, now),
            sources: self.observations(ioc.id)?,
            sightings: SightingCounts {
                total,
                true_positive: tp,
                false_positive: fp,
            },
            score,
            evidence: serde_json::from_str(&evidence).unwrap_or_default(),
            scored: scored.map(from_ts),
            warninglist: warn,
            ioc,
        })
    }

    /// Indicators with scores, filtered and sorted. Scores are brought up to date first.
    pub fn indicators(
        &self,
        q: &IndicatorQuery,
        floor: u8,
        now: OffsetDateTime,
    ) -> Result<Vec<Indicator>> {
        self.rescore(now, crate::score::Rescore::Stale)?;
        let mut where_ = vec!["1 = 1".to_owned()];
        let mut args: Vec<Sql> = Vec::new();
        if let Some(t) = q.ioc_type {
            args.push(Sql::Text(t.as_str().into()));
            where_.push(format!("i.type = ?{}", args.len()));
        }
        if let Some(text) = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let esc = text
                .to_lowercase()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            args.push(Sql::Text(format!("%{esc}%")));
            let n = args.len();
            where_.push(format!(
                "(i.value LIKE ?{n} ESCAPE '\\' OR lower(i.description) LIKE ?{n} ESCAPE '\\' OR lower(i.tags) LIKE ?{n} ESCAPE '\\')"
            ));
        }
        if let Some(src) = q.source.as_deref().filter(|s| !s.is_empty()) {
            args.push(Sql::Text(src.into()));
            let n = args.len();
            where_.push(format!(
                "(i.source = ?{n} OR EXISTS (SELECT 1 FROM intel_observations o WHERE o.ioc_id = i.id AND o.source = ?{n}))"
            ));
        }
        if let Some(m) = q.min_score {
            args.push(Sql::Integer(i64::from(m)));
            where_.push(format!("i.score >= ?{}", args.len()));
        }
        args.push(Sql::Integer(ts(now)));
        let nowp = args.len();
        args.push(Sql::Integer(i64::from(floor)));
        let floorp = args.len();
        match q.status {
            StatusFilter::Active => where_.push(format!(
                "(i.expires IS NULL OR i.expires > ?{nowp}) AND i.score >= ?{floorp}"
            )),
            StatusFilter::Inactive | StatusFilter::All => {
                // Keep both parameters in use so their numbering holds.
                where_.push(format!("(?{nowp} IS NOT NULL AND ?{floorp} IS NOT NULL)"));
            }
        }
        let limit = if q.limit == 0 { 100 } else { q.limit.min(1000) };
        let order = match q.sort {
            Sort::Score => "i.score DESC, i.last_seen DESC",
            Sort::LastSeen => "i.last_seen DESC, i.id DESC",
        };
        // Warninglisted and inactive rows are told apart in Rust, so read ahead of the limit.
        let fetch = if q.status == StatusFilter::All {
            limit
        } else {
            limit * 4 + 100
        };
        let rows = self.scored_rows(
            &where_.join(" AND "),
            args,
            &format!("ORDER BY {order} LIMIT {fetch}"),
        )?;
        let mut out = Vec::new();
        for r in rows {
            let ind = self.to_indicator(r, floor, now)?;
            let keep = match q.status {
                StatusFilter::All => true,
                StatusFilter::Active => ind.status == Status::Active,
                StatusFilter::Inactive => ind.status != Status::Active,
            };
            if keep {
                out.push(ind);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn indicator(&self, id: i64, floor: u8, now: OffsetDateTime) -> Result<Option<Indicator>> {
        self.rescore(now, crate::score::Rescore::Stale)?;
        let mut rows = self.scored_rows("i.id = ?1", vec![Sql::Integer(id)], "")?;
        match rows.pop() {
            Some(r) => Ok(Some(self.to_indicator(r, floor, now)?)),
            None => Ok(None),
        }
    }

    /// Indicators that are not expired, with their scores (for export).
    pub fn scored_active(&self, now: OffsetDateTime) -> Result<Vec<(Ioc, u8)>> {
        Ok(self
            .scored_rows(
                "(i.expires IS NULL OR i.expires > ?1)",
                vec![Sql::Integer(ts(now))],
                "ORDER BY i.last_seen, i.id",
            )?
            .into_iter()
            .map(|(i, s, _, _)| (i, s))
            .collect())
    }

    /// The indicators the matcher may use: not expired, at or above the score floor and on no
    /// enabled warninglist, each with the sources that reported it. Stale scores are
    /// recomputed first.
    pub fn matchable(&self, now: OffsetDateTime, floor: u8) -> Result<Vec<Matchable>> {
        let mut matches = Vec::new();
        self.visit_matchable(now, floor, |m| matches.push(m))?;
        Ok(matches)
    }

    /// Merge the two ordered cursors directly into the replacement snapshot.
    /// Keep scoring evidence in SQLite and buffer just one set of sources.
    pub(crate) fn visit_matchable(
        &self,
        now: OffsetDateTime,
        floor: u8,
        mut visit: impl FnMut(Matchable),
    ) -> Result<()> {
        self.rescore(now, crate::score::Rescore::Stale)?;
        let warn = self.warnset()?;
        let n = COLS.split(',').count();
        let conn = self.conn();
        let mut indicators = conn.prepare(&format!(
            "SELECT {COLS}, score FROM intel_iocs
             WHERE (expires IS NULL OR expires > ?1) AND score >= ?2 ORDER BY id"
        ))?;
        let mut observations = conn.prepare(
            "SELECT ioc_id, source FROM intel_observations ORDER BY ioc_id, last_seen DESC",
        )?;
        let mut rows = indicators.query([ts(now), i64::from(floor)])?;
        let mut sources = observations.query([])?;
        let mut source = sources.next()?;
        while let Some(row) = rows.next()? {
            let ioc = row_to_ioc(row)?;
            if warn.check(ioc.ioc_type, &ioc.value).is_some() {
                continue;
            }
            let mut names = Vec::new();
            while let Some(obs) = source {
                let id: i64 = obs.get(0)?;
                if id > ioc.id {
                    break;
                }
                if id == ioc.id {
                    names.push(obs.get(1)?);
                }
                source = sources.next()?;
            }
            if names.is_empty() {
                names.push(ioc.source.clone());
            }
            visit(Matchable {
                ioc,
                sources: names,
                score: row.get::<_, i64>(n)?.clamp(0, 99) as u8,
            });
        }
        Ok(())
    }

    /// Indicators that cover a value without being it: ranges holding an address, parent
    /// domains of a domain, and the host of a URL.
    fn covering(
        &self,
        t: IocType,
        value: &str,
        floor: u8,
        now: OffsetDateTime,
    ) -> Result<Vec<Indicator>> {
        let mut out = Vec::new();
        let ip = match t {
            IocType::Ip => value.parse::<IpAddr>().ok(),
            IocType::Url => url_host(value).and_then(|h| h.parse().ok()),
            _ => None,
        };
        let domain = match t {
            IocType::Domain => Some(value.to_owned()),
            IocType::Url => url_host(value).filter(|h| h.parse::<IpAddr>().is_err()),
            IocType::Email => value.rsplit_once('@').map(|(_, d)| d.to_owned()),
            _ => None,
        };
        if let Some(ip) = ip {
            if t == IocType::Url
                && let Some(i) = self.find(IocType::Ip, &ip.to_string())?
                && let Some(ind) = self.indicator(i.id, floor, now)?
            {
                out.push(ind);
            }
            let rows = self.scored_rows("i.type = 'cidr'", Vec::new(), "")?;
            for r in rows {
                if r.0
                    .value
                    .parse::<ipnet::IpNet>()
                    .is_ok_and(|n| n.contains(&ip))
                {
                    out.push(self.to_indicator(r, floor, now)?);
                }
            }
        }
        if let Some(d) = domain {
            let mut rest = d.as_str();
            let mut first = t != IocType::Domain;
            loop {
                if !first
                    && let Some(i) = self.find(IocType::Domain, rest)?
                    && let Some(ind) = self.indicator(i.id, floor, now)?
                {
                    out.push(ind);
                }
                first = false;
                match rest.split_once('.') {
                    Some((_, parent)) if parent.contains('.') => rest = parent,
                    _ => break,
                }
            }
        }
        Ok(out)
    }

    /// Everything known about a value: its indicator, the indicators covering it, warninglist
    /// status, sightings, and the actors, malware and reports the graph links to it.
    pub fn enrich(
        &self,
        value: &str,
        t: Option<IocType>,
        floor: u8,
        now: OffsetDateTime,
    ) -> Result<Enrichment> {
        let detected = match t {
            Some(t) => crate::model::normalize(t, value).ok().map(|v| (t, v)),
            None => detect(value),
        };
        let Some((t, v)) = detected else {
            return Ok(Enrichment {
                value: value.to_owned(),
                ioc_type: None,
                indicator: None,
                covering: Vec::new(),
                warninglist: None,
                sightings: EnrichSightings {
                    total: 0,
                    true_positive: 0,
                    false_positive: 0,
                    recent: Vec::new(),
                },
                actors: Vec::new(),
                malware: Vec::new(),
                reports: Vec::new(),
            });
        };
        let indicator = match self.find(t, &v)? {
            Some(i) => self.indicator(i.id, floor, now)?,
            None => None,
        };
        let covering = self.covering(t, &v, floor, now)?;
        let (mut total, mut tp, mut fp) = (0, 0, 0);
        let mut recent = Vec::new();
        if let Some(i) = &indicator {
            (total, tp, fp) = self.sighting_counts(i.ioc.id)?;
            recent = self.sightings(&SightingQuery {
                ioc_id: Some(i.ioc.id),
                limit: 10,
                ..SightingQuery::default()
            })?;
        }
        let mut linked: BTreeMap<String, Node> = BTreeMap::new();
        let refs = std::iter::once(ioc_ref(t, &v)).chain(
            covering
                .iter()
                .map(|c| ioc_ref(c.ioc.ioc_type, &c.ioc.value)),
        );
        for r in refs {
            for n in self.linked_to(&r)? {
                linked.entry(n.id.clone()).or_insert(n);
            }
        }
        let pick = |kinds: &[&str]| -> Vec<Node> {
            linked
                .values()
                .filter(|n| kinds.contains(&n.kind.as_str()))
                .cloned()
                .collect()
        };
        Ok(Enrichment {
            warninglist: self.warninglisted(t, &v)?,
            value: v,
            ioc_type: Some(t),
            indicator,
            covering,
            sightings: EnrichSightings {
                total,
                true_positive: tp,
                false_positive: fp,
                recent,
            },
            actors: pick(&[ACTOR_TYPES, &["campaign"]].concat()),
            malware: pick(SOFTWARE_TYPES),
            reports: pick(&["report"]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NewIoc;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn status_filters_and_the_matchable_set() {
        let s = IocStore::in_memory().unwrap();
        let add = |t, v: &str, src: &str| s.upsert(&NewIoc::new(t, v, src), now()).unwrap().0;
        let good = add(IocType::Ip, "198.51.100.9", "manual");
        add(IocType::Ip, "198.51.100.9", "other-feed");
        add(IocType::Ip, "10.0.0.5", "manual");
        let mut old = NewIoc::new(IocType::Domain, "old.example", "manual");
        old.expires = Some(now() - time::Duration::days(1));
        s.upsert(&old, now()).unwrap();
        let mut weak = NewIoc::new(IocType::Domain, "weak.example", "junk");
        weak.confidence = 0;
        s.upsert(&weak, now()).unwrap();
        s.conn()
            .execute(
                "INSERT INTO intel_feeds (name, title, url, format, parser, schedule_secs, min_interval_secs,
                   reliability, licence, max_bytes) VALUES ('junk', 'j', 'https://x', 'text', 'list', 3600, 600, 'E', '', 1024)",
                [],
            )
            .unwrap();
        s.conn()
            .execute("UPDATE intel_iocs SET scored = NULL", [])
            .unwrap();
        let floor = 20;
        let all = s
            .indicators(&IndicatorQuery::default(), floor, now())
            .unwrap();
        let status = |v: &str| all.iter().find(|i| i.ioc.value == v).unwrap().status;
        assert_eq!(status("198.51.100.9"), Status::Active);
        assert_eq!(status("10.0.0.5"), Status::Warninglisted);
        assert_eq!(status("old.example"), Status::Expired);
        assert_eq!(status("weak.example"), Status::BelowFloor);
        let active = s
            .indicators(
                &IndicatorQuery {
                    status: StatusFilter::Active,
                    ..Default::default()
                },
                floor,
                now(),
            )
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].sources.len(), 2);
        assert!(active[0].evidence.iter().any(|e| e.rule == "corroboration"));
        let inactive = s
            .indicators(
                &IndicatorQuery {
                    status: StatusFilter::Inactive,
                    ..Default::default()
                },
                floor,
                now(),
            )
            .unwrap();
        assert_eq!(inactive.len(), 3);
        let by_source = s
            .indicators(
                &IndicatorQuery {
                    source: Some("other-feed".into()),
                    ..Default::default()
                },
                floor,
                now(),
            )
            .unwrap();
        assert_eq!(by_source.len(), 1);
        let m = s.matchable(now(), floor).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].ioc.id, good.id);
        assert_eq!(m[0].sources.len(), 2);
        assert!(s.indicator(good.id, floor, now()).unwrap().is_some());
    }

    #[test]
    fn enrichment_gathers_covering_indicators_links_and_warnings() {
        let s = IocStore::in_memory().unwrap();
        crate::import::import_stix(&s, crate::graph::tests::MINI_ATTACK, "mitre-attack", now())
            .unwrap();
        s.upsert(
            &NewIoc::new(IocType::Cidr, "203.0.113.0/24", "manual"),
            now(),
        )
        .unwrap();
        s.upsert(
            &NewIoc::new(IocType::Domain, "evil.example", "manual"),
            now(),
        )
        .unwrap();
        let e = s.enrich("203.0.113.50", None, 20, now()).unwrap();
        assert_eq!(e.ioc_type, Some(IocType::Ip));
        assert!(e.indicator.is_some());
        assert_eq!(e.covering.len(), 1);
        assert_eq!(e.actors[0].label, "APT-Example");
        assert_eq!(e.malware[0].label, "ExampleRAT");
        assert_eq!(e.reports.len(), 1);
        let d = s
            .enrich("a.b.evil.example", Some(IocType::Domain), 20, now())
            .unwrap();
        assert!(d.indicator.is_none());
        assert_eq!(d.covering[0].ioc.value, "evil.example");
        let u = s
            .enrich("http://x.evil.example/p", None, 20, now())
            .unwrap();
        assert_eq!(u.covering.len(), 1);
        let w = s.enrich("8.8.8.8", None, 20, now()).unwrap();
        assert!(w.warninglist.is_some());
        assert_eq!(
            s.enrich("not a value", None, 20, now()).unwrap().ioc_type,
            None
        );
    }
}
