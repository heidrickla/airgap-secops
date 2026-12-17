//! The query engine over a real store holding a few thousand synthetic events
//! across three days.

use secops_core::{Event, QueryEngine, QueryError, Severity, TimeRange};
use secops_query::{IocMatcher, QueryEngineImpl};
use secops_store::Store;
use serde_json::json;
use std::sync::Arc;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const PER_DAY: usize = 1500;
const DAY0: OffsetDateTime = datetime!(2026-12-01 00:00 UTC);
const HOSTS: [&str; 4] = ["web1", "web2", "db1", "fw1"];

fn synthetic() -> Vec<Event> {
    let mut out = Vec::new();
    for day in 0..3i64 {
        for i in 0..PER_DAY {
            let failed = i % 5 == 0;
            let user = ["root", "alice", "bob"][i % 3];
            let ip = format!("10.0.{day}.{}", i % 50);
            let msg = if failed {
                format!("sshd[4242]: Failed password for {user} from {ip} port 22 ssh2")
            } else {
                format!("sshd[4242]: Accepted publickey for {user} from {ip}")
            };
            let mut e = Event::new("syslog", HOSTS[i % HOSTS.len()], &msg);
            e.time = DAY0 + Duration::days(day) + Duration::seconds(i as i64 * 57);
            e.kind = "sshd".into();
            e.user = Some(user.into());
            e.src_ip = Some(ip);
            e.action = Some(
                if failed {
                    "login_failure"
                } else {
                    "login_success"
                }
                .into(),
            );
            e.severity = if failed {
                Severity::Low
            } else {
                Severity::Info
            };
            e.fields
                .insert("bytes".into(), ((i % 10) * 100).to_string());
            out.push(e);
        }
    }
    out
}

fn three_days() -> TimeRange {
    TimeRange {
        from: DAY0,
        to: DAY0 + Duration::days(3),
    }
}

fn engine(retention: u32) -> (tempfile::TempDir, QueryEngineImpl, Vec<Event>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), retention).unwrap();
    let events = synthetic();
    store.append(&events).unwrap();
    store.commit().unwrap();
    (dir, QueryEngineImpl::new(Arc::new(store)), events)
}

#[test]
fn traffic_uses_all_matches_and_preserves_half_open_ranges_and_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), 10).unwrap());
    let qe = QueryEngineImpl::new(store.clone()).with_max_scan(1);
    let from = DAY0 + Duration::hours(23);
    let range = TimeRange {
        from,
        to: from + Duration::hours(3),
    };
    let mut rows = Vec::new();
    for (i, kind) in [
        "ndr.conn",
        "ndr.flow",
        "zeek.conn",
        "suricata.flow",
        "ndr.dns",
        "zeek.dns",
        "suricata.dns",
        "ndr.tls",
        "zeek.ssl",
        "suricata.tls",
        "unrelated",
    ]
    .iter()
    .enumerate()
    {
        let mut e = Event::new("test", "test", "record");
        e.kind = kind.to_string();
        e.time = from + Duration::hours((i % 2) as i64);
        e.src_ip = (i != 2).then(|| format!("192.0.2.{}", i % 2 + 1));
        for (field, value) in [
            ("network.bytes_out", "12"),
            ("network.bytes_in", "8"),
            ("network.transport", "tcp"),
            ("dns.question.name", "Example.ORG"),
            ("tls.client.server_name", "Site.EXAMPLE"),
        ] {
            e.fields.insert(field.into(), value.into());
        }
        if i % 2 == 0 {
            e.fields.insert("network.protocol".into(), "HTTPS".into());
        }
        rows.push(e);
    }
    let mut outside = rows[0].clone();
    outside.time = range.to;
    rows.push(outside);
    store.append(&rows).unwrap();
    store.commit().unwrap();
    let s = qe.traffic(range).unwrap();
    assert_eq!(
        (s.total.conns, s.total.bytes_out, s.total.bytes_in),
        (4, 48, 32)
    );
    assert_eq!(s.talkers.len(), 2);
    assert_eq!(s.talkers[0].0, "192.0.2.2");
    assert_eq!(s.talkers[0].1.conns, 2);
    assert_eq!(s.talkers[0].1.bytes(), 40);
    assert_eq!(
        s.protocols
            .iter()
            .map(|(p, t)| (p.as_str(), t.conns))
            .collect::<Vec<_>>(),
        [("https", 2), ("tcp", 2)]
    );
    assert_eq!(
        s.chart.values().map(|t| t.bytes()).collect::<Vec<_>>(),
        [40, 40, 0]
    );
    assert_eq!(s.dns.len(), 1);
    assert_eq!((s.dns[0].0.as_str(), s.dns[0].1.conns), ("example.org", 3));
    assert_eq!(s.tls.len(), 1);
    assert_eq!((s.tls[0].0.as_str(), s.tls[0].1.conns), ("site.example", 3));
    let mut late = rows[0].clone();
    late.time = from + Duration::seconds(1);
    late.fields.remove("network.bytes_in");
    store.append(&[late]).unwrap();
    assert_eq!(qe.traffic(range).unwrap().total, s.total);
    store.commit().unwrap();
    let updated = qe.traffic(range).unwrap();
    assert_eq!(updated.total.conns, 5);
    assert_eq!(updated.total.bytes(), 92);
    let wide = qe
        .traffic(TimeRange {
            from: DAY0,
            to: DAY0 + Duration::days(7),
        })
        .unwrap();
    assert_eq!(
        (wide.span_secs, wide.chart.len(), wide.total.conns),
        (86400, 7, 6)
    );
    assert_eq!(
        wide.chart.values().map(|v| v.bytes()).sum::<u64>(),
        wide.total.bytes()
    );
}

#[test]
fn panels_match_independent_queries_without_sharing_row_edits() {
    let (_dir, engine, _) = engine(30);
    let qe = engine.with_max_scan(3500);
    let search = "host=web* OR host=db1 OR host=fw1";
    let requests = [
        ("| stats count as n, sum(bytes) as bytes", 1),
        ("| eval host = 1 | stats count by host", 10),
        ("| timechart span=1h sum(bytes) as bytes", 15),
        ("| stats count by host | sort -count | head 2", 10),
    ];
    let results = qe.panels(search, three_days(), requests).unwrap();
    for (result, (pipe, limit)) in results.into_iter().zip(requests) {
        let single = qe
            .run(&format!("{search} {pipe}"), three_days(), limit)
            .unwrap();
        assert_eq!(result, single, "{pipe}");
        assert_eq!(result.matched, 3500);
        assert!(result.truncated);
    }
    for invalid in ["host=db1 | stats count", "latest=-1h | stats count", ""] {
        assert!(qe.panels(search, three_days(), [(invalid, 1)]).is_err());
    }
    assert!(
        qe.panels(search, three_days(), [("| stats count", 1); 5])
            .is_err()
    );
}

#[test]
fn plain_search_returns_newest_rows_and_the_full_match_count() {
    let (_dir, qe, events) = engine(30);
    let r = qe.run("failed user=root", three_days(), 20).unwrap();
    let expected = events
        .iter()
        .filter(|e| e.message.contains("Failed") && e.user.as_deref() == Some("root"))
        .count() as u64;
    assert_eq!(r.matched, expected);
    assert_eq!(r.rows.len(), 20);
    assert!(r.truncated);
    assert_eq!(r.columns[0], "_time");
    assert!(r.columns.contains(&"message".to_owned()));
    let times: Vec<&str> = r
        .rows
        .iter()
        .map(|row| row["_time"].as_str().unwrap())
        .collect();
    assert!(times.windows(2).all(|w| w[0] >= w[1]), "newest first");
    assert!(
        r.rows
            .iter()
            .all(|row| row["user"] == json!("root") && row.contains_key("_id"))
    );
}

#[test]
fn stats_by_host_sums_to_the_matched_count() {
    let (_dir, qe, _) = engine(30);
    let r = qe
        .run(
            "action=login_failure | stats count, dc(src_ip) as sources, avg(bytes) by host | sort -count",
            three_days(),
            100,
        )
        .unwrap();
    assert_eq!(r.columns, ["host", "count", "sources", "avg(bytes)"]);
    assert_eq!(r.rows.len(), HOSTS.len());
    let sum: u64 = r
        .rows
        .iter()
        .map(|row| row["count"].as_u64().unwrap())
        .sum();
    assert_eq!(sum, r.matched);
    assert_eq!(r.matched, 3 * (PER_DAY as u64 / 5));
    assert!(!r.truncated);
}

#[test]
fn the_design_example_runs() {
    let (_dir, qe, _) = engine(30);
    let q = "sshd action=login_failure user=root earliest=-7d\n\
             | stats count, dc(src_ip) as sources by host\n\
             | where count > 20\n| sort -count\n| head 10";
    let r = qe
        .run_at(q, three_days(), 100, DAY0 + Duration::days(3))
        .unwrap();
    assert!(!r.rows.is_empty());
    assert!(r.rows.iter().all(|row| row["count"].as_u64().unwrap() > 20));
}

#[test]
fn timechart_buckets_one_bar_per_day() {
    let (_dir, qe, _) = engine(30);
    let r = qe
        .run("* | timechart span=1d count", three_days(), 100)
        .unwrap();
    assert_eq!(r.series_span_secs, Some(86_400));
    assert_eq!(r.columns, ["_time", "count"]);
    let counts: Vec<u64> = r
        .rows
        .iter()
        .map(|row| row["count"].as_u64().unwrap())
        .collect();
    assert_eq!(counts, vec![PER_DAY as u64; 3]);
    assert_eq!(r.rows[0]["_time"], json!("2026-12-01T00:00:00Z"));

    let by = qe
        .run(
            "failed | timechart span=6h count by host",
            three_days(),
            100,
        )
        .unwrap();
    assert_eq!(by.columns, ["_time", "db1", "fw1", "web1", "web2"]);
    assert_eq!(by.rows.len(), 12);
    let total: u64 = by
        .rows
        .iter()
        .flat_map(|row| HOSTS.map(|h| row[h].as_u64().unwrap()))
        .sum();
    assert_eq!(total, by.matched);
}

#[test]
fn earliest_is_relative_to_now() {
    let (_dir, qe, _) = engine(30);
    let now = DAY0 + Duration::days(3);
    let r = qe
        .run_at("earliest=-1d@d | stats count", three_days(), 10, now)
        .unwrap();
    assert_eq!(r.rows[0]["count"], json!(PER_DAY));
    let narrow = qe
        .run_at(
            "earliest=-2d latest=-1d | stats count",
            three_days(),
            10,
            now,
        )
        .unwrap();
    assert_eq!(narrow.rows[0]["count"], json!(PER_DAY));
}

#[test]
fn retention_drops_the_oldest_day_from_results() {
    let (_dir, qe, _) = engine(2);
    let deleted = qe
        .store()
        .apply_retention(DAY0 + Duration::days(2) + Duration::hours(1))
        .unwrap();
    assert_eq!(deleted, vec![DAY0.date()]);
    let r = qe.run("* | stats count", three_days(), 10).unwrap();
    assert_eq!(r.rows[0]["count"], json!(2 * PER_DAY));
}

#[test]
fn a_query_over_one_day_does_not_open_the_others() {
    let (dir, qe, _) = engine(30);
    drop(qe);
    let store = Arc::new(Store::open(dir.path(), 30).unwrap());
    let qe = QueryEngineImpl::new(store.clone());
    let day = DAY0 + Duration::days(1);
    let range = TimeRange {
        from: day + Duration::hours(2),
        to: day + Duration::hours(20),
    };
    let r = qe.run("fail* | stats count by user", range, 10).unwrap();
    assert_eq!(r.rows.len(), 3);
    assert_eq!(store.open_partitions(), vec![day.date()]);
}

#[test]
fn lookup_ioc_marks_rows_through_the_callback() {
    let (_dir, qe, _) = engine(30);
    assert!(matches!(
        qe.run("* | lookup ioc src_ip", three_days(), 10),
        Err(QueryError::Unknown(_))
    ));
    let matcher: IocMatcher = Arc::new(|v: &str| v == "10.0.2.7" || v == "10.0.0.7");
    qe.set_ioc_matcher(matcher);
    let r = qe
        .run(
            "* | lookup ioc src_ip | where ioc | stats count by src_ip",
            three_days(),
            10,
        )
        .unwrap();
    assert_eq!(r.rows.len(), 2);
    assert_eq!(r.rows[0]["count"], json!(PER_DAY / 50));
}

#[test]
fn fields_summary_counts_fields_and_top_values() {
    let (_dir, qe, _) = engine(30);
    let summary = qe.fields_summary("failed", three_days()).unwrap();
    let host = summary.iter().find(|f| f.name == "host").unwrap();
    assert_eq!(host.count, 3 * (PER_DAY as u64 / 5));
    assert!(host.top.len() <= 10 && !host.top.is_empty());
    assert!(host.top.windows(2).all(|w| w[0].count >= w[1].count));
    let ip = summary.iter().find(|f| f.name == "src_ip").unwrap();
    assert_eq!(ip.top.len(), 10);
    assert!(
        summary
            .iter()
            .all(|f| f.name != "_id" && f.name != "message")
    );
    let json = serde_json::to_value(&summary[0]).unwrap();
    assert!(json.get("name").is_some() && json["top"][0].get("value").is_some());
}

#[test]
fn errors_come_back_with_offsets_and_caps_mark_truncation() {
    let (_dir, qe, _) = engine(30);
    let engine: &dyn QueryEngine = &qe;
    match engine.run("failed | stats count by", three_days(), 10) {
        Err(QueryError::Syntax { at, .. }) => assert_eq!(at, 23),
        other => panic!("{other:?}"),
    }
    let capped = QueryEngineImpl::new(qe.store().clone()).with_max_scan(100);
    let r = capped.run("* | stats count", three_days(), 10).unwrap();
    assert!(r.truncated);
    assert_eq!(r.rows[0]["count"], json!(100));
}

#[test]
fn piped_results_respect_the_limit() {
    let (_dir, qe, _) = engine(30);
    let r = qe
        .run(
            "* | eval kb = bytes / 1000 | table _time, host, kb",
            three_days(),
            7,
        )
        .unwrap();
    assert_eq!(r.rows.len(), 7);
    assert!(r.truncated);
    assert_eq!(r.matched, 3 * PER_DAY as u64);
    assert_eq!(r.columns, ["_time", "host", "kb"]);
}
