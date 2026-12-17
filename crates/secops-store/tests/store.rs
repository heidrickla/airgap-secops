//! Store behaviour over a few thousand synthetic events across three days.

use secops_core::{Event, Severity, TimeRange};
use secops_store::{CmpOp, Filter, Store};
use time::macros::datetime;
use time::{Date, Duration, OffsetDateTime};

const PER_DAY: usize = 1200;
const DAY0: OffsetDateTime = datetime!(2026-12-01 00:00 UTC);

fn synthetic() -> Vec<Event> {
    let hosts = ["web1", "web2", "db1", "fw1"];
    let users = ["root", "alice", "bob", "Admin"];
    let mut out = Vec::new();
    for day in 0..3 {
        for i in 0..PER_DAY {
            let t = DAY0 + Duration::days(day) + Duration::seconds((i as i64) * 71);
            let host = hosts[i % hosts.len()];
            let user = users[(i / 3) % users.len()];
            let failed = i % 5 == 0;
            let msg = if failed {
                format!(
                    "Failed password for {user} from 10.0.{day}.{} port 22",
                    i % 200
                )
            } else {
                format!("Accepted publickey for {user} from 192.168.1.{}", i % 50)
            };
            let mut e = Event::new("syslog", host, &msg);
            e.time = t;
            e.kind = "sshd".into();
            e.user = Some(user.into());
            e.src_ip = Some(format!("10.0.{day}.{}", i % 200));
            e.action = Some(
                if failed {
                    "login_failure"
                } else {
                    "login_success"
                }
                .into(),
            );
            e.severity = if failed {
                Severity::Medium
            } else {
                Severity::Info
            };
            e.fields.insert("port".into(), (1000 + i % 100).to_string());
            if i % 7 == 0 {
                e.tags.push("ioc:test".into());
            }
            out.push(e);
        }
    }
    out
}

fn whole() -> TimeRange {
    TimeRange {
        from: DAY0 - Duration::days(1),
        to: DAY0 + Duration::days(4),
    }
}

fn store_with_events() -> (tempfile::TempDir, Store, Vec<Event>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 30).unwrap();
    let events = synthetic();
    store.append(&events).unwrap();
    store.commit().unwrap();
    (dir, store, events)
}

fn filters() -> Vec<Filter> {
    vec![
        Filter::All,
        Filter::text("failed"),
        Filter::text("FAILED password"),
        Filter::text("password failed"),
        Filter::text("fail*"),
        Filter::text("10.0.1.*"),
        Filter::text("for * from"),
        Filter::eq("host", "WEB1"),
        Filter::eq("user", "admin"),
        Filter::eq("src_ip", "10.0.2.1*"),
        Filter::eq("tags", "ioc:*"),
        Filter::eq("port", "1050"),
        Filter::eq("process", "*"),
        Filter::ne("host", "web1"),
        Filter::ne("tags", "ioc:test"),
        Filter::cmp("port", CmpOp::Ge, "1090"),
        Filter::cmp("severity", CmpOp::Gt, "info"),
        Filter::eq("message", "*publickey*"),
        Filter::And(vec![
            Filter::eq("action", "login_failure"),
            Filter::eq("user", "root"),
        ]),
        Filter::Or(vec![Filter::eq("host", "db1"), Filter::text("accepted")]),
        Filter::not(Filter::eq("host", "fw1")),
        Filter::not(Filter::text("for * from")),
        Filter::Or(vec![
            Filter::cmp("port", CmpOp::Lt, "1003"),
            Filter::eq("user", "bob"),
        ]),
        Filter::Or(vec![]),
        // tantivy 0.27 mishandles an excluded phrase; these guard the workaround.
        Filter::not(Filter::text("password for")),
        Filter::And(vec![
            Filter::eq("kind", "sshd"),
            Filter::not(Filter::text("password for")),
        ]),
        Filter::not(Filter::And(vec![Filter::text("for root")])),
    ]
}

#[test]
fn counts_and_searches_agree_with_the_in_memory_meaning() {
    let (_dir, store, events) = store_with_events();
    let range = whole();
    for f in filters() {
        let expected: Vec<&Event> = events.iter().filter(|e| f.matches(e)).collect();
        assert_eq!(
            store.count(&f, range).unwrap(),
            expected.len() as u64,
            "count of {f:?}"
        );
        let found = store.search(&f, range, 25).unwrap();
        assert_eq!(found.len(), expected.len().min(25), "search of {f:?}");
        assert!(found.iter().all(|e| f.matches(e)), "{f:?}");
        assert!(
            found.windows(2).all(|w| w[0].time >= w[1].time),
            "newest first: {f:?}"
        );
    }
}

#[test]
fn activity_agrees_with_events_across_days_postfilters_and_partial_hours() {
    let (_dir, store, events) = store_with_events();
    let range = TimeRange {
        from: DAY0 + Duration::seconds(71),
        to: DAY0 + Duration::days(2) + Duration::seconds(71 * 900),
    };
    for filter in [
        Filter::All,
        Filter::eq("host", "WEB1"),
        Filter::eq("message", "*failed*"),
        Filter::eq("src_ip", "192.0.2.254"),
    ] {
        let matches: Vec<_> = events
            .iter()
            .filter(|e| e.time >= range.from && e.time < range.to && filter.matches(e))
            .collect();
        let a = store.activity(&filter, range).unwrap();
        assert_eq!(a.first, matches.iter().map(|e| e.time).min());
        assert_eq!(a.last, matches.iter().map(|e| e.time).max());
        assert_eq!(a.hours.len(), 25);
        for (hour, n) in a.hours {
            assert_eq!(
                n as usize,
                matches
                    .iter()
                    .filter(|e| e.time >= range.to - Duration::hours(24)
                        && e.time.unix_timestamp().div_euclid(3600) == hour)
                    .count()
            );
        }
    }
    let hour = TimeRange {
        from: DAY0,
        to: DAY0 + Duration::hours(1),
    };
    assert_eq!(store.activity(&Filter::All, hour).unwrap().hours.len(), 1);
}

#[test]
fn search_returns_the_newest_events_first() {
    let (_dir, store, events) = store_with_events();
    let found = store.search(&Filter::All, whole(), 3).unwrap();
    let mut sorted: Vec<_> = events.iter().map(|e| e.time).collect();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(
        found.iter().map(|e| e.time).collect::<Vec<_>>(),
        sorted[..3]
    );
}

#[test]
fn scan_limit_counts_the_stop_event_and_skips_unneeded_days() {
    let (dir, store, events) = store_with_events();
    drop(store);
    let store = Store::open(dir.path(), 30).unwrap();
    assert_eq!(
        store
            .scan_limit(&Filter::All, whole(), 0, &mut |_| panic!("zero limit"))
            .unwrap(),
        0
    );
    assert!(store.open_partitions().is_empty());

    let mut seen = Vec::new();
    let count = store
        .scan_limit(&Filter::All, whole(), u64::MAX, &mut |event| {
            seen.push(event.id);
            seen.len() < 4
        })
        .unwrap();
    assert_eq!(count, 4);
    assert_eq!(
        seen,
        events
            .iter()
            .rev()
            .take(4)
            .map(|e| e.id)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        store.open_partitions(),
        vec![(DAY0 + Duration::days(2)).date()]
    );

    let limit = PER_DAY + 1;
    seen.clear();
    let count = store
        .scan_limit(&Filter::All, whole(), limit as u64, &mut |event| {
            seen.push(event.id);
            true
        })
        .unwrap();
    assert_eq!(count, limit as u64);
    assert_eq!(
        seen,
        events
            .iter()
            .rev()
            .take(limit)
            .map(|e| e.id)
            .collect::<Vec<_>>()
    );
    assert_eq!(store.open_partitions().len(), 2);
}

#[test]
fn time_ranges_include_from_and_exclude_to() {
    let (_dir, store, events) = store_with_events();
    let first = events[0].time;
    let exact = TimeRange {
        from: first,
        to: first + Duration::microseconds(1),
    };
    assert_eq!(store.count(&Filter::All, exact).unwrap(), 1);
    let empty = TimeRange {
        from: first,
        to: first,
    };
    assert_eq!(store.count(&Filter::All, empty).unwrap(), 0);
    let day2 = TimeRange {
        from: DAY0 + Duration::days(1),
        to: DAY0 + Duration::days(2),
    };
    // The next day's first event sits exactly at `to`, which is excluded.
    assert_eq!(store.count(&Filter::All, day2).unwrap(), PER_DAY as u64);
    let backwards = TimeRange {
        from: day2.to,
        to: day2.from,
    };
    assert_eq!(store.count(&Filter::All, backwards).unwrap(), 0);
}

#[test]
fn a_one_day_query_opens_only_that_day() {
    let (dir, store, _) = store_with_events();
    drop(store);
    let store = Store::open(dir.path(), 30).unwrap();
    assert!(store.open_partitions().is_empty());
    let day = DAY0 + Duration::days(2);
    let range = TimeRange {
        from: day + Duration::hours(1),
        to: day + Duration::hours(5),
    };
    assert!(store.count(&Filter::text("failed"), range).unwrap() > 0);
    assert!(
        !store
            .search(&Filter::text("fail*"), range, 5)
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.open_partitions(), vec![day.date()]);
}

#[test]
fn day_documents_visits_each_live_committed_copy_in_one_day() {
    use tantivy::{Index, TantivyDocument, Term};

    let dir = tempfile::tempdir().unwrap();
    let day = DAY0.date();
    let store = Store::open(dir.path(), 30).unwrap();
    assert_eq!(store.day_count(day).unwrap(), None);
    assert!(
        !store
            .day_documents(day, &mut |_| panic!("missing day"))
            .unwrap()
    );
    assert!(store.open_partitions().is_empty());

    let mut keep = Event::new("test", "host", "unmodified");
    keep.time = DAY0;
    let mut replaced = Event::new("test", "host", "before");
    replaced.time = DAY0 + Duration::seconds(1);
    let mut other = Event::new("test", "host", "other day");
    other.time = DAY0 + Duration::days(1);
    store
        .append(&[keep.clone(), replaced.clone(), other])
        .unwrap();
    store.commit().unwrap();
    drop(store);

    // Keep a deletion in the first segment while a later segment reuses the id.
    {
        let index = Index::open_in_dir(dir.path().join(secops_store::day_name(day))).unwrap();
        let time = index.schema().get_field("time").unwrap();
        let mut writer = index
            .writer_with_num_threads::<TantivyDocument>(1, 20_000_000)
            .unwrap();
        writer.set_merge_policy(Box::new(tantivy::merge_policy::NoMergePolicy));
        writer.delete_term(Term::from_field_i64(
            time,
            replaced.time.unix_timestamp() * 1_000_000,
        ));
        writer.commit().unwrap();
        let reader = index.reader().unwrap();
        assert!(
            reader
                .searcher()
                .segment_readers()
                .iter()
                .any(|s| s.alive_bitset().is_some())
        );
    }
    let store = Store::open(dir.path(), 30).unwrap();
    replaced.message = "reinserted".into();
    store.append(&[replaced.clone(), keep.clone()]).unwrap();
    let documents = || {
        let mut seen = Vec::new();
        assert!(
            store
                .day_documents(day, &mut |s| seen.push(s.to_owned()))
                .unwrap()
        );
        assert_eq!(store.day_count(day).unwrap(), Some(seen.len() as u64));
        seen.sort();
        seen
    };
    let kept = serde_json::to_string(&keep).unwrap();
    assert_eq!(documents(), vec![kept.clone()]);
    store.commit().unwrap();
    let mut wanted = vec![
        kept.clone(),
        kept,
        serde_json::to_string(&replaced).unwrap(),
    ];
    wanted.sort();
    let mut visits = 0;
    let stopped = store.try_day_documents(day, &mut |_| {
        visits += 1;
        if visits == 2 {
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        Ok(())
    });
    assert!(
        matches!(stopped, Err(secops_store::StoreError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted)
    );
    assert_eq!(visits, 2);
    assert_eq!(documents(), wanted);
    assert_eq!(store.open_partitions(), vec![day]);
}

#[test]
fn get_finds_an_event_by_id() {
    let (_dir, store, events) = store_with_events();
    let wanted = &events[PER_DAY + 17];
    assert_eq!(store.get(wanted.id).unwrap().as_ref(), Some(wanted));
    assert_eq!(store.get(uuid::Uuid::now_v7()).unwrap(), None);
}

#[test]
fn retention_deletes_whole_days_older_than_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 2).unwrap();
    store.append(&synthetic()).unwrap();
    store.commit().unwrap();
    let day = |n| (DAY0 + Duration::days(n)).date();
    assert_eq!(store.days().unwrap(), vec![day(0), day(1), day(2)]);
    let deleted = store
        .apply_retention(DAY0 + Duration::days(2) + Duration::hours(12))
        .unwrap();
    assert_eq!(deleted, vec![day(0)]);
    assert_eq!(store.days().unwrap(), vec![day(1), day(2)]);
    assert!(!dir.path().join("2026-12-01").exists());
    assert_eq!(
        store.count(&Filter::All, whole()).unwrap(),
        2 * PER_DAY as u64
    );
    // The deleted day can be written again afterwards.
    let mut late = Event::new("syslog", "h", "late");
    late.time = DAY0 + Duration::hours(3);
    store.append(&[late]).unwrap();
    store.commit().unwrap();
    assert_eq!(store.count(&Filter::text("late"), whole()).unwrap(), 1);
}

#[test]
fn stats_report_events_and_bytes_per_day() {
    let (_dir, store, _) = store_with_events();
    let stats = store.stats().unwrap();
    assert_eq!(stats.len(), 3);
    assert!(
        stats
            .iter()
            .all(|s| s.events == PER_DAY as u64 && s.bytes > 0)
    );
    let json = serde_json::to_value(&stats[0]).unwrap();
    assert_eq!(json["day"], "2026-12-01");
    let first: Date = stats[0].day;
    assert_eq!(first, DAY0.date());
}

#[test]
fn appends_are_invisible_until_commit_and_writers_can_run_concurrently() {
    let dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(Store::open(dir.path(), 30).unwrap());
    let events = synthetic();
    std::thread::scope(|s| {
        for chunk in events.chunks(events.len() / 4 + 1) {
            let store = store.clone();
            s.spawn(move || store.append(chunk).unwrap());
        }
        s.spawn(|| store.count(&Filter::All, whole()).unwrap());
    });
    assert_eq!(store.count(&Filter::All, whole()).unwrap(), 0);
    store.commit().unwrap();
    assert_eq!(
        store.count(&Filter::All, whole()).unwrap(),
        events.len() as u64
    );
    // A commit with nothing new closes the idle writers but keeps the data.
    store.commit().unwrap();
    assert_eq!(
        store.count(&Filter::eq("kind", "sshd"), whole()).unwrap(),
        events.len() as u64
    );
}

mod random {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    fn leaf() -> impl Strategy<Value = Filter> {
        let field = prop::sample::select(vec![
            "host", "user", "src_ip", "tags", "port", "process", "severity",
        ]);
        let value = prop::sample::select(vec![
            "web1", "root", "ADMIN", "10.0.1.*", "ioc:*", "1050", "*", "medium", "b*",
        ]);
        let word = prop::sample::select(vec![
            "failed", "accepted", "for root", "10.0.*", "pass*", "from 192",
        ]);
        let op = prop::sample::select(vec![CmpOp::Lt, CmpOp::Le, CmpOp::Gt, CmpOp::Ge]);
        prop_oneof![
            Just(Filter::All),
            word.prop_map(Filter::text),
            (field.clone(), value.clone()).prop_map(|(f, v)| Filter::eq(f, v)),
            (field.clone(), value).prop_map(|(f, v)| Filter::ne(f, v)),
            (field, op, prop::sample::select(vec!["1050", "high", "m"]))
                .prop_map(|(f, o, v)| Filter::cmp(f, o, v)),
        ]
    }

    fn filter() -> impl Strategy<Value = Filter> {
        leaf().prop_recursive(3, 12, 3, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..3).prop_map(Filter::And),
                prop::collection::vec(inner.clone(), 0..3).prop_map(Filter::Or),
                inner.prop_map(Filter::not),
            ]
        })
    }

    #[test]
    fn random_filters_count_like_the_in_memory_meaning() {
        let (_dir, store, events) = store_with_events();
        let mut runner = TestRunner::new(Config {
            cases: 64,
            ..Config::default()
        });
        runner
            .run(&filter(), |f| {
                let expected = events.iter().filter(|e| f.matches(e)).count() as u64;
                prop_assert_eq!(store.count(&f, whole()).unwrap(), expected, "{:?}", f);
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn a_huge_limit_is_safe() {
    let (_dir, store, events) = store_with_events();
    let all = store
        .search(&Filter::eq("kind", "sshd"), whole(), usize::MAX)
        .unwrap();
    assert_eq!(all.len(), events.len());
}
