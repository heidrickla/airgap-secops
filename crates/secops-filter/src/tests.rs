use crate::cond::{Condition, Match, Op};
use crate::ingest::{self, Action, FilterRule, IngestFilters};
use crate::insight::{self, ReportInput, Volume};
use crate::knowngood::{self, KnownGood, ListKind};
use crate::suppress::{self, AlertScreen, Suppression};
use rusqlite::Connection;
use secops_core::{Alert, Entity, EntityKind, Event, Severity, Technique, TimeRange};
use secops_store::Store;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const T0: OffsetDateTime = datetime!(2026-12-15 10:00 UTC);

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    secops_case::init(&c).unwrap();
    crate::init(&c).unwrap();
    c
}

fn ev(kind: &str, host: &str, msg: &str, t: OffsetDateTime) -> Event {
    let mut e = Event::new("syslog", host, msg);
    e.kind = kind.into();
    e.time = t;
    e.received = t;
    e
}

fn user_socket(host: &str, t: OffsetDateTime) -> Event {
    let mut e = ev(
        "syslog",
        host,
        "Listening on GnuPG cryptographic agent and passphrase cache.",
        t,
    );
    e.process = Some("systemd".into());
    e.fields.insert("process.pid".into(), "2231".into());
    e.fields.insert("systemd.manager".into(), "user".into());
    e
}

fn rule(id: &str, m: Match, action: Action) -> FilterRule {
    FilterRule {
        id: id.into(),
        name: id.into(),
        owner: "admin".into(),
        reason: "test noise".into(),
        created: T0,
        expires: None,
        enabled: true,
        position: 1,
        matcher: m,
        action,
        shipped: false,
    }
}

fn cond(field: &str, op: Op, value: &str) -> Match {
    Match {
        query: String::new(),
        conditions: vec![Condition::new(field, op, value)],
    }
}

fn query(q: &str) -> Match {
    Match {
        query: q.into(),
        conditions: vec![],
    }
}

fn kg() -> KnownGood {
    KnownGood::default()
}

fn filters(rules: Vec<FilterRule>) -> IngestFilters {
    let f = IngestFilters::new();
    assert!(f.set_rules(rules).is_empty());
    f
}

// --- conditions ----------------------------------------------------------------

#[test]
fn every_condition_operator_matches_as_documented() {
    let mut e = ev("ndr.conn", "Sensor-1", "flow to 10.0.0.9", T0);
    e.src_ip = Some("10.0.0.5".into());
    e.fields.insert("destination.port".into(), "8443".into());
    e.tags.push("asset:server".into());
    let k = kg();
    let holds = |c: Condition| {
        crate::cond::CompiledMatch::compile(&Match {
            query: String::new(),
            conditions: vec![c],
        })
        .unwrap()
        .matches(&e, &k)
    };
    assert!(holds(Condition::new("host", Op::Eq, "sensor-1")));
    assert!(!holds(Condition::new("host", Op::Ne, "SENSOR-1")));
    assert!(holds(Condition::new("host", Op::Ne, "other")));
    assert!(holds(Condition::new("message", Op::Contains, "TO 10.0")));
    assert!(holds(Condition::new("message", Op::StartsWith, "flow")));
    assert!(holds(Condition::new("message", Op::EndsWith, ".9")));
    assert!(holds(Condition::new(
        "destination.port",
        Op::Regex,
        r"^84\d\d$"
    )));
    assert!(holds(Condition::new("src_ip", Op::Cidr, "10.0.0.0/24")));
    assert!(!holds(Condition::new(
        "src_ip",
        Op::Cidr,
        "192.168.0.0/16, 172.16.0.0/12"
    )));
    assert!(holds(Condition {
        field: "destination.port".into(),
        op: Op::In,
        value: String::new(),
        values: vec!["443".into(), "8443".into()],
    }));
    assert!(holds(Condition::new("tags", Op::Eq, "asset:server")));
    assert!(holds(Condition::new("src_ip", Op::Exists, "")));
    assert!(!holds(Condition::new("user", Op::Exists, "")));
    // A missing field holds only for ne.
    assert!(!holds(Condition::new("user", Op::Eq, "")));
    assert!(holds(Condition::new("user", Op::Ne, "root")));
}

#[test]
fn bad_conditions_are_refused_with_the_reason() {
    for (c, want) in [
        (Condition::new("host", Op::Regex, "("), "regex"),
        (Condition::new("src_ip", Op::Cidr, "10.0.0.0/40"), "prefix"),
        (Condition::new("bad field!", Op::Eq, "x"), "field name"),
        (Condition::new("message", Op::Contains, ""), "needs a value"),
        (
            Condition::new("host", Op::InList, "planets"),
            "known-good list",
        ),
    ] {
        let err = crate::cond::CompiledCond::compile(&c)
            .unwrap_err()
            .to_string();
        assert!(err.contains(want), "{err}");
    }
    let r = rule("q", query("host=a | stats count"), Action::Drop);
    assert!(
        r.validate()
            .unwrap_err()
            .to_string()
            .contains("without pipes")
    );
}

// --- ingest actions ------------------------------------------------------------

#[test]
fn drop_removes_matching_events_and_counts_them() {
    let f = filters(vec![rule(
        "arp",
        cond("kind", Op::Eq, "ndr.arp"),
        Action::Drop,
    )]);
    let out = f.apply(
        vec![
            ev("ndr.arp", "s1", "who-has", T0),
            ev("ndr.conn", "s1", "flow", T0),
            ev("ndr.arp", "s1", "who-has", T0),
        ],
        &kg(),
        T0,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, "ndr.conn");
    let hits = f.take_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "arp");
    assert_eq!(hits[0].1, crate::hour_of(T0));
    assert_eq!((hits[0].2.matched, hits[0].2.dropped), (2, 2));
    assert!(f.take_hits().is_empty(), "taking the counters clears them");
}

#[test]
fn pass_stops_later_rules_and_first_match_wins() {
    let mut keep = rule("keep-gw", cond("host", Op::Eq, "gw"), Action::Pass);
    keep.position = 0;
    let drop = rule("drop-arp", cond("kind", Op::Eq, "ndr.arp"), Action::Drop);
    let f = filters(vec![drop, keep]);
    let out = f.apply(
        vec![ev("ndr.arp", "gw", "a", T0), ev("ndr.arp", "s1", "b", T0)],
        &kg(),
        T0,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].host, "gw");
}

#[test]
fn keep_fields_and_strip_fields_thin_the_extracted_fields() {
    let mut e = ev("web", "w1", "GET /", T0);
    for (k, v) in [
        ("http.method", "GET"),
        ("http.status", "200"),
        ("http.ua", "x"),
        ("debug.raw", "y"),
    ] {
        e.fields.insert(k.into(), v.into());
    }
    let keep = filters(vec![rule(
        "k",
        cond("kind", Op::Eq, "web"),
        Action::KeepFields {
            fields: vec!["http.method".into(), "http.status".into()],
        },
    )]);
    let out = keep.apply(vec![e.clone()], &kg(), T0);
    assert_eq!(
        out[0].fields.keys().collect::<Vec<_>>(),
        ["http.method", "http.status"]
    );
    let strip = filters(vec![rule(
        "s",
        cond("kind", Op::Eq, "web"),
        Action::StripFields {
            fields: vec!["debug.*".into(), "http.ua".into()],
        },
    )]);
    let out = strip.apply(vec![e], &kg(), T0);
    assert_eq!(
        out[0].fields.keys().collect::<Vec<_>>(),
        ["http.method", "http.status"]
    );
    assert_eq!(out[0].message, "GET /", "the message is never touched");
}

#[test]
fn sample_keeps_one_in_n() {
    let f = filters(vec![rule(
        "s",
        cond("kind", Op::Eq, "dns"),
        Action::Sample { every: 4 },
    )]);
    let evs: Vec<Event> = (0..10)
        .map(|i| ev("dns", "h", &format!("q{i}"), T0))
        .collect();
    let out = f.apply(evs, &kg(), T0);
    assert_eq!(
        out.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(),
        ["q0", "q4", "q8"]
    );
    assert!(
        out.iter()
            .all(|e| e.get("noise.sample").as_deref() == Some("1/4"))
    );
    let h = f.take_hits();
    assert_eq!((h[0].2.matched, h[0].2.dropped), (10, 7));
}

#[test]
fn aggregate_collapses_by_key_within_the_window_with_count_and_times() {
    let f = filters(vec![rule(
        "agg",
        cond("kind", Op::Eq, "ndr.arp"),
        Action::Aggregate {
            by: vec!["host".into(), "src_ip".into()],
            window_secs: 60,
        },
    )]);
    let arp = |src: &str, t: OffsetDateTime| {
        let mut e = ev("ndr.arp", "s1", "who-has", t);
        e.src_ip = Some(src.into());
        e
    };
    let batch: Vec<Event> = (0..5)
        .map(|i| arp("10.0.0.1", T0 + Duration::seconds(i)))
        .chain([arp("10.0.0.2", T0)])
        .collect();
    assert!(
        f.apply(batch, &kg(), T0).is_empty(),
        "held until the window ends"
    );
    assert_eq!(f.held(), 2);
    assert!(f.flush_due(T0 + Duration::seconds(59)).is_empty());
    let out = f.flush_due(T0 + Duration::seconds(60));
    assert_eq!(out.len(), 2);
    let one = out
        .iter()
        .find(|e| e.src_ip.as_deref() == Some("10.0.0.1"))
        .unwrap();
    assert_eq!(one.get("noise.count").as_deref(), Some("5"));
    assert_eq!(
        one.get("noise.first").as_deref(),
        Some("2026-12-15T10:00:00Z")
    );
    assert_eq!(
        one.get("noise.last").as_deref(),
        Some("2026-12-15T10:00:04Z")
    );
    assert_eq!(one.get("noise.rule").as_deref(), Some("agg"));
    assert!(one.tags.iter().any(|t| t == crate::TAG_AGGREGATED));
    let two = out
        .iter()
        .find(|e| e.src_ip.as_deref() == Some("10.0.0.2"))
        .unwrap();
    assert_eq!(two.get("noise.count").as_deref(), Some("1"));
    assert_eq!(f.held(), 0);
    let h = f.take_hits();
    assert_eq!(
        (h[0].2.matched, h[0].2.aggregated, h[0].2.dropped),
        (6, 6, 0)
    );
    // An aggregated event passing through again is not re-aggregated.
    assert_eq!(f.apply(out, &kg(), T0 + Duration::seconds(61)).len(), 2);
}

#[test]
fn a_late_event_releases_the_expired_aggregate_and_starts_a_new_one() {
    let f = filters(vec![rule(
        "agg",
        cond("kind", Op::Eq, "x"),
        Action::Aggregate {
            by: vec!["host".into()],
            window_secs: 10,
        },
    )]);
    assert!(f.apply(vec![ev("x", "h", "a", T0)], &kg(), T0).is_empty());
    let out = f.apply(
        vec![ev("x", "h", "b", T0 + Duration::seconds(30))],
        &kg(),
        T0 + Duration::seconds(30),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].message, "a");
    assert_eq!(f.held(), 1);
    let rest = f.flush_all();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].message, "b");
}

#[test]
fn expired_and_disabled_rules_do_nothing() {
    let mut old = rule("old", cond("kind", Op::Eq, "x"), Action::Drop);
    old.expires = Some(T0 - Duration::hours(1));
    let mut off = rule("off", cond("kind", Op::Eq, "x"), Action::Drop);
    off.enabled = false;
    let f = filters(vec![old, off]);
    assert_eq!(f.apply(vec![ev("x", "h", "m", T0)], &kg(), T0).len(), 1);
    assert!(f.take_hits().is_empty());
}

// --- protection ----------------------------------------------------------------

#[test]
fn rules_that_name_security_events_are_refused() {
    for (m, what) in [
        (cond("kind", Op::Eq, "alert"), "kind alert"),
        (cond("kind", Op::StartsWith, "edr."), "kind edr."),
        (cond("kind", Op::Eq, "deception.canary"), "kind deception"),
        (
            cond("source", Op::Eq, "airgap-secops"),
            "source airgap-secops",
        ),
        (cond("tags", Op::StartsWith, "ioc:"), "tags ioc:"),
        (cond("threat.indicator.value", Op::Exists, ""), "intel"),
        (query("kind=audit"), "kind audit"),
        (query("host=gw (kind=ndr.* OR kind=web)"), "kind ndr."),
        (query("kind=*"), "kind"),
    ] {
        for action in [
            Action::Drop,
            Action::Sample { every: 2 },
            Action::StripFields {
                fields: vec!["x".into()],
            },
            Action::Aggregate {
                by: vec!["host".into()],
                window_secs: 60,
            },
        ] {
            let err = rule("r", m.clone(), action)
                .validate()
                .unwrap_err()
                .to_string();
            assert!(err.contains("refused"), "{m:?}: {err}");
            assert!(err.contains(what), "{m:?}: {err} lacks {what}");
        }
        // A pass rule only protects, so it may name them.
        rule("r", m, Action::Pass).validate().unwrap();
    }
    // Excluding security events by name is fine.
    rule("r", query("host=gw NOT kind=alert"), Action::Drop)
        .validate()
        .unwrap();
    rule("r", cond("kind", Op::Ne, "alert"), Action::Drop)
        .validate()
        .unwrap();
}

#[test]
fn security_events_pass_every_filter_untouched() {
    // A catch-all rule (no protected name in it) still never touches them.
    let f = filters(vec![rule("all", cond("host", Op::Eq, "gw"), Action::Drop)]);
    let mk = |kind: &str| ev(kind, "gw", "m", T0);
    let mut intel = mk("dns");
    intel
        .fields
        .insert("threat.indicator.value".into(), "bad.example".into());
    let mut tagged = mk("web");
    tagged.tags.push("ioc:abuse-ch".into());
    let mut own = mk("x");
    own.source = "airgap-secops".into();
    let protected = vec![
        mk("alert"),
        mk("audit"),
        mk("edr.agent"),
        mk("edr.detection"),
        mk("ndr.sensor"),
        mk("deception.touch"),
        mk("canary.token"),
        intel,
        tagged,
        own,
    ];
    let n = protected.len();
    let out = f.apply(
        protected.into_iter().chain([mk("ndr.arp")]).collect(),
        &kg(),
        T0,
    );
    assert_eq!(out.len(), n, "only the ARP record was dropped");
    assert!(out.iter().all(|e| e.kind != "ndr.arp"));
}

// --- storage and defaults --------------------------------------------------------

#[test]
fn rules_round_trip_through_the_table_in_order() {
    let c = db();
    let mut b = rule("b", cond("kind", Op::Eq, "x"), Action::Drop);
    b.position = 5;
    let a = rule("a", cond("kind", Op::Eq, "y"), Action::Sample { every: 3 });
    ingest::put(&c, &b, "admin", T0).unwrap();
    ingest::put(&c, &a, "admin", T0).unwrap();
    let got = ingest::list(&c).unwrap();
    assert_eq!(
        got.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(got[1], b);
    assert!(
        ingest::put(
            &c,
            &rule("Bad Id", cond("kind", Op::Eq, "x"), Action::Drop),
            "admin",
            T0
        )
        .is_err()
    );
    let refused = rule("al", cond("kind", Op::Eq, "alert"), Action::Drop);
    assert!(ingest::put(&c, &refused, "admin", T0).is_err());
    assert!(ingest::get(&c, "al").unwrap().is_none());
    assert_eq!(ingest::delete(&c, "b").unwrap().id, "b");
    assert!(ingest::delete(&c, "b").is_err());
}

#[test]
fn shipped_defaults_install_once_and_only_the_user_socket_one_is_on() {
    let c = db();
    assert_eq!(ingest::install_defaults(&c, T0).unwrap(), 3);
    let list = ingest::list(&c).unwrap();
    let on: Vec<&str> = list
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(on, ["systemd-user-sockets"]);
    assert!(list.iter().all(|r| r.shipped && r.validate().is_ok()));
    // Removing one sticks.
    ingest::delete(&c, "sensor-arp").unwrap();
    assert_eq!(ingest::install_defaults(&c, T0).unwrap(), 0);
    assert!(ingest::get(&c, "sensor-arp").unwrap().is_none());
}

#[test]
fn the_user_socket_default_aggregates_user_managers_but_not_pid_1() {
    let f = filters(ingest::defaults(T0));
    let mut system = ev(
        "syslog",
        "h1",
        "Listening on D-Bus System Message Bus Socket.",
        T0,
    );
    system.process = Some("systemd".into());
    system
        .fields
        .insert("systemd.manager".into(), "system".into());
    let batch = vec![
        user_socket("h1", T0),
        user_socket("h1", T0 + Duration::seconds(5)),
        user_socket("h1", T0 + Duration::seconds(9)),
        system.clone(),
    ];
    let out = f.apply(batch, &kg(), T0);
    assert_eq!(out, vec![system], "the system unit passes straight through");
    let agg = f.flush_due(T0 + Duration::minutes(15));
    assert_eq!(agg.len(), 1);
    assert_eq!(agg[0].get("noise.count").as_deref(), Some("3"));
    assert_eq!(
        agg[0].get("noise.rule").as_deref(),
        Some("systemd-user-sockets")
    );
}

#[test]
fn hit_counters_add_up_per_hour() {
    let c = db();
    let h = crate::ingest::Hits {
        matched: 3,
        dropped: 2,
        aggregated: 1,
    };
    let hour = crate::hour_of(T0);
    ingest::save_hits(&c, &[("r".into(), hour, h), ("r".into(), hour + 3600, h)]).unwrap();
    ingest::save_hits(&c, &[("r".into(), hour, h)]).unwrap();
    let rows = ingest::hourly_hits(&c, "r", T0).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1.matched, 6);
    let tot = ingest::total_hits(
        &c,
        T0,
        &[("r".into(), hour, h), ("old".into(), hour - 7200, h)],
    )
    .unwrap();
    assert_eq!(tot["r"].matched, 12);
    assert!(!tot.contains_key("old"));
}

// --- dry run ---------------------------------------------------------------------

fn store_with(events: &[Event]) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path(), 30).unwrap();
    s.append(events).unwrap();
    s.commit().unwrap();
    (dir, s)
}

#[test]
fn dry_run_counts_match_the_stored_events() {
    let mut evs = Vec::new();
    for i in 0..30 {
        let mut e = ev(
            "ndr.arp",
            if i % 3 == 0 { "s2" } else { "s1" },
            "who-has",
            T0 + Duration::seconds(i),
        );
        e.src_ip = Some(format!("10.0.0.{}", i % 5));
        evs.push(e);
    }
    for i in 0..7 {
        evs.push(ev("ndr.conn", "s1", "flow", T0 + Duration::seconds(i)));
    }
    evs.push(ev("alert", "s1", "an alert on s1", T0));
    let (_d, store) = store_with(&evs);
    let range = TimeRange {
        from: T0 - Duration::hours(1),
        to: T0 + Duration::hours(1),
    };
    let drop = rule("d", cond("host", Op::Eq, "s1"), Action::Drop);
    let d = ingest::dry_run(&drop, &store, &kg(), range, 10_000).unwrap();
    assert_eq!(d.scanned, 38);
    assert!(!d.truncated);
    assert_eq!(d.matched, 20 + 7, "s1 ARP plus s1 flows");
    assert_eq!(d.protected, 1, "the alert is never counted as droppable");
    assert_eq!(d.dropped, 27);
    assert_eq!(d.kept, 0);
    assert!(d.bytes_saved > 0 && d.bytes_saved == d.bytes_matched);
    assert_eq!(d.by_kind[0].value, "ndr.arp");
    assert_eq!(d.by_kind[0].count, 20);
    assert_eq!(d.samples.len(), 10);

    // The query part narrows the scan itself.
    let agg = rule(
        "a",
        query("kind=ndr.arp"),
        Action::Aggregate {
            by: vec!["src_ip".into()],
            window_secs: 3600,
        },
    );
    let d = ingest::dry_run(&agg, &store, &kg(), range, 10_000).unwrap();
    assert_eq!(d.scanned, 30);
    assert_eq!(d.matched, 30);
    assert_eq!(d.aggregated_into, 5, "one per source address");
    assert_eq!(d.dropped, 25);

    let sample = rule("s", query("kind=ndr.arp"), Action::Sample { every: 10 });
    let d = ingest::dry_run(&sample, &store, &kg(), range, 10_000).unwrap();
    assert_eq!((d.kept, d.dropped), (3, 27));

    let capped = ingest::dry_run(&drop, &store, &kg(), range, 12).unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.scanned, 12);

    // Nothing was changed.
    assert_eq!(store.count(&secops_store::Filter::All, range).unwrap(), 38);
}

// --- known-good ----------------------------------------------------------------

#[test]
fn known_good_lists_tag_events_and_feed_conditions() {
    let c = db();
    for (k, v) in [
        (ListKind::Host, "Backup-1"),
        (ListKind::Ip, "10.10.0.0/16"),
        (ListKind::Domain, "*.updates.example"),
        (ListKind::Process, "/usr/lib/*/sshd"),
        (ListKind::User, "svc-backup"),
        (ListKind::Service, "10.20.0.10>10.30.0.5:2222/tcp"),
    ] {
        knowngood::add(&c, k, v, "test", None, "admin", T0).unwrap();
    }
    assert!(knowngood::add(&c, ListKind::Ip, "not-an-ip", "", None, "admin", T0).is_err());
    assert!(knowngood::add(&c, ListKind::Service, "10.0.0.1", "", None, "admin", T0).is_err());
    assert!(
        knowngood::add(
            &c,
            ListKind::User,
            "x",
            "",
            Some(T0 - Duration::hours(1)),
            "admin",
            T0
        )
        .is_err()
    );
    let k = knowngood::load(&c, T0).unwrap();
    assert_eq!(k.networks(), ["10.10.0.0/16"]);

    let mut ssh = ev("ndr.ssh", "sensor", "ssh", T0);
    ssh.src_ip = Some("10.20.0.10".into());
    ssh.dst_ip = Some("10.30.0.5".into());
    ssh.fields.insert("destination.port".into(), "2222".into());
    ssh.fields.insert("network.transport".into(), "tcp".into());
    k.tag(&mut ssh);
    assert_eq!(ssh.tags, ["known-good:service"]);
    let mut other = ssh.clone();
    other.tags.clear();
    other.src_ip = Some("10.20.0.11".into());
    k.tag(&mut other);
    assert!(
        other.tags.is_empty(),
        "another source is not the expected service"
    );

    let mut e = ev("dns", "backup-1", "q", T0);
    e.user = Some("SVC-Backup".into());
    e.src_ip = Some("10.10.4.4".into());
    e.fields
        .insert("dns.question.name".into(), "cdn.updates.example".into());
    e.fields
        .insert("process.executable".into(), "/usr/lib/openssh/sshd".into());
    k.tag(&mut e);
    for t in ["host", "ip", "domain", "process", "user"] {
        assert!(
            e.tags.contains(&format!("known-good:{t}")),
            "{t}: {:?}",
            e.tags
        );
    }
    // in_list conditions read the same lists.
    let m = crate::cond::CompiledMatch::compile(&cond("src_ip", Op::InList, "ip")).unwrap();
    assert!(m.matches(&e, &k));
    assert!(!m.matches(&e, &KnownGood::default()));

    // Expired entries stop counting; removal works.
    let tmp = knowngood::add(
        &c,
        ListKind::Host,
        "temp",
        "",
        Some(T0 + Duration::hours(1)),
        "admin",
        T0,
    )
    .unwrap();
    assert!(
        knowngood::load(&c, T0)
            .unwrap()
            .contains(ListKind::Host, "host", "temp")
    );
    assert!(
        !knowngood::load(&c, T0 + Duration::hours(2))
            .unwrap()
            .contains(ListKind::Host, "host", "temp")
    );
    knowngood::remove(&c, tmp.id).unwrap();
    assert!(knowngood::get(&c, tmp.id).unwrap().is_none());
}

// --- suppression and throttling ----------------------------------------------------

fn alert(rule: &str, ents: &[(EntityKind, &str)], t: OffsetDateTime) -> Alert {
    Alert {
        id: Uuid::now_v7(),
        time: t,
        rule_id: rule.into(),
        title: format!("{rule} fired"),
        severity: Severity::Medium,
        risk: 20,
        techniques: vec![Technique {
            id: "T1046".into(),
            tactic: "discovery".into(),
        }],
        entities: ents.iter().map(|(k, v)| Entity::new(*k, v)).collect(),
        event_ids: vec![],
        summary: "s".into(),
        server_name: None,
        incident_id: None,
    }
}

fn sup(id: &str, rule: &str, conditions: Vec<Condition>) -> Suppression {
    Suppression {
        id: id.into(),
        name: id.into(),
        rule: rule.into(),
        tag: String::new(),
        conditions,
        reason: "expected".into(),
        author: "analyst".into(),
        created: T0,
        expires: None,
        enabled: true,
        origin: suppress::Origin::Manual,
        evidence: None,
    }
}

fn no_events(_: &[Uuid]) -> Vec<Event> {
    Vec::new()
}

#[test]
fn suppressions_match_by_rule_or_tag_and_entity() {
    let s = AlertScreen::new();
    let mut by_tag = sup("t", "", vec![Condition::new("host", Op::Eq, "scanner")]);
    by_tag.tag = "T1046".into();
    let mut expired = sup(
        "x",
        "ndr-port-scan",
        vec![Condition::new("host", Op::Eq, "old")],
    );
    expired.expires = Some(T0 - Duration::hours(1));
    assert!(
        s.set_suppressions(vec![
            sup(
                "ssh",
                "ndr-ssh-*",
                vec![Condition::new("ip", Op::Cidr, "10.0.20.0/24")]
            ),
            by_tag,
            expired,
        ])
        .is_empty()
    );
    let k = kg();
    let hit = alert(
        "ndr-ssh-nonstandard-port",
        &[(EntityKind::Ip, "10.0.20.10")],
        T0,
    );
    assert_eq!(
        s.suppressed_by(&hit, &no_events, &k, T0).as_deref(),
        Some("ssh")
    );
    let miss = alert(
        "ndr-ssh-nonstandard-port",
        &[(EntityKind::Ip, "10.0.30.10")],
        T0,
    );
    assert_eq!(s.suppressed_by(&miss, &no_events, &k, T0), None);
    let tag = alert("anything", &[(EntityKind::Host, "Scanner")], T0);
    assert_eq!(
        s.suppressed_by(&tag, &no_events, &k, T0).as_deref(),
        Some("t")
    );
    let old = alert("ndr-port-scan", &[(EntityKind::Host, "old")], T0);
    assert_eq!(s.suppressed_by(&old, &no_events, &k, T0), None);
}

#[test]
fn suppressions_can_test_fields_of_the_triggering_events() {
    let s = AlertScreen::new();
    s.set_suppressions(vec![sup(
        "port",
        "r",
        vec![Condition::new("destination.port", Op::Eq, "2222")],
    )]);
    let mut e = ev("ndr.ssh", "s", "m", T0);
    e.fields.insert("destination.port".into(), "2222".into());
    let id = e.id;
    let events = move |ids: &[Uuid]| -> Vec<Event> {
        if ids.contains(&id) {
            vec![e.clone()]
        } else {
            vec![]
        }
    };
    let mut a = alert("r", &[], T0);
    a.event_ids = vec![id];
    assert_eq!(
        s.suppressed_by(&a, &events, &kg(), T0).as_deref(),
        Some("port")
    );
    a.event_ids = vec![Uuid::now_v7()];
    assert_eq!(s.suppressed_by(&a, &events, &kg(), T0), None);
}

#[test]
fn a_suppression_needs_a_scope_and_a_condition() {
    let c = db();
    let mut s = sup("a", "", vec![Condition::new("host", Op::Eq, "x")]);
    assert!(
        suppress::put(&c, &s, T0)
            .unwrap_err()
            .to_string()
            .contains("scoped")
    );
    s.rule = "r".into();
    s.conditions.clear();
    assert!(
        suppress::put(&c, &s, T0)
            .unwrap_err()
            .to_string()
            .contains("condition")
    );
    s.conditions.push(Condition::new("host", Op::Eq, "x"));
    suppress::put(&c, &s, T0).unwrap();
    assert_eq!(suppress::list(&c).unwrap(), vec![s]);
    suppress::delete(&c, "a").unwrap();
    assert!(suppress::list(&c).unwrap().is_empty());
}

#[test]
fn suppressed_alerts_are_kept_flagged_and_out_of_the_case_tables() {
    let c = db();
    let a = alert("r", &[(EntityKind::Host, "h")], T0);
    assert!(suppress::store_suppressed(&c, &a, "s1").unwrap());
    assert!(
        !suppress::store_suppressed(&c, &a, "s1").unwrap(),
        "a replay is ignored"
    );
    assert!(suppress::is_suppressed(&c, a.id).unwrap());
    let range = TimeRange {
        from: T0 - Duration::hours(1),
        to: T0 + Duration::hours(1),
    };
    let got = suppress::list_suppressed(&c, Some("r"), None, range, 10).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["suppressed"], true);
    assert_eq!(got[0]["status"], "suppressed");
    assert_eq!(got[0]["suppression_id"], "s1");
    assert_eq!(got[0]["id"], a.id.to_string());
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM case_alerts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        suppress::suppressed_counts(&c, T0 - Duration::hours(1)).unwrap(),
        [("s1".into(), 1)]
    );
}

#[test]
fn suppression_dry_run_reads_the_alert_queue() {
    let c = db();
    for i in 0..4 {
        let host = if i < 3 { "scanner" } else { "other" };
        secops_case::ingest_alert(
            &c,
            &alert(
                "ndr-port-scan",
                &[(EntityKind::Host, host)],
                T0 + Duration::minutes(i),
            ),
            T0,
        )
        .unwrap();
    }
    secops_case::ingest_alert(
        &c,
        &alert("other-rule", &[(EntityKind::Host, "scanner")], T0),
        T0,
    )
    .unwrap();
    let s = sup(
        "s",
        "ndr-port-scan",
        vec![Condition::new("host", Op::Eq, "scanner")],
    );
    let range = TimeRange {
        from: T0 - Duration::hours(1),
        to: T0 + Duration::hours(1),
    };
    let d = suppress::dry_run(&c, &s, &no_events, &kg(), range, 1000).unwrap();
    assert_eq!((d.scanned, d.in_scope, d.matched), (5, 4, 3));
    assert_eq!(d.samples.len(), 3);
}

#[test]
fn throttling_allows_one_open_alert_per_rule_and_entity_per_window() {
    let c = db();
    let s = AlertScreen::new();
    s.set_throttles(vec![suppress::Throttle {
        rule_id: "ndr-beacon".into(),
        window_secs: 3600,
        reason: "r".into(),
        author: "admin".into(),
        created: T0,
    }]);
    assert_eq!(s.throttle_secs("ndr-beacon", 0), 3600);
    assert_eq!(s.throttle_secs("other", 0), 0);
    assert_eq!(s.throttle_secs("other", 600), 600);
    let open = |_: Uuid| true;
    let ents = [(EntityKind::Ip, "10.0.0.5"), (EntityKind::Ip, "10.0.0.9")];
    let first = alert("ndr-beacon", &ents, T0);
    assert!(
        suppress::throttle_repeat(&c, &first, 3600, &open, T0)
            .unwrap()
            .is_none()
    );
    let inc = Uuid::now_v7();
    suppress::throttle_start(&c, &first, inc, 3600, T0).unwrap();
    // The same entities in another order are the same key.
    let rev = [ents[1], ents[0]];
    for i in 1..=4 {
        let again = alert("ndr-beacon", &rev, T0 + Duration::minutes(i * 10));
        let r = suppress::throttle_repeat(&c, &again, 3600, &open, T0 + Duration::minutes(i * 10))
            .unwrap();
        assert_eq!(r, Some((first.id, 1 + i as u64)));
    }
    let w = suppress::throttle_windows(&c, T0, 10).unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].count, 5);
    assert_eq!(w[0].last, T0 + Duration::minutes(40));
    // Another entity is not throttled.
    let other = alert("ndr-beacon", &[(EntityKind::Ip, "10.0.0.6")], T0);
    assert!(
        suppress::throttle_repeat(&c, &other, 3600, &open, T0)
            .unwrap()
            .is_none()
    );
    // After the window, or once the incident is closed, a new alert is raised.
    let later = alert("ndr-beacon", &ents, T0 + Duration::minutes(61));
    assert!(
        suppress::throttle_repeat(&c, &later, 3600, &open, T0 + Duration::minutes(61))
            .unwrap()
            .is_none()
    );
    let closed = |_: Uuid| false;
    let soon = alert("ndr-beacon", &ents, T0 + Duration::minutes(5));
    assert!(
        suppress::throttle_repeat(&c, &soon, 3600, &closed, T0 + Duration::minutes(5))
            .unwrap()
            .is_none()
    );
    assert!(
        suppress::throttle_repeat(&c, &soon, 0, &open, T0)
            .unwrap()
            .is_none(),
        "0 is off"
    );
}

#[test]
fn throttle_settings_are_checked() {
    let c = db();
    let mut t = suppress::Throttle {
        rule_id: "*".into(),
        window_secs: 30,
        reason: "r".into(),
        author: "a".into(),
        created: T0,
    };
    assert!(suppress::put_throttle(&c, &t).is_err());
    t.window_secs = 600;
    suppress::put_throttle(&c, &t).unwrap();
    t.rule_id = "bad rule".into();
    assert!(suppress::put_throttle(&c, &t).is_err());
    assert_eq!(suppress::list_throttles(&c).unwrap().len(), 1);
    suppress::delete_throttle(&c, "*").unwrap();
    assert!(suppress::delete_throttle(&c, "*").is_err());
}

// --- insight ---------------------------------------------------------------------

#[test]
fn the_report_ranks_volume_and_alerts_and_suggests_suppressions() {
    let c = db();
    let vol = Volume::default();
    let mut evs: Vec<Event> = (0..80)
        .map(|_| ev("ndr.arp", "sensor-1", "who-has", T0))
        .collect();
    evs.extend((0..20).map(|_| ev("syslog", "h2", "m", T0)));
    vol.observe(&evs[..50], T0);
    vol.flush(&c).unwrap();
    vol.observe(&evs[50..], T0);
    vol.observe(&[ev("alert", "h2", "a", T0)], T0);

    // Three false-positive incidents for one rule and host, one true one.
    for i in 0..4 {
        let a = alert(
            "noisy",
            &[(EntityKind::Host, "build-1")],
            T0 + Duration::minutes(i),
        );
        let out = secops_case::ingest_alert(&c, &a, T0 + Duration::minutes(i)).unwrap();
        let status = if i < 3 {
            "closed_false_positive"
        } else {
            "closed_true_positive"
        };
        c.execute(
            "UPDATE case_incidents SET status = ?1, closed = ?2 WHERE id = ?3",
            rusqlite::params![
                status,
                crate::case_ts(T0),
                out.incident.incident.id.to_string()
            ],
        )
        .unwrap();
    }
    secops_case::ingest_alert(
        &c,
        &alert("quiet", &[(EntityKind::Host, "sensor-1")], T0),
        T0,
    )
    .unwrap();
    suppress::store_suppressed(&c, &alert("noisy", &[(EntityKind::Host, "x")], T0), "s").unwrap();

    let range = TimeRange {
        from: T0 - Duration::hours(24),
        to: T0 + Duration::hours(1),
    };
    let inp = ReportInput {
        window: "24h",
        range,
        volume: &vol,
        filtered_dropped: 7,
        filtered_aggregated: 3,
        suppressions: &[],
        limit: 10,
        min_false_positives: 3,
    };
    let r = insight::report(&c, &inp).unwrap();
    assert_eq!(r.totals.events, 101);
    assert_eq!(r.totals.alerts, 5);
    assert_eq!(r.totals.suppressed, 1);
    assert_eq!(r.totals.filtered_dropped, 7);
    assert_eq!(r.kinds[0].value, "ndr.arp");
    assert_eq!(r.kinds[0].events, 80);
    assert!((r.kinds[0].share - 0.7921).abs() < 0.001);
    assert!(!r.kinds[0].protected);
    assert_eq!(
        r.kinds[0].filter["match"]["conditions"][0]["value"],
        "ndr.arp"
    );
    let alert_kind = r.kinds.iter().find(|k| k.value == "alert").unwrap();
    assert!(alert_kind.protected);
    assert!(
        alert_kind.filter.is_null(),
        "no filter is offered for alerts"
    );
    let s1 = r.hosts.iter().find(|h| h.value == "sensor-1").unwrap();
    assert_eq!(s1.alerts, Some(1));
    assert_eq!(r.rules[0].rule_id, "noisy");
    assert_eq!(r.rules[0].alerts, 4);
    assert_eq!(r.rules[0].suppressed, 1);
    assert_eq!(r.rules[0].top_entity.as_deref(), Some("host:build-1"));
    assert!((r.rules[0].share - 0.8).abs() < 1e-9);
    assert_eq!(r.suggestions.len(), 1);
    let s = &r.suggestions[0];
    assert_eq!(
        (s.rule_id.as_str(), s.entity.as_str(), s.incidents),
        ("noisy", "host:build-1", 3)
    );
    assert_eq!(s.suppression["rule"], "noisy");
    assert_eq!(s.suppression["conditions"][0]["field"], "host");

    // A suppression already covering it removes the suggestion.
    let covering = [sup(
        "c",
        "noisy",
        vec![Condition::new("host", Op::Eq, "build-1")],
    )];
    let r = insight::report(
        &c,
        &ReportInput {
            suppressions: &covering,
            ..inp
        },
    )
    .unwrap();
    assert!(r.suggestions.is_empty());
}
