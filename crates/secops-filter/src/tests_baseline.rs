use crate::baseline::{
    self, BaselineConfig, Facts, Mode, Scope, Status, blocked, rule_eligibility, summary_pattern,
};
use crate::case_ts;
use crate::knowngood::KnownGood;
use crate::suppress::{self, AlertScreen, Origin};
use rusqlite::{Connection, params};
use secops_core::{Alert, Entity, EntityKind, Event, Severity};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const T0: OffsetDateTime = datetime!(2026-12-10 00:30 UTC);

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    secops_case::init(&c).unwrap();
    crate::init(&c).unwrap();
    c
}

#[derive(Default)]
struct Fake {
    intel_on: bool,
    intel: HashSet<String>,
    deception: HashSet<String>,
    contained: HashSet<String>,
    geo_on: bool,
    geo_bad: HashSet<String>,
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback(),
    }
}

impl Facts for Fake {
    fn intel_active(&self) -> bool {
        self.intel_on
    }
    fn intel(&self, e: &Entity) -> Option<String> {
        self.intel
            .contains(&e.to_string())
            .then(|| format!("{e} matches an active indicator"))
    }
    fn deception(&self, e: &Entity) -> Option<String> {
        self.deception
            .contains(&e.to_string())
            .then(|| format!("{e} touched a decoy"))
    }
    fn contained(&self, e: &Entity, _since: OffsetDateTime) -> Option<String> {
        self.contained
            .contains(&e.to_string())
            .then(|| format!("{e} was contained"))
    }
    fn is_internal(&self, ip: IpAddr) -> bool {
        private(ip)
    }
    fn geo_active(&self) -> bool {
        self.geo_on
    }
    fn geo(&self, ip: IpAddr) -> Option<String> {
        self.geo_bad
            .contains(&ip.to_string())
            .then(|| format!("{ip} is in a denied country"))
    }
}

fn clean() -> Fake {
    Fake {
        intel_on: true,
        geo_on: true,
        ..Fake::default()
    }
}

fn ssh_alert(src: &str, dst: &str, t: OffsetDateTime) -> (Alert, Vec<Event>) {
    let mut e = Event::new("sensor", "sensor-1", "ssh");
    e.kind = "ndr.ssh".into();
    e.time = t;
    e.src_ip = Some(src.into());
    e.dst_ip = Some(dst.into());
    e.fields.insert("destination.port".into(), "2222".into());
    e.fields.insert("network.transport".into(), "tcp".into());
    let a = Alert {
        id: Uuid::now_v7(),
        time: t,
        rule_id: "ndr-ssh-nonstandard-port".into(),
        title: "SSH on a non-standard port".into(),
        severity: Severity::Low,
        risk: 10,
        techniques: vec![],
        entities: e.entities(),
        event_ids: vec![e.id],
        summary: format!("SSH on a non-standard port: ssh {}", t.unix_timestamp()),
        server_name: None,
        incident_id: None,
    };
    (a, vec![e])
}

/// One alert an hour for `hours` hours from `start`, through observe.
fn feed(c: &Connection, src: &str, dst: &str, start: OffsetDateTime, hours: i64) -> String {
    let mut id = String::new();
    for h in 0..hours {
        let t = start + Duration::hours(h);
        let (a, evs) = ssh_alert(src, dst, t);
        let scope = Scope::of(&a, &evs);
        let internal = scope.internal(&private);
        id = baseline::observe(c, &a, &scope, internal, false, t)
            .unwrap()
            .unwrap();
    }
    id
}

fn cfg() -> BaselineConfig {
    BaselineConfig::default()
}

/// Puts an alert in the case queue (and so in an incident) at `t`.
fn queue(
    c: &Connection,
    rule: &str,
    sev: Severity,
    ents: &[(EntityKind, &str)],
    t: OffsetDateTime,
) -> Uuid {
    let a = Alert {
        id: Uuid::now_v7(),
        time: t,
        rule_id: rule.into(),
        title: rule.into(),
        severity: sev,
        risk: 10,
        techniques: vec![],
        entities: ents.iter().map(|(k, v)| Entity::new(*k, v)).collect(),
        event_ids: vec![],
        summary: rule.into(),
        server_name: None,
        incident_id: None,
    };
    secops_case::ingest_alert(c, &a, t)
        .unwrap()
        .incident
        .incident
        .id
}

#[test]
fn scopes_are_exact_and_their_conditions_hold_only_for_them() {
    let (a, evs) = ssh_alert("10.40.0.9", "10.40.0.5", T0);
    let s = Scope::of(&a, &evs);
    assert_eq!(
        s.entities,
        ["host:sensor-1", "ip:10.40.0.5", "ip:10.40.0.9"]
    );
    assert_eq!(s.port.as_deref(), Some("2222"));
    assert_eq!(s.proto.as_deref(), Some("tcp"));
    assert!(s.summary.is_none(), "network rules scope by port, not text");
    assert!(s.internal(&private));
    // The same pair seen later is the same group; another port is not.
    let (later, later_evs) = ssh_alert("10.40.0.9", "10.40.0.5", T0 + Duration::hours(5));
    let id = baseline::group_id(&s.key());
    assert!(id.starts_with("bl-") && id.len() == 19, "{id}");
    assert_eq!(baseline::group_id(&Scope::of(&later, &later_evs).key()), id);
    let mut other_evs = later_evs.clone();
    other_evs[0]
        .fields
        .insert("destination.port".into(), "2200".into());
    assert_ne!(baseline::group_id(&Scope::of(&later, &other_evs).key()), id);

    // Installed as a suppression, it holds for the same pair and port with
    // the events at hand, and for nothing wider.
    let sup = crate::suppress::Suppression {
        id: "bl-x".into(),
        name: "x".into(),
        rule: s.rule_id.clone(),
        tag: String::new(),
        conditions: s.conditions(),
        reason: "r".into(),
        author: "baseline".into(),
        created: T0,
        expires: None,
        enabled: true,
        origin: Origin::Baseline,
        evidence: None,
    };
    sup.validate().unwrap();
    let screen = AlertScreen::new();
    assert!(screen.set_suppressions(vec![sup]).is_empty());
    let kg = KnownGood::default();
    let by_id = |evs: Vec<Event>| {
        move |ids: &[Uuid]| {
            evs.iter()
                .filter(|e| ids.contains(&e.id))
                .cloned()
                .collect::<Vec<_>>()
        }
    };
    let (a2, evs2) = ssh_alert("10.40.0.9", "10.40.0.5", T0 + Duration::hours(3));
    assert_eq!(
        screen
            .suppressed_by(&a2, &by_id(evs2.clone()), &kg, T0)
            .as_deref(),
        Some("bl-x")
    );
    // Another port, an extra entity, or another destination is not covered.
    let mut other_port = evs2.clone();
    other_port[0]
        .fields
        .insert("destination.port".into(), "2200".into());
    assert!(
        screen
            .suppressed_by(&a2, &by_id(other_port), &kg, T0)
            .is_none()
    );
    let mut wider = a2.clone();
    wider.entities.push(Entity::new(EntityKind::User, "bob"));
    assert!(
        screen
            .suppressed_by(&wider, &by_id(evs2), &kg, T0)
            .is_none()
    );
    let (a3, evs3) = ssh_alert("10.40.0.9", "10.40.0.6", T0);
    assert!(screen.suppressed_by(&a3, &by_id(evs3), &kg, T0).is_none());
}

#[test]
fn summaries_generalize_numbers_only() {
    let p = summary_pattern("New listening service: Listening on port 8080 (pid 42).");
    let re = regex::Regex::new(&p).unwrap();
    assert!(re.is_match("New listening service: Listening on port 9090 (pid 7)."));
    assert!(!re.is_match("New listening service: Listening on port 9090 (pid 7). extra"));
    assert!(!re.is_match("New listening service: Listening on socket 9090 (pid 7)."));
    let (mut a, _) = ssh_alert("10.0.0.1", "10.0.0.2", T0);
    a.rule_id = "new-listening-service".into();
    let s = Scope::of(&a, &[]);
    assert!(s.port.is_none() && s.summary.is_some());
}

#[test]
fn eligibility_has_defaults_overrides_and_a_hard_block() {
    let c = db();
    let cfg = cfg();
    for r in [
        "intel.retrohunt",
        "intel.hunt.7",
        "ioc-ip-contact",
        "dns-ioc-domain",
        "deception-decoy-service-touched",
        "integrity-break",
        "audit-log-cleared",
        "containment:block",
        "contain.request",
        "edr-isolation-applied",
        "patching-kev",
        "edr-kev-vulnerable-package",
        "crown-login-new-address",
        "forge-admin-change",
        "vault-broker-off-hours",
        "rba.threshold",
        baseline::REVOKED_RULE,
    ] {
        assert!(blocked(r).is_some(), "{r} must be blocked");
        assert!(
            baseline::set_rule(&c, r, Some(true), "admin", T0).is_err(),
            "{r} cannot be opted in"
        );
    }
    let none = HashMap::new();
    for r in [
        "ndr.beacon",
        "ndr-ssh-nonstandard-port",
        "new-listening-service",
        "ueba.rare-process",
        "ndr-dns-new-domain-entropy",
    ] {
        let e = rule_eligibility(r, &cfg, &none);
        assert!(e.eligible && e.source == "default" && !e.opted_in, "{r}");
    }
    let e = rule_eligibility("sigma-0a1b", &cfg, &none);
    assert!(!e.eligible);
    baseline::set_rule(&c, "sigma-0a1b", Some(true), "admin", T0).unwrap();
    baseline::set_rule(&c, "ndr.beacon", Some(false), "admin", T0).unwrap();
    let o = baseline::rule_overrides(&c).unwrap();
    assert!(rule_eligibility("sigma-0a1b", &cfg, &o).opted_in);
    assert!(!rule_eligibility("ndr.beacon", &cfg, &o).eligible);
    baseline::set_rule(&c, "ndr.beacon", None, "admin", T0).unwrap();
    assert!(rule_eligibility("ndr.beacon", &cfg, &baseline::rule_overrides(&c).unwrap()).eligible);
}

#[test]
fn a_steady_internal_group_becomes_an_entry_and_an_unsteady_one_does_not() {
    let c = db();
    let steady = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let short = feed(&c, "10.40.0.9", "10.40.0.7", T0, 10);
    let now = T0 + Duration::hours(30);
    let rep = baseline::run(&c, &cfg(), &clean(), now).unwrap();
    assert_eq!(rep.activated, std::slice::from_ref(&steady));
    let g = baseline::get(&c, &steady).unwrap().unwrap();
    assert_eq!(g.status, Status::Active);
    assert!(g.internal);
    assert_eq!(g.evidence.hours, 30);
    assert_eq!(g.evidence.days, 2);
    assert_eq!(g.expires, Some(now + Duration::days(90)));
    let s = suppress::get(&c, &steady).unwrap().unwrap();
    assert_eq!(s.origin, Origin::Baseline);
    assert_eq!(s.author, baseline::AUTHOR);
    assert_eq!(s.rule, "ndr-ssh-nonstandard-port");
    assert_eq!(s.expires, Some(now + Duration::days(90)));
    assert_eq!(s.evidence.as_ref().unwrap()["hours"], 30);
    let fields: Vec<&str> = s.conditions.iter().map(|c| c.field.as_str()).collect();
    assert_eq!(
        fields,
        ["entities", "destination.port", "network.transport"]
    );

    let g = baseline::get(&c, &short).unwrap().unwrap();
    assert_eq!(g.status, Status::Learning);
    assert!(g.note.contains("10 of 24 hours"), "{}", g.note);
}

#[test]
fn a_public_group_waits_for_an_admin_and_the_guard_runs_again_on_approval() {
    let c = db();
    let id = feed(&c, "10.40.0.9", "198.51.100.20", T0, 30);
    let now = T0 + Duration::hours(30);
    let rep = baseline::run(&c, &cfg(), &clean(), now).unwrap();
    assert_eq!(rep.proposed, std::slice::from_ref(&id));
    let g = baseline::get(&c, &id).unwrap().unwrap();
    assert_eq!(g.status, Status::Proposed);
    assert!(!g.internal);
    assert!(suppress::get(&c, &id).unwrap().is_none());

    // With public_mode = auto it would have been made.
    let auto = BaselineConfig {
        public_mode: Mode::Auto,
        ..cfg()
    };
    assert_eq!(auto.mode_for(false), Mode::Auto);
    assert_eq!(
        BaselineConfig {
            mode: Mode::Propose,
            ..auto.clone()
        }
        .mode_for(false),
        Mode::Propose
    );

    // The address turns up in intel before the admin approves: refused.
    let mut f = clean();
    f.intel.insert("ip:198.51.100.20".into());
    assert!(baseline::approve(&c, &cfg(), &f, &id, "admin", now).is_err());
    assert_eq!(
        baseline::get(&c, &id).unwrap().unwrap().status,
        Status::Refused
    );

    // Clean again, the next run proposes it; approval makes the entry, 30 days.
    baseline::run(&c, &cfg(), &clean(), now + Duration::hours(1)).unwrap();
    let g =
        baseline::approve(&c, &cfg(), &clean(), &id, "admin", now + Duration::hours(1)).unwrap();
    assert_eq!(g.status, Status::Active);
    assert_eq!(g.approved_by.as_deref(), Some("admin"));
    assert_eq!(
        g.expires,
        Some(now + Duration::hours(1) + Duration::days(30))
    );
    assert_eq!(suppress::get(&c, &id).unwrap().unwrap().author, "admin");
}

#[test]
fn the_guard_refuses_each_kind_of_known_bad_entity() {
    let src = "10.40.0.9";
    let dst = "203.0.113.50";
    let now = T0 + Duration::hours(30);
    let since = now - Duration::days(14);
    let scope = || {
        let (a, evs) = ssh_alert(src, dst, T0);
        Scope::of(&a, &evs)
    };

    // Clean: passes, and says nothing is missing.
    let c = db();
    let r = baseline::guard(&c, &scope(), &clean(), since, now).unwrap();
    assert!(r.passed, "{:?}", r.reasons);
    assert!(r.warnings.is_empty());

    // Feeds off: still passes on the other checks, with a warning.
    let off = Fake {
        geo_on: true,
        ..Fake::default()
    };
    let r = baseline::guard(&c, &scope(), &off, since, now).unwrap();
    assert!(r.passed);
    assert!(r.warnings[0].contains("intel screening is inactive"));

    // External facts, one at a time.
    type Set = fn(&mut Fake);
    let cases: [(&str, Set); 4] = [
        ("indicator", |f| {
            f.intel.insert("ip:203.0.113.50".into());
        }),
        ("decoy", |f| {
            f.deception.insert("ip:10.40.0.9".into());
        }),
        ("contained", |f| {
            f.contained.insert("ip:10.40.0.9".into());
        }),
        ("denied country", |f| {
            f.geo_bad.insert("203.0.113.50".into());
        }),
    ];
    for (want, set) in cases {
        let mut f = clean();
        set(&mut f);
        let r = baseline::guard(&c, &scope(), &f, since, now).unwrap();
        assert!(!r.passed, "{want}");
        assert!(
            r.reasons.iter().any(|x| x.contains(want)),
            "{want}: {:?}",
            r.reasons
        );
    }

    // Alerts and incidents in secops-case's tables.
    let c = db();
    queue(
        &c,
        "intel.retrohunt",
        Severity::Medium,
        &[(EntityKind::Ip, dst)],
        now - Duration::days(2),
    );
    let r = baseline::guard(&c, &scope(), &clean(), since, now).unwrap();
    assert!(
        r.reasons.iter().any(|x| x.contains("intel.retrohunt")),
        "{:?}",
        r.reasons
    );
    // Outside the lookback window it no longer counts.
    let r = baseline::guard(&c, &scope(), &clean(), now - Duration::days(1), now).unwrap();
    assert!(r.passed, "{:?}", r.reasons);

    let c = db();
    queue(
        &c,
        "ssh-brute-force",
        Severity::High,
        &[(EntityKind::Ip, src)],
        now - Duration::days(1),
    );
    let r = baseline::guard(&c, &scope(), &clean(), since, now).unwrap();
    assert!(
        r.reasons
            .iter()
            .any(|x| x.contains("high alert ssh-brute-force")),
        "{:?}",
        r.reasons
    );

    // A risk total alone neither counts as a high alert nor makes its
    // incident count as high.
    let c = db();
    queue(
        &c,
        "rba.threshold",
        Severity::High,
        &[(EntityKind::Ip, src)],
        now - Duration::days(1),
    );
    let r = baseline::guard(&c, &scope(), &clean(), since, now).unwrap();
    assert!(r.passed, "{:?}", r.reasons);

    // An incident closed as a true positive.
    let c = db();
    let inc = queue(
        &c,
        "port-scan",
        Severity::Medium,
        &[(EntityKind::Ip, src)],
        now - Duration::days(40),
    );
    c.execute(
        "UPDATE case_incidents SET status = 'closed_true_positive', closed = ?1 WHERE id = ?2",
        params![case_ts(now - Duration::days(39)), inc.to_string()],
    )
    .unwrap();
    let r = baseline::guard(&c, &scope(), &clean(), since, now).unwrap();
    assert!(
        r.reasons.iter().any(|x| x.contains("true positive")),
        "{:?}",
        r.reasons
    );

    // An incident an analyst raised to high by hand.
    let c = db();
    let inc = queue(
        &c,
        "port-scan",
        Severity::Medium,
        &[(EntityKind::Ip, dst)],
        now - Duration::days(40),
    );
    c.execute(
        "UPDATE case_incidents SET severity = 'high' WHERE id = ?1",
        [inc.to_string()],
    )
    .unwrap();
    let r = baseline::guard(&c, &scope(), &clean(), since, now).unwrap();
    assert!(
        r.reasons.iter().any(|x| x.contains("open at high")),
        "{:?}",
        r.reasons
    );
}

#[test]
fn a_failing_guard_revokes_an_active_entry_and_reports_what_it_held() {
    let c = db();
    let id = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let now = T0 + Duration::hours(30);
    assert!(!baseline::has_active(&c).unwrap());
    baseline::run(&c, &cfg(), &clean(), now).unwrap();
    assert!(baseline::has_active(&c).unwrap());
    assert_eq!(
        baseline::get(&c, &id).unwrap().unwrap().status,
        Status::Active
    );
    // Three alerts held back by it.
    for i in 0..3 {
        let (a, _) = ssh_alert("10.40.0.9", "10.40.0.5", now + Duration::minutes(i));
        suppress::store_suppressed(&c, &a, &id).unwrap();
    }
    // Clean checks keep it.
    assert!(
        baseline::check_active(&c, &cfg(), &clean(), now + Duration::minutes(1))
            .unwrap()
            .is_empty()
    );

    // Containment of the source: revoked at once.
    let mut f = clean();
    f.contained.insert("ip:10.40.0.9".into());
    let later = now + Duration::minutes(5);
    let revs = baseline::check_active(&c, &cfg(), &f, later).unwrap();
    assert!(!baseline::has_active(&c).unwrap());
    assert_eq!(revs.len(), 1);
    let r = &revs[0];
    assert_eq!(r.group.id, id);
    assert!(r.reason.contains("was contained"), "{}", r.reason);
    assert_eq!(r.lifetime.count, 3);
    assert_eq!(
        r.since_clean.count, 2,
        "two alerts from the last clean check on"
    );
    assert_eq!(r.lifetime.samples.len(), 3);
    let g = baseline::get(&c, &id).unwrap().unwrap();
    assert_eq!(g.status, Status::Revoked);
    assert_eq!(g.revoked, Some(later));
    assert!(suppress::get(&c, &id).unwrap().is_none());
    let alert = r.alert(later);
    assert_eq!(alert.rule_id, baseline::REVOKED_RULE);
    assert_eq!(alert.severity, Severity::High);
    assert!(
        alert
            .entities
            .contains(&Entity::new(EntityKind::Ip, "10.40.0.9"))
    );
    assert!(
        alert.summary.contains(&id) && alert.summary.contains("suppressed 3 alerts"),
        "{}",
        alert.summary
    );

    // A revoked group is not learned again, even when the guard is clean.
    feed(&c, "10.40.0.9", "10.40.0.5", later, 30);
    let rep = baseline::run(&c, &cfg(), &clean(), later + Duration::hours(30)).unwrap();
    assert!(rep.activated.is_empty());
    assert_eq!(
        baseline::get(&c, &id).unwrap().unwrap().status,
        Status::Revoked
    );
    // Forgotten, it learns from scratch.
    baseline::forget(&c, &id).unwrap();
    assert!(baseline::get(&c, &id).unwrap().is_none());
}

#[test]
fn an_entry_whose_suppression_was_removed_by_hand_is_revoked() {
    let c = db();
    let id = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let now = T0 + Duration::hours(30);
    baseline::run(&c, &cfg(), &clean(), now).unwrap();
    suppress::delete(&c, &id).unwrap();
    let revs = baseline::check_active(&c, &cfg(), &clean(), now).unwrap();
    assert_eq!(revs.len(), 1);
    assert!(revs[0].reason.contains("removed outside"));
}

#[test]
fn escalation_high_severity_and_caps_hold_groups_back() {
    // An incident of the group that was escalated refuses it.
    let c = db();
    let id = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let inc = queue(
        &c,
        "ndr-ssh-nonstandard-port",
        Severity::Low,
        &[(EntityKind::Host, "sensor-1")],
        T0,
    );
    baseline::link_incident(&c, &id, inc).unwrap();
    c.execute(
        "UPDATE case_incidents SET status = 'active' WHERE id = ?1",
        [inc.to_string()],
    )
    .unwrap();
    let rep = baseline::run(&c, &cfg(), &clean(), T0 + Duration::hours(30)).unwrap();
    assert_eq!(rep.refused, std::slice::from_ref(&id));
    assert!(
        baseline::get(&c, &id)
            .unwrap()
            .unwrap()
            .note
            .contains("escalated")
    );

    // A high alert of the group keeps it learning unless the rule is opted in.
    let c = db();
    let id = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let (mut a, evs) = ssh_alert("10.40.0.9", "10.40.0.5", T0 + Duration::hours(5));
    a.severity = Severity::High;
    let scope = Scope::of(&a, &evs);
    baseline::observe(&c, &a, &scope, true, false, a.time).unwrap();
    let now = T0 + Duration::hours(30);
    baseline::run(&c, &cfg(), &clean(), now).unwrap();
    let g = baseline::get(&c, &id).unwrap().unwrap();
    assert_eq!(g.status, Status::Learning);
    assert!(g.note.contains("opts the rule in"), "{}", g.note);
    baseline::set_rule(&c, "ndr-ssh-nonstandard-port", Some(true), "admin", now).unwrap();
    let rep = baseline::run(&c, &cfg(), &clean(), now).unwrap();
    assert_eq!(rep.activated, [id]);

    // Per-rule cap: the second steady group waits for an admin.
    let c = db();
    let one = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let two = feed(&c, "10.40.0.8", "10.40.0.5", T0, 30);
    let capped = BaselineConfig {
        max_per_rule: 1,
        ..cfg()
    };
    let rep = baseline::run(&c, &capped, &clean(), T0 + Duration::hours(30)).unwrap();
    assert_eq!(rep.activated.len(), 1);
    assert_eq!(rep.proposed.len(), 1);
    let waiting = if rep.activated[0] == one { &two } else { &one };
    assert!(
        baseline::get(&c, waiting)
            .unwrap()
            .unwrap()
            .note
            .contains("max_per_rule")
    );
}

#[test]
fn entries_renew_while_seen_and_expire_when_not() {
    let c = db();
    let id = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let now = T0 + Duration::hours(30);
    baseline::run(&c, &cfg(), &clean(), now).unwrap();
    // Seen two days later: renewed from then.
    feed(&c, "10.40.0.9", "10.40.0.5", now + Duration::days(2), 1);
    let then = now + Duration::days(2) + Duration::hours(1);
    let rep = baseline::run(&c, &cfg(), &clean(), then).unwrap();
    assert_eq!(rep.renewed, 1);
    assert_eq!(
        baseline::get(&c, &id).unwrap().unwrap().expires,
        Some(then + Duration::days(90))
    );
    assert_eq!(
        suppress::get(&c, &id).unwrap().unwrap().expires,
        Some(then + Duration::days(90))
    );
    // Not seen again: it expires and the suppression goes.
    let end = then + Duration::days(91);
    let rep = baseline::run(&c, &cfg(), &clean(), end).unwrap();
    assert_eq!(rep.expired, std::slice::from_ref(&id));
    assert!(suppress::get(&c, &id).unwrap().is_none());
}

#[test]
fn modes_off_and_propose_make_no_entries() {
    let c = db();
    let id = feed(&c, "10.40.0.9", "10.40.0.5", T0, 30);
    let now = T0 + Duration::hours(30);
    let off = BaselineConfig {
        mode: Mode::Off,
        ..cfg()
    };
    let rep = baseline::run(&c, &off, &clean(), now).unwrap();
    assert!(rep.activated.is_empty() && rep.proposed.is_empty());
    let propose = BaselineConfig {
        mode: Mode::Propose,
        ..cfg()
    };
    let rep = baseline::run(&c, &propose, &clean(), now).unwrap();
    assert_eq!(rep.proposed, [id]);
    assert!(
        BaselineConfig {
            min_days: 30,
            ..cfg()
        }
        .validate()
        .is_err()
    );
    assert!(cfg().validate().is_ok());
}
