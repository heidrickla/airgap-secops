use crate::*;
use rusqlite::Connection;
use secops_core::{
    Alert, Entity, EntityKind, IncidentStatus, QueryEngine, QueryError, QueryResult, Severity,
    Technique, TimeRange,
};
use time::{Duration, OffsetDateTime, macros::datetime};
use uuid::Uuid;

const T0: OffsetDateTime = datetime!(2026-12-01 10:00 UTC);

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    init(&c).unwrap();
    init(&c).unwrap(); // idempotent
    c
}

fn alert(title: &str, sev: Severity, ents: &[(EntityKind, &str)]) -> Alert {
    Alert {
        id: Uuid::now_v7(),
        time: T0,
        rule_id: "rule-1".into(),
        title: title.into(),
        severity: sev,
        risk: 10,
        techniques: vec![],
        entities: ents.iter().map(|(k, v)| Entity::new(*k, v)).collect(),
        event_ids: vec![],
        summary: "s".into(),
        server_name: None,
        incident_id: None,
    }
}

fn admin() -> Caller {
    Caller::new("root", true)
}

fn patch_status(s: IncidentStatus) -> IncidentPatch {
    IncidentPatch {
        status: Some(s),
        ..Default::default()
    }
}

#[test]
fn first_alert_opens_numbered_incident_titled_from_alert() {
    let c = db();
    let out = ingest_alert(
        &c,
        &alert(
            "SSH brute force",
            Severity::High,
            &[(EntityKind::Ip, "1.1.1.1")],
        ),
        T0,
    )
    .unwrap();
    assert!(out.opened && out.new_alert);
    assert_eq!(out.incident.incident.number, 1);
    assert_eq!(out.incident.incident.title, "SSH brute force");
    assert_eq!(out.incident.incident.status, IncidentStatus::New);
    let out2 = ingest_alert(
        &c,
        &alert("Other", Severity::Low, &[(EntityKind::Ip, "2.2.2.2")]),
        T0,
    )
    .unwrap();
    assert_eq!(out2.incident.incident.number, 2);
}

#[test]
fn alert_sharing_an_entity_joins_and_merges_severity_entities_techniques() {
    let c = db();
    let mut a1 = alert(
        "a1",
        Severity::Low,
        &[(EntityKind::Ip, "1.1.1.1"), (EntityKind::User, "bob")],
    );
    a1.techniques = vec![Technique {
        id: "T1110".into(),
        tactic: "credential-access".into(),
    }];
    let first = ingest_alert(&c, &a1, T0).unwrap();
    let mut a2 = alert(
        "a2",
        Severity::Critical,
        &[(EntityKind::User, "BOB"), (EntityKind::Host, "web1")],
    );
    a2.techniques = vec![Technique {
        id: "T1078".into(),
        tactic: "persistence".into(),
    }];
    let second = ingest_alert(&c, &a2, T0 + Duration::hours(2)).unwrap();
    assert!(!second.opened);
    let inc = &second.incident.incident;
    assert_eq!(inc.id, first.incident.incident.id);
    assert_eq!(inc.severity, Severity::Critical);
    assert_eq!(inc.alert_ids.len(), 2);
    assert_eq!(inc.entities.len(), 3);
    assert_eq!(inc.techniques.len(), 2);
    // Critical SLA counts from opening, so it is 1 h after T0.
    assert_eq!(inc.due, T0 + Duration::hours(1));
}

#[test]
fn unrelated_stale_or_closed_incidents_do_not_group() {
    let c = db();
    let a = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Ip, "1.1.1.1")]),
        T0,
    )
    .unwrap();
    // No shared entity.
    let b = ingest_alert(
        &c,
        &alert("b", Severity::Low, &[(EntityKind::Ip, "9.9.9.9")]),
        T0,
    )
    .unwrap();
    assert!(b.opened);
    // Older than 24 h.
    let stale = ingest_alert(
        &c,
        &alert("c", Severity::Low, &[(EntityKind::Ip, "1.1.1.1")]),
        T0 + Duration::hours(25),
    )
    .unwrap();
    assert!(stale.opened);
    // Closed incidents are not joined.
    update_incident(
        &c,
        a.incident.incident.id,
        &admin(),
        &patch_status(IncidentStatus::ClosedBenign),
        T0,
    )
    .unwrap();
    let after_close = ingest_alert(
        &c,
        &alert("d", Severity::Low, &[(EntityKind::Ip, "9.9.9.9")]),
        T0 + Duration::hours(1),
    )
    .unwrap();
    assert!(!after_close.opened);
    update_incident(
        &c,
        b.incident.incident.id,
        &admin(),
        &patch_status(IncidentStatus::ClosedBenign),
        T0 + Duration::hours(2),
    )
    .unwrap();
    let e = ingest_alert(
        &c,
        &alert("e", Severity::Low, &[(EntityKind::Ip, "9.9.9.9")]),
        T0 + Duration::hours(3),
    )
    .unwrap();
    assert!(e.opened);
}

#[test]
fn several_matches_join_the_most_recently_updated() {
    let c = db();
    let a = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h1")]),
        T0,
    )
    .unwrap();
    let b = ingest_alert(
        &c,
        &alert("b", Severity::Low, &[(EntityKind::Host, "h2")]),
        T0 + Duration::hours(1),
    )
    .unwrap();
    assert_ne!(a.incident.incident.id, b.incident.incident.id);
    let joined = ingest_alert(
        &c,
        &alert(
            "c",
            Severity::Low,
            &[(EntityKind::Host, "h1"), (EntityKind::Host, "h2")],
        ),
        T0 + Duration::hours(2),
    )
    .unwrap();
    assert_eq!(joined.incident.incident.id, b.incident.incident.id);
}

#[test]
fn noisy_entities_on_more_than_twenty_open_incidents_are_ignored() {
    let c = db();
    // 21 incidents each with the gateway plus its own host.
    for i in 0..21 {
        let host = format!("h{i}");
        // Separate hosts give 21 separate incidents; the gateway is added below.
        ingest_alert(
            &c,
            &alert("seed", Severity::Low, &[(EntityKind::Host, &host)]),
            T0,
        )
        .unwrap();
    }
    for i in 0..21 {
        let host = format!("h{i}");
        let id = c
            .query_row(
                "SELECT incident_id FROM case_incident_entities WHERE kind='host' AND value=?1",
                [&host],
                |r| r.get::<_, String>(0),
            )
            .unwrap();
        c.execute(
            "INSERT INTO case_incident_entities VALUES (?1, 'ip', '10.0.0.1')",
            [id],
        )
        .unwrap();
    }
    let out = ingest_alert(
        &c,
        &alert(
            "via gateway",
            Severity::Low,
            &[(EntityKind::Ip, "10.0.0.1")],
        ),
        T0 + Duration::minutes(1),
    )
    .unwrap();
    assert!(
        out.opened,
        "the noisy gateway must not glue the alert to an incident"
    );
    // A real shared entity still joins even when a noisy one is present.
    let out = ingest_alert(
        &c,
        &alert(
            "both",
            Severity::Low,
            &[(EntityKind::Ip, "10.0.0.1"), (EntityKind::Host, "h3")],
        ),
        T0 + Duration::minutes(2),
    )
    .unwrap();
    assert!(!out.opened);
    assert!(
        out.incident
            .incident
            .entities
            .iter()
            .any(|e| e.value == "h3")
    );
}

#[test]
fn a_process_name_or_a_built_in_account_never_joins_two_hosts() {
    let c = db();
    let on = |host: &str| {
        alert(
            "Root logged in over SSH",
            Severity::High,
            &[
                (EntityKind::Host, host),
                (EntityKind::Process, "sshd-session"),
                (EntityKind::User, "root"),
            ],
        )
    };
    let a = ingest_alert(&c, &on("web1"), T0).unwrap();
    let b = ingest_alert(&c, &on("db1"), T0).unwrap();
    assert!(b.opened, "sshd-session and root are on every host");
    assert_ne!(a.incident.incident.id, b.incident.incident.id);
    // The same host still joins, and so does a named account on two hosts.
    assert!(!ingest_alert(&c, &on("web1"), T0).unwrap().opened);
    let named = |host: &str| {
        alert(
            "Login",
            Severity::Low,
            &[(EntityKind::Host, host), (EntityKind::User, "alice")],
        )
    };
    let x = ingest_alert(&c, &named("app1"), T0).unwrap();
    let y = ingest_alert(&c, &named("app2"), T0).unwrap();
    assert_eq!(x.incident.incident.id, y.incident.incident.id);
}

#[test]
fn a_shared_system_stays_on_the_incident_but_never_joins_two() {
    let c = db();
    let shared = [Entity::new(EntityKind::Ip, "10.0.10.5")];
    let from = |ip: &str| {
        alert(
            "Regular connections look like a beacon",
            Severity::Low,
            &[(EntityKind::Ip, ip), (EntityKind::Ip, "10.0.10.5")],
        )
    };
    let a = ingest_alert_keyed(&c, &from("10.0.10.21"), &[], &shared, T0).unwrap();
    let b = ingest_alert_keyed(&c, &from("10.0.10.22"), &[], &shared, T0).unwrap();
    assert!(a.opened && b.opened);
    assert!(b.incident.incident.entities.contains(&shared[0]));
    // Without the setting the shared address would have joined them.
    let d = ingest_alert(&c, &from("10.0.10.23"), T0).unwrap();
    assert!(!d.opened);
}

#[test]
fn exactly_twenty_open_incidents_is_still_groupable() {
    let c = db();
    for i in 0..20 {
        let id = ingest_alert(
            &c,
            &alert(
                "seed",
                Severity::Low,
                &[(EntityKind::Host, &format!("h{i}"))],
            ),
            T0,
        )
        .unwrap()
        .incident
        .incident
        .id;
        c.execute(
            "INSERT INTO case_incident_entities VALUES (?1, 'ip', '10.0.0.1')",
            [id.to_string()],
        )
        .unwrap();
    }
    let out = ingest_alert(
        &c,
        &alert("gw", Severity::Low, &[(EntityKind::Ip, "10.0.0.1")]),
        T0,
    )
    .unwrap();
    assert!(!out.opened);
}

#[test]
fn replaying_an_alert_changes_nothing() {
    let c = db();
    let a = alert("a", Severity::Low, &[(EntityKind::Host, "h1")]);
    ingest_alert(&c, &a, T0).unwrap();
    let again = ingest_alert(&c, &a, T0 + Duration::hours(1)).unwrap();
    assert!(!again.new_alert && !again.opened);
    assert_eq!(again.incident.incident.alert_ids.len(), 1);
}

#[test]
fn sla_due_by_severity_and_overdue_against_now() {
    let expected = [
        (Severity::Critical, Duration::hours(1)),
        (Severity::High, Duration::hours(4)),
        (Severity::Medium, Duration::hours(24)),
        (Severity::Low, Duration::hours(72)),
        (Severity::Info, Duration::days(7)),
        (Severity::Debug, Duration::days(7)),
    ];
    for (i, (sev, d)) in expected.into_iter().enumerate() {
        let c = db();
        let out = ingest_alert(
            &c,
            &alert("a", sev, &[(EntityKind::Host, &format!("h{i}"))]),
            T0,
        )
        .unwrap();
        let inc = out.incident.incident;
        assert_eq!(inc.due - inc.opened, d, "{sev:?}");
        let id = inc.id;
        let at = |t| list_incidents(&c, &IncidentFilter::default(), &admin(), t).unwrap();
        assert!(!at(T0 + d - Duration::seconds(1))[0].overdue);
        assert!(at(T0 + d + Duration::seconds(1))[0].overdue);
        // Closed incidents are never overdue.
        update_incident(
            &c,
            id,
            &admin(),
            &patch_status(IncidentStatus::ClosedBenign),
            T0 + d + Duration::seconds(2),
        )
        .unwrap();
        let all = IncidentFilter {
            status: StatusFilter::All,
            ..Default::default()
        };
        assert!(!list_incidents(&c, &all, &admin(), T0 + d * 3).unwrap()[0].overdue);
    }
}

#[test]
fn changing_severity_moves_the_due_time() {
    let c = db();
    let id = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    let v = update_incident(
        &c,
        id,
        &admin(),
        &IncidentPatch {
            severity: Some(Severity::High),
            ..Default::default()
        },
        T0 + Duration::hours(1),
    )
    .unwrap();
    assert_eq!(v.incident.due, T0 + Duration::hours(4));
}

#[test]
fn mtta_runs_to_first_assignment_and_mttr_to_close() {
    let c = db();
    let a = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h1")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    let b = ingest_alert(
        &c,
        &alert("b", Severity::Low, &[(EntityKind::Host, "h2")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    // a: assigned after 10 min, status change later must not move MTTA.
    update_incident(
        &c,
        a,
        &admin(),
        &IncidentPatch {
            assignee: Some("amy".into()),
            ..Default::default()
        },
        T0 + Duration::minutes(10),
    )
    .unwrap();
    update_incident(
        &c,
        a,
        &admin(),
        &patch_status(IncidentStatus::Triage),
        T0 + Duration::minutes(50),
    )
    .unwrap();
    // b: moved out of New after 30 min, closed after 90 min.
    update_incident(
        &c,
        b,
        &admin(),
        &patch_status(IncidentStatus::Triage),
        T0 + Duration::minutes(30),
    )
    .unwrap();
    update_incident(
        &c,
        b,
        &admin(),
        &patch_status(IncidentStatus::ClosedTruePositive),
        T0 + Duration::minutes(90),
    )
    .unwrap();
    update_incident(
        &c,
        a,
        &admin(),
        &patch_status(IncidentStatus::ClosedFalsePositive),
        T0 + Duration::minutes(150),
    )
    .unwrap();

    let now = T0 + Duration::hours(5);
    let k = kpis(&c, &admin(), 30, now).unwrap();
    assert_eq!(k.mtta_minutes, Some(20.0)); // (10 + 30) / 2
    assert_eq!(k.mttr_minutes, Some(120.0)); // (90 + 150) / 2
    assert_eq!(k.closed_by_outcome["true_positive"], 1);
    assert_eq!(k.closed_by_outcome["false_positive"], 1);
    assert_eq!(k.closed_by_outcome["benign"], 0);
    assert_eq!(k.opened_per_day.len(), 30);
    assert_eq!(k.opened_per_day.last().unwrap().day, "2026-12-01");
    assert_eq!(k.opened_per_day.last().unwrap().count, 2);

    let o = overview(&c, &admin(), now).unwrap();
    assert_eq!(o.open_by_severity.len(), 6);
    assert_eq!(o.open_by_severity["low"], 0);
    assert_eq!(o.mtta_minutes, Some(20.0));
}

#[test]
fn overview_counts_open_by_severity_and_overdue() {
    let c = db();
    ingest_alert(
        &c,
        &alert("a", Severity::Critical, &[(EntityKind::Host, "h1")]),
        T0,
    )
    .unwrap();
    ingest_alert(
        &c,
        &alert("b", Severity::Low, &[(EntityKind::Host, "h2")]),
        T0,
    )
    .unwrap();
    let o = overview(&c, &admin(), T0 + Duration::hours(2)).unwrap();
    assert_eq!(o.open_by_severity["critical"], 1);
    assert_eq!(o.open_by_severity["low"], 1);
    assert_eq!(o.overdue, 1);
    assert_eq!(o.mtta_minutes, None);
}

#[test]
fn every_change_is_a_timeline_entry_in_api_shape() {
    let c = db();
    let id = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    let me = Caller::new("amy", false);
    update_incident(
        &c,
        id,
        &me,
        &IncidentPatch {
            status: Some(IncidentStatus::Active),
            assignee: Some("amy".into()),
            severity: Some(Severity::Medium),
            title: Some("Renamed".into()),
            tags: Some(vec!["vip".into()]),
            restricted: None,
        },
        T0 + Duration::minutes(5),
    )
    .unwrap();
    add_note(&c, id, &me, "looking", T0 + Duration::minutes(6)).unwrap();
    // No-op patch adds nothing.
    update_incident(
        &c,
        id,
        &me,
        &patch_status(IncidentStatus::Active),
        T0 + Duration::minutes(7),
    )
    .unwrap();
    let d = get_incident(&c, id, &me, T0 + Duration::minutes(8)).unwrap();
    let kinds: Vec<_> = d.timeline.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "alert", "status", "assign", "status", "status", "status", "note"
        ]
    );
    assert_eq!(d.incident.incident.title, "Renamed");
    assert_eq!(d.incident.incident.tags, ["vip"]);
    let v = serde_json::to_value(&d.timeline[1]).unwrap();
    for k in ["id", "time", "author", "kind", "text", "data"] {
        assert!(v.get(k).is_some(), "entry lacks {k}");
    }
    assert_eq!(v["kind"], "status");
    assert_eq!(v["author"], "amy");
    assert_eq!(v["data"]["to"], "active");
    assert_eq!(d.timeline[6].text, "looking");
}

#[test]
fn reopening_clears_the_close_time_and_alert_status() {
    let c = db();
    let id = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    update_incident(
        &c,
        id,
        &admin(),
        &patch_status(IncidentStatus::ClosedBenign),
        T0 + Duration::hours(1),
    )
    .unwrap();
    let closed = AlertFilter {
        status: Some("closed".into()),
        ..Default::default()
    };
    assert_eq!(list_alerts(&c, &closed, &admin()).unwrap().len(), 1);
    let v = update_incident(
        &c,
        id,
        &admin(),
        &patch_status(IncidentStatus::Active),
        T0 + Duration::hours(2),
    )
    .unwrap();
    assert!(v.incident.closed.is_none());
    assert_eq!(list_alerts(&c, &closed, &admin()).unwrap().len(), 0);
}

#[test]
fn story_graph_has_alert_and_entity_nodes_and_alert_to_entity_edges() {
    let c = db();
    let a1 = alert(
        "a1",
        Severity::High,
        &[(EntityKind::Ip, "1.1.1.1"), (EntityKind::User, "bob")],
    );
    let a2 = alert("a2", Severity::Low, &[(EntityKind::User, "bob")]);
    let id = ingest_alert(&c, &a1, T0).unwrap().incident.incident.id;
    ingest_alert(&c, &a2, T0 + Duration::minutes(1)).unwrap();
    let d = get_incident(&c, id, &admin(), T0).unwrap();
    assert_eq!(
        d.graph.nodes.iter().filter(|n| n.kind == "alert").count(),
        2
    );
    assert_eq!(
        d.graph.nodes.iter().filter(|n| n.kind == "entity").count(),
        2
    );
    assert_eq!(d.graph.edges.len(), 3);
    assert!(
        d.graph
            .edges
            .iter()
            .any(|e| e.from == a2.id.to_string() && e.to == "user:bob")
    );
    let j = serde_json::to_value(&d.graph).unwrap();
    assert_eq!(j["nodes"][0]["type"], "alert");
    assert_eq!(j["nodes"][0]["severity"], "high");
    assert!(j["nodes"][1].get("severity").is_none());
    // The detail's alerts carry the incident id.
    assert_eq!(d.alerts[0].incident_id, Some(id));
}

#[test]
fn alert_listing_filters_and_orders_newest_first() {
    let c = db();
    let mut a = alert("old", Severity::Low, &[(EntityKind::Ip, "1.1.1.1")]);
    a.rule_id = "r-a".into();
    a.time = T0;
    let mut b = alert("new", Severity::High, &[(EntityKind::Ip, "2.2.2.2")]);
    b.rule_id = "r-b".into();
    b.time = T0 + Duration::minutes(5);
    ingest_alert(&c, &a, T0).unwrap();
    ingest_alert(&c, &b, T0).unwrap();
    let all = list_alerts(&c, &AlertFilter::default(), &admin()).unwrap();
    assert_eq!(
        all.iter().map(|x| x.title.as_str()).collect::<Vec<_>>(),
        ["new", "old"]
    );
    let by = |f: AlertFilter| list_alerts(&c, &f, &admin()).unwrap().len();
    assert_eq!(
        by(AlertFilter {
            rule: Some("r-a".into()),
            ..Default::default()
        }),
        1
    );
    assert_eq!(
        by(AlertFilter {
            severity: Some(Severity::High),
            ..Default::default()
        }),
        1
    );
    assert_eq!(
        by(AlertFilter {
            entity: Some("ip:2.2.2.2".into()),
            ..Default::default()
        }),
        1
    );
    assert_eq!(
        by(AlertFilter {
            status: Some("open".into()),
            limit: Some(1),
            ..Default::default()
        }),
        1
    );
    assert!(
        list_alerts(
            &c,
            &AlertFilter {
                entity: Some("junk".into()),
                ..Default::default()
            },
            &admin()
        )
        .is_err()
    );
    assert_eq!(get_alert(&c, a.id, &admin()).unwrap().title, "old");
}

#[test]
fn incident_listing_filters_by_status_assignee_severity() {
    let c = db();
    let a = ingest_alert(
        &c,
        &alert("a", Severity::High, &[(EntityKind::Host, "h1")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    ingest_alert(
        &c,
        &alert("b", Severity::Low, &[(EntityKind::Host, "h2")]),
        T0,
    )
    .unwrap();
    update_incident(
        &c,
        a,
        &admin(),
        &IncidentPatch {
            assignee: Some("amy".into()),
            ..Default::default()
        },
        T0,
    )
    .unwrap();
    let n = |f: IncidentFilter| list_incidents(&c, &f, &admin(), T0).unwrap().len();
    assert_eq!(n(IncidentFilter::default()), 2);
    assert_eq!(
        n(IncidentFilter {
            assignee: Some("amy".into()),
            ..Default::default()
        }),
        1
    );
    assert_eq!(
        n(IncidentFilter {
            severity: Some(Severity::Low),
            ..Default::default()
        }),
        1
    );
    assert_eq!(
        n(IncidentFilter {
            status: StatusFilter::Closed,
            ..Default::default()
        }),
        0
    );
    update_incident(
        &c,
        a,
        &admin(),
        &patch_status(IncidentStatus::ClosedBenign),
        T0,
    )
    .unwrap();
    assert_eq!(
        n(IncidentFilter {
            status: StatusFilter::Closed,
            ..Default::default()
        }),
        1
    );
    assert_eq!(
        n(IncidentFilter {
            status: StatusFilter::All,
            ..Default::default()
        }),
        2
    );
    // JSON shape: the core incident fields flattened with overdue beside them.
    let v = serde_json::to_value(
        &list_incidents(&c, &IncidentFilter::default(), &admin(), T0).unwrap()[0],
    )
    .unwrap();
    assert!(v.get("number").is_some() && v.get("overdue").is_some() && v.get("title").is_some());
}

#[test]
fn network_totals_use_the_exact_window_and_apply_visibility_before_the_limit() {
    let db = db();
    for (i, rule) in [
        "ndr.one",
        "ndr-two",
        "unrelated",
        "ndr.private",
        "ndr.after",
    ]
    .iter()
    .enumerate()
    {
        let mut a = alert(
            "test",
            Severity::Low,
            &[(EntityKind::Host, &format!("host-{i}"))],
        );
        a.rule_id = rule.to_string();
        a.time = T0 + Duration::seconds(i as i64);
        let id = ingest_alert(&db, &a, a.time).unwrap().incident.incident.id;
        if i >= 3 {
            update_incident(
                &db,
                id,
                &admin(),
                &IncidentPatch {
                    restricted: Some(true),
                    assignee: Some("amy".into()),
                    ..Default::default()
                },
                a.time,
            )
            .unwrap();
        }
    }
    let range = TimeRange {
        from: T0,
        to: T0 + Duration::seconds(4),
    };
    let bob = Caller::new("bob", false);
    assert_eq!(network_finding_count(&db, &bob, range).unwrap(), 2);
    assert_eq!(network_finding_count(&db, &admin(), range).unwrap(), 3);
    assert_eq!(
        network_finding_count(&db, &Caller::new("amy", false), range).unwrap(),
        3
    );
    let list = network_findings(&db, &bob, 1).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].rule_id, "ndr-two");
}

#[test]
fn restricted_incidents_show_only_to_admins_and_the_assignee() {
    let c = db();
    let a = alert("secret", Severity::High, &[(EntityKind::Host, "h1")]);
    let id = ingest_alert(&c, &a, T0).unwrap().incident.incident.id;
    update_incident(
        &c,
        id,
        &admin(),
        &IncidentPatch {
            restricted: Some(true),
            assignee: Some("amy".into()),
            ..Default::default()
        },
        T0,
    )
    .unwrap();
    let bob = Caller::new("bob", false);
    let amy = Caller::new("amy", false);
    let all = IncidentFilter {
        status: StatusFilter::All,
        ..Default::default()
    };
    assert!(list_incidents(&c, &all, &bob, T0).unwrap().is_empty());
    assert_eq!(list_incidents(&c, &all, &amy, T0).unwrap().len(), 1);
    assert_eq!(list_incidents(&c, &all, &admin(), T0).unwrap().len(), 1);
    assert!(matches!(
        get_incident(&c, id, &bob, T0),
        Err(CaseError::NotFound(_))
    ));
    assert!(get_incident(&c, id, &amy, T0).is_ok());
    assert!(matches!(
        add_note(&c, id, &bob, "hi", T0),
        Err(CaseError::NotFound(_))
    ));
    assert!(
        list_alerts(&c, &AlertFilter::default(), &bob)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        list_alerts(&c, &AlertFilter::default(), &amy)
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        get_alert(&c, a.id, &bob),
        Err(CaseError::NotFound(_))
    ));
    assert_eq!(overview(&c, &bob, T0).unwrap().open_by_severity["high"], 0);
    assert_eq!(
        overview(&c, &admin(), T0).unwrap().open_by_severity["high"],
        1
    );
    // The assignee may not lift or set restriction; only an admin.
    let lift = IncidentPatch {
        restricted: Some(false),
        ..Default::default()
    };
    assert!(matches!(
        update_incident(&c, id, &amy, &lift, T0),
        Err(CaseError::Forbidden(_))
    ));
    assert!(update_incident(&c, id, &admin(), &lift, T0).is_ok());
}

struct FakeEngine;
impl QueryEngine for FakeEngine {
    fn run(
        &self,
        query: &str,
        _r: TimeRange,
        _l: usize,
    ) -> std::result::Result<QueryResult, QueryError> {
        if query.contains("bad") {
            return Err(QueryError::Syntax {
                at: 0,
                message: "no".into(),
            });
        }
        let mut row = secops_core::Row::new();
        row.insert("count".into(), 7.into());
        Ok(QueryResult {
            columns: vec!["count".into()],
            rows: vec![row],
            matched: 7,
            ..Default::default()
        })
    }
}

#[test]
fn attachment_stores_query_range_and_result() {
    let c = db();
    let id = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    let range = TimeRange {
        from: T0 - Duration::hours(1),
        to: T0,
    };
    let e = attach_query(
        &c,
        &FakeEngine,
        id,
        &admin(),
        Attach {
            query: "host=h | stats count",
            range,
            limit: 100,
        },
        T0,
    )
    .unwrap();
    assert_eq!(e.kind, EntryKind::Attachment);
    assert_eq!(e.data["query"], "host=h | stats count");
    assert_eq!(e.data["result"]["rows"][0]["count"], 7);
    assert!(
        e.data["from"]
            .as_str()
            .unwrap()
            .starts_with("2026-12-01T09:00:00")
    );
    let d = get_incident(&c, id, &admin(), T0).unwrap();
    assert_eq!(d.timeline.last().unwrap().data["result"]["matched"], 7);
    assert!(matches!(
        attach_query(
            &c,
            &FakeEngine,
            id,
            &admin(),
            Attach {
                query: "bad",
                range,
                limit: 10
            },
            T0
        ),
        Err(CaseError::Query(_))
    ));
}

#[test]
fn invalid_updates_are_refused() {
    let c = db();
    let id = ingest_alert(
        &c,
        &alert("a", Severity::Low, &[(EntityKind::Host, "h")]),
        T0,
    )
    .unwrap()
    .incident
    .incident
    .id;
    assert!(matches!(
        add_note(&c, id, &admin(), "  ", T0),
        Err(CaseError::Invalid(_))
    ));
    let blank = IncidentPatch {
        title: Some(" ".into()),
        ..Default::default()
    };
    assert!(matches!(
        update_incident(&c, id, &admin(), &blank, T0),
        Err(CaseError::Invalid(_))
    ));
    assert!(matches!(
        update_incident(&c, Uuid::now_v7(), &admin(), &IncidentPatch::default(), T0),
        Err(CaseError::NotFound(_))
    ));
}

#[test]
fn endpoint_and_network_alerts_join_on_a_community_id_or_a_storyline_root() {
    let c = db();
    let cid = "1:LQU9qZlK+B5F3KDmev6m5PMibrg=";
    // The endpoint alert names the host and process; the sensor's alert only the addresses.
    let edr = alert(
        "Reverse shell",
        Severity::High,
        &[(EntityKind::Host, "web1"), (EntityKind::Process, "bash")],
    );
    let ndr = alert(
        "TLS session matched threat intelligence",
        Severity::High,
        &[(EntityKind::Ip, "203.0.113.7")],
    );
    let a = ingest_alert_keyed(
        &c,
        &edr,
        &[GroupKey::storyline("root-1"), GroupKey::community_id(cid)],
        &[],
        T0,
    )
    .unwrap();
    let b = ingest_alert_keyed(&c, &ndr, &[GroupKey::community_id(cid)], &[], T0).unwrap();
    assert!(a.opened && !b.opened);
    assert_eq!(a.incident.incident.id, b.incident.incident.id);
    let keys = incident_keys(&c, a.incident.incident.id).unwrap();
    assert_eq!(
        keys,
        vec![GroupKey::community_id(cid), GroupKey::storyline("root-1")]
    );
    assert_eq!(
        alert_keys(&c, ndr.id).unwrap(),
        vec![GroupKey::community_id(cid)]
    );

    // A later alert in the same storyline joins too, though it shares no entity.
    let later = alert(
        "Credential read",
        Severity::Medium,
        &[(EntityKind::User, "www-data")],
    );
    let o = ingest_alert_keyed(&c, &later, &[GroupKey::storyline("root-1")], &[], T0).unwrap();
    assert_eq!(o.incident.incident.id, a.incident.incident.id);

    // Without keys the sensor alert would have opened its own incident.
    let alone = ingest_alert(
        &c,
        &alert("Other", Severity::Low, &[(EntityKind::Ip, "198.51.100.1")]),
        T0,
    )
    .unwrap();
    assert!(alone.opened);
    // Unknown key kinds and empty values are not kept.
    let junk = alert("Junk", Severity::Low, &[]);
    let o = ingest_alert_keyed(
        &c,
        &junk,
        &[
            GroupKey {
                kind: "user".into(),
                value: "x".into(),
            },
            GroupKey::community_id(" "),
        ],
        &[],
        T0,
    )
    .unwrap();
    assert!(o.opened);
    assert!(alert_keys(&c, junk.id).unwrap().is_empty());
}

#[test]
fn a_key_on_many_open_incidents_no_longer_groups() {
    let c = db();
    let k = GroupKey::storyline("systemd-like-root");
    // 21 open incidents already hold the key.
    for i in 0..21 {
        let a = alert(&format!("a{i}"), Severity::Low, &[]);
        let o = ingest_alert(&c, &a, T0).unwrap();
        c.execute(
            "INSERT INTO case_incident_keys (incident_id, kind, value) VALUES (?1, ?2, ?3)",
            rusqlite::params![o.incident.incident.id.to_string(), k.kind, k.value],
        )
        .unwrap();
    }
    let o = ingest_alert_keyed(&c, &alert("late", Severity::Low, &[]), &[k], &[], T0).unwrap();
    assert!(o.opened, "a noisy key does not glue incidents together");
}
