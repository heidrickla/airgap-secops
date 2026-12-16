//! The trigger policy and spam guards end to end, with a recording mailer:
//! one mail per incident with batched updates, one summary for a burst,
//! storm mode, the hourly cap digest, dedupe, cooldowns and quiet hours.

mod common;

use common::*;
use secops_core::Severity;
use secops_notify::{MailKind, Submitted};
use time::Duration;

#[test]
fn one_mail_per_incident_and_follow_ups_batched_into_one_update() {
    let (n, rec) = notifier();
    let inc = incident(41, "SSH brute force on soc", Severity::High);
    for i in 0..3 {
        let a = on_incident(
            alert(
                "ssh-brute-force",
                Severity::High,
                "soc",
                &format!("10.0.20.{i}"),
                T0 + Duration::seconds(i),
            ),
            &inc,
        );
        assert!(matches!(
            n.submit_alert(&a, T0 + Duration::seconds(i), &no_open)
                .unwrap(),
            Submitted::Queued { .. }
        ));
    }
    run(&n, T0, T0 + Duration::seconds(59), 1);
    assert!(alert_log(&n).is_empty(), "nothing before the window closes");
    run(
        &n,
        T0 + Duration::seconds(60),
        T0 + Duration::seconds(61),
        1,
    );
    let log = alert_log(&n);
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].kind, MailKind::Incident);
    assert_eq!(log[0].items, 3);
    assert_eq!(
        log[0].subject,
        "[airgap-secops] HIGH SSH brute force on soc (soc)"
    );
    // Five follow-ups over ten minutes: one update, at most every 15 minutes.
    for i in 0..5 {
        let t = T0 + Duration::minutes(2 + 2 * i);
        let a = on_incident(
            alert(
                "ssh-root-login",
                Severity::Medium,
                "soc",
                &format!("10.0.20.{}", 10 + i),
                t,
            ),
            &inc,
        );
        n.submit_alert(&a, t, &no_open).unwrap();
    }
    run(
        &n,
        T0 + Duration::seconds(62),
        T0 + Duration::minutes(15),
        5,
    );
    assert_eq!(
        alert_log(&n).len(),
        1,
        "no update before 15 minutes have passed"
    );
    run(
        &n,
        T0 + Duration::minutes(15),
        T0 + Duration::minutes(40),
        5,
    );
    let log = alert_log(&n);
    assert_eq!(log.len(), 2);
    assert_eq!(log[1].kind, MailKind::Update);
    assert_eq!(log[1].items, 5);
    assert!(
        log[1].subject.contains("update, 5 new alerts"),
        "{}",
        log[1].subject
    );
    assert!(
        rec.mails()
            .iter()
            .all(|m| m.to == vec!["alice@example.org"])
    );
}

#[test]
fn a_burst_of_fifty_alerts_makes_exactly_one_mail_that_summarizes_all_fifty() {
    let (n, rec) = notifier();
    let incs = [
        incident(1, "SSH brute force on soc", Severity::High),
        incident(2, "Port scan from the gateway", Severity::High),
        incident(3, "Web shell on web1", Severity::High),
        incident(4, "DNS tunnel from nas", Severity::High),
    ];
    let plan = [
        (0usize, "ssh-brute-force", "soc", 38),
        (1, "port-scan", "gw", 9),
        (2, "edr-webshell", "web1", 2),
        (3, "ndr-dns-tunnel", "nas", 1),
    ];
    let mut k = 0;
    for (inc, rule, host, count) in plan {
        for _ in 0..count {
            let t = T0 + Duration::milliseconds(100 * k);
            let a = on_incident(
                alert(
                    rule,
                    Severity::High,
                    host,
                    &format!("10.0.20.{}", k % 200),
                    t,
                ),
                &incs[inc],
            );
            n.submit_alert(&a, t, &no_open).unwrap();
            k += 1;
        }
    }
    assert_eq!(k, 50);
    run(&n, T0, T0 + Duration::minutes(30), 2);
    let log = alert_log(&n);
    assert_eq!(
        log.len(),
        1,
        "{:#?}",
        log.iter().map(|e| &e.subject).collect::<Vec<_>>()
    );
    assert_eq!(log[0].items, 50);
    assert!(
        log[0].subject.contains("50 alerts in 4 groups"),
        "{}",
        log[0].subject
    );
    let (_, text, _) = n.mail(log[0].id).unwrap();
    assert!(
        text.contains("38 x HIGH Rule ssh-brute-force on soc from 10.0.20.x"),
        "{text}"
    );
    assert!(text.contains("9 x HIGH Rule port-scan on gw"), "{text}");
    assert!(
        text.contains("#/search?q=kind%3Dalert"),
        "links to every alert in the console"
    );
    assert_eq!(
        rec.mails()
            .iter()
            .filter(|m| !m.subject.contains("changed by"))
            .count(),
        1
    );
}

#[test]
fn a_sustained_storm_sends_one_summary_per_interval_then_one_storm_over() {
    let (n, _) = notifier();
    let inc = incident(9, "Brute force storm", Severity::High);
    // One alert every 10 seconds for 50 minutes, from ever-changing sources.
    let end = T0 + Duration::minutes(50);
    let mut t = T0;
    let mut sent_alerts = 0;
    while t <= T0 + Duration::minutes(75) {
        if t < end {
            let a = on_incident(
                alert(
                    &format!("rule-{}", sent_alerts % 7),
                    Severity::High,
                    "soc",
                    &format!("10.10.{}.{}", sent_alerts / 250, sent_alerts % 250),
                    t,
                ),
                &inc,
            );
            n.submit_alert(&a, t, &no_open).unwrap();
            sent_alerts += 1;
        }
        n.tick(t).unwrap();
        t += Duration::seconds(10);
    }
    let log = alert_log(&n);
    let storms: Vec<_> = log.iter().filter(|e| e.kind == MailKind::Storm).collect();
    let over: Vec<_> = log
        .iter()
        .filter(|e| e.kind == MailKind::StormOver)
        .collect();
    assert_eq!(
        over.len(),
        1,
        "{:#?}",
        log.iter()
            .map(|e| (&e.kind, e.created, e.items))
            .collect::<Vec<_>>()
    );
    assert!(
        over[0].subject.contains("Alert storm over"),
        "{}",
        over[0].subject
    );
    // About 50 minutes of storm at one summary per 15 minutes.
    assert!(
        (2..=4).contains(&storms.len()),
        "{} storm summaries",
        storms.len()
    );
    for w in storms.windows(2) {
        assert!(w[1].created - w[0].created >= Duration::minutes(15));
    }
    // Every alert was reported in some mail, and no other kind of mail went out during the storm.
    let total: u32 = log.iter().map(|e| e.items).sum();
    assert_eq!(total, sent_alerts);
    assert!(
        log.len() <= storms.len() + 1 + 3,
        "a few window mails before the storm was detected at most"
    );
}

#[test]
fn a_critical_alert_during_a_storm_goes_out_within_ten_seconds_at_the_top() {
    let (n, rec) = notifier();
    let inc = incident(9, "Scan storm", Severity::High);
    for i in 0..30 {
        let t = T0 + Duration::seconds(i);
        n.submit_alert(
            &on_incident(
                alert(
                    "port-scan",
                    Severity::High,
                    "gw",
                    &format!("198.51.100.{i}"),
                    t,
                ),
                &inc,
            ),
            t,
            &no_open,
        )
        .unwrap();
    }
    run(&n, T0, T0 + Duration::seconds(120), 2);
    let before = alert_log(&n).len();
    assert_eq!(before, 1, "the burst's own summary");
    let crit_at = T0 + Duration::seconds(300);
    for i in 0..10 {
        let t = T0 + Duration::seconds(121 + 17 * i);
        n.submit_alert(
            &on_incident(
                alert(
                    "port-scan",
                    Severity::High,
                    "gw",
                    &format!("198.51.100.{}", 100 + i),
                    t,
                ),
                &inc,
            ),
            t,
            &no_open,
        )
        .unwrap();
        n.tick(t).unwrap();
    }
    let crit_inc = incident(10, "Ransomware on nas", Severity::Critical);
    let c = on_incident(
        alert(
            "edr-ransomware",
            Severity::Critical,
            "nas",
            "10.0.10.20",
            crit_at,
        ),
        &crit_inc,
    );
    n.submit_alert(&c, crit_at, &no_open).unwrap();
    run(&n, crit_at, crit_at + Duration::seconds(10), 1);
    let log = alert_log(&n);
    assert_eq!(
        log.len(),
        before + 1,
        "{:#?}",
        log.iter()
            .map(|e| (&e.kind, e.created, e.items, &e.subject))
            .collect::<Vec<_>>()
    );
    let last = &log[before];
    assert!(last.created - crit_at <= Duration::seconds(10));
    assert_eq!(last.kind, MailKind::Storm);
    assert!(
        last.subject
            .starts_with("[airgap-secops] CRITICAL Alert storm"),
        "{}",
        last.subject
    );
    assert!(
        last.subject.contains("Rule edr-ransomware on nas"),
        "{}",
        last.subject
    );
    let mail = rec
        .mails()
        .into_iter()
        .find(|m| m.subject == last.subject)
        .expect("delivered");
    let urgent = mail.text.find("Urgent").unwrap();
    let crit = mail.text.find("CRITICAL Rule edr-ransomware").unwrap();
    let rest = mail.text.find("Rule port-scan").unwrap();
    assert!(
        urgent < crit && crit < rest,
        "the critical alert heads the summary"
    );
}

#[test]
fn the_hourly_cap_holds_mail_and_sends_one_digest_when_there_is_room() {
    let (n, _) = notifier();
    with_settings(&n, |s| {
        s.guards.hourly_cap = 3;
        s.guards.storm_threshold = 1000;
        s.guards.storm_end_below = 1;
    });
    // One new high incident every 5 minutes for 40 minutes: 8 incidents.
    for i in 0..8 {
        let t = T0 + Duration::minutes(5 * i);
        let inc = incident(100 + i as u64, &format!("Incident {i}"), Severity::High);
        n.submit_alert(
            &on_incident(
                alert(
                    &format!("r{i}"),
                    Severity::High,
                    &format!("h{i}"),
                    "10.0.0.1",
                    t,
                ),
                &inc,
            ),
            t,
            &no_open,
        )
        .unwrap();
        run(&n, t, t + Duration::minutes(5) - Duration::seconds(1), 30);
    }
    let log = alert_log(&n);
    assert_eq!(
        log.iter().filter(|e| e.kind == MailKind::Incident).count(),
        3
    );
    assert!(
        log.iter().all(|e| e.kind != MailKind::Digest),
        "no digest while the hour is full"
    );
    run(
        &n,
        T0 + Duration::minutes(40),
        T0 + Duration::minutes(90),
        30,
    );
    let log = alert_log(&n);
    let digests: Vec<_> = log.iter().filter(|e| e.kind == MailKind::Digest).collect();
    assert_eq!(digests.len(), 1);
    assert_eq!(digests[0].items, 5);
    assert!(
        digests[0]
            .subject
            .contains("5 more alerts suppressed, see the console"),
        "{}",
        digests[0].subject
    );
}

#[test]
fn suppressed_alerts_never_mail() {
    let (n, _) = notifier();
    let inc = incident(5, "Ransomware", Severity::Critical);
    let mut a = on_incident(
        alert("edr-ransomware", Severity::Critical, "nas", "10.0.0.2", T0),
        &inc,
    );
    a.suppressed = true;
    assert_eq!(
        n.submit_alert(&a, T0, &no_open).unwrap(),
        Submitted::Skipped("suppressed".into())
    );
    let mut b = on_incident(
        alert("edr-ransomware", Severity::Critical, "nas", "10.0.0.3", T0),
        &inc,
    );
    b.status = Some("suppressed".into());
    assert!(matches!(
        n.submit_alert(&b, T0, &no_open).unwrap(),
        Submitted::Skipped(_)
    ));
    run(&n, T0, T0 + Duration::minutes(5), 5);
    assert!(alert_log(&n).is_empty());
}

#[test]
fn a_re_raised_alert_never_mails_twice() {
    let (n, _) = notifier();
    let inc = incident(5, "Canary", Severity::Medium);
    let a = on_incident(
        alert(
            "edr-canary-touched",
            Severity::Medium,
            "web1",
            "10.0.0.2",
            T0,
        ),
        &inc,
    );
    assert!(matches!(
        n.submit_alert(&a, T0, &no_open).unwrap(),
        Submitted::Queued { .. }
    ));
    let mut again = a.clone();
    again.alert.id = uuid::Uuid::now_v7();
    assert_eq!(
        n.submit_alert(&again, T0 + Duration::hours(2), &no_open)
            .unwrap(),
        Submitted::Duplicate
    );
    run(&n, T0, T0 + Duration::hours(3), 30);
    assert_eq!(alert_log(&n).len(), 1);
}

#[test]
fn rule_cooldowns_hold_loose_alerts_and_fold_them_into_a_later_summary() {
    let (n, _) = notifier();
    let a = alert(
        "deception-decoy-ssh",
        Severity::Low,
        "decoy1",
        "10.0.0.9",
        T0,
    );
    n.submit_alert(&secops_notify::AlertInput::new(a), T0, &no_open)
        .unwrap();
    run(&n, T0, T0 + Duration::seconds(61), 1);
    assert_eq!(alert_log(&n).len(), 1);
    for i in 0..3 {
        let t = T0 + Duration::minutes(2 + i);
        let a = alert(
            "deception-decoy-ssh",
            Severity::Low,
            "decoy1",
            &format!("10.0.1.{i}"),
            t,
        );
        n.submit_alert(&secops_notify::AlertInput::new(a), t, &no_open)
            .unwrap();
    }
    run(
        &n,
        T0 + Duration::seconds(62),
        T0 + Duration::minutes(10) - Duration::seconds(2),
        5,
    );
    assert_eq!(alert_log(&n).len(), 1, "held while the rule cools down");
    run(
        &n,
        T0 + Duration::minutes(10),
        T0 + Duration::minutes(12),
        5,
    );
    let log = alert_log(&n);
    assert_eq!(log.len(), 2);
    assert_eq!(log[1].items, 3);
}

#[test]
fn quiet_hours_defer_ordinary_mail_but_critical_always_sends() {
    let (n, _) = notifier();
    with_settings(&n, |s| {
        s.quiet_hours.enabled = true;
        s.quiet_hours.start = "11:00".into();
        s.quiet_hours.end = "13:00".into();
    });
    let high = incident(1, "High at noon", Severity::High);
    n.submit_alert(
        &on_incident(alert("r1", Severity::High, "h1", "10.0.0.1", T0), &high),
        T0,
        &no_open,
    )
    .unwrap();
    let crit = incident(2, "Critical at noon", Severity::Critical);
    n.submit_alert(
        &on_incident(alert("r2", Severity::Critical, "h2", "10.0.0.2", T0), &crit),
        T0,
        &no_open,
    )
    .unwrap();
    run(&n, T0, T0 + Duration::minutes(59), 10);
    let log = alert_log(&n);
    assert_eq!(log.len(), 1);
    assert!(
        log[0].subject.contains("Critical at noon"),
        "{}",
        log[0].subject
    );
    run(
        &n,
        T0 + Duration::minutes(60),
        T0 + Duration::minutes(62),
        10,
    );
    let log = alert_log(&n);
    assert_eq!(log.len(), 2);
    assert!(log[1].subject.contains("High at noon"));
}

#[test]
fn containment_awaiting_approval_mails_within_the_critical_window() {
    let (n, _) = notifier();
    let inc = incident(3, "SSH compromise", Severity::High);
    let c = secops_notify::ContainmentInput {
        run_id: uuid::Uuid::now_v7(),
        playbook: "brute-force-triage".into(),
        action: "block_client".into(),
        state: secops_notify::ContainmentState::AwaitingApproval,
        prompt: Some("Block 203.0.113.7 on the gateway?".into()),
        hosts: vec!["gw".into()],
        incident: Some(inc),
    };
    assert!(matches!(
        n.submit_containment(&c, T0).unwrap(),
        Submitted::Queued { urgent: true, .. }
    ));
    run(&n, T0, T0 + Duration::seconds(10), 1);
    let log = alert_log(&n);
    assert_eq!(log.len(), 1);
    let (_, text, _) = n.mail(log[0].id).unwrap();
    assert!(text.contains("block_client awaits approval"), "{text}");
    assert!(text.contains("Approve or reject run"));
}

#[test]
fn a_recipient_over_the_hourly_limit_is_skipped_and_the_log_says_so() {
    let (n, _) = notifier();
    with_settings(&n, |s| {
        s.guards.per_recipient_hourly = 1;
        s.guards.storm_threshold = 1000;
    });
    for i in 0..2 {
        let t = T0 + Duration::minutes(2 * i);
        let inc = incident(200 + i as u64, &format!("I{i}"), Severity::High);
        n.submit_alert(
            &on_incident(
                alert(
                    &format!("q{i}"),
                    Severity::High,
                    &format!("x{i}"),
                    "10.0.0.1",
                    t,
                ),
                &inc,
            ),
            t,
            &no_open,
        )
        .unwrap();
        run(&n, t, t + Duration::minutes(2) - Duration::seconds(1), 10);
    }
    let log = alert_log(&n);
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].status, "sent");
    assert_eq!(log[1].status, "rate_limited");
}
