//! Mutes for testing: scoped holds, the delivery log, the summary when a
//! mute ends, "send to me only", the tamper exception, and the playbook
//! email action's recipients.

mod common;

use common::*;
use secops_core::Severity;
use secops_notify::{MailKind, MuteRequest, MuteScope, UserPref};
use time::Duration;

fn mute_req(scope: MuteScope, minutes: u32) -> MuteRequest {
    MuteRequest {
        scope,
        reason: "testing the canary rule".into(),
        minutes: Some(minutes),
        send_to_me: false,
        summary: None,
    }
}

#[test]
fn a_scoped_mute_holds_only_matching_mail_and_the_log_shows_it_held() {
    let (n, rec) = notifier();
    let m = n
        .create_mute(
            &mute_req(
                MuteScope {
                    hosts: vec!["lab*".into()],
                    ..Default::default()
                },
                60,
            ),
            "admin",
            None,
            T0,
        )
        .unwrap();
    let lab = incident(1, "Canary on lab1", Severity::High);
    let prod = incident(2, "Canary on web1", Severity::High);
    n.submit_alert(
        &on_incident(
            alert("edr-canary-touched", Severity::High, "lab1", "10.0.0.1", T0),
            &lab,
        ),
        T0,
        &no_open,
    )
    .unwrap();
    n.submit_alert(
        &on_incident(
            alert("edr-canary-touched", Severity::High, "web1", "10.0.0.2", T0),
            &prod,
        ),
        T0,
        &no_open,
    )
    .unwrap();
    run(&n, T0, T0 + Duration::seconds(65), 5);
    let log = alert_log(&n);
    assert_eq!(log.len(), 2, "{log:#?}");
    let held: Vec<_> = log.iter().filter(|e| e.status == "muted").collect();
    let sent: Vec<_> = log.iter().filter(|e| e.status == "sent").collect();
    assert_eq!((held.len(), sent.len()), (1, 1));
    assert!(held[0].subject.contains("Canary on lab1"));
    assert_eq!(held[0].mute_id, Some(m.id));
    assert_eq!(
        held[0].note.as_deref(),
        Some("muted (testing the canary rule, by admin)")
    );
    assert!(sent[0].subject.contains("Canary on web1"));
    assert!(
        !rec.mails().iter().any(|x| x.subject.contains("lab1")),
        "the held mail never left"
    );
    // The incident logic ran as usual: a follow-up on the muted incident is an update.
    assert_eq!(n.mutes(false, T0).unwrap()[0].held, 1);
}

#[test]
fn when_a_mute_expires_one_summary_of_the_held_mail_is_sent() {
    let (n, rec) = notifier();
    n.create_mute(&mute_req(MuteScope::default(), 30), "admin", None, T0)
        .unwrap();
    for i in 0..3 {
        let t = T0 + Duration::minutes(2 * i);
        let inc = incident(
            10 + i as u64,
            &format!("Ransomware {i}"),
            Severity::Critical,
        );
        n.submit_alert(
            &on_incident(
                alert(
                    "edr-ransomware",
                    Severity::Critical,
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
        run(&n, t, t + Duration::minutes(2) - Duration::seconds(1), 5);
    }
    let log = alert_log(&n);
    assert_eq!(log.iter().filter(|e| e.status == "muted").count(), 3);
    assert!(log.iter().all(|e| e.kind != MailKind::MuteSummary));
    run(
        &n,
        T0 + Duration::minutes(6),
        T0 + Duration::minutes(31),
        10,
    );
    let log = alert_log(&n);
    let sums: Vec<_> = log
        .iter()
        .filter(|e| e.kind == MailKind::MuteSummary)
        .collect();
    assert_eq!(sums.len(), 1);
    assert_eq!(sums[0].status, "sent");
    assert!(
        sums[0]
            .subject
            .contains("Mute ended: 3 mails held (testing the canary rule)"),
        "{}",
        sums[0].subject
    );
    let mail = rec
        .mails()
        .into_iter()
        .find(|m| m.subject == sums[0].subject)
        .unwrap();
    assert!(mail.text.contains("Ransomware 0") && mail.text.contains("Ransomware 2"));
    assert!(
        n.mutes(false, T0 + Duration::minutes(31))
            .unwrap()
            .is_empty(),
        "the mute ended on its own"
    );
    // Nothing more once it is summarized.
    run(
        &n,
        T0 + Duration::minutes(32),
        T0 + Duration::minutes(40),
        10,
    );
    assert_eq!(
        alert_log(&n)
            .iter()
            .filter(|e| e.kind == MailKind::MuteSummary)
            .count(),
        1
    );
}

#[test]
fn a_mute_set_with_summary_false_ends_silently() {
    let (n, _) = notifier();
    let mut r = mute_req(MuteScope::default(), 10);
    r.summary = Some(false);
    n.create_mute(&r, "admin", None, T0).unwrap();
    let inc = incident(1, "Held", Severity::High);
    n.submit_alert(
        &on_incident(alert("x", Severity::High, "h", "10.0.0.1", T0), &inc),
        T0,
        &no_open,
    )
    .unwrap();
    run(&n, T0, T0 + Duration::minutes(15), 10);
    let log = alert_log(&n);
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].status, "muted");
}

#[test]
fn send_to_me_only_reroutes_the_held_mail_to_the_muting_admin() {
    let (n, rec) = notifier();
    let mut r = mute_req(
        MuteScope {
            rules: vec!["edr-*".into()],
            ..Default::default()
        },
        60,
    );
    r.send_to_me = true;
    assert!(
        n.create_mute(&r, "ana", None, T0).is_err(),
        "needs the admin's own address"
    );
    n.create_mute(&r, "ana", Some("ana@example.org"), T0)
        .unwrap();
    let inc = incident(1, "Canary", Severity::High);
    n.submit_alert(
        &on_incident(
            alert("edr-canary-touched", Severity::High, "web1", "10.0.0.1", T0),
            &inc,
        ),
        T0,
        &no_open,
    )
    .unwrap();
    run(&n, T0, T0 + Duration::seconds(65), 5);
    let log = alert_log(&n);
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].recipients, vec!["ana@example.org"]);
    assert_eq!(log[0].status, "sent");
    assert!(
        log[0]
            .note
            .as_deref()
            .unwrap()
            .starts_with("rerouted to ana@example.org")
    );
    let alert_mails: Vec<_> = rec
        .mails()
        .into_iter()
        .filter(|m| m.subject.contains("Canary"))
        .collect();
    assert_eq!(alert_mails.len(), 1);
    assert_eq!(alert_mails[0].to, vec!["ana@example.org"]);
}

#[test]
fn tamper_notices_about_mutes_and_settings_are_sent_even_while_muted() {
    let (n, rec) = notifier();
    let m = n
        .create_mute(&mute_req(MuteScope::default(), 60), "mallory", None, T0)
        .unwrap();
    n.update_mute(
        m.id,
        &secops_notify::MutePatch {
            minutes: Some(1440),
            ..Default::default()
        },
        "mallory",
        T0,
    )
    .unwrap();
    let mut s = n.settings().unwrap();
    s.recipients = vec!["mallory@evil.example".into()];
    n.save_settings(&s, "mallory", T0).unwrap();
    n.end_mute(m.id, "mallory", T0 + Duration::minutes(1))
        .unwrap();
    n.deliver(T0 + Duration::minutes(1)).unwrap();
    let tamper: Vec<_> = sent_log(&n)
        .into_iter()
        .filter(|e| e.kind == MailKind::Tamper)
        .collect();
    assert_eq!(
        tamper.len(),
        4,
        "set, changed, settings and ended: {tamper:#?}"
    );
    assert!(
        tamper
            .iter()
            .all(|e| e.status == "sent" && e.mute_id.is_none())
    );
    assert!(tamper[2].subject.contains("notification settings changed"));
    // Moving the list away is not silent: the old recipient hears about it too.
    assert!(
        tamper[2]
            .recipients
            .contains(&"alice@example.org".to_owned()),
        "{:?}",
        tamper[2].recipients
    );
    assert!(
        rec.mails()
            .iter()
            .filter(|m| m.subject.contains("changed by mallory"))
            .count()
            == 4
    );
}

#[test]
fn the_api_view_of_a_mute_shows_its_scope_reason_owner_and_end() {
    let (n, _) = notifier();
    let m = n
        .create_mute(
            &mute_req(
                MuteScope {
                    entities: vec!["ip:10.0.20.*".into()],
                    ..Default::default()
                },
                45,
            ),
            "admin",
            None,
            T0,
        )
        .unwrap();
    let v = serde_json::to_value(&m).unwrap();
    assert_eq!(v["reason"], "testing the canary rule");
    assert_eq!(v["created_by"], "admin");
    assert_eq!(v["scope_text"], "entities ip:10.0.20.*");
    assert_eq!(v["expires"], "2026-12-15T12:45:00Z");
    assert_eq!(v["active"], true);
    assert!(
        n.create_mute(&mute_req(MuteScope::default(), 2000), "admin", None, T0)
            .is_err(),
        "over the 24 hour maximum"
    );
}

#[test]
fn playbook_mail_goes_through_the_outbox_only_to_known_recipients() {
    let (n, rec) = notifier();
    let inc = uuid::Uuid::now_v7();
    assert!(
        n.playbook_mail("pb", &["thief@evil.example".into()], "s", "b", None, T0)
            .is_err()
    );
    n.set_pref(&UserPref {
        username: "ana".into(),
        email: "ana@example.org".into(),
        enabled: true,
        min_severity: Severity::High,
    })
    .unwrap();
    let id = n
        .playbook_mail(
            "brute-force-triage",
            &["ana@example.org".into()],
            "Blocked 203.0.113.7\r\nBcc: x@evil",
            "<b>done</b>",
            Some(inc),
            T0,
        )
        .unwrap();
    n.deliver(T0).unwrap();
    let (e, text, html) = n.mail(id).unwrap();
    assert_eq!(e.kind, MailKind::Playbook);
    assert_eq!(e.status, "sent");
    assert_eq!(e.subject, "[airgap-secops] Blocked 203.0.113.7 Bcc: x@evil");
    assert!(text.contains("<b>done</b>") && html.contains("&lt;b&gt;done&lt;/b&gt;"));
    assert_eq!(rec.mails().last().unwrap().to, vec!["ana@example.org"]);
    // A global mute holds playbook mail too.
    n.create_mute(&mute_req(MuteScope::default(), 10), "admin", None, T0)
        .unwrap();
    let id = n.playbook_mail("pb", &[], "s", "b", None, T0).unwrap();
    assert_eq!(n.mail(id).unwrap().0.status, "muted");
}

#[test]
fn an_email_me_preference_adds_the_user_for_mail_at_their_level() {
    let (n, rec) = notifier();
    n.set_pref(&UserPref {
        username: "ana".into(),
        email: "ana@example.org".into(),
        enabled: true,
        min_severity: Severity::Critical,
    })
    .unwrap();
    let high = incident(1, "High", Severity::High);
    n.submit_alert(
        &on_incident(alert("a", Severity::High, "h1", "10.0.0.1", T0), &high),
        T0,
        &no_open,
    )
    .unwrap();
    run(&n, T0, T0 + Duration::seconds(61), 5);
    let crit = incident(2, "Crit", Severity::Critical);
    let t = T0 + Duration::minutes(5);
    n.submit_alert(
        &on_incident(alert("b", Severity::Critical, "h2", "10.0.0.2", t), &crit),
        t,
        &no_open,
    )
    .unwrap();
    run(&n, t, t + Duration::seconds(11), 1);
    let m = rec.mails();
    let high_mail = m.iter().find(|x| x.subject.contains(" High (")).unwrap();
    let crit_mail = m.iter().find(|x| x.subject.contains(" Crit (")).unwrap();
    assert_eq!(high_mail.to, vec!["alice@example.org"]);
    assert_eq!(crit_mail.to, vec!["alice@example.org", "ana@example.org"]);
}
