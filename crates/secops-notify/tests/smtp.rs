//! SMTP delivery against the in-process mock: plain on loopback, STARTTLS
//! refused when the server does not offer it, retries, the outbox across a
//! restart, and hostile event text in headers and HTML.

mod common;

use common::*;
use secops_core::Severity;
use secops_notify::smtp::SmtpMailer;
use secops_notify::{Notifier, NotifyConfig, Security, SmtpConfig, Submitted};
use time::Duration;

fn smtp_cfg(port: u16, security: Security, pw: Option<std::path::PathBuf>) -> SmtpConfig {
    SmtpConfig {
        host: "127.0.0.1".into(),
        port,
        security,
        ca_file: None,
        username: pw.as_ref().map(|_| "soc@example.org".into()),
        password_file: pw,
        from: "airgap-secops <soc@example.org>".into(),
        timeout_seconds: 5,
        hello_name: Some("soc.test".into()),
    }
}

fn smtp_notifier(db: &std::path::Path, smtp: SmtpConfig) -> Notifier {
    let mailer = SmtpMailer::new(&smtp).unwrap();
    let cfg = NotifyConfig {
        smtp: Some(smtp),
        ..config()
    };
    Notifier::open(
        cfg,
        rusqlite::Connection::open(db).unwrap(),
        Some(Box::new(mailer)),
    )
    .unwrap()
}

fn password_file(dir: &std::path::Path) -> std::path::PathBuf {
    let p = dir.join("smtp.password");
    std::fs::write(&p, "fake-app-password-0000\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

#[test]
fn a_test_mail_is_delivered_over_plain_smtp_on_loopback_with_both_parts() {
    let smtp = MockSmtp::start(false);
    let dir = tempfile::tempdir().unwrap();
    let pw = password_file(dir.path());
    let n = smtp_notifier(
        &dir.path().join("db"),
        smtp_cfg(smtp.port, Security::Plain, Some(pw)),
    );
    n.send_test("admin", None, T0).unwrap();
    let rep = n.deliver(T0).unwrap();
    assert_eq!(rep.sent, 1, "{:?}", n.log(None, 10).unwrap());
    let got = smtp.received();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].rcpt, vec!["<alice@example.org>"]);
    let data = qp_decode(&got[0].data);
    assert!(
        data.contains("Subject: [airgap-secops] Test email"),
        "{data}"
    );
    assert!(data.contains("multipart/alternative"));
    assert!(data.contains("text/plain") && data.contains("text/html"));
    assert!(smtp.commands().iter().any(|c| c.starts_with("AUTH")));
    // The password went to the relay only: never into the log.
    let log = n.log(None, 10).unwrap();
    assert_eq!(log[0].status, "sent");
    assert!(!format!("{log:?}").contains("fake-app-password"));
}

#[test]
fn starttls_required_is_refused_when_the_server_does_not_offer_it() {
    let smtp = MockSmtp::start(false);
    let dir = tempfile::tempdir().unwrap();
    let n = smtp_notifier(
        &dir.path().join("db"),
        smtp_cfg(smtp.port, Security::Starttls, None),
    );
    n.send_test("admin", None, T0).unwrap();
    let rep = n.deliver(T0).unwrap();
    assert_eq!((rep.sent, rep.failed), (0, 1));
    let log = n.log(None, 10).unwrap();
    assert_eq!(log[0].status, "failed");
    assert!(
        log[0].error.as_deref().unwrap().contains("STARTTLS"),
        "{:?}",
        log[0].error
    );
    // Nothing was sent in the clear: no envelope, no data, no credentials.
    let cmds = smtp.commands();
    assert!(cmds.iter().any(|c| c.starts_with("EHLO")));
    assert!(
        !cmds
            .iter()
            .any(|c| c.starts_with("MAIL") || c.starts_with("AUTH") || c == "DATA"),
        "{cmds:?}"
    );
    assert!(smtp.received().is_empty());
}

#[test]
fn starttls_offered_but_failing_is_not_downgraded() {
    let smtp = MockSmtp::start(true);
    let dir = tempfile::tempdir().unwrap();
    let n = smtp_notifier(
        &dir.path().join("db"),
        smtp_cfg(smtp.port, Security::Starttls, None),
    );
    n.send_test("admin", None, T0).unwrap();
    n.deliver(T0).unwrap();
    assert!(smtp.received().is_empty());
    assert!(!smtp.commands().iter().any(|c| c.starts_with("MAIL")));
}

#[test]
fn a_temporary_refusal_is_retried_with_backoff_until_it_is_accepted() {
    let smtp = MockSmtp::start(false);
    smtp.fail_next.store(2, std::sync::atomic::Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let n = smtp_notifier(
        &dir.path().join("db"),
        smtp_cfg(smtp.port, Security::Plain, None),
    );
    n.send_test("admin", None, T0).unwrap();
    assert_eq!(n.deliver(T0).unwrap().retrying, 1);
    // Not due again until the backoff has passed.
    assert_eq!(
        n.deliver(T0 + Duration::seconds(10)).unwrap(),
        Default::default()
    );
    assert_eq!(n.deliver(T0 + Duration::seconds(30)).unwrap().retrying, 1);
    let log = n.log(None, 10).unwrap();
    assert_eq!((log[0].status.as_str(), log[0].attempts), ("queued", 2));
    assert!(log[0].error.as_deref().unwrap().contains("451"));
    assert_eq!(n.deliver(T0 + Duration::seconds(90)).unwrap().sent, 1);
    let log = n.log(None, 10).unwrap();
    assert_eq!((log[0].status.as_str(), log[0].attempts), ("sent", 3));
    assert_eq!(smtp.received().len(), 1);
}

#[test]
fn queued_mail_survives_a_restart_and_goes_out_when_the_relay_is_back() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("soc.db");
    // A port with nothing listening: the first attempt fails and is retried.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    {
        let n = smtp_notifier(&db, smtp_cfg(dead_port, Security::Plain, None));
        let inc = incident(42, "SSH compromise of web1", Severity::Critical);
        let a = on_incident(
            alert(
                "ssh-success-after-failures",
                Severity::Critical,
                "web1",
                "203.0.113.7",
                T0,
            ),
            &inc,
        );
        assert!(matches!(
            n.submit_alert(&a, T0, &no_open).unwrap(),
            Submitted::Queued { urgent: true, .. }
        ));
        n.tick(T0 + Duration::seconds(10)).unwrap();
        let rep = n.deliver(T0 + Duration::seconds(10)).unwrap();
        assert_eq!(rep.retrying, 1);
    } // The server stops.
    let smtp = MockSmtp::start(false);
    let n = smtp_notifier(&db, smtp_cfg(smtp.port, Security::Plain, None));
    let queued = n.log(Some("queued"), 10).unwrap();
    assert_eq!(
        queued.len(),
        1,
        "the mail is still in the outbox after the restart"
    );
    assert_eq!(n.deliver(T0 + Duration::minutes(5)).unwrap().sent, 1);
    let got = smtp.received();
    assert_eq!(got.len(), 1);
    assert!(qp_decode(&got[0].data).contains("SSH compromise of web1"));
}

#[test]
fn header_injection_in_event_data_is_stripped_from_the_subject() {
    let smtp = MockSmtp::start(false);
    let dir = tempfile::tempdir().unwrap();
    let n = smtp_notifier(
        &dir.path().join("db"),
        smtp_cfg(smtp.port, Security::Plain, None),
    );
    let inc = incident(
        7,
        "Login burst\r\nBcc: thief@evil.example\r\nX-Evil: 1",
        Severity::High,
    );
    let mut a = alert(
        "ssh-brute-force",
        Severity::High,
        "web1\r\nTo: x@evil.example",
        "203.0.113.7",
        T0,
    );
    a.title = "SSH\nbrute\rforce".into();
    n.submit_alert(&on_incident(a, &inc), T0, &no_open).unwrap();
    run(&n, T0, T0 + Duration::seconds(70), 10);
    let got = smtp.received();
    assert_eq!(got.len(), 1, "{:?}", n.log(None, 10).unwrap());
    assert_eq!(
        got[0].rcpt,
        vec!["<alice@example.org>"],
        "no injected recipient"
    );
    let headers = got[0].data.split("\r\n\r\n").next().unwrap();
    for l in headers.lines() {
        assert!(
            !l.starts_with("Bcc:") && !l.starts_with("X-Evil:"),
            "injected header: {l}"
        );
        assert!(
            !l.to_ascii_lowercase().starts_with("to: x@evil"),
            "injected header: {l}"
        );
    }
    let subject = &n.log(None, 1).unwrap()[0].subject;
    assert!(!subject.contains('\r') && !subject.contains('\n'));
    assert!(
        subject.starts_with("[airgap-secops] HIGH Login burst Bcc: thief@evil.example"),
        "{subject}"
    );
}

#[test]
fn hostile_event_text_is_escaped_in_the_html_part() {
    let smtp = MockSmtp::start(false);
    let dir = tempfile::tempdir().unwrap();
    let n = smtp_notifier(
        &dir.path().join("db"),
        smtp_cfg(smtp.port, Security::Plain, None),
    );
    let inc = incident(8, "<img src=x onerror=alert(1)>", Severity::High);
    let mut a = alert(
        "edr-reverse-shell",
        Severity::High,
        "<b>web1</b>",
        "203.0.113.7",
        T0,
    );
    a.summary = "bash -c '<script>fetch(\"//evil.example\")</script>' password=hunter2".into();
    n.submit_alert(&on_incident(a, &inc), T0, &no_open).unwrap();
    run(&n, T0, T0 + Duration::seconds(70), 10);
    let (_, text, html) = n.mail(n.log(None, 1).unwrap()[0].id).unwrap();
    assert!(
        !html.contains("<script>") && !html.contains("<img") && !html.contains("<b>web1"),
        "{html}"
    );
    assert!(html.contains("&lt;script&gt;") && html.contains("&lt;img src=x"));
    assert!(
        !text.contains("hunter2") && !html.contains("hunter2"),
        "secrets are masked"
    );
    // On the wire too: the HTML part carries the escaped form only (the
    // plain-text part shows the text as it is, which no client renders).
    let got = qp_decode(&smtp.received()[0].data);
    let html_part = got
        .split("Content-Type: text/html")
        .nth(1)
        .expect("an HTML part");
    assert!(!html_part.contains("<script>") && html_part.contains("&lt;script&gt;"));
}
