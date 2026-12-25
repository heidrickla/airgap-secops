//! Email alerting through the whole server, without a relay (mail is queued
//! and logged, never sent): the Notifications API with its roles and audit,
//! mutes and the data the banner reads, an alert becoming an incident mail,
//! and a playbook's email step.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_core::{Alert, Entity, EntityKind, Severity};
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const PASSWORD: &str = "a long test password";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Session {
    cookie: String,
    csrf: String,
}

struct Server {
    app: Arc<App>,
    bg: Option<Background>,
    router: Router,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let cfg: Config = toml::from_str(&format!(
            r#"
            data_dir = {data:?}
            ui_dir = {ui:?}
            [web]
            bind = "127.0.0.1:0"
            [ingest]
            syslog_udp = "127.0.0.1:0"
            [detect]
            rules_dir = {rules:?}
            playbooks_dir = {playbooks:?}
            [intel]
            inbox = {inbox:?}
            [notify]
            enabled = true
            recipients = ["alice@example.org"]
            "#,
            data = dir.path().join("data"),
            ui = repo().join("ui"),
            rules = repo().join("rules"),
            playbooks = repo().join("playbooks"),
            inbox = dir.path().join("inbox"),
        ))
        .unwrap();
        let cfg = Config {
            ingest: secops_server::config::Ingest {
                syslog_tcp: None,
                gelf_udp: None,
                gelf_tcp: None,
                ..cfg.ingest
            },
            ..cfg
        };
        let (app, bg) = App::start(cfg).await.unwrap();
        auth::create_user(&app.db(), "admin", PASSWORD, Role::Admin).unwrap();
        auth::create_user(&app.db(), "vera", PASSWORD, Role::Viewer).unwrap();
        Server {
            router: secops_server::router(app.clone()),
            app,
            bg: Some(bg),
            _dir: dir,
        }
    }

    async fn login(&self, user: &str) -> Session {
        let req = Request::post("/api/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": user, "password": PASSWORD}).to_string(),
            ))
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = resp.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        Session {
            cookie,
            csrf: v["csrf"].as_str().unwrap().to_owned(),
        }
    }

    async fn call(
        &self,
        s: &Session,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::COOKIE, &s.cookie);
        if method != Method::GET {
            b = b.header("x-csrf-token", &s.csrf);
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        }
        .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn stop(mut self) {
        let bg = self.bg.take().unwrap();
        bg.shutdown(&self.app).await;
    }
}

fn kinds(log: &Value) -> Vec<String> {
    log.as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_notifications_api_mutes_banner_data_roles_and_audit() {
    let s = Server::start().await;
    let admin = s.login("admin").await;
    let viewer = s.login("vera").await;

    // Settings: the relay is shown without any password, the lists and policy are editable.
    let (st, v) = s
        .call(&admin, Method::GET, "/api/notify/settings", None)
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], true);
    assert_eq!(
        v["delivery"], false,
        "no relay configured: queued, not sent"
    );
    assert_eq!(v["smtp"], Value::Null);
    assert_eq!(v["settings"]["recipients"], json!(["alice@example.org"]));
    assert_eq!(v["settings"]["guards"]["window_seconds"], 60);
    assert_eq!(v["mute_max_minutes"], 1440);
    let mut settings = v["settings"].clone();
    settings["critical_recipients"] = json!(["oncall@example.org"]);
    let (st, _) = s
        .call(
            &admin,
            Method::PUT,
            "/api/notify/settings",
            Some(settings.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    settings["recipients"] = json!(["not an address"]);
    let (st, _) = s
        .call(&admin, Method::PUT, "/api/notify/settings", Some(settings))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Roles: viewers read the active mutes (for the banner) and nothing else here.
    assert_eq!(
        s.call(&viewer, Method::GET, "/api/notify/settings", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s.call(&viewer, Method::GET, "/api/notify/log", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let body = json!({"scope": {"hosts": ["lab*"]}, "reason": "testing canaries", "minutes": 30});
    assert_eq!(
        s.call(
            &viewer,
            Method::POST,
            "/api/notify/mutes",
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Mutes need a reason and an expiry within the maximum.
    let (st, _) = s
        .call(
            &admin,
            Method::POST,
            "/api/notify/mutes",
            Some(json!({"reason": "", "minutes": 10})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = s
        .call(
            &admin,
            Method::POST,
            "/api/notify/mutes",
            Some(json!({"reason": "x", "minutes": 5000})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = s
        .call(
            &admin,
            Method::POST,
            "/api/notify/mutes",
            Some(json!({"reason": "x", "send_to_me": true})),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "send to me only needs the admin's address first"
    );
    let (st, m) = s
        .call(&admin, Method::POST, "/api/notify/mutes", Some(body))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{m}");

    // The banner's data: every signed-in user sees scope, reason, who and when it ends.
    let (st, active) = s
        .call(&viewer, Method::GET, "/api/notify/mutes", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(active.as_array().unwrap().len(), 1);
    assert_eq!(active[0]["scope_text"], "hosts lab*");
    assert_eq!(active[0]["reason"], "testing canaries");
    assert_eq!(active[0]["created_by"], "admin");
    assert!(active[0]["expires"].as_str().is_some());
    assert_eq!(active[0]["active"], true);

    // "Email me", then send to me only.
    let (st, me) = s
        .call(
            &admin,
            Method::PUT,
            "/api/notify/me",
            Some(
                json!({"email": "admin@example.org", "enabled": true, "min_severity": "critical"}),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(
        s.call(&admin, Method::GET, "/api/notify/me", None).await.1["email"],
        "admin@example.org"
    );
    let (st, m2) = s
        .call(&admin, Method::POST, "/api/notify/mutes", Some(json!({"reason": "trying a rule", "minutes": 15, "send_to_me": true, "scope": {"rules": ["edr-*"]}})))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(m2["send_to"], "admin@example.org");

    // End now, and a longer length through PATCH.
    let id = m["id"].as_str().unwrap();
    let (st, p) = s
        .call(
            &admin,
            Method::PATCH,
            &format!("/api/notify/mutes/{id}"),
            Some(json!({"minutes": 120})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let (st, ended) = s
        .call(
            &admin,
            Method::DELETE,
            &format!("/api/notify/mutes/{id}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ended["active"], false);
    assert_eq!(ended["ended_by"], "admin");
    let (_, active) = s
        .call(&viewer, Method::GET, "/api/notify/mutes", None)
        .await;
    assert_eq!(
        active.as_array().unwrap().len(),
        1,
        "only the send-to-me mute is left"
    );
    let (_, all) = s
        .call(&admin, Method::GET, "/api/notify/mutes?all=1", None)
        .await;
    assert_eq!(all.as_array().unwrap().len(), 2);

    // A test mail, and the log with every tamper notice.
    let (st, t) = s
        .call(&admin, Method::POST, "/api/notify/test", Some(json!({})))
        .await;
    assert_eq!(st, StatusCode::OK, "{t}");
    let (st, log) = s
        .call(&admin, Method::GET, "/api/notify/log?limit=50", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let k = kinds(&log);
    assert_eq!(
        k.iter().filter(|x| *x == "tamper").count(),
        5,
        "settings, two mutes set, one changed, one ended: {k:?}"
    );
    assert_eq!(k.iter().filter(|x| *x == "test").count(), 1);
    assert!(
        log.as_array()
            .unwrap()
            .iter()
            .all(|e| e["status"] == "queued")
    );
    let one = log[0]["id"].as_str().unwrap();
    let (st, detail) = s
        .call(&admin, Method::GET, &format!("/api/notify/log/{one}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        detail["html"]
            .as_str()
            .unwrap()
            .starts_with("<!DOCTYPE html>")
    );

    // Every change is in the audit log.
    let (_, audit) = s
        .call(&admin, Method::GET, "/api/audit?limit=100", None)
        .await;
    let actions: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap())
        .collect();
    for a in [
        "notify.settings",
        "notify.mute.create",
        "notify.mute.update",
        "notify.mute.end",
        "notify.test",
        "notify.pref",
    ] {
        assert!(actions.contains(&a), "{a} missing from {actions:?}");
    }
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_critical_alert_becomes_one_incident_mail_and_a_playbook_can_email() {
    let s = Server::start().await;
    let admin = s.login("admin").await;
    let now = OffsetDateTime::now_utc();
    let alert = Alert {
        id: uuid::Uuid::now_v7(),
        time: now,
        rule_id: "edr-ransomware".into(),
        title: "Ransomware behaviour".into(),
        severity: Severity::Critical,
        risk: 90,
        techniques: vec![],
        entities: vec![
            Entity::new(EntityKind::Host, "nas"),
            Entity::new(EntityKind::User, "backup"),
        ],
        event_ids: vec![],
        summary: "240 files rewritten with high entropy by /tmp/x".into(),
        server_name: None,
        incident_id: None,
    };
    let app = s.app.clone();
    tokio::task::spawn_blocking(move || app.raise(vec![alert]))
        .await
        .unwrap();
    let app = s.app.clone();
    tokio::task::spawn_blocking(move || app.notify.tick(now + Duration::seconds(11)).unwrap())
        .await
        .unwrap();
    let (_, log) = s.call(&admin, Method::GET, "/api/notify/log", None).await;
    let mails: Vec<&Value> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "incident")
        .collect();
    assert_eq!(mails.len(), 1, "{log}");
    let subject = mails[0]["subject"].as_str().unwrap();
    assert!(
        subject.starts_with("[airgap-secops] CRITICAL "),
        "{subject}"
    );
    assert!(subject.ends_with("(nas)"), "{subject}");
    assert_eq!(mails[0]["recipients"], json!(["alice@example.org"]));
    let (_, detail) = s
        .call(
            &admin,
            Method::GET,
            &format!("/api/notify/log/{}", mails[0]["id"].as_str().unwrap()),
            None,
        )
        .await;
    let text = detail["text"].as_str().unwrap();
    assert!(
        text.contains("https://secops.example/#/incidents/"),
        "{text}"
    );
    assert!(text.contains("Recommended next steps"));

    // A playbook's email step queues through the same outbox.
    let pb = "id: mail-test\nname: Mail test\ntrigger: {type: manual}\nsteps:\n  - id: m\n    kind: email\n    subject: \"Checked {{incident.title}}\"\n    body: \"All good.\"\n";
    let (st, v) = s
        .call(
            &admin,
            Method::PUT,
            "/api/playbooks/mail-test",
            Some(json!({"yaml": pb})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, run) = s
        .call(
            &admin,
            Method::POST,
            "/api/playbooks/mail-test/run",
            Some(json!({"dry_run": false})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{run}");
    assert_eq!(run["status"], "done", "{run}");
    let (_, log) = s.call(&admin, Method::GET, "/api/notify/log", None).await;
    let pbm: Vec<&Value> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "playbook")
        .collect();
    assert_eq!(pbm.len(), 1);
    assert_eq!(
        pbm[0]["subject"], "[airgap-secops] Checked",
        "no incident: the template renders empty"
    );
    // An address nobody configured is refused, and the run fails with the reason.
    let bad = pb.replace(
        "    subject:",
        "    to: [\"thief@evil.example\"]\n    subject:",
    );
    s.call(
        &admin,
        Method::PUT,
        "/api/playbooks/mail-test",
        Some(json!({"yaml": bad})),
    )
    .await;
    let (_, run) = s
        .call(
            &admin,
            Method::POST,
            "/api/playbooks/mail-test/run",
            Some(json!({"dry_run": false})),
        )
        .await;
    assert_eq!(run["status"], "failed", "{run}");
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_containment_from_the_console_is_mailed_with_who_did_it() {
    let s = Server::start().await;
    let admin = s.login("admin").await;
    let now = OffsetDateTime::now_utc();
    let app = s.app.clone();
    tokio::task::spawn_blocking(move || {
        secops_server::notify::on_console(
            &app,
            uuid::Uuid::now_v7(),
            "isolate",
            "isolate web1 for 60 minutes",
            "admin",
            vec!["web1".into()],
            None,
        );
        app.notify.tick(now + Duration::minutes(2)).unwrap();
    })
    .await
    .unwrap();
    let (_, log) = s.call(&admin, Method::GET, "/api/notify/log", None).await;
    let text = log.to_string();
    assert!(
        text.contains("isolate executed by console (admin)"),
        "{log}"
    );
    s.stop().await;
}

#[test]
fn the_sample_config_ships_email_off() {
    let cfg = Config::load(&repo().join("deploy/secops/config.toml")).unwrap();
    assert!(!cfg.notify.enabled);
    assert!(cfg.notify.smtp.is_none());
    assert_eq!(cfg.notify.base_url, "https://secops.example");
    assert_eq!(cfg.notify.mute_max_minutes, 1440);
}
