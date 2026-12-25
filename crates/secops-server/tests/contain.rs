//! Network containment through the HTTP API, in-process, against the UniFi
//! stand-in from secops-contain's `mock` feature: an analyst's block from an
//! alert with its expiry, audit entry and timeline line; the protected list
//! refusing the gateway; release; the asset link; and a playbook whose
//! approval step an analyst approved blocking through the `unifi` connector.
//! Blackholing: the confirm dialog's check with its peer count from flow
//! records, refusals, an analyst's blackhole and release, and the reworked
//! brute-force-triage playbook choosing blackhole or block by the source.
//! Nothing here reaches a real UniFi console.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_case::Caller;
use secops_contain::mock::{self, MockUnifi};
use secops_core::{Alert, Entity, EntityKind, Event, Severity};
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "a long test password";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Server {
    app: Arc<App>,
    bg: Option<Background>,
    router: Router,
    cookie: String,
    csrf: String,
    _dir: tempfile::TempDir,
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
}

impl Server {
    async fn start(unifi: &MockUnifi) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("unifi.key");
        std::fs::write(&key, format!("{}\n", mock::KEY)).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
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
            [unifi]
            enabled = true
            url = {url:?}
            api_key_file = {key:?}
            protected_macs = ["aa:bb:cc:00:00:03"]
            "#,
            data = dir.path().join("data"),
            ui = repo().join("ui"),
            rules = repo().join("rules"),
            playbooks = repo().join("playbooks"),
            inbox = dir.path().join("inbox"),
            url = unifi.url(),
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
        let mut s = Server {
            router: secops_server::router(app.clone()),
            app,
            bg: Some(bg),
            cookie: String::new(),
            csrf: String::new(),
            _dir: dir,
        };
        let r = s
            .call(
                Method::POST,
                "/api/login",
                Some(json!({"username": "admin", "password": PASSWORD})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        s.csrf = r.body["csrf"].as_str().unwrap().to_owned();
        s
    }

    async fn call(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut b = Request::builder().method(method.clone()).uri(path);
        if !self.cookie.is_empty() {
            b = b.header(header::COOKIE, &self.cookie);
        }
        if method != Method::GET && !self.csrf.is_empty() {
            b = b.header("x-csrf-token", &self.csrf);
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        };
        let resp = self.router.clone().oneshot(req.unwrap()).await.unwrap();
        let status = resp.status();
        if let Some(c) = resp.headers().get(header::SET_COOKIE) {
            self.cookie = c.to_str().unwrap().split(';').next().unwrap().to_owned();
        }
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn get(&mut self, path: &str) -> Value {
        let r = self.call(Method::GET, path, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        r.body
    }

    /// Raises an alert naming `ip` and returns it with its incident.
    fn alert(&self, ip: &str) -> (Uuid, Uuid) {
        self.alert_naming(vec![
            Entity::new(EntityKind::Ip, ip),
            Entity::new(EntityKind::Ip, "203.0.113.66"),
        ])
    }

    fn alert_naming(&self, entities: Vec<Entity>) -> (Uuid, Uuid) {
        let a = Alert {
            id: Uuid::now_v7(),
            time: OffsetDateTime::now_utc(),
            rule_id: "contain-test".into(),
            title: "Beacon from a new device".into(),
            severity: Severity::High,
            risk: 40,
            techniques: vec![],
            entities,
            event_ids: vec![],
            summary: "test".into(),
            server_name: None,
            incident_id: None,
        };
        let id = a.id;
        self.app.raise(vec![a]);
        let stored = secops_case::get_alert(&self.app.db(), id, &Caller::system()).unwrap();
        (id, stored.incident_id.unwrap())
    }

    fn audit_actions(&self) -> Vec<String> {
        let conn = self.app.db();
        let mut st = conn
            .prepare("SELECT action FROM audit WHERE action LIKE 'contain.%' ORDER BY rowid")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn containment_end_to_end() {
    let unifi = MockUnifi::with_key();
    let mut s = Server::start(&unifi).await;

    let st = s.get("/api/contain/status").await;
    assert_eq!(st["enabled"], true);
    assert_eq!(st["default_minutes"], 60);
    assert!(
        st["protected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["mac"] == "aa:bb:cc:00:00:03")
    );
    // The playbook connector row is there for playbooks to name.
    let c = s.get("/api/connectors/unifi").await;
    assert_eq!(c["kind"], "unifi");

    // The Contain dialog's candidates: the alert's addresses with their clients.
    let (alert, incident) = s.alert("10.0.20.51");
    let cand = s
        .get(&format!("/api/contain/candidates?alert={alert}"))
        .await;
    let list = cand["candidates"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["client"]["mac"], mock::TV_MAC);
    assert_eq!(list[0]["client"]["protected"], false);
    assert!(
        list[1]["client"].is_null(),
        "the outside address is no client"
    );

    // A dry run says what would happen and changes nothing.
    let r = s
        .call(
            Method::POST,
            "/api/contain",
            Some(json!({"ip": "10.0.20.51", "alert_id": alert, "minutes": 240, "dry_run": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["dry_run"], true);
    assert!(unifi.state().commands().is_empty());

    // The analyst's click blocks at once, for the chosen time.
    let r = s
        .call(
            Method::POST,
            "/api/contain",
            Some(json!({"ip": "10.0.20.51", "alert_id": alert, "minutes": 240, "reason": "beaconing"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["state"], "active");
    assert_eq!(r.body["approved_by"], "admin");
    assert_eq!(r.body["incident_id"], json!(incident));
    let left = r.body["seconds_left"].as_i64().unwrap();
    assert!((239 * 60..=240 * 60).contains(&left), "{left}");
    assert!(unifi.state().is_blocked(mock::TV_MAC));
    let detail = s.get(&format!("/api/incidents/{incident}")).await;
    assert!(
        detail["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["text"].as_str().unwrap_or("").starts_with("Blocked ")),
        "{detail}"
    );
    let active = s.get("/api/contain?state=active").await;
    assert_eq!(active.as_array().unwrap().len(), 1);

    // A second block of the same client is a conflict.
    let r = s
        .call(
            Method::POST,
            "/api/contain",
            Some(json!({"mac": mock::TV_MAC, "alert_id": alert})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);

    // Protected: the gateway and a configured MAC, refused with the reason.
    for (mac, why) in [
        (mock::GATEWAY_MAC, "the gateway"),
        ("aa:bb:cc:00:00:03", "protected_macs"),
    ] {
        let r = s
            .call(
                Method::POST,
                "/api/contain",
                Some(json!({"mac": mac, "incident_id": incident})),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
        assert!(
            r.body["error"].as_str().unwrap().contains(why),
            "{}",
            r.text
        );
    }
    let chk = s
        .get(&format!("/api/contain/check?mac={}", mock::SWITCH_MAC))
        .await;
    assert_eq!(chk["protected"], true);
    // A containment must name an alert or incident.
    let r = s
        .call(
            Method::POST,
            "/api/contain",
            Some(json!({"mac": mock::PHONE_MAC})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    // The asset link: where it is connected and its containment.
    // A blocked client drops off the air, so UniFi only knows it from history.
    let a = s.get(&format!("/api/contain/asset/{}", mock::TV_MAC)).await;
    assert_eq!(a["matched_by"], "mac");
    assert_eq!(a["open"]["id"], json!(id));
    let a = s
        .get(&format!("/api/contain/asset/{}", mock::PHONE_MAC))
        .await;
    assert_eq!(a["client"]["uplink"]["name"], "U6 Pro - Office");
    assert_eq!(a["client"]["network"], "IoT");
    assert!(a["open"].is_null());
    let clients = s.get("/api/contain/clients?q=10.0.20").await;
    let tv = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mac"] == mock::TV_MAC)
        .unwrap();
    assert_eq!(tv["containment"]["state"], "active");

    // Release now.
    let r = s
        .call(
            Method::POST,
            &format!("/api/contain/{id}/release"),
            Some(json!({"reason": "cleaned"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["state"], "released");
    assert!(!unifi.state().is_blocked(mock::TV_MAC));
    let past = s.get("/api/contain?state=past").await;
    assert_eq!(past.as_array().unwrap().len(), 1);

    // A playbook whose approval step an analyst approved blocks through the
    // unifi connector, recorded with that analyst as the approver.
    let yaml = format!(
        r#"id: contain-test
name: Contain test
enabled: true
trigger:
  type: manual
steps:
  - id: ok
    kind: approve
    prompt: Block the phone?
    next: block
  - id: block
    kind: action
    connector: unifi
    action: block_client
    params:
      mac: '{phone}'
      minutes: 30
      incident: '{{{{incident.id}}}}'
      run: '{{{{run.id}}}}'
      author: 'playbook:{{{{run.playbook}}}}'
"#,
        phone = mock::PHONE_MAC
    );
    let r = s
        .call(
            Method::PUT,
            "/api/playbooks/contain-test",
            Some(json!({"yaml": yaml})),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let r = s
        .call(
            Method::POST,
            "/api/playbooks/contain-test/run",
            Some(json!({"incident_id": incident})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["status"], "waiting_approval", "{}", r.text);
    let run = r.body["id"].as_str().unwrap().to_owned();
    assert!(!unifi.state().is_blocked(mock::PHONE_MAC));
    let r = s
        .call(
            Method::POST,
            &format!("/api/runs/{run}/approve"),
            Some(json!({"approve": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["status"], "done", "{}", r.text);
    assert!(unifi.state().is_blocked(mock::PHONE_MAC));
    let mine = s
        .get(&format!("/api/contain?mac={}", mock::PHONE_MAC))
        .await;
    assert_eq!(mine[0]["approved_by"], "admin");
    assert_eq!(mine[0]["requested_by"], "playbook:contain-test");
    assert_eq!(mine[0]["run_id"], json!(run));

    assert_eq!(
        s.audit_actions(),
        vec![
            "contain.block",
            "contain.refused",
            "contain.refused",
            "contain.release",
            "contain.block"
        ]
    );

    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}

fn event(kind: &str, src: &str, dst: &str) -> Event {
    let mut e = Event::new("test", "sensor", &format!("{src} -> {dst}"));
    e.kind = kind.into();
    e.src_ip = Some(src.into());
    e.dst_ip = Some(dst.into());
    e
}

fn failures(src: &str, n: usize) -> Vec<Event> {
    (0..n)
        .map(|i| {
            let mut e = Event::new("syslog", "bastion", "Failed password");
            e.kind = "sshd".into();
            e.action = Some("login_failure".into());
            e.src_ip = Some(src.into());
            e.user = Some(format!("user{}", i % 5));
            e
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blackholing_end_to_end() {
    let unifi = MockUnifi::with_key();
    let mut s = Server::start(&unifi).await;
    let st = s.get("/api/contain/status").await;
    assert_eq!(st["blackhole"]["enabled"], true);
    assert_eq!(st["blackhole"]["cloudflare_allowed"], false);

    // Two internal hosts talked out to 203.0.113.7; it reached a third.
    let mut events = vec![
        event("ndr.conn", "10.0.20.50", "203.0.113.7"),
        event("ndr.conn", "10.0.20.50", "203.0.113.7"),
        event("ndr.flow", "10.0.20.51", "203.0.113.7"),
        event("ndr.flow", "203.0.113.7", "10.0.10.61"),
        event("ndr.conn", "10.0.20.50", "198.51.100.44"),
    ];
    events.extend(failures("203.0.113.9", 60));
    events.extend(failures("10.0.20.50", 60));
    s.app.store.append(&events).unwrap();
    s.app.store.commit().unwrap();

    let (alert, incident) = s.alert_naming(vec![Entity::new(EntityKind::Ip, "203.0.113.7")]);
    let chk = s
        .get("/api/contain/blackhole/check?target=203.0.113.7")
        .await;
    assert_eq!(chk["allowed"], true, "{chk}");
    assert_eq!(chk["peers"]["hosts"], 3, "{chk}");
    assert_eq!(chk["peers"]["connections"], 4, "{chk}");
    let chk = s
        .get("/api/contain/blackhole/check?target=10.0.20.50")
        .await;
    assert_eq!(chk["allowed"], false);
    assert!(chk["reason"].as_str().unwrap().contains("RFC 1918"));
    let chk = s
        .get("/api/contain/blackhole/check?target=203.0.112.0/23")
        .await;
    assert_eq!(chk["wide_required"], true);

    // Refusals are 409 with the reason; nothing reaches UniFi.
    for (target, why) in [
        ("10.0.20.50", "RFC 1918"),
        ("104.16.1.1", "Cloudflare"),
        (mock::WAN_IP, "WAN"),
        ("203.0.112.0/23", "wide flag"),
    ] {
        let r = s
            .call(
                Method::POST,
                "/api/contain",
                Some(json!({"action": "blackhole", "target": target, "alert_id": alert})),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{target}: {}", r.text);
        assert!(
            r.body["error"].as_str().unwrap().contains(why),
            "{}",
            r.text
        );
    }
    assert!(unifi.state().v1_calls().is_empty());

    // The analyst's click blackholes at once.
    let r = s
        .call(
            Method::POST,
            "/api/contain",
            Some(
                json!({"action": "blackhole", "target": "203.0.113.7", "alert_id": alert,
                        "minutes": 60, "reason": "C2"}),
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["action"], "blackhole");
    assert_eq!(r.body["state"], "active");
    assert_eq!(r.body["peers"], 3);
    assert_eq!(r.body["addresses"], json!(["203.0.113.7"]));
    assert_eq!(
        unifi
            .state()
            .list_members("airgap-secops-blackhole-ipv4")
            .unwrap(),
        vec!["192.0.2.1", "203.0.113.7"]
    );
    let detail = s.get(&format!("/api/incidents/{incident}")).await;
    assert!(
        detail["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["text"]
                .as_str()
                .unwrap_or("")
                .starts_with("Blackholed 203.0.113.7")),
        "{detail}"
    );
    let r = s
        .call(
            Method::POST,
            &format!("/api/contain/{id}/release"),
            Some(json!({"reason": "done"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["state"], "released");
    assert_eq!(
        unifi
            .state()
            .list_members("airgap-secops-blackhole-ipv4")
            .unwrap(),
        vec!["192.0.2.1"]
    );

    // brute-force-triage: an outside source is blackholed after approval.
    let (_, outside) = s.alert_naming(vec![Entity::new(EntityKind::Ip, "203.0.113.9")]);
    let r = s
        .call(
            Method::POST,
            "/api/playbooks/brute-force-triage/run",
            Some(json!({"incident_id": outside})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["status"], "waiting_approval", "{}", r.text);
    let run = r.body["id"].as_str().unwrap().to_owned();
    let r = s
        .call(
            Method::POST,
            &format!("/api/runs/{run}/approve"),
            Some(json!({"approve": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["status"], "done", "{}", r.text);
    let all = s.get(&format!("/api/contain?incident={outside}")).await;
    let hole = &all[0];
    assert_eq!(hole["action"], "blackhole");
    assert_eq!(hole["target"], "203.0.113.9");
    assert_eq!(hole["minutes"], 240);
    assert_eq!(hole["approved_by"], "admin");
    assert_eq!(hole["requested_by"], "playbook:brute-force-triage");
    assert!(
        unifi
            .state()
            .list_members("airgap-secops-blackhole-ipv4")
            .unwrap()
            .contains(&"203.0.113.9".to_owned())
    );
    assert!(unifi.state().commands().is_empty(), "no client was blocked");

    // An internal source takes the block_client branch (dry run).
    let (_, inside) = s.alert_naming(vec![Entity::new(EntityKind::Ip, "10.0.20.50")]);
    let r = s
        .call(
            Method::POST,
            "/api/playbooks/brute-force-triage/run",
            Some(json!({"incident_id": inside, "dry_run": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let outputs: Vec<String> = r.body["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|st| st["output"].as_str().unwrap_or("").to_owned())
        .collect();
    assert!(
        outputs.iter().any(|o| o.contains("block_client")),
        "{outputs:?}"
    );
    assert!(
        !outputs.iter().any(|o| o.contains("blackhole_address")),
        "{outputs:?}"
    );

    let actions = s.audit_actions();
    for want in [
        "contain.refused",
        "contain.blackhole_setup",
        "contain.blackhole",
        "contain.release",
    ] {
        assert!(actions.contains(&want.to_owned()), "{want}: {actions:?}");
    }
    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
