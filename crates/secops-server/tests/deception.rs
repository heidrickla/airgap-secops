//! Deception through the whole server: an admin gives an enrolled agent a
//! decoy and a honeytoken file, the agent's policy carries both, the agent
//! reports a decoy login, a sensor sees the token's canary name looked up,
//! a canary URL is fetched without a session, and each becomes a
//! high-severity alert, a touch on the timeline, and an incident that the
//! source address links.

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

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
    headers: axum::http::HeaderMap,
    bytes: Vec<u8>,
    body: Value,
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
            [deception]
            dns_zone = "canary.secops.example"
            url_base = "https://secops.example:8443"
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
        auth::create_user(&app.db(), "viewer", PASSWORD, Role::Viewer).unwrap();
        Server {
            router: secops_server::router(app.clone()),
            app,
            bg: Some(bg),
            cookie: String::new(),
            csrf: String::new(),
            _dir: dir,
        }
    }

    async fn send(&self, req: Request<Body>) -> Reply {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            bytes,
            body,
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::COOKIE, &self.cookie);
        if method != Method::GET {
            b = b.header("x-csrf-token", &self.csrf);
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        };
        self.send(req.unwrap()).await
    }

    async fn login(&mut self, user: &str) {
        let req = Request::post("/api/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": user, "password": PASSWORD}).to_string(),
            ))
            .unwrap();
        let resp = self.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set = resp.headers()[header::SET_COOKIE].to_str().unwrap();
        self.cookie = set.split(';').next().unwrap().to_owned();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        self.csrf = v["csrf"].as_str().unwrap().to_owned();
    }

    async fn agent(&self, method: Method, path: &str, auth: &str, body: Option<Value>) -> Reply {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(match body {
                Some(v) => Body::from(v.to_string()),
                None => Body::empty(),
            })
            .unwrap();
        self.send(req).await
    }

    async fn until<F, Fut>(&self, what: &str, mut f: F) -> Value
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Option<Value>>,
    {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(v) = f().await {
                return v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn alert(&self, rule: &str) -> Value {
        self.until(rule, || async {
            let r = self
                .call(Method::GET, &format!("/api/alerts?rule={rule}"), None)
                .await;
            r.body.as_array().and_then(|a| a.first().cloned())
        })
        .await
    }
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoys_and_honeytokens_end_to_end() {
    let mut s = Server::start().await;
    s.login("admin").await;

    // Enroll an agent.
    let t = s
        .call(
            Method::POST,
            "/api/fleet/tokens",
            Some(json!({"label": "nas01", "hours": 1, "max_uses": 1})),
        )
        .await;
    let token = t.body["token"].as_str().unwrap().to_owned();
    let r = s
        .send(
            Request::post("/api/agent/enroll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"token": token, "hostname": "nas01", "machine_id": "m-1",
                        "os": "Debian", "kernel": "6.12", "version": "0.1.0"})
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let agent_id = r.body["agent_id"].as_str().unwrap().to_owned();
    let auth = format!("Agent {agent_id}:{}", r.body["secret"].as_str().unwrap());
    assert_eq!(r.body["policy"]["deception"]["enabled"], json!(false));

    let ov = s.call(Method::GET, "/api/deception", None).await;
    assert_eq!(ov.status, StatusCode::OK, "{}", ov.body);
    assert_eq!(ov.body["enabled"], json!(true));
    assert_eq!(ov.body["summary"]["dns_zone"], "canary.secops.example");
    assert_eq!(ov.body["protocols"].as_array().unwrap().len(), 8);

    // A decoy SSH service and a planted .env on it.
    let bad = s
        .call(
            Method::POST,
            "/api/deception/listeners",
            Some(json!({"agent_id": "no-such-agent", "protocol": "ssh"})),
        )
        .await;
    assert_eq!(bad.status, StatusCode::NOT_FOUND, "{}", bad.body);
    let l = s
        .call(
            Method::POST,
            "/api/deception/listeners",
            Some(json!({"agent_id": agent_id, "protocol": "ssh", "port": 2222})),
        )
        .await;
    assert_eq!(l.status, StatusCode::CREATED, "{}", l.body);
    let listener_id = l.body["id"].as_str().unwrap().to_owned();
    let tok = s
        .call(
            Method::POST,
            "/api/deception/tokens",
            Some(
                json!({"kind": "env", "label": "billing .env", "agent_id": agent_id,
                "path": "/srv/billing/.env"}),
            ),
        )
        .await;
    assert_eq!(tok.status, StatusCode::CREATED, "{}", tok.body);
    let token_id = tok.body["id"].as_str().unwrap().to_owned();
    let canary_name = tok.body["dns_name"].as_str().unwrap().to_owned();
    assert!(canary_name.ends_with(".canary.secops.example"));

    // The agent's policy carries both; the version moved so it fetches it.
    let p = s.agent(Method::GET, "/api/agent/policy", &auth, None).await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.body);
    let d = &p.body["deception"];
    assert_eq!(d["enabled"], json!(true));
    assert_eq!(d["listeners"][0]["id"], json!(listener_id));
    assert_eq!(d["listeners"][0]["port"], json!(2222));
    assert_eq!(d["files"][0]["path"], json!("/srv/billing/.env"));

    // A viewer sees the inventory but cannot change it.
    let mut v = Server {
        app: s.app.clone(),
        bg: None,
        router: s.router.clone(),
        cookie: String::new(),
        csrf: String::new(),
        _dir: tempfile::tempdir().unwrap(),
    };
    v.login("viewer").await;
    assert_eq!(
        v.call(Method::GET, "/api/deception/listeners", None)
            .await
            .status,
        StatusCode::OK
    );
    let no = v
        .call(
            Method::POST,
            "/api/deception/listeners",
            Some(json!({"agent_id": agent_id, "protocol": "redis"})),
        )
        .await;
    assert_eq!(no.status, StatusCode::FORBIDDEN);
    assert_eq!(
        v.call(
            Method::GET,
            &format!("/api/deception/tokens/{token_id}/file"),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // The agent reports a decoy login; it may not claim DNS touches.
    let events = json!([
        {"id": uuid::Uuid::now_v7(), "time": now(), "received": now(), "source": "agent",
         "kind": "deception.ssh", "host": "spoofed", "severity": "high",
         "action": "login_attempt", "src_ip": "10.9.8.7", "dst_ip": "10.0.0.5",
         "message": "10.9.8.7 tried root on decoy ssh-2222",
         "fields": {"deception.listener_id": listener_id, "deception.usernames": "root",
                    "deception.password_hashes": "00112233445566778899aabbccddeeff",
                    "source.port": "50111", "destination.port": "2222",
                    "network.community_id": "1:test"}},
        {"id": uuid::Uuid::now_v7(), "time": now(), "received": now(), "source": "agent",
         "kind": "deception.dns", "host": "x", "severity": "high", "message": "forged"},
    ]);
    let r = s
        .agent(Method::POST, "/api/agent/events", &auth, Some(events))
        .await;
    assert_eq!(r.body, json!({"accepted": 1, "refused": 1}));
    let a = s.alert("deception-decoy-service-touched").await;
    assert_eq!(a["severity"], "high");
    let incident = a["incident_id"].as_str().unwrap().to_owned();

    // A sensor sees the .env's database host looked up from the same host:
    // a derived deception.dns touch, its own alert, the same incident.
    let mut lookup = secops_core::Event::new("sensor", "sensor01", "dns query");
    lookup.kind = "ndr.dns".into();
    lookup.src_ip = Some("10.9.8.7".into());
    lookup.dst_ip = Some("10.0.0.53".into());
    lookup
        .fields
        .insert("dns.question.name".into(), canary_name.clone());
    s.app.submit(vec![lookup]).await.unwrap();
    let a = s.alert("deception-canary-name-or-url").await;
    assert_eq!(a["incident_id"].as_str(), Some(incident.as_str()), "{a}");

    let touches = s
        .until("both touches", || async {
            let r = s.call(Method::GET, "/api/deception/touches", None).await;
            (r.body.as_array().map(Vec::len) == Some(2)).then_some(r.body)
        })
        .await;
    let ssh = touches
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["kind"] == "deception.ssh")
        .unwrap();
    assert_eq!(ssh["agent_id"], json!(agent_id));
    assert_eq!(ssh["host"], "nas01", "the host is the server's to set");
    assert_eq!(ssh["target"], "ssh-2222");
    assert_eq!(ssh["incidents"][0]["id"], json!(incident));
    let dns = touches
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["kind"] == "deception.dns")
        .unwrap();
    assert_eq!(dns["token_id"], json!(token_id));

    let one = s
        .call(
            Method::GET,
            &format!("/api/deception/tokens/{token_id}"),
            None,
        )
        .await;
    assert_eq!(one.body["touches"], json!(1));
    assert_eq!(one.body["touch_history"].as_array().unwrap().len(), 1);
    let list = s.call(Method::GET, "/api/deception/listeners", None).await;
    assert_eq!(list.body[0]["touches"], json!(1));
    assert_eq!(list.body[0]["hostname"], "nas01");
    assert!(
        ["pending", "listening"].contains(&list.body[0]["status"].as_str().unwrap()),
        "{}",
        list.body[0]
    );

    // The token's file downloads for an analyst or admin.
    let f = s
        .call(
            Method::GET,
            &format!("/api/deception/tokens/{token_id}/file"),
            None,
        )
        .await;
    assert_eq!(f.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&f.bytes).contains(&format!("@{canary_name}:5432/")));
    assert!(
        f.headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("filename=\".env\"")
    );

    // A canary URL answers anyone with a pixel, and a known one alerts.
    let u = s
        .call(
            Method::POST,
            "/api/deception/tokens",
            Some(json!({"kind": "url", "label": "wiki link"})),
        )
        .await;
    let url = u.body["url"].as_str().unwrap().to_owned();
    let path = url.trim_start_matches("https://secops.example:8443");
    let fetch = |p: String| {
        let mut req = Request::get(p)
            .header(header::USER_AGENT, "curl/8.5.0")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(
            "10.9.8.20:41000".parse::<SocketAddr>().unwrap(),
        ));
        req
    };
    let r = s.send(fetch(format!("{path}/logo.png"))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "image/gif");
    let unknown = s.send(fetch("/api/deception/t/notarealslug".into())).await;
    assert_eq!((unknown.status, unknown.bytes), (StatusCode::OK, r.bytes));
    let a = s
        .until("the canary URL alert", || async {
            let r = s
                .call(
                    Method::GET,
                    "/api/alerts?rule=deception-canary-name-or-url",
                    None,
                )
                .await;
            r.body.as_array().and_then(|a| {
                a.iter()
                    .find(|x| x["summary"].as_str().unwrap_or("").contains("10.9.8.20"))
                    .cloned()
            })
        })
        .await;
    assert!(a["summary"].as_str().unwrap().contains("wiki link"), "{a}");

    // Removing the decoy takes it out of the policy.
    let del = s
        .call(
            Method::DELETE,
            &format!("/api/deception/listeners/{listener_id}"),
            None,
        )
        .await;
    assert_eq!(del.status, StatusCode::NO_CONTENT);
    let p = s.agent(Method::GET, "/api/agent/policy", &auth, None).await;
    assert_eq!(p.body["deception"]["listeners"], json!([]));
    assert_eq!(
        p.body["deception"]["enabled"],
        json!(true),
        "the file is still planted"
    );

    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
