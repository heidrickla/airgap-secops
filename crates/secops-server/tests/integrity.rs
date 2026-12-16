//! Tamper evidence in the whole server: rows and a sealed event day are
//! chained, checkpoints reach a mock Graylog over GELF and a witness file,
//! the API and the CLI verify them, and a tampered row raises a critical alert.

use axum::Router;
use axum::body::Body;
use axum::extract::Query;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_integrity::STREAMS;
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const PASSWORD: &str = "a long test password";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// GELF messages the mock Graylog received over TCP.
type Received = Arc<Mutex<Vec<Value>>>;

/// A GELF TCP input and the search API, enough for the witness and the puller.
async fn mock_graylog() -> (String, String, Received) {
    let got: Received = Arc::default();
    let gelf = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gelf_addr = gelf.local_addr().unwrap().to_string();
    let g = got.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = gelf.accept().await {
            let mut buf = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf).await;
            for m in buf.split(|b| *b == 0).filter(|m| !m.is_empty()) {
                g.lock().unwrap().push(serde_json::from_slice(m).unwrap());
            }
        }
    });
    let g = got.clone();
    let api = Router::new().route(
        "/api/search/universal/absolute",
        axum::routing::get(move |Query(q): Query<HashMap<String, String>>| {
            let g = g.clone();
            async move {
                let wanted = q.get("query").is_some_and(|s| s.contains("airgap_integrity"))
                    && q.get("offset").is_none_or(|o| o == "0");
                let messages: Vec<Value> = if wanted {
                    g.lock()
                        .unwrap()
                        .iter()
                        .map(|m| json!({"message": {"integrity_checkpoint": m["_integrity_checkpoint"]}}))
                        .collect()
                } else {
                    Vec::new()
                };
                axum::Json(json!({"messages": messages}))
            }
        }),
    );
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(http, api).await.unwrap() });
    (url, gelf_addr, got)
}

/// The `verify` command, on its own thread as it runs its own runtime.
fn cli_verify(cfg: &Config, deep: bool) -> bool {
    let cfg = cfg.clone();
    std::thread::spawn(move || {
        secops_server::integrity::verify_command(&cfg, deep, false, None).unwrap()
    })
    .join()
    .unwrap()
}

struct Server {
    app: Arc<App>,
    bg: Option<Background>,
    router: Router,
    cookie: String,
    csrf: String,
    dir: tempfile::TempDir,
}

impl Server {
    async fn start(graylog_url: &str, gelf: &str) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("graylog.token");
        std::fs::write(&token, "graylog-token-for-tests\n").unwrap();
        let cfg: Config = toml::from_str(&format!(
            r#"
            data_dir = {data:?}
            ui_dir = {ui:?}
            [web]
            bind = "127.0.0.1:0"
            [ingest]
            syslog_udp = "127.0.0.1:0"
            [graylog]
            url = {graylog_url:?}
            token_file = {token:?}
            [detect]
            rules_dir = {rules:?}
            playbooks_dir = {playbooks:?}
            [intel]
            inbox = {inbox:?}
            [integrity]
            graylog_gelf = {gelf:?}
            witness_file = {witness:?}
            "#,
            data = dir.path().join("data"),
            ui = repo().join("ui"),
            rules = repo().join("rules"),
            playbooks = repo().join("playbooks"),
            inbox = dir.path().join("inbox"),
            witness = dir.path().join("witness.log"),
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
            dir,
        };
        let r = s
            .call(
                Method::POST,
                "/api/login",
                Some(json!({"username": "admin", "password": PASSWORD})),
            )
            .await;
        assert_eq!(r.0, StatusCode::OK);
        s.csrf = r.1["csrf"].as_str().unwrap().to_owned();
        s
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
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
        let resp = self.router.clone().oneshot(req.unwrap()).await.unwrap();
        if let Some(c) = resp.headers().get(header::SET_COOKIE) {
            self.cookie = c.to_str().unwrap().split(';').next().unwrap().to_owned();
        }
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn verify(&mut self, deep: bool) -> Value {
        let (st, body) = self
            .call(
                Method::POST,
                "/api/integrity/verify",
                Some(json!({"deep": deep})),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        body
    }

    fn sweep(&self) {
        self.app.integrity.sweep(&self.app.store);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chains_checkpoints_witnesses_verifies_and_alerts() {
    let (graylog, gelf, received) = mock_graylog().await;
    let mut s = Server::start(&graylog, &gelf).await;

    // An audited write, and a day of events that has ended.
    let (st, _) = s
        .call(
            Method::POST,
            "/api/users",
            Some(
                json!({"username": "ana", "password": "another long password", "role": "analyst"}),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let day = time::OffsetDateTime::now_utc() - time::Duration::days(2);
    let events: Vec<_> = (0..3)
        .map(|i| {
            let mut e = secops_core::Event::new("syslog", "web1", &format!("event {i}"));
            e.time = day;
            e
        })
        .collect();
    s.app.store.append(&events).unwrap();
    s.app.store.commit().unwrap();
    s.sweep();
    s.app.integrity.checkpoint(&STREAMS);
    s.app.integrity.deliver_graylog().await;
    // The background sweeper may seal the day first and checkpoint the
    // partitions stream on its own: count what the server signed.
    let (_, all) = s
        .call(Method::GET, "/api/integrity/checkpoints?limit=5000", None)
        .await;
    let signed = all.as_array().unwrap().len();
    assert!((5..=6).contains(&signed), "{all}");
    // The mock reads each connection to its end before it counts it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while received.lock().unwrap().len() < signed {
        assert!(std::time::Instant::now() < deadline, "GELF copies arrive");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        received.lock().unwrap().len(),
        signed,
        "one GELF message per checkpoint"
    );
    assert_eq!(
        std::fs::read_to_string(s.dir.path().join("witness.log"))
            .unwrap()
            .lines()
            .count(),
        signed
    );

    let (st, status) = s.call(Method::GET, "/api/integrity", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status["key"]["present"], true);
    assert!(
        status["key"]["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ed25519 ")
    );
    let chains = status["chains"].as_array().unwrap();
    assert_eq!(
        chains
            .iter()
            .map(|c| c["stream"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["audit", "alerts", "cases", "incidents", "partitions"]
    );
    assert!(chains[0]["records"].as_u64().unwrap() >= 2, "{status}");
    assert_eq!(chains[4]["records"], 1, "the ended day is sealed: {status}");
    assert!(status["last_checkpoint"]["signature"].is_string());
    let witnesses = status["witnesses"].as_array().unwrap();
    assert_eq!(witnesses.len(), 2);
    assert!(
        witnesses
            .iter()
            .all(|w| w["pending"] == 0 && w["last_error"].is_null()),
        "{status}"
    );
    let (_, cps) = s
        .call(
            Method::GET,
            "/api/integrity/checkpoints?stream=audit&limit=5",
            None,
        )
        .await;
    assert_eq!(cps.as_array().unwrap().len(), 1);
    assert_eq!(
        s.call(Method::GET, "/api/integrity/checkpoints?stream=nope", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let r = s.verify(true).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        r["partitions_checked"],
        json!([secops_store::day_name(day.date())])
    );
    assert_eq!(r["witnesses"][0]["kind"], "graylog");
    assert_eq!(r["witnesses"][0]["checkpoints"], signed);
    assert!(cli_verify(&s.app.cfg, true));

    // Someone covers their tracks in the audit log.
    s.app
        .db()
        .execute(
            "UPDATE audit SET detail = 'role viewer' WHERE action = 'user.create'",
            [],
        )
        .unwrap();
    let r = s.verify(false).await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["first_break"]["kind"], "altered");
    assert_eq!(r["first_break"]["stream"], "audit");
    assert!(
        r["first_break"]["message"]
            .as_str()
            .unwrap()
            .contains("detail differ"),
        "{r}"
    );
    let alerts = |a: &Value| {
        a.as_array()
            .unwrap()
            .iter()
            .filter(|x| x["rule_id"] == "integrity-break")
            .cloned()
            .collect::<Vec<_>>()
    };
    let (_, list) = s.call(Method::GET, "/api/alerts", None).await;
    let raised = alerts(&list);
    assert_eq!(raised.len(), 1, "{list}");
    assert_eq!(raised[0]["severity"], "critical");
    s.verify(false).await;
    let (_, list) = s.call(Method::GET, "/api/alerts", None).await;
    assert_eq!(alerts(&list).len(), 1, "the same break alerts once a day");
    assert!(!cli_verify(&s.app.cfg, false));

    // A sealed day removed inside the retention window.
    std::fs::remove_dir_all(s.app.store.root().join(secops_store::day_name(day.date()))).unwrap();
    let r = s.verify(false).await;
    assert!(
        r["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "deleted" && i["stream"] == "partitions"),
        "{r}"
    );
    let (_, status) = s.call(Method::GET, "/api/integrity", None).await;
    assert_eq!(status["last_verify"]["ok"], false);
    assert!(
        status["last_verify"]["time"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );

    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
