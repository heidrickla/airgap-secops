//! The crown-jewel sources in the whole server: shipped dashboards installed,
//! a forge line through HTTP ingest raising its crown rule, the Sources API
//! showing the forge as live, and a configured but disabled connector that
//! reads no token and calls nothing.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_server::auth::{self, Role};
use secops_server::{App, Config};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tower::ServiceExt;

const TOKEN: &str = "ingest-token-for-crown-tests-0123456789";
const PASSWORD: &str = "a long crown test password";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

async fn send(router: &Router, req: Request<Body>) -> (StatusCode, Value, Option<String>) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookie,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crown_sources_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("ingest.token");
    std::fs::write(&token_file, format!("{TOKEN}\n")).unwrap();
    let cfg: Config = toml::from_str(&format!(
        r#"
        data_dir = {data:?}
        ui_dir = {ui:?}
        [web]
        bind = "127.0.0.1:0"
        [ingest]
        syslog_udp = "127.0.0.1:0"
        http_token_file = {token:?}
        [detect]
        rules_dir = {rules:?}
        playbooks_dir = {playbooks:?}
        [intel]
        inbox = {inbox:?}
        [crown]
        learning_days = 0
        crown_hosts = ["forge"]
        sensitive_vms = ["vault"]
        [crown.cloudflare]
        enabled = false
        account_id = "0123456789abcdef0123456789abcdef"
        token_file = "/nonexistent/cloudflare.token"
        "#,
        data = dir.path().join("data"),
        ui = repo().join("ui"),
        token = token_file,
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
    // A disabled connector must not need its token file.
    let (app, bg) = App::start(cfg).await.unwrap();
    auth::create_user(&app.db(), "admin", PASSWORD, Role::Admin).unwrap();
    let router = secops_server::router(app.clone());

    let (st, login, cookie) = send(
        &router,
        Request::post("/api/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "admin", "password": PASSWORD}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = cookie.unwrap();
    let get = |path: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };

    let (_, dashboards, _) = send(&router, get("/api/dashboards")).await;
    let ids: Vec<&str> = dashboards
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    for want in [
        "crown-vault",
        "crown-forge",
        "crown-vsphere",
        "crown-homeassistant",
        "crown-cloudflare",
        "crown-linux",
    ] {
        assert!(ids.contains(&want), "{want} not installed: {ids:?}");
    }

    // A shipped dashboard the user deletes stays deleted when the server installs them again.
    let (st, body, _) = send(
        &router,
        Request::builder()
            .method(Method::DELETE)
            .uri("/api/dashboards/crown-cloudflare")
            .header(header::COOKIE, &cookie)
            .header("X-CSRF-Token", login["csrf"].as_str().unwrap())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(
        secops_server::crown::install_dashboards(&app.db()).unwrap(),
        0
    );
    let (_, dashboards, _) = send(&router, get("/api/dashboards")).await;
    assert!(
        !dashboards
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "crown-cloudflare"),
        "{dashboards}"
    );

    let (st, body, _) = send(&router, get("/api/crown/sources")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let sources = body["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 8);
    assert!(sources.iter().all(|s| s["state"] == "waiting"));
    assert_eq!(body["connectors"][0]["name"], "cloudflare");
    assert_eq!(body["connectors"][0]["enabled"], false);
    assert_eq!(body["connectors"][0]["last_pull"], Value::Null);

    let line = r#"10.0.10.15 - alice [15/Dec/2026:10:03:00 +0000] "POST /user/settings/keys HTTP/1.1" 303 0 "-" "Mozilla/5.0""#;
    let (st, body, _) = send(
        &router,
        Request::post("/api/ingest")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!([{"host": "forge", "process": "gitea", "message": line}]).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, alerts, _) = send(&router, get("/api/alerts?rule=forge-key-added")).await;
        let found = alerts
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["rule_id"] == "forge-key-added"));
        if found {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no forge-key-added alert: {alerts}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (_, body, _) = send(&router, get("/api/crown/sources")).await;
    let forge = body["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "forge")
        .unwrap()
        .clone();
    assert_eq!(forge["state"], "ok", "{forge}");
    assert_eq!(forge["events_24h"], 1);
    assert!(forge["last_seen"].is_string());
    assert_eq!(forge["dashboard"], "crown-forge");

    bg.shutdown(&app).await;
}
