//! The Updates API in-process: bundle upload and inbox with signature checks, appliance
//! check-ins and reports, a rollout that halts on a failure, patch now's typed confirmation,
//! and the unauthenticated health endpoint the helper's post-flight reads.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_server::auth::{self, Role};
use secops_server::{App, Config};
use secops_update::bundle::{
    self, BuildInfo, FileKind, MinCompatible, SigningKey, Source, SourceData,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower::ServiceExt;

const PASSWORD: &str = "a long test password";
const APPLIANCE: &str = "appliance-token-for-tests-0123456789";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn bundle_bytes(key: &SigningKey, version: &str) -> Vec<u8> {
    let mut out = Vec::new();
    bundle::build(
        BuildInfo {
            version: version.parse().unwrap(),
            created: "2026-12-15T00:00:00Z".into(),
            min_compatible: MinCompatible {
                server: "0.1.0".parse().unwrap(),
                sensor: "0.1.0".parse().unwrap(),
                agent: "0.1.0".parse().unwrap(),
            },
            migrations: vec![],
        },
        vec![
            Source {
                path: "bin/airgap-sensor".into(),
                kind: FileKind::Sensor,
                mode: 0o755,
                data: SourceData::Bytes(format!("sensor {version}").into_bytes()),
            },
            Source {
                path: "bin/airgap-secops".into(),
                kind: FileKind::Server,
                mode: 0o755,
                data: SourceData::Bytes(format!("server {version}").into_bytes()),
            },
        ],
        key,
        &mut out,
    )
    .unwrap();
    out
}

struct Server {
    app: Arc<App>,
    router: Router,
    cookie: String,
    csrf: String,
    dir: tempfile::TempDir,
}

impl Server {
    async fn start(key: &SigningKey) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        std::fs::write(p("release.pub"), key.public().to_text()).unwrap();
        std::fs::write(p("appliance.token"), format!("{APPLIANCE}\n")).unwrap();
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
            inbox = {intel:?}
            [updates]
            public_key_file = {pubkey:?}
            bundles_dir = {bundles:?}
            inbox = {inbox:?}
            appliance_token_file = {token:?}
            requests_dir = {requests:?}
            "#,
            data = p("data"),
            ui = repo().join("ui"),
            rules = repo().join("rules"),
            playbooks = repo().join("playbooks"),
            intel = p("intel"),
            pubkey = p("release.pub"),
            bundles = p("bundles"),
            inbox = p("inbox"),
            token = p("appliance.token"),
            requests = p("requests"),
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
        let (app, _bg) = App::start(cfg).await.unwrap();
        auth::create_user(&app.db(), "admin", PASSWORD, Role::Admin).unwrap();
        let mut s = Server {
            router: secops_server::router(app.clone()),
            app,
            cookie: String::new(),
            csrf: String::new(),
            dir,
        };
        let r = s
            .raw(
                Request::post("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"username": "admin", "password": PASSWORD}).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        s.cookie = r.2.split(';').next().unwrap().to_owned();
        s.csrf = r.1["csrf"].as_str().unwrap().to_owned();
        s
    }

    async fn raw(&self, req: Request<Body>) -> (StatusCode, Value, String) {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            cookie,
        )
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf);
        if body.is_some() {
            b = b.header(header::CONTENT_TYPE, "application/json");
        }
        let req = b
            .body(
                body.map(|v| Body::from(v.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let (s, v, _) = self.raw(req).await;
        (s, v)
    }

    async fn upload(&self, data: &[u8]) -> (StatusCode, Value) {
        let boundary = "airgapboundary7f3a";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"r.agb\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let req = Request::post("/api/updates/bundles")
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap();
        let (s, v, _) = self.raw(req).await;
        (s, v)
    }

    async fn appliance(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::post(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (s, v, _) = self.raw(req).await;
        (s, v)
    }
}

fn checkin(name: &str, role: &str, snap: &str) -> Value {
    json!({
        "name": name, "role": role, "os_snapshot": snap, "versions": {"sensor": "0.1.0"},
        "window": {"start": "03:00", "end": "05:00", "utc_offset_minutes": 0},
        "packages": [["openssl", "3.4.0-1"]],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundles_checkins_rollouts_and_patch_now() {
    let key = SigningKey::from_pkcs8(&SigningKey::generate_pkcs8().unwrap()).unwrap();
    let other = SigningKey::from_pkcs8(&SigningKey::generate_pkcs8().unwrap()).unwrap();
    let s = Server::start(&key).await;

    // The health endpoint needs no session.
    let (st, v, _) = s
        .raw(
            Request::get("/api/updates/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        (v["status"].as_str(), v["db"].as_bool()),
        (Some("ok"), Some(true))
    );

    // A good bundle is taken; a tampered one and one from another key are not.
    let good = bundle_bytes(&key, "0.2.0");
    let (st, v) = s.upload(&good).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let sha = v["bundle"]["sha256"].as_str().unwrap().to_owned();
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 3] ^= 1;
    let (st, v) = s.upload(&bad).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        v["error"].as_str().unwrap_or_default().contains("sha256"),
        "{v}"
    );
    let (st, v) = s.upload(&bundle_bytes(&other, "0.4.0")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        v["error"]
            .as_str()
            .unwrap_or_default()
            .contains("signature"),
        "{v}"
    );

    // The inbox takes a dropped file on the next tick.
    std::fs::create_dir_all(s.dir.path().join("inbox")).unwrap();
    std::fs::write(
        s.dir.path().join("inbox/r3.agb"),
        bundle_bytes(&key, "0.3.0"),
    )
    .unwrap();
    std::fs::write(
        s.dir.path().join("inbox/evil.agb"),
        bundle_bytes(&other, "0.9.0"),
    )
    .unwrap();
    secops_server::updates::tick(&s.app).await;
    let (_, v) = s.call(Method::GET, "/api/updates/bundles", None).await;
    let versions: Vec<&str> = v["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["version"].as_str().unwrap())
        .collect();
    assert!(
        versions.contains(&"0.2.0") && versions.contains(&"0.3.0") && !versions.contains(&"0.9.0"),
        "{versions:?}"
    );
    assert!(s.dir.path().join("inbox/refused/evil.agb").exists());

    // Appliances need the appliance token.
    let (st, _) = s
        .appliance(
            "wrong",
            "/api/updates/appliance/checkin",
            checkin("sensor1", "sensor", "2026-12-01"),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, v) = s
        .appliance(
            APPLIANCE,
            "/api/updates/appliance/checkin",
            checkin("sensor1", "sensor", "2026-12-01"),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["os_target"].is_null());
    s.appliance(
        APPLIANCE,
        "/api/updates/appliance/checkin",
        checkin("sensor2", "sensor", "2026-12-01"),
    )
    .await;

    // An OS rollout releases the canary only.
    let (st, v) = s
        .call(
            Method::POST,
            "/api/updates/rollouts",
            Some(json!({"kind": "os", "target": "2026-12-14"})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let id = v["rollout"]["id"].as_str().unwrap().to_owned();
    let (_, v) = s
        .appliance(
            APPLIANCE,
            "/api/updates/appliance/checkin",
            checkin("sensor1", "sensor", "2026-12-01"),
        )
        .await;
    assert_eq!(v["os_target"], "2026-12-14");
    let (_, v) = s
        .appliance(
            APPLIANCE,
            "/api/updates/appliance/checkin",
            checkin("sensor2", "sensor", "2026-12-01"),
        )
        .await;
    assert!(
        v["os_target"].is_null(),
        "the sensors ring waits for the canary's soak"
    );

    // A rolled-back post-flight halts the rollout and raises a patching alert.
    let (st, _) = s
        .appliance(
            APPLIANCE,
            "/api/updates/appliance/report",
            json!({"name": "sensor1", "kind": "os", "rollout": id, "target": "2026-12-14",
                   "step": "postflight", "outcome": "rolled_back", "detail": "nftables ruleset missing"}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, v) = s
        .call(Method::GET, &format!("/api/updates/rollouts/{id}"), None)
        .await;
    assert_eq!(v["rollout"]["status"], "halted", "{v}");
    let (_, v) = s.call(Method::GET, "/api/alerts", None).await;
    let rules: Vec<String> = v["alerts"]
        .as_array()
        .or(v.as_array())
        .unwrap()
        .iter()
        .map(|a| a["rule_id"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(
        rules.iter().any(|r| r == "patching-update-failed"),
        "{rules:?}"
    );
    assert!(
        rules.iter().any(|r| r == "patching-rollout-halted"),
        "{rules:?}"
    );
    assert!(
        rules.iter().any(|r| r == "patching-bundle-refused"),
        "{rules:?}"
    );

    // Patch now wants the box's name typed back.
    let (st, _) = s
        .call(
            Method::POST,
            "/api/updates/boxes/sensor2/patch-now",
            Some(json!({"confirm": "sensor"})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v) = s
        .call(
            Method::POST,
            "/api/updates/boxes/sensor2/patch-now",
            Some(json!({"confirm": "sensor2"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (_, v) = s
        .appliance(
            APPLIANCE,
            "/api/updates/appliance/checkin",
            checkin("sensor2", "sensor", "2026-12-01"),
        )
        .await;
    assert_eq!(
        (v["run_now"].as_bool(), v["os_target"].as_str()),
        (Some(true), Some("2026-12-14"))
    );
    let (_, v) = s
        .appliance(
            APPLIANCE,
            "/api/updates/appliance/checkin",
            checkin("sensor2", "sensor", "2026-12-01"),
        )
        .await;
    assert_eq!(v["run_now"], false, "patch now is one shot");

    // A sensor fetches the signed manifest and its binary with the appliance token.
    let req = Request::get(format!("/api/updates/appliance/bundle/{sha}/manifest"))
        .header(header::AUTHORIZATION, format!("Bearer {APPLIANCE}"))
        .body(Body::empty())
        .unwrap();
    let (st, v, _) = s.raw(req).await;
    assert_eq!(st, StatusCode::OK);
    let m = serde_json::from_value::<secops_update::protocol::SignedManifest>(v)
        .unwrap()
        .verify(&key.public())
        .unwrap();
    assert_eq!(m.version.to_string(), "0.2.0");

    // Every change is in the audit log.
    let actions: Vec<String> = s
        .app
        .db()
        .prepare("SELECT action FROM audit")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for a in [
        "updates.bundle_accepted",
        "updates.bundle_refused",
        "updates.rollout_created",
        "updates.rollout_halted",
        "updates.patch_now",
    ] {
        assert!(
            actions.iter().any(|x| x == a),
            "{a} missing from {actions:?}"
        );
    }
}
