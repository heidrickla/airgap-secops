//! Noise reduction through the whole server: the shipped user-socket
//! aggregate, refusal to drop security events, a filter dry run against the
//! stored events, suppression keeping alerts searchable but out of the queue
//! and incidents, throttling, known-good lists feeding rules and the network
//! analytics, the edge filter reaching the agents' policy, and the change log.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const TOKEN: &str = "ingest-token-for-noise-tests-012345";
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
}

impl Server {
    async fn start() -> Server {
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
            http_token_file = {token:?}
            [detect]
            rules_dir = {rules:?}
            playbooks_dir = {playbooks:?}
            [intel]
            inbox = {inbox:?}
            [noise]
            enabled = true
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
                syslog_udp: None,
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
        s.login().await;
        s
    }

    async fn send(&self, req: Request<Body>) -> Reply {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply { status, body }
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

    async fn get(&self, path: &str) -> Value {
        let r = self.call(Method::GET, path, None).await;
        assert_eq!(r.status, StatusCode::OK, "GET {path}: {}", r.body);
        r.body
    }

    async fn login(&mut self) {
        let req = Request::post("/api/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "admin", "password": PASSWORD}).to_string(),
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

    /// Sends events through HTTP ingest plus a marker, and waits until the
    /// marker is searchable: everything before it has been through the writer.
    async fn ingest(&self, mut events: Vec<Value>, marker: &str) {
        events.push(json!({"host": "marker", "kind": "test.marker", "message": marker}));
        let req = Request::post("/api/ingest")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(Value::Array(events).to_string()))
            .unwrap();
        let r = self.send(req).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let q = format!("kind=test.marker \"{marker}\" | stats count");
        self.until(marker, || async {
            (self.count(&q).await == 1).then_some(())
        })
        .await;
    }

    async fn count(&self, query: &str) -> u64 {
        let r = self
            .call(
                Method::POST,
                "/api/search",
                Some(json!({"query": query, "from": "-1h", "limit": 100})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{query}: {}", r.body);
        r.body["rows"][0]["count"].as_u64().unwrap_or(0)
    }

    async fn until<T, F, Fut>(&self, what: &str, mut f: F) -> T
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Option<T>>,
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

    /// Queue alerts of a rule naming an entity (`host:h1`).
    async fn alerts(&self, rule: &str, entity: &str) -> Vec<Value> {
        let r = self
            .get(&format!("/api/alerts?rule={rule}&limit=500"))
            .await;
        r.as_array()
            .unwrap()
            .iter()
            .filter(|a| {
                a["entities"]
                    .as_array()
                    .is_some_and(|es| es.iter().any(|e| entity_text(e) == entity))
            })
            .cloned()
            .collect()
    }
}

fn entity_text(e: &Value) -> String {
    match e {
        Value::String(s) => s.clone(),
        o => format!(
            "{}:{}",
            o["kind"].as_str().unwrap_or(""),
            o["value"].as_str().unwrap_or("")
        ),
    }
}

fn socket(host: &str, pid: u32, what: &str) -> Value {
    json!({"host": host, "process": "systemd", "process.pid": pid.to_string(), "message": format!("Listening on {what}.")})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn noise_reduction_end_to_end() {
    let s = Server::start().await;

    // Shipped filters: only the user-socket aggregate is on.
    let f = s.get("/api/noise/filters").await;
    let on: Vec<&str> = f["filters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["enabled"] == true)
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(on, ["systemd-user-sockets"]);

    // A login's user manager announcing its GnuPG sockets three times is held
    // as one aggregate; pid 1 starting a socket still alerts.
    s.ingest(
        vec![
            socket("h1", 2231, "GnuPG cryptographic agent and passphrase cache"),
            socket("h1", 2231, "GnuPG cryptographic agent and passphrase cache"),
            socket("h1", 2231, "GnuPG cryptographic agent and passphrase cache"),
            socket("h1", 1, "OpenBSD Secure Shell server socket"),
        ],
        "sockets",
    )
    .await;
    let system = s
        .until("the system socket alert", || async {
            let a = s.alerts("new-listening-service", "host:h1").await;
            (!a.is_empty()).then_some(a)
        })
        .await;
    assert_eq!(system.len(), 1, "only the system manager's socket alerted");
    assert_eq!(
        s.count("host=h1 systemd.manager=user | stats count").await,
        0
    );
    assert_eq!(
        s.count("host=h1 systemd.manager=system | stats count")
            .await,
        1
    );
    assert_eq!(s.get("/api/noise/filters").await["held"], 1);
    let r = s
        .call(Method::POST, "/api/noise/flush", Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["released"], 1);
    assert_eq!(
        s.count("host=h1 systemd.manager=user noise.count=3 noise.rule=systemd-user-sockets | stats count").await,
        1
    );
    assert_eq!(s.alerts("new-listening-service", "host:h1").await.len(), 1);
    let f = s.get("/api/noise/filters").await;
    let user = f["filters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "systemd-user-sockets")
        .unwrap();
    assert_eq!(user["hits_24h"]["matched"], 3);
    assert_eq!(user["hits_24h"]["aggregated"], 3);

    // A filter that would drop alerts is refused.
    let r = s
        .call(
            Method::POST,
            "/api/noise/filters",
            Some(json!({"name": "no alerts", "reason": "x", "match": {"conditions": [{"field": "kind", "op": "eq", "value": "alert"}]}, "action": {"type": "drop"}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("refused"),
        "{}",
        r.body
    );

    // Dry run: the counts are those of the stored events.
    let chatter: Vec<Value> = (0..12)
        .map(|i| json!({"host": "n1", "kind": "noise.chatter", "message": format!("chatter {i}")}))
        .collect();
    s.ingest(chatter, "chatter").await;
    let stored = s.count("kind=noise.chatter | stats count").await;
    assert_eq!(stored, 12);
    let drop = json!({"name": "Chatter", "reason": "test chatter", "match": {"conditions": [{"field": "kind", "op": "eq", "value": "noise.chatter"}]}, "action": {"type": "drop"}});
    let mut dry = drop.clone();
    dry["hours"] = json!(1);
    let r = s
        .call(Method::POST, "/api/noise/filters/dry-run", Some(dry))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["matched"], stored);
    assert_eq!(r.body["dropped"], stored);
    assert_eq!(r.body["protected"], 0);
    assert_eq!(
        s.count("kind=noise.chatter | stats count").await,
        12,
        "a dry run changes nothing"
    );

    // Saved, it drops new chatter and counts it.
    let r = s.call(Method::POST, "/api/noise/filters", Some(drop)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert_eq!(r.body["id"], "chatter");
    let more: Vec<Value> = (0..5)
        .map(|i| json!({"host": "n1", "kind": "noise.chatter", "message": format!("more {i}")}))
        .collect();
    s.ingest(more, "more chatter").await;
    assert_eq!(s.count("kind=noise.chatter | stats count").await, 12);
    let f = s.get("/api/noise/filters").await;
    let chatter = f["filters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "chatter")
        .unwrap();
    assert_eq!(chatter["hits_24h"]["dropped"], 5);
    assert_eq!(chatter["owner"], "admin");

    // Suppression: h2's alert is kept and searchable, but not in the queue
    // or an incident; h3's is raised as usual.
    let r = s
        .call(
            Method::POST,
            "/api/noise/suppressions",
            Some(json!({"name": "Lab sockets", "rule": "new-listening-service", "conditions": [{"field": "host", "op": "eq", "value": "h2"}], "reason": "lab host, sockets come and go"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    s.ingest(
        vec![socket("h2", 1, "Lab Socket"), socket("h3", 1, "Lab Socket")],
        "suppression",
    )
    .await;
    s.until("the h3 alert", || async {
        (!s.alerts("new-listening-service", "host:h3")
            .await
            .is_empty())
        .then_some(())
    })
    .await;
    assert!(
        s.alerts("new-listening-service", "host:h2")
            .await
            .is_empty()
    );
    let kept = s
        .until("the suppressed alert event", || async {
            let n = s
                .count("kind=alert suppressed=true suppression_id=lab-sockets rule_id=new-listening-service | stats count")
                .await;
            (n == 1).then_some(n)
        })
        .await;
    assert_eq!(kept, 1);
    let sup = s.get("/api/noise/suppressed").await;
    let sup = sup.as_array().unwrap();
    assert_eq!(sup.len(), 1);
    assert_eq!(sup[0]["suppressed"], true);
    assert_eq!(sup[0]["status"], "suppressed");
    assert!(sup[0]["incident_id"].is_null());
    let incidents = s.get("/api/incidents?status=all").await;
    let h2_incident = incidents.as_array().unwrap().iter().any(|i| {
        i["entities"]
            .as_array()
            .is_some_and(|es| es.iter().any(|e| entity_text(e) == "host:h2"))
    });
    assert!(!h2_incident, "no incident holds the suppressed alert");
    let list = s.get("/api/noise/suppressions").await;
    assert_eq!(list["suppressions"][0]["suppressed_24h"], 1);

    // Throttling: three repeats in the window make one alert counted three times.
    let r = s
        .call(
            Method::PUT,
            "/api/noise/throttles/new-listening-service",
            Some(json!({"window_secs": 3600, "reason": "one per host and hour"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    for i in 0..3 {
        s.ingest(
            vec![socket("h4", 1, "Repeating Socket")],
            &format!("throttle {i}"),
        )
        .await;
        s.until("the h4 alert", || async {
            (!s.alerts("new-listening-service", "host:h4")
                .await
                .is_empty())
            .then_some(())
        })
        .await;
    }
    assert_eq!(s.alerts("new-listening-service", "host:h4").await.len(), 1);
    let t = s.get("/api/noise/throttles").await;
    let w = t["windows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["entities"].as_str().unwrap_or("").contains("host:h4"))
        .expect("a throttle window for h4")
        .clone();
    assert_eq!(w["count"], 3);
    assert_eq!(
        s.count("kind=alert throttled=true rule_id=new-listening-service | stats count")
            .await,
        2
    );

    // Known-good: an expected service silences the SSH port rule for that
    // pair only, and address entries reach the network analytics.
    for (kind, value) in [
        ("service", "10.20.0.10>10.30.0.5:2222"),
        ("ip", "10.99.0.0/16"),
    ] {
        let r = s
            .call(
                Method::POST,
                "/api/noise/known-good",
                Some(json!({"kind": kind, "value": value, "note": "expected"})),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    }
    assert!(
        s.app
            .ndr
            .known_good()
            .iter()
            .any(|n| n.to_string() == "10.99.0.0/16")
    );
    let ssh = |dst: &str| json!({"host": "sensor", "kind": "ndr.ssh", "src_ip": "10.20.0.10", "dst_ip": dst, "destination.port": "2222", "message": "ssh"});
    s.ingest(vec![ssh("10.30.0.5"), ssh("10.30.0.6")], "ssh")
        .await;
    s.until("the unexpected SSH alert", || async {
        (!s.alerts("ndr-ssh-nonstandard-port", "ip:10.30.0.6")
            .await
            .is_empty())
        .then_some(())
    })
    .await;
    assert!(
        s.alerts("ndr-ssh-nonstandard-port", "ip:10.30.0.5")
            .await
            .is_empty()
    );
    assert_eq!(
        s.count("kind=ndr.ssh dst_ip=10.30.0.5 tags=*known-good:service* | stats count")
            .await,
        1
    );

    // Edge filters go into the policy agents fetch; bad ones are refused.
    let r = s
        .call(
            Method::PUT,
            "/api/noise/edge",
            Some(json!({"skip_kinds": ["ndr.arp"], "ignore_ports": [5353], "capture_filter": "not (udp port 5353 or arp)"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body["sensor_toml"]
            .as_str()
            .unwrap()
            .contains("[sensor.filter]")
    );
    let (policy, version) = s.app.fleet.effective_policy("any-agent").unwrap();
    assert_eq!(policy.edge_filter.skip_kinds, ["ndr.arp"]);
    assert_eq!(policy.edge_filter.ignore_ports, [5353]);
    let edge = s.get("/api/noise/edge").await;
    assert_eq!(edge["policy_version"], version);
    assert_eq!(
        edge["filter"]["capture_filter"],
        "not (udp port 5353 or arp)"
    );
    for bad in [
        json!({"skip_kinds": ["alert"]}),
        json!({"skip_kinds": ["edr.*"]}),
        json!({"capture_filter": "port"}),
    ] {
        let r = s
            .call(Method::PUT, "/api/noise/edge", Some(bad.clone()))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.body);
    }
    let r = s
        .call(
            Method::POST,
            "/api/noise/edge/check",
            Some(json!({"capture_filter": "tcp port"})),
        )
        .await;
    assert_eq!(r.body["ok"], false);
    assert!(r.body["at"].as_u64().is_some());

    // The report and the change log.
    let rep = s.get("/api/noise/insight?window=24h").await;
    assert!(
        rep["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["value"] == "test.marker")
    );
    assert!(rep["totals"]["filtered_dropped"].as_u64().unwrap() >= 5);
    assert_eq!(
        s.call(Method::GET, "/api/noise/insight?window=1y", None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let changes = s.get("/api/noise/changes").await;
    let actions: Vec<&str> = changes
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["action"].as_str())
        .collect();
    for a in [
        "noise.filter.flush",
        "noise.filter.create",
        "noise.suppression.create",
        "noise.throttle.set",
        "noise.known_good.add",
        "noise.edge.update",
    ] {
        assert!(actions.contains(&a), "{a} missing from {actions:?}");
    }
    assert!(changes[0]["user"] == "admin");

    let mut s = s;
    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
