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
    let h2 = s.get("/api/entities/host:h2").await;
    assert_eq!(h2["score"], 0.0, "a suppressed alert adds no risk");
    assert_eq!(h2["findings"], json!([]));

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

    // Closing the incident as benign explains the alert and its two repeats;
    // reopening it makes all three count again.
    let risk = || async {
        let page = s.get("/api/entities/host:h4").await;
        let findings = page["findings"].as_array().unwrap().clone();
        let board = s.get("/api/entities/risk?limit=1000").await;
        let row = board
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["entity"] == "host:h4")
            .cloned();
        (page["score"].as_f64().unwrap(), findings, row)
    };
    let (open_score, findings, row) = risk().await;
    assert!(open_score > 0.0);
    assert_eq!(findings.len(), 3);
    assert!(findings.iter().all(|f| f["explained"] == false));
    assert_eq!(row.expect("h4 on the leaderboard")["findings"], 3);
    let h4 = s.alerts("new-listening-service", "host:h4").await;
    let incident = h4[0]["incident_id"].as_str().unwrap().to_owned();
    let path = format!("/api/incidents/{incident}");
    let r = s
        .call(
            Method::PATCH,
            &path,
            Some(json!({"status": "closed_benign"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let (score, findings, row) = risk().await;
    assert_eq!(score, 0.0);
    assert_eq!(findings.len(), 3, "still listed");
    assert!(findings.iter().all(|f| f["explained"] == true));
    assert!(row.is_none(), "{row:?}");
    let r = s
        .call(Method::PATCH, &path, Some(json!({"status": "active"})))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let (score, findings, _) = risk().await;
    assert!((score - open_score).abs() < 0.2, "{score} {open_score}");
    assert!(findings.iter().all(|f| f["explained"] == false));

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

/// A suppression whose condition is on a field of the triggering event
/// (here `destination.port`) holds on the live path, where the alert is
/// screened before its events are committed to the store, not only in a
/// dry run made later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suppression_reads_the_triggering_event_live() {
    let s = Server::start().await;
    let r = s
        .call(
            Method::POST,
            "/api/noise/suppressions",
            Some(json!({"name": "Backup SSH", "rule": "ndr-ssh-nonstandard-port", "conditions": [{"field": "ip", "op": "eq", "value": "10.40.0.5"}, {"field": "destination.port", "op": "eq", "value": "2222"}], "reason": "backup pushes over SSH on 2222"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let ssh = |port: &str| json!({"host": "sensor", "kind": "ndr.ssh", "src_ip": "10.40.0.9", "dst_ip": "10.40.0.5", "destination.port": port, "message": "ssh"});
    s.ingest(vec![ssh("2222"), ssh("2200")], "live ssh").await;
    // The other port alerts as usual; 2222 is suppressed and kept.
    let raised = s
        .until("the port 2200 alert", || async {
            let a = s.alerts("ndr-ssh-nonstandard-port", "ip:10.40.0.5").await;
            (!a.is_empty()).then_some(a)
        })
        .await;
    assert_eq!(raised.len(), 1, "only the 2200 connection alerted");
    let kept = s
        .until("the suppressed alert event", || async {
            let n = s
                .count("kind=alert suppressed=true suppression_id=backup-ssh | stats count")
                .await;
            (n == 1).then_some(n)
        })
        .await;
    assert_eq!(kept, 1);

    let mut s = s;
    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}

/// The learned baseline through the server: a steady internal group becomes
/// a suppression that holds live, its entry cannot be edited as an ordinary
/// suppression, and an indicator for a network holding one of its addresses
/// revokes it at once with one alert naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn learned_baseline_end_to_end() {
    use secops_core::{Alert, Event, Severity};
    use secops_filter::baseline::{self, Scope};
    let s = Server::start().await;
    let now = time::OffsetDateTime::now_utc();

    // Thirty hours of one SSH pair on port 2222, as the rule raises them.
    // The documentation range is internal under the default geo settings.
    let ssh_event = |t: time::OffsetDateTime| {
        let mut e = Event::new("http", "sensor", "ssh");
        e.kind = "ndr.ssh".into();
        e.time = t;
        e.src_ip = Some("10.40.0.9".into());
        e.dst_ip = Some("198.51.100.20".into());
        e.fields.insert("destination.port".into(), "2222".into());
        e
    };
    let mut id = String::new();
    for h in 0..30 {
        let t = now - time::Duration::hours(31 - h);
        let e = ssh_event(t);
        let a = Alert {
            id: uuid::Uuid::now_v7(),
            time: t,
            rule_id: "ndr-ssh-nonstandard-port".into(),
            title: "SSH on a non-standard port".into(),
            severity: Severity::Low,
            risk: 10,
            techniques: vec![],
            entities: e.entities(),
            event_ids: vec![e.id],
            summary: "SSH on a non-standard port: ssh".into(),
            server_name: None,
            incident_id: None,
        };
        let scope = Scope::of(&a, &[e]);
        id = baseline::observe(&s.app.db(), &a, &scope, true, false, t)
            .unwrap()
            .unwrap();
    }
    let r = s
        .call(Method::POST, "/api/noise/baseline/run", Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["activated"], json!([id]));
    let v = s.get("/api/noise/baseline").await;
    assert_eq!(v["mode"], "auto");
    assert_eq!(v["public_mode"], "propose");
    assert_eq!(v["intel"]["active"], false);
    let entry = &v["active"][0];
    assert_eq!(entry["id"], id.as_str());
    assert_eq!(entry["evidence"]["hours"], 30);
    assert!(
        entry["guard"]["warnings"][0]
            .as_str()
            .unwrap()
            .contains("intel screening is inactive"),
        "{entry}"
    );

    // It holds live, for this pair and port only.
    let ssh = |port: &str| json!({"host": "sensor", "kind": "ndr.ssh", "src_ip": "10.40.0.9", "dst_ip": "198.51.100.20", "destination.port": port, "message": "ssh"});
    s.ingest(vec![ssh("2222"), ssh("2200")], "baseline ssh")
        .await;
    s.until("the port 2200 alert", || async {
        (!s.alerts("ndr-ssh-nonstandard-port", "ip:198.51.100.20")
            .await
            .is_empty())
        .then_some(())
    })
    .await;
    assert_eq!(
        s.alerts("ndr-ssh-nonstandard-port", "ip:198.51.100.20")
            .await
            .len(),
        1
    );
    let q = format!("kind=alert suppressed=true suppression_id={id} | stats count");
    s.until("the suppressed alert event", || async {
        (s.count(&q).await == 1).then_some(())
    })
    .await;

    // The entry is not edited, disabled or deleted as an ordinary suppression.
    let path = format!("/api/noise/suppressions/{id}");
    let r = s
        .call(Method::PATCH, &path, Some(json!({"enabled": false})))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(
        s.call(Method::DELETE, &path, None).await.status,
        StatusCode::CONFLICT
    );

    // Rules from the blocked categories cannot be opted in; others can.
    let r = s
        .call(
            Method::PUT,
            "/api/noise/baseline/rules/intel.retrohunt",
            Some(json!({"eligible": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = s
        .call(
            Method::PUT,
            "/api/noise/baseline/rules/sigma-0a1b",
            Some(json!({"eligible": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["opted_in"], true);

    // A network indicator holding the destination arrives: the next check
    // revokes the entry and raises one alert naming it.
    let r = s
        .call(
            Method::POST,
            "/api/intel",
            Some(json!({"type": "cidr", "value": "198.51.100.0/24", "source": "example-drop", "confidence": 90, "severity": "high", "tags": [], "description": "test network"})),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.body);
    let r = s
        .call(Method::POST, "/api/noise/baseline/run", Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // The per-minute check may have revoked it first; either way it is revoked once.
    let revoked = s
        .until("the revocation alert", || async {
            let a = s.alerts(baseline::REVOKED_RULE, "ip:198.51.100.20").await;
            (!a.is_empty()).then_some(a)
        })
        .await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0]["severity"], "high");
    let summary = revoked[0]["summary"].as_str().unwrap();
    assert!(summary.contains(&id), "{summary}");
    assert!(summary.contains("198.51.100.0/24"), "{summary}");
    assert!(summary.contains("suppressed 1 alerts"), "{summary}");
    let v = s.get("/api/noise/baseline").await;
    assert_eq!(v["intel"]["active"], true);
    assert_eq!(v["revoked"][0]["id"], id.as_str());
    assert!(v["active"].as_array().unwrap().is_empty());
    let sups = s.get("/api/noise/suppressions").await;
    assert!(
        !sups["suppressions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == id.as_str())
    );
    let changes = s.get("/api/noise/changes").await;
    let actions: Vec<&str> = changes
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["action"].as_str())
        .collect();
    for a in [
        "noise.baseline.activate",
        "noise.baseline.revoke",
        "noise.baseline.rule",
    ] {
        assert!(actions.contains(&a), "{a} missing from {actions:?}");
    }

    let mut s = s;
    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}

/// A suppression by server name holds at every address of the service, but not for a client
/// that merely sends the name; suppressions on the start of the summary keep working.
#[test]
fn a_beacon_is_suppressed_by_the_name_dns_confirmed() {
    use secops_core::{Alert, Event};
    use secops_filter::{AlertScreen, KnownGood, Suppression};
    use secops_ndr::analytics::{AnalyticsConfig, NetAnalytics, Thresholds};
    let t0 = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let beacon = |dst: &str, resolved: bool| -> Alert {
        let na = NetAnalytics::in_memory(AnalyticsConfig {
            thresholds: Thresholds {
                learning_days: 0,
                ..Thresholds::default()
            },
            ..AnalyticsConfig::default()
        })
        .unwrap();
        let event = |kind: &str, to: &str, min: i64, fields: &[(&str, &str)]| {
            let mut e = Event::new("sensor", "s1", "");
            e.kind = kind.into();
            e.time = t0 + time::Duration::minutes(min);
            e.received = e.time;
            e.src_ip = Some("10.10.52.10".into());
            e.dst_ip = Some(to.into());
            for (k, v) in fields {
                e.fields.insert((*k).into(), (*v).into());
            }
            na.observe(&e).unwrap();
        };
        if resolved {
            event(
                "ndr.dns",
                "10.10.52.1",
                0,
                &[
                    ("dns.question.name", "api.cloud.example"),
                    ("dns.question.type", "A"),
                    ("dns.answers", dst),
                ],
            );
        }
        let to = [("destination.port", "443"), ("network.transport", "tcp")];
        for i in 0..20 {
            let mut hello = to.to_vec();
            hello.push(("tls.client.server_name", "api.cloud.example"));
            event("ndr.tls", dst, i, &hello);
            event("ndr.conn", dst, i, &to);
        }
        let mut alerts = na.tick(t0 + time::Duration::minutes(21)).unwrap();
        assert_eq!(alerts.len(), 1);
        alerts.remove(0)
    };
    let screen = |field: &str, op: &str, value: &str| {
        let s: Suppression = serde_json::from_value(json!({
            "id": "cloud", "name": "Cloud", "rule": "ndr.beacon", "tag": "",
            "conditions": [{"field": "ip", "op": "eq", "value": "10.10.52.10"}, {"field": field, "op": op, "value": value}],
            "reason": "known", "author": "test", "created": "2026-12-25T00:00:00Z", "expires": null, "enabled": true
        }))
        .unwrap();
        let a = AlertScreen::new();
        assert!(a.set_suppressions(vec![s]).is_empty());
        a
    };
    // Even when the events themselves carry a field of that name.
    let events = |_: &[uuid::Uuid]| {
        let mut e = Event::new("zeek", "s1", "");
        e.fields
            .insert("server_name".into(), "api.cloud.example".into());
        vec![e]
    };
    let hit = |s: &AlertScreen, a: &Alert| {
        s.suppressed_by(a, &events, &KnownGood::default(), t0)
            .is_some()
    };

    let by_name = screen("server_name", "eq", "api.cloud.example");
    let first = beacon("203.0.113.9", true);
    assert!(hit(&by_name, &first));
    assert!(
        hit(&by_name, &beacon("198.51.100.77", true)),
        "a new address"
    );
    let claimed = beacon("203.0.113.66", false);
    assert!(claimed.summary.contains("api.cloud.example"));
    assert!(!hit(&by_name, &claimed), "{}", claimed.summary);
    assert!(!hit(&screen("server_name", "eq", "other.example"), &first));

    let by_address = screen(
        "summary",
        "regex",
        r"^10\.10\.52\.10 to (203\.0\.113\.9|203\.0\.113\.66):443/tcp:",
    );
    assert!(hit(&by_address, &first));
    assert!(hit(&by_address, &claimed));
}
