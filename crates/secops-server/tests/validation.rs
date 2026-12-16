//! Detection validation in-process: an emulation run on an enrolled test
//! agent, judged against the alerts its telemetry raised; the same test
//! missing later raises a regression alert; validated coverage and gaps; a
//! red-team import by upload and from a folder; and a schedule.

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
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tower::ServiceExt;

const TOKEN: &str = "ingest-token-for-tests-0123456789";
const PASSWORD: &str = "a long test password";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn ts(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap()
}

struct Server {
    app: Arc<App>,
    _bg: Option<Background>,
    router: Router,
    cookie: String,
    csrf: String,
    redteam: PathBuf,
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
        let redteam = dir.path().join("redteam");
        std::fs::create_dir_all(&redteam).unwrap();
        let cfg: Config = toml::from_str(&format!(
            r#"
            data_dir = {data:?}
            ui_dir = {ui:?}
            [web]
            bind = "127.0.0.1:0"
            [ingest]
            http_token_file = {token:?}
            syslog_udp = "127.0.0.1:0"
            syslog_tcp = "127.0.0.1:0"
            gelf_udp = "127.0.0.1:0"
            gelf_tcp = "127.0.0.1:0"
            [detect]
            rules_dir = {rules:?}
            playbooks_dir = {playbooks:?}
            [intel]
            inbox = {inbox:?}
            [validation]
            redteam_dir = {redteam:?}
            redteam_scan_minutes = 600
            window_minutes = 1
            "#,
            data = dir.path().join("data"),
            ui = repo().join("ui"),
            token = token_file,
            rules = repo().join("rules"),
            playbooks = repo().join("playbooks"),
            inbox = dir.path().join("inbox"),
            redteam = redteam,
        ))
        .unwrap();
        let (app, bg) = App::start(cfg).await.unwrap();
        auth::create_user(&app.db(), "admin", PASSWORD, Role::Admin).unwrap();
        let mut s = Server {
            router: secops_server::router(app.clone()),
            app,
            _bg: Some(bg),
            cookie: String::new(),
            csrf: String::new(),
            redteam,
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

    async fn agent(&self, path: &str, auth: &str, body: Value) -> Reply {
        let req = Request::post(path)
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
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

    async fn alerts(&self, rule: &str) -> Vec<Value> {
        let r = self
            .call(Method::GET, &format!("/api/alerts?rule={rule}"), None)
            .await;
        r.body.as_array().cloned().unwrap_or_default()
    }

    /// Enrolls a test host and returns its id and Agent header.
    async fn enroll(&self, hostname: &str) -> (String, String) {
        let t = self
            .call(
                Method::POST,
                "/api/fleet/tokens",
                Some(json!({"label": hostname, "hours": 1, "max_uses": 1})),
            )
            .await;
        assert_eq!(t.status, StatusCode::CREATED, "{}", t.body);
        let enroll = json!({"token": t.body["token"], "hostname": hostname, "machine_id": format!("m-{hostname}"),
            "os": "Debian GNU/Linux 13", "kernel": "6.12.1", "version": "0.1.0"});
        let r = self
            .send(
                Request::post("/api/agent/enroll")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(enroll.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let id = r.body["agent_id"].as_str().unwrap().to_owned();
        let auth = format!("Agent {id}:{}", r.body["secret"].as_str().unwrap());
        (id, auth)
    }

    /// Starts a run of one test and has the agent take its command.
    async fn run_test(&self, agent_id: &str, auth: &str, test: &str) -> (String, Value) {
        let r = self
            .call(
                Method::POST,
                "/api/validation/runs",
                Some(json!({"agent_id": agent_id, "tests": [test], "window_minutes": 1})),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        let run_id = r.body["run"]["id"].as_str().unwrap().to_owned();
        assert_eq!(r.body["checks"][0]["state"], "queued");
        let hb = self
            .agent("/api/agent/heartbeat", auth, json!({"version": "0.1.0"}))
            .await;
        let cmd = hb.body["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["action"] == "emulate")
            .cloned()
            .unwrap_or_else(|| panic!("no emulate command: {}", hb.body));
        assert_eq!(cmd["args"]["test_id"], test);
        (run_id, cmd)
    }

    /// The agent's telemetry for a test, as its sensors would report it.
    async fn report_events(&self, auth: &str, test: &str, marker: &str, at: OffsetDateTime) {
        let t = secops_emulate::get(test).unwrap();
        let vars = secops_emulate::Vars {
            run: marker,
            canary: None,
        };
        let events: Vec<Value> = t
            .events(&vars)
            .into_iter()
            .map(|ev| {
                let mut fields = serde_json::Map::new();
                let mut e = json!({"id": uuid::Uuid::now_v7(), "time": ts(at), "received": ts(at),
                    "source": "agent", "host": "x", "severity": "info", "message": "",
                    "user": "root"});
                for (k, v) in ev {
                    match k.as_str() {
                        "kind" | "action" | "process" | "message" => e[k] = json!(v),
                        _ => {
                            fields.insert(k, json!(v));
                        }
                    }
                }
                e["fields"] = Value::Object(fields);
                e
            })
            .collect();
        let r = self.agent("/api/agent/events", auth, json!(events)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert_eq!(r.body["refused"], 0, "{}", r.body);
    }

    async fn finish(
        &self,
        auth: &str,
        cmd: &Value,
        started: OffsetDateTime,
        finished: OffsetDateTime,
    ) {
        let id = cmd["id"].as_str().unwrap();
        let out = json!({"test_id": cmd["args"]["test_id"], "marker": cmd["args"]["marker"],
            "started": ts(started), "finished": ts(finished),
            "steps": [{"argv": ["bash", "-c", ": </dev/tcp/127.0.0.1/9"], "exit": 1}], "cleanup": []});
        let r = self
            .agent(
                &format!("/api/agent/commands/{id}/result"),
                auth,
                json!({"status": "done", "output": out}),
            )
            .await;
        assert_eq!(r.body["state"], "done", "{}", r.body);
    }

    async fn evaluate(&self, run_id: &str) -> Value {
        let r = self
            .call(
                Method::POST,
                &format!("/api/validation/runs/{run_id}/evaluate"),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        r.body
    }

    async fn technique(&self, id: &str) -> Value {
        let c = self
            .call(Method::GET, "/api/validation/coverage", None)
            .await;
        assert_eq!(c.status, StatusCode::OK, "{}", c.body);
        c.body["techniques"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == id)
            .cloned()
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emulation_runs_prove_detections_and_catch_regressions() {
    let s = Server::start().await;
    let (agent_id, auth) = s.enroll("lab1").await;
    let tests = s.call(Method::GET, "/api/validation/tests", None).await;
    assert!(tests.body["tests"].as_array().unwrap().len() >= 14);

    // Detection tests are refused until the agent's own policy allows them.
    let r = s
        .call(
            Method::POST,
            "/api/validation/runs",
            Some(json!({"agent_id": agent_id, "tests": ["reverse-shell-loopback"]})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body["error"]
            .as_str()
            .unwrap()
            .contains("emulate.enabled")
    );
    let r = s.call(Method::GET, "/api/validation/runs", None).await;
    assert_eq!(
        r.body["runs"],
        json!([]),
        "nothing is stored for a refused run"
    );
    let mut policy = s.call(Method::GET, "/api/fleet/policy", None).await.body["policy"].clone();
    policy["emulate"] = json!({"enabled": true, "allowed": [], "allow_network": false});
    let r = s
        .call(
            Method::PUT,
            &format!("/api/fleet/agents/{agent_id}/policy"),
            Some(json!({"policy": policy})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = s
        .call(
            Method::POST,
            "/api/validation/runs",
            Some(json!({"agent_id": agent_id, "tests": ["format-the-disk"]})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "only library tests run");

    // Run 1: the agent runs the test, its telemetry raises the expected
    // alert, and the check is detected.
    let now = OffsetDateTime::now_utc();
    let t1 = now - time::Duration::minutes(10);
    let (run1, cmd) = s.run_test(&agent_id, &auth, "reverse-shell-loopback").await;
    let marker = cmd["args"]["marker"].as_str().unwrap().to_owned();
    s.report_events(
        &auth,
        "reverse-shell-loopback",
        &marker,
        t1 + time::Duration::milliseconds(300),
    )
    .await;
    s.finish(&auth, &cmd, t1, t1 + time::Duration::seconds(1))
        .await;
    s.until("the reverse shell alert", || async {
        let a = s.alerts("edr-reverse-shell").await;
        (!a.is_empty()).then(|| Value::from(a))
    })
    .await;
    s.until("the stored event", || async {
        let r = s
            .call(
                Method::POST,
                "/api/search",
                Some(json!({"query": "kind=edr.process host=lab1 | stats count", "from": "-1h", "limit": 10})),
            )
            .await;
        (r.body["rows"][0]["count"].as_u64() == Some(1)).then_some(r.body)
    })
    .await;
    let d = s.evaluate(&run1).await;
    let c = &d["checks"][0];
    assert_eq!(c["state"], "detected", "{d}");
    assert_eq!(c["seen"][0]["rule_id"], "edr-reverse-shell");
    assert_eq!(c["missing"], json!([]));
    assert_eq!(
        c["ips"],
        json!([]),
        "no address known for an in-process agent"
    );
    assert_eq!(
        c["events"][0]["seen"], 1,
        "the expected event was stored: {d}"
    );
    assert_eq!(d["run"]["state"], "done");
    let tq = s.technique("T1059.004").await;
    assert_eq!(tq["state"], "validated", "{tq}");
    assert_eq!(tq["validated"]["run_id"], run1.as_str());
    assert_eq!(tq["failing"], false);

    // Run 2: the same test, no telemetry this time. Once the window has
    // passed the check is missed and a regression alert is raised.
    let t2 = now - time::Duration::minutes(3);
    let (run2, cmd) = s.run_test(&agent_id, &auth, "reverse-shell-loopback").await;
    s.finish(&auth, &cmd, t2, t2 + time::Duration::seconds(1))
        .await;
    let d = s.evaluate(&run2).await;
    let c = &d["checks"][0];
    assert_eq!(c["state"], "missed", "{d}");
    assert_eq!(c["missing"], json!(["edr-reverse-shell"]));
    assert!(c["detail"].as_str().unwrap().contains("Regression"), "{d}");
    let reg = s
        .until("the regression alert", || async {
            let a = s.alerts("validation-regression").await;
            a.first().cloned()
        })
        .await;
    assert_eq!(reg["severity"], "high");
    let tq = s.technique("T1059.004").await;
    assert_eq!(tq["state"], "validated");
    assert_eq!(tq["failing"], true, "{tq}");
    let cov = s.call(Method::GET, "/api/validation/coverage", None).await;
    let gaps = cov.body["gaps"].as_array().unwrap();
    assert_eq!(gaps[0]["reason"], "regressed", "{}", cov.body["gaps"]);
    assert!(
        gaps.iter()
            .any(|g| g["technique"] == "T1059.004" && g["reason"] == "regressed")
    );
    assert!(gaps.iter().any(|g| g["reason"] == "not_validated"));
    assert!(cov.body["summary"]["validated"].as_u64().unwrap() >= 1);

    // A test the agent skips (its need unmet) is neither detected nor missed.
    let (run3, cmd) = s.run_test(&agent_id, &auth, "canary-read").await;
    let id = cmd["id"].as_str().unwrap();
    s.agent(
        &format!("/api/agent/commands/{id}/result"),
        &auth,
        json!({"status": "done", "output": {"test_id": "canary-read", "marker": cmd["args"]["marker"], "skipped": "no canary path in the policy"}}),
    )
    .await;
    let d = s.evaluate(&run3).await;
    assert_eq!(d["checks"][0]["state"], "skipped", "{d}");

    let list = s.call(Method::GET, "/api/validation/runs", None).await;
    assert_eq!(list.body["runs"].as_array().unwrap().len(), 3);
}

fn redteam_run(
    id: &str,
    tool: &str,
    target: &str,
    start: OffsetDateTime,
    techniques: &[&str],
) -> Value {
    json!({"id": id, "tool": tool, "action": "run", "node_id": "node-1", "host": "kali",
        "targets": [{"kind": "domain", "value": target}], "options": {}, "status": "completed",
        "created_at": ts(start), "started_at": ts(start), "finished_at": ts(start + time::Duration::seconds(30)),
        "attack_technique_ids": techniques, "evidence_id": "", "error": ""})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_team_imports_and_schedules() {
    let s = Server::start().await;
    let (agent_id, auth) = s.enroll("lab2").await;

    // A reverse shell on lab2 raises an alert the red team's step should match.
    let at = OffsetDateTime::now_utc() - time::Duration::minutes(5);
    s.report_events(&auth, "reverse-shell-loopback", "abcdef123456", at)
        .await;
    s.until("the reverse shell alert", || async {
        let a = s.alerts("edr-reverse-shell").await;
        (!a.is_empty()).then(|| Value::from(a))
    })
    .await;

    let engagement = json!({"name": "Lab sweep", "operator": "tester",
        "execution_nodes": [{"id": "node-1", "name": "kali", "address": "10.99.0.5"}],
        "evidence": [], "findings": []});
    let files = json!([
        {"name": "engagement.json", "content": engagement.to_string()},
        {"name": "a/run.json", "content": redteam_run("aaaa", "custom", "lab2", at - time::Duration::seconds(10), &["T1059.004"]).to_string()},
        {"name": "b/run.json", "content": redteam_run("bbbb", "nmap", "quiet.lab.example", at - time::Duration::minutes(3), &[]).to_string()},
        {"name": "c/run.json", "content": json!({"id": "cccc", "tool": "nmap", "action": "import", "status": "completed",
            "started_at": ts(at), "finished_at": ts(at)}).to_string()},
    ]);
    let r = s
        .call(
            Method::POST,
            "/api/validation/redteam",
            Some(json!({"files": files, "window_minutes": 1})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert_eq!(r.body["run"]["kind"], "redteam");
    assert_eq!(r.body["skipped"].as_array().unwrap().len(), 1);
    let checks = r.body["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 2);
    let by_tool = |t: &str| {
        checks
            .iter()
            .find(|c| c["source"]["tool"] == t)
            .unwrap()
            .clone()
    };
    let hit = by_tool("custom");
    assert_eq!(hit["state"], "detected", "{hit}");
    assert_eq!(hit["seen"][0]["rule_id"], "edr-reverse-shell");
    let miss = by_tool("nmap");
    assert_eq!(miss["state"], "missed", "{miss}");
    assert_eq!(miss["techniques"], json!(["T1046", "T1595.001"]));
    assert_eq!(miss["source"]["technique_source"], "tool");
    let bad = s
        .call(
            Method::POST,
            "/api/validation/redteam",
            Some(json!({"files": [{"name": "x.json", "content": "{\"hello\": 1}"}]})),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    // The configured folder imports each run once.
    let ws = s.redteam.join("lab-sweep");
    std::fs::create_dir_all(ws.join("tool-runs/dddd")).unwrap();
    std::fs::write(ws.join("engagement.json"), engagement.to_string()).unwrap();
    std::fs::write(
        ws.join("tool-runs/dddd/run.json"),
        redteam_run(
            "dddd",
            "custom",
            "lab2",
            at - time::Duration::seconds(5),
            &["T1059.004"],
        )
        .to_string(),
    )
    .unwrap();
    let r = s
        .call(Method::POST, "/api/validation/redteam/scan", None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["runs"].as_array().unwrap().len(), 1, "{}", r.body);
    let again = s
        .call(Method::POST, "/api/validation/redteam/scan", None)
        .await;
    assert_eq!(again.body["runs"], json!([]), "already imported");

    // A schedule starts off; enabled, the scheduler starts its run.
    let r = s
        .call(
            Method::POST,
            "/api/validation/schedules",
            Some(
                json!({"name": "nightly persistence", "agent_id": agent_id, "set": "persistence"}),
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert_eq!(r.body["enabled"], false);
    let sid = r.body["id"].as_str().unwrap().to_owned();
    let mut policy = s.call(Method::GET, "/api/fleet/policy", None).await.body["policy"].clone();
    policy["emulate"] = json!({"enabled": true, "allowed": ["cron-file"], "allow_network": false});
    s.call(
        Method::PUT,
        &format!("/api/fleet/agents/{agent_id}/policy"),
        Some(json!({"policy": policy})),
    )
    .await;
    let r = s
        .call(
            Method::PATCH,
            &format!("/api/validation/schedules/{sid}"),
            Some(json!({"enabled": true, "every_hours": 12})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["next_run"].is_string());
    let app = s.app.clone();
    tokio::task::spawn_blocking(move || secops_server::validate::tick(&app))
        .await
        .unwrap();
    let runs = s.call(Method::GET, "/api/validation/runs", None).await;
    let sched = runs.body["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["schedule_id"] == sid.as_str())
        .cloned()
        .expect("the scheduler started a run");
    let d = s
        .call(
            Method::GET,
            &format!("/api/validation/runs/{}", sched["id"].as_str().unwrap()),
            None,
        )
        .await;
    let states: Vec<&str> = d.body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["state"].as_str().unwrap())
        .collect();
    // Only cron-file is on the agent's allowlist; the others are refused at queueing.
    assert_eq!(
        states.iter().filter(|s| **s == "queued").count(),
        1,
        "{states:?}"
    );
    assert_eq!(
        states.iter().filter(|s| **s == "failed").count(),
        3,
        "{states:?}"
    );
    let list = s.call(Method::GET, "/api/validation/schedules", None).await;
    assert!(list.body["schedules"][0]["last_run"].is_string());
    let r = s
        .call(
            Method::DELETE,
            &format!("/api/validation/schedules/{sid}"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
}
