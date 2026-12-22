//! Live hunting end to end, in-process: the server queues a hunt for two
//! enrolled agents, each agent takes it from its heartbeat and answers it
//! with the real agent executor over a fixture host tree (one inline, one
//! through the result file), and the server merges, filters and exports the
//! rows. Then saved hunts, policy refusals, tags, and a schedule whose diff
//! raises an alert for a new SSH key.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_agent::proc::{ProcFs, ProcessTable};
use secops_agent::respond::{self, Ctx, RunOutput, Runner};
use secops_core::agent::{Action, Policy};
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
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
    body: Value,
    text: String,
    headers: axum::http::HeaderMap,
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
        auth::create_user(&app.db(), "vic", PASSWORD, Role::Viewer).unwrap();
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
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            body,
            text,
            headers,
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

    async fn agent(&self, method: Method, path: &str, auth: &str, body: Vec<u8>) -> Reply {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        self.send(req).await
    }

    async fn enroll(&self, token: &str, host: &str) -> (String, String) {
        let body = json!({"token": token, "hostname": host, "machine_id": format!("m-{host}"),
            "os": "Arch Linux", "kernel": "6.12.1-hardened", "version": "0.1.0"});
        let r = self
            .send(
                Request::post("/api/agent/enroll")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let id = r.body["agent_id"].as_str().unwrap().to_owned();
        let auth = format!("Agent {id}:{}", r.body["secret"].as_str().unwrap());
        (id, auth)
    }

    /// One heartbeat of a simulated agent: it takes its commands, answers
    /// every hunt with the real executor over `root`, uploads a result file
    /// when there is one, and reports. Returns how many hunts it answered.
    async fn answer_hunts(
        &self,
        auth: &str,
        agent_id: &str,
        root: &Path,
        policy: &Policy,
    ) -> usize {
        let hb = self
            .agent(
                Method::POST,
                "/api/agent/heartbeat",
                auth,
                json!({"version": "0.1.0", "uptime_s": 9})
                    .to_string()
                    .into_bytes(),
            )
            .await;
        assert_eq!(hb.status, StatusCode::OK, "{}", hb.body);
        let mut n = 0;
        for c in hb.body["commands"].as_array().unwrap() {
            assert_eq!(c["action"], "hunt", "{c}");
            let action = Action::parse("hunt", c["args"].clone()).unwrap();
            let outcome = run_agent(root, agent_id, policy, &action);
            let id = c["id"].as_str().unwrap();
            let status = if outcome.ok { "done" } else { "failed" };
            let mut output = outcome.output.clone();
            if let Some(file) = outcome.file {
                let up = self
                    .agent(Method::PUT, &format!("/api/agent/files/{id}"), auth, file)
                    .await;
                assert_eq!(up.status, StatusCode::OK, "{}", up.body);
                output["file"] = up.body;
            }
            let r = self
                .agent(
                    Method::POST,
                    &format!("/api/agent/commands/{id}/result"),
                    auth,
                    json!({"status": status, "output": output})
                        .to_string()
                        .into_bytes(),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
            n += 1;
        }
        n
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
}

/// A hunt must never start a program.
struct NoRunner;

impl Runner for NoRunner {
    fn run(&self, argv: &[String], _: Option<&[u8]>, _: Duration) -> std::io::Result<RunOutput> {
        panic!("a hunt tried to run {argv:?}");
    }
}

fn run_agent(root: &Path, agent_id: &str, policy: &Policy, action: &Action) -> respond::Outcome {
    let fs = ProcFs::rooted(root);
    let mut table = ProcessTable::new(fs, agent_id, 1 << 20);
    let mut sockets = || Ok(Vec::new());
    let mut ctx = Ctx {
        policy,
        table: &mut table,
        state_dir: root.join("state"),
        runner: &NoRunner,
        server: (Vec::new(), 443),
        sockets: &mut sockets,
        sensor: None,
        now: time::OffsetDateTime::now_utc(),
    };
    respond::execute(&mut ctx, action)
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel.trim_start_matches('/'));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hunts_go_to_the_fleet_and_come_back_as_one_grid() {
    let mut s = Server::start().await;
    s.login("admin").await;

    let t = s
        .call(
            Method::POST,
            "/api/fleet/tokens",
            Some(json!({"label": "hunt", "hours": 1, "max_uses": 2})),
        )
        .await;
    assert_eq!(t.status, StatusCode::CREATED, "{}", t.body);
    let token = t.body["token"].as_str().unwrap().to_owned();
    let (web, web_auth) = s.enroll(&token, "web1").await;
    let (db, db_auth) = s.enroll(&token, "db1").await;

    let hosts = tempfile::tempdir().unwrap();
    let web_root = hosts.path().join("web1");
    let db_root = hosts.path().join("db1");
    write(
        &web_root,
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/zsh\neve:x:1001:1001::/home/eve:/bin/bash\n",
    );
    write(&web_root, "/etc/group", "wheel:x:10:alice\n");
    // db1 has so many accounts that its answer travels as the result file.
    let many: String = (0..6000)
        .map(|i| {
            format!(
                "svc{i:05}:x:{}:100:{}:/nonexistent:/usr/sbin/nologin\n",
                20000 + i,
                "x".repeat(40)
            )
        })
        .collect();
    write(
        &db_root,
        "/etc/passwd",
        &format!("root:x:0:0:root:/root:/bin/bash\n{many}"),
    );
    let policy = Policy::default();

    // The language is checked before anything is queued, with the offset of the fault.
    let bad = "select name from users where uid > 'abc'";
    let r = s
        .call(
            Method::POST,
            "/api/hunts/validate",
            Some(json!({"query": bad})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["at"], bad.find("'abc'").unwrap());
    let r = s
        .call(
            Method::POST,
            "/api/hunts/runs",
            Some(json!({"query": bad, "targets": {"all": true}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        s.app.fleet.list_commands(None, 10).unwrap().len(),
        0,
        "nothing was queued"
    );
    let r = s
        .call(
            Method::POST,
            "/api/hunts/validate",
            Some(json!({"query": "select name, uid from users where uid >= 1000"})),
        )
        .await;
    assert_eq!(
        r.body,
        json!({"table": "users", "columns": ["name", "uid"], "limit": null, "content": false})
    );
    let schema = s.call(Method::GET, "/api/hunts/schema", None).await;
    assert_eq!(schema.body["tables"].as_array().unwrap().len(), 17);

    // One question to every agent.
    let r = s
        .call(
            Method::POST,
            "/api/hunts/runs",
            Some(json!({"query": "select name, uid from users where uid >= 1000", "targets": {"all": true}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let run = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["state"], "running");
    assert_eq!(r.body["progress"]["agents"], 2);
    assert_eq!(r.body["progress"]["pending"], 2);
    assert_eq!(r.body["columns"], json!(["name", "uid"]));

    assert_eq!(s.answer_hunts(&web_auth, &web, &web_root, &policy).await, 1);
    let mid = s
        .call(Method::GET, &format!("/api/hunts/runs/{run}"), None)
        .await;
    assert_eq!(mid.body["state"], "running", "db1 has not answered");
    assert_eq!(mid.body["progress"]["done"], 1);
    let db_row = mid.body["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["hostname"] == "db1")
        .unwrap()
        .clone();
    assert_eq!(db_row["state"], "queued");
    assert_eq!(s.answer_hunts(&db_auth, &db, &db_root, &policy).await, 1);

    let done = s
        .call(Method::GET, &format!("/api/hunts/runs/{run}"), None)
        .await;
    assert_eq!(done.body["state"], "done", "{}", done.body);
    assert_eq!(done.body["progress"]["rows"], 6002);
    let agents = done.body["agents"].as_array().unwrap();
    assert_eq!(agents[0]["hostname"], "db1");
    assert_eq!(agents[0]["rows"], 6000);
    assert!(agents[0]["elapsed_ms"].is_u64() && agents[1]["scanned"] == 3);

    let res = s
        .call(
            Method::GET,
            &format!("/api/hunts/runs/{run}/results?limit=3"),
            None,
        )
        .await;
    assert_eq!(
        res.body["columns"],
        json!(["agent", "agent_id", "name", "uid"])
    );
    assert_eq!(res.body["total"], 6002);
    assert_eq!(res.body["rows"].as_array().unwrap().len(), 3);
    assert_eq!(
        res.body["rows"][0],
        json!({"agent": "db1", "agent_id": db, "name": "svc00000", "uid": 20000})
    );
    let eve = s
        .call(
            Method::GET,
            &format!("/api/hunts/runs/{run}/results?q=EVE"),
            None,
        )
        .await;
    assert_eq!(
        eve.body["rows"],
        json!([{"agent": "web1", "agent_id": web, "name": "eve", "uid": 1001}])
    );
    let web_only = s
        .call(
            Method::GET,
            &format!("/api/hunts/runs/{run}/results?agent={web}"),
            None,
        )
        .await;
    assert_eq!(web_only.body["total"], 2);
    let csv = s
        .call(
            Method::GET,
            &format!("/api/hunts/runs/{run}/csv?agent={web}"),
            None,
        )
        .await;
    assert_eq!(csv.status, StatusCode::OK);
    assert!(
        csv.headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    assert!(
        csv.headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );
    assert_eq!(
        csv.text,
        format!("agent,agent_id,name,uid\r\nweb1,{web},alice,1000\r\nweb1,{web},eve,1001\r\n")
    );
    let list = s.call(Method::GET, "/api/hunts/runs", None).await;
    assert_eq!(list.body[0]["id"], run.as_str());

    // Viewers read but do not run.
    let mut v = Server {
        router: s.router.clone(),
        app: s.app.clone(),
        bg: None,
        cookie: String::new(),
        csrf: String::new(),
        _dir: tempfile::tempdir().unwrap(),
    };
    v.login("vic").await;
    assert_eq!(
        v.call(Method::GET, &format!("/api/hunts/runs/{run}/results"), None)
            .await
            .status,
        StatusCode::OK
    );
    let r = v
        .call(
            Method::POST,
            "/api/hunts/runs",
            Some(json!({"query": "select name from users", "targets": {"all": true}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Saved hunts: the built-in pack is read-only, custom ones are the analysts'.
    let saved = s.call(Method::GET, "/api/hunts/saved", None).await;
    let pack: Vec<&Value> = saved
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["builtin"] == true)
        .collect();
    assert!(pack.len() >= 15);
    let r = s
        .call(
            Method::PUT,
            "/api/hunts/saved/builtin-suid-binaries",
            Some(json!({"name": "x", "query": "select path from suid_binaries"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = s
        .call(
            Method::POST,
            "/api/hunts/saved",
            Some(json!({"name": "Humans", "query": "select name from users where uid >= 1000", "severity": "low"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let custom = r.body["id"].as_str().unwrap().to_owned();
    let r = s
        .call(
            Method::POST,
            "/api/hunts/saved",
            Some(json!({"name": "x", "query": "select nope from users"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        s.call(Method::DELETE, &format!("/api/hunts/saved/{custom}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Tags pick agents; a policy can turn hunts off and keeps history content off by default.
    let r = s
        .call(
            Method::PUT,
            &format!("/api/hunts/tags/{web}"),
            Some(json!({"tags": ["Web", "web", "dmz"]})),
        )
        .await;
    assert_eq!(r.body["tags"], json!(["dmz", "web"]));
    let r = s
        .call(
            Method::PUT,
            &format!("/api/hunts/tags/{web}"),
            Some(json!({"tags": ["no spaces"]})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let tags = s.call(Method::GET, "/api/hunts/tags", None).await;
    assert_eq!(tags.body.as_array().unwrap().len(), 2);
    let r = s
        .call(
            Method::POST,
            "/api/hunts/runs",
            Some(json!({"query": "select name from users", "targets": {"tags": ["web"]}})),
        )
        .await;
    assert_eq!(r.body["progress"]["agents"], 1);
    assert_eq!(r.body["agents"][0]["hostname"], "web1");
    let r = s
        .call(
            Method::POST,
            "/api/hunts/runs",
            Some(json!({"query": "select name from users", "targets": {"tags": ["nobody"]}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = s
        .call(
            Method::PUT,
            &format!("/api/fleet/agents/{db}/policy"),
            Some(json!({"policy": {"hunt": {"enabled": false}}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = s
        .call(
            Method::POST,
            "/api/hunts/runs",
            Some(json!({"query": "select user, command from shell_history", "targets": {"all": true}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(
        r.body["state"], "done",
        "nobody may answer, so it ends at once"
    );
    let by_host = |h: &str| {
        r.body["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["hostname"] == h)
            .unwrap()
            .clone()
    };
    assert_eq!(by_host("db1")["state"], "skipped");
    assert!(by_host("db1")["error"].as_str().unwrap().contains("off"));
    assert!(
        by_host("web1")["error"]
            .as_str()
            .unwrap()
            .contains("shell history")
    );
    // web1 still owes the earlier tag hunt; answer it so the queue is clear.
    assert_eq!(s.answer_hunts(&web_auth, &web, &web_root, &policy).await, 1);

    // A scheduled hunt with diff: the first run is the baseline, the second
    // finds the new key, keeps it in the history and raises an alert.
    let key = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    write(
        &web_root,
        "/home/alice/.ssh/authorized_keys",
        &format!("ssh-ed25519 {key} alice@laptop\n"),
    );
    let r = s
        .call(
            Method::POST,
            "/api/hunts/schedules",
            Some(
                json!({"saved_id": "builtin-authorized-keys", "targets": {"agents": [web]},
                "interval_minutes": 15, "severity": "high", "enabled": false}),
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let sid = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["diff"], true);
    assert_eq!(r.body["name"], "SSH authorized keys");
    let r = s
        .call(
            Method::PATCH,
            &format!("/api/hunts/schedules/{sid}"),
            Some(json!({"query": "select name from users"})),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "a schedule keeps its query"
    );

    let first = s
        .call(
            Method::POST,
            &format!("/api/hunts/schedules/{sid}/run"),
            None,
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    assert_eq!(s.answer_hunts(&web_auth, &web, &web_root, &policy).await, 1);
    let first_id = first.body["id"].as_str().unwrap();
    let f = s
        .call(Method::GET, &format!("/api/hunts/runs/{first_id}"), None)
        .await;
    assert_eq!(f.body["state"], "done");
    let d = s
        .call(
            Method::GET,
            &format!("/api/hunts/diffs?schedule={sid}"),
            None,
        )
        .await;
    assert_eq!(d.body, json!([]), "the first run is the baseline");

    write(
        &web_root,
        "/home/alice/.ssh/authorized_keys",
        &format!("ssh-ed25519 {key} alice@laptop\nssh-ed25519 {key} intruder@evil\n"),
    );
    let second = s
        .call(
            Method::POST,
            &format!("/api/hunts/schedules/{sid}/run"),
            None,
        )
        .await;
    assert_eq!(s.answer_hunts(&web_auth, &web, &web_root, &policy).await, 1);
    let second_id = second.body["id"].as_str().unwrap();
    let f = s
        .call(Method::GET, &format!("/api/hunts/runs/{second_id}"), None)
        .await;
    assert_eq!(f.body["state"], "done");
    let d = s
        .call(
            Method::GET,
            &format!("/api/hunts/diffs?schedule={sid}"),
            None,
        )
        .await;
    let diffs = d.body.as_array().unwrap();
    assert_eq!(diffs.len(), 1, "{}", d.body);
    assert_eq!(diffs[0]["change"], "added");
    assert_eq!(diffs[0]["hostname"], "web1");
    assert_eq!(diffs[0]["row"]["comment"], "intruder@evil");
    assert!(diffs[0]["alert_id"].is_string());
    let alerts = s
        .until("the hunt alert", || async {
            let r = s
                .call(Method::GET, &format!("/api/alerts?rule=hunt:{sid}"), None)
                .await;
            r.body
                .as_array()
                .filter(|a| !a.is_empty())
                .map(|_| r.body.clone())
        })
        .await;
    assert_eq!(alerts[0]["severity"], "high");
    assert!(
        alerts[0]["summary"]
            .as_str()
            .unwrap()
            .contains("comment=intruder@evil")
    );
    let sched = s
        .call(Method::GET, &format!("/api/hunts/schedules/{sid}"), None)
        .await;
    assert_eq!(sched.body["added_7d"], 1);
    assert_eq!(sched.body["last_run"], second_id);

    // Removing a key is history too, without an alert.
    write(
        &web_root,
        "/home/alice/.ssh/authorized_keys",
        &format!("ssh-ed25519 {key} alice@laptop\n"),
    );
    s.call(
        Method::POST,
        &format!("/api/hunts/schedules/{sid}/run"),
        None,
    )
    .await;
    assert_eq!(s.answer_hunts(&web_auth, &web, &web_root, &policy).await, 1);
    let runs = s
        .call(
            Method::GET,
            &format!("/api/hunts/runs?schedule={sid}"),
            None,
        )
        .await;
    let third = runs.body[0]["id"].as_str().unwrap().to_owned();
    s.call(Method::GET, &format!("/api/hunts/runs/{third}"), None)
        .await;
    let d = s
        .call(
            Method::GET,
            &format!("/api/hunts/diffs?schedule={sid}"),
            None,
        )
        .await;
    assert_eq!(d.body[0]["change"], "removed");
    assert!(d.body[0]["alert_id"].is_null());

    assert_eq!(
        s.call(Method::DELETE, &format!("/api/hunts/schedules/{sid}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        s.call(Method::DELETE, &format!("/api/hunts/runs/{run}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        s.call(Method::GET, &format!("/api/hunts/runs/{run}"), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let audit = s.call(Method::GET, "/api/audit?limit=100", None).await;
    let actions: Vec<&str> = audit
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for a in [
        "hunt.run",
        "hunt.saved.create",
        "hunt.tags",
        "hunt.schedule.create",
        "hunt.schedule.run",
    ] {
        assert!(actions.contains(&a), "{a} is audited: {actions:?}");
    }

    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
