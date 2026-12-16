//! The threat intelligence platform through the HTTP API, in-process: a STIX bundle import
//! filling the graph, scored indicators, enrichment of an ingested event with the actor
//! behind it, sightings and their marking, a pattern hunt raising an alert, reports,
//! warninglists, feeds held off by the master switch, and the TAXII server and MISP feed
//! behind client tokens. Nothing here reaches the network.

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

const TOKEN: &str = "ingest-token-for-intel-tests-0123456789";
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
    body: Value,
    text: String,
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
            syslog_udp = "127.0.0.1:0"
            http_token_file = {token:?}
            [detect]
            rules_dir = {rules:?}
            playbooks_dir = {playbooks:?}
            [intel]
            inbox = {inbox:?}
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
            .send(
                Request::post("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"username": "admin", "password": PASSWORD}).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        s.cookie = r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        s.csrf = r.body["csrf"].as_str().unwrap().to_owned();
        s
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
            headers,
            body,
            text,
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

    async fn get(&self, path: &str) -> Value {
        let r = self.call(Method::GET, path, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        r.body
    }

    async fn taxii(&self, path: &str, token: Option<&str>) -> Reply {
        let mut b = Request::get(path);
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        self.send(b.body(Body::empty()).unwrap()).await
    }

    async fn import(&self, source: &str, name: &str, content: &str) -> Value {
        let boundary = "socboundary";
        let form = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"source\"\r\n\r\n{source}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n{content}\r\n--{boundary}--\r\n"
        );
        let req = Request::post("/api/intel/import")
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(form))
            .unwrap();
        let r = self.send(req).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    async fn ingest(&self, body: Value) {
        let req = Request::post("/api/ingest")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        assert_eq!(self.send(req).await.status, StatusCode::OK);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_intel_platform_end_to_end() {
    let mut s = Server::start().await;
    assert!(!s.app.cfg.intel.feeds_enabled);

    // A small ATT&CK-shaped bundle: techniques, an intrusion set, its malware, an indicator.
    let bundle =
        std::fs::read_to_string(repo().join("crates/secops-intel/tests/data/mini-attack.json"))
            .unwrap();
    let r = s.import("Mini ATT&CK", "mini.json", &bundle).await;
    assert_eq!(r["added"], 1, "{r}");

    // The indicator is scored, with the evidence beside the score.
    let list = s.get("/api/intel/indicators?q=203.0.113.50").await;
    let ind = &list[0];
    assert_eq!(ind["value"], "203.0.113.50");
    assert!(ind["score"].as_u64().unwrap() >= 20, "{ind}");
    assert!(!ind["evidence"].as_array().unwrap().is_empty(), "{ind}");
    assert_eq!(ind["status"], "active", "{ind}");
    let ioc_id = ind["id"].as_i64().unwrap();
    let detail = s.get(&format!("/api/intel/indicators/{ioc_id}")).await;
    assert_eq!(
        detail["linked"]["actors"][0]["label"], "APT-Example",
        "{detail}"
    );

    // An event from that address carries the threat fields and the actor behind it.
    s.ingest(json!({"host": "fw1", "message": "outbound", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.50"}))
        .await;
    let row = s
        .until("the enriched event", || async {
            let r = s
                .call(
                    Method::POST,
                    "/api/search",
                    Some(json!({"query": "threat.indicator.value=203.0.113.50", "from": "-1h", "limit": 10})),
                )
                .await;
            r.body["rows"].as_array()?.first().cloned()
        })
        .await;
    let row_text = row.to_string();
    assert!(row_text.contains("APT-Example"), "{row}");
    assert!(row_text.contains("ioc:mini-att"), "{row}");

    // The match is a sighting once the minute's buffer is saved; marking it rescores.
    s.app.matcher.flush_hits(&s.app.intel).unwrap();
    let sightings = s.get(&format!("/api/intel/sightings?ioc={ioc_id}")).await;
    let sid = sightings[0]["id"].as_i64().expect("a sighting");
    assert_eq!(sightings[0]["host"], "fw1");
    let r = s
        .call(
            Method::PATCH,
            &format!("/api/intel/sightings/{sid}"),
            Some(json!({"verdict": "true_positive", "note": "confirmed C2"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let after = s.get(&format!("/api/intel/indicators/{ioc_id}")).await;
    assert!(
        after["evidence"].to_string().contains("sighting"),
        "{}",
        after["evidence"]
    );

    // Enrichment of the entity, and of a warninglisted resolver.
    let e = s.get("/api/intel/enrich?value=203.0.113.50").await;
    assert_eq!(e["indicator"]["value"], "203.0.113.50");
    assert_eq!(e["actors"][0]["label"], "APT-Example", "{e}");
    assert_eq!(e["malware"][0]["label"], "ExampleRAT", "{e}");
    let e = s.get("/api/intel/enrich?value=8.8.8.8").await;
    assert!(e["warninglist"].is_object(), "{e}");
    let w = s.get("/api/intel/warninglists/check?value=8.8.8.8").await;
    assert!(!w["hits"].as_array().unwrap().is_empty(), "{w}");

    // Graph queries and profiles.
    let actors = s.get("/api/intel/actors").await;
    let actor_id = actors[0]["id"].as_str().unwrap().to_owned();
    let p = s.get(&format!("/api/intel/actors/{actor_id}")).await;
    assert!(p["aliases"].to_string().contains("Example Bear"), "{p}");
    assert!(p["techniques"].to_string().contains("T1059"), "{p}");
    let g = s
        .get(&format!("/api/intel/graph/neighbors?id={actor_id}&depth=2"))
        .await;
    assert!(g["nodes"].as_array().unwrap().len() >= 3, "{g}");
    let g = s.get("/api/intel/graph/indicator?value=203.0.113.50").await;
    assert!(g.to_string().contains("ExampleRAT"), "{g}");
    let m = s.get("/api/intel/attack").await;
    assert_eq!(m["loaded"], true);
    assert!(m.to_string().contains("T1071"), "{m}");
    assert_eq!(
        s.call(Method::GET, "/api/intel/malware/not-an-id", None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // A pattern hunt raises an alert on the next matching event.
    let bad = s
        .call(
            Method::POST,
            "/api/intel/hunts/validate",
            Some(json!({"kind": "yara", "source": "rule broken {"})),
        )
        .await;
    assert_eq!(bad.body["ok"], false, "{}", bad.text);
    let good = s
        .call(
            Method::POST,
            "/api/intel/hunts/test",
            Some(json!({"kind": "yara", "source": "rule demo { strings: $a = \"evil\" condition: $a }", "sample": "an evil sample"})),
        )
        .await;
    assert_eq!(good.body["matches"][0], "demo", "{}", good.text);
    let h = s
        .call(
            Method::POST,
            "/api/intel/hunts",
            Some(json!({"name": "paste sites", "kind": "pattern", "query": "message=*pastebin*", "severity": "high"})),
        )
        .await;
    assert_eq!(h.status, StatusCode::CREATED, "{}", h.text);
    let hunt_id = h.body["id"].as_i64().unwrap();
    let y = s
        .call(
            Method::POST,
            "/api/intel/hunts",
            Some(json!({"name": "demo yara", "kind": "yara", "source": "rule demo { strings: $a = \"evil\" condition: $a }"})),
        )
        .await;
    assert_eq!(y.status, StatusCode::CREATED, "{}", y.text);
    let rules = s.app.yara_rules().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "demo yara");
    s.ingest(json!({"host": "ws7", "message": "GET https://pastebin.com/raw/x"}))
        .await;
    let rule = format!("intel.hunt.{hunt_id}");
    s.until("the hunt alert", || async {
        let r = s
            .call(Method::GET, &format!("/api/alerts?rule={rule}"), None)
            .await;
        r.body.as_array()?.first().cloned()
    })
    .await;

    // Reports link indicators, objects and techniques.
    let rep = s
        .call(
            Method::POST,
            "/api/intel/reports",
            Some(
                json!({"title": "APT-Example C2", "body": "Seen at **fw1**.", "tlp": "amber",
                "indicators": ["ip:203.0.113.50"], "objects": [actor_id], "techniques": ["T1071"]}),
            ),
        )
        .await;
    assert_eq!(rep.status, StatusCode::CREATED, "{}", rep.text);
    let rid = rep.body["id"].as_str().unwrap().to_owned();
    let got = s.get(&format!("/api/intel/reports/{rid}")).await;
    assert_eq!(got["tlp"], "amber", "{got}");

    // Feeds ship disabled, and nothing runs while the master switch is off.
    let feeds = s.get("/api/intel/subscriptions").await;
    let names: Vec<&str> = feeds
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"urlhaus") && names.contains(&"mitre-attack"),
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n.contains("openphish")));
    assert!(
        feeds
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["enabled"] == false)
    );
    let r = s
        .call(
            Method::PATCH,
            "/api/intel/subscriptions/urlhaus",
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = s
        .call(Method::POST, "/api/intel/subscriptions/urlhaus/run", None)
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);

    // Package vulnerability matching answers without data too.
    let v = s
        .call(
            Method::POST,
            "/api/intel/vulns/match",
            Some(json!({"os_family": "arch", "packages": [["xz", "5.6.0-1"]]})),
        )
        .await;
    assert_eq!(v.status, StatusCode::OK, "{}", v.text);

    // TAXII and the MISP feed need a client token; the token is shown once.
    assert_eq!(
        s.taxii("/taxii2/", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.taxii("/taxii2/", Some("not-a-token")).await.status,
        StatusCode::UNAUTHORIZED
    );
    let c = s
        .call(
            Method::POST,
            "/api/intel/taxii/clients",
            Some(json!({"name": "partner"})),
        )
        .await;
    assert_eq!(c.status, StatusCode::CREATED, "{}", c.text);
    let token = c.body["token"].as_str().unwrap().to_owned();
    let listed = s.get("/api/intel/taxii/clients").await;
    assert!(!listed.to_string().contains(&token));
    let d = s.taxii("/taxii2/", Some(&token)).await;
    assert_eq!(d.status, StatusCode::OK, "{}", d.text);
    assert_eq!(
        d.headers[header::CONTENT_TYPE],
        "application/taxii+json;version=2.1"
    );
    let cols = s.taxii("/taxii2/api/collections/", Some(&token)).await;
    let ind_col = cols.body["collections"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let objs = s
        .taxii(
            &format!("/taxii2/api/collections/{ind_col}/objects/?limit=10"),
            Some(&token),
        )
        .await;
    assert_eq!(objs.status, StatusCode::OK, "{}", objs.text);
    assert!(objs.text.contains("203.0.113.50"), "{}", objs.text);
    assert!(objs.headers.contains_key("x-taxii-date-added-last"));
    let manifest = s.taxii("/misp-feed/manifest.json", Some(&token)).await;
    assert_eq!(manifest.status, StatusCode::OK, "{}", manifest.text);
    let info = s.get("/api/intel/taxii/info").await;
    assert!(
        info["collections"][0]["objects"].as_u64().unwrap() >= 1,
        "{info}"
    );

    // A viewer reads but changes nothing.
    auth::create_user(&s.app.db(), "vic", PASSWORD, Role::Viewer).unwrap();
    let r = s
        .send(
            Request::post("/api/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "vic", "password": PASSWORD}).to_string(),
                ))
                .unwrap(),
        )
        .await;
    s.cookie = r.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    s.csrf = r.body["csrf"].as_str().unwrap().to_owned();
    s.get("/api/intel/indicators").await;
    let r = s
        .call(
            Method::PATCH,
            &format!("/api/intel/sightings/{sid}"),
            Some(json!({"verdict": "false_positive"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        s.call(Method::GET, "/api/intel/taxii/clients", None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
