//! Geolocation through the whole server: upload and attribution, refusal of a
//! bad file, enrichment at ingest, searching geo fields and `geoip()`, a geo
//! rule raising an alert, the map, lookups, rollback and the fetch switch.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secops_geo::writer::{Writer, city_record, fixture_asn, fixture_city};
use secops_server::auth::{self, Role};
use secops_server::{App, Background, Config};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const TOKEN: &str = "ingest-token-for-geo-tests-0123456789";
const PASSWORD: &str = "a long test password";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn epoch(days_ago: i64) -> u64 {
    (time::OffsetDateTime::now_utc() - time::Duration::days(days_ago)).unix_timestamp() as u64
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
        std::fs::write(&token_file, TOKEN).unwrap();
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
            [geo]
            inbox = {geo_inbox:?}
            documentation_internal = false
            [geo.home]
            lat = 47.61
            lon = -122.33
            country = "US"
            [geo.detect]
            deny_countries = ["JP"]
            "#,
            data = dir.path().join("data"),
            ui = repo().join("ui"),
            token = token_file,
            rules = repo().join("rules"),
            playbooks = repo().join("playbooks"),
            inbox = dir.path().join("inbox"),
            geo_inbox = dir.path().join("geo-inbox"),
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
        s.csrf = r.body["csrf"].as_str().unwrap().to_owned();
        s
    }

    async fn send(&mut self, req: Request<Body>) -> Reply {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        if let Some(c) = resp.headers().get(header::SET_COOKIE) {
            self.cookie = c.to_str().unwrap().split(';').next().unwrap().to_owned();
        }
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn call(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, self.cookie.clone())
            .header("x-csrf-token", self.csrf.clone());
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        };
        self.send(req.unwrap()).await
    }

    async fn upload(&mut self, name: &str, bytes: &[u8]) -> Reply {
        let boundary = "geoboundary";
        let mut form = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        form.extend_from_slice(bytes);
        form.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let req = Request::post("/api/geo/databases")
            .header(header::COOKIE, self.cookie.clone())
            .header("x-csrf-token", self.csrf.clone())
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(form))
            .unwrap();
        self.send(req).await
    }

    async fn ingest(&mut self, body: Value) {
        let req = Request::post("/api/ingest")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        assert_eq!(self.send(req).await.status, StatusCode::OK);
    }

    async fn search(&mut self, query: &str) -> Value {
        let r = self
            .call(
                Method::POST,
                "/api/search",
                Some(json!({"query": query, "from": "-1h", "limit": 100})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{query}: {}", r.body);
        r.body
    }

    async fn until(&mut self, what: &str, query: &str, want: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let v = self.search(query).await;
            if want(&v) {
                return v;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {v}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

fn gz(b: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn geolocation_end_to_end() {
    let mut s = Server::start().await;

    let st = s.call(Method::GET, "/api/geo/status", None).await;
    assert_eq!(st.status, StatusCode::OK);
    assert!(
        st.body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("No location database"))
    );
    assert_eq!(st.body["fetch"]["enabled"], false);
    assert_eq!(st.body["home"]["country"], "US");

    // A file that is not a database is refused and audited; nothing is installed.
    let r = s.upload("notes.mmdb", b"not a database").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body["error"]
            .as_str()
            .unwrap()
            .contains("not a MaxMind DB")
    );

    let r = s
        .upload("dbip-city-lite.mmdb", &fixture_city(epoch(3)))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["installed"]["vendor"], "DB-IP");
    let r = s
        .upload("dbip-asn-lite.mmdb.gz", &gz(&fixture_asn(epoch(70))))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let st = s.call(Method::GET, "/api/geo/status", None).await.body;
    assert_eq!(st["attribution"][0]["text"], "IP geolocation by DB-IP");
    assert_eq!(st["attribution"][0]["url"], "https://db-ip.com");
    assert_eq!(st["attribution"][0]["license"], "CC BY 4.0");
    let asn = st["databases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["slot"] == "asn")
        .unwrap()
        .clone();
    assert_eq!(
        (asn["stale"].as_bool(), asn["age_days"].as_i64()),
        (Some(true), Some(70))
    );
    assert!(
        st["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("asn database"))
    );
    let audit = s.call(Method::GET, "/api/audit?limit=20", None).await.body;
    let actions: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap())
        .collect();
    assert!(
        actions.contains(&"geo.install") && actions.contains(&"geo.refused"),
        "{actions:?}"
    );

    // Enrichment at ingest, then the fields are searchable like any other.
    s.ingest(json!([
        {"kind": "ndr.conn", "host": "sensor1", "src_ip": "10.0.0.5", "dst_ip": "192.0.2.10", "message": "conn",
         "network.bytes_out": "1200", "network.bytes_in": "800", "network.protocol": "tls"},
        {"kind": "ndr.conn", "host": "sensor1", "src_ip": "10.0.0.5", "dst_ip": "2001:db8:1::5", "message": "conn",
         "network.protocol": "dns"},
        {"host": "web1", "process": "sshd", "message": "Accepted password for bob from 198.51.100.9 port 4022 ssh2"},
    ]))
    .await;
    let r = s
        .until("geo fields", "dst_geo.country_iso_code=FR", |v| {
            v["matched"] == 1
        })
        .await;
    let row = &r["rows"][0];
    assert_eq!(row["dst_geo.city_name"], "Paris");
    assert_eq!(row["dst_as.organization.name"], "Example Hosting SAS");
    assert_eq!(row["src_geo.network"], "internal");
    let r = s.search("kind=ndr.conn | stats count by dst_as.organization.name | sort dst_as.organization.name").await;
    assert_eq!(
        r["rows"][0]["dst_as.organization.name"],
        "Example Hosting SAS"
    );
    assert_eq!(
        r["rows"][1]["dst_as.organization.name"],
        "Example IPv6 GmbH"
    );
    let r = s.search("kind=ndr.conn dst_geo.country_iso_code=FR | eval c = geoip(dst_ip), city = geoip(dst_ip, \"city\") | table c, city").await;
    assert_eq!(
        (r["rows"][0]["c"].as_str(), r["rows"][0]["city"].as_str()),
        (Some("FR"), Some("Paris"))
    );

    // The login from a denied country raises the geo rule's alert.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let a = s
            .call(Method::GET, "/api/alerts?rule=geo-denied-country", None)
            .await
            .body;
        if let Some(a) = a.as_array().and_then(|l| l.first()) {
            assert!(
                a["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["value"] == "198.51.100.9")
            );
            break;
        }
        assert!(Instant::now() < deadline, "no geo-denied-country alert");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // The map sums traffic by country per direction, with the home point.
    let m = s.call(Method::GET, "/api/geo/map?from=-1h", None).await;
    assert_eq!(m.status, StatusCode::OK, "{}", m.body);
    let fr = m.body["countries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["iso"] == "FR")
        .unwrap()
        .clone();
    assert_eq!(
        (fr["conns_out"].as_u64(), fr["bytes_out"].as_u64()),
        (Some(1), Some(2000))
    );
    assert_eq!(m.body["home"]["lat"], 47.61);
    assert!(
        m.body["points"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["city"] == "Paris")
    );
    let m = s
        .call(Method::GET, "/api/geo/map?from=-1h&protocol=dns", None)
        .await
        .body;
    assert_eq!(m["countries"].as_array().unwrap().len(), 1);
    assert_eq!(m["countries"][0]["iso"], "US");
    assert_eq!(
        s.call(Method::GET, "/api/geo/map?direction=sideways", None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    let l = s
        .call(
            Method::GET,
            "/api/geo/lookup?ip=192.0.2.10,10.0.0.1,nope",
            None,
        )
        .await
        .body;
    assert_eq!(l[0]["geo"]["country_iso_code"], "FR");
    assert_eq!(
        (l[1]["scope"].as_str(), l[2]["scope"].as_str()),
        (Some("internal"), Some("invalid"))
    );

    // A newer upload, then rollback to the first one.
    let mut w = Writer::new("DBIP-City-Lite", "x", epoch(1));
    w.insert(
        "192.0.2.0/24".parse().unwrap(),
        &city_record(
            "NL",
            "Netherlands",
            "Amsterdam",
            "North Holland",
            "EU",
            52.37,
            4.9,
        ),
    );
    assert_eq!(
        s.upload("newer.mmdb", &w.build()).await.status,
        StatusCode::OK
    );
    let l = s
        .call(Method::GET, "/api/geo/lookup?ip=192.0.2.10", None)
        .await
        .body;
    assert_eq!(l[0]["geo"]["country_iso_code"], "NL");
    let r = s
        .call(Method::POST, "/api/geo/databases/location/rollback", None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let l = s
        .call(Method::GET, "/api/geo/lookup?ip=192.0.2.10", None)
        .await
        .body;
    assert_eq!(l[0]["geo"]["country_iso_code"], "FR");
    assert_eq!(
        s.call(Method::POST, "/api/geo/databases/nope/rollback", None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Fetching is off unless switched on.
    assert_eq!(
        s.call(Method::POST, "/api/geo/fetch", None).await.status,
        StatusCode::CONFLICT
    );

    let bg = s.bg.take().unwrap();
    bg.shutdown(&s.app).await;
}
