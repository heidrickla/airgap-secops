//! The vCenter and Cloudflare pull connectors against fakes served by axum in
//! the test process: login and session reuse, a re-login when the session
//! expires, halving a full window, the cursor across pulls and restarts,
//! audit-log pages, and that nothing secret lands in the status.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::Connection;
use secops_core::Event;
use secops_ingest::ParserRegistry;
use secops_ingest::cloudflare::{CloudflareConfig, CloudflarePuller};
use secops_ingest::pull::fmt_ts;
use secops_ingest::vcenter::{QUERY_CAP, VcenterConfig, VcenterPuller};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;

const PASSWORD: &str = "invented-vcenter-password";
const CF_TOKEN: &str = "invented-cloudflare-token-0123456789";

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn drain(rx: &mut mpsc::Receiver<Event>) -> Vec<Event> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push(e);
    }
    out
}

fn parsed(mut ev: Event) -> Event {
    ParserRegistry::default().apply(&mut ev);
    ev
}

// ---- vCenter ----

#[derive(Default)]
struct Vc {
    /// (created, xml of the returnval) for the real events.
    events: Vec<(OffsetDateTime, String)>,
    logins: usize,
    queries: Vec<(OffsetDateTime, OffsetDateTime)>,
    expire_session: bool,
    session: u32,
}

type VcShared = Arc<Mutex<Vc>>;

const ENV_OPEN: &str = r#"<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>"#;
const ENV_CLOSE: &str = "</soapenv:Body></soapenv:Envelope>";

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap() + a.len();
    let j = s[i..].find(b).unwrap() + i;
    &s[i..j]
}

fn soap_fault(status: StatusCode, text: &str, kind: &str) -> Response {
    let body = format!(
        "{ENV_OPEN}<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{text}</faultstring><detail><{kind}Fault xmlns=\"urn:vim25\" xsi:type=\"{kind}\"></{kind}Fault></detail></soapenv:Fault>{ENV_CLOSE}"
    );
    (status, body).into_response()
}

async fn sdk(State(vc): State<VcShared>, headers: HeaderMap, body: Bytes) -> Response {
    let body = String::from_utf8(body.to_vec()).unwrap();
    let mut v = vc.lock().unwrap();
    if body.contains("<RetrieveServiceContent") {
        return format!(
            "{ENV_OPEN}<RetrieveServiceContentResponse xmlns=\"urn:vim25\"><returnval><rootFolder type=\"Folder\">group-d1</rootFolder><sessionManager type=\"SessionManager\">SessionManager</sessionManager><eventManager type=\"EventManager\">EventManager</eventManager></returnval></RetrieveServiceContentResponse>{ENV_CLOSE}"
        )
        .into_response();
    }
    if body.contains("<Login") {
        assert!(body.contains("<_this type=\"SessionManager\">SessionManager</_this>"));
        if between(&body, "<password>", "</password>") != PASSWORD {
            return soap_fault(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Cannot complete login due to an incorrect user name or password.",
                "InvalidLogin",
            );
        }
        assert_eq!(
            between(&body, "<userName>", "</userName>"),
            "svc-soc@vsphere.local"
        );
        v.logins += 1;
        v.session += 1;
        let cookie = format!(
            "vmware_soap_session=\"s{}\"; Path=/; HttpOnly; Secure;",
            v.session
        );
        return ([(header::SET_COOKIE, cookie)], format!("{ENV_OPEN}<LoginResponse xmlns=\"urn:vim25\"><returnval><key>k</key></returnval></LoginResponse>{ENV_CLOSE}")).into_response();
    }
    assert!(body.contains("<QueryEvents"), "unexpected call: {body}");
    let want = format!("vmware_soap_session=\"s{}\"", v.session);
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|c| c.to_str().ok())
        .unwrap_or("");
    if cookie != want || std::mem::take(&mut v.expire_session) {
        return soap_fault(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The session is not authenticated.",
            "NotAuthenticated",
        );
    }
    let t = |name: &str| {
        OffsetDateTime::parse(
            between(&body, &format!("<{name}>"), &format!("</{name}>")),
            &Rfc3339,
        )
        .unwrap()
    };
    let (from, to) = (t("beginTime"), t("endTime"));
    v.queries.push((from, to));
    let mut out = String::new();
    if to - from > time::Duration::minutes(40) {
        // vCenter caps an answer at QUERY_CAP; the connector must split the window.
        for i in 0..QUERY_CAP {
            out.push_str(&format!(
                "<returnval xsi:type=\"GeneralUserEvent\"><key>{}</key><createdTime>{}</createdTime><fullFormattedMessage>filler</fullFormattedMessage></returnval>",
                900_000 + i,
                fmt_ts(from)
            ));
        }
    } else {
        for (ts, xml) in &v.events {
            if *ts >= from && *ts <= to {
                out.push_str(xml);
            }
        }
    }
    format!(
        "{ENV_OPEN}<QueryEventsResponse xmlns=\"urn:vim25\">{out}</QueryEventsResponse>{ENV_CLOSE}"
    )
    .into_response()
}

fn login_event(key: u32, at: OffsetDateTime, ip: &str) -> (OffsetDateTime, String) {
    (
        at,
        format!(
            "<returnval xsi:type=\"UserLoginSessionEvent\"><key>{key}</key><chainId>{key}</chainId><createdTime>{}</createdTime><userName>VSPHERE.LOCAL\\svc-soc</userName><datacenter><datacenter type=\"Datacenter\">datacenter-3</datacenter><name>Home</name></datacenter><fullFormattedMessage>User VSPHERE.LOCAL\\svc-soc@{ip} logged in as VMware vim-java 1.0</fullFormattedMessage><ipAddress>{ip}</ipAddress><userAgent>VMware vim-java 1.0</userAgent><locale>en</locale><sessionId>52a1</sessionId></returnval>",
            fmt_ts(at)
        ),
    )
}

fn snapshot_event(key: u32, at: OffsetDateTime) -> (OffsetDateTime, String) {
    (
        at,
        format!(
            "<returnval xsi:type=\"TaskEvent\"><key>{key}</key><chainId>{key}</chainId><createdTime>{}</createdTime><userName>VSPHERE.LOCAL\\alice</userName><datacenter><datacenter type=\"Datacenter\">datacenter-3</datacenter><name>Home</name></datacenter><host><host type=\"HostSystem\">host-12</host><name>esxi2.example.com</name></host><vm><vm type=\"VirtualMachine\">vm-42</vm><name>vault</name></vm><fullFormattedMessage>Task: Create virtual machine snapshot</fullFormattedMessage><info><key>task-981</key><task type=\"Task\">task-981</task><descriptionId>VirtualMachine.createSnapshot</descriptionId><state>running</state></info></returnval>",
            fmt_ts(at)
        ),
    )
}

fn vc_config(base: &str, password: &str) -> VcenterConfig {
    let mut c = VcenterConfig::new(base, "svc-soc@vsphere.local", password);
    c.initial_lookback = Duration::from_secs(3600);
    c.settle = Duration::ZERO;
    c.request_timeout = Duration::from_secs(10);
    c
}

#[tokio::test]
async fn vcenter_pulls_splits_full_windows_relogs_and_resumes() {
    let vc: VcShared = Arc::default();
    let now = OffsetDateTime::now_utc();
    {
        let mut v = vc.lock().unwrap();
        v.events.push(login_event(
            101,
            now - time::Duration::minutes(50),
            "10.0.10.61",
        ));
        v.events
            .push(snapshot_event(102, now - time::Duration::minutes(20)));
        v.events.push(login_event(
            103,
            now - time::Duration::minutes(5),
            "10.0.10.15",
        ));
    }
    let base = serve(
        Router::new()
            .route("/sdk", post(sdk))
            .with_state(vc.clone()),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pull.db");
    let (tx, mut rx) = mpsc::channel(4096);

    let mut p = VcenterPuller::new(
        vc_config(&base, PASSWORD),
        Connection::open(&db_path).unwrap(),
    )
    .unwrap();
    assert_eq!(p.pull_once(&tx).await.unwrap(), 3);
    let events: Vec<Event> = drain(&mut rx).into_iter().map(parsed).collect();
    assert_eq!(
        events.len(),
        3,
        "the filler from the full window was dropped"
    );
    {
        let v = vc.lock().unwrap();
        assert_eq!(v.logins, 1);
        // One full hour, then its two halves.
        assert_eq!(v.queries.len(), 3, "{:?}", v.queries);
    }
    assert!(
        events
            .iter()
            .all(|e| e.host == "127.0.0.1" && e.kind == "vcenter")
    );
    assert_eq!(events[0].action.as_deref(), Some("login_success"));
    assert_eq!(events[0].src_ip.as_deref(), Some("10.0.10.61"));
    assert_eq!(events[1].action.as_deref(), Some("vm_snapshot"));
    assert_eq!(events[1].get("vcenter.vm").as_deref(), Some("vault"));
    assert_eq!(
        events[1].get("vcenter.host").as_deref(),
        Some("esxi2.example.com")
    );
    assert_eq!(
        events[1].get("vcenter.snapshot_op").as_deref(),
        Some("createSnapshot")
    );
    assert_eq!(
        events[2].time.unix_timestamp(),
        (now - time::Duration::minutes(5)).unix_timestamp()
    );
    let st = p.status_handle().get();
    assert_eq!(st.pulled, 3);
    assert!(st.last_error.is_none());

    // Nothing new: the boundary event is not sent twice, the session is reused.
    assert_eq!(p.pull_once(&tx).await.unwrap(), 0);
    assert_eq!(vc.lock().unwrap().logins, 1);

    // The session expires: one new login, then the new event.
    {
        let mut v = vc.lock().unwrap();
        v.expire_session = true;
        v.events
            .push(login_event(104, OffsetDateTime::now_utc(), "10.0.10.15"));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(p.pull_once(&tx).await.unwrap(), 1);
    assert_eq!(vc.lock().unwrap().logins, 2);
    assert_eq!(drain(&mut rx).len(), 1);
    drop(p);

    // A restart resumes from the stored cursor.
    let mut p = VcenterPuller::new(
        vc_config(&base, PASSWORD),
        Connection::open(&db_path).unwrap(),
    )
    .unwrap();
    assert_eq!(p.pull_once(&tx).await.unwrap(), 0);
    assert!(drain(&mut rx).is_empty());
}

#[tokio::test]
async fn vcenter_login_failure_is_reported_without_the_password() {
    let vc: VcShared = Arc::default();
    let base = serve(
        Router::new()
            .route("/sdk", post(sdk))
            .with_state(vc.clone()),
    )
    .await;
    let (tx, _rx) = mpsc::channel(16);
    let mut p = VcenterPuller::new(
        vc_config(&base, "a-wrong-invented-password"),
        Connection::open_in_memory().unwrap(),
    )
    .unwrap();
    let err = p.pull_once(&tx).await.unwrap_err().to_string();
    assert!(err.contains("incorrect user name or password"), "{err}");
    let st = p.status_handle().get();
    let shown = serde_json::to_string(&st).unwrap();
    assert!(st.last_error.is_some());
    assert!(!shown.contains("a-wrong-invented-password") && !err.contains("a-wrong-invented"));
    assert_eq!(st.pulled, 0);
}

// ---- Cloudflare ----

#[derive(Default)]
struct Cf {
    access: Vec<Value>,
    audit: Vec<Value>,
    requests: Vec<(String, HashMap<String, String>)>,
    bad_auth: usize,
}

type CfShared = Arc<Mutex<Cf>>;

const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

fn authorised(cf: &mut Cf, headers: &HeaderMap) -> bool {
    let ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {CF_TOKEN}"));
    if !ok {
        cf.bad_auth += 1;
    }
    ok
}

fn within(r: &Value, key: &str, from: &str, to: &str) -> bool {
    let t = |s: &str| OffsetDateTime::parse(s, &Rfc3339).unwrap();
    let at = t(r[key].as_str().unwrap());
    at >= t(from) && at <= t(to)
}

fn refused() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}], "result": null})),
    )
        .into_response()
}

async fn access_requests(
    State(cf): State<CfShared>,
    Path(account): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut f = cf.lock().unwrap();
    if !authorised(&mut f, &headers) {
        return refused();
    }
    assert_eq!(account, ACCOUNT);
    f.requests.push(("access".into(), q.clone()));
    let rows: Vec<Value> = f
        .access
        .iter()
        .filter(|r| within(r, "created_at", &q["since"], &q["until"]))
        .cloned()
        .collect();
    Json(json!({"success": true, "errors": [], "messages": [], "result": rows})).into_response()
}

async fn audit_logs(
    State(cf): State<CfShared>,
    Path(account): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut f = cf.lock().unwrap();
    if !authorised(&mut f, &headers) {
        return refused();
    }
    assert_eq!(account, ACCOUNT);
    f.requests.push(("audit".into(), q.clone()));
    let per: usize = q["per_page"].parse().unwrap();
    let page: usize = q["page"].parse().unwrap();
    let rows: Vec<Value> = f
        .audit
        .iter()
        .filter(|r| within(r, "when", &q["since"], &q["before"]))
        .skip((page - 1) * per)
        .take(per)
        .cloned()
        .collect();
    Json(
        json!({"success": true, "errors": [], "messages": [], "result": rows,
        "result_info": {"page": page, "per_page": per, "count": rows.len()}}),
    )
    .into_response()
}

fn access_row(ray: &str, at: OffsetDateTime, allowed: bool) -> Value {
    json!({"user_email": "alice@example.com", "ip_address": "198.51.100.7",
        "app_uid": "0e5a1c2d-3b4f-4a6e-9c8d-7b6a5f4e3d2c", "app_domain": "ha.example.com",
        "action": "login", "allowed": allowed, "created_at": fmt_ts(at),
        "connection": "github", "country": "us", "ray_id": ray})
}

fn audit_row(id: &str, at: OffsetDateTime, resource: &str) -> Value {
    json!({"id": id, "when": fmt_ts(at), "action": {"type": "update", "result": true},
        "actor": {"email": "alice@example.com", "ip": "198.51.100.7", "type": "user"},
        "resource": {"type": resource, "id": "r1"}, "metadata": {"name": "ha-services"}})
}

fn cf_config(base: &str, token: &str) -> CloudflareConfig {
    let mut c = CloudflareConfig::new(ACCOUNT, token);
    c.api_base = format!("{base}/client/v4");
    c.initial_lookback = Duration::from_secs(24 * 3600);
    c.settle = Duration::ZERO;
    c.page_size = 2;
    c.request_timeout = Duration::from_secs(10);
    c
}

#[tokio::test]
async fn cloudflare_pulls_both_streams_pages_and_resumes() {
    let cf: CfShared = Arc::default();
    let now = OffsetDateTime::now_utc();
    {
        let mut f = cf.lock().unwrap();
        f.access.push(access_row(
            "8f2a6b1c9d0e1f01",
            now - time::Duration::hours(3),
            true,
        ));
        f.access.push(access_row(
            "8f2a6b1c9d0e1f02",
            now - time::Duration::hours(2),
            false,
        ));
        for (i, res) in [
            "cfd_tunnel",
            "DNS_record",
            "access.policy",
            "account",
            "zone",
        ]
        .iter()
        .enumerate()
        {
            f.audit.push(audit_row(
                &format!("a1b2c3d4-0000-4000-8000-00000000000{i}"),
                now - time::Duration::minutes(90 - 10 * i as i64),
                res,
            ));
        }
    }
    let app = Router::new()
        .route(
            "/client/v4/accounts/{account}/access/logs/access_requests",
            get(access_requests),
        )
        .route("/client/v4/accounts/{account}/audit_logs", get(audit_logs))
        .with_state(cf.clone());
    let base = serve(app).await;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pull.db");
    let (tx, mut rx) = mpsc::channel(256);

    let mut p = CloudflarePuller::new(
        cf_config(&base, CF_TOKEN),
        Connection::open(&db_path).unwrap(),
    )
    .unwrap();
    assert_eq!(p.pull_once(&tx).await.unwrap(), 7);
    let events: Vec<Event> = drain(&mut rx).into_iter().map(parsed).collect();
    assert_eq!(events.len(), 7);
    {
        let f = cf.lock().unwrap();
        let audit_pages = f.requests.iter().filter(|(s, _)| s == "audit").count();
        assert_eq!(audit_pages, 3, "5 records at 2 a page");
        assert_eq!(f.bad_auth, 0);
        let (_, q) = f.requests.iter().find(|(s, _)| s == "access").unwrap();
        assert_eq!(q["direction"], "asc");
        assert_eq!(q["limit"], "1000");
    }
    assert!(events.iter().all(|e| e.kind == "cloudflare"));
    assert_eq!(events[0].action.as_deref(), Some("login_success"));
    assert_eq!(
        events[1].get("cloudflare.event").as_deref(),
        Some("access_denied")
    );
    let audit: Vec<String> = events[2..]
        .iter()
        .map(|e| e.get("cloudflare.event").unwrap())
        .collect();
    assert_eq!(
        audit,
        [
            "tunnel_change",
            "dns_change",
            "access_policy_change",
            "account_change",
            "other_change"
        ]
    );
    assert!(
        events[2..]
            .iter()
            .all(|e| e.get("cloudflare.stream").as_deref() == Some("audit"))
    );

    // A new record in each stream; the old ones are not sent again, even after a restart.
    drop(p);
    {
        let mut f = cf.lock().unwrap();
        f.access.push(access_row(
            "8f2a6b1c9d0e1f03",
            OffsetDateTime::now_utc(),
            true,
        ));
        f.audit.push(audit_row(
            "a1b2c3d4-0000-4000-8000-000000000009",
            OffsetDateTime::now_utc(),
            "DNS_record",
        ));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut p = CloudflarePuller::new(
        cf_config(&base, CF_TOKEN),
        Connection::open(&db_path).unwrap(),
    )
    .unwrap();
    assert_eq!(p.pull_once(&tx).await.unwrap(), 2);
    assert_eq!(drain(&mut rx).len(), 2);
    assert_eq!(p.pull_once(&tx).await.unwrap(), 0);
}

#[tokio::test]
async fn cloudflare_refusal_is_reported_without_the_token() {
    let cf: CfShared = Arc::default();
    let app = Router::new()
        .route(
            "/client/v4/accounts/{account}/access/logs/access_requests",
            get(access_requests),
        )
        .route("/client/v4/accounts/{account}/audit_logs", get(audit_logs))
        .with_state(cf.clone());
    let base = serve(app).await;
    let (tx, _rx) = mpsc::channel(16);
    let wrong = "invented-wrong-token-9876543210";
    let mut p = CloudflarePuller::new(
        cf_config(&base, wrong),
        Connection::open_in_memory().unwrap(),
    )
    .unwrap();
    let err = p.pull_once(&tx).await.unwrap_err().to_string();
    assert!(
        err.contains("403") && err.contains("Authentication error"),
        "{err}"
    );
    let shown = serde_json::to_string(&p.status_handle().get()).unwrap();
    assert!(!shown.contains(wrong) && !err.contains(wrong));
    assert_eq!(cf.lock().unwrap().bad_auth, 1, "stops at the first refusal");
}
