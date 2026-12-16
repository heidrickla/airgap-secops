//! The puller against a fake Graylog served by axum in the test process.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::Connection;
use secops_core::Severity;
use secops_ingest::graylog::{GraylogAuth, GraylogConfig, GraylogPuller, graylog_message_to_event};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;

#[derive(Default)]
struct Fake {
    /// (timestamp, id, text) kept sorted by the test.
    messages: Vec<(String, String, String)>,
    requests: Vec<HashMap<String, String>>,
    auth_seen: Vec<(Option<String>, Option<String>)>,
    fail_next: bool,
}

type Shared = Arc<Mutex<Fake>>;

async fn search(
    State(fake): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    let mut f = fake.lock().unwrap();
    f.auth_seen.push((
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        headers
            .get("x-requested-by")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    ));
    f.requests.push(q.clone());
    if std::mem::take(&mut f.fail_next) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let parse = |k: &str| OffsetDateTime::parse(&q[k], &Rfc3339).unwrap();
    let (from, to) = (parse("from"), parse("to"));
    let limit: usize = q["limit"].parse().unwrap();
    let mut rows: Vec<_> = f
        .messages
        .iter()
        .filter(|(ts, _, _)| {
            let t = OffsetDateTime::parse(ts, &Rfc3339).unwrap();
            t >= from && t <= to
        })
        .cloned()
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.truncate(limit);
    let messages: Vec<Value> = rows
        .into_iter()
        .map(|(ts, id, text)| {
            json!({"index":"graylog_0","message":{
                "_id": id, "timestamp": ts, "source": "fw1", "message": text,
                "level": 6, "facility": "auth", "application_name": "sshd",
                "gl2_remote_ip": "10.0.0.1", "streams": ["s1"], "custom_field": "x"
            }})
        })
        .collect();
    Ok(Json(
        json!({"messages": messages, "total_results": messages.len()}),
    ))
}

async fn start() -> (String, Shared) {
    let fake: Shared = Arc::default();
    let app = Router::new()
        .route("/api/search/universal/absolute", get(search))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, fake)
}

fn config(url: &str) -> GraylogConfig {
    let mut c = GraylogConfig::new(url, GraylogAuth::Token("secret-token".into()));
    // The fixed test timestamps are old; reach back far enough on first pull.
    c.initial_lookback = Duration::from_secs(10 * 365 * 24 * 3600);
    c.settle = Duration::ZERO;
    c.batch_size = 100;
    c
}

fn add(fake: &Shared, ts: &str, id: &str, text: &str) {
    fake.lock()
        .unwrap()
        .messages
        .push((ts.into(), id.into(), text.into()));
}

fn drain(rx: &mut mpsc::Receiver<secops_core::Event>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        out.push(e.message);
    }
    out
}

#[tokio::test]
async fn pulls_converts_and_authenticates() {
    let (url, fake) = start().await;
    add(&fake, "2026-12-14T10:00:00.000Z", "m1", "first");
    add(&fake, "2026-12-14T10:00:01.000Z", "m2", "second");
    let db = tempfile::NamedTempFile::new().unwrap();
    let mut p = GraylogPuller::new(config(&url), Connection::open(db.path()).unwrap()).unwrap();
    let (tx, mut rx) = mpsc::channel(100);
    let out = p.pull_once(&tx).await.unwrap();
    assert_eq!(out.events, 2);
    assert!(!out.more);
    let e = rx.recv().await.unwrap();
    assert_eq!(e.source, "graylog");
    assert_eq!(e.host, "fw1");
    assert_eq!(e.message, "first");
    assert_eq!(e.severity, Severity::Info);
    assert_eq!(e.process.as_deref(), Some("sshd"));
    assert_eq!(e.fields.get("facility").map(String::as_str), Some("auth"));
    assert_eq!(e.fields.get("custom_field").map(String::as_str), Some("x"));
    assert_eq!(e.fields.get("graylog.id").map(String::as_str), Some("m1"));
    assert!(!e.fields.keys().any(|k| k.starts_with("gl2_")));
    assert_eq!(e.time.unix_timestamp(), 1797242400);

    let f = fake.lock().unwrap();
    let (auth, by) = &f.auth_seen[0];
    // base64("secret-token:token")
    assert_eq!(auth.as_deref(), Some("Basic c2VjcmV0LXRva2VuOnRva2Vu"));
    assert_eq!(by.as_deref(), Some("airgap-secops"));
    assert_eq!(f.requests[0]["sort"], "timestamp:asc");
    assert_eq!(f.requests[0]["query"], "*");
}

#[tokio::test]
async fn second_pull_repeats_nothing_and_takes_only_new_messages() {
    let (url, fake) = start().await;
    add(&fake, "2026-12-14T10:00:00.000Z", "m1", "first");
    add(&fake, "2026-12-14T10:00:01.000Z", "m2", "second-a");
    add(&fake, "2026-12-14T10:00:01.000Z", "m3", "second-b");
    let db = tempfile::NamedTempFile::new().unwrap();
    let mut p = GraylogPuller::new(config(&url), Connection::open(db.path()).unwrap()).unwrap();
    let (tx, mut rx) = mpsc::channel(100);
    p.pull_once(&tx).await.unwrap();
    assert_eq!(drain(&mut rx).len(), 3);

    // Nothing new: the boundary millisecond comes back and is filtered out.
    let out = p.pull_once(&tx).await.unwrap();
    assert_eq!(out.events, 0);
    assert!(drain(&mut rx).is_empty());

    // A new message in the same millisecond as the cursor, and one later.
    add(&fake, "2026-12-14T10:00:01.000Z", "m4", "same-ms-late");
    add(&fake, "2026-12-14T10:00:05.000Z", "m5", "later");
    let out = p.pull_once(&tx).await.unwrap();
    assert_eq!(out.events, 2);
    assert_eq!(drain(&mut rx), vec!["same-ms-late", "later"]);
    let (ts, ids) = p.cursor().unwrap();
    assert_eq!(ts.unix_timestamp(), 1797242405);
    assert_eq!(ids, vec!["m5"]);
}

#[tokio::test]
async fn restart_resumes_from_the_stored_cursor() {
    let (url, fake) = start().await;
    add(&fake, "2026-12-14T10:00:00.000Z", "m1", "first");
    add(&fake, "2026-12-14T10:00:00.000Z", "m2", "first-b");
    let db = tempfile::NamedTempFile::new().unwrap();
    {
        let mut p = GraylogPuller::new(config(&url), Connection::open(db.path()).unwrap()).unwrap();
        let (tx, mut rx) = mpsc::channel(100);
        p.pull_once(&tx).await.unwrap();
        assert_eq!(drain(&mut rx).len(), 2);
    }
    add(&fake, "2026-12-14T10:00:09.000Z", "m3", "after-restart");
    let mut p = GraylogPuller::new(config(&url), Connection::open(db.path()).unwrap()).unwrap();
    assert_eq!(p.cursor().unwrap().1, vec!["m1", "m2"]);
    let (tx, mut rx) = mpsc::channel(100);
    p.pull_once(&tx).await.unwrap();
    assert_eq!(drain(&mut rx), vec!["after-restart"]);
}

#[tokio::test]
async fn a_full_page_asks_for_more_and_the_seen_ids_do_not_crowd_it_out() {
    let (url, fake) = start().await;
    // Five messages in one millisecond, batch of two: the cursor stops mid-millisecond.
    for i in 0..5 {
        add(
            &fake,
            "2026-12-14T10:00:00.000Z",
            &format!("m{i}"),
            &format!("msg{i}"),
        );
    }
    let mut cfg = config(&url);
    cfg.batch_size = 2;
    let db = tempfile::NamedTempFile::new().unwrap();
    let mut p = GraylogPuller::new(cfg, Connection::open(db.path()).unwrap()).unwrap();
    let (tx, mut rx) = mpsc::channel(100);
    let mut total = 0;
    for _ in 0..10 {
        let out = p.pull_once(&tx).await.unwrap();
        total += out.events;
        if !out.more {
            break;
        }
    }
    let got = drain(&mut rx);
    assert_eq!(total, 5);
    let mut sorted = got.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 5, "no message twice: {got:?}");
}

#[tokio::test]
async fn failures_are_reported_and_the_next_pull_recovers() {
    let (url, fake) = start().await;
    add(&fake, "2026-12-14T10:00:00.000Z", "m1", "first");
    let db = tempfile::NamedTempFile::new().unwrap();
    let mut p = GraylogPuller::new(config(&url), Connection::open(db.path()).unwrap()).unwrap();
    let status = p.status_handle();
    let (tx, mut rx) = mpsc::channel(100);

    fake.lock().unwrap().fail_next = true;
    assert!(p.pull_once(&tx).await.is_err());
    let s = status.get();
    assert!(s.last_error.as_deref().unwrap().contains("500"));
    assert!(s.last_pull.is_some());
    assert_eq!(s.last_success, None);

    p.pull_once(&tx).await.unwrap();
    assert_eq!(drain(&mut rx), vec!["first"]);
    let s = status.get();
    assert_eq!(s.last_error, None);
    assert!(s.last_success.is_some());
    assert_eq!(s.pulled, 1);
    // The message is from 2026-12-14; lag is measured to now, so it is positive.
    assert!(s.lag_seconds.unwrap() >= 0);
    assert_eq!(s.cursor.unwrap().unix_timestamp(), 1797242400);
}

#[tokio::test]
async fn unreachable_server_is_an_error_not_a_panic() {
    let cfg = config("http://127.0.0.1:1");
    let mut p = GraylogPuller::new(cfg, Connection::open_in_memory().unwrap()).unwrap();
    let (tx, _rx) = mpsc::channel(1);
    assert!(p.pull_once(&tx).await.is_err());
    assert!(p.status_handle().get().last_error.is_some());
}

#[tokio::test]
async fn a_closed_channel_stops_the_pull_but_keeps_what_was_sent() {
    let (url, fake) = start().await;
    add(&fake, "2026-12-14T10:00:00.000Z", "m1", "first");
    add(&fake, "2026-12-14T10:00:01.000Z", "m2", "second");
    let db = tempfile::NamedTempFile::new().unwrap();
    let mut p = GraylogPuller::new(config(&url), Connection::open(db.path()).unwrap()).unwrap();
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    assert!(p.pull_once(&tx).await.is_err());
    // Nothing was delivered, so the cursor must not have moved past the messages.
    let (tx, mut rx) = mpsc::channel(100);
    p.pull_once(&tx).await.unwrap();
    assert_eq!(drain(&mut rx), vec!["first", "second"]);
}

#[test]
fn conversion_maps_level_and_skips_internal_fields() {
    let m = json!({"_id":"x","timestamp":"2026-12-14T10:00:00.000Z","source":"h","message":"m","level":3,"gl2_message_id":"zz","streams":["a"],"_underscored":"u","n":{"a":1}});
    let ev = graylog_message_to_event(m.as_object().unwrap(), OffsetDateTime::now_utc());
    assert_eq!(ev.severity, Severity::High);
    assert_eq!(ev.fields.get("underscored").map(String::as_str), Some("u"));
    assert_eq!(ev.fields.get("n.a").map(String::as_str), Some("1"));
    assert!(!ev.fields.contains_key("gl2_message_id"));
    assert!(!ev.fields.contains_key("streams"));
}
