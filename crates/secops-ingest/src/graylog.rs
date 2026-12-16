//! Graylog puller: polls the REST API for new messages and turns them into events.
//!
//! The cursor is the newest timestamp seen plus the ids already taken at that
//! timestamp. Graylog's absolute range includes its lower bound, so the next
//! query re-reads the boundary millisecond and the id set removes the repeats.
//! The cursor lives in SQLite, so a restart neither loses nor repeats messages.

use crate::IngestError;
use crate::fields::{flatten_into, parse_severity, parse_time, value_text};
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::Event;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// How the puller authenticates to Graylog.
#[derive(Clone)]
pub enum GraylogAuth {
    /// An access token: sent as basic auth with the token as user and `token` as password.
    Token(String),
    Basic {
        user: String,
        password: String,
    },
    None,
}

#[derive(Clone)]
pub struct GraylogConfig {
    /// Server root such as `https://graylog.example:9000`, without `/api`.
    pub base_url: String,
    pub auth: GraylogAuth,
    /// Graylog query string; `*` takes everything.
    pub query: String,
    /// Restricts the pull to these stream ids when not empty.
    pub streams: Vec<String>,
    pub interval: Duration,
    /// Most messages requested per call.
    pub batch_size: usize,
    /// How far back the first pull reaches when there is no cursor yet.
    pub initial_lookback: Duration,
    /// Messages newer than `now - settle` are left for the next pull, giving
    /// Graylog time to index late arrivals before the cursor passes them.
    pub settle: Duration,
    pub request_timeout: Duration,
    /// For a Graylog with a self-signed certificate.
    pub accept_invalid_certs: bool,
    /// PEM certificates to trust for the Graylog URL besides the system roots.
    pub ca_pem: Option<Vec<u8>>,
    /// Cursor key, so two pullers can share one database.
    pub name: String,
}

impl GraylogConfig {
    pub fn new(base_url: &str, auth: GraylogAuth) -> Self {
        GraylogConfig {
            base_url: base_url.trim_end_matches('/').to_owned(),
            auth,
            query: "*".to_owned(),
            streams: Vec::new(),
            interval: Duration::from_secs(10),
            batch_size: 1000,
            initial_lookback: Duration::from_secs(300),
            settle: Duration::from_secs(2),
            request_timeout: Duration::from_secs(30),
            accept_invalid_certs: false,
            ca_pem: None,
            name: "default".to_owned(),
        }
    }
}

/// What the Sources page shows about the puller.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PullerStatus {
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_pull: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    /// Seconds between now and the newest message taken.
    pub lag_seconds: Option<i64>,
    pub pulled: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub cursor: Option<OffsetDateTime>,
}

/// Shared view of the puller's status.
#[derive(Clone, Default)]
pub struct StatusHandle(Arc<Mutex<PullerStatus>>);

impl StatusHandle {
    pub fn get(&self) -> PullerStatus {
        self.0.lock().expect("status lock").clone()
    }

    fn update(&self, f: impl FnOnce(&mut PullerStatus)) {
        f(&mut self.0.lock().expect("status lock"));
    }
}

/// Result of one pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullOutcome {
    /// New events sent.
    pub events: usize,
    /// The page was full, so more may be waiting right now.
    pub more: bool,
}

struct Cursor {
    ts: OffsetDateTime,
    seen: BTreeSet<String>,
}

pub struct GraylogPuller {
    cfg: GraylogConfig,
    client: reqwest::Client,
    // A Mutex only so the future stays Send; the lock is never held across an await.
    db: Mutex<Connection>,
    cursor: Option<Cursor>,
    status: StatusHandle,
}

/// Creates the cursor table.
pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ingest_graylog_cursor (
            name TEXT PRIMARY KEY,
            ts TEXT NOT NULL,
            ids TEXT NOT NULL
        )",
    )
}

impl GraylogPuller {
    pub fn new(cfg: GraylogConfig, db: Connection) -> Result<Self, IngestError> {
        init(&db)?;
        let mut headers = HeaderMap::new();
        headers.insert("X-Requested-By", HeaderValue::from_static("airgap-secops"));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(cfg.request_timeout)
            .danger_accept_invalid_certs(cfg.accept_invalid_certs);
        if let Some(pem) = &cfg.ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| IngestError::Config(format!("graylog CA: {e}")))?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|e| IngestError::Graylog(format!("http client: {e}")))?;
        let cursor = load_cursor(&db, &cfg.name)?;
        let status = StatusHandle::default();
        status.update(|s| s.cursor = cursor.as_ref().map(|c| c.ts));
        Ok(GraylogPuller {
            cfg,
            client,
            db: Mutex::new(db),
            cursor,
            status,
        })
    }

    pub fn status_handle(&self) -> StatusHandle {
        self.status.clone()
    }

    /// The stored cursor: newest timestamp and the ids already taken at it.
    pub fn cursor(&self) -> Option<(OffsetDateTime, Vec<String>)> {
        self.cursor
            .as_ref()
            .map(|c| (c.ts, c.seen.iter().cloned().collect()))
    }

    /// Pulls once, recording the outcome in the status.
    pub async fn pull_once(
        &mut self,
        tx: &mpsc::Sender<Event>,
    ) -> Result<PullOutcome, IngestError> {
        let started = OffsetDateTime::now_utc();
        let result = self.pull_inner(tx, started).await;
        self.status.update(|s| {
            s.last_pull = Some(started);
            match &result {
                Ok(o) => {
                    s.last_success = Some(started);
                    s.last_error = None;
                    s.pulled += o.events as u64;
                }
                Err(e) => s.last_error = Some(e.to_string()),
            }
        });
        result
    }

    /// Pulls forever: straight on while pages are full, otherwise every `interval`.
    pub fn spawn(mut self, tx: mpsc::Sender<Event>) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.pull_once(&tx).await {
                    Ok(o) if o.more => continue,
                    Ok(_) => {}
                    Err(e) => {
                        if tx.is_closed() {
                            break;
                        }
                        tracing::warn!("graylog pull failed: {e}");
                    }
                }
                tokio::time::sleep(self.cfg.interval).await;
            }
        })
    }

    async fn pull_inner(
        &mut self,
        tx: &mpsc::Sender<Event>,
        now: OffsetDateTime,
    ) -> Result<PullOutcome, IngestError> {
        let from = self
            .cursor
            .as_ref()
            .map(|c| c.ts)
            .unwrap_or(now - self.cfg.initial_lookback);
        let to = now - self.cfg.settle;
        let seen_count = self.cursor.as_ref().map_or(0, |c| c.seen.len());
        // Ids already taken at the boundary come back first, so ask for room beyond them.
        let limit = self.cfg.batch_size + seen_count;
        let messages = self.fetch(from, to, limit).await?;
        let page_full = messages.len() >= limit;

        let mut cursor = self.cursor.take().unwrap_or(Cursor {
            ts: from,
            seen: BTreeSet::new(),
        });
        let mut sent = 0;
        let mut failure = None;
        let mut parsed: Vec<(OffsetDateTime, String, Map<String, Value>)> = messages
            .into_iter()
            .filter_map(|m| {
                let ts = m.get("timestamp").and_then(parse_time)?;
                Some((ts, message_id(&m), m))
            })
            .collect();
        parsed.sort_by_key(|a| a.0);
        for (ts, id, msg) in parsed {
            if ts < cursor.ts || (ts == cursor.ts && cursor.seen.contains(&id)) {
                continue;
            }
            let ev = graylog_message_to_event(&msg, now);
            if tx.send(ev).await.is_err() {
                failure = Some(IngestError::Graylog("event channel closed".into()));
                break;
            }
            sent += 1;
            if ts > cursor.ts {
                cursor.ts = ts;
                cursor.seen.clear();
            }
            cursor.seen.insert(id);
        }
        // Saved even after a failure, so what was already sent is not sent again.
        let saved = save_cursor(&self.db.lock().expect("db lock"), &self.cfg.name, &cursor);
        let newest = cursor.ts;
        self.status.update(|s| {
            s.cursor = Some(newest);
            s.lag_seconds = Some((now - newest).whole_seconds().max(0));
        });
        self.cursor = Some(cursor);
        if let Some(e) = failure {
            return Err(e);
        }
        saved?;
        Ok(PullOutcome {
            events: sent,
            more: page_full,
        })
    }

    /// GET /api/search/universal/absolute, oldest first.
    async fn fetch(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
        limit: usize,
    ) -> Result<Vec<Map<String, Value>>, IngestError> {
        let url = format!("{}/api/search/universal/absolute", self.cfg.base_url);
        let mut query = vec![
            ("query", self.cfg.query.clone()),
            ("from", fmt_ts(from)),
            ("to", fmt_ts(to)),
            ("limit", limit.to_string()),
            ("sort", "timestamp:asc".to_owned()),
        ];
        if !self.cfg.streams.is_empty() {
            query.push((
                "filter",
                format!("streams:{}", self.cfg.streams.join(" OR streams:")),
            ));
        }
        let mut req = self.client.get(&url).query(&query);
        req = match &self.cfg.auth {
            GraylogAuth::Token(t) => req.basic_auth(t, Some("token")),
            GraylogAuth::Basic { user, password } => req.basic_auth(user, Some(password)),
            GraylogAuth::None => req,
        };
        let resp = req
            .send()
            .await
            .map_err(|e| IngestError::Graylog(format!("request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(IngestError::Graylog(format!("server answered {status}")));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| IngestError::Graylog(format!("bad response body: {e}")))?;
        let list = body
            .get("messages")
            .and_then(Value::as_array)
            .ok_or_else(|| IngestError::Graylog("response has no messages array".into()))?;
        Ok(list
            .iter()
            .filter_map(|item| item.get("message").and_then(Value::as_object).cloned())
            .collect())
    }
}

fn fmt_ts(t: OffsetDateTime) -> String {
    use time::macros::format_description;
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .unwrap_or_default()
}

/// Graylog's `_id`, or a stand-in built from the message when a proxy strips it.
fn message_id(m: &Map<String, Value>) -> String {
    if let Some(id) = m.get("_id").map(value_text).filter(|s| !s.is_empty()) {
        return id;
    }
    let part = |k: &str| m.get(k).map(value_text).unwrap_or_default();
    format!(
        "{}|{}|{}",
        part("timestamp"),
        part("source"),
        part("message")
    )
}

/// Maps a Graylog message (timestamp, source, message, level, facility and any
/// extra fields) to an event with `source = "graylog"`.
pub fn graylog_message_to_event(m: &Map<String, Value>, now: OffsetDateTime) -> Event {
    let host = m.get("source").map(value_text).unwrap_or_default();
    let message = m.get("message").map(value_text).unwrap_or_default();
    let mut ev = Event::new("graylog", &host, &message);
    ev.kind = "graylog".to_owned();
    ev.received = now;
    ev.time = m.get("timestamp").and_then(parse_time).unwrap_or(now);
    if let Some(s) = m.get("level").and_then(|l| parse_severity(&value_text(l))) {
        ev.severity = s;
    }
    let id = message_id(m);
    ev.fields.insert("graylog.id".into(), id);
    let mut extra = std::collections::BTreeMap::new();
    for (k, v) in m {
        match k.as_str() {
            "_id" | "timestamp" | "source" | "message" | "level" | "streams" => {}
            other if other.starts_with("gl2_") => {}
            other => flatten_into(other.strip_prefix('_').unwrap_or(other), v, &mut extra, 0),
        }
    }
    // Graylog's syslog inputs name the program `application_name`.
    ev.process = ["application_name", "program", "process_name", "app_name"]
        .iter()
        .find_map(|k| extra.get(*k).cloned());
    ev.fields.extend(extra);
    ev
}

fn load_cursor(db: &Connection, name: &str) -> Result<Option<Cursor>, IngestError> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT ts, ids FROM ingest_graylog_cursor WHERE name = ?1",
            params![name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((ts, ids)) = row else {
        return Ok(None);
    };
    let ts = OffsetDateTime::parse(&ts, &Rfc3339)
        .map_err(|e| IngestError::Graylog(format!("stored cursor is unreadable: {e}")))?;
    let seen: BTreeSet<String> = serde_json::from_str(&ids)
        .map_err(|e| IngestError::Graylog(format!("stored cursor ids are unreadable: {e}")))?;
    Ok(Some(Cursor { ts, seen }))
}

fn save_cursor(db: &Connection, name: &str, c: &Cursor) -> Result<(), IngestError> {
    let ts =
        c.ts.format(&Rfc3339)
            .map_err(|e| IngestError::Graylog(format!("cursor time: {e}")))?;
    let ids = serde_json::to_string(&c.seen).unwrap_or_else(|_| "[]".to_owned());
    db.execute(
        "INSERT INTO ingest_graylog_cursor (name, ts, ids) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET ts = excluded.ts, ids = excluded.ids",
        params![name, ts, ids],
    )?;
    Ok(())
}
