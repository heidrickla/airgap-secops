//! Cloudflare Access requests and the account audit log as a pull connector,
//! with an API token (Access: Audit Logs Read, Account Settings Read). Each
//! record becomes a raw event with `process = "cloudflare"` and the record as
//! JSON plus `"stream": "access" | "audit"`, for `parsers::cloudflare`. Off
//! unless configured (docs/CROWN.md); it calls only `api_base`.

use crate::IngestError;
use crate::fields::{parse_time, value_text};
use crate::pull::{self, Cursor, PullHandle, fmt_ts};
use rusqlite::Connection;
use secops_core::Event;
use serde_json::Value;
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Most audit pages read in one pull; the rest wait for the next.
const MAX_PAGES: u32 = 20;

#[derive(Clone)]
pub struct CloudflareConfig {
    /// `https://api.cloudflare.com/client/v4` unless a test points elsewhere.
    pub api_base: String,
    pub account_id: String,
    pub token: String,
    pub ca_pem: Option<Vec<u8>>,
    pub access: bool,
    pub audit: bool,
    pub interval: Duration,
    pub initial_lookback: Duration,
    /// Cloudflare's logs arrive late; records newer than this wait.
    pub settle: Duration,
    pub page_size: usize,
    pub request_timeout: Duration,
    pub name: String,
}

impl CloudflareConfig {
    pub fn new(account_id: &str, token: &str) -> Self {
        CloudflareConfig {
            api_base: "https://api.cloudflare.com/client/v4".to_owned(),
            account_id: account_id.to_owned(),
            token: token.to_owned(),
            ca_pem: None,
            access: true,
            audit: true,
            interval: Duration::from_secs(300),
            initial_lookback: Duration::from_secs(24 * 3600),
            settle: Duration::from_secs(120),
            page_size: 100,
            request_timeout: Duration::from_secs(60),
            name: "cloudflare".to_owned(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stream {
    Access,
    Audit,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Access => "access",
            Stream::Audit => "audit",
        }
    }
}

pub struct CloudflarePuller {
    cfg: CloudflareConfig,
    client: reqwest::Client,
    db: Mutex<Connection>,
    status: PullHandle,
}

impl CloudflarePuller {
    pub fn new(cfg: CloudflareConfig, db: Connection) -> Result<Self, IngestError> {
        pull::init(&db)?;
        if cfg.account_id.is_empty() || !cfg.account_id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(IngestError::Config(
                "cloudflare.account_id must be the account's hex id".into(),
            ));
        }
        let client = pull::http_client(cfg.ca_pem.as_deref(), cfg.request_timeout, "Cloudflare")?;
        let status = PullHandle::new(&cfg.name);
        Ok(CloudflarePuller {
            cfg,
            client,
            db: Mutex::new(db),
            status,
        })
    }

    pub fn status_handle(&self) -> PullHandle {
        self.status.clone()
    }

    fn cursor_name(&self, s: Stream) -> String {
        format!("{}:{}", self.cfg.name, s.name())
    }

    pub async fn pull_once(&mut self, tx: &mpsc::Sender<Event>) -> Result<usize, IngestError> {
        let started = OffsetDateTime::now_utc();
        let mut total = 0;
        let mut result = Ok(0);
        for (on, s) in [
            (self.cfg.access, Stream::Access),
            (self.cfg.audit, Stream::Audit),
        ] {
            if !on {
                continue;
            }
            match self.pull_stream(tx, s, started).await {
                Ok(n) => total += n,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        let result = result.map(|_: usize| total);
        self.status.finish(started, &result);
        result
    }

    pub fn spawn(mut self, tx: mpsc::Sender<Event>) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if let Err(e) = self.pull_once(&tx).await {
                    if tx.is_closed() {
                        break;
                    }
                    tracing::warn!("Cloudflare pull failed: {e}");
                }
                tokio::time::sleep(self.cfg.interval).await;
            }
        })
    }

    async fn pull_stream(
        &self,
        tx: &mpsc::Sender<Event>,
        s: Stream,
        now: OffsetDateTime,
    ) -> Result<usize, IngestError> {
        let name = self.cursor_name(s);
        let stored = pull::load_cursor(&self.db.lock().expect("db lock"), &name)?;
        let from = stored
            .as_ref()
            .map(|c| c.ts)
            .unwrap_or(now - self.cfg.initial_lookback);
        let to = now - self.cfg.settle;
        if to <= from {
            return Ok(0);
        }
        let mut records = match s {
            Stream::Access => self.fetch_access(from, to).await?,
            Stream::Audit => self.fetch_audit(from, to).await?,
        };
        records.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut cursor = stored.unwrap_or_else(|| Cursor::at(from));
        let mut sent = 0;
        let mut failure = None;
        for (ts, id, mut rec) in records {
            if !cursor.admit(ts, &id) {
                continue;
            }
            if let Value::Object(m) = &mut rec {
                m.insert("stream".into(), Value::String(s.name().into()));
            }
            let mut ev = Event::new("cloudflare", "cloudflare", &rec.to_string());
            ev.received = now;
            ev.time = ts;
            ev.process = Some("cloudflare".to_owned());
            if tx.send(ev).await.is_err() {
                failure = Some(IngestError::Pull("event channel closed".into()));
                break;
            }
            sent += 1;
        }
        let saved = pull::save_cursor(&self.db.lock().expect("db lock"), &name, &cursor);
        let ts = cursor.ts;
        self.status.update(|st| {
            st.cursor = Some(st.cursor.map_or(ts, |c| c.max(ts)));
        });
        if let Some(e) = failure {
            return Err(e);
        }
        saved?;
        Ok(sent)
    }

    async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Value, IngestError> {
        let url = format!("{}{path}", self.cfg.api_base.trim_end_matches('/'));
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.cfg.token)
            .query(query)
            .send()
            .await
            .map_err(|e| IngestError::Pull(format!("Cloudflare request failed: {e}")))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| IngestError::Pull(format!("Cloudflare answer ({status}): {e}")))?;
        if !status.is_success() || body.get("success").and_then(Value::as_bool) == Some(false) {
            let msg = body
                .get("errors")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|e| e.get("message"))
                .map(value_text)
                .unwrap_or_default();
            return Err(IngestError::Pull(format!(
                "Cloudflare answered {status}: {msg}"
            )));
        }
        Ok(body)
    }

    async fn fetch_access(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<(OffsetDateTime, String, Value)>, IngestError> {
        let path = format!(
            "/accounts/{}/access/logs/access_requests",
            self.cfg.account_id
        );
        let body = self
            .get(
                &path,
                &[
                    ("since", fmt_ts(from)),
                    ("until", fmt_ts(to)),
                    ("limit", "1000".to_owned()),
                    ("direction", "asc".to_owned()),
                ],
            )
            .await?;
        Ok(records(&body, "created_at", |r| {
            r.get("ray_id").map(value_text).filter(|s| !s.is_empty())
        }))
    }

    async fn fetch_audit(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<(OffsetDateTime, String, Value)>, IngestError> {
        let path = format!("/accounts/{}/audit_logs", self.cfg.account_id);
        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let body = self
                .get(
                    &path,
                    &[
                        ("since", fmt_ts(from)),
                        ("before", fmt_ts(to)),
                        ("per_page", self.cfg.page_size.to_string()),
                        ("page", page.to_string()),
                        ("direction", "asc".to_owned()),
                    ],
                )
                .await?;
            let got = records(&body, "when", |r| {
                r.get("id").map(value_text).filter(|s| !s.is_empty())
            });
            let n = got.len();
            out.extend(got);
            if n < self.cfg.page_size {
                break;
            }
        }
        Ok(out)
    }
}

/// (time, id, record) for each entry of `result`; an id stands in from the
/// record's text when the API gives none.
fn records(
    body: &Value,
    time_key: &str,
    id: impl Fn(&Value) -> Option<String>,
) -> Vec<(OffsetDateTime, String, Value)> {
    body.get("result")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|r| {
                    let ts = r.get(time_key).and_then(parse_time)?;
                    let id = id(r).unwrap_or_else(|| r.to_string());
                    Some((ts, id, r.clone()))
                })
                .collect()
        })
        .unwrap_or_default()
}
