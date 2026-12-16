//! vCenter events as a pull connector, over the vSphere Web Services (SOAP)
//! API at `<url>/sdk`: `RetrieveServiceContent`, `Login` with a read-only
//! account, then `QueryEvents` for a time window after the cursor. Each event
//! becomes a raw event with `process = "vcenter-events"` and the record as JSON
//! for `parsers::vcenter`. Off unless configured (docs/CROWN.md).
//!
//! `QueryEvents` answers at most 1000 events whatever the window, so a full
//! answer halves the window and asks again rather than trusting the order.

use crate::IngestError;
use crate::pull::{self, Cursor, PullHandle, fmt_ts};
use reqwest::header::{CONTENT_TYPE, COOKIE, HeaderValue, SET_COOKIE};
use rusqlite::Connection;
use secops_core::Event;
use serde_json::{Map, Value};
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// QueryEvents' own cap on one answer.
pub const QUERY_CAP: usize = 1000;
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// One event from vCenter: its creation time, key and the record the parser reads.
pub type Record = (OffsetDateTime, String, Map<String, Value>);

#[derive(Clone)]
pub struct VcenterConfig {
    /// Root such as `https://vcenter.example`, without `/sdk`.
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub ca_pem: Option<Vec<u8>>,
    pub interval: Duration,
    pub initial_lookback: Duration,
    /// Events newer than `now - settle` wait for the next pull.
    pub settle: Duration,
    pub request_timeout: Duration,
    /// Cursor key and the host name events carry.
    pub name: String,
}

impl VcenterConfig {
    pub fn new(base_url: &str, username: &str, password: &str) -> Self {
        VcenterConfig {
            base_url: base_url.trim_end_matches('/').to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            ca_pem: None,
            interval: Duration::from_secs(60),
            initial_lookback: Duration::from_secs(3600),
            settle: Duration::from_secs(5),
            request_timeout: Duration::from_secs(60),
            name: "vcenter".to_owned(),
        }
    }

    /// The host name of the URL, for events' `host`.
    fn host(&self) -> String {
        self.base_url
            .split("://")
            .nth(1)
            .unwrap_or(&self.base_url)
            .split(['/', ':'])
            .next()
            .unwrap_or("vcenter")
            .to_owned()
    }
}

/// Reads `user:password` (one line) from the credentials file's text.
pub fn parse_credentials(text: &str) -> Result<(String, String), IngestError> {
    let line = text.lines().next().unwrap_or("").trim();
    match line.split_once(':') {
        Some((u, p)) if !u.is_empty() && !p.is_empty() => Ok((u.to_owned(), p.to_owned())),
        _ => Err(IngestError::Config(
            "the vCenter token file must hold one line, <user>:<password>".into(),
        )),
    }
}

pub struct VcenterPuller {
    cfg: VcenterConfig,
    client: reqwest::Client,
    db: Mutex<Connection>,
    cursor: Option<Cursor>,
    status: PullHandle,
    /// `vmware_soap_session=...` after a login.
    cookie: Option<String>,
    /// (session manager, event manager) managed object ids.
    service: Option<(String, String)>,
}

impl VcenterPuller {
    pub fn new(cfg: VcenterConfig, db: Connection) -> Result<Self, IngestError> {
        pull::init(&db)?;
        let client = pull::http_client(cfg.ca_pem.as_deref(), cfg.request_timeout, "vCenter")?;
        let cursor = pull::load_cursor(&db, &cfg.name)?;
        let status = PullHandle::new(&cfg.name);
        status.update(|s| s.cursor = cursor.as_ref().map(|c| c.ts));
        Ok(VcenterPuller {
            cfg,
            client,
            db: Mutex::new(db),
            cursor,
            status,
            cookie: None,
            service: None,
        })
    }

    pub fn status_handle(&self) -> PullHandle {
        self.status.clone()
    }

    pub async fn pull_once(&mut self, tx: &mpsc::Sender<Event>) -> Result<usize, IngestError> {
        let started = OffsetDateTime::now_utc();
        let result = self.pull_inner(tx, started).await;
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
                    tracing::warn!("vCenter pull failed: {e}");
                }
                tokio::time::sleep(self.cfg.interval).await;
            }
        })
    }

    async fn pull_inner(
        &mut self,
        tx: &mpsc::Sender<Event>,
        now: OffsetDateTime,
    ) -> Result<usize, IngestError> {
        let from = self
            .cursor
            .as_ref()
            .map(|c| c.ts)
            .unwrap_or(now - self.cfg.initial_lookback);
        let to = now - self.cfg.settle;
        if to <= from {
            return Ok(0);
        }
        let mut records = self.query_window(from, to).await?;
        records.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut cursor = self.cursor.take().unwrap_or_else(|| Cursor::at(from));
        let host = self.cfg.host();
        let mut sent = 0;
        let mut failure = None;
        for (ts, key, rec) in records {
            if !cursor.admit(ts, &key) {
                continue;
            }
            let mut ev = Event::new("vcenter", &host, &Value::Object(rec).to_string());
            ev.received = now;
            ev.time = ts;
            ev.process = Some("vcenter-events".to_owned());
            if tx.send(ev).await.is_err() {
                failure = Some(IngestError::Pull("event channel closed".into()));
                break;
            }
            sent += 1;
        }
        let saved = pull::save_cursor(&self.db.lock().expect("db lock"), &self.cfg.name, &cursor);
        let ts = cursor.ts;
        self.status.update(|s| s.cursor = Some(ts));
        self.cursor = Some(cursor);
        if let Some(e) = failure {
            return Err(e);
        }
        saved?;
        Ok(sent)
    }

    /// Every event in [from, to], halving the window while an answer is full.
    async fn query_window(
        &mut self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<Record>, IngestError> {
        let mut out = Vec::new();
        let mut windows = vec![(from, to)];
        let mut calls = 0;
        while let Some((a, b)) = windows.pop() {
            calls += 1;
            if calls > 64 {
                return Err(IngestError::Pull(
                    "vCenter answered full pages for too many windows; try again".into(),
                ));
            }
            let page = self.query_events(a, b).await?;
            if page.len() >= QUERY_CAP && (b - a) > time::Duration::seconds(1) {
                let mid = a + (b - a) / 2;
                windows.push((mid, b));
                windows.push((a, mid));
                continue;
            }
            out.extend(page);
        }
        Ok(out)
    }

    async fn query_events(
        &mut self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<Record>, IngestError> {
        for attempt in 0..2 {
            if self.cookie.is_none() || self.service.is_none() {
                self.login().await?;
            }
            let (_, em) = self.service.clone().expect("logged in");
            let body = envelope(&format!(
                "<QueryEvents xmlns=\"urn:vim25\"><_this type=\"EventManager\">{}</_this><filter><time><beginTime>{}</beginTime><endTime>{}</endTime></time></filter></QueryEvents>",
                xml_escape(&em),
                fmt_ts(from),
                fmt_ts(to)
            ));
            match self.call(&body).await {
                Ok(xml) => return parse_events(&xml),
                Err(e) if attempt == 0 && e.to_string().contains("NotAuthenticated") => {
                    // The session expired; log in again once.
                    self.cookie = None;
                }
                Err(e) => return Err(e),
            }
        }
        Err(IngestError::Pull("vCenter refused the new session".into()))
    }

    async fn login(&mut self) -> Result<(), IngestError> {
        self.cookie = None;
        let sc = self
            .call(&envelope(
                "<RetrieveServiceContent xmlns=\"urn:vim25\"><_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent>",
            ))
            .await?;
        let (sm, em) = parse_service_content(&sc)?;
        let body = envelope(&format!(
            "<Login xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{}</_this><userName>{}</userName><password>{}</password></Login>",
            xml_escape(&sm),
            xml_escape(&self.cfg.username),
            xml_escape(&self.cfg.password)
        ));
        let resp = self.post(&body).await?;
        let cookie = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("vmware_soap_session"))
            .map(|v| v.split(';').next().unwrap_or("").to_owned());
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| IngestError::Pull(format!("vCenter login answer: {e}")))?;
        if !status.is_success() {
            return Err(IngestError::Pull(format!(
                "vCenter login failed ({status}): {}",
                fault(&text)
            )));
        }
        self.cookie = Some(cookie.ok_or_else(|| {
            IngestError::Pull("vCenter login set no vmware_soap_session cookie".into())
        })?);
        self.service = Some((sm, em));
        Ok(())
    }

    async fn post(&self, body: &str) -> Result<reqwest::Response, IngestError> {
        let mut req = self
            .client
            .post(format!("{}/sdk", self.cfg.base_url))
            .header(CONTENT_TYPE, "text/xml; charset=utf-8")
            .header("SOAPAction", "urn:vim25/8.0")
            .body(body.to_owned());
        if let Some(c) = &self.cookie
            && let Ok(v) = HeaderValue::from_str(c)
        {
            req = req.header(COOKIE, v);
        }
        req.send()
            .await
            .map_err(|e| IngestError::Pull(format!("vCenter request failed: {e}")))
    }

    async fn call(&self, body: &str) -> Result<String, IngestError> {
        let resp = self.post(body).await?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| IngestError::Pull(format!("vCenter answer: {e}")))?;
        if !status.is_success() {
            return Err(IngestError::Pull(format!(
                "vCenter answered {status}: {}",
                fault(&text)
            )));
        }
        Ok(text)
    }
}

fn envelope(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:xsi=\"{XSI}\"><soapenv:Body>{inner}</soapenv:Body></soapenv:Envelope>"
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The fault's text and, when there is one, the fault type, so a caller can
/// see `NotAuthenticated`.
fn fault(xml: &str) -> String {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return "unreadable answer".into();
    };
    let text = |name: &str| {
        doc.descendants()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .unwrap_or("")
            .to_owned()
    };
    let detail = doc
        .descendants()
        .find(|n| n.tag_name().name() == "detail")
        .and_then(|d| d.children().find(|c| c.is_element()))
        .map(|n| {
            n.attribute((XSI, "type"))
                .unwrap_or(n.tag_name().name())
                .to_owned()
        })
        .unwrap_or_default();
    format!("{} {}", text("faultstring"), detail.replace("Fault", ""))
        .trim()
        .to_owned()
}

pub fn parse_service_content(xml: &str) -> Result<(String, String), IngestError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| IngestError::Pull(format!("vCenter service content: {e}")))?;
    let find = |name: &str| {
        doc.descendants()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(str::to_owned)
    };
    match (find("sessionManager"), find("eventManager")) {
        (Some(s), Some(e)) => Ok((s, e)),
        _ => Err(IngestError::Pull(
            "vCenter service content names no session or event manager".into(),
        )),
    }
}

/// Turns a `QueryEventsResponse` into (time, key, record) per event.
pub fn parse_events(xml: &str) -> Result<Vec<Record>, IngestError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| IngestError::Pull(format!("vCenter events: {e}")))?;
    let mut out = Vec::new();
    for ev in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "returnval")
    {
        let child = |name: &str| ev.children().find(|c| c.tag_name().name() == name);
        let text = |name: &str| child(name).and_then(|n| n.text()).map(str::to_owned);
        // `vm`, `host`, `datacenter` and `entity` are {<x type=..>moid</x><name>..</name>}.
        let named = |name: &str| {
            child(name).and_then(|n| {
                n.children()
                    .find(|c| c.tag_name().name() == "name")
                    .and_then(|c| c.text())
                    .map(str::to_owned)
            })
        };
        let Some(created) = text("createdTime") else {
            continue;
        };
        let Ok(ts) = OffsetDateTime::parse(&created, &Rfc3339) else {
            continue;
        };
        let key = text("key").unwrap_or_else(|| created.clone());
        let kind = ev
            .attribute((XSI, "type"))
            .unwrap_or("Event")
            .rsplit(':')
            .next()
            .unwrap_or("Event")
            .to_owned();
        let mut rec = Map::new();
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                rec.insert(k.to_owned(), Value::String(v));
            }
        };
        put("type", Some(kind));
        put("key", Some(key.clone()));
        put("created", Some(created));
        put("user", text("userName"));
        put("ip", text("ipAddress"));
        put("message", text("fullFormattedMessage"));
        put("vm", named("vm"));
        put("host", named("host"));
        put("datacenter", named("datacenter"));
        put("entity", named("entity"));
        put("event_type_id", text("eventTypeId"));
        put(
            "task",
            child("info").and_then(|i| {
                i.children()
                    .find(|c| c.tag_name().name() == "descriptionId")
                    .and_then(|c| c.text())
                    .map(str::to_owned)
            }),
        );
        put("role", named("role"));
        put("principal", text("principal"));
        put("ticket_type", text("ticketType"));
        out.push((ts, key, rec));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_one_user_password_line() {
        assert_eq!(
            parse_credentials("svc-soc@vsphere.local:not-a-real-password\n").unwrap(),
            (
                "svc-soc@vsphere.local".to_owned(),
                "not-a-real-password".to_owned()
            )
        );
        assert!(parse_credentials("only-a-user").is_err());
        assert!(parse_credentials(":x").is_err());
    }

    #[test]
    fn host_comes_from_the_url() {
        let c = VcenterConfig::new("https://vcenter.example:443/", "u", "p");
        assert_eq!(c.host(), "vcenter.example");
        assert_eq!(c.base_url, "https://vcenter.example:443");
    }

    #[test]
    fn faults_name_their_type() {
        let xml = r#"<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>The session is not authenticated.</faultstring><detail><NotAuthenticatedFault xmlns="urn:vim25" xsi:type="NotAuthenticated"></NotAuthenticatedFault></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>"#;
        assert!(fault(xml).contains("NotAuthenticated"));
        assert_eq!(xml_escape("a<b>&'\""), "a&lt;b&gt;&amp;&apos;&quot;");
    }
}
