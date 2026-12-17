//! Connectors: named endpoints a playbook may call.
//!
//! A connector holds a reference to its secret, never the secret. Listing
//! returns [`ConnectorInfo`], which has no reference at all.

use crate::{PlaybookError, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectorKind {
    #[serde(rename = "webhook")]
    Webhook,
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "home-assistant")]
    HomeAssistant,
    #[serde(rename = "unifi")]
    Unifi,
    #[serde(rename = "ssh-command")]
    SshCommand,
    /// Endpoint response through the airgap agents (`crate::agent`).
    #[serde(rename = "agent")]
    Agent,
}

impl ConnectorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnectorKind::Webhook => "webhook",
            ConnectorKind::Http => "http",
            ConnectorKind::HomeAssistant => "home-assistant",
            ConnectorKind::Unifi => "unifi",
            ConnectorKind::SshCommand => "ssh-command",
            ConnectorKind::Agent => "agent",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "webhook" => ConnectorKind::Webhook,
            "http" => ConnectorKind::Http,
            "home-assistant" => ConnectorKind::HomeAssistant,
            "unifi" => ConnectorKind::Unifi,
            "ssh-command" => ConnectorKind::SshCommand,
            "agent" => ConnectorKind::Agent,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connector {
    pub name: String,
    pub kind: ConnectorKind,
    pub base_url: String,
    /// Where the secret lives (a name the [`SecretResolver`] understands).
    /// Accepted on input, never serialized.
    #[serde(default, skip_serializing)]
    pub secret_ref: Option<String>,
}

/// The listing form: no secret reference, only whether one is set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectorInfo {
    pub name: String,
    pub kind: ConnectorKind,
    pub base_url: String,
    pub has_secret: bool,
}

impl From<&Connector> for ConnectorInfo {
    fn from(c: &Connector) -> Self {
        ConnectorInfo {
            name: c.name.clone(),
            kind: c.kind,
            base_url: c.base_url.clone(),
            has_secret: c.secret_ref.is_some(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Notify,
    Http,
    Action,
}

/// One request to a connector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectorCall {
    pub operation: Operation,
    /// The action name for `Operation::Action`.
    pub action: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub body: Value,
}

/// Turns a secret reference into the secret. The server backs it with the
/// vault; the value never goes into logs or run output.
pub trait SecretResolver: Send + Sync {
    fn resolve(&self, reference: &str) -> Option<String>;
}

/// Resolves nothing; connectors with a secret reference fail until the server
/// supplies a real resolver.
pub struct NoSecrets;

impl SecretResolver for NoSecrets {
    fn resolve(&self, _reference: &str) -> Option<String> {
        None
    }
}

pub trait ConnectorBackend: Send + Sync {
    fn call(
        &self,
        connector: &Connector,
        secret: Option<&str>,
        call: &ConnectorCall,
    ) -> std::result::Result<Value, String>;
}

/// Webhook and generic HTTP over reqwest (rustls). Call it from a blocking
/// thread: the blocking client must not run inside an async task.
struct HttpBackend;

impl ConnectorBackend for HttpBackend {
    fn call(
        &self,
        c: &Connector,
        secret: Option<&str>,
        call: &ConnectorCall,
    ) -> std::result::Result<Value, String> {
        let (method, path, body) = match (c.kind, call.operation) {
            (ConnectorKind::Webhook, _) | (_, Operation::Notify) => {
                ("POST".to_owned(), None, call.body.clone())
            }
            (_, Operation::Action) => (
                "POST".to_owned(),
                call.path.clone(),
                json!({"action": call.action, "params": call.body}),
            ),
            (_, Operation::Http) => (
                call.method.clone().unwrap_or_else(|| "POST".into()),
                call.path.clone(),
                call.body.clone(),
            ),
        };
        let url = join_url(&c.base_url, path.as_deref());
        let method: reqwest::Method = method
            .to_ascii_uppercase()
            .parse()
            .map_err(|_| format!("{method:?} is not an HTTP method"))?;
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())?;
        let mut req = client.request(method.clone(), &url);
        if let Some(s) = secret {
            req = req.bearer_auth(s);
        }
        if !body.is_null() && method != reqwest::Method::GET {
            req = req.json(&body);
        }
        // reqwest errors can carry the URL; the secret is only ever a header.
        let resp = req
            .send()
            .map_err(|e| format!("request to {url} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().unwrap_or_default();
        let text: String = text.chars().take(64 * 1024).collect();
        let parsed = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if !status.is_success() {
            return Err(format!("{url} answered {status}"));
        }
        Ok(json!({"status": status.as_u16(), "body": parsed}))
    }
}

fn join_url(base: &str, path: Option<&str>) -> String {
    match path {
        Some(p) if !p.is_empty() => {
            format!(
                "{}/{}",
                base.trim_end_matches('/'),
                p.trim_start_matches('/')
            )
        }
        _ => base.to_owned(),
    }
}

/// Placeholder for kinds with no implementation yet.
struct NotConfigured(ConnectorKind);

impl ConnectorBackend for NotConfigured {
    fn call(
        &self,
        c: &Connector,
        _secret: Option<&str>,
        _call: &ConnectorCall,
    ) -> std::result::Result<Value, String> {
        Err(format!(
            "connector {:?} ({}) is not configured: no backend is installed",
            c.name,
            self.0.as_str()
        ))
    }
}

/// Dispatches a call to the backend for the connector's kind.
pub struct ConnectorHub {
    backends: HashMap<ConnectorKind, Box<dyn ConnectorBackend>>,
    secrets: Box<dyn SecretResolver>,
}

impl ConnectorHub {
    pub fn new(secrets: Box<dyn SecretResolver>) -> Self {
        let mut backends: HashMap<ConnectorKind, Box<dyn ConnectorBackend>> = HashMap::new();
        backends.insert(ConnectorKind::Webhook, Box::new(HttpBackend));
        backends.insert(ConnectorKind::Http, Box::new(HttpBackend));
        backends.insert(
            ConnectorKind::HomeAssistant,
            Box::new(crate::HomeAssistant::default()),
        );
        backends.insert(
            ConnectorKind::Unifi,
            Box::new(NotConfigured(ConnectorKind::Unifi)),
        );
        backends.insert(
            ConnectorKind::SshCommand,
            Box::new(NotConfigured(ConnectorKind::SshCommand)),
        );
        backends.insert(
            ConnectorKind::Agent,
            Box::new(NotConfigured(ConnectorKind::Agent)),
        );
        ConnectorHub { backends, secrets }
    }

    /// Installs a backend for a kind, replacing the default.
    pub fn register(&mut self, kind: ConnectorKind, backend: Box<dyn ConnectorBackend>) {
        self.backends.insert(kind, backend);
    }

    pub fn call(
        &self,
        connector: &Connector,
        call: &ConnectorCall,
    ) -> std::result::Result<Value, String> {
        let secret = match &connector.secret_ref {
            Some(r) => Some(self.secrets.resolve(r).ok_or_else(|| {
                format!("secret for connector {:?} is not available", connector.name)
            })?),
            None => None,
        };
        self.backends
            .get(&connector.kind)
            .ok_or_else(|| format!("no backend for {}", connector.kind.as_str()))?
            .call(connector, secret.as_deref(), call)
    }
}

pub(crate) fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS pb_connectors (
            name TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            base_url TEXT NOT NULL,
            secret_ref TEXT);",
    )?;
    Ok(())
}

pub fn put_connector(conn: &Connection, c: &Connector) -> Result<()> {
    if c.kind == ConnectorKind::HomeAssistant {
        crate::home_assistant::origin(&c.base_url).map_err(PlaybookError::Invalid)?;
    }
    if c.name.trim().is_empty() || c.base_url.trim().is_empty() {
        return Err(PlaybookError::Invalid(
            "a connector needs a name and a base URL".into(),
        ));
    }
    conn.execute(
        "INSERT INTO pb_connectors (name, kind, base_url, secret_ref) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(name) DO UPDATE SET kind = ?2, base_url = ?3,
            secret_ref = COALESCE(?4, secret_ref)",
        params![c.name, c.kind.as_str(), c.base_url, c.secret_ref],
    )?;
    Ok(())
}

pub fn get_connector(conn: &Connection, name: &str) -> Result<Connector> {
    conn.query_row(
        "SELECT name, kind, base_url, secret_ref FROM pb_connectors WHERE name = ?1",
        [name],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        },
    )
    .optional()?
    .and_then(|(name, kind, base_url, secret_ref)| {
        Some(Connector {
            name,
            kind: ConnectorKind::parse(&kind)?,
            base_url,
            secret_ref,
        })
    })
    .ok_or_else(|| PlaybookError::NotFound(format!("connector {name}")))
}

pub fn list_connectors(conn: &Connection) -> Result<Vec<ConnectorInfo>> {
    let mut st = conn.prepare(
        "SELECT name, kind, base_url, secret_ref IS NOT NULL FROM pb_connectors ORDER BY name",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, bool>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (name, kind, base_url, has_secret) = r?;
        if let Some(kind) = ConnectorKind::parse(&kind) {
            out.push(ConnectorInfo {
                name,
                kind,
                base_url,
                has_secret,
            });
        }
    }
    Ok(out)
}

pub fn delete_connector(conn: &Connection, name: &str) -> Result<()> {
    conn.execute("DELETE FROM pb_connectors WHERE name = ?1", [name])?;
    Ok(())
}
