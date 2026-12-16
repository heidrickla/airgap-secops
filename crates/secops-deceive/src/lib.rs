//! secops-deceive: the server side of deception (docs/DESIGN-DECEPTION.md).
//!
//! [`Deception`] keeps the decoy listener inventory per agent, the
//! honeytokens (fake credential files, canary DNS names, canary URLs and
//! canary documents), and every touch of either, in SQLite tables prefixed
//! `dcp_` on its own connection. It builds each agent's `deception` policy
//! section, records the `deception.*` events agents report, and turns DNS
//! and HTTP records that resolve a canary name or fetch a canary URL into
//! `deception.dns` and `deception.url` events. Times are explicit arguments
//! so tests control the clock.

mod docx;
mod observe;
#[cfg(test)]
mod tests;
mod tokens;

pub use docx::docx_with_remote_image;
pub use observe::Touch;
pub use tokens::{DocFormat, TokenKind, is_dns_name};

use rusqlite::{Connection, OptionalExtension, params};
use secops_core::deception::{Deception as PolicySection, FileToken, Listener, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, RwLock};
use time::OffsetDateTime;

#[derive(Debug, thiserror::Error)]
pub enum DeceptionError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0} not found")]
    NotFound(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("conflict: {0}")]
    Conflict(String),
}

pub type Result<T> = std::result::Result<T, DeceptionError>;

fn invalid(m: impl Into<String>) -> DeceptionError {
    DeceptionError::Invalid(m.into())
}

/// Settings from the server's `[deception]` section.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    /// A DNS zone of names that should never be resolved; canary DNS names
    /// are made under it. None: no DNS tokens.
    pub dns_zone: Option<String>,
    /// The base URL people and programs reach this server at, for canary
    /// URLs and documents (`https://soc.example:8443`). None: no URL tokens.
    pub url_base: Option<String>,
}

/// The path canary URLs live under on this server.
pub const URL_PATH: &str = "/api/deception/t/";

/// A decoy listener as the inventory keeps it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ListenerInfo {
    pub id: String,
    pub agent_id: String,
    pub name: String,
    pub protocol: Protocol,
    pub bind: String,
    pub port: u16,
    pub banner: Option<String>,
    pub hostname: Option<String>,
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    pub created_by: String,
    pub touches: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_touched: Option<OffsetDateTime>,
}

/// What `POST /api/deception/listeners` takes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewListener {
    pub agent_id: String,
    pub protocol: Protocol,
    /// The protocol's usual port when absent.
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub bind: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub banner: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
}

/// A honeytoken as the inventory keeps it. The content is fetched apart.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TokenInfo {
    pub id: String,
    pub kind: TokenKind,
    pub label: String,
    /// The agent it is planted on, for file tokens placed by an agent.
    pub agent_id: Option<String>,
    pub path: Option<String>,
    /// The canary DNS name it carries, if any (DNS tokens, and file tokens
    /// whose fake hosts are canary names).
    pub dns_name: Option<String>,
    /// The canary URL it carries, if any (URL tokens and documents).
    pub url: Option<String>,
    pub format: Option<DocFormat>,
    /// What identifies it at a glance: a key id, a host, a name, a URL.
    pub summary: String,
    /// A suggested file name for the download.
    pub file_name: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    pub created_by: String,
    pub touches: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_touched: Option<OffsetDateTime>,
}

/// What `POST /api/deception/tokens` takes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewToken {
    pub kind: TokenKind,
    pub label: String,
    /// Plant the file on this agent (file kinds only).
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Where the agent plants it; the kind's usual place when absent.
    #[serde(default)]
    pub path: Option<String>,
    /// For documents: `html` (the default) or `docx`.
    #[serde(default)]
    pub format: Option<DocFormat>,
}

/// Filters for the touch timeline.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TouchFilter {
    pub token: Option<String>,
    pub listener: Option<String>,
    pub agent: Option<String>,
    pub src: Option<String>,
    pub limit: Option<usize>,
}

/// Counts for the page header.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub listeners: i64,
    pub listeners_enabled: i64,
    pub tokens: i64,
    pub touches_24h: i64,
    pub touches_total: i64,
    pub sources_24h: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_touch: Option<OffsetDateTime>,
    pub dns_zone: Option<String>,
    pub url_base: Option<String>,
}

/// The deception inventory and history.
pub struct Deception {
    db: Mutex<Connection>,
    settings: Settings,
    /// Canary DNS names and URL slugs to token ids, rebuilt on change.
    index: RwLock<observe::Index>,
    /// Recent derived touches, so one lookup seen by several sensors is one alert.
    recent: Mutex<HashMap<(String, String), OffsetDateTime>>,
}

/// Creates the `dcp_` tables.
pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dcp_listeners (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL,
            bind TEXT NOT NULL,
            port INTEGER NOT NULL,
            banner TEXT,
            hostname TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            created INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            touches INTEGER NOT NULL DEFAULT 0,
            last_touched INTEGER,
            UNIQUE (agent_id, bind, port)
        );
        CREATE TABLE IF NOT EXISTS dcp_tokens (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            label TEXT NOT NULL,
            agent_id TEXT,
            path TEXT,
            dns_name TEXT,
            url_slug TEXT,
            format TEXT,
            content BLOB NOT NULL,
            summary TEXT NOT NULL,
            created INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            touches INTEGER NOT NULL DEFAULT 0,
            last_touched INTEGER
        );
        CREATE UNIQUE INDEX IF NOT EXISTS dcp_tokens_dns ON dcp_tokens(dns_name)
            WHERE dns_name IS NOT NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS dcp_tokens_slug ON dcp_tokens(url_slug)
            WHERE url_slug IS NOT NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS dcp_tokens_place ON dcp_tokens(agent_id, path)
            WHERE agent_id IS NOT NULL;
        CREATE TABLE IF NOT EXISTS dcp_touches (
            id TEXT PRIMARY KEY,
            time INTEGER NOT NULL,
            kind TEXT NOT NULL,
            action TEXT,
            token_id TEXT,
            listener_id TEXT,
            agent_id TEXT,
            host TEXT NOT NULL,
            src_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            community_id TEXT,
            user TEXT,
            summary TEXT NOT NULL,
            detail TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS dcp_touches_time ON dcp_touches(time);
        CREATE INDEX IF NOT EXISTS dcp_touches_token ON dcp_touches(token_id, time);
        CREATE INDEX IF NOT EXISTS dcp_touches_listener ON dcp_touches(listener_id, time);
        CREATE INDEX IF NOT EXISTS dcp_touches_src ON dcp_touches(src_ip, time);",
    )?;
    Ok(())
}

pub(crate) fn secs(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

pub(crate) fn from_secs(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Printable text of at most `max` characters, for names an operator types.
fn clean(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

fn printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

const LISTENER_COLS: &str = "id, agent_id, name, protocol, bind, port, banner, hostname, enabled, \
    created, created_by, touches, last_touched";
const TOKEN_COLS: &str = "id, kind, label, agent_id, path, dns_name, url_slug, format, summary, \
    created, created_by, touches, last_touched";

impl Deception {
    pub fn new(conn: Connection, settings: Settings) -> Result<Deception> {
        init(&conn)?;
        let settings = Settings {
            dns_zone: settings
                .dns_zone
                .map(|z| z.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|z| !z.is_empty()),
            url_base: settings
                .url_base
                .map(|u| u.trim().trim_end_matches('/').to_owned())
                .filter(|u| !u.is_empty()),
        };
        if let Some(z) = &settings.dns_zone
            && !tokens::is_dns_name(z)
        {
            return Err(invalid(format!(
                "deception.dns_zone {z:?} is not a DNS name"
            )));
        }
        if let Some(u) = &settings.url_base
            && !(u.starts_with("https://") || u.starts_with("http://"))
        {
            return Err(invalid(
                "deception.url_base must start with https:// or http://",
            ));
        }
        let d = Deception {
            db: Mutex::new(conn),
            settings,
            index: RwLock::new(observe::Index::default()),
            recent: Mutex::new(HashMap::new()),
        };
        d.reindex()?;
        Ok(d)
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock means a caller panicked mid-statement; SQLite rolled
        // it back, so the connection is still usable.
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    // ---- listeners ----

    fn listener_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ListenerInfo> {
        let proto: String = r.get(3)?;
        Ok(ListenerInfo {
            id: r.get(0)?,
            agent_id: r.get(1)?,
            name: r.get(2)?,
            protocol: Protocol::parse(&proto).unwrap_or(Protocol::Tcp),
            bind: r.get(4)?,
            port: r.get::<_, i64>(5)?.clamp(0, 65535) as u16,
            banner: r.get(6)?,
            hostname: r.get(7)?,
            enabled: r.get(8)?,
            created: from_secs(r.get(9)?),
            created_by: r.get(10)?,
            touches: r.get(11)?,
            last_touched: r.get::<_, Option<i64>>(12)?.map(from_secs),
        })
    }

    pub fn listeners(&self, agent: Option<&str>) -> Result<Vec<ListenerInfo>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {LISTENER_COLS} FROM dcp_listeners
             WHERE ?1 IS NULL OR agent_id = ?1 ORDER BY agent_id, port"
        ))?;
        let rows = st.query_map([agent], Self::listener_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn listener(&self, id: &str) -> Result<ListenerInfo> {
        self.db()
            .query_row(
                &format!("SELECT {LISTENER_COLS} FROM dcp_listeners WHERE id = ?1"),
                [id],
                Self::listener_row,
            )
            .optional()?
            .ok_or_else(|| DeceptionError::NotFound(format!("listener {id}")))
    }

    /// Adds a decoy listener to an agent. The caller checks the agent exists.
    pub fn add_listener(
        &self,
        n: &NewListener,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<ListenerInfo> {
        let port = n.port.unwrap_or_else(|| n.protocol.default_port());
        if port == 0 {
            return Err(invalid("the port is 1 to 65535"));
        }
        let bind = n.bind.clone().unwrap_or_else(|| "0.0.0.0".into());
        if bind.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid(format!("{bind:?} is not an IP address")));
        }
        let name = clean(
            n.name
                .as_deref()
                .unwrap_or(&format!("{}-{port}", n.protocol.as_str())),
            64,
        );
        if name.is_empty() {
            return Err(invalid("the listener needs a name"));
        }
        if let Some(b) = &n.banner
            && (b.len() > 200 || !printable_ascii(b))
        {
            return Err(invalid(
                "a banner is up to 200 printable ASCII characters, one line",
            ));
        }
        if let Some(h) = &n.hostname
            && !tokens::is_dns_name(h)
        {
            return Err(invalid(format!("{h:?} is not a host name")));
        }
        if n.agent_id.is_empty() {
            return Err(invalid("the listener needs an agent"));
        }
        let id = uuid::Uuid::now_v7().to_string();
        let r = self.db().execute(
            "INSERT INTO dcp_listeners (id, agent_id, name, protocol, bind, port, banner, hostname,
                created, created_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                n.agent_id,
                name,
                n.protocol.as_str(),
                bind,
                i64::from(port),
                n.banner,
                n.hostname,
                secs(now),
                author
            ],
        );
        match r {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(DeceptionError::Conflict(format!(
                    "the agent already has a decoy on {bind} port {port}"
                )));
            }
            other => {
                other?;
            }
        }
        self.listener(&id)
    }

    pub fn set_listener_enabled(&self, id: &str, enabled: bool) -> Result<ListenerInfo> {
        let n = self.db().execute(
            "UPDATE dcp_listeners SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )?;
        if n == 0 {
            return Err(DeceptionError::NotFound(format!("listener {id}")));
        }
        self.listener(id)
    }

    pub fn delete_listener(&self, id: &str) -> Result<ListenerInfo> {
        let l = self.listener(id)?;
        self.db()
            .execute("DELETE FROM dcp_listeners WHERE id = ?1", [id])?;
        Ok(l)
    }

    // ---- tokens ----

    fn token_row(&self, r: &rusqlite::Row<'_>) -> rusqlite::Result<TokenInfo> {
        let kind: String = r.get(1)?;
        let kind = TokenKind::parse(&kind).unwrap_or(TokenKind::Dns);
        let slug: Option<String> = r.get(6)?;
        let format: Option<String> = r.get(7)?;
        let format = format.as_deref().and_then(DocFormat::parse);
        let label: String = r.get(2)?;
        Ok(TokenInfo {
            id: r.get(0)?,
            kind,
            file_name: kind.file_name(format, &label),
            label,
            agent_id: r.get(3)?,
            path: r.get(4)?,
            dns_name: r.get(5)?,
            url: slug.and_then(|s| self.url_for(&s)),
            format,
            summary: r.get(8)?,
            created: from_secs(r.get(9)?),
            created_by: r.get(10)?,
            touches: r.get(11)?,
            last_touched: r.get::<_, Option<i64>>(12)?.map(from_secs),
        })
    }

    /// The canary URL for a slug, when a URL base is configured.
    pub fn url_for(&self, slug: &str) -> Option<String> {
        self.settings
            .url_base
            .as_ref()
            .map(|b| format!("{b}{URL_PATH}{slug}"))
    }

    pub fn tokens(&self, agent: Option<&str>, kind: Option<TokenKind>) -> Result<Vec<TokenInfo>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {TOKEN_COLS} FROM dcp_tokens
             WHERE (?1 IS NULL OR agent_id = ?1) AND (?2 IS NULL OR kind = ?2)
             ORDER BY created DESC"
        ))?;
        let rows = st.query_map(params![agent, kind.map(|k| k.as_str())], |r| {
            self.token_row(r)
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn token(&self, id: &str) -> Result<TokenInfo> {
        self.db()
            .query_row(
                &format!("SELECT {TOKEN_COLS} FROM dcp_tokens WHERE id = ?1"),
                [id],
                |r| self.token_row(r),
            )
            .optional()?
            .ok_or_else(|| DeceptionError::NotFound(format!("token {id}")))
    }

    /// The token's file (or, for DNS and URL tokens, its name or URL as text).
    pub fn token_content(&self, id: &str) -> Result<Vec<u8>> {
        self.db()
            .query_row("SELECT content FROM dcp_tokens WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| DeceptionError::NotFound(format!("token {id}")))
    }

    /// Makes a new honeytoken. The caller checks the agent exists.
    pub fn create_token(
        &self,
        n: &NewToken,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<TokenInfo> {
        let label = clean(&n.label, 80);
        if label.is_empty() {
            return Err(invalid("the token needs a label"));
        }
        let made = tokens::generate(n, &self.settings)?;
        let path = match (&n.agent_id, n.kind.is_file()) {
            (Some(_), false) => {
                return Err(invalid(format!(
                    "a {} token is not a file; it cannot be planted on an agent",
                    n.kind.as_str()
                )));
            }
            (Some(_), true) => {
                let p = n.path.clone().unwrap_or_else(|| {
                    let p = n.kind.default_path();
                    match n.format {
                        Some(DocFormat::Docx) => p.replace(".html", ".docx"),
                        _ => p.to_owned(),
                    }
                });
                if !p.starts_with('/')
                    || p.contains('\0')
                    || p.split('/').any(|c| c == "..")
                    || p.len() > 1024
                    || p.ends_with('/')
                {
                    return Err(invalid(format!("{p:?} is not an absolute file path")));
                }
                Some(p)
            }
            (None, _) => None,
        };
        let id = uuid::Uuid::now_v7().to_string();
        let r = self.db().execute(
            "INSERT INTO dcp_tokens (id, kind, label, agent_id, path, dns_name, url_slug, format,
                content, summary, created, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                id,
                n.kind.as_str(),
                label,
                n.agent_id,
                path,
                made.dns_name,
                made.slug,
                made.format.map(|f| f.as_str()),
                made.content,
                made.summary,
                secs(now),
                author
            ],
        );
        match r {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(DeceptionError::Conflict(
                    "the agent already has a token at that path".into(),
                ));
            }
            other => {
                other?;
            }
        }
        self.reindex()?;
        self.token(&id)
    }

    pub fn delete_token(&self, id: &str) -> Result<TokenInfo> {
        let t = self.token(id)?;
        self.db()
            .execute("DELETE FROM dcp_tokens WHERE id = ?1", [id])?;
        self.reindex()?;
        Ok(t)
    }

    // ---- policy ----

    /// The `deception` policy section for one agent: its enabled listeners
    /// and the file tokens planted on it. Empty, and off, when it has none.
    pub fn policy_for(&self, agent_id: &str) -> Result<PolicySection> {
        let listeners: Vec<Listener> = self
            .listeners(Some(agent_id))?
            .into_iter()
            .filter(|l| l.enabled)
            .map(|l| Listener {
                id: l.id,
                name: l.name,
                protocol: l.protocol,
                bind: l.bind,
                port: l.port,
                banner: l.banner,
                hostname: l.hostname,
            })
            .collect();
        let files: Vec<FileToken> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT id, path, content FROM dcp_tokens
                 WHERE agent_id = ?1 AND path IS NOT NULL ORDER BY id",
            )?;
            let rows = st.query_map([agent_id], |r| {
                let content: Vec<u8> = r.get(2)?;
                Ok(FileToken {
                    id: r.get(0)?,
                    path: r.get(1)?,
                    content_b64: base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        content,
                    ),
                    mode: 0o600,
                })
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        Ok(PolicySection {
            enabled: !listeners.is_empty() || !files.is_empty(),
            listeners,
            files,
            ..PolicySection::default()
        })
    }

    // ---- summary ----

    pub fn summary(&self, now: OffsetDateTime) -> Result<Summary> {
        let db = self.db();
        let one = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<i64> {
            db.query_row(sql, p, |r| r.get(0))
        };
        let day = secs(now) - 86_400;
        Ok(Summary {
            listeners: one("SELECT count(*) FROM dcp_listeners", &[])?,
            listeners_enabled: one("SELECT count(*) FROM dcp_listeners WHERE enabled = 1", &[])?,
            tokens: one("SELECT count(*) FROM dcp_tokens", &[])?,
            touches_24h: one("SELECT count(*) FROM dcp_touches WHERE time >= ?1", &[&day])?,
            touches_total: one("SELECT count(*) FROM dcp_touches", &[])?,
            sources_24h: one(
                "SELECT count(DISTINCT src_ip) FROM dcp_touches WHERE time >= ?1 AND src_ip IS NOT NULL",
                &[&day],
            )?,
            last_touch: db
                .query_row("SELECT max(time) FROM dcp_touches", [], |r| {
                    r.get::<_, Option<i64>>(0)
                })?
                .map(from_secs),
            dns_zone: self.settings.dns_zone.clone(),
            url_base: self.settings.url_base.clone(),
        })
    }

    /// Drops touches older than `days`.
    pub fn prune(&self, now: OffsetDateTime, days: i64) -> Result<usize> {
        let cut = secs(now) - days * 86_400;
        Ok(self
            .db()
            .execute("DELETE FROM dcp_touches WHERE time < ?1", [cut])?)
    }
}
