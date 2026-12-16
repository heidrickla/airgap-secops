//! What the pull connectors (vCenter events, Cloudflare logs) share with the
//! Graylog puller's design: a cursor of the newest timestamp taken plus the ids
//! already taken at it, kept in SQLite so a restart neither loses nor repeats a
//! record, and a status the Sources page reads.
//!
//! Connectors only fetch; each record becomes a raw event whose message is the
//! record as JSON and whose program names the connector, so the matching parser
//! (`parsers::vcenter`, `parsers::cloudflare`) maps it like any other line.

use crate::IngestError;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Creates the cursor table.
pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ingest_pull_cursor (
            name TEXT PRIMARY KEY,
            ts TEXT NOT NULL,
            ids TEXT NOT NULL
        )",
    )
}

/// The newest record time taken and the ids taken at exactly that time.
#[derive(Debug, Clone, PartialEq)]
pub struct Cursor {
    pub ts: OffsetDateTime,
    pub seen: BTreeSet<String>,
}

impl Cursor {
    pub fn at(ts: OffsetDateTime) -> Self {
        Cursor {
            ts,
            seen: BTreeSet::new(),
        }
    }

    /// Whether a record is new; a new one moves the cursor. Records must be
    /// offered oldest first.
    pub fn admit(&mut self, ts: OffsetDateTime, id: &str) -> bool {
        if ts < self.ts || (ts == self.ts && self.seen.contains(id)) {
            return false;
        }
        if ts > self.ts {
            self.ts = ts;
            self.seen.clear();
        }
        self.seen.insert(id.to_owned());
        true
    }
}

pub fn load_cursor(db: &Connection, name: &str) -> Result<Option<Cursor>, IngestError> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT ts, ids FROM ingest_pull_cursor WHERE name = ?1",
            params![name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((ts, ids)) = row else {
        return Ok(None);
    };
    let ts = OffsetDateTime::parse(&ts, &Rfc3339)
        .map_err(|e| IngestError::Config(format!("stored cursor {name} is unreadable: {e}")))?;
    let seen: BTreeSet<String> = serde_json::from_str(&ids)
        .map_err(|e| IngestError::Config(format!("stored cursor {name} ids: {e}")))?;
    Ok(Some(Cursor { ts, seen }))
}

pub fn save_cursor(db: &Connection, name: &str, c: &Cursor) -> Result<(), IngestError> {
    let ts =
        c.ts.format(&Rfc3339)
            .map_err(|e| IngestError::Config(format!("cursor time: {e}")))?;
    let ids = serde_json::to_string(&c.seen).unwrap_or_else(|_| "[]".to_owned());
    db.execute(
        "INSERT INTO ingest_pull_cursor (name, ts, ids) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET ts = excluded.ts, ids = excluded.ids",
        params![name, ts, ids],
    )?;
    Ok(())
}

/// What the Sources page shows about one connector.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PullStatus {
    pub name: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_pull: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    /// Records sent since start.
    pub pulled: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub cursor: Option<OffsetDateTime>,
}

/// Shared view of a connector's status.
#[derive(Clone, Default)]
pub struct PullHandle(Arc<Mutex<PullStatus>>);

impl PullHandle {
    pub fn new(name: &str) -> Self {
        PullHandle(Arc::new(Mutex::new(PullStatus {
            name: name.to_owned(),
            ..PullStatus::default()
        })))
    }

    pub fn get(&self) -> PullStatus {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn update(&self, f: impl FnOnce(&mut PullStatus)) {
        f(&mut self.0.lock().unwrap_or_else(|p| p.into_inner()));
    }

    /// Records the outcome of one pull.
    pub fn finish(&self, started: OffsetDateTime, result: &Result<usize, IngestError>) {
        self.update(|s| {
            s.last_pull = Some(started);
            match result {
                Ok(n) => {
                    s.last_success = Some(started);
                    s.last_error = None;
                    s.pulled += *n as u64;
                }
                Err(e) => s.last_error = Some(e.to_string()),
            }
        });
    }
}

/// An HTTPS client that trusts the given PEM CA besides the system roots.
pub fn http_client(
    ca_pem: Option<&[u8]>,
    timeout: Duration,
    what: &str,
) -> Result<reqwest::Client, IngestError> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("airgap-secops");
    if let Some(pem) = ca_pem {
        for cert in reqwest::Certificate::from_pem_bundle(pem)
            .map_err(|e| IngestError::Config(format!("{what} CA: {e}")))?
        {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| IngestError::Config(format!("{what} http client: {e}")))
}

/// RFC 3339 with milliseconds in UTC, the form both APIs take.
pub fn fmt_ts(t: OffsetDateTime) -> String {
    use time::macros::format_description;
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn the_cursor_takes_each_record_once_and_survives_a_restart() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let t0 = datetime!(2026-12-15 10:00:00 UTC);
        let mut c = Cursor::at(t0);
        assert!(c.admit(t0, "a"));
        assert!(!c.admit(t0, "a"));
        assert!(c.admit(t0, "b"));
        assert!(!c.admit(t0 - time::Duration::seconds(1), "old"));
        save_cursor(&db, "x", &c).unwrap();
        let mut back = load_cursor(&db, "x").unwrap().unwrap();
        assert_eq!(back, c);
        assert!(!back.admit(t0, "b"));
        assert!(back.admit(t0 + time::Duration::seconds(1), "c"));
        assert_eq!(back.seen.len(), 1);
        assert!(load_cursor(&db, "y").unwrap().is_none());
    }

    #[test]
    fn status_records_success_and_error() {
        let h = PullHandle::new("vcenter");
        let t = datetime!(2026-12-15 10:00:00 UTC);
        h.finish(t, &Ok(3));
        h.finish(t, &Err(IngestError::Graylog("down".into())));
        let s = h.get();
        assert_eq!(s.pulled, 3);
        assert_eq!(s.last_success, Some(t));
        assert!(s.last_error.unwrap().contains("down"));
        assert_eq!(fmt_ts(t), "2026-12-15T10:00:00.000Z");
    }
}
