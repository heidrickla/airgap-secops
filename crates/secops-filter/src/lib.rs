//! secops-filter: noise reduction for airgap-secops.
//!
//! - [`ingest`]: ordered ingest filters evaluated before storage and
//!   detection: drop, keep or strip fields, sample 1 in N, aggregate
//!   identical events in a window, or pass. Hit counters per rule and hour, a
//!   dry run over stored events, and a refusal to touch security events.
//! - [`suppress`]: alert suppression rules scoped to a rule id or an ATT&CK
//!   tag plus entity or field conditions (suppressed alerts stay stored and
//!   searchable, out of the queue and out of incidents), and per rule and
//!   entity throttling.
//! - [`knowngood`]: known-good hosts, addresses, domains, process paths, user
//!   names and expected services; events are tagged `known-good:<kind>` before
//!   detection so rules can reference them, and the address entries feed the
//!   network analytics' `known_good`.
//! - [`insight`]: volume counters at ingest and the Noise page's report of
//!   the noisiest rules, sources, hosts and kinds, with suggested suppressions.
//! - [`baseline`]: suppressions learned from alert noise that recurs
//!   steadily, screened by a known-bad guard before they are made and while
//!   they are in force, revoked when it fails.
//!
//! The crate owns tables prefixed `noise_` in `soc.db`. Reading alerts and
//! incidents it uses secops-case's tables (`case_alerts`, `case_incidents`,
//! `case_alert_entities`, `case_incident_entities`) read only.

pub mod baseline;
pub mod cond;
pub mod ingest;
pub mod insight;
pub mod knowngood;
pub mod suppress;

pub use cond::{Condition, Match, Op};
pub use ingest::{Action, DryRun, FilterRule, Hits, IngestFilters};
pub use knowngood::{KnownGood, KnownGoodEntry, ListKind};
pub use suppress::{AlertScreen, Suppression, Throttle};

use rusqlite::Connection;
use time::OffsetDateTime;

/// The tag on events an aggregate filter emitted.
pub const TAG_AGGREGATED: &str = "noise:aggregated";

#[derive(Debug, thiserror::Error)]
pub enum FilterError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("noise database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("event store: {0}")]
    Store(String),
    #[error("stored noise data is damaged: {0}")]
    Data(String),
}

pub type Result<T> = std::result::Result<T, FilterError>;

pub(crate) fn invalid<T>(m: impl Into<String>) -> Result<T> {
    Err(FilterError::Invalid(m.into()))
}

/// Creates the crate's tables.
pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS noise_filters (
            id TEXT PRIMARY KEY,
            json TEXT NOT NULL,
            updated INTEGER NOT NULL,
            updated_by TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS noise_filter_hits (
            rule_id TEXT NOT NULL,
            hour INTEGER NOT NULL,
            matched INTEGER NOT NULL DEFAULT 0,
            dropped INTEGER NOT NULL DEFAULT 0,
            aggregated INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (rule_id, hour));
         CREATE TABLE IF NOT EXISTS noise_suppressions (
            id TEXT PRIMARY KEY,
            json TEXT NOT NULL,
            updated INTEGER NOT NULL,
            updated_by TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS noise_suppressed_alerts (
            id TEXT PRIMARY KEY,
            time INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            suppression_id TEXT NOT NULL,
            suppressed INTEGER NOT NULL DEFAULT 1,
            json TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS noise_suppressed_time ON noise_suppressed_alerts (time);
         CREATE TABLE IF NOT EXISTS noise_throttles (
            rule_id TEXT PRIMARY KEY,
            window_secs INTEGER NOT NULL,
            reason TEXT NOT NULL,
            author TEXT NOT NULL,
            created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS noise_throttle_state (
            key TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL,
            entities TEXT NOT NULL,
            alert_id TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            first INTEGER NOT NULL,
            last INTEGER NOT NULL,
            count INTEGER NOT NULL,
            window_end INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS noise_throttle_last ON noise_throttle_state (last);
         CREATE TABLE IF NOT EXISTS noise_known_good (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            note TEXT NOT NULL,
            author TEXT NOT NULL,
            created INTEGER NOT NULL,
            expires INTEGER,
            UNIQUE (kind, value));
         CREATE TABLE IF NOT EXISTS noise_volume (
            hour INTEGER NOT NULL,
            dim TEXT NOT NULL,
            value TEXT NOT NULL,
            events INTEGER NOT NULL,
            bytes INTEGER NOT NULL,
            PRIMARY KEY (hour, dim, value));",
    )?;
    baseline::init(conn)?;
    Ok(())
}

pub(crate) fn ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

pub(crate) fn from_ts(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// secops-case keeps times as nanoseconds since the epoch.
pub(crate) fn case_ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp_nanos() as i64
}

pub(crate) fn from_case_ts(n: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(n)).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub(crate) fn hour_of(t: OffsetDateTime) -> i64 {
    t.unix_timestamp().div_euclid(3600) * 3600
}

/// Ids of filters and suppressions: lowercase letters, digits and dashes.
pub(crate) fn check_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-');
    if ok {
        Ok(())
    } else {
        invalid("an id is 1 to 64 lowercase letters, digits and dashes")
    }
}

/// Turns a name into an id: `SSH noise on gw` becomes `ssh-noise-on-gw`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let out = out.trim_end_matches('-').to_owned();
    if out.is_empty() { "rule".into() } else { out }
}

/// A rough size of an event as stored, for storage shares and savings.
pub fn approx_bytes(e: &secops_core::Event) -> u64 {
    let mut n = 160 + e.message.len() + e.host.len() + e.kind.len() + e.source.len();
    for v in [&e.user, &e.src_ip, &e.dst_ip, &e.process, &e.action]
        .into_iter()
        .flatten()
    {
        n += v.len() + 8;
    }
    for (k, v) in &e.fields {
        n += k.len() + v.len() + 6;
    }
    for t in &e.tags {
        n += t.len() + 3;
    }
    n as u64
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_baseline;
