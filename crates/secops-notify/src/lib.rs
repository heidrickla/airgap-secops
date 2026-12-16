//! secops-notify: email alerting for active malicious activity.
//!
//! The server hands every new alert (after detection, grouping and
//! suppression) and every containment step to a [`Notifier`]. The trigger
//! [`policy`] decides whether it is worth a mail; the spam guards in
//! [`engine`] batch what qualifies into one mail per window, one mail per
//! incident with batched updates, storm summaries, cooldowns, an hourly cap
//! with a digest, and mutes for testing. Mails go into an on-disk [`outbox`]
//! (SQLite, so they survive a restart) and leave through a [`Mailer`], in
//! production [`smtp::SmtpMailer`] on lettre with rustls.
//!
//! Every function takes an explicit `now`, so tests drive the clock. All
//! tables are prefixed `notify_`.

pub mod config;
pub mod engine;
pub mod model;
pub mod mute;
pub mod outbox;
pub mod policy;
pub mod render;
pub mod smtp;

pub use config::{NotifyConfig, Security, SmtpConfig};
pub use engine::{Notifier, Status, Submitted, TickReport, fingerprint};
pub use model::{
    AlertInput, ContainmentInput, ContainmentState, Guards, IncidentInfo, Item, ItemKind,
    NotifyMode, Policy, QuietHours, Settings, UserPref,
};
pub use mute::{Mute, MutePatch, MuteRequest, MuteScope};
pub use outbox::{DeliveryReport, LogEntry, MailKind, Mailer, OutMail, SendError};

use rusqlite::Connection;

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("stored data is unreadable: {0}")]
    Data(String),
    #[error("email is off: {0}")]
    Off(String),
}

pub type Result<T> = std::result::Result<T, NotifyError>;

/// Creates every `notify_` table.
pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS notify_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notify_user_prefs (
            username TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            min_severity TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notify_pending (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created INTEGER NOT NULL,
            due INTEGER NOT NULL,
            hold_until INTEGER NOT NULL,
            urgent INTEGER NOT NULL,
            incident_id TEXT,
            item TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notify_incidents (
            id TEXT PRIMARY KEY,
            risk INTEGER NOT NULL DEFAULT 0,
            first_mail INTEGER,
            last_mail INTEGER
        );
        CREATE TABLE IF NOT EXISTS notify_fingerprints (
            fp TEXT PRIMARY KEY,
            last INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notify_cooldowns (
            key TEXT PRIMARY KEY,
            until INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notify_arrivals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS notify_arrivals_time ON notify_arrivals (time);
        CREATE TABLE IF NOT EXISTS notify_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )?;
    mute::init(conn)?;
    outbox::init(conn)?;
    Ok(())
}

/// Seconds since the epoch, the unit every `notify_` table stores.
pub(crate) fn ts(t: time::OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

pub(crate) fn from_ts(n: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(n).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}
