//! The outbox and delivery log: one SQLite table, so queued mail survives a
//! restart and every mail's fate (sent, failed with the error, muted, rate
//! limited, dropped) stays visible on the Notifications page.

use crate::render::Composed;
use crate::{NotifyError, Result, from_ts, ts};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailKind {
    Incident,
    Update,
    Summary,
    Storm,
    StormOver,
    Digest,
    MuteSummary,
    Tamper,
    Test,
    Playbook,
}

impl MailKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MailKind::Incident => "incident",
            MailKind::Update => "update",
            MailKind::Summary => "summary",
            MailKind::Storm => "storm",
            MailKind::StormOver => "storm_over",
            MailKind::Digest => "digest",
            MailKind::MuteSummary => "mute_summary",
            MailKind::Tamper => "tamper",
            MailKind::Test => "test",
            MailKind::Playbook => "playbook",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "incident" => MailKind::Incident,
            "update" => MailKind::Update,
            "summary" => MailKind::Summary,
            "storm" => MailKind::Storm,
            "storm_over" => MailKind::StormOver,
            "digest" => MailKind::Digest,
            "mute_summary" => MailKind::MuteSummary,
            "tamper" => MailKind::Tamper,
            "test" => MailKind::Test,
            "playbook" => MailKind::Playbook,
            _ => return None,
        })
    }

    /// Alert mail counts against the hourly cap; the rest is housekeeping.
    pub fn counts_for_cap(&self) -> bool {
        matches!(
            self,
            MailKind::Incident
                | MailKind::Update
                | MailKind::Summary
                | MailKind::Storm
                | MailKind::StormOver
                | MailKind::Playbook
        )
    }
}

/// One message as the mailer sends it.
#[derive(Debug, Clone, PartialEq)]
pub struct OutMail {
    pub id: Uuid,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Why a send failed. Permanent failures (a 5xx reply, a refused address,
/// no STARTTLS when it is required) are not retried.
#[derive(Debug, Clone, PartialEq)]
pub struct SendError {
    pub permanent: bool,
    pub message: String,
}

/// What actually sends mail: SMTP in production, a recorder in tests.
pub trait Mailer: Send + Sync {
    fn send(&self, mail: &OutMail) -> std::result::Result<(), SendError>;
}

/// One row of the delivery log, as the API returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    pub kind: MailKind,
    pub subject: String,
    pub recipients: Vec<String>,
    /// `queued`, `sent`, `failed`, `muted`, `rate_limited` or `dropped`.
    pub status: String,
    pub attempts: u32,
    pub error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub sent: Option<OffsetDateTime>,
    pub incident_id: Option<Uuid>,
    /// Alerts and steps the mail reports.
    pub items: u32,
    pub mute_id: Option<Uuid>,
    /// `muted (reason, by whom)`, `rerouted to ...`, and the like.
    pub note: Option<String>,
}

pub(crate) fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS notify_outbox (
            id TEXT PRIMARY KEY,
            created INTEGER NOT NULL,
            kind TEXT NOT NULL,
            subject TEXT NOT NULL,
            text TEXT NOT NULL,
            html TEXT NOT NULL,
            recipients TEXT NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt INTEGER NOT NULL,
            error TEXT,
            sent INTEGER,
            incident_id TEXT,
            items INTEGER NOT NULL DEFAULT 0,
            urgent INTEGER NOT NULL DEFAULT 0,
            mute_id TEXT,
            note TEXT
        );
        CREATE INDEX IF NOT EXISTS notify_outbox_status ON notify_outbox (status, next_attempt);
        CREATE INDEX IF NOT EXISTS notify_outbox_created ON notify_outbox (created);
        CREATE TABLE IF NOT EXISTS notify_sent_to (
            recipient TEXT NOT NULL,
            time INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS notify_sent_to_r ON notify_sent_to (recipient, time);",
    )?;
    Ok(())
}

/// How a composed mail enters the log.
#[derive(Debug, Clone)]
pub(crate) struct Entry<'a> {
    pub mail: &'a Composed,
    pub recipients: &'a [String],
    pub status: &'a str,
    pub urgent: bool,
    pub mute_id: Option<Uuid>,
    pub note: Option<String>,
    pub error: Option<String>,
}

pub(crate) fn insert(conn: &Connection, e: &Entry<'_>, now: OffsetDateTime) -> Result<Uuid> {
    let id = Uuid::now_v7();
    conn.execute(
        "INSERT INTO notify_outbox (id, created, kind, subject, text, html, recipients, status,
            next_attempt, error, incident_id, items, urgent, mute_id, note)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?2, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            id.to_string(),
            ts(now),
            e.mail.kind.as_str(),
            e.mail.subject,
            e.mail.text,
            e.mail.html,
            serde_json::to_string(e.recipients).map_err(|x| NotifyError::Data(x.to_string()))?,
            e.status,
            e.error,
            e.mail.incident_id.map(|i| i.to_string()),
            e.mail.items,
            e.urgent,
            e.mute_id.map(|m| m.to_string()),
            e.note,
        ],
    )?;
    Ok(id)
}

/// Keeps the queue under `max`: the oldest non-urgent queued mails are dropped.
pub(crate) fn bound(conn: &Connection, max: u32) -> Result<usize> {
    let queued: i64 = conn.query_row(
        "SELECT COUNT(*) FROM notify_outbox WHERE status = 'queued'",
        [],
        |r| r.get(0),
    )?;
    let over = queued - i64::from(max);
    if over <= 0 {
        return Ok(0);
    }
    Ok(conn.execute(
        "UPDATE notify_outbox SET status = 'dropped', error = 'the outbox was full'
         WHERE id IN (SELECT id FROM notify_outbox WHERE status = 'queued'
                      ORDER BY urgent, created LIMIT ?1)",
        [over],
    )?)
}

/// Alert mails queued or sent in the hour before `now` (muted and rerouted ones excluded).
pub(crate) fn sent_last_hour(conn: &Connection, now: OffsetDateTime) -> Result<u32> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM notify_outbox WHERE created > ?1 AND mute_id IS NULL
           AND status IN ('queued', 'sent', 'failed')
           AND kind IN ('incident', 'update', 'summary', 'storm', 'storm_over', 'playbook')",
        [ts(now - Duration::hours(1))],
        |r| r.get(0),
    )?;
    Ok(n as u32)
}

pub(crate) fn recipient_last_hour(conn: &Connection, r: &str, now: OffsetDateTime) -> Result<u32> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM notify_sent_to WHERE recipient = ?1 AND time > ?2",
        params![r.to_ascii_lowercase(), ts(now - Duration::hours(1))],
        |x| x.get(0),
    )?;
    Ok(n as u32)
}

pub(crate) fn note_recipients(conn: &Connection, rs: &[String], now: OffsetDateTime) -> Result<()> {
    for r in rs {
        conn.execute(
            "INSERT INTO notify_sent_to (recipient, time) VALUES (?1, ?2)",
            params![r.to_ascii_lowercase(), ts(now)],
        )?;
    }
    Ok(())
}

/// The wait before attempt `n + 1`: 30 s doubling, at most 30 minutes.
pub fn backoff(attempts: u32) -> Duration {
    let secs = 30i64.saturating_mul(1i64 << attempts.saturating_sub(1).min(10));
    Duration::seconds(secs.min(30 * 60))
}

/// What one delivery pass did.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DeliveryReport {
    pub sent: u32,
    pub retrying: u32,
    pub failed: u32,
}

struct Due {
    id: String,
    subject: String,
    text: String,
    html: String,
    recipients: Vec<String>,
    attempts: u32,
}

fn due(conn: &Connection, now: OffsetDateTime, limit: usize) -> Result<Vec<Due>> {
    let mut st = conn.prepare(
        "SELECT id, subject, text, html, recipients, attempts FROM notify_outbox
         WHERE status = 'queued' AND next_attempt <= ?1
         ORDER BY urgent DESC, created LIMIT ?2",
    )?;
    let rows = st.query_map(params![ts(now), limit as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (id, subject, text, html, rc, attempts) = r?;
        out.push(Due {
            id,
            subject,
            text,
            html,
            recipients: serde_json::from_str(&rc).map_err(|e| NotifyError::Data(e.to_string()))?,
            attempts: attempts as u32,
        });
    }
    Ok(out)
}

/// Sends what is due. The lock is held only to read and to record, never
/// while the mailer talks to the relay.
pub fn deliver_due(
    db: &std::sync::Mutex<Connection>,
    mailer: &dyn Mailer,
    from: &str,
    max_attempts: u32,
    now: OffsetDateTime,
) -> Result<DeliveryReport> {
    let lock = || db.lock().unwrap_or_else(|p| p.into_inner());
    let batch = due(&lock(), now, 50)?;
    let mut rep = DeliveryReport::default();
    for d in batch {
        let id = Uuid::parse_str(&d.id).unwrap_or_default();
        let mail = OutMail {
            id,
            from: from.to_owned(),
            to: d.recipients.clone(),
            subject: d.subject,
            text: d.text,
            html: d.html,
        };
        let result = mailer.send(&mail);
        let attempts = d.attempts + 1;
        let c = lock();
        match result {
            Ok(()) => {
                c.execute(
                    "UPDATE notify_outbox SET status = 'sent', attempts = ?2, sent = ?3, error = NULL
                     WHERE id = ?1",
                    params![d.id, attempts, ts(now)],
                )?;
                rep.sent += 1;
            }
            Err(e) if e.permanent || attempts >= max_attempts => {
                c.execute(
                    "UPDATE notify_outbox SET status = 'failed', attempts = ?2, error = ?3 WHERE id = ?1",
                    params![d.id, attempts, crate::render::cut(&e.message, 500)],
                )?;
                tracing::warn!(mail = %d.id, attempts, error = %e.message, "mail failed for good");
                rep.failed += 1;
            }
            Err(e) => {
                c.execute(
                    "UPDATE notify_outbox SET attempts = ?2, error = ?3, next_attempt = ?4 WHERE id = ?1",
                    params![
                        d.id,
                        attempts,
                        crate::render::cut(&e.message, 500),
                        ts(now + backoff(attempts))
                    ],
                )?;
                tracing::info!(mail = %d.id, attempts, error = %e.message, "mail will be retried");
                rep.retrying += 1;
            }
        }
    }
    Ok(rep)
}

const COLS: &str = "id, created, kind, subject, recipients, status, attempts, error, sent,
    incident_id, items, mute_id, note";

fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<LogEntry> {
    let uuid = |s: Option<String>| s.and_then(|s| Uuid::parse_str(&s).ok());
    let kind: String = r.get(2)?;
    let rc: String = r.get(4)?;
    Ok(LogEntry {
        id: uuid(r.get(0)?).unwrap_or_default(),
        created: from_ts(r.get(1)?),
        kind: MailKind::parse(&kind).unwrap_or(MailKind::Summary),
        subject: r.get(3)?,
        recipients: serde_json::from_str(&rc).unwrap_or_default(),
        status: r.get(5)?,
        attempts: r.get::<_, i64>(6)? as u32,
        error: r.get(7)?,
        sent: r.get::<_, Option<i64>>(8)?.map(from_ts),
        incident_id: uuid(r.get(9)?),
        items: r.get::<_, i64>(10)? as u32,
        mute_id: uuid(r.get(11)?),
        note: r.get(12)?,
    })
}

/// The delivery log, newest first, optionally one status.
pub fn log(conn: &Connection, status: Option<&str>, limit: usize) -> Result<Vec<LogEntry>> {
    let limit = limit.clamp(1, 1000) as i64;
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM notify_outbox WHERE (?1 IS NULL OR status = ?1)
         ORDER BY created DESC, id DESC LIMIT ?2"
    ))?;
    let rows = st.query_map(params![status, limit], read)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// One mail with its bodies, for the log's detail view.
pub fn get(conn: &Connection, id: Uuid) -> Result<(LogEntry, String, String)> {
    conn.query_row(
        &format!("SELECT {COLS}, text, html FROM notify_outbox WHERE id = ?1"),
        [id.to_string()],
        |r| Ok((read(r)?, r.get(13)?, r.get(14)?)),
    )
    .optional()?
    .ok_or_else(|| NotifyError::NotFound(format!("mail {id}")))
}

/// Counts by status, for the page's header.
pub fn counts(conn: &Connection) -> Result<std::collections::BTreeMap<String, u32>> {
    let mut st = conn.prepare("SELECT status, COUNT(*) FROM notify_outbox GROUP BY status")?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u32))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Deletes log rows older than `days` that are no longer queued.
pub fn prune(conn: &Connection, days: u32, now: OffsetDateTime) -> Result<usize> {
    let cut = ts(now - Duration::days(i64::from(days)));
    let n = conn.execute(
        "DELETE FROM notify_outbox WHERE created < ?1 AND status != 'queued'",
        [cut],
    )?;
    conn.execute(
        "DELETE FROM notify_sent_to WHERE time < ?1",
        [ts(now - Duration::hours(2))],
    )?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_thirty_seconds_and_stops_at_thirty_minutes() {
        assert_eq!(backoff(1), Duration::seconds(30));
        assert_eq!(backoff(2), Duration::seconds(60));
        assert_eq!(backoff(3), Duration::seconds(120));
        assert_eq!(backoff(20), Duration::minutes(30));
    }
}
