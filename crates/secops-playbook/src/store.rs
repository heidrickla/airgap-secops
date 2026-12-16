//! Playbook definitions in SQLite.

use crate::model::Playbook;
use crate::{PlaybookError, Result};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::Alert;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

pub(crate) fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS pb_playbooks (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            yaml TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            shipped INTEGER NOT NULL DEFAULT 0);",
    )?;
    Ok(())
}

/// Saves a validated playbook. `enabled` in the YAML is stored alongside so
/// listings and trigger matching need no parsing.
pub fn save_playbook(conn: &Connection, pb: &Playbook) -> Result<()> {
    pb.validate()?;
    conn.execute(
        "INSERT INTO pb_playbooks (id, name, yaml, enabled) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET name = ?2, yaml = ?3, enabled = ?4",
        params![pb.id, pb.name, pb.to_yaml()?, pb.enabled],
    )?;
    Ok(())
}

pub fn get_playbook(conn: &Connection, id: &str) -> Result<Playbook> {
    let yaml: Option<String> = conn
        .query_row("SELECT yaml FROM pb_playbooks WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let yaml = yaml.ok_or_else(|| PlaybookError::NotFound(format!("playbook {id}")))?;
    Playbook::from_yaml(&yaml)
}

pub fn delete_playbook(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM pb_playbooks WHERE id = ?1", [id])?;
    Ok(())
}

pub fn set_enabled(conn: &Connection, id: &str, enabled: bool) -> Result<Playbook> {
    let mut pb = get_playbook(conn, id)?;
    pb.enabled = enabled;
    save_playbook(conn, &pb)?;
    Ok(pb)
}

/// Adds the shipped playbooks that are not stored yet; one an operator edited
/// or deleted-and-recreated is left alone. Returns how many were added.
pub fn install_shipped(conn: &Connection) -> Result<usize> {
    install_from(conn, &crate::shipped::shipped())
}

/// [`install_shipped`] for playbooks read elsewhere, such as the server's
/// configured playbooks folder: adds those not stored yet, marked shipped.
pub fn install_from(conn: &Connection, playbooks: &[Playbook]) -> Result<usize> {
    let mut added = 0;
    for pb in playbooks {
        let exists: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pb_playbooks WHERE id = ?1)",
            [&pb.id],
            |r| r.get(0),
        )?;
        if !exists {
            save_playbook(conn, pb)?;
            conn.execute(
                "UPDATE pb_playbooks SET shipped = 1 WHERE id = ?1",
                [&pb.id],
            )?;
            added += 1;
        }
    }
    Ok(added)
}

/// A row of `GET /api/playbooks`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaybookSummary {
    pub id: String,
    pub name: String,
    pub trigger: String,
    pub enabled: bool,
    pub runs_24h: u64,
}

pub fn list_playbooks(conn: &Connection, now: OffsetDateTime) -> Result<Vec<PlaybookSummary>> {
    let since = (now - Duration::hours(24)).unix_timestamp_nanos() as i64;
    let mut out = Vec::new();
    for pb in all(conn)? {
        let runs: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pb_runs WHERE playbook_id = ?1 AND started >= ?2",
            params![pb.id, since],
            |r| r.get(0),
        )?;
        out.push(PlaybookSummary {
            trigger: pb.trigger.name().to_owned(),
            id: pb.id,
            name: pb.name,
            enabled: pb.enabled,
            runs_24h: runs as u64,
        });
    }
    Ok(out)
}

fn all(conn: &Connection) -> Result<Vec<Playbook>> {
    let mut st = conn.prepare("SELECT yaml FROM pb_playbooks ORDER BY id")?;
    let yamls = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    yamls.iter().map(|y| Playbook::from_yaml(y)).collect()
}

/// Enabled playbooks whose alert trigger matches.
pub fn triggered_by_alert(conn: &Connection, alert: &Alert) -> Result<Vec<Playbook>> {
    Ok(all(conn)?
        .into_iter()
        .filter(|p| p.enabled && p.trigger.matches_alert(alert))
        .collect())
}

/// Enabled playbooks that start when an incident opens.
pub fn triggered_on_incident_opened(conn: &Connection) -> Result<Vec<Playbook>> {
    Ok(all(conn)?
        .into_iter()
        .filter(|p| p.enabled && matches!(p.trigger, crate::model::Trigger::IncidentOpened))
        .collect())
}
