//! XDR join keys (docs/DESIGN-XDR.md, "XDR correlation"): besides shared
//! entities, an alert joins an open incident that holds the same process
//! storyline root or the same network Community ID, so an endpoint alert and
//! the sensor's alert about one connection land on one incident. The server
//! computes the keys (secops-edr's `Fleet::correlate`) and passes them in.

use crate::Result;
use crate::model::ts;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// A storyline root (`process.entity_id` where the chain began).
pub const STORYLINE: &str = "storyline";
/// A network flow's Community ID.
pub const COMMUNITY_ID: &str = "community_id";

/// One key an alert can be grouped on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GroupKey {
    /// [`STORYLINE`] or [`COMMUNITY_ID`].
    pub kind: String,
    pub value: String,
}

impl GroupKey {
    pub fn storyline(root: &str) -> GroupKey {
        GroupKey {
            kind: STORYLINE.into(),
            value: root.to_owned(),
        }
    }

    pub fn community_id(id: &str) -> GroupKey {
        GroupKey {
            kind: COMMUNITY_ID.into(),
            value: id.to_owned(),
        }
    }
}

/// Keys on more open incidents than this are too common to group on (a
/// long-lived daemon's storyline), like noisy entities.
const NOISY_KEY_OPEN_INCIDENTS: i64 = 20;
/// Most keys kept per alert; more say little about any one incident.
pub(crate) const MAX_KEYS: usize = 64;

pub(crate) fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS case_alert_keys (
            alert_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
            PRIMARY KEY (alert_id, kind, value));
         CREATE TABLE IF NOT EXISTS case_incident_keys (
            incident_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
            PRIMARY KEY (incident_id, kind, value));
         CREATE INDEX IF NOT EXISTS case_incident_keys_key ON case_incident_keys (kind, value);",
    )?;
    Ok(())
}

/// Sorted, without repeats or empty values, capped at [`MAX_KEYS`].
pub(crate) fn clean(keys: &[GroupKey]) -> Vec<GroupKey> {
    let mut v: Vec<GroupKey> = keys
        .iter()
        .filter(|k| {
            !k.value.trim().is_empty() && matches!(k.kind.as_str(), STORYLINE | COMMUNITY_ID)
        })
        .cloned()
        .collect();
    v.sort();
    v.dedup();
    v.truncate(MAX_KEYS);
    v
}

/// The open incident updated since `cutoff` that holds one of the keys, as
/// (updated, number, id) so the caller can weigh it against an entity match.
pub(crate) fn find(
    conn: &Connection,
    keys: &[GroupKey],
    cutoff: OffsetDateTime,
) -> Result<Option<(i64, i64, String)>> {
    let mut best: Option<(i64, i64, String)> = None;
    for k in keys {
        let open: i64 = conn.query_row(
            "SELECT COUNT(*) FROM case_incident_keys ik
             JOIN case_incidents i ON i.id = ik.incident_id
             WHERE ik.kind = ?1 AND ik.value = ?2 AND i.closed IS NULL",
            params![k.kind, k.value],
            |r| r.get(0),
        )?;
        if open > NOISY_KEY_OPEN_INCIDENTS {
            continue;
        }
        let hit: Option<(i64, i64, String)> = conn
            .query_row(
                "SELECT i.updated, i.number, i.id FROM case_incident_keys ik
                 JOIN case_incidents i ON i.id = ik.incident_id
                 WHERE ik.kind = ?1 AND ik.value = ?2 AND i.closed IS NULL AND i.updated >= ?3
                 ORDER BY i.updated DESC, i.number DESC LIMIT 1",
                params![k.kind, k.value, ts(cutoff)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some(h) = hit
            && best.as_ref().is_none_or(|b| (h.0, h.1) > (b.0, b.1))
        {
            best = Some(h);
        }
    }
    Ok(best)
}

pub(crate) fn store(
    conn: &Connection,
    incident: Uuid,
    alert: Uuid,
    keys: &[GroupKey],
) -> Result<()> {
    for k in keys {
        conn.execute(
            "INSERT OR IGNORE INTO case_incident_keys (incident_id, kind, value) VALUES (?1, ?2, ?3)",
            params![incident.to_string(), k.kind, k.value],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO case_alert_keys (alert_id, kind, value) VALUES (?1, ?2, ?3)",
            params![alert.to_string(), k.kind, k.value],
        )?;
    }
    Ok(())
}

/// The storyline roots and Community IDs an incident's alerts were grouped on.
/// The caller has checked the incident is visible to whoever asks.
pub fn incident_keys(conn: &Connection, incident: Uuid) -> Result<Vec<GroupKey>> {
    let mut st = conn.prepare_cached(
        "SELECT kind, value FROM case_incident_keys WHERE incident_id = ?1 ORDER BY kind, value",
    )?;
    let rows = st.query_map([incident.to_string()], |r| {
        Ok(GroupKey {
            kind: r.get(0)?,
            value: r.get(1)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The keys one alert carried when it was grouped.
pub fn alert_keys(conn: &Connection, alert: Uuid) -> Result<Vec<GroupKey>> {
    let mut st = conn.prepare_cached(
        "SELECT kind, value FROM case_alert_keys WHERE alert_id = ?1 ORDER BY kind, value",
    )?;
    let rows = st.query_map([alert.to_string()], |r| {
        Ok(GroupKey {
            kind: r.get(0)?,
            value: r.get(1)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
