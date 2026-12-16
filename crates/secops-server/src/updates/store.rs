//! The Updates tables (`upd_*` in soc.db): appliances and what they last reported, step
//! reports, stored bundles, rollouts, ring settings, news acknowledgements, agent results.

use rusqlite::{Connection, OptionalExtension, params};
use secops_update::health::Role;
use secops_update::protocol::{AgentReport, Checkin, Report};
use secops_update::rings::{Rollout, RolloutStatus, Settings};
use serde::Serialize;
use serde_json::Value;

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS upd_boxes (
            name TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            os_snapshot TEXT,
            versions TEXT NOT NULL DEFAULT '{}',
            win TEXT NOT NULL DEFAULT '{}',
            reboot_required INTEGER NOT NULL DEFAULT 0,
            probe_snapshot TEXT,
            pending TEXT NOT NULL DEFAULT '[]',
            packages TEXT NOT NULL DEFAULT '[]',
            held TEXT NOT NULL DEFAULT '[]',
            last_checkin INTEGER NOT NULL,
            patch_now INTEGER NOT NULL DEFAULT 0,
            last_result TEXT,
            last_outcome TEXT,
            last_result_at INTEGER);
         CREATE TABLE IF NOT EXISTS upd_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time INTEGER NOT NULL,
            box TEXT NOT NULL,
            kind TEXT NOT NULL,
            rollout TEXT,
            target TEXT NOT NULL,
            step TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL,
            checks TEXT NOT NULL DEFAULT '[]');
         CREATE INDEX IF NOT EXISTS upd_reports_box ON upd_reports (box, time);
         CREATE INDEX IF NOT EXISTS upd_reports_rollout ON upd_reports (rollout, time);
         CREATE TABLE IF NOT EXISTS upd_bundles (
            sha256 TEXT PRIMARY KEY,
            version TEXT NOT NULL,
            received INTEGER NOT NULL,
            source TEXT NOT NULL,
            size INTEGER NOT NULL,
            manifest TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS upd_rollouts (
            id TEXT PRIMARY KEY,
            created INTEGER NOT NULL,
            status TEXT NOT NULL,
            body TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS upd_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS upd_acks (
            link TEXT PRIMARY KEY, title TEXT NOT NULL, username TEXT NOT NULL, time INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS upd_agent_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            time INTEGER NOT NULL,
            version TEXT NOT NULL,
            previous TEXT NOT NULL,
            result TEXT NOT NULL,
            reason TEXT NOT NULL,
            rollout TEXT);
         CREATE INDEX IF NOT EXISTS upd_agent_results_agent ON upd_agent_results (agent_id, time);
         CREATE TABLE IF NOT EXISTS upd_alerted (key TEXT PRIMARY KEY, time INTEGER NOT NULL);",
    )
}

fn json<T: serde::de::DeserializeOwned + Default>(s: &str) -> T {
    serde_json::from_str(s).unwrap_or_default()
}

/// One appliance as its last check-in left it.
#[derive(Debug, Clone, Serialize)]
pub struct BoxRow {
    pub name: String,
    pub role: String,
    pub os_snapshot: Option<String>,
    pub versions: Value,
    pub window: Value,
    pub reboot_required: bool,
    pub probe_snapshot: Option<String>,
    pub pending: Value,
    #[serde(skip)]
    pub packages: Vec<(String, String)>,
    pub held: Value,
    pub last_checkin: i64,
    pub patch_now: bool,
    pub last_result: Option<String>,
    pub last_outcome: Option<String>,
    pub last_result_at: Option<i64>,
}

const BOX_COLS: &str = "name, role, os_snapshot, versions, win, reboot_required, probe_snapshot, \
    pending, packages, held, last_checkin, patch_now, last_result, last_outcome, last_result_at";

fn box_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<BoxRow> {
    Ok(BoxRow {
        name: r.get(0)?,
        role: r.get(1)?,
        os_snapshot: r.get(2)?,
        versions: json(&r.get::<_, String>(3)?),
        window: json(&r.get::<_, String>(4)?),
        reboot_required: r.get(5)?,
        probe_snapshot: r.get(6)?,
        pending: json(&r.get::<_, String>(7)?),
        packages: json(&r.get::<_, String>(8)?),
        held: json(&r.get::<_, String>(9)?),
        last_checkin: r.get(10)?,
        patch_now: r.get(11)?,
        last_result: r.get(12)?,
        last_outcome: r.get(13)?,
        last_result_at: r.get(14)?,
    })
}

pub fn boxes(c: &Connection) -> rusqlite::Result<Vec<BoxRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {BOX_COLS} FROM upd_boxes ORDER BY role, name"
    ))?;
    st.query_map([], box_row)?.collect()
}

pub fn get_box(c: &Connection, name: &str) -> rusqlite::Result<Option<BoxRow>> {
    c.query_row(
        &format!("SELECT {BOX_COLS} FROM upd_boxes WHERE name = ?1"),
        [name],
        box_row,
    )
    .optional()
}

/// Records a check-in. A box name keeps its first role: a token holder cannot move a box
/// into another ring by claiming a new role.
pub fn checkin(c: &Connection, ck: &Checkin, now: i64) -> Result<(), String> {
    if let Some(b) = get_box(c, &ck.name).map_err(|e| e.to_string())?
        && b.role != ck.role.as_str()
    {
        return Err(format!(
            "{} is registered as {}, not {}",
            ck.name,
            b.role,
            ck.role.as_str()
        ));
    }
    let s = |v: &dyn erased::Ser| v.to_json();
    c.execute(
        "INSERT INTO upd_boxes (name, role, os_snapshot, versions, win, reboot_required,
            probe_snapshot, pending, packages, held, last_checkin)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(name) DO UPDATE SET os_snapshot = ?3, versions = ?4, win = ?5,
            reboot_required = ?6, probe_snapshot = ?7, pending = ?8, packages = ?9, held = ?10,
            last_checkin = ?11",
        params![
            ck.name,
            ck.role.as_str(),
            ck.os_snapshot.map(|x| x.to_string()),
            s(&ck.versions),
            s(&ck.window),
            ck.reboot_required,
            ck.probe_snapshot.map(|x| x.to_string()),
            s(&ck.pending),
            s(&ck.packages),
            s(&ck.held),
            now
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

mod erased {
    pub trait Ser {
        fn to_json(&self) -> String;
    }
    impl<T: serde::Serialize> Ser for T {
        fn to_json(&self) -> String {
            serde_json::to_string(self).unwrap_or_else(|_| "null".into())
        }
    }
}

pub fn set_patch_now(c: &Connection, name: &str, on: bool) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE upd_boxes SET patch_now = ?2 WHERE name = ?1",
        params![name, on],
    )
}

pub fn add_report(c: &Connection, r: &Report, now: i64) -> rusqlite::Result<()> {
    let enc = |v: &dyn erased::Ser| v.to_json().trim_matches('"').to_owned();
    c.execute(
        "INSERT INTO upd_reports (time, box, kind, rollout, target, step, outcome, detail, checks)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            now,
            r.name,
            r.kind.as_str(),
            r.rollout,
            r.target,
            enc(&r.step),
            enc(&r.outcome),
            r.detail.chars().take(4000).collect::<String>(),
            serde_json::to_string(&r.checks).unwrap_or_else(|_| "[]".into())
        ],
    )?;
    c.execute(
        "UPDATE upd_boxes SET last_result = ?2, last_outcome = ?3, last_result_at = ?4 WHERE name = ?1",
        params![
            r.name,
            format!("{} {}: {}", r.kind.as_str(), enc(&r.step), r.detail.chars().take(300).collect::<String>()),
            enc(&r.outcome),
            now
        ],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportRow {
    pub id: i64,
    pub time: i64,
    #[serde(rename = "box")]
    pub name: String,
    pub kind: String,
    pub rollout: Option<String>,
    pub target: String,
    pub step: String,
    pub outcome: String,
    pub detail: String,
    pub checks: Value,
}

pub fn reports(
    c: &Connection,
    name: Option<&str>,
    rollout: Option<&str>,
    since: i64,
    limit: usize,
) -> rusqlite::Result<Vec<ReportRow>> {
    let mut st = c.prepare(
        "SELECT id, time, box, kind, rollout, target, step, outcome, detail, checks FROM upd_reports
         WHERE (?1 IS NULL OR box = ?1) AND (?2 IS NULL OR rollout = ?2) AND time >= ?3
         ORDER BY id DESC LIMIT ?4",
    )?;
    st.query_map(params![name, rollout, since, limit as i64], |r| {
        Ok(ReportRow {
            id: r.get(0)?,
            time: r.get(1)?,
            name: r.get(2)?,
            kind: r.get(3)?,
            rollout: r.get(4)?,
            target: r.get(5)?,
            step: r.get(6)?,
            outcome: r.get(7)?,
            detail: r.get(8)?,
            checks: json(&r.get::<_, String>(9)?),
        })
    })?
    .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleRow {
    pub sha256: String,
    pub version: String,
    pub received: i64,
    pub source: String,
    pub size: i64,
    pub manifest: Value,
}

pub fn add_bundle(c: &Connection, b: &BundleRow) -> rusqlite::Result<bool> {
    Ok(c.execute(
        "INSERT OR IGNORE INTO upd_bundles (sha256, version, received, source, size, manifest)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            b.sha256,
            b.version,
            b.received,
            b.source,
            b.size,
            b.manifest.to_string()
        ],
    )? == 1)
}

pub fn bundles(c: &Connection) -> rusqlite::Result<Vec<BundleRow>> {
    let mut st = c.prepare(
        "SELECT sha256, version, received, source, size, manifest FROM upd_bundles ORDER BY received DESC",
    )?;
    st.query_map([], |r| {
        Ok(BundleRow {
            sha256: r.get(0)?,
            version: r.get(1)?,
            received: r.get(2)?,
            source: r.get(3)?,
            size: r.get(4)?,
            manifest: json(&r.get::<_, String>(5)?),
        })
    })?
    .collect()
}

pub fn bundle(c: &Connection, sha: &str) -> rusqlite::Result<Option<BundleRow>> {
    Ok(bundles(c)?.into_iter().find(|b| b.sha256 == sha))
}

pub fn save_rollout(c: &Connection, r: &Rollout) -> rusqlite::Result<()> {
    let status = serde_json::to_string(&r.status).unwrap_or_default();
    c.execute(
        "INSERT INTO upd_rollouts (id, created, status, body) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET status = ?3, body = ?4",
        params![
            r.id,
            r.created,
            status.trim_matches('"'),
            serde_json::to_string(r).unwrap_or_default()
        ],
    )?;
    Ok(())
}

/// Newest first.
pub fn rollouts(c: &Connection, limit: usize) -> rusqlite::Result<Vec<Rollout>> {
    let mut st =
        c.prepare("SELECT body FROM upd_rollouts ORDER BY created DESC, id DESC LIMIT ?1")?;
    let rows = st.query_map([limit as i64], |r| r.get::<_, String>(0))?;
    Ok(rows
        .filter_map(|b| b.ok().and_then(|b| serde_json::from_str(&b).ok()))
        .collect())
}

pub fn rollout(c: &Connection, id: &str) -> rusqlite::Result<Option<Rollout>> {
    Ok(
        c.query_row("SELECT body FROM upd_rollouts WHERE id = ?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
        .and_then(|b| serde_json::from_str(&b).ok()),
    )
}

pub fn active_rollouts(c: &Connection) -> rusqlite::Result<Vec<Rollout>> {
    Ok(rollouts(c, 500)?
        .into_iter()
        .filter(|r| r.status == RolloutStatus::Active)
        .collect())
}

pub fn settings(c: &Connection) -> Settings {
    c.query_row(
        "SELECT value FROM upd_settings WHERE key = 'rings'",
        [],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

pub fn save_settings(c: &Connection, s: &Settings) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO upd_settings (key, value) VALUES ('rings', ?1)
         ON CONFLICT(key) DO UPDATE SET value = ?1",
        [serde_json::to_string(s).unwrap_or_default()],
    )?;
    Ok(())
}

pub fn setting(c: &Connection, key: &str) -> Option<String> {
    c.query_row(
        "SELECT value FROM upd_settings WHERE key = ?1",
        [key],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn set_setting(c: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO upd_settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
        params![key, value],
    )?;
    Ok(())
}

pub fn ack(c: &Connection, link: &str, title: &str, user: &str, now: i64) -> rusqlite::Result<()> {
    c.execute(
        "INSERT OR REPLACE INTO upd_acks (link, title, username, time) VALUES (?1, ?2, ?3, ?4)",
        params![link, title, user, now],
    )?;
    Ok(())
}

pub fn acks(c: &Connection) -> rusqlite::Result<Vec<(String, String, String, i64)>> {
    let mut st =
        c.prepare("SELECT link, title, username, time FROM upd_acks ORDER BY time DESC")?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect()
}

pub fn add_agent_result(
    c: &Connection,
    agent: &str,
    r: &AgentReport,
    now: i64,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO upd_agent_results (agent_id, time, version, previous, result, reason, rollout)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            agent,
            now,
            r.version,
            r.previous,
            r.result,
            r.reason.chars().take(1000).collect::<String>(),
            r.rollout
        ],
    )?;
    Ok(())
}

/// The latest result an agent reported for `version` since `since`.
pub fn agent_result(
    c: &Connection,
    agent: &str,
    version: &str,
    since: i64,
) -> rusqlite::Result<Option<(String, String)>> {
    c.query_row(
        "SELECT result, reason FROM upd_agent_results
         WHERE agent_id = ?1 AND version = ?2 AND time >= ?3 ORDER BY id DESC LIMIT 1",
        params![agent, version, since],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

pub fn last_agent_result(
    c: &Connection,
    agent: &str,
) -> rusqlite::Result<Option<(String, String, i64)>> {
    c.query_row(
        "SELECT version, result, time FROM upd_agent_results WHERE agent_id = ?1 ORDER BY id DESC LIMIT 1",
        [agent],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
}

/// True the first time `key` is seen, so one condition raises one alert.
pub fn first_alert(c: &Connection, key: &str, now: i64) -> bool {
    c.execute(
        "INSERT OR IGNORE INTO upd_alerted (key, time) VALUES (?1, ?2)",
        params![key, now],
    )
    .map(|n| n == 1)
    .unwrap_or(false)
}

pub fn role_of(s: &str) -> Option<Role> {
    Role::parse(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_update::protocol::{Kind, Outcome, Step};
    use secops_update::window::Window;

    fn ck(name: &str, role: Role) -> Checkin {
        Checkin {
            name: name.into(),
            role,
            os_snapshot: Some("2026-12-01".parse().unwrap()),
            versions: [("sensor".to_string(), "0.1.0".to_string())].into(),
            window: Window::default(),
            reboot_required: false,
            probe_snapshot: None,
            pending: vec![],
            packages: vec![("openssl".into(), "3.4.0-1".into())],
            held: vec![],
        }
    }

    #[test]
    fn checkins_and_reports_round_trip_and_roles_stick() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        init(&c).unwrap();
        checkin(&c, &ck("sensor1", Role::Sensor), 100).unwrap();
        assert!(checkin(&c, &ck("sensor1", Role::Server), 101).is_err());
        let b = get_box(&c, "sensor1").unwrap().unwrap();
        assert_eq!(b.os_snapshot.as_deref(), Some("2026-12-01"));
        assert_eq!(
            b.packages,
            vec![("openssl".to_string(), "3.4.0-1".to_string())]
        );
        add_report(
            &c,
            &Report {
                name: "sensor1".into(),
                kind: Kind::Os,
                rollout: Some("r1".into()),
                target: "2026-12-14".into(),
                step: Step::Postflight,
                outcome: Outcome::Failed,
                detail: "nftables: missing".into(),
                checks: vec![],
            },
            200,
        )
        .unwrap();
        let r = reports(&c, Some("sensor1"), None, 0, 10).unwrap();
        assert_eq!(
            (r[0].step.as_str(), r[0].outcome.as_str()),
            ("postflight", "failed")
        );
        let b = get_box(&c, "sensor1").unwrap().unwrap();
        assert_eq!(b.last_outcome.as_deref(), Some("failed"));
        assert!(first_alert(&c, "k", 1));
        assert!(!first_alert(&c, "k", 2));
    }
}
