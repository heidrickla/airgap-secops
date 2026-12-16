//! The hunt tables: saved hunts, runs with their per-agent results and rows,
//! schedules, the diff history, and agent tags for targeting. Tables are
//! prefixed `hunt_`.

use rusqlite::{Connection, OptionalExtension, Row as SqlRow, params};
use secops_hunt::Value;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS hunt_saved (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            query TEXT NOT NULL,
            severity TEXT NOT NULL,
            author TEXT NOT NULL,
            created INTEGER NOT NULL,
            updated INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS hunt_runs (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            query TEXT NOT NULL,
            columns TEXT NOT NULL,
            targets TEXT NOT NULL,
            saved_id TEXT,
            schedule_id TEXT,
            author TEXT NOT NULL,
            created INTEGER NOT NULL,
            finished INTEGER,
            max_rows INTEGER NOT NULL,
            timeout_secs INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS hunt_runs_schedule ON hunt_runs(schedule_id, created);
        CREATE INDEX IF NOT EXISTS hunt_runs_open ON hunt_runs(finished);
        CREATE TABLE IF NOT EXISTS hunt_run_agents (
            run_id TEXT NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
            agent_id TEXT NOT NULL,
            hostname TEXT NOT NULL,
            command_id TEXT,
            state TEXT NOT NULL,
            rows INTEGER NOT NULL DEFAULT 0,
            truncated INTEGER NOT NULL DEFAULT 0,
            timed_out INTEGER NOT NULL DEFAULT 0,
            scanned INTEGER,
            elapsed_ms INTEGER,
            error TEXT,
            finished INTEGER,
            PRIMARY KEY (run_id, agent_id)
        );
        CREATE TABLE IF NOT EXISTS hunt_rows (
            run_id TEXT NOT NULL REFERENCES hunt_runs(id) ON DELETE CASCADE,
            agent_id TEXT NOT NULL,
            n INTEGER NOT NULL,
            row TEXT NOT NULL,
            PRIMARY KEY (run_id, agent_id, n)
        );
        CREATE TABLE IF NOT EXISTS hunt_schedules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            query TEXT NOT NULL,
            saved_id TEXT,
            targets TEXT NOT NULL,
            interval_secs INTEGER NOT NULL,
            diff INTEGER NOT NULL,
            alert INTEGER NOT NULL,
            severity TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            author TEXT NOT NULL,
            created INTEGER NOT NULL,
            next_due INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS hunt_diffs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            schedule_id TEXT NOT NULL REFERENCES hunt_schedules(id) ON DELETE CASCADE,
            run_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            hostname TEXT NOT NULL,
            change TEXT NOT NULL,
            row TEXT NOT NULL,
            time INTEGER NOT NULL,
            alert_id TEXT
        );
        CREATE INDEX IF NOT EXISTS hunt_diffs_schedule ON hunt_diffs(schedule_id, time);
        CREATE TABLE IF NOT EXISTS hunt_tags (
            agent_id TEXT NOT NULL,
            tag TEXT NOT NULL,
            PRIMARY KEY (agent_id, tag)
        );",
    )
}

pub fn secs(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

pub fn from_secs(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Which agents a hunt goes to: every one, by id, or by tag (any of them).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Targets {
    pub all: bool,
    pub agents: Vec<String>,
    pub tags: Vec<String>,
}

impl Targets {
    pub fn is_empty(&self) -> bool {
        !self.all && self.agents.is_empty() && self.tags.is_empty()
    }
}

/// A saved hunt: stored ones, and the built-in pack shown beside them.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Saved {
    pub id: String,
    pub name: String,
    pub description: String,
    pub query: String,
    pub severity: String,
    pub builtin: bool,
    /// The pack suggests it for a schedule with diff alerts.
    pub diff: bool,
    pub interval_minutes: u32,
    pub techniques: Vec<String>,
    pub author: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated: Option<OffsetDateTime>,
}

impl Saved {
    pub fn from_pack(h: &secops_hunt::pack::PackHunt) -> Saved {
        Saved {
            id: h.id.into(),
            name: h.name.into(),
            description: h.description.into(),
            query: h.query.into(),
            severity: h.severity.into(),
            builtin: true,
            diff: h.diff,
            interval_minutes: h.interval_minutes,
            techniques: h.techniques.iter().map(|t| (*t).to_owned()).collect(),
            author: "airgap-secops".into(),
            updated: None,
        }
    }
}

fn saved_row(r: &SqlRow<'_>) -> rusqlite::Result<Saved> {
    Ok(Saved {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        query: r.get(3)?,
        severity: r.get(4)?,
        builtin: false,
        diff: false,
        interval_minutes: 60,
        techniques: Vec::new(),
        author: r.get(5)?,
        updated: Some(from_secs(r.get(6)?)),
    })
}

const SAVED_COLS: &str = "id, name, description, query, severity, author, updated";

pub fn saved_list(c: &Connection) -> rusqlite::Result<Vec<Saved>> {
    let mut out: Vec<Saved> = secops_hunt::pack::PACK
        .iter()
        .map(Saved::from_pack)
        .collect();
    let mut st = c.prepare(&format!(
        "SELECT {SAVED_COLS} FROM hunt_saved ORDER BY name COLLATE NOCASE, id"
    ))?;
    out.extend(
        st.query_map([], saved_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    );
    Ok(out)
}

pub fn saved_get(c: &Connection, id: &str) -> rusqlite::Result<Option<Saved>> {
    if let Some(h) = secops_hunt::pack::get(id) {
        return Ok(Some(Saved::from_pack(h)));
    }
    c.query_row(
        &format!("SELECT {SAVED_COLS} FROM hunt_saved WHERE id = ?1"),
        [id],
        saved_row,
    )
    .optional()
}

#[allow(clippy::too_many_arguments)]
pub fn saved_put(
    c: &Connection,
    id: &str,
    name: &str,
    description: &str,
    query: &str,
    severity: &str,
    author: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO hunt_saved (id, name, description, query, severity, author, created, updated)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
         ON CONFLICT(id) DO UPDATE SET name = ?2, description = ?3, query = ?4, severity = ?5,
            author = ?6, updated = ?7",
        params![id, name, description, query, severity, author, secs(now)],
    )?;
    Ok(())
}

pub fn saved_delete(c: &Connection, id: &str) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM hunt_saved WHERE id = ?1", [id])? > 0)
}

/// One agent's part in a run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunAgent {
    pub agent_id: String,
    pub hostname: String,
    pub command_id: Option<String>,
    /// `queued`, `sent`, `done`, `failed`, `expired` or `skipped`.
    pub state: String,
    pub rows: u64,
    pub truncated: bool,
    pub timed_out: bool,
    pub scanned: Option<u64>,
    pub elapsed_ms: Option<u64>,
    pub error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished: Option<OffsetDateTime>,
}

pub const PENDING: [&str; 2] = ["queued", "sent"];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Progress {
    pub agents: u64,
    pub pending: u64,
    pub done: u64,
    pub failed: u64,
    pub skipped: u64,
    pub rows: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Run {
    pub id: String,
    pub name: String,
    pub query: String,
    pub columns: Vec<String>,
    pub targets: Targets,
    pub saved_id: Option<String>,
    pub schedule_id: Option<String>,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished: Option<OffsetDateTime>,
    /// `running` or `done`.
    pub state: String,
    pub max_rows: u32,
    pub timeout_secs: u32,
    pub progress: Progress,
}

const RUN_COLS: &str = "id, name, query, columns, targets, saved_id, schedule_id, author, created, \
    finished, max_rows, timeout_secs";

fn run_row(r: &SqlRow<'_>) -> rusqlite::Result<Run> {
    let columns: String = r.get(3)?;
    let targets: String = r.get(4)?;
    let finished: Option<i64> = r.get(9)?;
    Ok(Run {
        id: r.get(0)?,
        name: r.get(1)?,
        query: r.get(2)?,
        columns: serde_json::from_str(&columns).unwrap_or_default(),
        targets: serde_json::from_str(&targets).unwrap_or_default(),
        saved_id: r.get(5)?,
        schedule_id: r.get(6)?,
        author: r.get(7)?,
        created: from_secs(r.get(8)?),
        finished: finished.map(from_secs),
        state: if finished.is_some() {
            "done"
        } else {
            "running"
        }
        .into(),
        max_rows: r.get::<_, i64>(10)?.max(0) as u32,
        timeout_secs: r.get::<_, i64>(11)?.max(0) as u32,
        progress: Progress {
            agents: 0,
            pending: 0,
            done: 0,
            failed: 0,
            skipped: 0,
            rows: 0,
        },
    })
}

fn progress(c: &Connection, run_id: &str) -> rusqlite::Result<Progress> {
    c.query_row(
        "SELECT COUNT(*),
            COALESCE(SUM(state IN ('queued', 'sent')), 0),
            COALESCE(SUM(state = 'done'), 0),
            COALESCE(SUM(state IN ('failed', 'expired')), 0),
            COALESCE(SUM(state = 'skipped'), 0),
            COALESCE(SUM(rows), 0)
         FROM hunt_run_agents WHERE run_id = ?1",
        [run_id],
        |r| {
            let n = |i: usize| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
            Ok(Progress {
                agents: n(0)?,
                pending: n(1)?,
                done: n(2)?,
                failed: n(3)?,
                skipped: n(4)?,
                rows: n(5)?,
            })
        },
    )
}

pub fn run_get(c: &Connection, id: &str) -> rusqlite::Result<Option<Run>> {
    let run = c
        .query_row(
            &format!("SELECT {RUN_COLS} FROM hunt_runs WHERE id = ?1"),
            [id],
            run_row,
        )
        .optional()?;
    run.map(|mut r| {
        r.progress = progress(c, &r.id)?;
        Ok(r)
    })
    .transpose()
}

/// Runs, newest first, of one schedule or all.
pub fn run_list(
    c: &Connection,
    schedule: Option<&str>,
    limit: usize,
) -> rusqlite::Result<Vec<Run>> {
    let mut st = c.prepare(&format!(
        "SELECT {RUN_COLS} FROM hunt_runs WHERE ?1 IS NULL OR schedule_id = ?1
         ORDER BY created DESC, id DESC LIMIT ?2"
    ))?;
    let runs = st
        .query_map(params![schedule, limit as i64], run_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    runs.into_iter()
        .map(|mut r| {
            r.progress = progress(c, &r.id)?;
            Ok(r)
        })
        .collect()
}

pub fn open_runs(c: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare("SELECT id FROM hunt_runs WHERE finished IS NULL ORDER BY created")?;
    st.query_map([], |r| r.get(0))?.collect()
}

#[allow(clippy::too_many_arguments)]
pub fn run_insert(
    c: &Connection,
    id: &str,
    name: &str,
    query: &str,
    columns: &[&str],
    targets: &Targets,
    saved_id: Option<&str>,
    schedule_id: Option<&str>,
    author: &str,
    max_rows: u32,
    timeout_secs: u32,
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    c.execute(
        &format!(
            "INSERT INTO hunt_runs ({RUN_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11)"
        ),
        params![
            id,
            name,
            query,
            json!(columns).to_string(),
            json!(targets).to_string(),
            saved_id,
            schedule_id,
            author,
            secs(now),
            i64::from(max_rows),
            i64::from(timeout_secs)
        ],
    )?;
    Ok(())
}

pub fn run_delete(c: &Connection, id: &str) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM hunt_runs WHERE id = ?1", [id])? > 0)
}

#[allow(clippy::too_many_arguments)]
pub fn agent_insert(
    c: &Connection,
    run_id: &str,
    agent_id: &str,
    hostname: &str,
    command_id: Option<&str>,
    state: &str,
    error: Option<&str>,
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    let finished = (!PENDING.contains(&state)).then(|| secs(now));
    c.execute(
        "INSERT INTO hunt_run_agents (run_id, agent_id, hostname, command_id, state, error, finished)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![run_id, agent_id, hostname, command_id, state, error, finished],
    )?;
    Ok(())
}

fn agent_row(r: &SqlRow<'_>) -> rusqlite::Result<RunAgent> {
    let opt = |v: Option<i64>| v.map(|x| x.max(0) as u64);
    Ok(RunAgent {
        agent_id: r.get(0)?,
        hostname: r.get(1)?,
        command_id: r.get(2)?,
        state: r.get(3)?,
        rows: r.get::<_, i64>(4)?.max(0) as u64,
        truncated: r.get(5)?,
        timed_out: r.get(6)?,
        scanned: opt(r.get(7)?),
        elapsed_ms: opt(r.get(8)?),
        error: r.get(9)?,
        finished: r.get::<_, Option<i64>>(10)?.map(from_secs),
    })
}

pub fn run_agents(c: &Connection, run_id: &str) -> rusqlite::Result<Vec<RunAgent>> {
    let mut st = c.prepare(
        "SELECT agent_id, hostname, command_id, state, rows, truncated, timed_out, scanned,
            elapsed_ms, error, finished
         FROM hunt_run_agents WHERE run_id = ?1 ORDER BY hostname COLLATE NOCASE, agent_id",
    )?;
    st.query_map([run_id], agent_row)?.collect()
}

/// What an agent's finished command said.
pub struct AgentResult {
    pub state: &'static str,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
    pub timed_out: bool,
    pub scanned: Option<u64>,
    pub elapsed_ms: Option<u64>,
    pub error: Option<String>,
}

/// Records a pending agent's result with its rows. Returns false when
/// another caller already recorded it, so rows are stored once.
pub fn agent_finish(
    c: &mut Connection,
    run_id: &str,
    agent_id: &str,
    res: &AgentResult,
    now: OffsetDateTime,
) -> rusqlite::Result<bool> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE hunt_run_agents SET state = ?3, rows = ?4, truncated = ?5, timed_out = ?6,
            scanned = ?7, elapsed_ms = ?8, error = ?9, finished = ?10
         WHERE run_id = ?1 AND agent_id = ?2 AND state IN ('queued', 'sent')",
        params![
            run_id,
            agent_id,
            res.state,
            res.rows.len() as i64,
            res.truncated,
            res.timed_out,
            res.scanned.map(|v| v as i64),
            res.elapsed_ms.map(|v| v as i64),
            res.error,
            secs(now)
        ],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    {
        let mut st =
            tx.prepare("INSERT INTO hunt_rows (run_id, agent_id, n, row) VALUES (?1, ?2, ?3, ?4)")?;
        for (n, row) in res.rows.iter().enumerate() {
            st.execute(params![
                run_id,
                agent_id,
                n as i64,
                serde_json::to_string(row).unwrap_or_else(|_| "[]".into())
            ])?;
        }
    }
    tx.commit()?;
    Ok(true)
}

pub fn agent_mark(
    c: &Connection,
    run_id: &str,
    agent_id: &str,
    state: &str,
) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE hunt_run_agents SET state = ?3
         WHERE run_id = ?1 AND agent_id = ?2 AND state IN ('queued', 'sent')",
        params![run_id, agent_id, state],
    )?;
    Ok(())
}

/// Ends a run whose agents have all answered. True for the one caller that
/// ended it, which then does the run's follow-up work (diffs) exactly once.
pub fn run_finish(c: &Connection, run_id: &str, now: OffsetDateTime) -> rusqlite::Result<bool> {
    Ok(c.execute(
        "UPDATE hunt_runs SET finished = ?2 WHERE id = ?1 AND finished IS NULL
         AND NOT EXISTS (SELECT 1 FROM hunt_run_agents
                         WHERE run_id = ?1 AND state IN ('queued', 'sent'))",
        params![run_id, secs(now)],
    )? > 0)
}

/// Rows of a run, each with its agent and host, in agent then row order.
pub fn rows(
    c: &Connection,
    run_id: &str,
    agent: Option<&str>,
) -> rusqlite::Result<Vec<(String, String, Vec<Value>)>> {
    let mut st = c.prepare(
        "SELECT r.agent_id, a.hostname, r.row FROM hunt_rows r
         JOIN hunt_run_agents a ON a.run_id = r.run_id AND a.agent_id = r.agent_id
         WHERE r.run_id = ?1 AND (?2 IS NULL OR r.agent_id = ?2)
         ORDER BY a.hostname COLLATE NOCASE, r.agent_id, r.n",
    )?;
    st.query_map(params![run_id, agent], |r| {
        let text: String = r.get(2)?;
        Ok((
            r.get(0)?,
            r.get(1)?,
            serde_json::from_str(&text).unwrap_or_default(),
        ))
    })?
    .collect()
}

/// The previous finished run of a schedule with the same query in which the
/// agent answered in full: the baseline a diff compares with.
pub fn baseline_run(
    c: &Connection,
    schedule_id: &str,
    before_run: &str,
    query: &str,
    agent_id: &str,
) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT r.id FROM hunt_runs r JOIN hunt_run_agents a ON a.run_id = r.id
         WHERE r.schedule_id = ?1 AND r.id != ?2 AND r.query = ?3 AND r.finished IS NOT NULL
           AND r.created <= (SELECT created FROM hunt_runs WHERE id = ?2)
           AND a.agent_id = ?4 AND a.state = 'done' AND a.truncated = 0 AND a.timed_out = 0
         ORDER BY r.created DESC, r.id DESC LIMIT 1",
        params![schedule_id, before_run, query, agent_id],
        |r| r.get(0),
    )
    .optional()
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Schedule {
    pub id: String,
    pub name: String,
    pub query: String,
    pub saved_id: Option<String>,
    pub targets: Targets,
    pub interval_minutes: u32,
    pub diff: bool,
    pub alert: bool,
    pub severity: String,
    pub enabled: bool,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub next_due: OffsetDateTime,
    /// The latest run, if any.
    pub last_run: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_run_time: Option<OffsetDateTime>,
    /// Rows added in the last 7 days.
    pub added_7d: u64,
}

const SCHED_COLS: &str = "s.id, s.name, s.query, s.saved_id, s.targets, s.interval_secs, s.diff, \
    s.alert, s.severity, s.enabled, s.author, s.created, s.next_due";

fn sched_row(r: &SqlRow<'_>) -> rusqlite::Result<Schedule> {
    let targets: String = r.get(4)?;
    Ok(Schedule {
        id: r.get(0)?,
        name: r.get(1)?,
        query: r.get(2)?,
        saved_id: r.get(3)?,
        targets: serde_json::from_str(&targets).unwrap_or_default(),
        interval_minutes: (r.get::<_, i64>(5)? / 60).max(0) as u32,
        diff: r.get(6)?,
        alert: r.get(7)?,
        severity: r.get(8)?,
        enabled: r.get(9)?,
        author: r.get(10)?,
        created: from_secs(r.get(11)?),
        next_due: from_secs(r.get(12)?),
        last_run: r.get(13)?,
        last_run_time: r.get::<_, Option<i64>>(14)?.map(from_secs),
        added_7d: r.get::<_, i64>(15)?.max(0) as u64,
    })
}

fn sched_select(filter: &str) -> String {
    format!(
        "SELECT {SCHED_COLS},
            (SELECT id FROM hunt_runs WHERE schedule_id = s.id ORDER BY created DESC, id DESC LIMIT 1),
            (SELECT created FROM hunt_runs WHERE schedule_id = s.id ORDER BY created DESC, id DESC LIMIT 1),
            (SELECT COUNT(*) FROM hunt_diffs d WHERE d.schedule_id = s.id AND d.change = 'added'
                AND d.time >= ?1)
         FROM hunt_schedules s {filter}"
    )
}

pub fn schedule_list(c: &Connection, now: OffsetDateTime) -> rusqlite::Result<Vec<Schedule>> {
    let mut st = c.prepare(&sched_select("ORDER BY s.name COLLATE NOCASE, s.id"))?;
    st.query_map([secs(now) - 7 * 86400], sched_row)?.collect()
}

pub fn schedule_get(
    c: &Connection,
    id: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<Option<Schedule>> {
    c.query_row(
        &sched_select("WHERE s.id = ?2"),
        params![secs(now) - 7 * 86400, id],
        sched_row,
    )
    .optional()
}

pub fn schedule_put(c: &Connection, s: &Schedule) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO hunt_schedules (id, name, query, saved_id, targets, interval_secs, diff, alert,
            severity, enabled, author, created, next_due)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET name = ?2, targets = ?5, interval_secs = ?6, diff = ?7,
            alert = ?8, severity = ?9, enabled = ?10, next_due = ?13",
        params![
            s.id,
            s.name,
            s.query,
            s.saved_id,
            json!(s.targets).to_string(),
            i64::from(s.interval_minutes) * 60,
            s.diff,
            s.alert,
            s.severity,
            s.enabled,
            s.author,
            secs(s.created),
            secs(s.next_due)
        ],
    )?;
    Ok(())
}

pub fn schedule_delete(c: &Connection, id: &str) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM hunt_schedules WHERE id = ?1", [id])? > 0)
}

/// Enabled schedules that are due and have no run still going.
pub fn due_schedules(c: &Connection, now: OffsetDateTime) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare(
        "SELECT id FROM hunt_schedules s WHERE enabled = 1 AND next_due <= ?1
         AND NOT EXISTS (SELECT 1 FROM hunt_runs r WHERE r.schedule_id = s.id AND r.finished IS NULL)
         ORDER BY next_due",
    )?;
    st.query_map([secs(now)], |r| r.get(0))?.collect()
}

pub fn schedule_advance(
    c: &Connection,
    id: &str,
    next_due: OffsetDateTime,
) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE hunt_schedules SET next_due = ?2 WHERE id = ?1",
        params![id, secs(next_due)],
    )?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diff {
    pub id: i64,
    pub schedule_id: String,
    pub schedule: String,
    pub run_id: String,
    pub agent_id: String,
    pub hostname: String,
    /// `added` or `removed`.
    pub change: String,
    /// The row as an object keyed by column.
    pub row: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub alert_id: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn diff_insert(
    c: &Connection,
    schedule_id: &str,
    run_id: &str,
    agent_id: &str,
    hostname: &str,
    change: &str,
    row: &serde_json::Value,
    alert_id: Option<&str>,
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO hunt_diffs (schedule_id, run_id, agent_id, hostname, change, row, time, alert_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            schedule_id,
            run_id,
            agent_id,
            hostname,
            change,
            row.to_string(),
            secs(now),
            alert_id
        ],
    )?;
    Ok(())
}

pub fn diffs(c: &Connection, schedule: Option<&str>, limit: usize) -> rusqlite::Result<Vec<Diff>> {
    let mut st = c.prepare(
        "SELECT d.id, d.schedule_id, s.name, d.run_id, d.agent_id, d.hostname, d.change, d.row,
            d.time, d.alert_id
         FROM hunt_diffs d JOIN hunt_schedules s ON s.id = d.schedule_id
         WHERE ?1 IS NULL OR d.schedule_id = ?1
         ORDER BY d.time DESC, d.id DESC LIMIT ?2",
    )?;
    st.query_map(params![schedule, limit as i64], |r| {
        let row: String = r.get(7)?;
        Ok(Diff {
            id: r.get(0)?,
            schedule_id: r.get(1)?,
            schedule: r.get(2)?,
            run_id: r.get(3)?,
            agent_id: r.get(4)?,
            hostname: r.get(5)?,
            change: r.get(6)?,
            row: serde_json::from_str(&row).unwrap_or_default(),
            time: from_secs(r.get(8)?),
            alert_id: r.get(9)?,
        })
    })?
    .collect()
}

pub fn tags_all(c: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let mut st = c.prepare("SELECT agent_id, tag FROM hunt_tags ORDER BY agent_id, tag")?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
}

pub fn tags_set(c: &mut Connection, agent_id: &str, tags: &[String]) -> rusqlite::Result<()> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM hunt_tags WHERE agent_id = ?1", [agent_id])?;
    for t in tags {
        tx.execute(
            "INSERT OR IGNORE INTO hunt_tags (agent_id, tag) VALUES (?1, ?2)",
            params![agent_id, t],
        )?;
    }
    tx.commit()
}

pub fn agents_with_tags(c: &Connection, tags: &[String]) -> rusqlite::Result<Vec<String>> {
    let mut out = Vec::new();
    let mut st = c.prepare("SELECT DISTINCT agent_id FROM hunt_tags WHERE tag = ?1")?;
    for t in tags {
        for a in st.query_map([t], |r| r.get::<_, String>(0))? {
            out.push(a?);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Removes runs (with their rows) and diffs older than the retention.
pub fn prune(
    c: &Connection,
    runs_before: OffsetDateTime,
    diffs_before: OffsetDateTime,
) -> rusqlite::Result<usize> {
    let n = c.execute(
        "DELETE FROM hunt_runs WHERE created < ?1 AND finished IS NOT NULL",
        [secs(runs_before)],
    )?;
    c.execute(
        "DELETE FROM hunt_diffs WHERE time < ?1",
        [secs(diffs_before)],
    )?;
    Ok(n)
}
