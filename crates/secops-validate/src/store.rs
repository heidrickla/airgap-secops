//! The `val_` tables: runs, their checks, schedules, and the red-team runs
//! already imported. Times are UTC nanoseconds.

use crate::{Check, CheckState, Result, RunDetail, RunSummary, ValidateError};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS val_runs (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            agent_id TEXT,
            host TEXT,
            author TEXT NOT NULL,
            schedule_id TEXT,
            window_secs INTEGER NOT NULL,
            created INTEGER NOT NULL,
            state TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS val_runs_created ON val_runs (created);
         CREATE TABLE IF NOT EXISTS val_checks (
            id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES val_runs (id) ON DELETE CASCADE,
            seq INTEGER NOT NULL,
            kind TEXT NOT NULL,
            test_id TEXT,
            label TEXT NOT NULL,
            techniques TEXT NOT NULL,
            expected_rules TEXT NOT NULL,
            optional_rules TEXT NOT NULL,
            hosts TEXT NOT NULL,
            ips TEXT NOT NULL,
            marker TEXT,
            command_id TEXT,
            started INTEGER,
            finished INTEGER,
            state TEXT NOT NULL,
            seen TEXT NOT NULL DEFAULT '[]',
            missing TEXT NOT NULL DEFAULT '[]',
            extras TEXT NOT NULL DEFAULT '[]',
            events TEXT NOT NULL DEFAULT '[]',
            detail TEXT NOT NULL DEFAULT '',
            evaluated INTEGER,
            source TEXT NOT NULL DEFAULT 'null');
         CREATE INDEX IF NOT EXISTS val_checks_run ON val_checks (run_id, seq);
         CREATE INDEX IF NOT EXISTS val_checks_state ON val_checks (state);
         CREATE INDEX IF NOT EXISTS val_checks_test ON val_checks (test_id, finished);
         CREATE TABLE IF NOT EXISTS val_schedules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            tests TEXT NOT NULL,
            every_hours INTEGER NOT NULL,
            window_secs INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            author TEXT NOT NULL,
            created INTEGER NOT NULL,
            last_run INTEGER,
            next_run INTEGER);
         CREATE TABLE IF NOT EXISTS val_redteam_seen (
            engagement TEXT NOT NULL,
            run_id TEXT NOT NULL,
            imported INTEGER NOT NULL,
            PRIMARY KEY (engagement, run_id));",
    )?;
    Ok(())
}

pub(crate) fn ns(t: OffsetDateTime) -> i64 {
    t.unix_timestamp_nanos() as i64
}

pub(crate) fn from_ns(n: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(n)).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn js<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".into())
}

fn parse<T: for<'de> Deserialize<'de>>(s: &str, what: &str) -> rusqlite::Result<T> {
    serde_json::from_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(ValidateError::Data(format!("{what}: {e}"))),
        )
    })
}

/// A run to create.
#[derive(Debug, Clone)]
pub struct NewRun {
    pub kind: String,
    pub name: String,
    pub agent_id: Option<String>,
    pub host: Option<String>,
    pub author: String,
    pub schedule_id: Option<String>,
    pub window_secs: i64,
}

pub fn create_run(conn: &Connection, run: &NewRun, now: OffsetDateTime) -> Result<String> {
    let id = uuid::Uuid::now_v7().to_string();
    conn.execute(
        "INSERT INTO val_runs (id, kind, name, agent_id, host, author, schedule_id, window_secs,
            created, state) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'running')",
        params![
            id,
            run.kind,
            run.name,
            run.agent_id,
            run.host,
            run.author,
            run.schedule_id,
            run.window_secs,
            ns(now)
        ],
    )?;
    Ok(id)
}

const CHECK_COLS: &str = "id, run_id, seq, kind, test_id, label, techniques, expected_rules, \
    optional_rules, hosts, ips, marker, command_id, started, finished, state, seen, missing, \
    extras, events, detail, evaluated, source";

fn check_row(r: &Row<'_>) -> rusqlite::Result<Check> {
    let state: String = r.get(15)?;
    Ok(Check {
        id: r.get(0)?,
        run_id: r.get(1)?,
        seq: r.get(2)?,
        kind: r.get(3)?,
        test_id: r.get(4)?,
        label: r.get(5)?,
        techniques: parse(&r.get::<_, String>(6)?, "techniques")?,
        expected_rules: parse(&r.get::<_, String>(7)?, "expected_rules")?,
        optional_rules: parse(&r.get::<_, String>(8)?, "optional_rules")?,
        hosts: parse(&r.get::<_, String>(9)?, "hosts")?,
        ips: parse(&r.get::<_, String>(10)?, "ips")?,
        marker: r.get(11)?,
        command_id: r.get(12)?,
        started: r.get::<_, Option<i64>>(13)?.map(from_ns),
        finished: r.get::<_, Option<i64>>(14)?.map(from_ns),
        state: CheckState::parse(&state).unwrap_or(CheckState::Failed),
        seen: parse(&r.get::<_, String>(16)?, "seen")?,
        missing: parse(&r.get::<_, String>(17)?, "missing")?,
        extras: parse(&r.get::<_, String>(18)?, "extras")?,
        events: parse(&r.get::<_, String>(19)?, "events")?,
        detail: r.get(20)?,
        evaluated: r.get::<_, Option<i64>>(21)?.map(from_ns),
        source: parse(&r.get::<_, String>(22)?, "source")?,
    })
}

/// Stores a new check (its `id` is set here when empty) and returns its id.
pub fn insert_check(conn: &Connection, check: &Check) -> Result<String> {
    let id = if check.id.is_empty() {
        uuid::Uuid::now_v7().to_string()
    } else {
        check.id.clone()
    };
    conn.execute(
        &format!(
            "INSERT INTO val_checks ({CHECK_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)"
        ),
        params![
            id,
            check.run_id,
            check.seq,
            check.kind,
            check.test_id,
            check.label,
            js(&check.techniques),
            js(&check.expected_rules),
            js(&check.optional_rules),
            js(&check.hosts),
            js(&check.ips),
            check.marker,
            check.command_id,
            check.started.map(ns),
            check.finished.map(ns),
            check.state.as_str(),
            js(&check.seen),
            js(&check.missing),
            js(&check.extras),
            js(&check.events),
            check.detail,
            check.evaluated.map(ns),
            js(&check.source),
        ],
    )?;
    Ok(id)
}

/// Writes back what changes as a check moves on.
pub fn save_check(conn: &Connection, c: &Check) -> Result<()> {
    conn.execute(
        "UPDATE val_checks SET command_id = ?2, started = ?3, finished = ?4, state = ?5,
            seen = ?6, missing = ?7, extras = ?8, events = ?9, detail = ?10, evaluated = ?11,
            source = ?12 WHERE id = ?1",
        params![
            c.id,
            c.command_id,
            c.started.map(ns),
            c.finished.map(ns),
            c.state.as_str(),
            js(&c.seen),
            js(&c.missing),
            js(&c.extras),
            js(&c.events),
            c.detail,
            c.evaluated.map(ns),
            js(&c.source),
        ],
    )?;
    Ok(())
}

fn checks_where(
    conn: &Connection,
    clause: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Check>> {
    let mut st = conn.prepare(&format!(
        "SELECT {CHECK_COLS} FROM val_checks WHERE {clause}"
    ))?;
    let rows = st.query_map(args, check_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn get_check(conn: &Connection, id: &str) -> Result<Check> {
    checks_where(conn, "id = ?1", &[&id])?
        .pop()
        .ok_or_else(|| ValidateError::NotFound(format!("check {id}")))
}

/// Checks not yet final, oldest first.
pub fn open_checks(conn: &Connection) -> Result<Vec<Check>> {
    checks_where(
        conn,
        "state IN ('queued', 'running', 'waiting') ORDER BY run_id, seq",
        &[],
    )
}

/// Final checks that ran, newest first, at most `limit`: what coverage is
/// computed from.
pub fn final_checks(conn: &Connection, limit: usize) -> Result<Vec<Check>> {
    checks_where(
        conn,
        &format!(
            "state NOT IN ('queued', 'running', 'waiting', 'failed', 'skipped')
             ORDER BY finished DESC LIMIT {limit}"
        ),
        &[],
    )
}

/// The last judged check of the same test on the same agent in an earlier
/// run: what a regression is measured against. Failed and skipped checks say
/// nothing about the detection, so they are passed over.
pub fn previous_check(
    conn: &Connection,
    test_id: &str,
    agent_id: &str,
    before: &Check,
) -> Result<Option<Check>> {
    let finished = before.finished.map(ns).unwrap_or(i64::MAX);
    let cols = CHECK_COLS
        .split(", ")
        .map(|c| format!("c.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut st = conn.prepare(&format!(
        "SELECT {cols} FROM val_checks c JOIN val_runs r ON r.id = c.run_id
         WHERE c.test_id = ?1 AND r.agent_id = ?2 AND c.run_id <> ?3 AND c.finished < ?4
           AND c.state IN ('detected', 'partial', 'missed', 'no_rule')
         ORDER BY c.finished DESC LIMIT 1"
    ))?;
    Ok(st
        .query_row(
            params![test_id, agent_id, before.run_id, finished],
            check_row,
        )
        .optional()?)
}

const RUN_COLS: &str =
    "id, kind, name, agent_id, host, author, schedule_id, window_secs, created, state";

fn run_row(r: &Row<'_>) -> rusqlite::Result<RunSummary> {
    Ok(RunSummary {
        id: r.get(0)?,
        kind: r.get(1)?,
        name: r.get(2)?,
        agent_id: r.get(3)?,
        host: r.get(4)?,
        author: r.get(5)?,
        schedule_id: r.get(6)?,
        window_secs: r.get(7)?,
        created: from_ns(r.get(8)?),
        state: r.get(9)?,
        counts: BTreeMap::new(),
    })
}

fn counts(conn: &Connection, run_id: &str) -> Result<BTreeMap<String, usize>> {
    let mut st =
        conn.prepare("SELECT state, count(*) FROM val_checks WHERE run_id = ?1 GROUP BY state")?;
    let rows = st.query_map([run_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    let mut out = BTreeMap::new();
    for r in rows {
        let (s, n) = r?;
        out.insert(s, usize::try_from(n).unwrap_or(0));
    }
    Ok(out)
}

/// Runs, newest first.
pub fn list_runs(conn: &Connection, limit: usize) -> Result<Vec<RunSummary>> {
    let mut st = conn.prepare(&format!(
        "SELECT {RUN_COLS} FROM val_runs ORDER BY created DESC, id DESC LIMIT ?1"
    ))?;
    let mut runs = st
        .query_map([i64::try_from(limit).unwrap_or(i64::MAX)], run_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for r in &mut runs {
        r.counts = counts(conn, &r.id)?;
    }
    Ok(runs)
}

pub fn run_detail(conn: &Connection, id: &str) -> Result<RunDetail> {
    let mut run = conn
        .query_row(
            &format!("SELECT {RUN_COLS} FROM val_runs WHERE id = ?1"),
            [id],
            run_row,
        )
        .optional()?
        .ok_or_else(|| ValidateError::NotFound(format!("validation run {id}")))?;
    run.counts = counts(conn, id)?;
    let checks = checks_where(conn, "run_id = ?1 ORDER BY seq", &[&id])?;
    Ok(RunDetail { run, checks })
}

/// Marks runs whose checks are all final as done.
pub fn finish_runs(conn: &Connection) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE val_runs SET state = 'done' WHERE state = 'running' AND NOT EXISTS (
            SELECT 1 FROM val_checks c WHERE c.run_id = val_runs.id
              AND c.state IN ('queued', 'running', 'waiting'))",
        [],
    )?)
}

/// Records a red-team run as imported; false when it already was.
pub fn mark_imported(
    conn: &Connection,
    engagement: &str,
    run_id: &str,
    now: OffsetDateTime,
) -> Result<bool> {
    Ok(conn.execute(
        "INSERT OR IGNORE INTO val_redteam_seen (engagement, run_id, imported) VALUES (?1, ?2, ?3)",
        params![engagement, run_id, ns(now)],
    )? == 1)
}

// --- schedules ----------------------------------------------------------------

/// A repeating run of a test set on one agent. Off until an admin enables it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Schedule {
    pub id: String,
    pub name: String,
    pub agent_id: String,
    pub tests: Vec<String>,
    pub every_hours: i64,
    pub window_secs: i64,
    pub enabled: bool,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_run: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_run: Option<OffsetDateTime>,
}

/// What `POST` and `PATCH` take; absent fields keep their value on a patch.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ScheduleInput {
    pub name: Option<String>,
    pub agent_id: Option<String>,
    /// Test ids, or a set id from the library (`persistence`, `all`).
    pub tests: Option<Vec<String>>,
    pub set: Option<String>,
    pub every_hours: Option<i64>,
    pub window_minutes: Option<i64>,
    pub enabled: Option<bool>,
}

/// Test ids from a list or a set, each checked against the library.
pub fn resolve_tests(tests: Option<&[String]>, set: Option<&str>) -> Result<Vec<String>> {
    let ids: Vec<String> = match (tests, set) {
        (Some(t), _) if !t.is_empty() => t.to_vec(),
        (_, Some(s)) if !s.is_empty() => secops_emulate::set(s)
            .ok_or_else(|| ValidateError::Invalid(format!("{s:?} is not a test set")))?
            .into_iter()
            .map(str::to_owned)
            .collect(),
        _ => {
            return Err(ValidateError::Invalid(
                "choose at least one test or a test set".into(),
            ));
        }
    };
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        if secops_emulate::get(&id).is_none() {
            return Err(ValidateError::Invalid(format!(
                "{id:?} is not a test in the library"
            )));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Minutes an emulation run waits for alerts after each test.
pub fn window_secs(minutes: Option<i64>) -> Result<i64> {
    let m = minutes.unwrap_or(10);
    if !(1..=120).contains(&m) {
        return Err(ValidateError::Invalid(
            "the window is 1 to 120 minutes".into(),
        ));
    }
    Ok(m * 60)
}

const SCHED_COLS: &str = "id, name, agent_id, tests, every_hours, window_secs, enabled, author, \
    created, last_run, next_run";

fn sched_row(r: &Row<'_>) -> rusqlite::Result<Schedule> {
    Ok(Schedule {
        id: r.get(0)?,
        name: r.get(1)?,
        agent_id: r.get(2)?,
        tests: parse(&r.get::<_, String>(3)?, "tests")?,
        every_hours: r.get(4)?,
        window_secs: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        author: r.get(7)?,
        created: from_ns(r.get(8)?),
        last_run: r.get::<_, Option<i64>>(9)?.map(from_ns),
        next_run: r.get::<_, Option<i64>>(10)?.map(from_ns),
    })
}

pub fn list_schedules(conn: &Connection) -> Result<Vec<Schedule>> {
    let mut st = conn.prepare(&format!(
        "SELECT {SCHED_COLS} FROM val_schedules ORDER BY name"
    ))?;
    Ok(st
        .query_map([], sched_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn get_schedule(conn: &Connection, id: &str) -> Result<Schedule> {
    conn.query_row(
        &format!("SELECT {SCHED_COLS} FROM val_schedules WHERE id = ?1"),
        [id],
        sched_row,
    )
    .optional()?
    .ok_or_else(|| ValidateError::NotFound(format!("schedule {id}")))
}

fn check_every(h: i64) -> Result<i64> {
    if (1..=720).contains(&h) {
        Ok(h)
    } else {
        Err(ValidateError::Invalid(
            "a schedule repeats every 1 to 720 hours".into(),
        ))
    }
}

fn check_name(n: &str) -> Result<String> {
    let n = n.trim();
    if n.is_empty() || n.len() > 100 {
        return Err(ValidateError::Invalid(
            "a schedule needs a name of up to 100 characters".into(),
        ));
    }
    Ok(n.to_owned())
}

/// Creates a schedule. It stays off unless `enabled` is given as true; an
/// enabled schedule runs first at the next scheduler pass.
pub fn create_schedule(
    conn: &Connection,
    input: &ScheduleInput,
    author: &str,
    now: OffsetDateTime,
) -> Result<Schedule> {
    let name = check_name(input.name.as_deref().unwrap_or(""))?;
    let agent = input
        .agent_id
        .clone()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| ValidateError::Invalid("a schedule needs an agent".into()))?;
    let tests = resolve_tests(input.tests.as_deref(), input.set.as_deref())?;
    let every = check_every(input.every_hours.unwrap_or(24))?;
    let window = window_secs(input.window_minutes)?;
    let enabled = input.enabled.unwrap_or(false);
    let id = uuid::Uuid::now_v7().to_string();
    conn.execute(
        &format!("INSERT INTO val_schedules ({SCHED_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)"),
        params![
            id,
            name,
            agent,
            js(&tests),
            every,
            window,
            i64::from(enabled),
            author,
            ns(now),
            enabled.then(|| ns(now))
        ],
    )?;
    get_schedule(conn, &id)
}

pub fn update_schedule(
    conn: &Connection,
    id: &str,
    input: &ScheduleInput,
    now: OffsetDateTime,
) -> Result<Schedule> {
    let mut s = get_schedule(conn, id)?;
    if let Some(n) = &input.name {
        s.name = check_name(n)?;
    }
    if let Some(a) = input.agent_id.as_ref().filter(|a| !a.is_empty()) {
        s.agent_id = a.clone();
    }
    if input.tests.is_some() || input.set.is_some() {
        s.tests = resolve_tests(input.tests.as_deref(), input.set.as_deref())?;
    }
    if let Some(h) = input.every_hours {
        s.every_hours = check_every(h)?;
    }
    if input.window_minutes.is_some() {
        s.window_secs = window_secs(input.window_minutes)?;
    }
    if let Some(e) = input.enabled {
        if e && !s.enabled {
            s.next_run = Some(now);
        }
        if !e {
            s.next_run = None;
        }
        s.enabled = e;
    }
    conn.execute(
        "UPDATE val_schedules SET name = ?2, agent_id = ?3, tests = ?4, every_hours = ?5,
            window_secs = ?6, enabled = ?7, next_run = ?8 WHERE id = ?1",
        params![
            id,
            s.name,
            s.agent_id,
            js(&s.tests),
            s.every_hours,
            s.window_secs,
            i64::from(s.enabled),
            s.next_run.map(ns)
        ],
    )?;
    get_schedule(conn, id)
}

pub fn delete_schedule(conn: &Connection, id: &str) -> Result<()> {
    if conn.execute("DELETE FROM val_schedules WHERE id = ?1", [id])? == 0 {
        return Err(ValidateError::NotFound(format!("schedule {id}")));
    }
    Ok(())
}

/// Enabled schedules whose next run is due.
pub fn due_schedules(conn: &Connection, now: OffsetDateTime) -> Result<Vec<Schedule>> {
    let mut st = conn.prepare(&format!(
        "SELECT {SCHED_COLS} FROM val_schedules WHERE enabled = 1 AND next_run IS NOT NULL
           AND next_run <= ?1 ORDER BY next_run"
    ))?;
    Ok(st
        .query_map([ns(now)], sched_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Records that a schedule ran and when it runs next.
pub fn mark_ran(conn: &Connection, s: &Schedule, now: OffsetDateTime) -> Result<()> {
    conn.execute(
        "UPDATE val_schedules SET last_run = ?2, next_run = ?3 WHERE id = ?1",
        params![s.id, ns(now), ns(now + Duration::hours(s.every_hours))],
    )?;
    Ok(())
}

/// The raw source column, for callers that keep their own data there.
pub fn set_source(conn: &Connection, check_id: &str, source: &Value) -> Result<()> {
    conn.execute(
        "UPDATE val_checks SET source = ?2 WHERE id = ?1",
        params![check_id, js(source)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        init(&c).unwrap();
        init(&c).unwrap();
        c
    }

    fn run(c: &Connection, agent: &str, at: OffsetDateTime) -> String {
        create_run(
            c,
            &NewRun {
                kind: "emulation".into(),
                name: "persistence".into(),
                agent_id: Some(agent.into()),
                host: Some("lab1".into()),
                author: "admin".into(),
                schedule_id: None,
                window_secs: 600,
            },
            at,
        )
        .unwrap()
    }

    fn check(run_id: &str, seq: i64, state: CheckState, finished: OffsetDateTime) -> Check {
        Check {
            id: String::new(),
            run_id: run_id.into(),
            seq,
            kind: "emulation".into(),
            test_id: Some("cron-file".into()),
            label: "Cron".into(),
            techniques: vec!["T1053.003".into()],
            expected_rules: vec!["cron-or-timer-created".into()],
            optional_rules: vec![],
            hosts: vec!["lab1".into()],
            ips: vec![],
            marker: Some("abc123".into()),
            command_id: None,
            started: Some(finished - Duration::seconds(2)),
            finished: Some(finished),
            state,
            seen: vec![],
            missing: vec![],
            extras: vec![],
            events: vec![],
            detail: String::new(),
            evaluated: None,
            source: Value::Null,
        }
    }

    #[test]
    fn runs_and_checks_round_trip_and_finish() {
        let c = db();
        let r = run(&c, "ag1", T0);
        let mut ch = check(&r, 0, CheckState::Queued, T0);
        ch.started = None;
        ch.finished = None;
        ch.id = insert_check(&c, &ch).unwrap();
        assert_eq!(open_checks(&c).unwrap().len(), 1);
        assert_eq!(finish_runs(&c).unwrap(), 0);
        ch.state = CheckState::Detected;
        ch.started = Some(T0);
        ch.finished = Some(T0 + Duration::milliseconds(1500));
        ch.seen = vec![crate::AlertRef {
            alert_id: "a".into(),
            rule_id: "cron-or-timer-created".into(),
            title: "t".into(),
            time: T0,
        }];
        save_check(&c, &ch).unwrap();
        assert_eq!(
            get_check(&c, &ch.id).unwrap(),
            ch,
            "times keep their fractions"
        );
        assert_eq!(finish_runs(&c).unwrap(), 1);
        let d = run_detail(&c, &r).unwrap();
        assert_eq!(d.run.state, "done");
        assert_eq!(d.run.counts["detected"], 1);
        assert_eq!(list_runs(&c, 10).unwrap().len(), 1);
        assert!(matches!(
            run_detail(&c, "nope"),
            Err(ValidateError::NotFound(_))
        ));
    }

    #[test]
    fn the_previous_check_is_the_last_judged_one_on_the_same_agent() {
        let c = db();
        let r1 = run(&c, "ag1", T0);
        insert_check(&c, &check(&r1, 0, CheckState::Detected, T0)).unwrap();
        let r2 = run(&c, "ag1", T0 + Duration::hours(1));
        insert_check(
            &c,
            &check(&r2, 0, CheckState::Failed, T0 + Duration::hours(1)),
        )
        .unwrap();
        let other = run(&c, "ag2", T0 + Duration::hours(2));
        insert_check(
            &c,
            &check(&other, 0, CheckState::Missed, T0 + Duration::hours(2)),
        )
        .unwrap();
        let r3 = run(&c, "ag1", T0 + Duration::hours(3));
        let now = check(&r3, 0, CheckState::Missed, T0 + Duration::hours(3));
        let prev = previous_check(&c, "cron-file", "ag1", &now)
            .unwrap()
            .unwrap();
        assert_eq!(
            prev.run_id, r1,
            "failed checks and other agents are passed over"
        );
        let first = check(&r1, 0, CheckState::Missed, T0);
        assert!(
            previous_check(&c, "cron-file", "ag1", &first)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            final_checks(&c, 10).unwrap().len(),
            2,
            "failed checks prove nothing"
        );
    }

    #[test]
    fn schedules_start_off_and_run_when_enabled() {
        let c = db();
        let input = ScheduleInput {
            name: Some("nightly persistence".into()),
            agent_id: Some("ag1".into()),
            set: Some("persistence".into()),
            ..Default::default()
        };
        let s = create_schedule(&c, &input, "admin", T0).unwrap();
        assert!(!s.enabled && s.next_run.is_none());
        assert_eq!(s.tests.len(), 4);
        assert_eq!(s.every_hours, 24);
        assert!(
            due_schedules(&c, T0 + Duration::days(30))
                .unwrap()
                .is_empty()
        );
        let on = ScheduleInput {
            enabled: Some(true),
            ..Default::default()
        };
        let s = update_schedule(&c, &s.id, &on, T0).unwrap();
        assert_eq!(s.next_run, Some(T0));
        let due = due_schedules(&c, T0).unwrap();
        assert_eq!(due.len(), 1);
        mark_ran(&c, &due[0], T0).unwrap();
        assert!(
            due_schedules(&c, T0 + Duration::hours(23))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            due_schedules(&c, T0 + Duration::hours(24)).unwrap().len(),
            1
        );
        let bad = ScheduleInput {
            tests: Some(vec!["format-disk".into()]),
            ..Default::default()
        };
        assert!(update_schedule(&c, &s.id, &bad, T0).is_err());
        let bad = ScheduleInput {
            every_hours: Some(0),
            ..Default::default()
        };
        assert!(update_schedule(&c, &s.id, &bad, T0).is_err());
        delete_schedule(&c, &s.id).unwrap();
        assert!(delete_schedule(&c, &s.id).is_err());
    }

    #[test]
    fn red_team_runs_import_once() {
        let c = db();
        assert!(mark_imported(&c, "Example", "r1", T0).unwrap());
        assert!(!mark_imported(&c, "Example", "r1", T0).unwrap());
        assert!(mark_imported(&c, "Other", "r1", T0).unwrap());
    }

    #[test]
    fn test_lists_resolve_from_ids_or_sets() {
        assert_eq!(
            resolve_tests(Some(&["cron-file".into(), "cron-file".into()]), None).unwrap(),
            vec!["cron-file"]
        );
        assert!(resolve_tests(None, Some("all")).unwrap().len() >= 14);
        assert!(resolve_tests(None, None).is_err());
        assert!(resolve_tests(None, Some("x")).is_err());
        assert_eq!(window_secs(None).unwrap(), 600);
        assert!(window_secs(Some(0)).is_err());
    }
}
