//! Running hunts: a run queues one `hunt` command per target agent on the
//! fleet's command channel, collects each agent's answer from the command
//! result (or its uploaded result file), and, for a scheduled run with diff,
//! compares each agent's rows with its previous run and raises an alert for
//! new ones.

use std::collections::{BTreeMap, BTreeSet};

use secops_core::agent::Action;
use secops_core::{Alert, Entity, EntityKind, Severity};
use secops_hunt::{HuntOutput, Value};
use serde_json::{Value as Json, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::store::{self, AgentResult, Targets};
use crate::app::App;
use crate::web::{ApiError, ApiResult};

/// Runs and their rows are kept this long.
pub const RUN_DAYS: i64 = 30;
/// The diff history is kept this long.
pub const DIFF_DAYS: i64 = 90;
/// Rows one agent may contribute, whatever the hunt asks.
pub const MAX_ROWS: u32 = 10_000;
pub const DEFAULT_TIMEOUT_SECS: u32 = 60;
/// Rows a diff alert lists in its summary.
const ALERT_ROWS: usize = 5;

/// A run to start.
pub struct NewRun<'a> {
    pub name: &'a str,
    pub query: &'a str,
    pub targets: &'a Targets,
    pub saved_id: Option<&'a str>,
    pub schedule_id: Option<&'a str>,
    pub author: &'a str,
    pub max_rows: u32,
    pub timeout_secs: u32,
}

/// The agents a target set names: not revoked, no network sensors, sorted by host.
pub fn resolve(app: &App, t: &Targets, now: OffsetDateTime) -> ApiResult<Vec<(String, String)>> {
    let agents = app.fleet.list_agents(now).map_err(crate::edr::edr_error)?;
    let tagged: BTreeSet<String> = if t.tags.is_empty() {
        BTreeSet::new()
    } else {
        store::agents_with_tags(&app.db(), &t.tags)?
            .into_iter()
            .collect()
    };
    let named: BTreeSet<&str> = t.agents.iter().map(String::as_str).collect();
    let mut out: Vec<(String, String)> = agents
        .into_iter()
        .filter(|a| !a.revoked && !a.sensor)
        .filter(|a| t.all || named.contains(a.id.as_str()) || tagged.contains(&a.id))
        .map(|a| (a.id, a.hostname))
        .collect();
    out.sort_by(|a, b| {
        a.1.to_lowercase()
            .cmp(&b.1.to_lowercase())
            .then(a.0.cmp(&b.0))
    });
    Ok(out)
}

/// Validates the hunt, records the run, and queues it for every target
/// agent whose policy lets it answer. Returns the run id.
pub fn start(app: &App, r: &NewRun<'_>, now: OffsetDateTime) -> ApiResult<String> {
    let q = secops_hunt::parse(r.query).map_err(|e| ApiError {
        at: Some(e.at),
        ..ApiError::bad(e.message)
    })?;
    if r.targets.is_empty() {
        return Err(ApiError::bad(
            "choose the agents to ask: all, some by id, or some by tag",
        ));
    }
    let agents = resolve(app, r.targets, now)?;
    if agents.is_empty() {
        return Err(ApiError::bad("no enrolled agent matches the targets"));
    }
    let max_rows = match r.max_rows {
        0 => MAX_ROWS,
        n => n.min(MAX_ROWS),
    };
    let timeout = match r.timeout_secs {
        0 => DEFAULT_TIMEOUT_SECS,
        n => n.min(600),
    };
    let id = Uuid::now_v7().to_string();
    store::run_insert(
        &app.db(),
        &id,
        r.name,
        r.query,
        &q.columns,
        r.targets,
        r.saved_id,
        r.schedule_id,
        r.author,
        max_rows,
        timeout,
        now,
    )?;
    let content = q.wants_content();
    for (agent_id, host) in agents {
        // The fleet has its own connection: never hold ours while calling it.
        let (state, command, error) = match app.fleet.effective_policy(&agent_id) {
            Ok((p, _)) if !p.hunt.enabled => (
                "skipped",
                None,
                Some("hunts are off in this agent's policy".to_owned()),
            ),
            Ok((p, _)) if content && !p.hunt.shell_history_content => (
                "skipped",
                None,
                Some("this agent's policy does not allow shell history content".to_owned()),
            ),
            Ok(_) => {
                let action = Action::Hunt {
                    query: r.query.to_owned(),
                    max_rows,
                    timeout_secs: timeout,
                };
                match app.fleet.queue(&agent_id, action, r.author, None, now) {
                    Ok(c) => ("queued", Some(c.id), None),
                    Err(e) => ("failed", None, Some(e.to_string())),
                }
            }
            Err(e) => ("failed", None, Some(e.to_string())),
        };
        store::agent_insert(
            &app.db(),
            &id,
            &agent_id,
            &host,
            command.as_deref(),
            state,
            error.as_deref(),
            now,
        )?;
    }
    if store::run_finish(&app.db(), &id, now)? {
        after_finish(app, &id, now);
    }
    Ok(id)
}

/// Reads an agent's answer: inline, or from the uploaded result file.
fn read_output(app: &App, output: &Json, file_sha256: Option<&str>) -> Result<HuntOutput, String> {
    let mut out: HuntOutput = serde_json::from_value(output.clone())
        .map_err(|e| format!("the agent's answer is not a hunt result: {e}"))?;
    if out.rows_in_file {
        let sha = file_sha256.ok_or("the agent's rows were to come as a file, and none arrived")?;
        let path = app
            .fleet
            .files
            .path(sha)
            .ok_or("the result file is not in the file store")?;
        let bytes = std::fs::read(&path).map_err(|e| format!("reading the result file: {e}"))?;
        let body: HuntOutput = serde_json::from_slice(&bytes)
            .map_err(|e| format!("the result file is not hunt rows: {e}"))?;
        out.rows = body.rows;
    }
    let width = out.columns.len();
    if out.rows.iter().any(|r| r.len() != width) {
        return Err("the agent's rows do not match its columns".into());
    }
    Ok(out)
}

/// Brings one run up to date with its commands. Cheap when nothing changed.
pub fn sync(app: &App, run_id: &str, now: OffsetDateTime) -> ApiResult<()> {
    let pending: Vec<store::RunAgent> = store::run_agents(&app.db(), run_id)?
        .into_iter()
        .filter(|a| store::PENDING.contains(&a.state.as_str()))
        .collect();
    for a in pending {
        let Some(cid) = &a.command_id else { continue };
        let cmd = match app.fleet.command(cid) {
            Ok(c) => c,
            Err(secops_edr::EdrError::NotFound(_)) => {
                let res = failed("expired", "the command is gone (the agent was removed)");
                store::agent_finish(&mut app.db(), run_id, &a.agent_id, &res, now)?;
                continue;
            }
            Err(e) => return Err(crate::edr::edr_error(e)),
        };
        let res = match cmd.state.as_str() {
            "queued" => continue,
            "sent" => {
                if a.state != "sent" {
                    store::agent_mark(&app.db(), run_id, &a.agent_id, "sent")?;
                }
                continue;
            }
            "done" => match read_output(
                app,
                &cmd.output,
                cmd.file.as_ref().map(|f| f.sha256.as_str()),
            ) {
                Ok(o) => AgentResult {
                    state: "done",
                    truncated: o.truncated,
                    timed_out: o.timed_out,
                    scanned: Some(o.scanned),
                    elapsed_ms: Some(o.elapsed_ms),
                    rows: o.rows,
                    error: None,
                },
                Err(e) => failed("failed", &e),
            },
            "failed" => {
                let msg = cmd.output["error"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| cmd.output.to_string());
                failed("failed", &msg)
            }
            "expired" => failed("expired", "the agent did not answer in time"),
            other => failed("failed", &format!("the command ended as {other}")),
        };
        store::agent_finish(&mut app.db(), run_id, &a.agent_id, &res, now)?;
    }
    if store::run_finish(&app.db(), run_id, now)? {
        after_finish(app, run_id, now);
    }
    Ok(())
}

fn failed(state: &'static str, msg: &str) -> AgentResult {
    AgentResult {
        state,
        rows: Vec::new(),
        truncated: false,
        timed_out: false,
        scanned: None,
        elapsed_ms: None,
        error: Some(msg.to_owned()),
    }
}

/// A row as an object keyed by its columns.
pub fn row_object(columns: &[String], row: &[Value]) -> Json {
    Json::Object(
        columns
            .iter()
            .cloned()
            .zip(
                row.iter()
                    .map(|v| serde_json::to_value(v).unwrap_or(Json::Null)),
            )
            .collect(),
    )
}

fn risk(sev: Severity) -> u32 {
    match sev {
        Severity::Critical => 50,
        Severity::High => 30,
        Severity::Medium => 15,
        Severity::Low => 5,
        _ => 0,
    }
}

pub fn parse_severity(s: &str) -> Option<Severity> {
    serde_json::from_value(json!(s)).ok()
}

/// After a scheduled run ends: per agent, the rows added and removed since
/// its baseline, stored as history, and one alert per agent with new rows.
fn after_finish(app: &App, run_id: &str, now: OffsetDateTime) {
    if let Err(e) = diff_run(app, run_id, now) {
        tracing::error!(error = %e.message, run = run_id, "hunt diff failed");
    }
}

fn diff_run(app: &App, run_id: &str, now: OffsetDateTime) -> ApiResult<()> {
    let Some(run) = store::run_get(&app.db(), run_id)? else {
        return Ok(());
    };
    let Some(sid) = run.schedule_id.as_deref() else {
        return Ok(());
    };
    let Some(sched) = store::schedule_get(&app.db(), sid, now)? else {
        return Ok(());
    };
    if !sched.diff {
        return Ok(());
    }
    let severity = parse_severity(&sched.severity).unwrap_or(Severity::Medium);
    let mut alerts = Vec::new();
    // Bound first: a `for` keeps its iterator expression's temporaries, the
    // db guard included, alive for the whole loop.
    let agents = store::run_agents(&app.db(), run_id)?;
    for a in agents {
        if a.state != "done" || a.truncated || a.timed_out {
            continue;
        }
        let Some(base) = store::baseline_run(&app.db(), sid, run_id, &run.query, &a.agent_id)?
        else {
            // The first full answer is the baseline; nothing is new yet.
            continue;
        };
        let key = |r: &Vec<Value>| serde_json::to_string(r).unwrap_or_default();
        let now_rows: BTreeMap<String, Vec<Value>> =
            store::rows(&app.db(), run_id, Some(&a.agent_id))?
                .into_iter()
                .map(|(_, _, r)| (key(&r), r))
                .collect();
        let old_rows: BTreeMap<String, Vec<Value>> =
            store::rows(&app.db(), &base, Some(&a.agent_id))?
                .into_iter()
                .map(|(_, _, r)| (key(&r), r))
                .collect();
        let added: Vec<&Vec<Value>> = now_rows
            .iter()
            .filter(|(k, _)| !old_rows.contains_key(*k))
            .map(|(_, r)| r)
            .collect();
        let removed: Vec<&Vec<Value>> = old_rows
            .iter()
            .filter(|(k, _)| !now_rows.contains_key(*k))
            .map(|(_, r)| r)
            .collect();
        let alert_id = (sched.alert && !added.is_empty()).then(Uuid::now_v7);
        {
            let db = app.db();
            for r in &added {
                store::diff_insert(
                    &db,
                    sid,
                    run_id,
                    &a.agent_id,
                    &a.hostname,
                    "added",
                    &row_object(&run.columns, r),
                    alert_id.map(|u| u.to_string()).as_deref(),
                    now,
                )?;
            }
            for r in &removed {
                store::diff_insert(
                    &db,
                    sid,
                    run_id,
                    &a.agent_id,
                    &a.hostname,
                    "removed",
                    &row_object(&run.columns, r),
                    None,
                    now,
                )?;
            }
        }
        if let Some(id) = alert_id {
            let shown: Vec<String> = added
                .iter()
                .take(ALERT_ROWS)
                .map(|r| {
                    run.columns
                        .iter()
                        .zip(r.iter())
                        .filter_map(|(c, v)| v.text().map(|t| format!("{c}={t}")))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect();
            let more = added.len().saturating_sub(ALERT_ROWS);
            alerts.push(Alert {
                id,
                time: now,
                rule_id: format!("hunt:{sid}"),
                title: format!(
                    "Hunt \"{}\" found something new on {}",
                    sched.name, a.hostname
                ),
                severity,
                risk: risk(severity),
                techniques: Vec::new(),
                entities: vec![Entity::new(EntityKind::Host, &a.hostname)],
                event_ids: Vec::new(),
                summary: format!(
                    "{} new row{} since the last run: {}{}",
                    added.len(),
                    if added.len() == 1 { "" } else { "s" },
                    shown.join("; "),
                    if more > 0 {
                        format!("; and {more} more")
                    } else {
                        String::new()
                    }
                ),
                server_name: None,
                incident_id: None,
            });
        }
    }
    app.raise(alerts);
    Ok(())
}

/// The hunt timer: brings open runs up to date, starts due schedules, and
/// prunes old runs once an hour.
pub fn tick(app: &App) {
    let now = OffsetDateTime::now_utc();
    let open = match store::open_runs(&app.db()) {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(error = %e, "listing open hunts failed");
            return;
        }
    };
    for id in open {
        if let Err(e) = sync(app, &id, now) {
            tracing::warn!(error = %e.message, run = %id, "syncing a hunt failed");
        }
    }
    let due = store::due_schedules(&app.db(), now).unwrap_or_default();
    for sid in due {
        if let Err(e) = run_schedule(app, &sid, "scheduler", now) {
            tracing::warn!(error = %e.message, schedule = %sid, "a scheduled hunt did not start");
        }
    }
    if now.minute() == 0 && now.second() < 20 {
        let days = |d: i64| now - time::Duration::days(d);
        match store::prune(&app.db(), days(RUN_DAYS), days(DIFF_DAYS)) {
            Ok(n) if n > 0 => tracing::info!(runs = n, "old hunt runs removed"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "pruning hunts failed"),
        }
    }
}

/// Starts a schedule's run now and moves its next due time on.
pub fn run_schedule(app: &App, sid: &str, author: &str, now: OffsetDateTime) -> ApiResult<String> {
    let s =
        store::schedule_get(&app.db(), sid, now)?.ok_or_else(|| ApiError::not_found("schedule"))?;
    store::schedule_advance(
        &app.db(),
        sid,
        now + time::Duration::minutes(i64::from(s.interval_minutes)),
    )?;
    start(
        app,
        &NewRun {
            name: &s.name,
            query: &s.query,
            targets: &s.targets,
            saved_id: s.saved_id.as_deref(),
            schedule_id: Some(sid),
            author,
            max_rows: 0,
            timeout_secs: 0,
        },
        now,
    )
}
