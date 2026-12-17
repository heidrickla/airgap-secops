//! Runs playbooks step by step and keeps every run in SQLite.

use crate::connector::{ConnectorCall, Operation};
use crate::context::EmailRequest;
use crate::context::{IncidentChange, RunContext, TimelineKind};
use crate::model::{Playbook, Step, StepKind, parse_range};
use crate::script::{ScriptLimits, eval_condition, run_script};
use crate::template::{render, render_query, render_value};
use crate::{PlaybookError, Result};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Entity, TimeRange};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

/// A loop in the graph must not run forever.
const MAX_STEPS_PER_RUN: i64 = 100;
const DEFAULT_RANGE: &str = "-24h";
const DEFAULT_LIMIT: usize = 100;
/// Step output copied to the timeline is cut beyond this many bytes.
const TIMELINE_OUTPUT_CAP: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    WaitingApproval,
    Done,
    Failed,
}

impl RunStatus {
    fn as_str(&self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::WaitingApproval => "waiting_approval",
            RunStatus::Done => "done",
            RunStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "running" => RunStatus::Running,
            "waiting_approval" => RunStatus::WaitingApproval,
            "done" => RunStatus::Done,
            "failed" => RunStatus::Failed,
            _ => return None,
        })
    }
}

/// One executed step. `status` is `done`, `skipped`, `failed`,
/// `waiting_approval`, `approved` or `rejected`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepRecord {
    pub name: String,
    pub kind: String,
    pub status: String,
    pub output: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

/// A run in the shape `GET /api/runs` returns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub id: Uuid,
    pub playbook: String,
    pub playbook_name: String,
    pub incident: Option<Uuid>,
    pub status: RunStatus,
    pub dry_run: bool,
    pub started_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished: Option<OffsetDateTime>,
    pub error: Option<String>,
    /// The approve step the run waits at.
    pub waiting_step: Option<String>,
    /// What the analyst is asked, while waiting.
    pub prompt: Option<String>,
    pub steps: Vec<StepRecord>,
}

pub(crate) fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS pb_runs (
            id TEXT PRIMARY KEY,
            playbook_id TEXT NOT NULL,
            playbook_name TEXT NOT NULL,
            definition TEXT NOT NULL,
            incident_id TEXT,
            status TEXT NOT NULL,
            dry_run INTEGER NOT NULL,
            started_by TEXT NOT NULL,
            started INTEGER NOT NULL,
            finished INTEGER,
            vars TEXT NOT NULL,
            waiting_step TEXT,
            error TEXT);
         CREATE INDEX IF NOT EXISTS pb_runs_playbook ON pb_runs (playbook_id, started);
         CREATE INDEX IF NOT EXISTS pb_runs_incident ON pb_runs (incident_id);
         CREATE TABLE IF NOT EXISTS pb_steps (
            run_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            step_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            output TEXT NOT NULL,
            time INTEGER NOT NULL,
            PRIMARY KEY (run_id, seq));",
    )?;
    Ok(())
}

/// Settle executions abandoned by a previous server. Call only while holding
/// the data directory lock, before starting any workers. A run paused for
/// approval survives restarts. Never replay a step with an unknown outcome.
pub fn mark_interrupted(conn: &Connection, now: OffsetDateTime) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE pb_runs SET status = 'failed', finished = ?1, error = ?2
         WHERE status = 'running' AND finished IS NULL AND waiting_step IS NULL",
        params![
            ts(now),
            "Interrupted by a server stop. Review recorded steps before retrying."
        ],
    )?)
}

fn ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp_nanos() as i64
}

fn from_ts(n: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(n as i128).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn data_err(e: impl ToString) -> PlaybookError {
    PlaybookError::Data(e.to_string())
}

/// The run as loaded for continuing.
struct State {
    id: Uuid,
    pb: Playbook,
    incident: Option<Uuid>,
    dry_run: bool,
    started_by: String,
    started: OffsetDateTime,
    vars: Value,
    status: RunStatus,
    waiting_step: Option<String>,
    error: Option<String>,
}

/// What a step decided.
enum Flow {
    Next(Option<String>),
    Wait,
}

struct Outcome {
    output: Value,
    status: &'static str,
    flow: Flow,
}

fn done(output: Value, next: &Option<String>) -> std::result::Result<Outcome, String> {
    Ok(Outcome {
        output,
        status: "done",
        flow: Flow::Next(next.clone()),
    })
}

pub struct Runner<'a> {
    conn: &'a Connection,
    ctx: &'a dyn RunContext,
    limits: ScriptLimits,
}

impl<'a> Runner<'a> {
    pub fn new(conn: &'a Connection, ctx: &'a dyn RunContext) -> Self {
        Runner {
            conn,
            ctx,
            limits: ScriptLimits::default(),
        }
    }

    pub fn with_limits(mut self, limits: ScriptLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Starts a run and executes until it finishes, fails or reaches an
    /// approval. A dry run reads (queries, enrichment) but only records what
    /// set, note, notify, http and action steps would do, and passes approvals.
    pub fn start(
        &self,
        pb: &Playbook,
        incident: Option<Uuid>,
        alert: Option<&Alert>,
        dry_run: bool,
        started_by: &str,
    ) -> Result<Run> {
        pb.validate()?;
        let incident_json = incident.and_then(|id| self.ctx.incident(id));
        if incident.is_some() && incident_json.is_none() {
            return Err(PlaybookError::NotFound("incident".into()));
        }
        let id = Uuid::now_v7();
        let mut vars = json!({
            "trigger": pb.trigger.name(),
            "alert": alert.map(|a| serde_json::to_value(a).unwrap_or(Value::Null)).unwrap_or(Value::Null),
            "incident": incident_json.unwrap_or(Value::Null),
            "steps": {},
            "dry_run": dry_run,
            "run": {"id": id, "playbook": pb.id},
        });
        vars["entities"] = entity_map(&entities_of(&vars));
        let mut st = State {
            id,
            pb: pb.clone(),
            incident,
            dry_run,
            started_by: started_by.to_owned(),
            started: self.ctx.now(),
            vars,
            status: RunStatus::Running,
            waiting_step: None,
            error: None,
        };
        self.insert_run(&st)?;
        self.log(
            &st,
            &format!(
                "Playbook {} started{}",
                pb.name,
                if dry_run { " (dry run)" } else { "" }
            ),
            json!({"run_id": id, "playbook": pb.id, "dry_run": dry_run, "started_by": started_by}),
        );
        let first = pb.steps.first().map(|s| s.id.clone());
        self.drive(&mut st, first)?;
        get_run(self.conn, id)
    }

    /// Answers a run waiting at an approve step and continues it. A rejection
    /// follows the step's `on_reject` link, or ends the run.
    pub fn approve(
        &self,
        run_id: Uuid,
        approve: bool,
        comment: &str,
        username: &str,
    ) -> Result<Run> {
        let mut st = self.load_state(run_id)?;
        let step_id = match (&st.status, &st.waiting_step) {
            (RunStatus::WaitingApproval, Some(s)) => s.clone(),
            _ => return Err(PlaybookError::NotWaiting),
        };
        let step = st
            .pb
            .step(&step_id)
            .cloned()
            .ok_or_else(|| data_err("waiting step vanished"))?;
        let now = self.ctx.now();
        let output = json!({"approved": approve, "comment": comment, "by": username});
        let status = if approve { "approved" } else { "rejected" };
        // A decision and the transition out of waiting must survive together.
        // Release the database before invoking any external action.
        let tx = self.conn.unchecked_transaction()?;
        let claimed = tx.execute(
            "UPDATE pb_steps SET status = ?3, output = ?4, time = ?5
             WHERE run_id = ?1 AND step_id = ?2 AND status = 'waiting_approval'",
            params![
                run_id.to_string(),
                step_id,
                status,
                output.to_string(),
                ts(now)
            ],
        )?;
        if claimed != 1 {
            return Err(PlaybookError::NotWaiting);
        }
        st.vars["steps"][&step_id] = output;
        st.status = RunStatus::Running;
        st.waiting_step = None;
        self.save(&st)?;
        tx.commit()?;
        if let Some(inc) = st.incident {
            let text = format!(
                "{} by {username}{}",
                if approve { "Approved" } else { "Rejected" },
                if comment.is_empty() {
                    String::new()
                } else {
                    format!(": {comment}")
                }
            );
            let _ = self.ctx.timeline(
                inc,
                TimelineKind::Playbook,
                username,
                &text,
                json!({"run_id": run_id, "step": step_id, "approved": approve, "comment": comment}),
            );
        }
        let next = match (&step.kind, approve) {
            (_, true) => step.next.clone(),
            (StepKind::Approve { on_reject, .. }, false) => on_reject.clone(),
            _ => None,
        };
        self.drive(&mut st, next)?;
        get_run(self.conn, run_id)
    }

    // --- the loop ----------------------------------------------------------

    fn drive(&self, st: &mut State, mut current: Option<String>) -> Result<()> {
        loop {
            let Some(step_id) = current else {
                return self.finish(st, RunStatus::Done, None);
            };
            let executed: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM pb_steps WHERE run_id = ?1",
                [st.id.to_string()],
                |r| r.get(0),
            )?;
            if executed >= MAX_STEPS_PER_RUN {
                let msg = format!("stopped after {MAX_STEPS_PER_RUN} steps; the playbook loops");
                return self.finish(st, RunStatus::Failed, Some(msg));
            }
            let Some(step) = st.pb.step(&step_id).cloned() else {
                let msg = format!("step {step_id:?} does not exist");
                return self.finish(st, RunStatus::Failed, Some(msg));
            };
            match self.exec(st, &step) {
                Ok(o) => {
                    self.record(st, &step, o.status, &o.output)?;
                    st.vars["steps"][&step.id] = o.output;
                    match o.flow {
                        Flow::Wait => {
                            st.status = RunStatus::WaitingApproval;
                            st.waiting_step = Some(step.id.clone());
                            self.save(st)?;
                            return Ok(());
                        }
                        Flow::Next(n) => current = n,
                    }
                    self.save(st)?;
                }
                Err(e) => {
                    let output = json!({"error": e});
                    self.record(st, &step, "failed", &output)?;
                    return self.finish(
                        st,
                        RunStatus::Failed,
                        Some(format!("step {}: {e}", step.id)),
                    );
                }
            }
        }
    }

    fn finish(&self, st: &mut State, status: RunStatus, error: Option<String>) -> Result<()> {
        st.status = status;
        st.error = error.clone();
        st.waiting_step = None;
        self.conn.execute(
            "UPDATE pb_runs SET finished = ?2 WHERE id = ?1",
            params![st.id.to_string(), ts(self.ctx.now())],
        )?;
        self.save(st)?;
        let text = match &error {
            Some(e) => format!("Playbook {} failed: {e}", st.pb.name),
            None => format!("Playbook {} finished", st.pb.name),
        };
        self.log(
            st,
            &text,
            json!({"run_id": st.id, "status": status.as_str()}),
        );
        Ok(())
    }

    fn exec(&self, st: &State, step: &Step) -> std::result::Result<Outcome, String> {
        let vars = &st.vars;
        let dry = st.dry_run;
        let author = format!("playbook:{}", st.pb.id);
        match &step.kind {
            StepKind::Query {
                query,
                range,
                limit,
            } => {
                let q = render_query(query, vars);
                let d = parse_range(range.as_deref().unwrap_or(DEFAULT_RANGE))
                    .map_err(|e| e.to_string())?;
                let to = self.ctx.now();
                let res = self
                    .ctx
                    .query_engine()
                    .run(
                        &q,
                        TimeRange { from: to - d, to },
                        limit.unwrap_or(DEFAULT_LIMIT),
                    )
                    .map_err(|e| e.to_string())?;
                done(
                    json!({
                        "query": q,
                        "columns": res.columns,
                        "rows": res.rows,
                        "count": res.rows.len(),
                        "matched": res.matched,
                        "truncated": res.truncated,
                    }),
                    &step.next,
                )
            }
            StepKind::Enrich { kinds } => {
                let mut found = Vec::new();
                let mut hits = 0;
                for e in entities_of(vars)
                    .into_iter()
                    .filter(|e| kinds.is_empty() || kinds.contains(&e.kind))
                {
                    let en = self.ctx.enrich(&e);
                    hits += usize::from(!en.intel.is_empty());
                    found.push(
                        json!({"entity": e.to_string(), "intel": en.intel, "asset": en.asset}),
                    );
                }
                done(json!({"entities": found, "hits": hits}), &step.next)
            }
            StepKind::Condition { expr, then, else_ } => {
                let result = eval_condition(expr, vars, self.limits)?;
                let next = if result { then } else { else_ };
                done(json!({"result": result}), next)
            }
            StepKind::Set {
                severity,
                status,
                assignee,
                title,
                add_tags,
            } => {
                let change = IncidentChange {
                    severity: *severity,
                    status: *status,
                    assignee: assignee.as_ref().map(|a| render(a, vars)),
                    title: title.as_ref().map(|t| render(t, vars)),
                    add_tags: add_tags.iter().map(|t| render(t, vars)).collect(),
                };
                let desc = json!({
                    "severity": change.severity, "status": change.status,
                    "assignee": change.assignee, "title": change.title, "add_tags": change.add_tags,
                });
                let Some(inc) = st.incident else {
                    return skipped("no incident to change", &step.next);
                };
                if dry {
                    return done(json!({"dry_run": true, "would_set": desc}), &step.next);
                }
                self.ctx.update_incident(inc, &change, &author)?;
                done(json!({"set": desc}), &step.next)
            }
            StepKind::Note { text } => {
                let text = render(text, vars);
                let Some(inc) = st.incident else {
                    return skipped("no incident to add a note to", &step.next);
                };
                if dry {
                    return done(json!({"dry_run": true, "would_note": text}), &step.next);
                }
                self.ctx
                    .timeline(inc, TimelineKind::Note, &author, &text, Value::Null)?;
                done(json!({"text": text}), &step.next)
            }
            StepKind::Notify {
                connector,
                message,
                data,
            } => {
                let call = ConnectorCall {
                    operation: Operation::Notify,
                    action: None,
                    method: None,
                    path: None,
                    body: json!({
                        "message": render(message, vars),
                        "data": render_value(data, vars),
                        "incident": st.incident,
                        "playbook": st.pb.id,
                    }),
                };
                self.connector_step(st, connector, call, &step.next)
            }
            StepKind::Http {
                connector,
                method,
                path,
                body,
            } => {
                let call = ConnectorCall {
                    operation: Operation::Http,
                    action: None,
                    method: method.clone(),
                    path: path.as_ref().map(|p| render(p, vars)),
                    body: render_value(body, vars),
                };
                self.connector_step(st, connector, call, &step.next)
            }
            StepKind::Action {
                connector,
                action,
                params,
            } => {
                let call = ConnectorCall {
                    operation: Operation::Action,
                    action: Some(action.clone()),
                    method: None,
                    path: None,
                    body: render_value(params, vars),
                };
                self.connector_step(st, connector, call, &step.next)
            }
            StepKind::Approve { prompt, .. } => {
                let prompt = render(prompt, vars);
                if dry {
                    return done(
                        json!({"dry_run": true, "would_wait_for": prompt}),
                        &step.next,
                    );
                }
                Ok(Outcome {
                    output: json!({"prompt": prompt}),
                    status: "waiting_approval",
                    flow: Flow::Wait,
                })
            }
            StepKind::Script { script } => {
                let out = run_script(script, vars, self.limits)?;
                done(out, &step.next)
            }
            StepKind::Email { to, subject, body } => {
                let mail = EmailRequest {
                    playbook: st.pb.id.clone(),
                    to: to.iter().map(|t| render(t, vars)).collect(),
                    subject: render(subject, vars),
                    body: render(body, vars),
                    incident: st.incident,
                };
                if dry {
                    return done(json!({"dry_run": true, "would_email": mail}), &step.next);
                }
                let response = self.ctx.send_email(&mail)?;
                done(json!({"email": response}), &step.next)
            }
        }
    }

    /// Notify, http and action: record the call in a dry run, make it
    /// otherwise.
    fn connector_step(
        &self,
        st: &State,
        connector: &str,
        call: ConnectorCall,
        next: &Option<String>,
    ) -> std::result::Result<Outcome, String> {
        if st.dry_run {
            return done(
                json!({"dry_run": true, "would_call": {"connector": connector, "call": call}}),
                next,
            );
        }
        let response = self.ctx.call_connector(connector, &call)?;
        done(json!({"connector": connector, "response": response}), next)
    }

    // --- persistence -------------------------------------------------------

    fn insert_run(&self, st: &State) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pb_runs (id, playbook_id, playbook_name, definition, incident_id, status,
                dry_run, started_by, started, vars) VALUES (?1, ?2, ?3, ?4, ?5, 'running', ?6, ?7, ?8, ?9)",
            params![
                st.id.to_string(),
                st.pb.id,
                st.pb.name,
                st.pb.to_yaml()?,
                st.incident.map(|i| i.to_string()),
                st.dry_run,
                st.started_by,
                ts(st.started),
                st.vars.to_string()
            ],
        )?;
        Ok(())
    }

    fn save(&self, st: &State) -> Result<()> {
        self.conn.execute(
            "UPDATE pb_runs SET status = ?2, vars = ?3, waiting_step = ?4, error = ?5 WHERE id = ?1",
            params![
                st.id.to_string(),
                st.status.as_str(),
                st.vars.to_string(),
                st.waiting_step,
                st.error
            ],
        )?;
        Ok(())
    }

    fn load_state(&self, id: Uuid) -> Result<State> {
        let row = self
            .conn
            .query_row(
                "SELECT definition, incident_id, status, dry_run, started_by, started, vars,
                        waiting_step, error FROM pb_runs WHERE id = ?1",
                [id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| PlaybookError::NotFound(format!("run {id}")))?;
        Ok(State {
            id,
            pb: Playbook::from_yaml(&row.0)?,
            incident: row.1.and_then(|s| s.parse().ok()),
            status: RunStatus::parse(&row.2).ok_or_else(|| data_err("bad run status"))?,
            dry_run: row.3,
            started_by: row.4,
            started: from_ts(row.5),
            vars: serde_json::from_str(&row.6).map_err(data_err)?,
            waiting_step: row.7,
            error: row.8,
        })
    }

    fn record(&self, st: &State, step: &Step, status: &str, output: &Value) -> Result<()> {
        let now = self.ctx.now();
        self.conn.execute(
            "INSERT INTO pb_steps (run_id, seq, step_id, kind, status, output, time)
             VALUES (?1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM pb_steps WHERE run_id = ?1),
                     ?2, ?3, ?4, ?5, ?6)",
            params![
                st.id.to_string(),
                step.id,
                step.kind.name(),
                status,
                output.to_string(),
                ts(now)
            ],
        )?;
        let shown = if output.to_string().len() > TIMELINE_OUTPUT_CAP {
            json!({"truncated": true})
        } else {
            output.clone()
        };
        let label = step.label.as_deref().unwrap_or(&step.id);
        self.log(
            st,
            &format!(
                "{}Step {label} ({}): {status}",
                if st.dry_run { "[dry run] " } else { "" },
                step.kind.name()
            ),
            json!({
                "run_id": st.id, "playbook": st.pb.id, "step": step.id,
                "kind": step.kind.name(), "status": status, "output": shown,
                "dry_run": st.dry_run,
            }),
        );
        Ok(())
    }

    /// Writes a `playbook` entry on the incident. Best effort: a timeline
    /// failure must not fail the run, and the step record holds the result.
    fn log(&self, st: &State, text: &str, data: Value) {
        if let Some(inc) = st.incident {
            let author = format!("playbook:{}", st.pb.id);
            let _ = self
                .ctx
                .timeline(inc, TimelineKind::Playbook, &author, text, data);
        }
    }
}

fn skipped(why: &str, next: &Option<String>) -> std::result::Result<Outcome, String> {
    Ok(Outcome {
        output: json!({"skipped": why}),
        status: "skipped",
        flow: Flow::Next(next.clone()),
    })
}

/// An alert owns its targets. Other events in the incident are context only.
/// Preserve source order so `entities.ip.0` stays the same through approval.
fn entities_of(vars: &Value) -> Vec<Entity> {
    let source = if vars["alert"].is_null() {
        "incident"
    } else {
        "alert"
    };
    let mut seen = std::collections::HashSet::new();
    vars[source]["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| serde_json::from_value::<Entity>(v.clone()).ok())
        .filter(|e| seen.insert(e.clone()))
        .collect()
}

/// `{ip: ["1.2.3.4"], user: [...]}` so templates can say `entities.ip.0`.
fn entity_map(entities: &[Entity]) -> Value {
    let mut m = serde_json::Map::new();
    for e in entities {
        if let Some(a) = m
            .entry(e.kind.as_str())
            .or_insert_with(|| json!([]))
            .as_array_mut()
        {
            a.push(json!(e.value));
        }
    }
    Value::Object(m)
}

const RUN_COLS: &str = "id, playbook_id, playbook_name, incident_id, status, dry_run, started_by, \
     started, finished, error, waiting_step";

fn read_run(conn: &Connection, r: &rusqlite::Row<'_>) -> Result<Run> {
    let id: String = r.get(0)?;
    let waiting_step: Option<String> = r.get(10)?;
    let id: Uuid = id.parse().map_err(data_err)?;
    let mut st = conn.prepare(
        "SELECT step_id, kind, status, output, time FROM pb_steps WHERE run_id = ?1 ORDER BY seq",
    )?;
    let steps = st
        .query_map([id.to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .map(|(name, kind, status, output, time)| {
            Ok(StepRecord {
                name,
                kind,
                status,
                output: serde_json::from_str(&output).map_err(data_err)?,
                time: from_ts(time),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let prompt = waiting_step.as_ref().and_then(|w| {
        steps
            .iter()
            .rev()
            .find(|s| &s.name == w)
            .and_then(|s| s.output.get("prompt")?.as_str().map(str::to_owned))
    });
    let status: String = r.get(4)?;
    Ok(Run {
        id,
        playbook: r.get(1)?,
        playbook_name: r.get(2)?,
        incident: r.get::<_, Option<String>>(3)?.and_then(|s| s.parse().ok()),
        status: RunStatus::parse(&status).ok_or_else(|| data_err("bad run status"))?,
        dry_run: r.get(5)?,
        started_by: r.get(6)?,
        started: from_ts(r.get(7)?),
        finished: r.get::<_, Option<i64>>(8)?.map(from_ts),
        error: r.get(9)?,
        waiting_step,
        prompt,
        steps,
    })
}

pub fn get_run(conn: &Connection, id: Uuid) -> Result<Run> {
    let mut st = conn.prepare(&format!("SELECT {RUN_COLS} FROM pb_runs WHERE id = ?1"))?;
    let mut rows = st.query([id.to_string()])?;
    match rows.next()? {
        Some(r) => read_run(conn, r),
        None => Err(PlaybookError::NotFound(format!("run {id}"))),
    }
}

/// Runs newest first, optionally for one playbook or incident.
pub fn list_runs(
    conn: &Connection,
    playbook: Option<&str>,
    incident: Option<Uuid>,
    limit: usize,
) -> Result<Vec<Run>> {
    let mut st = conn.prepare(&format!(
        "SELECT {RUN_COLS} FROM pb_runs
         WHERE (?1 IS NULL OR playbook_id = ?1) AND (?2 IS NULL OR incident_id = ?2)
         ORDER BY started DESC, id DESC LIMIT ?3"
    ))?;
    let mut rows = st.query(params![
        playbook,
        incident.map(|i| i.to_string()),
        limit as i64
    ])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(read_run(conn, r)?);
    }
    Ok(out)
}
