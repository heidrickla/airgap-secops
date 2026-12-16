//! Detection validation in the server (secops-validate): starting emulation
//! runs on a test agent through the command queue, importing red-team
//! engagements, judging open checks against the alert store, scheduled runs,
//! regression alerts, and validated coverage. The API is `api::validation`.

use crate::app::App;
use crate::edr::{edr_error, request_action};
use crate::web::{ApiError, ApiResult};
use rusqlite::Connection;
use secops_core::agent::Action;
use secops_core::{Alert, Event, Severity, TimeRange};
use secops_store::Filter;
use secops_validate::redteam::{self, Imported};
use secops_validate::store::{self, NewRun};
use secops_validate::{
    Check, CheckState, EventCheck, RunDetail, SeenAlert, TechniqueRow, ValidateError,
    evaluate_emulation, evaluate_redteam,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// `[validation]` in config.toml. Nothing here reaches outside the box:
/// emulation runs only on agents whose own policy turns `emulate` on, and the
/// red-team import reads a local folder (or an upload).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ValidationConfig {
    /// A folder of red-team console engagement workspaces (each with
    /// `engagement.json` and `tool-runs/`), imported as runs finish. Unset by
    /// default.
    pub redteam_dir: Option<PathBuf>,
    /// Minutes between scans of `redteam_dir`.
    pub redteam_scan_minutes: u64,
    /// Minutes a check waits for alerts after its test or step finished.
    pub window_minutes: i64,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        ValidationConfig {
            redteam_dir: None,
            redteam_scan_minutes: 10,
            window_minutes: 10,
        }
    }
}

/// Most alerts read for one check.
const MAX_ALERTS: usize = 20_000;
/// Final checks coverage is computed from.
const COVERAGE_CHECKS: usize = 5_000;

pub fn val_error(e: ValidateError) -> ApiError {
    match e {
        ValidateError::Invalid(m) => ApiError::bad(m),
        ValidateError::NotFound(what) => ApiError::not_found(&what),
        other => anyhow::Error::from(other).into(),
    }
}

fn open(app: &App) -> ApiResult<Connection> {
    let c = app.open_db()?;
    store::init(&c).map_err(val_error)?;
    Ok(c)
}

/// A random run marker: 12 lowercase hex digits.
fn marker() -> String {
    let u = uuid::Uuid::new_v4().simple().to_string();
    u[u.len() - 12..].to_owned()
}

/// Alerts whose time falls in the range, from the case store.
pub fn alerts_between(
    conn: &Connection,
    from: OffsetDateTime,
    to: OffsetDateTime,
) -> ApiResult<Vec<SeenAlert>> {
    let ns = |t: OffsetDateTime| t.unix_timestamp_nanos() as i64;
    let mut st = conn.prepare(
        "SELECT json FROM case_alerts WHERE time >= ?1 AND time <= ?2 ORDER BY time LIMIT ?3",
    )?;
    let rows = st.query_map(
        rusqlite::params![ns(from), ns(to), MAX_ALERTS as i64],
        |r| r.get::<_, String>(0),
    )?;
    let mut out = Vec::new();
    for r in rows {
        let Ok(a) = serde_json::from_str::<Alert>(&r?) else {
            continue;
        };
        out.push(SeenAlert {
            id: a.id.to_string(),
            time: a.time,
            rule_id: a.rule_id,
            title: a.title,
            techniques: a.techniques.into_iter().map(|t| t.id).collect(),
            entities: a
                .entities
                .into_iter()
                .map(|e| (e.kind.as_str().to_owned(), e.value.to_lowercase()))
                .collect(),
        });
    }
    Ok(out)
}

/// How many events on `host` in the range look like an expected event. The
/// fields the agent copies from `/proc` verbatim are left out (UNPROBED).
fn event_count(app: &App, host: &str, range: TimeRange, sample: &BTreeMap<String, String>) -> u64 {
    let mut parts = vec![Filter::eq("host", host)];
    for (k, v) in sample {
        if !secops_emulate::UNPROBED.contains(&k.as_str()) {
            parts.push(Filter::eq(k, v));
        }
    }
    app.store.count(&Filter::And(parts), range).unwrap_or(0)
}

// --- starting runs ------------------------------------------------------------

/// Creates an emulation run of `tests` on one agent and queues one `emulate`
/// command per test. Refused before anything is stored when the agent's
/// policy has detection tests off.
pub fn start_emulation(
    app: &App,
    agent_id: &str,
    name: &str,
    tests: &[String],
    window_secs: i64,
    author: &str,
    schedule_id: Option<&str>,
) -> ApiResult<RunDetail> {
    let now = OffsetDateTime::now_utc();
    let agent = app.fleet.agent(agent_id, now).map_err(edr_error)?;
    if agent.revoked {
        return Err(ApiError::conflict(format!(
            "agent {} is revoked",
            agent.hostname
        )));
    }
    let (policy, _) = app.fleet.effective_policy(agent_id).map_err(edr_error)?;
    if !policy.emulate.enabled {
        return Err(ApiError::bad(format!(
            "detection tests are off for {}: an admin turns on emulate.enabled in that agent's own policy first",
            agent.hostname
        )));
    }
    let conn = open(app)?;
    let run_id = store::create_run(
        &conn,
        &NewRun {
            kind: "emulation".into(),
            name: name.to_owned(),
            agent_id: Some(agent_id.to_owned()),
            host: Some(agent.hostname.clone()),
            author: author.to_owned(),
            schedule_id: schedule_id.map(str::to_owned),
            window_secs,
        },
        now,
    )
    .map_err(val_error)?;
    let host = agent.hostname.to_lowercase();
    for (seq, id) in tests.iter().enumerate() {
        let Some(test) = secops_emulate::get(id) else {
            continue;
        };
        let mark = marker();
        let mut check = Check {
            id: String::new(),
            run_id: run_id.clone(),
            seq: seq as i64,
            kind: "emulation".into(),
            test_id: Some(test.id.to_owned()),
            label: test.name.to_owned(),
            techniques: test
                .technique_ids()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            expected_rules: test
                .expected_rules
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            optional_rules: test
                .optional_rules
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            hosts: vec![host.clone()],
            ips: agent
                .address
                .iter()
                .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
                .cloned()
                .collect(),
            marker: Some(mark.clone()),
            command_id: None,
            started: None,
            finished: None,
            state: CheckState::Queued,
            seen: vec![],
            missing: vec![],
            extras: vec![],
            events: vec![],
            detail: String::new(),
            evaluated: None,
            source: Value::Null,
        };
        let action = Action::Emulate {
            test_id: test.id.to_owned(),
            marker: mark,
        };
        match request_action(app, agent_id, action, author, None) {
            Ok(cmd) => check.command_id = Some(cmd.id),
            Err(e) => {
                check.state = CheckState::Failed;
                check.detail = format!("not queued: {}", e.message);
            }
        }
        store::insert_check(&conn, &check).map_err(val_error)?;
    }
    app.audit(
        author,
        "validation.run",
        &agent.hostname,
        &format!("{name}: {} test(s), run {run_id}", tests.len()),
    );
    store::run_detail(&conn, &run_id).map_err(val_error)
}

/// Stores a red-team import as a run of checks, one per executed step, and
/// judges each against the alerts already stored.
pub fn import_redteam(
    app: &App,
    imported: &Imported,
    source: &str,
    window_secs: i64,
    author: &str,
    only_new: bool,
) -> ApiResult<Option<RunDetail>> {
    let now = OffsetDateTime::now_utc();
    let conn = open(app)?;
    let mut steps = Vec::new();
    for s in &imported.steps {
        let fresh =
            store::mark_imported(&conn, &imported.engagement, &s.run_id, now).map_err(val_error)?;
        if fresh || !only_new {
            steps.push(s);
        }
    }
    if steps.is_empty() {
        return Ok(None);
    }
    let run_id = store::create_run(
        &conn,
        &NewRun {
            kind: "redteam".into(),
            name: format!("Red team: {}", imported.engagement),
            agent_id: None,
            host: None,
            author: author.to_owned(),
            schedule_id: None,
            window_secs,
        },
        now,
    )
    .map_err(val_error)?;
    let window = Duration::seconds(window_secs);
    for (seq, s) in steps.iter().enumerate() {
        let targets: Vec<&str> = s.hosts.iter().chain(&s.ips).map(String::as_str).collect();
        let mut check = Check {
            id: String::new(),
            run_id: run_id.clone(),
            seq: seq as i64,
            kind: "redteam".into(),
            test_id: None,
            label: format!("{} {} against {}", s.tool, s.action, targets.join(", ")),
            techniques: s.techniques.clone(),
            expected_rules: vec![],
            optional_rules: vec![],
            hosts: s.hosts.clone(),
            ips: s.ips.clone(),
            marker: None,
            command_id: None,
            started: Some(s.started),
            finished: Some(s.finished),
            state: CheckState::Waiting,
            seen: vec![],
            missing: vec![],
            extras: vec![],
            events: vec![],
            detail: String::new(),
            evaluated: None,
            source: json!({
                "engagement": imported.engagement,
                "from": source,
                "run_id": s.run_id,
                "tool": s.tool,
                "action": s.action,
                "status": s.status,
                "node": s.node,
                "technique_source": s.technique_source,
            }),
        };
        let alerts = alerts_between(
            &conn,
            s.started - secops_validate::evaluate::REDTEAM_SKEW,
            s.finished + window,
        )?;
        evaluate_redteam(&mut check, &alerts, now, window);
        store::insert_check(&conn, &check).map_err(val_error)?;
    }
    store::finish_runs(&conn).map_err(val_error)?;
    app.audit(
        author,
        "validation.redteam",
        &imported.engagement,
        &format!("{} step(s) from {source}, run {run_id}", steps.len()),
    );
    Ok(Some(store::run_detail(&conn, &run_id).map_err(val_error)?))
}

/// Imports every workspace under `[validation] redteam_dir`, new runs only.
pub fn scan_redteam_dir(app: &App) -> ApiResult<Vec<String>> {
    let Some(dir) = app.cfg.validation.redteam_dir.clone() else {
        return Err(ApiError::bad(
            "no red-team folder is configured ([validation] redteam_dir)",
        ));
    };
    let window = app.cfg.validation.window_minutes.clamp(1, 120) * 60;
    let mut runs = Vec::new();
    for ws in redteam::workspaces(&dir) {
        match redteam::read_workspace(&ws) {
            Ok(imp) => {
                if let Some(r) = import_redteam(
                    app,
                    &imp,
                    &ws.display().to_string(),
                    window,
                    "scheduler",
                    true,
                )? {
                    runs.push(r.run.id);
                }
            }
            Err(e) => {
                tracing::warn!(workspace = %ws.display(), error = %e, "red-team workspace not read")
            }
        }
    }
    Ok(runs)
}

// --- judging open checks -----------------------------------------------------

fn time_of(v: &Value) -> Option<OffsetDateTime> {
    v.as_str()
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
}

/// Moves an emulation check on from its command's state; true when it ran
/// and can be judged.
fn follow_command(app: &App, check: &mut Check) -> bool {
    if check.started.is_some() && check.finished.is_some() {
        return true;
    }
    let Some(id) = check.command_id.clone() else {
        return false;
    };
    let cmd = match app.fleet.command(&id) {
        Ok(c) => c,
        Err(e) => {
            check.state = CheckState::Failed;
            check.detail = format!("the command is gone: {e}");
            return false;
        }
    };
    match cmd.state.as_str() {
        "queued" => check.state = CheckState::Queued,
        "sent" => check.state = CheckState::Running,
        "expired" => {
            check.state = CheckState::Failed;
            check.detail = "the agent did not run the test in time".into();
        }
        "failed" => {
            check.state = CheckState::Failed;
            check.detail = cmd.output["error"]
                .as_str()
                .unwrap_or("the test failed on the agent")
                .to_owned();
            check.source = cmd.output.clone();
            // A failed test proves nothing either way, so it is not judged;
            // its times stay on the check for the reader.
            if let (Some(s), Some(f)) = (
                time_of(&cmd.output["started"]),
                time_of(&cmd.output["finished"]),
            ) {
                check.started = Some(s);
                check.finished = Some(f);
            }
        }
        "done" => {
            check.source = cmd.output.clone();
            if let Some(reason) = cmd.output["skipped"].as_str() {
                check.state = CheckState::Skipped;
                check.detail = reason.to_owned();
                return false;
            }
            match (
                time_of(&cmd.output["started"]),
                time_of(&cmd.output["finished"]),
            ) {
                (Some(s), Some(f)) => {
                    check.started = Some(s);
                    check.finished = Some(f);
                    check.state = CheckState::Waiting;
                    return true;
                }
                _ => {
                    check.state = CheckState::Failed;
                    check.detail = "the agent's result has no start and finish times".into();
                }
            }
        }
        _ => {}
    }
    false
}

/// What a regression check needs about the run a check belongs to.
struct RunInfo {
    window: Duration,
    agent_id: Option<String>,
}

fn regressions(conn: &Connection, check: &Check, agent_id: &str) -> Vec<(String, OffsetDateTime)> {
    let Some(test_id) = &check.test_id else {
        return vec![];
    };
    let Ok(Some(prev)) = store::previous_check(conn, test_id, agent_id, check) else {
        return vec![];
    };
    let now_seen = check.seen_rules();
    let at = prev.finished.unwrap_or(OffsetDateTime::UNIX_EPOCH);
    prev.seen_rules()
        .into_iter()
        .filter(|r| check.expected_rules.contains(r) && !now_seen.contains(r))
        .map(|r| (r, at))
        .collect()
}

/// A validated detection stopped firing: an event the shipped rule
/// `validation-regression` turns into an alert on the test host.
fn raise_regression(app: &App, check: &Check, host: &str, rule: &str, last: OffsetDateTime) {
    let test = check.test_id.as_deref().unwrap_or("");
    let date = last.date();
    let mut e = Event::new(
        "airgap-secops",
        host,
        &format!(
            "Detection {rule} did not fire for test {test} on {host}; it last fired in a validation run on {date}"
        ),
    );
    e.kind = "validation".into();
    e.action = Some("regression".into());
    e.severity = Severity::High;
    for (k, v) in [
        ("validation.rule_id", rule.to_owned()),
        ("validation.test_id", test.to_owned()),
        ("validation.run_id", check.run_id.clone()),
        ("validation.check_id", check.id.clone()),
        (
            "validation.last_fired",
            last.format(&Rfc3339).unwrap_or_default(),
        ),
    ] {
        e.fields.insert(k.into(), v);
    }
    if let Err(err) = app.store.append(std::slice::from_ref(&e)) {
        tracing::error!(error = %err, "regression event not stored");
    }
    let alerts = app.engine().evaluate(&e);
    app.raise(alerts);
    tracing::warn!(rule, test, host, "validated detection regressed");
}

/// Judges every open check, or only the given run's. Returns how many
/// checks reached a final state.
pub fn evaluate_open(app: &App, only_run: Option<&str>) -> ApiResult<usize> {
    let now = OffsetDateTime::now_utc();
    let conn = open(app)?;
    let mut runs: HashMap<String, RunInfo> = HashMap::new();
    let mut finished = 0;
    for mut check in store::open_checks(&conn).map_err(val_error)? {
        if only_run.is_some_and(|r| r != check.run_id) {
            continue;
        }
        if !runs.contains_key(&check.run_id) {
            let d = store::run_detail(&conn, &check.run_id).map_err(val_error)?;
            runs.insert(
                check.run_id.clone(),
                RunInfo {
                    window: Duration::seconds(d.run.window_secs),
                    agent_id: d.run.agent_id,
                },
            );
        }
        let info = &runs[&check.run_id];
        let before = check.state;
        if check.kind == "redteam" {
            let (Some(s), Some(f)) = (check.started, check.finished) else {
                continue;
            };
            let alerts = alerts_between(
                &conn,
                s - secops_validate::evaluate::REDTEAM_SKEW,
                f + info.window,
            )?;
            evaluate_redteam(&mut check, &alerts, now, info.window);
        } else if follow_command(app, &mut check) {
            let (Some(s), Some(f)) = (check.started, check.finished) else {
                continue;
            };
            let skew = secops_validate::evaluate::EMULATION_SKEW;
            let alerts = alerts_between(&conn, s - skew, f + skew)?;
            let host = check.hosts.first().cloned().unwrap_or_default();
            let range = TimeRange {
                from: s - skew,
                to: f + skew,
            };
            let events = secops_emulate::get(check.test_id.as_deref().unwrap_or(""))
                .map(|t| {
                    let vars = secops_emulate::Vars {
                        run: check.marker.as_deref().unwrap_or(""),
                        canary: None,
                    };
                    t.events(&vars)
                        .into_iter()
                        .map(|ev| EventCheck {
                            seen: event_count(app, &host, range, &ev),
                            event: ev,
                        })
                        .collect()
                })
                .unwrap_or_default();
            evaluate_emulation(&mut check, &alerts, events, now, info.window);
            if check.state.is_final()
                && let Some(agent) = &info.agent_id
            {
                for (rule, last) in regressions(&conn, &check, agent) {
                    let note = format!(
                        "Regression: {rule} fired in the run of {} and did not fire now.",
                        last.date()
                    );
                    check.detail = if check.detail.is_empty() {
                        note
                    } else {
                        format!("{} {note}", check.detail)
                    };
                    raise_regression(app, &check, &host, &rule, last);
                }
            }
        }
        if check.state.is_final() && !before.is_final() {
            finished += 1;
        }
        store::save_check(&conn, &check).map_err(val_error)?;
    }
    store::finish_runs(&conn).map_err(val_error)?;
    Ok(finished)
}

// --- the timer ---------------------------------------------------------------

static LAST_SCAN: Mutex<Option<OffsetDateTime>> = Mutex::new(None);

/// Every 30 seconds: due schedules start their runs, open checks are judged,
/// and the red-team folder is scanned when its interval has passed.
pub fn tick(app: &App) {
    let now = OffsetDateTime::now_utc();
    match open(app).and_then(|c| {
        store::due_schedules(&c, now)
            .map_err(val_error)
            .map(|d| (c, d))
    }) {
        Ok((conn, due)) => {
            for s in due {
                if let Err(e) = store::mark_ran(&conn, &s, now) {
                    tracing::warn!(error = %e, schedule = %s.id, "schedule not advanced");
                    continue;
                }
                if let Err(e) = start_emulation(
                    app,
                    &s.agent_id,
                    &format!("Scheduled: {}", s.name),
                    &s.tests,
                    s.window_secs,
                    "scheduler",
                    Some(&s.id),
                ) {
                    tracing::warn!(error = %e.message, schedule = %s.id, "scheduled validation run not started");
                }
            }
        }
        Err(e) => tracing::warn!(error = %e.message, "validation schedules not read"),
    }
    if let Err(e) = evaluate_open(app, None) {
        tracing::warn!(error = %e.message, "validation checks not judged");
    }
    if app.cfg.validation.redteam_dir.is_some() {
        let every = Duration::minutes(app.cfg.validation.redteam_scan_minutes.max(1) as i64);
        let due = {
            let mut last = LAST_SCAN.lock().unwrap_or_else(|p| p.into_inner());
            let due = last.is_none_or(|t| now - t >= every);
            if due {
                *last = Some(now);
            }
            due
        };
        if due {
            match scan_redteam_dir(app) {
                Ok(runs) if !runs.is_empty() => {
                    tracing::info!(runs = runs.len(), "red-team runs imported")
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e.message, "red-team folder not scanned"),
            }
        }
    }
}

// --- coverage ----------------------------------------------------------------

/// The ATT&CK coverage with the validated state and the gaps.
pub fn coverage(app: &App) -> ApiResult<Value> {
    let (rows, rule_techniques) = {
        let engine = app.engine();
        let cov = secops_detect::attack::coverage(engine.rules());
        let rows: Vec<TechniqueRow> = cov
            .tactics
            .iter()
            .flat_map(|t| {
                t.techniques.iter().map(move |x| TechniqueRow {
                    id: x.id.clone(),
                    tactic: t.id.clone(),
                    name: x.name.clone(),
                    rules: x.rules,
                })
            })
            .collect();
        let rt: BTreeMap<String, Vec<String>> = engine
            .rules()
            .into_iter()
            .filter(|r| r.enabled)
            .map(|r| {
                (
                    r.id.clone(),
                    r.techniques.iter().map(|t| t.id.clone()).collect(),
                )
            })
            .collect();
        (rows, rt)
    };
    let conn = open(app)?;
    let checks = store::final_checks(&conn, COVERAGE_CHECKS).map_err(val_error)?;
    let states = secops_validate::coverage(&rows, &checks, &rule_techniques);
    let gaps = secops_validate::gaps(&states);
    let count = |s: &str| states.iter().filter(|t| t.state == s).count();
    Ok(json!({
        "summary": {
            "techniques": states.len(),
            "validated": count("validated"),
            "covered": count("covered"),
            "not_covered": count("not_covered"),
            "failing": states.iter().filter(|t| t.failing).count(),
        },
        "techniques": states,
        "gaps": gaps,
    }))
}
