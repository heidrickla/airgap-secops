//! Email alerting (secops-notify) in the server: building the notifier from
//! `[notify]`, feeding it alerts and containment steps, the delivery loop,
//! and the `/api/notify/*` routes behind the Notifications page.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use secops_case::{Caller, IncidentFilter, IncidentView, IngestOutcome, StatusFilter};
use secops_core::{Alert, EntityKind, Severity};
use secops_notify::{
    AlertInput, ContainmentInput, ContainmentState, IncidentInfo, MutePatch, MuteRequest, Notifier,
    NotifyError, NotifyMode, Settings, UserPref,
};
use secops_playbook::{Run, RunStatus, StepKind};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path as FsPath;
use std::sync::{Arc, Weak};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

impl From<NotifyError> for ApiError {
    fn from(e: NotifyError) -> Self {
        match e {
            NotifyError::Invalid(m) => ApiError::bad(m),
            NotifyError::Off(m) => ApiError::conflict(format!("email is off: {m}")),
            NotifyError::NotFound(w) => ApiError::not_found(&w),
            other => ApiError::from(anyhow::anyhow!("{other}")),
        }
    }
}

/// Opens the notifier on its own connection. With `[notify.smtp]` set and
/// email on, the SMTP mailer is built now, so a bad relay setting or a
/// password file others can read stops the start with a plain message.
pub fn build(cfg: &secops_notify::NotifyConfig, db_path: &FsPath) -> anyhow::Result<Arc<Notifier>> {
    let mailer: Option<Box<dyn secops_notify::Mailer>> = match (&cfg.smtp, cfg.enabled) {
        (Some(s), true) => Some(Box::new(
            secops_notify::smtp::SmtpMailer::new(s).map_err(|e| anyhow::anyhow!("notify: {e}"))?,
        )),
        _ => None,
    };
    if cfg.enabled && mailer.is_none() {
        tracing::warn!(
            "email alerting is on but [notify.smtp] is not set: mail is queued, not sent"
        );
    }
    Ok(Arc::new(
        Notifier::open(cfg.clone(), crate::db::open(db_path)?, mailer)
            .map_err(|e| anyhow::anyhow!("notify: {e}"))?,
    ))
}

/// Ticks the spam guards and delivers the outbox every two seconds, off the
/// async workers. Ends when the server is dropped.
pub fn spawn(app: &Arc<App>) {
    if !app.notify.enabled() {
        return;
    }
    let weak: Weak<App> = Arc::downgrade(app);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut n: u64 = 0;
        loop {
            tick.tick().await;
            let Some(app) = weak.upgrade() else { return };
            let notify = app.notify.clone();
            drop(app);
            n += 1;
            let prune = n.is_multiple_of(1800);
            let r = tokio::task::spawn_blocking(move || {
                let now = OffsetDateTime::now_utc();
                if let Err(e) = notify.tick(now) {
                    tracing::error!(error = %e, "notify tick failed");
                }
                if let Err(e) = notify.deliver(now) {
                    tracing::error!(error = %e, "mail delivery failed");
                }
                if prune && let Err(e) = notify.prune(now) {
                    tracing::warn!(error = %e, "pruning the mail log failed");
                }
            })
            .await;
            if let Err(e) = r {
                tracing::error!(error = %e, "notify worker task failed");
            }
        }
    });
}

pub fn incident_info(v: &IncidentView) -> IncidentInfo {
    let i = &v.incident;
    IncidentInfo {
        id: i.id,
        number: i.number,
        title: i.title.clone(),
        severity: i.severity,
        status: serde_json::to_value(i.status)
            .ok()
            .and_then(|s| s.as_str().map(str::to_owned))
            .unwrap_or_default(),
        entities: i.entities.clone(),
        techniques: i.techniques.clone(),
        opened: i.opened,
    }
}

/// The highest severity among open incidents that name this host.
fn open_incident_for_host(app: &App, host: &str) -> Option<Severity> {
    let conn = app.db();
    let filter = IncidentFilter {
        status: StatusFilter::Open,
        limit: Some(500),
        ..Default::default()
    };
    secops_case::list_incidents(&conn, &filter, &Caller::system(), OffsetDateTime::now_utc())
        .ok()?
        .into_iter()
        .filter(|v| {
            v.incident
                .entities
                .iter()
                .any(|e| e.kind == EntityKind::Host && e.value.eq_ignore_ascii_case(host))
        })
        .map(|v| v.incident.severity)
        .max()
}

/// What the playbooks this alert triggers will do, as next steps for the mail.
fn next_steps(app: &App, alert: &Alert) -> Vec<String> {
    let conn = app.db();
    let pbs = secops_playbook::triggered_by_alert(&conn, alert).unwrap_or_default();
    let mut out: Vec<String> = pbs
        .iter()
        .take(3)
        .map(|pb| {
            let steps: Vec<String> = pb
                .steps
                .iter()
                .take(6)
                .map(|s| match &s.kind {
                    StepKind::Approve { prompt, .. } => format!("approve: {prompt}"),
                    _ => s.label.clone().unwrap_or_else(|| s.id.clone()),
                })
                .collect();
            format!("Playbook {} runs: {}", pb.name, steps.join(", then "))
        })
        .collect();
    if out.is_empty() {
        out.push("Open the incident, check the alerts' events and decide on containment".into());
    }
    out
}

/// Called for each new alert once cases has grouped it.
pub fn on_alert(app: &App, alert: &Alert, outcome: &IngestOutcome) {
    if !app.notify.enabled() {
        return;
    }
    let mut input = AlertInput::new(alert.clone());
    input.incident = Some(incident_info(&outcome.incident));
    input.tags = outcome.incident.incident.tags.clone();
    input.notify = app
        .engine()
        .rule(&alert.rule_id)
        .and_then(|r| r.notify)
        .map(|n| match n {
            secops_detect::RuleNotify::Email => NotifyMode::Email,
            secops_detect::RuleNotify::None => NotifyMode::None,
        });
    let r = app.notify.submit_alert_with(
        &input,
        OffsetDateTime::now_utc(),
        &|h| open_incident_for_host(app, h),
        &|| next_steps(app, alert),
    );
    match r {
        Ok(s) => tracing::debug!(rule = %alert.rule_id, outcome = ?s, "notify"),
        Err(e) => tracing::error!(error = %e, rule = %alert.rule_id, "notify submit failed"),
    }
}

/// Called after a playbook run: a containment action that ran, or a run
/// waiting for approval, is worth a mail.
pub fn on_run(app: &App, run: &Run) {
    if !app.notify.enabled() || run.dry_run {
        return;
    }
    let incident = run.incident.and_then(|id| {
        let conn = app.db();
        secops_case::get_incident(&conn, id, &Caller::system(), OffsetDateTime::now_utc())
            .ok()
            .map(|d| incident_info(&d.incident))
    });
    let hosts: Vec<String> = incident
        .as_ref()
        .map(|i| {
            i.entities
                .iter()
                .filter(|e| e.kind == EntityKind::Host)
                .map(|e| e.value.clone())
                .collect()
        })
        .unwrap_or_default();
    let mut found = Vec::new();
    for s in run
        .steps
        .iter()
        .filter(|s| s.kind == "action" && s.status == "done")
    {
        found.push((s.name.clone(), ContainmentState::Executed, None));
    }
    if run.status == RunStatus::WaitingApproval {
        found.push((
            run.waiting_step
                .clone()
                .unwrap_or_else(|| "approval".into()),
            ContainmentState::AwaitingApproval,
            run.prompt.clone(),
        ));
    }
    for (action, state, prompt) in found {
        let c = ContainmentInput {
            run_id: run.id,
            playbook: run.playbook_name.clone(),
            action,
            state,
            prompt,
            hosts: hosts.clone(),
            incident: incident.clone(),
        };
        if let Err(e) = app.notify.submit_containment(&c, OffsetDateTime::now_utc()) {
            tracing::error!(error = %e, run = %run.id, "notify containment failed");
        }
    }
}

/// A containment action an analyst took from the console (an agent's isolate,
/// kill or quarantine, a UniFi block or blackhole): mailed like a playbook's,
/// under "console" with who did it. Call it off the async workers.
pub fn on_console(
    app: &App,
    id: Uuid,
    action: &str,
    detail: &str,
    author: &str,
    hosts: Vec<String>,
    incident: Option<Uuid>,
) {
    if !app.notify.enabled() {
        return;
    }
    let incident = incident.and_then(|id| {
        let conn = app.db();
        secops_case::get_incident(&conn, id, &Caller::system(), OffsetDateTime::now_utc())
            .ok()
            .map(|d| incident_info(&d.incident))
    });
    let c = ContainmentInput {
        run_id: id,
        playbook: format!("console ({author})"),
        action: action.to_owned(),
        state: ContainmentState::Executed,
        prompt: Some(detail.to_owned()),
        hosts,
        incident,
    };
    if let Err(e) = app.notify.submit_containment(&c, OffsetDateTime::now_utc()) {
        tracing::error!(error = %e, %id, "notify console containment failed");
    }
}

/// [`on_run`] off the async workers, for the API's run and approve handlers.
pub fn on_run_later(app: &Arc<App>, run: &Run) {
    if !app.notify.enabled() || run.dry_run {
        return;
    }
    let (app, run) = (app.clone(), run.clone());
    tokio::task::spawn_blocking(move || on_run(&app, &run));
}

// --- the API ---------------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/notify/settings", get(settings_get).put(settings_put))
        .route("/api/notify/test", axum::routing::post(test_send))
        .route("/api/notify/log", get(log_list))
        .route("/api/notify/log/{id}", get(log_get))
        .route("/api/notify/mutes", get(mutes_list).post(mute_create))
        .route(
            "/api/notify/mutes/{id}",
            axum::routing::patch(mute_update).delete(mute_end),
        )
        .route("/api/notify/me", get(me_get).put(me_put))
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// The relay as the page shows it: the password only as set or unset.
fn smtp_view(app: &App) -> Value {
    match &app.cfg.notify.smtp {
        None => Value::Null,
        Some(s) => json!({
            "host": s.host,
            "port": s.port,
            "security": s.security,
            "username": s.username,
            "password": if s.password_file.as_deref().is_some_and(|p| p.is_file()) { "set" } else { "unset" },
            "from": s.from,
            "ca_file": s.ca_file,
        }),
    }
}

async fn settings_get(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    blocking(move || {
        let n = &app.notify;
        Ok(Json(json!({
            "enabled": n.enabled(),
            "delivery": n.delivers(),
            "base_url": app.cfg.notify.base_url,
            "smtp": smtp_view(&app),
            "mute_default_minutes": app.cfg.notify.mute_default_minutes,
            "mute_max_minutes": app.cfg.notify.mute_max_minutes,
            "settings": n.settings()?,
            "status": n.status(now())?,
        }))
        .into_response())
    })
    .await
}

async fn settings_put(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(s): Json<Settings>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        app.notify.save_settings(&s, &user, now())?;
        app.audit(
            &user,
            "notify.settings",
            "notifications",
            &format!(
                "{} recipients, {} critical; cap {}/h",
                s.recipients.len(),
                s.critical_recipients.len(),
                s.guards.hourly_cap
            ),
        );
        Ok(Json(app.notify.settings()?).into_response())
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TestBody {
    to: Option<String>,
}

async fn test_send(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<TestBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let id = app.notify.send_test(&user, b.to.as_deref(), now())?;
        app.audit(
            &user,
            "notify.test",
            &id.to_string(),
            b.to.as_deref().unwrap_or("default list"),
        );
        Ok(
            Json(json!({"id": id, "status": "queued", "delivery": app.notify.delivers()}))
                .into_response(),
        )
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LogQuery {
    status: Option<String>,
    limit: Option<usize>,
}

async fn log_list(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<LogQuery>,
) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    blocking(move || {
        let status = q.status.filter(|s| !s.is_empty());
        Ok(Json(app.notify.log(status.as_deref(), q.limit.unwrap_or(200))?).into_response())
    })
    .await
}

async fn log_get(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    blocking(move || {
        let (entry, text, html) = app.notify.mail(id)?;
        Ok(Json(json!({"entry": entry, "text": text, "html": html})).into_response())
    })
    .await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct MuteQuery {
    all: Option<String>,
}

/// Every signed-in user reads the active mutes: the banner on every page needs them.
async fn mutes_list(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<MuteQuery>,
) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let all = matches!(q.all.as_deref(), Some("1" | "true"));
    blocking(move || Ok(Json(app.notify.mutes(all, now())?).into_response())).await
}

async fn mute_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(req): Json<MuteRequest>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let email = app.notify.pref(&user)?.map(|p| p.email);
        let m = app
            .notify
            .create_mute(&req, &user, email.as_deref(), now())?;
        app.audit(
            &user,
            "notify.mute.create",
            &m.id.to_string(),
            &format!(
                "{} until {} ({}){}",
                m.scope_text,
                crate::util::rfc3339(m.expires),
                m.reason,
                if m.send_to.is_some() {
                    ", send to me only"
                } else {
                    ""
                }
            ),
        );
        Ok((StatusCode::CREATED, Json(m)).into_response())
    })
    .await
}

async fn mute_update(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<Uuid>,
    Json(p): Json<MutePatch>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let m = app.notify.update_mute(id, &p, &user, now())?;
        app.audit(
            &user,
            "notify.mute.update",
            &id.to_string(),
            &format!(
                "{} until {} ({})",
                m.scope_text,
                crate::util::rfc3339(m.expires),
                m.reason
            ),
        );
        Ok(Json(m).into_response())
    })
    .await
}

/// Ends a mute now ("end now" on the banner). The row stays for the record.
async fn mute_end(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let m = app.notify.end_mute(id, &user, now())?;
        app.audit(
            &user,
            "notify.mute.end",
            &id.to_string(),
            &format!("{} mails held", m.held),
        );
        Ok(Json(m).into_response())
    })
    .await
}

async fn me_get(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let user = a.require(Role::Viewer)?.username.clone();
    blocking(move || {
        let p = app.notify.pref(&user)?.unwrap_or(UserPref {
            username: user.clone(),
            email: String::new(),
            enabled: false,
            min_severity: Severity::High,
        });
        Ok(Json(p).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct PrefBody {
    email: String,
    enabled: bool,
    #[serde(default)]
    min_severity: Option<Severity>,
}

async fn me_put(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<PrefBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Viewer)?.username.clone();
    blocking(move || {
        if b.email.trim().is_empty() {
            app.notify.delete_pref(&user)?;
            app.audit(&user, "notify.pref", &user, "removed");
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        let p = UserPref {
            username: user.clone(),
            email: b.email.trim().to_owned(),
            enabled: b.enabled,
            min_severity: b.min_severity.unwrap_or(Severity::High),
        };
        app.notify.set_pref(&p)?;
        app.audit(
            &user,
            "notify.pref",
            &user,
            &format!(
                "{} at {} and above",
                if p.enabled { "email on" } else { "email off" },
                p.min_severity.as_str()
            ),
        );
        Ok(Json(p).into_response())
    })
    .await
}
