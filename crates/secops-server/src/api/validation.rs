//! `/api/validation/*`: the Validation page. Emulation runs on a test agent,
//! red-team imports, the results per check, validated coverage and gaps, and
//! scheduled runs. Analysts start runs and imports; admins manage schedules.

use crate::app::App;
use crate::auth::Role;
use crate::validate::{self, val_error};
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use secops_validate::redteam;
use secops_validate::store::{self, ScheduleInput};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/validation/tests", get(tests))
        .route("/api/validation/runs", get(runs).post(start))
        .route("/api/validation/runs/{id}", get(run))
        .route("/api/validation/runs/{id}/evaluate", post(evaluate))
        .route("/api/validation/redteam", post(redteam_import))
        .route("/api/validation/redteam/scan", post(redteam_scan))
        .route("/api/validation/coverage", get(coverage))
        .route(
            "/api/validation/schedules",
            get(schedules).post(schedule_create),
        )
        .route(
            "/api/validation/schedules/{id}",
            patch(schedule_update).delete(schedule_delete),
        )
}

async fn tests(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Json<Value>> {
    a.require(Role::Viewer)?;
    let sets: Vec<Value> = secops_emulate::SETS
        .iter()
        .map(|(id, name, tests)| json!({"id": id, "name": name, "tests": tests}))
        .chain(std::iter::once(json!({
            "id": "all",
            "name": "Every test that stays on the host",
            "tests": secops_emulate::set("all").unwrap_or_default(),
        })))
        .collect();
    Ok(Json(json!({
        "tests": secops_emulate::library().iter().map(|t| t.view()).collect::<Vec<_>>(),
        "sets": sets,
        "window_minutes": app.cfg.validation.window_minutes,
        "redteam_dir": app.cfg.validation.redteam_dir.is_some(),
    })))
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<usize>,
}

async fn runs(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    a.require(Role::Viewer)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let out = blocking(move || {
        let conn = app.open_db()?;
        store::init(&conn).map_err(val_error)?;
        store::list_runs(&conn, limit).map_err(val_error)
    })
    .await?;
    Ok(Json(json!({ "runs": out })))
}

async fn run(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    a.require(Role::Viewer)?;
    let d = blocking(move || {
        let conn = app.open_db()?;
        store::init(&conn).map_err(val_error)?;
        store::run_detail(&conn, &id).map_err(val_error)
    })
    .await?;
    Ok(Json(json!(d)))
}

#[derive(Deserialize)]
struct StartBody {
    agent_id: String,
    #[serde(default)]
    tests: Option<Vec<String>>,
    #[serde(default)]
    set: Option<String>,
    #[serde(default)]
    window_minutes: Option<i64>,
    #[serde(default)]
    name: Option<String>,
}

async fn start(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<StartBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let tests = store::resolve_tests(b.tests.as_deref(), b.set.as_deref()).map_err(val_error)?;
    let window = store::window_secs(b.window_minutes.or(Some(app.cfg.validation.window_minutes)))
        .map_err(val_error)?;
    let name = b
        .name
        .filter(|n| !n.trim().is_empty())
        .or(b.set.clone())
        .unwrap_or_else(|| format!("{} test(s)", tests.len()));
    let d = blocking(move || {
        validate::start_emulation(&app, &b.agent_id, &name, &tests, window, &user, None)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!(d))).into_response())
}

async fn evaluate(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    a.require(Role::Analyst)?;
    let d = blocking(move || {
        validate::evaluate_open(&app, Some(&id))?;
        let conn = app.open_db()?;
        store::run_detail(&conn, &id).map_err(val_error)
    })
    .await?;
    Ok(Json(json!(d)))
}

#[derive(Deserialize)]
struct UploadFile {
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct RedteamBody {
    files: Vec<UploadFile>,
    #[serde(default)]
    window_minutes: Option<i64>,
}

async fn redteam_import(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<RedteamBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    if b.files.is_empty() || b.files.len() > 5000 {
        return Err(ApiError::bad("upload 1 to 5000 files"));
    }
    let window = store::window_secs(b.window_minutes.or(Some(app.cfg.validation.window_minutes)))
        .map_err(val_error)?;
    let mut parsed = Vec::with_capacity(b.files.len());
    for f in &b.files {
        let v: Value = serde_json::from_str(&f.content)
            .map_err(|e| ApiError::bad(format!("{}: not JSON ({e})", f.name)))?;
        parsed.push((f.name.clone(), v));
    }
    let imported = redteam::parse_files(&parsed).map_err(val_error)?;
    let skipped = imported.skipped.clone();
    let d =
        blocking(move || validate::import_redteam(&app, &imported, "upload", window, &user, false))
            .await?;
    match d {
        Some(d) => Ok((
            StatusCode::CREATED,
            Json(json!({"run": d.run, "checks": d.checks, "skipped": skipped})),
        )
            .into_response()),
        None => Err(ApiError::bad(format!(
            "no executed red-team step in the upload ({} left out)",
            skipped.len()
        ))),
    }
}

async fn redteam_scan(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Json<Value>> {
    a.require(Role::Analyst)?;
    let runs = blocking(move || validate::scan_redteam_dir(&app)).await?;
    Ok(Json(json!({ "runs": runs })))
}

async fn coverage(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Json<Value>> {
    a.require(Role::Viewer)?;
    Ok(Json(blocking(move || validate::coverage(&app)).await?))
}

async fn schedules(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Json<Value>> {
    a.require(Role::Viewer)?;
    let out = blocking(move || {
        let conn = app.open_db()?;
        store::init(&conn).map_err(val_error)?;
        store::list_schedules(&conn).map_err(val_error)
    })
    .await?;
    Ok(Json(json!({ "schedules": out })))
}

async fn schedule_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<ScheduleInput>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    let s = blocking(move || {
        if let Some(agent) = &b.agent_id {
            app.fleet
                .agent(agent, OffsetDateTime::now_utc())
                .map_err(crate::edr::edr_error)?;
        }
        let conn = app.open_db()?;
        store::init(&conn).map_err(val_error)?;
        let s = store::create_schedule(&conn, &b, &user, OffsetDateTime::now_utc())
            .map_err(val_error)?;
        app.audit(
            &user,
            "validation.schedule",
            &s.name,
            &format!("created, every {} h, enabled {}", s.every_hours, s.enabled),
        );
        Ok(s)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!(s))).into_response())
}

async fn schedule_update(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<ScheduleInput>,
) -> ApiResult<Json<Value>> {
    let user = a.require(Role::Admin)?.username.clone();
    let s = blocking(move || {
        if let Some(agent) = b.agent_id.as_ref().filter(|a| !a.is_empty()) {
            app.fleet
                .agent(agent, OffsetDateTime::now_utc())
                .map_err(crate::edr::edr_error)?;
        }
        let conn = app.open_db()?;
        store::init(&conn).map_err(val_error)?;
        let s =
            store::update_schedule(&conn, &id, &b, OffsetDateTime::now_utc()).map_err(val_error)?;
        app.audit(
            &user,
            "validation.schedule",
            &s.name,
            &format!("updated, every {} h, enabled {}", s.every_hours, s.enabled),
        );
        Ok(s)
    })
    .await?;
    Ok(Json(json!(s)))
}

async fn schedule_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let conn = app.open_db()?;
        store::init(&conn).map_err(val_error)?;
        store::delete_schedule(&conn, &id).map_err(val_error)?;
        app.audit(&user, "validation.schedule", &id, "deleted");
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
