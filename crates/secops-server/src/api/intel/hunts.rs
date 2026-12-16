//! Saved YARA and pattern hunts: CRUD, validate, test. A new or changed pattern hunt
//! searches the retained events on the job queue.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use secops_core::TimeRange;
use secops_intel::hunts::{
    Condition, HuntKind, HuntSpec, Pattern, search_events, test_yara, validate,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;

pub async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    Ok(Json(app.intel.hunts()?).into_response())
}

pub async fn get(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let h = app
        .intel
        .hunt(id)?
        .ok_or_else(|| ApiError::not_found("hunt"))?;
    Ok(Json(h).into_response())
}

pub async fn create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(spec): Json<HuntSpec>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let h = app
        .intel
        .create_hunt(&spec, &s.username, OffsetDateTime::now_utc())?;
    app.intel_changed(Vec::new());
    if h.enabled && h.kind == HuntKind::Pattern {
        app.queue_hunt(h.id);
    }
    app.audit(&s.username, "intel.hunt.create", &h.name, h.kind.as_str());
    Ok((StatusCode::CREATED, Json(h)).into_response())
}

pub async fn put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
    Json(spec): Json<HuntSpec>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let (h, changed) = app
        .intel
        .update_hunt(id, &spec, OffsetDateTime::now_utc())?
        .ok_or_else(|| ApiError::not_found("hunt"))?;
    app.intel_changed(Vec::new());
    if changed && h.enabled && h.kind == HuntKind::Pattern {
        app.queue_hunt(h.id);
    }
    app.audit(
        &s.username,
        "intel.hunt.update",
        &h.name,
        if changed { "rule changed" } else { "settings" },
    );
    Ok(Json(h).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toggle {
    enabled: bool,
}

pub async fn toggle(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
    Json(t): Json<Toggle>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let h = app
        .intel
        .set_hunt_enabled(id, t.enabled, OffsetDateTime::now_utc())?
        .ok_or_else(|| ApiError::not_found("hunt"))?;
    app.intel_changed(Vec::new());
    app.audit(
        &s.username,
        "intel.hunt.toggle",
        &h.name,
        if t.enabled { "enabled" } else { "disabled" },
    );
    Ok(Json(h).into_response())
}

pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let h = app
        .intel
        .hunt(id)?
        .ok_or_else(|| ApiError::not_found("hunt"))?;
    app.intel.delete_hunt(id)?;
    app.intel_changed(Vec::new());
    app.audit(&s.username, "intel.hunt.delete", &h.name, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct CheckBody {
    kind: HuntKind,
    #[serde(default)]
    source: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    conditions: Vec<Condition>,
    /// Test only: YARA sample text.
    #[serde(default)]
    sample: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    to: Option<OffsetDateTime>,
}

pub async fn check(_a: Auth, Json(b): Json<CheckBody>) -> ApiResult<Response> {
    let v = blocking(move || Ok(validate(b.kind, &b.source, &b.query, &b.conditions))).await?;
    Ok(Json(v).into_response())
}

/// Most stored events a test reads.
const TEST_LIMIT: usize = 50_000;

pub async fn test(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<CheckBody>,
) -> ApiResult<Response> {
    a.require(Role::Analyst)?;
    let ap = app.clone();
    blocking(move || match b.kind {
        HuntKind::Yara => {
            let sample = b.sample.unwrap_or_default();
            if sample.len() > 1024 * 1024 {
                return Err(ApiError::bad("a sample is at most 1 MiB"));
            }
            let matches = test_yara(&b.source, sample.as_bytes()).map_err(ApiError::bad)?;
            Ok(Json(json!({"matches": matches})).into_response())
        }
        HuntKind::Pattern => {
            let pattern = Pattern::compile(&b.query, &b.conditions).map_err(ApiError::bad)?;
            let now = OffsetDateTime::now_utc();
            let to = b.to.unwrap_or(now);
            let range = TimeRange {
                from: b.from.unwrap_or(to - time::Duration::hours(24)),
                to,
            };
            if range.from >= range.to {
                return Err(ApiError::bad("from must be before to"));
            }
            let _ = ap.store.commit();
            let found = search_events(&ap.store, &pattern, range, TEST_LIMIT, None, now)?;
            Ok(Json(found).into_response())
        }
    })
    .await
}
