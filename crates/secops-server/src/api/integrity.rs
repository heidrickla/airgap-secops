//! Tamper evidence for administrators: chain and witness status, checkpoints,
//! and a verify run on demand (docs/API.md, Integrity).

use crate::app::App;
use crate::auth::Role;
use crate::integrity::{checkpoint_view, report_view};
use crate::web::{ApiError, ApiResult, Auth};
use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use secops_integrity::{Stream, checkpoint};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

async fn status(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    let conn = app.open_db()?;
    Ok(Json(app.integrity.status(&conn)?).into_response())
}

#[derive(Deserialize)]
struct CheckpointQuery {
    stream: Option<String>,
    limit: Option<usize>,
}

async fn checkpoints(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<CheckpointQuery>,
) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    let stream = match q.stream.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(s) => Some(Stream::parse(s).ok_or_else(|| ApiError::bad(format!("no stream {s:?}")))?),
    };
    let conn = app.open_db()?;
    let list = checkpoint::list(&conn, stream, q.limit.unwrap_or(100).clamp(1, 5000))
        .map_err(anyhow::Error::from)?;
    Ok(Json(
        list.into_iter()
            .map(checkpoint_view)
            .collect::<Vec<Value>>(),
    )
    .into_response())
}

#[derive(Deserialize, Default)]
struct VerifyBody {
    #[serde(default)]
    deep: bool,
}

async fn verify(
    State(app): State<Arc<App>>,
    a: Auth,
    body: Option<Json<VerifyBody>>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !app.integrity.settings.enabled {
        return Err(ApiError::conflict(
            "integrity is switched off in the configuration",
        ));
    }
    let deep = body.map(|b| b.0.deep).unwrap_or_default();
    let report = app.integrity.verify(&app, deep).await?;
    app.audit(
        &s.username,
        "integrity.verify",
        if deep { "deep" } else { "" },
        if report.ok { "passed" } else { "failed" },
    );
    Ok(Json(report_view(report)).into_response())
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/integrity", get(status))
        .route("/api/integrity/checkpoints", get(checkpoints))
        .route("/api/integrity/verify", post(verify))
}
