//! `GET /api/crown/sources`: the crown-jewel sources with when each last sent
//! an event and whether it has gone silent, plus the vCenter and Cloudflare
//! pull connectors (docs/API.md, "Crown-jewel sources").

use crate::app::App;
use crate::web::{ApiResult, Auth};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use time::OffsetDateTime;

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/crown/sources", get(sources))
}

pub async fn sources(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let body = app.crown.status(&app.cfg.crown, OffsetDateTime::now_utc());
    Ok(Json(body).into_response())
}
