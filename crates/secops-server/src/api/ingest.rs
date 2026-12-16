//! `POST /api/ingest`: JSON events from scripts and agents, behind a bearer
//! token from `ingest.http_token_file`. No session, so no CSRF either.

use crate::app::App;
use crate::util::same_secret;
use crate::web::{ApiError, ApiResult};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

pub async fn ingest(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let Some(expected) = app.ingest_token() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "HTTP ingest is off: set ingest.http_token_file",
        ));
    };
    let ok = bearer(&headers).is_some_and(|t| same_secret(t, expected));
    if !ok {
        app.http_stats.error();
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing or wrong ingest token",
        ));
    }
    let parsed: Value = serde_json::from_slice(&body).map_err(|e| {
        app.http_stats.error();
        ApiError::bad(format!("the body is not JSON: {e}"))
    })?;
    let events =
        secops_ingest::events_from_json(&parsed, OffsetDateTime::now_utc()).map_err(|e| {
            app.http_stats.error();
            ApiError::bad(e.to_string())
        })?;
    let n = events.len();
    app.submit(events).await?;
    for _ in 0..n {
        app.http_stats.event();
    }
    Ok(Json(json!({"accepted": n})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_reads_the_token_case_insensitively() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, "bearer abc ".parse().unwrap());
        assert_eq!(bearer(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer(&h), None);
    }
}
