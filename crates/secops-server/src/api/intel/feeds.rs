//! Remote feed subscriptions: list, settings, run now. Nothing is fetched while
//! `intel.feeds_enabled` is false or the feed is disabled.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use secops_intel::subscriptions::{FeedSpec, PARSERS};
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;

pub async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    Ok(Json(app.intel.subscriptions()?).into_response())
}

pub async fn parsers(_a: Auth) -> ApiResult<Response> {
    let out: Vec<_> = PARSERS
        .iter()
        .map(|(name, format, description)| {
            json!({"name": name, "format": format, "description": description})
        })
        .collect();
    Ok(Json(out).into_response())
}

pub async fn get(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    let f = app
        .intel
        .subscription(&name)?
        .ok_or_else(|| ApiError::not_found("feed"))?;
    Ok(Json(f).into_response())
}

pub async fn create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(spec): Json<FeedSpec>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let f = app.intel.create_subscription(&spec)?;
    app.audit(&s.username, "intel.feed.create", &f.name, &f.url);
    Ok((StatusCode::CREATED, Json(f)).into_response())
}

pub async fn update(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
    Json(spec): Json<FeedSpec>,
) -> ApiResult<Response> {
    // Switching a feed on or off is an analyst's call; its URL, key and the rest are an admin's.
    let s = if spec.beyond_enabled() {
        a.require(Role::Admin)?
    } else {
        a.require(Role::Analyst)?
    }
    .clone();
    let f = app
        .intel
        .update_subscription(&name, &spec)?
        .ok_or_else(|| ApiError::not_found("feed"))?;
    let what = match spec.enabled {
        Some(true) if !spec.beyond_enabled() => "enabled".to_owned(),
        Some(false) if !spec.beyond_enabled() => "disabled".to_owned(),
        _ => "settings changed".to_owned(),
    };
    app.audit(&s.username, "intel.feed.update", &f.name, &what);
    Ok(Json(f).into_response())
}

pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !app.intel.delete_subscription(&name)? {
        return Err(ApiError::not_found("feed"));
    }
    app.audit(&s.username, "intel.feed.delete", &name, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn run(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let f = app
        .intel
        .subscription(&name)?
        .ok_or_else(|| ApiError::not_found("feed"))?;
    if !app.cfg.intel.feeds_enabled {
        return Err(ApiError::conflict(
            "remote feeds are switched off (intel.feeds_enabled in config.toml)",
        ));
    }
    if !f.enabled {
        return Err(ApiError::conflict("enable the feed first"));
    }
    if !app.intel.may_run(&f, OffsetDateTime::now_utc()) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "this feed may be fetched at most every {} seconds",
                f.min_interval_secs
            ),
        ));
    }
    let ap = app.clone();
    let n = name.clone();
    let out = blocking(move || Ok(ap.run_feed_now(&n)?)).await?;
    app.audit(&s.username, "intel.feed.run", &name, &out.status);
    Ok(Json(out).into_response())
}
