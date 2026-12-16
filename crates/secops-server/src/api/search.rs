//! Search, single events, the field sidebar and saved searches.

use crate::app::App;
use crate::auth::Role;
use crate::util;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::params;
use secops_core::QueryEngine;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;

/// Rows a search may return.
const MAX_LIMIT: usize = 10_000;

#[derive(Deserialize)]
pub struct SearchBody {
    query: String,
    from: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
}

/// `POST /api/search`. Every role may search: the dashboards and the overview
/// a viewer reads are searches too.
pub async fn search(
    State(app): State<Arc<App>>,
    _a: Auth,
    Json(b): Json<SearchBody>,
) -> ApiResult<Response> {
    let range = util::range(
        b.from.as_deref(),
        b.to.as_deref(),
        OffsetDateTime::now_utc(),
    )?;
    let limit = b.limit.unwrap_or(500).clamp(1, MAX_LIMIT);
    let result = blocking(move || Ok(app.query.run(&b.query, range, limit)?)).await?;
    Ok(Json(result).into_response())
}

pub async fn event(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| ApiError::bad("not an event id"))?;
    let ev = blocking(move || app.store.get(id).map_err(|e| anyhow::anyhow!(e).into())).await?;
    match ev {
        Some(e) => Ok(Json(e).into_response()),
        None => Err(ApiError::not_found("event")),
    }
}

#[derive(Deserialize)]
pub struct FieldsQuery {
    query: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

pub async fn fields(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<FieldsQuery>,
) -> ApiResult<Response> {
    let range = util::range(
        q.from.as_deref(),
        q.to.as_deref(),
        OffsetDateTime::now_utc(),
    )?;
    let query = q
        .query
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "*".into());
    let out = blocking(move || Ok(app.query.fields_summary(&query, range)?)).await?;
    Ok(Json(out).into_response())
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Saved {
    id: String,
    name: String,
    query: String,
    range: String,
    owner: String,
}

pub async fn saved_list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let db = app.db();
    let mut st =
        db.prepare("SELECT id, name, query, range, owner FROM srv_saved ORDER BY name, id")?;
    let rows = st
        .query_map([], |r| {
            Ok(Saved {
                id: r.get(0)?,
                name: r.get(1)?,
                query: r.get(2)?,
                range: r.get(3)?,
                owner: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(rows).into_response())
}

#[derive(Deserialize)]
pub struct NewSaved {
    name: String,
    query: String,
    range: Option<String>,
}

/// Any signed-in user may save a search; only its owner or an admin removes it.
pub async fn saved_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<NewSaved>,
) -> ApiResult<Response> {
    let name = b.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(ApiError::bad(
            "a saved search needs a name of up to 200 characters",
        ));
    }
    if b.query.trim().is_empty() {
        return Err(ApiError::bad("a saved search needs a query"));
    }
    let saved = Saved {
        id: uuid::Uuid::now_v7().to_string(),
        name: name.to_owned(),
        query: b.query,
        range: b.range.unwrap_or_else(|| "-24h".into()),
        owner: a.0.username.clone(),
    };
    app.db().execute(
        "INSERT INTO srv_saved (id, name, query, range, owner, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            saved.id,
            saved.name,
            saved.query,
            saved.range,
            saved.owner,
            OffsetDateTime::now_utc().unix_timestamp()
        ],
    )?;
    app.audit(&a.0.username, "saved.create", &saved.id, &saved.name);
    Ok(Json(saved).into_response())
}

pub async fn saved_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let owner: Option<String> = {
        use rusqlite::OptionalExtension;
        app.db()
            .query_row("SELECT owner FROM srv_saved WHERE id = ?1", [&id], |r| {
                r.get(0)
            })
            .optional()?
    };
    let owner = owner.ok_or_else(|| ApiError::not_found("saved search"))?;
    if owner != a.0.username {
        a.require(Role::Admin)?;
    }
    app.db()
        .execute("DELETE FROM srv_saved WHERE id = ?1", [&id])?;
    app.audit(&a.0.username, "saved.delete", &id, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}
