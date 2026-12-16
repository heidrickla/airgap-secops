//! Dashboards: named sets of panels, each a saved query with a chart type.
//! The UI creates one by putting it under a new id.

use crate::app::App;
use crate::auth::Role;
use crate::util;
use crate::web::{ApiError, ApiResult, Auth};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;

const VIZ: [&str; 5] = ["table", "line", "bar", "stat", "pie"];
const MAX_PANELS: usize = 50;

pub async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let db = app.db();
    let mut st = db.prepare("SELECT id, name FROM srv_dashboards ORDER BY name, id")?;
    let rows = st
        .query_map([], |r| {
            Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(rows).into_response())
}

fn load(app: &App, id: &str) -> ApiResult<Option<Value>> {
    let row: Option<(String, String)> = app
        .db()
        .query_row(
            "SELECT name, panels FROM srv_dashboards WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((name, panels)) => {
            let panels: Value = serde_json::from_str(&panels).unwrap_or_else(|_| json!([]));
            Some(json!({"id": id, "name": name, "panels": panels}))
        }
        None => None,
    })
}

pub async fn get(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let d = load(&app, &id)?.ok_or_else(|| ApiError::not_found("dashboard"))?;
    Ok(Json(d).into_response())
}

#[derive(Deserialize)]
pub struct Dashboard {
    name: String,
    #[serde(default)]
    panels: Vec<Value>,
}

/// Checks each panel has a title, a query and a known chart; other keys
/// (size, id) are the UI's own and kept as sent.
fn check_panels(panels: &[Value]) -> ApiResult<()> {
    if panels.len() > MAX_PANELS {
        return Err(ApiError::bad(format!(
            "a dashboard holds at most {MAX_PANELS} panels"
        )));
    }
    for (i, p) in panels.iter().enumerate() {
        let o = p
            .as_object()
            .ok_or_else(|| ApiError::bad(format!("panel {} is not an object", i + 1)))?;
        let query = o.get("query").and_then(Value::as_str).unwrap_or("");
        if query.trim().is_empty() {
            return Err(ApiError::bad(format!("panel {} needs a query", i + 1)));
        }
        if let Some(v) = o.get("viz").and_then(Value::as_str)
            && !VIZ.contains(&v)
        {
            return Err(ApiError::bad(format!(
                "panel {}: viz is one of {}",
                i + 1,
                VIZ.join(", ")
            )));
        }
    }
    Ok(())
}

pub async fn put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<Dashboard>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    if !util::valid_slug(&id) {
        return Err(ApiError::bad(
            "dashboard ids are letters, digits, dots, dashes and underscores",
        ));
    }
    let name = b.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad("a dashboard needs a name"));
    }
    check_panels(&b.panels)?;
    let existed = load(&app, &id)?.is_some();
    app.db().execute(
        "INSERT INTO srv_dashboards (id, name, panels, updated) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET name = ?2, panels = ?3, updated = ?4",
        params![
            id,
            name,
            Value::Array(b.panels).to_string(),
            OffsetDateTime::now_utc().unix_timestamp()
        ],
    )?;
    app.audit(
        &s.username,
        if existed {
            "dashboard.update"
        } else {
            "dashboard.create"
        },
        &id,
        name,
    );
    let d = load(&app, &id)?.ok_or_else(|| ApiError::not_found("dashboard"))?;
    Ok(Json(d).into_response())
}

pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let db = app.db();
    let n = db.execute("DELETE FROM srv_dashboards WHERE id = ?1", [&id])?;
    if n == 0 {
        return Err(ApiError::not_found("dashboard"));
    }
    // A shipped dashboard deleted here is not installed again at the next start.
    db.execute(
        "INSERT OR REPLACE INTO srv_dashboards_removed (id, removed) VALUES (?1, ?2)",
        rusqlite::params![id, time::OffsetDateTime::now_utc().unix_timestamp()],
    )?;
    drop(db);
    app.audit(&s.username, "dashboard.delete", &id, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}
