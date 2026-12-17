//! Connectors for playbook steps. secops-playbook keeps the endpoint; the server
//! keeps whether it is on and its secret, which is write-only through the API.

use crate::app::App;
use crate::auth::Role;
use crate::util;
use crate::web::{ApiError, ApiResult, Auth};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::{Connection, OptionalExtension, params};
use secops_playbook::{Connector, ConnectorKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Serialize, PartialEq)]
pub struct View {
    name: String,
    kind: ConnectorKind,
    url: String,
    enabled: bool,
    secret_set: bool,
}

/// A connector without a row in `srv_connectors` is on.
pub fn enabled(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT enabled FROM srv_connectors WHERE name = ?1",
        [name],
        |r| r.get::<_, bool>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(true)
}

fn secret_set(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT secret IS NOT NULL FROM srv_connectors WHERE name = ?1",
        [name],
        |r| r.get::<_, bool>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(false)
}

fn view(conn: &Connection, c: &Connector) -> View {
    View {
        name: c.name.clone(),
        kind: c.kind,
        url: c.base_url.clone(),
        enabled: enabled(conn, &c.name),
        secret_set: secret_set(conn, &c.name),
    }
}

pub async fn list(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    let db = app.db();
    let mut out = Vec::new();
    for info in secops_playbook::list_connectors(&db)? {
        let c = secops_playbook::get_connector(&db, &info.name)?;
        out.push(view(&db, &c));
    }
    Ok(Json(out).into_response())
}

pub async fn get(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    let db = app.db();
    let c = secops_playbook::get_connector(&db, &name)?;
    Ok(Json(view(&db, &c)).into_response())
}

#[derive(Deserialize)]
pub struct PutBody {
    url: Option<String>,
    kind: Option<ConnectorKind>,
    enabled: Option<bool>,
    /// Write-only. Empty or absent keeps the stored one.
    secret: Option<String>,
}

/// Changes a connector, or creates it when `kind` and `url` are given.
pub async fn put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
    Json(b): Json<PutBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !util::valid_slug(&name) {
        return Err(ApiError::bad(
            "connector names are letters, digits, dots, dashes and underscores",
        ));
    }
    let mut db = app.db();
    let tx = db.transaction()?;
    let existing = match secops_playbook::get_connector(&tx, &name) {
        Ok(c) => Some(c),
        Err(secops_playbook::PlaybookError::NotFound(_)) => None,
        Err(e) => return Err(e.into()),
    };
    let created = existing.is_none();
    let secret = b.secret.filter(|x| !x.is_empty());
    let kind = b
        .kind
        .or_else(|| existing.as_ref().map(|c| c.kind))
        .ok_or_else(|| ApiError::bad("a new connector needs a kind and a url"))?;
    let mut url = b
        .url
        .as_deref()
        .map(str::trim)
        .or_else(|| existing.as_ref().map(|c| c.base_url.as_str()))
        .ok_or_else(|| ApiError::bad("a new connector needs a kind and a url"))?
        .to_owned();
    let has_secret = existing.as_ref().is_some_and(|c| c.secret_ref.is_some());
    if kind == ConnectorKind::HomeAssistant {
        url = secops_playbook::home_assistant_origin(&url)
            .map_err(ApiError::bad)?
            .origin()
            .ascii_serialization();
        if secret
            .as_ref()
            .is_some_and(|s| !s.bytes().all(|b| b.is_ascii_graphic()))
            || (secret.is_none() && !has_secret)
        {
            return Err(ApiError::bad(
                "Home Assistant needs a token without whitespace",
            ));
        }
    }
    if let Some(old) = &existing
        && has_secret
        && secret.is_none()
        && (kind != old.kind || url != old.base_url)
    {
        return Err(ApiError::bad(
            "enter the secret again to change the connector URL or kind",
        ));
    }
    let c = Connector {
        name: name.clone(),
        kind,
        base_url: url,
        secret_ref: secret
            .as_ref()
            .map(|_| format!("connector:{name}:{}", uuid::Uuid::now_v7())),
    };
    secops_playbook::put_connector(&tx, &c)?;
    tx.execute(
        "INSERT INTO srv_connectors (name, enabled, secret) VALUES (?1, COALESCE(?2, 1), ?3)
         ON CONFLICT(name) DO UPDATE SET enabled = COALESCE(?2, enabled), secret = COALESCE(?3, secret)",
        params![name, b.enabled, secret],
    )?;
    let out = view(&tx, &c);
    tx.commit()?;
    drop(db);
    let mut detail = vec![format!("url {}", c.base_url)];
    if let Some(e) = b.enabled {
        detail.push(if e {
            "enabled".into()
        } else {
            "disabled".into()
        });
    }
    if secret.is_some() {
        detail.push("secret changed".into());
    }
    app.audit(
        &s.username,
        if created {
            "connector.create"
        } else {
            "connector.update"
        },
        &name,
        &detail.join(", "),
    );
    Ok(Json(out).into_response())
}

pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    {
        let mut db = app.db();
        let tx = db.transaction()?;
        secops_playbook::get_connector(&tx, &name)?;
        secops_playbook::delete_connector(&tx, &name)?;
        tx.execute("DELETE FROM srv_connectors WHERE name = ?1", [&name])?;
        tx.commit()?;
    }
    app.audit(&s.username, "connector.delete", &name, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}
