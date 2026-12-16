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
    let db = app.db();
    let existing = secops_playbook::get_connector(&db, &name).ok();
    let created = existing.is_none();
    let mut c = match existing {
        Some(c) => c,
        None => Connector {
            name: name.clone(),
            kind: b
                .kind
                .ok_or_else(|| ApiError::bad("a new connector needs a kind and a url"))?,
            base_url: String::new(),
            secret_ref: None,
        },
    };
    if let Some(k) = b.kind {
        c.kind = k;
    }
    if let Some(u) = &b.url {
        c.base_url = u.trim().to_owned();
    }
    let secret = b.secret.filter(|x| !x.is_empty());
    if secret.is_some() {
        c.secret_ref = Some(format!("connector:{name}"));
    }
    secops_playbook::put_connector(&db, &c)?;
    db.execute(
        "INSERT INTO srv_connectors (name, enabled) VALUES (?1, ?2)
         ON CONFLICT(name) DO UPDATE SET enabled = COALESCE(?3, enabled)",
        params![name, b.enabled.unwrap_or(true), b.enabled],
    )?;
    if let Some(sec) = &secret {
        db.execute(
            "UPDATE srv_connectors SET secret = ?2 WHERE name = ?1",
            params![name, sec],
        )?;
    }
    let out = view(&db, &c);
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
        let db = app.db();
        secops_playbook::get_connector(&db, &name)?;
        secops_playbook::delete_connector(&db, &name)?;
        db.execute("DELETE FROM srv_connectors WHERE name = ?1", [&name])?;
    }
    app.audit(&s.username, "connector.delete", &name, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}
