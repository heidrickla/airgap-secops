//! Deception: decoy listeners per agent, honeytokens, and the timeline of
//! touches. Viewers read, admins add and remove decoys and tokens, analysts
//! may download a token's file. The canary URL route takes no session: it
//! is what a stolen document or a curious intruder fetches.

use crate::app::App;
use crate::auth::Role;
use crate::deception::{error, incidents_for_ip, listener_status};
use crate::edr::edr_error;
use crate::web::{ApiError, ApiResult, Auth, ClientAddr, blocking};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use secops_core::deception::Protocol;
use secops_deceive::{NewListener, NewToken, TokenKind, TouchFilter};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use time::OffsetDateTime;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/deception", get(overview))
        .route(
            "/api/deception/listeners",
            get(listeners).post(add_listener),
        )
        .route(
            "/api/deception/listeners/{id}",
            axum::routing::patch(toggle_listener).delete(delete_listener),
        )
        .route("/api/deception/tokens", get(tokens).post(add_token))
        .route(
            "/api/deception/tokens/{id}",
            get(token).delete(delete_token),
        )
        .route("/api/deception/tokens/{id}/file", get(token_file))
        .route("/api/deception/touches", get(touches))
        .route("/api/deception/t/{slug}", get(canary))
        .route("/api/deception/t/{slug}/{*rest}", get(canary_rest))
}

fn off() -> ApiError {
    ApiError::conflict(
        "deception is switched off in the server configuration ([deception] enabled)",
    )
}

async fn overview(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let s = blocking(move || {
        let s = app
            .deception
            .summary(OffsetDateTime::now_utc())
            .map_err(error)?;
        Ok(json!({
            "enabled": app.cfg.deception.enabled,
            "summary": s,
            "protocols": Protocol::ALL.iter().map(|p| json!({
                "protocol": p.as_str(), "default_port": p.default_port(),
            })).collect::<Vec<_>>(),
            "token_kinds": TokenKind::ALL.iter().map(|k| json!({
                "kind": k.as_str(),
                "file": k.is_file(),
                "default_path": (!k.default_path().is_empty()).then(|| k.default_path()),
                "needs": match k {
                    TokenKind::Dns => Some("dns_zone"),
                    TokenKind::Url | TokenKind::Document => Some("url_base"),
                    _ => None,
                },
            })).collect::<Vec<_>>(),
        }))
    })
    .await?;
    Ok(Json(s).into_response())
}

#[derive(Deserialize)]
pub struct AgentFilter {
    agent: Option<String>,
    kind: Option<String>,
}

async fn listeners(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<AgentFilter>,
) -> ApiResult<Response> {
    let v = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let list = app.deception.listeners(q.agent.as_deref()).map_err(error)?;
        let agents: HashMap<String, _> = app
            .fleet
            .list_agents(now)
            .map_err(edr_error)?
            .into_iter()
            .map(|a| (a.id.clone(), a))
            .collect();
        let mut served: HashMap<String, String> = HashMap::new();
        let mut out = Vec::with_capacity(list.len());
        for l in &list {
            if !served.contains_key(&l.agent_id) {
                let v = app
                    .fleet
                    .effective_policy(&l.agent_id)
                    .map(|p| p.1)
                    .unwrap_or_default();
                served.insert(l.agent_id.clone(), v);
            }
            out.push(listener_status(
                l,
                agents.get(&l.agent_id),
                &served[&l.agent_id],
            ));
        }
        Ok(out)
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn add_listener(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(n): Json<NewListener>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !app.cfg.deception.enabled {
        return Err(off());
    }
    let l = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let agent = app.fleet.agent(&n.agent_id, now).map_err(edr_error)?;
        let l = app
            .deception
            .add_listener(&n, &s.username, now)
            .map_err(error)?;
        app.audit(
            &s.username,
            "deception.listener.add",
            &l.id,
            &format!(
                "{} on {}:{} of {}",
                l.protocol.as_str(),
                l.bind,
                l.port,
                agent.hostname
            ),
        );
        Ok(l)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(l)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toggle {
    enabled: bool,
}

async fn toggle_listener(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(t): Json<Toggle>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let l = blocking(move || {
        let l = app
            .deception
            .set_listener_enabled(&id, t.enabled)
            .map_err(error)?;
        let what = if t.enabled { "enabled" } else { "disabled" };
        app.audit(&s.username, "deception.listener.toggle", &l.id, what);
        Ok(l)
    })
    .await?;
    Ok(Json(l).into_response())
}

async fn delete_listener(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    blocking(move || {
        let l = app.deception.delete_listener(&id).map_err(error)?;
        app.audit(
            &s.username,
            "deception.listener.delete",
            &l.id,
            &format!("{} port {}", l.protocol.as_str(), l.port),
        );
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn tokens(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<AgentFilter>,
) -> ApiResult<Response> {
    let kind = match q.kind.as_deref() {
        None | Some("") => None,
        Some(k) => Some(TokenKind::parse(k).ok_or_else(|| ApiError::bad("unknown token kind"))?),
    };
    let v = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let names: HashMap<String, String> = app
            .fleet
            .list_agents(now)
            .map_err(edr_error)?
            .into_iter()
            .map(|a| (a.id, a.hostname))
            .collect();
        let list = app
            .deception
            .tokens(q.agent.as_deref(), kind)
            .map_err(error)?;
        Ok(list
            .into_iter()
            .map(|t| {
                let host = t.agent_id.as_ref().and_then(|a| names.get(a)).cloned();
                let mut v = serde_json::to_value(t).unwrap_or(Value::Null);
                v["hostname"] = json!(host);
                v
            })
            .collect::<Vec<_>>())
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn add_token(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(n): Json<NewToken>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !app.cfg.deception.enabled {
        return Err(off());
    }
    let t = blocking(move || {
        let now = OffsetDateTime::now_utc();
        if let Some(agent) = &n.agent_id {
            app.fleet.agent(agent, now).map_err(edr_error)?;
        }
        let t = app
            .deception
            .create_token(&n, &s.username, now)
            .map_err(error)?;
        let place = match (&t.agent_id, &t.path) {
            (Some(a), Some(p)) => format!(" planted at {p} on {a}"),
            _ => String::new(),
        };
        app.audit(
            &s.username,
            "deception.token.create",
            &t.id,
            &format!("{} {:?}{place}", t.kind.as_str(), t.label),
        );
        Ok(t)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(t)).into_response())
}

async fn token(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let v = blocking(move || {
        let t = app.deception.token(&id).map_err(error)?;
        let touches = app
            .deception
            .touches(&TouchFilter {
                token: Some(id),
                limit: Some(100),
                ..TouchFilter::default()
            })
            .map_err(error)?;
        let mut v = serde_json::to_value(t).map_err(anyhow::Error::from)?;
        v["touch_history"] = serde_json::to_value(touches).map_err(anyhow::Error::from)?;
        Ok(v)
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn delete_token(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    blocking(move || {
        let t = app.deception.delete_token(&id).map_err(error)?;
        app.audit(
            &s.username,
            "deception.token.delete",
            &t.id,
            &format!("{} {:?}", t.kind.as_str(), t.label),
        );
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn token_file(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let (t, body) = blocking(move || {
        let t = app.deception.token(&id).map_err(error)?;
        let body = app.deception.token_content(&id).map_err(error)?;
        app.audit(
            &s.username,
            "deception.token.download",
            &t.id,
            t.kind.as_str(),
        );
        Ok((t, body))
    })
    .await?;
    let name = t
        .file_name
        .clone()
        .unwrap_or_else(|| format!("{}.txt", t.kind.as_str()));
    let ctype = match t.format {
        Some(secops_deceive::DocFormat::Docx) => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        }
        _ => "application/octet-stream",
    };
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    let disposition = format!(
        "attachment; filename=\"{}\"",
        name.replace(['"', '\\', '\r', '\n'], "_")
    );
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok((h, body).into_response())
}

#[derive(Deserialize)]
pub struct TouchQuery {
    token: Option<String>,
    listener: Option<String>,
    agent: Option<String>,
    src: Option<String>,
    limit: Option<usize>,
}

async fn touches(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<TouchQuery>,
) -> ApiResult<Response> {
    let v = blocking(move || {
        let list = app
            .deception
            .touches(&TouchFilter {
                token: q.token,
                listener: q.listener,
                agent: q.agent,
                src: q.src,
                limit: q.limit,
            })
            .map_err(error)?;
        let mut linked: HashMap<String, Value> = HashMap::new();
        let conn = app.db();
        let mut out = Vec::with_capacity(list.len());
        for t in list {
            let incidents = match &t.src_ip {
                Some(ip) => match linked.get(ip) {
                    Some(v) => v.clone(),
                    None => {
                        let v = json!(incidents_for_ip(&conn, ip)?);
                        linked.insert(ip.clone(), v.clone());
                        v
                    }
                },
                None => json!([]),
            };
            let mut v = serde_json::to_value(t).map_err(anyhow::Error::from)?;
            v["incidents"] = incidents;
            out.push(v);
        }
        Ok(out)
    })
    .await?;
    Ok(Json(v).into_response())
}

/// A transparent 1x1 GIF, what a canary URL answers.
const PIXEL: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

async fn canary_hit(app: Arc<App>, slug: String, addr: String, headers: HeaderMap) -> Response {
    if app.cfg.deception.enabled && addr.parse::<std::net::IpAddr>().is_ok() {
        let ua = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let hit = app.deception.url_hit(
            &slug,
            &addr,
            ua.as_deref(),
            &crate::deception::hostname(),
            OffsetDateTime::now_utc(),
        );
        if let Some(e) = hit
            && let Err(err) = app.submit(vec![e]).await
        {
            tracing::error!(error = %err, "canary URL touch not submitted");
        }
    }
    // The same answer for every slug, known or not, so the URL gives
    // nothing away.
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static("image/gif"))],
        PIXEL,
    )
        .into_response()
}

async fn canary(
    State(app): State<Arc<App>>,
    ClientAddr(addr): ClientAddr,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    canary_hit(app, slug, addr, headers).await
}

async fn canary_rest(
    State(app): State<Arc<App>>,
    ClientAddr(addr): ClientAddr,
    Path((slug, _rest)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    canary_hit(app, slug, addr, headers).await
}
