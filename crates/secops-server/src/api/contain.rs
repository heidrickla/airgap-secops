//! `/api/contain/*`: network containment through UniFi (docs/API.md, "Network
//! containment"). Viewers read; analysts contain, approve and release. A
//! Contain click is the analyst's approval; the protected list is checked
//! against the click's own address too, so nobody cuts off their own device.
//! Outside addresses, networks and domains are blackholed through the same
//! routes (`action: "blackhole"`); `/api/contain/blackhole/check` previews one.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, ClientAddr, blocking};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use secops_case::Caller;
use secops_contain::{
    ContainError, Filter, Kind, Outcome, Request, State as CState, client_for_asset,
};
use secops_core::EntityKind;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/contain", get(list).post(create))
        .route("/api/contain/status", get(status))
        .route("/api/contain/check", get(check))
        .route("/api/contain/blackhole/check", get(check_blackhole))
        .route("/api/contain/clients", get(clients))
        .route("/api/contain/candidates", get(candidates))
        .route("/api/contain/asset/{id}", get(asset))
        .route("/api/contain/{id}", get(one))
        .route("/api/contain/{id}/release", post(release))
        .route("/api/contain/{id}/approve", post(approve))
}

fn err(e: ContainError) -> ApiError {
    match e {
        ContainError::Disabled => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        ContainError::Invalid(m) => ApiError::bad(m),
        ContainError::Protected(m) | ContainError::Conflict(m) => ApiError::conflict(m),
        ContainError::NotFound(_) => ApiError::new(StatusCode::NOT_FOUND, e.to_string()),
        ContainError::Unifi(m) => ApiError::new(StatusCode::BAD_GATEWAY, m),
        ContainError::Db(e) => ApiError::from(e),
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// The browser's address, when the request came over a socket.
fn requester(addr: &str) -> Option<String> {
    addr.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
}

pub async fn status(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    Ok(Json(app.contain.status()).into_response())
}

#[derive(Deserialize)]
pub struct ListQuery {
    state: Option<String>,
    mac: Option<String>,
    incident: Option<Uuid>,
    limit: Option<usize>,
}

/// `state` is `active`, `pending`, `past`, `all` or one state name.
fn states(s: Option<&str>) -> ApiResult<Vec<CState>> {
    Ok(match s.unwrap_or("all") {
        "" | "all" => vec![],
        "past" => CState::PAST.to_vec(),
        one => vec![CState::parse(one).ok_or_else(|| {
            ApiError::bad(format!(
                "state {one:?} is not active, pending, past, all or a state name"
            ))
        })?],
    })
}

pub async fn list(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Response> {
    let f = Filter {
        states: states(q.state.as_deref())?,
        mac: q
            .mac
            .as_deref()
            .filter(|m| !m.is_empty())
            .map(|m| {
                secops_contain::normalize_mac(m)
                    .ok_or_else(|| ApiError::bad(format!("{m:?} is not a MAC address")))
            })
            .transpose()?,
        incident: q.incident,
        limit: q.limit.unwrap_or(200).clamp(1, 1000),
    };
    let out = blocking(move || app.contain.list(&f, now()).map_err(err)).await?;
    Ok(Json(out).into_response())
}

pub async fn one(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    let out = blocking(move || app.contain.get(id, now()).map_err(err)).await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct CreateBody {
    mac: Option<String>,
    ip: Option<String>,
    #[serde(default = "block")]
    action: String,
    minutes: Option<u32>,
    alert_id: Option<Uuid>,
    incident_id: Option<Uuid>,
    reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
    /// For `blackhole`: the address, network (CIDR) or domain.
    target: Option<String>,
    /// For `blackhole`: allows a network wider than /24 (IPv4) or /48 (IPv6).
    #[serde(default)]
    wide: bool,
}

fn block() -> String {
    "block".into()
}

/// `POST /api/contain`: the analyst's click, so it is applied at once.
pub async fn create(
    State(app): State<Arc<App>>,
    a: Auth,
    ClientAddr(addr): ClientAddr,
    Json(b): Json<CreateBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let action = Kind::parse(&b.action)
        .ok_or_else(|| ApiError::bad("action is block, quarantine or blackhole"))?;
    let mut req = Request::new(action, &user);
    if action == Kind::Blackhole {
        req.target = b.target.or(b.ip).filter(|t| !t.trim().is_empty());
        req.wide = b.wide;
    } else {
        req.mac = b.mac.filter(|m| !m.trim().is_empty());
        req.ip = b.ip.filter(|i| !i.trim().is_empty());
    }
    req.minutes = b.minutes;
    req.alert_id = b.alert_id;
    req.incident_id = b.incident_id;
    req.reason = b.reason;
    req.approved_by = Some(user);
    req.source = "ui".into();
    req.requester_ip = requester(&addr);
    req.dry_run = b.dry_run;
    let out = blocking(move || {
        let out = app.contain.request(req, now()).map_err(err)?;
        if let Outcome::Applied(r) = &out {
            notify_console(&app, r);
        }
        Ok(out)
    })
    .await?;
    Ok(match out {
        Outcome::Applied(r) | Outcome::Pending(r) => (StatusCode::CREATED, Json(r)).into_response(),
        Outcome::DryRun(v) => Json(v).into_response(),
    })
}

#[derive(Deserialize, Default)]
pub struct ReleaseBody {
    #[serde(default)]
    reason: String,
}

pub async fn release(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<Uuid>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let reason = body.map(|b| b.0.reason).unwrap_or_default();
    let out = blocking(move || app.contain.release(id, &user, &reason, now()).map_err(err)).await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct ApproveBody {
    approve: bool,
    #[serde(default)]
    comment: String,
}

pub async fn approve(
    State(app): State<Arc<App>>,
    a: Auth,
    ClientAddr(addr): ClientAddr,
    Path(id): Path<Uuid>,
    Json(b): Json<ApproveBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let from = requester(&addr);
    let out = blocking(move || {
        let r = app
            .contain
            .approve(id, &user, b.approve, &b.comment, from.as_deref(), now())
            .map_err(err)?;
        if r.state == CState::Active {
            notify_console(&app, &r);
        }
        Ok(r)
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct CheckQuery {
    mac: Option<String>,
    ip: Option<String>,
}

/// Whether a client may be contained; the UI asks before it offers the button.
pub async fn check(
    State(app): State<Arc<App>>,
    _a: Auth,
    ClientAddr(addr): ClientAddr,
    Query(q): Query<CheckQuery>,
) -> ApiResult<Response> {
    let from = requester(&addr);
    let out = blocking(move || {
        app.contain
            .check(
                q.mac.as_deref().filter(|m| !m.is_empty()),
                q.ip.as_deref().filter(|i| !i.is_empty()),
                from.as_deref(),
                now(),
            )
            .map_err(err)
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct BlackholeQuery {
    target: String,
    #[serde(default)]
    wide: bool,
}

/// Whether a target may be blackholed, the addresses it covers, and how many
/// internal hosts talked to them in the last 24 hours: the confirm dialog.
pub async fn check_blackhole(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<BlackholeQuery>,
) -> ApiResult<Response> {
    let out = blocking(move || {
        app.contain
            .check_blackhole(&q.target, q.wide, now())
            .map_err(err)
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct ClientsQuery {
    q: Option<String>,
    limit: Option<usize>,
}

/// One UniFi client for the UI: where it is, whether it is protected, its
/// asset in the inventory and its open containment.
fn client_view(
    c: &secops_contain::UnifiClient,
    snap_protect: &secops_contain::Protected,
    asset: Option<&secops_contain::AssetRef>,
    open: Option<&secops_contain::Record>,
) -> Value {
    let reason = snap_protect.check(&secops_contain::Target {
        mac: Some(c.mac.clone()),
        ip: c.ip.clone(),
    });
    let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
    v["label"] = json!(c.label());
    v["protected"] = json!(reason.is_some());
    v["reason"] = json!(reason);
    v["asset_id"] = json!(asset.map(|a| a.id.clone()));
    v["vendor"] = json!(asset.and_then(|a| a.vendor.clone()).or(c.oui.clone()));
    v["containment"] =
        json!(open.map(|r| json!({"id": r.id, "state": r.state, "action": r.action})));
    v
}

pub async fn clients(
    State(app): State<Arc<App>>,
    _a: Auth,
    ClientAddr(addr): ClientAddr,
    Query(q): Query<ClientsQuery>,
) -> ApiResult<Response> {
    let from = requester(&addr);
    let out = blocking(move || {
        let t = now();
        let snap = app.contain.snapshot(t, false).map_err(err)?;
        let protect = app.contain.protection(&snap, from.as_deref());
        let assets = crate::contain::asset_refs(&app, t);
        let open = app
            .contain
            .list(
                &Filter {
                    states: vec![CState::Active, CState::Pending],
                    limit: 1000,
                    ..Filter::default()
                },
                t,
            )
            .map_err(err)?;
        let needle = q.q.unwrap_or_default().trim().to_ascii_lowercase();
        let rows: Vec<Value> = snap
            .clients
            .iter()
            .filter(|c| {
                needle.is_empty()
                    || [
                        &Some(c.mac.clone()),
                        &c.ip,
                        &c.hostname,
                        &c.name,
                        &c.oui,
                        &c.network,
                    ]
                    .iter()
                    .any(|v| {
                        v.as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                    })
            })
            .take(q.limit.unwrap_or(500).clamp(1, 5000))
            .map(|c| {
                client_view(
                    c,
                    &protect,
                    secops_contain::asset_for_client(c, &assets),
                    open.iter().find(|r| r.mac == c.mac),
                )
            })
            .collect();
        Ok(rows)
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct CandidatesQuery {
    alert: Option<Uuid>,
    incident: Option<Uuid>,
}

/// The devices an alert or incident names (its address and host entities),
/// each with its UniFi client when it has one, for the Contain dialog.
pub async fn candidates(
    State(app): State<Arc<App>>,
    a: Auth,
    ClientAddr(addr): ClientAddr,
    Query(q): Query<CandidatesQuery>,
) -> ApiResult<Response> {
    let caller: Caller = a.caller();
    let from = requester(&addr);
    let out = blocking(move || {
        let t = now();
        let entities = match (q.alert, q.incident) {
            (Some(id), _) => secops_case::get_alert(&app.db(), id, &caller)?.entities,
            (None, Some(id)) => {
                secops_case::get_incident(&app.db(), id, &caller, t)?
                    .incident
                    .incident
                    .entities
            }
            (None, None) => return Err(ApiError::bad("give alert or incident")),
        };
        if !app.contain.enabled() {
            return Ok(json!({"enabled": false, "candidates": []}));
        }
        let snap = match app.contain.snapshot(t, false) {
            Ok(s) => s,
            Err(e) => {
                return Ok(json!({"enabled": true, "error": e.to_string(), "candidates": []}));
            }
        };
        let protect = app.contain.protection(&snap, from.as_deref());
        let mut out = Vec::new();
        for e in entities {
            let client = match e.kind {
                EntityKind::Ip => snap.client_by_ip(&e.value),
                EntityKind::Host => snap.clients.iter().find(|c| {
                    [&c.hostname, &c.name].iter().any(|n| {
                        n.as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(&e.value))
                    })
                }),
                _ => continue,
            };
            let open = match client {
                Some(c) => app.contain.open_for(&c.mac, t).map_err(err)?,
                None => None,
            };
            out.push(json!({
                "entity": e,
                "client": client.map(|c| client_view(c, &protect, None, open.as_ref())),
            }));
        }
        Ok(json!({"enabled": true, "candidates": out}))
    })
    .await?;
    Ok(Json(out).into_response())
}

/// `GET /api/contain/asset/{id}`: where an inventory asset is connected, by
/// its MAC (or its address when it has none), and its containments.
pub async fn asset(
    State(app): State<Arc<App>>,
    _a: Auth,
    ClientAddr(addr): ClientAddr,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let from = requester(&addr);
    let out = blocking(move || {
        let t = now();
        let found = app.ndr.asset(&id, t);
        let aref = match &found {
            Some(a) => secops_contain::AssetRef {
                id: a.id.clone(),
                mac: a.mac.clone(),
                ip: a.ip.clone(),
                ips: a.ips.clone(),
                vendor: a.vendor.clone(),
                hostname: a.hostname.clone(),
            },
            None => match secops_contain::normalize_mac(&id) {
                Some(m) => secops_contain::AssetRef {
                    id: m.clone(),
                    mac: Some(m),
                    ..Default::default()
                },
                None => return Err(ApiError::not_found(&format!("asset {id}"))),
            },
        };
        let history = |mac: &str| {
            app.contain.list(
                &Filter {
                    mac: Some(mac.to_owned()),
                    limit: 20,
                    ..Filter::default()
                },
                t,
            )
        };
        let mut out = json!({
            "enabled": app.contain.enabled(),
            "asset_id": aref.id,
            "mac": aref.mac,
            "client": null,
            "matched_by": null,
            "protected": false,
            "reason": null,
            "open": null,
            "containments": aref.mac.as_deref().map(history).transpose().map_err(err)?.unwrap_or_default(),
        });
        if !app.contain.enabled() {
            return Ok(out);
        }
        let snap = match app.contain.snapshot(t, false) {
            Ok(s) => s,
            Err(e) => {
                out["error"] = json!(e.to_string());
                return Ok(out);
            }
        };
        let protect = app.contain.protection(&snap, from.as_deref());
        if let Some((c, how)) = client_for_asset(&aref, &snap) {
            let list = history(&c.mac).map_err(err)?;
            let open = list
                .iter()
                .find(|r| matches!(r.state, CState::Active | CState::Pending))
                .cloned();
            let reason = protect.check(&secops_contain::Target {
                mac: Some(c.mac.clone()),
                ip: c.ip.clone(),
            });
            out["client"] = json!(c);
            out["label"] = json!(c.label());
            out["matched_by"] = json!(how);
            out["protected"] = json!(reason.is_some());
            out["reason"] = json!(reason);
            out["open"] = json!(open);
            out["containments"] = json!(list);
        } else if let Some(m) = &aref.mac {
            let reason = protect.check(&secops_contain::Target {
                mac: Some(m.clone()),
                ip: aref.ip.clone(),
            });
            out["protected"] = json!(reason.is_some());
            out["reason"] = json!(reason);
        }
        Ok(out)
    })
    .await?;
    Ok(Json(out).into_response())
}

/// Mails a containment now in force, as the analyst's console action.
fn notify_console(app: &App, r: &secops_contain::store::Record) {
    let target = if r.label.is_empty() {
        r.mac.clone()
    } else {
        r.label.clone()
    };
    let by = r.approved_by.as_deref().unwrap_or(&r.requested_by);
    let text = format!("{} {} for {} minutes", r.action.as_str(), target, r.minutes);
    crate::notify::on_console(
        app,
        r.id,
        r.action.as_str(),
        &text,
        by,
        vec![target],
        r.incident_id,
    );
}
