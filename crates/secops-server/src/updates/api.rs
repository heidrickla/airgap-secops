//! `/api/updates/*`: the Updates page, the appliances' helpers, and the agents' updates
//! (`/api/agent/update/*`). Reads need a viewer; every change needs an admin and is audited.

use super::observer::{self, component};
use super::store;
use super::{alert, audit, bundles};
use crate::api::edr::AgentAuth;
use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{FromRequestParts, Multipart, Path, Query, State};
use axum::http::{StatusCode, request::Parts};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use secops_core::Severity;
use secops_update::protocol::{AgentReport, Checkin, Kind, Outcome, Report, SignedManifest};
use secops_update::rings::{self, RingId, Rollout, RolloutStatus, Settings};
use secops_update::window::Window;
use secops_update::{FileKind, Snapshot, Version};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::OffsetDateTime;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/updates/health", get(health))
        .route("/api/updates/summary", get(summary))
        .route("/api/updates/boxes", get(boxes))
        .route("/api/updates/boxes/{name}/patch-now", post(patch_now))
        .route(
            "/api/updates/rollouts",
            get(list_rollouts).post(create_rollout),
        )
        .route("/api/updates/rollouts/{id}", get(get_rollout))
        .route("/api/updates/rollouts/{id}/approve", post(approve))
        .route("/api/updates/rollouts/{id}/cancel", post(cancel))
        .route("/api/updates/rollouts/{id}/retry", post(retry))
        .route("/api/updates/settings", get(get_settings).put(put_settings))
        .route("/api/updates/bundles", get(list_bundles))
        .route("/api/updates/bundles/fetch", post(fetch_now))
        .route("/api/updates/vulns", get(vulns))
        .route("/api/updates/news", get(news))
        .route("/api/updates/news/ack", post(ack_news))
        .route("/api/updates/history", get(history))
        .route("/api/updates/appliance/checkin", post(appliance_checkin))
        .route("/api/updates/appliance/report", post(appliance_report))
        .route(
            "/api/updates/appliance/bundle/{sha}/manifest",
            get(appliance_manifest),
        )
        .route(
            "/api/updates/appliance/bundle/{sha}/file/{kind}",
            get(appliance_file),
        )
}

/// Bundle uploads, which take large bodies (`updates.max_bundle_mb`).
pub fn upload_routes() -> Router<Arc<App>> {
    Router::new().route("/api/updates/bundles", post(upload_bundle))
}

/// Agent update routes; they take the usual agent credentials.
pub fn agent_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/agent/update/{sha}/manifest", get(agent_manifest))
        .route("/api/agent/update/{sha}/file", get(agent_file))
        .route("/api/agent/update/report", post(agent_report))
}

fn now() -> i64 {
    super::now()
}

/// The update helper on an appliance, by the appliance token.
pub struct ApplianceAuth;

impl FromRequestParts<Arc<App>> for ApplianceAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiError> {
        let unauth = || ApiError::new(StatusCode::UNAUTHORIZED, "appliance token required");
        let file = app
            .cfg
            .updates
            .appliance_token_file
            .as_ref()
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "appliance check-ins are not set up")
            })?;
        let want = std::fs::read_to_string(file).map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "the appliance token is unreadable",
            )
        })?;
        let want = want.trim();
        let sent = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(unauth)?;
        if want.is_empty() || !crate::util::same_secret(sent.trim(), want) {
            return Err(unauth());
        }
        Ok(ApplianceAuth)
    }
}

/// `GET /api/updates/health`: what the helper's post-flight reads. No secrets, no session.
async fn health(State(app): State<Arc<App>>) -> ApiResult<Response> {
    let a = app.clone();
    let (db, st) = blocking(move || {
        let db = a
            .db()
            .query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .is_ok();
        let st = std::fs::read_dir(&a.cfg.data_dir).is_ok();
        Ok((db, st))
    })
    .await?;
    let status = if db && st { "ok" } else { "degraded" };
    let code = if db && st {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Ok((
        code,
        Json(
            json!({"status": status, "version": env!("CARGO_PKG_VERSION"), "db": db, "store": st}),
        ),
    )
        .into_response())
}

fn window_of(v: &Value) -> Option<Window> {
    serde_json::from_value(v.clone()).ok()
}

fn ts(t: i64) -> String {
    OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Per box: the vulnerability hits now, and the ones the probed snapshot fixes.
fn box_vulns(app: &App, b: &store::BoxRow) -> Vec<Value> {
    if b.packages.is_empty() {
        return vec![];
    }
    let hits = app
        .intel
        .match_packages("arch", &b.packages)
        .unwrap_or_default();
    let mut after = b.packages.clone();
    let pending: Vec<(String, String)> = b
        .pending
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    Some((p["name"].as_str()?.to_owned(), p["to"].as_str()?.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default();
    for (n, v) in &pending {
        match after.iter_mut().find(|(an, _)| an == n) {
            Some(x) => x.1 = v.clone(),
            None => after.push((n.clone(), v.clone())),
        }
    }
    let still: Vec<(String, String)> = app
        .intel
        .match_packages("arch", &after)
        .unwrap_or_default()
        .into_iter()
        .map(|h| (h.package, h.advisory))
        .collect();
    hits.into_iter()
        .map(|h| {
            let fixed_by = (!pending.is_empty()
                && !still
                    .iter()
                    .any(|(p, a)| *p == h.package && *a == h.advisory))
            .then(|| b.probe_snapshot.clone())
            .flatten();
            json!({
                "box": b.name, "package": h.package, "installed": h.installed, "fixed": h.fixed,
                "cves": h.cves, "severity": h.severity, "advisory": h.advisory, "kev": h.kev,
                "kev_due": h.kev_due, "fixed_by_snapshot": fixed_by,
            })
        })
        .collect()
}

fn vuln_list(app: &App, boxes: &[store::BoxRow]) -> Vec<Value> {
    boxes.iter().flat_map(|b| box_vulns(app, b)).collect()
}

fn unacked_news(conn: &rusqlite::Connection, boxes: &[store::BoxRow]) -> Vec<Value> {
    let acked: Vec<String> = store::acks(conn)
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.0)
        .collect();
    let mut by_link: BTreeMap<String, Value> = BTreeMap::new();
    for b in boxes {
        for n in b.held.as_array().into_iter().flatten() {
            let Some(link) = n["link"].as_str() else {
                continue;
            };
            let e = by_link.entry(link.into()).or_insert_with(|| {
                json!({"title": n["title"], "link": link, "published": n["published"],
                       "acknowledged": acked.iter().any(|a| a == link), "boxes": []})
            });
            if let Some(a) = e["boxes"].as_array_mut() {
                a.push(json!(b.name));
            }
        }
    }
    by_link.into_values().collect()
}

async fn summary(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || {
        let (boxes, active, bundles, news) = {
            let c = app.db();
            let b = store::boxes(&c)?;
            let n = unacked_news(&c, &b);
            (b, store::active_rollouts(&c)?, store::bundles(&c)?, n)
        };
        let vulns = vuln_list(&app, &boxes);
        let fixable = vulns.iter().filter(|v| !v["fixed_by_snapshot"].is_null()).count();
        let pending: usize = boxes
            .iter()
            .map(|b| b.pending.as_array().map_or(0, |a| a.len()))
            .sum();
        Ok(json!({
            "boxes": boxes.len(),
            "os_updates_available": pending,
            "os_security_updates": fixable,
            "vulnerable_packages": vulns.len(),
            "boxes_failing": boxes.iter().filter(|b| matches!(b.last_outcome.as_deref(), Some("failed" | "rolled_back" | "rollback_failed"))).count(),
            "reboot_required": boxes.iter().filter(|b| b.reboot_required).count(),
            "held_news": news.iter().filter(|n| n["acknowledged"] == false).count(),
            "active_rollouts": active.len(),
            "bundles": bundles.len(),
            "latest_bundle": bundles.first().map(|b| b.version.clone()),
            "key_pinned": app.cfg.updates.key().is_ok(),
            "fetch_enabled": app.cfg.updates.fetch_url.is_some(),
        }))
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn boxes(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || {
        let c = app.db();
        let settings = store::settings(&c);
        let obs = observer::observer(&app, &c, false);
        let now_t = OffsetDateTime::now_utc();
        let boxes: Vec<Value> = obs
            .boxes
            .iter()
            .map(|b| {
                let mut v = serde_json::to_value(b).unwrap_or_default();
                v["ring"] = json!(observer::ring_of(&obs, &settings, b).map(|r| r.as_str()));
                v["next_window"] = json!(window_of(&b.window).map(|w| ts(w.next_open(now_t).unix_timestamp())));
                v["pending_count"] = json!(b.pending.as_array().map_or(0, |a| a.len()));
                v["last_checkin_at"] = json!(ts(b.last_checkin));
                v["stale"] = json!(obs.now - b.last_checkin > obs.stale_secs);
                v
            })
            .collect();
        let agents: Vec<Value> = obs
            .agents
            .iter()
            .filter(|a| !a.revoked)
            .map(|a| {
                let last = store::last_agent_result(&c, &a.id).ok().flatten();
                json!({"id": a.id, "hostname": a.hostname, "os": a.os, "version": a.version,
                       "online": a.online,
                       "last_result": last.as_ref().map(|l| format!("{} {}", l.0, l.1)),
                       "last_result_at": last.map(|l| ts(l.2))})
            })
            .collect();
        Ok(json!({"boxes": boxes, "agents": agents, "canary": obs.canary(settings.canary.as_deref())}))
    })
    .await?;
    Ok(Json(v).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    confirm: String,
}

/// `POST /api/updates/boxes/{name}/patch-now`: the box applies its OS target and reboots at
/// its next check-in, without waiting for its window or its ring. The body must repeat the
/// box's name.
async fn patch_now(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
    Json(body): Json<Confirm>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if body.confirm != name {
        return Err(ApiError::bad("type the box's name to confirm"));
    }
    let v = blocking(move || {
        let (b, target) = {
            let c = app.db();
            let b = store::get_box(&c, &name)?.ok_or_else(|| ApiError::not_found("box"))?;
            let target = newest_os_target(&c).ok_or_else(|| {
                ApiError::conflict("start an OS rollout first: patch now applies its target")
            })?;
            store::set_patch_now(&c, &name, true)?;
            (b, target)
        };
        let mut detail = format!("apply {target} and reboot now");
        if b.role == "server" && app.cfg.updates.requests_dir.is_some() {
            let snap: Snapshot = target.parse().map_err(ApiError::bad)?;
            let id = observer::write_request(
                &app,
                None,
                secops_update::request::Action::OsNow { snapshot: snap },
            )
            .map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
            detail.push_str(&format!(" (request {id})"));
        }
        audit(&app, &s.username, "updates.patch_now", &name, &detail);
        Ok(json!({"box": name, "target": target}))
    })
    .await?;
    Ok(Json(v).into_response())
}

fn newest_os_target(c: &rusqlite::Connection) -> Option<String> {
    store::rollouts(c, 50)
        .ok()?
        .into_iter()
        // A halted rollout's target still counts: patch now is the operator's explicit choice.
        .find(|r| r.kind == Kind::Os && r.status != RolloutStatus::Cancelled)
        .map(|r| r.target)
}

async fn list_rollouts(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || Ok(store::rollouts(&app.db(), 100)?)).await?;
    Ok(Json(json!({"rollouts": v})).into_response())
}

async fn get_rollout(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || {
        let c = app.db();
        let r = store::rollout(&c, &id)?.ok_or_else(|| ApiError::not_found("rollout"))?;
        let reports = store::reports(&c, None, Some(&id), 0, 500)?;
        Ok(json!({"rollout": r, "reports": reports}))
    })
    .await?;
    Ok(Json(v).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRollout {
    kind: Kind,
    /// The snapshot date, for `os`.
    #[serde(default)]
    target: Option<String>,
    /// The bundle's sha256, for `app`.
    #[serde(default)]
    bundle: Option<String>,
    /// Going back on purpose: allows an older snapshot or version.
    #[serde(default)]
    rollback: bool,
}

fn rollout_id() -> String {
    format!("r-{}", &uuid::Uuid::now_v7().simple().to_string()[..20])
}

/// Checks a new rollout against what is installed. A target older than what is installed
/// is refused unless the rollout is marked as a rollback.
pub fn plan_rollout(
    c: &rusqlite::Connection,
    body: &NewRolloutPlan,
    user: &str,
    today: time::Date,
) -> Result<Rollout, ApiError> {
    if store::active_rollouts(c)?
        .iter()
        .any(|r| r.kind == body.kind)
    {
        return Err(ApiError::conflict(format!(
            "a {} rollout is already running: cancel it first",
            body.kind.as_str()
        )));
    }
    let boxes = store::boxes(c)?;
    let mut r = match body.kind {
        Kind::Os => {
            let t = body
                .target
                .as_deref()
                .ok_or_else(|| ApiError::bad("an OS rollout needs a target snapshot date"))?;
            let snap: Snapshot = t.parse().map_err(ApiError::bad)?;
            if snap.date() > today {
                return Err(ApiError::bad("the snapshot date is in the future"));
            }
            let newest = boxes
                .iter()
                .filter_map(|b| b.os_snapshot.as_deref()?.parse::<Snapshot>().ok())
                .max();
            if let Some(n) = newest
                && snap < n
                && !body.rollback
            {
                return Err(ApiError::conflict(format!(
                    "{snap} is older than {n}, which boxes run: mark it as a rollback to go back"
                )));
            }
            Rollout::new(&rollout_id(), Kind::Os, &snap.to_string(), user, now())
        }
        Kind::App => {
            let sha = body
                .bundle
                .as_deref()
                .ok_or_else(|| ApiError::bad("an application rollout needs a bundle"))?;
            let b = store::bundle(c, sha)?.ok_or_else(|| ApiError::not_found("bundle"))?;
            let v: Version = b.version.parse().map_err(ApiError::bad)?;
            let installed = boxes
                .iter()
                .filter(|x| x.role == "server")
                .filter_map(|x| x.versions.get("server")?.as_str()?.parse::<Version>().ok())
                .max();
            if let Some(i) = installed {
                if v < i && !body.rollback {
                    return Err(ApiError::conflict(format!(
                        "{v} is older than the installed {i}: mark it as a rollback to go back"
                    )));
                }
                if v >= i && body.rollback {
                    return Err(ApiError::bad(format!(
                        "{v} is not older than the installed {i}"
                    )));
                }
            }
            let mut r = Rollout::new(&rollout_id(), Kind::App, &v.to_string(), user, now());
            r.bundle = Some(b.sha256);
            r
        }
    };
    r.rollback = body.rollback;
    Ok(r)
}

pub struct NewRolloutPlan {
    pub kind: Kind,
    pub target: Option<String>,
    pub bundle: Option<String>,
    pub rollback: bool,
}

async fn create_rollout(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(body): Json<NewRollout>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let v = blocking(move || {
        let plan = NewRolloutPlan {
            kind: body.kind,
            target: body.target,
            bundle: body.bundle,
            rollback: body.rollback,
        };
        let r = {
            let c = app.db();
            let r = plan_rollout(&c, &plan, &s.username, OffsetDateTime::now_utc().date())?;
            store::save_rollout(&c, &r)?;
            r
        };
        audit(
            &app,
            &s.username,
            "updates.rollout_created",
            &r.id,
            &format!(
                "{} {}{}",
                r.kind.as_str(),
                r.target,
                if r.rollback { " (rollback)" } else { "" }
            ),
        );
        observer::advance_all(&app);
        Ok(store::rollout(&app.db(), &r.id)?)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!({"rollout": v}))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RingBody {
    ring: String,
}

async fn approve(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(body): Json<RingBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let ring = RingId::parse(&body.ring).ok_or_else(|| ApiError::bad("unknown ring"))?;
    change(app, id, s.username, "updates.ring_approved", move |r, u| {
        rings::approve(r, ring, u, now())
    })
    .await
}

async fn cancel(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    change(app, id, s.username, "updates.rollout_cancelled", |r, u| {
        rings::cancel(r, u)
    })
    .await
}

async fn retry(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    change(app, id, s.username, "updates.rollout_retried", |r, _| {
        rings::retry(r)
    })
    .await
}

async fn change(
    app: Arc<App>,
    id: String,
    user: String,
    action: &'static str,
    f: impl FnOnce(&mut Rollout, &str) -> Result<(), String> + Send + 'static,
) -> ApiResult<Response> {
    let v = blocking(move || {
        {
            let c = app.db();
            let mut r = store::rollout(&c, &id)?.ok_or_else(|| ApiError::not_found("rollout"))?;
            f(&mut r, &user).map_err(ApiError::conflict)?;
            store::save_rollout(&c, &r)?;
        }
        audit(&app, &user, action, &id, "");
        observer::advance_all(&app);
        Ok(store::rollout(&app.db(), &id)?)
    })
    .await?;
    Ok(Json(json!({"rollout": v})).into_response())
}

async fn get_settings(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || Ok(store::settings(&app.db()))).await?;
    Ok(Json(v).into_response())
}

async fn put_settings(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(body): Json<Settings>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    body.validate().map_err(ApiError::bad)?;
    let v = blocking(move || {
        store::save_settings(&app.db(), &body)?;
        audit(
            &app,
            &s.username,
            "updates.settings_changed",
            "rings",
            &serde_json::to_string(&body).unwrap_or_default(),
        );
        Ok(body)
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn list_bundles(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let key_id = app.cfg.updates.key().ok().map(|k| k.key_id());
    let v = blocking(move || Ok(store::bundles(&app.db())?)).await?;
    Ok(Json(json!({"bundles": v, "key_id": key_id})).into_response())
}

/// `POST /api/updates/bundles`: a multipart form with `file`, the `.agb` bundle.
async fn upload_bundle(
    State(app): State<Arc<App>>,
    a: Auth,
    mut form: Multipart,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let mut data = None;
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|e| ApiError::bad(format!("bad form: {e}")))?
    {
        if field.name() == Some("file") {
            data = Some(
                field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad(format!("reading the file: {e}")))?,
            );
        }
    }
    let data = data.ok_or_else(|| ApiError::bad("the form needs a file"))?;
    let v = blocking(move || {
        bundles::accept_bytes(&app, &data, "upload", &s.username).map_err(ApiError::bad)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!({"bundle": v}))).into_response())
}

async fn fetch_now(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let url = app.cfg.updates.fetch_url.clone().ok_or_else(|| {
        ApiError::conflict("fetching is off: set updates.fetch_url to turn it on")
    })?;
    audit(&app, &s.username, "updates.fetch", &url, "");
    let b = bundles::fetch(&app, &url).await.map_err(ApiError::bad)?;
    Ok(Json(json!({"bundle": b})).into_response())
}

async fn vulns(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || {
        let boxes = store::boxes(&app.db())?;
        Ok(vuln_list(&app, &boxes))
    })
    .await?;
    Ok(Json(json!({"vulns": v})).into_response())
}

async fn news(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || {
        let c = app.db();
        let boxes = store::boxes(&c)?;
        Ok(unacked_news(&c, &boxes))
    })
    .await?;
    Ok(Json(json!({"news": v})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    link: String,
    title: String,
}

/// `POST /api/updates/news/ack`: the operator has done what an Arch news item asks; boxes
/// held by it may go on at their next check-in.
async fn ack_news(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(body): Json<Ack>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !body.link.starts_with("https://") || body.link.len() > 500 || body.title.len() > 500 {
        return Err(ApiError::bad("the link must be an https:// news link"));
    }
    blocking(move || {
        store::ack(&app.db(), &body.link, &body.title, &s.username, now())?;
        audit(
            &app,
            &s.username,
            "updates.news_acknowledged",
            &body.link,
            &body.title,
        );
        Ok(())
    })
    .await?;
    Ok(Json(json!({"ok": true})).into_response())
}

#[derive(Deserialize)]
struct HistoryQuery {
    #[serde(rename = "box")]
    name: Option<String>,
    rollout: Option<String>,
    limit: Option<usize>,
}

async fn history(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Response> {
    a.require(Role::Viewer)?;
    let v = blocking(move || {
        Ok(store::reports(
            &app.db(),
            q.name.as_deref(),
            q.rollout.as_deref(),
            0,
            q.limit.unwrap_or(200).min(2000),
        )?)
    })
    .await?;
    Ok(Json(json!({"history": v})).into_response())
}

async fn appliance_checkin(
    State(app): State<Arc<App>>,
    _a: ApplianceAuth,
    Json(ck): Json<Checkin>,
) -> ApiResult<Response> {
    if !secops_update::protocol::is_name(&ck.name) {
        return Err(ApiError::bad("bad box name"));
    }
    let v = blocking(move || {
        let resp = {
            let c = app.db();
            store::checkin(&c, &ck, now()).map_err(ApiError::conflict)?;
            let b = store::get_box(&c, &ck.name)?.ok_or_else(|| ApiError::not_found("box"))?;
            let mut resp = observer::checkin_response(&app, &c, &b);
            if b.patch_now {
                if resp.os_target.is_none() {
                    resp.os_target = newest_os_target(&c).and_then(|t| t.parse().ok());
                }
                // One shot: delivered once, then cleared.
                store::set_patch_now(&c, &ck.name, false)?;
            }
            resp
        };
        for n in &ck.held {
            if resp.acknowledged.contains(&n.link) {
                continue;
            }
            alert(
                &app,
                Some(&format!("news:{}", n.link)),
                "held-for-news",
                Severity::Medium,
                &format!("Updates held for Arch news: {}", n.title),
                Some(&ck.name),
                &format!(
                    "OS updates are held until an operator reads this Arch news item, does what it asks and acknowledges it on the Updates page: {} ({})",
                    n.title, n.link
                ),
            );
        }
        Ok(resp)
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn appliance_report(
    State(app): State<Arc<App>>,
    _a: ApplianceAuth,
    Json(r): Json<Report>,
) -> ApiResult<Response> {
    if !secops_update::protocol::is_name(&r.name) {
        return Err(ApiError::bad("bad box name"));
    }
    blocking(move || {
        {
            let c = app.db();
            if store::get_box(&c, &r.name)?.is_none() {
                return Err(ApiError::not_found("box (check in first)"));
            }
            store::add_report(&c, &r, now())?;
        }
        let step = serde_json::to_value(r.step).unwrap_or_default();
        let step = step.as_str().unwrap_or("");
        let what = format!("{} update to {}", r.kind.as_str(), r.target);
        match r.outcome {
            Outcome::RollbackFailed => alert(
                &app,
                None,
                "rollback-failed",
                Severity::Critical,
                &format!("Update rollback failed on {}", r.name),
                Some(&r.name),
                &format!("The {what} failed at {step} and the rollback failed too: {}. The box needs someone now.", r.detail),
            ),
            o if o.is_failure() => alert(
                &app,
                None,
                "update-failed",
                Severity::High,
                &format!("Update failed on {}", r.name),
                Some(&r.name),
                &format!("The {what} failed at {step}{}: {}", if o == Outcome::RolledBack { " and was rolled back" } else { "" }, r.detail),
            ),
            Outcome::Held => alert(
                &app,
                Some(&format!("held:{}:{}", r.name, r.target)),
                "update-held",
                Severity::Medium,
                &format!("Update held on {}", r.name),
                Some(&r.name),
                &format!("The {what} is held: {}", r.detail),
            ),
            _ => {}
        }
        if r.outcome.is_failure() || step == "done" {
            observer::advance_all(&app);
        }
        Ok(())
    })
    .await?;
    Ok(Json(json!({"ok": true})).into_response())
}

fn signed_manifest(app: &App, sha: &str) -> ApiResult<SignedManifest> {
    let b = bundles::open(app, sha).map_err(|e| ApiError::new(StatusCode::NOT_FOUND, e))?;
    Ok(SignedManifest::new(&b.manifest_raw, &b.signature))
}

fn file_bytes(app: &App, sha: &str, kind: FileKind) -> ApiResult<Response> {
    let b = bundles::open(app, sha).map_err(|e| ApiError::new(StatusCode::NOT_FOUND, e))?;
    let data = b
        .read_kind(kind)
        .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
        data,
    )
        .into_response())
}

async fn appliance_manifest(
    State(app): State<Arc<App>>,
    _a: ApplianceAuth,
    Path(sha): Path<String>,
) -> ApiResult<Response> {
    let v = blocking(move || signed_manifest(&app, &sha)).await?;
    Ok(Json(v).into_response())
}

async fn appliance_file(
    State(app): State<Arc<App>>,
    _a: ApplianceAuth,
    Path((sha, kind)): Path<(String, String)>,
) -> ApiResult<Response> {
    let kind = FileKind::parse(&kind).ok_or_else(|| ApiError::bad("unknown file kind"))?;
    if !kind.is_binary() || component_of(kind).is_none() {
        return Err(ApiError::bad("appliances fetch the sensor binary only"));
    }
    blocking(move || file_bytes(&app, &sha, kind)).await
}

fn component_of(kind: FileKind) -> Option<&'static str> {
    match kind {
        FileKind::Sensor => component("sensor"),
        _ => None,
    }
}

async fn agent_manifest(
    State(app): State<Arc<App>>,
    AgentAuth(_agent): AgentAuth,
    Path(sha): Path<String>,
) -> ApiResult<Response> {
    let v = blocking(move || signed_manifest(&app, &sha)).await?;
    Ok(Json(v).into_response())
}

async fn agent_file(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
    Path(sha): Path<String>,
) -> ApiResult<Response> {
    blocking(move || {
        let kind = observer::agent_file_kind(&app, &agent.id);
        file_bytes(&app, &sha, kind)
    })
    .await
}

async fn agent_report(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
    Json(r): Json<AgentReport>,
) -> ApiResult<Response> {
    if !matches!(r.result.as_str(), "confirmed" | "reverted" | "failed") {
        return Err(ApiError::bad(
            "result must be confirmed, reverted or failed",
        ));
    }
    blocking(move || {
        store::add_agent_result(&app.db(), &agent.id, &r, now())?;
        audit(
            &app,
            &format!("agent:{}", agent.hostname),
            "updates.agent_result",
            &agent.id,
            &format!(
                "{} {} (from {}): {}",
                r.result, r.version, r.previous, r.reason
            ),
        );
        if r.result != "confirmed" {
            alert(
                &app,
                None,
                "agent-update-failed",
                Severity::High,
                &format!("Agent update {} on {}", r.result, agent.hostname),
                Some(&agent.hostname),
                &format!(
                    "The agent update to {} {}: {}",
                    r.version, r.result, r.reason
                ),
            );
            observer::advance_all(&app);
        }
        Ok(())
    })
    .await?;
    Ok(Json(json!({"ok": true})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_update::window::Window;

    fn plan(
        kind: Kind,
        target: Option<&str>,
        bundle: Option<&str>,
        rollback: bool,
    ) -> NewRolloutPlan {
        NewRolloutPlan {
            kind,
            target: target.map(Into::into),
            bundle: bundle.map(Into::into),
            rollback,
        }
    }

    fn setup() -> rusqlite::Connection {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        store::init(&c).unwrap();
        store::checkin(
            &c,
            &Checkin {
                name: "soc".into(),
                role: secops_update::health::Role::Server,
                os_snapshot: Some("2026-12-01".parse().unwrap()),
                versions: [("server".to_string(), "0.2.0".to_string())].into(),
                window: Window::default(),
                reboot_required: false,
                probe_snapshot: None,
                pending: vec![],
                packages: vec![],
                held: vec![],
            },
            1,
        )
        .unwrap();
        for (sha, v) in [("a".repeat(64), "0.1.0"), ("b".repeat(64), "0.3.0")] {
            store::add_bundle(
                &c,
                &store::BundleRow {
                    sha256: sha,
                    version: v.into(),
                    received: 1,
                    source: "upload".into(),
                    size: 1,
                    manifest: json!({}),
                },
            )
            .unwrap();
        }
        c
    }

    #[test]
    fn downgrades_need_an_explicit_rollback() {
        let c = setup();
        let today = time::macros::date!(2026 - 12 - 15);
        let old = "a".repeat(64);
        let e = plan_rollout(
            &c,
            &plan(Kind::App, None, Some(&old), false),
            "admin",
            today,
        )
        .unwrap_err();
        assert_eq!(e.status, StatusCode::CONFLICT);
        let r = plan_rollout(&c, &plan(Kind::App, None, Some(&old), true), "admin", today).unwrap();
        assert!(r.rollback);
        assert_eq!(r.target, "0.1.0");
        let new = "b".repeat(64);
        assert!(
            plan_rollout(&c, &plan(Kind::App, None, Some(&new), true), "admin", today).is_err()
        );
        assert!(
            plan_rollout(
                &c,
                &plan(Kind::App, None, Some(&new), false),
                "admin",
                today
            )
            .is_ok()
        );
        let e = plan_rollout(
            &c,
            &plan(Kind::Os, Some("2026-11-01"), None, false),
            "admin",
            today,
        )
        .unwrap_err();
        assert_eq!(e.status, StatusCode::CONFLICT);
        assert!(
            plan_rollout(
                &c,
                &plan(Kind::Os, Some("2026-11-01"), None, true),
                "admin",
                today
            )
            .is_ok()
        );
        assert!(
            plan_rollout(
                &c,
                &plan(Kind::Os, Some("2026-12-20"), None, false),
                "admin",
                today
            )
            .is_err()
        );
        let r = plan_rollout(
            &c,
            &plan(Kind::Os, Some("2026-12-14"), None, false),
            "admin",
            today,
        )
        .unwrap();
        store::save_rollout(&c, &r).unwrap();
        let e = plan_rollout(
            &c,
            &plan(Kind::Os, Some("2026-12-14"), None, false),
            "admin",
            today,
        )
        .unwrap_err();
        assert_eq!(e.status, StatusCode::CONFLICT, "one OS rollout at a time");
    }
}
