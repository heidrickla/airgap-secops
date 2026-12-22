//! `/api/noise/*`: ingest filters, suppressions, throttles, known-good lists,
//! edge filters, the noise report and the change log (docs/API.md, Noise).
//! Viewers read; analysts dry-run and manage suppressions; admins manage
//! ingest filters, throttles, known-good lists and edge filters. Every change
//! is audited as `noise.*`.

use crate::app::App;
use crate::auth::Role;
use crate::edr::edr_error;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rusqlite::params;
use secops_core::edge::{EdgeFilter, parse_capture_filter};
use secops_core::{Event, TimeRange};
use secops_filter::baseline::{self, Status};
use secops_filter::ingest::{FilterInput, FilterRule};
use secops_filter::insight::ReportInput;
use secops_filter::knowngood::ListKind;
use secops_filter::suppress::{Origin, SuppressionInput, Throttle};
use secops_filter::{FilterError, ingest, insight, knowngood, suppress};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/noise/filters", get(filters).post(filter_create))
        .route("/api/noise/filters/dry-run", post(filter_dry_run))
        .route(
            "/api/noise/filters/{id}",
            put(filter_update)
                .patch(filter_toggle)
                .delete(filter_delete),
        )
        .route("/api/noise/filters/{id}/hits", get(filter_hits))
        .route("/api/noise/flush", post(flush))
        .route(
            "/api/noise/suppressions",
            get(suppressions).post(suppression_create),
        )
        .route("/api/noise/suppressions/dry-run", post(suppression_dry_run))
        .route(
            "/api/noise/suppressions/{id}",
            put(suppression_update)
                .patch(suppression_toggle)
                .delete(suppression_delete),
        )
        .route("/api/noise/suppressed", get(suppressed))
        .route("/api/noise/throttles", get(throttles))
        .route(
            "/api/noise/throttles/{rule}",
            put(throttle_put).delete(throttle_delete),
        )
        .route(
            "/api/noise/known-good",
            get(known_good).post(known_good_add),
        )
        .route(
            "/api/noise/known-good/{id}",
            axum::routing::delete(known_good_delete),
        )
        .route("/api/noise/insight", get(report))
        .route("/api/noise/edge", get(edge).put(edge_put))
        .route("/api/noise/edge/check", post(edge_check))
        .route("/api/noise/changes", get(changes))
        .route("/api/noise/baseline", get(baseline_view))
        .route("/api/noise/baseline/run", post(baseline_run))
        .route("/api/noise/baseline/rules/{rule}", put(baseline_rule))
        .route("/api/noise/baseline/{id}/approve", post(baseline_approve))
        .route("/api/noise/baseline/{id}/revoke", post(baseline_revoke))
        .route(
            "/api/noise/baseline/{id}",
            axum::routing::delete(baseline_forget),
        )
}

fn filter_error(e: FilterError) -> ApiError {
    match e {
        FilterError::Invalid(m) => ApiError::bad(m),
        FilterError::NotFound(w) => ApiError::not_found(&w),
        other => anyhow::Error::from(other).into(),
    }
}

fn reload(app: &App) -> ApiResult<()> {
    app.noise_reload().map_err(ApiError::from)
}

fn hours_range(hours: Option<i64>, default: i64, now: OffsetDateTime) -> ApiResult<TimeRange> {
    let h = hours.unwrap_or(default);
    if !(1..=24 * 31).contains(&h) {
        return Err(ApiError::bad("hours is 1 to 744"));
    }
    Ok(TimeRange {
        from: now - Duration::hours(h),
        to: now + Duration::seconds(1),
    })
}

fn summary(v: &impl serde::Serialize) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    if s.len() > 600 {
        format!("{}...", &s[..s.floor_char_boundary(600)])
    } else {
        s
    }
}

// --- ingest filters ------------------------------------------------------------

async fn filters(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let conn = app.db();
        let list = ingest::list(&conn).map_err(filter_error)?;
        let pending = app.noise.filters.pending_hits();
        let day =
            ingest::total_hits(&conn, now - Duration::hours(24), &pending).map_err(filter_error)?;
        let week =
            ingest::total_hits(&conn, now - Duration::days(7), &pending).map_err(filter_error)?;
        let rows: Vec<Value> = list
            .into_iter()
            .map(|r| {
                let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
                v["active"] = json!(r.active(now));
                v["hits_24h"] = json!(day.get(&r.id).copied().unwrap_or_default());
                v["hits_7d"] = json!(week.get(&r.id).copied().unwrap_or_default());
                v
            })
            .collect();
        Ok(Json(json!({
            "enabled": app.noise.cfg.enabled,
            "held": app.noise.filters.held(),
            "overflow": app.noise.filters.overflow(),
            "filters": rows,
        }))
        .into_response())
    })
    .await
}

fn save_filter(
    app: &App,
    user: &str,
    input: FilterInput,
    existing: Option<FilterRule>,
) -> ApiResult<FilterRule> {
    let now = OffsetDateTime::now_utc();
    let rule = input.into_rule(user, now, existing.as_ref());
    {
        let conn = app.db();
        if existing.is_none()
            && ingest::get(&conn, &rule.id)
                .map_err(filter_error)?
                .is_some()
        {
            return Err(ApiError::conflict(format!("a filter {} exists", rule.id)));
        }
        ingest::put(&conn, &rule, user, now).map_err(filter_error)?;
    }
    reload(app)?;
    Ok(rule)
}

async fn filter_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<FilterInput>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let r = save_filter(&app, &user, b, None)?;
        app.audit(&user, "noise.filter.create", &r.id, &summary(&r));
        Ok((StatusCode::CREATED, Json(r)).into_response())
    })
    .await
}

async fn filter_update(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(mut b): Json<FilterInput>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let old = ingest::get(&app.db(), &id)
            .map_err(filter_error)?
            .ok_or_else(|| ApiError::not_found("filter"))?;
        b.id = id.clone();
        let r = save_filter(&app, &user, b, Some(old))?;
        app.audit(&user, "noise.filter.update", &r.id, &summary(&r));
        Ok(Json(r).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct Toggle {
    enabled: bool,
}

async fn filter_toggle(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(t): Json<Toggle>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let mut r = {
            let conn = app.db();
            let mut r = ingest::get(&conn, &id)
                .map_err(filter_error)?
                .ok_or_else(|| ApiError::not_found("filter"))?;
            r.enabled = t.enabled;
            ingest::put(&conn, &r, &user, OffsetDateTime::now_utc()).map_err(filter_error)?;
            r
        };
        reload(&app)?;
        let what = if t.enabled { "enabled" } else { "disabled" };
        app.audit(&user, "noise.filter.toggle", &id, what);
        r.enabled = t.enabled;
        Ok(Json(r).into_response())
    })
    .await
}

async fn filter_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let r = ingest::delete(&app.db(), &id).map_err(filter_error)?;
        reload(&app)?;
        app.audit(&user, "noise.filter.delete", &id, &summary(&r));
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
struct HoursQuery {
    hours: Option<i64>,
}

async fn filter_hits(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
    Query(q): Query<HoursQuery>,
) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let range = hours_range(q.hours, 48, now)?;
        let mut rows: BTreeMap<i64, ingest::Hits> = ingest::hourly_hits(&app.db(), &id, range.from)
            .map_err(filter_error)?
            .into_iter()
            .collect();
        for (r, hour, h) in app.noise.filters.pending_hits() {
            if r == id {
                let e = rows.entry(hour).or_default();
                e.matched += h.matched;
                e.dropped += h.dropped;
                e.aggregated += h.aggregated;
            }
        }
        let hours: Vec<Value> = rows
            .into_iter()
            .map(|(hour, h)| {
                let t = OffsetDateTime::from_unix_timestamp(hour)
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH)
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default();
                json!({"hour": t, "matched": h.matched, "dropped": h.dropped, "aggregated": h.aggregated})
            })
            .collect();
        Ok(Json(json!({"id": id, "hours": hours})).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct FilterDryRun {
    #[serde(flatten)]
    filter: FilterInput,
    hours: Option<i64>,
}

async fn filter_dry_run(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<FilterDryRun>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let range = hours_range(b.hours, 24, now)?;
        let mut input = b.filter;
        if input.id.trim().is_empty() {
            input.id = "dry-run".into();
        }
        if input.reason.trim().is_empty() {
            input.reason = "dry run".into();
        }
        let rule = input.into_rule(&user, now, None);
        // Events stored in the last second are counted too.
        app.store.commit().map_err(anyhow::Error::from)?;
        let kg = app.noise.known_good();
        let d = ingest::dry_run(
            &rule,
            &app.store,
            &kg,
            range,
            app.noise.cfg.dry_run_max_events,
        )
        .map_err(filter_error)?;
        Ok(Json(d).into_response())
    })
    .await
}

async fn flush(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let n = app.noise_flush();
        app.store.commit().map_err(anyhow::Error::from)?;
        app.audit(
            &user,
            "noise.filter.flush",
            "aggregates",
            &format!("{n} released"),
        );
        Ok(Json(json!({"released": n})).into_response())
    })
    .await
}

// --- suppressions ----------------------------------------------------------------

async fn suppressions(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let conn = app.db();
        let list = suppress::list(&conn).map_err(filter_error)?;
        let day: BTreeMap<String, u64> =
            suppress::suppressed_counts(&conn, now - Duration::hours(24))
                .map_err(filter_error)?
                .into_iter()
                .collect();
        let week: BTreeMap<String, u64> =
            suppress::suppressed_counts(&conn, now - Duration::days(7))
                .map_err(filter_error)?
                .into_iter()
                .collect();
        let rows: Vec<Value> = list
            .into_iter()
            .map(|s| {
                let mut v = serde_json::to_value(&s).unwrap_or(Value::Null);
                v["active"] = json!(s.active(now));
                v["suppressed_24h"] = json!(day.get(&s.id).copied().unwrap_or(0));
                v["suppressed_7d"] = json!(week.get(&s.id).copied().unwrap_or(0));
                v
            })
            .collect();
        Ok(Json(json!({"enabled": app.noise.cfg.enabled, "suppressions": rows})).into_response())
    })
    .await
}

/// A baseline entry is changed only through `/api/noise/baseline`.
fn managed_elsewhere(s: &suppress::Suppression) -> ApiResult<()> {
    if s.origin == Origin::Baseline {
        return Err(ApiError::conflict(format!(
            "{} is a learned baseline entry; revoke it on the Baseline view",
            s.id
        )));
    }
    Ok(())
}

fn save_suppression(
    app: &App,
    user: &str,
    input: SuppressionInput,
    existing: Option<suppress::Suppression>,
) -> ApiResult<suppress::Suppression> {
    let now = OffsetDateTime::now_utc();
    let s = input.into_suppression(user, now, existing.as_ref());
    {
        let conn = app.db();
        if existing.is_none() && suppress::get(&conn, &s.id).map_err(filter_error)?.is_some() {
            return Err(ApiError::conflict(format!("a suppression {} exists", s.id)));
        }
        suppress::put(&conn, &s, now).map_err(filter_error)?;
    }
    reload(app)?;
    Ok(s)
}

async fn suppression_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<SuppressionInput>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let s = save_suppression(&app, &user, b, None)?;
        app.audit(&user, "noise.suppression.create", &s.id, &summary(&s));
        Ok((StatusCode::CREATED, Json(s)).into_response())
    })
    .await
}

async fn suppression_update(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(mut b): Json<SuppressionInput>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let old = suppress::get(&app.db(), &id)
            .map_err(filter_error)?
            .ok_or_else(|| ApiError::not_found("suppression"))?;
        managed_elsewhere(&old)?;
        b.id = id.clone();
        let s = save_suppression(&app, &user, b, Some(old))?;
        app.audit(&user, "noise.suppression.update", &s.id, &summary(&s));
        Ok(Json(s).into_response())
    })
    .await
}

async fn suppression_toggle(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(t): Json<Toggle>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let s = {
            let conn = app.db();
            let mut s = suppress::get(&conn, &id)
                .map_err(filter_error)?
                .ok_or_else(|| ApiError::not_found("suppression"))?;
            managed_elsewhere(&s)?;
            s.enabled = t.enabled;
            suppress::put(&conn, &s, OffsetDateTime::now_utc()).map_err(filter_error)?;
            s
        };
        reload(&app)?;
        let what = if t.enabled { "enabled" } else { "disabled" };
        app.audit(&user, "noise.suppression.toggle", &id, what);
        Ok(Json(s).into_response())
    })
    .await
}

async fn suppression_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let s = {
            let conn = app.db();
            if let Some(s) = suppress::get(&conn, &id).map_err(filter_error)? {
                managed_elsewhere(&s)?;
            }
            suppress::delete(&conn, &id).map_err(filter_error)?
        };
        reload(&app)?;
        app.audit(&user, "noise.suppression.delete", &id, &summary(&s));
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
struct SuppressionDryRun {
    #[serde(flatten)]
    suppression: SuppressionInput,
    hours: Option<i64>,
}

async fn suppression_dry_run(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<SuppressionDryRun>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let range = hours_range(b.hours, 24 * 7, now)?;
        let mut input = b.suppression;
        if input.id.trim().is_empty() {
            input.id = "dry-run".into();
        }
        if input.reason.trim().is_empty() {
            input.reason = "dry run".into();
        }
        let s = input.into_suppression(&user, now, None);
        let kg = app.noise.known_good();
        let d = suppress::dry_run(
            &app.db(),
            &s,
            &|ids| app.alert_events(ids),
            &kg,
            range,
            50_000,
        )
        .map_err(filter_error)?;
        Ok(Json(d).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct SuppressedQuery {
    rule: Option<String>,
    suppression: Option<String>,
    hours: Option<i64>,
    limit: Option<usize>,
}

async fn suppressed(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<SuppressedQuery>,
) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let range = hours_range(q.hours, 24 * 7, now)?;
        let blank = |s: Option<String>| s.filter(|v| !v.trim().is_empty());
        let rule = blank(q.rule);
        let sup = blank(q.suppression);
        let out = suppress::list_suppressed(
            &app.db(),
            rule.as_deref(),
            sup.as_deref(),
            range,
            q.limit.unwrap_or(100).clamp(1, 1000),
        )
        .map_err(filter_error)?;
        Ok(Json(out).into_response())
    })
    .await
}

// --- throttles ---------------------------------------------------------------------

async fn throttles(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let conn = app.db();
        let settings = suppress::list_throttles(&conn).map_err(filter_error)?;
        let windows = suppress::throttle_windows(&conn, now - Duration::days(7), 200)
            .map_err(filter_error)?;
        Ok(Json(json!({
            "default_seconds": app.noise.cfg.throttle_default_seconds,
            "throttles": settings,
            "windows": windows,
        }))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
struct ThrottleBody {
    window_secs: u64,
    #[serde(default)]
    reason: String,
}

async fn throttle_put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(rule): Path<String>,
    Json(b): Json<ThrottleBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let t = Throttle {
            rule_id: rule.clone(),
            window_secs: b.window_secs,
            reason: b.reason.trim().to_owned(),
            author: user.clone(),
            created: OffsetDateTime::now_utc(),
        };
        suppress::put_throttle(&app.db(), &t).map_err(filter_error)?;
        reload(&app)?;
        app.audit(
            &user,
            "noise.throttle.set",
            &rule,
            &format!("{} s: {}", t.window_secs, t.reason),
        );
        Ok(Json(t).into_response())
    })
    .await
}

async fn throttle_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(rule): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        suppress::delete_throttle(&app.db(), &rule).map_err(filter_error)?;
        reload(&app)?;
        app.audit(&user, "noise.throttle.delete", &rule, "");
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

// --- known-good ----------------------------------------------------------------------

#[derive(Deserialize)]
struct KindQuery {
    kind: Option<String>,
}

async fn known_good(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<KindQuery>,
) -> ApiResult<Response> {
    blocking(move || {
        let kind = match q.kind.as_deref().filter(|k| !k.is_empty()) {
            Some(k) => Some(ListKind::parse(k).ok_or_else(|| ApiError::bad("unknown list kind"))?),
            None => None,
        };
        let list = knowngood::list(&app.db(), kind).map_err(filter_error)?;
        Ok(Json(json!({
            "kinds": ListKind::ALL.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
            "entries": list,
            "ndr_known_good": app.ndr.known_good().iter().map(ToString::to_string).collect::<Vec<_>>(),
        }))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
struct KnownGoodBody {
    kind: ListKind,
    value: String,
    #[serde(default)]
    note: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires: Option<OffsetDateTime>,
}

async fn known_good_add(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<KnownGoodBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let e = knowngood::add(
            &app.db(),
            b.kind,
            &b.value,
            b.note.trim(),
            b.expires,
            &user,
            now,
        )
        .map_err(filter_error)?;
        reload(&app)?;
        app.audit(
            &user,
            "noise.known_good.add",
            &format!("{}:{}", e.kind.as_str(), e.value),
            &e.note,
        );
        Ok((StatusCode::CREATED, Json(e)).into_response())
    })
    .await
}

async fn known_good_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let e = knowngood::remove(&app.db(), id).map_err(filter_error)?;
        reload(&app)?;
        app.audit(
            &user,
            "noise.known_good.delete",
            &format!("{}:{}", e.kind.as_str(), e.value),
            "",
        );
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

// --- report --------------------------------------------------------------------------

#[derive(Deserialize)]
struct ReportQuery {
    window: Option<String>,
    limit: Option<usize>,
}

async fn report(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ReportQuery>,
) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let window = q.window.unwrap_or_else(|| "24h".into());
        let span = match window.as_str() {
            "24h" => Duration::hours(24),
            "7d" => Duration::days(7),
            _ => return Err(ApiError::bad("window is 24h or 7d")),
        };
        let range = TimeRange {
            from: now - span,
            to: now + Duration::seconds(1),
        };
        let conn = app.db();
        let pending = app.noise.filters.pending_hits();
        let hits = ingest::total_hits(&conn, range.from, &pending).map_err(filter_error)?;
        let sups = suppress::list(&conn).map_err(filter_error)?;
        let r = insight::report(
            &conn,
            &ReportInput {
                window: &window,
                range,
                volume: &app.noise.volume,
                filtered_dropped: hits.values().map(|h| h.dropped).sum(),
                filtered_aggregated: hits.values().map(|h| h.aggregated).sum(),
                suppressions: &sups,
                limit: q.limit.unwrap_or(15).clamp(1, 100),
                min_false_positives: app.noise.cfg.suggest_min_false_positives.max(1),
            },
        )
        .map_err(filter_error)?;
        Ok(Json(r).into_response())
    })
    .await
}

// --- edge filters ----------------------------------------------------------------------

/// The `[sensor.filter]` section for a standalone sensor's config.toml.
fn sensor_toml(f: &EdgeFilter) -> String {
    let list = |v: &[String]| {
        v.iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let ports = f
        .ignore_ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[sensor.filter]\nskip_kinds = [{}]\nignore_hosts = [{}]\nignore_nets = [{}]\nignore_ports = [{}]\ncapture_filter = {:?}\n",
        list(&f.skip_kinds),
        list(&f.ignore_hosts),
        list(&f.ignore_nets),
        ports,
        f.capture_filter
    )
}

fn sensor_reports(app: &App, now: OffsetDateTime) -> ApiResult<Vec<Value>> {
    let q = secops_query::parse("kind=ndr.sensor action=filter_stats")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let range = TimeRange {
        from: now - Duration::days(1),
        to: now + Duration::seconds(1),
    };
    let mut seen: BTreeMap<String, Value> = BTreeMap::new();
    let mut n = 0;
    app.store
        .scan(&q.filter(), range, &mut |e: Event| {
            n += 1;
            if !seen.contains_key(&e.host) {
                let kinds: BTreeMap<String, u64> = e
                    .fields
                    .iter()
                    .filter_map(|(k, v)| Some((k.strip_prefix("filter.kind.")?.to_owned(), v.parse().ok()?)))
                    .collect();
                let num = |k: &str| e.fields.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                seen.insert(
                    e.host.clone(),
                    json!({
                        "host": e.host,
                        "time": e.time.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                        "packets": num("filter.packets"),
                        "events": num("filter.events"),
                        "kinds": kinds,
                    }),
                );
            }
            n < 5000 && seen.len() < 500
        })
        .map_err(anyhow::Error::from)?;
    Ok(seen.into_values().collect())
}

async fn edge(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let view = app.fleet.policy_view(None).map_err(edr_error)?;
        let filter = view.policy.edge_filter.clone();
        let agents: Vec<Value> = app
            .fleet
            .list_agents(now)
            .map_err(edr_error)?
            .into_iter()
            .filter(|a| !a.revoked && !a.sensor)
            .map(|a| {
                let counters: BTreeMap<String, u64> = a.stats["collectors"]
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .filter_map(|(k, v)| {
                                Some((
                                    k.strip_prefix(secops_core::edge::AGENT_COUNTER_PREFIX)?
                                        .to_owned(),
                                    v.as_u64()?,
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let edge_error = a.stats["errors"]["edge_filter"].as_str().map(str::to_owned);
                json!({
                    "id": a.id,
                    "hostname": a.hostname,
                    "online": a.online,
                    "policy_version": a.policy_version,
                    "current": a.policy_version == view.version,
                    "filtered": counters.values().sum::<u64>(),
                    "counters": counters,
                    "error": edge_error,
                })
            })
            .collect();
        let sensors = sensor_reports(&app, now)?;
        Ok(Json(json!({
            "filter": filter,
            "policy_version": view.version,
            "updated": view.updated.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
            "author": view.author,
            "agents": agents,
            "sensors": sensors,
            "sensor_toml": sensor_toml(&filter),
            "capture_filter_mode": "userspace",
        }))
        .into_response())
    })
    .await
}

async fn edge_put(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(f): Json<EdgeFilter>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        f.validate().map_err(ApiError::bad)?;
        let mut policy = app.fleet.policy_view(None).map_err(edr_error)?.policy;
        policy.edge_filter = f.clone();
        let v = app
            .fleet
            .put_policy(None, policy, &user, OffsetDateTime::now_utc())
            .map_err(edr_error)?;
        app.audit(
            &user,
            "noise.edge.update",
            "default",
            &format!("version {}: {}", v.version, summary(&f)),
        );
        Ok(Json(json!({
            "filter": f,
            "policy_version": v.version,
            "sensor_toml": sensor_toml(&f),
        }))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
struct CaptureCheck {
    capture_filter: String,
}

async fn edge_check(_a: Auth, Json(b): Json<CaptureCheck>) -> ApiResult<Response> {
    let out = match parse_capture_filter(&b.capture_filter) {
        Ok(_) => json!({"ok": true}),
        Err(e) => json!({"ok": false, "error": e.message, "at": e.at}),
    };
    Ok(Json(out).into_response())
}

// --- change log ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct ChangesQuery {
    limit: Option<usize>,
}

async fn changes(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ChangesQuery>,
) -> ApiResult<Response> {
    blocking(move || {
        let conn = app.db();
        let mut st = conn.prepare(
            "SELECT id, time, username, action, target, detail FROM audit
             WHERE action LIKE 'noise.%' ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st
            .query_map(params![q.limit.unwrap_or(100).clamp(1, 1000) as i64], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "time": OffsetDateTime::from_unix_timestamp(r.get(1)?)
                        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default(),
                    "user": r.get::<_, String>(2)?,
                    "action": r.get::<_, String>(3)?,
                    "target": r.get::<_, String>(4)?,
                    "detail": r.get::<_, String>(5)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<Value>>>()?;
        Ok(Json(rows).into_response())
    })
    .await
}

// --- learned baseline ------------------------------------------------------------

/// Learning groups shown at most, the most advanced first.
const LEARNING_SHOWN: usize = 100;

async fn baseline_view(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let cfg = &app.noise.cfg.baseline;
        let intel = app.baseline_intel(now);
        let conn = app.db();
        let all = baseline::list(&conn, &[], usize::MAX).map_err(filter_error)?;
        let day: BTreeMap<String, u64> =
            suppress::suppressed_counts(&conn, now - Duration::hours(24))
                .map_err(filter_error)?
                .into_iter()
                .collect();
        let week: BTreeMap<String, u64> =
            suppress::suppressed_counts(&conn, now - Duration::days(7))
                .map_err(filter_error)?
                .into_iter()
                .collect();
        let counts = baseline::counts(&conn).map_err(filter_error)?;
        drop(conn);
        let overrides = app.noise.baseline.overrides();
        let view = |g: &baseline::Group| {
            let mut v = serde_json::to_value(g).unwrap_or(Value::Null);
            v["mode"] = json!(cfg.mode_for(g.internal).as_str());
            v["suppressed_24h"] = json!(day.get(&g.id).copied().unwrap_or(0));
            v["suppressed_7d"] = json!(week.get(&g.id).copied().unwrap_or(0));
            v
        };
        let pick = |st: &[Status]| -> Vec<Value> {
            all.iter().filter(|g| st.contains(&g.status)).map(&view).collect()
        };
        let mut learning: Vec<&baseline::Group> =
            all.iter().filter(|g| g.status == Status::Learning).collect();
        learning.sort_by(|a, b| {
            (b.evidence.hours, b.evidence.days, b.last_seen)
                .cmp(&(a.evidence.hours, a.evidence.days, a.last_seen))
        });
        let mut candidates = pick(&[Status::Proposed, Status::Refused]);
        candidates.extend(learning.into_iter().take(LEARNING_SHOWN).map(&view));
        // Per-rule eligibility: the defaults, every override, and every rule
        // with a group.
        let mut rules: BTreeMap<String, usize> = BTreeMap::new();
        for p in &cfg.eligible_rules {
            rules.entry(p.clone()).or_default();
        }
        for r in overrides.keys() {
            rules.entry(r.clone()).or_default();
        }
        for g in &all {
            *rules.entry(g.scope.rule_id.clone()).or_default() += 1;
        }
        let rules: Vec<Value> = rules
            .into_iter()
            .map(|(r, n)| {
                let mut v = serde_json::to_value(baseline::rule_eligibility(&r, cfg, &overrides))
                    .unwrap_or(Value::Null);
                v["groups"] = json!(n);
                v
            })
            .collect();
        let last = app.noise.baseline.last_report();
        Ok(Json(json!({
            "enabled": app.noise.cfg.enabled,
            "mode": cfg.mode.as_str(),
            "public_mode": cfg.public_mode.as_str(),
            "settings": cfg,
            "intel": {"active": intel.count > 0, "indicators": intel.count},
            "geo": {"active": app.geo.locator.has_data()},
            "counts": counts,
            "last_run": last.as_ref().map(|(t, _)| *t).map(|t| t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()),
            "last_report": last.map(|(_, r)| r),
            "rules": rules,
            "candidates": candidates,
            "active": pick(&[Status::Active]),
            "revoked": pick(&[Status::Revoked]),
        }))
        .into_response())
    })
    .await
}

async fn baseline_run(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let rep = app.baseline_run(OffsetDateTime::now_utc(), &user)?;
        app.audit(
            &user,
            "noise.baseline.run",
            "baseline",
            &format!(
                "{} made, {} proposed, {} refused, {} revoked, {} expired",
                rep.activated.len(),
                rep.proposed.len(),
                rep.refused.len(),
                rep.revoked_ids.len(),
                rep.expired.len()
            ),
        );
        Ok(Json(rep).into_response())
    })
    .await
}

async fn baseline_approve(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let g = {
            let _g = app
                .noise
                .baseline
                .lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let intel = app.baseline_intel(now);
            let conn = app.db();
            let facts = app.baseline_facts(&conn, intel);
            baseline::approve(&conn, &app.noise.cfg.baseline, &facts, &id, &user, now)
                .map_err(filter_error)?
        };
        reload(&app)?;
        app.audit(&user, "noise.baseline.approve", &id, &summary(&g.scope));
        Ok(Json(g).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct RevokeBody {
    #[serde(default)]
    reason: String,
}

async fn baseline_revoke(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<RevokeBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        let reason = match b.reason.trim() {
            "" => format!("revoked by {user}"),
            r => format!(
                "revoked by {user}: {}",
                r.chars().take(500).collect::<String>()
            ),
        };
        let r = {
            let _g = app
                .noise
                .baseline
                .lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            baseline::revoke(&app.db(), &id, &reason, &user, OffsetDateTime::now_utc())
                .map_err(filter_error)?
        };
        reload(&app)?;
        app.audit(
            &user,
            "noise.baseline.revoke",
            &id,
            &format!("{reason}; it had suppressed {} alerts", r.lifetime.count),
        );
        Ok(Json(json!({
            "group": r.group,
            "reason": r.reason,
            "suppressed": r.lifetime,
        }))
        .into_response())
    })
    .await
}

async fn baseline_forget(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let g = baseline::forget(&app.db(), &id).map_err(filter_error)?;
        app.audit(&user, "noise.baseline.forget", &id, g.status.as_str());
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
struct RuleBody {
    /// true opts the rule in, false out, null returns it to the default.
    eligible: Option<bool>,
}

async fn baseline_rule(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(rule): Path<String>,
    Json(b): Json<RuleBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Admin)?.username.clone();
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        baseline::set_rule(&app.db(), &rule, b.eligible, &user, now).map_err(filter_error)?;
        reload(&app)?;
        let what = match b.eligible {
            Some(true) => "opted in",
            Some(false) => "opted out",
            None => "default",
        };
        app.audit(&user, "noise.baseline.rule", &rule, what);
        let el = baseline::rule_eligibility(
            &rule,
            &app.noise.cfg.baseline,
            &app.noise.baseline.overrides(),
        );
        Ok(Json(el).into_response())
    })
    .await
}
