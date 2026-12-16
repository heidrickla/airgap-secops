//! The Sigma library (docs/API.md, "Sigma library"): browse and filter the imported rules,
//! read one with its source and compiled form, tune it, test it against stored events,
//! switch many at once, import an archive and read the import reports.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Multipart, Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use secops_core::{Event, QueryEngine, Severity, TimeRange};
use secops_sigma::{Exclusion, ListQuery, SigmaError, Tuning};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Events a hit test reads at most.
const TEST_SCAN: usize = 200_000;
/// Longest look-back of a hit test, in days.
const MAX_TEST_DAYS: i64 = 30;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/sigma/rules", get(list))
        .route("/api/sigma/rules/{id}", get(rule).patch(tune))
        .route("/api/sigma/rules/{id}/test", post(test))
        .route("/api/sigma/bulk", post(bulk))
        .route("/api/sigma/imports", get(imports))
        .route("/api/sigma/mapping", get(mapping))
}

/// The upload route, which takes a large body.
pub fn import_routes() -> Router<Arc<App>> {
    Router::new().route("/api/sigma/import", post(import))
}

fn sigma_err(e: SigmaError) -> ApiError {
    match e {
        SigmaError::NotFound(id) => ApiError::not_found(&format!("Sigma rule {id}")),
        SigmaError::Invalid(m) => ApiError::bad(m),
        SigmaError::Archive(a) => ApiError::bad(a.to_string()),
        SigmaError::Db(d) => d.into(),
    }
}

/// Alerts per Sigma rule in the last 24 hours, from the alert events in the store.
fn hits_24h(app: &App) -> HashMap<String, u64> {
    let now = OffsetDateTime::now_utc();
    let range = TimeRange {
        from: now - Duration::hours(24),
        to: now,
    };
    match app.query.run(
        "source=airgap-secops kind=alert | stats count by rule_id",
        range,
        10_000,
    ) {
        Ok(r) => r
            .rows
            .iter()
            .filter_map(|row| {
                let id = row.get("rule_id")?.as_str()?.to_owned();
                Some((id, row.get("count")?.as_u64()?))
            })
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "Sigma rule hit counts failed");
            HashMap::new()
        }
    }
}

async fn list(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Response> {
    let out = blocking(move || {
        let page = app.sigma.list(&q);
        let hits = hits_24h(&app);
        let mut v = serde_json::to_value(&page).unwrap_or(Value::Null);
        if let Some(rules) = v["rules"].as_array_mut() {
            for r in rules {
                let id = r["rule_id"].as_str().unwrap_or_default().to_owned();
                r["hits_24h"] = json!(hits.get(&id).copied().unwrap_or(0));
            }
        }
        v["stats"] = json!(app.sigma.stats());
        Ok(v)
    })
    .await?;
    Ok(Json(out).into_response())
}

async fn rule(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let d = app
        .sigma
        .get(&id)
        .ok_or_else(|| ApiError::not_found(&format!("Sigma rule {id}")))?;
    Ok(Json(d).into_response())
}

/// PATCH body: any of `enabled` (true, false, or null for the default), `severity` (a
/// severity, or null for the rule's level) and `exclusions`; keys left out keep their value.
async fn tune(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let obj = b
        .as_object()
        .ok_or_else(|| ApiError::bad("the body must be a JSON object"))?;
    let current = app
        .sigma
        .get(&id)
        .ok_or_else(|| ApiError::not_found(&format!("Sigma rule {id}")))?;
    let mut t = current.tuning;
    for (k, v) in obj {
        match k.as_str() {
            "enabled" => {
                t.enabled = match v {
                    Value::Null => None,
                    Value::Bool(b) => Some(*b),
                    _ => return Err(ApiError::bad("enabled is true, false or null")),
                }
            }
            "severity" => {
                t.severity = match v {
                    Value::Null => None,
                    other => Some(serde_json::from_value::<Severity>(other.clone()).map_err(
                        |_| ApiError::bad("severity is info, low, medium, high, critical or null"),
                    )?),
                }
            }
            "exclusions" => {
                t.exclusions = serde_json::from_value::<Vec<Exclusion>>(v.clone()).map_err(|e| {
                    ApiError::bad(format!(
                        "exclusions are [{{field, op: equals|contains, value}}]: {e}"
                    ))
                })?
            }
            other => return Err(ApiError::bad(format!("unknown key `{other}`"))),
        }
    }
    let detail = describe(&t);
    let ap = app.clone();
    let rid = id.clone();
    let user = s.username.clone();
    let d = blocking(move || {
        ap.sigma
            .set_tuning(&rid, t, &user, OffsetDateTime::now_utc())
            .map_err(sigma_err)
    })
    .await?;
    app.audit(&s.username, "sigma.tune", &id, &detail);
    Ok(Json(d).into_response())
}

fn describe(t: &Tuning) -> String {
    let enabled = match t.enabled {
        Some(true) => "on",
        Some(false) => "off",
        None => "default",
    };
    let severity = t.severity.map_or("level", |s| s.as_str());
    format!(
        "enabled={enabled} severity={severity} exclusions={}",
        t.exclusions.len()
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TestBody {
    /// Days back from now; 1 to 30, default 7.
    days: Option<i64>,
    /// A tuning to try instead of the saved one.
    tuning: Option<Tuning>,
}

/// Runs one rule over the stored events of the last `days` days (of its event kinds only),
/// oldest first, and returns the hits it would have raised. Nothing is raised.
async fn test(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    body: Option<Json<TestBody>>,
) -> ApiResult<Response> {
    a.require(Role::Analyst)?;
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let days = b.days.unwrap_or(7);
    if !(1..=MAX_TEST_DAYS).contains(&days) {
        return Err(ApiError::bad(format!("days is 1 to {MAX_TEST_DAYS}")));
    }
    let out = blocking(move || {
        let kinds = app.sigma.kinds_of(&id).map_err(sigma_err)?;
        let now = OffsetDateTime::now_utc();
        let range = TimeRange {
            from: now - Duration::days(days),
            to: now,
        };
        let filter = match kinds {
            Some(k) => secops_store::Filter::Or(
                k.iter()
                    .map(|kind| secops_store::Filter::Eq {
                        field: "kind".into(),
                        value: kind.clone(),
                    })
                    .collect(),
            ),
            None => secops_store::Filter::All,
        };
        let mut events: Vec<Event> = Vec::new();
        app.store
            .scan(&filter, range, &mut |e| {
                events.push(e);
                events.len() < TEST_SCAN
            })
            .map_err(anyhow::Error::from)?;
        let truncated = events.len() >= TEST_SCAN;
        events.sort_by_key(|e| e.time);
        let r = app.sigma.test(&id, b.tuning, &events).map_err(sigma_err)?;
        let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
        v["days"] = json!(days);
        v["truncated"] = json!(truncated);
        Ok(v)
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
struct BulkBody {
    /// Rules to change; when absent, every rule matching `filter`.
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    filter: Option<ListQuery>,
    /// true, false, or null for the default.
    enabled: Option<bool>,
}

async fn bulk(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<BulkBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let ap = app.clone();
    let user = s.username.clone();
    let enabled = b.enabled;
    let changed = blocking(move || {
        let ids = match (b.ids, b.filter) {
            (Some(ids), _) => ids,
            (None, Some(f)) => ap.sigma.matching_ids(&f),
            (None, None) => return Err(ApiError::bad("give ids or a filter")),
        };
        ap.sigma
            .set_enabled_many(&ids, enabled, &user, OffsetDateTime::now_utc())
            .map_err(sigma_err)
    })
    .await?;
    let what = match enabled {
        Some(true) => "on",
        Some(false) => "off",
        None => "default",
    };
    app.audit(&s.username, "sigma.bulk", what, &format!("{changed} rules"));
    Ok(Json(json!({"changed": changed, "stats": app.sigma.stats()})).into_response())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ImportsQuery {
    limit: Option<usize>,
}

async fn imports(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ImportsQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(10).clamp(1, 100);
    let out = blocking(move || app.sigma.imports(limit).map_err(sigma_err)).await?;
    Ok(Json(out).into_response())
}

/// The logsource mapping in force, for the import page.
async fn mapping(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let ls: Vec<Value> = app
        .sigma
        .mapping()
        .logsources()
        .iter()
        .map(|l| {
            json!({
                "name": l.name,
                "product": l.product,
                "category": l.category,
                "service": l.service,
                "kinds": l.kinds,
                "fields": l.fields,
            })
        })
        .collect();
    Ok(Json(json!({
        "logsources": ls,
        "inbox": app.cfg.sigma.inbox,
        "mapping_file": app.cfg.sigma.mapping_file,
    }))
    .into_response())
}

/// `POST /api/sigma/import`: multipart with `file` (a SigmaHQ release zip, a tar.gz of the
/// rules tree, or one rule YAML).
async fn import(State(app): State<Arc<App>>, a: Auth, mut form: Multipart) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let mut file = None;
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|e| ApiError::bad(format!("bad form: {e}")))?
    {
        if field.name() == Some("file") {
            let name = field.file_name().unwrap_or("upload").to_owned();
            let bytes = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad(format!("reading the file: {e}")))?;
            file = Some((name, bytes));
        }
    }
    let (name, bytes) = file.ok_or_else(|| ApiError::bad("the form needs a file"))?;
    let ap = app.clone();
    let user = s.username.clone();
    let n = name.clone();
    let report = blocking(move || {
        ap.sigma
            .import(&bytes, &n, &user, OffsetDateTime::now_utc())
            .map_err(sigma_err)
    })
    .await?;
    app.audit(
        &s.username,
        "sigma.import",
        &name,
        &format!(
            "{} rules: {} added, {} updated, {} enabled",
            report.rules, report.added, report.updated, report.enabled
        ),
    );
    Ok(Json(report).into_response())
}
