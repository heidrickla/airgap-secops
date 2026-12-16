//! `/api/hunts/*`: viewers read hunts and results, analysts run, save,
//! schedule and tag. Every write is audited as `hunt.<what>`.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value as Json_, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::engine::{self, NewRun};
use super::store::{self, Schedule, Targets};
use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};

/// Rows one results page returns at most.
const PAGE_MAX: usize = 5000;
/// Rows a CSV export holds at most.
const CSV_MAX: usize = 1_000_000;
const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/hunts/schema", get(schema))
        .route("/api/hunts/validate", post(validate))
        .route("/api/hunts/runs", get(runs).post(create_run))
        .route("/api/hunts/runs/{id}", get(run).delete(delete_run))
        .route("/api/hunts/runs/{id}/results", get(results))
        .route("/api/hunts/runs/{id}/csv", get(csv))
        .route("/api/hunts/saved", get(saved).post(create_saved))
        .route(
            "/api/hunts/saved/{id}",
            get(saved_one).put(put_saved).delete(delete_saved),
        )
        .route("/api/hunts/schedules", get(schedules).post(create_schedule))
        .route(
            "/api/hunts/schedules/{id}",
            get(schedule).patch(patch_schedule).delete(delete_schedule),
        )
        .route("/api/hunts/schedules/{id}/run", post(run_schedule_now))
        .route("/api/hunts/diffs", get(diffs))
        .route("/api/hunts/tags", get(tags))
        .route("/api/hunts/tags/{agent_id}", axum::routing::put(put_tags))
}

fn hunt_error(e: secops_hunt::HuntError) -> ApiError {
    ApiError {
        at: Some(e.at),
        ..ApiError::bad(e.message)
    }
}

async fn schema(_a: Auth) -> ApiResult<Response> {
    Ok(Json(json!({
        "tables": secops_hunt::TABLES,
        "operators": ["=", "!=", "<", "<=", ">", ">=", "like", "not like", "regex", "not regex", "glob", "not glob", "in", "not in", "is null", "is not null"],
        "max_rows": engine::MAX_ROWS,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct QueryBody {
    query: String,
}

async fn validate(_a: Auth, Json(b): Json<QueryBody>) -> ApiResult<Response> {
    let q = secops_hunt::parse(&b.query).map_err(hunt_error)?;
    Ok(Json(q.summary()).into_response())
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<usize>,
    schedule: Option<String>,
}

async fn runs(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let sched = q.schedule.filter(|s| !s.is_empty());
    let list = blocking(move || Ok(store::run_list(&app.db(), sched.as_deref(), limit)?)).await?;
    Ok(Json(list).into_response())
}

#[derive(Deserialize)]
struct RunBody {
    query: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    saved_id: Option<String>,
    #[serde(default)]
    targets: Targets,
    #[serde(default)]
    max_rows: u32,
    #[serde(default)]
    timeout_secs: u32,
}

fn clean_name(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

async fn create_run(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<RunBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let ap = app.clone();
    let view = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let name = b
            .name
            .as_deref()
            .map(|n| clean_name(n, 200))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| clean_name(&b.query, 80));
        let id = engine::start(
            &ap,
            &NewRun {
                name: &name,
                query: &b.query,
                targets: &b.targets,
                saved_id: b.saved_id.as_deref(),
                schedule_id: None,
                author: &user,
                max_rows: b.max_rows,
                timeout_secs: b.timeout_secs,
            },
            now,
        )?;
        ap.audit(&user, "hunt.run", &id, &b.query);
        run_view(&ap, &id)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

fn run_view(app: &App, id: &str) -> ApiResult<Json_> {
    let db = app.db();
    let run = store::run_get(&db, id)?.ok_or_else(|| ApiError::not_found("hunt run"))?;
    let agents = store::run_agents(&db, id)?;
    let mut v = serde_json::to_value(run).map_err(anyhow::Error::from)?;
    v["agents"] = serde_json::to_value(agents).map_err(anyhow::Error::from)?;
    Ok(v)
}

async fn run(State(app): State<Arc<App>>, _a: Auth, Path(id): Path<String>) -> ApiResult<Response> {
    let v = blocking(move || {
        // Reading a run brings it up to date, so progress shows without waiting for the timer.
        engine::sync(&app, &id, OffsetDateTime::now_utc())?;
        run_view(&app, &id)
    })
    .await?;
    Ok(Json(v).into_response())
}

async fn delete_run(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        if !store::run_delete(&app.db(), &id)? {
            return Err(ApiError::not_found("hunt run"));
        }
        app.audit(&user, "hunt.run.delete", &id, "");
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
struct ResultsQuery {
    agent: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// The merged rows of every agent, with `agent` (host) and `agent_id`
/// columns first, filtered by agent and by text in any cell.
fn merged(app: &App, id: &str, q: &ResultsQuery) -> ApiResult<(Vec<String>, Vec<Vec<Json_>>)> {
    let db = app.db();
    let run = store::run_get(&db, id)?.ok_or_else(|| ApiError::not_found("hunt run"))?;
    let agent = q.agent.as_deref().filter(|s| !s.is_empty());
    let needle =
        q.q.as_deref()
            .map(str::to_lowercase)
            .filter(|s| !s.is_empty());
    let mut columns = vec!["agent".to_owned(), "agent_id".to_owned()];
    columns.extend(run.columns.iter().cloned());
    let rows = store::rows(&db, id, agent)?
        .into_iter()
        .filter_map(|(agent_id, host, row)| {
            let mut cells = vec![Json_::String(host), Json_::String(agent_id)];
            cells.extend(
                row.into_iter()
                    .map(|v| serde_json::to_value(v).unwrap_or(Json_::Null)),
            );
            if let Some(n) = &needle {
                let hit = cells.iter().any(|c| match c {
                    Json_::String(s) => s.to_lowercase().contains(n),
                    Json_::Null => false,
                    other => other.to_string().to_lowercase().contains(n),
                });
                if !hit {
                    return None;
                }
            }
            Some(cells)
        })
        .collect();
    Ok((columns, rows))
}

async fn results(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
    Query(q): Query<ResultsQuery>,
) -> ApiResult<Response> {
    let v = blocking(move || {
        let (columns, rows) = merged(&app, &id, &q)?;
        let total = rows.len();
        let offset = q.offset.unwrap_or(0).min(total);
        let limit = q.limit.unwrap_or(500).clamp(1, PAGE_MAX);
        let page: Vec<Json_> = rows
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|cells| Json_::Object(columns.iter().cloned().zip(cells).collect()))
            .collect();
        Ok(json!({"columns": columns, "rows": page, "total": total, "offset": offset}))
    })
    .await?;
    Ok(Json(v).into_response())
}

/// One CSV field. Cells that a spreadsheet would read as a formula get a
/// leading quote, so an attacker-named file cannot run in the analyst's sheet.
pub fn csv_field(v: &Json_) -> String {
    let s = match v {
        Json_::Null => String::new(),
        Json_::String(s) => s.clone(),
        other => other.to_string(),
    };
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) && !matches!(v, Json_::Number(_)) {
        format!("'{s}")
    } else {
        s
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

async fn csv(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
    Query(q): Query<ResultsQuery>,
) -> ApiResult<Response> {
    let fid = id.clone();
    let body = blocking(move || {
        let (columns, rows) = merged(&app, &id, &q)?;
        let mut out = columns
            .iter()
            .map(|c| csv_field(&Json_::String(c.clone())))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str("\r\n");
        for cells in rows.into_iter().take(CSV_MAX) {
            out.push_str(&cells.iter().map(csv_field).collect::<Vec<_>>().join(","));
            out.push_str("\r\n");
        }
        Ok(out)
    })
    .await?;
    let name: String = fid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"hunt-{name}.csv\""),
            ),
        ],
        body,
    )
        .into_response())
}

async fn saved(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let list = blocking(move || Ok(store::saved_list(&app.db())?)).await?;
    Ok(Json(list).into_response())
}

async fn saved_one(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = blocking(move || {
        store::saved_get(&app.db(), &id)?.ok_or_else(|| ApiError::not_found("saved hunt"))
    })
    .await?;
    Ok(Json(s).into_response())
}

#[derive(Deserialize)]
struct SavedBody {
    name: String,
    #[serde(default)]
    description: String,
    query: String,
    #[serde(default)]
    severity: Option<String>,
}

fn check_saved(b: &SavedBody) -> ApiResult<(String, String, String)> {
    secops_hunt::parse(&b.query).map_err(hunt_error)?;
    let name = clean_name(&b.name, 200);
    if name.is_empty() {
        return Err(ApiError::bad("give the hunt a name"));
    }
    let severity = b.severity.clone().unwrap_or_else(|| "medium".into());
    if !SEVERITIES.contains(&severity.as_str()) {
        return Err(ApiError::bad(
            "severity is info, low, medium, high or critical",
        ));
    }
    let desc: String = b.description.trim().chars().take(4000).collect();
    Ok((name, desc, severity))
}

async fn create_saved(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<SavedBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let (name, desc, sev) = check_saved(&b)?;
    let s = blocking(move || {
        let id = Uuid::now_v7().to_string();
        store::saved_put(
            &app.db(),
            &id,
            &name,
            &desc,
            &b.query,
            &sev,
            &user,
            OffsetDateTime::now_utc(),
        )?;
        app.audit(&user, "hunt.saved.create", &id, &name);
        store::saved_get(&app.db(), &id)?.ok_or_else(|| ApiError::not_found("saved hunt"))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(s)).into_response())
}

async fn put_saved(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<SavedBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    if secops_hunt::pack::get(&id).is_some() {
        return Err(ApiError::conflict(
            "built-in hunts cannot be changed; save a copy",
        ));
    }
    let (name, desc, sev) = check_saved(&b)?;
    let s = blocking(move || {
        if store::saved_get(&app.db(), &id)?.is_none() {
            return Err(ApiError::not_found("saved hunt"));
        }
        store::saved_put(
            &app.db(),
            &id,
            &name,
            &desc,
            &b.query,
            &sev,
            &user,
            OffsetDateTime::now_utc(),
        )?;
        app.audit(&user, "hunt.saved.update", &id, &name);
        store::saved_get(&app.db(), &id)?.ok_or_else(|| ApiError::not_found("saved hunt"))
    })
    .await?;
    Ok(Json(s).into_response())
}

async fn delete_saved(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    if secops_hunt::pack::get(&id).is_some() {
        return Err(ApiError::conflict("built-in hunts cannot be deleted"));
    }
    blocking(move || {
        if !store::saved_delete(&app.db(), &id)? {
            return Err(ApiError::not_found("saved hunt"));
        }
        app.audit(&user, "hunt.saved.delete", &id, "");
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn schedules(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let list =
        blocking(move || Ok(store::schedule_list(&app.db(), OffsetDateTime::now_utc())?)).await?;
    Ok(Json(list).into_response())
}

async fn schedule(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = blocking(move || {
        store::schedule_get(&app.db(), &id, OffsetDateTime::now_utc())?
            .ok_or_else(|| ApiError::not_found("schedule"))
    })
    .await?;
    Ok(Json(s).into_response())
}

#[derive(Deserialize)]
struct ScheduleBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    saved_id: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    targets: Option<Targets>,
    #[serde(default)]
    interval_minutes: Option<u32>,
    #[serde(default)]
    diff: Option<bool>,
    #[serde(default)]
    alert: Option<bool>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

fn check_interval(m: u32) -> ApiResult<u32> {
    if (15..=10_080).contains(&m) {
        Ok(m)
    } else {
        Err(ApiError::bad("a schedule runs every 15 to 10080 minutes"))
    }
}

fn check_severity(s: &str) -> ApiResult<()> {
    if SEVERITIES.contains(&s) {
        Ok(())
    } else {
        Err(ApiError::bad(
            "severity is info, low, medium, high or critical",
        ))
    }
}

async fn create_schedule(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<ScheduleBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let s = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let saved = match b.saved_id.as_deref().filter(|s| !s.is_empty()) {
            Some(id) => Some(
                store::saved_get(&app.db(), id)?
                    .ok_or_else(|| ApiError::not_found("saved hunt"))?,
            ),
            None => None,
        };
        let query = match (&b.query, &saved) {
            (Some(q), _) if !q.trim().is_empty() => q.clone(),
            (_, Some(s)) => s.query.clone(),
            _ => return Err(ApiError::bad("a schedule needs a query or a saved hunt")),
        };
        secops_hunt::parse(&query).map_err(hunt_error)?;
        let targets = b.targets.clone().unwrap_or(Targets {
            all: true,
            ..Targets::default()
        });
        if targets.is_empty() {
            return Err(ApiError::bad(
                "choose the agents to ask: all, some by id, or some by tag",
            ));
        }
        let interval = check_interval(
            b.interval_minutes
                .unwrap_or_else(|| saved.as_ref().map_or(60, |s| s.interval_minutes)),
        )?;
        let severity = b.severity.clone().unwrap_or_else(|| {
            saved
                .as_ref()
                .map_or("medium".into(), |s| s.severity.clone())
        });
        check_severity(&severity)?;
        let name = b
            .name
            .as_deref()
            .map(|n| clean_name(n, 200))
            .filter(|n| !n.is_empty())
            .or_else(|| saved.as_ref().map(|s| s.name.clone()))
            .unwrap_or_else(|| clean_name(&query, 80));
        let sched = Schedule {
            id: Uuid::now_v7().to_string(),
            name,
            query,
            saved_id: saved.map(|s| s.id),
            targets,
            interval_minutes: interval,
            diff: b.diff.unwrap_or(true),
            alert: b.alert.unwrap_or(true),
            severity,
            enabled: b.enabled.unwrap_or(true),
            author: user.clone(),
            created: now,
            // The first run starts on the next timer tick.
            next_due: now,
            last_run: None,
            last_run_time: None,
            added_7d: 0,
        };
        store::schedule_put(&app.db(), &sched)?;
        app.audit(&user, "hunt.schedule.create", &sched.id, &sched.name);
        store::schedule_get(&app.db(), &sched.id, now)?
            .ok_or_else(|| ApiError::not_found("schedule"))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(s)).into_response())
}

async fn patch_schedule(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<ScheduleBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let s = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let mut s = store::schedule_get(&app.db(), &id, now)?.ok_or_else(|| ApiError::not_found("schedule"))?;
        if b.query.is_some() || b.saved_id.is_some() {
            return Err(ApiError::bad(
                "a schedule's query does not change, so its diff history stays meaningful; make a new schedule",
            ));
        }
        if let Some(n) = b.name.as_deref().map(|n| clean_name(n, 200)).filter(|n| !n.is_empty()) {
            s.name = n;
        }
        if let Some(t) = b.targets.clone() {
            if t.is_empty() {
                return Err(ApiError::bad("choose the agents to ask: all, some by id, or some by tag"));
            }
            s.targets = t;
        }
        if let Some(m) = b.interval_minutes {
            s.interval_minutes = check_interval(m)?;
            s.next_due = s.next_due.min(now + time::Duration::minutes(i64::from(m)));
        }
        if let Some(sev) = b.severity.clone() {
            check_severity(&sev)?;
            s.severity = sev;
        }
        if let Some(d) = b.diff {
            s.diff = d;
        }
        if let Some(al) = b.alert {
            s.alert = al;
        }
        if let Some(e) = b.enabled {
            s.enabled = e;
        }
        store::schedule_put(&app.db(), &s)?;
        app.audit(&user, "hunt.schedule.update", &id, &s.name);
        store::schedule_get(&app.db(), &id, now)?.ok_or_else(|| ApiError::not_found("schedule"))
    })
    .await?;
    Ok(Json(s).into_response())
}

async fn delete_schedule(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    blocking(move || {
        if !store::schedule_delete(&app.db(), &id)? {
            return Err(ApiError::not_found("schedule"));
        }
        app.audit(&user, "hunt.schedule.delete", &id, "");
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn run_schedule_now(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let v = blocking(move || {
        let run = engine::run_schedule(&app, &id, &user, OffsetDateTime::now_utc())?;
        app.audit(&user, "hunt.schedule.run", &id, &run);
        run_view(&app, &run)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

#[derive(Deserialize)]
struct DiffQuery {
    schedule: Option<String>,
    limit: Option<usize>,
}

async fn diffs(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<DiffQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(200).clamp(1, 5000);
    let sched = q.schedule.filter(|s| !s.is_empty());
    let list = blocking(move || Ok(store::diffs(&app.db(), sched.as_deref(), limit)?)).await?;
    Ok(Json(list).into_response())
}

async fn tags(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let v = blocking(move || {
        let agents = app
            .fleet
            .list_agents(OffsetDateTime::now_utc())
            .map_err(crate::edr::edr_error)?;
        let all = store::tags_all(&app.db())?;
        Ok(agents
            .into_iter()
            .filter(|a| !a.revoked)
            .map(|a| {
                let tags: Vec<&str> = all
                    .iter()
                    .filter(|(id, _)| *id == a.id)
                    .map(|(_, t)| t.as_str())
                    .collect();
                json!({"agent_id": a.id, "hostname": a.hostname, "online": a.online, "tags": tags})
            })
            .collect::<Vec<_>>())
    })
    .await?;
    Ok(Json(v).into_response())
}

#[derive(Deserialize)]
struct TagsBody {
    tags: Vec<String>,
}

async fn put_tags(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(agent_id): Path<String>,
    Json(b): Json<TagsBody>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let mut tags: Vec<String> = b
        .tags
        .iter()
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    tags.sort();
    tags.dedup();
    if tags.len() > 50
        || tags
            .iter()
            .any(|t| !secops_core::agent::is_token(t) || t.len() > 64)
    {
        return Err(ApiError::bad(
            "tags are up to 50 words of letters, digits and . _ - @ :, each at most 64 long",
        ));
    }
    let v = blocking(move || {
        let agent = app
            .fleet
            .agent(&agent_id, OffsetDateTime::now_utc())
            .map_err(crate::edr::edr_error)?;
        store::tags_set(&mut app.db(), &agent_id, &tags)?;
        app.audit(&user, "hunt.tags", &agent_id, &tags.join(","));
        Ok(json!({"agent_id": agent.id, "hostname": agent.hostname, "online": agent.online, "tags": tags}))
    })
    .await?;
    Ok(Json(v).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_fields_are_quoted_and_formulas_defused() {
        assert_eq!(csv_field(&json!("plain")), "plain");
        assert_eq!(csv_field(&json!("a,b")), "\"a,b\"");
        assert_eq!(csv_field(&json!("say \"hi\"")), "\"say \"\"hi\"\"\"");
        assert_eq!(
            csv_field(&json!("=cmd|' /C calc'!A0")),
            "'=cmd|' /C calc'!A0"
        );
        assert_eq!(
            csv_field(&json!(-5)),
            "-5",
            "a negative number is not a formula"
        );
        assert_eq!(csv_field(&Json_::Null), "");
        assert_eq!(csv_field(&json!(true)), "true");
    }
}
