//! Alerts, incidents, the war room timeline and KPIs (secops-case).

use crate::app::App;
use crate::auth::Role;
use crate::db::retry_case;
use crate::util;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use secops_case::{AlertFilter, Attach, IncidentFilter, IncidentPatch, StatusFilter};
use secops_core::Severity;
use serde::Deserialize;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Events returned with one alert.
const ALERT_EVENTS: usize = 50;

fn uuid(s: &str, what: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| ApiError::bad(format!("not a {what} id")))
}

pub async fn alerts(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(mut f): Query<AlertFilter>,
) -> ApiResult<Response> {
    f.limit = Some(f.limit.unwrap_or(100).clamp(1, 1000));
    let caller = a.caller();
    let out = secops_case::list_alerts(&app.db(), &f, &caller)?;
    Ok(Json(out).into_response())
}

pub async fn alert(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = uuid(&id, "alert")?;
    let alert = secops_case::get_alert(&app.db(), id, &a.caller())?;
    let ids: Vec<Uuid> = alert.event_ids.iter().take(ALERT_EVENTS).copied().collect();
    let events = blocking(move || {
        let mut out = Vec::new();
        for id in ids {
            if let Some(e) = app.store.get(id).map_err(anyhow::Error::from)? {
                out.push(e);
            }
        }
        Ok(out)
    })
    .await?;
    Ok(Json(serde_json::json!({"alert": alert, "events": events})).into_response())
}

#[derive(Deserialize)]
pub struct IncidentQuery {
    status: Option<String>,
    assignee: Option<String>,
    severity: Option<Severity>,
    limit: Option<usize>,
}

pub async fn incidents(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<IncidentQuery>,
) -> ApiResult<Response> {
    let status = match q.status.as_deref().unwrap_or("open") {
        "open" => StatusFilter::Open,
        "closed" => StatusFilter::Closed,
        "all" => StatusFilter::All,
        other => {
            return Err(ApiError::bad(format!(
                "status {other:?} is not open, closed or all"
            )));
        }
    };
    let f = IncidentFilter {
        status,
        assignee: q.assignee.filter(|s| !s.is_empty()),
        severity: q.severity,
        limit: Some(q.limit.unwrap_or(500).clamp(1, 5000)),
    };
    let out = secops_case::list_incidents(&app.db(), &f, &a.caller(), OffsetDateTime::now_utc())?;
    Ok(Json(out).into_response())
}

pub async fn incident(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = uuid(&id, "incident")?;
    let d = secops_case::get_incident(&app.db(), id, &a.caller(), OffsetDateTime::now_utc())?;
    Ok(Json(d).into_response())
}

pub async fn incident_update(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(patch): Json<IncidentPatch>,
) -> ApiResult<Response> {
    a.require(Role::Analyst)?;
    let id = uuid(&id, "incident")?;
    if patch.restricted.is_some() {
        // Hiding an incident from other analysts is an admin decision.
        a.require(Role::Admin)?;
    }
    let caller = a.caller();
    let view = {
        let db = app.db();
        retry_case(|| {
            secops_case::update_incident(&db, id, &caller, &patch, OffsetDateTime::now_utc())
        })?
    };
    let mut changed = Vec::new();
    if let Some(s) = &patch.status {
        changed.push(format!(
            "status {}",
            serde_json::to_value(s)
                .unwrap_or_default()
                .as_str()
                .unwrap_or("")
        ));
    }
    if let Some(s) = &patch.assignee {
        changed.push(format!("assignee {s:?}"));
    }
    if let Some(s) = &patch.severity {
        changed.push(format!("severity {}", s.as_str()));
    }
    for (k, set) in [
        ("title", patch.title.is_some()),
        ("tags", patch.tags.is_some()),
        ("restricted", patch.restricted.is_some()),
    ] {
        if set {
            changed.push(k.to_owned());
        }
    }
    app.audit(
        &a.0.username,
        "incident.update",
        &format!("INC-{:04}", view.incident.number),
        &changed.join(", "),
    );
    Ok(Json(view).into_response())
}

#[derive(Deserialize)]
pub struct NoteBody {
    text: String,
}

pub async fn note(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<NoteBody>,
) -> ApiResult<Response> {
    a.require(Role::Analyst)?;
    let id = uuid(&id, "incident")?;
    let caller = a.caller();
    let entry = {
        let db = app.db();
        retry_case(|| secops_case::add_note(&db, id, &caller, &b.text, OffsetDateTime::now_utc()))?
    };
    app.audit(&a.0.username, "incident.note", &id.to_string(), "");
    Ok(Json(entry).into_response())
}

#[derive(Deserialize)]
pub struct AttachBody {
    query: String,
    from: Option<String>,
    to: Option<String>,
}

pub async fn attach(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<AttachBody>,
) -> ApiResult<Response> {
    a.require(Role::Analyst)?;
    let id = uuid(&id, "incident")?;
    let range = util::range(
        b.from.as_deref(),
        b.to.as_deref(),
        OffsetDateTime::now_utc(),
    )?;
    // Parse first so a typo comes back with its offset for the underline.
    secops_query::parse(&b.query)?;
    let caller = a.caller();
    let user = a.0.username.clone();
    let ap = app.clone();
    let entry = blocking(move || {
        // Its own connection: the query may run for seconds and must not hold the shared one.
        let db = ap.open_db()?;
        let attach = Attach {
            query: &b.query,
            range,
            limit: 1000,
        };
        Ok(retry_case(|| {
            secops_case::attach_query(
                &db,
                &*ap.query,
                id,
                &caller,
                attach,
                OffsetDateTime::now_utc(),
            )
        })?)
    })
    .await?;
    app.audit(&user, "incident.attach", &id.to_string(), "");
    Ok(Json(entry).into_response())
}

#[derive(Deserialize)]
pub struct KpiQuery {
    days: Option<u32>,
}

pub async fn kpis(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<KpiQuery>,
) -> ApiResult<Response> {
    let days = q.days.unwrap_or(30).clamp(1, 365);
    let k = secops_case::kpis(&app.db(), &a.caller(), days, OffsetDateTime::now_utc())?;
    Ok(Json(k).into_response())
}
