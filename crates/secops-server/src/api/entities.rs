//! The risk leaderboard and the entity page: risk, incidents, alerts, intel
//! and an activity timeline built from the store.

use crate::app::App;
use crate::util::query_term;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use secops_case::{AlertFilter, Caller};
use secops_core::{Entity, EntityKind, QueryEngine, TimeRange};
use secops_intel::IocType;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

#[derive(Deserialize)]
pub struct RiskQuery {
    limit: Option<usize>,
}

pub async fn risk(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<RiskQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(50).clamp(1, 1000);
    let top = app
        .rba
        .top_entities(limit, OffsetDateTime::now_utc())
        .map_err(anyhow::Error::from)?;
    let rows: Vec<Value> = top
        .iter()
        .map(|r| json!({"entity": r.entity.to_string(), "score": round(r.score), "findings": r.findings}))
        .collect();
    Ok(Json(rows).into_response())
}

fn round(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// The search that finds an entity's events, matching the UI's own links.
pub fn entity_query(e: &Entity) -> String {
    let v = query_term(&e.value);
    match e.kind {
        EntityKind::Ip => format!("src_ip={v} OR dst_ip={v}"),
        EntityKind::Host => format!("host={v}"),
        EntityKind::User => format!("user={v}"),
        EntityKind::Process => format!("process={v}"),
        EntityKind::Domain => format!("domain={v} OR dns.query={v} OR url.domain={v}"),
        EntityKind::Hash => format!("hash={v} OR file.sha256={v} OR file.md5={v}"),
    }
}

fn ioc_type(kind: EntityKind) -> Option<IocType> {
    match kind {
        EntityKind::Ip => Some(IocType::Ip),
        EntityKind::Domain | EntityKind::Host => Some(IocType::Domain),
        EntityKind::Hash => Some(IocType::Hash),
        _ => None,
    }
}

pub async fn entity(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let ent = Entity::parse(&key)
        .ok_or_else(|| ApiError::bad("an entity is kind:value, e.g. user:root"))?;
    let caller = a.caller();
    let out = blocking(move || entity_page(&app, &ent, &caller)).await?;
    Ok(Json(out).into_response())
}

fn entity_page(app: &App, ent: &Entity, caller: &Caller) -> ApiResult<Value> {
    let now = OffsetDateTime::now_utc();
    let detail = app.rba.entity(ent, now).map_err(anyhow::Error::from)?;
    let filter = AlertFilter {
        entity: Some(ent.to_string()),
        limit: Some(200),
        ..AlertFilter::default()
    };
    let (alerts, incidents) = {
        let db = app.db();
        let alerts = secops_case::list_alerts(&db, &filter, caller)?;
        let ids: BTreeSet<uuid::Uuid> = alerts.iter().filter_map(|a| a.incident_id).collect();
        let mut incidents = Vec::new();
        for id in ids {
            // An incident the caller may not see is left out, not an error.
            if let Ok(d) = secops_case::get_incident(&db, id, caller, now) {
                incidents.push(d.incident);
            }
        }
        incidents.sort_by_key(|d| std::cmp::Reverse(d.incident.opened));
        (alerts, incidents)
    };
    let mut intel = Vec::new();
    // A host name that is not a domain simply has no indicator.
    if let Some(t) = ioc_type(ent.kind)
        && let Ok(Some(i)) = app.intel.find(t, &ent.value)
    {
        intel.push(i);
    }

    let q = entity_query(ent);
    let retained = TimeRange {
        from: now - Duration::days(i64::from(app.cfg.retention_days)),
        to: now,
    };
    let span = app.query.run(
        &format!("{q} | stats count, earliest(_time) as first_seen, latest(_time) as last_seen"),
        retained,
        1,
    )?;
    let row = span.rows.first();
    let cell = |k: &str| row.and_then(|r| r.get(k)).cloned().unwrap_or(Value::Null);
    let mut first_seen = cell("first_seen");
    let last_seen = cell("last_seen");
    // Risk findings can be older than any event still kept.
    if let Some(oldest) = detail.findings.iter().map(|f| f.time).min() {
        let oldest = crate::util::rfc3339(oldest);
        if first_seen.as_str().is_none_or(|f| oldest.as_str() < f) {
            first_seen = Value::String(oldest);
        }
    }
    let day = TimeRange {
        from: now - Duration::hours(24),
        to: now,
    };
    let chart = app
        .query
        .run(&format!("{q} | timechart span=1h count"), day, 100)?;
    let per_hour: Vec<Value> = chart
        .rows
        .iter()
        .map(|r| json!({"t": r.get("_time"), "count": r.get("count").cloned().unwrap_or(json!(0))}))
        .collect();
    let events = app
        .store
        .search(&secops_query::parse(&q)?.filter(), retained, 25)
        .map_err(anyhow::Error::from)?;
    Ok(json!({
        "entity": ent.to_string(),
        "score": round(detail.score),
        "findings": detail.findings,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "incidents": incidents,
        "alerts": alerts,
        "intel": intel,
        "timeline": {"per_hour": per_hour, "events": events},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entity_queries_parse_for_every_kind() {
        for s in [
            "ip:10.0.0.1",
            "host:web1",
            "user:a b",
            "process:sshd",
            "domain:evil.example",
            "hash:abc",
        ] {
            let q = entity_query(&Entity::parse(s).unwrap());
            secops_query::parse(&q).unwrap_or_else(|e| panic!("{s}: {q}: {e}"));
        }
    }
}
