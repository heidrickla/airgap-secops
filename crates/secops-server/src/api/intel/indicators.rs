//! Indicators with scores and evidence, sightings and their marking, rescoring, enrichment.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use secops_intel::IocType;
use secops_intel::graph::{ACTOR_TYPES, SOFTWARE_TYPES};
use secops_intel::indicators::{IndicatorQuery, Sort, StatusFilter};
use secops_intel::sightings::{SightingQuery, Verdict};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;

pub(super) fn ioc_type(t: Option<&str>) -> ApiResult<Option<IocType>> {
    match t.filter(|t| !t.is_empty()) {
        Some(t) => Ok(Some(IocType::parse(t).ok_or_else(|| {
            ApiError::bad(format!("unknown indicator type {t:?}"))
        })?)),
        None => Ok(None),
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    q: Option<String>,
    #[serde(rename = "type")]
    ioc_type: Option<String>,
    source: Option<String>,
    status: Option<String>,
    min_score: Option<u8>,
    sort: Option<String>,
    limit: Option<usize>,
}

pub async fn list(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Response> {
    let status = match q.status.as_deref().unwrap_or("all") {
        "" | "all" => StatusFilter::All,
        "active" => StatusFilter::Active,
        "inactive" => StatusFilter::Inactive,
        other => return Err(ApiError::bad(format!("unknown status {other:?}"))),
    };
    let sort = match q.sort.as_deref().unwrap_or("last_seen") {
        "" | "last_seen" => Sort::LastSeen,
        "score" => Sort::Score,
        other => return Err(ApiError::bad(format!("unknown sort {other:?}"))),
    };
    let query = IndicatorQuery {
        q: q.q,
        ioc_type: ioc_type(q.ioc_type.as_deref())?,
        source: q.source.filter(|s| !s.is_empty()),
        status,
        min_score: q.min_score,
        sort,
        limit: q.limit.unwrap_or(100),
    };
    let a = app.clone();
    let out = blocking(move || {
        Ok(a.intel
            .indicators(&query, a.matcher.score_floor(), OffsetDateTime::now_utc())?)
    })
    .await?;
    Ok(Json(out).into_response())
}

pub async fn get(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let a = app.clone();
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let ind = a
            .intel
            .indicator(id, a.matcher.score_floor(), now)?
            .ok_or_else(|| ApiError::not_found("indicator"))?;
        let recent = a.intel.sightings(&SightingQuery {
            ioc_id: Some(id),
            limit: 20,
            ..SightingQuery::default()
        })?;
        let linked = a
            .intel
            .linked_to(&secops_intel::ioc_ref(ind.ioc.ioc_type, &ind.ioc.value))?;
        let pick = |kinds: &[&str]| -> Vec<_> {
            linked
                .iter()
                .filter(|n| kinds.contains(&n.kind.as_str()))
                .cloned()
                .collect()
        };
        let mut v = serde_json::to_value(&ind).map_err(anyhow::Error::from)?;
        v["recent_sightings"] = json!(recent);
        v["linked"] = json!({
            "actors": pick(&[ACTOR_TYPES, &["campaign"]].concat()),
            "malware": pick(SOFTWARE_TYPES),
            "reports": pick(&["report"]),
        });
        Ok(Json(v).into_response())
    })
    .await
}

pub async fn rescore(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let ap = app.clone();
    let n = blocking(move || {
        let n = ap
            .intel
            .rescore(OffsetDateTime::now_utc(), secops_intel::score::Rescore::All)?;
        ap.intel_changed(Vec::new());
        Ok(n)
    })
    .await?;
    app.audit(&s.username, "intel.rescore", "", &format!("{n} rescored"));
    Ok(Json(json!({"rescored": n})).into_response())
}

#[derive(Deserialize)]
pub struct SightingsQuery {
    ioc: Option<i64>,
    hunt: Option<i64>,
    verdict: Option<String>,
    limit: Option<usize>,
}

pub async fn sightings(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<SightingsQuery>,
) -> ApiResult<Response> {
    let verdict = match q.verdict.as_deref().filter(|v| !v.is_empty()) {
        Some(v) => Some(Verdict::parse(v).ok_or_else(|| ApiError::bad("unknown verdict"))?),
        None => None,
    };
    let out = app.intel.sightings(&SightingQuery {
        ioc_id: q.ioc,
        hunt_id: q.hunt,
        verdict,
        limit: q.limit.unwrap_or(100),
    })?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkBody {
    verdict: String,
    note: Option<String>,
}

pub async fn mark(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
    Json(b): Json<MarkBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let verdict = Verdict::parse(&b.verdict)
        .ok_or_else(|| ApiError::bad("verdict is unmarked, true_positive or false_positive"))?;
    let ap = app.clone();
    let user = s.username.clone();
    let out = blocking(move || {
        let out = ap.intel.mark_sighting(
            id,
            verdict,
            b.note.as_deref(),
            &user,
            OffsetDateTime::now_utc(),
        )?;
        if out.is_some() {
            ap.intel_changed(Vec::new());
        }
        Ok(out)
    })
    .await?
    .ok_or_else(|| ApiError::not_found("sighting"))?;
    app.audit(
        &s.username,
        "intel.sighting.mark",
        &format!("sighting {id}"),
        verdict.as_str(),
    );
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct EnrichQuery {
    value: String,
    #[serde(rename = "type")]
    ioc_type: Option<String>,
}

pub async fn enrich(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<EnrichQuery>,
) -> ApiResult<Response> {
    let t = ioc_type(q.ioc_type.as_deref())?;
    if q.value.trim().is_empty() || q.value.len() > 2048 {
        return Err(ApiError::bad("give a value of up to 2048 characters"));
    }
    let a = app.clone();
    let out = blocking(move || {
        Ok(a.intel.enrich(
            q.value.trim(),
            t,
            a.matcher.score_floor(),
            OffsetDateTime::now_utc(),
        )?)
    })
    .await?;
    Ok(Json(out).into_response())
}
