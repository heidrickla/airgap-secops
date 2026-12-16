//! The knowledge graph, actor and malware profiles, and the ATT&CK matrix with our coverage.

use super::indicators::ioc_type;
use crate::app::App;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use secops_intel::graph::{ACTOR_TYPES, KEPT, SOFTWARE_TYPES, check_node_id};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct ObjectsQuery {
    #[serde(rename = "type")]
    kind: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
}

pub async fn objects(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ObjectsQuery>,
) -> ApiResult<Response> {
    let kinds: Vec<&str> = match q.kind.as_deref().filter(|k| !k.is_empty()) {
        Some(k) => {
            let k = KEPT
                .iter()
                .find(|x| **x == k)
                .ok_or_else(|| ApiError::bad(format!("unknown object type {k:?}")))?;
            vec![*k]
        }
        None => Vec::new(),
    };
    let out = app
        .intel
        .objects(&kinds, q.q.as_deref(), q.limit.unwrap_or(200))?;
    Ok(Json(out).into_response())
}

pub async fn object(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let o = app
        .intel
        .object(&id)?
        .ok_or_else(|| ApiError::not_found("object"))?;
    let mut v = serde_json::to_value(&o).map_err(anyhow::Error::from)?;
    v["data"] = o.data.clone();
    Ok(Json(json!({"object": v, "relations": app.intel.edges_of(&id)?})).into_response())
}

#[derive(Deserialize)]
pub struct NeighborsQuery {
    id: String,
    depth: Option<usize>,
    limit: Option<usize>,
}

pub async fn neighbors(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<NeighborsQuery>,
) -> ApiResult<Response> {
    check_node_id(&q.id)?;
    let a = app.clone();
    let g = blocking(move || {
        Ok(a.intel
            .neighbors(&q.id, q.depth.unwrap_or(1), q.limit.unwrap_or(200))?)
    })
    .await?;
    Ok(Json(g).into_response())
}

#[derive(Deserialize)]
pub struct PathQuery {
    from: String,
    to: String,
    max: Option<usize>,
}

pub async fn path(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<PathQuery>,
) -> ApiResult<Response> {
    check_node_id(&q.from)?;
    check_node_id(&q.to)?;
    let a = app.clone();
    let g = blocking(move || Ok(a.intel.path(&q.from, &q.to, q.max.unwrap_or(6))?)).await?;
    Ok(Json(g).into_response())
}

#[derive(Deserialize)]
pub struct IndicatorQuery {
    value: String,
    #[serde(rename = "type")]
    ioc_type: Option<String>,
}

pub async fn indicator(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<IndicatorQuery>,
) -> ApiResult<Response> {
    let (t, v) = match ioc_type(q.ioc_type.as_deref())? {
        Some(t) => (t, secops_intel::normalize(t, &q.value)?),
        None => secops_intel::detect(&q.value)
            .ok_or_else(|| ApiError::bad("cannot tell what kind of indicator this is"))?,
    };
    let a = app.clone();
    let g = blocking(move || Ok(a.intel.indicator_graph(&secops_intel::ioc_ref(t, &v))?)).await?;
    Ok(Json(g).into_response())
}

#[derive(Deserialize)]
pub struct ProfileQuery {
    q: Option<String>,
}

async fn profiles(
    app: Arc<App>,
    kinds: &'static [&'static str],
    q: Option<String>,
) -> ApiResult<Response> {
    let cov = app.covered_techniques();
    let a = app.clone();
    let out = blocking(move || Ok(a.intel.profiles(kinds, q.as_deref(), &cov)?)).await?;
    Ok(Json(out).into_response())
}

async fn profile(app: Arc<App>, kinds: &'static [&'static str], id: String) -> ApiResult<Response> {
    let cov = app.covered_techniques();
    let a = app.clone();
    let p = blocking(move || Ok(a.intel.profile(&id, &cov)?)).await?;
    match p {
        Some(p) if kinds.contains(&p.kind.as_str()) => Ok(Json(p).into_response()),
        _ => Err(ApiError::not_found("profile")),
    }
}

pub async fn actors(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ProfileQuery>,
) -> ApiResult<Response> {
    profiles(app, ACTOR_TYPES, q.q).await
}

pub async fn actor(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    profile(app, ACTOR_TYPES, id).await
}

pub async fn malware_list(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ProfileQuery>,
) -> ApiResult<Response> {
    profiles(app, SOFTWARE_TYPES, q.q).await
}

pub async fn malware(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    profile(app, SOFTWARE_TYPES, id).await
}

pub async fn attack(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let cov = app.covered_techniques();
    let a = app.clone();
    let m = blocking(move || Ok(a.intel.attack_matrix(&cov)?)).await?;
    Ok(Json(m).into_response())
}
