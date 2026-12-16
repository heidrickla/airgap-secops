//! Reports, warninglists, vulnerability intelligence, TAXII client tokens and the MISP export.

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use secops_intel::reports::ReportSpec;
use secops_intel::taxii;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;

#[derive(Deserialize)]
pub struct TextQuery {
    q: Option<String>,
    limit: Option<usize>,
}

pub async fn reports(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<TextQuery>,
) -> ApiResult<Response> {
    let a = app.clone();
    let out = blocking(move || Ok(a.intel.reports(q.q.as_deref())?)).await?;
    Ok(Json(out).into_response())
}

pub async fn report(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let r = app
        .intel
        .report(&id)?
        .ok_or_else(|| ApiError::not_found("report"))?;
    Ok(Json(r).into_response())
}

pub async fn report_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(spec): Json<ReportSpec>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let r = app
        .intel
        .save_report(None, &spec, &s.username, OffsetDateTime::now_utc())?
        .ok_or_else(|| ApiError::not_found("report"))?;
    app.audit(&s.username, "intel.report.create", &r.id, &r.title);
    Ok((StatusCode::CREATED, Json(r)).into_response())
}

pub async fn report_put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(spec): Json<ReportSpec>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let r = app
        .intel
        .save_report(Some(&id), &spec, &s.username, OffsetDateTime::now_utc())?
        .ok_or_else(|| ApiError::not_found("report"))?;
    app.audit(&s.username, "intel.report.update", &r.id, &r.title);
    Ok(Json(r).into_response())
}

pub async fn report_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    if !app.intel.delete_report(&id)? {
        return Err(ApiError::not_found("report"));
    }
    app.audit(&s.username, "intel.report.delete", &id, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn warninglists(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    Ok(Json(app.intel.warninglists()?).into_response())
}

pub async fn warninglist(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let (list, values) = app
        .intel
        .warninglist(id)?
        .ok_or_else(|| ApiError::not_found("warninglist"))?;
    let mut v = serde_json::to_value(list).map_err(anyhow::Error::from)?;
    v["values"] = json!(values);
    Ok(Json(v).into_response())
}

pub async fn warninglist_import(
    State(app): State<Arc<App>>,
    a: Auth,
    body: String,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let ap = app.clone();
    let list = blocking(move || {
        let l = ap
            .intel
            .import_warninglist(&body, OffsetDateTime::now_utc())?;
        ap.intel_changed(Vec::new());
        Ok(l)
    })
    .await?;
    app.audit(
        &s.username,
        "intel.warninglist.import",
        &list.name,
        &format!("{} entries", list.entries),
    );
    Ok((StatusCode::CREATED, Json(list)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toggle {
    enabled: bool,
}

pub async fn warninglist_toggle(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
    Json(t): Json<Toggle>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    if !app.intel.set_warninglist_enabled(id, t.enabled)? {
        return Err(ApiError::not_found("warninglist"));
    }
    let ap = app.clone();
    blocking(move || {
        ap.intel_changed(Vec::new());
        Ok(())
    })
    .await?;
    let (list, _) = app
        .intel
        .warninglist(id)?
        .ok_or_else(|| ApiError::not_found("warninglist"))?;
    app.audit(
        &s.username,
        "intel.warninglist.toggle",
        &list.name,
        if t.enabled { "enabled" } else { "disabled" },
    );
    Ok(Json(list).into_response())
}

pub async fn warninglist_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    if !app.intel.delete_warninglist(id)? {
        return Err(ApiError::not_found("warninglist"));
    }
    let ap = app.clone();
    blocking(move || {
        ap.intel_changed(Vec::new());
        Ok(())
    })
    .await?;
    app.audit(&s.username, "intel.warninglist.delete", &id.to_string(), "");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct CheckQuery {
    value: String,
}

pub async fn warninglist_check(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<CheckQuery>,
) -> ApiResult<Response> {
    let (t, v) = secops_intel::detect(&q.value)
        .ok_or_else(|| ApiError::bad("cannot tell what kind of value this is"))?;
    let hits: Vec<_> = app.intel.warninglisted(t, &v)?.into_iter().collect();
    Ok(Json(json!({"value": v, "type": t, "hits": hits})).into_response())
}

pub async fn kev(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<TextQuery>,
) -> ApiResult<Response> {
    let (_, list) = app.intel.kev_list(q.q.as_deref(), q.limit.unwrap_or(200))?;
    Ok(Json(list).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchBody {
    os_family: String,
    packages: Vec<(String, String)>,
}

pub async fn vulns_match(
    State(app): State<Arc<App>>,
    _a: Auth,
    Json(b): Json<MatchBody>,
) -> ApiResult<Response> {
    if b.packages.len() > 50_000 {
        return Err(ApiError::bad("at most 50000 packages"));
    }
    let a = app.clone();
    let out = blocking(move || Ok(a.match_packages(&b.os_family, &b.packages)?)).await?;
    Ok(Json(out).into_response())
}

pub async fn taxii_clients(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    Ok(Json(app.intel.taxii_clients()?).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewClient {
    name: String,
}

pub async fn taxii_client_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<NewClient>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let (c, token) = app
        .intel
        .create_taxii_client(&b.name, OffsetDateTime::now_utc())?;
    app.audit(&s.username, "intel.taxii.client.create", &c.name, "");
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": c.id, "name": c.name, "token": token})),
    )
        .into_response())
}

pub async fn taxii_client_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !app.intel.delete_taxii_client(id)? {
        return Err(ApiError::not_found("client"));
    }
    app.audit(
        &s.username,
        "intel.taxii.client.delete",
        &id.to_string(),
        "",
    );
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn taxii_info(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let (ind, graph) = app.intel.taxii_counts(OffsetDateTime::now_utc())?;
    Ok(Json(json!({
        "discovery": "/taxii2/",
        "collections": [
            {"id": taxii::INDICATORS, "title": "indicators", "objects": ind},
            {"id": taxii::GRAPH, "title": "graph", "objects": graph},
        ],
    }))
    .into_response())
}

pub async fn export_misp(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let ap = app.clone();
    let (event, _, _) =
        blocking(move || Ok(ap.intel.misp_feed(OffsetDateTime::now_utc())?)).await?;
    app.audit(&s.username, "intel.export.misp", "", "");
    let mut r = Json(event).into_response();
    r.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"airgap-secops-misp-event.json\""),
    );
    Ok(r)
}
