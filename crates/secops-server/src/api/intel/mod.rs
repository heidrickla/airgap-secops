//! Threat intel: indicators, file import, feed folders. Every change rebuilds
//! the ingest matcher; new indicators start a retrohunt on the job queue.
//! The submodules hold the platform routes ([`routes`]) and the TAXII server
//! ([`taxii_routes`]).

pub mod exchange;
pub mod feeds;
pub mod graph;
pub mod hunts;
pub mod indicators;
pub mod taxii;

use crate::app::App;
use crate::auth::Role;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use secops_core::Severity;
use secops_intel::{Change, IocQuery, IocType, NewIoc};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;

#[derive(Deserialize)]
pub struct ListQuery {
    q: Option<String>,
    #[serde(rename = "type")]
    ioc_type: Option<String>,
    source: Option<String>,
    limit: Option<usize>,
}

pub async fn list(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Response> {
    let ioc_type = match q.ioc_type.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => Some(
            IocType::parse(t)
                .ok_or_else(|| ApiError::bad(format!("unknown indicator type {t:?}")))?,
        ),
        None => None,
    };
    let out = app.intel.search(&IocQuery {
        q: q.q,
        ioc_type,
        source: q.source.filter(|s| !s.is_empty()),
        limit: q.limit,
    })?;
    Ok(Json(out).into_response())
}

fn default_confidence() -> u8 {
    70
}

#[derive(Deserialize)]
pub struct AddBody {
    #[serde(rename = "type")]
    ioc_type: Option<IocType>,
    value: String,
    source: Option<String>,
    #[serde(default = "default_confidence")]
    confidence: u8,
    #[serde(default)]
    severity: Option<Severity>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    description: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires: Option<OffsetDateTime>,
}

pub async fn add(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<AddBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let (ioc_type, value) = match b.ioc_type {
        Some(t) => (t, b.value.trim().to_owned()),
        // Without a type, the value says what it is.
        None => secops_intel::detect(&b.value).ok_or_else(|| {
            ApiError::bad("cannot tell what kind of indicator this is; give its type")
        })?,
    };
    if b.confidence > 100 {
        return Err(ApiError::bad("confidence is 0 to 100"));
    }
    let n = NewIoc {
        ioc_type,
        value,
        source: b
            .source
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "manual".into()),
        confidence: b.confidence,
        severity: b.severity.unwrap_or(Severity::Medium),
        tags: b.tags,
        description: b.description,
        expires: b.expires,
        first_seen: None,
    };
    let (ioc, change) = app.intel.upsert(&n, OffsetDateTime::now_utc())?;
    let new = if change == Change::Added {
        vec![ioc.clone()]
    } else {
        Vec::new()
    };
    app.intel_changed(new);
    app.audit(
        &s.username,
        if change == Change::Added {
            "intel.add"
        } else {
            "intel.update"
        },
        &format!("{}:{}", ioc.ioc_type.as_str(), ioc.value),
        &ioc.source,
    );
    Ok(Json(ioc).into_response())
}

/// `POST /api/intel/import`: a multipart form with `file` and `source`.
pub async fn import(
    State(app): State<Arc<App>>,
    a: Auth,
    mut form: Multipart,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let mut text = None;
    let mut file_name = String::new();
    let mut source = String::from("manual");
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|e| ApiError::bad(format!("bad form: {e}")))?
    {
        match field.name() {
            Some("file") => {
                file_name = field.file_name().unwrap_or("upload").to_owned();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad(format!("reading the file: {e}")))?;
                text = Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            Some("source") => {
                let v = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad(format!("bad form: {e}")))?;
                if !v.trim().is_empty() {
                    source = v.trim().to_owned();
                }
            }
            _ => {}
        }
    }
    let text = text.ok_or_else(|| ApiError::bad("the form needs a file"))?;
    let ap = app.clone();
    let src = source.clone();
    let report = blocking(move || {
        Ok(secops_intel::import_auto(
            &ap.intel,
            &text,
            &src,
            OffsetDateTime::now_utc(),
        )?)
    })
    .await?;
    let body = json!({"added": report.added, "updated": report.updated, "skipped": report.skipped, "relations": report.relations});
    app.intel_changed(report.new_iocs);
    app.audit(
        &s.username,
        "intel.import",
        &file_name,
        &format!(
            "source {source}: {} added, {} updated, {} skipped",
            report.added, report.updated, report.skipped
        ),
    );
    Ok(Json(body).into_response())
}

pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let ioc = app
        .intel
        .get(id)?
        .ok_or_else(|| ApiError::not_found("indicator"))?;
    app.intel.delete(id)?;
    app.intel_changed(Vec::new());
    app.audit(
        &s.username,
        "intel.delete",
        &format!("{}:{}", ioc.ioc_type.as_str(), ioc.value),
        "",
    );
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn feeds(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    Ok(Json(app.feeds.feeds(&app.intel)?).into_response())
}

/// The threat intelligence platform routes under `/api/intel/` (docs/API.md).
pub fn routes() -> Router<Arc<App>> {
    use axum::routing::delete as del;
    Router::new()
        .route("/api/intel/indicators", get(indicators::list))
        .route("/api/intel/indicators/{id}", get(indicators::get))
        .route("/api/intel/rescore", post(indicators::rescore))
        .route("/api/intel/sightings", get(indicators::sightings))
        .route(
            "/api/intel/sightings/{id}",
            axum::routing::patch(indicators::mark),
        )
        .route("/api/intel/enrich", get(indicators::enrich))
        .route(
            "/api/intel/subscriptions",
            get(feeds::list).post(feeds::create),
        )
        .route("/api/intel/parsers", get(feeds::parsers))
        .route(
            "/api/intel/subscriptions/{name}",
            get(feeds::get).patch(feeds::update).delete(feeds::delete),
        )
        .route("/api/intel/subscriptions/{name}/run", post(feeds::run))
        .route("/api/intel/graph/objects", get(graph::objects))
        .route("/api/intel/graph/objects/{id}", get(graph::object))
        .route("/api/intel/graph/neighbors", get(graph::neighbors))
        .route("/api/intel/graph/path", get(graph::path))
        .route("/api/intel/graph/indicator", get(graph::indicator))
        .route("/api/intel/actors", get(graph::actors))
        .route("/api/intel/actors/{id}", get(graph::actor))
        .route("/api/intel/malware", get(graph::malware_list))
        .route("/api/intel/malware/{id}", get(graph::malware))
        .route("/api/intel/attack", get(graph::attack))
        .route("/api/intel/hunts", get(hunts::list).post(hunts::create))
        .route("/api/intel/hunts/validate", post(hunts::check))
        .route("/api/intel/hunts/test", post(hunts::test))
        .route(
            "/api/intel/hunts/{id}",
            get(hunts::get)
                .put(hunts::put)
                .patch(hunts::toggle)
                .delete(hunts::delete),
        )
        .route(
            "/api/intel/reports",
            get(exchange::reports).post(exchange::report_create),
        )
        .route(
            "/api/intel/reports/{id}",
            get(exchange::report)
                .put(exchange::report_put)
                .delete(exchange::report_delete),
        )
        .route(
            "/api/intel/warninglists",
            get(exchange::warninglists).post(exchange::warninglist_import),
        )
        .route(
            "/api/intel/warninglists/check",
            get(exchange::warninglist_check),
        )
        .route(
            "/api/intel/warninglists/{id}",
            get(exchange::warninglist)
                .patch(exchange::warninglist_toggle)
                .delete(exchange::warninglist_delete),
        )
        .route("/api/intel/kev", get(exchange::kev))
        .route("/api/intel/vulns/match", post(exchange::vulns_match))
        .route(
            "/api/intel/taxii/clients",
            get(exchange::taxii_clients).post(exchange::taxii_client_create),
        )
        .route(
            "/api/intel/taxii/clients/{id}",
            del(exchange::taxii_client_delete),
        )
        .route("/api/intel/taxii/info", get(exchange::taxii_info))
        .route("/api/intel/export/misp", get(exchange::export_misp))
}

/// The TAXII 2.1 server and the MISP feed, authenticated by client token, not session.
pub fn taxii_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/taxii2/", get(taxii::discovery))
        .route("/taxii2/api/", get(taxii::api_root))
        .route("/taxii2/api/collections/", get(taxii::collections))
        .route("/taxii2/api/collections/{id}/", get(taxii::collection))
        .route("/taxii2/api/collections/{id}/objects/", get(taxii::objects))
        .route(
            "/taxii2/api/collections/{id}/manifest/",
            get(taxii::manifest),
        )
        .route("/misp-feed/{file}", get(taxii::misp_feed))
}
