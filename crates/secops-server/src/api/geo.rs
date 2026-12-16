//! `/api/geo/*`: the databases (status, upload, rollback, the optional
//! fetch), address lookups for the pages that show geo beside an address,
//! and traffic by country for the Traffic map.

use crate::app::App;
use crate::auth::Role;
use crate::util::range;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Multipart, Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use secops_geo::{GeoError, Lookup, MapFilter, Slot, Traffic};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;

/// Records the map reads: connections, flows, endpoint connections and firewall drops.
pub const MAP_SEARCH: &str = "(kind=ndr.conn OR kind=ndr.flow OR kind=zeek.conn OR kind=suricata.flow \
OR kind=edr.network OR action=connection_blocked)";
/// Events one map request reads at most.
const MAX_MAP_EVENTS: u64 = 500_000;
/// Addresses one lookup request takes at most.
const MAX_LOOKUP: usize = 200;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/geo/status", get(status))
        .route("/api/geo/lookup", get(lookup))
        .route("/api/geo/map", get(map))
        .route("/api/geo/databases/{slot}/rollback", post(rollback))
        .route("/api/geo/fetch", post(fetch))
}

/// The upload, which takes database-sized bodies.
pub fn upload_routes() -> Router<Arc<App>> {
    Router::new().route("/api/geo/databases", post(upload))
}

impl From<GeoError> for ApiError {
    fn from(e: GeoError) -> Self {
        match e {
            GeoError::Invalid(m) => ApiError::bad(m),
            GeoError::Fetch(m) => ApiError::new(axum::http::StatusCode::BAD_GATEWAY, m),
            GeoError::Io(m) => anyhow::anyhow!(m).into(),
        }
    }
}

/// `GET /api/geo/status`
async fn status(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Json<Value>> {
    Ok(Json(app.geo.status(OffsetDateTime::now_utc())))
}

/// `POST /api/geo/databases`: admin, multipart `file` (`.mmdb` or `.mmdb.gz`).
async fn upload(
    State(app): State<Arc<App>>,
    a: Auth,
    mut form: Multipart,
) -> ApiResult<Json<Value>> {
    let s = a.require(Role::Admin)?.clone();
    let mut data = None;
    let mut name = String::from("upload");
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|e| ApiError::bad(format!("bad form: {e}")))?
    {
        if field.name() == Some("file") {
            name = field.file_name().unwrap_or("upload").to_owned();
            data = Some(
                field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad(format!("reading the file: {e}")))?,
            );
        }
    }
    let data = data.ok_or_else(|| ApiError::bad("the form needs a file"))?;
    let (app2, user, file) = (app.clone(), s.username.clone(), name.clone());
    let res = blocking(move || {
        app2.geo
            .files
            .install(
                data.to_vec(),
                &format!("upload {file} by {user}"),
                OffsetDateTime::now_utc(),
            )
            .map_err(ApiError::from)
    })
    .await;
    match res {
        Ok(info) => {
            app.audit(
                &s.username,
                "geo.install",
                &name,
                &format!("{} built {}", info.database_type, info.built.date()),
            );
            Ok(Json(
                json!({"installed": info, "status": app.geo.status(OffsetDateTime::now_utc())}),
            ))
        }
        Err(e) => {
            app.audit(&s.username, "geo.refused", &name, &e.message);
            Err(e)
        }
    }
}

/// `POST /api/geo/databases/{slot}/rollback`: admin.
async fn rollback(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(slot): Path<String>,
) -> ApiResult<Json<Value>> {
    let s = a.require(Role::Admin)?.clone();
    let slot = Slot::parse(&slot).ok_or_else(|| ApiError::not_found("database slot"))?;
    let app2 = app.clone();
    let info = blocking(move || {
        app2.geo
            .files
            .rollback(slot, OffsetDateTime::now_utc())
            .map_err(ApiError::from)
    })
    .await?;
    app.audit(
        &s.username,
        "geo.rollback",
        slot.as_str(),
        &format!("{} built {}", info.database_type, info.built.date()),
    );
    Ok(Json(
        json!({"installed": info, "status": app.geo.status(OffsetDateTime::now_utc())}),
    ))
}

/// `POST /api/geo/fetch`: admin; 409 unless `geo.fetch_enabled`.
async fn fetch(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Json<Value>> {
    let s = a.require(Role::Admin)?.clone();
    if !app.geo.cfg.fetch_enabled {
        return Err(ApiError::conflict(
            "fetching is off (geo.fetch_enabled); drop the files into the inbox or upload them",
        ));
    }
    let (app2, user) = (app.clone(), s.username.clone());
    let report = blocking(move || Ok(app2.geo.fetch(&user))).await?;
    app.audit(
        &s.username,
        "geo.fetch",
        "dbip",
        &format!(
            "installed {}; errors {}",
            report.installed.join(", "),
            report.errors.join(", ")
        ),
    );
    Ok(Json(
        json!({"report": report, "status": app.geo.status(OffsetDateTime::now_utc())}),
    ))
}

#[derive(Deserialize)]
struct LookupQuery {
    ip: String,
}

/// `GET /api/geo/lookup?ip=a,b,...`: what the databases say about each address.
async fn lookup(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<LookupQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let ips: Vec<&str> =
        q.ip.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
    if ips.len() > MAX_LOOKUP {
        return Err(ApiError::bad(format!(
            "at most {MAX_LOOKUP} addresses at once"
        )));
    }
    Ok(Json(
        ips.into_iter()
            .map(|s| match secops_geo::enrich::parse_ip(s) {
                None => json!({"ip": s, "scope": "invalid", "geo": null}),
                Some(ip) => match app.geo.locator.lookup(ip) {
                    Lookup::Internal => json!({"ip": s, "scope": "internal", "geo": null}),
                    Lookup::Public(g) => json!({"ip": s, "scope": "public", "geo": g}),
                },
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct MapQuery {
    from: Option<String>,
    to: Option<String>,
    /// `both` (default), `inbound` or `outbound`.
    direction: Option<String>,
    host: Option<String>,
    sensor: Option<String>,
    protocol: Option<String>,
}

/// `GET /api/geo/map`
async fn map(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<MapQuery>,
) -> ApiResult<Json<Value>> {
    let (inbound, outbound) = match q.direction.as_deref().unwrap_or("both") {
        "both" | "" => (true, true),
        "inbound" => (true, false),
        "outbound" => (false, true),
        other => {
            return Err(ApiError::bad(format!(
                "direction {other:?} is not both, inbound or outbound"
            )));
        }
    };
    let some = |v: Option<String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let filter = MapFilter {
        inbound,
        outbound,
        host: some(q.host),
        sensor: some(q.sensor),
        protocol: some(q.protocol),
    };
    blocking(move || {
        let now = OffsetDateTime::now_utc();
        let r = range(q.from.as_deref(), q.to.as_deref(), now)?;
        let search = secops_query::parse(MAP_SEARCH)?.filter();
        let geo = &app.geo;
        let mut t = Traffic::default();
        let mut read = 0u64;
        app.store
            .scan(&search, r, &mut |ev| {
                t.add(&ev, &geo.enricher, &geo.locator, &filter);
                read += 1;
                read < MAX_MAP_EVENTS
            })
            .map_err(|e| anyhow::anyhow!("map scan: {e}"))?;
        let mut out = serde_json::to_value(t.finish()).map_err(anyhow::Error::from)?;
        out["home"] = json!(geo.cfg.home);
        out["truncated"] = json!(read >= MAX_MAP_EVENTS);
        out["databases"] = json!(geo.locator.has_data());
        out["attribution"] = geo.status(now)["attribution"].clone();
        Ok(Json(out))
    })
    .await
}
