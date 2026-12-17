//! `/api/network/*`: the Network page. Summary panels come from the event
//! store through the query engine; assets and beacons from secops-ndr's
//! analytics; flow detail joins every record that shares a Community ID.

use crate::app::App;
use crate::auth::Role;
use crate::util::{query_term, range};
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use secops_case::AlertFilter;
use secops_core::{Alert, Event, TimeRange};
use secops_query::traffic::Traffic;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Connection records from the sensor, flow collectors and imported engines.
pub const CONN_SEARCH: &str =
    "(kind=ndr.conn OR kind=ndr.flow OR kind=zeek.conn OR kind=suricata.flow)";
/// Events a pcap import makes at most.
const MAX_IMPORT_EVENTS: usize = 500_000;

#[derive(Deserialize)]
pub struct RangeQuery {
    from: Option<String>,
    to: Option<String>,
}

fn names(rows: &[(String, Traffic)]) -> Vec<Value> {
    rows.iter()
        .map(|(name, t)| json!({"name":name, "count":t.conns}))
        .collect()
}

/// `GET /api/network/summary`
pub async fn summary(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<RangeQuery>,
) -> ApiResult<Response> {
    let caller = a.caller();
    let out =
        blocking(move || {
            let now = OffsetDateTime::now_utc();
            let r = range(q.from.as_deref(), q.to.as_deref(), now)?;
            let summary = app.query.traffic(r)?;
            let top_talkers: Vec<Value> = summary.talkers.iter().map(|(ip, t)| {
            json!({"ip":ip, "bytes_out":t.bytes_out, "bytes_in":t.bytes_in, "conns":t.conns})
        }).collect();
            let protocols: Vec<Value> = summary.protocols.iter().map(|(protocol, t)| {
            json!({"protocol":protocol, "conns":t.conns, "bytes":t.bytes()})
        }).collect();
            let points: Vec<Value> = summary
                .chart
                .iter()
                .map(|(&seconds, t)| {
                    let time = OffsetDateTime::from_unix_timestamp(seconds)
                        .ok()
                        .map(crate::util::rfc3339);
                    json!({"t":time, "bytes_out":t.bytes_out, "bytes_in":t.bytes_in})
                })
                .collect();
            let counts = app.ndr.counts(now);
            let findings_n = secops_case::network_finding_count(&app.db(), &caller, r)?;
            Ok(json!({
                "totals": {
                    "conns": summary.total.conns,
                    "bytes": summary.total.bytes(),
                    "assets": counts.assets,
                    "new_assets": counts.new_assets,
                    "beacons": counts.beacons,
                    "findings": findings_n,
                },
                "top_talkers": top_talkers,
                "protocols": protocols,
                "bytes": {"span_secs": summary.span_secs, "points": points},
                "top_dns": names(&summary.dns),
                "top_tls": names(&summary.tls),
            }))
        })
        .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct AssetQuery {
    q: Option<String>,
    new: Option<String>,
    limit: Option<usize>,
}

/// `GET /api/network/assets`
pub async fn assets(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<AssetQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);
    let new_only = matches!(q.new.as_deref(), Some("1" | "true"));
    let list = app.ndr.assets(
        q.q.as_deref().unwrap_or(""),
        new_only,
        limit,
        OffsetDateTime::now_utc(),
    );
    Ok(Json(list).into_response())
}

/// `GET /api/network/assets/{id}`: the asset, its alerts and latest connections.
pub async fn asset(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let caller = a.caller();
    let out = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let asset = app
            .ndr
            .asset(&id, now)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no asset {id}")))?;
        let mut alerts = Vec::new();
        let mut conns = Vec::new();
        // Alerts naming any of its addresses (a few at most), newest first.
        let mut seen = HashSet::new();
        for ip in asset.ips.iter().take(16) {
            let filter = AlertFilter {
                entity: Some(format!("ip:{ip}")),
                limit: Some(50),
                ..AlertFilter::default()
            };
            for al in secops_case::list_alerts(&app.db(), &filter, &caller)? {
                if seen.insert(al.id) {
                    alerts.push(al);
                }
            }
        }
        alerts.sort_by_key(|a| std::cmp::Reverse(a.time));
        alerts.truncate(50);
        if let Some(ip) = &asset.ip {
            let v = query_term(ip);
            let q = format!("{CONN_SEARCH} AND (src_ip={v} OR dst_ip={v})");
            let r = TimeRange {
                from: now - Duration::days(i64::from(app.cfg.retention_days)),
                to: now,
            };
            conns = app
                .store
                .search(&secops_query::parse(&q)?.filter(), r, 50)
                .map_err(anyhow::Error::from)?;
        }
        Ok(json!({"asset": asset, "alerts": alerts, "conns": conns}))
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct BeaconQuery {
    min_score: Option<f64>,
    limit: Option<usize>,
}

/// `GET /api/network/beacons`
pub async fn beacons(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<BeaconQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(200).clamp(1, 5000);
    Ok(Json(app.ndr.beacons(q.min_score.unwrap_or(0.0), limit)).into_response())
}

#[derive(Deserialize)]
pub struct LimitQuery {
    limit: Option<usize>,
}

/// `GET /api/network/findings`
pub async fn list_findings(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Response> {
    let caller = a.caller();
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let out =
        blocking(move || Ok(secops_case::network_findings(&app.db(), &caller, limit)?)).await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
pub struct FlowQuery {
    id: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

fn is_conn(e: &Event) -> bool {
    matches!(
        e.kind.as_str(),
        "ndr.conn" | "ndr.flow" | "zeek.conn" | "suricata.flow"
    )
}

/// `GET /api/network/flow?id=<community_id>`: every record of one flow.
pub async fn flow(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<FlowQuery>,
) -> ApiResult<Response> {
    let caller = a.caller();
    let id =
        q.id.filter(|i| !i.trim().is_empty())
            .ok_or_else(|| ApiError::bad("id (a Community ID) is required"))?;
    let out = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let from = q.from.clone().unwrap_or_else(|| "-7d".into());
        let r = range(Some(&from), q.to.as_deref(), now)?;
        let filter = secops_store::Filter::eq("network.community_id", &id);
        let mut events = app
            .store
            .search(&filter, r, 2000)
            .map_err(anyhow::Error::from)?;
        events.sort_by_key(|e| e.time);
        let ids: HashSet<uuid::Uuid> = events.iter().map(|e| e.id).collect();
        let mut ips: Vec<String> = Vec::new();
        for e in &events {
            for ip in [&e.src_ip, &e.dst_ip].into_iter().flatten() {
                if !ips.contains(ip) {
                    ips.push(ip.clone());
                }
            }
        }
        // Alerts about this flow: ones citing its events, or network findings naming both ends.
        let mut alerts: Vec<Alert> = Vec::new();
        if let Some(first) = ips.first() {
            let filter = AlertFilter {
                entity: Some(format!("ip:{first}")),
                limit: Some(500),
                ..AlertFilter::default()
            };
            for al in secops_case::list_alerts(&app.db(), &filter, &caller)? {
                let cites = al.event_ids.iter().any(|i| ids.contains(i));
                let both = ips.len() >= 2
                    && ips
                        .iter()
                        .take(2)
                        .all(|ip| al.entities.iter().any(|en| &en.value == ip));
                if cites || (both && al.rule_id.starts_with("ndr")) {
                    alerts.push(al);
                }
            }
        }
        let pcap = crate::xdr::pcap_status(&events);
        let (conns, rest): (Vec<Event>, Vec<Event>) = events.into_iter().partition(is_conn);
        let (endpoint, records): (Vec<Event>, Vec<Event>) =
            rest.into_iter().partition(|e| e.kind.starts_with("edr."));
        Ok(json!({
            "community_id": id,
            "conns": conns,
            "records": records,
            "endpoint": endpoint,
            "alerts": alerts,
            "pcap": pcap,
        }))
    })
    .await?;
    Ok(Json(out).into_response())
}

/// `GET /api/network/pcap`: packet download through the sensor agent that saw
/// the flow ([`crate::xdr::pcap_download`]).
pub use crate::xdr::pcap_download;

/// `POST /api/network/pcap`: a multipart form with `file` (pcap or pcapng).
/// The packets run through the same flow engine and parsers as the sensor;
/// the events enter the ingest pipeline with source `pcap`.
pub async fn pcap_upload(
    State(app): State<Arc<App>>,
    a: Auth,
    mut form: Multipart,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let mut data = None;
    let mut file_name = String::from("upload");
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|e| ApiError::bad(format!("bad form: {e}")))?
    {
        if field.name() == Some("file") {
            file_name = field.file_name().unwrap_or("upload").to_owned();
            data = Some(
                field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad(format!("reading the file: {e}")))?,
            );
        }
    }
    let data = data.ok_or_else(|| ApiError::bad("the form needs a file"))?;
    let flow = secops_ndr::FlowConfig {
        home_nets: app.cfg.ndr.analytics()?.home_nets,
        ..secops_ndr::FlowConfig::default()
    };
    let (events, st) = blocking(move || {
        secops_ndr::sensor::analyze_pcap(&data[..], "pcap-import", flow, MAX_IMPORT_EVENTS)
            .map_err(|e| ApiError::bad(format!("the capture could not be read: {e}")))
    })
    .await?;
    app.submit(events).await?;
    app.audit(
        &s.username,
        "network.pcap_import",
        &file_name,
        &format!(
            "{} packets, {} flows, {} events, {} skipped",
            st.packets, st.flows, st.events, st.skipped
        ),
    );
    Ok(Json(json!({"packets": st.packets, "flows": st.flows, "events": st.events, "skipped": st.skipped})).into_response())
}
