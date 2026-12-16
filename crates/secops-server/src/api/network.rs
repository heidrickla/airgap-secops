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
use secops_case::{AlertFilter, Caller};
use secops_core::{Alert, Event, QueryEngine, TimeRange};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Connection records from the sensor, flow collectors and imported engines.
pub const CONN_SEARCH: &str =
    "(kind=ndr.conn OR kind=ndr.flow OR kind=zeek.conn OR kind=suricata.flow)";
const DNS_SEARCH: &str = "(kind=ndr.dns OR kind=zeek.dns OR kind=suricata.dns)";
const TLS_SEARCH: &str = "(kind=ndr.tls OR kind=zeek.ssl OR kind=suricata.tls)";
/// Events a pcap import makes at most.
const MAX_IMPORT_EVENTS: usize = 500_000;

#[derive(Deserialize)]
pub struct RangeQuery {
    from: Option<String>,
    to: Option<String>,
}

fn num(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn top_list(app: &App, q: &str, field: &str, r: TimeRange) -> ApiResult<Vec<Value>> {
    let res = app.query.run(
        &format!("{q} | stats count by {field} | sort -count | head 10"),
        r,
        10,
    )?;
    Ok(res
        .rows
        .iter()
        .filter(|row| !text(row.get(field)).is_empty())
        .map(|row| json!({"name": text(row.get(field)), "count": num(row.get("count")) as u64}))
        .collect())
}

/// Findings: analytics alerts (`ndr.`) and shipped network rules (`ndr-`).
fn findings(
    app: &App,
    caller: &Caller,
    since: Option<OffsetDateTime>,
    limit: usize,
) -> ApiResult<Vec<Alert>> {
    let ids: Vec<String> = {
        let db = app.db();
        let mut st = db.prepare_cached(
            "SELECT id FROM case_alerts WHERE (rule_id LIKE 'ndr.%' OR rule_id LIKE 'ndr-%') AND time >= ?1
             ORDER BY time DESC, id DESC LIMIT ?2",
        )?;
        let since = since.map_or(i64::MIN, |t| t.unix_timestamp_nanos() as i64);
        st.query_map(rusqlite::params![since, limit as i64], |r| r.get(0))?
            .collect::<Result<_, _>>()?
    };
    let db = app.db();
    let mut out = Vec::new();
    for id in ids {
        let Ok(id) = id.parse() else { continue };
        // Alerts in incidents the caller may not see are left out.
        if let Ok(a) = secops_case::get_alert(&db, id, caller) {
            out.push(a);
        }
    }
    Ok(out)
}

/// `GET /api/network/summary`
pub async fn summary(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<RangeQuery>,
) -> ApiResult<Response> {
    let caller = a.caller();
    let out = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let r = range(q.from.as_deref(), q.to.as_deref(), now)?;
        let totals = app.query.run(
            &format!("{CONN_SEARCH} | stats count as conns, sum(network.bytes_out) as bytes_out, sum(network.bytes_in) as bytes_in"),
            r,
            1,
        )?;
        let t = totals.rows.first();
        let bytes = num(t.and_then(|t| t.get("bytes_out"))) + num(t.and_then(|t| t.get("bytes_in")));
        let talkers = app.query.run(
            &format!(
                "{CONN_SEARCH} | stats count as conns, sum(network.bytes_out) as bytes_out, sum(network.bytes_in) as bytes_in by src_ip \
                 | eval total = coalesce(bytes_out, 0) + coalesce(bytes_in, 0) | sort -total | head 10"
            ),
            r,
            10,
        )?;
        let top_talkers: Vec<Value> = talkers
            .rows
            .iter()
            .map(|row| {
                json!({"ip": text(row.get("src_ip")), "bytes_out": num(row.get("bytes_out")) as u64,
                       "bytes_in": num(row.get("bytes_in")) as u64, "conns": num(row.get("conns")) as u64})
            })
            .collect();
        let protos = app.query.run(
            &format!(
                "{CONN_SEARCH} | eval protocol = coalesce(network.protocol, network.transport) \
                 | stats count as conns, sum(network.bytes_out) as bo, sum(network.bytes_in) as bi by protocol \
                 | eval bytes = coalesce(bo, 0) + coalesce(bi, 0) | sort -conns | head 10"
            ),
            r,
            10,
        )?;
        let protocols: Vec<Value> = protos
            .rows
            .iter()
            .map(|row| json!({"protocol": text(row.get("protocol")), "conns": num(row.get("conns")) as u64, "bytes": num(row.get("bytes")) as u64}))
            .collect();
        let span = if r.to - r.from > Duration::days(2) { "1d" } else { "1h" };
        let chart = app.query.run(
            &format!("{CONN_SEARCH} | timechart span={span} sum(network.bytes_out) as bytes_out, sum(network.bytes_in) as bytes_in"),
            r,
            1000,
        )?;
        let points: Vec<Value> = chart
            .rows
            .iter()
            .map(|row| json!({"t": row.get("_time").cloned().unwrap_or(Value::Null), "bytes_out": num(row.get("bytes_out")) as u64, "bytes_in": num(row.get("bytes_in")) as u64}))
            .collect();
        let counts = app.ndr.counts(now);
        let findings_n = findings(&app, &caller, Some(r.from), 10_000)?.len();
        Ok(json!({
            "totals": {
                "conns": num(t.and_then(|t| t.get("conns"))) as u64,
                "bytes": bytes as u64,
                "assets": counts.assets,
                "new_assets": counts.new_assets,
                "beacons": counts.beacons,
                "findings": findings_n,
            },
            "top_talkers": top_talkers,
            "protocols": protocols,
            "bytes": {"span_secs": chart.series_span_secs.unwrap_or(3600), "points": points},
            "top_dns": top_list(&app, DNS_SEARCH, "dns.question.name", r)?,
            "top_tls": top_list(&app, TLS_SEARCH, "tls.client.server_name", r)?,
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
    let out = blocking(move || findings(&app, &caller, None, limit)).await?;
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
