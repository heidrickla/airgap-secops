//! XDR glue: stage 2's endpoint fleet, network sensor and threat intelligence
//! wired into one system (docs/DESIGN-XDR.md).
//!
//! - The intel module's enabled YARA hunts are the fleet's YARA rules, each
//!   under its hunt id, so agent policies carry them and `yara_scan` rule ids
//!   are hunt ids.
//! - Every package inventory an agent reports is matched against the
//!   vulnerability trackers; the hits are kept per agent for the endpoint
//!   page, and a newly seen KEV hit becomes an `edr.vulnerability` event that
//!   the shipped rule `edr-kev-vulnerable-package` turns into an alert.
//! - Alerts carry XDR join keys (storyline roots and Community IDs from
//!   `Fleet::correlate`), so incident grouping joins endpoint and network
//!   alerts about one connection or one chain of processes.
//! - Packet drill-down: the flow page's pcap download finds the sensor agent
//!   that saw the flow, queues a `pcap` command for it, and hands back the
//!   file once the agent has uploaded it.

use crate::api::network::CONN_SEARCH;
use crate::app::App;
use crate::auth::Role;
use crate::edr::{edr_error, request_action};
use crate::util::{range, rfc3339};
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rusqlite::{Connection, OptionalExtension, params};
use secops_case::{Caller, GroupKey};
use secops_core::agent::{Action, YaraRule};
use secops_core::{Alert, Event, Severity, TimeRange};
use secops_edr::{AgentInfo, CommandView, InventoryObserver, Package, YaraRulesProvider};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Weak};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Events of one alert read to find its join keys.
const KEY_EVENTS: usize = 50;
/// Of those, how many may come from the store (the rest must be in the batch).
const KEY_STORE_LOOKUPS: usize = 10;
/// Records of a flow read to find the sensor agent that saw it.
const FLOW_RECORDS: usize = 500;
/// Slack around a flow's records when asking the ring for its packets.
const PCAP_SLACK: Duration = Duration::seconds(60);
/// Flows described on an incident's XDR card.
const INCIDENT_FLOWS: usize = 20;

/// Fills in the fleet's hooks and creates this module's table. Called once
/// the App exists, since both hooks reach it.
pub fn wire(app: &Arc<App>) -> anyhow::Result<()> {
    init(&app.db())?;
    let weak = Arc::downgrade(app);
    app.fleet
        .set_yara_provider(Arc::new(IntelYara(weak.clone())));
    app.fleet.set_inventory_observer(Arc::new(VulnWatch(weak)));
    Ok(())
}

fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS srv_agent_vulns (
            agent_id TEXT PRIMARY KEY,
            checked INTEGER NOT NULL,
            os_family TEXT,
            packages INTEGER NOT NULL,
            hits TEXT NOT NULL
        );",
    )
}

// --- YARA hunts to agent policy ---------------------------------------------

/// The enabled YARA hunts as policy rules, each named by its hunt id.
pub struct IntelYara(Weak<App>);

impl YaraRulesProvider for IntelYara {
    fn rules(&self) -> Vec<YaraRule> {
        let Some(app) = self.0.upgrade() else {
            return Vec::new();
        };
        match app.yara_rules() {
            Ok(rules) => rules
                .into_iter()
                .map(|r| YaraRule {
                    id: r.id.to_string(),
                    name: r.name,
                    source: r.source,
                })
                .collect(),
            Err(e) => {
                tracing::warn!(error = %e, "reading the YARA hunts for agent policy failed");
                Vec::new()
            }
        }
    }
}

// --- vulnerabilities from inventories ---------------------------------------

/// The family the vulnerability trackers key on, from an agent's OS name
/// (`PRETTY_NAME` of os-release): `arch`, or `debian:<codename>`. Other
/// systems (Ubuntu included, which the Debian tracker does not cover) give none.
pub fn os_family(os: &str) -> Option<String> {
    let l = os.trim().to_ascii_lowercase();
    if l.starts_with("arch") || l.contains("arch linux") {
        return Some("arch".into());
    }
    if !l.contains("debian") {
        return None;
    }
    const NAMES: &[(&str, &str)] = &[
        ("9", "stretch"),
        ("10", "buster"),
        ("11", "bullseye"),
        ("12", "bookworm"),
        ("13", "trixie"),
        ("14", "forky"),
    ];
    let known = |w: &str| NAMES.iter().any(|(_, n)| *n == w);
    // "Debian GNU/Linux 12 (bookworm)", "Debian GNU/Linux trixie/sid".
    if let Some(inner) = l.split_once('(').and_then(|(_, r)| r.split_once(')')) {
        let w = inner.0.trim();
        if known(w) {
            return Some(format!("debian:{w}"));
        }
    }
    for word in l.split(|c: char| c.is_whitespace() || c == '/') {
        if known(word) {
            return Some(format!("debian:{word}"));
        }
        if let Some((_, name)) = NAMES.iter().find(|(v, _)| *v == word) {
            return Some(format!("debian:{name}"));
        }
    }
    None
}

/// Matches each reported inventory against the trackers.
pub struct VulnWatch(Weak<App>);

impl InventoryObserver for VulnWatch {
    fn inventory(&self, agent: &AgentInfo, packages: &[Package]) {
        let Some(app) = self.0.upgrade() else { return };
        if let Err(e) = check_inventory(&app, agent, packages, OffsetDateTime::now_utc()) {
            tracing::warn!(agent = %agent.id, error = %format!("{e:#}"), "vulnerability matching failed");
        }
    }
}

fn kev_keys(hits: &Value) -> HashSet<(String, String)> {
    hits.as_array()
        .into_iter()
        .flatten()
        .filter(|h| h["kev"].as_bool() == Some(true))
        .map(|h| {
            (
                h["package"].as_str().unwrap_or_default().to_owned(),
                h["advisory"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Matches, stores the hits for the agent, and raises one event per KEV hit
/// the agent did not already have.
pub fn check_inventory(
    app: &App,
    agent: &AgentInfo,
    packages: &[Package],
    now: OffsetDateTime,
) -> anyhow::Result<usize> {
    let family = os_family(&agent.os);
    let pairs: Vec<(String, String)> = packages
        .iter()
        .map(|p| (p.name.clone(), p.version.clone()))
        .collect();
    let hits = match &family {
        Some(f) => app.match_packages(f, &pairs)?,
        None => Vec::new(),
    };
    let hits_json = serde_json::to_value(&hits)?;
    let before = {
        let conn = app.db();
        let old: Option<String> = conn
            .query_row(
                "SELECT hits FROM srv_agent_vulns WHERE agent_id = ?1",
                [&agent.id],
                |r| r.get(0),
            )
            .optional()?;
        conn.execute(
            "INSERT INTO srv_agent_vulns (agent_id, checked, os_family, packages, hits)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(agent_id) DO UPDATE SET checked = ?2, os_family = ?3, packages = ?4, hits = ?5",
            params![
                agent.id,
                now.unix_timestamp(),
                family,
                packages.len() as i64,
                hits_json.to_string()
            ],
        )?;
        old.and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .map(|v| kev_keys(&v))
            .unwrap_or_default()
    };
    let mut raised = 0;
    for h in hits.iter().filter(|h| h.kev) {
        if before.contains(&(h.package.clone(), h.advisory.clone())) {
            continue;
        }
        let cves = h.cves.join(",");
        let mut e = Event::new(
            "agent",
            &agent.hostname,
            &format!(
                "{} {} on {} has a known exploited vulnerability ({})",
                h.package, h.installed, agent.hostname, cves
            ),
        );
        e.time = now;
        e.kind = "edr.vulnerability".into();
        e.action = Some("kev_package".into());
        e.severity = Severity::High;
        let mut set = |k: &str, v: String| {
            e.fields.insert(k.to_owned(), v);
        };
        set("agent.id", agent.id.clone());
        set("package.name", h.package.clone());
        set("package.version", h.installed.clone());
        set("vulnerability.id", h.advisory.clone());
        set("vulnerability.cve", cves);
        set("vulnerability.severity", h.severity.clone());
        set("vulnerability.kev", "true".into());
        if let Some(d) = &h.kev_due {
            set("vulnerability.kev_due", d.clone());
        }
        if let Some(f) = &h.fixed {
            set("package.fixed_version", f.clone());
        }
        if let Some(f) = &family {
            set("os.family", f.clone());
        }
        if app.raw_tx.blocking_send(e).is_err() {
            anyhow::bail!("the pipeline has stopped");
        }
        raised += 1;
    }
    tracing::info!(agent = %agent.id, hits = hits.len(), kev_new = raised, "inventory matched");
    Ok(raised)
}

/// The stored vulnerability state of one agent.
pub fn agent_vulns(app: &App, agent_id: &str) -> ApiResult<Value> {
    let row: Option<(i64, Option<String>, i64, String)> = app
        .db()
        .query_row(
            "SELECT checked, os_family, packages, hits FROM srv_agent_vulns WHERE agent_id = ?1",
            [agent_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(match row {
        Some((t, family, packages, hits)) => {
            let hits: Value = serde_json::from_str(&hits).unwrap_or(json!([]));
            let kev = hits
                .as_array()
                .map_or(0, |a| a.iter().filter(|h| h["kev"] == true).count());
            json!({
                "checked": OffsetDateTime::from_unix_timestamp(t).ok().map(rfc3339),
                "os_family": family,
                "packages": packages,
                "kev": kev,
                "hits": hits,
            })
        }
        None => json!({"checked": null, "os_family": null, "packages": 0, "kev": 0, "hits": []}),
    })
}

// --- incident grouping keys ---------------------------------------------------

/// The storyline roots and Community IDs an alert's events lead to. Events
/// come from the batch being ingested when they are there (the store has not
/// committed them yet), otherwise from the store.
pub fn join_keys(app: &App, alert: &Alert, batch: &[Event]) -> Vec<GroupKey> {
    let mut lookups = 0;
    let mut events = Vec::new();
    for id in alert.event_ids.iter().take(KEY_EVENTS) {
        if let Some(e) = batch.iter().find(|e| e.id == *id) {
            events.push(e.clone());
        } else if lookups < KEY_STORE_LOOKUPS {
            lookups += 1;
            if let Ok(Some(e)) = app.store.get(*id) {
                events.push(e);
            }
        }
    }
    events.retain(|e| {
        e.fields.contains_key("process.entity_id") || e.fields.contains_key("network.community_id")
    });
    if events.is_empty() {
        return Vec::new();
    }
    match app.fleet.correlate(&events) {
        Ok(k) => k
            .roots
            .iter()
            .map(|r| GroupKey::storyline(r))
            .chain(k.community_ids.iter().map(|c| GroupKey::community_id(c)))
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, rule = %alert.rule_id, "XDR correlation failed");
            Vec::new()
        }
    }
}

/// A flow's connection record, short, for the incident's XDR card.
fn flow_summary(cid: &str, conn: Option<&Event>) -> Value {
    let Some(e) = conn else {
        return json!({"community_id": cid});
    };
    let f = |k: &str| e.fields.get(k).cloned();
    json!({
        "community_id": cid,
        "time": rfc3339(e.time),
        "kind": e.kind,
        "sensor": e.host,
        "src_ip": e.src_ip,
        "src_port": f("source.port"),
        "dst_ip": e.dst_ip,
        "dst_port": f("destination.port"),
        "transport": f("network.transport"),
        "protocol": f("network.protocol"),
        "bytes_out": f("network.bytes_out"),
        "bytes_in": f("network.bytes_in"),
    })
}

fn incident_xdr(app: &App, id: Uuid, caller: &Caller) -> ApiResult<Value> {
    let now = OffsetDateTime::now_utc();
    let detail = secops_case::get_incident(&app.db(), id, caller, now)?;
    let keys = secops_case::incident_keys(&app.db(), id)?;
    let mut cids: BTreeSet<String> = keys
        .iter()
        .filter(|k| k.kind == secops_case::xdr::COMMUNITY_ID)
        .map(|k| k.value.clone())
        .collect();
    // Alerts grouped before the keys existed still name their flows.
    for a in &detail.alerts {
        for k in secops_case::alert_keys(&app.db(), a.id)? {
            if k.kind == secops_case::xdr::COMMUNITY_ID {
                cids.insert(k.value);
            }
        }
    }
    let r = TimeRange {
        from: now - Duration::days(i64::from(app.cfg.retention_days)),
        to: now,
    };
    let conn_filter = secops_query::parse(CONN_SEARCH)?.filter();
    let mut flows = Vec::new();
    for cid in cids.iter().take(INCIDENT_FLOWS) {
        let filter = secops_store::Filter::And(vec![
            conn_filter.clone(),
            secops_store::Filter::eq("network.community_id", cid),
        ]);
        let found = app
            .store
            .search(&filter, r, 1)
            .map_err(anyhow::Error::from)?;
        flows.push(flow_summary(cid, found.first()));
    }
    let mut storylines = Vec::new();
    for k in keys
        .iter()
        .filter(|k| k.kind == secops_case::xdr::STORYLINE)
    {
        let p = app.fleet.process(&k.value).map_err(edr_error)?;
        storylines.push(json!({
            "root": k.value,
            "host": p.as_ref().map(|p| p.host.clone()),
            "name": p.as_ref().map(|p| p.short_name()),
            "command_line": p.as_ref().and_then(|p| p.command_line.clone()),
        }));
    }
    Ok(json!({
        "keys": keys,
        "flows": flows,
        "storylines": storylines,
        "truncated": cids.len() > INCIDENT_FLOWS,
    }))
}

// --- pcap drill-down ----------------------------------------------------------

/// The sensor agent that saw a flow, and the time span of its records.
#[derive(Debug, Clone, PartialEq)]
pub struct PcapSource {
    pub agent_id: String,
    pub host: String,
    pub first: OffsetDateTime,
    pub last: OffsetDateTime,
}

/// Picks, from a flow's records, the latest one an agent's sensor module
/// sent (source `sensor` with `agent.id`). The standalone sensor posts
/// through `/api/ingest`, has no agent id, and keeps its own ring.
pub fn pcap_source(events: &[Event]) -> Option<PcapSource> {
    let mine: Vec<&Event> = events
        .iter()
        .filter(|e| e.source == "sensor" && e.kind.starts_with("ndr."))
        .filter(|e| e.fields.get("agent.id").is_some_and(|a| !a.is_empty()))
        .collect();
    let latest = mine.iter().max_by_key(|e| e.time)?;
    let agent = latest.fields["agent.id"].clone();
    let same: Vec<&&Event> = mine
        .iter()
        .filter(|e| e.fields.get("agent.id") == Some(&agent))
        .collect();
    let duration = same
        .iter()
        .filter_map(|e| e.fields.get("conn.duration_ms")?.parse::<i64>().ok())
        .max()
        .unwrap_or(0);
    Some(PcapSource {
        agent_id: agent,
        host: latest.host.clone(),
        first: same.iter().map(|e| e.time).min()? - Duration::milliseconds(duration),
        last: same.iter().map(|e| e.time).max()?,
    })
}

/// The `pcap` field of `GET /api/network/flow`.
pub fn pcap_status(events: &[Event]) -> Value {
    match pcap_source(events) {
        Some(s) => json!({"available": true, "agent_id": s.agent_id, "hostname": s.host}),
        None => json!({
            "available": false,
            "reason": "no agent sensor module saw this flow; a standalone airgap-sensor keeps its packets in its own ring (airgap-sensor extract on that host)",
        }),
    }
}

#[derive(Deserialize)]
pub struct PcapQuery {
    /// The flow's Community ID.
    id: Option<String>,
    from: Option<String>,
    to: Option<String>,
    /// A `pcap` command queued by an earlier call, to poll.
    command: Option<String>,
}

fn pending(cmd: &CommandView, host: &str) -> Response {
    (
        StatusCode::ACCEPTED,
        axum::Json(json!({
            "command_id": cmd.id,
            "state": cmd.state,
            "agent_id": cmd.agent_id,
            "hostname": host,
            "poll": format!("/api/network/pcap?command={}", cmd.id),
        })),
    )
        .into_response()
}

/// `GET /api/network/pcap?id=<community_id>&from=&to=` queues a `pcap`
/// command for the sensor agent that saw the flow (or reuses one already
/// asked for the same span, finished or not) and answers 202 with its id and
/// state; `GET /api/network/pcap?command=<id>` answers 202 while it runs,
/// the pcap once the agent has uploaded it, and 409 when it failed or expired.
pub async fn pcap_download(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<PcapQuery>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    if let Some(cmd) = q.command.filter(|c| !c.trim().is_empty()) {
        return pcap_poll(app, &user, &cmd).await;
    }
    let cid =
        q.id.filter(|i| !i.trim().is_empty())
            .ok_or_else(|| ApiError::bad("id (a Community ID) or command is required"))?;
    let ap = app.clone();
    let (cmd, host) = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let r = range(
            Some(q.from.as_deref().unwrap_or("-7d")),
            q.to.as_deref(),
            now,
        )?;
        let filter = secops_store::Filter::eq("network.community_id", &cid);
        let events = ap
            .store
            .search(&filter, r, FLOW_RECORDS)
            .map_err(anyhow::Error::from)?;
        let src = pcap_source(&events).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no agent sensor module saw this flow in that time",
            )
        })?;
        // The packets of the flow's records, with slack each side.
        let from = rfc3339(src.first - PCAP_SLACK);
        let to = rfc3339(src.last + PCAP_SLACK);
        let reuse = ap
            .fleet
            .list_commands(Some(&src.agent_id), 200)
            .map_err(edr_error)?
            .into_iter()
            .find(|c| {
                c.action == "pcap"
                    && matches!(c.state.as_str(), "queued" | "sent" | "done")
                    && c.args["community_id"] == cid.as_str()
                    && c.args["from"] == from.as_str()
                    && c.args["to"] == to.as_str()
            });
        let cmd = match reuse {
            Some(c) => c,
            None => request_action(
                &ap,
                &src.agent_id,
                Action::Pcap {
                    community_id: cid.clone(),
                    from,
                    to,
                },
                &user,
                None,
            )?,
        };
        Ok((cmd, src.host))
    })
    .await?;
    Ok(pending(&cmd, &host))
}

async fn pcap_poll(app: Arc<App>, user: &str, id: &str) -> ApiResult<Response> {
    let cmd = app.fleet.command(id).map_err(edr_error)?;
    if cmd.action != "pcap" {
        return Err(ApiError::bad("that command is not a pcap download"));
    }
    let host = app
        .fleet
        .agent(&cmd.agent_id, OffsetDateTime::now_utc())
        .map(|a| a.hostname)
        .unwrap_or_default();
    match (cmd.state.as_str(), &cmd.file) {
        ("done", Some(f)) => {
            let path = app
                .fleet
                .files
                .path(&f.sha256)
                .ok_or_else(|| ApiError::not_found("pcap file"))?;
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
            let cid = cmd.args["community_id"].as_str().unwrap_or_default();
            app.audit(
                user,
                "network.pcap_download",
                cid,
                &format!("{} bytes from {host} (command {})", bytes.len(), cmd.id),
            );
            let mut resp = bytes.into_response();
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.tcpdump.pcap"),
            );
            if let Ok(v) =
                HeaderValue::from_str(&format!("attachment; filename=\"flow-{}.pcap\"", cmd.id))
            {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            Ok(resp)
        }
        ("queued" | "sent", _) => Ok(pending(&cmd, &host)),
        (state, _) => {
            let why = cmd.output["error"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("the pcap command is {state} without a file"));
            Err(ApiError::conflict(format!("{host}: {why}")))
        }
    }
}

// --- routes ---------------------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/fleet/agents/{id}/vulns", get(vulns))
        .route("/api/incidents/{id}/xdr", get(incident))
}

/// `GET /api/fleet/agents/{id}/vulns`: the agent's last inventory matched
/// against the trackers, KEV first.
async fn vulns(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let out = blocking(move || {
        let agent = app
            .fleet
            .agent(&id, OffsetDateTime::now_utc())
            .map_err(edr_error)?;
        let mut v = agent_vulns(&app, &id)?;
        v["agent_id"] = json!(agent.id);
        v["os"] = json!(agent.os);
        if v["os_family"].is_null() {
            v["os_family"] = json!(os_family(&agent.os));
        }
        Ok(v)
    })
    .await?;
    Ok(axum::Json(out).into_response())
}

/// `GET /api/incidents/{id}/xdr`: what the incident's alerts were joined on,
/// with each flow's connection record and each storyline root's process.
async fn incident(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let caller = a.caller();
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::bad("not an incident id"))?;
    let out = blocking(move || incident_xdr(&app, id, &caller)).await?;
    Ok(axum::Json(out).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_names_map_to_tracker_families() {
        assert_eq!(os_family("Arch Linux").as_deref(), Some("arch"));
        assert_eq!(
            os_family("Debian GNU/Linux 12 (bookworm)").as_deref(),
            Some("debian:bookworm")
        );
        assert_eq!(
            os_family("Debian GNU/Linux trixie/sid").as_deref(),
            Some("debian:trixie")
        );
        assert_eq!(
            os_family("Debian GNU/Linux 11").as_deref(),
            Some("debian:bullseye")
        );
        assert_eq!(os_family("Ubuntu 24.04.1 LTS"), None);
        assert_eq!(os_family("Linux"), None);
    }

    fn rec(source: &str, agent: Option<&str>, secs: i64) -> Event {
        let mut e = Event::new(source, "s1", "x");
        e.kind = "ndr.conn".into();
        e.time = OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap();
        if let Some(a) = agent {
            e.fields.insert("agent.id".into(), a.into());
        }
        e
    }

    #[test]
    fn the_pcap_source_is_the_agent_sensor_that_saw_the_flow_last() {
        assert_eq!(
            pcap_source(&[rec("http", None, 0)]),
            None,
            "standalone sensor"
        );
        let mut conn = rec("sensor", Some("ag2"), 30);
        conn.fields
            .insert("conn.duration_ms".into(), "20000".into());
        let s = pcap_source(&[
            rec("sensor", Some("ag1"), 0),
            rec("sensor", Some("ag2"), 25),
            conn,
        ])
        .unwrap();
        assert_eq!(s.agent_id, "ag2");
        assert_eq!(s.last.unix_timestamp(), 1_800_000_030);
        assert_eq!(
            s.first.unix_timestamp(),
            1_800_000_005,
            "the conn's duration reaches back"
        );
        assert_eq!(pcap_status(&[])["available"], false);
    }
}
