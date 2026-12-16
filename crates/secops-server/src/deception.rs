//! Deception's place in the server: building the inventory from
//! `[deception]`, serving each agent its decoys through the fleet's policy,
//! recording touches from the ingest pipeline, listener status from agent
//! heartbeats, and the incidents a touch's source address already has.

use crate::app::App;
use crate::config::Config;
use crate::db;
use crate::web::ApiError;
use secops_core::Event;
use secops_deceive::{Deception, DeceptionError, ListenerInfo};
use secops_edr::{AgentInfo, DeceptionProvider, Fleet};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;

pub fn build(cfg: &Config, db_path: &Path, fleet: &Fleet) -> anyhow::Result<Arc<Deception>> {
    let d = Arc::new(
        Deception::new(db::open(db_path)?, cfg.deception.settings())
            .map_err(|e| anyhow::anyhow!("deception: {e}"))?,
    );
    if cfg.deception.enabled {
        fleet.set_deception_provider(Arc::new(Provider(d.clone())));
    }
    Ok(d)
}

struct Provider(Arc<Deception>);

impl DeceptionProvider for Provider {
    fn for_agent(&self, agent_id: &str) -> secops_core::deception::Deception {
        self.0.policy_for(agent_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, agent = agent_id, "deception policy not built");
            Default::default()
        })
    }
}

/// Records the batch's touches and adds the events canary names and URLs
/// produce, before the batch is stored and rules see it.
pub fn on_batch(app: &App, events: &mut Vec<Event>) {
    if !app.cfg.deception.enabled {
        return;
    }
    if let Err(e) = app.deception.observe(events, OffsetDateTime::now_utc()) {
        tracing::error!(error = %e, "deception touches not recorded");
    }
}

pub fn prune(app: &App) {
    let days = i64::from(app.cfg.deception.touch_days);
    if let Err(e) = app.deception.prune(OffsetDateTime::now_utc(), days) {
        tracing::warn!(error = %e, "deception prune failed");
    }
}

pub fn error(e: DeceptionError) -> ApiError {
    match e {
        DeceptionError::NotFound(what) => ApiError::not_found(&what),
        DeceptionError::Invalid(m) => ApiError::bad(m),
        DeceptionError::Conflict(m) => ApiError::conflict(m),
        DeceptionError::Db(e) => e.into(),
    }
}

/// Where a decoy stands: `disabled`, `agent offline`, `pending` (the agent
/// has not picked up the policy that has it), `error` with the agent's
/// reason, or `listening`.
pub fn listener_status(l: &ListenerInfo, agent: Option<&AgentInfo>, served: &str) -> Value {
    let (status, detail) = match agent {
        _ if !l.enabled => ("disabled", None),
        None => ("unknown agent", None),
        Some(a) if !a.online => ("agent offline", None),
        Some(a) => {
            let errors = &a.stats["errors"];
            let own = errors[format!("deception:{}", l.id)].as_str();
            let all = errors["deception"].as_str();
            match (own, all) {
                (Some(e), _) | (None, Some(e)) => ("error", Some(e.to_owned())),
                _ if a.policy_version != served => ("pending", None),
                _ => ("listening", None),
            }
        }
    };
    let mut v = serde_json::to_value(l).unwrap_or(Value::Null);
    v["status"] = json!(status);
    v["status_detail"] = json!(detail);
    v["hostname"] = json!(agent.map(|a| a.hostname.clone()));
    v
}

/// Open incidents that already name this address, newest first.
pub fn incidents_for_ip(conn: &rusqlite::Connection, ip: &str) -> rusqlite::Result<Vec<Value>> {
    let mut st = conn.prepare_cached(
        "SELECT i.id, i.number, i.title, i.severity, i.status FROM case_incident_entities ie
         JOIN case_incidents i ON i.id = ie.incident_id
         WHERE ie.kind = 'ip' AND ie.value = ?1 AND i.closed IS NULL
         ORDER BY i.updated DESC LIMIT 5",
    )?;
    let rows = st.query_map([ip], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "number": r.get::<_, i64>(1)?,
            "title": r.get::<_, String>(2)?,
            "severity": r.get::<_, String>(3)?,
            "status": r.get::<_, String>(4)?,
        }))
    })?;
    rows.collect()
}

/// This server's host name, for the events it makes itself.
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "airgap-secops".into())
}
