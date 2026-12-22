//! The endpoint fleet's place in the server: building it from `[edr]`, its
//! timer work, response actions with their audit and incident timeline
//! entries (one path for the UI and for playbooks), and storyline assembly
//! for alerts and incidents.

use crate::app::App;
use crate::config::Config;
use crate::db;
use crate::web::{ApiError, ApiResult};
use secops_case::{Caller, EntryKind};
use secops_core::agent::Action;
use secops_core::{Alert, Event};
use secops_edr::{CommandView, Fleet, FleetConfig, TreeLimits};
use secops_playbook::AgentFleet;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};
use time::OffsetDateTime;
use uuid::Uuid;

/// Most storyline roots drawn for one alert or incident.
const MAX_STORIES: usize = 6;
/// Events read per alert to find its processes.
const ALERT_EVENTS: usize = 50;

pub fn build(cfg: &Config, db_path: &Path) -> anyhow::Result<Arc<Fleet>> {
    let e = &cfg.edr;
    let fc = FleetConfig {
        files_dir: e
            .files_dir
            .clone()
            .unwrap_or_else(|| cfg.data_dir.join("agent-files")),
        max_file_bytes: e.max_file_bytes,
        offline_seconds: i64::try_from(e.offline_seconds).unwrap_or(i64::MAX),
        storyline_days: i64::from(e.storyline_days),
        ..FleetConfig::default()
    };
    Ok(Arc::new(Fleet::new(db::open(db_path)?, fc)?))
}

/// The built-in `agent` connector row, so playbooks can name it and admins
/// can switch endpoint actions from playbooks off on the connectors page.
pub fn install_connector(conn: &rusqlite::Connection) -> anyhow::Result<()> {
    if secops_playbook::get_connector(conn, "agent").is_err() {
        secops_playbook::put_connector(
            conn,
            &secops_playbook::Connector {
                name: "agent".into(),
                kind: secops_playbook::ConnectorKind::Agent,
                base_url: "fleet".into(),
                secret_ref: None,
            },
        )?;
    }
    Ok(())
}

/// Every 30 seconds: silent agents raise their offline event, and commands
/// nobody answered expire.
pub fn tick(app: &App) {
    let now = OffsetDateTime::now_utc();
    if app.cfg.edr.enabled {
        match app.fleet.check_offline(now) {
            Ok(events) => {
                for e in events {
                    tracing::warn!(host = %e.host, "agent offline");
                    if app.raw_tx.blocking_send(e).is_err() {
                        tracing::error!("pipeline stopped; agent offline event lost");
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "agent offline check failed"),
        }
    }
    match app.fleet.expire_commands(now) {
        Ok(n) if n > 0 => tracing::info!(commands = n, "agent commands expired"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "command expiry failed"),
    }
}

/// Hourly, with the other pruning.
pub fn prune(app: &App) {
    match app.fleet.prune_storyline(OffsetDateTime::now_utc()) {
        Ok((p, l)) if p + l > 0 => tracing::info!(processes = p, links = l, "storyline pruned"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "storyline prune failed"),
    }
}

fn describe(action: &Action, host: &str) -> String {
    match action {
        Action::Isolate { minutes } => format!("Isolate {host} for {minutes} minutes"),
        Action::Release {} => format!("Release {host} from isolation"),
        Action::Kill { pid, .. } => format!("Kill process {pid} on {host}"),
        Action::Quarantine { path } => format!("Quarantine {path} on {host}"),
        Action::Restore { quarantine_id } => {
            format!("Restore quarantined {quarantine_id} on {host}")
        }
        Action::CollectFile { path } => format!("Collect {path} from {host}"),
        Action::Triage {} => format!("Collect a triage bundle from {host}"),
        Action::YaraScan { paths, .. } => format!("YARA scan {} on {host}", paths.join(", ")),
        Action::Live { command, arg } => match arg {
            Some(a) => format!("Run {command} {a} on {host}"),
            None => format!("Run {command} on {host}"),
        },
        Action::Pcap { community_id, .. } => format!("Pull packets of {community_id} from {host}"),
        Action::Inventory {} => format!("Collect the package inventory of {host}"),
        Action::Emulate { test_id, .. } => format!("Run detection test {test_id} on {host}"),
        Action::Hunt { .. } => format!("Run a live hunt on {host}"),
    }
}

/// Queues a response action, audits it, and puts it on the incident's
/// timeline when one is given. The UI and the playbook connector both come here.
pub fn request_action(
    app: &App,
    agent_id: &str,
    action: Action,
    author: &str,
    incident: Option<Uuid>,
) -> ApiResult<CommandView> {
    let now = OffsetDateTime::now_utc();
    if let Some(id) = incident {
        // The incident must exist before anything is queued for it.
        secops_case::get_incident(&app.db(), id, &Caller::system(), now)?;
    }
    let host = app.fleet.agent(agent_id, now).map_err(edr_error)?.hostname;
    let text = describe(&action, &host);
    let containment = matches!(
        action,
        Action::Isolate { .. } | Action::Kill { .. } | Action::Quarantine { .. }
    )
    .then(|| action.name());
    let cmd = app
        .fleet
        .queue(
            agent_id,
            action,
            author,
            incident.map(|i| i.to_string()).as_deref(),
            now,
        )
        .map_err(edr_error)?;
    app.audit(
        author,
        &format!("fleet.{}", cmd.action),
        &host,
        &format!("{text} (command {})", cmd.id),
    );
    if let Some(name) = containment {
        let id = Uuid::parse_str(&cmd.id).unwrap_or_else(|_| Uuid::now_v7());
        crate::notify::on_console(app, id, name, &text, author, vec![host.clone()], incident);
    }
    if let Some(id) = incident {
        let data = json!({"command": cmd});
        let conn = app.db();
        db::retry_case(|| {
            secops_case::add_entry(
                &conn,
                id,
                author,
                EntryKind::Action,
                &format!("{text}: queued"),
                data.clone(),
                now,
            )
        })?;
    }
    Ok(cmd)
}

/// Puts an agent's result for an incident's command on that incident's timeline.
pub fn result_on_timeline(app: &App, cmd: &CommandView) {
    let Some(id) = cmd
        .incident_id
        .as_deref()
        .and_then(|i| Uuid::parse_str(i).ok())
    else {
        return;
    };
    let text = format!("Agent reported {} {}", cmd.action, cmd.state);
    let data = json!({"command": cmd});
    let conn = app.db();
    let r = db::retry_case(|| {
        secops_case::add_entry(
            &conn,
            id,
            "agent",
            EntryKind::Action,
            &text,
            data.clone(),
            OffsetDateTime::now_utc(),
        )
    });
    if let Err(e) = r {
        tracing::warn!(error = %e, incident = %id, "command result not put on the timeline");
    }
}

pub fn edr_error(e: secops_edr::EdrError) -> ApiError {
    use axum::http::StatusCode;
    use secops_edr::EdrError as E;
    match e {
        E::NotFound(what) => ApiError::not_found(&what),
        E::Invalid(m) => ApiError::bad(m),
        E::Unauthorized => ApiError::new(StatusCode::UNAUTHORIZED, "agent not authorized"),
        E::Conflict(m) => ApiError::conflict(m),
        other => anyhow::Error::from(other).into(),
    }
}

/// The playbook connector's view of the fleet. The connector hub is built
/// before the App exists, so it reaches the App through a slot filled at start.
pub struct PlaybookFleet {
    app: Arc<OnceLock<Weak<App>>>,
}

impl PlaybookFleet {
    pub fn new(app: Arc<OnceLock<Weak<App>>>) -> Self {
        PlaybookFleet { app }
    }

    fn app(&self) -> Result<Arc<App>, String> {
        self.app
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| "the server is not running".to_owned())
    }
}

impl AgentFleet for PlaybookFleet {
    fn agents_on_host(&self, host: &str) -> Result<Vec<String>, String> {
        let app = self.app()?;
        let agents = app
            .fleet
            .agents_on_host(host, OffsetDateTime::now_utc())
            .map_err(|e| e.to_string())?;
        Ok(agents
            .into_iter()
            .filter(|a| !a.sensor)
            .map(|a| a.id)
            .collect())
    }

    fn queue(
        &self,
        agent_id: &str,
        action: &str,
        args: Value,
        author: &str,
        incident: Option<&str>,
    ) -> Result<Value, String> {
        let app = self.app()?;
        let action = Action::parse(action, args)?;
        let incident = incident
            .map(|i| Uuid::parse_str(i).map_err(|_| format!("{i:?} is not an incident id")))
            .transpose()?;
        let cmd =
            request_action(&app, agent_id, action, author, incident).map_err(|e| e.message)?;
        serde_json::to_value(cmd).map_err(|e| e.to_string())
    }
}

/// The events of an alert that are still stored.
fn alert_events(app: &App, a: &Alert) -> Vec<Event> {
    a.event_ids
        .iter()
        .take(ALERT_EVENTS)
        .filter_map(|id| app.store.get(*id).ok().flatten())
        .collect()
}

/// The storyline graph for a set of alerts: the process trees their events
/// name (by storyline root, up to [`MAX_STORIES`]), with each alert drawn
/// beside the processes it is about, plus the XDR join keys and the hosts.
pub fn storyline(app: &App, alerts: &[Alert]) -> ApiResult<Value> {
    let mut nodes: Vec<Value> = Vec::new();
    let mut edges: Vec<Value> = Vec::new();
    let mut have: HashSet<String> = HashSet::new();
    let mut all_events = Vec::new();
    let mut alert_procs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut hosts = BTreeSet::new();
    for a in alerts {
        let evs = alert_events(app, a);
        for e in &evs {
            if let Some(p) = e.fields.get("process.entity_id") {
                alert_procs
                    .entry(a.id.to_string())
                    .or_default()
                    .insert(p.clone());
            }
            if e.source == "agent" {
                hosts.insert(e.host.clone());
            }
        }
        all_events.extend(evs);
    }
    let keys = app.fleet.correlate(&all_events).map_err(edr_error)?;
    let mut processes = Vec::new();
    let mut links = Vec::new();
    let mut truncated = keys.roots.len() > MAX_STORIES;
    let per_tree = TreeLimits {
        max_nodes: 600 / keys.roots.len().clamp(1, MAX_STORIES),
        ..TreeLimits::default()
    };
    for root in keys.roots.iter().take(MAX_STORIES) {
        let tree = match app.fleet.tree(root, per_tree) {
            Ok(t) => t,
            Err(secops_edr::EdrError::NotFound(_)) => continue,
            Err(e) => return Err(edr_error(e)),
        };
        truncated |= tree.truncated;
        let g = tree.graph();
        for n in g["nodes"].as_array().into_iter().flatten() {
            if have.insert(n["id"].as_str().unwrap_or("").to_owned()) {
                nodes.push(n.clone());
            }
        }
        edges.extend(g["edges"].as_array().into_iter().flatten().cloned());
        processes.extend(tree.processes);
        links.extend(tree.links);
    }
    for a in alerts {
        let id = a.id.to_string();
        let linked: Vec<&String> = alert_procs
            .get(&id)
            .map(|s| s.iter().filter(|p| have.contains(*p)).collect())
            .unwrap_or_default();
        if linked.is_empty() {
            continue;
        }
        nodes.push(json!({"id": id, "type": "alert", "label": a.title, "severity": a.severity}));
        for p in linked {
            edges.push(json!({"from": id, "to": p}));
        }
    }
    Ok(json!({
        "graph": {"nodes": nodes, "edges": edges},
        "processes": processes,
        "links": links,
        "roots": keys.roots,
        "community_ids": keys.community_ids,
        "hosts": hosts,
        "truncated": truncated,
    }))
}
