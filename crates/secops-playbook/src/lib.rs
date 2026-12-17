//! secops-playbook: playbook model, YAML and graph forms, runner, connectors.
//!
//! The runner is synchronous and keeps its state in SQLite (`pb_` tables), so
//! a run that waits for approval survives a restart. The server calls it from
//! a blocking task and supplies a [`RunContext`] for everything outside this
//! crate. See docs/DESIGN.md (secops-playbook).

pub mod agent;
mod connector;
mod context;
mod graph;
mod home_assistant;
mod model;
mod runner;
mod script;
mod shipped;
mod store;
mod template;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_email;

pub use agent::{AGENT_ACTIONS, AgentBackend, AgentFleet};
pub use connector::{
    Connector, ConnectorBackend, ConnectorCall, ConnectorHub, ConnectorInfo, ConnectorKind,
    NoSecrets, Operation, SecretResolver, delete_connector, get_connector, list_connectors,
    put_connector,
};
pub use context::{EmailRequest, Enrichment, IncidentChange, RunContext, TimelineKind};
pub use graph::{Graph, GraphEdge, GraphNode, from_graph, to_graph};
pub use home_assistant::{HomeAssistant, origin as home_assistant_origin};
pub use model::{Playbook, Step, StepKind, Trigger, parse_range};
pub use runner::{Run, RunStatus, Runner, StepRecord, get_run, list_runs, mark_interrupted};
pub use script::{ScriptLimits, eval_condition, run_script};
pub use shipped::shipped;
pub use store::{
    PlaybookSummary, delete_playbook, get_playbook, install_from, install_shipped, list_playbooks,
    save_playbook, set_enabled, triggered_by_alert, triggered_on_incident_opened,
};

#[derive(Debug, thiserror::Error)]
pub enum PlaybookError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("invalid playbook: {0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("run is not waiting for approval")]
    NotWaiting,
    #[error("stored data is unreadable: {0}")]
    Data(String),
}

pub type Result<T> = std::result::Result<T, PlaybookError>;

/// Creates every `pb_` table.
pub fn init(conn: &rusqlite::Connection) -> Result<()> {
    store::init(conn)?;
    runner::init(conn)?;
    connector::init(conn)?;
    Ok(())
}
