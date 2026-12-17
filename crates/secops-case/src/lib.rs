//! secops-case: groups alerts into incidents and runs the case lifecycle.
//!
//! All state is in SQLite tables prefixed `case_`. Functions take a
//! `&rusqlite::Connection` and an explicit `now` so the server owns the
//! connection and tests control the clock. See docs/DESIGN.md (secops-case).

mod graph;
mod kpi;
mod model;
mod store;
#[cfg(test)]
mod tests;
pub mod xdr;

pub use kpi::{IncidentOverview, Kpis, kpis, overview};
pub use model::{
    AlertFilter, Caller, DayCount, Entry, EntryKind, Graph, GraphEdge, GraphNode, IncidentDetail,
    IncidentFilter, IncidentPatch, IncidentView, IngestOutcome, StatusFilter, sla_duration,
};
pub use store::{
    Attach, add_entry, add_note, attach_query, get_alert, get_incident, ingest_alert,
    ingest_alert_keyed, init, list_alerts, list_incidents, network_finding_count, network_findings,
    update_incident,
};
pub use xdr::{GroupKey, alert_keys, incident_keys};

#[derive(Debug, thiserror::Error)]
pub enum CaseError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0} not found")]
    NotFound(String),
    #[error("not allowed: {0}")]
    Forbidden(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("query failed: {0}")]
    Query(String),
    #[error("stored data is unreadable: {0}")]
    Data(String),
}

pub type Result<T> = std::result::Result<T, CaseError>;
