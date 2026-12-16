//! What the runner needs from the server.

use crate::connector::ConnectorCall;
use secops_core::{Entity, IncidentStatus, QueryEngine, Severity};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

/// The entry kinds a playbook writes; they match secops-case's `EntryKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineKind {
    Playbook,
    Note,
    Action,
}

impl TimelineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimelineKind::Playbook => "playbook",
            TimelineKind::Note => "note",
            TimelineKind::Action => "action",
        }
    }
}

/// A change a `set` step asks for. The server applies it with secops-case's
/// `update_incident` (author `playbook:<id>`, `Caller::system()`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IncidentChange {
    pub severity: Option<Severity>,
    pub status: Option<IncidentStatus>,
    pub assignee: Option<String>,
    pub title: Option<String>,
    /// Tags to add to the ones already there.
    pub add_tags: Vec<String>,
}

/// What intel and assets know about one entity.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Enrichment {
    /// Matching IOCs, as JSON objects.
    pub intel: Vec<Value>,
    /// The asset record (`assets.yaml`), when the entity is a known asset.
    pub asset: Option<Value>,
}

/// Implemented by the server over secops-query, secops-case, secops-intel and the
/// connector hub. Methods are synchronous; the server runs the runner on a
/// blocking thread. Errors are plain sentences that become the step's error.
pub trait RunContext: Send + Sync {
    fn query_engine(&self) -> &dyn QueryEngine;

    /// The incident as JSON (secops-core `Incident`, with `entities` as
    /// `{kind, value}` objects), or none when it does not exist.
    fn incident(&self, id: Uuid) -> Option<Value>;

    fn update_incident(
        &self,
        id: Uuid,
        change: &IncidentChange,
        author: &str,
    ) -> Result<(), String>;

    /// Appends a timeline entry (secops-case `add_entry`).
    fn timeline(
        &self,
        id: Uuid,
        kind: TimelineKind,
        author: &str,
        text: &str,
        data: Value,
    ) -> Result<(), String>;

    fn enrich(&self, entity: &Entity) -> Enrichment;

    /// Calls a configured connector by name: look it up with `get_connector`,
    /// then `ConnectorHub::call`. Never called in a dry run.
    fn call_connector(&self, name: &str, call: &ConnectorCall) -> Result<Value, String>;

    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    /// Queues an `email` step's mail in the server's outbox (secops-notify);
    /// the answer is what the step records. Never called in a dry run.
    fn send_email(&self, mail: &EmailRequest) -> Result<Value, String> {
        let _ = mail;
        Err("email is not available on this server".into())
    }
}

/// What an `email` step asks the server to send, after rendering.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct EmailRequest {
    pub playbook: String,
    /// Empty: the default recipients.
    pub to: Vec<String>,
    pub subject: String,
    pub body: String,
    pub incident: Option<Uuid>,
}
