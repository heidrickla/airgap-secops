//! Types the case API returns and accepts.

use secops_core::{Alert, Incident, IncidentStatus, Severity};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Who is asking, for restricted incidents. Playbooks and the server's own
/// housekeeping use [`Caller::system`].
#[derive(Debug, Clone)]
pub struct Caller {
    pub username: String,
    pub is_admin: bool,
}

impl Caller {
    pub fn new(username: &str, is_admin: bool) -> Self {
        Caller {
            username: username.to_owned(),
            is_admin,
        }
    }

    pub fn system() -> Self {
        Caller::new("system", true)
    }
}

/// Response time target by severity.
pub fn sla_duration(severity: Severity) -> Duration {
    match severity {
        Severity::Critical => Duration::hours(1),
        Severity::High => Duration::hours(4),
        Severity::Medium => Duration::hours(24),
        Severity::Low => Duration::hours(72),
        Severity::Info | Severity::Debug => Duration::days(7),
    }
}

/// An incident as the API lists it: the core record plus what only cases know.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentView {
    #[serde(flatten)]
    pub incident: Incident,
    pub overdue: bool,
    pub restricted: bool,
    /// First assignment or first move away from New; MTTA runs to here.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub acknowledged: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Note,
    Status,
    Assign,
    Alert,
    Playbook,
    Attachment,
    Action,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::Note => "note",
            EntryKind::Status => "status",
            EntryKind::Assign => "assign",
            EntryKind::Alert => "alert",
            EntryKind::Playbook => "playbook",
            EntryKind::Attachment => "attachment",
            EntryKind::Action => "action",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "note" => EntryKind::Note,
            "status" => EntryKind::Status,
            "assign" => EntryKind::Assign,
            "alert" => EntryKind::Alert,
            "playbook" => EntryKind::Playbook,
            "attachment" => EntryKind::Attachment,
            "action" => EntryKind::Action,
            _ => return None,
        })
    }
}

/// One line of the war room timeline, in the shape docs/API.md gives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub author: String,
    pub kind: EntryKind,
    pub text: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
}

/// The attack story: alert nodes, entity nodes, alert-to-entity edges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// What `GET /api/incidents/{id}` returns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentDetail {
    pub incident: IncidentView,
    pub alerts: Vec<Alert>,
    pub timeline: Vec<Entry>,
    pub graph: Graph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusFilter {
    #[default]
    Open,
    Closed,
    All,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IncidentFilter {
    /// Defaults to open incidents.
    #[serde(default)]
    pub status: StatusFilter,
    pub assignee: Option<String>,
    pub severity: Option<Severity>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertFilter {
    /// `open` or `closed`, following the incident the alert belongs to.
    pub status: Option<String>,
    pub severity: Option<Severity>,
    pub rule: Option<String>,
    /// `kind:value` form.
    pub entity: Option<String>,
    pub limit: Option<usize>,
}

/// The fields `PATCH /api/incidents/{id}` accepts. An empty `assignee`
/// unassigns.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IncidentPatch {
    pub status: Option<IncidentStatus>,
    pub assignee: Option<String>,
    pub severity: Option<Severity>,
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    pub restricted: Option<bool>,
}

/// Result of feeding one alert in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestOutcome {
    pub incident: IncidentView,
    /// True when this alert opened the incident.
    pub opened: bool,
    /// False when the alert id was already stored (a replay changes nothing).
    pub new_alert: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DayCount {
    pub day: String,
    pub count: u64,
}

/// Nanoseconds since the epoch: sorts and compares correctly as an integer.
pub(crate) fn ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp_nanos() as i64
}

pub(crate) fn from_ts(n: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(n as i128).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}
