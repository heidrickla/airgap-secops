//! secops-validate: proof that detections fire.
//!
//! A validation run is a list of checks. An emulation check is one test of
//! the secops-emulate library run on one agent: it knows when the test ran
//! (the agent reports its start and finish), which rules should fire, and it
//! is judged by the alerts on that host in that span ([`evaluate`]). A
//! red-team check is one executed step of an engagement from the red-team
//! console, read from its run records ([`redteam`]), judged by alerts on its
//! targets in its span that carry its ATT&CK technique. Checks that found
//! their alerts make techniques validated ([`coverage`]); schedules repeat
//! runs, and an expected rule that fired before and is missing now is a
//! regression the server alerts on. Tables are prefixed `val_` ([`store`]).

pub mod coverage;
pub mod evaluate;
pub mod redteam;
pub mod store;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub use coverage::{Gap, Proof, TechniqueRow, TechniqueState, coverage, gaps};
pub use evaluate::{evaluate_emulation, evaluate_redteam, technique_matches};
pub use store::{NewRun, Schedule, ScheduleInput, init};

#[derive(Debug, thiserror::Error)]
pub enum ValidateError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("stored data: {0}")]
    Data(String),
}

pub type Result<T> = std::result::Result<T, ValidateError>;

/// Where a check stands. The first three are open; the rest are final.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// The command waits for the agent.
    Queued,
    /// The agent took the command; no result yet.
    Running,
    /// It ran; alerts may still arrive until the window closes.
    Waiting,
    /// Every expected rule fired (red team: an alert with the step's technique).
    Detected,
    /// Some expected rules fired, others did not.
    Partial,
    /// Nothing expected fired.
    Missed,
    /// The test expects no rule: there is none for it, a detection gap.
    NoRule,
    /// The command failed, expired or was refused.
    Failed,
    /// The host lacks what the test needs.
    Skipped,
    /// A red-team step with no known technique: alerts near it are listed only.
    Unmapped,
}

impl CheckState {
    pub const ALL: [CheckState; 10] = [
        CheckState::Queued,
        CheckState::Running,
        CheckState::Waiting,
        CheckState::Detected,
        CheckState::Partial,
        CheckState::Missed,
        CheckState::NoRule,
        CheckState::Failed,
        CheckState::Skipped,
        CheckState::Unmapped,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CheckState::Queued => "queued",
            CheckState::Running => "running",
            CheckState::Waiting => "waiting",
            CheckState::Detected => "detected",
            CheckState::Partial => "partial",
            CheckState::Missed => "missed",
            CheckState::NoRule => "no_rule",
            CheckState::Failed => "failed",
            CheckState::Skipped => "skipped",
            CheckState::Unmapped => "unmapped",
        }
    }

    pub fn parse(s: &str) -> Option<CheckState> {
        CheckState::ALL.into_iter().find(|c| c.as_str() == s)
    }

    pub fn is_final(&self) -> bool {
        !matches!(
            self,
            CheckState::Queued | CheckState::Running | CheckState::Waiting
        )
    }

    /// Whether the check proves a detection fired.
    pub fn proves(&self) -> bool {
        matches!(self, CheckState::Detected | CheckState::Partial)
    }
}

/// An alert as validation reads it: from the alert store, entities as
/// lowercase `(kind, value)`.
#[derive(Debug, Clone, PartialEq)]
pub struct SeenAlert {
    pub id: String,
    pub time: OffsetDateTime,
    pub rule_id: String,
    pub title: String,
    pub techniques: Vec<String>,
    pub entities: Vec<(String, String)>,
}

/// An alert a check names, as stored and shown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRef {
    pub alert_id: String,
    pub rule_id: String,
    pub title: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

impl From<&SeenAlert> for AlertRef {
    fn from(a: &SeenAlert) -> Self {
        AlertRef {
            alert_id: a.id.clone(),
            rule_id: a.rule_id.clone(),
            title: a.title.clone(),
            time: a.time,
        }
    }
}

/// An expected event and how many such events the store held in the span.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventCheck {
    pub event: std::collections::BTreeMap<String, String>,
    pub seen: u64,
}

/// One check of a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub run_id: String,
    pub seq: i64,
    /// `emulation` or `redteam`.
    pub kind: String,
    /// The library test, for emulation checks.
    pub test_id: Option<String>,
    pub label: String,
    pub techniques: Vec<String>,
    pub expected_rules: Vec<String>,
    pub optional_rules: Vec<String>,
    /// Host names and addresses (addresses may be CIDR ranges) the alerts
    /// must name, lowercase.
    pub hosts: Vec<String>,
    pub ips: Vec<String>,
    pub marker: Option<String>,
    pub command_id: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished: Option<OffsetDateTime>,
    pub state: CheckState,
    pub seen: Vec<AlertRef>,
    pub missing: Vec<String>,
    pub extras: Vec<AlertRef>,
    pub events: Vec<EventCheck>,
    pub detail: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub evaluated: Option<OffsetDateTime>,
    /// Where the check came from: the agent's step output, or the red-team
    /// run it stands for (tool, run id, how its technique was found).
    pub source: serde_json::Value,
}

impl Check {
    /// Rule ids of the alerts it saw, without repeats.
    pub fn seen_rules(&self) -> Vec<String> {
        let mut r: Vec<String> = self.seen.iter().map(|a| a.rule_id.clone()).collect();
        r.sort();
        r.dedup();
        r
    }
}

/// A run as listed, with its checks counted by state.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunSummary {
    pub id: String,
    /// `emulation` or `redteam`.
    pub kind: String,
    pub name: String,
    pub agent_id: Option<String>,
    pub host: Option<String>,
    pub author: String,
    pub schedule_id: Option<String>,
    pub window_secs: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// `running` until every check is final, then `done`.
    pub state: String,
    pub counts: std::collections::BTreeMap<String, usize>,
}

/// A run with its checks.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunDetail {
    pub run: RunSummary,
    pub checks: Vec<Check>,
}
