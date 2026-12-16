//! The playbook definition, as written in YAML.

use crate::{PlaybookError, Result};
use secops_core::{Alert, EntityKind, IncidentStatus, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use time::Duration;

fn yes() -> bool {
    true
}

fn is_null(v: &Value) -> bool {
    v.is_null()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Playbook {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub trigger: Trigger,
    /// The first step runs first; the others are reached through `next`.
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Trigger {
    /// An alert whose rule is listed, or whose severity reaches the minimum.
    /// With neither set, no alert triggers it.
    Alert {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rule_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_severity: Option<Severity>,
    },
    IncidentOpened,
    Manual,
}

impl Trigger {
    pub fn name(&self) -> &'static str {
        match self {
            Trigger::Alert { .. } => "alert",
            Trigger::IncidentOpened => "incident_opened",
            Trigger::Manual => "manual",
        }
    }

    pub fn matches_alert(&self, alert: &Alert) -> bool {
        match self {
            Trigger::Alert {
                rule_ids,
                min_severity,
            } => {
                rule_ids.contains(&alert.rule_id)
                    || min_severity.is_some_and(|min| alert.severity >= min)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub id: String,
    /// Display text for the builder; defaults to the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(flatten)]
    pub kind: StepKind,
    /// The step that follows; absent ends the run. Conditions use then/else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Builder canvas position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<f64>,
}

/// What a step does. Text fields may hold `{{path}}` placeholders that read
/// the run's variables: `alert`, `incident`, `entities`, `steps.<id>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepKind {
    /// Runs a secops-query query; output has `rows`, `columns`, `count`, `matched`.
    /// Placeholders in the query are escaped, so quote them: `user="{{x}}"`.
    Query {
        query: String,
        /// Look-back such as `-24h` (the default), `-7d`, `-30m`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    /// Looks up the entities in threat intel and assets; output has `hits`.
    Enrich {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<EntityKind>,
    },
    /// Branches on a Rhai expression that gives true or false.
    Condition {
        expr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        then: Option<String>,
        #[serde(default, rename = "else", skip_serializing_if = "Option::is_none")]
        else_: Option<String>,
    },
    /// Changes the incident.
    Set {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        severity: Option<Severity>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<IncidentStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assignee: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        add_tags: Vec<String>,
    },
    Note {
        text: String,
    },
    Notify {
        connector: String,
        message: String,
        #[serde(default, skip_serializing_if = "is_null")]
        data: Value,
    },
    Http {
        connector: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "is_null")]
        body: Value,
    },
    /// Pauses the run until an analyst approves or rejects.
    Approve {
        prompt: String,
        /// Where a rejection continues; absent ends the run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_reject: Option<String>,
    },
    /// A containment action through a connector (`block_client`, ...).
    Action {
        connector: String,
        action: String,
        #[serde(default, skip_serializing_if = "is_null")]
        params: Value,
    },
    /// A sandboxed Rhai script; its result is the step output.
    Script {
        script: String,
    },
    /// Sends a templated mail through the server's email outbox. `to` lists
    /// configured recipients; empty means the default list.
    Email {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        to: Vec<String>,
        subject: String,
        body: String,
    },
}

impl StepKind {
    pub fn name(&self) -> &'static str {
        match self {
            StepKind::Query { .. } => "query",
            StepKind::Enrich { .. } => "enrich",
            StepKind::Condition { .. } => "condition",
            StepKind::Set { .. } => "set",
            StepKind::Note { .. } => "note",
            StepKind::Notify { .. } => "notify",
            StepKind::Http { .. } => "http",
            StepKind::Approve { .. } => "approve",
            StepKind::Action { .. } => "action",
            StepKind::Script { .. } => "script",
            StepKind::Email { .. } => "email",
        }
    }
}

impl Step {
    /// Every step this one can lead to.
    pub fn targets(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.next.iter().map(String::as_str).collect();
        match &self.kind {
            StepKind::Condition { then, else_, .. } => {
                out.extend(then.iter().chain(else_.iter()).map(String::as_str))
            }
            StepKind::Approve { on_reject, .. } => out.extend(on_reject.iter().map(String::as_str)),
            _ => {}
        }
        out
    }
}

impl Playbook {
    pub fn from_yaml(text: &str) -> Result<Playbook> {
        let pb: Playbook =
            serde_yaml_ng::from_str(text).map_err(|e| PlaybookError::Invalid(e.to_string()))?;
        pb.validate()?;
        Ok(pb)
    }

    pub fn to_yaml(&self) -> Result<String> {
        serde_yaml_ng::to_string(self).map_err(|e| PlaybookError::Invalid(e.to_string()))
    }

    pub fn step(&self, id: &str) -> Option<&Step> {
        self.steps.iter().find(|s| s.id == id)
    }

    /// Checks what the runner relies on: ids are unique and every link lands
    /// on a step.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(PlaybookError::Invalid(m));
        if self.id.trim().is_empty() || self.name.trim().is_empty() {
            return bad("a playbook needs an id and a name".into());
        }
        if self.steps.is_empty() {
            return bad("a playbook needs at least one step".into());
        }
        let mut ids = BTreeSet::new();
        for s in &self.steps {
            if s.id.trim().is_empty() {
                return bad("a step needs an id".into());
            }
            if !ids.insert(s.id.as_str()) {
                return bad(format!("step id {:?} is used twice", s.id));
            }
        }
        for s in &self.steps {
            for t in s.targets() {
                if !ids.contains(t) {
                    return bad(format!(
                        "step {:?} leads to {:?}, which does not exist",
                        s.id, t
                    ));
                }
            }
            if matches!(s.kind, StepKind::Condition { .. }) && s.next.is_some() {
                return bad(format!("condition {:?} uses then and else, not next", s.id));
            }
        }
        Ok(())
    }
}

/// Parses a look-back such as `-24h`, `-7d`, `-30m`, `-45s` (the sign is
/// optional).
pub fn parse_range(s: &str) -> Result<Duration> {
    let t = s.trim().trim_start_matches('-');
    let bad = || PlaybookError::Invalid(format!("range {s:?} is not like -24h"));
    let (num, unit) = t.split_at(t.len().saturating_sub(1));
    let n: i64 = num.parse().map_err(|_| bad())?;
    Ok(match unit {
        "s" => Duration::seconds(n),
        "m" => Duration::minutes(n),
        "h" => Duration::hours(n),
        "d" => Duration::days(n),
        _ => return Err(bad()),
    })
}
