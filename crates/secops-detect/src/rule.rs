//! The rule model and its YAML form.

use crate::error::RuleError;
use crate::span::Span;
use secops_core::{Severity, Technique};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// Evaluated on each event as it arrives.
    Stream,
    /// A secops-query query run every interval; one alert per result row.
    Scheduled,
}

/// Named selections plus the condition that combines them (a Sigma subset).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub condition: String,
    #[serde(flatten)]
    pub selections: BTreeMap<String, serde_yaml_ng::Value>,
}

/// Fire when `count` matches fall in one group inside the sliding window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Threshold {
    pub count: u32,
    pub within: Span,
    /// Fields whose values form the group; empty means one group for the rule.
    #[serde(default)]
    pub by: Vec<String>,
    /// Count distinct values of this field instead of matches (spray, scan, travel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<String>,
    /// With `distinct` naming an address field: fire only when at least one
    /// of the distinct addresses in the window is public. Addresses that are
    /// all private (RFC 1918, CGNAT, unique local), loopback or link-local
    /// never fire (two internal logins are not travel).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_public: bool,
}

/// The rule's condition only fires when the named selection matched `count` times
/// in the same group shortly before (success after failures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prior {
    pub selection: String,
    pub count: u32,
    pub within: Span,
    #[serde(default)]
    pub by: Vec<String>,
}

/// A sample the rule must handle: events fed in order, and how many alerts result.
/// An event map takes the normalized names (`host`, `user`, `src_ip`, ...), any other key
/// goes to `fields`; `_repeat`, `_step` (seconds between repeats) and `_after` (seconds since the previous event) shape timing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RuleTest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub events: Vec<BTreeMap<String, serde_yaml_ng::Value>>,
    /// For scheduled rules: the rows the query returns.
    #[serde(default)]
    pub rows: Vec<BTreeMap<String, serde_yaml_ng::Value>>,
    /// Expected number of alerts; defaults to one.
    #[serde(default = "one")]
    pub fires: usize,
}

fn one() -> usize {
    1
}

fn yes() -> bool {
    true
}

fn medium() -> Severity {
    Severity::Medium
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub title: String,
    /// Why it matters, in plain words.
    #[serde(default)]
    pub description: String,
    #[serde(default = "medium")]
    pub severity: Severity,
    /// Risk points added to each entity of an alert.
    #[serde(default)]
    pub risk: u32,
    #[serde(default)]
    pub techniques: Vec<Technique>,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub kind: RuleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection: Option<Detection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Threshold>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<Prior>,
    /// Scheduled: a secops-query query. `{since}` is replaced by the start of the interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every: Option<Span>,
    /// Scheduled: how far back the query looks; defaults to `every`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<Span>,
    /// Scheduled: columns that identify a row for de-duplication; default is the whole row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<RuleTest>,
    /// `email` or `none`: overrides the email trigger policy for this rule's
    /// alerts (secops-notify). Absent, the policy decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<RuleNotify>,
}

/// A rule's say on email alerting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleNotify {
    Email,
    None,
}

impl Rule {
    /// Parses and fully validates one rule (conditions, regexes, CIDRs, thresholds).
    pub fn from_yaml(text: &str) -> Result<Rule, RuleError> {
        let rule: Rule = serde_yaml_ng::from_str(text)?;
        crate::engine::compile(&rule)?;
        Ok(rule)
    }

    pub fn to_yaml(&self) -> String {
        serde_yaml_ng::to_string(self).unwrap_or_default()
    }

    /// Runs the rule's own `tests` and reports the first that does not behave as written.
    pub fn run_tests(&self) -> Result<(), String> {
        crate::samples::run_tests(self)
    }
}

/// Loads every `*.yml` and `*.yaml` file under `dir` (recursively) and rejects duplicate ids.
pub fn load_dir(dir: &std::path::Path) -> Result<Vec<Rule>, RuleError> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), RuleError> {
        let io = |e| RuleError::Io {
            path: dir.display().to_string(),
            source: e,
        };
        for entry in std::fs::read_dir(dir).map_err(io)? {
            let path = entry.map_err(io)?.path();
            if path.is_dir() {
                walk(&path, out)?;
            } else if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yml" | "yaml")
            ) {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, &mut files)?;
    files.sort();
    let mut rules: Vec<Rule> = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).map_err(|e| RuleError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        let rule = Rule::from_yaml(&text).map_err(|e| match e {
            RuleError::Yaml {
                line,
                column,
                message,
            } => RuleError::Yaml {
                line,
                column,
                message: format!("{}: {message}", path.display()),
            },
            other => other,
        })?;
        if rules.iter().any(|r| r.id == rule.id) {
            return Err(RuleError::Duplicate(rule.id));
        }
        rules.push(rule);
    }
    Ok(rules)
}

#[cfg(test)]
mod notify_tests {
    use super::*;

    const BASE: &str =
        "id: x\ntitle: X\nkind: stream\ndetection:\n  s:\n    action: a\n  condition: s\n";

    #[test]
    fn a_rule_may_say_notify_email_or_none_and_nothing_else() {
        assert_eq!(Rule::from_yaml(BASE).unwrap().notify, None);
        let r = Rule::from_yaml(&format!("{BASE}notify: none\n")).unwrap();
        assert_eq!(r.notify, Some(RuleNotify::None));
        assert_eq!(
            Rule::from_yaml(&r.to_yaml()).unwrap().notify,
            Some(RuleNotify::None)
        );
        let r = Rule::from_yaml(&format!("{BASE}notify: email\n")).unwrap();
        assert_eq!(r.notify, Some(RuleNotify::Email));
        assert!(Rule::from_yaml(&format!("{BASE}notify: pager\n")).is_err());
    }
}
