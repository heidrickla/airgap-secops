//! Validated coverage: the ATT&CK coverage from the rules, plus, per
//! technique, the latest check that proved a detection fired, and the gaps.

use crate::{Check, CheckState};
use serde::Serialize;
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// A technique and how many enabled rules name it (secops-detect's coverage).
#[derive(Debug, Clone, PartialEq)]
pub struct TechniqueRow {
    pub id: String,
    pub tactic: String,
    pub name: String,
    pub rules: usize,
}

/// The check that proved a technique's detection fired.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Proof {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub run_id: String,
    pub check_id: String,
    /// `emulation` or `redteam`.
    pub kind: String,
    pub label: String,
    pub rules: Vec<String>,
}

/// The latest check of a technique, whatever it found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LastCheck {
    pub state: CheckState,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub run_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TechniqueState {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub rules: usize,
    /// `validated` (a check proved it fires), `covered` (rules exist) or
    /// `not_covered`.
    pub state: &'static str,
    pub validated: Option<Proof>,
    pub last: Option<LastCheck>,
    /// Validated before, but the latest check did not see it.
    pub failing: bool,
    /// Library tests that exercise it.
    pub tests: Vec<String>,
}

fn proof(c: &Check) -> Proof {
    Proof {
        at: c
            .finished
            .or(c.evaluated)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH),
        run_id: c.run_id.clone(),
        check_id: c.id.clone(),
        kind: c.kind.clone(),
        label: c.label.clone(),
        rules: c.seen_rules(),
    }
}

/// Whether a check proves technique `id` fires: a red-team check matched
/// the technique on its alerts already; an emulation check needs a seen rule
/// that names it (`rule_techniques`: rule id to the techniques it names).
fn proves(c: &Check, id: &str, rule_techniques: &BTreeMap<String, Vec<String>>) -> bool {
    if !c.state.proves() {
        return false;
    }
    if c.kind == "redteam" {
        return true;
    }
    c.seen.iter().any(|a| {
        rule_techniques
            .get(&a.rule_id)
            .is_some_and(|ts| ts.iter().any(|t| crate::technique_matches(t, id)))
    })
}

/// Every technique the rules, the library or a check name, with its state.
/// `checks` are final checks, newest first.
pub fn coverage(
    rows: &[TechniqueRow],
    checks: &[Check],
    rule_techniques: &BTreeMap<String, Vec<String>>,
) -> Vec<TechniqueState> {
    let mut all: BTreeMap<String, TechniqueState> = BTreeMap::new();
    fn add<'a>(
        all: &'a mut BTreeMap<String, TechniqueState>,
        id: &str,
        tactic: &str,
        name: &str,
        rules: usize,
    ) -> &'a mut TechniqueState {
        let e = all.entry(id.to_owned()).or_insert_with(|| TechniqueState {
            id: id.to_owned(),
            name: name.to_owned(),
            tactic: tactic.to_owned(),
            rules: 0,
            state: "not_covered",
            validated: None,
            last: None,
            failing: false,
            tests: Vec::new(),
        });
        e.rules += rules;
        e
    }
    for r in rows {
        add(&mut all, &r.id, &r.tactic, &r.name, r.rules);
    }
    for t in secops_emulate::library() {
        for tq in t.techniques {
            let e = add(&mut all, tq.id, tq.tactic, tq.name, 0);
            if !e.tests.iter().any(|x| x == t.id) {
                e.tests.push(t.id.to_owned());
            }
        }
    }
    for c in checks {
        for tq in &c.techniques {
            add(&mut all, tq, "", "", 0);
        }
    }
    for (id, e) in all.iter_mut() {
        let mine = checks
            .iter()
            .filter(|c| c.state.is_final() && c.techniques.iter().any(|t| t == id));
        let mut mine = mine.peekable();
        if let Some(last) = mine.peek() {
            e.last = Some(LastCheck {
                state: last.state,
                at: last
                    .finished
                    .or(last.evaluated)
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH),
                run_id: last.run_id.clone(),
            });
        }
        let last_proves = mine.peek().is_some_and(|c| proves(c, id, rule_techniques));
        e.validated = mine.find(|c| proves(c, id, rule_techniques)).map(proof);
        e.failing = e.validated.is_some() && !last_proves;
        e.state = if e.validated.is_some() {
            "validated"
        } else if e.rules > 0 {
            "covered"
        } else {
            "not_covered"
        };
    }
    all.into_values().collect()
}

/// A detection gap.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Gap {
    pub technique: String,
    pub name: String,
    pub tactic: String,
    /// `regressed`, `no_rule` or `not_validated`.
    pub reason: &'static str,
    pub detail: String,
    pub rules: usize,
    pub tests: Vec<String>,
}

/// What is missing, worst first: detections that stopped firing, behaviour
/// a test or red-team step exercised that no rule names, and rules nothing
/// has proved yet.
pub fn gaps(states: &[TechniqueState]) -> Vec<Gap> {
    let mut out = Vec::new();
    for s in states {
        let date = |t: OffsetDateTime| t.date().to_string();
        let (reason, detail) = if s.failing {
            let (Some(v), Some(l)) = (&s.validated, &s.last) else {
                continue;
            };
            (
                "regressed",
                format!(
                    "Validated on {}, but the latest check ({}, {}) did not see it fire.",
                    date(v.at),
                    l.state.as_str(),
                    date(l.at)
                ),
            )
        } else if s.state == "not_covered" && (!s.tests.is_empty() || s.last.is_some()) {
            (
                "no_rule",
                if s.last.is_some() {
                    "Exercised by a validation run, but no enabled rule names this technique."
                        .to_owned()
                } else {
                    "A library test exercises it, but no enabled rule names this technique."
                        .to_owned()
                },
            )
        } else if s.state == "covered" {
            (
                "not_validated",
                if s.tests.is_empty() {
                    format!(
                        "{} rule{} name it, but no check has proved one fires; no library test exercises it, so a red-team step has to.",
                        s.rules,
                        if s.rules == 1 { "" } else { "s" }
                    )
                } else {
                    format!(
                        "{} rule{} name it, but no check has proved one fires; run {}.",
                        s.rules,
                        if s.rules == 1 { "" } else { "s" },
                        s.tests.join(", ")
                    )
                },
            )
        } else {
            continue;
        };
        out.push(Gap {
            technique: s.id.clone(),
            name: s.name.clone(),
            tactic: s.tactic.clone(),
            reason,
            detail,
            rules: s.rules,
            tests: s.tests.clone(),
        });
    }
    let rank = |r: &str| match r {
        "regressed" => 0,
        "no_rule" => 1,
        _ => 2,
    };
    out.sort_by(|a, b| {
        rank(a.reason)
            .cmp(&rank(b.reason))
            .then(a.technique.cmp(&b.technique))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AlertRef;
    use serde_json::Value;
    use time::Duration;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

    fn row(id: &str, tactic: &str, rules: usize) -> TechniqueRow {
        TechniqueRow {
            id: id.into(),
            tactic: tactic.into(),
            name: format!("name of {id}"),
            rules,
        }
    }

    fn check(test: &str, techniques: &[&str], state: CheckState, at: OffsetDateTime) -> Check {
        Check {
            id: format!("{test}-{}", at.unix_timestamp()),
            run_id: format!("run-{}", at.unix_timestamp()),
            seq: 0,
            kind: "emulation".into(),
            test_id: Some(test.into()),
            label: test.into(),
            techniques: techniques.iter().map(|s| (*s).to_owned()).collect(),
            expected_rules: vec!["r".into()],
            optional_rules: vec![],
            hosts: vec![],
            ips: vec![],
            marker: None,
            command_id: None,
            started: Some(at),
            finished: Some(at),
            state,
            seen: if state.proves() {
                vec![AlertRef {
                    alert_id: "a".into(),
                    rule_id: "r".into(),
                    title: "t".into(),
                    time: at,
                }]
            } else {
                vec![]
            },
            missing: vec![],
            extras: vec![],
            events: vec![],
            detail: String::new(),
            evaluated: Some(at),
            source: Value::Null,
        }
    }

    #[test]
    fn a_proof_validates_and_a_later_miss_is_a_regression() {
        let rows = [
            row("T1053.003", "persistence", 1),
            row("T1098.004", "persistence", 1),
            row("T1110", "credential-access", 2),
        ];
        let checks = [
            // newest first
            check(
                "cron-file",
                &["T1053.003"],
                CheckState::Missed,
                T0 + Duration::days(1),
            ),
            check("cron-file", &["T1053.003"], CheckState::Detected, T0),
            check(
                "ssh-authorized-keys",
                &["T1098.004"],
                CheckState::Detected,
                T0,
            ),
        ];
        let rt: BTreeMap<String, Vec<String>> = [(
            "r".to_owned(),
            vec!["T1053.003".to_owned(), "T1098.004".to_owned()],
        )]
        .into();
        let cov = coverage(&rows, &checks, &rt);
        let get = |id: &str| cov.iter().find(|t| t.id == id).unwrap();
        let cron = get("T1053.003");
        assert_eq!(cron.state, "validated");
        assert_eq!(cron.validated.as_ref().unwrap().at, T0);
        assert!(cron.failing);
        assert_eq!(cron.tests, vec!["cron-file"]);
        let keys = get("T1098.004");
        assert_eq!(keys.state, "validated");
        assert!(!keys.failing);
        assert_eq!(get("T1110").state, "covered");
        assert_eq!(
            get("T1082").state,
            "not_covered",
            "library techniques are listed"
        );
        let g = gaps(&cov);
        assert_eq!(g[0].technique, "T1053.003");
        assert_eq!(g[0].reason, "regressed");
        assert!(
            g.iter()
                .any(|x| x.technique == "T1082" && x.reason == "no_rule")
        );
        let t1110 = g.iter().find(|x| x.technique == "T1110").unwrap();
        assert_eq!(t1110.reason, "not_validated");
        assert!(t1110.detail.contains("red-team"));
        assert!(!g.iter().any(|x| x.technique == "T1098.004"));
        // A detected check whose rule names another technique proves nothing for it.
        let other = [check(
            "systemd-timer",
            &["T1053.006"],
            CheckState::Detected,
            T0,
        )];
        let cov = coverage(&rows, &other, &rt);
        assert_eq!(
            cov.iter().find(|t| t.id == "T1053.006").unwrap().state,
            "not_covered"
        );
    }
}
