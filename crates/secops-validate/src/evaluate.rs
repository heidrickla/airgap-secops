//! Judging a check by the alerts around it. Pure functions: the server hands
//! in the alerts of a time range and the counts of expected events.

use crate::{AlertRef, Check, CheckState, EventCheck, SeenAlert};
use ipnet::IpNet;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

/// Clock slack around an emulation's span: the agent stamps both the test
/// and its events, so only rounding separates them.
pub const EMULATION_SKEW: Duration = Duration::seconds(3);
/// Slack before a red-team step starts: the console and the hosts it touches
/// keep their own clocks.
pub const REDTEAM_SKEW: Duration = Duration::seconds(60);

/// Whether an alert's technique counts for a step's: equal, or one is a
/// sub-technique of the other (T1595 and T1595.002).
pub fn technique_matches(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_uppercase(), b.to_ascii_uppercase());
    a == b || a.starts_with(&format!("{b}.")) || b.starts_with(&format!("{a}."))
}

/// Whether an alert names one of the check's hosts or addresses.
fn names_target(alert: &SeenAlert, check: &Check) -> bool {
    alert
        .entities
        .iter()
        .any(|(kind, value)| match kind.as_str() {
            "host" | "domain" => check.hosts.iter().any(|h| h == value),
            "ip" => {
                let Ok(ip) = value.parse::<IpAddr>() else {
                    return false;
                };
                check.ips.iter().any(|t| match t.parse::<IpNet>() {
                    Ok(net) => net.contains(&ip),
                    Err(_) => t.parse::<IpAddr>().is_ok_and(|x| x == ip),
                })
            }
            _ => false,
        })
}

fn refs<'a>(alerts: impl Iterator<Item = &'a SeenAlert>) -> Vec<AlertRef> {
    let mut out: Vec<AlertRef> = alerts.map(AlertRef::from).collect();
    out.sort_by(|a, b| a.time.cmp(&b.time).then(a.alert_id.cmp(&b.alert_id)));
    out.dedup_by(|a, b| a.alert_id == b.alert_id);
    out
}

/// Judges an emulation check that ran (`started` and `finished` set).
/// Alerts count when they name the agent's host and fall inside the test's
/// span: tests run one after another, so a neighbour's alerts do not leak in.
/// The verdict is final once every expected rule fired or `window` has passed
/// since the test finished, which leaves time for the pipeline to deliver.
pub fn evaluate_emulation(
    check: &mut Check,
    alerts: &[SeenAlert],
    event_counts: Vec<EventCheck>,
    now: OffsetDateTime,
    window: Duration,
) {
    let (Some(start), Some(end)) = (check.started, check.finished) else {
        return;
    };
    let within: Vec<&SeenAlert> = alerts
        .iter()
        .filter(|a| a.time >= start - EMULATION_SKEW && a.time <= end + EMULATION_SKEW)
        .filter(|a| names_target(a, check))
        .collect();
    let wanted = |r: &str| {
        check.expected_rules.iter().any(|x| x == r) || check.optional_rules.iter().any(|x| x == r)
    };
    check.seen = refs(within.iter().copied().filter(|a| wanted(&a.rule_id)));
    check.extras = refs(within.iter().copied().filter(|a| !wanted(&a.rule_id)));
    let fired = check.seen_rules();
    check.missing = check
        .expected_rules
        .iter()
        .filter(|r| !fired.contains(r))
        .cloned()
        .collect();
    check.events = event_counts;
    let closed = now >= end + window;
    let hit_expected = check.expected_rules.len() > check.missing.len();
    check.state = if check.expected_rules.is_empty() {
        if !check.seen.is_empty() {
            CheckState::Detected
        } else if closed {
            CheckState::NoRule
        } else {
            CheckState::Waiting
        }
    } else if check.missing.is_empty() {
        CheckState::Detected
    } else if !closed {
        CheckState::Waiting
    } else if hit_expected {
        CheckState::Partial
    } else {
        CheckState::Missed
    };
    check.evaluated = Some(now);
}

/// Judges a red-team step: alerts that name one of its targets (or the node
/// it ran from) between its start, less [`REDTEAM_SKEW`], and `window` after
/// its finish. Those carrying its technique detect it; the rest are listed
/// as extras. A step without a technique is `unmapped` once the window closes.
pub fn evaluate_redteam(
    check: &mut Check,
    alerts: &[SeenAlert],
    now: OffsetDateTime,
    window: Duration,
) {
    let (Some(start), Some(end)) = (check.started, check.finished) else {
        return;
    };
    let within: Vec<&SeenAlert> = alerts
        .iter()
        .filter(|a| a.time >= start - REDTEAM_SKEW && a.time <= end + window)
        .filter(|a| names_target(a, check))
        .collect();
    let has_technique = |a: &SeenAlert| {
        a.techniques
            .iter()
            .any(|t| check.techniques.iter().any(|s| technique_matches(t, s)))
    };
    check.seen = refs(within.iter().copied().filter(|a| has_technique(a)));
    check.extras = refs(within.iter().copied().filter(|a| !has_technique(a)));
    check.missing = if check.seen.is_empty() {
        check.techniques.clone()
    } else {
        Vec::new()
    };
    let closed = now >= end + window;
    check.state = if check.techniques.is_empty() {
        if closed {
            CheckState::Unmapped
        } else {
            CheckState::Waiting
        }
    } else if !check.seen.is_empty() {
        CheckState::Detected
    } else if closed {
        CheckState::Missed
    } else {
        CheckState::Waiting
    };
    check.evaluated = Some(now);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

    fn check(expected: &[&str], optional: &[&str]) -> Check {
        Check {
            id: "c".into(),
            run_id: "r".into(),
            seq: 0,
            kind: "emulation".into(),
            test_id: Some("t".into()),
            label: "t".into(),
            techniques: vec!["T1105".into()],
            expected_rules: expected.iter().map(|s| (*s).to_owned()).collect(),
            optional_rules: optional.iter().map(|s| (*s).to_owned()).collect(),
            hosts: vec!["lab1".into()],
            ips: vec![],
            marker: None,
            command_id: None,
            started: Some(T0),
            finished: Some(T0 + Duration::seconds(4)),
            state: CheckState::Running,
            seen: vec![],
            missing: vec![],
            extras: vec![],
            events: vec![],
            detail: String::new(),
            evaluated: None,
            source: Value::Null,
        }
    }

    fn alert(
        id: &str,
        rule: &str,
        at: OffsetDateTime,
        host: &str,
        techniques: &[&str],
    ) -> SeenAlert {
        SeenAlert {
            id: id.into(),
            time: at,
            rule_id: rule.into(),
            title: rule.into(),
            techniques: techniques.iter().map(|s| (*s).to_owned()).collect(),
            entities: vec![
                ("host".into(), host.into()),
                ("ip".into(), "10.0.0.9".into()),
            ],
        }
    }

    #[test]
    fn expected_alerts_inside_the_span_on_the_host_detect() {
        let mut c = check(&["edr-exec-from-tmp"], &[]);
        let alerts = [
            alert(
                "a1",
                "edr-exec-from-tmp",
                T0 + Duration::seconds(2),
                "lab1",
                &[],
            ),
            alert(
                "a2",
                "new-listening-service",
                T0 + Duration::seconds(3),
                "lab1",
                &[],
            ),
            alert(
                "a3",
                "edr-exec-from-tmp",
                T0 + Duration::seconds(2),
                "web1",
                &[],
            ),
            alert(
                "a4",
                "edr-exec-from-tmp",
                T0 + Duration::seconds(60),
                "lab1",
                &[],
            ),
        ];
        evaluate_emulation(
            &mut c,
            &alerts,
            vec![],
            T0 + Duration::seconds(10),
            Duration::minutes(10),
        );
        assert_eq!(
            c.state,
            CheckState::Detected,
            "final at once when all fired"
        );
        assert_eq!(c.seen.len(), 1);
        assert_eq!(c.seen[0].alert_id, "a1");
        assert_eq!(c.extras.len(), 1, "another rule on the host in the span");
        assert_eq!(c.extras[0].rule_id, "new-listening-service");
        assert!(c.missing.is_empty());
    }

    #[test]
    fn missing_rules_wait_for_the_window_then_miss_or_count_partial() {
        let mut c = check(&["a", "b"], &["c"]);
        let none: [SeenAlert; 0] = [];
        evaluate_emulation(
            &mut c,
            &none,
            vec![],
            T0 + Duration::minutes(1),
            Duration::minutes(10),
        );
        assert_eq!(c.state, CheckState::Waiting);
        evaluate_emulation(
            &mut c,
            &none,
            vec![],
            T0 + Duration::minutes(11),
            Duration::minutes(10),
        );
        assert_eq!(c.state, CheckState::Missed);
        assert_eq!(c.missing, vec!["a", "b"]);
        let some = [
            alert("x", "a", T0, "lab1", &[]),
            alert("y", "c", T0, "lab1", &[]),
        ];
        evaluate_emulation(
            &mut c,
            &some,
            vec![],
            T0 + Duration::minutes(11),
            Duration::minutes(10),
        );
        assert_eq!(c.state, CheckState::Partial);
        assert_eq!(c.missing, vec!["b"]);
        assert_eq!(
            c.seen_rules(),
            vec!["a", "c"],
            "optional rules count as seen"
        );
        assert!(c.extras.is_empty(), "optional rules are not extras");
    }

    #[test]
    fn a_test_with_no_expected_rule_is_a_gap_unless_an_optional_one_fires() {
        let mut c = check(&[], &["port-scan"]);
        evaluate_emulation(
            &mut c,
            &[],
            vec![],
            T0 + Duration::minutes(11),
            Duration::minutes(10),
        );
        assert_eq!(c.state, CheckState::NoRule);
        let a = [alert(
            "x",
            "port-scan",
            T0 + Duration::seconds(1),
            "lab1",
            &[],
        )];
        evaluate_emulation(
            &mut c,
            &a,
            vec![],
            T0 + Duration::minutes(11),
            Duration::minutes(10),
        );
        assert_eq!(c.state, CheckState::Detected);
    }

    #[test]
    fn red_team_steps_need_their_technique_on_their_targets() {
        let mut c = check(&[], &[]);
        c.kind = "redteam".into();
        c.hosts = vec![];
        c.ips = vec!["10.0.0.0/24".into()];
        c.techniques = vec!["T1595".into()];
        let alerts = [
            alert(
                "x",
                "ssh-brute-force",
                T0 + Duration::minutes(2),
                "gw",
                &["T1110"],
            ),
            alert(
                "y",
                "port-scan",
                T0 + Duration::minutes(3),
                "gw",
                &["T1046", "T1595.001"],
            ),
            alert(
                "z",
                "port-scan",
                T0 - Duration::minutes(5),
                "gw",
                &["T1595"],
            ),
        ];
        evaluate_redteam(
            &mut c,
            &alerts,
            T0 + Duration::minutes(4),
            Duration::minutes(10),
        );
        assert_eq!(c.state, CheckState::Detected);
        assert_eq!(
            c.seen[0].alert_id, "y",
            "a sub-technique matches its parent"
        );
        assert_eq!(c.extras[0].alert_id, "x");
        let mut miss = c.clone();
        evaluate_redteam(
            &mut miss,
            &alerts[..1],
            T0 + Duration::minutes(4),
            Duration::minutes(10),
        );
        assert_eq!(miss.state, CheckState::Waiting);
        evaluate_redteam(
            &mut miss,
            &alerts[..1],
            T0 + Duration::minutes(20),
            Duration::minutes(10),
        );
        assert_eq!(miss.state, CheckState::Missed);
        assert_eq!(miss.missing, vec!["T1595"]);
        let mut unmapped = c.clone();
        unmapped.techniques.clear();
        evaluate_redteam(
            &mut unmapped,
            &alerts,
            T0 + Duration::minutes(20),
            Duration::minutes(10),
        );
        assert_eq!(unmapped.state, CheckState::Unmapped);
        assert_eq!(unmapped.extras.len(), 2, "nearby alerts are listed");
        let mut elsewhere = c.clone();
        elsewhere.ips = vec!["192.0.2.1".into()];
        evaluate_redteam(
            &mut elsewhere,
            &alerts,
            T0 + Duration::minutes(20),
            Duration::minutes(10),
        );
        assert_eq!(
            elsewhere.state,
            CheckState::Missed,
            "alerts on other hosts do not count"
        );
    }

    #[test]
    fn technique_matching_follows_sub_techniques_both_ways() {
        assert!(technique_matches("T1595", "t1595"));
        assert!(technique_matches("T1595.002", "T1595"));
        assert!(technique_matches("T1595", "T1595.002"));
        assert!(!technique_matches("T1595", "T15950"));
        assert!(!technique_matches("T1595.001", "T1595.002"));
    }
}
