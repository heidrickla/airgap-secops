//! The trigger policy: which alerts and containment steps are active
//! malicious activity worth a mail. It runs after detection, grouping and
//! suppression; the spam guards come after it.

use crate::model::{AlertInput, ContainmentInput, ContainmentState, NotifyMode, Policy};
use secops_core::{EntityKind, Severity};

/// `*` matches any run of characters; matching ignores case.
pub fn glob(pattern: &str, value: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let v = value.to_ascii_lowercase();
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == v;
    }
    let mut rest = v.as_str();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(at) = rest.find(part) {
            rest = &rest[at + part.len()..];
        } else {
            return false;
        }
    }
    true
}

pub fn any_glob(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| glob(p, value))
}

/// The policy's answer for one alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Mail it; the text says why.
    Mail(String),
    /// Do not; the text says why, for the logs.
    Skip(String),
}

/// What the policy needs to know beyond the alert.
pub struct Facts<'a> {
    /// Risk the alert's incident has collected so far, this alert included.
    pub incident_risk: u32,
    /// Whether the incident already had a mail (follow-ups become updates).
    pub incident_mailed: bool,
    /// The highest severity of an open incident naming this host, if any.
    pub open_incident_for_host: &'a dyn Fn(&str) -> Option<Severity>,
}

pub fn evaluate_alert(p: &Policy, input: &AlertInput, facts: &Facts<'_>) -> Verdict {
    let a = &input.alert;
    if input.is_suppressed() {
        return Verdict::Skip("suppressed".into());
    }
    let mode = p.rule_overrides.get(&a.rule_id).copied().or(input.notify);
    match mode {
        Some(NotifyMode::None) => {
            return Verdict::Skip(format!("rule {} says notify: none", a.rule_id));
        }
        Some(NotifyMode::Email) => {
            return Verdict::Mail(format!("rule {} says notify: email", a.rule_id));
        }
        None => {}
    }
    if a.severity >= p.alert_min_severity {
        return Verdict::Mail(format!("{} alert", a.severity.as_str()));
    }
    if let Some(inc) = &input.incident {
        if inc.severity >= p.incident_min_severity {
            return Verdict::Mail(format!(
                "incident INC-{:04} is {}",
                inc.number,
                inc.severity.as_str()
            ));
        }
        if facts.incident_risk >= p.incident_risk_threshold {
            return Verdict::Mail(format!(
                "incident INC-{:04} reached {} risk points",
                inc.number, facts.incident_risk
            ));
        }
        if facts.incident_mailed {
            return Verdict::Mail(format!("follow-up on INC-{:04}", inc.number));
        }
    }
    let tag_hit = |tags: &[String]| {
        input.tags.iter().any(|t| {
            tags.iter().any(|w| {
                t.eq_ignore_ascii_case(w)
                    || t.to_ascii_lowercase()
                        .starts_with(&format!("{}:", w.to_ascii_lowercase()))
            })
        })
    };
    let detection = input
        .fields
        .get("detection.name")
        .map(|s| s.to_ascii_lowercase());
    if p.deception
        && (any_glob(&p.deception_rules, &a.rule_id)
            || tag_hit(&p.deception_tags)
            || detection.as_deref() == Some("canary"))
    {
        return Verdict::Mail("deception hit".into());
    }
    if p.ransomware
        && (any_glob(&p.ransomware_rules, &a.rule_id) || detection.as_deref() == Some("ransomware"))
    {
        return Verdict::Mail("ransomware detection".into());
    }
    if p.intel && any_glob(&p.intel_rules, &a.rule_id) {
        let score = input
            .fields
            .get("threat.indicator.score")
            .and_then(|s| s.parse::<u32>().ok());
        let strong = match score {
            Some(s) => s >= u32::from(p.intel_min_score),
            None => a.severity >= Severity::High,
        };
        if strong {
            return Verdict::Mail(match score {
                Some(s) => format!("intel match, indicator score {s}"),
                None => "intel match on a high-severity indicator".into(),
            });
        }
    }
    if p.endpoint && any_glob(&p.endpoint_rules, &a.rule_id) {
        for host in a.entities.iter().filter(|e| e.kind == EntityKind::Host) {
            if let Some(sev) = (facts.open_incident_for_host)(&host.value)
                && sev >= p.incident_min_severity
            {
                return Verdict::Mail(format!(
                    "{} while it has an open {} incident",
                    host.value,
                    sev.as_str()
                ));
            }
        }
    }
    Verdict::Skip("below the trigger policy".into())
}

pub fn evaluate_containment(p: &Policy, c: &ContainmentInput) -> Verdict {
    if !p.containment {
        return Verdict::Skip("containment mail is off".into());
    }
    Verdict::Mail(match c.state {
        ContainmentState::Executed => format!("containment {} executed", c.action),
        ContainmentState::AwaitingApproval => format!("containment {} awaits approval", c.action),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::IncidentInfo;
    use secops_core::{Alert, Entity};
    use time::OffsetDateTime;
    use uuid::Uuid;

    fn alert(rule: &str, sev: Severity) -> AlertInput {
        AlertInput::new(Alert {
            id: Uuid::now_v7(),
            time: OffsetDateTime::now_utc(),
            rule_id: rule.into(),
            title: rule.into(),
            severity: sev,
            risk: 10,
            techniques: vec![],
            entities: vec![Entity::new(EntityKind::Host, "web1")],
            event_ids: vec![],
            summary: String::new(),
            server_name: None,
            incident_id: None,
        })
    }

    fn facts(f: &dyn Fn(&str) -> Option<Severity>) -> Facts<'_> {
        Facts {
            incident_risk: 0,
            incident_mailed: false,
            open_incident_for_host: f,
        }
    }

    fn mails(v: Verdict) -> bool {
        matches!(v, Verdict::Mail(_))
    }

    #[test]
    fn globs_match_with_wildcards_and_ignore_case() {
        assert!(glob("deception-*", "deception-ssh"));
        assert!(glob("*canary*", "EDR-Canary-touched"));
        assert!(glob("ioc-*", "ioc-ip-contact"));
        assert!(!glob("ioc-*", "dns-ioc-domain"));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXcYYb"));
    }

    #[test]
    fn the_shipped_defaults_mail_what_the_brief_lists_and_skip_noise() {
        let p = Policy::default();
        let none = |_: &str| None;
        let f = facts(&none);
        assert!(mails(evaluate_alert(
            &p,
            &alert("anything", Severity::Critical),
            &f
        )));
        assert!(!mails(evaluate_alert(
            &p,
            &alert("port-scan", Severity::Medium),
            &f
        )));
        assert!(mails(evaluate_alert(
            &p,
            &alert("edr-canary-touched", Severity::Medium),
            &f
        )));
        assert!(mails(evaluate_alert(
            &p,
            &alert("deception-ssh-decoy", Severity::Low),
            &f
        )));
        assert!(mails(evaluate_alert(
            &p,
            &alert("edr-ransomware", Severity::High),
            &f
        )));
        let mut tagged = alert("custom", Severity::Low);
        tagged.tags = vec!["honeytoken".into()];
        assert!(mails(evaluate_alert(&p, &tagged, &f)));
        // Intel: a high-score indicator mails, a weak one does not.
        let mut weak = alert("ioc-ip-contact", Severity::High);
        weak.fields
            .insert("threat.indicator.score".into(), "40".into());
        assert!(!mails(evaluate_alert(&p, &weak, &f)));
        weak.fields
            .insert("threat.indicator.score".into(), "85".into());
        assert!(mails(evaluate_alert(&p, &weak, &f)));
        assert!(!mails(evaluate_alert(
            &p,
            &alert("ioc-ip-contact", Severity::Medium),
            &f
        )));
    }

    #[test]
    fn an_incident_mails_at_high_severity_or_past_the_risk_threshold() {
        let p = Policy::default();
        let none = |_: &str| None;
        let mut a = alert("port-scan", Severity::Medium);
        a.incident = Some(IncidentInfo {
            id: Uuid::now_v7(),
            number: 7,
            title: "t".into(),
            severity: Severity::Medium,
            status: "new".into(),
            entities: vec![],
            techniques: vec![],
            opened: OffsetDateTime::now_utc(),
        });
        assert!(!mails(evaluate_alert(&p, &a, &facts(&none))));
        let mut f = facts(&none);
        f.incident_risk = 100;
        assert!(mails(evaluate_alert(&p, &a, &f)));
        a.incident.as_mut().unwrap().severity = Severity::High;
        assert!(mails(evaluate_alert(&p, &a, &facts(&none))));
    }

    #[test]
    fn an_offline_endpoint_mails_only_with_an_open_high_incident() {
        let p = Policy::default();
        let a = alert("edr-agent-offline", Severity::Medium);
        let none = |_: &str| None;
        assert!(!mails(evaluate_alert(&p, &a, &facts(&none))));
        let high = |h: &str| (h == "web1").then_some(Severity::High);
        assert!(mails(evaluate_alert(&p, &a, &facts(&high))));
        let med = |_: &str| Some(Severity::Medium);
        assert!(!mails(evaluate_alert(&p, &a, &facts(&med))));
    }

    #[test]
    fn suppressed_alerts_and_notify_none_never_mail_and_notify_email_always_does() {
        let mut p = Policy::default();
        let none = |_: &str| None;
        let f = facts(&none);
        let mut a = alert("edr-ransomware", Severity::Critical);
        a.suppressed = true;
        assert_eq!(
            evaluate_alert(&p, &a, &f),
            Verdict::Skip("suppressed".into())
        );
        a.suppressed = false;
        a.status = Some("suppressed".into());
        assert!(!mails(evaluate_alert(&p, &a, &f)));
        // Suppression wins even over notify: email.
        a.notify = Some(NotifyMode::Email);
        assert!(!mails(evaluate_alert(&p, &a, &f)));
        a.status = None;
        a.notify = None;
        p.rule_overrides
            .insert("edr-ransomware".into(), NotifyMode::None);
        assert!(!mails(evaluate_alert(&p, &a, &f)));
        let mut low = alert("port-scan", Severity::Low);
        low.notify = Some(NotifyMode::Email);
        assert!(mails(evaluate_alert(&p, &low, &f)));
    }
}
