//! What goes into the notifier and the settings the Notifications page edits.

use secops_core::{Alert, Entity, EntityKind, Severity, Technique};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use uuid::Uuid;

/// A rule's own say on mail, overriding the policy (`notify: email` or `notify: none`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyMode {
    Email,
    None,
}

/// The incident an alert was grouped into, as secops-case left it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentInfo {
    pub id: Uuid,
    pub number: u64,
    pub title: String,
    pub severity: Severity,
    /// `IncidentStatus` in snake case (`new`, `active`, ...).
    pub status: String,
    #[serde(default)]
    pub entities: Vec<Entity>,
    #[serde(default)]
    pub techniques: Vec<Technique>,
    #[serde(with = "time::serde::rfc3339")]
    pub opened: OffsetDateTime,
}

/// One new alert, after detection, grouping and suppression.
#[derive(Debug, Clone)]
pub struct AlertInput {
    pub alert: Alert,
    pub incident: Option<IncidentInfo>,
    /// Suppression's verdict: a suppressed alert never mails.
    pub suppressed: bool,
    /// The alert's status when suppression keeps one (`suppressed`, `throttled`).
    pub status: Option<String>,
    /// Tags from the rule or the triggering event (`deception`, `canary`).
    pub tags: Vec<String>,
    /// Fields from the triggering event, when the caller has them
    /// (`detection.name`, `threat.indicator.score`).
    pub fields: BTreeMap<String, String>,
    /// The rule's `notify:` override.
    pub notify: Option<NotifyMode>,
    /// Recommended next steps, from the playbooks the rule triggers.
    pub next_steps: Vec<String>,
}

impl AlertInput {
    pub fn new(alert: Alert) -> Self {
        AlertInput {
            alert,
            incident: None,
            suppressed: false,
            status: None,
            tags: Vec::new(),
            fields: BTreeMap::new(),
            notify: None,
            next_steps: Vec::new(),
        }
    }

    pub fn is_suppressed(&self) -> bool {
        self.suppressed
            || self.status.as_deref().is_some_and(|s| {
                s.eq_ignore_ascii_case("suppressed") || s.eq_ignore_ascii_case("throttled")
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentState {
    Executed,
    AwaitingApproval,
}

/// A containment step that ran, or waits for an analyst's approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainmentInput {
    pub run_id: Uuid,
    pub playbook: String,
    pub action: String,
    pub state: ContainmentState,
    /// What the analyst is asked to approve.
    pub prompt: Option<String>,
    pub hosts: Vec<String>,
    pub incident: Option<IncidentInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Alert,
    Containment,
}

/// One qualifying alert or containment step, waiting in `notify_pending`
/// until its batch goes out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub kind: ItemKind,
    /// The alert id, or the playbook run id.
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// The rule id, or `containment:<action>`.
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub risk: u32,
    pub summary: String,
    pub entities: Vec<Entity>,
    pub techniques: Vec<Technique>,
    pub tags: Vec<String>,
    pub incident: Option<IncidentInfo>,
    /// Why the policy let it through, for the mail.
    pub reason: String,
    pub next_steps: Vec<String>,
    /// Sends within the critical window and passes quiet hours, cooldowns and storms.
    pub urgent: bool,
}

impl Item {
    pub fn values(&self, kind: EntityKind) -> Vec<String> {
        let mut v: Vec<String> = self
            .entities
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.value.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// The host the mail names, or the first entity when there is no host.
    pub fn primary(&self) -> String {
        self.values(EntityKind::Host)
            .into_iter()
            .next()
            .or_else(|| self.entities.first().map(|e| e.value.clone()))
            .unwrap_or_else(|| "-".into())
    }

    pub fn incident_id(&self) -> Option<Uuid> {
        self.incident.as_ref().map(|i| i.id)
    }
}

/// What counts as active malicious activity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// An incident at or above this severity mails.
    pub incident_min_severity: Severity,
    /// An incident whose alerts add up to this much risk mails.
    pub incident_risk_threshold: u32,
    /// An alert at or above this severity mails on its own.
    pub alert_min_severity: Severity,
    pub deception: bool,
    /// Rule ids (with `*` wildcards) of deception hits: canaries, honeytokens, decoys.
    pub deception_rules: Vec<String>,
    /// Alert tags that mark a deception hit.
    pub deception_tags: Vec<String>,
    pub ransomware: bool,
    pub ransomware_rules: Vec<String>,
    pub intel: bool,
    /// Rule ids of intel matches in live traffic or on a host.
    pub intel_rules: Vec<String>,
    /// Indicator score (0 to 99) that counts as high confidence. Without a
    /// score on the alert, an intel rule mails when the alert is high or worse.
    pub intel_min_score: u8,
    pub endpoint: bool,
    /// Rule ids of an endpoint going offline or being tampered with; they
    /// mail while the host has an open incident at `incident_min_severity`.
    pub endpoint_rules: Vec<String>,
    pub containment: bool,
    /// Per-rule overrides, on top of any `notify:` the rule carries.
    pub rule_overrides: BTreeMap<String, NotifyMode>,
}

impl Default for Policy {
    fn default() -> Self {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        Policy {
            incident_min_severity: Severity::High,
            incident_risk_threshold: 100,
            alert_min_severity: Severity::Critical,
            deception: true,
            deception_rules: v(&[
                "edr-canary-touched",
                "deception-*",
                "*honeytoken*",
                "*canary*",
                "*decoy*",
            ]),
            deception_tags: v(&["deception", "canary", "honeytoken", "decoy"]),
            ransomware: true,
            ransomware_rules: v(&["edr-ransomware", "*ransomware*"]),
            intel: true,
            intel_rules: v(&[
                "ioc-*",
                "dns-ioc-domain",
                "ndr-tls-intel-match",
                "*intel-match*",
                "intel-*",
            ]),
            intel_min_score: 80,
            endpoint: true,
            endpoint_rules: v(&["edr-agent-offline", "*tamper*"]),
            containment: true,
            rule_overrides: BTreeMap::new(),
        }
    }
}

/// The spam guards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Guards {
    /// Qualifying alerts are collected this long, then sent as one mail.
    pub window_seconds: u64,
    /// The window when the batch holds a critical alert (at most 10).
    pub critical_window_seconds: u64,
    /// Follow-up alerts on a mailed incident go out at most this often.
    pub update_minutes: u64,
    /// Mails per hour across everything; past it, one digest.
    pub hourly_cap: u32,
    /// Mails per hour to any one recipient.
    pub per_recipient_hourly: u32,
    /// After a mail about a rule, further alerts of it wait this long.
    pub rule_cooldown_minutes: u64,
    /// After a mail about an entity, further alerts about it wait this long.
    pub entity_cooldown_minutes: u64,
    /// This many qualifying alerts within `storm_window_minutes` start a storm.
    pub storm_threshold: u32,
    pub storm_window_minutes: u64,
    /// During a storm, one summary this often.
    pub storm_interval_minutes: u64,
    /// The storm is over when fewer than this many alerts arrived in the last window.
    pub storm_end_below: u32,
    /// An alert with the same rule, entities and key fields mails once in this time.
    pub dedupe_minutes: u64,
    /// Groups shown in detail in a summary.
    pub summary_top_groups: usize,
    /// Longest text taken from an event (command lines, summaries).
    pub text_cap: usize,
}

impl Default for Guards {
    fn default() -> Self {
        Guards {
            window_seconds: 60,
            critical_window_seconds: 10,
            update_minutes: 15,
            hourly_cap: 20,
            per_recipient_hourly: 30,
            rule_cooldown_minutes: 10,
            entity_cooldown_minutes: 10,
            storm_threshold: 20,
            storm_window_minutes: 5,
            storm_interval_minutes: 15,
            storm_end_below: 5,
            dedupe_minutes: 24 * 60,
            summary_top_groups: 5,
            text_cap: 300,
        }
    }
}

/// Non-urgent mail waits for the end of quiet hours. Off by default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QuietHours {
    pub enabled: bool,
    /// `HH:MM`, local to `utc_offset_minutes`.
    pub start: String,
    pub end: String,
    pub utc_offset_minutes: i32,
}

impl Default for QuietHours {
    fn default() -> Self {
        QuietHours {
            enabled: false,
            start: "22:00".into(),
            end: "07:00".into(),
            utc_offset_minutes: 0,
        }
    }
}

fn hm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

impl QuietHours {
    pub fn validate(&self) -> Result<(), String> {
        if hm(&self.start).is_none() || hm(&self.end).is_none() {
            return Err("quiet hours are HH:MM".into());
        }
        if self.utc_offset_minutes.abs() > 14 * 60 {
            return Err("quiet hours utc_offset_minutes is out of range".into());
        }
        Ok(())
    }

    /// When quiet hours started at `now` end, or none when `now` is outside them.
    pub fn ends_after(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        if !self.enabled {
            return None;
        }
        let (start, end) = (hm(&self.start)?, hm(&self.end)?);
        if start == end {
            return None;
        }
        let local = now + time::Duration::minutes(i64::from(self.utc_offset_minutes));
        let minute = u32::from(local.hour()) * 60 + u32::from(local.minute());
        let inside = if start < end {
            minute >= start && minute < end
        } else {
            minute >= start || minute < end
        };
        if !inside {
            return None;
        }
        let until = if minute < end {
            end - minute
        } else {
            24 * 60 - minute + end
        };
        let base = now
            .replace_second(0)
            .unwrap_or(now)
            .replace_nanosecond(0)
            .unwrap_or(now);
        Some(base + time::Duration::minutes(i64::from(until)))
    }
}

/// Everything the Notifications page edits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// The default list: every mail goes here.
    pub recipients: Vec<String>,
    /// Also gets mail whose severity is critical.
    pub critical_recipients: Vec<String>,
    pub policy: Policy,
    pub guards: Guards,
    pub quiet_hours: QuietHours,
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        for a in self.recipients.iter().chain(&self.critical_recipients) {
            if !crate::config::valid_address(a) {
                return Err(format!("{a:?} is not an email address"));
            }
        }
        if self.recipients.len() + self.critical_recipients.len() > 50 {
            return Err("at most 50 recipients".into());
        }
        let g = &self.guards;
        if !(1..=3600).contains(&g.window_seconds) {
            return Err("window_seconds must be between 1 and 3600".into());
        }
        if !(1..=10).contains(&g.critical_window_seconds) {
            return Err("critical_window_seconds must be between 1 and 10".into());
        }
        if g.storm_threshold < 2 || g.storm_window_minutes == 0 || g.storm_interval_minutes == 0 {
            return Err("storm_threshold must be at least 2 and the storm times at least 1".into());
        }
        if g.storm_end_below == 0 || g.storm_end_below > g.storm_threshold {
            return Err("storm_end_below must be between 1 and storm_threshold".into());
        }
        if g.hourly_cap == 0 || g.per_recipient_hourly == 0 {
            return Err("the hourly caps must be at least 1".into());
        }
        if !(1..=50).contains(&g.summary_top_groups) || !(40..=4000).contains(&g.text_cap) {
            return Err("summary_top_groups is 1 to 50 and text_cap 40 to 4000".into());
        }
        self.quiet_hours.validate()
    }
}

/// A user's own "email me" choice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserPref {
    pub username: String,
    pub email: String,
    pub enabled: bool,
    /// Only mail at or above this severity reaches the user.
    pub min_severity: Severity,
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn quiet_hours_across_midnight_end_at_the_end_time() {
        let q = QuietHours {
            enabled: true,
            ..QuietHours::default()
        };
        assert_eq!(
            q.ends_after(datetime!(2026-12-15 23:30 UTC)),
            Some(datetime!(2026-12-16 07:00 UTC))
        );
        assert_eq!(
            q.ends_after(datetime!(2026-12-15 03:10:42 UTC)),
            Some(datetime!(2026-12-15 07:00 UTC))
        );
        assert_eq!(q.ends_after(datetime!(2026-12-15 12:00 UTC)), None);
        assert_eq!(
            QuietHours::default().ends_after(datetime!(2026-12-15 23:30 UTC)),
            None
        );
    }

    #[test]
    fn settings_default_validates_and_rejects_a_critical_window_over_ten_seconds() {
        let mut s = Settings::default();
        assert!(s.validate().is_ok());
        s.guards.critical_window_seconds = 30;
        assert!(s.validate().is_err());
    }
}
