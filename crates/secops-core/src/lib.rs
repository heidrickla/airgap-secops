//! Shared types for airgap-secops.
//!
//! Every crate speaks these types: ingest produces [`Event`]s, the store keeps
//! them, detections turn them into [`Alert`]s, cases group alerts into
//! [`Incident`]s. The event follows one normalized model (in the spirit of
//! Google SecOps UDM and Elastic ECS) so that one query works on any source.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;

pub mod agent;
pub mod community_id;
pub mod deception;
pub mod edge;
pub mod entity;
pub mod query;

pub use community_id::{community_id, proto_number};
pub use entity::{Entity, EntityKind};
pub use query::{QueryEngine, QueryError, QueryResult, Row, TimeRange};

/// Severity on the syslog scale, ordered so that `Critical > Low`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Debug,
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Maps a syslog severity (0 emergency .. 7 debug) onto this scale.
    pub fn from_syslog(level: u8) -> Self {
        match level {
            0 | 1 => Severity::Critical,
            2 | 3 => Severity::High,
            4 => Severity::Medium,
            5 => Severity::Low,
            6 => Severity::Info,
            _ => Severity::Debug,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Debug => "debug",
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// One normalized log event.
///
/// Fixed fields cover what every query and detection needs; everything a
/// parser extracts beyond them goes in `fields`, flattened with dotted keys
/// (`process.name`, `http.status`). Entity fields are what correlation,
/// risk scoring and timelines key on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Unique, time-ordered id (UUID v7).
    pub id: uuid::Uuid,
    /// When the event happened, as the source says.
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// When this platform received it.
    #[serde(with = "time::serde::rfc3339")]
    pub received: OffsetDateTime,
    /// Where it came from: `syslog`, `gelf`, `http`, `graylog`.
    pub source: String,
    /// The product or log type after parsing: `sshd`, `unifi`, `esxi`, `nftables`.
    pub kind: String,
    /// The reporting host.
    pub host: String,
    pub severity: Severity,
    /// The human-readable message.
    pub message: String,
    /// Normalized entity fields, when the parser found them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// What happened, in a fixed vocabulary where the parser knows it:
    /// `login_success`, `login_failure`, `connection_blocked`, `process_start`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Extra extracted fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    /// Labels added by enrichment and detections (`ioc:abuse-ch`, `asset:server`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl Event {
    /// A new event received now, with the given message and no parsed fields.
    pub fn new(source: &str, host: &str, message: &str) -> Self {
        let now = OffsetDateTime::now_utc();
        Event {
            id: uuid::Uuid::now_v7(),
            time: now,
            received: now,
            source: source.to_owned(),
            kind: "unknown".to_owned(),
            host: host.to_owned(),
            severity: Severity::Info,
            message: message.to_owned(),
            user: None,
            src_ip: None,
            dst_ip: None,
            process: None,
            action: None,
            fields: BTreeMap::new(),
            tags: Vec::new(),
        }
    }

    /// Reads any field by name, fixed or extracted, as text. This is the one
    /// accessor queries and detection rules use, so both see the same names.
    pub fn get(&self, name: &str) -> Option<String> {
        match name {
            "id" => Some(self.id.to_string()),
            "time" | "_time" => self
                .time
                .format(&time::format_description::well_known::Rfc3339)
                .ok(),
            "source" => Some(self.source.clone()),
            "kind" => Some(self.kind.clone()),
            "host" => Some(self.host.clone()),
            "severity" => Some(self.severity.as_str().to_owned()),
            "message" | "_raw" => Some(self.message.clone()),
            "user" => self.user.clone(),
            "src_ip" => self.src_ip.clone(),
            "dst_ip" => self.dst_ip.clone(),
            "process" => self.process.clone(),
            "action" => self.action.clone(),
            "tags" => (!self.tags.is_empty()).then(|| self.tags.join(",")),
            other => self.fields.get(other).cloned(),
        }
    }

    /// The entities this event names, for correlation and timelines.
    pub fn entities(&self) -> Vec<Entity> {
        let mut out = Vec::new();
        if !self.host.is_empty() {
            out.push(Entity::new(EntityKind::Host, &self.host));
        }
        if let Some(u) = &self.user {
            out.push(Entity::new(EntityKind::User, u));
        }
        for ip in [&self.src_ip, &self.dst_ip].into_iter().flatten() {
            out.push(Entity::new(EntityKind::Ip, ip));
        }
        if let Some(p) = &self.process {
            out.push(Entity::new(EntityKind::Process, p));
        }
        for (k, v) in &self.fields {
            match k.as_str() {
                field if entity::DOMAIN_FIELDS.contains(&field) && !v.trim().is_empty() => {
                    out.push(Entity::new(EntityKind::Domain, v))
                }
                "hash" | "file.sha256" | "file.md5" => out.push(Entity::new(EntityKind::Hash, v)),
                _ => {}
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// MITRE ATT&CK technique reference such as `T1110.001`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Technique {
    pub id: String,
    /// The tactic it serves, lowercase with dashes: `credential-access`.
    pub tactic: String,
}

/// A detection's finding about one or more events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: uuid::Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// The rule that fired (its id in the rule store).
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    /// Risk points this alert adds to each of its entities.
    pub risk: u32,
    pub techniques: Vec<Technique>,
    pub entities: Vec<Entity>,
    /// Ids of the events that triggered it, for pivoting back to raw data.
    pub event_ids: Vec<uuid::Uuid>,
    /// Short reason in plain words: what matched and why it matters.
    pub summary: String,
    /// The server the connections went to, only when a DNS answer to the same source
    /// confirmed the name; one a client merely claims stays out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// The incident it was grouped into, once cases has seen it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<uuid::Uuid>,
}

/// Incident lifecycle. `Closed` carries how it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    New,
    Triage,
    Active,
    Contained,
    ClosedTruePositive,
    ClosedFalsePositive,
    ClosedBenign,
}

impl IncidentStatus {
    pub fn is_closed(&self) -> bool {
        matches!(
            self,
            IncidentStatus::ClosedTruePositive
                | IncidentStatus::ClosedFalsePositive
                | IncidentStatus::ClosedBenign
        )
    }
}

/// A case: alerts that tell one story, worked by an analyst.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: uuid::Uuid,
    /// Human id such as `INC-0042`.
    pub number: u64,
    pub title: String,
    pub status: IncidentStatus,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub opened: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated: OffsetDateTime,
    /// When the response is due by the severity's SLA.
    #[serde(with = "time::serde::rfc3339")]
    pub due: OffsetDateTime,
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub closed: Option<OffsetDateTime>,
    pub alert_ids: Vec<uuid::Uuid>,
    pub entities: Vec<Entity>,
    pub techniques: Vec<Technique>,
    pub tags: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid input: {0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_reads_fixed_and_extracted_fields_by_one_name() {
        let mut e = Event::new("syslog", "web1", "Failed password for bob");
        e.user = Some("bob".into());
        e.fields.insert("http.status".into(), "404".into());
        assert_eq!(e.get("user").as_deref(), Some("bob"));
        assert_eq!(e.get("http.status").as_deref(), Some("404"));
        assert_eq!(e.get("host").as_deref(), Some("web1"));
        assert_eq!(e.get("nope"), None);
    }

    #[test]
    fn entities_are_deduplicated_and_cover_every_kind_present() {
        let mut e = Event::new("syslog", "web1", "x");
        e.src_ip = Some("10.0.0.5".into());
        e.dst_ip = Some("10.0.0.5".into());
        e.fields.insert("dns.query".into(), "evil.example".into());
        let ents = e.entities();
        assert_eq!(ents.len(), 3);
        assert!(ents.contains(&Entity::new(EntityKind::Domain, "evil.example")));
    }

    #[test]
    fn domain_aliases_reach_the_same_incident_once() {
        let mut event = Event::new("sensor", "", "");
        for field in entity::DOMAIN_FIELDS {
            event.fields.insert((*field).into(), "Example.Test".into());
            assert_eq!(
                event.entities(),
                [Entity::new(EntityKind::Domain, "example.test")]
            );
            event.fields.clear();
        }
        event
            .fields
            .insert("dns.query".into(), "example.test".into());
        event
            .fields
            .insert("dns.question.name".into(), "EXAMPLE.TEST".into());
        assert_eq!(event.entities().len(), 1);
    }

    #[test]
    fn severity_orders_by_urgency_and_maps_syslog() {
        assert!(Severity::Critical > Severity::Low);
        assert_eq!(Severity::from_syslog(3), Severity::High);
        assert_eq!(Severity::from_syslog(7), Severity::Debug);
    }

    #[test]
    fn event_round_trips_through_json() {
        let mut e = Event::new("gelf", "h", "m");
        e.tags.push("ioc:test".into());
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back, e);
    }
}
