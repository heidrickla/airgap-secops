//! Entities: the users, hosts, addresses and artifacts events are about.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Domain aliases used by the feed matcher, incident entities and history searches.
pub const DOMAIN_FIELDS: &[&str] = &[
    "domain",
    "dns.query",
    "dns.question.name",
    "url.domain",
    "http.host",
    "tls.client.server_name",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntityKind {
    User,
    Host,
    Ip,
    Process,
    Domain,
    Hash,
}

impl EntityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntityKind::User => "user",
            EntityKind::Host => "host",
            EntityKind::Ip => "ip",
            EntityKind::Process => "process",
            EntityKind::Domain => "domain",
            EntityKind::Hash => "hash",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "user" => EntityKind::User,
            "host" => EntityKind::Host,
            "ip" => EntityKind::Ip,
            "process" => EntityKind::Process,
            "domain" => EntityKind::Domain,
            "hash" => EntityKind::Hash,
            _ => return None,
        })
    }
}

/// An entity is its kind plus a normalized value. Users, hosts and domains are
/// compared case-insensitively, so the value is stored lowercase.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Entity {
    pub kind: EntityKind,
    pub value: String,
}

impl Entity {
    pub fn new(kind: EntityKind, value: &str) -> Self {
        let value = value.trim();
        let value = match kind {
            EntityKind::Process => value.to_owned(),
            _ => value.to_ascii_lowercase(),
        };
        Entity { kind, value }
    }

    /// Parses the `kind:value` form used in URLs and rule files.
    pub fn parse(s: &str) -> Option<Self> {
        let (k, v) = s.split_once(':')?;
        Some(Entity::new(EntityKind::parse(k)?, v))
    }
}

impl fmt::Display for Entity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_parse_round_trip() {
        let e = Entity::new(EntityKind::User, "Bob");
        assert_eq!(e.to_string(), "user:bob");
        assert_eq!(Entity::parse("user:bob"), Some(e));
        assert_eq!(
            Entity::parse("ip:10.0.0.1:22").map(|e| e.value),
            Some("10.0.0.1:22".into())
        );
        assert_eq!(Entity::parse("nope"), None);
    }
}
