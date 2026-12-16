//! The `unifi` playbook connector: `unifi.block_client`,
//! `unifi.unblock_client`, `unifi.quarantine_client`,
//! `unifi.blackhole_address` and `unifi.unblackhole_address` (written as
//! action `block_client` on connector `unifi`; the prefixed names are
//! accepted too).
//!
//! Params (strings may be templates):
//! - `mac`, or `ip` (also `address`): the client
//! - for the blackhole actions, `address` (also `ip`, `target`) or `domain`:
//!   the outside address, network (CIDR) or domain; `wide: true` allows a
//!   network wider than /24 (IPv4) or /48 (IPv6)
//! - `minutes`: how long, default `unifi.default_minutes`
//! - `alert`, `incident`: what it answers; one is required
//! - `reason`: shown with the containment
//! - `run`: `{{run.id}}`, so an approved approval step earlier in the run
//!   stands as the analyst's approval; without one the containment waits on
//!   the Containment page for an analyst
//! - `author`: who asks, default `playbook`
//! - `dry_run`: true checks the client and the protected list and changes nothing
//!
//! The runner's own dry run never calls the connector.

use crate::service::{ContainService, Outcome, Request};
use crate::store::Kind;
use secops_playbook::{Connector, ConnectorBackend, ConnectorCall, Operation};
use serde_json::{Value, json};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

pub const UNIFI_ACTIONS: [&str; 5] = [
    "block_client",
    "unblock_client",
    "quarantine_client",
    "blackhole_address",
    "unblackhole_address",
];

fn text(p: &Value, k: &str) -> Option<String> {
    match p.get(k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn uuid(p: &Value, k: &str) -> Result<Option<Uuid>, String> {
    text(p, k)
        .map(|s| s.parse().map_err(|_| format!("{k} {s:?} is not an {k} id")))
        .transpose()
}

/// What a playbook action asks for.
#[derive(Debug, Clone)]
pub enum Action {
    Contain(Request),
    Release {
        mac: Option<String>,
        ip: Option<String>,
        by: String,
        reason: String,
    },
    /// Lifts the active blackhole of an address, network or domain.
    Unblackhole {
        target: String,
        by: String,
        reason: String,
    },
}

/// Turns a connector action and its params into a request, or says what is wrong.
pub fn parse(action: &str, p: &Value) -> Result<Action, String> {
    let name = action.strip_prefix("unifi.").unwrap_or(action);
    if !UNIFI_ACTIONS.contains(&name) {
        return Err(format!(
            "unifi action {action:?} is not one of {}",
            UNIFI_ACTIONS.join(", ")
        ));
    }
    let by = text(p, "author").unwrap_or_else(|| "playbook".into());
    let reason = text(p, "reason").unwrap_or_default();
    let blackholing = name.ends_with("blackhole_address");
    let target = text(p, "address")
        .or_else(|| text(p, "ip"))
        .or_else(|| text(p, "target"))
        .or_else(|| text(p, "domain"));
    if blackholing && target.is_none() {
        return Err(format!("{name} needs address or domain"));
    }
    if name == "unblackhole_address" {
        return Ok(Action::Unblackhole {
            target: target.unwrap_or_default(),
            by,
            reason,
        });
    }
    let mac = text(p, "mac");
    let ip = text(p, "ip").or_else(|| text(p, "address"));
    if !blackholing && mac.is_none() && ip.is_none() {
        return Err(format!("{name} needs mac or ip"));
    }
    if name == "unblock_client" {
        return Ok(Action::Release {
            mac,
            ip,
            by,
            reason,
        });
    }
    let minutes = text(p, "minutes")
        .map(|m| {
            m.parse::<u32>()
                .map_err(|_| format!("minutes {m:?} is not a whole number"))
        })
        .transpose()?;
    let mut req = Request::new(
        match name {
            "quarantine_client" => Kind::Quarantine,
            "blackhole_address" => Kind::Blackhole,
            _ => Kind::Block,
        },
        &by,
    );
    if blackholing {
        req.target = target;
        req.wide = flag(p, "wide");
    } else {
        req.mac = mac;
        req.ip = ip;
    }
    req.minutes = minutes;
    req.alert_id = uuid(p, "alert")?;
    req.incident_id = uuid(p, "incident")?;
    req.reason = Some(reason);
    req.run_id = text(p, "run");
    req.source = by.clone();
    req.dry_run = flag(p, "dry_run");
    Ok(Action::Contain(req))
}

/// A boolean param, also as the text a template renders ("true").
fn flag(p: &Value, k: &str) -> bool {
    match p.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

pub struct UnifiBackend {
    service: Arc<ContainService>,
}

impl UnifiBackend {
    pub fn new(service: Arc<ContainService>) -> Self {
        UnifiBackend { service }
    }
}

impl ConnectorBackend for UnifiBackend {
    fn call(
        &self,
        _connector: &Connector,
        _secret: Option<&str>,
        call: &ConnectorCall,
    ) -> Result<Value, String> {
        if call.operation != Operation::Action {
            return Err("the unifi connector only runs actions".into());
        }
        let now = OffsetDateTime::now_utc();
        match parse(call.action.as_deref().unwrap_or(""), &call.body)? {
            Action::Contain(req) => match self.service.request(req, now) {
                Ok(Outcome::Applied(r)) => Ok(json!({"state": "active", "containment": r})),
                Ok(Outcome::Pending(r)) => Ok(json!({
                    "state": "pending",
                    "containment": r,
                    "note": "no approval step of this run was approved, so it waits for an analyst on the Containment page",
                })),
                Ok(Outcome::DryRun(v)) => Ok(v),
                Err(e) => Err(e.to_string()),
            },
            Action::Release {
                mac,
                ip,
                by,
                reason,
            } => {
                if flag(&call.body, "dry_run") {
                    return Ok(json!({"dry_run": true, "would_release": {"mac": mac, "ip": ip}}));
                }
                self.service
                    .release_client(mac.as_deref(), ip.as_deref(), &by, &reason, now)
                    .map(|r| json!({"state": r.state, "containment": r}))
                    .map_err(|e| e.to_string())
            }
            Action::Unblackhole { target, by, reason } => {
                if flag(&call.body, "dry_run") {
                    return Ok(json!({"dry_run": true, "would_release": {"target": target}}));
                }
                self.service
                    .release_blackhole(&target, &by, &reason, now)
                    .map(|r| json!({"state": r.state, "containment": r}))
                    .map_err(|e| e.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_parse_with_or_without_the_prefix() {
        let inc = Uuid::now_v7();
        let p = json!({"ip": "10.0.20.50", "minutes": 60, "incident": inc.to_string(),
                       "run": "r1", "author": "playbook:x", "reason": "beacon"});
        let Action::Contain(r) = parse("unifi.block_client", &p).unwrap() else {
            panic!("contain")
        };
        assert_eq!(r.action, Kind::Block);
        assert_eq!(r.minutes, Some(60));
        assert_eq!(r.incident_id, Some(inc));
        assert_eq!(r.run_id.as_deref(), Some("r1"));
        assert_eq!(r.by, "playbook:x");
        assert!(r.approved_by.is_none(), "a playbook never approves itself");
        let Action::Contain(r) =
            parse("quarantine_client", &json!({"mac": "aa:bb:cc:00:00:01"})).unwrap()
        else {
            panic!("contain")
        };
        assert_eq!(r.action, Kind::Quarantine);
        assert!(matches!(
            parse("unblock_client", &json!({"address": "10.0.0.1"})).unwrap(),
            Action::Release { .. }
        ));
    }

    #[test]
    fn blackhole_actions_take_an_address_or_domain() {
        let inc = Uuid::now_v7();
        let p = json!({"address": "203.0.113.0/23", "wide": "true", "incident": inc.to_string(),
                       "dry_run": true, "minutes": "120"});
        let Action::Contain(r) = parse("unifi.blackhole_address", &p).unwrap() else {
            panic!("contain")
        };
        assert_eq!(r.action, Kind::Blackhole);
        assert_eq!(r.target.as_deref(), Some("203.0.113.0/23"));
        assert!(r.wide && r.dry_run);
        assert!(r.mac.is_none() && r.ip.is_none());
        assert_eq!(r.minutes, Some(120));
        let Action::Contain(r) =
            parse("blackhole_address", &json!({"domain": "bad.example"})).unwrap()
        else {
            panic!("contain")
        };
        assert_eq!(r.target.as_deref(), Some("bad.example"));
        assert!(!r.wide);
        assert!(matches!(
            parse("unblackhole_address", &json!({"domain": "bad.example"})).unwrap(),
            Action::Unblackhole { target, .. } if target == "bad.example"
        ));
        assert!(
            parse("blackhole_address", &json!({"mac": "aa:bb:cc:00:00:01"}))
                .unwrap_err()
                .contains("needs address or domain")
        );
    }

    #[test]
    fn bad_params_are_sentences() {
        assert!(
            parse("wipe_client", &json!({"mac": "x"}))
                .unwrap_err()
                .contains("not one of")
        );
        assert!(
            parse("block_client", &json!({}))
                .unwrap_err()
                .contains("needs mac or ip")
        );
        assert!(
            parse("block_client", &json!({"ip": "1.2.3.4", "minutes": "soon"}))
                .unwrap_err()
                .contains("minutes")
        );
        assert!(
            parse(
                "block_client",
                &json!({"ip": "1.2.3.4", "incident": "nope"})
            )
            .unwrap_err()
            .contains("incident")
        );
        // An empty rendered template means the value is absent.
        let Action::Contain(r) =
            parse("block_client", &json!({"ip": "1.2.3.4", "alert": ""})).unwrap()
        else {
            panic!()
        };
        assert!(r.alert_id.is_none());
    }
}
