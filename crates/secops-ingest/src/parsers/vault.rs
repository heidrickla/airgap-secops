//! The vault VM: the operation broker's audit log and Vaultwarden's own log.
//!
//! The broker appends one JSON line per request event to
//! `/var/log/vault-broker/audit.log`, holding only names and numbers, never a
//! value: `{"cert": 9, "claimed_session": "c-...", "event": "run", "op":
//! "ha.entity.get", "params": ["entity"], "t": "2026-12-15T10:00:00Z", "tier":
//! "read"}`. `event` is `run`, `done` (with `exit`), `refused` (with `code`,
//! the refusal's class) or `late-registration`. Vaultwarden logs logins as
//! `[vaultwarden::api::identity][INFO] User <email> logged in successfully. IP: <ip>`,
//! with `successfully via API key.` for a login by API key.

use super::{Parser, re, set_addr};
use crate::fields::{parse_time, raise, value_text};
use regex::Regex;
use secops_core::{Event, Severity};
use serde_json::{Map, Value};
use std::sync::LazyLock;

/// The broker's audit records.
pub struct VaultBroker;

/// Vaultwarden, the password store behind the broker.
pub struct Vaultwarden;

/// The keys a broker audit record may hold (the broker refuses any other).
const AUDIT_KEYS: [&str; 9] = [
    "t",
    "tier",
    "event",
    "op",
    "params",
    "exit",
    "code",
    "cert",
    "claimed_session",
];

fn audit_record(msg: &str) -> Option<Map<String, Value>> {
    let start = msg.find('{')?;
    let obj: Map<String, Value> = serde_json::from_str(msg[start..].trim_end()).ok()?;
    let event = obj.get("event").and_then(Value::as_str)?;
    let known = obj.keys().all(|k| AUDIT_KEYS.contains(&k.as_str()));
    (known && obj.contains_key("tier") && !event.is_empty()).then_some(obj)
}

impl Parser for VaultBroker {
    fn name(&self) -> &'static str {
        "vault-broker"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(program, "vault-broker" | "broker" | "broker-audit")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let Some(rec) = audit_record(&ev.message) else {
            return false;
        };
        let text = |k: &str| rec.get(k).map(value_text).filter(|s| !s.is_empty());
        let event = text("event").unwrap_or_default();
        let tier = text("tier").unwrap_or_default();
        ev.kind = "vault-broker".to_owned();
        if ev.process.is_none() {
            ev.process = Some("vault-broker".to_owned());
        }
        if let Some(t) = rec.get("t").and_then(parse_time) {
            ev.time = t;
        }
        ev.fields.insert("vault.event".into(), event.clone());
        ev.fields.insert("vault.tier".into(), tier.clone());
        if let Some(op) = text("op") {
            ev.fields.insert("vault.op".into(), op);
        }
        if let Some(Value::Array(p)) = rec.get("params") {
            let names: Vec<String> = p.iter().map(value_text).collect();
            ev.fields.insert("vault.params".into(), names.join(","));
        }
        // A certificate login names its serial and the session it claimed at issue;
        // a plain key names only its tier. Either is "the client" for baselines.
        let cert = text("cert");
        let session = text("claimed_session");
        let client = match &cert {
            Some(serial) => format!("cert:{serial}"),
            None => format!("key:{tier}"),
        };
        if let Some(serial) = cert {
            ev.fields.insert("vault.cert".into(), serial);
        }
        if let Some(s) = &session {
            ev.fields.insert("vault.session".into(), s.clone());
        }
        ev.fields.insert("vault.client".into(), client.clone());
        ev.user = Some(session.unwrap_or(client));
        match event.as_str() {
            "run" => ev.action = Some("operation_start".to_owned()),
            "done" => {
                ev.action = Some("operation_done".to_owned());
                let exit = text("exit").unwrap_or_default();
                if !exit.is_empty() && exit != "0" {
                    ev.fields.insert("vault.failed".into(), "true".into());
                }
                ev.fields.insert("vault.exit".into(), exit);
            }
            "refused" => {
                ev.action = Some("operation_refused".to_owned());
                let code = text("code").unwrap_or_default();
                // A tier or argv refusal is someone reaching past their key.
                let level = if matches!(code.as_str(), "tier" | "argv") {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                raise(ev, level);
                ev.fields.insert("vault.code".into(), code);
            }
            "late-registration" => {
                ev.action = Some("late_registration".to_owned());
                raise(ev, Severity::Medium);
            }
            _ => {}
        }
        ev.message = describe(ev);
        true
    }
}

/// A one-line message for the event list; the record itself is all in fields.
fn describe(ev: &Event) -> String {
    let f = |k: &str| ev.fields.get(k).map(String::as_str).unwrap_or("");
    let who = ev.user.as_deref().unwrap_or("");
    match f("vault.event") {
        "refused" => format!(
            "broker refused {} for {who} on the {} key ({})",
            if f("vault.op").is_empty() {
                "a request"
            } else {
                f("vault.op")
            },
            f("vault.tier"),
            f("vault.code")
        ),
        "done" => format!(
            "broker finished {} for {who}, exit {}",
            f("vault.op"),
            f("vault.exit")
        ),
        "run" => format!(
            "broker ran {} for {who} on the {} key",
            f("vault.op"),
            f("vault.tier")
        ),
        other => format!("broker {other} {} for {who}", f("vault.op")),
    }
}

static VW_OK: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"User (?P<user>\S+) logged in successfully(?P<api> via API key)?\.(?: IP: (?P<ip>[0-9a-fA-F:.]+))?",
    )
});
static VW_BAD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"Username or password is incorrect\. Try again\.(?: IP: (?P<ip>[0-9a-fA-F:.]+?))?\.?(?: Username: (?P<user>\S+?))?\.?$",
    )
});
static VW_ADMIN_BAD: LazyLock<Regex> =
    LazyLock::new(|| re(r"Invalid admin token\.(?: IP: (?P<ip>[0-9a-fA-F:.]+?))?\.?$"));
static VW_MODULE: LazyLock<Regex> = LazyLock::new(|| re(r"\[(?P<m>vaultwarden::[\w:]+)\]"));

impl Parser for Vaultwarden {
    fn name(&self) -> &'static str {
        "vaultwarden"
    }

    fn matches_program(&self, program: &str) -> bool {
        program.starts_with("vaultwarden")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        let module = VW_MODULE.captures(&msg).map(|c| c["m"].to_owned());
        let by_program = ev
            .process
            .as_deref()
            .is_some_and(|p| self.matches_program(&p.to_ascii_lowercase()));
        if module.is_none() && !by_program {
            return false;
        }
        if let Some(c) = VW_OK.captures(&msg) {
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            let method = if c.name("api").is_some() {
                "api_key"
            } else {
                "password"
            };
            ev.fields.insert("vaultwarden.method".into(), method.into());
            if let Some(ip) = c.name("ip") {
                set_addr(ev, "src_ip", ip.as_str());
            }
        } else if let Some(c) = VW_BAD.captures(&msg) {
            ev.action = Some("login_failure".to_owned());
            if let Some(u) = c.name("user") {
                ev.user = Some(u.as_str().to_owned());
            }
            if let Some(ip) = c.name("ip") {
                set_addr(ev, "src_ip", ip.as_str());
            }
            raise(ev, Severity::Medium);
        } else if let Some(c) = VW_ADMIN_BAD.captures(&msg) {
            ev.action = Some("login_failure".to_owned());
            ev.user = Some("admin".to_owned());
            ev.fields.insert("vaultwarden.admin".into(), "true".into());
            if let Some(ip) = c.name("ip") {
                set_addr(ev, "src_ip", ip.as_str());
            }
            raise(ev, Severity::High);
        } else {
            return false;
        }
        ev.kind = "vaultwarden".to_owned();
        if let Some(m) = module {
            ev.fields.insert("vaultwarden.module".into(), m);
        }
        if ev.process.is_none() {
            ev.process = Some("vaultwarden".to_owned());
        }
        true
    }
}
