//! Parsers that turn a raw message into normalized event fields.
//!
//! Action vocabulary: `login_success`, `login_failure`, `connection_blocked`,
//! `process_start`, `privilege_escalation`, `account_created`, `config_change`,
//! `ids_alert`.

use regex::Regex;
use secops_core::Event;
use std::net::IpAddr;

mod account;
mod cloudflare;
mod engine;
mod esxi;
mod esxi_audit;
mod firewall;
mod forge;
mod hass_audit;
mod homeassistant;
mod kv;
mod linux_auth;
mod sshd;
mod structured;
mod sudo;
mod systemd;
mod unifi;
mod vault;
mod vcenter;
mod winlog;

/// One log format. `parse` must return false, leaving the event untouched,
/// when the message is not in its format.
pub trait Parser: Send + Sync {
    fn name(&self) -> &'static str;
    /// Whether a program name (lowercase) selects this parser ahead of the others.
    fn matches_program(&self, program: &str) -> bool;
    fn parse(&self, ev: &mut Event) -> bool;
}

/// Picks a parser by program name first, then by trying each one's content check.
pub struct ParserRegistry {
    parsers: Vec<Box<dyn Parser>>,
}

impl Default for ParserRegistry {
    /// Every built-in parser. The order matters where formats overlap: records
    /// that are already structured go first so no text parser re-reads them, the
    /// engine JSON parser goes ahead of UniFi (whose program matcher also claims
    /// `suricata`), UniFi firewall lines also look like plain iptables lines, so
    /// UniFi goes before them, and the key=value fallback goes last.
    fn default() -> Self {
        ParserRegistry {
            parsers: vec![
                Box::new(structured::Structured),
                Box::new(winlog::Winlog),
                Box::new(engine::Engine),
                // Crown-jewel sources (docs/CROWN.md): each claims only its own format.
                Box::new(vault::VaultBroker),
                Box::new(vault::Vaultwarden),
                Box::new(forge::Forge),
                Box::new(vcenter::Vcenter),
                Box::new(cloudflare::Cloudflare),
                Box::new(unifi::Unifi),
                Box::new(firewall::Firewall),
                Box::new(sshd::Sshd),
                Box::new(sudo::Sudo),
                Box::new(account::Account),
                Box::new(linux_auth::LinuxAuth),
                Box::new(esxi::Esxi),
                Box::new(esxi_audit::EsxiAudit),
                Box::new(homeassistant::HomeAssistant),
                Box::new(hass_audit::HassAudit),
                Box::new(systemd::Systemd),
                Box::new(kv::KeyValue),
            ],
        }
    }
}

impl ParserRegistry {
    pub fn empty() -> Self {
        ParserRegistry {
            parsers: Vec::new(),
        }
    }

    /// Adds a parser ahead of the built-in ones, so operators can override a format.
    pub fn register_first(&mut self, p: Box<dyn Parser>) {
        self.parsers.insert(0, p);
    }

    /// Runs the first parser that recognizes the event; returns its name.
    pub fn apply(&self, ev: &mut Event) -> Option<&'static str> {
        let program = ev.process.as_deref().unwrap_or("").to_ascii_lowercase();
        let by_program = self
            .parsers
            .iter()
            .filter(|p| !program.is_empty() && p.matches_program(&program));
        for p in by_program {
            if p.parse(ev) {
                return Some(p.name());
            }
        }
        for p in &self.parsers {
            if p.parse(ev) {
                return Some(p.name());
            }
        }
        None
    }
}

pub(crate) fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in parser pattern is valid")
}

/// Sets an address field when the text is an IP; otherwise keeps it as `<name>_host`.
pub(crate) fn set_addr(ev: &mut Event, field: &str, text: &str) {
    let text = text.trim_matches(|c| c == '[' || c == ']');
    if text.parse::<IpAddr>().is_ok() {
        match field {
            "src_ip" => ev.src_ip = Some(text.to_owned()),
            _ => ev.dst_ip = Some(text.to_owned()),
        }
    } else if !text.is_empty() {
        ev.fields.insert(format!("{field}_host"), text.to_owned());
    }
}

#[cfg(test)]
mod tests;
