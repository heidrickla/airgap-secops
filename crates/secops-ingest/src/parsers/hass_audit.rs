//! Home Assistant auth and configuration events beyond failed logins (those are
//! `homeassistant.rs`): IP bans from `homeassistant.components.http.ban`, and
//! `ha-audit` lines from the automation in docs/CROWN.md that reports the
//! `user_added`, `user_removed` and `component_loaded` bus events, plus long-lived
//! token creation when a forwarder reports it:
//! `ha-audit event=user_added user_id=4f2c... name=guest`.

use super::{Parser, re, set_addr};
use crate::fields::{raise, set_field};
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct HassAudit;

static BANNED: LazyLock<Regex> =
    LazyLock::new(|| re(r"Banned IP (?P<ip>[0-9a-fA-F:.]+?) for too many login attempts"));
static AUDIT: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|\s)ha-audit:?\s+(?P<rest>.*)$"));
static PAIR: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?P<k>[a-z_]+)=(?:"(?P<q>[^"]*)"|(?P<v>\S*))"#));

impl Parser for HassAudit {
    fn name(&self) -> &'static str {
        "homeassistant-audit"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "ha-audit" | "homeassistant" | "home-assistant" | "hass" | "core"
        )
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = BANNED.captures(&msg) {
            ev.kind = "homeassistant".to_owned();
            ev.action = Some("ip_banned".to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields.insert("ha.event".into(), "ip_banned".into());
            raise(ev, Severity::High);
            if ev.process.is_none() {
                ev.process = Some("homeassistant".to_owned());
            }
            return true;
        }
        let rest = match AUDIT.captures(&msg) {
            Some(c) => c["rest"].to_owned(),
            None if ev.process.as_deref() == Some("ha-audit") => msg,
            None => return false,
        };
        let mut event = String::new();
        for c in PAIR.captures_iter(&rest).take(32) {
            let v = c
                .name("q")
                .or_else(|| c.name("v"))
                .map_or("", |m| m.as_str());
            match &c["k"] {
                "event" => event = v.to_owned(),
                // The person who acted; the account acted on is ha.target_user.
                "by" | "actor" => ev.user = Some(v.to_owned()),
                "ip" | "src_ip" => set_addr(ev, "src_ip", v),
                "name" | "user" => set_field(ev, "ha.target_user", v),
                "domain" | "integration" | "component" => set_field(ev, "ha.integration", v),
                other => set_field(ev, &format!("ha.{other}"), v),
            }
        }
        // component_loaded fires for every integration at start; only a load
        // after start (the automation sends started=true) is a new integration.
        let at_start = ev.fields.get("ha.started").map(String::as_str) == Some("false");
        let event = match event.as_str() {
            "component_loaded" if at_start => "other",
            "component_loaded" | "integration_added" | "config_entry_added" => "integration_added",
            "user_added" => "user_added",
            "user_removed" => "user_removed",
            "token_created" | "refresh_token_created" | "long_lived_token_created" => {
                "token_created"
            }
            "" => return false,
            _ => "other",
        };
        ev.kind = "homeassistant".to_owned();
        ev.fields.insert("ha.event".into(), event.into());
        ev.action = Some(
            match event {
                "user_added" => "account_created",
                "user_removed" => "account_deleted",
                _ => "config_change",
            }
            .to_owned(),
        );
        if event != "other" {
            raise(ev, Severity::Medium);
        }
        if ev.process.is_none() {
            ev.process = Some("ha-audit".to_owned());
        }
        true
    }
}
