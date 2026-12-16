use super::{Parser, re, set_addr};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct HomeAssistant;

static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"Login attempt or request with invalid authentication from (?P<host>\S+)(?: \((?P<ip>[^)]*)\))?\.?(?: Requested URL: '(?P<url>[^']*)')?(?:\. \((?P<ua>.*)\)\.?)?",
    )
});

impl Parser for HomeAssistant {
    fn name(&self) -> &'static str {
        "homeassistant"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "homeassistant" | "home-assistant" | "hass" | "core"
        )
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        let Some(c) = LOGIN.captures(&msg) else {
            return false;
        };
        ev.kind = "homeassistant".to_owned();
        ev.action = Some("login_failure".to_owned());
        raise(ev, Severity::Medium);
        // The parenthesized form is the resolved address when the first token is a name.
        let ip = c.name("ip").map(|m| m.as_str()).unwrap_or("");
        if ip.parse::<std::net::IpAddr>().is_ok() {
            set_addr(ev, "src_ip", ip);
        } else {
            set_addr(ev, "src_ip", &c["host"]);
        }
        if let Some(u) = c.name("url") {
            ev.fields.insert("http.url".into(), u.as_str().to_owned());
        }
        if let Some(ua) = c.name("ua") {
            ev.fields
                .insert("http.user_agent".into(), ua.as_str().to_owned());
        }
        if ev.process.is_none() {
            ev.process = Some("homeassistant".to_owned());
        }
        true
    }
}
