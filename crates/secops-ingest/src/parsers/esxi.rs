use super::{Parser, re, set_addr};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

/// ESXi hostd, vpxa and authentication messages.
pub struct Esxi;

static ACCEPTED: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)Accepted (?P<method>[\w/-]+) for (?:user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
});
static REJECTED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?:Rejected|Failed) (?P<method>[\w/-]+) for (?:user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",
    )
});
static CANNOT_LOGIN: LazyLock<Regex> =
    LazyLock::new(|| re(r"Cannot login (?P<user>[^@\s]+)@(?P<ip>[0-9a-fA-F:.]+)"));
static LOGGED_IN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"User (?P<user>[^@\s]+)@(?P<ip>[0-9a-fA-F:.]+) logged in as (?P<client>.+?)(?:\]|$)")
});
static LOCKDOWN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)lockdown[ _]mode(?:\.| has been | was | is )(?P<state>enabled|disabled|entered|exited)|Administrator access to the host has been (?P<admin>enabled|disabled)",
    )
});
static SERVICE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?P<svc>ESXi Shell|SSH|DCUI|Direct Console User Interface)(?: access)?(?: for the host)? has been (?P<state>enabled|disabled)",
    )
});
static LOCKED: LazyLock<Regex> = LazyLock::new(|| {
    re(r"Remote access for ESXi local user account '(?P<user>[^']+)' has been locked")
});

impl Parser for Esxi {
    fn name(&self) -> &'static str {
        "esxi"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "hostd"
                | "vpxa"
                | "vmkernel"
                | "vmauthd"
                | "shell"
                | "esxshell"
                | "rhttpproxy"
                | "vobd"
                | "fdm"
        ) || program.starts_with("hostd")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = ACCEPTED.captures(&msg) {
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields
                .insert("auth.method".into(), c["method"].to_owned());
            return done(ev);
        }
        if let Some(c) = LOGGED_IN.captures(&msg) {
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields
                .insert("esxi.client".into(), c["client"].to_owned());
            return done(ev);
        }
        if let Some(c) = REJECTED.captures(&msg) {
            ev.action = Some("login_failure".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields
                .insert("auth.method".into(), c["method"].to_owned());
            raise(ev, Severity::Low);
            return done(ev);
        }
        if let Some(c) = CANNOT_LOGIN.captures(&msg) {
            ev.action = Some("login_failure".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            raise(ev, Severity::Low);
            return done(ev);
        }
        if let Some(c) = LOCKED.captures(&msg) {
            ev.action = Some("login_failure".to_owned());
            ev.user = Some(c["user"].to_owned());
            ev.fields
                .insert("esxi.event".into(), "account_locked".into());
            raise(ev, Severity::Medium);
            return done(ev);
        }
        if let Some(c) = LOCKDOWN.captures(&msg) {
            let state = c
                .name("state")
                .or_else(|| c.name("admin"))
                .map_or("", |m| m.as_str())
                .to_ascii_lowercase();
            // "administrator access enabled" means lockdown was lifted.
            let lockdown = match (c.name("admin").is_some(), state.as_str()) {
                (true, "enabled") => "disabled",
                (true, _) => "enabled",
                (false, "entered") => "enabled",
                (false, "exited") => "disabled",
                (false, s) => s,
            };
            ev.action = Some("config_change".to_owned());
            ev.fields
                .insert("esxi.lockdown".into(), lockdown.to_owned());
            raise(ev, Severity::Medium);
            return done(ev);
        }
        if let Some(c) = SERVICE.captures(&msg) {
            ev.action = Some("config_change".to_owned());
            ev.fields
                .insert("esxi.service".into(), c["svc"].to_ascii_lowercase());
            ev.fields
                .insert("esxi.state".into(), c["state"].to_ascii_lowercase());
            raise(ev, Severity::Medium);
            return done(ev);
        }
        false
    }
}

fn done(ev: &mut Event) -> bool {
    ev.kind = "esxi".to_owned();
    if ev.user.as_deref() == Some("root") {
        ev.fields.insert("auth.privileged".into(), "true".into());
    }
    true
}
