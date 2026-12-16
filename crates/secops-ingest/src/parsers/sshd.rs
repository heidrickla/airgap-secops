use super::{Parser, re, set_addr};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct Sshd;

static ACCEPTED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh\d?)?(?::\s*(?P<key>.+))?$",
    )
});
static FAILED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^Failed (?P<method>[\w/-]+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
    )
});
static INVALID: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?"));
static DISCONNECT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?P<what>Disconnected from|Connection closed by|Connection reset by)(?: (?:authenticating|invalid))? ?(?:user (?P<user>\S+) )?(?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)",
    )
});
static RECEIVED: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Received disconnect from (?P<ip>\S+) port (?P<port>\d+)"));
static MAXAUTH: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
    )
});
static PAM: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^pam_unix\(sshd:auth\): authentication failure;.*?rhost=(?P<ip>\S*)\s+(?:user=(?P<user>\S*))?",
    )
});

fn finish(ev: &mut Event) -> bool {
    ev.kind = "sshd".to_owned();
    if ev.process.is_none() {
        ev.process = Some("sshd".to_owned());
    }
    true
}

fn failure(ev: &mut Event, sev: Severity) {
    ev.action = Some("login_failure".to_owned());
    raise(ev, sev);
}

impl Parser for Sshd {
    fn name(&self) -> &'static str {
        "sshd"
    }

    fn matches_program(&self, program: &str) -> bool {
        program == "sshd" || program == "sshd-session"
    }

    fn parse(&self, ev: &mut Event) -> bool {
        // Newer OpenSSH prefixes errors with "error: "; the rest is the same.
        let msg = ev.message.clone();
        let m = msg.strip_prefix("error: ").unwrap_or(&msg);
        if let Some(c) = ACCEPTED.captures(m) {
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields
                .insert("ssh.method".into(), c["method"].to_owned());
            ev.fields.insert("src_port".into(), c["port"].to_owned());
            if let Some(k) = c.name("key") {
                ev.fields.insert("ssh.key".into(), k.as_str().to_owned());
            }
            return finish(ev);
        }
        if let Some(c) = FAILED.captures(m) {
            failure(ev, Severity::Low);
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields
                .insert("ssh.method".into(), c["method"].to_owned());
            ev.fields.insert("src_port".into(), c["port"].to_owned());
            if c.name("invalid").is_some() {
                ev.fields.insert("ssh.invalid_user".into(), "true".into());
            }
            return finish(ev);
        }
        if let Some(c) = INVALID.captures(m) {
            failure(ev, Severity::Low);
            ev.user = Some(c["user"].to_owned()).filter(|u| !u.is_empty());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields.insert("ssh.invalid_user".into(), "true".into());
            if let Some(p) = c.name("port") {
                ev.fields.insert("src_port".into(), p.as_str().to_owned());
            }
            return finish(ev);
        }
        if let Some(c) = MAXAUTH.captures(m) {
            failure(ev, Severity::Medium);
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields.insert("src_port".into(), c["port"].to_owned());
            ev.fields
                .insert("ssh.event".into(), "max_auth_attempts".into());
            return finish(ev);
        }
        if let Some(c) = DISCONNECT.captures(m) {
            ev.user = c.name("user").map(|u| u.as_str().to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields.insert("src_port".into(), c["port"].to_owned());
            ev.fields.insert("ssh.event".into(), "disconnect".into());
            if m.contains("[preauth]") {
                ev.fields.insert("ssh.preauth".into(), "true".into());
            }
            return finish(ev);
        }
        if let Some(c) = RECEIVED.captures(m) {
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields.insert("src_port".into(), c["port"].to_owned());
            ev.fields.insert("ssh.event".into(), "disconnect".into());
            return finish(ev);
        }
        if let Some(c) = PAM.captures(m) {
            failure(ev, Severity::Low);
            ev.user = c
                .name("user")
                .map(|u| u.as_str().to_owned())
                .filter(|u| !u.is_empty());
            set_addr(ev, "src_ip", &c["ip"]);
            return finish(ev);
        }
        false
    }
}
