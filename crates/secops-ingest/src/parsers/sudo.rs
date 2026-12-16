use super::{Parser, re};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct Sudo;

static LINE: LazyLock<Regex> = LazyLock::new(|| re(r"^(?P<user>[^\s:;]+)\s+:\s+(?P<rest>.*)$"));
static SESSION: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^pam_unix\((?P<svc>sudo|su|su-l):session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? by (?P<user>[^\s(]*)(?:\(uid=\d+\))?",
    )
});
static AUTHFAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^pam_unix\((?P<svc>sudo|su|su-l):auth\): authentication failure;.*?logname=(?P<logname>\S*).* ruser=(?P<ruser>\S*)\s+rhost=\S*\s+user=(?P<target>\S*)",
    )
});

impl Parser for Sudo {
    fn name(&self) -> &'static str {
        "sudo"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(program, "sudo" | "su" | "su-l")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = SESSION.captures(&msg) {
            ev.action = Some("privilege_escalation".to_owned());
            ev.user = Some(c["user"].to_owned()).filter(|u| !u.is_empty());
            ev.fields
                .insert("sudo.target_user".into(), c["target"].to_owned());
            ev.fields.insert("sudo.via".into(), c["svc"].to_owned());
            return done(ev);
        }
        if let Some(c) = AUTHFAIL.captures(&msg) {
            ev.action = Some("login_failure".to_owned());
            let who = Some(&c["ruser"])
                .filter(|s| !s.is_empty())
                .unwrap_or(&c["logname"]);
            ev.user = Some(who.to_owned()).filter(|u| !u.is_empty());
            ev.fields
                .insert("sudo.target_user".into(), c["target"].to_owned());
            ev.fields.insert("outcome".into(), "failure".into());
            raise(ev, Severity::Low);
            return done(ev);
        }
        let Some(c) = LINE.captures(&msg) else {
            return false;
        };
        let rest = &c["rest"];
        // Only the sudo line shape is accepted: it always carries TTY or USER.
        if !(rest.contains("TTY=") || rest.contains("USER=") || rest.contains("COMMAND=")) {
            return false;
        }
        let (head, command) = match rest.find("COMMAND=") {
            Some(i) => (&rest[..i], Some(rest[i + 8..].trim())),
            None => (rest, None),
        };
        for seg in head.split(';') {
            if let Some((k, v)) = seg.trim().split_once('=') {
                let key = match k {
                    "TTY" => "sudo.tty",
                    "PWD" => "sudo.pwd",
                    "USER" => "sudo.target_user",
                    _ => continue,
                };
                ev.fields.insert(key.into(), v.trim().to_owned());
            }
        }
        if let Some(cmd) = command {
            ev.fields.insert("sudo.command".into(), cmd.to_owned());
        }
        ev.user = Some(c["user"].to_owned());
        if head.contains("incorrect password attempt") {
            ev.action = Some("login_failure".to_owned());
            ev.fields.insert("outcome".into(), "failure".into());
            raise(ev, Severity::Medium);
        } else if head.contains("NOT in sudoers")
            || head.contains("command not allowed")
            || head.contains("NOT authorized")
        {
            ev.action = Some("privilege_escalation".to_owned());
            ev.fields.insert("outcome".into(), "failure".into());
            raise(ev, Severity::Medium);
        } else {
            ev.action = Some("privilege_escalation".to_owned());
            ev.fields.insert("outcome".into(), "success".into());
        }
        done(ev)
    }
}

fn done(ev: &mut Event) -> bool {
    ev.kind = "sudo".to_owned();
    if ev.process.is_none() {
        ev.process = Some("sudo".to_owned());
    }
    true
}
