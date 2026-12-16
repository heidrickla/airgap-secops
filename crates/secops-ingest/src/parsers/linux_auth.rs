//! Linux PAM and systemd lines the sshd, sudo and systemd parsers leave alone:
//! `pam_faillock` lockouts, `pam_unix` failures and sessions for services other
//! than sshd, sudo and su (console `login`, cockpit, vsftpd), and a unit enabled
//! (`Created symlink /etc/systemd/system/multi-user.target.wants/x.service`).

use super::{Parser, re, set_addr};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct LinuxAuth;

static FAILLOCK: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"pam_faillock\((?P<svc>[\w-]+):\w+\): Consecutive login failures for user (?P<user>\S+) account temporarily locked",
    )
});
static PAM_FAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"pam_unix\((?P<svc>[\w-]+):auth\): authentication failure;.*?\brhost=(?P<rhost>\S*)\s+user=(?P<user>\S*)",
    )
});
static PAM_SESSION: LazyLock<Regex> = LazyLock::new(|| {
    re(r"pam_unix\((?P<svc>[\w-]+):session\): session opened for user (?P<user>[^\s(]+)")
});
static SYMLINK: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"Created symlink '?(?P<link>/(?:etc|run|usr/lib|lib)/systemd/(?:system|user)/[^\s']+\.wants/(?P<unit>[\w@\\:.-]+\.(?:service|socket|path|mount)))'?",
    )
});

/// Services whose PAM lines other parsers own, or that log a session for every
/// cron job or user manager and would only add noise.
const OWNED: [&str; 7] = [
    "sshd",
    "sudo",
    "su",
    "su-l",
    "cron",
    "crond",
    "systemd-user",
];

impl Parser for LinuxAuth {
    fn name(&self) -> &'static str {
        "linux-auth"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "login" | "cockpit-session" | "vsftpd" | "systemctl"
        )
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = FAILLOCK.captures(&msg) {
            ev.kind = "pam".to_owned();
            ev.action = Some("account_locked".to_owned());
            ev.user = Some(c["user"].to_owned());
            ev.fields.insert("pam.service".into(), c["svc"].to_owned());
            ev.fields.insert("pam.module".into(), "pam_faillock".into());
            raise(ev, Severity::Medium);
            return true;
        }
        if let Some(c) = PAM_FAIL.captures(&msg)
            && !OWNED.contains(&&c["svc"])
        {
            ev.kind = "pam".to_owned();
            ev.action = Some("login_failure".to_owned());
            if !c["user"].is_empty() {
                ev.user = Some(c["user"].to_owned());
            }
            if !c["rhost"].is_empty() {
                set_addr(ev, "src_ip", &c["rhost"]);
            }
            ev.fields.insert("pam.service".into(), c["svc"].to_owned());
            ev.fields.insert("pam.module".into(), "pam_unix".into());
            raise(ev, Severity::Low);
            return true;
        }
        if let Some(c) = PAM_SESSION.captures(&msg)
            && !OWNED.contains(&&c["svc"])
        {
            ev.kind = "pam".to_owned();
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            ev.fields.insert("pam.service".into(), c["svc"].to_owned());
            ev.fields.insert("pam.module".into(), "pam_unix".into());
            return true;
        }
        if let Some(c) = SYMLINK.captures(&msg) {
            ev.kind = "systemd".to_owned();
            ev.action = Some("service_enabled".to_owned());
            ev.fields
                .insert("systemd.unit".into(), c["unit"].to_owned());
            ev.fields
                .insert("systemd.link".into(), c["link"].to_owned());
            ev.fields
                .insert("systemd.event".into(), "unit_enabled".into());
            raise(ev, Severity::Low);
            if ev.process.is_none() {
                ev.process = Some("systemctl".to_owned());
            }
            return true;
        }
        false
    }
}
