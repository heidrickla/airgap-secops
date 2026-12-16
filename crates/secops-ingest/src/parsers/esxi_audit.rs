//! ESXi lines the `esxi` parser leaves alone: SSH sessions as hostd reports them
//! (`SSH session was opened for 'root@10.0.0.5'.`), ESXi Shell sessions, and the
//! commands typed in the shell, which ESXi logs one per line as
//! `shell[2101957]: [root]: vim-cmd vmsvc/power.off 12`.

use super::{Parser, re, set_addr};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct EsxiAudit;

static SSH_SESSION: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"SSH (?:session|login) (?:was|has been) opened for '(?P<user>[^@']+)@(?P<ip>[0-9a-fA-F:.]+)'",
    )
});
static SHELL_START: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)Interactive shell session started|ESXi Shell login"));
static SHELL_CMD: LazyLock<Regex> = LazyLock::new(|| re(r"^\[(?P<user>[^\]\s]+)\]: (?P<cmd>.+)$"));

impl Parser for EsxiAudit {
    fn name(&self) -> &'static str {
        "esxi-audit"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "hostd" | "shell" | "esxshell" | "vobd" | "sshd-esxi"
        ) || program.starts_with("hostd")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = SSH_SESSION.captures(&msg) {
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields.insert("esxi.client".into(), "ssh".into());
            ev.fields.insert("esxi.event".into(), "ssh_session".into());
            return done(ev);
        }
        let shell = matches!(
            ev.process
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("shell" | "esxshell")
        );
        if SHELL_START.is_match(&msg) {
            ev.action = Some("shell_session".to_owned());
            ev.fields
                .insert("esxi.event".into(), "shell_session".into());
            raise(ev, Severity::Medium);
            return done(ev);
        }
        if shell && let Some(c) = SHELL_CMD.captures(msg.trim()) {
            ev.action = Some("process_start".to_owned());
            ev.user = Some(c["user"].to_owned());
            ev.fields
                .insert("esxi.command".into(), c["cmd"].trim().to_owned());
            ev.fields
                .insert("esxi.event".into(), "shell_command".into());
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
