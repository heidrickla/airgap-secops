use super::{Parser, re};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct Systemd;

const UNIT: &str =
    r"[\w@\\:.-]+\.(?:service|socket|timer|mount|scope|slice|target|path|device|swap)";

static STARTED: LazyLock<Regex> = LazyLock::new(|| re(r"^Started (?P<desc>.+?)\.?$"));
static SESSION_OF: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Session (?P<id>\w+) of [Uu]ser (?P<user>\S+?)\.?$"));
static UNIT_AT_START: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"^(?P<unit>{UNIT})\b")));
static STOPPED: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?P<what>Stopping|Stopped) (?P<desc>.+?)\.?$"));
static FAILED_RESULT: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"^(?P<unit>{UNIT}): Failed with result '(?P<result>[^']+)'"
    ))
});
static FAILED_START: LazyLock<Regex> = LazyLock::new(|| re(r"^Failed to start (?P<desc>.+?)\.?$"));
static EXITED: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"^(?P<unit>{UNIT}): Main process exited, code=(?P<code>\w+), status=(?P<status>\S+)"
    ))
});
static LISTENING: LazyLock<Regex> = LazyLock::new(|| re(r"^Listening on (?P<desc>.+?)\.?$"));
static NEW_SESSION: LazyLock<Regex> =
    LazyLock::new(|| re(r"^New session (?P<id>\w+) of user (?P<user>\S+?)\.?$"));
static REMOVED_SESSION: LazyLock<Regex> = LazyLock::new(|| re(r"^Removed session (?P<id>\w+)\.?$"));

impl Parser for Systemd {
    fn name(&self) -> &'static str {
        "systemd"
    }

    fn matches_program(&self, program: &str) -> bool {
        program.starts_with("systemd") || program == "journald"
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = NEW_SESSION.captures(&msg) {
            ev.action = Some("login_success".to_owned());
            ev.user = Some(c["user"].to_owned());
            ev.fields
                .insert("systemd.session".into(), c["id"].to_owned());
            return done(ev, "systemd-logind");
        }
        if let Some(c) = REMOVED_SESSION.captures(&msg) {
            ev.fields
                .insert("systemd.session".into(), c["id"].to_owned());
            ev.fields
                .insert("systemd.event".into(), "session_removed".into());
            return done(ev, "systemd-logind");
        }
        if let Some(c) = LISTENING.captures(&msg) {
            // A socket unit is up. The system manager (pid 1) starting one is
            // a new service; every login's user manager announces the same
            // per-user sockets (GnuPG agent, D-Bus, PipeWire) again.
            let desc = &c["desc"];
            if let Some(u) = UNIT_AT_START.captures(desc) {
                ev.fields
                    .insert("systemd.unit".into(), u["unit"].to_owned());
            }
            ev.fields
                .insert("systemd.description".into(), desc.to_owned());
            ev.fields.insert("systemd.event".into(), "listening".into());
            if let Some(m) = manager(ev) {
                ev.fields.insert("systemd.manager".into(), m.into());
            }
            return done(ev, "systemd");
        }
        if let Some(c) = STARTED.captures(&msg) {
            let desc = &c["desc"];
            ev.action = Some("process_start".to_owned());
            if let Some(s) = SESSION_OF.captures(desc) {
                ev.user = Some(s["user"].to_owned());
                ev.fields
                    .insert("systemd.session".into(), s["id"].to_owned());
            } else if let Some(u) = UNIT_AT_START.captures(desc) {
                ev.fields
                    .insert("systemd.unit".into(), u["unit"].to_owned());
            }
            ev.fields
                .insert("systemd.description".into(), desc.to_owned());
            ev.fields.insert("systemd.event".into(), "started".into());
            return done(ev, "systemd");
        }
        if let Some(c) = STOPPED.captures(&msg) {
            let desc = &c["desc"];
            if let Some(u) = UNIT_AT_START.captures(desc) {
                ev.fields
                    .insert("systemd.unit".into(), u["unit"].to_owned());
            }
            ev.fields
                .insert("systemd.description".into(), desc.to_owned());
            ev.fields
                .insert("systemd.event".into(), c["what"].to_ascii_lowercase());
            return done(ev, "systemd");
        }
        if let Some(c) = FAILED_RESULT.captures(&msg) {
            ev.fields
                .insert("systemd.unit".into(), c["unit"].to_owned());
            ev.fields
                .insert("systemd.result".into(), c["result"].to_owned());
            ev.fields.insert("systemd.event".into(), "failed".into());
            raise(ev, Severity::Medium);
            return done(ev, "systemd");
        }
        if let Some(c) = EXITED.captures(&msg) {
            ev.fields
                .insert("systemd.unit".into(), c["unit"].to_owned());
            ev.fields
                .insert("systemd.exit_code".into(), c["code"].to_owned());
            ev.fields
                .insert("systemd.exit_status".into(), c["status"].to_owned());
            ev.fields.insert("systemd.event".into(), "exited".into());
            return done(ev, "systemd");
        }
        if let Some(c) = FAILED_START.captures(&msg) {
            ev.fields
                .insert("systemd.description".into(), c["desc"].to_owned());
            ev.fields.insert("systemd.event".into(), "failed".into());
            raise(ev, Severity::Medium);
            return done(ev, "systemd");
        }
        // Journald records forwarded through GELF carry the unit as a field.
        if let Some(unit) = ev.fields.get("SYSTEMD_UNIT").cloned() {
            ev.fields.insert("systemd.unit".into(), unit);
            ev.kind = "journald".to_owned();
            return true;
        }
        false
    }
}

/// Which systemd instance logged the record: `system` (pid 1) or `user` (a
/// login's `systemd --user`), from the pid syslog carried or the journal's
/// own fields. None when the record does not say.
fn manager(ev: &Event) -> Option<&'static str> {
    let f = |k: &str| ev.fields.get(k).map(String::as_str);
    if f("SYSTEMD_USER_UNIT")
        .or(f("USER_UNIT"))
        .is_some_and(|u| !u.is_empty())
    {
        return Some("user");
    }
    if let Some(unit) = f("SYSTEMD_UNIT") {
        if unit == "init.scope" {
            return Some("system");
        }
        if unit.starts_with("user@") {
            return Some("user");
        }
    }
    let pid = ["process.pid", "PID", "pid", "process_id"]
        .into_iter()
        .find_map(|k| f(k)?.trim().parse::<u32>().ok());
    if let Some(pid) = pid {
        return Some(if pid == 1 { "system" } else { "user" });
    }
    match f("UID").and_then(|u| u.trim().parse::<u32>().ok()) {
        Some(0) => None,
        Some(_) => Some("user"),
        None => None,
    }
}

fn done(ev: &mut Event, program: &str) -> bool {
    ev.kind = "systemd".to_owned();
    if ev.process.is_none() {
        ev.process = Some(program.to_owned());
    }
    true
}
