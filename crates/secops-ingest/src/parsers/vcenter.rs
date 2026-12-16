//! vCenter events: the JSON records the vCenter pull connector (`crate::vcenter`)
//! writes, one per event, with `process = "vcenter-events"`, and the same
//! events as vpxd forwards them over syslog:
//! `Event [4434] [1-1] [2026-12-15T10:00:00.123Z] [vim.event.UserLoginSessionEvent] [info] [VSPHERE.LOCAL\alice] [DC1] [4434] [User VSPHERE.LOCAL\alice@10.0.0.5 logged in as pyvmomi]`.
//!
//! Connector record keys: `type` (the vSphere event class), `key`, `created`,
//! `user`, `ip`, `message`, `vm`, `host`, `datacenter`, `event_type_id` (for
//! `EventEx`), `task` (a `TaskEvent`'s description id), `role`, `principal`, `entity`.

use super::{Parser, re, set_addr};
use crate::fields::{parse_time, raise, value_text};
use regex::Regex;
use secops_core::{Event, Severity};
use serde_json::{Map, Value};
use std::sync::LazyLock;

pub struct Vcenter;

static VPXD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"Event \[(?P<key>\d+)\] \[[^\]]*\] \[(?P<time>[^\]]+)\] \[(?:vim\.event\.)?(?P<type>[\w.]+)\] \[(?P<sev>\w+)\] \[(?P<user>[^\]]*)\] \[(?P<dc>[^\]]*)\] \[[^\]]*\] \[(?P<msg>.*)\]\s*$",
    )
});
static LOGIN_IP: LazyLock<Regex> =
    LazyLock::new(|| re(r"@(?P<ip>[0-9a-fA-F:.]+?)(?: logged| failed|$|\s)"));

/// What an event class (or task, or EventEx id) means here: (vcenter.event, action).
pub fn classify(
    kind: &str,
    task: &str,
    type_id: &str,
    message: &str,
) -> (&'static str, &'static str) {
    let msg = message.to_ascii_lowercase();
    let type_id = type_id.to_ascii_lowercase();
    match kind {
        "UserLoginSessionEvent" => return ("login", "login_success"),
        "BadUsernameSessionEvent" => return ("login_failed", "login_failure"),
        "UserLogoutSessionEvent" | "SessionTerminatedEvent" => return ("logout", "logout"),
        "RoleAddedEvent" | "RoleUpdatedEvent" | "RoleRemovedEvent" => {
            return ("role_change", "config_change");
        }
        "PermissionAddedEvent" | "PermissionUpdatedEvent" | "PermissionRemovedEvent" => {
            return ("permission_change", "config_change");
        }
        "VmPoweredOffEvent"
        | "VmPoweredOnEvent"
        | "VmResettingEvent"
        | "VmSuspendedEvent"
        | "VmGuestShutdownEvent"
        | "VmGuestRebootEvent"
        | "VmGuestStandbyEvent" => {
            return ("vm_power", "vm_power");
        }
        "VmAcquiredMksTicketEvent" | "VmAcquiredTicketEvent" | "VmRemoteConsoleConnectedEvent" => {
            return ("console_open", "console_open");
        }
        "VmRemovedEvent" => return ("vm_removed", "config_change"),
        "UserPasswordChanged"
        | "AccountCreatedEvent"
        | "AccountRemovedEvent"
        | "AccountUpdatedEvent" => return ("account_change", "config_change"),
        _ => {}
    }
    let task = task.to_ascii_lowercase();
    if task.contains("snapshot") {
        return ("vm_snapshot", "vm_snapshot");
    }
    if task.starts_with("virtualmachine.power")
        || task == "virtualmachine.reset"
        || task == "virtualmachine.suspend"
        || task == "virtualmachine.shutdownguest"
        || task == "virtualmachine.rebootguest"
    {
        return ("vm_power", "vm_power");
    }
    if task == "virtualmachine.acquiremksticket" || task == "virtualmachine.acquireticket" {
        return ("console_open", "console_open");
    }
    if task.starts_with("authorizationmanager.") {
        return ("permission_change", "config_change");
    }
    if type_id.contains("ssh.enabled") || msg.contains("ssh access has been enabled") {
        return ("host_ssh_enabled", "config_change");
    }
    if type_id.contains("shell.enabled") || msg.contains("esxi shell for the host has been enabled")
    {
        return ("host_shell_enabled", "config_change");
    }
    if (task == "hostservicesystem.start" || task == "hostservicesystem.updatepolicy")
        && msg.contains("ssh")
    {
        return ("host_ssh_enabled", "config_change");
    }
    if type_id.contains("lockdownmode.disabled")
        || msg.contains("administrator access to the host has been enabled")
    {
        return ("lockdown_disabled", "config_change");
    }
    if type_id.contains("lockdownmode.enabled") {
        return ("lockdown_enabled", "config_change");
    }
    ("other", "")
}

impl Vcenter {
    fn apply(ev: &mut Event, rec: &Map<String, Value>) {
        let text = |k: &str| rec.get(k).map(value_text).filter(|s| !s.is_empty());
        let kind = text("type").unwrap_or_default();
        let kind = kind.rsplit('.').next().unwrap_or("").to_owned();
        let message = text("message").unwrap_or_default();
        ev.kind = "vcenter".to_owned();
        if ev.process.is_none() {
            ev.process = Some("vcenter-events".to_owned());
        }
        if let Some(t) = rec.get("created").and_then(parse_time) {
            ev.time = t;
        }
        if !message.is_empty() {
            ev.message = message.clone();
        }
        ev.fields.insert("vcenter.type".into(), kind.clone());
        for (k, field) in [
            ("key", "vcenter.key"),
            ("vm", "vcenter.vm"),
            ("host", "vcenter.host"),
            ("datacenter", "vcenter.datacenter"),
            ("event_type_id", "vcenter.event_type_id"),
            ("task", "vcenter.task"),
            ("role", "vcenter.role"),
            ("principal", "vcenter.principal"),
            ("entity", "vcenter.entity"),
        ] {
            if let Some(v) = text(k) {
                ev.fields.insert(field.into(), v);
            }
        }
        if let Some(u) = text("user") {
            ev.user = Some(u);
        }
        match text("ip") {
            Some(ip) => set_addr(ev, "src_ip", &ip),
            None => {
                if let Some(c) = LOGIN_IP.captures(&message) {
                    set_addr(ev, "src_ip", &c["ip"]);
                }
            }
        }
        let task = text("task").unwrap_or_default();
        let type_id = text("event_type_id").unwrap_or_default();
        let (event, action) = classify(&kind, &task, &type_id, &message);
        ev.fields.insert("vcenter.event".into(), event.into());
        if !action.is_empty() {
            ev.action = Some(action.to_owned());
        }
        if event == "vm_power" {
            let what = power_word(&kind, &task);
            ev.fields.insert("vcenter.power".into(), what.into());
        }
        if event == "vm_snapshot" {
            let op = task.rsplit('.').next().unwrap_or("").to_owned();
            ev.fields.insert("vcenter.snapshot_op".into(), op);
        }
        match event {
            "login_failed" => raise(ev, Severity::Low),
            "role_change" | "permission_change" | "host_ssh_enabled" | "host_shell_enabled"
            | "lockdown_disabled" => raise(ev, Severity::Medium),
            _ => {}
        }
    }
}

fn power_word(kind: &str, task: &str) -> &'static str {
    let t = task.to_ascii_lowercase();
    match kind {
        "VmPoweredOffEvent" | "VmGuestShutdownEvent" => "off",
        "VmPoweredOnEvent" => "on",
        "VmResettingEvent" | "VmGuestRebootEvent" => "reset",
        "VmSuspendedEvent" | "VmGuestStandbyEvent" => "suspend",
        _ if t.contains("poweroff") || t.contains("shutdown") => "off",
        _ if t.contains("poweron") => "on",
        _ if t.contains("reset") || t.contains("reboot") => "reset",
        _ if t.contains("suspend") => "suspend",
        _ => "other",
    }
}

impl Parser for Vcenter {
    fn name(&self) -> &'static str {
        "vcenter"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(program, "vcenter-events" | "vpxd" | "vpxd-events")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.trim().to_owned();
        if msg.starts_with('{')
            && let Ok(rec) = serde_json::from_str::<Map<String, Value>>(&msg)
            && rec
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.ends_with("Event") || t == "EventEx")
            && rec.contains_key("key")
            && rec.contains_key("created")
        {
            Vcenter::apply(ev, &rec);
            return true;
        }
        let Some(c) = VPXD.captures(&msg) else {
            return false;
        };
        let mut rec = Map::new();
        rec.insert("type".into(), Value::String(c["type"].to_owned()));
        rec.insert("key".into(), Value::String(c["key"].to_owned()));
        rec.insert("created".into(), Value::String(c["time"].to_owned()));
        rec.insert("message".into(), Value::String(c["msg"].to_owned()));
        if !c["user"].is_empty() {
            rec.insert("user".into(), Value::String(c["user"].to_owned()));
        }
        if !c["dc"].is_empty() {
            rec.insert("datacenter".into(), Value::String(c["dc"].to_owned()));
        }
        Vcenter::apply(ev, &rec);
        true
    }
}
