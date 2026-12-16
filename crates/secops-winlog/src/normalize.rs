//! Windows events onto the platform's event contract (docs/DESIGN-XDR.md,
//! "Event contract"). Sysmon and Security events that have a Linux
//! counterpart become the same kinds and actions with the same fields; the
//! rest keep their own kinds. The original stays under `winlog.*`.

use std::net::IpAddr;

use secops_core::{Event, Severity};

use crate::channel as ch;
use crate::{RAW_KIND, SYSMON_PRESENT, WinEvent, audit_entity_id, from_fields, guid_entity_id};

/// Normalizes an event that carries a Windows event in its fields (the
/// agent's `edr.winlog`, or a flattened Winlogbeat or NXLog record). Returns
/// false, leaving it untouched, when it carries none.
pub fn normalize(ev: &mut Event) -> bool {
    let Some(we) = from_fields(ev) else {
        return false;
    };
    let nxlog_flat = !ev.fields.contains_key("winlog.channel");
    if nxlog_flat {
        // The record's keys move under winlog.*; drop the flat copies.
        let keys: Vec<String> = ev
            .fields
            .keys()
            .filter(|k| {
                we.data.contains_key(k.as_str())
                    || matches!(
                        k.as_str(),
                        "EventTime"
                            | "EventTimeUTC"
                            | "EventReceivedTime"
                            | "Hostname"
                            | "Keywords"
                            | "EventType"
                            | "SeverityValue"
                            | "Severity"
                            | "EventID"
                            | "SourceName"
                            | "ProviderGuid"
                            | "Version"
                            | "Task"
                            | "OpcodeValue"
                            | "Opcode"
                            | "RecordNumber"
                            | "ExecutionProcessID"
                            | "ExecutionThreadID"
                            | "Channel"
                            | "Category"
                            | "Message"
                            | "UserID"
                            | "AccountName"
                            | "AccountType"
                            | "Domain"
                    )
            })
            .cloned()
            .collect();
        for k in keys {
            ev.fields.remove(&k);
        }
    }
    apply(&we, ev);
    true
}

fn set(ev: &mut Event, k: &str, v: Option<&str>) {
    if let Some(v) = v.map(str::trim).filter(|v| !v.is_empty() && *v != "-") {
        ev.fields.insert(k.to_owned(), v.to_owned());
    }
}

fn set_s(ev: &mut Event, k: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        ev.fields.insert(k.to_owned(), v);
    }
}

/// The last part of a Windows or Unix path.
pub fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// A pid as Windows writes it: decimal (Sysmon) or `0x1a2c` (Security).
fn pid(s: Option<&str>) -> Option<u32> {
    let s = s?.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn ip(s: Option<&str>) -> Option<IpAddr> {
    let s = s?.trim();
    let s = s.strip_prefix("::ffff:").unwrap_or(s);
    s.parse().ok()
}

/// `DOMAIN\name` into its parts.
fn split_user(u: &str) -> (Option<&str>, &str) {
    match u.split_once('\\') {
        Some((d, n)) => (Some(d), n),
        None => (None, u),
    }
}

/// Sets `user` and `user.*` from a qualified `DOMAIN\name`.
fn user_qualified(ev: &mut Event, qualified: Option<&str>) {
    let Some(q) = qualified.filter(|q| !q.is_empty() && *q != "-") else {
        return;
    };
    let (domain, name) = split_user(q);
    ev.user = Some(name.to_owned());
    set(ev, "user.name", Some(name));
    set(ev, "user.domain", domain);
    set_s(ev, "user.qualified", q);
}

/// Sets `user` and `user.*` from separate name, domain and SID.
fn user_parts(ev: &mut Event, name: Option<&str>, domain: Option<&str>, sid: Option<&str>) {
    let Some(name) = name.filter(|n| !n.is_empty() && *n != "-") else {
        set(ev, "user.id", sid);
        return;
    };
    ev.user = Some(name.to_owned());
    set(ev, "user.name", Some(name));
    set(ev, "user.domain", domain);
    set(ev, "user.id", sid);
    match domain.filter(|d| !d.is_empty() && *d != "-") {
        Some(d) => set_s(ev, "user.qualified", format!("{d}\\{name}")),
        None => set_s(ev, "user.qualified", name),
    }
}

/// Sysmon's `Hashes` (`SHA1=..,MD5=..,SHA256=..,IMPHASH=..`) under `prefix.hash.*`.
fn hashes(ev: &mut Event, prefix: &str, s: Option<&str>) {
    for part in s.unwrap_or_default().split(',') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let v = v.trim().to_ascii_lowercase();
        match k.trim().to_ascii_uppercase().as_str() {
            "SHA256" => set_s(ev, &format!("{prefix}.hash.sha256"), v),
            "SHA1" => set_s(ev, &format!("{prefix}.hash.sha1"), v),
            "MD5" => set_s(ev, &format!("{prefix}.hash.md5"), v),
            "IMPHASH" => set_s(ev, &format!("{prefix}.pe.imphash"), v),
            _ => {}
        }
    }
}

/// A Sysmon process: image, GUID, pid and user under `process.*`, or under
/// `target.process.*` for the target of an access.
fn sysmon_process(ev: &mut Event, we: &WinEvent, prefix: &str, keys: [&[&str]; 4]) {
    let get = |names: &[&str]| names.iter().find_map(|n| we.data(n));
    let [image, guid, pid_k, user] = keys;
    let image = get(image);
    if let Some(img) = image {
        set_s(ev, &format!("{prefix}.executable"), img);
        set_s(ev, &format!("{prefix}.name"), basename(img));
        if prefix == "process" {
            ev.process = Some(basename(img).to_owned());
        }
    }
    if let Some(id) = get(guid).and_then(guid_entity_id) {
        set_s(ev, &format!("{prefix}.entity_id"), id);
    }
    if let Some(p) = pid(get(pid_k)) {
        set_s(ev, &format!("{prefix}.pid"), p.to_string());
    }
    if prefix == "process" {
        user_qualified(ev, get(user));
    } else if let Some(u) = get(user) {
        set_s(ev, &format!("{prefix}.user.qualified"), u);
    }
}

const IMG: &[&str] = &["Image"];
const GUID: &[&str] = &["ProcessGuid"];
const PID: &[&str] = &["ProcessId"];
const USER: &[&str] = &["User"];

fn kind(ev: &mut Event, kind: &str, action: &str) {
    ev.kind = kind.to_owned();
    ev.action = Some(action.to_owned());
}

fn message(ev: &mut Event, we: &WinEvent, summary: String) {
    ev.message = match &we.message {
        Some(m) if !m.trim().is_empty() => format!("{summary}: {}", first_line(m)),
        _ => summary,
    };
}

fn first_line(s: &str) -> &str {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s).trim()
}

/// Applies the normalization for one Windows event to `ev`.
pub fn apply(we: &WinEvent, ev: &mut Event) {
    we.to_fields(ev);
    let code = we.event_id.to_string();
    set_s(ev, "event.code", code);
    set(ev, "event.provider", Some(&we.provider));
    set(ev, "host.name", Some(&we.computer));
    set_s(ev, "host.os.type", "windows");
    if (ev.host.is_empty() || ev.host == "unknown" || ev.host.starts_with('{'))
        && !we.computer.is_empty()
    {
        ev.host = we.computer.clone();
    }
    if ev.source != "agent" {
        // A collector's own id (Winlogbeat's agent.id) is not an agent of this platform.
        if let Some(id) = ev.fields.remove("agent.id") {
            ev.fields.insert("collector.id".into(), id);
        }
    }
    if let Some(t) = we.time {
        ev.time = t;
    }
    let sev = match we.level {
        Some(1) => Severity::High,
        Some(2) => Severity::Medium,
        Some(3) => Severity::Low,
        _ => Severity::Info,
    };
    if sev > ev.severity {
        ev.severity = sev;
    }
    kind(ev, RAW_KIND, "winlog");
    let summary = format!("{} event {}", we.channel, we.event_id);
    message(ev, we, summary);

    let c = we.channel.as_str();
    if we.is(ch::SYSMON) || we.provider.eq_ignore_ascii_case("Microsoft-Windows-Sysmon") {
        sysmon(we, ev);
    } else if we.is(ch::SECURITY) {
        security(we, ev);
    } else if we.is(ch::SYSTEM) {
        system(we, ev);
    } else if we.is(ch::POWERSHELL) {
        powershell(we, ev);
    } else if we.is(ch::POWERSHELL_CLASSIC) {
        powershell_classic(we, ev);
    } else if we.is(ch::DEFENDER) {
        defender(we, ev);
    } else if we.is(ch::TASK_SCHEDULER) {
        task_scheduler(we, ev);
    } else if we.is(ch::WMI) {
        wmi_activity(we, ev);
    } else if we.is(ch::BITS) {
        bits(we, ev);
    } else if we.is(ch::DNS_CLIENT) {
        dns_client(we, ev);
    } else if we.is(ch::CODE_INTEGRITY) {
        code_integrity(we, ev);
    } else if c.starts_with("Microsoft-Windows-TerminalServices-") {
        terminal_services(we, ev);
    } else if c.starts_with("Microsoft-Windows-AppLocker/") {
        applocker(we, ev);
    }
    if ev.user.is_none()
        && let Some(sid) = &we.user_sid
    {
        set(ev, "user.id", Some(sid));
    }
}

// --- Sysmon ------------------------------------------------------------------

fn sysmon(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    match we.event_id {
        1 => {
            kind(ev, "edr.process", "process_start");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "process.command_line", d("CommandLine"));
            set(ev, "process.cwd", d("CurrentDirectory"));
            set(ev, "process.integrity_level", d("IntegrityLevel"));
            set(ev, "process.pe.original_file_name", d("OriginalFileName"));
            set(ev, "process.pe.product", d("Product"));
            set(ev, "process.pe.company", d("Company"));
            set(ev, "process.pe.description", d("Description"));
            set(ev, "process.pe.file_version", d("FileVersion"));
            set(ev, "process.logon_id", d("LogonId"));
            hashes(ev, "process", d("Hashes"));
            if let Some(p) = d("ParentImage") {
                set_s(ev, "process.parent.executable", p);
                set_s(ev, "process.parent.name", basename(p));
            }
            set(ev, "process.parent.command_line", d("ParentCommandLine"));
            set(ev, "process.parent.user", d("ParentUser"));
            if let Some(id) = d("ParentProcessGuid").and_then(guid_entity_id) {
                set_s(ev, "process.parent.entity_id", id);
            }
            if let Some(p) = pid(d("ParentProcessId")) {
                set_s(ev, "process.ppid", p.to_string());
            }
            let start = d("UtcTime").and_then(crate::parse_time).or(we.time);
            if let Some(t) = start {
                set_s(ev, "process.start", crate::rfc3339(t));
            }
            let who = ev.user.clone().unwrap_or_else(|| "unknown user".into());
            let what = d("CommandLine").or(d("Image")).unwrap_or("?").to_owned();
            ev.message = format!("{who} started {what}");
        }
        2 => {
            kind(ev, "edr.file", "file_time_change");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "file.path", d("TargetFilename"));
            set(ev, "file.created", d("CreationUtcTime"));
            set(ev, "file.previous_created", d("PreviousCreationUtcTime"));
        }
        3 => sysmon_network(we, ev),
        5 => {
            kind(ev, "edr.process", "process_end");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            ev.message = format!("{} exited", d("Image").map_or("?", basename));
        }
        6 => {
            kind(ev, "edr.module", "driver_load");
            image(we, ev);
        }
        7 => {
            kind(ev, "edr.module", "image_load");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            image(we, ev);
            set(ev, "file.pe.original_file_name", d("OriginalFileName"));
        }
        8 | 10 => {
            let access = we.event_id == 10;
            kind(
                ev,
                "edr.process",
                if access {
                    "process_access"
                } else {
                    "create_remote_thread"
                },
            );
            sysmon_process(
                ev,
                we,
                "process",
                [
                    &["SourceImage"],
                    &["SourceProcessGuid", "SourceProcessGUID"],
                    &["SourceProcessId"],
                    &["SourceUser"],
                ],
            );
            sysmon_process(
                ev,
                we,
                "target.process",
                [
                    &["TargetImage"],
                    &["TargetProcessGuid", "TargetProcessGUID"],
                    &["TargetProcessId"],
                    &["TargetUser"],
                ],
            );
            set(ev, "process_access.granted_access", d("GrantedAccess"));
            set(ev, "process_access.call_trace", d("CallTrace"));
            set(ev, "thread.start_address", d("StartAddress"));
            set(ev, "thread.start_module", d("StartModule"));
            set(ev, "thread.start_function", d("StartFunction"));
            ev.message = format!(
                "{} {} {}",
                d("SourceImage").map_or("?", basename),
                if access {
                    "opened"
                } else {
                    "started a thread in"
                },
                d("TargetImage").map_or("?", basename)
            );
        }
        9 => {
            kind(ev, "edr.file", "raw_access_read");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "file.path", d("Device"));
        }
        11 => {
            kind(ev, "edr.file", "file_create");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "file.path", d("TargetFilename"));
            set(ev, "file.created", d("CreationUtcTime"));
            ev.message = format!(
                "{} created {}",
                d("Image").map_or("?", basename),
                d("TargetFilename").unwrap_or("?")
            );
        }
        12..=14 => {
            let action = match d("EventType").unwrap_or_default() {
                "CreateKey" => "registry_create",
                "DeleteKey" | "DeleteValue" => "registry_delete",
                "RenameKey" => "registry_rename",
                _ if we.event_id == 13 => "registry_set",
                _ if we.event_id == 14 => "registry_rename",
                _ => "registry_create",
            };
            kind(ev, "edr.registry", action);
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            registry(ev, d("TargetObject"), action != "registry_create");
            set(ev, "registry.data", d("Details"));
            set(ev, "registry.new_path", d("NewName"));
            ev.message = format!(
                "{} {} {}",
                d("Image").map_or("?", basename),
                action.trim_start_matches("registry_"),
                d("TargetObject").unwrap_or("?")
            );
        }
        15 => {
            kind(ev, "edr.file", "file_stream");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "file.path", d("TargetFilename"));
            hashes(ev, "file", d("Hash").or(d("Hashes")));
            set(ev, "file.stream.contents", d("Contents"));
        }
        17 | 18 => {
            let action = if we.event_id == 17 {
                "pipe_create"
            } else {
                "pipe_connect"
            };
            kind(ev, "edr.file", action);
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            if let Some(p) = d("PipeName") {
                set_s(ev, "pipe.name", p);
                let name = p.trim_start_matches('\\');
                set_s(ev, "file.path", format!("\\\\.\\pipe\\{name}"));
            }
        }
        19..=21 => {
            let action = match we.event_id {
                19 => "wmi_filter",
                20 => "wmi_consumer",
                _ => "wmi_binding",
            };
            kind(ev, "edr.wmi", action);
            user_qualified(ev, d("User"));
            set(ev, "wmi.operation", d("Operation"));
            set(ev, "wmi.name", d("Name"));
            set(ev, "wmi.namespace", d("EventNamespace"));
            set(ev, "wmi.query", d("Query"));
            set(ev, "wmi.type", d("Type"));
            set(ev, "wmi.destination", d("Destination"));
            set(ev, "wmi.consumer", d("Consumer"));
            set(ev, "wmi.filter", d("Filter"));
        }
        22 => {
            kind(ev, "edr.dns", "dns_query");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            dns(ev, d("QueryName"), d("QueryStatus"), d("QueryResults"));
        }
        23 | 26 => {
            kind(ev, "edr.file", "file_delete");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "file.path", d("TargetFilename"));
            hashes(ev, "file", d("Hashes"));
            set(ev, "file.archived", d("Archived"));
        }
        24 => {
            kind(ev, "edr.process", "clipboard_change");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            hashes(ev, "clipboard", d("Hashes"));
            set(ev, "clipboard.client", d("ClientInfo"));
        }
        25 => {
            kind(ev, "edr.process", "process_tampering");
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "process.tampering", d("Type"));
        }
        27..=29 => {
            let action = match we.event_id {
                27 => "file_block_executable",
                28 => "file_block_shredding",
                _ => "file_executable_detected",
            };
            kind(ev, "edr.file", action);
            sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
            set(ev, "file.path", d("TargetFilename"));
            hashes(ev, "file", d("Hashes"));
        }
        4 => kind(ev, RAW_KIND, "sysmon_state"),
        16 => kind(ev, RAW_KIND, "sysmon_config_change"),
        255 => kind(ev, RAW_KIND, "sysmon_error"),
        _ => {}
    }
}

fn image(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    if let Some(p) = d("ImageLoaded") {
        set_s(ev, "file.path", p);
        set_s(ev, "module.name", basename(p));
    }
    hashes(ev, "file", d("Hashes"));
    set(ev, "file.code_signature.signed", d("Signed"));
    set(ev, "file.code_signature.subject_name", d("Signature"));
    set(ev, "file.code_signature.status", d("SignatureStatus"));
}

fn registry(ev: &mut Event, path: Option<&str>, has_value: bool) {
    let Some(p) = path else { return };
    set_s(ev, "registry.path", p);
    set_s(
        ev,
        "registry.hive",
        p.split('\\').next().unwrap_or_default(),
    );
    match p.rsplit_once('\\') {
        Some((key, value)) if has_value => {
            set_s(ev, "registry.key", key);
            set_s(ev, "registry.value", value);
        }
        _ => set_s(ev, "registry.key", p),
    }
}

fn dns(ev: &mut Event, name: Option<&str>, status: Option<&str>, results: Option<&str>) {
    set(
        ev,
        "dns.question.name",
        name.map(|n| n.trim_end_matches('.')),
    );
    if let Some(s) = status {
        let code = match s.trim() {
            "0" => "NOERROR".to_owned(),
            "9003" | "123" => "NXDOMAIN".to_owned(),
            "9002" => "SERVFAIL".to_owned(),
            "9005" => "REFUSED".to_owned(),
            other => other.to_owned(),
        };
        set_s(ev, "dns.response_code", code);
    }
    let answers: Vec<String> = results
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| {
            let a = if a.starts_with("type:") {
                a.split_whitespace().last().unwrap_or(a)
            } else {
                a
            };
            a.strip_prefix("::ffff:").unwrap_or(a).to_owned()
        })
        .collect();
    if !answers.is_empty() {
        set_s(ev, "dns.answers", answers.join(","));
    }
    ev.message = format!("DNS query for {}", name.unwrap_or("?"));
}

fn sysmon_network(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    kind(ev, "edr.network", "connection_open");
    sysmon_process(ev, we, "process", [IMG, GUID, PID, USER]);
    let transport = d("Protocol").unwrap_or("tcp").to_ascii_lowercase();
    set_s(ev, "network.transport", transport.clone());
    let outbound = !d("Initiated").is_some_and(|i| i.eq_ignore_ascii_case("false"));
    set_s(
        ev,
        "network.direction",
        if outbound { "outbound" } else { "inbound" },
    );
    // Sysmon's source is the side that opened the connection, as here.
    let (src, dst) = (ip(d("SourceIp")), ip(d("DestinationIp")));
    let (sport, dport) = (
        d("SourcePort").and_then(|p| p.parse::<u16>().ok()),
        d("DestinationPort").and_then(|p| p.parse::<u16>().ok()),
    );
    if let Some(s) = src {
        ev.src_ip = Some(s.to_string());
    }
    if let Some(dd) = dst {
        ev.dst_ip = Some(dd.to_string());
    }
    if let Some(p) = sport {
        set_s(ev, "source.port", p.to_string());
    }
    if let Some(p) = dport {
        set_s(ev, "destination.port", p.to_string());
    }
    set(ev, "source.domain", d("SourceHostname"));
    set(ev, "destination.domain", d("DestinationHostname"));
    set(ev, "destination.port_name", d("DestinationPortName"));
    if let (Some(s), Some(sp), Some(dd), Some(dp), Some(proto)) = (
        src,
        sport,
        dst,
        dport,
        secops_core::proto_number(&transport),
    ) {
        set_s(
            ev,
            "network.community_id",
            secops_core::community_id(proto, s, sp, dd, dp),
        );
    }
    ev.message = format!(
        "{} {transport} {}:{} -> {}:{}",
        d("Image").map_or("unknown process", basename),
        d("SourceIp").unwrap_or("?"),
        d("SourcePort").unwrap_or("?"),
        d("DestinationIp").unwrap_or("?"),
        d("DestinationPort").unwrap_or("?"),
    );
}

// --- Security ----------------------------------------------------------------

/// Logon type numbers and their names.
fn logon_type_name(t: &str) -> Option<&'static str> {
    Some(match t.trim() {
        "0" => "System",
        "2" => "Interactive",
        "3" => "Network",
        "4" => "Batch",
        "5" => "Service",
        "7" => "Unlock",
        "8" => "NetworkCleartext",
        "9" => "NewCredentials",
        "10" => "RemoteInteractive",
        "11" => "CachedInteractive",
        "12" => "CachedRemoteInteractive",
        "13" => "CachedUnlock",
        _ => return None,
    })
}

/// A mandatory label SID as Sysmon names the integrity level.
fn integrity(label: &str) -> Option<&'static str> {
    Some(match label.trim() {
        "S-1-16-0" => "Untrusted",
        "S-1-16-4096" => "Low",
        "S-1-16-8192" => "Medium",
        "S-1-16-8448" => "MediumPlus",
        "S-1-16-12288" => "High",
        "S-1-16-16384" => "System",
        "S-1-16-20480" => "Protected",
        _ => return None,
    })
}

fn subject(we: &WinEvent, ev: &mut Event) {
    user_parts(
        ev,
        we.data("SubjectUserName"),
        we.data("SubjectDomainName"),
        we.data("SubjectUserSid"),
    );
    set(ev, "user.logon_id", we.data("SubjectLogonId"));
}

fn target_user(we: &WinEvent, ev: &mut Event) {
    set(ev, "user.target.name", we.data("TargetUserName"));
    set(ev, "user.target.domain", we.data("TargetDomainName"));
    set(ev, "user.target.id", we.data("TargetSid"));
}

fn logon(we: &WinEvent, ev: &mut Event, action: &str) {
    let d = |k: &str| we.data(k);
    kind(ev, "edr.auth", action);
    user_parts(
        ev,
        d("TargetUserName"),
        d("TargetDomainName"),
        d("TargetUserSid"),
    );
    set(ev, "user.logon_id", d("TargetLogonId"));
    if let Some(a) = ip(d("IpAddress")) {
        ev.src_ip = Some(a.to_string());
    }
    set(ev, "source.port", d("IpPort").filter(|p| *p != "0"));
    set(ev, "source.domain", d("WorkstationName"));
    set(ev, "auth.method", d("AuthenticationPackageName"));
    set(ev, "auth.service", d("LogonProcessName"));
    set(ev, "auth.elevated", d("ElevatedToken"));
    if let Some(t) = d("LogonType") {
        set_s(ev, "auth.logon_type", t);
        set(ev, "auth.logon_type_name", logon_type_name(t));
    }
    set(ev, "auth.status", d("Status"));
    set(ev, "auth.sub_status", d("SubStatus"));
    set(ev, "auth.failure_reason", d("FailureReason"));
    if let Some(p) = d("ProcessName") {
        set_s(ev, "process.executable", p);
        ev.process = Some(basename(p).to_owned());
    }
    let who = ev.user.clone().unwrap_or_else(|| "unknown user".into());
    let from = ev
        .src_ip
        .as_deref()
        .map(|a| format!(" from {a}"))
        .unwrap_or_default();
    let ty = d("LogonType")
        .map(|t| format!(" (type {t} {})", logon_type_name(t).unwrap_or("")))
        .unwrap_or_default();
    ev.message = match action {
        "login_success" => format!("{who} logged on{from}{ty}"),
        "login_failure" => format!("logon failed for {who}{from}{ty}"),
        "logout" => format!("{who} logged off"),
        _ => format!("{who} {action}{from}"),
    };
}

fn security(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    match we.event_id {
        4688 => {
            let duplicate = ev
                .fields
                .get(SYSMON_PRESENT)
                .is_some_and(|v| v == "true" || v == "1");
            kind(
                ev,
                if duplicate { RAW_KIND } else { "edr.process" },
                if duplicate {
                    "process_start_audit"
                } else {
                    "process_start"
                },
            );
            let new_pid = pid(d("NewProcessId"));
            if let Some(img) = d("NewProcessName") {
                set_s(ev, "process.executable", img);
                set_s(ev, "process.name", basename(img));
                ev.process = Some(basename(img).to_owned());
            }
            if let Some(p) = new_pid {
                set_s(ev, "process.pid", p.to_string());
                if let (Some(t), false) = (we.time, we.computer.is_empty()) {
                    set_s(ev, "process.entity_id", audit_entity_id(&we.computer, p, t));
                    set_s(ev, "process.start", crate::rfc3339(t));
                }
            }
            set(ev, "process.command_line", d("CommandLine"));
            if let Some(p) = pid(d("ProcessId")) {
                set_s(ev, "process.ppid", p.to_string());
            }
            if let Some(p) = d("ParentProcessName") {
                set_s(ev, "process.parent.executable", p);
                set_s(ev, "process.parent.name", basename(p));
            }
            set(
                ev,
                "process.integrity_level",
                d("MandatoryLabel").and_then(integrity),
            );
            set(ev, "process.token_elevation", d("TokenElevationType"));
            // The new process runs as the target subject when there is one.
            let target = d("TargetUserName").filter(|n| *n != "-" && !n.is_empty());
            if target.is_some() && d("TargetUserSid") != Some("S-1-0-0") {
                user_parts(ev, target, d("TargetDomainName"), d("TargetUserSid"));
                set(ev, "user.logon_id", d("TargetLogonId"));
            } else {
                subject(we, ev);
            }
            let who = ev.user.clone().unwrap_or_else(|| "unknown user".into());
            let what = d("CommandLine")
                .or(d("NewProcessName"))
                .unwrap_or("?")
                .to_owned();
            ev.message = format!("{who} started {what}");
        }
        4689 => {
            kind(ev, "edr.process", "process_end");
            if let Some(img) = d("ProcessName") {
                set_s(ev, "process.executable", img);
                ev.process = Some(basename(img).to_owned());
            }
            if let Some(p) = pid(d("ProcessId")) {
                set_s(ev, "process.pid", p.to_string());
            }
            if let Some(code) = pid(d("Status")) {
                set_s(ev, "process.exit_code", code.to_string());
            }
            subject(we, ev);
        }
        4624 => logon(we, ev, "login_success"),
        4625 => logon(we, ev, "login_failure"),
        4634 | 4647 => logon(we, ev, "logout"),
        4648 => {
            kind(ev, "edr.auth", "explicit_credentials");
            subject(we, ev);
            set(ev, "auth.target_user", d("TargetUserName"));
            set(ev, "auth.target_domain", d("TargetDomainName"));
            set(ev, "auth.target_server", d("TargetServerName"));
            if let Some(a) = ip(d("IpAddress")) {
                ev.dst_ip = Some(a.to_string());
            }
            if let Some(p) = d("ProcessName") {
                set_s(ev, "process.executable", p);
                ev.process = Some(basename(p).to_owned());
            }
            ev.message = format!(
                "{} used the credentials of {} for {}",
                ev.user.as_deref().unwrap_or("?"),
                d("TargetUserName").unwrap_or("?"),
                d("TargetServerName").unwrap_or("?")
            );
        }
        4672 => {
            kind(ev, "edr.auth", "privileged_logon");
            subject(we, ev);
            set(ev, "auth.privileges", d("PrivilegeList"));
            ev.message = format!(
                "{} logged on with special privileges",
                ev.user.as_deref().unwrap_or("?")
            );
        }
        4768 | 4769 | 4771 | 4776 => {
            let action = match we.event_id {
                4768 => "kerberos_tgt_request",
                4769 => "kerberos_service_ticket",
                4771 => "kerberos_preauth_failure",
                _ => "ntlm_validation",
            };
            kind(ev, "edr.auth", action);
            user_parts(
                ev,
                d("TargetUserName"),
                d("TargetDomainName"),
                d("TargetSid"),
            );
            if let Some(a) = ip(d("IpAddress")) {
                ev.src_ip = Some(a.to_string());
            }
            set(ev, "source.domain", d("Workstation"));
            set(ev, "auth.status", d("Status").or(d("FailureCode")));
            set(ev, "auth.service", d("ServiceName"));
            set(ev, "auth.ticket_encryption", d("TicketEncryptionType"));
        }
        4720 | 4722..=4726 | 4738 | 4740 | 4767 | 4781 => {
            let action = match we.event_id {
                4720 => "account_created",
                4722 => "account_enabled",
                4723 => "password_change",
                4724 => "password_reset",
                4725 => "account_disabled",
                4726 => "account_deleted",
                4738 => "account_changed",
                4740 => "account_locked",
                4767 => "account_unlocked",
                _ => "account_renamed",
            };
            kind(ev, "edr.account", action);
            subject(we, ev);
            target_user(we, ev);
            set(ev, "user.target.new_name", d("NewTargetUserName"));
            ev.message = format!(
                "{} {}: {}",
                ev.user.as_deref().unwrap_or("?"),
                action.replace('_', " "),
                d("TargetUserName").unwrap_or("?")
            );
        }
        4727 | 4728..=4735 | 4737 | 4754..=4758 => {
            let action = match we.event_id {
                4727 | 4731 | 4754 => "group_created",
                4728 | 4732 | 4756 => "group_member_added",
                4729 | 4733 | 4757 => "group_member_removed",
                4730 | 4734 | 4758 => "group_deleted",
                _ => "group_changed",
            };
            kind(ev, "edr.account", action);
            subject(we, ev);
            set(ev, "group.name", d("TargetUserName"));
            set(ev, "group.domain", d("TargetDomainName"));
            set(ev, "group.id", d("TargetSid"));
            let member = d("MemberName").filter(|m| *m != "-");
            set(ev, "user.target.name", member);
            set(ev, "user.target.id", d("MemberSid"));
            ev.message = format!(
                "{} {} {} {}",
                ev.user.as_deref().unwrap_or("?"),
                action.replace('_', " "),
                member.or(d("MemberSid")).unwrap_or(""),
                d("TargetUserName")
                    .map(|g| format!("in {g}"))
                    .unwrap_or_default()
            )
            .trim()
            .to_owned();
        }
        4697 => {
            kind(ev, "edr.service", "service_install");
            subject(we, ev);
            service(
                ev,
                d("ServiceName"),
                d("ServiceFileName"),
                d("ServiceStartType"),
                d("ServiceAccount"),
            );
            set(ev, "service.type", d("ServiceType"));
        }
        4698..=4702 => {
            let action = match we.event_id {
                4698 => "task_create",
                4699 => "task_delete",
                4700 => "task_enable",
                4701 => "task_disable",
                _ => "task_update",
            };
            kind(ev, "edr.task", action);
            subject(we, ev);
            set(ev, "task.name", d("TaskName"));
            let content = d("TaskContent").or(d("TaskContentNew"));
            set(ev, "task.content", content);
            if let Some(c) = content {
                task_actions(ev, c);
            }
            ev.message = format!(
                "{} {} scheduled task {}",
                ev.user.as_deref().unwrap_or("?"),
                action.trim_start_matches("task_"),
                d("TaskName").unwrap_or("?")
            );
        }
        1102 => {
            kind(ev, "edr.audit", "log_cleared");
            subject(we, ev);
            set_s(ev, "audit.log", "Security");
            ev.message = format!(
                "the Security log was cleared by {}",
                ev.user.as_deref().unwrap_or("?")
            );
        }
        1100 => kind(ev, "edr.audit", "audit_service_shutdown"),
        1104 => kind(ev, "edr.audit", "audit_log_full"),
        4719 | 4817 | 4902 | 4904 | 4905 | 4906 | 4907 | 4908 | 4912 => {
            kind(ev, "edr.audit", "audit_policy_change");
            subject(we, ev);
            set(ev, "audit.category", d("CategoryId"));
            set(
                ev,
                "audit.subcategory",
                d("SubcategoryGuid").or(d("SubcategoryId")),
            );
            set(ev, "audit.changes", d("AuditPolicyChanges"));
            ev.message = format!(
                "{} changed the audit policy (event {})",
                ev.user.as_deref().unwrap_or("?"),
                we.event_id
            );
        }
        _ => {}
    }
}

/// The executables a task's XML runs: `task.command` and `task.arguments` of its first `<Exec>`.
fn task_actions(ev: &mut Event, xml: &str) {
    let grab = |tag: &str| {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        Some(xml[start..end].trim().to_owned())
    };
    if let Some(c) = grab("Command") {
        set_s(ev, "task.command", c);
    }
    if let Some(a) = grab("Arguments") {
        set_s(ev, "task.arguments", a);
    }
}

fn service(
    ev: &mut Event,
    name: Option<&str>,
    path: Option<&str>,
    start: Option<&str>,
    account: Option<&str>,
) {
    set(ev, "service.name", name);
    set(ev, "service.executable", path);
    set(ev, "service.start_type", start);
    set(ev, "service.account", account);
    if let Some(p) = path {
        set_s(ev, "process.command_line", p);
    }
    ev.message = format!(
        "service {} installed: {}",
        name.unwrap_or("?"),
        path.unwrap_or("?")
    );
}

// --- System and the other channels ---------------------------------------------

fn system(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    match we.event_id {
        7045 => {
            kind(ev, "edr.service", "service_install");
            service(
                ev,
                d("ServiceName"),
                d("ImagePath"),
                d("StartType"),
                d("AccountName"),
            );
            set(ev, "service.type", d("ServiceType"));
        }
        7040 => {
            kind(ev, "edr.service", "service_start_type_change");
            set(ev, "service.name", d("param1").or(d("param4")));
            set(ev, "service.previous_start_type", d("param2"));
            set(ev, "service.start_type", d("param3"));
        }
        7036 => {
            kind(ev, "edr.service", "service_state");
            set(ev, "service.name", d("param1"));
            set(ev, "service.state", d("param2"));
        }
        104 => {
            kind(ev, "edr.audit", "log_cleared");
            user_parts(
                ev,
                d("SubjectUserName"),
                d("SubjectDomainName"),
                we.user_sid.as_deref(),
            );
            let log = d("Channel").unwrap_or("System").to_owned();
            set_s(ev, "audit.log", log.clone());
            set(ev, "audit.backup_path", d("BackupPath"));
            ev.message = format!(
                "the {log} log was cleared by {}",
                ev.user.as_deref().unwrap_or("?")
            );
        }
        _ => {}
    }
}

fn powershell(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    match we.event_id {
        4104 => {
            kind(ev, "edr.script", "script_block");
            set(ev, "powershell.script_block.text", d("ScriptBlockText"));
            set(ev, "powershell.script_block.id", d("ScriptBlockId"));
            set(ev, "powershell.script_block.part", d("MessageNumber"));
            set(ev, "powershell.script_block.parts", d("MessageTotal"));
            set(ev, "powershell.file.path", d("Path"));
            let text: String = d("ScriptBlockText")
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            ev.message = format!("PowerShell script block: {text}");
        }
        4103 => {
            kind(ev, "edr.script", "module_log");
            set(ev, "powershell.payload", d("Payload"));
            set(ev, "powershell.context_info", d("ContextInfo"));
            for line in d("ContextInfo").unwrap_or_default().lines() {
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                match k.trim() {
                    "Command Name" => set(ev, "powershell.command.name", Some(v)),
                    "Host Application" => set(ev, "process.command_line", Some(v)),
                    "Script Name" => set(ev, "powershell.file.path", Some(v)),
                    "User" => user_qualified(ev, Some(v.trim())),
                    _ => {}
                }
            }
        }
        4105 => kind(ev, "edr.script", "script_start"),
        4106 => kind(ev, "edr.script", "script_stop"),
        _ => {}
    }
}

fn powershell_classic(we: &WinEvent, ev: &mut Event) {
    let action = match we.event_id {
        400 => "engine_start",
        403 => "engine_stop",
        600 => "provider_start",
        800 => "pipeline_execution",
        _ => return,
    };
    kind(ev, "edr.script", action);
    let joined: Vec<&str> = we
        .data
        .iter()
        .filter(|(k, _)| k.starts_with("param") || k.as_str() == "Data")
        .map(|(_, v)| v.as_str())
        .collect();
    let all = joined.join("\n");
    set_s(ev, "powershell.data", all.clone());
    for line in all.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k.trim() {
            "HostApplication" => set(ev, "process.command_line", Some(v)),
            "EngineVersion" => set(ev, "powershell.engine.version", Some(v)),
            "ScriptName" => set(ev, "powershell.file.path", Some(v)),
            "CommandLine" => set(ev, "powershell.command.line", Some(v)),
            "ProviderName" => set(ev, "powershell.provider.name", Some(v)),
            _ => {}
        }
    }
}

fn defender(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    match we.event_id {
        1006 | 1007 | 1008 | 1015 | 1116 | 1117 => {
            kind(ev, "edr.detection", "detection");
            let sev = match d("Severity Name").unwrap_or_default() {
                "Severe" => Severity::Critical,
                "High" => Severity::High,
                "Moderate" => Severity::Medium,
                _ => Severity::Low,
            };
            ev.severity = sev;
            set_s(ev, "detection.name", "defender");
            set_s(ev, "detection.severity", sev.as_str());
            set(ev, "threat.name", d("Threat Name"));
            set(ev, "threat.category", d("Category Name"));
            set(ev, "defender.action", d("Action Name"));
            if let Some(p) = d("Path") {
                let first = p.split(';').next().unwrap_or(p);
                let path = first.split_once('_').map_or(first, |(_, r)| r);
                set_s(ev, "file.path", path);
            }
            if let Some(p) = d("Process Name") {
                set_s(ev, "process.executable", p);
                ev.process = Some(basename(p).to_owned());
            }
            user_qualified(ev, d("Detection User"));
            ev.message = format!(
                "Defender found {} in {}",
                d("Threat Name").unwrap_or("a threat"),
                d("Path").unwrap_or("?")
            );
        }
        5001 | 5010 | 5012 | 5101 => {
            kind(ev, "edr.audit", "defender_disabled");
            ev.message = format!("Defender protection turned off (event {})", we.event_id);
        }
        5007 => {
            kind(ev, "edr.audit", "defender_config_change");
            set(ev, "defender.old_value", d("Old Value"));
            set(ev, "defender.new_value", d("New Value"));
        }
        5013 => kind(ev, "edr.audit", "defender_tamper_blocked"),
        _ => {}
    }
}

fn task_scheduler(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    let action = match we.event_id {
        106 => "task_create",
        140 => "task_update",
        141 => "task_delete",
        200 => "task_action",
        129 => "task_process_start",
        _ => return,
    };
    kind(ev, "edr.task", action);
    set(ev, "task.name", d("TaskName"));
    user_qualified(ev, d("UserContext").or(d("UserName")));
    set(ev, "task.command", d("ActionName").or(d("Path")));
    if let Some(p) = pid(d("ProcessID")) {
        set_s(ev, "process.pid", p.to_string());
    }
}

fn wmi_activity(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    let action = match we.event_id {
        5861 => "wmi_binding",
        5857 => "wmi_provider_load",
        5858 => "wmi_error",
        5860 => "wmi_temporary_subscription",
        _ => return,
    };
    kind(ev, "edr.wmi", action);
    set(ev, "wmi.namespace", d("Namespace").or(d("NamespaceName")));
    set(ev, "wmi.consumer", d("CONSUMER"));
    set(ev, "wmi.query", d("Query").or(d("ESS")));
    set(ev, "wmi.operation", d("Operation"));
    user_qualified(ev, d("User"));
}

fn bits(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    if matches!(we.event_id, 3 | 59 | 60 | 16403) {
        kind(ev, RAW_KIND, "bits_job");
        set(ev, "bits.job", d("jobTitle").or(d("name")));
        set(ev, "url.full", d("url"));
        set(ev, "bits.owner", d("jobOwner"));
        if let Some(u) = d("url")
            && let Some(rest) = u.split_once("://").map(|x| x.1)
        {
            let host = rest.split(['/', ':', '?']).next().unwrap_or_default();
            set_s(ev, "url.domain", host);
        }
    }
}

fn dns_client(we: &WinEvent, ev: &mut Event) {
    if matches!(we.event_id, 3008 | 3020) {
        kind(ev, "edr.dns", "dns_query");
        dns(
            ev,
            we.data("QueryName"),
            we.data("QueryStatus"),
            we.data("QueryResults"),
        );
    }
}

fn code_integrity(we: &WinEvent, ev: &mut Event) {
    set(
        ev,
        "file.path",
        we.data("FileNameBuffer").or(we.data("File Name")),
    );
    if let Some(p) = we.data("ProcessNameBuffer").or(we.data("Process Name")) {
        set_s(ev, "process.executable", p);
        ev.process = Some(basename(p).to_owned());
    }
    if matches!(we.event_id, 3033 | 3034 | 3063 | 3065 | 3066 | 3077 | 3089) {
        kind(ev, RAW_KIND, "code_integrity");
    }
}

fn terminal_services(we: &WinEvent, ev: &mut Event) {
    let d = |k: &str| we.data(k);
    let action = match (we.event_id, we.channel.contains("RemoteConnectionManager")) {
        (1149, true) => "rdp_auth_success",
        (21, false) => "rdp_logon",
        (22, false) => "rdp_shell_start",
        (23, false) => "rdp_logoff",
        (24, false) => "rdp_disconnect",
        (25, false) => "rdp_reconnect",
        _ => return,
    };
    kind(ev, "edr.auth", action);
    if we.event_id == 1149 {
        user_parts(
            ev,
            d("Param1").or(d("param1")),
            d("Param2").or(d("param2")),
            None,
        );
        if let Some(a) = ip(d("Param3").or(d("param3"))) {
            ev.src_ip = Some(a.to_string());
        }
    } else {
        user_qualified(ev, d("User"));
        if let Some(a) = ip(d("Address")) {
            ev.src_ip = Some(a.to_string());
        }
        set(ev, "auth.session_id", d("SessionID"));
    }
    set_s(ev, "auth.service", "rdp");
}

fn applocker(we: &WinEvent, ev: &mut Event) {
    let action = match we.event_id {
        8002 | 8005 | 8020 | 8023 => "applocker_allowed",
        8003 | 8006 | 8021 | 8024 => "applocker_audit",
        8004 | 8007 | 8022 | 8025 => "applocker_blocked",
        _ => return,
    };
    kind(ev, RAW_KIND, action);
    set(
        ev,
        "file.path",
        we.data("FullFilePath").or(we.data("FilePath")),
    );
    set(ev, "file.hash.sha256", we.data("FileHash"));
    set(ev, "applocker.rule", we.data("RuleName"));
    set(ev, "user.id", we.data("TargetUser"));
}
