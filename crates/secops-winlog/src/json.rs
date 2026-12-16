//! Windows events that arrive as JSON from collectors other than the agent:
//! Winlogbeat documents (`winlog.*`, ECS) and NXLog `im_msvistalog` records
//! (`EventID`, `Channel`, `SourceName` and the event data at the top level),
//! whole or already flattened into an event's fields by HTTP, syslog or GELF
//! ingest.

use std::collections::BTreeMap;

use secops_core::Event;
use serde_json::{Map, Value};

use crate::{WinEvent, parse_time};

/// NXLog's own keys; every other top-level key is event data. `AccountName`,
/// `Domain` and `AccountType` are NXLog's too, but events such as 7045 have
/// data items of the same name, so they are kept as data.
const NXLOG_META: &[&str] = &[
    "EventTime",
    "EventTimeUTC",
    "EventReceivedTime",
    "Hostname",
    "Keywords",
    "EventType",
    "SeverityValue",
    "Severity",
    "EventID",
    "SourceName",
    "ProviderGuid",
    "Version",
    "Task",
    "OpcodeValue",
    "Opcode",
    "RecordNumber",
    "ActivityID",
    "RelatedActivityID",
    "ExecutionProcessID",
    "ExecutionThreadID",
    "Channel",
    "Category",
    "Message",
    "SourceModuleName",
    "SourceModuleType",
    "UserID",
    "Level",
    "EventXML",
];

/// Keys the platform's own ingest adds beside NXLog's, never event data.
const INGEST_KEYS: &[&str] = &[
    "facility",
    "full_message",
    "application_name",
    "program",
    "process_name",
    "app",
    "agent.id",
    "syslog.facility",
    "syslog.severity",
];

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn flat(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) => {
            for (k, c) in m {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flat(&key, c, out);
            }
        }
        Value::Null => {}
        other => {
            out.insert(prefix.to_owned(), text(other));
        }
    }
}

/// A Winlogbeat document or an NXLog record as a Windows event; `None` when
/// the object is neither.
pub fn from_json(obj: &Map<String, Value>) -> Option<WinEvent> {
    if let Some(Value::Object(w)) = obj.get("winlog") {
        let mut fields = BTreeMap::new();
        flat("winlog", &Value::Object(w.clone()), &mut fields);
        if let Some(t) = obj.get("@timestamp") {
            fields.insert("@timestamp".into(), text(t));
        }
        if let Some(m) = obj.get("message") {
            fields.insert("message".into(), text(m));
        }
        return winlogbeat(&fields, None);
    }
    if obj.contains_key("EventID")
        && (obj.contains_key("Channel") || obj.contains_key("SourceName"))
    {
        let fields: BTreeMap<String, String> =
            obj.iter().map(|(k, v)| (k.clone(), text(v))).collect();
        return nxlog(&fields);
    }
    None
}

/// [`from_json`] over JSON text, such as a syslog message NXLog wrote with `to_json()`.
pub fn from_json_text(s: &str) -> Option<WinEvent> {
    let s = s.trim();
    if !s.starts_with('{') || s.len() > crate::xml::MAX_XML {
        return None;
    }
    match serde_json::from_str::<Value>(s).ok()? {
        Value::Object(o) => from_json(&o),
        _ => None,
    }
}

/// The Windows event an event's fields carry: the agent's `winlog.*`, a
/// flattened Winlogbeat document, or a flattened NXLog record.
pub fn from_fields(ev: &Event) -> Option<WinEvent> {
    let f = &ev.fields;
    if f.contains_key("winlog.channel") && f.contains_key("winlog.event_id") {
        return winlogbeat(f, Some(ev));
    }
    if f.contains_key("EventID") && (f.contains_key("Channel") || f.contains_key("SourceName")) {
        let mut we = nxlog(f)?;
        if we.message.is_none() && !ev.message.is_empty() && !ev.message.starts_with('{') {
            we.message = Some(ev.message.clone());
        }
        return Some(we);
    }
    None
}

fn get<'a>(f: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| f.get(*k))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

fn winlogbeat(f: &BTreeMap<String, String>, ev: Option<&Event>) -> Option<WinEvent> {
    let mut we = WinEvent {
        channel: get(f, &["winlog.channel"])?.to_owned(),
        event_id: get(f, &["winlog.event_id"])?.trim().parse().ok()?,
        provider: get(f, &["winlog.provider", "winlog.provider_name"])
            .unwrap_or_default()
            .to_owned(),
        computer: get(f, &["winlog.computer", "winlog.computer_name"])
            .unwrap_or_default()
            .to_owned(),
        ..WinEvent::default()
    };
    we.record_id = get(f, &["winlog.record_id"]).and_then(|s| s.parse().ok());
    we.version = get(f, &["winlog.version"]).map(str::to_owned);
    we.level = get(f, &["winlog.level"]).and_then(|s| s.parse().ok());
    we.task = get(f, &["winlog.task"]).map(str::to_owned);
    we.opcode = get(f, &["winlog.opcode"]).map(str::to_owned);
    we.keywords = get(f, &["winlog.keywords"]).map(str::to_owned);
    we.process_id = get(f, &["winlog.process.pid"]).and_then(|s| s.parse().ok());
    we.thread_id = get(f, &["winlog.process.thread.id"]).and_then(|s| s.parse().ok());
    we.user_sid = get(f, &["winlog.user.identifier"]).map(str::to_owned);
    we.time = get(f, &["winlog.time", "@timestamp"])
        .and_then(parse_time)
        .or_else(|| ev.map(|e| e.time));
    for prefix in ["winlog.event_data.", "winlog.user_data."] {
        for (k, v) in f.range(prefix.to_owned()..) {
            let Some(name) = k.strip_prefix(prefix) else {
                break;
            };
            we.data.entry(name.to_owned()).or_insert_with(|| v.clone());
        }
    }
    we.message = match ev {
        Some(e) if !e.message.is_empty() => Some(e.message.clone()),
        _ => get(f, &["message"]).map(str::to_owned),
    };
    Some(we)
}

fn nxlog(f: &BTreeMap<String, String>) -> Option<WinEvent> {
    let mut we = WinEvent {
        event_id: get(f, &["EventID"])?.trim().parse().ok()?,
        channel: get(f, &["Channel"]).unwrap_or_default().to_owned(),
        provider: get(f, &["SourceName"]).unwrap_or_default().to_owned(),
        computer: get(f, &["Hostname"]).unwrap_or_default().to_owned(),
        ..WinEvent::default()
    };
    if we.channel.is_empty() {
        // Classic logs: the source names the log well enough.
        we.channel = we.provider.clone();
    }
    we.record_id = get(f, &["RecordNumber"]).and_then(|s| s.parse().ok());
    we.version = get(f, &["Version"]).map(str::to_owned);
    we.level = get(f, &["Level"]).and_then(|s| s.parse().ok());
    we.task = get(f, &["Task"]).map(str::to_owned);
    we.opcode = get(f, &["OpcodeValue"]).map(str::to_owned);
    we.keywords = get(f, &["Keywords"]).map(str::to_owned);
    we.process_id = get(f, &["ExecutionProcessID"]).and_then(|s| s.parse().ok());
    we.thread_id = get(f, &["ExecutionThreadID"]).and_then(|s| s.parse().ok());
    we.user_sid = get(f, &["UserID"]).map(str::to_owned);
    // NXLog writes local time without a zone; collectors are told to use UTC.
    we.time = get(f, &["EventTimeUTC", "EventTime"]).and_then(parse_time);
    we.message = get(f, &["Message"]).map(str::to_owned);
    for (k, v) in f {
        if !NXLOG_META.contains(&k.as_str()) && !INGEST_KEYS.contains(&k.as_str()) {
            we.data.insert(k.clone(), v.clone());
        }
    }
    Some(we)
}
