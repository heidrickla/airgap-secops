//! Helpers shared by parsers, the pipeline and the JSON mappers.

use secops_core::{Event, Severity};
use serde_json::Value;
use std::collections::BTreeMap;

/// Parses a severity from a name (`high`, `warning`, `err`) or a syslog digit.
pub fn parse_severity(s: &str) -> Option<Severity> {
    let s = s.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u8>() {
        return Some(Severity::from_syslog(n));
    }
    Some(match s.as_str() {
        "debug" | "trace" | "verbose" => Severity::Debug,
        "info" | "informational" | "notice" => Severity::Info,
        "low" => Severity::Low,
        "warn" | "warning" | "medium" => Severity::Medium,
        "err" | "error" | "high" => Severity::High,
        "crit" | "critical" | "alert" | "emerg" | "emergency" | "fatal" => Severity::Critical,
        _ => return None,
    })
}

/// Raises the severity, never lowers it, so a parser's finding survives a calm syslog level.
pub fn raise(ev: &mut Event, to: Severity) {
    if to > ev.severity {
        ev.severity = to;
    }
}

/// Sets a field by name: fixed fields by their slot, `tags` appends, the rest go to `fields`.
pub fn set_field(ev: &mut Event, name: &str, value: &str) {
    let v = value.to_owned();
    match name {
        "kind" => ev.kind = v,
        "host" => ev.host = v,
        "source" => ev.source = v,
        "message" => ev.message = v,
        "severity" => {
            if let Some(s) = parse_severity(value) {
                ev.severity = s;
            }
        }
        "user" => ev.user = Some(v),
        "src_ip" => ev.src_ip = Some(v),
        "dst_ip" => ev.dst_ip = Some(v),
        "process" => ev.process = Some(v),
        "action" => ev.action = Some(v),
        "tags" => {
            if !ev.tags.contains(&v) {
                ev.tags.push(v);
            }
        }
        _ => {
            ev.fields.insert(name.to_owned(), v);
        }
    }
}

/// Removes and returns a field. Fixed fields that cannot be empty are copied, not cleared.
pub fn take_field(ev: &mut Event, name: &str) -> Option<String> {
    match name {
        "user" => ev.user.take(),
        "src_ip" => ev.src_ip.take(),
        "dst_ip" => ev.dst_ip.take(),
        "process" => ev.process.take(),
        "action" => ev.action.take(),
        "tags" => None,
        "id" | "time" | "_time" | "kind" | "host" | "source" | "message" | "_raw" | "severity" => {
            ev.get(name)
        }
        other => ev.fields.remove(other),
    }
}

/// Text form of a JSON scalar; objects and arrays become compact JSON.
pub fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Flattens nested objects into dotted keys, capped so a hostile document stays small.
pub fn flatten_into(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>, depth: usize) {
    const MAX_FIELDS: usize = 512;
    if out.len() >= MAX_FIELDS {
        return;
    }
    match v {
        Value::Object(map) if depth < 4 => {
            for (k, child) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_into(&key, child, out, depth + 1);
            }
        }
        Value::Null => {}
        other => {
            out.insert(prefix.to_owned(), value_text(other));
        }
    }
}

/// Converts seconds (fractional), milliseconds or an RFC 3339 string to a time.
pub fn parse_time(v: &Value) -> Option<time::OffsetDateTime> {
    use time::OffsetDateTime;
    match v {
        Value::String(s) => {
            let s = s.trim();
            if let Ok(t) = OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            {
                return Some(t);
            }
            s.parse::<f64>().ok().and_then(num_to_time)
        }
        Value::Number(n) => n.as_f64().and_then(num_to_time),
        _ => None,
    }
}

fn num_to_time(n: f64) -> Option<time::OffsetDateTime> {
    if !n.is_finite() || n < 0.0 {
        return None;
    }
    // Values this large are milliseconds since the epoch, not seconds.
    let secs = if n > 1.0e11 { n / 1000.0 } else { n };
    let nanos = (secs * 1.0e9) as i128;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}
