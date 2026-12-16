//! Turns the JSON body of `POST /api/ingest` into events.

use crate::IngestError;
use crate::engines::engine_event;
use crate::fields::{flatten_into, parse_severity, parse_time, set_field, value_text};
use secops_core::Event;
use serde_json::{Map, Value};
use time::OffsetDateTime;

/// Most events one request may carry.
pub const MAX_EVENTS_PER_REQUEST: usize = 10_000;

/// Maps a JSON object, or an array of objects, to events with `source = "http"`.
///
/// Known keys fill the matching `Event` field; every other key goes to `fields`
/// (nested objects flatten to dotted keys). A Suricata eve.json record or a Zeek
/// JSON line maps through [`engine_event`] instead. An object without a message gets its
/// compact JSON as the message, so nothing sent is invisible.
pub fn events_from_json(body: &Value, now: OffsetDateTime) -> Result<Vec<Event>, IngestError> {
    match body {
        Value::Object(obj) => Ok(vec![event_from_object(obj, now)]),
        Value::Array(items) => {
            if items.len() > MAX_EVENTS_PER_REQUEST {
                return Err(IngestError::Invalid(format!(
                    "more than {MAX_EVENTS_PER_REQUEST} events in one request"
                )));
            }
            items
                .iter()
                .enumerate()
                .map(|(i, item)| match item {
                    Value::Object(obj) => Ok(event_from_object(obj, now)),
                    _ => Err(IngestError::Invalid(format!("item {i} is not an object"))),
                })
                .collect()
        }
        _ => Err(IngestError::Invalid(
            "body must be a JSON object or an array of objects".into(),
        )),
    }
}

fn event_from_object(obj: &Map<String, Value>, now: OffsetDateTime) -> Event {
    // Suricata and Zeek records map to their own kinds and fields.
    if let Some(ev) = engine_event(obj, now) {
        return ev;
    }
    let host = obj
        .get("host")
        .map(value_text)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let message = obj
        .get("message")
        .or_else(|| obj.get("msg"))
        .map(value_text)
        .unwrap_or_else(|| Value::Object(obj.clone()).to_string());
    let mut ev = Event::new("http", &host, &message);
    ev.received = now;
    ev.time = obj
        .get("time")
        .or_else(|| obj.get("timestamp"))
        .and_then(parse_time)
        .unwrap_or(now);
    let mut extra = std::collections::BTreeMap::new();
    for (k, v) in obj {
        match k.as_str() {
            "host" | "message" | "msg" | "time" | "timestamp" | "source" => {}
            "severity" | "level" => {
                if let Some(s) = parse_severity(&value_text(v)) {
                    ev.severity = s;
                }
            }
            "kind" | "user" | "src_ip" | "dst_ip" | "process" | "action" => {
                let text = value_text(v);
                if !text.is_empty() {
                    set_field(&mut ev, k, &text);
                }
            }
            "tags" => match v {
                Value::Array(items) => {
                    for t in items {
                        set_field(&mut ev, "tags", &value_text(t));
                    }
                }
                other => set_field(&mut ev, "tags", &value_text(other)),
            },
            "fields" if v.is_object() => flatten_into("", v, &mut extra, 0),
            other => flatten_into(other, v, &mut extra, 0),
        }
    }
    ev.fields.extend(extra);
    ev
}
