use super::Parser;
use crate::engines::map_record;
use secops_core::Event;
use serde_json::Value;

/// Suricata eve.json and Zeek JSON lines delivered over syslog or GELF.
pub struct Engine;

impl Parser for Engine {
    fn name(&self) -> &'static str {
        "engine"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(program, "suricata" | "zeek" | "bro")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let text = ev.message.trim();
        if !text.starts_with('{') {
            return false;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(text) else {
            return false;
        };
        // The record's own time beats the syslog header, which falls back when the record has none.
        let Some((mapped, named_host)) = map_record(&obj, ev.time) else {
            return false;
        };
        ev.kind = mapped.kind;
        ev.time = mapped.time;
        ev.severity = mapped.severity;
        ev.message = mapped.message;
        ev.src_ip = mapped.src_ip;
        ev.dst_ip = mapped.dst_ip;
        ev.action = mapped.action;
        if mapped.user.is_some() {
            ev.user = mapped.user;
        }
        if named_host {
            ev.host = mapped.host;
        }
        ev.fields.extend(mapped.fields);
        true
    }
}
