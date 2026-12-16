use super::{Parser, re};
use crate::fields::{parse_severity, set_field};
use regex::Regex;
use secops_core::Event;
use std::sync::LazyLock;

/// Fallback for `key=value key2="quoted value"` lines no other parser claimed.
pub struct KeyValue;

static PAIR: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?:^|[\s,;])(?P<k>[A-Za-z_][\w.\-]*)=(?:"(?P<q>[^"]*)"|(?P<v>[^\s,;"]*))"#)
});

const VOCABULARY: [&str; 8] = [
    "login_success",
    "login_failure",
    "connection_blocked",
    "process_start",
    "privilege_escalation",
    "account_created",
    "config_change",
    "ids_alert",
];

impl Parser for KeyValue {
    fn name(&self) -> &'static str {
        "kv"
    }

    fn matches_program(&self, _program: &str) -> bool {
        false
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        let pairs: Vec<(String, String)> = PAIR
            .captures_iter(&msg)
            .take(128)
            .map(|c| {
                let v = c
                    .name("q")
                    .or_else(|| c.name("v"))
                    .map_or("", |m| m.as_str());
                (c["k"].to_owned(), v.to_owned())
            })
            .collect();
        // One stray "a=b" is not a structured line.
        if pairs.len() < 2 {
            return false;
        }
        ev.kind = "kv".to_owned();
        for (k, v) in pairs {
            if v.is_empty() {
                continue;
            }
            match k.to_ascii_lowercase().as_str() {
                "user" | "username" | "usr" | "acct" | "account" => set_field(ev, "user", &v),
                "src" | "srcip" | "src_ip" | "saddr" | "client" | "client_ip" | "remote_ip" => {
                    set_field(ev, "src_ip", &v)
                }
                "dst" | "dstip" | "dst_ip" | "daddr" | "dest" | "dest_ip" => {
                    set_field(ev, "dst_ip", &v)
                }
                "proc" | "process" | "exe" | "comm" | "program" | "app" => {
                    set_field(ev, "process", &v)
                }
                "action" | "act" | "event" => {
                    if VOCABULARY.contains(&v.as_str()) {
                        ev.action = Some(v);
                    } else {
                        ev.fields.insert("action_raw".into(), v);
                    }
                }
                "severity" | "level" | "loglevel" | "lvl" => {
                    if let Some(s) = parse_severity(&v) {
                        ev.severity = s;
                    }
                }
                _ => {
                    ev.fields.insert(k, v);
                }
            }
        }
        true
    }
}
