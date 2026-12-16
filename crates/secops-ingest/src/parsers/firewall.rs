use super::{Parser, re, set_addr};
use regex::Regex;
use secops_core::Event;
use std::sync::LazyLock;

/// nftables and iptables log lines (`SRC= DST= PROTO= ...`).
pub struct Firewall;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?P<k>[A-Z]{2,6})=(?P<v>\S*)"));

/// True for a kernel packet-log line.
pub(crate) fn looks_like_packet(msg: &str) -> bool {
    msg.contains("SRC=") && msg.contains("DST=") && msg.contains("PROTO=")
}

/// Fills addresses, ports, protocol and interfaces from the `KEY=value` tokens.
/// Returns the text before the first token, which is the log prefix.
pub(crate) fn packet_fields<'a>(ev: &mut Event, msg: &'a str) -> &'a str {
    let first = TOKEN.find(msg).map_or(msg.len(), |m| m.start());
    for c in TOKEN.captures_iter(msg) {
        let v = &c["v"];
        match &c["k"] {
            "SRC" => set_addr(ev, "src_ip", v),
            "DST" => set_addr(ev, "dst_ip", v),
            "PROTO" => {
                ev.fields
                    .insert("network.protocol".into(), v.to_ascii_lowercase());
            }
            "SPT" => {
                ev.fields.insert("src_port".into(), v.to_owned());
            }
            "DPT" => {
                ev.fields.insert("dst_port".into(), v.to_owned());
            }
            "IN" if !v.is_empty() => {
                ev.fields.insert("iface.in".into(), v.to_owned());
            }
            "OUT" if !v.is_empty() => {
                ev.fields.insert("iface.out".into(), v.to_owned());
            }
            "MAC" if !v.is_empty() => {
                ev.fields.insert("mac".into(), v.to_owned());
            }
            "LEN" => {
                ev.fields.insert("network.bytes".into(), v.to_owned());
            }
            _ => {}
        }
    }
    let flags: Vec<&str> = msg
        .split_whitespace()
        .filter(|w| matches!(*w, "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG"))
        .collect();
    if !flags.is_empty() {
        ev.fields.insert("tcp.flags".into(), flags.join(","));
    }
    msg[..first].trim()
}

impl Parser for Firewall {
    fn name(&self) -> &'static str {
        "firewall"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "kernel" | "kern" | "nft" | "nftables" | "iptables" | "ulogd"
        )
    }

    fn parse(&self, ev: &mut Event) -> bool {
        if !looks_like_packet(&ev.message) {
            return false;
        }
        let msg = ev.message.clone();
        let prefix = packet_fields(ev, &msg);
        let lower = prefix.to_ascii_lowercase();
        // A LOG rule usually sits just before its drop, so unlabeled lines count
        // as blocked; an explicit accept in the prefix says otherwise.
        let passed = lower.contains("accept") || lower.contains("allow");
        if !passed {
            ev.action = Some("connection_blocked".to_owned());
        }
        if !prefix.is_empty() {
            ev.fields
                .insert("firewall.prefix".into(), prefix.to_owned());
        }
        ev.kind = if lower.contains("nft") {
            "nftables"
        } else {
            "iptables"
        }
        .to_owned();
        true
    }
}
