use super::firewall::{looks_like_packet, packet_fields};
use super::{Parser, re, set_addr};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// UniFi gateway firewall rule logs and IDS/IPS alerts (text and CEF forms).
pub struct Unifi;

static RULE: LazyLock<Regex> =
    LazyLock::new(|| re(r"\[(?P<ruleset>[A-Za-z0-9_.\- ]+?)-(?P<rule>\d+)-(?P<verdict>[ADRC])\]"));
static IPS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"IPS Alert (?P<id>\d+): (?P<cat>[^.]+)\. Signature: (?P<sig>.+?)\. From: (?P<src>[^\s,]+?):(?P<sport>\d+),\s+to: (?P<dst>[^\s,]+?):(?P<dport>\d+),\s+protocol: (?P<proto>\w+)",
    )
});
static CEF_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|\s)(?P<k>[A-Za-z][A-Za-z0-9_]*)="));

/// Signature families that mean real attack traffic rather than policy noise.
fn signature_severity(sig: &str) -> Severity {
    let s = sig.to_ascii_uppercase();
    if [
        "EXPLOIT",
        "MALWARE",
        "TROJAN",
        "CNC",
        "C2",
        "SHELLCODE",
        "BACKDOOR",
    ]
    .iter()
    .any(|w| s.contains(w))
    {
        Severity::High
    } else if s.contains("SCAN") || s.contains("POLICY") {
        Severity::Low
    } else {
        Severity::Medium
    }
}

fn ids_alert(ev: &mut Event, sig: &str) {
    ev.kind = "unifi".to_owned();
    ev.action = Some("ids_alert".to_owned());
    ev.fields.insert("ids.signature".into(), sig.to_owned());
    raise(ev, signature_severity(sig));
}

impl Parser for Unifi {
    fn name(&self) -> &'static str {
        "unifi"
    }

    fn matches_program(&self, program: &str) -> bool {
        // Gateway firewall lines arrive as kernel messages, like plain iptables ones.
        program.contains("unifi")
            || program.contains("ubnt")
            || program == "suricata"
            || program == "kernel"
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = IPS.captures(&msg) {
            ids_alert(ev, &c["sig"]);
            ev.fields.insert("ids.category".into(), c["cat"].to_owned());
            ev.fields.insert("ids.id".into(), c["id"].to_owned());
            set_addr(ev, "src_ip", &c["src"]);
            set_addr(ev, "dst_ip", &c["dst"]);
            ev.fields.insert("src_port".into(), c["sport"].to_owned());
            ev.fields.insert("dst_port".into(), c["dport"].to_owned());
            ev.fields
                .insert("network.protocol".into(), c["proto"].to_ascii_lowercase());
            return true;
        }
        if let Some(rest) = msg.find("CEF:0|").map(|i| &msg[i..]) {
            return parse_cef(ev, rest);
        }
        if looks_like_packet(&msg)
            && let Some(c) = RULE.captures(&msg)
        {
            packet_fields(ev, &msg);
            ev.kind = "unifi".to_owned();
            ev.fields
                .insert("unifi.ruleset".into(), c["ruleset"].to_owned());
            ev.fields.insert("unifi.rule".into(), c["rule"].to_owned());
            let verdict = match &c["verdict"] {
                "A" => "accept",
                "D" => "drop",
                "R" => "reject",
                _ => "continue",
            };
            ev.fields.insert("unifi.verdict".into(), verdict.to_owned());
            if matches!(verdict, "drop" | "reject") {
                ev.action = Some("connection_blocked".to_owned());
            }
            return true;
        }
        false
    }
}

/// CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|extension
fn parse_cef(ev: &mut Event, cef: &str) -> bool {
    let parts: Vec<&str> = cef.splitn(8, '|').collect();
    if parts.len() < 8 || !parts[1].eq_ignore_ascii_case("Ubiquiti") {
        return false;
    }
    let ext = parse_extension(parts[7]);
    let name = parts[5];
    ev.kind = "unifi".to_owned();
    ev.fields.insert("unifi.event".into(), name.to_owned());
    ev.fields
        .insert("unifi.signature_id".into(), parts[4].to_owned());
    let sev = match parts[6].parse::<u8>().unwrap_or(0) {
        8..=10 => Severity::High,
        5..=7 => Severity::Medium,
        3 | 4 => Severity::Low,
        _ => Severity::Info,
    };
    raise(ev, sev);
    for (k, v) in &ext {
        match k.as_str() {
            "src" => set_addr(ev, "src_ip", v),
            "dst" => set_addr(ev, "dst_ip", v),
            "spt" => {
                ev.fields.insert("src_port".into(), v.clone());
            }
            "dpt" => {
                ev.fields.insert("dst_port".into(), v.clone());
            }
            "proto" => {
                ev.fields
                    .insert("network.protocol".into(), v.to_ascii_lowercase());
            }
            "suser" | "duser" if ev.user.is_none() => ev.user = Some(v.clone()),
            "UNIFIcategory" | "UNIFIsubCategory" | "msg" => {
                ev.fields.insert(
                    format!(
                        "unifi.{}",
                        k.trim_start_matches("UNIFI").to_ascii_lowercase()
                    ),
                    v.clone(),
                );
            }
            _ => {}
        }
    }
    let category = ext.get("UNIFIcategory").map_or("", String::as_str);
    let lname = name.to_ascii_lowercase();
    if category.contains("Security")
        || category.contains("Threat")
        || lname.contains("intrusion")
        || lname.contains("threat")
        || lname.contains("ips")
    {
        ids_alert(ev, ext.get("msg").map_or(name, String::as_str));
    }
    true
}

/// Extension values run until the next ` key=`, so spaces inside values survive.
fn parse_extension(ext: &str) -> BTreeMap<String, String> {
    let marks: Vec<(usize, usize, String)> = CEF_KEY
        .captures_iter(ext)
        .filter_map(|c| {
            let k = c.name("k")?;
            Some((c.get(0)?.start(), k.end() + 1, k.as_str().to_owned()))
        })
        .collect();
    let mut out = BTreeMap::new();
    for (i, (_, vstart, key)) in marks.iter().enumerate() {
        let end = marks.get(i + 1).map_or(ext.len(), |m| m.0);
        if let Some(v) = ext.get(*vstart..end) {
            out.insert(key.clone(), v.trim().to_owned());
        }
    }
    out
}
