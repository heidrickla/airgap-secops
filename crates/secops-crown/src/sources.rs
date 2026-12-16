//! The crown-jewel sources and which events belong to each.

use secops_core::Event;

/// One crown-jewel source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceDef {
    /// Stable id, used in config, events (`crown.source`) and the API.
    pub id: &'static str,
    pub label: &'static str,
    /// What it is and why an attacker wants it, for the Sources page.
    pub why: &'static str,
    /// Longest normal gap between two of its events, in seconds.
    pub expected_secs: u64,
    /// Event kinds the parsers give its events.
    pub kinds: &'static [&'static str],
    /// Program names that are its events even when no parser claimed the line.
    pub programs: &'static [&'static str],
    /// The heading in docs/CROWN.md that says how to point it here.
    pub setup: &'static str,
    /// The shipped dashboard for it.
    pub dashboard: &'static str,
}

const ESXI_PROGRAMS: &[&str] = &[
    "hostd",
    "vpxa",
    "vmkernel",
    "vmauthd",
    "shell",
    "esxshell",
    "rhttpproxy",
    "vobd",
    "fdm",
];

/// Every crown-jewel source, in the order the Sources page lists them.
pub const SOURCES: &[SourceDef] = &[
    SourceDef {
        id: "vault-broker",
        label: "Vault broker audit",
        why: "Every credentialed operation in the estate goes through the broker; its audit log says who asked for what.",
        expected_secs: 6 * 3600,
        kinds: &["vault-broker"],
        programs: &["vault-broker", "broker-audit"],
        setup: "vault-broker-audit-log",
        dashboard: "crown-vault",
    },
    SourceDef {
        id: "vaultwarden",
        label: "Vaultwarden",
        why: "The password store behind the broker; a login that is not the broker's is someone reading secrets directly.",
        expected_secs: 6 * 3600,
        kinds: &["vaultwarden"],
        programs: &["vaultwarden"],
        setup: "vaultwarden",
        dashboard: "crown-vault",
    },
    SourceDef {
        id: "forge",
        label: "Forge",
        why: "Holds every repository and the CI that builds and deploys them; keys, tokens and a force push are how code gets changed quietly.",
        expected_secs: 3600,
        kinds: &["forge"],
        programs: &["gitea", "forgejo", "forge-audit"],
        setup: "forge",
        dashboard: "crown-forge",
    },
    SourceDef {
        id: "vcenter",
        label: "vCenter events",
        why: "Controls every VM, including the vault, the SOC and Home Assistant: power, snapshots, consoles and permissions.",
        expected_secs: 3600,
        kinds: &["vcenter"],
        programs: &["vcenter-events", "vpxd"],
        setup: "vcenter-events",
        dashboard: "crown-vsphere",
    },
    SourceDef {
        id: "esxi",
        label: "ESXi hosts",
        why: "The hypervisors under everything; a shell or SSH on them is the ransomware crews' route to every datastore.",
        expected_secs: 1800,
        kinds: &["esxi"],
        programs: ESXI_PROGRAMS,
        setup: "esxi-syslog",
        dashboard: "crown-vsphere",
    },
    SourceDef {
        id: "homeassistant",
        label: "Home Assistant",
        why: "Runs the locks, the alarm and the cameras; a new user, token or integration is a new way into the house.",
        expected_secs: 6 * 3600,
        kinds: &["homeassistant"],
        programs: &["homeassistant", "home-assistant", "hass", "ha-audit"],
        setup: "home-assistant",
        dashboard: "crown-homeassistant",
    },
    SourceDef {
        id: "cloudflare",
        label: "Cloudflare",
        why: "The front door from the internet: Access decides who reaches the tunnel, and DNS decides where names point.",
        expected_secs: 24 * 3600,
        kinds: &["cloudflare"],
        programs: &["cloudflare"],
        setup: "cloudflare",
        dashboard: "crown-cloudflare",
    },
    SourceDef {
        id: "linux",
        label: "Linux hosts",
        why: "sshd, sudo and PAM on every server, plus the agent's view of keys and units; the steps between the doors.",
        expected_secs: 3600,
        kinds: &["sshd", "sudo", "pam", "account", "edr.auth"],
        programs: &["sshd", "sudo"],
        setup: "linux-hosts",
        dashboard: "crown-linux",
    },
];

pub fn find(id: &str) -> Option<&'static SourceDef> {
    SOURCES.iter().find(|s| s.id == id)
}

/// The crown-jewel source an event belongs to: by kind first, then by program.
pub fn source_of(ev: &Event) -> Option<&'static SourceDef> {
    if let Some(s) = SOURCES.iter().find(|s| s.kinds.contains(&ev.kind.as_str())) {
        return Some(s);
    }
    let program = ev.process.as_deref()?.to_ascii_lowercase();
    SOURCES.iter().find(|s| {
        s.programs
            .iter()
            .any(|p| program == *p || (s.id == "esxi" && program.starts_with("hostd")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_events_map_by_kind_then_program() {
        let mut ids: Vec<_> = SOURCES.iter().map(|s| s.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), SOURCES.len());
        let mut ev = Event::new("graylog", "esxi1", "Connection to ...");
        assert!(source_of(&ev).is_none());
        ev.process = Some("Hostd".into());
        assert_eq!(source_of(&ev).unwrap().id, "esxi");
        ev.kind = "forge".into();
        assert_eq!(source_of(&ev).unwrap().id, "forge");
        assert_eq!(find("cloudflare").unwrap().expected_secs, 86400);
    }
}
