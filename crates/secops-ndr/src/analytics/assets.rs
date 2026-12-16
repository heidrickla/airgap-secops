//! The asset inventory: one record per MAC address (or per IP address when
//! no MAC is known), built from DHCP, ARP, connections, TLS and HTTP records.

use serde::{Deserialize, Serialize};

const MAX_IPS: usize = 16;
const MAX_SERVICES: usize = 64;
const MAX_NAMES: usize = 32;
const MAX_JA4: usize = 16;
const MAX_AGENTS: usize = 16;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub ips: Vec<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub os: Option<String>,
    /// Unix seconds.
    pub first_seen: i64,
    pub last_seen: i64,
    pub services: Vec<String>,
    pub server_names: Vec<String>,
    pub ja4: Vec<String>,
    pub user_agents: Vec<String>,
}

fn add(list: &mut Vec<String>, v: &str, max: usize) -> bool {
    if v.is_empty() || list.iter().any(|x| x == v) {
        return false;
    }
    if list.len() >= max {
        list.remove(0);
    }
    list.push(v.to_owned());
    true
}

impl Asset {
    pub fn new(id: &str, mac: Option<&str>, t: i64) -> Self {
        Asset {
            id: id.to_owned(),
            mac: mac.map(str::to_owned),
            vendor: mac.and_then(crate::oui::vendor).map(str::to_owned),
            first_seen: t,
            last_seen: t,
            ..Asset::default()
        }
    }

    /// Records activity; returns whether anything an analyst sees changed.
    pub fn seen(&mut self, t: i64) -> bool {
        if t > self.last_seen {
            self.last_seen = t;
            return true;
        }
        false
    }

    pub fn add_ip(&mut self, ip: &str) -> bool {
        let changed = self.ip.as_deref() != Some(ip);
        self.ip = Some(ip.to_owned());
        add(&mut self.ips, ip, MAX_IPS) || changed
    }

    pub fn set_hostname(&mut self, h: &str) -> bool {
        let h = h.trim();
        if h.is_empty() || self.hostname.as_deref() == Some(h) {
            return false;
        }
        self.hostname = Some(h.chars().take(128).collect());
        true
    }

    pub fn add_service(&mut self, proto: &str, port: u16) -> bool {
        add(&mut self.services, &format!("{proto}/{port}"), MAX_SERVICES)
    }

    pub fn add_server_name(&mut self, n: &str) -> bool {
        add(&mut self.server_names, &n.to_ascii_lowercase(), MAX_NAMES)
    }

    pub fn add_ja4(&mut self, j: &str) -> bool {
        add(&mut self.ja4, j, MAX_JA4)
    }

    pub fn add_user_agent(&mut self, ua: &str) -> bool {
        let ua: String = ua.chars().take(256).collect();
        let changed = add(&mut self.user_agents, &ua, MAX_AGENTS);
        if self.os.is_none()
            && let Some(os) = os_from_user_agent(&ua)
        {
            self.os = Some(os.to_owned());
            return true;
        }
        changed
    }

    pub fn set_vendor_class(&mut self, vc: &str) -> bool {
        match os_from_vendor_class(vc) {
            Some(os) if self.os.as_deref() != Some(os) => {
                self.os = Some(os.to_owned());
                true
            }
            _ => false,
        }
    }
}

/// An OS guess from a DHCP vendor class identifier (option 60).
pub fn os_from_vendor_class(vc: &str) -> Option<&'static str> {
    let v = vc.to_ascii_lowercase();
    Some(if v.starts_with("msft") {
        "Windows"
    } else if v.starts_with("android-dhcp") {
        "Android"
    } else if v.starts_with("dhcpcd") {
        "Linux"
    } else if v.starts_with("udhcp") {
        "Linux (embedded)"
    } else if v.contains("darwin") || v.contains("apple") {
        "Apple"
    } else if v.contains("cisco") {
        "Cisco"
    } else {
        return None;
    })
}

/// An OS guess from an HTTP User-Agent.
pub fn os_from_user_agent(ua: &str) -> Option<&'static str> {
    // Order matters: Android UAs mention Linux, iOS UAs mention Mac OS X.
    let rules: [(&str, &'static str); 8] = [
        ("Windows NT", "Windows"),
        ("Android", "Android"),
        ("iPhone OS", "iOS"),
        ("iPad", "iPadOS"),
        ("CrOS", "ChromeOS"),
        ("Mac OS X", "macOS"),
        ("Darwin", "Apple"),
        ("Linux", "Linux"),
    ];
    rules
        .iter()
        .find(|(k, _)| ua.contains(k))
        .map(|(_, os)| *os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_hints() {
        assert_eq!(os_from_vendor_class("MSFT 5.0"), Some("Windows"));
        assert_eq!(os_from_vendor_class("android-dhcp-14"), Some("Android"));
        assert_eq!(
            os_from_vendor_class("udhcp 1.36.1"),
            Some("Linux (embedded)")
        );
        assert_eq!(os_from_vendor_class("something"), None);
        assert_eq!(
            os_from_user_agent("Mozilla/5.0 (Linux; Android 14; Pixel 8)"),
            Some("Android")
        );
        assert_eq!(
            os_from_user_agent("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"),
            Some("iOS")
        );
        assert_eq!(os_from_user_agent("curl/8.5.0"), None);
    }

    #[test]
    fn lists_are_bounded_and_deduplicated() {
        let mut a = Asset::new("aa", Some("b8:27:eb:00:00:01"), 1);
        assert_eq!(a.vendor.as_deref(), Some("Raspberry Pi"));
        for i in 0..100 {
            a.add_ip(&format!("10.0.0.{i}"));
            a.add_service("tcp", i);
        }
        assert_eq!(a.ips.len(), MAX_IPS);
        assert_eq!(a.ip.as_deref(), Some("10.0.0.99"));
        assert!(!a.add_service("tcp", 99));
        assert_eq!(a.services.len(), MAX_SERVICES);
    }
}
