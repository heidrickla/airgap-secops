//! The protected list: what can never be contained, and why. Containment that
//! cut off the gateway, a switch, an access point, this server or the
//! administrator's own device would lock the defenders out, so the service
//! refuses before it calls UniFi and the reason goes back to the UI.

use crate::normalize_mac;
use crate::settings::{Settings, parse_net};
use crate::unifi::{DeviceKind, Snapshot};
use ipnet::IpNet;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    pub mac: Option<String>,
    pub net: Option<String>,
    /// A sentence fragment: "the gateway UDM Pro", "an address in 10.0.0.0/8 (unifi.protected_ips)".
    pub reason: String,
}

/// Matches a device by MAC or address against every entry.
#[derive(Debug, Clone, Default)]
pub struct Protected {
    entries: Vec<(Option<String>, Option<IpNet>, String)>,
}

/// What is being contained.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Target {
    pub mac: Option<String>,
    pub ip: Option<String>,
}

impl Protected {
    pub fn add_mac(&mut self, mac: &str, reason: impl Into<String>) {
        if let Some(m) = normalize_mac(mac) {
            self.entries.push((Some(m), None, reason.into()));
        }
    }

    pub fn add_net(&mut self, net: &str, reason: impl Into<String>) {
        if let Some(n) = parse_net(net) {
            self.entries.push((None, Some(n), reason.into()));
        }
    }

    /// The entries the configuration gives: protected MACs and addresses, the
    /// admin's devices, this server's own addresses and the console's.
    pub fn from_settings(s: &Settings, self_ips: &[IpAddr], controller: Option<IpAddr>) -> Self {
        let mut p = Protected::default();
        for m in &s.protected_macs {
            p.add_mac(m, "on the protected list (unifi.protected_macs)");
        }
        for m in &s.admin_macs {
            p.add_mac(m, "an administrator's own device (unifi.admin_macs)");
        }
        for n in &s.protected_ips {
            p.add_net(
                n,
                format!("an address in {n}, on the protected list (unifi.protected_ips)"),
            );
        }
        for ip in s
            .self_ips
            .iter()
            .filter_map(|i| parse_net(i))
            .map(|n| n.to_string())
            .chain(self_ips.iter().map(|i| i.to_string()))
        {
            p.add_net(&ip, "this airgap-secops server");
        }
        if let Some(c) = controller {
            p.add_net(&c.to_string(), "the UniFi console");
        }
        p
    }

    /// Adds what UniFi itself says must stay up: every adopted device (the
    /// gateway, switches, access points) by MAC and address, and the
    /// gateway's address on each network.
    pub fn with_snapshot(mut self, s: &Snapshot) -> Self {
        for d in &s.devices {
            let what = match &d.name {
                Some(n) => format!("{} ({n})", d.kind.noun()),
                None => d.kind.noun().to_owned(),
            };
            let why = format!("{what}; UniFi infrastructure is never contained");
            self.add_mac(&d.mac, why.clone());
            if let Some(ip) = &d.ip {
                self.add_net(ip, why);
            }
        }
        for n in &s.networks {
            if let Some(g) = &n.gateway {
                self.add_net(
                    g,
                    format!(
                        "{} on {}; UniFi infrastructure is never contained",
                        DeviceKind::Gateway.noun(),
                        n.name
                    ),
                );
            }
        }
        self
    }

    /// Protects the address the request comes from, so an analyst cannot cut
    /// off the device they are working on.
    pub fn with_requester(mut self, ip: Option<&str>) -> Self {
        if let Some(ip) = ip.filter(|i| i.parse::<IpAddr>().is_ok()) {
            self.add_net(ip, "the device this request comes from");
        }
        self
    }

    /// Why the target can never be contained, or none when it may be.
    pub fn check(&self, t: &Target) -> Option<String> {
        let mac = t.mac.as_deref().and_then(normalize_mac);
        if let Some(m) = &mac {
            if !unicast(m) {
                return Some(format!("{m} is not a single device's address"));
            }
            if let Some((_, _, why)) = self.entries.iter().find(|e| e.0.as_ref() == Some(m)) {
                return Some(format!("{m} is protected: it is {why}"));
            }
        }
        let ip: Option<IpAddr> = t.ip.as_deref().and_then(|i| i.parse().ok());
        if let Some(ip) = ip
            && let Some((_, _, why)) = self
                .entries
                .iter()
                .find(|e| e.1.is_some_and(|n| n.contains(&ip)))
        {
            return Some(format!("{ip} is protected: it is {why}"));
        }
        None
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entries
            .iter()
            .map(|(m, n, r)| Entry {
                mac: m.clone(),
                net: n.map(|n| n.to_string()),
                reason: r.clone(),
            })
            .collect()
    }
}

/// A MAC that names one interface: not multicast or broadcast, not all zeros.
fn unicast(mac: &str) -> bool {
    let first = u8::from_str_radix(&mac[..2], 16).unwrap_or(1);
    first & 1 == 0 && mac != "00:00:00:00:00:00"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unifi::{UnifiDevice, UnifiNetwork};

    fn t(mac: &str, ip: &str) -> Target {
        Target {
            mac: (!mac.is_empty()).then(|| mac.into()),
            ip: (!ip.is_empty()).then(|| ip.into()),
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            devices: vec![
                UnifiDevice {
                    mac: "74:ac:b9:00:00:01".into(),
                    ip: Some("10.0.10.1".into()),
                    name: Some("UDM Pro".into()),
                    model: None,
                    kind: DeviceKind::Gateway,
                    wan: vec!["198.51.100.2".into(), "198.51.100.1".into()],
                },
                UnifiDevice {
                    mac: "74:ac:b9:00:00:03".into(),
                    ip: Some("10.0.10.30".into()),
                    name: Some("U6 Pro - Office".into()),
                    model: None,
                    kind: DeviceKind::AccessPoint,
                    wan: Vec::new(),
                },
            ],
            networks: vec![UnifiNetwork {
                id: "n".into(),
                name: "IoT".into(),
                gateway: Some("10.0.20.1".into()),
                subnet: Some("10.0.20.1/24".into()),
            }],
            clients: vec![],
        }
    }

    #[test]
    fn infrastructure_from_unifi_is_protected_with_its_name() {
        let p = Protected::default().with_snapshot(&snapshot());
        let why = p.check(&t("74:AC:B9:00:00:01", "")).unwrap();
        assert!(why.contains("the gateway (UDM Pro)"), "{why}");
        let why = p.check(&t("", "10.0.10.30")).unwrap();
        assert!(why.contains("an access point (U6 Pro - Office)"), "{why}");
        let why = p.check(&t("aa:bb:cc:00:00:09", "10.0.20.1")).unwrap();
        assert!(why.contains("gateway on IoT"), "{why}");
        assert_eq!(p.check(&t("aa:bb:cc:00:00:09", "10.0.20.50")), None);
    }

    #[test]
    fn configured_entries_self_and_requester_are_protected() {
        let s = Settings {
            protected_macs: vec!["aa-bb-cc-00-00-10".into()],
            admin_macs: vec!["aabbcc000011".into()],
            protected_ips: vec!["10.0.10.0/28".into()],
            self_ips: vec!["10.0.10.61".into()],
            ..Settings::default()
        };
        let p = Protected::from_settings(
            &s,
            &["10.0.10.62".parse().unwrap()],
            Some("10.0.30.1".parse().unwrap()),
        )
        .with_requester(Some("10.0.10.20"));
        let why = |mac: &str, ip: &str| p.check(&t(mac, ip)).unwrap_or_default();
        assert!(why("aa:bb:cc:00:00:10", "").contains("unifi.protected_macs"));
        assert!(why("AA:BB:CC:00:00:11", "").contains("administrator's own device"));
        assert!(why("", "10.0.10.9").contains("10.0.10.0/28"));
        assert!(why("", "10.0.10.61").contains("this airgap-secops server"));
        assert!(why("", "10.0.10.62").contains("this airgap-secops server"));
        assert!(why("", "10.0.30.1").contains("UniFi console"));
        assert!(why("", "10.0.10.20").contains("this request comes from"));
        assert_eq!(p.check(&t("aa:bb:cc:00:00:12", "10.0.20.50")), None);
        assert_eq!(p.entries().len(), 7);
    }

    #[test]
    fn broadcast_multicast_and_zero_macs_are_refused() {
        let p = Protected::default();
        for m in [
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "00:00:00:00:00:00",
        ] {
            assert!(p.check(&t(m, "")).unwrap().contains("single device"), "{m}");
        }
    }
}
