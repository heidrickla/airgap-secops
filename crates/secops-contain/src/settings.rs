//! The `[unifi]` section of the server's config.toml, and the secret files it
//! names. Containment reaches outside the box, so it is off by default.

use crate::normalize_mac;
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Longest containment anyone may ask for: seven days.
pub const MAX_MINUTES: u32 = 7 * 24 * 60;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Nothing talks to UniFi while this is false.
    pub enabled: bool,
    /// The UniFi OS console (a UDM): `https://10.0.10.1`. The Network
    /// application's classic API is under `/proxy/network/api/s/<site>/`.
    pub url: String,
    pub site: String,
    /// A local API key (UniFi Network, Control Plane, Integrations), sent as
    /// `X-API-KEY`. Either this or `username` with `password_file`.
    pub api_key_file: Option<PathBuf>,
    /// A local UniFi OS user with the Network admin role; signs in through
    /// `/api/auth/login` and keeps the session cookie and CSRF token.
    pub username: Option<String>,
    pub password_file: Option<PathBuf>,
    /// PEM CA that signed the console's certificate.
    pub ca_file: Option<PathBuf>,
    /// SHA-256 of the console's own certificate (DER), hex with or without
    /// colons. With it the certificate is pinned instead of checked against a CA,
    /// which is what a UDM's self-signed certificate needs.
    pub tls_sha256: Option<String>,
    pub timeout_seconds: u64,
    /// The expiry offered first in the UI and used by playbooks that name none.
    pub default_minutes: u32,
    pub max_minutes: u32,
    /// Seconds the client, device and network lists are reused for listings.
    pub cache_seconds: u64,
    /// The `_id` of the UniFi network that quarantined clients are moved to;
    /// quarantine is not offered while it is unset.
    pub quarantine_network_id: Option<String>,
    /// Addresses in the quarantine network handed out as fixed IPs. Empty moves
    /// the client with a VLAN (virtual network) override instead.
    pub quarantine_ips: Vec<String>,
    /// MAC addresses that can never be contained.
    pub protected_macs: Vec<String>,
    /// Addresses or networks (CIDR) that can never be contained.
    pub protected_ips: Vec<String>,
    /// The administrator's own devices (phone, laptop): never contained.
    pub admin_macs: Vec<String>,
    /// This server's own addresses, besides the one it reaches UniFi from,
    /// which is found by itself.
    pub self_ips: Vec<String>,
    /// Outside addresses, networks (CIDR) or host names never blackholed. The
    /// gateway's WAN addresses and their next hops are added from UniFi.
    pub never_blackhole: Vec<String>,
    /// The DNS resolvers the estate uses, besides /etc/resolv.conf's: never blackholed.
    pub resolvers: Vec<String>,
    /// The NTP servers the estate uses (addresses or names): never blackholed.
    pub ntp_servers: Vec<String>,
    /// Cloudflare's published ranges are never blackholed unless this is true:
    /// the estate's tunnels and public DNS run through Cloudflare.
    pub allow_cloudflare: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            url: String::new(),
            site: "default".into(),
            api_key_file: None,
            username: None,
            password_file: None,
            ca_file: None,
            tls_sha256: None,
            timeout_seconds: 10,
            default_minutes: 60,
            max_minutes: MAX_MINUTES,
            cache_seconds: 30,
            quarantine_network_id: None,
            quarantine_ips: Vec::new(),
            protected_macs: Vec::new(),
            protected_ips: Vec::new(),
            admin_macs: Vec::new(),
            self_ips: Vec::new(),
            never_blackhole: Vec::new(),
            resolvers: Vec::new(),
            ntp_servers: Vec::new(),
            allow_cloudflare: false,
        }
    }
}

/// Parses `10.0.0.1` or `10.0.0.0/8` into a network.
pub fn parse_net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// The pin as 32 bytes, from hex with or without colons.
pub fn parse_pin(s: &str) -> Option<[u8; 32]> {
    let clean: String = s.chars().filter(|c| *c != ':' && *c != ' ').collect();
    let bytes = hex::decode(clean).ok()?;
    bytes.try_into().ok()
}

impl Settings {
    /// Checks what start-up relies on; the sentence names the key.
    pub fn validate(&self) -> Result<(), String> {
        let bad = |m: String| Err(format!("unifi.{m}"));
        if !(1..=MAX_MINUTES).contains(&self.max_minutes) {
            return bad(format!("max_minutes must be between 1 and {MAX_MINUTES}"));
        }
        if !(1..=self.max_minutes).contains(&self.default_minutes) {
            return bad("default_minutes must be between 1 and max_minutes".into());
        }
        if !(1..=300).contains(&self.timeout_seconds) {
            return bad("timeout_seconds must be between 1 and 300".into());
        }
        if self.site.is_empty()
            || !self
                .site
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return bad("site must be letters, digits, dashes and underscores".into());
        }
        for (key, list) in [
            ("protected_macs", &self.protected_macs),
            ("admin_macs", &self.admin_macs),
        ] {
            for m in list {
                if normalize_mac(m).is_none() {
                    return bad(format!("{key}: {m:?} is not a MAC address"));
                }
            }
        }
        for (key, list) in [
            ("protected_ips", &self.protected_ips),
            ("self_ips", &self.self_ips),
            ("quarantine_ips", &self.quarantine_ips),
        ] {
            for ip in list {
                if parse_net(ip).is_none() {
                    return bad(format!("{key}: {ip:?} is not an address or network"));
                }
            }
        }
        for (key, list) in [
            ("never_blackhole", &self.never_blackhole),
            ("resolvers", &self.resolvers),
            ("ntp_servers", &self.ntp_servers),
        ] {
            for v in list {
                if parse_net(v).is_none() && !crate::blackhole::valid_domain(v) {
                    return bad(format!(
                        "{key}: {v:?} is not an address, network or host name"
                    ));
                }
            }
        }
        for ip in &self.quarantine_ips {
            if ip.parse::<IpAddr>().is_err() {
                return bad(format!("quarantine_ips: {ip:?} must be one address"));
            }
        }
        if let Some(p) = &self.tls_sha256
            && parse_pin(p).is_none()
        {
            return bad("tls_sha256 must be 64 hex digits".into());
        }
        if self.quarantine_network_id.as_deref().is_some_and(|q| {
            q.is_empty() || !q.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        }) {
            return bad("quarantine_network_id must be a UniFi network id".into());
        }
        if !self.enabled {
            return Ok(());
        }
        let url = reqwest::Url::parse(&self.url)
            .map_err(|e| format!("unifi.url {:?} is not a URL: {e}", self.url))?;
        let Some(host) = url.host_str() else {
            return bad("url needs a host".into());
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let loopback = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback());
        // Plain HTTP only for a stand-in on this machine (tests, development).
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
            return bad("url must be https".into());
        }
        match (&self.api_key_file, &self.username, &self.password_file) {
            (Some(_), None, None) => {}
            (None, Some(u), Some(_)) if !u.trim().is_empty() => {}
            _ => {
                return bad("needs api_key_file, or username with password_file (not both)".into());
            }
        }
        Ok(())
    }
}

/// Reads a secret from a file that only root and the service's group may
/// read: a file anyone else can read or anyone but root can write is refused.
/// The value is trimmed; it never appears in an error.
pub fn read_secret_file(path: &Path, what: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("reading the {what} file {}: {e}", path.display()))?;
        let mode = meta.mode() & 0o777;
        if mode & 0o007 != 0 || mode & 0o020 != 0 {
            return Err(format!(
                "the {what} file {} has mode {mode:o}; make it 0600 or 0640 (owner root)",
                path.display()
            ));
        }
    }
    let s = std::fs::read_to_string(path)
        .map_err(|e| format!("reading the {what} file {}: {e}", path.display()))?;
    let s = s.trim().to_owned();
    if s.is_empty() {
        return Err(format!("the {what} file {} is empty", path.display()));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(extra: &str) -> Settings {
        let mut s = Settings {
            enabled: true,
            url: "https://10.0.10.1".into(),
            api_key_file: Some("/etc/k".into()),
            ..Settings::default()
        };
        match extra {
            "http" => s.url = "http://10.0.10.1".into(),
            "loopback" => s.url = "http://127.0.0.1:8080".into(),
            "both" => {
                s.username = Some("u".into());
                s.password_file = Some("/etc/p".into());
            }
            "none" => s.api_key_file = None,
            "user" => {
                s.api_key_file = None;
                s.username = Some("svc".into());
                s.password_file = Some("/etc/p".into());
            }
            _ => {}
        }
        s
    }

    #[test]
    fn off_by_default_and_the_default_is_valid() {
        let s = Settings::default();
        assert!(!s.enabled);
        assert_eq!(s.default_minutes, 60);
        s.validate().unwrap();
    }

    #[test]
    fn enabled_needs_https_and_exactly_one_way_to_sign_in() {
        on("").validate().unwrap();
        on("user").validate().unwrap();
        on("loopback").validate().unwrap();
        assert!(on("http").validate().unwrap_err().contains("https"));
        assert!(on("both").validate().unwrap_err().contains("not both"));
        assert!(on("none").validate().is_err());
    }

    #[test]
    fn lists_minutes_and_pins_are_checked() {
        let mut s = on("");
        s.protected_macs = vec!["nope".into()];
        assert!(s.validate().unwrap_err().contains("protected_macs"));
        let mut s = on("");
        s.protected_ips = vec!["10.0.0.0/8".into(), "192.168.1.5".into()];
        s.validate().unwrap();
        s.quarantine_ips = vec!["10.99.0.0/24".into()];
        assert!(s.validate().unwrap_err().contains("one address"));
        let mut s = on("");
        s.default_minutes = 0;
        assert!(s.validate().is_err());
        let mut s = on("");
        s.max_minutes = MAX_MINUTES + 1;
        assert!(s.validate().is_err());
        let mut s = on("");
        s.tls_sha256 = Some("ab".into());
        assert!(s.validate().unwrap_err().contains("tls_sha256"));
        s.tls_sha256 = Some(["ab"; 32].join(":"));
        s.validate().unwrap();
        assert_eq!(parse_pin(&"0f".repeat(32)), Some([0x0f; 32]));
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_must_not_be_world_readable_and_errors_hold_no_value() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, "fake-key-value\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = read_secret_file(&p, "UniFi API key").unwrap_err();
        assert!(e.contains("644") && !e.contains("fake-key-value"), "{e}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            read_secret_file(&p, "UniFi API key").unwrap(),
            "fake-key-value"
        );
        std::fs::write(&p, "  \n").unwrap();
        assert!(read_secret_file(&p, "k").unwrap_err().contains("empty"));
    }
}
