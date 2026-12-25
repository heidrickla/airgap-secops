//! The one configuration file, `config.toml`. Every key has a default so a
//! fresh install starts with an empty file plus the paths it needs.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Where events, the database and intel live.
    pub data_dir: PathBuf,
    /// Static UI files.
    pub ui_dir: PathBuf,
    /// Days of events kept in the store.
    pub retention_days: u32,
    pub web: Web,
    pub ingest: Ingest,
    pub graylog: Option<Graylog>,
    pub detect: Detect,
    pub intel: Intel,
    pub edr: Edr,
    pub ndr: Ndr,
    /// The local AI analyst (secops-analyst); off by default.
    pub analyst: secops_analyst::Config,
    pub integrity: crate::integrity::IntegrityConfig,
    /// Network containment through UniFi; off by default (secops-contain).
    pub unifi: secops_contain::Settings,
    pub sigma: secops_sigma::Config,
    /// Crown-jewel sources: baselines, silence monitor, vCenter and Cloudflare pulls.
    pub crown: secops_crown::CrownConfig,
    pub deception: Deception,
    pub validation: crate::validate::ValidationConfig,
    /// Ingest filters, suppression, throttling and known-good lists.
    pub noise: crate::noise::NoiseConfig,
    /// Email alerting (secops-notify); off unless switched on.
    pub notify: secops_notify::NotifyConfig,
    pub geo: crate::geo::GeoConfig,
    /// Patching and release bundles (`crate::updates`).
    pub updates: crate::updates::UpdatesConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Web {
    pub bind: SocketAddr,
    /// DNS name or IP the operator opens in a browser. The listen address can be a wildcard.
    pub browser_host: Option<String>,
    /// PEM certificate chain and key; when absent a self-signed pair is made
    /// under `data_dir/tls/` on first start, for development.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Session lifetime in hours.
    pub session_hours: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ingest {
    #[serde(deserialize_with = "listener")]
    pub syslog_udp: Option<SocketAddr>,
    #[serde(deserialize_with = "listener")]
    pub syslog_tcp: Option<SocketAddr>,
    #[serde(deserialize_with = "listener")]
    pub gelf_udp: Option<SocketAddr>,
    #[serde(deserialize_with = "listener")]
    pub gelf_tcp: Option<SocketAddr>,
    /// Bearer token for `POST /api/ingest`; HTTP ingest is off without one.
    pub http_token_file: Option<PathBuf>,
    pub pipeline: Option<PathBuf>,
    pub assets: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graylog {
    pub url: String,
    /// File holding a Graylog access token.
    pub token_file: PathBuf,
    #[serde(default = "default_poll")]
    pub poll_seconds: u64,
    /// PEM CA to trust for the Graylog URL; the system roots otherwise.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Detect {
    pub rules_dir: PathBuf,
    pub playbooks_dir: PathBuf,
    pub risk_threshold: u32,
    /// Additional trusted PEM roots for the Home Assistant connector only.
    pub home_assistant_ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Intel {
    /// Feed folders: each subfolder is a feed whose files are imported as they appear.
    pub inbox: PathBuf,
    /// Seconds between inbox scans.
    pub scan_seconds: u64,
    /// Master switch for remote feed subscriptions: nothing is fetched while it is false,
    /// whatever each feed's own switch says.
    pub feeds_enabled: bool,
    /// Indicators scoring below this (0 to 99) are kept but do not match.
    pub score_floor: u8,
    /// Optional proxy for feed downloads (`http://host:port`); none goes direct.
    pub proxy: Option<String>,
    /// Seconds a feed download may take.
    pub fetch_timeout_seconds: u64,
}

/// The endpoint agents' side of the server (docs/DESIGN-XDR.md).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Edr {
    /// Whether `/api/agent/*` answers agents; the fleet pages work either way.
    pub enabled: bool,
    /// Where collected files, triage bundles and pcaps go; `data_dir/agent-files` by default.
    pub files_dir: Option<PathBuf>,
    /// Largest file an agent may upload.
    pub max_file_bytes: u64,
    /// An agent silent this long raises one "Agent offline" alert.
    pub offline_seconds: u64,
    /// Days of process storyline kept.
    pub storyline_days: u32,
}

impl Default for Edr {
    fn default() -> Self {
        Edr {
            enabled: true,
            files_dir: None,
            max_file_bytes: 256 * 1024 * 1024,
            offline_seconds: 180,
            storyline_days: 7,
        }
    }
}

impl Default for Intel {
    fn default() -> Self {
        Intel {
            inbox: "intel/inbox".into(),
            scan_seconds: 60,
            feeds_enabled: false,
            score_floor: 20,
            proxy: None,
            fetch_timeout_seconds: 120,
        }
    }
}

/// Network analytics and the NetFlow/IPFIX collector.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ndr {
    /// Run the NetFlow v5/v9 and IPFIX collector on `netflow_udp`.
    pub netflow: bool,
    pub netflow_udp: SocketAddr,
    /// Sampling to scale flow counts by (1 in N); 0 uses what the exporter announces. An
    /// exporter that samples whole connections (UniFi gateways) needs 1.
    pub netflow_sample_rate: u32,
    /// Local networks (CIDR); the private ranges when empty.
    pub home_nets: Vec<String>,
    /// Addresses or networks never scored as beacons or new destinations.
    pub known_good: Vec<String>,
    pub known_good_ports: Vec<u16>,
    /// Registered domains the DNS tunneling checks skip.
    pub dns_exclude: Vec<String>,
    pub thresholds: secops_ndr::analytics::Thresholds,
}

impl Default for Ndr {
    fn default() -> Self {
        Ndr {
            netflow: false,
            netflow_udp: "0.0.0.0:2055".parse().expect("static address"),
            netflow_sample_rate: 0,
            home_nets: Vec::new(),
            known_good: Vec::new(),
            known_good_ports: secops_ndr::analytics::default_known_good_ports(),
            dns_exclude: secops_ndr::analytics::default_dns_exclude(),
            thresholds: Default::default(),
        }
    }
}

impl Ndr {
    pub fn analytics(&self) -> anyhow::Result<secops_ndr::analytics::AnalyticsConfig> {
        let nets = |v: &[String], what: &str| {
            secops_ndr::analytics::parse_nets(v).map_err(|e| anyhow::anyhow!("ndr.{what}: {e}"))
        };
        Ok(secops_ndr::analytics::AnalyticsConfig {
            home_nets: nets(&self.home_nets, "home_nets")?,
            known_good: nets(&self.known_good, "known_good")?,
            known_good_ports: self.known_good_ports.clone(),
            dns_exclude: self.dns_exclude.clone(),
            thresholds: self.thresholds.clone(),
        })
    }
}

fn default_poll() -> u64 {
    10
}

impl Default for Config {
    fn default() -> Self {
        Config {
            data_dir: "data".into(),
            ui_dir: "ui".into(),
            retention_days: 30,
            web: Web::default(),
            ingest: Ingest::default(),
            graylog: None,
            detect: Detect::default(),
            intel: Intel::default(),
            edr: Edr::default(),
            ndr: Ndr::default(),
            analyst: Default::default(),
            integrity: Default::default(),
            unifi: Default::default(),
            sigma: secops_sigma::Config::default(),
            crown: Default::default(),
            deception: Deception::default(),
            validation: Default::default(),
            noise: crate::noise::NoiseConfig::default(),
            notify: secops_notify::NotifyConfig::default(),
            geo: Default::default(),
            updates: Default::default(),
        }
    }
}

impl Default for Web {
    fn default() -> Self {
        Web {
            bind: "0.0.0.0:8443".parse().expect("static address"),
            browser_host: None,
            cert: None,
            key: None,
            session_hours: 12,
        }
    }
}

// Omitting a listener keeps the legacy defaults. An explicit false turns one off.
fn listener<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<SocketAddr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Setting {
        Address(SocketAddr),
        Enabled(bool),
    }
    match Setting::deserialize(d)? {
        Setting::Address(addr) => Ok(Some(addr)),
        Setting::Enabled(false) => Ok(None),
        Setting::Enabled(true) => Err(serde::de::Error::custom(
            "supply an address and port or false",
        )),
    }
}

impl Default for Ingest {
    fn default() -> Self {
        Ingest {
            syslog_udp: Some("0.0.0.0:514".parse().expect("static address")),
            syslog_tcp: Some("0.0.0.0:1514".parse().expect("static address")),
            gelf_udp: Some("0.0.0.0:12201".parse().expect("static address")),
            gelf_tcp: Some("0.0.0.0:12201".parse().expect("static address")),
            http_token_file: None,
            pipeline: None,
            assets: None,
        }
    }
}

impl Default for Detect {
    fn default() -> Self {
        Detect {
            rules_dir: "rules".into(),
            playbooks_dir: "playbooks".into(),
            risk_threshold: 100,
            home_assistant_ca_file: None,
        }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| anyhow::anyhow!("checking {}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        anyhow::ensure!(
            (1..=3650).contains(&cfg.retention_days),
            "retention_days must be between 1 and 3650"
        );
        anyhow::ensure!(
            cfg.web.cert.is_some() == cfg.web.key.is_some(),
            "web.cert and web.key go together"
        );
        cfg.updates.validate()?;
        anyhow::ensure!(
            (1..=720).contains(&cfg.web.session_hours),
            "web.session_hours must be between 1 and 720"
        );
        anyhow::ensure!(
            cfg.edr.offline_seconds >= 60,
            "edr.offline_seconds must be at least 60 (agents send a heartbeat every 30)"
        );
        anyhow::ensure!(
            (1..=365).contains(&cfg.edr.storyline_days),
            "edr.storyline_days must be between 1 and 365"
        );
        cfg.ndr.analytics()?;
        cfg.deception.check()?;
        cfg.geo.validate()?;
        cfg.noise.baseline.validate().map_err(anyhow::Error::msg)?;
        cfg.noise.shared().map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            cfg.intel.score_floor <= 99,
            "intel.score_floor must be between 0 and 99"
        );
        anyhow::ensure!(
            (5..=3600).contains(&cfg.intel.fetch_timeout_seconds),
            "intel.fetch_timeout_seconds must be between 5 and 3600"
        );
        if let Some(p) = &cfg.intel.proxy {
            anyhow::ensure!(
                ["http://", "https://", "socks5://", "socks5h://"]
                    .iter()
                    .any(|s| p.starts_with(s)),
                "intel.proxy must be an http, https or socks5 URL"
            );
        }
        cfg.analyst.validate().map_err(anyhow::Error::msg)?;
        cfg.unifi.validate().map_err(anyhow::Error::msg)?;
        cfg.crown.validate()?;
        cfg.notify.validate().map_err(|e| anyhow::anyhow!(e))?;
        if let Some(g) = &cfg.graylog {
            anyhow::ensure!(
                g.poll_seconds >= 1,
                "graylog.poll_seconds must be at least 1"
            );
        }
        cfg.integrity.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_gives_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.retention_days, 30);
        assert_eq!(cfg.web.bind.port(), 8443);
        assert!(cfg.graylog.is_none());
    }

    #[test]
    fn sections_parse() {
        let cfg: Config = toml::from_str(
            r#"
            data_dir = "/srv/d"
            [web]
            bind = "127.0.0.1:18443"
            [ingest]
            syslog_udp = "127.0.0.1:10514"
            http_token_file = "/etc/t"
            [graylog]
            url = "http://g:9000"
            token_file = "/etc/g"
            [detect]
            risk_threshold = 80
            [intel]
            inbox = "/srv/i"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.web.bind.port(), 18443);
        assert_eq!(cfg.graylog.unwrap().poll_seconds, 10);
        assert_eq!(cfg.detect.risk_threshold, 80);
        assert_eq!(cfg.detect.rules_dir, PathBuf::from("rules"));
        assert_eq!(cfg.intel.inbox, PathBuf::from("/srv/i"));
        assert_eq!(cfg.intel.scan_seconds, 60);
        assert!(
            !cfg.intel.feeds_enabled,
            "remote feeds are off unless switched on"
        );
        assert_eq!(cfg.intel.score_floor, 20);
        assert_eq!(cfg.intel.proxy, None);
    }

    #[test]
    fn ndr_section_parses_with_defaults_off() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(!cfg.ndr.netflow);
        assert_eq!(cfg.ndr.netflow_udp.port(), 2055);
        let cfg: Config = toml::from_str(
            r#"
            [ndr]
            netflow = true
            home_nets = ["192.168.1.0/24"]
            known_good = ["192.168.1.10", "10.9.0.0/16"]
            [ndr.thresholds]
            beacon_score = 90
            "#,
        )
        .unwrap();
        let a = cfg.ndr.analytics().unwrap();
        assert_eq!(a.known_good.len(), 2);
        assert_eq!(a.thresholds.beacon_score, 90.0);
        let bad: Config = toml::from_str("[ndr]\nknown_good = [\"nope\"]").unwrap();
        assert!(bad.ndr.analytics().is_err());
    }

    #[test]
    fn shared_entities_must_be_kind_and_value() {
        let noise = |v: &str| crate::noise::NoiseConfig {
            shared_entities: vec![v.into()],
            ..Default::default()
        };
        let ok = noise("ip:10.0.10.5").shared().unwrap();
        assert_eq!(ok[0].to_string(), "ip:10.0.10.5");
        assert!(
            noise("10.0.10.5")
                .shared()
                .unwrap_err()
                .contains("10.0.10.5")
        );
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(toml::from_str::<Config>("retention = 5").is_err());
    }

    #[test]
    fn the_deploy_sample_loads_and_matches_install_paths() {
        use std::path::Path;

        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/secops/config.toml");
        let cfg = Config::load(&p).unwrap();
        assert_eq!(cfg.data_dir, Path::new("/srv/airgap-secops/data"));
        assert_eq!(cfg.web.bind.port(), 443);
        assert_eq!(
            cfg.web.cert.as_deref(),
            Some(Path::new("/etc/airgap-secops/tls/cert.pem"))
        );
        assert_eq!(
            cfg.web.key.as_deref(),
            Some(Path::new("/etc/airgap-secops/tls/key.pem"))
        );
        assert_eq!(
            cfg.detect.rules_dir,
            Path::new("/usr/local/share/airgap-secops/rules")
        );
        assert_eq!(cfg.intel.inbox, Path::new("/srv/airgap-secops/intel/inbox"));
        assert_eq!(cfg.sigma.inbox, Path::new("/srv/airgap-secops/sigma/inbox"));
        assert_eq!(cfg.sigma.scan_seconds, 300);
        assert!(cfg.edr.enabled);
        assert_eq!(
            cfg.edr.files_dir.as_deref(),
            Some(Path::new("/srv/airgap-secops/data/agent-files"))
        );
        assert_eq!(cfg.edr.offline_seconds, 180);
        assert!(!cfg.intel.feeds_enabled);
        assert!(cfg.updates.fetch_url.is_none(), "the release fetch is off");
        assert_eq!(
            cfg.updates.public_key_file.as_deref(),
            Some(Path::new("/etc/airgap-secops/release.pub"))
        );
        assert_eq!(cfg.intel.score_floor, 20);
        // Containment reaches out to the UniFi console, so the sample keeps it off.
        assert!(!cfg.unifi.enabled);
        assert_eq!(cfg.unifi.default_minutes, 60);
        let g = cfg.graylog.unwrap();
        assert_eq!(g.url, "https://10.0.10.62");
        assert_eq!(g.token_file, Path::new("/etc/airgap-secops/graylog.token"));
        assert_eq!(
            g.ca_file.as_deref(),
            Some(Path::new("/etc/airgap-secops/graylog-ca.pem"))
        );
        // The crown connectors reach outside the box, so the sample ships them off.
        assert!(!cfg.crown.vcenter.as_ref().unwrap().enabled);
        assert!(!cfg.crown.cloudflare.as_ref().unwrap().enabled);
    }
}

/// Deception (docs/DESIGN-DECEPTION.md): decoy listeners on agents and
/// honeytokens. Nothing here reaches outside; decoys run only on agents an
/// admin gives them to, and canary URLs answer only when `url_base` is set.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Deception {
    /// Serve agents their decoys and tokens, and watch for touches.
    pub enabled: bool,
    /// A DNS zone that nothing legitimate resolves, for canary DNS names
    /// (`canary.secops.example`); empty: no DNS tokens.
    pub dns_zone: String,
    /// The URL this server is reached at, for canary URLs and documents
    /// (`https://secops.example:8443`); empty: no URL tokens.
    pub url_base: String,
    /// Days of touch history kept.
    pub touch_days: u32,
}

impl Default for Deception {
    fn default() -> Self {
        Deception {
            enabled: true,
            dns_zone: String::new(),
            url_base: String::new(),
            touch_days: 365,
        }
    }
}

impl Deception {
    pub fn settings(&self) -> secops_deceive::Settings {
        let opt = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_owned());
        secops_deceive::Settings {
            dns_zone: opt(&self.dns_zone),
            url_base: opt(&self.url_base),
        }
    }

    fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=3650).contains(&self.touch_days),
            "deception.touch_days must be between 1 and 3650"
        );
        let s = self.settings();
        if let Some(u) = &s.url_base {
            anyhow::ensure!(
                u.starts_with("https://") || u.starts_with("http://"),
                "deception.url_base must be an http or https URL"
            );
        }
        if let Some(z) = &s.dns_zone {
            anyhow::ensure!(
                secops_deceive::is_dns_name(z.trim_matches('.')),
                "deception.dns_zone must be a DNS name"
            );
        }
        Ok(())
    }
}
