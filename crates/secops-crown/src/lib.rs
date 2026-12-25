//! secops-crown: the crown-jewel sources, where an attacker on the estate would
//! actually go: the vault broker and its password store, the forge, vCenter and
//! the ESXi hosts, Home Assistant, Cloudflare and the Linux hosts (docs/CROWN.md).
//!
//! Parsing lives with the other parsers in secops-ingest, and the pull
//! connectors beside the Graylog puller. This crate holds what is particular to
//! the crown jewels as a set: which events belong to which source
//! ([`sources`]), a monitor that raises an event when a source goes silent for
//! longer than its expected interval ([`health`]), the baselines and context
//! the detection rules key on ([`baseline`]: first-seen certificates,
//! operations and addresses, off-hours access, sensitive VMs, store logins that
//! bypass the broker), and a dashboard per source ([`dashboards`]).

pub mod baseline;
pub mod dashboards;
pub mod health;
pub mod sources;

pub use baseline::Baseline;
pub use health::{Health, SourceStatus};

use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum CrownError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("config: {0}")]
    Config(String),
}

/// The `[crown]` section of the server's config.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CrownConfig {
    /// Days a baseline only learns before its first-seen findings count.
    pub learning_days: u32,
    /// Working hours in local time, `HH-HH` (`07-23`); access outside them is
    /// marked `crown.off_hours`. None marks nothing.
    pub work_hours: Option<String>,
    /// Local time's offset from UTC in minutes, for `work_hours`.
    pub utc_offset_minutes: i32,
    /// Vaultwarden accounts the broker signs in as; any other store login, or one
    /// from off the vault VM, is a read outside the broker.
    pub broker_accounts: Vec<String>,
    /// Addresses besides loopback that the broker's own login comes from. A store in a
    /// container published on loopback sees its bridge's gateway instead.
    pub broker_addresses: Vec<IpAddr>,
    /// VM names (as vCenter shows them) whose power, snapshot and console
    /// operations are crown-jewel events.
    pub sensitive_vms: Vec<String>,
    /// Hosts (as events name them) that hold crown jewels; their Linux events
    /// get the `crown:host` tag.
    pub crown_hosts: Vec<String>,
    /// Expected seconds between events, per source id, overriding the defaults.
    pub expected_seconds: BTreeMap<String, u64>,
    /// Sources not monitored for silence (an estate without Cloudflare).
    pub ignore: Vec<String>,
    pub vcenter: Option<VcenterSection>,
    pub cloudflare: Option<CloudflareSection>,
}

impl Default for CrownConfig {
    fn default() -> Self {
        CrownConfig {
            learning_days: 7,
            work_hours: None,
            utc_offset_minutes: 0,
            broker_accounts: Vec::new(),
            broker_addresses: Vec::new(),
            sensitive_vms: Vec::new(),
            crown_hosts: Vec::new(),
            expected_seconds: BTreeMap::new(),
            ignore: Vec::new(),
            vcenter: None,
            cloudflare: None,
        }
    }
}

/// `[crown.vcenter]`: the vCenter event pull. Nothing is called unless `enabled`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VcenterSection {
    #[serde(default)]
    pub enabled: bool,
    /// `https://vcenter.example`; the SOAP endpoint is `<url>/sdk`.
    pub url: String,
    /// Root-only file holding `<user>:<password>` of a read-only vCenter account.
    pub token_file: PathBuf,
    /// PEM CA for the vCenter certificate; the system roots otherwise.
    pub ca_file: Option<PathBuf>,
    #[serde(default = "sixty")]
    pub poll_seconds: u64,
}

/// `[crown.cloudflare]`: the Access and audit log pull. Nothing is called unless `enabled`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareSection {
    #[serde(default)]
    pub enabled: bool,
    pub account_id: String,
    /// Root-only file holding an API token with Access: Audit Logs Read and
    /// Account Settings Read.
    pub token_file: PathBuf,
    /// For a test double only; the real API otherwise.
    pub api_base: Option<String>,
    pub ca_file: Option<PathBuf>,
    #[serde(default = "three_hundred")]
    pub poll_seconds: u64,
    #[serde(default = "yes")]
    pub access: bool,
    #[serde(default = "yes")]
    pub audit: bool,
}

fn sixty() -> u64 {
    60
}

fn three_hundred() -> u64 {
    300
}

fn yes() -> bool {
    true
}

impl CrownConfig {
    /// The parsed working hours as (start, end) local hours, end exclusive.
    pub fn hours(&self) -> Result<Option<(u8, u8)>, CrownError> {
        let Some(w) = &self.work_hours else {
            return Ok(None);
        };
        let bad = || CrownError::Config(format!("crown.work_hours {w:?} is not HH-HH"));
        let (a, b) = w.split_once('-').ok_or_else(bad)?;
        let a: u8 = a.trim().parse().map_err(|_| bad())?;
        let b: u8 = b.trim().parse().map_err(|_| bad())?;
        if a > 23 || b > 24 || a == b {
            return Err(bad());
        }
        Ok(Some((a, b)))
    }

    pub fn validate(&self) -> Result<(), CrownError> {
        self.hours()?;
        if self.utc_offset_minutes.abs() > 14 * 60 {
            return Err(CrownError::Config(
                "crown.utc_offset_minutes must be within 14 hours".into(),
            ));
        }
        for (id, secs) in &self.expected_seconds {
            if sources::find(id).is_none() {
                return Err(CrownError::Config(format!(
                    "crown.expected_seconds names no source {id:?}"
                )));
            }
            if *secs < 60 {
                return Err(CrownError::Config(format!(
                    "crown.expected_seconds.{id} must be at least 60"
                )));
            }
        }
        if let Some(v) = &self.vcenter {
            if !v.url.starts_with("https://") {
                return Err(CrownError::Config("crown.vcenter.url must be https".into()));
            }
            if v.poll_seconds < 10 {
                return Err(CrownError::Config(
                    "crown.vcenter.poll_seconds must be at least 10".into(),
                ));
            }
        }
        if let Some(c) = &self.cloudflare {
            if c.poll_seconds < 60 {
                return Err(CrownError::Config(
                    "crown.cloudflare.poll_seconds must be at least 60".into(),
                ));
            }
            if let Some(b) = &c.api_base
                && !b.starts_with("https://")
            {
                return Err(CrownError::Config(
                    "crown.cloudflare.api_base must be https".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_reach_nothing_outside_the_box() {
        let c: CrownConfig = serde_json::from_str("{}").unwrap();
        assert!(c.vcenter.is_none() && c.cloudflare.is_none());
        assert_eq!(c.learning_days, 7);
        assert_eq!(c.hours().unwrap(), None);
        c.validate().unwrap();
    }

    #[test]
    fn work_hours_and_overrides_are_checked() {
        let mut c = CrownConfig {
            work_hours: Some("07-23".into()),
            ..CrownConfig::default()
        };
        assert_eq!(c.hours().unwrap(), Some((7, 23)));
        c.work_hours = Some("seven".into());
        assert!(c.validate().is_err());
        c.work_hours = None;
        c.expected_seconds.insert("forge".into(), 30);
        assert!(c.validate().is_err());
        c.expected_seconds.insert("forge".into(), 600);
        c.validate().unwrap();
        c.expected_seconds.insert("nope".into(), 600);
        assert!(c.validate().is_err());
    }
}
