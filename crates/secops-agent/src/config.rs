//! `/etc/airgap-agent/agent.toml`, or `%ProgramData%\airgap-agent\agent.toml` on Windows.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[cfg(not(windows))]
pub const DEFAULT_PATH: &str = "/etc/airgap-agent/agent.toml";
/// `%ProgramData%\airgap-agent\agent.toml` on a default install.
#[cfg(windows)]
pub const DEFAULT_PATH: &str = "C:\\ProgramData\\airgap-agent\\agent.toml";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// The SOC server, `https://host:port`.
    pub server_url: String,
    /// PEM certificate (or CA) the server's TLS certificate must chain to;
    /// the system roots are not trusted when this is set.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// The one-time enrollment token, read only while the agent has no identity.
    #[serde(default = "default_token_file")]
    pub enroll_token_file: PathBuf,
    /// Identity, buffer, quarantine and cursors; root only.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// Events kept on disk while the server is unreachable; the oldest go first.
    #[serde(default = "default_buffer")]
    pub buffer_max_bytes: u64,
    /// Overrides the kernel host name the agent reports.
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub sensor: SensorConfig,
    #[serde(default)]
    pub update: UpdateConfig,
    /// `[windows]`: the Windows agent's event log channels; a Linux agent ignores it.
    #[serde(default)]
    pub windows: crate::win::config::WindowsConfig,
}

/// `[update]`: self-update from the server's releases. Releases must be signed by the key
/// pinned here at install; without a key, offers are ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub public_key_file: Option<PathBuf>,
    /// A new version must check in within this many minutes or it is put back.
    pub health_minutes: u64,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        UpdateConfig {
            enabled: true,
            public_key_file: None,
            health_minutes: 10,
        }
    }
}

/// `[sensor]`: the optional network sensor module. The agent only passes these
/// settings on; the sensor that is linked in reads them.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SensorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(flatten)]
    pub settings: toml::Table,
}

#[cfg(not(windows))]
fn default_token_file() -> PathBuf {
    PathBuf::from("/etc/airgap-agent/enroll.token")
}

#[cfg(not(windows))]
fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/airgap-agent")
}

#[cfg(windows)]
fn default_token_file() -> PathBuf {
    crate::win::config::program_data().join("enroll.token")
}

#[cfg(windows)]
fn default_state_dir() -> PathBuf {
    crate::win::config::program_data().join("state")
}

fn default_buffer() -> u64 {
    256 * 1024 * 1024
}

impl AgentConfig {
    pub fn load(path: &Path) -> anyhow::Result<AgentConfig> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<AgentConfig> {
        let cfg: AgentConfig = toml::from_str(text)?;
        let url = reqwest::Url::parse(&cfg.server_url).context("server_url is not a URL")?;
        if url.scheme() != "https" {
            bail!("server_url must be https: the agent never talks to the SOC in clear text");
        }
        if url.host_str().is_none() {
            bail!("server_url has no host");
        }
        if cfg.buffer_max_bytes < 1024 * 1024 {
            bail!("buffer_max_bytes must be at least 1 MiB");
        }
        Ok(cfg)
    }

    /// The server's host and port, for the isolation rules.
    pub fn server_host_port(&self) -> (String, u16) {
        let url = reqwest::Url::parse(&self.server_url).expect("checked at load");
        let host = url.host_str().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        (host.to_owned(), url.port_or_known_default().unwrap_or(443))
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn the_sample_config_loads_and_https_is_required() {
        let sample = include_str!("../../../deploy/agent/agent.toml");
        let cfg = AgentConfig::parse(sample).unwrap();
        assert_eq!(cfg.state_dir, PathBuf::from("/var/lib/airgap-agent"));
        assert!(!cfg.sensor.enabled);
        assert_eq!(
            cfg.update.public_key_file.as_deref(),
            Some(Path::new("/etc/airgap-agent/release.pub"))
        );
        assert!(
            AgentConfig::parse("server_url = \"https://soc\"\n[update]\nverify = false").is_err()
        );
        assert_eq!(cfg.server_host_port().1, 8443);
        assert!(AgentConfig::parse("server_url = \"http://soc:80\"").is_err());
        let v6 = AgentConfig::parse("server_url = \"https://[fd00::5]/\"").unwrap();
        assert_eq!(v6.server_host_port(), ("fd00::5".to_owned(), 443));
        let s = AgentConfig::parse(
            "server_url = \"https://soc\"\n[sensor]\nenabled = true\ninterface = \"eth1\"",
        )
        .unwrap();
        assert!(s.sensor.enabled);
        assert_eq!(s.sensor.settings["interface"].as_str(), Some("eth1"));
    }
}
