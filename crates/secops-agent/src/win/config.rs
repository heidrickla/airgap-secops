//! `[windows]` in agent.toml: which event log channels the Windows agent
//! reads. The built-in list (`channels::defaults`) suits most hosts; a
//! `channels` list replaces it, `extra_channels` adds to it, and
//! `disabled_channels` takes names out. The policy can add and remove
//! channels as well (`windows` in `secops_core::agent::Policy`).

use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsConfig {
    /// Replaces the built-in channel list when set.
    #[serde(default)]
    pub channels: Option<Vec<ChannelSpec>>,
    /// Channels collected beside the built-in ones.
    #[serde(default)]
    pub extra_channels: Vec<ChannelSpec>,
    /// Channel names (or `prefix*` patterns) left out.
    #[serde(default)]
    pub disabled_channels: Vec<String>,
    /// Read a channel's existing events the first time it is collected,
    /// instead of starting with new ones. Off: a first start would otherwise
    /// send the whole Security log.
    #[serde(default)]
    pub backfill: bool,
    /// Events read from one channel per batch.
    #[serde(default = "default_batch")]
    pub batch: usize,
}

impl Default for WindowsConfig {
    fn default() -> Self {
        WindowsConfig {
            channels: None,
            extra_channels: Vec::new(),
            disabled_channels: Vec::new(),
            backfill: false,
            batch: default_batch(),
        }
    }
}

fn default_batch() -> usize {
    256
}

/// One channel to collect: its name (a trailing `*` matches every channel
/// with that prefix), an XPath query over it (`*` for every event), and
/// whether it may be missing on a host (Sysmon, AppLocker, DNS client).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelSpec {
    pub name: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

/// `%ProgramData%\airgap-agent`, where the config, token and state live.
pub fn program_data() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
    base.join("airgap-agent")
}

#[cfg(test)]
mod tests {
    use crate::config::AgentConfig;

    #[test]
    fn the_windows_sample_config_loads() {
        let sample = include_str!("../../../../deploy/agent-windows/agent.toml");
        let cfg = AgentConfig::parse(sample).unwrap();
        assert!(cfg.windows.channels.is_none());
        assert!(!cfg.windows.backfill);
        assert_eq!(cfg.windows.extra_channels[0].name, "Application");
        assert_eq!(cfg.server().port, 8443);
        assert!(AgentConfig::parse("server_url = \"https://soc\"\n[windows]\nbogus = 1").is_err());
        let linux = AgentConfig::parse("server_url = \"https://soc\"").unwrap();
        assert_eq!(linux.windows.batch, 256);
    }
}
