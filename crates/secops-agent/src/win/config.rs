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

/// The environment variable `install` reads a new host's enrollment token
/// from. Not an argument: Security 4688 and Sysmon 1 record command lines.
pub const TOKEN_ENV: &str = "AIRGAP_ENROLL_TOKEN";

/// The agent.toml `install --server-url` writes for a new host: the server,
/// the CA beside it when one was given, and every path under `root`.
/// Checked by the same parser the agent loads it with.
pub fn first_config(server_url: &str, ca: bool, root: &std::path::Path) -> anyhow::Result<String> {
    let s = |v: &str| toml::Value::String(v.to_owned()).to_string();
    let p = |name: &str| s(&root.join(name).to_string_lossy());
    let mut text = format!(
        "# Written by `airgap-agent install`; see deploy/agent-windows/agent.toml\n\
         # for every setting.\n\
         server_url = {}\n\
         enroll_token_file = {}\n\
         state_dir = {}\n",
        s(server_url),
        p("enroll.token"),
        p("state"),
    );
    if ca {
        text.push_str(&format!("ca_file = {}\n", p("ca.pem")));
    }
    crate::config::AgentConfig::parse(&text)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use crate::config::AgentConfig;

    #[test]
    fn install_writes_a_config_the_agent_loads() {
        let root = std::path::Path::new("C:\\ProgramData\\airgap-agent");
        let text = super::first_config("https://soc.example:8443", true, root).unwrap();
        let cfg = AgentConfig::parse(&text).unwrap();
        assert_eq!(cfg.server_host_port().1, 8443);
        assert!(cfg.ca_file.unwrap().to_string_lossy().ends_with("ca.pem"));
        assert!(cfg.state_dir.to_string_lossy().contains("airgap-agent"));
        let plain = super::first_config("https://soc.example", false, root).unwrap();
        assert!(AgentConfig::parse(&plain).unwrap().ca_file.is_none());
        // A quote cannot break out of the string, and http is refused.
        assert!(super::first_config("https://soc\"\nca_file = \"x", false, root).is_err());
        assert!(super::first_config("http://soc.example", false, root).is_err());
    }

    #[test]
    fn the_windows_sample_config_loads() {
        let sample = include_str!("../../../../deploy/agent-windows/agent.toml");
        let cfg = AgentConfig::parse(sample).unwrap();
        assert!(cfg.windows.channels.is_none());
        assert!(!cfg.windows.backfill);
        assert_eq!(cfg.windows.extra_channels[0].name, "Application");
        assert_eq!(cfg.server_host_port().1, 8443);
        assert!(AgentConfig::parse("server_url = \"https://soc\"\n[windows]\nbogus = 1").is_err());
        let linux = AgentConfig::parse("server_url = \"https://soc\"").unwrap();
        assert_eq!(linux.windows.batch, 256);
    }
}
