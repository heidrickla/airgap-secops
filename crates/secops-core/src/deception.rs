//! Deception (docs/DESIGN-DECEPTION.md): the policy section that tells an
//! agent which decoy services to run and which honeytoken files to plant,
//! and the event kinds and field names both sides use for a touch.
//!
//! The server fills this section in per agent from its deception inventory;
//! operators never store it in a policy. An empty section, the default, runs
//! nothing.

use serde::{Deserialize, Serialize};

/// Field names every `deception.*` event may carry.
pub mod field {
    /// The listener's id in the server inventory.
    pub const LISTENER_ID: &str = "deception.listener_id";
    /// The listener's display name.
    pub const LISTENER: &str = "deception.listener";
    pub const PROTOCOL: &str = "deception.protocol";
    /// The honeytoken that was touched.
    pub const TOKEN_ID: &str = "deception.token_id";
    pub const TOKEN_KIND: &str = "deception.token_kind";
    /// Comma list of user names tried.
    pub const USERNAMES: &str = "deception.usernames";
    /// Comma list of keyed hashes of the passwords tried, in the order tried.
    pub const PASSWORD_HASHES: &str = "deception.password_hashes";
    pub const PASSWORD_LENGTHS: &str = "deception.password_lengths";
    /// Login attempts in the interaction.
    pub const ATTEMPTS: &str = "deception.attempts";
    pub const BYTES_IN: &str = "deception.bytes_in";
    pub const DURATION_MS: &str = "deception.duration_ms";
    /// Printable rendering of the first bytes the client sent.
    pub const PAYLOAD: &str = "deception.payload";
    /// Commands the client sent (FTP, Redis), one per line.
    pub const COMMANDS: &str = "deception.commands";
    /// Interactions the listener dropped since its last report (rate or connection cap).
    pub const SUPPRESSED: &str = "deception.suppressed";
}

/// Decoy service protocols the agent speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ssh,
    Http,
    Telnet,
    Ftp,
    Smb,
    Mysql,
    Redis,
    Tcp,
}

impl Protocol {
    pub const ALL: [Protocol; 8] = [
        Protocol::Ssh,
        Protocol::Http,
        Protocol::Telnet,
        Protocol::Ftp,
        Protocol::Smb,
        Protocol::Mysql,
        Protocol::Redis,
        Protocol::Tcp,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Ssh => "ssh",
            Protocol::Http => "http",
            Protocol::Telnet => "telnet",
            Protocol::Ftp => "ftp",
            Protocol::Smb => "smb",
            Protocol::Mysql => "mysql",
            Protocol::Redis => "redis",
            Protocol::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Option<Protocol> {
        Protocol::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// The port the real service usually has.
    pub fn default_port(&self) -> u16 {
        match self {
            Protocol::Ssh => 22,
            Protocol::Http => 80,
            Protocol::Telnet => 23,
            Protocol::Ftp => 21,
            Protocol::Smb => 445,
            Protocol::Mysql => 3306,
            Protocol::Redis => 6379,
            Protocol::Tcp => 9000,
        }
    }

    /// The event kind one interaction with this listener produces.
    pub fn kind(&self) -> String {
        format!("deception.{}", self.as_str())
    }
}

/// The kind an agent reports when one of its honeytoken files is touched.
pub const FILE_KIND: &str = "deception.file";
/// The kinds the server makes: a canary DNS name resolved, a canary URL fetched.
pub const DNS_KIND: &str = "deception.dns";
pub const URL_KIND: &str = "deception.url";

/// Whether an agent may report this kind: its listeners' and file tokens'
/// interactions, never the kinds the server makes itself.
pub fn agent_kind(kind: &str) -> bool {
    kind == FILE_KIND
        || kind
            .strip_prefix("deception.")
            .is_some_and(|p| Protocol::parse(p).is_some())
}

/// One decoy service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// The server inventory id, carried on every event it reports.
    pub id: String,
    /// A display name (`nas-admin`).
    pub name: String,
    pub protocol: Protocol,
    /// Address to bind; every IPv4 address by default.
    #[serde(default = "any_v4")]
    pub bind: String,
    pub port: u16,
    /// Banner or server string to present; each protocol has a plausible default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    /// Host name shown in prompts and pages; the agent's own by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

fn any_v4() -> String {
    "0.0.0.0".into()
}

/// One honeytoken file to plant and watch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileToken {
    pub id: String,
    /// Absolute path the file is planted at.
    pub path: String,
    /// The file's bytes, base64 (standard alphabet, padded).
    pub content_b64: String,
    /// Unix permission bits for a newly planted file.
    #[serde(default = "default_mode")]
    pub mode: u32,
}

fn default_mode() -> u32 {
    0o600
}

/// The `deception` policy section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Deception {
    /// Master switch; nothing runs and nothing is planted while false.
    pub enabled: bool,
    pub listeners: Vec<Listener>,
    pub files: Vec<FileToken>,
    /// Connections one listener serves at once; more are closed at accept.
    pub max_connections: u32,
    /// Bytes read from one connection before it is closed.
    pub max_bytes: u32,
    /// Seconds a connection may stay silent; a minute is the most one lasts.
    pub idle_secs: u32,
    /// Events one listener reports per minute; the rest are counted.
    pub events_per_minute: u32,
}

impl Default for Deception {
    fn default() -> Self {
        Deception {
            enabled: false,
            listeners: Vec::new(),
            files: Vec::new(),
            max_connections: 32,
            max_bytes: 16 * 1024,
            idle_secs: 20,
            events_per_minute: 60,
        }
    }
}

impl Deception {
    /// Checks what an agent would refuse anyway, so the server can say why.
    pub fn validate(&self) -> Result<(), String> {
        let mut ports = std::collections::BTreeSet::new();
        for l in &self.listeners {
            if l.port == 0 {
                return Err(format!("listener {} has no port", l.name));
            }
            if l.bind.parse::<std::net::IpAddr>().is_err() {
                return Err(format!(
                    "listener {} binds {:?}, not an address",
                    l.name, l.bind
                ));
            }
            if !ports.insert((l.bind.clone(), l.port)) {
                return Err(format!("two listeners on {} port {}", l.bind, l.port));
            }
            if l.banner
                .as_ref()
                .is_some_and(|b| b.len() > 256 || b.contains('\0'))
            {
                return Err(format!("listener {} has a banner over 256 bytes", l.name));
            }
        }
        for f in &self.files {
            if !f.path.starts_with('/') || f.path.contains('\0') || f.path.contains("/../") {
                return Err(format!("token {} path {:?} is not absolute", f.id, f.path));
            }
            if f.mode > 0o777 {
                return Err(format!(
                    "token {} mode {:o} is not a permission",
                    f.id, f.mode
                ));
            }
        }
        if !(1..=1024).contains(&self.max_connections) {
            return Err("max_connections is 1 to 1024".into());
        }
        if !(256..=1024 * 1024).contains(&self.max_bytes) {
            return Err("max_bytes is 256 to 1048576".into());
        }
        if !(1..=60).contains(&self.idle_secs) {
            return Err("idle_secs is 1 to 60".into());
        }
        if self.events_per_minute == 0 {
            return Err("events_per_minute must be at least 1".into());
        }
        Ok(())
    }

    /// What the agent's listener process needs; a change here restarts it.
    pub fn listener_key(&self) -> String {
        if !self.enabled || self.listeners.is_empty() {
            return String::new();
        }
        serde_json::json!({
            "listeners": self.listeners,
            "max_connections": self.max_connections,
            "max_bytes": self.max_bytes,
            "idle_secs": self.idle_secs,
            "events_per_minute": self.events_per_minute,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(port: u16) -> Listener {
        Listener {
            id: format!("l{port}"),
            name: "decoy".into(),
            protocol: Protocol::Ssh,
            bind: "0.0.0.0".into(),
            port,
            banner: None,
            hostname: None,
        }
    }

    #[test]
    fn the_default_runs_nothing_and_validates() {
        let d = Deception::default();
        assert!(!d.enabled && d.listeners.is_empty() && d.files.is_empty());
        assert!(d.validate().is_ok());
        assert_eq!(d.listener_key(), "");
        let parsed: Deception = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, d);
    }

    #[test]
    fn kinds_agents_may_report_exclude_the_server_ones() {
        assert!(agent_kind("deception.ssh"));
        assert!(agent_kind("deception.file"));
        assert!(!agent_kind("deception.dns"));
        assert!(!agent_kind("deception.url"));
        assert!(!agent_kind("deception.gopher"));
        assert_eq!(Protocol::Redis.kind(), "deception.redis");
        assert_eq!(Protocol::parse("smb"), Some(Protocol::Smb));
    }

    #[test]
    fn validation_refuses_duplicate_ports_bad_paths_and_limits() {
        let mut d = Deception {
            enabled: true,
            listeners: vec![listener(2222), listener(2222)],
            ..Deception::default()
        };
        assert!(d.validate().unwrap_err().contains("two listeners"));
        d.listeners.pop();
        assert!(d.validate().is_ok());
        assert!(d.listener_key().contains("2222"));
        d.files.push(FileToken {
            id: "t".into(),
            path: "home/x".into(),
            content_b64: String::new(),
            mode: 0o600,
        });
        assert!(d.validate().is_err());
        d.files[0].path = "/home/x/.env".into();
        assert!(d.validate().is_ok());
        d.idle_secs = 0;
        assert!(d.validate().is_err());
    }
}
