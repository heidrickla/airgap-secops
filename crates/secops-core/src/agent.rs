//! The endpoint agent protocol (docs/DESIGN-XDR.md, "Agent protocol"): the
//! JSON bodies of `/api/agent/*`, the response actions and the policy. Both
//! the server (secops-edr) and the agent (secops-agent) speak these types, so the
//! two sides cannot drift apart.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The `Authorization` scheme: `Agent <agent_id>:<secret>`.
pub const AUTH_SCHEME: &str = "Agent";

/// Seconds between heartbeats.
pub const HEARTBEAT_SECS: u64 = 30;

/// Ends the machine id a network sensor enrolls with. A computer that runs both the sensor
/// and the agent has two records, and the server knows which one is which.
pub const SENSOR_SUFFIX: &str = ":sensor";

/// The stable id of one process on one host: hex of the first 16 bytes of
/// sha256 over `agent_id:boot_id:pid:start_ticks`. The boot id and the start
/// time in clock ticks since boot make it unique across pid reuse and reboots.
pub fn entity_id(agent_id: &str, boot_id: &str, pid: u32, start_ticks: u64) -> String {
    let mut h = Sha256::new();
    h.update(format!("{agent_id}:{boot_id}:{pid}:{start_ticks}").as_bytes());
    let d = h.finalize();
    d[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub hostname: String,
    pub machine_id: String,
    pub os: String,
    pub kernel: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub secret: String,
    pub policy: Policy,
    pub policy_version: String,
}

/// What the agent reports about itself in each heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentStats {
    /// Agent CPU use over the last interval, percent of one core.
    pub cpu_percent: f64,
    pub rss_bytes: u64,
    pub events_sent: u64,
    /// Events waiting in the disk buffer.
    pub buffered: u64,
    /// Events the full disk buffer dropped, oldest first, since the agent started.
    pub dropped: u64,
    /// Events per collector since the agent started.
    pub collectors: std::collections::BTreeMap<String, u64>,
    /// Collectors that could not start, with the reason.
    pub errors: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Heartbeat {
    pub version: String,
    pub uptime_s: u64,
    #[serde(default)]
    pub stats: AgentStats,
    #[serde(default)]
    pub isolated: bool,
    /// When an isolation lifts by itself (RFC 3339), while isolated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated_until: Option<String>,
    #[serde(default)]
    pub policy_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub commands: Vec<Command>,
    pub policy_version: String,
    /// A release the agent's update ring is on, when the agent is not on it yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateOffer>,
}

/// An agent update offer. The agent fetches the signed manifest, checks it against the
/// release key pinned at install, then fetches its binary and checks the sha256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOffer {
    pub version: String,
    /// The bundle's sha256, its name on the server.
    pub bundle: String,
    pub rollout: String,
    /// Going back to an older version on purpose.
    #[serde(default)]
    pub rollback: bool,
}

/// One queued response action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Command {
    pub id: String,
    #[serde(flatten)]
    pub action: Action,
}

/// Response actions and their arguments, as `{"action": .., "args": {..}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", content = "args", rename_all = "snake_case")]
pub enum Action {
    /// Cut the host off except for the SOC channel, lifting after `minutes`.
    Isolate {
        minutes: u32,
    },
    Release {},
    /// Kill a process, but only if `pid` still is the process `entity_id` names.
    Kill {
        pid: u32,
        entity_id: String,
    },
    Quarantine {
        path: String,
    },
    Restore {
        quarantine_id: String,
    },
    CollectFile {
        path: String,
    },
    Triage {},
    YaraScan {
        paths: Vec<String>,
        #[serde(default)]
        rule_ids: Vec<String>,
    },
    /// An allowlisted command by name; `arg` fills its one parameter, if it has one.
    Live {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arg: Option<String>,
    },
    /// Packets of one flow from the sensor module's ring. `pcap_extract` is
    /// accepted as another name for it.
    #[serde(alias = "pcap_extract")]
    Pcap {
        community_id: String,
        from: String,
        to: String,
    },
    Inventory {},
    /// Runs one detection test of the secops-emulate library by its id;
    /// `marker` names the files it makes. Refused unless the policy's
    /// `emulate.enabled` is on.
    Emulate {
        test_id: String,
        marker: String,
    },
    /// A live hunt (secops-hunt query text), answered from the agent's own
    /// collectors. Zero limits mean the agent's defaults.
    Hunt {
        query: String,
        #[serde(default)]
        max_rows: u32,
        #[serde(default)]
        timeout_secs: u32,
    },
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::Isolate { .. } => "isolate",
            Action::Release {} => "release",
            Action::Kill { .. } => "kill",
            Action::Quarantine { .. } => "quarantine",
            Action::Restore { .. } => "restore",
            Action::CollectFile { .. } => "collect_file",
            Action::Triage {} => "triage",
            Action::YaraScan { .. } => "yara_scan",
            Action::Live { .. } => "live",
            Action::Pcap { .. } => "pcap",
            Action::Inventory {} => "inventory",
            Action::Emulate { .. } => "emulate",
            Action::Hunt { .. } => "hunt",
        }
    }

    /// Builds an action from its name and JSON arguments.
    pub fn parse(name: &str, args: Value) -> Result<Action, String> {
        let args = if args.is_null() {
            Value::Object(Default::default())
        } else {
            args
        };
        serde_json::from_value(serde_json::json!({"action": name, "args": args}))
            .map_err(|e| format!("action {name:?}: {e}"))
    }

    /// The arguments alone, as stored and shown.
    pub fn args(&self) -> Value {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.get("args").cloned())
            .unwrap_or(Value::Object(Default::default()))
    }

    /// Checks the arguments a well-formed command needs.
    pub fn validate(&self) -> Result<(), String> {
        let abs = |p: &str| {
            if (p.starts_with('/') || is_windows_absolute(p))
                && !p.contains('\0')
                && p.len() <= 4096
            {
                Ok(())
            } else {
                Err(format!("{p:?} is not an absolute path"))
            }
        };
        match self {
            Action::Isolate { minutes } if !(1..=10_080).contains(minutes) => {
                Err("isolation lasts 1 to 10080 minutes".into())
            }
            Action::Kill { pid, entity_id } if *pid <= 1 || entity_id.len() != 32 => {
                Err("kill needs a pid above 1 and the process entity_id".into())
            }
            Action::Quarantine { path } | Action::CollectFile { path } => abs(path),
            Action::Restore { quarantine_id } if !is_token(quarantine_id) => {
                Err("quarantine_id is not an id".into())
            }
            Action::YaraScan { paths, .. } => {
                if paths.is_empty() {
                    return Err("yara_scan needs at least one path".into());
                }
                paths.iter().try_for_each(|p| abs(p))
            }
            Action::Live { command, arg } => {
                if !is_token(command) {
                    return Err("live takes a command name".into());
                }
                match arg {
                    Some(a) if !is_token(a) => {
                        Err("a live command argument is letters, digits and . _ - @ only".into())
                    }
                    _ => Ok(()),
                }
            }
            Action::Emulate { test_id, marker } => {
                let marker_ok = (6..=32).contains(&marker.len())
                    && marker
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
                if !is_token(test_id) {
                    Err("emulate takes a test id".into())
                } else if !marker_ok {
                    Err("an emulate marker is 6 to 32 lowercase letters and digits".into())
                } else {
                    Ok(())
                }
            }
            Action::Hunt {
                query,
                max_rows,
                timeout_secs,
            } => {
                if query.trim().is_empty() || query.len() > 8192 || query.contains('\0') {
                    Err("a hunt is a query of 1 to 8192 bytes".into())
                } else if *max_rows > 100_000 || *timeout_secs > 600 {
                    Err("a hunt returns at most 100000 rows and runs at most 600 seconds".into())
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }
}

/// A Windows absolute path on a drive: `C:\Users\x`. UNC and device paths
/// (`\\server\share`, `\\?\`) are not taken: a response action works on local files.
pub fn is_windows_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// A short word of letters, digits and `._-@`: names and ids that reach argv.
pub fn is_token(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':'))
}

/// `POST /api/agent/commands/{id}/result`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandResult {
    /// `done` or `failed`.
    pub status: String,
    #[serde(default)]
    pub output: Value,
}

/// The policy an agent runs under. Every section has defaults, so an empty
/// object is a working policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub telemetry: Telemetry,
    pub fim: Fim,
    pub canary: Canary,
    pub ransomware: Ransomware,
    pub live: Live,
    pub yara: Yara,
    /// Settings for the optional network sensor module, owned by that module.
    pub sensor: Value,
    /// Largest file `collect_file` uploads.
    pub collect_max_bytes: u64,
    /// Decoy listeners and honeytoken files; the server fills it in per agent.
    pub deception: crate::deception::Deception,
    /// Detection tests (`emulate`): off unless an admin turns them on,
    /// normally in one test agent's own policy.
    pub emulate: Emulate,
    /// Live hunts (secops-hunt).
    pub hunt: Hunt,
    /// What the agent leaves out before sending (noise filtering at the edge).
    #[serde(skip_serializing_if = "crate::edge::EdgeFilter::is_empty")]
    pub edge_filter: crate::edge::EdgeFilter,
    /// What the Windows agent does beyond the sections above.
    pub windows: WindowsPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            telemetry: Telemetry::default(),
            fim: Fim::default(),
            canary: Canary::default(),
            ransomware: Ransomware::default(),
            live: Live::default(),
            yara: Yara::default(),
            sensor: Value::Null,
            collect_max_bytes: 50 * 1024 * 1024,
            deception: Default::default(),
            emulate: Emulate::default(),
            hunt: Hunt::default(),
            edge_filter: crate::edge::EdgeFilter::default(),
            windows: WindowsPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Telemetry {
    pub process: bool,
    pub network: bool,
    pub file: bool,
    pub auth: bool,
    pub modules: bool,
    /// Seconds between socket table polls.
    pub network_poll_secs: u64,
}

impl Default for Telemetry {
    fn default() -> Self {
        Telemetry {
            process: true,
            network: true,
            file: true,
            auth: true,
            modules: true,
            network_poll_secs: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fim {
    /// Directories and files watched for change (inotify), not recursive;
    /// `*` in a path part matches every entry there (`/home/*/.ssh`).
    pub paths: Vec<String>,
    /// Files whose reads are reported with the reading process (fanotify);
    /// a trailing `*` in the last path part matches by prefix.
    pub read_paths: Vec<String>,
    /// Files larger than this are reported without a hash.
    pub hash_max_bytes: u64,
}

impl Default for Fim {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect();
        Fim {
            paths: s(&[
                "/etc",
                "/etc/ssh",
                "/etc/sudoers.d",
                "/etc/cron.d",
                "/etc/cron.daily",
                "/etc/cron.hourly",
                "/etc/cron.weekly",
                "/etc/cron.monthly",
                "/etc/profile.d",
                "/etc/systemd/system",
                "/usr/lib/systemd/system",
                "/var/spool/cron",
                "/root",
                "/root/.ssh",
                "/home/*",
                "/home/*/.ssh",
                "/home/*/.config/systemd/user",
                "/usr/local/bin",
                "/usr/local/sbin",
            ]),
            read_paths: s(&[
                "/etc/shadow",
                "/etc/gshadow",
                "/root/.ssh/id_*",
                "/home/*/.ssh/id_*",
            ]),
            hash_max_bytes: 32 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Canary {
    /// Decoy files the agent creates when missing and watches for any open.
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ransomware {
    pub enabled: bool,
    /// Trees watched for write bursts.
    pub paths: Vec<String>,
    pub window_secs: u64,
    /// High-entropy rewrites by one process within the window that count as a burst.
    pub min_files: u32,
    /// Shannon entropy, bits per byte, above which written content looks encrypted.
    pub min_entropy: f64,
    /// Kill the process when a burst is seen.
    pub kill: bool,
}

impl Default for Ransomware {
    fn default() -> Self {
        Ransomware {
            enabled: true,
            paths: vec!["/home".into(), "/srv".into(), "/root".into()],
            window_secs: 10,
            min_files: 20,
            min_entropy: 7.5,
            kill: false,
        }
    }
}

/// The policy switch for detection tests. Every test is a fixed procedure in
/// the agent (secops-emulate); the server names one by id.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Emulate {
    pub enabled: bool,
    /// Test ids this agent may run; empty allows every test in the library.
    pub allowed: Vec<String>,
    /// Allows tests that send packets beyond the loopback interface (a DNS
    /// lookup through the configured resolver).
    pub allow_network: bool,
}

impl Emulate {
    /// Whether the policy lets this agent run `test_id`.
    pub fn permits(&self, test_id: &str) -> bool {
        self.enabled && (self.allowed.is_empty() || self.allowed.iter().any(|a| a == test_id))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Live {
    /// Live-response command names the agent may run; each has a fixed argv in the agent.
    pub allowed: Vec<String>,
}

impl Default for Live {
    fn default() -> Self {
        Live {
            allowed: [
                "ps",
                "sockets",
                "who",
                "last",
                "uptime",
                "df",
                "ip-addr",
                "ip-route",
                "lsmod",
                "failed-units",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Yara {
    /// Rules the server fills in from its provider; operators do not edit them here.
    pub rules: Vec<YaraRule>,
    /// Scan executables as they start.
    pub scan_new_executables: bool,
    /// Files larger than this are skipped.
    pub max_file_bytes: u64,
}

impl Default for Yara {
    fn default() -> Self {
        Yara {
            rules: Vec::new(),
            scan_new_executables: false,
            max_file_bytes: 64 * 1024 * 1024,
        }
    }
}

/// What live hunts may do on the agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hunt {
    /// The agent answers hunts at all.
    pub enabled: bool,
    /// Hunts may read shell history lines (`shell_history.command`); off,
    /// they see only file metadata and line counts.
    pub shell_history_content: bool,
    /// Most rows one hunt returns, whatever it asks for.
    pub max_rows: u32,
    /// Longest one hunt may run.
    pub max_seconds: u32,
}

impl Default for Hunt {
    fn default() -> Self {
        Hunt {
            enabled: true,
            shell_history_content: false,
            max_rows: 10_000,
            max_seconds: 120,
        }
    }
}

/// The Windows agent's policy: event log channels beyond its built-in list,
/// and the Windows paths of its file watches (the `fim`, `canary` and
/// `ransomware` sections name Linux paths).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowsPolicy {
    /// Channels to collect as well, each with an optional XPath query (all events when none).
    pub channels: Vec<WinChannel>,
    /// Built-in channels to leave out, by name.
    pub disabled_channels: Vec<String>,
    /// Trees watched for ransomware write bursts.
    pub ransomware_paths: Vec<String>,
    /// Decoy files the agent creates when missing and watches for any change.
    pub canary_paths: Vec<String>,
}

impl Default for WindowsPolicy {
    fn default() -> Self {
        WindowsPolicy {
            channels: Vec::new(),
            disabled_channels: Vec::new(),
            ransomware_paths: vec!["C:\\Users".into()],
            canary_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WinChannel {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YaraRule {
    pub id: String,
    pub name: String,
    pub source: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn entity_ids_are_32_hex_and_differ_by_start_time() {
        let a = entity_id("ag1", "boot", 42, 100);
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(a, entity_id("ag1", "boot", 42, 100));
        assert_ne!(a, entity_id("ag1", "boot", 42, 101));
        assert_ne!(a, entity_id("ag2", "boot", 42, 100));
    }

    #[test]
    fn commands_use_the_action_and_args_wire_form() {
        let c = Command {
            id: "c1".into(),
            action: Action::Isolate { minutes: 60 },
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(
            v,
            json!({"id": "c1", "action": "isolate", "args": {"minutes": 60}})
        );
        let back: Command = serde_json::from_value(v).unwrap();
        assert_eq!(back, c);
        let r: Command =
            serde_json::from_value(json!({"id": "c2", "action": "release", "args": {}})).unwrap();
        assert_eq!(r.action, Action::Release {});
        assert_eq!(
            Action::parse("triage", Value::Null).unwrap(),
            Action::Triage {}
        );
        assert!(Action::parse("format_disk", json!({})).is_err());
        let p = Action::parse(
            "pcap_extract",
            json!({"community_id": "1:abc=", "from": "a", "to": "b"}),
        )
        .unwrap();
        assert_eq!(p.name(), "pcap");
    }

    #[test]
    fn emulate_takes_a_test_id_and_a_marker_and_is_off_by_default() {
        let a = Action::parse(
            "emulate",
            json!({"test_id": "cron-file", "marker": "abc123def456"}),
        )
        .unwrap();
        assert_eq!(a.name(), "emulate");
        assert!(a.validate().is_ok());
        for (id, marker) in [
            ("cron-file", "ABC123"),
            ("cron-file", "abc"),
            ("x; rm", "abc123"),
            ("cron-file", "../../x"),
        ] {
            let bad = Action::Emulate {
                test_id: id.into(),
                marker: marker.into(),
            };
            assert!(bad.validate().is_err(), "{id} {marker}");
        }
        let p = Policy::default();
        assert!(!p.emulate.enabled && !p.emulate.permits("cron-file"));
        let on = Emulate {
            enabled: true,
            allowed: vec![],
            allow_network: false,
        };
        assert!(on.permits("cron-file"));
        let some = Emulate {
            enabled: true,
            allowed: vec!["canary-read".into()],
            allow_network: false,
        };
        assert!(some.permits("canary-read") && !some.permits("cron-file"));
        let old: Policy = serde_json::from_value(json!({"live": {"allowed": ["ps"]}})).unwrap();
        assert!(
            !old.emulate.enabled,
            "a policy stored before emulate existed keeps it off"
        );
    }

    #[test]
    fn validation_refuses_relative_paths_and_shell_words() {
        assert!(
            Action::Quarantine {
                path: "etc/passwd".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            Action::Live {
                command: "ps".into(),
                arg: Some("x; rm -rf /".into())
            }
            .validate()
            .is_err()
        );
        assert!(
            Action::Live {
                command: "-rf".into(),
                arg: None
            }
            .validate()
            .is_err()
        );
        assert!(Action::Isolate { minutes: 0 }.validate().is_err());
        assert!(
            Action::Kill {
                pid: 1,
                entity_id: "0".repeat(32)
            }
            .validate()
            .is_err()
        );
        assert!(
            Action::Kill {
                pid: 99,
                entity_id: "0".repeat(32)
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn windows_paths_are_absolute_paths_too() {
        for p in ["C:\\Users\\bob\\evil.exe", "d:/data/x"] {
            assert!(
                Action::Quarantine { path: p.into() }.validate().is_ok(),
                "{p}"
            );
        }
        for p in [
            "evil.exe",
            "C:evil.exe",
            "\\\\server\\share\\x",
            "\\\\?\\C:\\x",
        ] {
            assert!(
                Action::Quarantine { path: p.into() }.validate().is_err(),
                "{p}"
            );
        }
        let p: Policy =
            serde_json::from_value(json!({"windows": {"channels": [{"name": "Application"}]}}))
                .unwrap();
        assert_eq!(p.windows.channels[0].name, "Application");
        assert_eq!(p.windows.ransomware_paths, ["C:\\Users"]);
    }

    #[test]
    fn an_empty_policy_is_the_default_one() {
        let p: Policy = serde_json::from_value(json!({})).unwrap();
        assert_eq!(p, Policy::default());
        assert!(p.telemetry.process && p.ransomware.min_files > 0);
        let partial: Policy =
            serde_json::from_value(json!({"ransomware": {"kill": true}})).unwrap();
        assert!(partial.ransomware.kill);
        assert_eq!(partial.ransomware.window_secs, 10);
    }

    #[test]
    fn hunts_travel_as_an_action_and_their_policy_defaults_to_metadata_only() {
        let a = Action::parse("hunt", json!({"query": "select pid from processes"})).unwrap();
        assert_eq!(a.name(), "hunt");
        assert_eq!(
            a.args(),
            json!({"query": "select pid from processes", "max_rows": 0, "timeout_secs": 0})
        );
        assert!(a.validate().is_ok());
        assert!(
            Action::parse("hunt", json!({"query": " "}))
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            Action::parse("hunt", json!({"query": "x", "timeout_secs": 601}))
                .unwrap()
                .validate()
                .is_err()
        );
        let p = Policy::default();
        assert!(p.hunt.enabled && !p.hunt.shell_history_content);
        let off: Policy = serde_json::from_value(json!({"hunt": {"enabled": false}})).unwrap();
        assert!(!off.hunt.enabled);
        assert_eq!(off.hunt.max_rows, 10_000);
    }
}
