//! Which event log channels the Windows agent subscribes to, with what
//! query: the built-in list, agent.toml's `[windows]` and the policy's
//! `windows` section, matched against the channels the host has.

use secops_core::agent::WindowsPolicy;

use super::config::{ChannelSpec, WindowsConfig};

/// One subscription: a channel and an XPath query over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    pub name: String,
    pub query: String,
}

/// The Security events the platform normalizes: logons, process creation,
/// services, scheduled tasks, accounts and groups, Kerberos and NTLM, log
/// clearing and audit policy changes. Ranges keep the query short.
pub const SECURITY_QUERY: &str = "*[System[(EventID=1100 or EventID=1102 or EventID=1104 \
or (EventID>=4624 and EventID<=4625) or EventID=4634 or EventID=4647 or EventID=4648 \
or EventID=4672 or (EventID>=4688 and EventID<=4689) or (EventID>=4697 and EventID<=4702) \
or EventID=4719 or (EventID>=4720 and EventID<=4767) or (EventID>=4768 and EventID<=4771) \
or EventID=4776 or EventID=4781 or EventID=4817 or (EventID>=4902 and EventID<=4912))]]";

fn spec(name: &str, query: Option<&str>, optional: bool) -> ChannelSpec {
    ChannelSpec {
        name: name.to_owned(),
        query: query.map(str::to_owned),
        optional,
    }
}

/// The built-in list.
pub fn defaults() -> Vec<ChannelSpec> {
    vec![
        spec("Security", Some(SECURITY_QUERY), false),
        spec(
            "System",
            Some("*[System[(EventID=104 or EventID=7036 or EventID=7040 or EventID=7045)]]"),
            false,
        ),
        spec("Microsoft-Windows-Sysmon/Operational", None, true),
        spec(
            "Microsoft-Windows-PowerShell/Operational",
            Some("*[System[(EventID=4103 or EventID=4104)]]"),
            true,
        ),
        spec("Windows PowerShell", None, true),
        spec("Microsoft-Windows-Windows Defender/Operational", None, true),
        spec(
            "Microsoft-Windows-TaskScheduler/Operational",
            Some(
                "*[System[(EventID=106 or EventID=129 or EventID=140 or EventID=141 or EventID=200 or EventID=201)]]",
            ),
            true,
        ),
        spec("Microsoft-Windows-WMI-Activity/Operational", None, true),
        spec("Microsoft-Windows-Bits-Client/Operational", None, true),
        spec("Microsoft-Windows-TerminalServices-*", None, true),
        spec(
            "Microsoft-Windows-DNS-Client/Operational",
            Some("*[System[(EventID=3008)]]"),
            true,
        ),
        spec("Microsoft-Windows-CodeIntegrity/Operational", None, true),
        spec("Microsoft-Windows-AppLocker/*", None, true),
    ]
}

/// Whether `name` matches a configured name or `prefix*` pattern, ignoring case.
pub fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix)),
        None => pattern.eq_ignore_ascii_case(name),
    }
}

/// What the host can collect: a channel's name and whether it is enabled.
pub trait ChannelCatalog {
    /// Every channel the host knows.
    fn names(&self) -> Vec<String>;
    /// Whether the channel exists and is enabled.
    fn enabled(&self, name: &str) -> bool;
}

/// The outcome of choosing: what to subscribe to, and what was skipped and why.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Selection {
    pub channels: Vec<Channel>,
    /// `(name, reason)` for channels left out: optional and absent, or disabled.
    pub skipped: Vec<(String, String)>,
    /// `(name, reason)` for channels that should be there and are not.
    pub missing: Vec<(String, String)>,
}

/// Picks the channels: the built-in list or the configured one, plus the
/// extra ones from agent.toml and the policy, minus the disabled names,
/// with `prefix*` names expanded against the host's channels. A channel
/// named twice keeps its last query.
pub fn select(cfg: &WindowsConfig, policy: &WindowsPolicy, host: &dyn ChannelCatalog) -> Selection {
    let mut specs: Vec<ChannelSpec> = cfg.channels.clone().unwrap_or_else(defaults);
    specs.extend(cfg.extra_channels.iter().cloned());
    specs.extend(
        policy
            .channels
            .iter()
            .map(|c| spec(&c.name, c.query.as_deref(), true)),
    );
    let disabled: Vec<&String> = cfg
        .disabled_channels
        .iter()
        .chain(&policy.disabled_channels)
        .collect();
    let mut out = Selection::default();
    let mut all_names: Option<Vec<String>> = None;
    for s in specs {
        let names: Vec<String> = if s.name.ends_with('*') {
            let all = all_names.get_or_insert_with(|| host.names());
            all.iter()
                .filter(|n| matches(&s.name, n))
                .cloned()
                .collect()
        } else {
            vec![s.name.clone()]
        };
        if names.is_empty() {
            out.skipped
                .push((s.name.clone(), "no channel on this host matches".into()));
        }
        for name in names {
            if disabled.iter().any(|d| matches(d, &name)) {
                out.skipped
                    .push((name, "disabled in the configuration".into()));
                continue;
            }
            if !host.enabled(&name) {
                let reason = "not present or not enabled on this host".to_owned();
                if s.optional || s.name.ends_with('*') {
                    out.skipped.push((name, reason));
                } else {
                    out.missing.push((name, reason));
                }
                continue;
            }
            let query = s.query.clone().unwrap_or_else(|| "*".into());
            match out
                .channels
                .iter_mut()
                .find(|c| c.name.eq_ignore_ascii_case(&name))
            {
                Some(c) => c.query = query,
                None => out.channels.push(Channel { name, query }),
            }
        }
    }
    out
}

/// The heartbeat's collector name for a channel.
pub fn collector_name(channel: &str) -> String {
    format!("winlog:{channel}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_core::agent::WinChannel;

    struct Host(Vec<&'static str>, Vec<&'static str>);

    impl ChannelCatalog for Host {
        fn names(&self) -> Vec<String> {
            self.0.iter().map(|s| (*s).to_owned()).collect()
        }
        fn enabled(&self, name: &str) -> bool {
            self.0.iter().any(|n| n.eq_ignore_ascii_case(name)) && !self.1.contains(&name)
        }
    }

    fn host() -> Host {
        Host(
            vec![
                "Security",
                "System",
                "Application",
                "Microsoft-Windows-PowerShell/Operational",
                "Windows PowerShell",
                "Microsoft-Windows-Windows Defender/Operational",
                "Microsoft-Windows-TaskScheduler/Operational",
                "Microsoft-Windows-WMI-Activity/Operational",
                "Microsoft-Windows-Bits-Client/Operational",
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                "Microsoft-Windows-DNS-Client/Operational",
                "Microsoft-Windows-CodeIntegrity/Operational",
            ],
            // The DNS client log ships disabled.
            vec!["Microsoft-Windows-DNS-Client/Operational"],
        )
    }

    fn names(s: &Selection) -> Vec<&str> {
        s.channels.iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn the_defaults_take_what_the_host_has_and_skip_the_optional_rest() {
        let s = select(
            &WindowsConfig::default(),
            &WindowsPolicy::default(),
            &host(),
        );
        assert_eq!(
            names(&s),
            [
                "Security",
                "System",
                "Microsoft-Windows-PowerShell/Operational",
                "Windows PowerShell",
                "Microsoft-Windows-Windows Defender/Operational",
                "Microsoft-Windows-TaskScheduler/Operational",
                "Microsoft-Windows-WMI-Activity/Operational",
                "Microsoft-Windows-Bits-Client/Operational",
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                "Microsoft-Windows-CodeIntegrity/Operational",
            ]
        );
        assert_eq!(s.channels[0].query, SECURITY_QUERY);
        assert!(s.missing.is_empty());
        let skipped: Vec<&str> = s.skipped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            skipped,
            [
                "Microsoft-Windows-Sysmon/Operational",
                "Microsoft-Windows-DNS-Client/Operational",
                "Microsoft-Windows-AppLocker/*",
            ]
        );
    }

    #[test]
    fn config_and_policy_add_replace_and_disable() {
        let cfg = WindowsConfig {
            extra_channels: vec![spec("Application", Some("*[System[(Level=2)]]"), false)],
            disabled_channels: vec!["Microsoft-Windows-TerminalServices-*".into()],
            ..WindowsConfig::default()
        };
        let policy = WindowsPolicy {
            channels: vec![WinChannel {
                name: "security".into(),
                query: None,
            }],
            disabled_channels: vec!["Windows PowerShell".into()],
            ..WindowsPolicy::default()
        };
        let s = select(&cfg, &policy, &host());
        let n = names(&s);
        assert!(n.contains(&"Application"));
        assert!(!n.iter().any(|c| c.contains("TerminalServices")));
        assert!(!n.contains(&"Windows PowerShell"));
        // The policy named Security again without a query: every event.
        assert_eq!(s.channels[0].query, "*");
        assert_eq!(
            n.iter()
                .filter(|c| c.eq_ignore_ascii_case("security"))
                .count(),
            1
        );

        let only = WindowsConfig {
            channels: Some(vec![
                spec("Security", None, false),
                spec("Nope/Operational", None, false),
            ]),
            ..WindowsConfig::default()
        };
        let s = select(&only, &WindowsPolicy::default(), &host());
        assert_eq!(names(&s), ["Security"]);
        assert_eq!(s.missing[0].0, "Nope/Operational");
    }

    #[test]
    fn patterns_match_by_prefix_ignoring_case() {
        assert!(matches(
            "Microsoft-Windows-AppLocker/*",
            "microsoft-windows-applocker/EXE and DLL"
        ));
        assert!(!matches(
            "Microsoft-Windows-AppLocker/*",
            "Microsoft-Windows-App"
        ));
        assert!(matches("security", "Security"));
        assert_eq!(collector_name("Security"), "winlog:Security");
    }
}
