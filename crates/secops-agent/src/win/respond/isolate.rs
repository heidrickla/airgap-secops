//! Host isolation on Windows with Windows Firewall rules (`netsh advfirewall`),
//! all named `airgap-agent isolation <n>` so they are one group to add and
//! remove. Block rules win over allow rules in Windows Firewall, so each
//! rule blocks the complement of what stays open: the SOC server's
//! addresses and port, DNS, DHCP and IPv6 neighbour discovery. The release
//! time is kept in the state directory and enforced by the agent every few
//! seconds and at start, so a host is released on time without the server,
//! and rules a reboot or an administrator removed are put back until then.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use super::{Ctx, Outcome};
use crate::win::runner::Runner;

/// The name every isolation rule starts with.
pub const RULE_PREFIX: &str = "airgap-agent isolation";
/// The most rules an isolation adds; release deletes every name up to it.
pub const MAX_RULES: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwRule {
    pub name: String,
    /// `in` or `out`.
    pub dir: &'static str,
    /// `TCP`, `UDP`, `ICMPv4` or an IP protocol number.
    pub protocol: String,
    pub remoteip: Option<String>,
    pub remoteport: Option<String>,
    pub localport: Option<String>,
}

/// Port ranges `1-65535` without the given ports, in netsh's list form.
pub fn ports_except(open: &[u16]) -> String {
    let mut open: Vec<u16> = open.iter().copied().filter(|p| *p > 0).collect();
    open.sort_unstable();
    open.dedup();
    let mut out = Vec::new();
    let mut next: u32 = 1;
    for p in open {
        let p = u32::from(p);
        if p > next {
            out.push(range(next, p - 1));
        }
        next = p + 1;
    }
    if next <= 65535 {
        out.push(range(next, 65535));
    }
    out.join(",")
}

fn range(a: u32, b: u32) -> String {
    if a == b {
        a.to_string()
    } else {
        format!("{a}-{b}")
    }
}

/// Every address except the given ones, as netsh ranges (IPv4 and IPv6).
pub fn addresses_except(keep: &[IpAddr]) -> String {
    let mut v4: Vec<u32> = keep
        .iter()
        .filter_map(|a| match a {
            IpAddr::V4(x) => Some(u32::from(*x)),
            IpAddr::V6(_) => None,
        })
        .collect();
    let mut v6: Vec<u128> = keep
        .iter()
        .filter_map(|a| match a {
            IpAddr::V6(x) => Some(u128::from(*x)),
            IpAddr::V4(_) => None,
        })
        .collect();
    v4.sort_unstable();
    v4.dedup();
    v6.sort_unstable();
    v6.dedup();
    let mut out = Vec::new();
    let mut next4: u64 = 0;
    for a in v4 {
        if u64::from(a) > next4 {
            out.push(format!(
                "{}-{}",
                std::net::Ipv4Addr::from(next4 as u32),
                std::net::Ipv4Addr::from(a - 1)
            ));
        }
        next4 = u64::from(a) + 1;
    }
    if next4 <= u64::from(u32::MAX) {
        out.push(format!(
            "{}-255.255.255.255",
            std::net::Ipv4Addr::from(next4 as u32)
        ));
    }
    let mut next6: Option<u128> = Some(0);
    for a in v6 {
        if let Some(n) = next6
            && a > n
        {
            out.push(format!(
                "{}-{}",
                std::net::Ipv6Addr::from(n),
                std::net::Ipv6Addr::from(a - 1)
            ));
        }
        next6 = a.checked_add(1);
    }
    if let Some(n) = next6 {
        out.push(format!(
            "{}-{}",
            std::net::Ipv6Addr::from(n),
            std::net::Ipv6Addr::from(u128::MAX)
        ));
    }
    out.join(",")
}

/// The rule set that leaves only the SOC channel, DNS, DHCP and IPv6
/// neighbour discovery open. Refused without a server address, since
/// isolation must never cut the agent off its SOC.
pub fn isolation_rules(server: &[IpAddr], port: u16) -> Result<Vec<FwRule>, String> {
    if server.is_empty() {
        return Err("the SOC server's address is unknown, so isolation could not keep its channel open; nothing was changed".into());
    }
    let ips: Vec<String> = server.iter().map(IpAddr::to_string).collect();
    let mut rules = vec![
        // TCP: nothing but DNS anywhere else ...
        (
            "out",
            "TCP",
            Some(addresses_except(server)),
            Some(ports_except(&[53])),
            None,
        ),
        // ... and nothing but the SOC port (and DNS) on the server.
        (
            "out",
            "TCP",
            Some(ips.join(",")),
            Some(ports_except(&[port, 53])),
            None,
        ),
        // UDP: DNS and DHCP (v4 and v6) only.
        (
            "out",
            "UDP",
            None,
            Some(ports_except(&[53, 67, 68, 546, 547])),
            None,
        ),
        ("out", "ICMPv4", None, None, None),
        // Tunnels that would carry traffic past the rules above.
        ("out", "41", None, None, None),
        ("out", "47", None, None, None),
        ("out", "50", None, None, None),
        ("in", "TCP", None, None, None),
        ("in", "UDP", None, None, Some(ports_except(&[68, 546]))),
        ("in", "ICMPv4", None, None, None),
    ];
    Ok(rules
        .drain(..)
        .enumerate()
        .map(
            |(i, (dir, protocol, remoteip, remoteport, localport))| FwRule {
                name: format!("{RULE_PREFIX} {}", i + 1),
                dir,
                protocol: protocol.to_owned(),
                remoteip,
                remoteport,
                localport,
            },
        )
        .collect())
}

/// `netsh advfirewall firewall add rule ...` for one rule.
pub fn add_argv(r: &FwRule) -> Vec<String> {
    let mut v = vec![
        "netsh.exe".to_owned(),
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", r.name),
        format!("dir={}", r.dir),
        "action=block".into(),
        format!("protocol={}", r.protocol),
        "profile=any".into(),
        "enable=yes".into(),
        "description=airgap-secops host isolation; the agent removes it at release".into(),
    ];
    if let Some(ip) = &r.remoteip {
        v.push(format!("remoteip={ip}"));
    }
    if let Some(p) = &r.remoteport {
        v.push(format!("remoteport={p}"));
    }
    if let Some(p) = &r.localport {
        v.push(format!("localport={p}"));
    }
    v
}

/// `netsh advfirewall firewall delete rule name=<n>` for every isolation rule name.
pub fn delete_argvs() -> Vec<Vec<String>> {
    (1..=MAX_RULES)
        .map(|i| {
            vec![
                "netsh.exe".to_owned(),
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={RULE_PREFIX} {i}"),
            ]
        })
        .collect()
}

/// Turns Windows Firewall on for every profile; rules do nothing while it is off.
pub fn firewall_on_argv() -> Vec<String> {
    [
        "netsh.exe",
        "advfirewall",
        "set",
        "allprofiles",
        "state",
        "on",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// An isolation in force, as kept in the state directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Isolation {
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
    pub server: Vec<IpAddr>,
    pub port: u16,
}

fn state_file(dir: &Path) -> PathBuf {
    dir.join("isolation.json")
}

pub fn load(dir: &Path) -> Option<Isolation> {
    serde_json::from_slice(&std::fs::read(state_file(dir)).ok()?).ok()
}

fn store(dir: &Path, iso: &Isolation) -> io::Result<()> {
    let tmp = state_file(dir).with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(iso)?)?;
    std::fs::rename(tmp, state_file(dir))
}

fn run(runner: &dyn Runner, argv: &[String]) -> io::Result<()> {
    let o = runner.run(argv, Duration::from_secs(30))?;
    if o.ok() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} failed: {}{}",
            argv[..argv.len().min(6)].join(" "),
            String::from_utf8_lossy(&o.stdout).trim(),
            String::from_utf8_lossy(&o.stderr).trim()
        )))
    }
}

/// Removes every isolation rule; names that are not there are fine.
pub fn remove_rules(runner: &dyn Runner) {
    for argv in delete_argvs() {
        let _ = runner.run(&argv, Duration::from_secs(30));
    }
}

/// Puts the rules in place (again): the old ones go first, so applying twice
/// leaves one set.
pub fn apply(runner: &dyn Runner, iso: &Isolation) -> io::Result<()> {
    let rules = isolation_rules(&iso.server, iso.port).map_err(io::Error::other)?;
    remove_rules(runner);
    run(runner, &firewall_on_argv())?;
    for r in &rules {
        if let Err(e) = run(runner, &add_argv(r)) {
            remove_rules(runner);
            return Err(e);
        }
    }
    Ok(())
}

pub fn isolate(ctx: &mut Ctx<'_>, minutes: u32) -> io::Result<Outcome> {
    let iso = Isolation {
        until: ctx.now + time::Duration::minutes(i64::from(minutes)),
        server: ctx.server.0.clone(),
        port: ctx.server.1,
    };
    if let Err(e) = isolation_rules(&iso.server, iso.port) {
        return Ok(Outcome::failed(e));
    }
    apply(ctx.runner, &iso)?;
    store(&ctx.state_dir, &iso)?;
    Ok(Outcome::done(json!({
        "isolated": true,
        "until": crate::win::rfc3339(iso.until),
        "server": iso.server,
        "port": iso.port,
        "rules": MAX_RULES.min(isolation_rules(&iso.server, iso.port).map_or(0, |r| r.len())),
        "method": "Windows Firewall (netsh advfirewall)",
    })))
}

pub fn release(ctx: &mut Ctx<'_>) -> io::Result<Outcome> {
    remove_rules(ctx.runner);
    let _ = std::fs::remove_file(state_file(&ctx.state_dir));
    Ok(Outcome::done(json!({"isolated": false})))
}

/// Keeps the stored isolation true: lifts it once expired, and at start
/// (after a reboot or an update) puts the rules back while it lasts.
/// Returns the isolation still in force.
pub fn enforce(
    runner: &dyn Runner,
    dir: &Path,
    now: OffsetDateTime,
    at_start: bool,
) -> Option<Isolation> {
    let iso = load(dir)?;
    if iso.until <= now {
        remove_rules(runner);
        let _ = std::fs::remove_file(state_file(dir));
        tracing::info!("isolation expired and was lifted");
        return None;
    }
    if at_start && let Err(e) = apply(runner, &iso) {
        tracing::error!(error = %e, "putting the isolation back failed");
    }
    Some(iso)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::respond::tests::Harness;
    use crate::win::runner::fake::FakeRunner;
    use secops_core::agent::Action;

    #[test]
    fn complements_leave_out_exactly_what_stays_open() {
        assert_eq!(ports_except(&[53]), "1-52,54-65535");
        assert_eq!(ports_except(&[8443, 53]), "1-52,54-8442,8444-65535");
        assert_eq!(ports_except(&[1, 65535]), "2-65534");
        assert_eq!(ports_except(&[]), "1-65535");
        let a = addresses_except(&["10.0.10.61".parse().unwrap()]);
        assert!(a.starts_with("0.0.0.0-10.0.10.60,10.0.10.62-255.255.255.255,::-"));
        assert!(a.ends_with("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
        let both = addresses_except(&["fd00::5".parse().unwrap(), "0.0.0.0".parse().unwrap()]);
        assert!(
            both.starts_with("0.0.0.1-255.255.255.255,::-fd00::4,fd00::6-"),
            "{both}"
        );
    }

    #[test]
    fn the_rule_set_keeps_the_soc_dns_and_dhcp_open() {
        let rules = isolation_rules(&["10.0.10.61".parse().unwrap()], 8443).unwrap();
        assert!(rules.len() <= MAX_RULES);
        assert!(rules.iter().all(|r| r.name.starts_with(RULE_PREFIX)));
        let soc = &rules[1];
        assert_eq!(soc.remoteip.as_deref(), Some("10.0.10.61"));
        assert_eq!(soc.remoteport.as_deref(), Some("1-52,54-8442,8444-65535"));
        let udp = rules
            .iter()
            .find(|r| r.dir == "out" && r.protocol == "UDP")
            .unwrap();
        assert_eq!(
            udp.remoteport.as_deref(),
            Some("1-52,54-66,69-545,548-65535")
        );
        let argv = add_argv(&rules[0]);
        assert_eq!(
            &argv[..5],
            ["netsh.exe", "advfirewall", "firewall", "add", "rule"]
        );
        assert!(argv.contains(&"action=block".to_owned()));
        assert!(isolation_rules(&[], 8443).is_err());
    }

    #[test]
    fn isolation_applies_rules_and_lifts_itself_at_expiry() {
        let h = Harness::new();
        let o = h.run(Action::Isolate { minutes: 30 });
        assert!(o.ok, "{}", o.output);
        let lines = h.runner.lines();
        let adds = lines.iter().filter(|l| l.contains(" add rule ")).count();
        assert_eq!(adds, 10);
        assert!(
            lines
                .iter()
                .any(|l| l == "netsh.exe advfirewall set allprofiles state on")
        );
        let iso = load(h.state.path()).unwrap();
        assert_eq!(iso.until, h.now + time::Duration::minutes(30));

        // At start (a reboot) inside the window the rules go back on.
        let r = FakeRunner::default();
        assert!(
            enforce(
                &r,
                h.state.path(),
                h.now + time::Duration::minutes(10),
                true
            )
            .is_some()
        );
        assert_eq!(
            r.lines()
                .iter()
                .filter(|l| l.contains(" add rule "))
                .count(),
            10
        );
        // A periodic check does not touch them.
        let r = FakeRunner::default();
        assert!(
            enforce(
                &r,
                h.state.path(),
                h.now + time::Duration::minutes(11),
                false
            )
            .is_some()
        );
        assert!(r.lines().is_empty());
        // After the window: every rule name is deleted, the state goes.
        let r = FakeRunner::default();
        assert!(
            enforce(
                &r,
                h.state.path(),
                h.now + time::Duration::minutes(31),
                false
            )
            .is_none()
        );
        assert_eq!(
            r.lines()
                .iter()
                .filter(|l| l.contains(" delete rule "))
                .count(),
            MAX_RULES
        );
        assert!(load(h.state.path()).is_none());
    }

    #[test]
    fn a_failed_rule_rolls_the_isolation_back() {
        let mut h = Harness::new();
        h.runner.answers.push((
            "netsh.exe advfirewall firewall add rule name=airgap-agent isolation 3",
            crate::win::runner::RunOutput {
                code: Some(1),
                ..Default::default()
            },
        ));
        let o = h.run(Action::Isolate { minutes: 5 });
        assert!(!o.ok);
        assert!(load(h.state.path()).is_none());
        let deletes = h
            .runner
            .lines()
            .iter()
            .filter(|l| l.contains(" delete rule "))
            .count();
        assert_eq!(deletes, 2 * MAX_RULES, "cleared before and after");
        let o = h.run(Action::Release {});
        assert!(o.ok);
    }
}
