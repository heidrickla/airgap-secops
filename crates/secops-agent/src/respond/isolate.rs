//! Network isolation with an nftables table of its own. The host keeps only
//! loopback, DHCP, IPv6 neighbour discovery and its connection to the SOC.
//! The release time is kept on disk and enforced by the agent, so the host
//! comes back on time even when the server cannot be reached.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::events::rfc3339;
use crate::respond::{Ctx, Outcome, Runner};

pub const TABLE: &str = "airgap_isolate";

/// The ruleset for `nft -f -`. Creating then deleting the table first makes
/// the load replace any earlier version in one transaction.
pub fn ruleset(server: &[IpAddr], port: u16) -> String {
    let v4: Vec<String> = server
        .iter()
        .filter(|a| a.is_ipv4())
        .map(ToString::to_string)
        .collect();
    let v6: Vec<String> = server
        .iter()
        .filter(|a| a.is_ipv6())
        .map(ToString::to_string)
        .collect();
    let mut input = vec![
        "iif \"lo\" accept".to_owned(),
        "udp sport 67 udp dport 68 accept".to_owned(),
        "udp sport 547 udp dport 546 accept".to_owned(),
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept"
            .to_owned(),
    ];
    let mut output = vec![
        "oif \"lo\" accept".to_owned(),
        "udp sport 68 udp dport 67 accept".to_owned(),
        "udp sport 546 udp dport 547 accept".to_owned(),
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept"
            .to_owned(),
    ];
    if !v4.is_empty() {
        let set = v4.join(", ");
        input.push(format!(
            "ip saddr {{ {set} }} tcp sport {port} ct state established accept"
        ));
        output.push(format!("ip daddr {{ {set} }} tcp dport {port} accept"));
    }
    if !v6.is_empty() {
        let set = v6.join(", ");
        input.push(format!(
            "ip6 saddr {{ {set} }} tcp sport {port} ct state established accept"
        ));
        output.push(format!("ip6 daddr {{ {set} }} tcp dport {port} accept"));
    }
    let chain = |name: &str, hook: &str, rules: &[String]| {
        let mut s = format!(
            "\tchain {name} {{\n\t\ttype filter hook {hook} priority filter - 10; policy drop;\n"
        );
        for r in rules {
            s.push_str("\t\t");
            s.push_str(r);
            s.push('\n');
        }
        s.push_str("\t}\n");
        s
    };
    format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n{}{}{}}}\n",
        chain("input", "input", &input),
        chain("output", "output", &output),
        chain("forward", "forward", &[]),
    )
}

/// The isolation kept on disk.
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
    let tmp = dir.join("isolation.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(iso)?)?;
    std::fs::rename(&tmp, state_file(dir))
}

fn nft(runner: &dyn Runner, script: &str) -> io::Result<()> {
    let out = runner.run(
        &["nft".into(), "-f".into(), "-".into()],
        Some(script.as_bytes()),
        Duration::from_secs(20),
    )?;
    if out.code == Some(0) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Loads the rules for an isolation, new or carried over a restart.
pub fn apply(runner: &dyn Runner, iso: &Isolation) -> io::Result<()> {
    if iso.server.is_empty() {
        return Err(io::Error::other(
            "the SOC server address is unknown; isolating now would cut the agent off",
        ));
    }
    nft(runner, &ruleset(&iso.server, iso.port))
}

/// Removes the table; a table that is not there is not an error.
pub fn lift(runner: &dyn Runner, dir: &Path) -> io::Result<()> {
    nft(
        runner,
        &format!("table inet {TABLE}\ndelete table inet {TABLE}\n"),
    )?;
    match std::fs::remove_file(state_file(dir)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub fn isolate(ctx: &mut Ctx<'_>, minutes: u32) -> io::Result<Outcome> {
    let iso = Isolation {
        until: ctx.now + time::Duration::minutes(i64::from(minutes)),
        server: ctx.server.0.clone(),
        port: ctx.server.1,
    };
    apply(ctx.runner, &iso)?;
    store(&ctx.state_dir, &iso)?;
    Ok(Outcome::done(json!({
        "until": rfc3339(iso.until),
        "allowed": iso.server.iter().map(|a| format!("{a}:{}", iso.port)).collect::<Vec<_>>(),
    })))
}

pub fn release(ctx: &mut Ctx<'_>) -> io::Result<Outcome> {
    let was = load(&ctx.state_dir);
    lift(ctx.runner, &ctx.state_dir)?;
    Ok(Outcome::done(
        json!({"released": true, "was_until": was.map(|w| rfc3339(w.until))}),
    ))
}

/// Called on start and every few seconds: lifts an expired isolation, and
/// puts back one a reboot removed. Returns the isolation still in force.
pub fn enforce(
    runner: &dyn Runner,
    dir: &Path,
    now: OffsetDateTime,
    reapply: bool,
) -> Option<Isolation> {
    let iso = load(dir)?;
    if now >= iso.until {
        match lift(runner, dir) {
            Ok(()) => tracing::info!("isolation expired and was lifted"),
            Err(e) => tracing::error!(error = %e, "lifting an expired isolation failed"),
        }
        return None;
    }
    if reapply && let Err(e) = apply(runner, &iso) {
        tracing::error!(error = %e, "restoring isolation failed");
    }
    Some(iso)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::respond::tests::{FakeRunner, Harness};
    use secops_core::agent::Action;

    #[test]
    fn the_ruleset_keeps_only_the_soc_and_basics() {
        let r = ruleset(
            &["10.0.0.2".parse().unwrap(), "fd00::2".parse().unwrap()],
            8443,
        );
        assert!(r.starts_with("table inet airgap_isolate\ndelete table inet airgap_isolate\n"));
        assert_eq!(r.matches("policy drop;").count(), 3);
        assert!(r.contains("ip daddr { 10.0.0.2 } tcp dport 8443 accept"));
        assert!(r.contains("ip saddr { 10.0.0.2 } tcp sport 8443 ct state established accept"));
        assert!(r.contains("ip6 daddr { fd00::2 } tcp dport 8443 accept"));
        assert!(r.contains("iif \"lo\" accept"));
        assert!(
            !r.contains("ct state established,related accept"),
            "no blanket return path"
        );
        let v4only = ruleset(&["10.0.0.2".parse().unwrap()], 443);
        assert!(!v4only.contains("ip6 daddr"));
    }

    #[test]
    fn isolate_loads_rules_stores_the_release_time_and_release_lifts_them() {
        let mut h = Harness::new();
        let o = h.run(Action::Isolate { minutes: 60 });
        assert!(o.ok, "{:?}", o.output);
        assert_eq!(o.output["until"], "2026-12-15T13:00:00Z");
        let calls = h.runner.calls.lock().unwrap().clone();
        assert_eq!(calls[0].0, ["nft", "-f", "-"]);
        let script = String::from_utf8(calls[0].1.clone().unwrap()).unwrap();
        assert!(script.contains("ip daddr { 10.0.0.2 } tcp dport 8443 accept"));
        let iso = load(h.state.path()).unwrap();
        assert_eq!(iso.port, 8443);

        let o = h.run(Action::Release {});
        assert!(o.ok);
        assert_eq!(o.output["was_until"], "2026-12-15T13:00:00Z");
        assert!(load(h.state.path()).is_none());
        let calls = h.runner.calls.lock().unwrap().clone();
        let lift = String::from_utf8(calls[1].1.clone().unwrap()).unwrap();
        assert_eq!(
            lift,
            "table inet airgap_isolate\ndelete table inet airgap_isolate\n"
        );
    }

    #[test]
    fn isolation_lifts_itself_at_the_release_time_without_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let t0 = OffsetDateTime::from_unix_timestamp(1_765_800_000).unwrap();
        let iso = Isolation {
            until: t0 + time::Duration::minutes(30),
            server: vec!["10.0.0.2".parse().unwrap()],
            port: 8443,
        };
        store(dir.path(), &iso).unwrap();
        assert_eq!(enforce(&runner, dir.path(), t0, true), Some(iso.clone()));
        assert_eq!(
            runner.calls.lock().unwrap().len(),
            1,
            "reapplied after a restart"
        );
        assert_eq!(
            enforce(&runner, dir.path(), t0 + time::Duration::minutes(10), false),
            Some(iso)
        );
        assert!(enforce(&runner, dir.path(), t0 + time::Duration::minutes(31), false).is_none());
        assert!(load(dir.path()).is_none());
        let calls = runner.calls.lock().unwrap();
        assert!(
            String::from_utf8_lossy(calls.last().unwrap().1.as_ref().unwrap())
                .contains("delete table")
        );
    }

    #[test]
    fn isolation_refuses_when_the_server_address_is_unknown() {
        let runner = FakeRunner::default();
        let iso = Isolation {
            until: OffsetDateTime::now_utc(),
            server: vec![],
            port: 8443,
        };
        assert!(apply(&runner, &iso).is_err());
        assert!(runner.calls.lock().unwrap().is_empty());
    }
}
