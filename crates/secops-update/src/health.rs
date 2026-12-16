//! Post-flight health checks, by the box's role. They run after every OS or application
//! update and again after a reboot, and they are how no update can quietly turn the
//! hardening off: the firewall, AppArmor and the hardening sysctls of deploy/arch/harden.sh are
//! checked on every box every time, and a failure rolls the update back.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Server,
    Graylog,
    Sensor,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Server => "server",
            Role::Graylog => "graylog",
            Role::Sensor => "sensor",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "server" | "soc" => Some(Role::Server),
            "graylog" => Some(Role::Graylog),
            "sensor" => Some(Role::Sensor),
            _ => None,
        }
    }

    /// The services an OS update restarts and the health checks expect running.
    pub fn units(&self) -> &'static [&'static str] {
        match self {
            Role::Server => &["airgap-secops.service"],
            Role::Graylog => &[
                "graylog-mongodb.service",
                "graylog-datanode.service",
                "graylog-server.service",
            ],
            Role::Sensor => &["airgap-sensor.service"],
        }
    }
}

/// The sysctls deploy/arch/harden.sh sets that an update must never undo.
pub const HARDENING_SYSCTLS: &[(&str, &str)] = &[
    ("kernel.kptr_restrict", "2"),
    ("kernel.dmesg_restrict", "1"),
    ("kernel.unprivileged_bpf_disabled", "1"),
    ("net.core.bpf_jit_harden", "2"),
    ("dev.tty.ldisc_autoload", "0"),
    ("vm.unprivileged_userfaultfd", "0"),
    ("kernel.kexec_load_disabled", "1"),
    ("kernel.sysrq", "0"),
    ("kernel.perf_event_paranoid", "3"),
    ("kernel.yama.ptrace_scope", "2"),
    ("kernel.randomize_va_space", "2"),
    ("fs.protected_symlinks", "1"),
    ("fs.protected_hardlinks", "1"),
    ("fs.protected_fifos", "2"),
    ("fs.protected_regular", "2"),
    ("fs.suid_dumpable", "0"),
    ("net.ipv4.tcp_syncookies", "1"),
    ("net.ipv4.conf.all.rp_filter", "1"),
    ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"),
    ("net.ipv4.conf.all.accept_source_route", "0"),
    ("net.ipv6.conf.all.disable_ipv6", "1"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

fn check(name: &str, ok: bool, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        ok,
        detail: detail.into(),
    }
}

/// The server's own health endpoint, `GET /api/updates/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHealth {
    pub status: String,
    pub version: String,
    pub db: bool,
    pub store: bool,
}

/// What the checks read from the box. The real one runs fixed commands and reads /proc and
/// /sys; the tests use a fake.
pub trait Probes {
    fn unit_active(&self, unit: &str) -> bool;
    fn port_listening(&self, port: u16) -> bool;
    /// `nft list ruleset`, or None when it cannot be read.
    fn nft_ruleset(&self) -> Option<String>;
    fn apparmor_enabled(&self) -> bool;
    fn sysctl(&self, key: &str) -> Option<String>;
    fn time_synced(&self) -> bool;
    fn server_health(&self) -> Result<ServerHealth, String>;
    /// Graylog's load balancer status says ALIVE.
    fn graylog_alive(&self) -> Result<(), String>;
    /// Messages per second Graylog is taking in; None when no read token is configured.
    fn graylog_throughput(&self) -> Result<Option<u64>, String>;
    /// When the sensor last delivered a batch to the server.
    fn sensor_last_sent(&self) -> Option<OffsetDateTime>;
}

/// The checks every box passes, whatever its role.
pub fn base_checks(p: &dyn Probes) -> Vec<Check> {
    let mut out = vec![check(
        "ssh",
        p.unit_active("sshd.service") && p.port_listening(22),
        "sshd running and listening on 22",
    )];
    let nft = p.nft_ruleset();
    let nft_ok = nft
        .as_deref()
        .is_some_and(|r| r.contains("hook input") && r.contains("policy drop"));
    out.push(check(
        "nftables",
        nft_ok,
        if nft.is_none() {
            "the ruleset could not be read".to_owned()
        } else if nft_ok {
            "default-drop input chain loaded".to_owned()
        } else {
            "the default-drop input chain is missing".to_owned()
        },
    ));
    out.push(check(
        "apparmor",
        p.apparmor_enabled(),
        "AppArmor enabled in the kernel",
    ));
    let wrong: Vec<String> = HARDENING_SYSCTLS
        .iter()
        .filter_map(|(k, want)| {
            let have = p.sysctl(k);
            (have.as_deref().map(str::trim) != Some(want)).then(|| {
                format!(
                    "{k}={} (want {want})",
                    have.as_deref().unwrap_or("unreadable")
                )
            })
        })
        .collect();
    out.push(check(
        "sysctl",
        wrong.is_empty(),
        if wrong.is_empty() {
            format!("{} hardening settings in place", HARDENING_SYSCTLS.len())
        } else {
            wrong.join(", ")
        },
    ));
    out.push(check(
        "time",
        p.time_synced(),
        "clock synchronized by timesyncd",
    ));
    out
}

/// Every check for the role. `since` is when the update (or reboot) happened: a sensor must
/// have delivered a batch after it.
pub fn postflight(role: Role, p: &dyn Probes, since: OffsetDateTime) -> Vec<Check> {
    let mut out = base_checks(p);
    for u in role.units() {
        out.push(check(
            &format!("unit:{u}"),
            p.unit_active(u),
            format!("{u} active"),
        ));
    }
    match role {
        Role::Server => match p.server_health() {
            Ok(h) => {
                out.push(check(
                    "server",
                    h.status == "ok",
                    format!("airgap-secops {} answers over HTTPS", h.version),
                ));
                out.push(check(
                    "store",
                    h.db && h.store,
                    format!(
                        "database {}, event store {}",
                        ok_word(h.db),
                        ok_word(h.store)
                    ),
                ));
            }
            Err(e) => out.push(check("server", false, e)),
        },
        Role::Graylog => {
            out.push(match p.graylog_alive() {
                Ok(()) => check("graylog-api", true, "the API answers ALIVE"),
                Err(e) => check("graylog-api", false, e),
            });
            out.push(match p.graylog_throughput() {
                Ok(Some(n)) if n > 0 => check("graylog-ingest", true, format!("{n} msg/s")),
                Ok(Some(_)) => check("graylog-ingest", false, "no messages coming in"),
                Ok(None) => check(
                    "graylog-ingest",
                    true,
                    "not checked: no Graylog read token is configured",
                ),
                Err(e) => check("graylog-ingest", false, e),
            });
        }
        Role::Sensor => {
            let last = p.sensor_last_sent();
            out.push(check(
                "sensor-sending",
                last.is_some_and(|t| t > since),
                match last {
                    Some(t) => format!("last batch sent {t}"),
                    None => "no batch sent yet".into(),
                },
            ));
        }
    }
    out
}

fn ok_word(b: bool) -> &'static str {
    if b { "readable" } else { "unreadable" }
}

pub fn all_ok(checks: &[Check]) -> bool {
    checks.iter().all(|c| c.ok)
}

pub fn failures(checks: &[Check]) -> String {
    checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// A healthy box unless a test breaks something.
    pub struct FakeProbes {
        pub down: RefCell<Vec<String>>,
        pub sysctls: RefCell<BTreeMap<String, String>>,
        pub nft: RefCell<Option<String>>,
        pub apparmor: RefCell<bool>,
        pub server: RefCell<Result<ServerHealth, String>>,
        pub last_sent: RefCell<Option<OffsetDateTime>>,
    }

    impl Default for FakeProbes {
        fn default() -> Self {
            FakeProbes {
                down: RefCell::new(Vec::new()),
                sysctls: RefCell::new(
                    HARDENING_SYSCTLS
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ),
                nft: RefCell::new(Some(
                    "table inet filter {\n chain input {\n type filter hook input priority filter; policy drop;".into(),
                )),
                apparmor: RefCell::new(true),
                server: RefCell::new(Ok(ServerHealth {
                    status: "ok".into(),
                    version: "0.1.0".into(),
                    db: true,
                    store: true,
                })),
                last_sent: RefCell::new(Some(time::macros::datetime!(2100-01-01 0:00 UTC))),
            }
        }
    }

    impl Probes for FakeProbes {
        fn unit_active(&self, unit: &str) -> bool {
            !self.down.borrow().iter().any(|d| d == unit)
        }
        fn port_listening(&self, _port: u16) -> bool {
            true
        }
        fn nft_ruleset(&self) -> Option<String> {
            self.nft.borrow().clone()
        }
        fn apparmor_enabled(&self) -> bool {
            *self.apparmor.borrow()
        }
        fn sysctl(&self, key: &str) -> Option<String> {
            self.sysctls.borrow().get(key).cloned()
        }
        fn time_synced(&self) -> bool {
            true
        }
        fn server_health(&self) -> Result<ServerHealth, String> {
            self.server.borrow().clone()
        }
        fn graylog_alive(&self) -> Result<(), String> {
            Ok(())
        }
        fn graylog_throughput(&self) -> Result<Option<u64>, String> {
            Ok(Some(120))
        }
        fn sensor_last_sent(&self) -> Option<OffsetDateTime> {
            *self.last_sent.borrow()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeProbes;
    use super::*;

    #[test]
    fn a_healthy_box_passes_for_every_role() {
        let p = FakeProbes::default();
        let since = OffsetDateTime::now_utc();
        for r in [Role::Server, Role::Graylog, Role::Sensor] {
            let c = postflight(r, &p, since);
            assert!(all_ok(&c), "{r:?}: {}", failures(&c));
        }
    }

    #[test]
    fn hardening_that_an_update_turned_off_fails_the_check() {
        let p = FakeProbes::default();
        p.sysctls
            .borrow_mut()
            .insert("kernel.yama.ptrace_scope".into(), "0".into());
        *p.apparmor.borrow_mut() = false;
        *p.nft.borrow_mut() = Some("table inet filter { chain input { policy accept; } }".into());
        let c = postflight(Role::Sensor, &p, OffsetDateTime::now_utc());
        let f = failures(&c);
        assert!(f.contains("kernel.yama.ptrace_scope=0"), "{f}");
        assert!(f.contains("apparmor"), "{f}");
        assert!(f.contains("nftables"), "{f}");
    }

    #[test]
    fn role_checks_catch_a_dead_service() {
        let p = FakeProbes::default();
        *p.server.borrow_mut() = Err("connection refused".into());
        assert!(!all_ok(&postflight(
            Role::Server,
            &p,
            OffsetDateTime::now_utc()
        )));
        let p = FakeProbes::default();
        *p.last_sent.borrow_mut() = Some(time::macros::datetime!(2020-01-01 0:00 UTC));
        let c = postflight(Role::Sensor, &p, OffsetDateTime::now_utc());
        assert_eq!(failures(&c).split(':').next(), Some("sensor-sending"));
    }
}
