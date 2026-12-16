//! The built-in hunt pack for Linux hosts. Each is a saved hunt the server
//! offers read-only; operators run them as they are, schedule them (the
//! `diff` ones are meant for a schedule that alerts on new rows), or copy
//! one to edit.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PackHunt {
    /// Stable id, `builtin-<name>`.
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub query: &'static str,
    /// Severity of the alert a diff schedule raises.
    pub severity: &'static str,
    /// Meant to run on a schedule and alert on new rows.
    pub diff: bool,
    /// Suggested schedule, minutes.
    pub interval_minutes: u32,
    pub techniques: &'static [&'static str],
}

pub static PACK: &[PackHunt] = &[
    PackHunt {
        id: "builtin-listening-ports",
        name: "Listening ports",
        description: "Every listening socket with its process. Scheduled with diff, a new listener on any host raises an alert.",
        query: "select proto, address, port, process, exe, user from listening_ports",
        severity: "medium",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1571", "T1205"],
    },
    PackHunt {
        id: "builtin-listening-unusual-ports",
        name: "Listeners on all interfaces outside the usual ports",
        description: "Services bound to every address on a port other than SSH, DNS, HTTP and HTTPS.",
        query: "select proto, address, port, process, exe, user from listening_ports where address in ('0.0.0.0', '::') and port not in (22, 53, 80, 443)",
        severity: "low",
        diff: false,
        interval_minutes: 360,
        techniques: &["T1571"],
    },
    PackHunt {
        id: "builtin-suid-binaries",
        name: "SUID and SGID binaries",
        description: "Every set-user-id or set-group-id file. Scheduled with diff, a new one raises an alert: a classic way to keep root.",
        query: "select path, user, mode, size, sha256 from suid_binaries",
        severity: "high",
        diff: true,
        interval_minutes: 360,
        techniques: &["T1548.001"],
    },
    PackHunt {
        id: "builtin-suid-unexpected-place",
        name: "SUID binaries outside the system directories",
        description: "Set-user-id files outside /usr/bin, /usr/sbin, /usr/lib and /usr/libexec, such as in home or temporary directories.",
        query: "select path, user, mode, mtime from suid_binaries where suid = true and not (path glob '/usr/bin/*' or path glob '/usr/sbin/*' or path glob '/usr/lib/**' or path glob '/usr/libexec/**' or path glob '/bin/*' or path glob '/sbin/*')",
        severity: "high",
        diff: false,
        interval_minutes: 360,
        techniques: &["T1548.001"],
    },
    PackHunt {
        id: "builtin-authorized-keys",
        name: "SSH authorized keys",
        description: "Every key that can log in, by account. Scheduled with diff, a new key raises an alert.",
        query: "select user, path, key_type, fingerprint, comment, options from authorized_keys",
        severity: "high",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1098.004"],
    },
    PackHunt {
        id: "builtin-authorized-keys-non-admin",
        name: "SSH keys on accounts that are not admins",
        description: "Authorized keys of accounts that are not root and not in wheel, sudo or admin: service accounts rarely need one.",
        query: "select user, uid, path, fingerprint, comment from authorized_keys where admin = false",
        severity: "medium",
        diff: false,
        interval_minutes: 360,
        techniques: &["T1098.004"],
    },
    PackHunt {
        id: "builtin-authorized-keys-forced",
        name: "SSH keys with forced commands or in authorized_keys2",
        description: "Keys with options such as command= or environment=, and keys in the rarely used authorized_keys2, both used to hide access.",
        query: "select user, path, options, fingerprint from authorized_keys where options regex 'command=|environment=|permitopen=' or path like '%authorized_keys2'",
        severity: "medium",
        diff: false,
        interval_minutes: 360,
        techniques: &["T1098.004"],
    },
    PackHunt {
        id: "builtin-cron-entries",
        name: "Cron entries",
        description: "Every system and user cron entry. Scheduled with diff, a new one raises an alert.",
        query: "select path, user, schedule, command from crontab",
        severity: "medium",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1053.003"],
    },
    PackHunt {
        id: "builtin-cron-suspicious",
        name: "Cron entries that download or run from temporary places",
        description: "Cron commands with curl, wget, netcat, base64, reverse shells or paths in /tmp and /dev/shm.",
        query: "select path, user, schedule, command from crontab where command regex '(?i)(curl|wget|\\bnc\\b|ncat|socat|base64|/dev/tcp|bash -i|python[0-9.]* -c|/tmp/|/dev/shm/|/var/tmp/)'",
        severity: "high",
        diff: false,
        interval_minutes: 60,
        techniques: &["T1053.003", "T1105"],
    },
    PackHunt {
        id: "builtin-kernel-modules-out-of-tree",
        name: "Kernel modules not from the kernel tree",
        description: "Loaded modules built outside the kernel tree or loaded unsigned; distribution kernels ship in-tree modules, so these come from DKMS, vendors or rootkits.",
        query: "select name, size, taint, state, used_by from kernel_modules where out_of_tree = true or unsigned = true",
        severity: "high",
        diff: false,
        interval_minutes: 360,
        techniques: &["T1547.006", "T1014"],
    },
    PackHunt {
        id: "builtin-kernel-modules",
        name: "Loaded kernel modules",
        description: "Every loaded module. Scheduled with diff, a newly loaded one raises an alert.",
        query: "select name, taint from kernel_modules",
        severity: "medium",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1547.006"],
    },
    PackHunt {
        id: "builtin-processes-from-temp",
        name: "Processes running from temporary directories",
        description: "Executables in /tmp, /var/tmp or /dev/shm: droppers and miners like them because anyone can write there.",
        query: "select pid, ppid, name, exe, cmdline, user, start_time from processes where exe glob '/tmp/**' or exe glob '/var/tmp/**' or exe glob '/dev/shm/**'",
        severity: "high",
        diff: false,
        interval_minutes: 30,
        techniques: &["T1059", "T1036"],
    },
    PackHunt {
        id: "builtin-processes-deleted-binary",
        name: "Processes whose binary was deleted",
        description: "Running processes whose executable is gone from disk: fileless malware and self-deleting droppers, or a service not restarted after an upgrade.",
        query: "select pid, name, exe, cmdline, user, start_time from processes where deleted = true",
        severity: "high",
        diff: false,
        interval_minutes: 30,
        techniques: &["T1070.004", "T1620"],
    },
    PackHunt {
        id: "builtin-shells-with-network",
        name: "Shells and relays holding network connections",
        description: "Shells, netcat and socat with an established connection: the shape of a reverse shell.",
        query: "select pid, process, exe, local_port, remote_address, remote_port, user from connections where state = 'established' and process in ('bash', 'sh', 'dash', 'zsh', 'ksh', 'nc', 'ncat', 'netcat', 'socat')",
        severity: "high",
        diff: false,
        interval_minutes: 15,
        techniques: &["T1059.004"],
    },
    PackHunt {
        id: "builtin-packages-changed-last-day",
        name: "Packages installed or upgraded in the last day",
        description: "Package changes in the last 24 hours, to line up with change windows.",
        query: "select name, version, manager, installed from packages where age_seconds < 86400",
        severity: "info",
        diff: false,
        interval_minutes: 1440,
        techniques: &[],
    },
    PackHunt {
        id: "builtin-uid-zero-accounts",
        name: "Accounts with uid 0 other than root",
        description: "A second root account is a backdoor.",
        query: "select name, uid, gid, home, shell from users where uid = 0 and name != 'root'",
        severity: "critical",
        diff: false,
        interval_minutes: 60,
        techniques: &["T1136.001"],
    },
    PackHunt {
        id: "builtin-login-accounts",
        name: "Accounts with a login shell",
        description: "Accounts that can log in. Scheduled with diff, a new one raises an alert.",
        query: "select name, uid, shell, password_set from users where login_shell = true",
        severity: "medium",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1136.001"],
    },
    PackHunt {
        id: "builtin-admin-groups",
        name: "Members of the admin groups",
        description: "Who is in wheel, sudo, admin and docker (docker membership is root on the host). Scheduled with diff, a change raises an alert.",
        query: "select name, gid, members from groups where name in ('wheel', 'sudo', 'admin', 'docker', 'root')",
        severity: "high",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1098"],
    },
    PackHunt {
        id: "builtin-systemd-units-local",
        name: "Locally added systemd units",
        description: "Unit files an administrator or an attacker added under /etc/systemd/system, and user units. Scheduled with diff, a new one raises an alert.",
        query: "select name, path, scope, user, exec_start, enabled from systemd_units where path glob '/etc/systemd/system/*' or scope = 'user'",
        severity: "medium",
        diff: true,
        interval_minutes: 60,
        techniques: &["T1543.002"],
    },
    PackHunt {
        id: "builtin-systemd-suspicious-exec",
        name: "Services that run from temporary places or download",
        description: "Unit ExecStart lines pointing into /tmp or /dev/shm, or calling curl, wget or a shell one-liner.",
        query: "select name, path, exec_start from systemd_units where exec_start regex '(?i)(/tmp/|/dev/shm/|/var/tmp/|curl |wget |bash -c|sh -c|base64)'",
        severity: "high",
        diff: false,
        interval_minutes: 60,
        techniques: &["T1543.002"],
    },
    PackHunt {
        id: "builtin-ld-preload",
        name: "A global ld.so.preload",
        description: "/etc/ld.so.preload loads a library into every process; it is rarely legitimate and a favourite of userland rootkits.",
        query: "select path, size, mtime, sha256 from file where path = '/etc/ld.so.preload'",
        severity: "high",
        diff: false,
        interval_minutes: 60,
        techniques: &["T1574.006"],
    },
    PackHunt {
        id: "builtin-emptied-shell-history",
        name: "Emptied or redirected shell histories",
        description: "History files that are empty or point at /dev/null, a common step to hide what was typed. Metadata only.",
        query: "select user, path, size, line_count, link_target from shell_history where line_count = 0 or link_target is not null",
        severity: "medium",
        diff: false,
        interval_minutes: 360,
        techniques: &["T1070.003"],
    },
    PackHunt {
        id: "builtin-temp-mounts-exec",
        name: "Temporary mounts that allow execution",
        description: "/tmp, /var/tmp and /dev/shm mounted without noexec, which hardened hosts set.",
        query: "select path, type, options from mounts where path in ('/tmp', '/var/tmp', '/dev/shm') and options not like '%noexec%'",
        severity: "low",
        diff: false,
        interval_minutes: 1440,
        techniques: &[],
    },
    PackHunt {
        id: "builtin-privileged-containers",
        name: "Privileged containers",
        description: "Docker containers started with --privileged, which can take over the host.",
        query: "select id, name, image, running from docker_containers where privileged = true",
        severity: "medium",
        diff: true,
        interval_minutes: 360,
        techniques: &["T1611"],
    },
    PackHunt {
        id: "builtin-os-info",
        name: "Operating system and kernel",
        description: "The OS release, kernel and uptime of every host.",
        query: "select pretty_name, kernel, hostname, uptime_seconds from os_info",
        severity: "info",
        diff: false,
        interval_minutes: 1440,
        techniques: &[],
    },
];

pub fn get(id: &str) -> Option<&'static PackHunt> {
    PACK.iter().find(|h| h.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pack_hunt_parses_and_is_named_once() {
        assert!((15..=25).contains(&PACK.len()), "{}", PACK.len());
        let mut ids: Vec<_> = PACK.iter().map(|h| h.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), PACK.len());
        for h in PACK {
            let q = crate::parse(h.query).unwrap_or_else(|e| panic!("{}: {e}", h.id));
            assert!(h.id.starts_with("builtin-"));
            assert!(
                ["info", "low", "medium", "high", "critical"].contains(&h.severity),
                "{}",
                h.id
            );
            assert!(!q.wants_content(), "{} reads shell history content", h.id);
            assert!(h.interval_minutes >= 15);
        }
        assert!(PACK.iter().filter(|h| h.diff).count() >= 6);
    }
}
