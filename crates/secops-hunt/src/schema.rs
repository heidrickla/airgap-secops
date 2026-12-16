//! The tables a hunt can ask about and their columns. The agent fills each
//! table from its own collectors (/proc, the host files, netlink); nothing
//! here runs a program.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ColType {
    Int,
    Text,
    Bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Column {
    pub name: &'static str,
    #[serde(rename = "type")]
    pub ty: ColType,
    pub doc: &'static str,
    /// Costly to compute (a file hash); the agent fills it only when the
    /// query names it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub costly: bool,
    /// Private content (shell history lines): never part of `*`, and only
    /// returned when the agent's policy allows it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub content: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Table {
    pub name: &'static str,
    pub doc: &'static str,
    pub columns: &'static [Column],
    /// A column the WHERE clause must pin down at its top level (`file`
    /// needs `path`), so a hunt cannot walk the whole disk by accident.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<&'static str>,
    pub example: &'static str,
}

impl Table {
    pub fn column(&self, name: &str) -> Option<&'static Column> {
        self.columns.iter().find(|c| c.name == name)
    }
}

const fn c(name: &'static str, ty: ColType, doc: &'static str) -> Column {
    Column {
        name,
        ty,
        doc,
        costly: false,
        content: false,
    }
}

const fn costly(name: &'static str, ty: ColType, doc: &'static str) -> Column {
    Column {
        name,
        ty,
        doc,
        costly: true,
        content: false,
    }
}

const fn content(name: &'static str, ty: ColType, doc: &'static str) -> Column {
    Column {
        name,
        ty,
        doc,
        costly: false,
        content: true,
    }
}

use ColType::{Bool, Int, Text};

pub static TABLES: &[Table] = &[
    Table {
        name: "processes",
        doc: "Running processes, read from /proc.",
        columns: &[
            c("pid", Int, "process id"),
            c("ppid", Int, "parent process id"),
            c(
                "name",
                Text,
                "short name: the executable's file name, else the kernel's comm",
            ),
            c("exe", Text, "path of the executable"),
            c("cmdline", Text, "arguments joined by spaces, at most 8 KiB"),
            c("cwd", Text, "working directory"),
            c("uid", Int, "effective user id"),
            c("user", Text, "user name of the uid"),
            c("state", Text, "kernel state letter (R, S, D, Z, ...)"),
            c("start_time", Text, "when it started, RFC 3339"),
            c("age_seconds", Int, "seconds since it started"),
            c("entity_id", Text, "the process entity id telemetry uses"),
            c("parent_name", Text, "the parent's name"),
            c(
                "deleted",
                Bool,
                "the executable was deleted or replaced on disk",
            ),
            costly("sha256", Text, "sha256 of the executable"),
        ],
        required: None,
        example: "select pid, name, exe, cmdline from processes where exe glob '/tmp/**'",
    },
    Table {
        name: "listening_ports",
        doc: "Sockets waiting for connections (TCP listeners, bound UDP), with their owners.",
        columns: &[
            c("proto", Text, "tcp or udp"),
            c("address", Text, "local address"),
            c("port", Int, "local port"),
            c("pid", Int, "owning process id"),
            c("process", Text, "owning process name"),
            c("exe", Text, "owning process executable"),
            c("uid", Int, "socket owner uid"),
            c("user", Text, "socket owner name"),
        ],
        required: None,
        example: "select proto, address, port, process from listening_ports where port not in (22, 443)",
    },
    Table {
        name: "connections",
        doc: "Open TCP connections and UDP sockets with a peer, with their owners.",
        columns: &[
            c("proto", Text, "tcp or udp"),
            c(
                "state",
                Text,
                "established, syn_sent, time_wait, close_wait, ...",
            ),
            c("local_address", Text, "local address"),
            c("local_port", Int, "local port"),
            c("remote_address", Text, "peer address"),
            c("remote_port", Int, "peer port"),
            c("pid", Int, "owning process id"),
            c("process", Text, "owning process name"),
            c("exe", Text, "owning process executable"),
            c("uid", Int, "socket owner uid"),
            c("user", Text, "socket owner name"),
        ],
        required: None,
        example: "select process, remote_address, remote_port from connections where state = 'established'",
    },
    Table {
        name: "users",
        doc: "Local accounts from /etc/passwd, with whether /etc/shadow holds a usable password (never the hash).",
        columns: &[
            c("name", Text, "user name"),
            c("uid", Int, "user id"),
            c("gid", Int, "primary group id"),
            c("home", Text, "home directory"),
            c("shell", Text, "login shell"),
            c("login_shell", Bool, "the shell is not nologin or false"),
            c("password_set", Bool, "shadow holds a password hash"),
            c("locked", Bool, "the shadow entry is locked (starts with !)"),
        ],
        required: None,
        example: "select name, uid, shell from users where uid = 0",
    },
    Table {
        name: "groups",
        doc: "Local groups from /etc/group.",
        columns: &[
            c("name", Text, "group name"),
            c("gid", Int, "group id"),
            c("members", Text, "members, comma separated"),
        ],
        required: None,
        example: "select name, members from groups where name in ('wheel', 'sudo', 'docker')",
    },
    Table {
        name: "logged_in_users",
        doc: "Sessions in /var/run/utmp.",
        columns: &[
            c("user", Text, "user name"),
            c("tty", Text, "terminal"),
            c("host", Text, "remote host or address, when remote"),
            c("pid", Int, "session process id"),
            c("time", Text, "when the session began, RFC 3339"),
        ],
        required: None,
        example: "select user, tty, host, time from logged_in_users",
    },
    Table {
        name: "authorized_keys",
        doc: "SSH keys in each account's ~/.ssh/authorized_keys and authorized_keys2.",
        columns: &[
            c("user", Text, "account the file belongs to"),
            c("uid", Int, "its uid"),
            c(
                "admin",
                Bool,
                "the account is root or in wheel, sudo or admin",
            ),
            c("path", Text, "the file"),
            c("line", Int, "line number"),
            c("key_type", Text, "ssh-ed25519, ssh-rsa, ..."),
            c(
                "fingerprint",
                Text,
                "SHA256 fingerprint as ssh-keygen -l shows it",
            ),
            c("comment", Text, "the key's comment"),
            c(
                "options",
                Text,
                "options before the key (command=, from=, ...)",
            ),
        ],
        required: None,
        example: "select user, fingerprint, comment from authorized_keys where admin = false",
    },
    Table {
        name: "crontab",
        doc: "Cron entries from /etc/crontab, /etc/cron.d and the user spools.",
        columns: &[
            c("path", Text, "the file"),
            c("user", Text, "who it runs as"),
            c(
                "schedule",
                Text,
                "the five time fields, or @reboot, @daily, ...",
            ),
            c("command", Text, "the command"),
            c("line", Int, "line number"),
        ],
        required: None,
        example: "select user, schedule, command from crontab where command regex 'curl|wget|/tmp/'",
    },
    Table {
        name: "systemd_units",
        doc: "Unit files under the system and user unit directories (files on disk, not runtime state).",
        columns: &[
            c("name", Text, "unit name"),
            c("path", Text, "the unit file"),
            c("type", Text, "service, timer, socket, path, mount, ..."),
            c("scope", Text, "system or user"),
            c("user", Text, "owner of a user unit"),
            c("description", Text, "Description="),
            c("exec_start", Text, "ExecStart= of a service"),
            c(
                "enabled",
                Bool,
                "a *.wants or *.requires link points at it under /etc/systemd",
            ),
            c("mtime", Text, "file modification time, RFC 3339"),
            c("age_seconds", Int, "seconds since the file changed"),
        ],
        required: None,
        example: "select name, path, exec_start from systemd_units where path glob '/etc/systemd/system/*'",
    },
    Table {
        name: "kernel_modules",
        doc: "Loaded kernel modules from /proc/modules.",
        columns: &[
            c("name", Text, "module name"),
            c("size", Int, "size in bytes"),
            c("refcount", Int, "users"),
            c("used_by", Text, "modules using it"),
            c("state", Text, "Live, Loading or Unloading"),
            c(
                "taint",
                Text,
                "taint letters (O out of tree, E unsigned, P proprietary)",
            ),
            c(
                "out_of_tree",
                Bool,
                "built outside the kernel tree (taint O)",
            ),
            c(
                "unsigned",
                Bool,
                "loaded without a valid signature (taint E)",
            ),
        ],
        required: None,
        example: "select name, taint from kernel_modules where out_of_tree = true",
    },
    Table {
        name: "packages",
        doc: "Installed packages from the pacman or dpkg database files.",
        columns: &[
            c("name", Text, "package name"),
            c("version", Text, "installed version"),
            c("manager", Text, "pacman or dpkg"),
            c("installed", Text, "install or upgrade time, RFC 3339"),
            c(
                "age_seconds",
                Int,
                "seconds since it was installed or upgraded",
            ),
        ],
        required: None,
        example: "select name, version, installed from packages where age_seconds < 86400",
    },
    Table {
        name: "file",
        doc: "Files named by path: the WHERE clause must give path = '...', path in (...) or path glob '...' (* within a directory, ** across directories) joined with AND.",
        columns: &[
            c("path", Text, "full path"),
            c("directory", Text, "its directory"),
            c("name", Text, "its file name"),
            c("type", Text, "file, directory, symlink or other"),
            c("size", Int, "size in bytes"),
            c("mode", Text, "permission bits in octal (4755)"),
            c("uid", Int, "owner uid"),
            c("user", Text, "owner name"),
            c("gid", Int, "group id"),
            c("suid", Bool, "set-user-id bit"),
            c("sgid", Bool, "set-group-id bit"),
            c("mtime", Text, "modification time, RFC 3339"),
            c("age_seconds", Int, "seconds since it changed"),
            c("link_target", Text, "where a symlink points"),
            costly(
                "sha256",
                Text,
                "sha256 of a regular file within the policy's hash limit",
            ),
        ],
        required: Some("path"),
        example: "select path, size, sha256 from file where path glob '/usr/local/bin/*'",
    },
    Table {
        name: "suid_binaries",
        doc: "Files with the set-user-id or set-group-id bit under the usual binary directories, /opt, /home and the temporary directories.",
        columns: &[
            c("path", Text, "full path"),
            c("uid", Int, "owner uid"),
            c("user", Text, "owner name"),
            c("gid", Int, "group id"),
            c("mode", Text, "permission bits in octal"),
            c("suid", Bool, "set-user-id bit"),
            c("sgid", Bool, "set-group-id bit"),
            c("size", Int, "size in bytes"),
            c("mtime", Text, "modification time, RFC 3339"),
            costly("sha256", Text, "sha256 of the file"),
        ],
        required: None,
        example: "select path, user, mode from suid_binaries",
    },
    Table {
        name: "shell_history",
        doc: "Shell history files of each account: metadata and line counts. The command column returns one row per line, and only when the agent's policy sets hunt.shell_history_content.",
        columns: &[
            c("user", Text, "account"),
            c("uid", Int, "its uid"),
            c("path", Text, "the history file"),
            c("shell", Text, "bash, zsh, fish or sh"),
            c("size", Int, "size in bytes"),
            c("line_count", Int, "number of lines"),
            c("mtime", Text, "modification time, RFC 3339"),
            c(
                "link_target",
                Text,
                "where it points when it is a symlink (often /dev/null)",
            ),
            content("line", Int, "line number (content)"),
            content(
                "command",
                Text,
                "the line itself (content; policy hunt.shell_history_content)",
            ),
        ],
        required: None,
        example: "select user, path, line_count from shell_history where line_count = 0",
    },
    Table {
        name: "mounts",
        doc: "Mounted file systems from /proc/mounts.",
        columns: &[
            c("device", Text, "device or source"),
            c("path", Text, "mount point"),
            c("type", Text, "file system type"),
            c("options", Text, "mount options"),
        ],
        required: None,
        example: "select path, options from mounts where path = '/tmp' and options not like '%noexec%'",
    },
    Table {
        name: "os_info",
        doc: "One row about the host: os-release, kernel, hostname, boot time.",
        columns: &[
            c("name", Text, "NAME from os-release"),
            c("id", Text, "ID"),
            c("id_like", Text, "ID_LIKE"),
            c("version", Text, "VERSION_ID"),
            c("pretty_name", Text, "PRETTY_NAME"),
            c("kernel", Text, "kernel release"),
            c("hostname", Text, "host name"),
            c("boot_time", Text, "when it booted, RFC 3339"),
            c("uptime_seconds", Int, "seconds since boot"),
        ],
        required: None,
        example: "select pretty_name, kernel from os_info",
    },
    Table {
        name: "docker_containers",
        doc: "Docker containers from /var/lib/docker/containers/*/config.v2.json (no call to the daemon).",
        columns: &[
            c("id", Text, "container id"),
            c("name", Text, "container name"),
            c("image", Text, "image"),
            c("command", Text, "entry point and arguments"),
            c("running", Bool, "running when the state was saved"),
            c("pid", Int, "main process id"),
            c("privileged", Bool, "started with --privileged"),
            c("created", Text, "creation time"),
            c("started", Text, "last start time"),
        ],
        required: None,
        example: "select name, image, privileged from docker_containers where running = true",
    },
];

pub fn table(name: &str) -> Option<&'static Table> {
    TABLES.iter().find(|t| t.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_and_column_is_named_once() {
        let mut names: Vec<_> = TABLES.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TABLES.len());
        assert_eq!(TABLES.len(), 17);
        for t in TABLES {
            let mut cols: Vec<_> = t.columns.iter().map(|c| c.name).collect();
            cols.sort_unstable();
            cols.dedup();
            assert_eq!(cols.len(), t.columns.len(), "{}", t.name);
            if let Some(r) = t.required {
                assert!(t.column(r).is_some());
            }
        }
    }
}
