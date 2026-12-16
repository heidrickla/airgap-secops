//! Logins, logouts and sudo from the systemd journal.
//!
//! The agent runs `journalctl -o json -f` as a child rather than reading the
//! journal files itself: the file format is compressed, rotated and
//! versioned, and journalctl already handles all of it, including resuming
//! after the saved cursor so nothing is missed or read twice across restarts.

use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use secops_core::{Event, Severity};
use time::OffsetDateTime;

use crate::collect::Shared;
use crate::events;

pub const NAME: &str = "auth";

static SSH_OK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)").expect("static regex")
});
static SSH_FAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
        .expect("static regex")
});
static SSH_INVALID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Invalid user (\S*) from (\S+)(?: port (\d+))?").expect("static regex")
});
static SESSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^pam_unix\(([\w-]+):session\): session (opened|closed) for user (\S+?)(?:\(uid=\d+\))?(?: by (\S+?)(?:\(uid=\d+\))?)?$")
        .expect("static regex")
});
static SUDO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(\S+) : (?:(.*?) ; )?TTY=.*?; PWD=.*?; USER=(\S+) ;(?: .*?;)? COMMAND=(.*)$")
        .expect("static regex")
});

fn field(v: &serde_json::Value, k: &str) -> Option<String> {
    match v.get(k)? {
        serde_json::Value::String(s) => Some(s.clone()),
        // Non-UTF-8 messages come as byte arrays.
        serde_json::Value::Array(bytes) => Some(
            String::from_utf8_lossy(
                &bytes
                    .iter()
                    .filter_map(|b| b.as_u64().map(|b| b as u8))
                    .collect::<Vec<_>>(),
            )
            .into_owned(),
        ),
        _ => None,
    }
}

/// One journal JSON line: its cursor, and the auth event it describes, if any.
pub fn parse_line(line: &str) -> (Option<String>, Option<Event>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        return (None, None);
    };
    let cursor = field(&v, "__CURSOR");
    let Some(msg) = field(&v, "MESSAGE") else {
        return (cursor, None);
    };
    let ident = field(&v, "SYSLOG_IDENTIFIER")
        .or_else(|| field(&v, "_COMM"))
        .unwrap_or_default();
    let time = field(&v, "__REALTIME_TIMESTAMP")
        .and_then(|t| t.parse::<i128>().ok())
        .and_then(|us| OffsetDateTime::from_unix_timestamp_nanos(us * 1000).ok());
    let mut e = auth_event(&ident, &msg);
    if let (Some(e), Some(t)) = (e.as_mut(), time) {
        e.time = t;
    }
    (cursor, e)
}

fn auth_event(ident: &str, msg: &str) -> Option<Event> {
    let mk = |action: &str, service: &str, user: &str| {
        let mut e = events::event("edr.auth", action, msg.to_owned());
        e.user = Some(user.to_owned());
        e.process = Some(ident.to_owned());
        e.fields.insert("auth.service".into(), service.to_owned());
        e
    };
    if ident.starts_with("sshd") {
        if let Some(c) = SSH_OK.captures(msg) {
            let mut e = mk("login_success", "sshd", &c[2]);
            e.src_ip = Some(c[3].to_owned());
            e.fields.insert("auth.method".into(), c[1].to_owned());
            e.fields.insert("source.port".into(), c[4].to_owned());
            return Some(e);
        }
        if let Some(c) = SSH_FAIL.captures(msg) {
            let mut e = mk("login_failure", "sshd", &c[2]);
            e.severity = Severity::Low;
            e.src_ip = Some(c[3].to_owned());
            e.fields.insert("auth.method".into(), c[1].to_owned());
            e.fields.insert("source.port".into(), c[4].to_owned());
            return Some(e);
        }
        if let Some(c) = SSH_INVALID.captures(msg) {
            let mut e = mk("login_failure", "sshd", &c[1]);
            e.severity = Severity::Low;
            e.src_ip = Some(c[2].to_owned());
            e.fields.insert("auth.method".into(), "invalid_user".into());
            return Some(e);
        }
    }
    if ident == "sudo" {
        if let Some(c) = SUDO.captures(msg) {
            let mut e = mk("sudo", "sudo", &c[1]);
            let denied = c.get(2).is_some_and(|m| !m.as_str().is_empty());
            if denied {
                e.severity = Severity::Medium;
                e.fields.insert("sudo.result".into(), "denied".into());
                e.fields
                    .insert("sudo.reason".into(), c[2].trim().to_owned());
            } else {
                e.fields.insert("sudo.result".into(), "allowed".into());
            }
            e.fields.insert("sudo.target_user".into(), c[3].to_owned());
            e.fields
                .insert("sudo.command".into(), c[4].trim().to_owned());
            return Some(e);
        }
        return None;
    }
    if let Some(c) = SESSION.captures(msg) {
        let service = c[1].to_owned();
        // sshd sessions are reported by the Accepted line; sudo by its own.
        if (service == "sshd" && &c[2] == "opened")
            || service == "sudo"
            || service.starts_with("systemd")
        {
            return None;
        }
        let action = if &c[2] == "opened" {
            "login_success"
        } else {
            "logout"
        };
        let mut e = mk(action, &service, &c[3]);
        if let Some(by) = c.get(4) {
            e.fields.insert("auth.by".into(), by.as_str().to_owned());
        }
        return Some(e);
    }
    None
}

/// The journalctl child and where it resumes.
pub struct Journal {
    cursor_file: PathBuf,
    cursor: Option<String>,
    child: Option<(Child, BufReader<std::process::ChildStdout>)>,
    saved: Instant,
    started: Option<Instant>,
}

impl Journal {
    pub fn new(state_dir: &std::path::Path) -> Journal {
        let cursor_file = state_dir.join("journal.cursor");
        let cursor = std::fs::read_to_string(&cursor_file)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && !s.contains('\n'));
        Journal {
            cursor_file,
            cursor,
            child: None,
            saved: Instant::now(),
            started: None,
        }
    }

    fn spawn(&mut self) -> io::Result<()> {
        let mut cmd = Command::new("journalctl");
        cmd.args(["-o", "json", "-f", "--no-pager", "-q"]);
        match &self.cursor {
            Some(c) => cmd.arg(format!("--after-cursor={c}")),
            None => cmd.args(["-n", "0"]),
        };
        // auth and authpriv; journalctl ORs matches on the same field.
        cmd.args(["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "C.UTF-8");
        // The child must not outlive the agent.
        // SAFETY: prctl is async-signal-safe and touches no Rust state.
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("journalctl has no stdout"))?;
        self.child = Some((child, BufReader::new(out)));
        self.started = Some(Instant::now());
        Ok(())
    }

    fn save_cursor(&mut self) {
        if let Some(c) = &self.cursor {
            let tmp = self.cursor_file.with_extension("tmp");
            if std::fs::write(&tmp, c).is_ok() {
                let _ = std::fs::rename(&tmp, &self.cursor_file);
            }
        }
        self.saved = Instant::now();
    }

    pub fn step(&mut self, shared: &Shared) -> io::Result<()> {
        if !shared.policy().telemetry.auth {
            if let Some((mut c, _)) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            std::thread::sleep(Duration::from_secs(5));
            return Ok(());
        }
        if self.child.is_none() {
            self.spawn()?;
        }
        let Some((child, reader)) = self.child.as_mut() else {
            return Ok(());
        };
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            let status = child.wait()?;
            self.child = None;
            self.save_cursor();
            // A child that dies at once would spin; the caller's retry pause applies.
            return Err(io::Error::other(format!("journalctl exited: {status}")));
        }
        let (cursor, event) = parse_line(&line);
        if cursor.is_some() {
            self.cursor = cursor;
        }
        if let Some(e) = event {
            shared.sink.send(NAME, e);
        }
        if self.saved.elapsed() > Duration::from_secs(10) {
            self.save_cursor();
        }
        Ok(())
    }

    /// Stops the child and saves where to resume.
    pub fn shutdown(&mut self) {
        if let Some((mut c, _)) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.save_cursor();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(ident: &str, msg: &str) -> String {
        serde_json::json!({
            "__CURSOR": "s=abc;i=42",
            "__REALTIME_TIMESTAMP": "1765800000123456",
            "SYSLOG_IDENTIFIER": ident,
            "MESSAGE": msg,
        })
        .to_string()
    }

    #[test]
    fn ssh_logins_failures_and_invalid_users_parse() {
        let (cur, e) = parse_line(&line(
            "sshd",
            "Accepted publickey for alice from 10.0.0.20 port 51234 ssh2: ED25519 SHA256:abc",
        ));
        assert_eq!(cur.as_deref(), Some("s=abc;i=42"));
        let e = e.unwrap();
        assert_eq!(e.kind, "edr.auth");
        assert_eq!(e.action.as_deref(), Some("login_success"));
        assert_eq!(e.user.as_deref(), Some("alice"));
        assert_eq!(e.src_ip.as_deref(), Some("10.0.0.20"));
        assert_eq!(e.get("auth.method").as_deref(), Some("publickey"));
        assert_eq!(e.time.unix_timestamp(), 1_765_800_000);
        let (_, f) = parse_line(&line(
            "sshd-session",
            "Failed password for invalid user admin from 203.0.113.9 port 40000 ssh2",
        ));
        let f = f.unwrap();
        assert_eq!(
            (f.action.as_deref(), f.user.as_deref()),
            (Some("login_failure"), Some("admin"))
        );
        let (_, i) = parse_line(&line(
            "sshd",
            "Invalid user oracle from 203.0.113.9 port 40001",
        ));
        assert_eq!(i.unwrap().user.as_deref(), Some("oracle"));
        let (_, none) = parse_line(&line("sshd", "Connection closed by 10.0.0.20 port 51234"));
        assert!(none.is_none());
    }

    #[test]
    fn sudo_allowed_and_denied_parse() {
        let (_, e) = parse_line(&line(
            "sudo",
            "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
        ));
        let e = e.unwrap();
        assert_eq!(e.action.as_deref(), Some("sudo"));
        assert_eq!(
            e.get("sudo.command").as_deref(),
            Some("/usr/bin/systemctl restart nginx")
        );
        assert_eq!(e.get("sudo.target_user").as_deref(), Some("root"));
        assert_eq!(e.get("sudo.result").as_deref(), Some("allowed"));
        let (_, d) = parse_line(&line(
            "sudo",
            "www-data : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
        ));
        let d = d.unwrap();
        assert_eq!(d.get("sudo.result").as_deref(), Some("denied"));
        assert_eq!(d.severity, Severity::Medium);
        let (_, s) = parse_line(&line(
            "sudo",
            "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
        ));
        assert!(s.is_none(), "the COMMAND line already reported it");
    }

    #[test]
    fn console_and_su_sessions_parse_and_noise_does_not() {
        let (_, e) = parse_line(&line(
            "login",
            "pam_unix(login:session): session opened for user root(uid=0) by LOGIN(uid=0)",
        ));
        let e = e.unwrap();
        assert_eq!(e.get("auth.service").as_deref(), Some("login"));
        assert_eq!(e.user.as_deref(), Some("root"));
        let (_, su) = parse_line(&line(
            "su",
            "pam_unix(su-l:session): session opened for user postgres(uid=70) by alice(uid=1000)",
        ));
        assert_eq!(su.unwrap().get("auth.by").as_deref(), Some("alice"));
        let (_, out) = parse_line(&line(
            "sshd",
            "pam_unix(sshd:session): session closed for user alice",
        ));
        assert_eq!(out.unwrap().action.as_deref(), Some("logout"));
        let (cur, none) = parse_line("not json");
        assert!(cur.is_none() && none.is_none());
        let bytes =
            serde_json::json!({"__CURSOR": "c", "MESSAGE": [104, 105], "SYSLOG_IDENTIFIER": "x"});
        let (cur, none) = parse_line(&bytes.to_string());
        assert_eq!(cur.as_deref(), Some("c"));
        assert!(none.is_none());
    }
}
