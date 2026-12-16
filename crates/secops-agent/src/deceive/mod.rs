//! Deception (docs/DESIGN-DECEPTION.md): decoy services and honeytoken
//! files, off until the policy's `deception` section turns them on.
//!
//! Decoy listeners run in a child process ([`child`]) that drops to
//! `nobody` before it reads from the network; the [`Supervisor`] here starts
//! it, restarts it when the listener set changes, and forwards its events.
//! Each interaction is one `deception.<protocol>` event with the source's
//! address and the connection's Community ID. Honeytoken files are planted
//! by [`files`] and watched by the fanotify collector, which reports any
//! open, read, copy or change as `deception.file`.

pub mod child;
pub mod files;
pub mod ftp;
pub mod http;
pub mod mysql;
pub mod redis;
pub mod serve;
pub mod smb;
pub mod ssh;
pub mod tcp;
pub mod telnet;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use secops_core::deception::{FILE_KIND, Protocol, field};
use secops_core::{Event, Severity};

use crate::collect::Shared;
use crate::events::{self, Stats};
use crate::proc::ProcInfo;

pub const NAME: &str = "deception";
/// The hidden subcommand the child runs under.
pub const CHILD_ARG: &str = "deception-child";
/// Longest line the child may write; longer ones are dropped.
const MAX_LINE: u64 = 256 * 1024;

/// Programs whose opening a file means a copy of it is being made.
const COPIERS: &[&str] = &[
    "cp",
    "rsync",
    "scp",
    "sftp-server",
    "tar",
    "zip",
    "7z",
    "7za",
    "dd",
    "install",
    "cat",
    "base64",
    "xxd",
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    "gzip",
    "bzip2",
    "xz",
    "zstd",
];

/// The `deception.file` event for a touch of a planted honeytoken.
pub fn file_touch(token_id: &str, path: &str, verb: &str, proc: Option<&ProcInfo>) -> Event {
    let action = match verb {
        "modified" => "file_modify",
        "copied" => "file_copy",
        "read" => "file_read",
        _ => "file_open",
    };
    let who = proc.map_or("an unknown process", |p| p.name.as_str());
    let mut e = events::event(
        FILE_KIND,
        action,
        format!("{who} {verb} the honeytoken {path}"),
    );
    e.severity = Severity::High;
    e.fields.insert("file.path".into(), path.to_owned());
    e.fields.insert(field::TOKEN_ID.into(), token_id.to_owned());
    if let Some(p) = proc {
        events::with_process(&mut e, p);
        if let Some(cmd) = &p.command_line {
            e.fields.insert("process.command_line".into(), cmd.clone());
        }
    }
    e
}

/// How a touch reads in words: changed, copied (by a copying program), read
/// or opened.
pub fn verb(written: bool, read: bool, proc: Option<&ProcInfo>) -> &'static str {
    if written {
        "modified"
    } else if proc.is_some_and(|p| COPIERS.contains(&p.name.as_str())) {
        "copied"
    } else if read {
        "read"
    } else {
        "opened"
    }
}

fn read_or_make(path: &Path, make: impl FnOnce() -> Vec<u8>) -> std::io::Result<Vec<u8>> {
    if let Ok(b) = std::fs::read(path)
        && !b.is_empty()
    {
        return Ok(b);
    }
    let b = make();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&b)?;
    f.sync_all()?;
    Ok(b)
}

/// The password hash key and the SSH host key, made once and kept in the
/// state directory, so hashes stay comparable and the host key stays put
/// across restarts (a changing key would give the decoy away).
pub fn load_secrets(state_dir: &Path) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let rng = SystemRandom::new();
    let hash_key = read_or_make(&state_dir.join("deception-hash.key"), || {
        let mut k = vec![0u8; 32];
        let _ = rng.fill(&mut k);
        k
    })?;
    let host_key = read_or_make(&state_dir.join("deception-ssh-host.key"), || {
        ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
            .map(|d| d.as_ref().to_vec())
            .unwrap_or_default()
    })?;
    Ok((hash_key, host_key))
}

/// Turns one child line into an event to forward, after checking it is a
/// listener kind: the child cannot make the agent report anything else.
pub fn accept_line(line: &[u8], stats: &Stats) -> Option<Event> {
    let msg: child::ChildMsg = serde_json::from_slice(line).ok()?;
    match msg {
        child::ChildMsg::Event(e) => {
            let ok = e
                .kind
                .strip_prefix("deception.")
                .and_then(Protocol::parse)
                .is_some();
            ok.then_some(*e)
        }
        child::ChildMsg::Status {
            listener, error, ..
        } => {
            stats.error(&format!("{NAME}:{listener}"), error);
            None
        }
    }
}

struct Running {
    child: Child,
    /// Held open; closing it tells the child to stop.
    _stdin: ChildStdin,
}

/// Keeps the decoy listener process in step with the policy.
pub struct Supervisor {
    shared: Arc<Shared>,
    state_dir: PathBuf,
    exe: PathBuf,
    running: Option<Running>,
    key: String,
    /// Listener ids whose status the heartbeat carries, to clear on change.
    ids: Vec<String>,
}

impl Supervisor {
    pub fn new(state_dir: &Path, shared: Arc<Shared>) -> Supervisor {
        Supervisor {
            shared,
            state_dir: state_dir.to_owned(),
            exe: std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/proc/self/exe")),
            running: None,
            key: String::new(),
            ids: Vec::new(),
        }
    }

    fn stop(&mut self) {
        if let Some(mut r) = self.running.take() {
            let _ = r.child.kill();
            let _ = r.child.wait();
        }
    }

    fn start(&mut self) -> std::io::Result<()> {
        let policy = self.shared.policy();
        let (hash_key, host_key) = load_secrets(&self.state_dir)?;
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "localhost".into());
        let cfg = child::ChildConfig {
            deception: policy.deception.clone(),
            hostname,
            hash_key: hex::encode(hash_key),
            host_key: base64::engine::general_purpose::STANDARD.encode(host_key),
        };
        let mut c = Command::new(&self.exe)
            .arg(CHILD_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = c.stdin.take().expect("piped");
        let stdout = c.stdout.take().expect("piped");
        let mut line = serde_json::to_vec(&cfg).map_err(std::io::Error::other)?;
        line.push(b'\n');
        stdin.write_all(&line)?;
        stdin.flush()?;
        let s = self.shared.clone();
        std::thread::Builder::new()
            .name("deception-read".into())
            .spawn(move || {
                let mut r = BufReader::new(stdout);
                loop {
                    let mut buf = Vec::new();
                    match (&mut r).take(MAX_LINE).read_until(b'\n', &mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if !buf.ends_with(b"\n") {
                        // Over-long: skip to the next line end.
                        let mut skip = Vec::new();
                        if r.read_until(b'\n', &mut skip).unwrap_or(0) == 0 {
                            return;
                        }
                        continue;
                    }
                    if let Some(e) = accept_line(&buf, s.sink.stats()) {
                        s.sink.send(NAME, e);
                    }
                }
            })?;
        self.ids = policy
            .deception
            .listeners
            .iter()
            .map(|l| l.id.clone())
            .collect();
        self.running = Some(Running {
            child: c,
            _stdin: stdin,
        });
        Ok(())
    }

    /// One collector step: restart on a changed listener set, notice a
    /// child that died, then wait a second.
    pub fn step(&mut self) -> std::io::Result<()> {
        let shared = self.shared.clone();
        let key = shared.policy().deception.listener_key();
        if key != self.key {
            self.stop();
            for id in std::mem::take(&mut self.ids) {
                shared.sink.stats().error(&format!("{NAME}:{id}"), None);
            }
            self.key = key.clone();
            if !key.is_empty() {
                self.start()?;
            }
        }
        if let Some(r) = &mut self.running
            && let Some(status) = r.child.try_wait()?
        {
            self.running = None;
            // Forget the key so the next step starts it again.
            self.key.clear();
            return Err(std::io::Error::other(format!(
                "the decoy listener process exited ({status})"
            )));
        }
        std::thread::sleep(Duration::from_secs(1));
        Ok(())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_child_cannot_report_kinds_other_than_its_listeners() {
        let stats = Stats::default();
        let ok = child::ChildMsg::Event(Box::new(events::event(
            "deception.redis",
            "probe",
            "x".into(),
        )));
        assert!(accept_line(serde_json::to_string(&ok).unwrap().as_bytes(), &stats).is_some());
        for kind in ["edr.process", "deception.file", "deception.dns"] {
            let bad = child::ChildMsg::Event(Box::new(events::event(kind, "x", "x".into())));
            assert!(accept_line(serde_json::to_string(&bad).unwrap().as_bytes(), &stats).is_none());
        }
        let st = child::ChildMsg::Status {
            listener: "l1".into(),
            error: Some("in use".into()),
            port: None,
        };
        assert!(accept_line(serde_json::to_string(&st).unwrap().as_bytes(), &stats).is_none());
        assert_eq!(stats.errors()["deception:l1"], "in use");
        assert!(accept_line(b"not json", &stats).is_none());
    }

    #[test]
    fn secrets_are_made_once_and_kept_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let (a, k) = load_secrets(d.path()).unwrap();
        let (b, k2) = load_secrets(d.path()).unwrap();
        assert_eq!((a.len(), &a), (32, &b));
        assert_eq!(k, k2);
        assert!(ring::signature::Ed25519KeyPair::from_pkcs8(&k).is_ok());
        let mode = std::fs::metadata(d.path().join("deception-hash.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
