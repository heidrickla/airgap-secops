//! fanotify: who read a watched credential file, who touched a canary file,
//! and which process is rewriting files like ransomware. Unlike inotify it
//! names the process.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use secops_core::agent::Policy;
use secops_core::{Event, Severity};

use crate::collect::ransomware::Detector;
use crate::collect::{Shared, expand_glob};
use crate::events;
use crate::proc::ProcessTable;
use crate::sys::{FAN_ACCESS, FAN_CLOSE_WRITE, FAN_MODIFY, FAN_OPEN, Fanotify};

pub const NAME: &str = "fanotify";

/// What the watcher decided about one fanotify event.
#[derive(Debug)]
pub enum Outcome {
    Emit(Event),
    /// Kill this pid (ransomware with `kill` on), then emit the detection.
    Kill(u32, Event),
}

/// One fanotify event as the watcher sees it.
#[derive(Debug, Clone, Copy)]
pub struct Touch<'a> {
    pub path: &'a str,
    pub mask: u64,
    pub pid: i32,
    pub now: Instant,
}

/// Content written decoy files hold: plausible enough to be opened.
pub const CANARY_TEXT: &str = "# backup credentials - do not share\n\
host=backup01.example\nuser=svc_backup\nkey_file=/root/.backup/svc_backup.key\n";

pub struct Watcher {
    /// Planted honeytoken files, path to token id (`deceive::files::sync`).
    pub tokens: std::collections::BTreeMap<String, String>,
    pub canaries: Vec<String>,
    pub reads: Vec<String>,
    pub ransom_roots: Vec<String>,
    detector: Detector,
    /// Last alert per (pid, path), so one touch does not become a flood.
    recent: HashMap<(i32, String), Instant>,
}

fn under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    path == root || path.starts_with(&format!("{root}/"))
}

impl Watcher {
    pub fn new(policy: &Policy) -> Watcher {
        let paths = |v: &[String]| -> Vec<String> {
            v.iter()
                .flat_map(|p| expand_glob(p))
                .map(|p| p.to_string_lossy().into_owned())
                // Public keys are read all day and say nothing.
                .filter(|p| !p.ends_with(".pub"))
                .collect()
        };
        Watcher {
            tokens: Default::default(),
            canaries: policy.canary.paths.clone(),
            reads: paths(&policy.fim.read_paths),
            ransom_roots: if policy.ransomware.enabled {
                policy.ransomware.paths.clone()
            } else {
                Vec::new()
            },
            detector: Detector::default(),
            recent: HashMap::new(),
        }
    }

    fn quiet(&mut self, pid: i32, path: &str, now: Instant) -> bool {
        self.recent
            .retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
        let key = (pid, path.to_owned());
        if self.recent.contains_key(&key) {
            return true;
        }
        self.recent.insert(key, now);
        false
    }

    /// Classifies one event. `head` reads the start of the file and is only
    /// called for writes under a ransomware root.
    pub fn classify(
        &mut self,
        policy: &Policy,
        table: &mut ProcessTable,
        touch: Touch<'_>,
        head: &mut dyn FnMut() -> Vec<u8>,
    ) -> Option<Outcome> {
        let Touch {
            path,
            mask,
            pid,
            now,
        } = touch;
        let reader = || u32::try_from(pid).ok();
        if let Some(id) = self.tokens.get(path).cloned() {
            if self.quiet(pid, path, now) {
                return None;
            }
            let owner = reader().and_then(|p| table.get(p).cloned().or_else(|| table.observe(p)));
            let verb = crate::deceive::verb(
                mask & (FAN_MODIFY | FAN_CLOSE_WRITE) != 0,
                mask & FAN_ACCESS != 0,
                owner.as_ref(),
            );
            return Some(Outcome::Emit(crate::deceive::file_touch(
                &id,
                path,
                verb,
                owner.as_ref(),
            )));
        }
        if self.canaries.iter().any(|c| c == path) {
            if self.quiet(pid, path, now) {
                return None;
            }
            let owner = reader().and_then(|p| table.get(p).cloned().or_else(|| table.observe(p)));
            let what = if mask & (FAN_MODIFY | FAN_CLOSE_WRITE) != 0 {
                "modified"
            } else {
                "opened"
            };
            let mut e = events::detection(
                "canary",
                Severity::High,
                format!(
                    "{} {what} the canary file {path}",
                    owner
                        .as_ref()
                        .map_or("an unknown process", |p| p.name.as_str())
                ),
            );
            e.fields.insert("file.path".into(), path.to_owned());
            if let Some(p) = &owner {
                events::with_process(&mut e, p);
            }
            return Some(Outcome::Emit(e));
        }
        if mask & FAN_OPEN != 0 && self.reads.iter().any(|r| r == path) {
            if !policy.telemetry.file || self.quiet(pid, path, now) {
                return None;
            }
            let owner = reader().and_then(|p| table.get(p).cloned().or_else(|| table.observe(p)));
            let mut e = events::event(
                "edr.file",
                "file_read",
                format!(
                    "{} read {path}",
                    owner
                        .as_ref()
                        .map_or("an unknown process", |p| p.name.as_str())
                ),
            );
            e.fields.insert("file.path".into(), path.to_owned());
            e.fields.insert("fim.rule".into(), path.to_owned());
            if let Some(p) = &owner {
                events::with_process(&mut e, p);
            }
            return Some(Outcome::Emit(e));
        }
        if mask & FAN_CLOSE_WRITE != 0 && self.ransom_roots.iter().any(|r| under(path, r)) {
            let files = self
                .detector
                .observe(&policy.ransomware, pid, path, &head(), now)?;
            let owner = reader().and_then(|p| table.get(p).cloned().or_else(|| table.observe(p)));
            let kill = policy.ransomware.kill && pid > 1;
            let mut e = events::detection(
                "ransomware",
                Severity::Critical,
                format!(
                    "{} rewrote {} files with encrypted-looking content in {} seconds{}",
                    owner
                        .as_ref()
                        .map_or("an unknown process", |p| p.name.as_str()),
                    files.len(),
                    policy.ransomware.window_secs,
                    if kill { "; the agent killed it" } else { "" }
                ),
            );
            e.fields.insert("file.path".into(), files[0].clone());
            e.fields.insert("detection.files".into(), files.join("\n"));
            e.fields.insert("detection.killed".into(), kill.to_string());
            if let Some(p) = &owner {
                events::with_process(&mut e, p);
            }
            return Some(if kill {
                Outcome::Kill(pid as u32, e)
            } else {
                Outcome::Emit(e)
            });
        }
        None
    }
}

/// Creates the policy's canary files that are missing. Returns errors by path.
pub fn plant_canaries(paths: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    for p in paths {
        let path = Path::new(p);
        if path.exists() {
            continue;
        }
        if let Err(e) = std::fs::write(path, CANARY_TEXT) {
            errors.push(format!("{p}: {e}"));
        }
    }
    errors
}

/// The fanotify collector thread state.
pub struct FanCollector {
    /// Where the record of planted honeytokens lives; none plants nothing.
    token_state: Option<PathBuf>,
    fan: Option<Fanotify>,
    watcher: Option<Watcher>,
    generation: u64,
    buf: Vec<u8>,
}

impl FanCollector {
    pub fn new() -> FanCollector {
        FanCollector {
            token_state: None,
            fan: None,
            watcher: None,
            generation: 0,
            buf: vec![0u8; 64 * 1024],
        }
    }

    /// Plants and watches the policy's honeytoken files, keeping the record
    /// of what it planted in `dir`.
    pub fn with_token_state(mut self, dir: &Path) -> FanCollector {
        self.token_state = Some(dir.to_owned());
        self
    }

    fn rebuild(&mut self, shared: &Shared) -> io::Result<()> {
        let policy = shared.policy();
        let fan = Fanotify::new()?;
        let mut errors = plant_canaries(&policy.canary.paths);
        let mut watcher = Watcher::new(&policy);
        if let Some(dir) = &self.token_state {
            let synced = crate::deceive::files::sync(&policy.deception, dir);
            errors.extend(synced.errors);
            watcher.tokens = synced.watched;
        }
        for t in watcher.tokens.keys() {
            let mask = FAN_OPEN | FAN_ACCESS | FAN_MODIFY | FAN_CLOSE_WRITE;
            if let Err(e) = fan.mark_file(Path::new(t), mask) {
                errors.push(format!("{t}: {e}"));
            }
        }
        for c in &watcher.canaries {
            if let Err(e) = fan.mark_file(Path::new(c), FAN_OPEN | FAN_MODIFY | FAN_CLOSE_WRITE) {
                errors.push(format!("{c}: {e}"));
            }
        }
        for r in &watcher.reads {
            if let Err(e) = fan.mark_file(Path::new(r), FAN_OPEN) {
                errors.push(format!("{r}: {e}"));
            }
        }
        let mut mounts: Vec<PathBuf> = Vec::new();
        for root in &watcher.ransom_roots {
            let p = PathBuf::from(root);
            if p.exists() && !mounts.contains(&p) {
                if let Err(e) = fan.mark_mount(&p, FAN_CLOSE_WRITE) {
                    errors.push(format!("{root}: {e}"));
                }
                mounts.push(p);
            }
        }
        if !errors.is_empty() {
            tracing::warn!(?errors, "some fanotify marks failed");
        }
        self.fan = Some(fan);
        self.watcher = Some(watcher);
        Ok(())
    }

    pub fn step(&mut self, shared: &Shared) -> io::Result<()> {
        if self.generation != shared.generation() || self.fan.is_none() {
            self.generation = shared.generation();
            self.rebuild(shared)?;
        }
        let (Some(fan), Some(watcher)) = (&self.fan, &mut self.watcher) else {
            return Ok(());
        };
        let batch = fan.read(&mut self.buf, 1000)?;
        if batch.is_empty() {
            return Ok(());
        }
        let policy = shared.policy();
        let now = Instant::now();
        for ev in batch {
            if ev.pid == shared.own_pid {
                continue;
            }
            let Some(fd) = ev.fd else { continue };
            let Some(path) = crate::sys::fd_path(&fd) else {
                continue;
            };
            let mut head = || crate::sys::pread_head(&fd, 64 * 1024);
            let outcome = {
                let mut table = shared.table();
                watcher.classify(
                    &policy,
                    &mut table,
                    Touch {
                        path: &path,
                        mask: ev.mask,
                        pid: ev.pid,
                        now,
                    },
                    &mut head,
                )
            };
            match outcome {
                Some(Outcome::Emit(e)) => shared.sink.send(NAME, e),
                Some(Outcome::Kill(pid, mut e)) => {
                    if let Err(err) = crate::sys::kill(pid) {
                        e.fields.insert("detection.killed".into(), "false".into());
                        e.fields
                            .insert("detection.kill_error".into(), err.to_string());
                    }
                    shared.sink.send(NAME, e);
                }
                None => {}
            }
        }
        watcher.detector_sweep(&policy, now);
        Ok(())
    }
}

impl Default for FanCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Watcher {
    fn detector_sweep(&mut self, policy: &Policy, now: Instant) {
        self.detector.sweep(&policy.ransomware, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::fake::FakeProc;

    #[test]
    fn canaries_reads_and_ransomware_bursts_are_told_apart() {
        let f = FakeProc::new();
        f.add(
            400,
            1,
            "/usr/bin/python3",
            &["python3", "steal.py"],
            33,
            400,
        );
        f.add(500, 1, "/tmp/locker", &["/tmp/locker"], 0, 500);
        let mut table = ProcessTable::new(f.fs(), "agent-1", 1 << 20);
        let keys = f.host_file("/root/.ssh");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("id_ed25519"), "key").unwrap();
        let mut policy = Policy::default();
        policy.canary.paths = vec!["/srv/finance/passwords.xlsx".into()];
        policy.fim.read_paths = vec![format!("{}/id_*", keys.display())];
        policy.ransomware.paths = vec!["/home".into()];
        policy.ransomware.min_files = 3;
        policy.ransomware.kill = true;
        let mut w = Watcher::new(&policy);
        assert_eq!(w.reads.len(), 1);
        let now = Instant::now();
        let mut nothing = Vec::new;

        let c = w
            .classify(
                &policy,
                &mut table,
                Touch {
                    path: "/srv/finance/passwords.xlsx",
                    mask: FAN_OPEN,
                    pid: 400,
                    now,
                },
                &mut nothing,
            )
            .unwrap();
        let Outcome::Emit(e) = c else { panic!() };
        assert_eq!(e.get("detection.name").as_deref(), Some("canary"));
        assert_eq!(e.get("process").as_deref(), Some("python3"));
        assert!(
            w.classify(
                &policy,
                &mut table,
                Touch {
                    path: "/srv/finance/passwords.xlsx",
                    mask: FAN_OPEN,
                    pid: 400,
                    now
                },
                &mut nothing
            )
            .is_none(),
            "the same touch within a minute is quiet"
        );

        let key = keys.join("id_ed25519").to_string_lossy().into_owned();
        let Some(Outcome::Emit(r)) = w.classify(
            &policy,
            &mut table,
            Touch {
                path: &key,
                mask: FAN_OPEN,
                pid: 400,
                now,
            },
            &mut nothing,
        ) else {
            panic!()
        };
        assert_eq!(r.action.as_deref(), Some("file_read"));
        assert_eq!(
            r.get("process.executable").as_deref(),
            Some("/usr/bin/python3")
        );

        let mut x = 88172645463325252u64;
        let enc: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect();
        let mut head = || enc.clone();
        let mut last = None;
        for i in 0..3 {
            last = w.classify(
                &policy,
                &mut table,
                Touch {
                    path: &format!("/home/a/f{i}.enc"),
                    mask: FAN_CLOSE_WRITE,
                    pid: 500,
                    now,
                },
                &mut head,
            );
        }
        let Some(Outcome::Kill(pid, d)) = last else {
            panic!("{last:?}")
        };
        assert_eq!(pid, 500);
        assert_eq!(d.get("detection.name").as_deref(), Some("ransomware"));
        assert_eq!(d.get("detection.killed").as_deref(), Some("true"));
        assert_eq!(d.severity, Severity::Critical);
        assert!(
            w.classify(
                &policy,
                &mut table,
                Touch {
                    path: "/srv/other",
                    mask: FAN_CLOSE_WRITE,
                    pid: 500,
                    now
                },
                &mut head
            )
            .is_none(),
            "outside the watched trees"
        );
    }

    #[test]
    fn missing_canaries_are_planted_and_existing_ones_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.txt");
        let b = d.path().join("b.txt");
        std::fs::write(&b, "mine").unwrap();
        let errs = plant_canaries(&[
            a.to_string_lossy().into_owned(),
            b.to_string_lossy().into_owned(),
            "/nonexistent-dir/x".into(),
        ]);
        assert_eq!(errs.len(), 1);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), CANARY_TEXT);
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "mine");
    }

    #[test]
    fn planted_honeytokens_report_opens_copies_and_changes_with_the_process() {
        use base64::Engine;
        use secops_core::deception::{Deception, FileToken, field};
        let f = FakeProc::new();
        f.add(
            610,
            1,
            "/usr/bin/cp",
            &["cp", "credentials", "/tmp/x"],
            0,
            610,
        );
        f.add(620, 1, "/usr/bin/python3", &["python3", "loot.py"], 0, 620);
        f.add(630, 1, "/usr/bin/vim", &["vim", ".env"], 0, 630);
        let mut table = ProcessTable::new(f.fs(), "agent-1", 1 << 20);
        let state = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let aws = home.path().join(".aws/credentials");
        let env = home.path().join(".env");
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let deception = Deception {
            enabled: true,
            files: vec![
                FileToken {
                    id: "tok-aws".into(),
                    path: aws.to_string_lossy().into_owned(),
                    content_b64: b64("[default]\naws_access_key_id = AKIAFAKEFAKEFAKE\n"),
                    mode: 0o600,
                },
                FileToken {
                    id: "tok-env".into(),
                    path: env.to_string_lossy().into_owned(),
                    content_b64: b64("DATABASE_URL=postgres://app:x@db.example/prod\n"),
                    mode: 0o600,
                },
            ],
            ..Deception::default()
        };
        let policy = Policy {
            deception,
            ..Policy::default()
        };
        let synced = crate::deceive::files::sync(&policy.deception, state.path());
        assert!(synced.errors.is_empty(), "{:?}", synced.errors);
        let mut w = Watcher::new(&policy);
        w.tokens = synced.watched;
        let now = Instant::now();
        let mut nothing = Vec::new;
        let aws_s = aws.to_string_lossy().into_owned();
        let env_s = env.to_string_lossy().into_owned();
        let mut touch = |w: &mut Watcher, path: &str, mask: u64, pid: i32| match w.classify(
            &policy,
            &mut table,
            Touch {
                path,
                mask,
                pid,
                now,
            },
            &mut nothing,
        ) {
            Some(Outcome::Emit(e)) => Some(e),
            Some(Outcome::Kill(..)) => panic!("a token never kills"),
            None => None,
        };
        let copy = touch(&mut w, &aws_s, FAN_OPEN, 610).unwrap();
        assert_eq!(copy.kind, "deception.file");
        assert_eq!(copy.action.as_deref(), Some("file_copy"));
        assert_eq!(copy.get(field::TOKEN_ID).as_deref(), Some("tok-aws"));
        assert_eq!(copy.get("process").as_deref(), Some("cp"));
        assert_eq!(copy.severity, Severity::High);
        assert!(
            touch(&mut w, &aws_s, FAN_ACCESS, 610).is_none(),
            "one report per process a minute"
        );
        let read = touch(&mut w, &env_s, FAN_ACCESS, 620).unwrap();
        assert_eq!(read.action.as_deref(), Some("file_read"));
        assert_eq!(
            read.get("process.executable").as_deref(),
            Some("/usr/bin/python3")
        );
        let changed = touch(&mut w, &aws_s, FAN_CLOSE_WRITE, 630).unwrap();
        assert_eq!(changed.action.as_deref(), Some("file_modify"));
        assert!(changed.message.contains("vim modified the honeytoken"));
        assert!(touch(&mut w, "/etc/hostname", FAN_OPEN, 620).is_none());
    }
}
