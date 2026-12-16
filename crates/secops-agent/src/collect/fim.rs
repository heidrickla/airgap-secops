//! File integrity monitoring with inotify on the policy's paths. inotify does
//! not say who changed a file; reads with the reader come from fanotify.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use secops_core::{Event, Severity};

use crate::collect::{Shared, expand_glob};
use crate::events;
use crate::proc::HashCache;
use crate::sys::{Inotify, InotifyEvent};

pub const NAME: &str = "fim";

const MASK: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;

/// Turns raw inotify records into file events.
pub struct FimState {
    /// Watch descriptor to the watched path (the `fim.rule`).
    pub wds: HashMap<i32, PathBuf>,
    created: HashMap<PathBuf, Instant>,
    hashes: HashCache,
}

impl FimState {
    pub fn new(hash_max: u64) -> FimState {
        FimState {
            wds: HashMap::new(),
            created: HashMap::new(),
            hashes: HashCache::new(hash_max),
        }
    }

    pub fn set_hash_max(&mut self, max: u64) {
        self.hashes.set_max_bytes(max);
    }

    fn file_event(&mut self, action: &str, path: &Path, rule: &Path) -> Event {
        let mut e = events::event(
            "edr.file",
            action,
            format!("{} {}", action.trim_start_matches("file_"), path.display()),
        );
        e.severity = Severity::Info;
        e.fields
            .insert("file.path".into(), path.to_string_lossy().into_owned());
        e.fields
            .insert("fim.rule".into(), rule.to_string_lossy().into_owned());
        if matches!(action, "file_create" | "file_modify" | "file_attrib")
            && let Ok(meta) = std::fs::symlink_metadata(path)
        {
            use std::os::unix::fs::MetadataExt;
            e.fields.insert("file.size".into(), meta.len().to_string());
            e.fields
                .insert("file.mode".into(), format!("{:o}", meta.mode() & 0o7777));
            e.fields.insert("file.uid".into(), meta.uid().to_string());
            if meta.is_file()
                && action != "file_attrib"
                && let Some(h) = self.hashes.hash(path)
            {
                e.fields.insert("file.hash.sha256".into(), h);
            }
        }
        e
    }

    /// Translates one batch. A create followed by its first write is one
    /// `file_create`; a move pair is one `file_rename`.
    pub fn translate(&mut self, batch: &[InotifyEvent], now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        let mut moved_from: HashMap<u32, (PathBuf, PathBuf)> = HashMap::new();
        let mut done: Vec<(String, PathBuf)> = Vec::new();
        self.created
            .retain(|_, t| now.duration_since(*t) < Duration::from_secs(10));
        for ev in batch {
            let Some(rule) = self.wds.get(&ev.wd).cloned() else {
                continue;
            };
            let path = if ev.name.is_empty() {
                rule.clone()
            } else {
                rule.join(&ev.name)
            };
            let m = ev.mask;
            let is_dir = m & libc::IN_ISDIR != 0;
            let action = if m & libc::IN_CREATE != 0 {
                if is_dir
                    || std::fs::symlink_metadata(&path).is_ok_and(|x| x.file_type().is_symlink())
                {
                    Some("file_create")
                } else {
                    // Reported with its content once the writer closes it.
                    self.created.insert(path.clone(), now);
                    None
                }
            } else if m & libc::IN_CLOSE_WRITE != 0 {
                if self.created.remove(&path).is_some() {
                    Some("file_create")
                } else {
                    Some("file_modify")
                }
            } else if m & (libc::IN_DELETE | libc::IN_DELETE_SELF) != 0 {
                if self.created.remove(&path).is_some() {
                    None
                } else {
                    Some("file_delete")
                }
            } else if m & libc::IN_MOVED_FROM != 0 {
                moved_from.insert(ev.cookie, (path.clone(), rule.clone()));
                None
            } else if m & libc::IN_MOVED_TO != 0 {
                if let Some((from, _)) = moved_from.remove(&ev.cookie) {
                    let mut e = self.file_event("file_rename", &from, &rule);
                    e.fields.insert(
                        "file.target_path".into(),
                        path.to_string_lossy().into_owned(),
                    );
                    if let Some(h) = self.hashes.hash(&path) {
                        e.fields.insert("file.hash.sha256".into(), h);
                    }
                    out.push(e);
                    None
                } else {
                    Some("file_create")
                }
            } else if m & libc::IN_ATTRIB != 0 {
                Some("file_attrib")
            } else if m & libc::IN_MOVE_SELF != 0 {
                Some("file_delete")
            } else {
                None
            };
            if let Some(a) = action {
                let key = (a.to_owned(), path.clone());
                // A rewrite right after the create is part of the create.
                let after_create =
                    a == "file_modify" && done.contains(&("file_create".to_owned(), path.clone()));
                if !done.contains(&key) && !after_create {
                    done.push(key);
                    out.push(self.file_event(a, &path, &rule));
                }
            }
        }
        let mut rest: Vec<_> = moved_from.into_values().collect();
        rest.sort();
        for (from, rule) in rest {
            out.push(self.file_event("file_delete", &from, &rule));
        }
        out
    }
}

/// The inotify collector: watches the policy paths, rebuilt when the policy
/// changes and every five minutes, so new home directories are picked up.
pub struct Fim {
    ino: Inotify,
    state: FimState,
    generation: u64,
    rebuilt: Instant,
    buf: Vec<u8>,
}

impl Fim {
    pub fn new() -> io::Result<Fim> {
        Ok(Fim {
            ino: Inotify::new()?,
            state: FimState::new(32 * 1024 * 1024),
            generation: 0,
            rebuilt: Instant::now(),
            buf: vec![0u8; 64 * 1024],
        })
    }

    fn rewatch(&mut self, shared: &Shared) {
        for wd in self.state.wds.keys() {
            self.ino.rm_watch(*wd);
        }
        self.state.wds.clear();
        let policy = shared.policy();
        self.state.set_hash_max(policy.fim.hash_max_bytes);
        if !policy.telemetry.file {
            return;
        }
        let mut errors = Vec::new();
        for pattern in &policy.fim.paths {
            for path in expand_glob(pattern) {
                match self.ino.add_watch(&path, MASK) {
                    Ok(wd) => {
                        self.state.wds.insert(wd, path);
                    }
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            }
        }
        if !errors.is_empty() {
            tracing::warn!(?errors, "some FIM paths are not watched");
        }
    }

    pub fn step(&mut self, shared: &Shared) -> io::Result<()> {
        if self.generation != shared.generation()
            || self.rebuilt.elapsed() > Duration::from_secs(300)
        {
            self.generation = shared.generation();
            self.rebuilt = Instant::now();
            self.rewatch(shared);
        }
        let batch = self.ino.read(&mut self.buf, 1000)?;
        if batch.iter().any(|e| e.mask & libc::IN_Q_OVERFLOW != 0) {
            shared.sink.stats().error(
                NAME,
                Some("inotify queue overflowed; some changes were missed".into()),
            );
        }
        for e in self.state.translate(&batch, Instant::now()) {
            shared.sink.send(NAME, e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(wd: i32, mask: u32, cookie: u32, name: &str) -> InotifyEvent {
        InotifyEvent {
            wd,
            mask,
            cookie,
            name: name.into(),
        }
    }

    #[test]
    fn creates_writes_renames_and_deletes_become_file_events() {
        let d = tempfile::tempdir().unwrap();
        let units = d.path().join("systemd");
        std::fs::create_dir_all(&units).unwrap();
        let mut s = FimState::new(1 << 20);
        s.wds.insert(1, units.clone());
        let unit = units.join("evil.service");
        std::fs::write(&unit, "[Service]\nExecStart=/tmp/x\n").unwrap();
        let now = Instant::now();
        let out = s.translate(
            &[
                ev(1, libc::IN_CREATE, 0, "evil.service"),
                ev(1, libc::IN_CLOSE_WRITE, 0, "evil.service"),
                ev(1, libc::IN_CLOSE_WRITE, 0, "evil.service"),
            ],
            now,
        );
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].action.as_deref(), Some("file_create"));
        assert_eq!(out[0].get("file.path").unwrap(), unit.to_string_lossy());
        assert_eq!(out[0].get("fim.rule").unwrap(), units.to_string_lossy());
        assert_eq!(out[0].get("file.hash.sha256").map(|h| h.len()), Some(64));

        std::fs::write(units.join("b"), "x").unwrap();
        let out = s.translate(
            &[
                ev(1, libc::IN_CLOSE_WRITE, 0, "evil.service"),
                ev(1, libc::IN_MOVED_FROM, 9, "a.tmp"),
                ev(1, libc::IN_MOVED_TO, 9, "b"),
                ev(1, libc::IN_MOVED_FROM, 10, "gone"),
                ev(1, libc::IN_DELETE, 0, "old.timer"),
                ev(1, libc::IN_ATTRIB, 0, "evil.service"),
                ev(7, libc::IN_DELETE, 0, "unknown-watch"),
            ],
            now,
        );
        let actions: Vec<_> = out.iter().map(|e| e.action.clone().unwrap()).collect();
        assert_eq!(
            actions,
            [
                "file_modify",
                "file_rename",
                "file_delete",
                "file_attrib",
                "file_delete"
            ]
        );
        assert_eq!(
            out[1].get("file.target_path").unwrap(),
            units.join("b").to_string_lossy()
        );
        assert!(out[4].get("file.path").unwrap().ends_with("gone"));
    }

    #[test]
    fn a_watched_file_reports_its_own_path() {
        let d = tempfile::tempdir().unwrap();
        let preload = d.path().join("ld.so.preload");
        std::fs::write(&preload, "/tmp/libx.so\n").unwrap();
        let mut s = FimState::new(1 << 20);
        s.wds.insert(3, preload.clone());
        let out = s.translate(&[ev(3, libc::IN_CLOSE_WRITE, 0, "")], Instant::now());
        assert_eq!(out[0].get("file.path").unwrap(), preload.to_string_lossy());
        assert_eq!(out[0].action.as_deref(), Some("file_modify"));
    }

    #[test]
    fn real_inotify_sees_a_write_in_a_temporary_directory() {
        // inotify needs no privilege, so this runs the real syscall path.
        let d = tempfile::tempdir().unwrap();
        let ino = Inotify::new().unwrap();
        let wd = ino.add_watch(d.path(), MASK).unwrap();
        std::fs::write(d.path().join("cron"), "* * * * * root /tmp/x\n").unwrap();
        let mut buf = vec![0u8; 4096];
        let batch = ino.read(&mut buf, 2000).unwrap();
        let mut s = FimState::new(1 << 20);
        s.wds.insert(wd, d.path().to_path_buf());
        let out = s.translate(&batch, Instant::now());
        assert_eq!(out.len(), 1, "{batch:?}");
        assert_eq!(out[0].action.as_deref(), Some("file_create"));
    }
}
