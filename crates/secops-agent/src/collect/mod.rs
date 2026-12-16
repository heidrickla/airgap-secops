//! Collectors. Each reads one kernel or system interface on its own thread
//! and puts events on the sink. The interface sits behind a small trait or a
//! pure translation function, so the logic is tested without root.

pub mod fanotify;
pub mod fim;
pub mod journal;
pub mod modules;
pub mod network;
pub mod process;
pub mod ransomware;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use secops_core::agent::Policy;

use crate::events::EventSink;
use crate::proc::ProcessTable;

/// What every collector thread shares.
pub struct Shared {
    policy: RwLock<Arc<Policy>>,
    /// Bumped on every policy change, so collectors rebuild their watches.
    generation: AtomicU64,
    stop: AtomicBool,
    pub table: Mutex<ProcessTable>,
    pub sink: EventSink,
    pub own_pid: i32,
    /// Executables to scan with YARA as they start.
    pub yara_exec: Mutex<Option<std::sync::mpsc::SyncSender<crate::respond::yara::ExecScan>>>,
}

impl Shared {
    pub fn new(policy: Policy, table: ProcessTable, sink: EventSink) -> Arc<Shared> {
        Arc::new(Shared {
            policy: RwLock::new(Arc::new(policy)),
            generation: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            table: Mutex::new(table),
            sink,
            own_pid: std::process::id() as i32,
            yara_exec: Mutex::new(None),
        })
    }

    pub fn policy(&self) -> Arc<Policy> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_policy(&self, p: Policy) {
        self.table().set_hash_max(p.fim.hash_max_bytes);
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(p);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn table(&self) -> std::sync::MutexGuard<'_, ProcessTable> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Runs a collector loop on its own thread. A failing iteration records its
/// error for the heartbeat and is retried after a pause, so one broken
/// interface never takes the others down.
pub fn spawn<F>(name: &'static str, shared: Arc<Shared>, mut step: F) -> std::thread::JoinHandle<()>
where
    F: FnMut(&Shared) -> std::io::Result<()> + Send + 'static,
{
    std::thread::Builder::new()
        .name(format!("collect-{name}"))
        .spawn(move || {
            while !shared.stopping() {
                match step(&shared) {
                    Ok(()) => shared.sink.stats().error(name, None),
                    Err(e) => {
                        tracing::warn!(collector = name, error = %e, "collector failed");
                        shared.sink.stats().error(name, Some(e.to_string()));
                        for _ in 0..30 {
                            if shared.stopping() {
                                return;
                            }
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
            }
        })
        .expect("spawning a collector thread")
}

/// Expands `*` in path components (`/home/*/.ssh`) against the filesystem.
pub fn expand_glob(pattern: &str) -> Vec<std::path::PathBuf> {
    let mut out = vec![std::path::PathBuf::from("/")];
    for part in pattern.trim_start_matches('/').split('/') {
        if part.is_empty() {
            continue;
        }
        let mut next = Vec::new();
        for base in out {
            if part.contains('*') {
                let (pre, post) = part.split_once('*').unwrap_or((part, ""));
                if let Ok(rd) = std::fs::read_dir(&base) {
                    let mut names: Vec<_> = rd
                        .filter_map(|e| e.ok())
                        .filter(|e| {
                            let n = e.file_name();
                            let n = n.to_string_lossy();
                            n.starts_with(pre)
                                && n.ends_with(post)
                                && n.len() >= pre.len() + post.len()
                        })
                        .map(|e| e.path())
                        .collect();
                    names.sort();
                    next.extend(names);
                }
            } else {
                next.push(base.join(part));
            }
        }
        out = next;
        if out.len() > 4096 {
            out.truncate(4096);
        }
    }
    out.into_iter().filter(|p| p.exists()).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn globs_expand_per_component() {
        let d = tempfile::tempdir().unwrap();
        for u in ["alice", "bob"] {
            std::fs::create_dir_all(d.path().join("home").join(u).join(".ssh")).unwrap();
        }
        std::fs::create_dir_all(d.path().join("home/carol")).unwrap();
        std::fs::write(d.path().join("home/alice/.ssh/id_ed25519"), "k").unwrap();
        std::fs::write(d.path().join("home/alice/.ssh/id_ed25519.pub"), "k").unwrap();
        let base = d.path().to_string_lossy();
        let got = super::expand_glob(&format!("{base}/home/*/.ssh"));
        assert_eq!(got.len(), 2);
        let keys = super::expand_glob(&format!("{base}/home/*/.ssh/id_*"));
        assert_eq!(keys.len(), 2, "{keys:?}");
        assert!(super::expand_glob(&format!("{base}/nothing/*")).is_empty());
    }
}
