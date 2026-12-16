//! Process starts and exits from the process connector, enriched from /proc.

use std::io;

use crate::collect::Shared;
use crate::events;
use crate::netlink::{NetlinkSocket, ProcEvent, parse_proc_events};
use crate::respond::yara::ExecScan;

pub const NAME: &str = "process";

/// Where process events come from: the kernel, or a test script.
pub trait ProcSource: Send {
    /// Waits up to `timeout_ms`; an empty result is a timeout.
    fn next(&mut self, timeout_ms: i32) -> io::Result<Vec<ProcEvent>>;
}

pub struct CnProc {
    sock: NetlinkSocket,
    buf: Vec<u8>,
}

impl CnProc {
    pub fn open() -> io::Result<CnProc> {
        Ok(CnProc {
            sock: NetlinkSocket::proc_connector()?,
            buf: vec![0u8; 64 * 1024],
        })
    }
}

impl ProcSource for CnProc {
    fn next(&mut self, timeout_ms: i32) -> io::Result<Vec<ProcEvent>> {
        match self.sock.recv(&mut self.buf, timeout_ms) {
            Ok(n) => Ok(parse_proc_events(&self.buf[..n])),
            // ENOBUFS: the kernel dropped events while we were slow. Keep going.
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

/// Reports what is already running, so storylines have their parents.
pub fn snapshot(shared: &Shared) {
    let procs = shared.table().snapshot();
    if !shared.policy().telemetry.process {
        return;
    }
    for p in &procs {
        shared.sink.send(NAME, events::process_start(p, true));
    }
}

/// Handles one batch of connector events.
pub fn handle(shared: &Shared, batch: Vec<ProcEvent>) {
    let policy = shared.policy();
    for ev in batch {
        match ev {
            ProcEvent::Exec { pid } => {
                let Some(info) = shared.table().observe(pid) else {
                    continue;
                };
                if policy.yara.scan_new_executables
                    && !policy.yara.rules.is_empty()
                    && let (Some(exe), Some(sha)) = (&info.executable, &info.sha256)
                    && let Some(tx) = shared
                        .yara_exec
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                {
                    let _ = tx.try_send(ExecScan {
                        path: shared.table().fs.pid_path(pid, "exe"),
                        shown: exe.clone(),
                        sha256: sha.clone(),
                        process: info.clone(),
                    });
                }
                if policy.telemetry.process {
                    shared.sink.send(NAME, events::process_start(&info, false));
                }
            }
            ProcEvent::Exit { pid, code, signal } => {
                let Some(info) = shared.table().exit(pid) else {
                    continue;
                };
                if policy.telemetry.process {
                    shared
                        .sink
                        .send(NAME, events::process_end(&info, code, signal));
                }
            }
        }
    }
}

pub fn step(shared: &Shared, src: &mut dyn ProcSource) -> io::Result<()> {
    let batch = src.next(1000)?;
    handle(shared, batch);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::fake::FakeProc;
    use crate::testutil::shared_with;

    #[test]
    fn execs_and_exits_become_linked_events() {
        let f = FakeProc::new();
        f.add(1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], 0, 1);
        f.add(300, 1, "/usr/sbin/nginx", &["nginx: worker"], 33, 5000);
        let (shared, mut rx) = shared_with(&f, Default::default());
        snapshot(&shared);
        let running: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(running.len(), 2);
        assert!(
            running
                .iter()
                .all(|e| e.action.as_deref() == Some("process_running"))
        );

        f.add(
            301,
            300,
            "/tmp/.x/payload",
            &["/tmp/.x/payload", "-c", "203.0.113.9"],
            33,
            6000,
        );
        handle(
            &shared,
            vec![
                ProcEvent::Exec { pid: 301 },
                ProcEvent::Exec { pid: 999 }, // already gone
                ProcEvent::Exit {
                    pid: 301,
                    code: 0,
                    signal: 9,
                },
                ProcEvent::Exit {
                    pid: 998,
                    code: 0,
                    signal: 0,
                }, // never seen
            ],
        );
        let got: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(got.len(), 2, "{got:?}");
        let start = &got[0];
        assert_eq!(start.action.as_deref(), Some("process_start"));
        assert_eq!(
            start.get("process.executable").as_deref(),
            Some("/tmp/.x/payload")
        );
        assert_eq!(start.get("process.parent.name").as_deref(), Some("nginx"));
        assert_eq!(
            start.get("process.parent.entity_id"),
            running
                .iter()
                .find(|e| e.get("process.pid").as_deref() == Some("300"))
                .and_then(|e| e.get("process.entity_id"))
        );
        assert_eq!(got[1].action.as_deref(), Some("process_end"));
        assert_eq!(
            got[1].get("process.entity_id"),
            start.get("process.entity_id")
        );
        assert_eq!(shared.sink.stats().collectors()["process"], 4);
    }

    #[test]
    fn telemetry_off_still_tracks_processes() {
        let f = FakeProc::new();
        f.add(50, 1, "/usr/bin/sleep", &["sleep", "9"], 0, 50);
        let mut policy = secops_core::agent::Policy::default();
        policy.telemetry.process = false;
        let (shared, mut rx) = shared_with(&f, policy);
        handle(&shared, vec![ProcEvent::Exec { pid: 50 }]);
        assert!(rx.try_recv().is_err());
        assert!(
            shared.table().get(50).is_some(),
            "network events still find owners"
        );
    }
}
