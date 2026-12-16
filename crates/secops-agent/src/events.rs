//! Turning observations into `edr.*` events, and the sink collectors send
//! them to.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use secops_core::{Event, Severity};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::netlink::SockEntry;
use crate::proc::ProcInfo;

/// Counters the heartbeat reports.
#[derive(Debug, Default)]
pub struct Stats {
    pub events_sent: AtomicU64,
    pub dropped: AtomicU64,
    pub buffered: AtomicU64,
    collectors: Mutex<BTreeMap<String, u64>>,
    errors: Mutex<BTreeMap<String, String>>,
}

impl Stats {
    pub fn count(&self, collector: &str, n: u64) {
        let mut m = self.collectors.lock().unwrap_or_else(|e| e.into_inner());
        *m.entry(collector.to_owned()).or_default() += n;
    }

    /// Records a collector's latest error; `None` clears it.
    pub fn error(&self, collector: &str, err: Option<String>) {
        let mut m = self.errors.lock().unwrap_or_else(|e| e.into_inner());
        match err {
            Some(e) => {
                m.insert(collector.to_owned(), e);
            }
            None => {
                m.remove(collector);
            }
        }
    }

    pub fn collectors(&self) -> BTreeMap<String, u64> {
        self.collectors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn errors(&self) -> BTreeMap<String, String> {
        self.errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// Where collectors put events. Never blocks: a full queue drops the event
/// and counts it, so a stalled server cannot stall the kernel readers.
#[derive(Clone)]
pub struct EventSink {
    tx: tokio::sync::mpsc::Sender<Event>,
    stats: std::sync::Arc<Stats>,
}

impl EventSink {
    pub fn new(tx: tokio::sync::mpsc::Sender<Event>, stats: std::sync::Arc<Stats>) -> EventSink {
        EventSink { tx, stats }
    }

    pub fn send(&self, collector: &str, e: Event) {
        if self.tx.try_send(e).is_ok() {
            self.stats.count(collector, 1);
        } else {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }
}

/// A new agent event. The server overwrites source, host and agent.id.
pub fn event(kind: &str, action: &str, message: String) -> Event {
    let mut e = Event::new("agent", "", &message);
    e.kind = kind.to_owned();
    e.action = Some(action.to_owned());
    e
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn set(e: &mut Event, k: &str, v: impl Into<String>) {
    e.fields.insert(k.to_owned(), v.into());
}

fn set_opt(e: &mut Event, k: &str, v: &Option<String>) {
    if let Some(v) = v {
        set(e, k, v.clone());
    }
}

/// Adds the process fields every process-linked event carries.
pub fn with_process(e: &mut Event, p: &ProcInfo) {
    e.process = Some(p.name.clone());
    if e.user.is_none() {
        e.user.clone_from(&p.user);
    }
    set(e, "process.entity_id", p.entity_id.clone());
    set(e, "process.pid", p.pid.to_string());
    set_opt(e, "process.executable", &p.executable);
}

/// `edr.process` `process_start`, or `process_running` for what was already
/// running when the agent started (so rules keyed on starts do not re-fire).
pub fn process_start(p: &ProcInfo, running: bool) -> Event {
    let action = if running {
        "process_running"
    } else {
        "process_start"
    };
    let cmd = p.command_line.clone().unwrap_or_else(|| p.name.clone());
    let mut e = event(
        "edr.process",
        action,
        format!(
            "{} started {}",
            p.user.as_deref().unwrap_or("unknown user"),
            cmd
        ),
    );
    e.time = if running {
        OffsetDateTime::now_utc()
    } else {
        p.start
    };
    with_process(&mut e, p);
    set(&mut e, "process.ppid", p.ppid.to_string());
    set_opt(&mut e, "process.parent.entity_id", &p.parent_entity_id);
    set_opt(&mut e, "process.parent.name", &p.parent_name);
    set_opt(&mut e, "process.parent.executable", &p.parent_executable);
    set_opt(&mut e, "process.command_line", &p.command_line);
    set_opt(&mut e, "process.cwd", &p.cwd);
    set_opt(&mut e, "process.hash.sha256", &p.sha256);
    if let Some(uid) = p.uid {
        set(&mut e, "process.user.id", uid.to_string());
    }
    set(&mut e, "process.start", rfc3339(p.start));
    e
}

pub fn process_end(p: &ProcInfo, code: i32, signal: i32) -> Event {
    let how = if signal != 0 {
        format!("killed by signal {signal}")
    } else {
        format!("exited with {code}")
    };
    let mut e = event("edr.process", "process_end", format!("{} {how}", p.name));
    with_process(&mut e, p);
    set(&mut e, "process.exit_code", code.to_string());
    if signal != 0 {
        set(&mut e, "process.exit_signal", signal.to_string());
    }
    e
}

/// `edr.network`: a connection (direction known) or a listener.
pub fn network(s: &SockEntry, inbound: bool, owner: Option<&ProcInfo>) -> Event {
    let transport = if s.proto == 6 { "tcp" } else { "udp" };
    let mut e = if s.is_listener() {
        let mut e = event(
            "edr.network",
            "listen",
            format!(
                "{} listening on {transport} {}:{}",
                owner.map_or("unknown process", |p| p.name.as_str()),
                s.local,
                s.local_port
            ),
        );
        e.src_ip = Some(s.local.to_string());
        set(&mut e, "source.port", s.local_port.to_string());
        e
    } else {
        // Source is who opened the connection.
        let (src, sport, dst, dport) = if inbound {
            (s.remote, s.remote_port, s.local, s.local_port)
        } else {
            (s.local, s.local_port, s.remote, s.remote_port)
        };
        let mut e = event(
            "edr.network",
            "connection_open",
            format!(
                "{} {transport} {src}:{sport} -> {dst}:{dport}",
                owner.map_or("unknown process", |p| p.name.as_str()),
            ),
        );
        e.src_ip = Some(src.to_string());
        e.dst_ip = Some(dst.to_string());
        set(&mut e, "source.port", sport.to_string());
        set(&mut e, "destination.port", dport.to_string());
        set(
            &mut e,
            "network.direction",
            if inbound { "inbound" } else { "outbound" },
        );
        set(
            &mut e,
            "network.community_id",
            secops_core::community_id(s.proto, src, sport, dst, dport),
        );
        e
    };
    set(&mut e, "network.transport", transport);
    if let Some(p) = owner {
        with_process(&mut e, p);
    }
    e
}

/// `edr.detection`.
pub fn detection(name: &str, severity: Severity, message: String) -> Event {
    let mut e = event("edr.detection", "detection", message);
    e.severity = severity;
    set(&mut e, "detection.name", name);
    set(&mut e, "detection.severity", severity.as_str());
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_info() -> ProcInfo {
        ProcInfo {
            entity_id: "a".repeat(32),
            pid: 301,
            ppid: 300,
            parent_entity_id: Some("b".repeat(32)),
            name: "bash".into(),
            executable: Some("/usr/bin/bash".into()),
            command_line: Some("bash -i".into()),
            cwd: Some("/var/www".into()),
            uid: Some(33),
            user: Some("www-data".into()),
            sha256: Some("c".repeat(64)),
            start: OffsetDateTime::UNIX_EPOCH,
            parent_name: Some("nginx".into()),
            parent_executable: Some("/usr/sbin/nginx".into()),
        }
    }

    #[test]
    fn process_events_carry_the_contract_fields() {
        let e = process_start(&proc_info(), false);
        assert_eq!(
            (e.kind.as_str(), e.action.as_deref()),
            ("edr.process", Some("process_start"))
        );
        for (k, v) in [
            ("process.entity_id", "a".repeat(32)),
            ("process.parent.entity_id", "b".repeat(32)),
            ("process.parent.name", "nginx".into()),
            ("process.command_line", "bash -i".into()),
            ("process.user.id", "33".into()),
            ("process.start", "1970-01-01T00:00:00Z".into()),
        ] {
            assert_eq!(e.get(k).as_deref(), Some(v.as_str()), "{k}");
        }
        assert_eq!(e.get("process").as_deref(), Some("bash"));
        assert_eq!(e.get("user").as_deref(), Some("www-data"));
        let running = process_start(&proc_info(), true);
        assert_eq!(running.action.as_deref(), Some("process_running"));
        let end = process_end(&proc_info(), 0, 9);
        assert_eq!(end.get("process.exit_signal").as_deref(), Some("9"));
    }

    #[test]
    fn connections_name_the_initiator_as_source_with_a_community_id() {
        let ip = |s: &str| s.parse().unwrap();
        let s = SockEntry {
            proto: 6,
            state: crate::netlink::TCP_ESTABLISHED,
            local: ip("10.0.0.5"),
            local_port: 22,
            remote: ip("198.51.100.7"),
            remote_port: 50123,
            uid: 0,
            inode: 1,
        };
        let e = network(&s, true, Some(&proc_info()));
        assert_eq!(e.src_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(e.get("destination.port").as_deref(), Some("22"));
        assert_eq!(e.get("network.direction").as_deref(), Some("inbound"));
        assert_eq!(
            e.get("network.community_id"),
            Some(secops_core::community_id(
                6,
                ip("198.51.100.7"),
                50123,
                ip("10.0.0.5"),
                22
            ))
        );
        assert_eq!(e.get("process.entity_id"), Some("a".repeat(32)));
    }
}
