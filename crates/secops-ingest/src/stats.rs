//! Per-listener counters for the Sources page.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counters a listener updates; cheap to read from any thread.
#[derive(Debug)]
pub struct ListenerStats {
    /// A label such as `syslog-udp`, so the Sources page can name the row.
    pub name: &'static str,
    events: AtomicU64,
    errors: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct StatsSnapshot {
    pub events: u64,
    pub errors: u64,
}

impl ListenerStats {
    pub fn new(name: &'static str) -> Self {
        ListenerStats {
            name,
            events: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    pub fn event(&self) {
        self.events.fetch_add(1, Ordering::Relaxed);
    }

    pub fn error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            events: self.events.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}
