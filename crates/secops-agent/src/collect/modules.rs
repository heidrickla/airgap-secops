//! Kernel module loads, from the difference between two reads of /proc/modules.

use std::collections::HashSet;

use secops_core::{Event, Severity};

use crate::collect::Shared;
use crate::events;

pub const NAME: &str = "modules";

#[derive(Default)]
pub struct ModuleTracker {
    known: Option<HashSet<String>>,
}

impl ModuleTracker {
    /// Events for modules not loaded last time; the first read is the baseline.
    pub fn poll(&mut self, modules: Vec<(String, u64)>) -> Vec<Event> {
        let now: HashSet<String> = modules.iter().map(|m| m.0.clone()).collect();
        let out = match &self.known {
            None => Vec::new(),
            Some(known) => modules
                .into_iter()
                .filter(|(name, _)| !known.contains(name))
                .map(|(name, size)| {
                    let mut e = events::event(
                        "edr.module",
                        "module_load",
                        format!("kernel module {name} loaded"),
                    );
                    e.severity = Severity::Low;
                    e.fields.insert("module.name".into(), name);
                    e.fields.insert("module.size".into(), size.to_string());
                    e
                })
                .collect(),
        };
        self.known = Some(now);
        out
    }
}

pub fn step(shared: &Shared, tracker: &mut ModuleTracker) -> std::io::Result<()> {
    if shared.policy().telemetry.modules {
        let modules = shared.table().fs.modules();
        for e in tracker.poll(modules) {
            shared.sink.send(NAME, e);
        }
    }
    for _ in 0..10 {
        if shared.stopping() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_modules_are_reported_after_the_baseline() {
        let mut t = ModuleTracker::default();
        assert!(t.poll(vec![("ext4".into(), 1)]).is_empty());
        let ev = t.poll(vec![("ext4".into(), 1), ("diamorphine".into(), 16384)]);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].get("module.name").as_deref(), Some("diamorphine"));
        assert_eq!(ev[0].action.as_deref(), Some("module_load"));
        assert!(
            t.poll(vec![("ext4".into(), 1)]).is_empty(),
            "unloads are quiet"
        );
    }
}
