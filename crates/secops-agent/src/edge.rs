//! The policy's edge filter, applied to every event before it is queued for
//! the SOC. What it leaves out is counted per kind in the heartbeat's
//! collector counters as `filter:<kind>`, so the server still sees how much
//! was cut at the source. Security-relevant events are never left out.

use secops_core::Event;
use secops_core::agent::Policy;
use secops_core::edge::CompiledEdge;

use crate::events::Stats;

/// The prefix of the heartbeat collector counters that count filtered events.
pub const COUNTER_PREFIX: &str = secops_core::edge::AGENT_COUNTER_PREFIX;

#[derive(Default)]
pub struct EdgeGate {
    compiled: CompiledEdge,
}

impl EdgeGate {
    /// The gate for a policy. A filter the agent cannot compile (an older
    /// server would not send one) lets everything through and says why.
    pub fn new(p: &Policy, stats: &Stats) -> EdgeGate {
        match p.edge_filter.compile() {
            Ok(compiled) => {
                stats.error("edge_filter", None);
                EdgeGate { compiled }
            }
            Err(e) => {
                stats.error("edge_filter", Some(e));
                EdgeGate::default()
            }
        }
    }

    /// True when the event goes to the SOC; a skipped one is counted.
    pub fn admit(&self, e: &Event, stats: &Stats) -> bool {
        if self.compiled.skips(e) {
            stats.count(&format!("{COUNTER_PREFIX}{}", e.kind), 1);
            false
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_core::edge::EdgeFilter;

    #[test]
    fn the_gate_skips_and_counts_what_the_policy_names() {
        let stats = Stats::default();
        let p = Policy {
            edge_filter: EdgeFilter {
                skip_kinds: vec!["ndr.arp".into()],
                ignore_ports: vec![5353],
                ..EdgeFilter::default()
            },
            ..Policy::default()
        };
        let gate = EdgeGate::new(&p, &stats);
        let mut arp = Event::new("agent", "", "arp");
        arp.kind = "ndr.arp".into();
        let mut conn = Event::new("agent", "", "conn");
        conn.kind = "edr.network".into();
        assert!(!gate.admit(&arp, &stats));
        assert!(!gate.admit(&arp, &stats));
        assert!(gate.admit(&conn, &stats));
        conn.fields.insert("destination.port".into(), "5353".into());
        assert!(!gate.admit(&conn, &stats));
        let mut det = Event::new("agent", "", "canary");
        det.kind = "edr.detection".into();
        det.fields.insert("destination.port".into(), "5353".into());
        assert!(gate.admit(&det, &stats), "detections always go out");
        let c = stats.collectors();
        assert_eq!(c.get("filter:ndr.arp"), Some(&2));
        assert_eq!(c.get("filter:edr.network"), Some(&1));
        assert!(stats.errors().is_empty());
    }

    #[test]
    fn an_empty_policy_filter_passes_everything() {
        let stats = Stats::default();
        let gate = EdgeGate::new(&Policy::default(), &stats);
        let mut e = Event::new("agent", "", "x");
        e.kind = "ndr.arp".into();
        assert!(gate.admit(&e, &stats));
        assert!(stats.collectors().is_empty());
    }
}
