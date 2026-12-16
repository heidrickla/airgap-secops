use super::Parser;
use secops_core::Event;

/// Events that arrive already structured (the network sensor's `ndr.*`, the agent's
/// `edr.*`, imported `suricata.*` and `zeek.*`) pass through untouched, so no
/// text parser re-reads their message.
pub struct Structured;

impl Parser for Structured {
    fn name(&self) -> &'static str {
        "structured"
    }

    fn matches_program(&self, _program: &str) -> bool {
        false
    }

    fn parse(&self, ev: &mut Event) -> bool {
        ["ndr.", "edr.", "suricata.", "zeek."]
            .iter()
            .any(|prefix| ev.kind.starts_with(prefix))
    }
}
