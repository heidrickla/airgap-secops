//! The per-event chain: parse, operator pipeline, asset tags, IOC tags.

use crate::parsers::ParserRegistry;
use crate::pipeline::{Assets, Pipeline};
use secops_core::Event;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Returns the tags for an event that matches threat intel, e.g. `ioc:abuse-ch`.
/// secops-intel provides it; ingest only appends what it returns.
pub type IocCallback = Arc<dyn Fn(&Event) -> Vec<String> + Send + Sync>;

/// Sources whose events arrive already normalized (the endpoint agent and
/// the network sensor, docs/DESIGN-XDR.md): parsers would only misread their
/// messages, so they skip parsing and go straight to the pipeline.
pub const STRUCTURED_SOURCES: &[&str] = &["agent", "sensor"];

#[derive(Default)]
pub struct Processor {
    pub registry: ParserRegistry,
    pub pipeline: Pipeline,
    pub assets: Assets,
    pub ioc: Option<IocCallback>,
}

impl Processor {
    /// Runs one event through the chain. `None` means a pipeline rule dropped it.
    ///
    /// The pipeline runs after parsing so rules see normalized fields, and
    /// enrichment runs last so tags reflect any field a rule rewrote.
    pub fn process(&self, mut ev: Event) -> Option<Event> {
        if !STRUCTURED_SOURCES.contains(&ev.source.as_str()) {
            self.registry.apply(&mut ev);
        }
        if !self.pipeline.apply(&mut ev) {
            return None;
        }
        self.assets.enrich(&mut ev);
        if let Some(ioc) = &self.ioc {
            for tag in ioc(&ev) {
                if !ev.tags.contains(&tag) {
                    ev.tags.push(tag);
                }
            }
        }
        Some(ev)
    }
}

/// Moves events from `rx` through the processor to `out` until either side closes.
pub fn spawn_processor(
    mut rx: mpsc::Receiver<Event>,
    processor: Arc<Processor>,
    out: mpsc::Sender<Event>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let Some(ev) = processor.process(ev)
                && out.send(ev).await.is_err()
            {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_events_keep_their_kind_while_raw_lines_are_parsed() {
        let p = Processor::default();
        let mut agent = Event::new(
            "agent",
            "web1",
            "Accepted password for bob from 10.0.0.9 port 22 ssh2",
        );
        agent.kind = "edr.auth".into();
        agent.process = Some("sshd".into());
        assert_eq!(p.process(agent).unwrap().kind, "edr.auth");
        let mut raw = Event::new(
            "syslog",
            "web1",
            "Accepted password for bob from 10.0.0.9 port 22 ssh2",
        );
        raw.process = Some("sshd".into());
        assert_eq!(p.process(raw).unwrap().kind, "sshd");
    }
}
