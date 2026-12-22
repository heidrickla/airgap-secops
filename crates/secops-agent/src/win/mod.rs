//! The Windows agent (`airgap-agent.exe`). It speaks the same enrollment,
//! heartbeat, policy, event and command protocol as the Linux agent
//! (`secops_core::agent`), runs as a Windows service, keeps its state under
//! `%ProgramData%\airgap-agent` (SYSTEM and Administrators only), and
//! collects Windows event logs through `EvtSubscribe` with a bookmark per
//! channel. The server normalizes those events (`secops-winlog`).
//!
//! Everything that decides something lives in the platform-neutral modules
//! here, behind small traits, so it is built and tested on Linux like the
//! rest of the workspace: channel selection, the collector's bookmark and
//! resume logic, the response actions' decisions (protected processes,
//! isolation rule sets and their expiry, quarantine, triage, live commands),
//! inventory, and the canary and ransomware watch. The Win32 bindings that
//! carry them out are in [`sys`], built only on Windows.

pub mod channels;
pub mod collector;
pub mod config;
pub mod inventory;
pub mod respond;
pub mod runner;
pub mod triage;
pub mod watch;
pub mod yara;

#[cfg(windows)]
pub mod cli;
#[cfg(windows)]
pub mod install;
#[cfg(windows)]
pub mod run;
#[cfg(windows)]
pub mod sys;

/// The ransomware heuristic, shared with the Linux agent's fanotify collector.
#[cfg(not(windows))]
pub use crate::collect::ransomware;
#[cfg(windows)]
#[path = "../collect/ransomware.rs"]
pub mod ransomware;

/// The Windows service's name, as `sc.exe` and the event log show it.
pub const SERVICE_NAME: &str = "airgap-agent";

/// `edr.audit` actions the agent reports about itself.
pub const AGENT_STOPPING: &str = "agent_stopping";
pub const AGENT_SHUTDOWN: &str = "agent_shutdown";
pub const AGENT_STARTED: &str = "agent_started";

/// RFC 3339, as every agent timestamp is written.
pub fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// A new agent event. The server overwrites source, host and agent.id.
pub fn event(kind: &str, action: &str, message: String) -> secops_core::Event {
    let mut e = secops_core::Event::new("agent", "", &message);
    e.kind = kind.to_owned();
    e.action = Some(action.to_owned());
    e
}

/// `edr.detection`, as the Linux agent writes it.
pub fn detection(
    name: &str,
    severity: secops_core::Severity,
    message: String,
) -> secops_core::Event {
    let mut e = event("edr.detection", "detection", message);
    e.severity = severity;
    e.fields.insert("detection.name".into(), name.to_owned());
    e.fields
        .insert("detection.severity".into(), severity.as_str().to_owned());
    e
}
