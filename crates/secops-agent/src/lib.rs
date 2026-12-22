//! airgap-agent: the Linux endpoint agent of airgap-secops. It reports process,
//! network, file, login and kernel module telemetry, raises local detections
//! (ransomware bursts, canary files, YARA), and carries out response actions
//! the SOC sends. The protocol is `docs/DESIGN-XDR.md`; the wire types are
//! `secops_core::agent`.

#[cfg(not(windows))]
pub mod agent;
pub mod buffer;
pub mod canary;
#[cfg(not(windows))]
pub mod collect;
pub mod config;
#[cfg(not(windows))]
pub mod deceive;
#[cfg(not(windows))]
pub mod edge;
#[cfg(not(windows))]
pub mod events;
#[cfg(not(windows))]
pub mod hunt;
#[cfg(not(windows))]
pub mod install;
#[cfg(not(windows))]
pub mod ndr_sensor;
#[cfg(not(windows))]
pub mod netlink;
#[cfg(not(windows))]
pub mod proc;
#[cfg(not(windows))]
pub mod respond;
#[cfg(not(windows))]
pub mod sensor;
#[cfg(not(windows))]
pub mod sys;
#[cfg(not(windows))]
pub mod update;
/// The Windows agent: its platform-neutral logic is built and tested on every
/// platform; the Win32 bindings under `win::sys` only on Windows.
pub mod win;

#[cfg(all(test, not(windows)))]
pub mod testutil {
    use std::sync::Arc;

    use secops_core::Event;
    use secops_core::agent::Policy;

    use crate::collect::Shared;
    use crate::events::{EventSink, Stats};
    use crate::proc::ProcessTable;
    use crate::proc::fake::FakeProc;

    /// Shared collector state over a fake /proc, and the receiving end of its sink.
    pub fn shared_with(
        f: &FakeProc,
        policy: Policy,
    ) -> (Arc<Shared>, tokio::sync::mpsc::Receiver<Event>) {
        let (tx, rx) = tokio::sync::mpsc::channel(10_000);
        let sink = EventSink::new(tx, Arc::new(Stats::default()));
        let table = ProcessTable::new(f.fs(), "agent-1", 1 << 20);
        (Shared::new(policy, table, sink), rx)
    }
}
