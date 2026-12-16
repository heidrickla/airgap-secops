//! The slot for an optional network sensor module (secops-ndr's sensor). The
//! agent ships without one; a build that links a sensor installs it with
//! [`install`] before [`crate::agent::run`], and the agent then starts it
//! when `[sensor] enabled = true` and serves `pcap` commands from it.

use std::io;
use std::sync::OnceLock;

use time::OffsetDateTime;

use crate::config::SensorConfig;
use crate::events::EventSink;

/// What the sensor gets when it starts.
pub struct SensorContext {
    /// The `[sensor]` section of agent.toml.
    pub config: SensorConfig,
    /// The policy's `sensor` section, as the server sent it.
    pub policy: serde_json::Value,
    /// The policy's edge filter; a sensor applies its `capture_filter` in its
    /// packet loop. Kinds, hosts, nets and ports are applied by the agent.
    pub edge_filter: secops_core::edge::EdgeFilter,
    /// Where `ndr.*` events go; the server stamps them with source `sensor`.
    pub sink: EventSink,
    /// The agent's state directory, for the sensor's own files.
    pub state_dir: std::path::PathBuf,
}

pub trait Sensor: Send + Sync {
    fn name(&self) -> &'static str;
    /// Starts capture on its own threads and returns.
    fn start(&self, ctx: &SensorContext) -> io::Result<()>;
    /// Packets of one flow between two times, as a pcap file.
    fn pcap(
        &self,
        community_id: &str,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> io::Result<Vec<u8>>;
}

static SENSOR: OnceLock<Box<dyn Sensor>> = OnceLock::new();

/// Installs the sensor; the first call wins.
pub fn install(sensor: Box<dyn Sensor>) -> bool {
    SENSOR.set(sensor).is_ok()
}

pub fn installed() -> Option<&'static dyn Sensor> {
    SENSOR.get().map(|b| b.as_ref())
}
