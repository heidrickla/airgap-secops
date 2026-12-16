//! The network sensor module: secops-ndr's capture, flow engine and pcap ring
//! running inside the agent. `[sensor]` in agent.toml configures it with the
//! keys of the standalone sensor's `[sensor]` section (`interface` or
//! `pcap_file`, `home_nets`, ring sizes, timeouts); the policy's `sensor`
//! section may supply the fleet-wide ones (`home_nets`, sizes, timeouts) that
//! the local file leaves out. Its `ndr.*` events go through the agent's event
//! sink, so they share its buffer and channel, and the server stamps them with
//! source `sensor` and the agent's id. The ring lives under the agent's state
//! directory unless `ring_dir` says otherwise, and `pcap` commands read it.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use secops_ndr::sensor::{SensorConfig as NdrConfig, SensorStats};
use time::OffsetDateTime;

use crate::sensor::{Sensor, SensorContext};

/// Policy keys that may fill in what agent.toml leaves out. Host-specific
/// settings (the interface, a capture file, paths, the name) stay local.
const POLICY_KEYS: &[&str] = &[
    "home_nets",
    "snaplen",
    "promiscuous",
    "ring_segment_mb",
    "ring_total_mb",
    "tcp_closed_timeout_secs",
    "tcp_established_timeout_secs",
    "udp_timeout_secs",
    "active_timeout_secs",
    "max_flows",
];

/// Largest pcap one command returns; the server caps uploads too.
pub const PCAP_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Events waiting between the capture thread and the agent's sink.
const QUEUE: usize = 10_000;

/// Builds the sensor's settings from `[sensor]` and the policy's `sensor`
/// section. The ring defaults to `<state_dir>/ring`.
pub fn sensor_config(ctx: &SensorContext) -> io::Result<NdrConfig> {
    let mut table = ctx.config.settings.clone();
    if let Some(policy) = ctx.policy.as_object() {
        for key in POLICY_KEYS {
            if table.contains_key(*key) {
                continue;
            }
            if let Some(v) = policy.get(*key).filter(|v| !v.is_null()) {
                let v = toml::Value::try_from(v).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("policy sensor.{key}: {e}"),
                    )
                })?;
                table.insert((*key).to_owned(), v);
            }
        }
    }
    let mut cfg: NdrConfig = toml::Value::Table(table).try_into().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("[sensor] in agent.toml: {e}"),
        )
    })?;
    if cfg.ring_dir.is_none() {
        cfg.ring_dir = Some(ctx.state_dir.join("ring"));
    }
    // The policy's capture filter runs in the packet loop unless agent.toml set
    // its own; the agent itself applies the edge filter's kinds, hosts, nets
    // and ports to every event it sends.
    if cfg.filter.capture_filter.is_empty() {
        cfg.filter.capture_filter = ctx.edge_filter.capture_filter.clone();
    }
    cfg.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("[sensor]: {e}")))?;
    Ok(cfg)
}

struct Running {
    ring_dir: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    forward: Option<JoinHandle<Option<SensorStats>>>,
}

/// The sensor the agent binary links in.
#[derive(Default)]
pub struct NdrSensor {
    running: Mutex<Option<Running>>,
}

impl NdrSensor {
    pub fn new() -> NdrSensor {
        NdrSensor::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.running.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Asks the capture to stop, then waits until it has ended every open flow
    /// and handed the last events to the sink. A capture file ends by itself at
    /// its end; this waits for that too. Returns the capture's totals.
    pub fn stop_and_wait(&self, stop: bool) -> Option<SensorStats> {
        let handle = {
            let mut st = self.state();
            let r = st.as_mut()?;
            if stop {
                r.stop.store(true, Ordering::Relaxed);
            }
            r.forward.take()
        };
        handle.and_then(|h| h.join().ok()).flatten()
    }
}

/// Copies into a vector and refuses to grow it past a limit.
struct Capped {
    buf: Vec<u8>,
    max: usize,
}

impl Write for Capped {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() + data.len() > self.max {
            return Err(io::Error::other(format!(
                "the flow's packets exceed {} MiB; narrow the time range",
                self.max / (1024 * 1024)
            )));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sensor for NdrSensor {
    fn name(&self) -> &'static str {
        "secops-ndr"
    }

    fn start(&self, ctx: &SensorContext) -> io::Result<()> {
        let mut st = self.state();
        if st.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the sensor is already running",
            ));
        }
        let cfg = sensor_config(ctx)?;
        if let Some(dir) = &cfg.ring_dir {
            std::fs::create_dir_all(dir)?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let ring_dir = cfg.ring_dir.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::channel(QUEUE);
        let capture = secops_ndr::sensor::run(cfg, tx, stop.clone()).map_err(|e| match e {
            secops_ndr::NdrError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        })?;
        let sink = ctx.sink.clone();
        // Hands events to the sink until the capture ends, then reports how it ended.
        let forward = std::thread::Builder::new()
            .name("ndr-forward".into())
            .spawn(move || {
                while let Some(e) = rx.blocking_recv() {
                    sink.send("sensor", e);
                }
                match capture.join() {
                    Ok(Ok(stats)) => {
                        sink.stats().error("sensor", None);
                        tracing::info!(
                            packets = stats.packets,
                            flows = stats.flows,
                            "sensor capture ended"
                        );
                        Some(stats)
                    }
                    Ok(Err(e)) => {
                        tracing::error!(error = %e, "sensor capture failed");
                        sink.stats().error("sensor", Some(e.to_string()));
                        None
                    }
                    Err(_) => {
                        sink.stats()
                            .error("sensor", Some("the capture thread panicked".into()));
                        None
                    }
                }
            })?;
        *st = Some(Running {
            ring_dir,
            stop,
            forward: Some(forward),
        });
        Ok(())
    }

    fn pcap(
        &self,
        community_id: &str,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> io::Result<Vec<u8>> {
        let ring = {
            let st = self.state();
            let Some(r) = st.as_ref() else {
                return Err(io::Error::other("the network sensor is not running"));
            };
            r.ring_dir
                .clone()
                .ok_or_else(|| io::Error::other("the sensor keeps no packet ring"))?
        };
        if to < from {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the time range ends before it starts",
            ));
        }
        let mut out = Capped {
            buf: Vec::new(),
            max: PCAP_MAX_BYTES,
        };
        let st = secops_ndr::pcap::extract(&ring, community_id, from, to, &mut out).map_err(
            |e| match e {
                secops_ndr::NdrError::Io(e) => e,
                other => io::Error::other(other.to_string()),
            },
        )?;
        if st.packets == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "the packet ring holds no packets of {community_id} in that time; they may have rotated out"
                ),
            ));
        }
        Ok(out.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SensorConfig;
    use crate::events::{EventSink, Stats};
    use secops_core::Event;

    fn ctx(settings: &str, policy: serde_json::Value, state: &std::path::Path) -> SensorContext {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Event>(1);
        SensorContext {
            config: SensorConfig {
                enabled: true,
                settings: toml::from_str(settings).unwrap(),
            },
            policy,
            edge_filter: Default::default(),
            sink: EventSink::new(tx, Arc::new(Stats::default())),
            state_dir: state.to_path_buf(),
        }
    }

    #[test]
    fn local_settings_win_and_the_policy_fills_in_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let c = ctx(
            "interface = \"eth1\"\nhome_nets = [\"192.168.7.0/24\"]",
            serde_json::json!({"home_nets": ["10.0.0.0/8"], "max_flows": 5000, "interface": "eth9"}),
            dir.path(),
        );
        let cfg = sensor_config(&c).unwrap();
        assert_eq!(
            cfg.interface.as_deref(),
            Some("eth1"),
            "the policy never picks the interface"
        );
        assert_eq!(cfg.home_nets, vec!["192.168.7.0/24".parse().unwrap()]);
        assert_eq!(cfg.max_flows, 5000);
        assert_eq!(cfg.ring_dir, Some(dir.path().join("ring")));

        let bad = ctx("interfac = \"eth1\"", serde_json::Value::Null, dir.path());
        let e = sensor_config(&bad).unwrap_err().to_string();
        assert!(e.contains("[sensor]"), "{e}");
        let none = ctx("", serde_json::Value::Null, dir.path());
        assert!(
            sensor_config(&none).is_err(),
            "an interface or a file is required"
        );
    }

    /// An Ethernet IPv4 TCP frame (checksums left zero, which the decoder accepts).
    fn tcp_frame(a: ([u8; 4], u16), b: ([u8; 4], u16), seq: u32, flags: u8) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&a.1.to_be_bytes());
        t.extend_from_slice(&b.1.to_be_bytes());
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        let mut f = vec![2, 0, 0, 0, 0, 0x0b, 2, 0, 0, 0, 0, 0x0a, 0x08, 0x00];
        f.extend_from_slice(&[0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0]);
        f.extend_from_slice(&a.0);
        f.extend_from_slice(&b.0);
        f.extend(t);
        f
    }

    #[test]
    fn a_capture_file_reaches_the_sink_and_its_flow_comes_back_from_the_ring() {
        use secops_ndr::decode::{LINKTYPE_ETHERNET, TCP_ACK, TCP_FIN, TCP_SYN};
        let dir = tempfile::tempdir().unwrap();
        let (c, s) = (([10, 0, 0, 5], 50000), ([10, 0, 0, 9], 8080));
        let frames = [
            tcp_frame(c, s, 1, TCP_SYN),
            tcp_frame(s, c, 7, TCP_SYN | TCP_ACK),
            tcp_frame(c, s, 2, TCP_ACK | TCP_FIN),
            tcp_frame(s, c, 8, TCP_ACK | TCP_FIN),
        ];
        let t0 = 1_800_000_000_000_000_000i64;
        let mut w =
            secops_ndr::pcap::PcapWriter::new(Vec::new(), LINKTYPE_ETHERNET, 65535).unwrap();
        for (i, f) in frames.iter().enumerate() {
            w.write(t0 + i as i64 * 1_000_000, f, f.len()).unwrap();
        }
        let file = dir.path().join("in.pcap");
        std::fs::write(&file, w.into_inner()).unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(100);
        let stats = Arc::new(Stats::default());
        let ctx = SensorContext {
            config: SensorConfig {
                enabled: true,
                settings: toml::from_str(&format!("pcap_file = {:?}", file.display().to_string()))
                    .unwrap(),
            },
            policy: serde_json::Value::Null,
            edge_filter: Default::default(),
            sink: EventSink::new(tx, stats.clone()),
            state_dir: dir.path().join("sensor"),
        };
        let sensor = NdrSensor::new();
        sensor.start(&ctx).unwrap();
        assert!(sensor.start(&ctx).is_err(), "one capture at a time");
        let totals = sensor.stop_and_wait(false).unwrap();
        assert_eq!(totals.packets, 4);
        let mut events = Vec::new();
        while let Ok(e) = rx.try_recv() {
            events.push(e);
        }
        let conn = events
            .iter()
            .find(|e| e.kind == "ndr.conn")
            .expect("a conn record");
        assert_eq!(
            stats.collectors().get("sensor").copied(),
            Some(events.len() as u64)
        );
        let cid = conn.fields["network.community_id"].clone();
        let from = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let pcap = sensor
            .pcap(&cid, from, from + time::Duration::minutes(1))
            .unwrap();
        let mut r = secops_ndr::pcap::PcapReader::new(&pcap[..]).unwrap();
        let mut buf = Vec::new();
        let mut n = 0;
        while r.next_packet(&mut buf).unwrap().is_some() {
            n += 1;
        }
        assert_eq!(n, 4);
        let e = sensor
            .pcap("1:nothere=", from, from + time::Duration::minutes(1))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(
            sensor
                .pcap(&cid, from, from - time::Duration::minutes(1))
                .is_err()
        );
    }

    #[test]
    fn the_sensor_drop_in_adds_capture_rights_only() {
        let unit = include_str!("../../../deploy/agent/sensor.conf");
        let values = |key: &str| -> Vec<&str> {
            unit.lines()
                .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .flat_map(str::split_whitespace)
                .collect()
        };
        assert_eq!(values("CapabilityBoundingSet"), ["CAP_NET_RAW"]);
        assert_eq!(values("RestrictAddressFamilies"), ["AF_PACKET"]);
    }

    #[test]
    fn pcap_before_start_fails_plainly() {
        let s = NdrSensor::new();
        let t = OffsetDateTime::UNIX_EPOCH;
        let e = s.pcap("1:x", t, t).unwrap_err().to_string();
        assert!(e.contains("not running"), "{e}");
    }
}
