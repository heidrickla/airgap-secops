//! The sensor: a capture thread that reads packets from an interface or a
//! pcap file, runs them through the flow engine, keeps the pcap ring, and
//! sends the resulting events through a channel.
//!
//! [`run`] is the embedding entry point (the standalone `airgap-sensor`
//! binary and, later, the EDR agent use it); [`analyze_pcap`] runs the same
//! engine over an uploaded file on the server.

use crate::NdrError;
use crate::capture::{CaptureConfig, KernelStats, LiveCapture};
use crate::edge::{EdgeCounters, SensorEdge};
use crate::flow::{Engine, FlowConfig};
use crate::pcap::PcapReader;
use crate::ring::{Ring, RingConfig};
use secops_core::Event;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use tokio::sync::mpsc::Sender;
use tokio::sync::mpsc::error::TrySendError;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SensorConfig {
    /// Interface to capture on. Exactly one of this and `pcap_file`.
    pub interface: Option<String>,
    /// A pcap or pcapng file to read instead, once, at full speed.
    pub pcap_file: Option<PathBuf>,
    pub snaplen: u32,
    pub promiscuous: bool,
    /// Local networks in CIDR form.
    pub home_nets: Vec<ipnet::IpNet>,
    /// Names the sensor on every event; the system hostname when empty.
    pub hostname: String,
    /// Directory of the pcap ring; no ring when unset.
    pub ring_dir: Option<PathBuf>,
    pub ring_segment_mb: u64,
    pub ring_total_mb: u64,
    pub tcp_closed_timeout_secs: i64,
    pub tcp_established_timeout_secs: i64,
    pub udp_timeout_secs: i64,
    pub active_timeout_secs: i64,
    pub max_flows: usize,
    /// `[sensor.filter]`: the capture filter and the kinds, hosts, networks
    /// and ports not sent (secops-core `EdgeFilter`). Empty sends everything.
    pub filter: secops_core::edge::EdgeFilter,
}

impl Default for SensorConfig {
    fn default() -> Self {
        let f = FlowConfig::default();
        SensorConfig {
            interface: None,
            pcap_file: None,
            snaplen: 65535,
            promiscuous: false,
            home_nets: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
                .iter()
                .filter_map(|n| n.parse().ok())
                .collect(),
            hostname: String::new(),
            ring_dir: None,
            ring_segment_mb: 64,
            ring_total_mb: 2048,
            tcp_closed_timeout_secs: f.tcp_closed_timeout_secs,
            tcp_established_timeout_secs: f.tcp_established_timeout_secs,
            udp_timeout_secs: f.udp_timeout_secs,
            active_timeout_secs: f.active_timeout_secs,
            max_flows: f.max_flows,
            filter: Default::default(),
        }
    }
}

impl SensorConfig {
    pub fn flow_config(&self) -> FlowConfig {
        FlowConfig {
            tcp_closed_timeout_secs: self.tcp_closed_timeout_secs,
            tcp_established_timeout_secs: self.tcp_established_timeout_secs,
            udp_timeout_secs: self.udp_timeout_secs,
            other_timeout_secs: self.udp_timeout_secs,
            active_timeout_secs: self.active_timeout_secs,
            max_flows: self.max_flows.max(1024),
            home_nets: self.home_nets.clone(),
            ..FlowConfig::default()
        }
    }

    pub fn host(&self) -> String {
        if !self.hostname.is_empty() {
            return self.hostname.clone();
        }
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|h| h.trim().to_owned())
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "airgap-sensor".to_owned())
    }

    pub fn validate(&self) -> Result<(), NdrError> {
        match (&self.interface, &self.pcap_file) {
            (Some(_), Some(_)) => Err(NdrError::Invalid(
                "set interface or pcap_file, not both".into(),
            )),
            (None, None) => Err(NdrError::Invalid("set interface or pcap_file".into())),
            _ => self
                .filter
                .validate()
                .map_err(|e| NdrError::Invalid(format!("filter: {e}"))),
        }
    }
}

/// Totals when the capture thread ends.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SensorStats {
    pub packets: u64,
    pub bytes: u64,
    pub flows: u64,
    pub events: u64,
    /// Events dropped because the channel was full (live capture only).
    pub events_dropped: u64,
    pub kernel: KernelStats,
    pub undecoded: u64,
    pub ring_errors: u64,
    pub capture_mode: String,
    /// `userspace` when a capture filter runs in the packet loop, empty without one.
    pub capture_filter: String,
    /// Packets the capture filter left out.
    pub filtered_packets: u64,
    /// Events the edge filter did not send, per kind.
    pub filtered_events: std::collections::BTreeMap<String, u64>,
}

enum Source {
    Live(LiveCapture),
    File(PcapReader<std::io::BufReader<std::fs::File>>),
}

struct Pipeline {
    engine: Engine,
    edge: SensorEdge,
    counters: Arc<EdgeCounters>,
    ring: Option<Ring>,
    events: Sender<Event>,
    live: bool,
    stats: SensorStats,
    closed: bool,
}

impl Pipeline {
    fn packet(&mut self, ts: i64, linktype: u32, data: &[u8], wire: usize) {
        if !self.edge.keep_packet(linktype, data, wire, &self.counters) {
            return;
        }
        let cid = self.engine.process(ts, linktype, data, wire);
        if let Some(r) = self.ring.as_mut()
            && r.write(ts, linktype, data, wire, cid.as_deref()).is_err()
        {
            self.stats.ring_errors += 1;
        }
    }

    fn send(&mut self) {
        for e in self.engine.drain() {
            if self.closed {
                return;
            }
            if !self.edge.keep_event(&e, &self.counters) {
                continue;
            }
            self.stats.events += 1;
            if self.live {
                match self.events.try_send(e) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => self.stats.events_dropped += 1,
                    Err(TrySendError::Closed(_)) => self.closed = true,
                }
            } else if self.events.blocking_send(e).is_err() {
                self.closed = true;
            }
        }
    }

    fn finish(mut self) -> SensorStats {
        self.engine.flush();
        self.send();
        if let Some(r) = self.ring.as_mut()
            && r.close().is_err()
        {
            self.stats.ring_errors += 1;
        }
        let es = self.engine.stats();
        self.stats.packets = es.packets;
        self.stats.bytes = es.bytes;
        self.stats.flows = es.flows;
        self.stats.undecoded = es.undecoded;
        self.stats.filtered_packets = self.counters.packets();
        self.stats.filtered_events = self.counters.events();
        self.stats
    }
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Starts the sensor on a thread named `ndr-capture` and returns its handle.
/// Opening the interface, file or ring happens before the thread starts, so
/// configuration and permission errors come back here. Events go to
/// `events`: live capture never blocks on a full channel (it counts the
/// drop), a file waits for room. Setting `stop` ends the capture; the thread
/// then ends every open flow, sends the remaining events and returns totals.
/// A file capture also ends at the end of the file.
pub fn run(
    config: SensorConfig,
    events: Sender<Event>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<Result<SensorStats, NdrError>>, NdrError> {
    run_counted(config, events, stop, Arc::default())
}

/// [`run`], with the edge filter's counters shared with the caller so it can
/// report them while the capture runs.
pub fn run_counted(
    config: SensorConfig,
    events: Sender<Event>,
    stop: Arc<AtomicBool>,
    counters: Arc<EdgeCounters>,
) -> Result<JoinHandle<Result<SensorStats, NdrError>>, NdrError> {
    config.validate()?;
    let edge =
        SensorEdge::new(&config.filter).map_err(|e| NdrError::Invalid(format!("filter: {e}")))?;
    let host = config.host();
    let (source, mode, origin) = match (&config.interface, &config.pcap_file) {
        (Some(ifname), _) => {
            let cc = CaptureConfig {
                snaplen: config.snaplen,
                promiscuous: config.promiscuous,
                ..CaptureConfig::new(ifname)
            };
            let cap = LiveCapture::open(&cc)?;
            let mode = cap.mode().to_owned();
            (Source::Live(cap), mode, "sensor")
        }
        (None, Some(path)) => {
            let f = std::fs::File::open(path)?;
            let r = PcapReader::new(std::io::BufReader::with_capacity(1 << 20, f))?;
            (Source::File(r), "file".to_owned(), "pcap")
        }
        (None, None) => unreachable!("validated above"),
    };
    let ring = match &config.ring_dir {
        Some(dir) => Some(Ring::open(RingConfig::new(
            dir,
            config.ring_segment_mb,
            config.ring_total_mb,
            config.snaplen,
        ))?),
        None => None,
    };
    let mut p = Pipeline {
        engine: Engine::new(config.flow_config(), &host, origin),
        stats: SensorStats {
            capture_mode: mode,
            capture_filter: if edge.has_capture_filter() {
                crate::edge::CAPTURE_FILTER_MODE.to_owned()
            } else {
                String::new()
            },
            ..SensorStats::default()
        },
        edge,
        counters,
        ring,
        events,
        live: matches!(source, Source::Live(_)),
        closed: false,
    };
    let handle = std::thread::Builder::new()
        .name("ndr-capture".into())
        .spawn(move || -> Result<SensorStats, NdrError> {
            match source {
                Source::Live(mut cap) => {
                    let linktype = cap.linktype();
                    let mut last_flush = now_ns();
                    while !stop.load(Ordering::Relaxed) && !p.closed {
                        let n = cap.next_batch(100, &mut |ts, data, wire| {
                            p.packet(ts, linktype, data, wire)
                        })?;
                        let now = now_ns();
                        if n == 0 {
                            // Quiet link: time still passes for the timeouts.
                            p.engine.sweep(now);
                        }
                        p.send();
                        if now - last_flush > 5_000_000_000 {
                            last_flush = now;
                            if let Some(r) = p.ring.as_mut()
                                && r.flush().is_err()
                            {
                                p.stats.ring_errors += 1;
                            }
                        }
                    }
                    let k = cap.stats();
                    let mut st = p.finish();
                    st.kernel = k;
                    Ok(st)
                }
                Source::File(mut r) => {
                    let mut buf = Vec::new();
                    let mut n = 0u64;
                    while !stop.load(Ordering::Relaxed) && !p.closed {
                        let Some(m) = r.next_packet(&mut buf)? else {
                            break;
                        };
                        p.packet(m.ts_ns, m.linktype, &buf, m.wire_len);
                        n += 1;
                        if n.is_multiple_of(1024) {
                            p.send();
                        }
                    }
                    Ok(p.finish())
                }
            }
        })?;
    Ok(handle)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ImportStats {
    pub packets: u64,
    pub flows: u64,
    pub events: u64,
    /// Packets that could not be decoded (unknown link type or truncated).
    pub skipped: u64,
}

fn too_many(n: usize, max: usize) -> Result<(), NdrError> {
    if n > max {
        return Err(NdrError::Invalid(format!(
            "the capture makes more than {max} events"
        )));
    }
    Ok(())
}

/// Runs a pcap or pcapng file through the flow engine and returns its events
/// (source `pcap`, host `host`). Stops with an error past `max_events`.
pub fn analyze_pcap(
    input: impl Read,
    host: &str,
    flow: FlowConfig,
    max_events: usize,
) -> Result<(Vec<Event>, ImportStats), NdrError> {
    let mut r = PcapReader::new(input)?;
    let mut engine = Engine::new(flow, host, "pcap");
    let mut buf = Vec::new();
    let mut out = Vec::new();
    while let Some(m) = r.next_packet(&mut buf)? {
        engine.process(m.ts_ns, m.linktype, &buf, m.wire_len);
        if engine.stats().packets.is_multiple_of(4096) {
            out.append(&mut engine.drain());
            too_many(out.len(), max_events)?;
        }
    }
    engine.flush();
    out.append(&mut engine.drain());
    too_many(out.len(), max_events)?;
    let s = engine.stats();
    let stats = ImportStats {
        packets: s.packets,
        flows: s.flows,
        events: out.len() as u64,
        skipped: s.undecoded,
    };
    Ok((out, stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::build::{tcp4, udp4};
    use crate::decode::{LINKTYPE_ETHERNET, TCP_ACK, TCP_FIN, TCP_SYN};
    use crate::pcap::PcapWriter;
    use crate::proto::dns;

    /// A small capture: a DNS lookup and a short TCP connection.
    pub(crate) fn sample_pcap() -> Vec<u8> {
        let t0 = 1_800_000_000_000_000_000i64;
        let c = ("10.0.0.5", 50000);
        let s = ("10.0.0.9", 8080);
        let frames = [
            udp4(
                ("10.0.0.5", 53001),
                ("10.0.0.1", 53),
                &dns::build::message(9, "x.example", 1, false, 0, &[]),
            ),
            udp4(
                ("10.0.0.1", 53),
                ("10.0.0.5", 53001),
                &dns::build::message(9, "x.example", 1, true, 0, &[[10, 0, 0, 9]]),
            ),
            tcp4(c, s, 1, 0, TCP_SYN, b""),
            tcp4(s, c, 7, 2, TCP_SYN | TCP_ACK, b""),
            tcp4(c, s, 2, 8, TCP_ACK | TCP_FIN, b""),
            tcp4(s, c, 8, 3, TCP_ACK | TCP_FIN, b""),
        ];
        let mut w = PcapWriter::new(Vec::new(), LINKTYPE_ETHERNET, 65535).unwrap();
        for (i, f) in frames.iter().enumerate() {
            w.write(t0 + i as i64 * 1_000_000, f, f.len()).unwrap();
        }
        w.into_inner()
    }

    #[test]
    fn analyze_pcap_gives_conn_and_dns_events() {
        let (events, st) = analyze_pcap(
            &sample_pcap()[..],
            "pcap-import",
            FlowConfig::default(),
            1000,
        )
        .unwrap();
        assert_eq!(st.packets, 6);
        assert_eq!(st.flows, 2);
        let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
        assert!(kinds.contains(&"ndr.dns"));
        assert_eq!(kinds.iter().filter(|k| **k == "ndr.conn").count(), 2);
        assert!(
            events
                .iter()
                .all(|e| e.source == "pcap" && e.host == "pcap-import")
        );
        assert!(analyze_pcap(&sample_pcap()[..], "h", FlowConfig::default(), 1).is_err());
        assert!(analyze_pcap(&b"junk"[..], "h", FlowConfig::default(), 10).is_err());
    }

    #[test]
    fn run_reads_a_file_into_the_channel_and_the_ring() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("in.pcap");
        std::fs::write(&file, sample_pcap()).unwrap();
        let ring = dir.path().join("ring");
        let cfg = SensorConfig {
            pcap_file: Some(file),
            hostname: "s1".into(),
            ring_dir: Some(ring.clone()),
            ..SensorConfig::default()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let h = run(cfg, tx, Arc::new(AtomicBool::new(false))).unwrap();
        let mut got = Vec::new();
        while let Some(e) = rx.blocking_recv() {
            got.push(e);
        }
        let st = h.join().unwrap().unwrap();
        assert_eq!(st.packets, 6);
        assert_eq!(st.events, got.len() as u64);
        assert_eq!(st.capture_mode, "file");
        let conn = got
            .iter()
            .find(|e| {
                e.kind == "ndr.conn"
                    && e.fields.get("destination.port").map(String::as_str) == Some("8080")
            })
            .unwrap();
        let cid = conn.fields["network.community_id"].clone();
        let mut out = Vec::new();
        let from = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let st = crate::pcap::extract(
            &ring,
            &cid,
            from,
            from + time::Duration::minutes(1),
            &mut out,
        )
        .unwrap();
        assert_eq!(st.packets, 4);
    }

    #[test]
    fn the_edge_filter_runs_in_the_packet_loop_and_on_events() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("in.pcap");
        std::fs::write(&file, sample_pcap()).unwrap();
        let all = {
            let cfg = SensorConfig {
                pcap_file: Some(file.clone()),
                hostname: "s1".into(),
                ..SensorConfig::default()
            };
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            let h = run(cfg, tx, Arc::new(AtomicBool::new(false))).unwrap();
            let mut got = Vec::new();
            while let Some(e) = rx.blocking_recv() {
                got.push(e);
            }
            (h.join().unwrap().unwrap(), got)
        };
        let cfg: SensorConfig = toml::from_str(&format!(
            "pcap_file = {:?}\nhostname = \"s1\"\n[filter]\ncapture_filter = \"not tcp port 8080\"\n",
            file
        ))
        .unwrap();
        let counters = Arc::new(EdgeCounters::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let h = run_counted(cfg, tx, Arc::new(AtomicBool::new(false)), counters.clone()).unwrap();
        let mut got = Vec::new();
        while let Some(e) = rx.blocking_recv() {
            got.push(e);
        }
        let st = h.join().unwrap().unwrap();
        assert_eq!(st.capture_filter, "userspace");
        assert_eq!(st.filtered_packets, 4, "the four packets of the 8080 flow");
        assert_eq!(counters.packets(), 4);
        assert_eq!(st.packets + 4, all.0.packets);
        assert!(
            !got.iter()
                .any(|e| e.fields.get("destination.port").map(String::as_str) == Some("8080"))
        );
        assert!(
            all.1
                .iter()
                .any(|e| e.fields.get("destination.port").map(String::as_str) == Some("8080"))
        );
        let bad = SensorConfig {
            pcap_file: Some(file),
            filter: secops_core::edge::EdgeFilter {
                capture_filter: "tcp port http".into(),
                ..Default::default()
            },
            ..SensorConfig::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn config_needs_exactly_one_source() {
        assert!(SensorConfig::default().validate().is_err());
        let both = SensorConfig {
            interface: Some("eth0".into()),
            pcap_file: Some("x".into()),
            ..SensorConfig::default()
        };
        assert!(both.validate().is_err());
        let cfg: SensorConfig =
            toml::from_str("interface = \"eth0\"\nhome_nets = [\"192.168.1.0/24\"]").unwrap();
        assert_eq!(cfg.home_nets.len(), 1);
        assert_eq!(cfg.snaplen, 65535);
    }
}
