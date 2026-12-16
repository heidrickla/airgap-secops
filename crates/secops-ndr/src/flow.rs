//! The flow table: packets become connections keyed by the canonical 5-tuple
//! that Community ID hashes (so the ID is computed once per flow), with Zeek
//! connection states, byte and packet counts per direction, idle and active
//! timeouts, application protocol detection and the protocol parsers that
//! turn handshakes and transactions into `ndr.*` events.
//!
//! Time is the packet's own timestamp, so a pcap replays exactly as it ran.

use crate::decode::{
    self, Arp, Frame, Ip, L3, L4, Mac, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, TCP_ACK,
    TCP_FIN, TCP_RST, TCP_SYN, Tcp, mac_is_unicast, mac_text,
};
use crate::proto::{dhcp, dns, http, ssh, tls, x509};
use crate::stream::Stream;
use secops_core::{Event, Severity};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const NS: i64 = 1_000_000_000;
/// Payload packets per direction tried before giving up on detection.
const DETECT_TRIES: u8 = 4;
/// HTTP heads and SSH banners need little; TLS gets the handshake cap.
const SMALL_STREAM: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowConfig {
    /// Idle timeout for TCP connections not established or already closed.
    pub tcp_closed_timeout_secs: i64,
    pub tcp_established_timeout_secs: i64,
    pub udp_timeout_secs: i64,
    /// ICMP and other protocols.
    pub other_timeout_secs: i64,
    /// A flow still active after this long is reported and its counters restart.
    pub active_timeout_secs: i64,
    /// Most flows tracked at once; new flows beyond it are counted and skipped.
    pub max_flows: usize,
    /// Bytes of TLS handshake reassembled per direction.
    pub max_handshake_bytes: usize,
    /// Local networks: when a flow is picked up midstream and the ports do
    /// not tell who started it, the local side is taken as the originator.
    pub home_nets: Vec<ipnet::IpNet>,
}

impl Default for FlowConfig {
    fn default() -> Self {
        FlowConfig {
            tcp_closed_timeout_secs: 60,
            tcp_established_timeout_secs: 300,
            udp_timeout_secs: 60,
            other_timeout_secs: 60,
            active_timeout_secs: 1800,
            max_flows: 262_144,
            max_handshake_bytes: tls::MAX_HANDSHAKE,
            home_nets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct EngineStats {
    pub packets: u64,
    pub bytes: u64,
    pub undecoded: u64,
    pub fragments: u64,
    pub flows: u64,
    pub flows_skipped: u64,
    pub events: u64,
}

/// FxHash: the flow table's hash runs per packet, and its keys are not
/// attacker-chosen in a way that matters for a sensor with a size cap.
#[derive(Default)]
struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
    }
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_u16(&mut self, i: u16) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
}

type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

/// Both endpoints in a fixed order, so either direction finds the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    lo: (IpAddr, u16),
    hi: (IpAddr, u16),
}

impl FlowKey {
    fn new(proto: u8, a: (IpAddr, u16), b: (IpAddr, u16)) -> Self {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        FlowKey { proto, lo, hi }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct TcpDir {
    syn: bool,
    synack: bool,
    fin: bool,
    rst: bool,
}

enum Inspect {
    Detect,
    Dns(Vec<PendingQuery>),
    Http(Box<http::HttpParser>),
    Tls(Box<tls::TlsParser>),
    Ssh(Box<ssh::SshParser>),
    Ftp { user: Option<String>, tries: u8 },
    Telnet,
    Done,
}

struct PendingQuery {
    id: u16,
    ts: i64,
    name: String,
    qtype: u16,
}

struct Flow {
    cid: Arc<str>,
    uid: String,
    proto: u8,
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    start: i64,
    last: i64,
    period_start: i64,
    bytes: [u64; 2],
    pkts: [u64; 2],
    macs: [Option<Mac>; 2],
    tcp: [TcpDir; 2],
    isn: [Option<u32>; 2],
    app: Option<&'static str>,
    inspect: Inspect,
    streams: Option<Box<[Stream; 2]>>,
    tries: [u8; 2],
    has_ports: bool,
    icmp: Option<(u8, u8)>,
}

/// The packet-to-event engine. Feed it frames with [`Engine::process`], call
/// [`Engine::sweep`] as time passes and take events with [`Engine::drain`].
pub struct Engine {
    flows: FxMap<FlowKey, Flow>,
    last_sweep: i64,
    ctx: Ctx,
}

/// Everything but the flow table, so a handler can hold a flow and emit events.
struct Ctx {
    cfg: FlowConfig,
    host: String,
    source: String,
    out: Vec<Event>,
    uid_seed: u64,
    uid_next: u64,
    dhcp: HashMap<u32, (Option<String>, Option<String>)>,
    arp_seen: HashMap<(Mac, std::net::Ipv4Addr), i64>,
    stats: EngineStats,
}

fn ts_time(ts: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ts)).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn well_known(p: u16) -> bool {
    p < 1024 || matches!(p, 1883 | 3389 | 5353 | 5355 | 8080 | 8443 | 8883)
}

impl Engine {
    /// `host` names the sensor on every event; `source` is `sensor` for live
    /// capture and `pcap` for an imported file.
    pub fn new(cfg: FlowConfig, host: &str, source: &str) -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ u64::from(std::process::id()).rotate_left(32);
        Engine {
            flows: FxMap::default(),
            last_sweep: 0,
            ctx: Ctx {
                cfg,
                host: host.to_owned(),
                source: source.to_owned(),
                out: Vec::new(),
                uid_seed: seed,
                uid_next: 0,
                dhcp: HashMap::new(),
                arp_seen: HashMap::new(),
                stats: EngineStats::default(),
            },
        }
    }

    pub fn stats(&self) -> &EngineStats {
        &self.ctx.stats
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Takes the events produced so far.
    pub fn drain(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.ctx.out)
    }

    /// Processes one captured frame; returns the Community ID of the flow it
    /// belongs to, for the pcap ring's index.
    pub fn process(
        &mut self,
        ts: i64,
        linktype: u32,
        data: &[u8],
        wire_len: usize,
    ) -> Option<Arc<str>> {
        self.ctx.stats.packets += 1;
        self.ctx.stats.bytes += wire_len as u64;
        if ts - self.last_sweep >= NS {
            self.sweep(ts);
        }
        let Some(Frame {
            src_mac,
            dst_mac,
            l3,
            ..
        }) = decode::decode(linktype, data)
        else {
            self.ctx.stats.undecoded += 1;
            return None;
        };
        match l3 {
            L3::Ip(ip) => self.ip(ts, ip, src_mac, dst_mac),
            L3::Arp(a) => {
                self.ctx.arp(ts, &a);
                None
            }
            L3::Other(_) => None,
        }
    }

    fn ip(
        &mut self,
        ts: i64,
        ip: Ip<'_>,
        src_mac: Option<Mac>,
        dst_mac: Option<Mac>,
    ) -> Option<Arc<str>> {
        if ip.fragmented {
            self.ctx.stats.fragments += 1;
        }
        if matches!(ip.l4, L4::Fragment) {
            return None;
        }
        let (sp, dp) = ip.ports().unwrap_or((0, 0));
        let src = (ip.src, sp);
        let dst = (ip.dst, dp);
        let key = FlowKey::new(ip.proto, src, dst);
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.ctx.cfg.max_flows {
                self.sweep(ts);
                if self.flows.len() >= self.ctx.cfg.max_flows {
                    self.ctx.stats.flows_skipped += 1;
                    return None;
                }
            }
            let flow = self.ctx.new_flow(ts, &ip, src, dst);
            self.ctx.stats.flows += 1;
            self.flows.insert(key, flow);
        }
        let flow = self.flows.get_mut(&key)?;
        let dir = usize::from(src != flow.orig);
        flow.last = ts;
        flow.bytes[dir] += u64::from(ip.len);
        flow.pkts[dir] += 1;
        if flow.macs[dir].is_none() {
            flow.macs[dir] = src_mac.filter(mac_is_unicast);
        }
        if flow.macs[1 - dir].is_none() {
            flow.macs[1 - dir] = dst_mac.filter(mac_is_unicast);
        }
        match ip.l4 {
            L4::Tcp(t) => self.ctx.tcp(ts, flow, dir, &t),
            L4::Udp(u) => self.ctx.udp(ts, flow, u.payload),
            L4::Icmp { ty, code } => {
                flow.icmp.get_or_insert((ty, code));
            }
            _ => {}
        }
        let cid = flow.cid.clone();
        // A reset ends the connection now; FINs wait for the closed timeout so
        // the last ACKs still count.
        if flow.proto == PROTO_TCP
            && (flow.tcp[0].rst || flow.tcp[1].rst)
            && let Some(f) = self.flows.remove(&key)
        {
            self.ctx.finish(f);
        }
        Some(cid)
    }

    /// Ends idle flows and reports long-lived ones. Call it as time passes.
    pub fn sweep(&mut self, now: i64) {
        self.last_sweep = now;
        let cfg = &self.ctx.cfg;
        let mut expired = Vec::new();
        let mut active = Vec::new();
        for (k, f) in &self.flows {
            let idle = (now - f.last) / NS;
            let limit = match f.proto {
                PROTO_TCP => {
                    let (o, r) = (f.tcp[0], f.tcp[1]);
                    let closed = (o.fin && r.fin) || o.rst || r.rst;
                    let open = (o.syn && r.synack) || (!o.syn && !r.synack);
                    if open && !closed {
                        cfg.tcp_established_timeout_secs
                    } else {
                        cfg.tcp_closed_timeout_secs
                    }
                }
                PROTO_UDP => cfg.udp_timeout_secs,
                _ => cfg.other_timeout_secs,
            };
            if idle >= limit {
                expired.push(*k);
            } else if (now - f.period_start) / NS >= cfg.active_timeout_secs {
                active.push(*k);
            }
        }
        for k in expired {
            if let Some(f) = self.flows.remove(&k) {
                self.ctx.finish(f);
            }
        }
        for k in active {
            if let Some(f) = self.flows.get_mut(&k) {
                let rec = conn_record(f, now);
                f.bytes = [0; 2];
                f.pkts = [0; 2];
                f.period_start = now;
                let e = self.ctx.conn_event(rec);
                self.ctx.push(e);
            }
        }
    }

    /// Ends every flow, as at the end of a pcap or on shutdown.
    pub fn flush(&mut self) {
        let keys: Vec<FlowKey> = self.flows.keys().copied().collect();
        for k in keys {
            if let Some(f) = self.flows.remove(&k) {
                self.ctx.finish(f);
            }
        }
    }
}

impl Ctx {
    fn next_uid(&mut self) -> String {
        // A splitmix64 step over a per-process seed: unique and not guessable from order.
        self.uid_next += 1;
        let mut z = self
            .uid_seed
            .wrapping_add(self.uid_next.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        format!("C{:016x}", z ^ (z >> 31))
    }

    fn new_flow(&mut self, ts: i64, ip: &Ip<'_>, src: (IpAddr, u16), dst: (IpAddr, u16)) -> Flow {
        // The originator is who sent the first packet, unless that packet is
        // clearly a reply: a SYN-ACK, an echo reply, or a well-known source
        // port talking to an ephemeral one.
        let reply = match ip.l4 {
            L4::Tcp(t) if t.flags & TCP_SYN != 0 => t.flags & TCP_ACK != 0,
            L4::Icmp { ty, .. } => {
                (ip.proto == PROTO_ICMP && ty == 0) || (ip.proto == PROTO_ICMPV6 && ty == 129)
            }
            L4::Tcp(_) | L4::Udp(_) if well_known(src.1) != well_known(dst.1) => well_known(src.1),
            L4::Tcp(_) | L4::Udp(_) => {
                let home = |ip: &IpAddr| self.cfg.home_nets.iter().any(|n| n.contains(ip));
                !home(&src.0) && home(&dst.0)
            }
            _ => false,
        };
        let (orig, resp) = if reply { (dst, src) } else { (src, dst) };
        let has_ports = ip.ports().is_some();
        let cid: Arc<str> =
            secops_core::community_id(ip.proto, orig.0, orig.1, resp.0, resp.1).into();
        Flow {
            cid,
            uid: self.next_uid(),
            proto: ip.proto,
            orig,
            resp,
            start: ts,
            last: ts,
            period_start: ts,
            bytes: [0; 2],
            pkts: [0; 2],
            macs: [None; 2],
            tcp: [TcpDir::default(); 2],
            isn: [None; 2],
            app: None,
            inspect: if has_ports {
                Inspect::Detect
            } else {
                Inspect::Done
            },
            streams: None,
            tries: [0; 2],
            has_ports,
            icmp: None,
        }
    }

    fn tcp(&mut self, ts: i64, flow: &mut Flow, dir: usize, t: &Tcp<'_>) {
        let d = &mut flow.tcp[dir];
        if t.flags & TCP_SYN != 0 {
            if t.flags & TCP_ACK != 0 {
                d.synack = true;
            } else {
                d.syn = true;
            }
            flow.isn[dir] = Some(t.seq.wrapping_add(1));
        }
        d.fin |= t.flags & TCP_FIN != 0;
        d.rst |= t.flags & TCP_RST != 0;
        if t.payload.is_empty() || matches!(flow.inspect, Inspect::Done) {
            return;
        }
        if matches!(flow.inspect, Inspect::Detect) {
            self.detect_tcp(flow, dir, t.payload);
        }
        if let Inspect::Ftp { .. } | Inspect::Telnet = flow.inspect {
            self.cleartext(ts, flow, dir, t.payload);
            return;
        }
        let Some(streams) = flow.streams.as_mut() else {
            return;
        };
        let s = &mut streams[dir];
        if !s.push(t.seq, t.payload) && !s.broken {
            return;
        }
        let mut txs = Vec::new();
        let mut messages = Vec::new();
        let finished = match &mut flow.inspect {
            Inspect::Http(p) => {
                p.on_data(dir, s, &mut txs);
                p.done()
            }
            Inspect::Tls(p) => {
                p.on_data(dir, s);
                p.done
            }
            Inspect::Ssh(p) => {
                p.on_data(dir, s);
                p.done()
            }
            Inspect::Dns(_) => {
                // DNS over TCP: each message has a two-byte length prefix.
                while let Some(n) = crate::decode::be16(&s.pending, 0).map(usize::from) {
                    if s.pending.len() < 2 + n {
                        break;
                    }
                    messages.push(s.pending[2..2 + n].to_vec());
                    s.consume(2 + n as u64);
                }
                s.broken
            }
            _ => false,
        };
        for tx in txs {
            self.http_event(ts, flow, tx);
        }
        for m in messages {
            self.dns_message(ts, flow, &m);
        }
        if finished {
            self.emit_parser(flow);
            flow.inspect = Inspect::Done;
            flow.streams = None;
        }
    }

    fn start_streams(&self, flow: &mut Flow, cap: usize) {
        let mut s = Box::new([Stream::new(cap), Stream::new(cap)]);
        for (i, isn) in flow.isn.iter().enumerate() {
            if let Some(n) = isn {
                s[i].start(*n);
            }
        }
        flow.streams = Some(s);
    }

    fn detect_tcp(&mut self, flow: &mut Flow, dir: usize, p: &[u8]) {
        let ports = [flow.orig.1, flow.resp.1];
        let (app, inspect, cap) = if tls::looks_like_tls(p) {
            (
                "tls",
                Inspect::Tls(Box::default()),
                self.cfg.max_handshake_bytes,
            )
        } else if (dir == 0 && http::looks_like_http(p)) || (dir == 1 && p.starts_with(b"HTTP/1."))
        {
            ("http", Inspect::Http(Box::default()), SMALL_STREAM)
        } else if ssh::looks_like_ssh(p) {
            ("ssh", Inspect::Ssh(Box::default()), SMALL_STREAM)
        } else if ports.contains(&53) {
            ("dns", Inspect::Dns(Vec::new()), SMALL_STREAM)
        } else if flow.resp.1 == 21 {
            flow.app = Some("ftp");
            flow.inspect = Inspect::Ftp {
                user: None,
                tries: 0,
            };
            return;
        } else if flow.resp.1 == 23 {
            flow.app = Some("telnet");
            flow.inspect = Inspect::Telnet;
            return;
        } else {
            flow.tries[dir] += 1;
            if flow.tries.iter().all(|t| *t >= DETECT_TRIES) || flow.tries[dir] >= DETECT_TRIES * 2
            {
                flow.inspect = Inspect::Done;
            }
            return;
        };
        flow.app = Some(app);
        flow.inspect = inspect;
        self.start_streams(flow, cap);
        // A server that speaks first (SSH) may have been seen before the client.
        if let (Some(s), Some(isn)) = (flow.streams.as_mut(), flow.isn[dir]) {
            s[dir].start(isn);
        }
    }

    fn udp(&mut self, ts: i64, flow: &mut Flow, p: &[u8]) {
        let ports = [flow.orig.1, flow.resp.1];
        if ports.contains(&67) || ports.contains(&68) {
            flow.app = Some("dhcp");
            if let Some(d) = dhcp::parse(p) {
                self.dhcp_event(ts, flow, &d);
            }
            return;
        }
        if matches!(flow.inspect, Inspect::Detect) {
            let app = if ports.contains(&53) {
                Some("dns")
            } else if ports.contains(&5353) {
                Some("mdns")
            } else if ports.contains(&5355) {
                Some("llmnr")
            } else {
                None
            };
            match app {
                Some(a) => {
                    flow.app = Some(a);
                    flow.inspect = Inspect::Dns(Vec::new());
                }
                None => {
                    flow.app = match ports {
                        [_, 123] | [123, _] => Some("ntp"),
                        [_, 443] if p.first().is_some_and(|b| b & 0x80 != 0) => Some("quic"),
                        [_, 1900] | [1900, _] => Some("ssdp"),
                        _ => None,
                    };
                    flow.inspect = Inspect::Done;
                }
            }
        }
        if let Inspect::Dns(_) = flow.inspect {
            self.dns_message(ts, flow, p);
        }
    }

    fn dns_message(&mut self, ts: i64, flow: &mut Flow, p: &[u8]) {
        let Some(m) = dns::parse(p) else {
            return;
        };
        let Inspect::Dns(pending) = &mut flow.inspect else {
            return;
        };
        let q = &m.questions[0];
        if !m.response {
            // At most 16 open queries; the oldest is reported unanswered.
            let evicted = (pending.len() >= 16).then(|| pending.remove(0));
            pending.push(PendingQuery {
                id: m.id,
                ts,
                name: q.name.clone(),
                qtype: q.qtype,
            });
            if let Some(old) = evicted {
                self.dns_event(old.ts, flow, &old.name, old.qtype, None);
            }
            return;
        }
        let (t0, name, qtype) = match pending.iter().position(|p| p.id == m.id) {
            Some(i) => {
                let q = pending.remove(i);
                (q.ts, q.name, q.qtype)
            }
            None => (ts, q.name.clone(), q.qtype),
        };
        self.dns_event(t0, flow, &name, qtype, Some(&m));
    }

    fn cleartext(&mut self, ts: i64, flow: &mut Flow, dir: usize, p: &[u8]) {
        if dir != 0 {
            return;
        }
        let (protocol, user) = match &mut flow.inspect {
            Inspect::Ftp { user, tries } => {
                *tries += 1;
                let text = String::from_utf8_lossy(&p[..p.len().min(512)]).into_owned();
                let mut pass = false;
                for line in text.lines() {
                    let verb = line.get(..5).unwrap_or("").to_ascii_uppercase();
                    if verb == "USER " {
                        *user = Some(line[5..].trim().chars().take(128).collect());
                    } else if verb == "PASS " {
                        pass = true;
                    }
                }
                if !pass {
                    if *tries > 20 {
                        flow.inspect = Inspect::Done;
                    }
                    return;
                }
                ("ftp", user.take())
            }
            // The client typing into a telnet session sends its login in the clear.
            Inspect::Telnet => ("telnet", None),
            _ => return,
        };
        flow.inspect = Inspect::Done;
        self.credential_notice(ts, flow, protocol, user.as_deref());
    }

    fn arp(&mut self, ts: i64, a: &Arp) {
        if a.sender_ip.is_unspecified() || !mac_is_unicast(&a.sender_mac) {
            return;
        }
        let key = (a.sender_mac, a.sender_ip);
        // One record per address pair a day keeps ARP chatter out of the store.
        if self
            .arp_seen
            .get(&key)
            .is_some_and(|t| ts - t < 86_400 * NS)
        {
            return;
        }
        if self.arp_seen.len() >= 65_536 {
            self.arp_seen.clear();
        }
        self.arp_seen.insert(key, ts);
        let mut e = self.event("ndr.arp", ts);
        e.src_ip = Some(a.sender_ip.to_string());
        e.message = format!("arp {} is at {}", a.sender_ip, mac_text(&a.sender_mac));
        e.fields
            .insert("source.mac".into(), mac_text(&a.sender_mac));
        e.fields.insert(
            "arp.op".into(),
            if a.op == 1 { "request" } else { "reply" }.into(),
        );
        self.push(e);
    }

    fn finish(&mut self, mut f: Flow) {
        match std::mem::replace(&mut f.inspect, Inspect::Done) {
            Inspect::Http(mut p) => {
                let mut txs = Vec::new();
                p.finish(&mut txs);
                for tx in txs {
                    self.http_event(f.last, &f, tx);
                }
            }
            Inspect::Dns(pending) => {
                for q in pending {
                    self.dns_event(q.ts, &f, &q.name, q.qtype, None);
                }
            }
            other => {
                f.inspect = other;
                self.emit_parser(&f);
            }
        }
        let rec = conn_record(&f, f.last);
        let e = self.conn_event(rec);
        self.push(e);
    }

    fn push(&mut self, e: Event) {
        self.stats.events += 1;
        self.out.push(e);
    }

    fn event(&self, kind: &str, ts: i64) -> Event {
        let mut e = Event::new(&self.source, &self.host, "");
        e.time = ts_time(ts);
        e.kind = kind.to_owned();
        e
    }

    /// An event carrying the connection's addresses, ports and identifiers.
    fn flow_event(&self, kind: &str, ts: i64, f: &Flow) -> Event {
        let mut e = self.event(kind, ts);
        e.src_ip = Some(f.orig.0.to_string());
        e.dst_ip = Some(f.resp.0.to_string());
        e.fields
            .insert("network.community_id".into(), f.cid.to_string());
        e.fields
            .insert("network.transport".into(), decode::transport_name(f.proto));
        e.fields.insert("conn.uid".into(), f.uid.clone());
        if f.has_ports {
            e.fields.insert("source.port".into(), f.orig.1.to_string());
            e.fields
                .insert("destination.port".into(), f.resp.1.to_string());
        }
        e
    }

    fn conn_event(&self, r: ConnRecord) -> Event {
        let f = &r;
        let mut e = self.event("ndr.conn", f.start);
        e.src_ip = Some(f.orig.0.to_string());
        e.dst_ip = Some(f.resp.0.to_string());
        let transport = decode::transport_name(f.proto);
        let ins = |e: &mut Event, k: &str, v: String| {
            e.fields.insert(k.to_owned(), v);
        };
        ins(&mut e, "network.community_id", f.cid.to_string());
        ins(&mut e, "network.transport", transport.clone());
        if let Some(app) = f.app {
            ins(&mut e, "network.protocol", app.to_owned());
        }
        if f.has_ports {
            ins(&mut e, "source.port", f.orig.1.to_string());
            ins(&mut e, "destination.port", f.resp.1.to_string());
        }
        if let Some(m) = f.macs[0] {
            ins(&mut e, "source.mac", mac_text(&m));
        }
        if let Some(m) = f.macs[1] {
            ins(&mut e, "destination.mac", mac_text(&m));
        }
        ins(&mut e, "network.bytes_out", f.bytes[0].to_string());
        ins(&mut e, "network.bytes_in", f.bytes[1].to_string());
        ins(&mut e, "network.packets_out", f.pkts[0].to_string());
        ins(&mut e, "network.packets_in", f.pkts[1].to_string());
        ins(&mut e, "conn.state", f.state.to_owned());
        ins(&mut e, "conn.duration_ms", f.duration_ms.to_string());
        ins(&mut e, "conn.uid", f.uid.clone());
        let fmt_ep = |ip: &IpAddr, p: u16| {
            if f.has_ports {
                match ip {
                    IpAddr::V6(_) => format!("[{ip}]:{p}"),
                    IpAddr::V4(_) => format!("{ip}:{p}"),
                }
            } else {
                ip.to_string()
            }
        };
        e.message = format!(
            "conn {transport} {} -> {} {} {} {} bytes",
            fmt_ep(&f.orig.0, f.orig.1),
            fmt_ep(&f.resp.0, f.resp.1),
            f.app.unwrap_or("-"),
            f.state,
            f.bytes[0] + f.bytes[1]
        );
        e
    }

    fn dns_event(
        &mut self,
        ts: i64,
        f: &Flow,
        name: &str,
        qtype: u16,
        resp: Option<&dns::Message>,
    ) {
        let mut e = self.flow_event("ndr.dns", ts, f);
        e.fields.insert("dns.question.name".into(), name.to_owned());
        e.fields
            .insert("dns.question.type".into(), dns::type_name(qtype));
        let mut msg = format!("dns {} {}", name, dns::type_name(qtype));
        if let Some(m) = resp {
            let rcode = dns::rcode_name(m.rcode);
            msg.push(' ');
            msg.push_str(&rcode);
            e.fields.insert("dns.response_code".into(), rcode);
            let answers: Vec<&str> = m
                .answers
                .iter()
                .map(|a| a.data.as_str())
                .filter(|d| !d.is_empty())
                .collect();
            if !answers.is_empty() {
                e.fields.insert("dns.answers".into(), answers.join(","));
            }
            if let Some(ttl) = m.answers.iter().map(|a| a.ttl).min() {
                e.fields.insert("dns.ttl".into(), ttl.to_string());
            }
        }
        e.message = msg;
        self.push(e);
    }

    fn http_event(&mut self, ts: i64, f: &Flow, tx: http::Transaction) {
        let mut e = self.flow_event("ndr.http", ts, f);
        let mut msg = String::from("http");
        if let Some(r) = &tx.request {
            let ins = |e: &mut Event, k: &str, v: &str| {
                if !v.is_empty() {
                    e.fields.insert(k.to_owned(), v.to_owned());
                }
            };
            ins(&mut e, "http.request.method", &r.method);
            ins(&mut e, "url.domain", &r.host);
            ins(&mut e, "url.path", &r.path);
            ins(&mut e, "url.query", &r.query);
            ins(&mut e, "user_agent.original", &r.user_agent);
            if let Some(n) = r.body_bytes {
                e.fields
                    .insert("http.request.body.bytes".into(), n.to_string());
            }
            if r.basic_auth {
                e.fields.insert("http.request.auth".into(), "basic".into());
                e.user = r.basic_user.clone().filter(|u| !u.is_empty());
            }
            msg = format!("http {} {}{}", r.method, r.host, r.path);
        }
        if let Some(s) = tx.status {
            e.fields
                .insert("http.response.status_code".into(), s.to_string());
            msg.push_str(&format!(" {s}"));
        }
        if let Some(n) = tx.response_body_bytes {
            e.fields
                .insert("http.response.body.bytes".into(), n.to_string());
        }
        e.message = msg;
        let basic = tx
            .request
            .as_ref()
            .filter(|r| r.basic_auth)
            .map(|r| r.basic_user.clone());
        self.push(e);
        if let Some(user) = basic {
            self.credential_notice(ts, f, "http-basic", user.as_deref());
        }
    }

    fn credential_notice(&mut self, ts: i64, f: &Flow, protocol: &str, user: Option<&str>) {
        let mut e = self.flow_event("ndr.notice", ts, f);
        e.severity = Severity::Medium;
        e.fields
            .insert("notice.name".into(), "cleartext-credentials".into());
        e.fields
            .insert("credential.protocol".into(), protocol.to_owned());
        e.user = user.filter(|u| !u.is_empty()).map(str::to_owned);
        e.message = format!(
            "cleartext credentials over {protocol} from {} to {}{}",
            f.orig.0,
            f.resp.0,
            e.user
                .as_ref()
                .map(|u| format!(" for {u}"))
                .unwrap_or_default()
        );
        self.push(e);
    }

    fn dhcp_event(&mut self, ts: i64, f: &Flow, d: &dhcp::Dhcp) {
        let Some(t) = d.message_type else { return };
        // The client names itself in DISCOVER and REQUEST; the server's ACK
        // carries the address. The xid ties them together.
        if matches!(t, 1 | 3 | 8) {
            if self.dhcp.len() >= 4096 {
                self.dhcp.clear();
            }
            let entry = self.dhcp.entry(d.xid).or_default();
            if d.hostname.is_some() {
                entry.0 = d.hostname.clone();
            }
            if d.vendor_class.is_some() {
                entry.1 = d.vendor_class.clone();
            }
        }
        if !matches!(t, 3 | 5 | 8) {
            return;
        }
        let known = self.dhcp.get(&d.xid).cloned().unwrap_or_default();
        let hostname = d.hostname.clone().or(known.0);
        let vendor = d.vendor_class.clone().or(known.1);
        let mut e = self.flow_event("ndr.dhcp", ts, f);
        let mac = mac_text(&d.client_mac);
        e.fields.insert("source.mac".into(), mac.clone());
        e.fields.insert(
            "dhcp.message_type".into(),
            dhcp::message_type_name(t).into(),
        );
        let assigned = (t == 5 && !d.your_ip.is_unspecified())
            .then_some(d.your_ip)
            .or(d.requested_ip);
        if let Some(ip) = assigned {
            e.fields.insert("dhcp.assigned_ip".into(), ip.to_string());
        }
        if let Some(h) = &hostname {
            e.fields.insert("dhcp.hostname".into(), h.clone());
        }
        if let Some(v) = &vendor {
            e.fields.insert("dhcp.vendor_class".into(), v.clone());
        }
        e.message = format!(
            "dhcp {} {mac}{}{}",
            dhcp::message_type_name(t),
            assigned.map(|a| format!(" {a}")).unwrap_or_default(),
            hostname.map(|h| format!(" {h}")).unwrap_or_default()
        );
        if t == 5 {
            self.dhcp.remove(&d.xid);
        }
        self.push(e);
    }

    /// Emits the record a finished TLS or SSH parser holds.
    fn emit_parser(&mut self, f: &Flow) {
        match &f.inspect {
            Inspect::Tls(p) if p.client.is_some() || p.server.is_some() => {
                let e = self.tls_event(f, p);
                self.push(e);
            }
            Inspect::Ssh(p) if p.banner.iter().any(Option::is_some) => {
                let mut e = self.flow_event("ndr.ssh", f.start, f);
                if let Some(b) = &p.banner[0] {
                    e.fields.insert("ssh.client".into(), b.clone());
                }
                if let Some(b) = &p.banner[1] {
                    e.fields.insert("ssh.server".into(), b.clone());
                }
                if let Some(k) = &p.kex[0] {
                    e.fields.insert("ssh.hassh".into(), ssh::hassh(k));
                }
                if let Some(k) = &p.kex[1] {
                    e.fields
                        .insert("ssh.hassh_server".into(), ssh::hassh_server(k));
                }
                e.message = format!(
                    "ssh {} -> {}",
                    p.banner[0].as_deref().unwrap_or("-"),
                    p.banner[1].as_deref().unwrap_or("-")
                );
                self.push(e);
            }
            _ => {}
        }
    }

    fn tls_event(&self, f: &Flow, p: &tls::TlsParser) -> Event {
        let mut e = self.flow_event("ndr.tls", f.start, f);
        let ins = |e: &mut Event, k: &str, v: String| {
            e.fields.insert(k.to_owned(), v);
        };
        let mut version = None;
        if let Some(c) = &p.client {
            if let Some(sni) = &c.server_name {
                ins(&mut e, "tls.client.server_name", sni.clone());
            }
            ins(&mut e, "tls.client.ja3", tls::ja3(c));
            ins(&mut e, "tls.client.ja4", tls::ja4(c));
            version = c
                .supported_versions
                .iter()
                .copied()
                .filter(|v| !tls::is_grease(*v))
                .max()
                .or(Some(c.version));
        }
        if let Some(s) = &p.server {
            ins(&mut e, "tls.server.ja3s", tls::ja3s(s));
            ins(&mut e, "tls.server.ja4s", tls::ja4s(s));
            ins(&mut e, "tls.cipher", tls::cipher_name(s.cipher));
            if let Some(a) = &s.alpn {
                ins(&mut e, "tls.next_protocol", a.clone());
            }
            version = Some(s.selected_version.unwrap_or(s.version));
        }
        if let Some(v) = version {
            ins(&mut e, "tls.version", tls::version_text(v));
        }
        if let Some(c) = p.certificate.as_deref().and_then(x509::summarize) {
            ins(&mut e, "tls.server.x509.subject", c.subject.clone());
            ins(&mut e, "tls.server.x509.issuer", c.issuer.clone());
            if let Some(t) = c.not_after {
                ins(&mut e, "tls.server.x509.not_after", rfc3339(t));
            }
            if let Some(t) = c.not_before {
                ins(&mut e, "tls.server.x509.not_before", rfc3339(t));
            }
            ins(&mut e, "tls.server.x509.sha256", c.sha256.clone());
            ins(&mut e, "tls.server.self_signed", c.self_signed.to_string());
            if !c.dns_names.is_empty() {
                ins(
                    &mut e,
                    "tls.server.x509.alternative_names",
                    c.dns_names.join(","),
                );
            }
        }
        e.message = format!(
            "tls {} {}",
            e.fields.get("tls.version").map_or("-", String::as_str),
            e.fields
                .get("tls.client.server_name")
                .map_or("-", String::as_str)
        );
        e
    }
}

struct ConnRecord {
    cid: Arc<str>,
    uid: String,
    proto: u8,
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    start: i64,
    duration_ms: i64,
    bytes: [u64; 2],
    pkts: [u64; 2],
    macs: [Option<Mac>; 2],
    state: &'static str,
    app: Option<&'static str>,
    has_ports: bool,
}

fn conn_record(f: &Flow, end: i64) -> ConnRecord {
    ConnRecord {
        cid: f.cid.clone(),
        uid: f.uid.clone(),
        proto: f.proto,
        orig: f.orig,
        resp: f.resp,
        start: f.start,
        duration_ms: (end.max(f.last) - f.start) / 1_000_000,
        bytes: f.bytes,
        pkts: f.pkts,
        macs: f.macs,
        state: conn_state(f),
        app: f.app,
        has_ports: f.has_ports,
    }
}

/// Zeek's `conn_state` from the flags each side sent.
fn conn_state(f: &Flow) -> &'static str {
    if f.proto != PROTO_TCP {
        return if f.pkts[1] > 0 || f.bytes[1] > 0 {
            "SF"
        } else {
            "S0"
        };
    }
    let (o, r) = (f.tcp[0], f.tcp[1]);
    match (o.syn, r.synack) {
        (false, false) => "OTH",
        (true, false) => {
            if r.rst {
                "REJ"
            } else if o.rst {
                "RSTOS0"
            } else if o.fin {
                "SH"
            } else {
                "S0"
            }
        }
        (false, true) => {
            if r.rst {
                "RSTRH"
            } else if r.fin {
                "SHR"
            } else {
                "OTH"
            }
        }
        (true, true) => {
            if o.rst {
                "RSTO"
            } else if r.rst {
                "RSTR"
            } else if o.fin && r.fin {
                "SF"
            } else if o.fin {
                "S2"
            } else if r.fin {
                "S3"
            } else {
                "S1"
            }
        }
    }
}

#[cfg(test)]
mod tests;
