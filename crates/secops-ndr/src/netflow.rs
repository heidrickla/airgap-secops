//! NetFlow v5, v9 and IPFIX (v10) decoding into `ndr.flow` events, with
//! templates cached per exporter, observation domain (v9 source id) and
//! template id. Sampling comes from the configured rate, else from the
//! record or the exporter's options data (sampling interval), and scales
//! bytes and packets. Every count and length is bounded; a malformed
//! datagram yields what decoded before the fault.

use crate::decode::transport_name;
use secops_core::Event;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use time::OffsetDateTime;

const MAX_TEMPLATES: usize = 4096;
const MAX_FIELDS: usize = 128;
const MAX_RECORDS: usize = 2048;
/// IPFIX enterprise number for reverse (biflow) elements, RFC 5103.
const REVERSE_PEN: u32 = 29305;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetflowConfig {
    /// Sampling rate to apply (1 in N); 0 uses what the exporter announces.
    pub sample_rate: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct CollectorStats {
    pub datagrams: u64,
    pub records: u64,
    pub templates: u64,
    /// Data sets whose template has not arrived yet.
    pub missing_template: u64,
    pub malformed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Field {
    id: u16,
    len: u16,
    enterprise: u32,
}

#[derive(Debug, Clone)]
struct Template {
    fields: Vec<Field>,
    /// Options templates describe exporter metadata such as sampling.
    options: bool,
}

type TemplateKey = (IpAddr, u32, u16);

pub struct FlowCollector {
    cfg: NetflowConfig,
    templates: HashMap<TemplateKey, Template>,
    sampling: HashMap<(IpAddr, u32), u32>,
    pub stats: CollectorStats,
}

/// One flow record, before it becomes an event.
#[derive(Debug, Default, Clone)]
struct Rec {
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    sport: u16,
    dport: u16,
    proto: u8,
    bytes: u64,
    pkts: u64,
    rbytes: u64,
    rpkts: u64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    start_up: Option<i64>,
    end_up: Option<i64>,
    sys_init_ms: Option<i64>,
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    sampling: Option<u32>,
    sampling_space: Option<u32>,
    tcp_flags: u16,
}

fn be(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0u64, |a, x| (a << 8) | u64::from(*x))
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn left(&self) -> usize {
        self.b.len().saturating_sub(self.at)
    }
}

impl FlowCollector {
    pub fn new(cfg: NetflowConfig) -> Self {
        FlowCollector {
            cfg,
            templates: HashMap::new(),
            sampling: HashMap::new(),
            stats: CollectorStats::default(),
        }
    }

    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    /// Decodes one datagram from `exporter` into `ndr.flow` events.
    pub fn decode(&mut self, exporter: IpAddr, data: &[u8]) -> Vec<Event> {
        self.stats.datagrams += 1;
        let version = data
            .get(..2)
            .map_or(0, |v| u16::from_be_bytes([v[0], v[1]]));
        let mut out = Vec::new();
        let ok = match version {
            5 => self.v5(exporter, data, &mut out),
            9 => self.v9(exporter, data, &mut out),
            10 => self.ipfix(exporter, data, &mut out),
            _ => None,
        };
        if ok.is_none() {
            self.stats.malformed += 1;
        }
        self.stats.records += out.len() as u64;
        out
    }

    fn v5(&mut self, exporter: IpAddr, d: &[u8], out: &mut Vec<Event>) -> Option<()> {
        let mut c = Cursor { b: d, at: 2 };
        let count = usize::from(c.u16()?).min(30);
        let uptime = i64::from(c.u32()?);
        let secs = i64::from(c.u32()?);
        let nsecs = i64::from(c.u32()?);
        c.take(6)?;
        let si = c.u16()?;
        let export_ms = secs * 1000 + nsecs / 1_000_000;
        let announced = u32::from(si & 0x3fff);
        for _ in 0..count {
            let r = c.take(48)?;
            let ip = |o: usize| {
                Some(IpAddr::V4(Ipv4Addr::new(
                    r[o],
                    r[o + 1],
                    r[o + 2],
                    r[o + 3],
                )))
            };
            let first = be(&r[24..28]) as i64;
            let last = be(&r[28..32]) as i64;
            let rec = Rec {
                src: ip(0),
                dst: ip(4),
                pkts: be(&r[16..20]),
                bytes: be(&r[20..24]),
                start_ms: Some(export_ms - (uptime - first)),
                end_ms: Some(export_ms - (uptime - last)),
                sport: be(&r[32..34]) as u16,
                dport: be(&r[34..36]) as u16,
                tcp_flags: u16::from(r[37]),
                proto: r[38],
                sampling: (announced > 1).then_some(announced),
                ..Rec::default()
            };
            out.push(self.event(exporter, 5, rec, export_ms));
        }
        Some(())
    }

    fn v9(&mut self, exporter: IpAddr, d: &[u8], out: &mut Vec<Event>) -> Option<()> {
        let mut c = Cursor { b: d, at: 2 };
        c.u16()?;
        let uptime = i64::from(c.u32()?);
        let secs = i64::from(c.u32()?);
        c.u32()?;
        let domain = c.u32()?;
        let export_ms = secs * 1000;
        while c.left() >= 4 {
            let set_id = c.u16()?;
            let len = usize::from(c.u16()?);
            if len < 4 {
                return None;
            }
            let body = c.take(len - 4)?;
            let mut s = Cursor { b: body, at: 0 };
            match set_id {
                0 => {
                    while s.left() >= 4 {
                        let id = s.u16()?;
                        let n = usize::from(s.u16()?);
                        if n > MAX_FIELDS {
                            return None;
                        }
                        let mut fields = Vec::with_capacity(n);
                        for _ in 0..n {
                            fields.push(Field {
                                id: s.u16()?,
                                len: s.u16()?,
                                enterprise: 0,
                            });
                        }
                        self.store(
                            exporter,
                            domain,
                            id,
                            Template {
                                fields,
                                options: false,
                            },
                        );
                    }
                }
                1 => {
                    while s.left() >= 6 {
                        let id = s.u16()?;
                        let scope_len = usize::from(s.u16()?);
                        let opt_len = usize::from(s.u16()?);
                        if (scope_len + opt_len) / 4 > MAX_FIELDS {
                            return None;
                        }
                        let mut fields = Vec::new();
                        for _ in 0..(scope_len + opt_len) / 4 {
                            let fid = s.u16()?;
                            let flen = s.u16()?;
                            // Scope fields get an id no element uses.
                            let scope = fields.len() < scope_len / 4;
                            fields.push(Field {
                                id: if scope { 0 } else { fid },
                                len: flen,
                                enterprise: 0,
                            });
                        }
                        self.store(
                            exporter,
                            domain,
                            id,
                            Template {
                                fields,
                                options: true,
                            },
                        );
                        // Padding to a 4-byte boundary ends the set.
                        if s.left() < 6 {
                            break;
                        }
                    }
                }
                id if id >= 256 => {
                    let ctx = Ctx {
                        exporter,
                        domain,
                        version: 9,
                        export_ms,
                        uptime_ms: Some(uptime),
                    };
                    self.data_set(&ctx, id, body, out);
                }
                _ => {}
            }
        }
        Some(())
    }

    fn ipfix(&mut self, exporter: IpAddr, d: &[u8], out: &mut Vec<Event>) -> Option<()> {
        let mut c = Cursor { b: d, at: 2 };
        let total = usize::from(c.u16()?);
        let secs = i64::from(c.u32()?);
        c.u32()?;
        let domain = c.u32()?;
        let d = d.get(..total.max(16))?;
        let mut c = Cursor { b: d, at: 16 };
        while c.left() >= 4 {
            let set_id = c.u16()?;
            let len = usize::from(c.u16()?);
            if len < 4 {
                return None;
            }
            let body = c.take(len - 4)?;
            let mut s = Cursor { b: body, at: 0 };
            match set_id {
                2 | 3 => {
                    while s.left() >= 4 {
                        let id = s.u16()?;
                        let n = usize::from(s.u16()?);
                        if id < 256 {
                            break;
                        }
                        let scope = if set_id == 3 {
                            usize::from(s.u16()?)
                        } else {
                            0
                        };
                        if n > MAX_FIELDS {
                            return None;
                        }
                        let mut fields = Vec::with_capacity(n);
                        for i in 0..n {
                            let raw = s.u16()?;
                            let len = s.u16()?;
                            let enterprise = if raw & 0x8000 != 0 { s.u32()? } else { 0 };
                            fields.push(Field {
                                id: if i < scope { 0 } else { raw & 0x7fff },
                                len,
                                enterprise,
                            });
                        }
                        if n == 0 {
                            // A withdrawal.
                            self.templates.remove(&(exporter, domain, id));
                        } else {
                            self.store(
                                exporter,
                                domain,
                                id,
                                Template {
                                    fields,
                                    options: set_id == 3,
                                },
                            );
                        }
                    }
                }
                id if id >= 256 => {
                    let ctx = Ctx {
                        exporter,
                        domain,
                        version: 10,
                        export_ms: secs * 1000,
                        uptime_ms: None,
                    };
                    self.data_set(&ctx, id, body, out);
                }
                _ => {}
            }
        }
        Some(())
    }

    fn store(&mut self, exporter: IpAddr, domain: u32, id: u16, t: Template) {
        let key = (exporter, domain, id);
        if !self.templates.contains_key(&key) && self.templates.len() >= MAX_TEMPLATES {
            return;
        }
        self.stats.templates += 1;
        self.templates.insert(key, t);
    }

    fn data_set(&mut self, ctx: &Ctx, id: u16, body: &[u8], out: &mut Vec<Event>) {
        let Some(t) = self.templates.get(&(ctx.exporter, ctx.domain, id)).cloned() else {
            self.stats.missing_template += 1;
            return;
        };
        let min_len: usize = t
            .fields
            .iter()
            .map(|f| {
                if f.len == 0xffff {
                    1
                } else {
                    usize::from(f.len)
                }
            })
            .sum();
        if min_len == 0 {
            return;
        }
        let mut s = Cursor { b: body, at: 0 };
        let mut n = 0;
        while s.left() >= min_len && n < MAX_RECORDS {
            n += 1;
            let mut rec = Rec::default();
            for f in &t.fields {
                let len = if f.len == 0xffff {
                    let Some(l) = s.take(1) else { return };
                    if l[0] == 255 {
                        let Some(l) = s.u16() else { return };
                        usize::from(l)
                    } else {
                        usize::from(l[0])
                    }
                } else {
                    usize::from(f.len)
                };
                let Some(v) = s.take(len) else { return };
                apply(&mut rec, f, v);
            }
            if t.options {
                if let Some(rate) = sampling_rate(&rec) {
                    self.sampling.insert((ctx.exporter, ctx.domain), rate);
                }
                continue;
            }
            if rec.src.is_none() || rec.dst.is_none() {
                continue;
            }
            if rec.sampling.is_none() {
                rec.sampling = self.sampling.get(&(ctx.exporter, ctx.domain)).copied();
            } else {
                rec.sampling = sampling_rate(&rec);
            }
            if let (Some(up), None) = (ctx.uptime_ms, rec.start_ms) {
                rec.start_ms = rec.start_up.map(|s| ctx.export_ms - (up - s));
                rec.end_ms = rec.end_up.map(|e| ctx.export_ms - (up - e));
            } else if let (Some(init), None) = (rec.sys_init_ms, rec.start_ms) {
                rec.start_ms = rec.start_up.map(|s| init + s);
                rec.end_ms = rec.end_up.map(|e| init + e);
            }
            let ev = self.event(ctx.exporter, ctx.version, rec, ctx.export_ms);
            out.push(ev);
        }
    }

    fn event(&self, exporter: IpAddr, version: u16, rec: Rec, export_ms: i64) -> Event {
        let rate = match self.cfg.sample_rate {
            0 => rec.sampling.unwrap_or(1).max(1),
            r => r,
        };
        let mut e = Event::new("netflow", &exporter.to_string(), "");
        e.kind = "ndr.flow".into();
        let start = rec.start_ms.unwrap_or(export_ms);
        e.time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(start) * 1_000_000)
            .unwrap_or(e.time);
        let (Some(src), Some(dst)) = (rec.src, rec.dst) else {
            return e;
        };
        e.src_ip = Some(src.to_string());
        e.dst_ip = Some(dst.to_string());
        let ports = matches!(rec.proto, 6 | 17 | 132);
        let ins = |e: &mut Event, k: &str, v: String| {
            e.fields.insert(k.to_owned(), v);
        };
        let transport = transport_name(rec.proto);
        ins(&mut e, "network.transport", transport.clone());
        let (sp, dp) = if ports {
            (rec.sport, rec.dport)
        } else {
            (0, 0)
        };
        ins(
            &mut e,
            "network.community_id",
            secops_core::community_id(rec.proto, src, sp, dst, dp),
        );
        if ports {
            ins(&mut e, "source.port", rec.sport.to_string());
            ins(&mut e, "destination.port", rec.dport.to_string());
        }
        let scale = u64::from(rate);
        let bytes = rec.bytes.saturating_mul(scale);
        ins(&mut e, "network.bytes_out", bytes.to_string());
        ins(
            &mut e,
            "network.packets_out",
            rec.pkts.saturating_mul(scale).to_string(),
        );
        if rec.rbytes > 0 || rec.rpkts > 0 {
            ins(
                &mut e,
                "network.bytes_in",
                rec.rbytes.saturating_mul(scale).to_string(),
            );
            ins(
                &mut e,
                "network.packets_in",
                rec.rpkts.saturating_mul(scale).to_string(),
            );
        }
        if let (Some(a), Some(b)) = (rec.start_ms, rec.end_ms) {
            ins(&mut e, "conn.duration_ms", (b - a).max(0).to_string());
        }
        if let Some(m) = rec.src_mac {
            ins(&mut e, "source.mac", crate::decode::mac_text(&m));
        }
        if let Some(m) = rec.dst_mac {
            ins(&mut e, "destination.mac", crate::decode::mac_text(&m));
        }
        if rec.proto == 6 && rec.tcp_flags != 0 {
            ins(&mut e, "netflow.tcp_flags", rec.tcp_flags.to_string());
        }
        ins(&mut e, "netflow.exporter", exporter.to_string());
        ins(&mut e, "netflow.version", version.to_string());
        ins(&mut e, "netflow.sampling_interval", rate.to_string());
        let ep = |ip: IpAddr, p: u16| match (ports, ip) {
            (false, _) => ip.to_string(),
            (true, IpAddr::V6(_)) => format!("[{ip}]:{p}"),
            (true, IpAddr::V4(_)) => format!("{ip}:{p}"),
        };
        e.message = format!(
            "flow {transport} {} -> {} {bytes} bytes",
            ep(src, rec.sport),
            ep(dst, rec.dport)
        );
        e
    }
}

struct Ctx {
    exporter: IpAddr,
    domain: u32,
    version: u16,
    export_ms: i64,
    uptime_ms: Option<i64>,
}

fn sampling_rate(rec: &Rec) -> Option<u32> {
    let i = rec.sampling?;
    if i == 0 {
        return None;
    }
    // samplingPacketInterval / samplingPacketSpace: take N, skip M → 1 in (N+M)/N.
    Some(match rec.sampling_space {
        Some(space) if space > 0 => (i + space) / i,
        _ => i,
    })
}

fn apply(r: &mut Rec, f: &Field, v: &[u8]) {
    let n = be(v);
    if f.enterprise == REVERSE_PEN {
        match f.id {
            1 | 85 => r.rbytes = n,
            2 | 86 => r.rpkts = n,
            _ => {}
        }
        return;
    }
    if f.enterprise != 0 {
        return;
    }
    match (f.id, v.len()) {
        (1 | 85, _) => r.bytes = n,
        (2 | 86, _) => r.pkts = n,
        (4, _) => r.proto = n as u8,
        (6, _) => r.tcp_flags = n as u16,
        (7, _) => r.sport = n as u16,
        (11, _) => r.dport = n as u16,
        (8, 4) => r.src = Some(IpAddr::V4(Ipv4Addr::from(n as u32))),
        (12, 4) => r.dst = Some(IpAddr::V4(Ipv4Addr::from(n as u32))),
        (27, 16) => {
            r.src = <[u8; 16]>::try_from(v)
                .ok()
                .map(|a| IpAddr::V6(Ipv6Addr::from(a)))
        }
        (28, 16) => {
            r.dst = <[u8; 16]>::try_from(v)
                .ok()
                .map(|a| IpAddr::V6(Ipv6Addr::from(a)))
        }
        (22, _) => r.start_up = Some(n as i64),
        (21, _) => r.end_up = Some(n as i64),
        (150, _) => r.start_ms = Some(n as i64 * 1000),
        (151, _) => r.end_ms = Some(n as i64 * 1000),
        (152, _) => r.start_ms = Some(n as i64),
        (153, _) => r.end_ms = Some(n as i64),
        (160, _) => r.sys_init_ms = Some(n as i64),
        (56, 6) => r.src_mac = <[u8; 6]>::try_from(v).ok(),
        (80, 6) => r.dst_mac = <[u8; 6]>::try_from(v).ok(),
        (34 | 50 | 305, _) => r.sampling = u32::try_from(n).ok(),
        (306, _) => r.sampling_space = u32::try_from(n).ok(),
        _ => {}
    }
}

#[cfg(test)]
pub(crate) mod build {
    /// An IPFIX message from sets of (set id, body).
    pub fn ipfix(domain: u32, export_secs: u32, sets: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, b) in sets {
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
            body.extend_from_slice(b);
        }
        let mut m = vec![0, 10];
        m.extend_from_slice(&((body.len() + 16) as u16).to_be_bytes());
        m.extend_from_slice(&export_secs.to_be_bytes());
        m.extend_from_slice(&1u32.to_be_bytes());
        m.extend_from_slice(&domain.to_be_bytes());
        m.extend(body);
        m
    }

    /// A template record: id then (element, length) pairs.
    pub fn template(id: u16, fields: &[(u16, u16)]) -> Vec<u8> {
        let mut t = id.to_be_bytes().to_vec();
        t.extend_from_slice(&(fields.len() as u16).to_be_bytes());
        for (f, l) in fields {
            t.extend_from_slice(&f.to_be_bytes());
            t.extend_from_slice(&l.to_be_bytes());
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use proptest::prelude::*;

    fn exp() -> IpAddr {
        "192.168.1.1".parse().unwrap()
    }

    fn get<'a>(e: &'a Event, k: &str) -> &'a str {
        e.fields.get(k).map_or("", String::as_str)
    }

    #[test]
    fn netflow_v5() {
        let mut d = vec![0, 5, 0, 1];
        d.extend_from_slice(&100_000u32.to_be_bytes()); // uptime ms
        d.extend_from_slice(&1_800_000_000u32.to_be_bytes());
        d.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&[0; 6]);
        d.extend_from_slice(&(0x4000u16 | 100).to_be_bytes()); // 1 in 100
        let mut r = vec![10, 0, 0, 5, 8, 8, 8, 8, 0, 0, 0, 0, 0, 1, 0, 2];
        r.extend_from_slice(&3u32.to_be_bytes());
        r.extend_from_slice(&180u32.to_be_bytes());
        r.extend_from_slice(&90_000u32.to_be_bytes());
        r.extend_from_slice(&95_000u32.to_be_bytes());
        r.extend_from_slice(&5353u16.to_be_bytes());
        r.extend_from_slice(&53u16.to_be_bytes());
        r.extend_from_slice(&[0, 0, 17, 0, 0, 0, 0, 0, 24, 0, 0, 0]);
        d.extend(r);
        let mut c = FlowCollector::new(NetflowConfig::default());
        let evs = c.decode(exp(), &d);
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.kind, "ndr.flow");
        assert_eq!(e.host, "192.168.1.1");
        assert_eq!(e.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(get(e, "network.bytes_out"), "18000");
        assert_eq!(get(e, "network.packets_out"), "300");
        assert_eq!(get(e, "netflow.sampling_interval"), "100");
        assert_eq!(get(e, "conn.duration_ms"), "5000");
        assert_eq!(get(e, "network.transport"), "udp");
        assert_eq!(e.time.unix_timestamp(), 1_800_000_000 - 10);
        assert_eq!(
            get(e, "network.community_id"),
            secops_core::community_id(
                17,
                "10.0.0.5".parse().unwrap(),
                5353,
                "8.8.8.8".parse().unwrap(),
                53
            )
        );
    }

    #[test]
    fn netflow_v9_template_then_data() {
        let mut tpl = 0u16.to_be_bytes().to_vec();
        let t = template(
            260,
            &[
                (8, 4),
                (12, 4),
                (7, 2),
                (11, 2),
                (4, 1),
                (1, 4),
                (2, 4),
                (22, 4),
                (21, 4),
            ],
        );
        tpl.extend_from_slice(&((t.len() + 4) as u16).to_be_bytes());
        tpl.extend(t);
        let mut rec = vec![10, 0, 0, 5, 1, 1, 1, 1];
        rec.extend_from_slice(&40000u16.to_be_bytes());
        rec.extend_from_slice(&443u16.to_be_bytes());
        rec.push(6);
        rec.extend_from_slice(&5000u32.to_be_bytes());
        rec.extend_from_slice(&10u32.to_be_bytes());
        rec.extend_from_slice(&1000u32.to_be_bytes());
        rec.extend_from_slice(&3000u32.to_be_bytes());
        let mut data = 260u16.to_be_bytes().to_vec();
        data.extend_from_slice(&((rec.len() + 4 + 3) as u16).to_be_bytes());
        data.extend(rec);
        data.extend([0, 0, 0]);
        let mut d = vec![0, 9, 0, 2];
        d.extend_from_slice(&4000u32.to_be_bytes());
        d.extend_from_slice(&1_800_000_000u32.to_be_bytes());
        d.extend_from_slice(&7u32.to_be_bytes());
        d.extend_from_slice(&42u32.to_be_bytes());
        let mut c = FlowCollector::new(NetflowConfig { sample_rate: 512 });
        // Data before its template is counted and skipped.
        let mut only_data = d.clone();
        only_data.extend(data.clone());
        assert!(c.decode(exp(), &only_data).is_empty());
        assert_eq!(c.stats.missing_template, 1);
        d.extend(tpl);
        d.extend(data);
        let evs = c.decode(exp(), &d);
        assert_eq!(evs.len(), 1);
        assert_eq!(get(&evs[0], "destination.port"), "443");
        assert_eq!(get(&evs[0], "network.bytes_out"), (5000 * 512).to_string());
        assert_eq!(get(&evs[0], "conn.duration_ms"), "2000");
        assert_eq!(evs[0].time.unix_timestamp(), 1_800_000_000 - 3);
        // The template is per exporter: another exporter's data does not use it.
        assert!(
            c.decode("192.168.1.2".parse().unwrap(), &only_data)
                .is_empty()
        );
    }

    #[test]
    fn ipfix_with_options_sampling_ipv6_and_reverse_counts() {
        let mut c = FlowCollector::new(NetflowConfig::default());
        // Options template 300: scope observationDomainId(149), samplingPacketInterval(305).
        let mut opt = 300u16.to_be_bytes().to_vec();
        opt.extend_from_slice(&2u16.to_be_bytes());
        opt.extend_from_slice(&1u16.to_be_bytes());
        opt.extend_from_slice(&[0, 149, 0, 4, 0x01, 0x31, 0, 4]);
        let tpl = template(
            256,
            &[
                (27, 16),
                (28, 16),
                (7, 2),
                (11, 2),
                (4, 1),
                (1, 8),
                (2, 8),
                (152, 8),
                (153, 8),
            ],
        );
        // A reverse octet count (enterprise bit + PEN 29305).
        let mut tpl = tpl;
        tpl[3] += 1;
        tpl.extend_from_slice(&[0x80, 1, 0, 8]);
        tpl.extend_from_slice(&REVERSE_PEN.to_be_bytes());
        let mut sampling = 7u32.to_be_bytes().to_vec();
        sampling.extend_from_slice(&512u32.to_be_bytes());
        let src: Ipv6Addr = "fd00::5".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut rec = src.octets().to_vec();
        rec.extend_from_slice(&dst.octets());
        rec.extend_from_slice(&50000u16.to_be_bytes());
        rec.extend_from_slice(&443u16.to_be_bytes());
        rec.push(6);
        rec.extend_from_slice(&100u64.to_be_bytes());
        rec.extend_from_slice(&2u64.to_be_bytes());
        rec.extend_from_slice(&1_800_000_000_000u64.to_be_bytes());
        rec.extend_from_slice(&1_800_000_000_250u64.to_be_bytes());
        rec.extend_from_slice(&900u64.to_be_bytes());
        let msg = ipfix(
            7,
            1_800_000_005,
            &[(3, opt), (2, tpl), (300, sampling), (256, rec)],
        );
        let evs = c.decode(exp(), &msg);
        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.src_ip.as_deref(), Some("fd00::5"));
        assert_eq!(get(e, "netflow.version"), "10");
        assert_eq!(get(e, "netflow.sampling_interval"), "512");
        assert_eq!(get(e, "network.bytes_out"), "51200");
        assert_eq!(get(e, "network.bytes_in"), "460800");
        assert_eq!(get(e, "conn.duration_ms"), "250");
        assert_eq!(c.template_count(), 2);
    }

    proptest! {
        #[test]
        fn never_panics(version in prop::sample::select(vec![5u16, 9, 10, 1]), tail in prop::collection::vec(any::<u8>(), 0..600)) {
            let mut d = version.to_be_bytes().to_vec();
            d.extend(tail);
            let mut c = FlowCollector::new(NetflowConfig::default());
            let _ = c.decode(exp(), &d);
            let _ = c.decode(exp(), &d);
        }

        #[test]
        fn never_panics_with_a_template(tail in prop::collection::vec(any::<u8>(), 0..400), varlen in any::<bool>()) {
            let mut c = FlowCollector::new(NetflowConfig::default());
            let l = if varlen { 0xffff } else { 4 };
            let t = template(256, &[(8, 4), (12, l), (1, 8)]);
            let _ = c.decode(exp(), &ipfix(1, 0, &[(2, t)]));
            let _ = c.decode(exp(), &ipfix(1, 0, &[(256, tail)]));
        }
    }
}
