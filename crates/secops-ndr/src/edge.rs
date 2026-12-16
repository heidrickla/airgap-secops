//! The sensor's edge filter (`[sensor.filter]`): the capture filter runs in
//! the packet loop before the flow engine sees a packet, and the kind, host,
//! network and port lists run on each event before it is sent. Classic BPF
//! needs a compiler (libpcap) this build does not link, so the capture filter
//! is applied in user space; the kernel still copies every packet.
//!
//! What the filter leaves out is counted in [`EdgeCounters`]; the standalone
//! sensor reports the counts to the SOC as an `ndr.sensor` event
//! ([`stats_event`]), which no filter drops.

use crate::decode::{self, L3, L4};
use secops_core::Event;
use secops_core::edge::{CompiledEdge, EdgeFilter, PacketView, Proto};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// How the capture filter is applied, for the sensor's stats.
pub const CAPTURE_FILTER_MODE: &str = "userspace";

/// Packets and events the edge filter left out since the sensor started.
#[derive(Debug, Default)]
pub struct EdgeCounters {
    packets: AtomicU64,
    events: Mutex<BTreeMap<String, u64>>,
}

impl EdgeCounters {
    pub fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }

    /// Events left out, per kind.
    pub fn events(&self) -> BTreeMap<String, u64> {
        self.events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn event(&self, kind: &str) {
        *self
            .events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(kind.to_owned())
            .or_default() += 1;
    }
}

/// The packet facts a capture filter reads, from one captured frame.
pub fn packet_view(linktype: u32, data: &[u8], wire: usize) -> Option<PacketView> {
    let f = decode::decode(linktype, data)?;
    let mut v = PacketView {
        src_mac: f.src_mac,
        dst_mac: f.dst_mac,
        vlan: f.vlan,
        len: wire as u32,
        ..PacketView::default()
    };
    match f.l3 {
        L3::Ip(ip) => {
            v.l3 = Some(if ip.src.is_ipv4() {
                Proto::Ip
            } else {
                Proto::Ip6
            });
            v.src_ip = Some(ip.src);
            v.dst_ip = Some(ip.dst);
            v.proto = Some(ip.proto);
            if let L4::Tcp(_) | L4::Udp(_) = ip.l4
                && let Some((s, d)) = ip.ports()
            {
                v.sport = Some(s);
                v.dport = Some(d);
            }
        }
        L3::Arp(a) => {
            v.l3 = Some(Proto::Arp);
            v.src_ip = Some(a.sender_ip.into());
            v.dst_ip = Some(a.target_ip.into());
        }
        L3::Other(_) => {}
    }
    Some(v)
}

/// A compiled `[sensor.filter]` with its counters.
#[derive(Debug, Default)]
pub struct SensorEdge {
    compiled: CompiledEdge,
    active: bool,
}

impl SensorEdge {
    pub fn new(f: &EdgeFilter) -> Result<SensorEdge, String> {
        Ok(SensorEdge {
            compiled: f.compile()?,
            active: !f.is_empty(),
        })
    }

    pub fn has_capture_filter(&self) -> bool {
        self.compiled.capture().is_some()
    }

    /// True when the packet is kept. A frame the decoder cannot read is kept,
    /// so the flow engine counts it as undecoded as before.
    pub fn keep_packet(&self, linktype: u32, data: &[u8], wire: usize, c: &EdgeCounters) -> bool {
        let Some(cf) = self.compiled.capture() else {
            return true;
        };
        match packet_view(linktype, data, wire) {
            Some(v) if !cf.matches(&v) => {
                c.packets.fetch_add(1, Ordering::Relaxed);
                false
            }
            _ => true,
        }
    }

    /// True when the event is sent.
    pub fn keep_event(&self, e: &Event, c: &EdgeCounters) -> bool {
        if self.active && self.compiled.skips(e) {
            c.event(&e.kind);
            false
        } else {
            true
        }
    }
}

/// The counters as an `ndr.sensor` event (action `filter_stats`): fields
/// `filter.packets`, `filter.events` and `filter.kind.<kind>`, all totals
/// since the sensor started.
pub fn stats_event(host: &str, c: &EdgeCounters) -> Event {
    let events = c.events();
    let total: u64 = events.values().sum();
    let mut e = Event::new(
        "sensor",
        host,
        &format!(
            "edge filter left out {} packets and {total} events",
            c.packets()
        ),
    );
    e.kind = "ndr.sensor".into();
    e.action = Some("filter_stats".into());
    e.fields
        .insert("filter.packets".into(), c.packets().to_string());
    e.fields.insert("filter.events".into(), total.to_string());
    for (k, n) in events {
        e.fields.insert(format!("filter.kind.{k}"), n.to_string());
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::build as testpkt;

    #[test]
    fn the_capture_filter_drops_packets_and_counts_them() {
        let f = EdgeFilter {
            capture_filter: "not udp port 5353".into(),
            ..EdgeFilter::default()
        };
        let edge = SensorEdge::new(&f).unwrap();
        let c = EdgeCounters::default();
        let mdns = testpkt::udp4(("10.0.0.5", 5353), ("224.0.0.251", 5353), b"x");
        let dns = testpkt::udp4(("10.0.0.5", 40000), ("10.0.0.1", 53), b"x");
        assert!(!edge.keep_packet(decode::LINKTYPE_ETHERNET, &mdns, mdns.len(), &c));
        assert!(edge.keep_packet(decode::LINKTYPE_ETHERNET, &dns, dns.len(), &c));
        assert_eq!(c.packets(), 1);
    }

    #[test]
    fn kinds_are_skipped_and_reported_in_a_stats_event() {
        let f = EdgeFilter {
            skip_kinds: vec!["ndr.arp".into()],
            ..EdgeFilter::default()
        };
        let edge = SensorEdge::new(&f).unwrap();
        let c = EdgeCounters::default();
        let mut e = Event::new("sensor", "s1", "arp");
        e.kind = "ndr.arp".into();
        assert!(!edge.keep_event(&e, &c));
        e.kind = "ndr.notice".into();
        assert!(edge.keep_event(&e, &c));
        let s = stats_event("s1", &c);
        assert_eq!(s.kind, "ndr.sensor");
        assert_eq!(s.get("filter.kind.ndr.arp").as_deref(), Some("1"));
        assert_eq!(s.get("filter.events").as_deref(), Some("1"));
        assert!(secops_core::edge::is_security_event(&s));
    }

    #[test]
    fn a_bad_capture_filter_is_refused() {
        let f = EdgeFilter {
            capture_filter: "port ssh".into(),
            ..EdgeFilter::default()
        };
        assert!(
            SensorEdge::new(&f)
                .unwrap_err()
                .contains("not a port number")
        );
    }
}
