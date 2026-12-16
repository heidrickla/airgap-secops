//! Packet decoding: link layer (Ethernet with 802.1Q and 802.1ad tags, Linux
//! cooked capture, raw IP), ARP, IPv4, IPv6 with its common extension headers,
//! TCP, UDP and ICMP. Every read is bounds-checked; a short or malformed
//! packet decodes as far as it can and never panics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// pcap link types the decoder understands.
pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_IPV6: u32 = 229;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

pub type Mac = [u8; 6];

pub(crate) fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub(crate) fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// `aa:bb:cc:dd:ee:ff`, lowercase.
pub fn mac_text(m: &Mac) -> String {
    let mut s = String::with_capacity(17);
    for (i, b) in m.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// A unicast, non-zero MAC worth naming a device by.
pub fn mac_is_unicast(m: &Mac) -> bool {
    m[0] & 1 == 0 && m.iter().any(|&b| b != 0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Arp {
    pub op: u16,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tcp<'a> {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Udp<'a> {
    pub sport: u16,
    pub dport: u16,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4<'a> {
    Tcp(Tcp<'a>),
    Udp(Udp<'a>),
    Icmp {
        ty: u8,
        code: u8,
    },
    /// A non-first IP fragment: no transport header to read.
    Fragment,
    /// Another protocol, or a transport header too short to read.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The transport protocol number after extension headers.
    pub proto: u8,
    /// Bytes of the IP packet as its header states them (header included).
    pub len: u32,
    /// True for any fragment, first or later.
    pub fragmented: bool,
    pub l4: L4<'a>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum L3<'a> {
    Ip(Ip<'a>),
    Arp(Arp),
    Other(u16),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frame<'a> {
    pub src_mac: Option<Mac>,
    pub dst_mac: Option<Mac>,
    /// The outer VLAN id when the frame was tagged.
    pub vlan: Option<u16>,
    pub l3: L3<'a>,
}

/// Decodes one captured frame of the given link type; `None` when even the
/// link layer is unreadable or the link type is unknown.
pub fn decode(linktype: u32, data: &[u8]) -> Option<Frame<'_>> {
    match linktype {
        LINKTYPE_ETHERNET => ethernet(data),
        LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 => {
            let ethertype = match data.first()? >> 4 {
                4 => 0x0800,
                6 => 0x86dd,
                _ => return None,
            };
            Some(Frame {
                src_mac: None,
                dst_mac: None,
                vlan: None,
                l3: l3(ethertype, data),
            })
        }
        LINKTYPE_LINUX_SLL => {
            // Packet type, ARPHRD, address length, 8 address bytes, protocol.
            let ethertype = be16(data, 14)?;
            let src = (be16(data, 4)? == 6).then(|| mac_at(data, 6)).flatten();
            Some(Frame {
                src_mac: src,
                dst_mac: None,
                vlan: None,
                l3: l3(ethertype, data.get(16..)?),
            })
        }
        LINKTYPE_LINUX_SLL2 => {
            let ethertype = be16(data, 0)?;
            let src = (*data.get(11)? == 6).then(|| mac_at(data, 12)).flatten();
            Some(Frame {
                src_mac: src,
                dst_mac: None,
                vlan: None,
                l3: l3(ethertype, data.get(20..)?),
            })
        }
        LINKTYPE_NULL => {
            // A host-order 32-bit address family: 2 is IPv4; 24, 28 and 30 are IPv6.
            let fam = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
            let fam = if fam > 0xffff { fam.swap_bytes() } else { fam };
            let ethertype = match fam {
                2 => 0x0800,
                24 | 28 | 30 => 0x86dd,
                _ => return None,
            };
            Some(Frame {
                src_mac: None,
                dst_mac: None,
                vlan: None,
                l3: l3(ethertype, data.get(4..)?),
            })
        }
        _ => None,
    }
}

fn mac_at(b: &[u8], at: usize) -> Option<Mac> {
    b.get(at..at + 6)?.try_into().ok()
}

fn ethernet(data: &[u8]) -> Option<Frame<'_>> {
    let dst = mac_at(data, 0)?;
    let src = mac_at(data, 6)?;
    let mut ethertype = be16(data, 12)?;
    let mut off = 14;
    let mut vlan = None;
    // Up to two tags (802.1ad outer plus 802.1Q inner); the outer id is kept.
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        let tci = be16(data, off)?;
        vlan.get_or_insert(tci & 0x0fff);
        ethertype = be16(data, off + 2)?;
        off += 4;
    }
    Some(Frame {
        src_mac: Some(src),
        dst_mac: Some(dst),
        vlan,
        l3: l3(ethertype, data.get(off..)?),
    })
}

fn l3(ethertype: u16, data: &[u8]) -> L3<'_> {
    match ethertype {
        0x0800 => ipv4(data).map_or(L3::Other(ethertype), L3::Ip),
        0x86dd => ipv6(data).map_or(L3::Other(ethertype), L3::Ip),
        0x0806 => arp(data).map_or(L3::Other(ethertype), L3::Arp),
        other => L3::Other(other),
    }
}

fn arp(d: &[u8]) -> Option<Arp> {
    // Only Ethernet hardware with IPv4 protocol addresses.
    if be16(d, 0)? != 1 || be16(d, 2)? != 0x0800 || *d.get(4)? != 6 || *d.get(5)? != 4 {
        return None;
    }
    let ip = |at: usize| -> Option<Ipv4Addr> {
        let b: [u8; 4] = d.get(at..at + 4)?.try_into().ok()?;
        Some(Ipv4Addr::from(b))
    };
    Some(Arp {
        op: be16(d, 6)?,
        sender_mac: mac_at(d, 8)?,
        sender_ip: ip(14)?,
        target_mac: mac_at(d, 18)?,
        target_ip: ip(24)?,
    })
}

fn ipv4(d: &[u8]) -> Option<Ip<'_>> {
    let vihl = *d.first()?;
    if vihl >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(vihl & 0x0f) * 4;
    if ihl < 20 {
        return None;
    }
    let total = usize::from(be16(d, 2)?);
    let frag = be16(d, 6)?;
    let more = frag & 0x2000 != 0;
    let offset = frag & 0x1fff;
    let proto = *d.get(9)?;
    let src = Ipv4Addr::from(<[u8; 4]>::try_from(d.get(12..16)?).ok()?);
    let dst = Ipv4Addr::from(<[u8; 4]>::try_from(d.get(16..20)?).ok()?);
    // Trust the header's length but never read past the captured bytes;
    // a zero length (TSO offload) means "the rest of the frame".
    let end = if total >= ihl {
        total.min(d.len())
    } else {
        d.len()
    };
    let body = d.get(ihl..end).unwrap_or(&[]);
    let l4 = if offset != 0 {
        L4::Fragment
    } else {
        transport(proto, body)
    };
    Some(Ip {
        src: IpAddr::V4(src),
        dst: IpAddr::V4(dst),
        proto,
        len: if total >= ihl { total } else { d.len() } as u32,
        fragmented: more || offset != 0,
        l4,
    })
}

fn ipv6(d: &[u8]) -> Option<Ip<'_>> {
    if d.first()? >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(be16(d, 4)?);
    let mut next = *d.get(6)?;
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(d.get(8..24)?).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(d.get(24..40)?).ok()?);
    let end = (40 + payload_len).min(d.len());
    let mut body = d.get(40..end).unwrap_or(&[]);
    let mut fragmented = false;
    let mut later_fragment = false;
    // Hop-by-hop, routing, fragment, destination options and AH, at most eight deep.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let len = (usize::from(*body.get(1)?) + 1) * 8;
                next = *body.first()?;
                body = body.get(len..)?;
            }
            44 => {
                let off = be16(body, 2)?;
                fragmented = true;
                later_fragment = off >> 3 != 0;
                next = *body.first()?;
                body = body.get(8..)?;
            }
            51 => {
                let len = (usize::from(*body.get(1)?) + 2) * 4;
                next = *body.first()?;
                body = body.get(len..)?;
            }
            _ => break,
        }
    }
    let l4 = if later_fragment {
        L4::Fragment
    } else {
        transport(next, body)
    };
    Some(Ip {
        src: IpAddr::V6(src),
        dst: IpAddr::V6(dst),
        proto: next,
        len: (40 + payload_len) as u32,
        fragmented,
        l4,
    })
}

fn transport(proto: u8, b: &[u8]) -> L4<'_> {
    let parsed = match proto {
        PROTO_TCP => tcp(b).map(L4::Tcp),
        PROTO_UDP => udp(b).map(L4::Udp),
        PROTO_ICMP | PROTO_ICMPV6 => (b.len() >= 2).then(|| L4::Icmp {
            ty: b[0],
            code: b[1],
        }),
        _ => None,
    };
    parsed.unwrap_or(L4::Other)
}

fn tcp(b: &[u8]) -> Option<Tcp<'_>> {
    let off = usize::from(b.get(12)? >> 4) * 4;
    if off < 20 {
        return None;
    }
    Some(Tcp {
        sport: be16(b, 0)?,
        dport: be16(b, 2)?,
        seq: be32(b, 4)?,
        ack: be32(b, 8)?,
        flags: *b.get(13)?,
        payload: b.get(off..).unwrap_or(&[]),
    })
}

fn udp(b: &[u8]) -> Option<Udp<'_>> {
    let len = usize::from(be16(b, 4)?);
    let end = if len >= 8 { len.min(b.len()) } else { b.len() };
    Some(Udp {
        sport: be16(b, 0)?,
        dport: be16(b, 2)?,
        payload: b.get(8..end).unwrap_or(&[]),
    })
}

impl Ip<'_> {
    /// Source and destination ports, when the transport has them.
    pub fn ports(&self) -> Option<(u16, u16)> {
        match self.l4 {
            L4::Tcp(t) => Some((t.sport, t.dport)),
            L4::Udp(u) => Some((u.sport, u.dport)),
            _ => None,
        }
    }
}

/// The transport's name as ECS `network.transport` spells it.
pub fn transport_name(proto: u8) -> String {
    match proto {
        PROTO_TCP => "tcp".into(),
        PROTO_UDP => "udp".into(),
        PROTO_ICMP => "icmp".into(),
        PROTO_ICMPV6 => "ipv6-icmp".into(),
        132 => "sctp".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        other => other.to_string(),
    }
}

/// The Community ID of the flow a frame belongs to, for indexing and extraction.
pub fn frame_community_id(linktype: u32, data: &[u8]) -> Option<String> {
    let f = decode(linktype, data)?;
    let L3::Ip(ip) = f.l3 else { return None };
    if matches!(ip.l4, L4::Fragment) {
        return None;
    }
    let (sp, dp) = ip.ports().unwrap_or((0, 0));
    Some(secops_core::community_id(ip.proto, ip.src, sp, ip.dst, dp))
}

#[cfg(test)]
pub(crate) mod build {
    //! Frame builders for tests: Ethernet, IPv4 and IPv6, TCP and UDP.
    use super::*;

    pub const MAC_A: Mac = [0x02, 0, 0, 0, 0, 0x0a];
    pub const MAC_B: Mac = [0x02, 0, 0, 0, 0, 0x0b];

    pub fn eth(src: Mac, dst: Mac, ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(14 + payload.len());
        v.extend_from_slice(&dst);
        v.extend_from_slice(&src);
        v.extend_from_slice(&ethertype.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut v = vec![0x45, 0];
        v.extend_from_slice(&total.to_be_bytes());
        v.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
        v.extend_from_slice(&src.octets());
        v.extend_from_slice(&dst.octets());
        v.extend_from_slice(payload);
        v
    }

    pub fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, next: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x60, 0, 0, 0];
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.push(next);
        v.push(64);
        v.extend_from_slice(&src.octets());
        v.extend_from_slice(&dst.octets());
        v.extend_from_slice(payload);
        v
    }

    pub fn tcp(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(20 + payload.len());
        v.extend_from_slice(&sport.to_be_bytes());
        v.extend_from_slice(&dport.to_be_bytes());
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&ack.to_be_bytes());
        v.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        v.extend_from_slice(payload);
        v
    }

    pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + payload.len());
        v.extend_from_slice(&sport.to_be_bytes());
        v.extend_from_slice(&dport.to_be_bytes());
        v.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(payload);
        v
    }

    /// An Ethernet IPv4 TCP frame from `a` to `b`.
    pub fn tcp4(
        a: (&str, u16),
        b: (&str, u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip = ipv4(
            a.0.parse().unwrap(),
            b.0.parse().unwrap(),
            PROTO_TCP,
            &tcp(a.1, b.1, seq, ack, flags, payload),
        );
        eth(MAC_A, MAC_B, 0x0800, &ip)
    }

    /// An Ethernet IPv4 UDP frame from `a` to `b`.
    pub fn udp4(a: (&str, u16), b: (&str, u16), payload: &[u8]) -> Vec<u8> {
        let ip = ipv4(
            a.0.parse().unwrap(),
            b.0.parse().unwrap(),
            PROTO_UDP,
            &udp(a.1, b.1, payload),
        );
        eth(MAC_A, MAC_B, 0x0800, &ip)
    }
}

#[cfg(test)]
mod tests {
    use super::build::{self, MAC_A, MAC_B, eth, tcp4, udp4};
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn decodes_ethernet_ipv4_tcp() {
        let f = tcp4(("10.0.0.5", 40000), ("1.2.3.4", 443), 7, 0, TCP_SYN, b"");
        let fr = decode(LINKTYPE_ETHERNET, &f).unwrap();
        assert_eq!(fr.src_mac, Some(MAC_A));
        let L3::Ip(ip) = fr.l3 else { panic!() };
        assert_eq!(ip.src, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert_eq!(ip.len, 40);
        let L4::Tcp(t) = ip.l4 else { panic!() };
        assert_eq!((t.sport, t.dport, t.seq, t.flags), (40000, 443, 7, TCP_SYN));
    }

    #[test]
    fn decodes_vlan_tags() {
        let ip = build::ipv4(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            PROTO_UDP,
            &build::udp(1, 2, b"x"),
        );
        let mut tagged = vec![0x00, 0x2a, 0x08, 0x00];
        tagged.splice(0..0, [0x00u8, 0x07, 0x81, 0x00]);
        tagged.extend_from_slice(&ip);
        let f = eth(MAC_A, MAC_B, 0x88a8, &tagged);
        let fr = decode(LINKTYPE_ETHERNET, &f).unwrap();
        assert_eq!(fr.vlan, Some(7));
        let L3::Ip(ip) = fr.l3 else { panic!() };
        assert!(matches!(ip.l4, L4::Udp(u) if u.payload == b"x"));
    }

    #[test]
    fn decodes_ipv6_with_extension_headers_and_fragments() {
        let u = build::udp(5353, 53, b"q");
        // Hop-by-hop (8 bytes) then a first fragment header, then UDP.
        let mut ext = vec![44, 0, 0, 0, 0, 0, 0, 0];
        ext.extend_from_slice(&[PROTO_UDP, 0, 0, 1, 0, 0, 0, 9]);
        ext.extend_from_slice(&u);
        let p = build::ipv6(
            "fe80::1".parse().unwrap(),
            "ff02::fb".parse().unwrap(),
            0,
            &ext,
        );
        let L3::Ip(ip) = decode(LINKTYPE_RAW, &p).unwrap().l3 else {
            panic!()
        };
        assert!(ip.fragmented);
        assert_eq!(ip.proto, PROTO_UDP);
        assert_eq!(ip.ports(), Some((5353, 53)));
        // A later fragment has no transport header.
        let mut later = vec![PROTO_UDP, 0, 0, 0x10, 0, 0, 0, 9];
        later.extend_from_slice(b"rest");
        let p = build::ipv6("::1".parse().unwrap(), "::2".parse().unwrap(), 44, &later);
        let L3::Ip(ip) = decode(LINKTYPE_IPV6, &p).unwrap().l3 else {
            panic!()
        };
        assert_eq!(ip.l4, L4::Fragment);
    }

    #[test]
    fn decodes_arp_and_ipv4_fragments() {
        let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
        a.extend_from_slice(&MAC_A);
        a.extend_from_slice(&[10, 0, 0, 9]);
        a.extend_from_slice(&MAC_B);
        a.extend_from_slice(&[10, 0, 0, 1]);
        let frame = eth(MAC_A, MAC_B, 0x0806, &a);
        let fr = decode(LINKTYPE_ETHERNET, &frame).unwrap();
        let L3::Arp(arp) = fr.l3 else { panic!() };
        assert_eq!(arp.sender_ip, Ipv4Addr::new(10, 0, 0, 9));
        assert_eq!(arp.op, 2);

        let mut p = build::ipv4(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            PROTO_UDP,
            b"later bytes",
        );
        p[6] = 0x00;
        p[7] = 0x10; // offset 16 * 8 bytes
        let L3::Ip(ip) = decode(LINKTYPE_RAW, &p).unwrap().l3 else {
            panic!()
        };
        assert!(ip.fragmented);
        assert_eq!(ip.l4, L4::Fragment);
    }

    #[test]
    fn community_id_of_a_frame_matches_the_flow() {
        let f = udp4(("192.168.1.52", 54585), ("8.8.8.8", 53), b"");
        assert_eq!(
            frame_community_id(LINKTYPE_ETHERNET, &f).unwrap(),
            "1:d/FP5EW3wiY1vCndhwleRRKHowQ="
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]
        #[test]
        fn never_panics_on_random_bytes(lt in prop::sample::select(vec![0u32, 1, 101, 113, 228, 229, 276]), data in prop::collection::vec(any::<u8>(), 0..200)) {
            let _ = decode(lt, &data);
            let _ = frame_community_id(lt, &data);
        }

        #[test]
        fn never_panics_on_mutated_frames(cut in 0usize..80, flip in 0usize..80, byte in any::<u8>()) {
            let mut f = tcp4(("10.0.0.5", 1), ("10.0.0.6", 2), 1, 1, TCP_ACK, b"payload bytes here");
            if flip < f.len() { f[flip] = byte; }
            f.truncate(cut.min(f.len()));
            let _ = decode(LINKTYPE_ETHERNET, &f);
        }
    }
}
