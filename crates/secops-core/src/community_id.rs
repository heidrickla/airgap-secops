//! Community ID flow hashing (version 1), the identifier Zeek, Suricata and
//! Corelight use to name one connection the same way everywhere. The endpoint
//! agent and the network sensor both stamp it on connection events as
//! `network.community_id`, so a process's connection and the sensor's view of
//! it join on one value.
//!
//! Spec: <https://github.com/corelight/community-id-spec>. Protocols with
//! ports (TCP, UDP, SCTP) hash the ports; any other protocol hashes the
//! addresses only. ICMP type and code mapping is not implemented, so ICMP
//! values do not match other tools.

use base64::Engine as _;
use sha1::{Digest, Sha1};
use std::net::IpAddr;

/// IANA protocol numbers that carry ports.
const TCP: u8 = 6;
const UDP: u8 = 17;
const SCTP: u8 = 132;

fn addr_bytes(a: &IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

/// The `1:<base64>` Community ID of a flow, with seed 0.
pub fn community_id(proto: u8, src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16) -> String {
    community_id_seeded(0, proto, src, src_port, dst, dst_port)
}

/// The Community ID with an explicit seed.
pub fn community_id_seeded(
    seed: u16,
    proto: u8,
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
) -> String {
    let (mut a, mut ap, mut b, mut bp) = (addr_bytes(&src), src_port, addr_bytes(&dst), dst_port);
    // Order the endpoints so both directions hash the same.
    if (a.clone(), ap) > (b.clone(), bp) {
        std::mem::swap(&mut a, &mut b);
        std::mem::swap(&mut ap, &mut bp);
    }
    let mut h = Sha1::new();
    h.update(seed.to_be_bytes());
    h.update(&a);
    h.update(&b);
    h.update([proto, 0]);
    if matches!(proto, TCP | UDP | SCTP) {
        h.update(ap.to_be_bytes());
        h.update(bp.to_be_bytes());
    }
    format!(
        "1:{}",
        base64::engine::general_purpose::STANDARD.encode(h.finalize())
    )
}

/// The protocol number for a transport name (`tcp`, `udp`, `sctp`, `icmp`).
pub fn proto_number(name: &str) -> Option<u8> {
    match name.to_ascii_lowercase().as_str() {
        "tcp" => Some(TCP),
        "udp" => Some(UDP),
        "sctp" => Some(SCTP),
        "icmp" => Some(1),
        "icmp6" | "ipv6-icmp" => Some(58),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn matches_the_spec_tcp_example() {
        let id = community_id(TCP, ip("128.232.110.120"), 34855, ip("66.35.250.204"), 80);
        assert_eq!(id, "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
    }

    #[test]
    fn is_the_same_in_both_directions() {
        let a = community_id(UDP, ip("192.168.1.52"), 54585, ip("8.8.8.8"), 53);
        let b = community_id(UDP, ip("8.8.8.8"), 53, ip("192.168.1.52"), 54585);
        assert_eq!(a, b);
        assert_eq!(a, "1:d/FP5EW3wiY1vCndhwleRRKHowQ=");
    }

    #[test]
    fn names_map_to_numbers() {
        assert_eq!(proto_number("TCP"), Some(6));
        assert_eq!(proto_number("gre"), None);
    }
}
