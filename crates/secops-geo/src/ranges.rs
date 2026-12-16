//! Which addresses are internal: never looked up, marked `.geo.network = "internal"`.

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Private, loopback, link-local, CGNAT, multicast, documentation and the
/// other special-purpose ranges, plus the operator's own networks.
#[derive(Debug, Clone)]
pub struct Ranges {
    documentation_internal: bool,
    extra: Vec<IpNet>,
}

impl Default for Ranges {
    fn default() -> Self {
        Ranges::new(true, Vec::new())
    }
}

impl Ranges {
    /// `documentation_internal` false treats the documentation ranges as
    /// public, which only test fixtures want.
    pub fn new(documentation_internal: bool, extra: Vec<IpNet>) -> Ranges {
        Ranges {
            documentation_internal,
            extra,
        }
    }

    /// The address with an IPv4-mapped IPv6 address turned back into IPv4.
    pub fn canonical(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        }
    }

    pub fn is_internal(&self, ip: IpAddr) -> bool {
        let ip = Ranges::canonical(ip);
        if self.extra.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => self.v4_internal(v4),
            IpAddr::V6(v6) => self.v6_internal(v6),
        }
    }

    fn v4_internal(&self, ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_unspecified()
            || o[0] == 0
            // CGNAT 100.64.0.0/10, IETF 192.0.0.0/24, benchmarking 198.18.0.0/15, reserved 240/4.
            || (o[0] == 100 && (o[1] & 0xc0) == 64)
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 198 && (o[1] & 0xfe) == 18)
            || o[0] >= 240
            || (self.documentation_internal && ip.is_documentation())
    }

    fn v6_internal(&self, ip: Ipv6Addr) -> bool {
        let s = ip.segments();
        ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_unique_local()
            || ip.is_unicast_link_local()
            // Local-use NAT64 64:ff9b:1::/48 and discard-only 100::/64.
            || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
            || (s[0] == 0x100 && s[1..4] == [0, 0, 0])
            // Documentation 2001:db8::/32 and 3fff::/20.
            || (self.documentation_internal
                && ((s[0] == 0x2001 && s[1] == 0xdb8) || (s[0] == 0x3fff && s[1] & 0xf000 == 0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn internal(s: &str) -> bool {
        Ranges::default().is_internal(s.parse().unwrap())
    }

    #[test]
    fn special_ranges_are_internal_and_public_ones_are_not() {
        for s in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.251",
            "255.255.255.255",
            "0.0.0.0",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.9",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(internal(s), "{s} should be internal");
        }
        for s in [
            "8.8.8.8",
            "100.128.0.1",
            "1.1.1.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(!internal(s), "{s} should be public");
        }
    }

    #[test]
    fn documentation_ranges_can_be_public_for_fixtures_and_home_nets_are_internal() {
        let r = Ranges::new(false, vec!["81.2.69.0/24".parse().unwrap()]);
        assert!(!r.is_internal("192.0.2.1".parse().unwrap()));
        assert!(!r.is_internal("2001:db8::1".parse().unwrap()));
        assert!(r.is_internal("81.2.69.160".parse().unwrap()));
        assert!(r.is_internal("10.0.0.1".parse().unwrap()));
    }
}
