//! Blackholing outside addresses at the UniFi gateway.
//!
//! One secops-managed address list per IP family (UniFi's traffic matching
//! lists `airgap-secops-blackhole-ipv4` and `-ipv6`) and a fixed set of drop
//! policies that reference it: from every internal zone to the list, and from
//! the list into the internal zones and the gateway. A block or unblock only
//! changes the list's members, so a hundred blackholes still cost the same
//! policies. The list always holds one documentation address (RFC 5737,
//! RFC 3849), because UniFi refuses an empty list and that address is never
//! routed.
//!
//! [`Guard`] holds what may never be blackholed: private, loopback,
//! link-local, CGNAT and multicast ranges (internal clients have
//! `block_client`), Cloudflare's published ranges unless allowed, and the
//! resolvers, NTP servers, upstreams and WAN addresses the server is given.

use crate::settings::parse_net;
use ipnet::IpNet;
use serde::Serialize;
use std::net::IpAddr;

/// The traffic matching lists' and policies' name prefix.
pub const NAME: &str = "airgap-secops-blackhole";
/// Never routed (RFC 5737 TEST-NET-1); keeps the IPv4 list from being empty.
pub const PLACEHOLDER_V4: &str = "192.0.2.1/32";
/// Never routed (RFC 3849 documentation prefix); keeps the IPv6 list non-empty.
pub const PLACEHOLDER_V6: &str = "2001:db8::1/128";
/// IPv4 prefixes shorter than this need the explicit `wide` flag.
pub const WIDE_V4: u8 = 24;
/// IPv6 prefixes shorter than this need the explicit `wide` flag.
pub const WIDE_V6: u8 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(net: &IpNet) -> Family {
        match net {
            IpNet::V4(_) => Family::V4,
            IpNet::V6(_) => Family::V6,
        }
    }

    /// `ipv4` or `ipv6`, as in the list names.
    pub fn tag(&self) -> &'static str {
        match self {
            Family::V4 => "ipv4",
            Family::V6 => "ipv6",
        }
    }

    pub fn list_name(&self) -> String {
        format!("{NAME}-{}", self.tag())
    }

    pub fn placeholder(&self) -> &'static str {
        match self {
            Family::V4 => PLACEHOLDER_V4,
            Family::V6 => PLACEHOLDER_V6,
        }
    }
}

/// What a blackhole request names: addresses, or a domain to resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    Net(IpNet),
    Domain(String),
}

/// A host name: letters, digits and dashes in dot-separated labels, with a dot.
pub fn valid_domain(s: &str) -> bool {
    let s = s.trim().trim_end_matches('.');
    s.len() <= 253
        && s.contains('.')
        && s.parse::<IpAddr>().is_err()
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/48` or `bad.example`. A
/// network is kept in its canonical form (host bits cleared).
pub fn parse_spec(s: &str) -> Result<Spec, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("name the address, network (CIDR) or domain to blackhole".into());
    }
    if let Some(n) = parse_net(t) {
        return Ok(Spec::Net(n.trunc()));
    }
    if valid_domain(t) {
        return Ok(Spec::Domain(t.trim_end_matches('.').to_ascii_lowercase()));
    }
    Err(format!(
        "{t:?} is not an IP address, a network in CIDR form or a domain"
    ))
}

/// Whether a prefix is wider than /24 (IPv4) or /48 (IPv6).
pub fn is_wide(net: &IpNet) -> bool {
    match net {
        IpNet::V4(n) => n.prefix_len() < WIDE_V4,
        IpNet::V6(n) => n.prefix_len() < WIDE_V6,
    }
}

/// A host address without its `/32` or `/128`, else the CIDR.
pub fn show(net: &IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

/// Two networks share an address exactly when one contains the other.
pub fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Ranges that are never outside addresses. Internal clients are contained
/// with `block_client`, not blackholed.
const RESERVED: &[(&str, &str)] = &[
    ("0.0.0.0/8", "the \"this network\" range"),
    (
        "10.0.0.0/8",
        "a private (RFC 1918) range; contain internal clients with block_client",
    ),
    (
        "172.16.0.0/12",
        "a private (RFC 1918) range; contain internal clients with block_client",
    ),
    (
        "192.168.0.0/16",
        "a private (RFC 1918) range; contain internal clients with block_client",
    ),
    ("100.64.0.0/10", "the carrier-grade NAT range (RFC 6598)"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("224.0.0.0/4", "multicast"),
    ("255.255.255.255/32", "the broadcast address"),
    ("::/128", "the unspecified address"),
    ("::1/128", "loopback"),
    ("::ffff:0:0/96", "IPv4-mapped addresses"),
    (
        "fc00::/7",
        "a unique local (private) IPv6 range; contain internal clients with block_client",
    ),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
];

/// Cloudflare's published ranges (cloudflare.com/ips-v4 and ips-v6 as of
/// 2026-12), plus its public resolvers 1.1.1.0/24 and 1.0.0.0/24. The
/// estate's tunnels and public DNS run through them.
pub const CLOUDFLARE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "1.1.1.0/24",
    "1.0.0.0/24",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// One range that is never blackholed, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GuardEntry {
    pub net: String,
    pub reason: String,
}

/// What may never be blackholed.
#[derive(Debug, Clone, Default)]
pub struct Guard {
    entries: Vec<(IpNet, String)>,
}

impl Guard {
    /// The fixed ranges, plus Cloudflare's unless `allow_cloudflare`.
    pub fn new(allow_cloudflare: bool) -> Guard {
        let mut g = Guard::default();
        for (n, why) in RESERVED {
            g.add_net(n.parse().expect("reserved ranges parse"), why);
        }
        if !allow_cloudflare {
            for n in CLOUDFLARE {
                g.add_net(
                    n.parse().expect("Cloudflare ranges parse"),
                    "a Cloudflare range, which the estate's tunnels and DNS run through (unifi.allow_cloudflare)",
                );
            }
        }
        g
    }

    pub fn add_net(&mut self, net: IpNet, why: &str) {
        self.entries.push((net, why.to_owned()));
    }

    /// Adds an address or CIDR; a host name is resolved now with `resolve`.
    /// Names that do not resolve are skipped: they cannot be targeted either.
    pub fn add(&mut self, what: &str, why: &str, resolve: &dyn Fn(&str) -> Vec<IpAddr>) {
        if let Some(n) = parse_net(what) {
            self.add_net(n, why);
        } else {
            for ip in resolve(what.trim()) {
                self.add_net(IpNet::from(ip), &format!("{why} ({})", what.trim()));
            }
        }
    }

    /// Why a network may not be blackholed, or none.
    pub fn check(&self, net: &IpNet) -> Option<String> {
        self.entries
            .iter()
            .find(|(n, _)| overlaps(n, net))
            .map(|(n, why)| {
                if n == net || n.contains(net) {
                    format!("{} cannot be blackholed: it is {why}", show(net))
                } else {
                    format!(
                        "{} cannot be blackholed: it contains {} ({why})",
                        show(net),
                        show(n)
                    )
                }
            })
    }

    /// The entries that came from configuration and the server, for the UI.
    pub fn configured(&self) -> Vec<GuardEntry> {
        let fixed = RESERVED.len();
        self.entries
            .iter()
            .skip(fixed)
            .filter(|(_, why)| !why.starts_with("a Cloudflare range"))
            .map(|(n, why)| GuardEntry {
                net: show(n),
                reason: why.clone(),
            })
            .collect()
    }
}

/// One traffic matching list item: `IP_ADDRESS` for a host, else `SUBNET`.
pub fn list_item(net: &IpNet) -> serde_json::Value {
    if net.prefix_len() == net.max_prefix_len() {
        serde_json::json!({"type": "IP_ADDRESS", "value": net.addr().to_string()})
    } else {
        serde_json::json!({"type": "SUBNET", "value": net.to_string()})
    }
}

/// The nameservers in /etc/resolv.conf.
pub fn system_resolvers(resolv_conf: &str) -> Vec<String> {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|v| v.trim().split('%').next().unwrap_or("").to_owned())
        .filter(|v| v.parse::<IpAddr>().is_ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        parse_net(s).unwrap()
    }

    #[test]
    fn targets_parse_as_addresses_networks_or_domains() {
        assert_eq!(
            parse_spec("203.0.113.7"),
            Ok(Spec::Net(net("203.0.113.7/32")))
        );
        assert_eq!(
            parse_spec(" 203.0.113.9/24 "),
            Ok(Spec::Net(net("203.0.113.0/24")))
        );
        assert_eq!(
            parse_spec("2001:db8:5::1"),
            Ok(Spec::Net(net("2001:db8:5::1/128")))
        );
        assert_eq!(
            parse_spec("Bad.Example."),
            Ok(Spec::Domain("bad.example".into()))
        );
        assert!(parse_spec("").is_err());
        assert!(parse_spec("not a host").is_err());
        assert!(parse_spec("localhost").is_err(), "a name needs a dot");
        assert!(is_wide(&net("203.0.112.0/23")) && !is_wide(&net("203.0.113.0/24")));
        assert!(is_wide(&net("2001:db8::/47")) && !is_wide(&net("2001:db8::/48")));
        assert_eq!(show(&net("203.0.113.7/32")), "203.0.113.7");
        assert_eq!(list_item(&net("203.0.113.0/24"))["type"], "SUBNET");
        assert_eq!(list_item(&net("203.0.113.7/32"))["value"], "203.0.113.7");
    }

    #[test]
    fn reserved_cloudflare_and_configured_ranges_are_refused() {
        let mut g = Guard::new(false);
        g.add("9.9.9.9", "a configured DNS resolver", &|_| vec![]);
        g.add("feeds.example", "an intel feed host", &|_| {
            vec!["198.51.100.20".parse().unwrap()]
        });
        let why = |s: &str| g.check(&net(s));
        assert!(why("10.1.2.3").unwrap().contains("RFC 1918"));
        assert!(why("172.20.0.0/16").unwrap().contains("RFC 1918"));
        assert!(why("100.64.1.1").unwrap().contains("carrier-grade NAT"));
        assert!(why("169.254.1.1").unwrap().contains("link-local"));
        assert!(why("224.0.0.251").unwrap().contains("multicast"));
        assert!(why("127.0.0.1").unwrap().contains("loopback"));
        assert!(why("fe80::1").unwrap().contains("link-local"));
        assert!(why("fd00::1").unwrap().contains("unique local"));
        assert!(why("104.16.1.1").unwrap().contains("Cloudflare"));
        assert!(why("2606:4700::1111").unwrap().contains("Cloudflare"));
        assert!(why("9.9.9.9").unwrap().contains("DNS resolver"));
        assert!(why("198.51.100.20").unwrap().contains("feeds.example"));
        // A wide range that contains a protected one is refused too.
        assert!(why("9.0.0.0/8").unwrap().contains("contains 9.9.9.9"));
        assert!(why("0.0.0.0/0").is_some());
        assert_eq!(why("203.0.113.7"), None);
        assert_eq!(why("2001:db8:5::1"), None);
        assert_eq!(Guard::new(true).check(&net("104.16.1.1")), None);
        assert_eq!(g.configured().len(), 2);
    }

    #[test]
    fn resolv_conf_nameservers_are_read() {
        let r = "# comment\nnameserver 10.0.10.1\nnameserver fe80::1%eth0\nsearch lan\nnameserver bogus\n";
        assert_eq!(system_resolvers(r), vec!["10.0.10.1", "fe80::1"]);
        assert!(
            valid_domain("time.nist.gov")
                && !valid_domain("-a.example")
                && !valid_domain("1.2.3.4")
        );
    }
}
