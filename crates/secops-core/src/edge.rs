//! Noise filtering at the edge and the events no filter may remove.
//!
//! An [`EdgeFilter`] travels to agents in their policy (`edge_filter`) and to
//! standalone sensors in their config file (`[sensor.filter]`): event kinds to
//! skip, hosts, networks and ports to ignore, and for sensors a capture filter
//! in the pcap-filter style (`not arp and not udp port 5353`). The capture
//! filter names the packets to keep, as tcpdump's does.
//!
//! [`is_security_event`] is the one definition of what is security-relevant:
//! alerts, the audit trail, deception and canary hits, agent and sensor health,
//! detections and intel matches. Edge filters skip none of them and the
//! server's ingest filters never drop, sample, aggregate or strip them.

use crate::Event;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

/// Kinds that carry security signal and are never filtered.
pub const PROTECTED_KINDS: &[&str] = &[
    "alert",
    "audit",
    "airgap-secops",
    "edr.agent",
    "edr.detection",
    "edr.response",
    "ndr.notice",
    "ndr.sensor",
    "suricata.alert",
];

/// Kind prefixes that are never filtered (deception and canary records).
pub const PROTECTED_KIND_PREFIXES: &[&str] = &["deception", "canary", "honeytoken"];

/// Tags (or tag prefixes ending in `:`) that mark an event as security-relevant.
pub const PROTECTED_TAGS: &[&str] = &["alert", "audit", "deception", "canary", "honeytoken"];
pub const PROTECTED_TAG_PREFIXES: &[&str] = &["ioc:", "deception:", "canary:"];

/// The prefix of the agent heartbeat's collector counters that count events
/// its edge filter left out (`filter:ndr.arp`).
pub const AGENT_COUNTER_PREFIX: &str = "filter:";

pub fn is_protected_kind(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    PROTECTED_KINDS.contains(&k.as_str())
        || PROTECTED_KIND_PREFIXES.iter().any(|p| k.starts_with(p))
}

pub fn is_protected_tag(tag: &str) -> bool {
    let t = tag.to_ascii_lowercase();
    PROTECTED_TAGS.contains(&t.as_str()) || PROTECTED_TAG_PREFIXES.iter().any(|p| t.starts_with(p))
}

/// True for events no filter may drop, sample, aggregate or strip.
pub fn is_security_event(e: &Event) -> bool {
    is_protected_kind(&e.kind)
        || e.source == "airgap-secops"
        || e.tags.iter().any(|t| is_protected_tag(t))
        || e.fields.contains_key("threat.indicator.value")
}

/// An address or a network in CIDR form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// `10.0.0.0/8`, `fd00::/8`, or a bare address (a host network).
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .parse()
            .map_err(|_| format!("{s:?} is not an address or CIDR network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= max)
                .ok_or_else(|| format!("{s:?} has a bad prefix length"))?,
            None => max,
        };
        Ok(Cidr { addr, prefix })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let shift = 32 - u32::from(self.prefix);
                let mask = if shift >= 32 { 0 } else { u32::MAX << shift };
                u32::from(n) & mask == u32::from(*a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let shift = 128 - u32::from(self.prefix);
                let mask = if shift >= 128 { 0 } else { u128::MAX << shift };
                u128::from(n) & mask == u128::from(*a) & mask
            }
            (IpAddr::V4(_), IpAddr::V6(a)) => a
                .to_ipv4_mapped()
                .is_some_and(|v4| self.contains(&IpAddr::V4(v4))),
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// What an agent or sensor leaves out before sending. Every list is empty by
/// default, so an empty filter changes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EdgeFilter {
    /// Event kinds not sent: `ndr.arp`, or a prefix ending in `*` (`zeek.*`).
    pub skip_kinds: Vec<String>,
    /// Hosts whose events are not sent (the event's `host`, case-insensitive).
    pub ignore_hosts: Vec<String>,
    /// Addresses or CIDR networks; an event whose source or destination is
    /// inside one is not sent.
    pub ignore_nets: Vec<String>,
    /// Ports; an event whose `source.port` or `destination.port` is one is not sent.
    pub ignore_ports: Vec<u16>,
    /// Sensors only: the packets to capture, in pcap-filter syntax. Empty keeps all.
    pub capture_filter: String,
}

impl EdgeFilter {
    pub fn is_empty(&self) -> bool {
        self == &EdgeFilter::default()
    }

    /// Checks every list and the capture filter's grammar.
    pub fn validate(&self) -> Result<(), String> {
        self.compile().map(|_| ())
    }

    pub fn compile(&self) -> Result<CompiledEdge, String> {
        let mut kinds = Vec::new();
        for k in &self.skip_kinds {
            let k = k.trim().to_ascii_lowercase();
            if k.is_empty() || k == "*" {
                return Err("skip_kinds holds event kinds such as ndr.arp".into());
            }
            if !k
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '*'))
            {
                return Err(format!("{k:?} is not an event kind"));
            }
            let prefix = k.strip_suffix('*');
            let covers_protected = match prefix {
                Some(p) => {
                    PROTECTED_KINDS.iter().any(|x| x.starts_with(p))
                        || PROTECTED_KIND_PREFIXES
                            .iter()
                            .any(|x| x.starts_with(p) || p.starts_with(x))
                }
                None => is_protected_kind(&k),
            };
            if covers_protected {
                return Err(format!(
                    "{k} covers security-relevant events (alerts, audit, deception, agent health, detections), which are never filtered"
                ));
            }
            kinds.push(match prefix {
                Some(p) => KindPat::Prefix(p.to_owned()),
                None => KindPat::Exact(k),
            });
        }
        let nets = self
            .ignore_nets
            .iter()
            .map(|n| Cidr::parse(n))
            .collect::<Result<Vec<_>, _>>()?;
        let capture = if self.capture_filter.trim().is_empty() {
            None
        } else {
            Some(parse_capture_filter(&self.capture_filter).map_err(|e| e.to_string())?)
        };
        Ok(CompiledEdge {
            kinds,
            hosts: self
                .ignore_hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
            nets,
            ports: self.ignore_ports.iter().copied().collect(),
            capture,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KindPat {
    Exact(String),
    Prefix(String),
}

/// An [`EdgeFilter`] ready to apply.
#[derive(Debug, Clone, Default)]
pub struct CompiledEdge {
    kinds: Vec<KindPat>,
    hosts: HashSet<String>,
    nets: Vec<Cidr>,
    ports: HashSet<u16>,
    capture: Option<CaptureFilter>,
}

impl CompiledEdge {
    /// True when the event should not be sent. Security-relevant events are
    /// always sent.
    pub fn skips(&self, e: &Event) -> bool {
        if is_security_event(e) {
            return false;
        }
        let kind = e.kind.to_ascii_lowercase();
        if self.kinds.iter().any(|p| match p {
            KindPat::Exact(k) => *k == kind,
            KindPat::Prefix(p) => kind.starts_with(p.as_str()),
        }) {
            return true;
        }
        if !self.hosts.is_empty() && self.hosts.contains(&e.host.to_ascii_lowercase()) {
            return true;
        }
        if !self.nets.is_empty() {
            for ip in [&e.src_ip, &e.dst_ip].into_iter().flatten() {
                if let Ok(a) = ip.parse::<IpAddr>()
                    && self.nets.iter().any(|n| n.contains(&a))
                {
                    return true;
                }
            }
        }
        if !self.ports.is_empty() {
            for k in ["source.port", "destination.port"] {
                if let Some(p) = e.fields.get(k).and_then(|p| p.parse::<u16>().ok())
                    && self.ports.contains(&p)
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn capture(&self) -> Option<&CaptureFilter> {
        self.capture.as_ref()
    }
}

// --- capture filter ----------------------------------------------------------

/// A syntax error in a capture filter, at a byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureError {
    pub at: usize,
    pub message: String,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "capture filter error at {}: {}", self.at, self.message)
    }
}

impl std::error::Error for CaptureError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Either end (`host`, `src or dst host`).
    Any,
    /// Both ends (`src and dst host`).
    Both,
    Src,
    Dst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Ip,
    Ip6,
    Arp,
    Tcp,
    Udp,
    Icmp,
    Icmp6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prim {
    Host(Dir, IpAddr),
    Net(Dir, Cidr),
    /// `[tcp|udp] [src|dst] port N` or `portrange A-B`.
    Port(Dir, Option<Proto>, u16, u16),
    Proto(Proto),
    EtherHost(Dir, [u8; 6]),
    EtherBroadcast,
    EtherMulticast,
    /// `vlan` or `vlan N`.
    Vlan(Option<u16>),
    /// `greater N`: frame length at least N.
    Greater(u32),
    /// `less N`: frame length at most N.
    Less(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureExpr {
    And(Box<CaptureExpr>, Box<CaptureExpr>),
    Or(Box<CaptureExpr>, Box<CaptureExpr>),
    Not(Box<CaptureExpr>),
    Prim(Prim),
}

/// A parsed capture filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureFilter {
    pub text: String,
    pub expr: CaptureExpr,
}

/// The packet facts a capture filter reads. The sensor fills it from its
/// decoder, so this crate needs no packet parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PacketView {
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub vlan: Option<u16>,
    /// IPv4, IPv6, ARP, or none of them.
    pub l3: Option<Proto>,
    /// For ARP, the sender and target protocol addresses.
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    /// Transport protocol number.
    pub proto: Option<u8>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// Frame length on the wire.
    pub len: u32,
}

impl CaptureFilter {
    pub fn matches(&self, p: &PacketView) -> bool {
        eval(&self.expr, p)
    }
}

fn dir_match<T: PartialEq>(
    dir: Dir,
    src: Option<T>,
    dst: Option<T>,
    f: impl Fn(&T) -> bool,
) -> bool {
    let s = src.as_ref().is_some_and(&f);
    let d = dst.as_ref().is_some_and(&f);
    match dir {
        Dir::Any => s || d,
        Dir::Both => s && d,
        Dir::Src => s,
        Dir::Dst => d,
    }
}

fn eval(e: &CaptureExpr, p: &PacketView) -> bool {
    match e {
        CaptureExpr::And(a, b) => eval(a, p) && eval(b, p),
        CaptureExpr::Or(a, b) => eval(a, p) || eval(b, p),
        CaptureExpr::Not(a) => !eval(a, p),
        CaptureExpr::Prim(prim) => match prim {
            Prim::Host(d, a) => dir_match(*d, p.src_ip, p.dst_ip, |x| x == a),
            Prim::Net(d, n) => dir_match(*d, p.src_ip, p.dst_ip, |x| n.contains(x)),
            Prim::Port(d, proto, lo, hi) => {
                let ok = matches!(
                    (proto, p.proto),
                    (Some(Proto::Tcp), Some(6))
                        | (Some(Proto::Udp), Some(17))
                        | (None, Some(6 | 17))
                );
                ok && dir_match(*d, p.sport, p.dport, |x| (*lo..=*hi).contains(x))
            }
            Prim::Proto(pr) => match pr {
                Proto::Ip | Proto::Ip6 | Proto::Arp => p.l3 == Some(*pr),
                Proto::Tcp => p.proto == Some(6),
                Proto::Udp => p.proto == Some(17),
                Proto::Icmp => p.proto == Some(1),
                Proto::Icmp6 => p.proto == Some(58),
            },
            Prim::EtherHost(d, m) => dir_match(*d, p.src_mac, p.dst_mac, |x| x == m),
            Prim::EtherBroadcast => p.dst_mac == Some([0xff; 6]),
            Prim::EtherMulticast => p.dst_mac.is_some_and(|m| m[0] & 1 == 1),
            Prim::Vlan(id) => match id {
                Some(v) => p.vlan == Some(*v),
                None => p.vlan.is_some(),
            },
            Prim::Greater(n) => p.len >= *n,
            Prim::Less(n) => p.len <= *n,
        },
    }
}

const MAX_FILTER_LEN: usize = 4096;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Not,
    And,
    Or,
    Word(String),
}

fn lex(s: &str) -> Result<Vec<(usize, Tok)>, CaptureError> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'(' => {
                out.push((i, Tok::LParen));
                i += 1;
            }
            b')' => {
                out.push((i, Tok::RParen));
                i += 1;
            }
            b'!' => {
                out.push((i, Tok::Not));
                i += 1;
            }
            b'&' if b.get(i + 1) == Some(&b'&') => {
                out.push((i, Tok::And));
                i += 2;
            }
            b'|' if b.get(i + 1) == Some(&b'|') => {
                out.push((i, Tok::Or));
                i += 2;
            }
            c if c.is_ascii_alphanumeric() || matches!(c, b'.' | b':' | b'/' | b'-' | b'_') => {
                let start = i;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric()
                        || matches!(b[i], b'.' | b':' | b'/' | b'-' | b'_'))
                {
                    i += 1;
                }
                let w = s[start..i].to_ascii_lowercase();
                out.push((
                    start,
                    match w.as_str() {
                        "and" => Tok::And,
                        "or" => Tok::Or,
                        "not" => Tok::Not,
                        _ => Tok::Word(w),
                    },
                ));
            }
            _ => {
                return Err(CaptureError {
                    at: i,
                    message: format!(
                        "unexpected character {:?}",
                        s[i..].chars().next().unwrap_or('?')
                    ),
                });
            }
        }
    }
    Ok(out)
}

/// Parses a capture filter in the pcap-filter style. Supported: `host`, `net`
/// (CIDR), `port`, `portrange`, each with `src`, `dst`, `src or dst`, `src and
/// dst`; protocol words `ip`, `ip6`, `arp`, `tcp`, `udp`, `icmp`, `icmp6`
/// (also before `port`); `ether host|src|dst <mac>`, `ether broadcast`,
/// `ether multicast`, `broadcast`, `multicast`; `vlan [id]`; `greater N`,
/// `less N`; `and`/`&&`, `or`/`||`, `not`/`!` and parentheses. A bare value
/// after `and`/`or` repeats the previous qualifiers (`port 22 or 80`). Port
/// names are not resolved; give numbers.
pub fn parse_capture_filter(s: &str) -> Result<CaptureFilter, CaptureError> {
    if s.len() > MAX_FILTER_LEN {
        return Err(CaptureError {
            at: MAX_FILTER_LEN,
            message: format!("longer than {MAX_FILTER_LEN} characters"),
        });
    }
    let toks = lex(s)?;
    if toks.is_empty() {
        return Err(CaptureError {
            at: 0,
            message: "the filter is empty".into(),
        });
    }
    let mut p = CParser {
        toks,
        pos: 0,
        end: s.len(),
        last: None,
        depth: 0,
    };
    let expr = p.or()?;
    if let Some((at, t)) = p.toks.get(p.pos) {
        return Err(CaptureError {
            at: *at,
            message: format!("unexpected {}", describe(t)),
        });
    }
    Ok(CaptureFilter {
        text: s.trim().to_owned(),
        expr,
    })
}

fn describe(t: &Tok) -> String {
    match t {
        Tok::LParen => "\"(\"".into(),
        Tok::RParen => "\")\"".into(),
        Tok::Not => "\"not\"".into(),
        Tok::And => "\"and\"".into(),
        Tok::Or => "\"or\"".into(),
        Tok::Word(w) => format!("{w:?}"),
    }
}

/// The qualifiers of the last primitive, for bare values (`port 22 or 80`).
#[derive(Debug, Clone, Copy)]
enum Template {
    Host(Dir),
    Net(Dir),
    Port(Dir, Option<Proto>),
    EtherHost(Dir),
}

struct CParser {
    toks: Vec<(usize, Tok)>,
    pos: usize,
    end: usize,
    last: Option<Template>,
    depth: usize,
}

impl CParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|(_, t)| t)
    }

    fn at(&self) -> usize {
        self.toks.get(self.pos).map_or(self.end, |(a, _)| *a)
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T, CaptureError> {
        Err(CaptureError {
            at: self.at(),
            message: message.into(),
        })
    }

    fn word(&mut self) -> Option<String> {
        if let Some(Tok::Word(w)) = self.peek() {
            let w = w.clone();
            self.pos += 1;
            Some(w)
        } else {
            None
        }
    }

    fn peek_word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }

    fn or(&mut self) -> Result<CaptureExpr, CaptureError> {
        let mut left = self.and()?;
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            let right = self.and()?;
            left = CaptureExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<CaptureExpr, CaptureError> {
        let mut left = self.not()?;
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            let right = self.not()?;
            left = CaptureExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<CaptureExpr, CaptureError> {
        if self.peek() == Some(&Tok::Not) {
            self.pos += 1;
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return self.err("nested too deeply");
            }
            let inner = self.not()?;
            self.depth -= 1;
            return Ok(CaptureExpr::Not(Box::new(inner)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<CaptureExpr, CaptureError> {
        match self.peek() {
            Some(Tok::LParen) => {
                self.pos += 1;
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return self.err("nested too deeply");
                }
                let e = self.or()?;
                if self.peek() != Some(&Tok::RParen) {
                    return self.err("expected \")\"");
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(e)
            }
            Some(Tok::Word(_)) => self.qualified().map(CaptureExpr::Prim),
            Some(t) => {
                let d = describe(t);
                self.err(format!("unexpected {d}"))
            }
            None => self.err("the filter ends too early"),
        }
    }

    fn dir(&mut self) -> Dir {
        let first = if self.peek_word("src") {
            Dir::Src
        } else if self.peek_word("dst") {
            Dir::Dst
        } else {
            return Dir::Any;
        };
        self.pos += 1;
        // `src or dst host x` and `src and dst host x`.
        let next_is = |p: &CParser, t: Tok| p.peek() == Some(&t);
        if (next_is(self, Tok::Or) || next_is(self, Tok::And))
            && matches!(self.toks.get(self.pos + 1), Some((_, Tok::Word(w))) if w == "src" || w == "dst")
        {
            let both = self.peek() == Some(&Tok::And);
            self.pos += 2;
            return if both { Dir::Both } else { Dir::Any };
        }
        first
    }

    fn value(&mut self, what: &str) -> Result<(usize, String), CaptureError> {
        let at = self.at();
        match self.word() {
            Some(w) => Ok((at, w)),
            None => self.err(format!("expected {what}")),
        }
    }

    fn ip(&mut self) -> Result<IpAddr, CaptureError> {
        let (at, w) = self.value("an address")?;
        w.parse().map_err(|_| CaptureError {
            at,
            message: format!("{w:?} is not an IP address (names are not resolved)"),
        })
    }

    fn net(&mut self) -> Result<Cidr, CaptureError> {
        let (at, w) = self.value("a network")?;
        Cidr::parse(&w).map_err(|message| CaptureError { at, message })
    }

    fn port_range(&mut self, range: bool) -> Result<(u16, u16), CaptureError> {
        let (at, w) = self.value(if range { "a port range" } else { "a port" })?;
        let bad = |m: String| CaptureError { at, message: m };
        let num = |s: &str| {
            s.parse::<u16>().map_err(|_| {
                bad(format!(
                    "{s:?} is not a port number (names are not resolved)"
                ))
            })
        };
        if range {
            let (a, b) = w
                .split_once('-')
                .ok_or_else(|| bad(format!("{w:?} is not a range like 1000-2000")))?;
            let (a, b) = (num(a)?, num(b)?);
            if a > b {
                return Err(bad(format!("{w:?} runs backwards")));
            }
            Ok((a, b))
        } else {
            let p = num(&w)?;
            Ok((p, p))
        }
    }

    fn mac(&mut self) -> Result<[u8; 6], CaptureError> {
        let (at, w) = self.value("a MAC address")?;
        parse_mac(&w).ok_or(CaptureError {
            at,
            message: format!("{w:?} is not a MAC address"),
        })
    }

    fn number(&mut self, what: &str) -> Result<u32, CaptureError> {
        let (at, w) = self.value(what)?;
        w.parse().map_err(|_| CaptureError {
            at,
            message: format!("{w:?} is not a number"),
        })
    }

    fn qualified(&mut self) -> Result<Prim, CaptureError> {
        // A bare value repeats the last qualifiers.
        if let Some(Tok::Word(w)) = self.peek()
            && (w.starts_with(|c: char| c.is_ascii_digit()) || w.contains(':'))
            && !KEYWORDS.contains(&w.as_str())
        {
            let Some(t) = self.last else {
                return self.err(format!("{w:?} needs a qualifier such as host, net or port"));
            };
            return match t {
                Template::Host(d) => Ok(Prim::Host(d, self.ip()?)),
                Template::Net(d) => Ok(Prim::Net(d, self.net()?)),
                Template::Port(d, p) => {
                    let (lo, hi) = self.port_range(false)?;
                    Ok(Prim::Port(d, p, lo, hi))
                }
                Template::EtherHost(d) => Ok(Prim::EtherHost(d, self.mac()?)),
            };
        }
        if self.peek_word("ether") {
            self.pos += 1;
            if self.peek_word("broadcast") {
                self.pos += 1;
                return Ok(Prim::EtherBroadcast);
            }
            if self.peek_word("multicast") {
                self.pos += 1;
                return Ok(Prim::EtherMulticast);
            }
            let d = self.dir();
            if self.peek_word("host") {
                self.pos += 1;
            } else if d == Dir::Any {
                return self.err("expected host, src, dst, broadcast or multicast after ether");
            }
            self.last = Some(Template::EtherHost(d));
            return Ok(Prim::EtherHost(d, self.mac()?));
        }
        let proto = match self.peek() {
            Some(Tok::Word(w)) => match w.as_str() {
                "ip" => Some(Proto::Ip),
                "ip6" => Some(Proto::Ip6),
                "arp" => Some(Proto::Arp),
                "tcp" => Some(Proto::Tcp),
                "udp" => Some(Proto::Udp),
                "icmp" => Some(Proto::Icmp),
                "icmp6" => Some(Proto::Icmp6),
                _ => None,
            },
            _ => None,
        };
        if let Some(pr) = proto {
            self.pos += 1;
            // `tcp port 22`, `udp dst port 53`.
            let save = self.pos;
            let d = self.dir();
            if (self.peek_word("port") || self.peek_word("portrange"))
                && matches!(pr, Proto::Tcp | Proto::Udp)
            {
                let range = self.peek_word("portrange");
                self.pos += 1;
                let (lo, hi) = self.port_range(range)?;
                self.last = Some(Template::Port(d, Some(pr)));
                return Ok(Prim::Port(d, Some(pr), lo, hi));
            }
            self.pos = save;
            return Ok(Prim::Proto(pr));
        }
        match self.peek() {
            Some(Tok::Word(w)) if w == "broadcast" => {
                self.pos += 1;
                return Ok(Prim::EtherBroadcast);
            }
            Some(Tok::Word(w)) if w == "multicast" => {
                self.pos += 1;
                return Ok(Prim::EtherMulticast);
            }
            Some(Tok::Word(w)) if w == "vlan" => {
                self.pos += 1;
                let id = match self.peek() {
                    Some(Tok::Word(w)) if w.starts_with(|c: char| c.is_ascii_digit()) => {
                        let n = self.number("a VLAN id")?;
                        if n > 4095 {
                            return self.err("a VLAN id is 0 to 4095");
                        }
                        Some(n as u16)
                    }
                    _ => None,
                };
                return Ok(Prim::Vlan(id));
            }
            Some(Tok::Word(w)) if w == "greater" || w == "less" => {
                let greater = w == "greater";
                self.pos += 1;
                let n = self.number("a length")?;
                return Ok(if greater {
                    Prim::Greater(n)
                } else {
                    Prim::Less(n)
                });
            }
            _ => {}
        }
        let d = self.dir();
        let Some(kw) = self.word() else {
            return self.err("expected host, net, port or portrange");
        };
        match kw.as_str() {
            "host" => {
                self.last = Some(Template::Host(d));
                Ok(Prim::Host(d, self.ip()?))
            }
            "net" => {
                self.last = Some(Template::Net(d));
                Ok(Prim::Net(d, self.net()?))
            }
            "port" | "portrange" => {
                let (lo, hi) = self.port_range(kw == "portrange")?;
                self.last = Some(Template::Port(d, None));
                Ok(Prim::Port(d, None, lo, hi))
            }
            other => {
                self.pos -= 1;
                self.err(format!("unknown filter word {other:?}"))
            }
        }
    }
}

const KEYWORDS: &[&str] = &[
    "host",
    "net",
    "port",
    "portrange",
    "src",
    "dst",
    "ether",
    "ip",
    "ip6",
    "arp",
    "tcp",
    "udp",
    "icmp",
    "icmp6",
    "vlan",
    "greater",
    "less",
    "broadcast",
    "multicast",
];

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 2 {
            return None;
        }
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(src: &str, dst: &str, proto: u8, sport: u16, dport: u16) -> PacketView {
        let s: IpAddr = src.parse().unwrap();
        PacketView {
            src_mac: Some([2, 0, 0, 0, 0, 1]),
            dst_mac: Some([2, 0, 0, 0, 0, 2]),
            vlan: None,
            l3: Some(if s.is_ipv4() { Proto::Ip } else { Proto::Ip6 }),
            src_ip: Some(s),
            dst_ip: Some(dst.parse().unwrap()),
            proto: Some(proto),
            sport: Some(sport),
            dport: Some(dport),
            len: 100,
        }
    }

    fn keeps(f: &str, p: &PacketView) -> bool {
        parse_capture_filter(f).unwrap().matches(p)
    }

    #[test]
    fn host_net_and_port_follow_tcpdump() {
        let p = pkt("10.0.0.5", "192.0.2.9", 6, 40000, 22);
        assert!(keeps("host 10.0.0.5", &p));
        assert!(keeps("dst host 192.0.2.9", &p));
        assert!(!keeps("src host 192.0.2.9", &p));
        assert!(keeps("net 10.0.0.0/8", &p));
        assert!(keeps("tcp port 22", &p));
        assert!(!keeps("udp port 22", &p));
        assert!(
            keeps("port 80 or 22", &p),
            "a bare value repeats the qualifier"
        );
        assert!(keeps("portrange 20-25 and not icmp", &p));
        assert!(!keeps("src and dst net 10.0.0.0/8", &p));
        assert!(keeps("src or dst net 10.0.0.0/8", &p));
        assert!(keeps("!(udp && port 53) || arp", &p));
    }

    #[test]
    fn arp_broadcast_vlan_and_length() {
        let arp = PacketView {
            dst_mac: Some([0xff; 6]),
            l3: Some(Proto::Arp),
            src_ip: Some("10.0.0.1".parse().unwrap()),
            dst_ip: Some("10.0.0.7".parse().unwrap()),
            vlan: Some(20),
            len: 60,
            ..PacketView::default()
        };
        assert!(keeps("arp", &arp));
        assert!(!keeps("not arp", &arp));
        assert!(keeps("broadcast and vlan 20", &arp));
        assert!(keeps("ether multicast", &arp));
        assert!(keeps("less 64", &arp));
        assert!(!keeps("greater 64", &arp));
        assert!(keeps("host 10.0.0.7", &arp));
        assert!(keeps("ether dst ff:ff:ff:ff:ff:ff", &arp));
    }

    #[test]
    fn grammar_errors_carry_an_offset() {
        let e = parse_capture_filter("tcp port ssh").unwrap_err();
        assert_eq!(e.at, 9);
        assert!(parse_capture_filter("host").is_err());
        assert!(parse_capture_filter("(port 22").is_err());
        assert!(parse_capture_filter("port 22 frob").is_err());
        assert!(parse_capture_filter("net 10.0.0.0/33").is_err());
        assert!(parse_capture_filter("portrange 30-20").is_err());
        assert!(parse_capture_filter("22").is_err());
        assert!(parse_capture_filter("host 10.0.0.1 $").is_err());
        assert_eq!(
            parse_capture_filter("ip6 and net fd00::/8").unwrap().text,
            "ip6 and net fd00::/8"
        );
    }

    #[test]
    fn edge_filter_skips_by_kind_host_net_and_port_but_never_security_events() {
        let f = EdgeFilter {
            skip_kinds: vec!["ndr.arp".into(), "zeek.*".into()],
            ignore_hosts: vec!["Printer".into()],
            ignore_nets: vec!["10.9.0.0/16".into()],
            ignore_ports: vec![5353],
            capture_filter: String::new(),
        }
        .compile()
        .unwrap();
        let mut e = Event::new("sensor", "s1", "arp");
        e.kind = "ndr.arp".into();
        assert!(f.skips(&e));
        e.kind = "zeek.conn".into();
        assert!(f.skips(&e));
        e.kind = "ndr.conn".into();
        assert!(!f.skips(&e));
        e.host = "printer".into();
        assert!(f.skips(&e));
        e.host = "s1".into();
        e.dst_ip = Some("10.9.3.4".into());
        assert!(f.skips(&e));
        e.dst_ip = None;
        e.fields.insert("destination.port".into(), "5353".into());
        assert!(f.skips(&e));
        // A detection from an ignored host is still sent.
        e.kind = "edr.detection".into();
        assert!(!f.skips(&e));
        e.kind = "ndr.conn".into();
        e.tags.push("ioc:abuse-ch".into());
        assert!(!f.skips(&e));
    }

    #[test]
    fn edge_filter_refuses_protected_kinds_and_bad_values() {
        let bad = |f: EdgeFilter| f.validate().unwrap_err();
        assert!(
            bad(EdgeFilter {
                skip_kinds: vec!["edr.detection".into()],
                ..Default::default()
            })
            .contains("never filtered")
        );
        assert!(
            bad(EdgeFilter {
                skip_kinds: vec!["edr.*".into()],
                ..Default::default()
            })
            .contains("never filtered")
        );
        assert!(
            bad(EdgeFilter {
                skip_kinds: vec!["dec*".into()],
                ..Default::default()
            })
            .contains("never filtered")
        );
        assert!(
            bad(EdgeFilter {
                ignore_nets: vec!["10.0.0.0/40".into()],
                ..Default::default()
            })
            .contains("prefix")
        );
        assert!(
            bad(EdgeFilter {
                capture_filter: "tcp port ssh".into(),
                ..Default::default()
            })
            .contains("at 9")
        );
        assert!(EdgeFilter::default().is_empty());
        let json: EdgeFilter = serde_json::from_str(r#"{"skip_kinds":["ndr.arp"]}"#).unwrap();
        assert_eq!(json.skip_kinds, vec!["ndr.arp"]);
    }

    #[test]
    fn cidr_contains_both_families() {
        let n = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(n.contains(&"192.168.1.200".parse().unwrap()));
        assert!(!n.contains(&"192.168.2.9".parse().unwrap()));
        assert!(n.contains(&"::ffff:192.168.1.3".parse().unwrap()));
        let z = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(z.contains(&"8.8.8.8".parse().unwrap()));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains(&"fd12::1".parse().unwrap()));
        assert_eq!(Cidr::parse("10.1.2.3").unwrap().to_string(), "10.1.2.3/32");
    }
}
