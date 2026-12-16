//! A small MaxMind DB writer (format 2.0), enough to build test fixtures and
//! benchmark databases. It writes an IPv6 tree with 32-bit records; IPv4
//! networks sit under `::/96`, where readers look for them.

use ipnet::IpNet;
use std::net::IpAddr;

/// A value in the data section.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    U16(u16),
    U32(u32),
    U64(u64),
    F64(f64),
    Bool(bool),
    Map(Vec<(String, Value)>),
    Array(Vec<Value>),
}

impl Value {
    pub fn str(s: &str) -> Value {
        Value::Str(s.to_owned())
    }

    /// A map from `(key, value)` pairs.
    pub fn map<const N: usize>(pairs: [(&str, Value); N]) -> Value {
        Value::Map(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    /// `{"en": name}`, the shape GeoIP2 uses for place names.
    pub fn names(en: &str) -> Value {
        Value::map([("en", Value::str(en))])
    }
}

#[derive(Debug)]
enum Node {
    Empty,
    Data(u32),
    Inner(Box<Node>, Box<Node>),
}

/// Collects networks and their records, then writes the file.
pub struct Writer {
    database_type: String,
    description: String,
    build_epoch: u64,
    root: Node,
    data: Vec<u8>,
}

impl Writer {
    pub fn new(database_type: &str, description: &str, build_epoch: u64) -> Writer {
        Writer {
            database_type: database_type.to_owned(),
            description: description.to_owned(),
            build_epoch,
            root: Node::Inner(Box::new(Node::Empty), Box::new(Node::Empty)),
            data: Vec::new(),
        }
    }

    /// Adds a network with its record. A later network inside an earlier one
    /// overrides that part of it.
    pub fn insert(&mut self, net: IpNet, value: &Value) {
        let offset = self.data.len() as u32;
        encode(&mut self.data, value);
        let (bits, len) = match net.trunc() {
            IpNet::V4(n) => (
                u128::from(n.addr().to_bits()),
                96 + u32::from(n.prefix_len()),
            ),
            IpNet::V6(n) => (n.addr().to_bits(), u32::from(n.prefix_len())),
        };
        let mut node = &mut self.root;
        for depth in 0..len {
            if let Node::Data(d) = *node {
                *node = Node::Inner(Box::new(Node::Data(d)), Box::new(Node::Data(d)));
            } else if let Node::Empty = *node {
                *node = Node::Inner(Box::new(Node::Empty), Box::new(Node::Empty));
            }
            let Node::Inner(l, r) = node else {
                unreachable!("made inner above")
            };
            node = if bits >> (127 - depth) & 1 == 0 { l } else { r };
        }
        *node = Node::Data(offset);
    }

    /// The finished database file.
    pub fn build(&self) -> Vec<u8> {
        // Number inner nodes breadth first, so the root is node 0.
        let mut order: Vec<&Node> = vec![&self.root];
        let mut i = 0;
        while i < order.len() {
            if let Node::Inner(l, r) = order[i] {
                for c in [l, r] {
                    if matches!(**c, Node::Inner(..)) {
                        order.push(c);
                    }
                }
            }
            i += 1;
        }
        let count = order.len() as u32;
        let mut out = Vec::with_capacity(order.len() * 8 + 16 + self.data.len() + 256);
        let mut next = 1u32;
        for n in &order {
            let Node::Inner(l, r) = n else { continue };
            for c in [l, r] {
                let rec = match **c {
                    Node::Empty => count,
                    Node::Data(off) => count + 16 + off,
                    Node::Inner(..) => {
                        next += 1;
                        next - 1
                    }
                };
                out.extend_from_slice(&rec.to_be_bytes());
            }
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        let meta = Value::Map(vec![
            ("node_count".into(), Value::U32(count)),
            ("record_size".into(), Value::U16(32)),
            ("ip_version".into(), Value::U16(6)),
            ("database_type".into(), Value::str(&self.database_type)),
            ("languages".into(), Value::Array(vec![Value::str("en")])),
            ("binary_format_major_version".into(), Value::U16(2)),
            ("binary_format_minor_version".into(), Value::U16(0)),
            ("build_epoch".into(), Value::U64(self.build_epoch)),
            ("description".into(), Value::names(&self.description)),
        ]);
        encode(&mut out, &meta);
        out
    }
}

fn control(out: &mut Vec<u8>, kind: u8, size: usize) {
    let (bits, extra): (u8, Vec<u8>) = match size {
        0..29 => (size as u8, vec![]),
        29..285 => (29, vec![(size - 29) as u8]),
        285..65_821 => (30, ((size - 285) as u16).to_be_bytes().to_vec()),
        _ => (31, ((size - 65_821) as u32).to_be_bytes()[1..].to_vec()),
    };
    if kind <= 7 {
        out.push(kind << 5 | bits);
    } else {
        out.push(bits);
        out.push(kind - 7);
    }
    out.extend_from_slice(&extra);
}

fn uint(out: &mut Vec<u8>, kind: u8, v: u64) {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    control(out, kind, 8 - skip);
    out.extend_from_slice(&bytes[skip..]);
}

fn encode(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Str(s) => {
            control(out, 2, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        Value::F64(f) => {
            control(out, 3, 8);
            out.extend_from_slice(&f.to_be_bytes());
        }
        Value::U16(n) => uint(out, 5, u64::from(*n)),
        Value::U32(n) => uint(out, 6, u64::from(*n)),
        Value::U64(n) => uint(out, 9, *n),
        Value::Bool(b) => control(out, 14, usize::from(*b)),
        Value::Map(pairs) => {
            control(out, 7, pairs.len());
            for (k, v) in pairs {
                encode(out, &Value::Str(k.clone()));
                encode(out, v);
            }
        }
        Value::Array(items) => {
            control(out, 11, items.len());
            for v in items {
                encode(out, v);
            }
        }
    }
}

/// A GeoIP2-shaped city record.
pub fn city_record(
    iso: &str,
    country: &str,
    city: &str,
    region: &str,
    continent: &str,
    lat: f64,
    lon: f64,
) -> Value {
    Value::map([
        ("continent", Value::map([("code", Value::str(continent))])),
        (
            "country",
            Value::map([
                ("iso_code", Value::str(iso)),
                ("names", Value::names(country)),
            ]),
        ),
        ("city", Value::map([("names", Value::names(city))])),
        (
            "subdivisions",
            Value::Array(vec![Value::map([("names", Value::names(region))])]),
        ),
        (
            "location",
            Value::map([
                ("latitude", Value::F64(lat)),
                ("longitude", Value::F64(lon)),
            ]),
        ),
    ])
}

/// A GeoLite2-ASN-shaped record.
pub fn asn_record(number: u32, org: &str) -> Value {
    Value::map([
        ("autonomous_system_number", Value::U32(number)),
        ("autonomous_system_organization", Value::str(org)),
    ])
}

/// (network, ISO code, country, city, region, continent, latitude, longitude).
type FixturePlace = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    f64,
    f64,
);

/// Made-up places for the documentation ranges, used by tests across the
/// workspace. None of it is real geolocation data.
pub const FIXTURE_PLACES: &[FixturePlace] = &[
    (
        "192.0.2.0/24",
        "FR",
        "France",
        "Paris",
        "Ile-de-France",
        "EU",
        48.8566,
        2.3522,
    ),
    (
        "198.51.100.0/24",
        "JP",
        "Japan",
        "Tokyo",
        "Tokyo",
        "AS",
        35.6762,
        139.6503,
    ),
    (
        "203.0.113.0/25",
        "BR",
        "Brazil",
        "Sao Paulo",
        "Sao Paulo",
        "SA",
        -23.5505,
        -46.6333,
    ),
    (
        "203.0.113.128/25",
        "AU",
        "Australia",
        "Sydney",
        "New South Wales",
        "OC",
        -33.8688,
        151.2093,
    ),
    (
        "2001:db8::/48",
        "DE",
        "Germany",
        "Berlin",
        "Berlin",
        "EU",
        52.52,
        13.405,
    ),
    (
        "2001:db8:1::/48",
        "US",
        "United States",
        "Chicago",
        "Illinois",
        "NA",
        41.8781,
        -87.6298,
    ),
];

/// Made-up autonomous systems for the documentation ranges.
pub const FIXTURE_ASNS: &[(&str, u32, &str)] = &[
    ("192.0.2.0/24", 64496, "Example Hosting SAS"),
    ("198.51.100.0/24", 64497, "Example Telecom KK"),
    ("203.0.113.0/24", 64498, "Example VPN Ltda"),
    ("2001:db8::/32", 64499, "Example IPv6 GmbH"),
];

/// A city database over [`FIXTURE_PLACES`], typed like DB-IP's City Lite.
pub fn fixture_city(build_epoch: u64) -> Vec<u8> {
    let mut w = Writer::new("DBIP-City-Lite", "airgap-secops test fixture", build_epoch);
    for (net, iso, country, city, region, cont, lat, lon) in FIXTURE_PLACES {
        let rec = city_record(iso, country, city, region, cont, *lat, *lon);
        w.insert(net.parse().expect("fixture network"), &rec);
    }
    w.build()
}

/// An ASN database over [`FIXTURE_ASNS`], typed like DB-IP's ASN Lite.
pub fn fixture_asn(build_epoch: u64) -> Vec<u8> {
    let mut w = Writer::new(
        "DBIP-ASN-Lite (compat=GeoLite2-ASN)",
        "airgap-secops test fixture",
        build_epoch,
    );
    for (net, number, org) in FIXTURE_ASNS {
        w.insert(
            net.parse().expect("fixture network"),
            &asn_record(*number, org),
        );
    }
    w.build()
}

/// Inserts `/24` networks (IPv4) spread over the address space, each with its
/// own record, for benchmarks: `n` networks, one in every `256 / step` ranges.
pub fn synthetic_city(n: u32, build_epoch: u64) -> (Vec<u8>, Vec<IpAddr>) {
    let mut w = Writer::new(
        "DBIP-City-Lite",
        "airgap-secops synthetic benchmark",
        build_epoch,
    );
    let mut probes = Vec::new();
    for i in 0..n {
        // Spread across public-looking space without touching special ranges.
        let a = 1 + (i % 120) as u8;
        let b = (i / 120 % 256) as u8;
        let c = (i / 120 / 256 % 256) as u8;
        let net: IpNet = format!(
            "{}.{b}.{c}.0/24",
            if a == 10 || a == 100 { a + 1 } else { a }
        )
        .parse()
        .expect("synthetic network");
        let lat = f64::from(i % 160) - 80.0;
        let lon = f64::from(i % 340) - 170.0;
        let rec = city_record(
            "ZZ",
            "Testland",
            &format!("City {i}"),
            "Region",
            "EU",
            lat,
            lon,
        );
        w.insert(net, &rec);
        if let IpNet::V4(v4) = net {
            probes.push(IpAddr::V4(std::net::Ipv4Addr::from_bits(
                v4.addr().to_bits() | 7,
            )));
        }
    }
    (w.build(), probes)
}
