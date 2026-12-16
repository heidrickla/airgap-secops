//! Ingest enrichment: every configured address field gets ECS-style geo and
//! AS fields beside it. `source.ip` gets `source.geo.*` and `source.as.*`,
//! `src_ip` gets `src_geo.*` and `src_as.*`, any other field `<field>.geo.*`.

use crate::locator::{GeoInfo, Locator, Lookup};
use secops_core::Event;
use std::net::IpAddr;

/// The address fields enriched by default: the fixed fields, the ECS ones the
/// parsers, engines and crown-jewel sources use.
pub const DEFAULT_FIELDS: &[&str] = &[
    "src_ip",
    "dst_ip",
    "source.ip",
    "destination.ip",
    "client.ip",
    "server.ip",
];

/// The suffixes written under a target's geo prefix, then under its AS prefix.
const GEO_KEYS: [&str; 7] = [
    "country_iso_code",
    "country_name",
    "city_name",
    "region_name",
    "continent_code",
    "location.lat",
    "location.lon",
];
const AS_KEYS: [&str; 2] = ["number", "organization.name"];

/// One field to enrich and the prefixes of what it gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub field: String,
    pub geo: String,
    pub asn: String,
    /// Full field names, built once: the seven geo keys, then the two AS keys.
    keys: Vec<String>,
    network: String,
}

impl Target {
    pub fn new(field: &str) -> Target {
        let (geo, asn) = if let Some(p) = field.strip_suffix(".ip") {
            (format!("{p}.geo"), format!("{p}.as"))
        } else if let Some(p) = field.strip_suffix("_ip") {
            (format!("{p}_geo"), format!("{p}_as"))
        } else {
            (format!("{field}.geo"), format!("{field}.as"))
        };
        let keys = GEO_KEYS
            .iter()
            .map(|k| format!("{geo}.{k}"))
            .chain(AS_KEYS.iter().map(|k| format!("{asn}.{k}")))
            .collect();
        Target {
            field: field.to_owned(),
            network: format!("{geo}.network"),
            geo,
            asn,
            keys,
        }
    }

    /// `<geo prefix>.network`, which holds `internal` for internal addresses.
    pub fn network_key(&self) -> &str {
        &self.network
    }

    /// Whether this field names the side a connection comes from.
    pub fn is_source(&self) -> bool {
        matches!(self.field.as_str(), "src_ip" | "source.ip" | "client.ip")
    }

    pub fn is_destination(&self) -> bool {
        matches!(
            self.field.as_str(),
            "dst_ip" | "destination.ip" | "server.ip"
        )
    }
}

/// What one field held.
#[derive(Debug, Clone)]
pub struct Found {
    pub target: usize,
    pub ip: IpAddr,
    pub lookup: Lookup,
}

/// Reads an address from a field value: a bare address, `[v6]:port` or `v4:port`.
pub fn parse_ip(v: &str) -> Option<IpAddr> {
    let v = v.trim();
    if let Ok(ip) = v.parse() {
        return Some(ip);
    }
    v.parse::<std::net::SocketAddr>().ok().map(|s| s.ip())
}

fn fmt_coord(f: f64) -> String {
    let s = format!("{f:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.into() }
}

/// Writes one address's fields onto an event.
pub fn write(ev: &mut Event, t: &Target, g: &GeoInfo) {
    let values = [
        g.country_iso_code.clone(),
        g.country_name.clone(),
        g.city_name.clone(),
        g.region_name.clone(),
        g.continent_code.clone(),
        g.lat.map(fmt_coord),
        g.lon.map(fmt_coord),
        g.as_number.map(|n| n.to_string()),
        g.as_organization.clone(),
    ];
    for (k, v) in t.keys.iter().zip(values) {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            ev.fields.insert(k.clone(), v);
        }
    }
}

/// Reads the geo fields of one target back off a stored event.
pub fn read(ev: &Event, t: &Target) -> Option<GeoInfo> {
    let f = |i: usize| ev.fields.get(&t.keys[i]).cloned();
    let g = GeoInfo {
        country_iso_code: f(0),
        country_name: f(1),
        city_name: f(2),
        region_name: f(3),
        continent_code: f(4),
        lat: f(5).and_then(|v| v.parse().ok()),
        lon: f(6).and_then(|v| v.parse().ok()),
        as_number: f(7).and_then(|v| v.parse().ok()),
        as_organization: f(8),
    };
    (g != GeoInfo::default()).then_some(g)
}

pub struct Enricher {
    targets: Vec<Target>,
}

impl Enricher {
    /// The default fields plus the operator's, each once.
    pub fn new(extra: &[String]) -> Enricher {
        let mut targets: Vec<Target> = Vec::new();
        for f in DEFAULT_FIELDS
            .iter()
            .copied()
            .chain(extra.iter().map(String::as_str))
        {
            let f = f.trim();
            if !f.is_empty() && !targets.iter().any(|t| t.field == f) {
                targets.push(Target::new(f));
            }
        }
        Enricher { targets }
    }

    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    /// Adds geo and AS fields for every address field, and `.network =
    /// internal` for internal ones. A field that already carries geo (an
    /// upstream engine's own) is left as it is. Returns what each field held.
    pub fn enrich(&self, locator: &Locator, ev: &mut Event) -> Vec<Found> {
        let mut out = Vec::new();
        for (i, t) in self.targets.iter().enumerate() {
            let Some(ip) = ev.get(&t.field).as_deref().and_then(parse_ip) else {
                continue;
            };
            let lookup = locator.lookup(ip);
            match &lookup {
                Lookup::Internal => {
                    ev.fields.insert(t.network.clone(), "internal".into());
                }
                Lookup::Public(Some(g)) if !ev.fields.contains_key(&t.keys[0]) => write(ev, t, g),
                Lookup::Public(_) => {}
            }
            out.push(Found {
                target: i,
                ip,
                lookup,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_follow_the_field_name_form() {
        let t = Target::new("source.ip");
        assert_eq!(
            (t.geo.as_str(), t.asn.as_str()),
            ("source.geo", "source.as")
        );
        let t = Target::new("src_ip");
        assert_eq!((t.geo.as_str(), t.asn.as_str()), ("src_geo", "src_as"));
        let t = Target::new("dhcp.assigned_ip");
        assert_eq!(t.geo, "dhcp.assigned_geo");
        let t = Target::new("remote_addr");
        assert_eq!(
            (t.geo.as_str(), t.asn.as_str()),
            ("remote_addr.geo", "remote_addr.as")
        );
    }

    #[test]
    fn addresses_parse_with_or_without_a_port() {
        assert_eq!(parse_ip(" 8.8.8.8 "), Some("8.8.8.8".parse().unwrap()));
        assert_eq!(parse_ip("8.8.8.8:53"), Some("8.8.8.8".parse().unwrap()));
        assert_eq!(
            parse_ip("[2001:db8::1]:443"),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(parse_ip("web1"), None);
    }

    #[test]
    fn coordinates_are_short() {
        assert_eq!(fmt_coord(48.85660), "48.8566");
        assert_eq!(fmt_coord(2.0), "2");
        assert_eq!(fmt_coord(-0.00001), "0");
    }
}
