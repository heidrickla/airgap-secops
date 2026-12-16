//! Traffic by country, place and autonomous system, for the Traffic map. It
//! reads the geo fields enrichment stored; events stored before a database
//! was installed are looked up now instead.

use crate::detect::{Direction, direction};
use crate::enrich::{Enricher, Found, parse_ip, read};
use crate::locator::{Locator, Lookup};
use secops_core::Event;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

/// Which traffic counts.
#[derive(Debug, Clone, Default)]
pub struct MapFilter {
    pub inbound: bool,
    pub outbound: bool,
    /// An internal address or a host name.
    pub host: Option<String>,
    /// The reporting sensor's host name.
    pub sensor: Option<String>,
    /// `network.protocol` or `network.transport`.
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CountryRow {
    pub iso: String,
    pub name: String,
    pub conns: u64,
    pub bytes: u64,
    pub conns_in: u64,
    pub conns_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PointRow {
    pub lat: f64,
    pub lon: f64,
    pub iso: String,
    pub city: String,
    pub conns: u64,
    pub bytes: u64,
    pub inbound: u64,
    pub outbound: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AsRow {
    pub number: u32,
    pub organization: String,
    pub conns: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MapResult {
    /// Every country with traffic, most connections first.
    pub countries: Vec<CountryRow>,
    /// Remote places, most connections first, at most `MAX_POINTS`.
    pub points: Vec<PointRow>,
    pub top_asns: Vec<AsRow>,
    /// Events read, and how many had a located remote side.
    pub events: u64,
    pub located: u64,
}

pub const MAX_POINTS: usize = 300;
const TOP_ASNS: usize = 20;

fn num(ev: &Event, k: &str) -> u64 {
    ev.fields
        .get(k)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| f.is_finite() && *f > 0.0)
        .map_or(0, |f| f as u64)
}

#[derive(Default)]
pub struct Traffic {
    countries: HashMap<String, CountryRow>,
    points: HashMap<(i32, i32), PointRow>,
    asns: HashMap<u32, AsRow>,
    events: u64,
    located: u64,
}

/// What an event's address fields hold, from its stored geo or a lookup now.
pub fn found_on(ev: &Event, enricher: &Enricher, locator: &Locator) -> Vec<Found> {
    let mut out = Vec::new();
    for (i, t) in enricher.targets().iter().enumerate() {
        let Some(ip) = ev.get(&t.field).as_deref().and_then(parse_ip) else {
            continue;
        };
        let lookup = if ev.fields.get(t.network_key()).map(String::as_str) == Some("internal") {
            Lookup::Internal
        } else if let Some(g) = read(ev, t) {
            Lookup::Public(Some(Arc::new(g)))
        } else {
            locator.lookup(ip)
        };
        out.push(Found {
            target: i,
            ip,
            lookup,
        });
    }
    out
}

impl Traffic {
    pub fn add(&mut self, ev: &Event, enricher: &Enricher, locator: &Locator, f: &MapFilter) {
        if let Some(p) = &f.protocol {
            let proto = ev
                .fields
                .get("network.protocol")
                .filter(|v| !v.is_empty())
                .or_else(|| ev.fields.get("network.transport"));
            if !proto.is_some_and(|v| v.eq_ignore_ascii_case(p)) {
                return;
            }
        }
        if f.sensor
            .as_ref()
            .is_some_and(|s| !ev.host.eq_ignore_ascii_case(s))
        {
            return;
        }
        let found = found_on(ev, enricher, locator);
        let Some((dir, remote, local)) = direction(enricher.targets(), &found) else {
            return;
        };
        if let Some(h) = &f.host {
            let local_ip = local.map(|l| l.ip.to_string());
            if local_ip.as_deref() != Some(h.as_str()) && !ev.host.eq_ignore_ascii_case(h) {
                return;
            }
        }
        let inbound = dir == Direction::Inbound;
        if (inbound && !f.inbound) || (!inbound && !f.outbound) {
            return;
        }
        self.events += 1;
        let Some(g) = remote.lookup.info() else {
            return;
        };
        self.located += 1;
        let bytes = num(ev, "network.bytes_out") + num(ev, "network.bytes_in");
        if let Some(iso) = g.country_iso_code.as_ref().filter(|i| !i.is_empty()) {
            let c = self
                .countries
                .entry(iso.to_ascii_uppercase())
                .or_insert_with(|| CountryRow {
                    iso: iso.to_ascii_uppercase(),
                    name: g.country_name.clone().unwrap_or_else(|| iso.clone()),
                    ..Default::default()
                });
            c.conns += 1;
            c.bytes += bytes;
            if inbound {
                c.conns_in += 1;
                c.bytes_in += bytes;
            } else {
                c.conns_out += 1;
                c.bytes_out += bytes;
            }
        }
        if let Some((lat, lon)) = g.location() {
            let key = ((lat * 10.0).round() as i32, (lon * 10.0).round() as i32);
            let p = self.points.entry(key).or_insert_with(|| PointRow {
                lat: f64::from(key.0) / 10.0,
                lon: f64::from(key.1) / 10.0,
                iso: g.country_iso_code.clone().unwrap_or_default(),
                city: g.city_name.clone().unwrap_or_default(),
                ..Default::default()
            });
            p.conns += 1;
            p.bytes += bytes;
            if inbound {
                p.inbound += 1;
            } else {
                p.outbound += 1;
            }
        }
        if let Some(n) = g.as_number {
            let a = self.asns.entry(n).or_insert_with(|| AsRow {
                number: n,
                organization: g.as_organization.clone().unwrap_or_default(),
                ..Default::default()
            });
            a.conns += 1;
            a.bytes += bytes;
        }
    }

    pub fn finish(self) -> MapResult {
        let mut countries: Vec<CountryRow> = self.countries.into_values().collect();
        countries.sort_by(|a, b| b.conns.cmp(&a.conns).then_with(|| a.iso.cmp(&b.iso)));
        let mut points: Vec<PointRow> = self.points.into_values().collect();
        points.sort_by(|a, b| b.conns.cmp(&a.conns).then_with(|| a.city.cmp(&b.city)));
        points.truncate(MAX_POINTS);
        let mut top_asns: Vec<AsRow> = self.asns.into_values().collect();
        top_asns.sort_by(|a, b| b.conns.cmp(&a.conns).then_with(|| a.number.cmp(&b.number)));
        top_asns.truncate(TOP_ASNS);
        MapResult {
            countries,
            points,
            top_asns,
            events: self.events,
            located: self.located,
        }
    }
}
