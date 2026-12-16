//! Geo detections run as enrichment: they tag the event, and shipped rules in
//! `rules/geo-*.yml` turn the tags into alerts, so the rules carry ATT&CK
//! tags, switch on and off, and are tested like every other rule.
//!
//! - `geo:denied-country`: inbound traffic or a login from a denied country.
//! - `geo:new-country`: a host's first outbound traffic to a country, after its learning period.
//! - `geo:impossible-travel`: a user's login further from their last one than travel allows.
//! - `geo:hosting-asn`: a watched host talking to a hosting or VPN network.
//!
//! The baselines live in memory and are saved to SQLite by [`Detector::flush`].

use crate::enrich::{Found, Target};
use crate::locator::{GeoInfo, Lookup};
use ipnet::IpNet;
use rusqlite::{Connection, params};
use secops_core::Event;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use time::OffsetDateTime;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectConfig {
    /// ISO country codes whose inbound traffic and logins are tagged.
    pub deny_countries: Vec<String>,
    /// Tag a host's first traffic to a new country (`geo:new-country`).
    pub new_country: bool,
    /// Days a host's destinations are learned before a new country is tagged.
    pub new_country_learning_days: u32,
    /// Tag logins further apart than travel allows (`geo:impossible-travel`).
    pub impossible_travel: bool,
    /// Logins further apart than this speed allows are impossible travel.
    pub travel_max_speed_kmh: f64,
    /// Below this distance two logins are never impossible travel; city-level
    /// geolocation is often off by a few hundred kilometres.
    pub travel_min_distance_km: f64,
    /// Autonomous system numbers of hosting and VPN providers.
    pub hosting_asns: Vec<u32>,
    /// AS organisation names (case-insensitive substrings) of hosting and VPN providers.
    pub hosting_orgs: Vec<String>,
    /// Hosts that should not talk to hosting or VPN networks: host names, addresses or CIDRs.
    pub hosting_watch: Vec<String>,
}

impl Default for DetectConfig {
    fn default() -> Self {
        DetectConfig {
            deny_countries: Vec::new(),
            new_country: false,
            new_country_learning_days: 7,
            impossible_travel: false,
            travel_max_speed_kmh: 900.0,
            travel_min_distance_km: 500.0,
            hosting_asns: Vec::new(),
            hosting_orgs: Vec::new(),
            hosting_watch: Vec::new(),
        }
    }
}

impl DetectConfig {
    pub fn validate(&self) -> Result<(), String> {
        for c in &self.deny_countries {
            if c.len() != 2 || !c.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err(format!(
                    "geo.detect.deny_countries: {c:?} is not a two-letter country code"
                ));
            }
        }
        let speed_ok = self.travel_max_speed_kmh.is_finite() && self.travel_max_speed_kmh > 0.0;
        let distance_ok =
            self.travel_min_distance_km.is_finite() && self.travel_min_distance_km >= 0.0;
        if !speed_ok || !distance_ok {
            return Err("geo.detect travel speed must be above 0 and distance at least 0".into());
        }
        if !(1..=365).contains(&self.new_country_learning_days) {
            return Err("geo.detect.new_country_learning_days must be between 1 and 365".into());
        }
        Ok(())
    }
}

/// Great-circle distance in kilometres.
pub fn distance_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1, la2, lo2) = (
        a.0.to_radians(),
        a.1.to_radians(),
        b.0.to_radians(),
        b.1.to_radians(),
    );
    let h = ((la2 - la1) / 2.0).sin().powi(2)
        + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().min(1.0).asin()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// The remote side of an event and which way it went: inbound when the
/// source is public and the destination internal or absent, outbound when an
/// internal source reaches a public destination.
pub fn direction<'a>(
    targets: &[Target],
    found: &'a [Found],
) -> Option<(Direction, &'a Found, Option<&'a Found>)> {
    let side = |src: bool| {
        found.iter().find(|f| {
            let t = &targets[f.target];
            if src {
                t.is_source()
            } else {
                t.is_destination()
            }
        })
    };
    let (src, dst) = (side(true), side(false));
    let public = |f: &Found| matches!(f.lookup, Lookup::Public(_));
    match (src, dst) {
        (Some(s), Some(d)) if !public(s) && public(d) => Some((Direction::Outbound, d, Some(s))),
        (Some(s), Some(d)) if public(s) && !public(d) => Some((Direction::Inbound, s, Some(d))),
        (Some(s), None) if public(s) => Some((Direction::Inbound, s, None)),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct LastLogin {
    time: OffsetDateTime,
    ip: String,
    lat: f64,
    lon: f64,
    country: String,
    city: String,
}

#[derive(Default)]
struct State {
    host_first: HashMap<String, i64>,
    host_countries: HashMap<String, HashSet<String>>,
    logins: HashMap<String, LastLogin>,
    dirty_hosts: HashSet<String>,
    dirty_countries: Vec<(String, String, i64)>,
    dirty_logins: HashSet<String>,
}

pub struct Detector {
    cfg: DetectConfig,
    deny: HashSet<String>,
    orgs: Vec<String>,
    watch_nets: Vec<IpNet>,
    watch_hosts: HashSet<String>,
    state: Mutex<State>,
    conn: Mutex<Connection>,
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS geo_hosts (host TEXT PRIMARY KEY, first_seen INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS geo_host_countries (
             host TEXT NOT NULL, country TEXT NOT NULL, first_seen INTEGER NOT NULL,
             PRIMARY KEY (host, country));
         CREATE TABLE IF NOT EXISTS geo_last_login (
             user TEXT PRIMARY KEY, time INTEGER NOT NULL, ip TEXT NOT NULL, lat REAL NOT NULL,
             lon REAL NOT NULL, country TEXT NOT NULL, city TEXT NOT NULL);",
    )
}

fn tag(ev: &mut Event, t: &str) {
    if !ev.tags.iter().any(|x| x == t) {
        ev.tags.push(t.to_owned());
    }
}

impl Detector {
    /// Loads the saved baselines from the database the connection opens.
    pub fn new(conn: Connection, cfg: DetectConfig) -> rusqlite::Result<Detector> {
        init(&conn)?;
        let mut st = State::default();
        {
            let mut q = conn.prepare("SELECT host, first_seen FROM geo_hosts")?;
            for r in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (h, t) = r?;
                st.host_first.insert(h, t);
            }
            let mut q = conn.prepare("SELECT host, country FROM geo_host_countries")?;
            for r in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (h, c) = r?;
                st.host_countries.entry(h).or_default().insert(c);
            }
            let mut q =
                conn.prepare("SELECT user, time, ip, lat, lon, country, city FROM geo_last_login")?;
            for r in q.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, f64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })? {
                let (user, t, ip, lat, lon, country, city) = r?;
                if let Ok(time) = OffsetDateTime::from_unix_timestamp(t) {
                    st.logins.insert(
                        user,
                        LastLogin {
                            time,
                            ip,
                            lat,
                            lon,
                            country,
                            city,
                        },
                    );
                }
            }
        }
        let mut watch_nets = Vec::new();
        let mut watch_hosts = HashSet::new();
        for w in &cfg.hosting_watch {
            let w = w.trim();
            if let Ok(n) = w.parse::<IpNet>() {
                watch_nets.push(n);
            } else if let Ok(ip) = w.parse::<std::net::IpAddr>() {
                watch_nets.push(IpNet::from(ip));
            } else if !w.is_empty() {
                watch_hosts.insert(w.to_ascii_lowercase());
            }
        }
        Ok(Detector {
            deny: cfg
                .deny_countries
                .iter()
                .map(|c| c.to_ascii_uppercase())
                .collect(),
            orgs: cfg
                .hosting_orgs
                .iter()
                .map(|o| o.to_ascii_lowercase())
                .filter(|o| !o.is_empty())
                .collect(),
            watch_nets,
            watch_hosts,
            cfg,
            state: Mutex::new(st),
            conn: Mutex::new(conn),
        })
    }

    fn watched(&self, ev: &Event, local: Option<&Found>) -> bool {
        local.is_some_and(|l| self.watch_nets.iter().any(|n| n.contains(&l.ip)))
            || self.watch_hosts.contains(&ev.host.to_ascii_lowercase())
    }

    fn hosting(&self, g: &GeoInfo) -> bool {
        g.as_number
            .is_some_and(|n| self.cfg.hosting_asns.contains(&n))
            || g.as_organization.as_ref().is_some_and(|o| {
                let o = o.to_ascii_lowercase();
                self.orgs.iter().any(|p| o.contains(p.as_str()))
            })
    }

    /// Tags the event from what enrichment found on it.
    pub fn observe(&self, ev: &mut Event, targets: &[Target], found: &[Found]) {
        let Some((dir, remote, local)) = direction(targets, found) else {
            return;
        };
        let Some(g) = remote.lookup.info() else {
            return;
        };
        let iso = g
            .country_iso_code
            .clone()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if dir == Direction::Inbound && !iso.is_empty() && self.deny.contains(&iso) {
            tag(ev, "geo:denied-country");
            ev.fields.insert("geo.denied_country".into(), iso.clone());
        }
        if dir == Direction::Outbound && self.hosting(g) && self.watched(ev, local) {
            tag(ev, "geo:hosting-asn");
            if let Some(n) = g.as_number {
                ev.fields.insert("geo.hosting.asn".into(), n.to_string());
            }
            if let Some(o) = &g.as_organization {
                ev.fields.insert("geo.hosting.org".into(), o.clone());
            }
        }
        if self.cfg.new_country && dir == Direction::Outbound && !iso.is_empty() {
            let host = local.map_or_else(|| ev.host.to_ascii_lowercase(), |l| l.ip.to_string());
            self.new_country(ev, host, iso);
        }
        if self.cfg.impossible_travel
            && dir == Direction::Inbound
            && ev.action.as_deref() == Some("login_success")
        {
            self.travel(ev, remote, g);
        }
    }

    fn new_country(&self, ev: &mut Event, host: String, iso: String) {
        let t = ev.time.unix_timestamp();
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let first = *st.host_first.entry(host.clone()).or_insert_with(|| t);
        if first == t {
            st.dirty_hosts.insert(host.clone());
        }
        let countries = st.host_countries.entry(host.clone()).or_default();
        if countries.insert(iso.clone()) {
            let learned = t - first >= i64::from(self.cfg.new_country_learning_days) * 86_400;
            st.dirty_countries.push((host, iso.clone(), t));
            if learned {
                tag(ev, "geo:new-country");
                ev.fields.insert("geo.new_country".into(), iso);
            }
        }
    }

    fn travel(&self, ev: &mut Event, remote: &Found, g: &GeoInfo) {
        let (Some(user), Some((lat, lon))) = (ev.user.clone(), g.location()) else {
            return;
        };
        let user = user.to_ascii_lowercase();
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = LastLogin {
            time: ev.time,
            ip: remote.ip.to_string(),
            lat,
            lon,
            country: g.country_iso_code.clone().unwrap_or_default(),
            city: g.city_name.clone().unwrap_or_default(),
        };
        if let Some(prev) = st.logins.get(&user) {
            let km = distance_km((prev.lat, prev.lon), (lat, lon));
            // A minute's floor, so two logins in the same second still compare.
            let hours =
                ((ev.time - prev.time).abs().whole_seconds() as f64 / 3600.0).max(1.0 / 60.0);
            let speed = km / hours;
            if km >= self.cfg.travel_min_distance_km && speed > self.cfg.travel_max_speed_kmh {
                tag(ev, "geo:impossible-travel");
                let f = &mut ev.fields;
                f.insert("geo.travel.distance_km".into(), format!("{km:.0}"));
                f.insert("geo.travel.speed_kmh".into(), format!("{speed:.0}"));
                f.insert("geo.travel.minutes".into(), format!("{:.0}", hours * 60.0));
                f.insert("geo.travel.from_ip".into(), prev.ip.clone());
                f.insert("geo.travel.from_country".into(), prev.country.clone());
                f.insert("geo.travel.from_city".into(), prev.city.clone());
            }
            if prev.time > ev.time {
                return;
            }
        }
        st.logins.insert(user.clone(), now);
        st.dirty_logins.insert(user);
    }

    /// Saves what changed since the last flush.
    pub fn flush(&self) -> rusqlite::Result<()> {
        let (hosts, countries, logins) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let hosts: Vec<(String, i64)> = st
                .dirty_hosts
                .drain()
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|h| st.host_first.get(&h).map(|t| (h, *t)))
                .collect();
            let countries = std::mem::take(&mut st.dirty_countries);
            let logins: Vec<(String, LastLogin)> = st
                .dirty_logins
                .drain()
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|u| st.logins.get(&u).map(|l| (u, l.clone())))
                .collect();
            (hosts, countries, logins)
        };
        if hosts.is_empty() && countries.is_empty() && logins.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for (h, t) in hosts {
            tx.execute(
                "INSERT OR IGNORE INTO geo_hosts (host, first_seen) VALUES (?1, ?2)",
                params![h, t],
            )?;
        }
        for (h, c, t) in countries {
            tx.execute(
                "INSERT OR IGNORE INTO geo_host_countries (host, country, first_seen) VALUES (?1, ?2, ?3)",
                params![h, c, t],
            )?;
        }
        for (u, l) in logins {
            tx.execute(
                "INSERT OR REPLACE INTO geo_last_login (user, time, ip, lat, lon, country, city) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![u, l.time.unix_timestamp(), l.ip, l.lat, l.lon, l.country, l.city],
            )?;
        }
        tx.commit()
    }
}
