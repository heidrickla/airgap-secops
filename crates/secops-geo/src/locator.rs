//! Lookups against the loaded databases, behind an LRU cache. Swapping a
//! database replaces an `Arc` under a short write lock; lookups already
//! running finish on the old reader, and the cache generation moves on so
//! no answer from the old database is served afterwards.

use crate::db::{AsInfo, GeoDb, Place, Slot};
use crate::ranges::Ranges;
use lru::LruCache;
use serde::Serialize;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

/// Everything known about one public address.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GeoInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_iso_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continent_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_number: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_organization: Option<String>,
}

impl GeoInfo {
    fn new(place: Option<Place>, asn: Option<AsInfo>) -> Option<GeoInfo> {
        if place.is_none() && asn.is_none() {
            return None;
        }
        let p = place.unwrap_or_default();
        let a = asn.unwrap_or_default();
        Some(GeoInfo {
            country_iso_code: p.country_iso_code,
            country_name: p.country_name,
            city_name: p.city_name,
            region_name: p.region_name,
            continent_code: p.continent_code,
            lat: p.lat,
            lon: p.lon,
            as_number: a.number,
            as_organization: a.organization,
        })
    }

    pub fn location(&self) -> Option<(f64, f64)> {
        Some((self.lat?, self.lon?))
    }

    /// One attribute by the name the query language's `geoip()` takes.
    pub fn attribute(&self, name: &str) -> Option<String> {
        match name {
            "country" | "country_iso_code" => self.country_iso_code.clone(),
            "country_name" => self.country_name.clone(),
            "city" | "city_name" => self.city_name.clone(),
            "region" | "region_name" => self.region_name.clone(),
            "continent" | "continent_code" => self.continent_code.clone(),
            "lat" => self.lat.map(|f| f.to_string()),
            "lon" => self.lon.map(|f| f.to_string()),
            "asn" | "as_number" => self.as_number.map(|n| n.to_string()),
            "as_org" | "as_organization" => self.as_organization.clone(),
            _ => None,
        }
    }
}

/// The answer for one address.
#[derive(Debug, Clone, PartialEq)]
pub enum Lookup {
    /// A private, special-purpose or home address: not looked up.
    Internal,
    /// A public address, with what the databases know (nothing without them).
    Public(Option<Arc<GeoInfo>>),
}

impl Lookup {
    pub fn info(&self) -> Option<&GeoInfo> {
        match self {
            Lookup::Public(Some(g)) => Some(g),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Loaded {
    location: Option<Arc<GeoDb>>,
    asn: Option<Arc<GeoDb>>,
}

/// Counters for the admin page.
#[derive(Debug, Default, Serialize)]
pub struct LookupStats {
    pub lookups: u64,
    pub cache_hits: u64,
    pub internal: u64,
    pub found: u64,
}

/// A cached answer and the database generation it came from.
type Cached = (u64, Option<Arc<GeoInfo>>);

pub struct Locator {
    dbs: RwLock<Arc<Loaded>>,
    cache: Mutex<LruCache<IpAddr, Cached>>,
    generation: AtomicU64,
    ranges: RwLock<Ranges>,
    lookups: AtomicU64,
    hits: AtomicU64,
    internal: AtomicU64,
    found: AtomicU64,
}

/// Default number of addresses the cache keeps.
pub const DEFAULT_CACHE: usize = 65_536;

impl Locator {
    pub fn new(ranges: Ranges, cache: usize) -> Locator {
        Locator {
            dbs: RwLock::new(Arc::new(Loaded::default())),
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(cache.max(1)).expect("at least one"),
            )),
            generation: AtomicU64::new(0),
            ranges: RwLock::new(ranges),
            lookups: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            internal: AtomicU64::new(0),
            found: AtomicU64::new(0),
        }
    }

    fn loaded(&self) -> Arc<Loaded> {
        self.dbs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts a database in its slot (or empties the slot) and returns the one
    /// it replaced.
    pub fn swap(&self, slot: Slot, db: Option<Arc<GeoDb>>) -> Option<Arc<GeoDb>> {
        let mut g = self.dbs.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = Loaded {
            location: g.location.clone(),
            asn: g.asn.clone(),
        };
        let old = match slot {
            Slot::Location => std::mem::replace(&mut next.location, db),
            Slot::Asn => std::mem::replace(&mut next.asn, db),
        };
        *g = Arc::new(next);
        self.generation.fetch_add(1, Ordering::SeqCst);
        old
    }

    pub fn current(&self, slot: Slot) -> Option<Arc<GeoDb>> {
        let l = self.loaded();
        match slot {
            Slot::Location => l.location.clone(),
            Slot::Asn => l.asn.clone(),
        }
    }

    pub fn has_data(&self) -> bool {
        let l = self.loaded();
        l.location.is_some() || l.asn.is_some()
    }

    pub fn set_ranges(&self, r: Ranges) {
        *self.ranges.write().unwrap_or_else(PoisonError::into_inner) = r;
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn is_internal(&self, ip: IpAddr) -> bool {
        self.ranges
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_internal(ip)
    }

    /// The databases' answer for an address, bypassing the cache.
    pub fn resolve(&self, ip: IpAddr) -> Option<GeoInfo> {
        let ip = Ranges::canonical(ip);
        let l = self.loaded();
        GeoInfo::new(
            l.location.as_ref().and_then(|d| d.place(ip)),
            l.asn.as_ref().and_then(|d| d.asn(ip)),
        )
    }

    pub fn lookup(&self, ip: IpAddr) -> Lookup {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let ip = Ranges::canonical(ip);
        if self.is_internal(ip) {
            self.internal.fetch_add(1, Ordering::Relaxed);
            return Lookup::Internal;
        }
        let generation = self.generation.load(Ordering::SeqCst);
        {
            let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((g, v)) = c.get(&ip)
                && *g == generation
            {
                self.hits.fetch_add(1, Ordering::Relaxed);
                if v.is_some() {
                    self.found.fetch_add(1, Ordering::Relaxed);
                }
                return Lookup::Public(v.clone());
            }
        }
        let v = self.resolve(ip).map(Arc::new);
        if v.is_some() {
            self.found.fetch_add(1, Ordering::Relaxed);
        }
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(ip, (generation, v.clone()));
        Lookup::Public(v)
    }

    /// `geoip(ip, attribute)` for the query language: an attribute of the
    /// address, or `network` (`internal` or `public`).
    pub fn attribute(&self, ip: &str, name: &str) -> Option<String> {
        let ip = crate::enrich::parse_ip(ip)?;
        match (self.lookup(ip), name) {
            (Lookup::Internal, "network") => Some("internal".into()),
            (Lookup::Public(_), "network") => Some("public".into()),
            (l, name) => l.info()?.attribute(name),
        }
    }

    pub fn stats(&self) -> LookupStats {
        LookupStats {
            lookups: self.lookups.load(Ordering::Relaxed),
            cache_hits: self.hits.load(Ordering::Relaxed),
            internal: self.internal.load(Ordering::Relaxed),
            found: self.found.load(Ordering::Relaxed),
        }
    }
}
