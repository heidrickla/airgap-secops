//! One opened database file: its kind, checked metadata and lookups.

use crate::GeoError;
use maxminddb::{Reader, geoip2};
use serde::Serialize;
use std::net::IpAddr;
use time::OffsetDateTime;

/// What a database answers. A country database fills the location slot like a
/// city one, without cities or coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Edition {
    City,
    Country,
    Asn,
}

/// Where a database is kept: one location database and one ASN database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    Location,
    Asn,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::Location, Slot::Asn];

    pub fn as_str(&self) -> &'static str {
        match self {
            Slot::Location => "location",
            Slot::Asn => "asn",
        }
    }

    pub fn parse(s: &str) -> Option<Slot> {
        match s {
            "location" => Some(Slot::Location),
            "asn" => Some(Slot::Asn),
            _ => None,
        }
    }
}

impl Edition {
    pub fn slot(&self) -> Slot {
        match self {
            Edition::City | Edition::Country => Slot::Location,
            Edition::Asn => Slot::Asn,
        }
    }

    /// From the `database_type` metadata, which every vendor sets.
    fn from_type(t: &str) -> Option<Edition> {
        let t = t.to_ascii_lowercase();
        if t.contains("asn") {
            Some(Edition::Asn)
        } else if t.contains("city") {
            Some(Edition::City)
        } else if t.contains("country") {
            Some(Edition::Country)
        } else {
            None
        }
    }
}

/// The notice a database's licence asks for, shown wherever its data is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attribution {
    pub text: String,
    pub url: String,
    pub license: String,
}

/// What the admin page shows about a database.
#[derive(Debug, Clone, Serialize)]
pub struct DbInfo {
    pub slot: Slot,
    pub edition: Edition,
    pub database_type: String,
    /// `DB-IP`, `MaxMind` or `other`.
    pub vendor: String,
    pub description: String,
    #[serde(with = "time::serde::rfc3339")]
    pub built: OffsetDateTime,
    pub ip_version: u16,
    pub node_count: u32,
    pub size: u64,
    pub attribution: Option<Attribution>,
}

/// Databases older than this many days get a warning.
pub const STALE_DAYS: i64 = 60;

impl DbInfo {
    pub fn age_days(&self, now: OffsetDateTime) -> i64 {
        (now - self.built).whole_days().max(0)
    }

    pub fn stale(&self, now: OffsetDateTime) -> bool {
        self.age_days(now) > STALE_DAYS
    }
}

/// A location answer from a city or country database.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Place {
    pub country_iso_code: Option<String>,
    pub country_name: Option<String>,
    pub city_name: Option<String>,
    pub region_name: Option<String>,
    pub continent_code: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

/// An autonomous system answer.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AsInfo {
    pub number: Option<u32>,
    pub organization: Option<String>,
}

pub struct GeoDb {
    reader: Reader<Vec<u8>>,
    pub info: DbInfo,
}

fn vendor_of(database_type: &str, description: &str) -> (&'static str, Option<Attribution>) {
    let t = database_type.to_ascii_lowercase();
    let d = description.to_ascii_lowercase();
    if t.starts_with("dbip") || d.contains("db-ip") {
        (
            "DB-IP",
            Some(Attribution {
                text: "IP geolocation by DB-IP".into(),
                url: "https://db-ip.com".into(),
                license: "CC BY 4.0".into(),
            }),
        )
    } else if t.starts_with("geolite2") || t.starts_with("geoip2") {
        (
            "MaxMind",
            Some(Attribution {
                text: "This product includes GeoLite2 data created by MaxMind".into(),
                url: "https://www.maxmind.com".into(),
                license: "MaxMind GeoLite2 EULA".into(),
            }),
        )
    } else {
        ("other", None)
    }
}

/// An address every real database answers, to prove records decode.
const PROBES: [&str; 3] = ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"];

impl GeoDb {
    /// Opens and checks a database: the MaxMind DB format 2, a city, country
    /// or ASN type, a sane build date, and records that decode as that type.
    pub fn from_bytes(bytes: Vec<u8>, now: OffsetDateTime) -> Result<GeoDb, GeoError> {
        let size = bytes.len() as u64;
        let reader = Reader::from_source(bytes)
            .map_err(|e| GeoError::Invalid(format!("not a MaxMind DB file: {e}")))?;
        let m = reader.metadata();
        if m.binary_format_major_version != 2 {
            return Err(GeoError::Invalid(format!(
                "format version {} is not supported",
                m.binary_format_major_version
            )));
        }
        if !matches!(m.ip_version, 4 | 6) {
            return Err(GeoError::Invalid(format!(
                "IP version {} is not 4 or 6",
                m.ip_version
            )));
        }
        let edition = Edition::from_type(&m.database_type).ok_or_else(|| {
            GeoError::Invalid(format!(
                "database type {:?} is not a city, country or ASN database",
                m.database_type
            ))
        })?;
        let built = OffsetDateTime::from_unix_timestamp(m.build_epoch as i64)
            .map_err(|_| GeoError::Invalid("the build date is out of range".into()))?;
        if built.year() < 2010 || built > now + time::Duration::days(2) {
            return Err(GeoError::Invalid(format!(
                "the build date {} is not believable",
                built.date()
            )));
        }
        let description = m
            .description
            .get("en")
            .or_else(|| m.description.values().next())
            .cloned()
            .unwrap_or_default();
        let (vendor, attribution) = vendor_of(&m.database_type, &description);
        let info = DbInfo {
            slot: edition.slot(),
            edition,
            database_type: m.database_type.clone(),
            vendor: vendor.into(),
            description,
            built,
            ip_version: m.ip_version,
            node_count: m.node_count,
            size,
            attribution,
        };
        let db = GeoDb { reader, info };
        for p in PROBES {
            let ip: IpAddr = p.parse().expect("probe address");
            if ip.is_ipv6() && db.info.ip_version == 4 {
                continue;
            }
            db.decode(ip).map_err(|e| {
                GeoError::Invalid(format!("records do not decode as {edition:?}: {e}"))
            })?;
        }
        Ok(db)
    }

    fn decode(
        &self,
        ip: IpAddr,
    ) -> Result<(Option<Place>, Option<AsInfo>), maxminddb::MaxMindDbError> {
        let r = self.reader.lookup(ip)?;
        if !r.has_data() {
            return Ok((None, None));
        }
        Ok(match self.info.edition {
            Edition::Asn => (
                None,
                r.decode::<geoip2::Asn>()?.map(|a| AsInfo {
                    number: a.autonomous_system_number,
                    organization: a.autonomous_system_organization.map(str::to_owned),
                }),
            ),
            Edition::City | Edition::Country => (r.decode::<geoip2::City>()?.map(place), None),
        })
    }

    /// The place of an address; `None` when the database has no record. An
    /// IPv6 address in an IPv4 database has none.
    pub fn place(&self, ip: IpAddr) -> Option<Place> {
        if ip.is_ipv6() && self.info.ip_version == 4 {
            return None;
        }
        self.decode(ip).ok().and_then(|(p, _)| p)
    }

    pub fn asn(&self, ip: IpAddr) -> Option<AsInfo> {
        if ip.is_ipv6() && self.info.ip_version == 4 {
            return None;
        }
        self.decode(ip).ok().and_then(|(_, a)| a)
    }
}

fn place(c: geoip2::City<'_>) -> Place {
    let own = |s: Option<&str>| s.filter(|s| !s.is_empty()).map(str::to_owned);
    Place {
        country_iso_code: own(c.country.iso_code),
        country_name: own(c.country.names.english),
        city_name: own(c.city.names.english),
        region_name: own(c.subdivisions.first().and_then(|s| s.names.english)),
        continent_code: own(c.continent.code),
        lat: c.location.latitude,
        lon: c.location.longitude,
    }
}
