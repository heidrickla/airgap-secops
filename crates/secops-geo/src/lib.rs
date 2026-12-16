//! secops-geo: IP geolocation that works with the network unplugged.
//!
//! MaxMind-format (`.mmdb`) city, country and ASN databases on disk, DB-IP's
//! free Lite files by default and MaxMind GeoLite2 just as well, answer
//! lookups ([`Locator`]); [`GeoFiles`] checks, swaps and rolls them back;
//! [`Enricher`] adds ECS geo fields to events at ingest; [`Detector`] tags
//! events for the geo rules; [`map`] sums traffic for the Traffic map. No data
//! ships with the code: [`writer`] builds fixture databases for tests.

pub mod db;
pub mod detect;
pub mod enrich;
pub mod fetch;
pub mod files;
pub mod locator;
pub mod map;
pub mod ranges;
pub mod writer;

#[cfg(test)]
mod tests;

pub use db::{Attribution, DbInfo, Edition, GeoDb, STALE_DAYS, Slot};
pub use detect::{DetectConfig, Detector, distance_km};
pub use enrich::{DEFAULT_FIELDS, Enricher, Found, Target};
pub use files::{GeoFiles, Installed, SlotStatus};
pub use locator::{DEFAULT_CACHE, GeoInfo, Locator, Lookup, LookupStats};
pub use map::{MapFilter, MapResult, Traffic};
pub use ranges::Ranges;

#[derive(Debug, thiserror::Error)]
pub enum GeoError {
    /// The file is not a usable database; nothing was changed.
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
    #[error("download failed: {0}")]
    Fetch(String),
}
