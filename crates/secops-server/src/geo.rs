//! IP geolocation in the server: the `[geo]` section, the databases and their
//! inbox, enrichment and geo detections on the ingest path, and the timer
//! that picks up dropped files and saves the detection baselines.

use crate::config::Config;
use anyhow::Context;
use secops_core::Event;
use secops_geo::{DetectConfig, Detector, Enricher, GeoFiles, Locator, Ranges};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use time::OffsetDateTime;

/// Largest upload `POST /api/geo/databases` takes (a City database is 130 MB unpacked).
pub const UPLOAD_LIMIT: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeoConfig {
    /// Folder an admin drops `.mmdb` and `.mmdb.gz` files into; `data_dir/geo/inbox` when unset.
    pub inbox: Option<PathBuf>,
    /// Add geo fields to events at ingest.
    pub enrich: bool,
    /// Address fields enriched beyond src_ip, dst_ip, source.ip, destination.ip, client.ip and server.ip.
    pub fields: Vec<String>,
    /// Addresses the lookup cache keeps.
    pub cache_size: usize,
    /// Where this network is, so the map can draw outbound traffic from it.
    pub home: Option<Home>,
    /// The documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
    /// 2001:db8::/32) count as internal; only fixture tests turn this off.
    pub documentation_internal: bool,
    /// Lets an admin download DB-IP's Lite databases from the admin page.
    pub fetch_enabled: bool,
    /// Where the fetch helper downloads from.
    pub fetch_base: String,
    pub detect: DetectConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Home {
    pub lat: f64,
    pub lon: f64,
    /// ISO 3166 two-letter code.
    pub country: String,
}

impl Default for GeoConfig {
    fn default() -> Self {
        GeoConfig {
            inbox: None,
            enrich: true,
            fields: Vec::new(),
            cache_size: secops_geo::DEFAULT_CACHE,
            home: None,
            documentation_internal: true,
            fetch_enabled: false,
            fetch_base: secops_geo::fetch::DBIP_BASE.into(),
            detect: DetectConfig::default(),
        }
    }
}

impl GeoConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(h) = &self.home {
            anyhow::ensure!(
                (-90.0..=90.0).contains(&h.lat) && (-180.0..=180.0).contains(&h.lon),
                "geo.home lat must be within -90..90 and lon within -180..180"
            );
            anyhow::ensure!(
                h.country.len() == 2 && h.country.chars().all(|c| c.is_ascii_alphabetic()),
                "geo.home.country must be a two-letter country code"
            );
        }
        anyhow::ensure!(
            (1..=10_000_000).contains(&self.cache_size),
            "geo.cache_size must be between 1 and 10000000"
        );
        anyhow::ensure!(
            self.fetch_base.starts_with("https://") || self.fetch_base.starts_with("http://"),
            "geo.fetch_base must be an http or https URL"
        );
        self.detect.validate().map_err(|e| anyhow::anyhow!(e))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchReport {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub user: String,
    pub installed: Vec<String>,
    pub errors: Vec<String>,
}

pub struct GeoService {
    pub cfg: GeoConfig,
    pub locator: Arc<Locator>,
    pub files: GeoFiles,
    pub enricher: Enricher,
    pub detector: Detector,
    proxy: Option<String>,
    timeout: Duration,
    last_fetch: Mutex<Option<FetchReport>>,
}

impl GeoService {
    /// Opens the databases in `data_dir/geo` and the detection baselines.
    /// The operator's home networks (`ndr.home_nets`) count as internal.
    pub fn start(cfg: &Config, db_path: &Path) -> anyhow::Result<Arc<GeoService>> {
        let g = cfg.geo.clone();
        let home_nets = cfg.ndr.analytics()?.home_nets;
        let locator = Arc::new(Locator::new(
            Ranges::new(g.documentation_internal, home_nets),
            g.cache_size,
        ));
        let dir = cfg.data_dir.join("geo");
        let inbox = g.inbox.clone().unwrap_or_else(|| dir.join("inbox"));
        std::fs::create_dir_all(&inbox)
            .with_context(|| format!("creating the geo inbox {}", inbox.display()))?;
        let files = GeoFiles::open(dir, Some(inbox), locator.clone(), OffsetDateTime::now_utc())?;
        let l = locator.clone();
        secops_query::set_geoip(Arc::new(move |ip: &str, attr: &str| l.attribute(ip, attr)));
        let detector = Detector::new(crate::db::open(db_path)?, g.detect.clone())?;
        Ok(Arc::new(GeoService {
            enricher: Enricher::new(&g.fields),
            locator,
            files,
            detector,
            proxy: cfg.intel.proxy.clone(),
            timeout: Duration::from_secs(cfg.intel.fetch_timeout_seconds.max(300)),
            last_fetch: Mutex::new(None),
            cfg: g,
        }))
    }

    /// Adds geo fields and the geo detection tags to one event at ingest.
    pub fn enrich(&self, ev: &mut Event) {
        if !self.cfg.enrich || !self.locator.has_data() {
            return;
        }
        let found = self.enricher.enrich(&self.locator, ev);
        self.detector.observe(ev, self.enricher.targets(), &found);
    }

    pub fn flush(&self) {
        if let Err(e) = self.detector.flush() {
            tracing::warn!(error = %e, "saving the geo detection baselines failed");
        }
    }

    /// The admin page's view.
    pub fn status(&self, now: OffsetDateTime) -> Value {
        let dbs = self.files.status(now);
        let mut warnings = Vec::new();
        let mut attribution = Vec::new();
        for s in &dbs {
            match &s.active {
                Some(a) => {
                    if s.stale {
                        warnings.push(format!(
                            "The {} database ({}) was built {} days ago; refresh it monthly.",
                            s.slot.as_str(),
                            a.database_type,
                            s.age_days.unwrap_or_default()
                        ));
                    }
                    if let Some(at) = &a.attribution
                        && !attribution.contains(at)
                    {
                        attribution.push(at.clone());
                    }
                }
                None => warnings.push(format!(
                    "No {} database is installed{}.",
                    s.slot.as_str(),
                    s.error.as_ref().map_or(String::new(), |e| format!(": {e}"))
                )),
            }
        }
        let st = self.locator.stats();
        json!({
            "databases": dbs,
            "attribution": attribution,
            "warnings": warnings,
            "stale_days": secops_geo::STALE_DAYS,
            "inbox": self.files.inbox().map(|p| p.display().to_string()),
            "enrich": {
                "enabled": self.cfg.enrich,
                "fields": self.enricher.targets().iter().map(|t| &t.field).collect::<Vec<_>>(),
                "cache_size": self.cfg.cache_size,
                "lookups": st.lookups, "cache_hits": st.cache_hits, "internal": st.internal, "found": st.found,
            },
            "home": self.cfg.home,
            "fetch": {
                "enabled": self.cfg.fetch_enabled,
                "proxy": self.proxy.is_some(),
                "last": *self.last_fetch.lock().unwrap_or_else(PoisonError::into_inner),
            },
            "detect": {
                "deny_countries": self.cfg.detect.deny_countries,
                "new_country_learning_days": self.cfg.detect.new_country_learning_days,
                "travel_max_speed_kmh": self.cfg.detect.travel_max_speed_kmh,
                "travel_min_distance_km": self.cfg.detect.travel_min_distance_km,
                "hosting_asns": self.cfg.detect.hosting_asns.len(),
                "hosting_orgs": self.cfg.detect.hosting_orgs.len(),
                "hosting_watch": self.cfg.detect.hosting_watch,
            },
        })
    }

    /// Downloads and installs DB-IP's City Lite and ASN Lite; blocking.
    pub fn fetch(&self, user: &str) -> FetchReport {
        let opts = secops_geo::fetch::FetchOptions {
            base: self.cfg.fetch_base.clone(),
            proxy: self.proxy.clone(),
            timeout: self.timeout,
        };
        let now = OffsetDateTime::now_utc();
        let mut report = FetchReport {
            time: now,
            user: user.to_owned(),
            installed: Vec::new(),
            errors: Vec::new(),
        };
        for kind in ["city", "asn"] {
            match secops_geo::fetch::fetch_dbip(kind, now.date(), &opts).and_then(
                |(name, bytes)| {
                    self.files
                        .install(bytes, &format!("fetch {name} by {user}"), now)
                        .map(|i| format!("{name} ({}, built {})", i.database_type, i.built.date()))
                },
            ) {
                Ok(s) => report.installed.push(s),
                Err(e) => report.errors.push(format!("{kind}: {e}")),
            }
        }
        *self
            .last_fetch
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(report.clone());
        report
    }
}

/// Every minute: installs files dropped into the inbox and saves the baselines.
pub fn tick(app: &crate::App) {
    for (name, r) in app.geo.files.scan_inbox(OffsetDateTime::now_utc()) {
        match r {
            Ok(i) => app.audit(
                "system",
                "geo.install",
                &name,
                &format!(
                    "{} built {} from the inbox",
                    i.database_type,
                    i.built.date()
                ),
            ),
            Err(e) => app.audit("system", "geo.refused", &name, &e.to_string()),
        }
    }
    app.geo.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_section_defaults_to_enrichment_on_and_fetching_off() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.geo.enrich && !cfg.geo.fetch_enabled && cfg.geo.home.is_none());
        let cfg: Config = toml::from_str(
            "[geo]\nfields = [\"remote_addr\"]\n[geo.home]\nlat = 47.6\nlon = -122.3\ncountry = \"US\"\n[geo.detect]\ndeny_countries = [\"KP\"]\n",
        )
        .unwrap();
        cfg.geo.validate().unwrap();
        assert_eq!(cfg.geo.home.unwrap().country, "US");
        let bad: Config =
            toml::from_str("[geo.home]\nlat = 95.0\nlon = 0.0\ncountry = \"US\"\n").unwrap();
        assert!(bad.geo.validate().is_err());
        let bad: Config = toml::from_str("[geo.detect]\ndeny_countries = [\"Korea\"]\n").unwrap();
        assert!(bad.geo.validate().is_err());
    }

    #[test]
    fn the_deploy_sample_has_geo_with_fetching_off() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/secops/config.toml");
        let cfg = Config::load(&p).unwrap();
        assert!(!cfg.geo.fetch_enabled);
        assert_eq!(
            cfg.geo.inbox.as_deref(),
            Some(Path::new("/srv/airgap-secops/geo"))
        );
    }
}
