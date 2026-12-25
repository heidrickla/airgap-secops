//! Noise reduction in the running server (secops-filter wired in): ingest
//! filters between enrichment and storage, known-good tags before detection,
//! alert suppression and throttling in [`App::raise`], edge filters pushed
//! through the fleet policy, and the counters behind the Noise page.
//!
//! The seams in `app.rs` are four calls: [`Noise::ingest`] on each batch,
//! [`App::noise_suppress`] and [`App::noise_throttled`] on each alert,
//! [`App::noise_raised`] once an alert is in an incident, and
//! [`App::noise_tick`] every minute (counters, aggregates whose window ended,
//! the learned baseline in [`baseline`]).

pub mod api;
pub mod baseline;

use crate::app::App;
use rusqlite::{Connection, OptionalExtension};
use secops_core::{Alert, Entity, Event};
use secops_filter::baseline::BaselineConfig;
use secops_filter::insight::Volume;
use secops_filter::{AlertScreen, IngestFilters, KnownGood, ingest, knowngood, suppress};
use secops_ndr::analytics::NetAnalytics;
use serde::Deserialize;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use time::OffsetDateTime;
use uuid::Uuid;

/// `[noise]` in config.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoiseConfig {
    /// Ingest filters, suppressions and throttles take effect. Known-good tags
    /// are added either way, since rules read them.
    pub enabled: bool,
    /// Installs the shipped filters once (only the systemd user-session one is on).
    pub install_defaults: bool,
    /// A throttle window for every rule without its own; 0 is none.
    pub throttle_default_seconds: u64,
    /// False-positive incidents on one rule and entity before a suppression is suggested.
    pub suggest_min_false_positives: u64,
    /// Stored events a filter dry run reads at most.
    pub dry_run_max_events: u64,
    /// Days of hourly hit and volume counters kept.
    pub keep_days: u32,
    /// Systems most of the network talks to, as `kind:value` (`ip:10.0.10.5`, `host:proxy`):
    /// sharing one of them never puts two alerts in the same incident.
    pub shared_entities: Vec<String>,
    /// Suppressions learned from steady alert noise (`[noise.baseline]`).
    pub baseline: BaselineConfig,
}

impl NoiseConfig {
    /// `shared_entities` as entities; an entry that is not `kind:value` is an error.
    pub fn shared(&self) -> Result<Vec<Entity>, String> {
        self.shared_entities
            .iter()
            .map(|v| {
                Entity::parse(v).ok_or_else(|| {
                    format!(
                        "noise.shared_entities: {v:?} is not kind:value, for example ip:10.0.10.5"
                    )
                })
            })
            .collect()
    }
}

impl Default for NoiseConfig {
    fn default() -> Self {
        NoiseConfig {
            enabled: true,
            install_defaults: true,
            throttle_default_seconds: 0,
            suggest_min_false_positives: 3,
            dry_run_max_events: 200_000,
            keep_days: 30,
            shared_entities: Vec::new(),
            baseline: BaselineConfig::default(),
        }
    }
}

pub struct Noise {
    pub cfg: NoiseConfig,
    /// `cfg.shared_entities`, parsed.
    pub shared: Vec<Entity>,
    pub filters: IngestFilters,
    pub screen: AlertScreen,
    known_good: RwLock<Arc<KnownGood>>,
    pub volume: Volume,
    last_prune: Mutex<Option<OffsetDateTime>>,
    pub(crate) baseline: baseline::BaselineState,
}

impl Noise {
    /// Creates the tables, installs the shipped defaults once and loads
    /// everything, feeding the address entries to the network analytics.
    pub fn open(
        conn: &Connection,
        cfg: &NoiseConfig,
        ndr: &NetAnalytics,
        now: OffsetDateTime,
    ) -> anyhow::Result<Noise> {
        secops_filter::init(conn)?;
        if cfg.install_defaults {
            let n = ingest::install_defaults(conn, now)?;
            if n > 0 {
                tracing::info!(filters = n, "shipped noise filters installed");
            }
        }
        let noise = Noise {
            cfg: cfg.clone(),
            shared: cfg.shared().map_err(anyhow::Error::msg)?,
            filters: IngestFilters::new(),
            screen: AlertScreen::new(),
            known_good: RwLock::new(Arc::new(KnownGood::default())),
            volume: Volume::default(),
            last_prune: Mutex::new(None),
            baseline: baseline::BaselineState::default(),
        };
        noise.reload(conn, ndr, now)?;
        noise.baseline.started(now);
        Ok(noise)
    }

    /// Re-reads filters, suppressions, throttles and known-good lists.
    pub fn reload(
        &self,
        conn: &Connection,
        ndr: &NetAnalytics,
        now: OffsetDateTime,
    ) -> anyhow::Result<()> {
        for (id, why) in self.filters.set_rules(ingest::list(conn)?) {
            tracing::warn!(filter = %id, error = %why, "ingest filter skipped");
        }
        for (id, why) in self.screen.set_suppressions(suppress::list(conn)?) {
            tracing::warn!(suppression = %id, error = %why, "suppression skipped");
        }
        self.screen.set_throttles(suppress::list_throttles(conn)?);
        self.baseline
            .set_overrides(secops_filter::baseline::rule_overrides(conn)?);
        self.reload_known_good(conn, ndr, now)
    }

    pub fn reload_known_good(
        &self,
        conn: &Connection,
        ndr: &NetAnalytics,
        now: OffsetDateTime,
    ) -> anyhow::Result<()> {
        let kg = knowngood::load(conn, now)?;
        let nets = secops_ndr::analytics::parse_nets(&kg.networks())
            .map_err(|e| anyhow::anyhow!("known-good networks: {e}"))?;
        ndr.set_extra_known_good(nets);
        *self
            .known_good
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(kg);
        Ok(())
    }

    pub fn known_good(&self) -> Arc<KnownGood> {
        self.known_good
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Tags known-good hits, then runs the ingest filters. What comes back
    /// goes on to storage and detection.
    pub fn ingest(&self, mut events: Vec<Event>, now: OffsetDateTime) -> Vec<Event> {
        let kg = self.known_good();
        if !kg.is_empty() {
            for e in &mut events {
                kg.tag(e);
            }
        }
        if !self.cfg.enabled {
            return events;
        }
        self.filters.apply(events, &kg, now)
    }
}

fn incident_open(conn: &Connection, id: Uuid) -> bool {
    conn.query_row(
        "SELECT closed IS NULL FROM case_incidents WHERE id = ?1",
        [id.to_string()],
        |r| r.get::<_, bool>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(false)
}

impl App {
    /// The triggering events of an alert, from the store.
    pub(crate) fn alert_events(&self, ids: &[Uuid]) -> Vec<Event> {
        self.alert_events_in(ids, &[])
    }

    /// The triggering events of an alert: from `batch` (events of the batch
    /// being detected on, which the store has not committed yet), else from
    /// the store.
    pub(crate) fn alert_events_in(&self, ids: &[Uuid], batch: &[Event]) -> Vec<Event> {
        ids.iter()
            .filter_map(|id| {
                batch
                    .iter()
                    .find(|e| e.id == *id)
                    .cloned()
                    .or_else(|| self.store.get(*id).ok().flatten())
            })
            .collect()
    }

    /// When a suppression covers the alert, keeps it as suppressed (its own
    /// table and a `kind=alert suppressed=true` event) and returns true: it
    /// adds no risk and goes to no incident, queue or playbook. `batch` holds
    /// the in-flight events the alert may have come from: conditions on
    /// triggering-event fields read them there, since the store has not
    /// committed them yet.
    pub(crate) fn noise_suppress(
        &self,
        alert: &Alert,
        batch: &[Event],
        now: OffsetDateTime,
    ) -> bool {
        if !self.noise.cfg.enabled {
            return false;
        }
        let kg = self.noise.known_good();
        let Some(id) = self.noise.screen.suppressed_by(
            alert,
            &|ids| self.alert_events_in(ids, batch),
            &kg,
            now,
        ) else {
            return false;
        };
        let stored = suppress::store_suppressed(&self.db(), alert, &id);
        match stored {
            Ok(true) => {
                let mut e = crate::app::alert_event(alert);
                e.fields.insert("suppressed".into(), "true".into());
                e.fields.insert("status".into(), "suppressed".into());
                e.fields.insert("suppression_id".into(), id.clone());
                if let Err(err) = self.store.append(&[e]) {
                    tracing::error!(error = %err, "suppressed alert event not stored");
                }
                tracing::debug!(rule = %alert.rule_id, suppression = %id, "alert suppressed");
            }
            Ok(false) => {}
            Err(err) => {
                tracing::error!(error = %err, rule = %alert.rule_id, "suppressed alert not kept")
            }
        }
        true
    }

    fn throttle_window(&self, rule: &str) -> u64 {
        if !self.noise.cfg.enabled {
            return 0;
        }
        self.noise
            .screen
            .throttle_secs(rule, self.noise.cfg.throttle_default_seconds)
    }

    /// When the alert repeats an open one of the same rule and entities in
    /// its throttle window, counts it there and returns that alert's id. The repeat is
    /// kept as a `kind=alert suppressed=true throttled=true` event.
    pub(crate) fn noise_throttled(&self, alert: &Alert, now: OffsetDateTime) -> Option<Uuid> {
        let window = self.throttle_window(&alert.rule_id);
        if window == 0 {
            return None;
        }
        let r = {
            let conn = self.db();
            suppress::throttle_repeat(&conn, alert, window, &|i| incident_open(&conn, i), now)
        };
        match r {
            Ok(Some((into, count))) => {
                let mut e = crate::app::alert_event(alert);
                e.fields.insert("suppressed".into(), "true".into());
                e.fields.insert("status".into(), "throttled".into());
                e.fields.insert("throttled".into(), "true".into());
                e.fields.insert("throttled_into".into(), into.to_string());
                e.fields.insert("throttle.count".into(), count.to_string());
                e.fields.insert(
                    "suppression_id".into(),
                    format!("throttle:{}", alert.rule_id),
                );
                if let Err(err) = self.store.append(&[e]) {
                    tracing::error!(error = %err, "throttled alert event not stored");
                }
                Some(into)
            }
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(error = %err, rule = %alert.rule_id, "throttle check failed");
                None
            }
        }
    }

    /// An alert went into an incident: its throttle window starts.
    pub(crate) fn noise_raised(&self, alert: &Alert, incident: Uuid, now: OffsetDateTime) {
        let window = self.throttle_window(&alert.rule_id);
        if window == 0 {
            return;
        }
        if let Err(e) = suppress::throttle_start(&self.db(), alert, incident, window, now) {
            tracing::warn!(error = %e, rule = %alert.rule_id, "throttle window not started");
        }
    }

    /// Every minute: aggregates whose window ended go to storage and
    /// detection, counters are saved, expired known-good entries drop out,
    /// and once an hour old counters go.
    pub(crate) fn noise_tick(&self) {
        let now = OffsetDateTime::now_utc();
        let due = self.noise.filters.flush_due(now);
        if !due.is_empty() {
            self.store_and_detect(due, Vec::new());
        }
        self.baseline_tick(now);
        self.noise_save_counters();
        if let Err(e) = self.noise.reload_known_good(&self.db(), &self.ndr, now) {
            tracing::warn!(error = %format!("{e:#}"), "known-good reload failed");
        }
        let prune = {
            let mut last = self
                .noise
                .last_prune
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let due = last.is_none_or(|t| now - t >= time::Duration::hours(1));
            if due {
                *last = Some(now);
            }
            due
        };
        if prune {
            let before = now - time::Duration::days(i64::from(self.noise.cfg.keep_days.max(1)));
            let conn = self.db();
            let r = ingest::prune_hits(&conn, before)
                .and_then(|_| secops_filter::insight::prune_volume(&conn, before))
                .and_then(|_| suppress::prune_windows(&conn, before));
            if let Err(e) = r {
                tracing::warn!(error = %e, "noise counter prune failed");
            }
        }
    }

    pub(crate) fn noise_save_counters(&self) {
        let hits = self.noise.filters.take_hits();
        let conn = self.db();
        if !hits.is_empty()
            && let Err(e) = ingest::save_hits(&conn, &hits)
        {
            tracing::warn!(error = %e, "filter hit counts not saved");
        }
        if let Err(e) = self.noise.volume.flush(&conn) {
            tracing::warn!(error = %e, "noise volume counts not saved");
        }
    }

    /// Releases every held aggregate now (at shutdown, or on request).
    pub fn noise_flush(&self) -> usize {
        let held = self.noise.filters.flush_all();
        let n = held.len();
        if n > 0 {
            self.store_and_detect(held, Vec::new());
        }
        self.noise_save_counters();
        n
    }

    /// After a filter, suppression or throttle change.
    pub(crate) fn noise_reload(&self) -> anyhow::Result<()> {
        self.noise
            .reload(&self.db(), &self.ndr, OffsetDateTime::now_utc())
    }
}
