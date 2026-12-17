//! Threat intelligence work of the running server: the feed scheduler, the periodic rescore
//! and purge, pattern hunt retrohunts, the covered technique set, and the functions the
//! endpoint and agent policy code calls (YARA rules, package vulnerability matching).

use crate::app::{App, Job};
use secops_core::TimeRange;
use secops_intel::hunts::{Pattern, search_events};
use secops_intel::{Coverage, FetchOptions, RunOutcome, VulnHit, YaraRule};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use time::OffsetDateTime;

/// Set while the scheduler's feed batch runs, so ticks never overlap.
static FEEDS_RUNNING: AtomicBool = AtomicBool::new(false);
/// Expired indicators are deleted this long after they expire.
pub const EXPIRED_GRACE: time::Duration = time::Duration::days(90);
/// Unmarked sightings older than this are deleted; marked ones stay.
pub const SIGHTING_DAYS: i64 = 90;
/// Stored events a pattern hunt's retrohunt checks at most.
const RETRO_LIMIT: usize = 200_000;

impl App {
    /// The feed download settings from `[intel]`.
    pub fn fetch_options(&self) -> FetchOptions {
        FetchOptions {
            proxy: self.cfg.intel.proxy.clone(),
            timeout: Duration::from_secs(self.cfg.intel.fetch_timeout_seconds),
            ..FetchOptions::default()
        }
    }

    /// The ATT&CK techniques the enabled detection rules name, with how many rules name each:
    /// the coverage input of the actor, malware and matrix views.
    pub fn covered_techniques(&self) -> Coverage {
        let engine = self.engine();
        Coverage::from_ids(
            engine
                .rules()
                .into_iter()
                .filter(|r| r.enabled)
                .flat_map(|r| r.techniques.iter().map(|t| t.id.clone()))
                .chain(self.sigma.technique_ids()),
        )
    }

    /// Enabled YARA hunts for the endpoint agent policy.
    pub fn yara_rules(&self) -> secops_intel::Result<Vec<YaraRule>> {
        self.intel.enabled_yara_rules()
    }

    /// Vulnerabilities in an agent's package inventory, KEV entries first. `os_family` is
    /// `arch` or `debian:<codename>`.
    pub fn match_packages(
        &self,
        os_family: &str,
        packages: &[(String, String)],
    ) -> secops_intel::Result<Vec<VulnHit>> {
        self.intel.match_packages(os_family, packages)
    }

    /// Runs one feed now (blocking) and applies what it brought: a new matcher snapshot and a
    /// retrohunt for new indicators.
    pub fn run_feed_now(&self, name: &str) -> secops_intel::Result<RunOutcome> {
        let out = self
            .intel
            .run_feed(name, &self.fetch_options(), OffsetDateTime::now_utc())?;
        tracing::info!(feed = %out.feed, status = %out.status, added = out.added, updated = out.updated,
            objects = out.objects, vulns = out.vulns, "intel feed ran");
        if out.status != "not_modified" {
            self.intel_changed(out.report.new_iocs.clone());
        }
        Ok(out)
    }

    /// The scheduler's work: every enabled feed whose time has come, one after another.
    fn run_due_feeds(&self) {
        if !self.cfg.intel.feeds_enabled {
            return;
        }
        let due = match self.intel.due_subscriptions(OffsetDateTime::now_utc()) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "listing due intel feeds failed");
                return;
            }
        };
        for f in due {
            if let Err(e) = self.run_feed_now(&f.name) {
                tracing::warn!(feed = %f.name, error = %e, "intel feed did not run");
            }
        }
    }

    /// Hourly: scores recomputed (decay moves with time), long-expired indicators and old
    /// unmarked sightings deleted, the matcher rebuilt.
    pub(crate) fn rescore_intel(&self) {
        let now = OffsetDateTime::now_utc();
        match self.intel.rescore(now, secops_intel::score::Rescore::All) {
            Ok(n) => tracing::debug!(rescored = n, "intel rescored"),
            Err(e) => tracing::warn!(error = %e, "intel rescore failed"),
        }
        if let Err(e) = self
            .intel
            .prune_sightings(now - time::Duration::days(SIGHTING_DAYS))
        {
            tracing::warn!(error = %e, "sighting prune failed");
        }
        self.intel_changed(Vec::new());
    }

    /// Searches the retained events for a pattern hunt and raises one alert per host.
    pub(crate) fn hunt_pattern(&self, id: i64) {
        let hunt = match self.intel.hunt(id) {
            Ok(Some(h)) if h.enabled => h,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(hunt = id, error = %e, "hunt not readable");
                return;
            }
        };
        let pattern = match Pattern::compile(&hunt.query, &hunt.conditions) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(hunt = id, error = %e, "hunt does not compile");
                return;
            }
        };
        if let Err(e) = self.store.commit() {
            tracing::warn!(error = %e, "commit before hunt retrohunt failed");
        }
        let now = OffsetDateTime::now_utc();
        let range = TimeRange {
            from: now - time::Duration::days(i64::from(self.cfg.retention_days)),
            to: now,
        };
        match search_events(&self.store, &pattern, range, RETRO_LIMIT, Some(&hunt), now) {
            Ok(found) => {
                tracing::info!(
                    hunt = id,
                    hits = found.hits,
                    scanned = found.scanned,
                    "hunt retrohunt done"
                );
                self.raise(found.alerts);
            }
            Err(e) => tracing::warn!(hunt = id, error = %e, "hunt retrohunt failed"),
        }
    }

    /// Queues a pattern hunt's retrohunt.
    pub fn queue_hunt(&self, id: i64) {
        self.queue(Job::HuntPattern(id));
    }
}

/// The scheduler tick: starts the due feeds on a blocking thread and returns at once, so a
/// slow download never holds the other timers.
pub(crate) fn tick_feeds(app: &Arc<App>) {
    if !app.cfg.intel.feeds_enabled || FEEDS_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    /// Clears the flag however the batch ends, a panic included.
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            FEEDS_RUNNING.store(false, Ordering::Release);
        }
    }
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let _done = Done;
        a.run_due_feeds();
    });
}
