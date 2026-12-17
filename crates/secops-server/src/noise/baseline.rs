//! The learned baseline in the running server (secops-filter's `baseline`):
//! counting alerts of eligible rules as they are raised, the guard's view of
//! the indicator store, geolocation, containment and deception, the
//! per-minute check of active entries and the learning run, and what a
//! revocation does (audit, one alert through the normal alert and notify
//! path, the screen reloaded).

use crate::app::App;
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Entity, EntityKind, Event};
use secops_filter::baseline::{self, Facts, Mode, Revocation, RunReport, Scope};
use secops_geo::Lookup;
use secops_intel::Snapshot;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// How long the guard's copy of the indicators lives before it is read again.
const INTEL_TTL: Duration = Duration::minutes(10);

/// The intel snapshot the guard matches against: every active indicator,
/// whatever its score, and whether there were any.
#[derive(Clone)]
pub(crate) struct IntelView {
    pub snapshot: Arc<Snapshot>,
    pub count: usize,
}

#[derive(Default)]
pub(crate) struct BaselineState {
    overrides: RwLock<Arc<HashMap<String, bool>>>,
    intel: Mutex<Option<(OffsetDateTime, IntelView)>>,
    last_run: Mutex<Option<OffsetDateTime>>,
    last_report: Mutex<Option<(OffsetDateTime, RunReport)>>,
    /// Serializes runs, checks and the API's approve and revoke.
    pub(crate) lock: Mutex<()>,
}

impl BaselineState {
    pub(crate) fn set_overrides(&self, o: HashMap<String, bool>) {
        *self
            .overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(o);
    }

    pub(crate) fn overrides(&self) -> Arc<HashMap<String, bool>> {
        self.overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The first learning run comes one interval after start; active
    /// entries are guarded from the first minute.
    pub(crate) fn started(&self, now: OffsetDateTime) {
        *self.last_run.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
    }

    /// Indicators changed: the guard reads them again at its next check.
    pub(crate) fn intel_changed(&self) {
        *self.intel.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub(crate) fn last_report(&self) -> Option<(OffsetDateTime, RunReport)> {
        self.last_report
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The guard's facts from the server's services.
pub(crate) struct ServerFacts<'a> {
    app: &'a App,
    conn: &'a Connection,
    intel: IntelView,
}

fn hit_text(e: &Entity, h: &secops_intel::Hit) -> String {
    format!(
        "{e} matches the active {} indicator {} from {}",
        h.ioc_type.as_str(),
        h.value,
        h.source
    )
}

impl Facts for ServerFacts<'_> {
    fn intel_active(&self) -> bool {
        self.intel.count > 0
    }

    fn intel(&self, e: &Entity) -> Option<String> {
        if self.intel.count == 0 {
            return None;
        }
        let v = e.value.clone();
        let hits = match e.kind {
            // An address is checked against address and network indicators,
            // a domain or host name against domain indicators and their parents.
            EntityKind::Ip => self
                .intel
                .snapshot
                .matches(&|f| (f == "src_ip").then(|| v.clone())),
            EntityKind::Domain | EntityKind::Host => self
                .intel
                .snapshot
                .matches(&|f| (f == "dns.query").then(|| v.clone())),
            _ => Vec::new(),
        };
        hits.first().map(|h| hit_text(e, h))
    }

    fn deception(&self, e: &Entity) -> Option<String> {
        let sql = match e.kind {
            EntityKind::Ip => {
                "SELECT time, summary FROM dcp_touches WHERE src_ip = ?1 ORDER BY time DESC LIMIT 1"
            }
            EntityKind::User => {
                "SELECT time, summary FROM dcp_touches WHERE lower(user) = ?1 ORDER BY time DESC LIMIT 1"
            }
            _ => return None,
        };
        let r: rusqlite::Result<Option<(i64, String)>> = self
            .conn
            .query_row(sql, [&e.value], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional();
        match r {
            Ok(Some((t, summary))) => Some(format!(
                "{e} touched a decoy at {}: {summary}",
                rfc3339(
                    OffsetDateTime::from_unix_timestamp(t).unwrap_or(OffsetDateTime::UNIX_EPOCH)
                )
            )),
            Ok(None) => None,
            // Fail closed: a check that cannot run refuses.
            Err(err) => Some(format!("{e}: deception touches could not be read: {err}")),
        }
    }

    fn contained(&self, e: &Entity, since: OffsetDateTime) -> Option<String> {
        if !matches!(
            e.kind,
            EntityKind::Ip | EntityKind::Host | EntityKind::Domain
        ) {
            return None;
        }
        // The address list is JSON; LIKE wildcards in the value are escaped.
        let escaped: String = e
            .value
            .chars()
            .flat_map(|c| match c {
                '%' | '_' | '\\' => vec!['\\', c],
                c => vec![c],
            })
            .collect();
        let quoted = format!("%\"{escaped}\"%");
        let r: rusqlite::Result<Option<(String, String, String)>> = self
            .conn
            .query_row(
                "SELECT action, state, reason FROM contain_actions
                 WHERE (ip = ?1 OR lower(target) = ?1 OR lower(domain) = ?1 OR lower(label) = ?1 OR addresses LIKE ?2 ESCAPE '\\')
                   AND (state IN ('active', 'pending') OR created >= ?3)
                 ORDER BY created DESC LIMIT 1",
                params![e.value, quoted, since.unix_timestamp()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional();
        match r {
            Ok(Some((action, state, reason))) => {
                Some(format!("{e} has a {action} record ({state}): {reason}"))
            }
            Ok(None) => None,
            Err(err) => Some(format!("{e}: containment records could not be read: {err}")),
        }
    }

    fn is_internal(&self, ip: IpAddr) -> bool {
        self.app.geo.locator.is_internal(ip)
    }

    fn geo_active(&self) -> bool {
        self.app.geo.locator.has_data()
    }

    fn geo(&self, ip: IpAddr) -> Option<String> {
        let Lookup::Public(Some(g)) = self.app.geo.locator.lookup(ip) else {
            return None;
        };
        let d = &self.app.geo.cfg.detect;
        if let Some(c) = &g.country_iso_code
            && d.deny_countries.iter().any(|x| x.eq_ignore_ascii_case(c))
        {
            return Some(format!("{ip} is in {c}, a denied country"));
        }
        if let Some(n) = g.as_number
            && d.hosting_asns.contains(&n)
        {
            return Some(format!("{ip} is in AS{n}, a hosting or anonymizer network"));
        }
        if let Some(o) = &g.as_organization {
            let lo = o.to_ascii_lowercase();
            if d.hosting_orgs
                .iter()
                .any(|h| !h.is_empty() && lo.contains(&h.to_ascii_lowercase()))
            {
                return Some(format!(
                    "{ip} belongs to {o}, a hosting or anonymizer network"
                ));
            }
        }
        None
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl App {
    fn baseline_on(&self) -> bool {
        self.noise.cfg.enabled && self.noise.cfg.baseline.mode != Mode::Off
    }

    /// The baseline scope of an alert of an eligible rule, and whether it is
    /// internal-only; None when the baseline is off or the rule is not eligible.
    pub(crate) fn baseline_scope(&self, alert: &Alert, batch: &[Event]) -> Option<(Scope, bool)> {
        if !self.baseline_on() || alert.entities.is_empty() {
            return None;
        }
        let o = self.noise.baseline.overrides();
        if !baseline::rule_eligibility(&alert.rule_id, &self.noise.cfg.baseline, &o).eligible {
            return None;
        }
        let network = alert.rule_id.starts_with("ndr.") || alert.rule_id.starts_with("ndr-");
        let events = if network {
            let ids: Vec<Uuid> = alert.event_ids.iter().take(3).copied().collect();
            self.alert_events_in(&ids, batch)
        } else {
            Vec::new()
        };
        let scope = Scope::of(alert, &events);
        let internal = scope.internal(&|ip| self.geo.locator.is_internal(ip));
        Some((scope, internal))
    }

    /// Counts the alert in its group; returns the group's id.
    pub(crate) fn baseline_observe(
        &self,
        alert: &Alert,
        scope: &Scope,
        internal: bool,
        suppressed: bool,
        now: OffsetDateTime,
    ) -> Option<String> {
        match baseline::observe(&self.db(), alert, scope, internal, suppressed, now) {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(error = %e, rule = %alert.rule_id, "baseline observation failed");
                None
            }
        }
    }

    pub(crate) fn baseline_link(&self, id: &str, incident: Uuid) {
        if let Err(e) = baseline::link_incident(&self.db(), id, incident) {
            tracing::warn!(error = %e, baseline = id, "baseline incident link failed");
        }
    }

    /// Every active indicator, read again after a change or every ten minutes.
    pub(crate) fn baseline_intel(&self, now: OffsetDateTime) -> IntelView {
        let mut cache = self
            .noise
            .baseline
            .intel
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((at, v)) = cache.as_ref()
            && now - *at < INTEL_TTL
        {
            return v.clone();
        }
        let view = match self.intel.active(now) {
            Ok(list) => IntelView {
                count: list.len(),
                snapshot: Arc::new(Snapshot::from_iocs(&list)),
            },
            Err(e) => {
                tracing::warn!(error = %e, "baseline guard could not read the indicators");
                IntelView {
                    count: 0,
                    snapshot: Arc::new(Snapshot::default()),
                }
            }
        };
        *cache = Some((now, view.clone()));
        view
    }

    pub(crate) fn baseline_facts<'a>(
        &'a self,
        conn: &'a Connection,
        intel: IntelView,
    ) -> ServerFacts<'a> {
        ServerFacts {
            app: self,
            conn,
            intel,
        }
    }

    /// Every minute: active entries are guarded; every `run_minutes` the
    /// learning run makes, proposes, renews and expires entries.
    pub(crate) fn baseline_tick(&self, now: OffsetDateTime) {
        if !self.noise.cfg.enabled {
            return;
        }
        let full = {
            let mut last = self
                .noise
                .baseline
                .last_run
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let every = Duration::minutes(i64::from(self.noise.cfg.baseline.run_minutes));
            let due = last.is_none_or(|t| now - t >= every);
            if due {
                *last = Some(now);
            }
            due
        };
        if full {
            if let Err(e) = self.baseline_run(now, "baseline") {
                tracing::warn!(error = %format!("{e:#}"), "baseline run failed");
            }
        } else {
            let revs = {
                let _g = self
                    .noise
                    .baseline
                    .lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if matches!(baseline::has_active(&self.db()), Ok(false)) {
                    return;
                }
                let intel = self.baseline_intel(now);
                let conn = self.db();
                let facts = self.baseline_facts(&conn, intel);
                baseline::check_active(&conn, &self.noise.cfg.baseline, &facts, now)
            };
            match revs {
                Ok(r) => self.baseline_revoked(r, now),
                Err(e) => tracing::warn!(error = %e, "baseline check failed"),
            }
        }
    }

    /// One learning run, its changes audited and revocations raised.
    pub(crate) fn baseline_run(
        &self,
        now: OffsetDateTime,
        user: &str,
    ) -> anyhow::Result<RunReport> {
        let rep = {
            let _g = self
                .noise
                .baseline
                .lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let intel = self.baseline_intel(now);
            let conn = self.db();
            let facts = self.baseline_facts(&conn, intel);
            baseline::run(&conn, &self.noise.cfg.baseline, &facts, now)?
        };
        for id in &rep.activated {
            self.audit(
                user,
                "noise.baseline.activate",
                id,
                "made automatically: steady and the guard passed",
            );
        }
        for id in &rep.expired {
            self.audit(user, "noise.baseline.expire", id, "not seen lately");
        }
        if !rep.proposed.is_empty() || !rep.refused.is_empty() {
            tracing::info!(
                proposed = rep.proposed.len(),
                refused = rep.refused.len(),
                "baseline candidates"
            );
        }
        let mut kept = rep.clone();
        kept.revoked = Vec::new();
        *self
            .noise
            .baseline
            .last_report
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((now, kept));
        let revs = rep.revoked.clone();
        if !rep.activated.is_empty() || !rep.expired.is_empty() || rep.renewed > 0 {
            self.noise_reload()?;
        }
        self.baseline_revoked(revs, now);
        Ok(rep)
    }

    /// Revoked entries: the screen drops them, each is audited and raises
    /// one alert (the normal alert path, so notify sees it).
    pub(crate) fn baseline_revoked(&self, revs: Vec<Revocation>, now: OffsetDateTime) {
        if revs.is_empty() {
            return;
        }
        if let Err(e) = self.noise_reload() {
            tracing::error!(error = %format!("{e:#}"), "screen reload after a baseline revocation failed");
        }
        let mut alerts = Vec::new();
        for r in &revs {
            tracing::warn!(baseline = %r.group.id, reason = %r.reason, "baseline revoked");
            self.audit(
                "baseline",
                "noise.baseline.revoke",
                &r.group.id,
                &format!(
                    "{}; it had suppressed {} alerts ({} since the last clean check)",
                    r.reason, r.lifetime.count, r.since_clean.count
                ),
            );
            alerts.push(r.alert(now));
        }
        self.raise(alerts);
    }
}
