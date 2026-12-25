//! The running server: shared state, startup, the ingest pipeline, alert
//! handling, background jobs and timers, and shutdown.
//!
//! Pipeline: listeners, the Graylog puller and `POST /api/ingest` send raw
//! events into one channel. The writer takes them in batches and, on a
//! blocking thread, runs each through the Processor (parse, pipeline, assets,
//! IOC tags), appends them to the store, and runs stream rules and UEBA on
//! them. Alerts go through risk scoring and into incidents; playbook runs and
//! retrohunts go to a job queue so a slow connector never stalls ingest. The
//! writer commits the store about once a second.

use crate::config::{self, Config};
use crate::stats::{GraylogInfo, IngestStats, ListenerInfo, Sources};
use crate::{audit, db, rules};
use anyhow::Context;
use rusqlite::Connection;
use secops_case::{Caller, EntryKind, IncidentPatch};
use secops_core::{Alert, Entity, EntityKind, Event, QueryEngine};
use secops_detect::{Engine, Rba, RbaConfig, Ueba, UebaConfig};
use secops_ingest::{
    Assets, GelfConfig, GraylogConfig, GraylogPuller, ListenerConfig, ListenerHandle,
    ListenerStats, Pipeline, Processor,
};
use secops_intel::{FeedScanner, Ioc, IocStore, Matcher, RetrohuntOptions};
use secops_ndr::analytics::NetAnalytics;
use secops_playbook::{
    ConnectorCall, ConnectorHub, Enrichment, IncidentChange, Playbook, RunContext, Runner,
    SecretResolver, TimelineKind,
};
use secops_query::QueryEngineImpl;
use secops_store::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

/// Raw events waiting for the writer; senders wait when it is full.
const CHANNEL: usize = 20_000;
/// Most events the writer takes in one batch.
const BATCH: usize = 2_000;

pub enum Job {
    /// Runs the playbooks an alert triggers.
    Alert {
        alert: Box<Alert>,
        incident: Uuid,
        opened: bool,
    },
    /// Searches history for newly added indicators.
    Hunt(Vec<Ioc>),
    /// Searches history for a new or changed pattern hunt.
    HuntPattern(i64),
}

pub struct App {
    pub cfg: Config,
    // Held for the life of the server, including outstanding blocking tasks.
    _data_lock: std::fs::File,
    db_path: PathBuf,
    db: Mutex<Connection>,
    pub limiter: crate::auth::LoginLimiter,
    pub store: Arc<Store>,
    pub query: Arc<QueryEngineImpl>,
    engine: RwLock<Engine>,
    pub shipped_rules: BTreeMap<String, rules::ShippedRule>,
    pub rba: Rba,
    pub ueba: Ueba,
    /// Network analytics and the asset inventory (secops-ndr).
    pub ndr: NetAnalytics,
    /// IP geolocation: databases, ingest enrichment and geo detections.
    pub geo: Arc<crate::geo::GeoService>,
    pub intel: IocStore,
    /// Imported Sigma rules (secops-sigma), evaluated beside the engine.
    pub sigma: secops_sigma::Library,
    pub matcher: Arc<Matcher>,
    pub feeds: FeedScanner,
    pub processor: Processor,
    pub hub: ConnectorHub,
    pub fleet: Arc<secops_edr::Fleet>,
    /// Network containment through UniFi (secops-contain).
    pub contain: Arc<secops_contain::ContainService>,
    /// Decoys, honeytokens and their touches (secops-deceive).
    pub deception: Arc<secops_deceive::Deception>,
    /// Email alerting (crate::notify).
    pub notify: Arc<secops_notify::Notifier>,
    pub raw_tx: mpsc::Sender<Event>,
    jobs: mpsc::UnboundedSender<Job>,
    pub stats: IngestStats,
    pub sources: Sources,
    pub http_stats: Arc<ListenerStats>,
    ingest_token: Option<String>,
    /// The local AI analyst: its model client and request gate.
    pub analyst: secops_analyst::Analyst,
    /// Tamper evidence: hash chains, signed checkpoints, witnesses (secops-integrity).
    pub integrity: crate::integrity::Integrity,
    /// Crown-jewel sources (docs/CROWN.md).
    pub crown: crate::crown::Crown,
    /// Ingest filters, suppression, throttling, known-good lists (secops-filter).
    pub noise: crate::noise::Noise,
}

/// What `start` leaves running besides the web server.
pub struct Background {
    listeners: Vec<ListenerHandle>,
    puller: Option<JoinHandle<()>>,
    netflow: Option<JoinHandle<()>>,
    timers: JoinHandle<()>,
    jobs: JoinHandle<()>,
    writer: JoinHandle<()>,
    stop: watch::Sender<bool>,
}

impl Background {
    /// Where a listener bound, by protocol name (`syslog-udp`, `gelf-tcp`, ...).
    pub fn listener_addr(&self, proto: &str) -> Option<SocketAddr> {
        self.listeners
            .iter()
            .find(|l| l.stats.name == proto)
            .map(|l| l.local_addr)
    }

    /// Stops the sources first, then lets the writer drain what they sent and
    /// commit, so nothing accepted is lost.
    pub async fn shutdown(self, app: &App) {
        app.integrity.begin_shutdown();
        for l in &self.listeners {
            l.stop();
        }
        if let Some(p) = &self.puller {
            p.abort();
        }
        if let Some(n) = &self.netflow {
            n.abort();
        }
        app.crown.stop();
        self.timers.abort();
        let _ = self.stop.send(true);
        if let Err(e) = self.writer.await {
            tracing::error!(error = %e, "writer ended badly");
        }
        self.jobs.abort();
        // Held aggregates are stored with the counts they reached.
        let released = app.noise_flush();
        if released > 0 {
            tracing::info!(released, "noise aggregates released");
        }
        // Saves the network baselines and inventory.
        if let Err(e) = app.ndr.tick(OffsetDateTime::now_utc()) {
            tracing::warn!(error = %e, "saving network analytics failed");
        }
        if let Err(e) = app.matcher.flush_hits(&app.intel) {
            tracing::warn!(error = %e, "saving IOC hit counts failed");
        }
        app.geo.flush();
        match app.store.commit() {
            Ok(()) => tracing::info!("store committed; shut down"),
            Err(e) => tracing::error!(error = %e, "final store commit failed"),
        }
    }
}

fn read_secret_file(path: &Path, what: &str) -> anyhow::Result<String> {
    let s = std::fs::read_to_string(path)
        .with_context(|| format!("reading the {what} file {}", path.display()))?;
    let s = s.trim().to_owned();
    anyhow::ensure!(!s.is_empty(), "the {what} file {} is empty", path.display());
    Ok(s)
}

fn load_playbooks(dir: &Path) -> anyhow::Result<Vec<Playbook>> {
    if !dir.is_dir() {
        tracing::warn!(dir = %dir.display(), "playbooks folder missing; none installed");
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")))
        .collect();
    files.sort();
    files
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p)?;
            Playbook::from_yaml(&text).with_context(|| format!("playbook {}", p.display()))
        })
        .collect()
}

/// IOC tags and threat fields are added after processing, by `Matcher::enrich_event` in
/// `ingest_batch`, so the processor has no IOC callback.
fn build_processor(ing: &config::Ingest) -> anyhow::Result<Processor> {
    let pipeline = match &ing.pipeline {
        Some(p) => Pipeline::from_file(p).with_context(|| format!("pipeline {}", p.display()))?,
        None => Pipeline::default(),
    };
    let assets = match &ing.assets {
        Some(p) => Assets::from_file(p).with_context(|| format!("assets {}", p.display()))?,
        None => Assets::default(),
    };
    Ok(Processor {
        registry: Default::default(),
        pipeline,
        assets,
        ioc: None,
    })
}

/// Match the exact reference, including legacy connector:<name> values. A
/// request holding an old URL must never resolve a newly installed token.
struct DbSecrets(Mutex<Connection>);

impl SecretResolver for DbSecrets {
    fn resolve(&self, reference: &str) -> Option<String> {
        let c = self.0.lock().unwrap_or_else(|p| p.into_inner());
        c.query_row(
            "SELECT secret FROM srv_connectors JOIN pb_connectors USING(name)
             WHERE secret_ref = ?1 AND enabled",
            [reference],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
    }
}

async fn spawn_listeners(
    cfg: &config::Ingest,
    tx: &mpsc::Sender<Event>,
) -> anyhow::Result<Vec<ListenerHandle>> {
    let mut out = Vec::new();
    let bind = |what: &str, addr: SocketAddr| format!("binding the {what} listener on {addr}");
    if let Some(a) = cfg.syslog_udp {
        out.push(
            secops_ingest::spawn_syslog_udp(a, tx.clone(), ListenerConfig::default())
                .await
                .with_context(|| bind("syslog UDP", a))?,
        );
    }
    if let Some(a) = cfg.syslog_tcp {
        out.push(
            secops_ingest::spawn_syslog_tcp(a, tx.clone(), ListenerConfig::default())
                .await
                .with_context(|| bind("syslog TCP", a))?,
        );
    }
    if let Some(a) = cfg.gelf_udp {
        out.push(
            secops_ingest::spawn_gelf_udp(a, tx.clone(), GelfConfig::default())
                .await
                .with_context(|| bind("GELF UDP", a))?,
        );
    }
    if let Some(a) = cfg.gelf_tcp {
        out.push(
            secops_ingest::spawn_gelf_tcp(a, tx.clone(), GelfConfig::default())
                .await
                .with_context(|| bind("GELF TCP", a))?,
        );
    }
    for l in &out {
        tracing::info!(proto = l.stats.name, addr = %l.local_addr, "listening");
    }
    Ok(out)
}

fn spawn_puller(
    g: &config::Graylog,
    db_path: &Path,
    tx: &mpsc::Sender<Event>,
) -> anyhow::Result<(JoinHandle<()>, GraylogInfo)> {
    let token = read_secret_file(&g.token_file, "Graylog token")?;
    let mut pc = GraylogConfig::new(&g.url, secops_ingest::graylog::GraylogAuth::Token(token));
    pc.interval = Duration::from_secs(g.poll_seconds);
    if let Some(ca) = &g.ca_file {
        pc.ca_pem = Some(std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?);
    }
    let puller =
        GraylogPuller::new(pc, db::open(db_path)?).context("starting the Graylog puller")?;
    let info = GraylogInfo {
        url: g.url.clone(),
        status: puller.status_handle(),
    };
    tracing::info!(url = %g.url, "pulling from Graylog");
    Ok((puller.spawn(tx.clone()), info))
}

impl App {
    /// Opens everything, starts the sources, the writer, the job worker and
    /// the timers. The web server is started separately with [`crate::router`].
    pub async fn start(cfg: Config) -> anyhow::Result<(Arc<App>, Background)> {
        std::fs::create_dir_all(&cfg.data_dir)
            .with_context(|| format!("creating {}", cfg.data_dir.display()))?;
        let data_lock = std::fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.data_dir.join(".server.lock"))?;
        data_lock
            .try_lock()
            .context("locking the SecOps data directory for one server")?;
        let db_path = cfg.data_dir.join("soc.db");
        let conn = db::open(&db_path)?;
        db::init(&conn)?;
        let now = OffsetDateTime::now_utc();
        let interrupted = secops_playbook::mark_interrupted(&conn, now)?;
        if interrupted > 0 {
            tracing::warn!(
                interrupted,
                "closed interrupted playbook runs without replay"
            );
        }

        let store = Arc::new(
            Store::open(cfg.data_dir.join("events"), cfg.retention_days)
                .context("opening the event store")?,
        );
        let intel = IocStore::new(db::open(&db_path)?)?;
        let matcher = Arc::new(Matcher::new());
        matcher.set_score_floor(cfg.intel.score_floor);
        let iocs = matcher.rebuild(&intel, now)?;
        let query = Arc::new(QueryEngineImpl::new(store.clone()));
        let m = matcher.clone();
        query.set_ioc_matcher(Arc::new(move |v: &str| m.is_known(v)));

        let shipped_rules = rules::load_shipped(&cfg.detect.rules_dir)?;
        let engine = rules::build_engine(&conn, &shipped_rules)?;
        let rba = Rba::new(
            db::open(&db_path)?,
            RbaConfig {
                threshold: f64::from(cfg.detect.risk_threshold),
                ..RbaConfig::default()
            },
        )?;
        let ueba = Ueba::new(db::open(&db_path)?, UebaConfig::default())?;
        let ndr = NetAnalytics::new(db::open(&db_path)?, cfg.ndr.analytics()?)?;
        let sigma = crate::sigma::open(&cfg.sigma, &db_path)?;
        let noise = crate::noise::Noise::open(&conn, &cfg.noise, &ndr, now)?;
        let geo = crate::geo::GeoService::start(&cfg, &db_path)?;
        let added =
            secops_playbook::install_from(&conn, &load_playbooks(&cfg.detect.playbooks_dir)?)?;
        tracing::info!(
            rules = engine.rules().len(),
            iocs,
            playbooks_added = added,
            "detection loaded"
        );

        let processor = build_processor(&cfg.ingest)?;
        let mut hub = ConnectorHub::new(Box::new(DbSecrets(Mutex::new(db::open(&db_path)?))));
        if let Some(path) = &cfg.detect.home_assistant_ca_file {
            hub.register(
                secops_playbook::ConnectorKind::HomeAssistant,
                Box::new(secops_playbook::HomeAssistant {
                    ca_file: Some(path.clone()),
                }),
            );
        }
        let fleet = crate::edr::build(&cfg, &db_path)?;
        let deception = crate::deception::build(&cfg, &db_path, &fleet)?;
        crate::edr::install_connector(&conn)?;
        let slot = Arc::new(std::sync::OnceLock::new());
        hub.register(
            secops_playbook::ConnectorKind::Agent,
            Box::new(secops_playbook::AgentBackend::new(Arc::new(
                crate::edr::PlaybookFleet::new(slot.clone()),
            ))),
        );
        let contain = crate::contain::build(&cfg, &db_path, slot.clone())?;
        crate::contain::install_connector(&conn, &cfg)?;
        hub.register(
            secops_playbook::ConnectorKind::Unifi,
            Box::new(secops_contain::UnifiBackend::new(contain.clone())),
        );
        let ingest_token = match &cfg.ingest.http_token_file {
            Some(p) => Some(read_secret_file(p, "ingest token")?),
            None => None,
        };

        let integrity = crate::integrity::Integrity::open(&cfg, &db_path)?;
        let (raw_tx, raw_rx) = mpsc::channel(CHANNEL);
        let (jobs_tx, jobs_rx) = mpsc::unbounded_channel();
        let listeners = spawn_listeners(&cfg.ingest, &raw_tx).await?;
        let (puller, graylog) = match &cfg.graylog {
            Some(g) => {
                let (task, info) = spawn_puller(g, &db_path, &raw_tx)?;
                (Some(task), Some(info))
            }
            None => (None, None),
        };
        let netflow = crate::ndr::spawn_netflow(&cfg.ndr, raw_tx.clone()).await?;
        let crown = crate::crown::Crown::start(&cfg, &db_path, &conn, &raw_tx)?;
        let http_stats = Arc::new(ListenerStats::new("http"));
        let mut infos: Vec<ListenerInfo> = listeners
            .iter()
            .map(|l| ListenerInfo {
                proto: l.stats.name.to_owned(),
                address: l.local_addr.ip(),
                port: l.local_addr.port(),
                stats: l.stats.clone(),
            })
            .collect();
        if let Some(n) = &netflow {
            infos.push(ListenerInfo {
                proto: n.stats.name.to_owned(),
                address: n.local_addr.ip(),
                port: n.local_addr.port(),
                stats: n.stats.clone(),
            });
        }
        if ingest_token.is_some() {
            infos.push(ListenerInfo {
                proto: "http".into(),
                address: cfg.web.bind.ip(),
                port: cfg.web.bind.port(),
                stats: http_stats.clone(),
            });
        }

        let analyst =
            secops_analyst::Analyst::new(&cfg.analyst).context("the [analyst] section")?;
        let notify = crate::notify::build(&cfg.notify, &db_path)?;
        let app = Arc::new(App {
            _data_lock: data_lock,
            feeds: FeedScanner::new(cfg.intel.inbox.clone()),
            cfg,
            db_path,
            db: Mutex::new(conn),
            limiter: Default::default(),
            store,
            query,
            engine: RwLock::new(engine),
            shipped_rules,
            rba,
            ueba,
            ndr,
            geo,
            intel,
            sigma,
            matcher,
            processor,
            hub,
            fleet,
            contain,
            deception,
            notify,
            raw_tx,
            jobs: jobs_tx,
            stats: IngestStats::default(),
            sources: Sources::new(infos, graylog),
            http_stats,
            ingest_token,
            analyst,
            integrity,
            crown,
            noise,
        });
        let _ = slot.set(Arc::downgrade(&app));
        crate::xdr::wire(&app)?;
        let (stop, stop_rx) = watch::channel(false);
        crate::integrity::spawn(app.clone(), stop.subscribe());
        let writer = tokio::spawn(writer(app.clone(), raw_rx, stop_rx));
        let jobs = tokio::spawn(job_worker(app.clone(), jobs_rx));
        let timers = tokio::spawn(timers(app.clone()));
        crate::notify::spawn(&app);
        Ok((
            app,
            Background {
                listeners,
                puller,
                netflow: netflow.map(|n| n.task),
                timers,
                jobs,
                writer,
                stop,
            },
        ))
    }

    pub fn db(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock means a handler panicked mid-write; SQLite rolled the
        // statement back, so the connection is still usable.
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A fresh connection, for work that runs long (playbook runs) so it does
    /// not hold the shared one.
    pub fn open_db(&self) -> anyhow::Result<Connection> {
        db::open(&self.db_path)
    }

    pub fn engine(&self) -> RwLockReadGuard<'_, Engine> {
        self.engine.read().unwrap_or_else(|p| p.into_inner())
    }

    pub fn engine_mut(&self) -> RwLockWriteGuard<'_, Engine> {
        self.engine.write().unwrap_or_else(|p| p.into_inner())
    }

    pub fn ingest_token(&self) -> Option<&str> {
        self.ingest_token.as_deref()
    }

    /// Records an action in the audit table and, as an event, in the store.
    pub fn audit(&self, user: &str, action: &str, target: &str, detail: &str) {
        let ev = audit::record(&self.db(), user, action, target, detail);
        match ev {
            Ok(e) => {
                if let Err(err) = self.store.append(&[e]) {
                    tracing::error!(%err, action, "audit event not stored");
                }
            }
            Err(err) => tracing::error!(%err, action, "audit write failed"),
        }
    }

    /// Hands raw events to the pipeline, waiting when it is full.
    pub async fn submit(&self, events: Vec<Event>) -> anyhow::Result<()> {
        for e in events {
            self.raw_tx
                .send(e)
                .await
                .map_err(|_| anyhow::anyhow!("the pipeline has stopped"))?;
        }
        Ok(())
    }

    /// Queues background work.
    pub(crate) fn queue(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    /// The writer's work for one batch; runs on a blocking thread.
    fn ingest_batch(&self, raw: Vec<Event>) {
        let mut events: Vec<Event> = raw
            .into_iter()
            .filter_map(|e| self.processor.process(e))
            .collect();
        if events.is_empty() {
            return;
        }
        self.crown.on_batch(&mut events);
        // DNS records get their registered domain, entropy and new-domain tag
        // before rules see them; then indicator tags and threat fields,
        // sightings, and pattern hunt alerts.
        let mut hunt_alerts = Vec::new();
        for ev in &mut events {
            self.geo.enrich(ev);
            if let Err(e) = self.ndr.enrich(ev) {
                tracing::warn!(error = %e, "network enrichment failed on an event");
            }
            hunt_alerts.extend(self.matcher.enrich_event(ev));
        }
        crate::deception::on_batch(self, &mut events);
        let now = OffsetDateTime::now_utc();
        self.stats.record(&events, now);
        // Known-good tags, then ingest filters (crate::noise); security events pass.
        let events = self.noise.ingest(events, now);
        self.store_and_detect(events, hunt_alerts);
    }

    /// Stores processed events and runs detection on them. Aggregates the
    /// ingest filters release later come through here too.
    pub(crate) fn store_and_detect(&self, events: Vec<Event>, mut alerts: Vec<Alert>) {
        if events.is_empty() && alerts.is_empty() {
            return;
        }
        self.noise
            .volume
            .observe(&events, OffsetDateTime::now_utc());
        if let Err(e) = self.store.append(&events) {
            tracing::error!(error = %e, n = events.len(), "events not stored");
        }
        {
            let engine = self.engine();
            for ev in &events {
                alerts.extend(engine.evaluate(ev));
                alerts.extend(self.sigma.evaluate(ev));
            }
        }
        for ev in &events {
            match self.ueba.observe(ev) {
                Ok(a) => alerts.extend(a),
                Err(e) => tracing::warn!(error = %e, "UEBA failed on an event"),
            }
            match self.ndr.observe(ev) {
                Ok(a) => alerts.extend(a),
                Err(e) => tracing::warn!(error = %e, "network analytics failed on an event"),
            }
        }
        self.raise_from(alerts, &events);
    }

    /// Scores, groups and stores alerts, and queues the playbooks they trigger.
    /// Risk threshold alerts that scoring raises go through the same path.
    pub fn raise(&self, alerts: Vec<Alert>) {
        self.raise_from(alerts, &[]);
    }

    /// [`App::raise`] for alerts on events of `batch`, which the store has not
    /// committed yet: their XDR join keys are read from the batch.
    pub(crate) fn raise_from(&self, alerts: Vec<Alert>, batch: &[Event]) {
        if alerts.is_empty() {
            return;
        }
        let now = OffsetDateTime::now_utc();
        let mut queue: VecDeque<Alert> = alerts.into();
        let mut events = Vec::new();
        while let Some(mut alert) = queue.pop_front() {
            // The learned baseline counts alerts of eligible rules, held back or not.
            let learn = self.baseline_scope(&alert, batch);
            // Suppressed: kept and searchable, but no risk, incident or playbook.
            if self.noise_suppress(&alert, batch, now) {
                if let Some((scope, internal)) = &learn {
                    self.baseline_observe(&alert, scope, *internal, true, now);
                }
                continue;
            }
            let learned = learn.and_then(|(scope, internal)| {
                self.baseline_observe(&alert, &scope, internal, false, now)
            });
            // A repeat inside its throttle window counts on the open alert, and its risk goes by
            // that alert's incident.
            let repeat_of = self.noise_throttled(&alert, now);
            match self.rba.record(&alert, repeat_of) {
                Ok(more) => queue.extend(more),
                Err(e) => tracing::warn!(error = %e, rule = %alert.rule_id, "risk scoring failed"),
            }
            if repeat_of.is_some() {
                continue;
            }
            let keys = crate::xdr::join_keys(self, &alert, batch);
            let outcome = {
                let conn = self.db();
                let shared = &self.noise.shared;
                db::retry_case(|| {
                    secops_case::ingest_alert_keyed(&conn, &alert, &keys, shared, now)
                })
            };
            let outcome = match outcome {
                Ok(o) => o,
                Err(e) => {
                    tracing::error!(error = %e, rule = %alert.rule_id, "alert not stored");
                    continue;
                }
            };
            if !outcome.new_alert {
                continue;
            }
            let incident = outcome.incident.incident.id;
            alert.incident_id = Some(incident);
            self.noise_raised(&alert, incident, now);
            if let Some(id) = &learned {
                self.baseline_link(id, incident);
            }
            tracing::info!(rule = %alert.rule_id, severity = alert.severity.as_str(), %incident, "alert");
            events.push(alert_event(&alert));
            crate::notify::on_alert(self, &alert, &outcome);
            let _ = self.jobs.send(Job::Alert {
                alert: Box::new(alert),
                incident,
                opened: outcome.opened,
            });
        }
        if let Err(e) = self.store.append(&events) {
            tracing::error!(error = %e, "alert events not stored");
        }
    }

    /// After indicators change: a new matcher snapshot, and a hunt for the new ones.
    pub fn intel_changed(&self, new: Vec<Ioc>) {
        // The baseline guard reads every active indicator again at its next check.
        self.noise.baseline.intel_changed();
        match self.matcher.rebuild(&self.intel, OffsetDateTime::now_utc()) {
            Ok(n) => tracing::debug!(iocs = n, "matcher rebuilt"),
            Err(e) => tracing::error!(error = %e, "matcher rebuild failed"),
        }
        if !new.is_empty() {
            let _ = self.jobs.send(Job::Hunt(new));
        }
    }

    fn run_job(&self, job: Job) {
        match job {
            Job::Alert {
                alert,
                incident,
                opened,
            } => {
                if let Err(e) = self.run_alert_playbooks(&alert, incident, opened) {
                    tracing::error!(error = %format!("{e:#}"), "playbook trigger failed");
                }
            }
            Job::Hunt(iocs) => self.hunt(iocs),
            Job::HuntPattern(id) => self.hunt_pattern(id),
        }
    }

    fn run_alert_playbooks(
        &self,
        alert: &Alert,
        incident: Uuid,
        opened: bool,
    ) -> anyhow::Result<()> {
        let conn = self.open_db()?;
        let mut pbs = secops_playbook::triggered_by_alert(&conn, alert)?;
        if opened {
            for pb in secops_playbook::triggered_on_incident_opened(&conn)? {
                if !pbs.iter().any(|p| p.id == pb.id) {
                    pbs.push(pb);
                }
            }
        }
        let ctx = Ctx { app: self };
        for pb in pbs {
            match Runner::new(&conn, &ctx).start(&pb, Some(incident), Some(alert), false, "system")
            {
                Ok(run) => {
                    tracing::info!(playbook = %pb.id, run = %run.id, status = ?run.status, "playbook ran");
                    crate::notify::on_run(self, &run);
                }
                Err(e) => tracing::warn!(playbook = %pb.id, error = %e, "playbook run failed"),
            }
        }
        Ok(())
    }

    fn hunt(&self, iocs: Vec<Ioc>) {
        // Commit first so the hunt also sees events stored in the last second.
        if let Err(e) = self.store.commit() {
            tracing::warn!(error = %e, "commit before retrohunt failed");
        }
        let opts = RetrohuntOptions {
            lookback: time::Duration::days(i64::from(self.cfg.retention_days)),
            ..RetrohuntOptions::default()
        };
        match secops_intel::retrohunt(&*self.query, &iocs, OffsetDateTime::now_utc(), &opts) {
            Ok(alerts) => {
                tracing::info!(iocs = iocs.len(), alerts = alerts.len(), "retrohunt done");
                self.raise(alerts);
            }
            Err(e) => tracing::warn!(error = %e, "retrohunt failed"),
        }
    }

    fn run_scheduled(&self) {
        let alerts = self
            .engine()
            .run_scheduled(&*self.query, OffsetDateTime::now_utc());
        self.raise(alerts);
    }

    /// Beacon scoring, outbound baselines and saving network state.
    fn ndr_tick(&self) {
        match self.ndr.tick(OffsetDateTime::now_utc()) {
            Ok(a) => self.raise(a),
            Err(e) => tracing::warn!(error = %e, "network analytics tick failed"),
        }
    }

    fn check_volume(&self) {
        match self.ueba.check_volume(OffsetDateTime::now_utc()) {
            Ok(a) => self.raise(a),
            Err(e) => tracing::warn!(error = %e, "UEBA volume check failed"),
        }
    }

    fn scan_feeds(&self) {
        let imports = match self.feeds.scan(&self.intel, OffsetDateTime::now_utc()) {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!(error = %e, "intel inbox scan failed");
                return;
            }
        };
        if imports.is_empty() {
            return;
        }
        let mut new = Vec::new();
        for i in imports {
            tracing::info!(feed = %i.feed, file = %i.file, added = i.report.added, updated = i.report.updated, skipped = i.report.skipped, "intel file imported");
            new.extend(i.report.new_iocs);
        }
        self.intel_changed(new);
    }

    fn refresh_intel(&self) {
        let now = OffsetDateTime::now_utc();
        // Expired indicators stop matching at once; their rows go after a grace period.
        match self.intel.expire(now - crate::intel::EXPIRED_GRACE) {
            Ok(n) if n > 0 => tracing::info!(expired = n, "indicators expired"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "IOC expiry failed"),
        }
        self.intel_changed(Vec::new());
    }

    fn prune(&self) {
        let now = OffsetDateTime::now_utc();
        if let Err(e) = self.rba.prune(now) {
            tracing::warn!(error = %e, "risk prune failed");
        }
        if let Err(e) = self.ueba.prune(now) {
            tracing::warn!(error = %e, "UEBA prune failed");
        }
        crate::edr::prune(self);
        crate::deception::prune(self);
    }

    fn retention(&self) {
        match self.store.apply_retention(OffsetDateTime::now_utc()) {
            Ok(days) if !days.is_empty() => {
                let names: Vec<String> = days.into_iter().map(secops_store::day_name).collect();
                tracing::info!(days = %names.join(", "), "retention removed old days");
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "retention failed"),
        }
    }

    fn every_minute(&self) {
        self.sources.sample(OffsetDateTime::now_utc());
        self.noise_tick();
        if let Err(e) = self.matcher.flush_hits(&self.intel) {
            tracing::warn!(error = %e, "saving IOC hit counts failed");
        }
    }
}

/// An alert as an event in the store, so searches and the rule list's hit
/// counts see it (`kind=alert rule_id=...`). It skips detection.
pub(crate) fn alert_event(a: &Alert) -> Event {
    let mut e = Event::new("airgap-secops", "airgap-secops", &a.summary);
    e.time = a.time;
    e.kind = "alert".into();
    e.severity = a.severity;
    e.action = Some("alert".into());
    e.fields.insert("rule_id".into(), a.rule_id.clone());
    e.fields.insert("alert_id".into(), a.id.to_string());
    e.fields.insert("title".into(), a.title.clone());
    e.fields.insert("risk".into(), a.risk.to_string());
    if let Some(n) = &a.server_name {
        e.fields.insert("server_name".into(), n.clone());
    }
    if let Some(i) = a.incident_id {
        e.fields.insert("incident_id".into(), i.to_string());
    }
    let ents: Vec<String> = a.entities.iter().map(ToString::to_string).collect();
    if !ents.is_empty() {
        e.fields.insert("entities".into(), ents.join(","));
    }
    e.tags.push("alert".into());
    e
}

async fn on_blocking(app: &Arc<App>, what: &'static str, f: fn(&App)) {
    let a = app.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || f(&a)).await {
        tracing::error!(error = %e, what, "background job panicked");
    }
}

async fn writer(app: Arc<App>, mut rx: mpsc::Receiver<Event>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut buf = Vec::with_capacity(BATCH);
    let process = |batch: Vec<Event>| {
        let a = app.clone();
        async move {
            if let Err(e) = tokio::task::spawn_blocking(move || a.ingest_batch(batch)).await {
                tracing::error!(error = %e, "ingest batch panicked");
            }
        }
    };
    loop {
        tokio::select! {
            n = rx.recv_many(&mut buf, BATCH) => {
                if n == 0 {
                    break;
                }
                process(std::mem::take(&mut buf)).await;
            }
            _ = tick.tick() => {
                on_blocking(&app, "commit", |a| {
                    if let Err(e) = a.store.commit() {
                        tracing::error!(error = %e, "store commit failed");
                    }
                })
                .await;
            }
            _ = stop.changed() => {
                // Sources are stopped; take what they already sent, then finish.
                rx.close();
                while rx.recv_many(&mut buf, BATCH).await > 0 {
                    process(std::mem::take(&mut buf)).await;
                }
                break;
            }
        }
    }
    on_blocking(&app, "commit", |a| {
        if let Err(e) = a.store.commit() {
            tracing::error!(error = %e, "store commit failed");
        }
    })
    .await;
}

async fn job_worker(app: Arc<App>, mut rx: mpsc::UnboundedReceiver<Job>) {
    while let Some(job) = rx.recv().await {
        let a = app.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || a.run_job(job)).await {
            tracing::error!(error = %e, "job panicked");
        }
    }
}

fn every(secs: u64) -> tokio::time::Interval {
    let mut i = tokio::time::interval(Duration::from_secs(secs.max(1)));
    i.set_missed_tick_behavior(MissedTickBehavior::Delay);
    i
}

/// Each job runs to the end before its timer fires again, and every one runs
/// once at start (retention, a first feed scan, scheduled rules).
async fn timers(app: Arc<App>) {
    let mut scheduled = every(30);
    let mut minute = every(60);
    let mut volume = every(300);
    let mut ndr = every(60);
    let mut feeds = every(app.cfg.intel.scan_seconds);
    let mut intel = every(600);
    let mut subscriptions = every(60);
    let mut rescore = every(3600);
    let mut prune = every(3600);
    let mut retention = every(6 * 3600);
    let mut edr = every(30);
    let mut contain = every(30);
    let mut sigma = every(app.cfg.sigma.scan_seconds);
    let mut crown = every(60);
    let mut validation = every(30);
    let mut hunts = every(15);
    let mut geo = every(60);
    let mut updates = every(60);
    loop {
        tokio::select! {
            _ = scheduled.tick() => on_blocking(&app, "scheduled rules", App::run_scheduled).await,
            _ = minute.tick() => on_blocking(&app, "minute", App::every_minute).await,
            _ = volume.tick() => on_blocking(&app, "volume", App::check_volume).await,
            _ = ndr.tick() => on_blocking(&app, "ndr", App::ndr_tick).await,
            _ = feeds.tick() => on_blocking(&app, "feeds", App::scan_feeds).await,
            _ = intel.tick() => on_blocking(&app, "intel", App::refresh_intel).await,
            _ = subscriptions.tick() => crate::intel::tick_feeds(&app),
            _ = rescore.tick() => on_blocking(&app, "intel rescore", App::rescore_intel).await,
            _ = prune.tick() => on_blocking(&app, "prune", App::prune).await,
            _ = retention.tick() => on_blocking(&app, "retention", App::retention).await,
            _ = edr.tick() => on_blocking(&app, "edr", crate::edr::tick).await,
            _ = contain.tick() => on_blocking(&app, "contain", crate::contain::tick).await,
            _ = sigma.tick() => on_blocking(&app, "sigma", App::scan_sigma).await,
            _ = crown.tick() => on_blocking(&app, "crown", crate::crown::tick).await,
            _ = validation.tick() => on_blocking(&app, "validation", crate::validate::tick).await,
            _ = hunts.tick() => on_blocking(&app, "hunts", crate::hunt::tick).await,
            _ = geo.tick() => on_blocking(&app, "geo", crate::geo::tick).await,
            _ = updates.tick() => crate::updates::tick(&app).await,
        }
    }
}

/// The playbook runner's view of the server.
pub struct Ctx<'a> {
    pub app: &'a App,
}

fn entry_kind(k: TimelineKind) -> EntryKind {
    match k {
        TimelineKind::Playbook => EntryKind::Playbook,
        TimelineKind::Note => EntryKind::Note,
        TimelineKind::Action => EntryKind::Action,
    }
}

impl RunContext for Ctx<'_> {
    fn query_engine(&self) -> &dyn QueryEngine {
        &*self.app.query
    }

    fn incident(&self, id: Uuid) -> Option<Value> {
        let conn = self.app.db();
        secops_case::get_incident(&conn, id, &Caller::system(), OffsetDateTime::now_utc())
            .ok()
            .and_then(|d| serde_json::to_value(d.incident.incident).ok())
    }

    fn update_incident(
        &self,
        id: Uuid,
        change: &IncidentChange,
        author: &str,
    ) -> Result<(), String> {
        let now = OffsetDateTime::now_utc();
        let conn = self.app.db();
        let caller = Caller::new(author, true);
        let tags = if change.add_tags.is_empty() {
            None
        } else {
            let cur =
                secops_case::get_incident(&conn, id, &caller, now).map_err(|e| e.to_string())?;
            let mut tags = cur.incident.incident.tags;
            for t in &change.add_tags {
                if !tags.contains(t) {
                    tags.push(t.clone());
                }
            }
            Some(tags)
        };
        let patch = IncidentPatch {
            status: change.status,
            assignee: change.assignee.clone(),
            severity: change.severity,
            title: change.title.clone(),
            tags,
            restricted: None,
        };
        db::retry_case(|| secops_case::update_incident(&conn, id, &caller, &patch, now))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn timeline(
        &self,
        id: Uuid,
        kind: TimelineKind,
        author: &str,
        text: &str,
        data: Value,
    ) -> Result<(), String> {
        let conn = self.app.db();
        db::retry_case(|| {
            secops_case::add_entry(
                &conn,
                id,
                author,
                entry_kind(kind),
                text,
                data.clone(),
                OffsetDateTime::now_utc(),
            )
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    fn enrich(&self, entity: &Entity) -> Enrichment {
        let field = match entity.kind {
            EntityKind::Ip => Some("src_ip"),
            EntityKind::Domain | EntityKind::Host => Some("domain"),
            EntityKind::Hash => Some("hash"),
            EntityKind::User if entity.value.contains('@') => Some("email"),
            _ => None,
        };
        let mut intel = Vec::new();
        if let Some(field) = field {
            let snap = self.app.matcher.snapshot();
            let mut ids: Vec<i64> = snap
                .matches(&|f| (f == field).then(|| entity.value.clone()))
                .iter()
                .map(|h| h.ioc_id)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            for id in ids {
                if let Ok(Some(ioc)) = self.app.intel.get(id) {
                    intel.push(serde_json::to_value(ioc).unwrap_or(Value::Null));
                }
            }
        }
        let asset = match entity.kind {
            EntityKind::Host | EntityKind::Ip => {
                let mut ev = Event::new("enrich", &entity.value, "");
                if entity.kind == EntityKind::Ip {
                    ev.src_ip = Some(entity.value.clone());
                }
                self.app.processor.assets.enrich(&mut ev);
                (!ev.tags.is_empty()).then(
                    || json!({"tags": ev.tags, "criticality": ev.fields.get("asset.criticality")}),
                )
            }
            _ => None,
        };
        Enrichment { intel, asset }
    }

    fn call_connector(&self, name: &str, call: &ConnectorCall) -> Result<Value, String> {
        // Look up under the lock, call without it: a connector may take seconds.
        let (connector, enabled) = {
            let conn = self.app.db();
            let c = secops_playbook::get_connector(&conn, name).map_err(|e| e.to_string())?;
            (c, crate::api::connectors::enabled(&conn, name))
        };
        if !enabled {
            return Err(format!("connector {name:?} is disabled"));
        }
        self.app.hub.call(&connector, call)
    }

    fn send_email(&self, mail: &secops_playbook::EmailRequest) -> Result<Value, String> {
        let id = self
            .app
            .notify
            .playbook_mail(
                &mail.playbook,
                &mail.to,
                &mail.subject,
                &mail.body,
                mail.incident,
                OffsetDateTime::now_utc(),
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({"mail": id, "status": "queued"}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_token_follows_the_current_reference_only() {
        let db = Connection::open_in_memory().unwrap();
        db::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO pb_connectors VALUES ('ha', 'home-assistant', 'https://ha.test', 'connector:ha');
             INSERT INTO srv_connectors VALUES ('ha', 1, 'test-one');"
        ).unwrap();
        let resolver = DbSecrets(Mutex::new(db));
        assert_eq!(
            resolver.resolve("connector:ha").as_deref(),
            Some("test-one")
        );
        resolver
            .0
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE pb_connectors SET secret_ref='connector:ha:new';
             UPDATE srv_connectors SET secret='test-two';",
            )
            .unwrap();
        assert_eq!(resolver.resolve("connector:ha"), None);
        assert_eq!(
            resolver.resolve("connector:ha:new").as_deref(),
            Some("test-two")
        );
        resolver
            .0
            .lock()
            .unwrap()
            .execute("UPDATE srv_connectors SET enabled=0", [])
            .unwrap();
        assert_eq!(resolver.resolve("connector:ha:new"), None);
    }

    #[test]
    fn alert_events_carry_the_rule_and_incident() {
        let a = Alert {
            id: Uuid::now_v7(),
            time: OffsetDateTime::now_utc(),
            rule_id: "ssh-brute-force".into(),
            title: "SSH brute force".into(),
            severity: secops_core::Severity::High,
            risk: 40,
            techniques: vec![],
            entities: vec![Entity::new(EntityKind::Ip, "203.0.113.9")],
            event_ids: vec![],
            summary: "ten failures".into(),
            server_name: None,
            incident_id: Some(Uuid::now_v7()),
        };
        let e = alert_event(&a);
        assert_eq!(e.kind, "alert");
        assert_eq!(e.get("rule_id").as_deref(), Some("ssh-brute-force"));
        assert_eq!(e.get("entities").as_deref(), Some("ip:203.0.113.9"));
        assert!(e.get("incident_id").is_some());
    }
}
