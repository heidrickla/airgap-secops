//! Tamper evidence in the running server (secops-integrity, docs/INTEGRITY.md):
//! the `[integrity]` config section, the signing key, the sweeper that chains
//! new rows and seals event days, signed checkpoints and their witnesses, the
//! scheduled verify that raises a critical alert, and the `verify` command.

use crate::app::App;
use crate::config::Config;
use anyhow::Context;
use rusqlite::Connection;
use secops_core::{Alert, Entity, EntityKind, Severity, Technique};
use secops_integrity::checkpoint::{self, StoredCheckpoint, WitnessKind};
use secops_integrity::keys::{self, PublicKey, SigningKey};
use secops_integrity::witness::{self, GraylogReader, WitnessCopy};
use secops_integrity::{
    Deep, IntegrityError, Level, PartitionSource, Report, STREAMS, Stream, VerifyInput, chain,
    partitions, sources,
};
use secops_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::{Date, OffsetDateTime};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

/// `[integrity]`. Everything stays on the box except the Graylog witness,
/// which goes over the Graylog connection the operator already configured.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntegrityConfig {
    pub enabled: bool,
    /// The ed25519 private key (PKCS#8 PEM, root-only); `data_dir/integrity.key` by default.
    /// Under systemd, a credential of the same file name is read instead.
    pub key_file: Option<PathBuf>,
    /// The public key, for copying off the box; beside the key file by default.
    pub public_key_file: Option<PathBuf>,
    /// Seconds between sweeps that chain new rows.
    pub sweep_seconds: u64,
    pub checkpoint_minutes: u64,
    pub verify_minutes: u64,
    /// How long after a UTC day ends its partition is sealed.
    pub seal_delay_minutes: u64,
    /// Send checkpoints to Graylog as GELF; on whenever `[graylog]` is configured.
    pub graylog_witness: Option<bool>,
    /// Graylog's GELF TCP input; the `[graylog]` host on port 12201 by default.
    pub graylog_gelf: Option<String>,
    /// A second witness: a file appended to, on another disk or an NFS mount.
    pub witness_file: Option<PathBuf>,
    /// How far back verify reads checkpoints from Graylog.
    pub witness_days: u32,
}

impl Default for IntegrityConfig {
    fn default() -> Self {
        IntegrityConfig {
            enabled: true,
            key_file: None,
            public_key_file: None,
            sweep_seconds: 5,
            checkpoint_minutes: 15,
            verify_minutes: 60,
            seal_delay_minutes: 60,
            graylog_witness: None,
            graylog_gelf: None,
            witness_file: None,
            witness_days: 7,
        }
    }
}

impl IntegrityConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=300).contains(&self.sweep_seconds),
            "integrity.sweep_seconds must be between 1 and 300"
        );
        anyhow::ensure!(
            (1..=1440).contains(&self.checkpoint_minutes),
            "integrity.checkpoint_minutes must be between 1 and 1440"
        );
        anyhow::ensure!(
            (5..=10080).contains(&self.verify_minutes),
            "integrity.verify_minutes must be between 5 and 10080"
        );
        anyhow::ensure!(
            self.seal_delay_minutes <= 10080,
            "integrity.seal_delay_minutes must be at most 10080"
        );
        anyhow::ensure!(
            (1..=365).contains(&self.witness_days),
            "integrity.witness_days must be between 1 and 365"
        );
        Ok(())
    }
}

/// The config with every default filled in.
#[derive(Debug, Clone)]
pub struct Settings {
    pub enabled: bool,
    pub key_file: PathBuf,
    pub public_file: PathBuf,
    pub manifests: PathBuf,
    /// GELF TCP `host:port` when the Graylog witness is on.
    pub gelf: Option<String>,
    pub witness_file: Option<PathBuf>,
    pub sweep: Duration,
    pub checkpoint: Duration,
    pub verify: Duration,
    pub seal_delay: time::Duration,
    pub witness_days: u32,
    pub retention_days: u32,
}

/// The host part of a URL such as `https://10.0.10.62` or `http://[::1]:9000/x`.
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split('/').next()?.rsplit('@').next()?;
    let host = if let Some(v6) = authority.strip_prefix('[') {
        format!("[{}]", v6.split(']').next()?)
    } else {
        authority.split(':').next()?.to_owned()
    };
    (!host.is_empty()).then_some(host)
}

pub fn settings(cfg: &Config) -> Settings {
    let i = &cfg.integrity;
    let key_file = i
        .key_file
        .clone()
        .unwrap_or_else(|| cfg.data_dir.join("integrity.key"));
    let public_file = i
        .public_key_file
        .clone()
        .unwrap_or_else(|| keys::default_public_path(&key_file));
    let gelf = cfg
        .graylog
        .as_ref()
        .filter(|_| i.graylog_witness.unwrap_or(true))
        .and_then(|g| {
            i.graylog_gelf
                .clone()
                .or_else(|| url_host(&g.url).map(|h| format!("{h}:12201")))
        });
    Settings {
        enabled: i.enabled,
        manifests: cfg.data_dir.join("integrity").join("manifests"),
        key_file,
        public_file,
        gelf,
        witness_file: i.witness_file.clone(),
        sweep: Duration::from_secs(i.sweep_seconds),
        checkpoint: Duration::from_secs(i.checkpoint_minutes * 60),
        verify: Duration::from_secs(i.verify_minutes * 60),
        seal_delay: time::Duration::minutes(i.seal_delay_minutes as i64),
        witness_days: i.witness_days,
        retention_days: cfg.retention_days,
    }
}

/// Under systemd the key arrives as a credential (`LoadCredential=`), so the
/// root-only file never needs to be readable by the service user.
fn credential_path(key_file: &Path) -> PathBuf {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .zip(key_file.file_name())
        .map(|(dir, name)| PathBuf::from(dir).join(name))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| key_file.to_path_buf())
}

/// Loads the signing key, creating it (and its public key file) when the key
/// file is missing and its folder is writable, as on a development install.
fn load_key(s: &Settings) -> Result<SigningKey, String> {
    let path = credential_path(&s.key_file);
    if path.exists() {
        let key = SigningKey::load(&path).map_err(|e| e.to_string())?;
        if !s.public_file.exists() {
            let _ = keys::write_public(&s.public_file, key.public());
        }
        return Ok(key);
    }
    let key = keys::generate_files(&s.key_file, &s.public_file).map_err(|e| {
        format!(
            "no integrity key at {} and none could be made ({e}); run `airgap-secops integrity-key` as root",
            s.key_file.display()
        )
    })?;
    tracing::warn!(key = %key.public().id(), public = %s.public_file.display(), "integrity key generated; copy the public key off this server");
    Ok(key)
}

/// The published public key, or the key file's own when none is published.
fn trusted_key(s: &Settings, key: Option<&SigningKey>) -> Option<PublicKey> {
    PublicKey::load(&s.public_file)
        .ok()
        .or_else(|| key.map(|k| k.public().clone()))
}

/// The event store as the partition sealer reads it.
struct StorePartitions<'a>(&'a Store, &'a AtomicBool);

fn store_err(e: secops_store::StoreError) -> IntegrityError {
    IntegrityError::Store(e.to_string())
}

impl PartitionSource for StorePartitions<'_> {
    fn days(&self) -> secops_integrity::Result<Vec<Date>> {
        self.0.days().map_err(store_err)
    }
    fn event_count(&self, day: Date) -> secops_integrity::Result<Option<u64>> {
        self.0.day_count(day).map_err(store_err)
    }
    fn documents(&self, day: Date, visit: &mut dyn FnMut(&str)) -> secops_integrity::Result<bool> {
        self.0
            .try_day_documents(day, &mut |json| {
                // Dropping a Tokio task does not stop a blocking store read.
                // Propagate an error so a prefix can never be signed as a day.
                if self.1.load(Ordering::Relaxed) {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
                }
                visit(json);
                Ok(())
            })
            .map_err(store_err)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct WitnessState {
    last_sent: Option<i64>,
    last_error: Option<String>,
}

#[derive(Default)]
struct Status {
    graylog: WitnessState,
    file: WitnessState,
    sweep_error: Option<String>,
}

pub struct Integrity {
    pub settings: Settings,
    key: Option<SigningKey>,
    key_error: Option<String>,
    trusted: Option<PublicKey>,
    graylog: Option<GraylogReader>,
    /// The sweeper's and the checkpointer's connection; verify and status open their own.
    conn: Mutex<Connection>,
    status: Mutex<Status>,
    /// Sealing and deep verification share the same files and memory budget.
    partitions: Mutex<()>,
    stopping: AtomicBool,
    /// One Graylog delivery at a time, so a checkpoint is not sent twice.
    delivering: tokio::sync::Mutex<()>,
    host: String,
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "airgap-secops".into())
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

impl Integrity {
    pub fn open(cfg: &Config, db_path: &Path) -> anyhow::Result<Integrity> {
        let settings = settings(cfg);
        let conn = crate::db::open(db_path)?;
        secops_integrity::init(&conn)?;
        let (key, key_error) = if settings.enabled {
            match load_key(&settings) {
                Ok(k) => (Some(k), None),
                Err(e) => {
                    tracing::error!(error = %e, "integrity checkpoints are off");
                    (None, Some(e))
                }
            }
        } else {
            (None, None)
        };
        let trusted = trusted_key(&settings, key.as_ref());
        let graylog = match (&cfg.graylog, &settings.gelf) {
            (Some(g), Some(_)) => {
                let token = std::fs::read_to_string(&g.token_file)
                    .with_context(|| format!("reading {}", g.token_file.display()))?
                    .trim()
                    .to_owned();
                let ca = g.ca_file.as_ref().map(std::fs::read).transpose()?;
                Some(GraylogReader::new(
                    &g.url,
                    token,
                    ca.as_deref(),
                    Duration::from_secs(30),
                )?)
            }
            _ => None,
        };
        Ok(Integrity {
            settings,
            key,
            key_error,
            trusted,
            graylog,
            conn: Mutex::new(conn),
            status: Mutex::new(Status::default()),
            partitions: Mutex::new(()),
            stopping: AtomicBool::new(false),
            delivering: tokio::sync::Mutex::new(()),
            host: hostname(),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn status_mut(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn witness_kinds(&self) -> Vec<WitnessKind> {
        let mut k = Vec::new();
        if self.settings.gelf.is_some() {
            k.push(WitnessKind::Graylog);
        }
        if self.settings.witness_file.is_some() {
            k.push(WitnessKind::File);
        }
        k
    }

    /// Chains new rows, records retention drops and seals settled days.
    /// Returns whether partitions changed, so the caller checkpoints them at once.
    pub fn sweep(&self, store: &Store) -> bool {
        let _guard = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        self.sweep_locked(store)
    }

    pub fn begin_shutdown(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    fn sweep_locked(&self, store: &Store) -> bool {
        if self.stopping.load(Ordering::Relaxed) {
            return false;
        }
        let conn = self.conn();
        let t = now();
        let result = sources::sweep(&conn, t.unix_timestamp()).and_then(|_| {
            partitions::sweep(
                &conn,
                &StorePartitions(store, &self.stopping),
                &self.settings.manifests,
                t,
                self.settings.retention_days,
                self.settings.seal_delay,
            )
        });
        let mut st = self.status_mut();
        match result {
            Ok(s) => {
                st.sweep_error = None;
                for d in &s.sealed {
                    tracing::info!(day = %partitions::day_name(*d), "event day sealed");
                }
                for d in &s.dropped {
                    tracing::info!(day = %partitions::day_name(*d), "retention drop chained");
                }
                !s.dropped.is_empty() || !s.sealed.is_empty() || !s.resealed.is_empty()
            }
            Err(_) if self.stopping.load(Ordering::Relaxed) => {
                tracing::info!("interrupted partition read for shutdown");
                false
            }
            Err(e) => {
                tracing::error!(error = %e, "integrity sweep failed");
                st.sweep_error = Some(e.to_string());
                false
            }
        }
    }

    /// Signs the heads of `streams` and appends them to the file witness.
    pub fn checkpoint(&self, streams: &[Stream]) -> Vec<StoredCheckpoint> {
        let Some(key) = &self.key else {
            return Vec::new();
        };
        let conn = self.conn();
        let t = now().unix_timestamp();
        let kinds = self.witness_kinds();
        let mut made = Vec::new();
        for s in streams {
            match checkpoint::make(&conn, key, *s, t, &kinds) {
                Ok(c) => made.push(c),
                Err(e) => tracing::error!(error = %e, stream = %s, "checkpoint failed"),
            }
        }
        if let Some(path) = &self.settings.witness_file {
            let result = checkpoint::pending(&conn, WitnessKind::File, 10_000).and_then(|p| {
                if !p.is_empty() {
                    let signed: Vec<_> = p.iter().map(|c| c.signed.clone()).collect();
                    witness::file_append(path, &signed)?;
                    checkpoint::mark_delivered(
                        &conn,
                        WitnessKind::File,
                        &p.iter().map(|c| c.id).collect::<Vec<_>>(),
                    )?;
                }
                Ok(())
            });
            let mut st = self.status_mut();
            match result {
                Ok(()) => {
                    st.file = WitnessState {
                        last_sent: Some(t),
                        last_error: None,
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, path = %path.display(), "file witness not written");
                    st.file.last_error = Some(e.to_string());
                }
            }
        }
        made
    }

    /// Sends checkpoints Graylog has not had yet, oldest first.
    pub async fn deliver_graylog(&self) {
        let Some(addr) = &self.settings.gelf else {
            return;
        };
        let _one = self.delivering.lock().await;
        let pending = match checkpoint::pending(&self.conn(), WitnessKind::Graylog, 1000) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(error = %e, "reading pending checkpoints failed");
                return;
            }
        };
        let signed: Vec<_> = pending.iter().map(|c| c.signed.clone()).collect();
        let sent = witness::gelf_send(addr, &self.host, &signed, Duration::from_secs(15)).await;
        let result = sent.and_then(|()| {
            checkpoint::mark_delivered(
                &self.conn(),
                WitnessKind::Graylog,
                &pending.iter().map(|c| c.id).collect::<Vec<_>>(),
            )
        });
        let mut st = self.status_mut();
        match result {
            Ok(()) => {
                st.graylog = WitnessState {
                    last_sent: Some(now().unix_timestamp()),
                    last_error: None,
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Graylog witness not reached; will retry");
                st.graylog.last_error = Some(e.to_string());
            }
        }
    }

    /// Reads back what each witness holds.
    pub async fn witness_copies(&self) -> Vec<WitnessCopy> {
        let mut out = Vec::new();
        if let Some(r) = &self.graylog {
            let to = now();
            out.push(
                r.read(
                    to - time::Duration::days(i64::from(self.settings.witness_days)),
                    to,
                )
                .await,
            );
        }
        if let Some(p) = &self.settings.witness_file {
            out.push(witness::file_read(p));
        }
        out
    }

    /// The hourly rotation: one sealed day's events are read in full each run.
    fn rotation_day(conn: &Connection, t: OffsetDateTime) -> Deep {
        let days: Vec<Date> = partitions::latest_by_day(conn)
            .map(|m| {
                m.into_values()
                    .filter(|d| d.kind != "drop")
                    .map(|d| d.day)
                    .collect()
            })
            .unwrap_or_default();
        if days.is_empty() {
            return Deep::None;
        }
        let hour = (t.unix_timestamp() / 3600) as usize;
        Deep::Days(vec![days[hour % days.len()]])
    }

    /// Sweeps, then verifies everything against the witnesses, keeps the report
    /// and raises the critical alert when something is broken.
    pub async fn verify(&self, app: &Arc<App>, deep: bool) -> anyhow::Result<Report> {
        let copies = self.witness_copies().await;
        let a = app.clone();
        tokio::task::spawn_blocking(move || {
            let me = &a.integrity;
            let _guard = me.partitions.lock().unwrap_or_else(|p| p.into_inner());
            me.sweep_locked(&a.store);
            anyhow::ensure!(!me.stopping.load(Ordering::Relaxed), "server shutting down");
            let conn = a.open_db()?;
            let t = now();
            let deep = if deep {
                Deep::All
            } else {
                Integrity::rotation_day(&conn, t)
            };
            let signing = me.key.as_ref().map(|k| k.public().clone());
            let report = secops_integrity::verify(&VerifyInput {
                conn: &conn,
                partitions: Some((
                    &StorePartitions(&a.store, &me.stopping),
                    &me.settings.manifests,
                )),
                trusted_key: me.trusted.as_ref(),
                signing_key: signing.as_ref(),
                witnesses: &copies,
                now: t,
                retention_days: me.settings.retention_days,
                deep,
            })?;
            // A cancelled verification is neither a clean report nor an alert.
            anyhow::ensure!(!me.stopping.load(Ordering::Relaxed), "server shutting down");
            chain::set_state(&conn, "last_verify", &serde_json::to_string(&report)?)?;
            if !report.ok {
                me.alert(&a, &report);
            }
            Ok(report)
        })
        .await?
    }

    /// Raises one critical alert per distinct set of breaks, again after a day.
    fn alert(&self, app: &App, report: &Report) {
        let crit: Vec<_> = report
            .critical()
            .map(|i| (i.kind, i.stream, i.seq, i.reference.clone()))
            .collect();
        if crit.is_empty() {
            return;
        }
        let fingerprint = hex::encode(Sha256::digest(
            serde_json::to_vec(&crit).unwrap_or_default(),
        ));
        let conn = self.conn();
        let t = now().unix_timestamp();
        let last: Option<(String, i64)> = chain::get_state(&conn, "alert")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok());
        if last.is_some_and(|(f, at)| f == fingerprint && t - at < 86_400) {
            return;
        }
        let _ = chain::set_state(&conn, "alert", &json!([fingerprint, t]).to_string());
        drop(conn);
        app.raise(vec![break_alert(report, &self.host)]);
    }

    pub fn status(&self, conn: &Connection) -> anyhow::Result<Value> {
        let mut chains = Vec::new();
        let mut newest: Option<StoredCheckpoint> = None;
        for s in STREAMS {
            let (records, head) = chain::head(conn, s)?;
            let last_time = if records > 0 {
                conn.query_row(
                    "SELECT body FROM integrity_chain WHERE stream = ?1 AND seq = ?2",
                    rusqlite::params![s.as_str(), records as i64],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| v["time"].as_i64())
            } else {
                None
            };
            let cp = checkpoint::latest(conn, s)?;
            if cp
                .as_ref()
                .is_some_and(|c| newest.as_ref().is_none_or(|n| c.id > n.id))
            {
                newest = cp.clone();
            }
            chains.push(json!({
                "stream": s,
                "records": records,
                "head": hex::encode(head),
                "last_record": last_time.map(rfc3339),
                "last_checkpoint": cp.map(checkpoint_view),
            }));
        }
        let pending = |k| {
            checkpoint::pending(conn, k, 100_000)
                .map(|p| p.len())
                .unwrap_or(0)
        };
        let st = self.status_mut();
        let mut witnesses = Vec::new();
        if let Some(addr) = &self.settings.gelf {
            witnesses.push(json!({"kind": "graylog", "target": addr, "last_sent": st.graylog.last_sent.map(rfc3339), "last_error": st.graylog.last_error, "pending": pending(WitnessKind::Graylog)}));
        }
        if let Some(p) = &self.settings.witness_file {
            witnesses.push(json!({"kind": "file", "target": p.display().to_string(), "last_sent": st.file.last_sent.map(rfc3339), "last_error": st.file.last_error, "pending": pending(WitnessKind::File)}));
        }
        let last_verify: Option<Value> = chain::get_state(conn, "last_verify")?
            .and_then(|s| serde_json::from_str::<Report>(&s).ok())
            .map(report_view);
        let public = self.trusted.as_ref();
        Ok(json!({
            "enabled": self.settings.enabled,
            "key": {
                "present": self.key.is_some(),
                "key_id": public.map(PublicKey::id),
                "public_key": public.map(PublicKey::to_line),
                "public_key_file": self.settings.public_file.display().to_string(),
                "error": self.key_error,
            },
            "checkpoint_minutes": self.settings.checkpoint.as_secs() / 60,
            "verify_minutes": self.settings.verify.as_secs() / 60,
            "chains": chains,
            "last_checkpoint": newest.map(checkpoint_view),
            "witnesses": witnesses,
            "sweep_error": st.sweep_error,
            "last_verify": last_verify,
        }))
    }
}

pub fn rfc3339(t: i64) -> String {
    OffsetDateTime::from_unix_timestamp(t)
        .map(crate::util::rfc3339)
        .unwrap_or_default()
}

/// A checkpoint for the API: times as RFC 3339.
pub fn checkpoint_view(c: StoredCheckpoint) -> Value {
    let cp = &c.signed.checkpoint;
    json!({
        "id": c.id,
        "stream": cp.stream,
        "seq": cp.seq,
        "head": cp.head,
        "time": rfc3339(cp.time),
        "key_id": cp.key_id,
        "signature": c.signed.signature,
        "witnesses": {"graylog": c.graylog, "file": c.file},
    })
}

/// A report for the API: times as RFC 3339.
pub fn report_view(r: Report) -> Value {
    let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
    v["time"] = json!(rfc3339(r.time));
    if let Some(streams) = v["streams"].as_array_mut() {
        for s in streams {
            if let Some([t, seq]) = s["last_checkpoint"]
                .as_array()
                .map(|a| [a[0].clone(), a[1].clone()])
            {
                s["last_checkpoint"] =
                    json!({"time": rfc3339(t.as_i64().unwrap_or(0)), "seq": seq});
            }
        }
    }
    v
}

fn break_alert(report: &Report, host: &str) -> Alert {
    let first = report
        .first_break
        .as_ref()
        .map(|i| i.message.clone())
        .unwrap_or_default();
    let n = report.critical().count();
    Alert {
        id: uuid::Uuid::now_v7(),
        time: now(),
        rule_id: "integrity-break".into(),
        title: "Stored records failed integrity verification".into(),
        severity: Severity::Critical,
        risk: 0,
        techniques: vec![
            Technique {
                id: "T1070".into(),
                tactic: "defense-evasion".into(),
            },
            Technique {
                id: "T1565.001".into(),
                tactic: "impact".into(),
            },
        ],
        entities: vec![Entity::new(EntityKind::Host, host)],
        event_ids: Vec::new(),
        summary: format!("{n} integrity problem(s); first: {first}"),
        server_name: None,
        incident_id: None,
    }
}

async fn blocking<T: Send + 'static>(
    app: &Arc<App>,
    f: impl FnOnce(&App) -> T + Send + 'static,
) -> Option<T> {
    let a = app.clone();
    match tokio::task::spawn_blocking(move || f(&a)).await {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::error!(error = %e, "integrity job panicked");
            None
        }
    }
}

/// Starts the sweeper, the checkpoint timer and the scheduled verify; they stop with `stop`.
pub fn spawn(app: Arc<App>, mut stop: watch::Receiver<bool>) {
    if !app.integrity.settings.enabled {
        return;
    }
    tokio::spawn(async move {
        let s = app.integrity.settings.clone();
        let start = tokio::time::Instant::now();
        let every = |first: Duration, period: Duration| {
            let mut i = tokio::time::interval_at(start + first, period);
            i.set_missed_tick_behavior(MissedTickBehavior::Delay);
            i
        };
        let mut sweep = every(Duration::ZERO, s.sweep);
        let mut checkpoint = every(s.checkpoint, s.checkpoint);
        let mut verify = every(s.verify, s.verify);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = sweep.tick() => {
                    // A sealed, resealed or dropped day is checkpointed at once, so
                    // a retention drop is signed as soon as it is chained.
                    if blocking(&app, |a| a.integrity.sweep(&a.store)).await == Some(true) {
                        blocking(&app, |a| a.integrity.checkpoint(&[Stream::Partitions])).await;
                        app.integrity.deliver_graylog().await;
                    }
                }
                _ = checkpoint.tick() => {
                    blocking(&app, |a| { a.integrity.sweep(&a.store); a.integrity.checkpoint(&STREAMS) }).await;
                    app.integrity.deliver_graylog().await;
                }
                _ = verify.tick() => match app.integrity.verify(&app, false).await {
                    Ok(r) => {
                        if r.ok {
                            tracing::info!(issues = r.issues_total, "integrity verified");
                        } else {
                            tracing::error!(first = ?r.first_break.as_ref().map(|i| &i.message), "integrity verification failed");
                        }
                    }
                    Err(e) => tracing::error!(error = %format!("{e:#}"), "integrity verify did not run"),
                },
            }
        }
    });
}

/// `airgap-secops integrity-key`: makes the key pair when absent and prints the public key.
pub fn key_command(cfg: &Config) -> anyhow::Result<()> {
    let s = settings(cfg);
    let key = if s.key_file.exists() {
        let k = SigningKey::load(&s.key_file)?;
        if !s.public_file.exists() {
            keys::write_public(&s.public_file, k.public())?;
        }
        k
    } else {
        let k = keys::generate_files(&s.key_file, &s.public_file)?;
        println!(
            "created {} (mode 0600) and {}",
            s.key_file.display(),
            s.public_file.display()
        );
        k
    };
    println!("{}", key.public().to_line());
    Ok(())
}

/// `airgap-secops verify`: checks everything from outside the server.
/// Returns whether it passed.
pub fn verify_command(
    cfg: &Config,
    deep: bool,
    as_json: bool,
    public_key: Option<&Path>,
) -> anyhow::Result<bool> {
    let s = settings(cfg);
    let conn = crate::db::open(&cfg.data_dir.join("soc.db"))?;
    secops_integrity::init(&conn)?;
    let store = Store::open(cfg.data_dir.join("events"), cfg.retention_days)?;
    // The key file is root-only; reading it is optional, the public key is what counts.
    let signing = SigningKey::load(&credential_path(&s.key_file)).ok();
    let trusted = match public_key {
        Some(p) => Some(PublicKey::load(p)?),
        None => trusted_key(&s, signing.as_ref()),
    };
    let copies = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut out = Vec::new();
            if let (Some(g), Some(_)) = (&cfg.graylog, &s.gelf) {
                match std::fs::read_to_string(&g.token_file) {
                    Ok(token) => {
                        let ca = g.ca_file.as_ref().and_then(|p| std::fs::read(p).ok());
                        match GraylogReader::new(
                            &g.url,
                            token.trim().to_owned(),
                            ca.as_deref(),
                            Duration::from_secs(30),
                        ) {
                            Ok(r) => {
                                let to = now();
                                out.push(
                                    r.read(
                                        to - time::Duration::days(i64::from(s.witness_days)),
                                        to,
                                    )
                                    .await,
                                );
                            }
                            Err(e) => out.push(WitnessCopy::unreachable(
                                WitnessKind::Graylog,
                                &g.url,
                                e.to_string(),
                            )),
                        }
                    }
                    Err(e) => out.push(WitnessCopy::unreachable(
                        WitnessKind::Graylog,
                        &g.url,
                        format!("reading the token file: {e}"),
                    )),
                }
            }
            if let Some(p) = &s.witness_file {
                out.push(witness::file_read(p));
            }
            out
        });
    let report = secops_integrity::verify(&VerifyInput {
        conn: &conn,
        partitions: Some((
            &StorePartitions(&store, &AtomicBool::new(false)),
            &s.manifests,
        )),
        trusted_key: trusted.as_ref(),
        signing_key: signing.as_ref().map(|k| k.public()),
        witnesses: &copies,
        now: now(),
        retention_days: cfg.retention_days,
        deep: if deep { Deep::All } else { Deep::None },
    })?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report_view(report.clone()))?
        );
    } else {
        print!("{}", report_text(&report));
    }
    Ok(report.ok)
}

/// The report as the terminal shows it.
pub fn report_text(r: &Report) -> String {
    use std::fmt::Write;
    let crit = r.critical().count();
    let mut o = String::new();
    let _ = writeln!(
        o,
        "integrity verify: {} ({crit} critical, {} warning)",
        if r.ok { "passed" } else { "FAILED" },
        r.issues_total - crit.min(r.issues_total)
    );
    let _ = writeln!(o, "key {}", r.key_id.as_deref().unwrap_or("none"));
    let _ = writeln!(
        o,
        "{:<12}{:>10}{:>13}  {:<22}first break",
        "stream", "records", "checkpoints", "last checkpoint"
    );
    for s in &r.streams {
        let _ = writeln!(
            o,
            "{:<12}{:>10}{:>13}  {:<22}{}",
            s.stream.as_str(),
            s.records,
            s.checkpoints,
            s.last_checkpoint
                .map(|(t, _)| rfc3339(t))
                .unwrap_or_else(|| "-".into()),
            s.first_break
                .map(|b| format!("seq {b}"))
                .unwrap_or_else(|| "-".into())
        );
    }
    for w in &r.witnesses {
        match &w.error {
            None => {
                let _ = writeln!(
                    o,
                    "witness {} {}: {} checkpoints read",
                    w.kind.as_str(),
                    w.target,
                    w.checkpoints
                );
            }
            Some(e) => {
                let _ = writeln!(
                    o,
                    "witness {} {}: unreachable: {e}",
                    w.kind.as_str(),
                    w.target
                );
            }
        }
    }
    if !r.partitions_checked.is_empty() {
        let _ = writeln!(
            o,
            "event days read in full: {}",
            r.partitions_checked.join(", ")
        );
    }
    if let Some(b) = &r.first_break {
        let _ = writeln!(o, "first break: {}", b.message);
    }
    for i in &r.issues {
        let level = match i.level {
            Level::Critical => "critical",
            Level::Warning => "warning",
        };
        let _ = writeln!(o, "  {level}: {}", i.message);
    }
    if r.issues_total > r.issues.len() {
        let _ = writeln!(o, "  ... and {} more", r.issues_total - r.issues.len());
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_scan_preserves_seal_and_retries_the_whole_day() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("events"), 30).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        secops_integrity::init(&conn).unwrap();
        let manifests = dir.path().join("manifests");
        let t = OffsetDateTime::now_utc();
        let mut original = secops_core::Event::new("test", "sample", "original");
        original.time = t - time::Duration::days(2);
        let day = original.time.date();
        store.append(&[original]).unwrap();
        store.commit().unwrap();
        let cancel = AtomicBool::new(false);
        let source = StorePartitions(&store, &cancel);
        let sweep = || partitions::sweep(&conn, &source, &manifests, t, 30, time::Duration::ZERO);
        assert_eq!(sweep().unwrap().sealed, vec![day]);
        let path = partitions::manifest_path(&manifests, day);
        let before = std::fs::read(&path).unwrap();
        let mut late = secops_core::Event::new("test", "sample", "late");
        late.time = t - time::Duration::days(2);
        store.append(&[late]).unwrap();
        store.commit().unwrap();
        cancel.store(true, Ordering::Relaxed);
        assert!(sweep().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(partitions::latest_by_day(&conn).unwrap()[&day].events, 1);
        cancel.store(false, Ordering::Relaxed);
        assert_eq!(sweep().unwrap().resealed.len(), 1);
        assert_eq!(partitions::latest_by_day(&conn).unwrap()[&day].events, 2);
        assert_eq!(partitions::Manifest::load(&path).unwrap().len(), 2);
    }

    #[test]
    fn url_hosts() {
        assert_eq!(
            url_host("https://10.0.10.62").as_deref(),
            Some("10.0.10.62")
        );
        assert_eq!(url_host("http://g:9000/api").as_deref(), Some("g"));
        assert_eq!(url_host("http://[::1]:9000").as_deref(), Some("[::1]"));
    }

    #[test]
    fn the_deploy_sample_keeps_the_key_beside_the_config_and_witnesses_to_graylog() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/secops/config.toml");
        let cfg = Config::load(&p).unwrap();
        let s = settings(&cfg);
        assert!(s.enabled);
        assert_eq!(s.key_file, Path::new("/etc/airgap-secops/integrity.key"));
        assert_eq!(s.public_file, Path::new("/etc/airgap-secops/integrity.pub"));
        assert_eq!(s.gelf.as_deref(), Some("10.0.10.62:12201"));
        assert_eq!(s.checkpoint, Duration::from_secs(15 * 60));
        assert_eq!(s.witness_file, None);
        let unit = std::fs::read_to_string(p.with_file_name("airgap-secops.service")).unwrap();
        assert!(unit.contains("LoadCredential=integrity.key:/etc/airgap-secops/integrity.key"));
        // Manifests go under data_dir, the one folder the unit may write.
        let data = cfg.data_dir.to_str().unwrap();
        assert!(
            unit.lines().any(|l| l
                .strip_prefix("ReadWritePaths=")
                .is_some_and(|p| p.split(' ').any(|p| data.starts_with(p)))),
            "{data}"
        );
    }

    #[test]
    fn out_of_range_settings_are_refused() {
        let cfg: Config = toml::from_str("[integrity]\ncheckpoint_minutes = 0").unwrap();
        assert!(cfg.integrity.validate().is_err());
        assert!(toml::from_str::<Config>("[integrity]\nchekpoint_minutes = 5").is_err());
    }

    #[test]
    fn graylog_witness_follows_the_graylog_section() {
        let mut cfg: Config = toml::from_str("").unwrap();
        assert_eq!(settings(&cfg).gelf, None);
        cfg =
            toml::from_str("[graylog]\nurl = \"https://10.0.10.62\"\ntoken_file = \"/t\"").unwrap();
        assert_eq!(settings(&cfg).gelf.as_deref(), Some("10.0.10.62:12201"));
        cfg.integrity.graylog_witness = Some(false);
        assert_eq!(settings(&cfg).gelf, None);
    }
}
