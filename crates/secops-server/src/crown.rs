//! The crown-jewel sources (secops-crown, docs/CROWN.md) in the running server:
//! the baselines and context added to each event before the rules run, the
//! per-source silence monitor, the vCenter and Cloudflare pull connectors (each
//! off unless `[crown.vcenter]` or `[crown.cloudflare]` says `enabled = true`),
//! and the shipped dashboards.

use crate::config::Config;
use crate::db;
use anyhow::Context;
use rusqlite::{Connection, params};
use secops_core::Event;
use secops_crown::{Baseline, CrownConfig, Health};
use secops_ingest::cloudflare::{CloudflareConfig, CloudflarePuller};
use secops_ingest::pull::PullHandle;
use secops_ingest::vcenter::{VcenterConfig, VcenterPuller, parse_credentials};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Values not seen for this long leave the first-seen baselines.
const BASELINE_DAYS: u32 = 90;

/// One pull connector as the Sources page shows it.
pub struct Connector {
    pub name: &'static str,
    /// Where it pulls from, without credentials.
    pub target: String,
    pub enabled: bool,
    pub status: Option<PullHandle>,
}

pub struct Crown {
    pub health: Health,
    pub baseline: Baseline,
    pub connectors: Vec<Connector>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    last_prune: Mutex<Option<OffsetDateTime>>,
}

fn read_secret(path: &Path, what: &str) -> anyhow::Result<String> {
    let s = std::fs::read_to_string(path)
        .with_context(|| format!("reading the {what} file {}", path.display()))?;
    let s = s.trim().to_owned();
    anyhow::ensure!(!s.is_empty(), "the {what} file {} is empty", path.display());
    Ok(s)
}

fn read_ca(path: Option<&Path>) -> anyhow::Result<Option<Vec<u8>>> {
    path.map(|p| std::fs::read(p).with_context(|| format!("reading {}", p.display())))
        .transpose()
}

/// Installs each shipped crown dashboard once; an existing one (perhaps edited) is kept,
/// and one a user deleted stays deleted.
pub fn install_dashboards(conn: &Connection) -> anyhow::Result<usize> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut added = 0;
    for d in secops_crown::dashboards::dashboards() {
        added += conn.execute(
            "INSERT OR IGNORE INTO srv_dashboards (id, name, panels, updated)
             SELECT ?1, ?2, ?3, ?4
             WHERE NOT EXISTS (SELECT 1 FROM srv_dashboards_removed WHERE id = ?1)",
            params![d.id, d.name, Value::Array(d.panels).to_string(), now],
        )?;
    }
    Ok(added)
}

impl Crown {
    /// Opens the baselines and the monitor, installs the dashboards and starts
    /// whichever connectors are enabled.
    pub fn start(
        cfg: &Config,
        db_path: &Path,
        conn: &Connection,
        tx: &mpsc::Sender<Event>,
    ) -> anyhow::Result<Crown> {
        let c = &cfg.crown;
        let health = Health::new(db::open(db_path)?, c).context("crown source monitor")?;
        let baseline = Baseline::new(db::open(db_path)?, c).context("crown baselines")?;
        let added = install_dashboards(conn)?;
        let mut connectors = Vec::new();
        let mut tasks = Vec::new();
        match &c.vcenter {
            Some(v) if v.enabled => {
                let (user, password) =
                    parse_credentials(&read_secret(&v.token_file, "vCenter token")?)?;
                let mut vc = VcenterConfig::new(&v.url, &user, &password);
                vc.interval = Duration::from_secs(v.poll_seconds);
                vc.ca_pem = read_ca(v.ca_file.as_deref())?;
                let p = VcenterPuller::new(vc, db::open(db_path)?)
                    .context("starting the vCenter connector")?;
                connectors.push(Connector {
                    name: "vcenter",
                    target: v.url.clone(),
                    enabled: true,
                    status: Some(p.status_handle()),
                });
                tracing::info!(url = %v.url, "pulling vCenter events");
                tasks.push(p.spawn(tx.clone()));
            }
            Some(v) => connectors.push(Connector {
                name: "vcenter",
                target: v.url.clone(),
                enabled: false,
                status: None,
            }),
            None => {}
        }
        match &c.cloudflare {
            Some(f) if f.enabled => {
                let token = read_secret(&f.token_file, "Cloudflare token")?;
                let mut cc = CloudflareConfig::new(&f.account_id, &token);
                if let Some(b) = &f.api_base {
                    cc.api_base = b.clone();
                }
                cc.interval = Duration::from_secs(f.poll_seconds);
                cc.access = f.access;
                cc.audit = f.audit;
                cc.ca_pem = read_ca(f.ca_file.as_deref())?;
                let target = format!("{}/accounts/{}", cc.api_base, f.account_id);
                let p = CloudflarePuller::new(cc, db::open(db_path)?)
                    .context("starting the Cloudflare connector")?;
                connectors.push(Connector {
                    name: "cloudflare",
                    target,
                    enabled: true,
                    status: Some(p.status_handle()),
                });
                tracing::info!(account = %f.account_id, "pulling Cloudflare logs");
                tasks.push(p.spawn(tx.clone()));
            }
            Some(f) => connectors.push(Connector {
                name: "cloudflare",
                target: format!("account {}", f.account_id),
                enabled: false,
                status: None,
            }),
            None => {}
        }
        tracing::info!(
            dashboards_added = added,
            connectors = tasks.len(),
            "crown sources ready"
        );
        Ok(Crown {
            health,
            baseline,
            connectors,
            tasks: Mutex::new(tasks),
            last_prune: Mutex::new(None),
        })
    }

    /// For each processed batch, before it is stored and the rules run.
    pub fn on_batch(&self, events: &mut [Event]) {
        for ev in events.iter_mut() {
            if let Err(e) = self.baseline.enrich(ev) {
                tracing::warn!(error = %e, "crown baseline failed on an event");
            }
        }
        self.health.observe(events, OffsetDateTime::now_utc());
    }

    /// Stops the connectors.
    pub fn stop(&self) {
        for t in self.tasks.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            t.abort();
        }
    }

    /// `GET /api/crown/sources`.
    pub fn status(&self, cfg: &CrownConfig, now: OffsetDateTime) -> Value {
        let connectors: Vec<Value> = self
            .connectors
            .iter()
            .map(|c| {
                let st = c.status.as_ref().map(PullHandle::get);
                json!({
                    "name": c.name,
                    "target": c.target,
                    "enabled": c.enabled,
                    "last_pull": st.as_ref().and_then(|s| s.last_pull).map(crate::util::rfc3339),
                    "last_success": st.as_ref().and_then(|s| s.last_success).map(crate::util::rfc3339),
                    "cursor": st.as_ref().and_then(|s| s.cursor).map(crate::util::rfc3339),
                    "pulled": st.as_ref().map_or(0, |s| s.pulled),
                    "error": st.and_then(|s| s.last_error),
                })
            })
            .collect();
        json!({
            "sources": self.health.status(now),
            "connectors": connectors,
            "work_hours": cfg.work_hours,
            "learning_days": cfg.learning_days,
            "sensitive_vms": cfg.sensitive_vms,
            "crown_hosts": cfg.crown_hosts,
        })
    }
}

/// Every minute: silence and recovery events into the pipeline, and an hourly
/// prune of baseline values nobody has used in 90 days.
pub fn tick(app: &crate::App) {
    let now = OffsetDateTime::now_utc();
    match app.crown.health.check(now) {
        Ok(events) => {
            for e in events {
                tracing::warn!(source = ?e.get("source.id"), action = ?e.action, "crown source state changed");
                if app.raw_tx.blocking_send(e).is_err() {
                    tracing::error!("pipeline stopped; crown source event lost");
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "crown source check failed"),
    }
    let mut last = app
        .crown
        .last_prune
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if last.is_none_or(|l| now - l >= time::Duration::hours(1)) {
        *last = Some(now);
        match app
            .crown
            .baseline
            .prune(now.unix_timestamp(), BASELINE_DAYS)
        {
            Ok(n) if n > 0 => tracing::info!(values = n, "crown baselines pruned"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "crown baseline prune failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboards_install_once_and_keep_edits() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE srv_dashboards (id TEXT PRIMARY KEY, name TEXT NOT NULL, panels TEXT NOT NULL, updated INTEGER NOT NULL);
             CREATE TABLE srv_dashboards_removed (id TEXT PRIMARY KEY, removed INTEGER NOT NULL)",
        )
        .unwrap();
        let n = install_dashboards(&conn).unwrap();
        assert_eq!(n, secops_crown::dashboards::dashboards().len());
        conn.execute(
            "UPDATE srv_dashboards SET name = 'mine' WHERE id = 'crown-forge'",
            [],
        )
        .unwrap();
        assert_eq!(install_dashboards(&conn).unwrap(), 0);
        let name: String = conn
            .query_row(
                "SELECT name FROM srv_dashboards WHERE id = 'crown-forge'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(name, "mine");
        // Deleted by a user (as the API does): not installed again.
        conn.execute_batch(
            "DELETE FROM srv_dashboards WHERE id = 'crown-forge';
             INSERT INTO srv_dashboards_removed (id, removed) VALUES ('crown-forge', 0)",
        )
        .unwrap();
        assert_eq!(install_dashboards(&conn).unwrap(), 0);
        let left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM srv_dashboards WHERE id = 'crown-forge'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }
}
