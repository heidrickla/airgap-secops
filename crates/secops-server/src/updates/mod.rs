//! Automated patching: the Updates page and API, signed release bundles, the rollout rings,
//! the appliances' check-ins and the agents' update offers.
//!
//! The server never patches anything as root. Each appliance runs the root helper
//! `airgap-update` (crate secops-update) on a timer; it checks in here, learns the target its
//! ring is released to, and reports every step. On the server's own box the helper also takes
//! validated request files from `updates.requests_dir` through a systemd path unit, so "patch
//! now" and the server's self-update start at once.

pub mod api;
pub mod bundles;
pub mod observer;
pub mod store;

use crate::app::App;
use secops_core::{Alert, Entity, EntityKind, Severity};
use secops_update::bundle::PublicKey;
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use time::OffsetDateTime;
use uuid::Uuid;

pub use api::{agent_routes, routes, upload_routes};

/// `[updates]` in config.toml. Release signatures are always checked: there is no key that
/// turns that off, and an unknown key such as `verify = false` refuses to load.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesConfig {
    /// The release public key pinned at install (`ed25519:<base64>`). Without it no bundle
    /// is accepted.
    pub public_key_file: Option<PathBuf>,
    /// Verified bundles, named by sha256.
    pub bundles_dir: PathBuf,
    /// A folder watched for bundles dropped in by hand (the offline path).
    pub inbox: Option<PathBuf>,
    /// The token the appliances' update helpers present. Root-only on every box.
    pub appliance_token_file: Option<PathBuf>,
    /// Where the server writes request files for the helper on its own box.
    pub requests_dir: Option<PathBuf>,
    /// Where that helper writes back how each request went.
    pub status_dir: Option<PathBuf>,
    /// Optional release fetch: off unless set. Fetches `<fetch_url>/latest.agb` every
    /// `fetch_hours` and treats it like an upload. Reaches outside the box, so off by default.
    pub fetch_url: Option<String>,
    pub fetch_ca_file: Option<PathBuf>,
    pub fetch_hours: u32,
    pub max_bundle_mb: u64,
    /// An appliance silent this long counts as a missing heartbeat.
    pub checkin_stale_minutes: i64,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        UpdatesConfig {
            public_key_file: None,
            bundles_dir: "updates/bundles".into(),
            inbox: None,
            appliance_token_file: None,
            requests_dir: None,
            status_dir: None,
            fetch_url: None,
            fetch_ca_file: None,
            fetch_hours: 24,
            max_bundle_mb: 1024,
            checkin_stale_minutes: 180,
        }
    }
}

impl UpdatesConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(u) = &self.fetch_url {
            anyhow::ensure!(
                u.starts_with("https://"),
                "updates.fetch_url must be an https:// URL"
            );
        }
        anyhow::ensure!(
            (1..=8760).contains(&self.fetch_hours),
            "updates.fetch_hours must be between 1 and 8760"
        );
        anyhow::ensure!(
            (1..=8192).contains(&self.max_bundle_mb),
            "updates.max_bundle_mb must be between 1 and 8192"
        );
        anyhow::ensure!(
            self.checkin_stale_minutes >= 30,
            "updates.checkin_stale_minutes must be at least 30"
        );
        Ok(())
    }

    pub fn key(&self) -> Result<PublicKey, String> {
        let p = self
            .public_key_file
            .as_ref()
            .ok_or("no release key is pinned (updates.public_key_file)")?;
        PublicKey::load(p).map_err(|e| e.to_string())
    }
}

pub fn init(conn: &rusqlite::Connection) -> anyhow::Result<()> {
    store::init(conn)?;
    Ok(())
}

/// The tamper-evident audit chain, when one is built: every Updates action is recorded in the
/// audit table through [`App::audit`] and, once a chain registers itself here, in the chain.
pub trait AuditChain: Send + Sync {
    fn record(&self, user: &str, action: &str, target: &str, detail: &str);
}

static CHAIN: OnceLock<Box<dyn AuditChain>> = OnceLock::new();

/// Registers an extra chain; false when one already is. Not needed for tamper
/// evidence: these entries go to the `audit` table through [`App::audit`], and the
/// integrity sweeper (crate::integrity) chains every audit row.
pub fn set_audit_chain(c: Box<dyn AuditChain>) -> bool {
    CHAIN.set(c).is_ok()
}

pub(crate) fn audit(app: &App, user: &str, action: &str, target: &str, detail: &str) {
    app.audit(user, action, target, detail);
    if let Some(c) = CHAIN.get() {
        c.record(user, action, target, detail);
    }
}

/// Raises a patching alert. Every one has a `patching-` rule id, which is the tag mail and
/// the alert list filter on. `once` names the condition so it alerts one time only.
pub(crate) fn alert(
    app: &App,
    once: Option<&str>,
    rule: &str,
    severity: Severity,
    title: &str,
    host: Option<&str>,
    summary: &str,
) {
    let now = OffsetDateTime::now_utc();
    if let Some(k) = once
        && !store::first_alert(&app.db(), k, now.unix_timestamp())
    {
        return;
    }
    app.raise(vec![Alert {
        id: Uuid::now_v7(),
        time: now,
        rule_id: format!("patching-{rule}"),
        title: title.into(),
        severity,
        risk: match severity {
            Severity::Critical => 60,
            Severity::High => 40,
            _ => 10,
        },
        techniques: vec![],
        entities: host
            .map(|h| vec![Entity::new(EntityKind::Host, h)])
            .unwrap_or_default(),
        event_ids: vec![],
        summary: summary.into(),
        server_name: None,
        incident_id: None,
    }]);
}

/// Every minute: the inbox, the optional fetch, and the rollouts.
pub async fn tick(app: &Arc<App>) {
    let a = app.clone();
    let r = tokio::task::spawn_blocking(move || {
        bundles::scan_inbox(&a);
        observer::advance_all(&a);
    })
    .await;
    if let Err(e) = r {
        tracing::error!(error = %e, "updates tick panicked");
    }
    bundles::fetch_if_due(app).await;
}

pub(crate) fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_checking_has_no_off_switch() {
        let c: UpdatesConfig = toml::from_str("bundles_dir = \"/b\"").unwrap();
        c.validate().unwrap();
        assert!(c.fetch_url.is_none(), "fetching is off by default");
        for bad in [
            "verify = false",
            "verify_signatures = false",
            "insecure = true",
        ] {
            assert!(toml::from_str::<UpdatesConfig>(bad).is_err(), "{bad}");
        }
        let c: UpdatesConfig = toml::from_str("fetch_url = \"http://x\"").unwrap();
        assert!(c.validate().is_err());
    }
}
