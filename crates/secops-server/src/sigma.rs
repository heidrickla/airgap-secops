//! The Sigma library in the server: opened beside the database, fed by the inbox timer,
//! evaluated on every ingested event (app.rs) and counted in ATT&CK coverage (intel.rs,
//! api/detect.rs). Its routes are in api/sigma.rs.

use crate::app::App;
use crate::db;
use anyhow::Context;
use secops_sigma::Library;
use std::path::Path;
use time::OffsetDateTime;

/// Opens the library on the server database with the configured field mapping.
pub fn open(cfg: &secops_sigma::Config, db_path: &Path) -> anyhow::Result<Library> {
    let mapping = cfg.mapping().map_err(anyhow::Error::msg)?;
    let lib = Library::open(db::open(db_path)?, mapping).context("opening the Sigma library")?;
    let s = lib.stats();
    tracing::info!(
        rules = s.total,
        enabled = s.enabled,
        tuned = s.tuned,
        "Sigma library loaded"
    );
    Ok(lib)
}

impl App {
    /// Imports archives dropped in `sigma.inbox`, once each, and audits every import.
    pub(crate) fn scan_sigma(&self) {
        for r in self
            .sigma
            .scan_inbox(&self.cfg.sigma.inbox, OffsetDateTime::now_utc())
        {
            tracing::info!(
                file = %r.source,
                rules = r.rules,
                added = r.added,
                updated = r.updated,
                enabled = r.enabled,
                failed = r.failed.len(),
                "Sigma archive imported"
            );
            self.audit(
                "inbox",
                "sigma.import",
                &r.source,
                &format!(
                    "{} rules: {} added, {} updated, {} enabled",
                    r.rules, r.added, r.updated, r.enabled
                ),
            );
        }
    }
}
