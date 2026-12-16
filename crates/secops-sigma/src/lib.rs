//! secops-sigma: the community detection library. SigmaHQ rules arrive offline as a release
//! archive (dropped into a folder or uploaded), are kept in SQLite by Sigma id, compiled onto
//! secops-detect's stream rules through a field mapping the admin can extend, and run on
//! every event beside the platform's own rules. Re-imports update rules by id and keep the
//! admin's enable, severity and exclusion choices.
//!
//! Default enabled set: status stable or test, level medium or above, logsource and every
//! field mapped, and the rule compiles. Everything else is imported but off; what kept a
//! rule from compiling or mapping is listed with it.

pub mod archive;
pub mod compile;
pub mod library;
pub mod mapping;
pub mod model;
pub mod value;

#[cfg(test)]
mod tests;

pub use archive::{ArchiveError, unpack};
pub use compile::{Compiled, Exclusion, ExclusionOp, Tuning, compile, engine_id};
pub use library::{
    ImportReport, Library, ListPage, ListQuery, RuleDetail, RuleSummary, SigmaError, Stats,
    TestResult,
};
pub use mapping::FieldMapping;
pub use model::{LogSource, SigmaRule, parse_file};

use serde::Deserialize;
use std::path::PathBuf;

/// The `[sigma]` section of the server's config.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// SigmaHQ release archives (zip, tar.gz) or single rule files dropped here are imported.
    pub inbox: PathBuf,
    /// Seconds between inbox scans.
    pub scan_seconds: u64,
    /// An extension of the built-in field mapping (deploy/secops/sigma-mapping.yaml shape).
    pub mapping_file: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            inbox: "sigma/inbox".into(),
            scan_seconds: 300,
            mapping_file: None,
        }
    }
}

impl Config {
    /// The mapping in force: the built-in one, extended by `mapping_file` when set.
    pub fn mapping(&self) -> Result<FieldMapping, String> {
        match &self.mapping_file {
            None => Ok(FieldMapping::builtin()),
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| format!("reading {}: {e}", p.display()))?;
                FieldMapping::with_extension(&text).map_err(|e| format!("{}: {e}", p.display()))
            }
        }
    }
}
