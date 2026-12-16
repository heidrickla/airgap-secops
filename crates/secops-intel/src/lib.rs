//! secops-intel: the threat intelligence platform of airgap-secops.
//!
//! [`IocStore`] keeps indicators in SQLite with one observation per source, a 0-99 score and
//! the evidence for it ([`score`]), sightings with analyst verdicts ([`sightings`]), remote
//! feed subscriptions ([`subscriptions`], fetched by [`fetch`]), the STIX 2.1 knowledge graph
//! with ATT&CK profiles and coverage ([`graph`]), reports ([`reports`]), saved YARA and
//! pattern hunts ([`hunts`]), warninglists ([`warninglist`]), vulnerability intelligence
//! ([`vulns`]), and the TAXII 2.1 server and MISP feed ([`taxii`], [`misp`]).
//!
//! [`import`] reads STIX 2.1, MISP events, MISP-style CSV and plain lists; [`FeedScanner`]
//! imports files dropped into `intel/inbox/<feed>/`. [`Matcher`] holds an in-memory snapshot
//! of the indicators that may match and the compiled hunts, and enriches events at ingest.
//! [`retrohunt`] searches stored events through a [`secops_core::QueryEngine`] when new
//! indicators arrive.

mod error;
mod feeds;
pub mod fetch;
pub mod graph;
pub mod hunts;
pub mod import;
pub mod indicators;
mod matcher;
pub mod misp;
mod model;
mod parsers;
pub mod reports;
pub mod retrohunt;
mod schema;
pub mod score;
pub mod sightings;
mod store;
pub mod subscriptions;
pub mod taxii;
pub mod vercmp;
pub mod vulns;
pub mod warninglist;

pub use error::{IntelError, Result};
pub use feeds::{FeedInfo, FeedScanner, FileImport};
pub use fetch::{FetchOptions, RunOutcome};
pub use graph::Coverage;
pub use hunts::{YaraRule, enabled_yara_rules};
pub use import::{ImportReport, import_auto, import_csv, import_list, import_stix, parse_pattern};
pub use matcher::{Hit, Matcher, Snapshot};
pub use model::{Ioc, IocType, NewIoc, detect, normalize, refang, url_host};
pub use retrohunt::{HuntQuery, RetrohuntOptions, build_queries, retrohunt};
pub use store::{Change, Chunk, ChunkLimits, IocQuery, IocStore, Relation, init, ioc_ref};
pub use vulns::{VulnHit, match_packages};
