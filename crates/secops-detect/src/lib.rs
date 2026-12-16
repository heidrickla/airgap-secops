//! secops-detect: detection rules, risk-based alerting, UEBA and ATT&CK coverage.
//!
//! Rules are YAML ([`Rule`]); an [`Engine`] evaluates stream rules per event and runs
//! scheduled rules through a [`secops_core::QueryEngine`]. Alerts feed [`Rba`], which keeps
//! decaying per-entity risk and raises a threshold alert; [`Ueba`] turns baseline
//! anomalies into low-severity alerts that feed the same score.
//!
//! Field names rules read are the normalized `Event` names and the dotted `fields` keys the
//! ingest parsers produce: `kind`, `action`, `user`, `src_ip`, `dst_ip`, `process`,
//! `process.parent.name`, `process.command_line`, `file.path`, `dst_port`, `dns.query`, `tags`.

mod cond;
mod engine;
mod error;
mod fieldtest;
mod rule;
mod samples;
mod span;
mod window;

pub mod attack;
pub mod rba;
pub mod ueba;

pub use cond::{Cond, CondError, Expr};
pub use engine::Engine;
pub use error::RuleError;
pub use rba::{EntityDetail, EntityRisk, Finding, Rba, RbaConfig, RbaError};
pub use rule::RuleNotify;
pub use rule::{Detection, Prior, Rule, RuleKind, RuleTest, Threshold, load_dir};
pub use samples::event_from_sample;
pub use span::Span;
pub use ueba::{Ueba, UebaConfig, UebaError};
