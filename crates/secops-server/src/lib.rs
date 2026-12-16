//! secops-server: the `airgap-secops` binary's library. It opens the store and the
//! database, wires ingest, detection, intel, cases and playbooks together
//! ([`app`]), and serves the API and the static UI ([`router`]).

pub mod api;
pub mod app;
pub mod audit;
pub mod auth;
pub mod config;
pub mod contain;
pub mod crown;
pub mod db;
pub mod deception;
pub mod edr;
pub mod geo;
pub mod hunt;
pub mod integrity;
pub mod intel;
pub mod ndr;
pub mod noise;
pub mod notify;
pub mod router;
pub mod rules;
pub mod sigma;
pub mod stats;
pub mod tls;
pub mod updates;
pub mod util;
pub mod validate;
pub mod web;
pub mod xdr;

pub use app::{App, Background};
pub use config::Config;
pub use router::router;
