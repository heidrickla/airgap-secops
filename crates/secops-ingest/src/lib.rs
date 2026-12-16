//! secops-ingest: listeners, the Graylog puller, parsers, the operator pipeline
//! and enrichment. See docs/DESIGN.md (secops-ingest and Data flow).
//!
//! Raw events come from the listeners, the HTTP helper and the puller; a
//! [`Processor`] then parses, applies pipeline rules and enriches them.

pub mod cloudflare;
pub mod engines;
pub mod fields;
pub mod gelf;
pub mod graylog;
pub mod http;
pub mod listener;
pub mod parsers;
pub mod pipeline;
pub mod processor;
pub mod pull;
pub mod stats;
pub mod syslog;
pub mod vcenter;

pub use engines::engine_event;
pub use gelf::{GelfConfig, spawn_gelf_tcp, spawn_gelf_udp};
pub use graylog::{GraylogConfig, GraylogPuller, PullerStatus, StatusHandle};
pub use http::events_from_json;
pub use listener::{ListenerConfig, ListenerHandle, spawn_syslog_tcp, spawn_syslog_udp};
pub use parsers::ParserRegistry;
pub use pipeline::{Assets, Pipeline};
pub use processor::{IocCallback, Processor, spawn_processor};
pub use stats::{ListenerStats, StatsSnapshot};

/// Errors from configuration, decoding and the puller.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("config: {0}")]
    Config(String),
    #[error("graylog: {0}")]
    Graylog(String),
    #[error("pull connector: {0}")]
    Pull(String),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
}
