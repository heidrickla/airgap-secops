//! secops-ndr: network detection and response for airgap-secops.
//!
//! The sensor side decodes packets ([`decode`]), tracks connections in a flow
//! table keyed by Community ID ([`flow`]), parses DNS, HTTP, TLS, SSH and DHCP
//! ([`proto`]), keeps a rolling pcap ring ([`ring`]) and reads pcap files
//! ([`pcap`]); [`sensor::run`] ties them to a capture thread. The server side
//! collects NetFlow and IPFIX ([`netflow`]) and runs the network analytics and
//! asset inventory ([`analytics`]). Field names follow docs/DESIGN-XDR.md.

pub mod analytics;
pub mod capture;
pub mod decode;
pub mod edge;
pub mod flow;
pub mod netflow;
pub mod oui;
pub mod pcap;
pub mod proto;
pub mod ring;
pub mod sensor;
pub mod stream;

pub use flow::{Engine, EngineStats, FlowConfig};

/// Errors from capture, files and configuration.
#[derive(Debug, thiserror::Error)]
pub enum NdrError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(String),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
}
