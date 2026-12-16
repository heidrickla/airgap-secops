//! secops-integrity: tamper-evident storage for the secops server.
//!
//! Every record that matters for an investigation (audit entries, alerts,
//! incident timeline entries, incident states and the manifest of each sealed
//! event day) is copied into a per-stream hash chain ([`chain`]) by a sweeper
//! ([`sources`], [`partitions`]). Checkpoints of each chain head are signed with
//! an ed25519 key ([`keys`], [`checkpoint`]) and sent to witnesses off the box
//! ([`witness`]). [`verify`] walks everything and reports the first break.
//! The byte forms are fixed in [`canonical`] and `docs/INTEGRITY.md`.

pub mod canonical;
pub mod chain;
pub mod checkpoint;
pub mod keys;
pub mod partitions;
pub mod sources;
pub mod verify;
pub mod witness;

pub use chain::{STREAMS, Stream};
pub use checkpoint::{Checkpoint, SignedCheckpoint, StoredCheckpoint};
pub use keys::{PublicKey, SigningKey};
pub use partitions::PartitionSource;
pub use verify::{Deep, Issue, IssueKind, Level, Report, VerifyInput, verify};
pub use witness::WitnessCopy;

#[derive(Debug, thiserror::Error)]
pub enum IntegrityError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("canonical form: {0}")]
    Canonical(#[from] canonical::CanonicalError),
    #[error("key: {0}")]
    Key(String),
    #[error("witness: {0}")]
    Witness(String),
    #[error("event store: {0}")]
    Store(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, IntegrityError>;

/// Creates every integrity table.
pub fn init(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    chain::init(conn)?;
    checkpoint::init(conn)
}
