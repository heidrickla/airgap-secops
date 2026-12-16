//! secops-update: automated, staged and reversible patching for airgap-secops.
//!
//! - [`bundle`]: signed release bundles (Ed25519 over a manifest of sha256 hashes) and the
//!   downgrade rule.
//! - [`component`]: updating the sensor or agent binary from the server.
//! - [`swap`]: the atomic binary swap with the previous binary kept, and the start guard that
//!   reverts a binary that will not come up.
//! - [`snapshot`], [`news`], [`window`], [`health`] and [`os`]: OS patching of the Arch
//!   appliances against a pinned Arch Linux Archive date, held on manual-intervention news,
//!   checked before and after, rebooted inside the box's window and rolled back on failure.
//! - [`selfupdate`]: the ordered self-update of the server that the root helper runs.
//! - [`request`]: the one narrow interface from the server to the root helper.
//! - [`rings`]: the rollout rings the server walks: canary, sensors, Graylog, agents, server.
//! - [`protocol`]: what appliances and agents send to the server and get back.
//!
//! Every outside effect (pacman, systemctl, bootctl, the network, the clock) sits behind a
//! trait in the module that needs it, so the logic is tested without root or a real pacman.

pub mod bundle;
pub mod component;
pub mod config;
pub mod health;
pub mod news;
pub mod os;
pub mod protocol;
pub mod request;
pub mod rings;
#[cfg(feature = "helper")]
pub mod selfupdate;
pub mod snapshot;
pub mod swap;
pub mod version;
pub mod window;

pub use bundle::{Bundle, BundleError, FileKind, Manifest, PublicKey, SigningKey};
pub use snapshot::Snapshot;
pub use version::Version;
