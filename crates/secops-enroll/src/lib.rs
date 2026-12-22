//! How a computer joins an Airgap SecOps server and talks to it: the HTTPS transport, the
//! identity it keeps, and the parts the guided installs of the agent and the sensor share.

pub mod identity;
pub mod join;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod transport;

pub use identity::{Host, Identity};
pub use join::JoinArgs;
pub use transport::{Server, Transport};

/// For a command line that is otherwise not async. One runtime serves the whole command: a
/// connection kept open belongs to the runtime that made it.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
