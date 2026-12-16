//! Application protocol parsers. Each is bounded (record counts, byte caps,
//! pointer limits) and returns `None` or stops rather than panicking on any
//! input; every module carries a property test over random bytes.

pub mod dhcp;
pub mod dns;
pub mod http;
pub mod ssh;
pub mod tls;
pub mod x509;
