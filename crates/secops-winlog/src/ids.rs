//! Process entity ids for Windows events, in the platform's form: 32 lowercase
//! hex characters, stable for one process for its whole life.

use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// A Sysmon `ProcessGuid` (`{8a7c5d1e-1f2b-6789-0a00-000000002f00}`) as an
/// entity id: its 32 hex digits. Sysmon gives one process the same GUID in
/// every event, across reboots unique, so it is the id as it stands.
pub fn guid_entity_id(guid: &str) -> Option<String> {
    let hex: String = guid
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .chars()
        .filter(|c| *c != '-')
        .collect();
    (hex.len() == 32
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && hex.bytes().any(|b| b != b'0'))
    .then(|| hex.to_ascii_lowercase())
}

/// The entity id of a process a Security 4688 event announces: hex of the
/// first 16 bytes of sha256 over `win:<computer>:<pid>:<creation time in
/// nanoseconds>`. The event's time is the creation time, to 100 ns, so the
/// pair names one process across pid reuse.
pub fn audit_entity_id(computer: &str, pid: u32, created: OffsetDateTime) -> String {
    let mut h = Sha256::new();
    h.update(
        format!(
            "win:{}:{pid}:{}",
            computer.to_ascii_lowercase(),
            created.unix_timestamp_nanos()
        )
        .as_bytes(),
    );
    h.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
