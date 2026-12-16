//! The one way the server asks the root helper for anything: a small JSON request file in a
//! spool folder that a systemd path unit watches (`airgap-update-request.path` starts
//! `airgap-update request`). There is no socket and no shell. The helper:
//!
//! - opens each file without following links and checks, on the open descriptor, that it is
//!   a regular file owned by the server's user, at most [`MAX_BYTES`], with one link;
//! - parses it strictly (unknown fields are refused) and checks every value: the id, the
//!   action, the snapshot date, the bundle's sha256;
//! - removes it before acting, so a request runs at most once;
//! - verifies a bundle again itself against the pinned key; the server's word is not enough.
//!
//! Results go to a status folder the server reads, one file per request id.

use crate::protocol::is_sha256;
use crate::snapshot::Snapshot;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const MAX_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Patch now: the OS update to `snapshot`, rebooting at once if one is needed.
    OsNow { snapshot: Snapshot },
    /// Move this box back to an earlier snapshot.
    OsRollback { snapshot: Snapshot },
    /// The server's self-update from a stored bundle.
    AppUpdate {
        bundle: String,
        version: String,
        #[serde(default)]
        rollback: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: String,
    pub rollout: Option<String>,
    pub action: Action,
}

/// What the helper writes back as `status/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub id: String,
    pub ok: bool,
    pub detail: String,
    pub time: String,
}

pub fn is_id(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Request {
    pub fn parse(bytes: &[u8]) -> Result<Request, String> {
        if bytes.len() as u64 > MAX_BYTES {
            return Err("the request is too large".into());
        }
        let r: Request = serde_json::from_slice(bytes).map_err(|e| format!("the request: {e}"))?;
        r.validate()?;
        Ok(r)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !is_id(&self.id) {
            return Err("the request id is not an id".into());
        }
        if let Some(r) = &self.rollout
            && !is_id(r)
        {
            return Err("the rollout id is not an id".into());
        }
        match &self.action {
            Action::AppUpdate {
                bundle, version, ..
            } => {
                if !is_sha256(bundle) {
                    return Err("the bundle is not a sha256".into());
                }
                version
                    .parse::<crate::Version>()
                    .map_err(|e| format!("the version: {e}"))?;
            }
            Action::OsNow { snapshot } | Action::OsRollback { snapshot } => {
                let today = time::OffsetDateTime::now_utc().date();
                if snapshot.date() > today {
                    return Err(format!("{snapshot} is in the future"));
                }
            }
        }
        Ok(())
    }

    /// The file name the server writes it under.
    pub fn file_name(&self) -> String {
        format!("{}.json", self.id)
    }
}

/// Reads one request file the way root must read a file from a folder another user can
/// write: no link following, checks made on the opened file, one link only, owned by
/// `owner_uid`, size-capped.
#[cfg(unix)]
pub fn read_request_file(path: &Path, owner_uid: u32) -> Result<Request, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("the request file name is not text")?;
    let stem = name
        .strip_suffix(".json")
        .filter(|s| is_id(s))
        .ok_or("the request file name is not <id>.json")?;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("opening the request: {e}"))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.file_type().is_file() {
        return Err("the request is not a regular file".into());
    }
    if m.uid() != owner_uid {
        return Err(format!(
            "the request is owned by uid {}, not the server's uid {owner_uid}",
            m.uid()
        ));
    }
    if m.nlink() != 1 {
        return Err("the request file has more than one link".into());
    }
    if m.len() > MAX_BYTES {
        return Err("the request is too large".into());
    }
    let mut buf = Vec::with_capacity(m.len() as usize);
    f.take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let r = Request::parse(&buf)?;
    if r.id != stem {
        return Err("the request id does not match its file name".into());
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_strictly() {
        let ok = br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"app_update","bundle":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"0.2.0"}}"#;
        let r = Request::parse(ok).unwrap();
        assert!(matches!(
            r.action,
            Action::AppUpdate {
                rollback: false,
                ..
            }
        ));
        let now = br#"{"id":"0190abcd-1234","rollout":"r-00000001","action":{"kind":"os_now","snapshot":"2026-12-01"}}"#;
        assert!(Request::parse(now).is_ok());
        for bad in [
            // A shell string in place of the action.
            &br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"exec","cmd":"id"}}"#[..],
            // An unknown extra field.
            br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"os_now","snapshot":"2026-12-01","args":"--overwrite"}}"#,
            br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"os_now","snapshot":"2026-12-01"},"run":"sh"}"#,
            // A path in the bundle field.
            br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"app_update","bundle":"../../etc/shadow","version":"0.2.0"}}"#,
            br#"{"id":"../../x","rollout":null,"action":{"kind":"os_now","snapshot":"2026-12-01"}}"#,
            br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"os_now","snapshot":"2999-01-01"}}"#,
            br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"os_now","snapshot":"2026-12-01; reboot"}}"#,
        ] {
            assert!(Request::parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert!(Request::parse(&vec![b' '; 5000]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn request_files_must_be_plain_owned_files_without_links() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let uid = std::fs::metadata(d.path()).unwrap().uid();
        let body = br#"{"id":"0190abcd-1234","rollout":null,"action":{"kind":"os_now","snapshot":"2026-12-01"}}"#;
        let p = d.path().join("0190abcd-1234.json");
        std::fs::write(&p, body).unwrap();
        assert!(read_request_file(&p, uid).is_ok());
        assert!(
            read_request_file(&p, uid + 1)
                .unwrap_err()
                .contains("owned by")
        );
        let other = d.path().join("0190abcd-9999.json");
        std::fs::write(&other, body).unwrap();
        assert!(
            read_request_file(&other, uid)
                .unwrap_err()
                .contains("file name")
        );
        let link = d.path().join("0190abcd-5555.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(
            read_request_file(&link, uid).is_err(),
            "a symlink is refused"
        );
        let hard = d.path().join("0190abcd-7777.json");
        std::fs::hard_link(&p, &hard).unwrap();
        assert!(read_request_file(&hard, uid).unwrap_err().contains("link"));
    }
}
