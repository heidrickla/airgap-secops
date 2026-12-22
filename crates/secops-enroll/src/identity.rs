//! What a computer keeps of its enrollment: its identity, the last policy, and the mark of
//! its last contact with the server.

use std::io;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use secops_core::agent::{EnrollRequest, EnrollResponse, Policy};
use serde::{Deserialize, Serialize};

use crate::transport::{Transport, status_of};

pub const IDENTITY: &str = "identity.json";
const POLICY: &str = "policy.json";
const CONTACT: &str = "contact";

#[derive(Serialize, Deserialize)]
pub struct Identity {
    pub agent_id: String,
    pub secret: String,
}

impl Identity {
    /// `None` when this computer is not enrolled.
    pub fn load(state: &Path) -> anyhow::Result<Option<Identity>> {
        let path = state.join(IDENTITY);
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .with_context(|| format!("{} is damaged", path.display()))
                .map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn text(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string(self)?)
    }
}

impl From<&EnrollResponse> for Identity {
    fn from(r: &EnrollResponse) -> Identity {
        Identity {
            agent_id: r.agent_id.clone(),
            secret: r.secret.clone(),
        }
    }
}

/// Replaces `path` by rename. On Windows the folder's access list is inherited.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let mut f = open.open(&tmp)?;
    io::Write::write_all(&mut f, data)?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// This computer, as it introduces itself at enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub hostname: String,
    pub machine_id: String,
    pub os: String,
    pub kernel: String,
}

impl Host {
    pub fn request(self, token: &str) -> EnrollRequest {
        EnrollRequest {
            token: token.to_owned(),
            hostname: self.hostname,
            machine_id: self.machine_id,
            os: self.os,
            kernel: self.kernel,
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

/// Signs `transport` in: with the saved identity, or by enrolling with the token file. Network
/// failures are retried; a refused token is fatal, since retrying cannot fix it. Returns the
/// agent's id and the policy to start with.
pub async fn sign_in(
    transport: &Transport,
    state: &Path,
    token_file: &Path,
    host: impl FnOnce() -> Host,
) -> anyhow::Result<(String, Policy, String)> {
    let (id, enrolled) = match Identity::load(state)? {
        Some(id) => (id, None),
        None => {
            let r = enroll(transport, state, token_file, host()).await?;
            (Identity::from(&r), Some((r.policy, r.policy_version)))
        }
    };
    transport.set_identity(&id.agent_id, &id.secret);
    let fetched = match enrolled {
        Some(p) => Ok(p),
        None => transport.policy().await,
    };
    let (policy, version) = match fetched {
        Ok((p, v)) => {
            save_policy(state, &p, &v);
            (p, v)
        }
        Err(e) => {
            tracing::warn!(error = %e, "fetching the policy failed; using the saved one");
            saved_policy(state).unwrap_or_default()
        }
    };
    Ok((id.agent_id, policy, version))
}

async fn enroll(
    transport: &Transport,
    state: &Path,
    token_file: &Path,
    host: Host,
) -> anyhow::Result<EnrollResponse> {
    let token = std::fs::read_to_string(token_file).with_context(|| {
        format!(
            "not enrolled and no enrollment token at {}",
            token_file.display()
        )
    })?;
    let req = host.request(token.trim());
    loop {
        match transport.enroll(&req).await {
            Ok(r) => {
                write_private(&state.join(IDENTITY), Identity::from(&r).text()?.as_bytes())?;
                // The token is spent; leave nothing reusable behind.
                if let Err(e) = std::fs::remove_file(token_file) {
                    tracing::warn!(error = %e, "could not remove the spent enrollment token file");
                }
                tracing::info!(agent_id = %r.agent_id, "enrolled");
                return Ok(r);
            }
            Err(e) if matches!(status_of(&e), Some(400 | 401 | 403)) => {
                bail!("enrollment refused: {e}");
            }
            Err(e) => {
                tracing::warn!(error = %e, "enrollment failed; retrying in 30 seconds");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

pub fn save_policy(state: &Path, p: &Policy, version: &str) {
    let v = serde_json::json!({"policy": p, "version": version});
    if let Err(e) = write_private(&state.join(POLICY), v.to_string().as_bytes()) {
        tracing::warn!(error = %e, "could not save the policy");
    }
}

/// The policy last fetched, and its version.
pub fn saved_policy(state: &Path) -> Option<(Policy, String)> {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state.join(POLICY)).ok()?).ok()?;
    Some((
        serde_json::from_value(v["policy"].clone()).ok()?,
        v["version"].as_str()?.to_owned(),
    ))
}

/// Marks that the server just took this process's heartbeat; the installer waits for it.
pub fn mark_contact(state: &Path) {
    if let Err(e) = write_private(
        &state.join(CONTACT),
        std::process::id().to_string().as_bytes(),
    ) {
        tracing::warn!(error = %e, "could not mark the contact with the server");
    }
}

/// The process that last reached the server, and how long ago.
pub fn last_contact(state: &Path) -> Option<(u32, Duration)> {
    let path = state.join(CONTACT);
    let pid = std::fs::read_to_string(&path).ok()?.parse().ok()?;
    let at = std::fs::metadata(&path).ok()?.modified().ok()?;
    Some((pid, at.elapsed().unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_identity_is_not_taken_for_a_new_computer() {
        let d = tempfile::tempdir().unwrap();
        assert!(Identity::load(d.path()).unwrap().is_none());
        std::fs::write(d.path().join(IDENTITY), "{").unwrap();
        assert!(Identity::load(d.path()).is_err());
    }

    #[test]
    fn the_contact_mark_names_this_process() {
        let d = tempfile::tempdir().unwrap();
        assert!(last_contact(d.path()).is_none());
        mark_contact(d.path());
        let (pid, ago) = last_contact(d.path()).unwrap();
        assert_eq!(pid, std::process::id());
        assert!(ago < Duration::from_secs(60));
    }
}
