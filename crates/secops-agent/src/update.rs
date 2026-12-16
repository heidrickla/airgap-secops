//! Agent self-update. The server offers a release on the heartbeat once the agents' ring is
//! released to it. The agent fetches the signed manifest and checks it against the release
//! key pinned at install, refuses a downgrade unless the offer is an explicit rollback,
//! fetches its binary and checks the sha256, runs it with `--version`, and swaps it in with
//! the previous binary kept. It then exits and the service manager starts the new one.
//!
//! The new binary is on trial: it must get a good heartbeat in within `health_minutes`, and
//! must not crash-loop. If either fails, the previous binary is put back by itself (on the
//! next start, or at the deadline) and the outcome is reported to the server.

use crate::config::UpdateConfig;
use crate::transport::Transport;
use secops_core::agent::UpdateOffer;
use secops_update::bundle::{self, FileEntry, FileKind, Intent, Manifest, PublicKey};
use secops_update::protocol::{AgentReport, SignedManifest};
use secops_update::swap::{self, Start};
use secops_update::version::Version;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Starts in a row before a new binary counts as crash-looping.
const MAX_STARTS: u32 = 3;

pub fn kind() -> FileKind {
    if cfg!(windows) {
        FileKind::AgentWindows
    } else {
        FileKind::AgentLinux
    }
}

pub struct Updater {
    pub key: PublicKey,
    pub state: swap::State,
    pub binary: PathBuf,
    pub health_secs: i64,
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

impl Updater {
    /// None when updates are off or no release key is pinned: offers are then ignored.
    pub fn new(cfg: &UpdateConfig, state_dir: &Path) -> Option<Updater> {
        if !cfg.enabled {
            return None;
        }
        let key = match PublicKey::load(cfg.public_key_file.as_ref()?) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(error = %e, "no usable release key: updates are off");
                return None;
            }
        };
        let binary = std::env::current_exe().ok()?;
        Some(Updater {
            key,
            state: swap::State::new(state_dir.join("update")),
            binary,
            health_secs: cfg.health_minutes as i64 * 60,
        })
    }

    /// Call first thing. Err means the previous binary was put back: exit so it starts.
    pub fn on_start(&self) -> Result<(), String> {
        match swap::on_start(&self.state, &self.binary, MAX_STARTS, now()) {
            Ok(Start::Reverted(o)) => Err(o.reason),
            Ok(Start::Trial(t)) => {
                tracing::info!(version = %t.version, previous = %t.previous, attempt = t.attempts, "new version on trial");
                Ok(())
            }
            Ok(Start::Normal) => Ok(()),
            Err(e) => {
                tracing::error!(error = %e, "checking the update trial failed");
                Ok(())
            }
        }
    }

    /// A heartbeat went through on this binary.
    pub fn heartbeat_ok(&self) {
        if let Err(e) = self.state.healthy() {
            tracing::warn!(error = %e, "marking the update healthy failed");
        }
    }

    /// Ends a trial at its deadline. True when the previous binary was put back.
    pub fn tick(&self) -> bool {
        match swap::on_tick(&self.state, &self.binary, now()) {
            Ok(Some(o)) => o.result == swap::Result::Reverted,
            Ok(None) => false,
            Err(e) => {
                tracing::error!(error = %e, "ending the update trial failed");
                false
            }
        }
    }

    /// Sends a finished trial's outcome, once.
    pub async fn report(&self, t: &Transport) {
        let Some(o) = self.state.outcome() else {
            return;
        };
        let r = AgentReport {
            version: o.version,
            previous: o.previous,
            result: match o.result {
                swap::Result::Confirmed => "confirmed".into(),
                swap::Result::Reverted => "reverted".into(),
            },
            reason: o.reason,
            rollout: o.id,
        };
        match t.post_json("/api/agent/update/report", &r).await {
            Ok(()) => self.state.reported(),
            Err(e) => tracing::warn!(error = %e, "reporting the update outcome failed; will retry"),
        }
    }

    /// Takes an offer. Ok(true) means the new binary is in place: exit so it starts.
    pub async fn apply(&self, t: &Transport, offer: &UpdateOffer) -> Result<bool, String> {
        if offer.version == VERSION || self.state.trial().is_some() {
            return Ok(false);
        }
        let sm: SignedManifest = t
            .get_json(&format!("/api/agent/update/{}/manifest", offer.bundle))
            .await
            .map_err(|e| e.to_string())?;
        let entry = check_offer(&sm, &self.key, offer, kind())?;
        let data = t
            .get_bytes(&format!("/api/agent/update/{}/file", offer.bundle))
            .await
            .map_err(|e| e.to_string())?;
        let (binary, health, state) = (
            self.binary.clone(),
            self.health_secs,
            self.state.dir.clone(),
        );
        let offer = offer.clone();
        tokio::task::spawn_blocking(move || {
            stage(
                &binary,
                &data,
                &entry,
                &swap::State::new(state),
                &offer,
                health,
                smoke,
            )
        })
        .await
        .map_err(|e| e.to_string())??;
        Ok(true)
    }

    /// Reports an offer that never got as far as a trial.
    pub async fn report_failure(&self, t: &Transport, offer: &UpdateOffer, why: &str) {
        let r = AgentReport {
            version: offer.version.clone(),
            previous: VERSION.into(),
            result: "failed".into(),
            reason: why.chars().take(500).collect(),
            rollout: Some(offer.rollout.clone()),
        };
        if let Err(e) = t.post_json("/api/agent/update/report", &r).await {
            tracing::warn!(error = %e, "reporting the failed update failed");
        }
    }
}

/// The checks before anything is fetched: the manifest's signature against the pinned key,
/// that it is the version offered, the downgrade rule, and that it carries this binary.
pub fn check_offer(
    sm: &SignedManifest,
    key: &PublicKey,
    offer: &UpdateOffer,
    kind: FileKind,
) -> Result<FileEntry, String> {
    let m: Manifest = sm.verify(key).map_err(|e| e.to_string())?;
    if m.version.to_string() != offer.version {
        return Err(format!(
            "offered {} but the signed manifest is {}",
            offer.version, m.version
        ));
    }
    let intent = if offer.rollback {
        Intent::Rollback
    } else {
        Intent::Upgrade
    };
    let current: Option<Version> = VERSION.parse().ok();
    bundle::check_install(&m, kind, current, intent).map_err(|e| e.to_string())?;
    m.file(kind)
        .cloned()
        .ok_or_else(|| format!("the release has no {} binary", kind.as_str()))
}

/// Checks the download, runs it, swaps it in and starts the trial.
pub fn stage(
    binary: &Path,
    data: &[u8],
    entry: &FileEntry,
    state: &swap::State,
    offer: &UpdateOffer,
    health_secs: i64,
    smoke: fn(&Path, &str) -> Result<(), String>,
) -> Result<(), String> {
    if data.len() as u64 != entry.size || bundle::sha256_hex(data) != entry.sha256 {
        return Err("the download does not match the signed sha256".into());
    }
    let trial = swap::sibling(binary, ".trial");
    let ran = std::fs::write(&trial, data)
        .map_err(|e| e.to_string())
        .and_then(|_| bundle::set_mode(&trial, 0o755).map_err(|e| e.to_string()))
        .and_then(|_| smoke(&trial, &offer.version));
    let _ = std::fs::remove_file(&trial);
    ran.map_err(|e| format!("the new binary does not run: {e}"))?;
    swap::install(binary, data, &entry.sha256, entry.mode).map_err(|e| e.to_string())?;
    state
        .begin(
            &offer.version,
            VERSION,
            now(),
            health_secs,
            Some(offer.rollout.clone()),
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// `<binary> --version` must name the offered version.
pub fn smoke(path: &Path, version: &str) -> Result<(), String> {
    let out = std::process::Command::new(path)
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    match text.split_whitespace().nth(1) {
        Some(v) if v == version => Ok(()),
        Some(v) => Err(format!("it says it is {v}")),
        None => Err("it printed no version".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_update::bundle::{BuildInfo, MinCompatible, SigningKey, Source, SourceData};

    fn key() -> SigningKey {
        SigningKey::from_pkcs8(&SigningKey::generate_pkcs8().unwrap()).unwrap()
    }

    fn release(k: &SigningKey, version: &str) -> (SignedManifest, Vec<u8>) {
        let data = format!("agent {version}").into_bytes();
        let mut out = Vec::new();
        bundle::build(
            BuildInfo {
                version: version.parse().unwrap(),
                created: "2026-12-15T00:00:00Z".into(),
                min_compatible: MinCompatible {
                    server: "0.0.1".parse().unwrap(),
                    sensor: "0.0.1".parse().unwrap(),
                    agent: "0.0.1".parse().unwrap(),
                },
                migrations: vec![],
            },
            vec![Source {
                path: "bin/airgap-agent".into(),
                kind: FileKind::AgentLinux,
                mode: 0o755,
                data: SourceData::Bytes(data.clone()),
            }],
            k,
            &mut out,
        )
        .unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("b.agb");
        std::fs::write(&p, &out).unwrap();
        let b = bundle::Bundle::open(&p, &k.public()).unwrap();
        (SignedManifest::new(&b.manifest_raw, &b.signature), data)
    }

    fn offer(v: &str, rollback: bool) -> UpdateOffer {
        UpdateOffer {
            version: v.into(),
            bundle: "0".repeat(64),
            rollout: "r-1".into(),
            rollback,
        }
    }

    fn ok(_: &Path, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn broken(_: &Path, _: &str) -> Result<(), String> {
        Err("exec format error".into())
    }

    fn newer() -> String {
        let v: Version = VERSION.parse().unwrap();
        format!("{}.{}.{}", v.major, v.minor, v.patch + 1)
    }

    #[test]
    fn offers_are_checked_against_the_pinned_key_and_the_downgrade_rule() {
        let k = key();
        let (sm, _) = release(&k, &newer());
        assert!(
            check_offer(
                &sm,
                &k.public(),
                &offer(&newer(), false),
                FileKind::AgentLinux
            )
            .is_ok()
        );
        let e = check_offer(
            &sm,
            &key().public(),
            &offer(&newer(), false),
            FileKind::AgentLinux,
        )
        .unwrap_err();
        assert!(e.contains("signature"), "{e}");
        let e = check_offer(
            &sm,
            &k.public(),
            &offer("9.9.9", false),
            FileKind::AgentLinux,
        )
        .unwrap_err();
        assert!(e.contains("signed manifest is"), "{e}");
        assert!(
            check_offer(
                &sm,
                &k.public(),
                &offer(&newer(), false),
                FileKind::AgentWindows
            )
            .is_err()
        );
        let (old, _) = release(&k, "0.0.1");
        let e = check_offer(
            &old,
            &k.public(),
            &offer("0.0.1", false),
            FileKind::AgentLinux,
        )
        .unwrap_err();
        assert!(e.contains("older"), "{e}");
        assert!(
            check_offer(
                &old,
                &k.public(),
                &offer("0.0.1", true),
                FileKind::AgentLinux
            )
            .is_ok()
        );
    }

    #[test]
    fn a_staged_update_reverts_itself_when_it_never_proves_healthy() {
        let k = key();
        let (sm, data) = release(&k, &newer());
        let o = offer(&newer(), false);
        let entry = check_offer(&sm, &k.public(), &o, FileKind::AgentLinux).unwrap();
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("airgap-agent");
        std::fs::write(&bin, b"agent old").unwrap();
        let st = swap::State::new(d.path().join("update"));

        // A download that does not match, or a binary that does not run, changes nothing.
        let e = stage(&bin, b"tampered", &entry, &st, &o, 600, ok).unwrap_err();
        assert!(e.contains("sha256"));
        let e = stage(&bin, &data, &entry, &st, &o, 600, broken).unwrap_err();
        assert!(e.contains("does not run"));
        assert_eq!(std::fs::read(&bin).unwrap(), b"agent old");
        assert!(st.trial().is_none());

        stage(&bin, &data, &entry, &st, &o, 600, ok).unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), data);
        let u = Updater {
            key: k.public(),
            state: swap::State::new(d.path().join("update")),
            binary: bin.clone(),
            health_secs: 600,
        };
        // Started, never healthy, deadline passes: the old binary is back and the outcome
        // waits to be reported.
        u.on_start().unwrap();
        let mut t = u.state.trial().unwrap();
        t.deadline = now() - 1;
        u.state.save_trial(&t).unwrap();
        assert!(u.tick(), "reverted");
        assert_eq!(std::fs::read(&bin).unwrap(), b"agent old");
        let out = u.state.outcome().unwrap();
        assert_eq!(out.result, swap::Result::Reverted);
        assert_eq!(out.id.as_deref(), Some("r-1"));
    }

    #[test]
    fn a_crash_looping_update_reverts_on_start_and_a_healthy_one_is_kept() {
        let k = key();
        let (sm, data) = release(&k, &newer());
        let o = offer(&newer(), false);
        let entry = check_offer(&sm, &k.public(), &o, FileKind::AgentLinux).unwrap();
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("airgap-agent");
        std::fs::write(&bin, b"agent old").unwrap();
        let u = Updater {
            key: k.public(),
            state: swap::State::new(d.path().join("update")),
            binary: bin.clone(),
            health_secs: 600,
        };
        stage(&bin, &data, &entry, &u.state, &o, 600, ok).unwrap();
        for _ in 0..MAX_STARTS {
            u.on_start().unwrap();
        }
        assert!(
            u.on_start().is_err(),
            "the fourth start puts the old binary back"
        );
        assert_eq!(std::fs::read(&bin).unwrap(), b"agent old");

        u.state.reported();
        stage(&bin, &data, &entry, &u.state, &o, 600, ok).unwrap();
        u.on_start().unwrap();
        u.heartbeat_ok();
        let mut t = u.state.trial().unwrap();
        t.deadline = now() - 1;
        u.state.save_trial(&t).unwrap();
        assert!(!u.tick());
        assert_eq!(std::fs::read(&bin).unwrap(), data);
        assert_eq!(u.state.outcome().unwrap().result, swap::Result::Confirmed);
    }
}
