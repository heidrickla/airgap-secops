//! Swapping a binary for a new one, keeping the old one, and going back by itself when the
//! new one does not prove healthy.
//!
//! [`install`] writes `<target>.new`, checks its sha256 on disk, copies the running binary to
//! `<target>.prev`, and renames the new file over the target, which is atomic on one
//! filesystem. A [`Trial`] marker then records the switch with a deadline. On every start the
//! binary calls [`on_start`]: each start counts an attempt, and too many attempts (a crash
//! loop) or a passed deadline put `<target>.prev` back. While it runs it calls
//! [`Trial::healthy`] after a good check-in and [`on_tick`] now and then; at the deadline a
//! trial that saw health is confirmed and one that did not is reverted. Either way an
//! [`Outcome`] is left for the next report.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn sibling(target: &Path, suffix: &str) -> PathBuf {
    let mut s = target.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

pub fn prev_path(target: &Path) -> PathBuf {
    sibling(target, ".prev")
}

fn write_synced(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    crate::bundle::set_mode(path, mode)
}

fn sync_dir(target: &Path) {
    if let Some(d) = target.parent()
        && let Ok(f) = std::fs::File::open(d)
    {
        let _ = f.sync_all();
    }
}

/// Puts `data` at `target`, keeping what was there as `<target>.prev`.
pub fn install(target: &Path, data: &[u8], sha256: &str, mode: u32) -> anyhow::Result<()> {
    anyhow::ensure!(
        crate::bundle::sha256_hex(data) == sha256.to_ascii_lowercase(),
        "the new binary does not match its sha256"
    );
    let new = sibling(target, ".new");
    write_synced(&new, data, mode)?;
    // Read it back: a full disk or a bad write must not get as far as the swap.
    if crate::bundle::sha256_hex(&std::fs::read(&new)?) != sha256.to_ascii_lowercase() {
        let _ = std::fs::remove_file(&new);
        anyhow::bail!("{} does not read back as written", new.display());
    }
    if target.exists() {
        let tmp = sibling(target, ".prev.tmp");
        let old = std::fs::read(target)?;
        write_synced(&tmp, &old, mode)?;
        std::fs::rename(&tmp, prev_path(target))?;
    }
    std::fs::rename(&new, target)?;
    sync_dir(target);
    Ok(())
}

/// Puts `<target>.prev` back over `target`. The previous binary stays as `.prev` too, so a
/// second revert is harmless.
pub fn revert(target: &Path) -> anyhow::Result<()> {
    let prev = prev_path(target);
    anyhow::ensure!(prev.exists(), "there is no previous binary to go back to");
    let data = std::fs::read(&prev)?;
    let tmp = sibling(target, ".revert");
    write_synced(&tmp, &data, 0o755)?;
    std::fs::rename(&tmp, target)?;
    sync_dir(target);
    Ok(())
}

/// A switch to a new binary on probation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trial {
    pub version: String,
    pub previous: String,
    /// Unix seconds.
    pub started: i64,
    pub deadline: i64,
    /// Starts of the new binary so far.
    pub attempts: u32,
    pub healthy: bool,
    /// What the server called this update, for the report.
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Result {
    Confirmed,
    Reverted,
}

/// How the last trial ended; kept until it is reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub version: String,
    pub previous: String,
    pub result: Result,
    pub reason: String,
    pub time: i64,
    #[serde(default)]
    pub id: Option<String>,
}

/// Where a binary keeps its trial marker and last outcome.
#[derive(Debug, Clone)]
pub struct State {
    pub dir: PathBuf,
}

impl State {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        State { dir: dir.into() }
    }
    fn trial_path(&self) -> PathBuf {
        self.dir.join("update-trial.json")
    }
    fn outcome_path(&self) -> PathBuf {
        self.dir.join("update-outcome.json")
    }

    pub fn trial(&self) -> Option<Trial> {
        let t = std::fs::read(self.trial_path()).ok()?;
        serde_json::from_slice(&t).ok()
    }

    pub fn save_trial(&self, t: &Trial) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("update-trial.json.tmp");
        write_synced(&tmp, &serde_json::to_vec(t)?, 0o600)?;
        std::fs::rename(tmp, self.trial_path())?;
        Ok(())
    }

    fn finish(&self, t: &Trial, result: Result, reason: &str, now: i64) -> anyhow::Result<Outcome> {
        let o = Outcome {
            version: t.version.clone(),
            previous: t.previous.clone(),
            result,
            reason: reason.into(),
            time: now,
            id: t.id.clone(),
        };
        let tmp = self.dir.join("update-outcome.json.tmp");
        write_synced(&tmp, &serde_json::to_vec(&o)?, 0o600)?;
        std::fs::rename(tmp, self.outcome_path())?;
        let _ = std::fs::remove_file(self.trial_path());
        Ok(o)
    }

    /// The last outcome, if it has not been reported yet.
    pub fn outcome(&self) -> Option<Outcome> {
        serde_json::from_slice(&std::fs::read(self.outcome_path()).ok()?).ok()
    }

    pub fn reported(&self) {
        let _ = std::fs::remove_file(self.outcome_path());
    }

    /// Records a new trial right after [`install`].
    pub fn begin(
        &self,
        version: &str,
        previous: &str,
        now: i64,
        health_secs: i64,
        id: Option<String>,
    ) -> anyhow::Result<Trial> {
        let t = Trial {
            version: version.into(),
            previous: previous.into(),
            started: now,
            deadline: now + health_secs.max(60),
            attempts: 0,
            healthy: false,
            id,
        };
        self.save_trial(&t)?;
        Ok(t)
    }

    /// Marks the running trial healthy (a good check-in on the new version).
    pub fn healthy(&self) -> anyhow::Result<()> {
        if let Some(mut t) = self.trial()
            && !t.healthy
        {
            t.healthy = true;
            self.save_trial(&t)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// No update is on trial.
    Normal,
    /// The new binary is on trial; keep going.
    Trial(Trial),
    /// The previous binary was put back; exit so the service manager starts it.
    Reverted(Outcome),
}

/// Call first thing on every start of a binary that updates itself.
pub fn on_start(
    state: &State,
    target: &Path,
    max_attempts: u32,
    now: i64,
) -> anyhow::Result<Start> {
    let Some(mut t) = state.trial() else {
        return Ok(Start::Normal);
    };
    t.attempts += 1;
    let reason = if t.attempts > max_attempts {
        Some(format!(
            "version {} did not stay up: {} starts",
            t.version, t.attempts
        ))
    } else if now > t.deadline && !t.healthy {
        Some(format!(
            "version {} was not healthy within {} s",
            t.version,
            t.deadline - t.started
        ))
    } else {
        None
    };
    match reason {
        Some(r) => {
            revert(target)?;
            Ok(Start::Reverted(state.finish(
                &t,
                Result::Reverted,
                &r,
                now,
            )?))
        }
        None => {
            state.save_trial(&t)?;
            Ok(Start::Trial(t))
        }
    }
}

/// Call periodically while running. At the deadline a healthy trial is confirmed and an
/// unhealthy one reverted (the caller then exits so the old binary starts).
pub fn on_tick(state: &State, target: &Path, now: i64) -> anyhow::Result<Option<Outcome>> {
    let Some(t) = state.trial() else {
        return Ok(None);
    };
    if now < t.deadline {
        return Ok(None);
    }
    if t.healthy {
        return Ok(Some(state.finish(
            &t,
            Result::Confirmed,
            "healthy through the trial",
            now,
        )?));
    }
    revert(target)?;
    let r = format!(
        "version {} was not healthy within {} s",
        t.version,
        t.deadline - t.started
    );
    Ok(Some(state.finish(&t, Result::Reverted, &r, now)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::sha256_hex;

    fn setup() -> (tempfile::TempDir, PathBuf, State) {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("airgap-agent");
        std::fs::write(&bin, b"old").unwrap();
        let st = State::new(d.path().join("state"));
        (d, bin, st)
    }

    #[test]
    fn install_keeps_the_previous_binary_and_revert_restores_it() {
        let (_d, bin, _) = setup();
        install(&bin, b"new", &sha256_hex(b"new"), 0o755).unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"new");
        assert_eq!(std::fs::read(prev_path(&bin)).unwrap(), b"old");
        revert(&bin).unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"old");
    }

    #[test]
    fn install_refuses_bytes_that_do_not_match_the_hash() {
        let (_d, bin, _) = setup();
        assert!(install(&bin, b"evil", &sha256_hex(b"new"), 0o755).is_err());
        assert_eq!(std::fs::read(&bin).unwrap(), b"old");
        assert!(!prev_path(&bin).exists());
    }

    #[test]
    fn a_crash_loop_reverts_on_the_next_start() {
        let (_d, bin, st) = setup();
        install(&bin, b"new", &sha256_hex(b"new"), 0o755).unwrap();
        st.begin("0.2.0", "0.1.0", 1000, 600, Some("u1".into()))
            .unwrap();
        for _ in 0..3 {
            assert!(matches!(
                on_start(&st, &bin, 3, 1010).unwrap(),
                Start::Trial(_)
            ));
        }
        match on_start(&st, &bin, 3, 1020).unwrap() {
            Start::Reverted(o) => {
                assert_eq!(o.result, Result::Reverted);
                assert_eq!(o.id.as_deref(), Some("u1"));
            }
            s => panic!("expected a revert, got {s:?}"),
        }
        assert_eq!(std::fs::read(&bin).unwrap(), b"old");
        assert!(st.trial().is_none());
        assert_eq!(st.outcome().unwrap().version, "0.2.0");
        st.reported();
        assert!(st.outcome().is_none());
        assert_eq!(on_start(&st, &bin, 3, 1030).unwrap(), Start::Normal);
    }

    #[test]
    fn an_unhealthy_trial_reverts_at_the_deadline_and_a_healthy_one_is_confirmed() {
        let (_d, bin, st) = setup();
        install(&bin, b"new", &sha256_hex(b"new"), 0o755).unwrap();
        st.begin("0.2.0", "0.1.0", 1000, 600, None).unwrap();
        assert_eq!(on_tick(&st, &bin, 1500).unwrap(), None);
        let o = on_tick(&st, &bin, 1600).unwrap().unwrap();
        assert_eq!(o.result, Result::Reverted);
        assert_eq!(std::fs::read(&bin).unwrap(), b"old");

        install(&bin, b"new", &sha256_hex(b"new"), 0o755).unwrap();
        st.begin("0.2.0", "0.1.0", 2000, 600, None).unwrap();
        st.healthy().unwrap();
        let o = on_tick(&st, &bin, 2600).unwrap().unwrap();
        assert_eq!(o.result, Result::Confirmed);
        assert_eq!(std::fs::read(&bin).unwrap(), b"new");
        assert_eq!(
            std::fs::read(prev_path(&bin)).unwrap(),
            b"old",
            "the previous binary is kept"
        );
    }
}
