//! Updating one binary from the server: the sensor (by the root helper on a sensor box) and
//! the endpoint agent (by the agent itself). Both fetch the signed manifest, check it against
//! the pinned key and the downgrade rule, fetch their one file, check its sha256 and that it
//! runs, and swap it in with the previous binary kept. The helper then restarts the sensor and
//! watches it; a sensor that does not prove healthy within the trial is put back.

use crate::bundle::{self, FileEntry, FileKind, Intent, Manifest, PublicKey};
use crate::os::{Clock, Reporter};
use crate::protocol::{AppTarget, Kind, Outcome, Report, SignedManifest, Step};
use crate::swap;
use crate::version::Version;
use std::path::Path;
use time::OffsetDateTime;

/// Where the manifest and the file come from (the server, over the existing TLS channel).
pub trait Fetch {
    fn manifest(&self, bundle: &str) -> Result<SignedManifest, String>;
    fn file(&self, bundle: &str, kind: FileKind) -> Result<Vec<u8>, String>;
}

/// The checked manifest, the file's entry and its bytes.
pub struct Fetched {
    pub manifest: Manifest,
    pub entry: FileEntry,
    pub data: Vec<u8>,
}

/// Fetches and checks one component of a release: signature, downgrade rule, minimum
/// compatible version, then the file's size and sha256.
pub fn fetch_verified(
    kind: FileKind,
    target: &AppTarget,
    key: &PublicKey,
    fetch: &dyn Fetch,
    current: Option<Version>,
) -> Result<Fetched, String> {
    let manifest = fetch
        .manifest(&target.bundle)?
        .verify(key)
        .map_err(|e| e.to_string())?;
    if manifest.version.to_string() != target.version {
        return Err(format!(
            "the server offered {} but the signed manifest is {}",
            target.version, manifest.version
        ));
    }
    let intent = if target.rollback {
        Intent::Rollback
    } else {
        Intent::Upgrade
    };
    bundle::check_install(&manifest, kind, current, intent).map_err(|e| e.to_string())?;
    let entry = manifest
        .file(kind)
        .cloned()
        .ok_or_else(|| format!("the release has no {} binary", kind.as_str()))?;
    let data = fetch.file(&target.bundle, kind)?;
    if data.len() as u64 != entry.size || bundle::sha256_hex(&data) != entry.sha256 {
        return Err(format!(
            "{}: the download does not match the signed sha256",
            entry.path
        ));
    }
    Ok(Fetched {
        manifest,
        entry,
        data,
    })
}

/// The service a component runs as.
pub trait Unit {
    fn installed_version(&self) -> Option<Version>;
    /// Runs the new binary with `--version` and checks it names `version`.
    fn smoke(&self, path: &Path, version: &Version) -> Result<(), String>;
    fn restart(&self) -> Result<(), String>;
    /// The service is running and has done its work since `since`.
    fn healthy_since(&self, since: OffsetDateTime) -> bool;
}

pub struct ComponentUpdate<'a> {
    pub name: String,
    pub kind: FileKind,
    pub binary: &'a Path,
    pub state: swap::State,
    pub key: PublicKey,
    pub fetch: &'a dyn Fetch,
    pub unit: &'a dyn Unit,
    pub clock: &'a dyn Clock,
    pub reporter: &'a dyn Reporter,
    pub health_secs: u64,
}

impl ComponentUpdate<'_> {
    fn report(&self, t: &AppTarget, step: Step, outcome: Outcome, detail: impl Into<String>) {
        self.reporter.report(&Report {
            name: self.name.clone(),
            kind: Kind::App,
            rollout: Some(t.rollout.clone()),
            target: t.version.clone(),
            step,
            outcome,
            detail: detail.into(),
            checks: vec![],
        });
    }

    /// Ok(None) when the target is already installed.
    pub fn run(&self, t: &AppTarget) -> Result<Option<Version>, String> {
        let current = self.unit.installed_version();
        if current.map(|c| c.to_string()) == Some(t.version.clone()) {
            return Ok(None);
        }
        let f = match fetch_verified(self.kind, t, &self.key, self.fetch, current) {
            Ok(f) => f,
            Err(e) => {
                self.report(t, Step::Verify, Outcome::Failed, &e);
                return Err(e);
            }
        };
        self.report(
            t,
            Step::Verify,
            Outcome::Ok,
            "signature, version and sha256 checked",
        );
        let trial = swap::sibling(self.binary, ".trial");
        let smoke = std::fs::write(&trial, &f.data)
            .map_err(|e| e.to_string())
            .and_then(|_| bundle::set_mode(&trial, 0o755).map_err(|e| e.to_string()))
            .and_then(|_| self.unit.smoke(&trial, &f.manifest.version));
        let _ = std::fs::remove_file(&trial);
        if let Err(e) = smoke {
            self.report(
                t,
                Step::Verify,
                Outcome::Failed,
                format!("the new binary does not run: {e}"),
            );
            return Err(e);
        }
        if let Err(e) = swap::install(self.binary, &f.data, &f.entry.sha256, f.entry.mode) {
            self.report(t, Step::Swap, Outcome::Failed, e.to_string());
            return Err(e.to_string());
        }
        let now = self.clock.now();
        let prev = current.map(|c| c.to_string()).unwrap_or_default();
        let _ = self.state.begin(
            &t.version,
            &prev,
            now.unix_timestamp(),
            self.health_secs as i64,
            Some(t.rollout.clone()),
        );
        self.report(
            t,
            Step::Swap,
            Outcome::Ok,
            format!("{prev} kept as the previous binary"),
        );
        let restarted = self.unit.restart();
        let mut healthy = false;
        if restarted.is_ok() {
            let mut waited = 0;
            while waited <= self.health_secs {
                if self.unit.healthy_since(now) {
                    healthy = true;
                    break;
                }
                self.clock.sleep(10);
                waited += 10;
            }
        }
        if healthy {
            let _ = self.state.healthy();
            let _ = swap::on_tick(&self.state, self.binary, i64::MAX);
            self.state.reported();
            self.report(t, Step::Health, Outcome::Ok, "");
            self.report(t, Step::Done, Outcome::Ok, "");
            return Ok(Some(f.manifest.version));
        }
        let why = match restarted {
            Err(e) => format!("the restart failed: {e}"),
            Ok(()) => format!("not healthy within {} s", self.health_secs),
        };
        self.report(t, Step::Health, Outcome::Failed, &why);
        let back = swap::on_tick(&self.state, self.binary, i64::MAX)
            .map_err(|e| e.to_string())
            .and_then(|_| self.unit.restart());
        self.state.reported();
        match back {
            Ok(()) => {
                self.report(
                    t,
                    Step::Rollback,
                    Outcome::RolledBack,
                    format!("{why}; {prev} is back"),
                );
                Err(format!("{why}; reverted to {prev}"))
            }
            Err(e) => {
                self.report(
                    t,
                    Step::Rollback,
                    Outcome::RollbackFailed,
                    format!("{why}; the revert failed: {e}"),
                );
                Err(format!("{why}; the revert failed: {e}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::tests::{key, write_bundle};
    use crate::bundle::{Bundle, SigningKey};
    use crate::os::fake::{FakeClock, FakeReporter};
    use std::cell::{Cell, RefCell};
    use time::macros::datetime;

    struct ServerFiles(Bundle);

    impl Fetch for ServerFiles {
        fn manifest(&self, _: &str) -> Result<SignedManifest, String> {
            Ok(SignedManifest::new(&self.0.manifest_raw, &self.0.signature))
        }
        fn file(&self, _: &str, kind: FileKind) -> Result<Vec<u8>, String> {
            self.0.read_kind(kind).map_err(|e| e.to_string())
        }
    }

    struct Sensor {
        bin: std::path::PathBuf,
        version: Cell<Version>,
        restarts: RefCell<Vec<Vec<u8>>>,
        /// The new binary never sends a batch.
        new_is_broken: bool,
    }

    impl Unit for Sensor {
        fn installed_version(&self) -> Option<Version> {
            Some(self.version.get())
        }
        fn smoke(&self, path: &Path, _: &Version) -> Result<(), String> {
            assert!(path.exists());
            Ok(())
        }
        fn restart(&self) -> Result<(), String> {
            self.restarts
                .borrow_mut()
                .push(std::fs::read(&self.bin).unwrap());
            Ok(())
        }
        fn healthy_since(&self, _: OffsetDateTime) -> bool {
            !(self.new_is_broken && std::fs::read(&self.bin).unwrap() == b"sensor v2")
        }
    }

    fn rig(broken: bool) -> (tempfile::TempDir, Sensor, Bundle, SigningKey) {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let p = write_bundle(d.path(), "b.agb", "0.2.0", &k);
        let b = Bundle::open(&p, &k.public()).unwrap();
        let bin = d.path().join("airgap-sensor");
        std::fs::write(&bin, b"sensor v1").unwrap();
        let s = Sensor {
            bin,
            version: Cell::new(Version::new(0, 1, 0)),
            restarts: RefCell::new(vec![]),
            new_is_broken: broken,
        };
        (d, s, b, k)
    }

    fn target(b: &Bundle) -> AppTarget {
        AppTarget {
            version: "0.2.0".into(),
            bundle: b.sha256.clone(),
            rollout: "r-00000001".into(),
            rollback: false,
        }
    }

    #[test]
    fn a_healthy_sensor_update_is_kept() {
        let (d, s, b, k) = rig(false);
        let (rep, clock) = (
            FakeReporter::default(),
            FakeClock(Cell::new(datetime!(2026-12-15 10:00 UTC))),
        );
        let fetch = ServerFiles(b.clone());
        let u = ComponentUpdate {
            name: "sensor1".into(),
            kind: FileKind::Sensor,
            binary: &s.bin,
            state: swap::State::new(d.path().join("state")),
            key: k.public(),
            fetch: &fetch,
            unit: &s,
            clock: &clock,
            reporter: &rep,
            health_secs: 600,
        };
        assert_eq!(u.run(&target(&b)).unwrap(), Some(Version::new(0, 2, 0)));
        assert_eq!(std::fs::read(&s.bin).unwrap(), b"sensor v2");
        assert_eq!(
            std::fs::read(swap::prev_path(&s.bin)).unwrap(),
            b"sensor v1"
        );
        assert_eq!(rep.0.borrow().last().unwrap().step, Step::Done);
    }

    #[test]
    fn an_unhealthy_sensor_reverts_by_itself() {
        let (d, s, b, k) = rig(true);
        let (rep, clock) = (
            FakeReporter::default(),
            FakeClock(Cell::new(datetime!(2026-12-15 10:00 UTC))),
        );
        let fetch = ServerFiles(b.clone());
        let u = ComponentUpdate {
            name: "sensor1".into(),
            kind: FileKind::Sensor,
            binary: &s.bin,
            state: swap::State::new(d.path().join("state")),
            key: k.public(),
            fetch: &fetch,
            unit: &s,
            clock: &clock,
            reporter: &rep,
            health_secs: 600,
        };
        let e = u.run(&target(&b)).unwrap_err();
        assert!(e.contains("reverted to 0.1.0"), "{e}");
        assert_eq!(std::fs::read(&s.bin).unwrap(), b"sensor v1");
        assert_eq!(
            *s.restarts.borrow(),
            vec![b"sensor v2".to_vec(), b"sensor v1".to_vec()],
            "the new binary ran, then the old one was restarted"
        );
        let last = rep.0.borrow().last().cloned().unwrap();
        assert_eq!(
            (last.step, last.outcome),
            (Step::Rollback, Outcome::RolledBack)
        );
        assert!(
            clock.0.get() >= datetime!(2026-12-15 10:10 UTC),
            "it waited the trial out"
        );
    }

    #[test]
    fn a_wrong_key_or_a_downgrade_never_touches_the_binary() {
        let (d, s, b, _k) = rig(false);
        let (rep, clock) = (
            FakeReporter::default(),
            FakeClock(Cell::new(datetime!(2026-12-15 10:00 UTC))),
        );
        let fetch = ServerFiles(b.clone());
        let mut u = ComponentUpdate {
            name: "sensor1".into(),
            kind: FileKind::Sensor,
            binary: &s.bin,
            state: swap::State::new(d.path().join("state")),
            key: key().public(),
            fetch: &fetch,
            unit: &s,
            clock: &clock,
            reporter: &rep,
            health_secs: 600,
        };
        assert!(u.run(&target(&b)).unwrap_err().contains("signature"));
        u.key = _k.public();
        s.version.set(Version::new(0, 3, 0));
        assert!(
            u.run(&target(&b))
                .unwrap_err()
                .contains("older than the installed")
        );
        assert_eq!(std::fs::read(&s.bin).unwrap(), b"sensor v1");
        assert!(s.restarts.borrow().is_empty());
    }

    #[test]
    fn a_server_that_lies_about_the_version_is_caught() {
        let (_d, _s, b, k) = rig(false);
        let mut t = target(&b);
        t.version = "0.9.0".into();
        let e = fetch_verified(
            FileKind::AgentLinux,
            &t,
            &k.public(),
            &ServerFiles(b.clone()),
            None,
        )
        .err()
        .unwrap();
        assert!(e.contains("signed manifest is 0.2.0"), "{e}");
        t.version = "0.2.0".into();
        let f =
            fetch_verified(FileKind::AgentLinux, &t, &k.public(), &ServerFiles(b), None).unwrap();
        assert_eq!(f.data, b"agent v2");
    }
}
