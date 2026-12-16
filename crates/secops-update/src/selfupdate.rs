//! The server's own update, run by the root helper so a root process swaps the binary and
//! not the server itself:
//!
//! 1. integrity checkpoint;
//! 2. database backup into a dated file (`VACUUM INTO`, a consistent copy like sqlite's
//!    `.backup`, taken through SQLite so the WAL is included);
//! 3. stop, swap the binary, UI, rules and playbooks (each previous one kept), migrate, start;
//! 4. health check;
//! 5. on any failure: stop, put the previous binary and folders back, restore the database
//!    backup, start the old version and check it.

use crate::bundle::{self, Bundle, FileKind, Intent};
use crate::protocol::{Kind, Outcome, Report, Step};
use crate::swap;
use crate::version::Version;
use std::path::{Path, PathBuf};

/// Where the server's parts live on the box.
#[derive(Debug, Clone)]
pub struct Layout {
    pub bin: PathBuf,
    pub ui: PathBuf,
    pub rules: PathBuf,
    pub playbooks: PathBuf,
    pub db: PathBuf,
    /// Dated database backups; root only.
    pub backups: PathBuf,
}

impl Layout {
    /// The paths deploy/secops/install.sh uses.
    pub fn installed() -> Layout {
        Layout {
            bin: "/usr/local/bin/airgap-secops".into(),
            ui: "/usr/local/share/airgap-secops/ui".into(),
            rules: "/usr/local/share/airgap-secops/rules".into(),
            playbooks: "/usr/local/share/airgap-secops/playbooks".into(),
            db: "/srv/airgap-secops/data/soc.db".into(),
            backups: "/srv/airgap-secops/backups".into(),
        }
    }

    fn trees(&self) -> [(FileKind, &Path); 3] {
        [
            (FileKind::Ui, &self.ui),
            (FileKind::Rules, &self.rules),
            (FileKind::Playbooks, &self.playbooks),
        ]
    }
}

/// What the helper does to the running server.
pub trait Control {
    /// The installed server's version (`airgap-secops --version`).
    fn version(&self) -> Option<Version>;
    /// Seals the tamper-evident log before the change; returns the checkpoint's id.
    fn checkpoint(&self, label: &str) -> Result<String, String>;
    fn stop(&self) -> Result<(), String>;
    fn start(&self) -> Result<(), String>;
    /// Runs `<bin> --config <config> migrate` with the new binary.
    fn migrate(&self, bin: &Path) -> Result<(), String>;
    /// Waits for the health endpoint to answer healthy.
    fn health(&self) -> Result<(), String>;
}

pub struct SelfUpdate<'a> {
    pub layout: Layout,
    pub control: &'a dyn Control,
    pub reporter: &'a dyn crate::os::Reporter,
    pub name: String,
    pub rollout: Option<String>,
    /// UTC stamp for the backup file name, `YYYYMMDDTHHMMSSZ`.
    pub stamp: String,
}

fn sibling(p: &Path, suffix: &str) -> PathBuf {
    swap::sibling(p, suffix)
}

#[cfg(unix)]
fn keep_owner(from: &std::fs::Metadata, to: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    std::os::unix::fs::chown(to, Some(from.uid()), Some(from.gid()))
}

#[cfg(not(unix))]
fn keep_owner(_: &std::fs::Metadata, _: &Path) -> std::io::Result<()> {
    Ok(())
}

/// A consistent copy of a live SQLite database.
pub fn backup_db(db: &Path, dest: &Path) -> Result<(), String> {
    if let Some(d) = dest.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        let _ = bundle::set_mode(d, 0o700);
    }
    let _ = std::fs::remove_file(dest);
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("opening {}: {e}", db.display()))?;
    conn.execute("VACUUM INTO ?1", [dest.to_string_lossy()])
        .map_err(|e| format!("backing up {}: {e}", db.display()))?;
    let _ = bundle::set_mode(dest, 0o600);
    // A backup that does not open is no backup.
    let check = rusqlite::Connection::open(dest).map_err(|e| e.to_string())?;
    let ok: String = check
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if ok != "ok" {
        return Err(format!("the backup fails its check: {ok}"));
    }
    Ok(())
}

/// Puts a backup in place of the (stopped) server's database, with the old owner.
pub fn restore_db(backup: &Path, db: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(db).ok();
    let tmp = sibling(db, ".restore");
    std::fs::copy(backup, &tmp).map_err(|e| format!("copying the backup: {e}"))?;
    if let Some(m) = &meta {
        let _ = keep_owner(m, &tmp);
        let _ = bundle::set_mode(&tmp, 0o640);
    }
    // The old WAL belongs to the database being replaced.
    for s in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(sibling(db, s));
    }
    std::fs::rename(&tmp, db).map_err(|e| format!("putting the backup in place: {e}"))
}

fn replace_tree(bundle: &Bundle, kind: FileKind, dir: &Path) -> Result<(), String> {
    let new = sibling(dir, ".new");
    let prev = sibling(dir, ".prev");
    let _ = std::fs::remove_dir_all(&new);
    std::fs::create_dir_all(&new).map_err(|e| e.to_string())?;
    bundle
        .extract_tree(kind, &new)
        .map_err(|e| format!("{}: {e}", kind.as_str()))?;
    let _ = bundle::set_mode(&new, 0o755);
    if dir.exists() {
        let _ = std::fs::remove_dir_all(&prev);
        std::fs::rename(dir, &prev).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&new, dir).map_err(|e| e.to_string())
}

fn restore_tree(dir: &Path) -> Result<(), String> {
    let prev = sibling(dir, ".prev");
    if !prev.exists() {
        return Ok(());
    }
    let _ = std::fs::remove_dir_all(dir);
    std::fs::rename(&prev, dir).map_err(|e| e.to_string())
}

impl SelfUpdate<'_> {
    fn report(&self, target: &Version, step: Step, outcome: Outcome, detail: impl Into<String>) {
        self.reporter.report(&Report {
            name: self.name.clone(),
            kind: Kind::App,
            rollout: self.rollout.clone(),
            target: target.to_string(),
            step,
            outcome,
            detail: detail.into(),
            checks: vec![],
        });
    }

    /// Installs a verified bundle. `Ok` carries the version now running.
    pub fn run(&self, bundle: &Bundle, intent: Intent) -> Result<Version, String> {
        let m = &bundle.manifest;
        let v = m.version;
        let current = self.control.version();
        if let Err(e) = bundle::check_install(m, FileKind::Server, current, intent) {
            self.report(&v, Step::Verify, Outcome::Failed, e.to_string());
            return Err(e.to_string());
        }
        let server = m
            .file(FileKind::Server)
            .ok_or_else(|| "the bundle has no server binary".to_string())?;
        let bin = bundle.read(server).map_err(|e| e.to_string())?;
        self.report(
            &v,
            Step::Verify,
            Outcome::Ok,
            "signature and hashes verified",
        );

        match self
            .control
            .checkpoint(&format!("before airgap-secops {v}"))
        {
            Ok(id) => self.report(&v, Step::Checkpoint, Outcome::Ok, id),
            Err(e) => {
                self.report(&v, Step::Checkpoint, Outcome::Failed, &e);
                return Err(format!("integrity checkpoint: {e}"));
            }
        }
        let from = current
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into());
        let backup = self
            .layout
            .backups
            .join(format!("soc-{}-{from}.db", self.stamp));
        if let Err(e) = backup_db(&self.layout.db, &backup) {
            self.report(&v, Step::Backup, Outcome::Failed, &e);
            return Err(e);
        }
        self.report(&v, Step::Backup, Outcome::Ok, backup.display().to_string());

        let applied = self
            .control
            .stop()
            .and_then(|_| {
                swap::install(&self.layout.bin, &bin, &server.sha256, 0o755)
                    .map_err(|e| e.to_string())
            })
            .and_then(|_| {
                for (kind, dir) in self.layout.trees() {
                    if m.has(kind) {
                        replace_tree(bundle, kind, dir)?;
                    }
                }
                Ok(())
            });
        let applied = applied.and_then(|_| {
            self.report(&v, Step::Swap, Outcome::Ok, "");
            if m.migrations.is_empty() {
                return Ok(());
            }
            self.control.migrate(&self.layout.bin).map(|_| {
                let ids: Vec<&str> = m.migrations.iter().map(|x| x.id.as_str()).collect();
                self.report(&v, Step::Migrate, Outcome::Ok, ids.join(", "));
            })
        });
        let result = applied
            .and_then(|_| self.control.start())
            .and_then(|_| self.control.health());
        match result {
            Ok(()) => {
                self.report(&v, Step::Health, Outcome::Ok, "");
                self.report(&v, Step::Done, Outcome::Ok, "");
                Ok(v)
            }
            Err(e) => {
                self.report(&v, Step::Health, Outcome::Failed, &e);
                Err(self.restore(&v, &backup, &e))
            }
        }
    }

    fn restore(&self, v: &Version, backup: &Path, why: &str) -> String {
        let _ = self.control.stop();
        let mut problems = Vec::new();
        if swap::prev_path(&self.layout.bin).exists()
            && let Err(e) = swap::revert(&self.layout.bin)
        {
            problems.push(format!("binary: {e}"));
        }
        for (_, dir) in self.layout.trees() {
            if let Err(e) = restore_tree(dir) {
                problems.push(format!("{}: {e}", dir.display()));
            }
        }
        if let Err(e) = restore_db(backup, &self.layout.db) {
            problems.push(format!("database: {e}"));
        }
        if let Err(e) = self.control.start().and_then(|_| self.control.health()) {
            problems.push(format!("the previous version is not healthy either: {e}"));
        }
        if problems.is_empty() {
            let msg = format!("{why}; restored the previous binary and the database backup");
            self.report(v, Step::Rollback, Outcome::RolledBack, &msg);
            msg
        } else {
            let msg = format!("{why}; the restore had problems: {}", problems.join("; "));
            self.report(v, Step::Rollback, Outcome::RollbackFailed, &msg);
            msg
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::tests::{key, write_bundle};
    use crate::os::fake::FakeReporter;
    use std::cell::{Cell, RefCell};

    struct FakeControl {
        version: Version,
        db: PathBuf,
        calls: RefCell<Vec<String>>,
        /// Health fails while the new binary is installed.
        fail_new: bool,
        bin: PathBuf,
        running: Cell<bool>,
    }

    impl Control for FakeControl {
        fn version(&self) -> Option<Version> {
            Some(self.version)
        }
        fn checkpoint(&self, label: &str) -> Result<String, String> {
            self.calls.borrow_mut().push(format!("checkpoint {label}"));
            Ok("cp-1".into())
        }
        fn stop(&self) -> Result<(), String> {
            self.running.set(false);
            self.calls.borrow_mut().push("stop".into());
            Ok(())
        }
        fn start(&self) -> Result<(), String> {
            self.running.set(true);
            self.calls.borrow_mut().push("start".into());
            Ok(())
        }
        fn migrate(&self, _: &Path) -> Result<(), String> {
            self.calls.borrow_mut().push("migrate".into());
            // The new schema changes the data.
            let c = rusqlite::Connection::open(&self.db).unwrap();
            c.execute_batch("CREATE TABLE upd_new (x); UPDATE t SET v = 'migrated';")
                .unwrap();
            Ok(())
        }
        fn health(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("health".into());
            let new = std::fs::read(&self.bin).unwrap() == b"server binary v2";
            if self.fail_new && new {
                Err("the health endpoint did not answer within 120 s".into())
            } else {
                Ok(())
            }
        }
    }

    fn setup(
        fail_new: bool,
    ) -> (
        tempfile::TempDir,
        Layout,
        FakeControl,
        PathBuf,
        crate::bundle::SigningKey,
    ) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let layout = Layout {
            bin: root.join("bin/airgap-secops"),
            ui: root.join("share/ui"),
            rules: root.join("share/rules"),
            playbooks: root.join("share/playbooks"),
            db: root.join("data/soc.db"),
            backups: root.join("backups"),
        };
        for p in [&layout.ui, &layout.rules, &layout.playbooks] {
            std::fs::create_dir_all(p).unwrap();
            std::fs::write(p.join("old.txt"), b"old").unwrap();
        }
        std::fs::create_dir_all(layout.bin.parent().unwrap()).unwrap();
        std::fs::write(&layout.bin, b"server binary v1").unwrap();
        std::fs::create_dir_all(layout.db.parent().unwrap()).unwrap();
        let c = rusqlite::Connection::open(&layout.db).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t (v); INSERT INTO t VALUES ('original');",
        )
        .unwrap();
        drop(c);
        let k = key();
        let b = write_bundle(root, "b.agb", "0.2.0", &k);
        let control = FakeControl {
            version: Version::new(0, 1, 0),
            db: layout.db.clone(),
            calls: RefCell::new(vec![]),
            fail_new,
            bin: layout.bin.clone(),
            running: Cell::new(true),
        };
        (d, layout, control, b, k)
    }

    fn value(db: &Path) -> String {
        rusqlite::Connection::open(db)
            .unwrap()
            .query_row("SELECT v FROM t", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_healthy_self_update_swaps_everything_and_keeps_the_old_copies() {
        let (_d, layout, control, b, k) = setup(false);
        let rep = FakeReporter::default();
        let su = SelfUpdate {
            layout: layout.clone(),
            control: &control,
            reporter: &rep,
            name: "soc".into(),
            rollout: Some("r9".into()),
            stamp: "20261215T031000Z".into(),
        };
        let bundle = Bundle::open(&b, &k.public()).unwrap();
        assert_eq!(
            su.run(&bundle, Intent::Upgrade).unwrap(),
            Version::new(0, 2, 0)
        );
        assert_eq!(
            *control.calls.borrow(),
            vec![
                "checkpoint before airgap-secops 0.2.0",
                "stop",
                "migrate",
                "start",
                "health"
            ]
        );
        assert_eq!(std::fs::read(&layout.bin).unwrap(), b"server binary v2");
        assert_eq!(
            std::fs::read(swap::prev_path(&layout.bin)).unwrap(),
            b"server binary v1"
        );
        assert!(layout.ui.join("index.html").exists());
        assert!(sibling(&layout.ui, ".prev").join("old.txt").exists());
        assert_eq!(value(&layout.db), "migrated");
        let backup = layout.backups.join("soc-20261215T031000Z-0.1.0.db");
        assert_eq!(
            value(&backup),
            "original",
            "the dated backup holds the old data"
        );
    }

    #[test]
    fn a_failed_health_check_restores_the_binary_and_the_database() {
        let (_d, layout, control, b, k) = setup(true);
        let rep = FakeReporter::default();
        let su = SelfUpdate {
            layout: layout.clone(),
            control: &control,
            reporter: &rep,
            name: "soc".into(),
            rollout: None,
            stamp: "20261215T031000Z".into(),
        };
        let bundle = Bundle::open(&b, &k.public()).unwrap();
        let err = su.run(&bundle, Intent::Upgrade).unwrap_err();
        assert!(err.contains("restored the previous binary"), "{err}");
        assert_eq!(std::fs::read(&layout.bin).unwrap(), b"server binary v1");
        assert!(layout.ui.join("old.txt").exists() && !layout.ui.join("index.html").exists());
        assert_eq!(value(&layout.db), "original", "the migration was undone");
        let has_new_table: i64 = rusqlite::Connection::open(&layout.db)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'upd_new'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_new_table, 0);
        assert!(control.running.get(), "the old version was started again");
        let last = rep.0.borrow().last().cloned().unwrap();
        assert_eq!(
            (last.step, last.outcome),
            (Step::Rollback, Outcome::RolledBack)
        );
    }

    #[test]
    fn a_downgrade_is_refused_before_anything_is_touched() {
        let (_d, layout, mut control, b, k) = setup(false);
        control.version = Version::new(0, 3, 0);
        let rep = FakeReporter::default();
        let su = SelfUpdate {
            layout: layout.clone(),
            control: &control,
            reporter: &rep,
            name: "soc".into(),
            rollout: None,
            stamp: "x".into(),
        };
        let bundle = Bundle::open(&b, &k.public()).unwrap();
        let e = su.run(&bundle, Intent::Upgrade).unwrap_err();
        assert!(e.contains("older than the installed"), "{e}");
        assert!(control.calls.borrow().is_empty());
        assert_eq!(std::fs::read(&layout.bin).unwrap(), b"server binary v1");
        // As an explicit rollback the same bundle goes in.
        assert!(su.run(&bundle, Intent::Rollback).is_ok());
    }
}
