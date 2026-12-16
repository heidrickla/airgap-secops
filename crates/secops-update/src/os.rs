//! OS patching of one Arch appliance against a pinned Arch Linux Archive snapshot.
//!
//! One run, for a target snapshot the server released to this box's ring:
//!
//! 1. A reboot an earlier run left pending happens first, inside the window.
//! 2. News: manual-intervention items between the current and the target snapshot hold the
//!    update until an operator acknowledges them; an unreadable feed holds it too.
//! 3. Pre-flight: free space on `/` and `/var`, the pacman database lock, `pacman -Qkk` on the
//!    core packages. Nothing has changed yet if one fails.
//! 4. Pin the target, update `archlinux-keyring` first, then `pacman -Syu`; old packages stay
//!    in the cache (paccache keeps 3) so the rollback can downgrade without a download.
//! 5. Restart the role's services and run the post-flight checks ([`crate::health`]).
//! 6. A kernel, systemd or glibc change needs a reboot: inside the window (or on "patch now")
//!    it reboots at once, otherwise it waits for the window. A kernel change saves the running
//!    kernel as the fallback boot entry and arms systemd-boot's boot counter first, so a
//!    kernel that does not come up healthy falls back by itself ([`OsUpdater::boot_check`]).
//! 7. Any failure after the pin rolls back: the previous snapshot, `pacman -Suu`, the
//!    services restarted and checked again.
//!
//! Each step's outcome is reported to the server.

use crate::health::{self, Check, Probes, Role};
use crate::news;
use crate::protocol::{Kind, Outcome, PkgChange, Report, Step};
use crate::snapshot::Snapshot;
use crate::window::Window;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use time::OffsetDateTime;

pub trait Pacman {
    /// `pacman -Q`.
    fn installed(&self) -> Result<Vec<(String, String)>, String>;
    /// Whether `/var/lib/pacman/db.lck` exists.
    fn db_locked(&self) -> bool;
    /// What `pacman -Qkk` finds wrong with these packages, changed backup files left out.
    fn verify(&self, packages: &[String]) -> Result<Vec<String>, String>;
    /// The snapshot the mirror list pins now.
    fn pinned(&self) -> Option<Snapshot>;
    /// Rewrites the mirror list for `s`.
    fn pin(&self, s: Snapshot) -> Result<(), String>;
    /// `pacman -Sy --needed --noconfirm archlinux-keyring`.
    fn refresh_keyring(&self) -> Result<(), String>;
    /// `pacman -Syu --noconfirm`.
    fn upgrade(&self) -> Result<(), String>;
    /// `pacman -Syuu --noconfirm`: downgrades to what the pinned snapshot has.
    fn downgrade(&self) -> Result<(), String>;
    /// What moving to `s` would change, from a private copy of the sync databases.
    fn changes_at(&self, s: Snapshot) -> Result<Vec<PkgChange>, String>;
    /// `paccache -rk<keep>`.
    fn clean_cache(&self, keep: u32) -> Result<(), String>;
}

pub trait Services {
    /// `systemctl restart <unit>`.
    fn restart(&self, unit: &str) -> Result<(), String>;
    /// `systemctl reboot`.
    fn reboot(&self) -> Result<(), String>;
    /// Bytes free for root on the filesystem holding `path`.
    fn free_bytes(&self, path: &str) -> Result<u64, String>;
}

pub trait Boot {
    /// Copies the running kernel and initramfs to the fallback entry (no boot counter).
    fn keep_fallback(&self) -> Result<(), String>;
    /// Renames the main entry so systemd-boot counts `tries` boots on it.
    fn arm(&self, tries: u32) -> Result<(), String>;
    /// Puts the main entry back without a counter.
    fn disarm(&self) -> Result<(), String>;
    /// This boot came up on the fallback entry.
    fn booted_fallback(&self) -> bool;
}

pub trait Feed {
    /// The Arch news RSS.
    fn news(&self) -> Result<String, String>;
}

pub trait Reporter {
    fn report(&self, r: &Report);
}

pub trait Clock {
    fn now(&self) -> OffsetDateTime;
    fn sleep(&self, secs: u64);
}

/// Packages whose change needs a reboot to take effect.
pub fn needs_reboot(name: &str) -> bool {
    name == "linux"
        || name.starts_with("linux-")
            && !name.ends_with("-docs")
            && name != "linux-api-headers"
            && !name.starts_with("linux-firmware")
        || matches!(name, "systemd" | "systemd-libs" | "glibc")
}

pub fn is_kernel(name: &str) -> bool {
    needs_reboot(name) && !matches!(name, "systemd" | "systemd-libs" | "glibc")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlight {
    pub target: Snapshot,
    pub previous: Option<Snapshot>,
    pub rollout: Option<String>,
    pub kernel: bool,
}

impl Default for Snapshot {
    fn default() -> Self {
        Snapshot(time::Date::from_calendar_date(2013, time::Month::September, 1).expect("static"))
    }
}

/// What a box remembers between runs (`/var/lib/airgap-update/os.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsState {
    /// The snapshot applied and found healthy.
    pub current: Option<Snapshot>,
    pub previous: Option<Snapshot>,
    /// Applied, the reboot waits for the window.
    pub reboot_pending: bool,
    /// Rebooted after an update; the boot check has not passed yet.
    pub awaiting_boot: bool,
    /// The update being finished by the reboot.
    pub inflight: Option<InFlight>,
    pub last_result: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsConfig {
    pub name: String,
    pub role: Role,
    /// This box's own (staggered) window.
    pub window: Window,
    pub min_free_root: u64,
    pub min_free_var: u64,
    pub core_packages: Vec<String>,
    pub keep_cache: u32,
    /// Boots systemd-boot gives a new kernel before it falls back.
    pub boot_tries: u32,
    /// How long the post-flight checks may take to pass.
    pub health_wait_secs: u64,
    pub health_poll_secs: u64,
}

impl OsConfig {
    pub fn new(name: &str, role: Role, window: Window) -> Self {
        OsConfig {
            name: name.into(),
            role,
            window,
            min_free_root: 2 << 30,
            min_free_var: 1 << 30,
            core_packages: [
                "pacman",
                "glibc",
                "systemd",
                "linux-hardened",
                "openssh",
                "nftables",
                "apparmor",
                "archlinux-keyring",
            ]
            .map(String::from)
            .to_vec(),
            keep_cache: 3,
            boot_tries: 2,
            health_wait_secs: 180,
            health_poll_secs: 10,
        }
    }
}

/// What the server asked for on this run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub target: Option<Snapshot>,
    pub rollout: Option<String>,
    /// Patch now: no waiting for the window.
    pub run_now: bool,
    /// News links (and `unchecked:<date>` for an unreadable feed) an operator acknowledged.
    pub acknowledged: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunResult {
    UpToDate,
    NoTarget,
    Held(Vec<news::NewsItem>),
    PreflightFailed(String),
    Applied,
    RebootPending(OffsetDateTime),
    Rebooting,
    RolledBack(String),
    RollbackFailed(String),
}

pub struct OsUpdater<'a> {
    pub cfg: OsConfig,
    pub pacman: &'a dyn Pacman,
    pub services: &'a dyn Services,
    pub boot: &'a dyn Boot,
    pub probes: &'a dyn Probes,
    pub feed: &'a dyn Feed,
    pub reporter: &'a dyn Reporter,
    pub clock: &'a dyn Clock,
    pub state_path: PathBuf,
}

impl OsUpdater<'_> {
    pub fn load(&self) -> OsState {
        let mut st: OsState = std::fs::read(&self.state_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // A box installed pinned (deploy/arch/install.sh) starts from its mirror list.
        if st.current.is_none() {
            st.current = self.pacman.pinned();
        }
        st
    }

    pub fn save(&self, st: &OsState) {
        if let Some(d) = self.state_path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let tmp = self.state_path.with_extension("tmp");
        if let Ok(b) = serde_json::to_vec_pretty(st)
            && std::fs::write(&tmp, b).is_ok()
        {
            let _ = std::fs::rename(&tmp, &self.state_path);
        }
    }

    fn report(
        &self,
        target: &str,
        rollout: &Option<String>,
        step: Step,
        outcome: Outcome,
        detail: impl Into<String>,
        checks: Vec<Check>,
    ) {
        self.reporter.report(&Report {
            name: self.cfg.name.clone(),
            kind: Kind::Os,
            rollout: rollout.clone(),
            target: target.into(),
            step,
            outcome,
            detail: detail.into(),
            checks,
        });
    }

    /// Runs the post-flight checks until they pass or the wait runs out.
    fn healthy(&self, since: OffsetDateTime) -> (bool, Vec<Check>) {
        let deadline = self.cfg.health_wait_secs;
        let mut waited = 0;
        loop {
            let checks = health::postflight(self.cfg.role, self.probes, since);
            if health::all_ok(&checks) || waited >= deadline {
                return (health::all_ok(&checks), checks);
            }
            let step = self.cfg.health_poll_secs.max(1);
            self.clock.sleep(step);
            waited += step;
        }
    }

    fn restart_role(&self) -> Result<(), String> {
        for u in self.cfg.role.units() {
            self.services.restart(u)?;
        }
        Ok(())
    }

    /// The pre-flight checks; an error names everything that failed.
    pub fn preflight(&self) -> Result<(), String> {
        let mut bad = Vec::new();
        for (path, min) in [
            ("/", self.cfg.min_free_root),
            ("/var", self.cfg.min_free_var),
        ] {
            match self.services.free_bytes(path) {
                Ok(free) if free >= min => {}
                Ok(free) => bad.push(format!(
                    "{path} has {} MiB free, {} MiB needed",
                    free >> 20,
                    min >> 20
                )),
                Err(e) => bad.push(format!("{path}: {e}")),
            }
        }
        if self.pacman.db_locked() {
            bad.push(
                "the pacman database is locked (db.lck); another pacman is running or one died"
                    .into(),
            );
        }
        match self.pacman.verify(&self.cfg.core_packages) {
            Ok(p) if p.is_empty() => {}
            Ok(p) => bad.push(format!(
                "pacman -Qkk: {}",
                p.into_iter().take(5).collect::<Vec<_>>().join("; ")
            )),
            Err(e) => bad.push(format!("pacman -Qkk: {e}")),
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(bad.join("; "))
        }
    }

    /// One timer run (or a "patch now").
    pub fn run(&self, plan: &Plan) -> RunResult {
        let mut st = self.load();
        let now = self.clock.now();
        if st.reboot_pending {
            let target = st
                .inflight
                .as_ref()
                .map(|f| f.target.to_string())
                .unwrap_or_default();
            let rollout = st.inflight.as_ref().and_then(|f| f.rollout.clone());
            if plan.run_now || self.cfg.window.contains(now) {
                return self.reboot(&mut st, &target, &rollout);
            }
            return RunResult::RebootPending(self.cfg.window.next_open(now));
        }
        let Some(target) = plan.target else {
            return RunResult::NoTarget;
        };
        let current = st.current;
        if current == Some(target) {
            return RunResult::UpToDate;
        }
        let rollout = plan.rollout.clone();
        let t = target.to_string();
        let rollback = current.is_some_and(|c| target < c);

        if !rollback {
            match self.feed.news().and_then(|x| news::parse(&x)) {
                Ok(items) => {
                    let held: Vec<_> = news::holds(&items, current.unwrap_or(target), target)
                        .into_iter()
                        .filter(|i| !plan.acknowledged.contains(&i.link))
                        .collect();
                    if !held.is_empty() {
                        let titles: Vec<&str> = held.iter().map(|i| i.title.as_str()).collect();
                        self.report(
                            &t,
                            &rollout,
                            Step::News,
                            Outcome::Held,
                            format!("manual intervention: {}", titles.join("; ")),
                            vec![],
                        );
                        st.last_result = Some(format!("held for news: {}", titles.join("; ")));
                        self.save(&st);
                        return RunResult::Held(held);
                    }
                }
                Err(e) if !plan.acknowledged.contains(&format!("unchecked:{t}")) => {
                    self.report(
                        &t,
                        &rollout,
                        Step::News,
                        Outcome::Held,
                        format!("the Arch news could not be checked: {e}"),
                        vec![],
                    );
                    st.last_result = Some("held: the news feed could not be checked".into());
                    self.save(&st);
                    return RunResult::Held(Vec::new());
                }
                Err(_) => {}
            }
        }

        if let Err(e) = self.preflight() {
            self.report(&t, &rollout, Step::Preflight, Outcome::Failed, &e, vec![]);
            st.last_result = Some(format!("pre-flight failed: {e}"));
            self.save(&st);
            return RunResult::PreflightFailed(e);
        }
        self.report(&t, &rollout, Step::Preflight, Outcome::Ok, "", vec![]);

        let changes = self.pacman.changes_at(target).unwrap_or_default();
        let reboot = changes.iter().any(|c| needs_reboot(&c.name));
        let kernel = changes.iter().any(|c| is_kernel(&c.name));
        let previous = current;
        let since = self.clock.now();

        // From here on every failure rolls back to `previous`.
        if let Err(e) = self.pacman.pin(target) {
            self.report(&t, &rollout, Step::Apply, Outcome::Failed, &e, vec![]);
            return RunResult::PreflightFailed(e);
        }
        if !rollback {
            if let Err(e) = self.pacman.refresh_keyring() {
                self.report(&t, &rollout, Step::Keyring, Outcome::Failed, &e, vec![]);
                return self.roll_back(
                    &mut st,
                    previous,
                    &t,
                    &rollout,
                    false,
                    &format!("keyring: {e}"),
                );
            }
            self.report(&t, &rollout, Step::Keyring, Outcome::Ok, "", vec![]);
        }
        if kernel && let Err(e) = self.boot.keep_fallback() {
            self.report(&t, &rollout, Step::Apply, Outcome::Failed, &e, vec![]);
            return self.roll_back(
                &mut st,
                previous,
                &t,
                &rollout,
                false,
                &format!("saving the fallback kernel: {e}"),
            );
        }
        let applied = if rollback {
            self.pacman.downgrade()
        } else {
            self.pacman.upgrade()
        };
        if let Err(e) = applied {
            self.report(&t, &rollout, Step::Apply, Outcome::Failed, &e, vec![]);
            return self.roll_back(
                &mut st,
                previous,
                &t,
                &rollout,
                false,
                &format!("pacman: {e}"),
            );
        }
        let cache = self
            .pacman
            .clean_cache(self.cfg.keep_cache)
            .err()
            .map(|e| format!("; paccache: {e}"))
            .unwrap_or_default();
        self.report(
            &t,
            &rollout,
            Step::Apply,
            Outcome::Ok,
            format!("{} packages changed{cache}", changes.len()),
            vec![],
        );
        if let Err(e) = self.restart_role() {
            return self.roll_back(
                &mut st,
                previous,
                &t,
                &rollout,
                false,
                &format!("restarting services: {e}"),
            );
        }
        let (ok, checks) = self.healthy(since);
        if !ok {
            let why = health::failures(&checks);
            self.report(
                &t,
                &rollout,
                Step::Postflight,
                Outcome::Failed,
                &why,
                checks,
            );
            return self.roll_back(
                &mut st,
                previous,
                &t,
                &rollout,
                false,
                &format!("post-flight: {why}"),
            );
        }
        self.report(&t, &rollout, Step::Postflight, Outcome::Ok, "", checks);

        st.previous = previous;
        st.current = Some(target);
        if reboot {
            if kernel && let Err(e) = self.boot.arm(self.cfg.boot_tries) {
                return self.roll_back(
                    &mut st,
                    previous,
                    &t,
                    &rollout,
                    false,
                    &format!("arming boot counting: {e}"),
                );
            }
            st.reboot_pending = true;
            st.inflight = Some(InFlight {
                target,
                previous,
                rollout: rollout.clone(),
                kernel,
            });
            if plan.run_now || self.cfg.window.contains(self.clock.now()) {
                return self.reboot(&mut st, &t, &rollout);
            }
            let at = self.cfg.window.next_open(self.clock.now());
            self.report(
                &t,
                &rollout,
                Step::Reboot,
                Outcome::RebootPending,
                format!("reboot at {at}"),
                vec![],
            );
            st.last_result = Some(format!("applied {t}; reboot at {at}"));
            self.save(&st);
            return RunResult::RebootPending(at);
        }
        st.inflight = None;
        st.last_result = Some(format!("applied {t}"));
        self.save(&st);
        self.report(&t, &rollout, Step::Done, Outcome::Ok, "", vec![]);
        RunResult::Applied
    }

    fn reboot(&self, st: &mut OsState, t: &str, rollout: &Option<String>) -> RunResult {
        st.reboot_pending = false;
        st.awaiting_boot = true;
        self.save(st);
        self.report(t, rollout, Step::Reboot, Outcome::Ok, "rebooting", vec![]);
        if let Err(e) = self.services.reboot() {
            st.reboot_pending = true;
            st.awaiting_boot = false;
            self.save(st);
            self.report(t, rollout, Step::Reboot, Outcome::Failed, &e, vec![]);
            return RunResult::RebootPending(self.cfg.window.next_open(self.clock.now()));
        }
        RunResult::Rebooting
    }

    /// Back to `previous`: pin it, downgrade, restart and check. `after_boot` is set when the
    /// new kernel failed and this boot is already on the fallback entry.
    fn roll_back(
        &self,
        st: &mut OsState,
        previous: Option<Snapshot>,
        t: &str,
        rollout: &Option<String>,
        after_boot: bool,
        reason: &str,
    ) -> RunResult {
        let Some(prev) = previous else {
            let msg = format!("{reason}; no earlier snapshot is known to roll back to");
            self.report(
                t,
                rollout,
                Step::Rollback,
                Outcome::RollbackFailed,
                &msg,
                vec![],
            );
            st.last_result = Some(msg.clone());
            self.save(st);
            return RunResult::RollbackFailed(msg);
        };
        let since = self.clock.now();
        let steps = self
            .pacman
            .pin(prev)
            .and_then(|_| self.pacman.downgrade())
            .and_then(|_| {
                // The downgrade put the old kernel back in the main entry's files, so it no
                // longer needs counting; on the fallback entry it is blessed again for the
                // next boot.
                if after_boot || st.inflight.as_ref().is_some_and(|f| f.kernel) {
                    self.boot.disarm()
                } else {
                    Ok(())
                }
            })
            .and_then(|_| self.restart_role());
        st.current = Some(prev);
        st.reboot_pending = false;
        st.awaiting_boot = false;
        st.inflight = None;
        if let Err(e) = steps {
            let msg = format!("{reason}; the rollback to {prev} failed: {e}");
            self.report(
                t,
                rollout,
                Step::Rollback,
                Outcome::RollbackFailed,
                &msg,
                vec![],
            );
            st.last_result = Some(msg.clone());
            self.save(st);
            return RunResult::RollbackFailed(msg);
        }
        let (ok, checks) = self.healthy(since);
        let (outcome, msg) = if ok {
            (
                Outcome::RolledBack,
                format!("{reason}; rolled back to {prev}"),
            )
        } else {
            (
                Outcome::RollbackFailed,
                format!(
                    "{reason}; rolled back to {prev} but the box is still unhealthy: {}",
                    health::failures(&checks)
                ),
            )
        };
        self.report(t, rollout, Step::Rollback, outcome, &msg, checks);
        st.last_result = Some(msg.clone());
        self.save(st);
        if ok {
            RunResult::RolledBack(msg)
        } else {
            RunResult::RollbackFailed(msg)
        }
    }

    /// The boot health gate (`airgap-boot-health.service`, before `boot-complete.target`). On
    /// a boot after an update it runs the post-flight checks: pass, and the boot is blessed;
    /// fail, and the box reboots so systemd-boot spends a try. When the tries are gone the
    /// fallback entry boots, and this rolls the packages back. Returns whether the boot is
    /// good.
    pub fn boot_check(&self) -> bool {
        let mut st = self.load();
        if !st.awaiting_boot {
            return true;
        }
        let f = st.inflight.clone().unwrap_or_default();
        let t = f.target.to_string();
        if self.boot.booted_fallback() {
            let r = self.roll_back(
                &mut st,
                f.previous,
                &t,
                &f.rollout,
                true,
                "the new kernel did not come up healthy; systemd-boot fell back to the previous kernel",
            );
            return matches!(r, RunResult::RolledBack(_));
        }
        let (ok, checks) = self.healthy(self.clock.now() - time::Duration::seconds(1));
        if ok {
            st.awaiting_boot = false;
            st.inflight = None;
            st.last_result = Some(format!("applied {t} and rebooted"));
            self.save(&st);
            self.report(
                &t,
                &f.rollout,
                Step::Postflight,
                Outcome::Ok,
                "after the reboot",
                checks,
            );
            self.report(&t, &f.rollout, Step::Done, Outcome::Ok, "", vec![]);
            return true;
        }
        let why = health::failures(&checks);
        self.report(
            &t,
            &f.rollout,
            Step::Postflight,
            Outcome::Failed,
            format!("after the reboot: {why}"),
            checks,
        );
        if f.kernel {
            // Not blessed: reboot and let the boot counter run down to the fallback entry.
            self.save(&st);
            let _ = self.services.reboot();
            return false;
        }
        // No new kernel, so no counter: roll the packages back and reboot onto them.
        let r = self.roll_back(
            &mut st,
            f.previous,
            &t,
            &f.rollout,
            false,
            &format!("unhealthy after the reboot: {why}"),
        );
        let _ = self.services.reboot();
        matches!(r, RunResult::RolledBack(_))
    }
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    pub struct FakePacman {
        pub calls: RefCell<Vec<String>>,
        pub pinned: RefCell<Option<Snapshot>>,
        pub locked: Cell<bool>,
        pub problems: RefCell<Vec<String>>,
        pub changes: RefCell<Vec<PkgChange>>,
        pub fail_upgrade: Cell<bool>,
        pub fail_keyring: Cell<bool>,
    }

    impl Pacman for FakePacman {
        fn installed(&self) -> Result<Vec<(String, String)>, String> {
            Ok(vec![("openssl".into(), "3.4.0-1".into())])
        }
        fn db_locked(&self) -> bool {
            self.locked.get()
        }
        fn verify(&self, _: &[String]) -> Result<Vec<String>, String> {
            Ok(self.problems.borrow().clone())
        }
        fn pinned(&self) -> Option<Snapshot> {
            *self.pinned.borrow()
        }
        fn pin(&self, s: Snapshot) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("pin {s}"));
            *self.pinned.borrow_mut() = Some(s);
            Ok(())
        }
        fn refresh_keyring(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("keyring".into());
            if self.fail_keyring.get() {
                return Err("signature from unknown key".into());
            }
            Ok(())
        }
        fn upgrade(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("-Syu".into());
            if self.fail_upgrade.get() {
                return Err("conflicting files".into());
            }
            Ok(())
        }
        fn downgrade(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("-Syuu".into());
            Ok(())
        }
        fn changes_at(&self, _: Snapshot) -> Result<Vec<PkgChange>, String> {
            Ok(self.changes.borrow().clone())
        }
        fn clean_cache(&self, keep: u32) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("paccache -rk{keep}"));
            Ok(())
        }
    }

    #[derive(Default)]
    pub struct FakeServices {
        pub calls: RefCell<Vec<String>>,
        pub free: Cell<u64>,
    }

    impl Services for FakeServices {
        fn restart(&self, unit: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("restart {unit}"));
            Ok(())
        }
        fn reboot(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("reboot".into());
            Ok(())
        }
        fn free_bytes(&self, _: &str) -> Result<u64, String> {
            Ok(if self.free.get() == 0 {
                50 << 30
            } else {
                self.free.get()
            })
        }
    }

    #[derive(Default)]
    pub struct FakeBoot {
        pub calls: RefCell<Vec<String>>,
        pub fallback: Cell<bool>,
    }

    impl Boot for FakeBoot {
        fn keep_fallback(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("keep_fallback".into());
            Ok(())
        }
        fn arm(&self, tries: u32) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("arm +{tries}"));
            Ok(())
        }
        fn disarm(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("disarm".into());
            Ok(())
        }
        fn booted_fallback(&self) -> bool {
            self.fallback.get()
        }
    }

    pub struct FakeFeed(pub Result<String, String>);

    impl Feed for FakeFeed {
        fn news(&self) -> Result<String, String> {
            self.0.clone()
        }
    }

    #[derive(Default)]
    pub struct FakeReporter(pub RefCell<Vec<Report>>);

    impl Reporter for FakeReporter {
        fn report(&self, r: &Report) {
            self.0.borrow_mut().push(r.clone());
        }
    }

    pub struct FakeClock(pub Cell<OffsetDateTime>);

    impl Clock for FakeClock {
        fn now(&self) -> OffsetDateTime {
            self.0.get()
        }
        fn sleep(&self, secs: u64) {
            self.0
                .set(self.0.get() + time::Duration::seconds(secs as i64));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;
    use crate::health::fake::FakeProbes;
    use std::cell::Cell;
    use time::macros::datetime;

    const NEWS: &str = include_str!("../tests/data/arch-news.xml");

    struct Rig {
        pacman: FakePacman,
        services: FakeServices,
        boot: FakeBoot,
        probes: FakeProbes,
        feed: FakeFeed,
        reporter: FakeReporter,
        clock: FakeClock,
        dir: tempfile::TempDir,
    }

    fn s(d: &str) -> Snapshot {
        d.parse().unwrap()
    }

    impl Rig {
        fn new(now: OffsetDateTime) -> Rig {
            let pacman = FakePacman::default();
            *pacman.pinned.borrow_mut() = Some(s("2026-12-04"));
            Rig {
                pacman,
                services: FakeServices::default(),
                boot: FakeBoot::default(),
                probes: FakeProbes::default(),
                feed: FakeFeed(Ok(NEWS.into())),
                reporter: FakeReporter::default(),
                clock: FakeClock(Cell::new(now)),
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn updater(&self) -> OsUpdater<'_> {
            OsUpdater {
                cfg: OsConfig::new("sensor1", Role::Sensor, Window::default()),
                pacman: &self.pacman,
                services: &self.services,
                boot: &self.boot,
                probes: &self.probes,
                feed: &self.feed,
                reporter: &self.reporter,
                clock: &self.clock,
                state_path: self.dir.path().join("os.json"),
            }
        }

        fn plan(&self, target: &str) -> Plan {
            Plan {
                target: Some(s(target)),
                rollout: Some("r1".into()),
                ..Plan::default()
            }
        }

        fn steps(&self) -> Vec<(Step, Outcome)> {
            self.reporter
                .0
                .borrow()
                .iter()
                .map(|r| (r.step, r.outcome))
                .collect()
        }

        fn kernel_update(&self) {
            *self.pacman.changes.borrow_mut() = vec![PkgChange {
                name: "linux-hardened".into(),
                from: Some("6.17.1.hardened1-1".into()),
                to: "6.17.4.hardened1-1".into(),
            }];
        }
    }

    #[test]
    fn applies_by_pinning_the_snapshot_and_keeps_three_cached_versions() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        let u = r.updater();
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::Applied);
        assert_eq!(
            *r.pacman.calls.borrow(),
            vec!["pin 2026-12-14", "keyring", "-Syu", "paccache -rk3"],
            "the keyring is refreshed before the upgrade"
        );
        let st = u.load();
        assert_eq!(st.current, Some(s("2026-12-14")));
        assert_eq!(st.previous, Some(s("2026-12-04")));
        assert_eq!(r.steps().last(), Some(&(Step::Done, Outcome::Ok)));
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::UpToDate);
    }

    #[test]
    fn a_rollback_target_moves_the_pin_back_and_downgrades() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        let u = r.updater();
        assert_eq!(u.run(&r.plan("2026-11-27")), RunResult::Applied);
        assert_eq!(
            *r.pacman.calls.borrow(),
            vec!["pin 2026-11-27", "-Syuu", "paccache -rk3"]
        );
    }

    #[test]
    fn a_manual_intervention_item_holds_the_update_until_acknowledged() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        *r.pacman.pinned.borrow_mut() = Some(s("2026-11-20"));
        let u = r.updater();
        match u.run(&r.plan("2026-12-14")) {
            RunResult::Held(items) => {
                assert_eq!(items.len(), 1);
                assert!(items[0].title.contains("examplefs"));
            }
            other => panic!("expected a hold, got {other:?}"),
        }
        assert!(r.pacman.calls.borrow().is_empty(), "nothing was touched");
        assert_eq!(r.steps(), vec![(Step::News, Outcome::Held)]);
        let mut plan = r.plan("2026-12-14");
        plan.acknowledged = vec![
            "https://archlinux.org/news/examplefs-30-upgrade-requires-manual-intervention/".into(),
        ];
        assert_eq!(u.run(&plan), RunResult::Applied);
    }

    #[test]
    fn an_unreadable_news_feed_holds_too() {
        let mut r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        r.feed = FakeFeed(Err("connection timed out".into()));
        let u = r.updater();
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::Held(vec![]));
        let mut plan = r.plan("2026-12-14");
        plan.acknowledged = vec!["unchecked:2026-12-14".into()];
        assert_eq!(u.run(&plan), RunResult::Applied);
    }

    #[test]
    fn preflight_failures_stop_before_anything_changes() {
        type Breaker<'a> = (&'a str, &'a dyn Fn(&Rig));
        let cases: [Breaker<'_>; 3] = [
            ("free", &|r: &Rig| r.services.free.set(100 << 20)),
            ("locked", &|r: &Rig| r.pacman.locked.set(true)),
            ("Qkk", &|r: &Rig| {
                r.pacman
                    .problems
                    .borrow_mut()
                    .push("glibc: /usr/lib/libc.so.6 (SHA256 checksum mismatch)".into())
            }),
        ];
        for (want, break_it) in cases {
            let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
            break_it(&r);
            match r.updater().run(&r.plan("2026-12-14")) {
                RunResult::PreflightFailed(e) => {
                    assert!(
                        e.contains(match want {
                            "free" => "MiB free",
                            "locked" => "locked",
                            _ => "checksum",
                        }),
                        "{e}"
                    )
                }
                other => panic!("{want}: expected a pre-flight failure, got {other:?}"),
            }
            assert!(r.pacman.calls.borrow().is_empty(), "{want}: the pin moved");
        }
    }

    #[test]
    fn a_kernel_update_reboots_inside_the_window() {
        let r = Rig::new(datetime!(2026-12-15 03:20 UTC));
        r.kernel_update();
        let u = r.updater();
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::Rebooting);
        assert_eq!(*r.boot.calls.borrow(), vec!["keep_fallback", "arm +2"]);
        assert!(r.services.calls.borrow().contains(&"reboot".to_string()));
        assert!(u.load().awaiting_boot);
    }

    #[test]
    fn a_reboot_outside_the_window_waits_for_it() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        r.kernel_update();
        let u = r.updater();
        assert_eq!(
            u.run(&r.plan("2026-12-14")),
            RunResult::RebootPending(datetime!(2026-12-16 03:00 UTC))
        );
        assert!(!r.services.calls.borrow().contains(&"reboot".to_string()));
        assert_eq!(
            r.steps().last(),
            Some(&(Step::Reboot, Outcome::RebootPending))
        );
        // Later runs before the window keep waiting; the first run inside it reboots.
        r.clock.0.set(datetime!(2026-12-15 20:00 UTC));
        assert!(matches!(
            u.run(&r.plan("2026-12-14")),
            RunResult::RebootPending(_)
        ));
        r.clock.0.set(datetime!(2026-12-16 03:10 UTC));
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::Rebooting);
    }

    #[test]
    fn patch_now_reboots_outside_the_window() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        r.kernel_update();
        let mut plan = r.plan("2026-12-14");
        plan.run_now = true;
        assert_eq!(r.updater().run(&plan), RunResult::Rebooting);
    }

    #[test]
    fn a_failed_post_flight_rolls_back_the_snapshot() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        r.probes
            .down
            .borrow_mut()
            .push("airgap-sensor.service".into());
        let u = r.updater();
        // The sensor stays down after the rollback too, so the rollback itself is unhealthy.
        match u.run(&r.plan("2026-12-14")) {
            RunResult::RollbackFailed(m) => assert!(m.contains("still unhealthy"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            *r.pacman.calls.borrow(),
            vec![
                "pin 2026-12-14",
                "keyring",
                "-Syu",
                "paccache -rk3",
                "pin 2026-12-04",
                "-Syuu"
            ]
        );
        assert_eq!(u.load().current, Some(s("2026-12-04")));
    }

    #[test]
    fn a_failed_upgrade_rolls_back_and_reports_it() {
        let r = Rig::new(datetime!(2026-12-15 14:00 UTC));
        r.pacman.fail_upgrade.set(true);
        let u = r.updater();
        assert!(matches!(
            u.run(&r.plan("2026-12-14")),
            RunResult::RolledBack(_)
        ));
        assert_eq!(u.load().current, Some(s("2026-12-04")));
        assert_eq!(*r.pacman.pinned.borrow(), Some(s("2026-12-04")));
        let steps = r.steps();
        assert!(steps.contains(&(Step::Apply, Outcome::Failed)));
        assert_eq!(steps.last(), Some(&(Step::Rollback, Outcome::RolledBack)));
    }

    #[test]
    fn the_boot_check_blesses_a_healthy_boot() {
        let r = Rig::new(datetime!(2026-12-15 03:20 UTC));
        r.kernel_update();
        let u = r.updater();
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::Rebooting);
        assert!(u.boot_check());
        let st = u.load();
        assert!(!st.awaiting_boot);
        assert_eq!(st.current, Some(s("2026-12-14")));
        assert!(u.boot_check(), "a normal boot passes without checks");
    }

    #[test]
    fn an_unhealthy_new_kernel_reboots_toward_the_fallback_and_then_rolls_back() {
        let r = Rig::new(datetime!(2026-12-15 03:20 UTC));
        r.kernel_update();
        let u = r.updater();
        assert_eq!(u.run(&r.plan("2026-12-14")), RunResult::Rebooting);
        // First boot on the new kernel: AppArmor did not come up.
        *r.probes.apparmor.borrow_mut() = false;
        r.services.calls.borrow_mut().clear();
        assert!(!u.boot_check());
        assert_eq!(
            *r.services.calls.borrow(),
            vec!["reboot"],
            "not blessed; reboot to spend a try"
        );
        // The tries ran out and systemd-boot picked the fallback entry.
        r.boot.fallback.set(true);
        *r.probes.apparmor.borrow_mut() = true;
        assert!(u.boot_check());
        let calls = r.pacman.calls.borrow();
        assert_eq!(&calls[calls.len() - 2..], ["pin 2026-12-04", "-Syuu"]);
        assert!(r.boot.calls.borrow().contains(&"disarm".to_string()));
        assert_eq!(u.load().current, Some(s("2026-12-04")));
        assert_eq!(
            r.steps().last(),
            Some(&(Step::Rollback, Outcome::RolledBack))
        );
    }

    #[test]
    fn reboot_packages_are_recognised() {
        for p in [
            "linux-hardened",
            "linux",
            "linux-lts",
            "systemd",
            "glibc",
            "systemd-libs",
        ] {
            assert!(needs_reboot(p), "{p}");
        }
        for p in ["linux-firmware", "linux-api-headers", "openssl", "vim"] {
            assert!(!needs_reboot(p), "{p}");
        }
        assert!(is_kernel("linux-hardened") && !is_kernel("glibc"));
    }
}
