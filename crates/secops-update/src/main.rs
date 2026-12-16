//! `airgap-update`: the root-owned update helper on every appliance. It is the only root
//! path for patching: the server never runs anything as root itself, it writes a validated
//! request file (see secops_update::request) or waits for this helper's next check-in.
//!
//! - `run` (airgap-update.timer): check in, then the OS update and the sensor or server
//!   update the server released to this box's ring.
//! - `boot-check` (airgap-boot-health.service, before boot-complete.target): the boot health
//!   gate that lets systemd-bless-boot mark a new kernel good, or rolls back.
//! - `request` (airgap-update-request.path): runs the server's requests.
//! - `status`: what this box remembers.

mod sys;

use anyhow::Context;
use clap::{Parser, Subcommand};
use secops_update::bundle::{Bundle, FileKind, Intent, PublicKey};
use secops_update::component::ComponentUpdate;
use secops_update::config::HelperConfig;
use secops_update::health::Role;
use secops_update::os::{OsConfig, OsUpdater, Pacman, Plan, Reporter, RunResult};
use secops_update::protocol::{AppTarget, Checkin, CheckinResponse};
use secops_update::request::{self, Action, Status};
use secops_update::selfupdate::{Layout, SelfUpdate};
use secops_update::{Snapshot, swap};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

#[derive(Parser)]
#[command(
    name = "airgap-update",
    version,
    about = "The airgap-secops appliance update helper"
)]
struct Cli {
    #[arg(long, default_value = "/etc/airgap-update/config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check in and apply what the server released to this box.
    Run,
    /// The boot health gate.
    BootCheck,
    /// Run the server's queued requests (server role).
    Request,
    /// Print this box's update state.
    Status,
}

fn stamp() -> String {
    let n = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        n.year(),
        u8::from(n.month()),
        n.day(),
        n.hour(),
        n.minute(),
        n.second()
    )
}

/// One helper at a time: the timer, the path unit and the boot gate share this lock.
struct Lock(#[allow(dead_code)] std::fs::File);

fn lock(state: &Path) -> anyhow::Result<Lock> {
    use std::os::fd::AsRawFd;
    std::fs::create_dir_all(state)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join("lock"))?;
    // SAFETY: a valid open descriptor.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        anyhow::bail!(
            "locking {}: {}",
            state.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(Lock(f))
}

fn host_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".into())
}

struct Helper {
    cfg: HelperConfig,
    name: String,
    key: PublicKey,
}

impl Helper {
    fn os_config(&self) -> anyhow::Result<OsConfig> {
        let w = self
            .cfg
            .window
            .window(&self.name)
            .map_err(anyhow::Error::msg)?;
        let mut c = OsConfig::new(&self.name, self.cfg.role, w);
        c.min_free_root = self.cfg.os.min_free_root_mb << 20;
        c.min_free_var = self.cfg.os.min_free_var_mb << 20;
        c.boot_tries = self.cfg.boot.tries;
        c.health_wait_secs = self.cfg.os.health_wait_secs;
        Ok(c)
    }

    fn pacman(&self) -> sys::SystemPacman {
        sys::SystemPacman {
            archive: self.cfg.os.archive_url.clone(),
            probe_dir: self.cfg.state_dir.join("probe"),
        }
    }

    fn boot(&self) -> sys::SystemBoot {
        sys::SystemBoot {
            cfg: self.cfg.boot.clone(),
            boot_dir: "/boot".into(),
        }
    }

    fn feed(&self) -> sys::HttpFeed {
        sys::HttpFeed {
            url: self.cfg.os.news_url.clone(),
            proxy: self.cfg.os.proxy.clone(),
        }
    }

    fn probes(&self) -> sys::SystemProbes {
        sys::SystemProbes {
            cfg: self.cfg.clone(),
        }
    }

    fn with_os<T>(
        &self,
        api: &dyn Reporter,
        f: impl FnOnce(&OsUpdater<'_>) -> T,
    ) -> anyhow::Result<T> {
        let (pacman, services, boot, probes, feed) = (
            self.pacman(),
            sys::SystemServices,
            self.boot(),
            self.probes(),
            self.feed(),
        );
        let u = OsUpdater {
            cfg: self.os_config()?,
            pacman: &pacman,
            services: &services,
            boot: &boot,
            probes: &probes,
            feed: &feed,
            reporter: api,
            clock: &sys::RealClock,
            state_path: self.cfg.state_dir.join("os.json"),
        };
        Ok(f(&u))
    }

    fn versions(&self) -> std::collections::BTreeMap<String, String> {
        let mut v = std::collections::BTreeMap::new();
        let bin = match self.cfg.role {
            Role::Sensor => Some(("sensor", self.cfg.sensor.binary.clone())),
            Role::Server => Some(("server", Layout::installed().bin)),
            Role::Graylog => None,
        };
        if let Some((k, p)) = bin
            && let Some(ver) = sys::binary_version(&p)
        {
            v.insert(k.to_owned(), ver.to_string());
        }
        v
    }

    fn checkin(&self, api: &sys::ServerApi) -> anyhow::Result<CheckinResponse> {
        let pacman = self.pacman();
        let os = self.with_os(api, |u| u.load())?;
        let mut c = Checkin {
            name: self.name.clone(),
            role: self.cfg.role,
            os_snapshot: os.current,
            versions: self.versions(),
            window: self
                .cfg
                .window
                .window(&self.name)
                .map_err(anyhow::Error::msg)?,
            reboot_required: os.reboot_pending,
            probe_snapshot: None,
            pending: vec![],
            packages: pacman.installed().unwrap_or_default(),
            held: vec![],
        };
        if self.cfg.os.enabled && self.cfg.os.probe {
            let yesterday = Snapshot(OffsetDateTime::now_utc().date() - time::Duration::days(1));
            match pacman.changes_at(yesterday) {
                Ok(p) => {
                    c.probe_snapshot = Some(yesterday);
                    c.pending = p;
                }
                Err(e) => tracing::warn!(error = %e, "probing the newest snapshot failed"),
            }
        }
        api.post("/api/updates/appliance/checkin", &c)
            .map_err(anyhow::Error::msg)
    }

    fn run(&self) -> anyhow::Result<()> {
        let api = sys::ServerApi::new(&self.cfg)?;
        let resp = self.checkin(&api)?;
        if self.cfg.os.enabled {
            let plan = Plan {
                target: resp.os_target,
                rollout: resp.os_rollout.clone(),
                run_now: resp.run_now,
                acknowledged: resp.acknowledged.clone(),
            };
            let r = self.with_os(&api, |u| u.run(&plan))?;
            tracing::info!(result = ?r, "OS update");
            if r == RunResult::Rebooting {
                return Ok(());
            }
        }
        if let Some(t) = &resp.app_target {
            self.app(&api, t)?;
        }
        Ok(())
    }

    fn app(&self, api: &sys::ServerApi, t: &AppTarget) -> anyhow::Result<()> {
        match self.cfg.role {
            Role::Sensor => {
                let unit = sys::SensorUnit {
                    binary: self.cfg.sensor.binary.clone(),
                    probes: self.probes(),
                };
                let u = ComponentUpdate {
                    name: self.name.clone(),
                    kind: FileKind::Sensor,
                    binary: &self.cfg.sensor.binary,
                    state: swap::State::new(self.cfg.state_dir.join("sensor")),
                    key: self.key,
                    fetch: api,
                    unit: &unit,
                    clock: &sys::RealClock,
                    reporter: api,
                    health_secs: self.cfg.sensor.health_minutes * 60,
                };
                match u.run(t) {
                    Ok(v) => tracing::info!(version = ?v, "sensor update"),
                    Err(e) => tracing::error!(error = %e, "sensor update failed"),
                }
            }
            Role::Server => {
                if let Err(e) = self.self_update(
                    api,
                    &t.bundle,
                    &t.version,
                    t.rollback,
                    Some(t.rollout.clone()),
                ) {
                    tracing::error!(error = %e, "server update failed");
                }
            }
            Role::Graylog => {}
        }
        Ok(())
    }

    fn self_update(
        &self,
        api: &dyn Reporter,
        bundle: &str,
        version: &str,
        rollback: bool,
        rollout: Option<String>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            secops_update::protocol::is_sha256(bundle),
            "bad bundle name"
        );
        let path = self.cfg.secops.bundles_dir.join(format!("{bundle}.agb"));
        // Verified again here, as root, against the key pinned on this box.
        let b = Bundle::open(&path, &self.key).with_context(|| path.display().to_string())?;
        anyhow::ensure!(
            b.manifest.version.to_string() == version,
            "the request names {version} but the bundle is {}",
            b.manifest.version
        );
        if sys::binary_version(&Layout::installed().bin) == Some(b.manifest.version) {
            return Ok(());
        }
        let mut layout = Layout::installed();
        layout.backups = self.cfg.secops.backups_dir.clone();
        let control = sys::ServerControl {
            cfg: self.cfg.clone(),
            bin: layout.bin.clone(),
            db: layout.db.clone(),
        };
        let su = SelfUpdate {
            layout,
            control: &control,
            reporter: api,
            name: self.name.clone(),
            rollout,
            stamp: stamp(),
        };
        let intent = if rollback {
            Intent::Rollback
        } else {
            Intent::Upgrade
        };
        su.run(&b, intent).map(|_| ()).map_err(anyhow::Error::msg)
    }

    fn requests(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.cfg.role == Role::Server,
            "requests come only from the server"
        );
        let uid = server_uid(&self.cfg.secops.server_user)?;
        let api = sys::ServerApi::new(&self.cfg)?;
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.cfg.secops.requests_dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        files.sort();
        for p in files.into_iter().take(16) {
            let parsed = request::read_request_file(&p, uid);
            // Removed before acting, so a request runs at most once.
            let _ = std::fs::remove_file(&p);
            let r = match parsed {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(file = %p.display(), error = %e, "request refused");
                    continue;
                }
            };
            let result = match &r.action {
                Action::AppUpdate {
                    bundle,
                    version,
                    rollback,
                } => self.self_update(&api, bundle, version, *rollback, r.rollout.clone()),
                Action::OsNow { snapshot } | Action::OsRollback { snapshot } => {
                    let resp = self.checkin(&api).unwrap_or_default();
                    let plan = Plan {
                        target: Some(*snapshot),
                        rollout: r.rollout.clone(),
                        run_now: true,
                        acknowledged: resp.acknowledged,
                    };
                    self.with_os(&api, |u| u.run(&plan)).map(|res| {
                        tracing::info!(result = ?res, "OS request");
                    })
                }
            };
            let st = Status {
                id: r.id.clone(),
                ok: result.is_ok(),
                detail: result.err().map(|e| format!("{e:#}")).unwrap_or_default(),
                time: OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default(),
            };
            std::fs::create_dir_all(&self.cfg.secops.status_dir)?;
            std::fs::write(
                self.cfg.secops.status_dir.join(r.file_name()),
                serde_json::to_vec(&st)?,
            )?;
        }
        Ok(())
    }
}

fn server_uid(user: &str) -> anyhow::Result<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd")?;
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 2 && f[0] == user).then(|| f[2].parse().ok())?
        })
        .next()
        .ok_or_else(|| anyhow::anyhow!("no user {user}"))
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .without_time()
        .init();
    let cli = Cli::parse();
    let cfg = HelperConfig::load(&cli.config)?;
    let name = if cfg.name.is_empty() {
        host_name()
    } else {
        cfg.name.clone()
    };
    let key = PublicKey::load(&cfg.release.public_key_file)?;
    let h = Helper { cfg, name, key };
    let _lock = lock(&h.cfg.state_dir)?;
    match cli.cmd {
        Cmd::Run => h.run(),
        Cmd::Request => h.requests(),
        Cmd::BootCheck => {
            // Reports go to the server when it is reachable and to the local log always.
            let ok = match sys::ServerApi::new(&h.cfg) {
                Ok(api) => h.with_os(&api, |u| u.boot_check())?,
                Err(e) => {
                    tracing::warn!(error = %e, "no server connection for the boot check reports");
                    struct Log;
                    impl Reporter for Log {
                        fn report(&self, r: &secops_update::protocol::Report) {
                            tracing::info!(step = ?r.step, outcome = ?r.outcome, detail = %r.detail, "step");
                        }
                    }
                    h.with_os(&Log, |u| u.boot_check())?
                }
            };
            if ok {
                Ok(())
            } else {
                anyhow::bail!("this boot is not healthy")
            }
        }
        Cmd::Status => {
            let st = std::fs::read_to_string(h.cfg.state_dir.join("os.json"))
                .unwrap_or_else(|_| "{}".into());
            println!(
                "name {}\nrole {}\npinned {}\nos {st}",
                h.name,
                h.cfg.role.as_str(),
                h.pacman()
                    .pinned()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "none".into())
            );
            Ok(())
        }
    }
}
