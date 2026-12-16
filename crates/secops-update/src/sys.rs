//! The real implementations of the helper's traits: fixed argv commands (never a shell),
//! /proc and /sys reads, file edits under /boot and /etc, and HTTPS to the server.

use secops_update::bundle::FileKind;
use secops_update::component::{Fetch, Unit};
use secops_update::config::HelperConfig;
use secops_update::health::{Probes, ServerHealth};
use secops_update::os::{Boot, Clock, Feed, Pacman, Reporter, Services};
use secops_update::protocol::{PkgChange, Report, SignedManifest};
use secops_update::selfupdate::Control;
use secops_update::{Snapshot, Version};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use time::OffsetDateTime;

const MIRRORLIST: &str = "/etc/pacman.d/mirrorlist";
const LOADER_ENTRY_SELECTED: &str =
    "/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Runs a fixed argv and returns stdout, or stderr's last lines on failure.
pub fn run(argv: &[&str]) -> Result<String, String> {
    let (cmd, args) = argv.split_first().ok_or("empty command")?;
    let out = Command::new(cmd)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().rev().take(4).collect();
        Err(format!(
            "{} exited {}: {}",
            argv.join(" "),
            out.status.code().unwrap_or(-1),
            tail.into_iter().rev().collect::<Vec<_>>().join(" / ")
        ))
    }
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let tmp = secops_update::swap::sibling(path, ".airgap-update.tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    secops_update::bundle::set_mode(&tmp, mode).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

pub struct SystemPacman {
    pub archive: String,
    pub probe_dir: PathBuf,
}

impl SystemPacman {
    fn probe_conf(&self, s: Snapshot) -> Result<PathBuf, String> {
        let db = self.probe_dir.join("db");
        std::fs::create_dir_all(db.join("sync")).map_err(|e| e.to_string())?;
        // The probe reads the real local database but keeps its own sync databases.
        let local = db.join("local");
        if !local.exists() {
            std::os::unix::fs::symlink("/var/lib/pacman/local", &local)
                .map_err(|e| e.to_string())?;
        }
        let server = format!("{}/$repo/os/$arch", s.repo_url(&self.archive));
        let conf = format!(
            "[options]\nArchitecture = auto\nSigLevel = Required DatabaseOptional\nDBPath = {}\n\
             LogFile = /dev/null\n\n[core]\nServer = {server}\n\n[extra]\nServer = {server}\n",
            db.display()
        );
        let p = self.probe_dir.join("pacman.conf");
        write_atomic(&p, conf.as_bytes(), 0o644)?;
        Ok(p)
    }
}

impl Pacman for SystemPacman {
    fn installed(&self) -> Result<Vec<(String, String)>, String> {
        Ok(run(&["pacman", "-Q"])?
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(n, v)| (n.to_owned(), v.trim().to_owned()))
            .collect())
    }
    fn db_locked(&self) -> bool {
        Path::new("/var/lib/pacman/db.lck").exists()
    }
    fn verify(&self, packages: &[String]) -> Result<Vec<String>, String> {
        let installed: std::collections::HashSet<String> =
            self.installed()?.into_iter().map(|(n, _)| n).collect();
        let mut argv = vec!["pacman", "-Qkk"];
        argv.extend(
            packages
                .iter()
                .filter(|p| installed.contains(*p))
                .map(String::as_str),
        );
        let out = Command::new(argv[0])
            .args(&argv[1..])
            .env("LC_ALL", "C")
            .output()
            .map_err(|e| e.to_string())?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Changed backup files (configuration under /etc) are expected; anything else is not.
        Ok(text
            .lines()
            .filter(|l| l.starts_with("warning:") || l.starts_with("error:"))
            .filter(|l| !l.contains("backup file"))
            .map(str::to_owned)
            .collect())
    }
    fn pinned(&self) -> Option<Snapshot> {
        Snapshot::from_mirrorlist(&std::fs::read_to_string(MIRRORLIST).ok()?)
    }
    fn pin(&self, s: Snapshot) -> Result<(), String> {
        write_atomic(
            Path::new(MIRRORLIST),
            s.mirrorlist(&self.archive).as_bytes(),
            0o644,
        )
    }
    fn refresh_keyring(&self) -> Result<(), String> {
        run(&[
            "pacman",
            "-Sy",
            "--needed",
            "--noconfirm",
            "archlinux-keyring",
        ])
        .map(|_| ())
    }
    fn upgrade(&self) -> Result<(), String> {
        run(&["pacman", "-Syu", "--noconfirm"]).map(|_| ())
    }
    fn downgrade(&self) -> Result<(), String> {
        run(&["pacman", "-Syuu", "--noconfirm"]).map(|_| ())
    }
    fn changes_at(&self, s: Snapshot) -> Result<Vec<PkgChange>, String> {
        let conf = self.probe_conf(s)?;
        let c = conf.to_string_lossy();
        run(&["pacman", "--config", &c, "-Sy"])?;
        // -Qu exits 1 when nothing is out of date.
        let out = Command::new("pacman")
            .args(["--config", &c, "-Qu"])
            .env("LC_ALL", "C")
            .output()
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let p: Vec<&str> = l.split_whitespace().collect();
                (p.len() >= 4 && p[2] == "->").then(|| PkgChange {
                    name: p[0].into(),
                    from: Some(p[1].into()),
                    to: p[3].into(),
                })
            })
            .collect())
    }
    fn clean_cache(&self, keep: u32) -> Result<(), String> {
        run(&["paccache", &format!("-rk{keep}")]).map(|_| ())
    }
}

pub struct SystemServices;

impl Services for SystemServices {
    fn restart(&self, unit: &str) -> Result<(), String> {
        run(&["systemctl", "restart", unit]).map(|_| ())
    }
    fn reboot(&self) -> Result<(), String> {
        run(&["systemctl", "reboot"]).map(|_| ())
    }
    fn free_bytes(&self, path: &str) -> Result<u64, String> {
        let c = std::ffi::CString::new(path).map_err(|e| e.to_string())?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a valid C string and `st` a writable statvfs.
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(st.f_bavail as u64 * st.f_frsize as u64)
    }
}

/// systemd-boot entries: the main entry (`arch-hardened.conf`, `arch-hardened+N.conf` while
/// counted, `arch-hardened+0-N.conf` once spent) and the fallback entry pointing at the
/// previous kernel kept under `/boot/airgap-fallback/`.
pub struct SystemBoot {
    pub cfg: secops_update::config::BootCfg,
    pub boot_dir: PathBuf,
}

impl SystemBoot {
    fn main_entry(&self) -> Result<PathBuf, String> {
        let id = &self.cfg.entry;
        let rd = std::fs::read_dir(&self.cfg.entries_dir).map_err(|e| e.to_string())?;
        rd.filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| {
                let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                n == format!("{id}.conf")
                    || n.strip_prefix(&format!("{id}+"))
                        .and_then(|r| r.strip_suffix(".conf"))
                        .is_some_and(|c| c.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
            })
            .ok_or_else(|| {
                format!(
                    "no boot entry {id}.conf in {}",
                    self.cfg.entries_dir.display()
                )
            })
    }

    fn fallback_id(&self) -> String {
        format!("{}-fallback", self.cfg.entry)
    }
}

impl Boot for SystemBoot {
    fn keep_fallback(&self) -> Result<(), String> {
        let dir = self.boot_dir.join("airgap-fallback");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        for f in [&self.cfg.kernel, &self.cfg.initramfs] {
            let data = std::fs::read(self.boot_dir.join(f)).map_err(|e| format!("{f}: {e}"))?;
            write_atomic(&dir.join(f), &data, 0o600)?;
        }
        let main_path = self.main_entry()?;
        let mut main = std::fs::read_to_string(&main_path).map_err(|e| e.to_string())?;
        // Boxes installed before boot counting: give the main entry its sort order, a kernel
        // panic that reboots (a hung panic never spends a try, so the fallback would never
        // boot), and make the loader pick the first good entry rather than one fixed name.
        let mut changed = false;
        if let Some(sorted) = sorted_main_entry(&main) {
            main = sorted;
            changed = true;
        }
        if let Some(rebooting) = panic_reboots(&main) {
            main = rebooting;
            changed = true;
        }
        if changed {
            write_atomic(&main_path, main.as_bytes(), 0o644)?;
        }
        let loader = self.boot_dir.join("loader/loader.conf");
        if let Ok(text) = std::fs::read_to_string(&loader)
            && let Some(globbed) = loader_default_glob(&text, &self.cfg.entry)
        {
            write_atomic(&loader, globbed.as_bytes(), 0o644)?;
        }
        write_atomic(
            &self
                .cfg
                .entries_dir
                .join(format!("{}.conf", self.fallback_id())),
            fallback_entry(&main, &self.cfg.kernel, &self.cfg.initramfs).as_bytes(),
            0o644,
        )
    }
    fn arm(&self, tries: u32) -> Result<(), String> {
        let main = self.main_entry()?;
        let to = self
            .cfg
            .entries_dir
            .join(format!("{}+{tries}.conf", self.cfg.entry));
        std::fs::rename(&main, &to).map_err(|e| e.to_string())
    }
    fn disarm(&self) -> Result<(), String> {
        let main = self.main_entry()?;
        let to = self
            .cfg
            .entries_dir
            .join(format!("{}.conf", self.cfg.entry));
        if main != to {
            std::fs::rename(&main, &to).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    fn booted_fallback(&self) -> bool {
        // EFI variable: 4 bytes of attributes, then the entry id in UTF-16LE.
        let Ok(raw) = std::fs::read(LOADER_ENTRY_SELECTED) else {
            return false;
        };
        let units: Vec<u16> = raw
            .get(4..)
            .unwrap_or(&[])
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|u| *u != 0)
            .collect();
        String::from_utf16_lossy(&units).starts_with(&self.fallback_id())
    }
}

/// The fallback entry: the main entry's options with the kept copy of the previous kernel.
/// It sorts after the main entry (version 1 against 2) while that one is good; once the main
/// entry's tries are spent systemd-boot sorts it last and boots this one.
pub fn fallback_entry(main: &str, kernel: &str, initramfs: &str) -> String {
    let mut out = String::new();
    for l in main.lines() {
        match l.split_whitespace().next().unwrap_or("") {
            "title" => out.push_str("title Arch Linux (hardened, previous kernel)\n"),
            "linux" => out.push_str(&format!("linux /airgap-fallback/{kernel}\n")),
            "initrd" if l.contains(initramfs) => {
                out.push_str(&format!("initrd /airgap-fallback/{initramfs}\n"))
            }
            "version" | "sort-key" => {}
            _ => {
                out.push_str(l);
                out.push('\n');
            }
        }
    }
    out.push_str("sort-key arch\nversion 1\n");
    out
}

/// The main entry with `sort-key` and `version 2`, when it has no sort key yet.
pub fn sorted_main_entry(main: &str) -> Option<String> {
    if main
        .lines()
        .any(|l| l.split_whitespace().next() == Some("sort-key"))
    {
        return None;
    }
    let mut out: String = main
        .lines()
        .filter(|l| l.split_whitespace().next() != Some("version"))
        .map(|l| format!("{l}\n"))
        .collect();
    out.push_str("sort-key arch\nversion 2\n");
    Some(out)
}

/// The entry with `panic=10` added to its kernel options, when they set no `panic=`. Without
/// it a kernel that panics (no root, a broken initramfs) waits forever instead of rebooting,
/// so systemd-boot never spends a try and never reaches the fallback entry.
pub fn panic_reboots(entry: &str) -> Option<String> {
    let mut changed = false;
    let out: String = entry
        .lines()
        .map(|l| {
            let mut words = l.split_whitespace();
            if words.next() == Some("options") && !words.any(|w| w.starts_with("panic=")) {
                changed = true;
                format!("{} panic=10\n", l.trim_end())
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    changed.then_some(out)
}

/// loader.conf with `default <entry>*`, when it names one entry instead.
pub fn loader_default_glob(text: &str, entry: &str) -> Option<String> {
    let want = format!("default {entry}*");
    if text.lines().any(|l| l.trim() == want) {
        return None;
    }
    let mut seen = false;
    let mut out: String = text
        .lines()
        .map(|l| {
            if l.split_whitespace().next() == Some("default") {
                seen = true;
                format!("{want}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    if !seen {
        out.insert_str(0, &format!("{want}\n"));
    }
    Some(out)
}

pub fn client(
    ca: Option<&Path>,
    proxy: Option<&str>,
    loopback_insecure: bool,
) -> anyhow::Result<reqwest::blocking::Client> {
    let mut b = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .https_only(false);
    if let Some(ca) = ca {
        let pem = std::fs::read(ca)?;
        for c in reqwest::Certificate::from_pem_bundle(&pem)? {
            b = b.add_root_certificate(c);
        }
    }
    if let Some(p) = proxy {
        b = b.proxy(reqwest::Proxy::all(p)?);
    }
    if loopback_insecure {
        // Only ever used for 127.0.0.1 health checks of a box's own service.
        b = b.danger_accept_invalid_certs(true);
    }
    Ok(b.build()?)
}

fn is_loopback(url: &str) -> bool {
    url.starts_with("https://127.0.0.1")
        || url.starts_with("https://[::1]")
        || url.starts_with("https://localhost")
}

pub struct SystemProbes {
    pub cfg: HelperConfig,
}

impl SystemProbes {
    fn get(&self, url: &str, ca: Option<&Path>) -> Result<reqwest::blocking::Response, String> {
        let c = client(ca, None, ca.is_none() && is_loopback(url)).map_err(|e| e.to_string())?;
        c.get(url).send().map_err(|e| format!("{url}: {e}"))
    }
}

impl Probes for SystemProbes {
    fn unit_active(&self, unit: &str) -> bool {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    }
    fn port_listening(&self, port: u16) -> bool {
        let want = format!(":{port:04X}");
        ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|f| {
            std::fs::read_to_string(f).is_ok_and(|t| {
                t.lines().skip(1).any(|l| {
                    let c: Vec<&str> = l.split_whitespace().collect();
                    c.len() > 3 && c[1].ends_with(&want) && c[3] == "0A"
                })
            })
        })
    }
    fn nft_ruleset(&self) -> Option<String> {
        run(&["nft", "list", "ruleset"]).ok()
    }
    fn apparmor_enabled(&self) -> bool {
        std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .is_ok_and(|s| s.trim() == "Y")
    }
    fn sysctl(&self, key: &str) -> Option<String> {
        if !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        {
            return None;
        }
        std::fs::read_to_string(format!("/proc/sys/{}", key.replace('.', "/")))
            .ok()
            .map(|s| s.trim().to_owned())
    }
    fn time_synced(&self) -> bool {
        run(&["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
            .is_ok_and(|s| s.trim() == "yes")
    }
    fn server_health(&self) -> Result<ServerHealth, String> {
        let r = self.get(
            &self.cfg.secops.health_url,
            self.cfg.server.ca_file.as_deref(),
        )?;
        if !r.status().is_success() {
            return Err(format!("the health endpoint answered {}", r.status()));
        }
        r.json().map_err(|e| e.to_string())
    }
    fn graylog_alive(&self) -> Result<(), String> {
        let url = format!(
            "{}/api/system/lbstatus",
            self.cfg.graylog.url.trim_end_matches('/')
        );
        let body = self
            .get(&url, self.cfg.graylog.ca_file.as_deref())?
            .text()
            .map_err(|e| e.to_string())?;
        if body.trim() == "ALIVE" {
            Ok(())
        } else {
            Err(format!(
                "Graylog says {:?}",
                body.trim().chars().take(40).collect::<String>()
            ))
        }
    }
    fn graylog_throughput(&self) -> Result<Option<u64>, String> {
        let Some(tf) = &self.cfg.graylog.token_file else {
            return Ok(None);
        };
        let token = std::fs::read_to_string(tf).map_err(|e| e.to_string())?;
        let url = format!(
            "{}/api/system/throughput",
            self.cfg.graylog.url.trim_end_matches('/')
        );
        let ca = self.cfg.graylog.ca_file.as_deref();
        let c = client(ca, None, ca.is_none() && is_loopback(&url)).map_err(|e| e.to_string())?;
        let v: serde_json::Value = c
            .get(&url)
            .basic_auth(token.trim(), Some("token"))
            .header("X-Requested-By", "airgap-update")
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.json())
            .map_err(|e| format!("{url}: {e}"))?;
        Ok(v.get("throughput").and_then(|t| t.as_u64()))
    }
    fn sensor_last_sent(&self) -> Option<OffsetDateTime> {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&self.cfg.sensor.status_file).ok()?).ok()?;
        OffsetDateTime::parse(
            v.get("last_sent")?.as_str()?,
            &time::format_description::well_known::Rfc3339,
        )
        .ok()
    }
}

pub struct HttpFeed {
    pub url: String,
    pub proxy: Option<String>,
}

impl Feed for HttpFeed {
    fn news(&self) -> Result<String, String> {
        if let Some(p) = self.url.strip_prefix("file:") {
            return std::fs::read_to_string(p.trim_start_matches("//")).map_err(|e| e.to_string());
        }
        let c = client(None, self.proxy.as_deref(), false).map_err(|e| e.to_string())?;
        c.get(&self.url)
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.text())
            .map_err(|e| e.to_string())
    }
}

/// The server, with the appliance token.
pub struct ServerApi {
    pub base: String,
    pub token: String,
    pub client: reqwest::blocking::Client,
    pub log: PathBuf,
}

impl ServerApi {
    pub fn new(cfg: &HelperConfig) -> anyhow::Result<ServerApi> {
        let token = std::fs::read_to_string(&cfg.server.token_file)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", cfg.server.token_file.display()))?
            .trim()
            .to_owned();
        anyhow::ensure!(!token.is_empty(), "the appliance token file is empty");
        Ok(ServerApi {
            base: cfg.server.url.trim_end_matches('/').to_owned(),
            token,
            client: client(cfg.server.ca_file.as_deref(), None, false)?,
            log: cfg.state_dir.join("reports.jsonl"),
        })
    }

    pub fn post<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R, String> {
        self.client
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.json())
            .map_err(|e| format!("{path}: {e}"))
    }

    fn get_bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        self.client
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.bytes())
            .map(|b| b.to_vec())
            .map_err(|e| format!("{path}: {e}"))
    }
}

impl Reporter for ServerApi {
    fn report(&self, r: &Report) {
        // Every report is kept on the box too, so nothing is lost while the server is down.
        if let Ok(mut line) = serde_json::to_vec(r) {
            line.push(b'\n');
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
            {
                let _ = f.write_all(&line);
            }
        }
        tracing::info!(step = ?r.step, outcome = ?r.outcome, target = %r.target, detail = %r.detail, "step");
        if let Err(e) = self.post::<_, serde_json::Value>("/api/updates/appliance/report", r) {
            tracing::warn!(error = %e, "the report did not reach the server");
        }
    }
}

impl Fetch for ServerApi {
    fn manifest(&self, bundle: &str) -> Result<SignedManifest, String> {
        let b = self.get_bytes(&format!("/api/updates/appliance/bundle/{bundle}/manifest"))?;
        serde_json::from_slice(&b).map_err(|e| e.to_string())
    }
    fn file(&self, bundle: &str, kind: FileKind) -> Result<Vec<u8>, String> {
        self.get_bytes(&format!(
            "/api/updates/appliance/bundle/{bundle}/file/{}",
            kind.as_str()
        ))
    }
}

pub struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
    fn sleep(&self, secs: u64) {
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// `<binary> --version` prints `<name> <version>`.
pub fn binary_version(bin: &Path) -> Option<Version> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

pub struct SensorUnit {
    pub binary: PathBuf,
    pub probes: SystemProbes,
}

impl Unit for SensorUnit {
    fn installed_version(&self) -> Option<Version> {
        binary_version(&self.binary)
    }
    fn smoke(&self, path: &Path, version: &Version) -> Result<(), String> {
        match binary_version(path) {
            Some(v) if v == *version => Ok(()),
            Some(v) => Err(format!("it says it is {v}")),
            None => Err("it does not run".into()),
        }
    }
    fn restart(&self) -> Result<(), String> {
        run(&["systemctl", "restart", "airgap-sensor.service"]).map(|_| ())
    }
    fn healthy_since(&self, since: OffsetDateTime) -> bool {
        self.probes.unit_active("airgap-sensor.service")
            && self.probes.sensor_last_sent().is_some_and(|t| t > since)
    }
}

pub struct ServerControl {
    pub cfg: HelperConfig,
    pub bin: PathBuf,
    pub db: PathBuf,
}

impl Control for ServerControl {
    fn version(&self) -> Option<Version> {
        binary_version(&self.bin)
    }
    fn checkpoint(&self, label: &str) -> Result<String, String> {
        let argv = &self.cfg.secops.checkpoint_command;
        if !argv.is_empty() {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            return run(&refs).map(|o| o.trim().chars().take(200).collect());
        }
        // No tamper-evident log to seal yet: keep a local record of what is being replaced.
        let hash = |p: &Path| {
            std::fs::read(p)
                .map(|b| secops_update::bundle::sha256_hex(&b))
                .unwrap_or_else(|_| "missing".into())
        };
        let line = format!(
            "{} {label} bin={} db={}\n",
            OffsetDateTime::now_utc().unix_timestamp(),
            hash(&self.bin),
            hash(&self.db)
        );
        let log = self.cfg.state_dir.join("checkpoints.log");
        use std::io::Write;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .map_err(|e| e.to_string())?;
        Ok(format!(
            "local:{}",
            secops_update::bundle::sha256_hex(line.as_bytes())[..16].to_owned()
        ))
    }
    fn stop(&self) -> Result<(), String> {
        run(&["systemctl", "stop", "airgap-secops.service"]).map(|_| ())
    }
    fn start(&self) -> Result<(), String> {
        run(&["systemctl", "start", "airgap-secops.service"]).map(|_| ())
    }
    fn migrate(&self, bin: &Path) -> Result<(), String> {
        let b = bin.to_string_lossy();
        let c = self.cfg.secops.config.to_string_lossy();
        // As the server's user, so new files keep its owner.
        run(&[
            "setpriv",
            "--reuid",
            &self.cfg.secops.server_user,
            "--regid",
            &self.cfg.secops.server_user,
            "--init-groups",
            &b,
            "--config",
            &c,
            "migrate",
        ])
        .map(|_| ())
    }
    fn health(&self) -> Result<(), String> {
        let p = SystemProbes {
            cfg: self.cfg.clone(),
        };
        let mut last = String::new();
        for _ in 0..24 {
            match p.server_health() {
                Ok(h) if h.status == "ok" && h.db && h.store => return Ok(()),
                Ok(h) => last = format!("{h:?}"),
                Err(e) => last = e,
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        Err(format!("not healthy within 120 s: {last}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: &str = "title Arch Linux (hardened)\nlinux /vmlinuz-linux-hardened\ninitrd /initramfs-linux-hardened.img\noptions root=UUID=x rw quiet\n";

    #[test]
    fn the_fallback_entry_boots_the_kept_kernel_and_sorts_second() {
        let f = fallback_entry(
            MAIN,
            "vmlinuz-linux-hardened",
            "initramfs-linux-hardened.img",
        );
        assert!(f.contains("linux /airgap-fallback/vmlinuz-linux-hardened\n"));
        assert!(f.contains("initrd /airgap-fallback/initramfs-linux-hardened.img\n"));
        assert!(f.contains("options root=UUID=x rw quiet\n"));
        assert!(f.ends_with("sort-key arch\nversion 1\n"));
        let p = panic_reboots(MAIN).unwrap();
        assert!(
            p.lines()
                .any(|l| l.starts_with("options ") && l.ends_with(" panic=10"))
        );
        assert_eq!(panic_reboots(&p), None, "already set");
        assert_eq!(
            panic_reboots("options root=x panic=30\n"),
            None,
            "an explicit panic= is kept"
        );
        let m = sorted_main_entry(MAIN).unwrap();
        assert!(m.ends_with("sort-key arch\nversion 2\n"));
        assert_eq!(sorted_main_entry(&m), None, "already sorted");
    }

    #[test]
    fn the_loader_default_becomes_a_glob_once() {
        let t = loader_default_glob(
            "default arch-hardened.conf\ntimeout 0\neditor no\n",
            "arch-hardened",
        )
        .unwrap();
        assert_eq!(t, "default arch-hardened*\ntimeout 0\neditor no\n");
        assert_eq!(loader_default_glob(&t, "arch-hardened"), None);
        assert_eq!(
            loader_default_glob("timeout 0\n", "arch-hardened").unwrap(),
            "default arch-hardened*\ntimeout 0\n"
        );
    }
}
