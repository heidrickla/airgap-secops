//! The helper's configuration, `/etc/airgap-update/config.toml` (sample in
//! deploy/update/config.toml). Root-owned; secrets (the appliance token, a Graylog read token)
//! live in their own files.

use crate::health::Role;
use crate::window::Window;
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperConfig {
    /// This box's name on the Updates page; the host name when empty.
    #[serde(default)]
    pub name: String,
    pub role: Role,
    #[serde(default = "default_state")]
    pub state_dir: PathBuf,
    pub server: Server,
    pub release: Release,
    #[serde(default)]
    pub os: Os,
    #[serde(default)]
    pub window: WindowCfg,
    #[serde(default)]
    pub boot: BootCfg,
    #[serde(default)]
    pub sensor: Sensor,
    #[serde(default)]
    pub secops: Secops,
    #[serde(default)]
    pub graylog: Graylog,
}

fn default_state() -> PathBuf {
    "/var/lib/airgap-update".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// The secops server, `https://...`.
    pub url: String,
    pub ca_file: Option<PathBuf>,
    /// The appliance token (`updates.appliance_token_file` on the server).
    pub token_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// The pinned release public key. There is no switch to skip verification.
    pub public_key_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Os {
    /// OS patching on this box. The archive and news fetches are the only outside calls the
    /// helper makes, so they are off until this is set.
    pub enabled: bool,
    /// The Arch Linux Archive, or a local copy of it.
    pub archive_url: String,
    /// The Arch news RSS, or a `file:` path to a copy dropped on the box.
    pub news_url: String,
    /// Look at yesterday's snapshot each run, for "updates available" and the vulnerability view.
    pub probe: bool,
    pub proxy: Option<String>,
    pub min_free_root_mb: u64,
    pub min_free_var_mb: u64,
    pub health_wait_secs: u64,
}

impl Default for Os {
    fn default() -> Self {
        Os {
            enabled: false,
            archive_url: crate::snapshot::DEFAULT_ARCHIVE.into(),
            news_url: crate::news::DEFAULT_FEED.into(),
            probe: true,
            proxy: None,
            min_free_root_mb: 2048,
            min_free_var_mb: 1024,
            health_wait_secs: 180,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WindowCfg {
    pub start: String,
    pub end: String,
    pub utc_offset_minutes: i16,
    /// Each box's start moves by a multiple of this, by its name.
    pub stagger_minutes: u16,
}

impl Default for WindowCfg {
    fn default() -> Self {
        WindowCfg {
            start: "03:00".into(),
            end: "05:00".into(),
            utc_offset_minutes: 0,
            stagger_minutes: 10,
        }
    }
}

impl WindowCfg {
    pub fn window(&self, name: &str) -> Result<Window, String> {
        let w = Window {
            start: crate::window::Hm::parse(&self.start)?,
            end: crate::window::Hm::parse(&self.end)?,
            utc_offset_minutes: self.utc_offset_minutes,
        };
        if w.start == w.end {
            return Err("the window's start and end are the same".into());
        }
        if !(-14 * 60..=14 * 60).contains(&self.utc_offset_minutes) {
            return Err("window.utc_offset_minutes is out of range".into());
        }
        Ok(w.staggered(name, self.stagger_minutes))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BootCfg {
    pub entries_dir: PathBuf,
    /// The main entry's id (its file name without `.conf` or a boot counter).
    pub entry: String,
    pub kernel: String,
    pub initramfs: String,
    pub tries: u32,
}

impl Default for BootCfg {
    fn default() -> Self {
        BootCfg {
            entries_dir: "/boot/loader/entries".into(),
            entry: "arch-hardened".into(),
            kernel: "vmlinuz-linux-hardened".into(),
            initramfs: "initramfs-linux-hardened.img".into(),
            tries: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sensor {
    pub binary: PathBuf,
    /// Written by airgap-sensor after each delivered batch (`soc.status_file`).
    pub status_file: PathBuf,
    pub health_minutes: u64,
}

impl Default for Sensor {
    fn default() -> Self {
        Sensor {
            binary: "/usr/local/bin/airgap-sensor".into(),
            status_file: "/srv/airgap-sensor/status.json".into(),
            health_minutes: 10,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Secops {
    pub config: PathBuf,
    pub health_url: String,
    /// Where the server writes requests (the path unit watches it) and reads results.
    pub requests_dir: PathBuf,
    pub status_dir: PathBuf,
    /// Verified bundles the server stored.
    pub bundles_dir: PathBuf,
    /// The server's user; only its request files are read.
    pub server_user: String,
    pub backups_dir: PathBuf,
    /// Optional argv run to seal the tamper-evident log before a self-update; without it the
    /// helper records its own checkpoint (sha256 of the binary and database).
    pub checkpoint_command: Vec<String>,
}

impl Default for Secops {
    fn default() -> Self {
        Secops {
            config: "/etc/airgap-secops/config.toml".into(),
            health_url: "https://127.0.0.1/api/updates/health".into(),
            requests_dir: "/srv/airgap-secops/updates/requests".into(),
            status_dir: "/srv/airgap-secops/updates/status".into(),
            bundles_dir: "/srv/airgap-secops/updates/bundles".into(),
            server_user: "airgap-secops".into(),
            backups_dir: "/srv/airgap-secops/backups".into(),
            checkpoint_command: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Graylog {
    pub url: String,
    pub ca_file: Option<PathBuf>,
    /// A read-only Graylog token, for the ingest check; skipped without one.
    pub token_file: Option<PathBuf>,
}

impl Default for Graylog {
    fn default() -> Self {
        Graylog {
            url: "https://127.0.0.1".into(),
            ca_file: None,
            token_file: None,
        }
    }
}

impl HelperConfig {
    pub fn parse(text: &str) -> anyhow::Result<HelperConfig> {
        let c: HelperConfig = toml::from_str(text)?;
        anyhow::ensure!(
            c.server.url.starts_with("https://"),
            "server.url must be https"
        );
        anyhow::ensure!(
            c.name.is_empty() || crate::protocol::is_name(&c.name),
            "name must be letters, digits, '.', '_' or '-'"
        );
        c.window
            .window(if c.name.is_empty() { "x" } else { &c.name })
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!((1..=5).contains(&c.boot.tries), "boot.tries must be 1 to 5");
        anyhow::ensure!(
            crate::protocol::is_name(&c.boot.entry),
            "boot.entry must be a plain entry id"
        );
        for u in [&c.os.archive_url, &c.os.news_url] {
            anyhow::ensure!(
                u.starts_with("https://") || u.starts_with("http://") || u.starts_with("file:"),
                "{u} must be an http(s) URL or a file: path"
            );
        }
        Ok(c)
    }

    pub fn load(path: &std::path::Path) -> anyhow::Result<HelperConfig> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        HelperConfig::parse(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deploy_sample_parses_and_has_os_patching_off_by_default() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/update/config.toml");
        let c = HelperConfig::load(&p).unwrap();
        assert_eq!(c.role, Role::Sensor);
        assert!(!c.os.enabled, "outside fetches are opt-in");
        let w = c.window.window("sensor1").unwrap();
        assert_eq!(w.end.to_string(), "05:00");
        assert!(
            (180..=240).contains(&w.start.0),
            "staggered inside the first hour"
        );
        assert_eq!(c.boot.tries, 2);
    }

    #[test]
    fn there_is_no_switch_to_skip_signature_checks() {
        let base = r#"
            role = "sensor"
            [server]
            url = "https://soc"
            token_file = "/etc/t"
            [release]
            public_key_file = "/etc/k"
        "#;
        assert!(HelperConfig::parse(base).is_ok());
        let off = base.replace(
            "public_key_file = \"/etc/k\"",
            "public_key_file = \"/etc/k\"\nverify = false",
        );
        assert!(HelperConfig::parse(&off).is_err());
        assert!(HelperConfig::parse(&base.replace("https://soc", "http://soc")).is_err());
    }
}
