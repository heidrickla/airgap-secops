//! Fixed, root-owned installation paths. Only the service account opens the event database.
use super::{CONFIG, DIR, HOME, SERVICE, https::Pair};
use anyhow::{Context, Result, ensure};
use secops_integrity::{PublicKey, SigningKey, keys};
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run(name: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(name)
        .args(args)
        .output()
        .with_context(|| format!("Cannot run {name}. Check the package dependencies."))?;
    ensure!(
        output.status.success(),
        "{} {} failed. {}",
        name,
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub(super) fn prefix() -> Result<&'static str> {
    let prefix = match std::env::current_exe()?.to_str() {
        Some("/usr/bin/airgap-secops") => "/usr",
        Some("/usr/local/bin/airgap-secops") => "/usr/local",
        _ => anyhow::bail!("Install the Linux package or run deploy/secops/install.sh first."),
    };
    let exec = run(
        "systemctl",
        &["show", "-p", "ExecStart", "--value", SERVICE],
    )?;
    ensure!(
        exec.contains(&format!("path={prefix}/bin/airgap-secops ")),
        "The service uses a different binary. Keep a single installation and run the matching setup."
    );
    for asset in ["ui/login.html", "ui/index.html", "rules", "playbooks"] {
        let path = format!("{prefix}/share/airgap-secops/{asset}");
        ensure!(
            Path::new(&path).try_exists()?,
            "Reinstall the package. Missing {path}."
        );
    }
    Ok(prefix)
}

pub(super) fn active() -> Result<bool> {
    Ok(run(
        "systemctl",
        &["show", "-p", "ActiveState", "--value", SERVICE],
    )? == "active")
}

pub(super) fn enabled() -> Result<bool> {
    Ok(run(
        "systemctl",
        &["show", "-p", "UnitFileState", "--value", SERVICE],
    )? == "enabled")
}

pub(super) fn service(action: &str) -> Result<()> {
    run("systemctl", &[action, SERVICE])?;
    Ok(())
}

pub(super) fn user(args: &[&str], password: Option<&str>) -> Result<String> {
    let mut task = Command::new("runuser");
    task.current_dir(HOME)
        .args(["-u", SERVICE, "--"])
        .arg(std::env::current_exe()?)
        .args(["--config", CONFIG, "user"])
        .args(args);
    let mut child = task
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("Running the local account command")?;
    if let Some(pass) = password {
        child
            .stdin
            .take()
            .context("No password pipe")?
            .write_all(pass.as_bytes())?;
    }
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success(),
        "Could not {} as the service account. Check the settings and the data directory.",
        args[0]
    );
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn regular(path: &Path, owner: u32, directory: bool) -> Result<()> {
    let info = path.symlink_metadata()?;
    ensure!(
        info.uid() == owner
            && info.mode() & 0o022 == 0
            && (if directory {
                info.is_dir()
            } else {
                info.is_file()
            }),
        "Check ownership and permissions at {}. Setup will not replace this path.",
        path.display()
    );
    Ok(())
}

pub(super) fn check_settings() -> Result<()> {
    regular(Path::new(DIR), 0, true)?;
    regular(Path::new(CONFIG), 0, false)
}

fn account() -> Result<(u32, u32)> {
    let uid = run("id", &["-u", SERVICE])?.parse::<u32>()?;
    let gid = run("id", &["-g", SERVICE])?.parse::<u32>()?;
    ensure!(
        uid != 0 && gid != 0 && run("id", &["-gn", SERVICE])? == SERVICE,
        "Use the dedicated airgap-secops service user and group."
    );
    Ok((uid, gid))
}

pub(super) fn check_installation() -> Result<()> {
    account()?;
    // systemd needs this file on the next start, even if the current service is up.
    let key = Path::new(DIR).join("integrity.key");
    regular(&key, 0, false).context("Restore the original integrity key before continuing.")?;
    ensure!(
        key.metadata()?.mode() & 0o077 == 0,
        "The integrity key must be private to root."
    );
    Ok(())
}

fn only_example(dir: &Path) -> Result<bool> {
    for entry in dir.read_dir()? {
        let entry = entry?;
        if entry.file_name() != "config.toml"
            || !entry.file_type()?.is_file()
            || fs::read_to_string(entry.path())?.trim() != super::SAMPLE.trim()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn prepare() -> Result<()> {
    if !Command::new("id")
        .args(["-u", SERVICE])
        .output()?
        .status
        .success()
    {
        let shell = if Path::new("/usr/sbin/nologin").is_file() {
            "/usr/sbin/nologin"
        } else {
            "/usr/bin/nologin"
        };
        run(
            "useradd",
            &[
                "--system",
                "--user-group",
                "--home-dir",
                HOME,
                "--no-create-home",
                "--shell",
                shell,
                SERVICE,
            ],
        )?;
    }
    let (uid, gid) = account()?;
    for (dir, owner) in [(DIR, 0), (HOME, uid)] {
        if !Path::new(dir).try_exists()? {
            run(
                "install",
                &[
                    "-d",
                    "-m",
                    "0750",
                    "-o",
                    if owner == 0 { "root" } else { SERVICE },
                    "-g",
                    SERVICE,
                    dir,
                ],
            )?;
        }
        regular(Path::new(dir), owner, true)?;
    }
    // Someone following the old guide may have created this directory as root.
    // Only adopt an unused settings directory. Never grant access to custom files.
    let dir = Path::new(DIR);
    if dir.metadata()?.gid() != gid || dir.metadata()?.mode() & 0o050 != 0o050 {
        ensure!(
            only_example(dir)?,
            "The existing configuration directory contains custom files. Check the service group's access."
        );
        chown(dir, None, Some(gid))?;
        fs::set_permissions(dir, Permissions::from_mode(0o750))?;
    }
    run(
        "runuser",
        &[
            "-u",
            SERVICE,
            "--",
            "mkdir",
            "-p",
            "-m",
            "0750",
            "/srv/airgap-secops/data",
            "/srv/airgap-secops/intel/inbox",
            "/srv/airgap-secops/sigma/inbox",
        ],
    )?;
    let private = Path::new("/etc/airgap-secops/integrity.key");
    let public = Path::new("/etc/airgap-secops/integrity.pub");
    if public.try_exists()? {
        regular(public, 0, false)?;
    }
    if private.try_exists()? {
        regular(private, 0, false)?;
        ensure!(
            private.metadata()?.mode() & 0o077 == 0,
            "The integrity key must be private to root."
        );
        let key = SigningKey::load(private)?;
        if public.try_exists()? {
            ensure!(
                &PublicKey::load(public)? == key.public(),
                "The saved integrity keys do not match. Restore the matching keys."
            );
        } else {
            keys::write_public(public, key.public())?;
        }
    } else {
        ensure!(
            !public.try_exists()? && !public.is_symlink() && !private.is_symlink(),
            "The original integrity key is missing. Restore it before continuing."
        );
        keys::generate_files(private, public)?;
    }
    Ok(())
}

// Persist complete files from the same filesystem. The configuration references a
// unique pair, so a power loss never pairs an old certificate with a new key.
fn write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().context("Missing parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    chown(tmp.path(), Some(0), Some(account()?.1))?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(0o640))?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn store_pair(pair: &Pair) -> Result<PathBuf> {
    let dir = tempfile::Builder::new().prefix("https-").tempdir_in(DIR)?;
    chown(dir.path(), Some(0), Some(account()?.1))?;
    fs::set_permissions(dir.path(), Permissions::from_mode(0o750))?;
    write(&dir.path().join("key.pem"), pair.key.as_bytes(), false)?;
    write(&dir.path().join("cert.pem"), pair.pem.as_bytes(), false)?;
    Ok(dir.keep())
}

pub(super) fn save(config: &str, before: Option<&str>) -> Result<()> {
    if let Some(old) = before {
        let backup = Path::new(DIR).join(format!("config.before-{}.toml", uuid::Uuid::now_v7()));
        write(&backup, old.as_bytes(), false)?;
        println!("Previous settings saved in {}", backup.display());
        ensure!(
            fs::read_to_string(CONFIG)? == old,
            "The settings changed during setup. Run setup again."
        );
    }
    write(Path::new(CONFIG), config.as_bytes(), before.is_some())
}

pub(super) fn rollback(old: &str, new: &str, was_active: bool, was_enabled: bool) -> Result<()> {
    ensure!(
        fs::read_to_string(CONFIG)? == new,
        "Settings changed outside setup. The newer file was left in place."
    );
    write(Path::new(CONFIG), old.as_bytes(), true)?;
    if !was_enabled && enabled()? {
        service("disable")?;
    }
    if was_active {
        service("restart")?;
        ensure!(active()?, "The old service did not restart.");
    } else {
        service("stop")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_empty_directory_or_the_original_example_can_be_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert!(only_example(path).unwrap());
        let cfg = path.join("config.toml");
        fs::write(&cfg, "# customized settings").unwrap();
        assert!(!only_example(path).unwrap());
        fs::write(&cfg, super::super::SAMPLE).unwrap();
        assert!(only_example(path).unwrap());
        fs::write(path.join("other"), "").unwrap();
        assert!(!only_example(path).unwrap());
    }
}
