//! `airgap-agent.exe install` and `uninstall`: the same steps as on Linux, with files put
//! aside and put back here because guided-setup is for systemd hosts.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use secops_enroll::identity::{IDENTITY, last_contact, saved_policy};
use secops_enroll::join::Earlier;
use secops_enroll::{Identity, JoinArgs};
use windows::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows::core::PCWSTR;

use super::config::program_data;
use super::respond::isolate;
use super::runner::SystemRunner;
use super::sys::{acl, service, wide};
use crate::config::AgentConfig;

/// How long the started service has to reach the server.
const CONTACT: Duration = Duration::from_secs(60);
const NEW: &str = "# Written by airgap-agent install. deploy/agent-windows/agent.toml in the source describes every setting.\r\n";

fn program_folder() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into());
    PathBuf::from(base).join("airgap-agent")
}

fn confirm(yes: bool) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    ensure!(
        std::io::stdin().is_terminal(),
        "this asks a question; run it in a PowerShell window, or add --yes"
    );
    loop {
        print!("Make these changes? [no]: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        match line.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "" | "n" | "no" => {
                println!("Nothing was changed.");
                return Ok(false);
            }
            _ => println!("Enter yes or no."),
        }
    }
}

/// Files replaced by an install, the old ones kept beside them until it has succeeded.
#[derive(Default)]
struct Replaced(Vec<PathBuf>);

impl Replaced {
    fn aside(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(".before");
        name.into()
    }

    fn take(&mut self, path: &Path) -> anyhow::Result<()> {
        let aside = Self::aside(path);
        let _ = std::fs::remove_file(&aside);
        if path.exists() {
            std::fs::rename(path, &aside)
                .with_context(|| format!("replacing {}", path.display()))?;
        }
        self.0.push(path.to_owned());
        Ok(())
    }

    fn write(&mut self, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        if std::fs::read(path).is_ok_and(|b| b == bytes) {
            return Ok(());
        }
        self.take(path)?;
        std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
    }

    fn keep(self) {
        for p in self.0 {
            let _ = std::fs::remove_file(Self::aside(&p));
        }
    }

    fn put_back(self) {
        for p in self.0.iter().rev() {
            let _ = std::fs::remove_file(p);
            let _ = std::fs::rename(Self::aside(p), p);
        }
    }
}

pub fn install(args: &JoinArgs) -> anyhow::Result<()> {
    let upgrade = service::installed()?;
    let data = program_data();
    let config = data.join("agent.toml");
    let was = match std::fs::read_to_string(&config) {
        Ok(text) => {
            let cfg = AgentConfig::load(&config)?;
            Some((text, cfg))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", config.display())),
    };
    let earlier = was.as_ref().map(|(_, c)| Earlier {
        url: c.server_url.clone(),
        ca_file: c.ca_file.clone(),
    });
    let state = was
        .as_ref()
        .map_or_else(|| data.join("state"), |(_, c)| c.state_dir.clone());

    let rt = secops_enroll::runtime()?;
    let joined = rt.block_on(args.join(earlier.as_ref(), &state))?;
    let url = &joined.transport.server.url;
    println!("The server at {url} answers.");

    let ca = data.join("ca.pem");
    let text = AgentConfig::with_server(
        was.as_ref().map_or(NEW, |(t, _)| t),
        url,
        joined.ca.is_some().then_some(ca.as_path()),
    )?;
    let host = AgentConfig::parse(&text)?.host();
    let exe = program_folder().join("airgap-agent.exe");
    println!("\nSetup will:");
    if !joined.known {
        println!(
            "  enroll {} with {url}, using the enrollment token",
            host.hostname
        );
    }
    println!("  write the program {}", exe.display());
    println!(
        "  write its settings to {}, which only administrators can open",
        data.display()
    );
    println!(
        "  {} the Windows service airgap-agent, which starts with this computer",
        if upgrade { "restart" } else { "add" }
    );
    if !confirm(args.yes)? {
        return Ok(());
    }

    let new_folders: Vec<PathBuf> = [program_folder(), data.clone()]
        .into_iter()
        .filter(|f| !f.exists())
        .collect();
    let mut files = Replaced::default();
    let done = (|| {
        // Restricted before anything is written into it.
        std::fs::create_dir_all(&data)?;
        acl::restrict(&data).context("restricting the agent's folder to administrators")?;
        std::fs::create_dir_all(&state)?;
        std::fs::create_dir_all(program_folder())?;
        if !joined.known {
            let r = rt.block_on(args.enroll(&joined, &host))?;
            files.write(&state.join(IDENTITY), Identity::from(&r).text()?.as_bytes())?;
        }
        service::stop()?;
        let this = std::env::current_exe()?;
        if this != exe {
            files.write(&exe, &std::fs::read(&this)?)?;
        }
        if let Some(pem) = &joined.ca {
            files.write(&ca, pem.as_bytes())?;
        }
        files.write(&config, text.as_bytes())?;
        service::install(&exe, &config)?;
        service::start()?;
        wait_for_contact(&state)
    })();
    match done {
        Ok(()) => files.keep(),
        Err(e) => {
            println!("That did not work; putting everything back.");
            let _ = service::stop();
            files.put_back();
            for f in new_folders {
                let _ = std::fs::remove_dir_all(f);
            }
            let back = if upgrade {
                service::start()
            } else {
                service::delete()
            };
            match back {
                Ok(()) => bail!("{e:#}\nEverything this run changed was put back."),
                Err(more) => bail!("{e:#}\nPutting the service back failed too: {more:#}"),
            }
        }
    }
    println!(
        "\nairgap-agent runs and reports to {url}. Look for this computer under Endpoints in the console.\nTo remove it: & \"{}\" uninstall",
        exe.display()
    );
    Ok(())
}

/// Until the server has taken a heartbeat from the service as it runs now.
fn wait_for_contact(state: &Path) -> anyhow::Result<()> {
    let until = Instant::now() + CONTACT;
    while Instant::now() < until {
        let running = service::process()?;
        if running.is_some() && last_contact(state).map(|(pid, _)| pid) == running {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let log = std::fs::read_to_string(state.join("agent.log")).unwrap_or_default();
    let lines: Vec<&str> = log.lines().filter(|l| !l.contains(" INFO ")).collect();
    bail!(
        "the service started, but the server did not hear from it within {} seconds. Its log says:\n{}",
        CONTACT.as_secs(),
        lines[lines.len().saturating_sub(5)..].join("\n")
    )
}

pub fn uninstall(purge: bool, yes: bool) -> anyhow::Result<()> {
    let installed = service::installed()?;
    let (programs, data) = (program_folder(), program_data());
    if !installed && !programs.exists() && !(purge && data.exists()) {
        println!("airgap-agent is not installed on this computer.");
        return Ok(());
    }
    let state = AgentConfig::load(&data.join("agent.toml"))
        .map_or_else(|_| data.join("state"), |c| c.state_dir);
    println!("Setup will:\n  stop and remove the Windows service airgap-agent");
    println!("  lift any network isolation the agent set, and remove the decoy files it made");
    println!("  remove {}", programs.display());
    if purge {
        println!("  remove {}", data.display());
    }
    if !confirm(yes)? {
        return Ok(());
    }
    service::stop()?;
    isolate::remove_rules(&SystemRunner);
    let _ = std::fs::remove_file(state.join("isolation.json"));
    if let Some((policy, _)) = saved_policy(&state) {
        crate::canary::take_back(&policy.windows.canary_paths);
    }
    service::delete()?;
    leave(&programs)?;
    remove(&programs)?;
    if purge {
        remove(&data)?;
    }
    println!("\nairgap-agent is removed; nothing of it runs.");
    if data.exists() {
        println!(
            "Kept: its settings, identity and data. To delete them for good: Remove-Item -Recurse -Force \"{}\"",
            data.display()
        );
    }
    println!("If this computer will not come back, revoke it under Endpoints in the console.");
    Ok(())
}

fn remove(folder: &Path) -> anyhow::Result<()> {
    match std::fs::remove_dir_all(folder) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", folder.display()))
        }
        _ => Ok(()),
    }
}

/// Windows does not delete a running program, so when this is the installed one it moves to
/// the temporary folder, which Windows empties of it at the next start.
fn leave(programs: &Path) -> anyhow::Result<()> {
    let this = std::env::current_exe()?;
    if !this.starts_with(programs) {
        return Ok(());
    }
    let temp = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let away = PathBuf::from(temp)
        .join("Temp")
        .join(format!("airgap-agent-removed-{}.exe", std::process::id()));
    std::fs::rename(&this, &away).context("moving this program out of its folder")?;
    let name = wide(&away.to_string_lossy());
    // SAFETY: the name outlives the call; no new name means delete.
    unsafe { MoveFileExW(PCWSTR(name.as_ptr()), None, MOVEFILE_DELAY_UNTIL_REBOOT) }
        .with_context(|| format!("setting {} to be deleted at the next start", away.display()))
}
