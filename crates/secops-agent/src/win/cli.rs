//! `airgap-agent.exe`'s command line.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};

use crate::config::{AgentConfig, DEFAULT_PATH};

#[derive(Parser)]
#[command(
    name = "airgap-agent",
    version,
    about = "The airgap-secops endpoint agent for Windows"
)]
struct Cli {
    /// The agent configuration.
    #[arg(long, default_value = DEFAULT_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run in this console until Ctrl+C.
    Run,
    /// Run as the Windows service; the Service Control Manager starts this.
    Service,
    /// Check the configuration and print the channels this host would collect.
    Check,
    /// Install and start the service from this executable (run as Administrator).
    /// With --server-url it first writes a configuration for a new host and
    /// takes the enrollment token from the AIRGAP_ENROLL_TOKEN variable.
    Install {
        /// The SOC server, `https://host:port`, for a host with no configuration yet.
        #[arg(long)]
        server_url: Option<String>,
        /// The PEM certificate the server's must chain to; copied beside the config.
        #[arg(long, requires = "server_url")]
        ca_file: Option<PathBuf>,
    },
    /// Stop and remove the service, and lift any isolation it left in place.
    Uninstall,
}

fn logging(to_file: Option<PathBuf>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    match to_file.and_then(|p| {
        // Kept small: the log is started afresh once it passes 16 MiB.
        if std::fs::metadata(&p).is_ok_and(|m| m.len() > 16 << 20) {
            let _ = std::fs::rename(&p, p.with_extension("log.old"));
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .ok()
    }) {
        Some(f) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(f))
            .init(),
        None => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
}

pub fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Service => {
            let cfg = AgentConfig::load(&cli.config)?;
            std::fs::create_dir_all(&cfg.state_dir)?;
            logging(Some(cfg.state_dir.join("agent.log")));
            super::sys::service::run_dispatcher(Box::new(move |stop| {
                super::run::run(cfg.clone(), stop)
            }))
        }
        Cmd::Run => {
            logging(None);
            let cfg = AgentConfig::load(&cli.config)?;
            super::run::run(cfg, Arc::new(tokio::sync::Notify::new()))
        }
        Cmd::Check => {
            let cfg = AgentConfig::load(&cli.config)?;
            let s = super::channels::select(
                &cfg.windows,
                &secops_core::agent::WindowsPolicy::default(),
                &super::sys::evt::EvtCatalog,
            );
            println!(
                "configuration {} is valid; server {}",
                cli.config.display(),
                cfg.server_url
            );
            for c in &s.channels {
                println!("collect  {}", c.name);
            }
            for (n, why) in &s.skipped {
                println!("skip     {n}: {why}");
            }
            for (n, why) in &s.missing {
                println!("MISSING  {n}: {why}");
            }
            Ok(())
        }
        Cmd::Install {
            server_url,
            ca_file,
        } => {
            let root = super::config::program_data();
            std::fs::create_dir_all(&root)?;
            // The folder is restricted before a token or key is written into it.
            super::sys::acl::restrict(&root).context("restricting the agent folder")?;
            if let Some(url) = server_url {
                first_install(&root, &cli.config, &url, ca_file.as_deref())?;
            }
            let cfg = AgentConfig::load(&cli.config)?;
            std::fs::create_dir_all(&cfg.state_dir)?;
            let exe = std::env::current_exe()?;
            super::sys::service::install(&exe, &cli.config)?;
            println!("service {} installed and started", super::SERVICE_NAME);
            Ok(())
        }
        Cmd::Uninstall => {
            let removed = super::sys::service::uninstall()?;
            // An uninstalled agent must not leave the host cut off.
            super::respond::isolate::remove_rules(&super::runner::SystemRunner);
            if let Ok(cfg) = AgentConfig::load(&cli.config) {
                let _ = std::fs::remove_file(cfg.state_dir.join("isolation.json"));
            }
            println!(
                "{}",
                if removed {
                    "service removed"
                } else {
                    "the service was not installed"
                }
            );
            Ok(())
        }
    }
}

/// Writes the configuration, CA and token of a host enrolled for the first
/// time. An existing configuration is left alone: install again without
/// --server-url to keep it, or remove it first.
fn first_install(
    root: &std::path::Path,
    config: &std::path::Path,
    url: &str,
    ca: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    use anyhow::bail;
    if config.exists() {
        bail!(
            "{} exists; run install without --server-url to use it, or remove it first",
            config.display()
        );
    }
    let token = std::env::var(super::config::TOKEN_ENV).unwrap_or_default();
    let token = token.trim();
    if token.is_empty() {
        bail!(
            "set {} to the enrollment token from the Endpoints page",
            super::config::TOKEN_ENV
        );
    }
    let text = super::config::first_config(url, ca.is_some(), root)?;
    if let Some(ca) = ca {
        let pem = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        if !pem.windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") {
            bail!("{} is not a PEM certificate", ca.display());
        }
        std::fs::write(root.join("ca.pem"), pem)?;
    }
    std::fs::write(root.join("enroll.token"), format!("{token}\n"))?;
    std::fs::write(config, text)?;
    println!(
        "configuration written to {} (token {} characters)",
        config.display(),
        token.len()
    );
    Ok(())
}
