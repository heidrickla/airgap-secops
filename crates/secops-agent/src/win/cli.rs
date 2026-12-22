//! `airgap-agent.exe`'s command line.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use secops_enroll::JoinArgs;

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
    /// Install this computer's agent, or update it: enroll with the server, start the service
    /// and wait until the server has heard from it (run as administrator).
    Install(JoinArgs),
    /// Stop and remove the agent, and take back what it put on this computer.
    Uninstall {
        /// Also delete its settings, identity and data, quarantined files included.
        #[arg(long)]
        purge: bool,
        /// Make the changes without asking.
        #[arg(short, long)]
        yes: bool,
    },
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
            println!("configuration {} is valid", cli.config.display());
            for c in &s.channels {
                println!("collect  {}", c.name);
            }
            for (n, why) in &s.skipped {
                println!("skip     {n}: {why}");
            }
            for (n, why) in &s.missing {
                println!("MISSING  {n}: {why}");
            }
            cfg.reach()
        }
        Cmd::Install(args) => super::install::install(&args),
        Cmd::Uninstall { purge, yes } => super::install::uninstall(purge, yes),
    }
}
