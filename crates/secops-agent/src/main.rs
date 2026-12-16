#[cfg(not(windows))]
use std::path::PathBuf;

#[cfg(not(windows))]
use clap::{Parser, Subcommand};

#[cfg(not(windows))]
#[derive(Parser)]
#[command(
    name = "airgap-agent",
    version,
    about = "The airgap-secops endpoint agent"
)]
struct Cli {
    /// The agent's configuration file.
    #[arg(long, default_value = secops_agent::config::DEFAULT_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[cfg(not(windows))]
#[derive(Subcommand)]
enum Cmd {
    /// Run the agent (the default).
    Run,
    /// Check the configuration and print what the agent would use.
    Check,
    /// The decoy listener process the agent starts itself; not for people.
    #[command(name = "deception-child", hide = true)]
    DeceptionChild,
}

/// The network sensor slot: secops-ndr's capture, flow engine and pcap ring.
/// It starts only when agent.toml has `[sensor] enabled = true`, and serves
/// `pcap` commands from its ring.
#[cfg(not(windows))]
fn builtin_sensor() -> Option<Box<dyn secops_agent::sensor::Sensor>> {
    Some(Box::new(secops_agent::ndr_sensor::NdrSensor::new()))
}

#[cfg(not(windows))]
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if matches!(cli.cmd, Some(Cmd::DeceptionChild)) {
        // Before anything else: the child reads its settings from stdin,
        // not the agent's configuration file, and logs nothing.
        return secops_agent::deceive::child::main();
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .without_time()
        .init();
    let cfg = secops_agent::config::AgentConfig::load(&cli.config)?;
    if let Some(s) = builtin_sensor() {
        secops_agent::sensor::install(s);
    }
    match cli.cmd.unwrap_or(Cmd::Run) {
        Cmd::Check => {
            let (host, port) = cfg.server_host_port();
            println!("server {host} port {port}");
            println!("state {}", cfg.state_dir.display());
            println!("enrolled {}", cfg.state_dir.join("identity.json").exists());
            println!(
                "sensor {}",
                match (cfg.sensor.enabled, secops_agent::sensor::installed()) {
                    (false, _) => "off".to_owned(),
                    (true, Some(s)) => format!("on ({})", s.name()),
                    (true, None) => "enabled but not built in".to_owned(),
                }
            );
            Ok(())
        }
        Cmd::DeceptionChild => unreachable!("handled above"),
        Cmd::Run => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(8)
                .enable_all()
                .build()?;
            rt.block_on(secops_agent::agent::run(cfg))
        }
    }
}

/// The Windows agent: a service with its own subcommands (`secops_agent::win::cli`).
#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    secops_agent::win::cli::main()
}
