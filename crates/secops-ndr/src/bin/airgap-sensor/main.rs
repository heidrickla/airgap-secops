//! airgap-sensor: a passive network sensor. Captures on an interface (or
//! reads a pcap), turns packets into `ndr.*` events and posts them in
//! batches to the SOC's `POST /api/ingest` with the ingest bearer token,
//! holding them in memory for a while when the SOC is unreachable.
//!
//! `airgap-sensor setup` asks for the interface, enrolls this computer and
//! starts the service; an enrolled sensor reports over the agent protocol.
//! `airgap-sensor run -c /etc/airgap-sensor/config.toml` captures;
//! `airgap-sensor extract -c ... --id <community_id> --out flow.pcap` pulls
//! one flow from the pcap ring; `airgap-sensor read <file>` prints a pcap's
//! events as JSON lines without a SOC.

mod setup;
mod soc;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use secops_core::Event;
use secops_ndr::sensor::{self, SensorConfig};
use serde::Deserialize;
use soc::Poster;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

#[derive(Parser)]
#[command(
    name = "airgap-sensor",
    version,
    about = "Passive network sensor for airgap-secops"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set this computer up as a network sensor, or change its answers: choose the interface,
    /// enroll with the server, start the service and wait until the server has heard from it.
    Setup(setup::Args),
    /// Stop and remove the sensor.
    Uninstall {
        /// Also delete its settings, identity, captured packets and account.
        #[arg(long)]
        purge: bool,
        /// Make the changes without asking.
        #[arg(short, long)]
        yes: bool,
    },
    /// Capture and post events to the SOC.
    Run {
        #[arg(short, long, default_value = "/etc/airgap-sensor/config.toml")]
        config: PathBuf,
    },
    /// Write one flow's packets from the pcap ring as a classic pcap.
    Extract {
        #[arg(short, long, default_value = "/etc/airgap-sensor/config.toml")]
        config: PathBuf,
        /// The flow's Community ID, e.g. 1:wCb3OG7yAFWelaUydu0D+125CLM=
        #[arg(long)]
        id: String,
        /// Start of the range (RFC 3339); default 24 hours ago.
        #[arg(long)]
        from: Option<String>,
        /// End of the range (RFC 3339); default now.
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the events of a pcap or pcapng file as JSON lines.
    Read { file: PathBuf },
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    sensor: SensorConfig,
    soc: SocConfig,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SocConfig {
    /// Base URL of the SOC, e.g. https://soc.example:8443
    url: String,
    /// PEM bundle that signs the SOC's certificate; public roots when unset.
    ca_file: Option<PathBuf>,
    /// The folder of the identity `airgap-sensor setup` enrolled. With it the sensor reports
    /// as an agent does and is listed under Endpoints; `token_file` is not used.
    state_dir: Option<PathBuf>,
    /// File holding the ingest bearer token (`ingest.http_token_file` on the SOC).
    token_file: PathBuf,
    /// Events per request (the SOC accepts at most 10000).
    batch_events: usize,
    /// Longest wait before a partial batch is sent.
    batch_secs: u64,
    /// Events held while the SOC is unreachable; the oldest go first.
    buffer_events: usize,
    /// Written after every accepted batch (`{"last_sent": <RFC 3339>, "sent": N}`); the
    /// update helper's post-flight reads it to see the sensor is still sending.
    status_file: Option<PathBuf>,
}

impl Default for SocConfig {
    fn default() -> Self {
        SocConfig {
            url: String::new(),
            ca_file: None,
            state_dir: None,
            token_file: PathBuf::from("/etc/airgap-sensor/ingest.token"),
            batch_events: 500,
            batch_secs: 2,
            buffer_events: 200_000,
            status_file: None,
        }
    }
}

fn load(path: &Path) -> anyhow::Result<FileConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn parse_time(s: Option<&str>, default: OffsetDateTime) -> anyhow::Result<OffsetDateTime> {
    match s {
        None => Ok(default),
        Some(t) => OffsetDateTime::parse(t, &Rfc3339)
            .with_context(|| format!("{t} is not an RFC 3339 time")),
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().cmd {
        Cmd::Setup(args) => setup::setup(&args),
        Cmd::Uninstall { purge, yes } => setup::uninstall(purge, yes),
        Cmd::Run { config } => run(load(&config)?),
        Cmd::Extract {
            config,
            id,
            from,
            to,
            out,
        } => {
            let cfg = load(&config)?;
            let Some(dir) = cfg.sensor.ring_dir else {
                bail!("sensor.ring_dir is not set, so there is no pcap ring");
            };
            let now = OffsetDateTime::now_utc();
            let from = parse_time(from.as_deref(), now - time::Duration::days(1))?;
            let to = parse_time(to.as_deref(), now)?;
            let mut f = std::io::BufWriter::new(
                std::fs::File::create(&out)
                    .with_context(|| format!("creating {}", out.display()))?,
            );
            let st = secops_ndr::pcap::extract(&dir, &id, from, to, &mut f)?;
            std::io::Write::flush(&mut f)?;
            eprintln!(
                "{} packets from {} segments written to {}",
                st.packets,
                st.segments_scanned,
                out.display()
            );
            Ok(())
        }
        Cmd::Read { file } => {
            let f = std::fs::File::open(&file)
                .with_context(|| format!("opening {}", file.display()))?;
            let (events, st) = sensor::analyze_pcap(
                std::io::BufReader::new(f),
                "pcap",
                Default::default(),
                usize::MAX,
            )?;
            let mut out = std::io::BufWriter::new(std::io::stdout().lock());
            for e in &events {
                serde_json::to_writer(&mut out, e)?;
                std::io::Write::write_all(&mut out, b"\n")?;
            }
            std::io::Write::flush(&mut out)?;
            eprintln!(
                "{} packets, {} flows, {} events, {} undecoded",
                st.packets, st.flows, st.events, st.skipped
            );
            Ok(())
        }
    }
}

fn run(cfg: FileConfig) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let ring = cfg.sensor.ring_dir.clone();
        let mut poster = Poster::new(cfg.soc, ring).await?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(65_536);
        let stop = Arc::new(AtomicBool::new(false));
        // What the edge filter left out reaches the SOC as an ndr.sensor
        // event every five minutes, so the Noise page can count it.
        let counters = Arc::new(secops_ndr::edge::EdgeCounters::default());
        let filtering = !cfg.sensor.filter.is_empty();
        let host = cfg.sensor.host();
        let handle = sensor::run_counted(cfg.sensor, tx, stop.clone(), counters.clone())?;
        tracing::info!(url = %poster.cfg.url, "sensor running");
        let mut filter_report = tokio::time::interval(Duration::from_secs(300));
        filter_report.tick().await;
        let mut tick = tokio::time::interval(Duration::from_secs(poster.cfg.batch_secs.max(1)));
        let mut backoff = Duration::ZERO;
        let mut retry_at = tokio::time::Instant::now();
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                e = rx.recv() => match e {
                    Some(e) => {
                        poster.push(e);
                        if poster.buffer.len() < poster.cfg.batch_events || tokio::time::Instant::now() < retry_at {
                            continue;
                        }
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    if tokio::time::Instant::now() < retry_at {
                        continue;
                    }
                }
                _ = filter_report.tick(), if filtering => {
                    poster.push(secops_ndr::edge::stats_event(&host, &counters));
                    continue;
                }
                _ = tokio::signal::ctrl_c() => { stop.store(true, Ordering::Relaxed); continue; }
                _ = term.recv() => { stop.store(true, Ordering::Relaxed); continue; }
            }
            // Send while full batches wait, then go back to receiving.
            loop {
                match poster.post_one().await {
                    Ok(true) => {
                        backoff = Duration::ZERO;
                        if poster.buffer.len() < poster.cfg.batch_events {
                            break;
                        }
                    }
                    Ok(false) => break,
                    Err(e) => {
                        backoff = (backoff * 2).clamp(Duration::from_secs(1), Duration::from_secs(60));
                        retry_at = tokio::time::Instant::now() + backoff;
                        tracing::warn!(error = %e, buffered = poster.buffer.len(), retry_in = ?backoff, "post failed");
                        break;
                    }
                }
            }
        }
        // The capture thread has ended and closed the channel.
        let stats = tokio::task::spawn_blocking(move || handle.join())
            .await?
            .map_err(|_| anyhow::anyhow!("the capture thread panicked"))??;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !poster.buffer.is_empty() && tokio::time::Instant::now() < deadline {
            if poster.post_one().await.is_err() {
                break;
            }
        }
        tracing::info!(
            packets = stats.packets,
            events = stats.events,
            sent = poster.sent(),
            unsent = poster.buffer.len(),
            dropped = poster.dropped() + stats.events_dropped,
            kernel_drops = stats.kernel.drops,
            mode = %stats.capture_mode,
            filtered_packets = stats.filtered_packets,
            filtered_events = stats.filtered_events.values().sum::<u64>(),
            "sensor stopped"
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_config_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/sensor/config.toml");
        let cfg = load(&path).unwrap();
        assert!(cfg.sensor.interface.is_some());
        assert!(cfg.soc.url.starts_with("https://"));
        // Inside ReadWritePaths, where the update helper looks for it.
        assert_eq!(
            cfg.soc.status_file.as_deref(),
            Some(Path::new("/srv/airgap-sensor/status.json"))
        );
        cfg.sensor.validate().unwrap();
    }

    /// Under ProtectSystem=strict the sensor writes only its ring, so the
    /// shipped unit must open exactly that tree and grant only the capture
    /// capabilities.
    #[test]
    fn the_unit_lets_the_sample_config_write_its_ring() {
        let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/sensor");
        let unit = std::fs::read_to_string(deploy.join("airgap-sensor.service")).unwrap();
        let values = |key: &str| -> Vec<String> {
            unit.lines()
                .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .flat_map(|v| v.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
                .collect()
        };
        assert_eq!(values("ProtectSystem"), ["strict"]);
        assert_eq!(
            values("CapabilityBoundingSet"),
            ["CAP_NET_RAW", "CAP_NET_ADMIN"]
        );
        assert_eq!(
            values("AmbientCapabilities"),
            ["CAP_NET_RAW", "CAP_NET_ADMIN"]
        );
        let writable = values("ReadWritePaths");
        let cfg = load(&deploy.join("config.toml")).unwrap();
        let ring = cfg.sensor.ring_dir.expect("the sample keeps a pcap ring");
        assert!(
            writable.iter().any(|w| ring.starts_with(w)),
            "{} is outside ReadWritePaths {writable:?}",
            ring.display()
        );
        let token = cfg.soc.token_file.as_path();
        assert!(values("ReadOnlyPaths").iter().any(|r| token.starts_with(r)));
    }
}
