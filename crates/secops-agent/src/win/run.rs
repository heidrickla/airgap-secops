//! The Windows agent's main loop: enrollment, the event log collectors,
//! the file watch, shipping through the disk buffer, heartbeats, policy
//! updates and commands. The protocol is the Linux agent's.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use secops_core::agent::{
    AgentStats, Command, CommandResult, EnrollRequest, HEARTBEAT_SECS, Heartbeat, Policy,
};
use secops_core::{Event, Severity};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{Notify, mpsc};

use super::channels::{self, Channel, Selection};
use super::collector::{ChannelCollector, Durable, FileBookmarks};
use super::respond::isolate;
use super::respond::{self, Ctx, Ledger};
use super::runner::SystemRunner;
use super::sys::evt::{EvtCatalog, EvtSource};
use super::sys::process::{WinProcesses, own_usage};
use super::sys::registry::WinRegistry;
use super::watch::{self, Watcher};
use super::{AGENT_SHUTDOWN, AGENT_STARTED, AGENT_STOPPING, rfc3339};
use crate::buffer::DiskBuffer;
use crate::config::AgentConfig;
use crate::transport::{BATCH, Transport, status_of};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize, Deserialize)]
struct Identity {
    agent_id: String,
    secret: String,
}

/// Counters the heartbeat reports.
#[derive(Default)]
struct Stats {
    events_sent: AtomicU64,
    dropped: AtomicU64,
    collectors: Mutex<BTreeMap<String, u64>>,
    errors: Mutex<BTreeMap<String, String>>,
}

impl Stats {
    fn count(&self, c: &str, n: u64) {
        *self
            .collectors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(c.to_owned())
            .or_default() += n;
    }

    fn error(&self, c: &str, e: Option<String>) {
        let mut m = self.errors.lock().unwrap_or_else(|e| e.into_inner());
        match e {
            Some(e) => m.insert(c.to_owned(), e),
            None => m.remove(c),
        };
    }
}

/// Events on their way to the shipper; a durable batch waits for the answer.
type Job = (
    Vec<Event>,
    Option<std::sync::mpsc::SyncSender<io::Result<()>>>,
);

/// The collectors' sink: returns once the shipper sent the batch or wrote
/// it to the disk buffer.
struct Acked(mpsc::Sender<Job>);

impl Durable for Acked {
    fn persist(&self, events: Vec<Event>) -> io::Result<()> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.0
            .blocking_send((events, Some(tx)))
            .map_err(|_| io::Error::other("the agent is stopping"))?;
        rx.recv()
            .map_err(|_| io::Error::other("the agent is stopping"))?
    }
}

fn identity_path(cfg: &AgentConfig) -> PathBuf {
    cfg.state_dir.join("identity.json")
}

async fn identity(
    cfg: &AgentConfig,
    transport: &Transport,
) -> anyhow::Result<(Identity, Option<(Policy, String)>)> {
    if let Ok(b) = std::fs::read(identity_path(cfg)) {
        return Ok((
            serde_json::from_slice(&b).context("identity.json is damaged")?,
            None,
        ));
    }
    let token = std::fs::read_to_string(&cfg.enroll_token_file)
        .with_context(|| {
            format!(
                "not enrolled and no enrollment token at {}",
                cfg.enroll_token_file.display()
            )
        })?
        .trim()
        .to_owned();
    let (hostname, machine_id, os, kernel) = super::sys::host::host_facts(&WinRegistry);
    let req = EnrollRequest {
        token,
        hostname: cfg.hostname.clone().unwrap_or(hostname),
        machine_id,
        os,
        kernel,
        version: VERSION.into(),
    };
    loop {
        match transport.enroll(&req).await {
            Ok(r) => {
                let id = Identity {
                    agent_id: r.agent_id,
                    secret: r.secret,
                };
                write_file(&identity_path(cfg), &serde_json::to_vec(&id)?)?;
                if let Err(e) = std::fs::remove_file(&cfg.enroll_token_file) {
                    tracing::warn!(error = %e, "could not remove the spent enrollment token file");
                }
                tracing::info!(agent_id = %id.agent_id, "enrolled");
                return Ok((id, Some((r.policy, r.policy_version))));
            }
            Err(e) if matches!(status_of(&e), Some(400 | 401 | 403)) => {
                bail!("enrollment refused: {e}")
            }
            Err(e) => {
                tracing::warn!(error = %e, "enrollment failed; retrying in 30 seconds");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

/// Written by rename; the state folder's ACL is inherited.
fn write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(tmp, path)
}

fn save_policy(dir: &Path, p: &Policy, version: &str) {
    let v = serde_json::json!({"policy": p, "version": version});
    if let Err(e) = write_file(&dir.join("policy.json"), v.to_string().as_bytes()) {
        tracing::warn!(error = %e, "could not save the policy");
    }
}

fn cached_policy(dir: &Path) -> Option<(Policy, String)> {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("policy.json")).ok()?).ok()?;
    Some((
        serde_json::from_value(v["policy"].clone()).ok()?,
        v["version"].as_str()?.to_owned(),
    ))
}

async fn resolve_server(cfg: &AgentConfig) -> Vec<SocketAddr> {
    let (host, port) = cfg.server_host_port();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(a) => a.collect(),
        Err(e) => {
            tracing::warn!(error = %e, "resolving the SOC server failed");
            Vec::new()
        }
    }
}

/// Sends a batch, or keeps it in the disk buffer while older events wait
/// or the server is unreachable.
async fn deliver(
    transport: &Transport,
    buffer: &mut DiskBuffer,
    batch: &[Event],
    stats: &Stats,
) -> io::Result<()> {
    let mut sent = 0;
    if buffer.is_empty() {
        for chunk in batch.chunks(BATCH) {
            if transport.events(chunk).await.is_err() {
                break;
            }
            sent += chunk.len();
        }
    }
    stats.events_sent.fetch_add(sent as u64, Ordering::Relaxed);
    buffer.push(&batch[sent..])
}

async fn drain(transport: &Transport, buffer: &mut DiskBuffer, stats: &Stats) {
    for _ in 0..8 {
        let Ok(Some(seg)) = buffer.peek() else { break };
        for chunk in seg.chunks(BATCH) {
            if transport.events(chunk).await.is_err() {
                return;
            }
        }
        stats
            .events_sent
            .fetch_add(seg.len() as u64, Ordering::Relaxed);
        buffer.pop();
    }
}

/// One collector thread per channel; all stop when the generation moves on.
fn start_collectors(
    cfg: &AgentConfig,
    selection: &Selection,
    generation: &Arc<AtomicU64>,
    jobs: &mpsc::Sender<Job>,
    stats: &Arc<Stats>,
    ledger: &Arc<Mutex<Ledger>>,
) {
    let gen_now = generation.load(Ordering::SeqCst);
    let sysmon = selection
        .channels
        .iter()
        .any(|c| c.name.eq_ignore_ascii_case(secops_winlog::channel::SYSMON));
    for (name, why) in &selection.missing {
        stats.error(&channels::collector_name(name), Some(why.clone()));
    }
    let bookmarks = match FileBookmarks::new(&cfg.state_dir) {
        Ok(b) => Arc::new(b),
        Err(e) => {
            stats.error("winlog", Some(format!("bookmarks: {e}")));
            return;
        }
    };
    for ch in selection.channels.clone() {
        let mut c = ChannelCollector::new(ch.clone(), cfg.windows.backfill, cfg.windows.batch);
        c.sysmon_present = sysmon;
        c.ledger = Some(ledger.clone());
        let (generation, sink, stats, bookmarks) = (
            generation.clone(),
            Acked(jobs.clone()),
            stats.clone(),
            bookmarks.clone(),
        );
        let label = channels::collector_name(&ch.name);
        stats.count(&label, 0);
        std::thread::Builder::new()
            .name(label.clone())
            .spawn(move || {
                let mut source = EvtSource;
                while generation.load(Ordering::SeqCst) == gen_now {
                    match c.step(&mut source, bookmarks.as_ref(), &sink) {
                        Ok(r) => {
                            stats.count(&label, r.events as u64);
                            stats.error(&label, None);
                        }
                        Err(e) => {
                            stats.error(&label, Some(e.to_string()));
                            std::thread::sleep(Duration::from_secs(5));
                        }
                    }
                }
            })
            .ok();
    }
}

fn channels_of(s: &Selection) -> Vec<Channel> {
    s.channels.clone()
}

/// The file watch: one reader thread per tree, one thread deciding.
fn start_watch(policy: &Arc<RwLock<Policy>>, jobs: &mpsc::Sender<Job>, stats: &Arc<Stats>) {
    let p = policy.read().unwrap_or_else(|e| e.into_inner()).clone();
    let errors = watch::plant_canaries(&p.windows.canary_paths);
    if !errors.is_empty() {
        stats.error("canary", Some(errors.join("; ")));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    for root in watch::roots(&p) {
        let (tx, stats) = (tx.clone(), stats.clone());
        std::thread::spawn(move || {
            if let Err(e) = super::sys::watch::watch(root.clone(), tx) {
                stats.error(&format!("watch:{root}"), Some(e.to_string()));
            }
        });
    }
    let (policy, jobs, stats) = (policy.clone(), jobs.clone(), stats.clone());
    std::thread::spawn(move || {
        let mut w = Watcher::default();
        let mut last_sweep = Instant::now();
        while let Ok(change) = rx.recv() {
            let p = policy.read().unwrap_or_else(|e| e.into_inner()).clone();
            let now = Instant::now();
            if let Some(e) = w.observe(&p, &change, &watch::FileSampler, now) {
                let name = e.get("detection.name").unwrap_or_default();
                stats.count(&name, 1);
                let _ = jobs.blocking_send((vec![e], None));
            }
            if now.duration_since(last_sweep) > Duration::from_secs(30) {
                w.sweep(&p, now);
                last_sweep = now;
            }
        }
    });
}

fn self_event(action: &str, message: &str) -> Event {
    let mut e = super::event("edr.audit", action, message.to_owned());
    e.severity = if action == AGENT_STARTED {
        Severity::Info
    } else {
        Severity::Medium
    };
    e.fields.insert("agent.version".into(), VERSION.into());
    e.fields.insert("host.os.type".into(), "windows".into());
    e
}

#[allow(clippy::too_many_arguments)]
async fn run_command(
    cmd: Command,
    policy: Policy,
    transport: Arc<Transport>,
    state_dir: PathBuf,
    server: Vec<SocketAddr>,
    ledger: Arc<Mutex<Ledger>>,
    jobs: mpsc::Sender<Job>,
) {
    tracing::info!(command = %cmd.id, action = cmd.action.name(), "running command");
    let action = cmd.action.clone();
    let server2 = server.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let mut ctx = Ctx {
            policy: &policy,
            state_dir,
            runner: &SystemRunner,
            processes: &WinProcesses,
            registry: &WinRegistry,
            ledger: &ledger,
            server: (
                server2.iter().map(SocketAddr::ip).collect(),
                server2.first().map_or(443, SocketAddr::port),
            ),
            own_pid: std::process::id(),
            own_exe: std::env::current_exe().ok(),
            now: OffsetDateTime::now_utc(),
        };
        respond::execute(&mut ctx, &action)
    })
    .await
    .unwrap_or_else(|e| respond::Outcome::failed(format!("the command crashed: {e}")));
    if !outcome.events.is_empty() {
        let _ = jobs.send((outcome.events.clone(), None)).await;
    }
    if outcome.ok {
        let pin = match &cmd.action {
            secops_core::agent::Action::Isolate { .. } => transport.pin(Some(&server)),
            secops_core::agent::Action::Release {} => transport.pin(None),
            _ => Ok(()),
        };
        if let Err(e) = pin {
            tracing::error!(error = %e, "re-pinning the server address failed");
        }
    }
    let mut status = outcome.status();
    let mut output = outcome.output;
    if let Some(data) = outcome.file {
        match transport.upload(&cmd.id, data).await {
            Ok(file) => output["file"] = file,
            Err(e) => {
                status = "failed";
                output["error"] = format!("the result file did not upload: {e}").into();
            }
        }
    }
    let result = CommandResult {
        status: status.into(),
        output,
    };
    for attempt in 0..10 {
        match transport.result(&cmd.id, &result).await {
            Ok(_) => return,
            Err(e) if matches!(status_of(&e), Some(404 | 409)) => return,
            Err(e) => {
                tracing::warn!(command = %cmd.id, attempt, error = %e, "sending the result failed");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

/// Runs until `stop` fires (the service is stopped) or Ctrl+C in a console.
pub fn run(cfg: AgentConfig, stop: Arc<Notify>) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(run_async(cfg, stop))
}

async fn run_async(cfg: AgentConfig, stop: Arc<Notify>) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.state_dir)?;
    if let Err(e) = super::sys::acl::restrict(&cfg.state_dir) {
        tracing::warn!(error = %e, "could not restrict the state folder to SYSTEM and Administrators");
    }
    let transport = Arc::new(Transport::new(&cfg)?);
    let (ident, enrolled) = identity(&cfg, &transport).await?;
    transport.set_identity(&ident.agent_id, &ident.secret);
    let (policy, mut version) = match enrolled {
        Some(p) => p,
        None => match transport.policy().await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "fetching the policy failed; using the saved one");
                cached_policy(&cfg.state_dir).unwrap_or_default()
            }
        },
    };
    save_policy(&cfg.state_dir, &policy, &version);
    let policy = Arc::new(RwLock::new(policy));

    let stats = Arc::new(Stats::default());
    let ledger_path = cfg.state_dir.join("ledger.json");
    let ledger = Arc::new(Mutex::new(Ledger::load(&ledger_path)));
    let server = resolve_server(&cfg).await;
    let runner = SystemRunner;
    if isolate::enforce(&runner, &cfg.state_dir, OffsetDateTime::now_utc(), true).is_some() {
        transport.pin(Some(&server))?;
    }

    let (jobs_tx, mut jobs_rx) = mpsc::channel::<Job>(64);
    let generation = Arc::new(AtomicU64::new(0));
    let catalog = EvtCatalog;
    let mut selection = channels::select(
        &cfg.windows,
        &policy.read().unwrap_or_else(|e| e.into_inner()).windows,
        &catalog,
    );
    for (n, why) in &selection.skipped {
        tracing::info!(channel = %n, reason = %why, "channel not collected");
    }
    start_collectors(&cfg, &selection, &generation, &jobs_tx, &stats, &ledger);
    start_watch(&policy, &jobs_tx, &stats);

    let mut buffer = DiskBuffer::open(&cfg.state_dir.join("buffer"), cfg.buffer_max_bytes)?;
    let _ = jobs_tx.try_send((
        vec![self_event(
            AGENT_STARTED,
            "the airgap-agent service started",
        )],
        None,
    ));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(256);
    {
        let (policy, transport, dir, server, ledger, jobs) = (
            policy.clone(),
            transport.clone(),
            cfg.state_dir.clone(),
            server.clone(),
            ledger.clone(),
            jobs_tx.clone(),
        );
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                let p = policy.read().unwrap_or_else(|e| e.into_inner()).clone();
                run_command(
                    cmd,
                    p,
                    transport.clone(),
                    dir.clone(),
                    server.clone(),
                    ledger.clone(),
                    jobs.clone(),
                )
                .await;
            }
        });
    }

    let started = Instant::now();
    let (mut last_cpu, mut last_at) = (own_usage().0, Instant::now());
    let mut hb = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    let mut flush = tokio::time::interval(Duration::from_secs(2));
    let mut iso_check = tokio::time::interval(Duration::from_secs(10));
    let mut was_isolated = isolate::load(&cfg.state_dir).is_some();
    tracing::info!(agent_id = %ident.agent_id, channels = selection.channels.len(), "agent running");

    loop {
        tokio::select! {
            Some((batch, ack)) = jobs_rx.recv() => {
                let r = deliver(&transport, &mut buffer, &batch, &stats).await;
                if let Err(e) = &r {
                    tracing::error!(error = %e, "could not buffer events");
                }
                if let Some(ack) = ack {
                    let _ = ack.send(r);
                }
            }
            _ = flush.tick() => drain(&transport, &mut buffer, &stats).await,
            _ = iso_check.tick() => {
                let now_isolated = isolate::enforce(&runner, &cfg.state_dir, OffsetDateTime::now_utc(), false).is_some();
                if was_isolated && !now_isolated && let Err(e) = transport.pin(None) {
                    tracing::error!(error = %e, "unpinning the server address failed");
                }
                was_isolated = now_isolated;
            }
            _ = hb.tick() => {
                let (cpu_now, rss_bytes) = own_usage();
                let secs = last_at.elapsed().as_secs_f64().max(0.001);
                let cpu_percent = ((cpu_now.saturating_sub(last_cpu) as f64 / 1e7 / secs * 100.0) * 100.0).round() / 100.0;
                (last_cpu, last_at) = (cpu_now, Instant::now());
                {
                    let l = ledger.lock().unwrap_or_else(|e| e.into_inner());
                    if let Err(e) = l.save(&ledger_path) {
                        tracing::warn!(error = %e, "could not save the process ledger");
                    }
                }
                let iso = isolate::load(&cfg.state_dir);
                let body = Heartbeat {
                    version: VERSION.into(),
                    uptime_s: started.elapsed().as_secs(),
                    stats: AgentStats {
                        cpu_percent,
                        rss_bytes,
                        events_sent: stats.events_sent.load(Ordering::Relaxed),
                        buffered: buffer.len(),
                        dropped: stats.dropped.load(Ordering::Relaxed) + buffer.dropped,
                        collectors: stats.collectors.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                        errors: stats.errors.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                    },
                    isolated: iso.is_some(),
                    isolated_until: iso.map(|i| rfc3339(i.until)),
                    policy_version: version.clone(),
                };
                match transport.heartbeat(&body).await {
                    Ok(r) => {
                        for c in r.commands {
                            if cmd_tx.try_send(c).is_err() {
                                tracing::warn!("command queue full; a command was not run");
                            }
                        }
                        if r.policy_version != version {
                            match transport.policy().await {
                                Ok((p, v)) => {
                                    save_policy(&cfg.state_dir, &p, &v);
                                    let next = channels::select(&cfg.windows, &p.windows, &catalog);
                                    *policy.write().unwrap_or_else(|e| e.into_inner()) = p;
                                    if channels_of(&next) != channels_of(&selection) {
                                        generation.fetch_add(1, Ordering::SeqCst);
                                        stats.errors.lock().unwrap_or_else(|e| e.into_inner()).retain(|k, _| !k.starts_with("winlog:"));
                                        start_collectors(&cfg, &next, &generation, &jobs_tx, &stats, &ledger);
                                        selection = next;
                                    }
                                    tracing::info!(version = %v, "policy updated");
                                    version = v;
                                }
                                Err(e) => tracing::warn!(error = %e, "fetching the new policy failed"),
                            }
                        }
                    }
                    Err(e) if status_of(&e) == Some(401) => {
                        tracing::error!("the server refused this agent's identity; remove identity.json and enroll again with a new token");
                    }
                    Err(e) => tracing::warn!(error = %e, "heartbeat failed"),
                }
            }
            _ = stop.notified() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }

    // Stopping: the collectors finish their batch, and the server hears why.
    generation.fetch_add(1, Ordering::SeqCst);
    let (action, msg) = if super::sys::service::SHUTDOWN.load(Ordering::SeqCst) {
        (
            AGENT_SHUTDOWN,
            "the airgap-agent service is stopping because Windows is shutting down",
        )
    } else {
        (AGENT_STOPPING, "the airgap-agent service was asked to stop")
    };
    let mut last = vec![self_event(action, msg)];
    while let Ok((batch, ack)) = jobs_rx.try_recv() {
        last.extend(batch);
        if let Some(ack) = ack {
            let _ = ack.send(Ok(()));
        }
    }
    match tokio::time::timeout(
        Duration::from_secs(5),
        deliver(&transport, &mut buffer, &last, &stats),
    )
    .await
    {
        Ok(Ok(())) => {}
        _ => {
            let _ = buffer.push(&last);
        }
    }
    let _ = ledger
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .save(&ledger_path);
    tracing::info!("stopped");
    Ok(())
}
