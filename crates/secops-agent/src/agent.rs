//! The agent's main loop: enrollment, collectors, shipping, heartbeats and
//! commands.

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use secops_core::Event;
use secops_core::agent::{
    AgentStats, Command, CommandResult, EnrollRequest, HEARTBEAT_SECS, Heartbeat, Policy,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::mpsc;

use crate::buffer::DiskBuffer;
use crate::collect::{self, Shared};
use crate::config::AgentConfig;
use crate::events::{EventSink, Stats, rfc3339};
use crate::proc::{ProcFs, ProcessTable, host_facts};
use crate::respond::{self, Ctx, SystemRunner, isolate};
use crate::transport::{BATCH, Transport, status_of};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize, Deserialize)]
struct Identity {
    agent_id: String,
    secret: String,
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)
}

/// Loads the identity, or enrolls with the token file. Network failures are
/// retried; a refused token is fatal, since retrying cannot fix it.
async fn identity(
    cfg: &AgentConfig,
    transport: &Transport,
    fs: &ProcFs,
) -> anyhow::Result<(Identity, Option<(Policy, String)>)> {
    let path = cfg.state_dir.join("identity.json");
    if let Ok(b) = std::fs::read(&path) {
        let id: Identity = serde_json::from_slice(&b).context("identity.json is damaged")?;
        return Ok((id, None));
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
    let (hostname, machine_id, os, kernel) = host_facts(fs);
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
                write_private(&path, &serde_json::to_vec(&id)?)?;
                // The token is spent; leave nothing reusable behind.
                if let Err(e) = std::fs::remove_file(&cfg.enroll_token_file) {
                    tracing::warn!(error = %e, "could not remove the spent enrollment token file");
                }
                tracing::info!(agent_id = %id.agent_id, "enrolled");
                return Ok((id, Some((r.policy, r.policy_version))));
            }
            Err(e) if matches!(status_of(&e), Some(400 | 401 | 403)) => {
                bail!("enrollment refused: {e}");
            }
            Err(e) => {
                tracing::warn!(error = %e, "enrollment failed; retrying in 30 seconds");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

fn save_policy(dir: &Path, p: &Policy, version: &str) {
    let v = serde_json::json!({"policy": p, "version": version});
    if let Err(e) = write_private(&dir.join("policy.json"), v.to_string().as_bytes()) {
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

/// Starts every collector thread.
fn start_collectors(shared: &Arc<Shared>, state_dir: &Path) {
    collect::process::snapshot(shared);

    let mut src: Option<collect::process::CnProc> = None;
    collect::spawn("process", shared.clone(), move |s| {
        if src.is_none() {
            src = Some(collect::process::CnProc::open()?);
        }
        let r = collect::process::step(s, src.as_mut().expect("opened above"));
        if r.is_err() {
            src = None;
        }
        r
    });

    let mut sock: Option<collect::network::SockDiag> = None;
    let mut tracker = collect::network::NetTracker::default();
    collect::spawn("network", shared.clone(), move |s| {
        if sock.is_none() {
            sock = Some(collect::network::SockDiag::open()?);
        }
        let r = collect::network::step(s, sock.as_mut().expect("opened above"), &mut tracker);
        if r.is_err() {
            sock = None;
        }
        r
    });

    let mut modules = collect::modules::ModuleTracker::default();
    collect::spawn("modules", shared.clone(), move |s| {
        collect::modules::step(s, &mut modules)
    });

    let mut fim: Option<collect::fim::Fim> = None;
    collect::spawn("fim", shared.clone(), move |s| {
        if fim.is_none() {
            fim = Some(collect::fim::Fim::new()?);
        }
        fim.as_mut().expect("opened above").step(s)
    });

    let mut fan = collect::fanotify::FanCollector::new().with_token_state(state_dir);
    collect::spawn("fanotify", shared.clone(), move |s| fan.step(s));

    let mut decoys = crate::deceive::Supervisor::new(state_dir, shared.clone());
    collect::spawn(crate::deceive::NAME, shared.clone(), move |_| decoys.step());

    let mut journal = collect::journal::Journal::new(state_dir);
    collect::spawn("auth", shared.clone(), move |s| journal.step(s));

    let (tx, rx) = std::sync::mpsc::sync_channel::<respond::yara::ExecScan>(256);
    *shared.yara_exec.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    let s = shared.clone();
    std::thread::Builder::new()
        .name("yara-exec".into())
        .spawn(move || {
            let mut scanner = respond::yara::ExecScanner::default();
            while let Ok(job) = rx.recv() {
                for e in scanner.scan(&s.policy(), &job) {
                    s.sink.send("yara", e);
                }
            }
        })
        .expect("spawning the YARA worker");
}

/// Sends what is pending, and what the disk holds, oldest first. What
/// cannot be sent goes to disk.
async fn ship(
    transport: &Transport,
    buffer: &mut DiskBuffer,
    pending: &mut Vec<Event>,
    stats: &Stats,
) {
    let batch = std::mem::take(pending);
    if !batch.is_empty() {
        let mut sent = 0;
        if buffer.is_empty() {
            for chunk in batch.chunks(BATCH) {
                if transport.events(chunk).await.is_err() {
                    break;
                }
                sent += chunk.len();
            }
        }
        stats
            .events_sent
            .fetch_add(sent as u64, std::sync::atomic::Ordering::Relaxed);
        if let Err(e) = buffer.push(&batch[sent..]) {
            tracing::error!(error = %e, "could not buffer events; they are lost");
        }
    }
    for _ in 0..8 {
        let Ok(Some(seg)) = buffer.peek() else { break };
        let mut ok = true;
        for chunk in seg.chunks(BATCH) {
            if transport.events(chunk).await.is_err() {
                ok = false;
                break;
            }
        }
        if !ok {
            break;
        }
        stats
            .events_sent
            .fetch_add(seg.len() as u64, std::sync::atomic::Ordering::Relaxed);
        buffer.pop();
    }
    stats
        .buffered
        .store(buffer.len(), std::sync::atomic::Ordering::Relaxed);
}

/// CPU use since the last heartbeat, as a percentage of one core.
struct CpuMeter {
    last_ticks: u64,
    last: Instant,
}

impl CpuMeter {
    fn sample(&mut self, fs: &ProcFs) -> (f64, u64) {
        let (ticks, rss) = fs.own_usage();
        let secs = self.last.elapsed().as_secs_f64().max(0.001);
        let pct = (ticks.saturating_sub(self.last_ticks)) as f64 / fs.hz() as f64 / secs * 100.0;
        self.last_ticks = ticks;
        self.last = Instant::now();
        ((pct * 100.0).round() / 100.0, rss)
    }
}

/// Runs one command off the async threads and reports it.
async fn run_command(
    cmd: Command,
    shared: Arc<Shared>,
    transport: Arc<Transport>,
    state_dir: PathBuf,
    agent_id: String,
    server: Vec<SocketAddr>,
) {
    let name = cmd.action.name();
    tracing::info!(command = %cmd.id, action = name, "running command");
    let action = cmd.action.clone();
    let policy = shared.policy();
    let shared2 = shared.clone();
    let server2 = server.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let fs = shared2.table().fs.clone();
        // Its own table: a long scan must not hold the collectors' lock.
        let mut table = ProcessTable::new(fs, &agent_id, policy.fim.hash_max_bytes);
        let mut sockets = || {
            let mut s = collect::network::SockDiag::open()?;
            collect::network::SockSource::dump(&mut s)
        };
        let mut ctx = Ctx {
            policy: &policy,
            table: &mut table,
            state_dir,
            runner: &SystemRunner,
            server: (
                server2.iter().map(SocketAddr::ip).collect(),
                server2.first().map_or(443, SocketAddr::port),
            ),
            sockets: &mut sockets,
            sensor: crate::sensor::installed(),
            now: OffsetDateTime::now_utc(),
        };
        respond::execute(&mut ctx, &action)
    })
    .await
    .unwrap_or_else(|e| respond::Outcome::failed(format!("the command crashed: {e}")));

    for e in &outcome.events {
        shared.sink.send("yara", e.clone());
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
    // A result that cannot be delivered now is retried for a few minutes;
    // the server expires the command after that anyway.
    for attempt in 0..10 {
        match transport.result(&cmd.id, &result).await {
            Ok(_) => return,
            Err(e) if matches!(status_of(&e), Some(404 | 409)) => {
                tracing::warn!(command = %cmd.id, error = %e, "the server no longer wants this result");
                return;
            }
            Err(e) => {
                tracing::warn!(command = %cmd.id, attempt, error = %e, "sending the result failed");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

pub async fn run(cfg: AgentConfig) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.state_dir)?;
    std::fs::set_permissions(&cfg.state_dir, std::fs::Permissions::from_mode(0o700))?;
    let updater = crate::update::Updater::new(&cfg.update, &cfg.state_dir);
    if let Some(u) = &updater
        && let Err(why) = u.on_start()
    {
        // The service manager starts the previous binary, now back in place.
        tracing::error!(reason = %why, "the new version was put back");
        return Ok(());
    }
    let fs = ProcFs::system();
    let transport = Arc::new(Transport::new(&cfg)?);
    let (ident, enrolled) = identity(&cfg, &transport, &fs).await?;
    transport.set_identity(&ident.agent_id, &ident.secret);
    if let Some(u) = &updater {
        u.report(&transport).await;
    }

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

    let stats = Arc::new(Stats::default());
    let (tx, mut rx) = mpsc::channel::<Event>(50_000);
    let sink = EventSink::new(tx, stats.clone());
    let table = ProcessTable::new(fs.clone(), &ident.agent_id, policy.fim.hash_max_bytes);
    let sensor_policy = policy.sensor.clone();
    let sensor_edge = policy.edge_filter.clone();
    let mut edge = crate::edge::EdgeGate::new(&policy, &stats);
    let shared = Shared::new(policy, table, sink.clone());

    let server = resolve_server(&cfg).await;
    let runner = SystemRunner;
    if isolate::enforce(&runner, &cfg.state_dir, OffsetDateTime::now_utc(), true).is_some() {
        transport.pin(Some(&server))?;
    }

    start_collectors(&shared, &cfg.state_dir);
    if cfg.sensor.enabled {
        match crate::sensor::installed() {
            Some(s) => {
                let ctx = crate::sensor::SensorContext {
                    config: cfg.sensor.clone(),
                    policy: sensor_policy,
                    edge_filter: sensor_edge,
                    sink: sink.clone(),
                    state_dir: cfg.state_dir.join("sensor"),
                };
                if let Err(e) = s.start(&ctx) {
                    stats.error("sensor", Some(e.to_string()));
                }
            }
            None => stats.error(
                "sensor",
                Some("[sensor] is enabled but this agent was built without a sensor".into()),
            ),
        }
    }

    let mut buffer = DiskBuffer::open(&cfg.state_dir.join("buffer"), cfg.buffer_max_bytes)?;
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(256);
    {
        let (shared, transport, dir, id, server) = (
            shared.clone(),
            transport.clone(),
            cfg.state_dir.clone(),
            ident.agent_id.clone(),
            server.clone(),
        );
        // One command at a time, in the order the server sent them.
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                run_command(
                    cmd,
                    shared.clone(),
                    transport.clone(),
                    dir.clone(),
                    id.clone(),
                    server.clone(),
                )
                .await;
            }
        });
    }

    let started = Instant::now();
    let mut cpu = CpuMeter {
        last_ticks: fs.own_usage().0,
        last: Instant::now(),
    };
    let mut pending: Vec<Event> = Vec::new();
    let mut hb = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    let mut flush = tokio::time::interval(Duration::from_secs(2));
    let mut iso_check = tokio::time::interval(Duration::from_secs(10));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut was_isolated = isolate::load(&cfg.state_dir).is_some();
    tracing::info!(agent_id = %ident.agent_id, "agent running");

    loop {
        tokio::select! {
            Some(e) = rx.recv() => {
                if !edge.admit(&e, &stats) {
                    continue;
                }
                pending.push(e);
                if pending.len() >= BATCH {
                    ship(&transport, &mut buffer, &mut pending, &stats).await;
                }
            }
            _ = flush.tick() => ship(&transport, &mut buffer, &mut pending, &stats).await,
            _ = iso_check.tick() => {
                let now_isolated =
                    isolate::enforce(&runner, &cfg.state_dir, OffsetDateTime::now_utc(), false).is_some();
                if was_isolated && !now_isolated
                    && let Err(e) = transport.pin(None)
                {
                    tracing::error!(error = %e, "unpinning the server address failed");
                }
                was_isolated = now_isolated;
            }
            _ = hb.tick() => {
                let (cpu_percent, rss_bytes) = cpu.sample(&fs);
                let iso = isolate::load(&cfg.state_dir);
                let hbody = Heartbeat {
                    version: VERSION.into(),
                    uptime_s: started.elapsed().as_secs(),
                    stats: AgentStats {
                        cpu_percent,
                        rss_bytes,
                        events_sent: stats.events_sent.load(std::sync::atomic::Ordering::Relaxed),
                        buffered: buffer.len(),
                        dropped: stats.dropped.load(std::sync::atomic::Ordering::Relaxed) + buffer.dropped,
                        collectors: stats.collectors(),
                        errors: stats.errors(),
                    },
                    isolated: iso.is_some(),
                    isolated_until: iso.map(|i| rfc3339(i.until)),
                    policy_version: version.clone(),
                };
                match transport.heartbeat(&hbody).await {
                    Ok(r) => {
                        if let Some(u) = &updater {
                            u.heartbeat_ok();
                            if u.tick() {
                                tracing::error!("the new version was not healthy in time and was put back; restarting");
                                break;
                            }
                            u.report(&transport).await;
                            if let Some(o) = &r.update {
                                match u.apply(&transport, o).await {
                                    Ok(true) => {
                                        tracing::info!(version = %o.version, "update installed; restarting on it");
                                        break;
                                    }
                                    Ok(false) => {}
                                    Err(e) => {
                                        tracing::warn!(error = %e, version = %o.version, "update refused");
                                        u.report_failure(&transport, o, &e).await;
                                    }
                                }
                            }
                        }
                        for c in r.commands {
                            if cmd_tx.try_send(c).is_err() {
                                tracing::warn!("command queue full; a command was not run");
                            }
                        }
                        if r.policy_version != version {
                            match transport.policy().await {
                                Ok((p, v)) => {
                                    save_policy(&cfg.state_dir, &p, &v);
                                    edge = crate::edge::EdgeGate::new(&p, &stats);
                                    shared.set_policy(p);
                                    tracing::info!(version = %v, "policy updated");
                                    version = v;
                                }
                                Err(e) => tracing::warn!(error = %e, "fetching the new policy failed"),
                            }
                        }
                    }
                    Err(e) if status_of(&e) == Some(401) => {
                        tracing::error!("the server refused this agent's identity; it was revoked or the server was reset. Remove identity.json and enroll again with a new token");
                    }
                    Err(e) => tracing::warn!(error = %e, "heartbeat failed"),
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
    }
    tracing::info!("stopping");
    shared.stop();
    while let Ok(e) = rx.try_recv() {
        pending.push(e);
    }
    if let Err(e) = buffer.push(&pending) {
        tracing::error!(error = %e, "could not keep the pending events");
    }
    Ok(())
}
