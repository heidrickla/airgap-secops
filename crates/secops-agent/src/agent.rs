//! The agent's main loop: enrollment, collectors, shipping, heartbeats and
//! commands.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use secops_core::Event;
use secops_core::agent::{AgentStats, Command, HEARTBEAT_SECS, Heartbeat};
use secops_enroll::identity;
use secops_enroll::transport::{BATCH, Transport, status_of};
use time::OffsetDateTime;
use tokio::sync::mpsc;

use crate::buffer::DiskBuffer;
use crate::collect::{self, Shared};
use crate::config::AgentConfig;
use crate::events::{EventSink, Stats, rfc3339};
use crate::proc::{ProcFs, ProcessTable};
use crate::respond::{self, Ctx, SystemRunner, isolate};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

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
    transport
        .answer(&cmd.id, outcome.ok, outcome.output, outcome.file)
        .await;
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
    let transport = Arc::new(Transport::open(cfg.server(), cfg.ca_file.as_deref())?);
    let (agent_id, policy, mut version) =
        identity::sign_in(&transport, &cfg.state_dir, &cfg.enroll_token_file, || {
            cfg.host()
        })
        .await?;
    if let Some(u) = &updater {
        u.report(&transport).await;
    }

    let stats = Arc::new(Stats::default());
    let (tx, mut rx) = mpsc::channel::<Event>(50_000);
    let sink = EventSink::new(tx, stats.clone());
    let table = ProcessTable::new(fs.clone(), &agent_id, policy.fim.hash_max_bytes);
    let sensor_policy = policy.sensor.clone();
    let sensor_edge = policy.edge_filter.clone();
    let mut edge = crate::edge::EdgeGate::new(&policy, &stats);
    let shared = Shared::new(policy, table, sink.clone());

    let server = transport.addresses().await;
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
            agent_id.clone(),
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
    tracing::info!(agent_id = %agent_id, "agent running");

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
                        identity::mark_contact(&cfg.state_dir);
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
                                    identity::save_policy(&cfg.state_dir, &p, &v);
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
                        tracing::error!("the server refused this agent's identity; it was revoked or the server was reset. Run the install command from the console again with a new token");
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
