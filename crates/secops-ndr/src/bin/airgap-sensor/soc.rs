//! Where events go: the SOC's ingest route with its shared token, or, once the sensor is
//! enrolled, the agent protocol with this sensor's own identity.

use crate::SocConfig;
use anyhow::{Context, bail};
use secops_core::Event;
use secops_core::agent::{Action, AgentStats, Command, HEARTBEAT_SECS, Heartbeat};
use secops_enroll::transport::HttpError;
use secops_enroll::{Host, Server, Transport, identity};
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The ingest body for one event: the keys `POST /api/ingest` reads.
fn ingest_object(e: &Event) -> Value {
    let mut o = Map::new();
    o.insert(
        "time".into(),
        json!(e.time.format(&Rfc3339).unwrap_or_default()),
    );
    o.insert("host".into(), json!(e.host));
    o.insert("kind".into(), json!(e.kind));
    o.insert("message".into(), json!(e.message));
    o.insert(
        "severity".into(),
        serde_json::to_value(e.severity).unwrap_or(Value::Null),
    );
    for (k, v) in [
        ("src_ip", &e.src_ip),
        ("dst_ip", &e.dst_ip),
        ("user", &e.user),
        ("action", &e.action),
    ] {
        if let Some(v) = v {
            o.insert(k.into(), json!(v));
        }
    }
    if !e.tags.is_empty() {
        o.insert("tags".into(), json!(e.tags));
    }
    o.insert("fields".into(), json!(e.fields));
    Value::Object(o)
}

enum Soc {
    Ingest {
        client: reqwest::Client,
        url: String,
        token: String,
    },
    Enrolled(Arc<Transport>),
}

impl Soc {
    async fn send(&self, events: &[Event]) -> anyhow::Result<()> {
        let (client, url, token) = match self {
            Soc::Enrolled(t) => return t.events(events).await.map(drop),
            Soc::Ingest { client, url, token } => (client, url, token),
        };
        let body: Vec<Value> = events.iter().map(ingest_object).collect();
        let resp = client.post(url).bearer_auth(token).json(&body).send();
        let resp = resp.await.context("posting to the SOC")?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!(HttpError(status.as_u16(), text));
        }
        Ok(())
    }
}

/// Counts the heartbeat reports.
#[derive(Default)]
struct Counts {
    sent: AtomicU64,
    dropped: AtomicU64,
    waiting: AtomicU64,
}

pub struct Poster {
    soc: Soc,
    pub cfg: SocConfig,
    pub buffer: VecDeque<Event>,
    counts: Arc<Counts>,
}

impl Poster {
    /// `ring`: where an enrolled sensor's `pcap` commands read packets.
    pub async fn new(cfg: SocConfig, ring: Option<PathBuf>) -> anyhow::Result<Self> {
        if cfg.url.is_empty() {
            bail!("soc.url is not set");
        }
        let counts = Arc::new(Counts::default());
        let soc = match &cfg.state_dir {
            Some(state) => {
                let server = Server::parse(&cfg.url).context("soc.url")?;
                let t = Arc::new(Transport::open(server, cfg.ca_file.as_deref())?);
                let (_, _, policy) = identity::sign_in(&t, state, &cfg.token_file, host).await?;
                let (t2, state, counts) = (t.clone(), state.clone(), counts.clone());
                tokio::spawn(report(t2, state, ring, counts, policy));
                Soc::Enrolled(t)
            }
            None => ingest(&cfg)?,
        };
        Ok(Poster {
            soc,
            cfg,
            buffer: VecDeque::new(),
            counts,
        })
    }

    pub fn sent(&self) -> u64 {
        self.counts.sent.load(Relaxed)
    }

    pub fn dropped(&self) -> u64 {
        self.counts.dropped.load(Relaxed)
    }

    pub fn push(&mut self, e: Event) {
        if self.buffer.len() >= self.cfg.buffer_events.max(1) {
            self.buffer.pop_front();
            let dropped = self.counts.dropped.fetch_add(1, Relaxed) + 1;
            if dropped.is_power_of_two() {
                tracing::warn!(dropped, "event buffer full, dropping the oldest");
            }
        }
        self.buffer.push_back(e);
        self.counts.waiting.store(self.buffer.len() as u64, Relaxed);
    }

    fn write_status(&self) {
        let Some(p) = &self.cfg.status_file else {
            return;
        };
        let body = json!({
            "last_sent": OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default(),
            "sent": self.sent(),
        });
        let tmp = p.with_extension("tmp");
        if let Err(e) =
            std::fs::write(&tmp, body.to_string()).and_then(|_| std::fs::rename(&tmp, p))
        {
            tracing::warn!(error = %e, file = %p.display(), "writing the status file failed");
        }
    }

    /// Posts one batch. Ok(true) when something was sent.
    pub async fn post_one(&mut self) -> anyhow::Result<bool> {
        let n = self
            .buffer
            .len()
            .min(self.cfg.batch_events.clamp(1, 10_000));
        if n == 0 {
            return Ok(false);
        }
        let batch = &self.buffer.make_contiguous()[..n];
        let done = self.soc.send(batch).await;
        // The SOC will never take a batch it refuses as bad or too large; keep the rest moving.
        let refused = done
            .as_ref()
            .err()
            .and_then(secops_enroll::transport::status_of)
            .is_some_and(|s| matches!(s, 400 | 413));
        if done.is_ok() || refused {
            self.buffer.drain(..n);
            self.counts.waiting.store(self.buffer.len() as u64, Relaxed);
        }
        if refused {
            self.counts.dropped.fetch_add(n as u64, Relaxed);
        }
        done.with_context(|| format!("sending {n} events"))?;
        self.counts.sent.fetch_add(n as u64, Relaxed);
        self.write_status();
        Ok(true)
    }
}

fn ingest(cfg: &SocConfig) -> anyhow::Result<Soc> {
    let token = std::fs::read_to_string(&cfg.token_file)
        .with_context(|| format!("reading the ingest token {}", cfg.token_file.display()))?
        .trim()
        .to_owned();
    if token.is_empty() {
        bail!(
            "the ingest token file {} is empty",
            cfg.token_file.display()
        );
    }
    let mut b = secops_tls::client().timeout(Duration::from_secs(30));
    if let Some(ca) = &cfg.ca_file {
        let pem = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        for c in secops_enroll::transport::certificates(&pem)
            .with_context(|| ca.display().to_string())?
        {
            b = b.add_root_certificate(c);
        }
    }
    Ok(Soc::Ingest {
        client: b.build()?,
        url: format!("{}/api/ingest", cfg.url.trim_end_matches('/')),
        token,
    })
}

/// This computer as a sensor. It may run the agent too, which has a record of its own, so the
/// sensor's machine id says which of the two it is.
pub fn host() -> Host {
    let host = secops_enroll::linux::host();
    Host {
        machine_id: format!("{}{}", host.machine_id, secops_core::agent::SENSOR_SUFFIX),
        ..host
    }
}

/// CPU seconds used and memory held by this process.
fn usage() -> (f64, u64) {
    // SAFETY: getrusage fills the plain structure it is given; sysconf has no preconditions.
    let (u, page) = unsafe {
        let mut u: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut u);
        (u, libc::sysconf(libc::_SC_PAGESIZE))
    };
    let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    let pages: u64 = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or_default();
    (
        secs(u.ru_utime) + secs(u.ru_stime),
        pages * page.max(0) as u64,
    )
}

/// Heartbeats, and the commands that come back with them.
async fn report(
    t: Arc<Transport>,
    state: PathBuf,
    ring: Option<PathBuf>,
    counts: Arc<Counts>,
    mut policy: String,
) {
    let started = Instant::now();
    let (mut cpu, mut at) = (usage().0, started);
    let mut tick = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    loop {
        tick.tick().await;
        let (now, rss_bytes) = usage();
        let passed = at.elapsed().as_secs_f64().max(1.0);
        let sent = counts.sent.load(Relaxed);
        let hb = Heartbeat {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_s: started.elapsed().as_secs(),
            stats: AgentStats {
                cpu_percent: (now - cpu) / passed * 100.0,
                rss_bytes,
                events_sent: sent,
                buffered: counts.waiting.load(Relaxed),
                dropped: counts.dropped.load(Relaxed),
                collectors: [("sensor".to_owned(), sent)].into(),
                errors: Default::default(),
            },
            policy_version: policy.clone(),
            ..Default::default()
        };
        (cpu, at) = (now, Instant::now());
        match t.heartbeat(&hb).await {
            Ok(r) => {
                identity::mark_contact(&state);
                // A sensor's settings are its own file's; the policy only concerns agents.
                policy = r.policy_version;
                for c in r.commands {
                    tokio::spawn(answer(t.clone(), c, ring.clone()));
                }
            }
            Err(e) if secops_enroll::transport::status_of(&e) == Some(401) => {
                tracing::error!(
                    "the server refused this sensor's identity; it was revoked or the server was reset. Run airgap-sensor setup again with a new token"
                );
            }
            Err(e) => tracing::warn!(error = %e, "heartbeat failed"),
        }
    }
}

async fn answer(t: Arc<Transport>, cmd: Command, ring: Option<PathBuf>) {
    let name = cmd.action.name();
    tracing::info!(command = %cmd.id, action = name, "running command");
    let done = tokio::task::spawn_blocking(move || match (cmd.action, ring) {
        (
            Action::Pcap {
                community_id,
                from,
                to,
            },
            Some(ring),
        ) => packets(&ring, &community_id, &from, &to),
        (Action::Pcap { .. }, None) => bail!("this sensor keeps no packet ring"),
        _ => bail!("this computer runs only the network sensor; {name} needs the agent"),
    })
    .await
    .unwrap_or_else(|e| Err(anyhow::anyhow!("the command crashed: {e}")));
    match done {
        Ok(bytes) => {
            let out = json!({"size": bytes.len()});
            t.answer(&cmd.id, true, out, Some(bytes)).await;
        }
        Err(e) => {
            let out = json!({"error": format!("{e:#}")});
            t.answer(&cmd.id, false, out, None).await;
        }
    }
}

fn packets(ring: &Path, id: &str, from: &str, to: &str) -> anyhow::Result<Vec<u8>> {
    let at = |s: &str| {
        OffsetDateTime::parse(s, &Rfc3339).with_context(|| format!("{s} is not an RFC 3339 time"))
    };
    Ok(secops_ndr::pcap::flow(ring, id, at(from)?, at(to)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingest_objects_carry_kind_fields_and_time() {
        let mut e = Event::new("sensor", "s1", "conn");
        e.kind = "ndr.conn".into();
        e.src_ip = Some("10.0.0.5".into());
        e.fields.insert("network.community_id".into(), "1:x".into());
        let v = ingest_object(&e);
        assert_eq!(v["kind"], "ndr.conn");
        assert_eq!(v["fields"]["network.community_id"], "1:x");
        assert_eq!(v["src_ip"], "10.0.0.5");
        // The SOC's ingest reads it back into the same event.
        let back =
            secops_ingest::events_from_json(&Value::Array(vec![v]), OffsetDateTime::now_utc())
                .unwrap();
        assert_eq!(back[0].kind, "ndr.conn");
        assert_eq!(back[0].host, "s1");
        assert_eq!(back[0].src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(back[0].fields["network.community_id"], "1:x");
        assert_eq!(
            back[0].time,
            e.time.replace_nanosecond(e.time.nanosecond()).unwrap()
        );
    }
}
