//! GELF over UDP (chunked, gzip or zlib) and TCP (null-byte framed).

use crate::IngestError;
use crate::fields::{flatten_into, parse_severity, parse_time, value_text};
use crate::listener::ListenerHandle;
use crate::stats::ListenerStats;
use flate2::read::{GzDecoder, ZlibDecoder};
use secops_core::{Event, Severity};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

/// Limits for the GELF listeners.
#[derive(Debug, Clone)]
pub struct GelfConfig {
    /// Largest message after decompression, and largest reassembled chunk set.
    pub max_message_size: usize,
    /// Most chunks one message may use (the GELF spec allows 128).
    pub max_chunks: usize,
    /// How long an incomplete chunked message waits for its missing chunks.
    pub chunk_timeout: Duration,
    /// Most incomplete messages held at once.
    pub max_pending: usize,
    /// Most TCP connections served at once.
    pub max_connections: usize,
}

impl Default for GelfConfig {
    fn default() -> Self {
        GelfConfig {
            max_message_size: 1024 * 1024,
            max_chunks: 128,
            chunk_timeout: Duration::from_secs(5),
            max_pending: 1024,
            max_connections: 512,
        }
    }
}

const CHUNK_MAGIC: [u8; 2] = [0x1e, 0x0f];
const CHUNK_HEADER: usize = 12;

struct Pending {
    first_seen: Instant,
    count: u8,
    parts: Vec<Option<Vec<u8>>>,
    bytes: usize,
}

/// Collects GELF UDP chunks into whole messages, dropping stale or oversized sets.
pub struct Reassembler {
    cfg: GelfConfig,
    pending: HashMap<[u8; 8], Pending>,
}

impl Reassembler {
    pub fn new(cfg: GelfConfig) -> Self {
        Reassembler {
            cfg,
            pending: HashMap::new(),
        }
    }

    /// Number of messages still waiting for chunks.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Feeds one datagram. Returns the complete (still compressed) payload when
    /// this was a plain datagram or the last missing chunk.
    pub fn add(&mut self, datagram: &[u8], now: Instant) -> Result<Option<Vec<u8>>, IngestError> {
        let timeout = self.cfg.chunk_timeout;
        self.pending
            .retain(|_, p| now.duration_since(p.first_seen) < timeout);
        if !datagram.starts_with(&CHUNK_MAGIC) {
            return Ok(Some(datagram.to_vec()));
        }
        if datagram.len() <= CHUNK_HEADER {
            return Err(IngestError::Invalid("gelf chunk too short".into()));
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&datagram[2..10]);
        let (seq, count) = (datagram[10], datagram[11]);
        let payload = &datagram[CHUNK_HEADER..];
        if count == 0 || count as usize > self.cfg.max_chunks || seq >= count {
            return Err(IngestError::Invalid(
                "gelf chunk numbering out of range".into(),
            ));
        }
        if !self.pending.contains_key(&id) && self.pending.len() >= self.cfg.max_pending {
            return Err(IngestError::Invalid(
                "too many incomplete gelf messages".into(),
            ));
        }
        let entry = self.pending.entry(id).or_insert_with(|| Pending {
            first_seen: now,
            count,
            parts: vec![None; count as usize],
            bytes: 0,
        });
        if entry.count != count {
            self.pending.remove(&id);
            return Err(IngestError::Invalid("gelf chunk count changed".into()));
        }
        if entry.parts[seq as usize].is_none() {
            entry.bytes += payload.len();
            entry.parts[seq as usize] = Some(payload.to_vec());
        }
        if entry.bytes > self.cfg.max_message_size {
            self.pending.remove(&id);
            return Err(IngestError::Invalid("gelf message too large".into()));
        }
        if entry.parts.iter().all(Option::is_some) {
            let done = self.pending.remove(&id).expect("entry was just used");
            let mut out = Vec::with_capacity(done.bytes);
            for part in done.parts.into_iter().flatten() {
                out.extend_from_slice(&part);
            }
            return Ok(Some(out));
        }
        Ok(None)
    }
}

/// Inflates gzip or zlib payloads by their magic bytes; plain JSON passes through.
/// Output is capped so a compression bomb cannot exhaust memory.
pub fn decode_payload(data: &[u8], max: usize) -> Result<Vec<u8>, IngestError> {
    let limit = max as u64 + 1;
    let mut out = Vec::new();
    let read = if data.starts_with(&[0x1f, 0x8b]) {
        GzDecoder::new(data).take(limit).read_to_end(&mut out)
    } else if data.len() > 2 && data[0] == 0x78 && matches!(data[1], 0x01 | 0x5e | 0x9c | 0xda) {
        ZlibDecoder::new(data).take(limit).read_to_end(&mut out)
    } else {
        if data.len() > max {
            return Err(IngestError::Invalid("gelf message too large".into()));
        }
        return Ok(data.to_vec());
    };
    read.map_err(|e| IngestError::Invalid(format!("gelf decompression failed: {e}")))?;
    if out.len() > max {
        return Err(IngestError::Invalid("gelf message too large".into()));
    }
    Ok(out)
}

/// Turns one GELF JSON document into an event. `peer` names the host when the message has none.
pub fn event_from_gelf(
    json: &[u8],
    peer: Option<IpAddr>,
    now: OffsetDateTime,
) -> Result<Event, IngestError> {
    let v: Value = serde_json::from_slice(json)
        .map_err(|e| IngestError::Invalid(format!("gelf json: {e}")))?;
    let Value::Object(obj) = &v else {
        return Err(IngestError::Invalid("gelf message is not an object".into()));
    };
    let host = obj
        .get("host")
        .map(value_text)
        .filter(|h| !h.is_empty())
        .or_else(|| peer.map(|p| p.to_string()))
        .unwrap_or_else(|| "unknown".to_owned());
    let short = obj.get("short_message").or_else(|| obj.get("message"));
    let message = short.map(value_text).unwrap_or_default();
    let mut ev = Event::new("gelf", &host, &message);
    ev.kind = "gelf".to_owned();
    ev.received = now;
    ev.time = obj.get("timestamp").and_then(parse_time).unwrap_or(now);
    ev.severity = obj
        .get("level")
        .and_then(|l| parse_severity(&value_text(l)))
        .unwrap_or(Severity::Info);
    let mut extra = std::collections::BTreeMap::new();
    for (k, child) in obj {
        match k.as_str() {
            "version" | "host" | "short_message" | "message" | "timestamp" | "level" | "_id" => {}
            "full_message" => {
                ev.fields.insert("full_message".into(), value_text(child));
            }
            "facility" => {
                ev.fields.insert("facility".into(), value_text(child));
            }
            other => flatten_into(
                other.strip_prefix('_').unwrap_or(other),
                child,
                &mut extra,
                0,
            ),
        }
    }
    ev.process = ["application_name", "program", "process_name", "app"]
        .iter()
        .find_map(|k| extra.get(*k).cloned())
        .or_else(|| ev.fields.get("facility").cloned());
    ev.fields.extend(extra);
    Ok(ev)
}

/// Receives GELF datagrams (chunked or whole, compressed or plain).
pub async fn spawn_gelf_udp(
    addr: SocketAddr,
    tx: mpsc::Sender<Event>,
    cfg: GelfConfig,
) -> std::io::Result<ListenerHandle> {
    let sock = UdpSocket::bind(addr).await?;
    let local = sock.local_addr()?;
    let stats = Arc::new(ListenerStats::new("gelf-udp"));
    let st = stats.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut reasm = Reassembler::new(cfg.clone());
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("gelf udp receive failed: {e}");
                    st.error();
                    continue;
                }
            };
            let whole = match reasm.add(&buf[..n], Instant::now()) {
                Ok(Some(w)) => w,
                Ok(None) => continue,
                Err(e) => {
                    tracing::debug!("gelf udp: {e}");
                    st.error();
                    continue;
                }
            };
            let ev = decode_payload(&whole, cfg.max_message_size)
                .and_then(|j| event_from_gelf(&j, Some(peer.ip()), OffsetDateTime::now_utc()));
            match ev {
                Ok(ev) => {
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                    st.event();
                }
                Err(e) => {
                    tracing::debug!("gelf udp: {e}");
                    st.error();
                }
            }
        }
    });
    Ok(ListenerHandle::new(local, stats, task))
}

/// Accepts GELF TCP connections; messages end with a null byte.
pub async fn spawn_gelf_tcp(
    addr: SocketAddr,
    tx: mpsc::Sender<Event>,
    cfg: GelfConfig,
) -> std::io::Result<ListenerHandle> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let stats = Arc::new(ListenerStats::new("gelf-tcp"));
    let st = stats.clone();
    let slots = Arc::new(Semaphore::new(cfg.max_connections));
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("gelf tcp accept failed: {e}");
                    st.error();
                    continue;
                }
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                st.error();
                continue;
            };
            let (tx, st, max) = (tx.clone(), st.clone(), cfg.max_message_size);
            tokio::spawn(async move {
                let _permit = permit;
                let mut pending: Vec<u8> = Vec::new();
                let mut chunk = vec![0u8; 16 * 1024];
                loop {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    for &b in &chunk[..n] {
                        if b != 0 {
                            pending.push(b);
                            if pending.len() > max {
                                st.error();
                                return;
                            }
                            continue;
                        }
                        if pending.is_empty() {
                            continue;
                        }
                        let doc = std::mem::take(&mut pending);
                        let ev = decode_payload(&doc, max).and_then(|j| {
                            event_from_gelf(&j, Some(peer.ip()), OffsetDateTime::now_utc())
                        });
                        match ev {
                            Ok(ev) => {
                                if tx.send(ev).await.is_err() {
                                    return;
                                }
                                st.event();
                            }
                            Err(_) => st.error(),
                        }
                    }
                }
            });
        }
    });
    Ok(ListenerHandle::new(local, stats, task))
}
