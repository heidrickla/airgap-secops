//! Syslog listeners on UDP and TCP.

use crate::stats::ListenerStats;
use crate::syslog::{Framer, parse_syslog};
use secops_core::Event;
use std::net::SocketAddr;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

/// Limits that keep a bad sender from exhausting memory.
#[derive(Debug, Clone)]
pub struct ListenerConfig {
    /// Largest accepted message in bytes; bigger ones are counted as errors.
    pub max_message_size: usize,
    /// Most TCP connections served at once; extra ones are closed at accept.
    pub max_connections: usize,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        ListenerConfig {
            max_message_size: 64 * 1024,
            max_connections: 512,
        }
    }
}

/// A running listener: where it bound, its counters, and a way to stop it.
pub struct ListenerHandle {
    pub local_addr: SocketAddr,
    pub stats: Arc<ListenerStats>,
    task: JoinHandle<()>,
}

impl ListenerHandle {
    pub(crate) fn new(
        local_addr: SocketAddr,
        stats: Arc<ListenerStats>,
        task: JoinHandle<()>,
    ) -> Self {
        ListenerHandle {
            local_addr,
            stats,
            task,
        }
    }

    /// Stops accepting and receiving. Open TCP connections end with their tasks.
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Receives syslog datagrams on `addr` and sends one [`Event`] per datagram.
pub async fn spawn_syslog_udp(
    addr: SocketAddr,
    tx: mpsc::Sender<Event>,
    cfg: ListenerConfig,
) -> std::io::Result<ListenerHandle> {
    let sock = UdpSocket::bind(addr).await?;
    let local = sock.local_addr()?;
    let stats = Arc::new(ListenerStats::new("syslog-udp"));
    let st = stats.clone();
    let task = tokio::spawn(async move {
        // One spare byte tells a truncated datagram from one that exactly fits.
        let mut buf = vec![0u8; cfg.max_message_size + 1];
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("syslog udp receive failed: {e}");
                    st.error();
                    continue;
                }
            };
            if n > cfg.max_message_size {
                st.error();
                continue;
            }
            let now = OffsetDateTime::now_utc();
            let ev = parse_syslog(&buf[..n], now).into_event(Some(peer.ip()), now);
            if tx.send(ev).await.is_err() {
                break;
            }
            st.event();
        }
    });
    Ok(ListenerHandle::new(local, stats, task))
}

/// Accepts syslog TCP connections on `addr`, octet-counted or newline-framed.
pub async fn spawn_syslog_tcp(
    addr: SocketAddr,
    tx: mpsc::Sender<Event>,
    cfg: ListenerConfig,
) -> std::io::Result<ListenerHandle> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let stats = Arc::new(ListenerStats::new("syslog-tcp"));
    let st = stats.clone();
    let slots = Arc::new(Semaphore::new(cfg.max_connections));
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("syslog tcp accept failed: {e}");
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
                let mut framer = Framer::new(max);
                let mut chunk = vec![0u8; 16 * 1024];
                loop {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let frames = match framer.push(&chunk[..n]) {
                        Ok(f) => f,
                        Err(_) => {
                            st.error();
                            break;
                        }
                    };
                    for frame in frames {
                        let now = OffsetDateTime::now_utc();
                        let ev = parse_syslog(&frame, now).into_event(Some(peer.ip()), now);
                        if tx.send(ev).await.is_err() {
                            return;
                        }
                        st.event();
                    }
                }
            });
        }
    });
    Ok(ListenerHandle::new(local, stats, task))
}
