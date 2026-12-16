//! Network glue: the NetFlow/IPFIX UDP collector feeding the pipeline.
//! The analytics themselves live in secops-ndr; `App` runs them beside UEBA.

use crate::config;
use secops_core::Event;
use secops_ingest::ListenerStats;
use secops_ndr::netflow::{FlowCollector, NetflowConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub struct NetflowListener {
    pub task: JoinHandle<()>,
    pub local_addr: SocketAddr,
    pub stats: Arc<ListenerStats>,
}

/// Binds the collector when `ndr.netflow` is on. Each datagram is decoded
/// with templates cached per exporter and observation domain; the events go
/// to the same pipeline as every other source.
pub async fn spawn_netflow(
    cfg: &config::Ndr,
    tx: mpsc::Sender<Event>,
) -> anyhow::Result<Option<NetflowListener>> {
    if !cfg.netflow {
        return Ok(None);
    }
    let sock = UdpSocket::bind(cfg.netflow_udp)
        .await
        .map_err(|e| anyhow::anyhow!("binding the NetFlow listener on {}: {e}", cfg.netflow_udp))?;
    let local_addr = sock.local_addr()?;
    let stats = Arc::new(ListenerStats::new("netflow-udp"));
    let st = stats.clone();
    let mut collector = FlowCollector::new(NetflowConfig {
        sample_rate: cfg.netflow_sample_rate,
    });
    tracing::info!(proto = "netflow-udp", addr = %local_addr, "listening");
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    st.error();
                    tracing::warn!(error = %e, "netflow receive failed");
                    continue;
                }
            };
            let malformed = collector.stats.malformed;
            let events = collector.decode(peer.ip(), &buf[..n]);
            if collector.stats.malformed > malformed {
                st.error();
            }
            for e in events {
                if tx.send(e).await.is_err() {
                    return;
                }
                st.event();
            }
        }
    });
    Ok(Some(NetflowListener {
        task,
        local_addr,
        stats,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_collector_turns_datagrams_into_flow_events() {
        let cfg = config::Ndr {
            netflow: true,
            netflow_udp: "127.0.0.1:0".parse().unwrap(),
            ..config::Ndr::default()
        };
        let (tx, mut rx) = mpsc::channel(16);
        let l = spawn_netflow(&cfg, tx).await.unwrap().unwrap();
        // One NetFlow v5 record.
        let mut d = vec![0, 5, 0, 1];
        d.extend_from_slice(&1000u32.to_be_bytes());
        d.extend_from_slice(&1_800_000_000u32.to_be_bytes());
        d.extend_from_slice(&[0; 12]);
        let mut r = vec![10, 0, 0, 5, 8, 8, 8, 8, 0, 0, 0, 0, 0, 1, 0, 2];
        r.extend_from_slice(&1u32.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&900u32.to_be_bytes());
        r.extend_from_slice(&950u32.to_be_bytes());
        r.extend_from_slice(&[0x13, 0x88, 0, 53, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        d.extend(r);
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&d, l.local_addr).await.unwrap();
        let e = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(e.kind, "ndr.flow");
        assert_eq!(e.host, "127.0.0.1");
        assert_eq!(e.fields["destination.port"], "53");
        assert_eq!(l.stats.snapshot().events, 1);
        l.task.abort();
        let off = config::Ndr::default();
        assert!(
            spawn_netflow(&off, mpsc::channel(1).0)
                .await
                .unwrap()
                .is_none()
        );
    }
}
