//! New connections and listeners, by polling socket diagnostics and mapping
//! socket inodes to processes through their descriptors.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;

use secops_core::Event;

use crate::collect::Shared;
use crate::events;
use crate::netlink::{NetlinkSocket, SockEntry, TCP_ESTABLISHED, dump_sockets};
use crate::proc::ProcessTable;

pub const NAME: &str = "network";

pub trait SockSource: Send {
    fn dump(&mut self) -> io::Result<Vec<SockEntry>>;
}

pub struct SockDiag {
    sock: NetlinkSocket,
}

impl SockDiag {
    pub fn open() -> io::Result<SockDiag> {
        Ok(SockDiag {
            sock: NetlinkSocket::sock_diag()?,
        })
    }
}

impl SockSource for SockDiag {
    fn dump(&mut self) -> io::Result<Vec<SockEntry>> {
        dump_sockets(&self.sock)
    }
}

/// Remembers what the last poll saw, so only new sockets are reported.
#[derive(Default)]
pub struct NetTracker {
    seen: HashSet<SockEntry>,
    owners: HashMap<u64, u32>,
}

fn loopback_pair(s: &SockEntry) -> bool {
    s.local.is_loopback() && s.remote.is_loopback()
}

impl NetTracker {
    /// Events for sockets that were not there last time.
    pub fn poll(&mut self, entries: Vec<SockEntry>, table: &mut ProcessTable) -> Vec<Event> {
        let listening: HashSet<(u8, u16)> = entries
            .iter()
            .filter(|s| s.is_listener())
            .map(|s| (s.proto, s.local_port))
            .collect();
        let current: HashSet<SockEntry> = entries.into_iter().collect();
        let mut fresh: Vec<&SockEntry> = current
            .iter()
            .filter(|s| !self.seen.contains(*s) && s.inode != 0)
            // Local chatter between services on one host is noise here.
            .filter(|s| s.is_listener() || !loopback_pair(s))
            .filter(|s| {
                s.is_listener() || s.state == TCP_ESTABLISHED || s.remote != unspecified(s.local)
            })
            .collect();
        fresh.sort_by_key(|s| (!s.is_listener(), (*s).clone()));
        if fresh.iter().any(|s| !self.owners.contains_key(&s.inode)) {
            self.rescan_owners(&table.fs);
        }
        let mut out = Vec::new();
        for s in fresh {
            let owner = self
                .owners
                .get(&s.inode)
                .copied()
                .and_then(|pid| table.get(pid).cloned().or_else(|| table.observe(pid)));
            let inbound = listening.contains(&(s.proto, s.local_port));
            out.push(events::network(s, inbound, owner.as_ref()));
        }
        self.seen = current;
        out
    }

    fn rescan_owners(&mut self, fs: &crate::proc::ProcFs) {
        self.owners.clear();
        for pid in fs.pids() {
            for inode in fs.socket_inodes(pid) {
                self.owners.entry(inode).or_insert(pid);
            }
        }
    }
}

fn unspecified(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

pub fn step(shared: &Shared, src: &mut dyn SockSource, tracker: &mut NetTracker) -> io::Result<()> {
    let policy = shared.policy();
    let secs = policy.telemetry.network_poll_secs.clamp(1, 300);
    if policy.telemetry.network {
        let entries = src.dump()?;
        let evs = tracker.poll(entries, &mut shared.table());
        for e in evs {
            shared.sink.send(NAME, e);
        }
    }
    for _ in 0..secs {
        if shared.stopping() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{TCP_CLOSE, TCP_LISTEN};
    use crate::proc::fake::FakeProc;

    fn sock(proto: u8, state: u8, l: &str, lp: u16, r: &str, rp: u16, inode: u64) -> SockEntry {
        SockEntry {
            proto,
            state,
            local: l.parse().unwrap(),
            local_port: lp,
            remote: r.parse().unwrap(),
            remote_port: rp,
            uid: 0,
            inode,
        }
    }

    #[test]
    fn only_new_sockets_are_reported_with_owner_and_direction() {
        let f = FakeProc::new();
        f.add(10, 1, "/usr/sbin/sshd", &["sshd"], 0, 10);
        f.add(20, 1, "/usr/bin/bash", &["bash"], 33, 20);
        f.add_socket(10, 3, 100);
        f.add_socket(10, 4, 101);
        f.add_socket(20, 5, 102);
        let mut table = ProcessTable::new(f.fs(), "agent-1", 1 << 20);
        let mut t = NetTracker::default();
        let listen = sock(6, TCP_LISTEN, "0.0.0.0", 22, "0.0.0.0", 0, 100);
        let inbound = sock(
            6,
            TCP_ESTABLISHED,
            "10.0.0.5",
            22,
            "198.51.100.7",
            50000,
            101,
        );
        let first = t.poll(vec![listen.clone(), inbound.clone()], &mut table);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].action.as_deref(), Some("listen"));
        assert_eq!(first[0].get("process").as_deref(), Some("sshd"));
        assert_eq!(
            first[1].get("network.direction").as_deref(),
            Some("inbound")
        );

        let out = sock(
            6,
            TCP_ESTABLISHED,
            "10.0.0.5",
            41000,
            "203.0.113.9",
            4444,
            102,
        );
        let lo = sock(
            6,
            TCP_ESTABLISHED,
            "127.0.0.1",
            41001,
            "127.0.0.1",
            5432,
            103,
        );
        let udp_bound = sock(17, TCP_CLOSE, "0.0.0.0", 5353, "0.0.0.0", 0, 104);
        let second = t.poll(vec![listen, inbound, out, lo, udp_bound], &mut table);
        assert_eq!(second.len(), 2, "{second:?}");
        let conn = second
            .iter()
            .find(|e| e.action.as_deref() == Some("connection_open"))
            .unwrap();
        assert_eq!(conn.get("network.direction").as_deref(), Some("outbound"));
        assert_eq!(conn.get("process").as_deref(), Some("bash"));
        assert_eq!(conn.dst_ip.as_deref(), Some("203.0.113.9"));
        assert!(conn.get("network.community_id").unwrap().starts_with("1:"));
        assert!(
            second
                .iter()
                .any(|e| e.get("network.transport").as_deref() == Some("udp"))
        );
    }
}
