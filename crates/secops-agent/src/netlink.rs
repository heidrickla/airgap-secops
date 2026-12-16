//! Netlink: the process connector (CN_PROC) and socket diagnostics
//! (SOCK_DIAG). Message parsing is pure and tested on byte buffers; the
//! socket wrappers are thin and need root at run time.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;

const NETLINK_CONNECTOR: i32 = 11;
const NETLINK_SOCK_DIAG: i32 = 4;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const CN_MSG_LEN: usize = 20;

pub const PROC_EVENT_FORK: u32 = 0x1;
pub const PROC_EVENT_EXEC: u32 = 0x2;
pub const PROC_EVENT_EXIT: u32 = 0x8000_0000;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_LISTEN: u8 = 10;
/// UDP sockets that are bound but not connected report this state.
pub const TCP_CLOSE: u8 = 7;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Splits a netlink datagram into (type, payload) messages.
pub fn messages(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + NLMSG_HDRLEN <= buf.len() {
        let Some(len) = u32_at(buf, at).map(|l| l as usize) else {
            break;
        };
        if len < NLMSG_HDRLEN || at + len > buf.len() {
            break;
        }
        let kind = u16_at(buf, at + 4).unwrap_or(0);
        out.push((kind, &buf[at + NLMSG_HDRLEN..at + len]));
        at += (len + 3) & !3;
    }
    out
}

fn header(len: usize, kind: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(len);
    h.extend_from_slice(&(len as u32).to_ne_bytes());
    h.extend_from_slice(&kind.to_ne_bytes());
    h.extend_from_slice(&flags.to_ne_bytes());
    h.extend_from_slice(&seq.to_ne_bytes());
    h.extend_from_slice(&0u32.to_ne_bytes());
    h
}

/// A process connector event the agent acts on.
#[derive(Debug, Clone, PartialEq)]
pub enum ProcEvent {
    Exec {
        pid: u32,
    },
    /// `code` is the exit status, `signal` the killing signal, if any.
    Exit {
        pid: u32,
        code: i32,
        signal: i32,
    },
}

/// Parses the process events in one netlink datagram. Thread events (pid
/// differs from tgid) and forks are dropped: a process is reported when it
/// execs, and its threads are not processes.
pub fn parse_proc_events(buf: &[u8]) -> Vec<ProcEvent> {
    let mut out = Vec::new();
    for (kind, payload) in messages(buf) {
        if kind == NLMSG_ERROR || payload.len() < CN_MSG_LEN {
            continue;
        }
        // cn_msg: idx, val, seq, ack, len (u16), flags (u16).
        if u32_at(payload, 0) != Some(CN_IDX_PROC) || u32_at(payload, 4) != Some(CN_VAL_PROC) {
            continue;
        }
        let ev = &payload[CN_MSG_LEN..];
        // proc_event: what, cpu, timestamp_ns (u64), then the union.
        let Some(what) = u32_at(ev, 0) else { continue };
        let data = 16;
        match what {
            PROC_EVENT_EXEC => {
                if let (Some(pid), Some(tgid)) = (u32_at(ev, data), u32_at(ev, data + 4))
                    && pid == tgid
                {
                    out.push(ProcEvent::Exec { pid });
                }
            }
            PROC_EVENT_EXIT => {
                if let (Some(pid), Some(tgid), Some(status)) =
                    (u32_at(ev, data), u32_at(ev, data + 4), u32_at(ev, data + 8))
                    && pid == tgid
                {
                    let status = status as i32;
                    out.push(ProcEvent::Exit {
                        pid,
                        code: (status >> 8) & 0xff,
                        signal: status & 0x7f,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// The subscribe message for the process connector.
pub fn proc_listen_message() -> Vec<u8> {
    let len = NLMSG_HDRLEN + CN_MSG_LEN + 4;
    // NLMSG_DONE is what the kernel expects as the type of connector messages.
    let mut m = header(len, NLMSG_DONE, 0, 0);
    m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // ack
    m.extend_from_slice(&4u16.to_ne_bytes()); // len
    m.extend_from_slice(&0u16.to_ne_bytes()); // flags
    m.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    m
}

/// One socket from a SOCK_DIAG dump.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SockEntry {
    /// 6 for TCP, 17 for UDP.
    pub proto: u8,
    pub state: u8,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub uid: u32,
    pub inode: u64,
}

impl SockEntry {
    pub fn is_listener(&self) -> bool {
        match self.proto {
            6 => self.state == TCP_LISTEN,
            _ => self.state == TCP_CLOSE && self.remote_port == 0,
        }
    }
}

/// A dump request for one family and protocol over the given state mask.
pub fn diag_request(family: u8, proto: u8, states: u32, seq: u32) -> Vec<u8> {
    let len = NLMSG_HDRLEN + 56;
    let mut m = header(len, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, seq);
    m.push(family);
    m.push(proto);
    m.push(0); // ext
    m.push(0); // pad
    m.extend_from_slice(&states.to_ne_bytes());
    m.extend_from_slice(&[0u8; 48]); // inet_diag_sockid: match everything
    m
}

/// Parses `inet_diag_msg` records. Returns the sockets and whether the dump
/// finished in this datagram.
pub fn parse_diag(buf: &[u8], proto: u8) -> (Vec<SockEntry>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (kind, p) in messages(buf) {
        match kind {
            NLMSG_DONE | NLMSG_ERROR => done = true,
            SOCK_DIAG_BY_FAMILY if p.len() >= 72 => {
                let family = p[0];
                let state = p[1];
                // id: sport (be16) at 4, dport at 6, src at 8 (16), dst at 24 (16).
                let sport = u16::from_be_bytes([p[4], p[5]]);
                let dport = u16::from_be_bytes([p[6], p[7]]);
                let addr = |at: usize| -> IpAddr {
                    if family == libc::AF_INET as u8 {
                        IpAddr::V4(Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]))
                    } else {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(&p[at..at + 16]);
                        let v6 = Ipv6Addr::from(a);
                        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
                    }
                };
                out.push(SockEntry {
                    proto,
                    state,
                    local: addr(8),
                    local_port: sport,
                    remote: addr(24),
                    remote_port: dport,
                    uid: u32_at(p, 64).unwrap_or(0),
                    inode: u64::from(u32_at(p, 68).unwrap_or(0)),
                });
            }
            _ => {}
        }
    }
    (out, done)
}

/// A raw netlink socket.
pub struct NetlinkSocket {
    fd: OwnedFd,
}

impl NetlinkSocket {
    fn open(protocol: i32, groups: u32) -> io::Result<NetlinkSocket> {
        // SAFETY: plain socket(2); the result is checked before use.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a fresh descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: sockaddr_nl is plain data; zeroed is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = groups;
        // SAFETY: addr is a valid sockaddr_nl of the given size.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(NetlinkSocket { fd })
    }

    /// Subscribed to process events; needs CAP_NET_ADMIN.
    pub fn proc_connector() -> io::Result<NetlinkSocket> {
        let s = Self::open(NETLINK_CONNECTOR, CN_IDX_PROC)?;
        s.send(&proc_listen_message())?;
        // A large receive buffer rides out exec storms (package upgrades).
        let size: libc::c_int = 4 * 1024 * 1024;
        // SAFETY: setsockopt with a c_int value of the stated size.
        unsafe {
            libc::setsockopt(
                s.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as u32,
            );
        }
        Ok(s)
    }

    pub fn sock_diag() -> io::Result<NetlinkSocket> {
        Self::open(NETLINK_SOCK_DIAG, 0)
    }

    pub fn send(&self, msg: &[u8]) -> io::Result<()> {
        // SAFETY: sockaddr_nl zeroed addresses the kernel (pid 0).
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: msg and addr are valid for the lengths given.
        let rc = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Waits up to `timeout_ms` for a datagram; `Ok(0)` on timeout.
    pub fn recv(&self, buf: &mut [u8], timeout_ms: i32) -> io::Result<usize> {
        if !crate::sys::readable(self.fd.as_raw_fd(), timeout_ms)? {
            return Ok(0);
        }
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

/// Dumps TCP (established and listening) and UDP sockets of both families.
pub fn dump_sockets(sock: &NetlinkSocket) -> io::Result<Vec<SockEntry>> {
    let mut all = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let tcp_states = (1 << TCP_ESTABLISHED) | (1 << TCP_LISTEN);
    let mut seq = 0;
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for (proto, states) in [(6u8, tcp_states), (17u8, u32::MAX)] {
            seq += 1;
            sock.send(&diag_request(family, proto, states, seq))?;
            loop {
                let n = sock.recv(&mut buf, 2000)?;
                if n == 0 {
                    break;
                }
                let (entries, done) = parse_diag(&buf[..n], proto);
                all.extend(entries);
                if done {
                    break;
                }
            }
        }
    }
    all.sort();
    all.dedup();
    Ok(all)
}

#[cfg(test)]
pub mod fixtures {
    //! Byte buffers as the kernel sends them.
    use super::*;

    pub fn proc_event(what: u32, data: &[u32]) -> Vec<u8> {
        let mut ev = Vec::new();
        ev.extend_from_slice(&what.to_ne_bytes());
        ev.extend_from_slice(&0u32.to_ne_bytes());
        ev.extend_from_slice(&123u64.to_ne_bytes());
        for d in data {
            ev.extend_from_slice(&d.to_ne_bytes());
        }
        let len = NLMSG_HDRLEN + CN_MSG_LEN + ev.len();
        let mut m = header(len, NLMSG_DONE, 0, 1);
        m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
        m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
        m.extend_from_slice(&[0u8; 8]);
        m.extend_from_slice(&(ev.len() as u16).to_ne_bytes());
        m.extend_from_slice(&0u16.to_ne_bytes());
        m.extend_from_slice(&ev);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
        m
    }

    /// One `inet_diag_msg` for `s` in the given address family.
    pub fn diag_msg(family: u8, s: &SockEntry) -> Vec<u8> {
        let (state, src, sport, dst, dport, uid) = (
            s.state,
            s.local,
            s.local_port,
            s.remote,
            s.remote_port,
            s.uid,
        );
        let inode = s.inode as u32;
        let mut p = vec![family, state, 0, 0];
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        for a in [src, dst] {
            let mut b = [0u8; 16];
            match a {
                IpAddr::V4(v) => b[..4].copy_from_slice(&v.octets()),
                IpAddr::V6(v) => b.copy_from_slice(&v.octets()),
            }
            p.extend_from_slice(&b);
        }
        p.extend_from_slice(&0u32.to_ne_bytes()); // if
        p.extend_from_slice(&[0u8; 8]); // cookie
        p.extend_from_slice(&[0u8; 12]); // expires, rqueue, wqueue
        p.extend_from_slice(&uid.to_ne_bytes());
        p.extend_from_slice(&inode.to_ne_bytes());
        let mut m = header(NLMSG_HDRLEN + p.len(), SOCK_DIAG_BY_FAMILY, 2, 1);
        m.extend_from_slice(&p);
        m
    }

    pub fn done() -> Vec<u8> {
        let mut m = header(NLMSG_HDRLEN + 4, NLMSG_DONE, 2, 1);
        m.extend_from_slice(&0u32.to_ne_bytes());
        m
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn exec_and_exit_events_parse_and_threads_and_forks_are_dropped() {
        let mut buf = proc_event(PROC_EVENT_FORK, &[1, 1, 500, 500]);
        buf.extend(proc_event(PROC_EVENT_EXEC, &[500, 500]));
        buf.extend(proc_event(PROC_EVENT_EXEC, &[501, 500])); // a thread
        buf.extend(proc_event(PROC_EVENT_EXIT, &[500, 500, 0x0100, 17, 1, 1]));
        buf.extend(proc_event(PROC_EVENT_EXIT, &[502, 502, 9, 17, 1, 1]));
        assert_eq!(
            parse_proc_events(&buf),
            vec![
                ProcEvent::Exec { pid: 500 },
                ProcEvent::Exit {
                    pid: 500,
                    code: 1,
                    signal: 0
                },
                ProcEvent::Exit {
                    pid: 502,
                    code: 0,
                    signal: 9
                },
            ]
        );
        assert!(parse_proc_events(&[1, 2, 3]).is_empty());
        let truncated = &proc_event(PROC_EVENT_EXEC, &[500, 500])[..30];
        assert!(parse_proc_events(truncated).is_empty());
    }

    #[test]
    fn the_listen_message_is_a_well_formed_connector_message() {
        let m = proc_listen_message();
        assert_eq!(m.len(), 40);
        assert_eq!(u32_at(&m, 0), Some(40));
        assert_eq!(u32_at(&m, 16), Some(CN_IDX_PROC));
        assert_eq!(u32_at(&m, 36), Some(PROC_CN_MCAST_LISTEN));
    }

    #[test]
    fn diag_dumps_parse_both_families_and_mapped_addresses() {
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut buf = diag_msg(
            libc::AF_INET as u8,
            &SockEntry {
                proto: 6,
                state: TCP_ESTABLISHED,
                local: v4("10.0.0.5"),
                local_port: 51000,
                remote: v4("203.0.113.9"),
                remote_port: 443,
                uid: 33,
                inode: 9001,
            },
        );
        buf.extend(diag_msg(
            libc::AF_INET6 as u8,
            &SockEntry {
                proto: 6,
                state: TCP_LISTEN,
                local: v4("::ffff:10.0.0.5"),
                local_port: 22,
                remote: v4("::"),
                remote_port: 0,
                uid: 0,
                inode: 9002,
            },
        ));
        buf.extend(diag_msg(
            libc::AF_INET6 as u8,
            &SockEntry {
                proto: 6,
                state: TCP_CLOSE,
                local: v4("fd00::1"),
                local_port: 53,
                remote: v4("::"),
                remote_port: 0,
                uid: 0,
                inode: 9003,
            },
        ));
        let (entries, finished) = parse_diag(&buf, 6);
        assert!(!finished);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].remote, v4("203.0.113.9"));
        assert_eq!(
            (entries[0].local_port, entries[0].inode, entries[0].uid),
            (51000, 9001, 33)
        );
        assert_eq!(entries[1].local, v4("10.0.0.5"), "v4-mapped becomes v4");
        assert!(entries[1].is_listener() && !entries[0].is_listener());
        let (udp, _) = parse_diag(&buf[buf.len() - 88..], 17);
        assert!(udp[0].is_listener());
        let (none, finished) = parse_diag(&done(), 6);
        assert!(none.is_empty() && finished);
        let req = diag_request(libc::AF_INET as u8, 6, 0x402, 7);
        assert_eq!(req.len(), 72);
        assert_eq!(u16_at(&req, 4), Some(SOCK_DIAG_BY_FAMILY));
    }
}
