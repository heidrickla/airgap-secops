//! Live capture on Linux with AF_PACKET: a TPACKET_V3 memory-mapped ring when
//! the kernel offers it, plain `recvfrom` otherwise. Needs CAP_NET_RAW (and
//! CAP_NET_ADMIN for promiscuous mode); nothing here runs in the tests beyond
//! failing cleanly.

#[cfg(not(target_os = "linux"))]
use crate::NdrError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureConfig {
    pub interface: String,
    /// Bytes kept per packet; longer packets are truncated.
    pub snaplen: u32,
    pub promiscuous: bool,
    /// TPACKET_V3 block size and count: 64 blocks of 1 MiB by default.
    pub block_size: u32,
    pub blocks: u32,
}

impl CaptureConfig {
    pub fn new(interface: &str) -> Self {
        CaptureConfig {
            interface: interface.to_owned(),
            snaplen: 65535,
            promiscuous: false,
            block_size: 1 << 20,
            blocks: 64,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct KernelStats {
    pub packets: u64,
    pub drops: u64,
}

#[cfg(target_os = "linux")]
pub use linux::LiveCapture;

#[cfg(not(target_os = "linux"))]
pub struct LiveCapture;

#[cfg(not(target_os = "linux"))]
impl LiveCapture {
    pub fn open(_: &CaptureConfig) -> Result<Self, NdrError> {
        Err(NdrError::Invalid(
            "live capture needs Linux AF_PACKET".into(),
        ))
    }
    pub fn linktype(&self) -> u32 {
        crate::decode::LINKTYPE_ETHERNET
    }
    pub fn mode(&self) -> &'static str {
        "none"
    }
    pub fn next_batch(
        &mut self,
        _: i32,
        _: &mut dyn FnMut(i64, &[u8], usize),
    ) -> Result<usize, NdrError> {
        Ok(0)
    }
    pub fn stats(&mut self) -> KernelStats {
        KernelStats::default()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{CaptureConfig, KernelStats};
    use crate::NdrError;
    use crate::decode::{LINKTYPE_ETHERNET, LINKTYPE_RAW};
    use std::ffi::CString;
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};

    const PACKET_VERSION: libc::c_int = 10;
    const PACKET_RX_RING: libc::c_int = 5;
    const PACKET_STATISTICS: libc::c_int = 6;
    const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
    const PACKET_MR_PROMISC: libc::c_ushort = 1;
    const TPACKET_V3: libc::c_int = 2;
    const TP_STATUS_KERNEL: u32 = 0;
    const TP_STATUS_USER: u32 = 1;
    const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
    const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;
    const ETH_P_ALL: u16 = 0x0003;
    const ARPHRD_NONE: u16 = 0xfffe;

    #[repr(C)]
    struct TpacketReq3 {
        tp_block_size: u32,
        tp_block_nr: u32,
        tp_frame_size: u32,
        tp_frame_nr: u32,
        tp_retire_blk_tov: u32,
        tp_sizeof_priv: u32,
        tp_feature_req_word: u32,
    }

    #[repr(C)]
    struct TpacketStatsV3 {
        tp_packets: u32,
        tp_drops: u32,
        tp_freeze_q_cnt: u32,
    }

    #[repr(C)]
    struct PacketMreq {
        mr_ifindex: libc::c_int,
        mr_type: libc::c_ushort,
        mr_alen: libc::c_ushort,
        mr_address: [u8; 8],
    }

    struct Mmap {
        ptr: *mut u8,
        len: usize,
        block_size: usize,
        blocks: usize,
        next: usize,
    }

    /// An open AF_PACKET socket bound to one interface.
    pub struct LiveCapture {
        fd: libc::c_int,
        ring: Option<Mmap>,
        buf: Vec<u8>,
        scratch: Vec<u8>,
        snaplen: usize,
        linktype: u32,
        totals: KernelStats,
    }

    // The mapping belongs to the socket, which only this value uses.
    unsafe impl Send for LiveCapture {}

    fn os_err(what: &str) -> NdrError {
        let e = io::Error::last_os_error();
        NdrError::Io(io::Error::new(e.kind(), format!("{what}: {e}")))
    }

    fn setsockopt<T>(fd: libc::c_int, name: libc::c_int, v: &T) -> libc::c_int {
        // SAFETY: v points to a live T of the given size for the call.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                name,
                (v as *const T).cast(),
                std::mem::size_of::<T>() as libc::socklen_t,
            )
        }
    }

    fn ifreq(interface: &str) -> libc::ifreq {
        // SAFETY: ifreq is plain data; the name is copied in bounded.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (d, s) in req
            .ifr_name
            .iter_mut()
            .zip(interface.bytes().take(libc::IFNAMSIZ - 1))
        {
            *d = s as libc::c_char;
        }
        req
    }

    impl LiveCapture {
        pub fn open(cfg: &CaptureConfig) -> Result<Self, NdrError> {
            let name = CString::new(cfg.interface.as_str())
                .map_err(|_| NdrError::Invalid("interface name contains a NUL byte".into()))?;
            // SAFETY: name is a valid NUL-terminated string.
            let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if ifindex == 0 {
                return Err(NdrError::Invalid(format!(
                    "no interface named {}",
                    cfg.interface
                )));
            }
            // SAFETY: plain socket creation; the fd is owned by the returned value.
            let fd = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    i32::from(ETH_P_ALL.to_be()),
                )
            };
            if fd < 0 {
                return Err(os_err("AF_PACKET socket (needs CAP_NET_RAW)"));
            }
            let mut cap = LiveCapture {
                fd,
                ring: None,
                buf: vec![0; 65536 + 64],
                scratch: Vec::with_capacity(65536 + 4),
                snaplen: cfg.snaplen.clamp(64, 262_144) as usize,
                linktype: LINKTYPE_ETHERNET,
                totals: KernelStats::default(),
            };
            cap.bring_up(&cfg.interface)?;
            cap.linktype = cap.hw_linktype(&cfg.interface);
            cap.ring = cap.setup_ring(cfg);
            // SAFETY: sockaddr_ll is plain data; zeroed is a valid start.
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = ETH_P_ALL.to_be();
            sll.sll_ifindex = ifindex as i32;
            // SAFETY: sll is a valid sockaddr_ll for the call.
            let rc = unsafe {
                libc::bind(
                    fd,
                    (&sll as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(os_err("bind to the interface"));
            }
            if cfg.promiscuous {
                let mreq = PacketMreq {
                    mr_ifindex: ifindex as i32,
                    mr_type: PACKET_MR_PROMISC,
                    mr_alen: 0,
                    mr_address: [0; 8],
                };
                if setsockopt(fd, PACKET_ADD_MEMBERSHIP, &mreq) != 0 {
                    return Err(os_err("promiscuous mode (needs CAP_NET_ADMIN)"));
                }
            }
            // Counters start now.
            let _ = cap.stats();
            cap.totals = KernelStats::default();
            Ok(cap)
        }

        /// Nothing else brings up a port that only receives a mirror: no address is set for it.
        fn bring_up(&self, interface: &str) -> Result<(), NdrError> {
            let mut req = ifreq(interface);
            // SAFETY: SIOCGIFFLAGS fills ifru_flags, which SIOCSIFFLAGS then reads.
            let ok = unsafe {
                libc::ioctl(self.fd, libc::SIOCGIFFLAGS, &mut req) == 0 && {
                    let up = libc::IFF_UP as libc::c_short;
                    let was = req.ifr_ifru.ifru_flags;
                    req.ifr_ifru.ifru_flags = was | up;
                    was & up != 0 || libc::ioctl(self.fd, libc::SIOCSIFFLAGS, &req) == 0
                }
            };
            if ok {
                Ok(())
            } else {
                Err(os_err("bringing the interface up (needs CAP_NET_ADMIN)"))
            }
        }

        fn hw_linktype(&self, interface: &str) -> u32 {
            let mut req = ifreq(interface);
            // SAFETY: SIOCGIFHWADDR fills req.ifr_ifru.ifru_hwaddr.
            let rc = unsafe { libc::ioctl(self.fd, libc::SIOCGIFHWADDR, &mut req) };
            if rc != 0 {
                return LINKTYPE_ETHERNET;
            }
            // SAFETY: the ioctl succeeded, so the hwaddr member is set.
            let family = unsafe { req.ifr_ifru.ifru_hwaddr.sa_family };
            if family == ARPHRD_NONE {
                LINKTYPE_RAW
            } else {
                LINKTYPE_ETHERNET
            }
        }

        fn setup_ring(&self, cfg: &CaptureConfig) -> Option<Mmap> {
            if setsockopt(self.fd, PACKET_VERSION, &TPACKET_V3) != 0 {
                return None;
            }
            let block_size = cfg.block_size.clamp(1 << 16, 1 << 24).next_power_of_two();
            let blocks = cfg.blocks.clamp(2, 1024);
            let frame_size = 2048;
            let req = TpacketReq3 {
                tp_block_size: block_size,
                tp_block_nr: blocks,
                tp_frame_size: frame_size,
                tp_frame_nr: block_size / frame_size * blocks,
                tp_retire_blk_tov: 50,
                tp_sizeof_priv: 0,
                tp_feature_req_word: 0,
            };
            if setsockopt(self.fd, PACKET_RX_RING, &req) != 0 {
                // Back to TPACKET_V1 semantics for recvfrom.
                let _ = setsockopt(self.fd, PACKET_VERSION, &0i32);
                return None;
            }
            let len = block_size as usize * blocks as usize;
            // SAFETY: maps the ring the kernel just allocated for this socket.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    self.fd,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return None;
            }
            Some(Mmap {
                ptr: ptr.cast(),
                len,
                block_size: block_size as usize,
                blocks: blocks as usize,
                next: 0,
            })
        }

        pub fn linktype(&self) -> u32 {
            self.linktype
        }

        /// `tpacket_v3` or `recvfrom`.
        pub fn mode(&self) -> &'static str {
            if self.ring.is_some() {
                "tpacket_v3"
            } else {
                "recvfrom"
            }
        }

        /// Waits up to `timeout_ms` for packets and hands each to `f` as
        /// (timestamp ns, bytes, length on the wire). Returns how many.
        pub fn next_batch(
            &mut self,
            timeout_ms: i32,
            f: &mut dyn FnMut(i64, &[u8], usize),
        ) -> Result<usize, NdrError> {
            if self.ring.is_some() {
                self.ring_batch(timeout_ms, f)
            } else {
                self.recv_batch(timeout_ms, f)
            }
        }

        fn ring_batch(
            &mut self,
            timeout_ms: i32,
            f: &mut dyn FnMut(i64, &[u8], usize),
        ) -> Result<usize, NdrError> {
            let Some(ring) = self.ring.as_mut() else {
                return Ok(0);
            };
            let mut count = 0;
            // Drain every ready block, waiting only when none is.
            for _ in 0..ring.blocks {
                // SAFETY: next < blocks, so the block lies inside the mapping.
                let block = unsafe { ring.ptr.add(ring.next * ring.block_size) };
                // SAFETY: block_status is the u32 at offset 8 of the block
                // descriptor, shared with the kernel.
                let status = unsafe { &*(block.add(8) as *const AtomicU32) };
                if status.load(Ordering::Acquire) & TP_STATUS_USER == 0 {
                    if count > 0 {
                        break;
                    }
                    if !wait_fd(self.fd, timeout_ms)?
                        || status.load(Ordering::Acquire) & TP_STATUS_USER == 0
                    {
                        break;
                    }
                }
                // SAFETY: the kernel handed the block to us; all reads stay
                // within block_size, checked below.
                unsafe {
                    let num = read_u32(block, 12) as usize;
                    let mut off = read_u32(block, 16) as usize;
                    for _ in 0..num {
                        if off + 40 > ring.block_size {
                            break;
                        }
                        let hdr = block.add(off);
                        let next = read_u32(hdr, 0) as usize;
                        let sec = i64::from(read_u32(hdr, 4));
                        let nsec = i64::from(read_u32(hdr, 8));
                        let snap = read_u32(hdr, 12) as usize;
                        let len = read_u32(hdr, 16) as usize;
                        let st = read_u32(hdr, 20);
                        let mac = usize::from(read_u16(hdr, 24));
                        if off + mac + snap > ring.block_size {
                            break;
                        }
                        let data = std::slice::from_raw_parts(hdr.add(mac), snap.min(self.snaplen));
                        let ts = sec * 1_000_000_000 + nsec;
                        if st & TP_STATUS_VLAN_VALID != 0
                            && self.linktype == LINKTYPE_ETHERNET
                            && data.len() >= 12
                        {
                            // The NIC stripped the 802.1Q tag; put it back.
                            let tci = read_u32(hdr, 32) as u16;
                            let tpid = if st & TP_STATUS_VLAN_TPID_VALID != 0 {
                                read_u16(hdr, 36)
                            } else {
                                0x8100
                            };
                            self.scratch.clear();
                            self.scratch.extend_from_slice(&data[..12]);
                            self.scratch.extend_from_slice(&tpid.to_be_bytes());
                            self.scratch.extend_from_slice(&tci.to_be_bytes());
                            self.scratch.extend_from_slice(&data[12..]);
                            f(ts, &self.scratch, len + 4);
                        } else {
                            f(ts, data, len);
                        }
                        count += 1;
                        if next == 0 {
                            break;
                        }
                        off += next;
                    }
                }
                status.store(TP_STATUS_KERNEL, Ordering::Release);
                ring.next = (ring.next + 1) % ring.blocks;
            }
            Ok(count)
        }

        fn recv_batch(
            &mut self,
            timeout_ms: i32,
            f: &mut dyn FnMut(i64, &[u8], usize),
        ) -> Result<usize, NdrError> {
            if !wait_fd(self.fd, timeout_ms)? {
                return Ok(0);
            }
            let mut count = 0;
            while count < 256 {
                // SAFETY: buf is valid for buf.len() bytes.
                let n = unsafe {
                    libc::recvfrom(
                        self.fd,
                        self.buf.as_mut_ptr().cast(),
                        self.buf.len(),
                        libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) {
                        break;
                    }
                    return Err(e.into());
                }
                let wire = n as usize;
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                let cap = wire.min(self.buf.len()).min(self.snaplen);
                f(ts, &self.buf[..cap], wire);
                count += 1;
            }
            Ok(count)
        }

        /// Packets seen and dropped by the kernel since open (counters are
        /// read and reset by each call, and kept here).
        pub fn stats(&mut self) -> KernelStats {
            let mut st = TpacketStatsV3 {
                tp_packets: 0,
                tp_drops: 0,
                tp_freeze_q_cnt: 0,
            };
            let mut len = std::mem::size_of::<TpacketStatsV3>() as libc::socklen_t;
            // SAFETY: st and len are valid for the call.
            let rc = unsafe {
                libc::getsockopt(
                    self.fd,
                    libc::SOL_PACKET,
                    PACKET_STATISTICS,
                    (&mut st as *mut TpacketStatsV3).cast(),
                    &mut len,
                )
            };
            if rc == 0 {
                self.totals.packets += u64::from(st.tp_packets);
                self.totals.drops += u64::from(st.tp_drops);
            }
            self.totals
        }
    }

    fn wait_fd(fd: libc::c_int, timeout_ms: i32) -> Result<bool, NdrError> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLERR,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(e.into());
        }
        Ok(rc > 0)
    }

    /// # Safety
    /// `p + at .. p + at + 4` must be readable.
    unsafe fn read_u32(p: *const u8, at: usize) -> u32 {
        // SAFETY: the caller guarantees the range is readable.
        unsafe { std::ptr::read_unaligned(p.add(at).cast::<u32>()) }
    }

    /// # Safety
    /// `p + at .. p + at + 2` must be readable.
    unsafe fn read_u16(p: *const u8, at: usize) -> u16 {
        // SAFETY: the caller guarantees the range is readable.
        unsafe { std::ptr::read_unaligned(p.add(at).cast::<u16>()) }
    }

    impl Drop for LiveCapture {
        fn drop(&mut self) {
            if let Some(r) = self.ring.take() {
                // SAFETY: unmaps exactly the mapping made in setup_ring.
                unsafe {
                    libc::munmap(r.ptr.cast(), r.len);
                }
            }
            // SAFETY: closes the socket this value owns.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_interface_fails_cleanly() {
        let err = LiveCapture::open(&CaptureConfig::new("airgap-nope0"))
            .err()
            .unwrap();
        assert!(err.to_string().contains("airgap-nope0") || err.to_string().contains("Linux"));
        assert!(LiveCapture::open(&CaptureConfig::new("bad\0name")).is_err());
    }
}
