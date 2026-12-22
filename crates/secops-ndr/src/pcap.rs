//! Classic pcap and pcapng files: a reader for both (so a capture can be
//! imported and tests run without privileges), a classic pcap writer, and
//! [`extract`], which pulls one flow's packets out of the sensor's pcap ring.

use crate::NdrError;
use std::io::{self, Read, Write};
use std::path::Path;
use time::OffsetDateTime;

/// The largest packet record accepted; anything bigger means a corrupt file.
pub const MAX_RECORD: usize = 256 * 1024;
/// The largest pcapng block accepted.
const MAX_BLOCK: usize = 16 * 1024 * 1024;

const MAGIC_US: u32 = 0xa1b2_c3d4;
const MAGIC_NS: u32 = 0xa1b2_3c4d;
const PCAPNG_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_BOM: u32 = 0x1a2b_3c4d;

/// One packet as read from a file. `data` is reused between calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub ts_ns: i64,
    pub linktype: u32,
    pub caplen: usize,
    pub wire_len: usize,
}

#[derive(Debug, Clone, Copy)]
struct Iface {
    linktype: u32,
    tsres: TsRes,
    snaplen: u32,
}

#[derive(Debug, Clone, Copy)]
enum TsRes {
    Pow10(u8),
    Pow2(u8),
}

impl TsRes {
    fn to_ns(self, units: u64) -> i64 {
        let ns: u128 = match self {
            TsRes::Pow10(v) if v <= 9 => u128::from(units) * 10u128.pow(u32::from(9 - v)),
            TsRes::Pow10(v) => u128::from(units) / 10u128.pow(u32::from(v.min(38) - 9)),
            TsRes::Pow2(v) => (u128::from(units) * 1_000_000_000) >> v.min(127),
        };
        i64::try_from(ns).unwrap_or(i64::MAX)
    }
}

enum Format {
    Classic {
        big: bool,
        nanos: bool,
        linktype: u32,
    },
    Ng {
        big_endian: bool,
        ifaces: Vec<Iface>,
    },
}

/// Reads classic pcap (either byte order, micro- or nanosecond) and pcapng
/// (SHB, IDB with if_tsresol, EPB, SPB and the obsolete PB; other blocks are
/// skipped).
pub struct PcapReader<R: Read> {
    r: R,
    format: Format,
    block: Vec<u8>,
}

fn invalid(msg: impl Into<String>) -> NdrError {
    NdrError::Invalid(msg.into())
}

/// Reads exactly `buf.len()` bytes; `Ok(false)` at a clean end of file.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<bool, NdrError> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) if got == 0 => return Ok(false),
            Ok(0) => return Err(invalid("the file ends inside a record")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

fn u32_at(b: &[u8], at: usize, big: bool) -> u32 {
    let a = [b[at], b[at + 1], b[at + 2], b[at + 3]];
    if big {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    }
}

fn u16_at(b: &[u8], at: usize, big: bool) -> u16 {
    let a = [b[at], b[at + 1]];
    if big {
        u16::from_be_bytes(a)
    } else {
        u16::from_le_bytes(a)
    }
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut r: R) -> Result<Self, NdrError> {
        let mut magic = [0u8; 4];
        if !read_full(&mut r, &mut magic)? {
            return Err(invalid("empty file"));
        }
        let be = u32::from_be_bytes(magic);
        let le = u32::from_le_bytes(magic);
        if be == PCAPNG_SHB {
            let mut reader = PcapReader {
                r,
                format: Format::Ng {
                    big_endian: false,
                    ifaces: Vec::new(),
                },
                block: Vec::new(),
            };
            reader.section_header()?;
            return Ok(reader);
        }
        // The magic, read big-endian, tells the writer's byte order.
        let (big, nanos) = match (be, le) {
            (MAGIC_US, _) => (true, false),
            (MAGIC_NS, _) => (true, true),
            (_, MAGIC_US) => (false, false),
            (_, MAGIC_NS) => (false, true),
            _ => return Err(invalid("not a pcap or pcapng file")),
        };
        let mut rest = [0u8; 20];
        if !read_full(&mut r, &mut rest)? {
            return Err(invalid("truncated pcap header"));
        }
        let linktype = u32_at(&rest, 16, big) & 0x0fff_ffff;
        Ok(PcapReader {
            r,
            format: Format::Classic {
                big,
                nanos,
                linktype,
            },
            block: Vec::new(),
        })
    }

    /// The link type of a classic file, or of the first pcapng interface.
    pub fn linktype(&self) -> Option<u32> {
        match &self.format {
            Format::Classic { linktype, .. } => Some(*linktype),
            Format::Ng { ifaces, .. } => ifaces.first().map(|i| i.linktype),
        }
    }

    /// Reads the rest of a section header block whose type was already read.
    fn section_header(&mut self) -> Result<(), NdrError> {
        let mut head = [0u8; 8];
        if !read_full(&mut self.r, &mut head)? {
            return Err(invalid("truncated pcapng section header"));
        }
        let big = match u32_at(&head, 4, true) {
            PCAPNG_BOM => true,
            _ if u32_at(&head, 4, false) == PCAPNG_BOM => false,
            _ => return Err(invalid("bad pcapng byte-order magic")),
        };
        let total = u32_at(&head, 0, big) as usize;
        if !(28..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
            return Err(invalid("bad pcapng section header length"));
        }
        let mut rest = vec![0u8; total - 12];
        if !read_full(&mut self.r, &mut rest)? {
            return Err(invalid("truncated pcapng section header"));
        }
        self.format = Format::Ng {
            big_endian: big,
            ifaces: Vec::new(),
        };
        Ok(())
    }

    /// Reads the next packet into `data`; `None` at the end of the file.
    pub fn next_packet(&mut self, data: &mut Vec<u8>) -> Result<Option<PacketMeta>, NdrError> {
        match self.format {
            Format::Classic {
                big,
                nanos,
                linktype,
            } => {
                let mut h = [0u8; 16];
                if !read_full(&mut self.r, &mut h)? {
                    return Ok(None);
                }
                let sec = i64::from(u32_at(&h, 0, big));
                let frac = i64::from(u32_at(&h, 4, big));
                let caplen = u32_at(&h, 8, big) as usize;
                let wire = u32_at(&h, 12, big) as usize;
                if caplen > MAX_RECORD {
                    return Err(invalid(format!("packet record of {caplen} bytes")));
                }
                data.resize(caplen, 0);
                if !read_full(&mut self.r, data)? {
                    return Err(invalid("the file ends inside a record"));
                }
                let ts_ns = sec * 1_000_000_000 + if nanos { frac } else { frac * 1000 };
                Ok(Some(PacketMeta {
                    ts_ns,
                    linktype,
                    caplen,
                    wire_len: wire.max(caplen),
                }))
            }
            Format::Ng { .. } => self.next_ng(data),
        }
    }

    fn next_ng(&mut self, data: &mut Vec<u8>) -> Result<Option<PacketMeta>, NdrError> {
        loop {
            let mut h = [0u8; 8];
            if !read_full(&mut self.r, &mut h)? {
                return Ok(None);
            }
            let Format::Ng { big_endian, .. } = self.format else {
                unreachable!("next_ng runs on pcapng only")
            };
            let btype = u32_at(&h, 0, big_endian);
            if btype == PCAPNG_SHB {
                // A new section: its byte order may differ; interfaces restart.
                let mut bom = [0u8; 4];
                if !read_full(&mut self.r, &mut bom)? {
                    return Err(invalid("truncated pcapng section header"));
                }
                let big = match u32::from_be_bytes(bom) {
                    PCAPNG_BOM => true,
                    _ if u32::from_le_bytes(bom) == PCAPNG_BOM => false,
                    _ => return Err(invalid("bad pcapng byte-order magic")),
                };
                let total = u32_at(&h, 4, big) as usize;
                if !(28..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
                    return Err(invalid("bad pcapng section header length"));
                }
                let mut rest = vec![0u8; total - 12];
                if !read_full(&mut self.r, &mut rest)? {
                    return Err(invalid("truncated pcapng block"));
                }
                self.format = Format::Ng {
                    big_endian: big,
                    ifaces: Vec::new(),
                };
                continue;
            }
            let total = u32_at(&h, 4, big_endian) as usize;
            if !(12..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
                return Err(invalid(format!("bad pcapng block length {total}")));
            }
            self.block.resize(total - 8, 0);
            let mut block = std::mem::take(&mut self.block);
            let ok = read_full(&mut self.r, &mut block);
            let result = match ok {
                Ok(true) => self.ng_block(btype, &block[..total - 12], big_endian, data),
                Ok(false) => Err(invalid("truncated pcapng block")),
                Err(e) => Err(e),
            };
            self.block = block;
            if let Some(meta) = result? {
                return Ok(Some(meta));
            }
        }
    }

    fn ng_block(
        &mut self,
        btype: u32,
        body: &[u8],
        big: bool,
        data: &mut Vec<u8>,
    ) -> Result<Option<PacketMeta>, NdrError> {
        let Format::Ng { ifaces, .. } = &mut self.format else {
            return Ok(None);
        };
        match btype {
            // Interface description.
            1 if body.len() >= 8 => {
                let mut iface = Iface {
                    linktype: u32::from(u16_at(body, 0, big)),
                    tsres: TsRes::Pow10(6),
                    snaplen: u32_at(body, 4, big),
                };
                let mut at = 8;
                while at + 4 <= body.len() {
                    let code = u16_at(body, at, big);
                    let len = usize::from(u16_at(body, at + 2, big));
                    let v = body.get(at + 4..at + 4 + len);
                    if code == 0 {
                        break;
                    }
                    if code == 9
                        && len == 1
                        && let Some(&[r]) = v
                    {
                        iface.tsres = if r & 0x80 != 0 {
                            TsRes::Pow2(r & 0x7f)
                        } else {
                            TsRes::Pow10(r)
                        };
                    }
                    at += 4 + len.div_ceil(4) * 4;
                }
                if ifaces.len() < 256 {
                    ifaces.push(iface);
                }
                Ok(None)
            }
            // Enhanced packet, and the obsolete packet block.
            6 | 2 if body.len() >= 20 => {
                let ifid = if btype == 6 {
                    u32_at(body, 0, big) as usize
                } else {
                    usize::from(u16_at(body, 0, big))
                };
                let Some(iface) = ifaces.get(ifid).copied() else {
                    return Err(invalid("packet for an undeclared pcapng interface"));
                };
                let units =
                    (u64::from(u32_at(body, 4, big)) << 32) | u64::from(u32_at(body, 8, big));
                let caplen = u32_at(body, 12, big) as usize;
                let wire = u32_at(body, 16, big) as usize;
                let Some(bytes) = body.get(20..20 + caplen) else {
                    return Err(invalid("pcapng packet longer than its block"));
                };
                if caplen > MAX_RECORD {
                    return Err(invalid(format!("packet record of {caplen} bytes")));
                }
                data.clear();
                data.extend_from_slice(bytes);
                Ok(Some(PacketMeta {
                    ts_ns: iface.tsres.to_ns(units),
                    linktype: iface.linktype,
                    caplen,
                    wire_len: wire.max(caplen),
                }))
            }
            // Simple packet: no timestamp, interface 0.
            3 if body.len() >= 4 => {
                let Some(iface) = ifaces.first().copied() else {
                    return Err(invalid("packet for an undeclared pcapng interface"));
                };
                let wire = u32_at(body, 0, big) as usize;
                let snap = if iface.snaplen == 0 {
                    usize::MAX
                } else {
                    iface.snaplen as usize
                };
                let caplen = wire.min(snap).min(body.len() - 4).min(MAX_RECORD);
                data.clear();
                data.extend_from_slice(&body[4..4 + caplen]);
                Ok(Some(PacketMeta {
                    ts_ns: 0,
                    linktype: iface.linktype,
                    caplen,
                    wire_len: wire.max(caplen),
                }))
            }
            _ => Ok(None),
        }
    }
}

/// Writes a classic microsecond pcap.
pub struct PcapWriter<W: Write> {
    w: W,
    snaplen: u32,
    pub written: u64,
}

pub const GLOBAL_HEADER_LEN: u64 = 24;
pub const RECORD_HEADER_LEN: u64 = 16;

impl<W: Write> PcapWriter<W> {
    pub fn new(mut w: W, linktype: u32, snaplen: u32) -> io::Result<Self> {
        let mut h = Vec::with_capacity(24);
        h.extend_from_slice(&MAGIC_US.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&4u16.to_le_bytes());
        h.extend_from_slice(&0i32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&snaplen.to_le_bytes());
        h.extend_from_slice(&linktype.to_le_bytes());
        w.write_all(&h)?;
        Ok(PcapWriter {
            w,
            snaplen,
            written: GLOBAL_HEADER_LEN,
        })
    }

    pub fn write(&mut self, ts_ns: i64, data: &[u8], wire_len: usize) -> io::Result<()> {
        let caplen = data.len().min(self.snaplen as usize);
        let ts = ts_ns.max(0);
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&((ts / 1_000_000_000) as u32).to_le_bytes());
        h[4..8].copy_from_slice(&(((ts % 1_000_000_000) / 1000) as u32).to_le_bytes());
        h[8..12].copy_from_slice(&(caplen as u32).to_le_bytes());
        h[12..16].copy_from_slice(&(wire_len.max(caplen) as u32).to_le_bytes());
        self.w.write_all(&h)?;
        self.w.write_all(&data[..caplen])?;
        self.written += RECORD_HEADER_LEN + caplen as u64;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }

    pub fn into_inner(self) -> W {
        self.w
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ExtractStats {
    pub segments_scanned: usize,
    pub packets: u64,
}

/// Writes every packet of the flow `community_id` between `from` and `to`
/// (inclusive) held in the pcap ring at `ring_dir` to `out` as a classic
/// pcap. Segments whose index rules the flow out are not read.
pub fn extract(
    ring_dir: &Path,
    community_id: &str,
    from: OffsetDateTime,
    to: OffsetDateTime,
    out: &mut dyn Write,
) -> Result<ExtractStats, NdrError> {
    crate::ring::extract(ring_dir, community_id, from, to, out)
}

/// Largest pcap one command returns; the server caps uploads too.
const FLOW_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Copies into a vector and refuses to grow it past the limit.
struct Capped(Vec<u8>);

impl Write for Capped {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.len() + data.len() > FLOW_MAX_BYTES {
            return Err(io::Error::other(format!(
                "the flow's packets exceed {} MiB; narrow the time range",
                FLOW_MAX_BYTES >> 20
            )));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One flow's packets out of the ring, as a `pcap` command returns them.
pub fn flow(
    ring_dir: &Path,
    community_id: &str,
    from: OffsetDateTime,
    to: OffsetDateTime,
) -> io::Result<Vec<u8>> {
    if to < from {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the time range ends before it starts",
        ));
    }
    let mut out = Capped(Vec::new());
    let st = extract(ring_dir, community_id, from, to, &mut out).map_err(|e| match e {
        NdrError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    })?;
    if st.packets == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "the packet ring holds no packets of {community_id} in that time; they may have rotated out"
            ),
        ));
    }
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn classic(packets: &[(i64, &[u8])]) -> Vec<u8> {
        let mut w = PcapWriter::new(Vec::new(), 1, 65535).unwrap();
        for (ts, p) in packets {
            w.write(*ts, p, p.len()).unwrap();
        }
        w.into_inner()
    }

    fn read_all(bytes: &[u8]) -> Vec<(PacketMeta, Vec<u8>)> {
        let mut r = PcapReader::new(bytes).unwrap();
        let mut out = Vec::new();
        let mut buf = Vec::new();
        while let Some(m) = r.next_packet(&mut buf).unwrap() {
            out.push((m, buf.clone()));
        }
        out
    }

    #[test]
    fn classic_round_trip() {
        let bytes = classic(&[
            (1_700_000_000_123_456_000, b"abc"),
            (1_700_000_001_000_000_000, b"de"),
        ]);
        let got = read_all(&bytes);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0.ts_ns, 1_700_000_000_123_456_000);
        assert_eq!(got[0].0.linktype, 1);
        assert_eq!(got[0].1, b"abc");
        assert_eq!(got[1].1, b"de");
    }

    #[test]
    fn classic_big_endian_nanosecond() {
        let mut b = Vec::new();
        b.extend_from_slice(&MAGIC_NS.to_be_bytes());
        b.extend_from_slice(&2u16.to_be_bytes());
        b.extend_from_slice(&4u16.to_be_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&65535u32.to_be_bytes());
        b.extend_from_slice(&101u32.to_be_bytes());
        b.extend_from_slice(&10u32.to_be_bytes());
        b.extend_from_slice(&7u32.to_be_bytes());
        b.extend_from_slice(&2u32.to_be_bytes());
        b.extend_from_slice(&60u32.to_be_bytes());
        b.extend_from_slice(b"hi");
        let got = read_all(&b);
        assert_eq!(got[0].0.ts_ns, 10_000_000_007);
        assert_eq!(got[0].0.linktype, 101);
        assert_eq!(got[0].0.wire_len, 60);
    }

    fn ng_block(t: u32, body: &[u8]) -> Vec<u8> {
        let pad = body.len().div_ceil(4) * 4;
        let total = (12 + pad) as u32;
        let mut b = t.to_le_bytes().to_vec();
        b.extend_from_slice(&total.to_le_bytes());
        b.extend_from_slice(body);
        b.resize(8 + pad, 0);
        b.extend_from_slice(&total.to_le_bytes());
        b
    }

    #[test]
    fn pcapng_with_nanosecond_interface_and_simple_packets() {
        let mut shb = PCAPNG_BOM.to_le_bytes().to_vec();
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        let mut idb = vec![1, 0, 0, 0];
        idb.extend_from_slice(&0u32.to_le_bytes());
        idb.extend_from_slice(&[9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        let mut epb = 0u32.to_le_bytes().to_vec();
        let ts: u64 = 1_700_000_000_000_000_123;
        epb.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ts as u32).to_le_bytes());
        epb.extend_from_slice(&3u32.to_le_bytes());
        epb.extend_from_slice(&3u32.to_le_bytes());
        epb.extend_from_slice(b"xyz");
        let mut spb = 2u32.to_le_bytes().to_vec();
        spb.extend_from_slice(b"ok");
        let mut file = ng_block(PCAPNG_SHB, &shb);
        file.extend(ng_block(1, &idb));
        file.extend(ng_block(99, b"custom block"));
        file.extend(ng_block(6, &epb));
        file.extend(ng_block(3, &spb));
        let got = read_all(&file);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0.ts_ns, 1_700_000_000_000_000_123);
        assert_eq!(got[0].1, b"xyz");
        assert_eq!(got[1].1, b"ok");
        assert_eq!(got[1].0.linktype, 1);
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(PcapReader::new(&b"nope"[..]).is_err());
        assert!(PcapReader::new(&b""[..]).is_err());
        let bytes = classic(&[(0, b"abcdef")]);
        let mut r = PcapReader::new(&bytes[..bytes.len() - 2]).unwrap();
        assert!(r.next_packet(&mut Vec::new()).is_err());
    }

    proptest! {
        #[test]
        fn never_panics(tail in prop::collection::vec(any::<u8>(), 0..400), ng in any::<bool>()) {
            let mut b = if ng {
                let mut v = PCAPNG_SHB.to_le_bytes().to_vec();
                v.extend_from_slice(&28u32.to_le_bytes());
                v.extend_from_slice(&PCAPNG_BOM.to_le_bytes());
                v.extend_from_slice(&[1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]);
                v.extend_from_slice(&28u32.to_le_bytes());
                v
            } else {
                classic(&[])
            };
            b.extend_from_slice(&tail);
            if let Ok(mut r) = PcapReader::new(&b[..]) {
                let mut buf = Vec::new();
                for _ in 0..100 {
                    match r.next_packet(&mut buf) {
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                }
            }
        }
    }
}
