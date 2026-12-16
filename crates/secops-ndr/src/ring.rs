//! The pcap ring: captured packets go to fixed-size classic pcap segment
//! files in one directory, oldest deleted first to keep the total under a cap.
//! Each closed (and periodically the open) segment has an index file listing
//! the Community IDs it holds with their first and last packet times, so
//! [`extract`] reads only the segments that can hold a flow.
//!
//! Files: `seg-<id>.pcap` and `seg-<id>.idx`. An index is text: a header
//! line `# <first_ns> <last_ns> <linktype>` then `<community_id> <first_ns>
//! <last_ns>` per flow.

use crate::NdrError;
use crate::decode::frame_community_id;
use crate::pcap::{PcapReader, PcapWriter, RECORD_HEADER_LEN};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingConfig {
    pub dir: PathBuf,
    pub segment_bytes: u64,
    pub total_bytes: u64,
    pub snaplen: u32,
}

impl RingConfig {
    pub fn new(dir: impl Into<PathBuf>, segment_mb: u64, total_mb: u64, snaplen: u32) -> Self {
        let segment_bytes = segment_mb.max(1) * 1024 * 1024;
        RingConfig {
            dir: dir.into(),
            segment_bytes,
            total_bytes: (total_mb * 1024 * 1024).max(segment_bytes * 2),
            snaplen,
        }
    }
}

struct Segment {
    id: u64,
    linktype: u32,
    w: PcapWriter<BufWriter<File>>,
    flows: HashMap<Box<str>, (i64, i64)>,
    first: i64,
    last: i64,
    indexed_at: i64,
}

pub struct Ring {
    cfg: RingConfig,
    next_id: u64,
    cur: Option<Segment>,
    pub segments_deleted: u64,
}

fn seg_path(dir: &Path, id: u64, ext: &str) -> PathBuf {
    dir.join(format!("seg-{id:010}.{ext}"))
}

/// Segment ids in the directory, oldest first.
fn segment_ids(dir: &Path) -> Result<Vec<u64>, NdrError> {
    let mut ids: Vec<u64> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            name.strip_prefix("seg-")?
                .strip_suffix(".pcap")?
                .parse()
                .ok()
        })
        .collect();
    ids.sort_unstable();
    Ok(ids)
}

impl Ring {
    pub fn open(cfg: RingConfig) -> Result<Self, NdrError> {
        fs::create_dir_all(&cfg.dir)?;
        let next_id = segment_ids(&cfg.dir)?.last().map_or(0, |i| i + 1);
        Ok(Ring {
            cfg,
            next_id,
            cur: None,
            segments_deleted: 0,
        })
    }

    /// Appends a packet; `cid` is its flow's Community ID when it has one.
    pub fn write(
        &mut self,
        ts: i64,
        linktype: u32,
        data: &[u8],
        wire_len: usize,
        cid: Option<&str>,
    ) -> Result<(), NdrError> {
        let caplen = data.len().min(self.cfg.snaplen as usize) as u64;
        let rotate = match &self.cur {
            None => true,
            Some(s) => {
                s.linktype != linktype
                    || s.w.written + RECORD_HEADER_LEN + caplen > self.cfg.segment_bytes
            }
        };
        if rotate {
            self.rotate(linktype)?;
        }
        let Some(seg) = self.cur.as_mut() else {
            return Ok(());
        };
        seg.w.write(ts, data, wire_len)?;
        if seg.first == 0 {
            seg.first = ts;
        }
        seg.last = seg.last.max(ts);
        if let Some(c) = cid {
            match seg.flows.get_mut(c) {
                Some(r) => r.1 = r.1.max(ts),
                None => {
                    seg.flows.insert(c.into(), (ts, ts));
                }
            }
        }
        // Keep the open segment's index and bytes close to current, so an
        // extract while the sensor runs sees recent packets.
        if ts - seg.indexed_at > 5_000_000_000 {
            seg.indexed_at = ts;
            seg.w.flush()?;
            write_index(&self.cfg.dir, seg)?;
        }
        Ok(())
    }

    fn rotate(&mut self, linktype: u32) -> Result<(), NdrError> {
        self.close()?;
        let id = self.next_id;
        self.next_id += 1;
        let file = File::create(seg_path(&self.cfg.dir, id, "pcap"))?;
        let w = PcapWriter::new(
            BufWriter::with_capacity(256 * 1024, file),
            linktype,
            self.cfg.snaplen,
        )?;
        self.cur = Some(Segment {
            id,
            linktype,
            w,
            flows: HashMap::new(),
            first: 0,
            last: 0,
            indexed_at: 0,
        });
        self.enforce_cap()
    }

    /// Flushes and indexes the open segment.
    pub fn flush(&mut self) -> Result<(), NdrError> {
        if let Some(seg) = self.cur.as_mut() {
            seg.w.flush()?;
            write_index(&self.cfg.dir, seg)?;
        }
        Ok(())
    }

    /// Closes the open segment, writing its index.
    pub fn close(&mut self) -> Result<(), NdrError> {
        self.flush()?;
        self.cur = None;
        Ok(())
    }

    fn enforce_cap(&mut self) -> Result<(), NdrError> {
        let dir = &self.cfg.dir;
        let current = self.cur.as_ref().map(|s| s.id);
        let ids = segment_ids(dir)?;
        let size = |id: u64| {
            ["pcap", "idx"]
                .iter()
                .filter_map(|e| fs::metadata(seg_path(dir, id, e)).ok())
                .map(|m| m.len())
                .sum::<u64>()
        };
        let mut total: u64 = ids.iter().map(|i| size(*i)).sum::<u64>() + self.cfg.segment_bytes;
        for id in ids {
            if total <= self.cfg.total_bytes || Some(id) == current {
                break;
            }
            total = total.saturating_sub(size(id));
            for e in ["pcap", "idx"] {
                match fs::remove_file(seg_path(dir, id, e)) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
            }
            self.segments_deleted += 1;
        }
        Ok(())
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn write_index(dir: &Path, seg: &Segment) -> Result<(), NdrError> {
    let tmp = seg_path(dir, seg.id, "idx.tmp");
    let mut w = BufWriter::new(File::create(&tmp)?);
    writeln!(w, "# {} {} {}", seg.first, seg.last, seg.linktype)?;
    for (cid, (a, b)) in &seg.flows {
        writeln!(w, "{cid} {a} {b}")?;
    }
    w.flush()?;
    drop(w);
    fs::rename(&tmp, seg_path(dir, seg.id, "idx"))?;
    Ok(())
}

enum IndexAnswer {
    /// The flow is in this segment within the time range.
    Yes,
    No,
    /// No usable index: scan the segment.
    Unknown,
}

fn consult_index(dir: &Path, id: u64, cid: &str, from: i64, to: i64) -> IndexAnswer {
    let pcap = seg_path(dir, id, "pcap");
    let idx = seg_path(dir, id, "idx");
    let (Ok(pm), Ok(im)) = (fs::metadata(&pcap), fs::metadata(&idx)) else {
        return IndexAnswer::Unknown;
    };
    // An index older than its segment misses the newest packets.
    if let (Ok(pt), Ok(it)) = (pm.modified(), im.modified())
        && pt > it
    {
        return IndexAnswer::Unknown;
    }
    let Ok(f) = File::open(&idx) else {
        return IndexAnswer::Unknown;
    };
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else {
            return IndexAnswer::Unknown;
        };
        let mut parts = line.split(' ');
        let first = parts.next().unwrap_or("");
        if first == "#" {
            continue;
        }
        if first == cid {
            let a: i64 = parts
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(i64::MIN);
            let b: i64 = parts
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(i64::MAX);
            return if b >= from && a <= to {
                IndexAnswer::Yes
            } else {
                IndexAnswer::No
            };
        }
    }
    IndexAnswer::No
}

pub(crate) fn extract(
    dir: &Path,
    cid: &str,
    from: OffsetDateTime,
    to: OffsetDateTime,
    out: &mut dyn Write,
) -> Result<crate::pcap::ExtractStats, NdrError> {
    let from_ns = i64::try_from(from.unix_timestamp_nanos()).unwrap_or(i64::MIN);
    let to_ns = i64::try_from(to.unix_timestamp_nanos()).unwrap_or(i64::MAX);
    let mut stats = crate::pcap::ExtractStats::default();
    let mut writer: Option<PcapWriter<&mut dyn Write>> = None;
    let mut buf = Vec::new();
    let mut header_linktype = None;
    for id in segment_ids(dir)? {
        if let IndexAnswer::No = consult_index(dir, id, cid, from_ns, to_ns) {
            continue;
        }
        // The ring may delete the segment between listing and opening it.
        let Ok(f) = File::open(seg_path(dir, id, "pcap")) else {
            continue;
        };
        stats.segments_scanned += 1;
        let Ok(mut r) = PcapReader::new(BufReader::with_capacity(256 * 1024, f)) else {
            continue;
        };
        // The open segment may end mid-record; stop at the first error.
        while let Ok(Some(m)) = r.next_packet(&mut buf) {
            if m.ts_ns < from_ns || m.ts_ns > to_ns {
                continue;
            }
            if frame_community_id(m.linktype, &buf).as_deref() != Some(cid) {
                continue;
            }
            if writer.is_none() {
                header_linktype = Some(m.linktype);
                writer = Some(PcapWriter::new(&mut *out, m.linktype, 262_144)?);
            }
            if header_linktype != Some(m.linktype) {
                continue;
            }
            if let Some(w) = writer.as_mut() {
                w.write(m.ts_ns, &buf, m.wire_len)?;
                stats.packets += 1;
            }
        }
    }
    match writer {
        Some(mut w) => w.flush()?,
        // No packets: still a valid, empty capture.
        None => PcapWriter::new(&mut *out, crate::decode::LINKTYPE_ETHERNET, 262_144)?.flush()?,
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::LINKTYPE_ETHERNET;
    use crate::decode::build::{tcp4, udp4};

    fn cid(f: &[u8]) -> String {
        frame_community_id(LINKTYPE_ETHERNET, f).unwrap()
    }

    #[test]
    fn segments_rotate_cap_and_extract_one_flow() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = RingConfig {
            dir: dir.path().to_owned(),
            segment_bytes: 4096,
            total_bytes: 3 * 4096,
            snaplen: 65535,
        };
        let mut ring = Ring::open(cfg.clone()).unwrap();
        let a = udp4(("10.0.0.5", 5000), ("10.0.0.9", 53), &[1u8; 100]);
        let b = tcp4(("10.0.0.6", 6000), ("10.0.0.9", 443), 1, 0, 2, &[2u8; 100]);
        let t0 = 1_800_000_000_000_000_000i64;
        for i in 0..200i64 {
            let f = if i % 2 == 0 { &a } else { &b };
            ring.write(
                t0 + i * 1_000_000_000,
                LINKTYPE_ETHERNET,
                f,
                f.len(),
                Some(&cid(f)),
            )
            .unwrap();
        }
        ring.close().unwrap();
        let ids = segment_ids(dir.path()).unwrap();
        assert!(ids.len() <= 3, "the cap holds: {ids:?}");
        assert!(ring.segments_deleted > 0);

        let mut out = Vec::new();
        let from = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let to = from + time::Duration::hours(1);
        let st = extract(dir.path(), &cid(&b), from, to, &mut out).unwrap();
        assert!(st.packets > 0);
        let mut r = PcapReader::new(&out[..]).unwrap();
        let mut buf = Vec::new();
        let mut n = 0;
        while let Some(m) = r.next_packet(&mut buf).unwrap() {
            assert_eq!(buf, b);
            assert!(m.ts_ns >= t0);
            n += 1;
        }
        assert_eq!(n, st.packets);

        // A time range before the capture finds nothing but is still a pcap.
        let mut out = Vec::new();
        let st = extract(
            dir.path(),
            &cid(&b),
            from - time::Duration::days(1),
            from - time::Duration::hours(1),
            &mut out,
        )
        .unwrap();
        assert_eq!(st.packets, 0);
        assert!(
            PcapReader::new(&out[..])
                .unwrap()
                .next_packet(&mut buf)
                .unwrap()
                .is_none()
        );

        // A reopened ring continues numbering after the existing segments.
        let ring = Ring::open(cfg).unwrap();
        assert_eq!(ring.next_id, ids.last().unwrap() + 1);
    }

    #[test]
    fn extract_scans_a_segment_without_an_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut ring = Ring::open(RingConfig::new(dir.path(), 1, 10, 65535)).unwrap();
        let a = udp4(("10.0.0.5", 5000), ("10.0.0.9", 53), b"x");
        ring.write(1_000_000_000, LINKTYPE_ETHERNET, &a, a.len(), None)
            .unwrap();
        ring.close().unwrap();
        fs::remove_file(seg_path(dir.path(), 0, "idx")).unwrap();
        let mut out = Vec::new();
        let st = extract(
            dir.path(),
            &cid(&a),
            OffsetDateTime::UNIX_EPOCH,
            OffsetDateTime::from_unix_timestamp(10).unwrap(),
            &mut out,
        )
        .unwrap();
        assert_eq!((st.segments_scanned, st.packets), (1, 1));
    }
}
