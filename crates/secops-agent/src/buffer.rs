//! The disk buffer: events kept while the server is unreachable, in segment
//! files of JSON lines, bounded in bytes, oldest segment dropped first.

use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use secops_core::Event;

const SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

struct Segment {
    path: PathBuf,
    events: u64,
    bytes: u64,
}

pub struct DiskBuffer {
    dir: PathBuf,
    max_bytes: u64,
    segments: VecDeque<Segment>,
    next: u64,
    /// Events dropped because the buffer was full, since start.
    pub dropped: u64,
}

impl DiskBuffer {
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<DiskBuffer> {
        std::fs::create_dir_all(dir)?;
        let mut names: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)?
            .filter_map(|e| {
                let p = e.ok()?.path();
                let n = p.file_stem()?.to_str()?.parse().ok()?;
                (p.extension()? == "jsonl").then_some((n, p))
            })
            .collect();
        names.sort();
        let mut segments = VecDeque::new();
        for (_, path) in &names {
            let f = std::fs::File::open(path)?;
            let bytes = f.metadata()?.len();
            let events = io::BufReader::new(f).lines().count() as u64;
            segments.push_back(Segment {
                path: path.clone(),
                events,
                bytes,
            });
        }
        Ok(DiskBuffer {
            dir: dir.to_path_buf(),
            max_bytes,
            next: names.last().map_or(0, |n| n.0 + 1),
            segments,
            dropped: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.segments.iter().map(|s| s.events).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.bytes).sum()
    }

    /// Appends events, then drops the oldest segments while over the limit.
    pub fn push(&mut self, events: &[Event]) -> io::Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut data = Vec::new();
        for e in events {
            serde_json::to_writer(&mut data, e)?;
            data.push(b'\n');
        }
        let fresh = self
            .segments
            .back()
            .is_none_or(|s| s.bytes + data.len() as u64 > SEGMENT_BYTES);
        if fresh {
            let path = self.dir.join(format!("{:012}.jsonl", self.next));
            self.next += 1;
            self.segments.push_back(Segment {
                path,
                events: 0,
                bytes: 0,
            });
        }
        let seg = self.segments.back_mut().expect("just ensured");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&seg.path)?;
        f.write_all(&data)?;
        seg.events += events.len() as u64;
        seg.bytes += data.len() as u64;
        while self.bytes() > self.max_bytes && self.segments.len() > 1 {
            let old = self.segments.pop_front().expect("more than one");
            self.dropped += old.events;
            let _ = std::fs::remove_file(&old.path);
        }
        Ok(())
    }

    /// The oldest segment's events, without removing them.
    pub fn peek(&self) -> io::Result<Option<Vec<Event>>> {
        let Some(seg) = self.segments.front() else {
            return Ok(None);
        };
        let f = std::fs::File::open(&seg.path)?;
        let events = io::BufReader::new(f)
            .lines()
            .map_while(Result::ok)
            // A torn last line from a crash is skipped, not fatal.
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        Ok(Some(events))
    }

    /// Removes the oldest segment after it was delivered.
    pub fn pop(&mut self) {
        if let Some(seg) = self.segments.pop_front() {
            let _ = std::fs::remove_file(&seg.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: usize) -> Event {
        let mut e = Event::new("agent", "h", &format!("event {i} {}", "x".repeat(200)));
        e.kind = "edr.process".into();
        e
    }

    #[test]
    fn events_survive_a_restart_in_order() {
        let d = tempfile::tempdir().unwrap();
        let mut b = DiskBuffer::open(d.path(), 1 << 30).unwrap();
        b.push(&[ev(1), ev(2)]).unwrap();
        b.push(&[ev(3)]).unwrap();
        drop(b);
        let mut b = DiskBuffer::open(d.path(), 1 << 30).unwrap();
        assert_eq!(b.len(), 3);
        let got = b.peek().unwrap().unwrap();
        assert_eq!(
            got.iter()
                .map(|e| e.message[..7].to_owned())
                .collect::<Vec<_>>(),
            ["event 1", "event 2", "event 3"]
        );
        b.pop();
        assert!(b.is_empty() && b.peek().unwrap().is_none());
    }

    #[test]
    fn a_full_buffer_drops_the_oldest_and_counts_them() {
        let d = tempfile::tempdir().unwrap();
        let mut b = DiskBuffer::open(d.path(), 10 * 1024 * 1024).unwrap();
        let batch: Vec<Event> = (0..1000).map(ev).collect();
        for _ in 0..60 {
            b.push(&batch).unwrap();
        }
        assert!(b.bytes() <= 10 * 1024 * 1024, "{}", b.bytes());
        assert!(b.dropped > 0);
        assert_eq!(b.len() + b.dropped, 60_000);
        let first = b.peek().unwrap().unwrap();
        assert!(!first.is_empty());
    }

    #[test]
    fn a_torn_line_is_skipped() {
        let d = tempfile::tempdir().unwrap();
        let mut b = DiskBuffer::open(d.path(), 1 << 30).unwrap();
        b.push(&[ev(1)]).unwrap();
        let seg = std::fs::read_dir(d.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut f = std::fs::OpenOptions::new().append(true).open(seg).unwrap();
        f.write_all(b"{\"id\": \"trunc").unwrap();
        assert_eq!(b.peek().unwrap().unwrap().len(), 1);
    }
}
