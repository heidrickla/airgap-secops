//! The event log collector: one subscription per channel, resumed after a
//! saved bookmark, so a restart neither loses nor repeats events.
//!
//! The order is what makes that hold: a batch is read, handed to the
//! [`Durable`] sink (which returns once the events are on disk or sent),
//! and only then is the bookmark after its last event saved. A crash
//! between the two re-reads that one batch (at least once); a clean stop
//! finishes the batch in hand and saves its bookmark, so nothing repeats.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secops_core::Event;
use secops_winlog::{SYSMON_PRESENT, WinEvent, parse_xml};

use super::channels::Channel;
use super::respond::Ledger;

/// Where a subscription starts when the channel has no bookmark yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Only events logged from now on.
    Future,
    /// Every event the channel still holds.
    Oldest,
}

/// A batch read from a subscription: rendered event XML, and the bookmark
/// that points after the last one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Batch {
    pub records: Vec<String>,
    pub bookmark: Option<String>,
}

/// A live subscription to one channel (`EvtSubscribe` on Windows).
pub trait Subscription: Send {
    /// Up to `max` events, waiting at most `wait` for the first one.
    fn next_batch(&mut self, max: usize, wait: Duration) -> io::Result<Batch>;
}

/// Opens subscriptions. A bookmark the log no longer holds (the log was
/// cleared or wrapped) starts at the oldest event instead.
pub trait EventSource: Send {
    fn subscribe(
        &mut self,
        channel: &Channel,
        bookmark: Option<&str>,
        start: Start,
    ) -> io::Result<Box<dyn Subscription>>;
}

/// Saved bookmarks, one per channel.
pub trait BookmarkStore: Send + Sync {
    fn load(&self, channel: &str) -> Option<String>;
    fn save(&self, channel: &str, bookmark: &str) -> io::Result<()>;
}

/// Takes a batch of events and returns once they are kept: written to the
/// agent's disk buffer or sent. An error means they were not, and the
/// collector reads them again.
pub trait Durable: Send + Sync {
    fn persist(&self, events: Vec<Event>) -> io::Result<()>;
}

/// Bookmarks as files under `state_dir/bookmarks`, written by rename.
pub struct FileBookmarks {
    dir: PathBuf,
}

impl FileBookmarks {
    pub fn new(state_dir: &Path) -> io::Result<FileBookmarks> {
        let dir = state_dir.join("bookmarks");
        std::fs::create_dir_all(&dir)?;
        Ok(FileBookmarks { dir })
    }

    fn path(&self, channel: &str) -> PathBuf {
        let safe: String = channel
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        // Two names that differ only in replaced characters still get two files.
        let tag = &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(channel.as_bytes()))[..8];
        self.dir.join(format!("{safe}-{tag}.xml"))
    }
}

impl BookmarkStore for FileBookmarks {
    fn load(&self, channel: &str) -> Option<String> {
        std::fs::read_to_string(self.path(channel))
            .ok()
            .filter(|s| !s.trim().is_empty())
    }

    fn save(&self, channel: &str, bookmark: &str) -> io::Result<()> {
        let path = self.path(channel);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bookmark)?;
        std::fs::rename(&tmp, &path)
    }
}

/// What one step did, for the heartbeat.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StepReport {
    pub events: usize,
    /// Records that were not event XML; they are skipped, not retried.
    pub unreadable: usize,
}

/// The collector for one channel.
pub struct ChannelCollector {
    pub channel: Channel,
    start: Start,
    batch: usize,
    wait: Duration,
    sub: Option<Box<dyn Subscription>>,
    /// Whether Sysmon is collected too, which makes Security 4688 a duplicate.
    pub sysmon_present: bool,
    /// Process starts are recorded here, so `kill` can check a pid.
    pub ledger: Option<Arc<Mutex<Ledger>>>,
}

impl ChannelCollector {
    pub fn new(channel: Channel, backfill: bool, batch: usize) -> ChannelCollector {
        ChannelCollector {
            channel,
            start: if backfill {
                Start::Oldest
            } else {
                Start::Future
            },
            batch: batch.clamp(1, 4096),
            wait: Duration::from_secs(1),
            sub: None,
            sysmon_present: false,
            ledger: None,
        }
    }

    /// The event the agent sends for one record.
    pub fn convert(&self, we: &WinEvent) -> Event {
        let mut e = we.to_raw_event();
        if self.sysmon_present && we.event_id == 4688 && we.is(secops_winlog::channel::SECURITY) {
            e.fields.insert(SYSMON_PRESENT.into(), "true".into());
        }
        e
    }

    /// Reads one batch, makes it durable, then moves the bookmark past it.
    /// On any error the subscription is dropped, so the next step opens it
    /// again from the saved bookmark.
    pub fn step(
        &mut self,
        source: &mut dyn EventSource,
        bookmarks: &dyn BookmarkStore,
        out: &dyn Durable,
    ) -> io::Result<StepReport> {
        let r = self.step_inner(source, bookmarks, out);
        if r.is_err() {
            self.sub = None;
        }
        r
    }

    fn step_inner(
        &mut self,
        source: &mut dyn EventSource,
        bookmarks: &dyn BookmarkStore,
        out: &dyn Durable,
    ) -> io::Result<StepReport> {
        if self.sub.is_none() {
            let saved = bookmarks.load(&self.channel.name);
            self.sub = Some(source.subscribe(&self.channel, saved.as_deref(), self.start)?);
        }
        let sub = self.sub.as_mut().expect("opened above");
        let batch = sub.next_batch(self.batch, self.wait)?;
        let mut report = StepReport::default();
        let mut events = Vec::with_capacity(batch.records.len());
        for xml in &batch.records {
            match parse_xml(xml) {
                Ok(we) => {
                    if let Some(l) = &self.ledger {
                        l.lock().unwrap_or_else(|e| e.into_inner()).observe(&we);
                    }
                    events.push(self.convert(&we));
                }
                Err(e) => {
                    tracing::debug!(channel = %self.channel.name, error = %e, "unreadable event record");
                    report.unreadable += 1;
                }
            }
        }
        report.events = events.len();
        if !events.is_empty() {
            out.persist(events)?;
        }
        if let Some(b) = &batch.bookmark {
            bookmarks.save(&self.channel.name, b)?;
        }
        Ok(report)
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::HashMap;

    use super::*;

    /// Each subscription opened: channel, bookmark, start.
    pub type Opened = Vec<(String, Option<String>, Start)>;

    /// A channel log in memory: record ids from 1, bookmarks are the last id read.
    #[derive(Clone, Default)]
    pub struct FakeLog {
        pub records: Arc<Mutex<HashMap<String, Vec<u64>>>>,
        pub subscriptions: Arc<Mutex<Opened>>,
    }

    pub fn xml(channel: &str, id: u32, record: u64) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID>\
             <TimeCreated SystemTime='2026-12-15T10:00:00.0000000Z'/><EventRecordID>{record}</EventRecordID>\
             <Channel>{channel}</Channel><Computer>PC1</Computer></System>\
             <EventData><Data Name='NewProcessId'>0x10</Data></EventData></Event>"
        )
    }

    impl FakeLog {
        pub fn log(&self, channel: &str, n: u64) {
            let mut r = self.records.lock().unwrap();
            let v = r.entry(channel.to_owned()).or_default();
            let next = v.last().copied().unwrap_or(0) + 1;
            v.extend(next..next + n);
        }
    }

    struct FakeSub {
        log: FakeLog,
        channel: String,
        after: u64,
    }

    impl Subscription for FakeSub {
        fn next_batch(&mut self, max: usize, _wait: Duration) -> io::Result<Batch> {
            let r = self.log.records.lock().unwrap();
            let ids: Vec<u64> = r
                .get(&self.channel)
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|i| *i > self.after)
                        .take(max)
                        .collect()
                })
                .unwrap_or_default();
            let Some(last) = ids.last().copied() else {
                return Ok(Batch::default());
            };
            self.after = last;
            Ok(Batch {
                records: ids.iter().map(|i| xml(&self.channel, 4688, *i)).collect(),
                bookmark: Some(last.to_string()),
            })
        }
    }

    impl EventSource for FakeLog {
        fn subscribe(
            &mut self,
            channel: &Channel,
            bookmark: Option<&str>,
            start: Start,
        ) -> io::Result<Box<dyn Subscription>> {
            self.subscriptions.lock().unwrap().push((
                channel.name.clone(),
                bookmark.map(str::to_owned),
                start,
            ));
            let newest = self
                .records
                .lock()
                .unwrap()
                .get(&channel.name)
                .and_then(|v| v.last().copied())
                .unwrap_or(0);
            let after = match (bookmark.and_then(|b| b.parse().ok()), start) {
                (Some(b), _) => b,
                (None, Start::Oldest) => 0,
                (None, Start::Future) => newest,
            };
            Ok(Box::new(FakeSub {
                log: self.clone(),
                channel: channel.name.clone(),
                after,
            }))
        }
    }

    #[derive(Default)]
    pub struct MemBookmarks(pub Mutex<HashMap<String, String>>);

    impl BookmarkStore for MemBookmarks {
        fn load(&self, channel: &str) -> Option<String> {
            self.0.lock().unwrap().get(channel).cloned()
        }
        fn save(&self, channel: &str, b: &str) -> io::Result<()> {
            self.0.lock().unwrap().insert(channel.into(), b.into());
            Ok(())
        }
    }

    /// Keeps what it is given, or fails while `fail` is set.
    #[derive(Default)]
    pub struct Kept {
        pub events: Mutex<Vec<Event>>,
        pub fail: Mutex<bool>,
    }

    impl Durable for Kept {
        fn persist(&self, events: Vec<Event>) -> io::Result<()> {
            if *self.fail.lock().unwrap() {
                return Err(io::Error::other("disk full"));
            }
            self.events.lock().unwrap().extend(events);
            Ok(())
        }
    }

    fn records(k: &Kept) -> Vec<u64> {
        k.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e.get("winlog.record_id")?.parse().ok())
            .collect()
    }

    fn security() -> Channel {
        Channel {
            name: "Security".into(),
            query: "*".into(),
        }
    }

    #[test]
    fn a_restart_resumes_after_the_bookmark_without_loss_or_repeats() {
        let mut log = FakeLog::default();
        log.log("Security", 5);
        let marks = MemBookmarks::default();
        let kept = Kept::default();

        // First start with backfill reads what the log holds, in batches.
        let mut c = ChannelCollector::new(security(), true, 2);
        for _ in 0..4 {
            c.step(&mut log, &marks, &kept).unwrap();
        }
        assert_eq!(records(&kept), [1, 2, 3, 4, 5]);
        assert_eq!(marks.load("Security").as_deref(), Some("5"));

        // The agent stops; events keep coming; a new collector resumes.
        log.log("Security", 3);
        let mut c = ChannelCollector::new(security(), true, 100);
        let r = c.step(&mut log, &marks, &kept).unwrap();
        assert_eq!(r.events, 3);
        assert_eq!(records(&kept), [1, 2, 3, 4, 5, 6, 7, 8]);
        let subs = log.subscriptions.lock().unwrap().clone();
        assert_eq!(
            subs[1],
            ("Security".into(), Some("5".into()), Start::Oldest)
        );
    }

    #[test]
    fn the_bookmark_moves_only_after_the_batch_is_kept() {
        let mut log = FakeLog::default();
        log.log("Security", 3);
        let marks = MemBookmarks::default();
        marks.save("Security", "0").unwrap();
        let kept = Kept::default();
        let mut c = ChannelCollector::new(security(), false, 10);
        *kept.fail.lock().unwrap() = true;
        assert!(c.step(&mut log, &marks, &kept).is_err());
        assert_eq!(marks.load("Security").as_deref(), Some("0"));
        // The failed batch is read again from the saved bookmark.
        *kept.fail.lock().unwrap() = false;
        c.step(&mut log, &marks, &kept).unwrap();
        assert_eq!(records(&kept), [1, 2, 3]);
        assert_eq!(marks.load("Security").as_deref(), Some("3"));
        assert_eq!(log.subscriptions.lock().unwrap().len(), 2);
    }

    #[test]
    fn without_a_bookmark_or_backfill_only_new_events_come() {
        let mut log = FakeLog::default();
        log.log("Security", 50);
        let marks = MemBookmarks::default();
        let kept = Kept::default();
        let mut c = ChannelCollector::new(security(), false, 10);
        assert_eq!(c.step(&mut log, &marks, &kept).unwrap().events, 0);
        log.log("Security", 1);
        c.step(&mut log, &marks, &kept).unwrap();
        assert_eq!(records(&kept), [51]);
    }

    #[test]
    fn process_audit_events_are_marked_while_sysmon_is_collected() {
        let mut log = FakeLog::default();
        log.log("Security", 1);
        let (marks, kept) = (MemBookmarks::default(), Kept::default());
        let mut c = ChannelCollector::new(security(), true, 10);
        c.sysmon_present = true;
        let ledger = Arc::new(Mutex::new(Ledger::default()));
        c.ledger = Some(ledger.clone());
        c.step(&mut log, &marks, &kept).unwrap();
        assert_eq!(
            ledger.lock().unwrap().len(),
            1,
            "the start went into the kill ledger"
        );
        let e = kept.events.lock().unwrap()[0].clone();
        assert_eq!(e.kind, secops_winlog::RAW_KIND);
        assert_eq!(e.get(SYSMON_PRESENT).as_deref(), Some("true"));
    }

    #[test]
    fn unreadable_records_are_skipped_and_not_reread() {
        struct Bad;
        impl Subscription for Bad {
            fn next_batch(&mut self, _: usize, _: Duration) -> io::Result<Batch> {
                Ok(Batch {
                    records: vec!["<garbage".into(), xml("Security", 4624, 9)],
                    bookmark: Some("9".into()),
                })
            }
        }
        struct Src;
        impl EventSource for Src {
            fn subscribe(
                &mut self,
                _: &Channel,
                _: Option<&str>,
                _: Start,
            ) -> io::Result<Box<dyn Subscription>> {
                Ok(Box::new(Bad))
            }
        }
        let (marks, kept) = (MemBookmarks::default(), Kept::default());
        let mut c = ChannelCollector::new(security(), true, 10);
        let r = c.step(&mut Src, &marks, &kept).unwrap();
        assert_eq!((r.events, r.unreadable), (1, 1));
        assert_eq!(marks.load("Security").as_deref(), Some("9"));
    }

    #[test]
    fn file_bookmarks_survive_and_keep_channels_apart() {
        let dir = tempfile::tempdir().unwrap();
        let b = FileBookmarks::new(dir.path()).unwrap();
        b.save("Microsoft-Windows-Sysmon/Operational", "<BookmarkList/>")
            .unwrap();
        b.save("Microsoft-Windows-Sysmon_Operational", "other")
            .unwrap();
        let again = FileBookmarks::new(dir.path()).unwrap();
        assert_eq!(
            again
                .load("Microsoft-Windows-Sysmon/Operational")
                .as_deref(),
            Some("<BookmarkList/>")
        );
        assert_eq!(
            again
                .load("Microsoft-Windows-Sysmon_Operational")
                .as_deref(),
            Some("other")
        );
        assert_eq!(again.load("Security"), None);
    }
}
