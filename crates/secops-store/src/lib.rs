//! secops-store: day-partitioned event storage with full-text search.
//!
//! Each UTC day is its own tantivy index under `<root>/YYYY-MM-DD/`, so a
//! search touches only the days its time range overlaps and retention drops
//! whole directories. Every document holds the event as JSON plus the indexed
//! fields: the message as words, every other field as exact lowercase terms,
//! and the time as a fast i64 (microseconds since the epoch).
//!
//! Appends become visible after [`Store::commit`]. Call it before dropping the
//! store, or the last uncommitted appends are lost.

mod columns;
mod filter;
mod index;

pub use columns::IndexedBatch;
pub use filter::{CmpOp, Filter, glob_match, tokenize};

use index::{Candidates, Fields, micros};
use secops_core::{Event, TimeRange};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tantivy::collector::Count;
use tantivy::query::{Query, RangeQuery};
use tantivy::schema::Value;
use tantivy::{
    DocAddress, Index, IndexReader, IndexWriter, ReloadPolicy, Searcher, TantivyDocument, Term,
};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime, UtcOffset};

/// Indexing memory for one day's writer. Writers exist only for days being
/// appended to, so this bounds memory per active day.
const WRITER_BUDGET: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("index: {0}")]
    Index(#[from] tantivy::TantivyError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("event json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0} has an index with a different schema")]
    Schema(PathBuf),
}

/// Bounds over the entire requested range and counts for the trailing day.
/// Hour keys are UTC hours since the Unix epoch, including empty buckets.
#[derive(Default, Debug)]
pub struct Activity {
    pub first: Option<OffsetDateTime>,
    pub last: Option<OffsetDateTime>,
    pub hours: BTreeMap<i64, u64>,
}

/// Size of one day partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DayStats {
    #[serde(serialize_with = "serialize_day")]
    pub day: Date,
    pub events: u64,
    pub bytes: u64,
}

fn serialize_day<S: Serializer>(day: &Date, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&day_name(*day))
}

/// The directory name of a day: `YYYY-MM-DD`.
pub fn day_name(day: Date) -> String {
    day.format(format_description!("[year]-[month]-[day]"))
        .expect("a date always formats")
}

fn parse_day(name: &str) -> Option<Date> {
    Date::parse(name, format_description!("[year]-[month]-[day]")).ok()
}

fn utc_day(t: OffsetDateTime) -> Date {
    t.to_offset(UtcOffset::UTC).date()
}

struct Partition {
    index: Index,
    reader: IndexReader,
    writer: Mutex<Option<IndexWriter<TantivyDocument>>>,
    /// Appended to since the last commit.
    dirty: AtomicBool,
}

/// The event store. Cheap to share behind an `Arc`; every method takes `&self`.
pub struct Store {
    root: PathBuf,
    retention_days: u32,
    fields: Fields,
    parts: Mutex<BTreeMap<Date, Arc<Partition>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic elsewhere must not wedge the store; the data behind it is still sound.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Store {
    /// Opens or creates a store under `dir`. `retention_days` is how many UTC
    /// days [`Store::apply_retention`] keeps, today included; 0 keeps everything.
    /// Partitions open lazily, on first use.
    pub fn open(dir: impl AsRef<Path>, retention_days: u32) -> Result<Store, StoreError> {
        let root = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        Ok(Store {
            root,
            retention_days,
            fields: Fields::new(),
            parts: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// Adds events to their days' partitions. They become searchable after
    /// the next [`Store::commit`].
    pub fn append(&self, events: &[Event]) -> Result<(), StoreError> {
        let mut by_day: BTreeMap<Date, Vec<&Event>> = BTreeMap::new();
        for e in events {
            by_day.entry(utc_day(e.time)).or_default().push(e);
        }
        for (day, events) in by_day {
            let part = self.partition(day, true)?.expect("created on demand");
            let mut writer = lock(&part.writer);
            if writer.is_none() {
                *writer = Some(part.index.writer_with_num_threads(1, WRITER_BUDGET)?);
            }
            let w = writer.as_mut().expect("just set");
            for e in events {
                w.add_document(self.fields.to_doc(e)?)?;
            }
            part.dirty.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Makes every append so far searchable. Writers of days that saw no
    /// appends since the previous commit are closed to free their memory.
    pub fn commit(&self) -> Result<(), StoreError> {
        let parts: Vec<Arc<Partition>> = lock(&self.parts).values().cloned().collect();
        for part in parts {
            let mut writer = lock(&part.writer);
            if part.dirty.swap(false, Ordering::SeqCst) {
                if let Some(w) = writer.as_mut() {
                    w.commit()?;
                }
                part.reader.reload()?;
            } else {
                *writer = None;
            }
        }
        Ok(())
    }

    /// Events matching `filter` in `range` (from inclusive, to exclusive, so
    /// back-to-back windows never count an event twice), newest first,
    /// at most `limit`.
    pub fn search(
        &self,
        filter: &Filter,
        range: TimeRange,
        limit: usize,
    ) -> Result<Vec<Event>, StoreError> {
        let mut out = Vec::new();
        self.scan_limit(filter, range, limit as u64, &mut |e| {
            out.push(e);
            true
        })?;
        Ok(out)
    }

    /// Visits every matching event newest first until `visit` returns false.
    /// Returns how many events were visited.
    pub fn scan(
        &self,
        filter: &Filter,
        range: TimeRange,
        visit: &mut dyn FnMut(Event) -> bool,
    ) -> Result<u64, StoreError> {
        self.scan_limit(filter, range, u64::MAX, visit)
    }

    /// Visits at most `limit` matching events in scan order. The count
    /// includes the last event if the visitor stops by returning false.
    pub fn scan_limit(
        &self,
        filter: &Filter,
        range: TimeRange,
        limit: u64,
        visit: &mut dyn FnMut(Event) -> bool,
    ) -> Result<u64, StoreError> {
        if limit == 0 {
            return Ok(0);
        }
        let lowered = self.fields.lower(filter);
        let query = lowered.within(self.time_query(range));
        let mut visited = 0;
        for day in self.days_in(range)?.into_iter().rev() {
            let Some(part) = self.partition(day, false)? else {
                continue;
            };
            let searcher = part.reader.searcher();
            let candidates = Candidates::new(&searcher, &*query)?;
            // A post-filter can reject a whole page before the first match.
            let want = if lowered.exact {
                limit - visited
            } else {
                u64::MAX
            };
            let complete = candidates.newest_first(want, |addr| {
                let e = self.load(&searcher, addr)?;
                if !lowered.exact && !filter.matches(&e) {
                    return Ok(true);
                }
                visited += 1;
                Ok(visit(e) && visited < limit)
            })?;
            if !complete {
                break;
            }
        }
        Ok(visited)
    }

    /// How many events match. Answered from the index alone when the filter
    /// lowers exactly; otherwise candidates are checked one by one.
    pub fn count(&self, filter: &Filter, range: TimeRange) -> Result<u64, StoreError> {
        let lowered = self.fields.lower(filter);
        let query = lowered.within(self.time_query(range));
        let mut total = 0;
        for day in self.days_in(range)? {
            if let Some(part) = self.partition(day, false)? {
                let searcher = part.reader.searcher();
                if lowered.exact {
                    total += searcher.search(&*query, &Count)? as u64;
                } else {
                    Candidates::new(&searcher, &*query)?.unordered(|addr| {
                        total += u64::from(filter.matches(&self.load(&searcher, addr)?));
                        Ok(true)
                    })?;
                }
            }
        }
        Ok(total)
    }

    /// Scan the time column without sorting hits or applying the interactive
    /// row limit. Only the boundary documents need decoding for their original
    /// timestamps unless the filter itself needs a post-check.
    pub fn activity(&self, filter: &Filter, range: TimeRange) -> Result<Activity, StoreError> {
        const HOUR: i64 = 3_600_000_000;
        let mut activity = Activity::default();
        if range.from >= range.to {
            return Ok(activity);
        }
        let start = micros(range.from).max(micros(range.to) - 24 * HOUR);
        let end = micros(range.to);
        for hour in start.div_euclid(HOUR)..=(end - 1).div_euclid(HOUR) {
            activity.hours.insert(hour, 0);
        }
        let lowered = self.fields.lower(filter);
        let query = lowered.within(self.time_query(range));
        for day in self.days_in(range)? {
            let Some(part) = self.partition(day, false)? else {
                continue;
            };
            let searcher = part.reader.searcher();
            let times = searcher
                .segment_readers()
                .iter()
                .map(|s| s.fast_fields().i64("time"))
                .collect::<tantivy::Result<Vec<_>>>()?;
            let mut first = None;
            let mut last = None;
            Candidates::new(&searcher, &*query)?.unordered(|addr| {
                if !lowered.exact && !filter.matches(&self.load(&searcher, addr)?) {
                    return Ok(true);
                }
                let us = times[addr.segment_ord as usize]
                    .first(addr.doc_id)
                    .ok_or_else(|| std::io::Error::other("event has no indexed time"))?;
                if us >= start {
                    *activity.hours.entry(us.div_euclid(HOUR)).or_default() += 1;
                }
                // Newest-first searches order equal microseconds by decreasing
                // document address. Earliest keeps the first such row, latest the last.
                if first.is_none_or(|(t, _)| us <= t) {
                    first = Some((us, addr));
                }
                if last.is_none_or(|(t, _)| us > t) {
                    last = Some((us, addr));
                }
                Ok(true)
            })?;
            // Partitions are visited in increasing UTC day order.
            if activity.first.is_none()
                && let Some((_, addr)) = first
            {
                activity.first = Some(self.load(&searcher, addr)?.time);
            }
            if let Some((_, addr)) = last {
                activity.last = Some(self.load(&searcher, addr)?.time);
            }
        }
        Ok(activity)
    }

    /// One event by id. Tries the day the id's UUIDv7 timestamp names first,
    /// since ingest usually creates the id close to the event's time.
    pub fn get(&self, id: uuid::Uuid) -> Result<Option<Event>, StoreError> {
        let mut days = self.days()?;
        days.reverse();
        let hint = id
            .get_timestamp()
            .and_then(|ts| OffsetDateTime::from_unix_timestamp(ts.to_unix().0 as i64).ok())
            .map(utc_day);
        if let Some(h) = hint
            && let Some(pos) = days.iter().position(|d| *d == h)
        {
            let d = days.remove(pos);
            days.insert(0, d);
        }
        let query = self.fields.id_query(id);
        for day in days {
            let Some(part) = self.partition(day, false)? else {
                continue;
            };
            let searcher = part.reader.searcher();
            let mut found = None;
            Candidates::new(&searcher, &query)?.unordered(|addr| {
                found = Some(self.load(&searcher, addr)?);
                Ok(false)
            })?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Days that have a partition on disk, oldest first.
    pub fn days(&self) -> Result<Vec<Date>, StoreError> {
        let mut days = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && let Some(day) = entry.file_name().to_str().and_then(parse_day)
            {
                days.push(day);
            }
        }
        days.sort();
        Ok(days)
    }

    /// Deletes every day older than the retention window ending on `now`'s
    /// UTC day, and returns the days deleted.
    pub fn apply_retention(&self, now: OffsetDateTime) -> Result<Vec<Date>, StoreError> {
        if self.retention_days == 0 {
            return Ok(Vec::new());
        }
        let oldest_kept = utc_day(now) - Duration::days(i64::from(self.retention_days) - 1);
        let mut deleted = Vec::new();
        for day in self.days()? {
            if day >= oldest_kept {
                continue;
            }
            // Close the partition first so no writer holds files we delete.
            if let Some(part) = lock(&self.parts).remove(&day) {
                *lock(&part.writer) = None;
            }
            std::fs::remove_dir_all(self.root.join(day_name(day)))?;
            deleted.push(day);
        }
        Ok(deleted)
    }

    /// Committed events and bytes on disk per day, oldest first.
    pub fn stats(&self) -> Result<Vec<DayStats>, StoreError> {
        let mut out = Vec::new();
        for day in self.days()? {
            let Some(part) = self.partition(day, false)? else {
                continue;
            };
            // Retention can delete the day while it is read.
            let Some(bytes) = present(file_bytes(&self.root.join(day_name(day))))? else {
                continue;
            };
            out.push(DayStats {
                day,
                events: part.reader.searcher().num_docs(),
                bytes,
            });
        }
        Ok(out)
    }

    /// Days whose partition is open in this process, oldest first. Lets
    /// callers and tests see that a search stayed inside its days.
    pub fn open_partitions(&self) -> Vec<Date> {
        lock(&self.parts).keys().copied().collect()
    }

    /// Committed events in one day's partition; `None` when the day has none on disk.
    pub fn day_count(&self, day: Date) -> Result<Option<u64>, StoreError> {
        Ok(self
            .partition(day, false)?
            .map(|p| p.reader.searcher().num_docs()))
    }

    /// Visits the stored JSON of every committed event of one day, in no set
    /// order, exactly as it was written. Returns false when the day has no partition.
    pub fn day_documents(
        &self,
        day: Date,
        visit: &mut dyn FnMut(&str),
    ) -> Result<bool, StoreError> {
        self.try_day_documents(day, &mut |json| {
            visit(json);
            Ok(())
        })
    }

    /// Like day_documents, but an interrupted read returns the visitor's error.
    /// Only exhausting a complete snapshot can return Ok(true).
    pub fn try_day_documents(
        &self,
        day: Date,
        visit: &mut dyn FnMut(&str) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        let Some(part) = self.partition(day, false)? else {
            return Ok(false);
        };
        let searcher = part.reader.searcher();
        // Read each stored block once, skipping deleted documents in this snapshot.
        for segment in searcher.segment_readers() {
            let reader = segment.get_store_reader(0)?;
            for doc in reader.iter::<TantivyDocument>(segment.alive_bitset()) {
                let doc = doc?;
                visit(
                    doc.get_first(self.fields.json())
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                )?;
            }
        }
        Ok(true)
    }

    fn days_in(&self, range: TimeRange) -> Result<Vec<Date>, StoreError> {
        if range.from >= range.to {
            return Ok(Vec::new());
        }
        let last_instant = range.to - Duration::nanoseconds(1);
        let (first, last) = (utc_day(range.from), utc_day(last_instant));
        Ok(self
            .days()?
            .into_iter()
            .filter(|d| *d >= first && *d <= last)
            .collect())
    }

    fn time_query(&self, range: TimeRange) -> Box<dyn Query> {
        Box::new(RangeQuery::new(
            Bound::Included(Term::from_field_i64(self.fields.time, micros(range.from))),
            Bound::Excluded(Term::from_field_i64(self.fields.time, micros(range.to))),
        ))
    }

    /// The day's partition, opening it if needed. Without `create`, a day
    /// with no directory yields `None` and nothing is created.
    fn partition(&self, day: Date, create: bool) -> Result<Option<Arc<Partition>>, StoreError> {
        let mut parts = lock(&self.parts);
        if let Some(p) = parts.get(&day) {
            return Ok(Some(p.clone()));
        }
        let path = self.root.join(day_name(day));
        let index = if path.join("meta.json").exists() {
            let index = Index::open_in_dir(&path)?;
            if index.schema() != self.fields.schema {
                return Err(StoreError::Schema(path));
            }
            index
        } else if create {
            std::fs::create_dir_all(&path)?;
            Index::create_in_dir(&path, self.fields.schema.clone())?
        } else {
            return Ok(None);
        };
        Fields::register_tokenizers(&index);
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        let part = Arc::new(Partition {
            index,
            reader,
            writer: Mutex::new(None),
            dirty: AtomicBool::new(false),
        });
        parts.insert(day, part.clone());
        Ok(Some(part))
    }

    fn load(&self, searcher: &Searcher, addr: DocAddress) -> Result<Event, StoreError> {
        let doc: TantivyDocument = searcher.doc(addr)?;
        let json = doc
            .get_first(self.fields.json())
            .and_then(|v| v.as_str())
            .unwrap_or("{}");
        Ok(serde_json::from_str(json)?)
    }
}

/// `None` for what is not there.
fn present<T>(r: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Bytes of the files directly in `dir`. The writer deletes merged segment files at any time, so a
/// file listed and then gone counts nothing.
fn file_bytes(dir: &Path) -> std::io::Result<u64> {
    let mut bytes = 0;
    for entry in std::fs::read_dir(dir)? {
        if let Some(meta) = present(entry?.metadata())?
            && meta.is_file()
        {
            bytes += meta.len();
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_deleted_while_they_are_counted_are_no_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kept"), [0; 7]).unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    for i in 0..50 {
                        std::fs::write(dir.path().join(i.to_string()), []).unwrap();
                    }
                    for i in 0..50 {
                        std::fs::remove_file(dir.path().join(i.to_string())).unwrap();
                    }
                }
            });
            let counted: Vec<_> = (0..3000).map(|_| file_bytes(dir.path())).collect();
            done.store(true, Ordering::Relaxed);
            for c in counted {
                assert_eq!(c.unwrap(), 7);
            }
        });
        assert!(
            present(file_bytes(&dir.path().join("gone")))
                .unwrap()
                .is_none()
        );
    }
}
