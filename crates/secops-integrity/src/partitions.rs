//! Event day partitions. Once a UTC day has ended and settled, its manifest is
//! built and sealed: the sorted list of every event's id and content hash,
//! kept as a file, with its digest and event count chained in the
//! `partitions` stream. Late events that only add to a sealed day reseal it.
//! When retention drops a day, a `drop` record names the day, its manifest and
//! the hash of the day's last record, so a retention drop never reads as tampering.
//!
//! Manifest file: 32 bytes per event, sorted: the event id (16 bytes, the UUID)
//! then the first 16 bytes of the SHA-256 of the event's stored JSON. The
//! digest is the SHA-256 of the file in hex.

use crate::chain::{self, Record, Stream};
use crate::verify::{Issue, IssueKind, Level};
use crate::{IntegrityError, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

/// The event store as the partition sealer sees it.
pub trait PartitionSource {
    /// Days with a partition on disk, oldest first.
    fn days(&self) -> Result<Vec<Date>>;
    /// Committed events of a day; `None` when the day has no partition.
    fn event_count(&self, day: Date) -> Result<Option<u64>>;
    /// The stored JSON of every event of a day; false when the day has no partition.
    fn documents(&self, day: Date, visit: &mut dyn FnMut(&str)) -> Result<bool>;
}

pub fn day_name(day: Date) -> String {
    day.format(format_description!("[year]-[month]-[day]"))
        .expect("a date always formats")
}

pub fn parse_day(s: &str) -> Option<Date> {
    Date::parse(s, format_description!("[year]-[month]-[day]")).ok()
}

/// Days before this one are outside the retention window ending on `now`'s
/// day, as `secops-store` counts it; `None` when retention keeps everything.
pub fn cutoff(now: OffsetDateTime, retention_days: u32) -> Option<Date> {
    (retention_days > 0).then(|| now.date() - Duration::days(i64::from(retention_days) - 1))
}

type Entry = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Manifest {
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct IdOnly {
    id: uuid::Uuid,
}

/// What changed between a sealed manifest and a newer one.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    /// Events in the sealed manifest that are gone.
    pub removed: Vec<String>,
    /// Events whose stored JSON changed.
    pub changed: Vec<String>,
    pub added: usize,
}

impl Diff {
    pub fn only_additions(&self) -> bool {
        self.removed.is_empty() && self.changed.is_empty()
    }
}

impl Manifest {
    pub fn build(src: &dyn PartitionSource, day: Date) -> Result<Option<Manifest>> {
        // The count is a sizing hint only. Late commits between the two reads
        // must still enter the manifest without doubling a large allocation.
        let n = usize::try_from(src.event_count(day)?.unwrap_or_default())
            .map_err(|_| IntegrityError::Invalid(format!("too many events on {day}")))?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(n).map_err(|e| {
            IntegrityError::Invalid(format!("cannot allocate manifest for {day}: {e}"))
        })?;
        let mut allocation_error = None;
        let found = src.documents(day, &mut |raw| {
            if allocation_error.is_some() {
                return;
            }
            if entries.len() == entries.capacity()
                && let Err(e) = entries.try_reserve_exact(8192)
            {
                allocation_error = Some(e);
                return;
            }
            let digest = Sha256::digest(raw.as_bytes());
            let mut e = [0u8; 32];
            // A document without a readable id is keyed by its own hash.
            match serde_json::from_str::<IdOnly>(raw) {
                Ok(d) => e[..16].copy_from_slice(d.id.as_bytes()),
                Err(_) => e[..16].copy_from_slice(&digest[16..]),
            }
            e[16..].copy_from_slice(&digest[..16]);
            entries.push(e);
        })?;
        if let Some(e) = allocation_error {
            return Err(IntegrityError::Invalid(format!(
                "cannot grow manifest for {day}: {e}"
            )));
        }
        entries.sort_unstable();
        Ok(found.then_some(Manifest { entries }))
    }

    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(self.entries.as_flattened()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, self.entries.as_flattened())?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Manifest> {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if !len.is_multiple_of(32) {
            return Err(IntegrityError::Invalid(format!(
                "{} is not a whole number of 32-byte entries",
                path.display()
            )));
        }
        let n = usize::try_from(len / 32)
            .map_err(|_| IntegrityError::Invalid(format!("{} is too large", path.display())))?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(n).map_err(|e| {
            IntegrityError::Invalid(format!(
                "cannot allocate manifest for {}: {e}",
                path.display()
            ))
        })?;
        entries.resize(n, [0; 32]);
        file.read_exact(entries.as_flattened_mut())?;
        if file.read(&mut [0])? != 0 {
            return Err(IntegrityError::Invalid(format!(
                "{} grew while being read",
                path.display()
            )));
        }
        if !entries.is_sorted() {
            return Err(IntegrityError::Invalid(format!(
                "{} has entries out of order",
                path.display()
            )));
        }
        Ok(Manifest { entries })
    }

    /// The changes from `self` (sealed) to `now`.
    pub fn diff(&self, now: &Manifest) -> Diff {
        // Both lists are sorted by id, then hash. Comparing whole runs preserves
        // duplicate hashes and counts, with no second index of either day.
        let same_id = |a: &Entry, b: &Entry| a[..16] == b[..16];
        let mut new = now.entries.chunk_by(same_id).peekable();
        let mut d = Diff::default();
        for old in self.entries.chunk_by(same_id) {
            let id = &old[0][..16];
            while new.next_if(|run| &run[0][..16] < id).is_some() {
                d.added += 1;
            }
            let name = || uuid::Uuid::from_slice(id).expect("16 bytes").to_string();
            match new.next_if(|run| &run[0][..16] == id) {
                None => d.removed.push(name()),
                Some(run) if run != old => d.changed.push(name()),
                Some(_) => {}
            }
        }
        d.added += new.count();
        d
    }
}

pub fn manifest_path(dir: &Path, day: Date) -> PathBuf {
    dir.join(format!("{}.manifest", day_name(day)))
}

/// What a partitions record says about its day.
#[derive(Debug, Clone)]
pub struct DayRecord {
    pub record: Record,
    pub kind: String,
    pub day: Date,
    pub events: u64,
    pub digest: String,
    pub data: Value,
}

impl DayRecord {
    pub fn from_record(record: Record) -> Result<DayRecord> {
        let env = record.envelope()?;
        let day = parse_day(&record.reference).ok_or_else(|| {
            IntegrityError::Invalid(format!(
                "partition record names no day: {:?}",
                record.reference
            ))
        })?;
        Ok(DayRecord {
            kind: env.kind,
            day,
            events: env.data.get("events").and_then(Value::as_u64).unwrap_or(0),
            digest: env
                .data
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            data: env.data,
            record,
        })
    }
}

/// The newest record about each day, by day.
pub fn latest_by_day(conn: &rusqlite::Connection) -> Result<BTreeMap<Date, DayRecord>> {
    let mut out = BTreeMap::new();
    for r in chain::refs(conn, Stream::Partitions)? {
        if let Some(rec) = chain::latest_for_ref(conn, Stream::Partitions, &r)? {
            let d = DayRecord::from_record(rec)?;
            out.insert(d.day, d);
        }
    }
    Ok(out)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    pub sealed: Vec<Date>,
    pub resealed: Vec<Date>,
    pub dropped: Vec<Date>,
}

/// Records retention drops, then seals at most one settled day and reseals at
/// most one day that grew, so one sweep reads at most two days of events.
pub fn sweep(
    conn: &rusqlite::Connection,
    src: &dyn PartitionSource,
    dir: &Path,
    now: OffsetDateTime,
    retention_days: u32,
    seal_delay: Duration,
) -> Result<Sweep> {
    let mut out = Sweep::default();
    let disk = src.days()?;
    let latest = latest_by_day(conn)?;
    let cut = cutoff(now, retention_days);
    let t = now.unix_timestamp();

    for (day, rec) in &latest {
        if rec.kind == "drop" || disk.contains(day) || !cut.is_some_and(|c| *day < c) {
            continue;
        }
        chain::immediate(conn, |tx| {
            chain::append(
                tx,
                Stream::Partitions,
                "drop",
                &day_name(*day),
                t,
                json!({
                    "day": day_name(*day),
                    "events": rec.events,
                    "digest": rec.digest,
                    "last_hash": hex::encode(rec.record.hash),
                    "retention_days": retention_days,
                    "cutoff": cut.map(day_name),
                }),
            )
        })?;
        let _ = std::fs::remove_file(manifest_path(dir, *day));
        out.dropped.push(*day);
    }

    let settled = |d: Date| {
        let end = d.next_day().map(|n| n.midnight().assume_utc());
        end.is_some_and(|e| e + seal_delay <= now) && !cut.is_some_and(|c| d < c)
    };
    if let Some(day) = disk
        .iter()
        .copied()
        .find(|d| !latest.contains_key(d) && settled(*d))
        && let Some(m) = Manifest::build(src, day)?
    {
        m.save(&manifest_path(dir, day))?;
        chain::immediate(conn, |tx| {
            chain::append(
                tx,
                Stream::Partitions,
                "seal",
                &day_name(day),
                t,
                json!({"day": day_name(day), "events": m.len(), "digest": m.digest()}),
            )
        })?;
        out.sealed.push(day);
    }

    for (day, rec) in &latest {
        if rec.kind == "drop" || !disk.contains(day) {
            continue;
        }
        if !src.event_count(*day)?.is_some_and(|n| n > rec.events) {
            continue;
        }
        let path = manifest_path(dir, *day);
        let Ok(sealed) = Manifest::load(&path) else {
            continue;
        };
        if sealed.digest() != rec.digest {
            continue; // verify reports the altered manifest
        }
        let Some(now_m) = Manifest::build(src, *day)? else {
            continue;
        };
        let diff = sealed.diff(&now_m);
        if !diff.only_additions() {
            continue; // verify reports what was removed or changed
        }
        now_m.save(&path)?;
        chain::immediate(conn, |tx| {
            chain::append(
                tx,
                Stream::Partitions,
                "reseal",
                &day_name(*day),
                t,
                json!({
                    "day": day_name(*day),
                    "events": now_m.len(),
                    "digest": now_m.digest(),
                    "previous_digest": rec.digest,
                    "added": diff.added,
                }),
            )
        })?;
        out.resealed.push(*day);
        break;
    }
    Ok(out)
}

/// Which sealed days verify rebuilds the manifest of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deep {
    /// Only days whose event count moved.
    None,
    All,
    Days(Vec<Date>),
}

impl Deep {
    fn includes(&self, day: Date) -> bool {
        match self {
            Deep::None => false,
            Deep::All => true,
            Deep::Days(d) => d.contains(&day),
        }
    }
}

fn issue(level: Level, kind: IssueKind, rec: Option<&Record>, day: Date, message: String) -> Issue {
    Issue {
        level,
        kind,
        stream: Some(Stream::Partitions),
        seq: rec.map(|r| r.seq),
        reference: Some(day_name(day)),
        message,
    }
}

/// Checks every day the partitions stream knows: sealed days are on disk
/// (or past retention), their manifest files match, and their events match
/// the manifest; drops were of days past retention and point at the day's last record.
pub fn verify(
    conn: &rusqlite::Connection,
    src: &dyn PartitionSource,
    dir: &Path,
    now: OffsetDateTime,
    retention_days: u32,
    deep: &Deep,
    checked: &mut Vec<String>,
) -> Result<Vec<Issue>> {
    let mut issues = Vec::new();
    let disk = src.days()?;
    let cut = cutoff(now, retention_days);

    // Each drop must point at the record before it for the same day.
    let mut last_for_day: BTreeMap<String, Record> = BTreeMap::new();
    let mut drops = Vec::new();
    chain::walk(conn, Stream::Partitions, &mut |r| {
        let env = r.envelope()?;
        if env.kind == "drop" {
            drops.push((
                r.clone(),
                env.data,
                last_for_day.get(&r.reference).map(|p| p.hash),
            ));
        }
        last_for_day.insert(r.reference.clone(), r);
        Ok(true)
    })?;
    for (r, data, prev) in drops {
        let Some(day) = parse_day(&r.reference) else {
            continue;
        };
        let named = data.get("last_hash").and_then(Value::as_str).unwrap_or("");
        if prev.map(hex::encode).as_deref() != Some(named) {
            issues.push(issue(Level::Critical, IssueKind::Rewritten, Some(&r), day, format!(
                "the retention drop of {} names last hash {named}, which is not the hash of the day's record before it",
                r.reference
            )));
        }
        let allowed = data
            .get("cutoff")
            .and_then(Value::as_str)
            .and_then(parse_day)
            .is_some_and(|c| day < c);
        if !allowed {
            issues.push(issue(
                Level::Critical,
                IssueKind::Retention,
                Some(&r),
                day,
                format!(
                    "{} was dropped although it was inside the retention window",
                    r.reference
                ),
            ));
        }
    }

    for (day, rec) in latest_by_day(conn)? {
        let name = day_name(day);
        let r = Some(&rec.record);
        if rec.kind == "drop" {
            if disk.contains(&day) {
                issues.push(issue(Level::Warning, IssueKind::PartitionChanged, r, day, format!(
                    "{name} was dropped by retention but a partition for it is on disk again; its events are not sealed"
                )));
            }
            continue;
        }
        if !disk.contains(&day) {
            if cut.is_some_and(|c| day < c) {
                continue; // past retention; the server records the drop on its next sweep
            }
            issues.push(issue(Level::Critical, IssueKind::Deleted, r, day, format!(
                "the event partition {name} (sealed at partitions seq {}, {} events) is gone, and retention did not drop it",
                rec.record.seq, rec.events
            )));
            continue;
        }
        let path = manifest_path(dir, day);
        let sealed = match Manifest::load(&path) {
            Ok(m) if m.digest() == rec.digest => m,
            Ok(_) => {
                issues.push(issue(Level::Critical, IssueKind::PartitionChanged, r, day, format!(
                    "the manifest file of {name} does not match the digest chained at partitions seq {}",
                    rec.record.seq
                )));
                continue;
            }
            Err(e) => {
                issues.push(issue(
                    Level::Critical,
                    IssueKind::Deleted,
                    r,
                    day,
                    format!("the manifest file of {name} cannot be read: {e}"),
                ));
                continue;
            }
        };
        let count = src.event_count(day)?.unwrap_or(0);
        if count == rec.events && !deep.includes(day) {
            continue;
        }
        checked.push(name.clone());
        let Some(now_m) = Manifest::build(src, day)? else {
            continue;
        };
        let diff = sealed.diff(&now_m);
        if !diff.removed.is_empty() {
            issues.push(issue(
                Level::Critical,
                IssueKind::Deleted,
                r,
                day,
                format!(
                    "{} sealed event(s) of {name} are gone, first {}",
                    diff.removed.len(),
                    diff.removed[0]
                ),
            ));
        }
        if !diff.changed.is_empty() {
            issues.push(issue(
                Level::Critical,
                IssueKind::Altered,
                r,
                day,
                format!(
                    "{} sealed event(s) of {name} changed, first {}",
                    diff.changed.len(),
                    diff.changed[0]
                ),
            ));
        }
        if diff.only_additions() && diff.added > 0 {
            issues.push(issue(
                Level::Warning,
                IssueKind::LateEvents,
                r,
                day,
                format!(
                    "{name} gained {} event(s) after it was sealed; the server reseals it",
                    diff.added
                ),
            ));
        }
    }
    Ok(issues)
}
