//! The IOC store and relationships, in SQLite.

use crate::error::{IntelError, Result};
use crate::model::{Ioc, IocType, NewIoc, normalize};
use rusqlite::{Connection, OptionalExtension, Row, params};
use secops_core::Severity;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS intel_iocs (
            id INTEGER PRIMARY KEY,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            severity TEXT NOT NULL,
            tags TEXT NOT NULL,
            description TEXT NOT NULL,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            expires INTEGER,
            hits INTEGER NOT NULL DEFAULT 0,
            UNIQUE (type, value)
        );
        CREATE INDEX IF NOT EXISTS intel_iocs_source ON intel_iocs (source);
        CREATE INDEX IF NOT EXISTS intel_iocs_expires ON intel_iocs (expires);
        CREATE TABLE IF NOT EXISTS intel_relations (
            id INTEGER PRIMARY KEY,
            from_ref TEXT NOT NULL,
            relation TEXT NOT NULL,
            to_ref TEXT NOT NULL,
            source TEXT NOT NULL,
            created INTEGER NOT NULL,
            UNIQUE (from_ref, relation, to_ref)
        );
        CREATE INDEX IF NOT EXISTS intel_relations_to ON intel_relations (to_ref);
        CREATE TABLE IF NOT EXISTS intel_files (
            feed TEXT NOT NULL,
            file TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            imported INTEGER NOT NULL,
            added INTEGER NOT NULL,
            updated INTEGER NOT NULL,
            skipped INTEGER NOT NULL,
            PRIMARY KEY (feed, file)
        );",
    )?;
    crate::schema::init(conn)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Added,
    Updated,
}

/// Search filters; every field is optional.
#[derive(Debug, Clone, Default)]
pub struct IocQuery {
    /// Substring of the value, description, source or tags.
    pub q: Option<String>,
    pub ioc_type: Option<IocType>,
    pub source: Option<String>,
    /// Default 100, at most 1000.
    pub limit: Option<usize>,
}

/// An edge of the small relationship graph, e.g. `ip:1.2.3.4` `indicates` `malware:Emotet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Relation {
    pub id: i64,
    pub from: String,
    pub relation: String,
    pub to: String,
    pub source: String,
}

/// The reference string other tables and relations use for an IOC: `type:value`.
pub fn ioc_ref(t: IocType, value: &str) -> String {
    format!("{}:{value}", t.as_str())
}

/// How long one transaction of a long write may hold SQLite's write lock. The database is
/// shared: every other writer of the server opens it with a 10 s busy timeout, and SQLite's
/// busy handler retries a waiting writer at most every 100 ms. A chunk ends at `rows` rows or
/// after `hold`, whichever comes first, and the lock then stays free for `pause`, at least the
/// busy handler's longest sleep, so every writer already waiting wakes inside the gap and
/// takes the lock. No writer waits on an import for much longer than `hold + pause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLimits {
    /// Most rows (or objects) one transaction writes.
    pub rows: usize,
    /// Longest one transaction stays open.
    pub hold: Duration,
    /// How long the lock is left free after each commit.
    pub pause: Duration,
}

impl Default for ChunkLimits {
    /// 5000 rows or 200 ms, then 100 ms free. The time cap is what other writers feel: one
    /// waits at most about 300 ms, a thirtieth of its busy timeout. The 100 ms pause is
    /// SQLite's longest busy-handler sleep, so a waiting writer always wakes inside it; a
    /// shorter one could fall between two polls. A feed upsert takes well under 0.1 ms (about
    /// 0.07 ms in a debug build), so the time cap usually ends a chunk and the row cap is a
    /// backstop on the size of one transaction. When the time cap ends a chunk, a long import
    /// runs at two thirds of its unchunked speed.
    fn default() -> Self {
        ChunkLimits {
            rows: 5000,
            hold: Duration::from_millis(200),
            pause: Duration::from_millis(100),
        }
    }
}

/// The open transaction of an [`IocStore::in_chunks`] run.
pub struct Chunk<'a> {
    store: &'a IocStore,
    limits: ChunkLimits,
    held: Option<MutexGuard<'a, ()>>,
    open: bool,
    rows: usize,
    began: Instant,
    commits: usize,
}

impl Chunk<'_> {
    /// Counts one row written. When the chunk is full it commits, waits out the pause with
    /// the lock free, and opens the next. Call it with no connection guard held.
    pub fn step(&mut self) -> Result<()> {
        self.rows += 1;
        if self.rows >= self.limits.rows || self.began.elapsed() >= self.limits.hold {
            self.commit()?;
            std::thread::sleep(self.limits.pause);
            self.begin()?;
        }
        Ok(())
    }

    /// Chunks committed so far.
    pub fn commits(&self) -> usize {
        self.commits
    }

    fn begin(&mut self) -> Result<()> {
        self.held = Some(
            self.store
                .batch
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        self.store.conn().execute_batch("BEGIN IMMEDIATE")?;
        self.open = true;
        self.rows = 0;
        self.began = Instant::now();
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        self.store.conn().execute_batch("COMMIT")?;
        self.open = false;
        self.commits += 1;
        self.held = None;
        Ok(())
    }
}

impl Drop for Chunk<'_> {
    fn drop(&mut self) {
        if self.open {
            let _ = self.store.conn().execute_batch("ROLLBACK");
        }
    }
}

pub struct IocStore {
    conn: Mutex<Connection>,
    /// Held for the whole of an [`IocStore::in_batch`] transaction, and for each chunk of an
    /// [`IocStore::in_chunks`] run, so two transactions on this connection never nest.
    batch: Mutex<()>,
    chunk_limits: ChunkLimits,
    /// The compiled warninglists, dropped whenever a list changes.
    pub(crate) warn_cache: RwLock<Option<Arc<crate::warninglist::WarnSet>>>,
    /// Feeds being fetched now, so a feed never runs twice at once.
    pub(crate) running: Mutex<std::collections::HashSet<String>>,
}

pub(crate) fn ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

pub(crate) fn from_ts(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub(crate) const COLS: &str = "id, type, value, source, confidence, severity, tags, description, first_seen, last_seen, expires, hits";

pub(crate) fn row_to_ioc(r: &Row<'_>) -> rusqlite::Result<Ioc> {
    let t: String = r.get(1)?;
    let sev: String = r.get(5)?;
    let tags: String = r.get(6)?;
    Ok(Ioc {
        id: r.get(0)?,
        ioc_type: IocType::parse(&t).unwrap_or(IocType::Domain),
        value: r.get(2)?,
        source: r.get(3)?,
        confidence: r.get::<_, i64>(4)?.clamp(0, 100) as u8,
        severity: serde_json::from_value(serde_json::Value::String(sev))
            .unwrap_or(Severity::Medium),
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        description: r.get(7)?,
        first_seen: from_ts(r.get(8)?),
        last_seen: from_ts(r.get(9)?),
        expires: r.get::<_, Option<i64>>(10)?.map(from_ts),
        hits: r.get::<_, i64>(11)?.max(0) as u64,
    })
}

impl IocStore {
    /// Takes a connection (to `data/soc.db`, or in memory) and creates the tables.
    pub fn new(conn: Connection) -> Result<IocStore> {
        init(&conn)?;
        Ok(IocStore {
            conn: Mutex::new(conn),
            batch: Mutex::new(()),
            chunk_limits: ChunkLimits::default(),
            warn_cache: RwLock::new(None),
            running: Mutex::new(std::collections::HashSet::new()),
        })
    }

    pub fn open(path: &Path) -> Result<IocStore> {
        IocStore::new(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<IocStore> {
        IocStore::new(Connection::open_in_memory()?)
    }

    /// Sets how long imports may hold the write lock (see [`ChunkLimits`]).
    pub fn with_chunk_limits(mut self, limits: ChunkLimits) -> IocStore {
        self.chunk_limits = limits;
        self
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` inside one transaction; an error or a panic rolls back. Only for small writes
    /// that must land together (a report with its edges, one batch of sightings): the
    /// transaction holds the database's write lock until it ends, so anything that can grow
    /// with a feed or a file uses [`IocStore::in_chunks`].
    pub fn in_batch<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        struct Rollback<'a>(&'a IocStore, bool);
        impl Drop for Rollback<'_> {
            fn drop(&mut self) {
                if !self.1 {
                    let _ = self.0.conn().execute_batch("ROLLBACK");
                }
            }
        }
        let _held = self.batch.lock().unwrap_or_else(PoisonError::into_inner);
        self.conn().execute_batch("BEGIN IMMEDIATE")?;
        let mut guard = Rollback(self, false);
        let out = f()?;
        self.conn().execute_batch("COMMIT")?;
        guard.1 = true;
        Ok(out)
    }

    /// Runs a long write (a feed import, a table replace, a rescore) as a series of short
    /// transactions. `f` calls [`Chunk::step`] after each row or object it writes; once the
    /// chunk reaches [`ChunkLimits::rows`] rows or has been open [`ChunkLimits::hold`], it
    /// commits, leaves the lock free for [`ChunkLimits::pause`] so other writers on the
    /// database get in, and opens the next. An error or a panic rolls back only the open
    /// chunk: what earlier chunks wrote stays, so `f` must write only what is correct to keep
    /// if a later chunk fails (upserts, never a delete-then-reinsert), and a caller advances a
    /// cursor or validator only after this returns `Ok`.
    pub fn in_chunks<T>(&self, f: impl FnOnce(&mut Chunk<'_>) -> Result<T>) -> Result<T> {
        let mut chunk = Chunk {
            store: self,
            limits: self.chunk_limits,
            held: None,
            open: false,
            rows: 0,
            began: Instant::now(),
            commits: 0,
        };
        chunk.begin()?;
        let out = f(&mut chunk)?;
        chunk.commit()?;
        Ok(out)
    }

    /// Adds the indicator, or updates the one with the same type and value. An update keeps
    /// `first_seen` and `hits`, moves `last_seen` to `now`, merges tags and takes the new
    /// source, confidence and severity; a new description or expiry replaces the old.
    pub fn upsert(&self, n: &NewIoc, now: OffsetDateTime) -> Result<(Ioc, Change)> {
        let value = normalize(n.ioc_type, &n.value)?;
        if n.source.trim().is_empty() {
            return Err(IntelError::Invalid("an IOC needs a source".into()));
        }
        let conn = self.conn();
        let existing = conn
            .query_row(
                &format!("SELECT {COLS} FROM intel_iocs WHERE type = ?1 AND value = ?2"),
                params![n.ioc_type.as_str(), value],
                row_to_ioc,
            )
            .optional()?;
        let confidence = n.confidence.min(100);
        match existing {
            None => {
                conn.execute(
                    "INSERT INTO intel_iocs (type, value, source, confidence, severity, tags, description, first_seen, last_seen, expires)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        n.ioc_type.as_str(),
                        value,
                        n.source.trim(),
                        confidence,
                        n.severity.as_str(),
                        serde_json::to_string(&n.tags).unwrap_or_else(|_| "[]".into()),
                        n.description,
                        ts(n.first_seen.unwrap_or(now)),
                        ts(now),
                        n.expires.map(ts),
                    ],
                )?;
                let id = conn.last_insert_rowid();
                observe(&conn, id, n, confidence, now)?;
                let ioc = Self::get_locked(&conn, id)?.expect("row just inserted");
                Ok((ioc, Change::Added))
            }
            Some(old) => {
                let mut tags = old.tags.clone();
                for t in &n.tags {
                    if !tags.contains(t) {
                        tags.push(t.clone());
                    }
                }
                let description = if n.description.is_empty() {
                    old.description.clone()
                } else {
                    n.description.clone()
                };
                let expires = n.expires.or(old.expires);
                observe(&conn, old.id, n, confidence, now)?;
                conn.execute(
                    "UPDATE intel_iocs SET source = ?1, confidence = ?2, severity = ?3, tags = ?4,
                     description = ?5, last_seen = ?6, expires = ?7, scored = NULL WHERE id = ?8",
                    params![
                        n.source.trim(),
                        confidence,
                        n.severity.as_str(),
                        serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into()),
                        description,
                        ts(now),
                        expires.map(ts),
                        old.id
                    ],
                )?;
                let ioc = Self::get_locked(&conn, old.id)?.expect("row exists");
                Ok((ioc, Change::Updated))
            }
        }
    }

    fn get_locked(conn: &Connection, id: i64) -> Result<Option<Ioc>> {
        Ok(conn
            .query_row(
                &format!("SELECT {COLS} FROM intel_iocs WHERE id = ?1"),
                params![id],
                row_to_ioc,
            )
            .optional()?)
    }

    pub fn get(&self, id: i64) -> Result<Option<Ioc>> {
        Self::get_locked(&self.conn(), id)
    }

    /// Looks an indicator up by type and value (the value is normalized first).
    pub fn find(&self, t: IocType, value: &str) -> Result<Option<Ioc>> {
        let Ok(value) = normalize(t, value) else {
            return Ok(None);
        };
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLS} FROM intel_iocs WHERE type = ?1 AND value = ?2"),
                params![t.as_str(), value],
                row_to_ioc,
            )
            .optional()?)
    }

    /// Removes the indicator and the relations that mention it.
    pub fn delete(&self, id: i64) -> Result<bool> {
        let conn = self.conn();
        let Some(ioc) = Self::get_locked(&conn, id)? else {
            return Ok(false);
        };
        forget(&conn, id, &ioc_ref(ioc.ioc_type, &ioc.value))?;
        Ok(true)
    }

    pub fn search(&self, q: &IocQuery) -> Result<Vec<Ioc>> {
        let mut sql = format!("SELECT {COLS} FROM intel_iocs WHERE 1=1");
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(t) = q.ioc_type {
            args.push(Box::new(t.as_str().to_owned()));
            sql.push_str(&format!(" AND type = ?{}", args.len()));
        }
        if let Some(s) = &q.source {
            args.push(Box::new(s.clone()));
            sql.push_str(&format!(" AND source = ?{}", args.len()));
        }
        if let Some(text) = q.q.as_ref().filter(|t| !t.trim().is_empty()) {
            let esc = text
                .trim()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            args.push(Box::new(format!("%{esc}%")));
            let n = args.len();
            sql.push_str(&format!(
                " AND (value LIKE ?{n} ESCAPE '\\' OR description LIKE ?{n} ESCAPE '\\' OR source LIKE ?{n} ESCAPE '\\' OR tags LIKE ?{n} ESCAPE '\\')"
            ));
        }
        let limit = q.limit.unwrap_or(100).clamp(1, 1000);
        sql.push_str(&format!(" ORDER BY last_seen DESC, id DESC LIMIT {limit}"));
        let conn = self.conn();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
            row_to_ioc,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every indicator that has not expired at `now`; the matcher's snapshot source.
    pub fn active(&self, now: OffsetDateTime) -> Result<Vec<Ioc>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM intel_iocs WHERE expires IS NULL OR expires > ?1"
        ))?;
        let rows = stmt.query_map(params![ts(now)], row_to_ioc)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deletes indicators whose expiry has passed, and their relations. Returns how many went.
    pub fn expire(&self, now: OffsetDateTime) -> Result<usize> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, type, value FROM intel_iocs WHERE expires IS NOT NULL AND expires <= ?1",
        )?;
        let gone: Vec<(i64, String, String)> = stmt
            .query_map(params![ts(now)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        for (id, t, v) in &gone {
            forget(&conn, *id, &format!("{t}:{v}"))?;
        }
        Ok(gone.len())
    }

    pub fn count(&self) -> Result<u64> {
        let n: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM intel_iocs", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }

    /// Adds match counts (from [`crate::Matcher::flush_hits`]) to the indicators.
    pub fn add_hits(&self, hits: &HashMap<i64, u64>) -> Result<()> {
        let conn = self.conn();
        for (id, n) in hits {
            conn.execute(
                "UPDATE intel_iocs SET hits = hits + ?1 WHERE id = ?2",
                params![i64::try_from(*n).unwrap_or(i64::MAX), id],
            )?;
        }
        Ok(())
    }

    /// Records an edge; false when it already existed.
    pub fn add_relation(
        &self,
        from: &str,
        relation: &str,
        to: &str,
        source: &str,
        now: OffsetDateTime,
    ) -> Result<bool> {
        if from.is_empty() || relation.is_empty() || to.is_empty() {
            return Err(IntelError::Invalid(
                "a relation needs from, relation and to".into(),
            ));
        }
        let n = self.conn().execute(
            "INSERT OR IGNORE INTO intel_relations (from_ref, relation, to_ref, source, created) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![from, relation, to, source, ts(now)],
        )?;
        Ok(n == 1)
    }

    /// Every edge that has this reference (`type:value` for an IOC) on either end.
    pub fn relations_for_ref(&self, key: &str) -> Result<Vec<Relation>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, from_ref, relation, to_ref, source FROM intel_relations
             WHERE from_ref = ?1 OR to_ref = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![key], |r| {
            Ok(Relation {
                id: r.get(0)?,
                from: r.get(1)?,
                relation: r.get(2)?,
                to: r.get(3)?,
                source: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn relations_for(&self, ioc: &Ioc) -> Result<Vec<Relation>> {
        self.relations_for_ref(&ioc_ref(ioc.ioc_type, &ioc.value))
    }

    /// Indicators a source has reported (its observations), for the feed lists.
    pub(crate) fn count_by_source(&self, source: &str) -> Result<u64> {
        let n: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM intel_observations WHERE source = ?1",
            params![source],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }
}

/// Records that `n.source` reported the indicator now: one row per indicator and source, so
/// many feeds merge into one indicator and each keeps its own first and last seen.
fn observe(
    conn: &Connection,
    id: i64,
    n: &NewIoc,
    confidence: u8,
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO intel_observations (ioc_id, source, first_seen, last_seen, confidence, count)
         VALUES (?1, ?2, ?3, ?4, ?5, 1)
         ON CONFLICT(ioc_id, source) DO UPDATE SET last_seen = excluded.last_seen,
           confidence = excluded.confidence, count = count + 1,
           first_seen = MIN(first_seen, excluded.first_seen)",
        params![
            id,
            n.source.trim(),
            ts(n.first_seen.unwrap_or(now).min(now)),
            ts(now),
            confidence
        ],
    )?;
    Ok(())
}

/// Removes an indicator with everything hanging off it: observations, sightings and edges.
fn forget(conn: &Connection, id: i64, key: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM intel_iocs WHERE id = ?1", params![id])?;
    conn.execute(
        "DELETE FROM intel_observations WHERE ioc_id = ?1",
        params![id],
    )?;
    conn.execute("DELETE FROM intel_sightings WHERE ioc_id = ?1", params![id])?;
    conn.execute(
        "DELETE FROM intel_relations WHERE from_ref = ?1 OR to_ref = ?1",
        params![key],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn ioc(v: &str) -> NewIoc {
        NewIoc::new(IocType::Ip, v, "feed-a")
    }

    #[test]
    fn upsert_adds_then_updates_by_type_and_value() {
        let s = IocStore::in_memory().unwrap();
        let mut n = ioc("1.2.3.4");
        n.tags = vec!["c2".into()];
        n.description = "first".into();
        let (a, ch) = s.upsert(&n, t0()).unwrap();
        assert_eq!(ch, Change::Added);
        assert_eq!(a.confidence, 50);
        let mut n2 = ioc("1.2.3.4");
        n2.tags = vec!["botnet".into(), "c2".into()];
        n2.confidence = 90;
        n2.source = "feed-b".into();
        let later = t0() + time::Duration::days(1);
        let (b, ch) = s.upsert(&n2, later).unwrap();
        assert_eq!(ch, Change::Updated);
        assert_eq!(b.id, a.id);
        assert_eq!(b.tags, vec!["c2", "botnet"]);
        assert_eq!(
            b.description, "first",
            "empty description keeps the old one"
        );
        assert_eq!((b.confidence, b.source.as_str()), (90, "feed-b"));
        assert_eq!(b.first_seen, a.first_seen);
        assert_eq!(b.last_seen, later);
        assert_eq!(s.count().unwrap(), 1);
        // Same text of another type is a different indicator.
        s.upsert(&NewIoc::new(IocType::Domain, "evil.example", "x"), t0())
            .unwrap();
        assert_eq!(s.count().unwrap(), 2);
    }

    #[test]
    fn values_are_normalized_and_bad_ones_rejected() {
        let s = IocStore::in_memory().unwrap();
        let (i, _) = s
            .upsert(&NewIoc::new(IocType::Domain, "Evil.Example.", "x"), t0())
            .unwrap();
        assert_eq!(i.value, "evil.example");
        assert!(s.find(IocType::Domain, "EVIL.example").unwrap().is_some());
        assert!(
            s.upsert(&NewIoc::new(IocType::Ip, "nope", "x"), t0())
                .is_err()
        );
        assert!(
            s.upsert(&NewIoc::new(IocType::Ip, "1.1.1.1", " "), t0())
                .is_err()
        );
    }

    #[test]
    fn search_filters_and_escapes() {
        let s = IocStore::in_memory().unwrap();
        let mut a = NewIoc::new(IocType::Domain, "evil.example", "abuse");
        a.description = "100% bad".into();
        a.tags = vec!["phishing".into()];
        s.upsert(&a, t0()).unwrap();
        s.upsert(&NewIoc::new(IocType::Ip, "1.2.3.4", "other"), t0())
            .unwrap();
        let q = |text: &str| IocQuery {
            q: Some(text.into()),
            ..Default::default()
        };
        assert_eq!(s.search(&q("evil")).unwrap().len(), 1);
        assert_eq!(s.search(&q("phish")).unwrap().len(), 1);
        assert_eq!(s.search(&q("100%")).unwrap().len(), 1);
        assert_eq!(
            s.search(&q("%")).unwrap().len(),
            1,
            "a percent sign is not a wildcard"
        );
        assert_eq!(s.search(&q("_")).unwrap().len(), 0);
        assert_eq!(
            s.search(&IocQuery {
                ioc_type: Some(IocType::Ip),
                ..Default::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            s.search(&IocQuery {
                source: Some("abuse".into()),
                ..Default::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            s.search(&IocQuery {
                limit: Some(1),
                ..Default::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert_eq!(s.search(&IocQuery::default()).unwrap().len(), 2);
    }

    #[test]
    fn expire_removes_only_past_indicators_and_active_hides_them_first() {
        let s = IocStore::in_memory().unwrap();
        let mut a = ioc("1.1.1.1");
        a.expires = Some(t0() + time::Duration::hours(1));
        s.upsert(&a, t0()).unwrap();
        s.upsert(&ioc("2.2.2.2"), t0()).unwrap();
        assert_eq!(s.active(t0()).unwrap().len(), 2);
        let later = t0() + time::Duration::hours(2);
        assert_eq!(s.active(later).unwrap().len(), 1);
        assert_eq!(s.count().unwrap(), 2, "inactive but not yet deleted");
        assert_eq!(s.expire(later).unwrap(), 1);
        assert_eq!(s.count().unwrap(), 1);
        assert_eq!(s.expire(later).unwrap(), 0);
    }

    #[test]
    fn delete_removes_relations_and_hits_accumulate() {
        let s = IocStore::in_memory().unwrap();
        let (i, _) = s.upsert(&ioc("1.2.3.4"), t0()).unwrap();
        let key = ioc_ref(i.ioc_type, &i.value);
        assert!(
            s.add_relation(&key, "indicates", "malware:Emotet", "stix", t0())
                .unwrap()
        );
        assert!(
            !s.add_relation(&key, "indicates", "malware:Emotet", "stix", t0())
                .unwrap()
        );
        s.add_relation("actor:APT-X", "uses", &key, "stix", t0())
            .unwrap();
        let rels = s.relations_for(&i).unwrap();
        assert_eq!(rels.len(), 2);
        assert_eq!(rels[0].to, "malware:Emotet");
        s.add_hits(&HashMap::from([(i.id, 3)])).unwrap();
        s.add_hits(&HashMap::from([(i.id, 2)])).unwrap();
        assert_eq!(s.get(i.id).unwrap().unwrap().hits, 5);
        assert!(s.delete(i.id).unwrap());
        assert!(!s.delete(i.id).unwrap());
        assert!(s.relations_for_ref(&key).unwrap().is_empty());
    }

    /// Limits that end a chunk every `rows` rows and never pause, for counting chunks.
    fn by_rows(rows: usize) -> ChunkLimits {
        ChunkLimits {
            rows,
            hold: Duration::from_secs(3600),
            pause: Duration::ZERO,
        }
    }

    #[test]
    fn chunks_end_at_the_row_or_time_cap() {
        let s = IocStore::in_memory()
            .unwrap()
            .with_chunk_limits(by_rows(10));
        let commits = s
            .in_chunks(|chunk| {
                for i in 0..95 {
                    s.upsert(&ioc(&format!("10.0.0.{i}")), t0())?;
                    chunk.step()?;
                }
                Ok(chunk.commits())
            })
            .unwrap();
        assert_eq!(
            commits, 9,
            "95 rows at 10 a chunk commit 9 full chunks before the last"
        );
        assert_eq!(s.count().unwrap(), 95);
        let s = IocStore::in_memory()
            .unwrap()
            .with_chunk_limits(ChunkLimits {
                rows: 1000,
                hold: Duration::ZERO,
                pause: Duration::ZERO,
            });
        let commits = s
            .in_chunks(|chunk| {
                for i in 0..5 {
                    s.upsert(&ioc(&format!("10.0.1.{i}")), t0())?;
                    chunk.step()?;
                }
                Ok(chunk.commits())
            })
            .unwrap();
        assert_eq!(
            commits, 5,
            "a chunk past its hold time commits at the next row"
        );
    }

    #[test]
    fn a_failing_chunk_rolls_back_alone_and_leaves_no_transaction_open() {
        let s = IocStore::in_memory()
            .unwrap()
            .with_chunk_limits(by_rows(10));
        let r = s.in_chunks(|chunk| {
            for i in 0..35 {
                s.upsert(&ioc(&format!("10.0.2.{i}")), t0())?;
                if i == 34 {
                    return Err(IntelError::Invalid("injected fault".into()));
                }
                chunk.step()?;
            }
            Ok(())
        });
        assert!(r.unwrap_err().to_string().contains("injected"));
        assert_eq!(
            s.count().unwrap(),
            30,
            "the three committed chunks stay; the fourth's five rows are gone"
        );
        assert!(s.find(IocType::Ip, "10.0.2.29").unwrap().is_some());
        assert!(s.find(IocType::Ip, "10.0.2.30").unwrap().is_none());
        assert!(s.conn().is_autocommit(), "the failed chunk was rolled back");
        // A panic rolls back the same way.
        let p = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.in_chunks(|_| -> Result<()> {
                s.upsert(&ioc("10.0.3.1"), t0())?;
                panic!("injected panic")
            })
        }));
        assert!(p.is_err());
        assert!(s.find(IocType::Ip, "10.0.3.1").unwrap().is_none());
        assert!(s.conn().is_autocommit());
    }

    /// Runs an import that keeps writing for `run` on a WAL file, with the server's 10 s busy
    /// timeout, while a second connection with a 1 s busy timeout writes every 20 ms, as
    /// the server's other writers do. Returns the other writer's good writes, its error if one
    /// failed, and the import's rows and commits.
    fn import_beside_a_writer(
        limits: ChunkLimits,
        run: Duration,
    ) -> (usize, Option<rusqlite::Error>, usize, usize) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("soc.db");
        let c = Connection::open(&path).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        let mode: String = c
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let store = Arc::new(IocStore::new(c).unwrap().with_chunk_limits(limits));
        let other = Connection::open(&path).unwrap();
        other.busy_timeout(Duration::from_secs(1)).unwrap();
        other
            .execute_batch("CREATE TABLE other_writer (n INTEGER NOT NULL)")
            .unwrap();
        let (started, wait) = std::sync::mpsc::channel();
        let s = store.clone();
        let importer = std::thread::spawn(move || {
            s.in_chunks(|chunk| {
                let begun = Instant::now();
                let mut rows = 0;
                while begun.elapsed() < run {
                    let n = NewIoc::new(IocType::Domain, &format!("h{rows}.example"), "feed-a");
                    s.upsert(&n, t0())?;
                    if rows == 0 {
                        started.send(()).unwrap();
                    }
                    rows += 1;
                    chunk.step()?;
                }
                Ok((rows, chunk.commits() + 1))
            })
        });
        // From here the import holds an open write transaction.
        wait.recv().unwrap();
        let (mut good, mut failed) = (0, None);
        while !importer.is_finished() {
            match other.execute("INSERT INTO other_writer (n) VALUES (?1)", [good as i64]) {
                Ok(_) => good += 1,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let (rows, commits) = importer.join().unwrap().unwrap();
        (good, failed, rows, commits)
    }

    #[test]
    fn another_writer_gets_in_while_a_long_import_runs() {
        let (good, failed, rows, commits) =
            import_beside_a_writer(ChunkLimits::default(), Duration::from_secs(2));
        eprintln!("chunked import: {rows} rows in {commits} chunks; other writer {good} writes");
        assert!(failed.is_none(), "the other writer failed: {failed:?}");
        assert!(good >= 3, "the other writer got in only {good} times");
        assert!(commits > 1);
    }

    #[test]
    fn one_long_transaction_locks_the_other_writer_out() {
        // The import as it was before chunking: one transaction for the whole run.
        let whole = ChunkLimits {
            rows: usize::MAX,
            hold: Duration::MAX,
            pause: Duration::ZERO,
        };
        let (good, failed, _, commits) = import_beside_a_writer(whole, Duration::from_secs(2));
        assert_eq!(commits, 1);
        assert_eq!(good, 0);
        let e = failed.expect("the other writer should time out");
        assert_eq!(
            e.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy),
            "{e}"
        );
    }
}
