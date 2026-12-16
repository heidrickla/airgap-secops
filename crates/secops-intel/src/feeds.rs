//! Feed folders: `intel/inbox/<feed>/` files are imported once, with source = the folder name.

use crate::error::{IntelError, Result};
use crate::import::{ImportReport, import_auto};
use crate::store::IocStore;
use rusqlite::params;
use serde::Serialize;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// Largest file a feed folder import reads, so a stray image or dump cannot exhaust memory.
const MAX_FILE: u64 = 256 * 1024 * 1024;
/// A file touched this recently may still be being written; it waits for the next scan.
const SETTLE_SECS: i64 = 2;

#[derive(Debug, Clone, Serialize)]
pub struct FileImport {
    pub feed: String,
    pub file: String,
    pub report: ImportReport,
}

/// One row of `GET /api/intel/feeds`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FeedInfo {
    pub name: String,
    pub path: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_import: Option<OffsetDateTime>,
    pub count: u64,
}

pub struct FeedScanner {
    inbox: PathBuf,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> IntelError + '_ {
    move |source| IntelError::Io {
        path: path.display().to_string(),
        source,
    }
}

fn feed_dirs(inbox: &Path) -> Result<Vec<(String, PathBuf)>> {
    if !inbox.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(inbox).map_err(io_err(inbox))? {
        let e = e.map_err(io_err(inbox))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') && e.path().is_dir() {
            out.push((name, e.path()));
        }
    }
    out.sort();
    Ok(out)
}

impl FeedScanner {
    pub fn new(inbox: impl Into<PathBuf>) -> Self {
        FeedScanner {
            inbox: inbox.into(),
        }
    }

    /// Imports every file that is new or changed since it was last imported. A missing inbox is
    /// not an error. A file that cannot be read or parsed is logged and tried again next scan.
    pub fn scan(&self, store: &IocStore, now: OffsetDateTime) -> Result<Vec<FileImport>> {
        let mut done = Vec::new();
        for (feed, dir) in feed_dirs(&self.inbox)? {
            let mut files: Vec<_> = std::fs::read_dir(&dir)
                .map_err(io_err(&dir))?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            files.sort();
            for path in files {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if name.starts_with('.') || matches!(ext, "part" | "tmp" | "swp" | "crdownload") {
                    continue;
                }
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs() as i64);
                let size = meta.len();
                if now.unix_timestamp() - mtime < SETTLE_SECS {
                    continue;
                }
                if self.already_imported(store, &feed, &name, size, mtime)? {
                    continue;
                }
                if size > MAX_FILE {
                    tracing::warn!(feed = %feed, file = %name, size, "intel file is too large to import");
                    continue;
                }
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(feed = %feed, file = %name, error = %e, "intel file unreadable");
                        continue;
                    }
                };
                let text = String::from_utf8_lossy(&bytes);
                let report = match import_auto(store, &text, &feed, now) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!(feed = %feed, file = %name, error = %e, "intel file did not import");
                        continue;
                    }
                };
                store.conn().execute(
                    "INSERT INTO intel_files (feed, file, size, mtime, imported, added, updated, skipped)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(feed, file) DO UPDATE SET size = excluded.size, mtime = excluded.mtime,
                       imported = excluded.imported, added = excluded.added, updated = excluded.updated,
                       skipped = excluded.skipped",
                    params![
                        feed,
                        name,
                        size as i64,
                        mtime,
                        now.unix_timestamp(),
                        report.added as i64,
                        report.updated as i64,
                        report.skipped as i64
                    ],
                )?;
                done.push(FileImport {
                    feed: feed.clone(),
                    file: name,
                    report,
                });
            }
        }
        Ok(done)
    }

    fn already_imported(
        &self,
        store: &IocStore,
        feed: &str,
        file: &str,
        size: u64,
        mtime: i64,
    ) -> Result<bool> {
        let row: Option<(i64, i64)> = {
            use rusqlite::OptionalExtension;
            store
                .conn()
                .query_row(
                    "SELECT size, mtime FROM intel_files WHERE feed = ?1 AND file = ?2",
                    params![feed, file],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
        };
        Ok(row == Some((size as i64, mtime)))
    }

    /// The feed folders now on disk with when each last imported and how many IOCs it supplies.
    pub fn feeds(&self, store: &IocStore) -> Result<Vec<FeedInfo>> {
        let mut out = Vec::new();
        for (name, dir) in feed_dirs(&self.inbox)? {
            let last: Option<i64> = store.conn().query_row(
                "SELECT MAX(imported) FROM intel_files WHERE feed = ?1",
                params![name],
                |r| r.get(0),
            )?;
            out.push(FeedInfo {
                count: store.count_by_source(&name)?,
                last_import: last.and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok()),
                path: dir.display().to_string(),
                name,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::IocType;

    fn later() -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::minutes(5)
    }

    #[test]
    fn imports_new_files_once_with_the_folder_as_source() {
        let dir = tempfile::tempdir().unwrap();
        let feed = dir.path().join("abuse-ch");
        std::fs::create_dir_all(&feed).unwrap();
        std::fs::write(feed.join("ips.txt"), "1.2.3.4\n5.6.7.8\n").unwrap();
        std::fs::write(feed.join("wip.txt.part"), "9.9.9.9\n").unwrap();
        std::fs::write(feed.join(".hidden"), "9.9.9.8\n").unwrap();
        std::fs::write(dir.path().join("stray.txt"), "9.9.9.7\n").unwrap();
        let store = IocStore::in_memory().unwrap();
        let scanner = FeedScanner::new(dir.path());

        let first = scanner.scan(&store, later()).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(
            (first[0].feed.as_str(), first[0].report.added),
            ("abuse-ch", 2)
        );
        let found = store.find(IocType::Ip, "1.2.3.4").unwrap().unwrap();
        assert_eq!(found.source, "abuse-ch");
        assert_eq!(store.count().unwrap(), 2);

        assert!(
            scanner.scan(&store, later()).unwrap().is_empty(),
            "remembered"
        );

        // A changed file is imported again; a new file too.
        std::fs::write(feed.join("ips.txt"), "1.2.3.4\n5.6.7.8\n10.10.10.10\n").unwrap();
        std::fs::write(feed.join("more.csv"), "type,value\ndomain,evil.example\n").unwrap();
        let again = scanner.scan(&store, later()).unwrap();
        assert_eq!(again.len(), 2);
        assert_eq!(store.count().unwrap(), 4);

        let info = scanner.feeds(&store).unwrap();
        assert_eq!(info.len(), 1);
        assert_eq!((info[0].name.as_str(), info[0].count), ("abuse-ch", 4));
        assert!(info[0].last_import.is_some());
    }

    #[test]
    fn files_still_being_written_wait_and_a_missing_inbox_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        let feed = dir.path().join("f");
        std::fs::create_dir_all(&feed).unwrap();
        std::fs::write(feed.join("a.txt"), "1.2.3.4\n").unwrap();
        let store = IocStore::in_memory().unwrap();
        let scanner = FeedScanner::new(dir.path());
        // `now` is the file's own mtime, so it has not settled.
        assert!(
            scanner
                .scan(
                    &store,
                    OffsetDateTime::now_utc() - time::Duration::seconds(1)
                )
                .unwrap()
                .is_empty()
        );
        assert_eq!(scanner.scan(&store, later()).unwrap().len(), 1);
        assert!(
            FeedScanner::new(dir.path().join("nope"))
                .scan(&store, later())
                .unwrap()
                .is_empty()
        );
        assert!(
            FeedScanner::new(dir.path().join("nope"))
                .feeds(&store)
                .unwrap()
                .is_empty()
        );
    }
}
