//! The databases on disk. The server keeps its own copies under one folder:
//! `location.mmdb` and `asn.mmdb` in use, the `.prev.mmdb` they replaced for
//! rollback, and `<slot>.json` describing both. New files arrive by upload, by
//! the optional fetch helper, or dropped into the inbox folder. A file is
//! checked before it replaces anything, written beside the old one and moved
//! into place with a rename, so a reader never sees half a file.

use crate::GeoError;
use crate::db::{DbInfo, GeoDb, Slot};
use crate::locator::Locator;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use time::OffsetDateTime;

/// Largest database accepted, after decompression.
pub const MAX_DB_BYTES: u64 = 1024 * 1024 * 1024;
/// An inbox file must be this old before it is read, so a copy in progress is left alone.
const SETTLE_SECS: i64 = 5;

/// One installed file as `<slot>.json` keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Installed {
    pub database_type: String,
    pub vendor: String,
    pub edition: String,
    #[serde(with = "time::serde::rfc3339")]
    pub built: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub installed: OffsetDateTime,
    /// `upload by <user>`, `inbox <file>` or `fetch <url>`.
    pub origin: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SlotRecord {
    active: Option<Installed>,
    previous: Option<Installed>,
}

/// What the admin page shows for one slot.
#[derive(Debug, Clone, Serialize)]
pub struct SlotStatus {
    pub slot: Slot,
    pub active: Option<DbInfo>,
    pub installed: Option<Installed>,
    pub age_days: Option<i64>,
    pub stale: bool,
    pub previous: Option<Installed>,
    pub error: Option<String>,
}

pub struct GeoFiles {
    dir: PathBuf,
    inbox: Option<PathBuf>,
    locator: Arc<Locator>,
    /// One install or rollback at a time.
    work: Mutex<()>,
    /// Inbox files already handled, by name, with the size and mtime they had.
    seen: Mutex<BTreeMap<String, (u64, i64)>>,
    errors: Mutex<BTreeMap<Slot, String>>,
}

fn file(dir: &Path, slot: Slot, suffix: &str) -> PathBuf {
    dir.join(format!("{}{suffix}", slot.as_str()))
}

/// The bytes of a database, unpacked when it came gzipped (DB-IP ships `.mmdb.gz`).
pub fn unpack(bytes: Vec<u8>) -> Result<Vec<u8>, GeoError> {
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return Ok(bytes);
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes.as_slice())
        .take(MAX_DB_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| GeoError::Invalid(format!("the gzip file does not unpack: {e}")))?;
    if out.len() as u64 > MAX_DB_BYTES {
        return Err(GeoError::Invalid(
            "the database is larger than 1 GiB".into(),
        ));
    }
    Ok(out)
}

fn io(what: &str, p: &Path) -> impl FnOnce(std::io::Error) -> GeoError {
    let msg = format!("{what} {}", p.display());
    move |e| GeoError::Io(format!("{msg}: {e}"))
}

impl GeoFiles {
    /// Opens the folder and loads the databases in use. A file that no longer
    /// opens is reported on the admin page; the slot stays empty.
    pub fn open(
        dir: PathBuf,
        inbox: Option<PathBuf>,
        locator: Arc<Locator>,
        now: OffsetDateTime,
    ) -> Result<GeoFiles, GeoError> {
        std::fs::create_dir_all(&dir).map_err(io("creating", &dir))?;
        let seen = std::fs::read(dir.join("inbox-seen.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let files = GeoFiles {
            dir,
            inbox,
            locator,
            work: Mutex::new(()),
            seen: Mutex::new(seen),
            errors: Mutex::new(BTreeMap::new()),
        };
        for slot in Slot::ALL {
            let p = file(&files.dir, slot, ".mmdb");
            if !p.exists() {
                continue;
            }
            match std::fs::read(&p)
                .map_err(io("reading", &p))
                .and_then(|b| GeoDb::from_bytes(b, now))
            {
                Ok(db) => {
                    tracing::info!(slot = slot.as_str(), kind = %db.info.database_type, built = %db.info.built.date(), "geolocation database loaded");
                    files.locator.swap(slot, Some(Arc::new(db)));
                }
                Err(e) => {
                    tracing::warn!(slot = slot.as_str(), error = %e, "geolocation database not loaded");
                    files.set_error(slot, Some(e.to_string()));
                }
            }
        }
        Ok(files)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn inbox(&self) -> Option<&Path> {
        self.inbox.as_deref()
    }

    fn set_error(&self, slot: Slot, e: Option<String>) {
        let mut g = self.errors.lock().unwrap_or_else(PoisonError::into_inner);
        match e {
            Some(e) => g.insert(slot, e),
            None => g.remove(&slot),
        };
    }

    fn record(&self, slot: Slot) -> SlotRecord {
        std::fs::read(file(&self.dir, slot, ".json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), GeoError> {
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp).map_err(io("creating", &tmp))?;
        f.write_all(bytes).map_err(io("writing", &tmp))?;
        f.sync_all().map_err(io("syncing", &tmp))?;
        std::fs::rename(&tmp, path).map_err(io("renaming", &tmp))
    }

    fn save_record(&self, slot: Slot, r: &SlotRecord) -> Result<(), GeoError> {
        let bytes = serde_json::to_vec_pretty(r).map_err(|e| GeoError::Io(e.to_string()))?;
        self.write_atomic(&file(&self.dir, slot, ".json"), &bytes)
    }

    /// Checks a database and puts it in use; the one it replaces becomes the
    /// rollback copy. Nothing changes when the check fails.
    pub fn install(
        &self,
        bytes: Vec<u8>,
        origin: &str,
        now: OffsetDateTime,
    ) -> Result<DbInfo, GeoError> {
        let bytes = unpack(bytes)?;
        let _w = self.work.lock().unwrap_or_else(PoisonError::into_inner);
        // Written before the check so the bytes are not held twice; removed if it fails.
        let new = self.dir.join("incoming.new");
        self.write_atomic(&new, &bytes)?;
        let db = match GeoDb::from_bytes(bytes, now) {
            Ok(db) => db,
            Err(e) => {
                let _ = std::fs::remove_file(&new);
                return Err(e);
            }
        };
        let slot = db.info.slot;
        let cur = file(&self.dir, slot, ".mmdb");
        let prev = file(&self.dir, slot, ".prev.mmdb");
        if cur.exists() {
            std::fs::rename(&cur, &prev).map_err(io("keeping", &cur))?;
        }
        std::fs::rename(&new, &cur).map_err(io("installing", &new))?;
        let mut rec = self.record(slot);
        rec.previous = rec.active.take();
        rec.active = Some(Installed {
            database_type: db.info.database_type.clone(),
            vendor: db.info.vendor.clone(),
            edition: format!("{:?}", db.info.edition).to_lowercase(),
            built: db.info.built,
            installed: now,
            origin: origin.to_owned(),
            size: db.info.size,
        });
        self.save_record(slot, &rec)?;
        let info = db.info.clone();
        self.locator.swap(slot, Some(Arc::new(db)));
        self.set_error(slot, None);
        tracing::info!(slot = slot.as_str(), kind = %info.database_type, built = %info.built.date(), origin, "geolocation database installed");
        Ok(info)
    }

    /// Swaps the slot's database with its rollback copy, so a second rollback undoes the first.
    pub fn rollback(&self, slot: Slot, now: OffsetDateTime) -> Result<DbInfo, GeoError> {
        let _w = self.work.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = file(&self.dir, slot, ".mmdb");
        let prev = file(&self.dir, slot, ".prev.mmdb");
        let tmp = file(&self.dir, slot, ".swap");
        if !prev.exists() {
            return Err(GeoError::Invalid(format!(
                "there is no earlier {} database to go back to",
                slot.as_str()
            )));
        }
        let db = GeoDb::from_bytes(std::fs::read(&prev).map_err(io("reading", &prev))?, now)?;
        if cur.exists() {
            std::fs::rename(&cur, &tmp).map_err(io("moving", &cur))?;
        }
        std::fs::rename(&prev, &cur).map_err(io("restoring", &prev))?;
        if tmp.exists() {
            std::fs::rename(&tmp, &prev).map_err(io("keeping", &tmp))?;
        }
        let mut rec = self.record(slot);
        std::mem::swap(&mut rec.active, &mut rec.previous);
        self.save_record(slot, &rec)?;
        let info = db.info.clone();
        self.locator.swap(slot, Some(Arc::new(db)));
        self.set_error(slot, None);
        tracing::info!(slot = slot.as_str(), kind = %info.database_type, built = %info.built.date(), "geolocation database rolled back");
        Ok(info)
    }

    pub fn status(&self, now: OffsetDateTime) -> Vec<SlotStatus> {
        let errors = self
            .errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Slot::ALL
            .iter()
            .map(|&slot| {
                let rec = self.record(slot);
                let active = self.locator.current(slot).map(|d| d.info.clone());
                SlotStatus {
                    slot,
                    age_days: active.as_ref().map(|a| a.age_days(now)),
                    stale: active.as_ref().is_some_and(|a| a.stale(now)),
                    active,
                    installed: rec.active,
                    previous: rec
                        .previous
                        .filter(|_| file(&self.dir, slot, ".prev.mmdb").exists()),
                    error: errors.get(&slot).cloned(),
                }
            })
            .collect()
    }

    /// Installs new or changed `.mmdb` and `.mmdb.gz` files from the inbox, in
    /// name order. A file that fails its check is not retried until it changes.
    pub fn scan_inbox(&self, now: OffsetDateTime) -> Vec<(String, Result<DbInfo, GeoError>)> {
        let Some(inbox) = &self.inbox else {
            return Vec::new();
        };
        let Ok(rd) = std::fs::read_dir(inbox) else {
            return Vec::new();
        };
        let mut names: Vec<(String, PathBuf, u64, i64)> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                if !(lower.ends_with(".mmdb") || lower.ends_with(".mmdb.gz")) {
                    return None;
                }
                let m = e.metadata().ok().filter(std::fs::Metadata::is_file)?;
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs() as i64);
                Some((name, e.path(), m.len(), mtime))
            })
            .collect();
        names.sort();
        let mut out = Vec::new();
        for (name, path, size, mtime) in names {
            if now.unix_timestamp() - mtime < SETTLE_SECS {
                continue;
            }
            if self
                .seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&name)
                == Some(&(size, mtime))
            {
                continue;
            }
            let res = std::fs::read(&path)
                .map_err(io("reading", &path))
                .and_then(|b| self.install(b, &format!("inbox {name}"), now));
            if let Err(e) = &res {
                tracing::warn!(file = %name, error = %e, "geolocation inbox file refused");
            }
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(name.clone(), (size, mtime));
            out.push((name, res));
        }
        if !out.is_empty() {
            let seen = self
                .seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Ok(b) = serde_json::to_vec(&seen)
                && let Err(e) = self.write_atomic(&self.dir.join("inbox-seen.json"), &b)
            {
                tracing::warn!(error = %e, "saving the geolocation inbox state failed");
            }
        }
        out
    }
}
