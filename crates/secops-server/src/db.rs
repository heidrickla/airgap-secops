//! The one SQLite database, `data_dir/soc.db`. Several parts of the server
//! hold their own connection to it (risk, baselines, intel, the puller), so it
//! runs in WAL mode with a busy timeout and every connection is opened here.

use anyhow::Context;
use rusqlite::{Connection, ErrorCode};
use std::path::Path;
use std::time::Duration;

pub fn open(path: &Path) -> anyhow::Result<Connection> {
    let c = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    c.busy_timeout(Duration::from_secs(10))?;
    let mode: String = c.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    anyhow::ensure!(
        mode.eq_ignore_ascii_case("wal"),
        "{} did not switch to WAL (got {mode})",
        path.display()
    );
    c.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;")?;
    Ok(c)
}

/// Creates every table: each crate's own, then the server's.
pub fn init(conn: &Connection) -> anyhow::Result<()> {
    crate::auth::init(conn)?;
    crate::audit::init(conn)?;
    secops_case::init(conn)?;
    secops_playbook::init(conn)?;
    secops_intel::init(conn)?;
    secops_detect::rba::init(conn)?;
    secops_detect::ueba::init(conn)?;
    secops_ingest::graylog::init(conn)?;
    secops_edr::init(conn)?;
    secops_analyst::init(conn)?;
    secops_validate::store::init(conn)?;
    crate::hunt::store::init(conn)?;
    secops_notify::init(conn)?;
    crate::updates::init(conn)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS srv_saved (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            query TEXT NOT NULL,
            range TEXT NOT NULL,
            owner TEXT NOT NULL,
            created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS srv_dashboards (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            panels TEXT NOT NULL,
            updated INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS srv_dashboards_removed (
            id TEXT PRIMARY KEY,
            removed INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS srv_rules (
            id TEXT PRIMARY KEY,
            yaml TEXT NOT NULL,
            author TEXT NOT NULL,
            updated INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS srv_rule_enabled (
            id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS srv_connectors (
            name TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 1,
            secret TEXT
        );",
    )?;
    Ok(())
}

/// Whether an error is SQLite reporting a lock held by another connection.
pub fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(f.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

/// Runs a secops-case call again when its transaction lost a race for the write
/// lock. A deferred transaction that read before another connection committed
/// gets SQLITE_BUSY at once instead of waiting, so the busy timeout does not cover it.
pub fn retry_case<T>(mut f: impl FnMut() -> secops_case::Result<T>) -> secops_case::Result<T> {
    let mut tries = 0;
    loop {
        match f() {
            Err(secops_case::CaseError::Db(e)) if is_busy(&e) && tries < 5 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20 * tries));
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_creates_every_table_twice_without_error() {
        let dir = tempfile::tempdir().unwrap();
        let c = open(&dir.path().join("soc.db")).unwrap();
        init(&c).unwrap();
        init(&c).unwrap();
        let fk: i64 = c
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
        for t in [
            "users",
            "audit",
            "case_incidents",
            "pb_runs",
            "intel_iocs",
            "srv_rules",
        ] {
            let n: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "{t}");
        }
    }
}
