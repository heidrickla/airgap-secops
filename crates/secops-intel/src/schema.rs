//! The stage 2 tables, beside the stage 1 ones in `store.rs`. Every table is `intel_` prefixed;
//! the stage 1 tables keep their names and gain columns through [`add_column`].

use rusqlite::Connection;

pub(crate) fn init(conn: &Connection) -> rusqlite::Result<()> {
    // Score and evidence live on the indicator row so the matcher reads one table;
    // `scored` NULL marks a row whose score is stale.
    add_column(conn, "intel_iocs", "score", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(conn, "intel_iocs", "evidence", "TEXT NOT NULL DEFAULT '[]'")?;
    add_column(conn, "intel_iocs", "scored", "INTEGER")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS intel_observations (
            ioc_id INTEGER NOT NULL,
            source TEXT NOT NULL,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            confidence INTEGER NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (ioc_id, source)
        );
        CREATE INDEX IF NOT EXISTS intel_observations_source ON intel_observations (source);
        CREATE TABLE IF NOT EXISTS intel_sightings (
            id INTEGER PRIMARY KEY,
            ioc_id INTEGER,
            hunt_id INTEGER,
            value TEXT NOT NULL,
            event_id TEXT NOT NULL,
            host TEXT NOT NULL,
            time INTEGER NOT NULL,
            field TEXT NOT NULL,
            matched TEXT NOT NULL,
            verdict TEXT NOT NULL DEFAULT 'unmarked',
            note TEXT NOT NULL DEFAULT '',
            marked_by TEXT,
            marked_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS intel_sightings_ioc ON intel_sightings (ioc_id, time);
        CREATE INDEX IF NOT EXISTS intel_sightings_hunt ON intel_sightings (hunt_id, time);
        CREATE TABLE IF NOT EXISTS intel_feeds (
            name TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            url TEXT NOT NULL,
            format TEXT NOT NULL,
            parser TEXT NOT NULL,
            schedule_secs INTEGER NOT NULL,
            min_interval_secs INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            reliability TEXT NOT NULL,
            licence TEXT NOT NULL,
            api_key_file TEXT,
            auth TEXT NOT NULL DEFAULT 'none',
            tags TEXT NOT NULL DEFAULT '[]',
            severity TEXT NOT NULL DEFAULT 'medium',
            max_bytes INTEGER NOT NULL,
            builtin INTEGER NOT NULL DEFAULT 0,
            last_run INTEGER,
            last_status TEXT,
            last_error TEXT,
            last_ok INTEGER,
            next_run INTEGER,
            etag TEXT,
            last_modified TEXT,
            cursor TEXT,
            last_counts TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS intel_misp_events (
            feed TEXT NOT NULL,
            uuid TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            PRIMARY KEY (feed, uuid)
        );
        CREATE TABLE IF NOT EXISTS intel_objects (
            stix_id TEXT PRIMARY KEY,
            type TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            aliases TEXT NOT NULL DEFAULT '[]',
            external_id TEXT,
            modified INTEGER NOT NULL,
            added INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            source TEXT NOT NULL,
            data TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS intel_objects_type ON intel_objects (type, name);
        CREATE INDEX IF NOT EXISTS intel_objects_ext ON intel_objects (external_id);
        CREATE INDEX IF NOT EXISTS intel_objects_added ON intel_objects (added);
        CREATE INDEX IF NOT EXISTS intel_relations_created ON intel_relations (created);
        CREATE TABLE IF NOT EXISTS intel_hunts (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            query TEXT NOT NULL DEFAULT '',
            conditions TEXT NOT NULL DEFAULT '[]',
            severity TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            rule_names TEXT NOT NULL DEFAULT '[]',
            author TEXT NOT NULL,
            created INTEGER NOT NULL,
            updated INTEGER NOT NULL,
            matches INTEGER NOT NULL DEFAULT 0,
            last_match INTEGER
        );
        CREATE TABLE IF NOT EXISTS intel_warninglists (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            type TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            builtin INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS intel_warninglist_entries (
            list_id INTEGER NOT NULL,
            value TEXT NOT NULL,
            PRIMARY KEY (list_id, value)
        );
        CREATE TABLE IF NOT EXISTS intel_kev (
            cve TEXT PRIMARY KEY,
            vendor TEXT NOT NULL,
            product TEXT NOT NULL,
            name TEXT NOT NULL,
            date_added TEXT NOT NULL,
            due_date TEXT NOT NULL,
            ransomware TEXT NOT NULL,
            description TEXT NOT NULL,
            updated INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS intel_vulns (
            os TEXT NOT NULL,
            package TEXT NOT NULL,
            advisory TEXT NOT NULL,
            affected TEXT NOT NULL DEFAULT '',
            fixed TEXT,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            cves TEXT NOT NULL DEFAULT '[]',
            updated INTEGER NOT NULL,
            PRIMARY KEY (os, package, advisory)
        );
        CREATE INDEX IF NOT EXISTS intel_vulns_package ON intel_vulns (package);
        CREATE TABLE IF NOT EXISTS intel_taxii_clients (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            token_sha256 TEXT NOT NULL UNIQUE,
            created INTEGER NOT NULL,
            last_used INTEGER,
            enabled INTEGER NOT NULL DEFAULT 1
        );",
    )?;
    crate::subscriptions::seed(conn)?;
    crate::warninglist::seed(conn)?;
    Ok(())
}

/// `ALTER TABLE ... ADD COLUMN` once: a database made by stage 1 gains the column, a new one
/// already has it after the first call.
fn add_column(conn: &Connection, table: &str, column: &str, decl: &str) -> rusqlite::Result<()> {
    let exists = conn
        .prepare(&format!("PRAGMA table_info({table})"))?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .iter()
        .any(|c| c == column);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(())
}
