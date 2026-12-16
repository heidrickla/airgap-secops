//! The SQLite tables that are chained, and the sweeper that copies their new
//! rows into the chains. Each row becomes canonical JSON of the columns listed
//! below, so verify can read the row again and compare it with its chained copy.
//!
//! The sweeper runs every few seconds; a row is protected from the sweep that
//! chains it. Appended tables (audit, alerts, timeline) are swept by their
//! increasing key. Incidents change in place, so their state is chained again
//! whenever the application moves `updated` (nanoseconds); an edit that leaves
//! `updated` alone shows up as a difference from the last chained state once
//! the row is older than [`SNAPSHOT_SETTLE_NS`].

use crate::Result;
use crate::chain::{self, Stream};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

pub struct TableSpec {
    pub stream: Stream,
    pub table: &'static str,
    /// Rows after the cursor: `_cursor`, `_ref`, then the chained columns.
    new_rows: &'static str,
    /// One row by its key, with the same chained columns.
    one: &'static str,
    /// How many rows lie at or before the cursor, to find rows never chained.
    count_upto: Option<&'static str>,
    /// The cursor is an AUTOINCREMENT key, so a skipped value is a row deleted
    /// before it could be chained.
    pub contiguous: bool,
    /// Rows change in place and are chained again when the application changes them.
    pub snapshot: bool,
}

pub const TABLES: [TableSpec; 4] = [
    TableSpec {
        stream: Stream::Audit,
        table: "audit",
        new_rows: "SELECT id AS _cursor, CAST(id AS TEXT) AS _ref, id, time, username AS user, action, target, detail
                   FROM audit WHERE id > ?1 ORDER BY id LIMIT 5000",
        one: "SELECT id, time, username AS user, action, target, detail FROM audit WHERE id = ?1",
        count_upto: Some("SELECT COUNT(*) FROM audit WHERE id <= ?1"),
        contiguous: true,
        snapshot: false,
    },
    TableSpec {
        stream: Stream::Alerts,
        table: "case_alerts",
        new_rows: "SELECT rowid AS _cursor, id AS _ref, id, time, rule_id, severity, incident_id, json
                   FROM case_alerts WHERE rowid > ?1 ORDER BY rowid LIMIT 5000",
        one: "SELECT id, time, rule_id, severity, incident_id, json FROM case_alerts WHERE id = ?1",
        count_upto: Some("SELECT COUNT(*) FROM case_alerts WHERE rowid <= ?1"),
        contiguous: false,
        snapshot: false,
    },
    TableSpec {
        stream: Stream::Cases,
        table: "case_timeline",
        new_rows: "SELECT seq AS _cursor, id AS _ref, seq, id, incident_id, time, author, kind, text, data
                   FROM case_timeline WHERE seq > ?1 ORDER BY seq LIMIT 5000",
        one: "SELECT seq, id, incident_id, time, author, kind, text, data FROM case_timeline WHERE id = ?1",
        count_upto: Some("SELECT COUNT(*) FROM case_timeline WHERE seq <= ?1"),
        contiguous: true,
        snapshot: false,
    },
    TableSpec {
        stream: Stream::Incidents,
        table: "case_incidents",
        new_rows: "SELECT updated AS _cursor, id AS _ref, id, number, title, status, severity, assignee,
                          opened, updated, due, closed, acknowledged, tags, techniques, restricted
                   FROM case_incidents WHERE updated >= ?1 ORDER BY updated, id",
        one: "SELECT id, number, title, status, severity, assignee, opened, updated, due, closed,
                     acknowledged, tags, techniques, restricted
              FROM case_incidents WHERE id = ?1",
        count_upto: None,
        contiguous: false,
        snapshot: true,
    },
];

/// How far behind the sweep time the incident cursor stays, so an update that
/// waited on the write lock (busy timeout 10 s) with an older `updated` is still swept.
pub const SNAPSHOT_SETTLE_NS: i64 = 30_000_000_000;

pub fn spec(stream: Stream) -> Option<&'static TableSpec> {
    TABLES.iter().find(|t| t.stream == stream)
}

pub fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn cell(v: ValueRef) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        // No chained column holds a REAL; text keeps it exact if one ever does.
        ValueRef::Real(f) => Value::String(format!("{f:?}")),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(hex::encode(b)),
    }
}

/// The chained columns of a row: every column whose name does not start with `_`.
fn data(row: &rusqlite::Row, names: &[String]) -> rusqlite::Result<Value> {
    let mut m = serde_json::Map::new();
    for (i, n) in names.iter().enumerate() {
        if !n.starts_with('_') {
            m.insert(n.clone(), cell(row.get_ref(i)?));
        }
    }
    Ok(Value::Object(m))
}

/// The row a record describes, as it reads now; `None` when it is gone. The
/// caller checks once that the table exists.
pub fn source_row(conn: &Connection, spec: &TableSpec, reference: &str) -> Result<Option<Value>> {
    let mut st = conn.prepare_cached(spec.one)?;
    let names: Vec<String> = st.column_names().map(str::to_owned).collect();
    Ok(st.query_row([reference], |r| data(r, &names)).optional()?)
}

/// Rows at or before `cursor` in the table, when the table counts them.
pub fn count_upto(conn: &Connection, spec: &TableSpec, cursor: i64) -> Result<Option<u64>> {
    let Some(sql) = spec.count_upto else {
        return Ok(None);
    };
    if !table_exists(conn, spec.table)? {
        return Ok(Some(0));
    }
    let n: i64 = conn.query_row(sql, [cursor], |r| r.get(0))?;
    Ok(Some(n as u64))
}

/// Chains every new row of every table that exists; returns how many records it added.
pub fn sweep(conn: &Connection, now: i64) -> Result<usize> {
    let mut added = 0;
    for spec in &TABLES {
        if table_exists(conn, spec.table)? {
            added += chain::immediate(conn, |tx| sweep_table(tx, spec, now))?;
        }
    }
    Ok(added)
}

fn sweep_table(tx: &Connection, spec: &TableSpec, now: i64) -> Result<usize> {
    let start = chain::cursor(tx, spec.stream)?;
    let rows: Vec<(i64, String, Value)> = {
        let mut st = tx.prepare(spec.new_rows)?;
        let names: Vec<String> = st.column_names().map(str::to_owned).collect();
        let rows = st.query_map([start], |r| Ok((r.get(0)?, r.get(1)?, data(r, &names)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let mut cursor = start;
    if spec.snapshot {
        // Every row at or after `start` was read above, so the cursor may move
        // up to the settle line even past rows that did not change.
        cursor = cursor.max(now.saturating_mul(1_000_000_000) - SNAPSHOT_SETTLE_NS);
    }
    let mut added = 0;
    for (at, reference, row) in rows {
        if spec.contiguous && cursor > 0 && at > cursor + 1 {
            let (from, to) = (cursor + 1, at - 1);
            chain::append(
                tx,
                spec.stream,
                "gap",
                &format!("{from}..{to}"),
                now,
                json!({"table": spec.table, "from": from, "to": to}),
            )?;
            added += 1;
        }
        if !spec.snapshot {
            cursor = cursor.max(at);
        }
        if spec.snapshot
            && let Some(last) = chain::latest_for_ref(tx, spec.stream, &reference)?
            && last.envelope()?.data == row
        {
            continue;
        }
        chain::append(tx, spec.stream, "record", &reference, now, row)?;
        added += 1;
    }
    if cursor != start {
        chain::set_cursor(tx, spec.stream, cursor)?;
    }
    Ok(added)
}

/// For a snapshot table: whether a row's own cursor column has moved past the
/// sweep position, so a difference is a change the sweeper has not taken yet.
pub fn pending_snapshot(row: &Value, cursor: i64) -> bool {
    row.get("updated")
        .and_then(Value::as_i64)
        .is_some_and(|u| u >= cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        c.execute_batch(
            "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL,
               username TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL);
             CREATE TABLE case_incidents (id TEXT PRIMARY KEY, number INTEGER, title TEXT, status TEXT,
               severity TEXT, assignee TEXT, opened INTEGER, updated INTEGER, due INTEGER, closed INTEGER,
               acknowledged INTEGER, tags TEXT, techniques TEXT, restricted INTEGER);",
        )
        .unwrap();
        c
    }

    fn audit(c: &Connection, n: i64) {
        c.execute(
            "INSERT INTO audit (time, username, action, target, detail) VALUES (?1, 'ana', 'rule.update', 'r', '')",
            [n],
        )
        .unwrap();
    }

    #[test]
    fn new_rows_are_chained_once_and_skipped_ids_become_gap_records() {
        let c = db();
        audit(&c, 1);
        audit(&c, 2);
        assert_eq!(sweep(&c, 100).unwrap(), 2);
        assert_eq!(sweep(&c, 101).unwrap(), 0);
        audit(&c, 3);
        audit(&c, 4);
        c.execute("DELETE FROM audit WHERE id = 3", []).unwrap();
        assert_eq!(sweep(&c, 102).unwrap(), 2, "a gap record and record 4");
        let gap = chain::latest_for_ref(&c, Stream::Audit, "3..3")
            .unwrap()
            .unwrap();
        assert_eq!(gap.envelope().unwrap().kind, "gap");
        let spec = spec(Stream::Audit).unwrap();
        let row = source_row(&c, spec, "4").unwrap().unwrap();
        assert_eq!(row["user"], "ana");
        assert_eq!(
            chain::latest_for_ref(&c, Stream::Audit, "4")
                .unwrap()
                .unwrap()
                .envelope()
                .unwrap()
                .data,
            row
        );
    }

    #[test]
    fn incidents_are_chained_again_only_when_updated_moves() {
        const S: i64 = 1_000_000_000;
        let c = db();
        c.execute(
            "INSERT INTO case_incidents VALUES ('i1', 1, 'T', 'new', 'high', NULL, ?1, ?1, ?1, NULL, NULL, '[]', '[]', 0)",
            [1000 * S],
        )
        .unwrap();
        assert_eq!(sweep(&c, 1001).unwrap(), 1);
        assert_eq!(sweep(&c, 1002).unwrap(), 0, "unchanged");
        c.execute(
            "UPDATE case_incidents SET status = 'active', updated = ?1 WHERE id = 'i1'",
            [1005 * S],
        )
        .unwrap();
        assert_eq!(sweep(&c, 1006).unwrap(), 1);
        // Once the row is older than the settle line, a silent edit that leaves
        // `updated` alone is not taken as a new state.
        assert_eq!(sweep(&c, 1100).unwrap(), 0);
        c.execute(
            "UPDATE case_incidents SET status = 'closed_benign' WHERE id = 'i1'",
            [],
        )
        .unwrap();
        assert_eq!(sweep(&c, 1101).unwrap(), 0);
        let row = source_row(&c, spec(Stream::Incidents).unwrap(), "i1")
            .unwrap()
            .unwrap();
        assert!(!pending_snapshot(
            &row,
            chain::cursor(&c, Stream::Incidents).unwrap()
        ));
    }
}
