//! Per-stream hash chains in SQLite (`integrity_chain`).
//!
//! Record `n` of a stream stores its canonical body and the hash
//! `SHA-256("airgap-secops/chain/v1\n" || stream || 0x00 || n as u64 big-endian || hash(n-1) || body)`,
//! with 32 zero bytes before record 1. Changing, removing or reordering any
//! record changes every hash after it; signed checkpoints pin the heads.

use crate::{IntegrityError, Result, canonical};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// What is chained. Each stream has its own sequence and head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    /// The `audit` table: who did what through the API or the CLI.
    Audit,
    /// `case_alerts`: every alert as it was raised.
    Alerts,
    /// `case_timeline`: every incident change, note, assignment and action.
    Cases,
    /// `case_incidents`: each incident's state whenever the application changes it.
    Incidents,
    /// Event day partitions: a manifest when a day is sealed, and its drop by retention.
    Partitions,
}

pub const STREAMS: [Stream; 5] = [
    Stream::Audit,
    Stream::Alerts,
    Stream::Cases,
    Stream::Incidents,
    Stream::Partitions,
];

impl Stream {
    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Audit => "audit",
            Stream::Alerts => "alerts",
            Stream::Cases => "cases",
            Stream::Incidents => "incidents",
            Stream::Partitions => "partitions",
        }
    }

    pub fn parse(s: &str) -> Option<Stream> {
        STREAMS.into_iter().find(|st| st.as_str() == s)
    }
}

impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub type Hash = [u8; 32];

/// The hash before the first record of every stream.
pub const GENESIS: Hash = [0; 32];

/// What a record's body says, in canonical JSON: the version, what kind of
/// record it is, the key of what it describes, when it was chained (Unix
/// seconds) and the described data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub kind: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub time: i64,
    pub data: Value,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub stream: Stream,
    pub seq: u64,
    pub reference: String,
    pub body: Vec<u8>,
    pub hash: Hash,
}

impl Record {
    pub fn envelope(&self) -> Result<Envelope> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS integrity_chain (
            stream TEXT NOT NULL,
            seq INTEGER NOT NULL,
            ref TEXT NOT NULL,
            body BLOB NOT NULL,
            hash BLOB NOT NULL,
            PRIMARY KEY (stream, seq)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS integrity_chain_ref ON integrity_chain (stream, ref, seq);
        CREATE TABLE IF NOT EXISTS integrity_cursor (
            stream TEXT PRIMARY KEY,
            cursor INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS integrity_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )
}

pub fn record_hash(stream: Stream, seq: u64, prev: &Hash, body: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"airgap-secops/chain/v1\n");
    h.update(stream.as_str().as_bytes());
    h.update([0u8]);
    h.update(seq.to_be_bytes());
    h.update(prev);
    h.update(body);
    h.finalize().into()
}

/// Runs `f` inside `BEGIN IMMEDIATE`, so two writers (the server and a CLI)
/// never read the same head and both append after it.
pub fn immediate<T>(conn: &Connection, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let out = f(&tx)?;
    tx.commit()?;
    Ok(out)
}

/// The last sequence number and hash of a stream; `(0, GENESIS)` when empty.
pub fn head(conn: &Connection, stream: Stream) -> Result<(u64, Hash)> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT seq, hash FROM integrity_chain WHERE stream = ?1 ORDER BY seq DESC LIMIT 1",
            [stream.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok((0, GENESIS)),
        Some((seq, hash)) => Ok((seq as u64, to_hash(&hash)?)),
    }
}

/// The stored hash of record `seq` (GENESIS for 0); `None` past the end.
pub fn hash_at(conn: &Connection, stream: Stream, seq: u64) -> Result<Option<Hash>> {
    if seq == 0 {
        return Ok(Some(GENESIS));
    }
    let h: Option<Vec<u8>> = conn
        .query_row(
            "SELECT hash FROM integrity_chain WHERE stream = ?1 AND seq = ?2",
            params![stream.as_str(), seq as i64],
            |r| r.get(0),
        )
        .optional()?;
    h.map(|h| to_hash(&h)).transpose()
}

/// Appends one record after the current head. Call inside [`immediate`].
pub fn append(
    conn: &Connection,
    stream: Stream,
    kind: &str,
    reference: &str,
    time: i64,
    data: Value,
) -> Result<Record> {
    let (last, prev) = head(conn, stream)?;
    let seq = last + 1;
    let body = canonical::encode(&Envelope {
        v: 1,
        kind: kind.to_owned(),
        reference: reference.to_owned(),
        time,
        data,
    })?;
    let hash = record_hash(stream, seq, &prev, &body);
    conn.execute(
        "INSERT INTO integrity_chain (stream, seq, ref, body, hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            stream.as_str(),
            seq as i64,
            reference,
            body,
            hash.as_slice()
        ],
    )?;
    Ok(Record {
        stream,
        seq,
        reference: reference.to_owned(),
        body,
        hash,
    })
}

type Row = (i64, String, Vec<u8>, Vec<u8>);

fn row_record(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn build(stream: Stream, (seq, reference, body, hash): Row) -> Result<Record> {
    Ok(Record {
        stream,
        seq: seq as u64,
        reference,
        body,
        hash: to_hash(&hash)?,
    })
}

/// The newest record about one key (`ref`), such as an incident id or a day.
pub fn latest_for_ref(
    conn: &Connection,
    stream: Stream,
    reference: &str,
) -> Result<Option<Record>> {
    let row = conn
        .query_row(
            "SELECT seq, ref, body, hash FROM integrity_chain
             WHERE stream = ?1 AND ref = ?2 ORDER BY seq DESC LIMIT 1",
            params![stream.as_str(), reference],
            row_record,
        )
        .optional()?;
    row.map(|r| build(stream, r)).transpose()
}

/// Every distinct key a stream has records about.
pub fn refs(conn: &Connection, stream: Stream) -> Result<Vec<String>> {
    let mut st =
        conn.prepare("SELECT DISTINCT ref FROM integrity_chain WHERE stream = ?1 ORDER BY ref")?;
    let rows = st.query_map([stream.as_str()], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Visits a stream's records in sequence order until `visit` returns false.
pub fn walk(
    conn: &Connection,
    stream: Stream,
    visit: &mut dyn FnMut(Record) -> Result<bool>,
) -> Result<()> {
    let mut st = conn.prepare(
        "SELECT seq, ref, body, hash FROM integrity_chain WHERE stream = ?1 ORDER BY seq",
    )?;
    let mut rows = st.query([stream.as_str()])?;
    while let Some(r) = rows.next()? {
        if !visit(build(stream, row_record(r)?)?)? {
            break;
        }
    }
    Ok(())
}

/// How many records a stream holds.
pub fn count(conn: &Connection, stream: Stream) -> Result<u64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM integrity_chain WHERE stream = ?1",
        [stream.as_str()],
        |r| r.get(0),
    )?;
    Ok(n as u64)
}

/// The sweeper's position in a source table (last id, rowid or update time taken).
pub fn cursor(conn: &Connection, stream: Stream) -> Result<i64> {
    Ok(conn
        .query_row(
            "SELECT cursor FROM integrity_cursor WHERE stream = ?1",
            [stream.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

pub fn set_cursor(conn: &Connection, stream: Stream, value: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO integrity_cursor (stream, cursor) VALUES (?1, ?2)
         ON CONFLICT (stream) DO UPDATE SET cursor = excluded.cursor",
        params![stream.as_str(), value],
    )?;
    Ok(())
}

/// Small persistent values: the last verify report, the last alert sent.
pub fn get_state(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM integrity_state WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn set_state(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO integrity_state (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn to_hash(b: &[u8]) -> Result<Hash> {
    b.try_into().map_err(|_| {
        IntegrityError::Invalid(format!("a stored hash has {} bytes, not 32", b.len()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn appends_link_each_hash_to_the_one_before() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        let a = immediate(&c, |t| {
            append(t, Stream::Audit, "record", "1", 10, json!({"x": 1}))
        })
        .unwrap();
        let b = immediate(&c, |t| {
            append(t, Stream::Audit, "record", "2", 11, json!({"x": 2}))
        })
        .unwrap();
        assert_eq!((a.seq, b.seq), (1, 2));
        assert_eq!(a.hash, record_hash(Stream::Audit, 1, &GENESIS, &a.body));
        assert_eq!(b.hash, record_hash(Stream::Audit, 2, &a.hash, &b.body));
        assert_eq!(head(&c, Stream::Audit).unwrap(), (2, b.hash));
        assert_eq!(head(&c, Stream::Alerts).unwrap(), (0, GENESIS));
        assert_eq!(
            String::from_utf8(a.body.clone()).unwrap(),
            r#"{"data":{"x":1},"kind":"record","ref":"1","time":10,"v":1}"#
        );
        // The same body in another stream or position hashes differently.
        assert_ne!(a.hash, record_hash(Stream::Alerts, 1, &GENESIS, &a.body));
        assert_ne!(a.hash, record_hash(Stream::Audit, 2, &GENESIS, &a.body));
        assert_eq!(
            latest_for_ref(&c, Stream::Audit, "2").unwrap().unwrap().seq,
            2
        );
    }
}
