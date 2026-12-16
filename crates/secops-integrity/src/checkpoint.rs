//! Signed checkpoints: a stream's head at a moment, signed with the integrity
//! key and kept locally (`integrity_checkpoints`) and by the witnesses.
//! The signature covers the canonical JSON of
//! `{"head","key","seq","stream","time","type":"airgap-secops/checkpoint/v1"}`.

use crate::chain::{self, Stream};
use crate::keys::{PublicKey, SigningKey};
use crate::{Result, canonical};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const CHECKPOINT_TYPE: &str = "airgap-secops/checkpoint/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub stream: Stream,
    pub seq: u64,
    /// The hash of record `seq` in hex (64 zeros for an empty stream).
    pub head: String,
    /// Unix seconds.
    pub time: i64,
    pub key_id: String,
}

impl Checkpoint {
    /// The bytes the signature covers.
    pub fn payload(&self) -> Vec<u8> {
        canonical::to_vec(&json!({
            "type": CHECKPOINT_TYPE,
            "stream": self.stream.as_str(),
            "seq": self.seq,
            "head": self.head,
            "time": self.time,
            "key": self.key_id,
        }))
        .expect("a checkpoint has no floats")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    #[serde(flatten)]
    pub checkpoint: Checkpoint,
    /// Base64 ed25519 signature of [`Checkpoint::payload`].
    pub signature: String,
}

impl SignedCheckpoint {
    pub fn sign(checkpoint: Checkpoint, key: &SigningKey) -> SignedCheckpoint {
        let signature = B64.encode(key.sign(&checkpoint.payload()));
        SignedCheckpoint {
            checkpoint,
            signature,
        }
    }

    /// Why the signature does not hold under `key`, if it does not.
    pub fn check(&self, key: &PublicKey) -> std::result::Result<(), String> {
        let c = &self.checkpoint;
        if c.key_id != key.id() {
            return Err(format!(
                "names key {}, not the trusted key {}",
                c.key_id,
                key.id()
            ));
        }
        let sig = B64.decode(&self.signature).unwrap_or_default();
        if key.verify(&c.payload(), &sig) {
            Ok(())
        } else {
            Err(format!(
                "has a signature that key {} did not make",
                key.id()
            ))
        }
    }

    /// One line for the file witness and the GELF message: canonical JSON.
    pub fn to_line(&self) -> String {
        String::from_utf8(canonical::encode(self).expect("a checkpoint has no floats"))
            .expect("canonical JSON is UTF-8")
    }
}

/// Where a checkpoint has been sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessKind {
    Graylog,
    File,
}

impl WitnessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WitnessKind::Graylog => "graylog",
            WitnessKind::File => "file",
        }
    }

    fn column(self) -> &'static str {
        self.as_str()
    }
}

/// A checkpoint as kept locally, with its delivery to each witness: `None`
/// when that witness was off when it was made, `Some(false)` while waiting.
#[derive(Debug, Clone, Serialize)]
pub struct StoredCheckpoint {
    pub id: i64,
    #[serde(flatten)]
    pub signed: SignedCheckpoint,
    pub graylog: Option<bool>,
    pub file: Option<bool>,
}

impl StoredCheckpoint {
    pub fn delivered(&self, kind: WitnessKind) -> Option<bool> {
        match kind {
            WitnessKind::Graylog => self.graylog,
            WitnessKind::File => self.file,
        }
    }
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS integrity_checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stream TEXT NOT NULL,
            seq INTEGER NOT NULL,
            head TEXT NOT NULL,
            time INTEGER NOT NULL,
            key_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            graylog INTEGER,
            file INTEGER
        );
        CREATE INDEX IF NOT EXISTS integrity_checkpoints_stream ON integrity_checkpoints (stream, time);",
    )
}

const COLUMNS: &str = "id, stream, seq, head, time, key_id, signature, graylog, file";

fn row(r: &rusqlite::Row) -> rusqlite::Result<StoredCheckpoint> {
    let stream: String = r.get(1)?;
    let stream = Stream::parse(&stream).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            format!("unknown stream {stream:?}").into(),
        )
    })?;
    Ok(StoredCheckpoint {
        id: r.get(0)?,
        signed: SignedCheckpoint {
            checkpoint: Checkpoint {
                stream,
                seq: r.get::<_, i64>(2)? as u64,
                head: r.get(3)?,
                time: r.get(4)?,
                key_id: r.get(5)?,
            },
            signature: r.get(6)?,
        },
        graylog: r.get::<_, Option<bool>>(7)?,
        file: r.get::<_, Option<bool>>(8)?,
    })
}

/// Signs the current head of `stream` and stores it, waiting for the given witnesses.
pub fn make(
    conn: &Connection,
    key: &SigningKey,
    stream: Stream,
    now: i64,
    witnesses: &[WitnessKind],
) -> Result<StoredCheckpoint> {
    let (seq, head) = chain::head(conn, stream)?;
    let signed = SignedCheckpoint::sign(
        Checkpoint {
            stream,
            seq,
            head: hex::encode(head),
            time: now,
            key_id: key.public().id(),
        },
        key,
    );
    let waiting = |k| witnesses.contains(&k).then_some(false);
    let c = &signed.checkpoint;
    conn.execute(
        "INSERT INTO integrity_checkpoints (stream, seq, head, time, key_id, signature, graylog, file)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            c.stream.as_str(),
            c.seq as i64,
            c.head,
            c.time,
            c.key_id,
            signed.signature,
            waiting(WitnessKind::Graylog),
            waiting(WitnessKind::File),
        ],
    )?;
    Ok(StoredCheckpoint {
        id: conn.last_insert_rowid(),
        signed,
        graylog: waiting(WitnessKind::Graylog),
        file: waiting(WitnessKind::File),
    })
}

/// Newest first; every stream when `stream` is `None`.
pub fn list(
    conn: &Connection,
    stream: Option<Stream>,
    limit: usize,
) -> Result<Vec<StoredCheckpoint>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM integrity_checkpoints
         WHERE ?1 IS NULL OR stream = ?1 ORDER BY id DESC LIMIT ?2"
    ))?;
    let rows = st.query_map(params![stream.map(Stream::as_str), limit as i64], row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Every checkpoint of one stream, oldest first.
pub fn all_for(conn: &Connection, stream: Stream) -> Result<Vec<StoredCheckpoint>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM integrity_checkpoints WHERE stream = ?1 ORDER BY time, id"
    ))?;
    let rows = st.query_map([stream.as_str()], row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn latest(conn: &Connection, stream: Stream) -> Result<Option<StoredCheckpoint>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM integrity_checkpoints WHERE stream = ?1 ORDER BY id DESC LIMIT 1"
            ),
            [stream.as_str()],
            row,
        )
        .optional()?)
}

/// Checkpoints still waiting for a witness, oldest first.
pub fn pending(
    conn: &Connection,
    kind: WitnessKind,
    limit: usize,
) -> Result<Vec<StoredCheckpoint>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM integrity_checkpoints WHERE {} = 0 ORDER BY id LIMIT ?1",
        kind.column()
    ))?;
    let rows = st.query_map([limit as i64], row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn mark_delivered(conn: &Connection, kind: WitnessKind, ids: &[i64]) -> Result<()> {
    let sql = format!(
        "UPDATE integrity_checkpoints SET {} = 1 WHERE id = ?1",
        kind.column()
    );
    for id in ids {
        conn.execute(&sql, [id])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoints_sign_the_head_and_wait_for_their_witnesses() {
        let c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        chain::immediate(&c, |t| {
            chain::append(t, Stream::Audit, "record", "1", 5, json!({"a": 1}))
        })
        .unwrap();
        let (key, _) = SigningKey::generate().unwrap();
        let cp = make(&c, &key, Stream::Audit, 100, &[WitnessKind::File]).unwrap();
        assert_eq!(cp.signed.checkpoint.seq, 1);
        assert_eq!(cp.graylog, None);
        assert_eq!(cp.file, Some(false));
        assert!(cp.signed.check(key.public()).is_ok());
        let (other, _) = SigningKey::generate().unwrap();
        assert!(
            cp.signed
                .check(other.public())
                .unwrap_err()
                .contains("not the trusted key")
        );
        let mut forged = cp.signed.clone();
        forged.checkpoint.seq = 2;
        assert!(
            forged
                .check(key.public())
                .unwrap_err()
                .contains("did not make")
        );
        assert_eq!(pending(&c, WitnessKind::File, 10).unwrap().len(), 1);
        assert!(pending(&c, WitnessKind::Graylog, 10).unwrap().is_empty());
        mark_delivered(&c, WitnessKind::File, &[cp.id]).unwrap();
        assert!(pending(&c, WitnessKind::File, 10).unwrap().is_empty());
        let back: SignedCheckpoint = serde_json::from_str(&cp.signed.to_line()).unwrap();
        assert_eq!(back, cp.signed);
        assert_eq!(latest(&c, Stream::Audit).unwrap().unwrap().id, cp.id);
    }
}
