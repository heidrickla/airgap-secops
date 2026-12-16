//! Verification: walks every chain, recomputes every hash, compares each
//! chained copy with the row it describes, checks every checkpoint signature
//! and every checkpoint against the chain and the witnesses, and checks the
//! sealed event days. The report lists each problem with where it is, and the
//! first break.

use crate::Result;
use crate::chain::{self, GENESIS, STREAMS, Stream};
use crate::checkpoint::{self, StoredCheckpoint, WitnessKind};
use crate::keys::PublicKey;
use crate::partitions::{self, PartitionSource};
use crate::sources;
use crate::witness::WitnessCopy;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use time::OffsetDateTime;

pub use crate::partitions::Deep;

/// Issues kept in one report; the total is still counted.
const MAX_ISSUES: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Evidence of tampering: raises the critical alert.
    Critical,
    /// Something to look at that is not by itself tampering.
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    /// A row no longer matches its chained copy.
    Altered,
    /// A chained row, sealed event or partition is gone.
    Deleted,
    /// A row sits before the sweep position but was never chained.
    Inserted,
    /// Sequence numbers or source ids are missing.
    Gap,
    /// A chain record does not match its hash.
    Hash,
    /// A checkpoint covers more records than the chain holds.
    Truncated,
    /// The chain differs from what a checkpoint signed.
    Rewritten,
    /// A checkpoint signature does not verify.
    Signature,
    /// The signing key is missing or differs from the published public key.
    Key,
    /// A delivered checkpoint is not in its witness.
    WitnessMissing,
    /// Checkpoints waiting to be delivered.
    WitnessPending,
    WitnessUnreachable,
    /// A witness holds a checkpoint the local table lost.
    CheckpointMissing,
    /// A partition's manifest file changed, or a dropped day came back.
    PartitionChanged,
    /// A day was dropped inside the retention window.
    Retention,
    /// A sealed day gained events (not tampering; the server reseals it).
    LateEvents,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub level: Level,
    pub kind: IssueKind,
    pub stream: Option<Stream>,
    /// The chain position of the problem, when it has one.
    pub seq: Option<u64>,
    /// The row key, day or range it concerns.
    #[serde(rename = "ref")]
    pub reference: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamReport {
    pub stream: Stream,
    pub records: u64,
    pub head: String,
    pub checkpoints: u64,
    /// Time (Unix seconds) and seq of the newest checkpoint.
    pub last_checkpoint: Option<(i64, u64)>,
    /// The lowest chain position with a critical problem.
    pub first_break: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessReport {
    pub kind: WitnessKind,
    pub target: String,
    pub reachable: bool,
    pub error: Option<String>,
    pub checkpoints: usize,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// When it ran, Unix seconds.
    pub time: i64,
    /// No critical issue.
    pub ok: bool,
    pub key_id: Option<String>,
    pub streams: Vec<StreamReport>,
    pub witnesses: Vec<WitnessReport>,
    /// Days whose events were read and compared with their manifest.
    pub partitions_checked: Vec<String>,
    pub issues: Vec<Issue>,
    pub issues_total: usize,
    pub first_break: Option<Issue>,
}

impl Report {
    pub fn critical(&self) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(|i| i.level == Level::Critical)
    }
}

pub struct VerifyInput<'a> {
    pub conn: &'a Connection,
    /// The event store and the manifest folder; `None` skips the partitions.
    pub partitions: Option<(&'a dyn PartitionSource, &'a Path)>,
    /// The published public key every signature must verify under.
    pub trusted_key: Option<&'a PublicKey>,
    /// The public half of the key file the server signs with, when readable.
    pub signing_key: Option<&'a PublicKey>,
    pub witnesses: &'a [WitnessCopy],
    pub now: OffsetDateTime,
    pub retention_days: u32,
    pub deep: Deep,
}

struct Issues {
    list: Vec<Issue>,
    total: usize,
}

impl Issues {
    fn push(
        &mut self,
        level: Level,
        kind: IssueKind,
        stream: Option<Stream>,
        seq: Option<u64>,
        reference: Option<String>,
        message: String,
    ) {
        self.total += 1;
        if self.list.len() < MAX_ISSUES {
            self.list.push(Issue {
                level,
                kind,
                stream,
                seq,
                reference,
                message,
            });
        }
    }
    fn critical(
        &mut self,
        kind: IssueKind,
        stream: Stream,
        seq: Option<u64>,
        reference: Option<String>,
        message: String,
    ) {
        self.push(Level::Critical, kind, Some(stream), seq, reference, message);
    }
}

fn when(t: i64) -> String {
    OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| t.to_string())
}

fn changed_fields(chained: &Value, now: &Value) -> String {
    let empty = serde_json::Map::new();
    let (a, b) = (
        chained.as_object().unwrap_or(&empty),
        now.as_object().unwrap_or(&empty),
    );
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn verify(input: &VerifyInput) -> Result<Report> {
    let conn = input.conn;
    let mut issues = Issues {
        list: Vec::new(),
        total: 0,
    };
    match (input.trusted_key, input.signing_key) {
        (None, _) => issues.push(
            Level::Critical,
            IssueKind::Key,
            None,
            None,
            None,
            "there is no public key to check checkpoint signatures against".into(),
        ),
        (Some(t), Some(s)) if t != s => issues.push(
            Level::Critical,
            IssueKind::Key,
            None,
            None,
            None,
            format!(
                "the signing key {} is not the published public key {}: the key file was replaced",
                s.id(),
                t.id()
            ),
        ),
        _ => {}
    }

    let mut streams = Vec::new();
    for stream in STREAMS {
        let records = walk_stream(conn, stream, &mut issues)?;
        let checkpoints = checkpoint::all_for(conn, stream)?;
        check_checkpoints(
            conn,
            stream,
            records,
            &checkpoints,
            input.trusted_key,
            &mut issues,
        )?;
        streams.push(StreamReport {
            stream,
            records,
            head: hex::encode(chain::head(conn, stream)?.1),
            checkpoints: checkpoints.len() as u64,
            last_checkpoint: checkpoints
                .last()
                .map(|c| (c.signed.checkpoint.time, c.signed.checkpoint.seq)),
            first_break: None,
        });
    }

    let local = checkpoint::list(conn, None, usize::MAX >> 1)?;
    for w in input.witnesses {
        check_witness(conn, w, &local, input, &mut issues)?;
    }

    let mut partitions_checked = Vec::new();
    if let Some((src, dir)) = input.partitions {
        for i in partitions::verify(
            conn,
            src,
            dir,
            input.now,
            input.retention_days,
            &input.deep,
            &mut partitions_checked,
        )? {
            issues.push(i.level, i.kind, i.stream, i.seq, i.reference, i.message);
        }
    }

    for s in &mut streams {
        s.first_break = issues
            .list
            .iter()
            .filter(|i| i.level == Level::Critical && i.stream == Some(s.stream))
            .filter_map(|i| i.seq)
            .min();
    }
    let first_break = STREAMS
        .iter()
        .find_map(|st| {
            let crit = || {
                issues
                    .list
                    .iter()
                    .filter(|i| i.level == Level::Critical && i.stream == Some(*st))
            };
            crit()
                .filter(|i| i.seq.is_some())
                .min_by_key(|i| i.seq)
                .or_else(|| crit().next())
                .cloned()
        })
        .or_else(|| {
            issues
                .list
                .iter()
                .find(|i| i.level == Level::Critical)
                .cloned()
        });
    Ok(Report {
        time: input.now.unix_timestamp(),
        ok: first_break.is_none(),
        key_id: input.trusted_key.map(PublicKey::id),
        streams,
        witnesses: input
            .witnesses
            .iter()
            .map(|w| WitnessReport {
                kind: w.kind,
                target: w.target.clone(),
                reachable: w.reachable,
                error: w.error.clone(),
                checkpoints: w.checkpoints.len(),
                unreadable: w.unreadable,
            })
            .collect(),
        partitions_checked,
        issues_total: issues.total,
        issues: issues.list,
        first_break,
    })
}

/// Recomputes the chain and compares each chained row with the table. Returns
/// how many records the stream holds.
fn walk_stream(conn: &Connection, stream: Stream, issues: &mut Issues) -> Result<u64> {
    let spec =
        sources::spec(stream).filter(|s| sources::table_exists(conn, s.table).unwrap_or(false));
    let cursor = chain::cursor(conn, stream)?;
    let (mut prev, mut expected, mut records, mut present) = (GENESIS, 1u64, 0u64, 0u64);
    let mut snapshots: BTreeMap<String, (u64, Value)> = BTreeMap::new();
    chain::walk(conn, stream, &mut |r| {
        records += 1;
        if r.seq != expected {
            issues.critical(
                IssueKind::Gap,
                stream,
                Some(expected),
                None,
                format!(
                    "{stream} records {expected} to {} are missing from the chain",
                    r.seq - 1
                ),
            );
        }
        expected = r.seq + 1;
        if chain::record_hash(stream, r.seq, &prev, &r.body) != r.hash {
            issues.critical(IssueKind::Hash, stream, Some(r.seq), Some(r.reference.clone()), format!(
                "{stream} record {} does not match its hash: the chained copy was changed, or records were reordered",
                r.seq
            ));
        }
        prev = r.hash;
        let env = match r.envelope() {
            Ok(e) if e.reference == r.reference => e,
            _ => {
                issues.critical(
                    IssueKind::Hash,
                    stream,
                    Some(r.seq),
                    Some(r.reference.clone()),
                    format!(
                        "{stream} record {} is unreadable or names another key than its row",
                        r.seq
                    ),
                );
                return Ok(true);
            }
        };
        let Some(spec) = spec else { return Ok(true) };
        match env.kind.as_str() {
            "gap" => issues.critical(IssueKind::Gap, stream, Some(r.seq), Some(r.reference.clone()), format!(
                "{} ids {} were deleted before they could be chained (noted at {stream} seq {})",
                spec.table, r.reference, r.seq
            )),
            "record" if spec.snapshot => {
                snapshots.insert(r.reference.clone(), (r.seq, env.data));
            }
            "record" => match sources::source_row(conn, spec, &r.reference)? {
                None => issues.critical(IssueKind::Deleted, stream, Some(r.seq), Some(r.reference.clone()), format!(
                    "{} row {} (chained at {stream} seq {}) is gone", spec.table, r.reference, r.seq
                )),
                Some(now) => {
                    present += 1;
                    if now != env.data {
                        issues.critical(IssueKind::Altered, stream, Some(r.seq), Some(r.reference.clone()), format!(
                            "{} row {} (chained at {stream} seq {}) was altered: {} differ from the chained copy",
                            spec.table, r.reference, r.seq, changed_fields(&env.data, &now)
                        ));
                    }
                }
            },
            _ => {}
        }
        Ok(true)
    })?;
    let Some(spec) = spec else { return Ok(records) };
    for (reference, (seq, data)) in snapshots {
        match sources::source_row(conn, spec, &reference)? {
            None => issues.critical(IssueKind::Deleted, stream, Some(seq), Some(reference.clone()), format!(
                "{} row {reference} (last chained at {stream} seq {seq}) is gone", spec.table
            )),
            Some(now) if now != data && !sources::pending_snapshot(&now, cursor) => {
                issues.critical(IssueKind::Altered, stream, Some(seq), Some(reference.clone()), format!(
                    "{} row {reference} was altered outside the application: {} differ from its last chained state ({stream} seq {seq})",
                    spec.table, changed_fields(&data, &now)
                ))
            }
            Some(_) => {}
        }
    }
    if let Some(n) = sources::count_upto(conn, spec, cursor)?
        && n > present
    {
        issues.critical(IssueKind::Inserted, stream, None, None, format!(
            "{} row(s) of {} at or before the sweep position were never chained: they were inserted behind the sweeper",
            n - present, spec.table
        ));
    }
    Ok(records)
}

fn check_checkpoints(
    conn: &Connection,
    stream: Stream,
    records: u64,
    checkpoints: &[StoredCheckpoint],
    trusted: Option<&PublicKey>,
    issues: &mut Issues,
) -> Result<()> {
    let mut highest: Option<(u64, i64)> = None;
    for c in checkpoints {
        let cp = &c.signed.checkpoint;
        if let Some(key) = trusted
            && let Err(why) = c.signed.check(key)
        {
            issues.critical(
                IssueKind::Signature,
                stream,
                Some(cp.seq),
                None,
                format!(
                    "the checkpoint of {} ({stream} seq {}) {why}",
                    when(cp.time),
                    cp.seq
                ),
            );
        }
        compare_with_chain(conn, cp, records, "the checkpoint", issues)?;
        if let Some((seq, t)) = highest
            && cp.seq < seq
        {
            issues.critical(IssueKind::Truncated, stream, Some(cp.seq), None, format!(
                "the checkpoint of {} has {stream} seq {}, below seq {seq} signed at {}: the chain was cut back and regrown",
                when(cp.time), cp.seq, when(t)
            ));
        }
        if highest.is_none_or(|(s, _)| cp.seq >= s) {
            highest = Some((cp.seq, cp.time));
        }
    }
    Ok(())
}

/// Whether the chain still holds, at the checkpoint's position, the head it signed.
fn compare_with_chain(
    conn: &Connection,
    cp: &checkpoint::Checkpoint,
    records: u64,
    what: &str,
    issues: &mut Issues,
) -> Result<()> {
    let stream = cp.stream;
    match chain::hash_at(conn, stream, cp.seq)? {
        None => issues.critical(IssueKind::Truncated, stream, Some(records + 1), None, format!(
            "{what} of {} covers {stream} seq {}, but the chain ends at seq {records}: records were removed from its end",
            when(cp.time), cp.seq
        )),
        Some(h) if hex::encode(h) != cp.head => issues.critical(IssueKind::Rewritten, stream, Some(cp.seq), None, format!(
            "{stream} record {} is not the one {what} of {} signed: the chain was rewritten",
            cp.seq, when(cp.time)
        )),
        Some(_) => {}
    }
    Ok(())
}

fn check_witness(
    conn: &Connection,
    w: &WitnessCopy,
    local: &[StoredCheckpoint],
    input: &VerifyInput,
    issues: &mut Issues,
) -> Result<()> {
    let name = format!("the {} witness ({})", w.kind.as_str(), w.target);
    if !w.reachable {
        issues.push(
            Level::Warning,
            IssueKind::WitnessUnreachable,
            None,
            None,
            None,
            format!(
                "{name} could not be read: {}",
                w.error.as_deref().unwrap_or("unknown error")
            ),
        );
        return Ok(());
    }
    let key = |c: &checkpoint::Checkpoint| (c.stream, c.seq, c.time, c.head.clone());
    let local_set: HashSet<_> = local.iter().map(|c| key(&c.signed.checkpoint)).collect();
    let mut seen = HashSet::new();
    for wc in &w.checkpoints {
        let cp = &wc.checkpoint;
        if !seen.insert(key(cp)) {
            continue;
        }
        if let Some(k) = input.trusted_key
            && let Err(why) = wc.check(k)
        {
            issues.critical(
                IssueKind::Signature,
                cp.stream,
                Some(cp.seq),
                None,
                format!(
                    "{name} holds a checkpoint of {} ({} seq {}) that {why}",
                    when(cp.time),
                    cp.stream,
                    cp.seq
                ),
            );
        }
        let records = chain::head(conn, cp.stream)?.0;
        compare_with_chain(conn, cp, records, &format!("the copy in {name}"), issues)?;
        if !local_set.contains(&key(cp)) {
            issues.critical(IssueKind::CheckpointMissing, cp.stream, Some(cp.seq), None, format!(
                "the checkpoint of {} ({} seq {}) is in {name} but not in the local checkpoint table",
                when(cp.time), cp.stream, cp.seq
            ));
        }
    }
    let since = w.since.unwrap_or(i64::MIN);
    let settled = input.now.unix_timestamp() - w.settle_secs;
    let mut waiting = 0;
    for c in local {
        let cp = &c.signed.checkpoint;
        if cp.time < since || cp.time > settled {
            continue;
        }
        match c.delivered(w.kind) {
            Some(true) if !seen.contains(&key(cp)) => issues.critical(
                IssueKind::WitnessMissing,
                cp.stream,
                Some(cp.seq),
                None,
                format!(
                    "the checkpoint of {} ({} seq {}) was delivered to {name} but is not there",
                    when(cp.time),
                    cp.stream,
                    cp.seq
                ),
            ),
            Some(false) if !seen.contains(&key(cp)) => waiting += 1,
            _ => {}
        }
    }
    if waiting > 0 {
        issues.push(
            Level::Warning,
            IssueKind::WitnessPending,
            None,
            None,
            None,
            format!("{waiting} checkpoint(s) have not reached {name} yet"),
        );
    }
    Ok(())
}
