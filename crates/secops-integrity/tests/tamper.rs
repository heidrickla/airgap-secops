//! Covering tracks leaves visible gaps: each way of tampering with stored
//! records is found with its position, and a retention drop is accepted.

use proptest::prelude::*;
use rusqlite::Connection;
use secops_integrity::checkpoint::{self, WitnessKind};
use secops_integrity::keys::{self, PublicKey, SigningKey};
use secops_integrity::partitions::{self, Diff, Manifest, PartitionSource};
use secops_integrity::{
    Deep, IssueKind, Level, Report, Stream, VerifyInput, chain, sources, witness,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use time::macros::{date, datetime};
use time::{Date, Duration, OffsetDateTime};

/// The event store, as plain JSON strings per day.
#[derive(Default)]
struct FakeStore(Mutex<BTreeMap<Date, Vec<String>>>);

impl PartitionSource for FakeStore {
    fn days(&self) -> secops_integrity::Result<Vec<Date>> {
        Ok(self.0.lock().unwrap().keys().copied().collect())
    }
    fn event_count(&self, day: Date) -> secops_integrity::Result<Option<u64>> {
        Ok(self.0.lock().unwrap().get(&day).map(|v| v.len() as u64))
    }
    fn documents(&self, day: Date, visit: &mut dyn FnMut(&str)) -> secops_integrity::Result<bool> {
        let g = self.0.lock().unwrap();
        let Some(docs) = g.get(&day) else {
            return Ok(false);
        };
        docs.iter().for_each(|d| visit(d));
        Ok(true)
    }
}

const D1: Date = date!(2026 - 12 - 01);
const D2: Date = date!(2026 - 12 - 09);
const NOW: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);

#[test]
fn manifest_uses_the_read_even_when_the_count_changed() {
    struct DelayedCount(u64);
    impl PartitionSource for DelayedCount {
        fn days(&self) -> secops_integrity::Result<Vec<Date>> {
            Ok(vec![D1])
        }
        fn event_count(&self, _: Date) -> secops_integrity::Result<Option<u64>> {
            Ok(Some(self.0))
        }
        fn documents(
            &self,
            _: Date,
            visit: &mut dyn FnMut(&str),
        ) -> secops_integrity::Result<bool> {
            visit(&event(1));
            visit(&event(2));
            Ok(true)
        }
    }
    let build = |n| Manifest::build(&DelayedCount(n), D1);
    let exact = build(2).unwrap().unwrap();
    for stale in [0, 1, 3] {
        let read = build(stale).unwrap().unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read.digest(), exact.digest());
    }
    assert!(build(u64::MAX).is_err());
}

struct Fx {
    _dir: tempfile::TempDir,
    conn: Connection,
    key_file: PathBuf,
    pub_file: PathBuf,
    manifests: PathBuf,
    witness: PathBuf,
    store: FakeStore,
}

fn event(n: u32) -> String {
    format!(r#"{{"id":"0190a000-0000-7000-8000-{n:012}","message":"event {n}"}}"#)
}

fn manifest(rows: &[(u8, u8)]) -> Manifest {
    let store = FakeStore::default();
    let docs = rows
        .iter()
        .map(|&(key, value)| {
            let id = uuid::Uuid::from_u128(key.into());
            format!(r#"{{"id":"{id}","value":{value}}}"#)
        })
        .collect();
    store.0.lock().unwrap().insert(D1, docs);
    Manifest::build(&store, D1).unwrap().unwrap()
}

// Independent multiset comparison on the original values. Small key and value
// ranges exercise both repeated ids and repeated copies of the same document.
fn expected_diff(old: &[(u8, u8)], new: &[(u8, u8)]) -> Diff {
    let group = |rows: &[(u8, u8)]| {
        let mut map = BTreeMap::<u8, Vec<u8>>::new();
        for &(key, value) in rows {
            map.entry(key).or_default().push(value);
        }
        for values in map.values_mut() {
            values.sort_unstable();
        }
        map
    };
    let mut diff = Diff::default();
    let mut current = group(new);
    for (key, values) in group(old) {
        let id = uuid::Uuid::from_u128(key.into()).to_string();
        match current.remove(&key) {
            None => diff.removed.push(id),
            Some(found) if found != values => diff.changed.push(id),
            Some(_) => {}
        }
    }
    diff.added = current.len();
    diff
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(20261216),
        ..ProptestConfig::default()
    })]

    #[test]
    fn manifest_diff_counts_distinct_ids_and_compares_all_copies(
        old in prop::collection::vec((0u8..12, 0u8..4), 0..36),
        new in prop::collection::vec((0u8..12, 0u8..4), 0..36),
    ) {
        let sealed = manifest(&old);
        prop_assert_eq!(sealed.diff(&manifest(&new)), expected_diff(&old, &new));
        let mut reinserted = old;
        reinserted.reverse();
        prop_assert_eq!(sealed.diff(&manifest(&reinserted)), Diff::default());
    }
}

#[test]
fn manifest_keeps_the_original_byte_format_and_rejects_malformed_files() {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let path = partitions::manifest_path(dir.path(), D1);
    let mut expected = Vec::new();
    for n in [1u128, 1, 2] {
        let id = uuid::Uuid::from_u128(n);
        let raw = format!(r#"{{"id":"{id}","value":3}}"#);
        expected.extend_from_slice(id.as_bytes());
        expected.extend_from_slice(&Sha256::digest(raw)[..16]);
    }
    let m = manifest(&[(2, 3), (1, 3), (1, 3)]);
    m.save(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert_eq!(m.digest(), hex::encode(Sha256::digest(&expected)));
    assert_eq!(Manifest::load(&path).unwrap(), m);

    manifest(&[]).save(&path).unwrap();
    assert!(Manifest::load(&path).unwrap().is_empty());
    std::fs::write(&path, &expected[..expected.len() - 1]).unwrap();
    assert!(matches!(
        Manifest::load(&path),
        Err(secops_integrity::IntegrityError::Invalid(_))
    ));
    expected.rotate_right(32);
    std::fs::write(&path, expected).unwrap();
    assert!(matches!(
        Manifest::load(&path),
        Err(secops_integrity::IntegrityError::Invalid(_))
    ));
}

impl Fx {
    /// Five audit rows, an alert, two timeline entries, an incident and two
    /// sealed days, all chained, checkpointed and witnessed by a file.
    fn new() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("soc.db")).unwrap();
        secops_integrity::init(&conn).unwrap();
        conn.execute_batch(
            "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL,
               username TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL);
             CREATE TABLE case_alerts (id TEXT PRIMARY KEY, time INTEGER NOT NULL, rule_id TEXT NOT NULL,
               severity TEXT NOT NULL, status TEXT NOT NULL, incident_id TEXT NOT NULL, json TEXT NOT NULL);
             CREATE TABLE case_timeline (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
               incident_id TEXT NOT NULL, time INTEGER NOT NULL, author TEXT NOT NULL, kind TEXT NOT NULL,
               text TEXT NOT NULL, data TEXT NOT NULL);
             CREATE TABLE case_incidents (id TEXT PRIMARY KEY, number INTEGER NOT NULL UNIQUE, title TEXT NOT NULL,
               status TEXT NOT NULL, severity TEXT NOT NULL, assignee TEXT, opened INTEGER NOT NULL,
               updated INTEGER NOT NULL, due INTEGER NOT NULL, closed INTEGER, acknowledged INTEGER,
               tags TEXT NOT NULL DEFAULT '[]', techniques TEXT NOT NULL DEFAULT '[]', restricted INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        for (i, action) in [
            "session.login",
            "rule.update",
            "user.create",
            "incident.close",
            "session.logout",
        ]
        .iter()
        .enumerate()
        {
            conn.execute(
                "INSERT INTO audit (time, username, action, target, detail) VALUES (?1, 'ana', ?2, 'x', 'detail')",
                rusqlite::params![1_700_000_000 + i as i64, action],
            )
            .unwrap();
        }
        let t = NOW.unix_timestamp_nanos() as i64 - 3_600_000_000_000;
        conn.execute(
            "INSERT INTO case_incidents (id, number, title, status, severity, opened, updated, due) VALUES ('inc-1', 1, 'SSH brute force', 'active', 'high', ?1, ?1, ?1)",
            [t],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO case_alerts VALUES ('al-1', ?1, 'ssh-brute-force', 'high', 'open', 'inc-1', '{\"summary\":\"ten failures\"}')",
            [t],
        )
        .unwrap();
        for (id, text) in [("e1", "Alert added"), ("e2", "Assigned to ana")] {
            conn.execute(
                "INSERT INTO case_timeline (id, incident_id, time, author, kind, text, data) VALUES (?1, 'inc-1', ?2, 'system', 'note', ?3, 'null')",
                rusqlite::params![id, t, text],
            )
            .unwrap();
        }
        let store = FakeStore::default();
        store
            .0
            .lock()
            .unwrap()
            .insert(D1, (1..=4).map(event).collect());
        store
            .0
            .lock()
            .unwrap()
            .insert(D2, (10..=12).map(event).collect());
        let fx = Fx {
            key_file: dir.path().join("integrity.key"),
            pub_file: dir.path().join("integrity.pub"),
            manifests: dir.path().join("manifests"),
            witness: dir.path().join("witness.log"),
            _dir: dir,
            conn,
            store,
        };
        keys::generate_files(&fx.key_file, &fx.pub_file).unwrap();
        fx.sweep(NOW);
        fx.sweep(NOW); // the second day: one seal per sweep
        fx.checkpoint(NOW);
        fx
    }

    fn sweep(&self, now: OffsetDateTime) -> partitions::Sweep {
        sources::sweep(&self.conn, now.unix_timestamp()).unwrap();
        partitions::sweep(
            &self.conn,
            &self.store,
            &self.manifests,
            now,
            30,
            Duration::hours(1),
        )
        .unwrap()
    }

    /// Signs every head and writes the checkpoints to the file witness.
    fn checkpoint(&self, now: OffsetDateTime) {
        let key = SigningKey::load(&self.key_file).unwrap();
        let made: Vec<_> = secops_integrity::STREAMS
            .iter()
            .map(|s| {
                checkpoint::make(
                    &self.conn,
                    &key,
                    *s,
                    now.unix_timestamp(),
                    &[WitnessKind::File],
                )
                .unwrap()
            })
            .collect();
        witness::file_append(
            &self.witness,
            &made.iter().map(|c| c.signed.clone()).collect::<Vec<_>>(),
        )
        .unwrap();
        checkpoint::mark_delivered(
            &self.conn,
            WitnessKind::File,
            &made.iter().map(|c| c.id).collect::<Vec<_>>(),
        )
        .unwrap();
    }

    fn verify_at(&self, now: OffsetDateTime) -> Report {
        let trusted = PublicKey::load(&self.pub_file).unwrap();
        let signing = SigningKey::load(&self.key_file).unwrap().public().clone();
        let witnesses = [witness::file_read(&self.witness)];
        secops_integrity::verify(&VerifyInput {
            conn: &self.conn,
            partitions: Some((&self.store, &self.manifests)),
            trusted_key: Some(&trusted),
            signing_key: Some(&signing),
            witnesses: &witnesses,
            now,
            retention_days: 30,
            deep: Deep::All,
        })
        .unwrap()
    }

    fn verify(&self) -> Report {
        self.verify_at(NOW + Duration::minutes(5))
    }

    fn sql(&self, sql: &str) {
        self.conn.execute_batch(sql).unwrap();
    }
}

fn critical(r: &Report) -> Vec<(IssueKind, Option<Stream>, Option<u64>, String)> {
    r.critical()
        .map(|i| (i.kind, i.stream, i.seq, i.message.clone()))
        .collect()
}

fn first_break(r: &Report) -> (IssueKind, Option<Stream>, Option<u64>, String) {
    let b = r.first_break.as_ref().expect("a break is reported");
    (b.kind, b.stream, b.seq, b.message.clone())
}

#[test]
fn an_untouched_store_verifies_clean() {
    let fx = Fx::new();
    let r = fx.verify();
    assert!(r.ok, "{:#?}", r.issues);
    assert!(r.issues.is_empty(), "{:#?}", r.issues);
    let records: Vec<u64> = r.streams.iter().map(|s| s.records).collect();
    assert_eq!(
        records,
        vec![5, 1, 2, 1, 2],
        "audit, alerts, cases, incidents, partitions"
    );
    assert_eq!(r.partitions_checked, vec!["2026-12-01", "2026-12-09"]);
    assert_eq!(r.witnesses[0].checkpoints, 5);
}

#[test]
fn a_tampered_record_is_found_at_its_position() {
    let fx = Fx::new();
    fx.sql("UPDATE audit SET detail = 'nothing to see' WHERE id = 3");
    let r = fx.verify();
    assert!(!r.ok);
    let (kind, stream, seq, msg) = first_break(&r);
    assert_eq!(
        (kind, stream, seq),
        (IssueKind::Altered, Some(Stream::Audit), Some(3))
    );
    assert_eq!(
        msg,
        "audit row 3 (chained at audit seq 3) was altered: detail differ from the chained copy"
    );

    // Editing the chained copy to match breaks its hash instead.
    let fx = Fx::new();
    fx.sql("UPDATE integrity_chain SET body = CAST(REPLACE(CAST(body AS TEXT), 'rule.update', 'rule.view') AS BLOB) WHERE stream = 'audit' AND seq = 2;
            UPDATE audit SET action = 'rule.view' WHERE id = 2");
    let (kind, _, seq, msg) = first_break(&fx.verify());
    assert_eq!((kind, seq), (IssueKind::Hash, Some(2)));
    assert!(
        msg.starts_with("audit record 2 does not match its hash"),
        "{msg}"
    );

    // An incident edited behind the application's back.
    let fx = Fx::new();
    fx.sql("UPDATE case_incidents SET status = 'closed_benign' WHERE id = 'inc-1'");
    let (kind, stream, _, msg) = first_break(&fx.verify());
    assert_eq!(
        (kind, stream),
        (IssueKind::Altered, Some(Stream::Incidents))
    );
    assert!(
        msg.contains("case_incidents row inc-1 was altered outside the application: status differ"),
        "{msg}"
    );

    // A sealed event rewritten in its day partition.
    let fx = Fx::new();
    fx.store.0.lock().unwrap().get_mut(&D2).unwrap()[1] = event(11).replace("event 11", "edited");
    let (kind, stream, _, msg) = first_break(&fx.verify());
    assert_eq!(
        (kind, stream),
        (IssueKind::Altered, Some(Stream::Partitions))
    );
    assert_eq!(
        msg,
        "1 sealed event(s) of 2026-12-09 changed, first 0190a000-0000-7000-8000-000000000011"
    );
}

#[test]
fn a_deleted_record_is_found() {
    let fx = Fx::new();
    fx.sql("DELETE FROM case_alerts WHERE id = 'al-1'");
    let (kind, stream, seq, msg) = first_break(&fx.verify());
    assert_eq!(
        (kind, stream, seq),
        (IssueKind::Deleted, Some(Stream::Alerts), Some(1))
    );
    assert_eq!(
        msg,
        "case_alerts row al-1 (chained at alerts seq 1) is gone"
    );

    // Deleting the chained copy as well leaves a hole in the sequence.
    let fx = Fx::new();
    fx.sql("DELETE FROM audit WHERE id = 2; DELETE FROM integrity_chain WHERE stream = 'audit' AND seq = 2");
    let c = critical(&fx.verify());
    assert_eq!(c[0].0, IssueKind::Gap);
    assert_eq!(c[0].3, "audit records 2 to 2 are missing from the chain");
    assert!(
        c.iter().any(|i| i.0 == IssueKind::Hash && i.2 == Some(3)),
        "{c:#?}"
    );

    // A row deleted before the sweeper reached it shows as a gap in the ids.
    let fx = Fx::new();
    fx.sql("INSERT INTO audit (time, username, action, target, detail) VALUES (1, 'mallory', 'user.create', 'backdoor', '');
            INSERT INTO audit (time, username, action, target, detail) VALUES (2, 'mallory', 'session.logout', '', '');
            DELETE FROM audit WHERE id = 6");
    fx.sweep(NOW);
    let (kind, _, seq, msg) = first_break(&fx.verify());
    assert_eq!((kind, seq), (IssueKind::Gap, Some(6)));
    assert_eq!(
        msg,
        "audit ids 6..6 were deleted before they could be chained (noted at audit seq 6)"
    );

    // A sealed event removed from its day.
    let fx = Fx::new();
    fx.store.0.lock().unwrap().get_mut(&D1).unwrap().remove(0);
    let (kind, _, _, msg) = first_break(&fx.verify());
    assert_eq!(kind, IssueKind::Deleted);
    assert_eq!(
        msg,
        "1 sealed event(s) of 2026-12-01 are gone, first 0190a000-0000-7000-8000-000000000001"
    );
}

#[test]
fn reordered_records_break_the_chain() {
    let fx = Fx::new();
    fx.sql(
        "UPDATE integrity_chain SET seq = -1 WHERE stream = 'audit' AND seq = 2;
            UPDATE integrity_chain SET seq = 2 WHERE stream = 'audit' AND seq = 3;
            UPDATE integrity_chain SET seq = 3 WHERE stream = 'audit' AND seq = -1",
    );
    let (kind, stream, seq, msg) = first_break(&fx.verify());
    assert_eq!(
        (kind, stream, seq),
        (IssueKind::Hash, Some(Stream::Audit), Some(2))
    );
    assert_eq!(
        msg,
        "audit record 2 does not match its hash: the chained copy was changed, or records were reordered"
    );

    // Swapping the rows themselves shows both as altered.
    let fx = Fx::new();
    fx.sql("UPDATE audit SET action = CASE id WHEN 2 THEN 'user.create' WHEN 3 THEN 'rule.update' END WHERE id IN (2, 3)");
    let c = critical(&fx.verify());
    assert_eq!(
        c.iter().map(|i| (i.0, i.2)).collect::<Vec<_>>(),
        vec![(IssueKind::Altered, Some(2)), (IssueKind::Altered, Some(3))]
    );
}

#[test]
fn a_truncated_chain_is_caught_by_the_checkpoints_and_the_witness() {
    let fx = Fx::new();
    fx.sql("DELETE FROM audit WHERE id > 3; DELETE FROM integrity_chain WHERE stream = 'audit' AND seq > 3;
            UPDATE integrity_cursor SET cursor = 3 WHERE stream = 'audit'");
    let (kind, stream, seq, msg) = first_break(&fx.verify());
    assert_eq!(
        (kind, stream, seq),
        (IssueKind::Truncated, Some(Stream::Audit), Some(4))
    );
    assert_eq!(
        msg,
        "the checkpoint of 2026-12-10T12:00:00Z covers audit seq 5, but the chain ends at seq 3: records were removed from its end"
    );

    // Removing the local checkpoints too still leaves the witness copy.
    fx.sql("DELETE FROM integrity_checkpoints WHERE stream = 'audit'");
    let c = critical(&fx.verify());
    assert!(c.iter().any(|i| i.0 == IssueKind::Truncated && i.3.starts_with("the copy in the file witness")), "{c:#?}");
    assert!(
        c.iter().any(|i| i.0 == IssueKind::CheckpointMissing),
        "{c:#?}"
    );
}

#[test]
fn a_replaced_key_is_caught() {
    // Key file and public key both replaced, local checkpoints signed again:
    // the old signatures in the witness no longer verify.
    let fx = Fx::new();
    std::fs::remove_file(&fx.key_file).unwrap();
    let new = keys::generate_files(&fx.key_file, &fx.pub_file).unwrap();
    let old_id = checkpoint::latest(&fx.conn, Stream::Audit)
        .unwrap()
        .unwrap()
        .signed
        .checkpoint
        .key_id;
    let r = fx.verify();
    let (kind, _, _, msg) = first_break(&r);
    assert_eq!(kind, IssueKind::Signature);
    assert_eq!(
        msg,
        format!(
            "the checkpoint of 2026-12-10T12:00:00Z (audit seq 5) names key {old_id}, not the trusted key {}",
            new.public().id()
        )
    );
    fx.sql("DELETE FROM integrity_checkpoints");
    fx.checkpoint(NOW);
    let c = critical(&fx.verify());
    assert!(c.iter().all(|i| i.0 == IssueKind::Signature), "{c:#?}");
    assert!(c[0].3.starts_with("the file witness"), "{c:#?}");

    // Only the key file replaced: it no longer matches the published key.
    let fx = Fx::new();
    std::fs::remove_file(&fx.key_file).unwrap();
    keys::generate_files(&fx.key_file, &fx.key_file.with_extension("other")).unwrap();
    let (kind, _, _, msg) = first_break(&fx.verify());
    assert_eq!(kind, IssueKind::Key);
    assert!(msg.ends_with("the key file was replaced"), "{msg}");
}

#[test]
fn a_retention_drop_is_accepted_and_any_other_drop_is_not() {
    let fx = Fx::new();
    let later = NOW + Duration::days(25); // 2026-12-01 is now past the 30-day window
    fx.store.0.lock().unwrap().remove(&D1);
    let s = fx.sweep(later);
    assert_eq!(s.dropped, vec![D1]);
    fx.checkpoint(later);
    let r = fx.verify_at(later);
    assert!(r.ok, "{:#?}", r.issues);
    assert!(r.issues.is_empty(), "{:#?}", r.issues);
    let drop = chain::latest_for_ref(&fx.conn, Stream::Partitions, "2026-12-01")
        .unwrap()
        .unwrap();
    let env = drop.envelope().unwrap();
    assert_eq!(env.kind, "drop");
    assert_eq!(env.data["events"], 4);
    assert_eq!(env.data["cutoff"], "2026-12-06");
    let seal = chain::hash_at(&fx.conn, Stream::Partitions, 1)
        .unwrap()
        .unwrap();
    assert_eq!(env.data["last_hash"], hex::encode(seal));
    assert!(!partitions::manifest_path(&fx.manifests, D1).exists());

    // A day inside the window that disappears is a deletion.
    fx.store.0.lock().unwrap().remove(&D2);
    fx.sweep(later);
    let (kind, stream, seq, msg) = first_break(&fx.verify_at(later));
    assert_eq!(
        (kind, stream, seq),
        (IssueKind::Deleted, Some(Stream::Partitions), Some(2))
    );
    assert_eq!(
        msg,
        "the event partition 2026-12-09 (sealed at partitions seq 2, 3 events) is gone, and retention did not drop it"
    );
}

#[test]
fn resealing_distinguishes_a_duplicate_from_a_reinserted_document() {
    let fx = Fx::new();
    fx.store
        .0
        .lock()
        .unwrap()
        .get_mut(&D2)
        .unwrap()
        .push(event(11));
    assert!(fx.sweep(NOW).resealed.is_empty());
    assert_eq!(first_break(&fx.verify()).0, IssueKind::Altered);

    // Remove the original of the two identical copies, then add two copies
    // of a new id. Only one distinct id has been added.
    {
        let mut days = fx.store.0.lock().unwrap();
        let docs = days.get_mut(&D2).unwrap();
        docs.remove(1);
        docs.extend([event(13), event(13)]);
    }
    assert_eq!(fx.sweep(NOW).resealed, vec![D2]);
    let latest = partitions::latest_by_day(&fx.conn).unwrap();
    assert_eq!(latest[&D2].events, 5);
    assert_eq!(latest[&D2].data["added"], 1);
    assert!(fx.verify().issues.is_empty());
}

#[test]
fn late_events_reseal_a_day_and_a_missing_witness_copy_is_found() {
    let fx = Fx::new();
    fx.store
        .0
        .lock()
        .unwrap()
        .get_mut(&D2)
        .unwrap()
        .push(event(13));
    let r = fx.verify();
    assert!(r.ok);
    assert_eq!(r.issues[0].kind, IssueKind::LateEvents);
    assert_eq!(r.issues[0].level, Level::Warning);
    assert_eq!(fx.sweep(NOW).resealed, vec![D2]);
    let r = fx.verify();
    assert!(r.issues.is_empty(), "{:#?}", r.issues);

    // A delivered checkpoint that the witness no longer holds.
    let lines = std::fs::read_to_string(&fx.witness).unwrap();
    let kept: Vec<&str> = lines
        .lines()
        .filter(|l| !l.contains("\"stream\":\"alerts\""))
        .collect();
    std::fs::write(&fx.witness, kept.join("\n")).unwrap();
    let (kind, stream, _, msg) = first_break(&fx.verify());
    assert_eq!(
        (kind, stream),
        (IssueKind::WitnessMissing, Some(Stream::Alerts))
    );
    let tail = format!(
        "was delivered to the file witness ({}) but is not there",
        fx.witness.display()
    );
    assert!(msg.ends_with(&tail), "{msg}");
}

#[test]
fn a_row_slipped_in_behind_the_sweeper_is_found() {
    let fx = Fx::new();
    fx.sql("INSERT INTO audit (id, time, username, action, target, detail) VALUES (0, 1, 'mallory', 'user.create', 'alibi', '')");
    let (kind, stream, _, msg) = first_break(&fx.verify());
    assert_eq!((kind, stream), (IssueKind::Inserted, Some(Stream::Audit)));
    assert_eq!(
        msg,
        "1 row(s) of audit at or before the sweep position were never chained: they were inserted behind the sweeper"
    );
}
