# Tamper-evident storage

Someone who gets onto the airgap-secops server and edits or deletes what it recorded about them leaves a visible gap. The server copies the records that matter in an investigation into hash chains, signs the chain heads every 15 minutes, sends the signed checkpoints to witnesses on other machines, and every hour walks all of it and raises a critical alert on any break. The code is the `secops-integrity` crate; the server wires it in `crates/secops-server/src/integrity.rs`.

## What is chained

Five streams, each its own chain in the SQLite table `integrity_chain` (`stream`, `seq`, `ref`, `body`, `hash`):

| Stream | Source | `ref` | Chained columns |
|---|---|---|---|
| `audit` | `audit` | the id | `id`, `time`, `user`, `action`, `target`, `detail` |
| `alerts` | `case_alerts` | the alert id | `id`, `time`, `rule_id`, `severity`, `incident_id`, `json` (the alert as stored) |
| `cases` | `case_timeline` | the entry id | `seq`, `id`, `incident_id`, `time`, `author`, `kind`, `text`, `data` |
| `incidents` | `case_incidents` | the incident id | every column; a new record each time the application changes the incident |
| `partitions` | event day partitions | the day, `YYYY-MM-DD` | the day's manifest: `day`, `events`, `digest` |

A sweeper in the server copies new rows into the chains every `sweep_seconds` (5 by default): appended tables by their increasing key (`id`, `rowid`, `seq`), incidents whenever their `updated` time moves. `audit.id` and `case_timeline.seq` are AUTOINCREMENT, so a value the sweeper never saw is a row deleted before it was chained; the sweeper chains a `gap` record for it. Alert `status` is left out because closing an incident changes it.

## Record hash

Record `n` of stream `s` has the body `B(n)`, its canonical JSON envelope, and the hash

```
H(n) = SHA-256( "airgap-secops/chain/v1\n" || s || 0x00 || n as 8 bytes big-endian || H(n-1) || B(n) )
H(0) = 32 zero bytes
```

The envelope is `{"data","kind","ref","time","v":1}`: `kind` is `record`, `gap`, `seal`, `reseal` or `drop`, `ref` the source key, `time` when it was chained (Unix seconds), `data` the chained columns. Changing a body, a hash, the order or the sequence numbers breaks the hash at that position.

## Canonical encoding

Everything hashed or signed is canonical JSON, so any implementation reproduces the bytes:

- UTF-8, no whitespace outside strings;
- object keys sorted by their UTF-8 bytes, each once;
- strings escape only `"` as `\"`, `\` as `\\` and U+0000 to U+001F: `\b`, `\t`, `\n`, `\f`, `\r` by name, the rest as `\u00xx` in lowercase hex; every other character is written as itself (no `\u` escapes for non-ASCII);
- numbers are integers in shortest decimal form; floating point is refused (put such a value in a string);
- `true`, `false`, `null` as themselves; arrays keep their order.

The same rules give the signed checkpoint payload and the witness lines.

## Event days

Once a UTC day has ended and `seal_delay_minutes` (60) passed, the sweeper seals it: it reads every stored event of the day and writes a manifest file to `data_dir/integrity/manifests/YYYY-MM-DD.manifest` with one 32-byte entry per event, sorted: the event id (16 bytes, the UUID) and the first 16 bytes of the SHA-256 of the event's stored JSON. The `seal` record chains the event count and the SHA-256 of the file. Late events that only add to a sealed day are resealed (`reseal`, with the previous digest and the number added). When retention deletes a day, the sweeper chains a `drop` record (`day`, `events`, `digest`, `last_hash` = the hash of the day's last record, `retention_days`, `cutoff`) and the partitions stream is checkpointed at once, so a retention drop is signed and never reads as tampering.

Sealing and verification share one lock per server. They read committed documents one block at a time and compare the two sorted manifests in order, including duplicate IDs. The committed count sizes the initial buffer. If late events arrive before the read starts, the buffer grows in 256 KiB increments and the manifest includes them. Stopping the server during a scan discards the incomplete read. The previous manifest stays in place and the next sweep retries the day. An interrupted verification does not replace the last completed report.

## Signed checkpoints

Every `checkpoint_minutes` (15) the server signs each stream's head. The signature is ed25519 over the canonical JSON of `{"head","key","seq","stream","time","type":"airgap-secops/checkpoint/v1"}` (`head` in hex, `time` in Unix seconds, `key` the key id). Checkpoints are kept in `integrity_checkpoints` with their delivery to each witness.

The key is a PKCS#8 PEM file, mode 0600, owned by root: `install.sh` runs `airgap-secops integrity-key` once to make it and writes the public key beside the config (`/etc/airgap-secops/integrity.pub`, one line `ed25519 <base64 key> <key id>`, the id being the first 8 bytes of the key's SHA-256 in hex). The service reads the key as a systemd credential (`LoadCredential=` in the unit), so the service user never has the file. Copy the public key file off the server; `verify --public-key <copy>` checks every signature against that copy. On a development install without the file the server makes the pair in `data_dir`.

## Witnesses

- Graylog: each checkpoint goes as a GELF message to Graylog's GELF TCP input (`graylog_gelf`, by default the `[graylog]` host on port 12201, null-framed) with `_airgap_integrity=checkpoint`, `_integrity_stream`, `_integrity_seq` and `_integrity_checkpoint` (the signed checkpoint as one canonical JSON line). Verify reads them back through the search API with the puller's token (`airgap_integrity:checkpoint`, the last `witness_days`). On whenever `[graylog]` is configured; `graylog_witness = false` turns it off. Checkpoints that could not be sent are retried at every checkpoint.
- File: with `witness_file` set, each checkpoint is appended as one canonical JSON line and synced; put it on another disk or an NFS mount (and add its folder to `ReadWritePaths`).

## Verify

`airgap-secops --config <path> verify [--deep] [--json] [--public-key <file>]`, `POST /api/integrity/verify` and the hourly run all:

1. recompute every chain and report missing sequence numbers (`gap`) and records that do not match their hash (`hash`);
2. read every chained row again and compare: a changed row is `altered`, a missing one `deleted`, rows before the sweep position that were never chained `inserted`, and `gap` records are reported;
3. check every checkpoint signature against the published public key (`signature`), and the key file against it (`key`);
4. check every checkpoint against the chain: a checkpoint past the chain's end is `truncated`, a different hash at its position `rewritten`;
5. compare with each reachable witness: a witness checkpoint the chain no longer matches is `truncated` or `rewritten`, one missing from the local table is `checkpoint_missing`, a delivered checkpoint missing from the witness is `witness_missing`;
6. check every sealed day: gone inside the retention window is `deleted`, a changed manifest file `partition_changed`, a day whose event count moved (or every day with `--deep`, one day per hourly run in rotation) is read in full and removed or changed events reported.

Each problem carries its stream, sequence number and key; the report's `first_break` is the earliest critical problem. The CLI exits 1 when anything critical is found. Run it as the service user (`sudo -u airgap-secops airgap-secops verify`) so SQLite's WAL files keep their owner; the public key is enough, the private key is not needed. A failed scheduled or on-demand verify raises the critical alert `integrity-break` (ATT&CK T1070, T1565.001), once per distinct set of breaks a day.

## Limits

- A row is protected from the sweep that chains it, a few seconds after it is written. An event is protected from when its day is sealed, `seal_delay_minutes` after the day ends; the current day's events are covered once it is sealed.
- Incident states are chained when the application moves `updated`. An edit that leaves `updated` alone is found; one that also moves `updated` is chained like a real change and shows only as a state without its timeline entry.
- Someone with root can re-sign the local chain with a new key; the witnesses, signed with the old key, and the public key kept off the box are what catch it. A witness that is itself rewritten by the same person is out of scope.
- Verify checks every checkpoint against the one published key: a new key makes every older checkpoint fail verification.
