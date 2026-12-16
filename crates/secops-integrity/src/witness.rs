//! Witnesses: copies of every signed checkpoint kept where whoever controls
//! this server cannot quietly rewrite them. Graylog gets each checkpoint as a
//! GELF message (TCP, null-framed) and gives them back through its search API;
//! the optional file witness appends one canonical JSON line per checkpoint
//! (a separate disk or an NFS mount).

use crate::checkpoint::{SignedCheckpoint, WitnessKind};
use crate::{IntegrityError, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;

/// What one witness holds, as read back for verify.
#[derive(Debug, Clone, Serialize)]
pub struct WitnessCopy {
    pub kind: WitnessKind,
    pub target: String,
    pub reachable: bool,
    pub error: Option<String>,
    /// The oldest checkpoint time the read covers (Unix seconds); `None` for all of them.
    pub since: Option<i64>,
    #[serde(skip)]
    pub checkpoints: Vec<SignedCheckpoint>,
    /// Lines or messages that did not parse as checkpoints.
    pub unreadable: usize,
    /// Seconds a delivered checkpoint may take to show up (Graylog indexes
    /// asynchronously; a file append is there at once).
    pub settle_secs: i64,
}

impl WitnessCopy {
    pub fn unreachable(kind: WitnessKind, target: &str, error: String) -> WitnessCopy {
        WitnessCopy {
            kind,
            target: target.to_owned(),
            reachable: false,
            error: Some(error),
            since: None,
            checkpoints: Vec::new(),
            unreadable: 0,
            settle_secs: 0,
        }
    }
}

/// How long Graylog may take to make a delivered message searchable.
pub const GRAYLOG_SETTLE_SECS: i64 = 600;

/// Appends checkpoints to the file witness and syncs it.
pub fn file_append(path: &Path, checkpoints: &[SignedCheckpoint]) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let mut buf = String::new();
    for c in checkpoints {
        buf.push_str(&c.to_line());
        buf.push('\n');
    }
    f.write_all(buf.as_bytes())?;
    f.sync_data()?;
    Ok(())
}

pub fn file_read(path: &Path) -> WitnessCopy {
    let target = path.display().to_string();
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return WitnessCopy::unreachable(WitnessKind::File, &target, e.to_string()),
    };
    let mut copy = WitnessCopy {
        kind: WitnessKind::File,
        target,
        reachable: true,
        error: None,
        since: None,
        checkpoints: Vec::new(),
        unreadable: 0,
        settle_secs: 0,
    };
    for line in std::io::BufReader::new(f).lines() {
        match line {
            Ok(l) if l.trim().is_empty() => {}
            Ok(l) => match serde_json::from_str(&l) {
                Ok(c) => copy.checkpoints.push(c),
                Err(_) => copy.unreadable += 1,
            },
            Err(e) => {
                copy.error = Some(e.to_string());
                break;
            }
        }
    }
    copy
}

/// The GELF message for one checkpoint. Graylog stores the `_` fields without
/// the underscore: `airgap_integrity`, `integrity_stream`, `integrity_checkpoint`.
pub fn gelf_message(c: &SignedCheckpoint, host: &str) -> Value {
    let cp = &c.checkpoint;
    json!({
        "version": "1.1",
        "host": host,
        "short_message": format!("airgap-secops integrity checkpoint: {} seq {} head {}", cp.stream, cp.seq, cp.head),
        "timestamp": cp.time,
        "level": 6,
        "_airgap_integrity": "checkpoint",
        "_integrity_stream": cp.stream.as_str(),
        "_integrity_seq": cp.seq,
        "_integrity_checkpoint": c.to_line(),
    })
}

/// Sends checkpoints over one GELF TCP connection, each followed by a null byte.
pub async fn gelf_send(
    addr: &str,
    host: &str,
    checkpoints: &[SignedCheckpoint],
    timeout: Duration,
) -> Result<()> {
    let send = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        for c in checkpoints {
            let mut msg = serde_json::to_vec(&gelf_message(c, host))?;
            msg.push(0);
            s.write_all(&msg).await?;
        }
        s.flush().await?;
        s.shutdown().await?;
        Ok::<(), IntegrityError>(())
    };
    tokio::time::timeout(timeout, send)
        .await
        .map_err(|_| IntegrityError::Witness(format!("GELF to {addr} timed out")))?
        .map_err(|e| IntegrityError::Witness(format!("GELF to {addr}: {e}")))
}

/// Reads checkpoints back from Graylog's search API with the puller's token.
#[derive(Clone)]
pub struct GraylogReader {
    client: reqwest::Client,
    base_url: String,
    token: String,
}

impl GraylogReader {
    pub fn new(
        base_url: &str,
        token: String,
        ca_pem: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<GraylogReader> {
        let mut b = reqwest::Client::builder()
            .timeout(timeout)
            .default_headers({
                let mut h = reqwest::header::HeaderMap::new();
                h.insert(
                    "X-Requested-By",
                    reqwest::header::HeaderValue::from_static("airgap-secops"),
                );
                h.insert(
                    reqwest::header::ACCEPT,
                    reqwest::header::HeaderValue::from_static("application/json"),
                );
                h
            });
        if let Some(pem) = ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| IntegrityError::Witness(format!("graylog CA: {e}")))?
            {
                b = b.add_root_certificate(cert);
            }
        }
        Ok(GraylogReader {
            client: b
                .build()
                .map_err(|e| IntegrityError::Witness(format!("http client: {e}")))?,
            base_url: base_url.trim_end_matches('/').to_owned(),
            token,
        })
    }

    pub fn target(&self) -> &str {
        &self.base_url
    }

    /// Every checkpoint message between `from` and `to`, a page of 1000 at a time.
    pub async fn read(&self, from: OffsetDateTime, to: OffsetDateTime) -> WitnessCopy {
        match self.read_all(from, to).await {
            Ok((checkpoints, unreadable)) => WitnessCopy {
                kind: WitnessKind::Graylog,
                target: self.base_url.clone(),
                reachable: true,
                error: None,
                since: Some(from.unix_timestamp()),
                checkpoints,
                unreadable,
                settle_secs: GRAYLOG_SETTLE_SECS,
            },
            Err(e) => WitnessCopy::unreachable(WitnessKind::Graylog, &self.base_url, e.to_string()),
        }
    }

    async fn read_all(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<(Vec<SignedCheckpoint>, usize)> {
        const PAGE: usize = 1000;
        let fmt = |t: OffsetDateTime| {
            t.format(time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].000Z"
            ))
            .unwrap_or_default()
        };
        let url = format!("{}/api/search/universal/absolute", self.base_url);
        let (mut out, mut bad, mut offset) = (Vec::new(), 0, 0);
        loop {
            let resp = self
                .client
                .get(&url)
                .basic_auth(&self.token, Some("token"))
                .query(&[
                    ("query", "airgap_integrity:checkpoint".to_owned()),
                    ("from", fmt(from)),
                    ("to", fmt(to)),
                    ("limit", PAGE.to_string()),
                    ("offset", offset.to_string()),
                    ("fields", "integrity_checkpoint".to_owned()),
                    ("sort", "timestamp:asc".to_owned()),
                ])
                .send()
                .await
                .map_err(|e| IntegrityError::Witness(format!("graylog search: {e}")))?;
            if !resp.status().is_success() {
                return Err(IntegrityError::Witness(format!(
                    "graylog answered {}",
                    resp.status()
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| IntegrityError::Witness(format!("graylog body: {e}")))?;
            let list = body
                .get("messages")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    IntegrityError::Witness("graylog response has no messages".into())
                })?;
            for m in list {
                let line = m
                    .pointer("/message/integrity_checkpoint")
                    .and_then(Value::as_str);
                match line.and_then(|l| serde_json::from_str(l).ok()) {
                    Some(c) => out.push(c),
                    None => bad += 1,
                }
            }
            if list.len() < PAGE {
                return Ok((out, bad));
            }
            offset += PAGE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Stream;
    use crate::checkpoint::Checkpoint;

    fn cp(seq: u64) -> SignedCheckpoint {
        SignedCheckpoint {
            checkpoint: Checkpoint {
                stream: Stream::Audit,
                seq,
                head: "00".repeat(32),
                time: 1_700_000_000 + seq as i64,
                key_id: "k".into(),
            },
            signature: "c2ln".into(),
        }
    }

    #[test]
    fn the_file_witness_appends_lines_and_reads_them_back() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("w.log");
        file_append(&p, &[cp(1)]).unwrap();
        file_append(&p, &[cp(2), cp(3)]).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"junk\n")
            .unwrap();
        let w = file_read(&p);
        assert!(w.reachable);
        assert_eq!(w.checkpoints, vec![cp(1), cp(2), cp(3)]);
        assert_eq!(w.unreadable, 1);
        assert!(!file_read(&dir.path().join("missing")).reachable);
    }

    #[tokio::test]
    async fn gelf_messages_arrive_null_framed_with_the_checkpoint_line() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let got = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf)
                .await
                .unwrap();
            buf
        });
        gelf_send(&addr, "soc", &[cp(1), cp(2)], Duration::from_secs(5))
            .await
            .unwrap();
        let buf = got.await.unwrap();
        let msgs: Vec<Value> = buf
            .split(|b| *b == 0)
            .filter(|m| !m.is_empty())
            .map(|m| serde_json::from_slice(m).unwrap())
            .collect();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[1]["_airgap_integrity"], "checkpoint");
        let back: SignedCheckpoint =
            serde_json::from_str(msgs[1]["_integrity_checkpoint"].as_str().unwrap()).unwrap();
        assert_eq!(back, cp(2));
        assert!(
            gelf_send("127.0.0.1:1", "soc", &[cp(1)], Duration::from_secs(2))
                .await
                .is_err()
        );
    }
}
