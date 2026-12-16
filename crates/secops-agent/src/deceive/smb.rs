//! The SMB decoy: enough of the shape that scanners and clients see a file
//! server. It reads the NEGOTIATE request (SMB1 or SMB2), records the
//! dialects offered, answers with an SMB2 NEGOTIATE response, and reads one
//! more message (a client goes on to SESSION_SETUP) before closing.

use std::io;

use ring::rand::{SecureRandom, SystemRandom};

use super::serve::{Conn, Ctx, Interaction};

/// SMB2 dialect revision codes and their names.
fn dialect_name(d: u16) -> String {
    match d {
        0x0202 => "2.0.2".into(),
        0x0210 => "2.1".into(),
        0x0300 => "3.0".into(),
        0x0302 => "3.0.2".into(),
        0x0311 => "3.1.1".into(),
        0x02ff => "2.???".into(),
        x => format!("0x{x:04x}"),
    }
}

/// One NetBIOS session message's payload.
async fn read_message(conn: &mut Conn) -> io::Result<Vec<u8>> {
    let mut h = [0u8; 4];
    conn.read_exact(&mut h).await?;
    if h[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a session message",
        ));
    }
    let len = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
    if len > 8192 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut b = vec![0u8; len];
    conn.read_exact(&mut b).await?;
    Ok(b)
}

/// What a NEGOTIATE request offers: the protocol and its dialects.
#[derive(Debug, PartialEq)]
pub struct Negotiate {
    pub smb2: bool,
    pub dialects: Vec<String>,
    pub message_id: u64,
    /// SMB1 clients that also speak SMB2 list "SMB 2.???".
    pub wants_smb2: bool,
}

pub fn parse_negotiate(b: &[u8]) -> Option<Negotiate> {
    if b.starts_with(b"\xfeSMB") && b.len() >= 64 + 36 {
        if u16::from_le_bytes([b[12], b[13]]) != 0 {
            return None; // not NEGOTIATE
        }
        let message_id = u64::from_le_bytes(b[24..32].try_into().ok()?);
        let body = &b[64..];
        let count = u16::from_le_bytes([body[2], body[3]]) as usize;
        let dialects = (0..count.min(16))
            .filter_map(|i| body.get(36 + i * 2..38 + i * 2))
            .map(|d| dialect_name(u16::from_le_bytes([d[0], d[1]])))
            .collect();
        return Some(Negotiate {
            smb2: true,
            dialects,
            message_id,
            wants_smb2: true,
        });
    }
    if b.starts_with(b"\xffSMB") && b.len() >= 35 && b[4] == 0x72 {
        // Words count, then the byte count and the 0x02-prefixed strings.
        let wc = b[32] as usize;
        let start = 33 + wc * 2 + 2;
        let mut dialects = Vec::new();
        for s in b.get(start..)?.split(|&c| c == 0) {
            if let Some(name) = s.strip_prefix(&[2]) {
                dialects.push(String::from_utf8_lossy(name).into_owned());
            }
            if dialects.len() >= 16 {
                break;
            }
        }
        let wants_smb2 = dialects.iter().any(|d| d.starts_with("SMB 2"));
        return Some(Negotiate {
            smb2: false,
            dialects,
            message_id: 0,
            wants_smb2,
        });
    }
    None
}

/// An SMB2 NEGOTIATE response choosing `dialect`, wrapped for the session.
pub fn negotiate_response(message_id: u64, dialect: u16, guid: &[u8; 16], now: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(64 + 65);
    h.extend_from_slice(b"\xfeSMB");
    h.extend_from_slice(&64u16.to_le_bytes()); // structure size
    h.extend_from_slice(&0u16.to_le_bytes()); // credit charge
    h.extend_from_slice(&0u32.to_le_bytes()); // status
    h.extend_from_slice(&0u16.to_le_bytes()); // NEGOTIATE
    h.extend_from_slice(&1u16.to_le_bytes()); // credits granted
    h.extend_from_slice(&1u32.to_le_bytes()); // flags: server to redirector
    h.extend_from_slice(&0u32.to_le_bytes()); // next command
    h.extend_from_slice(&message_id.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // reserved
    h.extend_from_slice(&0u32.to_le_bytes()); // tree id
    h.extend_from_slice(&0u64.to_le_bytes()); // session id
    h.extend_from_slice(&[0u8; 16]); // signature
    h.extend_from_slice(&65u16.to_le_bytes());
    h.extend_from_slice(&1u16.to_le_bytes()); // signing enabled
    h.extend_from_slice(&dialect.to_le_bytes());
    h.extend_from_slice(&0u16.to_le_bytes()); // negotiate contexts
    h.extend_from_slice(guid);
    h.extend_from_slice(&0x7u32.to_le_bytes()); // DFS, leasing, large MTU
    for _ in 0..3 {
        h.extend_from_slice(&(8u32 * 1024 * 1024).to_le_bytes());
    }
    h.extend_from_slice(&now.to_le_bytes()); // system time, FILETIME
    h.extend_from_slice(&0u64.to_le_bytes()); // start time
    h.extend_from_slice(&128u16.to_le_bytes()); // security buffer offset
    h.extend_from_slice(&0u16.to_le_bytes()); // security buffer length
    h.extend_from_slice(&0u32.to_le_bytes()); // negotiate context offset
    h.push(0);
    let mut out = (h.len() as u32).to_be_bytes().to_vec();
    out[0] = 0;
    out.extend_from_slice(&h);
    out
}

fn filetime_now() -> u64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (unix + 11_644_473_600) * 10_000_000
}

pub async fn serve(conn: &mut Conn, _ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    let msg = match read_message(conn).await {
        Ok(m) => m,
        Err(e) => {
            it.unparsed = true;
            return Err(e);
        }
    };
    let Some(n) = parse_negotiate(&msg) else {
        it.unparsed = true;
        it.set("smb.error", "not an SMB negotiate");
        return Ok(());
    };
    it.set("smb.version", if n.smb2 { "2" } else { "1" });
    it.set("smb.dialects", n.dialects.join(","));
    it.what = Some(format!(
        "negotiated SMB{} ({})",
        if n.smb2 { "2" } else { "1" },
        n.dialects.join(", ")
    ));
    if !n.wants_smb2 {
        // An SMB1-only client: modern servers hang up on it.
        return Ok(());
    }
    let mut guid = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut guid);
    let dialect = if n.smb2 { 0x0210 } else { 0x02ff };
    conn.write(&negotiate_response(
        n.message_id,
        dialect,
        &guid,
        filetime_now(),
    ))
    .await?;
    if let Ok(next) = read_message(conn).await
        && next.starts_with(b"\xfeSMB")
        && next.len() >= 64
    {
        let cmd = u16::from_le_bytes([next[12], next[13]]);
        it.set("smb.next_command", cmd.to_string());
        if cmd == 1 {
            it.action = Some("login_attempt");
            it.attempts += 1;
            it.what = Some("started an SMB session setup".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::Protocol;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An SMB2 NEGOTIATE request offering 2.0.2, 2.1, 3.0 and 3.1.1.
    fn smb2_negotiate() -> Vec<u8> {
        let mut h = b"\xfeSMB".to_vec();
        h.extend_from_slice(&64u16.to_le_bytes());
        h.extend_from_slice(&[0u8; 6]);
        h.extend_from_slice(&0u16.to_le_bytes()); // NEGOTIATE
        h.extend_from_slice(&[0u8; 10]);
        h.extend_from_slice(&7u64.to_le_bytes()); // message id
        h.extend_from_slice(&[0u8; 32]);
        let dialects = [0x0202u16, 0x0210, 0x0300, 0x0311];
        h.extend_from_slice(&36u16.to_le_bytes());
        h.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
        h.extend_from_slice(&[0u8; 32]);
        for d in dialects {
            h.extend_from_slice(&d.to_le_bytes());
        }
        let mut out = (h.len() as u32).to_be_bytes().to_vec();
        out[0] = 0;
        out.extend_from_slice(&h);
        out
    }

    #[test]
    fn smb1_dialect_lists_parse() {
        let mut b = b"\xffSMB\x72".to_vec();
        b.resize(32, 0);
        b.push(0); // word count
        let names = b"\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0";
        b.extend_from_slice(&(names.len() as u16).to_le_bytes());
        b.extend_from_slice(names);
        let n = parse_negotiate(&b).unwrap();
        assert!(!n.smb2 && n.wants_smb2);
        assert_eq!(n.dialects, vec!["NT LM 0.12", "SMB 2.002", "SMB 2.???"]);
    }

    #[tokio::test]
    async fn an_smb2_negotiate_gets_a_dialect_and_is_recorded() {
        let (addr, mut rx) = start(Protocol::Smb, None, limits()).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(&smb2_negotiate()).await.unwrap();
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.unwrap();
        let mut r = vec![0u8; u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r[..4], b"\xfeSMB");
        assert_eq!(
            u64::from_le_bytes(r[24..32].try_into().unwrap()),
            7,
            "same message id"
        );
        assert_eq!(
            u16::from_le_bytes([r[64], r[65]]),
            65,
            "negotiate response size"
        );
        assert_eq!(u16::from_le_bytes([r[68], r[69]]), 0x0210, "dialect 2.1");
        drop(s);
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.smb");
        assert_eq!(
            e.get("smb.dialects").as_deref(),
            Some("2.0.2,2.1,3.0,3.1.1")
        );
        assert!(e.message.contains("negotiated SMB2"));
    }
}
