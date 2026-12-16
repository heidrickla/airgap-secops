//! The MySQL decoy: the server greeting (protocol 10, mysql_native_password),
//! the client's handshake response read for its user, database and client
//! attributes, then "Access denied". The scrambled password proves nothing
//! and is not kept; only whether one was sent.

use std::io;

use ring::rand::{SecureRandom, SystemRandom};

use super::serve::{Conn, Ctx, Interaction, printable};

const CLIENT_CONNECT_WITH_DB: u32 = 0x8;
const CLIENT_PROTOCOL_41: u32 = 0x200;
const CLIENT_SSL: u32 = 0x800;
const CLIENT_SECURE_CONNECTION: u32 = 0x8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x8_0000;
const CLIENT_CONNECT_ATTRS: u32 = 0x10_0000;
const CLIENT_PLUGIN_AUTH_LENENC: u32 = 0x20_0000;
/// What the decoy claims to support: no TLS, so the client answers in the clear.
const SERVER_CAPS: u32 = 0x1
    | 0x2
    | 0x4
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | 0x2000
    | CLIENT_SECURE_CONNECTION
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC;

async fn read_packet(conn: &mut Conn) -> io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 4];
    conn.read_exact(&mut h).await?;
    let len = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
    if len > 16 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet too large",
        ));
    }
    let mut b = vec![0u8; len];
    conn.read_exact(&mut b).await?;
    Ok((h[3], b))
}

fn packet(seq: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = len.to_le_bytes()[..3].to_vec();
    out.push(seq);
    out.extend_from_slice(body);
    out
}

/// The initial handshake packet's body.
pub fn greeting(version: &str, conn_id: u32, scramble: &[u8; 20]) -> Vec<u8> {
    let mut b = vec![10u8];
    b.extend_from_slice(version.as_bytes());
    b.push(0);
    b.extend_from_slice(&conn_id.to_le_bytes());
    b.extend_from_slice(&scramble[..8]);
    b.push(0);
    b.extend_from_slice(&(SERVER_CAPS as u16).to_le_bytes());
    b.push(0x21); // utf8_general_ci
    b.extend_from_slice(&2u16.to_le_bytes()); // autocommit
    b.extend_from_slice(&((SERVER_CAPS >> 16) as u16).to_le_bytes());
    b.push(21);
    b.extend_from_slice(&[0u8; 10]);
    b.extend_from_slice(&scramble[8..]);
    b.push(0);
    b.extend_from_slice(b"mysql_native_password\0");
    b
}

fn cstr<'a>(b: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let rest = b.get(*p..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    *p += end + 1;
    Some(&rest[..end])
}

fn lenenc(b: &[u8], p: &mut usize) -> Option<u64> {
    let first = *b.get(*p)?;
    *p += 1;
    let n = match first {
        0..=0xfa => return Some(u64::from(first)),
        0xfc => 2,
        0xfd => 3,
        0xfe => 8,
        _ => return None,
    };
    let s = b.get(*p..*p + n)?;
    *p += n;
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(s);
    Some(u64::from_le_bytes(v))
}

/// What a HandshakeResponse41 says.
#[derive(Debug, Default, PartialEq)]
pub struct Response {
    pub user: Vec<u8>,
    pub password_sent: bool,
    pub database: Option<Vec<u8>>,
    pub plugin: Option<Vec<u8>>,
    pub attrs: Vec<(String, String)>,
    pub ssl_request: bool,
}

pub fn parse_response(b: &[u8]) -> Option<Response> {
    let caps = u32::from_le_bytes(b.get(..4)?.try_into().ok()?);
    let mut r = Response::default();
    if caps & CLIENT_PROTOCOL_41 == 0 {
        return None;
    }
    if b.len() == 32 && caps & CLIENT_SSL != 0 {
        r.ssl_request = true;
        return Some(r);
    }
    let mut p = 32;
    r.user = cstr(b, &mut p)?.to_vec();
    let auth_len = if caps & CLIENT_PLUGIN_AUTH_LENENC != 0 {
        lenenc(b, &mut p)? as usize
    } else if caps & CLIENT_SECURE_CONNECTION != 0 {
        let l = *b.get(p)? as usize;
        p += 1;
        l
    } else {
        let a = cstr(b, &mut p)?;
        r.password_sent = !a.is_empty();
        0
    };
    if auth_len > 0 {
        b.get(p..p + auth_len)?;
        p += auth_len;
        r.password_sent = true;
    }
    if caps & CLIENT_CONNECT_WITH_DB != 0 {
        r.database = cstr(b, &mut p).map(<[u8]>::to_vec);
    }
    if caps & CLIENT_PLUGIN_AUTH != 0 {
        r.plugin = cstr(b, &mut p).map(<[u8]>::to_vec);
    }
    if caps & CLIENT_CONNECT_ATTRS != 0
        && let Some(total) = lenenc(b, &mut p)
    {
        let end = (p + total as usize).min(b.len());
        while p < end && r.attrs.len() < 16 {
            let Some(kl) = lenenc(b, &mut p) else { break };
            let Some(k) = b.get(p..p + kl as usize) else {
                break;
            };
            p += kl as usize;
            let Some(vl) = lenenc(b, &mut p) else { break };
            let Some(v) = b.get(p..p + vl as usize) else {
                break;
            };
            p += vl as usize;
            r.attrs.push((printable(k, 40), printable(v, 120)));
        }
    }
    Some(r)
}

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    let version = ctx
        .listener
        .banner
        .clone()
        .unwrap_or_else(|| "8.0.36-0ubuntu0.22.04.1".to_owned());
    let mut scramble = [0u8; 20];
    let _ = SystemRandom::new().fill(&mut scramble);
    for b in &mut scramble {
        // The scramble avoids NUL and '$', as the real server's does.
        *b = (*b % 94) + 33;
        if *b == b'$' {
            *b = b'#';
        }
    }
    let mut id = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut id);
    let conn_id = u32::from_le_bytes(id) % 100_000 + 10;
    conn.write(&packet(0, &greeting(&version, conn_id, &scramble)))
        .await?;
    let (seq, body) = read_packet(conn).await?;
    let Some(resp) = parse_response(&body) else {
        it.unparsed = true;
        it.set("mysql.error", "unreadable handshake response");
        return Ok(());
    };
    if resp.ssl_request {
        it.set("mysql.ssl_request", "true");
        return Ok(());
    }
    it.credential(&ctx.secrets, &resp.user, None);
    it.set("mysql.password_sent", resp.password_sent.to_string());
    if let Some(db) = &resp.database {
        it.set("mysql.database", printable(db, 64));
    }
    if let Some(pl) = &resp.plugin {
        it.set("mysql.auth_plugin", printable(pl, 64));
    }
    if !resp.attrs.is_empty() {
        let attrs: Vec<String> = resp.attrs.iter().map(|(k, v)| format!("{k}={v}")).collect();
        it.set("mysql.client_attrs", attrs.join(" "));
    }
    let peer = it
        .peer
        .map_or_else(|| "localhost".to_owned(), |ip| ip.to_string());
    let msg = format!(
        "Access denied for user '{}'@'{}' (using password: {})",
        String::from_utf8_lossy(&resp.user),
        peer,
        if resp.password_sent { "YES" } else { "NO" }
    );
    let mut err = vec![0xff];
    err.extend_from_slice(&1045u16.to_le_bytes());
    err.extend_from_slice(b"#28000");
    err.extend_from_slice(msg.as_bytes());
    conn.write(&packet(seq.wrapping_add(1), &err)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A HandshakeResponse41 as the mysql client sends it.
    fn client_response(user: &str, db: &str) -> Vec<u8> {
        let caps = CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PLUGIN_AUTH
            | CLIENT_CONNECT_ATTRS
            | CLIENT_PLUGIN_AUTH_LENENC;
        let mut b = caps.to_le_bytes().to_vec();
        b.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        b.push(0x21);
        b.extend_from_slice(&[0u8; 23]);
        b.extend_from_slice(user.as_bytes());
        b.push(0);
        b.push(20);
        b.extend_from_slice(&[7u8; 20]);
        b.extend_from_slice(db.as_bytes());
        b.push(0);
        b.extend_from_slice(b"mysql_native_password\0");
        let attrs: &[(&str, &str)] = &[("_client_name", "libmysql"), ("program_name", "mysql")];
        let mut a = Vec::new();
        for (k, v) in attrs {
            a.push(k.len() as u8);
            a.extend_from_slice(k.as_bytes());
            a.push(v.len() as u8);
            a.extend_from_slice(v.as_bytes());
        }
        b.push(a.len() as u8);
        b.extend_from_slice(&a);
        b
    }

    #[test]
    fn handshake_responses_parse() {
        let r = parse_response(&client_response("root", "prod")).unwrap();
        assert_eq!(r.user, b"root");
        assert!(r.password_sent);
        assert_eq!(r.database.as_deref(), Some(&b"prod"[..]));
        assert_eq!(r.attrs[1], ("program_name".into(), "mysql".into()));
        assert!(parse_response(&[0, 0]).is_none());
    }

    #[tokio::test]
    async fn the_greeting_then_access_denied_with_the_user_recorded() {
        let (addr, mut rx) = start(Protocol::Mysql, None, limits()).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.unwrap();
        let mut g = vec![0u8; u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g[0], 10, "protocol version 10");
        assert!(String::from_utf8_lossy(&g).contains("8.0.36"));
        assert!(String::from_utf8_lossy(&g).contains("mysql_native_password"));
        let body = client_response("backup", "billing");
        let mut p = (body.len() as u32).to_le_bytes()[..3].to_vec();
        p.push(1);
        p.extend_from_slice(&body);
        s.write_all(&p).await.unwrap();
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.unwrap();
        assert_eq!(h[3], 2, "the reply continues the sequence");
        let mut e = vec![0u8; u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize];
        s.read_exact(&mut e).await.unwrap();
        assert_eq!(e[0], 0xff);
        assert_eq!(u16::from_le_bytes([e[1], e[2]]), 1045);
        assert!(String::from_utf8_lossy(&e).contains("Access denied for user 'backup'"));
        let ev = next(&mut rx).await;
        assert_eq!(ev.kind, "deception.mysql");
        assert_eq!(ev.user.as_deref(), Some("backup"));
        assert_eq!(ev.get("mysql.database").as_deref(), Some("billing"));
        assert_eq!(ev.get("mysql.password_sent").as_deref(), Some("true"));
        assert!(
            ev.get("mysql.client_attrs")
                .unwrap()
                .contains("program_name=mysql")
        );
        assert_eq!(ev.get(field::ATTEMPTS).as_deref(), Some("1"));
    }
}
