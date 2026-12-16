//! The telnet decoy: option negotiation, a login prompt and three tries,
//! each recorded (the password as a keyed hash) and refused.

use std::io;

use super::serve::{Conn, Ctx, Interaction};

const IAC: u8 = 255;
const WILL: u8 = 251;
const DONT: u8 = 254;
const SB: u8 = 250;
const SE: u8 = 240;
const ECHO: u8 = 1;
const SGA: u8 = 3;

/// One line of user input with telnet commands removed. `None` at end of
/// stream. A line ends at CR (followed by LF or NUL) or LF.
pub async fn read_line(conn: &mut Conn, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(b) = conn.byte().await? else {
            return Ok((!out.is_empty()).then_some(out));
        };
        match b {
            IAC => match conn.byte().await? {
                Some(IAC) => {
                    if out.len() < max {
                        out.push(IAC);
                    }
                }
                Some(WILL..=DONT) => {
                    conn.byte().await?;
                }
                Some(SB) => {
                    // Subnegotiation runs to IAC SE.
                    let mut prev = 0;
                    while let Some(x) = conn.byte().await? {
                        if prev == IAC && x == SE {
                            break;
                        }
                        prev = x;
                    }
                }
                Some(_) => {}
                None => return Ok(None),
            },
            b'\r' | b'\n' => {
                if b == b'\r' {
                    // CR LF and CR NUL are one line end; take the second byte.
                    let _ = conn.byte().await?;
                }
                return Ok(Some(out));
            }
            8 | 127 => {
                out.pop();
            }
            _ => {
                if out.len() < max {
                    out.push(b);
                }
            }
        }
    }
}

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    let mut hello = vec![IAC, WILL, ECHO, IAC, WILL, SGA];
    let banner = ctx
        .listener
        .banner
        .clone()
        .unwrap_or_else(|| "Ubuntu 22.04.5 LTS".to_owned());
    hello.extend_from_slice(format!("{banner}\r\n{} login: ", ctx.hostname).as_bytes());
    conn.write(&hello).await?;
    for _ in 0..3 {
        let Some(user) = read_line(conn, 128).await? else {
            return Ok(());
        };
        conn.write(b"\r\nPassword: ").await?;
        let pass = read_line(conn, 128).await?;
        it.credential(&ctx.secrets, &user, pass.as_deref());
        if pass.is_none() {
            return Ok(());
        }
        conn.write(format!("\r\nLogin incorrect\r\n{} login: ", ctx.hostname).as_bytes())
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn until(s: &mut tokio::net::TcpStream, what: &str) -> Vec<u8> {
        let mut got = Vec::new();
        let mut b = [0u8; 256];
        while !String::from_utf8_lossy(&got).contains(what) {
            let n = s.read(&mut b).await.unwrap();
            assert!(
                n > 0,
                "closed before {what:?}: {:?}",
                String::from_utf8_lossy(&got)
            );
            got.extend_from_slice(&b[..n]);
        }
        got
    }

    #[tokio::test]
    async fn logins_with_negotiation_noise_are_recorded_and_refused() {
        let (addr, mut rx) = start(Protocol::Telnet, None, limits()).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let hello = until(&mut s, "login: ").await;
        assert_eq!(&hello[..3], &[255, 251, 1], "IAC WILL ECHO first");
        assert!(String::from_utf8_lossy(&hello).contains("nas01 login: "));
        // The client answers the options, then types.
        s.write_all(&[255, 253, 1, 255, 253, 3]).await.unwrap();
        s.write_all(b"admin\r\n").await.unwrap();
        until(&mut s, "Password: ").await;
        s.write_all(b"1234\r\0").await.unwrap();
        until(&mut s, "Login incorrect").await;
        s.write_all(b"root\r\nroot\r\n").await.unwrap();
        until(&mut s, "Login incorrect").await;
        drop(s);
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.telnet");
        assert_eq!(e.get(field::USERNAMES).as_deref(), Some("admin,root"));
        assert_eq!(e.get(field::ATTEMPTS).as_deref(), Some("2"));
        assert_eq!(e.get(field::PASSWORD_LENGTHS).as_deref(), Some("4,4"));
    }
}
