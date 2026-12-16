//! The Redis decoy: answers PING, refuses AUTH, and asks for authentication
//! for everything else, recording each command (an AUTH password only as a
//! keyed hash). Unauthenticated Redis is a favourite way into a host, so the
//! commands themselves (CONFIG SET dir, SLAVEOF, MODULE LOAD) are the story.

use std::io;

use super::serve::{Conn, Ctx, Interaction};

const MAX_ARGS: usize = 16;
const MAX_ARG: usize = 4096;
const MAX_COMMANDS: usize = 50;

/// One command: a RESP array of bulk strings, or an inline line. `None` at
/// end of stream.
pub async fn read_command(conn: &mut Conn) -> io::Result<Option<Vec<Vec<u8>>>> {
    let Some(first) = conn.line(MAX_ARG).await? else {
        return Ok(None);
    };
    let Some(n) = first.strip_prefix(b"*") else {
        // Inline form: words separated by spaces.
        return Ok(Some(
            first
                .split(|&b| b == b' ')
                .filter(|w| !w.is_empty())
                .take(MAX_ARGS)
                .map(<[u8]>::to_vec)
                .collect(),
        ));
    };
    let n: usize = std::str::from_utf8(n)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad array length"))?;
    if n > MAX_ARGS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many arguments",
        ));
    }
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        let head = conn.line(32).await?.unwrap_or_default();
        let len: usize = head
            .strip_prefix(b"$")
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| s.parse().ok())
            .filter(|&l| l <= MAX_ARG)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad bulk string"))?;
        let mut v = vec![0u8; len + 2];
        conn.read_exact(&mut v).await?;
        v.truncate(len);
        args.push(v);
    }
    Ok(Some(args))
}

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    for _ in 0..MAX_COMMANDS {
        let Some(args) = read_command(conn).await? else {
            return Ok(());
        };
        let Some(name) = args.first() else { continue };
        let name = String::from_utf8_lossy(name).to_ascii_uppercase();
        if name == "AUTH" {
            it.command(b"AUTH ****");
            let (user, pass) = match args.len() {
                2 => (&b"default"[..], &args[1][..]),
                n if n >= 3 => (&args[1][..], &args[2][..]),
                _ => (&b"default"[..], &[][..]),
            };
            it.credential(&ctx.secrets, user, Some(pass));
            conn.write(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
                .await?;
            continue;
        }
        it.command(&args.join(&b' '));
        match name.as_str() {
            "PING" => conn.write(b"+PONG\r\n").await?,
            "QUIT" => {
                conn.write(b"+OK\r\n").await?;
                return Ok(());
            }
            _ => conn.write(b"-NOAUTH Authentication required.\r\n").await?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn ask(s: &mut tokio::net::TcpStream, req: &[u8]) -> String {
        s.write_all(req).await.unwrap();
        let mut b = [0u8; 256];
        let n = s.read(&mut b).await.unwrap();
        String::from_utf8_lossy(&b[..n]).into_owned()
    }

    #[tokio::test]
    async fn ping_answers_and_commands_are_recorded() {
        let (addr, mut rx) = start(Protocol::Redis, None, limits()).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(ask(&mut s, b"*1\r\n$4\r\nPING\r\n").await, "+PONG\r\n");
        assert!(
            ask(&mut s, b"*2\r\n$4\r\nAUTH\r\n$6\r\nfoobar\r\n")
                .await
                .starts_with("-WRONGPASS")
        );
        assert!(
            ask(
                &mut s,
                b"*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$16\r\n/var/spool/cron/\r\n"
            )
            .await
            .starts_with("-NOAUTH")
        );
        assert_eq!(
            ask(&mut s, b"INFO server\r\n").await,
            "-NOAUTH Authentication required.\r\n"
        );
        assert_eq!(ask(&mut s, b"QUIT\r\n").await, "+OK\r\n");
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.redis");
        assert_eq!(e.action.as_deref(), Some("login_attempt"));
        assert_eq!(
            e.get(field::COMMANDS).unwrap(),
            "PING\nAUTH ****\nCONFIG SET dir /var/spool/cron/\nINFO server\nQUIT"
        );
        assert_eq!(e.user.as_deref(), Some("default"));
        assert!(!serde_json::to_string(&e).unwrap().contains("foobar"));
    }
}
