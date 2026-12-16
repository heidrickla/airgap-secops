//! The FTP decoy: a greeting, USER and PASS that always fail, and the
//! commands a client sends before logging in. Passwords are recorded as
//! keyed hashes and never appear in the command list.

use std::io;

use super::serve::{Conn, Ctx, Interaction};

const MAX_COMMANDS: usize = 40;

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    let banner = ctx
        .listener
        .banner
        .clone()
        .unwrap_or_else(|| "(vsFTPd 3.0.5)".to_owned());
    conn.write(format!("220 {banner}\r\n").as_bytes()).await?;
    let mut user: Option<Vec<u8>> = None;
    let mut failed = 0;
    for _ in 0..MAX_COMMANDS {
        let Some(line) = conn.line(512).await? else {
            return Ok(());
        };
        let (cmd, arg) = match line.iter().position(|&b| b == b' ') {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (&line[..], &[][..]),
        };
        let cmd = String::from_utf8_lossy(cmd).to_ascii_uppercase();
        if cmd == "PASS" {
            it.command(b"PASS ****");
        } else {
            it.command(&line);
        }
        let reply: &[u8] = match cmd.as_str() {
            "USER" => {
                user = Some(arg.to_vec());
                b"331 Please specify the password.\r\n"
            }
            "PASS" => {
                it.credential(&ctx.secrets, user.as_deref().unwrap_or_default(), Some(arg));
                failed += 1;
                if failed >= 3 {
                    conn.write(b"530 Login incorrect.\r\n").await?;
                    conn.write(b"421 Too many failed logins.\r\n").await?;
                    return Ok(());
                }
                b"530 Login incorrect.\r\n"
            }
            "QUIT" => {
                conn.write(b"221 Goodbye.\r\n").await?;
                return Ok(());
            }
            "SYST" => b"215 UNIX Type: L8\r\n",
            "FEAT" => b"211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n",
            "NOOP" => b"200 NOOP ok.\r\n",
            _ => b"530 Please login with USER and PASS.\r\n",
        };
        conn.write(reply).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn a_login_is_refused_and_recorded_without_the_password() {
        let (addr, mut rx) = start(Protocol::Ftp, None, limits()).await;
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        assert_eq!(line, "220 (vsFTPd 3.0.5)\r\n");
        for (send, want) in [
            ("USER anonymous\r\n", "331"),
            ("PASS guest@example\r\n", "530 Login incorrect."),
            ("SYST\r\n", "215"),
            ("LIST\r\n", "530 Please login"),
            ("QUIT\r\n", "221"),
        ] {
            w.write_all(send.as_bytes()).await.unwrap();
            line.clear();
            r.read_line(&mut line).await.unwrap();
            assert!(line.starts_with(want), "{send:?} got {line:?}");
        }
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.ftp");
        assert_eq!(e.user.as_deref(), Some("anonymous"));
        let cmds = e.get(field::COMMANDS).unwrap();
        assert_eq!(cmds, "USER anonymous\nPASS ****\nSYST\nLIST\nQUIT");
        assert!(!serde_json::to_string(&e).unwrap().contains("guest@example"));
    }
}
