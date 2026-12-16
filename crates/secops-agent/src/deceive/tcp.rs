//! The generic TCP decoy: an optional banner, then whatever the client sends
//! until it stops, goes quiet or reaches the byte cap. Any port can be a
//! tripwire this way.

use std::io;

use sha2::{Digest, Sha256};

use super::serve::{Conn, Ctx, Interaction};

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    if let Some(b) = ctx.listener.banner.as_deref().filter(|b| !b.is_empty()) {
        conn.write(format!("{b}\r\n").as_bytes()).await?;
    }
    conn.drain().await;
    if conn.bytes_in > 0 {
        it.set(
            "deception.payload_sha256",
            hex::encode(Sha256::digest(&conn.first)),
        );
        it.what = Some(format!("sent {} bytes to the tcp decoy", conn.bytes_in));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_banner_goes_out_and_the_payload_comes_back_capped() {
        let mut lim = limits();
        lim.max_bytes = 300;
        let (addr, mut rx) = start(Protocol::Tcp, Some("220 backup-agent ready"), lim).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut b = [0u8; 64];
        let n = s.read(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"220 backup-agent ready\r\n");
        let _ = s.write_all(&[b'A'; 1000]).await;
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.tcp");
        assert_eq!(
            e.get(field::BYTES_IN).as_deref(),
            Some("300"),
            "capped at max_bytes"
        );
        assert!(e.get(field::PAYLOAD).unwrap().ends_with("..."));
        assert_eq!(e.action.as_deref(), Some("probe"));
    }
}
