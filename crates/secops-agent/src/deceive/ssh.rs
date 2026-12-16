//! The SSH decoy: a real SSH-2 transport (curve25519-sha256 key exchange,
//! an Ed25519 host key, AES-GCM) far enough for a client to authenticate,
//! so it records the client's version, every user name and password tried
//! (the password as a keyed hash) and the fingerprints of offered public
//! keys. Every attempt fails; there is no session, shell or channel.

use std::io;

use base64::Engine;
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::KeyPair;
use sha2::{Digest, Sha256};

use super::serve::{Conn, Ctx, Interaction, printable};

pub const DEFAULT_VERSION: &str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5";

pub const MSG_DISCONNECT: u8 = 1;
pub const MSG_IGNORE: u8 = 2;
pub const MSG_UNIMPLEMENTED: u8 = 3;
pub const MSG_DEBUG: u8 = 4;
pub const MSG_SERVICE_REQUEST: u8 = 5;
pub const MSG_SERVICE_ACCEPT: u8 = 6;
pub const MSG_EXT_INFO: u8 = 7;
pub const MSG_KEXINIT: u8 = 20;
pub const MSG_NEWKEYS: u8 = 21;
pub const MSG_KEX_ECDH_INIT: u8 = 30;
pub const MSG_KEX_ECDH_REPLY: u8 = 31;
pub const MSG_USERAUTH_REQUEST: u8 = 50;
pub const MSG_USERAUTH_FAILURE: u8 = 51;

const KEX: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
const HOST_KEY: &str = "ssh-ed25519";
const CIPHERS: &[&str] = &["aes256-gcm@openssh.com", "aes128-gcm@openssh.com"];
const MACS: &[&str] = &["hmac-sha2-256", "hmac-sha2-512"];
/// Largest packet accepted, as RFC 4253 requires implementations to handle.
const MAX_PACKET: usize = 35_000;
/// Password attempts before the decoy hangs up, as sshd's MaxAuthTries.
const MAX_TRIES: u32 = 6;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

// ---- wire encoding ----

#[derive(Default)]
pub struct W(pub Vec<u8>);

impl W {
    pub fn u8(&mut self, b: u8) -> &mut Self {
        self.0.push(b);
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn bool(&mut self, b: bool) -> &mut Self {
        self.u8(u8::from(b))
    }
    pub fn string(&mut self, s: &[u8]) -> &mut Self {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s);
        self
    }
    pub fn names(&mut self, v: &[&str]) -> &mut Self {
        self.string(v.join(",").as_bytes())
    }
    /// An unsigned big-endian integer as an SSH mpint.
    pub fn mpint(&mut self, n: &[u8]) -> &mut Self {
        let n = &n[n.iter().take_while(|&&b| b == 0).count()..];
        if n.first().is_some_and(|&b| b & 0x80 != 0) {
            self.u32(n.len() as u32 + 1).u8(0);
            self.0.extend_from_slice(n);
            self
        } else {
            self.string(n)
        }
    }
}

pub struct R<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> R<'a> {
        R { b, p: 0 }
    }
    pub fn u8(&mut self) -> io::Result<u8> {
        let v = *self.b.get(self.p).ok_or_else(|| bad("short message"))?;
        self.p += 1;
        Ok(v)
    }
    pub fn u32(&mut self) -> io::Result<u32> {
        let s = self
            .b
            .get(self.p..self.p + 4)
            .ok_or_else(|| bad("short message"))?;
        self.p += 4;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn bool(&mut self) -> io::Result<bool> {
        Ok(self.u8()? != 0)
    }
    pub fn string(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u32()? as usize;
        let s = self
            .b
            .get(self.p..self.p.saturating_add(n))
            .ok_or_else(|| bad("short message"))?;
        self.p += n;
        Ok(s)
    }
    pub fn skip(&mut self, n: usize) -> io::Result<()> {
        if self.p + n > self.b.len() {
            return Err(bad("short message"));
        }
        self.p += n;
        Ok(())
    }
    pub fn names(&mut self) -> io::Result<Vec<String>> {
        Ok(String::from_utf8_lossy(self.string()?)
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    }
}

// ---- the binary packet protocol ----

/// One direction's AES-GCM state (RFC 5647 as OpenSSH uses it).
pub struct Gcm {
    key: LessSafeKey,
    iv: [u8; 12],
}

impl Gcm {
    pub fn new(cipher: &str, key: &[u8], iv: &[u8]) -> io::Result<Gcm> {
        let (alg, len) = if cipher.starts_with("aes256") {
            (&AES_256_GCM, 32)
        } else {
            (&AES_128_GCM, 16)
        };
        let key = UnboundKey::new(alg, &key[..len]).map_err(|_| bad("bad key"))?;
        let mut v = [0u8; 12];
        v.copy_from_slice(&iv[..12]);
        Ok(Gcm {
            key: LessSafeKey::new(key),
            iv: v,
        })
    }

    /// The nonce for this packet; the invocation counter (the last eight
    /// bytes) steps once per packet.
    fn nonce(&mut self) -> Nonce {
        let n = Nonce::assume_unique_for_key(self.iv);
        let mut ctr = u64::from_be_bytes(self.iv[4..].try_into().expect("8 bytes"));
        ctr = ctr.wrapping_add(1);
        self.iv[4..].copy_from_slice(&ctr.to_be_bytes());
        n
    }
}

/// Byte transport the packet layer runs over: the capped decoy connection,
/// or a plain socket in the tests' client.
pub(crate) trait Wire {
    async fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()>;
    async fn write(&mut self, data: &[u8]) -> io::Result<()>;
}

impl Wire for Conn {
    async fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        Conn::read_exact(self, out).await
    }
    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        Conn::write(self, data).await
    }
}

#[derive(Default)]
pub struct Packets {
    pub enc_in: Option<Gcm>,
    pub enc_out: Option<Gcm>,
}

impl Packets {
    pub(crate) async fn read<T: Wire>(&mut self, w: &mut T) -> io::Result<Vec<u8>> {
        let mut len_b = [0u8; 4];
        w.read_exact(&mut len_b).await?;
        let len = u32::from_be_bytes(len_b) as usize;
        if !(5..=MAX_PACKET).contains(&len) {
            return Err(bad("packet length out of range"));
        }
        let body = match &mut self.enc_in {
            None => {
                let mut b = vec![0u8; len];
                w.read_exact(&mut b).await?;
                b
            }
            Some(g) => {
                if !len.is_multiple_of(16) {
                    return Err(bad("packet length is not a block multiple"));
                }
                let mut b = vec![0u8; len + 16];
                w.read_exact(&mut b).await?;
                let nonce = g.nonce();
                let plain = g
                    .key
                    .open_in_place(nonce, Aad::from(len_b), &mut b)
                    .map_err(|_| bad("packet authentication failed"))?;
                plain.to_vec()
            }
        };
        let pad = body[0] as usize;
        if pad + 1 > body.len() {
            return Err(bad("padding longer than the packet"));
        }
        Ok(body[1..body.len() - pad].to_vec())
    }

    pub(crate) async fn write<T: Wire>(&mut self, w: &mut T, payload: &[u8]) -> io::Result<()> {
        let block = if self.enc_out.is_some() { 16 } else { 8 };
        // Plain packets count the length field in the block; GCM ones do not.
        let head = if self.enc_out.is_some() { 1 } else { 5 };
        let mut pad = block - (head + payload.len()) % block;
        if pad < 4 {
            pad += block;
        }
        let len = (1 + payload.len() + pad) as u32;
        let mut body = Vec::with_capacity(len as usize + 16);
        body.push(pad as u8);
        body.extend_from_slice(payload);
        body.resize(1 + payload.len() + pad, 0);
        let mut out = len.to_be_bytes().to_vec();
        match &mut self.enc_out {
            None => out.extend_from_slice(&body),
            Some(g) => {
                let nonce = g.nonce();
                g.key
                    .seal_in_place_append_tag(nonce, Aad::from(len.to_be_bytes()), &mut body)
                    .map_err(|_| bad("sealing failed"))?;
                out.extend_from_slice(&body);
            }
        }
        w.write(&out).await
    }
}

// ---- key exchange ----

/// A KEXINIT payload with the given algorithm lists.
pub fn kexinit(rng: &SystemRandom, kex: &[&str], host: &[&str], ciphers: &[&str]) -> Vec<u8> {
    let mut cookie = [0u8; 16];
    let _ = rng.fill(&mut cookie);
    let mut w = W::default();
    w.u8(MSG_KEXINIT);
    w.0.extend_from_slice(&cookie);
    w.names(kex)
        .names(host)
        .names(ciphers)
        .names(ciphers)
        .names(MACS)
        .names(MACS)
        .names(&["none"])
        .names(&["none"])
        .names(&[])
        .names(&[])
        .bool(false)
        .u32(0);
    w.0
}

/// The algorithm lists of a peer's KEXINIT.
pub struct Offer {
    pub kex: Vec<String>,
    pub host: Vec<String>,
    pub enc_cs: Vec<String>,
    pub enc_sc: Vec<String>,
    pub comp_cs: Vec<String>,
    pub comp_sc: Vec<String>,
}

pub fn parse_kexinit(p: &[u8]) -> io::Result<Offer> {
    let mut r = R::new(p);
    if r.u8()? != MSG_KEXINIT {
        return Err(bad("expected KEXINIT"));
    }
    r.skip(16)?;
    let kex = r.names()?;
    let host = r.names()?;
    let enc_cs = r.names()?;
    let enc_sc = r.names()?;
    let _mac_cs = r.names()?;
    let _mac_sc = r.names()?;
    let comp_cs = r.names()?;
    let comp_sc = r.names()?;
    Ok(Offer {
        kex,
        host,
        enc_cs,
        enc_sc,
        comp_cs,
        comp_sc,
    })
}

/// The first of the client's choices that the server supports.
pub fn pick(client: &[String], ours: &[&str]) -> Option<String> {
    client.iter().find(|c| ours.contains(&c.as_str())).cloned()
}

/// The exchange hash H of curve25519-sha256 (RFC 8731).
#[allow(clippy::too_many_arguments)]
pub fn exchange_hash(
    v_c: &[u8],
    v_s: &[u8],
    i_c: &[u8],
    i_s: &[u8],
    k_s: &[u8],
    q_c: &[u8],
    q_s: &[u8],
    k: &[u8],
) -> Vec<u8> {
    let mut w = W::default();
    w.string(v_c)
        .string(v_s)
        .string(i_c)
        .string(i_s)
        .string(k_s)
        .string(q_c)
        .string(q_s)
        .mpint(k);
    Sha256::digest(&w.0).to_vec()
}

/// RFC 4253 section 7.2: HASH(K || H || letter || session_id), extended as needed.
pub fn derive(k: &[u8], h: &[u8], letter: u8, sid: &[u8], len: usize) -> Vec<u8> {
    let mut kw = W::default();
    kw.mpint(k);
    let mut d = Sha256::new();
    d.update(&kw.0);
    d.update(h);
    d.update([letter]);
    d.update(sid);
    let mut out = d.finalize().to_vec();
    while out.len() < len {
        let mut d = Sha256::new();
        d.update(&kw.0);
        d.update(h);
        d.update(&out);
        out.extend_from_slice(&d.finalize());
    }
    out.truncate(len);
    out
}

/// The two directions' ciphers once keys are agreed. `as_client` picks which
/// derived keys encrypt and which decrypt.
pub fn keys(
    k: &[u8],
    h: &[u8],
    enc_cs: &str,
    enc_sc: &str,
    as_client: bool,
) -> io::Result<(Gcm, Gcm)> {
    let iv_cs = derive(k, h, b'A', h, 12);
    let iv_sc = derive(k, h, b'B', h, 12);
    let key_cs = derive(k, h, b'C', h, 32);
    let key_sc = derive(k, h, b'D', h, 32);
    let cs = Gcm::new(enc_cs, &key_cs, &iv_cs)?;
    let sc = Gcm::new(enc_sc, &key_sc, &iv_sc)?;
    // (incoming, outgoing)
    Ok(if as_client { (sc, cs) } else { (cs, sc) })
}

/// `SHA256:<base64>` as `ssh-keygen -l` prints it.
pub fn fingerprint(blob: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob))
    )
}

/// The client's version line, skipping the lines a server may not send but
/// a client might. `None` when it never says SSH.
async fn client_version(conn: &mut Conn) -> io::Result<Option<Vec<u8>>> {
    for _ in 0..5 {
        match conn.line(255).await? {
            None => return Ok(None),
            Some(l) if l.starts_with(b"SSH-") => return Ok(Some(l)),
            Some(_) => {}
        }
    }
    Ok(None)
}

async fn disconnect(pk: &mut Packets, conn: &mut Conn, reason: u32, text: &str) {
    let mut w = W::default();
    w.u8(MSG_DISCONNECT)
        .u32(reason)
        .string(text.as_bytes())
        .string(b"");
    let _ = pk.write(conn, &w.0).await;
}

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    let host = ctx
        .secrets
        .host_key
        .as_ref()
        .ok_or_else(|| bad("no SSH host key"))?;
    let v_s = ctx
        .listener
        .banner
        .clone()
        .filter(|b| b.starts_with("SSH-2.0-"))
        .unwrap_or_else(|| DEFAULT_VERSION.to_owned());
    conn.write(format!("{v_s}\r\n").as_bytes()).await?;
    let Some(v_c) = client_version(conn).await? else {
        it.unparsed = true;
        return Ok(());
    };
    it.set("ssh.client", printable(&v_c, 200));
    if !(v_c.starts_with(b"SSH-2.0-") || v_c.starts_with(b"SSH-1.99-")) {
        it.unparsed = true;
        return Ok(());
    }
    let rng = SystemRandom::new();
    let mut pk = Packets::default();
    let i_s = kexinit(&rng, KEX, &[HOST_KEY], CIPHERS);
    pk.write(conn, &i_s).await?;
    let i_c = loop {
        let p = pk.read(conn).await?;
        match p.first() {
            Some(&MSG_KEXINIT) => break p,
            Some(&(MSG_IGNORE | MSG_DEBUG)) => continue,
            _ => return Err(bad("expected KEXINIT")),
        }
    };
    let offer = parse_kexinit(&i_c)?;
    it.set(
        "ssh.client.kex",
        printable(offer.kex.join(",").as_bytes(), 200),
    );
    let (Some(_), Some(_), Some(enc_cs), Some(enc_sc)) = (
        pick(&offer.kex, KEX),
        pick(&offer.host, &[HOST_KEY]),
        pick(&offer.enc_cs, CIPHERS),
        pick(&offer.enc_sc, CIPHERS),
    ) else {
        it.set("ssh.negotiation", "failed");
        disconnect(&mut pk, conn, 3, "no matching algorithm").await;
        return Ok(());
    };
    if !offer.comp_cs.iter().any(|c| c == "none") || !offer.comp_sc.iter().any(|c| c == "none") {
        disconnect(&mut pk, conn, 3, "no matching compression").await;
        return Ok(());
    }
    let init = pk.read(conn).await?;
    let mut r = R::new(&init);
    if r.u8()? != MSG_KEX_ECDH_INIT {
        return Err(bad("expected KEX_ECDH_INIT"));
    }
    let q_c = r.string()?.to_vec();
    if q_c.len() != 32 {
        return Err(bad("bad client key"));
    }
    let eph = EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| bad("rng"))?;
    let q_s = eph
        .compute_public_key()
        .map_err(|_| bad("key"))?
        .as_ref()
        .to_vec();
    let k = agree_ephemeral(eph, &UnparsedPublicKey::new(&X25519, &q_c), |s| s.to_vec())
        .map_err(|_| bad("key agreement failed"))?;
    let mut ks = W::default();
    ks.string(HOST_KEY.as_bytes())
        .string(host.public_key().as_ref());
    let h = exchange_hash(&v_c, v_s.as_bytes(), &i_c, &i_s, &ks.0, &q_c, &q_s, &k);
    let sig = host.sign(&h);
    let mut sw = W::default();
    sw.string(HOST_KEY.as_bytes()).string(sig.as_ref());
    let mut reply = W::default();
    reply
        .u8(MSG_KEX_ECDH_REPLY)
        .string(&ks.0)
        .string(&q_s)
        .string(&sw.0);
    pk.write(conn, &reply.0).await?;
    pk.write(conn, &[MSG_NEWKEYS]).await?;
    loop {
        let p = pk.read(conn).await?;
        match p.first() {
            Some(&MSG_NEWKEYS) => break,
            Some(&(MSG_IGNORE | MSG_DEBUG)) => continue,
            _ => return Err(bad("expected NEWKEYS")),
        }
    }
    let (inc, out) = keys(&k, &h, &enc_cs, &enc_sc, false)?;
    pk.enc_in = Some(inc);
    pk.enc_out = Some(out);
    authenticate(&mut pk, conn, ctx, it).await
}

/// Answers the client's authentication requests with failures until it
/// gives up or runs out of tries, recording each one.
async fn authenticate(
    pk: &mut Packets,
    conn: &mut Conn,
    ctx: &Ctx,
    it: &mut Interaction,
) -> io::Result<()> {
    let mut keys_seen: Vec<String> = Vec::new();
    let mut requests = 0;
    let failure = {
        let mut w = W::default();
        w.u8(MSG_USERAUTH_FAILURE)
            .names(&["publickey", "password"])
            .bool(false);
        w.0
    };
    loop {
        let p = pk.read(conn).await?;
        let mut r = R::new(&p);
        match r.u8()? {
            MSG_SERVICE_REQUEST => {
                let svc = r.string()?.to_vec();
                if svc != b"ssh-userauth" {
                    disconnect(pk, conn, 7, "service not available").await;
                    return Ok(());
                }
                let mut w = W::default();
                w.u8(MSG_SERVICE_ACCEPT).string(&svc);
                pk.write(conn, &w.0).await?;
            }
            MSG_USERAUTH_REQUEST => {
                requests += 1;
                let user = r.string()?.to_vec();
                let _service = r.string()?;
                let method = r.string()?.to_vec();
                match method.as_slice() {
                    b"password" => {
                        let _change = r.bool()?;
                        let pass = r.string()?;
                        it.credential(&ctx.secrets, &user, Some(pass));
                    }
                    b"publickey" => {
                        let _signed = r.bool()?;
                        let alg = r.string()?;
                        let blob = r.string()?;
                        it.credential(&ctx.secrets, &user, None);
                        let fp = format!("{} {}", printable(alg, 40), fingerprint(blob));
                        if keys_seen.len() < 10 && !keys_seen.contains(&fp) {
                            keys_seen.push(fp);
                        }
                    }
                    _ => {
                        // "none" asks which methods exist; the name still counts.
                        if it.usernames.len() < 10 {
                            let u = printable(&user, 64);
                            if !it.usernames.contains(&u) {
                                it.usernames.push(u);
                            }
                        }
                    }
                }
                if !keys_seen.is_empty() {
                    it.set("ssh.key_fingerprints", keys_seen.join(","));
                }
                if it.attempts >= MAX_TRIES || requests >= 20 {
                    disconnect(pk, conn, 2, "Too many authentication failures").await;
                    return Ok(());
                }
                pk.write(conn, &failure).await?;
            }
            MSG_DISCONNECT => return Ok(()),
            MSG_IGNORE | MSG_DEBUG | MSG_EXT_INFO | MSG_UNIMPLEMENTED => {}
            _ => {
                disconnect(pk, conn, 2, "protocol error").await;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
pub mod client {
    //! A minimal SSH client for the tests: it negotiates the same
    //! algorithms, checks the host key's signature, and tries a password
    //! and a public key.

    use super::*;
    use ring::signature::{ED25519, UnparsedPublicKey as SigKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    pub struct Plain(pub TcpStream);

    impl Wire for Plain {
        async fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
            AsyncReadExt::read_exact(&mut self.0, out).await.map(|_| ())
        }
        async fn write(&mut self, data: &[u8]) -> io::Result<()> {
            self.0.write_all(data).await
        }
    }

    async fn line(s: &mut TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        loop {
            s.read_exact(&mut b).await.unwrap();
            if b[0] == b'\n' {
                break;
            }
            out.push(b[0]);
        }
        if out.last() == Some(&b'\r') {
            out.pop();
        }
        out
    }

    /// What the client learned: the server's version and the methods it offered.
    pub struct Seen {
        pub server_version: String,
        pub host_key_ok: bool,
        pub failure_methods: String,
    }

    pub async fn login(addr: std::net::SocketAddr, user: &str, password: &str) -> Seen {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let v_c = b"SSH-2.0-TestClient_1.0".to_vec();
        s.write_all(b"SSH-2.0-TestClient_1.0\r\n").await.unwrap();
        let v_s = line(&mut s).await;
        let mut w = Plain(s);
        let mut pk = Packets::default();
        let rng = SystemRandom::new();
        let i_s = pk.read(&mut w).await.unwrap();
        let i_c = kexinit(
            &rng,
            &["curve25519-sha256"],
            &[HOST_KEY],
            &["aes256-gcm@openssh.com"],
        );
        pk.write(&mut w, &i_c).await.unwrap();
        let eph = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let q_c = eph.compute_public_key().unwrap().as_ref().to_vec();
        let mut init = W::default();
        init.u8(MSG_KEX_ECDH_INIT).string(&q_c);
        pk.write(&mut w, &init.0).await.unwrap();
        let reply = pk.read(&mut w).await.unwrap();
        let mut r = R::new(&reply);
        assert_eq!(r.u8().unwrap(), MSG_KEX_ECDH_REPLY);
        let k_s = r.string().unwrap().to_vec();
        let q_s = r.string().unwrap().to_vec();
        let sigblob = r.string().unwrap().to_vec();
        let k =
            agree_ephemeral(eph, &UnparsedPublicKey::new(&X25519, &q_s), |x| x.to_vec()).unwrap();
        let h = exchange_hash(&v_c, &v_s, &i_c, &i_s, &k_s, &q_c, &q_s, &k);
        let mut kr = R::new(&k_s);
        assert_eq!(kr.string().unwrap(), HOST_KEY.as_bytes());
        let pubkey = kr.string().unwrap().to_vec();
        let mut sr = R::new(&sigblob);
        sr.string().unwrap();
        let sig = sr.string().unwrap();
        let host_key_ok = SigKey::new(&ED25519, &pubkey).verify(&h, sig).is_ok();
        assert_eq!(pk.read(&mut w).await.unwrap(), vec![MSG_NEWKEYS]);
        pk.write(&mut w, &[MSG_NEWKEYS]).await.unwrap();
        let (inc, out) = keys(
            &k,
            &h,
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            true,
        )
        .unwrap();
        pk.enc_in = Some(inc);
        pk.enc_out = Some(out);
        let mut sr = W::default();
        sr.u8(MSG_SERVICE_REQUEST).string(b"ssh-userauth");
        pk.write(&mut w, &sr.0).await.unwrap();
        assert_eq!(pk.read(&mut w).await.unwrap()[0], MSG_SERVICE_ACCEPT);
        let mut a = W::default();
        a.u8(MSG_USERAUTH_REQUEST)
            .string(user.as_bytes())
            .string(b"ssh-connection")
            .string(b"password")
            .bool(false)
            .string(password.as_bytes());
        pk.write(&mut w, &a.0).await.unwrap();
        let fail = pk.read(&mut w).await.unwrap();
        let mut fr = R::new(&fail);
        assert_eq!(fr.u8().unwrap(), MSG_USERAUTH_FAILURE);
        let failure_methods = String::from_utf8(fr.string().unwrap().to_vec()).unwrap();
        let mut b = W::default();
        b.u8(MSG_USERAUTH_REQUEST)
            .string(user.as_bytes())
            .string(b"ssh-connection")
            .string(b"publickey")
            .bool(false)
            .string(b"ssh-ed25519")
            .string(b"not-a-real-key-blob");
        pk.write(&mut w, &b.0).await.unwrap();
        assert_eq!(pk.read(&mut w).await.unwrap()[0], MSG_USERAUTH_FAILURE);
        let mut d = W::default();
        d.u8(MSG_DISCONNECT).u32(11).string(b"bye").string(b"");
        pk.write(&mut w, &d.0).await.unwrap();
        Seen {
            server_version: String::from_utf8(v_s).unwrap(),
            host_key_ok,
            failure_methods,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};

    #[test]
    fn mpints_drop_leading_zeros_and_keep_the_sign_clear() {
        let mut w = W::default();
        w.mpint(&[0, 0, 0x7f]);
        assert_eq!(w.0, vec![0, 0, 0, 1, 0x7f]);
        let mut w = W::default();
        w.mpint(&[0x80, 1]);
        assert_eq!(w.0, vec![0, 0, 0, 3, 0, 0x80, 1]);
        let mut w = W::default();
        w.mpint(&[0, 0]);
        assert_eq!(w.0, vec![0, 0, 0, 0]);
    }

    #[test]
    fn fingerprints_match_ssh_keygen_form() {
        let f = fingerprint(b"abc");
        assert!(f.starts_with("SHA256:") && !f.ends_with('='));
        assert_eq!(f.len(), "SHA256:".len() + 43);
    }

    #[tokio::test]
    async fn a_real_handshake_records_the_client_user_password_hash_and_key() {
        let (addr, mut rx) = start(Protocol::Ssh, None, limits()).await;
        let seen = client::login(addr, "root", "Winter2026!").await;
        assert_eq!(seen.server_version, DEFAULT_VERSION);
        assert!(seen.host_key_ok, "the exchange hash signature verifies");
        assert_eq!(seen.failure_methods, "publickey,password");
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.ssh");
        assert_eq!(e.action.as_deref(), Some("login_attempt"));
        assert_eq!(
            e.get("ssh.client").as_deref(),
            Some("SSH-2.0-TestClient_1.0")
        );
        assert_eq!(e.user.as_deref(), Some("root"));
        assert_eq!(e.get(field::ATTEMPTS).as_deref(), Some("2"));
        assert_eq!(e.get(field::PASSWORD_LENGTHS).as_deref(), Some("11"));
        let hashes = e.get(field::PASSWORD_HASHES).unwrap();
        assert_eq!(hashes.len(), 32);
        assert!(!serde_json::to_string(&e).unwrap().contains("Winter2026"));
        assert_eq!(
            e.get("ssh.key_fingerprints").unwrap(),
            format!("ssh-ed25519 {}", fingerprint(b"not-a-real-key-blob"))
        );
        assert_eq!(e.src_ip.as_deref(), Some("127.0.0.1"));
        assert!(e.get("network.community_id").unwrap().starts_with("1:"));
        assert_eq!(e.get(field::LISTENER_ID).as_deref(), Some("lst-1"));
    }

    #[tokio::test]
    async fn a_scanner_that_only_reads_the_banner_is_a_probe() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, mut rx) = start(Protocol::Ssh, None, limits()).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut b = [0u8; 64];
        let n = s.read(&mut b).await.unwrap();
        assert!(b[..n].starts_with(b"SSH-2.0-OpenSSH_9.6p1"));
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        s.shutdown().await.unwrap();
        let e = next(&mut rx).await;
        assert_eq!(e.action.as_deref(), Some("probe"));
        assert_eq!(
            e.get(field::PAYLOAD).as_deref(),
            Some("GET / HTTP/1.0\\x0d\\x0a\\x0d\\x0a")
        );
    }

    /// The installed OpenSSH client against the decoy, with a password from
    /// SSH_ASKPASS. Skipped where no ssh is installed.
    #[tokio::test]
    async fn the_openssh_client_reaches_password_authentication() {
        let Ok(out) = std::process::Command::new("ssh").arg("-V").output() else {
            eprintln!("no ssh client installed; skipped");
            return;
        };
        if !out.status.success() {
            return;
        }
        let (addr, mut rx) = start(Protocol::Ssh, None, limits()).await;
        let dir = tempfile::tempdir().unwrap();
        let askpass = dir.path().join("askpass.sh");
        std::fs::write(&askpass, "#!/bin/sh\necho decoy-test-password\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
        let port = addr.port().to_string();
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tokio::process::Command::new("ssh")
                .args([
                    "-F",
                    "/dev/null",
                    "-p",
                    &port,
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "GlobalKnownHostsFile=/dev/null",
                    "-o",
                    "PubkeyAuthentication=no",
                    "-o",
                    "PreferredAuthentications=password",
                    "-o",
                    "NumberOfPasswordPrompts=1",
                    "-o",
                    "ConnectTimeout=10",
                    "-o",
                    "LogLevel=ERROR",
                    "decoyuser@127.0.0.1",
                    "true",
                ])
                .env("SSH_ASKPASS", &askpass)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", ":0")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await
        .expect("ssh finished")
        .unwrap();
        assert!(!status.success(), "the decoy never lets anyone in");
        let e = next(&mut rx).await;
        assert!(e.get("ssh.client").unwrap().starts_with("SSH-2.0-OpenSSH"));
        assert_eq!(e.user.as_deref(), Some("decoyuser"));
        assert_eq!(e.get(field::PASSWORD_LENGTHS).as_deref(), Some("19"));
        assert_eq!(e.action.as_deref(), Some("login_attempt"));
    }
}
