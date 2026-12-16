//! The listener runtime shared by every decoy protocol: accepting with a
//! connection cap, a connection wrapper that caps bytes and silence, the
//! record of one interaction, and the one event it becomes.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::hmac;
use secops_core::deception::{Deception, Listener, Protocol, field};
use secops_core::{Event, Severity};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};

use crate::events;

/// No interaction lasts longer than this, whatever the client does.
pub const SESSION_LIMIT: Duration = Duration::from_secs(60);
/// Bytes of the client's first data kept, rendered printable, on the event.
const PAYLOAD_KEEP: usize = 256;
/// User names and passwords recorded per interaction.
const MAX_CREDENTIALS: usize = 10;

/// Caps from the policy, the same for every listener.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_connections: usize,
    pub max_bytes: usize,
    pub idle: Duration,
    pub session: Duration,
    pub events_per_minute: u32,
}

impl From<&Deception> for Limits {
    fn from(d: &Deception) -> Limits {
        Limits {
            max_connections: d.max_connections.max(1) as usize,
            max_bytes: d.max_bytes.max(256) as usize,
            idle: Duration::from_secs(u64::from(d.idle_secs.clamp(1, 60))),
            session: SESSION_LIMIT,
            events_per_minute: d.events_per_minute.max(1),
        }
    }
}

/// Keys the listeners need: the password hash key and the SSH host key.
pub struct Secrets {
    hash_key: hmac::Key,
    pub host_key: Option<ring::signature::Ed25519KeyPair>,
}

impl Secrets {
    pub fn new(hash_key: &[u8], host_key_pkcs8: Option<&[u8]>) -> Result<Secrets, String> {
        let host_key = match host_key_pkcs8 {
            Some(der) => Some(
                ring::signature::Ed25519KeyPair::from_pkcs8(der)
                    .map_err(|e| format!("the SSH host key does not load: {e}"))?,
            ),
            None => None,
        };
        Ok(Secrets {
            hash_key: hmac::Key::new(hmac::HMAC_SHA256, hash_key),
            host_key,
        })
    }

    /// A keyed hash of a password: equal passwords tried on this host hash
    /// the same, and someone who mistypes a real password into a decoy does
    /// not leave it readable in the SOC.
    pub fn hash_password(&self, password: &[u8]) -> String {
        let tag = hmac::sign(&self.hash_key, password);
        hex::encode(&tag.as_ref()[..16])
    }
}

/// What one listener's handlers share.
pub struct Ctx {
    pub listener: Listener,
    /// The host name prompts and pages show.
    pub hostname: String,
    pub secrets: Arc<Secrets>,
}

/// Makes attacker text safe to keep: printable ASCII stays, everything else
/// (and the comma that separates list fields, and the backslash) becomes
/// `\xNN`, cut at `max` bytes of input.
pub fn printable(b: &[u8], max: usize) -> String {
    let mut s = String::with_capacity(b.len().min(max));
    for &c in b.iter().take(max) {
        if (0x20..0x7f).contains(&c) && c != b'\\' && c != b',' {
            s.push(c as char);
        } else {
            s.push_str(&format!("\\x{c:02x}"));
        }
    }
    if b.len() > max {
        s.push_str("...");
    }
    s
}

/// The record of one interaction, which becomes one event.
#[derive(Debug, Default)]
pub struct Interaction {
    /// Overrides the action the event gets (`login_attempt` with credentials,
    /// `probe` without).
    pub action: Option<&'static str>,
    pub usernames: Vec<String>,
    pub password_hashes: Vec<String>,
    pub password_lengths: Vec<usize>,
    /// Login attempts, counted whether or not a password came with them.
    pub attempts: u32,
    pub fields: BTreeMap<String, String>,
    /// Lines for `deception.commands`.
    pub commands: Vec<String>,
    /// What the event message says happened, after "<source> ".
    pub what: Option<String>,
    /// The client's address, for protocols that echo it back.
    pub peer: Option<IpAddr>,
    /// The client did not speak the protocol at all, so its first bytes are
    /// kept as `deception.payload`. Otherwise only the generic TCP decoy
    /// keeps them: the clear-text protocols carry passwords, which must
    /// never leave the host unhashed.
    pub unparsed: bool,
}

impl Interaction {
    pub fn set(&mut self, k: &str, v: impl Into<String>) {
        self.fields.insert(k.to_owned(), v.into());
    }

    /// Records a login attempt: the user name in the clear (cleaned), the
    /// password only as its keyed hash and length.
    pub fn credential(&mut self, secrets: &Secrets, user: &[u8], password: Option<&[u8]>) {
        self.attempts += 1;
        if self.usernames.len() < MAX_CREDENTIALS {
            let u = printable(user, 64);
            if !self.usernames.contains(&u) {
                self.usernames.push(u);
            }
        }
        if let Some(p) = password
            && self.password_hashes.len() < MAX_CREDENTIALS
        {
            self.password_hashes.push(secrets.hash_password(p));
            self.password_lengths.push(p.len());
        }
    }

    pub fn command(&mut self, line: &[u8]) {
        if self.commands.len() < 20 {
            self.commands.push(printable(line, 200));
        }
    }
}

/// A client connection with a byte cap and an idle timeout on every read.
pub struct Conn {
    stream: TcpStream,
    /// Bytes read but not yet consumed.
    buf: Vec<u8>,
    pos: usize,
    /// Everything read so far, up to [`PAYLOAD_KEEP`], for the event.
    pub first: Vec<u8>,
    pub bytes_in: usize,
    max_bytes: usize,
    idle: Duration,
}

fn capped() -> io::Error {
    io::Error::new(io::ErrorKind::QuotaExceeded, "byte cap reached")
}

impl Conn {
    pub fn new(stream: TcpStream, limits: &Limits) -> Conn {
        Conn {
            stream,
            buf: Vec::new(),
            pos: 0,
            first: Vec::new(),
            bytes_in: 0,
            max_bytes: limits.max_bytes,
            idle: limits.idle,
        }
    }

    /// Reads more from the socket into the buffer. `Ok(false)` at end of stream.
    async fn fill(&mut self) -> io::Result<bool> {
        if self.bytes_in >= self.max_bytes {
            return Err(capped());
        }
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        let room = (self.max_bytes - self.bytes_in).min(4096);
        let mut chunk = vec![0u8; room];
        let n = tokio::time::timeout(self.idle, self.stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
        if n == 0 {
            return Ok(false);
        }
        self.bytes_in += n;
        let keep = PAYLOAD_KEEP.saturating_sub(self.first.len()).min(n);
        self.first.extend_from_slice(&chunk[..keep]);
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(true)
    }

    /// One byte, or `None` at end of stream.
    pub async fn byte(&mut self) -> io::Result<Option<u8>> {
        if self.pos == self.buf.len() && !self.fill().await? {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    pub async fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut got = 0;
        while got < out.len() {
            if self.pos == self.buf.len() && !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let n = (self.buf.len() - self.pos).min(out.len() - got);
            out[got..got + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            got += n;
        }
        Ok(())
    }

    /// A line without its `\n` (and `\r`), at most `max` bytes; longer lines
    /// are cut and the rest of them skipped. `None` at end of stream.
    pub async fn line(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        loop {
            match self.byte().await? {
                None if out.is_empty() => return Ok(None),
                None => break,
                Some(b'\n') => break,
                Some(b) => {
                    if out.len() < max {
                        out.push(b);
                    }
                }
            }
        }
        if out.last() == Some(&b'\r') {
            out.pop();
        }
        Ok(Some(out))
    }

    /// Whatever arrives until the client stops, the caps hit or it is quiet.
    pub async fn drain(&mut self) {
        while let Ok(true) = self.fill().await {
            self.pos = self.buf.len();
        }
    }

    /// Bytes already buffered beyond what was consumed.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let rest = self.buf[self.pos..].to_vec();
        self.pos = self.buf.len();
        rest
    }

    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        tokio::time::timeout(self.idle, self.stream.write_all(data))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write stalled"))?
    }
}

/// Per-listener rate gate: at most `per_minute` events in a minute; the rest
/// are counted and the count rides on the next event that goes out.
pub struct Gate {
    per_minute: u32,
    state: Mutex<(Instant, u32, u64)>,
}

impl Gate {
    pub fn new(per_minute: u32) -> Gate {
        Gate {
            per_minute,
            state: Mutex::new((Instant::now(), 0, 0)),
        }
    }

    /// `Some(dropped since the last pass)` when an event may go out now.
    pub fn pass(&self, now: Instant) -> Option<u64> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now.duration_since(s.0) >= Duration::from_secs(60) {
            s.0 = now;
            s.1 = 0;
        }
        if s.1 >= self.per_minute {
            s.2 += 1;
            return None;
        }
        s.1 += 1;
        Some(std::mem::take(&mut s.2))
    }

    pub fn drop_one(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).2 += 1;
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The one event an interaction becomes.
pub fn interaction_event(
    ctx: &Ctx,
    it: Interaction,
    peer: SocketAddr,
    local: SocketAddr,
    conn: &Conn,
    elapsed: Duration,
    suppressed: u64,
) -> Event {
    let (first, bytes_in) = (conn.first.as_slice(), conn.bytes_in);
    let l = &ctx.listener;
    let (src, dst) = (canonical(peer.ip()), canonical(local.ip()));
    let action = it.action.unwrap_or(if it.attempts > 0 {
        "login_attempt"
    } else {
        "probe"
    });
    let what = it.what.clone().unwrap_or_else(|| match action {
        "login_attempt" => format!(
            "tried {} {} login{}{}",
            it.attempts,
            l.protocol.as_str().to_uppercase(),
            if it.attempts == 1 { "" } else { "s" },
            it.usernames
                .first()
                .map(|u| format!(" as {u}"))
                .unwrap_or_default()
        ),
        _ => format!("connected to the {} decoy", l.protocol.as_str()),
    });
    let mut e = events::event(
        &l.protocol.kind(),
        action,
        format!(
            "{src} {what} on decoy {} ({} port {})",
            l.name,
            l.protocol.as_str(),
            local.port()
        ),
    );
    e.severity = Severity::High;
    e.src_ip = Some(src.to_string());
    e.dst_ip = Some(dst.to_string());
    e.user = it.usernames.first().cloned();
    let f = &mut e.fields;
    let mut put = |k: &str, v: String| {
        f.insert(k.to_owned(), v);
    };
    put(field::LISTENER_ID, l.id.clone());
    put(field::LISTENER, l.name.clone());
    put(field::PROTOCOL, l.protocol.as_str().to_owned());
    put("network.transport", "tcp".into());
    put("network.direction", "inbound".into());
    put("source.port", peer.port().to_string());
    put("destination.port", local.port().to_string());
    put(
        "network.community_id",
        secops_core::community_id(6, src, peer.port(), dst, local.port()),
    );
    put(field::BYTES_IN, bytes_in.to_string());
    put(field::DURATION_MS, elapsed.as_millis().to_string());
    if !first.is_empty() && (l.protocol == Protocol::Tcp || it.unparsed) {
        let more = if bytes_in > first.len() { "..." } else { "" };
        put(field::PAYLOAD, printable(first, PAYLOAD_KEEP) + more);
    }
    if it.attempts > 0 {
        put(field::ATTEMPTS, it.attempts.to_string());
    }
    if !it.usernames.is_empty() {
        put(field::USERNAMES, it.usernames.join(","));
    }
    if !it.password_hashes.is_empty() {
        put(field::PASSWORD_HASHES, it.password_hashes.join(","));
        put(
            field::PASSWORD_LENGTHS,
            it.password_lengths
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    if !it.commands.is_empty() {
        put(field::COMMANDS, it.commands.join("\n"));
    }
    if suppressed > 0 {
        put(field::SUPPRESSED, suppressed.to_string());
    }
    for (k, v) in it.fields {
        f.insert(k, v);
    }
    e
}

/// Talks the listener's protocol on one connection.
async fn converse(proto: Protocol, conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) {
    let r = match proto {
        Protocol::Ssh => super::ssh::serve(conn, ctx, it).await,
        Protocol::Http => super::http::serve(conn, ctx, it).await,
        Protocol::Telnet => super::telnet::serve(conn, ctx, it).await,
        Protocol::Ftp => super::ftp::serve(conn, ctx, it).await,
        Protocol::Smb => super::smb::serve(conn, ctx, it).await,
        Protocol::Mysql => super::mysql::serve(conn, ctx, it).await,
        Protocol::Redis => super::redis::serve(conn, ctx, it).await,
        Protocol::Tcp => super::tcp::serve(conn, ctx, it).await,
    };
    if let Err(e) = r
        && !matches!(
            e.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::TimedOut
                | io::ErrorKind::QuotaExceeded
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
        )
    {
        it.set("deception.error", printable(e.to_string().as_bytes(), 120));
    }
}

async fn handle(
    stream: TcpStream,
    ctx: Arc<Ctx>,
    limits: Arc<Limits>,
    gate: Arc<Gate>,
    out: mpsc::Sender<Event>,
) {
    let started = Instant::now();
    let (Ok(peer), Ok(local)) = (stream.peer_addr(), stream.local_addr()) else {
        return;
    };
    let _ = stream.set_nodelay(true);
    let mut conn = Conn::new(stream, &limits);
    let mut it = Interaction {
        peer: Some(canonical(peer.ip())),
        ..Interaction::default()
    };
    let proto = ctx.listener.protocol;
    let finished =
        tokio::time::timeout(limits.session, converse(proto, &mut conn, &ctx, &mut it)).await;
    if finished.is_err() {
        it.set("deception.timed_out", "true");
    }
    let Some(suppressed) = gate.pass(Instant::now()) else {
        return;
    };
    let e = interaction_event(&ctx, it, peer, local, &conn, started.elapsed(), suppressed);
    if out.try_send(e).is_err() {
        gate.drop_one();
    }
}

/// Serves one listener until the task is dropped: each connection is one
/// task under the connection cap, and becomes one event on `out`.
pub async fn serve(
    listener: TcpListener,
    ctx: Arc<Ctx>,
    limits: Arc<Limits>,
    out: mpsc::Sender<Event>,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let gate = Arc::new(Gate::new(limits.events_per_minute));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                // Out of descriptors and the like: back off instead of spinning.
                tracing::warn!(error = %e, "decoy accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            gate.drop_one();
            drop(stream);
            continue;
        };
        let (ctx, limits, gate, out) = (ctx.clone(), limits.clone(), gate.clone(), out.clone());
        tokio::spawn(async move {
            handle(stream, ctx, limits, gate, out).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
pub mod testing {
    //! Starts a listener on a loopback port for the protocol tests.

    use super::*;

    pub fn secrets() -> Arc<Secrets> {
        let rng = ring::rand::SystemRandom::new();
        let pk = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Arc::new(Secrets::new(b"test-hash-key", Some(pk.as_ref())).unwrap())
    }

    pub fn limits() -> Limits {
        Limits {
            max_connections: 4,
            max_bytes: 16 * 1024,
            idle: Duration::from_secs(5),
            session: Duration::from_secs(20),
            events_per_minute: 60,
        }
    }

    /// A running decoy on 127.0.0.1 and the receiving end of its events.
    pub async fn start(
        protocol: Protocol,
        banner: Option<&str>,
        limits: Limits,
    ) -> (SocketAddr, mpsc::Receiver<Event>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ctx = Arc::new(Ctx {
            listener: Listener {
                id: "lst-1".into(),
                name: format!("{}-decoy", protocol.as_str()),
                protocol,
                bind: "127.0.0.1".into(),
                port: addr.port(),
                banner: banner.map(str::to_owned),
                hostname: Some("nas01".into()),
            },
            hostname: "nas01".into(),
            secrets: secrets(),
        });
        let (tx, rx) = mpsc::channel(100);
        tokio::spawn(serve(l, ctx, Arc::new(limits), tx));
        (addr, rx)
    }

    /// The next event, failing the test after ten seconds.
    pub async fn next(rx: &mut mpsc::Receiver<Event>) -> Event {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("no event within ten seconds")
            .expect("the listener stopped")
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn attacker_text_is_kept_printable_and_list_safe() {
        assert_eq!(printable(b"root", 64), "root");
        assert_eq!(printable(b"a,b\\c\x00\xff", 64), "a\\x2cb\\x5cc\\x00\\xff");
        assert_eq!(printable(b"abcdef", 3), "abc...");
    }

    #[test]
    fn the_gate_counts_what_it_drops_and_reports_it_once() {
        let g = Gate::new(2);
        let t = Instant::now();
        assert_eq!(g.pass(t), Some(0));
        assert_eq!(g.pass(t), Some(0));
        assert_eq!(g.pass(t), None);
        g.drop_one();
        let later = t + Duration::from_secs(61);
        assert_eq!(g.pass(later), Some(2));
        assert_eq!(g.pass(later), Some(0));
    }

    #[test]
    fn passwords_are_hashed_with_the_key_and_never_kept() {
        let s = secrets();
        let mut it = Interaction::default();
        it.credential(&s, b"admin", Some(b"hunter2"));
        it.credential(&s, b"admin", Some(b"hunter2"));
        assert_eq!(it.attempts, 2);
        assert_eq!(it.usernames, vec!["admin"]);
        assert_eq!(it.password_hashes[0], it.password_hashes[1]);
        assert_eq!(it.password_hashes[0].len(), 32);
        assert!(!it.password_hashes[0].contains("hunter2"));
        let other = Secrets::new(b"another-key", None).unwrap();
        assert_ne!(other.hash_password(b"hunter2"), it.password_hashes[0]);
    }

    #[tokio::test]
    async fn the_connection_cap_drops_extra_clients_and_the_count_reaches_the_next_event() {
        let mut lim = limits();
        lim.max_connections = 1;
        lim.idle = Duration::from_millis(1500);
        let (addr, mut rx) = start(Protocol::Tcp, None, lim).await;
        let mut first = tokio::net::TcpStream::connect(addr).await.unwrap();
        first.write_all(b"hello").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The slot is taken: this one is closed at once without an event.
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(3), second.read(&mut b))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0);
        drop(first);
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.tcp");
        assert_eq!(e.get(field::SUPPRESSED).as_deref(), Some("1"));
        assert_eq!(e.get(field::PAYLOAD).as_deref(), Some("hello"));
    }
}
