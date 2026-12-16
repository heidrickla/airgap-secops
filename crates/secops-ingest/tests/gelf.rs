use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use secops_core::Severity;
use secops_ingest::gelf::{Reassembler, decode_payload, event_from_gelf};
use secops_ingest::{GelfConfig, spawn_gelf_tcp, spawn_gelf_udp};
use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::timeout;

const DOC: &str = r#"{"version":"1.1","host":"app1","short_message":"disk almost full","full_message":"disk almost full on /var","timestamp":1765707131.5,"level":4,"facility":"storage","_application_name":"monitor","_mount":"/var","_nested":{"a":1}}"#;

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn chunk(id: u8, seq: u8, count: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x1e, 0x0f, id, 1, 2, 3, 4, 5, 6, 7, seq, count];
    v.extend_from_slice(payload);
    v
}

fn cfg() -> GelfConfig {
    GelfConfig::default()
}

#[test]
fn gelf_document_maps_to_an_event() {
    let ev = event_from_gelf(DOC.as_bytes(), None, OffsetDateTime::now_utc()).unwrap();
    assert_eq!(ev.source, "gelf");
    assert_eq!(ev.host, "app1");
    assert_eq!(ev.message, "disk almost full");
    assert_eq!(ev.severity, Severity::Medium);
    assert_eq!(ev.time.unix_timestamp(), 1765707131);
    assert_eq!(ev.process.as_deref(), Some("monitor"));
    assert_eq!(ev.fields.get("mount").map(String::as_str), Some("/var"));
    assert_eq!(ev.fields.get("nested.a").map(String::as_str), Some("1"));
    assert_eq!(
        ev.fields.get("full_message").map(String::as_str),
        Some("disk almost full on /var")
    );
}

#[test]
fn gelf_without_host_uses_the_peer() {
    let ev = event_from_gelf(
        br#"{"short_message":"x"}"#,
        Some("10.1.1.1".parse().unwrap()),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    assert_eq!(ev.host, "10.1.1.1");
}

#[test]
fn bad_gelf_is_an_error_not_a_panic() {
    assert!(event_from_gelf(b"not json", None, OffsetDateTime::now_utc()).is_err());
    assert!(event_from_gelf(b"[1,2]", None, OffsetDateTime::now_utc()).is_err());
}

#[test]
fn decode_handles_plain_gzip_and_zlib() {
    assert_eq!(
        decode_payload(DOC.as_bytes(), 1 << 20).unwrap(),
        DOC.as_bytes()
    );
    assert_eq!(
        decode_payload(&gzip(DOC.as_bytes()), 1 << 20).unwrap(),
        DOC.as_bytes()
    );
    assert_eq!(
        decode_payload(&zlib(DOC.as_bytes()), 1 << 20).unwrap(),
        DOC.as_bytes()
    );
}

#[test]
fn decompression_bomb_is_refused() {
    let bomb = gzip(&vec![b'a'; 10 * 1024 * 1024]);
    assert!(bomb.len() < 100 * 1024);
    assert!(decode_payload(&bomb, 64 * 1024).is_err());
}

#[test]
fn corrupt_gzip_is_an_error() {
    let mut bad = gzip(DOC.as_bytes());
    bad.truncate(bad.len() / 2);
    assert!(decode_payload(&bad, 1 << 20).is_err());
}

#[test]
fn whole_datagram_passes_through_the_reassembler() {
    let mut r = Reassembler::new(cfg());
    let out = r.add(DOC.as_bytes(), Instant::now()).unwrap();
    assert_eq!(out.as_deref(), Some(DOC.as_bytes()));
}

#[test]
fn chunks_reassemble_in_any_order() {
    let payload = gzip(DOC.as_bytes());
    let third = payload.len() / 3;
    let parts = [
        &payload[..third],
        &payload[third..2 * third],
        &payload[2 * third..],
    ];
    let mut r = Reassembler::new(cfg());
    let now = Instant::now();
    assert!(r.add(&chunk(1, 2, 3, parts[2]), now).unwrap().is_none());
    assert!(r.add(&chunk(1, 0, 3, parts[0]), now).unwrap().is_none());
    // A repeated chunk changes nothing.
    assert!(r.add(&chunk(1, 0, 3, parts[0]), now).unwrap().is_none());
    let whole = r.add(&chunk(1, 1, 3, parts[1]), now).unwrap().unwrap();
    assert_eq!(whole, payload);
    assert_eq!(r.pending(), 0);
    let json = decode_payload(&whole, 1 << 20).unwrap();
    assert_eq!(json, DOC.as_bytes());
}

#[test]
fn interleaved_messages_do_not_mix() {
    let mut r = Reassembler::new(cfg());
    let now = Instant::now();
    assert!(r.add(&chunk(1, 0, 2, b"AA"), now).unwrap().is_none());
    assert!(r.add(&chunk(2, 0, 2, b"XX"), now).unwrap().is_none());
    assert_eq!(
        r.add(&chunk(2, 1, 2, b"YY"), now).unwrap().unwrap(),
        b"XXYY"
    );
    assert_eq!(
        r.add(&chunk(1, 1, 2, b"BB"), now).unwrap().unwrap(),
        b"AABB"
    );
}

#[test]
fn incomplete_messages_expire() {
    let mut r = Reassembler::new(GelfConfig {
        chunk_timeout: Duration::from_secs(5),
        ..cfg()
    });
    let t0 = Instant::now();
    r.add(&chunk(1, 0, 2, b"AA"), t0).unwrap();
    assert_eq!(r.pending(), 1);
    // The late second chunk finds nothing to join and starts a new, incomplete set.
    let t1 = t0 + Duration::from_secs(6);
    assert!(r.add(&chunk(1, 1, 2, b"BB"), t1).unwrap().is_none());
    assert_eq!(r.pending(), 1);
}

#[test]
fn chunk_limits_are_enforced() {
    let mut r = Reassembler::new(GelfConfig {
        max_chunks: 4,
        max_pending: 2,
        max_message_size: 10,
        ..cfg()
    });
    let now = Instant::now();
    assert!(
        r.add(&chunk(1, 0, 5, b"a"), now).is_err(),
        "too many chunks"
    );
    assert!(
        r.add(&chunk(1, 3, 2, b"a"), now).is_err(),
        "seq beyond count"
    );
    assert!(r.add(&chunk(1, 0, 0, b"a"), now).is_err(), "zero count");
    assert!(r.add(&[0x1e, 0x0f, 1], now).is_err(), "truncated header");
    r.add(&chunk(1, 0, 2, b"a"), now).unwrap();
    r.add(&chunk(2, 0, 2, b"a"), now).unwrap();
    assert!(
        r.add(&chunk(3, 0, 2, b"a"), now).is_err(),
        "too many pending messages"
    );
    assert!(r.add(&chunk(1, 1, 3, b"a"), now).is_err(), "count changed");
    assert!(
        r.add(&chunk(2, 1, 2, &[b'z'; 20]), now).is_err(),
        "message too large"
    );
    // Both rejected sets were dropped, so nothing is left holding memory.
    assert_eq!(r.pending(), 0);
}

fn any_addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[tokio::test]
async fn udp_listener_takes_plain_compressed_and_chunked_messages() {
    let (tx, mut rx) = mpsc::channel(16);
    let l = spawn_gelf_udp(any_addr(), tx, cfg()).await.unwrap();
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(DOC.as_bytes(), l.local_addr).await.unwrap();
    sock.send_to(&gzip(DOC.as_bytes()), l.local_addr)
        .await
        .unwrap();
    let z = zlib(DOC.as_bytes());
    let (a, b) = z.split_at(z.len() / 2);
    sock.send_to(&chunk(9, 1, 2, b), l.local_addr)
        .await
        .unwrap();
    sock.send_to(&chunk(9, 0, 2, a), l.local_addr)
        .await
        .unwrap();
    for _ in 0..3 {
        let ev = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.message, "disk almost full");
    }
    sock.send_to(b"garbage", l.local_addr).await.unwrap();
    for _ in 0..50 {
        if l.stats.snapshot().errors == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let s = l.stats.snapshot();
    assert_eq!((s.events, s.errors), (3, 1));
}

#[tokio::test]
async fn tcp_listener_splits_on_null_bytes() {
    let (tx, mut rx) = mpsc::channel(16);
    let l = spawn_gelf_tcp(any_addr(), tx, cfg()).await.unwrap();
    let mut c = tokio::net::TcpStream::connect(l.local_addr).await.unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(DOC.as_bytes());
    wire.push(0);
    wire.extend_from_slice(br#"{"host":"h2","short_message":"second"}"#);
    wire.push(0);
    c.write_all(&wire[..40]).await.unwrap();
    c.write_all(&wire[40..]).await.unwrap();
    let a = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let b = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.message, "disk almost full");
    assert_eq!(b.host, "h2");
    assert_eq!(l.stats.snapshot().events, 2);
}

#[tokio::test]
async fn tcp_listener_closes_on_an_oversize_message() {
    let (tx, _rx) = mpsc::channel(16);
    let l = spawn_gelf_tcp(
        any_addr(),
        tx,
        GelfConfig {
            max_message_size: 128,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let mut c = tokio::net::TcpStream::connect(l.local_addr).await.unwrap();
    c.write_all(&[b'{'; 1000]).await.unwrap();
    let mut buf = [0u8; 4];
    let n = timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read(&mut c, &mut buf),
    )
    .await
    .unwrap()
    .unwrap_or(0);
    assert_eq!(n, 0);
    assert_eq!(l.stats.snapshot().errors, 1);
}
