use proptest::prelude::*;
use secops_core::Severity;
use secops_ingest::syslog::{FrameError, Framer, parse_syslog};
use secops_ingest::{ListenerConfig, Processor, spawn_syslog_tcp, spawn_syslog_udp};
use std::net::SocketAddr;
use time::macros::datetime;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::{Duration, timeout};

const NOW: time::OffsetDateTime = datetime!(2026-12-14 10:12:11 UTC);

#[test]
fn rfc3164_with_pid() {
    let m = parse_syslog(
        b"<38>Dec 14 10:12:11 web1 sshd[1234]: Accepted password for bob from 10.0.0.5 port 22 ssh2",
        NOW,
    );
    assert_eq!(m.facility, Some(4));
    assert_eq!(m.severity, Some(6));
    assert_eq!(m.host.as_deref(), Some("web1"));
    assert_eq!(m.app.as_deref(), Some("sshd"));
    assert_eq!(m.pid.as_deref(), Some("1234"));
    assert_eq!(
        m.message,
        "Accepted password for bob from 10.0.0.5 port 22 ssh2"
    );
    assert_eq!(m.time, Some(datetime!(2026-12-14 10:12:11 UTC)));
}

#[test]
fn rfc3164_space_padded_day_and_no_pid() {
    let m = parse_syslog(
        b"<13>Dec  4 01:02:03 gw kernel: [nft-drop] IN=eth0 SRC=1.2.3.4",
        NOW,
    );
    assert_eq!(m.time, Some(datetime!(2026-12-04 01:02:03 UTC)));
    assert_eq!(m.app.as_deref(), Some("kernel"));
    assert_eq!(m.pid, None);
}

#[test]
fn rfc3164_december_line_read_in_january_is_last_year() {
    let jan = datetime!(2027-01-01 00:00:30 UTC);
    let m = parse_syslog(b"<13>Dec 31 23:59:59 h app: x", jan);
    assert_eq!(m.time, Some(datetime!(2026-12-31 23:59:59 UTC)));
}

#[test]
fn rfc3164_without_timestamp_or_host() {
    let m = parse_syslog(
        b"<30>sudo: bob : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls",
        NOW,
    );
    assert_eq!(m.time, None);
    assert_eq!(m.host, None);
    assert_eq!(m.app.as_deref(), Some("sudo"));
    assert!(m.message.starts_with("bob : TTY"));
}

#[test]
fn rsyslog_iso_timestamp_with_3164_body() {
    let m = parse_syslog(
        b"<34>2026-12-14T10:12:11.123456+01:00 db1 sshd[9]: Failed password for root from 1.2.3.4 port 5 ssh2",
        NOW,
    );
    assert_eq!(m.host.as_deref(), Some("db1"));
    assert_eq!(m.app.as_deref(), Some("sshd"));
    assert_eq!(m.time.map(|t| t.hour()), Some(10));
    assert_eq!(m.time.map(|t| t.offset().whole_hours()), Some(1));
}

#[test]
fn rfc5424_with_structured_data() {
    let raw = b"<165>1 2026-12-14T10:12:11.003Z mail1 postfix 2112 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App\" note=\"a \\\"q\\\" b\"][meta seq=\"7\"] BOM-less message body";
    let m = parse_syslog(raw, NOW);
    assert_eq!(m.facility, Some(20));
    assert_eq!(m.severity, Some(5));
    assert_eq!(m.host.as_deref(), Some("mail1"));
    assert_eq!(m.app.as_deref(), Some("postfix"));
    assert_eq!(m.pid.as_deref(), Some("2112"));
    assert_eq!(m.msgid.as_deref(), Some("ID47"));
    assert_eq!(
        m.sd.get("exampleSDID@32473.iut").map(String::as_str),
        Some("3")
    );
    assert_eq!(
        m.sd.get("exampleSDID@32473.note").map(String::as_str),
        Some("a \"q\" b")
    );
    assert_eq!(m.sd.get("meta.seq").map(String::as_str), Some("7"));
    assert_eq!(m.message, "BOM-less message body");
}

#[test]
fn rfc5424_nil_fields_and_no_structured_data() {
    let m = parse_syslog(b"<14>1 - - - - - - hello", NOW);
    assert_eq!(m.host, None);
    assert_eq!(m.app, None);
    assert_eq!(m.time, None);
    assert_eq!(m.message, "hello");
}

#[test]
fn rfc5424_with_utf8_bom_and_empty_body() {
    let m = parse_syslog(
        "<14>1 2026-12-14T10:12:11Z h a - - - \u{feff}caf\u{e9}".as_bytes(),
        NOW,
    );
    assert_eq!(m.message, "caf\u{e9}");
    let m = parse_syslog(b"<14>1 2026-12-14T10:12:11Z h a - - -", NOW);
    assert_eq!(m.message, "");
}

#[test]
fn text_that_is_not_syslog_is_kept_whole() {
    let m = parse_syslog(b"just some text", NOW);
    assert_eq!(m.message, "just some text");
    assert_eq!(m.facility, None);
    let m = parse_syslog(b"<999>weird", NOW);
    assert_eq!(m.facility, None);
    assert_eq!(m.message, "<999>weird");
}

#[test]
fn invalid_utf8_is_replaced_not_rejected() {
    let m = parse_syslog(b"<13>Dec 14 10:12:11 h app: bad \xff\xfe bytes", NOW);
    assert!(m.message.contains("bad"));
}

#[test]
fn event_takes_severity_host_and_process() {
    let ev = parse_syslog(b"<35>Dec 14 10:12:11 web1 sshd[7]: boom", NOW)
        .into_event(Some("10.9.9.9".parse().unwrap()), NOW);
    assert_eq!(ev.source, "syslog");
    assert_eq!(ev.host, "web1");
    assert_eq!(ev.severity, Severity::High);
    assert_eq!(ev.process.as_deref(), Some("sshd"));
    assert_eq!(ev.fields.get("process.pid").map(String::as_str), Some("7"));
    assert_eq!(
        ev.fields.get("syslog.facility").map(String::as_str),
        Some("auth")
    );
    // No host in the message: the sender's address stands in.
    let ev = parse_syslog(b"<13>app: hi", NOW).into_event(Some("10.9.9.9".parse().unwrap()), NOW);
    assert_eq!(ev.host, "10.9.9.9");
}

#[test]
fn octet_counted_frame_split_across_reads() {
    let mut f = Framer::new(1024);
    assert!(f.push(b"10 <13>hel").unwrap().is_empty());
    assert_eq!(f.push(b"lo\n").unwrap(), vec![b"<13>hello\n".to_vec()]);
}

#[test]
fn octet_counting_frames_are_exact() {
    let mut f = Framer::new(1024);
    let msg = "<13>one two";
    let wire = format!("{} {}{} {}", msg.len(), msg, 5, "<1>ab");
    let frames = f.push(wire.as_bytes()).unwrap();
    assert_eq!(frames, vec![msg.as_bytes().to_vec(), b"<1>ab".to_vec()]);
}

#[test]
fn octet_counting_may_contain_newlines() {
    let mut f = Framer::new(1024);
    let msg = "<13>line1\nline2";
    let frames = f.push(format!("{} {}", msg.len(), msg).as_bytes()).unwrap();
    assert_eq!(frames, vec![msg.as_bytes().to_vec()]);
}

#[test]
fn newline_framing_with_crlf_and_blank_lines() {
    let mut f = Framer::new(1024);
    let frames = f.push(b"<13>a\r\n\n<13>b\n<13>c").unwrap();
    assert_eq!(frames, vec![b"<13>a".to_vec(), b"<13>b".to_vec()]);
    // The unterminated tail completes on the next read.
    assert_eq!(f.push(b"d\n").unwrap(), vec![b"<13>cd".to_vec()]);
}

#[test]
fn byte_at_a_time_gives_the_same_frames() {
    let wire = b"13 <13>octet one<13>newline two\n";
    let mut f = Framer::new(1024);
    let mut frames = Vec::new();
    for b in wire {
        frames.extend(f.push(&[*b]).unwrap());
    }
    assert_eq!(
        frames,
        vec![b"<13>octet one".to_vec(), b"<13>newline two".to_vec()]
    );
}

#[test]
fn oversize_frames_are_refused() {
    let mut f = Framer::new(16);
    assert_eq!(f.push(b"999999 x").unwrap_err(), FrameError::Oversize);
    let mut f = Framer::new(16);
    assert_eq!(f.push(&[b'a'; 64]).unwrap_err(), FrameError::Oversize);
}

fn any_addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[tokio::test]
async fn udp_listener_delivers_events_and_counts_them() {
    let (tx, mut rx) = mpsc::channel(16);
    let l = spawn_syslog_udp(any_addr(), tx, ListenerConfig::default())
        .await
        .unwrap();
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(b"<38>Dec 14 10:12:11 web1 sshd[1]: hello", l.local_addr)
        .await
        .unwrap();
    let ev = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.host, "web1");
    assert_eq!(ev.message, "hello");
    assert_eq!(l.stats.snapshot().events, 1);
}

#[tokio::test]
async fn udp_listener_counts_oversize_datagrams_as_errors() {
    let (tx, mut rx) = mpsc::channel(16);
    let cfg = ListenerConfig {
        max_message_size: 64,
        ..Default::default()
    };
    let l = spawn_syslog_udp(any_addr(), tx, cfg).await.unwrap();
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&[b'x'; 200], l.local_addr).await.unwrap();
    sock.send_to(b"<13>ok", l.local_addr).await.unwrap();
    let ev = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.message, "ok");
    let s = l.stats.snapshot();
    assert_eq!((s.events, s.errors), (1, 1));
}

#[tokio::test]
async fn tcp_listener_handles_both_framings_on_one_connection() {
    let (tx, mut rx) = mpsc::channel(16);
    let l = spawn_syslog_tcp(any_addr(), tx, ListenerConfig::default())
        .await
        .unwrap();
    let mut c = tokio::net::TcpStream::connect(l.local_addr).await.unwrap();
    c.write_all(b"<13>newline framed\n10 <13>octets")
        .await
        .unwrap();
    let a = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let b = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.message, "newline framed");
    assert_eq!(b.message, "octets");
    assert_eq!(l.stats.snapshot().events, 2);
}

#[tokio::test]
async fn tcp_listener_drops_a_connection_that_sends_an_oversize_frame() {
    let (tx, mut rx) = mpsc::channel(16);
    let cfg = ListenerConfig {
        max_message_size: 32,
        ..Default::default()
    };
    let l = spawn_syslog_tcp(any_addr(), tx, cfg).await.unwrap();
    let mut c = tokio::net::TcpStream::connect(l.local_addr).await.unwrap();
    c.write_all(&[b'a'; 100]).await.unwrap();
    // The server closes: a read returns zero bytes instead of hanging.
    let mut buf = [0u8; 8];
    let n = timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read(&mut c, &mut buf),
    )
    .await
    .unwrap()
    .unwrap_or(0);
    assert_eq!(n, 0);
    assert_eq!(l.stats.snapshot().errors, 1);
    assert!(rx.try_recv().is_err());
}

proptest! {
    #[test]
    fn syslog_parser_never_panics_on_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_syslog(&data, NOW);
    }

    #[test]
    fn syslog_parser_never_panics_on_syslog_shaped_text(
        pri in 0u32..400,
        tail in "\\PC{0,200}",
        shape in 0usize..4,
    ) {
        let raw = match shape {
            0 => format!("<{pri}>{tail}"),
            1 => format!("<{pri}>1 {tail}"),
            2 => format!("<{pri}>Dec 14 10:12:11 {tail}"),
            _ => format!("<{pri}>1 2026-12-14T10:12:11Z h a p m [{tail}"),
        };
        let m = parse_syslog(raw.as_bytes(), NOW);
        let _ = m.into_event(None, NOW);
    }

    #[test]
    fn whole_chain_never_panics(msg in "\\PC{0,300}", prog in "[a-zA-Z-]{0,12}") {
        let mut ev = secops_core::Event::new("syslog", "h", &msg);
        ev.process = Some(prog);
        let _ = Processor::default().process(ev);
    }

    #[test]
    fn framer_never_panics_and_never_exceeds_limit(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..16),
    ) {
        let mut f = Framer::new(40);
        for c in chunks {
            match f.push(&c) {
                Ok(frames) => prop_assert!(frames.iter().all(|fr| fr.len() <= 40)),
                Err(_) => break,
            }
        }
    }
}
