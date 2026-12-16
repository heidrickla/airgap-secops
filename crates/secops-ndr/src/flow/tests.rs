use super::*;
use crate::decode::LINKTYPE_ETHERNET;
use crate::decode::build::*;
use crate::proto::{dhcp, dns, ssh, tls};
use base64::Engine as _;
use proptest::prelude::*;

const T0: i64 = 1_800_000_000 * NS;

struct Wire {
    eng: Engine,
    t: i64,
}

impl Wire {
    fn new() -> Self {
        Wire {
            eng: Engine::new(FlowConfig::default(), "sensor1", "sensor"),
            t: T0,
        }
    }
    fn send(&mut self, frame: &[u8]) -> Option<Arc<str>> {
        self.t += 1_000_000;
        self.eng
            .process(self.t, LINKTYPE_ETHERNET, frame, frame.len())
    }
    fn events(&mut self) -> Vec<Event> {
        self.eng.flush();
        self.eng.drain()
    }
}

fn kinds(evs: &[Event]) -> Vec<&str> {
    evs.iter().map(|e| e.kind.as_str()).collect()
}

fn get<'a>(e: &'a Event, k: &str) -> &'a str {
    e.fields.get(k).map_or("", String::as_str)
}

fn one<'a>(evs: &'a [Event], kind: &str) -> &'a Event {
    let found: Vec<&Event> = evs.iter().filter(|e| e.kind == kind).collect();
    assert_eq!(found.len(), 1, "{kind} in {:?}", kinds(evs));
    found[0]
}

const C: (&str, u16) = ("10.0.0.5", 51000);
const S: (&str, u16) = ("93.184.216.34", 443);

/// A full TCP conversation: handshake, client data, server data, FINs.
fn conversation(w: &mut Wire, c: (&str, u16), s: (&str, u16), client: &[&[u8]], server: &[&[u8]]) {
    let (mut cs, mut ss) = (1000u32, 5000u32);
    w.send(&tcp4(c, s, cs, 0, TCP_SYN, b""));
    w.send(&tcp4(s, c, ss, cs + 1, TCP_SYN | TCP_ACK, b""));
    cs += 1;
    ss += 1;
    w.send(&tcp4(c, s, cs, ss, TCP_ACK, b""));
    for (i, part) in client.iter().enumerate() {
        w.send(&tcp4(c, s, cs, ss, TCP_ACK, part));
        cs += part.len() as u32;
        if let Some(reply) = server.get(i) {
            w.send(&tcp4(s, c, ss, cs, TCP_ACK, reply));
            ss += reply.len() as u32;
        }
    }
    for reply in server.iter().skip(client.len()) {
        w.send(&tcp4(s, c, ss, cs, TCP_ACK, reply));
        ss += reply.len() as u32;
    }
    w.send(&tcp4(c, s, cs, ss, TCP_FIN | TCP_ACK, b""));
    w.send(&tcp4(s, c, ss, cs + 1, TCP_FIN | TCP_ACK, b""));
    w.send(&tcp4(c, s, cs + 1, ss + 1, TCP_ACK, b""));
}

#[test]
fn tls_handshake_gives_fingerprints_certificate_and_an_sf_connection() {
    let key = rcgen::generate_simple_self_signed(vec!["self.example".into()]).unwrap();
    let der = key.cert.der().to_vec();
    let mut server = tls::build::server_hello(false);
    server.extend(tls::build::certificate(&der));
    let mut w = Wire::new();
    let ch = tls::build::client_hello(Some("self.example"));
    // The ClientHello arrives in two segments.
    conversation(&mut w, C, S, &[&ch[..30], &ch[30..]], &[b"", &server]);
    let evs = w.events();
    let t = one(&evs, "ndr.tls");
    assert_eq!(get(t, "tls.client.server_name"), "self.example");
    assert_eq!(
        get(t, "tls.client.ja4"),
        "t13d1516h2_8daaf6152771_e5627efa2ab1"
    );
    assert_eq!(get(t, "tls.version"), "1.2");
    assert_eq!(get(t, "tls.server.self_signed"), "true");
    assert_eq!(get(t, "tls.server.x509.alternative_names"), "self.example");
    assert_eq!(get(t, "tls.server.x509.sha256").len(), 64);
    assert!(get(t, "tls.server.ja4s").starts_with("t1202h1_c02f_"));
    assert_eq!(get(t, "tls.next_protocol"), "http/1.1");
    let c = one(&evs, "ndr.conn");
    let cid = secops_core::community_id(6, C.0.parse().unwrap(), C.1, S.0.parse().unwrap(), S.1);
    assert_eq!(get(c, "network.community_id"), cid);
    assert_eq!(get(t, "network.community_id"), cid);
    assert_eq!(get(c, "conn.uid"), get(t, "conn.uid"));
    assert_eq!(get(c, "conn.state"), "SF");
    assert_eq!(get(c, "network.protocol"), "tls");
    assert_eq!(get(c, "source.mac"), "02:00:00:00:00:0a");
    assert_eq!(get(c, "source.port"), "51000");
    assert_eq!(c.src_ip.as_deref(), Some(C.0));
    assert!(get(c, "network.bytes_out").parse::<u64>().unwrap() > ch.len() as u64);
    assert_eq!(get(c, "network.packets_out"), "6");
    assert_eq!(get(c, "network.packets_in"), "4");
    // Exactly the contract's fields.
    let mut keys: Vec<&str> = c.fields.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "conn.duration_ms",
            "conn.state",
            "conn.uid",
            "destination.mac",
            "destination.port",
            "network.bytes_in",
            "network.bytes_out",
            "network.community_id",
            "network.packets_in",
            "network.packets_out",
            "network.protocol",
            "network.transport",
            "source.mac",
            "source.port"
        ]
    );
    assert_eq!(c.source, "sensor");
    assert_eq!(c.host, "sensor1");
}

#[test]
fn http_keep_alive_and_basic_auth_flag_without_the_secret() {
    let auth = base64::engine::general_purpose::STANDARD.encode("bob:s3cret-pass");
    let req = format!(
        "GET /admin?x=1 HTTP/1.1\r\nHost: nas.example\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0)\r\nAuthorization: Basic {auth}\r\n\r\n"
    );
    let mut w = Wire::new();
    conversation(
        &mut w,
        ("10.0.0.5", 40000),
        ("10.0.0.9", 80),
        &[
            req.as_bytes(),
            b"GET /b HTTP/1.1\r\nHost: nas.example\r\n\r\n",
        ],
        &[
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ],
    );
    let evs = w.events();
    let http: Vec<&Event> = evs.iter().filter(|e| e.kind == "ndr.http").collect();
    assert_eq!(http.len(), 2);
    assert_eq!(get(http[0], "url.path"), "/admin");
    assert_eq!(get(http[0], "url.query"), "x=1");
    assert_eq!(get(http[0], "http.response.status_code"), "401");
    assert_eq!(get(http[0], "http.request.auth"), "basic");
    assert_eq!(http[0].user.as_deref(), Some("bob"));
    assert_eq!(get(http[1], "http.response.body.bytes"), "2");
    let n = one(&evs, "ndr.notice");
    assert_eq!(get(n, "notice.name"), "cleartext-credentials");
    assert_eq!(get(n, "credential.protocol"), "http-basic");
    let all = serde_json::to_string(&evs).unwrap();
    assert!(
        !all.contains("s3cret") && !all.contains(&auth),
        "the secret leaked"
    );
}

#[test]
fn dns_queries_pair_with_responses_and_unanswered_ones_are_kept() {
    let mut w = Wire::new();
    let c = ("10.0.0.5", 53001);
    let r = ("10.0.0.1", 53);
    w.send(&udp4(
        c,
        r,
        &dns::build::message(1, "a.example", 1, false, 0, &[]),
    ));
    w.send(&udp4(
        c,
        r,
        &dns::build::message(2, "b.example", 28, false, 0, &[]),
    ));
    w.send(&udp4(
        r,
        c,
        &dns::build::message(1, "a.example", 1, true, 0, &[[1, 2, 3, 4], [5, 6, 7, 8]]),
    ));
    let evs = w.events();
    let d: Vec<&Event> = evs.iter().filter(|e| e.kind == "ndr.dns").collect();
    assert_eq!(d.len(), 2);
    assert_eq!(get(d[0], "dns.question.name"), "a.example");
    assert_eq!(get(d[0], "dns.answers"), "1.2.3.4,5.6.7.8");
    assert_eq!(get(d[0], "dns.response_code"), "NOERROR");
    assert_eq!(get(d[0], "dns.ttl"), "3600");
    assert_eq!(get(d[1], "dns.question.type"), "AAAA");
    assert_eq!(get(d[1], "dns.response_code"), "");
    let conn = one(&evs, "ndr.conn");
    assert_eq!(get(conn, "conn.state"), "SF");
    assert_eq!(get(conn, "network.protocol"), "dns");
}

#[test]
fn dns_over_tcp_reads_length_prefixed_messages() {
    let q = dns::build::message(5, "tcp.example", 16, false, 0, &[]);
    let r = dns::build::message(5, "tcp.example", 16, true, 3, &[]);
    let pre = |m: &[u8]| {
        let mut v = (m.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(m);
        v
    };
    let mut w = Wire::new();
    conversation(
        &mut w,
        ("10.0.0.5", 40001),
        ("10.0.0.1", 53),
        &[&pre(&q)],
        &[&pre(&r)],
    );
    let evs = w.events();
    let d = one(&evs, "ndr.dns");
    assert_eq!(get(d, "dns.response_code"), "NXDOMAIN");
    assert_eq!(get(d, "network.transport"), "tcp");
}

#[test]
fn connection_states() {
    let state = |frames: Vec<Vec<u8>>| {
        let mut w = Wire::new();
        for f in frames {
            w.send(&f);
        }
        let evs = w.events();
        get(one(&evs, "ndr.conn"), "conn.state").to_owned()
    };
    let (c, s) = (("10.0.0.5", 41000), ("10.0.0.9", 22));
    assert_eq!(state(vec![tcp4(c, s, 1, 0, TCP_SYN, b"")]), "S0");
    assert_eq!(
        state(vec![
            tcp4(c, s, 1, 0, TCP_SYN, b""),
            tcp4(s, c, 0, 2, TCP_RST | TCP_ACK, b"")
        ]),
        "REJ"
    );
    assert_eq!(
        state(vec![
            tcp4(c, s, 1, 0, TCP_SYN, b""),
            tcp4(s, c, 9, 2, TCP_SYN | TCP_ACK, b""),
            tcp4(c, s, 2, 10, TCP_ACK, b"x")
        ]),
        "S1"
    );
    assert_eq!(
        state(vec![
            tcp4(c, s, 1, 0, TCP_SYN, b""),
            tcp4(s, c, 9, 2, TCP_SYN | TCP_ACK, b""),
            tcp4(c, s, 2, 10, TCP_RST, b"")
        ]),
        "RSTO"
    );
    assert_eq!(
        state(vec![
            tcp4(c, s, 1, 0, TCP_SYN, b""),
            tcp4(s, c, 9, 2, TCP_SYN | TCP_ACK, b""),
            tcp4(c, s, 2, 10, TCP_FIN | TCP_ACK, b"")
        ]),
        "S2"
    );
    assert_eq!(state(vec![tcp4(c, s, 5, 5, TCP_ACK, b"mid")]), "OTH");
}

#[test]
fn a_syn_ack_seen_first_makes_the_receiver_the_originator() {
    let mut w = Wire::new();
    w.send(&tcp4(
        ("10.0.0.9", 443),
        ("10.0.0.5", 50000),
        9,
        2,
        TCP_SYN | TCP_ACK,
        b"",
    ));
    let evs = w.events();
    let c = one(&evs, "ndr.conn");
    assert_eq!(c.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(get(c, "destination.port"), "443");
    assert_eq!(get(c, "conn.state"), "OTH");
    // A reply from a well-known port also flips the guess for UDP.
    let mut w = Wire::new();
    w.send(&udp4(("10.0.0.1", 123), ("10.0.0.5", 40123), b"ntp"));
    let evs = w.events();
    assert_eq!(get(one(&evs, "ndr.conn"), "destination.port"), "123");
}

#[test]
fn idle_and_active_timeouts() {
    let mut w = Wire::new();
    let (c, s) = (("10.0.0.5", 41000), ("10.0.0.9", 9000));
    w.send(&udp4(c, s, b"a"));
    w.eng.sweep(w.t + 59 * NS);
    assert!(w.eng.drain().is_empty(), "not idle long enough");
    w.eng.sweep(w.t + 61 * NS);
    assert_eq!(kinds(&w.eng.drain()), ["ndr.conn"]);
    assert_eq!(w.eng.flow_count(), 0);

    // An established TCP connection outlives the closed timeout but reports
    // itself at the active timeout with counters restarting.
    let mut w = Wire::new();
    w.send(&tcp4(c, s, 1, 0, TCP_SYN, b""));
    w.send(&tcp4(s, c, 9, 2, TCP_SYN | TCP_ACK, b""));
    for i in 0..40 {
        w.t += 60 * NS;
        w.send(&tcp4(c, s, 2 + i, 10, TCP_ACK, b"k"));
    }
    let interim: Vec<Event> = w.eng.drain();
    assert_eq!(kinds(&interim), ["ndr.conn"]);
    assert_eq!(get(&interim[0], "conn.state"), "S1");
    let first: u64 = get(&interim[0], "network.packets_out").parse().unwrap();
    let rest = w.events();
    let last: u64 = get(one(&rest, "ndr.conn"), "network.packets_out")
        .parse()
        .unwrap();
    assert_eq!(first + last, 41, "the two records add up to every packet");
    assert_eq!(get(&interim[0], "conn.uid"), get(&rest[0], "conn.uid"));
}

#[test]
fn dhcp_request_and_ack_name_the_device() {
    let mac = [0x3c, 0x22, 0xfb, 9, 9, 9];
    let mut w = Wire::new();
    w.send(&udp4(
        ("0.0.0.0", 68),
        ("255.255.255.255", 67),
        &dhcp::build::message(
            1,
            3,
            mac,
            [0; 4],
            Some("kitchen-pi"),
            Some("dhcpcd-9.4.1:Linux"),
        ),
    ));
    w.send(&udp4(
        ("10.0.0.1", 67),
        ("10.0.0.77", 68),
        &dhcp::build::message(2, 5, mac, [10, 0, 0, 77], None, None),
    ));
    let evs = w.events();
    let d: Vec<&Event> = evs.iter().filter(|e| e.kind == "ndr.dhcp").collect();
    assert_eq!(d.len(), 2);
    assert_eq!(get(d[1], "dhcp.message_type"), "ACK");
    assert_eq!(get(d[1], "dhcp.assigned_ip"), "10.0.0.77");
    assert_eq!(get(d[1], "dhcp.hostname"), "kitchen-pi");
    assert_eq!(get(d[1], "dhcp.vendor_class"), "dhcpcd-9.4.1:Linux");
    assert_eq!(get(d[1], "source.mac"), "3c:22:fb:09:09:09");
}

#[test]
fn ssh_banners_and_hassh() {
    let mut client = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
    client.extend(ssh::build::kexinit_packet(ssh::build::CLIENT));
    let mut server = b"SSH-2.0-OpenSSH_8.9\r\n".to_vec();
    server.extend(ssh::build::kexinit_packet(ssh::build::CLIENT));
    let mut w = Wire::new();
    conversation(
        &mut w,
        ("10.0.0.5", 40100),
        ("10.0.0.9", 2222),
        &[&client],
        &[&server],
    );
    let evs = w.events();
    let s = one(&evs, "ndr.ssh");
    assert_eq!(get(s, "ssh.client"), "SSH-2.0-OpenSSH_9.6");
    assert_eq!(get(s, "ssh.server"), "SSH-2.0-OpenSSH_8.9");
    assert_eq!(get(s, "ssh.hassh").len(), 32);
    assert_eq!(get(s, "destination.port"), "2222");
    assert_eq!(get(one(&evs, "ndr.conn"), "network.protocol"), "ssh");
}

#[test]
fn ftp_and_telnet_logins_are_flagged_and_the_password_is_not_kept() {
    let mut w = Wire::new();
    conversation(
        &mut w,
        ("10.0.0.5", 40200),
        ("10.0.0.9", 21),
        &[b"USER alice\r\n", b"PASS hunter2\r\n"],
        &[b"220 hi\r\n", b"331 pw\r\n"],
    );
    conversation(
        &mut w,
        ("10.0.0.5", 40201),
        ("10.0.0.9", 23),
        &[b"root\r\n"],
        &[b"login: "],
    );
    let evs = w.events();
    let n: Vec<&Event> = evs.iter().filter(|e| e.kind == "ndr.notice").collect();
    assert_eq!(n.len(), 2);
    assert_eq!(get(n[0], "credential.protocol"), "ftp");
    assert_eq!(n[0].user.as_deref(), Some("alice"));
    assert_eq!(get(n[1], "credential.protocol"), "telnet");
    assert!(!serde_json::to_string(&evs).unwrap().contains("hunter2"));
}

#[test]
fn arp_pairs_are_reported_once() {
    let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
    a.extend_from_slice(&MAC_A);
    a.extend_from_slice(&[10, 0, 0, 9]);
    a.extend_from_slice(&MAC_B);
    a.extend_from_slice(&[10, 0, 0, 1]);
    let f = eth(MAC_A, MAC_B, 0x0806, &a);
    let mut w = Wire::new();
    w.send(&f);
    w.send(&f);
    let evs = w.events();
    let arp = one(&evs, "ndr.arp");
    assert_eq!(arp.src_ip.as_deref(), Some("10.0.0.9"));
    assert_eq!(get(arp, "source.mac"), "02:00:00:00:00:0a");
}

#[test]
fn the_flow_table_is_capped() {
    let mut w = Wire {
        eng: Engine::new(
            FlowConfig {
                max_flows: 10,
                ..FlowConfig::default()
            },
            "s",
            "sensor",
        ),
        t: T0,
    };
    for p in 0..20u16 {
        w.send(&udp4(("10.0.0.5", 20000 + p), ("10.0.0.9", 9999), b"x"));
    }
    assert_eq!(w.eng.flow_count(), 10);
    assert_eq!(w.eng.stats().flows_skipped, 10);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 500, ..ProptestConfig::default() })]
    #[test]
    fn random_payloads_on_every_parser_port_never_panic(
        port in prop::sample::select(vec![21u16, 22, 23, 53, 67, 80, 443, 5353, 9999]),
        payloads in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 1..6),
        prefix in prop::sample::select(vec![&b""[..], b"GET / HTTP/1.1\r\n", b"\x16\x03\x01\x00\x10\x01", b"SSH-2.0-x\r\n"]),
    ) {
        let mut w = Wire::new();
        let (c, s) = (("10.0.0.5", 40000), ("10.0.0.9", port));
        let mut seq = [1u32, 1u32];
        for (i, p) in payloads.iter().enumerate() {
            let mut data = if i == 0 { prefix.to_vec() } else { Vec::new() };
            data.extend_from_slice(p);
            let dir = i % 2;
            let (a, b) = if dir == 0 { (c, s) } else { (s, c) };
            w.send(&tcp4(a, b, seq[dir], seq[1 - dir], TCP_ACK, &data));
            w.send(&udp4(a, b, &data));
            seq[dir] = seq[dir].wrapping_add(data.len() as u32);
        }
        let _ = w.events();
    }
}

/// Synthetic throughput: `cargo test --release -p secops-ndr -- --ignored throughput --nocapture`.
#[test]
#[ignore]
fn throughput() {
    let payload = vec![0x5au8; 1400];
    let mut frames = Vec::new();
    // 4000 concurrent TCP flows of full-size segments, some TLS, plus DNS.
    for i in 0..4000u32 {
        let c = format!("10.0.{}.{}", i / 250, i % 250 + 1);
        let port = if i % 4 == 0 { 443 } else { 8000 };
        let mut data = payload.clone();
        if port == 443 {
            data = tls::build::client_hello(Some("bench.example"));
        }
        frames.push(tcp4((&c, 40000), ("192.0.2.10", port), 1, 0, TCP_SYN, b""));
        frames.push(tcp4(
            ("192.0.2.10", port),
            (&c, 40000),
            9,
            2,
            TCP_SYN | TCP_ACK,
            b"",
        ));
        for k in 0..20u32 {
            frames.push(tcp4(
                (&c, 40000),
                ("192.0.2.10", port),
                2 + k * 1400,
                10,
                TCP_ACK,
                if k == 0 { &data } else { &payload },
            ));
        }
        frames.push(udp4(
            (&c, 53000),
            ("10.0.0.1", 53),
            &dns::build::message(i as u16, "www.bench.example", 1, false, 0, &[]),
        ));
    }
    let bytes: usize = frames.iter().map(Vec::len).sum();
    let dir = tempfile::tempdir().unwrap();
    for with_ring in [false, true] {
        let mut eng = Engine::new(FlowConfig::default(), "bench", "sensor");
        let mut ring = with_ring.then(|| {
            crate::ring::Ring::open(crate::ring::RingConfig::new(dir.path(), 64, 512, 65535))
                .unwrap()
        });
        let start = std::time::Instant::now();
        let mut ts = T0;
        let rounds = 5;
        for _ in 0..rounds {
            for f in &frames {
                ts += 1000;
                let cid = eng.process(ts, LINKTYPE_ETHERNET, f, f.len());
                if let Some(r) = ring.as_mut() {
                    r.write(ts, LINKTYPE_ETHERNET, f, f.len(), cid.as_deref())
                        .unwrap();
                }
            }
            eng.drain();
        }
        let secs = start.elapsed().as_secs_f64();
        let pkts = (frames.len() * rounds) as f64;
        println!(
            "ring={with_ring}: {:.0} packets/s, {:.2} Gbit/s, {} packets in {:.2} s",
            pkts / secs,
            (bytes * rounds) as f64 * 8.0 / secs / 1e9,
            pkts,
            secs
        );
    }
}
