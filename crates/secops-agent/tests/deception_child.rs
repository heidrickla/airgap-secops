//! The decoy listener process as the agent runs it: the real binary's
//! hidden `deception-child` subcommand, configured on stdin, reporting a
//! listener's port and then one event per interaction on stdout, and
//! stopping when stdin closes.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use secops_agent::deceive::child::{ChildConfig, ChildMsg};
use secops_core::deception::{Deception, Listener, Protocol};

#[test]
fn the_child_serves_a_listener_and_reports_on_stdout() {
    let rng = ring::rand::SystemRandom::new();
    let host_key = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let cfg = ChildConfig {
        deception: Deception {
            enabled: true,
            listeners: vec![
                Listener {
                    id: "lst-redis".into(),
                    name: "cache".into(),
                    protocol: Protocol::Redis,
                    bind: "127.0.0.1".into(),
                    port: free_port(),
                    banner: None,
                    hostname: None,
                },
                Listener {
                    // A port nobody may bind twice: the second listener fails
                    // alone and says so.
                    id: "lst-clash".into(),
                    name: "clash".into(),
                    protocol: Protocol::Tcp,
                    bind: "203.0.113.1".into(),
                    port: 9,
                    banner: None,
                    hostname: None,
                },
            ],
            ..Deception::default()
        },
        hostname: "test-host".into(),
        hash_key: "00112233445566778899aabbccddeeff".into(),
        host_key: base64::engine::general_purpose::STANDARD.encode(host_key.as_ref()),
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_airgap-agent"))
        .arg("deception-child")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stdin
            .write_all(format!("{}\n", serde_json::to_string(&cfg).unwrap()).as_bytes())
            .unwrap();
        let mut next = || {
            let mut line = String::new();
            out.read_line(&mut line).unwrap();
            serde_json::from_str::<ChildMsg>(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
        };
        let mut port = None;
        let mut clash = None;
        while port.is_none() || clash.is_none() {
            match next() {
                ChildMsg::Status {
                    listener,
                    error: None,
                    port: p,
                } if listener == "lst-redis" => port = p,
                ChildMsg::Status {
                    listener, error, ..
                } if listener == "lst-clash" => clash = error,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(clash.unwrap().contains("binding 203.0.113.1:9"));
        let mut s = TcpStream::connect(("127.0.0.1", port.unwrap())).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"PING\r\n").unwrap();
        let mut b = [0u8; 7];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"+PONG\r\n");
        drop(s);
        let ChildMsg::Event(e) = next() else {
            panic!("expected an event")
        };
        assert_eq!(e.kind, "deception.redis");
        assert_eq!(e.get("deception.listener_id").as_deref(), Some("lst-redis"));
        assert_eq!(e.get("deception.commands").as_deref(), Some("PING"));
        assert_eq!(e.src_ip.as_deref(), Some("127.0.0.1"));
    }));
    drop(stdin);
    // Closing stdin stops it; give it a moment, then make sure.
    let mut done = false;
    for _ in 0..50 {
        if child.try_wait().unwrap().is_some() {
            done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !done {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Err(p) = result {
        std::panic::resume_unwind(p);
    }
    assert!(done, "the child did not stop when stdin closed");
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
