//! Windows event logs from Winlogbeat and NXLog, over HTTP ingest, GELF and
//! syslog, through the parser registry onto the platform's kinds.

use secops_core::Event;
use secops_ingest::gelf::event_from_gelf;
use secops_ingest::syslog::parse_syslog;
use secops_ingest::{ParserRegistry, events_from_json};
use serde_json::{Map, Value};
use time::OffsetDateTime;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../secops-winlog/tests/fixtures/json"
);

fn fixture(name: &str) -> Value {
    let text = std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn parsed(mut ev: Event) -> Event {
    assert_eq!(
        ParserRegistry::default().apply(&mut ev),
        Some("winlog"),
        "{ev:?}"
    );
    ev
}

fn http(name: &str) -> Event {
    let mut v = events_from_json(&fixture(name), OffsetDateTime::now_utc()).unwrap();
    parsed(v.remove(0))
}

#[test]
fn winlogbeat_over_http_becomes_a_process_start() {
    let e = http("winlogbeat-sysmon-1.json");
    assert_eq!(e.kind, "edr.process");
    assert_eq!(e.action.as_deref(), Some("process_start"));
    assert_eq!(e.source, "http");
    assert_eq!(e.host, "WS-FIN-07.corp.example");
    assert_eq!(e.process.as_deref(), Some("powershell.exe"));
    assert_eq!(e.get("event.code").as_deref(), Some("1"));
    assert_eq!(
        e.get("winlog.channel").as_deref(),
        Some("Microsoft-Windows-Sysmon/Operational")
    );
    assert_eq!(e.get("process.parent.name").as_deref(), Some("WINWORD.EXE"));
    assert!(
        e.get("winlog.event_data.CommandLine")
            .unwrap()
            .contains("-EncodedCommand")
    );
    // Winlogbeat's own id is the collector's, not an agent of this platform.
    assert!(e.get("agent.id").is_none());
    assert!(e.get("collector.id").is_some());

    let f = http("winlogbeat-security-4625.json");
    assert_eq!(f.kind, "edr.auth");
    assert_eq!(f.action.as_deref(), Some("login_failure"));
    assert!(f.src_ip.is_some());
}

#[test]
fn nxlog_json_over_http_becomes_a_process_start_and_a_service_install() {
    let e = http("nxlog-security-4688.json");
    assert_eq!(e.kind, "edr.process");
    assert_eq!(e.get("process.pid").as_deref(), Some("6812"));
    assert_eq!(e.get("process.ppid").as_deref(), Some("5124"));
    assert_eq!(
        e.get("winlog.event_data.NewProcessId").as_deref(),
        Some("0x1a9c")
    );
    // The flat NXLog keys moved under winlog.*.
    assert!(e.get("EventID").is_none() && e.get("NewProcessName").is_none());
    let s = http("nxlog-system-7045.json");
    assert_eq!(s.kind, "edr.service");
    assert_eq!(s.action.as_deref(), Some("service_install"));
}

/// NXLog's GELF output: every record key as an additional field.
fn gelf_of(name: &str) -> Vec<u8> {
    let Value::Object(rec) = fixture(name) else {
        panic!()
    };
    let mut doc = Map::new();
    doc.insert("version".into(), "1.1".into());
    doc.insert("host".into(), rec["Hostname"].clone());
    doc.insert(
        "short_message".into(),
        rec.get("Message").cloned().unwrap_or("".into()),
    );
    for (k, v) in rec {
        doc.insert(format!("_{k}"), v);
    }
    serde_json::to_vec(&Value::Object(doc)).unwrap()
}

#[test]
fn nxlog_over_gelf_becomes_a_network_connection() {
    let ev = event_from_gelf(
        &gelf_of("nxlog-sysmon-3.json"),
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let e = parsed(ev);
    assert_eq!(e.kind, "edr.network");
    assert_eq!(e.action.as_deref(), Some("connection_open"));
    assert_eq!(e.dst_ip.as_deref(), Some("203.0.113.50"));
    assert!(e.get("network.community_id").unwrap().starts_with("1:"));
    assert_eq!(e.source, "gelf");
}

#[test]
fn nxlog_json_in_a_syslog_message_is_read_too() {
    let rec = fixture("nxlog-security-4688.json").to_string();
    let line = format!("<14>1 2026-12-15T09:14:03Z WS-FIN-07 nxlog - - - {rec}");
    let ev = parse_syslog(line.as_bytes(), OffsetDateTime::now_utc())
        .into_event(None, OffsetDateTime::now_utc());
    let e = parsed(ev);
    assert_eq!(e.kind, "edr.process");
    assert_eq!(e.process.as_deref(), Some("cmd.exe"));
    assert!(
        !e.message.starts_with('{'),
        "a readable message replaces the JSON: {}",
        e.message
    );
}

#[test]
fn other_events_are_left_to_the_other_parsers() {
    let mut ev = Event::new("syslog", "web1", "{\"msg\": \"hello\"}");
    let name = ParserRegistry::default().apply(&mut ev);
    assert_ne!(name, Some("winlog"));
    let mut agent = Event::new("agent", "WS", "x");
    agent.kind = "edr.process".into();
    assert_eq!(
        ParserRegistry::default().apply(&mut agent),
        Some("structured")
    );
}
