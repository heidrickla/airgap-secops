use secops_core::Severity;
use secops_ingest::events_from_json;
use serde_json::json;
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

#[test]
fn known_keys_map_to_event_fields_and_the_rest_to_fields() {
    let evs = events_from_json(
        &json!({
            "time": "2026-12-14T10:12:11Z",
            "host": "web1",
            "message": "login failed",
            "severity": "high",
            "user": "bob",
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9",
            "process": "nginx",
            "action": "login_failure",
            "kind": "nginx",
            "tags": ["a", "b"],
            "http": {"status": 401, "method": "POST"},
            "request_id": "abc",
            "skipped": null
        }),
        now(),
    )
    .unwrap();
    assert_eq!(evs.len(), 1);
    let e = &evs[0];
    assert_eq!(e.source, "http");
    assert_eq!(e.host, "web1");
    assert_eq!(e.severity, Severity::High);
    assert_eq!(e.time.unix_timestamp(), 1797243131);
    assert_eq!(e.user.as_deref(), Some("bob"));
    assert_eq!(e.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(e.action.as_deref(), Some("login_failure"));
    assert_eq!(e.kind, "nginx");
    assert_eq!(e.tags, vec!["a", "b"]);
    assert_eq!(e.fields.get("http.status").map(String::as_str), Some("401"));
    assert_eq!(e.fields.get("request_id").map(String::as_str), Some("abc"));
    assert!(!e.fields.contains_key("skipped"));
}

#[test]
fn arrays_become_many_events() {
    let evs = events_from_json(&json!([{"message":"a"},{"msg":"b","level":3}]), now()).unwrap();
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[1].message, "b");
    assert_eq!(evs[1].severity, Severity::High);
}

#[test]
fn explicit_fields_object_is_merged_and_epoch_times_work() {
    let evs = events_from_json(
        &json!({"message":"m","timestamp":1765707131,"fields":{"a":"1","b":{"c":2}}}),
        now(),
    )
    .unwrap();
    assert_eq!(evs[0].fields.get("a").map(String::as_str), Some("1"));
    assert_eq!(evs[0].fields.get("b.c").map(String::as_str), Some("2"));
    assert_eq!(evs[0].time.unix_timestamp(), 1765707131);
    let ms = events_from_json(&json!({"message":"m","time":1765707131500i64}), now()).unwrap();
    assert_eq!(ms[0].time.unix_timestamp(), 1765707131);
}

#[test]
fn a_missing_message_keeps_the_document_as_the_message() {
    let evs = events_from_json(&json!({"host":"h","code":7}), now()).unwrap();
    assert!(evs[0].message.contains("\"code\":7"));
}

#[test]
fn source_cannot_be_forged() {
    let evs = events_from_json(&json!({"message":"m","source":"graylog"}), now()).unwrap();
    assert_eq!(evs[0].source, "http");
}

#[test]
fn bad_bodies_are_errors() {
    assert!(events_from_json(&json!("text"), now()).is_err());
    assert!(events_from_json(&json!(5), now()).is_err());
    assert!(events_from_json(&json!([{"message":"a"}, 3]), now()).is_err());
    let big: Vec<_> = (0..10_001).map(|_| json!({"message":"x"})).collect();
    assert!(events_from_json(&json!(big), now()).is_err());
}
