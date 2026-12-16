// Tests build a Processor field by field, which reads clearer than struct update syntax.
#![allow(clippy::field_reassign_with_default)]

use secops_core::{Event, Severity};
use secops_ingest::{Assets, Pipeline, Processor};
use std::sync::Arc;

fn ev(host: &str, msg: &str) -> Event {
    Event::new("syslog", host, msg)
}

#[test]
fn empty_pipeline_keeps_everything() {
    let p = Pipeline::from_yaml("rules: []").unwrap();
    let mut e = ev("h", "m");
    assert!(p.apply(&mut e));
    assert!(Pipeline::from_yaml("").is_ok());
}

#[test]
fn drop_rule_matches_on_contains() {
    let p = Pipeline::from_yaml(
        r#"
rules:
  - name: noise
    when:
      - { field: message, contains: "GET /healthz" }
    drop: true
"#,
    )
    .unwrap();
    assert!(!p.apply(&mut ev("h", "10.0.0.1 - GET /HEALTHZ 200")));
    assert!(p.apply(&mut ev("h", "GET /index 200")));
}

#[test]
fn set_rename_and_tag() {
    let p = Pipeline::from_yaml(
        r#"
rules:
  - when:
      - { field: host, equals: web1 }
    set:
      zone: dmz
      owner: "${host}-team"
      severity: high
      kind: web
    rename:
      src_port: client.port
    tag: [public, reviewed]
"#,
    )
    .unwrap();
    let mut e = ev("WEB1", "x");
    e.fields.insert("src_port".into(), "4444".into());
    assert!(p.apply(&mut e));
    assert_eq!(e.fields.get("zone").map(String::as_str), Some("dmz"));
    assert_eq!(e.fields.get("owner").map(String::as_str), Some("WEB1-team"));
    assert_eq!(e.severity, Severity::High);
    assert_eq!(e.kind, "web");
    assert_eq!(
        e.fields.get("client.port").map(String::as_str),
        Some("4444")
    );
    assert!(!e.fields.contains_key("src_port"));
    assert_eq!(e.tags, vec!["public", "reviewed"]);
}

#[test]
fn rename_moves_a_fixed_field_into_fields() {
    let p = Pipeline::from_yaml("rules:\n  - rename: { user: account }\n").unwrap();
    let mut e = ev("h", "m");
    e.user = Some("bob".into());
    p.apply(&mut e);
    assert_eq!(e.user, None);
    assert_eq!(e.fields.get("account").map(String::as_str), Some("bob"));
}

#[test]
fn conditions_regex_cidr_exists_and_negation() {
    let p = Pipeline::from_yaml(
        r#"
rules:
  - name: internal-ssh-failure
    when:
      - { field: action, equals: login_failure }
      - { field: src_ip, cidr: 10.0.0.0/8 }
      - { field: user, regex: '^(root|admin)$' }
      - { field: ssh.method, exists: true }
      - { field: host, equals: bastion, not: true }
    tag: [hit]
"#,
    )
    .unwrap();
    let mut e = ev("web1", "m");
    e.action = Some("login_failure".into());
    e.src_ip = Some("10.4.5.6".into());
    e.user = Some("root".into());
    e.fields.insert("ssh.method".into(), "password".into());
    p.apply(&mut e);
    assert_eq!(e.tags, vec!["hit"]);

    for tweak in 0..5 {
        let mut e = ev("web1", "m");
        e.action = Some("login_failure".into());
        e.src_ip = Some("10.4.5.6".into());
        e.user = Some("root".into());
        e.fields.insert("ssh.method".into(), "password".into());
        match tweak {
            0 => e.action = None,
            1 => e.src_ip = Some("192.168.1.1".into()),
            2 => e.user = Some("bob".into()),
            3 => {
                e.fields.remove("ssh.method");
            }
            _ => e.host = "bastion".into(),
        }
        p.apply(&mut e);
        assert!(e.tags.is_empty(), "tweak {tweak} should stop the rule");
    }
}

#[test]
fn numbers_in_yaml_work_without_quotes() {
    let p = Pipeline::from_yaml(
        "rules:\n  - when: [{ field: dst_port, equals: 22 }]\n    set: { port_class: 22 }\n",
    )
    .unwrap();
    let mut e = ev("h", "m");
    e.fields.insert("dst_port".into(), "22".into());
    p.apply(&mut e);
    assert_eq!(e.fields.get("port_class").map(String::as_str), Some("22"));
}

#[test]
fn rules_run_in_order_and_later_rules_see_earlier_sets() {
    let p = Pipeline::from_yaml(
        r#"
rules:
  - set: { stage: one }
  - when: [{ field: stage, equals: one }]
    tag: [saw-one]
"#,
    )
    .unwrap();
    let mut e = ev("h", "m");
    p.apply(&mut e);
    assert_eq!(e.tags, vec!["saw-one"]);
}

#[test]
fn bad_pipelines_name_the_rule() {
    let err = |y: &str| {
        Pipeline::from_yaml(y)
            .err()
            .expect("should fail")
            .to_string()
    };
    assert!(err("rules:\n  - name: r1\n    when: [{ field: a, regex: '(' }]\n").contains("r1"));
    assert!(
        err("rules:\n  - name: r2\n    when: [{ field: a, cidr: nope }]\n").contains("bad cidr")
    );
    assert!(err("rules:\n  - name: r3\n    when: [{ field: a }]\n").contains("exactly one"));
    assert!(
        err("rules:\n  - name: r4\n    when: [{ field: a, equals: b, contains: c }]\n")
            .contains("exactly one")
    );
    assert!(err("rules:\n  - bogus: 1\n").contains("pipeline"));
}

const ASSETS: &str = r#"
assets:
  - hosts: [DC01, dc02]
    tags: [domain-controller, windows]
    criticality: Critical
  - cidrs: [10.10.0.0/16]
    tags: [server-vlan]
  - cidrs: [192.0.2.7]
    tags: [honeypot]
"#;

#[test]
fn assets_tag_by_host_name_and_criticality() {
    let a = Assets::from_yaml(ASSETS).unwrap();
    let mut e = ev("dc01", "m");
    a.enrich(&mut e);
    assert!(e.tags.contains(&"asset:domain-controller".to_owned()));
    assert!(e.tags.contains(&"criticality:critical".to_owned()));
    assert_eq!(
        e.fields.get("asset.criticality").map(String::as_str),
        Some("critical")
    );
}

#[test]
fn assets_tag_by_cidr_for_host_and_for_each_address() {
    let a = Assets::from_yaml(ASSETS).unwrap();
    let mut e = ev("10.10.3.4", "m");
    e.src_ip = Some("192.0.2.7".into());
    e.dst_ip = Some("10.10.9.9".into());
    a.enrich(&mut e);
    assert!(e.tags.contains(&"asset:server-vlan".to_owned()));
    assert!(e.tags.contains(&"src-asset:honeypot".to_owned()));
    assert!(e.tags.contains(&"dst-asset:server-vlan".to_owned()));
    let mut other = ev("laptop", "m");
    a.enrich(&mut other);
    assert!(other.tags.is_empty());
}

#[test]
fn bad_assets_are_rejected() {
    assert!(Assets::from_yaml("assets:\n  - cidrs: [bogus]\n").is_err());
}

#[test]
fn processor_runs_parse_pipeline_assets_then_ioc() {
    let mut p = Processor::default();
    p.pipeline = Pipeline::from_yaml(
        r#"
rules:
  - when: [{ field: action, equals: login_failure }]
    tag: [auth-problem]
  - when: [{ field: message, contains: "cron" }]
    drop: true
"#,
    )
    .unwrap();
    p.assets = Assets::from_yaml("assets:\n  - hosts: [bastion]\n    tags: [jump-host]\n").unwrap();
    // The callback sees the parsed event: it keys on src_ip, which only the sshd parser sets.
    p.ioc = Some(Arc::new(|e: &Event| {
        if e.src_ip.as_deref() == Some("203.0.113.7") {
            vec!["ioc:test-feed".to_owned()]
        } else {
            vec![]
        }
    }));

    let mut raw = ev(
        "bastion",
        "Failed password for root from 203.0.113.7 port 22 ssh2",
    );
    raw.process = Some("sshd".into());
    let out = p.process(raw).unwrap();
    assert_eq!(out.kind, "sshd");
    assert!(out.tags.contains(&"auth-problem".to_owned()));
    assert!(out.tags.contains(&"asset:jump-host".to_owned()));
    assert!(out.tags.contains(&"ioc:test-feed".to_owned()));

    assert!(p.process(ev("bastion", "cron job ran")).is_none());
}

#[test]
fn ioc_tags_are_not_duplicated() {
    let mut p = Processor::default();
    p.ioc = Some(Arc::new(|_| vec!["ioc:a".to_owned(), "ioc:a".to_owned()]));
    let out = p.process(ev("h", "m")).unwrap();
    assert_eq!(out.tags, vec!["ioc:a"]);
}

#[tokio::test]
async fn spawned_processor_forwards_and_drops() {
    let mut p = Processor::default();
    p.pipeline = Pipeline::from_yaml(
        "rules:\n  - when: [{ field: message, equals: drop-me }]\n    drop: true\n",
    )
    .unwrap();
    let (in_tx, in_rx) = tokio::sync::mpsc::channel(8);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(8);
    let h = secops_ingest::spawn_processor(in_rx, Arc::new(p), out_tx);
    in_tx.send(ev("h", "drop-me")).await.unwrap();
    in_tx.send(ev("h", "keep")).await.unwrap();
    drop(in_tx);
    let got = out_rx.recv().await.unwrap();
    assert_eq!(got.message, "keep");
    h.await.unwrap();
    assert!(out_rx.recv().await.is_none());
}
