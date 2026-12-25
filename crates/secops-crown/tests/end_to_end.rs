//! The crown-jewel fixture lines (tests/fixtures/crown/*.yml) run through the
//! whole chain the server runs: the default parsers, the crown baselines and the
//! shipped rules. Each case names the rules it must fire; every rule named in
//! any fixture must stay quiet on the cases that do not name it.

use secops_core::Event;
use secops_crown::health::Health;
use secops_crown::{Baseline, CrownConfig};
use secops_detect::Engine;
use secops_ingest::Processor;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

#[derive(Deserialize)]
struct Fixture {
    source: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    program: String,
    host: String,
    message: String,
    #[serde(default)]
    time: Option<String>,
    #[serde(default = "one")]
    repeat: usize,
    #[serde(default)]
    expect: BTreeMap<String, Option<yaml_serde::Value>>,
    #[serde(default)]
    fires: Vec<String>,
}

fn one() -> usize {
    1
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixtures() -> Vec<Fixture> {
    let dir = root().join("tests/fixtures/crown");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "yml"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|p| yaml_serde::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
        .collect()
}

fn config() -> CrownConfig {
    CrownConfig {
        learning_days: 0,
        work_hours: Some("07-23".into()),
        broker_accounts: vec!["broker@example.com".into()],
        broker_addresses: vec!["172.17.0.1".parse().unwrap()],
        sensitive_vms: vec!["vault".into(), "soc".into(), "forge".into()],
        crown_hosts: vec!["vault".into(), "forge".into()],
        ..CrownConfig::default()
    }
}

fn text(v: &yaml_serde::Value) -> String {
    match v {
        yaml_serde::Value::String(s) => s.clone(),
        other => yaml_serde::to_string(other).unwrap().trim().to_owned(),
    }
}

#[test]
fn fixture_lines_fire_exactly_their_crown_rules() {
    let all = fixtures();
    let watched: BTreeSet<String> = all
        .iter()
        .flat_map(|f| f.cases.iter().flat_map(|c| c.fires.iter().cloned()))
        .collect();
    let engine_rules = Engine::from_dir(&root().join("rules")).unwrap();
    for id in &watched {
        assert!(
            engine_rules.rules().iter().any(|r| &r.id == id),
            "fixtures name {id}, which is not a shipped rule"
        );
    }
    let base_time = OffsetDateTime::parse("2026-12-15T10:00:00Z", &Rfc3339).unwrap();
    let processor = Processor::default();
    let mut fired_total = 0;
    for f in all {
        // Each source starts with fresh baselines and rule state.
        let engine = Engine::from_dir(&root().join("rules")).unwrap();
        let baseline =
            Baseline::new(rusqlite::Connection::open_in_memory().unwrap(), &config()).unwrap();
        for (i, c) in f.cases.iter().enumerate() {
            let mut fired = BTreeSet::new();
            let mut last = None;
            for _ in 0..c.repeat {
                let mut ev = Event::new("graylog", &c.host, &c.message);
                ev.process = (!c.program.is_empty()).then(|| c.program.clone());
                ev.time = match &c.time {
                    Some(t) => OffsetDateTime::parse(t, &Rfc3339).unwrap(),
                    None => base_time + time::Duration::seconds(i as i64),
                };
                let mut ev = processor.process(ev).expect("not dropped");
                baseline.enrich(&mut ev).unwrap();
                for a in engine.evaluate(&ev) {
                    fired.insert(a.rule_id);
                }
                last = Some(ev);
            }
            let ev = last.unwrap();
            for (k, want) in &c.expect {
                assert_eq!(
                    ev.get(k),
                    want.as_ref().map(text),
                    "{} / {}: {k} in {ev:?}",
                    f.source,
                    c.name
                );
            }
            let want: BTreeSet<String> = c.fires.iter().cloned().collect();
            let got: BTreeSet<String> = fired.intersection(&watched).cloned().collect();
            assert_eq!(
                got, want,
                "{} / {}: rules fired {fired:?}",
                f.source, c.name
            );
            fired_total += want.len();
        }
    }
    assert!(fired_total >= 30, "only {fired_total} rule firings checked");
}

#[test]
fn a_silent_source_raises_the_shipped_silence_rule() {
    let engine = Engine::from_dir(&root().join("rules")).unwrap();
    let health = Health::new(
        rusqlite::Connection::open_in_memory().unwrap(),
        &CrownConfig::default(),
    )
    .unwrap();
    let t0 = OffsetDateTime::parse("2026-12-15T10:00:00Z", &Rfc3339).unwrap();
    let mut ev = Event::new("graylog", "vault", "{}");
    ev.kind = "vault-broker".into();
    health.observe(&[ev], t0);
    let events = health.check(t0 + time::Duration::hours(7)).unwrap();
    assert_eq!(events.len(), 1);
    // The server sends these through the pipeline like any other event.
    let ev = Processor::default().process(events[0].clone()).unwrap();
    assert_eq!(ev.kind, "secops.source", "no parser rewrote it");
    let alerts = engine.evaluate(&ev);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "crown-source-silent");
}

#[test]
fn every_shipped_dashboard_query_parses() {
    for d in secops_crown::dashboards::dashboards() {
        for p in &d.panels {
            let q = p["query"].as_str().unwrap();
            secops_query::parse(q).unwrap_or_else(|e| panic!("{} / {}: {e:?}", d.id, p["title"]));
            let range = p["range"].as_str().unwrap();
            assert!(
                secops_query::parse_time_spec(range).is_some(),
                "{} / {}: range {range}",
                d.id,
                p["title"]
            );
        }
    }
}

#[test]
fn every_source_has_its_setup_heading_in_the_docs() {
    let doc = std::fs::read_to_string(root().join("docs/CROWN.md")).unwrap();
    let anchors: Vec<String> = doc
        .lines()
        .filter_map(|l| l.strip_prefix("## "))
        .map(|h| {
            h.to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-')
                .collect::<String>()
                .replace(' ', "-")
        })
        .collect();
    for s in secops_crown::sources::SOURCES {
        assert!(
            anchors.iter().any(|a| a == s.setup),
            "{}: no heading for #{} in docs/CROWN.md ({anchors:?})",
            s.id,
            s.setup
        );
    }
}
