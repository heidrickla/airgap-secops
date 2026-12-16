//! The emulation library against the shipped rules: each test's expected
//! events, as the agent would report them, fire exactly the rules the test
//! expects (optional ones aside) and nothing else. A rule change that breaks
//! a test's expectation fails here before a validation run finds it.

use secops_core::Event;
use secops_detect::Engine;
use secops_emulate::{Vars, library};
use std::collections::BTreeSet;
use std::path::PathBuf;
use time::OffsetDateTime;

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn event(sample: &std::collections::BTreeMap<String, String>, at: OffsetDateTime) -> Event {
    let mut e = Event::new(
        "agent",
        "lab1",
        sample.get("message").map_or("", String::as_str),
    );
    e.time = at;
    e.received = at;
    for (k, v) in sample {
        match k.as_str() {
            "kind" => e.kind = v.clone(),
            "action" => e.action = Some(v.clone()),
            "process" => e.process = Some(v.clone()),
            "user" => e.user = Some(v.clone()),
            "src_ip" => e.src_ip = Some(v.clone()),
            "dst_ip" => e.dst_ip = Some(v.clone()),
            "message" => {}
            _ => {
                e.fields.insert(k.clone(), v.clone());
            }
        }
    }
    e.fields.insert("agent.id".into(), "ag-test".into());
    e
}

#[test]
fn expected_events_fire_exactly_the_expected_rules() {
    let engine = Engine::from_dir(&rules_dir()).expect("shipped rules load");
    let vars = Vars {
        run: "abc123def456",
        canary: Some("/srv/finance/passwords.xlsx"),
    };
    let at = OffsetDateTime::now_utc();
    for t in library() {
        for r in t
            .expected_rules
            .iter()
            .chain(t.optional_rules)
            .chain(t.known_extras)
        {
            assert!(engine.rule(r).is_some(), "{} names unknown rule {r}", t.id);
        }
        let mut fired = BTreeSet::new();
        for sample in t.events(&vars) {
            for a in engine.evaluate(&event(&sample, at)) {
                fired.insert(a.rule_id);
            }
        }
        for r in t.expected_rules {
            assert!(
                fired.contains(*r),
                "{}: its events do not fire {r} (fired {fired:?})",
                t.id
            );
        }
        for r in &fired {
            assert!(
                t.expected_rules.contains(&r.as_str())
                    || t.optional_rules.contains(&r.as_str())
                    || t.known_extras.contains(&r.as_str()),
                "{}: its events also fire {r}, which it does not expect",
                t.id
            );
        }
    }
}

#[test]
fn every_expected_or_optional_rule_names_one_of_the_tests_techniques() {
    // A rule a test counts as proof must name a technique the test acts out,
    // so a pass validates the technique the matrix shows; rules that fire but
    // name something else belong in known_extras.
    let engine = Engine::from_dir(&rules_dir()).unwrap();
    for t in library() {
        for r in t.expected_rules.iter().chain(t.optional_rules) {
            let named: BTreeSet<String> = engine
                .rule(r)
                .map(|r| r.techniques.iter().map(|x| x.id.clone()).collect())
                .unwrap_or_default();
            assert!(
                t.techniques.iter().any(|x| named.contains(x.id)),
                "{}: {r} names none of {:?}",
                t.id,
                t.technique_ids()
            );
        }
    }
}
