//! Every rule shipped in the repo's `rules/` directory loads, is covered by the ATT&CK table,
//! and behaves on the sample events written in its own `tests`.

use secops_detect::{Engine, Rule, RuleKind, attack, load_dir};
use std::path::PathBuf;

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

#[test]
fn there_are_at_least_25_rules_and_ids_are_unique() {
    let rules = load_dir(&rules_dir()).expect("shipped rules load");
    assert!(rules.len() >= 25, "only {} rules", rules.len());
    let mut ids: Vec<_> = rules.iter().map(|r| r.id.clone()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), rules.len());
}

#[test]
fn every_rule_is_complete_and_names_techniques() {
    for r in load_dir(&rules_dir()).unwrap() {
        assert!(r.enabled, "{} ships disabled", r.id);
        assert!(
            r.description.split_whitespace().count() >= 15,
            "{} needs a why-it-matters description",
            r.id
        );
        assert!(r.risk > 0, "{} has no risk", r.id);
        assert!(!r.techniques.is_empty(), "{} has no ATT&CK technique", r.id);
        for t in &r.techniques {
            let known = attack::TECHNIQUES.iter().find(|k| k.0 == t.id);
            let known =
                known.unwrap_or_else(|| panic!("{}: {} is not in the ATT&CK table", r.id, t.id));
            assert_eq!(
                known.1, t.tactic,
                "{}: {} tactic differs from the table",
                r.id, t.id
            );
        }
    }
}

#[test]
fn every_rule_fires_on_its_sample_events_and_stays_quiet_on_the_negatives() {
    for r in load_dir(&rules_dir()).unwrap() {
        assert!(
            r.tests.iter().any(|t| t.fires > 0),
            "{} has no positive sample",
            r.id
        );
        r.run_tests().unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn all_rules_load_into_one_engine_and_coverage_counts_them() {
    let engine = Engine::from_dir(&rules_dir()).unwrap();
    let cov = attack::coverage(engine.rules());
    let used: usize = cov
        .tactics
        .iter()
        .flat_map(|t| &t.techniques)
        .filter(|t| t.rules > 0)
        .count();
    assert!(used >= 20, "only {used} techniques covered");
    let scheduled = engine
        .rules()
        .iter()
        .filter(|r| r.kind == RuleKind::Scheduled)
        .count();
    assert!(scheduled >= 1);
    // The matrix has the API's shape.
    let json = serde_json::to_value(&cov).unwrap();
    assert!(
        json["tactics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["id"].is_string() && t["techniques"].is_array())
    );
}

#[test]
fn a_custom_rule_can_carry_its_own_tests_and_a_broken_one_is_rejected() {
    let ok = Rule::from_yaml(
        "id: custom\ntitle: C\nkind: stream\ndetection:\n  s: {user: root}\n  condition: s\ntests:\n  - events: [{user: root}]\n",
    )
    .unwrap();
    ok.run_tests().unwrap();
    let wrong = Rule::from_yaml(
        "id: custom\ntitle: C\nkind: stream\ndetection:\n  s: {user: root}\n  condition: s\ntests:\n  - fires: 2\n    events: [{user: root}]\n",
    )
    .unwrap();
    assert!(wrong.run_tests().is_err());
    assert!(
        Rule::from_yaml(
            "id: x\ntitle: X\nkind: stream\ndetection:\n  s: {a|re: '['}\n  condition: s\n"
        )
        .is_err()
    );
}
