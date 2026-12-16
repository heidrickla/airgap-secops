//! The crown-jewel fixture lines (tests/fixtures/crown/*.yml) parse into the
//! fields the rules and dashboards use. Keys the crown baselines add after
//! parsing (`crown.*`, tags, `vault.via_broker`, `vcenter.sensitive`) are checked
//! by secops-crown's end-to-end test instead.

use secops_core::Event;
use secops_ingest::ParserRegistry;
use serde::Deserialize;
use std::collections::BTreeMap;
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
    #[serde(default)]
    expect: BTreeMap<String, Option<serde_yaml_ng::Value>>,
}

fn fixtures() -> Vec<(PathBuf, Fixture)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/crown");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "yml"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let f = serde_yaml_ng::from_str(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p, f)
        })
        .collect()
}

fn added_after_parsing(key: &str) -> bool {
    key.starts_with("crown.") || matches!(key, "tags" | "vault.via_broker" | "vcenter.sensitive")
}

fn text(v: &serde_yaml_ng::Value) -> String {
    match v {
        serde_yaml_ng::Value::String(s) => s.clone(),
        other => serde_yaml_ng::to_string(other).unwrap().trim().to_owned(),
    }
}

#[test]
fn every_crown_fixture_line_parses_to_its_expected_fields() {
    let registry = ParserRegistry::default();
    let all = fixtures();
    assert!(all.len() >= 8, "only {} fixture files", all.len());
    let mut checked = 0;
    for (path, f) in all {
        assert!(!f.cases.is_empty(), "{}", path.display());
        for c in f.cases {
            let mut ev = Event::new("graylog", &c.host, &c.message);
            ev.process = (!c.program.is_empty()).then(|| c.program.clone());
            if let Some(t) = &c.time {
                ev.time = OffsetDateTime::parse(t, &Rfc3339).unwrap();
            }
            let picked = registry.apply(&mut ev);
            assert!(
                picked.is_some(),
                "{} / {}: no parser claimed it",
                f.source,
                c.name
            );
            for (k, want) in &c.expect {
                if added_after_parsing(k) {
                    continue;
                }
                let got = ev.get(k);
                let want = want.as_ref().map(text);
                assert_eq!(
                    got, want,
                    "{} / {}: {k} (parser {picked:?}, event {ev:?})",
                    f.source, c.name
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 100, "only {checked} fields checked");
}
