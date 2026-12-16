//! YARA scans on Windows with yara-x, which builds for Windows: the same
//! rules, namespaces and result shape as the Linux agent's scans.

use std::path::PathBuf;
use std::time::Duration;

use secops_core::Severity;
use secops_core::agent::YaraRule;
use serde_json::json;

use super::respond::files::sha256_file;
use super::respond::{Ctx, Outcome};

/// Files visited by one scan at most.
const MAX_FILES: usize = 200_000;

/// Compiles the chosen rules, each in a namespace named by its id; rules
/// that do not compile are reported and left out.
pub fn compile(rules: &[YaraRule], ids: &[String]) -> (Option<yara_x::Rules>, Vec<String>) {
    let mut c = yara_x::Compiler::new();
    let mut errors = Vec::new();
    let mut added = 0;
    for r in rules
        .iter()
        .filter(|r| ids.is_empty() || ids.contains(&r.id))
    {
        c.new_namespace(&r.id);
        match c.add_source(r.source.as_str()) {
            Ok(_) => added += 1,
            Err(e) => errors.push(format!("{}: {e}", r.id)),
        }
    }
    ((added > 0).then(|| c.build()), errors)
}

/// Regular files under `paths`. Links and junctions are not followed, so a
/// scan stays in its tree and cannot loop.
pub fn walk(paths: &[String], max_bytes: u64) -> (Vec<PathBuf>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    let mut stack: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    while let Some(p) = stack.pop() {
        if out.len() >= MAX_FILES {
            skipped += 1;
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                let mut kids: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                kids.sort_unstable_by(|a, b| b.cmp(a));
                stack.extend(kids);
            }
        } else if meta.is_file() {
            if meta.len() <= max_bytes {
                out.push(p);
            } else {
                skipped += 1;
            }
        }
    }
    (out, skipped)
}

pub fn scan_paths(ctx: &mut Ctx<'_>, paths: &[String], ids: &[String]) -> Outcome {
    let (rules, errors) = compile(&ctx.policy.yara.rules, ids);
    let Some(rules) = rules else {
        return Outcome::failed(if ctx.policy.yara.rules.is_empty() {
            "the policy holds no YARA rules".to_owned()
        } else {
            format!("no rule compiled: {}", errors.join("; "))
        });
    };
    let (files, mut skipped) = walk(paths, ctx.policy.yara.max_file_bytes);
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(Duration::from_secs(10));
    let mut matches = Vec::new();
    let mut events = Vec::new();
    for f in &files {
        let Ok(res) = scanner.scan_file(f) else {
            skipped += 1;
            continue;
        };
        let hits: Vec<(String, String)> = res
            .matching_rules()
            .map(|r| (r.namespace().to_owned(), r.identifier().to_owned()))
            .collect();
        if hits.is_empty() {
            continue;
        }
        let path = f.to_string_lossy().into_owned();
        let sha = sha256_file(f).ok();
        for (ns, rule) in hits {
            matches.push(json!({"path": path, "rule": rule, "rule_id": ns, "sha256": sha}));
            let mut e = super::detection(
                "yara",
                Severity::High,
                format!("YARA rule {rule} matched {path}"),
            );
            e.fields.insert("yara.rule".into(), rule.clone());
            e.fields.insert("yara.rule_id".into(), ns.clone());
            e.fields.insert("file.path".into(), path.clone());
            if let Some(h) = &sha {
                e.fields.insert("file.hash.sha256".into(), h.clone());
            }
            events.push(e);
        }
    }
    let mut o = Outcome::done(json!({
        "scanned": files.len(),
        "skipped": skipped,
        "matches": matches,
        "rule_errors": errors,
    }));
    o.events = events;
    o
}

#[cfg(test)]
mod tests {
    use crate::win::respond::tests::Harness;
    use secops_core::agent::{Action, YaraRule};

    #[test]
    fn a_scan_reports_hits_as_detections() {
        let mut h = Harness::new();
        h.policy.yara.rules = vec![
            YaraRule {
                id: "mimi".into(),
                name: "Mimikatz strings".into(),
                source:
                    "rule Mimikatz { strings: $a = \"sekurlsa::logonpasswords\" condition: $a }"
                        .into(),
            },
            YaraRule {
                id: "broken".into(),
                name: "broken".into(),
                source: "rule {".into(),
            },
        ];
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("m.txt"), b"x sekurlsa::logonpasswords x").unwrap();
        std::fs::write(dir.path().join("clean.txt"), b"nothing").unwrap();
        let o = h.run(Action::YaraScan {
            paths: vec![dir.path().to_string_lossy().into()],
            rule_ids: vec![],
        });
        assert!(o.ok, "{}", o.output);
        assert_eq!(o.output["scanned"], 2);
        assert_eq!(o.output["matches"][0]["rule"], "Mimikatz");
        assert_eq!(o.output["rule_errors"].as_array().unwrap().len(), 1);
        assert_eq!(o.events[0].get("detection.name").as_deref(), Some("yara"));
    }
}
