//! YARA scans with yara-x, over paths on request and over executables as
//! they start when the policy asks for it. Rules come from the policy, which
//! the server fills from its rules provider.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use secops_core::agent::{Policy, YaraRule};
use secops_core::{Event, Severity};
use serde_json::json;

use crate::events;
use crate::proc::{ProcInfo, sha256_file};
use crate::respond::{Ctx, Outcome};

/// Files visited by one scan at most.
const MAX_FILES: usize = 200_000;

/// Compiles the chosen rules, each in a namespace named by its id. Rules that
/// do not compile are reported and left out rather than failing the scan.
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

fn skip_dir(p: &Path) -> bool {
    ["/proc", "/sys", "/dev", "/run"]
        .iter()
        .any(|s| p == Path::new(s))
}

/// Regular files under `paths`, without following links or leaving the tree.
pub fn walk(paths: &[String], max_bytes: u64) -> (Vec<PathBuf>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    let mut stack: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let mut seen = HashSet::new();
    while let Some(p) = stack.pop() {
        if out.len() >= MAX_FILES {
            skipped += 1;
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            use std::os::unix::fs::MetadataExt;
            if skip_dir(&p) || !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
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

fn hit_event(
    rule_ns: &str,
    rule: &str,
    path: &str,
    sha: Option<String>,
    p: Option<&ProcInfo>,
) -> Event {
    let mut e = events::detection(
        "yara",
        Severity::High,
        format!("YARA rule {rule} matched {path}"),
    );
    e.fields.insert("yara.rule".into(), rule.to_owned());
    e.fields.insert("yara.rule_id".into(), rule_ns.to_owned());
    e.fields.insert("file.path".into(), path.to_owned());
    if let Some(h) = sha {
        e.fields.insert("file.hash.sha256".into(), h);
    }
    if let Some(p) = p {
        events::with_process(&mut e, p);
    }
    e
}

pub fn scan_paths(ctx: &mut Ctx<'_>, paths: &[String], ids: &[String]) -> io::Result<Outcome> {
    let (rules, errors) = compile(&ctx.policy.yara.rules, ids);
    let Some(rules) = rules else {
        return Ok(Outcome::failed(if ctx.policy.yara.rules.is_empty() {
            "the policy holds no YARA rules".to_owned()
        } else {
            format!("no rule compiled: {}", errors.join("; "))
        }));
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
        let sha = sha256_file(f, ctx.policy.yara.max_file_bytes);
        for (ns, rule) in hits {
            matches.push(json!({"path": path, "rule": rule, "rule_id": ns, "sha256": sha}));
            events.push(hit_event(&ns, &rule, &path, sha.clone(), None));
        }
    }
    let mut o = Outcome::done(json!({
        "scanned": files.len(),
        "skipped": skipped,
        "matches": matches,
        "rule_errors": errors,
    }));
    o.events = events;
    Ok(o)
}

/// An executable to scan as it starts.
pub struct ExecScan {
    /// `/proc/<pid>/exe`, which still opens the file if it was deleted.
    pub path: PathBuf,
    pub shown: String,
    pub sha256: String,
    pub process: ProcInfo,
}

/// The scan-on-exec worker: compiled rules per policy version, each binary
/// scanned once per content hash.
#[derive(Default)]
pub struct ExecScanner {
    rules: Option<yara_x::Rules>,
    version: Option<Vec<YaraRule>>,
    scanned: HashSet<String>,
}

impl ExecScanner {
    pub fn scan(&mut self, policy: &Policy, job: &ExecScan) -> Vec<Event> {
        if self.version.as_ref() != Some(&policy.yara.rules) {
            self.rules = compile(&policy.yara.rules, &[]).0;
            self.version = Some(policy.yara.rules.clone());
            self.scanned.clear();
        }
        let Some(rules) = &self.rules else {
            return Vec::new();
        };
        if self.scanned.len() > 50_000 {
            self.scanned.clear();
        }
        if !self.scanned.insert(job.sha256.clone()) {
            return Vec::new();
        }
        if std::fs::metadata(&job.path).map_or(true, |m| m.len() > policy.yara.max_file_bytes) {
            return Vec::new();
        }
        let mut scanner = yara_x::Scanner::new(rules);
        scanner.set_timeout(Duration::from_secs(10));
        let Ok(res) = scanner.scan_file(&job.path) else {
            return Vec::new();
        };
        res.matching_rules()
            .map(|r| {
                hit_event(
                    r.namespace(),
                    r.identifier(),
                    &job.shown,
                    Some(job.sha256.clone()),
                    Some(&job.process),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::respond::tests::Harness;
    use secops_core::agent::Action;

    fn rule(id: &str, src: &str) -> YaraRule {
        YaraRule {
            id: id.into(),
            name: id.into(),
            source: src.into(),
        }
    }

    const MINER: &str = r#"rule xmrig_strings { strings: $a = "stratum+tcp://" $b = "donate-level" condition: all of them }"#;

    #[test]
    fn a_scan_finds_matching_files_and_reports_bad_rules() {
        let mut h = Harness::new();
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("sub")).unwrap();
        std::fs::write(
            d.path().join("sub/xmr"),
            "--donate-level 1 -o stratum+tcp://pool:3333",
        )
        .unwrap();
        std::fs::write(d.path().join("clean"), "hello").unwrap();
        std::os::unix::fs::symlink("/etc", d.path().join("loop")).unwrap();
        h.policy.yara.rules = vec![
            rule("r1", MINER),
            rule("r2", "rule broken { condition: nope }"),
        ];
        let o = h.run(Action::YaraScan {
            paths: vec![d.path().to_string_lossy().into_owned()],
            rule_ids: vec![],
        });
        assert!(o.ok, "{:?}", o.output);
        assert_eq!(o.output["scanned"], 2, "links are not followed");
        assert_eq!(o.output["matches"][0]["rule"], "xmrig_strings");
        assert_eq!(o.output["matches"][0]["rule_id"], "r1");
        assert_eq!(o.output["rule_errors"].as_array().unwrap().len(), 1);
        assert_eq!(o.events.len(), 1);
        assert_eq!(o.events[0].get("detection.name").as_deref(), Some("yara"));
        assert_eq!(
            o.events[0].get("yara.rule").as_deref(),
            Some("xmrig_strings")
        );

        let o = h.run(Action::YaraScan {
            paths: vec![d.path().to_string_lossy().into_owned()],
            rule_ids: vec!["r2".into()],
        });
        assert!(!o.ok, "only the broken rule was chosen");
        h.policy.yara.rules.clear();
        let o = h.run(Action::YaraScan {
            paths: vec!["/tmp".into()],
            rule_ids: vec![],
        });
        assert!(
            o.output["error"]
                .as_str()
                .unwrap()
                .contains("no YARA rules")
        );
    }

    #[test]
    fn executables_are_scanned_once_per_hash() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("xmrig");
        std::fs::write(&bin, "stratum+tcp:// donate-level").unwrap();
        let mut policy = Policy::default();
        policy.yara.rules = vec![rule("r1", MINER)];
        let p = crate::proc::ProcInfo {
            entity_id: "e".repeat(32),
            pid: 77,
            ppid: 1,
            parent_entity_id: None,
            name: "xmrig".into(),
            executable: Some("/tmp/xmrig".into()),
            command_line: None,
            cwd: None,
            uid: None,
            user: None,
            sha256: Some("a".repeat(64)),
            start: time::OffsetDateTime::UNIX_EPOCH,
            parent_name: None,
            parent_executable: None,
        };
        let job = ExecScan {
            path: bin,
            shown: "/tmp/xmrig".into(),
            sha256: "a".repeat(64),
            process: p,
        };
        let mut s = ExecScanner::default();
        let ev = s.scan(&policy, &job);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].get("process.entity_id"), Some("e".repeat(32)));
        assert_eq!(ev[0].get("file.path").as_deref(), Some("/tmp/xmrig"));
        assert!(s.scan(&policy, &job).is_empty(), "same hash, not again");
    }
}
