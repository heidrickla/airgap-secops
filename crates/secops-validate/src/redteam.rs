//! Red-team engagement import. The red-team console
//! keeps an engagement as a workspace folder: `engagement.json` (name,
//! execution nodes, evidence, findings with their ATT&CK technique ids) and
//! one `tool-runs/<id>/run.json` per managed run (tool, action, targets,
//! node, status, `started_at`, `finished_at`, `evidence_id`). This module
//! reads either the folder or uploaded copies of those files and turns each
//! executed run into a step to match against alerts. Nothing here calls the
//! console.

use crate::{Result, ValidateError};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Largest file read from a workspace folder.
const MAX_FILE: u64 = 16 * 1024 * 1024;
/// Most runs read from one workspace.
const MAX_RUNS: usize = 5000;

/// One executed managed run.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub run_id: String,
    pub tool: String,
    pub action: String,
    pub status: String,
    pub started: OffsetDateTime,
    pub finished: OffsetDateTime,
    /// Host names and domains the run targeted, lowercase.
    pub hosts: Vec<String>,
    /// Addresses and CIDR ranges it targeted, and the execution node's address.
    pub ips: Vec<String>,
    pub node: Option<String>,
    pub techniques: Vec<String>,
    /// Where the techniques came from: `run` (the record names them),
    /// `finding` (a finding citing the run's evidence), `tool` (the tool's
    /// usual technique), or `none`.
    pub technique_source: &'static str,
}

/// What an import read.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Imported {
    pub engagement: String,
    pub steps: Vec<Step>,
    /// Runs left out, with the reason (not started, still running, an import).
    pub skipped: Vec<String>,
}

#[derive(Default)]
struct Engagement {
    name: String,
    /// Node id to address.
    nodes: BTreeMap<String, String>,
    /// Evidence id to the techniques of the findings citing it.
    evidence_techniques: BTreeMap<String, BTreeSet<String>>,
    /// Evidence id to the run it came from (`tool-run:<id>`).
    evidence_run: BTreeMap<String, String>,
}

impl Engagement {
    fn from_json(v: &Value) -> Engagement {
        let mut e = Engagement {
            name: v["name"].as_str().unwrap_or("").to_owned(),
            ..Engagement::default()
        };
        for n in v["execution_nodes"].as_array().into_iter().flatten() {
            if let (Some(id), Some(addr)) = (n["id"].as_str(), n["address"].as_str()) {
                e.nodes.insert(id.to_owned(), addr.to_owned());
            }
        }
        for ev in v["evidence"].as_array().into_iter().flatten() {
            if let (Some(id), Some(run)) = (
                ev["id"].as_str(),
                ev["source"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("tool-run:")),
            ) {
                e.evidence_run.insert(id.to_owned(), run.to_owned());
            }
        }
        for f in v["findings"].as_array().into_iter().flatten() {
            let techniques: Vec<String> = strings(&f["attack_technique_ids"]);
            for ev in strings(&f["evidence_ids"]) {
                e.evidence_techniques
                    .entry(ev)
                    .or_default()
                    .extend(techniques.iter().cloned());
            }
        }
        e
    }

    /// Techniques of the findings that cite a run's evidence.
    fn finding_techniques(&self, run_id: &str, evidence_id: Option<&str>) -> Vec<String> {
        let mut out = BTreeSet::new();
        for (ev, run) in &self.evidence_run {
            if run == run_id
                && let Some(t) = self.evidence_techniques.get(ev)
            {
                out.extend(t.iter().cloned());
            }
        }
        if let Some(t) = evidence_id.and_then(|e| self.evidence_techniques.get(e)) {
            out.extend(t.iter().cloned());
        }
        out.into_iter().collect()
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect()
}

/// The ATT&CK techniques a tool's run usually stands for, as the defending
/// side sees it. Tools that only analyse local files or cloud APIs have none.
pub fn tool_techniques(tool: &str) -> &'static [&'static str] {
    let t = tool.to_ascii_lowercase();
    let is = |names: &[&str]| {
        names
            .iter()
            .any(|n| t == *n || t.starts_with(&format!("{n}-")))
    };
    if is(&[
        "tcp-connect",
        "nmap",
        "naabu",
        "masscan",
        "portscan",
        "rustscan",
    ]) {
        &["T1046", "T1595.001"]
    } else if is(&["ffuf", "feroxbuster", "gobuster", "dirb"]) {
        &["T1595.003"]
    } else if is(&["nuclei", "owasp-zap", "zap", "nikto", "wpscan"]) {
        &["T1595.002"]
    } else if is(&[
        "httpx",
        "http-inspect",
        "testssl",
        "sslyze",
        "tls-inspect",
        "whatweb",
    ]) {
        &["T1595"]
    } else if is(&["ad", "bloodhound", "ldap", "smb"]) || t.starts_with("ad-") {
        &["T1087.002", "T1018"]
    } else if is(&["repeater", "oast"]) {
        &["T1190"]
    } else {
        &[]
    }
}

fn time_of(v: &Value) -> Option<OffsetDateTime> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
}

/// Sorts a target value into hosts or addresses. URLs give their host.
fn place(value: &str, hosts: &mut Vec<String>, ips: &mut Vec<String>) {
    let mut v = value.trim().to_ascii_lowercase();
    if let Some(rest) = v.split_once("://").map(|(_, r)| r.to_owned()) {
        v = rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .rsplit('@')
            .next()
            .unwrap_or("")
            .to_owned();
        if let Some(stripped) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
            v = stripped.0.to_owned();
        } else if let Some((h, port)) = v.rsplit_once(':')
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            v = h.to_owned();
        }
    }
    for prefix in ["domain:", "k8s-node:", "ad:"] {
        if let Some(rest) = v.strip_prefix(prefix) {
            v = rest.to_owned();
        }
    }
    if v.is_empty() {
        return;
    }
    let addr = v.parse::<IpAddr>().is_ok() || v.parse::<ipnet::IpNet>().is_ok();
    let list = if addr { ips } else { hosts };
    if !list.contains(&v) {
        list.push(v);
    }
}

fn step_from_run(run: &Value, eng: &Engagement) -> std::result::Result<Step, String> {
    let id = run["id"].as_str().unwrap_or("").to_owned();
    let tool = run["tool"].as_str().unwrap_or("").to_owned();
    let action = run["action"].as_str().unwrap_or("run").to_owned();
    let status = run["status"].as_str().unwrap_or("").to_owned();
    let what = format!("run {id} ({tool} {action})");
    if action == "import" {
        return Err(format!(
            "{what}: an import of saved output, not executed against a target"
        ));
    }
    let Some(started) = time_of(&run["started_at"]) else {
        return Err(format!("{what}: never started (status {status})"));
    };
    let Some(finished) = time_of(&run["finished_at"]) else {
        return Err(format!("{what}: still running"));
    };
    let (mut hosts, mut ips) = (Vec::new(), Vec::new());
    for t in run["targets"].as_array().into_iter().flatten() {
        if let Some(v) = t["value"].as_str() {
            place(v, &mut hosts, &mut ips);
        }
    }
    if hosts.is_empty() && ips.is_empty() {
        // Runs saved before targets were recorded carry them in their options.
        for key in ["target", "host", "url", "targets", "hosts", "urls"] {
            match &run["options"][key] {
                Value::String(s) => place(s, &mut hosts, &mut ips),
                Value::Array(a) => a
                    .iter()
                    .filter_map(Value::as_str)
                    .for_each(|s| place(s, &mut hosts, &mut ips)),
                _ => {}
            }
        }
    }
    let node = run["node_id"]
        .as_str()
        .and_then(|n| eng.nodes.get(n))
        .cloned();
    if let Some(n) = &node {
        place(n, &mut hosts, &mut ips);
    }
    if hosts.is_empty() && ips.is_empty() {
        return Err(format!("{what}: no target recorded"));
    }
    let named: Vec<String> = ["attack_technique_ids", "techniques"]
        .iter()
        .flat_map(|k| strings(&run[*k]))
        .chain(run["technique"].as_str().map(str::to_owned))
        .collect();
    let (techniques, technique_source) = if !named.is_empty() {
        (named, "run")
    } else {
        let f = eng.finding_techniques(&id, run["evidence_id"].as_str());
        if !f.is_empty() {
            (f, "finding")
        } else {
            let t: Vec<String> = tool_techniques(&tool)
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            let src = if t.is_empty() { "none" } else { "tool" };
            (t, src)
        }
    };
    let mut techniques: Vec<String> = techniques
        .iter()
        .map(|t| t.trim().to_ascii_uppercase())
        .collect();
    techniques.sort();
    techniques.dedup();
    Ok(Step {
        run_id: id,
        tool,
        action,
        status,
        started,
        finished,
        hosts,
        ips,
        node,
        techniques,
        technique_source,
    })
}

fn is_run(v: &Value) -> bool {
    v["id"].is_string() && v["tool"].is_string() && v["status"].is_string()
}

fn is_engagement(v: &Value) -> bool {
    v["name"].is_string() && v["operator"].is_string()
}

fn build(eng: Engagement, runs: Vec<Value>) -> Result<Imported> {
    let mut out = Imported {
        engagement: if eng.name.is_empty() {
            "red-team".into()
        } else {
            eng.name.clone()
        },
        ..Imported::default()
    };
    let mut seen = BTreeSet::new();
    for r in runs {
        let id = r["id"].as_str().unwrap_or("").to_owned();
        if !seen.insert(id) {
            continue;
        }
        match step_from_run(&r, &eng) {
            Ok(s) => out.steps.push(s),
            Err(why) => out.skipped.push(why),
        }
    }
    out.steps
        .sort_by(|a, b| a.started.cmp(&b.started).then(a.run_id.cmp(&b.run_id)));
    Ok(out)
}

/// Reads uploaded files: each an `engagement.json`, a `run.json`, an array
/// of runs, or a bundle `{"engagement": {...}, "runs": [...]}`.
pub fn parse_files(files: &[(String, Value)]) -> Result<Imported> {
    let mut eng: Option<Engagement> = None;
    let mut runs = Vec::new();
    let mut take = |v: &Value, name: &str, eng: &mut Option<Engagement>| -> Result<()> {
        if is_run(v) {
            runs.push(v.clone());
        } else if is_engagement(v) {
            *eng = Some(Engagement::from_json(v));
        } else if let Some(list) = v.as_array() {
            let before = runs.len();
            runs.extend(list.iter().filter(|x| is_run(x)).cloned());
            if runs.len() == before && !list.is_empty() {
                return Err(ValidateError::Invalid(format!(
                    "{name}: holds no red-team runs"
                )));
            }
        } else if v["runs"].is_array() {
            if is_engagement(&v["engagement"]) {
                *eng = Some(Engagement::from_json(&v["engagement"]));
            }
            runs.extend(
                v["runs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|x| is_run(x))
                    .cloned(),
            );
        } else {
            return Err(ValidateError::Invalid(format!(
                "{name}: not a red-team engagement.json, run.json or list of runs"
            )));
        }
        Ok(())
    };
    for (name, v) in files {
        take(v, name, &mut eng)?;
    }
    if runs.is_empty() {
        return Err(ValidateError::Invalid(
            "the upload holds no red-team runs: add the run.json files from the workspace's tool-runs folder".into(),
        ));
    }
    build(eng.unwrap_or_default(), runs)
}

fn read_json(path: &Path) -> Result<Value> {
    let meta = std::fs::metadata(path)
        .map_err(|e| ValidateError::Invalid(format!("{}: {e}", path.display())))?;
    if meta.len() > MAX_FILE {
        return Err(ValidateError::Invalid(format!(
            "{} is too large",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| ValidateError::Invalid(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text)
        .map_err(|e| ValidateError::Invalid(format!("{}: {e}", path.display())))
}

/// Reads one engagement workspace folder: `engagement.json` and every
/// `tool-runs/*/run.json`.
pub fn read_workspace(dir: &Path) -> Result<Imported> {
    let eng = Engagement::from_json(&read_json(&dir.join("engagement.json"))?);
    let mut runs = Vec::new();
    let runs_dir = dir.join("tool-runs");
    if let Ok(rd) = std::fs::read_dir(&runs_dir) {
        let mut paths: Vec<_> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path().join("run.json"))
            .filter(|p| p.is_file())
            .collect();
        paths.sort();
        for p in paths.into_iter().take(MAX_RUNS) {
            match read_json(&p) {
                Ok(v) if is_run(&v) => runs.push(v),
                _ => {}
            }
        }
    }
    build(eng, runs)
}

/// The engagement workspaces under a folder: the folder itself when it holds
/// `engagement.json`, otherwise each subfolder that does.
pub fn workspaces(root: &Path) -> Vec<std::path::PathBuf> {
    if root.join("engagement.json").is_file() {
        return vec![root.to_path_buf()];
    }
    let mut out: Vec<_> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.join("engagement.json").is_file())
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Shaped like red-team's storage: engagement.json and run.json as its
    /// LiveTools and storage modules write them.
    fn engagement() -> Value {
        json!({
            "name": "Lab sweep", "operator": "analyst",
            "execution_nodes": [{"id": "node-1", "name": "kali", "address": "10.0.10.90"}],
            "evidence": [{"id": "EVD-0002", "title": "nuclei run result", "source": "tool-run:bbbb", "content": "{}", "created_at": "2026-12-15T12:10:00+00:00"}],
            "findings": [{"id": "FND-1", "title": "Exposed admin page", "severity": "medium",
                "evidence_ids": ["EVD-0002"], "attack_technique_ids": ["T1190"]}],
        })
    }

    fn run(id: &str, tool: &str, action: &str, started: &str, finished: &str) -> Value {
        json!({"id": id, "tool": tool, "action": action, "node_id": "node-1", "host": "kali",
            "targets": [{"kind": "ip", "value": "10.0.10.20"}, {"kind": "domain", "value": "web1.lab.example"}],
            "options": {"target": "10.0.10.20"}, "status": "completed",
            "created_at": started, "started_at": started, "finished_at": finished,
            "evidence_id": "", "error": ""})
    }

    #[test]
    fn runs_take_their_technique_from_findings_then_the_tool() {
        let files = vec![
            ("engagement.json".to_owned(), engagement()),
            (
                "a.json".to_owned(),
                run(
                    "aaaa",
                    "nmap",
                    "run",
                    "2026-12-15T12:00:00+00:00",
                    "2026-12-15T12:05:00+00:00",
                ),
            ),
            (
                "b.json".to_owned(),
                run(
                    "bbbb",
                    "nuclei",
                    "run",
                    "2026-12-15T12:06:00+00:00",
                    "2026-12-15T12:09:00+00:00",
                ),
            ),
            (
                "c.json".to_owned(),
                run(
                    "cccc",
                    "trivy",
                    "run",
                    "2026-12-15T12:10:00+00:00",
                    "2026-12-15T12:11:00+00:00",
                ),
            ),
            (
                "d.json".to_owned(),
                run(
                    "dddd",
                    "nmap",
                    "import",
                    "2026-12-15T12:12:00+00:00",
                    "2026-12-15T12:12:01+00:00",
                ),
            ),
            ("e.json".to_owned(), run("eeee", "nmap", "run", "", "")),
        ];
        let imp = parse_files(&files).unwrap();
        assert_eq!(imp.engagement, "Lab sweep");
        assert_eq!(imp.steps.len(), 3);
        let a = &imp.steps[0];
        assert_eq!(
            (a.technique_source, a.techniques.clone()),
            ("tool", vec!["T1046".to_owned(), "T1595.001".to_owned()])
        );
        assert_eq!(
            a.ips,
            vec!["10.0.10.20", "10.0.10.90"],
            "targets and the node it ran from"
        );
        assert_eq!(a.hosts, vec!["web1.lab.example"]);
        let b = &imp.steps[1];
        assert_eq!(
            (b.technique_source, b.techniques.clone()),
            ("finding", vec!["T1190".to_owned()])
        );
        assert_eq!(imp.steps[2].technique_source, "none");
        assert_eq!(imp.skipped.len(), 2);
        assert!(imp.skipped.iter().any(|s| s.contains("import")));
        assert!(imp.skipped.iter().any(|s| s.contains("never started")));
    }

    #[test]
    fn old_runs_without_targets_use_their_options_and_bundles_work() {
        // The shape of red-team's engagements/local-validation run from 0.6.
        let old = json!({"id": "92ec", "tool": "tcp-connect", "action": "run",
            "options": {"target": "127.0.0.1", "ports": [8765]}, "status": "completed",
            "created_at": "2026-09-04T23:13:17+00:00", "started_at": "2026-09-04T23:13:31+00:00",
            "finished_at": "2026-09-04T23:13:31+00:00", "requested_by": "Alice", "approved_by": "Alice",
            "result": {}, "error": "", "artifact_id": "ART-0003", "evidence_id": "EVD-0003"});
        let imp = parse_files(&[(
            "bundle".into(),
            json!({"engagement": engagement(), "runs": [old.clone(), old]}),
        )])
        .unwrap();
        assert_eq!(imp.steps.len(), 1, "a run listed twice is one step");
        assert_eq!(imp.steps[0].ips, vec!["127.0.0.1"]);
        let named = json!({"id": "n1", "tool": "custom", "action": "run", "status": "failed",
            "started_at": "2026-12-15T12:00:00Z", "finished_at": "2026-12-15T12:00:05Z",
            "options": {"url": "https://Admin.Lab.Example:8443/login"}, "attack_technique_ids": ["t1110.001"]});
        let imp = parse_files(&[("r".into(), json!([named]))]).unwrap();
        assert_eq!(imp.steps[0].hosts, vec!["admin.lab.example"]);
        assert_eq!(imp.steps[0].techniques, vec!["T1110.001"]);
        assert_eq!(imp.steps[0].technique_source, "run");
        assert!(parse_files(&[("x".into(), json!({"hello": 1}))]).is_err());
        assert!(
            parse_files(&[("e".into(), engagement())]).is_err(),
            "no runs"
        );
    }

    #[test]
    fn a_workspace_folder_reads_like_the_console_writes_it() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("lab");
        std::fs::create_dir_all(ws.join("tool-runs/aaaa")).unwrap();
        std::fs::write(ws.join("engagement.json"), engagement().to_string()).unwrap();
        std::fs::write(
            ws.join("tool-runs/aaaa/run.json"),
            run(
                "aaaa",
                "naabu",
                "run",
                "2026-12-15T12:00:00+00:00",
                "2026-12-15T12:01:00+00:00",
            )
            .to_string(),
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("not-a-workspace")).unwrap();
        assert_eq!(workspaces(dir.path()), vec![ws.clone()]);
        assert_eq!(workspaces(&ws), vec![ws.clone()]);
        let imp = read_workspace(&ws).unwrap();
        assert_eq!(imp.steps.len(), 1);
        assert_eq!(imp.steps[0].tool, "naabu");
        assert!(read_workspace(dir.path()).is_err());
    }

    #[test]
    fn tools_map_to_what_the_defender_sees() {
        assert_eq!(tool_techniques("nmap"), &["T1046", "T1595.001"]);
        assert_eq!(tool_techniques("ad-ldap-rootdse"), &["T1087.002", "T1018"]);
        assert_eq!(tool_techniques("ffuf"), &["T1595.003"]);
        assert!(tool_techniques("gitleaks").is_empty());
    }
}
