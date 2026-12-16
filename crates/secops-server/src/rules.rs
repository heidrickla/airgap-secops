//! Detection rules: the shipped files under `detect.rules_dir`, plus the ones
//! operators write through the API, kept in `srv_rules`. A custom rule with a
//! shipped rule's id overrides it; deleting the override brings the file back.

use anyhow::Context;
use rusqlite::{Connection, params};
use secops_detect::{Engine, Rule, RuleKind};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct ShippedRule {
    pub rule: Rule,
    /// The file as written, comments included, for the editor.
    pub text: String,
    pub path: PathBuf,
}

/// Reads every `*.yml` and `*.yaml` under `dir`. A bad shipped rule stops the
/// start: running with a detection silently missing is worse than not running.
pub fn load_shipped(dir: &Path) -> anyhow::Result<BTreeMap<String, ShippedRule>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
        for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, out)?;
            } else if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yml" | "yaml")
            ) {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    if !dir.is_dir() {
        tracing::warn!(dir = %dir.display(), "rules folder missing; no shipped rules loaded");
        return Ok(out);
    }
    let mut files = Vec::new();
    walk(dir, &mut files)?;
    files.sort();
    for path in files {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let rule = Rule::from_yaml(&text).with_context(|| format!("rule {}", path.display()))?;
        anyhow::ensure!(
            !out.contains_key(&rule.id),
            "duplicate rule id {} in {}",
            rule.id,
            path.display()
        );
        out.insert(rule.id.clone(), ShippedRule { rule, text, path });
    }
    Ok(out)
}

/// Custom rules from the database: (id, yaml).
pub fn custom(conn: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let mut st = conn.prepare("SELECT id, yaml FROM srv_rules ORDER BY id")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

pub fn custom_yaml(conn: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    conn.query_row("SELECT yaml FROM srv_rules WHERE id = ?1", [id], |r| {
        r.get(0)
    })
    .optional()
}

pub fn save_custom(conn: &Connection, id: &str, yaml: &str, author: &str) -> rusqlite::Result<()> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    conn.execute(
        "INSERT INTO srv_rules (id, yaml, author, updated) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET yaml = ?2, author = ?3, updated = ?4",
        params![id, yaml, author, now],
    )?;
    // The saved YAML says whether the rule is on; an older toggle no longer applies.
    conn.execute("DELETE FROM srv_rule_enabled WHERE id = ?1", [id])?;
    Ok(())
}

pub fn delete_custom(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    conn.execute("DELETE FROM srv_rule_enabled WHERE id = ?1", [id])?;
    Ok(conn.execute("DELETE FROM srv_rules WHERE id = ?1", [id])? > 0)
}

pub fn set_enabled(conn: &Connection, id: &str, enabled: bool) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO srv_rule_enabled (id, enabled) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET enabled = ?2",
        params![id, enabled],
    )?;
    Ok(())
}

fn enabled_overrides(conn: &Connection) -> rusqlite::Result<Vec<(String, bool)>> {
    let mut st = conn.prepare("SELECT id, enabled FROM srv_rule_enabled")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

/// The engine as configured: shipped rules, custom rules over them, then the
/// enabled toggles. A stored custom rule that no longer compiles is skipped
/// with an error in the log rather than stopping the start.
pub fn build_engine(
    conn: &Connection,
    shipped: &BTreeMap<String, ShippedRule>,
) -> anyhow::Result<Engine> {
    let mut rules: BTreeMap<String, Rule> = shipped
        .iter()
        .map(|(id, s)| (id.clone(), s.rule.clone()))
        .collect();
    for (id, yaml) in custom(conn)? {
        match Rule::from_yaml(&yaml) {
            Ok(r) if r.id == id => {
                rules.insert(id, r);
            }
            Ok(r) => {
                tracing::error!(stored = %id, parsed = %r.id, "custom rule id mismatch; skipped")
            }
            Err(e) => {
                tracing::error!(rule = %id, error = %e, "custom rule does not compile; skipped")
            }
        }
    }
    for (id, enabled) in enabled_overrides(conn)? {
        if let Some(r) = rules.get_mut(&id) {
            r.enabled = enabled;
        }
    }
    Ok(Engine::new(rules.into_values().collect())?)
}

/// A row of `GET /api/rules`.
#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    pub id: String,
    pub title: String,
    pub kind: RuleKind,
    pub severity: secops_core::Severity,
    pub risk: u32,
    /// Technique ids, as the rule list and coverage filter read them.
    pub techniques: Vec<String>,
    pub enabled: bool,
    /// `shipped` for a rule from the rules folder (even when overridden), else `custom`.
    pub source: &'static str,
    pub hits_24h: u64,
}

pub fn summary(rule: &Rule, shipped: bool, hits_24h: u64) -> RuleSummary {
    RuleSummary {
        id: rule.id.clone(),
        title: rule.title.clone(),
        kind: rule.kind,
        severity: rule.severity,
        risk: rule.risk,
        techniques: rule.techniques.iter().map(|t| t.id.clone()).collect(),
        enabled: rule.enabled,
        source: if shipped { "shipped" } else { "custom" },
        hits_24h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str =
        "id: t1\ntitle: Test\nkind: stream\ndetection:\n  sel:\n    action: x\n  condition: sel\n";

    #[test]
    fn custom_rules_override_and_toggles_apply() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("t1.yml"), RULE).unwrap();
        let shipped = load_shipped(dir.path()).unwrap();
        assert!(shipped["t1"].text.contains("title: Test"));
        let c = Connection::open_in_memory().unwrap();
        crate::db::init(&c).unwrap();
        save_custom(&c, "t1", &RULE.replace("Test", "Changed"), "ana").unwrap();
        save_custom(&c, "t2", &RULE.replace("t1", "t2"), "ana").unwrap();
        set_enabled(&c, "t2", false).unwrap();
        let e = build_engine(&c, &shipped).unwrap();
        assert_eq!(e.rule("t1").unwrap().title, "Changed");
        assert!(!e.rule("t2").unwrap().enabled);
        assert!(delete_custom(&c, "t1").unwrap());
        let e = build_engine(&c, &shipped).unwrap();
        assert_eq!(e.rule("t1").unwrap().title, "Test");
    }

    #[test]
    fn the_repo_rules_load() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let shipped = load_shipped(&dir).unwrap();
        assert!(shipped.len() >= 25, "{}", shipped.len());
        assert!(shipped.contains_key("ssh-brute-force"));
    }
}
