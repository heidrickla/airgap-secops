//! The Sigma library: rules in SQLite (tables `sigma_*`), compiled in memory, and an index of
//! the enabled ones by event kind so each event only meets the rules for its kind.

use crate::archive::{self, ArchiveError};
use crate::compile::{self, Compiled, Tuning};
use crate::mapping::{FieldMapping, OS_FIELD};
use crate::model::{SigmaRule, parse_file};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Event, Severity};
use secops_detect::{Engine, Rule};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use time::OffsetDateTime;

/// Largest archive the inbox reads.
pub const MAX_ARCHIVE: u64 = 64 * 1024 * 1024;
/// A dropped file touched this recently may still be being written.
const SETTLE_SECS: i64 = 2;
/// Unsupported rules listed in one import report.
const REPORT_PROBLEMS: usize = 2000;

#[derive(Debug, thiserror::Error)]
pub enum SigmaError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error("no Sigma rule {0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, SigmaError>;

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sigma_rules (
            id TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            yaml TEXT NOT NULL,
            imported INTEGER NOT NULL,
            updated INTEGER NOT NULL,
            import_id INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sigma_tuning (
            id TEXT PRIMARY KEY,
            tuning TEXT NOT NULL,
            author TEXT NOT NULL,
            updated INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sigma_imports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time INTEGER NOT NULL,
            source TEXT NOT NULL,
            author TEXT NOT NULL,
            report TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sigma_inbox (
            file TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            imported INTEGER NOT NULL
         );",
    )
}

/// The rule's standing: off-limits (does not compile), not fully mapped, or ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ok,
    Unmapped,
    Unsupported,
}

struct Entry {
    rule: SigmaRule,
    path: String,
    imported: i64,
    updated: i64,
    tuning: Tuning,
    compiled: std::result::Result<Compiled, Vec<String>>,
}

impl Entry {
    fn state(&self) -> State {
        match &self.compiled {
            Err(_) => State::Unsupported,
            Ok(c) if !c.mapped() => State::Unmapped,
            Ok(_) => State::Ok,
        }
    }

    fn default_enabled(&self) -> bool {
        self.state() == State::Ok
            && matches!(self.rule.status.as_str(), "stable" | "test")
            && matches!(self.rule.level.as_str(), "medium" | "high" | "critical")
    }

    fn enabled(&self) -> bool {
        self.compiled.is_ok()
            && self
                .tuning
                .enabled
                .unwrap_or_else(|| self.default_enabled())
    }

    fn severity(&self) -> Severity {
        self.tuning
            .severity
            .unwrap_or_else(|| compile::severity_of(&self.rule.level))
    }
}

/// Enabled rules by operating system and event kind. The system is the one the
/// rule's logsource requires (`host.os.type`, e.g. every Windows logsource), or
/// None for rules that run on events from any system; a kind of None holds the
/// rules whose logsource names no kind. An event meets the rules for no system
/// and those for its own, so a Linux process start never runs the Windows
/// process_creation rules.
#[derive(Default)]
struct Index {
    systems: HashMap<Option<String>, Group>,
    rules: Vec<Rule>,
}

/// One system's rules: by event kind, and `any` for rules that name no kind.
#[derive(Default)]
struct Group {
    by_kind: HashMap<String, Engine>,
    any: Option<Engine>,
}

impl Group {
    fn evaluate(&self, ev: &Event, out: &mut Vec<Alert>) {
        if let Some(e) = self.by_kind.get(&ev.kind) {
            out.extend(e.evaluate(ev));
        }
        if let Some(e) = &self.any {
            out.extend(e.evaluate(ev));
        }
    }
}

pub struct Library {
    conn: Mutex<Connection>,
    mapping: FieldMapping,
    entries: RwLock<BTreeMap<String, Entry>>,
    index: RwLock<Arc<Index>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileProblem {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProblem {
    pub id: String,
    pub title: String,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    pub name: String,
    pub count: usize,
}

/// What one import did. Counts after `rules` are over the rules this import carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub source: String,
    pub author: String,
    /// Rule files read from the archive.
    pub files: usize,
    /// Sigma documents read.
    pub rules: usize,
    pub added: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub compiled: usize,
    pub mapped: usize,
    pub enabled_by_default: usize,
    pub enabled: usize,
    /// Files or documents that could not be read, and archive entries refused.
    pub failed: Vec<FileProblem>,
    /// Sigma ids that appeared more than once; the first one was kept.
    pub duplicates: Vec<String>,
    /// Every rule that does not compile, with each construct that stopped it.
    pub unsupported: Vec<RuleProblem>,
    /// Logsources without a mapping, with how many rules use each.
    pub unmapped_logsources: Vec<Count>,
    /// Fields without a mapping in mapped logsources, with how many rules use each.
    pub unmapped_fields: Vec<Count>,
}

impl Default for ImportReport {
    fn default() -> Self {
        ImportReport {
            id: 0,
            time: OffsetDateTime::UNIX_EPOCH,
            source: String::new(),
            author: String::new(),
            files: 0,
            rules: 0,
            added: 0,
            updated: 0,
            unchanged: 0,
            compiled: 0,
            mapped: 0,
            enabled_by_default: 0,
            enabled: 0,
            failed: Vec::new(),
            duplicates: Vec::new(),
            unsupported: Vec::new(),
            unmapped_logsources: Vec::new(),
            unmapped_fields: Vec::new(),
        }
    }
}

/// Filters of `GET /api/sigma/rules`; empty strings mean no filter.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ListQuery {
    pub q: String,
    pub status: String,
    pub level: String,
    pub tactic: String,
    pub logsource: String,
    /// `true` or `false`.
    pub enabled: String,
    /// `ok`, `unmapped` or `unsupported`.
    pub state: String,
    pub offset: usize,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleSummary {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub status: String,
    pub level: String,
    pub severity: Severity,
    pub logsource: String,
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
    pub author: String,
    pub enabled: bool,
    pub default_enabled: bool,
    pub state: State,
    pub tuned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListPage {
    pub total: usize,
    pub offset: usize,
    pub rules: Vec<RuleSummary>,
    /// Counts over the whole library for the filter menus.
    pub facets: BTreeMap<String, BTreeMap<String, usize>>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleDetail {
    #[serde(flatten)]
    pub summary: RuleSummary,
    pub description: String,
    pub references: Vec<String>,
    pub tags: Vec<String>,
    pub falsepositives: Vec<String>,
    pub license: String,
    pub attribution: String,
    pub date: String,
    pub modified: String,
    pub path: String,
    #[serde(with = "time::serde::rfc3339")]
    pub imported: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated: OffsetDateTime,
    /// The Sigma YAML as imported.
    pub yaml: String,
    /// The engine rule it compiles to, as YAML; None when it does not compile.
    pub compiled: Option<String>,
    /// The mapping entry the logsource matched.
    pub mapped_to: Option<String>,
    /// Event kinds it runs on; empty means every kind.
    pub kinds: Vec<String>,
    pub problems: Vec<String>,
    pub unmapped: Vec<String>,
    pub tuning: Tuning,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DayHits {
    pub day: String,
    pub hits: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TestResult {
    pub hits: usize,
    pub scanned: usize,
    pub by_day: Vec<DayHits>,
    pub sample: Vec<Event>,
}

/// Library-wide counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub total: usize,
    pub compiled: usize,
    pub mapped: usize,
    pub default_enabled: usize,
    pub enabled: usize,
    pub tuned: usize,
}

fn state_name(s: State) -> &'static str {
    match s {
        State::Ok => "ok",
        State::Unmapped => "unmapped",
        State::Unsupported => "unsupported",
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ts(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// A stored rule as loaded: the rule, its archive path, imported and updated times, tuning.
type Stored = (SigmaRule, String, i64, i64, Tuning);

fn compile_all(rules: Vec<Stored>, mapping: &FieldMapping) -> BTreeMap<String, Entry> {
    let mut by_ref: HashMap<String, SigmaRule> = HashMap::new();
    for (r, ..) in &rules {
        by_ref.insert(r.id.clone(), r.clone());
        if let Some(n) = &r.name {
            by_ref.insert(n.clone(), r.clone());
        }
    }
    let lookup = |k: &str| by_ref.get(k).cloned();
    rules
        .into_iter()
        .map(|(rule, path, imported, updated, tuning)| {
            let compiled = compile::compile(&rule, mapping, &tuning, &lookup);
            (
                rule.id.clone(),
                Entry {
                    rule,
                    path,
                    imported,
                    updated,
                    tuning,
                    compiled,
                },
            )
        })
        .collect()
}

fn build_index(entries: &BTreeMap<String, Entry>) -> Index {
    let mut groups: HashMap<(Option<String>, Option<String>), Vec<Rule>> = HashMap::new();
    let mut rules = Vec::new();
    for e in entries.values().filter(|e| e.enabled()) {
        let Ok(c) = &e.compiled else { continue };
        rules.push(c.rule.clone());
        match &c.kinds {
            Some(kinds) => {
                for k in kinds {
                    groups
                        .entry((c.os.clone(), Some(k.clone())))
                        .or_default()
                        .push(c.rule.clone());
                }
            }
            None => groups
                .entry((c.os.clone(), None))
                .or_default()
                .push(c.rule.clone()),
        }
    }
    // Each rule compiled once already; a failure here would be a compiler bug, and it
    // costs only that group's rules, never the whole library.
    let engine = |rs: Vec<Rule>| -> Option<Engine> {
        if rs.is_empty() {
            return None;
        }
        match Engine::new(rs.clone()) {
            Ok(e) => Some(e),
            Err(err) => {
                tracing::error!(error = %err, "Sigma rules failed to load together; loading one by one");
                let ok: Vec<Rule> = rs
                    .into_iter()
                    .filter(|r| Engine::new(vec![r.clone()]).is_ok())
                    .collect();
                Engine::new(ok).ok()
            }
        }
    };
    let mut systems: HashMap<Option<String>, Group> = HashMap::new();
    for ((os, kind), rs) in groups {
        let Some(e) = engine(rs) else { continue };
        let g = systems.entry(os).or_default();
        match kind {
            Some(k) => {
                g.by_kind.insert(k, e);
            }
            None => g.any = Some(e),
        }
    }
    Index { systems, rules }
}

impl Library {
    /// Opens the library on `conn` (its own connection to the server database), creating
    /// its tables and compiling every stored rule.
    pub fn open(conn: Connection, mapping: FieldMapping) -> Result<Library> {
        init(&conn)?;
        let lib = Library {
            conn: Mutex::new(conn),
            mapping,
            entries: RwLock::new(BTreeMap::new()),
            index: RwLock::new(Arc::new(Index::default())),
        };
        lib.reload()?;
        Ok(lib)
    }

    pub fn mapping(&self) -> &FieldMapping {
        &self.mapping
    }

    fn load(&self) -> Result<Vec<Stored>> {
        let conn = lock(&self.conn);
        let mut tunings: HashMap<String, Tuning> = HashMap::new();
        let mut st = conn.prepare("SELECT id, tuning FROM sigma_tuning")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (id, t) = row?;
            match serde_json::from_str(&t) {
                Ok(t) => {
                    tunings.insert(id, t);
                }
                Err(e) => tracing::warn!(rule = %id, error = %e, "unreadable Sigma tuning ignored"),
            }
        }
        let mut st = conn.prepare("SELECT id, path, yaml, imported, updated FROM sigma_rules")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, path, yaml, imported, updated) = row?;
            match parse_file(&yaml).into_iter().next() {
                Some(Ok(mut r)) => {
                    // A document from a multi-document file is stored on its own.
                    r.source = yaml;
                    let t = tunings.remove(&id).unwrap_or_default();
                    out.push((r, path, imported, updated, t));
                }
                _ => tracing::warn!(rule = %id, "stored Sigma rule no longer parses; skipped"),
            }
        }
        Ok(out)
    }

    /// Recompiles everything from the database and rebuilds the index.
    pub fn reload(&self) -> Result<()> {
        let rules = self.load()?;
        let entries = compile_all(rules, &self.mapping);
        let index = build_index(&entries);
        *self.entries.write().unwrap_or_else(PoisonError::into_inner) = entries;
        *self.index.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(index);
        Ok(())
    }

    fn rebuild_index(&self) {
        let index = {
            let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
            build_index(&entries)
        };
        *self.index.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(index);
    }

    /// Runs the enabled Sigma rules for the event's kind.
    pub fn evaluate(&self, ev: &Event) -> Vec<Alert> {
        let index = self
            .index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let os = ev
            .get(OS_FIELD)
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let mut out = Vec::new();
        if let Some(g) = index.systems.get(&None) {
            g.evaluate(ev, &mut out);
        }
        if let Some(g) = os.and_then(|os| index.systems.get(&Some(os))) {
            g.evaluate(ev, &mut out);
        }
        out
    }

    /// The enabled rules as engine rules, for ATT&CK coverage.
    pub fn enabled_rules(&self) -> Vec<Rule> {
        self.index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rules
            .clone()
    }

    /// Technique ids of the enabled rules, one per rule naming it.
    pub fn technique_ids(&self) -> Vec<String> {
        self.enabled_rules()
            .into_iter()
            .flat_map(|r| r.techniques.into_iter().map(|t| t.id))
            .collect()
    }

    pub fn stats(&self) -> Stats {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        let mut s = Stats {
            total: entries.len(),
            ..Stats::default()
        };
        for e in entries.values() {
            s.compiled += usize::from(e.compiled.is_ok());
            s.mapped += usize::from(e.state() == State::Ok);
            s.default_enabled += usize::from(e.default_enabled());
            s.enabled += usize::from(e.enabled());
            s.tuned += usize::from(e.tuning != Tuning::default());
        }
        s
    }

    /// Imports an archive (or one YAML file). Rules are updated by Sigma id; the admin's
    /// tuning is kept; rules not in this archive stay as they are.
    pub fn import(
        &self,
        bytes: &[u8],
        source: &str,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<ImportReport> {
        let unpacked = archive::unpack(bytes, source)?;
        let mut report = ImportReport {
            time: now,
            source: source.to_owned(),
            author: author.to_owned(),
            files: unpacked.files.len(),
            failed: unpacked
                .skipped
                .into_iter()
                .map(|(path, error)| FileProblem { path, error })
                .collect(),
            ..ImportReport::default()
        };
        let mut docs: Vec<(String, SigmaRule)> = Vec::new();
        let mut seen: HashMap<String, ()> = HashMap::new();
        for f in &unpacked.files {
            for d in parse_file(&f.text) {
                match d {
                    Ok(r) => {
                        if seen.insert(r.id.clone(), ()).is_some() {
                            report.duplicates.push(r.id.clone());
                            continue;
                        }
                        docs.push((f.path.clone(), r));
                    }
                    Err(error) => report.failed.push(FileProblem {
                        path: f.path.clone(),
                        error,
                    }),
                }
            }
        }
        report.rules = docs.len();
        if docs.is_empty() && report.files == 0 {
            return Err(SigmaError::Invalid(
                "the upload holds no Sigma rule files (*.yml)".into(),
            ));
        }
        let t = now.unix_timestamp();
        let ids: Vec<String> = {
            let mut conn = lock(&self.conn);
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO sigma_imports (time, source, author, report) VALUES (?1, ?2, ?3, '{}')",
                params![t, source, author],
            )?;
            report.id = tx.last_insert_rowid();
            for (path, r) in &docs {
                let old: Option<String> = tx
                    .query_row(
                        "SELECT yaml FROM sigma_rules WHERE id = ?1",
                        [&r.id],
                        |row| row.get(0),
                    )
                    .optional()?;
                match old {
                    None => {
                        report.added += 1;
                        tx.execute(
                            "INSERT INTO sigma_rules (id, path, yaml, imported, updated, import_id)
                             VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
                            params![r.id, path, r.source, t, report.id],
                        )?;
                    }
                    Some(y) if y == r.source => {
                        report.unchanged += 1;
                        tx.execute(
                            "UPDATE sigma_rules SET path = ?2, import_id = ?3 WHERE id = ?1",
                            params![r.id, path, report.id],
                        )?;
                    }
                    Some(_) => {
                        report.updated += 1;
                        tx.execute(
                            "UPDATE sigma_rules SET path = ?2, yaml = ?3, updated = ?4, import_id = ?5 WHERE id = ?1",
                            params![r.id, path, r.source, t, report.id],
                        )?;
                    }
                }
            }
            tx.commit()?;
            docs.into_iter().map(|(_, r)| r.id).collect()
        };
        self.reload()?;
        {
            let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
            let mut logsources: BTreeMap<String, usize> = BTreeMap::new();
            let mut fields: BTreeMap<String, usize> = BTreeMap::new();
            for id in &ids {
                let Some(e) = entries.get(id) else { continue };
                match &e.compiled {
                    Ok(c) => {
                        report.compiled += 1;
                        for u in &c.unmapped {
                            if let Some(f) = u.strip_prefix("field ") {
                                *fields
                                    .entry(format!("{} {f}", e.rule.logsource.label()))
                                    .or_default() += 1;
                            } else {
                                *logsources.entry(e.rule.logsource.label()).or_default() += 1;
                            }
                        }
                    }
                    Err(p) => {
                        if report.unsupported.len() < REPORT_PROBLEMS {
                            report.unsupported.push(RuleProblem {
                                id: id.clone(),
                                title: e.rule.title.clone(),
                                problems: p.clone(),
                            });
                        }
                    }
                }
                report.mapped += usize::from(e.state() == State::Ok);
                report.enabled_by_default += usize::from(e.default_enabled());
                report.enabled += usize::from(e.enabled());
            }
            let counts = |m: BTreeMap<String, usize>| {
                let mut v: Vec<Count> = m
                    .into_iter()
                    .map(|(name, count)| Count { name, count })
                    .collect();
                v.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
                v
            };
            report.unmapped_logsources = counts(logsources);
            report.unmapped_fields = counts(fields);
        }
        let json = serde_json::to_string(&report).unwrap_or_default();
        lock(&self.conn).execute(
            "UPDATE sigma_imports SET report = ?2 WHERE id = ?1",
            params![report.id, json],
        )?;
        tracing::info!(
            source,
            added = report.added,
            updated = report.updated,
            unchanged = report.unchanged,
            compiled = report.compiled,
            mapped = report.mapped,
            enabled = report.enabled,
            "Sigma import"
        );
        Ok(report)
    }

    /// The most recent imports, newest first.
    pub fn imports(&self, limit: usize) -> Result<Vec<ImportReport>> {
        let conn = lock(&self.conn);
        let mut st = conn.prepare("SELECT report FROM sigma_imports ORDER BY id DESC LIMIT ?1")?;
        let rows = st.query_map([limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(rep) = serde_json::from_str(&r?) {
                out.push(rep);
            }
        }
        Ok(out)
    }

    fn summary(e: &Entry) -> RuleSummary {
        RuleSummary {
            id: e.rule.id.clone(),
            rule_id: compile::engine_id(&e.rule.id),
            title: e.rule.title.clone(),
            status: e.rule.status.clone(),
            level: e.rule.level.clone(),
            severity: e.severity(),
            logsource: e.rule.logsource.label(),
            tactics: e.rule.tactics(),
            techniques: e.rule.techniques(),
            author: e.rule.author.clone(),
            enabled: e.enabled(),
            default_enabled: e.default_enabled(),
            state: e.state(),
            tuned: e.tuning != Tuning::default(),
        }
    }

    /// Matching rules sorted by title, plus facet counts over the whole library.
    fn filter(
        &self,
        q: &ListQuery,
    ) -> (Vec<RuleSummary>, BTreeMap<String, BTreeMap<String, usize>>) {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        let needle = q.q.trim().to_lowercase();
        let mut facets: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        let mut bump = |facet: &str, value: &str| {
            *facets
                .entry(facet.to_owned())
                .or_default()
                .entry(value.to_owned())
                .or_default() += 1;
        };
        let mut hits = Vec::new();
        for e in entries.values() {
            let state = state_name(e.state());
            let tactics = e.rule.tactics();
            let label = e.rule.logsource.label();
            bump("status", &e.rule.status);
            bump("level", &e.rule.level);
            bump("logsource", &label);
            bump("state", state);
            bump("enabled", if e.enabled() { "true" } else { "false" });
            for t in &tactics {
                bump("tactic", t);
            }
            let ok = (q.status.is_empty() || e.rule.status == q.status)
                && (q.level.is_empty() || e.rule.level == q.level)
                && (q.tactic.is_empty() || tactics.contains(&q.tactic))
                && (q.logsource.is_empty() || label == q.logsource)
                && (q.state.is_empty() || state == q.state)
                && (q.enabled.is_empty() || (q.enabled == "true") == e.enabled())
                && (needle.is_empty()
                    || e.rule.title.to_lowercase().contains(&needle)
                    || e.rule.id.to_lowercase().contains(&needle)
                    || e.rule.description.to_lowercase().contains(&needle)
                    || e.rule.tags.iter().any(|t| t.contains(&needle)));
            if ok {
                hits.push(Self::summary(e));
            }
        }
        hits.sort_by(|a, b| a.title.cmp(&b.title).then(a.id.cmp(&b.id)));
        (hits, facets)
    }

    pub fn list(&self, q: &ListQuery) -> ListPage {
        let (hits, facets) = self.filter(q);
        let limit = q.limit.unwrap_or(100).clamp(1, 1000);
        ListPage {
            total: hits.len(),
            offset: q.offset,
            rules: hits.into_iter().skip(q.offset).take(limit).collect(),
            facets,
        }
    }

    /// The ids of every rule matching `q` (offset and limit ignored), for bulk changes.
    pub fn matching_ids(&self, q: &ListQuery) -> Vec<String> {
        self.filter(q).0.into_iter().map(|s| s.id).collect()
    }

    pub fn get(&self, id: &str) -> Option<RuleDetail> {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        let e = entries.get(id)?;
        let (compiled, mapped_to, kinds, problems, unmapped) = match &e.compiled {
            Ok(c) => (
                Some(c.rule.to_yaml()),
                c.logsource.clone(),
                c.kinds.clone().unwrap_or_default(),
                Vec::new(),
                c.unmapped.clone(),
            ),
            Err(p) => (None, None, Vec::new(), p.clone(), Vec::new()),
        };
        Some(RuleDetail {
            summary: Self::summary(e),
            description: e.rule.description.clone(),
            references: e.rule.references.clone(),
            tags: e.rule.tags.clone(),
            falsepositives: e.rule.falsepositives.clone(),
            license: if e.rule.license.is_empty() {
                "DRL-1.1".into()
            } else {
                e.rule.license.clone()
            },
            attribution: compile::attribution(&e.rule),
            date: e.rule.date.clone(),
            modified: e.rule.modified.clone(),
            path: e.path.clone(),
            imported: ts(e.imported),
            updated: ts(e.updated),
            yaml: e.rule.source.clone(),
            compiled,
            mapped_to,
            kinds,
            problems,
            unmapped,
            tuning: e.tuning.clone(),
        })
    }

    /// Saves the admin's tuning. Enabling a rule that does not compile is refused.
    pub fn set_tuning(
        &self,
        id: &str,
        tuning: Tuning,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<RuleDetail> {
        tuning.validate().map_err(SigmaError::Invalid)?;
        {
            let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
            let rules: HashMap<String, SigmaRule> = entries
                .values()
                .flat_map(|e| {
                    let mut v = vec![(e.rule.id.clone(), e.rule.clone())];
                    if let Some(n) = &e.rule.name {
                        v.push((n.clone(), e.rule.clone()));
                    }
                    v
                })
                .collect();
            let e = entries
                .get_mut(id)
                .ok_or_else(|| SigmaError::NotFound(id.to_owned()))?;
            let compiled =
                compile::compile(&e.rule, &self.mapping, &tuning, &|k| rules.get(k).cloned());
            if let (Some(true), Err(p)) = (tuning.enabled, &compiled) {
                return Err(SigmaError::Invalid(format!(
                    "this rule does not compile, so it cannot be enabled: {}",
                    p.join("; ")
                )));
            }
            let json = serde_json::to_string(&tuning).unwrap_or_default();
            let conn = lock(&self.conn);
            if tuning == Tuning::default() {
                conn.execute("DELETE FROM sigma_tuning WHERE id = ?1", [id])?;
            } else {
                conn.execute(
                    "INSERT INTO sigma_tuning (id, tuning, author, updated) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET tuning = ?2, author = ?3, updated = ?4",
                    params![id, json, author, now.unix_timestamp()],
                )?;
            }
            e.tuning = tuning;
            e.compiled = compiled;
        }
        self.rebuild_index();
        self.get(id)
            .ok_or_else(|| SigmaError::NotFound(id.to_owned()))
    }

    /// Sets the enable choice of many rules at once (None goes back to the default),
    /// keeping their other tuning. Rules that do not compile are skipped when enabling.
    /// Returns how many rules changed.
    pub fn set_enabled_many(
        &self,
        ids: &[String],
        enabled: Option<bool>,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<usize> {
        let mut changed = 0;
        {
            let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
            let mut conn = lock(&self.conn);
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            for id in ids {
                let Some(e) = entries.get_mut(id) else {
                    continue;
                };
                if e.tuning.enabled == enabled || (enabled == Some(true) && e.compiled.is_err()) {
                    continue;
                }
                e.tuning.enabled = enabled;
                if e.tuning == Tuning::default() {
                    tx.execute("DELETE FROM sigma_tuning WHERE id = ?1", [id])?;
                } else {
                    tx.execute(
                        "INSERT INTO sigma_tuning (id, tuning, author, updated) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(id) DO UPDATE SET tuning = ?2, author = ?3, updated = ?4",
                        params![
                            id,
                            serde_json::to_string(&e.tuning).unwrap_or_default(),
                            author,
                            now.unix_timestamp()
                        ],
                    )?;
                }
                changed += 1;
            }
            tx.commit()?;
        }
        self.rebuild_index();
        Ok(changed)
    }

    /// The event kinds a rule reads (None: every kind), so a test scans only those.
    pub fn kinds_of(&self, id: &str) -> Result<Option<Vec<String>>> {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        let e = entries
            .get(id)
            .ok_or_else(|| SigmaError::NotFound(id.to_owned()))?;
        match &e.compiled {
            Ok(c) => Ok(c.kinds.clone()),
            Err(p) => Err(SigmaError::Invalid(format!(
                "this rule does not compile: {}",
                p.join("; ")
            ))),
        }
    }

    /// Runs one rule (with `tuning`, or its saved tuning) over `events`, oldest first, and
    /// counts the alerts it would have raised per UTC day. Nothing is raised.
    pub fn test(&self, id: &str, tuning: Option<Tuning>, events: &[Event]) -> Result<TestResult> {
        let (rule, tuning, lookup) = {
            let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
            let e = entries
                .get(id)
                .ok_or_else(|| SigmaError::NotFound(id.to_owned()))?;
            let lookup: HashMap<String, SigmaRule> = entries
                .values()
                .map(|e| (e.rule.id.clone(), e.rule.clone()))
                .chain(
                    entries
                        .values()
                        .filter_map(|e| e.rule.name.clone().map(|n| (n, e.rule.clone()))),
                )
                .collect();
            (
                e.rule.clone(),
                tuning.unwrap_or_else(|| e.tuning.clone()),
                lookup,
            )
        };
        tuning.validate().map_err(SigmaError::Invalid)?;
        let compiled = compile::compile(&rule, &self.mapping, &tuning, &|k| lookup.get(k).cloned())
            .map_err(|p| {
                SigmaError::Invalid(format!("this rule does not compile: {}", p.join("; ")))
            })?;
        let engine =
            Engine::new(vec![compiled.rule]).map_err(|e| SigmaError::Invalid(e.to_string()))?;
        let mut by_day: BTreeMap<String, usize> = BTreeMap::new();
        let mut hits = 0;
        let mut sample = Vec::new();
        for ev in events {
            let alerts = engine.evaluate(ev);
            if alerts.is_empty() {
                continue;
            }
            hits += alerts.len();
            let d = ev.time.date();
            *by_day
                .entry(format!(
                    "{:04}-{:02}-{:02}",
                    d.year(),
                    u8::from(d.month()),
                    d.day()
                ))
                .or_default() += alerts.len();
            if sample.len() < 10 {
                sample.push(ev.clone());
            }
        }
        Ok(TestResult {
            hits,
            scanned: events.len(),
            by_day: by_day
                .into_iter()
                .map(|(day, hits)| DayHits { day, hits })
                .collect(),
            sample,
        })
    }

    /// Imports every archive or rule file in `dir` that is new or changed since its last
    /// import. A missing folder is not an error; a file that fails is logged and retried.
    pub fn scan_inbox(&self, dir: &Path, now: OffsetDateTime) -> Vec<ImportReport> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        let mut files: Vec<_> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for path in files {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let lower = name.to_ascii_lowercase();
            let known = [".zip", ".tar.gz", ".tgz", ".tar", ".yml", ".yaml"];
            if name.starts_with('.') || !known.iter().any(|k| lower.ends_with(k)) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            let size = meta.len() as i64;
            if now.unix_timestamp() - mtime < SETTLE_SECS {
                continue;
            }
            let seen: Option<(i64, i64)> = lock(&self.conn)
                .query_row(
                    "SELECT size, mtime FROM sigma_inbox WHERE file = ?1",
                    [&name],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .unwrap_or(None);
            if seen == Some((size, mtime)) {
                continue;
            }
            if meta.len() > MAX_ARCHIVE {
                tracing::warn!(file = %name, size, "Sigma archive is too large to import");
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(file = %name, error = %e, "Sigma archive unreadable");
                    continue;
                }
            };
            match self.import(&bytes, &name, "inbox", now) {
                Ok(r) => {
                    if let Err(e) = lock(&self.conn).execute(
                        "INSERT INTO sigma_inbox (file, size, mtime, imported) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(file) DO UPDATE SET size = ?2, mtime = ?3, imported = ?4",
                        params![name, size, mtime, now.unix_timestamp()],
                    ) {
                        tracing::warn!(file = %name, error = %e, "Sigma inbox record not written");
                    }
                    out.push(r);
                }
                Err(e) => tracing::warn!(file = %name, error = %e, "Sigma archive did not import"),
            }
        }
        out
    }
}
