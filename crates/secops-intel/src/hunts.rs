//! Saved hunts, Livehunt style. A YARA hunt holds YARA source checked by yara-x; enabled ones
//! go to endpoint agents in their policy ([`IocStore::enabled_yara_rules`]) and a hit they
//! report (`edr.detection` with `yara.rule`) becomes a sighting. A pattern hunt holds a
//! secops-query search or a list of field conditions, checked on every event at ingest and over
//! the retained events when it is created or changed.

use crate::error::{IntelError, Result};
use crate::store::{IocStore, from_ts, ts};
use ipnet::IpNet;
use rusqlite::{OptionalExtension, params};
use secops_core::{Alert, Entity, EntityKind, Event, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Alerts of hunt `7` carry the rule id `intel.hunt.7`.
pub const RULE_PREFIX: &str = "intel.hunt.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HuntKind {
    Yara,
    Pattern,
}

impl HuntKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            HuntKind::Yara => "yara",
            HuntKind::Pattern => "pattern",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Eq,
    Ne,
    Contains,
    Startswith,
    Endswith,
    Regex,
    Cidr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: Op,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Hunt {
    pub id: i64,
    pub name: String,
    pub kind: HuntKind,
    pub description: String,
    pub source: String,
    pub query: String,
    pub conditions: Vec<Condition>,
    pub severity: Severity,
    pub enabled: bool,
    /// The YARA rule identifiers in `source`.
    pub rule_names: Vec<String>,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated: OffsetDateTime,
    pub matches: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_match: Option<OffsetDateTime>,
}

/// A new hunt or its replacement, as the API takes it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HuntSpec {
    pub name: String,
    pub kind: HuntKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default = "medium")]
    pub severity: Severity,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn medium() -> Severity {
    Severity::Medium
}

fn yes() -> bool {
    true
}

/// The result of checking a hunt's rule.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Validation {
    pub ok: bool,
    pub error: Option<String>,
    pub rules: Vec<String>,
}

/// A YARA hunt as endpoint agents get it in their policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct YaraRule {
    /// The hunt id.
    pub id: i64,
    /// The hunt name.
    pub name: String,
    /// YARA source; it may hold several rules.
    pub source: String,
}

const MAX_SOURCE: usize = 256 * 1024;

/// Compiles YARA source with yara-x and lists its rule identifiers.
pub fn compile_yara(source: &str) -> std::result::Result<(yara_x::Rules, Vec<String>), String> {
    if source.trim().is_empty() {
        return Err("the YARA source is empty".into());
    }
    if source.len() > MAX_SOURCE {
        return Err(format!("YARA source is at most {MAX_SOURCE} bytes"));
    }
    let rules = yara_x::compile(source).map_err(|e| e.to_string())?;
    let names: Vec<String> = rules.iter().map(|r| r.identifier().to_owned()).collect();
    if names.is_empty() {
        return Err("the YARA source defines no rule".into());
    }
    Ok((rules, names))
}

/// Runs YARA source over a sample and returns the matching rule identifiers.
pub fn test_yara(source: &str, sample: &[u8]) -> std::result::Result<Vec<String>, String> {
    let (rules, _) = compile_yara(source)?;
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(std::time::Duration::from_secs(10));
    let results = scanner.scan(sample).map_err(|e| e.to_string())?;
    Ok(results
        .matching_rules()
        .map(|r| r.identifier().to_owned())
        .collect())
}

/// A pattern hunt ready to check events.
#[derive(Debug, Clone)]
pub enum Pattern {
    Query(secops_store::Filter),
    Conditions(Vec<(Condition, Check)>),
}

#[derive(Debug, Clone)]
pub enum Check {
    Text(String),
    Regex(regex::Regex),
    Net(IpNet),
}

impl Pattern {
    /// Compiles a hunt's query (a search stage without pipes) or its conditions.
    pub fn compile(query: &str, conditions: &[Condition]) -> std::result::Result<Pattern, String> {
        let query = query.trim();
        match (query.is_empty(), conditions.is_empty()) {
            (false, false) => return Err("give a query or conditions, not both".into()),
            (true, true) => return Err("a pattern hunt needs a query or conditions".into()),
            _ => {}
        }
        if !query.is_empty() {
            let q = secops_query::parse(query).map_err(|e| e.to_string())?;
            if !q.commands.is_empty() {
                return Err("a hunt query is a search without pipes".into());
            }
            if q.search.is_none() {
                return Err("a hunt query must search for something".into());
            }
            return Ok(Pattern::Query(q.filter()));
        }
        if conditions.len() > 20 {
            return Err("at most 20 conditions".into());
        }
        let mut out = Vec::new();
        for c in conditions {
            if c.field.trim().is_empty() {
                return Err("a condition needs a field".into());
            }
            let check = match c.op {
                Op::Regex => Check::Regex(
                    regex::RegexBuilder::new(&c.value)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|e| format!("{}: {e}", c.field))?,
                ),
                Op::Cidr => Check::Net(
                    c.value
                        .trim()
                        .parse::<IpNet>()
                        .or_else(|_| c.value.trim().parse::<IpAddr>().map(IpNet::from))
                        .map_err(|_| {
                            format!("{}: {:?} is not an address range", c.field, c.value)
                        })?,
                ),
                _ => Check::Text(c.value.to_lowercase()),
            };
            out.push((c.clone(), check));
        }
        Ok(Pattern::Conditions(out))
    }

    /// Whether the event matches; for conditions, the first condition's field and value say
    /// what matched.
    pub fn matches(&self, ev: &Event) -> Option<(String, String)> {
        match self {
            Pattern::Query(f) => f.matches(ev).then(|| ("query".to_owned(), String::new())),
            Pattern::Conditions(list) => {
                for (c, check) in list {
                    let v = ev.get(&c.field);
                    let ok = match (c.op, check, &v) {
                        (Op::Ne, Check::Text(want), v) => {
                            v.as_deref().is_none_or(|v| v.to_lowercase() != *want)
                        }
                        (_, _, None) => false,
                        (Op::Eq, Check::Text(w), Some(v)) => v.to_lowercase() == *w,
                        (Op::Contains, Check::Text(w), Some(v)) => v.to_lowercase().contains(w),
                        (Op::Startswith, Check::Text(w), Some(v)) => {
                            v.to_lowercase().starts_with(w.as_str())
                        }
                        (Op::Endswith, Check::Text(w), Some(v)) => {
                            v.to_lowercase().ends_with(w.as_str())
                        }
                        (Op::Regex, Check::Regex(r), Some(v)) => r.is_match(v),
                        (Op::Cidr, Check::Net(n), Some(v)) => {
                            v.trim().parse::<IpAddr>().is_ok_and(|ip| n.contains(&ip))
                        }
                        _ => false,
                    };
                    if !ok {
                        return None;
                    }
                }
                let first = &list[0].0;
                Some((
                    first.field.clone(),
                    ev.get(&first.field).unwrap_or_default(),
                ))
            }
        }
    }

    /// A store filter that narrows the candidates: the query itself, or the condition fields
    /// being present.
    pub fn prefilter(&self) -> secops_store::Filter {
        match self {
            Pattern::Query(f) => f.clone(),
            Pattern::Conditions(list) => secops_store::Filter::And(
                list.iter()
                    .filter(|(c, _)| c.op != Op::Ne)
                    .map(|(c, _)| secops_store::Filter::eq(&c.field, "*"))
                    .collect(),
            ),
        }
    }
}

/// Checks a hunt's rule without storing it.
pub fn validate(kind: HuntKind, source: &str, query: &str, conditions: &[Condition]) -> Validation {
    let r = match kind {
        HuntKind::Yara => compile_yara(source).map(|(_, names)| names),
        HuntKind::Pattern => Pattern::compile(query, conditions).map(|_| Vec::new()),
    };
    match r {
        Ok(rules) => Validation {
            ok: true,
            error: None,
            rules,
        },
        Err(e) => Validation {
            ok: false,
            error: Some(e),
            rules: Vec::new(),
        },
    }
}

const COLS: &str = "id, name, kind, description, source, query, conditions, severity, enabled,
    rule_names, author, created, updated, matches, last_match";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Hunt> {
    let kind: String = r.get(2)?;
    let conditions: String = r.get(6)?;
    let sev: String = r.get(7)?;
    let names: String = r.get(9)?;
    Ok(Hunt {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: if kind == "yara" {
            HuntKind::Yara
        } else {
            HuntKind::Pattern
        },
        description: r.get(3)?,
        source: r.get(4)?,
        query: r.get(5)?,
        conditions: serde_json::from_str(&conditions).unwrap_or_default(),
        severity: serde_json::from_value(serde_json::Value::String(sev))
            .unwrap_or(Severity::Medium),
        enabled: r.get::<_, i64>(8)? != 0,
        rule_names: serde_json::from_str(&names).unwrap_or_default(),
        author: r.get(10)?,
        created: from_ts(r.get(11)?),
        updated: from_ts(r.get(12)?),
        matches: r.get::<_, i64>(13)?.max(0) as u64,
        last_match: r.get::<_, Option<i64>>(14)?.map(from_ts),
    })
}

fn checked(spec: &HuntSpec) -> Result<Vec<String>> {
    let name = spec.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(IntelError::Invalid(
            "a hunt name is 1 to 128 characters".into(),
        ));
    }
    if spec.description.len() > 4000 {
        return Err(IntelError::Invalid(
            "a description is at most 4000 characters".into(),
        ));
    }
    let v = validate(spec.kind, &spec.source, &spec.query, &spec.conditions);
    match v.error {
        Some(e) => Err(IntelError::Invalid(e)),
        None => Ok(v.rules),
    }
}

impl IocStore {
    pub fn hunts(&self) -> Result<Vec<Hunt>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM intel_hunts ORDER BY name COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn hunt(&self, id: i64) -> Result<Option<Hunt>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLS} FROM intel_hunts WHERE id = ?1"),
                params![id],
                row,
            )
            .optional()?)
    }

    pub fn create_hunt(&self, spec: &HuntSpec, author: &str, now: OffsetDateTime) -> Result<Hunt> {
        let names = checked(spec)?;
        let conn = self.conn();
        let r = conn.execute(
            "INSERT INTO intel_hunts (name, kind, description, source, query, conditions, severity,
               enabled, rule_names, author, created, updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
            params![
                spec.name.trim(),
                spec.kind.as_str(),
                spec.description,
                if spec.kind == HuntKind::Yara {
                    spec.source.as_str()
                } else {
                    ""
                },
                if spec.kind == HuntKind::Pattern {
                    spec.query.trim()
                } else {
                    ""
                },
                serde_json::to_string(if spec.kind == HuntKind::Pattern {
                    &spec.conditions[..]
                } else {
                    &[]
                })
                .unwrap_or_else(|_| "[]".into()),
                spec.severity.as_str(),
                spec.enabled,
                serde_json::to_string(&names).unwrap_or_else(|_| "[]".into()),
                author,
                ts(now),
            ],
        );
        match r {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(IntelError::Invalid(format!(
                    "a hunt named {} exists",
                    spec.name.trim()
                )));
            }
            r => r?,
        };
        let id = conn.last_insert_rowid();
        drop(conn);
        Ok(self.hunt(id)?.expect("just stored"))
    }

    /// Replaces a hunt's rule and settings. Returns the hunt and whether its rule changed.
    pub fn update_hunt(
        &self,
        id: i64,
        spec: &HuntSpec,
        now: OffsetDateTime,
    ) -> Result<Option<(Hunt, bool)>> {
        let Some(old) = self.hunt(id)? else {
            return Ok(None);
        };
        let names = checked(spec)?;
        let changed = old.kind != spec.kind
            || old.source != spec.source
            || old.query != spec.query.trim()
            || old.conditions != spec.conditions;
        let r = self.conn().execute(
            "UPDATE intel_hunts SET name = ?2, kind = ?3, description = ?4, source = ?5, query = ?6,
               conditions = ?7, severity = ?8, enabled = ?9, rule_names = ?10, updated = ?11 WHERE id = ?1",
            params![
                id,
                spec.name.trim(),
                spec.kind.as_str(),
                spec.description,
                if spec.kind == HuntKind::Yara { spec.source.as_str() } else { "" },
                if spec.kind == HuntKind::Pattern { spec.query.trim() } else { "" },
                serde_json::to_string(if spec.kind == HuntKind::Pattern { &spec.conditions[..] } else { &[] })
                    .unwrap_or_else(|_| "[]".into()),
                spec.severity.as_str(),
                spec.enabled,
                serde_json::to_string(&names).unwrap_or_else(|_| "[]".into()),
                ts(now),
            ],
        );
        if let Err(rusqlite::Error::SqliteFailure(e, _)) = &r
            && e.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return Err(IntelError::Invalid(format!(
                "a hunt named {} exists",
                spec.name.trim()
            )));
        }
        r?;
        Ok(self.hunt(id)?.map(|h| (h, changed)))
    }

    pub fn set_hunt_enabled(
        &self,
        id: i64,
        enabled: bool,
        now: OffsetDateTime,
    ) -> Result<Option<Hunt>> {
        self.conn().execute(
            "UPDATE intel_hunts SET enabled = ?2, updated = ?3 WHERE id = ?1",
            params![id, enabled, ts(now)],
        )?;
        self.hunt(id)
    }

    pub fn delete_hunt(&self, id: i64) -> Result<bool> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM intel_sightings WHERE hunt_id = ?1",
            params![id],
        )?;
        Ok(conn.execute("DELETE FROM intel_hunts WHERE id = ?1", params![id])? == 1)
    }

    /// Adds match counts: hunt id to (matches, latest match time).
    pub fn add_hunt_matches(&self, counts: &HashMap<i64, (u64, OffsetDateTime)>) -> Result<()> {
        if counts.is_empty() {
            return Ok(());
        }
        self.in_batch(|| {
            let conn = self.conn();
            let mut stmt = conn.prepare(
                "UPDATE intel_hunts SET matches = matches + ?2,
                   last_match = MAX(COALESCE(last_match, 0), ?3) WHERE id = ?1",
            )?;
            for (id, (n, t)) in counts {
                stmt.execute(params![id, *n as i64, ts(*t)])?;
            }
            Ok(())
        })
    }

    /// The enabled YARA hunts, for the endpoint agent policy.
    pub fn enabled_yara_rules(&self) -> Result<Vec<YaraRule>> {
        Ok(self
            .hunts()?
            .into_iter()
            .filter(|h| h.enabled && h.kind == HuntKind::Yara)
            .map(|h| YaraRule {
                id: h.id,
                name: h.name,
                source: h.source,
            })
            .collect())
    }
}

/// [`IocStore::enabled_yara_rules`] as a free function.
pub fn enabled_yara_rules(store: &IocStore) -> Result<Vec<YaraRule>> {
    store.enabled_yara_rules()
}

/// The compiled enabled hunts, swapped whole by the matcher.
#[derive(Debug, Default)]
pub struct HuntSet {
    pub(crate) patterns: Vec<(Arc<Hunt>, Pattern)>,
    /// YARA rule identifier to the hunts that define it.
    pub(crate) yara: HashMap<String, Vec<Arc<Hunt>>>,
}

impl HuntSet {
    pub fn load(store: &IocStore) -> Result<HuntSet> {
        let mut set = HuntSet::default();
        for h in store.hunts()?.into_iter().filter(|h| h.enabled) {
            let h = Arc::new(h);
            match h.kind {
                HuntKind::Pattern => match Pattern::compile(&h.query, &h.conditions) {
                    Ok(p) => set.patterns.push((h, p)),
                    Err(e) => {
                        tracing::warn!(hunt = h.id, error = %e, "hunt does not compile; skipped")
                    }
                },
                HuntKind::Yara => {
                    for r in &h.rule_names {
                        set.yara.entry(r.clone()).or_default().push(h.clone());
                    }
                }
            }
        }
        Ok(set)
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty() && self.yara.is_empty()
    }
}

fn risk_for(s: Severity) -> u32 {
    match s {
        Severity::Critical => 80,
        Severity::High => 60,
        Severity::Medium => 40,
        Severity::Low => 20,
        Severity::Info | Severity::Debug => 10,
    }
}

/// An alert for a hunt's matches on one host.
pub fn hunt_alert(
    h: &Hunt,
    host: &str,
    events: &[&Event],
    now: OffsetDateTime,
    retro: bool,
) -> Alert {
    let mut entities: BTreeSet<Entity> = BTreeSet::new();
    if !host.is_empty() {
        entities.insert(Entity::new(EntityKind::Host, host));
    }
    for e in events.iter().take(100) {
        for ip in [&e.src_ip, &e.dst_ip].into_iter().flatten() {
            entities.insert(Entity::new(EntityKind::Ip, ip));
        }
        if let Some(u) = &e.user {
            entities.insert(Entity::new(EntityKind::User, u));
        }
    }
    let how = if retro { "stored events" } else { "an event" };
    Alert {
        id: Uuid::now_v7(),
        time: now,
        rule_id: format!("{RULE_PREFIX}{}", h.id),
        title: format!("Hunt {} matched", h.name),
        severity: h.severity,
        risk: risk_for(h.severity),
        techniques: Vec::new(),
        entities: entities.into_iter().collect(),
        event_ids: events.iter().take(100).map(|e| e.id).collect(),
        summary: format!(
            "Hunt {} ({}) matched {} on {}",
            h.name,
            h.description.lines().next().unwrap_or("pattern hunt"),
            if events.len() == 1 {
                how.to_owned()
            } else {
                format!("{} {how}", events.len())
            },
            if host.is_empty() {
                "an unnamed host"
            } else {
                host
            }
        ),
        server_name: None,
        incident_id: None,
    }
}

/// What a pattern hunt finds among stored events.
#[derive(Debug, Clone, Serialize)]
pub struct HuntSearch {
    pub hits: usize,
    pub scanned: usize,
    pub sample: Vec<Event>,
    #[serde(skip)]
    pub alerts: Vec<Alert>,
}

/// Searches stored events for a pattern hunt: at most `limit` candidates from the store's
/// prefilter, each checked in full. With `hunt` given, one alert per host is built.
pub fn search_events(
    store: &secops_store::Store,
    pattern: &Pattern,
    range: secops_core::TimeRange,
    limit: usize,
    hunt: Option<&Hunt>,
    now: OffsetDateTime,
) -> Result<HuntSearch> {
    let candidates = store
        .search(&pattern.prefilter(), range, limit)
        .map_err(|e| IntelError::Invalid(format!("searching stored events failed: {e}")))?;
    let matched: Vec<&Event> = candidates
        .iter()
        .filter(|e| pattern.matches(e).is_some())
        .collect();
    let mut alerts = Vec::new();
    if let Some(h) = hunt {
        let mut by_host: HashMap<&str, Vec<&Event>> = HashMap::new();
        for e in &matched {
            by_host.entry(e.host.as_str()).or_default().push(e);
        }
        let mut hosts: Vec<_> = by_host.into_iter().collect();
        hosts.sort_by(|a, b| a.0.cmp(b.0));
        for (host, evs) in hosts {
            alerts.push(hunt_alert(h, host, &evs, now, true));
        }
    }
    Ok(HuntSearch {
        hits: matched.len(),
        scanned: candidates.len(),
        sample: matched.iter().take(20).map(|e| (*e).clone()).collect(),
        alerts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    const RULE: &str = r#"
rule EvilString {
  strings:
    $a = "evil-marker"
  condition:
    $a
}
rule Other { condition: false }
"#;

    fn yara_spec() -> HuntSpec {
        HuntSpec {
            name: "evil".into(),
            kind: HuntKind::Yara,
            description: String::new(),
            source: RULE.into(),
            query: String::new(),
            conditions: Vec::new(),
            severity: Severity::High,
            enabled: true,
        }
    }

    #[test]
    fn yara_hunts_validate_test_and_reach_agent_policy() {
        let v = validate(HuntKind::Yara, RULE, "", &[]);
        assert!(v.ok, "{v:?}");
        assert_eq!(v.rules, ["EvilString", "Other"]);
        let bad = validate(HuntKind::Yara, "rule x { condition: nope }", "", &[]);
        assert!(!bad.ok && bad.error.is_some());
        assert!(!validate(HuntKind::Yara, "  ", "", &[]).ok);
        assert_eq!(
            test_yara(RULE, b"some evil-marker here").unwrap(),
            ["EvilString"]
        );
        assert!(test_yara(RULE, b"clean").unwrap().is_empty());

        let s = IocStore::in_memory().unwrap();
        let h = s.create_hunt(&yara_spec(), "ana", now()).unwrap();
        assert_eq!(h.rule_names, ["EvilString", "Other"]);
        assert!(
            s.create_hunt(&yara_spec(), "ana", now()).is_err(),
            "names are unique"
        );
        let rules = s.enabled_yara_rules().unwrap();
        assert_eq!(
            rules,
            [YaraRule {
                id: h.id,
                name: "evil".into(),
                source: RULE.into()
            }]
        );
        s.set_hunt_enabled(h.id, false, now()).unwrap();
        assert!(enabled_yara_rules(&s).unwrap().is_empty());
        let set = HuntSet::load(&s).unwrap();
        assert!(set.is_empty());
        s.set_hunt_enabled(h.id, true, now()).unwrap();
        assert_eq!(HuntSet::load(&s).unwrap().yara["EvilString"][0].id, h.id);
        assert!(s.delete_hunt(h.id).unwrap());
        assert!(!s.delete_hunt(h.id).unwrap());
    }

    #[test]
    fn yara_hunts_can_use_builtin_modules() {
        let rule = r#"
import "math"
rule MeanA {
  condition:
    math.mean(0, filesize) == 65.0
}
"#;
        assert_eq!(test_yara(rule, b"AAAA").unwrap(), ["MeanA"]);
        assert!(test_yara(rule, b"AAAB").unwrap().is_empty());
    }

    fn ev(host: &str, src: &str, process: &str) -> Event {
        let mut e = Event::new("test", host, "msg");
        e.time = now();
        e.src_ip = Some(src.into());
        e.process = Some(process.into());
        e.fields.insert(
            "process.command_line".into(),
            format!("{process} -enc AAAA"),
        );
        e
    }

    #[test]
    fn pattern_hunts_match_queries_and_conditions() {
        let q = Pattern::compile("process=powershell.exe", &[]).unwrap();
        assert!(q.matches(&ev("h", "10.0.0.1", "powershell.exe")).is_some());
        assert!(q.matches(&ev("h", "10.0.0.1", "cmd.exe")).is_none());
        assert!(Pattern::compile("x=1 | stats count", &[]).is_err());
        assert!(Pattern::compile("", &[]).is_err());
        let conds = vec![
            Condition {
                field: "process.command_line".into(),
                op: Op::Contains,
                value: "-ENC".into(),
            },
            Condition {
                field: "src_ip".into(),
                op: Op::Cidr,
                value: "10.0.0.0/8".into(),
            },
            Condition {
                field: "user".into(),
                op: Op::Ne,
                value: "svc".into(),
            },
            Condition {
                field: "process".into(),
                op: Op::Regex,
                value: "^power".into(),
            },
        ];
        let p = Pattern::compile("", &conds).unwrap();
        let m = p.matches(&ev("h", "10.1.2.3", "powershell.exe")).unwrap();
        assert_eq!(m.0, "process.command_line");
        assert!(
            p.matches(&ev("h", "192.0.2.1", "powershell.exe")).is_none(),
            "outside the range"
        );
        let mut svc = ev("h", "10.1.2.3", "powershell.exe");
        svc.user = Some("SVC".into());
        assert!(p.matches(&svc).is_none(), "ne is case-insensitive");
        for bad in [
            Condition {
                field: "x".into(),
                op: Op::Regex,
                value: "(".into(),
            },
            Condition {
                field: "x".into(),
                op: Op::Cidr,
                value: "nope".into(),
            },
            Condition {
                field: " ".into(),
                op: Op::Eq,
                value: "1".into(),
            },
        ] {
            assert!(Pattern::compile("", &[bad]).is_err());
        }
        assert!(
            !validate(HuntKind::Pattern, "", "a=1", &conds).ok,
            "not both"
        );
        let h = Hunt {
            id: 7,
            name: "ps".into(),
            kind: HuntKind::Pattern,
            description: "Encoded PowerShell".into(),
            source: String::new(),
            query: String::new(),
            conditions: conds,
            severity: Severity::High,
            enabled: true,
            rule_names: vec![],
            author: "ana".into(),
            created: now(),
            updated: now(),
            matches: 0,
            last_match: None,
        };
        let e = ev("web1", "10.1.2.3", "powershell.exe");
        let a = hunt_alert(&h, "web1", &[&e], now(), false);
        assert_eq!(a.rule_id, "intel.hunt.7");
        assert_eq!(a.event_ids, vec![e.id]);
        assert!(a.entities.contains(&Entity::new(EntityKind::Host, "web1")));
    }

    #[test]
    fn pattern_hunt_crud_detects_rule_changes() {
        let s = IocStore::in_memory().unwrap();
        let spec = HuntSpec {
            name: "ps".into(),
            kind: HuntKind::Pattern,
            description: String::new(),
            source: String::new(),
            query: "process=powershell.exe".into(),
            conditions: Vec::new(),
            severity: Severity::Medium,
            enabled: true,
        };
        let h = s.create_hunt(&spec, "ana", now()).unwrap();
        let (_, changed) = s
            .update_hunt(
                h.id,
                &HuntSpec {
                    description: "x".into(),
                    ..spec.clone()
                },
                now(),
            )
            .unwrap()
            .unwrap();
        assert!(!changed);
        let (h2, changed) = s
            .update_hunt(
                h.id,
                &HuntSpec {
                    query: "process=pwsh.exe".into(),
                    ..spec.clone()
                },
                now(),
            )
            .unwrap()
            .unwrap();
        assert!(changed && h2.query == "process=pwsh.exe");
        assert!(s.update_hunt(999, &spec, now()).unwrap().is_none());
        let bad = HuntSpec {
            query: "a=1 | head 1".into(),
            ..spec
        };
        assert!(s.update_hunt(h.id, &bad, now()).is_err());
        assert_eq!(HuntSet::load(&s).unwrap().patterns.len(), 1);
    }
}
