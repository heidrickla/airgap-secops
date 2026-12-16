//! The Sigma compiler: one Sigma rule (and the admin's tuning) into a secops-detect stream
//! rule. Every construct it cannot express is reported by name; a rule with any such
//! problem does not compile, so nothing is silently dropped. A rule whose logsource or
//! fields have no mapping still compiles, with what is missing listed, and stays off by
//! default.

use crate::mapping::{FieldMapping, LogsourceMap};
use crate::model::{Body, Correlation, SigmaRule};
use crate::value::lower;
use regex::Regex;
use secops_core::{Severity, Technique};
use secops_detect::{Cond, Detection, Engine, Rule, RuleKind, Span, Threshold};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Selection names the compiler adds; Sigma's own names never start with two underscores.
pub const LOGSOURCE_SEL: &str = "__logsource";
const EXCLUDE_SEL: &str = "__exclude_";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExclusionOp {
    #[default]
    Equals,
    Contains,
}

/// An admin's exclusion: events whose `field` equals (or contains) `value` never fire the rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    pub field: String,
    #[serde(default)]
    pub op: ExclusionOp,
    pub value: String,
}

/// The admin's choices for one rule, kept across re-imports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tuning {
    /// None follows the default (status, level and mapping decide).
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
}

impl Tuning {
    pub fn validate(&self) -> Result<(), String> {
        for e in &self.exclusions {
            let f = e.field.trim();
            if f.is_empty() || f.contains(['|', ' ']) {
                return Err(format!(
                    "exclusion field {:?} must be one event field name",
                    e.field
                ));
            }
            if e.value.is_empty() {
                return Err(format!("the exclusion on {f} has no value"));
            }
        }
        if self.exclusions.len() > 100 {
            return Err("at most 100 exclusions per rule".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Compiled {
    /// The engine rule, id `sigma-<sigma id>`.
    pub rule: Rule,
    /// Event kinds the rule can match; None means any kind.
    pub kinds: Option<Vec<String>>,
    /// The mapping entry the logsource matched.
    pub logsource: Option<String>,
    /// The operating system that entry requires, if any ([`LogsourceMap::os`]).
    pub os: Option<String>,
    /// What has no mapping: the logsource, or field names. Empty means fully mapped.
    pub unmapped: Vec<String>,
}

impl Compiled {
    pub fn mapped(&self) -> bool {
        self.unmapped.is_empty()
    }
}

pub fn engine_id(sigma_id: &str) -> String {
    let clean: String = sigma_id
        .chars()
        .map(|c| if c.is_whitespace() { '-' } else { c })
        .collect();
    format!("sigma-{clean}")
}

pub fn severity_of(level: &str) -> Severity {
    match level {
        "informational" => Severity::Info,
        "low" => Severity::Low,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Medium,
    }
}

fn risk_of(s: Severity) -> u32 {
    match s {
        Severity::Debug | Severity::Info => 0,
        Severity::Low => 10,
        Severity::Medium => 25,
        Severity::High => 45,
        Severity::Critical => 80,
    }
}

/// ATT&CK techniques with their tactic: the engine's table where it knows the technique,
/// else the rule's first tactic tag. A technique with neither is left out of coverage.
/// The engine's matrix predates ATT&CK v19, so Stealth and Defense Impairment count under
/// its Defense Evasion column.
pub fn techniques(r: &SigmaRule) -> Vec<Technique> {
    let tactics: Vec<String> = r
        .tactics()
        .into_iter()
        .map(|t| match t.as_str() {
            "stealth" | "defense-impairment" => "defense-evasion".to_owned(),
            _ => t,
        })
        .collect();
    r.techniques()
        .into_iter()
        .filter_map(|id| {
            let tactic = secops_detect::attack::TECHNIQUES
                .iter()
                .find(|t| t.0 == id)
                .map(|t| t.1.to_owned())
                .or_else(|| tactics.first().cloned())?;
            Some(Technique { id, tactic })
        })
        .collect()
}

/// The attribution the Detection Rule License asks for, carried into the engine rule.
pub fn attribution(r: &SigmaRule) -> String {
    let license = if r.license.is_empty() {
        "Detection Rule License (DRL) 1.1"
    } else {
        r.license.as_str()
    };
    let author = if r.author.is_empty() {
        "unknown author"
    } else {
        r.author.as_str()
    };
    format!("Sigma rule {} by {author}. License: {license}.", r.id)
}

fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(p) => rest = &rest[p + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// Expands `1 of x*` / `all of them` into explicit selections, as Sigma defines them
/// (`them` leaves out names starting with an underscore).
fn expand(c: &Cond, names: &[String]) -> Result<Cond, String> {
    Ok(match c {
        Cond::Sel(n) => {
            if !names.contains(n) {
                return Err(format!("the condition names an unknown selection `{n}`"));
            }
            Cond::Sel(n.clone())
        }
        Cond::Not(x) => Cond::Not(Box::new(expand(x, names)?)),
        Cond::And(v) => Cond::And(
            v.iter()
                .map(|x| expand(x, names))
                .collect::<Result<_, _>>()?,
        ),
        Cond::Or(v) => Cond::Or(
            v.iter()
                .map(|x| expand(x, names))
                .collect::<Result<_, _>>()?,
        ),
        Cond::Of { all, pattern } => {
            let mut hits: Vec<Cond> = names
                .iter()
                .filter(|n| glob(pattern, n) && !(pattern == "*" && n.starts_with('_')))
                .map(|n| Cond::Sel(n.clone()))
                .collect();
            match hits.len() {
                0 => return Err(format!("`of {pattern}` matches no selection")),
                1 => hits.remove(0),
                _ if *all => Cond::And(hits),
                _ => Cond::Or(hits),
            }
        }
    })
}

fn substitute(c: &Cond, exprs: &BTreeMap<String, Cond>) -> Cond {
    match c {
        Cond::Sel(n) => exprs.get(n).cloned().unwrap_or_else(|| c.clone()),
        Cond::Not(x) => Cond::Not(Box::new(substitute(x, exprs))),
        Cond::And(v) => Cond::And(v.iter().map(|x| substitute(x, exprs)).collect()),
        Cond::Or(v) => Cond::Or(v.iter().map(|x| substitute(x, exprs)).collect()),
        Cond::Of { .. } => c.clone(),
    }
}

struct Ctx<'a> {
    mapping: &'a FieldMapping,
    ls: Option<&'a LogsourceMap>,
    problems: Vec<String>,
    unmapped: Vec<String>,
}

impl Ctx<'_> {
    fn field(&mut self, sigma: &str) -> String {
        match self.mapping.resolve(self.ls, sigma) {
            Some(f) => f,
            None => {
                // Under an unmapped logsource the logsource is what is missing.
                let what = format!("field {sigma}");
                if self.ls.is_some() && !self.unmapped.contains(&what) {
                    self.unmapped.push(what);
                }
                sigma.to_owned()
            }
        }
    }

    /// One Sigma map of field tests, as engine maps that all must match (more than one
    /// only when two tests lower onto the same engine key).
    fn lower_map(&mut self, sel: &str, m: &Mapping) -> Vec<Mapping> {
        let mut maps: Vec<Mapping> = vec![Mapping::new()];
        if m.is_empty() {
            self.problems.push(format!("selection `{sel}` is empty"));
        }
        for (k, v) in m {
            let Some(key) = k.as_str() else {
                self.problems
                    .push(format!("selection `{sel}` has a key that is not text"));
                continue;
            };
            let mut parts = key.split('|');
            let sigma_field = parts.next().unwrap_or_default().trim().to_owned();
            let mut mods: Vec<&str> = parts.collect();
            let (field, keyword) = if sigma_field.is_empty() {
                ("message".to_owned(), true)
            } else {
                (self.field(&sigma_field), false)
            };
            const MATCHERS: [&str; 10] = [
                "contains",
                "startswith",
                "endswith",
                "re",
                "cidr",
                "exists",
                "lt",
                "lte",
                "gt",
                "gte",
            ];
            if keyword
                && !mods
                    .iter()
                    .any(|m| MATCHERS.contains(&m.to_ascii_lowercase().as_str()))
            {
                mods.insert(0, "contains");
            }
            let mapping = self.mapping;
            let ls = self.ls;
            let map_value = |val: &str| mapping.value(ls, &sigma_field, val).map(String::from);
            match lower(&field, &mods, v, &map_value) {
                Ok(l) => {
                    let lk = Value::String(l.key);
                    match maps.iter_mut().find(|m| !m.contains_key(&lk)) {
                        Some(slot) => {
                            slot.insert(lk, l.value);
                        }
                        None => {
                            let mut extra = Mapping::new();
                            extra.insert(lk, l.value);
                            maps.push(extra);
                        }
                    }
                }
                Err(e) => self
                    .problems
                    .push(format!("selection `{sel}`, `{key}`: {e}")),
            }
        }
        maps
    }

    /// A selection as alternatives (OR) of engine-map groups (AND).
    fn lower_selection(&mut self, name: &str, v: &Value) -> Vec<Vec<Mapping>> {
        let keywords = |words: Vec<Value>| {
            let mut m = Mapping::new();
            m.insert(Value::String("|contains".into()), Value::Sequence(words));
            m
        };
        match v {
            Value::Mapping(m) => vec![self.lower_map(name, m)],
            Value::Sequence(items) if items.is_empty() => {
                self.problems.push(format!("selection `{name}` is empty"));
                Vec::new()
            }
            Value::Sequence(items) if items.iter().all(Value::is_mapping) => items
                .iter()
                .filter_map(Value::as_mapping)
                .map(|m| self.lower_map(name, m))
                .collect(),
            Value::Sequence(items)
                if items
                    .iter()
                    .all(|i| matches!(i, Value::String(_) | Value::Number(_) | Value::Bool(_))) =>
            {
                vec![self.lower_map(name, &keywords(items.clone()))]
            }
            Value::String(_) | Value::Number(_) => {
                vec![self.lower_map(name, &keywords(vec![v.clone()]))]
            }
            _ => {
                self.problems.push(format!(
                    "selection `{name}` must be a map, a list of maps or a list of keywords"
                ));
                Vec::new()
            }
        }
    }
}

static AGG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*count\(\s*(?P<f>[\w.\-]*)\s*\)\s*(?:by\s+(?P<by>[\w.\-]+(?:\s*,\s*[\w.\-]+)*))?\s*(?P<op>>=|>)\s*(?P<n>\d+)\s*$",
    )
    .expect("static regex")
});

/// Sigma timeframes and timespans: `30s`, `5m`, `1h`, `7d`.
fn span(s: &str) -> Result<Span, String> {
    let s = s.trim();
    if s.ends_with('M') || s.ends_with('y') {
        return Err(format!(
            "the time span `{s}` is longer than the engine's windows"
        ));
    }
    Span::parse(s).map_err(|e| format!("the time span `{s}`: {e}"))
}

fn count_threshold(op: &str, n: u32) -> u32 {
    if op == ">" { n.saturating_add(1) } else { n }
}

/// What the detection part compiles into.
struct Lowered {
    detection: Detection,
    threshold: Option<Threshold>,
}

fn lower_detection(
    rule: &SigmaRule,
    det: &Mapping,
    tuning: &Tuning,
    ctx: &mut Ctx<'_>,
) -> Option<Lowered> {
    let mut names = Vec::new();
    let mut selections: BTreeMap<String, Value> = BTreeMap::new();
    let mut exprs: BTreeMap<String, Cond> = BTreeMap::new();
    let mut condition = None;
    let mut timeframe = None;
    for (k, v) in det {
        let Some(k) = k.as_str() else {
            ctx.problems.push("a detection key is not text".into());
            continue;
        };
        match k {
            "condition" => condition = Some(v),
            "timeframe" => timeframe = v.as_str().map(str::to_owned),
            name if name.starts_with("__") => ctx.problems.push(format!(
                "selection names starting with `__` are reserved: `{name}`"
            )),
            name => {
                names.push(name.to_owned());
                let alts = ctx.lower_selection(name, v);
                if alts.iter().all(|a| a.len() == 1) {
                    let mut maps: Vec<Value> =
                        alts.into_iter().flatten().map(Value::Mapping).collect();
                    if maps.is_empty() {
                        continue;
                    }
                    let value = if maps.len() == 1 {
                        maps.remove(0)
                    } else {
                        Value::Sequence(maps)
                    };
                    selections.insert(name.to_owned(), value);
                } else {
                    let mut ors = Vec::new();
                    for (i, alt) in alts.into_iter().enumerate() {
                        let mut ands = Vec::new();
                        for (j, m) in alt.into_iter().enumerate() {
                            let sub = format!("{name}__{i}_{j}");
                            selections.insert(sub.clone(), Value::Mapping(m));
                            ands.push(Cond::Sel(sub));
                        }
                        ors.push(if ands.len() == 1 {
                            ands.remove(0)
                        } else {
                            Cond::And(ands)
                        });
                    }
                    exprs.insert(
                        name.to_owned(),
                        if ors.len() == 1 {
                            ors.remove(0)
                        } else {
                            Cond::Or(ors)
                        },
                    );
                }
            }
        }
    }
    let conds: Vec<String> = match condition {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Sequence(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(str::to_owned))
            .collect(),
        _ => {
            ctx.problems
                .push("the condition must be text or a list of texts".into());
            return None;
        }
    };
    if conds.is_empty() {
        ctx.problems.push("the condition is empty".into());
        return None;
    }
    let mut parsed = Vec::new();
    let mut threshold = None;
    for c in &conds {
        let (expr, agg) = match c.split_once('|') {
            Some((e, a)) => (e, Some(a)),
            None => (c.as_str(), None),
        };
        match Cond::parse(expr)
            .map_err(|e| e.to_string())
            .and_then(|p| expand(&p, &names))
        {
            Ok(p) => parsed.push(substitute(&p, &exprs)),
            Err(e) => ctx.problems.push(format!("condition `{c}`: {e}")),
        }
        if let Some(agg) = agg {
            if conds.len() > 1 {
                ctx.problems
                    .push("an aggregation in a list of conditions is not supported".into());
                continue;
            }
            let Some(caps) = AGG.captures(agg) else {
                ctx.problems.push(format!(
                    "the aggregation `{}` is not supported (only `count([field]) [by f] > n` and `>=`)",
                    agg.trim()
                ));
                continue;
            };
            let Some(tf) = &timeframe else {
                ctx.problems
                    .push("an aggregation needs a `timeframe`".into());
                continue;
            };
            let within = match span(tf) {
                Ok(s) => s,
                Err(e) => {
                    ctx.problems.push(e);
                    continue;
                }
            };
            let n: u32 = caps["n"].parse().unwrap_or(u32::MAX);
            let by = caps
                .name("by")
                .map(|b| b.as_str().split(',').map(|f| ctx.field(f.trim())).collect())
                .unwrap_or_default();
            let distinct = caps
                .name("f")
                .map(|f| f.as_str())
                .filter(|f| !f.is_empty())
                .map(|f| ctx.field(f));
            threshold = Some(Threshold {
                count: count_threshold(&caps["op"], n).max(1),
                within,
                by,
                distinct,
                require_public: false,
            });
        }
    }
    if parsed.is_empty() {
        return None;
    }
    let body = if parsed.len() == 1 {
        parsed.remove(0)
    } else {
        Cond::Or(parsed)
    };
    let mut parts = Vec::new();
    if let Some(ls) = ctx.ls {
        let mut m = Mapping::new();
        match ls.kinds.len() {
            0 => {}
            1 => {
                m.insert("kind".into(), Value::String(ls.kinds[0].clone()));
            }
            _ => {
                m.insert(
                    "kind".into(),
                    Value::Sequence(ls.kinds.iter().cloned().map(Value::String).collect()),
                );
            }
        }
        if let Some(w) = &ls.conditions {
            for (k, v) in w {
                m.insert(k.clone(), v.clone());
            }
        }
        if !m.is_empty() {
            selections.insert(LOGSOURCE_SEL.into(), Value::Mapping(m));
            parts.push(Cond::Sel(LOGSOURCE_SEL.into()));
        }
    }
    parts.push(body);
    let mut excl = Vec::new();
    for (i, e) in tuning.exclusions.iter().enumerate() {
        let name = format!("{EXCLUDE_SEL}{i}");
        let key = match e.op {
            ExclusionOp::Equals => e.field.trim().to_owned(),
            ExclusionOp::Contains => format!("{}|contains", e.field.trim()),
        };
        let mut m = Mapping::new();
        m.insert(Value::String(key), Value::String(e.value.clone()));
        selections.insert(name.clone(), Value::Mapping(m));
        excl.push(Cond::Sel(name));
    }
    match excl.len() {
        0 => {}
        1 => parts.push(Cond::Not(Box::new(excl.remove(0)))),
        _ => parts.push(Cond::Not(Box::new(Cond::Or(excl)))),
    }
    let condition = if parts.len() == 1 {
        parts.remove(0)
    } else {
        Cond::And(parts)
    };
    let _ = rule;
    Some(Lowered {
        detection: Detection {
            condition: condition.to_string(),
            selections,
        },
        threshold,
    })
}

fn description(r: &SigmaRule) -> String {
    let mut d = r.description.clone();
    if !r.falsepositives.is_empty() {
        d.push_str(&format!(
            "\n\nFalse positives: {}.",
            r.falsepositives.join("; ")
        ));
    }
    if !d.is_empty() {
        d.push_str("\n\n");
    }
    d.push_str(&attribution(r));
    d
}

fn finish(
    r: &SigmaRule,
    tuning: &Tuning,
    lowered: Lowered,
    ctx: Ctx<'_>,
) -> Result<Compiled, Vec<String>> {
    let severity = tuning.severity.unwrap_or_else(|| severity_of(&r.level));
    let rule = Rule {
        id: engine_id(&r.id),
        title: r.title.trim().to_owned(),
        description: description(r),
        severity,
        risk: risk_of(severity),
        techniques: techniques(r),
        enabled: true,
        kind: RuleKind::Stream,
        detection: Some(lowered.detection),
        threshold: lowered.threshold,
        prior: None,
        query: None,
        every: None,
        range: None,
        key: Vec::new(),
        tests: Vec::new(),
        notify: None,
    };
    let mut problems = ctx.problems;
    if problems.is_empty()
        && let Err(e) = Engine::new(vec![rule.clone()])
    {
        problems.push(format!(
            "the detection engine refused the compiled rule: {e}"
        ));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let kinds = ctx.ls.map(|l| l.kinds.clone()).filter(|k| !k.is_empty());
    Ok(Compiled {
        rule,
        kinds,
        logsource: ctx.ls.map(|l| l.name.clone()),
        os: ctx.ls.and_then(LogsourceMap::os),
        unmapped: ctx.unmapped,
    })
}

/// Compiles one Sigma rule. `lookup` finds a rule a correlation references, by id or name.
pub fn compile(
    r: &SigmaRule,
    mapping: &FieldMapping,
    tuning: &Tuning,
    lookup: &dyn Fn(&str) -> Option<SigmaRule>,
) -> Result<Compiled, Vec<String>> {
    tuning.validate().map_err(|e| vec![e])?;
    match &r.body {
        Body::Detection(det) => {
            let ls = mapping.logsource(&r.logsource);
            let mut ctx = Ctx {
                mapping,
                ls,
                problems: Vec::new(),
                unmapped: Vec::new(),
            };
            if ls.is_none() {
                ctx.unmapped.push(format!(
                    "logsource {} has no mapping",
                    if r.logsource.label().is_empty() {
                        "(none)".to_owned()
                    } else {
                        r.logsource.label()
                    }
                ));
            }
            match lower_detection(r, det, tuning, &mut ctx) {
                Some(l) => finish(r, tuning, l, ctx),
                None => Err(ctx.problems),
            }
        }
        Body::Correlation(c) => compile_correlation(r, c, mapping, tuning, lookup),
    }
}

fn compile_correlation(
    r: &SigmaRule,
    c: &Correlation,
    mapping: &FieldMapping,
    tuning: &Tuning,
    lookup: &dyn Fn(&str) -> Option<SigmaRule>,
) -> Result<Compiled, Vec<String>> {
    let mut problems = Vec::new();
    if !matches!(c.kind.as_str(), "event_count" | "value_count") {
        problems.push(format!(
            "the `{}` correlation is not supported (event_count and value_count are)",
            c.kind
        ));
    }
    if c.rules.len() != 1 {
        problems.push("a correlation over more than one rule is not supported".into());
    }
    let within = span(&c.timespan).map_err(|e| problems.push(e)).ok();
    let mut count = None;
    for (k, v) in &c.condition {
        let n = v.as_u64().and_then(|n| u32::try_from(n).ok());
        match (k.as_str(), n) {
            (Some("gte"), Some(n)) => count = Some(n),
            (Some("gt"), Some(n)) => count = Some(n.saturating_add(1)),
            (Some("field"), _) => {}
            (k, _) => problems.push(format!(
                "the correlation condition `{}` is not supported (gte and gt are)",
                k.unwrap_or("?")
            )),
        }
    }
    let base = c.rules.first().and_then(|id| lookup(id));
    if base.is_none() && c.rules.len() == 1 {
        problems.push(format!(
            "the correlation references rule `{}`, which is not in the library",
            c.rules[0]
        ));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let base = base.expect("checked above");
    let Body::Detection(det) = &base.body else {
        return Err(vec![
            "a correlation over a correlation is not supported".into(),
        ]);
    };
    let ls = mapping.logsource(&base.logsource);
    let mut ctx = Ctx {
        mapping,
        ls,
        problems: Vec::new(),
        unmapped: Vec::new(),
    };
    if ls.is_none() {
        ctx.unmapped.push(format!(
            "logsource {} has no mapping",
            base.logsource.label()
        ));
    }
    let Some(mut lowered) = lower_detection(&base, det, tuning, &mut ctx) else {
        return Err(ctx.problems);
    };
    if lowered.threshold.is_some() {
        return Err(vec!["the referenced rule has its own aggregation".into()]);
    }
    let distinct = if c.kind == "value_count" {
        match c
            .condition
            .get(Value::String("field".into()))
            .and_then(Value::as_str)
        {
            Some(f) => Some(ctx.field(f)),
            None => return Err(vec!["a value_count correlation needs `field`".into()]),
        }
    } else {
        None
    };
    let by = c.group_by.iter().map(|g| ctx.field(g)).collect();
    lowered.threshold = Some(Threshold {
        count: count.unwrap_or(1).max(1),
        within: within.expect("checked above"),
        by,
        distinct,
        require_public: false,
    });
    finish(r, tuning, lowered, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::parse_file;
    use secops_core::Event;

    fn sigma(yaml: &str) -> SigmaRule {
        parse_file(yaml).remove(0).unwrap()
    }

    fn comp(yaml: &str) -> Result<Compiled, Vec<String>> {
        compile(
            &sigma(yaml),
            &FieldMapping::builtin(),
            &Tuning::default(),
            &|_| None,
        )
    }

    const HEAD: &str = "title: T\nid: 11111111-2222-3333-4444-555555555555\nstatus: test\nlevel: high\ntags: [attack.execution, attack.t1059.004]\nlogsource:\n  product: linux\n  category: process_creation\n";

    fn proc(exe: &str, cmd: &str) -> Event {
        let mut e = Event::new("agent", "web1", "process started");
        e.kind = "edr.process".into();
        e.action = Some("process_start".into());
        e.fields.insert("process.executable".into(), exe.into());
        e.fields.insert("process.command_line".into(), cmd.into());
        e
    }

    fn fires(c: &Compiled, ev: &Event) -> bool {
        !Engine::new(vec![c.rule.clone()])
            .unwrap()
            .evaluate(ev)
            .is_empty()
    }

    #[test]
    fn a_linux_rule_compiles_maps_and_fires_on_the_right_kind() {
        let c = comp(&format!(
            "{HEAD}detection:\n  selection:\n    Image|endswith: '/base64'\n    CommandLine|contains: ' -d'\n  filter_main:\n    CommandLine|contains: 'safe'\n  condition: selection and not 1 of filter_*\n"
        ))
        .unwrap();
        assert!(c.mapped(), "{:?}", c.unmapped);
        assert_eq!(c.kinds.as_deref(), Some(&["edr.process".to_owned()][..]));
        assert_eq!(c.rule.id, "sigma-11111111-2222-3333-4444-555555555555");
        assert_eq!(c.rule.severity, Severity::High);
        assert_eq!(c.rule.techniques[0].tactic, "execution");
        assert!(c.rule.description.contains("Detection Rule License"));
        assert!(fires(&c, &proc("/usr/bin/base64", "base64 -d x")));
        assert!(!fires(&c, &proc("/usr/bin/base64", "base64 -d safe")));
        let mut other = proc("/usr/bin/base64", "base64 -d x");
        other.kind = "edr.file".into();
        assert!(
            !fires(&c, &other),
            "the logsource keeps it to process events"
        );
        other.kind = "edr.process".into();
        other.action = Some("process_running".into());
        assert!(!fires(&c, &other));
    }

    #[test]
    fn unmapped_fields_and_logsources_compile_but_are_listed() {
        let c = comp(&format!(
            "{HEAD}detection:\n  selection:\n    ParentCommandLine|contains: x\n  condition: selection\n"
        ))
        .unwrap();
        assert_eq!(c.unmapped, ["field ParentCommandLine"]);
        let w = comp(&HEAD.replace("linux", "macos").replace(
            "process_creation\n",
            "process_creation\ndetection:\n  sel:\n    Image|endswith: '/zsh'\n  condition: sel\n",
        ))
        .unwrap();
        assert!(!w.mapped());
        assert!(w.unmapped[0].contains("macos/process_creation"));
        assert!(w.kinds.is_none());
    }

    #[test]
    fn unsupported_constructs_are_all_reported() {
        let e = comp(&format!(
            "{HEAD}detection:\n  a:\n    Image|fieldref: CommandLine\n  b:\n    CommandLine|expand: '%x%'\n  condition: a and b and c\n"
        ))
        .unwrap_err();
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(e[0].contains("fieldref"));
        assert!(e[1].contains("expand"));
        assert!(e[2].contains("unknown selection"));
        let e = comp(&format!(
            "{HEAD}detection:\n  a:\n    CommandLine: x\n  condition: a | near b\n"
        ))
        .unwrap_err();
        assert!(e[0].contains("aggregation"), "{e:?}");
    }

    #[test]
    fn keywords_lists_and_keyword_maps_search_the_message() {
        let c = comp("title: K\nid: k1\nstatus: test\nlevel: medium\nlogsource: {product: linux, service: sshd}\ndetection:\n  keywords:\n    - 'unexpected internal error'\n    - 'Corrupted MAC*input'\n  all_words:\n    '|all': [alpha, beta]\n  condition: keywords or all_words\n").unwrap();
        let mut e = Event::new("syslog", "h", "fatal: Corrupted MAC on input.");
        e.kind = "sshd".into();
        assert!(fires(&c, &e));
        e.message = "beta then alpha".into();
        assert!(fires(&c, &e));
        e.message = "alpha only".into();
        assert!(!fires(&c, &e));
    }

    #[test]
    fn colliding_keys_split_into_anded_selections() {
        // Both tests lower to `process.command_line|re`.
        let c = comp(&format!(
            "{HEAD}detection:\n  sel:\n    - CommandLine|contains: 'a*b'\n      CommandLine|startswith: 'x*y'\n    - Image: /bin/zz\n  condition: sel\n"
        ))
        .unwrap();
        assert!(
            c.rule
                .detection
                .as_ref()
                .unwrap()
                .selections
                .contains_key("sel__0_1")
        );
        assert!(fires(&c, &proc("/bin/q", "xqy a-b")));
        assert!(!fires(&c, &proc("/bin/q", "xqy")));
        assert!(fires(&c, &proc("/bin/zz", "")));
    }

    #[test]
    fn of_them_and_condition_lists() {
        let c = comp(&format!(
            "{HEAD}detection:\n  s1:\n    Image: /bin/a\n  s2:\n    CommandLine: go\n  _hidden:\n    Image: /nope\n  condition:\n    - all of them\n    - _hidden\n"
        ))
        .unwrap();
        assert!(fires(&c, &proc("/bin/a", "go")));
        assert!(!fires(&c, &proc("/bin/a", "stop")));
        assert!(fires(&c, &proc("/nope", "x")));
    }

    #[test]
    fn tuning_overrides_severity_and_exclusions_suppress() {
        let s = sigma(&format!(
            "{HEAD}detection:\n  sel:\n    Image|endswith: /curl\n  condition: sel\n"
        ));
        let t = Tuning {
            enabled: Some(true),
            severity: Some(Severity::Low),
            exclusions: vec![
                Exclusion {
                    field: "host".into(),
                    op: ExclusionOp::Equals,
                    value: "WEB1".into(),
                },
                Exclusion {
                    field: "process.command_line".into(),
                    op: ExclusionOp::Contains,
                    value: "update".into(),
                },
            ],
        };
        let c = compile(&s, &FieldMapping::builtin(), &t, &|_| None).unwrap();
        assert_eq!(c.rule.severity, Severity::Low);
        assert_eq!(c.rule.risk, 10);
        assert!(!fires(&c, &proc("/usr/bin/curl", "x")), "host excluded");
        let mut e = proc("/usr/bin/curl", "x");
        e.host = "db1".into();
        assert!(fires(&c, &e));
        e.fields
            .insert("process.command_line".into(), "curl update".into());
        assert!(!fires(&c, &e));
        let bad = Tuning {
            exclusions: vec![Exclusion {
                field: "a|re".into(),
                op: ExclusionOp::Equals,
                value: "x".into(),
            }],
            ..Tuning::default()
        };
        assert!(compile(&s, &FieldMapping::builtin(), &bad, &|_| None).is_err());
    }

    #[test]
    fn aggregations_and_correlations_become_thresholds() {
        let c = comp(&format!(
            "{HEAD}detection:\n  sel:\n    Image|endswith: /ssh\n  timeframe: 5m\n  condition: sel | count() by User > 2\n"
        ))
        .unwrap();
        let t = c.rule.threshold.as_ref().unwrap();
        assert_eq!(
            (t.count, t.within.secs(), t.by.as_slice()),
            (3, 300, &["user".to_owned()][..])
        );
        let eng = Engine::new(vec![c.rule.clone()]).unwrap();
        let mut n = 0;
        for _ in 0..3 {
            let mut e = proc("/usr/bin/ssh", "");
            e.user = Some("bob".into());
            n += eng.evaluate(&e).len();
        }
        assert_eq!(n, 1);
        assert!(
            comp(&format!(
                "{HEAD}detection:\n  sel:\n    Image: x\n  condition: sel | count() > 2\n"
            ))
            .is_err(),
            "no timeframe"
        );

        let base = sigma(&format!(
            "{HEAD}name: ssh_proc\ndetection:\n  sel:\n    Image|endswith: /ssh\n  condition: sel\n"
        ));
        let corr = sigma(
            "title: C\nid: c1\nlevel: critical\ncorrelation:\n  type: value_count\n  rules: [ssh_proc]\n  group-by: [User]\n  timespan: 10m\n  condition: {gte: 3, field: CommandLine}\n",
        );
        let found = |id: &str| (id == "ssh_proc").then(|| base.clone());
        let c = compile(&corr, &FieldMapping::builtin(), &Tuning::default(), &found).unwrap();
        let t = c.rule.threshold.unwrap();
        assert_eq!(t.distinct.as_deref(), Some("process.command_line"));
        assert_eq!(c.rule.severity, Severity::Critical);
        let temporal = sigma(
            "title: C\nid: c2\ncorrelation:\n  type: temporal\n  rules: [a, b]\n  timespan: 1h\n  condition: {gte: 1}\n",
        );
        let e = compile(
            &temporal,
            &FieldMapping::builtin(),
            &Tuning::default(),
            &|_| None,
        )
        .unwrap_err();
        assert!(e.iter().any(|p| p.contains("temporal")));
        assert!(e.iter().any(|p| p.contains("more than one")));
    }

    #[test]
    fn network_values_map_through_the_mapping() {
        let c = comp("title: N\nid: n1\nstatus: test\nlevel: medium\nlogsource: {product: linux, category: network_connection}\ndetection:\n  sel:\n    Initiated: 'true'\n    DestinationPort: 4444\n    DestinationIp|cidr: 10.0.0.0/8\n  condition: sel\n").unwrap();
        assert!(c.mapped());
        let mut e = Event::new("agent", "h", "conn");
        e.kind = "edr.network".into();
        e.action = Some("connection_open".into());
        e.dst_ip = Some("10.1.2.3".into());
        e.fields
            .insert("network.direction".into(), "outbound".into());
        e.fields.insert("destination.port".into(), "4444".into());
        assert!(fires(&c, &e));
    }
}
