//! Match conditions shared by ingest filters and suppressions: an optional
//! search in the platform's query language (the search stage of
//! secops-query, `kind=ndr.arp host=gw*`) and field conditions, all of which
//! must hold.

use crate::knowngood::{KnownGood, ListKind};
use crate::{Result, invalid};
use regex::Regex;
use secops_core::Event;
use secops_core::edge::{Cidr, is_protected_kind, is_protected_tag};
use secops_query::{SearchExpr, SearchOp};
use secops_store::{Filter, glob_match};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

const MAX_CONDITIONS: usize = 32;
const MAX_VALUES: usize = 1000;
const MAX_REGEX: usize = 1 << 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    #[serde(rename = "eq")]
    Eq,
    #[serde(rename = "ne")]
    Ne,
    #[serde(rename = "contains")]
    Contains,
    #[serde(rename = "startswith")]
    StartsWith,
    #[serde(rename = "endswith")]
    EndsWith,
    #[serde(rename = "regex")]
    Regex,
    /// The value is an address inside one of the networks.
    #[serde(rename = "cidr")]
    Cidr,
    /// The value is one of `values`.
    #[serde(rename = "in")]
    In,
    /// The value is on a known-good list (`value` names the list kind).
    #[serde(rename = "in_list")]
    InList,
    /// The field is present.
    #[serde(rename = "exists")]
    Exists,
}

/// One field condition. Text comparisons ignore case; `regex` is as written.
/// `in` and `cidr` take `values` (or a comma list in `value`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: Op,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

impl Condition {
    pub fn new(field: &str, op: Op, value: &str) -> Condition {
        Condition {
            field: field.into(),
            op,
            value: value.into(),
            values: Vec::new(),
        }
    }

    fn all_values(&self) -> Vec<String> {
        if !self.values.is_empty() {
            self.values.iter().map(|v| v.trim().to_owned()).collect()
        } else {
            self.value
                .split(',')
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .collect()
        }
    }
}

/// What a filter or suppression matches: every part must hold.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Match {
    /// A search in the query language's first stage, no pipes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

impl Match {
    pub fn is_empty(&self) -> bool {
        self.query.trim().is_empty() && self.conditions.is_empty()
    }
}

#[derive(Debug, Clone)]
enum Test {
    Eq(String),
    Ne(String),
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    Regex(Regex),
    Cidr(Vec<Cidr>),
    In(HashSet<String>),
    InList(ListKind),
    Exists,
}

#[derive(Debug, Clone)]
pub struct CompiledCond {
    pub field: String,
    test: Test,
}

impl CompiledCond {
    pub fn compile(c: &Condition) -> Result<CompiledCond> {
        let field = c.field.trim();
        if field.is_empty()
            || field.len() > 128
            || !field
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '@'))
        {
            return invalid(format!("{:?} is not a field name", c.field));
        }
        let lower = c.value.trim().to_lowercase();
        let need = |what: &str| -> Result<()> {
            if c.value.trim().is_empty() {
                invalid(format!("the {what} condition on {field} needs a value"))
            } else {
                Ok(())
            }
        };
        let test = match c.op {
            Op::Eq => {
                Test::Eq(lower)
            }
            Op::Ne => Test::Ne(lower),
            Op::Contains => {
                need("contains")?;
                Test::Contains(lower)
            }
            Op::StartsWith => {
                need("startswith")?;
                Test::StartsWith(lower)
            }
            Op::EndsWith => {
                need("endswith")?;
                Test::EndsWith(lower)
            }
            Op::Regex => {
                need("regex")?;
                let re = regex::RegexBuilder::new(&c.value)
                    .size_limit(MAX_REGEX * 16)
                    .build()
                    .map_err(|e| crate::FilterError::Invalid(format!("regex on {field}: {e}")))?;
                Test::Regex(re)
            }
            Op::Cidr => {
                let vals = c.all_values();
                if vals.is_empty() || vals.len() > MAX_VALUES {
                    return invalid(format!("the cidr condition on {field} needs 1 to {MAX_VALUES} networks"));
                }
                Test::Cidr(
                    vals.iter()
                        .map(|v| Cidr::parse(v).map_err(crate::FilterError::Invalid))
                        .collect::<Result<_>>()?,
                )
            }
            Op::In => {
                let vals = c.all_values();
                if vals.is_empty() || vals.len() > MAX_VALUES {
                    return invalid(format!("the in condition on {field} needs 1 to {MAX_VALUES} values"));
                }
                Test::In(vals.iter().map(|v| v.to_lowercase()).collect())
            }
            Op::InList => Test::InList(
                ListKind::parse(c.value.trim())
                    .ok_or_else(|| crate::FilterError::Invalid(format!(
                        "in_list takes a known-good list: host, ip, domain, process, user or service, not {:?}",
                        c.value
                    )))?,
            ),
            Op::Exists => Test::Exists,
        };
        Ok(CompiledCond {
            field: field.to_owned(),
            test,
        })
    }

    /// Whether the condition holds over a field's values (several for tags
    /// and alert entities). A missing field holds only for `ne`.
    pub fn holds(&self, values: &[String], kg: &KnownGood) -> bool {
        match &self.test {
            Test::Ne(v) => values.iter().all(|x| x.to_lowercase() != *v),
            Test::Exists => !values.is_empty(),
            t => values.iter().any(|x| one(t, x, &self.field, kg)),
        }
    }
}

fn one(t: &Test, x: &str, field: &str, kg: &KnownGood) -> bool {
    match t {
        Test::Eq(v) => x.to_lowercase() == *v,
        Test::Contains(v) => x.to_lowercase().contains(v.as_str()),
        Test::StartsWith(v) => x.to_lowercase().starts_with(v.as_str()),
        Test::EndsWith(v) => x.to_lowercase().ends_with(v.as_str()),
        Test::Regex(r) => r.is_match(x),
        Test::Cidr(nets) => x
            .parse::<IpAddr>()
            .is_ok_and(|ip| nets.iter().any(|n| n.contains(&ip))),
        Test::In(set) => set.contains(&x.to_lowercase()),
        Test::InList(kind) => kg.contains(*kind, field, x),
        Test::Ne(_) | Test::Exists => false,
    }
}

/// The values of one field of an event: tags one by one, others as one.
pub fn event_values(e: &Event, field: &str) -> Vec<String> {
    if field == "tags" {
        return e.tags.clone();
    }
    e.get(field).into_iter().collect()
}

/// A [`Match`] ready to run.
#[derive(Debug, Clone)]
pub struct CompiledMatch {
    pub search: Option<Filter>,
    pub conds: Vec<CompiledCond>,
}

impl CompiledMatch {
    pub fn compile(m: &Match) -> Result<CompiledMatch> {
        if m.conditions.len() > MAX_CONDITIONS {
            return invalid(format!("at most {MAX_CONDITIONS} conditions"));
        }
        let search = search_expr(&m.query)?.map(|e| secops_query::lower(&e));
        let conds = m
            .conditions
            .iter()
            .map(CompiledCond::compile)
            .collect::<Result<Vec<_>>>()?;
        Ok(CompiledMatch { search, conds })
    }

    pub fn matches(&self, e: &Event, kg: &KnownGood) -> bool {
        self.search.as_ref().is_none_or(|f| f.matches(e))
            && self
                .conds
                .iter()
                .all(|c| c.holds(&event_values(e, &c.field), kg))
    }
}

/// Parses a search-stage query; pipes and time bounds are refused, since a
/// filter looks at one event at a time.
pub fn search_expr(q: &str) -> Result<Option<SearchExpr>> {
    if q.trim().is_empty() {
        return Ok(None);
    }
    let parsed =
        secops_query::parse(q).map_err(|e| crate::FilterError::Invalid(format!("query: {e}")))?;
    if !parsed.commands.is_empty() {
        return invalid("a filter query is a search only, without pipes");
    }
    if parsed.earliest.is_some() || parsed.latest.is_some() {
        return invalid("a filter query takes no earliest= or latest=");
    }
    Ok(parsed.search)
}

/// Sample values that stand for the security-relevant events, per field.
fn protected_samples(field: &str) -> Vec<String> {
    match field {
        "kind" => secops_core::edge::PROTECTED_KINDS
            .iter()
            .map(|s| (*s).to_owned())
            .chain(
                secops_core::edge::PROTECTED_KIND_PREFIXES
                    .iter()
                    .map(|p| format!("{p}.event")),
            )
            .collect(),
        "source" => vec!["airgap-secops".into()],
        "tags" => secops_core::edge::PROTECTED_TAGS
            .iter()
            .map(|s| (*s).to_owned())
            .chain(
                secops_core::edge::PROTECTED_TAG_PREFIXES
                    .iter()
                    .map(|p| format!("{p}feed")),
            )
            .collect(),
        "threat.indicator.value" => vec!["203.0.113.1".into()],
        _ => Vec::new(),
    }
}

/// Names the first security-relevant thing a match asks for by name, if it
/// does: a protected kind, the server's own source, a protected tag or an
/// intel match. Only positive mentions count (`NOT kind=alert` asks for
/// everything else). Filters that would remove events refuse such matches;
/// at run time security events are never touched in any case.
pub fn names_protected(m: &Match) -> Result<Option<String>> {
    for c in &m.conditions {
        if matches!(c.op, Op::Ne) {
            continue;
        }
        let field = c.field.trim();
        if field == "threat.indicator.value" && !matches!(c.op, Op::Ne) {
            return Ok(Some("intel matches (threat.indicator.value)".into()));
        }
        let mut samples = protected_samples(field);
        if samples.is_empty() {
            continue;
        }
        // The condition's own values, when they name protected ones.
        samples.extend(
            c.all_values()
                .into_iter()
                .chain([c.value.trim().to_owned()])
                .filter(|v| protected_value(field, &v.to_lowercase())),
        );
        let cc = CompiledCond::compile(c)?;
        let kg = KnownGood::default();
        if let Some(s) = samples
            .iter()
            .find(|s| cc.holds(std::slice::from_ref(*s), &kg))
        {
            return Ok(Some(describe(field, s)));
        }
    }
    if let Some(e) = search_expr(&m.query)? {
        return Ok(search_names_protected(&e, true));
    }
    Ok(None)
}

fn describe(field: &str, v: &str) -> String {
    match field {
        "kind" => format!("kind {v}"),
        "source" => format!("source {v}"),
        _ => format!("{field} {v}"),
    }
}

fn search_names_protected(e: &SearchExpr, positive: bool) -> Option<String> {
    match e {
        SearchExpr::Field { field, op, value } => {
            let eq = matches!(op, SearchOp::Eq);
            if eq != positive {
                return None;
            }
            let v = value.to_lowercase();
            if protected_value(field, &v) {
                return Some(describe(field, &v));
            }
            protected_samples(field)
                .iter()
                .find(|s| glob_match(&v, s))
                .map(|s| describe(field, s))
        }
        SearchExpr::Word(_) | SearchExpr::Phrase(_) => None,
        SearchExpr::And(all) | SearchExpr::Or(all) => {
            all.iter().find_map(|x| search_names_protected(x, positive))
        }
        SearchExpr::Not(inner) => search_names_protected(inner, !positive),
    }
}

/// True when the kind or tag names a protected one (for the insight rows).
pub fn protected_value(field: &str, v: &str) -> bool {
    match field {
        "kind" => is_protected_kind(v),
        "source" => v == "airgap-secops",
        "tags" => is_protected_tag(v),
        _ => false,
    }
}
