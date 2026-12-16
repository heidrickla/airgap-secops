//! Operator pipeline rules (`pipeline.yaml`) and asset enrichment (`assets.yaml`).
//!
//! ```yaml
//! rules:
//!   - name: drop-health-checks
//!     when:
//!       - { field: message, contains: "GET /healthz" }
//!     drop: true
//!   - name: tag-lan-failures
//!     when:
//!       - { field: action, equals: login_failure }
//!       - { field: src_ip, cidr: 10.0.0.0/8 }
//!     set: { zone: lan }
//!     tag: [internal-source]
//! ```
//!
//! All `when` conditions must hold (AND); a rule without `when` matches everything.

use crate::IngestError;
use crate::fields::{set_field, take_field};
use ipnet::IpNet;
use regex::Regex;
use secops_core::Event;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// A YAML scalar read as text, so `equals: 22` works without quotes.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Scalar {
    Text(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

impl Scalar {
    fn into_text(self) -> String {
        match self {
            Scalar::Text(s) => s,
            Scalar::Int(i) => i.to_string(),
            Scalar::Float(f) => f.to_string(),
            Scalar::Bool(b) => b.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct PipelineFile {
    #[serde(default)]
    rules: Vec<RuleSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    #[serde(default)]
    name: String,
    #[serde(default)]
    when: Vec<ConditionSpec>,
    #[serde(default)]
    set: BTreeMap<String, Scalar>,
    #[serde(default)]
    rename: BTreeMap<String, String>,
    #[serde(default)]
    drop: bool,
    #[serde(default)]
    tag: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionSpec {
    field: String,
    equals: Option<Scalar>,
    contains: Option<Scalar>,
    regex: Option<String>,
    cidr: Option<String>,
    exists: Option<bool>,
    /// Inverts the test, so `not: true` with `equals` means "differs from".
    #[serde(default)]
    not: bool,
}

enum Test {
    Equals(String),
    Contains(String),
    Regex(Regex),
    Cidr(IpNet),
    Exists(bool),
}

struct Condition {
    field: String,
    test: Test,
    not: bool,
}

impl Condition {
    fn holds(&self, ev: &Event) -> bool {
        let value = ev.get(&self.field);
        let hit = match (&self.test, value) {
            (Test::Exists(want), v) => v.is_some() == *want,
            (_, None) => false,
            (Test::Equals(s), Some(v)) => v.eq_ignore_ascii_case(s),
            (Test::Contains(s), Some(v)) => {
                v.to_ascii_lowercase().contains(&s.to_ascii_lowercase())
            }
            (Test::Regex(r), Some(v)) => r.is_match(&v),
            (Test::Cidr(net), Some(v)) => v.parse::<IpAddr>().is_ok_and(|ip| net.contains(&ip)),
        };
        hit != self.not
    }
}

struct Rule {
    name: String,
    when: Vec<Condition>,
    set: Vec<(String, String)>,
    rename: Vec<(String, String)>,
    drop: bool,
    tag: Vec<String>,
}

/// An ordered list of operator rules.
#[derive(Default)]
pub struct Pipeline {
    rules: Vec<Rule>,
}

impl Pipeline {
    pub fn from_yaml(text: &str) -> Result<Self, IngestError> {
        let file: PipelineFile = serde_yaml_ng::from_str(text)
            .map_err(|e| IngestError::Config(format!("pipeline: {e}")))?;
        let mut rules = Vec::new();
        for (i, spec) in file.rules.into_iter().enumerate() {
            let name = if spec.name.is_empty() {
                format!("rule-{}", i + 1)
            } else {
                spec.name
            };
            let mut when = Vec::new();
            for c in spec.when {
                when.push(
                    compile_condition(c)
                        .map_err(|e| IngestError::Config(format!("pipeline rule '{name}': {e}")))?,
                );
            }
            rules.push(Rule {
                name,
                when,
                set: spec
                    .set
                    .into_iter()
                    .map(|(k, v)| (k, v.into_text()))
                    .collect(),
                rename: spec.rename.into_iter().collect(),
                drop: spec.drop,
                tag: spec.tag,
            });
        }
        Ok(Pipeline { rules })
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self, IngestError> {
        Self::from_yaml(&std::fs::read_to_string(path)?)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Applies the rules in order. Returns false when a rule dropped the event.
    pub fn apply(&self, ev: &mut Event) -> bool {
        for rule in &self.rules {
            if !rule.when.iter().all(|c| c.holds(ev)) {
                continue;
            }
            if rule.drop {
                tracing::trace!(rule = %rule.name, "pipeline dropped an event");
                return false;
            }
            for (from, to) in &rule.rename {
                if let Some(v) = take_field(ev, from) {
                    set_field(ev, to, &v);
                }
            }
            for (k, v) in &rule.set {
                let text = expand(v, ev);
                set_field(ev, k, &text);
            }
            for t in &rule.tag {
                set_field(ev, "tags", t);
            }
        }
        true
    }
}

fn compile_condition(c: ConditionSpec) -> Result<Condition, String> {
    let given = [
        c.equals.is_some(),
        c.contains.is_some(),
        c.regex.is_some(),
        c.cidr.is_some(),
        c.exists.is_some(),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if given != 1 {
        return Err(format!(
            "condition on '{}' needs exactly one of equals, contains, regex, cidr, exists",
            c.field
        ));
    }
    let test = if let Some(s) = c.equals {
        Test::Equals(s.into_text())
    } else if let Some(s) = c.contains {
        Test::Contains(s.into_text())
    } else if let Some(s) = c.regex {
        Test::Regex(Regex::new(&s).map_err(|e| format!("bad regex '{s}': {e}"))?)
    } else if let Some(s) = c.cidr {
        Test::Cidr(parse_net(&s).ok_or_else(|| format!("bad cidr '{s}'"))?)
    } else {
        Test::Exists(c.exists.unwrap_or(true))
    };
    Ok(Condition {
        field: c.field,
        test,
        not: c.not,
    })
}

/// Accepts `10.0.0.0/8` or a bare address (a /32 or /128).
pub(crate) fn parse_net(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// Replaces `${field}` with the event's value of that field (empty if missing).
fn expand(template: &str, ev: &Event) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        match rest[start + 2..].find('}') {
            Some(end) => {
                let name = &rest[start + 2..start + 2 + end];
                out.push_str(&ev.get(name).unwrap_or_default());
                rest = &rest[start + 3 + end..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Deserialize)]
struct AssetsFile {
    #[serde(default)]
    assets: Vec<AssetSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetSpec {
    /// Host names (case-insensitive), as the event's `host` says them.
    #[serde(default)]
    hosts: Vec<String>,
    /// Address ranges; an event matches by its host, `src_ip` or `dst_ip`.
    #[serde(default)]
    cidrs: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    criticality: Option<String>,
}

struct Asset {
    hosts: Vec<String>,
    nets: Vec<IpNet>,
    tags: Vec<String>,
    criticality: Option<String>,
}

/// Asset inventory used to tag events with what the host or address is.
#[derive(Default)]
pub struct Assets {
    assets: Vec<Asset>,
}

impl Assets {
    pub fn from_yaml(text: &str) -> Result<Self, IngestError> {
        let file: AssetsFile = serde_yaml_ng::from_str(text)
            .map_err(|e| IngestError::Config(format!("assets: {e}")))?;
        let mut assets = Vec::new();
        for a in file.assets {
            let nets = a
                .cidrs
                .iter()
                .map(|c| {
                    parse_net(c)
                        .ok_or_else(|| IngestError::Config(format!("assets: bad cidr '{c}'")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            assets.push(Asset {
                hosts: a.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                nets,
                tags: a.tags,
                criticality: a.criticality.map(|c| c.to_ascii_lowercase()),
            });
        }
        Ok(Assets { assets })
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self, IngestError> {
        Self::from_yaml(&std::fs::read_to_string(path)?)
    }

    pub fn len(&self) -> usize {
        self.assets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// Adds `asset:<tag>` and `criticality:<level>` for the reporting host, and
    /// `src-asset:` or `dst-asset:` tags when an address belongs to an asset.
    pub fn enrich(&self, ev: &mut Event) {
        let host = ev.host.to_ascii_lowercase();
        let host_ip = host.parse::<IpAddr>().ok();
        let src = ev.src_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
        let dst = ev.dst_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
        for a in &self.assets {
            let is_host = a.hosts.contains(&host)
                || host_ip.is_some_and(|ip| a.nets.iter().any(|n| n.contains(&ip)));
            if is_host {
                for t in &a.tags {
                    set_field(ev, "tags", &format!("asset:{t}"));
                }
                if let Some(c) = &a.criticality {
                    set_field(ev, "tags", &format!("criticality:{c}"));
                    ev.fields.insert("asset.criticality".into(), c.clone());
                }
            }
            for (label, ip) in [("src-asset", src), ("dst-asset", dst)] {
                if let Some(ip) = ip
                    && a.nets.iter().any(|n| n.contains(&ip))
                {
                    for t in &a.tags {
                        set_field(ev, "tags", &format!("{label}:{t}"));
                    }
                }
            }
        }
    }
}
