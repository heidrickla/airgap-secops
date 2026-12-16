//! Sigma documents as they are written: rule metadata, logsource, detection, and the
//! correlation form. Parsing is lenient about metadata and strict about what detection needs.

use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};

/// The tactics as Sigma tags name them (`attack.defense-evasion`), in kill-chain order.
/// ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment; SigmaHQ uses both.
pub const TACTICS: &[&str] = &[
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "stealth",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LogSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

impl LogSource {
    /// `product/category/service` with absent parts left out, for lists and filters.
    pub fn label(&self) -> String {
        [&self.product, &self.category, &self.service]
            .iter()
            .filter_map(|p| p.as_deref())
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// A Sigma correlation (Sigma 2): counts of a base rule's matches per group in a time span.
#[derive(Debug, Clone, PartialEq)]
pub struct Correlation {
    /// `event_count`, `value_count`, `temporal`, `temporal_ordered`.
    pub kind: String,
    /// Referenced rules, by id or name.
    pub rules: Vec<String>,
    pub group_by: Vec<String>,
    pub timespan: String,
    /// The condition map: `gte: 10`, and for value_count `field: x`.
    pub condition: Mapping,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Detection(Mapping),
    Correlation(Correlation),
}

/// One Sigma document.
#[derive(Debug, Clone, PartialEq)]
pub struct SigmaRule {
    pub id: String,
    /// Sigma's optional `name`, which correlations may reference.
    pub name: Option<String>,
    pub title: String,
    pub status: String,
    pub level: String,
    pub description: String,
    pub author: String,
    pub references: Vec<String>,
    pub tags: Vec<String>,
    pub date: String,
    pub modified: String,
    pub license: String,
    pub falsepositives: Vec<String>,
    pub logsource: LogSource,
    pub body: Body,
    /// The document's YAML as imported.
    pub source: String,
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Tagged(t) => text(&t.value),
        _ => None,
    }
}

fn texts(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Sequence(s)) => s.iter().filter_map(text).collect(),
        Some(v) => text(v).into_iter().collect(),
        None => Vec::new(),
    }
}

fn get<'a>(m: &'a Mapping, k: &str) -> Option<&'a Value> {
    m.get(Value::String(k.to_owned()))
}

fn get_text(m: &Mapping, k: &str) -> String {
    get(m, k).and_then(text).unwrap_or_default()
}

impl SigmaRule {
    /// Reads one parsed document. `source` is the YAML shown to analysts.
    pub fn from_value(doc: &Value, source: String) -> Result<SigmaRule, String> {
        let m = doc
            .as_mapping()
            .ok_or("a Sigma document must be a YAML map")?;
        let title = get_text(m, "title");
        let id = get_text(m, "id").trim().to_owned();
        if id.is_empty() {
            return Err(format!(
                "the rule {:?} has no id, so a later import could not update it",
                title
            ));
        }
        if title.trim().is_empty() {
            return Err(format!("the rule {id} has no title"));
        }
        let body = if let Some(det) = get(m, "detection") {
            let det = det
                .as_mapping()
                .ok_or_else(|| format!("rule {id}: `detection` must be a map"))?;
            if get(det, "condition").is_none() {
                return Err(format!("rule {id}: `detection` has no condition"));
            }
            Body::Detection(det.clone())
        } else if let Some(c) = get(m, "correlation") {
            let c = c
                .as_mapping()
                .ok_or_else(|| format!("rule {id}: `correlation` must be a map"))?;
            Body::Correlation(Correlation {
                kind: get_text(c, "type"),
                rules: texts(get(c, "rules")),
                group_by: texts(get(c, "group-by")),
                timespan: get_text(c, "timespan"),
                condition: get(c, "condition")
                    .and_then(Value::as_mapping)
                    .cloned()
                    .unwrap_or_default(),
            })
        } else {
            return Err(format!("rule {id} has neither detection nor correlation"));
        };
        let logsource = match get(m, "logsource").and_then(Value::as_mapping) {
            Some(ls) => {
                let part = |k| {
                    get(ls, k)
                        .and_then(text)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                };
                LogSource {
                    product: part("product"),
                    category: part("category"),
                    service: part("service"),
                }
            }
            None if matches!(body, Body::Correlation(_)) => LogSource::default(),
            None => return Err(format!("rule {id} has no logsource")),
        };
        Ok(SigmaRule {
            id,
            name: get(m, "name").and_then(text),
            title,
            status: get_text(m, "status").to_ascii_lowercase(),
            level: get_text(m, "level").to_ascii_lowercase(),
            description: get_text(m, "description").trim().to_owned(),
            author: get_text(m, "author").trim().to_owned(),
            references: texts(get(m, "references")),
            tags: texts(get(m, "tags"))
                .into_iter()
                .map(|t| t.to_ascii_lowercase())
                .collect(),
            date: get_text(m, "date"),
            modified: get_text(m, "modified"),
            license: get_text(m, "license"),
            falsepositives: texts(get(m, "falsepositives")),
            logsource,
            body,
            source,
        })
    }

    /// ATT&CK technique ids from `attack.t1059.004` tags, upper-cased.
    pub fn techniques(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .tags
            .iter()
            .filter_map(|t| t.strip_prefix("attack.t"))
            .filter(|rest| {
                let (main, sub) = rest.split_once('.').unwrap_or((rest, ""));
                main.len() == 4
                    && main.bytes().all(|b| b.is_ascii_digit())
                    && sub.bytes().all(|b| b.is_ascii_digit())
            })
            .map(|rest| format!("T{}", rest.to_ascii_uppercase()))
            .collect();
        out.dedup();
        out
    }

    /// Tactic names from `attack.<tactic>` tags.
    pub fn tactics(&self) -> Vec<String> {
        self.tags
            .iter()
            .filter_map(|t| t.strip_prefix("attack."))
            .filter(|t| TACTICS.contains(t))
            .map(str::to_owned)
            .collect()
    }

    pub fn is_correlation(&self) -> bool {
        matches!(self.body, Body::Correlation(_))
    }
}

/// Parses every document of one file. A file with several documents keeps each one's YAML
/// as re-serialized text; a single document keeps the file as written, comments included.
pub fn parse_file(text: &str) -> Vec<Result<SigmaRule, String>> {
    let mut docs = Vec::new();
    for de in serde_yaml_ng::Deserializer::from_str(text) {
        match serde::Deserialize::deserialize(de) {
            Ok(Value::Null) => {}
            Ok(v) => docs.push(Ok(v)),
            Err(e) => {
                docs.push(Err(format!("YAML does not parse: {e}")));
                break;
            }
        }
    }
    let single = docs.len() == 1;
    docs.into_iter()
        .map(|d| {
            let v = d?;
            let source = if single {
                text.to_owned()
            } else {
                serde_yaml_ng::to_string(&v).unwrap_or_default()
            };
            SigmaRule::from_value(&v, source)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "title: T\nid: 0a1b\nstatus: test\nlevel: High\nauthor: Someone\nreferences: [https://example.org/a]\ntags:\n  - attack.execution\n  - attack.t1059.004\n  - attack.T1105\n  - attack.g0032\n  - cve.2021-44228\nlogsource:\n  product: Linux\n  category: process_creation\ndetection:\n  sel:\n    Image|endswith: /bash\n  condition: sel\n";

    #[test]
    fn reads_metadata_tags_and_logsource() {
        let r = parse_file(RULE).remove(0).unwrap();
        assert_eq!(r.id, "0a1b");
        assert_eq!(r.level, "high");
        assert_eq!(r.logsource.label(), "linux/process_creation");
        assert_eq!(r.techniques(), ["T1059.004", "T1105"]);
        assert_eq!(r.tactics(), ["execution"]);
        assert_eq!(r.references.len(), 1);
        assert_eq!(r.source, RULE);
    }

    #[test]
    fn several_documents_and_bad_ones_are_reported_one_by_one() {
        let two = format!("{RULE}---\n{}", RULE.replace("0a1b", "0a1c"));
        let rules = parse_file(&two);
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(Result::is_ok));
        assert!(!rules[1].as_ref().unwrap().source.contains("0a1b"));
        assert!(parse_file("title: x\nlogsource: {}\ndetection: {condition: a}\n")[0].is_err());
        assert!(parse_file("id: 1\ntitle: x\nlogsource: {}\ndetection: {a: b}\n")[0].is_err());
        assert!(parse_file("id: 1\ntitle: x\ndetection: {condition: a}\n")[0].is_err());
        assert!(parse_file("title: [\n")[0].is_err());
        assert!(parse_file("- a\n")[0].is_err());
    }

    #[test]
    fn correlations_parse() {
        let c = "title: C\nid: c1\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [User]\n  timespan: 5m\n  condition: {gte: 10}\n";
        let r = parse_file(c).remove(0).unwrap();
        let Body::Correlation(c) = &r.body else {
            panic!("not a correlation")
        };
        assert_eq!(c.kind, "event_count");
        assert_eq!(c.group_by, ["User"]);
        assert!(r.is_correlation());
    }
}
