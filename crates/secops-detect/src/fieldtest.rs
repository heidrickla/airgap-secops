//! Compiled field tests: the `field|modifier: value` entries of a selection.

use crate::cond::glob;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use secops_core::Event;
use serde_yaml_ng::Value;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
enum Cmp {
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Debug)]
enum Pred {
    /// Case-insensitive equality; the stored text is lowercase.
    Eq(String),
    Contains(String),
    Starts(String),
    Ends(String),
    Regex(Regex),
    Cidr(IpNet),
    Cmp(Cmp, f64),
    /// The field must be absent.
    Null,
}

impl Pred {
    fn test(&self, raw: &str, lower: &str) -> bool {
        match self {
            Pred::Eq(v) => lower == v,
            Pred::Contains(v) => lower.contains(v.as_str()),
            Pred::Starts(v) => lower.starts_with(v.as_str()),
            Pred::Ends(v) => lower.ends_with(v.as_str()),
            Pred::Regex(r) => r.is_match(raw),
            Pred::Cidr(net) => raw
                .trim()
                .parse::<IpAddr>()
                .map(|ip| net.contains(&ip))
                .unwrap_or(false),
            Pred::Cmp(op, n) => raw.trim().parse::<f64>().is_ok_and(|x| match op {
                Cmp::Lt => x < *n,
                Cmp::Lte => x <= *n,
                Cmp::Gt => x > *n,
                Cmp::Gte => x >= *n,
            }),
            Pred::Null => false,
        }
    }
}

#[derive(Debug)]
pub(crate) struct FieldTest {
    field: String,
    preds: Vec<Pred>,
    /// `|all`: every value must match instead of any.
    all: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Exact,
    Contains,
    Starts,
    Ends,
    Re,
    Cidr,
    Cmp(u8),
}

fn scalar(v: &Value) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        _ => Err("values must be text, numbers, booleans or lists of them".to_owned()),
    }
}

fn build_regex(pattern: &str, ci: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(ci)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("bad regex `{pattern}`: {e}"))
}

/// A plain value with `*` or `?` becomes a case-insensitive whole-text pattern.
fn wildcard(value: &str) -> Result<Regex, String> {
    let mut re = String::from("^");
    for c in value.chars() {
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    RegexBuilder::new(&re)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .map_err(|e| e.to_string())
}

impl FieldTest {
    pub(crate) fn compile(key: &str, value: &Value) -> Result<FieldTest, String> {
        let mut parts = key.split('|');
        let field = parts.next().unwrap_or_default().trim().to_owned();
        if field.is_empty() {
            return Err(format!("`{key}` has no field name"));
        }
        let mut mode = Mode::Exact;
        let mut all = false;
        for m in parts {
            let next = match m {
                "contains" => Mode::Contains,
                "startswith" => Mode::Starts,
                "endswith" => Mode::Ends,
                "re" => Mode::Re,
                "cidr" => Mode::Cidr,
                "lt" => Mode::Cmp(0),
                "lte" => Mode::Cmp(1),
                "gt" => Mode::Cmp(2),
                "gte" => Mode::Cmp(3),
                "all" => {
                    all = true;
                    continue;
                }
                other => return Err(format!("unknown modifier `{other}` in `{key}`")),
            };
            if mode != Mode::Exact {
                return Err(format!("`{key}` has more than one match modifier"));
            }
            mode = next;
        }
        let items: Vec<&Value> = match value {
            Value::Sequence(s) => s.iter().collect(),
            v => vec![v],
        };
        if items.is_empty() {
            return Err(format!("`{key}` has an empty value list"));
        }
        let mut preds = Vec::new();
        for item in items {
            let Some(text) = scalar(item).map_err(|e| format!("`{key}`: {e}"))? else {
                preds.push(Pred::Null);
                continue;
            };
            let lower = text.to_ascii_lowercase();
            preds.push(match mode {
                Mode::Exact if text.contains(['*', '?']) => Pred::Regex(wildcard(&text)?),
                Mode::Exact => Pred::Eq(lower),
                Mode::Contains => Pred::Contains(lower),
                Mode::Starts => Pred::Starts(lower),
                Mode::Ends => Pred::Ends(lower),
                Mode::Re => Pred::Regex(build_regex(&text, false)?),
                Mode::Cidr => Pred::Cidr(
                    text.parse::<IpNet>()
                        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
                        .map_err(|_| format!("`{text}` is not a CIDR range"))?,
                ),
                Mode::Cmp(i) => {
                    let n: f64 = text
                        .parse()
                        .map_err(|_| format!("`{text}` is not a number for `{key}`"))?;
                    Pred::Cmp([Cmp::Lt, Cmp::Lte, Cmp::Gt, Cmp::Gte][i as usize], n)
                }
            });
        }
        Ok(FieldTest { field, preds, all })
    }

    pub(crate) fn matches(&self, ev: &Event) -> bool {
        match ev.get(&self.field) {
            None => self.preds.iter().any(|p| matches!(p, Pred::Null)),
            Some(raw) => {
                let lower = raw.to_ascii_lowercase();
                let t = |p: &Pred| p.test(&raw, &lower);
                if self.all {
                    self.preds.iter().all(t)
                } else {
                    self.preds.iter().any(t)
                }
            }
        }
    }
}

/// One named selection: maps (fields AND together, maps OR together) or keywords on the message.
#[derive(Debug)]
pub(crate) enum Selection {
    Maps(Vec<Vec<FieldTest>>),
    Keywords(Vec<String>),
}

impl Selection {
    pub(crate) fn compile(v: &Value) -> Result<Selection, String> {
        fn map(m: &serde_yaml_ng::Mapping) -> Result<Vec<FieldTest>, String> {
            if m.is_empty() {
                return Err("a selection map is empty".to_owned());
            }
            m.iter()
                .map(|(k, v)| {
                    let k = k.as_str().ok_or("selection keys must be text")?;
                    FieldTest::compile(k, v)
                })
                .collect()
        }
        match v {
            Value::Mapping(m) => Ok(Selection::Maps(vec![map(m)?])),
            Value::Sequence(items) if !items.is_empty() => {
                if items.iter().all(Value::is_mapping) {
                    let maps = items
                        .iter()
                        .filter_map(Value::as_mapping)
                        .map(map)
                        .collect::<Result<_, _>>()?;
                    Ok(Selection::Maps(maps))
                } else if items.iter().all(|i| !i.is_mapping() && !i.is_sequence()) {
                    let words = items
                        .iter()
                        .filter_map(|i| scalar(i).ok().flatten())
                        .map(|s| s.to_ascii_lowercase())
                        .collect();
                    Ok(Selection::Keywords(words))
                } else {
                    Err("a selection list must hold only maps or only plain words".to_owned())
                }
            }
            _ => Err("a selection must be a map, or a list of maps or words".to_owned()),
        }
    }

    pub(crate) fn matches(&self, ev: &Event) -> bool {
        match self {
            Selection::Maps(alts) => alts.iter().any(|tests| tests.iter().all(|t| t.matches(ev))),
            Selection::Keywords(words) => {
                let msg = ev.message.to_ascii_lowercase();
                words.iter().any(|w| {
                    if w.contains('*') {
                        glob(w, &msg)
                    } else {
                        msg.contains(w.as_str())
                    }
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> Event {
        let mut e = Event::new("syslog", "web1", "Failed password for root from 10.1.2.3");
        e.user = Some("Root".into());
        e.src_ip = Some("10.1.2.3".into());
        e.fields.insert("port".into(), "2222".into());
        e
    }

    fn y(s: &str) -> Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    #[test]
    fn modifiers_work() {
        let e = ev();
        let t = |k: &str, v: &str| FieldTest::compile(k, &y(v)).unwrap().matches(&e);
        assert!(t("user", "root"));
        assert!(t("message|contains", "failed PASSWORD"));
        assert!(t("message|startswith", "failed"));
        assert!(t("message|endswith", "10.1.2.3"));
        assert!(t("message|re", "'from \\d+\\.'"));
        assert!(!t("message|re", "'FAILED'"));
        assert!(t("src_ip|cidr", "10.0.0.0/8"));
        assert!(!t("src_ip|cidr", "192.168.0.0/16"));
        assert!(t("port|gt", "2000"));
        assert!(!t("port|lt", "2000"));
        assert!(t("user", "[nobody, root]"));
        assert!(t("host", "'web*'"));
        assert!(t("dst_ip", "null"));
        assert!(!t("src_ip", "null"));
        assert!(t("message|contains|all", "[failed, password]"));
        assert!(!t("message|contains|all", "[failed, nothing]"));
    }

    #[test]
    fn bad_selections_are_errors() {
        assert!(FieldTest::compile("x|nope", &y("1")).is_err());
        assert!(FieldTest::compile("x|re", &y("'('")).is_err());
        assert!(FieldTest::compile("x|cidr", &y("'not a net'")).is_err());
        assert!(FieldTest::compile("x|contains|re", &y("a")).is_err());
        assert!(FieldTest::compile("x", &y("[]")).is_err());
        assert!(Selection::compile(&y("5")).is_err());
        assert!(Selection::compile(&y("{}")).is_err());
    }

    #[test]
    fn selection_shapes() {
        let e = ev();
        assert!(
            Selection::compile(&y("{user: root, host: web1}"))
                .unwrap()
                .matches(&e)
        );
        assert!(
            !Selection::compile(&y("{user: root, host: db1}"))
                .unwrap()
                .matches(&e)
        );
        assert!(
            Selection::compile(&y("[{user: bob}, {host: web1}]"))
                .unwrap()
                .matches(&e)
        );
        assert!(
            Selection::compile(&y("[nothing, 'failed pass*']"))
                .unwrap()
                .matches(&e)
        );
    }
}
