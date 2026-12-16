//! The search filter: what a query's search stage lowers to, and what it means
//! for one event. The store answers as much of a filter as it can from the
//! index and checks the rest against each event with [`Filter::matches`].

use secops_core::Event;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// A boolean condition on events.
///
/// Text and value matching is case-insensitive, and `*` in a word or value is
/// a wildcard for any run of characters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    /// Every event.
    All,
    /// A free word or quoted phrase matched against the message's words: the
    /// text is split into words the same way the message is, and they must
    /// appear next to each other in that order.
    Text(String),
    /// `field=value`. A multi-valued field (`tags`) matches when any value does.
    Eq {
        field: String,
        value: String,
    },
    /// `field!=value`: the field is present and none of its values match.
    Ne {
        field: String,
        value: String,
    },
    /// `field>value` and the other comparisons: numeric when both sides are
    /// numbers, by urgency for `severity`, otherwise by text.
    Cmp {
        field: String,
        op: CmpOp,
        value: String,
    },
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
        }
    }

    fn holds(&self, ord: Ordering) -> bool {
        match self {
            CmpOp::Lt => ord == Ordering::Less,
            CmpOp::Le => ord != Ordering::Greater,
            CmpOp::Gt => ord == Ordering::Greater,
            CmpOp::Ge => ord != Ordering::Less,
        }
    }
}

impl Filter {
    pub fn text(s: &str) -> Filter {
        Filter::Text(s.to_owned())
    }

    pub fn eq(field: &str, value: &str) -> Filter {
        Filter::Eq {
            field: field.to_owned(),
            value: value.to_owned(),
        }
    }

    pub fn ne(field: &str, value: &str) -> Filter {
        Filter::Ne {
            field: field.to_owned(),
            value: value.to_owned(),
        }
    }

    pub fn cmp(field: &str, op: CmpOp, value: &str) -> Filter {
        Filter::Cmp {
            field: field.to_owned(),
            op,
            value: value.to_owned(),
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn not(f: Filter) -> Filter {
        Filter::Not(Box::new(f))
    }

    /// The same filter with every NOT pushed down onto a single condition
    /// (De Morgan, double negation, `NOT f!=v` as `NOT f=* OR f=v`). The
    /// index then never nests one exclusion inside another, which tantivy
    /// 0.27's exclude scorer mishandles.
    pub fn normalized(&self) -> Filter {
        match self {
            Filter::And(all) => Filter::And(all.iter().map(Filter::normalized).collect()),
            Filter::Or(any) => Filter::Or(any.iter().map(Filter::normalized).collect()),
            Filter::Not(inner) => inner.negated(),
            leaf => leaf.clone(),
        }
    }

    fn negated(&self) -> Filter {
        match self {
            Filter::All => Filter::Or(Vec::new()),
            Filter::Not(inner) => inner.normalized(),
            Filter::And(all) => Filter::Or(all.iter().map(Filter::negated).collect()),
            Filter::Or(any) => Filter::And(any.iter().map(Filter::negated).collect()),
            Filter::Ne { field, value } => Filter::Or(vec![
                Filter::not(Filter::eq(field, "*")),
                Filter::eq(field, value),
            ]),
            leaf => Filter::not(leaf.clone()),
        }
    }

    /// Whether the event satisfies the filter. This is the reference meaning;
    /// the index only ever narrows the candidates this is applied to.
    pub fn matches(&self, event: &Event) -> bool {
        match self {
            Filter::All => true,
            Filter::Text(pattern) => text_matches(pattern, &event.message),
            Filter::Eq { field, value } => {
                let value = value.to_lowercase();
                with_values(event, field, |v| glob_match(&value, &v.to_lowercase())) == Some(true)
            }
            Filter::Ne { field, value } => {
                let value = value.to_lowercase();
                with_values(event, field, |v| glob_match(&value, &v.to_lowercase())) == Some(false)
            }
            Filter::Cmp { field, op, value } => {
                with_values(event, field, |v| op.holds(compare(field, v, value))) == Some(true)
            }
            Filter::And(all) => all.iter().all(|f| f.matches(event)),
            Filter::Or(any) => any.iter().any(|f| f.matches(event)),
            Filter::Not(f) => !f.matches(event),
        }
    }
}

/// Runs `f` over the field's values: `None` when the event lacks the field,
/// otherwise whether `f` held for any value.
fn with_values(event: &Event, field: &str, mut f: impl FnMut(&str) -> bool) -> Option<bool> {
    if field == "tags" {
        if event.tags.is_empty() {
            return None;
        }
        return Some(event.tags.iter().any(|t| f(t)));
    }
    let v = event.get(field)?;
    Some(f(&v))
}

fn compare(field: &str, actual: &str, expected: &str) -> Ordering {
    if field == "severity"
        && let (Some(a), Some(b)) = (severity_rank(actual), severity_rank(expected))
    {
        return a.cmp(&b);
    }
    match (actual.trim().parse::<f64>(), expected.trim().parse::<f64>()) {
        (Ok(a), Ok(b)) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
        _ => actual.to_lowercase().cmp(&expected.to_lowercase()),
    }
}

pub(crate) fn severity_rank(s: &str) -> Option<u8> {
    Some(match s.to_ascii_lowercase().as_str() {
        "debug" => 0,
        "info" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "critical" => 5,
        _ => return None,
    })
}

/// Splits text into lowercase words the way the index's message tokenizer
/// does (runs of alphanumeric characters), so in-memory and index matching agree.
pub fn tokenize(text: &str) -> Vec<String> {
    split_words(text, |c| c.is_alphanumeric())
}

/// Splits a search pattern into words, keeping `*` inside them as a wildcard.
pub(crate) fn pattern_tokens(pattern: &str) -> Vec<String> {
    split_words(pattern, |c| c.is_alphanumeric() || c == '*')
}

fn split_words(text: &str, is_word: impl Fn(char) -> bool) -> Vec<String> {
    text.split(|c: char| !is_word(c))
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn text_matches(pattern: &str, message: &str) -> bool {
    let pats = pattern_tokens(pattern);
    if pats.is_empty() {
        // Punctuation only: nothing to look up by word, so fall back to a substring.
        return message.to_lowercase().contains(&pattern.to_lowercase());
    }
    let words = tokenize(message);
    words
        .windows(pats.len())
        .any(|w| w.iter().zip(&pats).all(|(word, pat)| glob_match(pat, word)))
}

/// Matches `text` against `pattern` where `*` stands for any run of characters.
/// Works on bytes: a literal UTF-8 run can only match at a character boundary.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Event {
        let mut e = Event::new(
            "syslog",
            "Web1",
            "Failed password for root from 10.0.0.5 port 22",
        );
        e.user = Some("root".into());
        e.tags = vec!["ioc:abuse".into(), "asset:server".into()];
        e.fields.insert("http.status".into(), "503".into());
        e
    }

    #[test]
    fn glob_handles_stars_anywhere() {
        assert!(glob_match("ab*", "abc"));
        assert!(glob_match("*bc", "abc"));
        assert!(glob_match("a*c", "abbbc"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a**b", "ab"));
        assert!(!glob_match("a*d", "abc"));
        assert!(glob_match("é*", "école"));
    }

    #[test]
    fn text_matches_words_phrases_and_wildcards() {
        let e = event();
        assert!(Filter::text("failed").matches(&e));
        assert!(Filter::text("FAIL*").matches(&e));
        assert!(Filter::text("password for").matches(&e));
        assert!(!Filter::text("for password").matches(&e));
        assert!(Filter::text("10.0.0.5").matches(&e));
        assert!(Filter::text("10.0.*").matches(&e));
        assert!(!Filter::text("pass").matches(&e));
    }

    #[test]
    fn field_conditions_follow_presence_rules() {
        let e = event();
        assert!(Filter::eq("host", "web1").matches(&e));
        assert!(Filter::eq("tags", "ioc:*").matches(&e));
        assert!(Filter::ne("user", "bob").matches(&e));
        assert!(!Filter::ne("process", "bob").matches(&e));
        assert!(Filter::not(Filter::eq("process", "bob")).matches(&e));
        assert!(Filter::cmp("http.status", CmpOp::Ge, "500").matches(&e));
        assert!(!Filter::cmp("http.status", CmpOp::Lt, "100").matches(&e));
        assert!(Filter::cmp("severity", CmpOp::Lt, "high").matches(&e));
    }
}
