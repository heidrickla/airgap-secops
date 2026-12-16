//! Sigma condition expressions: `selection and not filter`, `1 of sel*`, `all of them`.

use std::fmt;

const MAX_DEPTH: usize = 64;

/// A parsed condition that still refers to selections by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    Sel(String),
    Not(Box<Cond>),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    /// `1 of pattern` (all = false) or `all of pattern`; `them` is the pattern `*`.
    Of {
        all: bool,
        pattern: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CondError {
    /// Byte offset into the condition text.
    pub at: usize,
    pub message: String,
}

impl fmt::Display for CondError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "condition error at {}: {}", self.at, self.message)
    }
}

impl std::error::Error for CondError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Word(String),
}

fn lex(s: &str) -> Result<Vec<(usize, Tok)>, CondError> {
    let mut out = Vec::new();
    let mut chars = s.char_indices().peekable();
    while let Some(&(i, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '(' {
            out.push((i, Tok::LParen));
            chars.next();
        } else if c == ')' {
            out.push((i, Tok::RParen));
            chars.next();
        } else if c.is_alphanumeric() || matches!(c, '_' | '*' | '-' | '.') {
            let mut w = String::new();
            while let Some(&(_, c)) = chars.peek() {
                if c.is_alphanumeric() || matches!(c, '_' | '*' | '-' | '.') {
                    w.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push((i, Tok::Word(w)));
        } else {
            return Err(CondError {
                at: i,
                message: format!("unexpected character `{c}`"),
            });
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<(usize, Tok)>,
    pos: usize,
    end: usize,
}

impl Parser {
    fn at(&self) -> usize {
        self.toks.get(self.pos).map_or(self.end, |t| t.0)
    }

    fn peek_word(&self) -> Option<&str> {
        match self.toks.get(self.pos) {
            Some((_, Tok::Word(w))) => Some(w.as_str()),
            _ => None,
        }
    }

    fn peek_is_kw(&self, kw: &str) -> bool {
        self.peek_word().is_some_and(|w| w.eq_ignore_ascii_case(kw))
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T, CondError> {
        Err(CondError {
            at: self.at(),
            message: message.into(),
        })
    }

    fn or(&mut self, depth: usize) -> Result<Cond, CondError> {
        let mut parts = vec![self.and(depth)?];
        while self.peek_is_kw("or") {
            self.pos += 1;
            parts.push(self.and(depth)?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Cond::Or(parts)
        })
    }

    fn and(&mut self, depth: usize) -> Result<Cond, CondError> {
        let mut parts = vec![self.not(depth)?];
        while self.peek_is_kw("and") {
            self.pos += 1;
            parts.push(self.not(depth)?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Cond::And(parts)
        })
    }

    fn not(&mut self, depth: usize) -> Result<Cond, CondError> {
        if depth > MAX_DEPTH {
            return self.err("condition is nested too deeply");
        }
        if self.peek_is_kw("not") {
            self.pos += 1;
            return Ok(Cond::Not(Box::new(self.not(depth + 1)?)));
        }
        self.primary(depth)
    }

    fn primary(&mut self, depth: usize) -> Result<Cond, CondError> {
        match self.toks.get(self.pos).cloned() {
            None => self.err("the condition ends where a selection was expected"),
            Some((_, Tok::LParen)) => {
                self.pos += 1;
                let inner = self.or(depth + 1)?;
                match self.toks.get(self.pos) {
                    Some((_, Tok::RParen)) => {
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => self.err("missing closing parenthesis"),
                }
            }
            Some((_, Tok::RParen)) => self.err("unexpected closing parenthesis"),
            Some((_, Tok::Word(w))) => {
                let lw = w.to_ascii_lowercase();
                if matches!(lw.as_str(), "and" | "or" | "not" | "of") {
                    return self.err(format!("`{w}` cannot be used as a selection name here"));
                }
                let quantifier = matches!(lw.as_str(), "1" | "any" | "all");
                let next_is_of = matches!(
                    self.toks.get(self.pos + 1),
                    Some((_, Tok::Word(o))) if o.eq_ignore_ascii_case("of")
                );
                if quantifier && next_is_of {
                    self.pos += 2;
                    let pattern = match self.toks.get(self.pos) {
                        Some((_, Tok::Word(p))) => p.clone(),
                        _ => return self.err("`of` needs a selection pattern or `them`"),
                    };
                    self.pos += 1;
                    let pattern = if pattern.eq_ignore_ascii_case("them") {
                        "*".to_owned()
                    } else {
                        pattern
                    };
                    Ok(Cond::Of {
                        all: lw == "all",
                        pattern,
                    })
                } else {
                    self.pos += 1;
                    Ok(Cond::Sel(w))
                }
            }
        }
    }
}

impl Cond {
    /// Parses a condition. Never panics; every failure is a [`CondError`] with a byte offset.
    pub fn parse(s: &str) -> Result<Cond, CondError> {
        let toks = lex(s)?;
        let mut p = Parser {
            toks,
            pos: 0,
            end: s.len(),
        };
        let c = p.or(0)?;
        if p.pos < p.toks.len() {
            return p.err("unexpected text after the condition");
        }
        Ok(c)
    }

    /// Resolves selection names to indexes into `names`, expanding `of` patterns.
    pub fn resolve(&self, names: &[String]) -> Result<Expr, String> {
        Ok(match self {
            Cond::Sel(n) => Expr::Sel(
                names
                    .iter()
                    .position(|x| x == n)
                    .ok_or_else(|| format!("condition names an unknown selection `{n}`"))?,
            ),
            Cond::Not(c) => Expr::Not(Box::new(c.resolve(names)?)),
            Cond::And(v) => Expr::And(
                v.iter()
                    .map(|c| c.resolve(names))
                    .collect::<Result<_, _>>()?,
            ),
            Cond::Or(v) => Expr::Or(
                v.iter()
                    .map(|c| c.resolve(names))
                    .collect::<Result<_, _>>()?,
            ),
            Cond::Of { all, pattern } => {
                let idx: Vec<usize> = names
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| glob(pattern, n))
                    .map(|(i, _)| i)
                    .collect();
                if idx.is_empty() {
                    return Err(format!("`of {pattern}` matches no selection"));
                }
                if *all { Expr::All(idx) } else { Expr::Any(idx) }
            }
        })
    }

    /// Evaluates over named truth values; used by tests and by rule previews.
    pub fn eval(&self, truth: &dyn Fn(&str) -> bool, names: &[String]) -> bool {
        match self {
            Cond::Sel(n) => truth(n),
            Cond::Not(c) => !c.eval(truth, names),
            Cond::And(v) => v.iter().all(|c| c.eval(truth, names)),
            Cond::Or(v) => v.iter().any(|c| c.eval(truth, names)),
            Cond::Of { all, pattern } => {
                let mut it = names.iter().filter(|n| glob(pattern, n));
                if *all {
                    it.all(|n| truth(n))
                } else {
                    it.any(|n| truth(n))
                }
            }
        }
    }
}

impl fmt::Display for Cond {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn child(c: &Cond, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match c {
                Cond::And(_) | Cond::Or(_) => write!(f, "({c})"),
                _ => write!(f, "{c}"),
            }
        }
        match self {
            Cond::Sel(n) => write!(f, "{n}"),
            Cond::Not(c) => {
                write!(f, "not ")?;
                child(c, f)
            }
            Cond::And(v) | Cond::Or(v) => {
                let sep = if matches!(self, Cond::And(_)) {
                    " and "
                } else {
                    " or "
                };
                for (i, c) in v.iter().enumerate() {
                    if i > 0 {
                        f.write_str(sep)?;
                    }
                    child(c, f)?;
                }
                Ok(())
            }
            Cond::Of { all, pattern } => {
                write!(f, "{} of {pattern}", if *all { "all" } else { "1" })
            }
        }
    }
}

/// A condition with selections resolved to indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Sel(usize),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Any(Vec<usize>),
    All(Vec<usize>),
}

impl Expr {
    pub fn eval(&self, hit: &dyn Fn(usize) -> bool) -> bool {
        match self {
            Expr::Sel(i) => hit(*i),
            Expr::Not(e) => !e.eval(hit),
            Expr::And(v) => v.iter().all(|e| e.eval(hit)),
            Expr::Or(v) => v.iter().any(|e| e.eval(hit)),
            Expr::Any(v) => v.iter().any(|i| hit(*i)),
            Expr::All(v) => v.iter().all(|i| hit(*i)),
        }
    }
}

/// Matches `text` against a pattern whose only wildcard is `*`.
pub fn glob(pattern: &str, text: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn names() -> Vec<String> {
        ["sel_a", "sel_b", "filter"].map(String::from).to_vec()
    }

    #[test]
    fn parses_precedence_and_groups() {
        let c = Cond::parse("a or b and not c").unwrap();
        assert_eq!(c.to_string(), "a or (b and not c)");
        let c = Cond::parse("(a or b) and c").unwrap();
        assert_eq!(c.to_string(), "(a or b) and c");
    }

    #[test]
    fn of_patterns_resolve_against_selection_names() {
        let c = Cond::parse("1 of sel* and not filter").unwrap();
        let e = c.resolve(&names()).unwrap();
        assert!(e.eval(&|i| i == 1));
        assert!(!e.eval(&|i| i == 1 || i == 2));
        let all = Cond::parse("all of them")
            .unwrap()
            .resolve(&names())
            .unwrap();
        assert!(all.eval(&|_| true));
        assert!(!all.eval(&|i| i != 0));
        assert!(
            Cond::parse("1 of nothing*")
                .unwrap()
                .resolve(&names())
                .is_err()
        );
    }

    #[test]
    fn rejects_bad_input_with_an_offset() {
        assert_eq!(Cond::parse("a and").unwrap_err().at, 5);
        assert!(Cond::parse("(a").is_err());
        assert!(Cond::parse("a b").is_err());
        assert!(Cond::parse("").is_err());
        assert!(Cond::parse("a $ b").is_err());
        assert!(Cond::parse("not").is_err());
        assert!(Cond::parse("and").is_err());
        let deep = format!("{}a{}", "(".repeat(500), ")".repeat(500));
        assert!(Cond::parse(&deep).is_err());
        let nots = format!("{}a", "not ".repeat(500));
        assert!(Cond::parse(&nots).is_err());
    }

    #[test]
    fn unknown_selection_is_an_error_at_resolve() {
        assert!(Cond::parse("ghost").unwrap().resolve(&names()).is_err());
    }

    #[test]
    fn glob_matches_stars() {
        assert!(glob("sel*", "sel_a"));
        assert!(glob("*", "x"));
        assert!(glob("a*c*e", "abcde"));
        assert!(!glob("a*c", "abd"));
        assert!(glob("exact", "exact"));
        assert!(!glob("exact", "exactly"));
    }

    fn arb_cond() -> impl Strategy<Value = Cond> {
        let leaf = prop_oneof![
            "[a-z][a-z0-9_]{0,5}"
                .prop_filter("reserved", |s| !matches!(
                    s.as_str(),
                    "and" | "or" | "not" | "of" | "all" | "any"
                ))
                .prop_map(Cond::Sel),
            Just(Cond::Of {
                all: false,
                pattern: "sel*".into()
            }),
            Just(Cond::Of {
                all: true,
                pattern: "*".into()
            }),
        ];
        leaf.prop_recursive(4, 24, 3, |inner| {
            prop_oneof![
                inner.clone().prop_map(|c| Cond::Not(Box::new(c))),
                prop::collection::vec(inner.clone(), 2..4).prop_map(Cond::And),
                prop::collection::vec(inner, 2..4).prop_map(Cond::Or),
            ]
        })
    }

    proptest! {
        #[test]
        fn parser_never_panics(s in "\\PC{0,80}") {
            let _ = Cond::parse(&s);
        }

        #[test]
        fn parser_never_panics_on_condition_like_text(s in "[a-z0-9_*() ]{0,60}( (and|or|not|of|them|all|1) [a-z_*() ]{0,10}){0,6}") {
            let _ = Cond::parse(&s);
        }

        #[test]
        fn not_not_x_equals_x(c in arb_cond(), a in any::<bool>(), b in any::<bool>(), d in any::<bool>()) {
            let nn = Cond::Not(Box::new(Cond::Not(Box::new(c.clone()))));
            let truth = |n: &str| match n.len() % 3 { 0 => a, 1 => b, _ => d };
            let ns = names();
            prop_assert_eq!(nn.eval(&truth, &ns), c.eval(&truth, &ns));
            // The text form agrees too: parsing "not not (x)" gives the same answer as x.
            let parsed = Cond::parse(&format!("not not ({c})")).unwrap();
            prop_assert_eq!(parsed.eval(&truth, &ns), c.eval(&truth, &ns));
        }

        #[test]
        fn display_then_parse_round_trips(c in arb_cond()) {
            prop_assert_eq!(Cond::parse(&c.to_string()).unwrap(), c);
        }
    }
}
