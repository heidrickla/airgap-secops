//! The hunt language: an osquery-flavoured `SELECT` over one table.
//!
//! ```text
//! select pid, name, exe from processes
//! where exe glob '/tmp/**' or (deleted = true and uid != 0)
//! limit 100
//! ```
//!
//! Columns are named or `*`. Conditions compare a column with literals:
//! `=`, `!=` (`<>`), `<`, `<=`, `>`, `>=`, `[not] like` (SQL `%` and `_`,
//! case-insensitive), `[not] regex` (Rust regex syntax), `[not] glob` (`*`
//! and `?` within a path part, `**` across parts), `[not] in (...)`, and
//! `is [not] null`, joined with `and`, `or`, `not` and parentheses. Keywords
//! are case-insensitive. Errors carry the byte offset of the token at fault.

use std::collections::BTreeSet;
use std::fmt;

use regex::{Regex, RegexBuilder};
use serde::Serialize;

use crate::schema::{self, ColType, Table};
use crate::value::{Row, Value};

/// Longest query text accepted.
pub const MAX_QUERY_BYTES: usize = 8192;
/// Most rows a query may ask for.
pub const MAX_LIMIT: u32 = 100_000;
const MAX_DEPTH: usize = 32;
const MAX_PREDICATES: usize = 128;
const REGEX_SIZE: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HuntError {
    /// Byte offset of the fault in the query text.
    pub at: usize,
    pub message: String,
}

impl fmt::Display for HuntError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at byte {})", self.message, self.at)
    }
}

impl std::error::Error for HuntError {}

fn err<T>(at: usize, message: impl Into<String>) -> Result<T, HuntError> {
    Err(HuntError {
        at,
        message: message.into(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Like,
    Regex,
    Glob,
    In,
    IsNull,
}

/// One comparison of a column.
#[derive(Debug, Clone)]
pub struct Pred {
    pub column: &'static str,
    pub op: Op,
    /// `not like`, `not in`, `is not null` and friends.
    pub negated: bool,
    pub values: Vec<Value>,
    /// LIKE, GLOB and REGEX, compiled once.
    pub pattern: Option<Regex>,
}

impl Pred {
    pub fn matches(&self, row: &Row) -> bool {
        let v = row.get(self.column);
        if self.op == Op::IsNull {
            return v.is_null() != self.negated;
        }
        if v.is_null() {
            // SQL: a comparison with null is unknown, which no filter keeps.
            return false;
        }
        let first = self.values.first().unwrap_or(&Value::Null);
        let hit = match self.op {
            Op::Eq => v.equals(first),
            Op::Ne => !v.equals(first),
            Op::Lt => v.compare(first).is_some_and(|o| o.is_lt()),
            Op::Le => v.compare(first).is_some_and(|o| o.is_le()),
            Op::Gt => v.compare(first).is_some_and(|o| o.is_gt()),
            Op::Ge => v.compare(first).is_some_and(|o| o.is_ge()),
            Op::In => self.values.iter().any(|x| v.equals(x)),
            Op::Like | Op::Regex | Op::Glob => match (&self.pattern, v.text()) {
                (Some(re), Some(t)) => re.is_match(&t),
                _ => false,
            },
            Op::IsNull => unreachable!("handled above"),
        };
        hit != self.negated
    }
}

#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Pred(Pred),
}

impl Expr {
    pub fn matches(&self, row: &Row) -> bool {
        match self {
            Expr::And(a, b) => a.matches(row) && b.matches(row),
            Expr::Or(a, b) => a.matches(row) || b.matches(row),
            Expr::Not(e) => !e.matches(row),
            Expr::Pred(p) => p.matches(row),
        }
    }

    fn columns(&self, out: &mut BTreeSet<&'static str>) {
        match self {
            Expr::And(a, b) | Expr::Or(a, b) => {
                a.columns(out);
                b.columns(out);
            }
            Expr::Not(e) => e.columns(out),
            Expr::Pred(p) => {
                out.insert(p.column);
            }
        }
    }

    /// Predicates every matching row must satisfy: the top-level AND chain.
    fn conjuncts<'a>(&'a self, out: &mut Vec<&'a Pred>) {
        match self {
            Expr::And(a, b) => {
                a.conjuncts(out);
                b.conjuncts(out);
            }
            Expr::Pred(p) => out.push(p),
            _ => {}
        }
    }
}

/// Where the `file` table should look, from `path` conditions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSpec {
    Exact(String),
    Glob(String),
}

/// A parsed and validated hunt.
#[derive(Debug, Clone)]
pub struct Query {
    pub table: &'static Table,
    /// Output columns in order.
    pub columns: Vec<&'static str>,
    pub filter: Option<Expr>,
    pub limit: Option<u32>,
}

impl Query {
    /// Columns the query reads: selected or filtered on.
    pub fn referenced(&self) -> BTreeSet<&'static str> {
        let mut s: BTreeSet<&'static str> = self.columns.iter().copied().collect();
        if let Some(f) = &self.filter {
            f.columns(&mut s);
        }
        s
    }

    /// Whether it asks for private content (shell history lines).
    pub fn wants_content(&self) -> bool {
        self.referenced()
            .iter()
            .any(|c| self.table.column(c).is_some_and(|c| c.content))
    }

    pub fn matches(&self, row: &Row) -> bool {
        self.filter.as_ref().is_none_or(|f| f.matches(row))
    }

    /// The row's output cells in column order.
    pub fn project(&self, row: &Row) -> Vec<Value> {
        self.columns.iter().map(|c| row.get(c).clone()).collect()
    }

    /// The `path` specs the `file` table walks. Validation guarantees at
    /// least one for that table.
    pub fn path_specs(&self) -> Vec<PathSpec> {
        let mut preds = Vec::new();
        if let Some(f) = &self.filter {
            f.conjuncts(&mut preds);
        }
        let mut out = Vec::new();
        for p in preds {
            if p.column != "path" || p.negated {
                continue;
            }
            let texts = || p.values.iter().filter_map(Value::text);
            match p.op {
                Op::Eq | Op::In => out.extend(texts().map(PathSpec::Exact)),
                Op::Glob => out.extend(texts().map(PathSpec::Glob)),
                _ => {}
            }
            if !out.is_empty() {
                // One pinning condition is enough; the others still filter.
                break;
            }
        }
        out
    }
}

// ---- lexer -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Num(i64),
    Sym(&'static str),
    End,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    at: usize,
}

fn lex(src: &str) -> Result<Vec<Token>, HuntError> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let at = i;
        if c == b'-' && b.get(i + 1) == Some(&b'-') {
            // A comment to the end of the line.
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Token {
                tok: Tok::Word(src[at..i].to_owned()),
                at,
            });
            continue;
        }
        if c.is_ascii_digit() || (c == b'-' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i < b.len() && (b[i].is_ascii_alphabetic() || b[i] == b'.') {
                return err(at, "numbers are whole numbers");
            }
            let n = src[at..i]
                .parse()
                .or_else(|_| err(at, "the number is too large"))?;
            out.push(Token {
                tok: Tok::Num(n),
                at,
            });
            continue;
        }
        if c == b'\'' || c == b'"' {
            // SQL quoting: a doubled quote stands for itself.
            let q = c;
            let mut s = Vec::new();
            i += 1;
            loop {
                match b.get(i) {
                    None => return err(at, "the quoted text is not closed"),
                    Some(&x) if x == q && b.get(i + 1) == Some(&q) => {
                        s.push(q);
                        i += 2;
                    }
                    Some(&x) if x == q => {
                        i += 1;
                        break;
                    }
                    Some(&x) => {
                        s.push(x);
                        i += 1;
                    }
                }
            }
            out.push(Token {
                tok: Tok::Str(String::from_utf8_lossy(&s).into_owned()),
                at,
            });
            continue;
        }
        let two = src.get(i..i + 2).unwrap_or("");
        let sym: &'static str = match two {
            "!=" => "!=",
            "<>" => "!=",
            "<=" => "<=",
            ">=" => ">=",
            "==" => "=",
            _ => match c {
                b'=' => "=",
                b'<' => "<",
                b'>' => ">",
                b',' => ",",
                b'(' => "(",
                b')' => ")",
                b'*' => "*",
                b';' => ";",
                _ => {
                    let ch = src[i..].chars().next().unwrap_or('?');
                    return err(at, format!("unexpected character {ch:?}"));
                }
            },
        };
        i += if matches!(two, "!=" | "<>" | "<=" | ">=" | "==") {
            2
        } else {
            1
        };
        out.push(Token {
            tok: Tok::Sym(sym),
            at,
        });
    }
    out.push(Token {
        tok: Tok::End,
        at: src.len(),
    });
    Ok(out)
}

// ---- parser ----------------------------------------------------------------

struct Parser<'a> {
    toks: Vec<Token>,
    pos: usize,
    table: Option<&'static Table>,
    preds: usize,
    src: &'a str,
}

const KEYWORDS: &[&str] = &[
    "select", "from", "where", "and", "or", "not", "like", "regex", "regexp", "glob", "in", "is",
    "null", "true", "false", "limit",
];

impl Parser<'_> {
    fn peek(&self) -> &Token {
        &self.toks[self.pos]
    }

    fn next(&mut self) -> Token {
        let t = self.toks[self.pos].clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(&self.peek().tok, Tok::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), HuntError> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            let t = self.peek();
            err(t.at, format!("expected {} here", kw.to_uppercase()))
        }
    }

    fn eat_sym(&mut self, s: &str) -> bool {
        if matches!(&self.peek().tok, Tok::Sym(x) if *x == s) {
            self.next();
            true
        } else {
            false
        }
    }

    fn ident(&mut self, what: &str) -> Result<(String, usize), HuntError> {
        let t = self.next();
        match t.tok {
            Tok::Word(w) if !KEYWORDS.iter().any(|k| w.eq_ignore_ascii_case(k)) => {
                Ok((w.to_ascii_lowercase(), t.at))
            }
            _ => err(t.at, format!("expected {what} here")),
        }
    }

    fn column(&self, name: &str, at: usize) -> Result<&'static str, HuntError> {
        let t = self
            .table
            .expect("the table is parsed before columns are resolved");
        match t.column(name) {
            Some(c) => Ok(c.name),
            None => err(
                at,
                format!(
                    "{} has no column {name:?}; it has {}",
                    t.name,
                    t.columns
                        .iter()
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
        }
    }

    fn literal(&mut self) -> Result<(Value, usize), HuntError> {
        let t = self.next();
        let v = match t.tok {
            Tok::Str(s) => Value::Text(s),
            Tok::Num(n) => Value::Int(n),
            Tok::Word(w) if w.eq_ignore_ascii_case("true") => Value::Bool(true),
            Tok::Word(w) if w.eq_ignore_ascii_case("false") => Value::Bool(false),
            _ => return err(t.at, "expected a quoted text, a number, true or false here"),
        };
        Ok((v, t.at))
    }

    fn query(&mut self) -> Result<Query, HuntError> {
        self.expect_kw("select")?;
        let mut names: Vec<(String, usize)> = Vec::new();
        let mut star = false;
        let cols_at = self.peek().at;
        if self.eat_sym("*") {
            star = true;
        } else {
            loop {
                names.push(self.ident("a column name")?);
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        self.expect_kw("from")?;
        let (tname, tat) = self.ident("a table name")?;
        let table = schema::table(&tname).ok_or_else(|| HuntError {
            at: tat,
            message: format!(
                "there is no table {tname:?}; the tables are {}",
                schema::TABLES
                    .iter()
                    .map(|t| t.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })?;
        self.table = Some(table);
        let columns = if star {
            table
                .columns
                .iter()
                .filter(|c| !c.content)
                .map(|c| c.name)
                .collect()
        } else {
            let mut out: Vec<&'static str> = Vec::new();
            for (n, at) in &names {
                let c = self.column(n, *at)?;
                if out.contains(&c) {
                    return err(*at, format!("column {c} is selected twice"));
                }
                out.push(c);
            }
            out
        };
        if columns.is_empty() {
            return err(cols_at, "select at least one column");
        }
        let filter_at = self.peek().at;
        let filter = if self.eat_kw("where") {
            Some(self.or_expr(0)?)
        } else {
            None
        };
        let limit = if self.eat_kw("limit") {
            let t = self.next();
            match t.tok {
                Tok::Num(n) if (1..=i64::from(MAX_LIMIT)).contains(&n) => Some(n as u32),
                _ => return err(t.at, format!("limit takes a number from 1 to {MAX_LIMIT}")),
            }
        } else {
            None
        };
        self.eat_sym(";");
        let t = self.peek();
        if t.tok != Tok::End {
            return err(t.at, "unexpected text after the query");
        }
        let q = Query {
            table,
            columns,
            filter,
            limit,
        };
        if let Some(req) = table.required
            && q.path_specs().is_empty()
        {
            return err(
                filter_at.min(self.src.len()),
                format!(
                    "the {} table needs {req} = '...', {req} in (...) or {req} glob '...' in the WHERE clause, joined to the rest with AND",
                    table.name
                ),
            );
        }
        Ok(q)
    }

    fn or_expr(&mut self, depth: usize) -> Result<Expr, HuntError> {
        let mut left = self.and_expr(depth)?;
        while self.eat_kw("or") {
            let right = self.and_expr(depth)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn and_expr(&mut self, depth: usize) -> Result<Expr, HuntError> {
        let mut left = self.unary(depth)?;
        while self.eat_kw("and") {
            let right = self.unary(depth)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, HuntError> {
        if depth > MAX_DEPTH {
            return err(self.peek().at, "the condition is nested too deeply");
        }
        if self.eat_kw("not") {
            return Ok(Expr::Not(Box::new(self.unary(depth + 1)?)));
        }
        let open = self.peek().at;
        if self.eat_sym("(") {
            let e = self.or_expr(depth + 1)?;
            if !self.eat_sym(")") {
                return err(open, "this parenthesis is not closed");
            }
            return Ok(e);
        }
        self.predicate().map(Expr::Pred)
    }

    fn predicate(&mut self) -> Result<Pred, HuntError> {
        let (name, at) = self.ident("a column name")?;
        let column = self.column(&name, at)?;
        self.preds += 1;
        if self.preds > MAX_PREDICATES {
            return err(at, format!("at most {MAX_PREDICATES} conditions"));
        }
        let col = self
            .table
            .and_then(|t| t.column(column))
            .expect("resolved above");
        let op_at = self.peek().at;
        let mut negated = false;
        if self.eat_kw("is") {
            negated = self.eat_kw("not");
            self.expect_kw("null")?;
            return Ok(Pred {
                column,
                op: Op::IsNull,
                negated,
                values: Vec::new(),
                pattern: None,
            });
        }
        if self.eat_kw("not") {
            negated = true;
        }
        let word_op = if self.eat_kw("like") {
            Some(Op::Like)
        } else if self.eat_kw("regex") || self.eat_kw("regexp") {
            Some(Op::Regex)
        } else if self.eat_kw("glob") {
            Some(Op::Glob)
        } else if self.eat_kw("in") {
            Some(Op::In)
        } else {
            None
        };
        match word_op {
            Some(Op::In) => {
                let open = self.peek().at;
                if !self.eat_sym("(") {
                    return err(open, "IN takes a list in parentheses: in ('a', 'b')");
                }
                let mut values = Vec::new();
                loop {
                    let (v, vat) = self.literal()?;
                    check_type(col.ty, col.name, &v, vat)?;
                    values.push(v);
                    if !self.eat_sym(",") {
                        break;
                    }
                }
                if !self.eat_sym(")") {
                    return err(open, "the IN list is not closed");
                }
                if values.len() > 1000 {
                    return err(open, "an IN list holds at most 1000 values");
                }
                Ok(Pred {
                    column,
                    op: Op::In,
                    negated,
                    values,
                    pattern: None,
                })
            }
            Some(op) => {
                let t = self.next();
                let Tok::Str(pat) = t.tok else {
                    return err(t.at, "the pattern must be quoted text");
                };
                let source = match op {
                    Op::Like => like_regex(&pat),
                    Op::Glob => glob_regex(&pat),
                    _ => pat.clone(),
                };
                let re = RegexBuilder::new(&source)
                    .size_limit(REGEX_SIZE)
                    .dfa_size_limit(REGEX_SIZE)
                    .build()
                    .or_else(|e| err(t.at, format!("the pattern does not compile: {e}")))?;
                Ok(Pred {
                    column,
                    op,
                    negated,
                    values: vec![Value::Text(pat)],
                    pattern: Some(re),
                })
            }
            None if negated => err(
                op_at,
                "NOT here must be followed by LIKE, REGEX, GLOB or IN",
            ),
            None => {
                let t = self.next();
                let op = match t.tok {
                    Tok::Sym("=") => Op::Eq,
                    Tok::Sym("!=") => Op::Ne,
                    Tok::Sym("<") => Op::Lt,
                    Tok::Sym("<=") => Op::Le,
                    Tok::Sym(">") => Op::Gt,
                    Tok::Sym(">=") => Op::Ge,
                    _ => {
                        return err(
                            t.at,
                            "expected a comparison (=, !=, <, <=, >, >=, like, regex, glob, in, is null)",
                        );
                    }
                };
                let (v, vat) = self.literal()?;
                check_type(col.ty, col.name, &v, vat)?;
                if matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge) && col.ty == ColType::Bool {
                    return err(
                        t.at,
                        format!("{} is true or false; compare it with =", col.name),
                    );
                }
                Ok(Pred {
                    column,
                    op,
                    negated: false,
                    values: vec![v],
                    pattern: None,
                })
            }
        }
    }
}

/// Literals must fit the column: a number for a number column, true or
/// false (or 1 and 0) for a switch. Text columns take anything.
fn check_type(ty: ColType, name: &str, v: &Value, at: usize) -> Result<(), HuntError> {
    let ok = match ty {
        ColType::Text => true,
        ColType::Int => match v {
            Value::Int(_) => true,
            Value::Text(s) => s.trim().parse::<i64>().is_ok(),
            _ => false,
        },
        ColType::Bool => matches!(v, Value::Bool(_) | Value::Int(0 | 1)),
    };
    if ok {
        Ok(())
    } else {
        let want = match ty {
            ColType::Int => "a number",
            ColType::Bool => "true or false",
            ColType::Text => "text",
        };
        err(at, format!("{name} takes {want}"))
    }
}

/// SQL LIKE as an anchored, case-insensitive regex.
pub fn like_regex(p: &str) -> String {
    let mut s = String::from("(?is)^");
    for ch in p.chars() {
        match ch {
            '%' => s.push_str(".*"),
            '_' => s.push('.'),
            c => s.push_str(&regex::escape(&c.to_string())),
        }
    }
    s.push('$');
    s
}

/// A path glob as an anchored regex: `*` and `?` stay within one path part,
/// `**` crosses parts.
pub fn glob_regex(p: &str) -> String {
    let mut s = String::from("(?s)^");
    let mut it = p.chars().peekable();
    while let Some(ch) = it.next() {
        match ch {
            '*' if it.peek() == Some(&'*') => {
                it.next();
                s.push_str(".*");
            }
            '*' => s.push_str("[^/]*"),
            '?' => s.push_str("[^/]"),
            c => s.push_str(&regex::escape(&c.to_string())),
        }
    }
    s.push('$');
    s
}

/// Parses and validates a hunt.
pub fn parse(src: &str) -> Result<Query, HuntError> {
    if src.len() > MAX_QUERY_BYTES {
        return err(
            MAX_QUERY_BYTES,
            format!("a hunt is at most {MAX_QUERY_BYTES} bytes"),
        );
    }
    if src.trim().is_empty() {
        return err(0, "the hunt is empty; start with SELECT");
    }
    let toks = lex(src)?;
    Parser {
        toks,
        pos: 0,
        table: None,
        preds: 0,
        src,
    }
    .query()
}

/// What the server and the UI learn from a valid hunt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub table: &'static str,
    pub columns: Vec<&'static str>,
    pub limit: Option<u32>,
    /// It reads shell history lines, which the agent's policy must allow.
    pub content: bool,
}

impl Query {
    pub fn summary(&self) -> Summary {
        Summary {
            table: self.table.name,
            columns: self.columns.clone(),
            limit: self.limit,
            content: self.wants_content(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pairs: &[(&'static str, Value)]) -> Row {
        let mut r = Row::new();
        for (k, v) in pairs {
            r.set(k, v.clone());
        }
        r
    }

    #[test]
    fn a_full_query_parses_and_filters() {
        let q = parse(
            "SELECT pid, name, exe FROM processes WHERE (exe GLOB '/tmp/**' OR deleted = true) AND uid != 0 LIMIT 10;",
        )
        .unwrap();
        assert_eq!(q.table.name, "processes");
        assert_eq!(q.columns, vec!["pid", "name", "exe"]);
        assert_eq!(q.limit, Some(10));
        let hit = row(&[
            ("exe", "/tmp/x/miner".into()),
            ("uid", Value::Int(1000)),
            ("deleted", false.into()),
        ]);
        let deleted = row(&[
            ("exe", "/usr/bin/sshd".into()),
            ("uid", Value::Int(33)),
            ("deleted", true.into()),
        ]);
        let root = row(&[
            ("exe", "/tmp/a".into()),
            ("uid", Value::Int(0)),
            ("deleted", false.into()),
        ]);
        assert!(q.matches(&hit));
        assert!(q.matches(&deleted));
        assert!(!q.matches(&root));
        assert_eq!(
            q.referenced().into_iter().collect::<Vec<_>>(),
            vec!["deleted", "exe", "name", "pid", "uid"]
        );
        assert_eq!(
            q.project(&hit),
            vec![Value::Null, Value::Null, "/tmp/x/miner".into()]
        );
    }

    #[test]
    fn like_regex_glob_and_in_follow_their_rules() {
        let q = parse("select * from crontab where command like '%CURL%' and path not glob '/etc/*' and user in ('root', 'www-data') and line >= 2").unwrap();
        let r = row(&[
            ("command", "curl http://x | sh".into()),
            ("path", "/var/spool/cron/root".into()),
            ("user", "root".into()),
            ("line", Value::Int(3)),
        ]);
        assert!(q.matches(&r), "like is case-insensitive");
        let mut etc = r.clone();
        etc.set("path", "/etc/crontab");
        assert!(!q.matches(&etc));
        let mut deep = r.clone();
        deep.set("path", "/etc/cron.d/sub/x");
        assert!(q.matches(&deep), "* stays within one path part");
        let q =
            parse("select name from users where name regex '^svc_[0-9]+$' and shell is not null")
                .unwrap();
        assert!(q.matches(&row(&[
            ("name", "svc_12".into()),
            ("shell", "/bin/sh".into())
        ])));
        assert!(!q.matches(&row(&[("name", "svc_12".into())])));
        assert!(!q.matches(&row(&[("name", "xsvc_1".into()), ("shell", "x".into())])));
        let q = parse("select name from users where shell is null").unwrap();
        assert!(q.matches(&row(&[("name", "a".into())])));
        let q = parse("select port from listening_ports where port not in (22, 443)").unwrap();
        assert!(q.matches(&row(&[("port", Value::Int(8080))])));
        assert!(!q.matches(&row(&[("port", Value::Int(22))])));
        assert!(!q.matches(&row(&[])), "null matches no comparison");
        let q = parse("select port from listening_ports where not port < 1024").unwrap();
        assert!(q.matches(&row(&[("port", Value::Int(8080))])));
        assert!(!q.matches(&row(&[("port", Value::Int(80))])));
    }

    #[test]
    fn star_leaves_out_content_columns_and_content_is_detected() {
        let q = parse("select * from shell_history").unwrap();
        assert!(!q.columns.contains(&"command") && q.columns.contains(&"line_count"));
        assert!(!q.wants_content());
        assert!(
            parse("select user, command from shell_history")
                .unwrap()
                .wants_content()
        );
        assert!(
            parse("select user from shell_history where command like '%nc -e%'")
                .unwrap()
                .wants_content(),
            "filtering on content needs content too"
        );
    }

    #[test]
    fn the_file_table_needs_a_path_pinned_at_the_top_level() {
        let q =
            parse("select path, sha256 from file where path glob '/usr/local/bin/*' and size > 0")
                .unwrap();
        assert_eq!(
            q.path_specs(),
            vec![PathSpec::Glob("/usr/local/bin/*".into())]
        );
        let q = parse("select path from file where path in ('/etc/ld.so.preload', '/etc/passwd')")
            .unwrap();
        assert_eq!(q.path_specs().len(), 2);
        for bad in [
            "select path from file",
            "select path from file where size > 0",
            "select path from file where path like '/etc/%'",
            "select path from file where path = '/etc/a' or size > 1",
            "select path from file where not path = '/etc/a'",
        ] {
            let e = parse(bad).unwrap_err();
            assert!(e.message.contains("needs path"), "{bad}: {e}");
        }
    }

    #[test]
    fn errors_point_at_the_fault() {
        let cases: &[(&str, &str, &str)] = &[
            ("select pid from procs", "procs", "no table"),
            ("select pid, nmae from processes", "nmae", "no column"),
            (
                "select pid from processes where pid > 'x'",
                "'x'",
                "takes a number",
            ),
            (
                "select pid from processes where deleted = 'yes'",
                "'yes'",
                "true or false",
            ),
            (
                "select pid from processes where deleted > true",
                ">",
                "compare it with =",
            ),
            ("select pid from processes where name like x", "x", "quoted"),
            (
                "select pid from processes where name regex '('",
                "'('",
                "does not compile",
            ),
            (
                "select pid from processes where (pid = 1",
                "(",
                "not closed",
            ),
            ("select pid from processes limit 0", "0", "limit takes"),
            (
                "select pid from processes where name = 'a",
                "'a",
                "not closed",
            ),
            ("select pid from processes junk", "junk", "after the query"),
            (
                "select pid from processes where name ~ 'a'",
                "~",
                "unexpected character",
            ),
            ("select from processes", "from", "column name"),
            ("delete from processes", "delete", "SELECT"),
            ("select pid, pid from processes", "pid from", "twice"),
            (
                "select pid from processes where pid = 1.5",
                "1.5",
                "whole numbers",
            ),
            (
                "select pid from processes where name not = 'a'",
                "not",
                "NOT here",
            ),
        ];
        for (q, at, msg) in cases {
            let e = parse(q).unwrap_err();
            assert_eq!(e.at, q.find(at).unwrap(), "{q}: {e}");
            assert!(e.message.contains(msg), "{q}: {e}");
        }
        assert!(parse("").is_err());
        assert!(parse(&"x".repeat(MAX_QUERY_BYTES + 1)).is_err());
        let deep = format!(
            "select pid from processes where {}pid = 1{}",
            "(".repeat(40),
            ")".repeat(40)
        );
        assert!(parse(&deep).unwrap_err().message.contains("nested"));
    }

    #[test]
    fn quoting_comments_and_case_are_sql_like() {
        let q = parse("Select Name -- the short name\nFrom Users Where name = 'o''brien'").unwrap();
        assert_eq!(q.columns, vec!["name"]);
        assert!(q.matches(&row(&[("name", "o'brien".into())])));
        let q = parse("select port from listening_ports where port = -1").unwrap();
        assert!(q.matches(&row(&[("port", Value::Int(-1))])));
    }

    #[test]
    fn pattern_helpers_escape_regex_syntax() {
        assert_eq!(like_regex("a.b%_"), "(?is)^a\\.b.*.$");
        let g = Regex::new(&glob_regex("/home/*/.ssh/id_?sa")).unwrap();
        assert!(g.is_match("/home/al/.ssh/id_rsa"));
        assert!(!g.is_match("/home/al/x/.ssh/id_rsa"));
        let g = Regex::new(&glob_regex("/opt/**")).unwrap();
        assert!(g.is_match("/opt/a/b/c"));
    }
}
