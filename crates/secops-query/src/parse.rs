//! Recursive-descent parsers for the search stage and the commands.

use crate::ast::*;
use crate::lex::{CTok, CmpKind, STok, Stage, lex_command, lex_search, split_pipes, syntax};
use secops_core::QueryError;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Parses a whole query.
pub fn parse(query: &str) -> Result<Query, QueryError> {
    let stages = split_pipes(query)?;
    let mut search = SearchParser {
        toks: lex_search(stages[0])?,
        pos: 0,
        end: stages[0].end(),
        times: Vec::new(),
    };
    let expr = search.parse_top()?;
    let mut q = Query {
        search: expr,
        earliest: None,
        latest: None,
        commands: Vec::new(),
    };
    for (which, spec, at) in search.times {
        let slot = if which == "earliest" {
            &mut q.earliest
        } else {
            &mut q.latest
        };
        if slot.is_some() {
            return Err(syntax(at, format!("{which} is set twice")));
        }
        *slot = Some(spec);
    }
    for stage in &stages[1..] {
        q.commands.push(parse_command(*stage)?);
    }
    Ok(q)
}

struct SearchParser {
    toks: Vec<(STok, usize)>,
    pos: usize,
    end: usize,
    /// `earliest=`/`latest=` terms, taken out of the expression.
    times: Vec<(&'static str, TimeSpec, usize)>,
}

impl SearchParser {
    fn peek(&self) -> Option<&STok> {
        self.toks.get(self.pos).map(|(t, _)| t)
    }

    fn at(&self) -> usize {
        self.toks.get(self.pos).map_or(self.end, |(_, at)| *at)
    }

    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(STok::Word(w)) if w == kw)
            && !matches!(self.toks.get(self.pos + 1), Some((STok::Op(_), _)))
    }

    fn parse_top(&mut self) -> Result<Option<SearchExpr>, QueryError> {
        let e = self.parse_or()?;
        match self.peek() {
            None => Ok(e),
            Some(STok::RParen) => Err(syntax(self.at(), "unmatched ')'")),
            Some(_) => Err(syntax(self.at(), "unexpected token")),
        }
    }

    /// Time terms may only narrow the whole search, so one under OR or NOT
    /// is an error.
    fn forbid_times_since(&self, mark: usize, context: &str) -> Result<(), QueryError> {
        match self.times.get(mark) {
            Some((which, _, at)) => Err(syntax(
                *at,
                format!("{which} cannot be used inside {context}"),
            )),
            None => Ok(()),
        }
    }

    fn parse_or(&mut self) -> Result<Option<SearchExpr>, QueryError> {
        let mark = self.times.len();
        let first = self.parse_and()?;
        if !self.is_keyword("OR") {
            return Ok(first);
        }
        self.forbid_times_since(mark, "OR")?;
        if first.is_none() {
            return Err(syntax(self.at(), "expected a search term before OR"));
        }
        let mut any = vec![first];
        while self.is_keyword("OR") {
            self.pos += 1;
            let mark = self.times.len();
            let at = self.at();
            let next = self.parse_and()?;
            self.forbid_times_since(mark, "OR")?;
            if next.is_none() {
                return Err(syntax(at, "expected a search term after OR"));
            }
            any.push(next);
        }
        Ok(Some(SearchExpr::Or(any.into_iter().flatten().collect())))
    }

    fn parse_and(&mut self) -> Result<Option<SearchExpr>, QueryError> {
        let mut all = Vec::new();
        loop {
            if self.is_keyword("AND") {
                self.pos += 1;
                if self.starts_term() {
                    continue;
                }
                return Err(syntax(self.at(), "expected a search term after AND"));
            }
            if !self.starts_term() {
                break;
            }
            if let Some(e) = self.parse_not()? {
                all.push(e);
            }
        }
        Ok(match all.len() {
            0 => None,
            1 => all.pop(),
            _ => Some(SearchExpr::And(all)),
        })
    }

    fn starts_term(&self) -> bool {
        match self.peek() {
            Some(STok::Word(_)) => !self.is_keyword("OR") && !self.is_keyword("AND"),
            Some(STok::Str(_)) | Some(STok::LParen) => true,
            Some(STok::Op(_)) => true,
            _ => false,
        }
    }

    fn parse_not(&mut self) -> Result<Option<SearchExpr>, QueryError> {
        if self.is_keyword("NOT") {
            self.pos += 1;
            let at = self.at();
            let mark = self.times.len();
            if !self.starts_term() {
                return Err(syntax(at, "expected a search term after NOT"));
            }
            let inner = self.parse_not()?;
            self.forbid_times_since(mark, "NOT")?;
            return Ok(inner.map(|e| SearchExpr::Not(Box::new(e))));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Option<SearchExpr>, QueryError> {
        let at = self.at();
        let Some((tok, _)) = self.toks.get(self.pos).cloned() else {
            return Err(syntax(at, "expected a search term"));
        };
        self.pos += 1;
        match tok {
            STok::LParen => {
                let inner = self.parse_or()?;
                if self.peek() != Some(&STok::RParen) {
                    return Err(syntax(self.at(), "expected ')'"));
                }
                self.pos += 1;
                Ok(inner)
            }
            STok::Str(s) => Ok(Some(SearchExpr::Phrase(s))),
            STok::Word(w) => match self.peek() {
                Some(STok::Op(kind)) => {
                    let kind = *kind;
                    self.pos += 1;
                    self.parse_field(w, kind, at)
                }
                _ => Ok(Some(SearchExpr::Word(w))),
            },
            STok::Op(_) => Err(syntax(at, "expected a field name before the operator")),
            STok::RParen => Err(syntax(at, "unmatched ')'")),
        }
    }

    fn parse_field(
        &mut self,
        field: String,
        kind: CmpKind,
        field_at: usize,
    ) -> Result<Option<SearchExpr>, QueryError> {
        let at = self.at();
        let value = match self.toks.get(self.pos) {
            Some((STok::Word(v), _)) | Some((STok::Str(v), _)) => v.clone(),
            _ => return Err(syntax(at, format!("expected a value for {field}"))),
        };
        self.pos += 1;
        if field == "earliest" || field == "latest" {
            if kind != CmpKind::Eq {
                return Err(syntax(field_at, format!("{field} takes '='")));
            }
            let spec = parse_time_spec(&value).ok_or_else(|| {
                syntax(
                    at,
                    format!("'{value}' is not a time such as -24h, -7d@d, now or RFC 3339"),
                )
            })?;
            let which = if field == "earliest" {
                "earliest"
            } else {
                "latest"
            };
            self.times.push((which, spec, field_at));
            return Ok(None);
        }
        let op = match kind {
            CmpKind::Eq => SearchOp::Eq,
            CmpKind::Ne => SearchOp::Ne,
            CmpKind::Lt => SearchOp::Lt,
            CmpKind::Le => SearchOp::Le,
            CmpKind::Gt => SearchOp::Gt,
            CmpKind::Ge => SearchOp::Ge,
        };
        Ok(Some(SearchExpr::Field { field, op, value }))
    }
}

/// `now`, `[+-]N<unit>[@<unit>]`, `@<unit>`, epoch seconds or RFC 3339.
pub fn parse_time_spec(s: &str) -> Option<TimeSpec> {
    if s.eq_ignore_ascii_case("now") {
        return Some(TimeSpec::Now);
    }
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(TimeSpec::Absolute(t));
    }
    if let Ok(secs) = s.parse::<i64>() {
        return OffsetDateTime::from_unix_timestamp(secs)
            .ok()
            .map(TimeSpec::Absolute);
    }
    let (offset, snap) = match s.split_once('@') {
        Some((o, snap)) => (o, Some(TimeUnit::parse(snap)?)),
        None => (s, None),
    };
    let seconds = if offset.is_empty() {
        0
    } else {
        let (sign, rest) = match offset.as_bytes()[0] {
            b'-' => (-1, &offset[1..]),
            b'+' => (1, &offset[1..]),
            _ => return None,
        };
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        let amount: i64 = if digits == 0 {
            1
        } else {
            rest[..digits].parse().ok()?
        };
        let unit = TimeUnit::parse(&rest[digits..])?;
        sign * amount.checked_mul(unit.seconds())?
    };
    Some(TimeSpec::Relative { seconds, snap })
}

/// Parses a span such as `5m`, `1h`, `1d` into seconds.
pub fn parse_span(s: &str) -> Option<i64> {
    let digits = s.chars().take_while(|c| c.is_ascii_digit()).count();
    let amount: i64 = if digits == 0 {
        1
    } else {
        s[..digits].parse().ok()?
    };
    let unit = TimeUnit::parse(&s[digits..])?;
    let secs = amount.checked_mul(unit.seconds())?;
    (secs > 0).then_some(secs)
}

fn parse_command(stage: Stage<'_>) -> Result<Command, QueryError> {
    let mut p = CommandParser {
        toks: lex_command(stage)?,
        pos: 0,
    };
    let at = p.at();
    let name = match p.next() {
        CTok::Ident(name) => name.to_ascii_lowercase(),
        CTok::End => return Err(syntax(at, "expected a command after '|'")),
        _ => return Err(syntax(at, "expected a command name")),
    };
    let cmd = match name.as_str() {
        "where" => Command::Where(p.expr()?),
        "eval" => p.eval()?,
        "stats" => {
            let aggs = p.aggs(true)?;
            let by = if p.keyword("by") {
                p.field_list()?
            } else {
                Vec::new()
            };
            Command::Stats { aggs, by }
        }
        "timechart" => p.timechart()?,
        "sort" => p.sort()?,
        "head" => Command::Head(p.optional_count()?.unwrap_or(10)),
        "tail" => Command::Tail(p.optional_count()?.unwrap_or(10)),
        "table" => Command::Table(p.field_list()?),
        "fields" => {
            let remove = p.sym("-");
            if !remove {
                p.sym("+");
            }
            Command::Fields {
                remove,
                fields: p.field_list()?,
            }
        }
        "rename" => p.rename()?,
        "dedup" => Command::Dedup(p.field_list()?),
        "top" | "rare" => {
            let n = p.optional_count()?.unwrap_or(10);
            Command::Top {
                n,
                fields: p.field_list()?,
                rare: name == "rare",
            }
        }
        "lookup" => {
            let table = p.field_name()?;
            if table != "ioc" {
                return Err(QueryError::Unknown(format!(
                    "lookup table '{table}' (only ioc exists)"
                )));
            }
            Command::LookupIoc {
                field: p.field_name()?,
            }
        }
        _ => return Err(QueryError::Unknown(name)),
    };
    p.expect_end()?;
    Ok(cmd)
}

struct CommandParser {
    toks: Vec<(CTok, usize)>,
    pos: usize,
}

impl CommandParser {
    fn peek(&self) -> &CTok {
        &self.toks[self.pos].0
    }

    fn peek_at(&self, ahead: usize) -> &CTok {
        let i = (self.pos + ahead).min(self.toks.len() - 1);
        &self.toks[i].0
    }

    fn at(&self) -> usize {
        self.toks[self.pos].1
    }

    fn next(&mut self) -> CTok {
        let t = self.toks[self.pos].0.clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn sym(&mut self, s: &str) -> bool {
        if matches!(self.peek(), CTok::Sym(x) if *x == s) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, s: &str) -> Result<(), QueryError> {
        if self.sym(s) {
            Ok(())
        } else {
            Err(syntax(self.at(), format!("expected '{s}'")))
        }
    }

    fn keyword(&mut self, kw: &str) -> bool {
        if matches!(self.peek(), CTok::Ident(x) if x.eq_ignore_ascii_case(kw)) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_end(&self) -> Result<(), QueryError> {
        match self.peek() {
            CTok::End => Ok(()),
            _ => Err(syntax(
                self.at(),
                "unexpected text at the end of the command",
            )),
        }
    }

    fn at_field_name(&self) -> bool {
        matches!(self.peek(), CTok::Ident(_) | CTok::Field(_) | CTok::Str(_))
    }

    fn field_name(&mut self) -> Result<String, QueryError> {
        match self.peek().clone() {
            CTok::Ident(s) | CTok::Field(s) | CTok::Str(s) => {
                self.next();
                Ok(s)
            }
            _ => Err(syntax(self.at(), "expected a field name")),
        }
    }

    /// One or more field names, separated by commas or spaces.
    fn field_list(&mut self) -> Result<Vec<String>, QueryError> {
        let mut out = vec![self.field_name()?];
        loop {
            let comma = self.sym(",");
            let is_by = matches!(self.peek(), CTok::Ident(s) if s.eq_ignore_ascii_case("by"));
            // After a comma a name is required; without one, a name continues the list.
            if !comma && (!self.at_field_name() || is_by) {
                return Ok(out);
            }
            out.push(self.field_name()?);
        }
    }

    fn count(&mut self) -> Result<usize, QueryError> {
        let at = self.at();
        match self.next() {
            CTok::Num(n) if n >= 0.0 && n.fract() == 0.0 && n <= u32::MAX as f64 => Ok(n as usize),
            _ => Err(syntax(at, "expected a whole number")),
        }
    }

    /// `N` or `limit=N`, when present.
    fn optional_count(&mut self) -> Result<Option<usize>, QueryError> {
        if matches!(self.peek(), CTok::Num(_)) {
            return self.count().map(Some);
        }
        if matches!(self.peek(), CTok::Ident(s) if s == "limit")
            && self.peek_at(1) == &CTok::Sym("=")
        {
            self.next();
            self.next();
            return self.count().map(Some);
        }
        Ok(None)
    }

    fn eval(&mut self) -> Result<Command, QueryError> {
        let mut out = Vec::new();
        loop {
            let name = self.field_name()?;
            self.expect_sym("=")?;
            out.push((name, self.expr()?));
            if !self.sym(",") {
                return Ok(Command::Eval(out));
            }
        }
    }

    fn rename(&mut self) -> Result<Command, QueryError> {
        let mut out = Vec::new();
        loop {
            let from = self.field_name()?;
            if !self.keyword("as") {
                return Err(syntax(self.at(), "expected 'as'"));
            }
            out.push((from, self.field_name()?));
            self.sym(",");
            if !self.at_field_name() {
                return Ok(Command::Rename(out));
            }
        }
    }

    fn sort(&mut self) -> Result<Command, QueryError> {
        let limit = if matches!(self.peek(), CTok::Num(_)) {
            Some(self.count()?)
        } else {
            None
        };
        let mut keys = Vec::new();
        loop {
            let desc = self.sym("-");
            if !desc {
                self.sym("+");
            }
            keys.push(SortKey {
                field: self.field_name()?,
                desc,
            });
            self.sym(",");
            let more =
                self.at_field_name() || matches!(self.peek(), CTok::Sym("-") | CTok::Sym("+"));
            if !more {
                return Ok(Command::Sort { keys, limit });
            }
        }
    }

    fn timechart(&mut self) -> Result<Command, QueryError> {
        let mut span = None;
        let mut limit = 10;
        while let CTok::Ident(opt) = self.peek().clone() {
            if self.peek_at(1) != &CTok::Sym("=") || !(opt == "span" || opt == "limit") {
                break;
            }
            self.next();
            self.next();
            let at = self.at();
            if opt == "limit" {
                limit = self.count()?;
                continue;
            }
            let text = match self.next() {
                CTok::Ident(s) => s,
                CTok::Num(n) if n.fract() == 0.0 => format!("{n}s"),
                _ => return Err(syntax(at, "expected a span such as 5m, 1h or 1d")),
            };
            span = Some(
                parse_span(&text)
                    .ok_or_else(|| syntax(at, "expected a span such as 5m, 1h or 1d"))?,
            );
        }
        let aggs = self.aggs(false)?;
        let aggs = if aggs.is_empty() {
            vec![Agg {
                func: AggFunc::Count,
                field: None,
                name: "count".into(),
            }]
        } else {
            aggs
        };
        let by = if self.keyword("by") {
            Some(self.field_name()?)
        } else {
            None
        };
        Ok(Command::Timechart {
            span,
            aggs,
            by,
            limit,
        })
    }

    /// Aggregations up to `by` or the end. `stats` needs at least one.
    fn aggs(&mut self, required: bool) -> Result<Vec<Agg>, QueryError> {
        let mut out = Vec::new();
        loop {
            let at = self.at();
            let name = match self.peek() {
                CTok::Ident(s) if !s.eq_ignore_ascii_case("by") => s.clone(),
                _ if out.is_empty() && required => {
                    return Err(syntax(
                        at,
                        "expected an aggregation such as count or dc(field)",
                    ));
                }
                _ => return Ok(out),
            };
            self.next();
            let func = AggFunc::parse(&name.to_ascii_lowercase())
                .ok_or_else(|| QueryError::Unknown(format!("aggregation '{name}'")))?;
            let field = if self.sym("(") {
                let f = self.field_name()?;
                self.expect_sym(")")?;
                Some(f)
            } else {
                None
            };
            if field.is_none() && func != AggFunc::Count {
                return Err(syntax(
                    self.at(),
                    format!("{} needs a field: {}(field)", func.as_str(), func.as_str()),
                ));
            }
            let default_name = match &field {
                Some(f) => format!("{}({f})", func.as_str()),
                None => func.as_str().to_owned(),
            };
            let name = if self.keyword("as") {
                self.field_name()?
            } else {
                default_name
            };
            out.push(Agg { func, field, name });
            self.sym(",");
        }
    }

    // Expressions, lowest precedence first.

    fn expr(&mut self) -> Result<Expr, QueryError> {
        if matches!(self.peek(), CTok::End) {
            return Err(syntax(self.at(), "expected an expression"));
        }
        self.or()
    }

    fn or(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.and()?;
        while self.keyword("or") {
            left = Expr::Bin(BinOp::Or, Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.not()?;
        while self.keyword("and") {
            left = Expr::Bin(BinOp::And, Box::new(left), Box::new(self.not()?));
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr, QueryError> {
        if self.keyword("not") || self.sym("!") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<Expr, QueryError> {
        let left = self.concat()?;
        let op = match self.peek() {
            CTok::Sym("=") | CTok::Sym("==") => BinOp::Eq,
            CTok::Sym("!=") => BinOp::Ne,
            CTok::Sym("<") => BinOp::Lt,
            CTok::Sym("<=") => BinOp::Le,
            CTok::Sym(">") => BinOp::Gt,
            CTok::Sym(">=") => BinOp::Ge,
            _ => return Ok(left),
        };
        self.next();
        Ok(Expr::Bin(op, Box::new(left), Box::new(self.concat()?)))
    }

    fn concat(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.additive()?;
        while self.sym(".") {
            left = Expr::Bin(BinOp::Concat, Box::new(left), Box::new(self.additive()?));
        }
        Ok(left)
    }

    fn additive(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.multiplicative()?;
        loop {
            let op = match self.peek() {
                CTok::Sym("+") => BinOp::Add,
                CTok::Sym("-") => BinOp::Sub,
                _ => return Ok(left),
            };
            self.next();
            left = Expr::Bin(op, Box::new(left), Box::new(self.multiplicative()?));
        }
    }

    fn multiplicative(&mut self) -> Result<Expr, QueryError> {
        let mut left = self.unary()?;
        loop {
            let op = match self.peek() {
                CTok::Sym("*") => BinOp::Mul,
                CTok::Sym("/") => BinOp::Div,
                CTok::Sym("%") => BinOp::Mod,
                _ => return Ok(left),
            };
            self.next();
            left = Expr::Bin(op, Box::new(left), Box::new(self.unary()?));
        }
    }

    fn unary(&mut self) -> Result<Expr, QueryError> {
        if self.sym("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, QueryError> {
        let at = self.at();
        match self.next() {
            CTok::Num(n) => Ok(Expr::Lit(crate::eval::num_value(n))),
            CTok::Str(s) => Ok(Expr::Lit(Value::String(s))),
            CTok::Field(f) => Ok(Expr::Field(f)),
            CTok::Sym("(") => {
                let e = self.expr()?;
                self.expect_sym(")")?;
                Ok(e)
            }
            CTok::Ident(name) => {
                if self.peek() == &CTok::Sym("(") {
                    self.next();
                    return self.call(&name, at);
                }
                Ok(match name.as_str() {
                    "true" => Expr::Lit(Value::Bool(true)),
                    "false" => Expr::Lit(Value::Bool(false)),
                    "null" => Expr::Lit(Value::Null),
                    _ => Expr::Field(name),
                })
            }
            CTok::End => Err(syntax(at, "expected a value, field or function")),
            _ => Err(syntax(at, "unexpected symbol in expression")),
        }
    }

    fn call(&mut self, name: &str, at: usize) -> Result<Expr, QueryError> {
        let func = Func::parse(&name.to_ascii_lowercase())
            .ok_or_else(|| QueryError::Unknown(format!("function '{name}'")))?;
        let mut args = Vec::new();
        if !self.sym(")") {
            loop {
                args.push(self.expr()?);
                if self.sym(")") {
                    break;
                }
                self.expect_sym(",")?;
            }
        }
        let (min, max) = func.arity();
        if args.len() < min || args.len() > max {
            let want = if min == max {
                format!("{min}")
            } else if max == usize::MAX {
                format!("at least {min}")
            } else {
                format!("{min} or {max}")
            };
            return Err(syntax(
                at,
                format!("{name} takes {want} arguments, not {}", args.len()),
            ));
        }
        if func == Func::Match
            && let Expr::Lit(Value::String(pattern)) = &args[1]
        {
            let re = regex::Regex::new(pattern)
                .map_err(|e| syntax(at, format!("bad regular expression: {e}")))?;
            let subject = args.swap_remove(0);
            return Ok(Expr::Match(Box::new(subject), Pattern(re)));
        }
        Ok(Expr::Call(func, args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err_at(q: &str) -> usize {
        match parse(q) {
            Err(QueryError::Syntax { at, .. }) => at,
            other => panic!("expected a syntax error for {q:?}, got {other:?}"),
        }
    }

    fn field(f: &str, op: SearchOp, v: &str) -> SearchExpr {
        SearchExpr::Field {
            field: f.into(),
            op,
            value: v.into(),
        }
    }

    #[test]
    fn parses_the_design_example() {
        let q = parse(
            "sshd action=login_failure user=root earliest=-24h\n\
             | stats count, dc(src_ip) as sources by host\n\
             | where count > 20\n| sort -count\n| head 10",
        )
        .unwrap();
        assert_eq!(
            q.search,
            Some(SearchExpr::And(vec![
                SearchExpr::Word("sshd".into()),
                field("action", SearchOp::Eq, "login_failure"),
                field("user", SearchOp::Eq, "root"),
            ]))
        );
        assert_eq!(
            q.earliest,
            Some(TimeSpec::Relative {
                seconds: -86_400,
                snap: None
            })
        );
        assert_eq!(q.commands.len(), 4);
        assert_eq!(
            q.commands[0],
            Command::Stats {
                aggs: vec![
                    Agg {
                        func: AggFunc::Count,
                        field: None,
                        name: "count".into()
                    },
                    Agg {
                        func: AggFunc::Dc,
                        field: Some("src_ip".into()),
                        name: "sources".into()
                    },
                ],
                by: vec!["host".into()],
            }
        );
        assert_eq!(
            q.commands[2],
            Command::Sort {
                keys: vec![SortKey {
                    field: "count".into(),
                    desc: true
                }],
                limit: None
            }
        );
        assert_eq!(q.commands[3], Command::Head(10));
    }

    #[test]
    fn boolean_search_respects_precedence_and_parentheses() {
        let q = parse(r#"a OR b c NOT d (e OR "f g") x!=1 n>=5"#).unwrap();
        assert_eq!(
            q.search,
            Some(SearchExpr::Or(vec![
                SearchExpr::Word("a".into()),
                SearchExpr::And(vec![
                    SearchExpr::Word("b".into()),
                    SearchExpr::Word("c".into()),
                    SearchExpr::Not(Box::new(SearchExpr::Word("d".into()))),
                    SearchExpr::Or(vec![
                        SearchExpr::Word("e".into()),
                        SearchExpr::Phrase("f g".into())
                    ]),
                    field("x", SearchOp::Ne, "1"),
                    field("n", SearchOp::Ge, "5"),
                ]),
            ]))
        );
    }

    #[test]
    fn empty_search_and_lowercase_keywords() {
        assert_eq!(parse("").unwrap().search, None);
        assert_eq!(
            parse("  | head 3").unwrap().commands,
            vec![Command::Head(3)]
        );
        // Lowercase and/or are plain words, as in SPL.
        let q = parse("a or b").unwrap();
        assert!(matches!(q.search, Some(SearchExpr::And(ref v)) if v.len() == 3));
    }

    #[test]
    fn time_specs() {
        assert_eq!(parse_time_spec("now"), Some(TimeSpec::Now));
        assert_eq!(
            parse_time_spec("-7d@d"),
            Some(TimeSpec::Relative {
                seconds: -7 * 86_400,
                snap: Some(TimeUnit::Day)
            })
        );
        assert_eq!(
            parse_time_spec("@h"),
            Some(TimeSpec::Relative {
                seconds: 0,
                snap: Some(TimeUnit::Hour)
            })
        );
        assert!(matches!(
            parse_time_spec("2026-12-01T00:00:00Z"),
            Some(TimeSpec::Absolute(_))
        ));
        assert!(matches!(parse_time_spec("0"), Some(TimeSpec::Absolute(_))));
        assert_eq!(parse_time_spec("-3x"), None);
        assert_eq!(parse_span("15m"), Some(900));
        assert_eq!(parse_span("0h"), None);
    }

    #[test]
    fn commands_parse_with_their_options() {
        let q = parse(
            "* | timechart span=1h limit=5 count by host | eval x = if(a > 1, \"hi\" . b, null), y = -len(c) * 2 \
             | rename a as b, c as \"d e\" | fields - x, y | table a b | dedup a | top 3 user | rare src_ip \
             | lookup ioc src_ip | tail | sort 5 -a, +b c",
        )
        .unwrap();
        assert_eq!(q.search, Some(SearchExpr::Word("*".into())));
        let c = &q.commands;
        assert_eq!(
            c[0],
            Command::Timechart {
                span: Some(3600),
                aggs: vec![Agg {
                    func: AggFunc::Count,
                    field: None,
                    name: "count".into()
                }],
                by: Some("host".into()),
                limit: 5
            }
        );
        assert!(matches!(&c[1], Command::Eval(a) if a.len() == 2));
        assert_eq!(
            c[2],
            Command::Rename(vec![("a".into(), "b".into()), ("c".into(), "d e".into())])
        );
        assert_eq!(
            c[3],
            Command::Fields {
                remove: true,
                fields: vec!["x".into(), "y".into()]
            }
        );
        assert_eq!(c[4], Command::Table(vec!["a".into(), "b".into()]));
        assert_eq!(c[5], Command::Dedup(vec!["a".into()]));
        assert_eq!(
            c[6],
            Command::Top {
                n: 3,
                fields: vec!["user".into()],
                rare: false
            }
        );
        assert_eq!(
            c[7],
            Command::Top {
                n: 10,
                fields: vec!["src_ip".into()],
                rare: true
            }
        );
        assert_eq!(
            c[8],
            Command::LookupIoc {
                field: "src_ip".into()
            }
        );
        assert_eq!(c[9], Command::Tail(10));
        assert_eq!(
            c[10],
            Command::Sort {
                keys: vec![
                    SortKey {
                        field: "a".into(),
                        desc: true
                    },
                    SortKey {
                        field: "b".into(),
                        desc: false
                    },
                    SortKey {
                        field: "c".into(),
                        desc: false
                    },
                ],
                limit: Some(5)
            }
        );
    }

    #[test]
    fn expression_precedence() {
        let q = parse("| where a + b * 2 > 10 AND NOT c = \"x\" OR d").unwrap();
        let Command::Where(e) = &q.commands[0] else {
            panic!()
        };
        // ((a + (b*2)) > 10 AND NOT (c = "x")) OR d
        let Expr::Bin(BinOp::Or, left, _) = e else {
            panic!("{e:?}")
        };
        let Expr::Bin(BinOp::And, gt, not) = left.as_ref() else {
            panic!()
        };
        assert!(
            matches!(gt.as_ref(), Expr::Bin(BinOp::Gt, sum, _) if matches!(sum.as_ref(), Expr::Bin(BinOp::Add, _, _)))
        );
        assert!(matches!(not.as_ref(), Expr::Not(_)));
    }

    #[test]
    fn syntax_errors_carry_byte_offsets() {
        assert_eq!(err_at("user="), 5);
        assert_eq!(err_at("a (b"), 4);
        assert_eq!(err_at("a b)"), 3);
        assert_eq!(err_at("a \"open"), 2);
        assert_eq!(err_at("=x"), 0);
        assert_eq!(err_at("a OR"), 4);
        assert_eq!(err_at("NOT"), 3);
        assert_eq!(err_at("a OR earliest=-1h"), 5);
        assert_eq!(err_at("NOT earliest=-1h"), 4);
        assert_eq!(err_at("earliest=-1q"), 9);
        assert_eq!(err_at("earliest=-1h earliest=-2h"), 13);
        assert_eq!(err_at("x | "), 4);
        assert_eq!(err_at("x | stats"), 9);
        assert_eq!(err_at("x | stats sum"), 13);
        assert_eq!(err_at("x | head ten"), 9);
        assert_eq!(err_at("x | where (a"), 12);
        assert_eq!(err_at("x | eval y = len(a, b)"), 13);
        assert_eq!(err_at("x | eval y = match(a, \"(\")"), 13);
        assert_eq!(err_at("x | timechart span=fast count"), 19);
        assert_eq!(err_at("x | rename a b"), 13);
        assert_eq!(err_at("x | head 3 4"), 11);
        // Multi-byte text before the error still counts bytes.
        assert_eq!(err_at("é | where"), 10);
        assert_eq!(err_at("OR b"), 0);
    }

    #[test]
    fn unknown_commands_and_functions() {
        assert!(
            matches!(parse("x | frobnicate"), Err(QueryError::Unknown(n)) if n == "frobnicate")
        );
        assert!(matches!(
            parse("x | eval y = nope(1)"),
            Err(QueryError::Unknown(_))
        ));
        assert!(matches!(
            parse("x | stats median(a)"),
            Err(QueryError::Unknown(_))
        ));
        assert!(matches!(
            parse("x | lookup assets host"),
            Err(QueryError::Unknown(_))
        ));
    }
}
