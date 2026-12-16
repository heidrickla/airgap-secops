//! Lexers. A query is split at top-level pipes first; the search stage and the
//! commands then have their own token rules, because a search value such as
//! `10.0.*` or `-24h` is one word while in an expression `*` and `-` are
//! operators. Every token carries its byte offset in the whole query.

use secops_core::QueryError;

pub(crate) fn syntax(at: usize, message: impl Into<String>) -> QueryError {
    QueryError::Syntax {
        at,
        message: message.into(),
    }
}

/// One pipe-separated part of the query and where it starts.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stage<'a> {
    pub text: &'a str,
    pub start: usize,
}

impl Stage<'_> {
    pub fn end(&self) -> usize {
        self.start + self.text.len()
    }
}

/// Splits at `|` outside double quotes.
pub(crate) fn split_pipes(q: &str) -> Result<Vec<Stage<'_>>, QueryError> {
    let mut stages = Vec::new();
    let mut start = 0;
    let mut quote_at: Option<usize> = None;
    let mut escaped = false;
    for (i, c) in q.char_indices() {
        if quote_at.is_some() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quote_at = None,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quote_at = Some(i),
            '|' => {
                stages.push(Stage {
                    text: &q[start..i],
                    start,
                });
                start = i + 1;
            }
            _ => {}
        }
    }
    if let Some(at) = quote_at {
        return Err(syntax(at, "unterminated quote"));
    }
    stages.push(Stage {
        text: &q[start..],
        start,
    });
    Ok(stages)
}

/// Reads a double-quoted string starting at `start` (the quote). Returns the
/// unescaped text and the offset just past the closing quote.
fn read_string(text: &str, start: usize, base: usize) -> Result<(String, usize), QueryError> {
    let mut out = String::new();
    let mut chars = text[start + 1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, start + 1 + i + 1)),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, other)) => out.push(other),
                None => break,
            },
            other => out.push(other),
        }
    }
    Err(syntax(base + start, "unterminated quote"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpKind {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum STok {
    Word(String),
    Str(String),
    LParen,
    RParen,
    Op(CmpKind),
}

/// Tokens of the search stage. Words run until whitespace, a parenthesis, a
/// quote or a comparison operator.
pub(crate) fn lex_search(stage: Stage<'_>) -> Result<Vec<(STok, usize)>, QueryError> {
    let text = stage.text;
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let c = text[i..].chars().next().expect("in bounds");
        let at = stage.start + i;
        let next = bytes.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += c.len_utf8(),
            '(' => {
                out.push((STok::LParen, at));
                i += 1;
            }
            ')' => {
                out.push((STok::RParen, at));
                i += 1;
            }
            '"' => {
                let (s, end) = read_string(text, i, stage.start)?;
                out.push((STok::Str(s), at));
                i = end;
            }
            '=' => {
                out.push((STok::Op(CmpKind::Eq), at));
                i += if next == Some(b'=') { 2 } else { 1 };
            }
            '!' if next == Some(b'=') => {
                out.push((STok::Op(CmpKind::Ne), at));
                i += 2;
            }
            '<' | '>' => {
                let or_equal = next == Some(b'=');
                let kind = match (c, or_equal) {
                    ('<', false) => CmpKind::Lt,
                    ('<', true) => CmpKind::Le,
                    ('>', false) => CmpKind::Gt,
                    _ => CmpKind::Ge,
                };
                out.push((STok::Op(kind), at));
                i += if or_equal { 2 } else { 1 };
            }
            _ => {
                let start = i;
                while i < text.len() {
                    let c = text[i..].chars().next().expect("in bounds");
                    let stops = c.is_whitespace()
                        || matches!(c, '(' | ')' | '"' | '=' | '<' | '>')
                        || (c == '!' && bytes.get(i + 1) == Some(&b'='));
                    if stops {
                        break;
                    }
                    i += c.len_utf8();
                }
                out.push((STok::Word(text[start..i].to_owned()), at));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CTok {
    /// A bare name: letters, digits, `_`, and `.` between them. Also covers
    /// a number glued to letters, such as the span `1h`.
    Ident(String),
    /// A single-quoted field name.
    Field(String),
    Str(String),
    Num(f64),
    Sym(&'static str),
    End,
}

const SYMBOLS: &[&str] = &[
    "==", "!=", "<=", ">=", "=", "<", ">", "+", "-", "*", "/", "%", ".", "(", ")", ",", "!",
];

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Tokens of a command stage, ending with `End` at the stage's end offset.
pub(crate) fn lex_command(stage: Stage<'_>) -> Result<Vec<(CTok, usize)>, QueryError> {
    let text = stage.text;
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let c = text[i..].chars().next().expect("in bounds");
        let at = stage.start + i;
        if c.is_whitespace() {
            i += c.len_utf8();
            continue;
        }
        if c == '"' {
            let (s, end) = read_string(text, i, stage.start)?;
            out.push((CTok::Str(s), at));
            i = end;
            continue;
        }
        if c == '\'' {
            let Some(len) = text[i + 1..].find('\'') else {
                return Err(syntax(at, "unterminated field name quote"));
            };
            out.push((CTok::Field(text[i + 1..i + 1 + len].to_owned()), at));
            i += len + 2;
            continue;
        }
        let starts_number = c.is_ascii_digit()
            || (c == '.' && text[i + 1..].starts_with(|n: char| n.is_ascii_digit()));
        if is_ident_char(c) || starts_number {
            let start = i;
            let mut j = i;
            if starts_number {
                j = scan_number(text, j);
            }
            // An identifier, or a number running into letters (`1h`), which is a name.
            let glued = j < text.len() && text[j..].starts_with(is_ident_char);
            if !starts_number || glued {
                j = scan_ident(text, j);
                out.push((CTok::Ident(text[start..j].to_owned()), at));
            } else {
                let n = text[start..j]
                    .parse::<f64>()
                    .map_err(|_| syntax(at, "malformed number"))?;
                out.push((CTok::Num(n), at));
            }
            i = j;
            continue;
        }
        match SYMBOLS.iter().find(|s| text[i..].starts_with(**s)) {
            Some(sym) => {
                out.push((CTok::Sym(sym), at));
                i += sym.len();
            }
            None => return Err(syntax(at, format!("unexpected character '{c}'"))),
        }
    }
    out.push((CTok::End, stage.end()));
    Ok(out)
}

fn scan_number(text: &str, mut j: usize) -> usize {
    let b = text.as_bytes();
    while j < b.len() && b[j].is_ascii_digit() {
        j += 1;
    }
    if j + 1 < b.len() && b[j] == b'.' && b[j + 1].is_ascii_digit() {
        j += 1;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
    }
    if j + 1 < b.len() && (b[j] == b'e' || b[j] == b'E') {
        let mut k = j + 1;
        if k < b.len() && (b[k] == b'+' || b[k] == b'-') {
            k += 1;
        }
        if k < b.len() && b[k].is_ascii_digit() {
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
            }
            return k;
        }
    }
    j
}

/// Identifier characters, with `.` kept only between identifier characters
/// so `http.status` is one name but `host . "x"` is a concatenation.
fn scan_ident(text: &str, mut j: usize) -> usize {
    while j < text.len() {
        let c = text[j..].chars().next().expect("in bounds");
        if is_ident_char(c) {
            j += c.len_utf8();
        } else if c == '.' && text[j + 1..].starts_with(is_ident_char) {
            j += 1;
        } else {
            break;
        }
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(s: &str) -> Stage<'_> {
        Stage { text: s, start: 0 }
    }

    #[test]
    fn pipes_inside_quotes_do_not_split() {
        let st = split_pipes(r#"a "x|y" | stats count"#).unwrap();
        assert_eq!(st.len(), 2);
        assert_eq!(st[1].start, 9);
        assert!(matches!(
            split_pipes(r#"a "open"#),
            Err(QueryError::Syntax { at: 2, .. })
        ));
    }

    #[test]
    fn search_words_keep_wildcards_and_punctuation() {
        let toks: Vec<_> = lex_search(stage("src_ip=10.0.* NOT(x!=\"a b\") n>=5"))
            .unwrap()
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        assert_eq!(
            toks,
            vec![
                STok::Word("src_ip".into()),
                STok::Op(CmpKind::Eq),
                STok::Word("10.0.*".into()),
                STok::Word("NOT".into()),
                STok::LParen,
                STok::Word("x".into()),
                STok::Op(CmpKind::Ne),
                STok::Str("a b".into()),
                STok::RParen,
                STok::Word("n".into()),
                STok::Op(CmpKind::Ge),
                STok::Word("5".into()),
            ]
        );
    }

    #[test]
    fn command_tokens_split_numbers_names_and_operators() {
        let toks: Vec<_> = lex_command(stage("eval x = http.status * 2 . 'a b' span=1h 1.5e3"))
            .unwrap()
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        assert_eq!(
            toks,
            vec![
                CTok::Ident("eval".into()),
                CTok::Ident("x".into()),
                CTok::Sym("="),
                CTok::Ident("http.status".into()),
                CTok::Sym("*"),
                CTok::Num(2.0),
                CTok::Sym("."),
                CTok::Field("a b".into()),
                CTok::Ident("span".into()),
                CTok::Sym("="),
                CTok::Ident("1h".into()),
                CTok::Num(1500.0),
                CTok::End,
            ]
        );
    }

    #[test]
    fn command_lexer_reports_offsets() {
        let err = lex_command(Stage {
            text: " where a ~ b",
            start: 7,
        })
        .unwrap_err();
        assert!(matches!(err, QueryError::Syntax { at: 16, .. }), "{err:?}");
    }
}
