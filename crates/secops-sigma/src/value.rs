//! One Sigma field test (`Field|modifiers: values`) lowered onto the detection engine's
//! selection form. Sigma strings carry `*` and `?` wildcards with `\` escapes; the engine's
//! plain modifiers treat text literally, so a test whose values need wildcards becomes a
//! case-insensitive regex over all of its values, which keeps their OR (or `|all`) meaning.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_yaml_ng::Value;

/// Most values one test may expand to (windash and base64offset multiply them).
const MAX_VARIANTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Lit(String),
    /// `*`: any run of characters.
    Star,
    /// `?`: one character.
    One,
}

/// A Sigma string: literal runs and wildcards.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigmaStr(pub Vec<Part>);

impl SigmaStr {
    /// Parses Sigma's escaping: `\*`, `\?` and `\\` are literal; any other backslash stays.
    pub fn parse(s: &str) -> SigmaStr {
        let mut out = SigmaStr::default();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.peek() {
                    Some(&n @ ('*' | '?' | '\\')) => {
                        chars.next();
                        out.push_char(n);
                    }
                    _ => out.push_char('\\'),
                },
                '*' => out.0.push(Part::Star),
                '?' => out.0.push(Part::One),
                c => out.push_char(c),
            }
        }
        out
    }

    pub fn lit(s: &str) -> SigmaStr {
        let mut out = SigmaStr::default();
        out.push_str(s);
        out
    }

    fn push_char(&mut self, c: char) {
        match self.0.last_mut() {
            Some(Part::Lit(s)) => s.push(c),
            _ => self.0.push(Part::Lit(c.to_string())),
        }
    }

    fn push_str(&mut self, t: &str) {
        if t.is_empty() {
            return;
        }
        match self.0.last_mut() {
            Some(Part::Lit(s)) => s.push_str(t),
            _ => self.0.push(Part::Lit(t.to_owned())),
        }
    }

    pub fn has_wildcards(&self) -> bool {
        self.0.iter().any(|p| !matches!(p, Part::Lit(_)))
    }

    /// The text when there are no wildcards.
    pub fn plain(&self) -> Option<String> {
        if self.has_wildcards() {
            return None;
        }
        Some(
            self.0
                .iter()
                .map(|p| match p {
                    Part::Lit(s) => s.as_str(),
                    _ => "",
                })
                .collect(),
        )
    }

    /// The regex body: literals escaped, `*` as `.*`, `?` as `.`.
    pub fn regex_body(&self) -> String {
        let mut re = String::new();
        for p in &self.0 {
            match p {
                Part::Lit(s) => re.push_str(&regex::escape(s)),
                Part::Star => re.push_str(".*"),
                Part::One => re.push('.'),
            }
        }
        re
    }

    /// Windows dash expansion: each `-` or `/` that starts a word (no word character before
    /// it, a word character after it) becomes each of `-`, `/`, en dash, em dash and
    /// horizontal bar, in every combination.
    pub fn windash(&self) -> Result<Vec<SigmaStr>, String> {
        const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];
        // Flatten into items so a dash's neighbours can be seen across parts.
        #[derive(Clone)]
        enum Item {
            C(char),
            W(Part),
        }
        let items: Vec<Item> = self
            .0
            .iter()
            .flat_map(|p| match p {
                Part::Lit(s) => s.chars().map(Item::C).collect::<Vec<_>>(),
                other => vec![Item::W(other.clone())],
            })
            .collect();
        let word =
            |i: Option<&Item>| matches!(i, Some(Item::C(c)) if c.is_alphanumeric() || *c == '_');
        let spots: Vec<usize> = (0..items.len())
            .filter(|&i| {
                matches!(items[i], Item::C('-' | '/'))
                    && !word(i.checked_sub(1).and_then(|p| items.get(p)))
                    && word(items.get(i + 1))
            })
            .collect();
        let total = DASHES
            .len()
            .checked_pow(spots.len() as u32)
            .unwrap_or(usize::MAX);
        if total > MAX_VARIANTS {
            return Err(format!(
                "windash would expand to more than {MAX_VARIANTS} values"
            ));
        }
        let mut out = Vec::with_capacity(total);
        for n in 0..total {
            let mut k = n;
            let mut s = SigmaStr::default();
            for (i, it) in items.iter().enumerate() {
                match it {
                    Item::C(c) if spots.contains(&i) => {
                        s.push_char(DASHES[k % DASHES.len()]);
                        k /= DASHES.len();
                        let _ = c;
                    }
                    Item::C(c) => s.push_char(*c),
                    Item::W(p) => s.0.push(p.clone()),
                }
            }
            out.push(s);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    Exact,
    Contains,
    Starts,
    Ends,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    /// UTF-16 little endian with a byte order mark.
    Utf16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transform {
    Windash,
    Base64,
    Base64Offset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain(Match),
    Re,
    Cidr,
    Cmp(&'static str),
    Exists,
}

fn encode(s: &str, enc: Encoding) -> Vec<u8> {
    match enc {
        Encoding::Utf8 => s.as_bytes().to_vec(),
        Encoding::Utf16Le => s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        Encoding::Utf16Be => s.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        Encoding::Utf16 => [0xff, 0xfe]
            .into_iter()
            .chain(s.encode_utf16().flat_map(u16::to_le_bytes))
            .collect(),
    }
}

/// The three base64 forms a string takes at byte offsets 0, 1 and 2 of a longer encoded
/// text, with the characters that depend on the neighbours cut off (as pySigma does).
pub fn base64_offsets(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, start) in [0usize, 2, 3].into_iter().enumerate() {
        let mut b = vec![b' '; i];
        b.extend_from_slice(bytes);
        let enc = STANDARD.encode(&b);
        let cut_end = match (bytes.len() + i) % 3 {
            0 => 0,
            1 => 3,
            _ => 2,
        };
        let end = enc.len().saturating_sub(cut_end);
        out.push(enc.get(start..end).unwrap_or_default().to_owned());
    }
    out
}

/// A lowered test: the engine key (`process.command_line|contains|all`) and its value list.
#[derive(Debug, Clone, PartialEq)]
pub struct Lowered {
    pub key: String,
    pub value: Value,
}

fn scalar(v: &Value) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        _ => Err("a value must be text, a number, a boolean or null".to_owned()),
    }
}

/// Lowers `field` (already mapped to the event field) with Sigma `mods` and `value`.
/// `map_value` rewrites a plain value into the platform's vocabulary where the mapping says so.
pub fn lower(
    field: &str,
    mods: &[&str],
    value: &Value,
    map_value: &dyn Fn(&str) -> Option<String>,
) -> Result<Lowered, String> {
    let mut mode = Mode::Plain(Match::Exact);
    let mut mode_set = false;
    let mut transforms = Vec::new();
    let mut encoding = Encoding::Utf8;
    let mut all = false;
    let mut cased = false;
    let mut re_flags = String::new();
    for m in mods {
        let m = m.trim().to_ascii_lowercase();
        let next = match m.as_str() {
            "contains" => Some(Mode::Plain(Match::Contains)),
            "startswith" => Some(Mode::Plain(Match::Starts)),
            "endswith" => Some(Mode::Plain(Match::Ends)),
            "re" => Some(Mode::Re),
            "cidr" => Some(Mode::Cidr),
            "exists" => Some(Mode::Exists),
            "lt" => Some(Mode::Cmp("lt")),
            "lte" => Some(Mode::Cmp("lte")),
            "gt" => Some(Mode::Cmp("gt")),
            "gte" => Some(Mode::Cmp("gte")),
            _ => None,
        };
        if let Some(next) = next {
            if mode_set {
                return Err(format!("`{m}` cannot follow another match modifier"));
            }
            mode = next;
            mode_set = true;
            continue;
        }
        match m.as_str() {
            "i" | "ignorecase" | "m" | "multiline" | "s" | "dotall" => {
                if mode != Mode::Re {
                    return Err(format!("`{m}` only follows `re`"));
                }
                re_flags.push(m.chars().next().unwrap_or('i'));
            }
            "all" => all = true,
            "cased" => cased = true,
            "windash" => transforms.push(Transform::Windash),
            "base64" => transforms.push(Transform::Base64),
            "base64offset" => transforms.push(Transform::Base64Offset),
            "wide" | "utf16le" => encoding = Encoding::Utf16Le,
            "utf16be" => encoding = Encoding::Utf16Be,
            "utf16" => encoding = Encoding::Utf16,
            "fieldref" => {
                return Err("the `fieldref` modifier (compare two fields) is not supported".into());
            }
            "expand" => {
                return Err(
                    "the `expand` modifier needs placeholder value lists, which are not supported"
                        .into(),
                );
            }
            other => return Err(format!("the `{other}` modifier is not supported")),
        }
    }
    if encoding != Encoding::Utf8
        && !transforms
            .iter()
            .any(|t| matches!(t, Transform::Base64 | Transform::Base64Offset))
    {
        return Err(
            "`wide` and the utf16 modifiers only work before base64 or base64offset".into(),
        );
    }
    let items: Vec<&Value> = match value {
        Value::Sequence(s) => s.iter().collect(),
        v => vec![v],
    };
    if items.is_empty() {
        return Err("an empty value list".into());
    }
    let texts: Vec<Option<String>> = items.iter().map(|v| scalar(v)).collect::<Result<_, _>>()?;
    let mut key = field.to_owned();
    match mode {
        Mode::Exists => {
            let [Some(t)] = texts.as_slice() else {
                return Err("`exists` takes one true or false".into());
            };
            return match t.to_ascii_lowercase().as_str() {
                "true" => Ok(Lowered {
                    key: format!("{field}|re"),
                    value: Value::String(String::new()),
                }),
                "false" => Ok(Lowered {
                    key: field.to_owned(),
                    value: Value::Null,
                }),
                _ => Err("`exists` takes true or false".into()),
            };
        }
        Mode::Re | Mode::Cidr | Mode::Cmp(_) => {
            if !transforms.is_empty() || cased {
                return Err(
                    "encoding modifiers do not combine with re, cidr or comparisons".into(),
                );
            }
            let mut out = Vec::new();
            for t in &texts {
                let Some(t) = t else {
                    return Err("null does not combine with re, cidr or comparisons".into());
                };
                let t = if mode == Mode::Re && !re_flags.is_empty() {
                    format!("(?{re_flags}){t}")
                } else {
                    t.clone()
                };
                if mode == Mode::Re {
                    regex::RegexBuilder::new(&t)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|e| {
                            format!("the regex `{t}` uses syntax the engine does not support: {e}")
                        })?;
                }
                out.push(Value::String(t));
            }
            key.push_str(match mode {
                Mode::Re => "|re",
                Mode::Cidr => "|cidr",
                Mode::Cmp(op) => match op {
                    "lt" => "|lt",
                    "lte" => "|lte",
                    "gt" => "|gt",
                    _ => "|gte",
                },
                _ => "",
            });
            if all {
                key.push_str("|all");
            }
            return Ok(Lowered {
                key,
                value: seq_or_one(out),
            });
        }
        Mode::Plain(_) => {}
    }
    let Mode::Plain(m) = mode else {
        unreachable!("other modes returned above")
    };
    // Plain matching: expand each value through the transforms.
    let mut nulls = 0usize;
    let mut strs: Vec<SigmaStr> = Vec::new();
    for t in &texts {
        let Some(t) = t else {
            if !transforms.is_empty() || m != Match::Exact {
                return Err("null only works as a plain value".into());
            }
            nulls += 1;
            continue;
        };
        let t = match (m, transforms.is_empty()) {
            (Match::Exact, true) => map_value(t).unwrap_or_else(|| t.clone()),
            _ => t.clone(),
        };
        let mut vals = vec![SigmaStr::parse(&t)];
        for tr in &transforms {
            let mut next = Vec::new();
            for v in &vals {
                match tr {
                    Transform::Windash => next.extend(v.windash()?),
                    Transform::Base64 | Transform::Base64Offset => {
                        let plain = v
                            .plain()
                            .ok_or("base64 and base64offset need a value without wildcards")?;
                        let bytes = encode(&plain, encoding);
                        if *tr == Transform::Base64 {
                            next.push(SigmaStr::lit(&STANDARD.encode(&bytes)));
                        } else {
                            next.extend(base64_offsets(&bytes).iter().map(|s| SigmaStr::lit(s)));
                        }
                    }
                }
            }
            if next.len() > MAX_VARIANTS {
                return Err(format!(
                    "a value expands to more than {MAX_VARIANTS} variants"
                ));
            }
            vals = next;
        }
        strs.extend(vals);
    }
    // Literal text stays on the engine's plain modifiers; wildcards, `cased` or a literal
    // `*` or `?` in an exact value (which the engine would read as a wildcard) need a regex.
    let simple = !cased
        && strs.iter().all(|s| match s.plain() {
            Some(p) => m != Match::Exact || !p.contains(['*', '?']),
            None => false,
        });
    let mut out: Vec<Value> = Vec::new();
    if simple {
        key.push_str(match m {
            Match::Exact => "",
            Match::Contains => "|contains",
            Match::Starts => "|startswith",
            Match::Ends => "|endswith",
        });
        out.extend(strs.iter().filter_map(SigmaStr::plain).map(Value::String));
    } else {
        key.push_str("|re");
        for s in &strs {
            let (pre, post) = match m {
                Match::Exact => ("^", "$"),
                Match::Contains => ("", ""),
                Match::Starts => ("^", ""),
                Match::Ends => ("", "$"),
            };
            let flags = if cased { "(?s)" } else { "(?is)" };
            out.push(Value::String(format!(
                "{flags}{pre}{}{post}",
                s.regex_body()
            )));
        }
    }
    out.extend(std::iter::repeat_n(Value::Null, nulls));
    if all {
        key.push_str("|all");
    }
    Ok(Lowered {
        key,
        value: seq_or_one(out),
    })
}

fn seq_or_one(mut v: Vec<Value>) -> Value {
    if v.len() == 1 {
        v.remove(0)
    } else {
        Value::Sequence(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn y(s: &str) -> Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    fn low(field: &str, mods: &[&str], v: &str) -> Result<Lowered, String> {
        lower(field, mods, &y(v), &|_| None)
    }

    #[test]
    fn escapes_follow_pysigma() {
        assert_eq!(
            SigmaStr::parse(r"a\*b*c?\\d\e"),
            SigmaStr(vec![
                Part::Lit("a*b".into()),
                Part::Star,
                Part::Lit("c".into()),
                Part::One,
                Part::Lit(r"\d\e".into())
            ])
        );
    }

    #[test]
    fn literal_values_keep_the_plain_modifiers() {
        assert_eq!(
            low("process.executable", &["endswith"], "['/bash', '/sh']").unwrap(),
            Lowered {
                key: "process.executable|endswith".into(),
                value: y("['/bash', '/sh']")
            }
        );
        let l = low("x", &["contains", "all"], "[a, b]").unwrap();
        assert_eq!(l.key, "x|contains|all");
        // A literal star stays literal under contains.
        assert_eq!(
            low("x", &["contains"], r"'a\*b'").unwrap().value,
            y("'a*b'")
        );
        assert_eq!(low("x", &[], "4688").unwrap().value, y("'4688'"));
    }

    #[test]
    fn wildcards_turn_the_whole_list_into_regexes() {
        let l = low("x", &["contains"], "['plain', 'a*b']").unwrap();
        assert_eq!(l.key, "x|re");
        assert_eq!(l.value, y("['(?is)plain', '(?is)a.*b']"));
        let l = low("x", &[], "'*.exe'").unwrap();
        assert_eq!(l.value, y("'(?is)^.*\\.exe$'"));
        let l = low("x", &[], r"'a\?'").unwrap();
        assert_eq!(l.key, "x|re", "a literal ? in an exact value needs a regex");
        let l = low("x", &["startswith", "cased"], "'Ab'").unwrap();
        assert_eq!(l.value, y("'(?s)^Ab'"));
        let l = low("x", &["contains", "all"], "['a?', b]").unwrap();
        assert_eq!(l.key, "x|re|all");
    }

    #[test]
    fn regex_cidr_comparison_and_exists() {
        let l = low("x", &["re", "i"], "'^abc'").unwrap();
        assert_eq!((l.key.as_str(), l.value), ("x|re", y("'(?i)^abc'")));
        assert!(
            low("x", &["re"], "'(?<=a)b'").is_err(),
            "lookbehind is refused"
        );
        assert_eq!(low("ip", &["cidr"], "10.0.0.0/8").unwrap().key, "ip|cidr");
        assert_eq!(low("n", &["gte"], "5").unwrap().key, "n|gte");
        assert_eq!(low("f", &["exists"], "true").unwrap().key, "f|re");
        assert_eq!(low("f", &["exists"], "false").unwrap().value, Value::Null);
        assert!(low("f", &["exists"], "maybe").is_err());
        assert!(low("f", &["i"], "a").is_err());
    }

    #[test]
    fn unsupported_modifiers_are_named() {
        assert!(
            low("x", &["fieldref"], "y")
                .unwrap_err()
                .contains("fieldref")
        );
        assert!(
            low("x", &["expand"], "'%a%'")
                .unwrap_err()
                .contains("expand")
        );
        assert!(low("x", &["minute"], "1").unwrap_err().contains("minute"));
        assert!(low("x", &["contains", "endswith"], "a").is_err());
        assert!(low("x", &["wide"], "a").is_err());
        assert!(low("x", &[], "[]").is_err());
        assert!(low("x", &[], "{a: b}").is_err());
    }

    #[test]
    fn windash_expands_word_leading_dashes_only() {
        let l = low("c", &["contains", "windash"], "' -enc '").unwrap();
        let Value::Sequence(v) = l.value else {
            panic!("expected a list")
        };
        assert_eq!(v.len(), 5);
        assert!(v.contains(&y("' /enc '")));
        assert!(v.contains(&y("' \u{2014}enc '")));
        // A dash inside a word is left alone.
        assert_eq!(low("c", &["windash"], "a-b").unwrap().value, y("a-b"));
        // Two dashes: every combination.
        let l = low("c", &["contains", "windash"], "'-a -b'").unwrap();
        assert_eq!(l.value.as_sequence().unwrap().len(), 25);
    }

    #[test]
    fn base64_and_offsets_match_pysigma() {
        // pySigma: base64offset of "/bin/sh" (and the plain base64 form).
        assert_eq!(
            base64_offsets(b"/bin/sh"),
            ["L2Jpbi9za", "9iaW4vc2", "vYmluL3No"]
        );
        let l = low("c", &["base64"], "/bin/sh").unwrap();
        assert_eq!(l.value, y("L2Jpbi9zaA=="));
        let l = low("c", &["wide", "base64offset", "contains"], "'ab'").unwrap();
        assert_eq!(l.key, "c|contains");
        assert_eq!(l.value.as_sequence().unwrap().len(), 3);
        assert!(low("c", &["base64"], "'a*'").is_err());
    }

    #[test]
    fn values_map_into_the_platform_vocabulary() {
        let l = lower("network.direction", &[], &y("'true'"), &|v| {
            (v == "true").then(|| "outbound".to_owned())
        })
        .unwrap();
        assert_eq!(l.value, y("outbound"));
    }

    proptest! {
        /// Whatever the text, a lowered regex compiles and a plain value matches itself.
        #[test]
        fn lowered_regexes_compile_and_match_their_literal(s in "\\PC{1,30}") {
            let l = lower("f", &["contains"], &Value::String(s.clone()), &|_| None).unwrap();
            let parsed = SigmaStr::parse(&s);
            if let Some(p) = parsed.plain() {
                let vals: Vec<String> = match &l.value {
                    Value::String(v) => vec![v.clone()],
                    Value::Sequence(v) => v.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                    _ => vec![],
                };
                if l.key.ends_with("|re") {
                    for v in vals {
                        let r = regex::Regex::new(&v).unwrap();
                        let hay = format!("x{}y", p);
                        prop_assert!(r.is_match(&hay));
                    }
                } else {
                    prop_assert_eq!(vals, vec![p]);
                }
            } else {
                prop_assert!(l.key.ends_with("|re"));
            }
        }
    }
}
