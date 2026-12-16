//! The tantivy side: the schema every day partition uses, turning events into
//! documents, lowering a [`Filter`] to an index query, and a collector that
//! returns matches with their times so results can be ordered newest first.

use crate::filter::{Filter, pattern_tokens};
use secops_core::Event;
use tantivy::collector::{Collector, SegmentCollector};
use tantivy::columnar::Column;
use tantivy::query::{
    AllQuery, BooleanQuery, EmptyQuery, Occur, PhraseQuery, Query, RegexQuery, TermQuery,
};
use tantivy::schema::{
    FAST, Field, INDEXED, IndexRecordOption, STORED, STRING, Schema, TextFieldIndexing, TextOptions,
};
use tantivy::tokenizer::{LowerCaser, SimpleTokenizer, TextAnalyzer};
use tantivy::{
    DocAddress, DocId, Index, Score, SegmentOrdinal, SegmentReader, TantivyDocument, Term,
};

/// Separates a field name from its value in the `kv` terms. A control
/// character, so no field name or value written in a query can contain it.
const SEP: char = '\u{1f}';
const TEXT_TOKENIZER: &str = "soc_text";

/// Names `Event::get` answers from the event itself rather than `fields`. An
/// extracted field with one of these names is shadowed, so it is not indexed.
const FIXED: &[&str] = &[
    "id", "time", "_time", "source", "kind", "host", "severity", "message", "_raw", "user",
    "src_ip", "dst_ip", "process", "action", "tags",
];

/// Fields that are not exact terms in the index; conditions on them are
/// checked in memory.
fn is_indexed(field: &str) -> bool {
    !matches!(field, "time" | "_time" | "message" | "_raw")
}

pub(crate) struct Fields {
    pub schema: Schema,
    pub time: Field,
    message: Field,
    /// `name SEP lowercase value` for every exact field.
    kv: Field,
    /// The name of every exact field the event has.
    has: Field,
    json: Field,
}

/// Time as stored in the index: microseconds since the Unix epoch.
pub(crate) fn micros(t: time::OffsetDateTime) -> i64 {
    (t.unix_timestamp_nanos() / 1000) as i64
}

impl Fields {
    pub fn new() -> Fields {
        let mut b = Schema::builder();
        let time = b.add_i64_field("time", INDEXED | FAST);
        let text = TextOptions::default().set_indexing_options(
            TextFieldIndexing::default()
                .set_tokenizer(TEXT_TOKENIZER)
                .set_index_option(IndexRecordOption::WithFreqsAndPositions),
        );
        let message = b.add_text_field("message", text);
        let kv = b.add_text_field("kv", STRING);
        let has = b.add_text_field("has", STRING);
        let json = b.add_text_field("json", STORED);
        Fields {
            schema: b.build(),
            time,
            message,
            kv,
            has,
            json,
        }
    }

    /// Tokenizers are not saved with an index, so each open registers them.
    pub fn register_tokenizers(index: &Index) {
        let analyzer = TextAnalyzer::builder(SimpleTokenizer::default())
            .filter(LowerCaser)
            .build();
        index.tokenizers().register(TEXT_TOKENIZER, analyzer);
    }

    pub fn json(&self) -> Field {
        self.json
    }

    pub fn to_doc(&self, e: &Event) -> Result<TantivyDocument, serde_json::Error> {
        let mut d = TantivyDocument::new();
        d.add_i64(self.time, micros(e.time));
        d.add_text(self.message, &e.message);
        let mut put = |name: &str, value: &str| {
            d.add_text(self.kv, kv_term(name, &value.to_lowercase()));
            d.add_text(self.has, name);
        };
        put("id", &e.id.to_string());
        put("source", &e.source);
        put("kind", &e.kind);
        put("host", &e.host);
        put("severity", e.severity.as_str());
        let optional = [
            ("user", &e.user),
            ("src_ip", &e.src_ip),
            ("dst_ip", &e.dst_ip),
            ("process", &e.process),
            ("action", &e.action),
        ];
        for (name, value) in optional {
            if let Some(v) = value {
                put(name, v);
            }
        }
        for tag in &e.tags {
            put("tags", tag);
        }
        for (k, v) in &e.fields {
            if !FIXED.contains(&k.as_str()) {
                put(k, v);
            }
        }
        d.add_text(self.json, serde_json::to_string(e)?);
        Ok(d)
    }

    pub fn id_query(&self, id: uuid::Uuid) -> TermQuery {
        self.term_query(self.kv, &kv_term("id", &id.to_string()))
    }

    fn term_query(&self, field: Field, text: &str) -> TermQuery {
        TermQuery::new(Term::from_field_text(field, text), IndexRecordOption::Basic)
    }

    /// Lowers a filter to an index query. The query is always a superset of
    /// the filter's matches; `exact` says it is the same set, so results need
    /// no in-memory check and counts can come straight from the index.
    pub fn lower(&self, f: &Filter) -> Lowered {
        self.lower_normalized(&f.normalized())
    }

    fn lower_normalized(&self, f: &Filter) -> Lowered {
        match f {
            Filter::All => Lowered::all(true),
            Filter::Text(pattern) => self.lower_text(pattern),
            Filter::Eq { field, value } => self.lower_eq(field, value),
            Filter::Ne { field, value } => {
                let eq = self.lower_eq(field, value);
                match (eq.exact, eq.query) {
                    (true, Some(q)) => Lowered::exact(BooleanQuery::new(vec![
                        (Occur::Must, Box::new(self.term_query(self.has, field))),
                        (Occur::MustNot, q),
                    ])),
                    _ => self.presence(field),
                }
            }
            Filter::Cmp { field, .. } => self.presence(field),
            Filter::And(all) => {
                let mut exact = true;
                let mut clauses = Vec::new();
                for child in all {
                    // Negated children become exclusions of this query rather
                    // than nested queries of their own.
                    let (occur, l) = match child {
                        Filter::Not(inner) => (Occur::MustNot, self.lower_excluded(inner)),
                        other => (Occur::Must, self.lower_normalized(other)),
                    };
                    match (occur, l.exact, l.query) {
                        (Occur::MustNot, true, None) => return Lowered::exact(EmptyQuery),
                        (Occur::MustNot, false, _) => exact = false,
                        (occur, child_exact, Some(q)) => {
                            exact &= child_exact;
                            clauses.push((occur, q));
                        }
                        (_, child_exact, None) => exact &= child_exact,
                    }
                }
                if clauses.iter().all(|(o, _)| *o == Occur::MustNot) && !clauses.is_empty() {
                    clauses.push((Occur::Must, Box::new(AllQuery)));
                }
                Lowered::from_clauses(clauses, exact)
            }
            Filter::Or(any) => {
                if any.is_empty() {
                    return Lowered::exact(EmptyQuery);
                }
                let mut exact = true;
                let mut clauses = Vec::new();
                for child in any {
                    let l = self.lower_normalized(child);
                    exact &= l.exact;
                    match l.query {
                        Some(q) => clauses.push((Occur::Should, q)),
                        // One branch admits everything, so the whole OR does.
                        None => return Lowered::all(l.exact),
                    }
                }
                Lowered::from_clauses(clauses, exact)
            }
            Filter::Not(inner) => {
                let l = self.lower_excluded(inner);
                if !l.exact {
                    // The complement of a superset is a subset: no safe narrowing.
                    return Lowered::all(false);
                }
                match l.query {
                    None => Lowered::exact(EmptyQuery),
                    Some(q) => Lowered::exact(BooleanQuery::new(vec![
                        (Occur::Must, Box::new(AllQuery)),
                        (Occur::MustNot, q),
                    ])),
                }
            }
        }
    }

    /// Lowers a condition that will be excluded. tantivy 0.27 seeks a phrase
    /// scorer backwards when it sits under an exclusion (a debug assertion
    /// fires; release builds may miscount), so a negated phrase is checked in
    /// memory instead.
    fn lower_excluded(&self, inner: &Filter) -> Lowered {
        match inner {
            Filter::Text(p) if pattern_tokens(p).len() > 1 => Lowered::all(false),
            other => self.lower_normalized(other),
        }
    }

    fn presence(&self, field: &str) -> Lowered {
        if is_indexed(field) {
            Lowered {
                query: Some(Box::new(self.term_query(self.has, field))),
                exact: false,
            }
        } else {
            Lowered::all(false)
        }
    }

    fn lower_eq(&self, field: &str, value: &str) -> Lowered {
        if !is_indexed(field) {
            return Lowered::all(false);
        }
        let value = value.to_lowercase();
        if value == "*" {
            return Lowered::exact(self.term_query(self.has, field));
        }
        if !value.contains('*') {
            return Lowered::exact(self.term_query(self.kv, &kv_term(field, &value)));
        }
        let pattern = format!("{}{SEP}{}", regex::escape(field), glob_to_regex(&value));
        match RegexQuery::from_pattern(&pattern, self.kv) {
            Ok(q) => Lowered::exact(q),
            Err(_) => self.presence(field),
        }
    }

    fn lower_text(&self, pattern: &str) -> Lowered {
        let pats = pattern_tokens(pattern);
        if pats.is_empty() {
            return Lowered::all(false);
        }
        if pats.len() == 1 {
            return self
                .word_query(&pats[0])
                .map_or(Lowered::all(false), |q| Lowered {
                    query: Some(q),
                    exact: true,
                });
        }
        if pats.iter().all(|p| !p.contains('*')) {
            let terms = pats
                .iter()
                .map(|p| Term::from_field_text(self.message, p))
                .collect();
            return Lowered::exact(PhraseQuery::new(terms));
        }
        // Wildcards inside a phrase: require each word, check order in memory.
        let clauses: Vec<_> = pats
            .iter()
            .filter(|p| p.as_str() != "*")
            .filter_map(|p| self.word_query(p))
            .map(|q| (Occur::Must, q))
            .collect();
        Lowered::from_clauses(clauses, false)
    }

    fn word_query(&self, word: &str) -> Option<Box<dyn Query>> {
        if !word.contains('*') {
            return Some(Box::new(self.term_query(self.message, word)));
        }
        RegexQuery::from_pattern(&glob_to_regex(word), self.message)
            .ok()
            .map(|q| Box::new(q) as Box<dyn Query>)
    }
}

fn kv_term(name: &str, value: &str) -> String {
    format!("{name}{SEP}{value}")
}

fn glob_to_regex(glob: &str) -> String {
    glob.split('*')
        .map(regex::escape)
        .collect::<Vec<_>>()
        .join(".*")
}

/// A lowered filter. `query: None` admits every document.
pub(crate) struct Lowered {
    pub query: Option<Box<dyn Query>>,
    pub exact: bool,
}

impl Lowered {
    fn all(exact: bool) -> Lowered {
        Lowered { query: None, exact }
    }

    fn exact(q: impl Query) -> Lowered {
        Lowered {
            query: Some(Box::new(q)),
            exact: true,
        }
    }

    fn from_clauses(mut clauses: Vec<(Occur, Box<dyn Query>)>, exact: bool) -> Lowered {
        let query: Option<Box<dyn Query>> = match clauses.len() {
            0 => None,
            1 if clauses[0].0 == Occur::Must => Some(clauses.remove(0).1),
            _ => Some(Box::new(BooleanQuery::new(clauses))),
        };
        Lowered { query, exact }
    }

    /// This filter restricted to a time window, as one query.
    pub fn within(&self, time_query: Box<dyn Query>) -> Box<dyn Query> {
        match &self.query {
            None => time_query,
            Some(q) => Box::new(BooleanQuery::new(vec![
                (Occur::Must, time_query),
                (Occur::Must, q.box_clone()),
            ])),
        }
    }
}

/// Collects every match with its time, for ordering without scoring.
pub(crate) struct TimeCollector;

pub(crate) struct TimeSegmentCollector {
    segment: SegmentOrdinal,
    times: Column<i64>,
    out: Vec<(i64, DocAddress)>,
}

impl Collector for TimeCollector {
    type Fruit = Vec<(i64, DocAddress)>;
    type Child = TimeSegmentCollector;

    fn for_segment(
        &self,
        segment: SegmentOrdinal,
        reader: &SegmentReader,
    ) -> tantivy::Result<TimeSegmentCollector> {
        Ok(TimeSegmentCollector {
            segment,
            times: reader.fast_fields().i64("time")?,
            out: Vec::new(),
        })
    }

    fn requires_scoring(&self) -> bool {
        false
    }

    fn merge_fruits(&self, fruits: Vec<Vec<(i64, DocAddress)>>) -> tantivy::Result<Self::Fruit> {
        Ok(fruits.concat())
    }
}

impl SegmentCollector for TimeSegmentCollector {
    type Fruit = Vec<(i64, DocAddress)>;

    fn collect(&mut self, doc: DocId, _score: Score) {
        let t = self.times.first(doc).unwrap_or(i64::MIN);
        self.out.push((t, DocAddress::new(self.segment, doc)));
    }

    fn harvest(self) -> Self::Fruit {
        self.out
    }
}
