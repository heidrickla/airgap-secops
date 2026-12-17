//! The tantivy side: the schema every day partition uses, turning events into
//! documents, lowering a [`Filter`] to an index query, and reading live
//! matches in bounded pages or directly in segment order.

use crate::StoreError;
use crate::filter::{Filter, pattern_tokens};
use secops_core::Event;
use tantivy::query::{
    AllQuery, BooleanQuery, EmptyQuery, EnableScoring, Occur, PhraseQuery, Query, RegexQuery,
    TermQuery, Weight,
};
use tantivy::schema::{
    FAST, Field, INDEXED, IndexRecordOption, STORED, STRING, Schema, TextFieldIndexing, TextOptions,
};
use tantivy::tokenizer::{LowerCaser, SimpleTokenizer, TextAnalyzer};
use tantivy::{
    DocAddress, DocSet, Index, Searcher, SegmentOrdinal, TERMINATED, TantivyDocument, Term,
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
    pub(crate) kv: Field,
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

pub(crate) fn kv_term(name: &str, value: &str) -> String {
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

/// One searcher pins segment ordinals and deletions across every page.
pub(crate) struct Candidates<'a> {
    searcher: &'a Searcher,
    weight: Box<dyn Weight>,
}

type Hit = (i64, DocAddress);

// A full aggregate scan normally fits in one page. All segments share a
// selection buffer that is trimmed at twice the page size (at least 128 hits).
const MAX_PAGE: u64 = if cfg!(test) { 3 } else { 2_000_000 };
const MIN_BUFFER: usize = 128;

impl<'a> Candidates<'a> {
    pub fn new(searcher: &'a Searcher, query: &dyn Query) -> tantivy::Result<Self> {
        Ok(Self {
            searcher,
            weight: query.weight(EnableScoring::disabled_from_searcher(searcher))?,
        })
    }

    /// Counts and id lookups need no ordering or candidate buffer.
    pub fn unordered(
        &self,
        mut visit: impl FnMut(DocAddress) -> Result<bool, StoreError>,
    ) -> Result<(), StoreError> {
        for (ord, segment) in self.searcher.segment_readers().iter().enumerate() {
            let mut scorer = self.weight.scorer(segment, 1.0)?;
            while scorer.doc() != TERMINATED {
                let doc = scorer.doc();
                if !segment.is_deleted(doc) && !visit(DocAddress::new(ord as SegmentOrdinal, doc))?
                {
                    return Ok(());
                }
                scorer.advance();
            }
        }
        Ok(())
    }

    /// Visits candidates newest first. Returns false when the visitor stops.
    pub fn newest_first(
        &self,
        page_hint: u64,
        mut visit: impl FnMut(DocAddress) -> Result<bool, StoreError>,
    ) -> Result<bool, StoreError> {
        let size = page_hint.clamp(1, MAX_PAGE) as usize;
        let mut page = Vec::new();
        let mut before = None;
        loop {
            let more = self.fill_page(&mut page, size, before)?;
            for &(_, addr) in &page {
                if !visit(addr)? {
                    return Ok(false);
                }
            }
            if !more {
                return Ok(true);
            }
            // The cursor belongs to the last candidate, even if it failed
            // an in-memory filter. Equal times use the full document address.
            before = page.last().copied();
        }
    }

    /// Keep the newest `size` candidates strictly below the cursor. A single
    /// buffer is reused across segments and pages. Return whether any older
    /// candidates were left out, so a full last page needs no extra pass.
    fn fill_page(
        &self,
        page: &mut Vec<Hit>,
        size: usize,
        before: Option<Hit>,
    ) -> tantivy::Result<bool> {
        page.clear();
        let mut floor = None;
        // Amortize selection even for a search that needs only one event.
        let trim_at = (2 * size).max(MIN_BUFFER);
        let keep_newest = |hits: &mut Vec<Hit>| {
            hits.select_nth_unstable_by(size - 1, |a, b| b.cmp(a));
            hits.truncate(size);
        };
        // Higher segment ordinals win ties. Skip a segment when even its
        // extreme timestamps put it outside this page's remaining window.
        for (ord, segment) in self.searcher.segment_readers().iter().enumerate().rev() {
            let ord = ord as SegmentOrdinal;
            let times = segment.fast_fields().i64("time")?;
            if before.is_some_and(|cursor| (times.min_value(), DocAddress::new(ord, 0)) >= cursor)
                || floor.is_some_and(|oldest| {
                    (times.max_value(), DocAddress::new(ord, u32::MAX)) <= oldest
                })
            {
                continue;
            }
            self.weight.for_each_no_score(segment, &mut |docs| {
                for &doc in docs {
                    if segment.is_deleted(doc) {
                        continue;
                    }
                    let hit = (
                        times.first(doc).unwrap_or(i64::MIN),
                        DocAddress::new(ord, doc),
                    );
                    if before.is_some_and(|cursor| hit >= cursor)
                        || floor.is_some_and(|oldest| hit <= oldest)
                    {
                        continue;
                    }
                    page.push(hit);
                    if page.len() == trim_at {
                        keep_newest(page);
                        floor = page.last().copied();
                    }
                }
            })?;
        }
        let more = floor.is_some() || page.len() > size;
        if page.len() > size {
            keep_newest(page);
        }
        page.sort_unstable_by(|a, b| b.cmp(a));
        Ok(more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CmpOp, Store};
    use secops_core::TimeRange;
    use time::Duration;
    use time::macros::datetime;

    #[test]
    fn pages_match_a_full_sort_across_ties_deletions_and_rejected_candidates() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), 30).unwrap();
        let start = datetime!(2026-12-01 00:00 UTC);
        let range = TimeRange {
            from: start,
            to: start + Duration::days(1),
        };
        let mut events = Vec::new();
        for n in 0..540 {
            let host = if n % 11 == 0 { "gone" } else { "live" };
            let mut event = Event::new("test", host, &format!("row {n}"));
            let rank = (n * 7) % 4;
            event.time = start + Duration::seconds(rank);
            event.fields.insert("rank".into(), rank.to_string());
            events.push(event);
        }
        for chunk in events.chunks(180) {
            store.append(chunk).unwrap();
            store.commit().unwrap();
        }
        let part = store.partition(start.date(), false).unwrap().unwrap();
        {
            let mut guard = crate::lock(&part.writer);
            let writer = guard.as_mut().unwrap();
            writer.set_merge_policy(Box::new(tantivy::merge_policy::NoMergePolicy));
            writer.delete_term(Term::from_field_text(
                store.fields.kv,
                &kv_term("host", "gone"),
            ));
            writer.commit().unwrap();
        }
        part.reader.reload().unwrap();
        let searcher = part.reader.searcher();
        assert!(searcher.segment_readers().len() > 1);
        assert!(
            searcher
                .segment_readers()
                .iter()
                .any(|s| s.alive_bitset().is_some())
        );
        assert!(store.get(events[0].id).unwrap().is_none());
        assert_eq!(store.get(events[1].id).unwrap().as_ref(), Some(&events[1]));

        // Reproduce the old full sort from stored timestamps and addresses,
        // independently of query matching, page selection and cursor updates.
        let mut all = Vec::new();
        for (ord, reader) in searcher.segment_readers().iter().enumerate() {
            for doc in 0..reader.max_doc() {
                let addr = DocAddress::new(ord as SegmentOrdinal, doc);
                let event = store.load(&searcher, addr).unwrap();
                if event.host == "live" {
                    all.push(((micros(event.time), addr), event));
                }
            }
        }
        all.sort_unstable_by_key(|(key, _)| std::cmp::Reverse(*key));
        assert_eq!(all.len(), 490);
        let mut projected = Vec::new();
        store
            .indexed_batches(range, |batch| {
                batch.values("host", |slot, value| {
                    assert_eq!(value, "live");
                    projected.push(batch.time_micros(slot));
                })?;
                Ok(true)
            })
            .unwrap();
        projected.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(
            projected,
            all.iter().map(|((t, _), _)| *t).collect::<Vec<_>>()
        );
        let activity = store.activity(&Filter::All, range).unwrap();
        assert_eq!(activity.hours.values().sum::<u64>(), 490);
        let size = MAX_PAGE as usize;
        assert_eq!(all[0].1.time, all[size].1.time);

        // The entire day is larger than the selection buffer. Visiting every
        // page must reuse that allocation, even with a partial final page.
        let candidates = Candidates::new(&searcher, &AllQuery).unwrap();
        let mut page = Vec::with_capacity(MIN_BUFFER);
        let capacity = page.capacity();
        let mut cursor = None;
        for (i, chunk) in all.chunks(size).enumerate() {
            let more = candidates.fill_page(&mut page, size, cursor).unwrap();
            assert_eq!(page.capacity(), capacity);
            assert!(page.iter().copied().eq(chunk.iter().map(|(key, _)| *key)));
            assert_eq!(more, (i + 1) * size < all.len());
            cursor = page.last().copied();
        }
        for filter in [
            Filter::All,
            Filter::eq("rank", "2"),
            Filter::cmp("rank", CmpOp::Lt, "2"),
            Filter::cmp("rank", CmpOp::Lt, "0"),
        ] {
            let expected: Vec<_> = all
                .iter()
                .filter(|(_, e)| filter.matches(e))
                .map(|(_, e)| e.id)
                .collect();
            let mut scanned = Vec::new();
            let count = store
                .scan(&filter, range, &mut |e| {
                    scanned.push(e.id);
                    true
                })
                .unwrap();
            assert_eq!(scanned, expected, "{filter:?}");
            assert_eq!(count, expected.len() as u64);
            assert_eq!(store.count(&filter, range).unwrap(), count);
            for limit in [0, 1, 2, 3, 4, 6, 7, 31, 32, usize::MAX] {
                let found = store.search(&filter, range, limit).unwrap();
                let ids: Vec<_> = found.iter().map(|e| e.id).collect();
                assert_eq!(
                    ids,
                    expected[..expected.len().min(limit)],
                    "{filter:?}, limit {limit}"
                );
            }
        }
    }
}
