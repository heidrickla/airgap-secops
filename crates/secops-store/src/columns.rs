//! Bounded projections of the existing exact-term index. No second copy of
//! the data, schema change or stored JSON read is needed for these fields.

use crate::{
    Store, StoreError,
    index::{kv_term, micros},
};
use secops_core::TimeRange;
use tantivy::fastfield::Column;
use tantivy::schema::IndexRecordOption;
use tantivy::{DocSet, InvertedIndexReader, SegmentReader};

const BATCH_DOCS: u32 = if cfg!(test) { 3 } else { 262_144 };

/// Document slots are local to this batch. Only live documents within the
/// requested half-open time window produce values. Values use the same
/// lowercase normalization as equality searches. Only exact fields are indexed.
pub struct IndexedBatch<'a> {
    index: &'a InvertedIndexReader,
    times: &'a Column<i64>,
    start: u32,
    end: u32,
    live: Vec<bool>,
}

impl IndexedBatch<'_> {
    pub fn slots(&self) -> usize {
        self.live.len()
    }

    pub fn time_micros(&self, slot: usize) -> i64 {
        self.times
            .first(self.start + slot as u32)
            .expect("live slot has an indexed time")
    }

    /// Walk postings in field order. A field absent from a document emits
    /// nothing. A multi-valued field emits each distinct value once.
    pub fn values(
        &self,
        field: &str,
        mut visit: impl FnMut(usize, &str),
    ) -> Result<(), StoreError> {
        let prefix = kv_term(field, "");
        let mut terms = self.index.terms().range().ge(&prefix).into_stream()?;
        while terms.advance() {
            let Some(value) = terms.key().strip_prefix(prefix.as_bytes()) else {
                break;
            };
            let value = std::str::from_utf8(value)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let mut docs = self
                .index
                .read_postings_from_terminfo(terms.value(), IndexRecordOption::Basic)?;
            if docs.doc() < self.start {
                docs.seek(self.start);
            }
            while docs.doc() < self.end {
                let slot = (docs.doc() - self.start) as usize;
                if self.live[slot] {
                    visit(slot, value);
                }
                docs.advance();
            }
        }
        Ok(())
    }
}

impl Store {
    /// Read projected columns from one consistent searcher per day. Return
    /// false from the visitor to stop (for example on a query budget limit).
    pub fn indexed_batches(
        &self,
        range: TimeRange,
        mut visit: impl FnMut(&IndexedBatch<'_>) -> Result<bool, StoreError>,
    ) -> Result<(), StoreError> {
        let window = micros(range.from)..micros(range.to);
        for day in self.days_in(range)? {
            let Some(part) = self.partition(day, false)? else {
                continue;
            };
            let searcher = part.reader.searcher();
            for segment in searcher.segment_readers() {
                let times = segment.fast_fields().i64("time")?;
                if times.max_value() < window.start || times.min_value() >= window.end {
                    continue;
                }
                let index = segment.inverted_index(self.fields.kv)?;
                for start in (0..segment.max_doc()).step_by(BATCH_DOCS as usize) {
                    let end = start.saturating_add(BATCH_DOCS).min(segment.max_doc());
                    let live = live_slots(segment, &times, start..end, &window);
                    if live.contains(&true)
                        && !visit(&IndexedBatch {
                            index: &index,
                            times: &times,
                            start,
                            end,
                            live,
                        })?
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}

fn live_slots(
    segment: &SegmentReader,
    times: &Column<i64>,
    docs: std::ops::Range<u32>,
    window: &std::ops::Range<i64>,
) -> Vec<bool> {
    docs.map(|doc| {
        !segment.is_deleted(doc) && times.first(doc).is_some_and(|us| window.contains(&us))
    })
    .collect()
}
