//! The query interface every consumer uses: search, detections' scheduled
//! rules, threat-intel retrohunts, dashboards and playbooks all run a query
//! string over a time range and get rows back. secops-query implements it.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRange {
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
}

impl TimeRange {
    /// The last `d` up to now.
    pub fn last(d: time::Duration) -> Self {
        let to = OffsetDateTime::now_utc();
        TimeRange { from: to - d, to }
    }
}

/// One output row: column name to value. Search results carry the event's
/// fields plus `_id` and `_time`; aggregations carry their group-by columns
/// and computed columns.
pub type Row = BTreeMap<String, serde_json::Value>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct QueryResult {
    /// Column order for display.
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    /// Events scanned before aggregation, for the UI's "N matched" line.
    pub matched: u64,
    /// True when a limit cut the result short.
    pub truncated: bool,
    /// Present when the query ended with `timechart`: bucket start times in
    /// order, so the UI draws a chart rather than a table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_span_secs: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    /// The query text does not parse; `at` is a byte offset into it.
    #[error("syntax error at {at}: {message}")]
    Syntax { at: usize, message: String },
    #[error("unknown command or function: {0}")]
    Unknown(String),
    /// A command needs more working memory than one query may retain.
    #[error("query working set too large, narrow the time range or use fewer groups")]
    Capacity,
    #[error("storage: {0}")]
    Storage(String),
}

/// Runs a query. Implemented by secops-query over secops-store; other crates take
/// `&dyn QueryEngine` so they can be tested with a fake.
pub trait QueryEngine: Send + Sync {
    fn run(&self, query: &str, range: TimeRange, limit: usize) -> Result<QueryResult, QueryError>;
}
