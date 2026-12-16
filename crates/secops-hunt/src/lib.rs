//! secops-hunt: fleet-wide live hunting. One question goes to every endpoint
//! at once, in a small osquery-flavoured language ([`query`]) over the
//! agent's own tables ([`schema`]). The server parses and validates a hunt
//! before it is queued, and the agent parses it again and answers it from
//! its collectors, never through a shell. [`pack`] is the built-in set of
//! saved hunts for Linux hosts.

pub mod pack;
pub mod query;
pub mod schema;
pub mod value;

pub use query::{HuntError, Op, PathSpec, Query, Summary, parse};
pub use schema::{ColType, Column, TABLES, Table};
pub use value::{Row, Value};

/// What an agent sends back for a hunt, inline in the command result or,
/// when large, as the uploaded result file.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct HuntOutput {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// The row limit cut the answer short.
    pub truncated: bool,
    /// The time limit ran out; the rows are what was found until then.
    pub timed_out: bool,
    /// Rows the table produced before filtering.
    pub scanned: u64,
    pub elapsed_ms: u64,
    /// The rows were too large to send inline and are in the result file.
    pub rows_in_file: bool,
    /// How many rows there are, inline or in the file.
    pub row_count: u64,
}
