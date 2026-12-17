//! Running the piped commands over rows.

use crate::aggregate::Acc;
use crate::ast::{Agg, AggFunc, Command, SortKey};
use crate::eval::{compare, eval, num_of, num_value, text_of, truthy};
use secops_core::{Event, QueryError, Row, TimeRange};
use serde_json::Value;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Decides whether a value is a known indicator of compromise.
pub type IocMatcher = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Rows on their way through the pipeline.
#[derive(Debug, Clone, Default)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    /// Set by `timechart`: the bucket width in seconds.
    pub span: Option<i64>,
}

pub struct Ctx<'a> {
    pub range: TimeRange,
    pub ioc: Option<&'a IocMatcher>,
}

/// Columns shown for raw events, in this order when present.
const EVENT_COLUMNS: &[&str] = &[
    "_time", "host", "source", "kind", "severity", "user", "src_ip", "dst_ip", "action", "message",
];

/// Beyond this many buckets timechart shows only buckets that have data.
const MAX_FILLED_BUCKETS: i64 = 10_000;

/// An event as a row: every field by its query name, plus `_id` and `_time`.
pub fn event_row(e: &Event) -> Row {
    let mut r = Row::new();
    let mut put = |k: &str, v: &str| {
        r.insert(k.to_owned(), Value::String(v.to_owned()));
    };
    // Extracted fields first, so a fixed field of the same name wins, as in Event::get.
    for (k, v) in &e.fields {
        put(k, v);
    }
    put("_id", &e.id.to_string());
    put("_time", &e.time.format(&Rfc3339).unwrap_or_default());
    put("source", &e.source);
    put("kind", &e.kind);
    put("host", &e.host);
    put("severity", e.severity.as_str());
    put("message", &e.message);
    for (k, v) in [
        ("user", &e.user),
        ("src_ip", &e.src_ip),
        ("dst_ip", &e.dst_ip),
        ("process", &e.process),
        ("action", &e.action),
    ] {
        if let Some(v) = v {
            put(k, v);
        }
    }
    if !e.tags.is_empty() {
        put("tags", &e.tags.join(","));
    }
    r
}

/// Record the raw event schema across the whole scan, including matches past
/// the requested result limit.
#[derive(Default)]
pub(crate) struct Schema([bool; EVENT_COLUMNS.len()]);

impl Schema {
    pub fn observe(&mut self, row: &Row) {
        for (seen, field) in self.0.iter_mut().zip(EVENT_COLUMNS) {
            if !*seen {
                *seen = row.contains_key(*field);
            }
        }
    }
    pub fn columns(self) -> Vec<String> {
        EVENT_COLUMNS
            .iter()
            .zip(self.0)
            .filter(|(_, seen)| *seen)
            .map(|(field, _)| (*field).to_owned())
            .collect()
    }
}

pub fn event_columns(rows: &[Row]) -> Vec<String> {
    let mut schema = Schema::default();
    for row in rows {
        schema.observe(row);
    }
    schema.columns()
}

/// A row's `_time` in microseconds: RFC 3339 text or epoch seconds.
pub fn row_time(row: &Row) -> Option<i64> {
    match row.get("_time")? {
        Value::String(s) => OffsetDateTime::parse(s, &Rfc3339)
            .ok()
            .map(|t| (t.unix_timestamp_nanos() / 1000) as i64),
        v => num_of(v).map(|secs| (secs * 1e6) as i64),
    }
}

fn format_micros(us: i64) -> Value {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .map_or(Value::Null, Value::String)
}

fn add_column(columns: &mut Vec<String>, name: &str) {
    if !columns.iter().any(|c| c == name) {
        columns.push(name.to_owned());
    }
}

/// The values of `fields` as text, or `None` when any is missing.
fn key_of(row: &Row, fields: &[String]) -> Option<Vec<String>> {
    fields
        .iter()
        .map(|f| row.get(f).and_then(text_of))
        .collect()
}

/// Missing values sort last in either direction.
fn sort_order(a: &Row, b: &Row, keys: &[SortKey]) -> Ordering {
    for k in keys {
        let ord = match (a.get(&k.field), b.get(&k.field)) {
            (None | Some(Value::Null), None | Some(Value::Null)) => Ordering::Equal,
            (None | Some(Value::Null), _) => return Ordering::Greater,
            (_, None | Some(Value::Null)) => return Ordering::Less,
            (Some(x), Some(y)) => {
                let o = compare(x, y).unwrap_or(Ordering::Equal);
                if k.desc { o.reverse() } else { o }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// Picks a span giving about a hundred buckets over the range.
fn auto_span(range: TimeRange) -> i64 {
    const LADDER: &[i64] = &[
        60,
        300,
        600,
        1800,
        3600,
        3 * 3600,
        12 * 3600,
        86_400,
        7 * 86_400,
    ];
    let secs = (range.to - range.from).whole_seconds().max(1);
    let want = secs / 100;
    LADDER
        .iter()
        .copied()
        .find(|s| *s >= want)
        .unwrap_or(30 * 86_400)
}

/// Estimate retained heap, including tree nodes and strings. This is separate
/// from the event scan cap: a large count is cheap, millions of groups are not.
/// Refuse an oversized exact result instead of emitting a partial aggregate.
const WORKING_BYTES: usize = 128 * 1024 * 1024;
pub(crate) struct Budget(usize);

impl Budget {
    pub fn new() -> Self {
        Self(WORKING_BYTES)
    }

    pub fn retain_row(&mut self, row: &Row) -> Result<(), QueryError> {
        self.charge(row_cost(row))
    }

    pub fn charge(&mut self, bytes: usize) -> Result<(), QueryError> {
        self.0 = self.0.checked_sub(bytes).ok_or(QueryError::Capacity)?;
        Ok(())
    }
    pub fn release(&mut self, bytes: usize) {
        self.0 = self.0.saturating_add(bytes);
    }
}

pub(crate) fn value_cost(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        Value::Array(a) => a.iter().map(|v| value_cost(v) + size_of::<Value>()).sum(),
        Value::Object(m) => m.iter().map(|(k, v)| k.len() + 128 + value_cost(v)).sum(),
        _ => 0,
    }
}

fn row_cost(row: &Row) -> usize {
    256 + row
        .iter()
        .map(|(k, v)| 128 + k.len() + value_cost(v))
        .sum::<usize>()
}

fn key_cost(k: &[String]) -> usize {
    96 + k.iter().map(|s| s.len() + 48).sum::<usize>()
}

#[derive(Default)]
struct RowState {
    count: usize,
    seen: HashSet<Vec<String>>,
}

impl RowState {
    fn apply(
        &mut self,
        cmd: &Command,
        row: &mut Row,
        ctx: &Ctx<'_>,
        budget: &mut Budget,
    ) -> Result<bool, QueryError> {
        match cmd {
            Command::Where(e) => return Ok(truthy(&eval(e, row))),
            Command::Eval(assignments) => {
                for (name, e) in assignments {
                    match eval(e, row) {
                        Value::Null => row.remove(name),
                        v => row.insert(name.clone(), v),
                    };
                }
            }
            Command::Table(fields) => row.retain(|k, _| fields.contains(k)),
            Command::Fields { remove, fields } => row.retain(|k, _| fields.contains(k) != *remove),
            Command::Rename(pairs) => {
                for (from, to) in pairs {
                    if let Some(v) = row.remove(from) {
                        row.insert(to.clone(), v);
                    }
                }
            }
            Command::Dedup(fields) => {
                let Some(k) = key_of(row, fields) else {
                    return Ok(false);
                };
                let cost = key_cost(&k);
                if !self.seen.insert(k) {
                    return Ok(false);
                }
                budget.charge(cost)?;
            }
            Command::Head(n) => {
                if self.count >= *n {
                    return Ok(false);
                }
                self.count += 1;
            }
            Command::LookupIoc { field } => {
                let test = ctx.ioc.expect("lookup validated before scanning");
                let hit = row.get(field).and_then(text_of).is_some_and(|v| test(&v));
                let before = row.get("ioc").is_some_and(truthy);
                row.insert("ioc".into(), Value::Bool(before || hit));
            }
            _ => unreachable!("a blocking command ends the row stage"),
        }
        Ok(true)
    }
}

fn columns_after(mut columns: Vec<String>, cmds: &[Command]) -> Vec<String> {
    for cmd in cmds {
        match cmd {
            Command::Eval(assignments) => {
                for (name, _) in assignments {
                    add_column(&mut columns, name);
                }
            }
            Command::Table(fields)
            | Command::Fields {
                remove: false,
                fields,
            } => columns.clone_from(fields),
            Command::Fields {
                remove: true,
                fields,
            } => columns.retain(|f| !fields.contains(f)),
            Command::Rename(pairs) => {
                for (from, to) in pairs {
                    for c in &mut columns {
                        if c == from {
                            c.clone_from(to);
                        }
                    }
                }
            }
            Command::LookupIoc { .. } => add_column(&mut columns, "ioc"),
            _ => {}
        }
    }
    columns
}

/// A phase consumes all row-local commands and one ordering or reducing
/// command. Its output, if needed, feeds the next phase in input order.
enum Sink<'a> {
    Output(Vec<Row>, usize),
    Sort {
        keys: &'a [SortKey],
        keep: usize,
        rows: Vec<Row>,
    },
    Tail(VecDeque<Row>, usize),
    Stats {
        by: &'a [String],
        aggs: &'a [Agg],
        groups: BTreeMap<Vec<String>, Vec<Acc>>,
    },
    Top {
        fields: &'a [String],
        n: usize,
        rare: bool,
        counts: HashMap<Vec<String>, u64>,
    },
    Chart(Chart<'a>),
}

pub(crate) struct Phase<'a> {
    prefix: &'a [Command],
    state: Vec<RowState>,
    sink: Sink<'a>,
    rest: &'a [Command],
    ctx: &'a Ctx<'a>,
    limit: usize,
    budget: Budget,
    ordinal: u64,
    finished: bool,
}

impl<'a> Phase<'a> {
    pub fn new(cmds: &'a [Command], ctx: &'a Ctx<'a>, limit: usize) -> Result<Self, QueryError> {
        if ctx.ioc.is_none() && cmds.iter().any(|c| matches!(c, Command::LookupIoc { .. })) {
            return Err(QueryError::Unknown(
                "lookup ioc (no IOC source is set on the query engine)".into(),
            ));
        }
        let boundary = cmds
            .iter()
            .position(|c| {
                matches!(
                    c,
                    Command::Stats { .. }
                        | Command::Timechart { .. }
                        | Command::Top { .. }
                        | Command::Sort { .. }
                        | Command::Tail(_)
                )
            })
            .unwrap_or(cmds.len());
        let (prefix, blocking) = cmds.split_at(boundary);
        let rest = blocking.get(1..).unwrap_or_default();
        let sink = match blocking.first() {
            None => Sink::Output(Vec::new(), limit.saturating_add(1)),
            Some(Command::Tail(n)) => Sink::Tail(VecDeque::new(), *n),
            Some(Command::Sort { keys, limit: n }) => {
                let bound = match rest.first() {
                    Some(Command::Head(k)) => *k,
                    None => limit.saturating_add(1),
                    _ => usize::MAX,
                };
                Sink::Sort {
                    keys,
                    keep: n.unwrap_or(usize::MAX).min(bound),
                    rows: Vec::new(),
                }
            }
            Some(Command::Top { n, fields, rare }) => Sink::Top {
                fields,
                n: *n,
                rare: *rare,
                counts: HashMap::new(),
            },
            Some(Command::Stats { aggs, by }) => Sink::Stats {
                by,
                aggs,
                groups: BTreeMap::new(),
            },
            Some(Command::Timechart {
                span,
                aggs,
                by,
                limit,
            }) => Sink::Chart(Chart::new(*span, aggs, by.as_deref(), *limit, ctx.range)?),
            _ => unreachable!("the boundary is a blocking command"),
        };
        Ok(Self {
            prefix,
            state: (0..prefix.len()).map(|_| RowState::default()).collect(),
            sink,
            rest,
            ctx,
            limit,
            budget: Budget::new(),
            ordinal: 0,
            finished: false,
        })
    }

    pub fn push(&mut self, row: Row) -> Result<(), QueryError> {
        self.push_row(Cow::Owned(row))
    }

    /// Read-only aggregates can share a decoded row across dashboard panels.
    /// A transforming command takes a private copy before it modifies the row.
    pub fn push_row(&mut self, mut row: Cow<'_, Row>) -> Result<(), QueryError> {
        if self.finished {
            return Ok(());
        }
        self.ordinal += 1;
        let budget = &mut self.budget;
        for (state, cmd) in self.state.iter_mut().zip(self.prefix) {
            let pass = state.apply(cmd, row.to_mut(), self.ctx, budget)?;
            if matches!(cmd, Command::Head(n) if state.count >= *n) {
                self.finished = true;
            }
            if !pass {
                return Ok(());
            }
        }
        match &mut self.sink {
            Sink::Output(rows, cap) => {
                budget.retain_row(&row)?;
                rows.push(row.into_owned());
                self.finished = rows.len() >= *cap;
            }
            Sink::Tail(rows, n) => {
                if *n > 0 {
                    if rows.len() == *n
                        && let Some(old) = rows.pop_front()
                    {
                        budget.release(row_cost(&old));
                    }
                    budget.charge(row_cost(&row))?;
                    rows.push_back(row.into_owned());
                }
            }
            Sink::Sort { rows, keys, keep } => {
                if *keep > 0 {
                    budget.charge(row_cost(&row))?;
                    rows.push(row.into_owned());
                    if rows.len() >= keep.saturating_mul(2).max(128) {
                        rows.sort_by(|a, b| sort_order(a, b, keys));
                        for drop in rows.drain(*keep..) {
                            budget.release(row_cost(&drop));
                        }
                    }
                }
            }
            Sink::Stats { by, aggs, groups } => {
                if let Some(key) = key_of(&row, by) {
                    let group = match groups.entry(key) {
                        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::btree_map::Entry::Vacant(e) => {
                            budget.charge(key_cost(e.key()))?;
                            e.insert(Acc::group(aggs, budget)?)
                        }
                    };
                    Acc::observe(group, aggs, &row, self.ordinal, budget)?;
                }
            }
            Sink::Top { fields, counts, .. } => {
                if let Some(key) = key_of(&row, fields) {
                    let cost = key_cost(&key);
                    let count = counts.entry(key).or_default();
                    if *count == 0 {
                        budget.charge(cost)?;
                    }
                    *count += 1;
                }
            }
            Sink::Chart(chart) => chart.push(&row, self.ordinal, budget)?,
        }
        Ok(())
    }

    pub fn finish(self, columns: Vec<String>, span: Option<i64>) -> Result<Table, QueryError> {
        let mut table = Table {
            columns: columns_after(columns, self.prefix),
            rows: Vec::new(),
            span,
        };
        // Release all row-local state (in particular dedup sets) before
        // materializing a reduced table. A stage never owns two full inputs.
        drop(self.state);
        let mut out = Budget::new();
        let cap = match self.rest.first() {
            Some(Command::Head(n)) => *n,
            None => self.limit.saturating_add(1),
            _ => usize::MAX,
        };
        match self.sink {
            Sink::Output(rows, _) => table.rows = rows,
            Sink::Tail(rows, _) => table.rows = rows.into_iter().rev().take(cap).collect(),
            Sink::Sort {
                keys,
                keep,
                mut rows,
            } => {
                rows.sort_by(|a, b| sort_order(a, b, keys));
                rows.truncate(keep);
                table.rows = rows;
            }
            Sink::Top {
                fields,
                n,
                rare,
                counts,
            } => {
                table.columns = fields
                    .iter()
                    .cloned()
                    .chain(["count".into(), "percent".into()])
                    .collect();
                table.span = None;
                let total: u64 = counts.values().sum();
                let mut ranked: Vec<_> = counts.into_iter().collect();
                ranked.sort_unstable_by(|a, b| {
                    let order = if rare { a.1.cmp(&b.1) } else { b.1.cmp(&a.1) };
                    order.then_with(|| a.0.cmp(&b.0))
                });
                for (key, count) in ranked.into_iter().take(n.min(cap)) {
                    let mut row = key_row(fields, key);
                    row.insert("count".into(), Value::from(count));
                    let pct = count as f64 * 100.0 / total as f64;
                    row.insert(
                        "percent".into(),
                        num_value((pct * 10_000.0).round() / 10_000.0),
                    );
                    out.charge(row_cost(&row))?;
                    table.rows.push(row);
                }
            }
            Sink::Stats {
                by,
                aggs,
                mut groups,
            } => {
                if by.is_empty() && groups.is_empty() {
                    groups.insert(Vec::new(), Acc::group(aggs, &mut out)?);
                }
                table.columns = by
                    .iter()
                    .chain(aggs.iter().map(|a| &a.name))
                    .cloned()
                    .collect();
                table.span = None;
                for (key, group) in groups.into_iter().take(cap) {
                    let mut row = key_row(by, key);
                    for (a, acc) in aggs.iter().zip(group) {
                        row.insert(a.name.clone(), acc.finish(a.func));
                    }
                    out.charge(row_cost(&row))?;
                    table.rows.push(row);
                }
            }
            Sink::Chart(chart) => table = chart.finish(cap, &mut out)?,
        }
        Ok(table)
    }
}

fn key_row(fields: &[String], key: Vec<String>) -> Row {
    fields
        .iter()
        .cloned()
        .zip(key.into_iter().map(Value::String))
        .collect()
}

/// Subsequent phases consume the previous output by value. Keep this loop
/// iterative even for long pipelines.
pub(crate) fn complete(
    mut phase: Phase<'_>,
    columns: Vec<String>,
    span: Option<i64>,
) -> Result<Table, QueryError> {
    let mut input = (columns, span);
    loop {
        let (rest, ctx, limit) = (phase.rest, phase.ctx, phase.limit);
        let t = phase.finish(input.0, input.1)?;
        if rest.is_empty() {
            return Ok(t);
        }
        phase = Phase::new(rest, ctx, limit)?;
        for row in t.rows {
            phase.push(row)?;
        }
        input = (t.columns, t.span);
    }
}

#[cfg(test)]
pub fn run(commands: &[Command], t: Table, ctx: &Ctx<'_>) -> Result<Table, QueryError> {
    let mut phase = Phase::new(commands, ctx, usize::MAX)?;
    for row in t.rows {
        phase.push(row)?;
    }
    complete(phase, t.columns, t.span)
}

/// Track a small aggregate for each (bucket, series) pair. Once final totals
/// establish the winning series, merge the remainder into OTHER per bucket.
struct Chart<'a> {
    range: TimeRange,
    span_us: i64,
    aggs: &'a [Agg],
    by: Option<&'a str>,
    limit: usize,
    totals: HashMap<String, usize>,
    cells: BTreeMap<i64, BTreeMap<String, Vec<Acc>>>,
}

impl<'a> Chart<'a> {
    fn new(
        span: Option<i64>,
        aggs: &'a [Agg],
        by: Option<&'a str>,
        limit: usize,
        range: TimeRange,
    ) -> Result<Self, QueryError> {
        let span_us = span
            .unwrap_or_else(|| auto_span(range))
            .checked_mul(1_000_000)
            .filter(|s| *s > 0)
            .ok_or(QueryError::Capacity)?;
        Ok(Self {
            range,
            span_us,
            aggs,
            by,
            limit,
            totals: HashMap::new(),
            cells: BTreeMap::new(),
        })
    }

    fn push(&mut self, row: &Row, ordinal: u64, budget: &mut Budget) -> Result<(), QueryError> {
        let series = match self.by {
            Some(f) => {
                let name = row
                    .get(f)
                    .and_then(text_of)
                    .unwrap_or_else(|| "NULL".into());
                let count = self.totals.entry(name.clone()).or_default();
                if *count == 0 {
                    budget.charge(96 + name.len())?;
                }
                *count += 1;
                name
            }
            None => String::new(),
        };
        let Some(t) = row_time(row) else {
            return Ok(());
        };
        let bucket = t.div_euclid(self.span_us).saturating_mul(self.span_us);
        let cell = match self.cells.entry(bucket).or_default().entry(series) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                budget.charge(160 + e.key().len())?;
                e.insert(Acc::group(self.aggs, budget)?)
            }
        };
        Acc::observe(cell, self.aggs, row, ordinal, budget)
    }

    fn finish(mut self, cap: usize, budget: &mut Budget) -> Result<Table, QueryError> {
        let aggs = self.aggs;
        let by = self.by;
        let mut ranked: Vec<_> = self.totals.into_iter().collect();
        ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let folded = ranked.len() > self.limit;
        let kept: BTreeSet<String> = ranked
            .into_iter()
            .take(self.limit)
            .map(|(s, _)| s)
            .collect();
        let mut series: Vec<_> = kept.iter().map(String::as_str).collect();
        if by.is_none() {
            series.push("");
        }
        if folded && !kept.contains("OTHER") {
            series.push("OTHER");
        }
        let column = |agg: &Agg, s: &str| match (by, aggs.len()) {
            (None, _) => agg.name.clone(),
            (Some(_), 1) => s.to_owned(),
            (Some(_), _) => format!("{}: {s}", agg.name),
        };
        let mut columns = vec!["_time".to_owned()];
        for s in &series {
            for a in aggs {
                let name = column(a, s);
                budget.charge(48 + name.len())?;
                columns.push(name);
            }
        }
        let bucket = |t: i64| t.div_euclid(self.span_us).saturating_mul(self.span_us);
        let first = bucket((self.range.from.unix_timestamp_nanos() / 1000) as i64);
        let last = bucket((self.range.to.unix_timestamp_nanos() / 1000) as i64 - 1);
        let count = last.saturating_sub(first) / self.span_us;
        if last >= first && count < MAX_FILLED_BUCKETS {
            for k in 0..=count {
                self.cells.entry(first + k * self.span_us).or_default();
            }
        }
        let mut rows = Vec::new();
        for (b, mut cells) in self.cells.into_iter().take(cap) {
            if folded {
                let mut other = cells.remove("OTHER");
                cells.retain(|name, values| {
                    if kept.contains(name) {
                        return true;
                    }
                    let group = std::mem::take(values);
                    if let Some(ref mut dst) = other {
                        for ((acc, incoming), a) in dst.iter_mut().zip(group).zip(aggs) {
                            acc.merge(incoming, a.func);
                        }
                    } else {
                        other = Some(group);
                    }
                    false
                });
                if let Some(group) = other {
                    cells.insert("OTHER".into(), group);
                }
            }
            let mut row = Row::new();
            row.insert("_time".into(), format_micros(b));
            budget.charge(320)?;
            for (i, s) in series.iter().enumerate() {
                let mut group = cells.remove(*s).unwrap_or_default().into_iter();
                for (j, a) in aggs.iter().enumerate() {
                    let v = match group.next() {
                        Some(acc) => acc.finish(a.func),
                        None if matches!(a.func, AggFunc::Count | AggFunc::Dc) => Value::from(0),
                        None => Value::Null,
                    };
                    let name = &columns[1 + i * aggs.len() + j];
                    budget.charge(128 + name.len() + value_cost(&v))?;
                    row.insert(name.clone(), v);
                }
            }
            rows.push(row);
        }
        Ok(Table {
            columns,
            rows,
            span: Some(self.span_us / 1_000_000),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse;
    use serde_json::json;
    use time::macros::datetime;

    #[test]
    fn high_cardinality_fails_explicitly_but_completed_heads_stop_retaining_keys() {
        let range = TimeRange {
            from: datetime!(2026-12-01 10:00 UTC),
            to: datetime!(2026-12-01 13:00 UTC),
        };
        let ctx = Ctx { range, ioc: None };
        for text in [
            "| stats count by id",
            "| stats dc(id)",
            "| timechart span=1h count by id",
            "| top 5 id",
            "| dedup id | stats count",
        ] {
            let q = parse(text).unwrap();
            let mut stage = Phase::new(&q.commands, &ctx, 100).unwrap();
            stage.budget = Budget(1024);
            let result = (0..100).try_for_each(|i| {
                let row = Row::from([("id".into(), json!(i)), ("_time".into(), json!(1))]);
                stage.push(row)
            });
            assert!(matches!(result, Err(QueryError::Capacity)), "{text}");
        }
        for text in [
            "| dedup id | head 1 | stats count",
            "| dedup id | head 1",
            "| dedup id",
        ] {
            let q = parse(text).unwrap();
            let mut stage = Phase::new(&q.commands, &ctx, 1).unwrap();
            stage.budget = Budget(2048);
            for i in 0..1000 {
                stage.push(Row::from([("id".into(), json!(i))])).unwrap();
            }
            let out = complete(stage, vec!["id".into()], None).unwrap();
            assert_eq!(out.rows.len(), if text == "| dedup id" { 2 } else { 1 });
        }
    }

    #[test]
    fn folded_series_merge_shared_values_and_break_timestamp_ties_in_scan_order() {
        let mut rows = rows();
        for (i, row) in rows.iter_mut().enumerate() {
            row.insert("_time".into(), json!("2026-12-01T10:15:00Z"));
            row.insert("v".into(), json!(i % 2));
            row.insert("seq".into(), json!(i));
        }
        let table = run_on(
            "| timechart span=1h limit=1 count, dc(v) as unique, avg(seq) as mean, earliest(seq) as first, latest(seq) as last by host",
            rows,
        );
        let row = &table.rows[0];
        // a and b each have seven events. The lexical tie-break keeps a.
        assert_eq!(row["count: OTHER"], 13);
        assert_eq!(row["unique: OTHER"], 2);
        assert_eq!(row["first: OTHER"], 1);
        assert_eq!(row["last: OTHER"], 19);
        let expected = (0..20).filter(|i| i % 3 != 0).sum::<i32>() as f64 / 13.0;
        assert_eq!(row["mean: OTHER"], json!(expected));
    }

    fn rows() -> Vec<Row> {
        let mut out = Vec::new();
        let base = datetime!(2026-12-01 10:00 UTC);
        for i in 0..20i64 {
            let mut r = Row::new();
            let t = base + time::Duration::minutes(i * 7);
            r.insert("_time".into(), json!(t.format(&Rfc3339).unwrap()));
            r.insert("host".into(), json!(["a", "b", "c"][(i % 3) as usize]));
            r.insert("bytes".into(), json!((i * 10).to_string()));
            if i % 4 != 0 {
                r.insert("user".into(), json!(format!("u{}", i % 2)));
            }
            out.push(r);
        }
        out
    }

    fn run_on(q: &str, rows: Vec<Row>) -> Table {
        let ioc: IocMatcher = Arc::new(|v: &str| v == "u1");
        let ctx = Ctx {
            range: TimeRange {
                from: datetime!(2026-12-01 10:00 UTC),
                to: datetime!(2026-12-01 13:00 UTC),
            },
            ioc: Some(&ioc),
        };
        let q = parse(q).unwrap();
        let columns = event_columns(&rows);
        run(
            &q.commands,
            Table {
                columns,
                rows,
                span: None,
            },
            &ctx,
        )
        .unwrap()
    }

    #[test]
    fn stats_by_groups_and_names_columns() {
        let t = run_on(
            "| stats count, sum(bytes) as total, dc(user), values(user), min(bytes), max(host) by host",
            rows(),
        );
        assert_eq!(
            t.columns,
            [
                "host",
                "count",
                "total",
                "dc(user)",
                "values(user)",
                "min(bytes)",
                "max(host)"
            ]
        );
        assert_eq!(t.rows.len(), 3);
        let a = &t.rows[0];
        assert_eq!(a["host"], json!("a"));
        assert_eq!(a["count"], json!(7));
        assert_eq!(a["total"], json!(630));
        assert_eq!(a["values(user)"], json!(["u0", "u1"]));
        assert_eq!(a["min(bytes)"], json!(0));
        assert_eq!(a["max(host)"], json!("a"));
    }

    #[test]
    fn stats_without_rows_still_counts_zero() {
        let t = run_on("| stats count, avg(bytes)", Vec::new());
        assert_eq!(
            t.rows,
            vec![Row::from([
                ("count".into(), json!(0)),
                ("avg(bytes)".into(), Value::Null)
            ])]
        );
    }

    #[test]
    fn earliest_and_latest_follow_time_not_order() {
        let mut r = rows();
        r.reverse();
        let t = run_on(
            "| stats earliest(bytes) as first, latest(bytes) as last, latest(_time)",
            r,
        );
        assert_eq!(t.rows[0]["first"], json!("0"));
        assert_eq!(t.rows[0]["last"], json!("190"));
    }

    #[test]
    fn timechart_fills_the_range_and_counts_every_row() {
        let t = run_on("| timechart span=1h count by host", rows());
        assert_eq!(t.span, Some(3600));
        assert_eq!(t.columns, ["_time", "a", "b", "c"]);
        // 10:00, 11:00 and 12:00; the range end, 13:00, is exclusive.
        assert_eq!(t.rows.len(), 3);
        let total: i64 = t
            .rows
            .iter()
            .flat_map(|r| ["a", "b", "c"].map(|c| r[c].as_i64().unwrap()))
            .sum();
        assert_eq!(total, 20);
        assert_eq!(t.rows[2]["c"], json!(0));
        let limited = run_on("| timechart span=1h limit=1 count by host", rows());
        assert_eq!(limited.columns, ["_time", "a", "OTHER"]);
    }

    #[test]
    fn eval_where_sort_and_paging() {
        let t = run_on(
            "| eval kb = bytes / 1000 | where kb >= 0.1 | sort -kb | head 3 | table host, kb",
            rows(),
        );
        assert_eq!(t.columns, ["host", "kb"]);
        assert_eq!(
            t.rows.iter().map(|r| r["kb"].clone()).collect::<Vec<_>>(),
            [json!(0.19), json!(0.18), json!(0.17)]
        );
        let tail = run_on("| tail 2 | fields bytes", rows());
        assert_eq!(
            tail.rows
                .iter()
                .map(|r| r["bytes"].clone())
                .collect::<Vec<_>>(),
            [json!("190"), json!("180")]
        );
    }

    #[test]
    fn sort_puts_missing_values_last_both_ways() {
        for q in ["| sort user", "| sort -user"] {
            let t = run_on(q, rows());
            assert!(t.rows[..15].iter().all(|r| r.contains_key("user")), "{q}");
            assert!(t.rows[15..].iter().all(|r| !r.contains_key("user")), "{q}");
        }
    }

    #[test]
    fn rename_dedup_top_rare_and_lookup() {
        let t = run_on("| rename host as h | dedup h", rows());
        assert_eq!(t.rows.len(), 3);
        assert!(t.columns.contains(&"h".to_owned()) && !t.columns.contains(&"host".to_owned()));
        let top = run_on("| top 1 user", rows());
        assert_eq!(
            top.rows,
            vec![Row::from([
                ("user".into(), json!("u1")),
                ("count".into(), json!(10)),
                ("percent".into(), json!(66.6667)),
            ])]
        );
        let rare = run_on("| rare user", rows());
        assert_eq!(rare.rows[0]["user"], json!("u0"));
        let hits = run_on("| lookup ioc user | where ioc", rows());
        assert_eq!(hits.rows.len(), 10);
        assert!(hits.columns.contains(&"ioc".to_owned()));
    }

    #[test]
    fn fields_minus_removes_columns() {
        let t = run_on("| fields - bytes, user", rows());
        assert!(
            t.rows
                .iter()
                .all(|r| !r.contains_key("bytes") && !r.contains_key("user"))
        );
        assert_eq!(t.columns, ["_time", "host"]);
    }
}
