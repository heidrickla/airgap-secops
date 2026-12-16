//! Running the piped commands over rows.

use crate::ast::{Agg, AggFunc, Command, SortKey};
use crate::eval::{compare, eval, num_of, num_value, text_of, truthy};
use secops_core::{Event, QueryError, Row, TimeRange};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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

/// `values()` keeps at most this many distinct values, as SPL does.
const MAX_VALUES: usize = 100;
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

pub fn event_columns(rows: &[Row]) -> Vec<String> {
    EVENT_COLUMNS
        .iter()
        .filter(|c| rows.iter().any(|r| r.contains_key(**c)))
        .map(|c| (*c).to_owned())
        .collect()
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

pub fn run(commands: &[Command], mut t: Table, ctx: &Ctx<'_>) -> Result<Table, QueryError> {
    for cmd in commands {
        t = step(cmd, t, ctx)?;
    }
    Ok(t)
}

fn add_column(columns: &mut Vec<String>, name: &str) {
    if !columns.iter().any(|c| c == name) {
        columns.push(name.to_owned());
    }
}

fn step(cmd: &Command, mut t: Table, ctx: &Ctx<'_>) -> Result<Table, QueryError> {
    match cmd {
        Command::Where(e) => t.rows.retain(|r| truthy(&eval(e, r))),
        Command::Eval(assignments) => {
            for row in &mut t.rows {
                for (name, e) in assignments {
                    match eval(e, row) {
                        Value::Null => row.remove(name),
                        v => row.insert(name.clone(), v),
                    };
                }
            }
            for (name, _) in assignments {
                add_column(&mut t.columns, name);
            }
        }
        Command::Stats { aggs, by } => {
            t = Table {
                columns: by
                    .iter()
                    .chain(aggs.iter().map(|a| &a.name))
                    .cloned()
                    .collect(),
                rows: stats(&t.rows, aggs, by),
                span: None,
            };
        }
        Command::Timechart {
            span,
            aggs,
            by,
            limit,
        } => t = timechart(&t.rows, *span, aggs, by.as_deref(), *limit, ctx.range),
        Command::Sort { keys, limit } => {
            t.rows.sort_by(|a, b| sort_order(a, b, keys));
            if let Some(n) = limit {
                t.rows.truncate(*n);
            }
        }
        Command::Head(n) => t.rows.truncate(*n),
        Command::Tail(n) => {
            // Like SPL: the last n rows, last first.
            let keep = t.rows.len().saturating_sub(*n);
            t.rows.drain(..keep);
            t.rows.reverse();
        }
        Command::Table(fields) => {
            for row in &mut t.rows {
                row.retain(|k, _| fields.contains(k));
            }
            t.columns = fields.clone();
        }
        Command::Fields { remove, fields } => {
            for row in &mut t.rows {
                row.retain(|k, _| fields.contains(k) != *remove);
            }
            if *remove {
                t.columns.retain(|c| !fields.contains(c));
            } else {
                t.columns = fields.clone();
            }
        }
        Command::Rename(pairs) => {
            for row in &mut t.rows {
                for (from, to) in pairs {
                    if let Some(v) = row.remove(from) {
                        row.insert(to.clone(), v);
                    }
                }
            }
            for (from, to) in pairs {
                for c in &mut t.columns {
                    if c == from {
                        c.clone_from(to);
                    }
                }
            }
        }
        Command::Dedup(fields) => {
            let mut seen = HashSet::new();
            t.rows
                .retain(|r| key_of(r, fields).is_some_and(|k| seen.insert(k)));
        }
        Command::Top { n, fields, rare } => {
            t = Table {
                columns: fields
                    .iter()
                    .cloned()
                    .chain(["count".into(), "percent".into()])
                    .collect(),
                rows: top(&t.rows, fields, *n, *rare),
                span: None,
            };
        }
        Command::LookupIoc { field } => {
            let Some(is_ioc) = ctx.ioc else {
                return Err(QueryError::Unknown(
                    "lookup ioc (no IOC source is set on the query engine)".into(),
                ));
            };
            for row in &mut t.rows {
                let hit = row.get(field).and_then(text_of).is_some_and(|v| is_ioc(&v));
                let before = row.get("ioc").is_some_and(truthy);
                row.insert("ioc".into(), Value::Bool(before || hit));
            }
            add_column(&mut t.columns, "ioc");
        }
    }
    Ok(t)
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

fn stats(rows: &[Row], aggs: &[Agg], by: &[String]) -> Vec<Row> {
    let mut groups: BTreeMap<Vec<String>, Vec<usize>> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        // As in SPL, rows missing a by-field are left out.
        if let Some(k) = key_of(r, by) {
            groups.entry(k).or_default().push(i);
        }
    }
    if by.is_empty() && groups.is_empty() {
        groups.insert(Vec::new(), Vec::new());
    }
    groups
        .into_iter()
        .map(|(key, members)| {
            let mut out = Row::new();
            for (f, v) in by.iter().zip(key) {
                out.insert(f.clone(), Value::String(v));
            }
            for a in aggs {
                out.insert(a.name.clone(), aggregate(a, rows, &members));
            }
            out
        })
        .collect()
}

/// One aggregation over the rows at `members`.
fn aggregate(agg: &Agg, rows: &[Row], members: &[usize]) -> Value {
    let values = || {
        members.iter().filter_map(|&i| match &agg.field {
            Some(f) => rows[i].get(f).filter(|v| !v.is_null()),
            None => None,
        })
    };
    match agg.func {
        AggFunc::Count => match agg.field {
            None => Value::from(members.len()),
            Some(_) => Value::from(values().count()),
        },
        AggFunc::Dc => Value::from(values().filter_map(text_of).collect::<HashSet<_>>().len()),
        AggFunc::Sum => {
            let nums: Vec<f64> = values().filter_map(num_of).collect();
            if nums.is_empty() {
                Value::Null
            } else {
                num_value(nums.iter().sum())
            }
        }
        AggFunc::Avg => {
            let nums: Vec<f64> = values().filter_map(num_of).collect();
            if nums.is_empty() {
                Value::Null
            } else {
                num_value(nums.iter().sum::<f64>() / nums.len() as f64)
            }
        }
        AggFunc::Min | AggFunc::Max => {
            let want = if agg.func == AggFunc::Min {
                Ordering::Less
            } else {
                Ordering::Greater
            };
            let all: Vec<&Value> = values().collect();
            // Numeric when every value is a number, otherwise by text, as SPL does.
            if all.iter().all(|v| num_of(v).is_some()) {
                all.iter()
                    .filter_map(|v| num_of(v))
                    .reduce(|a, b| {
                        if b.partial_cmp(&a) == Some(want) {
                            b
                        } else {
                            a
                        }
                    })
                    .map_or(Value::Null, num_value)
            } else {
                all.iter()
                    .filter_map(|v| text_of(v))
                    .reduce(|a, b| if b.cmp(&a) == want { b } else { a })
                    .map_or(Value::Null, Value::String)
            }
        }
        AggFunc::Values => Value::Array(
            values()
                .filter_map(text_of)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(MAX_VALUES)
                .map(Value::String)
                .collect(),
        ),
        AggFunc::Earliest | AggFunc::Latest => {
            let field = agg.field.as_deref().unwrap_or("_time");
            let timed = members.iter().filter_map(|&i| {
                Some((
                    row_time(&rows[i])?,
                    rows[i].get(field).filter(|v| !v.is_null())?,
                ))
            });
            let pick = if agg.func == AggFunc::Earliest {
                timed.min_by_key(|(t, _)| *t)
            } else {
                timed.max_by_key(|(t, _)| *t)
            };
            pick.map_or(Value::Null, |(_, v)| v.clone())
        }
    }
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

fn timechart(
    rows: &[Row],
    span: Option<i64>,
    aggs: &[Agg],
    by: Option<&str>,
    limit: usize,
    range: TimeRange,
) -> Table {
    let span = span.unwrap_or_else(|| auto_span(range));
    let span_us = span * 1_000_000;
    let bucket_of = |us: i64| us.div_euclid(span_us) * span_us;

    // Series per by-value; beyond `limit` the smallest are folded into OTHER.
    let series_of: Vec<Option<String>> = rows
        .iter()
        .map(|r| by.map(|f| r.get(f).and_then(text_of).unwrap_or_else(|| "NULL".into())))
        .collect();
    let mut totals: HashMap<&str, usize> = HashMap::new();
    for s in series_of.iter().flatten() {
        *totals.entry(s.as_str()).or_default() += 1;
    }
    let mut ranked: Vec<(&str, usize)> = totals.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let kept: HashSet<&str> = ranked.iter().take(limit).map(|(s, _)| *s).collect();
    let folded = ranked.len() > kept.len();

    let mut cells: BTreeMap<i64, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        let Some(t) = row_time(r) else { continue };
        let series = match &series_of[i] {
            None => String::new(),
            Some(s) if kept.contains(s.as_str()) => s.clone(),
            Some(_) => "OTHER".into(),
        };
        cells
            .entry(bucket_of(t))
            .or_default()
            .entry(series)
            .or_default()
            .push(i);
    }

    let mut series: Vec<String> = match by {
        None => vec![String::new()],
        Some(_) => {
            let mut s: Vec<String> = kept.iter().map(|s| (*s).to_owned()).collect();
            s.sort();
            if folded {
                s.push("OTHER".into());
            }
            s
        }
    };
    series.dedup();
    let column = |agg: &Agg, s: &str| match (by, aggs.len()) {
        (None, _) => agg.name.clone(),
        (Some(_), 1) => s.to_owned(),
        (Some(_), _) => format!("{}: {s}", agg.name),
    };

    let first = bucket_of((range.from.unix_timestamp_nanos() / 1000) as i64);
    // The range end is exclusive, so its own bucket is filled only if it starts earlier.
    let last = bucket_of((range.to.unix_timestamp_nanos() / 1000) as i64 - 1);
    let fill = last >= first && (last - first) / span_us < MAX_FILLED_BUCKETS;
    let buckets: Vec<i64> = if fill {
        let mut b: BTreeSet<i64> = (0..=(last - first) / span_us)
            .map(|k| first + k * span_us)
            .collect();
        b.extend(cells.keys());
        b.into_iter().collect()
    } else {
        cells.keys().copied().collect()
    };

    let empty = BTreeMap::new();
    let mut out = Vec::with_capacity(buckets.len());
    for b in buckets {
        let in_bucket = cells.get(&b).unwrap_or(&empty);
        let mut row = Row::new();
        row.insert("_time".into(), format_micros(b));
        for s in &series {
            let members = in_bucket.get(s).map_or(&[][..], Vec::as_slice);
            for agg in aggs {
                let v = match agg.func {
                    AggFunc::Count | AggFunc::Dc if members.is_empty() => Value::from(0),
                    _ if members.is_empty() => Value::Null,
                    _ => aggregate(agg, rows, members),
                };
                row.insert(column(agg, s), v);
            }
        }
        out.push(row);
    }
    let mut columns = vec!["_time".to_owned()];
    for s in &series {
        for agg in aggs {
            columns.push(column(agg, s));
        }
    }
    Table {
        columns,
        rows: out,
        span: Some(span),
    }
}

fn top(rows: &[Row], fields: &[String], n: usize, rare: bool) -> Vec<Row> {
    let mut counts: HashMap<Vec<String>, u64> = HashMap::new();
    for r in rows {
        if let Some(k) = key_of(r, fields) {
            *counts.entry(k).or_default() += 1;
        }
    }
    let total: u64 = counts.values().sum();
    let mut ranked: Vec<(Vec<String>, u64)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| {
        let by_count = if rare { a.1.cmp(&b.1) } else { b.1.cmp(&a.1) };
        by_count.then_with(|| a.0.cmp(&b.0))
    });
    ranked
        .into_iter()
        .take(n)
        .map(|(key, count)| {
            let mut row = Row::new();
            for (f, v) in fields.iter().zip(key) {
                row.insert(f.clone(), Value::String(v));
            }
            row.insert("count".into(), Value::from(count));
            let pct = count as f64 * 100.0 / total as f64;
            row.insert(
                "percent".into(),
                num_value((pct * 10_000.0).round() / 10_000.0),
            );
            row
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse;
    use serde_json::json;
    use time::macros::datetime;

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
