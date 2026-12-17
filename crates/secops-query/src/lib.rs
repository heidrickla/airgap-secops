//! secops-query: the airgap-secops pipe language, in the style of SPL.
//!
//! ```text
//! sshd action=login_failure user=root earliest=-24h
//! | stats count, dc(src_ip) as sources by host
//! | where count > 20
//! | sort -count
//! | head 10
//! ```
//!
//! The search stage lowers to a [`secops_store::Filter`]; the store answers what
//! its index can and checks the rest per event. Commands consume a row at
//! a time and retain only their working state. [`QueryEngineImpl`] implements [`secops_core::QueryEngine`].

mod aggregate;
pub mod ast;
mod eval;
mod exec;
mod lex;
mod parse;
#[cfg(test)]
mod props;
pub mod traffic;

pub use ast::*;
pub use eval::{GeoIpFn, cidr_contains, set_geoip};
pub use exec::{IocMatcher, event_row};
pub use parse::{parse, parse_span, parse_time_spec};

use secops_core::{QueryEngine, QueryError, QueryResult, TimeRange};
use secops_store::{CmpOp, Filter, Store};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};

/// Default cap on events a piped query reads before its commands run.
pub const DEFAULT_MAX_SCAN: u64 = 2_000_000;
/// Rows the field sidebar summarizes.
pub const FIELDS_SAMPLE: usize = 10_000;

impl Query {
    /// The search stage as a store filter.
    pub fn filter(&self) -> Filter {
        self.search.as_ref().map_or(Filter::All, lower)
    }

    /// The range to search: `range` with `earliest=` and `latest=` replacing
    /// its ends, resolved against `now`.
    pub fn time_range(&self, range: TimeRange, now: OffsetDateTime) -> TimeRange {
        TimeRange {
            from: self.earliest.map_or(range.from, |s| resolve_time(s, now)),
            to: self.latest.map_or(range.to, |s| resolve_time(s, now)),
        }
    }
}

/// Lowers a search expression to the store's filter.
pub fn lower(e: &SearchExpr) -> Filter {
    match e {
        SearchExpr::Word(w) if w == "*" => Filter::All,
        SearchExpr::Word(w) | SearchExpr::Phrase(w) => Filter::Text(w.clone()),
        SearchExpr::Field { field, op, value } => match op {
            SearchOp::Eq => Filter::eq(field, value),
            SearchOp::Ne => Filter::ne(field, value),
            SearchOp::Lt => Filter::cmp(field, CmpOp::Lt, value),
            SearchOp::Le => Filter::cmp(field, CmpOp::Le, value),
            SearchOp::Gt => Filter::cmp(field, CmpOp::Gt, value),
            SearchOp::Ge => Filter::cmp(field, CmpOp::Ge, value),
        },
        SearchExpr::And(all) => Filter::And(all.iter().map(lower).collect()),
        SearchExpr::Or(any) => Filter::Or(any.iter().map(lower).collect()),
        SearchExpr::Not(inner) => Filter::not(lower(inner)),
    }
}

/// Resolves a time bound against `now`, in UTC. Snapping to a week goes back
/// to Sunday, as SPL's `@w` does.
pub fn resolve_time(spec: TimeSpec, now: OffsetDateTime) -> OffsetDateTime {
    let earliest = PrimitiveDateTime::MIN.assume_utc();
    let latest = PrimitiveDateTime::MAX.assume_utc();
    match spec {
        TimeSpec::Now => now,
        TimeSpec::Absolute(t) => t,
        TimeSpec::Relative { seconds, snap } => {
            let t = now
                .to_offset(UtcOffset::UTC)
                .checked_add(Duration::seconds(seconds))
                .unwrap_or(if seconds < 0 { earliest } else { latest });
            let Some(unit) = snap else { return t };
            let secs = t.unix_timestamp();
            let snapped = match unit {
                TimeUnit::Week => {
                    let day = secs - secs.rem_euclid(86_400);
                    let back = i64::from(t.weekday().number_days_from_sunday());
                    day - back * 86_400
                }
                other => secs - secs.rem_euclid(other.seconds()),
            };
            OffsetDateTime::from_unix_timestamp(snapped).unwrap_or(t)
        }
    }
}

/// One field in the search sidebar: how many rows have it and its commonest values.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldSummary {
    pub name: String,
    pub count: u64,
    pub top: Vec<ValueCount>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ValueCount {
    pub value: String,
    pub count: u64,
}

/// Runs queries over a [`Store`].
pub struct QueryEngineImpl {
    store: Arc<Store>,
    ioc: RwLock<Option<IocMatcher>>,
    max_scan: u64,
    scans: Slots,
}

/// Keep simultaneous dashboard panels and automatic jobs from multiplying
/// the scan buffer and group budget. Small plain searches stay independent.
#[derive(Default)]
struct Slots {
    busy: Mutex<usize>,
    ready: Condvar,
}

struct Slot<'a>(&'a Slots);

impl Slots {
    fn enter(&self) -> Slot<'_> {
        let n = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        let mut available = self
            .ready
            .wait_while(n, |x| *x >= 2)
            .unwrap_or_else(|e| e.into_inner());
        *available += 1;
        Slot(self)
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.0.ready.notify_one();
    }
}

fn storage(e: secops_store::StoreError) -> QueryError {
    QueryError::Storage(e.to_string())
}

impl QueryEngineImpl {
    pub fn new(store: Arc<Store>) -> Self {
        QueryEngineImpl {
            store,
            ioc: RwLock::new(None),
            max_scan: DEFAULT_MAX_SCAN,
            scans: Slots::default(),
        }
    }

    /// Caps the events a piped query reads; hitting it marks the result truncated.
    pub fn with_max_scan(mut self, max_scan: u64) -> Self {
        self.max_scan = max_scan.max(1);
        self
    }

    /// Sets the callback `lookup ioc <field>` asks. secops-intel provides it.
    pub fn set_ioc_matcher(&self, matcher: IocMatcher) {
        *self.ioc.write().unwrap_or_else(|e| e.into_inner()) = Some(matcher);
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// [`QueryEngine::run`] with an explicit "now" for relative times.
    pub fn run_at(
        &self,
        query: &str,
        range: TimeRange,
        limit: usize,
        now: OffsetDateTime,
    ) -> Result<QueryResult, QueryError> {
        let q = parse(query)?;
        let range = q.time_range(range, now);
        let filter = q.filter();

        if q.commands.is_empty() {
            // Count matches in the index where possible, then convert only
            // the requested events. Never hold both events and result rows.
            let _slot = (limit > 1_000).then(|| self.scans.enter());
            let matched = self.store.count(&filter, range).map_err(storage)?;
            let mut rows = Vec::new();
            let mut budget = exec::Budget::new();
            let mut status = Ok(());
            self.store
                .scan_limit(&filter, range, limit as u64, &mut |event| {
                    let row = event_row(&event);
                    status = budget.retain_row(&row);
                    if status.is_err() {
                        return false;
                    }
                    rows.push(row);
                    true
                })
                .map_err(storage)?;
            status?;
            return Ok(QueryResult {
                columns: exec::event_columns(&rows),
                truncated: matched > rows.len() as u64,
                rows,
                matched,
                series_span_secs: None,
            });
        }
        let [result] = self.pipelines(&filter, range, [(&q.commands, limit)])?;
        Ok(result)
    }

    /// Run up to four aggregations over one snapshot of the same events.
    /// The search and range belong to the whole set. Panels supply only the
    /// piped commands so one panel cannot silently change another's input.
    pub fn panels<const N: usize>(
        &self,
        search: &str,
        range: TimeRange,
        panels: [(&str, usize); N],
    ) -> Result<[QueryResult; N], QueryError> {
        let base = parse(search)?;
        if N == 0 || N > 4 || !base.commands.is_empty() {
            return Err(QueryError::Unknown(
                "expected a search and 1 to 4 panels".into(),
            ));
        }
        let queries = panels
            .iter()
            .map(|(pipe, _)| parse(pipe))
            .collect::<Result<Vec<_>, _>>()?;
        if queries.iter().any(|q| {
            q.search.is_some()
                || q.earliest.is_some()
                || q.latest.is_some()
                || q.commands.is_empty()
        }) {
            return Err(QueryError::Unknown(
                "expected only piped commands for each panel".into(),
            ));
        }
        self.pipelines(
            &base.filter(),
            base.time_range(range, OffsetDateTime::now_utc()),
            std::array::from_fn(|i| (queries[i].commands.as_slice(), panels[i].1)),
        )
    }

    fn pipelines<const N: usize>(
        &self,
        filter: &Filter,
        range: TimeRange,
        panels: [(&[Command], usize); N],
    ) -> Result<[QueryResult; N], QueryError> {
        let ioc = self.ioc.read().unwrap_or_else(|e| e.into_inner()).clone();
        let ctx = exec::Ctx {
            range,
            ioc: ioc.as_ref(),
        };
        let mut phases = panels
            .iter()
            .map(|(cmds, limit)| exec::Phase::new(cmds, &ctx, *limit))
            .collect::<Result<Vec<_>, _>>()?;
        let mut schema = exec::Schema::default();
        let mut status = Ok(());
        let _slot = self.scans.enter();
        let matched = self
            .store
            .scan_limit(filter, range, self.max_scan, &mut |e| {
                let row = event_row(&e);
                schema.observe(&row);
                // Hand ownership to the last panel. Earlier aggregates can
                // share the original without retaining it.
                let (last, others) = phases.split_last_mut().expect("at least one panel");
                status = others
                    .iter_mut()
                    .try_for_each(|phase| phase.push_row(std::borrow::Cow::Borrowed(&row)))
                    .and_then(|()| last.push(row));
                status.is_ok()
            })
            .map_err(storage)?;
        status?;
        let columns = schema.columns();
        let mut results = std::array::from_fn(|_| QueryResult::default());
        for ((result, phase), (_, limit)) in results.iter_mut().zip(phases).zip(panels) {
            let mut t = exec::complete(phase, columns.clone(), None)?;
            let truncated = matched >= self.max_scan || t.rows.len() > limit;
            t.rows.truncate(limit);
            *result = QueryResult {
                columns: t.columns,
                rows: t.rows,
                matched,
                truncated,
                series_span_secs: t.span,
            };
        }
        Ok(results)
    }

    /// The field sidebar for a query: every field in the first
    /// [`FIELDS_SAMPLE`] result rows with its row count and ten commonest
    /// values, most common fields first. `_id`, `_time` and `message` are left
    /// out as they are unique per event.
    pub fn fields_summary(
        &self,
        query: &str,
        range: TimeRange,
    ) -> Result<Vec<FieldSummary>, QueryError> {
        let result = self.run(query, range, FIELDS_SAMPLE)?;
        let mut per_field: BTreeMap<String, HashMap<String, u64>> = BTreeMap::new();
        for row in &result.rows {
            for (name, value) in row {
                if matches!(name.as_str(), "_id" | "_time" | "message") {
                    continue;
                }
                let Some(text) = eval::text_of(value) else {
                    continue;
                };
                *per_field
                    .entry(name.clone())
                    .or_default()
                    .entry(text)
                    .or_default() += 1;
            }
        }
        let mut out: Vec<FieldSummary> = per_field
            .into_iter()
            .map(|(name, values)| {
                let count = values.values().sum();
                let mut top: Vec<ValueCount> = values
                    .into_iter()
                    .map(|(value, count)| ValueCount { value, count })
                    .collect();
                top.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
                top.truncate(10);
                FieldSummary { name, count, top }
            })
            .collect();
        out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }
}

impl QueryEngine for QueryEngineImpl {
    fn run(&self, query: &str, range: TimeRange, limit: usize) -> Result<QueryResult, QueryError> {
        self.run_at(query, range, limit, OffsetDateTime::now_utc())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn third_heavy_query_waits_for_a_released_slot() {
        let slots = Slots::default();
        let a = slots.enter();
        let b = slots.enter();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                tx.send("starting").unwrap();
                let _c = slots.enter();
                tx.send("admitted").unwrap();
            });
            assert_eq!(rx.recv().unwrap(), "starting");
            assert!(
                rx.recv_timeout(std::time::Duration::from_millis(50))
                    .is_err()
            );
            drop(a);
            assert_eq!(
                rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
                "admitted"
            );
            drop(b);
        });
        assert_eq!(*slots.busy.lock().unwrap(), 0);
    }

    #[test]
    fn relative_times_offset_and_snap() {
        let now = datetime!(2026-12-15 13:45:30 UTC); // a Tuesday
        let r = |s: &str| resolve_time(parse_time_spec(s).unwrap(), now);
        assert_eq!(r("-24h"), datetime!(2026-12-14 13:45:30 UTC));
        assert_eq!(r("-1d@d"), datetime!(2026-12-14 00:00 UTC));
        assert_eq!(r("@h"), datetime!(2026-12-15 13:00 UTC));
        assert_eq!(r("@w"), datetime!(2026-12-13 00:00 UTC));
        assert_eq!(r("+15m"), datetime!(2026-12-15 14:00:30 UTC));
        assert_eq!(r("now"), now);
    }

    #[test]
    fn earliest_and_latest_replace_the_range() {
        let now = datetime!(2026-12-15 12:00 UTC);
        let q = parse("x earliest=-2h latest=-1h").unwrap();
        let given = TimeRange {
            from: datetime!(2026-01-01 0:00 UTC),
            to: now,
        };
        let r = q.time_range(given, now);
        assert_eq!(r.from, datetime!(2026-12-15 10:00 UTC));
        assert_eq!(r.to, datetime!(2026-12-15 11:00 UTC));
        assert_eq!(parse("x").unwrap().time_range(given, now), given);
    }

    #[test]
    fn lowering_maps_each_search_form() {
        let q = parse(r#"* NOT host=web* user!=root n>5 "a b" OR c"#).unwrap();
        assert_eq!(
            q.filter(),
            Filter::Or(vec![
                Filter::And(vec![
                    Filter::All,
                    Filter::not(Filter::eq("host", "web*")),
                    Filter::ne("user", "root"),
                    Filter::cmp("n", CmpOp::Gt, "5"),
                    Filter::text("a b"),
                ]),
                Filter::text("c"),
            ])
        );
        assert_eq!(parse("").unwrap().filter(), Filter::All);
    }
}
