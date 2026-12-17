//! Exact running aggregates. A group owns counters and values, never its input rows.

use crate::ast::{Agg, AggFunc};
use crate::eval::{num_of, num_value, text_of};
use crate::exec::{Budget, row_time, value_cost};
use secops_core::{QueryError, Row};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};

/// SPL returns at most the lexicographically first 100 distinct values.
const MAX_VALUES: usize = 100;

pub(crate) enum Acc {
    Count(u64),
    Numbers {
        sum: f64,
        count: u64,
    },
    Distinct(HashSet<String>),
    Values(BTreeSet<String>),
    // A late non-number switches the entire comparison to lexical order.
    Extreme {
        number: Option<f64>,
        text: Option<String>,
        numeric: bool,
    },
    // The row ordinal breaks ties when chart series are folded into OTHER.
    Timed(Option<((i64, u64), Value)>),
}

impl Acc {
    pub fn group(aggs: &[Agg], budget: &mut Budget) -> Result<Vec<Self>, QueryError> {
        budget.charge(96 + aggs.len() * size_of::<Self>())?;
        Ok(aggs
            .iter()
            .map(|a| match a.func {
                AggFunc::Count => Self::Count(0),
                AggFunc::Dc => Self::Distinct(HashSet::new()),
                AggFunc::Values => Self::Values(BTreeSet::new()),
                AggFunc::Avg | AggFunc::Sum => Self::Numbers { sum: 0.0, count: 0 },
                AggFunc::Earliest | AggFunc::Latest => Self::Timed(None),
                AggFunc::Min | AggFunc::Max => Self::Extreme {
                    number: None,
                    text: None,
                    numeric: true,
                },
            })
            .collect())
    }

    pub fn observe(
        group: &mut [Self],
        aggs: &[Agg],
        row: &Row,
        ordinal: u64,
        budget: &mut Budget,
    ) -> Result<(), QueryError> {
        for (acc, a) in group.iter_mut().zip(aggs) {
            if a.func == AggFunc::Count && a.field.is_none() {
                if let Self::Count(n) = acc {
                    *n += 1;
                }
                continue;
            }
            let Some(v) = row
                .get(a.field.as_deref().unwrap_or("_time"))
                .filter(|v| !v.is_null())
            else {
                continue;
            };
            match acc {
                Self::Count(n) => *n += 1,
                Self::Numbers { sum, count } => {
                    if let Some(x) = num_of(v) {
                        *sum += x;
                        *count += 1;
                    }
                }
                Self::Distinct(set) => {
                    if let Some(s) = text_of(v) {
                        let cost = 80 + s.len();
                        if set.insert(s) {
                            budget.charge(cost)?;
                        }
                    }
                }
                Self::Values(set) => {
                    if let Some(s) = text_of(v) {
                        let cost = 80 + s.len();
                        if set.insert(s) {
                            if set.len() > MAX_VALUES
                                && let Some(drop) = set.pop_last()
                            {
                                budget.release(80 + drop.len());
                            }
                            budget.charge(cost)?;
                        }
                    }
                }
                Self::Extreme {
                    number,
                    text,
                    numeric,
                } => {
                    let x = num_of(v);
                    *numeric &= x.is_some();
                    if let Some(n) = x
                        && better(number.as_ref(), &n, a.func)
                    {
                        *number = Some(n);
                    }
                    if let Some(s) = text_of(v)
                        && better(text.as_ref(), &s, a.func)
                    {
                        budget.release(text.as_ref().map_or(0, String::len));
                        budget.charge(s.len())?;
                        *text = Some(s);
                    }
                }
                Self::Timed(best) => {
                    if let Some(time) = row_time(row) {
                        let order = (time, ordinal);
                        if better(best.as_ref().map(|t| &t.0), &order, a.func) {
                            if let Some((_, old)) = best {
                                budget.release(value_cost(old));
                            }
                            budget.charge(value_cost(v))?;
                            *best = Some((order, v.clone()));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Merge disjoint series, including distinct values shared by several series.
    pub fn merge(&mut self, other: Self, func: AggFunc) {
        match (self, other) {
            (Self::Count(n), Self::Count(m)) => *n += m,
            (Self::Numbers { sum, count }, Self::Numbers { sum: s, count: c }) => {
                *sum += s;
                *count += c;
            }
            (Self::Distinct(set), Self::Distinct(items)) => set.extend(items),
            (Self::Values(set), Self::Values(items)) => {
                set.extend(items);
                while set.len() > MAX_VALUES {
                    set.pop_last();
                }
            }
            (
                Self::Extreme {
                    number,
                    text,
                    numeric,
                },
                Self::Extreme {
                    number: x,
                    text: s,
                    numeric: all,
                },
            ) => {
                *numeric &= all;
                if let Some(x) = x
                    && better(number.as_ref(), &x, func)
                {
                    *number = Some(x);
                }
                if let Some(s) = s
                    && better(text.as_ref(), &s, func)
                {
                    *text = Some(s);
                }
            }
            (Self::Timed(best), Self::Timed(Some((order, v)))) => {
                if better(best.as_ref().map(|t| &t.0), &order, func) {
                    *best = Some((order, v));
                }
            }
            (Self::Timed(_), Self::Timed(None)) => {}
            _ => unreachable!("chart cells use the same aggregate list"),
        }
    }

    pub fn finish(self, func: AggFunc) -> Value {
        match self {
            Self::Count(n) => n.into(),
            Self::Numbers { count: 0, .. } => Value::Null,
            Self::Numbers { sum, count } if func == AggFunc::Avg => num_value(sum / count as f64),
            Self::Numbers { sum, .. } => num_value(sum),
            Self::Distinct(set) => Value::from(set.len()),
            Self::Values(set) => Value::Array(set.into_iter().map(Value::String).collect()),
            Self::Extreme {
                numeric: true,
                number,
                ..
            } => number.map_or(Value::Null, num_value),
            Self::Extreme { text, .. } => text.map_or(Value::Null, Value::String),
            Self::Timed(best) => best.map_or(Value::Null, |(_, v)| v),
        }
    }
}

fn better<T: PartialOrd>(old: Option<&T>, new: &T, func: AggFunc) -> bool {
    let want = match func {
        AggFunc::Min | AggFunc::Earliest => Ordering::Less,
        _ => Ordering::Greater,
    };
    old.is_none_or(|prev| new.partial_cmp(prev) == Some(want))
}
