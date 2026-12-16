//! Property tests: the parser never panics and round-trips search
//! expressions, and the commands keep their invariants on random rows.

use crate::ast::{SearchExpr, SearchOp};
use crate::exec::{Ctx, Table, run};
use crate::parse::parse;
use proptest::prelude::*;
use secops_core::{QueryError, Row, TimeRange};
use serde_json::{Value, json};
use std::collections::HashSet;
use time::macros::datetime;

fn word() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "sshd", "fail*", "10.0.0.*", "root", "a.b", "x-y", "é", "*", "42",
    ])
    .prop_map(str::to_owned)
}

fn leaf() -> impl Strategy<Value = SearchExpr> {
    let op = prop::sample::select(vec![
        SearchOp::Eq,
        SearchOp::Ne,
        SearchOp::Lt,
        SearchOp::Le,
        SearchOp::Gt,
        SearchOp::Ge,
    ]);
    let value = prop_oneof![
        word(),
        Just("two words".to_owned()),
        Just("q\"uote".to_owned())
    ];
    prop_oneof![
        word().prop_map(SearchExpr::Word),
        prop::sample::select(vec!["failed password", "a|b", "", "OR"])
            .prop_map(|s| SearchExpr::Phrase(s.to_owned())),
        (
            prop::sample::select(vec!["host", "http.status", "src_ip"]),
            op,
            value
        )
            .prop_map(|(f, op, value)| SearchExpr::Field {
                field: f.to_owned(),
                op,
                value
            }),
    ]
}

fn search_expr() -> impl Strategy<Value = SearchExpr> {
    leaf().prop_recursive(4, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 2..4).prop_map(SearchExpr::And),
            prop::collection::vec(inner.clone(), 2..4).prop_map(SearchExpr::Or),
            inner.prop_map(|e| SearchExpr::Not(Box::new(e))),
        ]
    })
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn needs_quotes(s: &str) -> bool {
    s.is_empty()
        || s.chars()
            .any(|c| c.is_whitespace() || "()\"=<>!|".contains(c))
        || ["AND", "OR", "NOT"].contains(&s)
}

/// Writes a search expression back as query text.
fn render(e: &SearchExpr) -> String {
    let group = |child: &SearchExpr, wrap: bool| {
        if wrap {
            format!("({})", render(child))
        } else {
            render(child)
        }
    };
    match e {
        SearchExpr::Word(w) => w.clone(),
        SearchExpr::Phrase(p) => quote(p),
        SearchExpr::Field { field, op, value } => {
            let v = if needs_quotes(value) {
                quote(value)
            } else {
                value.clone()
            };
            format!("{field}{}{v}", op.as_str())
        }
        SearchExpr::And(all) => all
            .iter()
            .map(|c| group(c, matches!(c, SearchExpr::And(_) | SearchExpr::Or(_))))
            .collect::<Vec<_>>()
            .join(" "),
        SearchExpr::Or(any) => any
            .iter()
            .map(|c| group(c, matches!(c, SearchExpr::Or(_))))
            .collect::<Vec<_>>()
            .join(" OR "),
        SearchExpr::Not(inner) => {
            format!(
                "NOT {}",
                group(
                    inner,
                    matches!(**inner, SearchExpr::And(_) | SearchExpr::Or(_))
                )
            )
        }
    }
}

fn rows() -> impl Strategy<Value = Vec<Row>> {
    let row = (0..5i64, prop::option::of(0..4u8), 0..100i64).prop_map(|(minute, host, n)| {
        let mut r = Row::new();
        let t = datetime!(2026-12-01 00:00 UTC) + time::Duration::minutes(minute * 13);
        r.insert(
            "_time".into(),
            json!(
                t.format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            ),
        );
        if let Some(h) = host {
            r.insert("host".into(), json!(format!("h{h}")));
        }
        r.insert("n".into(), json!(n.to_string()));
        r
    });
    prop::collection::vec(row, 0..60)
}

fn run_on(query: &str, rows: Vec<Row>) -> Table {
    let ctx = Ctx {
        range: TimeRange {
            from: datetime!(2026-12-01 00:00 UTC),
            to: datetime!(2026-12-01 01:00 UTC),
        },
        ioc: None,
    };
    let q = parse(query).unwrap();
    run(
        &q.commands,
        Table {
            columns: Vec::new(),
            rows,
            span: None,
        },
        &ctx,
    )
    .unwrap()
}

proptest! {
    #[test]
    fn parse_never_panics_and_offsets_stay_in_the_text(q in "\\PC{0,40}") {
        if let Err(QueryError::Syntax { at, .. }) = parse(&q) {
            prop_assert!(at <= q.len());
            prop_assert!(q.is_char_boundary(at));
        }
    }

    #[test]
    fn parse_survives_query_like_noise(
        parts in prop::collection::vec(prop::sample::select(vec![
            "a", "x=1", "(", ")", "|", "\"", "OR", "NOT", "AND", "stats", "count", "by", "where",
            "eval", "=", ",", "-", "head", "5", "'f'", "timechart", "span=1h", "earliest=-1h", " ",
        ]), 0..16)
    ) {
        let q = parts.join(" ");
        if let Err(QueryError::Syntax { at, .. }) = parse(&q) {
            prop_assert!(at <= q.len());
        }
    }

    #[test]
    fn search_expressions_round_trip(e in search_expr()) {
        let text = render(&e);
        let parsed = parse(&text).map_err(|err| TestCaseError::fail(format!("{text}: {err:?}")))?;
        prop_assert_eq!(parsed.search, Some(e), "{}", text);
    }

    #[test]
    fn head_never_returns_more_than_n(rows in rows(), n in 0usize..80) {
        let total = rows.len();
        let t = run_on(&format!("| head {n}"), rows);
        prop_assert_eq!(t.rows.len(), n.min(total));
    }

    #[test]
    fn stats_count_by_sums_to_the_rows_having_the_field(rows in rows()) {
        let with_host = rows.iter().filter(|r| r.contains_key("host")).count() as u64;
        let total = rows.len() as u64;
        let by = run_on("| stats count by host", rows.clone());
        let sum: u64 = by.rows.iter().map(|r| r["count"].as_u64().unwrap()).sum();
        prop_assert_eq!(sum, with_host);
        let all = run_on("| stats count", rows);
        prop_assert_eq!(all.rows[0]["count"].as_u64(), Some(total));
    }

    #[test]
    fn timechart_counts_every_row_once(rows in rows()) {
        let total = rows.len() as i64;
        let t = run_on("| timechart span=10m count", rows);
        let sum: i64 = t.rows.iter().map(|r| r["count"].as_i64().unwrap()).sum();
        prop_assert_eq!(sum, total);
    }

    #[test]
    fn dedup_keeps_one_row_per_value_and_sort_orders(rows in rows()) {
        let distinct: HashSet<Value> = rows.iter().filter_map(|r| r.get("host").cloned()).collect();
        let t = run_on("| dedup host", rows.clone());
        prop_assert_eq!(t.rows.len(), distinct.len());
        let sorted = run_on("| sort -n", rows);
        let ns: Vec<f64> = sorted.rows.iter().map(|r| r["n"].as_str().unwrap().parse().unwrap()).collect();
        prop_assert!(ns.windows(2).all(|w| w[0] >= w[1]));
    }

    #[test]
    fn top_percentages_sum_to_about_100(rows in rows()) {
        let t = run_on("| top 100 host", rows);
        if !t.rows.is_empty() {
            let pct: f64 = t.rows.iter().map(|r| r["percent"].as_f64().unwrap()).sum();
            prop_assert!((pct - 100.0).abs() < 0.01, "{}", pct);
        }
    }
}
