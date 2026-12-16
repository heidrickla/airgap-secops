//! Numbers for the overview page and `GET /api/kpis`.

use crate::Result;
use crate::model::*;
use rusqlite::Connection;
use secops_core::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kpis {
    /// Mean minutes from open to first response; null when there is no data.
    pub mtta_minutes: Option<f64>,
    pub mttr_minutes: Option<f64>,
    /// `true_positive`, `false_positive`, `benign`, always all three keys.
    pub closed_by_outcome: BTreeMap<String, u64>,
    /// One entry per day of the window, oldest first, zero days included.
    pub opened_per_day: Vec<DayCount>,
}

/// The incident part of `GET /api/overview`; MTTA and MTTR cover 30 days.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentOverview {
    pub open_by_severity: BTreeMap<String, u64>,
    pub overdue: u64,
    pub mtta_minutes: Option<f64>,
    pub mttr_minutes: Option<f64>,
}

struct Slim {
    status: String,
    severity: String,
    opened: i64,
    due: i64,
    closed: Option<i64>,
    acknowledged: Option<i64>,
}

fn slim_rows(conn: &Connection, caller: &Caller) -> Result<Vec<Slim>> {
    let mut st = conn.prepare(
        "SELECT status, severity, opened, due, closed, acknowledged FROM case_incidents
         WHERE (restricted = 0 OR ?1 = 1 OR IFNULL(assignee, '') = ?2)",
    )?;
    let rows = st
        .query_map(rusqlite::params![caller.is_admin, caller.username], |r| {
            Ok(Slim {
                status: r.get(0)?,
                severity: r.get(1)?,
                opened: r.get(2)?,
                due: r.get(3)?,
                closed: r.get(4)?,
                acknowledged: r.get(5)?,
            })
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(rows)
}

fn mean_minutes(spans: impl Iterator<Item = i64>) -> Option<f64> {
    let (sum, n) = spans.fold((0f64, 0u64), |(s, n), v| (s + v as f64, n + 1));
    (n > 0).then(|| sum / n as f64 / 60e9)
}

fn mtta_mttr(rows: &[Slim], cutoff: i64) -> (Option<f64>, Option<f64>) {
    let mtta = mean_minutes(
        rows.iter()
            .filter(|r| r.opened >= cutoff)
            .filter_map(|r| r.acknowledged.map(|a| a - r.opened)),
    );
    let mttr = mean_minutes(
        rows.iter()
            .filter_map(|r| r.closed.filter(|c| *c >= cutoff).map(|c| c - r.opened)),
    );
    (mtta, mttr)
}

pub fn kpis(conn: &Connection, caller: &Caller, days: u32, now: OffsetDateTime) -> Result<Kpis> {
    let days = days.max(1);
    let cutoff = ts(now - Duration::days(days as i64));
    let rows = slim_rows(conn, caller)?;
    let (mtta_minutes, mttr_minutes) = mtta_mttr(&rows, cutoff);

    let mut closed_by_outcome: BTreeMap<String, u64> =
        ["true_positive", "false_positive", "benign"]
            .into_iter()
            .map(|k| (k.to_owned(), 0))
            .collect();
    for r in rows
        .iter()
        .filter(|r| r.closed.is_some_and(|c| c >= cutoff))
    {
        if let Some(outcome) = r.status.strip_prefix("closed_") {
            *closed_by_outcome.entry(outcome.to_owned()).or_default() += 1;
        }
    }

    let mut per_day: BTreeMap<String, u64> = BTreeMap::new();
    for i in (0..days as i64).rev() {
        per_day.insert((now - Duration::days(i)).date().to_string(), 0);
    }
    for r in rows.iter().filter(|r| r.opened >= cutoff) {
        let day = from_ts(r.opened).date().to_string();
        if let Some(n) = per_day.get_mut(&day) {
            *n += 1;
        }
    }
    let opened_per_day = per_day
        .into_iter()
        .map(|(day, count)| DayCount { day, count })
        .collect();
    Ok(Kpis {
        mtta_minutes,
        mttr_minutes,
        closed_by_outcome,
        opened_per_day,
    })
}

pub fn overview(
    conn: &Connection,
    caller: &Caller,
    now: OffsetDateTime,
) -> Result<IncidentOverview> {
    let rows = slim_rows(conn, caller)?;
    let mut open_by_severity: BTreeMap<String, u64> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
        Severity::Debug,
    ]
    .into_iter()
    .map(|s| (s.as_str().to_owned(), 0))
    .collect();
    let mut overdue = 0;
    for r in rows.iter().filter(|r| r.closed.is_none()) {
        *open_by_severity.entry(r.severity.clone()).or_default() += 1;
        if ts(now) > r.due {
            overdue += 1;
        }
    }
    let (mtta_minutes, mttr_minutes) = mtta_mttr(&rows, ts(now - Duration::days(30)));
    Ok(IncidentOverview {
        open_by_severity,
        overdue,
        mtta_minutes,
        mttr_minutes,
    })
}
