//! Noise insight: hourly volume counters taken at ingest (events and an
//! estimate of bytes per kind, source and host, after the ingest filters),
//! and the report the Noise page draws: the noisiest rules, sources, hosts
//! and kinds over a window with their share of storage and of the alert
//! queue, each with a prefilled filter or suppression, and suppressions
//! suggested from alerts analysts closed as false positives again and again.

use crate::cond::protected_value;
use crate::suppress::Suppression;
use crate::{Result, approx_bytes, case_ts, from_case_ts, hour_of, ts};
use rusqlite::{Connection, params};
use secops_core::{Event, TimeRange};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use time::OffsetDateTime;

/// Distinct values per dimension kept per hour; the rest count as `(other)`.
const MAX_VALUES_PER_HOUR: usize = 2000;
pub const OTHER: &str = "(other)";
const DIMS: [&str; 3] = ["kind", "source", "host"];

type Key = (i64, &'static str, String);

/// Counters gathered between flushes.
#[derive(Default)]
pub struct Volume {
    acc: Mutex<HashMap<Key, (u64, u64)>>,
}

impl Volume {
    pub fn observe(&self, events: &[Event], now: OffsetDateTime) {
        if events.is_empty() {
            return;
        }
        let hour = hour_of(now);
        let mut acc = self.acc.lock().unwrap_or_else(PoisonError::into_inner);
        for e in events {
            let b = approx_bytes(e);
            for (dim, v) in DIMS.into_iter().zip([&e.kind, &e.source, &e.host]) {
                let c = acc.entry((hour, dim, v.clone())).or_default();
                c.0 += 1;
                c.1 += b;
            }
        }
    }

    fn snapshot(&self) -> Vec<(Key, (u64, u64))> {
        self.acc
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }

    /// Adds the counters to `noise_volume` and clears them.
    pub fn flush(&self, conn: &Connection) -> Result<()> {
        let taken: Vec<(Key, (u64, u64))> = {
            let mut acc = self.acc.lock().unwrap_or_else(PoisonError::into_inner);
            acc.drain().collect()
        };
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        for ((hour, dim, value), (events, bytes)) in taken {
            let n: i64 = tx.query_row(
                "SELECT COUNT(*) FROM noise_volume WHERE hour = ?1 AND dim = ?2",
                params![hour, dim],
                |r| r.get(0),
            )?;
            let known: bool = tx.query_row(
                "SELECT COUNT(*) FROM noise_volume WHERE hour = ?1 AND dim = ?2 AND value = ?3",
                params![hour, dim, value],
                |r| r.get::<_, i64>(0),
            )? > 0;
            let value = if known || (n as usize) < MAX_VALUES_PER_HOUR {
                value
            } else {
                OTHER.to_owned()
            };
            tx.execute(
                "INSERT INTO noise_volume (hour, dim, value, events, bytes) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(hour, dim, value) DO UPDATE SET events = events + ?4, bytes = bytes + ?5",
                params![hour, dim, value, events as i64, bytes as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

pub fn prune_volume(conn: &Connection, before: OffsetDateTime) -> Result<usize> {
    Ok(conn.execute(
        "DELETE FROM noise_volume WHERE hour < ?1",
        [hour_of(before)],
    )?)
}

/// One noisy source, host or kind.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VolumeRow {
    pub value: String,
    pub events: u64,
    pub bytes: u64,
    /// Share of the stored events in the window, 0 to 1.
    pub share: f64,
    pub bytes_share: f64,
    /// Alerts naming it (hosts only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alerts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_share: Option<f64>,
    /// Security-relevant: no filter is offered.
    pub protected: bool,
    /// A filter to start from (always dry-run first), or null.
    pub filter: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleRow {
    pub rule_id: String,
    /// Alerts in the queue in the window.
    pub alerts: u64,
    /// Share of the alert queue, 0 to 1.
    pub share: f64,
    pub suppressed: u64,
    /// Repeats a throttle folded into an open alert.
    pub throttled: u64,
    /// The entity it names most often, `kind:value`.
    pub top_entity: Option<String>,
    pub top_entity_alerts: u64,
    /// A suppression to start from (always dry-run first).
    pub suppression: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Suggestion {
    pub rule_id: String,
    pub entity: String,
    /// Alerts on false-positive incidents for this rule and entity.
    pub false_positives: u64,
    pub incidents: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub last: OffsetDateTime,
    pub suppression: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Totals {
    pub events: u64,
    pub bytes: u64,
    pub alerts: u64,
    pub suppressed: u64,
    pub throttled: u64,
    pub filtered_dropped: u64,
    pub filtered_aggregated: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub window: String,
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    pub totals: Totals,
    pub rules: Vec<RuleRow>,
    pub sources: Vec<VolumeRow>,
    pub hosts: Vec<VolumeRow>,
    pub kinds: Vec<VolumeRow>,
    pub suggestions: Vec<Suggestion>,
}

/// What the report needs from outside: unsaved counters and filter totals.
pub struct ReportInput<'a> {
    pub window: &'a str,
    pub range: TimeRange,
    pub volume: &'a Volume,
    pub filtered_dropped: u64,
    pub filtered_aggregated: u64,
    pub suppressions: &'a [Suppression],
    /// Rows per list.
    pub limit: usize,
    /// False-positive incidents that make a suggestion.
    pub min_false_positives: u64,
}

fn share(n: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        ((n as f64 / total as f64) * 10_000.0).round() / 10_000.0
    }
}

fn filter_prefill(dim: &str, value: &str) -> Value {
    let by: Vec<&str> = match dim {
        "kind" => vec!["host", "message"],
        "host" => vec!["kind", "message"],
        _ => vec!["host", "kind", "message"],
    };
    json!({
        "name": format!("Noise: {dim} {value}"),
        "reason": "",
        "match": {"conditions": [{"field": dim, "op": "eq", "value": value}]},
        "action": {"type": "aggregate", "by": by, "window_secs": 900},
    })
}

fn suppression_prefill(rule: &str, entity: Option<&str>, reason: &str) -> Value {
    let conditions: Vec<Value> = entity
        .and_then(|e| e.split_once(':'))
        .map(|(k, v)| vec![json!({"field": k, "op": "eq", "value": v})])
        .unwrap_or_default();
    json!({
        "name": match entity { Some(e) => format!("{rule} on {e}"), None => rule.to_owned() },
        "rule": rule,
        "conditions": conditions,
        "reason": reason,
    })
}

fn covered(sups: &[Suppression], rule: &str, entity: &str, now: OffsetDateTime) -> bool {
    let Some((k, v)) = entity.split_once(':') else {
        return false;
    };
    sups.iter().any(|s| {
        s.active(now)
            && s.rule == rule
            && s.conditions.iter().any(|c| {
                c.field == k && matches!(c.op, crate::Op::Eq) && c.value.eq_ignore_ascii_case(v)
            })
    })
}

/// Builds the Noise page's report for a window.
pub fn report(conn: &Connection, inp: &ReportInput<'_>) -> Result<Report> {
    let (from, to) = (inp.range.from, inp.range.to);
    let (h_from, h_to) = (hour_of(from), hour_of(to) + 3600);
    // Volume per dimension: saved hours plus the counters not yet flushed.
    let mut vol: HashMap<(String, String), (u64, u64)> = HashMap::new();
    {
        let mut st = conn.prepare(
            "SELECT dim, value, SUM(events), SUM(bytes) FROM noise_volume
             WHERE hour >= ?1 AND hour < ?2 GROUP BY dim, value",
        )?;
        for r in st.query_map(params![h_from, h_to], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
            ))
        })? {
            let (d, v, e, b) = r?;
            let c = vol.entry((d, v)).or_default();
            c.0 += e;
            c.1 += b;
        }
    }
    for ((hour, dim, value), (e, b)) in inp.volume.snapshot() {
        if hour >= h_from && hour < h_to {
            let c = vol.entry((dim.to_owned(), value)).or_default();
            c.0 += e;
            c.1 += b;
        }
    }
    let (total_events, total_bytes) = vol
        .iter()
        .filter(|((d, _), _)| d == "kind")
        .fold((0, 0), |a, (_, (e, b))| (a.0 + e, a.1 + b));

    // The alert queue.
    let total_alerts: u64 = conn.query_row(
        "SELECT COUNT(*) FROM case_alerts WHERE time >= ?1 AND time < ?2",
        params![case_ts(from), case_ts(to)],
        |r| r.get::<_, i64>(0),
    )? as u64;
    let mut host_alerts: HashMap<String, u64> = HashMap::new();
    {
        let mut st = conn.prepare(
            "SELECT e.value, COUNT(DISTINCT a.id) FROM case_alerts a
             JOIN case_alert_entities e ON e.alert_id = a.id
             WHERE e.kind = 'host' AND a.time >= ?1 AND a.time < ?2 GROUP BY e.value",
        )?;
        for r in st.query_map(params![case_ts(from), case_ts(to)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })? {
            let (h, n) = r?;
            host_alerts.insert(h.to_lowercase(), n);
        }
    }
    let rows = |dim: &str| -> Vec<VolumeRow> {
        let mut v: Vec<VolumeRow> = vol
            .iter()
            .filter(|((d, _), _)| d == dim)
            .map(|((_, value), (e, b))| {
                let protected = protected_value(dim, value) || value == OTHER;
                let alerts = (dim == "host")
                    .then(|| host_alerts.get(&value.to_lowercase()).copied().unwrap_or(0));
                VolumeRow {
                    value: value.clone(),
                    events: *e,
                    bytes: *b,
                    share: share(*e, total_events),
                    bytes_share: share(*b, total_bytes),
                    alert_share: alerts.map(|a| share(a, total_alerts)),
                    alerts,
                    protected,
                    filter: if protected || value.is_empty() {
                        Value::Null
                    } else {
                        filter_prefill(dim, value)
                    },
                }
            })
            .collect();
        v.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.value.cmp(&b.value)));
        v.truncate(inp.limit);
        v
    };

    let suppressed: HashMap<String, u64> = {
        let mut st = conn.prepare(
            "SELECT rule_id, COUNT(*) FROM noise_suppressed_alerts WHERE time >= ?1 AND time < ?2 GROUP BY rule_id",
        )?;
        st.query_map(params![ts(from), ts(to)], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let throttled: HashMap<String, u64> = {
        let mut st = conn.prepare(
            "SELECT rule_id, SUM(count - 1) FROM noise_throttle_state WHERE last >= ?1 AND first < ?2 GROUP BY rule_id",
        )?;
        st.query_map(params![ts(from), ts(to)], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let mut rules = Vec::new();
    {
        let mut st = conn.prepare(
            "SELECT rule_id, COUNT(*) FROM case_alerts WHERE time >= ?1 AND time < ?2
             GROUP BY rule_id ORDER BY 2 DESC, rule_id LIMIT ?3",
        )?;
        let mut top = conn.prepare(
            "SELECT e.kind, e.value, COUNT(*) FROM case_alerts a JOIN case_alert_entities e ON e.alert_id = a.id
             WHERE a.rule_id = ?1 AND a.time >= ?2 AND a.time < ?3
             GROUP BY e.kind, e.value ORDER BY 3 DESC, e.kind, e.value LIMIT 1",
        )?;
        let list: Vec<(String, u64)> = st
            .query_map(params![case_ts(from), case_ts(to), inp.limit as i64], |r| {
                Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (rule, n) in list {
            let t: Option<(String, u64)> = top
                .query_map(params![rule, case_ts(from), case_ts(to)], |r| {
                    Ok((
                        format!("{}:{}", r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                        r.get::<_, i64>(2)? as u64,
                    ))
                })?
                .next()
                .transpose()?;
            rules.push(RuleRow {
                suppression: suppression_prefill(&rule, t.as_ref().map(|x| x.0.as_str()), ""),
                share: share(n, total_alerts),
                suppressed: suppressed.get(&rule).copied().unwrap_or(0),
                throttled: throttled.get(&rule).copied().unwrap_or(0),
                top_entity_alerts: t.as_ref().map_or(0, |x| x.1),
                top_entity: t.map(|x| x.0),
                alerts: n,
                rule_id: rule,
            });
        }
    }

    // Repeated false positives on the same rule and entity.
    let mut suggestions = Vec::new();
    {
        let mut st = conn.prepare(
            "SELECT a.rule_id, e.kind, e.value, COUNT(DISTINCT a.id), COUNT(DISTINCT i.id), MAX(a.time)
             FROM case_alerts a
             JOIN case_incidents i ON i.id = a.incident_id
             JOIN case_alert_entities e ON e.alert_id = a.id
             WHERE i.status = 'closed_false_positive' AND a.time >= ?1 AND a.time < ?2
             GROUP BY a.rule_id, e.kind, e.value
             HAVING COUNT(DISTINCT i.id) >= ?3
             ORDER BY 5 DESC, 4 DESC, a.rule_id LIMIT ?4",
        )?;
        let rows = st.query_map(
            params![
                case_ts(from),
                case_ts(to),
                inp.min_false_positives as i64,
                (inp.limit * 2) as i64
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    format!("{}:{}", r.get::<_, String>(1)?, r.get::<_, String>(2)?),
                    r.get::<_, i64>(3)? as u64,
                    r.get::<_, i64>(4)? as u64,
                    r.get::<_, i64>(5)?,
                ))
            },
        )?;
        for r in rows {
            let (rule, entity, alerts, incidents, last) = r?;
            if covered(inp.suppressions, &rule, &entity, to) {
                continue;
            }
            suggestions.push(Suggestion {
                suppression: suppression_prefill(
                    &rule,
                    Some(&entity),
                    &format!("Closed as false positive on {incidents} incidents"),
                ),
                rule_id: rule,
                entity,
                false_positives: alerts,
                incidents,
                last: from_case_ts(last),
            });
            if suggestions.len() >= inp.limit {
                break;
            }
        }
    }

    Ok(Report {
        window: inp.window.to_owned(),
        from,
        to,
        totals: Totals {
            events: total_events,
            bytes: total_bytes,
            alerts: total_alerts,
            suppressed: suppressed.values().sum(),
            throttled: throttled.values().sum(),
            filtered_dropped: inp.filtered_dropped,
            filtered_aggregated: inp.filtered_aggregated,
        },
        rules,
        sources: rows("source"),
        hosts: rows("host"),
        kinds: rows("kind"),
        suggestions,
    })
}
