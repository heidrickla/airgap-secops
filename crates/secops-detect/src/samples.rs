//! Running a rule's embedded sample tests.

use crate::engine::Engine;
use crate::rule::{Rule, RuleKind};
use secops_core::{Event, QueryEngine, QueryError, QueryResult, Row, Severity, TimeRange};
use serde_yaml_ng::Value;
use std::collections::BTreeMap;
use time::OffsetDateTime;

const BASE_TIME: i64 = 1_800_000_000;

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// Builds an event from a sample map; `_repeat` and `_after` are read by the caller.
pub fn event_from_sample(map: &BTreeMap<String, Value>, time: OffsetDateTime) -> Event {
    let mut e = Event::new("test", "host1", "");
    e.time = time;
    e.received = time;
    for (k, v) in map {
        if k.starts_with('_') {
            continue;
        }
        let s = text(v);
        match k.as_str() {
            "host" => e.host = s,
            "kind" => e.kind = s,
            "source" => e.source = s,
            "message" => e.message = s,
            "user" => e.user = Some(s),
            "src_ip" => e.src_ip = Some(s),
            "dst_ip" => e.dst_ip = Some(s),
            "process" => e.process = Some(s),
            "action" => e.action = Some(s),
            "severity" => {
                e.severity =
                    serde_json::from_value(serde_json::Value::String(s)).unwrap_or(Severity::Info)
            }
            "tags" => {
                e.tags = match v {
                    Value::Sequence(items) => items.iter().map(text).collect(),
                    other => vec![text(other)],
                }
            }
            _ => {
                e.fields.insert(k.clone(), s);
            }
        }
    }
    e
}

fn int(map: &BTreeMap<String, Value>, key: &str, default: i64) -> i64 {
    map.get(key).and_then(Value::as_i64).unwrap_or(default)
}

struct Rows(Vec<Row>);

impl QueryEngine for Rows {
    fn run(&self, _: &str, _: TimeRange, _: usize) -> Result<QueryResult, QueryError> {
        Ok(QueryResult {
            rows: self.0.clone(),
            ..Default::default()
        })
    }
}

pub(crate) fn run_tests(rule: &Rule) -> Result<(), String> {
    if rule.tests.is_empty() {
        return Err(format!("rule {} has no tests", rule.id));
    }
    for (n, test) in rule.tests.iter().enumerate() {
        let label = test.name.clone().unwrap_or_else(|| format!("#{}", n + 1));
        // A fresh engine per test so counters from one sample do not leak into the next.
        let mut copy = rule.clone();
        copy.enabled = true;
        let engine = Engine::new(vec![copy]).map_err(|e| e.to_string())?;
        let mut alerts = 0;
        match rule.kind {
            RuleKind::Stream => {
                let mut t = BASE_TIME;
                for map in &test.events {
                    t += int(map, "_after", 1);
                    let step = int(map, "_step", 1);
                    let repeat = int(map, "_repeat", 1);
                    for i in 0..repeat {
                        let time = OffsetDateTime::from_unix_timestamp(t + i * step)
                            .map_err(|e| e.to_string())?;
                        alerts += engine.evaluate(&event_from_sample(map, time)).len();
                    }
                    t += (repeat - 1).max(0) * step;
                }
            }
            RuleKind::Scheduled => {
                let rows = test
                    .rows
                    .iter()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| {
                                let jv = match v {
                                    Value::Number(n) => serde_json::to_value(n).unwrap_or_default(),
                                    other => serde_json::Value::String(text(other)),
                                };
                                (k.clone(), jv)
                            })
                            .collect::<Row>()
                    })
                    .collect();
                let now =
                    OffsetDateTime::from_unix_timestamp(BASE_TIME).map_err(|e| e.to_string())?;
                alerts = engine.run_scheduled(&Rows(rows), now).len();
            }
        }
        if alerts != test.fires {
            return Err(format!(
                "rule {} test {label}: expected {} alert(s), got {alerts}",
                rule.id, test.fires
            ));
        }
    }
    Ok(())
}
