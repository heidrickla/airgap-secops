//! Alert suppression and throttling.
//!
//! A suppression is scoped to a rule id (or an ATT&CK tag: a technique id or
//! tactic on the alert) and narrowed by conditions on the alert's entities
//! (`host`, `ip`, `user`, `process`, `domain`, `hash`: any entity of that kind;
//! `entities`: the whole set as one sorted `kind:value,...` text), its own
//! fields (`rule_id`, `title`, `severity`, `summary`, `risk`, and `server_name`, which
//! holds only a name DNS confirmed), or any field of its triggering events. A matching alert is marked `suppressed`:
//! it is stored and searchable (`kind=alert suppressed=true`), but it adds no
//! risk, stays out of the alert queue and is not grouped into incidents.
//!
//! A throttle allows at most one open alert per rule and entity set per
//! window; a repeat while that alert's incident is open increments its count
//! and last-seen instead of making another alert.

use crate::cond::{CompiledCond, Condition};
use crate::knowngood::KnownGood;
use crate::{FilterError, Result, case_ts, check_id, from_ts, invalid, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Event, TimeRange};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, PoisonError, RwLock};
use time::OffsetDateTime;
use uuid::Uuid;

const MAX_SUPPRESSIONS: usize = 1000;
/// Triggering events read for a field condition.
const EVENTS_READ: usize = 5;
const ENTITY_FIELDS: &[&str] = &["host", "ip", "user", "process", "domain", "hash"];

fn yes() -> bool {
    true
}

/// Who made a suppression: a person on the API, or the learned baseline
/// ([`crate::baseline`]), which keeps and revokes its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Manual,
    Baseline,
}

impl Origin {
    pub fn is_manual(&self) -> bool {
        *self == Origin::Manual
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Suppression {
    pub id: String,
    pub name: String,
    /// The rule it applies to (`*` at the end matches a prefix, as `ndr.*`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule: String,
    /// Or an ATT&CK technique id (`T1110` also covers `T1110.001`) or tactic.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    pub conditions: Vec<Condition>,
    pub reason: String,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Origin::is_manual")]
    pub origin: Origin,
    /// For a baseline entry: what it was learned from (counts, first and
    /// last seen, days seen, the guard's result).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
}

/// A suppression as the API takes it.
#[derive(Debug, Clone, Deserialize)]
pub struct SuppressionInput {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub reason: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

impl SuppressionInput {
    pub fn into_suppression(
        self,
        author: &str,
        now: OffsetDateTime,
        existing: Option<&Suppression>,
    ) -> Suppression {
        let id = if self.id.trim().is_empty() {
            existing.map_or_else(|| crate::slug(&self.name), |e| e.id.clone())
        } else {
            self.id.trim().to_owned()
        };
        Suppression {
            id,
            name: self.name.trim().to_owned(),
            rule: self.rule.trim().to_owned(),
            tag: self.tag.trim().to_owned(),
            conditions: self.conditions,
            reason: self.reason.trim().to_owned(),
            author: author.to_owned(),
            created: existing.map_or(now, |e| e.created),
            expires: self.expires,
            enabled: self.enabled.unwrap_or(existing.is_none_or(|e| e.enabled)),
            origin: Origin::Manual,
            evidence: None,
        }
    }
}

struct CompiledSup {
    s: Suppression,
    conds: Vec<CompiledCond>,
    needs_events: bool,
}

impl Suppression {
    pub fn active(&self, now: OffsetDateTime) -> bool {
        self.enabled && self.expires.is_none_or(|e| e > now)
    }

    fn compile(&self) -> Result<CompiledSup> {
        check_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.len() > 120 {
            return invalid("a suppression needs a name of up to 120 characters");
        }
        if self.rule.is_empty() && self.tag.is_empty() {
            return invalid("a suppression is scoped to a rule id or a tag");
        }
        if self.conditions.is_empty() {
            return invalid(
                "a suppression needs at least one entity or field condition; to silence a whole rule, disable the rule",
            );
        }
        if self.reason.trim().is_empty() || self.reason.len() > 1000 {
            return invalid("a suppression needs a reason");
        }
        if self.author.trim().is_empty() {
            return invalid("a suppression needs an author");
        }
        let conds = self
            .conditions
            .iter()
            .map(CompiledCond::compile)
            .collect::<Result<Vec<_>>>()?;
        let needs_events = conds.iter().any(|c| !alert_field(&c.field));
        Ok(CompiledSup {
            s: self.clone(),
            conds,
            needs_events,
        })
    }

    pub fn validate(&self) -> Result<()> {
        self.compile().map(|_| ())
    }

    pub(crate) fn in_scope(&self, a: &Alert) -> bool {
        let rule_ok = self.rule.is_empty()
            || match self.rule.strip_suffix('*') {
                Some(p) => a.rule_id.starts_with(p),
                None => a.rule_id == self.rule,
            };
        let tag_ok = self.tag.is_empty()
            || a.techniques.iter().any(|t| {
                let tag = self.tag.to_ascii_lowercase();
                let id = t.id.to_ascii_lowercase();
                id == tag
                    || id.starts_with(&format!("{tag}."))
                    || t.tactic.eq_ignore_ascii_case(&tag)
            });
        rule_ok && tag_ok
    }
}

fn alert_field(f: &str) -> bool {
    ENTITY_FIELDS.contains(&f)
        || matches!(
            f,
            "entities"
                | "rule_id"
                | "title"
                | "severity"
                | "summary"
                | "risk"
                | "message"
                | "server_name"
        )
}

/// An alert's entities as one text: `kind:value` sorted, deduplicated and
/// joined by commas. A condition `entities eq ...` scopes a suppression to
/// exactly that set.
pub fn entity_set(a: &Alert) -> String {
    let mut ents: Vec<String> = a.entities.iter().map(ToString::to_string).collect();
    ents.sort();
    ents.dedup();
    ents.join(",")
}

/// An alert's values for one field: entities of a kind, its own fields, or
/// the values on its triggering events.
fn alert_values(a: &Alert, field: &str, events: &[Event]) -> Vec<String> {
    if ENTITY_FIELDS.contains(&field) {
        return a
            .entities
            .iter()
            .filter(|e| e.kind.as_str() == field)
            .map(|e| e.value.clone())
            .collect();
    }
    match field {
        "entities" => vec![entity_set(a)],
        "rule_id" => vec![a.rule_id.clone()],
        "title" => vec![a.title.clone()],
        "severity" => vec![a.severity.as_str().to_owned()],
        "summary" | "message" => vec![a.summary.clone()],
        "risk" => vec![a.risk.to_string()],
        // Never read from the events: a client can put any name there.
        "server_name" => a.server_name.iter().cloned().collect(),
        _ => {
            let mut out: Vec<String> = events
                .iter()
                .flat_map(|e| crate::cond::event_values(e, field))
                .collect();
            out.sort();
            out.dedup();
            out
        }
    }
}

/// The suppressions and throttles in force.
#[derive(Default)]
pub struct AlertScreen {
    sups: RwLock<Arc<Vec<CompiledSup>>>,
    throttles: RwLock<Arc<Vec<Throttle>>>,
}

impl AlertScreen {
    pub fn new() -> AlertScreen {
        AlertScreen::default()
    }

    /// Installs the enabled suppressions; returns those that no longer compile.
    pub fn set_suppressions(&self, list: Vec<Suppression>) -> Vec<(String, String)> {
        let mut bad = Vec::new();
        let compiled = list
            .into_iter()
            .filter(|s| s.enabled)
            .filter_map(|s| match s.compile() {
                Ok(c) => Some(c),
                Err(e) => {
                    bad.push((s.id.clone(), e.to_string()));
                    None
                }
            })
            .collect();
        *self.sups.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(compiled);
        bad
    }

    pub fn set_throttles(&self, list: Vec<Throttle>) {
        *self
            .throttles
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(list);
    }

    /// The suppression an alert falls under, if any. `events` fetches its
    /// triggering events, only when a condition needs one of their fields.
    pub fn suppressed_by(
        &self,
        a: &Alert,
        events: &dyn Fn(&[Uuid]) -> Vec<Event>,
        kg: &KnownGood,
        now: OffsetDateTime,
    ) -> Option<String> {
        let sups = self
            .sups
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut loaded: Option<Vec<Event>> = None;
        for c in sups.iter() {
            if !c.s.active(now) || !c.s.in_scope(a) {
                continue;
            }
            if c.needs_events && loaded.is_none() {
                let ids: Vec<Uuid> = a.event_ids.iter().take(EVENTS_READ).copied().collect();
                loaded = Some(events(&ids));
            }
            let evs = loaded.as_deref().unwrap_or(&[]);
            if c.conds
                .iter()
                .all(|k| k.holds(&alert_values(a, &k.field, evs), kg))
            {
                return Some(c.s.id.clone());
            }
        }
        None
    }

    /// The throttle window for a rule: its own, or the default (`*`); 0 is none.
    pub fn throttle_secs(&self, rule: &str, default_secs: u64) -> u64 {
        let t = self
            .throttles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        t.iter()
            .find(|t| t.rule_id == rule)
            .or_else(|| t.iter().find(|t| t.rule_id == "*"))
            .map_or(default_secs, |t| t.window_secs)
    }
}

/// The key throttling counts under: the rule and the alert's entities.
pub fn throttle_key(a: &Alert) -> (String, String) {
    let ents = entity_set(a);
    (format!("{}|{ents}", a.rule_id), ents)
}

/// Whether the alert repeats one still open in its window. If so the repeat
/// is counted on the open one and its id and new count are returned.
/// `incident_open` says whether an incident is still open.
pub fn throttle_repeat(
    conn: &Connection,
    a: &Alert,
    window_secs: u64,
    incident_open: &dyn Fn(Uuid) -> bool,
    now: OffsetDateTime,
) -> Result<Option<(Uuid, u64)>> {
    if window_secs == 0 {
        return Ok(None);
    }
    let (key, _) = throttle_key(a);
    let row: Option<(String, String, i64, i64)> = conn
        .query_row(
            "SELECT alert_id, incident_id, window_end, count FROM noise_throttle_state WHERE key = ?1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((alert_id, incident, end, count)) = row else {
        return Ok(None);
    };
    let open = incident.parse::<Uuid>().is_ok_and(incident_open);
    if ts(now) >= end || !open {
        return Ok(None);
    }
    conn.execute(
        "UPDATE noise_throttle_state SET count = count + 1, last = ?2 WHERE key = ?1",
        params![key, ts(now)],
    )?;
    let id = alert_id
        .parse()
        .map_err(|_| FilterError::Data(format!("throttle state {key}")))?;
    Ok(Some((id, count as u64 + 1)))
}

/// Starts a throttle window for an alert that was raised.
pub fn throttle_start(
    conn: &Connection,
    a: &Alert,
    incident: Uuid,
    window_secs: u64,
    now: OffsetDateTime,
) -> Result<()> {
    if window_secs == 0 {
        return Ok(());
    }
    let (key, ents) = throttle_key(a);
    conn.execute(
        "INSERT INTO noise_throttle_state (key, rule_id, entities, alert_id, incident_id, first, last, count, window_end)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1, ?7)
         ON CONFLICT(key) DO UPDATE SET alert_id = ?4, incident_id = ?5, first = ?6, last = ?6, count = 1, window_end = ?7",
        params![
            key,
            a.rule_id,
            ents,
            a.id.to_string(),
            incident.to_string(),
            ts(now),
            ts(now) + window_secs as i64
        ],
    )?;
    Ok(())
}

/// One open or recent throttle window.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ThrottleWindow {
    pub rule_id: String,
    pub entities: String,
    pub alert_id: String,
    pub incident_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub first: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last: OffsetDateTime,
    /// The alert plus its repeats.
    pub count: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub window_end: OffsetDateTime,
}

pub fn throttle_windows(
    conn: &Connection,
    since: OffsetDateTime,
    limit: usize,
) -> Result<Vec<ThrottleWindow>> {
    let mut st = conn.prepare(
        "SELECT rule_id, entities, alert_id, incident_id, first, last, count, window_end
         FROM noise_throttle_state WHERE last >= ?1 ORDER BY count DESC, last DESC LIMIT ?2",
    )?;
    let rows = st.query_map(params![ts(since), limit as i64], |r| {
        Ok(ThrottleWindow {
            rule_id: r.get(0)?,
            entities: r.get(1)?,
            alert_id: r.get(2)?,
            incident_id: r.get(3)?,
            first: from_ts(r.get(4)?),
            last: from_ts(r.get(5)?),
            count: r.get::<_, i64>(6)? as u64,
            window_end: from_ts(r.get(7)?),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Windows that ended long ago are forgotten.
pub fn prune_windows(conn: &Connection, before: OffsetDateTime) -> Result<usize> {
    Ok(conn.execute(
        "DELETE FROM noise_throttle_state WHERE window_end < ?1",
        [ts(before)],
    )?)
}

/// A per-rule throttle setting; `rule_id` `*` is the default for every rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Throttle {
    pub rule_id: String,
    pub window_secs: u64,
    pub reason: String,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
}

pub fn list_throttles(conn: &Connection) -> Result<Vec<Throttle>> {
    let mut st = conn.prepare(
        "SELECT rule_id, window_secs, reason, author, created FROM noise_throttles ORDER BY rule_id",
    )?;
    let rows = st.query_map([], |r| {
        Ok(Throttle {
            rule_id: r.get(0)?,
            window_secs: r.get::<_, i64>(1)? as u64,
            reason: r.get(2)?,
            author: r.get(3)?,
            created: from_ts(r.get(4)?),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn put_throttle(conn: &Connection, t: &Throttle) -> Result<()> {
    let id_ok = t.rule_id == "*"
        || (!t.rule_id.is_empty()
            && t.rule_id.len() <= 128
            && t.rule_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')));
    if !id_ok {
        return invalid("a throttle names a rule id, or * for every rule");
    }
    if !(60..=7 * 86_400).contains(&t.window_secs) {
        return invalid("a throttle window is 1 minute to 7 days");
    }
    if t.reason.trim().is_empty() {
        return invalid("a throttle needs a reason");
    }
    conn.execute(
        "INSERT INTO noise_throttles (rule_id, window_secs, reason, author, created) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(rule_id) DO UPDATE SET window_secs = ?2, reason = ?3, author = ?4, created = ?5",
        params![t.rule_id, t.window_secs as i64, t.reason, t.author, ts(t.created)],
    )?;
    Ok(())
}

pub fn delete_throttle(conn: &Connection, rule: &str) -> Result<()> {
    if conn.execute("DELETE FROM noise_throttles WHERE rule_id = ?1", [rule])? == 0 {
        return Err(FilterError::NotFound(format!("throttle for {rule}")));
    }
    Ok(())
}

// --- suppressions storage ----------------------------------------------------

pub fn list(conn: &Connection) -> Result<Vec<Suppression>> {
    let mut st = conn.prepare("SELECT json FROM noise_suppressions ORDER BY id")?;
    st.query_map([], |r| r.get::<_, String>(0))?
        .map(|r| {
            let j = r?;
            serde_json::from_str(&j).map_err(|e| FilterError::Data(e.to_string()))
        })
        .collect()
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Suppression>> {
    conn.query_row(
        "SELECT json FROM noise_suppressions WHERE id = ?1",
        [id],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|j| serde_json::from_str(&j).map_err(|e| FilterError::Data(e.to_string())))
    .transpose()
}

pub fn put(conn: &Connection, s: &Suppression, now: OffsetDateTime) -> Result<()> {
    s.validate()?;
    if get(conn, &s.id)?.is_none() {
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM noise_suppressions", [], |r| r.get(0))?;
        if n as usize >= MAX_SUPPRESSIONS {
            return invalid(format!("at most {MAX_SUPPRESSIONS} suppressions"));
        }
    }
    let json = serde_json::to_string(s).map_err(|e| FilterError::Data(e.to_string()))?;
    conn.execute(
        "INSERT INTO noise_suppressions (id, json, updated, updated_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET json = ?2, updated = ?3, updated_by = ?4",
        params![s.id, json, ts(now), s.author],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection, id: &str) -> Result<Suppression> {
    let s = get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("suppression {id}")))?;
    conn.execute("DELETE FROM noise_suppressions WHERE id = ?1", [id])?;
    Ok(s)
}

// --- suppressed alerts -------------------------------------------------------

/// Keeps a suppressed alert. Replaying the same alert id changes nothing.
pub fn store_suppressed(conn: &Connection, a: &Alert, suppression: &str) -> Result<bool> {
    let json = serde_json::to_string(a).map_err(|e| FilterError::Data(e.to_string()))?;
    let n = conn.execute(
        "INSERT OR IGNORE INTO noise_suppressed_alerts (id, time, rule_id, severity, suppression_id, suppressed, json)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
        params![a.id.to_string(), ts(a.time), a.rule_id, a.severity.as_str(), suppression, json],
    )?;
    Ok(n > 0)
}

/// A suppressed alert as the API shows it: the Alert plus `suppressed: true`,
/// `status: "suppressed"` and the suppression that caught it.
pub fn suppressed_view(a: &Alert, suppression: &str) -> Value {
    let mut v = serde_json::to_value(a).unwrap_or(Value::Null);
    if let Value::Object(o) = &mut v {
        o.insert("suppressed".into(), json!(true));
        o.insert("status".into(), json!("suppressed"));
        o.insert("suppression_id".into(), json!(suppression));
    }
    v
}

pub fn list_suppressed(
    conn: &Connection,
    rule: Option<&str>,
    suppression: Option<&str>,
    range: TimeRange,
    limit: usize,
) -> Result<Vec<Value>> {
    let mut st = conn.prepare(
        "SELECT json, suppression_id FROM noise_suppressed_alerts
         WHERE time >= ?1 AND time < ?2 AND (?3 IS NULL OR rule_id = ?3) AND (?4 IS NULL OR suppression_id = ?4)
         ORDER BY time DESC, id DESC LIMIT ?5",
    )?;
    let rows = st.query_map(
        params![
            ts(range.from),
            ts(range.to),
            rule,
            suppression,
            limit as i64
        ],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )?;
    let mut out = Vec::new();
    for r in rows {
        let (j, s) = r?;
        let a: Alert = serde_json::from_str(&j).map_err(|e| FilterError::Data(e.to_string()))?;
        out.push(suppressed_view(&a, &s));
    }
    Ok(out)
}

/// Whether an alert id was suppressed (for other modules that must not act on it).
pub fn is_suppressed(conn: &Connection, id: Uuid) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM noise_suppressed_alerts WHERE id = ?1 AND suppressed = 1",
            [id.to_string()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Suppressed alerts per suppression since `since`.
pub fn suppressed_counts(conn: &Connection, since: OffsetDateTime) -> Result<Vec<(String, u64)>> {
    let mut st = conn.prepare(
        "SELECT suppression_id, COUNT(*) FROM noise_suppressed_alerts WHERE time >= ?1 GROUP BY suppression_id",
    )?;
    let rows = st.query_map([ts(since)], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// What a suppression would have caught among the alerts of a range.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SuppressionDryRun {
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    pub scanned: u64,
    pub in_scope: u64,
    pub matched: u64,
    /// Open incidents that held only matching alerts.
    pub incidents: u64,
    pub samples: Vec<Alert>,
}

/// Runs a suppression over the queued alerts (secops-case's `case_alerts`)
/// of a range, newest first, at most `max` of them.
pub fn dry_run(
    conn: &Connection,
    s: &Suppression,
    events: &dyn Fn(&[Uuid]) -> Vec<Event>,
    kg: &KnownGood,
    range: TimeRange,
    max: usize,
) -> Result<SuppressionDryRun> {
    let c = s.compile()?;
    let mut st = conn.prepare(
        "SELECT json, incident_id FROM case_alerts WHERE time >= ?1 AND time < ?2 ORDER BY time DESC LIMIT ?3",
    )?;
    let rows = st.query_map(
        params![case_ts(range.from), case_ts(range.to), max as i64],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )?;
    let mut d = SuppressionDryRun {
        from: range.from,
        to: range.to,
        scanned: 0,
        in_scope: 0,
        matched: 0,
        incidents: 0,
        samples: Vec::new(),
    };
    let mut hit_incidents = std::collections::HashMap::<String, bool>::new();
    for r in rows {
        let (j, inc) = r?;
        let Ok(a) = serde_json::from_str::<Alert>(&j) else {
            continue;
        };
        d.scanned += 1;
        let entry = hit_incidents.entry(inc).or_insert(true);
        if !s.in_scope(&a) {
            *entry = false;
            continue;
        }
        d.in_scope += 1;
        let evs = if c.needs_events {
            events(
                &a.event_ids
                    .iter()
                    .take(EVENTS_READ)
                    .copied()
                    .collect::<Vec<_>>(),
            )
        } else {
            Vec::new()
        };
        if c.conds
            .iter()
            .all(|k| k.holds(&alert_values(&a, &k.field, &evs), kg))
        {
            d.matched += 1;
            if d.samples.len() < 10 {
                d.samples.push(a);
            }
        } else {
            *entry = false;
        }
    }
    d.incidents = hit_incidents.values().filter(|v| **v).count() as u64;
    if d.matched == 0 {
        d.incidents = 0;
    }
    Ok(d)
}
