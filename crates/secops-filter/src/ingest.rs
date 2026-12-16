//! Ingest filters: ordered rules run on each event after parsing and
//! enrichment and before storage and detection. The first enabled, unexpired
//! rule that matches decides: `drop`, `pass` (keep as is, stop looking),
//! `keep_fields` or `strip_fields` (thin the extracted fields), `sample` (keep
//! 1 in N), or `aggregate` (hold the first event of each key for a window,
//! count the identical ones, then release one event with `noise.count`,
//! `noise.first` and `noise.last`).
//!
//! Security-relevant events ([`secops_core::edge::is_security_event`]) never
//! reach a rule, and a rule whose match names them by kind, source or tag is
//! refused unless its action is `pass`.

use crate::cond::{CompiledMatch, Match, names_protected};
use crate::knowngood::KnownGood;
use crate::{FilterError, Result, TAG_AGGREGATED, approx_bytes, check_id, hour_of, invalid, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::edge::is_security_event;
use secops_core::{Event, TimeRange};
use secops_store::{Filter, Store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Aggregates held at once; past this, matching events pass unaggregated.
const MAX_HELD: usize = 50_000;
const MAX_FILTERS: usize = 500;
const SAMPLES: usize = 10;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Drop,
    Pass,
    /// Keep only these extracted fields (`fields` keys; `prefix.*` allowed).
    KeepFields {
        fields: Vec<String>,
    },
    /// Remove these extracted fields.
    StripFields {
        fields: Vec<String>,
    },
    /// Keep the first and then every Nth matching event.
    Sample {
        every: u32,
    },
    /// One event per distinct value of `by` per window.
    Aggregate {
        by: Vec<String>,
        window_secs: u64,
    },
}

impl Action {
    /// Whether the action removes or changes events.
    pub fn changes_events(&self) -> bool {
        !matches!(self, Action::Pass)
    }

    pub fn name(&self) -> &'static str {
        match self {
            Action::Drop => "drop",
            Action::Pass => "pass",
            Action::KeepFields { .. } => "keep_fields",
            Action::StripFields { .. } => "strip_fields",
            Action::Sample { .. } => "sample",
            Action::Aggregate { .. } => "aggregate",
        }
    }

    fn validate(&self) -> Result<()> {
        let fields_ok = |f: &[String]| {
            !f.is_empty()
                && f.len() <= 100
                && f.iter().all(|x| {
                    let x = x.trim();
                    !x.is_empty()
                        && x.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '*' | '@')
                        })
                })
        };
        match self {
            Action::Drop | Action::Pass => Ok(()),
            Action::KeepFields { fields } | Action::StripFields { fields } => {
                if fields_ok(fields) {
                    Ok(())
                } else {
                    invalid("list 1 to 100 field names to keep or strip")
                }
            }
            Action::Sample { every } => {
                if (2..=1_000_000).contains(every) {
                    Ok(())
                } else {
                    invalid("sample keeps 1 in N, N from 2 to 1000000")
                }
            }
            Action::Aggregate { by, window_secs } => {
                if !fields_ok(by) || by.len() > 10 || by.iter().any(|f| f.contains('*')) {
                    return invalid("aggregate needs 1 to 10 key fields (no wildcards)");
                }
                if !(10..=86_400).contains(window_secs) {
                    return invalid("an aggregate window is 10 seconds to 1 day");
                }
                Ok(())
            }
        }
    }
}

fn yes() -> bool {
    true
}

/// One ingest filter as stored and listed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterRule {
    pub id: String,
    pub name: String,
    /// Who made it (the server for shipped defaults).
    pub owner: String,
    /// Why the events it touches are noise.
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Lower runs first; ties go by id.
    #[serde(default)]
    pub position: i64,
    #[serde(rename = "match")]
    pub matcher: Match,
    pub action: Action,
    /// Shipped with the server (it is installed once and may be edited or removed).
    #[serde(default)]
    pub shipped: bool,
}

impl FilterRule {
    pub fn active(&self, now: OffsetDateTime) -> bool {
        self.enabled && self.expires.is_none_or(|e| e > now)
    }

    /// Checks the rule and compiles its match. Refuses a rule that would
    /// remove or change security-relevant events it names.
    pub fn validate(&self) -> Result<CompiledMatch> {
        check_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.len() > 120 {
            return invalid("a filter needs a name of up to 120 characters");
        }
        if self.reason.trim().is_empty() || self.reason.len() > 1000 {
            return invalid("a filter needs a reason: why these events are noise");
        }
        if self.owner.trim().is_empty() {
            return invalid("a filter needs an owner");
        }
        if self.matcher.is_empty() {
            return invalid("a filter needs a query or at least one condition");
        }
        self.action.validate()?;
        let m = CompiledMatch::compile(&self.matcher)?;
        if self.action.changes_events()
            && let Some(what) = names_protected(&self.matcher)?
        {
            return invalid(format!(
                "refused: this filter would {} {what}, and security-relevant events (alerts, audit, deception, agent and sensor health, detections, intel matches) can never be dropped or changed by a filter",
                self.action.name()
            ));
        }
        Ok(m)
    }
}

/// A filter as the API takes it; owner and created come from the session.
#[derive(Debug, Clone, Deserialize)]
pub struct FilterInput {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub position: Option<i64>,
    #[serde(rename = "match")]
    pub matcher: Match,
    pub action: Action,
}

impl FilterInput {
    /// The rule this input makes; an update keeps the original owner,
    /// creation time and shipped flag.
    pub fn into_rule(
        self,
        owner: &str,
        now: OffsetDateTime,
        existing: Option<&FilterRule>,
    ) -> FilterRule {
        let id = if self.id.trim().is_empty() {
            existing.map_or_else(|| crate::slug(&self.name), |e| e.id.clone())
        } else {
            self.id.trim().to_owned()
        };
        FilterRule {
            id,
            name: self.name.trim().to_owned(),
            owner: existing.map_or_else(|| owner.to_owned(), |e| e.owner.clone()),
            reason: self.reason.trim().to_owned(),
            created: existing.map_or(now, |e| e.created),
            expires: self.expires,
            enabled: self.enabled.unwrap_or(existing.is_none_or(|e| e.enabled)),
            position: self
                .position
                .unwrap_or(existing.map_or(100, |e| e.position)),
            matcher: self.matcher,
            action: self.action,
            shipped: existing.is_some_and(|e| e.shipped),
        }
    }
}

/// Counts per rule and hour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hits {
    pub matched: u64,
    pub dropped: u64,
    /// Events folded into aggregates.
    pub aggregated: u64,
}

impl Hits {
    fn add(&mut self, o: &Hits) {
        self.matched += o.matched;
        self.dropped += o.dropped;
        self.aggregated += o.aggregated;
    }
}

struct Compiled {
    rule: FilterRule,
    m: CompiledMatch,
}

struct Held {
    rule: String,
    event: Event,
    count: u64,
    first: OffsetDateTime,
    last: OffsetDateTime,
    until: OffsetDateTime,
}

#[derive(Default)]
struct State {
    held: HashMap<(String, String), Held>,
    sampled: HashMap<String, u64>,
    hits: HashMap<(String, i64), Hits>,
    /// Matching events passed whole because too many aggregates were held.
    overflow: u64,
}

/// The running filters and their state.
#[derive(Default)]
pub struct IngestFilters {
    rules: RwLock<Arc<Vec<Compiled>>>,
    state: Mutex<State>,
}

fn listed(list: &[String], key: &str) -> bool {
    list.iter().any(|f| match f.strip_suffix('*') {
        Some(p) => key.starts_with(p),
        None => f == key,
    })
}

fn rfc(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn release(h: Held) -> Event {
    let mut e = h.event;
    e.fields.insert("noise.count".into(), h.count.to_string());
    e.fields.insert("noise.first".into(), rfc(h.first));
    e.fields.insert("noise.last".into(), rfc(h.last));
    e.fields.insert("noise.rule".into(), h.rule);
    e.tags.push(TAG_AGGREGATED.into());
    e
}

impl IngestFilters {
    pub fn new() -> IngestFilters {
        IngestFilters::default()
    }

    /// Installs the enabled rules in order. Rules that no longer compile are
    /// left out and returned with the reason.
    pub fn set_rules(&self, mut rules: Vec<FilterRule>) -> Vec<(String, String)> {
        rules.sort_by(|a, b| (a.position, &a.id).cmp(&(b.position, &b.id)));
        let mut bad = Vec::new();
        let compiled = rules
            .into_iter()
            .filter(|r| r.enabled)
            .filter_map(|rule| match rule.validate() {
                Ok(m) => Some(Compiled { rule, m }),
                Err(e) => {
                    bad.push((rule.id.clone(), e.to_string()));
                    None
                }
            })
            .collect();
        *self.rules.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(compiled);
        bad
    }

    fn current(&self) -> Arc<Vec<Compiled>> {
        self.rules
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Runs the filters over a batch; returns what goes on to storage and
    /// detection, including aggregates whose window ended.
    pub fn apply(&self, events: Vec<Event>, kg: &KnownGood, now: OffsetDateTime) -> Vec<Event> {
        let rules = self.current();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let st = &mut *guard;
        if rules.is_empty() && st.held.is_empty() {
            return events;
        }
        let hour = hour_of(now);
        let mut out = Vec::with_capacity(events.len());
        for mut e in events {
            if is_security_event(&e) || e.tags.iter().any(|t| t == TAG_AGGREGATED) {
                out.push(e);
                continue;
            }
            let Some(c) = rules
                .iter()
                .find(|c| c.rule.expires.is_none_or(|x| x > now) && c.m.matches(&e, kg))
            else {
                out.push(e);
                continue;
            };
            let id = &c.rule.id;
            let h = st.hits.entry((id.clone(), hour)).or_default();
            h.matched += 1;
            match &c.rule.action {
                Action::Pass => out.push(e),
                Action::Drop => h.dropped += 1,
                Action::KeepFields { fields } => {
                    e.fields.retain(|k, _| listed(fields, k));
                    out.push(e);
                }
                Action::StripFields { fields } => {
                    e.fields.retain(|k, _| !listed(fields, k));
                    out.push(e);
                }
                Action::Sample { every } => {
                    let n = st.sampled.entry(id.clone()).or_default();
                    let keep = n.is_multiple_of(u64::from(*every));
                    *n += 1;
                    if keep {
                        e.fields.insert("noise.sample".into(), format!("1/{every}"));
                        out.push(e);
                    } else {
                        h.dropped += 1;
                    }
                }
                Action::Aggregate { by, window_secs } => {
                    let key = by
                        .iter()
                        .map(|f| e.get(f).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("\u{1f}");
                    let k = (id.clone(), key);
                    if let Some(a) = st.held.get_mut(&k)
                        && now < a.until
                    {
                        a.count += 1;
                        a.first = a.first.min(e.time);
                        a.last = a.last.max(e.time);
                        h.aggregated += 1;
                    } else {
                        // A window that ended before the timer released it goes out now.
                        if let Some(old) = st.held.remove(&k) {
                            out.push(release(old));
                        } else if st.held.len() >= MAX_HELD {
                            st.overflow += 1;
                            out.push(e);
                            continue;
                        }
                        {
                            h.aggregated += 1;
                            st.held.insert(
                                k,
                                Held {
                                    rule: id.clone(),
                                    count: 1,
                                    first: e.time,
                                    last: e.time,
                                    until: now + time::Duration::seconds(*window_secs as i64),
                                    event: e,
                                },
                            );
                        }
                    }
                }
            }
        }
        out.extend(take_due(st, now));
        out
    }

    /// Aggregates whose window has ended, as events.
    pub fn flush_due(&self, now: OffsetDateTime) -> Vec<Event> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        take_due(&mut st, now)
    }

    /// Every held aggregate, at shutdown.
    pub fn flush_all(&self) -> Vec<Event> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<Event> = st.held.drain().map(|(_, h)| release(h)).collect();
        out.sort_by_key(|e| e.time);
        out
    }

    /// Aggregates waiting for their window to end.
    pub fn held(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .held
            .len()
    }

    /// Matching events that passed whole because the aggregate table was full.
    pub fn overflow(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .overflow
    }

    /// The counters gathered since the last call.
    pub fn take_hits(&self) -> Vec<(String, i64, Hits)> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.hits.drain().map(|((r, h), v)| (r, h, v)).collect()
    }

    /// The counters not yet saved, without taking them.
    pub fn pending_hits(&self) -> Vec<(String, i64, Hits)> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.hits
            .iter()
            .map(|((r, h), v)| (r.clone(), *h, *v))
            .collect()
    }
}

fn take_due(st: &mut State, now: OffsetDateTime) -> Vec<Event> {
    let due: Vec<(String, String)> = st
        .held
        .iter()
        .filter(|(_, h)| now >= h.until)
        .map(|(k, _)| k.clone())
        .collect();
    let mut out: Vec<Event> = due
        .into_iter()
        .filter_map(|k| st.held.remove(&k))
        .map(release)
        .collect();
    out.sort_by_key(|e| e.time);
    out
}

// --- shipped defaults --------------------------------------------------------

/// The server installs these once (an admin's later edit or removal sticks).
/// Only the first is on: it collapses user-session socket announcements and
/// keeps a count. The others change what the network analytics see, so an
/// admin turns them on after a dry run.
pub fn defaults(now: OffsetDateTime) -> Vec<FilterRule> {
    use crate::cond::{Condition, Op};
    let rule = |id: &str,
                name: &str,
                reason: &str,
                enabled: bool,
                position: i64,
                m: Match,
                action: Action| FilterRule {
        id: id.into(),
        name: name.into(),
        owner: "airgap-secops".into(),
        reason: reason.into(),
        created: now,
        expires: None,
        enabled,
        position,
        matcher: m,
        action,
        shipped: true,
    };
    vec![
        rule(
            "systemd-user-sockets",
            "systemd user-session socket announcements",
            "Every SSH login starts a systemd user manager that announces its sockets (GnuPG agent, ssh-agent emulation, D-Bus, PipeWire): \"Listening on GnuPG cryptographic agent ...\". One event per host and message per 15 minutes, with a count, keeps the record without the flood. System units (pid 1) are not touched.",
            true,
            10,
            Match {
                query: String::new(),
                conditions: vec![
                    Condition::new("process", Op::StartsWith, "systemd"),
                    Condition::new("message", Op::StartsWith, "listening on "),
                    Condition::new("systemd.manager", Op::Eq, "user"),
                ],
            },
            Action::Aggregate {
                by: vec!["host".into(), "message".into()],
                window_secs: 900,
            },
        ),
        rule(
            "sensor-arp",
            "Sensor ARP records",
            "Sensors report ARP for every address pair; the asset inventory needs one per pair, not hundreds a minute. Off by default: an aggregate per hour still feeds the inventory, but dry-run it first.",
            false,
            20,
            Match {
                query: String::new(),
                conditions: vec![Condition::new("kind", Op::Eq, "ndr.arp")],
            },
            Action::Aggregate {
                by: vec!["host".into(), "src_ip".into(), "source.mac".into()],
                window_secs: 3600,
            },
        ),
        rule(
            "broadcast-flows",
            "Broadcast and multicast flows",
            "Discovery chatter to broadcast and multicast addresses (mDNS, SSDP, NetBIOS) makes a flow record per sender and port that nobody reads. Off by default: one record per sender, address and port per hour.",
            false,
            30,
            Match {
                query: String::new(),
                conditions: vec![
                    Condition {
                        field: "kind".into(),
                        op: Op::In,
                        value: String::new(),
                        values: vec!["ndr.conn".into(), "ndr.flow".into()],
                    },
                    Condition::new(
                        "dst_ip",
                        Op::Regex,
                        r"^(255\.255\.255\.255|\d+\.\d+\.\d+\.255|22[4-9]\.\d+\.\d+\.\d+|23\d\.\d+\.\d+\.\d+|[fF][fF][0-9a-fA-F]{2}:.*)$",
                    ),
                ],
            },
            Action::Aggregate {
                by: vec![
                    "host".into(),
                    "src_ip".into(),
                    "dst_ip".into(),
                    "destination.port".into(),
                ],
                window_secs: 3600,
            },
        ),
    ]
}

// --- storage -----------------------------------------------------------------

pub fn list(conn: &Connection) -> Result<Vec<FilterRule>> {
    let mut st = conn.prepare("SELECT json FROM noise_filters")?;
    let mut out = st
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|r| {
            let j = r?;
            serde_json::from_str::<FilterRule>(&j).map_err(|e| FilterError::Data(e.to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    out.sort_by(|a, b| (a.position, &a.id).cmp(&(b.position, &b.id)));
    Ok(out)
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<FilterRule>> {
    conn.query_row("SELECT json FROM noise_filters WHERE id = ?1", [id], |r| {
        r.get::<_, String>(0)
    })
    .optional()?
    .map(|j| serde_json::from_str(&j).map_err(|e| FilterError::Data(e.to_string())))
    .transpose()
}

/// Validates and stores a rule (new or replacing one with the same id).
pub fn put(conn: &Connection, rule: &FilterRule, by: &str, now: OffsetDateTime) -> Result<()> {
    rule.validate()?;
    let exists = get(conn, &rule.id)?.is_some();
    if !exists {
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM noise_filters", [], |r| r.get(0))?;
        if n as usize >= MAX_FILTERS {
            return invalid(format!("at most {MAX_FILTERS} ingest filters"));
        }
    }
    let json = serde_json::to_string(rule).map_err(|e| FilterError::Data(e.to_string()))?;
    conn.execute(
        "INSERT INTO noise_filters (id, json, updated, updated_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET json = ?2, updated = ?3, updated_by = ?4",
        params![rule.id, json, ts(now), by],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection, id: &str) -> Result<FilterRule> {
    let r = get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("filter {id}")))?;
    conn.execute("DELETE FROM noise_filters WHERE id = ?1", [id])?;
    Ok(r)
}

/// Installs the shipped defaults that were never installed; returns how many.
pub fn install_defaults(conn: &Connection, now: OffsetDateTime) -> Result<usize> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS noise_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    )?;
    let mut n = 0;
    for r in defaults(now) {
        let key = format!("default-filter:{}", r.id);
        let done: Option<String> = conn
            .query_row("SELECT value FROM noise_meta WHERE key = ?1", [&key], |x| {
                x.get(0)
            })
            .optional()?;
        if done.is_some() {
            continue;
        }
        if get(conn, &r.id)?.is_none() {
            put(conn, &r, "airgap-secops", now)?;
            n += 1;
        }
        conn.execute(
            "INSERT INTO noise_meta (key, value) VALUES (?1, ?2)",
            params![key, ts(now).to_string()],
        )?;
    }
    Ok(n)
}

/// Adds counters to the hourly table.
pub fn save_hits(conn: &Connection, hits: &[(String, i64, Hits)]) -> Result<()> {
    for (rule, hour, h) in hits {
        conn.execute(
            "INSERT INTO noise_filter_hits (rule_id, hour, matched, dropped, aggregated)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(rule_id, hour) DO UPDATE SET matched = matched + ?3,
                dropped = dropped + ?4, aggregated = aggregated + ?5",
            params![
                rule,
                hour,
                h.matched as i64,
                h.dropped as i64,
                h.aggregated as i64
            ],
        )?;
    }
    Ok(())
}

/// One rule's counters per hour since `since`, oldest first.
pub fn hourly_hits(
    conn: &Connection,
    rule: &str,
    since: OffsetDateTime,
) -> Result<Vec<(i64, Hits)>> {
    let mut st = conn.prepare(
        "SELECT hour, matched, dropped, aggregated FROM noise_filter_hits
         WHERE rule_id = ?1 AND hour >= ?2 ORDER BY hour",
    )?;
    let rows = st.query_map(params![rule, hour_of(since)], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            Hits {
                matched: r.get::<_, i64>(1)? as u64,
                dropped: r.get::<_, i64>(2)? as u64,
                aggregated: r.get::<_, i64>(3)? as u64,
            },
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Totals per rule since `since`, saved and pending together.
pub fn total_hits(
    conn: &Connection,
    since: OffsetDateTime,
    pending: &[(String, i64, Hits)],
) -> Result<BTreeMap<String, Hits>> {
    let mut st = conn.prepare(
        "SELECT rule_id, SUM(matched), SUM(dropped), SUM(aggregated) FROM noise_filter_hits
         WHERE hour >= ?1 GROUP BY rule_id",
    )?;
    let mut out: BTreeMap<String, Hits> = BTreeMap::new();
    for r in st.query_map([hour_of(since)], |r| {
        Ok((
            r.get::<_, String>(0)?,
            Hits {
                matched: r.get::<_, i64>(1)? as u64,
                dropped: r.get::<_, i64>(2)? as u64,
                aggregated: r.get::<_, i64>(3)? as u64,
            },
        ))
    })? {
        let (k, h) = r?;
        out.insert(k, h);
    }
    for (rule, hour, h) in pending {
        if *hour >= hour_of(since) {
            out.entry(rule.clone()).or_default().add(h);
        }
    }
    Ok(out)
}

pub fn prune_hits(conn: &Connection, before: OffsetDateTime) -> Result<usize> {
    Ok(conn.execute(
        "DELETE FROM noise_filter_hits WHERE hour < ?1",
        [hour_of(before)],
    )?)
}

// --- dry run -----------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ValueCount {
    pub value: String,
    pub count: u64,
}

/// What a filter would have done to the stored events of a time range.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DryRun {
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// Stored events looked at (those the query part selects).
    pub scanned: u64,
    /// The scan stopped at its cap; the counts cover the newest events only.
    pub truncated: bool,
    pub matched: u64,
    /// Matching events left alone because they are security-relevant.
    pub protected: u64,
    pub dropped: u64,
    pub kept: u64,
    /// For `aggregate`: the events that would have been stored instead.
    pub aggregated_into: u64,
    /// For `keep_fields` and `strip_fields`: events that would lose fields.
    pub thinned: u64,
    pub bytes_matched: u64,
    pub bytes_saved: u64,
    pub by_host: Vec<ValueCount>,
    pub by_kind: Vec<ValueCount>,
    /// Up to ten matching events, newest first.
    pub samples: Vec<Event>,
}

fn top(m: HashMap<String, u64>) -> Vec<ValueCount> {
    let mut v: Vec<ValueCount> = m
        .into_iter()
        .map(|(value, count)| ValueCount { value, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    v.truncate(10);
    v
}

/// Runs a rule, alone and as if first, over the stored events in `range`
/// (newest first, at most `max_scan` of them). Stores and changes nothing.
pub fn dry_run(
    rule: &FilterRule,
    store: &Store,
    kg: &KnownGood,
    range: TimeRange,
    max_scan: u64,
) -> Result<DryRun> {
    let m = rule.validate()?;
    let scan_filter = m.search.clone().unwrap_or(Filter::All);
    let mut d = DryRun {
        from: range.from,
        to: range.to,
        scanned: 0,
        truncated: false,
        matched: 0,
        protected: 0,
        dropped: 0,
        kept: 0,
        aggregated_into: 0,
        thinned: 0,
        bytes_matched: 0,
        bytes_saved: 0,
        by_host: Vec::new(),
        by_kind: Vec::new(),
        samples: Vec::new(),
    };
    let mut hosts: HashMap<String, u64> = HashMap::new();
    let mut kinds: HashMap<String, u64> = HashMap::new();
    let mut seen_keys: HashSet<(String, i64)> = HashSet::new();
    let mut sample_n: u64 = 0;
    store
        .scan(&scan_filter, range, &mut |e: Event| {
            d.scanned += 1;
            if m.matches(&e, kg) {
                if is_security_event(&e) {
                    d.protected += 1;
                } else {
                    d.matched += 1;
                    let size = approx_bytes(&e);
                    d.bytes_matched += size;
                    *hosts.entry(e.host.clone()).or_default() += 1;
                    *kinds.entry(e.kind.clone()).or_default() += 1;
                    match &rule.action {
                        Action::Pass => d.kept += 1,
                        Action::Drop => {
                            d.dropped += 1;
                            d.bytes_saved += size;
                        }
                        Action::KeepFields { fields } | Action::StripFields { fields } => {
                            let keep_list = matches!(rule.action, Action::KeepFields { .. });
                            let removed: u64 = e
                                .fields
                                .iter()
                                .filter(|(k, _)| listed(fields, k) != keep_list)
                                .map(|(k, v)| (k.len() + v.len() + 6) as u64)
                                .sum();
                            d.kept += 1;
                            if removed > 0 {
                                d.thinned += 1;
                                d.bytes_saved += removed;
                            }
                        }
                        Action::Sample { every } => {
                            if sample_n.is_multiple_of(u64::from(*every)) {
                                d.kept += 1;
                            } else {
                                d.dropped += 1;
                                d.bytes_saved += size;
                            }
                            sample_n += 1;
                        }
                        Action::Aggregate { by, window_secs } => {
                            let key = by
                                .iter()
                                .map(|f| e.get(f).unwrap_or_default())
                                .collect::<Vec<_>>()
                                .join("\u{1f}");
                            let bucket = e.time.unix_timestamp().div_euclid(*window_secs as i64);
                            if seen_keys.insert((key, bucket)) {
                                d.aggregated_into += 1;
                                d.kept += 1;
                            } else {
                                d.dropped += 1;
                                d.bytes_saved += size;
                            }
                        }
                    }
                    if d.samples.len() < SAMPLES {
                        d.samples.push(e);
                    }
                }
            }
            d.scanned < max_scan
        })
        .map_err(|e| FilterError::Store(e.to_string()))?;
    d.truncated = d.scanned >= max_scan;
    d.by_host = top(hosts);
    d.by_kind = top(kinds);
    Ok(d)
}
