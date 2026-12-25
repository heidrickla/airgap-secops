//! The rule engine: stream rules per event, scheduled rules per interval.

use crate::cond::{Cond, Expr};
use crate::error::RuleError;
use crate::fieldtest::Selection;
use crate::rule::{Rule, RuleKind, load_dir};
use crate::window::Windows;
use secops_core::{Alert, Entity, EntityKind, Event, QueryEngine, TimeRange};
use std::cell::Cell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use time::OffsetDateTime;
use uuid::Uuid;

/// Rows a scheduled query may return per run.
const ROW_LIMIT: usize = 1000;

struct Grouping {
    count: usize,
    by: Vec<String>,
    distinct: Option<String>,
    within: i64,
    /// The distinct values must include a public address.
    require_public: bool,
}

struct Stream {
    selections: Vec<Selection>,
    expr: Expr,
    threshold: Option<Grouping>,
    /// Index of the prior selection and its grouping.
    prior: Option<(usize, Grouping)>,
}

struct Scheduled {
    query: String,
    every: i64,
    range: i64,
}

enum Compiled {
    Stream(Stream),
    Scheduled(Scheduled),
}

#[derive(Default)]
struct State {
    thr: Option<Windows>,
    prior: Option<Windows>,
    last_run: Option<OffsetDateTime>,
    /// Scheduled: row key to when it last alerted.
    seen: HashMap<String, OffsetDateTime>,
}

struct Entry {
    rule: Rule,
    compiled: Compiled,
    state: Mutex<State>,
}

pub(crate) fn compile(rule: &Rule) -> Result<(), RuleError> {
    compile_entry(rule.clone()).map(|_| ())
}

fn grouping(
    id: &str,
    count: u32,
    within: crate::span::Span,
    by: &[String],
    distinct: Option<&String>,
) -> Result<Grouping, RuleError> {
    if count == 0 {
        return Err(RuleError::invalid(id, "count must be at least 1"));
    }
    if within.0 == 0 {
        return Err(RuleError::invalid(id, "within must be longer than zero"));
    }
    Ok(Grouping {
        count: count as usize,
        by: by.to_vec(),
        distinct: distinct.cloned(),
        within: within.secs(),
        require_public: false,
    })
}

fn compile_entry(rule: Rule) -> Result<Entry, RuleError> {
    let id = rule.id.as_str();
    if id.is_empty() || id.contains(char::is_whitespace) {
        return Err(RuleError::invalid(
            id,
            "id must be non-empty and have no spaces",
        ));
    }
    let mut state = State::default();
    let compiled = match rule.kind {
        RuleKind::Stream => {
            let det = rule
                .detection
                .as_ref()
                .ok_or_else(|| RuleError::invalid(id, "a stream rule needs `detection`"))?;
            if rule.query.is_some() || rule.every.is_some() {
                return Err(RuleError::invalid(
                    id,
                    "`query` and `every` belong to scheduled rules",
                ));
            }
            let mut names = Vec::new();
            let mut selections = Vec::new();
            for (name, v) in &det.selections {
                let sel = Selection::compile(v)
                    .map_err(|e| RuleError::invalid(id, format!("selection `{name}`: {e}")))?;
                names.push(name.clone());
                selections.push(sel);
            }
            let cond =
                Cond::parse(&det.condition).map_err(|e| RuleError::invalid(id, e.to_string()))?;
            let expr = cond
                .resolve(&names)
                .map_err(|e| RuleError::invalid(id, e))?;
            if rule.threshold.is_some() && rule.prior.is_some() {
                return Err(RuleError::invalid(
                    id,
                    "use either `threshold` or `prior`, not both",
                ));
            }
            let threshold = match &rule.threshold {
                Some(t) => {
                    let mut g = grouping(id, t.count, t.within, &t.by, t.distinct.as_ref())?;
                    if t.require_public {
                        if t.distinct.is_none() {
                            return Err(RuleError::invalid(
                                id,
                                "`require_public` needs `distinct` naming an address field",
                            ));
                        }
                        g.require_public = true;
                    }
                    state.thr = Some(Windows::new(g.within));
                    Some(g)
                }
                None => None,
            };
            let prior = match &rule.prior {
                Some(p) => {
                    let idx = names
                        .iter()
                        .position(|n| *n == p.selection)
                        .ok_or_else(|| {
                            RuleError::invalid(
                                id,
                                format!("prior names unknown selection `{}`", p.selection),
                            )
                        })?;
                    let g = grouping(id, p.count, p.within, &p.by, None)?;
                    state.prior = Some(Windows::new(g.within));
                    Some((idx, g))
                }
                None => None,
            };
            Compiled::Stream(Stream {
                selections,
                expr,
                threshold,
                prior,
            })
        }
        RuleKind::Scheduled => {
            let query = rule
                .query
                .clone()
                .filter(|q| !q.trim().is_empty())
                .ok_or_else(|| RuleError::invalid(id, "a scheduled rule needs `query`"))?;
            let every = rule
                .every
                .ok_or_else(|| RuleError::invalid(id, "a scheduled rule needs `every`"))?;
            if every.0 == 0 {
                return Err(RuleError::invalid(id, "`every` must be longer than zero"));
            }
            if rule.detection.is_some() || rule.threshold.is_some() || rule.prior.is_some() {
                return Err(RuleError::invalid(
                    id,
                    "`detection`, `threshold` and `prior` belong to stream rules",
                ));
            }
            let range = rule.range.unwrap_or(every);
            Compiled::Scheduled(Scheduled {
                query,
                every: every.secs(),
                range: range.secs(),
            })
        }
    };
    Ok(Entry {
        rule,
        compiled,
        state: Mutex::new(state),
    })
}

fn lock(m: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Group key from the `by` fields; None when the event lacks one (it cannot be grouped).
/// Whether a text value is an address outside the private (RFC 1918, CGNAT,
/// IPv6 unique local), loopback, link-local and unspecified ranges. The
/// documentation ranges count as public: they stand in for public addresses
/// in rule tests and examples.
fn is_public_ip(v: &str) -> bool {
    use std::net::IpAddr;
    let Ok(ip) = v.trim().parse::<IpAddr>() else {
        return false;
    };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

fn group_key(by: &[String], ev: &Event) -> Option<String> {
    let mut key = String::new();
    for f in by {
        key.push_str(&ev.get(f)?);
        key.push('\u{1f}');
    }
    Some(key)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}...")
    }
}

pub struct Engine {
    entries: Vec<Entry>,
}

impl Engine {
    /// Compiles the rules; any invalid rule fails the whole load so nothing runs half-checked.
    pub fn new(rules: Vec<Rule>) -> Result<Engine, RuleError> {
        let mut engine = Engine {
            entries: Vec::new(),
        };
        for r in rules {
            engine.upsert(r)?;
        }
        Ok(engine)
    }

    /// Loads every rule file under `dir`.
    pub fn from_dir(dir: &Path) -> Result<Engine, RuleError> {
        Engine::new(load_dir(dir)?)
    }

    pub fn rules(&self) -> Vec<&Rule> {
        self.entries.iter().map(|e| &e.rule).collect()
    }

    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.entries
            .iter()
            .find(|e| e.rule.id == id)
            .map(|e| &e.rule)
    }

    /// Adds a rule or replaces the one with the same id (its counters start fresh).
    pub fn upsert(&mut self, rule: Rule) -> Result<(), RuleError> {
        let entry = compile_entry(rule)?;
        match self.entries.iter_mut().find(|e| e.rule.id == entry.rule.id) {
            Some(slot) => *slot = entry,
            None => self.entries.push(entry),
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.rule.id != id);
        self.entries.len() != before
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        match self.entries.iter_mut().find(|e| e.rule.id == id) {
            Some(e) => {
                e.rule.enabled = enabled;
                true
            }
            None => false,
        }
    }

    /// Runs every enabled stream rule on one event.
    pub fn evaluate(&self, ev: &Event) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for entry in &self.entries {
            if !entry.rule.enabled {
                continue;
            }
            if let Compiled::Stream(s) = &entry.compiled {
                self.eval_stream(entry, s, ev, &mut alerts);
            }
        }
        alerts
    }

    fn eval_stream(&self, entry: &Entry, s: &Stream, ev: &Event, out: &mut Vec<Alert>) {
        let cache: Vec<Cell<Option<bool>>> = vec![Cell::new(None); s.selections.len()];
        let hit = |i: usize| -> bool {
            if let Some(v) = cache[i].get() {
                return v;
            }
            let v = s.selections[i].matches(ev);
            cache[i].set(Some(v));
            v
        };
        let matched = s.expr.eval(&hit);
        let t = ev.time.unix_timestamp();
        let mut state = lock(&entry.state);

        if matched {
            if let Some((_, g)) = &s.prior {
                if let Some(key) = group_key(&g.by, ev)
                    && let Some(w) = state.prior.as_mut()
                    && w.count(&key, t, false) >= g.count
                {
                    let mut ids = w.take(&key);
                    ids.push(ev.id);
                    let summary = format!(
                        "{}: matched after {}+ earlier events for {}",
                        entry.rule.title,
                        g.count,
                        describe_group(&g.by, ev)
                    );
                    out.push(self.alert(entry, ev, ids, summary));
                }
            } else if let Some(g) = &s.threshold {
                if let Some(key) = group_key(&g.by, ev) {
                    let value = match &g.distinct {
                        Some(f) => ev.get(f),
                        None => None,
                    };
                    if g.distinct.is_none() || value.is_some() {
                        let distinct = g.distinct.is_some();
                        if let Some(w) = state.thr.as_mut() {
                            w.push(&key, t, ev.id, value);
                            if w.count(&key, t, distinct) >= g.count
                                && (!g.require_public || w.any_value(&key, is_public_ip))
                            {
                                let ids = w.take(&key);
                                let what = match &g.distinct {
                                    Some(f) => format!("{} distinct {f} values", g.count),
                                    None => format!("{} events", g.count),
                                };
                                let summary = format!(
                                    "{}: {what} within {} for {}",
                                    entry.rule.title,
                                    crate::span::Span(g.within as u64),
                                    describe_group(&g.by, ev)
                                );
                                out.push(self.alert(entry, ev, ids, summary));
                            }
                        }
                    }
                }
            } else {
                let summary = format!("{}: {}", entry.rule.title, truncate(&ev.message, 200));
                out.push(self.alert(entry, ev, vec![ev.id], summary));
            }
        }

        if let Some((idx, g)) = &s.prior
            && hit(*idx)
            && let Some(key) = group_key(&g.by, ev)
            && let Some(w) = state.prior.as_mut()
        {
            w.push(&key, t, ev.id, None);
        }
    }

    fn alert(&self, entry: &Entry, ev: &Event, event_ids: Vec<Uuid>, summary: String) -> Alert {
        Alert {
            id: Uuid::now_v7(),
            time: ev.time,
            rule_id: entry.rule.id.clone(),
            title: entry.rule.title.clone(),
            severity: entry.rule.severity,
            risk: entry.rule.risk,
            techniques: entry.rule.techniques.clone(),
            entities: ev.entities(),
            event_ids,
            summary,
            server_name: None,
            incident_id: None,
        }
    }

    /// Runs every enabled scheduled rule that is due at `now` and returns one alert per new row.
    /// A row that alerted is not alerted again until the longer of `every` and `range` has passed.
    pub fn run_scheduled(&self, q: &dyn QueryEngine, now: OffsetDateTime) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for entry in &self.entries {
            if !entry.rule.enabled {
                continue;
            }
            let Compiled::Scheduled(sc) = &entry.compiled else {
                continue;
            };
            let mut state = lock(&entry.state);
            if let Some(last) = state.last_run
                && (now - last).whole_seconds() < sc.every
            {
                continue;
            }
            state.last_run = Some(now);
            let fmt = &time::format_description::well_known::Rfc3339;
            let since = (now - time::Duration::seconds(sc.every))
                .format(fmt)
                .unwrap_or_default();
            let query = sc
                .query
                .replace("{since}", &since)
                .replace("{now}", &now.format(fmt).unwrap_or_default());
            let range = TimeRange {
                from: now - time::Duration::seconds(sc.range),
                to: now,
            };
            let result = match q.run(&query, range, ROW_LIMIT) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(rule = %entry.rule.id, error = %e, "scheduled rule query failed");
                    continue;
                }
            };
            let window = time::Duration::seconds(sc.every.max(sc.range));
            state.seen.retain(|_, at| now - *at < window);
            for row in &result.rows {
                let key = row_key(&entry.rule.key, row);
                if state.seen.contains_key(&key) {
                    continue;
                }
                state.seen.insert(key, now);
                alerts.push(self.row_alert(entry, row, now));
            }
        }
        alerts
    }

    fn row_alert(&self, entry: &Entry, row: &secops_core::Row, now: OffsetDateTime) -> Alert {
        let text = |k: &str| row.get(k).and_then(cell_text).filter(|s| !s.is_empty());
        let mut entities = Vec::new();
        for (col, kind) in [
            ("user", EntityKind::User),
            ("host", EntityKind::Host),
            ("src_ip", EntityKind::Ip),
            ("dst_ip", EntityKind::Ip),
            ("process", EntityKind::Process),
            ("domain", EntityKind::Domain),
            ("hash", EntityKind::Hash),
        ] {
            if let Some(v) = text(col) {
                entities.push(Entity::new(kind, &v));
            }
        }
        entities.sort();
        entities.dedup();
        let cols: Vec<String> = row
            .iter()
            .filter(|(k, _)| !k.starts_with('_'))
            .filter_map(|(k, v)| cell_text(v).map(|t| format!("{k}={t}")))
            .take(8)
            .collect();
        let event_ids = text("_id")
            .and_then(|s| Uuid::parse_str(&s).ok())
            .into_iter()
            .collect();
        Alert {
            id: Uuid::now_v7(),
            time: now,
            rule_id: entry.rule.id.clone(),
            title: entry.rule.title.clone(),
            severity: entry.rule.severity,
            risk: entry.rule.risk,
            techniques: entry.rule.techniques.clone(),
            entities,
            event_ids,
            summary: format!("{}: {}", entry.rule.title, cols.join(", ")),
            server_name: None,
            incident_id: None,
        }
    }
}

fn describe_group(by: &[String], ev: &Event) -> String {
    if by.is_empty() {
        return "all events".to_owned();
    }
    by.iter()
        .map(|f| format!("{f}={}", ev.get(f).unwrap_or_default()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn cell_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn row_key(cols: &[String], row: &secops_core::Row) -> String {
    if cols.is_empty() {
        return serde_json::to_string(row).unwrap_or_default();
    }
    cols.iter()
        .map(|c| row.get(c).and_then(cell_text).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\u{1f}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_core::{QueryError, QueryResult, Row};

    fn rule(yaml: &str) -> Rule {
        Rule::from_yaml(yaml).unwrap()
    }

    fn ev(secs: i64, user: &str, ip: &str, action: &str) -> Event {
        let mut e = Event::new("syslog", "web1", "msg");
        e.time = OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap();
        e.user = Some(user.into());
        e.src_ip = Some(ip.into());
        e.action = Some(action.into());
        e.kind = "sshd".into();
        e
    }

    const BASE: &str = "id: r\ntitle: T\nkind: stream\nseverity: high\nrisk: 30\n";

    #[test]
    fn simple_rule_fires_and_carries_rule_metadata() {
        let eng = Engine::new(vec![rule(&format!(
            "{BASE}techniques: [{{id: T1110, tactic: credential-access}}]\ndetection:\n  s: {{action: login_failure}}\n  condition: s\n"
        ))])
        .unwrap();
        let a = eng.evaluate(&ev(0, "bob", "1.1.1.1", "login_failure"));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].risk, 30);
        assert_eq!(a[0].techniques[0].id, "T1110");
        assert!(
            eng.evaluate(&ev(0, "bob", "1.1.1.1", "login_success"))
                .is_empty()
        );
    }

    #[test]
    fn threshold_counts_per_group_in_a_sliding_window_and_resets() {
        let eng = Engine::new(vec![rule(&format!(
            "{BASE}detection:\n  s: {{action: login_failure}}\n  condition: s\nthreshold: {{count: 3, within: 1m, by: [src_ip]}}\n"
        ))])
        .unwrap();
        let mut fired = 0;
        for (t, ip) in [(0, "a"), (1, "b"), (2, "a"), (3, "b"), (4, "a")] {
            fired += eng.evaluate(&ev(t, "u", ip, "login_failure")).len();
        }
        assert_eq!(fired, 1, "only group a reached 3");
        // Slow events fall out of the window.
        let eng2 = Engine::new(vec![rule(&format!(
            "{BASE}detection:\n  s: {{action: login_failure}}\n  condition: s\nthreshold: {{count: 3, within: 1m, by: [src_ip]}}\n"
        ))])
        .unwrap();
        let n: usize = (0..6)
            .map(|i| eng2.evaluate(&ev(i * 40, "u", "a", "login_failure")).len())
            .sum();
        assert_eq!(n, 0);
    }

    #[test]
    fn distinct_threshold_counts_values() {
        let eng = Engine::new(vec![rule(&format!(
            "{BASE}detection:\n  s: {{action: login_failure}}\n  condition: s\nthreshold: {{count: 3, within: 5m, by: [src_ip], distinct: user}}\n"
        ))])
        .unwrap();
        let mut n = 0;
        for (t, u) in [(0, "a"), (1, "a"), (2, "a"), (3, "b"), (4, "c")] {
            n += eng.evaluate(&ev(t, u, "9.9.9.9", "login_failure")).len();
        }
        assert_eq!(n, 1);
    }

    #[test]
    fn require_public_ignores_groups_of_internal_addresses_only() {
        let yaml = format!(
            "{BASE}detection:\n  s: {{action: login_success}}\n  condition: s\nthreshold: {{count: 2, within: 1m, by: [user], distinct: src_ip, require_public: true}}\n"
        );
        let eng = Engine::new(vec![rule(&yaml)]).unwrap();
        let mut n = 0;
        for (t, ip) in [
            (0, "10.0.0.5"),
            (1, "127.0.0.1"),
            (2, "192.168.1.9"),
            (3, "::1"),
        ] {
            n += eng.evaluate(&ev(t, "bob", ip, "login_success")).len();
        }
        assert_eq!(n, 0, "internal and loopback addresses are not travel");
        // A public address joining the window fires once.
        let a = eng.evaluate(&ev(4, "bob", "203.0.113.9", "login_success"));
        assert_eq!(a.len(), 1);
        // Without require_public the same internal pair fires.
        let plain = Engine::new(vec![rule(&format!(
            "{BASE}detection:\n  s: {{action: login_success}}\n  condition: s\nthreshold: {{count: 2, within: 1m, by: [user], distinct: src_ip}}\n"
        ))])
        .unwrap();
        let n: usize = [(0, "10.0.0.5"), (1, "127.0.0.1")]
            .into_iter()
            .map(|(t, ip)| plain.evaluate(&ev(t, "bob", ip, "login_success")).len())
            .sum();
        assert_eq!(n, 1);
        // It needs distinct.
        assert!(
            Rule::from_yaml(&format!(
                "{BASE}detection:\n  s: {{a: b}}\n  condition: s\nthreshold: {{count: 2, within: 1m, require_public: true}}\n"
            ))
            .is_err()
        );
        assert!(is_public_ip("198.51.100.4") && is_public_ip("2001:db8::1"));
        assert!(
            !is_public_ip("100.64.0.1")
                && !is_public_ip("fd00::1")
                && !is_public_ip("::ffff:10.0.0.1")
        );
    }

    #[test]
    fn prior_requires_earlier_matches_in_the_same_group() {
        let yaml = format!(
            "{BASE}detection:\n  fail: {{action: login_failure}}\n  ok: {{action: login_success}}\n  condition: ok\nprior: {{selection: fail, count: 3, within: 10m, by: [src_ip]}}\n"
        );
        let eng = Engine::new(vec![rule(&yaml)]).unwrap();
        for t in 0..3 {
            assert!(eng.evaluate(&ev(t, "u", "a", "login_failure")).is_empty());
        }
        assert!(eng.evaluate(&ev(5, "u", "b", "login_success")).is_empty());
        let a = eng.evaluate(&ev(6, "u", "a", "login_success"));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].event_ids.len(), 4);
        assert!(
            eng.evaluate(&ev(7, "u", "a", "login_success")).is_empty(),
            "burst alerts once"
        );
    }

    #[test]
    fn disabled_rules_do_not_fire_and_validation_catches_mistakes() {
        let mut eng = Engine::new(vec![rule(&format!(
            "{BASE}enabled: false\ndetection:\n  s: {{action: x}}\n  condition: s\n"
        ))])
        .unwrap();
        assert!(eng.evaluate(&ev(0, "u", "a", "x")).is_empty());
        assert!(eng.set_enabled("r", true));
        assert_eq!(eng.evaluate(&ev(0, "u", "a", "x")).len(), 1);
        for bad in [
            "detection:\n  s: {a: b}\n  condition: t\n",
            "detection:\n  s: {a: b}\n  condition: s and\n",
            "detection:\n  s: {a|re: '('}\n  condition: s\n",
            "detection:\n  s: {a: b}\n  condition: s\nthreshold: {count: 0, within: 1m}\n",
            "detection:\n  s: {a: b}\n  condition: s\nbogus: 1\n",
            "",
        ] {
            assert!(Rule::from_yaml(&format!("{BASE}{bad}")).is_err(), "{bad}");
        }
        let err = Rule::from_yaml("id: r\ntitle: [\n").unwrap_err();
        assert!(matches!(err, RuleError::Yaml { line, .. } if line > 0));
    }

    struct Fake(Vec<Row>, Mutex<Vec<String>>);
    impl QueryEngine for Fake {
        fn run(&self, q: &str, _: TimeRange, _: usize) -> Result<QueryResult, QueryError> {
            self.1.lock().unwrap().push(q.to_owned());
            Ok(QueryResult {
                rows: self.0.clone(),
                ..Default::default()
            })
        }
    }

    fn row(user: &str) -> Row {
        let mut r = Row::new();
        r.insert("user".into(), user.into());
        r.insert("count".into(), 3.into());
        r
    }

    #[test]
    fn scheduled_rules_run_when_due_and_dedupe_rows() {
        let eng = Engine::new(vec![rule(
            "id: s\ntitle: S\nkind: scheduled\nquery: 'x first>\"{since}\"'\nevery: 5m\nrange: 1h\nkey: [user]\nrisk: 10\n",
        )])
        .unwrap();
        let q = Fake(vec![row("bob"), row("amy")], Mutex::new(Vec::new()));
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let a = eng.run_scheduled(&q, t0);
        assert_eq!(a.len(), 2);
        assert!(a[0].entities.iter().any(|e| e.kind == EntityKind::User));
        assert!(
            q.1.lock().unwrap()[0].contains("2027-"),
            "since is replaced"
        );
        // Not due yet.
        assert!(
            eng.run_scheduled(&q, t0 + time::Duration::minutes(1))
                .is_empty()
        );
        assert_eq!(q.1.lock().unwrap().len(), 1);
        // Due, but the same rows are inside the dedup window.
        assert!(
            eng.run_scheduled(&q, t0 + time::Duration::minutes(6))
                .is_empty()
        );
        // After the window they alert again.
        assert_eq!(
            eng.run_scheduled(&q, t0 + time::Duration::minutes(70))
                .len(),
            2
        );
    }

    #[test]
    fn a_failing_query_yields_no_alerts_and_does_not_panic() {
        struct Broken;
        impl QueryEngine for Broken {
            fn run(&self, _: &str, _: TimeRange, _: usize) -> Result<QueryResult, QueryError> {
                Err(QueryError::Storage("down".into()))
            }
        }
        let eng = Engine::new(vec![rule(
            "id: s\ntitle: S\nkind: scheduled\nquery: x\nevery: 1m\n",
        )])
        .unwrap();
        assert!(
            eng.run_scheduled(&Broken, OffsetDateTime::now_utc())
                .is_empty()
        );
    }
}
