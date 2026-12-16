//! When each crown-jewel source last sent an event, and an event when one goes
//! silent for longer than its expected interval (and another when it comes
//! back). A source never heard from is "waiting", not silent, so a fresh
//! install or an estate without that system raises nothing.
//!
//! The ingest writer calls [`Health::observe`] per batch (memory only); the
//! minute timer calls [`Health::check`], which saves the state to SQLite so a
//! restart keeps each source's last event and whether it already alerted.

use crate::sources::{self, SourceDef};
use crate::{CrownConfig, CrownError};
use rusqlite::{Connection, params};
use secops_core::{Event, Severity};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use time::OffsetDateTime;

/// The kind of the events this monitor makes; rule `crown-source-silent` turns
/// `source_silent` into an alert.
pub const KIND: &str = "secops.source";

#[derive(Debug, Clone, Default)]
struct State {
    last_seen: Option<i64>,
    /// Set while the source is silent and its silence was reported.
    silent_since: Option<i64>,
    /// (unix hour, events) per slot `hour % 24`.
    hours: [(i64, u64); 24],
}

impl State {
    fn events_24h(&self, now_hour: i64) -> u64 {
        self.hours
            .iter()
            .filter(|(h, _)| *h > now_hour - 24)
            .map(|(_, n)| n)
            .sum()
    }
}

/// One row of the Sources page's crown-jewel table.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SourceStatus {
    pub id: String,
    pub label: String,
    pub why: String,
    /// `ok`, `silent`, `waiting` (never heard from) or `ignored`.
    pub state: String,
    pub expected_seconds: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen: Option<OffsetDateTime>,
    /// Seconds since the last event, when there was one.
    pub age_seconds: Option<i64>,
    pub events_24h: u64,
    /// The docs/CROWN.md heading with its setup.
    pub setup: String,
    pub dashboard: String,
}

pub struct Health {
    db: Mutex<Connection>,
    states: Mutex<BTreeMap<&'static str, State>>,
    expected: BTreeMap<&'static str, u64>,
    ignored: Vec<String>,
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS crown_source_health (
            id TEXT PRIMARY KEY,
            last_seen INTEGER,
            silent_since INTEGER
        )",
    )
}

impl Health {
    pub fn new(db: Connection, cfg: &CrownConfig) -> Result<Self, CrownError> {
        init(&db)?;
        let mut states = BTreeMap::new();
        {
            let mut st =
                db.prepare("SELECT id, last_seen, silent_since FROM crown_source_health")?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })?;
            for row in rows {
                let (id, last_seen, silent_since) = row?;
                if let Some(def) = sources::find(&id) {
                    states.insert(
                        def.id,
                        State {
                            last_seen,
                            silent_since,
                            hours: [(i64::MIN, 0); 24],
                        },
                    );
                }
            }
        }
        let expected = sources::SOURCES
            .iter()
            .map(|s| {
                (
                    s.id,
                    cfg.expected_seconds
                        .get(s.id)
                        .copied()
                        .unwrap_or(s.expected_secs),
                )
            })
            .collect();
        Ok(Health {
            db: Mutex::new(db),
            states: Mutex::new(states),
            expected,
            ignored: cfg.ignore.clone(),
        })
    }

    fn states(&self) -> MutexGuard<'_, BTreeMap<&'static str, State>> {
        self.states.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Notes the events of a stored batch. `now` is when they arrived: a source
    /// replaying old records is still alive.
    pub fn observe(&self, events: &[Event], now: OffsetDateTime) {
        let t = now.unix_timestamp();
        let hour = t.div_euclid(3600);
        let mut g = self.states();
        for ev in events {
            if ev.kind == KIND {
                continue;
            }
            let Some(def) = sources::source_of(ev) else {
                continue;
            };
            let s = g.entry(def.id).or_insert_with(|| State {
                hours: [(i64::MIN, 0); 24],
                ..State::default()
            });
            s.last_seen = Some(s.last_seen.map_or(t, |l| l.max(t)));
            let slot = &mut s.hours[hour.rem_euclid(24) as usize];
            if slot.0 != hour {
                *slot = (hour, 0);
            }
            slot.1 += 1;
        }
    }

    /// The silence and recovery events due now; saves the state.
    pub fn check(&self, now: OffsetDateTime) -> Result<Vec<Event>, CrownError> {
        let t = now.unix_timestamp();
        let mut out = Vec::new();
        let mut g = self.states();
        for def in sources::SOURCES {
            if self.ignored.iter().any(|i| i == def.id) {
                continue;
            }
            let Some(s) = g.get_mut(def.id) else {
                continue;
            };
            let Some(last) = s.last_seen else {
                continue;
            };
            let expected = self.expected[def.id];
            let gap = t - last;
            match s.silent_since {
                None if gap > expected as i64 => {
                    s.silent_since = Some(t);
                    out.push(event(def, "source_silent", last, gap, expected, now));
                }
                Some(_) if gap <= expected as i64 => {
                    s.silent_since = None;
                    out.push(event(def, "source_resumed", last, gap, expected, now));
                }
                _ => {}
            }
        }
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        for (id, s) in g.iter() {
            db.execute(
                "INSERT INTO crown_source_health (id, last_seen, silent_since) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen,
                    silent_since = excluded.silent_since",
                params![id, s.last_seen, s.silent_since],
            )?;
        }
        Ok(out)
    }

    pub fn status(&self, now: OffsetDateTime) -> Vec<SourceStatus> {
        let t = now.unix_timestamp();
        let hour = t.div_euclid(3600);
        let g = self.states();
        sources::SOURCES
            .iter()
            .map(|def| {
                let s = g.get(def.id);
                let expected = self.expected[def.id];
                let last = s.and_then(|s| s.last_seen);
                let age = last.map(|l| (t - l).max(0));
                let state = if self.ignored.iter().any(|i| i == def.id) {
                    "ignored"
                } else {
                    match age {
                        None => "waiting",
                        Some(a) if a > expected as i64 => "silent",
                        Some(_) => "ok",
                    }
                };
                SourceStatus {
                    id: def.id.to_owned(),
                    label: def.label.to_owned(),
                    why: def.why.to_owned(),
                    state: state.to_owned(),
                    expected_seconds: expected,
                    last_seen: last.and_then(|l| OffsetDateTime::from_unix_timestamp(l).ok()),
                    age_seconds: age,
                    events_24h: s.map_or(0, |s| s.events_24h(hour)),
                    setup: def.setup.to_owned(),
                    dashboard: def.dashboard.to_owned(),
                }
            })
            .collect()
    }
}

fn event(
    def: &SourceDef,
    action: &str,
    last: i64,
    gap: i64,
    expected: u64,
    now: OffsetDateTime,
) -> Event {
    let message = if action == "source_silent" {
        format!(
            "Crown-jewel source {} has sent nothing for {} minutes (expected at least one event every {} minutes)",
            def.label,
            gap / 60,
            expected / 60
        )
    } else {
        format!("Crown-jewel source {} is sending again", def.label)
    };
    let mut e = Event::new("airgap-secops", "airgap-secops", &message);
    e.time = now;
    e.kind = KIND.to_owned();
    e.action = Some(action.to_owned());
    e.severity = if action == "source_silent" {
        Severity::High
    } else {
        Severity::Info
    };
    e.fields.insert("source.id".into(), def.id.to_owned());
    e.fields.insert("source.label".into(), def.label.to_owned());
    if let Ok(t) = OffsetDateTime::from_unix_timestamp(last)
        && let Ok(s) = t.format(&time::format_description::well_known::Rfc3339)
    {
        e.fields.insert("source.last_seen".into(), s);
    }
    e.fields
        .insert("source.expected_seconds".into(), expected.to_string());
    e.fields
        .insert("source.silent_seconds".into(), gap.max(0).to_string());
    e.fields.insert("crown.source".into(), def.id.to_owned());
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;
    use time::macros::datetime;

    fn forge_event() -> Event {
        let mut e = Event::new("graylog", "forge", "x");
        e.kind = "forge".into();
        e
    }

    #[test]
    fn a_source_alerts_once_when_silent_and_once_when_back() {
        let cfg = CrownConfig::default();
        let h = Health::new(Connection::open_in_memory().unwrap(), &cfg).unwrap();
        let t0 = datetime!(2026-12-15 10:00:00 UTC);
        // Never heard from: waiting, no alert.
        assert!(h.check(t0 + Duration::days(3)).unwrap().is_empty());
        assert_eq!(h.status(t0)[2].state, "waiting");
        h.observe(&[forge_event(), forge_event()], t0);
        let st = h.status(t0 + Duration::minutes(5));
        let forge = st.iter().find(|s| s.id == "forge").unwrap();
        assert_eq!((forge.state.as_str(), forge.events_24h), ("ok", 2));
        assert!(h.check(t0 + Duration::minutes(59)).unwrap().is_empty());
        let silent = h.check(t0 + Duration::minutes(61)).unwrap();
        assert_eq!(silent.len(), 1);
        assert_eq!(silent[0].kind, KIND);
        assert_eq!(silent[0].action.as_deref(), Some("source_silent"));
        assert_eq!(silent[0].get("source.id").as_deref(), Some("forge"));
        assert_eq!(
            silent[0].get("source.silent_seconds").as_deref(),
            Some("3660")
        );
        // Still silent an hour later: no repeat.
        assert!(h.check(t0 + Duration::minutes(130)).unwrap().is_empty());
        h.observe(&[forge_event()], t0 + Duration::minutes(140));
        let back = h.check(t0 + Duration::minutes(141)).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].action.as_deref(), Some("source_resumed"));
        assert!(h.check(t0 + Duration::minutes(142)).unwrap().is_empty());
    }

    #[test]
    fn state_survives_a_restart_and_overrides_and_ignores_apply() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("soc.db");
        let cfg = CrownConfig {
            expected_seconds: [("forge".to_owned(), 600)].into(),
            ignore: vec!["vcenter".into()],
            ..CrownConfig::default()
        };
        let t0 = datetime!(2026-12-15 10:00:00 UTC);
        {
            let h = Health::new(Connection::open(&dir).unwrap(), &cfg).unwrap();
            let mut v = Event::new("vcenter", "vc", "x");
            v.kind = "vcenter".into();
            h.observe(&[forge_event(), v], t0);
            assert_eq!(h.check(t0 + Duration::minutes(11)).unwrap().len(), 1);
        }
        let h = Health::new(Connection::open(&dir).unwrap(), &cfg).unwrap();
        // Already reported before the restart; the ignored source never alerts.
        assert!(h.check(t0 + Duration::hours(5)).unwrap().is_empty());
        let st = h.status(t0 + Duration::hours(5));
        assert_eq!(st.iter().find(|s| s.id == "forge").unwrap().state, "silent");
        assert_eq!(
            st.iter().find(|s| s.id == "vcenter").unwrap().state,
            "ignored"
        );
    }
}
