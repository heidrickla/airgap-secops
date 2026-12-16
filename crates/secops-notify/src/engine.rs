//! The notifier: policy, spam guards, mutes and the outbox behind one handle.
//!
//! `submit_*` runs the trigger policy and the fingerprint dedupe, then parks
//! what qualifies in `notify_pending` with two times: `due`, when the batch
//! it starts must go (the window, shorter for urgent items), and
//! `hold_until`, before which it may not go (cooldowns, the update interval
//! of a mailed incident). `tick` decides when a batch leaves and turns it
//! into exactly one mail (plus one per mute that holds part of it): one
//! incident's mail or update when the batch is one incident, else a summary
//! grouped by rule, host and incident. Storm mode, the hourly cap with its
//! digest, per-recipient rate limits, quiet hours and mutes sit on that path.
//! `deliver` sends what the outbox holds.

use crate::config::NotifyConfig;
use crate::model::{
    AlertInput, ContainmentInput, IncidentInfo, Item, ItemKind, Settings, UserPref,
};
use crate::mute::{self, Mute, MutePatch, MuteRequest};
use crate::outbox::{self, DeliveryReport, Entry, Mailer};
use crate::policy::{self, Facts, Verdict};
use crate::render::{self, Composed, StormTotals, SummaryKind};
use crate::{NotifyError, Result, from_ts, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Entity, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// What became of one submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    /// Waiting for its batch; the text is the policy's reason.
    Queued { reason: String, urgent: bool },
    /// The policy said no.
    Skipped(String),
    /// The same alert mailed within the dedupe time.
    Duplicate,
    /// Email is off.
    Off,
}

/// What one tick did, for logs and tests.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TickReport {
    /// Mails put in the outbox to go out.
    pub queued: u32,
    /// Mails logged as muted instead of sent.
    pub muted: u32,
    /// Alerts held back by the hourly cap.
    pub capped: u32,
    pub storm: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Storm {
    since: i64,
    total: u32,
    mails: u32,
    after_first_mail: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct State {
    last_flush: Option<i64>,
    last_arrival: i64,
    storm: Option<Storm>,
    capped: u32,
    capped_since: Option<i64>,
}

/// The page's view of the engine.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub delivery: bool,
    pub pending: u32,
    pub sent_last_hour: u32,
    pub hourly_cap: u32,
    pub capped: u32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub storm_since: Option<OffsetDateTime>,
    pub storm_alerts: u32,
    pub log: BTreeMap<String, u32>,
}

pub struct Notifier {
    cfg: NotifyConfig,
    db: Mutex<Connection>,
    mailer: Option<Box<dyn Mailer>>,
    from: String,
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifier")
            .field("enabled", &self.cfg.enabled)
            .field("delivery", &self.mailer.is_some())
            .finish()
    }
}

fn data(e: impl ToString) -> NotifyError {
    NotifyError::Data(e.to_string())
}

/// Stable identity of an alert for dedupe: rule, sorted entities and the key
/// fields that tell two findings apart.
pub fn fingerprint(input: &AlertInput) -> String {
    const KEYS: [&str; 8] = [
        "process.entity_id",
        "file.path",
        "dns.question.name",
        "threat.indicator.value",
        "network.community_id",
        "detection.name",
        "yara.rule",
        "url.domain",
    ];
    let mut ents: Vec<String> = input.alert.entities.iter().map(Entity::to_string).collect();
    ents.sort();
    let mut h = Sha256::new();
    h.update(input.alert.rule_id.as_bytes());
    for e in ents {
        h.update([0]);
        h.update(e.as_bytes());
    }
    for k in KEYS {
        if let Some(v) = input.fields.get(k) {
            h.update([1]);
            h.update(k.as_bytes());
            h.update([2]);
            h.update(v.as_bytes());
        }
    }
    hex::encode(&h.finalize()[..16])
}

fn dedup_ci(v: &mut Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    v.retain(|a| seen.insert(a.trim().to_ascii_lowercase()));
}

impl Notifier {
    /// Opens the engine on its own connection (tables are created here too).
    /// With no mailer, mail is queued and logged but nothing is sent.
    pub fn open(
        cfg: NotifyConfig,
        conn: Connection,
        mailer: Option<Box<dyn Mailer>>,
    ) -> Result<Self> {
        cfg.validate().map_err(NotifyError::Invalid)?;
        crate::init(&conn)?;
        let from = cfg
            .smtp
            .as_ref()
            .map(|s| s.from.clone())
            .unwrap_or_else(|| "airgap-secops <airgap-secops@localhost>".into());
        let n = Notifier {
            cfg,
            db: Mutex::new(conn),
            mailer,
            from,
        };
        {
            let c = n.conn();
            let have: Option<String> = c
                .query_row(
                    "SELECT value FROM notify_settings WHERE key = 'settings'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if have.is_none() {
                let s = Settings {
                    recipients: n.cfg.recipients.clone(),
                    critical_recipients: n.cfg.critical_recipients.clone(),
                    ..Settings::default()
                };
                c.execute(
                    "INSERT INTO notify_settings (key, value) VALUES ('settings', ?1)",
                    [serde_json::to_string(&s).map_err(data)?],
                )?;
            }
        }
        Ok(n)
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn config(&self) -> &NotifyConfig {
        &self.cfg
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn delivers(&self) -> bool {
        self.mailer.is_some()
    }

    fn ctx(&self, s: &Settings) -> render::Ctx {
        render::Ctx {
            base_url: self.cfg.base_url.clone(),
            text_cap: s.guards.text_cap,
            top_groups: s.guards.summary_top_groups,
        }
    }

    // --- settings and preferences ------------------------------------------

    fn settings_in(c: &Connection) -> Result<Settings> {
        let v: String = c.query_row(
            "SELECT value FROM notify_settings WHERE key = 'settings'",
            [],
            |r| r.get(0),
        )?;
        serde_json::from_str(&v).map_err(data)
    }

    pub fn settings(&self) -> Result<Settings> {
        Self::settings_in(&self.conn())
    }

    /// Replaces the settings and sends the tamper notice about it.
    pub fn save_settings(&self, s: &Settings, by: &str, now: OffsetDateTime) -> Result<()> {
        s.validate().map_err(NotifyError::Invalid)?;
        let mut s = s.clone();
        for l in [&mut s.recipients, &mut s.critical_recipients] {
            for a in l.iter_mut() {
                *a = a.trim().to_owned();
            }
            dedup_ci(l);
        }
        let old = self.settings()?;
        self.conn().execute(
            "UPDATE notify_settings SET value = ?1 WHERE key = 'settings'",
            [serde_json::to_string(&s).map_err(data)?],
        )?;
        let mut changed = Vec::new();
        if old.recipients != s.recipients || old.critical_recipients != s.critical_recipients {
            changed.push(format!(
                "recipients now {} (critical also {})",
                if s.recipients.is_empty() {
                    "none".into()
                } else {
                    s.recipients.join(", ")
                },
                if s.critical_recipients.is_empty() {
                    "none".into()
                } else {
                    s.critical_recipients.join(", ")
                }
            ));
        }
        if old.policy != s.policy {
            changed.push("trigger policy changed".into());
        }
        if old.guards != s.guards {
            changed.push("spam guards changed".into());
        }
        if old.quiet_hours != s.quiet_hours {
            changed.push("quiet hours changed".into());
        }
        if !changed.is_empty() {
            // The old recipients hear about it too, so moving the list away is not silent.
            let mut extra = old.recipients.clone();
            extra.extend(old.critical_recipients.iter().cloned());
            self.tamper_to(
                "notification settings changed",
                by,
                &changed.join("; "),
                &extra,
                now,
            )?;
        }
        Ok(())
    }

    pub fn pref(&self, username: &str) -> Result<Option<UserPref>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT username, email, enabled, min_severity FROM notify_user_prefs WHERE username = ?1",
                [username],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .map(|(username, email, enabled, sev)| UserPref {
                username,
                email,
                enabled,
                min_severity: serde_json::from_value(serde_json::Value::String(sev))
                    .unwrap_or(Severity::High),
            }))
    }

    pub fn set_pref(&self, p: &UserPref) -> Result<()> {
        if !crate::config::valid_address(&p.email) {
            return Err(NotifyError::Invalid(format!(
                "{:?} is not an email address",
                p.email
            )));
        }
        self.conn().execute(
            "INSERT INTO notify_user_prefs (username, email, enabled, min_severity) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(username) DO UPDATE SET email = ?2, enabled = ?3, min_severity = ?4",
            params![p.username, p.email.trim(), p.enabled, p.min_severity.as_str()],
        )?;
        Ok(())
    }

    pub fn delete_pref(&self, username: &str) -> Result<()> {
        self.conn().execute(
            "DELETE FROM notify_user_prefs WHERE username = ?1",
            [username],
        )?;
        Ok(())
    }

    fn prefs_in(c: &Connection) -> Result<Vec<UserPref>> {
        let mut st = c.prepare(
            "SELECT username, email, enabled, min_severity FROM notify_user_prefs WHERE enabled = 1",
        )?;
        let rows = st.query_map([], |r| {
            Ok(UserPref {
                username: r.get(0)?,
                email: r.get(1)?,
                enabled: r.get(2)?,
                min_severity: serde_json::from_value(serde_json::Value::String(r.get(3)?))
                    .unwrap_or(Severity::High),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Who gets a mail of this severity: the default list, the critical list
    /// for critical mail, and users who asked for mail at that level.
    fn recipients_in(c: &Connection, s: &Settings, sev: Severity) -> Result<Vec<String>> {
        let mut v = s.recipients.clone();
        if sev >= Severity::Critical {
            v.extend(s.critical_recipients.iter().cloned());
        }
        for p in Self::prefs_in(c)? {
            if sev >= p.min_severity {
                v.push(p.email);
            }
        }
        dedup_ci(&mut v);
        Ok(v)
    }

    // --- state --------------------------------------------------------------

    fn state(c: &Connection) -> Result<State> {
        let v: Option<String> = c
            .query_row(
                "SELECT value FROM notify_state WHERE key = 'engine'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default())
    }

    fn save_state(c: &Connection, s: &State) -> Result<()> {
        c.execute(
            "INSERT INTO notify_state (key, value) VALUES ('engine', ?1)
             ON CONFLICT(key) DO UPDATE SET value = ?1",
            [serde_json::to_string(s).map_err(data)?],
        )?;
        Ok(())
    }

    fn incident_row(c: &Connection, id: Uuid) -> Result<(u32, Option<i64>, Option<i64>)> {
        Ok(c.query_row(
            "SELECT risk, first_mail, last_mail FROM notify_incidents WHERE id = ?1",
            [id.to_string()],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or((0, None, None)))
    }

    // --- submissions --------------------------------------------------------

    /// One new alert. `open_incident_for_host` answers the endpoint rule:
    /// the highest severity of an open incident naming the host.
    pub fn submit_alert(
        &self,
        input: &AlertInput,
        now: OffsetDateTime,
        open_incident_for_host: &dyn Fn(&str) -> Option<Severity>,
    ) -> Result<Submitted> {
        self.submit_alert_with(input, now, open_incident_for_host, &Vec::new)
    }

    /// Like [`Notifier::submit_alert`], with the recommended next steps
    /// looked up only for an alert that qualifies (the server reads them from
    /// the playbooks the rule triggers, which is not free on the ingest path).
    pub fn submit_alert_with(
        &self,
        input: &AlertInput,
        now: OffsetDateTime,
        open_incident_for_host: &dyn Fn(&str) -> Option<Severity>,
        next_steps: &dyn Fn() -> Vec<String>,
    ) -> Result<Submitted> {
        if !self.cfg.enabled {
            return Ok(Submitted::Off);
        }
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let tx =
            rusqlite::Transaction::new_unchecked(&c, rusqlite::TransactionBehavior::Immediate)?;
        let (risk, mailed, last_mail) = match &input.incident {
            Some(inc) => {
                tx.execute(
                    "INSERT INTO notify_incidents (id, risk) VALUES (?1, ?2)
                     ON CONFLICT(id) DO UPDATE SET risk = risk + ?2",
                    params![inc.id.to_string(), input.alert.risk],
                )?;
                let (r, first, last) = Self::incident_row(&tx, inc.id)?;
                (r, first.is_some(), last)
            }
            None => (input.alert.risk, false, None),
        };
        let facts = Facts {
            incident_risk: risk,
            incident_mailed: mailed,
            open_incident_for_host,
        };
        let reason = match policy::evaluate_alert(&s.policy, input, &facts) {
            Verdict::Mail(r) => r,
            Verdict::Skip(r) => {
                tx.commit()?;
                return Ok(Submitted::Skipped(r));
            }
        };
        let fp = fingerprint(input);
        let seen: Option<i64> = tx
            .query_row(
                "SELECT last FROM notify_fingerprints WHERE fp = ?1",
                [&fp],
                |r| r.get(0),
            )
            .optional()?;
        tx.execute(
            "INSERT INTO notify_fingerprints (fp, last) VALUES (?1, ?2)
             ON CONFLICT(fp) DO UPDATE SET last = ?2",
            params![fp, ts(now)],
        )?;
        if seen.is_some_and(|t| t > ts(now - Duration::minutes(s.guards.dedupe_minutes as i64))) {
            tx.commit()?;
            return Ok(Submitted::Duplicate);
        }
        let a = &input.alert;
        let mut tags = input.tags.clone();
        tags.sort();
        tags.dedup();
        let item = Item {
            kind: ItemKind::Alert,
            id: a.id.to_string(),
            time: a.time,
            rule_id: a.rule_id.clone(),
            title: a.title.clone(),
            severity: a.severity,
            risk: a.risk,
            summary: a.summary.clone(),
            entities: a.entities.clone(),
            techniques: a.techniques.clone(),
            tags,
            incident: input.incident.clone(),
            reason: reason.clone(),
            next_steps: if input.next_steps.is_empty() {
                next_steps()
            } else {
                input.next_steps.clone()
            },
            urgent: a.severity >= Severity::Critical,
        };
        // Cooldowns and the update interval hold follow-ups; the first alert
        // of a new incident, and anything urgent, waits only for its window.
        let mut hold = now;
        if !item.urgent && (input.incident.is_none() || mailed) {
            let mut keys = vec![format!("rule:{}", item.rule_id)];
            keys.extend(item.entities.iter().map(|e| format!("entity:{e}")));
            for k in keys {
                let until: Option<i64> = tx
                    .query_row(
                        "SELECT until FROM notify_cooldowns WHERE key = ?1",
                        [&k],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(u) = until {
                    hold = hold.max(from_ts(u));
                }
            }
            if let Some(last) = last_mail {
                hold = hold.max(from_ts(last) + Duration::minutes(s.guards.update_minutes as i64));
            }
        }
        tx.execute("INSERT INTO notify_arrivals (time) VALUES (?1)", [ts(now)])?;
        Self::park(&tx, &item, &s, now, hold)?;
        tx.commit()?;
        Ok(Submitted::Queued {
            reason,
            urgent: item.urgent,
        })
    }

    /// A containment step that ran or waits for approval. These are urgent:
    /// an approval is no use an hour later.
    pub fn submit_containment(
        &self,
        c_in: &ContainmentInput,
        now: OffsetDateTime,
    ) -> Result<Submitted> {
        if !self.cfg.enabled {
            return Ok(Submitted::Off);
        }
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let reason = match policy::evaluate_containment(&s.policy, c_in) {
            Verdict::Mail(r) => r,
            Verdict::Skip(r) => return Ok(Submitted::Skipped(r)),
        };
        let mut entities: Vec<Entity> = c_in
            .hosts
            .iter()
            .map(|h| Entity::new(secops_core::EntityKind::Host, h))
            .collect();
        if let Some(inc) = &c_in.incident {
            for e in &inc.entities {
                if !entities.contains(e) {
                    entities.push(e.clone());
                }
            }
        }
        let title = match c_in.state {
            crate::model::ContainmentState::Executed => {
                format!("{} executed by {}", c_in.action, c_in.playbook)
            }
            crate::model::ContainmentState::AwaitingApproval => {
                format!("{} awaits approval in {}", c_in.action, c_in.playbook)
            }
        };
        let item = Item {
            kind: ItemKind::Containment,
            id: c_in.run_id.to_string(),
            time: now,
            rule_id: format!("containment:{}", c_in.action),
            title,
            severity: c_in
                .incident
                .as_ref()
                .map_or(Severity::High, |i| i.severity.max(Severity::High)),
            risk: 0,
            summary: c_in.prompt.clone().unwrap_or_default(),
            entities,
            techniques: c_in
                .incident
                .as_ref()
                .map(|i| i.techniques.clone())
                .unwrap_or_default(),
            tags: vec!["containment".into()],
            incident: c_in.incident.clone(),
            reason: reason.clone(),
            next_steps: match c_in.state {
                crate::model::ContainmentState::AwaitingApproval => {
                    vec![format!(
                        "Approve or reject run {} on the Playbooks page",
                        c_in.run_id
                    )]
                }
                crate::model::ContainmentState::Executed => {
                    vec!["Confirm the containment took effect and plan the release".into()]
                }
            },
            urgent: true,
        };
        Self::park(&c, &item, &s, now, now)?;
        Ok(Submitted::Queued {
            reason,
            urgent: true,
        })
    }

    fn park(
        c: &Connection,
        item: &Item,
        s: &Settings,
        now: OffsetDateTime,
        hold: OffsetDateTime,
    ) -> Result<()> {
        let window = if item.urgent {
            s.guards.critical_window_seconds.min(10)
        } else {
            s.guards.window_seconds
        };
        c.execute(
            "INSERT INTO notify_pending (created, due, hold_until, urgent, incident_id, item)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ts(now),
                ts(now + Duration::seconds(window as i64)),
                ts(hold),
                item.urgent,
                item.incident_id().map(|i| i.to_string()),
                serde_json::to_string(item).map_err(data)?,
            ],
        )?;
        Ok(())
    }

    // --- the tick -------------------------------------------------------------

    /// Ends expired mutes, tracks storms, sends what is due as one mail, and
    /// the digest once the cap allows. Call it every second or two.
    pub fn tick(&self, now: OffsetDateTime) -> Result<TickReport> {
        let mut rep = TickReport::default();
        if !self.cfg.enabled {
            return Ok(rep);
        }
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let tx =
            rusqlite::Transaction::new_unchecked(&c, rusqlite::TransactionBehavior::Immediate)?;
        let mut st = Self::state(&tx)?;
        mute::expire(&tx, now)?;
        self.mute_summaries(&tx, &s, now, &mut rep)?;

        // Storm tracking over the qualifying arrivals.
        let window = Duration::minutes(s.guards.storm_window_minutes as i64);
        tx.execute(
            "DELETE FROM notify_arrivals WHERE time <= ?1",
            [ts(now - window)],
        )?;
        let recent: i64 = tx.query_row("SELECT COUNT(*) FROM notify_arrivals", [], |r| r.get(0))?;
        let newest: i64 = tx.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM notify_arrivals",
            [],
            |r| r.get(0),
        )?;
        let fresh = if newest > st.last_arrival {
            tx.query_row(
                "SELECT COUNT(*) FROM notify_arrivals WHERE id > ?1",
                [st.last_arrival],
                |r| r.get::<_, i64>(0),
            )? as u32
        } else {
            0
        };
        st.last_arrival = st.last_arrival.max(newest);
        let recent = recent as u32;
        let mut storm_over = None;
        match &mut st.storm {
            None if recent >= s.guards.storm_threshold => {
                tracing::warn!(alerts = recent, "alert storm: mail goes to summaries");
                st.storm = Some(Storm {
                    since: ts(now),
                    total: recent,
                    mails: 0,
                    after_first_mail: 0,
                });
            }
            Some(storm) => {
                storm.total += fresh;
                if storm.mails > 0 {
                    storm.after_first_mail += fresh;
                }
                if recent < s.guards.storm_end_below {
                    storm_over = st.storm.take();
                }
            }
            None => {}
        }
        rep.storm = st.storm.is_some();

        let quiet = s.quiet_hours.ends_after(now).is_some();
        // In a storm the summaries' own cadence replaces cooldowns and update
        // intervals, so each summary covers everything waiting.
        let horizon = if st.storm.is_some() {
            now + Duration::days(3650)
        } else {
            now
        };
        let pending = Self::eligible(&tx, horizon, quiet)?;
        if let Some(storm) = storm_over {
            // Everything still waiting goes into the closing summary.
            let all = Self::eligible(&tx, now + Duration::days(3650), quiet)?;
            if storm.after_first_mail > 0 || !all.is_empty() {
                let items: Vec<Item> = all.iter().map(|p| p.1.clone()).collect();
                Self::remove(&tx, &all)?;
                let totals = StormTotals {
                    total: storm.total,
                    since: Some(from_ts(storm.since)),
                    mails: storm.mails,
                };
                self.dispatch(
                    &tx,
                    &s,
                    &mut st,
                    items,
                    Mode::StormOver(totals),
                    now,
                    &mut rep,
                )?;
            }
            tracing::info!(alerts = storm.total, "alert storm over");
        } else {
            let urgent_due = pending.iter().any(|p| p.1.urgent && p.0 <= ts(now));
            let any_due = pending.iter().any(|p| p.0 <= ts(now));
            let flush = match &st.storm {
                Some(_) => {
                    urgent_due
                        || (any_due
                            && st.last_flush.is_none_or(|l| {
                                ts(now) >= l + 60 * s.guards.storm_interval_minutes as i64
                            }))
                }
                None => any_due,
            };
            if flush {
                let items: Vec<Item> = pending.iter().map(|p| p.1.clone()).collect();
                Self::remove(&tx, &pending)?;
                let mode = match &st.storm {
                    Some(storm) => Mode::Storm(StormTotals {
                        total: storm.total,
                        since: Some(from_ts(storm.since)),
                        mails: storm.mails,
                    }),
                    None => Mode::Window,
                };
                self.dispatch(&tx, &s, &mut st, items, mode, now, &mut rep)?;
            }
        }

        // The digest, once the cap has room again.
        if st.capped > 0 && outbox::sent_last_hour(&tx, now)? < s.guards.hourly_cap {
            let since = st.capped_since.map(from_ts).unwrap_or(now);
            let mail = render::digest_mail(&self.ctx(&s), st.capped, since, now);
            let to = Self::recipients_in(&tx, &s, Severity::Info)?;
            self.enqueue(&tx, &mail, to, false, None, None, now)?;
            rep.queued += 1;
            st.capped = 0;
            st.capped_since = None;
        }

        tx.execute(
            "DELETE FROM notify_fingerprints WHERE last < ?1",
            [ts(now - Duration::minutes(s.guards.dedupe_minutes as i64))],
        )?;
        tx.execute("DELETE FROM notify_cooldowns WHERE until <= ?1", [ts(now)])?;
        Self::save_state(&tx, &st)?;
        tx.commit()?;
        Ok(rep)
    }

    /// Pending rows that may go now: `(due, item, row id)`. During quiet hours
    /// only urgent ones.
    fn eligible(c: &Connection, now: OffsetDateTime, quiet: bool) -> Result<Vec<(i64, Item, i64)>> {
        let mut st = c.prepare(
            "SELECT due, item, id, urgent FROM notify_pending WHERE hold_until <= ?1 ORDER BY id LIMIT 20000",
        )?;
        let rows = st.query_map([ts(now)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (due, item, id, urgent) = r?;
            if quiet && !urgent {
                continue;
            }
            out.push((due, serde_json::from_str(&item).map_err(data)?, id));
        }
        Ok(out)
    }

    fn remove(c: &Connection, rows: &[(i64, Item, i64)]) -> Result<()> {
        for (_, _, id) in rows {
            c.execute("DELETE FROM notify_pending WHERE id = ?1", [id])?;
        }
        Ok(())
    }

    /// Turns one batch into its mail, split by mutes, through the cap and the
    /// rate limits, and does the bookkeeping that keeps later mail quiet.
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        c: &Connection,
        s: &Settings,
        st: &mut State,
        items: Vec<Item>,
        mode: Mode,
        now: OffsetDateTime,
        rep: &mut TickReport,
    ) -> Result<()> {
        let mutes = mute::list(c, false, now)?;
        let mut normal = Vec::new();
        let mut held: BTreeMap<Uuid, (Mute, Vec<Item>)> = BTreeMap::new();
        for it in items {
            match mutes.iter().find(|m| m.scope.matches(&it)) {
                Some(m) => held
                    .entry(m.id)
                    .or_insert_with(|| (m.clone(), Vec::new()))
                    .1
                    .push(it),
                None => normal.push(it),
            }
        }
        if !normal.is_empty() || matches!(mode, Mode::StormOver(_)) {
            let urgent = normal.iter().any(|i| i.urgent);
            if !urgent
                && !normal.is_empty()
                && outbox::sent_last_hour(c, now)? >= s.guards.hourly_cap
            {
                st.capped += normal.len() as u32;
                st.capped_since.get_or_insert(ts(now));
                rep.capped += normal.len() as u32;
                tracing::info!(
                    alerts = normal.len(),
                    "hourly mail cap reached; held for the digest"
                );
            } else {
                let mail = self.compose(c, s, &normal, &mode, now)?;
                let to = Self::recipients_in(c, s, mail.severity)?;
                self.enqueue(c, &mail, to, urgent, None, None, now)?;
                rep.queued += 1;
                Self::after_mail(c, s, &normal, now)?;
                st.last_flush = Some(ts(now));
                if let Some(storm) = &mut st.storm {
                    storm.mails += 1;
                }
            }
        }
        for (_, (m, its)) in held {
            let mail = self.compose(c, s, &its, &mode, now)?;
            let note;
            match &m.send_to {
                Some(addr) => {
                    note = format!(
                        "rerouted to {addr} by a mute ({}, by {})",
                        m.reason, m.created_by
                    );
                    self.enqueue(
                        c,
                        &mail,
                        vec![addr.clone()],
                        true,
                        Some(m.id),
                        Some(note),
                        now,
                    )?;
                    rep.queued += 1;
                }
                None => {
                    note = format!("muted ({}, by {})", m.reason, m.created_by);
                    let to = Self::recipients_in(c, s, mail.severity)?;
                    outbox::insert(
                        c,
                        &Entry {
                            mail: &mail,
                            recipients: &to,
                            status: "muted",
                            urgent: false,
                            mute_id: Some(m.id),
                            note: Some(note),
                            error: None,
                        },
                        now,
                    )?;
                    rep.muted += 1;
                }
            }
            mute::add_held(c, m.id)?;
            Self::after_mail(c, s, &its, now)?;
        }
        Ok(())
    }

    /// The incidents a mail covered count as mailed; rules and entities cool down.
    fn after_mail(c: &Connection, s: &Settings, items: &[Item], now: OffsetDateTime) -> Result<()> {
        let mut keys: Vec<(String, i64)> = Vec::new();
        for i in items {
            if let Some(id) = i.incident_id() {
                c.execute(
                    "INSERT INTO notify_incidents (id, risk, first_mail, last_mail) VALUES (?1, 0, ?2, ?2)
                     ON CONFLICT(id) DO UPDATE SET first_mail = COALESCE(first_mail, ?2), last_mail = ?2",
                    params![id.to_string(), ts(now)],
                )?;
            }
            keys.push((
                format!("rule:{}", i.rule_id),
                ts(now + Duration::minutes(s.guards.rule_cooldown_minutes as i64)),
            ));
            for e in &i.entities {
                keys.push((
                    format!("entity:{e}"),
                    ts(now + Duration::minutes(s.guards.entity_cooldown_minutes as i64)),
                ));
            }
        }
        for (k, until) in keys {
            c.execute(
                "INSERT INTO notify_cooldowns (key, until) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET until = MAX(until, ?2)",
                params![k, until],
            )?;
        }
        Ok(())
    }

    fn compose(
        &self,
        c: &Connection,
        s: &Settings,
        items: &[Item],
        mode: &Mode,
        now: OffsetDateTime,
    ) -> Result<Composed> {
        let ctx = self.ctx(s);
        let incident_ids: Vec<Option<Uuid>> = {
            let mut v: Vec<Option<Uuid>> = items.iter().map(Item::incident_id).collect();
            v.sort();
            v.dedup();
            v
        };
        if let (Mode::Window, [Some(id)]) = (mode, incident_ids.as_slice()) {
            let latest = items
                .iter()
                .filter_map(|i| i.incident.as_ref().map(|x| (i.time, x)))
                .max_by_key(|(t, _)| *t)
                .map(|(_, x)| x.clone())
                .ok_or_else(|| NotifyError::Data("incident vanished".into()))?;
            let (risk, first, _) = Self::incident_row(c, *id)?;
            return Ok(render::incident_mail(
                &ctx,
                &latest,
                items,
                risk,
                first.is_some(),
            ));
        }
        let mut new_incidents: Vec<(IncidentInfo, u32)> = Vec::new();
        for id in incident_ids.into_iter().flatten() {
            let (risk, first, _) = Self::incident_row(c, id)?;
            if first.is_none()
                && let Some(inc) = items
                    .iter()
                    .filter_map(|i| {
                        i.incident
                            .as_ref()
                            .filter(|x| x.id == id)
                            .map(|x| (i.time, x))
                    })
                    .max_by_key(|(t, _)| *t)
                    .map(|(_, x)| x.clone())
            {
                new_incidents.push((inc, risk));
            }
        }
        new_incidents.sort_by(|a, b| {
            b.0.severity
                .cmp(&a.0.severity)
                .then(a.0.number.cmp(&b.0.number))
        });
        let (kind, totals) = match mode {
            Mode::Window => (SummaryKind::Window, None),
            Mode::Storm(t) => (SummaryKind::Storm, Some(t)),
            Mode::StormOver(t) => (SummaryKind::StormOver, Some(t)),
        };
        Ok(render::summary_mail(
            &ctx,
            kind,
            items,
            &new_incidents,
            totals,
            now,
        ))
    }

    /// Puts a mail in the outbox for these recipients, after the
    /// per-recipient limit (urgent mail passes it).
    #[allow(clippy::too_many_arguments)]
    fn enqueue(
        &self,
        c: &Connection,
        mail: &Composed,
        mut to: Vec<String>,
        urgent: bool,
        mute_id: Option<Uuid>,
        note: Option<String>,
        now: OffsetDateTime,
    ) -> Result<Uuid> {
        let s = Self::settings_in(c)?;
        dedup_ci(&mut to);
        let mut limited = Vec::new();
        if !urgent {
            let mut keep = Vec::new();
            for r in to {
                if outbox::recipient_last_hour(c, &r, now)? < s.guards.per_recipient_hourly {
                    keep.push(r);
                } else {
                    limited.push(r);
                }
            }
            to = keep;
        }
        let (status, error, note) = if to.is_empty() && !limited.is_empty() {
            (
                "rate_limited",
                None,
                Some(format!(
                    "every recipient is over {} mails an hour",
                    s.guards.per_recipient_hourly
                )),
            )
        } else if to.is_empty() {
            (
                "failed",
                Some("no recipients are configured".to_owned()),
                note,
            )
        } else if !limited.is_empty() {
            let n = format!("rate limited for {}", limited.join(", "));
            (
                "queued",
                None,
                Some(match note {
                    Some(x) => format!("{x}; {n}"),
                    None => n,
                }),
            )
        } else {
            ("queued", None, note)
        };
        let shown: Vec<String> = if to.is_empty() { limited } else { to.clone() };
        let id = outbox::insert(
            c,
            &Entry {
                mail,
                recipients: &shown,
                status,
                urgent,
                mute_id,
                note,
                error,
            },
            now,
        )?;
        if status == "queued" {
            // Urgent mail passes the per-recipient limit and does not use it up.
            if !urgent {
                outbox::note_recipients(c, &to, now)?;
            }
            let dropped = outbox::bound(c, self.cfg.outbox_max)?;
            if dropped > 0 {
                tracing::warn!(dropped, "outbox full; oldest mail dropped");
            }
        }
        Ok(id)
    }

    fn mute_summaries(
        &self,
        c: &Connection,
        s: &Settings,
        now: OffsetDateTime,
        rep: &mut TickReport,
    ) -> Result<()> {
        for m in mute::ended_unsummarized(c, now)? {
            if m.summary && m.held > 0 {
                let mut st = c.prepare(
                    "SELECT created, subject, items FROM notify_outbox WHERE mute_id = ?1 ORDER BY created",
                )?;
                let held: Vec<(OffsetDateTime, String, u32)> = st
                    .query_map([m.id.to_string()], |r| {
                        Ok((
                            from_ts(r.get(0)?),
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)? as u32,
                        ))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                let mail = render::mute_summary_mail(&self.ctx(s), &m, &held);
                // Even when held mail was rerouted to the admin, the summary
                // goes to every recipient, so nobody misses what the mute hid.
                let to = Self::recipients_in(c, s, Severity::Info)?;
                self.enqueue(
                    c,
                    &mail,
                    to,
                    true,
                    None,
                    Some(format!("summary of mute {}", m.id)),
                    now,
                )?;
                rep.queued += 1;
            }
            mute::mark_summarized(c, m.id)?;
        }
        Ok(())
    }

    // --- mail that skips the batching ---------------------------------------

    /// A change to mutes or settings. Always sent: mutes, caps and limits do
    /// not apply, so an intruder cannot silence the SOC quietly.
    pub fn tamper(
        &self,
        what: &str,
        by: &str,
        detail: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Uuid>> {
        self.tamper_to(what, by, detail, &[], now)
    }

    fn tamper_to(
        &self,
        what: &str,
        by: &str,
        detail: &str,
        extra: &[String],
        now: OffsetDateTime,
    ) -> Result<Option<Uuid>> {
        if !self.cfg.enabled {
            return Ok(None);
        }
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let mail = render::tamper_mail(&self.ctx(&s), what, by, detail, now);
        let mut to = Self::recipients_in(&c, &s, Severity::Critical)?;
        to.extend(extra.iter().cloned());
        Ok(Some(self.enqueue(
            &c,
            &mail,
            to,
            true,
            None,
            Some("tamper notice, never muted".into()),
            now,
        )?))
    }

    /// A test mail to one address or the default list. Mutes do not apply.
    pub fn send_test(&self, by: &str, to: Option<&str>, now: OffsetDateTime) -> Result<Uuid> {
        if !self.cfg.enabled {
            return Err(NotifyError::Off(
                "set notify.enabled = true in config.toml".into(),
            ));
        }
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let to = match to.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) if crate::config::valid_address(t) => vec![t.to_owned()],
            Some(t) => {
                return Err(NotifyError::Invalid(format!(
                    "{t:?} is not an email address"
                )));
            }
            None => s.recipients.clone(),
        };
        if to.is_empty() {
            return Err(NotifyError::Invalid("add a recipient first".into()));
        }
        let mail = render::test_mail(&self.ctx(&s), by, now);
        self.enqueue(
            &c,
            &mail,
            to,
            true,
            None,
            Some(format!("test by {by}")),
            now,
        )
    }

    /// A playbook's `email` step. Recipients must be addresses the settings
    /// or a user preference already name, so a playbook cannot mail data out
    /// to an arbitrary address; none given means the default list. A global
    /// mute holds it like alert mail.
    pub fn playbook_mail(
        &self,
        playbook: &str,
        to: &[String],
        subject: &str,
        body: &str,
        incident: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<Uuid> {
        if !self.cfg.enabled {
            return Err(NotifyError::Off(
                "email is not enabled in config.toml".into(),
            ));
        }
        if subject.trim().is_empty() {
            return Err(NotifyError::Invalid("an email step needs a subject".into()));
        }
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let mut known: Vec<String> = s
            .recipients
            .iter()
            .chain(&s.critical_recipients)
            .map(|a| a.to_ascii_lowercase())
            .collect();
        known.extend(
            Self::prefs_in(&c)?
                .into_iter()
                .map(|p| p.email.to_ascii_lowercase()),
        );
        let to: Vec<String> = if to.is_empty() {
            s.recipients.clone()
        } else {
            for t in to {
                if !known.contains(&t.trim().to_ascii_lowercase()) {
                    return Err(NotifyError::Invalid(format!(
                        "{t:?} is not a configured recipient; add it on the Notifications page"
                    )));
                }
            }
            to.to_vec()
        };
        let mail = render::playbook_mail(&self.ctx(&s), playbook, subject, body, incident);
        let global = mute::list(&c, false, now)?
            .into_iter()
            .find(|m| m.scope.is_global());
        if let Some(m) = global {
            let id = outbox::insert(
                &c,
                &Entry {
                    mail: &mail,
                    recipients: &to,
                    status: "muted",
                    urgent: false,
                    mute_id: Some(m.id),
                    note: Some(format!("muted ({}, by {})", m.reason, m.created_by)),
                    error: None,
                },
                now,
            )?;
            mute::add_held(&c, m.id)?;
            return Ok(id);
        }
        if outbox::sent_last_hour(&c, now)? >= s.guards.hourly_cap {
            return outbox::insert(
                &c,
                &Entry {
                    mail: &mail,
                    recipients: &to,
                    status: "rate_limited",
                    urgent: false,
                    mute_id: None,
                    note: Some("the hourly mail cap is reached".into()),
                    error: None,
                },
                now,
            );
        }
        self.enqueue(
            &c,
            &mail,
            to,
            false,
            None,
            Some(format!("playbook {playbook}")),
            now,
        )
    }

    // --- mutes ----------------------------------------------------------------

    /// Sets a mute. `by_email` is the admin's own address, needed for "send to me only".
    pub fn create_mute(
        &self,
        req: &MuteRequest,
        by: &str,
        by_email: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Mute> {
        let send_to = if req.send_to_me {
            Some(by_email.map(str::to_owned).ok_or_else(|| {
                NotifyError::Invalid(
                    "send to me only needs your address: set it under Email me first".into(),
                )
            })?)
        } else {
            None
        };
        let m = mute::create(
            &self.conn(),
            req,
            by,
            send_to,
            self.cfg.mute_default_minutes,
            self.cfg.mute_max_minutes,
            now,
        )?;
        self.tamper(
            "mute set",
            by,
            &format!(
                "{} until {} ({}){}",
                m.scope_text,
                render::fmt_time(m.expires),
                m.reason,
                if m.send_to.is_some() {
                    ", held mail sent to them only"
                } else {
                    ""
                }
            ),
            now,
        )?;
        Ok(m)
    }

    pub fn update_mute(
        &self,
        id: Uuid,
        patch: &MutePatch,
        by: &str,
        now: OffsetDateTime,
    ) -> Result<Mute> {
        let m = mute::update(&self.conn(), id, patch, self.cfg.mute_max_minutes, now)?;
        self.tamper(
            "mute changed",
            by,
            &format!(
                "{} until {} ({})",
                m.scope_text,
                render::fmt_time(m.expires),
                m.reason
            ),
            now,
        )?;
        Ok(m)
    }

    /// Ends a mute now; its summary goes out on the next tick.
    pub fn end_mute(&self, id: Uuid, by: &str, now: OffsetDateTime) -> Result<Mute> {
        let m = mute::end(&self.conn(), id, by, now)?;
        self.tamper(
            "mute ended early",
            by,
            &format!("{} ({}), {} mails held", m.scope_text, m.reason, m.held),
            now,
        )?;
        Ok(m)
    }

    pub fn mutes(&self, all: bool, now: OffsetDateTime) -> Result<Vec<Mute>> {
        mute::list(&self.conn(), all, now)
    }

    // --- delivery and reading -------------------------------------------------

    /// Sends what is due. Without a mailer this does nothing.
    pub fn deliver(&self, now: OffsetDateTime) -> Result<DeliveryReport> {
        match &self.mailer {
            Some(m) => {
                outbox::deliver_due(&self.db, m.as_ref(), &self.from, self.cfg.max_attempts, now)
            }
            None => Ok(DeliveryReport::default()),
        }
    }

    pub fn log(&self, status: Option<&str>, limit: usize) -> Result<Vec<outbox::LogEntry>> {
        outbox::log(&self.conn(), status, limit)
    }

    pub fn mail(&self, id: Uuid) -> Result<(outbox::LogEntry, String, String)> {
        outbox::get(&self.conn(), id)
    }

    pub fn prune(&self, now: OffsetDateTime) -> Result<usize> {
        outbox::prune(&self.conn(), self.cfg.log_days, now)
    }

    pub fn status(&self, now: OffsetDateTime) -> Result<Status> {
        let c = self.conn();
        let s = Self::settings_in(&c)?;
        let st = Self::state(&c)?;
        let pending: i64 = c.query_row("SELECT COUNT(*) FROM notify_pending", [], |r| r.get(0))?;
        Ok(Status {
            enabled: self.cfg.enabled,
            delivery: self.mailer.is_some(),
            pending: pending as u32,
            sent_last_hour: outbox::sent_last_hour(&c, now)?,
            hourly_cap: s.guards.hourly_cap,
            capped: st.capped,
            storm_since: st.storm.as_ref().map(|x| from_ts(x.since)),
            storm_alerts: st.storm.as_ref().map_or(0, |x| x.total),
            log: outbox::counts(&c)?,
        })
    }
}

#[derive(Debug, Clone)]
enum Mode {
    Window,
    Storm(StormTotals),
    StormOver(StormTotals),
}
