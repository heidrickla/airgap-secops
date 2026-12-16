//! Mutes: an admin holds alert mail back for testing, for everything or a
//! scope, with a reason and an expiry. The alert, incident and storm logic
//! keeps running; each mail a mute holds is logged as muted, or rerouted to
//! the admin who set it, and one summary goes out when the mute ends.

use crate::model::Item;
use crate::policy::{any_glob, glob};
use crate::{NotifyError, Result, from_ts, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::EntityKind;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// What a mute holds. Empty everywhere holds all alert mail. Fields that are
/// set must all match (a host and a rule mutes that rule on that host); the
/// values within one field are alternatives. `*` is a wildcard everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MuteScope {
    pub hosts: Vec<String>,
    pub rules: Vec<String>,
    pub tags: Vec<String>,
    /// Entity conditions as `kind:value`, such as `ip:10.0.20.*` or `user:svc-*`.
    pub entities: Vec<String>,
}

impl MuteScope {
    pub fn is_global(&self) -> bool {
        self.hosts.is_empty()
            && self.rules.is_empty()
            && self.tags.is_empty()
            && self.entities.is_empty()
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        let all = self
            .hosts
            .iter()
            .chain(&self.rules)
            .chain(&self.tags)
            .chain(&self.entities);
        for v in all {
            if v.trim().is_empty() || v.len() > 200 || v.chars().any(char::is_control) {
                return Err(format!("{v:?} is not a usable scope value"));
            }
        }
        for e in &self.entities {
            let Some((k, _)) = e.split_once(':') else {
                return Err(format!("entity condition {e:?} is not kind:value"));
            };
            if !["ip", "host", "user", "domain", "hash", "process", "*"].contains(&k) {
                return Err(format!("entity kind {k:?} is unknown"));
            }
        }
        Ok(())
    }

    pub fn matches(&self, item: &Item) -> bool {
        if self.is_global() {
            return true;
        }
        let hosts = item.values(EntityKind::Host);
        let host_ok = self.hosts.is_empty() || hosts.iter().any(|h| any_glob(&self.hosts, h));
        let rule_ok = self.rules.is_empty() || any_glob(&self.rules, &item.rule_id);
        let tag_ok = self.tags.is_empty() || item.tags.iter().any(|t| any_glob(&self.tags, t));
        let ent_ok = self.entities.is_empty()
            || item
                .entities
                .iter()
                .any(|e| self.entities.iter().any(|c| glob(c, &e.to_string())));
        host_ok && rule_ok && tag_ok && ent_ok
    }

    pub fn describe(&self) -> String {
        if self.is_global() {
            return "all alert mail".into();
        }
        let mut parts = Vec::new();
        for (name, v) in [
            ("hosts", &self.hosts),
            ("rules", &self.rules),
            ("tags", &self.tags),
            ("entities", &self.entities),
        ] {
            if !v.is_empty() {
                parts.push(format!("{name} {}", v.join(", ")));
            }
        }
        parts.join("; ")
    }
}

/// What `POST /api/notify/mutes` takes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MuteRequest {
    pub scope: MuteScope,
    pub reason: String,
    /// Minutes until it ends; the configured default when absent.
    pub minutes: Option<u32>,
    /// Send the held mail to the admin who set the mute instead of the recipients.
    pub send_to_me: bool,
    /// Send one summary of the held mail when the mute ends (default true).
    pub summary: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mute {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    pub created_by: String,
    pub reason: String,
    pub scope: MuteScope,
    /// Human words for the scope, for the banner.
    pub scope_text: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended: Option<OffsetDateTime>,
    pub ended_by: Option<String>,
    /// Where held mail goes instead of the recipients.
    pub send_to: Option<String>,
    pub summary: bool,
    /// Mails held (or rerouted) so far.
    pub held: u32,
    pub active: bool,
}

pub(crate) fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS notify_mutes (
            id TEXT PRIMARY KEY,
            created INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            reason TEXT NOT NULL,
            scope TEXT NOT NULL,
            expires INTEGER NOT NULL,
            ended INTEGER,
            ended_by TEXT,
            send_to TEXT,
            summary INTEGER NOT NULL,
            held INTEGER NOT NULL DEFAULT 0,
            summary_done INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    Ok(())
}

const COLS: &str =
    "id, created, created_by, reason, scope, expires, ended, ended_by, send_to, summary, held";

fn read(r: &rusqlite::Row<'_>, now: OffsetDateTime) -> rusqlite::Result<(Mute, String)> {
    let scope_json: String = r.get(4)?;
    let id: String = r.get(0)?;
    let ended: Option<i64> = r.get(6)?;
    let expires = from_ts(r.get(5)?);
    let m = Mute {
        id: Uuid::parse_str(&id).unwrap_or_default(),
        created: from_ts(r.get(1)?),
        created_by: r.get(2)?,
        reason: r.get(3)?,
        scope: MuteScope::default(),
        scope_text: String::new(),
        expires,
        ended: ended.map(from_ts),
        ended_by: r.get(7)?,
        send_to: r.get(8)?,
        summary: r.get(9)?,
        held: r.get::<_, i64>(10)? as u32,
        active: ended.is_none() && expires > now,
    };
    Ok((m, scope_json))
}

fn finish(rows: Vec<(Mute, String)>) -> Result<Vec<Mute>> {
    rows.into_iter()
        .map(|(mut m, s)| {
            m.scope = serde_json::from_str(&s).map_err(|e| NotifyError::Data(e.to_string()))?;
            m.scope_text = m.scope.describe();
            Ok(m)
        })
        .collect()
}

pub fn create(
    conn: &Connection,
    req: &MuteRequest,
    by: &str,
    send_to: Option<String>,
    default_minutes: u32,
    max_minutes: u32,
    now: OffsetDateTime,
) -> Result<Mute> {
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err(NotifyError::Invalid("a mute needs a reason".into()));
    }
    if reason.len() > 500 || reason.chars().any(|c| c.is_control()) {
        return Err(NotifyError::Invalid(
            "the reason is one line of at most 500 characters".into(),
        ));
    }
    req.scope.validate().map_err(NotifyError::Invalid)?;
    let minutes = req.minutes.unwrap_or(default_minutes);
    if minutes == 0 || minutes > max_minutes {
        return Err(NotifyError::Invalid(format!(
            "a mute lasts 1 to {max_minutes} minutes"
        )));
    }
    let id = Uuid::now_v7();
    conn.execute(
        "INSERT INTO notify_mutes (id, created, created_by, reason, scope, expires, send_to, summary)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id.to_string(),
            ts(now),
            by,
            reason,
            serde_json::to_string(&req.scope).map_err(|e| NotifyError::Data(e.to_string()))?,
            ts(now + Duration::minutes(i64::from(minutes))),
            send_to,
            req.summary.unwrap_or(true),
        ],
    )?;
    get(conn, id, now)
}

pub fn get(conn: &Connection, id: Uuid, now: OffsetDateTime) -> Result<Mute> {
    let row = conn
        .query_row(
            &format!("SELECT {COLS} FROM notify_mutes WHERE id = ?1"),
            [id.to_string()],
            |r| read(r, now),
        )
        .optional()?
        .ok_or_else(|| NotifyError::NotFound(format!("mute {id}")))?;
    Ok(finish(vec![row])?.remove(0))
}

/// Active mutes, oldest first; with `all`, the 100 latest of any state, newest first.
pub fn list(conn: &Connection, all: bool, now: OffsetDateTime) -> Result<Vec<Mute>> {
    let sql = if all {
        format!("SELECT {COLS} FROM notify_mutes ORDER BY created DESC LIMIT 100")
    } else {
        format!(
            "SELECT {COLS} FROM notify_mutes WHERE ended IS NULL AND expires > ?1 ORDER BY created"
        )
    };
    let mut st = conn.prepare(&sql)?;
    let rows: Vec<(Mute, String)> = if all {
        st.query_map([], |r| read(r, now))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        st.query_map([ts(now)], |r| read(r, now))?
            .collect::<rusqlite::Result<_>>()?
    };
    finish(rows)
}

/// A change to a running mute: a new reason, a new length counted from now, a new scope.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MutePatch {
    pub reason: Option<String>,
    pub minutes: Option<u32>,
    pub scope: Option<MuteScope>,
}

pub fn update(
    conn: &Connection,
    id: Uuid,
    patch: &MutePatch,
    max_minutes: u32,
    now: OffsetDateTime,
) -> Result<Mute> {
    let cur = get(conn, id, now)?;
    if !cur.active {
        return Err(NotifyError::Invalid("the mute has already ended".into()));
    }
    if let Some(r) = &patch.reason {
        let r = r.trim();
        if r.is_empty() || r.len() > 500 || r.chars().any(|c| c.is_control()) {
            return Err(NotifyError::Invalid(
                "a mute needs a one-line reason".into(),
            ));
        }
        conn.execute(
            "UPDATE notify_mutes SET reason = ?2 WHERE id = ?1",
            params![id.to_string(), r],
        )?;
    }
    if let Some(m) = patch.minutes {
        if m == 0 || m > max_minutes {
            return Err(NotifyError::Invalid(format!(
                "a mute lasts 1 to {max_minutes} minutes"
            )));
        }
        conn.execute(
            "UPDATE notify_mutes SET expires = ?2 WHERE id = ?1",
            params![id.to_string(), ts(now + Duration::minutes(i64::from(m)))],
        )?;
    }
    if let Some(s) = &patch.scope {
        s.validate().map_err(NotifyError::Invalid)?;
        conn.execute(
            "UPDATE notify_mutes SET scope = ?2 WHERE id = ?1",
            params![
                id.to_string(),
                serde_json::to_string(s).map_err(|e| NotifyError::Data(e.to_string()))?
            ],
        )?;
    }
    get(conn, id, now)
}

/// Ends a mute now. Its summary goes out on the next tick.
pub fn end(conn: &Connection, id: Uuid, by: &str, now: OffsetDateTime) -> Result<Mute> {
    let cur = get(conn, id, now)?;
    if !cur.active {
        return Err(NotifyError::Invalid("the mute has already ended".into()));
    }
    conn.execute(
        "UPDATE notify_mutes SET ended = ?2, ended_by = ?3 WHERE id = ?1",
        params![id.to_string(), ts(now), by],
    )?;
    get(conn, id, now)
}

/// Marks mutes past their expiry as ended by expiry.
pub(crate) fn expire(conn: &Connection, now: OffsetDateTime) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE notify_mutes SET ended = expires, ended_by = 'expiry'
         WHERE ended IS NULL AND expires <= ?1",
        [ts(now)],
    )?)
}

/// Ended mutes whose summary has not been handled yet.
pub(crate) fn ended_unsummarized(conn: &Connection, now: OffsetDateTime) -> Result<Vec<Mute>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM notify_mutes WHERE ended IS NOT NULL AND summary_done = 0 ORDER BY ended"
    ))?;
    let rows = st
        .query_map([], |r| read(r, now))?
        .collect::<rusqlite::Result<_>>()?;
    finish(rows)
}

pub(crate) fn mark_summarized(conn: &Connection, id: Uuid) -> Result<()> {
    conn.execute(
        "UPDATE notify_mutes SET summary_done = 1 WHERE id = ?1",
        [id.to_string()],
    )?;
    Ok(())
}

pub(crate) fn add_held(conn: &Connection, id: Uuid) -> Result<()> {
    conn.execute(
        "UPDATE notify_mutes SET held = held + 1 WHERE id = ?1",
        [id.to_string()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ItemKind;
    use secops_core::{Entity, Severity};

    fn item(rule: &str, host: &str, ip: &str) -> Item {
        Item {
            kind: ItemKind::Alert,
            id: "a".into(),
            time: OffsetDateTime::now_utc(),
            rule_id: rule.into(),
            title: rule.into(),
            severity: Severity::High,
            risk: 1,
            summary: String::new(),
            entities: vec![
                Entity::new(EntityKind::Host, host),
                Entity::new(EntityKind::Ip, ip),
            ],
            techniques: vec![],
            tags: vec!["lab".into()],
            incident: None,
            reason: String::new(),
            next_steps: vec![],
            urgent: false,
        }
    }

    #[test]
    fn scopes_and_across_fields_and_or_within_one() {
        let s = MuteScope {
            hosts: vec!["web*".into(), "gw".into()],
            rules: vec!["ssh-*".into()],
            ..Default::default()
        };
        assert!(s.matches(&item("ssh-brute-force", "web1", "10.0.0.1")));
        assert!(s.matches(&item("ssh-root-login", "gw", "10.0.0.1")));
        assert!(!s.matches(&item("port-scan", "web1", "10.0.0.1")));
        assert!(!s.matches(&item("ssh-brute-force", "nas", "10.0.0.1")));
        let e = MuteScope {
            entities: vec!["ip:10.0.20.*".into()],
            ..Default::default()
        };
        assert!(e.matches(&item("x", "h", "10.0.20.9")));
        assert!(!e.matches(&item("x", "h", "10.0.10.9")));
        let t = MuteScope {
            tags: vec!["lab".into()],
            ..Default::default()
        };
        assert!(t.matches(&item("x", "h", "1.1.1.1")));
        assert!(MuteScope::default().matches(&item("x", "h", "1.1.1.1")));
    }

    #[test]
    fn a_mute_needs_a_reason_and_an_expiry_within_the_maximum_and_ends_on_its_own() {
        let c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let now = OffsetDateTime::now_utc();
        let mut req = MuteRequest::default();
        assert!(create(&c, &req, "admin", None, 60, 1440, now).is_err());
        req.reason = "testing the canary".into();
        req.minutes = Some(2000);
        assert!(create(&c, &req, "admin", None, 60, 1440, now).is_err());
        req.minutes = None;
        let m = create(&c, &req, "admin", None, 60, 1440, now).unwrap();
        assert_eq!(
            m.expires,
            now.replace_nanosecond(0).unwrap() + Duration::hours(1)
        );
        assert!(m.active && m.summary);
        assert_eq!(list(&c, false, now).unwrap().len(), 1);
        let later = now + Duration::minutes(61);
        assert!(list(&c, false, later).unwrap().is_empty());
        assert_eq!(expire(&c, later).unwrap(), 1);
        let ended = get(&c, m.id, later).unwrap();
        assert_eq!(ended.ended_by.as_deref(), Some("expiry"));
        assert!(!ended.active);
    }
}
