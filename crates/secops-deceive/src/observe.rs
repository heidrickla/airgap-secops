//! Touches: recording every `deception.*` event, and finding canary DNS
//! names and canary URLs in the network records other sensors send.

use crate::{Deception, Result, from_secs, secs};
use rusqlite::params;
use secops_core::deception::{DNS_KIND, URL_KIND, field};
use secops_core::{Event, Severity};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use time::{Duration, OffsetDateTime};

/// Repeats of one token by one source within this window are one touch.
const DEDUPE: Duration = Duration::seconds(60);
const MAX_TOUCHES: usize = 1000;

/// Canary DNS names and URL slugs, to token id and label.
#[derive(Debug, Default)]
pub(crate) struct Index {
    dns: HashMap<String, (String, String)>,
    slugs: HashMap<String, (String, String)>,
}

impl Index {
    /// The token whose canary name `name` is, or is under (a resolver may
    /// ask for `_ldap._tcp.<name>` or a typo-free subdomain of it).
    fn dns(&self, name: &str) -> Option<&(String, String)> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if let Some(t) = self.dns.get(rest) {
                return Some(t);
            }
            rest = rest.split_once('.')?.1;
        }
    }
}

/// The slug in a path under the canary URL prefix.
pub(crate) fn slug_in(path: &str) -> Option<&str> {
    let i = path.find(crate::URL_PATH)?;
    let rest = &path[i + crate::URL_PATH.len()..];
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// One touch of a decoy or a honeytoken, as the timeline shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Touch {
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub kind: String,
    pub action: Option<String>,
    pub token_id: Option<String>,
    pub listener_id: Option<String>,
    /// The token's label or the listener's name, when it still exists.
    pub target: Option<String>,
    pub agent_id: Option<String>,
    pub host: String,
    pub src_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub community_id: Option<String>,
    pub user: Option<String>,
    pub summary: String,
    /// The event's fields, as reported.
    pub detail: BTreeMap<String, String>,
}

fn port(e: &Event, name: &str) -> Option<u16> {
    e.get(name).and_then(|p| p.parse().ok())
}

impl Deception {
    /// Rebuilds the canary name and URL index from the token table.
    pub(crate) fn reindex(&self) -> Result<()> {
        let mut idx = Index::default();
        {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT id, label, dns_name, url_slug FROM dcp_tokens
                 WHERE dns_name IS NOT NULL OR url_slug IS NOT NULL",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })?;
            for row in rows {
                let (id, label, dns, slug) = row?;
                if let Some(d) = dns {
                    idx.dns
                        .insert(d.to_ascii_lowercase(), (id.clone(), label.clone()));
                }
                if let Some(s) = slug {
                    idx.slugs.insert(s, (id, label));
                }
            }
        }
        *self.index.write().unwrap_or_else(|p| p.into_inner()) = idx;
        Ok(())
    }

    /// Whether this token and source were seen within the window; notes them.
    fn repeat(&self, token: &str, src: Option<&str>, now: OffsetDateTime) -> bool {
        let mut recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        recent.retain(|_, t| now - *t < DEDUPE);
        let key = (token.to_owned(), src.unwrap_or_default().to_owned());
        if recent.contains_key(&key) {
            return true;
        }
        recent.insert(key, now);
        false
    }

    fn derived(
        kind: &str,
        action: &str,
        seen: &Event,
        token: &(String, String),
        message: String,
    ) -> Event {
        let mut e = Event::new("deception", &seen.host, &message);
        e.time = seen.time;
        e.kind = kind.into();
        e.action = Some(action.into());
        e.severity = Severity::High;
        e.src_ip = seen.src_ip.clone();
        e.dst_ip = seen.dst_ip.clone();
        e.user = seen.user.clone();
        e.fields.insert(field::TOKEN_ID.into(), token.0.clone());
        e.fields
            .insert("deception.observed_by".into(), seen.kind.clone());
        e.fields
            .insert("deception.observed_event".into(), seen.id.to_string());
        for k in [
            "network.community_id",
            "source.port",
            "destination.port",
            "agent.id",
            "user_agent.original",
        ] {
            if let Some(v) = seen.fields.get(k) {
                e.fields.insert(k.into(), v.clone());
            }
        }
        e
    }

    /// The `deception.url` event for a fetch of a canary URL this server
    /// answered itself, or None for an unknown slug or a repeat.
    pub fn url_hit(
        &self,
        slug: &str,
        src_ip: &str,
        user_agent: Option<&str>,
        server_host: &str,
        now: OffsetDateTime,
    ) -> Option<Event> {
        let token = self
            .index
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .slugs
            .get(slug)
            .cloned()?;
        if self.repeat(&token.0, Some(src_ip), now) {
            return None;
        }
        let mut seen = Event::new("deception", server_host, "");
        seen.time = now;
        seen.kind = "http".into();
        seen.src_ip = Some(src_ip.to_owned());
        if let Some(ua) = user_agent {
            let ua: String = ua.chars().filter(|c| !c.is_control()).take(300).collect();
            seen.fields.insert("user_agent.original".into(), ua);
        }
        let mut e = Self::derived(
            URL_KIND,
            "url_fetch",
            &seen,
            &token,
            format!("{src_ip} fetched the canary URL of {}", token.1),
        );
        e.fields.remove("deception.observed_event");
        e.fields
            .insert("deception.observed_by".into(), "canary-url".into());
        e.fields
            .insert("url.path".into(), format!("{}{slug}", crate::URL_PATH));
        Some(e)
    }

    /// Records the `deception.*` events of a batch and adds a `deception.dns`
    /// or `deception.url` event for each record that resolves a canary name
    /// or fetches a canary URL. Returns the touches recorded, for linking
    /// into incidents.
    pub fn observe(&self, events: &mut Vec<Event>, now: OffsetDateTime) -> Result<Vec<Touch>> {
        let mut found = Vec::new();
        let mut touches = Vec::new();
        {
            let idx = self.index.read().unwrap_or_else(|p| p.into_inner());
            for e in events.iter() {
                if e.kind.starts_with("deception.") {
                    continue;
                }
                if !idx.dns.is_empty()
                    && let Some(name) = e.fields.get("dns.question.name")
                    && let Some(t) = idx.dns(name)
                    && !self.repeat(&t.0, e.src_ip.as_deref(), now)
                {
                    let src = e.src_ip.as_deref().unwrap_or("a host");
                    let mut d = Self::derived(
                        DNS_KIND,
                        "dns_lookup",
                        e,
                        t,
                        format!("{src} looked up the canary name {name} of {}", t.1),
                    );
                    d.fields.insert("dns.question.name".into(), name.clone());
                    found.push(d);
                }
                if !idx.slugs.is_empty()
                    && let Some(path) = e.fields.get("url.path")
                    && let Some(slug) = slug_in(path)
                    && let Some(t) = idx.slugs.get(slug)
                    && !self.repeat(&t.0, e.src_ip.as_deref(), now)
                {
                    let src = e.src_ip.as_deref().unwrap_or("a host");
                    let mut d = Self::derived(
                        URL_KIND,
                        "url_fetch",
                        e,
                        t,
                        format!("{src} fetched the canary URL of {}", t.1),
                    );
                    d.fields.insert("url.path".into(), path.clone());
                    found.push(d);
                }
            }
        }
        events.extend(found);
        for e in events.iter().filter(|e| e.kind.starts_with("deception.")) {
            touches.push(self.record(e, now)?);
        }
        Ok(touches)
    }

    /// Stores one touch and counts it against its token or listener. An
    /// agent's report counts only against its own listeners and tokens.
    fn record(&self, e: &Event, now: OffsetDateTime) -> Result<Touch> {
        let agent = e.get("agent.id");
        let token = e.get(field::TOKEN_ID);
        let listener = e.get(field::LISTENER_ID);
        let summary: String = e.message.chars().take(400).collect();
        let t = Touch {
            id: uuid::Uuid::now_v7().to_string(),
            time: e.time,
            kind: e.kind.clone(),
            action: e.action.clone(),
            token_id: token.clone(),
            listener_id: listener.clone(),
            target: None,
            agent_id: agent.clone(),
            host: e.host.clone(),
            src_ip: e.src_ip.clone(),
            src_port: port(e, "source.port"),
            dst_port: port(e, "destination.port"),
            community_id: e.get("network.community_id"),
            user: e.user.clone(),
            summary,
            detail: e.fields.clone(),
        };
        let db = self.db();
        db.execute(
            "INSERT INTO dcp_touches (id, time, kind, action, token_id, listener_id, agent_id, host,
                src_ip, src_port, dst_port, community_id, user, summary, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                t.id,
                secs(t.time),
                t.kind,
                t.action,
                t.token_id,
                t.listener_id,
                t.agent_id,
                t.host,
                t.src_ip,
                t.src_port,
                t.dst_port,
                t.community_id,
                t.user,
                t.summary,
                serde_json::to_string(&t.detail).unwrap_or_default()
            ],
        )?;
        let when = secs(now);
        if let Some(l) = &listener {
            db.execute(
                "UPDATE dcp_listeners SET touches = touches + 1, last_touched = ?3
                 WHERE id = ?1 AND agent_id IS ?2",
                params![l, agent, when],
            )?;
        }
        if let Some(tok) = &token {
            // A file token counts only when its own agent reports it; DNS
            // and URL touches are the server's own findings.
            let from_agent = e.kind == secops_core::deception::FILE_KIND;
            db.execute(
                "UPDATE dcp_tokens SET touches = touches + 1, last_touched = ?4
                 WHERE id = ?1 AND (?3 = 0 OR agent_id IS ?2)",
                params![tok, agent, from_agent, when],
            )?;
        }
        Ok(t)
    }

    /// The timeline, newest first.
    pub fn touches(&self, f: &crate::TouchFilter) -> Result<Vec<Touch>> {
        let limit = f.limit.unwrap_or(200).clamp(1, MAX_TOUCHES);
        let db = self.db();
        let mut st = db.prepare(
            "SELECT t.id, t.time, t.kind, t.action, t.token_id, t.listener_id,
                    coalesce(k.label, l.name), t.agent_id, t.host, t.src_ip, t.src_port,
                    t.dst_port, t.community_id, t.user, t.summary, t.detail
             FROM dcp_touches t
             LEFT JOIN dcp_tokens k ON k.id = t.token_id
             LEFT JOIN dcp_listeners l ON l.id = t.listener_id
             WHERE (?1 IS NULL OR t.token_id = ?1) AND (?2 IS NULL OR t.listener_id = ?2)
               AND (?3 IS NULL OR t.agent_id = ?3) AND (?4 IS NULL OR t.src_ip = ?4)
             ORDER BY t.time DESC, t.id DESC LIMIT ?5",
        )?;
        let rows = st.query_map(
            params![f.token, f.listener, f.agent, f.src, limit as i64],
            |r| {
                let detail: String = r.get(15)?;
                Ok(Touch {
                    id: r.get(0)?,
                    time: from_secs(r.get(1)?),
                    kind: r.get(2)?,
                    action: r.get(3)?,
                    token_id: r.get(4)?,
                    listener_id: r.get(5)?,
                    target: r.get(6)?,
                    agent_id: r.get(7)?,
                    host: r.get(8)?,
                    src_ip: r.get(9)?,
                    src_port: r.get(10)?,
                    dst_port: r.get(11)?,
                    community_id: r.get(12)?,
                    user: r.get(13)?,
                    summary: r.get(14)?,
                    detail: serde_json::from_str(&detail).unwrap_or_default(),
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn slugs_are_found_after_the_prefix_only() {
        assert_eq!(slug_in("/api/deception/t/abc123"), Some("abc123"));
        assert_eq!(
            slug_in("/api/deception/t/abc123/logo.png?x=1"),
            Some("abc123")
        );
        assert_eq!(slug_in("/x/api/deception/t/abc"), Some("abc"));
        assert_eq!(slug_in("/api/deception/t/"), None);
        assert_eq!(slug_in("/api/deception/tokens"), None);
    }

    #[test]
    fn names_under_a_canary_name_match_it() {
        let mut i = Index::default();
        i.dns
            .insert("files-abc.canary.example".into(), ("t1".into(), "x".into()));
        assert!(i.dns("files-abc.canary.example").is_some());
        assert!(i.dns("FILES-ABC.canary.example.").is_some());
        assert!(i.dns("_ldap._tcp.files-abc.canary.example").is_some());
        assert!(i.dns("canary.example").is_none());
        assert!(i.dns("other.canary.example").is_none());
    }
}
