//! Agents: enrollment, authentication, heartbeats and offline detection.

use crate::{EdrError, Fleet, Result, from_secs, random_secret, rfc3339, secs, sha256_hex};
use rusqlite::{OptionalExtension, params};
use secops_core::agent::{
    EnrollRequest, EnrollResponse, Heartbeat, HeartbeatResponse, SENSOR_SUFFIX,
};
use secops_core::{Event, Severity};
use serde::Serialize;
use serde_json::Value;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

/// An agent as the fleet page shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentInfo {
    pub id: String,
    pub hostname: String,
    pub machine_id: String,
    pub os: String,
    pub kernel: String,
    pub version: String,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    /// The address its last request came from.
    pub address: Option<String>,
    pub online: bool,
    pub isolated: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub isolated_until: Option<OffsetDateTime>,
    /// The policy version the agent last reported running.
    pub policy_version: String,
    pub uptime_s: u64,
    pub stats: Value,
    pub revoked: bool,
    /// A network sensor (`airgap-sensor`), not an endpoint agent: it answers only `pcap`, and
    /// takes no hunts, playbook actions or agent updates.
    pub sensor: bool,
}

/// The caller of an `/api/agent/*` route, once its secret checked out.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthedAgent {
    pub id: String,
    pub hostname: String,
}

const COLS: &str = "id, hostname, machine_id, os, kernel, version, first_seen, last_seen, address, \
    isolated, isolated_until, policy_version, uptime_s, stats, revoked";

fn clean(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

impl Fleet {
    fn agent_row(&self, r: &rusqlite::Row<'_>, now: OffsetDateTime) -> rusqlite::Result<AgentInfo> {
        let last_seen = from_secs(r.get(7)?);
        let stats: String = r.get(13)?;
        let machine_id: String = r.get(2)?;
        Ok(AgentInfo {
            id: r.get(0)?,
            hostname: r.get(1)?,
            sensor: machine_id.ends_with(SENSOR_SUFFIX),
            machine_id,
            os: r.get(3)?,
            kernel: r.get(4)?,
            version: r.get(5)?,
            first_seen: from_secs(r.get(6)?),
            last_seen,
            address: r.get(8)?,
            online: (now - last_seen).whole_seconds() < self.cfg.offline_seconds,
            isolated: r.get(9)?,
            isolated_until: r.get::<_, Option<i64>>(10)?.map(from_secs),
            policy_version: r.get(11)?,
            uptime_s: r.get::<_, i64>(12)?.max(0) as u64,
            stats: serde_json::from_str(&stats).unwrap_or(Value::Null),
            revoked: r.get(14)?,
        })
    }

    /// Spends an enrollment token and gives the host its identity. A host
    /// that enrolls again (same machine id) keeps its record and history and
    /// gets a new secret, so the old one stops working.
    pub fn enroll(
        &self,
        req: &EnrollRequest,
        address: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<EnrollResponse> {
        let hostname = clean(&req.hostname, 253);
        let machine_id = clean(&req.machine_id, 64);
        if hostname.is_empty() || machine_id.is_empty() {
            return Err(EdrError::Invalid(
                "enrollment needs a hostname and a machine id".into(),
            ));
        }
        let secret = random_secret();
        let id = {
            let mut db = self.db();
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let token_id = Fleet::spend_token(&tx, &req.token, now)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM edr_agents WHERE machine_id = ?1 AND revoked = 0",
                    [&machine_id],
                    |r| r.get(0),
                )
                .optional()?;
            let id = existing.unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
            tx.execute(
                "INSERT INTO edr_agents (id, secret_hash, hostname, machine_id, os, kernel, version,
                    first_seen, last_seen, address, token_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET secret_hash = ?2, hostname = ?3, os = ?5,
                    kernel = ?6, version = ?7, last_seen = ?8, address = ?9, token_id = ?10",
                params![
                    id,
                    sha256_hex(secret.as_bytes()),
                    hostname,
                    machine_id,
                    clean(&req.os, 128),
                    clean(&req.kernel, 128),
                    clean(&req.version, 64),
                    secs(now),
                    address,
                    token_id
                ],
            )?;
            tx.commit()?;
            id
        };
        let (policy, policy_version) = self.effective_policy(&id)?;
        Ok(EnrollResponse {
            agent_id: id,
            secret,
            policy,
            policy_version,
        })
    }

    /// Checks an `Authorization: Agent <id>:<secret>` value. The secret is
    /// compared by its sha256 in constant time.
    pub fn authenticate(&self, header: &str) -> Result<AuthedAgent> {
        let (scheme, cred) = header
            .trim()
            .split_once(' ')
            .ok_or(EdrError::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case(secops_core::agent::AUTH_SCHEME) {
            return Err(EdrError::Unauthorized);
        }
        let (id, secret) = cred.trim().split_once(':').ok_or(EdrError::Unauthorized)?;
        let found: Option<(String, String)> = self
            .db()
            .query_row(
                "SELECT secret_hash, hostname FROM edr_agents WHERE id = ?1 AND revoked = 0",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        // Hash even for an unknown id so the answer takes the same time.
        let sent = sha256_hex(secret.as_bytes());
        let (stored, hostname) = found.unwrap_or_else(|| (String::new(), String::new()));
        let same: bool = sent.as_bytes().ct_eq(stored.as_bytes()).into();
        if !same || stored.is_empty() {
            return Err(EdrError::Unauthorized);
        }
        Ok(AuthedAgent {
            id: id.to_owned(),
            hostname,
        })
    }

    pub fn agent(&self, id: &str, now: OffsetDateTime) -> Result<AgentInfo> {
        let db = self.db();
        db.query_row(
            &format!("SELECT {COLS} FROM edr_agents WHERE id = ?1"),
            [id],
            |r| self.agent_row(r, now),
        )
        .optional()?
        .ok_or_else(|| EdrError::NotFound(format!("agent {id}")))
    }

    /// Every agent that is not revoked, by hostname.
    pub fn list_agents(&self, now: OffsetDateTime) -> Result<Vec<AgentInfo>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {COLS} FROM edr_agents WHERE revoked = 0 ORDER BY hostname, id"
        ))?;
        let rows = st.query_map([], |r| self.agent_row(r, now))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The agents on a host, matched by hostname without case.
    pub fn agents_on_host(&self, host: &str, now: OffsetDateTime) -> Result<Vec<AgentInfo>> {
        Ok(self
            .list_agents(now)?
            .into_iter()
            .filter(|a| a.hostname.eq_ignore_ascii_case(host.trim()))
            .collect())
    }

    /// Stops an agent's secret working; its history stays.
    pub fn revoke_agent(&self, id: &str) -> Result<()> {
        let n = self
            .db()
            .execute("UPDATE edr_agents SET revoked = 1 WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(EdrError::NotFound(format!("agent {id}")));
        }
        Ok(())
    }

    /// Records a heartbeat and hands over the commands waiting for the agent.
    /// Returns an "agent back online" event when the agent had been marked offline.
    pub fn heartbeat(
        &self,
        agent: &AuthedAgent,
        hb: &Heartbeat,
        address: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(HeartbeatResponse, Option<Event>)> {
        let until = hb
            .isolated_until
            .as_deref()
            .and_then(|s| {
                OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
            })
            .filter(|_| hb.isolated)
            .map(secs);
        let stats = serde_json::to_string(&hb.stats).unwrap_or_else(|_| "{}".into());
        let was_offline: bool = {
            let db = self.db();
            let was: bool = db.query_row(
                "SELECT offline FROM edr_agents WHERE id = ?1",
                [&agent.id],
                |r| r.get(0),
            )?;
            db.execute(
                "UPDATE edr_agents SET last_seen = ?2, address = COALESCE(?3, address),
                    version = ?4, uptime_s = ?5, stats = ?6, isolated = ?7, isolated_until = ?8,
                    policy_version = ?9, offline = 0
                 WHERE id = ?1",
                params![
                    agent.id,
                    secs(now),
                    address,
                    clean(&hb.version, 64),
                    i64::try_from(hb.uptime_s).unwrap_or(i64::MAX),
                    stats,
                    hb.isolated,
                    until,
                    clean(&hb.policy_version, 64),
                ],
            )?;
            was
        };
        let commands = self.take_queued(&agent.id, now)?;
        let (_, policy_version) = self.effective_policy(&agent.id)?;
        let back = was_offline.then(|| {
            agent_event(
                agent,
                "agent_online",
                Severity::Info,
                &format!("Agent back online on {}", agent.hostname),
                now,
            )
        });
        Ok((
            HeartbeatResponse {
                commands,
                policy_version,
                update: None,
            },
            back,
        ))
    }

    /// Marks agents silent for `offline_seconds` as offline, once each, and
    /// returns an "agent offline" event for every one newly marked.
    pub fn check_offline(&self, now: OffsetDateTime) -> Result<Vec<Event>> {
        let cutoff = secs(now) - self.cfg.offline_seconds;
        let gone: Vec<(String, String, i64)> = {
            let db = self.db();
            let mut st = db.prepare(
                "UPDATE edr_agents SET offline = 1
                 WHERE offline = 0 AND revoked = 0 AND last_seen < ?1
                 RETURNING id, hostname, last_seen",
            )?;
            let rows = st.query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        Ok(gone
            .into_iter()
            .map(|(id, hostname, last)| {
                let a = AuthedAgent { id, hostname };
                let mut e = agent_event(
                    &a,
                    "agent_offline",
                    Severity::Medium,
                    &format!(
                        "Agent offline on {}: no heartbeat since {}",
                        a.hostname,
                        rfc3339(from_secs(last))
                    ),
                    now,
                );
                e.fields
                    .insert("agent.last_seen".into(), rfc3339(from_secs(last)));
                e
            })
            .collect())
    }

    pub(crate) fn set_isolation(&self, agent_id: &str, until: Option<i64>) -> Result<()> {
        self.db().execute(
            "UPDATE edr_agents SET isolated = ?2, isolated_until = ?3 WHERE id = ?1",
            params![agent_id, until.is_some(), until],
        )?;
        Ok(())
    }
}

/// An `edr.agent` event about an agent's state, as the agent's host.
pub(crate) fn agent_event(
    agent: &AuthedAgent,
    action: &str,
    severity: Severity,
    message: &str,
    now: OffsetDateTime,
) -> Event {
    let mut e = Event::new("agent", &agent.hostname, message);
    e.time = now;
    e.received = now;
    e.kind = "edr.agent".into();
    e.action = Some(action.into());
    e.severity = severity;
    e.fields.insert("agent.id".into(), agent.id.clone());
    e
}
