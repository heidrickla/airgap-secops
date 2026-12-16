//! The command queue: response actions wait as `queued` until the agent's
//! next heartbeat takes them (`sent`), then end `done` or `failed` with the
//! agent's result, or `expired` when nothing came back in time.

use crate::agents::{AuthedAgent, agent_event};
use crate::{EdrError, FileInfo, Fleet, Package, Result, from_secs, secs};
use rusqlite::{OptionalExtension, params};
use secops_core::Event;
use secops_core::Severity;
use secops_core::agent::{Action, Command, CommandResult};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;

/// How long a command waits for the agent to pick it up.
const QUEUED_TTL: i64 = 3600;
/// How long a picked-up command has to report a result.
const SENT_TTL: i64 = 3600;
/// Largest result output kept, in bytes of JSON.
const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommandView {
    pub id: String,
    pub agent_id: String,
    pub action: String,
    pub args: Value,
    /// `queued`, `sent`, `done`, `failed` or `expired`.
    pub state: String,
    pub author: String,
    pub incident_id: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub sent: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished: Option<OffsetDateTime>,
    pub output: Value,
    /// The file the command uploaded (collect_file, triage, pcap), by sha256.
    pub file: Option<FileRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileRef {
    pub sha256: String,
    pub size: u64,
}

const COLS: &str = "id, agent_id, action, args, state, author, incident_id, created, sent, \
    finished, output, file_sha256, file_size";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CommandView> {
    let args: String = r.get(3)?;
    let output: Option<String> = r.get(10)?;
    let sha: Option<String> = r.get(11)?;
    let size: Option<i64> = r.get(12)?;
    Ok(CommandView {
        id: r.get(0)?,
        agent_id: r.get(1)?,
        action: r.get(2)?,
        args: serde_json::from_str(&args).unwrap_or(Value::Null),
        state: r.get(4)?,
        author: r.get(5)?,
        incident_id: r.get(6)?,
        created: from_secs(r.get(7)?),
        sent: r.get::<_, Option<i64>>(8)?.map(from_secs),
        finished: r.get::<_, Option<i64>>(9)?.map(from_secs),
        output: output
            .and_then(|o| serde_json::from_str(&o).ok())
            .unwrap_or(Value::Null),
        file: sha.map(|sha256| FileRef {
            sha256,
            size: size.unwrap_or(0).max(0) as u64,
        }),
    })
}

impl Fleet {
    /// Queues a response action for an agent. Live commands are checked
    /// against the agent's policy here too, so a refusal is immediate.
    pub fn queue(
        &self,
        agent_id: &str,
        action: Action,
        author: &str,
        incident: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<CommandView> {
        action.validate().map_err(EdrError::Invalid)?;
        let agent = self.agent(agent_id, now)?;
        if agent.revoked {
            return Err(EdrError::Conflict(format!(
                "agent {} is revoked",
                agent.hostname
            )));
        }
        if let Action::Live { command, .. } = &action {
            let (policy, _) = self.effective_policy(agent_id)?;
            if !policy.live.allowed.iter().any(|a| a == command) {
                return Err(EdrError::Invalid(format!(
                    "live command {command:?} is not allowed by the agent's policy"
                )));
            }
        }
        if let Action::Emulate { test_id, .. } = &action {
            let (policy, _) = self.effective_policy(agent_id)?;
            if !policy.emulate.enabled {
                return Err(EdrError::Invalid(
                    "detection tests are off in the agent's policy (emulate.enabled)".into(),
                ));
            }
            if !policy.emulate.permits(test_id) {
                return Err(EdrError::Invalid(format!(
                    "detection test {test_id:?} is not allowed by the agent's policy"
                )));
            }
        }
        let id = uuid::Uuid::now_v7().to_string();
        self.db().execute(
            "INSERT INTO edr_commands (id, agent_id, action, args, state, author, incident_id,
                created, expires) VALUES (?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7, ?8)",
            params![
                id,
                agent_id,
                action.name(),
                action.args().to_string(),
                author,
                incident,
                secs(now),
                secs(now) + QUEUED_TTL
            ],
        )?;
        self.command(&id)
    }

    pub fn command(&self, id: &str) -> Result<CommandView> {
        self.db()
            .query_row(
                &format!("SELECT {COLS} FROM edr_commands WHERE id = ?1"),
                [id],
                row,
            )
            .optional()?
            .ok_or_else(|| EdrError::NotFound(format!("command {id}")))
    }

    /// Commands, newest first, for one agent or all.
    pub fn list_commands(&self, agent_id: Option<&str>, limit: usize) -> Result<Vec<CommandView>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {COLS} FROM edr_commands WHERE ?1 IS NULL OR agent_id = ?1
             ORDER BY created DESC, id DESC LIMIT ?2"
        ))?;
        let rows = st.query_map(params![agent_id, limit as i64], row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Moves the agent's live queued commands to `sent` and returns them, oldest first.
    pub(crate) fn take_queued(&self, agent_id: &str, now: OffsetDateTime) -> Result<Vec<Command>> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let rows: Vec<(String, String, String)> = {
            let mut st = tx.prepare(
                "UPDATE edr_commands SET state = 'sent', sent = ?2, expires = ?3
                 WHERE agent_id = ?1 AND state = 'queued' AND expires > ?2
                 RETURNING id, action, args",
            )?;
            let r = st.query_map(params![agent_id, secs(now), secs(now) + SENT_TTL], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
            r.collect::<rusqlite::Result<_>>()?
        };
        tx.commit()?;
        let mut out: Vec<Command> = rows
            .into_iter()
            .filter_map(|(id, action, args)| {
                let args = serde_json::from_str(&args).unwrap_or(Value::Null);
                match Action::parse(&action, args) {
                    Ok(action) => Some(Command { id, action }),
                    Err(e) => {
                        tracing::warn!(command = %id, error = %e, "stored command unreadable");
                        None
                    }
                }
            })
            .collect();
        // UUID v7 ids sort by creation.
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Records an agent's result for its own command and applies what it
    /// changes (isolation state, inventory). Returns the command and an
    /// `edr.response` event for the pipeline.
    pub fn record_result(
        &self,
        agent: &AuthedAgent,
        command_id: &str,
        result: &CommandResult,
        now: OffsetDateTime,
    ) -> Result<(CommandView, Event)> {
        let cmd = self.command(command_id)?;
        if cmd.agent_id != agent.id {
            return Err(EdrError::NotFound(format!("command {command_id}")));
        }
        if !matches!(cmd.state.as_str(), "sent" | "queued") {
            return Err(EdrError::Conflict(format!(
                "command {command_id} is already {}",
                cmd.state
            )));
        }
        let state = match result.status.as_str() {
            "done" => "done",
            "failed" => "failed",
            other => {
                return Err(EdrError::Invalid(format!(
                    "status {other:?} is not done or failed"
                )));
            }
        };
        let mut output = result.output.to_string();
        if output.len() > MAX_OUTPUT {
            output = Value::String(format!(
                "output of {} bytes was too large to keep",
                output.len()
            ))
            .to_string();
        }
        self.db().execute(
            "UPDATE edr_commands SET state = ?2, finished = ?3, output = ?4 WHERE id = ?1",
            params![command_id, state, secs(now), output],
        )?;
        if state == "done" {
            self.apply_result(agent, &cmd.action, &result.output, now)?;
        }
        let cmd = self.command(command_id)?;
        let sev = if state == "failed" {
            Severity::Medium
        } else {
            Severity::Low
        };
        let mut e = agent_event(
            agent,
            state,
            sev,
            &format!(
                "Response {} on {} {state} (by {})",
                cmd.action, agent.hostname, cmd.author
            ),
            now,
        );
        e.kind = "edr.response".into();
        e.action = Some(format!("response_{state}"));
        e.fields
            .insert("response.action".into(), cmd.action.clone());
        e.fields.insert("response.status".into(), state.into());
        e.fields
            .insert("response.author".into(), cmd.author.clone());
        e.fields.insert("command.id".into(), cmd.id.clone());
        if let Some(i) = &cmd.incident_id {
            e.fields.insert("incident_id".into(), i.clone());
        }
        Ok((cmd, e))
    }

    fn apply_result(
        &self,
        agent: &AuthedAgent,
        action: &str,
        output: &Value,
        now: OffsetDateTime,
    ) -> Result<()> {
        match action {
            "isolate" => {
                let until = output
                    .get("until")
                    .and_then(Value::as_str)
                    .and_then(|s| {
                        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                            .ok()
                    })
                    .map(secs);
                self.set_isolation(&agent.id, Some(until.unwrap_or(secs(now))))
            }
            "release" => self.set_isolation(&agent.id, None),
            "inventory" => {
                let packages: Vec<Package> = output
                    .get("packages")
                    .cloned()
                    .and_then(|p| serde_json::from_value(p).ok())
                    .unwrap_or_default();
                self.db().execute(
                    "INSERT INTO edr_inventory (agent_id, collected, packages) VALUES (?1, ?2, ?3)
                     ON CONFLICT(agent_id) DO UPDATE SET collected = ?2, packages = ?3",
                    params![
                        agent.id,
                        secs(now),
                        serde_json::to_string(&packages).unwrap_or_else(|_| "[]".into())
                    ],
                )?;
                if let Some(o) = self.inventory_observer() {
                    let info = self.agent(&agent.id, now)?;
                    o.inventory(&info, &packages);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The latest inventory of an agent: when it was collected and its packages.
    pub fn inventory(&self, agent_id: &str) -> Result<Option<(OffsetDateTime, Vec<Package>)>> {
        let found: Option<(i64, String)> = self
            .db()
            .query_row(
                "SELECT collected, packages FROM edr_inventory WHERE agent_id = ?1",
                [agent_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(found.map(|(t, p)| (from_secs(t), serde_json::from_str(&p).unwrap_or_default())))
    }

    /// Stores a file the agent uploads for one of its commands.
    pub fn attach_file(
        &self,
        agent: &AuthedAgent,
        command_id: &str,
        body: &[u8],
        now: OffsetDateTime,
    ) -> Result<FileInfo> {
        let cmd = self.command(command_id)?;
        if cmd.agent_id != agent.id {
            return Err(EdrError::NotFound(format!("command {command_id}")));
        }
        if !matches!(cmd.state.as_str(), "sent" | "done") {
            return Err(EdrError::Conflict(format!(
                "command {command_id} is {}, not running",
                cmd.state
            )));
        }
        let info = self.files.put(body)?;
        let db = self.db();
        db.execute(
            "UPDATE edr_commands SET file_sha256 = ?2, file_size = ?3 WHERE id = ?1",
            params![command_id, info.sha256, info.size as i64],
        )?;
        db.execute(
            "INSERT OR IGNORE INTO edr_files (sha256, size, stored, agent_id, command_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                info.sha256,
                info.size as i64,
                secs(now),
                agent.id,
                command_id
            ],
        )?;
        Ok(info)
    }

    /// Ends commands nobody picked up or answered in time; returns how many.
    pub fn expire_commands(&self, now: OffsetDateTime) -> Result<usize> {
        Ok(self.db().execute(
            "UPDATE edr_commands SET state = 'expired', finished = ?1
             WHERE state IN ('queued', 'sent') AND expires <= ?1",
            [secs(now)],
        )?)
    }
}
