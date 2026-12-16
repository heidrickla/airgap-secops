//! The storyline: a process tree per host built from `edr.process` events,
//! with each process's connections (`edr.network`, by Community ID) and
//! files (`edr.file`) hung off it. It answers "what started this, what did
//! it start, where did it connect, what did it touch" for one entity id, and
//! gives incident grouping the keys to join alerts on.
//!
//! It stays bounded: each process keeps at most [`LINK_CAP`] links of each
//! kind, rows older than `storyline_days` are pruned, and past
//! `storyline_max_procs` the least recently seen processes go first.

use crate::{EdrError, Fleet, Result, from_secs, secs};
use rusqlite::{OptionalExtension, params};
use secops_core::Event;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet, VecDeque};
use time::OffsetDateTime;

/// Most links of one kind (network or file) kept per process.
pub const LINK_CAP: i64 = 64;
/// Most ancestors walked from any process.
const MAX_DEPTH: usize = 64;
/// Most processes one Community ID leads back to in correlation (a flow has
/// one owner per end; more means a shared proxy or a reused id).
const MAX_LINKED: usize = 4;

/// Parents that start a new story: a child of one of these (when the parent
/// itself runs under init) is where an SSH session, a cron job or a user
/// manager's work begins, so the walk up stops below them.
const SESSION_SERVERS: &[&str] = &[
    "sshd",
    "sshd-session",
    "cron",
    "crond",
    "atd",
    "systemd",
    "login",
    "agetty",
    "containerd-shim",
    "containerd-shim-runc-v2",
];

/// The Windows processes whose children start a story: the session and
/// service hosts, the shell, and the task and WMI hosts. Compared without
/// regard to case.
const WINDOWS_STORY_STARTS: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "svchost.exe",
    "lsass.exe",
    "userinit.exe",
    "explorer.exe",
    "wmiprvse.exe",
    "taskhostw.exe",
    "taskeng.exe",
];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcNode {
    pub entity_id: String,
    pub agent_id: String,
    pub host: String,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub parent_entity_id: Option<String>,
    pub name: Option<String>,
    pub executable: Option<String>,
    pub command_line: Option<String>,
    pub user: Option<String>,
    pub sha256: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub start: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub end: Option<OffsetDateTime>,
    pub exit_code: Option<i32>,
}

impl ProcNode {
    /// The short name: the recorded one, else the executable's file name.
    pub fn short_name(&self) -> String {
        self.name
            .clone()
            .filter(|n| !n.is_empty())
            .or_else(|| {
                self.executable
                    .as_deref()
                    .map(|e| e.rsplit(['/', '\\']).next().unwrap_or(e).to_owned())
            })
            .unwrap_or_else(|| "?".into())
    }

    fn is_boundary(&self) -> bool {
        let pid = self.pid.unwrap_or(0);
        let ppid = self.ppid.unwrap_or(0);
        let name = self.short_name();
        pid <= 1
            || (ppid <= 1 && SESSION_SERVERS.contains(&name.as_str()))
            || WINDOWS_STORY_STARTS
                .iter()
                .any(|w| w.eq_ignore_ascii_case(&name))
    }
}

/// A connection or file a process touched.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Link {
    pub entity_id: String,
    /// `network` (key is the Community ID) or `file` (key is the path).
    pub kind: String,
    pub key: String,
    pub detail: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub count: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct TreeLimits {
    pub max_nodes: usize,
    pub max_links_per_proc: usize,
}

impl Default for TreeLimits {
    fn default() -> Self {
        TreeLimits {
            max_nodes: 300,
            max_links_per_proc: 32,
        }
    }
}

/// The processes around one entity: its ancestors, its storyline (the
/// subtree under the storyline root), their links, and the same as a graph.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tree {
    pub entity_id: String,
    /// The storyline root: where this chain of activity began.
    pub root: String,
    pub processes: Vec<ProcNode>,
    pub links: Vec<Link>,
    /// Whether a limit cut processes or links off.
    pub truncated: bool,
}

/// What incident grouping joins alerts on: storyline roots and Community IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct XdrKeys {
    pub roots: Vec<String>,
    pub community_ids: Vec<String>,
}

const PROC_COLS: &str = "entity_id, agent_id, host, pid, ppid, parent_entity_id, name, executable, \
    command_line, user, sha256, start, end, exit_code";

fn proc_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProcNode> {
    Ok(ProcNode {
        entity_id: r.get(0)?,
        agent_id: r.get(1)?,
        host: r.get(2)?,
        pid: r.get(3)?,
        ppid: r.get(4)?,
        parent_entity_id: r.get(5)?,
        name: r.get(6)?,
        executable: r.get(7)?,
        command_line: r.get(8)?,
        user: r.get(9)?,
        sha256: r.get(10)?,
        start: r.get::<_, Option<i64>>(11)?.map(from_secs),
        end: r.get::<_, Option<i64>>(12)?.map(from_secs),
        exit_code: r.get(13)?,
    })
}

fn link_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Link> {
    let detail: String = r.get(3)?;
    Ok(Link {
        entity_id: r.get(0)?,
        kind: r.get(1)?,
        key: r.get(2)?,
        detail: serde_json::from_str(&detail).unwrap_or(Value::Null),
        time: from_secs(r.get(4)?),
        count: r.get::<_, i64>(5)?.max(0) as u64,
    })
}

fn field<'a>(e: &'a Event, k: &str) -> Option<&'a str> {
    e.fields
        .get(k)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

fn num<T: std::str::FromStr>(e: &Event, k: &str) -> Option<T> {
    field(e, k).and_then(|v| v.parse().ok())
}

fn rfc(s: &str) -> Option<i64> {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(secs)
}

impl Fleet {
    /// Adds an agent's `edr.process`, `edr.network` and `edr.file` events to
    /// the storyline; other kinds are ignored. Returns how many were used.
    pub fn observe(&self, agent_id: &str, events: &[Event], now: OffsetDateTime) -> Result<usize> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut used = 0;
        for e in events {
            let Some(entity) = field(e, "process.entity_id") else {
                continue;
            };
            let t = secs(e.time);
            match e.kind.as_str() {
                "edr.process" => {
                    let ending = e.action.as_deref() == Some("process_end");
                    tx.execute(
                        "INSERT INTO edr_procs (entity_id, agent_id, host, pid, ppid, parent_entity_id,
                            name, executable, command_line, user, sha256, start, end, exit_code, last_seen)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                         ON CONFLICT(entity_id) DO UPDATE SET
                            pid = COALESCE(excluded.pid, pid),
                            ppid = COALESCE(excluded.ppid, ppid),
                            parent_entity_id = COALESCE(excluded.parent_entity_id, parent_entity_id),
                            name = COALESCE(excluded.name, name),
                            executable = COALESCE(excluded.executable, executable),
                            command_line = COALESCE(excluded.command_line, command_line),
                            user = COALESCE(excluded.user, user),
                            sha256 = COALESCE(excluded.sha256, sha256),
                            start = COALESCE(excluded.start, start),
                            end = COALESCE(excluded.end, end),
                            exit_code = COALESCE(excluded.exit_code, exit_code),
                            last_seen = excluded.last_seen",
                        params![
                            entity,
                            agent_id,
                            e.host,
                            num::<u32>(e, "process.pid"),
                            num::<u32>(e, "process.ppid"),
                            field(e, "process.parent.entity_id"),
                            e.process.as_deref().filter(|p| !p.is_empty()),
                            field(e, "process.executable"),
                            field(e, "process.command_line"),
                            e.user.as_deref(),
                            field(e, "process.hash.sha256"),
                            field(e, "process.start").and_then(rfc),
                            ending.then_some(t),
                            num::<i32>(e, "process.exit_code"),
                            secs(now),
                        ],
                    )?;
                }
                "edr.network" => {
                    let Some(cid) = field(e, "network.community_id") else {
                        continue;
                    };
                    let detail = json!({
                        "action": e.action,
                        "src_ip": e.src_ip,
                        "dst_ip": e.dst_ip,
                        "source.port": field(e, "source.port"),
                        "destination.port": field(e, "destination.port"),
                        "transport": field(e, "network.transport"),
                        "direction": field(e, "network.direction"),
                    });
                    add_link(&tx, entity, "network", cid, &detail, t)?;
                }
                "edr.file" => {
                    let Some(path) = field(e, "file.path") else {
                        continue;
                    };
                    let detail = json!({
                        "action": e.action,
                        "sha256": field(e, "file.hash.sha256"),
                        "target_path": field(e, "file.target_path"),
                    });
                    add_link(&tx, entity, "file", path, &detail, t)?;
                }
                _ => continue,
            }
            used += 1;
        }
        tx.commit()?;
        Ok(used)
    }

    /// Fills `process.parent.entity_id` on Windows process starts that name
    /// only the parent's pid (Security 4688): the process this agent
    /// reported with that pid, started before the child and not ended
    /// before it, looked up first in the batch itself, then in the storyline.
    pub fn resolve_parents(&self, agent_id: &str, events: &mut [Event]) -> Result<usize> {
        let db = self.db();
        let mut resolved = 0;
        // pid -> (entity id, start) for starts earlier in this batch.
        let mut batch: std::collections::HashMap<u32, (String, i64)> = Default::default();
        for e in events.iter_mut() {
            if e.kind != "edr.process" || field(e, "winlog.event_id").is_none() {
                continue;
            }
            let t = secs(e.time);
            if e.action.as_deref() == Some("process_start")
                && field(e, "process.parent.entity_id").is_none()
                && let Some(ppid) = num::<u32>(e, "process.ppid")
            {
                let from_batch = batch
                    .get(&ppid)
                    .filter(|(_, start)| *start <= t)
                    .map(|(id, _)| id.clone());
                let parent = match from_batch {
                    Some(p) => Some(p),
                    None => db
                        .query_row(
                            "SELECT entity_id FROM edr_procs
                             WHERE agent_id = ?1 AND pid = ?2
                               AND (start IS NULL OR start <= ?3)
                               AND (end IS NULL OR end >= ?3)
                             ORDER BY start DESC LIMIT 1",
                            params![agent_id, ppid, t],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?,
                };
                if let Some(p) = parent {
                    e.fields.insert("process.parent.entity_id".into(), p);
                    resolved += 1;
                }
            }
            if e.action.as_deref() == Some("process_start")
                && let (Some(id), Some(pid)) =
                    (field(e, "process.entity_id"), num::<u32>(e, "process.pid"))
            {
                let start = field(e, "process.start").and_then(rfc).unwrap_or(t);
                batch.insert(pid, (id.to_owned(), start));
            }
        }
        Ok(resolved)
    }

    pub fn process(&self, entity_id: &str) -> Result<Option<ProcNode>> {
        Ok(self
            .db()
            .query_row(
                &format!("SELECT {PROC_COLS} FROM edr_procs WHERE entity_id = ?1"),
                [entity_id],
                proc_row,
            )
            .optional()?)
    }

    fn children(&self, entity_id: &str, limit: usize) -> Result<Vec<ProcNode>> {
        let db = self.db();
        let mut st = db.prepare_cached(&format!(
            "SELECT {PROC_COLS} FROM edr_procs WHERE parent_entity_id = ?1
             ORDER BY start, entity_id LIMIT ?2"
        ))?;
        let rows = st.query_map(params![entity_id, limit as i64], proc_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn links(&self, entity_id: &str, limit: usize) -> Result<Vec<Link>> {
        let db = self.db();
        let mut st = db.prepare_cached(
            "SELECT entity_id, kind, key, detail, time, count FROM edr_proc_links
             WHERE entity_id = ?1 ORDER BY time DESC, key LIMIT ?2",
        )?;
        let rows = st.query_map(params![entity_id, limit as i64], link_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The processes holding a link (a `network` Community ID or a `file`
    /// path), most recently linked first.
    pub fn linked_processes(&self, kind: &str, key: &str, limit: usize) -> Result<Vec<String>> {
        let db = self.db();
        let mut st = db.prepare_cached(
            "SELECT entity_id FROM edr_proc_links WHERE kind = ?1 AND key = ?2
             ORDER BY time DESC, entity_id LIMIT ?3",
        )?;
        let rows = st.query_map(params![kind, key, limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The chain from a process up to the oldest known ancestor, the process first.
    fn ancestors(&self, entity_id: &str) -> Result<Vec<ProcNode>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut next = Some(entity_id.to_owned());
        while let Some(id) = next.take() {
            if out.len() > MAX_DEPTH || !seen.insert(id.clone()) {
                break;
            }
            let Some(p) = self.process(&id)? else { break };
            next = p.parent_entity_id.clone();
            out.push(p);
        }
        Ok(out)
    }

    /// Where the story of a process begins: walk up while the parent is not
    /// init or a session server. An unknown entity is its own root.
    pub fn storyline_root(&self, entity_id: &str) -> Result<String> {
        let chain = self.ancestors(entity_id)?;
        let mut root = entity_id.to_owned();
        for (i, p) in chain.iter().enumerate() {
            root = p.entity_id.clone();
            match chain.get(i + 1) {
                Some(parent) if !parent.is_boundary() => {}
                _ => break,
            }
        }
        Ok(root)
    }

    /// The tree around one process: its ancestors, its own descendants, then
    /// as much of its storyline as the limits allow, with their links.
    pub fn tree(&self, entity_id: &str, limits: TreeLimits) -> Result<Tree> {
        if self.process(entity_id)?.is_none() {
            return Err(EdrError::NotFound(format!("process {entity_id}")));
        }
        let root = self.storyline_root(entity_id)?;
        let mut procs: Vec<ProcNode> = Vec::new();
        let mut have: HashSet<String> = HashSet::new();
        for p in self.ancestors(entity_id)?.into_iter().rev() {
            if have.insert(p.entity_id.clone()) {
                procs.push(p);
            }
        }
        let mut truncated = false;
        let mut expanded = HashSet::new();
        for start in [entity_id.to_owned(), root.clone()] {
            let mut queue = VecDeque::from([start]);
            while let Some(id) = queue.pop_front() {
                if !expanded.insert(id.clone()) {
                    continue;
                }
                let room = limits.max_nodes.saturating_sub(procs.len());
                let kids = self.children(&id, room + 1)?;
                for k in kids {
                    queue.push_back(k.entity_id.clone());
                    if have.contains(&k.entity_id) {
                        continue;
                    }
                    if procs.len() >= limits.max_nodes {
                        truncated = true;
                        continue;
                    }
                    have.insert(k.entity_id.clone());
                    procs.push(k);
                }
            }
        }
        let mut links = Vec::new();
        for p in &procs {
            let l = self.links(&p.entity_id, limits.max_links_per_proc + 1)?;
            if l.len() > limits.max_links_per_proc {
                truncated = true;
            }
            links.extend(l.into_iter().take(limits.max_links_per_proc));
        }
        Ok(Tree {
            entity_id: entity_id.to_owned(),
            root,
            processes: procs,
            links,
            truncated,
        })
    }

    /// The storyline roots and Community IDs a set of events touches: the
    /// events' own `process.entity_id` and `network.community_id`, the
    /// connections the named processes made, and the storylines of the
    /// processes that made the named connections (so a sensor's record of a
    /// flow finds the endpoint process behind it).
    pub fn correlate(&self, events: &[Event]) -> Result<XdrKeys> {
        let mut roots = BTreeSet::new();
        let mut cids = BTreeSet::new();
        for e in events {
            if let Some(c) = field(e, "network.community_id") {
                cids.insert(c.to_owned());
                for p in self.linked_processes("network", c, MAX_LINKED)? {
                    roots.insert(self.storyline_root(&p)?);
                }
            }
            let Some(entity) = field(e, "process.entity_id") else {
                continue;
            };
            roots.insert(self.storyline_root(entity)?);
            for l in self.links(entity, LINK_CAP as usize)? {
                if l.kind == "network" {
                    cids.insert(l.key);
                }
            }
        }
        Ok(XdrKeys {
            roots: roots.into_iter().collect(),
            community_ids: cids.into_iter().collect(),
        })
    }

    /// Drops storyline rows older than `storyline_days`, then the least
    /// recently seen processes beyond `storyline_max_procs`. Returns (processes, links) removed.
    pub fn prune_storyline(&self, now: OffsetDateTime) -> Result<(usize, usize)> {
        let cutoff = secs(now) - self.cfg.storyline_days * 86_400;
        let db = self.db();
        let mut procs = db.execute("DELETE FROM edr_procs WHERE last_seen < ?1", [cutoff])?;
        let total: i64 = db.query_row("SELECT COUNT(*) FROM edr_procs", [], |r| r.get(0))?;
        let over = total - self.cfg.storyline_max_procs;
        if over > 0 {
            procs += db.execute(
                "DELETE FROM edr_procs WHERE entity_id IN
                    (SELECT entity_id FROM edr_procs ORDER BY last_seen, entity_id LIMIT ?1)",
                [over],
            )?;
        }
        let links = db.execute(
            "DELETE FROM edr_proc_links WHERE time < ?1
                OR entity_id NOT IN (SELECT entity_id FROM edr_procs)",
            [cutoff],
        )?;
        Ok((procs, links))
    }
}

/// Adds or counts one link, unless the process already has [`LINK_CAP`] of
/// that kind; touching a process keeps it from being pruned.
fn add_link(
    tx: &rusqlite::Transaction<'_>,
    entity: &str,
    kind: &str,
    key: &str,
    detail: &Value,
    t: i64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO edr_proc_links (entity_id, kind, key, detail, time)
         SELECT ?1, ?2, ?3, ?4, ?5
         WHERE (SELECT COUNT(*) FROM edr_proc_links WHERE entity_id = ?1 AND kind = ?2) < ?6
            OR EXISTS (SELECT 1 FROM edr_proc_links WHERE entity_id = ?1 AND kind = ?2 AND key = ?3)
         ON CONFLICT(entity_id, kind, key) DO UPDATE SET count = count + 1, time = MAX(time, excluded.time)",
        params![entity, kind, key, detail.to_string(), t, LINK_CAP],
    )?;
    tx.execute(
        "UPDATE edr_procs SET last_seen = MAX(last_seen, ?2) WHERE entity_id = ?1",
        params![entity, t],
    )?;
    Ok(())
}

impl Tree {
    /// Nodes and edges in the shape `ui/graph.js` lays out: processes,
    /// connections (`net:<community id>`) and files (`file:<path>`).
    pub fn graph(&self) -> Value {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let have: HashSet<&str> = self
            .processes
            .iter()
            .map(|p| p.entity_id.as_str())
            .collect();
        for p in &self.processes {
            nodes.push(json!({
                "id": p.entity_id,
                "type": "process",
                "label": format!("{} ({})", p.short_name(), p.pid.map_or("?".into(), |x| x.to_string())),
                "root": p.entity_id == self.root,
                "target": p.entity_id == self.entity_id,
                "ended": p.end.is_some(),
            }));
            if let Some(parent) = p.parent_entity_id.as_deref().filter(|x| have.contains(x)) {
                edges.push(json!({"from": parent, "to": p.entity_id}));
            }
        }
        let mut seen = HashSet::new();
        for l in &self.links {
            let (id, label) = if l.kind == "network" {
                let d = &l.detail;
                let dst = d["dst_ip"].as_str().unwrap_or("?");
                let port = d["destination.port"].as_str().unwrap_or("?");
                (format!("net:{}", l.key), format!("{dst}:{port}"))
            } else {
                let base = l.key.rsplit('/').next().unwrap_or(&l.key).to_owned();
                (format!("file:{}", l.key), base)
            };
            if seen.insert(id.clone()) {
                nodes.push(json!({"id": id, "type": l.kind, "label": label, "key": l.key}));
            }
            edges.push(json!({"from": l.entity_id, "to": id, "label": l.detail["action"]}));
        }
        json!({"nodes": nodes, "edges": edges})
    }
}
