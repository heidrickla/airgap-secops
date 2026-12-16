//! Live hunts: the agent answers a secops-hunt query from its own readers of
//! /proc, the host files and the socket table. Nothing here starts a
//! program. Each table offers rows to a [`Sink`], which filters, projects,
//! counts and stops at the row or time limit; costly columns (hashes) are
//! filled only when the query names them.

mod files;
mod host;
mod procs;

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use secops_hunt::{HuntOutput, Query, Row, Value};
use serde_json::json;
use time::OffsetDateTime;

use crate::netlink::SockEntry;
use crate::proc::{ProcFs, ProcessTable};
use crate::respond::{Ctx, Outcome};

/// Rows larger than this as JSON go up as the result file instead.
pub const INLINE_MAX_BYTES: usize = 256 * 1024;
/// Time limit when the server sends none.
pub const DEFAULT_TIMEOUT_SECS: u32 = 60;

/// What the tables read from.
pub struct Env<'a> {
    pub fs: &'a ProcFs,
    pub table: &'a ProcessTable,
    pub sockets: &'a mut dyn FnMut() -> io::Result<Vec<SockEntry>>,
    pub now: OffsetDateTime,
    /// Files larger than this are not hashed.
    pub hash_max: u64,
}

impl Env<'_> {
    /// A host path (`/etc/passwd`) under the root the agent reads.
    pub fn path(&self, abs: &str) -> std::path::PathBuf {
        self.fs.host_path(abs)
    }

    /// A path found on disk as the host names it, without the fake root.
    pub fn shown(&self, p: &Path) -> String {
        let root = self.fs.host_path("/");
        match p.strip_prefix(&root) {
            Ok(rel) if root != Path::new("/") => format!("/{}", rel.display()),
            _ => p.display().to_string(),
        }
    }

    pub fn age(&self, t: OffsetDateTime) -> i64 {
        (self.now - t).whole_seconds().max(0)
    }
}

/// Collects the rows a query keeps.
pub struct Sink<'q> {
    q: &'q Query,
    referenced: BTreeSet<&'static str>,
    pub rows: Vec<Vec<Value>>,
    limit: usize,
    deadline: Instant,
    pub truncated: bool,
    pub timed_out: bool,
    pub scanned: u64,
    ticks: u32,
}

impl<'q> Sink<'q> {
    pub fn new(q: &'q Query, limit: usize, timeout: Duration) -> Sink<'q> {
        Sink {
            q,
            referenced: q.referenced(),
            rows: Vec::new(),
            limit: limit.max(1),
            deadline: Instant::now() + timeout,
            truncated: false,
            timed_out: false,
            scanned: 0,
            ticks: 0,
        }
    }

    /// Whether the query names a column, so a costly one is worth filling.
    pub fn wants(&self, col: &str) -> bool {
        self.referenced.contains(col)
    }

    pub fn stopped(&self) -> bool {
        self.truncated || self.timed_out
    }

    /// For walks that look at many entries per row: false once the hunt
    /// should stop.
    pub fn alive(&mut self) -> bool {
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(64) && Instant::now() > self.deadline {
            self.timed_out = true;
        }
        !self.stopped()
    }

    /// Offers one row; false once the hunt should stop.
    pub fn offer(&mut self, row: Row) -> bool {
        if self.stopped() {
            return false;
        }
        self.scanned += 1;
        if self.q.matches(&row) {
            if self.rows.len() >= self.limit {
                // A further match exists, so the answer really is cut short.
                self.truncated = true;
                return false;
            }
            self.rows.push(self.q.project(&row));
        }
        if Instant::now() > self.deadline {
            self.timed_out = true;
        }
        !self.stopped()
    }
}

/// Runs a parsed query against the environment.
pub fn execute(env: &mut Env<'_>, q: &Query, limit: usize, timeout: Duration) -> HuntOutput {
    let started = Instant::now();
    let mut sink = Sink::new(q, limit, timeout);
    match q.table.name {
        "processes" => procs::processes(env, &mut sink),
        "listening_ports" => procs::sockets(env, &mut sink, true),
        "connections" => procs::sockets(env, &mut sink, false),
        "users" => host::users(env, &mut sink),
        "groups" => host::groups(env, &mut sink),
        "logged_in_users" => host::logged_in(env, &mut sink),
        "authorized_keys" => host::authorized_keys(env, &mut sink),
        "crontab" => host::crontab(env, &mut sink),
        "systemd_units" => host::systemd_units(env, &mut sink),
        "kernel_modules" => host::kernel_modules(env, &mut sink),
        "packages" => host::packages(env, &mut sink),
        "mounts" => host::mounts(env, &mut sink),
        "os_info" => host::os_info(env, &mut sink),
        "docker_containers" => host::docker(env, &mut sink),
        "file" => files::file(env, q, &mut sink),
        "suid_binaries" => files::suid(env, &mut sink),
        "shell_history" => files::shell_history(env, &mut sink),
        other => unreachable!("the schema has no table {other}"),
    }
    let row_count = sink.rows.len() as u64;
    HuntOutput {
        columns: q.columns.iter().map(|c| (*c).to_owned()).collect(),
        rows: sink.rows,
        truncated: sink.truncated,
        timed_out: sink.timed_out,
        scanned: sink.scanned,
        elapsed_ms: started.elapsed().as_millis() as u64,
        rows_in_file: false,
        row_count,
    }
}

/// The `hunt` response action: checks the policy, parses the query again
/// (the agent trusts no one's validation but its own), runs it within the
/// row and time limits, and returns the rows inline or as the result file.
pub fn run_action(
    ctx: &mut Ctx<'_>,
    query: &str,
    max_rows: u32,
    timeout_secs: u32,
) -> io::Result<Outcome> {
    let policy = &ctx.policy.hunt;
    if !policy.enabled {
        return Ok(Outcome::failed("hunts are off in this agent's policy"));
    }
    let q = match secops_hunt::parse(query) {
        Ok(q) => q,
        Err(e) => {
            let mut o = Outcome::failed(format!("the hunt does not parse: {}", e.message));
            o.output["at"] = json!(e.at);
            return Ok(o);
        }
    };
    if q.wants_content() && !policy.shell_history_content {
        return Ok(Outcome::failed(
            "this hunt reads shell history lines, which this agent's policy does not allow",
        ));
    }
    let cap = policy.max_rows.max(1);
    let limit = [q.limit.unwrap_or(cap), cap, max_rows]
        .into_iter()
        .filter(|n| *n > 0)
        .min()
        .unwrap_or(cap);
    let secs = match timeout_secs {
        0 => DEFAULT_TIMEOUT_SECS,
        s => s,
    }
    .min(policy.max_seconds.max(1));
    let mut env = Env {
        fs: &ctx.table.fs,
        table: &*ctx.table,
        sockets: &mut *ctx.sockets,
        now: ctx.now,
        hash_max: ctx.policy.fim.hash_max_bytes,
    };
    let mut out = execute(
        &mut env,
        &q,
        limit as usize,
        Duration::from_secs(u64::from(secs)),
    );
    let rows_json = serde_json::to_vec(&json!({"columns": out.columns, "rows": out.rows}))?;
    let mut file = None;
    if rows_json.len() > INLINE_MAX_BYTES {
        out.rows = Vec::new();
        out.rows_in_file = true;
        file = Some(rows_json);
    }
    let mut o = Outcome::done(serde_json::to_value(&out)?);
    o.file = file;
    Ok(o)
}

#[cfg(test)]
mod tests;
