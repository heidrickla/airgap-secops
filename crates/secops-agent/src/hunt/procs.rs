//! processes, listening_ports and connections.

use std::collections::HashMap;

use secops_hunt::Row;

use super::{Env, Sink};
use crate::events::rfc3339;
use crate::netlink::{SockEntry, TCP_LISTEN};
use crate::proc::{Stat, Users, sha256_file};

/// The short name a process goes by: its executable's file name, else comm.
fn short_name(exe: Option<&str>, comm: &str) -> String {
    exe.and_then(|e| e.rsplit('/').next())
        .filter(|n| !n.is_empty())
        .map_or_else(|| comm.to_owned(), str::to_owned)
}

struct Proc {
    stat: Stat,
    exe: Option<String>,
    deleted: bool,
    name: String,
}

fn read_all(env: &Env<'_>) -> Vec<Proc> {
    env.fs
        .pids()
        .into_iter()
        .filter_map(|pid| {
            let stat = env.fs.stat(pid)?;
            let raw = std::fs::read_link(env.fs.pid_path(pid, "exe")).ok();
            let deleted = raw
                .as_ref()
                .is_some_and(|r| r.to_string_lossy().ends_with(" (deleted)"));
            let exe = env.fs.exe(pid);
            let name = short_name(exe.as_deref(), &stat.comm);
            Some(Proc {
                stat,
                exe,
                deleted,
                name,
            })
        })
        .collect()
}

pub fn processes(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let procs = read_all(env);
    let names: HashMap<u32, String> = procs.iter().map(|p| (p.stat.pid, p.name.clone())).collect();
    let boot = env.fs.boot_time();
    let mut users = Users::default();
    let hash = sink.wants("sha256");
    for p in procs {
        let pid = p.stat.pid;
        let uid = env.fs.uid(pid);
        let start = env.fs.start_time(p.stat.start_ticks, boot);
        let mut row = Row::new();
        row.set("pid", pid)
            .set("ppid", p.stat.ppid)
            .set("name", p.name)
            .set("exe", p.exe)
            .set("cmdline", env.fs.cmdline(pid))
            .set("cwd", env.fs.cwd(pid))
            .set("uid", uid)
            .set("user", uid.map(|u| users.name(env.fs, u)))
            .set("state", p.stat.state.to_string())
            .set("start_time", rfc3339(start))
            .set("age_seconds", env.age(start))
            .set("entity_id", env.table.entity_id(pid, p.stat.start_ticks))
            .set("parent_name", names.get(&p.stat.ppid).cloned())
            .set("deleted", p.deleted);
        if hash {
            row.set(
                "sha256",
                sha256_file(&env.fs.pid_path(pid, "exe"), env.hash_max),
            );
        }
        if !sink.offer(row) {
            return;
        }
    }
}

pub fn tcp_state(state: u8) -> &'static str {
    match state {
        1 => "established",
        2 => "syn_sent",
        3 => "syn_recv",
        4 => "fin_wait1",
        5 => "fin_wait2",
        6 => "time_wait",
        7 => "close",
        8 => "close_wait",
        9 => "last_ack",
        TCP_LISTEN => "listen",
        11 => "closing",
        _ => "unknown",
    }
}

/// Socket owners by inode, from every process's fd links.
fn owners(env: &Env<'_>) -> HashMap<u64, (u32, String, Option<String>)> {
    let mut out = HashMap::new();
    for p in read_all(env) {
        for inode in env.fs.socket_inodes(p.stat.pid) {
            out.entry(inode)
                .or_insert_with(|| (p.stat.pid, p.name.clone(), p.exe.clone()));
        }
    }
    out
}

pub fn sockets(env: &mut Env<'_>, sink: &mut Sink<'_>, listening: bool) {
    let socks: Vec<SockEntry> = match (env.sockets)() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "the hunt could not read the socket table");
            return;
        }
    };
    let owners = owners(env);
    let mut users = Users::default();
    for s in socks {
        if s.is_listener() != listening {
            continue;
        }
        if !listening && s.proto == 17 && s.remote_port == 0 {
            continue;
        }
        let owner = owners.get(&s.inode);
        let proto = if s.proto == 6 { "tcp" } else { "udp" };
        let mut row = Row::new();
        row.set("proto", proto)
            .set("pid", owner.map(|o| o.0))
            .set("process", owner.map(|o| o.1.clone()))
            .set("exe", owner.and_then(|o| o.2.clone()))
            .set("uid", s.uid)
            .set("user", users.name(env.fs, s.uid));
        if listening {
            row.set("address", s.local.to_string())
                .set("port", s.local_port);
        } else {
            let state = if s.proto == 6 {
                tcp_state(s.state)
            } else {
                "connected"
            };
            row.set("state", state)
                .set("local_address", s.local.to_string())
                .set("local_port", s.local_port)
                .set("remote_address", s.remote.to_string())
                .set("remote_port", s.remote_port);
        }
        if !sink.offer(row) {
            return;
        }
    }
}
