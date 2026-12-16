//! file, suid_binaries and shell_history: tables that walk the disk. Walks
//! never follow symbolic links, stay on the file system they start on, skip
//! /proc and /sys, and give up after a fixed number of entries.

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use regex::Regex;
use secops_hunt::{PathSpec, Query, Row};

use super::host::{homes, mtime};
use super::{Env, Sink};
use crate::events::rfc3339;
use crate::proc::{Users, sha256_file};

/// Entries one walk may look at.
const WALK_BUDGET: usize = 500_000;
/// How deep a `**` glob or the SUID walk goes below its start.
const MAX_DEPTH: usize = 12;

fn kind(meta: &std::fs::Metadata) -> &'static str {
    let t = meta.file_type();
    if t.is_symlink() {
        "symlink"
    } else if t.is_dir() {
        "directory"
    } else if t.is_file() {
        "file"
    } else {
        "other"
    }
}

/// The row of one path, without the costly hash unless the query wants it.
fn file_row(env: &Env<'_>, users: &mut Users, p: &Path, sink: &Sink<'_>) -> Option<Row> {
    let meta = std::fs::symlink_metadata(p).ok()?;
    let shown = env.shown(p);
    let (dir, name) = match shown.rsplit_once('/') {
        Some(("", n)) => ("/".to_owned(), n.to_owned()),
        Some((d, n)) => (d.to_owned(), n.to_owned()),
        None => (String::new(), shown.clone()),
    };
    let mode = meta.permissions().mode();
    let t = mtime(&meta);
    let link = meta
        .file_type()
        .is_symlink()
        .then(|| std::fs::read_link(p).ok())
        .flatten()
        .map(|l| env.shown(&l));
    let mut row = Row::new();
    row.set("path", shown)
        .set("directory", dir)
        .set("name", name)
        .set("type", kind(&meta))
        .set("size", meta.len())
        .set("mode", format!("{:o}", mode & 0o7777))
        .set("uid", meta.uid())
        .set("user", users.name(env.fs, meta.uid()))
        .set("gid", meta.gid())
        .set("suid", mode & 0o4000 != 0)
        .set("sgid", mode & 0o2000 != 0)
        .set("mtime", rfc3339(t))
        .set("age_seconds", env.age(t))
        .set("link_target", link);
    if sink.wants("sha256") && meta.is_file() {
        row.set("sha256", sha256_file(p, env.hash_max));
    }
    Some(row)
}

/// Walks below `start` (depth-first, sorted, no links, one file system),
/// calling `visit` for every entry; `visit` returns false to stop.
fn walk(
    env: &Env<'_>,
    start: &Path,
    max_depth: usize,
    sink: &mut Sink<'_>,
    visit: &mut dyn FnMut(&Path, &std::fs::Metadata, &mut Sink<'_>) -> bool,
) {
    let Ok(root_meta) = std::fs::symlink_metadata(start) else {
        return;
    };
    if !root_meta.is_dir() {
        return;
    }
    let dev = root_meta.dev();
    let skip = [env.path("/proc"), env.path("/sys")];
    let mut budget = WALK_BUDGET;
    let mut stack: Vec<(PathBuf, usize)> = vec![(start.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort();
        let mut subdirs = Vec::new();
        for p in entries {
            if budget == 0 || !sink.alive() {
                return;
            }
            budget -= 1;
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !visit(&p, &meta, sink) {
                return;
            }
            if meta.is_dir() && depth + 1 < max_depth && meta.dev() == dev && !skip.contains(&p) {
                subdirs.push(p);
            }
        }
        // Reversed, so the stack pops them in sorted order.
        stack.extend(subdirs.into_iter().rev().map(|p| (p, depth + 1)));
    }
}

/// The directory a glob can start from: its parts before the first wildcard.
fn glob_base(pattern: &str) -> (String, usize) {
    let parts: Vec<&str> = pattern.split('/').collect();
    let first_wild = parts
        .iter()
        .position(|p| p.contains('*') || p.contains('?'))
        .unwrap_or(parts.len());
    let base = parts[..first_wild].join("/");
    let rest = &parts[first_wild..];
    let depth = if rest.iter().any(|p| p.contains("**")) {
        MAX_DEPTH
    } else {
        rest.len()
    };
    (if base.is_empty() { "/".into() } else { base }, depth)
}

pub fn file(env: &mut Env<'_>, q: &Query, sink: &mut Sink<'_>) {
    let mut users = Users::default();
    for spec in q.path_specs() {
        match spec {
            PathSpec::Exact(p) => {
                if !p.starts_with('/') {
                    continue;
                }
                if let Some(row) = file_row(env, &mut users, &env.path(&p), sink)
                    && !sink.offer(row)
                {
                    return;
                }
            }
            PathSpec::Glob(g) => {
                if !g.starts_with('/') {
                    continue;
                }
                let Ok(re) = Regex::new(&secops_hunt::query::glob_regex(&g)) else {
                    continue;
                };
                let (base, depth) = glob_base(&g);
                let start = env.path(&base);
                let env_ref: &Env<'_> = env;
                let mut stop = false;
                walk(env_ref, &start, depth, sink, &mut |p, _meta, sink| {
                    if !re.is_match(&env_ref.shown(p)) {
                        return true;
                    }
                    match file_row(env_ref, &mut users, p, sink) {
                        Some(row) => {
                            let go = sink.offer(row);
                            stop = !go;
                            go
                        }
                        None => true,
                    }
                });
                if stop || sink.stopped() {
                    return;
                }
            }
        }
    }
}

/// Where set-id binaries are looked for.
const SUID_ROOTS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/bin",
    "/sbin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/local/lib",
    "/opt",
    "/srv",
    "/root",
    "/home",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
];

pub fn suid(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let mut users = Users::default();
    let mut seen = std::collections::BTreeSet::new();
    let env_ref: &Env<'_> = env;
    for root in SUID_ROOTS {
        let start = env_ref.path(root);
        // /bin and /sbin are links into /usr on merged systems: walk each once.
        let Ok(real) = std::fs::canonicalize(&start) else {
            continue;
        };
        if !seen.insert(real) {
            continue;
        }
        let mut stop = false;
        walk(env_ref, &start, MAX_DEPTH, sink, &mut |p, meta, sink| {
            let mode = meta.permissions().mode();
            if !meta.is_file() || mode & 0o6000 == 0 {
                return true;
            }
            let t = mtime(meta);
            let mut row = Row::new();
            row.set("path", env_ref.shown(p))
                .set("uid", meta.uid())
                .set("user", users.name(env_ref.fs, meta.uid()))
                .set("gid", meta.gid())
                .set("mode", format!("{:o}", mode & 0o7777))
                .set("suid", mode & 0o4000 != 0)
                .set("sgid", mode & 0o2000 != 0)
                .set("size", meta.len())
                .set("mtime", rfc3339(t));
            if sink.wants("sha256") {
                row.set("sha256", sha256_file(p, env_ref.hash_max));
            }
            let go = sink.offer(row);
            stop = !go;
            go
        });
        if stop || sink.stopped() {
            return;
        }
    }
}

/// History files under a home directory, with the shell they belong to.
const HISTORIES: &[(&str, &str)] = &[
    (".bash_history", "bash"),
    (".zsh_history", "zsh"),
    (".local/share/fish/fish_history", "fish"),
    (".sh_history", "sh"),
    (".history", "sh"),
];

/// The command of one history line: zsh's extended `: <time>:<secs>;cmd`
/// and fish's `- cmd: ...` are unwrapped; fish's other lines are not commands.
pub fn history_command(shell: &str, line: &str) -> Option<String> {
    match shell {
        "fish" => line.strip_prefix("- cmd: ").map(str::to_owned),
        "zsh" if line.starts_with(": ") => line.split_once(';').map(|(_, c)| c.to_owned()),
        _ => Some(line.to_owned()),
    }
}

pub fn shell_history(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let content = sink.wants("command") || sink.wants("line");
    for u in homes(env) {
        for (rel, shell) in HISTORIES {
            let shown = format!("{}/{rel}", u.home.trim_end_matches('/'));
            let p = env.path(&shown);
            let Ok(lmeta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            let link = lmeta
                .file_type()
                .is_symlink()
                .then(|| std::fs::read_link(&p).ok())
                .flatten()
                .map(|l| env.shown(&l));
            let meta = std::fs::metadata(&p).ok();
            if meta.as_ref().is_some_and(|m| !m.is_file()) && link.is_none() {
                continue;
            }
            // A link to /dev/null reads as empty; only regular files are read.
            let readable = meta.as_ref().is_some_and(std::fs::Metadata::is_file);
            let lines: Vec<String> = if readable {
                std::fs::File::open(&p)
                    .map(|f| {
                        BufReader::new(f.take(256 * 1024 * 1024))
                            .split(b'\n')
                            .map_while(Result::ok)
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .filter(|l| *shell != "fish" || l.starts_with("- cmd: "))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let base = Row::new()
                .with("user", u.name.clone())
                .with("uid", u.uid)
                .with("path", shown.clone())
                .with("shell", *shell)
                .with("size", meta.as_ref().map(|m| m.len()))
                .with("line_count", lines.len() as u64)
                .with("mtime", rfc3339(mtime(&lmeta)))
                .with("link_target", link);
            if !content {
                if !sink.offer(base) {
                    return;
                }
                continue;
            }
            for (i, l) in lines.iter().enumerate() {
                let row = base
                    .clone()
                    .with("line", (i + 1) as u64)
                    .with("command", history_command(shell, l));
                if !sink.offer(row) {
                    return;
                }
            }
        }
    }
}
