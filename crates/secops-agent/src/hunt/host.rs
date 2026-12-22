//! Accounts, persistence, kernel and system tables, all read from files.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use secops_hunt::Row;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::{Env, Sink};
use crate::events::rfc3339;
use crate::proc::{PasswdEntry, parse_passwd};
use secops_enroll::linux::os_release;

/// Text files the tables read are capped; a hunt must not swallow a huge file.
const TEXT_CAP: u64 = 4 * 1024 * 1024;

pub(super) fn read_text(p: &Path) -> Option<String> {
    let mut buf = Vec::new();
    std::fs::File::open(p)
        .ok()?
        .take(TEXT_CAP)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub(super) fn sorted_dir(p: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(p) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    v.sort();
    v
}

pub(super) fn mtime(meta: &std::fs::Metadata) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(meta.mtime()).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub(super) fn accounts(env: &Env<'_>) -> Vec<PasswdEntry> {
    read_text(&env.path("/etc/passwd"))
        .map(|s| parse_passwd(&s))
        .unwrap_or_default()
}

/// Accounts with distinct home directories, for per-home files.
pub(super) fn homes(env: &Env<'_>) -> Vec<PasswdEntry> {
    let mut seen = BTreeSet::new();
    accounts(env)
        .into_iter()
        .filter(|u| u.home.starts_with('/') && u.home != "/" && seen.insert(u.home.clone()))
        .collect()
}

struct Group {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn groups_of(env: &Env<'_>) -> Vec<Group> {
    read_text(&env.path("/etc/group"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(Group {
                name: (*f.first()?).to_owned(),
                gid: f.get(2)?.parse().ok()?,
                members: f
                    .get(3)
                    .map(|m| {
                        m.split(',')
                            .map(str::trim)
                            .filter(|x| !x.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .collect()
}

pub fn users(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    // Only whether a password is set and whether it is locked; the hash
    // itself never leaves this function.
    let shadow: HashMap<String, (bool, bool)> = read_text(&env.path("/etc/shadow"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?.to_owned();
            let hash = f.next().unwrap_or("");
            let locked = hash.starts_with('!');
            let core = hash.trim_start_matches('!');
            let set = !core.is_empty() && core != "*" && core != "x";
            Some((name, (set, locked)))
        })
        .collect();
    for u in accounts(env) {
        let sh = shadow.get(&u.name);
        let login =
            !u.shell.is_empty() && !u.shell.ends_with("nologin") && !u.shell.ends_with("/false");
        let mut row = Row::new();
        row.set("name", u.name.clone())
            .set("uid", u.uid)
            .set("gid", u.gid)
            .set("home", u.home)
            .set("shell", u.shell)
            .set("login_shell", login)
            .set("password_set", sh.map(|s| s.0))
            .set("locked", sh.map(|s| s.1));
        if !sink.offer(row) {
            return;
        }
    }
}

pub fn groups(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    for g in groups_of(env) {
        let row = Row::new()
            .with("name", g.name)
            .with("gid", g.gid)
            .with("members", g.members.join(","));
        if !sink.offer(row) {
            return;
        }
    }
}

/// glibc's `struct utmp` on 64-bit Linux.
const UTMP_SIZE: usize = 384;
const USER_PROCESS: i16 = 7;

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|x| *x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Sessions from utmp bytes: user, tty, host, pid, start (seconds).
pub fn parse_utmp(data: &[u8]) -> Vec<(String, String, String, i32, i64)> {
    data.as_chunks::<UTMP_SIZE>()
        .0
        .iter()
        .filter_map(|r| {
            let kind = i16::from_ne_bytes([r[0], r[1]]);
            if kind != USER_PROCESS {
                return None;
            }
            let pid = i32::from_ne_bytes(r[4..8].try_into().ok()?);
            let secs = i32::from_ne_bytes(r[340..344].try_into().ok()?);
            Some((
                cstr(&r[44..76]),
                cstr(&r[8..40]),
                cstr(&r[76..332]),
                pid,
                i64::from(secs),
            ))
        })
        .collect()
}

pub fn logged_in(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let data = ["/run/utmp", "/var/run/utmp"]
        .iter()
        .find_map(|p| std::fs::read(env.path(p)).ok())
        .unwrap_or_default();
    for (user, tty, host, pid, secs) in parse_utmp(&data) {
        let t = OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let row = Row::new()
            .with("user", user)
            .with("tty", tty)
            .with("host", Some(host).filter(|h| !h.is_empty()))
            .with("pid", i64::from(pid))
            .with("time", rfc3339(t));
        if !sink.offer(row) {
            return;
        }
    }
}

/// One authorized_keys line: options, key type, key blob, comment.
pub fn parse_key_line(line: &str) -> Option<(String, String, String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Split on spaces outside double quotes (options may quote spaces).
    let mut parts: Vec<(usize, usize)> = Vec::new();
    let (mut start, mut quoted) = (None, false);
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => {
                quoted = !quoted;
                start.get_or_insert(i);
            }
            c if c.is_whitespace() && !quoted => {
                if let Some(s) = start.take() {
                    parts.push((s, i));
                }
            }
            _ => {
                start.get_or_insert(i);
            }
        }
    }
    if let Some(s) = start {
        parts.push((s, line.len()));
    }
    let is_type =
        |t: &str| t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-");
    let k = parts.iter().position(|(s, e)| is_type(&line[*s..*e]))?;
    let options = if k == 0 {
        String::new()
    } else {
        line[parts[0].0..parts[k - 1].1].to_owned()
    };
    let (ts, te) = parts[k];
    let (bs, be) = *parts.get(k + 1)?;
    let comment = parts
        .get(k + 2)
        .map(|(s, _)| line[*s..].trim().to_owned())
        .unwrap_or_default();
    Some((
        options,
        line[ts..te].to_owned(),
        line[bs..be].to_owned(),
        comment,
    ))
}

/// `SHA256:<base64>` as `ssh-keygen -l` prints it.
pub fn fingerprint(blob_b64: &str) -> Option<String> {
    let blob = base64::engine::general_purpose::STANDARD
        .decode(blob_b64)
        .ok()?;
    let d = Sha256::digest(&blob);
    Some(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(d)
    ))
}

pub fn authorized_keys(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let groups = groups_of(env);
    let admin_groups: Vec<&Group> = groups
        .iter()
        .filter(|g| matches!(g.name.as_str(), "wheel" | "sudo" | "admin"))
        .collect();
    for u in homes(env) {
        let admin = u.uid == 0
            || admin_groups
                .iter()
                .any(|g| g.gid == u.gid || g.members.contains(&u.name));
        for file in ["authorized_keys", "authorized_keys2"] {
            let shown = format!("{}/.ssh/{file}", u.home.trim_end_matches('/'));
            let Some(text) = read_text(&env.path(&shown)) else {
                continue;
            };
            for (i, line) in text.lines().enumerate() {
                let Some((options, kind, blob, comment)) = parse_key_line(line) else {
                    continue;
                };
                let row = Row::new()
                    .with("user", u.name.clone())
                    .with("uid", u.uid)
                    .with("admin", admin)
                    .with("path", shown.clone())
                    .with("line", (i + 1) as u64)
                    .with("key_type", kind)
                    .with("fingerprint", fingerprint(&blob))
                    .with("comment", comment)
                    .with("options", options);
                if !sink.offer(row) {
                    return;
                }
            }
        }
    }
}

/// Cron lines: (schedule, user, command) per entry; `with_user` for the
/// system files whose sixth field names the user.
pub fn parse_cron(text: &str, with_user: bool) -> Vec<(usize, String, Option<String>, String)> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Environment settings (`SHELL=/bin/sh`, `MAILTO=""`).
        let first = line.split_whitespace().next().unwrap_or("");
        if first.contains('=') && !first.starts_with('@') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let n_time = if first.starts_with('@') { 1 } else { 5 };
        let need = n_time + usize::from(with_user) + 1;
        if fields.len() < need {
            continue;
        }
        let schedule = fields[..n_time].join(" ");
        let user = with_user.then(|| fields[n_time].to_owned());
        // The command keeps its own spacing: cut the line after the fields.
        let mut rest = line;
        for f in &fields[..need - 1] {
            rest = rest.trim_start();
            rest = &rest[f.len()..];
        }
        out.push((i + 1, schedule, user, rest.trim().to_owned()));
    }
    out
}

pub fn crontab(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let mut files: Vec<(PathBuf, Option<String>)> = vec![(env.path("/etc/crontab"), None)];
    files.extend(
        sorted_dir(&env.path("/etc/cron.d"))
            .into_iter()
            .filter(|p| p.is_file())
            .map(|p| (p, None)),
    );
    for spool in ["/var/spool/cron", "/var/spool/cron/crontabs"] {
        for p in sorted_dir(&env.path(spool)) {
            if p.is_file() {
                let user = p.file_name().map(|n| n.to_string_lossy().into_owned());
                files.push((p, user));
            }
        }
    }
    for (path, spool_user) in files {
        let Some(text) = read_text(&path) else {
            continue;
        };
        let shown = env.shown(&path);
        for (line, schedule, user, command) in parse_cron(&text, spool_user.is_none()) {
            let row = Row::new()
                .with("path", shown.clone())
                .with("user", user.or_else(|| spool_user.clone()))
                .with("schedule", schedule)
                .with("command", command)
                .with("line", line as u64);
            if !sink.offer(row) {
                return;
            }
        }
    }
}

const UNIT_KINDS: &[&str] = &[
    "service",
    "timer",
    "socket",
    "path",
    "mount",
    "automount",
    "target",
    "slice",
    "swap",
];

/// Description= and the first ExecStart= of a unit file.
pub fn unit_fields(text: &str) -> (Option<String>, Option<String>) {
    let mut desc = None;
    let mut exec = None;
    for l in text.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("Description=") {
            desc.get_or_insert_with(|| v.trim().to_owned());
        } else if let Some(v) = l.strip_prefix("ExecStart=") {
            exec.get_or_insert_with(|| v.trim().to_owned());
        }
    }
    (desc, exec)
}

/// Unit names linked from the `*.wants` and `*.requires` directories under `dir`.
fn wanted(dir: &Path) -> BTreeSet<String> {
    sorted_dir(dir)
        .into_iter()
        .filter(|d| {
            d.extension()
                .is_some_and(|e| e == "wants" || e == "requires")
        })
        .flat_map(|d| sorted_dir(&d))
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect()
}

pub fn systemd_units(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    // (directory, scope, user, enabled set)
    let system_wanted = wanted(&env.path("/etc/systemd/system"));
    let mut dirs: Vec<(String, &'static str, Option<String>, BTreeSet<String>)> = Vec::new();
    let mut seen_real = BTreeSet::new();
    for d in [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ] {
        // /lib is a link to /usr/lib on merged-usr systems; read each directory once.
        let real = std::fs::canonicalize(env.path(d)).ok();
        if real.as_ref().is_some_and(|r| !seen_real.insert(r.clone())) {
            continue;
        }
        dirs.push((d.to_owned(), "system", None, system_wanted.clone()));
    }
    let user_wanted = wanted(&env.path("/etc/systemd/user"));
    for d in ["/etc/systemd/user", "/usr/lib/systemd/user"] {
        dirs.push((d.to_owned(), "user", None, user_wanted.clone()));
    }
    for u in homes(env) {
        let d = format!("{}/.config/systemd/user", u.home.trim_end_matches('/'));
        let mut w = wanted(&env.path(&d));
        w.extend(user_wanted.iter().cloned());
        dirs.push((d, "user", Some(u.name.clone()), w));
    }
    for (dir, scope, user, enabled) in dirs {
        for p in sorted_dir(&env.path(&dir)) {
            if !sink.alive() {
                return;
            }
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let Some(kind) = name
                .rsplit_once('.')
                .map(|(_, k)| k)
                .filter(|k| UNIT_KINDS.contains(k))
            else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                continue;
            }
            let (desc, exec) = read_text(&p).map(|t| unit_fields(&t)).unwrap_or_default();
            let t = mtime(&meta);
            let row = Row::new()
                .with("name", name.clone())
                .with("path", env.shown(&p))
                .with("type", kind)
                .with("scope", scope)
                .with("user", user.clone())
                .with("description", desc)
                .with("exec_start", exec)
                .with("enabled", enabled.contains(&name))
                .with("mtime", rfc3339(t))
                .with("age_seconds", env.age(t));
            if !sink.offer(row) {
                return;
            }
        }
    }
}

/// One `/proc/modules` line: name, size, refcount, used by, state, taint.
pub fn parse_module_line(l: &str) -> Option<(String, u64, i64, String, String, String)> {
    let f: Vec<&str> = l.split_whitespace().collect();
    let used = f.get(3).copied().unwrap_or("-");
    let taint = f
        .get(6)
        .map(|t| t.trim_matches(|c| c == '(' || c == ')').to_owned())
        .unwrap_or_default();
    Some((
        (*f.first()?).to_owned(),
        f.get(1)?.parse().ok()?,
        f.get(2).and_then(|r| r.parse().ok()).unwrap_or(0),
        if used == "-" {
            String::new()
        } else {
            used.trim_end_matches(',').to_owned()
        },
        f.get(4).copied().unwrap_or("").to_owned(),
        taint,
    ))
}

pub fn kernel_modules(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let text = read_text(&env.path("/proc/modules")).unwrap_or_default();
    for (name, size, refs, used, state, taint) in text.lines().filter_map(parse_module_line) {
        let row = Row::new()
            .with("name", name)
            .with("size", size)
            .with("refcount", refs)
            .with("used_by", used)
            .with("state", state)
            .with("out_of_tree", taint.contains('O'))
            .with("unsigned", taint.contains('E'))
            .with("taint", taint);
        if !sink.offer(row) {
            return;
        }
    }
}

/// A pacman `desc` file: name, version, install time.
pub fn parse_pacman_desc(text: &str) -> Option<(String, String, Option<i64>)> {
    let mut sections: HashMap<&str, &str> = HashMap::new();
    let mut lines = text.lines().peekable();
    while let Some(l) = lines.next() {
        if l.starts_with('%')
            && l.ends_with('%')
            && let Some(v) = lines.peek()
        {
            sections.insert(l, v);
        }
    }
    Some((
        sections.get("%NAME%")?.trim().to_owned(),
        sections.get("%VERSION%")?.trim().to_owned(),
        sections
            .get("%INSTALLDATE%")
            .and_then(|v| v.trim().parse().ok()),
    ))
}

/// Installed packages from dpkg's status file: name, version, architecture.
pub fn parse_dpkg_status(text: &str) -> Vec<(String, String, String)> {
    text.split("\n\n")
        .filter_map(|stanza| {
            let mut f: BTreeMap<&str, &str> = BTreeMap::new();
            for l in stanza.lines() {
                if let Some((k, v)) = l.split_once(':')
                    && !l.starts_with(' ')
                {
                    f.insert(k, v.trim());
                }
            }
            if !f.get("Status")?.ends_with(" installed") {
                return None;
            }
            Some((
                (*f.get("Package")?).to_owned(),
                (*f.get("Version")?).to_owned(),
                f.get("Architecture").copied().unwrap_or("").to_owned(),
            ))
        })
        .collect()
}

pub fn packages(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let mut found: Vec<(String, String, &'static str, Option<OffsetDateTime>)> = Vec::new();
    for dir in sorted_dir(&env.path("/var/lib/pacman/local")) {
        if let Some((n, v, t)) = read_text(&dir.join("desc")).and_then(|d| parse_pacman_desc(&d)) {
            let t = t.and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok());
            found.push((n, v, "pacman", t));
        }
    }
    if let Some(status) = read_text(&env.path("/var/lib/dpkg/status")) {
        let info = env.path("/var/lib/dpkg/info");
        for (n, v, arch) in parse_dpkg_status(&status) {
            // dpkg keeps no install date; the file list is written when the
            // package is unpacked.
            let t = [format!("{n}.list"), format!("{n}:{arch}.list")]
                .iter()
                .find_map(|f| std::fs::metadata(info.join(f)).ok())
                .map(|m| mtime(&m));
            found.push((n, v, "dpkg", t));
        }
    }
    for (name, version, manager, t) in found {
        let row = Row::new()
            .with("name", name)
            .with("version", version)
            .with("manager", manager)
            .with("installed", t.map(rfc3339))
            .with("age_seconds", t.map(|t| env.age(t)));
        if !sink.offer(row) {
            return;
        }
    }
}

/// Undoes the octal escapes (`\040`) /proc/mounts uses for spaces and tabs.
pub fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let d = |c: u8| u32::from(c - b'0');
            let v = d(b[i + 1]) * 64 + d(b[i + 2]) * 8 + d(b[i + 3]);
            out.push(u8::try_from(v).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn mounts(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let text = read_text(&env.path("/proc/mounts")).unwrap_or_default();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let row = Row::new()
            .with("device", unescape_mount(f[0]))
            .with("path", unescape_mount(f[1]))
            .with("type", f[2])
            .with("options", f[3]);
        if !sink.offer(row) {
            return;
        }
    }
}

pub fn os_info(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    let rel = os_release(&read_text(&env.path("/etc/os-release")).unwrap_or_default());
    let read = |p: &str| read_text(&env.path(p)).map(|s| s.trim().to_owned());
    let boot = env.fs.boot_time();
    let boot_t = (boot > 0)
        .then(|| OffsetDateTime::from_unix_timestamp(boot).ok())
        .flatten();
    let row = Row::new()
        .with("name", rel.get("NAME").cloned())
        .with("id", rel.get("ID").cloned())
        .with("id_like", rel.get("ID_LIKE").cloned())
        .with("version", rel.get("VERSION_ID").cloned())
        .with("pretty_name", rel.get("PRETTY_NAME").cloned())
        .with("kernel", read("/proc/sys/kernel/osrelease"))
        .with("hostname", read("/proc/sys/kernel/hostname"))
        .with("boot_time", boot_t.map(rfc3339))
        .with("uptime_seconds", boot_t.map(|t| env.age(t)));
    sink.offer(row);
}

pub fn docker(env: &mut Env<'_>, sink: &mut Sink<'_>) {
    for dir in sorted_dir(&env.path("/var/lib/docker/containers")) {
        let Some(cfg) = read_text(&dir.join("config.v2.json"))
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        else {
            continue;
        };
        let host: serde_json::Value = read_text(&dir.join("hostconfig.json"))
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let s = |v: &serde_json::Value| v.as_str().map(str::to_owned);
        let mut command: Vec<String> = cfg["Path"]
            .as_str()
            .map(str::to_owned)
            .into_iter()
            .collect();
        if let Some(args) = cfg["Args"].as_array() {
            command.extend(args.iter().filter_map(|a| a.as_str().map(str::to_owned)));
        }
        let row = Row::new()
            .with("id", s(&cfg["ID"]))
            .with(
                "name",
                s(&cfg["Name"]).map(|n| n.trim_start_matches('/').to_owned()),
            )
            .with("image", s(&cfg["Config"]["Image"]))
            .with("command", Some(command.join(" ")).filter(|c| !c.is_empty()))
            .with("running", cfg["State"]["Running"].as_bool())
            .with("pid", cfg["State"]["Pid"].as_i64())
            .with("privileged", host["Privileged"].as_bool().unwrap_or(false))
            .with("created", s(&cfg["Created"]))
            .with("started", s(&cfg["State"]["StartedAt"]));
        if !sink.offer(row) {
            return;
        }
    }
}
