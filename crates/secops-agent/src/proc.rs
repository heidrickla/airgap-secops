//! Reading processes from /proc, rooted at any directory so tests can use a
//! fake tree. Nothing here needs root beyond what /proc itself allows.

use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// The parts of `/proc/<pid>/stat` the agent uses.
#[derive(Debug, Clone, PartialEq)]
pub struct Stat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    /// Start time in clock ticks since boot.
    pub start_ticks: u64,
    pub utime: u64,
    pub stime: u64,
}

/// Parses a stat line. The command name sits in parentheses and may itself
/// contain spaces and parentheses, so the fields are counted from the last `)`.
pub fn parse_stat(line: &str) -> Option<Stat> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    let pid = line[..open].trim().parse().ok()?;
    let comm = line.get(open + 1..close)?.to_owned();
    let rest: Vec<&str> = line.get(close + 1..)?.split_whitespace().collect();
    // rest[0] is field 3 (state); field n is rest[n - 3].
    Some(Stat {
        pid,
        comm,
        state: rest.first()?.chars().next()?,
        ppid: rest.get(1)?.parse().ok()?,
        utime: rest.get(11)?.parse().ok()?,
        stime: rest.get(12)?.parse().ok()?,
        start_ticks: rest.get(19)?.parse().ok()?,
    })
}

/// A /proc tree and the host files beside it (`/etc/passwd`).
#[derive(Debug, Clone)]
pub struct ProcFs {
    proc: PathBuf,
    host: PathBuf,
    hz: u64,
}

impl ProcFs {
    /// The live system.
    pub fn system() -> ProcFs {
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        ProcFs {
            proc: PathBuf::from("/proc"),
            host: PathBuf::from("/"),
            hz: u64::try_from(hz).ok().filter(|h| *h > 0).unwrap_or(100),
        }
    }

    /// A fake tree: `<root>/proc/...` and `<root>/etc/...`.
    pub fn rooted(root: &Path) -> ProcFs {
        ProcFs {
            proc: root.join("proc"),
            host: root.to_path_buf(),
            hz: 100,
        }
    }

    /// A host path under the root, for `/etc/passwd` and friends.
    pub fn host_path(&self, abs: &str) -> PathBuf {
        self.host.join(abs.trim_start_matches('/'))
    }

    pub fn pid_path(&self, pid: u32, name: &str) -> PathBuf {
        self.proc.join(pid.to_string()).join(name)
    }

    pub fn stat(&self, pid: u32) -> Option<Stat> {
        parse_stat(&std::fs::read_to_string(self.pid_path(pid, "stat")).ok()?)
    }

    /// The effective uid from `status`.
    pub fn uid(&self, pid: u32) -> Option<u32> {
        let s = std::fs::read_to_string(self.pid_path(pid, "status")).ok()?;
        s.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
    }

    /// The command line, arguments joined by spaces, at most 8 KiB.
    pub fn cmdline(&self, pid: u32) -> Option<String> {
        let mut raw = Vec::new();
        std::fs::File::open(self.pid_path(pid, "cmdline"))
            .ok()?
            .take(8192)
            .read_to_end(&mut raw)
            .ok()?;
        while raw.last() == Some(&0) {
            raw.pop();
        }
        if raw.is_empty() {
            return None;
        }
        let parts: Vec<String> = raw
            .split(|b| *b == 0)
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
        Some(parts.join(" "))
    }

    fn link(&self, pid: u32, name: &str) -> Option<String> {
        let target = std::fs::read_link(self.pid_path(pid, name)).ok()?;
        // A fake tree's links point into it; report them as the host would.
        let target = match target.strip_prefix(&self.host) {
            Ok(rel) if self.host != Path::new("/") => Path::new("/").join(rel),
            _ => target,
        };
        let s = target.to_string_lossy();
        Some(s.strip_suffix(" (deleted)").unwrap_or(&s).to_owned())
    }

    pub fn exe(&self, pid: u32) -> Option<String> {
        self.link(pid, "exe")
    }

    pub fn cwd(&self, pid: u32) -> Option<String> {
        self.link(pid, "cwd")
    }

    pub fn boot_id(&self) -> String {
        std::fs::read_to_string(self.proc.join("sys/kernel/random/boot_id"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    }

    /// Boot time, seconds since the epoch.
    pub fn boot_time(&self) -> i64 {
        std::fs::read_to_string(self.proc.join("stat"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("btime "))
                    .and_then(|v| v.trim().parse().ok())
            })
            .unwrap_or(0)
    }

    /// When a process started, from its start ticks.
    pub fn start_time(&self, start_ticks: u64, boot_time: i64) -> OffsetDateTime {
        let ns = i128::from(boot_time) * 1_000_000_000
            + i128::from(start_ticks) * 1_000_000_000 / i128::from(self.hz);
        OffsetDateTime::from_unix_timestamp_nanos(ns).unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }

    pub fn hz(&self) -> u64 {
        self.hz
    }

    pub fn pids(&self) -> Vec<u32> {
        let Ok(dir) = std::fs::read_dir(&self.proc) else {
            return Vec::new();
        };
        let mut pids: Vec<u32> = dir
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort_unstable();
        pids
    }

    /// Socket inodes a process holds open, from its fd links (`socket:[N]`).
    pub fn socket_inodes(&self, pid: u32) -> Vec<u64> {
        let Ok(dir) = std::fs::read_dir(self.pid_path(pid, "fd")) else {
            return Vec::new();
        };
        dir.filter_map(|e| {
            let target = std::fs::read_link(e.ok()?.path()).ok()?;
            let t = target.to_str()?;
            t.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
        })
        .collect()
    }

    /// Loaded kernel modules, name and size, from `/proc/modules`.
    pub fn modules(&self) -> Vec<(String, u64)> {
        std::fs::read_to_string(self.proc.join("modules"))
            .map(|s| parse_modules(&s))
            .unwrap_or_default()
    }

    /// This process's CPU ticks and resident bytes, for the heartbeat.
    pub fn own_usage(&self) -> (u64, u64) {
        let ticks = std::fs::read_to_string(self.proc.join("self/stat"))
            .ok()
            .and_then(|s| parse_stat(&s))
            .map(|s| s.utime + s.stime)
            .unwrap_or(0);
        // SAFETY: sysconf has no preconditions.
        let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
        let rss = std::fs::read_to_string(self.proc.join("self/statm"))
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0);
        (ticks, rss * page)
    }
}

pub fn parse_modules(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((f.next()?.to_owned(), f.next()?.parse().ok()?))
        })
        .collect()
}

/// User names by uid, from the host's `/etc/passwd`, reloaded when it changes.
#[derive(Debug, Default)]
pub struct Users {
    names: HashMap<u32, String>,
    mtime: Option<SystemTime>,
}

impl Users {
    pub fn name(&mut self, fs: &ProcFs, uid: u32) -> String {
        let path = fs.host_path("/etc/passwd");
        let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        if mtime != self.mtime {
            self.mtime = mtime;
            // The first entry for a uid names it, as getpwuid does: a second
            // uid 0 account must not rename root's processes.
            self.names = HashMap::new();
            for u in std::fs::read_to_string(&path)
                .map(|s| parse_passwd(&s))
                .unwrap_or_default()
            {
                self.names.entry(u.uid).or_insert(u.name);
            }
        }
        self.names
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(PasswdEntry {
                name: (*f.first()?).to_owned(),
                uid: f.get(2)?.parse().ok()?,
                gid: f.get(3)?.parse().ok()?,
                home: (*f.get(5)?).to_owned(),
                shell: (*f.get(6)?).to_owned(),
            })
        })
        .collect()
}

/// sha256 of files, cached by device, inode, size and mtime so a busy binary
/// is read once. Files above the size limit are not hashed.
#[derive(Debug)]
pub struct HashCache {
    map: HashMap<(u64, u64), (i64, u64, String)>,
    max_bytes: u64,
}

impl HashCache {
    pub fn new(max_bytes: u64) -> HashCache {
        HashCache {
            map: HashMap::new(),
            max_bytes,
        }
    }

    pub fn set_max_bytes(&mut self, max: u64) {
        self.max_bytes = max;
    }

    pub fn hash(&mut self, path: &Path) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > self.max_bytes {
            return None;
        }
        let key = (meta.dev(), meta.ino());
        if let Some((mtime, size, h)) = self.map.get(&key)
            && *mtime == meta.mtime()
            && *size == meta.len()
        {
            return Some(h.clone());
        }
        let h = sha256_file(path, self.max_bytes)?;
        if self.map.len() >= 20_000 {
            self.map.clear();
        }
        self.map.insert(key, (meta.mtime(), meta.len(), h.clone()));
        Some(h)
    }
}

/// sha256 of a file, read in blocks, refused past `max` bytes.
pub fn sha256_file(path: &Path, max: u64) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// What the agent knows about one running process.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcInfo {
    pub entity_id: String,
    pub pid: u32,
    pub ppid: u32,
    pub parent_entity_id: Option<String>,
    pub name: String,
    pub executable: Option<String>,
    pub command_line: Option<String>,
    pub cwd: Option<String>,
    pub uid: Option<u32>,
    pub user: Option<String>,
    pub sha256: Option<String>,
    pub start: OffsetDateTime,
    pub parent_name: Option<String>,
    pub parent_executable: Option<String>,
}

/// Running processes by pid, so children find their parents' entity ids and
/// sockets find their owners. Bounded; entries leave on exit.
pub struct ProcessTable {
    pub fs: ProcFs,
    agent_id: String,
    boot_id: String,
    boot_time: i64,
    users: Users,
    hashes: HashCache,
    procs: HashMap<u32, ProcInfo>,
}

const TABLE_CAP: usize = 65_536;

impl ProcessTable {
    pub fn new(fs: ProcFs, agent_id: &str, hash_max: u64) -> ProcessTable {
        ProcessTable {
            boot_id: fs.boot_id(),
            boot_time: fs.boot_time(),
            fs,
            agent_id: agent_id.to_owned(),
            users: Users::default(),
            hashes: HashCache::new(hash_max),
            procs: HashMap::new(),
        }
    }

    pub fn entity_id(&self, pid: u32, start_ticks: u64) -> String {
        secops_core::agent::entity_id(&self.agent_id, &self.boot_id, pid, start_ticks)
    }

    /// The entity id `pid` has right now, read fresh from /proc.
    pub fn current_entity_id(&self, pid: u32) -> Option<String> {
        self.fs
            .stat(pid)
            .map(|s| self.entity_id(pid, s.start_ticks))
    }

    pub fn get(&self, pid: u32) -> Option<&ProcInfo> {
        self.procs.get(&pid)
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    pub fn set_hash_max(&mut self, max: u64) {
        self.hashes.set_max_bytes(max);
    }

    /// Reads `pid` from /proc and records it. `None` when it already exited,
    /// which short-lived processes often have by the time the event is read.
    pub fn observe(&mut self, pid: u32) -> Option<ProcInfo> {
        let stat = self.fs.stat(pid)?;
        let entity_id = self.entity_id(pid, stat.start_ticks);
        let parent = self.parent_of(&stat);
        let executable = self.fs.exe(pid);
        let sha256 = executable
            .as_ref()
            .and_then(|_| self.hashes.hash(&self.fs.pid_path(pid, "exe")));
        let uid = self.fs.uid(pid);
        let user = uid.map(|u| self.users.name(&self.fs, u));
        let name = executable
            .as_deref()
            .and_then(|e| e.rsplit('/').next())
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| stat.comm.clone());
        let info = ProcInfo {
            entity_id,
            pid,
            ppid: stat.ppid,
            parent_entity_id: parent.as_ref().map(|p| p.0.clone()),
            parent_name: parent.as_ref().map(|p| p.1.clone()),
            parent_executable: parent.and_then(|p| p.2),
            name,
            executable,
            command_line: self.fs.cmdline(pid),
            cwd: self.fs.cwd(pid),
            uid,
            user,
            sha256,
            start: self.fs.start_time(stat.start_ticks, self.boot_time),
        };
        if self.procs.len() >= TABLE_CAP {
            self.prune_dead();
        }
        self.procs.insert(pid, info.clone());
        Some(info)
    }

    /// The parent's entity id, name and executable, from the table when it
    /// is known, else from /proc.
    fn parent_of(&self, stat: &Stat) -> Option<(String, String, Option<String>)> {
        if stat.ppid == 0 {
            return None;
        }
        if let Some(p) = self.procs.get(&stat.ppid) {
            return Some((p.entity_id.clone(), p.name.clone(), p.executable.clone()));
        }
        let ps = self.fs.stat(stat.ppid)?;
        let exe = self.fs.exe(stat.ppid);
        let name = exe
            .as_deref()
            .and_then(|e| e.rsplit('/').next())
            .map(str::to_owned)
            .unwrap_or(ps.comm);
        Some((self.entity_id(stat.ppid, ps.start_ticks), name, exe))
    }

    /// Removes and returns an exited process.
    pub fn exit(&mut self, pid: u32) -> Option<ProcInfo> {
        self.procs.remove(&pid)
    }

    /// Reads every process once, parents first so children link to them.
    pub fn snapshot(&mut self) -> Vec<ProcInfo> {
        let mut out = Vec::new();
        for pid in self.fs.pids() {
            if let Some(p) = self.observe(pid) {
                out.push(p);
            }
        }
        out
    }

    fn prune_dead(&mut self) {
        let fs = self.fs.clone();
        self.procs
            .retain(|pid, _| fs.pid_path(*pid, "stat").exists());
        if self.procs.len() >= TABLE_CAP {
            self.procs.clear();
        }
    }
}

/// Host facts for enrollment.
pub fn host_facts(fs: &ProcFs) -> (String, String, String, String) {
    let read = |p: &str| {
        std::fs::read_to_string(fs.host_path(p))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };
    let hostname = read("/proc/sys/kernel/hostname");
    let machine_id = read("/etc/machine-id");
    let kernel = read("/proc/sys/kernel/osrelease");
    let os = os_release(&read("/etc/os-release"))
        .get("PRETTY_NAME")
        .cloned()
        .unwrap_or_else(|| "Linux".into());
    (hostname, machine_id, os, kernel)
}

/// `/etc/os-release` as key and unquoted value.
pub fn os_release(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            Some((k.trim().to_owned(), v.trim().trim_matches('"').to_owned()))
        })
        .collect()
}

#[cfg(test)]
pub mod fake {
    //! Builds fake /proc trees in a temporary directory.
    use super::*;

    pub struct FakeProc {
        pub dir: tempfile::TempDir,
    }

    impl Default for FakeProc {
        fn default() -> Self {
            Self::new()
        }
    }

    impl FakeProc {
        pub fn new() -> FakeProc {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path();
            std::fs::create_dir_all(p.join("proc/sys/kernel/random")).unwrap();
            std::fs::create_dir_all(p.join("etc")).unwrap();
            std::fs::write(
                p.join("proc/sys/kernel/random/boot_id"),
                "1f2e3d4c-0000-4000-8000-000000000001\n",
            )
            .unwrap();
            std::fs::write(p.join("proc/stat"), "cpu  1 2 3\nbtime 1765800000\n").unwrap();
            std::fs::write(
                p.join("etc/passwd"),
                "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www:/var/www:/usr/sbin/nologin\n",
            )
            .unwrap();
            FakeProc { dir }
        }

        pub fn fs(&self) -> ProcFs {
            ProcFs::rooted(self.dir.path())
        }

        pub fn root(&self) -> &Path {
            self.dir.path()
        }

        /// Adds a process with an executable file the exe link points to.
        pub fn add(&self, pid: u32, ppid: u32, exe: &str, cmd: &[&str], uid: u32, start: u64) {
            let d = self.dir.path().join("proc").join(pid.to_string());
            std::fs::create_dir_all(d.join("fd")).unwrap();
            let name = exe.rsplit('/').next().unwrap();
            std::fs::write(
                d.join("stat"),
                format!(
                    "{pid} ({name}) S {ppid} {pid} {pid} 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 1 0 {start} 1000 100 18446744073709551615\n"
                ),
            )
            .unwrap();
            std::fs::write(
                d.join("status"),
                format!("Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
            let mut c = cmd.join("\0");
            c.push('\0');
            std::fs::write(d.join("cmdline"), c).unwrap();
            let bin = self.host_file(exe);
            if !bin.exists() {
                std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
                std::fs::write(&bin, format!("binary of {exe}")).unwrap();
            }
            std::os::unix::fs::symlink(&bin, d.join("exe")).unwrap();
            std::os::unix::fs::symlink(self.dir.path(), d.join("cwd")).unwrap();
        }

        /// A host path inside the fake root.
        pub fn host_file(&self, abs: &str) -> PathBuf {
            self.dir.path().join(abs.trim_start_matches('/'))
        }

        pub fn add_socket(&self, pid: u32, fd: u32, inode: u64) {
            let d = self
                .dir
                .path()
                .join("proc")
                .join(pid.to_string())
                .join("fd");
            std::os::unix::fs::symlink(format!("socket:[{inode}]"), d.join(fd.to_string()))
                .unwrap();
        }

        pub fn remove(&self, pid: u32) {
            std::fs::remove_dir_all(self.dir.path().join("proc").join(pid.to_string())).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeProc;
    use super::*;

    #[test]
    fn stat_lines_with_odd_command_names_parse() {
        let s = parse_stat(
            "4242 (my (weird) prog) R 1 4242 4242 0 -1 0 0 0 0 0 15 6 0 0 20 0 1 0 987654 0 0",
        )
        .unwrap();
        assert_eq!(s.comm, "my (weird) prog");
        assert_eq!(
            (s.ppid, s.start_ticks, s.utime, s.stime),
            (1, 987654, 15, 6)
        );
        assert_eq!(s.state, 'R');
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn processes_link_to_their_parents_and_carry_user_and_hash() {
        let f = FakeProc::new();
        f.add(1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], 0, 1);
        f.add(300, 1, "/usr/sbin/nginx", &["nginx: worker"], 33, 5000);
        f.add(
            301,
            300,
            "/usr/bin/bash",
            &["bash", "-c", "id; uname -a"],
            33,
            6000,
        );
        let mut t = ProcessTable::new(f.fs(), "agent-1", 1 << 20);
        let all = t.snapshot();
        assert_eq!(all.len(), 3);
        let bash = t.get(301).unwrap().clone();
        let nginx = t.get(300).unwrap().clone();
        assert_eq!(
            bash.parent_entity_id.as_deref(),
            Some(nginx.entity_id.as_str())
        );
        assert_eq!(bash.command_line.as_deref(), Some("bash -c id; uname -a"));
        assert_eq!(bash.user.as_deref(), Some("www-data"));
        assert_eq!(bash.sha256.as_ref().map(String::len), Some(64));
        assert_eq!(
            bash.entity_id,
            secops_core::agent::entity_id(
                "agent-1",
                "1f2e3d4c-0000-4000-8000-000000000001",
                301,
                6000
            )
        );
        assert_eq!(bash.start.unix_timestamp(), 1_765_800_000 + 60);
        assert_eq!(t.current_entity_id(301), Some(bash.entity_id.clone()));
        f.remove(301);
        assert!(t.current_entity_id(301).is_none());
        assert!(t.exit(301).is_some() && t.get(301).is_none());
    }

    #[test]
    fn sockets_users_modules_and_os_release_read_from_the_tree() {
        let f = FakeProc::new();
        f.add(10, 1, "/usr/sbin/sshd", &["sshd"], 0, 10);
        f.add_socket(10, 3, 777);
        f.add_socket(10, 4, 778);
        let mut inodes = f.fs().socket_inodes(10);
        inodes.sort();
        assert_eq!(inodes, vec![777, 778]);
        let mut u = Users::default();
        assert_eq!(u.name(&f.fs(), 33), "www-data");
        assert_eq!(u.name(&f.fs(), 4242), "4242");
        assert_eq!(
            parse_modules("nf_tables 360448 5 nft_ct, Live 0x0\nwireguard 118784 0 - Live 0x0\n"),
            vec![("nf_tables".into(), 360_448), ("wireguard".into(), 118_784)]
        );
        let os = os_release("NAME=\"Arch Linux\"\nID=arch\nPRETTY_NAME=\"Arch Linux\"\n");
        assert_eq!(os["ID"], "arch");
        assert_eq!(os["PRETTY_NAME"], "Arch Linux");
    }

    #[test]
    fn the_hash_cache_rereads_only_changed_files_and_skips_large_ones() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"hello").unwrap();
        let mut c = HashCache::new(10);
        let h = c.hash(&p).unwrap();
        assert_eq!(
            h,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        std::fs::write(&p, b"hello, world").unwrap();
        assert!(c.hash(&p).is_none(), "over the size limit");
        c.set_max_bytes(100);
        assert_ne!(c.hash(&p).unwrap(), h);
    }
}
