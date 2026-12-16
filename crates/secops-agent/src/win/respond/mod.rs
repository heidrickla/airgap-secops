//! Response actions on Windows, onto the same `secops_core::agent::Action`
//! set as the Linux agent. Each decision is made here over small traits
//! ([`Processes`], [`super::inventory::Registry`], [`super::runner::Runner`])
//! that `win::sys` implements with Win32 calls, so the logic is tested on
//! any platform.

pub mod files;
pub mod isolate;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use secops_core::Event;
use secops_core::agent::{Action, Policy};
use secops_winlog::{WinEvent, audit_entity_id, guid_entity_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::inventory::Registry;
use super::runner::Runner;

/// What one command produced.
#[derive(Debug)]
pub struct Outcome {
    pub ok: bool,
    pub output: Value,
    pub file: Option<Vec<u8>>,
    /// Detections the command found (YARA hits), sent as telemetry.
    pub events: Vec<Event>,
}

impl Outcome {
    pub fn done(output: Value) -> Outcome {
        Outcome {
            ok: true,
            output,
            file: None,
            events: Vec::new(),
        }
    }

    pub fn failed(msg: impl Into<String>) -> Outcome {
        Outcome {
            ok: false,
            output: json!({"error": msg.into()}),
            file: None,
            events: Vec::new(),
        }
    }

    pub fn status(&self) -> &'static str {
        if self.ok { "done" } else { "failed" }
    }
}

/// A running process as the host reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub executable: Option<String>,
    pub created: OffsetDateTime,
}

/// The host's processes: `OpenProcess`, `GetProcessTimes`,
/// `TerminateProcess` and a Toolhelp snapshot on Windows.
pub trait Processes: Send + Sync {
    fn get(&self, pid: u32) -> Option<LiveProcess>;
    fn list(&self) -> Vec<LiveProcess>;
    fn terminate(&self, pid: u32) -> io::Result<()>;
}

/// Processes `kill` never touches: the session and security processes
/// whose end takes Windows down or makes it unusable, and the agent.
pub const PROTECTED: &[&str] = &[
    "system",
    "registry",
    "secure system",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "airgap-agent.exe",
];

/// Why a process may not be killed, if it may not.
pub fn protected(p: &LiveProcess, own_pid: u32) -> Option<String> {
    if p.pid <= 4 || p.pid == own_pid {
        return Some(format!(
            "refusing to kill pid {}: the system or the agent",
            p.pid
        ));
    }
    let name = p.name.to_ascii_lowercase();
    PROTECTED.contains(&name.as_str()).then(|| {
        format!(
            "refusing to kill {}: Windows needs it to keep running",
            p.name
        )
    })
}

/// The processes the agent saw start, by entity id, so `kill` can tell
/// that a pid still is the process an analyst picked. Bounded; the oldest
/// entries go first.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Ledger {
    map: HashMap<String, (u32, i128)>,
    order: VecDeque<String>,
}

/// Entries kept.
pub const LEDGER_CAP: usize = 100_000;

/// How far a process's creation time may be from the start event's time.
const START_SLACK: Duration = Duration::from_secs(2);

impl Ledger {
    pub fn insert(&mut self, entity_id: String, pid: u32, created: OffsetDateTime) {
        if self
            .map
            .insert(entity_id.clone(), (pid, created.unix_timestamp_nanos()))
            .is_none()
        {
            self.order.push_back(entity_id);
        }
        while self.order.len() > LEDGER_CAP {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }

    pub fn get(&self, entity_id: &str) -> Option<(u32, OffsetDateTime)> {
        let (pid, nanos) = *self.map.get(entity_id)?;
        Some((pid, OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Records a process start: Sysmon 1 by its GUID, Security 4688 by the
    /// same id the server computes (`secops_winlog::audit_entity_id`).
    pub fn observe(&mut self, we: &WinEvent) {
        let pid = |s: Option<&str>| -> Option<u32> {
            let s = s?.trim();
            match s.strip_prefix("0x") {
                Some(h) => u32::from_str_radix(h, 16).ok(),
                None => s.parse().ok(),
            }
        };
        if we.is(secops_winlog::channel::SYSMON) && we.event_id == 1 {
            let (Some(id), Some(p)) = (
                we.data("ProcessGuid").and_then(guid_entity_id),
                pid(we.data("ProcessId")),
            ) else {
                return;
            };
            let created = we
                .data("UtcTime")
                .and_then(secops_winlog::parse_time)
                .or(we.time);
            if let Some(t) = created {
                self.insert(id, p, t);
            }
        } else if we.is(secops_winlog::channel::SECURITY)
            && we.event_id == 4688
            && let (Some(p), Some(t)) = (pid(we.data("NewProcessId")), we.time)
        {
            self.insert(audit_entity_id(&we.computer, p, t), p, t);
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(tmp, path)
    }

    pub fn load(path: &Path) -> Ledger {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
}

/// Whether `pid` may be killed as `entity_id`: it must be a process the
/// agent saw start under that id, still running with the same creation
/// time (pids are reused), and not protected.
pub fn kill_decision(
    ledger: &Ledger,
    procs: &dyn Processes,
    pid: u32,
    entity_id: &str,
    own_pid: u32,
) -> Result<LiveProcess, String> {
    if pid <= 4 || pid == own_pid {
        return Err("refusing to kill the system or the agent".into());
    }
    let Some((seen_pid, started)) = ledger.get(entity_id) else {
        return Err(format!(
            "the agent has no record of process {entity_id} starting, so it cannot confirm pid {pid} is that process; nothing was killed"
        ));
    };
    if seen_pid != pid {
        return Err(format!(
            "process {entity_id} had pid {seen_pid}, not {pid}; nothing was killed"
        ));
    }
    let Some(live) = procs.get(pid) else {
        return Err(format!("process {pid} is no longer running"));
    };
    let gap = (live.created - started).unsigned_abs();
    if gap > START_SLACK {
        return Err(format!(
            "pid {pid} now belongs to another process; nothing was killed"
        ));
    }
    if let Some(why) = protected(&live, own_pid) {
        return Err(why);
    }
    Ok(live)
}

/// Everything a command may use.
pub struct Ctx<'a> {
    pub policy: &'a Policy,
    pub state_dir: PathBuf,
    pub runner: &'a dyn Runner,
    pub processes: &'a dyn Processes,
    pub registry: &'a dyn Registry,
    pub ledger: &'a std::sync::Mutex<Ledger>,
    /// The SOC server's addresses and port, kept reachable by isolation.
    pub server: (Vec<IpAddr>, u16),
    pub own_pid: u32,
    /// The agent's own executable, never quarantined.
    pub own_exe: Option<PathBuf>,
    pub now: OffsetDateTime,
}

pub fn execute(ctx: &mut Ctx<'_>, action: &Action) -> Outcome {
    if let Err(e) = action.validate() {
        return Outcome::failed(e);
    }
    let result = match action {
        Action::Isolate { minutes } => isolate::isolate(ctx, *minutes),
        Action::Release {} => isolate::release(ctx),
        Action::Kill { pid, entity_id } => Ok(kill(ctx, *pid, entity_id)),
        Action::Quarantine { path } => files::quarantine(ctx, path),
        Action::Restore { quarantine_id } => files::restore(ctx, quarantine_id),
        Action::CollectFile { path } => files::collect(ctx, path),
        Action::Triage {} => super::triage::triage(ctx),
        Action::YaraScan { paths, rule_ids } => Ok(super::yara::scan_paths(ctx, paths, rule_ids)),
        Action::Inventory {} => Ok(super::inventory::collect(ctx.registry)),
        Action::Live { command, arg } => Ok(live(ctx, command, arg.as_deref())),
        Action::Pcap { .. } => Ok(Outcome::failed(
            "the Windows agent has no network sensor module",
        )),
        Action::Emulate { .. } => Ok(Outcome::failed(
            "the Windows agent runs no detection tests yet; they are Linux only",
        )),
        Action::Hunt { .. } => Ok(Outcome::failed(
            "the Windows agent answers no fleet hunts yet; its tables are Linux only",
        )),
    };
    result.unwrap_or_else(|e| Outcome::failed(e.to_string()))
}

fn kill(ctx: &mut Ctx<'_>, pid: u32, entity_id: &str) -> Outcome {
    let decision = {
        let ledger = ctx.ledger.lock().unwrap_or_else(|e| e.into_inner());
        kill_decision(&ledger, ctx.processes, pid, entity_id, ctx.own_pid)
    };
    match decision {
        Err(why) => Outcome::failed(why),
        Ok(p) => match ctx.processes.terminate(pid) {
            Ok(()) => Outcome::done(json!({
                "pid": pid, "entity_id": entity_id, "name": p.name,
                "executable": p.executable, "method": "TerminateProcess",
            })),
            Err(e) => Outcome::failed(format!("TerminateProcess failed: {e}")),
        },
    }
}

const PS: &str = "powershell.exe";

fn ps(script: &str) -> Vec<&str> {
    vec![PS, "-NoProfile", "-NonInteractive", "-Command", script]
}

/// Live response: a name the server sends maps to a fixed argv of a
/// Windows tool, the Windows equivalent of the Linux agent's command of
/// that name. An argument fills one argv slot and was checked to be a
/// plain word (`secops_core::agent::is_token`).
pub fn live_argv(command: &str, arg: Option<&str>) -> Option<Vec<String>> {
    let fixed: Vec<&str> = match command {
        "ps" => vec!["tasklist.exe", "/v", "/fo", "csv"],
        "sockets" => vec!["netstat.exe", "-ano"],
        "who" => vec!["query.exe", "user"],
        "last" => vec![
            "wevtutil.exe",
            "qe",
            "Security",
            "/q:*[System[(EventID=4624 or EventID=4625)]]",
            "/c:50",
            "/rd:true",
            "/f:text",
        ],
        "uptime" => ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime"),
        "df" => ps(
            "Get-Volume | Format-Table DriveLetter,FileSystemLabel,FileSystem,SizeRemaining,Size -AutoSize",
        ),
        "ip-addr" => vec!["ipconfig.exe", "/all"],
        "ip-route" => vec!["route.exe", "print"],
        "lsmod" => vec!["driverquery.exe", "/v", "/fo", "csv"],
        "failed-units" => ps(
            "Get-Service | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' } | Format-Table Name,Status,DisplayName -AutoSize",
        ),
        "unit-status" => vec!["sc.exe", "queryex", "{}"],
        "unit-log" => vec![
            "wevtutil.exe",
            "qe",
            "System",
            "/q:*[EventData[Data[@Name='param1']='{}']]",
            "/c:200",
            "/rd:true",
            "/f:text",
        ],
        "resolve" => vec!["nslookup.exe", "{}"],
        "user-id" => vec!["net.exe", "user", "{}"],
        _ => return None,
    };
    let takes = fixed.iter().any(|p| p.contains("{}"));
    match (takes, arg) {
        (true, Some(a)) if secops_core::agent::is_token(a) && !a.contains('\'') => {
            Some(fixed.iter().map(|p| p.replace("{}", a)).collect())
        }
        (false, None) => Some(fixed.iter().map(|p| (*p).to_owned()).collect()),
        _ => None,
    }
}

fn live(ctx: &mut Ctx<'_>, command: &str, arg: Option<&str>) -> Outcome {
    if !ctx.policy.live.allowed.iter().any(|c| c == command) {
        return Outcome::failed(format!(
            "live command {command:?} is not allowed by the policy"
        ));
    }
    let Some(argv) = live_argv(command, arg) else {
        return Outcome::failed(format!(
            "live command {command:?} is not known to the Windows agent, or its argument is wrong"
        ));
    };
    match ctx.runner.run(&argv, Duration::from_secs(60)) {
        Ok(o) => {
            let out = json!({
                "argv": argv,
                "exit_code": o.code,
                "stdout": o.text(),
                "stderr": String::from_utf8_lossy(&o.stderr),
                "timed_out": o.timed_out,
            });
            if o.ok() {
                Outcome::done(out)
            } else {
                Outcome {
                    ok: false,
                    ..Outcome::done(out)
                }
            }
        }
        Err(e) => Outcome::failed(format!("{} did not run: {e}", argv[0])),
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::win::inventory::tests::FakeRegistry;
    use crate::win::runner::fake::FakeRunner;

    #[derive(Default)]
    pub struct FakeProcs {
        pub live: Mutex<Vec<LiveProcess>>,
        pub killed: Mutex<Vec<u32>>,
    }

    impl FakeProcs {
        pub fn add(&self, pid: u32, name: &str, created: OffsetDateTime) {
            self.live.lock().unwrap().push(LiveProcess {
                pid,
                ppid: 1000,
                name: name.into(),
                executable: Some(format!("C:\\Temp\\{name}")),
                created,
            });
        }
    }

    impl Processes for FakeProcs {
        fn get(&self, pid: u32) -> Option<LiveProcess> {
            self.live
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.pid == pid)
                .cloned()
        }
        fn list(&self) -> Vec<LiveProcess> {
            self.live.lock().unwrap().clone()
        }
        fn terminate(&self, pid: u32) -> io::Result<()> {
            self.killed.lock().unwrap().push(pid);
            self.live.lock().unwrap().retain(|p| p.pid != pid);
            Ok(())
        }
    }

    pub struct Harness {
        pub policy: Policy,
        pub runner: FakeRunner,
        pub procs: FakeProcs,
        pub registry: FakeRegistry,
        pub ledger: Mutex<Ledger>,
        pub state: tempfile::TempDir,
        pub now: OffsetDateTime,
    }

    impl Default for Harness {
        fn default() -> Self {
            Harness::new()
        }
    }

    impl Harness {
        pub fn new() -> Harness {
            Harness {
                policy: Policy::default(),
                runner: FakeRunner::default(),
                procs: FakeProcs::default(),
                registry: FakeRegistry::default(),
                ledger: Mutex::new(Ledger::default()),
                state: tempfile::tempdir().unwrap(),
                now: time::macros::datetime!(2026-12-15 12:00 UTC),
            }
        }

        pub fn run(&self, action: Action) -> Outcome {
            let mut ctx = Ctx {
                policy: &self.policy,
                state_dir: self.state.path().to_path_buf(),
                runner: &self.runner,
                processes: &self.procs,
                registry: &self.registry,
                ledger: &self.ledger,
                server: (vec!["10.0.10.61".parse().unwrap()], 8443),
                own_pid: 777,
                own_exe: Some(PathBuf::from(
                    "C:\\Program Files\\airgap-agent\\airgap-agent.exe",
                )),
                now: self.now,
            };
            execute(&mut ctx, &action)
        }
    }

    fn err(o: &Outcome) -> String {
        o.output["error"].as_str().unwrap_or_default().to_owned()
    }

    #[test]
    fn kill_needs_the_entity_the_agent_saw_start_with_the_same_creation_time() {
        let h = Harness::new();
        let t = h.now - time::Duration::minutes(5);
        let id = "8a7c5d1e1f2b67890a00000000002f00";
        // Unknown to the agent: refused.
        h.procs.add(6812, "powershell.exe", t);
        let o = h.run(Action::Kill {
            pid: 6812,
            entity_id: id.into(),
        });
        assert!(!o.ok && err(&o).contains("no record"), "{}", err(&o));
        h.ledger
            .lock()
            .unwrap()
            .insert(id.into(), 6812, t + time::Duration::milliseconds(3));
        // The wrong pid for that entity.
        let o = h.run(Action::Kill {
            pid: 6900,
            entity_id: id.into(),
        });
        assert!(err(&o).contains("had pid 6812"));
        let o = h.run(Action::Kill {
            pid: 6812,
            entity_id: id.into(),
        });
        assert!(o.ok, "{}", o.output);
        assert_eq!(*h.procs.killed.lock().unwrap(), [6812]);
        assert_eq!(o.output["method"], "TerminateProcess");
        // Gone now.
        let o = h.run(Action::Kill {
            pid: 6812,
            entity_id: id.into(),
        });
        assert!(err(&o).contains("no longer running"));
        // The pid came back as another process.
        h.procs.add(6812, "notepad.exe", h.now);
        let o = h.run(Action::Kill {
            pid: 6812,
            entity_id: id.into(),
        });
        assert!(err(&o).contains("another process"));
        assert_eq!(h.procs.killed.lock().unwrap().len(), 1);
    }

    #[test]
    fn protected_processes_and_the_agent_are_never_killed() {
        let h = Harness::new();
        let t = h.now;
        for (pid, name) in [
            (812, "lsass.exe"),
            (640, "csrss.exe"),
            (700, "wininit.exe"),
            (720, "services.exe"),
            (400, "smss.exe"),
            (900, "AIRGAP-AGENT.EXE"),
        ] {
            let id = format!("{pid:032x}");
            h.procs.add(pid, name, t);
            h.ledger.lock().unwrap().insert(id.clone(), pid, t);
            let o = h.run(Action::Kill { pid, entity_id: id });
            assert!(!o.ok && err(&o).contains("refusing"), "{name}: {}", err(&o));
        }
        let o = h.run(Action::Kill {
            pid: 777,
            entity_id: "a".repeat(32),
        });
        assert!(err(&o).contains("the agent"));
        let o = h.run(Action::Kill {
            pid: 4,
            entity_id: "a".repeat(32),
        });
        assert!(!o.ok);
        assert!(h.procs.killed.lock().unwrap().is_empty());
    }

    #[test]
    fn the_ledger_learns_starts_from_sysmon_and_security_and_survives_a_restart() {
        let sysmon = secops_winlog::parse_xml(include_str!(
            "../../../../secops-winlog/tests/fixtures/xml/sysmon-1.xml"
        ))
        .unwrap();
        let audit = secops_winlog::parse_xml(include_str!(
            "../../../../secops-winlog/tests/fixtures/xml/security-4688.xml"
        ))
        .unwrap();
        let mut l = Ledger::default();
        l.observe(&sysmon);
        l.observe(&audit);
        assert_eq!(l.len(), 2);
        let (pid, _) = l.get("8a7c5d1e1f2b67890a00000000002f00").unwrap();
        assert_eq!(pid, 6812);
        // The id the server gives the 4688 process is the one the agent keeps.
        let mut normalized = audit.to_raw_event();
        secops_winlog::normalize(&mut normalized);
        let id = normalized.get("process.entity_id").unwrap();
        assert_eq!(l.get(&id).unwrap().0, 6812);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ledger.json");
        l.save(&p).unwrap();
        assert_eq!(Ledger::load(&p).len(), 2);
        assert!(Ledger::load(&dir.path().join("none.json")).is_empty());
        let mut small = Ledger::default();
        for i in 0..(LEDGER_CAP + 5) {
            small.insert(format!("{i:032x}"), 10, OffsetDateTime::UNIX_EPOCH);
        }
        assert_eq!(small.len(), LEDGER_CAP);
        assert!(small.get(&format!("{:032x}", 0)).is_none());
    }

    #[test]
    fn live_commands_map_to_fixed_windows_argv() {
        assert_eq!(live_argv("ps", None).unwrap()[0], "tasklist.exe");
        assert_eq!(
            live_argv("ip-addr", None).unwrap(),
            ["ipconfig.exe", "/all"]
        );
        assert_eq!(
            live_argv("unit-status", Some("Sysmon64")).unwrap(),
            ["sc.exe", "queryex", "Sysmon64"]
        );
        assert!(live_argv("unit-log", Some("Sysmon64")).unwrap()[3].contains("='Sysmon64']"));
        assert!(
            live_argv("unit-status", None).is_none(),
            "needs its argument"
        );
        assert!(live_argv("ps", Some("x")).is_none(), "takes none");
        assert!(live_argv("unit-status", Some("a b")).is_none());
        assert!(live_argv("format-c", None).is_none());
        for name in &Policy::default().live.allowed {
            assert!(live_argv(name, None).is_some(), "{name} has a Windows form");
        }
        let mut h = Harness::new();
        h.runner.answers.push((
            "ipconfig.exe",
            crate::win::runner::fake::out("Windows IP Configuration"),
        ));
        let o = h.run(Action::Live {
            command: "ip-addr".into(),
            arg: None,
        });
        assert!(o.ok);
        assert_eq!(o.output["stdout"], "Windows IP Configuration");
        h.policy.live.allowed.clear();
        let o = h.run(Action::Live {
            command: "ip-addr".into(),
            arg: None,
        });
        assert!(err(&o).contains("not allowed"));
    }

    #[test]
    fn pcap_is_not_offered_on_windows() {
        let o = Harness::new().run(Action::Pcap {
            community_id: "1:x".into(),
            from: "2026-12-15T12:00:00Z".into(),
            to: "2026-12-15T12:05:00Z".into(),
        });
        assert!(err(&o).contains("no network sensor"));
    }
}
