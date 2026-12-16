//! Response actions. Each takes its validated arguments and returns a
//! status, an output for the server, and optionally a file to upload.
//! Commands run through the [`Runner`] trait, so tests see the argv instead
//! of touching the host.

pub mod emulate;
pub mod files;
pub mod host;
pub mod isolate;
pub mod yara;

use std::io::{self, Read};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use secops_core::Event;
use secops_core::agent::{Action, Policy};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::netlink::SockEntry;
use crate::proc::ProcessTable;
use crate::sensor::Sensor;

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

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Runs a program by argv, never through a shell.
pub trait Runner: Send + Sync {
    fn run(
        &self,
        argv: &[String],
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> io::Result<RunOutput>;
}

/// Output kept from one command.
pub const OUTPUT_CAP: usize = 256 * 1024;

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(
        &self,
        argv: &[String],
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> io::Result<RunOutput> {
        let (prog, args) = argv
            .split_first()
            .ok_or_else(|| io::Error::other("empty argv"))?;
        let mut child = Command::new(prog)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C.UTF-8")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
            use std::io::Write;
            pipe.write_all(data)?;
        }
        let reader = |p: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(p) = p {
                    let _ = p.take(OUTPUT_CAP as u64).read_to_end(&mut buf);
                }
                buf
            })
        };
        let out = reader(
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let err = reader(
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let started = Instant::now();
        let mut timed_out = false;
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if started.elapsed() > timeout {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        Ok(RunOutput {
            code: status.code(),
            stdout: out.join().unwrap_or_default(),
            stderr: err.join().unwrap_or_default(),
            timed_out,
        })
    }
}

/// Everything a command may use.
pub struct Ctx<'a> {
    pub policy: &'a Policy,
    pub table: &'a mut ProcessTable,
    pub state_dir: PathBuf,
    pub runner: &'a dyn Runner,
    /// The SOC server's addresses and port, kept reachable by isolation.
    pub server: (Vec<IpAddr>, u16),
    pub sockets: &'a mut dyn FnMut() -> io::Result<Vec<SockEntry>>,
    pub sensor: Option<&'a dyn Sensor>,
    pub now: OffsetDateTime,
}

pub fn execute(ctx: &mut Ctx<'_>, action: &Action) -> Outcome {
    if let Err(e) = action.validate() {
        return Outcome::failed(e);
    }
    let result = match action {
        Action::Isolate { minutes } => isolate::isolate(ctx, *minutes),
        Action::Release {} => isolate::release(ctx),
        Action::Kill { pid, entity_id } => kill(ctx, *pid, entity_id),
        Action::Quarantine { path } => files::quarantine(ctx, path),
        Action::Restore { quarantine_id } => files::restore(ctx, quarantine_id),
        Action::CollectFile { path } => files::collect(ctx, path),
        Action::Triage {} => host::triage(ctx),
        Action::YaraScan { paths, rule_ids } => yara::scan_paths(ctx, paths, rule_ids),
        Action::Inventory {} => host::inventory(ctx),
        Action::Emulate { test_id, marker } => emulate::emulate(ctx, test_id, marker),
        Action::Live { command, arg } => host::live(ctx, command, arg.as_deref()),
        Action::Pcap {
            community_id,
            from,
            to,
        } => pcap(ctx, community_id, from, to),
        Action::Hunt {
            query,
            max_rows,
            timeout_secs,
        } => crate::hunt::run_action(ctx, query, *max_rows, *timeout_secs),
    };
    result.unwrap_or_else(|e| Outcome::failed(e.to_string()))
}

/// Kills `pid` only while it still is the process the analyst saw: the pid
/// may have been reused since the event, and signalling the wrong process is
/// worse than doing nothing.
fn kill(ctx: &mut Ctx<'_>, pid: u32, entity_id: &str) -> io::Result<Outcome> {
    if pid <= 1 || pid == std::process::id() {
        return Ok(Outcome::failed("refusing to kill init or the agent"));
    }
    match ctx.table.current_entity_id(pid) {
        None => Ok(Outcome::failed(format!(
            "process {pid} is no longer running"
        ))),
        Some(now) if now != entity_id => Ok(Outcome::failed(format!(
            "pid {pid} now belongs to another process; nothing was killed"
        ))),
        Some(_) => {
            let name = ctx.table.get(pid).map(|p| p.name.clone());
            kill_signal(pid)?;
            Ok(Outcome::done(
                json!({"pid": pid, "entity_id": entity_id, "name": name, "signal": "SIGKILL"}),
            ))
        }
    }
}

#[cfg(not(test))]
fn kill_signal(pid: u32) -> io::Result<()> {
    crate::sys::kill(pid)
}

/// Tests must never signal real processes.
#[cfg(test)]
fn kill_signal(pid: u32) -> io::Result<()> {
    tests::KILLED.with(|k| k.borrow_mut().push(pid));
    Ok(())
}

fn pcap(ctx: &mut Ctx<'_>, community_id: &str, from: &str, to: &str) -> io::Result<Outcome> {
    let Some(sensor) = ctx.sensor else {
        return Ok(Outcome::failed("this agent has no network sensor module"));
    };
    let parse = |s: &str| {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .map_err(|e| io::Error::other(format!("{s:?} is not an RFC 3339 time: {e}")))
    };
    let bytes = sensor.pcap(community_id, parse(from)?, parse(to)?)?;
    let mut o = Outcome::done(json!({"community_id": community_id, "size": bytes.len()}));
    o.file = Some(bytes);
    Ok(o)
}

#[cfg(test)]
pub mod tests {
    use std::cell::RefCell;
    use std::sync::Mutex;

    use super::*;
    use crate::proc::fake::FakeProc;

    thread_local! {
        pub static KILLED: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    }

    /// One recorded run: argv and stdin.
    pub type Call = (Vec<String>, Option<Vec<u8>>);

    /// Records argv and stdin, answers from a table.
    #[derive(Default)]
    pub struct FakeRunner {
        pub calls: Mutex<Vec<Call>>,
        pub answers: Vec<(&'static str, RunOutput)>,
    }

    impl Runner for FakeRunner {
        fn run(
            &self,
            argv: &[String],
            stdin: Option<&[u8]>,
            _t: Duration,
        ) -> io::Result<RunOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((argv.to_vec(), stdin.map(<[u8]>::to_vec)));
            let line = argv.join(" ");
            Ok(self
                .answers
                .iter()
                .find(|(prefix, _)| line.starts_with(prefix))
                .map(|(_, o)| o.clone())
                .unwrap_or(RunOutput {
                    code: Some(0),
                    ..Default::default()
                }))
        }
    }

    pub fn ok_output(text: &str) -> RunOutput {
        RunOutput {
            code: Some(0),
            stdout: text.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    pub struct Harness {
        pub fake: FakeProc,
        pub table: ProcessTable,
        pub policy: Policy,
        pub runner: FakeRunner,
        pub state: tempfile::TempDir,
        pub sockets: Vec<SockEntry>,
    }

    impl Default for Harness {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Harness {
        pub fn new() -> Harness {
            let fake = FakeProc::new();
            fake.add(1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], 0, 1);
            let table = ProcessTable::new(fake.fs(), "agent-1", 1 << 20);
            Harness {
                fake,
                table,
                policy: Policy::default(),
                runner: FakeRunner::default(),
                state: tempfile::tempdir().unwrap(),
                sockets: Vec::new(),
            }
        }

        pub fn run(&mut self, action: Action) -> Outcome {
            self.run_with(action, None)
        }

        pub fn run_with(&mut self, action: Action, sensor: Option<&dyn Sensor>) -> Outcome {
            let socks = self.sockets.clone();
            let mut sockets = move || Ok(socks.clone());
            let mut ctx = Ctx {
                policy: &self.policy,
                table: &mut self.table,
                state_dir: self.state.path().to_path_buf(),
                runner: &self.runner,
                server: (vec!["10.0.0.2".parse().unwrap()], 8443),
                sockets: &mut sockets,
                sensor,
                now: OffsetDateTime::from_unix_timestamp(1_797_336_000).unwrap(),
            };
            execute(&mut ctx, &action)
        }
    }

    #[test]
    fn kill_signals_only_the_process_the_entity_id_names() {
        let mut h = Harness::new();
        h.fake.add(4000, 1, "/tmp/miner", &["/tmp/miner"], 0, 9000);
        let id = h.table.current_entity_id(4000).unwrap();
        let o = h.run(Action::Kill {
            pid: 4000,
            entity_id: "f".repeat(32),
        });
        assert!(
            !o.ok
                && o.output["error"]
                    .as_str()
                    .unwrap()
                    .contains("another process")
        );
        let o = h.run(Action::Kill {
            pid: 4000,
            entity_id: id.clone(),
        });
        assert!(o.ok, "{:?}", o.output);
        assert_eq!(KILLED.with(|k| k.borrow().clone()), vec![4000]);
        h.fake.remove(4000);
        let o = h.run(Action::Kill {
            pid: 4000,
            entity_id: id,
        });
        assert!(
            o.output["error"]
                .as_str()
                .unwrap()
                .contains("no longer running")
        );
        let o = h.run(Action::Kill {
            pid: 1,
            entity_id: "a".repeat(32),
        });
        assert!(!o.ok, "validation refuses pid 1");
    }

    struct FakeSensor;

    impl Sensor for FakeSensor {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn start(&self, _: &crate::sensor::SensorContext) -> io::Result<()> {
            Ok(())
        }
        fn pcap(&self, cid: &str, _: OffsetDateTime, _: OffsetDateTime) -> io::Result<Vec<u8>> {
            Ok(cid.as_bytes().to_vec())
        }
    }

    #[test]
    fn pcap_needs_the_sensor_module_and_uploads_its_bytes() {
        let mut h = Harness::new();
        let a = Action::Pcap {
            community_id: "1:abc=".into(),
            from: "2026-12-15T12:00:00Z".into(),
            to: "2026-12-15T12:05:00Z".into(),
        };
        let o = h.run(a.clone());
        assert!(!o.ok && o.output["error"].as_str().unwrap().contains("sensor"));
        let o = h.run_with(a, Some(&FakeSensor));
        assert!(o.ok);
        assert_eq!(o.file.as_deref(), Some(&b"1:abc="[..]));
    }

    #[test]
    fn the_system_runner_captures_output_and_enforces_its_timeout() {
        let r = SystemRunner;
        let o = r
            .run(
                &["echo".into(), "hello".into()],
                None,
                Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(o.stdout, b"hello\n");
        assert_eq!(o.code, Some(0));
        let o = r
            .run(&["cat".into()], Some(b"piped"), Duration::from_secs(10))
            .unwrap();
        assert_eq!(o.stdout, b"piped");
        let o = r
            .run(
                &["sleep".into(), "5".into()],
                None,
                Duration::from_millis(100),
            )
            .unwrap();
        assert!(o.timed_out);
    }
}
