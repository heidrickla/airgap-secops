//! Running Windows tools by argv, never through a shell; tests see the argv
//! through a fake instead of touching the host.

use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Output kept from one command.
pub const OUTPUT_CAP: usize = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

impl RunOutput {
    pub fn ok(&self) -> bool {
        self.code == Some(0) && !self.timed_out
    }

    /// Stdout as text; Windows tools write the OEM code page, which is ASCII
    /// for what the agent reads.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

pub trait Runner: Send + Sync {
    fn run(&self, argv: &[String], timeout: Duration) -> io::Result<RunOutput>;
}

/// The system's tools, from System32 on Windows.
pub struct SystemRunner;

fn search_path() -> String {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        format!(
            "{root}\\System32;{root};{root}\\System32\\Wbem;{root}\\System32\\WindowsPowerShell\\v1.0"
        )
    } else {
        "/usr/sbin:/usr/bin:/sbin:/bin".into()
    }
}

impl Runner for SystemRunner {
    fn run(&self, argv: &[String], timeout: Duration) -> io::Result<RunOutput> {
        let (prog, args) = argv
            .split_first()
            .ok_or_else(|| io::Error::other("empty argv"))?;
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .env_clear()
            .env("PATH", search_path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for keep in [
            "SystemRoot",
            "SystemDrive",
            "windir",
            "ProgramData",
            "TEMP",
            "TMP",
        ] {
            if let Some(v) = std::env::var_os(keep) {
                cmd.env(keep, v);
            }
        }
        let mut child = cmd.spawn()?;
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

#[cfg(test)]
pub mod fake {
    use std::sync::Mutex;

    use super::*;

    /// Records argv, answers from a table by prefix.
    #[derive(Default)]
    pub struct FakeRunner {
        pub calls: Mutex<Vec<Vec<String>>>,
        pub answers: Vec<(&'static str, RunOutput)>,
    }

    impl Runner for FakeRunner {
        fn run(&self, argv: &[String], _t: Duration) -> io::Result<RunOutput> {
            self.calls.lock().unwrap().push(argv.to_vec());
            let line = argv.join(" ");
            Ok(self
                .answers
                .iter()
                .find(|(p, _)| line.starts_with(p))
                .map(|(_, o)| o.clone())
                .unwrap_or(RunOutput {
                    code: Some(0),
                    ..RunOutput::default()
                }))
        }
    }

    impl FakeRunner {
        pub fn lines(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|a| a.join(" "))
                .collect()
        }
    }

    pub fn out(text: &str) -> RunOutput {
        RunOutput {
            code: Some(0),
            stdout: text.as_bytes().to_vec(),
            ..RunOutput::default()
        }
    }
}
