//! The guided install and removal of a systemd service that reports to the server: what
//! `airgap-agent install` and `airgap-sensor setup` have in common. guided-setup shows the
//! plan, makes the changes and puts them back when one fails.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use guided_setup::{
    Action, Contents, Outcome, Owner, Plan, Real, Recovered, Run, Setup, Step, Terminal, Ui, check,
};
use tokio::runtime::Runtime;

use crate::identity::{Host, IDENTITY, Identity, last_contact, write_private};
use crate::join::{Earlier, JoinArgs, Joined};

/// How long the started service has to reach the server.
const CONTACT: Duration = Duration::from_secs(60);

/// One program that runs as a service and keeps its files in the usual places.
#[derive(Debug, Clone)]
pub struct Service {
    /// The program, the unit and the folder under /etc.
    pub name: &'static str,
    pub unit_text: &'static str,
    /// The folder of its identity and data.
    pub state: PathBuf,
    /// The account it runs as.
    pub user: &'static str,
}

impl Service {
    pub fn program(&self) -> PathBuf {
        Path::new("/usr/local/bin").join(self.name)
    }

    pub fn etc(&self) -> PathBuf {
        Path::new("/etc").join(self.name)
    }

    pub fn ca(&self) -> PathBuf {
        self.etc().join("ca.pem")
    }

    pub fn unit(&self) -> String {
        format!("{}.service", self.name)
    }

    fn unit_file(&self) -> PathBuf {
        Path::new("/etc/systemd/system").join(self.unit())
    }

    fn new_account(&self) -> anyhow::Result<bool> {
        let accounts = std::fs::read_to_string("/etc/passwd").context("reading /etc/passwd")?;
        Ok(!accounts
            .lines()
            .any(|l| l.split(':').next() == Some(self.user)))
    }

    /// The account to give files to. The plan looks owners up before it runs, so the files of an
    /// account that the plan makes are root's until `hand_over`.
    fn account(&self) -> &str {
        match self.new_account() {
            Ok(false) => self.user,
            _ => "root",
        }
    }

    /// Owned by root and readable by the service, or by root alone when it runs as root.
    pub fn file(&self, path: PathBuf, text: String, show: bool) -> Action {
        Action::File {
            path,
            contents: Contents::Text(text),
            mode: if self.user == "root" { 0o600 } else { 0o640 },
            owner: Owner::new("root", self.account()),
            show,
            keep_existing: false,
        }
    }

    /// A folder the service writes in.
    pub fn data_dir(&self, path: PathBuf) -> Action {
        let mode = if self.user == "root" { 0o700 } else { 0o750 };
        if path.exists() {
            return Action::Dir {
                path,
                mode,
                owner: Owner::new(self.account(), self.account()),
            };
        }
        Action::Step(Box::new(DataDir {
            path,
            mode,
            user: self.user,
        }))
    }

    fn etc_dir(&self) -> Action {
        Action::Dir {
            path: self.etc(),
            mode: if self.user == "root" { 0o700 } else { 0o750 },
            owner: Owner::new("root", self.account()),
        }
    }

    fn make_account(&self) -> Action {
        Action::Command {
            argv: words(&format!(
                "useradd --system --user-group --no-create-home --home-dir {} --shell /usr/sbin/nologin {}",
                self.state.display(),
                self.user
            )),
            undo: Some(words(&format!("userdel {}", self.user))),
        }
    }

    fn hand_over(&self) -> Action {
        Action::Command {
            argv: words(&format!("chgrp -R {} {}", self.user, self.etc().display())),
            undo: None,
        }
    }

    fn service(&self, on: bool) -> Action {
        Action::Unit {
            name: self.unit(),
            enabled: on,
            running: on,
        }
    }
}

/// An install or a removal under way: this computer checked, locked, and any run that stopped
/// partway put back.
pub struct Guided {
    setup: Setup,
    _lock: File,
    pub ui: Terminal,
    sys: Real,
}

impl Guided {
    pub fn start(program: &str, command: &str) -> anyhow::Result<Guided> {
        check::root(&format!("{program} {command}"))?;
        let (setup, mut sys, mut ui) = (Setup::new(program), Real, Terminal);
        let lock = setup.lock()?;
        if setup.recover(&mut sys)? == Recovered::Undone {
            ui.say("An earlier run stopped partway; what it had changed was put back.");
        }
        let mut checks = check::Checks::default();
        checks.add(check::systemd(setup.root()));
        checks.finish(&mut ui)?;
        Ok(Guided {
            setup,
            _lock: lock,
            ui,
            sys,
        })
    }

    /// A question to a person needs one; `--yes` and the flags answer for a script.
    pub fn attended(yes: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            yes || Terminal::present(),
            "this asks questions; run it in a terminal, or answer with flags and --yes (see --help)"
        );
        Ok(())
    }

    /// Reaches the server and signs in, before anything changes.
    pub fn join(
        &mut self,
        s: &Service,
        args: &JoinArgs,
        earlier: Option<&Earlier>,
    ) -> anyhow::Result<Session> {
        let rt = crate::runtime()?;
        let joined = rt.block_on(args.join(earlier, &s.state))?;
        self.ui.say(&format!(
            "The server at {} answers.",
            joined.transport.server.url
        ));
        Ok(Session { rt, joined })
    }

    /// Enrolls when the server does not know this computer yet, puts the program, `files` and
    /// the unit in place, starts the service and waits until the server has heard from it.
    pub fn install(
        mut self,
        s: &Service,
        session: Session,
        args: &JoinArgs,
        host: Host,
        files: Vec<Action>,
    ) -> anyhow::Result<()> {
        let url = session.url().to_owned();
        let ca = session.joined.ca.clone();
        let unit = Action::File {
            path: s.unit_file(),
            contents: Contents::Text(s.unit_text.into()),
            mode: 0o644,
            owner: Owner::root(),
            show: false,
            keep_existing: false,
        };
        let new_account = s.new_account()?;
        let mut actions = Vec::new();
        if new_account {
            // A command runs only after a change, so the unit file is always a change here.
            actions.push(Action::Remove {
                path: s.unit_file(),
            });
        }
        actions.push(unit);
        if new_account {
            actions.push(s.make_account());
        }
        actions.push(s.etc_dir());
        actions.push(s.data_dir(s.state.clone()));
        if !session.joined.known {
            actions.push(Action::Step(Box::new(Enroll {
                service: s.clone(),
                args: args.clone(),
                host,
                session,
            })));
        }
        actions.push(Action::Step(Box::new(Program::this(s)?)));
        actions.push(match ca {
            Some(pem) => s.file(s.ca(), pem, false),
            None => Action::Remove { path: s.ca() },
        });
        actions.extend(files);
        if new_account {
            actions.push(s.hand_over());
        }
        actions.push(s.service(true));
        actions.push(Action::Step(Box::new(Contact(s.clone()))));
        let done =
            self.setup
                .carry_out(&Plan { actions }, args.yes, &mut self.ui, &mut self.sys)?;
        if done != Outcome::Declined {
            self.ui.say(&format!(
                "\n{0} runs and reports to {url}. Look for this computer under Endpoints in the console.\nTo remove it: sudo {0} uninstall",
                s.name
            ));
        }
        Ok(())
    }

    /// Stops the service and removes it with its program. `undo` takes back what the service
    /// had put on this computer. The configuration, identity and data stay unless `purge`.
    pub fn uninstall(
        mut self,
        s: &Service,
        purge: bool,
        yes: bool,
        undo: Vec<Action>,
    ) -> anyhow::Result<()> {
        let mut gone = vec![
            s.unit_file(),
            PathBuf::from(format!("/etc/systemd/system/{}.d", s.unit())),
            s.program(),
            s.program().with_file_name(format!("{}.prev", s.name)),
        ];
        let kept = [s.etc(), s.state.clone()];
        if purge {
            gone.extend(kept.clone());
        }
        if !gone.iter().any(|p| p.exists()) {
            self.ui
                .say(&format!("{} is not installed on this computer.", s.name));
            return Ok(());
        }
        let mut actions = vec![s.service(false)];
        actions.extend(undo);
        actions.extend(gone.into_iter().map(|path| Action::Remove { path }));
        let mut commands = vec!["systemctl daemon-reload".to_owned()];
        if purge && !s.new_account()? && s.user != "root" {
            commands.push(format!("userdel {}", s.user));
        }
        actions.extend(commands.iter().map(|c| Action::Command {
            argv: words(c),
            undo: None,
        }));
        let done = self
            .setup
            .carry_out(&Plan { actions }, yes, &mut self.ui, &mut self.sys)?;
        if done == Outcome::Declined {
            return Ok(());
        }
        self.ui
            .say(&format!("\n{} is removed; nothing of it runs.", s.name));
        let left: Vec<String> = kept
            .iter()
            .filter(|p| p.exists())
            .map(|p| p.display().to_string())
            .collect();
        if !left.is_empty() {
            self.ui.say(&format!(
                "Kept: its settings, identity and data. To delete them for good: sudo rm -r {}",
                left.join(" ")
            ));
        }
        self.ui
            .say("If this computer will not come back, revoke it under Endpoints in the console.");
        Ok(())
    }
}

fn words(command: &str) -> Vec<String> {
    command.split(' ').map(str::to_owned).collect()
}

fn failed(e: impl std::fmt::Display) -> guided_setup::Error {
    guided_setup::Error::new(format!("{e:#}"))
}

/// A server that answered, and the runtime its connection lives on.
pub struct Session {
    rt: Runtime,
    pub joined: Joined,
}

impl Session {
    pub fn url(&self) -> &str {
        &self.joined.transport.server.url
    }
}

/// A new folder of the service's own. Undoing it removes what the service wrote there too.
#[derive(Debug)]
struct DataDir {
    path: PathBuf,
    mode: u32,
    user: &'static str,
}

impl Step for DataDir {
    fn about(&self) -> String {
        format!(
            "make the directory {} ({:04o} {2}:{2})",
            self.path.display(),
            self.mode,
            self.user
        )
    }

    fn done(&self, _: &Path) -> bool {
        false
    }

    fn run(&self, run: &mut Run<'_>) -> guided_setup::Result<()> {
        run.take(&self.path)?;
        let (path, mode) = (run.path(&self.path), format!("{:o}", self.mode));
        let path = path.to_string_lossy();
        run.sys()
            .run(&[
                "install", "-d", "-m", &mode, "-o", self.user, "-g", self.user, &path,
            ])
            .map(drop)
    }
}

/// Spends the token for an identity that only the service's account can read.
struct Enroll {
    service: Service,
    args: JoinArgs,
    host: Host,
    session: Session,
}

impl std::fmt::Debug for Enroll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enroll").finish_non_exhaustive()
    }
}

impl Step for Enroll {
    fn about(&self) -> String {
        format!(
            "enroll {} with {}, using the enrollment token",
            self.host.hostname,
            self.session.url()
        )
    }

    fn done(&self, _: &Path) -> bool {
        false
    }

    fn run(&self, run: &mut Run<'_>) -> guided_setup::Result<()> {
        let Session { rt, joined } = &self.session;
        let r = rt
            .block_on(self.args.enroll(joined, &self.host))
            .map_err(failed)?;
        let path = self.service.state.join(IDENTITY);
        run.take(&path)?;
        let text = Identity::from(&r).text().map_err(failed)?;
        let at = run.path(&path);
        write_private(&at, text.as_bytes()).map_err(failed)?;
        let owner = format!("{0}:{0}", self.service.user);
        run.sys()
            .run(&["chown", &owner, &at.to_string_lossy()])
            .map(drop)
    }
}

/// Puts this very program where the unit starts it.
#[derive(Debug)]
struct Program {
    from: PathBuf,
    to: PathBuf,
}

impl Program {
    fn this(s: &Service) -> anyhow::Result<Program> {
        Ok(Program {
            from: std::env::current_exe().context("finding this program's file")?,
            to: s.program(),
        })
    }
}

impl Step for Program {
    fn about(&self) -> String {
        format!("write the program {}", self.to.display())
    }

    fn done(&self, _: &Path) -> bool {
        self.from == self.to
            || std::fs::read(&self.from)
                .is_ok_and(|new| std::fs::read(&self.to).is_ok_and(|old| old == new))
    }

    fn run(&self, run: &mut Run<'_>) -> guided_setup::Result<()> {
        run.take(&self.to)?;
        let to = run.path(&self.to);
        run.sys()
            .run(&[
                "install",
                "-m",
                "0755",
                &self.from.to_string_lossy(),
                &to.to_string_lossy(),
            ])
            .map(drop)
    }
}

/// Waits until the server has taken a heartbeat from the service as it runs now.
#[derive(Debug)]
struct Contact(Service);

impl Step for Contact {
    fn about(&self) -> String {
        "wait until the server has heard from this computer".into()
    }

    fn done(&self, _: &Path) -> bool {
        last_contact(&self.0.state).is_some_and(|(pid, ago)| {
            ago < Duration::from_secs(3 * secops_core::agent::HEARTBEAT_SECS)
                && Path::new(&format!("/proc/{pid}")).exists()
        })
    }

    fn run(&self, run: &mut Run<'_>) -> guided_setup::Result<()> {
        let unit = self.0.unit();
        let until = Instant::now() + CONTACT;
        while Instant::now() < until {
            let now = run
                .sys()
                .run(&["systemctl", "show", "--property=MainPID", &unit])?;
            let pid = now.trim().strip_prefix("MainPID=").unwrap_or_default();
            if last_contact(&self.0.state).is_some_and(|(p, _)| p.to_string() == pid) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        // Only what this start wrote, not an earlier install's lines.
        let log = run
            .sys()
            .run(&[
                "systemctl",
                "show",
                "--property=InvocationID",
                "--value",
                &unit,
            ])
            .and_then(|id| {
                let this = format!("_SYSTEMD_INVOCATION_ID={}", id.trim());
                run.sys()
                    .run(&["journalctl", &this, "-n", "12", "-o", "cat", "--no-pager"])
            })
            .unwrap_or_default();
        Err(failed(format!(
            "{unit} started, but the server did not hear from it within {} seconds. Its log ends:\n{}",
            CONTACT.as_secs(),
            log.trim_end()
        )))
    }
}

/// The host as this program introduces it, from the files systemd and the kernel keep.
pub fn host() -> Host {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };
    Host {
        hostname: read("/proc/sys/kernel/hostname"),
        machine_id: read("/etc/machine-id"),
        os: os_release(&read("/etc/os-release"))
            .remove("PRETTY_NAME")
            .unwrap_or_else(|| "Linux".into()),
        kernel: read("/proc/sys/kernel/osrelease"),
    }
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
