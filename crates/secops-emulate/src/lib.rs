//! secops-emulate: the detection test library.
//!
//! Each [`Test`] is a benign procedure in the style of Atomic Red Team: an
//! ATT&CK technique acted out with fixed argv templates, the telemetry it
//! should produce, the rules expected to fire on it, and a cleanup that runs
//! whatever happened. The agent runs a test by its id (`emulate`); the server
//! sends only the id and a run marker, never a command, so what can run on a
//! host is exactly what this file says.
//!
//! Safety bar: nothing destructive, nothing that leaves the test host unless a
//! test says so in [`Requires::network`] (which a policy must allow on its
//! own), every file a test makes carries the run marker in its name and its
//! cleanup removes it, and no test touches a real user file (history, keys,
//! crontabs): decoys stand in for them.

use serde_json::{Value, json};
use std::collections::BTreeMap;

/// An ATT&CK technique a test acts out: id, tactic id, name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Technique {
    pub id: &'static str,
    pub tactic: &'static str,
    pub name: &'static str,
}

const fn t(id: &'static str, tactic: &'static str, name: &'static str) -> Technique {
    Technique { id, tactic, name }
}

/// One step of a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A program run by argv, never through a shell string from outside this
    /// file. `stdin` is written to it; `may_fail` marks steps whose failure is
    /// part of the procedure (a refused connection, a name that does not resolve).
    Run {
        argv: &'static [&'static str],
        stdin: Option<&'static str>,
        may_fail: bool,
    },
    /// TCP connects from the agent itself to 127.0.0.1, one per port in the
    /// range; each socket closes at once and nothing is sent.
    ConnectLoopback { first: u16, last: u16 },
}

const fn run(argv: &'static [&'static str]) -> Step {
    Step::Run {
        argv,
        stdin: None,
        may_fail: false,
    }
}

const fn run_may_fail(argv: &'static [&'static str]) -> Step {
    Step::Run {
        argv,
        stdin: None,
        may_fail: true,
    }
}

const fn write(argv: &'static [&'static str], text: &'static str) -> Step {
    Step::Run {
        argv,
        stdin: Some(text),
        may_fail: false,
    }
}

/// What a host needs before a test may run; a test whose needs are not met is
/// skipped with the reason rather than half run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Requires {
    /// Programs that must be on the agent's PATH.
    pub programs: &'static [&'static str],
    /// Paths that must already exist (a test never creates them).
    pub paths: &'static [&'static str],
    /// A canary file from the policy (`{canary}`).
    pub canary: bool,
    /// Packets leave the loopback interface (a DNS query to the configured
    /// resolver). Refused unless the policy's `emulate.allow_network` is on.
    pub network: bool,
}

/// One detection test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Test {
    /// A token: letters, digits and `-`.
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub platform: &'static str,
    pub techniques: &'static [Technique],
    pub requires: Requires,
    pub steps: &'static [Step],
    /// Runs after the steps whatever they did.
    pub cleanup: &'static [Step],
    /// Telemetry the steps produce, as sample events (`kind`, `action` and
    /// dotted field names, the same form as a rule's `tests`).
    pub expected_events: &'static [&'static [(&'static str, &'static str)]],
    /// Rules that must fire for the detection to count as working.
    pub expected_rules: &'static [&'static str],
    /// Rules that may fire, depending on history or sensors (a first-seen
    /// rule, a network sensor on the path); neither missing nor extra.
    pub optional_rules: &'static [&'static str],
    /// Rules these events also fire that do not name the test's technique:
    /// shown as extras, never counted as proof.
    pub known_extras: &'static [&'static str],
    pub notes: &'static str,
}

/// Fields of an expected event that the server does not look up in the store:
/// the agent writes them from `/proc`, so their exact text depends on the host.
pub const UNPROBED: &[&str] = &["process.command_line", "message"];

/// Values a test's templates are filled with on the host.
#[derive(Debug, Clone, Copy)]
pub struct Vars<'a> {
    /// The run marker: lowercase letters and digits, 6 to 32 of them.
    pub run: &'a str,
    /// The first canary path of the policy, when the test needs one.
    pub canary: Option<&'a str>,
}

/// Whether `s` is a run marker the templates may carry.
pub fn is_marker(s: &str) -> bool {
    (6..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Whether `p` may stand in for `{canary}`: an absolute path with no
/// characters that would change how a program reads its argv.
pub fn is_canary_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 4096
        && !p.contains("..")
        && !p.bytes().any(|b| b.is_ascii_control())
}

impl Vars<'_> {
    /// Fills `{run}` and `{canary}` in one template.
    pub fn fill(&self, s: &str) -> String {
        let s = s.replace("{run}", self.run);
        match self.canary {
            Some(c) => s.replace("{canary}", c),
            None => s,
        }
    }
}

impl Test {
    /// The steps' argv with the variables filled, for running or showing.
    pub fn argv(step: &Step, vars: &Vars<'_>) -> Option<Vec<String>> {
        match step {
            Step::Run { argv, .. } => Some(argv.iter().map(|a| vars.fill(a)).collect()),
            Step::ConnectLoopback { .. } => None,
        }
    }

    /// The expected events with the variables filled.
    pub fn events(&self, vars: &Vars<'_>) -> Vec<BTreeMap<String, String>> {
        self.expected_events
            .iter()
            .map(|e| {
                e.iter()
                    .map(|(k, v)| ((*k).to_owned(), vars.fill(v)))
                    .collect()
            })
            .collect()
    }

    pub fn technique_ids(&self) -> Vec<&'static str> {
        self.techniques.iter().map(|t| t.id).collect()
    }

    /// The test as the API shows it: templates left as written, each step
    /// also as one shell-quoted line a person can read.
    pub fn view(&self) -> Value {
        let steps = |s: &[Step]| -> Vec<Value> {
            s.iter()
                .map(|st| match st {
                    Step::Run {
                        argv,
                        stdin,
                        may_fail,
                    } => json!({
                        "kind": "run",
                        "argv": argv,
                        "line": shell_line(argv),
                        "stdin": stdin,
                        "may_fail": may_fail,
                    }),
                    Step::ConnectLoopback { first, last } => json!({
                        "kind": "connect",
                        "line": format!("connect to 127.0.0.1 ports {first}-{last} from the agent (no data sent)"),
                        "first": first,
                        "last": last,
                    }),
                })
                .collect()
        };
        let events: Vec<Value> = self
            .expected_events
            .iter()
            .map(|e| {
                Value::Object(
                    e.iter()
                        .map(|(k, v)| ((*k).to_owned(), Value::String((*v).to_owned())))
                        .collect(),
                )
            })
            .collect();
        json!({
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "platform": self.platform,
            "techniques": self.techniques.iter().map(|t| json!({"id": t.id, "tactic": t.tactic, "name": t.name})).collect::<Vec<_>>(),
            "requires": {
                "programs": self.requires.programs,
                "paths": self.requires.paths,
                "canary": self.requires.canary,
                "network": self.requires.network,
            },
            "steps": steps(self.steps),
            "cleanup": steps(self.cleanup),
            "expected_events": events,
            "expected_rules": self.expected_rules,
            "optional_rules": self.optional_rules,
            "known_extras": self.known_extras,
            "notes": self.notes,
        })
    }
}

/// An argv as one line, single-quoting words a shell would split or expand.
pub fn shell_line<S: AsRef<str>>(argv: &[S]) -> String {
    argv.iter()
        .map(|a| {
            let a = a.as_ref();
            let plain = !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@,+{}%".contains(&b));
            if plain {
                a.to_owned()
            } else {
                format!("'{}'", a.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn library() -> &'static [Test] {
    LIBRARY
}

pub fn get(id: &str) -> Option<&'static Test> {
    LIBRARY.iter().find(|t| t.id == id)
}

/// Named test sets for runs and schedules: (id, label, test ids). `all` is
/// every test.
pub const SETS: &[(&str, &str, &[&str])] = &[
    (
        "discovery",
        "Discovery",
        &[
            "discovery-system",
            "discovery-network",
            "discovery-accounts",
            "port-scan-localhost",
        ],
    ),
    (
        "persistence",
        "Persistence",
        &[
            "cron-file",
            "systemd-service",
            "systemd-timer",
            "ssh-authorized-keys",
        ],
    ),
    (
        "execution",
        "Execution and command and control",
        &[
            "download-exec-tmp",
            "download-pipe-shell",
            "reverse-shell-loopback",
            "base64-decode",
        ],
    ),
    (
        "evasion",
        "Privilege, evasion and deception",
        &["sudo-as-root", "history-clear", "canary-read"],
    ),
];

/// The test ids of a set, or `None` for an unknown set. `all` is every test
/// that needs nothing a policy must allow on its own (no network).
pub fn set(id: &str) -> Option<Vec<&'static str>> {
    if id == "all" {
        return Some(
            LIBRARY
                .iter()
                .filter(|t| !t.requires.network)
                .map(|t| t.id)
                .collect(),
        );
    }
    SETS.iter().find(|s| s.0 == id).map(|s| s.2.to_vec())
}

const LIBRARY: &[Test] = &[
    Test {
        id: "discovery-system",
        name: "System and owner discovery",
        description: "Reads the kernel, OS release, host name and current identity, the first commands an intruder runs on a new host.",
        platform: "linux",
        techniques: &[
            t("T1082", "discovery", "System Information Discovery"),
            t("T1033", "discovery", "System Owner/User Discovery"),
        ],
        requires: Requires {
            programs: &["uname", "id", "hostname", "cat"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[
            run(&["uname", "-a"]),
            run(&["cat", "/etc/os-release"]),
            run(&["hostname"]),
            run(&["id"]),
        ],
        cleanup: &[],
        expected_events: &[
            &[
                ("kind", "edr.process"),
                ("action", "process_start"),
                ("process", "uname"),
            ],
            &[
                ("kind", "edr.process"),
                ("action", "process_start"),
                ("process", "id"),
            ],
        ],
        expected_rules: &[],
        optional_rules: &[],
        known_extras: &[],
        notes: "No shipped rule watches single discovery commands; the result shows whether the telemetry arrived.",
    },
    Test {
        id: "discovery-network",
        name: "Network configuration and connection discovery",
        description: "Lists addresses, routes and open sockets, which tells an intruder where the host sits and what it talks to.",
        platform: "linux",
        techniques: &[
            t(
                "T1016",
                "discovery",
                "System Network Configuration Discovery",
            ),
            t("T1049", "discovery", "System Network Connections Discovery"),
        ],
        requires: Requires {
            programs: &["ip", "ss"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[
            run(&["ip", "addr"]),
            run(&["ip", "route"]),
            run(&["ss", "-tunap"]),
        ],
        cleanup: &[],
        expected_events: &[
            &[
                ("kind", "edr.process"),
                ("action", "process_start"),
                ("process", "ip"),
            ],
            &[
                ("kind", "edr.process"),
                ("action", "process_start"),
                ("process", "ss"),
            ],
        ],
        expected_rules: &[],
        optional_rules: &[],
        known_extras: &[],
        notes: "No shipped rule watches these commands; the result shows whether the telemetry arrived.",
    },
    Test {
        id: "discovery-accounts",
        name: "Local account and group discovery",
        description: "Enumerates local users, groups and sessions to find accounts worth taking over.",
        platform: "linux",
        techniques: &[
            t("T1087.001", "discovery", "Account Discovery: Local Account"),
            t(
                "T1069.001",
                "discovery",
                "Permission Groups Discovery: Local Groups",
            ),
        ],
        requires: Requires {
            programs: &["getent", "who"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[
            run(&["getent", "passwd"]),
            run(&["getent", "group"]),
            run(&["who", "-a"]),
        ],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process", "getent"),
        ]],
        expected_rules: &[],
        optional_rules: &[],
        known_extras: &[],
        notes: "No shipped rule watches account enumeration; the result shows whether the telemetry arrived.",
    },
    Test {
        id: "port-scan-localhost",
        name: "Port scan of localhost",
        description: "Connects to ports 1 to 1024 on 127.0.0.1 from the agent itself, the pattern of a service scan, without a packet leaving the host.",
        platform: "linux",
        techniques: &[t("T1046", "discovery", "Network Service Discovery")],
        requires: Requires {
            programs: &[],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[Step::ConnectLoopback {
            first: 1,
            last: 1024,
        }],
        cleanup: &[],
        expected_events: &[],
        expected_rules: &[],
        optional_rules: &["port-scan"],
        known_extras: &[],
        notes: "The shipped port-scan rule reads firewall drops, and the agent does not report loopback connections, so a scan of localhost is expected to go unseen: this test documents that gap.",
    },
    Test {
        id: "cron-file",
        name: "Cron job file in /etc/cron.d",
        description: "Writes a cron file whose only job is scheduled for 31 February, so it never runs, and removes it again.",
        platform: "linux",
        techniques: &[t("T1053.003", "persistence", "Scheduled Task/Job: Cron")],
        requires: Requires {
            programs: &["tee", "rm"],
            paths: &["/etc/cron.d"],
            canary: false,
            network: false,
        },
        steps: &[write(
            &["tee", "/etc/cron.d/airgap-validate-{run}"],
            "# airgap-secops detection test {run}; its cleanup removes this file.\n# 31 February never comes, so the job below never runs.\n0 0 31 2 * root /bin/true\n",
        )],
        cleanup: &[run(&[
            "rm",
            "-f",
            "--",
            "/etc/cron.d/airgap-validate-{run}",
        ])],
        expected_events: &[&[
            ("kind", "edr.file"),
            ("action", "file_create"),
            ("file.path", "/etc/cron.d/airgap-validate-{run}"),
        ]],
        expected_rules: &["cron-or-timer-created"],
        optional_rules: &[],
        known_extras: &[],
        notes: "Needs /etc/cron.d in the policy's FIM paths (it is by default).",
    },
    Test {
        id: "systemd-service",
        name: "Systemd service unit created",
        description: "Writes a service unit that runs /bin/true into /etc/systemd/system without enabling, loading or starting it, and removes it again.",
        platform: "linux",
        techniques: &[t(
            "T1543.002",
            "persistence",
            "Create or Modify System Process: Systemd Service",
        )],
        requires: Requires {
            programs: &["tee", "rm"],
            paths: &["/etc/systemd/system"],
            canary: false,
            network: false,
        },
        steps: &[write(
            &["tee", "/etc/systemd/system/airgap-validate-{run}.service"],
            "# airgap-secops detection test {run}; never enabled or started, removed by its cleanup.\n[Unit]\nDescription=airgap-secops detection test {run}\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n",
        )],
        cleanup: &[run(&[
            "rm",
            "-f",
            "--",
            "/etc/systemd/system/airgap-validate-{run}.service",
        ])],
        expected_events: &[&[
            ("kind", "edr.file"),
            ("action", "file_create"),
            (
                "file.path",
                "/etc/systemd/system/airgap-validate-{run}.service",
            ),
        ]],
        expected_rules: &["edr-persistence-file"],
        optional_rules: &[],
        known_extras: &[],
        notes: "No daemon-reload is run, so systemd never reads the unit.",
    },
    Test {
        id: "systemd-timer",
        name: "Systemd timer unit created",
        description: "Writes a timer unit for 31 February into /etc/systemd/system without enabling it, and removes it again.",
        platform: "linux",
        techniques: &[t(
            "T1053.006",
            "persistence",
            "Scheduled Task/Job: Systemd Timers",
        )],
        requires: Requires {
            programs: &["tee", "rm"],
            paths: &["/etc/systemd/system"],
            canary: false,
            network: false,
        },
        steps: &[write(
            &["tee", "/etc/systemd/system/airgap-validate-{run}.timer"],
            "# airgap-secops detection test {run}; never enabled, removed by its cleanup.\n[Unit]\nDescription=airgap-secops detection test {run}\n\n[Timer]\nOnCalendar=*-02-31 00:00:00\n",
        )],
        cleanup: &[run(&[
            "rm",
            "-f",
            "--",
            "/etc/systemd/system/airgap-validate-{run}.timer",
        ])],
        expected_events: &[&[
            ("kind", "edr.file"),
            ("action", "file_create"),
            (
                "file.path",
                "/etc/systemd/system/airgap-validate-{run}.timer",
            ),
        ]],
        expected_rules: &["edr-systemd-timer-file"],
        optional_rules: &["cron-or-timer-created"],
        known_extras: &["edr-persistence-file"],
        notes: "edr-systemd-timer-file sees the timer file; edr-persistence-file also fires on the unit directory but names the service technique. cron-or-timer-created fires only when a timer is enabled, which this test never does.",
    },
    Test {
        id: "ssh-authorized-keys",
        name: "SSH authorized_keys file written",
        description: "Writes a file ending in authorized_keys into /root/.ssh that holds only a comment. sshd never reads it (it is not named authorized_keys), so no access is granted.",
        platform: "linux",
        techniques: &[t("T1098.004", "persistence", "SSH Authorized Keys")],
        requires: Requires {
            programs: &["tee", "rm"],
            paths: &["/root/.ssh"],
            canary: false,
            network: false,
        },
        steps: &[write(
            &["tee", "/root/.ssh/airgap-validate-{run}.authorized_keys"],
            "# airgap-secops detection test {run}: a comment, not a key; sshd never reads this file.\n",
        )],
        cleanup: &[run(&[
            "rm",
            "-f",
            "--",
            "/root/.ssh/airgap-validate-{run}.authorized_keys",
        ])],
        expected_events: &[&[
            ("kind", "edr.file"),
            ("action", "file_create"),
            (
                "file.path",
                "/root/.ssh/airgap-validate-{run}.authorized_keys",
            ),
        ]],
        expected_rules: &["ssh-authorized-keys-added"],
        optional_rules: &[],
        known_extras: &[],
        notes: "The real authorized_keys files are never touched. Skipped where /root/.ssh does not exist.",
    },
    Test {
        id: "download-exec-tmp",
        name: "Download to /tmp and run it",
        description: "Copies /usr/bin/true to /tmp with curl over a file:// URL (no network), marks it executable and runs it, as a dropper would.",
        platform: "linux",
        techniques: &[
            t("T1105", "command-and-control", "Ingress Tool Transfer"),
            t("T1059", "execution", "Command and Scripting Interpreter"),
        ],
        requires: Requires {
            programs: &["curl", "chmod", "rm"],
            paths: &["/usr/bin/true", "/tmp"],
            canary: false,
            network: false,
        },
        steps: &[
            run(&[
                "curl",
                "-sS",
                "--max-time",
                "10",
                "-o",
                "/tmp/airgap-validate-{run}.bin",
                "file:///usr/bin/true",
            ]),
            run(&["chmod", "0755", "/tmp/airgap-validate-{run}.bin"]),
            run_may_fail(&["/tmp/airgap-validate-{run}.bin"]),
        ],
        cleanup: &[run(&["rm", "-f", "--", "/tmp/airgap-validate-{run}.bin"])],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process.executable", "/tmp/airgap-validate-{run}.bin"),
        ]],
        expected_rules: &["edr-exec-from-tmp"],
        optional_rules: &[],
        known_extras: &[],
        notes: "Where /tmp is mounted noexec the run step fails and no process starts: that is the mount option working, and the result says so.",
    },
    Test {
        id: "download-pipe-shell",
        name: "Download piped into a shell",
        description: "Runs curl into sh the way install-by-pipe droppers do, but curl reads file:///dev/null, so the shell receives nothing and runs nothing.",
        platform: "linux",
        techniques: &[
            t("T1059.004", "execution", "Unix Shell"),
            t("T1105", "command-and-control", "Ingress Tool Transfer"),
        ],
        requires: Requires {
            programs: &["sh", "curl"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[run(&[
            "sh",
            "-c",
            "curl -sS --max-time 10 file:///dev/null | sh",
        ])],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process", "sh"),
            (
                "process.command_line",
                "sh -c curl -sS --max-time 10 file:///dev/null | sh",
            ),
        ]],
        expected_rules: &["curl-pipe-shell"],
        optional_rules: &[],
        known_extras: &[],
        notes: "",
    },
    Test {
        id: "reverse-shell-loopback",
        name: "Reverse shell shaped command to localhost",
        description: "Starts bash with the /dev/tcp redirect of a reverse shell, aimed at 127.0.0.1 port 9 (discard), which refuses or drops the connection; no shell is offered to anyone.",
        platform: "linux",
        techniques: &[
            t("T1059.004", "execution", "Unix Shell"),
            t(
                "T1095",
                "command-and-control",
                "Non-Application Layer Protocol",
            ),
        ],
        requires: Requires {
            programs: &["bash"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[run_may_fail(&["bash", "-c", ": </dev/tcp/127.0.0.1/9"])],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process", "bash"),
            ("process.command_line", "bash -c : </dev/tcp/127.0.0.1/9"),
        ]],
        expected_rules: &["edr-reverse-shell"],
        optional_rules: &[],
        known_extras: &[],
        notes: "The connection only opens the socket and closes it; ':' reads nothing and writes nothing.",
    },
    Test {
        id: "base64-decode",
        name: "Base64 decoded on the command line",
        description: "Decodes a base64 string in a pipeline, the way encoded payloads are smuggled past reviewers. The string decodes to the words 'airgap-secops test'.",
        platform: "linux",
        techniques: &[t(
            "T1027",
            "defense-evasion",
            "Obfuscated Files or Information",
        )],
        requires: Requires {
            programs: &["sh", "base64"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[run(&[
            "sh",
            "-c",
            "echo YWlyZ2FwLXNlY29wcyB0ZXN0 | base64 -d",
        ])],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process", "base64"),
            ("process.command_line", "base64 -d"),
        ]],
        expected_rules: &["base64-command-line"],
        optional_rules: &[],
        known_extras: &[],
        notes: "",
    },
    Test {
        id: "sudo-as-root",
        name: "Command run through sudo",
        description: "Runs id as root through sudo without a password prompt (the agent is already root), which logs a sudo session like an escalation does.",
        platform: "linux",
        techniques: &[t(
            "T1548.003",
            "privilege-escalation",
            "Sudo and Sudo Caching",
        )],
        requires: Requires {
            programs: &["sudo"],
            paths: &[],
            canary: false,
            network: false,
        },
        steps: &[run(&["sudo", "-n", "-u", "root", "--", "/usr/bin/id"])],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.auth"),
            ("action", "sudo"),
            ("sudo.target_user", "root"),
        ]],
        expected_rules: &[],
        optional_rules: &["sudo-root-new-user"],
        known_extras: &[],
        notes: "sudo-root-new-user fires only the first time a user reaches root in 30 days, so it is optional here; repeated escalation by a known user has no shipped rule.",
    },
    Test {
        id: "history-clear",
        name: "Shell history cleared",
        description: "Writes a decoy history file in /tmp and clears it with history -c and history -w, as an intruder wipes their tracks. Real history files are never touched.",
        platform: "linux",
        techniques: &[t(
            "T1070.003",
            "defense-evasion",
            "Indicator Removal: Clear Command History",
        )],
        requires: Requires {
            programs: &["tee", "bash", "rm"],
            paths: &["/tmp"],
            canary: false,
            network: false,
        },
        steps: &[
            write(
                &["tee", "/tmp/airgap-validate-{run}.history"],
                "echo airgap-secops decoy history {run}\n",
            ),
            run(&[
                "bash",
                "-c",
                "HISTFILE=/tmp/airgap-validate-{run}.history; history -c; history -w",
            ]),
        ],
        cleanup: &[run(&[
            "rm",
            "-f",
            "--",
            "/tmp/airgap-validate-{run}.history",
        ])],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process", "bash"),
            (
                "process.command_line",
                "bash -c HISTFILE=/tmp/airgap-validate-{run}.history; history -c; history -w",
            ),
        ]],
        expected_rules: &[],
        optional_rules: &[],
        known_extras: &[],
        notes: "No shipped rule watches history clearing; the result shows whether the telemetry arrived.",
    },
    Test {
        id: "canary-read",
        name: "Canary file opened",
        description: "Opens the first canary file of the agent's policy and reads nothing from it, as a process searching the disk would.",
        platform: "linux",
        techniques: &[t("T1083", "discovery", "File and Directory Discovery")],
        requires: Requires {
            programs: &["head"],
            paths: &[],
            canary: true,
            network: false,
        },
        steps: &[run(&["head", "-c", "0", "--", "{canary}"])],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.detection"),
            ("action", "detection"),
            ("detection.name", "canary"),
            ("file.path", "{canary}"),
        ]],
        expected_rules: &["edr-canary-touched"],
        optional_rules: &[],
        known_extras: &[],
        notes: "Skipped when the policy names no canary file.",
    },
    Test {
        id: "dns-test-domain",
        name: "Lookup of a random-looking test domain",
        description: "Resolves a random-looking name under the reserved .invalid top-level domain (RFC 6761), which no registry delegates, through the host's resolver.",
        platform: "linux",
        techniques: &[
            t(
                "T1071.004",
                "command-and-control",
                "Application Layer Protocol: DNS",
            ),
            t(
                "T1568.002",
                "command-and-control",
                "Dynamic Resolution: Domain Generation Algorithms",
            ),
        ],
        requires: Requires {
            programs: &["getent"],
            paths: &[],
            canary: false,
            network: true,
        },
        steps: &[run_may_fail(&[
            "getent",
            "ahosts",
            "q7x2k9z4m1p8w3.v{run}.invalid",
        ])],
        cleanup: &[],
        expected_events: &[&[
            ("kind", "edr.process"),
            ("action", "process_start"),
            ("process", "getent"),
        ]],
        expected_rules: &[],
        optional_rules: &["ndr-dns-new-domain-entropy", "dns-ioc-domain"],
        known_extras: &[],
        notes: "The query goes to the configured resolver, so the policy must set emulate.allow_network. The DNS rules fire only where a network sensor sees the query (and, for dns-ioc-domain, where the name is on an intel list).",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    fn all_steps(t: &Test) -> impl Iterator<Item = (bool, &Step)> {
        t.steps
            .iter()
            .map(|s| (false, s))
            .chain(t.cleanup.iter().map(|s| (true, s)))
    }

    #[test]
    fn ids_are_unique_tokens_and_sets_name_known_tests() {
        let mut ids: Vec<_> = LIBRARY.iter().map(|t| t.id).collect();
        assert!(ids.len() >= 15);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), LIBRARY.len());
        for t in LIBRARY {
            assert!(
                t.id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{}",
                t.id
            );
            assert!(!t.techniques.is_empty() && !t.steps.is_empty(), "{}", t.id);
            for tq in t.techniques {
                assert!(tq.id.starts_with('T') && !tq.name.is_empty());
            }
        }
        for (id, _, tests) in SETS {
            for t in *tests {
                assert!(get(t).is_some(), "set {id} names unknown test {t}");
            }
        }
        assert!(set("all").unwrap().len() >= 14);
        assert!(!set("all").unwrap().contains(&"dns-test-domain"));
        assert!(set("nope").is_none());
    }

    #[test]
    fn templates_use_only_known_variables_and_programs_are_declared() {
        for t in LIBRARY {
            for (_, s) in all_steps(t) {
                if let Step::Run { argv, stdin, .. } = s {
                    for a in argv.iter().chain(stdin.iter()) {
                        let rest = a.replace("{run}", "").replace("{canary}", "");
                        assert!(!rest.contains('{') && !rest.contains('}'), "{}: {a}", t.id);
                        assert!(
                            !a.contains("{canary}") || t.requires.canary,
                            "{} uses the canary without requiring one",
                            t.id
                        );
                    }
                    let prog = argv[0];
                    assert!(
                        prog.starts_with('/') || t.requires.programs.contains(&prog),
                        "{}: {prog} is not in requires.programs",
                        t.id
                    );
                }
            }
        }
    }

    #[test]
    fn nothing_destructive_and_every_file_made_is_removed_by_cleanup() {
        let destructive = [
            "dd",
            "mkfs",
            "shred",
            "wipefs",
            "truncate",
            "kill",
            "pkill",
            "killall",
            "reboot",
            "shutdown",
            "poweroff",
            "systemctl",
            "useradd",
            "userdel",
            "passwd",
            "iptables",
            "nft",
            "chown",
            "mv",
        ];
        for t in LIBRARY {
            for (in_cleanup, s) in all_steps(t) {
                let Step::Run { argv, .. } = s else { continue };
                assert!(!destructive.contains(&argv[0]), "{} runs {}", t.id, argv[0]);
                if argv[0] == "rm" {
                    assert!(in_cleanup, "{} removes something outside its cleanup", t.id);
                    assert_eq!(&argv[..3], &["rm", "-f", "--"], "{}", t.id);
                    assert!(
                        argv[3..]
                            .iter()
                            .all(|p| p.contains("airgap-validate-{run}")),
                        "{} removes a file it did not make",
                        t.id
                    );
                }
                // Files are written only by name with the run marker in it.
                if argv[0] == "tee" || argv.contains(&"-o") {
                    let target = if argv[0] == "tee" {
                        argv[1]
                    } else {
                        argv[argv.iter().position(|a| *a == "-o").unwrap() + 1]
                    };
                    assert!(
                        target.contains("airgap-validate-{run}"),
                        "{}: {target}",
                        t.id
                    );
                    assert!(
                        t.cleanup
                            .iter()
                            .any(|c| matches!(c, Step::Run { argv, .. } if argv.contains(&target))),
                        "{}: {target} is not removed by the cleanup",
                        t.id
                    );
                }
            }
        }
    }

    #[test]
    fn nothing_leaves_the_host_unless_the_test_says_so() {
        for t in LIBRARY {
            let text: String = all_steps(t)
                .filter_map(|(_, s)| match s {
                    Step::Run { argv, .. } => Some(argv.join(" ")),
                    Step::ConnectLoopback { .. } => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            for url in ["http://", "https://", "ftp://"] {
                assert!(!text.contains(url), "{} fetches {url}", t.id);
            }
            if text.contains("/dev/tcp/") || text.contains("/dev/udp/") {
                assert!(text.contains("/dev/tcp/127.0.0.1/"), "{}", t.id);
            }
            if t.id == "dns-test-domain" {
                assert!(t.requires.network && text.contains(".invalid"));
            } else {
                assert!(!t.requires.network, "{}", t.id);
            }
        }
    }

    #[test]
    fn variables_fill_and_markers_are_checked() {
        assert!(is_marker("abc123def456"));
        assert!(!is_marker("ABC123"));
        assert!(!is_marker("abc"));
        assert!(!is_marker("abc-123"));
        assert!(!is_marker(&"a".repeat(33)));
        assert!(is_canary_path("/srv/finance/passwords.xlsx"));
        assert!(!is_canary_path("relative"));
        assert!(!is_canary_path("/a/../etc/shadow"));
        assert!(!is_canary_path("/a\nb"));
        let v = Vars {
            run: "abc123",
            canary: Some("/srv/c.txt"),
        };
        let cron = get("cron-file").unwrap();
        assert_eq!(
            Test::argv(&cron.steps[0], &v).unwrap(),
            vec!["tee", "/etc/cron.d/airgap-validate-abc123"]
        );
        assert_eq!(
            cron.events(&v)[0]["file.path"],
            "/etc/cron.d/airgap-validate-abc123"
        );
        let canary = get("canary-read").unwrap();
        assert_eq!(
            Test::argv(&canary.steps[0], &v).unwrap(),
            vec!["head", "-c", "0", "--", "/srv/c.txt"]
        );
    }

    #[test]
    fn views_show_each_step_as_a_readable_line() {
        let v = get("download-pipe-shell").unwrap().view();
        assert_eq!(
            v["steps"][0]["line"],
            "sh -c 'curl -sS --max-time 10 file:///dev/null | sh'"
        );
        assert_eq!(v["expected_rules"][0], "curl-pipe-shell");
        assert_eq!(v["techniques"][0]["id"], "T1059.004");
        let p = get("port-scan-localhost").unwrap().view();
        assert_eq!(p["steps"][0]["kind"], "connect");
        assert_eq!(shell_line(&["echo", "it's"]), r"echo 'it'\''s'");
    }
}
