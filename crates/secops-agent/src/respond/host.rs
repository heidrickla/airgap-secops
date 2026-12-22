//! Triage bundles, package inventory and live response.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::collect::expand_glob;
use crate::netlink::SockEntry;
use crate::proc::parse_passwd;
use crate::respond::{Ctx, OUTPUT_CAP, Outcome, RunOutput};
use secops_enroll::linux::os_release;

const FILE_CAP: u64 = 64 * 1024;

fn read_capped(path: &Path) -> Option<String> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(FILE_CAP)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Files matching host globs, as path and content, read under the fake root
/// in tests and `/` on a host.
fn files(ctx: &Ctx<'_>, patterns: &[&str]) -> Value {
    let root = ctx.table.fs.host_path("/");
    let mut out = serde_json::Map::new();
    for pat in patterns {
        let rooted = root.join(pat.trim_start_matches('/'));
        for p in expand_glob(&rooted.to_string_lossy()) {
            if p.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&p) {
                    let mut names: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
                    names.sort();
                    for f in names.into_iter().filter(|f| f.is_file()).take(200) {
                        if let Some(text) = read_capped(&f) {
                            out.insert(shown(&root, &f), Value::String(text));
                        }
                    }
                }
            } else if let Some(text) = read_capped(&p) {
                out.insert(shown(&root, &p), Value::String(text));
            }
        }
    }
    Value::Object(out)
}

fn shown(root: &Path, p: &Path) -> String {
    match p.strip_prefix(root) {
        Ok(rel) => format!("/{}", rel.display()),
        Err(_) => p.display().to_string(),
    }
}

fn text(o: &RunOutput) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn run_text(ctx: &Ctx<'_>, argv: &[&str]) -> Value {
    let argv: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    match ctx.runner.run(&argv, None, Duration::from_secs(30)) {
        Ok(o) if o.code == Some(0) => Value::String(text(&o)),
        Ok(o) => json!({"error": String::from_utf8_lossy(&o.stderr).trim(), "exit_code": o.code}),
        Err(e) => json!({"error": e.to_string()}),
    }
}

fn socket_json(s: &SockEntry, owners: &HashMap<u64, (u32, String)>) -> Value {
    let owner = owners.get(&s.inode);
    json!({
        "proto": if s.proto == 6 { "tcp" } else { "udp" },
        "state": s.state,
        "local": format!("{}:{}", s.local, s.local_port),
        "remote": format!("{}:{}", s.remote, s.remote_port),
        "uid": s.uid,
        "pid": owner.map(|o| o.0),
        "process": owner.map(|o| o.1.clone()),
    })
}

/// The triage bundle: what an analyst wants first from a suspect host.
pub fn triage(ctx: &mut Ctx<'_>) -> io::Result<Outcome> {
    let fs = ctx.table.fs.clone();
    let boot = fs.boot_time();
    let mut processes = Vec::new();
    let mut owners: HashMap<u64, (u32, String)> = HashMap::new();
    for pid in fs.pids() {
        let Some(st) = fs.stat(pid) else { continue };
        for inode in fs.socket_inodes(pid) {
            owners.entry(inode).or_insert((pid, st.comm.clone()));
        }
        processes.push(json!({
            "pid": pid,
            "ppid": st.ppid,
            "name": st.comm,
            "exe": fs.exe(pid),
            "cmdline": fs.cmdline(pid),
            "uid": fs.uid(pid),
            "start": crate::events::rfc3339(fs.start_time(st.start_ticks, boot)),
            "entity_id": ctx.table.entity_id(pid, st.start_ticks),
        }));
    }
    let socks = (ctx.sockets)().unwrap_or_default();
    let sockets: Vec<Value> = socks.iter().map(|s| socket_json(s, &owners)).collect();
    let listening: Vec<Value> = socks
        .iter()
        .filter(|s| s.is_listener())
        .map(|s| socket_json(s, &owners))
        .collect();
    let users = std::fs::read_to_string(fs.host_path("/etc/passwd"))
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let bundle = json!({
        "collected": crate::events::rfc3339(ctx.now),
        "processes": processes,
        "sockets": sockets,
        "listening": listening,
        "users": users,
        "sessions": run_text(ctx, &["who", "--ips"]),
        "last_logins": run_text(ctx, &["last", "-n", "50", "-F"]),
        "crontabs": files(ctx, &["/etc/crontab", "/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"]),
        "systemd_units": run_text(ctx, &["systemctl", "list-units", "--all", "--no-legend", "--plain", "--no-pager"]),
        "systemd_unit_files": files(ctx, &["/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/home/*/.config/systemd/user/*.service"]),
        "authorized_keys": files(ctx, &["/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"]),
        "ld_so_preload": files(ctx, &["/etc/ld.so.preload"]),
        "auth_log": run_text(ctx, &["journalctl", "-q", "--no-pager", "-o", "short-iso", "-n", "300", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]),
        "kernel_modules": fs.modules().into_iter().map(|(n, s)| json!({"name": n, "size": s})).collect::<Vec<_>>(),
    });
    let bytes = serde_json::to_vec_pretty(&bundle)?;
    let mut o = Outcome::done(json!({
        "processes": bundle["processes"].as_array().map_or(0, Vec::len),
        "sockets": sockets.len(),
        "listening": listening.len(),
        "users": bundle["users"].as_array().map_or(0, Vec::len),
        "size": bytes.len(),
    }));
    o.file = Some(bytes);
    Ok(o)
}

/// `pacman -Q`: `name version` per line.
pub fn parse_pacman(out: &str) -> Vec<Value> {
    out.lines()
        .filter_map(|l| {
            let (n, v) = l.trim().split_once(' ')?;
            Some(json!({"name": n, "version": v.trim()}))
        })
        .collect()
}

/// `dpkg-query -W -f '${Package}\t${Version}\t${Status}\n'`: installed only.
pub fn parse_dpkg(out: &str) -> Vec<Value> {
    out.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (n, v) = (f.next()?, f.next()?);
            let status = f.next().unwrap_or("install ok installed");
            (status.ends_with(" installed") && !n.is_empty())
                .then(|| json!({"name": n, "version": v}))
        })
        .collect()
}

/// Turns a package manager's output into `{name, version}` records.
type PackageParser = fn(&str) -> Vec<Value>;

pub fn inventory(ctx: &mut Ctx<'_>) -> io::Result<Outcome> {
    let release = os_release(
        &std::fs::read_to_string(ctx.table.fs.host_path("/etc/os-release")).unwrap_or_default(),
    );
    let family = format!(
        "{} {}",
        release.get("ID").map_or("", String::as_str),
        release.get("ID_LIKE").map_or("", String::as_str)
    );
    let (manager, argv, parse): (&str, Vec<&str>, PackageParser) =
        if family.split_whitespace().any(|w| w == "arch") {
            ("pacman", vec!["pacman", "-Q"], parse_pacman)
        } else if family
            .split_whitespace()
            .any(|w| w == "debian" || w == "ubuntu")
        {
            (
                "dpkg",
                vec![
                    "dpkg-query",
                    "-W",
                    "-f",
                    "${Package}\t${Version}\t${Status}\n",
                ],
                parse_dpkg,
            )
        } else {
            return Ok(Outcome::failed(format!(
                "no package manager known for this OS ({})",
                family.trim()
            )));
        };
    let argv: Vec<String> = argv.into_iter().map(str::to_owned).collect();
    // Package lists outgrow the output cap; read them whole.
    let out = ctx.runner.run(&argv, None, Duration::from_secs(120))?;
    if out.code != Some(0) {
        return Ok(Outcome::failed(format!(
            "{manager} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let packages = parse(&text(&out));
    Ok(Outcome::done(json!({
        "manager": manager,
        "os": release.get("PRETTY_NAME"),
        "os_id": release.get("ID"),
        "os_version": release.get("VERSION_ID"),
        "count": packages.len(),
        "packages": packages,
    })))
}

/// Live response: a name the server sends maps to a fixed argv here. An
/// argument, where a command takes one, fills one argv slot and was checked
/// to be a plain word that cannot be read as an option.
pub fn live_argv(command: &str, arg: Option<&str>) -> Option<Vec<String>> {
    let fixed: &[&str] = match command {
        "ps" => &["ps", "-eo", "pid,ppid,user,lstart,args", "--sort=pid"],
        "sockets" => &["ss", "-tunap"],
        "who" => &["who", "-a"],
        "last" => &["last", "-n", "50", "-F"],
        "uptime" => &["uptime"],
        "df" => &["df", "-hT"],
        "ip-addr" => &["ip", "addr"],
        "ip-route" => &["ip", "route"],
        "lsmod" => &["lsmod"],
        "failed-units" => &["systemctl", "--failed", "--no-pager", "--plain"],
        "unit-status" => &["systemctl", "status", "--no-pager", "--", "{}"],
        "unit-log" => &["journalctl", "--no-pager", "-n", "200", "-u", "{}"],
        "resolve" => &["getent", "ahosts", "{}"],
        "user-id" => &["id", "--", "{}"],
        _ => return None,
    };
    let takes = fixed.contains(&"{}");
    match (takes, arg) {
        (true, Some(a)) if secops_core::agent::is_token(a) => Some(
            fixed
                .iter()
                .map(|p| {
                    if *p == "{}" {
                        a.to_owned()
                    } else {
                        (*p).to_owned()
                    }
                })
                .collect(),
        ),
        (false, None) => Some(fixed.iter().map(|p| (*p).to_owned()).collect()),
        _ => None,
    }
}

pub fn live(ctx: &mut Ctx<'_>, command: &str, arg: Option<&str>) -> io::Result<Outcome> {
    if !ctx.policy.live.allowed.iter().any(|a| a == command) {
        return Ok(Outcome::failed(format!(
            "{command} is not allowed by this agent's policy"
        )));
    }
    let Some(argv) = live_argv(command, arg) else {
        return Ok(Outcome::failed(format!(
            "{command} is not a live command this agent knows, or its argument is missing or not allowed"
        )));
    };
    let out = ctx.runner.run(&argv, None, Duration::from_secs(30))?;
    let cut = |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(OUTPUT_CAP)]).into_owned();
    let mut o = Outcome::done(json!({
        "command": command,
        "argv": argv,
        "exit_code": out.code,
        "timed_out": out.timed_out,
        "stdout": cut(&out.stdout),
        "stderr": cut(&out.stderr),
    }));
    o.ok = out.code == Some(0) && !out.timed_out;
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::respond::tests::{Harness, ok_output};
    use secops_core::agent::Action;

    #[test]
    fn triage_bundles_processes_sockets_users_and_persistence() {
        let mut h = Harness::new();
        h.fake
            .add(300, 1, "/usr/sbin/sshd", &["sshd: alice"], 0, 300);
        h.fake.add_socket(300, 3, 4242);
        h.sockets = vec![SockEntry {
            proto: 6,
            state: crate::netlink::TCP_LISTEN,
            local: "0.0.0.0".parse().unwrap(),
            local_port: 22,
            remote: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
            uid: 0,
            inode: 4242,
        }];
        let root = h.fake.root().to_path_buf();
        std::fs::create_dir_all(root.join("etc/cron.d")).unwrap();
        std::fs::write(root.join("etc/cron.d/backdoor"), "* * * * * root /tmp/x\n").unwrap();
        std::fs::create_dir_all(root.join("home/alice/.ssh")).unwrap();
        std::fs::write(
            root.join("home/alice/.ssh/authorized_keys"),
            "ssh-ed25519 AAAA x\n",
        )
        .unwrap();
        std::fs::write(root.join("proc/modules"), "ext4 1000 1 - Live 0x0\n").unwrap();
        h.runner.answers = vec![("who", ok_output("alice pts/0 10.0.0.20\n"))];
        let o = h.run(Action::Triage {});
        assert!(o.ok, "{:?}", o.output);
        let b: Value = serde_json::from_slice(&o.file.unwrap()).unwrap();
        assert_eq!(b["processes"].as_array().unwrap().len(), 2);
        assert_eq!(b["listening"][0]["process"], "sshd");
        assert_eq!(b["listening"][0]["local"], "0.0.0.0:22");
        assert_eq!(b["users"][1]["name"], "www-data");
        assert_eq!(
            b["crontabs"]["/etc/cron.d/backdoor"],
            "* * * * * root /tmp/x\n"
        );
        assert!(b["authorized_keys"]["/home/alice/.ssh/authorized_keys"].is_string());
        assert_eq!(b["sessions"], "alice pts/0 10.0.0.20\n");
        assert_eq!(b["kernel_modules"][0]["name"], "ext4");
        assert_eq!(o.output["processes"], 2);
    }

    #[test]
    fn inventory_picks_the_package_manager_from_os_release() {
        let mut h = Harness::new();
        let root = h.fake.root().to_path_buf();
        std::fs::write(
            root.join("etc/os-release"),
            "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n",
        )
        .unwrap();
        h.runner.answers = vec![(
            "pacman -Q",
            ok_output("linux 6.12.1.arch1-1\nopenssh 9.9p1-2\n"),
        )];
        let o = h.run(Action::Inventory {});
        assert_eq!(o.output["manager"], "pacman");
        assert_eq!(
            o.output["packages"][1],
            json!({"name": "openssh", "version": "9.9p1-2"})
        );

        std::fs::write(root.join("etc/os-release"), "ID=ubuntu\nID_LIKE=debian\n").unwrap();
        h.runner.answers = vec![(
            "dpkg-query",
            ok_output(
                "openssl\t3.0.13-0ubuntu3.4\tinstall ok installed\nold\t1.0\tdeinstall ok config-files\n",
            ),
        )];
        let o = h.run(Action::Inventory {});
        assert_eq!(o.output["manager"], "dpkg");
        assert_eq!(o.output["count"], 1);
        assert_eq!(o.output["packages"][0]["name"], "openssl");

        std::fs::write(root.join("etc/os-release"), "ID=gentoo\n").unwrap();
        assert!(!h.run(Action::Inventory {}).ok);
    }

    #[test]
    fn live_runs_only_allowlisted_fixed_argv() {
        let mut h = Harness::new();
        h.runner.answers = vec![("uptime", ok_output(" 12:00 up 3 days\n"))];
        let o = h.run(Action::Live {
            command: "uptime".into(),
            arg: None,
        });
        assert!(o.ok);
        assert_eq!(o.output["stdout"], " 12:00 up 3 days\n");
        assert_eq!(o.output["argv"], json!(["uptime"]));
        // Allowed by the agent but not by this policy.
        let o = h.run(Action::Live {
            command: "unit-status".into(),
            arg: Some("nginx".into()),
        });
        assert!(o.output["error"].as_str().unwrap().contains("not allowed"));
        h.policy.live.allowed.push("unit-status".into());
        let o = h.run(Action::Live {
            command: "unit-status".into(),
            arg: Some("nginx.service".into()),
        });
        assert!(o.ok);
        assert_eq!(
            o.output["argv"],
            json!(["systemctl", "status", "--no-pager", "--", "nginx.service"])
        );
        // Arguments are words, never options or shell text.
        assert!(live_argv("unit-status", Some("-x")).is_none());
        assert!(live_argv("unit-status", None).is_none());
        assert!(live_argv("uptime", Some("x")).is_none());
        assert!(live_argv("bash", None).is_none());
        let o = h.run(Action::Live {
            command: "unit-status".into(),
            arg: Some("a;reboot".into()),
        });
        assert!(!o.ok, "refused by validation");
        let calls = h.runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "only the two valid commands ran");
    }
}
