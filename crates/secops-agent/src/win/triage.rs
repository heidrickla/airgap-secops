//! The Windows triage bundle: a zip with the event logs exported by
//! `wevtutil epl`, autoruns-style persistence (Run keys, services,
//! scheduled tasks, WMI subscriptions, startup folders, Winlogon and IFEO
//! hijacks), the process list with command lines, and network connections.

use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use super::inventory::Registry;
use super::respond::{Ctx, Outcome};
use super::runner::Runner;

/// Logs exported into the bundle, when the host has them.
pub const LOGS: &[&str] = &[
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
];

/// The Run-style keys under HKLM and each user hive.
pub const RUN_KEYS: &[&str] = &[
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
];

pub const SERVICES: &str = "HKLM\\SYSTEM\\CurrentControlSet\\Services";
pub const WINLOGON: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
pub const IFEO: &str =
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
pub const APPINIT: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";

fn hives(reg: &dyn Registry) -> Vec<String> {
    let mut v = vec!["HKLM".to_owned()];
    v.extend(
        reg.subkeys("HKU")
            .into_iter()
            .filter(|s| !s.ends_with("_Classes") && s != ".DEFAULT")
            .map(|s| format!("HKU\\{s}")),
    );
    v
}

/// Run keys, services with their image paths, Winlogon, IFEO debuggers
/// and AppInit DLLs, from the registry.
pub fn registry_persistence(reg: &dyn Registry) -> Value {
    let mut run = Vec::new();
    for hive in hives(reg) {
        for k in RUN_KEYS {
            let key = format!("{hive}\\{k}");
            for (name, value) in reg.values(&key) {
                run.push(json!({"key": key, "name": name, "value": value}));
            }
        }
    }
    let services: Vec<Value> = reg
        .subkeys(SERVICES)
        .into_iter()
        .filter_map(|s| {
            let key = format!("{SERVICES}\\{s}");
            let image = reg.value(&key, "ImagePath")?;
            Some(json!({
                "name": s,
                "image_path": image,
                "start": reg.value(&key, "Start"),
                "type": reg.value(&key, "Type"),
                "account": reg.value(&key, "ObjectName"),
                "display_name": reg.value(&key, "DisplayName"),
                "service_dll": reg.value(&format!("{key}\\Parameters"), "ServiceDll"),
            }))
        })
        .collect();
    let winlogon: Vec<Value> = ["Shell", "Userinit", "Taskman", "AppSetup"]
        .iter()
        .filter_map(|n| {
            reg.value(WINLOGON, n)
                .map(|v| json!({"name": n, "value": v}))
        })
        .collect();
    let ifeo: Vec<Value> = reg
        .subkeys(IFEO)
        .into_iter()
        .filter_map(|img| {
            let key = format!("{IFEO}\\{img}");
            let debugger = reg.value(&key, "Debugger");
            let silent = reg.value(
                &format!("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\{img}"),
                "MonitorProcess",
            );
            (debugger.is_some() || silent.is_some())
                .then(|| json!({"image": img, "debugger": debugger, "monitor_process": silent}))
        })
        .collect();
    json!({
        "run_keys": run,
        "services": services,
        "winlogon": winlogon,
        "ifeo": ifeo,
        "appinit_dlls": reg.value(APPINIT, "AppInit_DLLs").filter(|v| !v.is_empty()),
    })
}

/// Files in the machine's and each user's Startup folders.
pub fn startup_folders(system_drive: &Path) -> Vec<Value> {
    let mut dirs =
        vec![system_drive.join("ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp")];
    if let Ok(rd) = std::fs::read_dir(system_drive.join("Users")) {
        for u in rd.flatten() {
            dirs.push(
                u.path()
                    .join("AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            );
        }
    }
    let mut out = Vec::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for f in rd.flatten() {
            let meta = f.metadata().ok();
            out.push(json!({
                "path": f.path().to_string_lossy(),
                "size": meta.as_ref().map(std::fs::Metadata::len),
                "modified": meta
                    .and_then(|m| m.modified().ok())
                    .map(|t| super::rfc3339(time::OffsetDateTime::from(t))),
            }));
        }
    }
    out
}

/// `netstat -ano` lines as records.
pub fn parse_netstat(out: &str) -> Vec<Value> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            match f.as_slice() {
                [proto @ ("TCP" | "UDP"), local, remote, rest @ ..] => {
                    let (state, pid) = match (proto, rest) {
                        (&"TCP", [state, pid]) => (Some(*state), *pid),
                        (&"UDP", [pid]) => (None, *pid),
                        _ => return None,
                    };
                    Some(json!({
                        "protocol": proto.to_ascii_lowercase(),
                        "local": local,
                        "remote": remote,
                        "state": state,
                        "pid": pid.parse::<u32>().ok(),
                    }))
                }
                _ => None,
            }
        })
        .collect()
}

const PS_PROCESSES: &str = "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,@{n='CreationDate';e={$_.CreationDate.ToUniversalTime().ToString('o')}} | ConvertTo-Json -Compress";
const PS_WMI: &str = "$n='root\\subscription'; @{filters=@(Get-CimInstance -Namespace $n -ClassName __EventFilter | Select-Object Name,Query,QueryLanguage); consumers=@(Get-CimInstance -Namespace $n -ClassName __EventConsumer | Select-Object Name,CommandLineTemplate,ExecutablePath,ScriptText,ScriptingEngine,@{n='Class';e={$_.CimClass.CimClassName}}); bindings=@(Get-CimInstance -Namespace $n -ClassName __FilterToConsumerBinding | Select-Object @{n='Filter';e={[string]$_.Filter}},@{n='Consumer';e={[string]$_.Consumer}})} | ConvertTo-Json -Depth 4 -Compress";

fn argv(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn ps(script: &str) -> Vec<String> {
    argv(&[
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ])
}

/// Runs a tool and keeps its output, or the reason it has none.
fn text(runner: &dyn Runner, a: &[String], secs: u64) -> Result<String, String> {
    match runner.run(a, Duration::from_secs(secs)) {
        Ok(o) if o.ok() => Ok(o.text()),
        Ok(o) => Err(format!(
            "{} exited {:?}{}: {}",
            a[0],
            o.code,
            if o.timed_out { " (timed out)" } else { "" },
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("{} did not run: {e}", a[0])),
    }
}

fn json_or_text(r: Result<String, String>) -> Value {
    match r {
        Ok(t) => serde_json::from_str(t.trim()).unwrap_or(Value::String(t)),
        Err(e) => json!({"error": e}),
    }
}

/// A file name inside the zip for a log.
fn log_entry(channel: &str) -> String {
    format!("logs/{}.evtx", channel.replace(['/', '\\', ' '], "_"))
}

/// Exports each log with `wevtutil epl` into `tmp`; returns the files
/// made and the errors by log.
pub fn export_logs(runner: &dyn Runner, tmp: &Path) -> (Vec<(String, PathBuf)>, Vec<Value>) {
    let mut made = Vec::new();
    let mut errors = Vec::new();
    for (i, ch) in LOGS.iter().enumerate() {
        let out = tmp.join(format!("{i}.evtx"));
        let a = vec![
            "wevtutil.exe".to_owned(),
            "epl".into(),
            (*ch).to_owned(),
            out.to_string_lossy().into_owned(),
            "/ow:true".into(),
        ];
        match text(runner, &a, 300) {
            Ok(_) if out.exists() => made.push((log_entry(ch), out)),
            Ok(_) => errors.push(json!({"log": ch, "error": "wevtutil wrote no file"})),
            Err(e) => errors.push(json!({"log": ch, "error": e})),
        }
    }
    (made, errors)
}

/// Builds the zip from named entries.
pub fn zip(entries: &[(String, Vec<u8>)]) -> io::Result<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    for (name, data) in entries {
        w.start_file(name.as_str(), opts)
            .map_err(io::Error::other)?;
        w.write_all(data)?;
    }
    Ok(w.finish().map_err(io::Error::other)?.into_inner())
}

pub fn triage(ctx: &mut Ctx<'_>) -> io::Result<Outcome> {
    let tmp = ctx.state_dir.join("triage-tmp");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let (logs, log_errors) = export_logs(ctx.runner, &tmp);

    let processes: Vec<Value> = ctx
        .processes
        .list()
        .into_iter()
        .map(|p| {
            json!({"pid": p.pid, "ppid": p.ppid, "name": p.name, "exe": p.executable,
                   "start": super::rfc3339(p.created)})
        })
        .collect();
    let netstat = text(ctx.runner, &argv(&["netstat.exe", "-ano"]), 60);
    let connections = netstat.as_deref().map(parse_netstat).unwrap_or_default();
    let system_drive = PathBuf::from(format!(
        "{}\\",
        std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
    ));
    let persistence = json!({
        "registry": registry_persistence(ctx.registry),
        "startup_folders": startup_folders(&system_drive),
        "scheduled_tasks": text(ctx.runner, &argv(&["schtasks.exe", "/query", "/fo", "csv", "/v"]), 120)
            .unwrap_or_else(|e| e),
        "wmi_subscriptions": json_or_text(text(ctx.runner, &ps(PS_WMI), 120)),
    });
    let summary = json!({
        "collected": super::rfc3339(ctx.now),
        "os": super::inventory::os_info(ctx.registry).build,
        "processes": processes.len(),
        "connections": connections.len(),
        "logs": logs.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
        "log_errors": log_errors,
    });
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (
            "processes.json".into(),
            serde_json::to_vec_pretty(&processes)?,
        ),
        (
            "processes-cim.json".into(),
            serde_json::to_vec_pretty(&json_or_text(text(ctx.runner, &ps(PS_PROCESSES), 120)))?,
        ),
        (
            "network.json".into(),
            serde_json::to_vec_pretty(&connections)?,
        ),
        (
            "netstat.txt".into(),
            netstat.unwrap_or_else(|e| e).into_bytes(),
        ),
        (
            "persistence.json".into(),
            serde_json::to_vec_pretty(&persistence)?,
        ),
    ];
    let mut log_data: Vec<(String, Vec<u8>)> = logs
        .iter()
        .filter_map(|(n, p)| Some((n.clone(), std::fs::read(p).ok()?)))
        .collect();
    let _ = std::fs::remove_dir_all(&tmp);
    // Over the upload cap: the largest logs go first until it fits.
    let cap = ctx.policy.collect_max_bytes;
    let mut dropped = Vec::new();
    let bytes = loop {
        let mut all = entries.clone();
        let mut s = summary.clone();
        s["logs_dropped_for_size"] = json!(dropped);
        all.push(("summary.json".into(), serde_json::to_vec_pretty(&s)?));
        all.extend(log_data.iter().cloned());
        let z = zip(&all)?;
        if (z.len() as u64) <= cap || log_data.is_empty() {
            break z;
        }
        log_data.sort_by_key(|(_, d)| d.len());
        if let Some((n, _)) = log_data.pop() {
            dropped.push(n);
        }
    };
    entries.clear();
    let mut o = Outcome::done(json!({
        "format": "zip",
        "processes": processes.len(),
        "connections": connections.len(),
        "logs": logs.len() - dropped.len(),
        "logs_dropped_for_size": dropped,
        "log_errors": log_errors,
        "size": bytes.len(),
    }));
    o.file = Some(bytes);
    Ok(o)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::win::inventory::tests::sample;
    use crate::win::respond::tests::Harness;
    use crate::win::runner::fake::out;

    #[test]
    fn netstat_lines_become_records() {
        let t = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1012\r\n  TCP    10.0.0.5:50112         10.0.10.61:8443       ESTABLISHED     4120\r\n  UDP    0.0.0.0:5353           *:*                                    2200\r\n";
        let r = parse_netstat(t);
        assert_eq!(r.len(), 3);
        assert_eq!(r[1]["remote"], "10.0.10.61:8443");
        assert_eq!(r[1]["pid"], 4120);
        assert_eq!(r[2]["state"], Value::Null);
    }

    #[test]
    fn registry_persistence_finds_run_keys_services_and_hijacks() {
        let mut r = sample();
        r.key(
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            &[(
                "SecurityHealth",
                "%windir%\\system32\\SecurityHealthSystray.exe",
            )],
        );
        r.key(
            "HKU\\S-1-5-21-1-2-3-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            &[("updater", "C:\\Users\\amy\\AppData\\Local\\Temp\\upd.exe")],
        );
        r.key(
            &format!("{SERVICES}\\evilsvc"),
            &[
                ("ImagePath", "C:\\Users\\Public\\svc.exe"),
                ("Start", "2"),
                ("ObjectName", "LocalSystem"),
            ],
        );
        r.key(&format!("{SERVICES}\\NoImage"), &[]);
        r.key(&format!("{IFEO}\\sethc.exe"), &[("Debugger", "cmd.exe")]);
        r.key(&format!("{IFEO}\\notepad.exe"), &[]);
        r.key(
            WINLOGON,
            &[
                ("Shell", "explorer.exe"),
                ("Userinit", "C:\\Windows\\system32\\userinit.exe,"),
            ],
        );
        let p = registry_persistence(&r);
        assert_eq!(p["run_keys"].as_array().unwrap().len(), 2);
        assert_eq!(p["run_keys"][1]["name"], "updater");
        assert_eq!(p["services"].as_array().unwrap().len(), 1);
        assert_eq!(p["services"][0]["image_path"], "C:\\Users\\Public\\svc.exe");
        assert_eq!(p["ifeo"][0]["image"], "sethc.exe");
        assert_eq!(p["winlogon"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn triage_bundles_logs_persistence_processes_and_network_in_a_zip() {
        let mut h = Harness::new();
        h.registry = sample();
        h.procs.add(4120, "airgap-agent.exe", h.now);
        h.runner.answers.push((
            "netstat.exe",
            out("  TCP    10.0.0.5:50112   10.0.10.61:8443   ESTABLISHED   4120\r\n"),
        ));
        h.runner.answers.push((
            "powershell.exe -NoProfile -NonInteractive -Command Get-CimInstance Win32_Process",
            out("[{\"ProcessId\":4120,\"CommandLine\":\"airgap-agent.exe service\"}]"),
        ));
        h.runner.answers.push((
            "schtasks.exe",
            out("\"HostName\",\"TaskName\"\r\n\"WS\",\"\\\\Updater\"\r\n"),
        ));
        let wevt = Wevt(
            &h.runner,
            vec![("Security", b"ElfFile\0 security log".to_vec())],
        );
        let mut ctx = Ctx {
            policy: &h.policy,
            state_dir: h.state.path().to_path_buf(),
            runner: &wevt,
            processes: &h.procs,
            registry: &h.registry,
            ledger: &h.ledger,
            server: (vec![], 8443),
            own_pid: 1,
            own_exe: None,
            now: h.now,
        };
        let o = triage(&mut ctx).unwrap();
        assert!(o.ok, "{}", o.output);
        assert_eq!(o.output["format"], "zip");
        assert_eq!(o.output["logs"], 1);
        assert_eq!(
            o.output["log_errors"].as_array().unwrap().len(),
            LOGS.len() - 1
        );
        let mut z = zip::ZipArchive::new(Cursor::new(o.file.unwrap())).unwrap();
        let mut names: Vec<String> = (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().unwrap().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "logs/Security.evtx",
                "netstat.txt",
                "network.json",
                "persistence.json",
                "processes-cim.json",
                "processes.json",
                "summary.json"
            ]
        );
        let mut s = String::new();
        z.by_name("processes-cim.json")
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert!(s.contains("airgap-agent.exe service"));
        s.clear();
        z.by_name("persistence.json")
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert!(s.contains("Updater"));
        assert!(!h.state.path().join("triage-tmp").exists());
        let lines = h.runner.lines();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("wevtutil.exe epl Microsoft-Windows-Sysmon/Operational"))
        );
    }

    #[test]
    fn logs_are_dropped_largest_first_to_fit_the_cap() {
        let mut h = Harness::new();
        h.policy.collect_max_bytes = 100_000;
        let mut x: u64 = 9;
        let noise: Vec<u8> = (0..400_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let wevt = Wevt(
            &h.runner,
            vec![("Security", noise), ("System", b"ElfFile\0 small".to_vec())],
        );
        let mut ctx = Ctx {
            policy: &h.policy,
            state_dir: h.state.path().to_path_buf(),
            runner: &wevt,
            processes: &h.procs,
            registry: &h.registry,
            ledger: &h.ledger,
            server: (vec![], 8443),
            own_pid: 1,
            own_exe: None,
            now: h.now,
        };
        let o = triage(&mut ctx).unwrap();
        assert_eq!(o.output["logs"], 1);
        assert_eq!(o.output["logs_dropped_for_size"][0], "logs/Security.evtx");
        assert!(o.file.unwrap().len() <= 100_000);
    }

    /// wevtutil "exports" by writing the file it was asked for.
    struct Wevt<'a>(
        &'a crate::win::runner::fake::FakeRunner,
        Vec<(&'static str, Vec<u8>)>,
    );

    impl Runner for Wevt<'_> {
        fn run(&self, a: &[String], t: Duration) -> io::Result<crate::win::runner::RunOutput> {
            if a[0] == "wevtutil.exe"
                && let Some((_, data)) = self.1.iter().find(|(c, _)| *c == a[2])
            {
                std::fs::write(&a[3], data).unwrap();
            }
            self.0.run(a, t)
        }
    }
}
