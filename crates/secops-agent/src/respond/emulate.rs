//! Detection tests (`emulate`): one test of the secops-emulate library, run by
//! its id. The server sends the id and a run marker only; every argv comes
//! from the library compiled into this agent, runs without a shell the server
//! could write, and the test's cleanup runs whatever the steps did.

use std::io;
use std::time::Duration;

use secops_emulate::{Step, Test, Vars, is_canary_path, is_marker};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::respond::{Ctx, Outcome};

/// The directories the runner's PATH holds.
const PATH_DIRS: &[&str] = &["/usr/sbin", "/usr/bin", "/sbin", "/bin"];
/// Output kept per step: enough to see what happened, not a data channel.
const STEP_OUTPUT: usize = 2048;
const STEP_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(not(test))]
const CONNECT_TIMEOUT: Duration = Duration::from_millis(100);

fn now() -> String {
    crate::events::rfc3339(OffsetDateTime::now_utc())
}

fn cut(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.len().min(STEP_OUTPUT)]).into_owned()
}

/// Why the test cannot run on this host, if it cannot.
fn unmet(ctx: &Ctx<'_>, test: &Test, canary: Option<&str>) -> Option<String> {
    let fs = &ctx.table.fs;
    if test.requires.network && !ctx.policy.emulate.allow_network {
        return Some(
            "the test sends packets beyond loopback and the policy's emulate.allow_network is off"
                .into(),
        );
    }
    if test.requires.canary && canary.is_none() {
        return Some("the policy names no usable canary file".into());
    }
    let missing: Vec<&str> = test
        .requires
        .programs
        .iter()
        .copied()
        .filter(|p| {
            !PATH_DIRS
                .iter()
                .any(|d| fs.host_path(&format!("{d}/{p}")).exists())
        })
        .collect();
    if !missing.is_empty() {
        return Some(format!("not installed: {}", missing.join(", ")));
    }
    let absent: Vec<&str> = test
        .requires
        .paths
        .iter()
        .copied()
        .filter(|p| !fs.host_path(p).exists())
        .collect();
    if !absent.is_empty() {
        return Some(format!("missing on this host: {}", absent.join(", ")));
    }
    None
}

fn run_step(ctx: &Ctx<'_>, step: &Step, vars: &Vars<'_>) -> (bool, Value) {
    match step {
        Step::Run {
            argv,
            stdin,
            may_fail,
        } => {
            let argv: Vec<String> = argv.iter().map(|a| vars.fill(a)).collect();
            let input = stdin.map(|s| vars.fill(s));
            let line = secops_emulate::shell_line(&argv);
            match ctx
                .runner
                .run(&argv, input.as_deref().map(str::as_bytes), STEP_TIMEOUT)
            {
                Ok(o) => {
                    let ok = o.code == Some(0) && !o.timed_out;
                    (
                        ok || *may_fail,
                        json!({
                            "line": line,
                            "exit_code": o.code,
                            "timed_out": o.timed_out,
                            "may_fail": may_fail,
                            "stdout": cut(&o.stdout),
                            "stderr": cut(&o.stderr),
                        }),
                    )
                }
                Err(e) => (
                    *may_fail,
                    json!({"line": line, "may_fail": may_fail, "error": e.to_string()}),
                ),
            }
        }
        Step::ConnectLoopback { first, last } => {
            let mut open = Vec::new();
            for port in *first..=*last {
                if connect_loopback(port) {
                    open.push(port);
                }
            }
            (
                true,
                json!({
                    "line": format!("connect to 127.0.0.1 ports {first}-{last}"),
                    "tried": u32::from(*last) - u32::from(*first) + 1,
                    "open": open,
                }),
            )
        }
    }
}

/// Opens and closes one TCP connection to 127.0.0.1; true when it was accepted.
#[cfg(not(test))]
fn connect_loopback(port: u16) -> bool {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_ok()
}

/// Tests must not knock on the build host's own services.
#[cfg(test)]
fn connect_loopback(port: u16) -> bool {
    tests::CONNECTED.with(|c| c.borrow_mut().push(port));
    port == 22
}

pub fn emulate(ctx: &mut Ctx<'_>, test_id: &str, marker: &str) -> io::Result<Outcome> {
    let policy = &ctx.policy.emulate;
    if !policy.enabled {
        return Ok(Outcome::failed(
            "detection tests are off in this agent's policy",
        ));
    }
    if !policy.permits(test_id) {
        return Ok(Outcome::failed(format!(
            "detection test {test_id} is not allowed by this agent's policy"
        )));
    }
    let Some(test) = secops_emulate::get(test_id) else {
        return Ok(Outcome::failed(format!(
            "{test_id} is not a detection test this agent knows"
        )));
    };
    if !is_marker(marker) {
        return Ok(Outcome::failed("the run marker is not valid"));
    }
    let canary = ctx
        .policy
        .canary
        .paths
        .iter()
        .find(|p| is_canary_path(p))
        .cloned();
    let vars = Vars {
        run: marker,
        canary: canary.as_deref(),
    };
    if let Some(reason) = unmet(ctx, test, canary.as_deref()) {
        return Ok(Outcome::done(json!({
            "test_id": test_id,
            "marker": marker,
            "skipped": reason,
        })));
    }
    let started = now();
    let mut steps = Vec::new();
    let mut error = None;
    for (i, step) in test.steps.iter().enumerate() {
        let (ok, record) = run_step(ctx, step, &vars);
        steps.push(record);
        if !ok {
            error = Some(format!("step {} failed; the rest were not run", i + 1));
            break;
        }
    }
    let finished = now();
    let mut cleanup = Vec::new();
    for step in test.cleanup {
        let (ok, record) = run_step(ctx, step, &vars);
        cleanup.push(record);
        if !ok && error.is_none() {
            error = Some("the cleanup failed; check the host for airgap-validate files".into());
        }
    }
    let mut out = json!({
        "test_id": test_id,
        "marker": marker,
        "started": started,
        "finished": finished,
        "steps": steps,
        "cleanup": cleanup,
    });
    let ok = error.is_none();
    if let Some(e) = error {
        out["error"] = Value::String(e);
    }
    let mut o = Outcome::done(out);
    o.ok = ok;
    Ok(o)
}

#[cfg(test)]
mod tests {
    use crate::respond::RunOutput;
    use crate::respond::tests::{Harness, ok_output};
    use secops_core::agent::Action;
    use std::cell::RefCell;

    thread_local! {
        pub static CONNECTED: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
    }

    fn emulate(id: &str) -> Action {
        Action::Emulate {
            test_id: id.into(),
            marker: "abc123def456".into(),
        }
    }

    /// The programs and paths the tests need, under the fake root.
    fn install(h: &Harness, programs: &[&str], dirs: &[&str]) {
        let root = h.fake.root();
        for p in programs {
            let path = root.join("usr/bin").join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        for d in dirs {
            std::fs::create_dir_all(root.join(d.trim_start_matches('/'))).unwrap();
        }
    }

    #[test]
    fn tests_are_refused_until_the_policy_turns_them_on() {
        let mut h = Harness::new();
        let o = h.run(emulate("cron-file"));
        assert!(!o.ok && o.output["error"].as_str().unwrap().contains("off"));
        h.policy.emulate.enabled = true;
        h.policy.emulate.allowed = vec!["canary-read".into()];
        let o = h.run(emulate("cron-file"));
        assert!(!o.ok && o.output["error"].as_str().unwrap().contains("not allowed"));
        h.policy.emulate.allowed.clear();
        let o = h.run(emulate("format-disk"));
        assert!(
            !o.ok
                && o.output["error"]
                    .as_str()
                    .unwrap()
                    .contains("not a detection test")
        );
        assert!(h.runner.calls.lock().unwrap().is_empty(), "nothing ran");
    }

    #[test]
    fn a_test_runs_its_fixed_argv_with_the_marker_then_its_cleanup() {
        let mut h = Harness::new();
        h.policy.emulate.enabled = true;
        install(&h, &["tee", "rm"], &["/etc/cron.d"]);
        let o = h.run(emulate("cron-file"));
        assert!(o.ok, "{}", o.output);
        let calls = h.runner.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].0,
            vec!["tee", "/etc/cron.d/airgap-validate-abc123def456"]
        );
        let written = String::from_utf8(calls[0].1.clone().unwrap()).unwrap();
        assert!(written.contains("abc123def456") && written.contains("0 0 31 2 *"));
        assert_eq!(
            calls[1].0,
            vec!["rm", "-f", "--", "/etc/cron.d/airgap-validate-abc123def456"]
        );
        assert!(o.output["started"].is_string() && o.output["finished"].is_string());
        assert_eq!(o.output["steps"][0]["exit_code"], 0);
    }

    #[test]
    fn a_failed_step_stops_the_test_but_the_cleanup_still_runs() {
        let mut h = Harness::new();
        h.policy.emulate.enabled = true;
        install(&h, &["curl", "chmod", "rm", "true"], &["/tmp"]);
        h.runner.answers = vec![(
            "curl",
            RunOutput {
                code: Some(37),
                stderr: b"curl: (37) Couldn't open file".to_vec(),
                ..Default::default()
            },
        )];
        let o = h.run(emulate("download-exec-tmp"));
        assert!(!o.ok);
        assert!(
            o.output["error"]
                .as_str()
                .unwrap()
                .contains("step 1 failed")
        );
        let calls = h.runner.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2, "curl, then straight to the cleanup");
        assert_eq!(calls[1].0[0], "rm");
    }

    #[test]
    fn a_step_that_may_fail_does_not_stop_the_test() {
        let mut h = Harness::new();
        h.policy.emulate.enabled = true;
        install(&h, &["bash"], &[]);
        h.runner.answers = vec![(
            "bash",
            RunOutput {
                code: Some(1),
                ..Default::default()
            },
        )];
        let o = h.run(emulate("reverse-shell-loopback"));
        assert!(o.ok, "{}", o.output);
        assert_eq!(o.output["steps"][0]["exit_code"], 1);
    }

    #[test]
    fn unmet_needs_skip_the_test_without_running_anything() {
        let mut h = Harness::new();
        h.policy.emulate.enabled = true;
        let o = h.run(emulate("cron-file"));
        assert!(o.ok);
        assert!(o.output["skipped"].as_str().unwrap().contains("tee"));
        let o = h.run(emulate("canary-read"));
        assert!(o.output["skipped"].as_str().unwrap().contains("canary"));
        let o = h.run(emulate("dns-test-domain"));
        assert!(
            o.output["skipped"]
                .as_str()
                .unwrap()
                .contains("allow_network")
        );
        install(&h, &["tee", "rm"], &[]);
        let o = h.run(emulate("ssh-authorized-keys"));
        assert!(o.output["skipped"].as_str().unwrap().contains("/root/.ssh"));
        assert!(h.runner.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn the_canary_comes_from_the_policy() {
        let mut h = Harness::new();
        h.policy.emulate.enabled = true;
        h.policy.canary.paths = vec!["relative/x".into(), "/srv/finance/passwords.xlsx".into()];
        install(&h, &["head"], &[]);
        h.runner.answers = vec![("head", ok_output(""))];
        let o = h.run(emulate("canary-read"));
        assert!(o.ok, "{}", o.output);
        let calls = h.runner.calls.lock().unwrap().clone();
        assert_eq!(
            calls[0].0,
            vec!["head", "-c", "0", "--", "/srv/finance/passwords.xlsx"]
        );
    }

    #[test]
    fn the_loopback_scan_connects_only_to_localhost() {
        let mut h = Harness::new();
        h.policy.emulate.enabled = true;
        let o = h.run(emulate("port-scan-localhost"));
        assert!(o.ok, "{}", o.output);
        assert_eq!(o.output["steps"][0]["tried"], 1024);
        assert_eq!(o.output["steps"][0]["open"], serde_json::json!([22]));
        let ports = CONNECTED.with(|c| c.borrow().clone());
        assert_eq!(ports, (1..=1024).collect::<Vec<u16>>());
        assert!(h.runner.calls.lock().unwrap().is_empty(), "no program runs");
    }
}
