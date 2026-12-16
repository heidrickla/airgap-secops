use crate::*;
use rusqlite::Connection;
use secops_core::Event;
use secops_core::agent::{Action, CommandResult, EnrollRequest, Heartbeat, YaraRule};
use serde_json::json;
use std::sync::Mutex;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const T0: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

fn fleet() -> (Fleet, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = FleetConfig {
        files_dir: dir.path().join("files"),
        max_file_bytes: 1024,
        ..FleetConfig::default()
    };
    (
        Fleet::new(Connection::open_in_memory().unwrap(), cfg).unwrap(),
        dir,
    )
}

fn enroll(f: &Fleet, host: &str, machine: &str) -> (AuthedAgent, String) {
    let tok = f.create_token("lab", 24, 10, "admin", T0).unwrap();
    let r = f
        .enroll(
            &EnrollRequest {
                token: tok.token,
                hostname: host.into(),
                machine_id: machine.into(),
                os: "Arch Linux".into(),
                kernel: "6.12".into(),
                version: "0.1.0".into(),
            },
            Some("10.0.0.5"),
            T0,
        )
        .unwrap();
    let header = format!("Agent {}:{}", r.agent_id, r.secret);
    (f.authenticate(&header).unwrap(), header)
}

fn req(token: &str) -> EnrollRequest {
    EnrollRequest {
        token: token.into(),
        hostname: "web1".into(),
        machine_id: "m1".into(),
        os: "x".into(),
        kernel: "y".into(),
        version: "z".into(),
    }
}

#[test]
fn tokens_are_hashed_limited_in_uses_and_expire() {
    let (f, _d) = fleet();
    let t = f.create_token("two hosts", 1, 2, "admin", T0).unwrap();
    assert_eq!(t.token.len(), 64);
    let stored: String = f
        .db()
        .query_row("SELECT hash FROM edr_tokens", [], |r| r.get(0))
        .unwrap();
    assert_ne!(stored, t.token, "only the hash is stored");
    let mut r = req(&t.token);
    f.enroll(&r, None, T0).unwrap();
    r.machine_id = "m2".into();
    f.enroll(&r, None, T0).unwrap();
    r.machine_id = "m3".into();
    assert!(matches!(
        f.enroll(&r, None, T0),
        Err(EdrError::Unauthorized)
    ));
    let late = f.create_token("late", 1, 5, "admin", T0).unwrap();
    assert!(matches!(
        f.enroll(&req(&late.token), None, T0 + Duration::hours(2)),
        Err(EdrError::Unauthorized)
    ));
    let revoked = f.create_token("r", 1, 5, "admin", T0).unwrap();
    assert!(!f.revoke_token(&revoked.info.id, T0).unwrap().usable);
    assert!(f.enroll(&req(&revoked.token), None, T0).is_err());
    assert!(f.enroll(&req("not-a-token"), None, T0).is_err());
    assert!(f.create_token("x", 0, 1, "a", T0).is_err());
    assert_eq!(f.list_tokens(T0).unwrap().len(), 3);
}

#[test]
fn agents_authenticate_with_their_secret_only_and_reenroll_in_place() {
    let (f, _d) = fleet();
    let (a, header) = enroll(&f, "web1", "m1");
    assert_eq!(a.hostname, "web1");
    let (id, _) = header.trim_start_matches("Agent ").split_once(':').unwrap();
    assert!(f.authenticate(&format!("Agent {id}:wrong")).is_err());
    assert!(f.authenticate(&format!("Bearer {id}:x")).is_err());
    assert!(f.authenticate("Agent nobody:x").is_err());
    assert!(f.authenticate("Agent").is_err());
    let stored: String = f
        .db()
        .query_row("SELECT secret_hash FROM edr_agents", [], |r| r.get(0))
        .unwrap();
    assert!(!header.contains(&stored));
    // The same machine enrolling again keeps its id; the old secret stops working.
    let (b, _) = enroll(&f, "web1-renamed", "m1");
    assert_eq!(a.id, b.id);
    assert!(f.authenticate(&header).is_err());
    assert_eq!(f.list_agents(T0).unwrap().len(), 1);
    assert_eq!(f.agent(&a.id, T0).unwrap().hostname, "web1-renamed");
    f.revoke_agent(&a.id).unwrap();
    assert!(f.list_agents(T0).unwrap().is_empty());
}

#[test]
fn commands_flow_queued_sent_done_and_change_isolation() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "web1", "m1");
    let c = f
        .queue(
            &a.id,
            Action::Isolate { minutes: 60 },
            "alice",
            Some("inc-1"),
            T0,
        )
        .unwrap();
    assert_eq!(c.state, "queued");
    assert_eq!(c.args, json!({"minutes": 60}));
    let hb = Heartbeat {
        version: "0.1.0".into(),
        ..Default::default()
    };
    let (resp, back) = f.heartbeat(&a, &hb, None, T0).unwrap();
    assert!(back.is_none());
    assert_eq!(resp.commands.len(), 1);
    assert_eq!(resp.commands[0].action, Action::Isolate { minutes: 60 });
    assert!(
        f.heartbeat(&a, &hb, None, T0)
            .unwrap()
            .0
            .commands
            .is_empty(),
        "sent once"
    );
    let until = "2026-12-15T13:00:00Z";
    let (done, ev) = f
        .record_result(
            &a,
            &c.id,
            &CommandResult {
                status: "done".into(),
                output: json!({"until": until}),
            },
            T0,
        )
        .unwrap();
    assert_eq!(done.state, "done");
    assert_eq!(ev.kind, "edr.response");
    assert_eq!(ev.get("response.action").as_deref(), Some("isolate"));
    assert_eq!(ev.get("response.status").as_deref(), Some("done"));
    assert_eq!(ev.get("incident_id").as_deref(), Some("inc-1"));
    let info = f.agent(&a.id, T0).unwrap();
    assert!(info.isolated);
    assert_eq!(info.isolated_until, Some(datetime!(2026-12-15 13:00 UTC)));
    // A second result for the same command is refused.
    assert!(
        f.record_result(
            &a,
            &c.id,
            &CommandResult {
                status: "done".into(),
                output: json!(null)
            },
            T0
        )
        .is_err()
    );
    let r = f
        .queue(&a.id, Action::Release {}, "alice", None, T0)
        .unwrap();
    f.heartbeat(&a, &hb, None, T0).unwrap();
    f.record_result(
        &a,
        &r.id,
        &CommandResult {
            status: "done".into(),
            output: json!({}),
        },
        T0,
    )
    .unwrap();
    assert!(!f.agent(&a.id, T0).unwrap().isolated);
    assert_eq!(f.list_commands(Some(&a.id), 10).unwrap().len(), 2);
}

#[test]
fn an_agent_cannot_answer_or_upload_for_another_agents_command() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "web1", "m1");
    let (b, _) = enroll(&f, "web2", "m2");
    let c = f
        .queue(&a.id, Action::Triage {}, "alice", None, T0)
        .unwrap();
    let res = CommandResult {
        status: "done".into(),
        output: json!({}),
    };
    assert!(matches!(
        f.record_result(&b, &c.id, &res, T0),
        Err(EdrError::NotFound(_))
    ));
    assert!(f.attach_file(&b, &c.id, b"x", T0).is_err());
    assert!(
        f.attach_file(&a, &c.id, b"x", T0).is_err(),
        "not picked up yet"
    );
    f.heartbeat(&a, &Heartbeat::default(), None, T0).unwrap();
    let file = f.attach_file(&a, &c.id, b"bundle", T0).unwrap();
    assert_eq!(file.size, 6);
    assert!(
        f.attach_file(&a, &c.id, &[0u8; 2048], T0).is_err(),
        "size cap"
    );
    assert_eq!(f.command(&c.id).unwrap().file.unwrap().sha256, file.sha256);
    assert!(f.files.path(&file.sha256).is_some());
}

#[test]
fn bad_commands_are_refused_and_stale_ones_expire() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "web1", "m1");
    assert!(
        f.queue(&a.id, Action::Isolate { minutes: 0 }, "x", None, T0)
            .is_err()
    );
    assert!(f.queue("nobody", Action::Triage {}, "x", None, T0).is_err());
    let live = Action::Live {
        command: "rm".into(),
        arg: None,
    };
    assert!(matches!(
        f.queue(&a.id, live, "x", None, T0),
        Err(EdrError::Invalid(_))
    ));
    let ok = Action::Live {
        command: "ps".into(),
        arg: None,
    };
    f.queue(&a.id, ok, "x", None, T0).unwrap();
    f.queue(&a.id, Action::Inventory {}, "x", None, T0).unwrap();
    assert_eq!(f.expire_commands(T0 + Duration::minutes(30)).unwrap(), 0);
    assert_eq!(f.expire_commands(T0 + Duration::hours(2)).unwrap(), 2);
    let (resp, _) = f
        .heartbeat(&a, &Heartbeat::default(), None, T0 + Duration::hours(2))
        .unwrap();
    assert!(resp.commands.is_empty(), "expired commands are not sent");
}

#[test]
fn a_silent_agent_raises_one_offline_event_and_one_online_event() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "web1", "m1");
    assert!(
        f.check_offline(T0 + Duration::minutes(2))
            .unwrap()
            .is_empty()
    );
    let off = f.check_offline(T0 + Duration::minutes(4)).unwrap();
    assert_eq!(off.len(), 1);
    assert_eq!(off[0].kind, "edr.agent");
    assert_eq!(off[0].action.as_deref(), Some("agent_offline"));
    assert_eq!(off[0].host, "web1");
    assert_eq!(off[0].get("agent.id"), Some(a.id.clone()));
    assert!(
        f.check_offline(T0 + Duration::minutes(10))
            .unwrap()
            .is_empty(),
        "once"
    );
    assert!(!f.agent(&a.id, T0 + Duration::minutes(10)).unwrap().online);
    let (_, back) = f
        .heartbeat(&a, &Heartbeat::default(), None, T0 + Duration::minutes(11))
        .unwrap();
    assert_eq!(back.unwrap().action.as_deref(), Some("agent_online"));
    let (_, again) = f
        .heartbeat(&a, &Heartbeat::default(), None, T0 + Duration::minutes(12))
        .unwrap();
    assert!(again.is_none());
}

struct Rules(Mutex<Vec<YaraRule>>);
impl YaraRulesProvider for Rules {
    fn rules(&self) -> Vec<YaraRule> {
        self.0.lock().unwrap().clone()
    }
}

#[test]
fn policies_override_per_agent_and_versions_follow_what_is_served() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "web1", "m1");
    let (p0, v0) = f.effective_policy(&a.id).unwrap();
    assert_eq!(p0, secops_core::agent::Policy::default());
    let mut p = p0.clone();
    p.ransomware.kill = true;
    let view = f.put_policy(None, p.clone(), "admin", T0).unwrap();
    assert!(!view.is_override);
    let (_, v1) = f.effective_policy(&a.id).unwrap();
    assert_ne!(v0, v1);
    let mut own = p.clone();
    own.live.allowed = vec!["ps".into()];
    let ov = f.put_policy(Some(&a.id), own, "admin", T0).unwrap();
    assert!(ov.is_override);
    let (eff, v2) = f.effective_policy(&a.id).unwrap();
    assert_eq!(eff.live.allowed, vec!["ps".to_owned()]);
    assert_ne!(v1, v2);
    // Rules from the provider are served and change the version, but are never stored.
    let rules = std::sync::Arc::new(Rules(Mutex::new(vec![YaraRule {
        id: "r1".into(),
        name: "test".into(),
        source: "rule t { condition: true }".into(),
    }])));
    f.set_yara_provider(rules);
    let (eff, v3) = f.effective_policy(&a.id).unwrap();
    assert_eq!(eff.yara.rules.len(), 1);
    assert_ne!(v2, v3);
    let mut with_rules = eff.clone();
    with_rules.ransomware.min_files = 50;
    f.put_policy(Some(&a.id), with_rules, "admin", T0).unwrap();
    let stored: String = f
        .db()
        .query_row(
            "SELECT policy FROM edr_policies WHERE scope = ?1",
            [&a.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!stored.contains("condition: true"));
    f.delete_override(&a.id).unwrap();
    assert!(!f.policy_view(Some(&a.id)).unwrap().is_override);
    let mut bad = secops_core::agent::Policy::default();
    bad.fim.paths = vec!["relative".into()];
    assert!(f.put_policy(None, bad, "admin", T0).is_err());
}

struct Decoys;
impl DeceptionProvider for Decoys {
    fn for_agent(&self, agent_id: &str) -> secops_core::deception::Deception {
        let mut d = secops_core::deception::Deception::default();
        if !agent_id.is_empty() {
            d.enabled = true;
            d.listeners.push(secops_core::deception::Listener {
                id: format!("l-{agent_id}"),
                name: "decoy".into(),
                protocol: secops_core::deception::Protocol::Ssh,
                bind: "0.0.0.0".into(),
                port: 2222,
                banner: None,
                hostname: None,
            });
        }
        d
    }
}

#[test]
fn each_agent_is_served_its_own_decoys_and_they_are_never_stored() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "web1", "m1");
    let (b, _) = enroll(&f, "web2", "m2");
    let (p, v0) = f.effective_policy(&a.id).unwrap();
    assert!(!p.deception.enabled);
    f.set_deception_provider(std::sync::Arc::new(Decoys));
    let (pa, v1) = f.effective_policy(&a.id).unwrap();
    let (pb, _) = f.effective_policy(&b.id).unwrap();
    assert_ne!(
        v0, v1,
        "a new decoy changes the version, so the agent fetches it"
    );
    assert_eq!(pa.deception.listeners[0].id, format!("l-{}", a.id));
    assert_eq!(pb.deception.listeners[0].id, format!("l-{}", b.id));
    // Saving a served policy back stores no decoys.
    f.put_policy(Some(&a.id), pa, "admin", T0).unwrap();
    let stored: String = f
        .db()
        .query_row(
            "SELECT policy FROM edr_policies WHERE scope = ?1",
            [&a.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!stored.contains("l-"), "{stored}");
    assert!(f.effective_policy(&a.id).unwrap().0.deception.enabled);
}

fn proc_event(entity: &str, parent: Option<&str>, pid: u32, ppid: u32, name: &str) -> Event {
    let mut e = Event::new("agent", "web1", &format!("process_start {name}"));
    e.time = T0;
    e.kind = "edr.process".into();
    e.action = Some("process_start".into());
    e.process = Some(name.into());
    e.fields.insert("process.entity_id".into(), entity.into());
    if let Some(p) = parent {
        e.fields.insert("process.parent.entity_id".into(), p.into());
    }
    e.fields.insert("process.pid".into(), pid.to_string());
    e.fields.insert("process.ppid".into(), ppid.to_string());
    e.fields
        .insert("process.executable".into(), format!("/usr/bin/{name}"));
    e
}

fn net_event(entity: &str, cid: &str, dst: &str) -> Event {
    let mut e = Event::new("agent", "web1", "connect");
    e.time = T0;
    e.kind = "edr.network".into();
    e.action = Some("connection_open".into());
    e.dst_ip = Some(dst.into());
    e.fields.insert("process.entity_id".into(), entity.into());
    e.fields.insert("network.community_id".into(), cid.into());
    e.fields.insert("destination.port".into(), "443".into());
    e
}

/// init(1) -> sshd(400, under init) -> sshd(900) -> bash(901) -> curl(902), nc(903)
fn story(f: &Fleet) {
    let events = vec![
        proc_event("init", None, 1, 0, "systemd"),
        proc_event("sshd", Some("init"), 400, 1, "sshd"),
        proc_event("sess", Some("sshd"), 900, 400, "sshd"),
        proc_event("bash", Some("sess"), 901, 900, "bash"),
        proc_event("curl", Some("bash"), 902, 901, "curl"),
        proc_event("nc", Some("bash"), 903, 901, "nc"),
        net_event("curl", "1:aaa", "203.0.113.9"),
        net_event("nc", "1:bbb", "203.0.113.10"),
    ];
    assert_eq!(f.observe("ag", &events, T0).unwrap(), 8);
}

#[test]
fn the_storyline_root_is_the_session_not_init_or_the_ssh_listener() {
    let (f, _d) = fleet();
    story(&f);
    assert_eq!(f.storyline_root("nc").unwrap(), "sess");
    assert_eq!(f.storyline_root("bash").unwrap(), "sess");
    assert_eq!(f.storyline_root("unknown").unwrap(), "unknown");
    let t = f.tree("curl", TreeLimits::default()).unwrap();
    assert_eq!(t.root, "sess");
    let ids: Vec<&str> = t.processes.iter().map(|p| p.entity_id.as_str()).collect();
    for want in ["init", "sshd", "sess", "bash", "curl", "nc"] {
        assert!(ids.contains(&want), "{want} missing from {ids:?}");
    }
    assert_eq!(t.links.len(), 2);
    let g = t.graph();
    assert!(
        g["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == "net:1:aaa")
    );
    assert!(
        g["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["from"] == "bash" && e["to"] == "curl")
    );
    assert!(f.tree("nope", TreeLimits::default()).is_err());
}

#[test]
fn process_end_fills_in_without_losing_start_details() {
    let (f, _d) = fleet();
    story(&f);
    let mut end = Event::new("agent", "web1", "end");
    end.kind = "edr.process".into();
    end.action = Some("process_end".into());
    end.time = T0 + Duration::seconds(5);
    end.fields.insert("process.entity_id".into(), "curl".into());
    end.fields.insert("process.exit_code".into(), "7".into());
    f.observe("ag", &[end], T0).unwrap();
    let p = f.process("curl").unwrap().unwrap();
    assert_eq!(p.exit_code, Some(7));
    assert_eq!(p.end, Some(T0 + Duration::seconds(5)));
    assert_eq!(p.executable.as_deref(), Some("/usr/bin/curl"));
    assert_eq!(p.parent_entity_id.as_deref(), Some("bash"));
}

#[test]
fn correlation_gives_roots_and_community_ids_for_alert_events() {
    let (f, _d) = fleet();
    story(&f);
    let mut alert_ev = Event::new("agent", "web1", "x");
    alert_ev
        .fields
        .insert("process.entity_id".into(), "nc".into());
    let mut sensor = Event::new("sensor", "s1", "flow");
    sensor
        .fields
        .insert("network.community_id".into(), "1:zzz".into());
    let k = f.correlate(&[alert_ev, sensor]).unwrap();
    assert_eq!(k.roots, vec!["sess".to_owned()]);
    assert_eq!(
        k.community_ids,
        vec!["1:bbb".to_owned(), "1:zzz".to_owned()]
    );

    // The sensor's record of a flow an endpoint process made leads to that process's storyline.
    let mut seen = Event::new("sensor", "s1", "tls");
    seen.fields
        .insert("network.community_id".into(), "1:bbb".into());
    let k = f.correlate(&[seen]).unwrap();
    assert_eq!(k.roots, vec!["sess".to_owned()]);
    assert_eq!(
        f.linked_processes("network", "1:bbb", 4).unwrap(),
        vec!["nc".to_owned()]
    );
    assert!(
        f.linked_processes("network", "1:zzz", 4)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn links_are_capped_per_process_and_old_rows_are_pruned() {
    let (f, _d) = fleet();
    story(&f);
    let many: Vec<Event> = (0..100)
        .map(|i| net_event("curl", &format!("1:c{i}"), "198.51.100.1"))
        .collect();
    f.observe("ag", &many, T0).unwrap();
    let n: i64 = f
        .db()
        .query_row(
            "SELECT COUNT(*) FROM edr_proc_links WHERE entity_id = 'curl'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, crate::storyline::LINK_CAP);
    // A link already kept is still counted when the cap is reached.
    f.observe("ag", &[net_event("curl", "1:aaa", "203.0.113.9")], T0)
        .unwrap();
    let count: i64 = f
        .db()
        .query_row(
            "SELECT count FROM edr_proc_links WHERE key = '1:aaa'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
    let (p, l) = f.prune_storyline(T0 + Duration::days(8)).unwrap();
    assert_eq!(p, 6);
    assert!(l >= 65);
    assert!(f.process("curl").unwrap().is_none());
}

#[test]
fn the_process_cap_drops_the_least_recently_seen() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = FleetConfig {
        files_dir: dir.path().into(),
        storyline_max_procs: 3,
        ..FleetConfig::default()
    };
    let f = Fleet::new(Connection::open_in_memory().unwrap(), cfg).unwrap();
    for (i, id) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        f.observe(
            "ag",
            &[proc_event(id, None, 100 + i as u32, 1, "x")],
            T0 + Duration::seconds(i as i64),
        )
        .unwrap();
    }
    assert_eq!(f.prune_storyline(T0).unwrap().0, 2);
    assert!(f.process("a").unwrap().is_none());
    assert!(f.process("e").unwrap().is_some());
}

struct Seen(Mutex<Vec<(String, usize)>>);
impl InventoryObserver for Seen {
    fn inventory(&self, agent: &AgentInfo, packages: &[Package]) {
        self.0
            .lock()
            .unwrap()
            .push((agent.hostname.clone(), packages.len()));
    }
}

#[test]
fn inventory_results_are_kept_and_passed_to_the_observer() {
    let (f, _d) = fleet();
    let seen = std::sync::Arc::new(Seen(Mutex::new(Vec::new())));
    f.set_inventory_observer(seen.clone());
    let (a, _) = enroll(&f, "web1", "m1");
    let c = f
        .queue(&a.id, Action::Inventory {}, "alice", None, T0)
        .unwrap();
    f.heartbeat(&a, &Heartbeat::default(), None, T0).unwrap();
    let out = json!({"manager": "pacman", "packages": [{"name": "openssl", "version": "3.4.0-1"}, {"name": "bash", "version": "5.2"}]});
    f.record_result(
        &a,
        &c.id,
        &CommandResult {
            status: "done".into(),
            output: out,
        },
        T0,
    )
    .unwrap();
    let (when, pkgs) = f.inventory(&a.id).unwrap().unwrap();
    assert_eq!(when, T0);
    assert_eq!(pkgs[0].name, "openssl");
    assert_eq!(seen.0.lock().unwrap().as_slice(), &[("web1".to_owned(), 2)]);
}

#[test]
fn detection_tests_need_the_agents_own_policy_switch() {
    let (f, _d) = fleet();
    let (a, _) = enroll(&f, "lab1", "m-lab");
    let (b, _) = enroll(&f, "web1", "m-web");
    let emulate = |id: &str| Action::Emulate {
        test_id: id.into(),
        marker: "abc123def456".into(),
    };
    // Off by default: the default policy refuses every test.
    let r = f.queue(&a.id, emulate("cron-file"), "x", None, T0);
    assert!(matches!(r, Err(EdrError::Invalid(m)) if m.contains("emulate.enabled")));
    // An admin turns tests on for one agent and limits them to one test.
    let mut p = secops_core::agent::Policy::default();
    p.emulate.enabled = true;
    p.emulate.allowed = vec!["cron-file".into()];
    f.put_policy(Some(&a.id), p.clone(), "admin", T0).unwrap();
    f.queue(&a.id, emulate("cron-file"), "x", None, T0).unwrap();
    assert!(
        f.queue(&a.id, emulate("canary-read"), "x", None, T0)
            .is_err()
    );
    assert!(
        f.queue(&b.id, emulate("cron-file"), "x", None, T0).is_err(),
        "the other agent keeps the default policy"
    );
    p.emulate.allowed = vec!["bad id; rm".into()];
    assert!(f.put_policy(Some(&a.id), p, "admin", T0).is_err());
}

// --- Windows process trees ---------------------------------------------------

const SYSMON_1: &str = include_str!("../../secops-winlog/tests/fixtures/xml/sysmon-1.xml");
const SYSMON_3: &str = include_str!("../../secops-winlog/tests/fixtures/xml/sysmon-3.xml");
const SECURITY_4688: &str =
    include_str!("../../secops-winlog/tests/fixtures/xml/security-4688.xml");

/// An event log record as the Windows agent sends it, normalized as the
/// server's agent endpoint does.
fn winlog(xml: &str) -> Event {
    let mut e = secops_winlog::parse_xml(xml).unwrap().to_raw_event();
    e.host = "WS-FIN-07".into();
    assert!(secops_winlog::normalize(&mut e));
    e
}

/// Sysmon 1 for another process: the fixture's powershell.exe started by
/// WINWORD.EXE, rewritten as `image` (guid, pid) started by its parent.
fn sysmon_start(
    guid: &str,
    pid: u32,
    image: &str,
    parent_guid: &str,
    parent_pid: u32,
    parent_image: &str,
) -> Event {
    // The parent's values go in first: the child's may equal the fixture's parent.
    let xml = SYSMON_1
        .replace("{8a7c5d1e-1f00-6789-0900-000000002f00}", parent_guid)
        .replace(
            "<Data Name=\"ParentProcessId\">5124<",
            &format!("<Data Name=\"ParentProcessId\">{parent_pid}<"),
        )
        .replace(
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
            parent_image,
        )
        .replace("{8a7c5d1e-1f2b-6789-0a00-000000002f00}", guid)
        .replace(
            "<Data Name=\"ProcessId\">6812<",
            &format!("<Data Name=\"ProcessId\">{pid}<"),
        )
        .replace(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            image,
        );
    winlog(&xml)
}

const EXPLORER: &str = "{8a7c5d1e-0e00-6789-0400-000000002f00}";
const USERINIT: &str = "{8a7c5d1e-0d00-6789-0300-000000002f00}";
const WORD: &str = "{8a7c5d1e-1f00-6789-0900-000000002f00}";
const WORD_IMAGE: &str = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";
const EXPLORER_IMAGE: &str = "C:\\Windows\\explorer.exe";

#[test]
fn a_sysmon_tree_starts_its_story_below_explorer_and_groups_the_connection() {
    let (f, _d) = fleet();
    let events = vec![
        sysmon_start(
            EXPLORER,
            3900,
            EXPLORER_IMAGE,
            USERINIT,
            3800,
            "C:\\Windows\\System32\\userinit.exe",
        ),
        sysmon_start(WORD, 5124, WORD_IMAGE, EXPLORER, 3900, EXPLORER_IMAGE),
        winlog(SYSMON_1),
        winlog(SYSMON_3),
    ];
    assert_eq!(f.observe("ag-win", &events, T0).unwrap(), 4);
    let ps = "8a7c5d1e1f2b67890a00000000002f00";
    let word = secops_winlog::guid_entity_id(WORD).unwrap();
    // explorer.exe starts stories: the alert's story is Word's.
    assert_eq!(f.storyline_root(ps).unwrap(), word);
    let t = f.tree(ps, TreeLimits::default()).unwrap();
    let names: Vec<String> = t.processes.iter().map(ProcNode::short_name).collect();
    for want in ["explorer.exe", "WINWORD.EXE", "powershell.exe"] {
        assert!(
            names.iter().any(|n| n == want),
            "{want} missing from {names:?}"
        );
    }
    assert_eq!(
        t.links.len(),
        1,
        "the Sysmon 3 connection hangs off powershell"
    );
    // An alert on the PowerShell process joins the story and its connection.
    let mut alert = Event::new("sigma", "WS-FIN-07", "encoded PowerShell");
    alert.fields.insert("process.entity_id".into(), ps.into());
    let keys = f.correlate(&[alert]).unwrap();
    assert_eq!(keys.roots, std::slice::from_ref(&word));
    assert_eq!(keys.community_ids.len(), 1);
    assert!(keys.community_ids[0].starts_with("1:"));
}

/// Security 4688 for `image` (pid) started by `parent` (ppid), at `time`.
fn audit_start(pid: u32, image: &str, ppid: u32, parent: &str, time: &str) -> Event {
    let xml = SECURITY_4688
        .replace(">0x1a9c<", &format!(">{pid:#x}<"))
        .replace("<Data Name=\"ProcessId\">0x1404<", &format!("<Data Name=\"ProcessId\">{ppid:#x}<"))
        .replace(
            "<Data Name=\"NewProcessName\">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe<",
            &format!("<Data Name=\"NewProcessName\">{image}<"),
        )
        .replace(
            "<Data Name=\"ParentProcessName\">C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE<",
            &format!("<Data Name=\"ParentProcessName\">{parent}<"),
        )
        .replace("2026-12-15T09:14:03.5529871Z", time);
    winlog(&xml)
}

#[test]
fn audit_process_starts_find_their_parent_by_pid_and_time() {
    let (f, _d) = fleet();
    // Explorer started long before, reported in an earlier batch.
    let mut first = vec![audit_start(
        0xf00,
        EXPLORER_IMAGE,
        0xe00,
        "C:\\Windows\\System32\\userinit.exe",
        "2026-12-15T08:00:00Z",
    )];
    f.resolve_parents("ag-win", &mut first).unwrap();
    f.observe("ag-win", &first, T0).unwrap();
    let explorer = first[0].get("process.entity_id").unwrap();
    // Word and the PowerShell it started arrive together.
    let mut batch = vec![
        audit_start(
            0x1404,
            WORD_IMAGE,
            0xf00,
            EXPLORER_IMAGE,
            "2026-12-15T09:13:00Z",
        ),
        winlog(SECURITY_4688),
    ];
    assert_eq!(f.resolve_parents("ag-win", &mut batch).unwrap(), 2);
    let word = batch[0].get("process.entity_id").unwrap();
    assert_eq!(
        batch[0].get("process.parent.entity_id"),
        Some(explorer.clone())
    );
    assert_eq!(batch[1].get("process.parent.entity_id"), Some(word.clone()));
    f.observe("ag-win", &batch, T0).unwrap();
    let ps = batch[1].get("process.entity_id").unwrap();
    assert_eq!(f.storyline_root(&ps).unwrap(), word);
    // A pid reused after its process ended is not taken for the parent.
    let mut ended = audit_start(
        0x1404,
        WORD_IMAGE,
        0xf00,
        EXPLORER_IMAGE,
        "2026-12-15T09:13:00Z",
    );
    ended.action = Some("process_end".into());
    ended.time = datetime!(2026-12-15 09:20 UTC);
    f.observe("ag-win", &[ended], T0).unwrap();
    let mut late = vec![audit_start(
        0x2000,
        "C:\\Windows\\System32\\cmd.exe",
        0x1404,
        WORD_IMAGE,
        "2026-12-15T09:30:00Z",
    )];
    assert_eq!(f.resolve_parents("ag-win", &mut late).unwrap(), 0);
    // Another agent's pids are never used.
    let mut other = vec![audit_start(
        0x2001,
        "C:\\Windows\\System32\\cmd.exe",
        0xf00,
        EXPLORER_IMAGE,
        "2026-12-15T09:31:00Z",
    )];
    assert_eq!(f.resolve_parents("ag-other", &mut other).unwrap(), 0);
}
