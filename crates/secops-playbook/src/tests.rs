use crate::*;
use rusqlite::Connection;
use secops_core::{
    Alert, Entity, EntityKind, QueryEngine, QueryError, QueryResult, Severity, TimeRange,
};
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    init(&c).unwrap();
    c
}

#[test]
fn restart_only_settles_abandoned_runs_and_preserves_their_history() {
    let c = db();
    for (id, status, waiting) in [
        ("stale", "running", None),
        ("approval", "waiting_approval", Some("gate")),
        ("completed", "done", None),
        ("failed", "failed", None),
    ] {
        c.execute(
            "INSERT INTO pb_runs (id, playbook_id, playbook_name, definition, status, dry_run,
              started_by, started, vars, waiting_step) VALUES (?1,'test','test','{}',?2,0,'auto',1,'{}',?3)",
            rusqlite::params![id, status, waiting],
        ).unwrap();
    }
    let now = OffsetDateTime::now_utc();
    assert_eq!(mark_interrupted(&c, now).unwrap(), 1);
    assert_eq!(mark_interrupted(&c, now).unwrap(), 0);
    let (finished, reason): (i64, String) = c.query_row(
        "SELECT finished, error FROM pb_runs WHERE id='stale' AND status='failed' AND started=1 AND vars='{}'",
        [], |r| Ok((r.get(0)?, r.get(1)?))
    ).unwrap();
    assert_eq!(finished, now.unix_timestamp_nanos() as i64);
    assert!(reason.starts_with("Interrupted"));
    let kept: u32 = c
        .query_row(
            "SELECT count(*) FROM pb_runs WHERE error IS NULL AND finished IS NULL AND
           ((status='waiting_approval' AND waiting_step='gate') OR status IN ('failed','done'))",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 3);
}

// --- fakes -----------------------------------------------------------------

struct FakeEngine {
    fail: bool,
}

impl QueryEngine for FakeEngine {
    fn run(
        &self,
        query: &str,
        _r: TimeRange,
        _l: usize,
    ) -> std::result::Result<QueryResult, QueryError> {
        if self.fail {
            return Err(QueryError::Syntax {
                at: 3,
                message: "nope".into(),
            });
        }
        let mut row = secops_core::Row::new();
        row.insert("count".into(), 120.into());
        row.insert("users".into(), 4.into());
        let _ = query;
        Ok(QueryResult {
            columns: vec!["count".into(), "users".into()],
            rows: vec![row],
            matched: 120,
            ..Default::default()
        })
    }
}

#[derive(Default)]
struct Seen {
    timeline: Vec<(String, String, String, Value)>,
    updates: Vec<IncidentChange>,
    calls: Vec<(String, ConnectorCall)>,
}

struct FakeCtx {
    engine: FakeEngine,
    incident: Uuid,
    intel_hit: bool,
    seen: Mutex<Seen>,
}

impl FakeCtx {
    fn new(intel_hit: bool) -> Self {
        FakeCtx {
            engine: FakeEngine { fail: false },
            incident: Uuid::now_v7(),
            intel_hit,
            seen: Mutex::default(),
        }
    }
    fn calls(&self) -> Vec<(String, ConnectorCall)> {
        self.seen.lock().unwrap().calls.clone()
    }
    fn timeline_kinds(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .timeline
            .iter()
            .map(|t| t.0.clone())
            .collect()
    }
}

impl RunContext for FakeCtx {
    fn query_engine(&self) -> &dyn QueryEngine {
        &self.engine
    }
    fn incident(&self, id: Uuid) -> Option<Value> {
        (id == self.incident).then(|| {
            json!({"number": 7, "title": "Test incident", "entities": [{"kind": "host", "value": "web1"}]})
        })
    }
    fn update_incident(
        &self,
        _id: Uuid,
        change: &IncidentChange,
        _author: &str,
    ) -> std::result::Result<(), String> {
        self.seen.lock().unwrap().updates.push(change.clone());
        Ok(())
    }
    fn timeline(
        &self,
        _id: Uuid,
        kind: TimelineKind,
        author: &str,
        text: &str,
        data: Value,
    ) -> std::result::Result<(), String> {
        self.seen.lock().unwrap().timeline.push((
            kind.as_str().into(),
            author.into(),
            text.into(),
            data,
        ));
        Ok(())
    }
    fn enrich(&self, entity: &Entity) -> Enrichment {
        let hit = self.intel_hit && entity.kind == EntityKind::Ip;
        Enrichment {
            intel: if hit {
                vec![json!({"type": "ip", "value": entity.value})]
            } else {
                vec![]
            },
            asset: None,
        }
    }
    fn call_connector(
        &self,
        name: &str,
        call: &ConnectorCall,
    ) -> std::result::Result<Value, String> {
        self.seen
            .lock()
            .unwrap()
            .calls
            .push((name.into(), call.clone()));
        Ok(json!({"status": 200}))
    }
}

fn alert(rule: &str) -> Alert {
    Alert {
        id: Uuid::now_v7(),
        time: OffsetDateTime::now_utc(),
        rule_id: rule.into(),
        title: "t".into(),
        severity: Severity::Medium,
        risk: 10,
        techniques: vec![],
        entities: vec![
            Entity::new(EntityKind::Ip, "203.0.113.9"),
            Entity::new(EntityKind::User, "mallory"),
            Entity::new(EntityKind::Host, "web1"),
        ],
        event_ids: vec![],
        summary: "s".into(),
        server_name: None,
        incident_id: None,
    }
}

fn pb(yaml: &str) -> Playbook {
    Playbook::from_yaml(yaml).unwrap()
}

// --- model and graph -------------------------------------------------------

#[test]
fn shipped_playbooks_load_and_survive_a_yaml_round_trip() {
    let all = shipped();
    assert_eq!(all.len(), 6);
    let ids: Vec<_> = all.iter().map(|p| p.id.as_str()).collect();
    for want in [
        "brute-force-triage",
        "ioc-hit-enrichment",
        "risk-threshold-escalation",
        "new-admin-account-review",
        "endpoint-containment",
        "new-device-beaconing",
    ] {
        assert!(ids.contains(&want), "missing {want}");
    }
    for p in all {
        let back = Playbook::from_yaml(&p.to_yaml().unwrap()).unwrap();
        assert_eq!(back, p);
    }
}

#[test]
fn shipped_files_in_the_repo_directory_are_the_embedded_ones() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
    let n = std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "yaml")
        })
        .count();
    assert_eq!(n, shipped().len());
}

fn strip_positions(mut p: Playbook) -> Playbook {
    for s in &mut p.steps {
        s.x = None;
        s.y = None;
    }
    p
}

#[test]
fn yaml_to_graph_and_back_is_lossless() {
    for p in shipped() {
        let g = to_graph(&p);
        assert_eq!(g.nodes[0].kind, "trigger");
        assert_eq!(g.nodes.len(), p.steps.len() + 1);
        let back = from_graph(&p, &g).unwrap();
        assert_eq!(
            strip_positions(back.clone()),
            strip_positions(p.clone()),
            "{}",
            p.id
        );
        // And graph -> playbook -> graph is stable, positions included.
        assert_eq!(to_graph(&back), g);
        // The JSON form the UI exchanges also round trips.
        let j = serde_json::to_string(&g).unwrap();
        assert_eq!(serde_json::from_str::<Graph>(&j).unwrap(), g);
    }
}

#[test]
fn graph_labels_conditions_and_approvals_and_keeps_edited_positions() {
    let p = shipped()
        .into_iter()
        .find(|p| p.id == "brute-force-triage")
        .unwrap();
    let mut g = to_graph(&p);
    let labels = |from: &str| {
        g.edges
            .iter()
            .filter(|e| e.from == from)
            .map(|e| e.label.clone().unwrap_or_default())
            .collect::<Vec<_>>()
    };
    assert_eq!(labels("assess"), ["then", "else"]);
    assert_eq!(labels("approve_block"), ["", "rejected"]);
    assert_eq!(g.nodes[1].id, "failures");
    assert_eq!(g.nodes[1].config["query"], p.steps[0].kind_query());
    assert!(g.nodes[1].config.get("kind").is_none());
    // The builder moves a node and renames its label; both survive.
    let n = g.nodes.iter_mut().find(|n| n.id == "escalate").unwrap();
    n.x = 999.0;
    n.label = "Escalate it".into();
    let back = from_graph(&p, &g).unwrap();
    let s = back.step("escalate").unwrap();
    assert_eq!(
        (s.x, s.label.as_deref()),
        (Some(999.0), Some("Escalate it"))
    );
}

impl Step {
    fn kind_query(&self) -> Value {
        match &self.kind {
            StepKind::Query { query, .. } => json!(query),
            _ => Value::Null,
        }
    }
}

#[test]
fn graph_with_a_new_entry_node_reorders_and_a_bad_graph_is_refused() {
    let p = shipped()
        .into_iter()
        .find(|p| p.id == "ioc-hit-enrichment")
        .unwrap();
    let mut g = to_graph(&p);
    // Point the trigger at a different step; it becomes the first one.
    g.edges.iter_mut().find(|e| e.from == "trigger").unwrap().to = "unconfirmed_note".into();
    let back = from_graph(&p, &g).unwrap();
    assert_eq!(back.steps[0].id, "unconfirmed_note");
    // A dangling link fails validation.
    let mut g = to_graph(&p);
    g.edges.push(GraphEdge {
        from: "summary".into(),
        to: "ghost".into(),
        label: None,
    });
    assert!(from_graph(&p, &g).is_err());
    // Two plain links out of one node are ambiguous.
    let mut g = to_graph(&p);
    g.edges.push(GraphEdge {
        from: "lookup".into(),
        to: "raise".into(),
        label: None,
    });
    assert!(from_graph(&p, &g).is_err());
}

#[test]
fn validation_catches_duplicate_ids_and_dangling_links() {
    let dup = "id: a\nname: A\ntrigger: {type: manual}\nsteps:\n- {id: s, kind: note, text: x}\n- {id: s, kind: note, text: y}\n";
    assert!(Playbook::from_yaml(dup).is_err());
    let dangling = "id: a\nname: A\ntrigger: {type: manual}\nsteps:\n- {id: s, kind: note, text: x, next: zzz}\n";
    assert!(
        Playbook::from_yaml(dangling)
            .unwrap_err()
            .to_string()
            .contains("zzz")
    );
    let empty = "id: a\nname: A\ntrigger: {type: manual}\nsteps: []\n";
    assert!(Playbook::from_yaml(empty).is_err());
    let unknown_kind = "id: a\nname: A\ntrigger: {type: manual}\nsteps:\n- {id: s, kind: dance}\n";
    assert!(Playbook::from_yaml(unknown_kind).is_err());
}

#[test]
fn every_step_kind_parses() {
    let y = r#"
id: all
name: All kinds
trigger: {type: incident_opened}
steps:
- {id: a, kind: query, query: "x", next: b}
- {id: b, kind: enrich, next: c}
- {id: c, kind: condition, expr: "true", then: d, else: d}
- {id: d, kind: set, severity: low, status: triage, assignee: amy, title: T, add_tags: [x], next: e}
- {id: e, kind: note, text: hi, next: f}
- {id: f, kind: notify, connector: ha, message: m, next: g}
- {id: g, kind: http, connector: h, method: GET, path: /x, next: h}
- {id: h, kind: approve, prompt: ok, next: i}
- {id: i, kind: action, connector: u, action: block_client, params: {a: 1}, next: j}
- {id: j, kind: script, script: "1 + 1"}
"#;
    let p = pb(y);
    let kinds: Vec<_> = p.steps.iter().map(|s| s.kind.name()).collect();
    assert_eq!(
        kinds,
        [
            "query",
            "enrich",
            "condition",
            "set",
            "note",
            "notify",
            "http",
            "approve",
            "action",
            "script"
        ]
    );
}

#[test]
fn triggers_match_by_rule_id_or_minimum_severity() {
    let by_rule = Trigger::Alert {
        rule_ids: vec!["r1".into()],
        min_severity: None,
    };
    let by_sev = Trigger::Alert {
        rule_ids: vec![],
        min_severity: Some(Severity::High),
    };
    let none = Trigger::Alert {
        rule_ids: vec![],
        min_severity: None,
    };
    let mut a = alert("r1");
    assert!(by_rule.matches_alert(&a));
    assert!(!by_sev.matches_alert(&a));
    assert!(!none.matches_alert(&a));
    a.rule_id = "other".into();
    a.severity = Severity::Critical;
    assert!(!by_rule.matches_alert(&a));
    assert!(by_sev.matches_alert(&a));
    assert!(!Trigger::Manual.matches_alert(&a));
}

#[test]
fn ranges_parse() {
    assert_eq!(parse_range("-24h").unwrap(), time::Duration::hours(24));
    assert_eq!(parse_range("7d").unwrap(), time::Duration::days(7));
    assert_eq!(parse_range("-30m").unwrap(), time::Duration::minutes(30));
    assert!(parse_range("soon").is_err());
}

// --- script sandbox --------------------------------------------------------

#[test]
fn script_reads_variables_and_returns_json() {
    let vars =
        json!({"steps": {"q": {"rows": [{"count": 3}, {"count": 4}]}}, "alert": {"title": "x"}});
    let out = run_script(
        "let t = 0; for r in steps.q.rows { t += r.count; } #{ total: t, title: alert.title }",
        &vars,
        ScriptLimits::default(),
    )
    .unwrap();
    assert_eq!(out, json!({"total": 7, "title": "x"}));
    assert!(eval_condition("steps.q.rows.len() == 2", &vars, ScriptLimits::default()).unwrap());
    assert!(eval_condition("1 + 1", &vars, ScriptLimits::default()).is_err());
}

#[test]
fn an_infinite_loop_is_stopped_by_the_operation_limit() {
    let limits = ScriptLimits {
        max_operations: 10_000,
        timeout: Duration::from_secs(30),
    };
    let err = run_script("loop { }", &json!({}), limits).unwrap_err();
    assert!(err.to_lowercase().contains("operations"), "{err}");
    let err = run_script("let i = 0; while true { i += 1; }", &json!({}), limits).unwrap_err();
    assert!(err.to_lowercase().contains("operations"), "{err}");
}

#[test]
fn a_slow_script_is_stopped_by_the_time_limit() {
    let limits = ScriptLimits {
        max_operations: u64::MAX / 2,
        timeout: Duration::from_millis(150),
    };
    let start = std::time::Instant::now();
    let err = run_script("loop { }", &json!({}), limits).unwrap_err();
    assert!(err.contains("time limit"), "{err}");
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn scripts_have_no_file_network_module_or_eval_access() {
    let l = ScriptLimits::default();
    for src in [
        r#"open("/etc/passwd")"#,
        r#"read_file("/etc/passwd")"#,
        r#"import "/etc/passwd" as x; 1"#,
        r#"eval("1 + 1")"#,
        r#"http_get("http://127.0.0.1")"#,
    ] {
        assert!(
            run_script(src, &json!({}), l).is_err(),
            "{src} should not run"
        );
    }
    // Runaway recursion and memory are capped too.
    assert!(run_script("fn f(n) { f(n + 1) } f(0)", &json!({}), l).is_err());
    assert!(run_script(r#"let s = "x"; loop { s += s; }"#, &json!({}), l).is_err());
}

// --- templates --------------------------------------------------------------

#[test]
fn templates_read_paths_and_escape_query_values() {
    let vars = json!({"entities": {"ip": ["1.2.3.4"]}, "n": 5, "weird": "a\"b\\c"});
    assert_eq!(
        template::render("ip={{entities.ip.0}} n={{ n }} gone={{nope.x}}!", &vars),
        "ip=1.2.3.4 n=5 gone=!"
    );
    assert_eq!(
        template::render_query(r#"u="{{weird}}""#, &vars),
        r#"u="a\"b\\c""#
    );
    assert_eq!(
        template::render_value(&json!({"a": ["{{n}}"]}), &vars),
        json!({"a": ["5"]})
    );
    assert_eq!(template::render("open {{ brace", &vars), "open {{ brace");
}

// --- runner ----------------------------------------------------------------

#[test]
fn every_shipped_playbook_dry_runs_against_a_fake_context() {
    let rules = [
        ("brute-force-triage", "ssh-brute-force"),
        ("ioc-hit-enrichment", "ioc-ip-contact"),
        ("risk-threshold-escalation", "rba.threshold"),
        ("new-admin-account-review", "user-added-admin-group"),
        ("endpoint-containment", "edr-ransomware"),
        ("new-device-beaconing", "ndr.beacon"),
    ];
    for p in shipped() {
        let c = db();
        let ctx = FakeCtx::new(true);
        let rule = rules.iter().find(|r| r.0 == p.id).unwrap().1;
        let a = alert(rule);
        assert!(p.trigger.matches_alert(&a), "{} triggers on {rule}", p.id);
        let run = Runner::new(&c, &ctx)
            .start(&p, Some(ctx.incident), Some(&a), true, "amy")
            .unwrap();
        assert_eq!(run.status, RunStatus::Done, "{}: {:?}", p.id, run.error);
        assert!(run.dry_run && !run.steps.is_empty());
        assert!(
            run.steps.iter().all(|s| s.status == "done"),
            "{}: {:?}",
            p.id,
            run.steps
        );
        assert!(
            ctx.calls().is_empty(),
            "{} made a real call in a dry run",
            p.id
        );
        assert!(
            ctx.seen.lock().unwrap().updates.is_empty(),
            "{} changed the incident",
            p.id
        );
        // Every step wrote a playbook entry, plus the start and finish lines.
        let kinds = ctx.timeline_kinds();
        assert_eq!(kinds.len(), run.steps.len() + 2, "{}", p.id);
        assert!(kinds.iter().all(|k| k == "playbook"));
        let t = ctx.seen.lock().unwrap().timeline[1].clone();
        assert_eq!(t.1, format!("playbook:{}", p.id));
        assert!(t.2.starts_with("[dry run] Step"));
        assert_eq!(t.3["run_id"], json!(run.id));
    }
}

#[test]
fn a_dry_run_records_what_actions_notify_and_http_would_do() {
    let c = db();
    let ctx = FakeCtx::new(true);
    let p = pb(r#"
id: d
name: D
trigger: {type: manual}
steps:
- {id: n, kind: notify, connector: ha, message: "hi {{alert.title}}", next: h}
- {id: h, kind: http, connector: web, method: PUT, path: "/x/{{entities.ip.0}}", body: {k: "{{entities.user.0}}"}, next: a}
- {id: a, kind: action, connector: unifi, action: block_client, params: {ip: "{{entities.ip.0}}"}, next: s}
- {id: s, kind: set, severity: critical}
"#);
    let run = Runner::new(&c, &ctx)
        .start(&p, Some(ctx.incident), Some(&alert("x")), true, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::Done);
    assert!(ctx.calls().is_empty());
    let out = |i: usize| run.steps[i].output.clone();
    assert_eq!(out(0)["would_call"]["call"]["body"]["message"], "hi t");
    assert_eq!(out(1)["would_call"]["call"]["path"], "/x/203.0.113.9");
    assert_eq!(out(1)["would_call"]["call"]["body"]["k"], "mallory");
    assert_eq!(out(2)["would_call"]["call"]["action"], "block_client");
    assert_eq!(out(2)["would_call"]["call"]["body"]["ip"], "203.0.113.9");
    assert_eq!(out(3)["would_set"]["severity"], "critical");
    // The same playbook for real makes the calls and the change.
    let real = Runner::new(&c, &ctx)
        .start(&p, Some(ctx.incident), Some(&alert("x")), false, "amy")
        .unwrap();
    assert_eq!(real.status, RunStatus::Done);
    let calls = ctx.calls();
    assert_eq!(
        calls.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(),
        ["ha", "web", "unifi"]
    );
    assert_eq!(calls[0].1.operation, Operation::Notify);
    assert_eq!(calls[2].1.operation, Operation::Action);
    assert_eq!(
        ctx.seen.lock().unwrap().updates[0].severity,
        Some(Severity::Critical)
    );
}

const APPROVAL_PB: &str = r#"
id: ap
name: Approval
trigger: {type: manual}
steps:
- {id: first, kind: note, text: before, next: ask}
- {id: ask, kind: approve, prompt: "Block {{entities.ip.0}}?", on_reject: declined, next: act}
- {id: act, kind: action, connector: unifi, action: block_client, params: {ip: "{{entities.ip.0}}"}, next: after}
- {id: after, kind: note, text: after}
- {id: declined, kind: note, text: declined}
"#;

#[test]
fn review_keeps_the_alert_target_and_event_through_approval() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let runner = Runner::new(&c, &ctx);
    let p = shipped()
        .into_iter()
        .find(|p| p.id == "new-admin-account-review")
        .unwrap();
    let mut a = alert("new-user-account");
    a.title = "New local account".into();
    a.entities = vec![
        Entity::new(EntityKind::User, "service"),
        Entity::new(EntityKind::Host, "z-server"),
    ];
    let run = runner
        .start(&p, Some(ctx.incident), Some(&a), false, "amy")
        .unwrap();
    assert_eq!(
        run.prompt.as_deref(),
        Some("New local account. Disable service on z-server?")
    );
    assert!(ctx.calls().is_empty());
    let kept = runner
        .approve(run.id, false, "required service", "bob")
        .unwrap();
    assert_eq!(kept.steps.last().unwrap().name, "keep_note");
    assert!(ctx.calls().is_empty());
    a.rule_id = "user-added-admin-group".into();
    a.title = "Added to administrators".into();
    let run = runner
        .start(&p, Some(ctx.incident), Some(&a), false, "amy")
        .unwrap();
    assert_eq!(
        run.prompt.as_deref(),
        Some("Added to administrators. Disable service on z-server?")
    );
    runner.approve(run.id, true, "", "bob").unwrap();
    let calls = ctx.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1.body["host"], "z-server");
    assert_eq!(calls[0].1.body["user"], "service");
}

#[test]
fn review_requires_one_identifiable_account_and_host_on_the_alert() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let runner = Runner::new(&c, &ctx);
    let p = shipped()
        .into_iter()
        .find(|p| p.id == "new-admin-account-review")
        .unwrap();
    let u = Entity::new(EntityKind::User, "service");
    let h = Entity::new(EntityKind::Host, "soc");
    let mut a = alert("new-user-account");
    for entities in [
        vec![u.clone()],
        vec![h.clone()],
        vec![
            u.clone(),
            h.clone(),
            Entity::new(EntityKind::User, "second"),
        ],
        vec![
            u.clone(),
            h.clone(),
            Entity::new(EntityKind::Host, "second"),
        ],
    ] {
        a.entities = entities;
        let run = runner
            .start(&p, Some(ctx.incident), Some(&a), false, "amy")
            .unwrap();
        assert_eq!(run.status, RunStatus::Done, "{:?}", run.error);
        assert_eq!(run.steps.last().unwrap().name, "manual_review");
        assert!(run.prompt.is_none());
    }
    assert!(ctx.calls().is_empty());
    let manual = pb(
        "id: manual\nname: Manual\ntrigger: {type: manual}\nsteps:\n- {id: ask, kind: approve, prompt: '{{entities.host.0}}'}",
    );
    let run = runner
        .start(&manual, Some(ctx.incident), None, false, "amy")
        .unwrap();
    assert_eq!(run.prompt.as_deref(), Some("web1"));
    a.entities = vec![Entity::new(EntityKind::Host, "z-first"), h];
    let run = runner
        .start(&manual, Some(ctx.incident), Some(&a), false, "amy")
        .unwrap();
    assert_eq!(run.prompt.as_deref(), Some("z-first"));
}

#[test]
fn review_losing_a_concurrent_decision_never_runs_the_action() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let runner = Runner::new(&c, &ctx);
    let run = runner
        .start(
            &pb(APPROVAL_PB),
            Some(ctx.incident),
            Some(&alert("x")),
            false,
            "amy",
        )
        .unwrap();
    // A different analyst has already claimed this step but has yet to finish the run.
    c.execute(
        "UPDATE pb_steps SET status = 'rejected' WHERE run_id = ?1 AND step_id = 'ask'",
        [run.id.to_string()],
    )
    .unwrap();
    assert!(matches!(
        runner.approve(run.id, true, "", "bob"),
        Err(PlaybookError::NotWaiting)
    ));
    assert!(ctx.calls().is_empty());
}

#[test]
fn an_approve_step_pauses_the_run_and_approval_resumes_it() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = pb(APPROVAL_PB);
    let a = alert("x");
    let run = Runner::new(&c, &ctx)
        .start(&p, Some(ctx.incident), Some(&a), false, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::WaitingApproval);
    assert_eq!(run.waiting_step.as_deref(), Some("ask"));
    assert_eq!(run.prompt.as_deref(), Some("Block 203.0.113.9?"));
    assert_eq!(run.steps.len(), 2);
    assert_eq!(run.steps[1].status, "waiting_approval");
    assert!(ctx.calls().is_empty(), "nothing is blocked before approval");
    assert!(run.finished.is_none());

    // A fresh Runner over the same database picks the run up: state is in SQLite.
    let done = Runner::new(&c, &ctx)
        .approve(run.id, true, "looks right", "bob")
        .unwrap();
    assert_eq!(done.status, RunStatus::Done);
    assert!(done.finished.is_some() && done.waiting_step.is_none());
    let names: Vec<_> = done
        .steps
        .iter()
        .map(|s| (s.name.as_str(), s.status.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("first", "done"),
            ("ask", "approved"),
            ("act", "done"),
            ("after", "done")
        ]
    );
    assert_eq!(done.steps[1].output["by"], "bob");
    assert_eq!(done.steps[1].output["comment"], "looks right");
    let calls = ctx.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].1.body["ip"], "203.0.113.9",
        "variables survive the pause"
    );
    assert!(
        ctx.seen
            .lock()
            .unwrap()
            .timeline
            .iter()
            .any(|t| t.1 == "bob" && t.2.contains("Approved by bob"))
    );
    // It cannot be approved twice.
    assert!(matches!(
        Runner::new(&c, &ctx).approve(run.id, true, "", "bob"),
        Err(PlaybookError::NotWaiting)
    ));
    assert_eq!(get_run(&c, run.id).unwrap(), done);
}

#[test]
fn a_rejection_takes_the_reject_path_or_ends_the_run() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = pb(APPROVAL_PB);
    let run = Runner::new(&c, &ctx)
        .start(&p, Some(ctx.incident), Some(&alert("x")), false, "amy")
        .unwrap();
    let done = Runner::new(&c, &ctx)
        .approve(run.id, false, "no", "bob")
        .unwrap();
    assert_eq!(done.status, RunStatus::Done);
    let names: Vec<_> = done
        .steps
        .iter()
        .map(|s| (s.name.as_str(), s.status.as_str()))
        .collect();
    assert_eq!(
        names,
        [("first", "done"), ("ask", "rejected"), ("declined", "done")]
    );
    assert!(ctx.calls().is_empty());

    let no_path = pb(
        "id: n\nname: N\ntrigger: {type: manual}\nsteps:\n- {id: ask, kind: approve, prompt: p, next: x}\n- {id: x, kind: note, text: x}\n",
    );
    let run = Runner::new(&c, &ctx)
        .start(&no_path, Some(ctx.incident), None, false, "amy")
        .unwrap();
    let done = Runner::new(&c, &ctx)
        .approve(run.id, false, "", "bob")
        .unwrap();
    assert_eq!(done.status, RunStatus::Done);
    assert_eq!(done.steps.len(), 1);
}

#[test]
fn a_dry_run_passes_approvals_without_waiting() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let run = Runner::new(&c, &ctx)
        .start(
            &pb(APPROVAL_PB),
            Some(ctx.incident),
            Some(&alert("x")),
            true,
            "amy",
        )
        .unwrap();
    assert_eq!(run.status, RunStatus::Done);
    assert_eq!(run.steps[1].output["would_wait_for"], "Block 203.0.113.9?");
}

#[test]
fn a_failing_step_fails_the_run_and_says_why() {
    let c = db();
    let mut ctx = FakeCtx::new(false);
    ctx.engine.fail = true;
    let p = pb(
        "id: f\nname: F\ntrigger: {type: manual}\nsteps:\n- {id: q, kind: query, query: x, next: n}\n- {id: n, kind: note, text: never}\n",
    );
    let run = Runner::new(&c, &ctx)
        .start(&p, Some(ctx.incident), None, false, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.steps.len(), 1);
    assert_eq!(run.steps[0].status, "failed");
    assert!(run.error.as_deref().unwrap().contains("syntax error"));
    assert!(ctx.timeline_kinds().len() >= 2);
}

#[test]
fn a_looping_playbook_is_stopped() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = pb(
        "id: l\nname: L\ntrigger: {type: manual}\nsteps:\n- {id: a, kind: note, text: x, next: a}\n",
    );
    let run = Runner::new(&c, &ctx)
        .start(&p, None, None, false, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::Failed);
    assert_eq!(run.steps.len(), 100);
}

#[test]
fn script_output_feeds_a_later_condition_and_a_runaway_script_fails_the_step() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = pb(r#"
id: s
name: S
trigger: {type: manual}
steps:
- {id: calc, kind: script, script: "steps.q.rows[0].count * 2", next: gate}
- {id: gate, kind: condition, expr: "steps.calc > 200", then: big, else: small}
- {id: big, kind: note, text: "big {{steps.calc}}"}
- {id: small, kind: note, text: small}
"#);
    let p2 = Playbook {
        steps: [
            vec![Step {
                id: "q".into(),
                label: None,
                kind: StepKind::Query {
                    query: "x".into(),
                    range: None,
                    limit: None,
                },
                next: Some("calc".into()),
                x: None,
                y: None,
            }],
            p.steps.clone(),
        ]
        .concat(),
        ..p
    };
    let run = Runner::new(&c, &ctx)
        .start(&p2, Some(ctx.incident), None, false, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::Done, "{:?}", run.error);
    assert_eq!(run.steps.last().unwrap().name, "big");
    assert_eq!(run.steps[1].output, json!(240));

    let bad = pb(
        "id: b\nname: B\ntrigger: {type: manual}\nsteps:\n- {id: spin, kind: script, script: 'loop { }', next: n}\n- {id: n, kind: note, text: never}\n",
    );
    let tight = ScriptLimits {
        max_operations: 5_000,
        timeout: Duration::from_secs(30),
    };
    let run = Runner::new(&c, &ctx)
        .with_limits(tight)
        .start(&bad, None, None, false, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::Failed);
    assert!(run.error.as_deref().unwrap().contains("perations"));
}

#[test]
fn steps_that_need_an_incident_are_skipped_without_one() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = pb(
        "id: k\nname: K\ntrigger: {type: manual}\nsteps:\n- {id: n, kind: note, text: x, next: s}\n- {id: s, kind: set, severity: low}\n",
    );
    let run = Runner::new(&c, &ctx)
        .start(&p, None, None, false, "amy")
        .unwrap();
    assert_eq!(run.status, RunStatus::Done);
    assert!(run.steps.iter().all(|s| s.status == "skipped"));
    assert!(matches!(
        Runner::new(&c, &ctx).start(&p, Some(Uuid::now_v7()), None, false, "amy"),
        Err(PlaybookError::NotFound(_))
    ));
}

#[test]
fn query_steps_escape_placeholders_and_enrich_reports_hits() {
    let c = db();
    let ctx = FakeCtx::new(true);
    let mut a = alert("x");
    a.entities
        .push(Entity::new(EntityKind::User, "x\" | delete"));
    let p = pb(
        "id: q\nname: Q\ntrigger: {type: manual}\nsteps:\n- {id: u, kind: query, query: 'user=\"{{entities.user.1}}\"', next: e}\n- {id: e, kind: enrich, kinds: [ip]}\n",
    );
    let run = Runner::new(&c, &ctx)
        .start(&p, None, Some(&a), false, "amy")
        .unwrap();
    let q = run.steps[0].output["query"].as_str().unwrap();
    assert!(q.contains("\\\""), "{q}");
    assert_eq!(run.steps[0].output["count"], 1);
    assert_eq!(run.steps[1].output["hits"], 1);
    assert_eq!(run.steps[1].output["entities"].as_array().unwrap().len(), 1);
}

#[test]
fn runs_list_by_playbook_and_incident() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = pb("id: r\nname: R\ntrigger: {type: manual}\nsteps:\n- {id: n, kind: note, text: x}\n");
    for _ in 0..2 {
        Runner::new(&c, &ctx)
            .start(&p, Some(ctx.incident), None, false, "amy")
            .unwrap();
    }
    Runner::new(&c, &ctx)
        .start(&p, None, None, false, "amy")
        .unwrap();
    assert_eq!(list_runs(&c, None, None, 10).unwrap().len(), 3);
    assert_eq!(
        list_runs(&c, Some("r"), Some(ctx.incident), 10)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(list_runs(&c, Some("zzz"), None, 10).unwrap().len(), 0);
    let v = serde_json::to_value(&list_runs(&c, None, None, 1).unwrap()[0]).unwrap();
    for k in ["id", "playbook", "incident", "status", "steps"] {
        assert!(v.get(k).is_some(), "run lacks {k}");
    }
    assert_eq!(v["steps"][0]["name"], "n");
}

// --- store -----------------------------------------------------------------

#[test]
fn playbook_store_installs_shipped_once_and_finds_triggers() {
    let c = db();
    assert_eq!(install_shipped(&c).unwrap(), 6);
    assert_eq!(install_shipped(&c).unwrap(), 0);
    let hits = triggered_by_alert(&c, &alert("ssh-brute-force")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "brute-force-triage");
    set_enabled(&c, "brute-force-triage", false).unwrap();
    assert!(
        triggered_by_alert(&c, &alert("ssh-brute-force"))
            .unwrap()
            .is_empty()
    );
    assert!(triggered_on_incident_opened(&c).unwrap().is_empty());
    let list = list_playbooks(&c, OffsetDateTime::now_utc()).unwrap();
    assert_eq!(list.len(), 6);
    assert_eq!(list[0].runs_24h, 0);
    // An edit survives a reinstall.
    let mut p = get_playbook(&c, "ioc-hit-enrichment").unwrap();
    p.name = "Mine".into();
    save_playbook(&c, &p).unwrap();
    install_shipped(&c).unwrap();
    assert_eq!(get_playbook(&c, "ioc-hit-enrichment").unwrap().name, "Mine");
    delete_playbook(&c, "ioc-hit-enrichment").unwrap();
    assert!(get_playbook(&c, "ioc-hit-enrichment").is_err());
    assert!(save_playbook(&c, &Playbook { steps: vec![], ..p }).is_err());
}

#[test]
fn run_counts_show_in_the_playbook_list() {
    let c = db();
    let ctx = FakeCtx::new(false);
    install_shipped(&c).unwrap();
    let p = get_playbook(&c, "risk-threshold-escalation").unwrap();
    Runner::new(&c, &ctx)
        .start(
            &p,
            Some(ctx.incident),
            Some(&alert("rba.threshold")),
            true,
            "amy",
        )
        .unwrap();
    let list = list_playbooks(&c, OffsetDateTime::now_utc()).unwrap();
    assert_eq!(list.iter().find(|s| s.id == p.id).unwrap().runs_24h, 1);
}

// --- connectors -------------------------------------------------------------

#[test]
fn connector_listing_never_carries_the_secret_reference() {
    let c = db();
    put_connector(
        &c,
        &Connector {
            name: "ha".into(),
            kind: ConnectorKind::Webhook,
            base_url: "http://10.0.0.5/api/webhook/x".into(),
            secret_ref: Some("vault:ha-token".into()),
        },
    )
    .unwrap();
    let list = list_connectors(&c).unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].has_secret);
    let text = serde_json::to_string(&list).unwrap();
    assert!(!text.contains("vault:ha-token") && !text.contains("secret_ref"));
    // Even the full record does not serialize it.
    let full = get_connector(&c, "ha").unwrap();
    assert_eq!(full.secret_ref.as_deref(), Some("vault:ha-token"));
    assert!(!serde_json::to_string(&full).unwrap().contains("vault:"));
    // Updating without a new secret keeps the old reference.
    put_connector(
        &c,
        &Connector {
            secret_ref: None,
            base_url: "http://10.0.0.6/".into(),
            ..full
        },
    )
    .unwrap();
    assert_eq!(
        get_connector(&c, "ha").unwrap().secret_ref.as_deref(),
        Some("vault:ha-token")
    );
    delete_connector(&c, "ha").unwrap();
    assert!(get_connector(&c, "ha").is_err());
    assert!(
        put_connector(
            &c,
            &Connector {
                name: "".into(),
                kind: ConnectorKind::Http,
                base_url: "x".into(),
                secret_ref: None
            }
        )
        .is_err()
    );
}

fn conn(kind: ConnectorKind, url: &str, secret: Option<&str>) -> Connector {
    Connector {
        name: "c".into(),
        kind,
        base_url: url.into(),
        secret_ref: secret.map(str::to_owned),
    }
}

fn call(op: Operation) -> ConnectorCall {
    ConnectorCall {
        operation: op,
        action: Some("block_client".into()),
        method: None,
        path: Some("v1/x".into()),
        body: json!({"a": 1}),
    }
}

#[test]
fn unifi_and_ssh_command_report_not_configured() {
    let hub = ConnectorHub::new(Box::new(NoSecrets));
    for kind in [ConnectorKind::Unifi, ConnectorKind::SshCommand] {
        let err = hub
            .call(&conn(kind, "https://x", None), &call(Operation::Action))
            .unwrap_err();
        assert!(err.contains("not configured"), "{err}");
    }
    // A secret reference nothing can resolve is an error, not an unauthenticated call.
    let err = hub
        .call(
            &conn(ConnectorKind::Http, "http://127.0.0.1:1", Some("ref")),
            &call(Operation::Http),
        )
        .unwrap_err();
    assert!(err.contains("secret") && !err.contains("ref\""), "{err}");
}

struct OneSecret;
impl SecretResolver for OneSecret {
    fn resolve(&self, r: &str) -> Option<String> {
        (r == "tok").then(|| "s3cret".to_owned())
    }
}

/// Serves one HTTP request on localhost and returns what it received.
fn serve_once(status: &str) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let status = status.to_owned();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).unwrap();
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).to_string();
            if let Some(i) = text.find("\r\n\r\n") {
                let len = text
                    .to_lowercase()
                    .split("content-length: ")
                    .nth(1)
                    .and_then(|r| r.split("\r\n").next()?.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= i + 4 + len {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let body = r#"{"ok":true}"#;
        write!(s, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        String::from_utf8_lossy(&buf).to_string()
    });
    (url, h)
}

#[test]
fn webhook_and_http_connectors_post_json_with_a_bearer_secret() {
    let hub = ConnectorHub::new(Box::new(OneSecret));
    let (url, h) = serve_once("200 OK");
    let out = hub
        .call(
            &conn(ConnectorKind::Webhook, &url, Some("tok")),
            &call(Operation::Notify),
        )
        .unwrap();
    assert_eq!(out["status"], 200);
    assert_eq!(out["body"]["ok"], true);
    let req = h.join().unwrap();
    assert!(req.starts_with("POST / "), "{req}");
    assert!(req.to_lowercase().contains("authorization: bearer s3cret"));
    assert!(req.ends_with(r#"{"a":1}"#));

    let (url, h) = serve_once("200 OK");
    let mut c = call(Operation::Http);
    c.method = Some("put".into());
    hub.call(&conn(ConnectorKind::Http, &url, None), &c)
        .unwrap();
    let req = h.join().unwrap();
    assert!(req.starts_with("PUT /v1/x "), "{req}");
    assert!(!req.to_lowercase().contains("authorization"));

    let (url, h) = serve_once("500 Internal Server Error");
    let err = hub
        .call(
            &conn(ConnectorKind::Http, &url, None),
            &call(Operation::Http),
        )
        .unwrap_err();
    h.join().unwrap();
    assert!(err.contains("500"), "{err}");
}

#[test]
fn an_action_over_an_http_connector_posts_the_action_envelope() {
    let hub = ConnectorHub::new(Box::new(NoSecrets));
    let (url, h) = serve_once("200 OK");
    hub.call(
        &conn(ConnectorKind::Http, &url, None),
        &call(Operation::Action),
    )
    .unwrap();
    let req = h.join().unwrap();
    assert!(
        req.contains(r#""action":"block_client""#) && req.contains(r#""params":{"a":1}"#),
        "{req}"
    );
}

#[test]
fn endpoint_containment_isolates_and_collects_triage_only_after_approval() {
    let c = db();
    let ctx = FakeCtx::new(false);
    let p = shipped()
        .into_iter()
        .find(|p| p.id == "endpoint-containment")
        .unwrap();
    let mut a = alert("edr-reverse-shell");
    a.severity = Severity::Critical;
    assert!(p.trigger.matches_alert(&a));
    let run = Runner::new(&c, &ctx)
        .start(&p, Some(ctx.incident), Some(&a), false, "system")
        .unwrap();
    assert_eq!(run.status, RunStatus::WaitingApproval);
    assert!(
        ctx.calls().is_empty(),
        "nothing is isolated before approval"
    );
    let done = Runner::new(&c, &ctx)
        .approve(run.id, true, "", "bob")
        .unwrap();
    assert_eq!(done.status, RunStatus::Done);
    let calls = ctx.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "agent");
    assert_eq!(calls[0].1.action.as_deref(), Some("isolate_host"));
    assert_eq!(calls[0].1.body["host"], "web1");
    assert_eq!(calls[0].1.body["minutes"], 60);
    assert_eq!(calls[0].1.body["author"], "playbook:endpoint-containment");
    assert_eq!(calls[1].1.action.as_deref(), Some("collect_triage"));
    // Declined: no endpoint action at all.
    let ctx2 = FakeCtx::new(false);
    let run = Runner::new(&c, &ctx2)
        .start(&p, Some(ctx2.incident), Some(&a), false, "system")
        .unwrap();
    let no = Runner::new(&c, &ctx2)
        .approve(run.id, false, "", "bob")
        .unwrap();
    assert_eq!(no.status, RunStatus::Done);
    assert!(ctx2.calls().is_empty());
}
