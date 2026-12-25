//! The `email` step: rendered from the run, handed to the server's outbox,
//! recorded but not sent in a dry run.

use crate::*;
use rusqlite::Connection;
use secops_core::{
    Alert, Entity, EntityKind, QueryEngine, QueryError, QueryResult, Severity, TimeRange,
};
use serde_json::{Value, json};
use std::sync::Mutex;
use time::OffsetDateTime;
use uuid::Uuid;

struct NoQuery;

impl QueryEngine for NoQuery {
    fn run(
        &self,
        _q: &str,
        _r: TimeRange,
        _l: usize,
    ) -> std::result::Result<QueryResult, QueryError> {
        Ok(QueryResult::default())
    }
}

#[derive(Default)]
struct MailCtx {
    mails: Mutex<Vec<EmailRequest>>,
    refuse: bool,
}

impl RunContext for MailCtx {
    fn query_engine(&self) -> &dyn QueryEngine {
        &NoQuery
    }
    fn incident(&self, _id: Uuid) -> Option<Value> {
        Some(json!({"number": 41, "title": "SSH compromise of web1"}))
    }
    fn update_incident(
        &self,
        _id: Uuid,
        _c: &IncidentChange,
        _a: &str,
    ) -> std::result::Result<(), String> {
        Ok(())
    }
    fn timeline(
        &self,
        _id: Uuid,
        _k: TimelineKind,
        _a: &str,
        _t: &str,
        _d: Value,
    ) -> std::result::Result<(), String> {
        Ok(())
    }
    fn enrich(&self, _e: &Entity) -> Enrichment {
        Enrichment::default()
    }
    fn call_connector(&self, _n: &str, _c: &ConnectorCall) -> std::result::Result<Value, String> {
        Err("no connectors here".into())
    }
    fn send_email(&self, mail: &EmailRequest) -> std::result::Result<Value, String> {
        if self.refuse {
            return Err("\"x@evil.example\" is not a configured recipient".into());
        }
        self.mails.lock().unwrap().push(mail.clone());
        Ok(json!({"id": "mail-1", "status": "queued"}))
    }
}

const PB: &str = r#"
id: mail-on-brute-force
name: Mail on brute force
trigger: {type: alert, rule_ids: [ssh-brute-force]}
steps:
  - id: m
    kind: email
    to: ["alice@example.org"]
    subject: "Brute force on {{alert.entities.0.value}}"
    body: "{{alert.summary}} (incident {{incident.number}})"
"#;

fn alert() -> Alert {
    Alert {
        id: Uuid::now_v7(),
        time: OffsetDateTime::now_utc(),
        rule_id: "ssh-brute-force".into(),
        title: "SSH brute force".into(),
        severity: Severity::High,
        risk: 40,
        techniques: vec![],
        entities: vec![Entity::new(EntityKind::Host, "web1")],
        event_ids: vec![],
        summary: "23 failures for root".into(),
        server_name: None,
        incident_id: None,
    }
}

fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    init(&c).unwrap();
    c
}

#[test]
fn the_email_step_parses_round_trips_and_shows_in_the_graph() {
    let pb = Playbook::from_yaml(PB).unwrap();
    assert_eq!(pb.steps[0].kind.name(), "email");
    let back = Playbook::from_yaml(&pb.to_yaml().unwrap()).unwrap();
    assert_eq!(back, pb);
    let g = to_graph(&pb);
    let node = g.nodes.iter().find(|n| n.id == "m").unwrap();
    assert_eq!(node.kind, "email");
    let rebuilt = from_graph(&pb, &g).unwrap();
    assert_eq!(
        rebuilt.steps[0].kind, pb.steps[0].kind,
        "the builder keeps the step as written"
    );
}

#[test]
fn the_email_step_sends_the_rendered_mail_through_the_server() {
    let c = db();
    let ctx = MailCtx::default();
    let pb = Playbook::from_yaml(PB).unwrap();
    let inc = Uuid::now_v7();
    let run = Runner::new(&c, &ctx)
        .start(&pb, Some(inc), Some(&alert()), false, "system")
        .unwrap();
    assert_eq!(run.status, RunStatus::Done, "{:?}", run.error);
    let mails = ctx.mails.lock().unwrap().clone();
    assert_eq!(
        mails,
        vec![EmailRequest {
            playbook: "mail-on-brute-force".into(),
            to: vec!["alice@example.org".into()],
            subject: "Brute force on web1".into(),
            body: "23 failures for root (incident 41)".into(),
            incident: Some(inc),
        }]
    );
    assert_eq!(run.steps[0].output["email"]["status"], "queued");
}

#[test]
fn a_dry_run_records_the_mail_without_sending_and_a_refusal_fails_the_step() {
    let c = db();
    let ctx = MailCtx::default();
    let pb = Playbook::from_yaml(PB).unwrap();
    let run = Runner::new(&c, &ctx)
        .start(&pb, None, Some(&alert()), true, "admin")
        .unwrap();
    assert!(ctx.mails.lock().unwrap().is_empty());
    assert_eq!(
        run.steps[0].output["would_email"]["subject"],
        "Brute force on web1"
    );
    let refusing = MailCtx {
        refuse: true,
        ..Default::default()
    };
    let run = Runner::new(&c, &refusing)
        .start(&pb, None, Some(&alert()), false, "admin")
        .unwrap();
    assert_eq!(run.status, RunStatus::Failed);
    assert!(
        run.error
            .unwrap_or_default()
            .contains("not a configured recipient")
    );
}
