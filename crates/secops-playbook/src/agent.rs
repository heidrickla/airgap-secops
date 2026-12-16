//! The `agent` connector: endpoint response actions on the hosts an
//! incident names, queued on their airgap agents through the server's fleet.
//!
//! Actions and their params (strings may be templates):
//! - `isolate_host`: `host`, `minutes` (default 60)
//! - `release_host`: `host`
//! - `kill_process`: `host`, `pid`, `entity_id`
//! - `quarantine_file`: `host`, `path`
//! - `collect_triage`: `host`
//!
//! Every action also takes `incident` (its id, for the timeline) and
//! `dry_run`: true checks the params and names the agents it would reach
//! without queueing anything. The runner's own dry run never calls it.

use crate::connector::{Connector, ConnectorBackend, ConnectorCall, Operation};
use serde_json::{Value, json};
use std::sync::Arc;

/// What the connector needs from the server's fleet.
pub trait AgentFleet: Send + Sync {
    /// The ids of the live agents on a host.
    fn agents_on_host(&self, host: &str) -> Result<Vec<String>, String>;

    /// Queues a response action (protocol name and args) on one agent and
    /// returns the queued command as JSON.
    fn queue(
        &self,
        agent_id: &str,
        action: &str,
        args: Value,
        author: &str,
        incident: Option<&str>,
    ) -> Result<Value, String>;
}

pub struct AgentBackend {
    fleet: Arc<dyn AgentFleet>,
}

impl AgentBackend {
    pub fn new(fleet: Arc<dyn AgentFleet>) -> Self {
        AgentBackend { fleet }
    }
}

/// The connector actions, each with the agent protocol action it queues.
pub const AGENT_ACTIONS: [(&str, &str); 5] = [
    ("isolate_host", "isolate"),
    ("release_host", "release"),
    ("kill_process", "kill"),
    ("quarantine_file", "quarantine"),
    ("collect_triage", "triage"),
];

fn text(p: &Value, k: &str) -> Option<String> {
    match p.get(k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The protocol args for a connector action, or a sentence saying what is missing.
fn protocol_args(action: &str, p: &Value) -> Result<Value, String> {
    let need = |k: &str| text(p, k).ok_or_else(|| format!("{action} needs {k}"));
    Ok(match action {
        "isolate_host" => {
            let minutes = match text(p, "minutes") {
                Some(m) => m
                    .parse::<u32>()
                    .map_err(|_| format!("minutes {m:?} is not a whole number"))?,
                None => 60,
            };
            json!({"minutes": minutes})
        }
        "kill_process" => {
            let pid = need("pid")?;
            let pid: u32 = pid
                .parse()
                .map_err(|_| format!("pid {pid:?} is not a number"))?;
            json!({"pid": pid, "entity_id": need("entity_id")?})
        }
        "quarantine_file" => json!({"path": need("path")?}),
        _ => json!({}),
    })
}

impl ConnectorBackend for AgentBackend {
    fn call(
        &self,
        _connector: &Connector,
        _secret: Option<&str>,
        call: &ConnectorCall,
    ) -> Result<Value, String> {
        if call.operation != Operation::Action {
            return Err("the agent connector only runs actions".into());
        }
        let name = call.action.as_deref().unwrap_or("");
        let (_, protocol) = AGENT_ACTIONS
            .iter()
            .find(|(a, _)| *a == name)
            .ok_or_else(|| {
                let names: Vec<&str> = AGENT_ACTIONS.iter().map(|a| a.0).collect();
                format!("agent action {name:?} is not one of {}", names.join(", "))
            })?;
        let p = &call.body;
        let host = text(p, "host").ok_or_else(|| format!("{name} needs host"))?;
        let args = protocol_args(name, p)?;
        let incident = text(p, "incident");
        let author = text(p, "author").unwrap_or_else(|| "playbook".into());
        let agents = self.fleet.agents_on_host(&host)?;
        if agents.is_empty() {
            return Err(format!("no enrolled agent on host {host:?}"));
        }
        if p.get("dry_run").and_then(Value::as_bool).unwrap_or(false) {
            return Ok(json!({
                "dry_run": true,
                "would_queue": {"action": protocol, "args": args, "host": host, "agents": agents},
            }));
        }
        let mut queued = Vec::new();
        for a in &agents {
            queued.push(self.fleet.queue(
                a,
                protocol,
                args.clone(),
                &author,
                incident.as_deref(),
            )?);
        }
        Ok(json!({"host": host, "action": protocol, "commands": queued}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connector::ConnectorKind;
    use std::sync::Mutex;

    /// (agent, action, args, author, incident) of each queued command.
    type Queued = (String, String, Value, String, Option<String>);

    #[derive(Default)]
    struct Fake(Mutex<Vec<Queued>>);

    impl AgentFleet for Fake {
        fn agents_on_host(&self, host: &str) -> Result<Vec<String>, String> {
            Ok(if host == "web1" {
                vec!["ag-1".into()]
            } else {
                vec![]
            })
        }
        fn queue(
            &self,
            agent: &str,
            action: &str,
            args: Value,
            author: &str,
            incident: Option<&str>,
        ) -> Result<Value, String> {
            self.0.lock().unwrap().push((
                agent.into(),
                action.into(),
                args.clone(),
                author.into(),
                incident.map(Into::into),
            ));
            Ok(json!({"id": "c1", "action": action, "args": args}))
        }
    }

    fn call(action: &str, body: Value) -> ConnectorCall {
        ConnectorCall {
            operation: Operation::Action,
            action: Some(action.into()),
            method: None,
            path: None,
            body,
        }
    }

    fn conn() -> Connector {
        Connector {
            name: "agent".into(),
            kind: ConnectorKind::Agent,
            base_url: "fleet".into(),
            secret_ref: None,
        }
    }

    #[test]
    fn each_action_queues_its_protocol_command_on_the_hosts_agents() {
        let fake = Arc::new(Fake::default());
        let b = AgentBackend::new(fake.clone());
        let out = b
            .call(
                &conn(),
                None,
                &call(
                    "isolate_host",
                    json!({"host": "web1", "minutes": "30", "incident": "i1", "author": "playbook:x"}),
                ),
            )
            .unwrap();
        assert_eq!(out["action"], "isolate");
        b.call(
            &conn(),
            None,
            &call("release_host", json!({"host": "web1"})),
        )
        .unwrap();
        b.call(
            &conn(),
            None,
            &call(
                "kill_process",
                json!({"host": "web1", "pid": 4242, "entity_id": "e"}),
            ),
        )
        .unwrap();
        b.call(
            &conn(),
            None,
            &call("quarantine_file", json!({"host": "web1", "path": "/tmp/x"})),
        )
        .unwrap();
        b.call(
            &conn(),
            None,
            &call("collect_triage", json!({"host": "web1"})),
        )
        .unwrap();
        let q = fake.0.lock().unwrap();
        let got: Vec<(&str, &Value)> = q.iter().map(|x| (x.1.as_str(), &x.2)).collect();
        assert_eq!(
            got,
            vec![
                ("isolate", &json!({"minutes": 30})),
                ("release", &json!({})),
                ("kill", &json!({"pid": 4242, "entity_id": "e"})),
                ("quarantine", &json!({"path": "/tmp/x"})),
                ("triage", &json!({})),
            ]
        );
        assert_eq!(q[0].3, "playbook:x");
        assert_eq!(q[0].4.as_deref(), Some("i1"));
        assert_eq!(q[1].3, "playbook");
    }

    #[test]
    fn a_dry_run_names_the_agents_and_queues_nothing() {
        let fake = Arc::new(Fake::default());
        let b = AgentBackend::new(fake.clone());
        for action in ["isolate_host", "release_host", "collect_triage"] {
            let out = b
                .call(
                    &conn(),
                    None,
                    &call(action, json!({"host": "web1", "dry_run": true})),
                )
                .unwrap();
            assert_eq!(out["would_queue"]["agents"], json!(["ag-1"]));
        }
        let out = b
            .call(
                &conn(),
                None,
                &call(
                    "kill_process",
                    json!({"host": "web1", "pid": "7", "entity_id": "e", "dry_run": true}),
                ),
            )
            .unwrap();
        assert_eq!(out["would_queue"]["args"]["pid"], 7);
        assert!(fake.0.lock().unwrap().is_empty());
    }

    #[test]
    fn missing_params_unknown_hosts_and_actions_are_errors() {
        let b = AgentBackend::new(Arc::new(Fake::default()));
        let err = |a: &str, body: Value| b.call(&conn(), None, &call(a, body)).unwrap_err();
        assert!(err("isolate_host", json!({})).contains("needs host"));
        assert!(err("isolate_host", json!({"host": "db9"})).contains("no enrolled agent"));
        assert!(
            err("isolate_host", json!({"host": "web1", "minutes": "soon"})).contains("minutes")
        );
        assert!(err("kill_process", json!({"host": "web1", "pid": "1"})).contains("entity_id"));
        assert!(err("quarantine_file", json!({"host": "web1"})).contains("path"));
        assert!(err("wipe_host", json!({"host": "web1"})).contains("not one of"));
        let notify = ConnectorCall {
            operation: Operation::Notify,
            ..call("isolate_host", json!({"host": "web1"}))
        };
        assert!(b.call(&conn(), None, &notify).is_err());
    }
}
