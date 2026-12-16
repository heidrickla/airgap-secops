//! Playbooks, runs and approvals. The builder in the UI edits a simpler graph
//! than secops-playbook's: nodes `{id, kind, name, x, y, params}` with a few
//! friendly parameter names. `to_ui` and `from_ui` translate both ways.

use crate::app::{App, Ctx};
use crate::auth::Role;
use crate::util;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use secops_playbook::{Graph, GraphEdge, GraphNode, Playbook, Run, Runner, Trigger};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiNode {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub x: f64,
    #[serde(default)]
    pub y: f64,
    #[serde(default)]
    pub params: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiEdge {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiGraph {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub nodes: Vec<UiNode>,
    pub edges: Vec<UiEdge>,
}

fn text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn list_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| text(Some(x)))
            .collect::<Vec<_>>()
            .join(", "),
        other => text(other).unwrap_or_default(),
    }
}

fn split_list(s: &str) -> Vec<Value> {
    s.split([',', ' '])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| json!(x))
        .collect()
}

const SET_KEYS: [&str; 4] = ["severity", "status", "assignee", "title"];

/// The builder's parameters for a node: the step's own settings plus the
/// names the builder's side panel edits.
fn ui_params(kind: &str, config: &Value) -> Map<String, Value> {
    let mut p = config.as_object().cloned().unwrap_or_default();
    match kind {
        "trigger" => {
            p.insert("on".into(), json!(text(p.get("type")).unwrap_or_default()));
            let rules = match p.get("rule_ids") {
                Some(r) => list_text(Some(r)),
                None => text(p.get("min_severity")).unwrap_or_default(),
            };
            p.insert("rules".into(), json!(rules));
        }
        "approve" => {
            p.insert(
                "message".into(),
                json!(text(p.get("prompt")).unwrap_or_default()),
            );
        }
        "script" => {
            p.insert(
                "code".into(),
                json!(text(p.get("script")).unwrap_or_default()),
            );
        }
        "enrich" => {
            p.insert("entity".into(), json!(list_text(p.get("kinds"))));
        }
        "set" => {
            let first = SET_KEYS
                .iter()
                .find_map(|k| text(p.get(*k)).map(|v| (k.to_string(), v)))
                .or_else(|| {
                    p.get("add_tags")
                        .map(|t| ("tag".to_string(), list_text(Some(t))))
                });
            if let Some((f, v)) = first {
                p.insert("field".into(), json!(f));
                p.insert("value".into(), json!(v));
            }
        }
        "action" => {
            if let Some(t) = p
                .get("params")
                .and_then(|x| x.get("address"))
                .and_then(|x| text(Some(x)))
            {
                p.insert("target".into(), json!(t));
            }
        }
        _ => {}
    }
    p
}

pub fn to_ui(g: &Graph) -> UiGraph {
    UiGraph {
        name: None,
        nodes: g
            .nodes
            .iter()
            .map(|n| UiNode {
                id: n.id.clone(),
                kind: n.kind.clone(),
                name: n.label.clone(),
                // The builder's canvas has its origin in the corner, with room for the trigger.
                x: n.x + 40.0,
                y: n.y + 30.0,
                params: ui_params(&n.kind, &n.config),
            })
            .collect(),
        edges: g
            .edges
            .iter()
            .map(|e| UiEdge {
                from: e.from.clone(),
                to: e.to.clone(),
                label: e.label.clone(),
            })
            .collect(),
    }
}

/// The step settings for a node from the builder: friendly names mapped
/// back, empty texts dropped so optional settings fall back to defaults.
fn config_of(kind: &str, params: &Map<String, Value>) -> ApiResult<Value> {
    let mut p = params.clone();
    let take = |p: &mut Map<String, Value>, k: &str| -> Option<String> {
        p.remove(k)
            .and_then(|v| text(Some(&v)))
            .filter(|s| !s.trim().is_empty())
    };
    match kind {
        "trigger" => {
            let on = take(&mut p, "on");
            let rules = take(&mut p, "rules");
            if let Some(on) = on {
                p.insert("type".into(), json!(on.trim()));
            }
            let ty = text(p.get("type")).unwrap_or_else(|| "manual".into());
            p.insert("type".into(), json!(ty));
            if ty == "alert" {
                if let Some(r) = rules {
                    p.remove("rule_ids");
                    p.remove("min_severity");
                    let sev: Result<secops_core::Severity, _> =
                        serde_json::from_value(json!(r.trim()));
                    match sev {
                        Ok(s) => p.insert("min_severity".into(), json!(s)),
                        Err(_) => p.insert("rule_ids".into(), Value::Array(split_list(&r))),
                    };
                }
            } else {
                p.remove("rule_ids");
                p.remove("min_severity");
            }
        }
        "approve" => {
            if let Some(m) = take(&mut p, "message") {
                p.insert("prompt".into(), json!(m));
            }
        }
        "script" => {
            if let Some(c) = take(&mut p, "code") {
                p.insert("script".into(), json!(c));
            }
        }
        "enrich" => {
            match take(&mut p, "entity") {
                Some(e) => p.insert("kinds".into(), Value::Array(split_list(&e))),
                None => p.remove("kinds"),
            };
        }
        "set" => {
            let field = take(&mut p, "field");
            let value = take(&mut p, "value");
            if let (Some(f), Some(v)) = (field, value) {
                match f.trim() {
                    "tag" | "tags" | "add_tags" => {
                        p.insert("add_tags".into(), Value::Array(split_list(&v)));
                    }
                    k if SET_KEYS.contains(&k) => {
                        p.insert(k.into(), json!(v.trim()));
                    }
                    other => {
                        return Err(ApiError::bad(format!(
                            "a set step changes severity, status, assignee, title or tag, not {other:?}"
                        )));
                    }
                }
            }
        }
        "action" => {
            if let Some(t) = take(&mut p, "target") {
                let mut params = p
                    .get("params")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                params.insert("address".into(), json!(t));
                p.insert("params".into(), Value::Object(params));
            }
        }
        _ => {}
    }
    p.retain(|_, v| !matches!(v, Value::String(s) if s.trim().is_empty()));
    Ok(Value::Object(p))
}

/// The builder links nodes without labels. A condition's first two unlabelled
/// links become `then` and `else`; an approval's second becomes `rejected`.
fn label_edges(nodes: &[UiNode], edges: &[UiEdge]) -> Vec<GraphEdge> {
    let mut out: Vec<GraphEdge> = Vec::new();
    for e in edges {
        let kind = nodes
            .iter()
            .find(|n| n.id == e.from)
            .map(|n| n.kind.as_str());
        let mut label = e.label.clone().filter(|l| !l.is_empty());
        if label.is_none() {
            let used: Vec<Option<&str>> = out
                .iter()
                .filter(|x| x.from == e.from)
                .map(|x| x.label.as_deref())
                .collect();
            label = match kind {
                Some("condition") => ["then", "else"]
                    .into_iter()
                    .find(|l| !used.contains(&Some(l)))
                    .map(str::to_owned),
                Some("approve") if used.contains(&None) && !used.contains(&Some("rejected")) => {
                    Some("rejected".into())
                }
                _ => None,
            };
        }
        out.push(GraphEdge {
            from: e.from.clone(),
            to: e.to.clone(),
            label,
        });
    }
    out
}

pub fn from_ui(g: &UiGraph) -> ApiResult<Graph> {
    let mut nodes = Vec::new();
    for n in &g.nodes {
        if n.id.trim().is_empty() {
            return Err(ApiError::bad("every step needs an id"));
        }
        nodes.push(GraphNode {
            id: n.id.clone(),
            kind: n.kind.clone(),
            label: if n.name.trim().is_empty() {
                n.id.clone()
            } else {
                n.name.clone()
            },
            config: config_of(&n.kind, &n.params)?,
            x: (n.x - 40.0).max(0.0),
            y: (n.y - 30.0).max(0.0),
        });
    }
    Ok(Graph {
        nodes,
        edges: label_edges(&g.nodes, &g.edges),
    })
}

pub async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let out = secops_playbook::list_playbooks(&app.db(), OffsetDateTime::now_utc())?;
    Ok(Json(out).into_response())
}

pub async fn get(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let pb = secops_playbook::get_playbook(&app.db(), &id)?;
    let yaml = pb.to_yaml()?;
    let mut graph = to_ui(&secops_playbook::to_graph(&pb));
    graph.name = Some(pb.name.clone());
    Ok(Json(json!({"playbook": pb, "yaml": yaml, "graph": graph})).into_response())
}

#[derive(Deserialize)]
pub struct PutBody {
    yaml: Option<String>,
    graph: Option<UiGraph>,
}

pub async fn put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<PutBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !util::valid_slug(&id) {
        return Err(ApiError::bad(
            "playbook ids are letters, digits, dots, dashes and underscores",
        ));
    }
    let existing = secops_playbook::get_playbook(&app.db(), &id).ok();
    let pb = match (b.yaml, b.graph) {
        (Some(yaml), _) => {
            let pb = Playbook::from_yaml(&yaml)?;
            if pb.id != id {
                return Err(ApiError::bad(format!(
                    "the YAML says id {:?} but the address says {id:?}",
                    pb.id
                )));
            }
            pb
        }
        (None, Some(g)) => {
            let mut base = existing.clone().unwrap_or(Playbook {
                id: id.clone(),
                name: id.clone(),
                description: String::new(),
                enabled: true,
                trigger: Trigger::Manual,
                steps: Vec::new(),
            });
            if let Some(name) = g.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                base.name = name.to_owned();
            }
            secops_playbook::from_graph(&base, &from_ui(&g)?)?
        }
        (None, None) => return Err(ApiError::bad("send the playbook as yaml or as graph")),
    };
    secops_playbook::save_playbook(&app.db(), &pb)?;
    let action = if existing.is_some() {
        "playbook.update"
    } else {
        "playbook.create"
    };
    app.audit(&s.username, action, &id, "");
    Ok(Json(pb).into_response())
}

/// Removes a playbook. A shipped one comes back at the next start; disable it
/// in its YAML to keep it off.
pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    secops_playbook::get_playbook(&app.db(), &id)?;
    secops_playbook::delete_playbook(&app.db(), &id)?;
    app.audit(&s.username, "playbook.delete", &id, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A run as the UI lists it: step output as text for the step's tooltip.
pub fn run_view(run: &Run) -> Value {
    let mut v = serde_json::to_value(run).unwrap_or(Value::Null);
    if let Some(steps) = v.get_mut("steps").and_then(Value::as_array_mut) {
        for s in steps {
            let out = match s.get("output") {
                Some(Value::String(t)) => t.clone(),
                Some(Value::Null) | None => String::new(),
                Some(other) => other.to_string(),
            };
            s["output"] = json!(out);
        }
    }
    v
}

#[derive(Deserialize)]
pub struct RunBody {
    incident_id: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

pub async fn run(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<RunBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let incident = match b.incident_id.as_deref().filter(|s| !s.is_empty()) {
        Some(i) => Some(Uuid::parse_str(i).map_err(|_| ApiError::bad("not an incident id"))?),
        None => None,
    };
    let caller = a.caller();
    let ap = app.clone();
    let user = s.username.clone();
    let dry = b.dry_run;
    let run = blocking(move || {
        if let Some(i) = incident {
            // The caller must be able to see the incident a run will write to.
            secops_case::get_incident(&ap.db(), i, &caller, OffsetDateTime::now_utc())?;
        }
        let conn = ap.open_db()?;
        let pb = secops_playbook::get_playbook(&conn, &id)?;
        let ctx = Ctx { app: &ap };
        Ok(Runner::new(&conn, &ctx).start(&pb, incident, None, dry, &user)?)
    })
    .await?;
    app.audit(
        &s.username,
        "playbook.run",
        &run.playbook,
        &format!("run {}{}", run.id, if dry { " (dry run)" } else { "" }),
    );
    crate::notify::on_run_later(&app, &run);
    Ok(Json(run_view(&run)).into_response())
}

#[derive(Deserialize)]
pub struct RunsQuery {
    playbook: Option<String>,
    incident: Option<String>,
    limit: Option<usize>,
}

pub async fn runs(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<RunsQuery>,
) -> ApiResult<Response> {
    let incident = match q.incident.as_deref().filter(|s| !s.is_empty()) {
        Some(i) => Some(Uuid::parse_str(i).map_err(|_| ApiError::bad("not an incident id"))?),
        None => None,
    };
    let playbook = q.playbook.filter(|s| !s.is_empty());
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let runs = secops_playbook::list_runs(&app.db(), playbook.as_deref(), incident, limit)?;
    Ok(Json(runs.iter().map(run_view).collect::<Vec<_>>()).into_response())
}

#[derive(Deserialize)]
pub struct ApproveBody {
    approve: bool,
    #[serde(default)]
    comment: String,
}

pub async fn approve(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<ApproveBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Analyst)?.clone();
    let run_id = Uuid::parse_str(&id).map_err(|_| ApiError::bad("not a run id"))?;
    let ap = app.clone();
    let user = s.username.clone();
    let comment = b.comment.clone();
    let run = blocking(move || {
        let conn = ap.open_db()?;
        let ctx = Ctx { app: &ap };
        Ok(Runner::new(&conn, &ctx).approve(run_id, b.approve, &comment, &user)?)
    })
    .await?;
    app.audit(
        &s.username,
        if b.approve {
            "run.approve"
        } else {
            "run.reject"
        },
        &run_id.to_string(),
        &b.comment,
    );
    crate::notify::on_run_later(&app, &run);
    Ok(Json(run_view(&run)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped(name: &str) -> Playbook {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../playbooks")
            .join(name);
        Playbook::from_yaml(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn shipped_playbooks_survive_the_builder_round_trip() {
        for name in [
            "brute-force-triage.yaml",
            "ioc-hit-enrichment.yaml",
            "risk-threshold-escalation.yaml",
            "new-admin-account-review.yaml",
        ] {
            let pb = shipped(name);
            let ui = to_ui(&secops_playbook::to_graph(&pb));
            // What the browser sends back is JSON of what it was given.
            let back: UiGraph = serde_json::from_value(serde_json::to_value(&ui).unwrap()).unwrap();
            let again = secops_playbook::from_graph(&pb, &from_ui(&back).unwrap()).unwrap();
            assert_eq!(again.trigger, pb.trigger, "{name}");
            assert_eq!(again.steps.len(), pb.steps.len(), "{name}");
            for (a, b) in again.steps.iter().zip(&pb.steps) {
                assert_eq!(a.kind, b.kind, "{name} step {}", b.id);
                assert_eq!(a.next, b.next, "{name} step {}", b.id);
            }
        }
    }

    #[test]
    fn a_new_graph_from_the_builder_becomes_a_playbook() {
        let g: UiGraph = serde_json::from_value(json!({
            "name": "Check root",
            "nodes": [
                {"id": "trigger", "kind": "trigger", "name": "Trigger", "x": 40, "y": 30,
                 "params": {"on": "alert", "rules": "ssh-root-login, ssh-brute-force"}},
                {"id": "query1", "kind": "query", "name": "Root logins", "x": 40, "y": 120,
                 "params": {"query": "user=root", "range": ""}},
                {"id": "condition1", "kind": "condition", "name": "Many?", "x": 40, "y": 200,
                 "params": {"expr": "steps.query1.count > 3"}},
                {"id": "set1", "kind": "set", "name": "Raise", "x": 40, "y": 280,
                 "params": {"field": "severity", "value": "high"}},
                {"id": "note1", "kind": "note", "name": "Quiet", "x": 240, "y": 280,
                 "params": {"text": "few"}},
                {"id": "approve1", "kind": "approve", "name": "Block?", "x": 40, "y": 360,
                 "params": {"message": "Block it?"}},
                {"id": "action1", "kind": "action", "name": "Block", "x": 40, "y": 440,
                 "params": {"connector": "unifi", "action": "block_client", "target": "{{entities.ip.0}}"}},
                {"id": "note2", "kind": "note", "name": "Declined", "x": 240, "y": 440,
                 "params": {"text": "declined"}}
            ],
            "edges": [
                {"from": "trigger", "to": "query1"},
                {"from": "query1", "to": "condition1"},
                {"from": "condition1", "to": "set1"},
                {"from": "condition1", "to": "note1"},
                {"from": "set1", "to": "approve1"},
                {"from": "approve1", "to": "action1"},
                {"from": "approve1", "to": "note2"}
            ]
        }))
        .unwrap();
        let base = Playbook {
            id: "check-root".into(),
            name: "Check root".into(),
            description: String::new(),
            enabled: true,
            trigger: Trigger::Manual,
            steps: vec![],
        };
        let pb = secops_playbook::from_graph(&base, &from_ui(&g).unwrap()).unwrap();
        assert_eq!(
            pb.trigger,
            Trigger::Alert {
                rule_ids: vec!["ssh-root-login".into(), "ssh-brute-force".into()],
                min_severity: None
            }
        );
        assert_eq!(pb.steps[0].id, "query1");
        let yaml = pb.to_yaml().unwrap();
        assert!(
            yaml.contains("then: set1") && yaml.contains("else: note1"),
            "{yaml}"
        );
        assert!(
            yaml.contains("on_reject: note2") && yaml.contains("next: action1"),
            "{yaml}"
        );
        assert!(yaml.contains("prompt: Block it?"), "{yaml}");
        assert!(yaml.contains("address: '{{entities.ip.0}}'"), "{yaml}");
        assert!(!yaml.contains("range"), "{yaml}");
    }

    #[test]
    fn severity_in_the_rules_box_means_a_minimum() {
        let p: Map<String, Value> =
            serde_json::from_value(json!({"on": "alert", "rules": "high"})).unwrap();
        let c = config_of("trigger", &p).unwrap();
        assert_eq!(c, json!({"type": "alert", "min_severity": "high"}));
    }
}
