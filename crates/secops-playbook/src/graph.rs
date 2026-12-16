//! Conversion between the YAML model and the builder's graph JSON.
//!
//! The graph has one `trigger` node plus one node per step. Edges are the
//! `next` links; a condition's are labelled `then` and `else`, an approval's
//! rejection path `rejected`.

use crate::model::{Playbook, Step, StepKind, Trigger};
use crate::{PlaybookError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, VecDeque};

const TRIGGER_ID: &str = "trigger";
const COL: f64 = 260.0;
const ROW: f64 = 120.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub config: Value,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

fn invalid(m: impl Into<String>) -> PlaybookError {
    PlaybookError::Invalid(m.into())
}

/// The step's own settings as a JSON object, without the links, which the
/// edges carry, and without id, kind, label and position, which are node fields.
fn step_config(step: &Step) -> Map<String, Value> {
    let mut v = serde_json::to_value(&step.kind).unwrap_or(Value::Null);
    let m = v.as_object_mut().cloned().unwrap_or_default();
    let mut m = m;
    for k in ["kind", "then", "else", "on_reject"] {
        m.remove(k);
    }
    m
}

/// Builds the graph. Steps without a saved position are laid out in columns
/// by distance from the first step.
pub fn to_graph(pb: &Playbook) -> Graph {
    let mut depth: BTreeMap<&str, usize> = BTreeMap::new();
    if let Some(first) = pb.steps.first() {
        let mut queue = VecDeque::from([(first.id.as_str(), 1usize)]);
        while let Some((id, d)) = queue.pop_front() {
            if depth.contains_key(id) {
                continue;
            }
            depth.insert(id, d);
            if let Some(s) = pb.step(id) {
                queue.extend(s.targets().into_iter().map(|t| (t, d + 1)));
            }
        }
    }
    let mut per_col: BTreeMap<usize, usize> = BTreeMap::new();
    let mut nodes = vec![GraphNode {
        id: TRIGGER_ID.into(),
        kind: "trigger".into(),
        label: format!("Trigger: {}", pb.trigger.name()),
        config: serde_json::to_value(&pb.trigger).unwrap_or(Value::Null),
        x: 0.0,
        y: 0.0,
    }];
    let mut edges = Vec::new();
    if let Some(first) = pb.steps.first() {
        edges.push(GraphEdge {
            from: TRIGGER_ID.into(),
            to: first.id.clone(),
            label: None,
        });
    }
    for s in &pb.steps {
        let col = depth.get(s.id.as_str()).copied().unwrap_or(1);
        let row = per_col.entry(col).or_default();
        let (ax, ay) = (col as f64 * COL, *row as f64 * ROW);
        *row += 1;
        nodes.push(GraphNode {
            id: s.id.clone(),
            kind: s.kind.name().into(),
            label: s.label.clone().unwrap_or_else(|| s.id.clone()),
            config: Value::Object(step_config(s)),
            x: s.x.unwrap_or(ax),
            y: s.y.unwrap_or(ay),
        });
        let mut edge = |to: &Option<String>, label: Option<&str>| {
            if let Some(t) = to {
                edges.push(GraphEdge {
                    from: s.id.clone(),
                    to: t.clone(),
                    label: label.map(str::to_owned),
                });
            }
        };
        match &s.kind {
            StepKind::Condition { then, else_, .. } => {
                edge(then, Some("then"));
                edge(else_, Some("else"));
            }
            StepKind::Approve { on_reject, .. } => {
                edge(&s.next, None);
                edge(on_reject, Some("rejected"));
            }
            _ => edge(&s.next, None),
        }
    }
    Graph { nodes, edges }
}

/// Builds a playbook from a graph, keeping `base`'s id, name, description and
/// enabled flag. The trigger node (if present) sets the trigger; the node it
/// points at becomes the first step.
pub fn from_graph(base: &Playbook, graph: &Graph) -> Result<Playbook> {
    let trigger = match graph.nodes.iter().find(|n| n.kind == "trigger") {
        Some(n) => serde_json::from_value::<Trigger>(n.config.clone())
            .map_err(|e| invalid(format!("trigger node: {e}")))?,
        None => base.trigger.clone(),
    };
    let trigger_id = graph
        .nodes
        .iter()
        .find(|n| n.kind == "trigger")
        .map(|n| n.id.as_str());

    let mut steps = Vec::new();
    for n in graph.nodes.iter().filter(|n| n.kind != "trigger") {
        let out: Vec<&GraphEdge> = graph.edges.iter().filter(|e| e.from == n.id).collect();
        let by_label = |l: &str| {
            out.iter()
                .find(|e| e.label.as_deref() == Some(l))
                .map(|e| e.to.clone())
        };
        let mut plain = out.iter().filter(|e| e.label.is_none());
        let next = plain.next().map(|e| e.to.clone());
        if plain.next().is_some() {
            return Err(invalid(format!(
                "node {:?} has more than one outgoing link",
                n.id
            )));
        }
        let mut cfg = n.config.as_object().cloned().unwrap_or_default();
        cfg.insert("id".into(), json!(n.id));
        cfg.insert("kind".into(), json!(n.kind));
        match n.kind.as_str() {
            "condition" => {
                if let Some(t) = by_label("then") {
                    cfg.insert("then".into(), json!(t));
                }
                if let Some(t) = by_label("else") {
                    cfg.insert("else".into(), json!(t));
                }
            }
            "approve" => {
                if let Some(t) = by_label("rejected") {
                    cfg.insert("on_reject".into(), json!(t));
                }
                if let Some(t) = next {
                    cfg.insert("next".into(), json!(t));
                }
            }
            _ => {
                if let Some(t) = next {
                    cfg.insert("next".into(), json!(t));
                }
            }
        }
        if n.label != n.id {
            cfg.insert("label".into(), json!(n.label));
        }
        cfg.insert("x".into(), json!(n.x));
        cfg.insert("y".into(), json!(n.y));
        let step: Step = serde_json::from_value(Value::Object(cfg))
            .map_err(|e| invalid(format!("node {:?}: {e}", n.id)))?;
        steps.push(step);
    }

    // The trigger's target runs first.
    let entry = trigger_id.and_then(|t| {
        graph
            .edges
            .iter()
            .find(|e| e.from == t)
            .map(|e| e.to.as_str())
    });
    if let Some(entry) = entry {
        let pos = steps
            .iter()
            .position(|s| s.id == entry)
            .ok_or_else(|| invalid(format!("trigger leads to {entry:?}, which is not a step")))?;
        let first = steps.remove(pos);
        steps.insert(0, first);
    }

    let pb = Playbook {
        id: base.id.clone(),
        name: base.name.clone(),
        description: base.description.clone(),
        enabled: base.enabled,
        trigger,
        steps,
    };
    pb.validate()?;
    Ok(pb)
}
