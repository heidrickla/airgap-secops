//! The story graph for the incident page.

use crate::model::{Graph, GraphEdge, GraphNode};
use secops_core::Alert;

/// Alerts and entities as nodes, with an edge from each alert to every entity
/// it names. Entity ids are the `kind:value` form so the UI can link to them.
pub(crate) fn build(alerts: &[Alert]) -> Graph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for a in alerts {
        let aid = a.id.to_string();
        nodes.push(GraphNode {
            id: aid.clone(),
            kind: "alert".into(),
            label: a.title.clone(),
            severity: Some(a.severity),
        });
        for e in &a.entities {
            let eid = e.to_string();
            if seen.insert(eid.clone()) {
                nodes.push(GraphNode {
                    id: eid.clone(),
                    kind: "entity".into(),
                    label: eid.clone(),
                    severity: None,
                });
            }
            edges.push(GraphEdge {
                from: aid.clone(),
                to: eid,
            });
        }
    }
    Graph { nodes, edges }
}
