//! The STIX 2.1 knowledge graph: domain objects in `intel_objects`, edges in `intel_relations`.
//!
//! A node is either a STIX id (`intrusion-set--<uuid>`) or an indicator reference
//! (`ip:203.0.113.7`, see [`crate::ioc_ref`]). An imported STIX indicator is stored as an object
//! with a `pattern` edge to each value its pattern names, so a relationship such as
//! `indicator indicates malware` connects the values to the malware.

use crate::error::{IntelError, Result};
use crate::model::IocType;
use crate::store::{IocStore, from_ts, ts};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The object types the graph keeps; other STIX types in a bundle are skipped.
pub const KEPT: &[&str] = &[
    "threat-actor",
    "intrusion-set",
    "malware",
    "tool",
    "campaign",
    "attack-pattern",
    "report",
    "vulnerability",
    "identity",
    "indicator",
    "x-mitre-tactic",
    "x-mitre-matrix",
];

pub const ACTOR_TYPES: &[&str] = &["intrusion-set", "threat-actor"];
pub const SOFTWARE_TYPES: &[&str] = &["malware", "tool"];

/// Namespace for the ids of objects this platform makes up (from MISP galaxies, feed malware
/// names, indicator exports), so the same name always gets the same id.
pub const NAMESPACE: uuid::Uuid = uuid::Uuid::from_u128(0x5f0c_2a7e_9b1d_4c3e_8a6f_1e2d_3c4b_5a69);

/// A deterministic STIX id for a made-up object of this type and key.
pub fn made_id(kind: &str, key: &str) -> String {
    format!(
        "{kind}--{}",
        uuid::Uuid::new_v5(
            &NAMESPACE,
            format!("{kind}:{}", key.to_lowercase()).as_bytes()
        )
    )
}

/// A STIX id has no colon; an indicator reference always has one.
pub fn is_stix_id(r: &str) -> bool {
    !r.contains(':') && r.contains("--")
}

fn stix_type(id: &str) -> &str {
    id.split("--").next().unwrap_or("")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Node {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub label: String,
    pub external_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub rel: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Object {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub external_id: Option<String>,
    pub aliases: Vec<String>,
    pub description: String,
    pub revoked: bool,
    pub source: String,
    #[serde(with = "time::serde::rfc3339")]
    pub modified: OffsetDateTime,
    #[serde(skip)]
    pub added: OffsetDateTime,
    #[serde(skip)]
    pub data: Value,
}

const OBJ_COLS: &str = "stix_id, type, name, external_id, aliases, description, revoked, source, modified, added, data";

fn row_to_object(r: &rusqlite::Row<'_>) -> rusqlite::Result<Object> {
    let aliases: String = r.get(4)?;
    let data: String = r.get(10)?;
    Ok(Object {
        id: r.get(0)?,
        kind: r.get(1)?,
        name: r.get(2)?,
        external_id: r.get(3)?,
        aliases: serde_json::from_str(&aliases).unwrap_or_default(),
        description: r.get(5)?,
        revoked: r.get::<_, i64>(6)? != 0,
        source: r.get(7)?,
        modified: from_ts(r.get(8)?),
        added: from_ts(r.get(9)?),
        data: serde_json::from_str(&data).unwrap_or(Value::Null),
    })
}

pub(crate) fn parse_time(v: &Value) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(v.as_str()?, &Rfc3339).ok()
}

/// The ATT&CK or CVE id an object carries in its external references.
pub fn external_id(o: &Value) -> Option<String> {
    let refs = o["external_references"].as_array()?;
    for wanted in ["mitre-attack", "cve"] {
        if let Some(id) = refs
            .iter()
            .find(|r| r["source_name"].as_str() == Some(wanted))
            .and_then(|r| r["external_id"].as_str())
        {
            return Some(id.to_owned());
        }
    }
    None
}

/// Stores one STIX domain object, replacing an older version of it. Returns whether it was
/// written (an equal or newer stored version wins).
pub(crate) fn store_object(
    conn: &Connection,
    o: &Value,
    source: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<bool> {
    let (Some(id), Some(kind)) = (o["id"].as_str(), o["type"].as_str()) else {
        return Ok(false);
    };
    let name = o["name"]
        .as_str()
        .or_else(|| o["pattern"].as_str())
        .unwrap_or(id);
    let mut aliases: Vec<String> = ["aliases", "x_mitre_aliases"]
        .iter()
        .flat_map(|k| o[*k].as_array().into_iter().flatten())
        .filter_map(|a| a.as_str())
        .filter(|a| !a.eq_ignore_ascii_case(name))
        .map(str::to_owned)
        .collect();
    aliases.sort();
    aliases.dedup();
    let modified = parse_time(&o["modified"])
        .or_else(|| parse_time(&o["created"]))
        .unwrap_or(now);
    let revoked = o["revoked"].as_bool().unwrap_or(false)
        || o["x_mitre_deprecated"].as_bool().unwrap_or(false);
    let n = conn.execute(
        &format!(
            "INSERT INTO intel_objects ({OBJ_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(stix_id) DO UPDATE SET type = excluded.type, name = excluded.name,
               external_id = excluded.external_id, aliases = excluded.aliases,
               description = excluded.description, revoked = excluded.revoked, source = excluded.source,
               modified = excluded.modified, added = excluded.added, data = excluded.data
             WHERE excluded.modified > intel_objects.modified"
        ),
        params![
            id,
            kind,
            name,
            external_id(o),
            serde_json::to_string(&aliases).unwrap_or_else(|_| "[]".into()),
            o["description"].as_str().unwrap_or(""),
            revoked,
            source,
            ts(modified),
            ts(now),
            o.to_string()
        ],
    )?;
    Ok(n == 1)
}

pub(crate) fn add_edge(
    conn: &Connection,
    from: &str,
    rel: &str,
    to: &str,
    source: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO intel_relations (from_ref, relation, to_ref, source, created)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![from, rel, to, source, ts(now)],
    )?;
    Ok(n == 1)
}

/// Neighbours of a node, for the traversals below; implemented over SQLite for API calls and
/// over memory for the matcher's bulk work.
pub trait Adjacency {
    /// `(relation, other node, whether the edge leaves this node)`.
    fn adj(&self, node: &str) -> Vec<(String, String, bool)>;
    /// The node's type and label.
    fn info(&self, node: &str) -> Option<(String, String, Option<String>)>;
}

/// Type and label of a reference that is not a stored object: `ip:1.2.3.4` is an `ip` node
/// labelled with its value; a stage 1 `malware:Emotet` reference is a `malware` node.
fn ref_info(r: &str) -> (String, String) {
    match r.split_once(':') {
        Some((t, v)) => (t.to_owned(), v.to_owned()),
        None => (stix_type(r).to_owned(), r.to_owned()),
    }
}

pub struct SqlAdj<'a>(pub &'a Connection);

impl Adjacency for SqlAdj<'_> {
    fn adj(&self, node: &str) -> Vec<(String, String, bool)> {
        let run = || -> rusqlite::Result<Vec<(String, String, bool)>> {
            let mut stmt = self.0.prepare_cached(
                "SELECT relation, to_ref, 1 FROM intel_relations WHERE from_ref = ?1
                 UNION ALL SELECT relation, from_ref, 0 FROM intel_relations WHERE to_ref = ?1",
            )?;
            let rows = stmt.query_map(params![node], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
            })?;
            rows.collect()
        };
        run().unwrap_or_default()
    }

    fn info(&self, node: &str) -> Option<(String, String, Option<String>)> {
        if !is_stix_id(node) {
            let (t, l) = ref_info(node);
            return Some((t, l, None));
        }
        self.0
            .query_row(
                "SELECT type, name, external_id FROM intel_objects WHERE stix_id = ?1",
                params![node],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten()
    }
}

/// The whole edge list and object labels in memory.
#[derive(Default)]
pub struct MemAdj {
    adj: HashMap<String, Vec<(String, String, bool)>>,
    info: HashMap<String, (String, String, Option<String>)>,
}

impl MemAdj {
    pub fn load(conn: &Connection) -> rusqlite::Result<MemAdj> {
        Self::load_edges(conn, |_| true)
    }

    /// Every hop of linked() walks towards a STIX object. Omit the reverse
    /// links to raw values here. Otherwise every value mentioned by a large
    /// report copies the entire list of its siblings, only to discard it.
    pub(crate) fn for_links(conn: &Connection) -> rusqlite::Result<MemAdj> {
        Self::load_edges(conn, is_stix_id)
    }

    fn load_edges(conn: &Connection, keep: impl Fn(&str) -> bool) -> rusqlite::Result<MemAdj> {
        let mut m = MemAdj::default();
        let mut stmt = conn.prepare("SELECT from_ref, relation, to_ref FROM intel_relations")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (f, rel, t) = row?;
            if keep(&t) {
                m.adj
                    .entry(f.clone())
                    .or_default()
                    .push((rel.clone(), t.clone(), true));
            }
            if keep(&f) {
                m.adj.entry(t).or_default().push((rel, f, false));
            }
        }
        let mut stmt = conn.prepare(
            "SELECT stix_id, type, name, external_id FROM intel_objects WHERE revoked = 0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (id, t, n, e) = row?;
            m.info.insert(id, (t, n, e));
        }
        Ok(m)
    }

    pub fn has(&self, node: &str) -> bool {
        self.adj.contains_key(node)
    }
}

impl Adjacency for MemAdj {
    fn adj(&self, node: &str) -> Vec<(String, String, bool)> {
        self.adj.get(node).cloned().unwrap_or_default()
    }

    fn info(&self, node: &str) -> Option<(String, String, Option<String>)> {
        if !is_stix_id(node) {
            let (t, l) = ref_info(node);
            return Some((t, l, None));
        }
        self.info.get(node).cloned()
    }
}

fn node_of(a: &dyn Adjacency, id: &str) -> Option<Node> {
    a.info(id).map(|(kind, label, external_id)| Node {
        id: id.to_owned(),
        kind,
        label,
        external_id,
    })
}

/// Objects linked to an indicator value: the indicator objects whose pattern names it and what
/// they or the value relate to; actors that use or are behind linked malware, tools and
/// campaigns; and the reports that mention the value, with what those reports mention.
/// Attack patterns are leaves, so one shared technique does not tie unrelated actors together.
pub fn linked(a: &dyn Adjacency, ioc: &str) -> Vec<Node> {
    let mut found: BTreeMap<String, Node> = BTreeMap::new();
    let mut first: Vec<String> = Vec::new();
    for (_, other, _) in a.adj(ioc) {
        if !is_stix_id(&other) {
            continue;
        }
        if stix_type(&other) == "indicator" {
            for (_, o2, _) in a.adj(&other) {
                if is_stix_id(&o2) && stix_type(&o2) != "indicator" {
                    first.push(o2);
                }
            }
        } else {
            first.push(other);
        }
    }
    for id in first {
        let Some(n) = node_of(a, &id) else { continue };
        let expand: Option<&[&str]> = match n.kind.as_str() {
            "malware" | "tool" | "campaign" => Some(&["intrusion-set", "threat-actor", "campaign"]),
            "report" => Some(&[
                "intrusion-set",
                "threat-actor",
                "campaign",
                "malware",
                "tool",
                "attack-pattern",
                "vulnerability",
            ]),
            _ => None,
        };
        if let Some(types) = expand {
            for (_, o2, _) in a.adj(&id) {
                if is_stix_id(&o2)
                    && types.contains(&stix_type(&o2))
                    && let Some(n2) = node_of(a, &o2)
                {
                    found.entry(o2).or_insert(n2);
                }
            }
        }
        found.entry(id).or_insert(n);
    }
    found.into_values().collect()
}

/// Covered technique ids with how many enabled rules name each, from secops-detect's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage(BTreeMap<String, usize>);

impl Coverage {
    pub fn new(counts: BTreeMap<String, usize>) -> Coverage {
        Coverage(counts)
    }

    pub fn from_ids<I: IntoIterator<Item = S>, S: Into<String>>(ids: I) -> Coverage {
        let mut m = BTreeMap::new();
        for id in ids {
            *m.entry(id.into().to_ascii_uppercase()).or_default() += 1;
        }
        Coverage(m)
    }

    /// Rules naming the technique or, for a sub-technique, its parent.
    pub fn rules(&self, technique: &str) -> usize {
        let t = technique.to_ascii_uppercase();
        let own = self.0.get(&t).copied().unwrap_or(0);
        let parent = t
            .split_once('.')
            .and_then(|(p, _)| self.0.get(p))
            .copied()
            .unwrap_or(0);
        own + parent
    }

    /// Rules naming the technique or any of its sub-techniques: a matrix cell's count.
    pub fn rules_with_subs(&self, technique: &str) -> usize {
        let t = technique.to_ascii_uppercase();
        let prefix = format!("{t}.");
        self.0
            .iter()
            .filter(|(k, _)| **k == t || k.starts_with(&prefix))
            .map(|(_, n)| *n)
            .sum()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProfileSummary {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub external_id: Option<String>,
    pub aliases: Vec<String>,
    pub techniques: usize,
    pub covered: usize,
    pub indicators: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TechniqueUse {
    pub id: String,
    pub name: String,
    pub tactics: Vec<String>,
    pub rules: usize,
    pub covered: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkedIndicator {
    #[serde(rename = "type")]
    pub ioc_type: String,
    pub value: String,
    pub ioc_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageStats {
    pub covered: usize,
    pub total: usize,
    pub percent: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Profile {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub external_id: Option<String>,
    pub description: String,
    pub aliases: Vec<String>,
    pub techniques: Vec<TechniqueUse>,
    pub software: Vec<Node>,
    pub used_by: Vec<Node>,
    pub indicators: Vec<LinkedIndicator>,
    pub reports: Vec<Node>,
    pub coverage: CoverageStats,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixTechnique {
    pub id: String,
    pub name: String,
    pub used_by: usize,
    pub adversaries: Vec<String>,
    pub rules: usize,
    pub covered: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixTactic {
    pub id: String,
    pub shortname: String,
    pub name: String,
    pub techniques: Vec<MatrixTechnique>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixStats {
    pub techniques: usize,
    pub used: usize,
    pub covered: usize,
    pub used_covered: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Matrix {
    pub loaded: bool,
    pub tactics: Vec<MatrixTactic>,
    pub stats: MatrixStats,
}

fn tactics_of(data: &Value) -> Vec<String> {
    data["kill_chain_phases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["kill_chain_name"].as_str() == Some("mitre-attack"))
        .filter_map(|p| p["phase_name"].as_str().map(str::to_owned))
        .collect()
}

impl IocStore {
    pub fn object(&self, id: &str) -> Result<Option<Object>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {OBJ_COLS} FROM intel_objects WHERE stix_id = ?1"),
                params![id],
                row_to_object,
            )
            .optional()?)
    }

    /// Objects by type and a substring of name, aliases or external id; newest first.
    pub fn objects(&self, kinds: &[&str], q: Option<&str>, limit: usize) -> Result<Vec<Object>> {
        let mut sql = format!("SELECT {OBJ_COLS} FROM intel_objects WHERE revoked = 0");
        let mut args: Vec<String> = Vec::new();
        if !kinds.is_empty() {
            let marks: Vec<String> = kinds
                .iter()
                .map(|k| {
                    args.push((*k).to_owned());
                    format!("?{}", args.len())
                })
                .collect();
            sql.push_str(&format!(" AND type IN ({})", marks.join(", ")));
        }
        if let Some(q) = q.map(str::trim).filter(|q| !q.is_empty()) {
            let esc = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            args.push(format!("%{esc}%"));
            let n = args.len();
            sql.push_str(&format!(
                " AND (name LIKE ?{n} ESCAPE '\\' OR aliases LIKE ?{n} ESCAPE '\\' OR external_id LIKE ?{n} ESCAPE '\\' OR stix_id = ?{})",
                n + 1
            ));
            args.push(q.to_owned());
        }
        sql.push_str(&format!(
            " ORDER BY name COLLATE NOCASE LIMIT {}",
            limit.clamp(1, 5000)
        ));
        let conn = self.conn();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), row_to_object)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every edge touching a node.
    pub fn edges_of(&self, id: &str) -> Result<Vec<Edge>> {
        let conn = self.conn();
        Ok(SqlAdj(&conn)
            .adj(id)
            .into_iter()
            .map(|(rel, other, out)| {
                if out {
                    Edge {
                        from: id.to_owned(),
                        to: other,
                        rel,
                    }
                } else {
                    Edge {
                        from: other,
                        to: id.to_owned(),
                        rel,
                    }
                }
            })
            .collect())
    }

    /// Breadth-first neighbourhood of a node to `depth` hops, at most `limit` nodes.
    pub fn neighbors(&self, id: &str, depth: usize, limit: usize) -> Result<Graph> {
        let conn = self.conn();
        let a = SqlAdj(&conn);
        let limit = limit.clamp(1, 2000);
        let mut seen: Vec<String> = vec![id.to_owned()];
        let mut set: HashSet<String> = HashSet::from([id.to_owned()]);
        let mut edges: BTreeSet<Edge> = BTreeSet::new();
        let mut frontier = vec![id.to_owned()];
        for _ in 0..depth.clamp(1, 3) {
            let mut next = Vec::new();
            for n in &frontier {
                for (rel, other, out) in a.adj(n) {
                    if !set.contains(&other) {
                        if set.len() >= limit {
                            continue;
                        }
                        set.insert(other.clone());
                        seen.push(other.clone());
                        next.push(other.clone());
                    }
                    let (from, to) = if out {
                        (n.clone(), other)
                    } else {
                        (other, n.clone())
                    };
                    edges.insert(Edge { from, to, rel });
                }
            }
            frontier = next;
        }
        Ok(Graph {
            nodes: seen.iter().filter_map(|n| node_of(&a, n)).collect(),
            edges: edges
                .into_iter()
                .filter(|e| set.contains(&e.from) && set.contains(&e.to))
                .collect(),
        })
    }

    /// The shortest path between two nodes, edges taken in either direction.
    pub fn path(&self, from: &str, to: &str, max_hops: usize) -> Result<Graph> {
        let conn = self.conn();
        let a = SqlAdj(&conn);
        let mut parent: HashMap<String, (String, Edge)> = HashMap::new();
        let mut queue = VecDeque::from([(from.to_owned(), 0usize)]);
        let mut visited: HashSet<String> = HashSet::from([from.to_owned()]);
        let mut hit = from == to;
        while let Some((n, d)) = queue.pop_front() {
            if hit || d >= max_hops.clamp(1, 10) || visited.len() > 50_000 {
                break;
            }
            for (rel, other, out) in a.adj(&n) {
                if !visited.insert(other.clone()) {
                    continue;
                }
                let e = if out {
                    Edge {
                        from: n.clone(),
                        to: other.clone(),
                        rel,
                    }
                } else {
                    Edge {
                        from: other.clone(),
                        to: n.clone(),
                        rel,
                    }
                };
                parent.insert(other.clone(), (n.clone(), e));
                if other == to {
                    hit = true;
                    break;
                }
                queue.push_back((other, d + 1));
            }
        }
        if !hit {
            return Ok(Graph::default());
        }
        let mut ids = vec![to.to_owned()];
        let mut edges = Vec::new();
        let mut cur = to.to_owned();
        while let Some((p, e)) = parent.get(&cur) {
            edges.push(e.clone());
            ids.push(p.clone());
            cur = p.clone();
        }
        ids.reverse();
        edges.reverse();
        Ok(Graph {
            nodes: ids.iter().filter_map(|n| node_of(&a, n)).collect(),
            edges,
        })
    }

    /// Objects linked to an indicator value, see [`linked`].
    pub fn linked_to(&self, ioc: &str) -> Result<Vec<Node>> {
        let conn = self.conn();
        Ok(linked(&SqlAdj(&conn), ioc))
    }

    /// The linked objects of an indicator as a graph: the value, the linked nodes and the
    /// edges among them.
    pub fn indicator_graph(&self, ioc: &str) -> Result<Graph> {
        let nodes = self.linked_to(ioc)?;
        let conn = self.conn();
        let a = SqlAdj(&conn);
        let mut ids: HashSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
        ids.insert(ioc.to_owned());
        // Indicator objects between the value and what they indicate stay on the picture.
        for (_, other, _) in a.adj(ioc) {
            if stix_type(&other) == "indicator" {
                ids.insert(other);
            }
        }
        let mut edges = BTreeSet::new();
        for id in &ids {
            for (rel, other, out) in a.adj(id) {
                if ids.contains(&other) && out {
                    edges.insert(Edge {
                        from: id.clone(),
                        to: other,
                        rel,
                    });
                }
            }
        }
        let mut all: Vec<Node> = ids.iter().filter_map(|n| node_of(&a, n)).collect();
        all.sort();
        Ok(Graph {
            nodes: all,
            edges: edges.into_iter().collect(),
        })
    }

    /// Actor and malware profile lists.
    pub fn profiles(
        &self,
        kinds: &[&str],
        q: Option<&str>,
        cov: &Coverage,
    ) -> Result<Vec<ProfileSummary>> {
        let objs = self.objects(kinds, q, 1000)?;
        let mut out = Vec::new();
        for o in objs {
            let p = self.profile_of(&o, cov)?;
            out.push(ProfileSummary {
                id: o.id,
                kind: o.kind,
                name: o.name,
                external_id: o.external_id,
                aliases: o.aliases,
                techniques: p.techniques.len(),
                covered: p.coverage.covered,
                indicators: p.indicators.len(),
            });
        }
        Ok(out)
    }

    pub fn profile(&self, id: &str, cov: &Coverage) -> Result<Option<Profile>> {
        match self.object(id)? {
            Some(o) => Ok(Some(self.profile_of(&o, cov)?)),
            None => Ok(None),
        }
    }

    fn profile_of(&self, o: &Object, cov: &Coverage) -> Result<Profile> {
        let mut techniques: BTreeMap<String, TechniqueUse> = BTreeMap::new();
        let mut software = BTreeSet::new();
        let mut used_by = BTreeSet::new();
        let mut reports = BTreeSet::new();
        let mut iocs: BTreeSet<String> = BTreeSet::new();
        {
            let conn = self.conn();
            let a = SqlAdj(&conn);
            let mut indicator_holders = vec![o.id.clone()];
            for (rel, other, out) in a.adj(&o.id) {
                let t = stix_type(&other);
                if !is_stix_id(&other) {
                    iocs.insert(other);
                    continue;
                }
                match (t, rel.as_str(), out) {
                    ("attack-pattern", "uses", true) => {
                        let tech = conn
                            .query_row(
                                "SELECT external_id, name, data FROM intel_objects WHERE stix_id = ?1 AND revoked = 0",
                                params![other],
                                |r| {
                                    Ok((
                                        r.get::<_, Option<String>>(0)?,
                                        r.get::<_, String>(1)?,
                                        r.get::<_, String>(2)?,
                                    ))
                                },
                            )
                            .optional()?;
                        if let Some((Some(ext), name, data)) = tech {
                            let data: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
                            let rules = cov.rules(&ext);
                            techniques.insert(
                                ext.clone(),
                                TechniqueUse {
                                    id: ext,
                                    name,
                                    tactics: tactics_of(&data),
                                    rules,
                                    covered: rules > 0,
                                },
                            );
                        }
                    }
                    ("malware" | "tool", "uses", true) => {
                        if let Some(n) = node_of(&a, &other) {
                            software.insert(n);
                        }
                        indicator_holders.push(other);
                    }
                    (_, "uses" | "attributed-to", false)
                        if ACTOR_TYPES.contains(&t)
                            || t == "campaign"
                            || SOFTWARE_TYPES.contains(&t) =>
                    {
                        if let Some(n) = node_of(&a, &other) {
                            used_by.insert(n);
                        }
                    }
                    ("report", _, false) => {
                        if let Some(n) = node_of(&a, &other) {
                            reports.insert(n);
                        }
                    }
                    _ => {}
                }
            }
            // Indicator values: through indicator objects that point at this object or at the
            // software it uses, and values a report about it names.
            for holder in &indicator_holders {
                for (_, other, _) in a.adj(holder) {
                    if stix_type(&other) == "indicator" {
                        for (rel, v, out) in a.adj(&other) {
                            if rel == "pattern" && out {
                                iocs.insert(v);
                            }
                        }
                    } else if !is_stix_id(&other) {
                        iocs.insert(other);
                    }
                }
            }
            for r in &reports {
                for (_, v, out) in a.adj(&r.id) {
                    if out && !is_stix_id(&v) {
                        iocs.insert(v);
                    }
                }
            }
        }
        let mut indicators = Vec::new();
        for r in iocs.into_iter().take(500) {
            let Some((t, v)) = r.split_once(':') else {
                continue;
            };
            let Some(it) = IocType::parse(t) else {
                continue;
            };
            indicators.push(LinkedIndicator {
                ioc_type: t.to_owned(),
                value: v.to_owned(),
                ioc_id: self.find(it, v)?.map(|i| i.id),
            });
        }
        let techniques: Vec<TechniqueUse> = techniques.into_values().collect();
        let covered = techniques.iter().filter(|t| t.covered).count();
        let total = techniques.len();
        Ok(Profile {
            id: o.id.clone(),
            kind: o.kind.clone(),
            name: o.name.clone(),
            external_id: o.external_id.clone(),
            description: o.description.clone(),
            aliases: o.aliases.clone(),
            coverage: CoverageStats {
                covered,
                total,
                percent: (covered * 100).checked_div(total).unwrap_or(0) as u8,
            },
            techniques,
            software: software.into_iter().collect(),
            used_by: used_by.into_iter().collect(),
            indicators,
            reports: reports.into_iter().collect(),
        })
    }

    /// The ATT&CK enterprise matrix from the imported bundle, with what the graph's actors and
    /// software use and what our rules cover. Sub-techniques fold into their parent's cell.
    pub fn attack_matrix(&self, cov: &Coverage) -> Result<Matrix> {
        let conn = self.conn();
        // Tactics in the matrix object's order, else by id.
        let mut tactics: Vec<(String, String, String, String)> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT stix_id, external_id, name, data FROM intel_objects WHERE type = 'x-mitre-tactic' AND revoked = 0",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (sid, ext, name, data) = row?;
                let data: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
                let short = data["x_mitre_shortname"].as_str().unwrap_or("").to_owned();
                tactics.push((sid, ext.unwrap_or_default(), short, name));
            }
        }
        let order: Vec<String> = conn
            .query_row(
                "SELECT data FROM intel_objects WHERE type = 'x-mitre-matrix' AND revoked = 0 ORDER BY modified DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|d| serde_json::from_str::<Value>(&d).ok())
            .and_then(|v| {
                v["tactic_refs"].as_array().map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
            })
            .unwrap_or_default();
        tactics.sort_by_key(|t| {
            (
                order.iter().position(|o| *o == t.0).unwrap_or(usize::MAX),
                t.1.clone(),
            )
        });
        // Techniques and who uses them (directly or through a sub-technique).
        let mut techs: Vec<(String, String, String, Vec<String>)> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT stix_id, external_id, name, data FROM intel_objects
                 WHERE type = 'attack-pattern' AND revoked = 0 AND external_id LIKE 'T%'",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (sid, ext, name, data) = row?;
                let data: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
                techs.push((sid, ext, name, tactics_of(&data)));
            }
        }
        let ext_of: HashMap<&str, &str> =
            techs.iter().map(|t| (t.0.as_str(), t.1.as_str())).collect();
        let mut users: HashMap<String, BTreeSet<String>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT r.to_ref, o.name, o.type FROM intel_relations r
                 JOIN intel_objects o ON o.stix_id = r.from_ref
                 WHERE r.relation = 'uses' AND r.to_ref LIKE 'attack-pattern--%' AND o.revoked = 0",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (to, name, kind) = row?;
                let Some(ext) = ext_of.get(to.as_str()) else {
                    continue;
                };
                let parent = ext.split('.').next().unwrap_or(ext).to_owned();
                let label = if ACTOR_TYPES.contains(&kind.as_str()) {
                    name
                } else {
                    format!("{name} ({kind})")
                };
                users.entry(parent).or_default().insert(label);
            }
        }
        let loaded = !techs.is_empty();
        let mut stats = MatrixStats {
            techniques: 0,
            used: 0,
            covered: 0,
            used_covered: 0,
        };
        let mut out = Vec::new();
        for (_, ext, short, name) in &tactics {
            let mut cells: Vec<MatrixTechnique> = techs
                .iter()
                .filter(|t| !t.1.contains('.') && t.3.iter().any(|p| p == short))
                .map(|t| {
                    let u = users.get(&t.1);
                    let mut adversaries: Vec<String> =
                        u.map(|s| s.iter().cloned().collect()).unwrap_or_default();
                    let used_by = adversaries.len();
                    adversaries.truncate(5);
                    let rules = cov.rules_with_subs(&t.1);
                    MatrixTechnique {
                        id: t.1.clone(),
                        name: t.2.clone(),
                        used_by,
                        adversaries,
                        rules,
                        covered: rules > 0,
                    }
                })
                .collect();
            cells.sort_by(|a, b| a.name.cmp(&b.name));
            for c in &cells {
                stats.techniques += 1;
                stats.used += usize::from(c.used_by > 0);
                stats.covered += usize::from(c.covered);
                stats.used_covered += usize::from(c.used_by > 0 && c.covered);
            }
            out.push(MatrixTactic {
                id: ext.clone(),
                shortname: short.clone(),
                name: name.clone(),
                techniques: cells,
            });
        }
        Ok(Matrix {
            loaded,
            tactics: out,
            stats,
        })
    }

    /// Finds a stored object of one of these types by name or alias, case-insensitively.
    pub(crate) fn find_named(
        conn: &Connection,
        kinds: &[&str],
        name: &str,
    ) -> rusqlite::Result<Option<String>> {
        let lname = name.trim().to_lowercase();
        if lname.is_empty() {
            return Ok(None);
        }
        let mut stmt = conn.prepare_cached(
            "SELECT stix_id, type, name, aliases FROM intel_objects WHERE revoked = 0
             AND (lower(name) = ?1 OR lower(aliases) LIKE ?2 ESCAPE '\\')",
        )?;
        let pat = format!(
            "%\"{}\"%",
            lname
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let rows = stmt.query_map(params![lname, pat], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, t) = row?;
            if kinds.contains(&t.as_str()) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }
}

/// Checks an id given in an API path or query.
pub fn check_node_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 2100 {
        return Err(IntelError::Invalid(
            "a node id is a STIX id or type:value".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::import::import_stix;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    /// A tiny ATT&CK-shaped bundle: two tactics in a matrix, a technique with a sub-technique,
    /// an intrusion set using malware and techniques, an indicator for the malware, a report.
    pub(crate) const MINI_ATTACK: &str = include_str!("../tests/data/mini-attack.json");

    #[test]
    fn shared_report_does_not_copy_all_its_values_per_lookup() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE intel_relations (from_ref, relation, to_ref);
             CREATE TABLE intel_objects (stix_id, type, name, external_id, revoked);
             INSERT INTO intel_objects VALUES ('report--shared','report','common',NULL,0),
                                                ('intrusion-set--test','intrusion-set','actor',NULL,0);
             INSERT INTO intel_relations VALUES ('intrusion-set--test','uses','report--shared');
             WITH RECURSIVE numbers(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM numbers WHERE i < 1000)
             INSERT INTO intel_relations SELECT 'report--shared', 'mentions', 'domain:sample-' || i FROM numbers;"
        ).unwrap();
        let full = MemAdj::load(&conn).unwrap();
        let links = MemAdj::for_links(&conn).unwrap();
        assert_eq!(full.adj("report--shared").len(), 1001);
        assert_eq!(links.adj("report--shared").len(), 1);
        for i in [1, 10, 999, 1000] {
            let key = format!("domain:sample-{i}");
            let expected = super::linked(&full, &key);
            assert_eq!(expected.len(), 2);
            assert_eq!(super::linked(&links, &key), expected);
        }
    }

    #[test]
    fn attack_bundle_builds_profiles_matrix_and_links() {
        let s = IocStore::in_memory().unwrap();
        let r = import_stix(&s, MINI_ATTACK, "mitre-attack", t0()).unwrap();
        assert!(r.objects >= 9, "{r:?}");
        let cov = Coverage::from_ids(["T1059.004"]);
        let actors = s.profiles(ACTOR_TYPES, None, &cov).unwrap();
        assert_eq!(actors.len(), 1);
        assert_eq!(actors[0].name, "APT-Example");
        assert_eq!(actors[0].external_id.as_deref(), Some("G9999"));
        let p = s.profile(&actors[0].id, &cov).unwrap().unwrap();
        assert_eq!(p.aliases, vec!["Example Bear"]);
        let ids: Vec<&str> = p.techniques.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["T1059", "T1071"]);
        assert!(
            !p.techniques[0].covered,
            "a sub-technique rule does not cover the parent"
        );
        assert_eq!(p.techniques[1].tactics, vec!["command-and-control"]);
        assert_eq!(p.software.len(), 1);
        assert_eq!(p.software[0].label, "ExampleRAT");
        assert_eq!(p.coverage.total, 2);
        assert_eq!(p.indicators.len(), 1, "via the malware's indicator: {p:?}");
        assert_eq!(p.indicators[0].value, "203.0.113.50");
        assert!(p.indicators[0].ioc_id.is_some());
        assert_eq!(p.reports.len(), 1);

        let m = s.attack_matrix(&Coverage::from_ids(["T1059.004"])).unwrap();
        assert!(m.loaded);
        let names: Vec<&str> = m.tactics.iter().map(|t| t.shortname.as_str()).collect();
        assert_eq!(names, ["execution", "command-and-control"], "matrix order");
        let exec = &m.tactics[0].techniques;
        assert_eq!(exec.len(), 1, "the sub-technique folds into its parent");
        assert_eq!(exec[0].id, "T1059");
        assert_eq!(
            (exec[0].used_by, exec[0].rules, exec[0].covered),
            (1, 1, true)
        );
        assert_eq!(m.stats.used_covered, 1);

        // The indicator value links to the malware and, through it, to the actor.
        let linked = s.linked_to("ip:203.0.113.50").unwrap();
        let kinds: BTreeSet<&str> = linked.iter().map(|n| n.kind.as_str()).collect();
        assert!(
            kinds.contains("malware") && kinds.contains("intrusion-set"),
            "{linked:?}"
        );
        let g = s.indicator_graph("ip:203.0.113.50").unwrap();
        assert!(g.edges.iter().any(|e| e.rel == "indicates"), "{g:?}");

        let n = s.neighbors(&actors[0].id, 1, 50).unwrap();
        assert!(n.nodes.len() >= 4, "{n:?}");
        let path = s.path("ip:203.0.113.50", &actors[0].id, 6).unwrap();
        assert_eq!(path.nodes.first().unwrap().id, "ip:203.0.113.50");
        assert_eq!(path.nodes.last().unwrap().id, actors[0].id);
        assert_eq!(path.edges.len(), path.nodes.len() - 1);
        assert!(
            s.path("ip:203.0.113.50", "nowhere--1", 6)
                .unwrap()
                .nodes
                .is_empty()
        );

        let mem = MemAdj::load(&s.conn()).unwrap();
        assert_eq!(
            linked,
            super::linked(&mem, "ip:203.0.113.50"),
            "memory and SQL agree"
        );
        let projection = MemAdj::for_links(&s.conn()).unwrap();
        assert_eq!(linked, super::linked(&projection, "ip:203.0.113.50"));
    }

    #[test]
    fn newer_versions_replace_older_and_objects_search() {
        let s = IocStore::in_memory().unwrap();
        let v1 = r#"{"type":"malware","id":"malware--11111111-1111-4111-8111-111111111111","name":"Old","modified":"2026-01-01T00:00:00Z","aliases":["X"]}"#;
        let v2 = v1
            .replace("\"Old\"", "\"New\"")
            .replace("2026-01-01", "2026-02-01");
        import_stix(&s, &v2, "a", t0()).unwrap();
        import_stix(&s, v1, "a", t0()).unwrap();
        let o = s
            .object("malware--11111111-1111-4111-8111-111111111111")
            .unwrap()
            .unwrap();
        assert_eq!(o.name, "New", "an older version does not overwrite");
        assert_eq!(
            s.objects(&["malware"], Some("x"), 10).unwrap().len(),
            1,
            "alias search"
        );
        assert_eq!(s.objects(&["tool"], None, 10).unwrap().len(), 0);
        assert_eq!(
            IocStore::find_named(&s.conn(), &["malware"], "new")
                .unwrap()
                .as_deref(),
            Some("malware--11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(
            IocStore::find_named(&s.conn(), &["malware"], "x")
                .unwrap()
                .as_deref(),
            Some("malware--11111111-1111-4111-8111-111111111111")
        );
        assert!(made_id("malware", "Emotet").starts_with("malware--"));
        assert_eq!(made_id("malware", "Emotet"), made_id("malware", "emotet"));
        assert!(is_stix_id("malware--x") && !is_stix_id("domain:xn--80a.example"));
    }

    #[test]
    fn coverage_counts_parents_and_subs() {
        let c = Coverage::from_ids(["T1059", "t1110.003"]);
        assert_eq!(c.rules("T1059.004"), 1, "parent covers the sub-technique");
        assert_eq!(c.rules("T1110"), 0);
        assert_eq!(c.rules_with_subs("T1110"), 1);
        assert_eq!(c.rules("T1110.003"), 1);
    }
}
