//! Intel reports: STIX `report` objects in the graph, written in the UI or imported. A
//! report links indicators, graph objects and ATT&CK techniques and carries a TLP marking.

use crate::error::{IntelError, Result};
use crate::graph::{Adjacency, Node, SqlAdj, add_edge, is_stix_id, made_id, parse_time};
use crate::model::IocType;
use crate::store::{IocStore, from_ts, ioc_ref, ts};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const TLPS: &[&str] = &["clear", "green", "amber", "amber+strict", "red"];

/// The TLP 2.0 marking definition ids, for export.
pub fn tlp_marking(tlp: &str) -> Option<&'static str> {
    Some(match tlp {
        "clear" => "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        "green" => "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        "amber" => "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        "amber+strict" => "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
        "red" => "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
        _ => return None,
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportSpec {
    pub title: String,
    #[serde(default)]
    pub body: String,
    pub tlp: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub published: Option<OffsetDateTime>,
    /// `type:value` references, e.g. `ip:203.0.113.7`.
    #[serde(default)]
    pub indicators: Vec<String>,
    /// STIX ids of graph objects.
    #[serde(default)]
    pub objects: Vec<String>,
    /// ATT&CK technique ids.
    #[serde(default)]
    pub techniques: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportIndicator {
    #[serde(rename = "type")]
    pub ioc_type: String,
    pub value: String,
    pub ioc_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TechniqueRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub id: String,
    pub title: String,
    pub body: String,
    pub tlp: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub published: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub modified: OffsetDateTime,
    pub author: String,
    pub source: String,
    pub indicators: Vec<ReportIndicator>,
    pub objects: Vec<Node>,
    pub techniques: Vec<TechniqueRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportSummary {
    pub id: String,
    pub title: String,
    pub tlp: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub published: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub modified: OffsetDateTime,
    pub source: String,
    pub indicators: usize,
    pub objects: usize,
    pub techniques: usize,
}

type ReportRow = (String, String, String, i64, i64, Value);

fn bad(m: impl Into<String>) -> IntelError {
    IntelError::Invalid(m.into())
}

fn rfc(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

impl IocStore {
    /// Title, body, source, modified, added and the STIX object of a stored report.
    fn report_row(&self, id: &str) -> Result<Option<ReportRow>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT name, description, source, modified, added, data FROM intel_objects
                 WHERE stix_id = ?1 AND type = 'report'",
                params![id],
                |r| {
                    let d: String = r.get(5)?;
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        serde_json::from_str(&d).unwrap_or(Value::Null),
                    ))
                },
            )
            .optional()?)
    }

    pub fn report(&self, id: &str) -> Result<Option<Report>> {
        let Some((title, body, source, modified, added, data)) = self.report_row(id)? else {
            return Ok(None);
        };
        let mut indicators = Vec::new();
        let mut objects = Vec::new();
        let mut techniques: Vec<TechniqueRef> = Vec::new();
        let edges: Vec<(String, String, bool)> = {
            let conn = self.conn();
            SqlAdj(&conn).adj(id)
        };
        for (rel, other, out) in edges {
            if !out || rel != "object-ref" {
                continue;
            }
            if !is_stix_id(&other) {
                if let Some((t, v)) = other.split_once(':')
                    && let Some(it) = IocType::parse(t)
                {
                    indicators.push(ReportIndicator {
                        ioc_type: t.to_owned(),
                        value: v.to_owned(),
                        ioc_id: self.find(it, v)?.map(|i| i.id),
                    });
                }
                continue;
            }
            let info = {
                let conn = self.conn();
                SqlAdj(&conn).info(&other)
            };
            match info {
                Some((kind, label, Some(ext))) if kind == "attack-pattern" => {
                    techniques.push(TechniqueRef {
                        id: ext,
                        name: label,
                    })
                }
                Some((kind, label, external_id)) if kind != "indicator" => objects.push(Node {
                    id: other,
                    kind,
                    label,
                    external_id,
                }),
                _ => {}
            }
        }
        for t in data["x_soc_techniques"].as_array().into_iter().flatten() {
            if let Some(t) = t.as_str()
                && !techniques.iter().any(|x| x.id == t)
            {
                techniques.push(TechniqueRef {
                    id: t.to_owned(),
                    name: String::new(),
                });
            }
        }
        indicators.sort_by(|a, b| (&a.ioc_type, &a.value).cmp(&(&b.ioc_type, &b.value)));
        objects.sort();
        techniques.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Some(Report {
            id: id.to_owned(),
            title,
            body,
            tlp: data["x_soc_tlp"].as_str().unwrap_or("clear").to_owned(),
            published: parse_time(&data["published"]),
            created: parse_time(&data["created"]).unwrap_or_else(|| from_ts(added)),
            modified: from_ts(modified),
            author: data["x_soc_author"]
                .as_str()
                .map_or_else(|| source.clone(), str::to_owned),
            source,
            indicators,
            objects,
            techniques,
        }))
    }

    /// Reports, newest first, optionally filtered by a substring of the title.
    pub fn reports(&self, q: Option<&str>) -> Result<Vec<ReportSummary>> {
        let ids: Vec<String> = {
            let conn = self.conn();
            let pat = format!(
                "%{}%",
                q.unwrap_or("")
                    .trim()
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            );
            let mut stmt = conn.prepare(
                "SELECT stix_id FROM intel_objects WHERE type = 'report' AND revoked = 0
                 AND name LIKE ?1 ESCAPE '\\' ORDER BY modified DESC LIMIT 500",
            )?;
            let rows = stmt.query_map(params![pat], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(r) = self.report(&id)? {
                out.push(ReportSummary {
                    id: r.id,
                    title: r.title,
                    tlp: r.tlp,
                    published: r.published,
                    modified: r.modified,
                    source: r.source,
                    indicators: r.indicators.len(),
                    objects: r.objects.len(),
                    techniques: r.techniques.len(),
                });
            }
        }
        Ok(out)
    }

    /// Creates a report (`id` none) or replaces one; returns it.
    pub fn save_report(
        &self,
        id: Option<&str>,
        spec: &ReportSpec,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Report>> {
        let title = spec.title.trim();
        if title.is_empty() || title.len() > 300 {
            return Err(bad("a report title is 1 to 300 characters"));
        }
        if spec.body.len() > 512 * 1024 {
            return Err(bad("a report body is at most 512 KiB"));
        }
        let tlp = spec.tlp.trim().to_ascii_lowercase();
        if !TLPS.contains(&tlp.as_str()) {
            return Err(bad("tlp is clear, green, amber, amber+strict or red"));
        }
        let mut refs: Vec<String> = Vec::new();
        for r in &spec.indicators {
            let (t, v) = r
                .split_once(':')
                .ok_or_else(|| bad(format!("{r:?} is not type:value")))?;
            let it =
                IocType::parse(t).ok_or_else(|| bad(format!("{t:?} is not an indicator type")))?;
            let v = crate::model::normalize(it, v)?;
            refs.push(ioc_ref(it, &v));
        }
        for o in &spec.objects {
            if !is_stix_id(o) || self.object(o)?.is_none() {
                return Err(bad(format!("no graph object {o}")));
            }
            refs.push(o.clone());
        }
        let mut unresolved = Vec::new();
        for t in &spec.techniques {
            let t = t.trim().to_ascii_uppercase();
            let found: Option<String> = self
                .conn()
                .query_row(
                    "SELECT stix_id FROM intel_objects WHERE type = 'attack-pattern' AND external_id = ?1",
                    params![t],
                    |r| r.get(0),
                )
                .optional()?;
            match found {
                Some(sid) => refs.push(sid),
                None if t.starts_with('T') && t.len() <= 12 => unresolved.push(t),
                None => return Err(bad(format!("{t:?} is not a technique id"))),
            }
        }
        let (rid, created, source) = match id {
            Some(id) => match self.report_row(id)? {
                Some((_, _, source, _, added, data)) => (
                    id.to_owned(),
                    parse_time(&data["created"]).unwrap_or_else(|| from_ts(added)),
                    source,
                ),
                None => return Ok(None),
            },
            None => (
                made_id("report", &uuid::Uuid::new_v4().to_string()),
                now,
                "analyst".to_owned(),
            ),
        };
        let mut stix_refs: Vec<&String> = refs.iter().filter(|r| is_stix_id(r)).collect();
        stix_refs.sort();
        stix_refs.dedup();
        let data = json!({
            "type": "report", "spec_version": "2.1", "id": rid, "name": title,
            "description": spec.body,
            "published": rfc(spec.published.unwrap_or(now)),
            "created": rfc(created), "modified": rfc(now),
            "object_refs": stix_refs,
            "object_marking_refs": tlp_marking(&tlp).into_iter().collect::<Vec<_>>(),
            "x_soc_tlp": tlp, "x_soc_author": author,
            "x_soc_techniques": unresolved,
        });
        self.in_batch(|| {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO intel_objects (stix_id, type, name, description, aliases, external_id,
                   modified, added, revoked, source, data)
                 VALUES (?1, 'report', ?2, ?3, '[]', NULL, ?4, ?5, 0, ?6, ?7)
                 ON CONFLICT(stix_id) DO UPDATE SET name = excluded.name,
                   description = excluded.description, modified = excluded.modified,
                   data = excluded.data",
                params![
                    rid,
                    title,
                    spec.body,
                    ts(now),
                    ts(now),
                    source,
                    data.to_string()
                ],
            )?;
            conn.execute(
                "DELETE FROM intel_relations WHERE from_ref = ?1 AND relation = 'object-ref'",
                params![rid],
            )?;
            for r in &refs {
                add_edge(&conn, &rid, "object-ref", r, &source, now)?;
            }
            Ok(())
        })?;
        self.report(&rid)
    }

    pub fn delete_report(&self, id: &str) -> Result<bool> {
        if self.report_row(id)?.is_none() {
            return Ok(false);
        }
        self.in_batch(|| {
            let conn = self.conn();
            conn.execute("DELETE FROM intel_objects WHERE stix_id = ?1", params![id])?;
            conn.execute(
                "DELETE FROM intel_relations WHERE from_ref = ?1 OR to_ref = ?1",
                params![id],
            )?;
            Ok(true)
        })
    }

    /// Reports that link an indicator reference, directly or through an indicator object.
    pub fn reports_for(&self, ioc: &str) -> Result<Vec<Node>> {
        Ok(self
            .linked_to(ioc)?
            .into_iter()
            .filter(|n| n.kind == "report")
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::import_stix;
    use crate::model::NewIoc;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn analyst_reports_link_indicators_objects_and_techniques() {
        let s = IocStore::in_memory().unwrap();
        import_stix(&s, crate::graph::tests::MINI_ATTACK, "mitre-attack", now()).unwrap();
        s.upsert(&NewIoc::new(IocType::Domain, "c2.example", "manual"), now())
            .unwrap();
        let spec = ReportSpec {
            title: "Weekly".into(),
            body: "# Findings\nText.".into(),
            tlp: "AMBER".into(),
            published: None,
            indicators: vec!["domain:C2.example".into(), "ip:198.51.100.40".into()],
            objects: vec!["intrusion-set--1c1e2f4a-0b3d-4b5e-9a6f-7d8c9e0f1a2b".into()],
            techniques: vec!["t1059".into(), "T1999".into()],
        };
        let r = s.save_report(None, &spec, "ana", now()).unwrap().unwrap();
        assert_eq!(
            (r.tlp.as_str(), r.author.as_str(), r.source.as_str()),
            ("amber", "ana", "analyst")
        );
        assert_eq!(r.indicators.len(), 2);
        assert!(
            r.indicators
                .iter()
                .any(|i| i.value == "c2.example" && i.ioc_id.is_some())
        );
        assert_eq!(r.objects.len(), 1);
        let t: Vec<&str> = r.techniques.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(t, ["T1059", "T1999"], "an unknown technique is kept by id");
        assert_eq!(s.reports_for("domain:c2.example").unwrap()[0].id, r.id);

        let edited = ReportSpec {
            indicators: vec![],
            tlp: "red".into(),
            ..spec.clone()
        };
        let r2 = s
            .save_report(Some(&r.id), &edited, "bob", now())
            .unwrap()
            .unwrap();
        assert_eq!((r2.tlp.as_str(), r2.indicators.len()), ("red", 0));
        assert_eq!(r2.created, r.created);
        assert!(
            s.save_report(Some("report--nope"), &edited, "bob", now())
                .unwrap()
                .is_none()
        );
        for bad in [
            ReportSpec {
                tlp: "white".into(),
                ..spec.clone()
            },
            ReportSpec {
                title: " ".into(),
                ..spec.clone()
            },
            ReportSpec {
                indicators: vec!["nope".into()],
                ..spec.clone()
            },
            ReportSpec {
                objects: vec!["malware--missing".into()],
                ..spec.clone()
            },
        ] {
            assert!(s.save_report(None, &bad, "ana", now()).is_err());
        }
        // The imported STIX report shows too, with its marking as TLP.
        let list = s.reports(None).unwrap();
        assert_eq!(list.len(), 2);
        let imported = list.iter().find(|r| r.source == "mitre-attack").unwrap();
        assert_eq!(imported.tlp, "amber");
        assert_eq!(
            imported.indicators, 1,
            "values of the indicator object it references"
        );
        assert!(s.delete_report(&r.id).unwrap());
        assert!(!s.delete_report(&r.id).unwrap());
        assert_eq!(s.reports(Some("weekly")).unwrap().len(), 0);
    }
}
