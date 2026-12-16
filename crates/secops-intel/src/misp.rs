//! MISP: event JSON import (attributes with `to_ids` become indicators, galaxy clusters become
//! graph objects, the event becomes a report) and a MISP-format feed of our own indicators.

use crate::error::{IntelError, Result};
use crate::graph::{NAMESPACE, add_edge, made_id, store_object};
use crate::import::{ImportReport, misp_type};
use crate::model::{Ioc, IocType, NewIoc, refang};
use crate::store::{Chunk, IocStore, ioc_ref};
use secops_core::Severity;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A MISP event document: `{"Event": {...}}`, or an array or `response` list of them.
pub fn is_misp_event(doc: &Value) -> bool {
    events(doc).next().is_some()
}

fn events(doc: &Value) -> impl Iterator<Item = &Value> {
    let list: Vec<&Value> = match doc {
        Value::Object(_) if doc["Event"].is_object() => vec![&doc["Event"]],
        Value::Object(_) if doc["response"].is_array() => doc["response"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e["Event"].is_object().then_some(&e["Event"]))
            .collect(),
        Value::Array(a) => a
            .iter()
            .filter_map(|e| e["Event"].is_object().then_some(&e["Event"]))
            .collect(),
        _ => Vec::new(),
    };
    list.into_iter()
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64() == Some(1),
        Value::String(s) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn tag_names(v: &Value) -> Vec<String> {
    v["Tag"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["name"].as_str().map(|n| n.to_ascii_lowercase()))
        .collect()
}

fn epoch(v: &Value) -> Option<OffsetDateTime> {
    let n = match v {
        Value::String(s) => s.parse::<i64>().ok()?,
        Value::Number(n) => n.as_i64()?,
        _ => return None,
    };
    OffsetDateTime::from_unix_timestamp(n).ok()
}

/// The graph type a MISP galaxy stands for, by the galaxy's `type`.
fn galaxy_kind(t: &str) -> Option<&'static str> {
    let t = t.to_ascii_lowercase();
    Some(match t.as_str() {
        "threat-actor" | "mitre-intrusion-set" | "mitre-enterprise-attack-intrusion-set" => {
            "intrusion-set"
        }
        "mitre-attack-pattern" | "mitre-enterprise-attack-attack-pattern" => "attack-pattern",
        "mitre-tool" | "tool" | "mitre-enterprise-attack-tool" => "tool",
        "mitre-malware"
        | "malpedia"
        | "ransomware"
        | "banker"
        | "stealer"
        | "rat"
        | "botnet"
        | "backdoor"
        | "android"
        | "mitre-enterprise-attack-malware" => "malware",
        _ => return None,
    })
}

/// Stores a galaxy cluster as a graph object, reusing an object we already hold under the same
/// name, alias or ATT&CK id. Returns its STIX id.
fn cluster_object(
    store: &IocStore,
    galaxy_type: &str,
    c: &Value,
    source: &str,
    when: OffsetDateTime,
    now: OffsetDateTime,
    report: &mut ImportReport,
) -> Result<Option<String>> {
    let Some(kind) = galaxy_kind(c["type"].as_str().unwrap_or(galaxy_type)) else {
        return Ok(None);
    };
    let Some(value) = c["value"].as_str().filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let synonyms: Vec<String> = c["meta"]["synonyms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_owned))
        .collect();
    let conn = store.conn();
    // ATT&CK clusters are named "Name - T1059"; their id links them to the imported matrix.
    let attack_id = value
        .rsplit(" - ")
        .next()
        .filter(|t| t.starts_with('T') || t.starts_with('G') || t.starts_with('S'))
        .filter(|t| {
            t[1..]
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(str::to_owned);
    let name = match &attack_id {
        Some(t) => value.strip_suffix(&format!(" - {t}")).unwrap_or(value),
        None => value,
    };
    if let Some(t) = &attack_id {
        let found: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
            "SELECT stix_id FROM intel_objects WHERE external_id = ?1 AND type = ?2",
            rusqlite::params![t, kind],
            |r| r.get(0),
        ))?;
        if let Some(id) = found {
            return Ok(Some(id));
        }
    }
    let kinds: &[&str] = if kind == "intrusion-set" {
        &["intrusion-set", "threat-actor"]
    } else {
        &[kind]
    };
    for n in std::iter::once(name).chain(synonyms.iter().map(String::as_str)) {
        if let Some(id) = IocStore::find_named(&conn, kinds, n)? {
            return Ok(Some(id));
        }
    }
    let id = match c["uuid"]
        .as_str()
        .and_then(|u| uuid::Uuid::parse_str(u).ok())
    {
        Some(u) => format!("{kind}--{u}"),
        None => made_id(kind, name),
    };
    let mut obj = json!({
        "type": kind, "id": id, "name": name,
        "description": c["description"].as_str().unwrap_or(""),
        "aliases": synonyms,
        "modified": when.format(&Rfc3339).unwrap_or_default(),
    });
    if let Some(t) = attack_id {
        obj["external_references"] = json!([{"source_name": "mitre-attack", "external_id": t}]);
    }
    if store_object(&conn, &obj, source, now)? {
        report.objects += 1;
    }
    Ok(Some(id))
}

/// Imports MISP events: `to_ids` attributes (also inside MISP objects) become indicators,
/// galaxy clusters become graph objects, and each event becomes a report linking both.
pub fn import_misp_event(
    store: &IocStore,
    doc: &Value,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    if !is_misp_event(doc) {
        return Err(IntelError::Invalid("not a MISP event".into()));
    }
    store.in_chunks(|chunk| {
        let mut report = ImportReport::default();
        for ev in events(doc) {
            import_one(store, chunk, ev, source, now, &mut report)?;
        }
        Ok(report)
    })
}

fn import_one(
    store: &IocStore,
    chunk: &mut Chunk<'_>,
    ev: &Value,
    source: &str,
    now: OffsetDateTime,
    report: &mut ImportReport,
) -> Result<()> {
    let info = ev["info"].as_str().unwrap_or("MISP event");
    let when = epoch(&ev["timestamp"]).unwrap_or(now);
    let event_tags = tag_names(ev);
    let level = match &ev["threat_level_id"] {
        Value::String(s) => s.parse::<u64>().ok(),
        v => v.as_u64(),
    };
    let (confidence, severity) = match level {
        Some(1) => (80, Severity::High),
        Some(2) => (60, Severity::Medium),
        Some(3) => (40, Severity::Low),
        _ => (50, Severity::Medium),
    };
    let mut objects: Vec<String> = Vec::new();
    for g in ev["Galaxy"].as_array().into_iter().flatten() {
        let gtype = g["type"].as_str().unwrap_or("");
        for c in g["GalaxyCluster"].as_array().into_iter().flatten() {
            if let Some(id) = cluster_object(store, gtype, c, source, when, now, report)? {
                objects.push(id);
            }
        }
    }
    let attrs: Vec<&Value> = ev["Attribute"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(
            ev["Object"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|o| o["Attribute"].as_array().into_iter().flatten()),
        )
        .collect();
    let mut values: Vec<String> = Vec::new();
    for a in attrs {
        if !truthy(&a["to_ids"]) || a["deleted"].as_bool().unwrap_or(false) {
            report.skipped += 1;
            continue;
        }
        let Some((t, side)) = a["type"].as_str().and_then(misp_type) else {
            report.skipped += 1;
            continue;
        };
        let raw = a["value"].as_str().unwrap_or("");
        let v = refang(raw.split('|').nth(side).unwrap_or(raw));
        let mut n = NewIoc::new(t, &v, source);
        n.confidence = confidence;
        n.severity = severity;
        n.description = a["comment"]
            .as_str()
            .filter(|c| !c.is_empty())
            .unwrap_or(info)
            .to_owned();
        n.tags = event_tags.clone();
        n.tags.extend(tag_names(a));
        if let Some(c) = a["category"].as_str() {
            n.tags.push(c.to_ascii_lowercase());
        }
        n.tags.sort();
        n.tags.dedup();
        n.first_seen = epoch(&a["first_seen"]).or_else(|| epoch(&a["timestamp"]));
        if let Some(ioc) = report.add(store, &n, now) {
            let r = ioc_ref(ioc.ioc_type, &ioc.value);
            for g in a["Galaxy"].as_array().into_iter().flatten() {
                let gtype = g["type"].as_str().unwrap_or("");
                for c in g["GalaxyCluster"].as_array().into_iter().flatten() {
                    if let Some(id) = cluster_object(store, gtype, c, source, when, now, report)?
                        && add_edge(&store.conn(), &r, "related-to", &id, source, now)?
                    {
                        report.relations += 1;
                    }
                }
            }
            values.push(r);
        }
        chunk.step()?;
    }
    let Some(uuid) = ev["uuid"]
        .as_str()
        .and_then(|u| uuid::Uuid::parse_str(u).ok())
    else {
        return Ok(());
    };
    let rid = format!("report--{uuid}");
    let tlp = event_tags.iter().find_map(|t| {
        t.strip_prefix("tlp:").map(|l| {
            if l == "white" {
                "clear".to_owned()
            } else {
                l.to_owned()
            }
        })
    });
    let mut obj = json!({
        "type": "report", "id": rid, "name": info,
        "description": info,
        "published": ev["date"].as_str().map(|d| format!("{d}T00:00:00Z")).unwrap_or_default(),
        "modified": when.format(&Rfc3339).unwrap_or_default(),
        "object_refs": objects,
        "labels": event_tags,
    });
    if let Some(t) = tlp {
        obj["x_soc_tlp"] = Value::String(t);
    }
    if store_object(&store.conn(), &obj, source, now)? {
        report.objects += 1;
    }
    for target in objects.iter().chain(values.iter()) {
        if add_edge(&store.conn(), &rid, "object-ref", target, source, now)? {
            report.relations += 1;
        }
        chunk.step()?;
    }
    Ok(())
}

/// The MISP attribute type and category for an indicator.
fn misp_attr_type(i: &Ioc) -> (&'static str, &'static str) {
    match i.ioc_type {
        IocType::Ip | IocType::Cidr => ("ip-dst", "Network activity"),
        IocType::Domain => ("domain", "Network activity"),
        IocType::Url => ("url", "Network activity"),
        IocType::Email => ("email-src", "Payload delivery"),
        IocType::Fingerprint if i.value.len() == 32 => ("ja3-fingerprint-md5", "Network activity"),
        IocType::Fingerprint => ("ja4-fingerprint", "Network activity"),
        IocType::Hash => (
            match i.value.len() {
                32 => "md5",
                40 => "sha1",
                128 => "sha512",
                _ => "sha256",
            },
            "Payload delivery",
        ),
    }
}

/// The one event of our feed; its uuid never changes so subscribers update it in place.
pub fn export_uuid() -> uuid::Uuid {
    uuid::Uuid::new_v5(&NAMESPACE, b"airgap-secops:misp-feed")
}

fn org() -> Value {
    json!({"name": "airgap-secops", "uuid": uuid::Uuid::new_v5(&NAMESPACE, b"airgap-secops:org").to_string()})
}

/// A MISP event holding the given indicators as `to_ids` attributes.
pub fn export_event(iocs: &[(Ioc, u8)], now: OffsetDateTime) -> Value {
    let stamp = iocs
        .iter()
        .map(|(i, _)| i.last_seen)
        .max()
        .unwrap_or(now)
        .unix_timestamp();
    let attrs: Vec<Value> = iocs
        .iter()
        .map(|(i, score)| {
            let (t, cat) = misp_attr_type(i);
            json!({
                "uuid": uuid::Uuid::new_v5(&NAMESPACE, ioc_ref(i.ioc_type, &i.value).as_bytes()).to_string(),
                "type": t, "category": cat, "value": i.value, "to_ids": true,
                "comment": format!("score {score}; {}", i.description),
                "timestamp": i.last_seen.unix_timestamp().to_string(),
                "first_seen": i.first_seen.format(&Rfc3339).unwrap_or_default(),
                "Tag": i.tags.iter().map(|t| json!({"name": t})).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({"Event": {
        "uuid": export_uuid().to_string(),
        "info": "airgap-secops active indicators",
        "date": now.date().to_string(),
        "timestamp": stamp.to_string(),
        "published": true, "analysis": "2", "threat_level_id": "4", "distribution": "0",
        "Orgc": org(),
        "Tag": [{"name": "tlp:amber"}],
        "Attribute": attrs,
    }})
}

/// The feed's `manifest.json` for an exported event.
pub fn export_manifest(event: &Value) -> Value {
    let e = &event["Event"];
    let mut m = serde_json::Map::new();
    m.insert(
        e["uuid"].as_str().unwrap_or_default().to_owned(),
        json!({
            "info": e["info"], "Orgc": e["Orgc"], "Tag": e["Tag"], "date": e["date"],
            "analysis": e["analysis"], "threat_level_id": e["threat_level_id"],
            "timestamp": e["timestamp"],
        }),
    );
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    pub(crate) const EVENT: &str = include_str!("../tests/data/misp-event.json");

    #[test]
    fn to_ids_attributes_become_indicators_and_galaxies_objects() {
        let s = IocStore::in_memory().unwrap();
        let doc: Value = serde_json::from_str(EVENT).unwrap();
        assert!(is_misp_event(&doc));
        let r = import_misp_event(&s, &doc, "circl", t0()).unwrap();
        assert_eq!((r.added, r.skipped), (3, 2), "{r:?}");
        let ip = s.find(IocType::Ip, "198.51.100.23").unwrap().unwrap();
        assert!(ip.tags.contains(&"tlp:green".to_owned()), "{:?}", ip.tags);
        assert_eq!(ip.severity, Severity::High);
        assert!(
            s.find(IocType::Domain, "evil.example").unwrap().is_none(),
            "to_ids false"
        );
        assert!(
            s.find(IocType::Hash, "44d88612fea8a8f36de82e1278abb02f")
                .unwrap()
                .is_some(),
            "object attribute, filename|md5"
        );
        let report = s
            .object("report--5bfb0a4e-0a2c-4b65-9d34-0a0b0c0d0e0f")
            .unwrap()
            .unwrap();
        assert_eq!(report.data["x_soc_tlp"], "green");
        let linked = s.linked_to("ip:198.51.100.23").unwrap();
        let names: Vec<&str> = linked.iter().map(|n| n.label.as_str()).collect();
        assert!(
            names.contains(&"Sofacy") && names.contains(&"X-Agent"),
            "{names:?}"
        );
        let actor = s.objects(&["intrusion-set"], Some("APT28"), 5).unwrap();
        assert_eq!(actor.len(), 1, "synonyms become aliases");
        // Importing again changes nothing new.
        let again = import_misp_event(&s, &doc, "circl", t0()).unwrap();
        assert_eq!((again.added, again.relations), (0, 0));
        assert!(import_misp_event(&s, &json!({"x": 1}), "c", t0()).is_err());
    }

    #[test]
    fn export_round_trips_through_the_importer() {
        let s = IocStore::in_memory().unwrap();
        let mut n = NewIoc::new(IocType::Hash, &"ab".repeat(32), "manual");
        n.tags = vec!["c2".into()];
        let (h, _) = s.upsert(&n, t0()).unwrap();
        let (d, _) = s
            .upsert(&NewIoc::new(IocType::Domain, "bad.example", "manual"), t0())
            .unwrap();
        let ev = export_event(&[(h, 60), (d, 40)], t0());
        assert_eq!(ev["Event"]["Attribute"][0]["type"], "sha256");
        let m = export_manifest(&ev);
        assert!(m[export_uuid().to_string()]["timestamp"].is_string());
        let other = IocStore::in_memory().unwrap();
        let r = import_misp_event(&other, &ev, "peer", t0()).unwrap();
        assert_eq!(r.added, 2);
        assert!(
            other
                .find(IocType::Domain, "bad.example")
                .unwrap()
                .is_some()
        );
    }
}
