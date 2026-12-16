//! The read-only TAXII 2.1 server over our indicators and graph, its client tokens (stored as
//! sha256), and the MISP feed of active indicators.

use crate::error::{IntelError, Result};
use crate::graph::NAMESPACE;
use crate::model::{Ioc, IocType};
use crate::store::{IocStore, from_ts, ioc_ref, ts};
use base64::Engine;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const MEDIA_TYPE: &str = "application/taxii+json;version=2.1";
pub const STIX_MEDIA_TYPE: &str = "application/stix+json;version=2.1";
pub const INDICATORS: &str = "4f2b6c1e-8d3a-4e5f-9a7b-0c1d2e3f4a5b";
pub const GRAPH: &str = "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d";

/// The STIX id of an indicator value: the same value always gets the same id.
pub fn indicator_id(t: IocType, value: &str) -> String {
    format!(
        "indicator--{}",
        uuid::Uuid::new_v5(&NAMESPACE, ioc_ref(t, value).as_bytes())
    )
}

fn rfc(t: OffsetDateTime) -> String {
    // TAXII and STIX timestamps carry milliseconds.
    let t = t
        .replace_nanosecond(t.millisecond() as u32 * 1_000_000)
        .unwrap_or(t);
    t.format(&Rfc3339).unwrap_or_default()
}

fn quote(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\'', "\\'")
}

/// The STIX pattern for an indicator.
pub fn stix_pattern(t: IocType, value: &str) -> String {
    let v = quote(value);
    match t {
        IocType::Ip | IocType::Cidr => {
            let kind = if value.contains(':') {
                "ipv6-addr"
            } else {
                "ipv4-addr"
            };
            format!("[{kind}:value = '{v}']")
        }
        IocType::Domain => format!("[domain-name:value = '{v}']"),
        IocType::Url => format!("[url:value = '{v}']"),
        IocType::Email => format!("[email-addr:value = '{v}']"),
        // STIX 2.1 has no object for TLS and SSH fingerprints; a custom one round-trips.
        IocType::Fingerprint => format!("[x-fingerprint:value = '{v}']"),
        IocType::Hash => {
            let algo = match value.len() {
                32 => "MD5",
                40 => "'SHA-1'",
                128 => "'SHA-512'",
                _ => "'SHA-256'",
            };
            format!("[file:hashes.{algo} = '{v}']")
        }
    }
}

/// An indicator as a STIX 2.1 indicator object; `confidence` is its score.
pub fn stix_indicator(i: &Ioc, score: u8) -> Value {
    let mut o = json!({
        "type": "indicator", "spec_version": "2.1",
        "id": indicator_id(i.ioc_type, &i.value),
        "created": rfc(i.first_seen), "modified": rfc(i.last_seen),
        "name": i.value,
        "description": i.description,
        "indicator_types": ["malicious-activity"],
        "pattern": stix_pattern(i.ioc_type, &i.value),
        "pattern_type": "stix",
        "valid_from": rfc(i.first_seen),
        "confidence": score,
        "labels": i.tags,
    });
    if let Some(e) = i.expires {
        // valid_until must be later than valid_from.
        if e > i.first_seen {
            o["valid_until"] = Value::String(rfc(e));
        }
    }
    o
}

pub fn discovery() -> Value {
    json!({
        "title": "airgap-secops TAXII",
        "description": "Read-only TAXII 2.1 view of airgap-secops threat intelligence",
        "default": "/taxii2/api/",
        "api_roots": ["/taxii2/api/"],
    })
}

pub fn api_root() -> Value {
    json!({
        "title": "airgap-secops",
        "versions": ["application/taxii+json;version=2.1"],
        "max_content_length": 104_857_600,
    })
}

pub fn collection(id: &str) -> Option<Value> {
    let (title, description) = match id {
        INDICATORS => (
            "indicators",
            "Indicators as STIX indicator objects; confidence is the score",
        ),
        GRAPH => ("graph", "Knowledge graph objects and their relationships"),
        _ => return None,
    };
    Some(json!({
        "id": id, "title": title, "description": description,
        "can_read": true, "can_write": false,
        "media_types": [STIX_MEDIA_TYPE],
    }))
}

pub fn collections() -> Value {
    json!({"collections": [collection(INDICATORS), collection(GRAPH)]})
}

/// Parameters of an objects or manifest request.
#[derive(Debug, Clone, Default)]
pub struct Page {
    pub added_after: Option<OffsetDateTime>,
    pub limit: usize,
    pub next: Option<String>,
    pub types: Vec<String>,
    pub ids: Vec<String>,
}

/// One page of a collection.
#[derive(Debug, Clone, Serialize)]
pub struct Envelope {
    pub more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    pub objects: Vec<Value>,
    #[serde(skip)]
    pub first_added: Option<OffsetDateTime>,
    #[serde(skip)]
    pub last_added: Option<OffsetDateTime>,
    /// `(id, date_added, version)` per object, for the manifest.
    #[serde(skip)]
    pub manifest: Vec<(String, OffsetDateTime, String)>,
}

impl Envelope {
    /// The manifest form of this page.
    pub fn manifest_json(&self) -> Value {
        let mut v = json!({
            "more": self.more,
            "objects": self.manifest.iter().map(|(id, added, version)| json!({
                "id": id, "date_added": rfc(*added), "version": version, "media_type": STIX_MEDIA_TYPE,
            })).collect::<Vec<_>>(),
        });
        if let Some(n) = &self.next {
            v["next"] = Value::String(n.clone());
        }
        v
    }

    pub fn first_header(&self) -> Option<String> {
        self.first_added.map(rfc)
    }

    pub fn last_header(&self) -> Option<String> {
        self.last_added.map(rfc)
    }
}

fn encode_cursor(t: i64, key: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{t}|{key}"))
}

fn decode_cursor(s: &str) -> Result<(i64, String)> {
    let bad = || IntelError::Invalid("next is not a cursor this server gave".into());
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| bad())?;
    let raw = String::from_utf8(raw).map_err(|_| bad())?;
    let (t, k) = raw.split_once('|').ok_or_else(bad)?;
    Ok((t.parse().map_err(|_| bad())?, k.to_owned()))
}

/// A client allowed to read the TAXII server and the MISP feed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TaxiiClient {
    pub id: i64,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used: Option<OffsetDateTime>,
    pub enabled: bool,
}

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

impl IocStore {
    /// One page of a collection, oldest addition first. `None` for an unknown collection.
    pub fn taxii_objects(
        &self,
        collection: &str,
        p: &Page,
        now: OffsetDateTime,
    ) -> Result<Option<Envelope>> {
        let limit = if p.limit == 0 { 100 } else { p.limit.min(1000) };
        let after = match &p.next {
            Some(n) => Some(decode_cursor(n)?),
            None => None,
        };
        let added_after = p.added_after.map(ts);
        // Rows of (date added, sort key, object), one more than the page to know if more follow.
        let mut rows: Vec<(i64, String, Value)> = Vec::new();
        match collection {
            INDICATORS => {
                if !p.types.is_empty() && !p.types.iter().any(|t| t == "indicator") {
                    return Ok(Some(empty()));
                }
                let warn = self.warnset()?;
                let (at, ak) = after.clone().unwrap_or((i64::MIN, String::new()));
                let ak: i64 = ak.parse().unwrap_or(i64::MIN);
                let conn = self.conn();
                let mut stmt = conn.prepare(&format!(
                    "SELECT {}, score FROM intel_iocs
                     WHERE (expires IS NULL OR expires > ?1) AND last_seen > ?2
                       AND (last_seen > ?3 OR (last_seen = ?3 AND id > ?4))
                     ORDER BY last_seen, id LIMIT ?5",
                    crate::store::COLS
                ))?;
                let n = crate::store::COLS.split(',').count();
                // Read past the page so warninglisted rows dropped below do not shorten it.
                let fetch = (limit + 1) * 2 + 50;
                let it = stmt.query_map(
                    params![
                        ts(now),
                        added_after.unwrap_or(i64::MIN),
                        at,
                        ak,
                        fetch as i64
                    ],
                    |r| Ok((crate::store::row_to_ioc(r)?, r.get::<_, i64>(n)?)),
                )?;
                for row in it {
                    let (ioc, score) = row?;
                    if warn.check(ioc.ioc_type, &ioc.value).is_some() {
                        continue;
                    }
                    let o = stix_indicator(&ioc, score.clamp(0, 99) as u8);
                    if !p.ids.is_empty() && !p.ids.iter().any(|i| o["id"] == *i) {
                        continue;
                    }
                    rows.push((ts(ioc.last_seen), ioc.id.to_string(), o));
                    if rows.len() > limit {
                        break;
                    }
                }
            }
            GRAPH => {
                let (at, ak) = after.unwrap_or((i64::MIN, String::new()));
                let conn = self.conn();
                let mut stmt = conn.prepare(
                    "SELECT t, k, kind, data FROM (
                       SELECT added AS t, stix_id AS k, 'o' AS kind, data, type FROM intel_objects
                       UNION ALL
                       SELECT created, from_ref || '|' || relation || '|' || to_ref, 'r', source, 'relationship'
                       FROM intel_relations
                       WHERE instr(from_ref, ':') = 0 AND instr(to_ref, ':') = 0
                         AND relation NOT IN ('object-ref', 'pattern'))
                     WHERE t > ?1 AND (t > ?2 OR (t = ?2 AND k > ?3))
                     ORDER BY t, k",
                )?;
                let it = stmt.query_map(params![added_after.unwrap_or(i64::MIN), at, ak], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
                for row in it {
                    let (t, k, kind, data) = row?;
                    let o = if kind == "o" {
                        let mut o: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
                        if !o.is_object() {
                            continue;
                        }
                        o["spec_version"] = json!("2.1");
                        if o.get("created").is_none() {
                            o["created"] =
                                o.get("modified").cloned().unwrap_or(json!(rfc(from_ts(t))));
                        }
                        if o.get("modified").is_none() {
                            o["modified"] = o["created"].clone();
                        }
                        o
                    } else {
                        let mut parts = k.splitn(3, '|');
                        let (f, rel, to) = (
                            parts.next().unwrap_or(""),
                            parts.next().unwrap_or(""),
                            parts.next().unwrap_or(""),
                        );
                        json!({
                            "type": "relationship", "spec_version": "2.1",
                            "id": format!("relationship--{}", uuid::Uuid::new_v5(&NAMESPACE, k.as_bytes())),
                            "created": rfc(from_ts(t)), "modified": rfc(from_ts(t)),
                            "relationship_type": rel, "source_ref": f, "target_ref": to,
                        })
                    };
                    let otype = o["type"].as_str().unwrap_or("");
                    if !p.types.is_empty() && !p.types.iter().any(|x| x == otype) {
                        continue;
                    }
                    if !p.ids.is_empty() && !p.ids.iter().any(|i| o["id"] == *i) {
                        continue;
                    }
                    rows.push((t, k, o));
                    if rows.len() > limit {
                        break;
                    }
                }
            }
            _ => return Ok(None),
        }
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = if more {
            rows.last().map(|(t, k, _)| encode_cursor(*t, k))
        } else {
            None
        };
        Ok(Some(Envelope {
            more,
            next,
            first_added: rows.first().map(|r| from_ts(r.0)),
            last_added: rows.last().map(|r| from_ts(r.0)),
            manifest: rows
                .iter()
                .map(|(t, _, o)| {
                    (
                        o["id"].as_str().unwrap_or("").to_owned(),
                        from_ts(*t),
                        o["modified"].as_str().unwrap_or("").to_owned(),
                    )
                })
                .collect(),
            objects: rows.into_iter().map(|r| r.2).collect(),
        }))
    }

    /// How many objects each collection holds.
    pub fn taxii_counts(&self, now: OffsetDateTime) -> Result<(u64, u64)> {
        let conn = self.conn();
        let ind: i64 = conn.query_row(
            "SELECT COUNT(*) FROM intel_iocs WHERE expires IS NULL OR expires > ?1",
            params![ts(now)],
            |r| r.get(0),
        )?;
        let g: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM intel_objects) + (SELECT COUNT(*) FROM intel_relations
               WHERE instr(from_ref, ':') = 0 AND instr(to_ref, ':') = 0
                 AND relation NOT IN ('object-ref', 'pattern'))",
            [],
            |r| r.get(0),
        )?;
        Ok((ind.max(0) as u64, g.max(0) as u64))
    }

    /// Adds a client and returns it with its token, which is not stored and never shown again.
    pub fn create_taxii_client(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<(TaxiiClient, String)> {
        let name = name.trim();
        if name.is_empty() || name.len() > 100 {
            return Err(IntelError::Invalid(
                "a client name is 1 to 100 characters".into(),
            ));
        }
        let bytes: [u8; 32] = rand::random();
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let conn = self.conn();
        conn.execute(
            "INSERT INTO intel_taxii_clients (name, token_sha256, created) VALUES (?1, ?2, ?3)",
            params![name, token_hash(&token), ts(now)],
        )?;
        let id = conn.last_insert_rowid();
        Ok((
            TaxiiClient {
                id,
                name: name.to_owned(),
                created: now,
                last_used: None,
                enabled: true,
            },
            token,
        ))
    }

    pub fn taxii_clients(&self) -> Result<Vec<TaxiiClient>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, created, last_used, enabled FROM intel_taxii_clients ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(TaxiiClient {
                id: r.get(0)?,
                name: r.get(1)?,
                created: from_ts(r.get(2)?),
                last_used: r.get::<_, Option<i64>>(3)?.map(from_ts),
                enabled: r.get::<_, i64>(4)? != 0,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn delete_taxii_client(&self, id: i64) -> Result<bool> {
        Ok(self
            .conn()
            .execute("DELETE FROM intel_taxii_clients WHERE id = ?1", params![id])?
            == 1)
    }

    /// The client a token belongs to; records the use.
    pub fn taxii_authenticate(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<Option<TaxiiClient>> {
        if token.is_empty() || token.len() > 200 {
            return Ok(None);
        }
        let conn = self.conn();
        let id: Option<i64> = conn
            .query_row(
                "SELECT id FROM intel_taxii_clients WHERE token_sha256 = ?1 AND enabled = 1",
                params![token_hash(token)],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else { return Ok(None) };
        conn.execute(
            "UPDATE intel_taxii_clients SET last_used = ?2 WHERE id = ?1",
            params![id, ts(now)],
        )?;
        drop(conn);
        Ok(self.taxii_clients()?.into_iter().find(|c| c.id == id))
    }

    /// The MISP feed of active, non-warninglisted indicators: the event, its manifest and
    /// `hashes.csv` (md5 of each value, then the event uuid).
    pub fn misp_feed(&self, now: OffsetDateTime) -> Result<(Value, Value, String)> {
        let warn = self.warnset()?;
        let list: Vec<(Ioc, u8)> = self
            .scored_active(now)?
            .into_iter()
            .filter(|(i, _)| warn.check(i.ioc_type, &i.value).is_none())
            .collect();
        let event = crate::misp::export_event(&list, now);
        let manifest = crate::misp::export_manifest(&event);
        let uuid = crate::misp::export_uuid().to_string();
        let mut csv = String::new();
        for (i, _) in &list {
            use md5::Digest as _;
            csv.push_str(&format!(
                "{},{uuid}\n",
                hex::encode(md5::Md5::digest(i.value.as_bytes()))
            ));
        }
        Ok((event, manifest, csv))
    }
}

fn empty() -> Envelope {
    Envelope {
        more: false,
        next: None,
        objects: Vec::new(),
        first_added: None,
        last_added: None,
        manifest: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NewIoc;

    fn t(n: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + n).unwrap()
    }

    #[test]
    fn indicators_page_by_date_added_and_patterns_quote() {
        let s = IocStore::in_memory().unwrap();
        for (i, v) in ["198.51.100.1", "198.51.100.2", "198.51.100.3", "10.0.0.1"]
            .iter()
            .enumerate()
        {
            s.upsert(&NewIoc::new(IocType::Ip, v, "manual"), t(i as i64))
                .unwrap();
        }
        s.upsert(
            &NewIoc::new(IocType::Url, "http://x.example/it's", "manual"),
            t(10),
        )
        .unwrap();
        let p = Page {
            limit: 2,
            ..Default::default()
        };
        let one = s.taxii_objects(INDICATORS, &p, t(100)).unwrap().unwrap();
        assert!(one.more && one.objects.len() == 2);
        assert_eq!(
            one.objects[0]["pattern"],
            "[ipv4-addr:value = '198.51.100.1']"
        );
        let two = s
            .taxii_objects(
                INDICATORS,
                &Page {
                    next: one.next.clone(),
                    ..p.clone()
                },
                t(100),
            )
            .unwrap()
            .unwrap();
        assert!(!two.more, "the warninglisted 10.0.0.1 is left out");
        assert_eq!(two.objects.len(), 2);
        assert_eq!(
            two.objects[1]["pattern"],
            "[url:value = 'http://x.example/it\\'s']"
        );
        let after = Page {
            added_after: Some(t(1)),
            limit: 10,
            ..Default::default()
        };
        assert_eq!(
            s.taxii_objects(INDICATORS, &after, t(100))
                .unwrap()
                .unwrap()
                .objects
                .len(),
            2
        );
        let none = Page {
            types: vec!["malware".into()],
            ..Default::default()
        };
        assert!(
            s.taxii_objects(INDICATORS, &none, t(100))
                .unwrap()
                .unwrap()
                .objects
                .is_empty()
        );
        assert!(s.taxii_objects("nope", &p, t(100)).unwrap().is_none());
        assert!(
            s.taxii_objects(
                INDICATORS,
                &Page {
                    next: Some("garbage".into()),
                    ..p
                },
                t(100)
            )
            .is_err()
        );
        assert_eq!(one.manifest.len(), 2);
        assert_eq!(
            stix_pattern(IocType::Hash, &"a".repeat(64)),
            format!("[file:hashes.'SHA-256' = '{}']", "a".repeat(64))
        );
        assert_eq!(
            stix_pattern(IocType::Cidr, "2001:db8::/32"),
            "[ipv6-addr:value = '2001:db8::/32']"
        );
    }

    #[test]
    fn graph_collection_serves_objects_and_relationships_that_reimport() {
        let s = IocStore::in_memory().unwrap();
        crate::import::import_stix(&s, crate::graph::tests::MINI_ATTACK, "mitre-attack", t(0))
            .unwrap();
        let all = s
            .taxii_objects(
                GRAPH,
                &Page {
                    limit: 1000,
                    ..Default::default()
                },
                t(10),
            )
            .unwrap()
            .unwrap();
        let rels = all
            .objects
            .iter()
            .filter(|o| o["type"] == "relationship")
            .count();
        assert!(rels >= 5, "{rels}");
        let only = Page {
            types: vec!["intrusion-set".into()],
            ..Default::default()
        };
        assert_eq!(
            s.taxii_objects(GRAPH, &only, t(10))
                .unwrap()
                .unwrap()
                .objects
                .len(),
            1
        );
        let other = IocStore::in_memory().unwrap();
        let bundle =
            json!({"type": "bundle", "id": "bundle--1", "objects": all.objects}).to_string();
        let r = crate::import::import_stix(&other, &bundle, "peer", t(0)).unwrap();
        assert!(r.objects >= 9 && r.relations >= 5, "{r:?}");
        let (_, g) = s.taxii_counts(t(10)).unwrap();
        assert_eq!(g as usize, all.objects.len());
    }

    #[test]
    fn client_tokens_are_hashed_and_checked() {
        let s = IocStore::in_memory().unwrap();
        let (c, token) = s.create_taxii_client("peer-misp", t(0)).unwrap();
        assert!(token.len() >= 40);
        let stored: String = s
            .conn()
            .query_row("SELECT token_sha256 FROM intel_taxii_clients", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_ne!(stored, token);
        assert_eq!(
            s.taxii_authenticate(&token, t(5))
                .unwrap()
                .unwrap()
                .last_used,
            Some(t(5))
        );
        assert!(s.taxii_authenticate("wrong", t(5)).unwrap().is_none());
        assert!(s.delete_taxii_client(c.id).unwrap());
        assert!(s.taxii_authenticate(&token, t(6)).unwrap().is_none());
        assert!(s.create_taxii_client(" ", t(0)).is_err());
        s.upsert(&NewIoc::new(IocType::Domain, "bad.example", "manual"), t(0))
            .unwrap();
        let (ev, manifest, csv) = s.misp_feed(t(1)).unwrap();
        assert_eq!(ev["Event"]["Attribute"].as_array().unwrap().len(), 1);
        assert!(manifest.as_object().unwrap().len() == 1);
        assert!(csv.starts_with(&hex::encode(md5::Md5::digest(b"bad.example"))));
    }
}
