//! Importers: STIX 2.1 bundles, MISP-style CSV and plain lists.

use crate::error::{IntelError, Result};
use crate::model::{Ioc, IocType, NewIoc, detect, normalize, refang};
use crate::store::{Change, Chunk, IocStore, ioc_ref};
use rusqlite::params;
use secops_core::Severity;
use serde::Serialize;
use std::collections::HashMap;
use time::OffsetDateTime;

/// What an import did. `skipped` counts values that were invalid or of an unsupported kind.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ImportReport {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    /// Graph edges stored (STIX and MISP).
    pub relations: usize,
    /// Knowledge graph objects stored or updated.
    pub objects: usize,
    /// Vulnerability rows stored (KEV, security trackers).
    pub vulns: usize,
    /// The indicators that did not exist before, for a retrohunt.
    #[serde(skip)]
    pub new_iocs: Vec<Ioc>,
}

impl ImportReport {
    pub fn merge(&mut self, other: ImportReport) {
        self.added += other.added;
        self.updated += other.updated;
        self.skipped += other.skipped;
        self.relations += other.relations;
        self.objects += other.objects;
        self.vulns += other.vulns;
        self.new_iocs.extend(other.new_iocs);
    }

    pub(crate) fn add(&mut self, store: &IocStore, n: &NewIoc, now: OffsetDateTime) -> Option<Ioc> {
        match store.upsert(n, now) {
            Ok((ioc, Change::Added)) => {
                self.added += 1;
                self.new_iocs.push(ioc.clone());
                Some(ioc)
            }
            Ok((ioc, Change::Updated)) => {
                self.updated += 1;
                Some(ioc)
            }
            Err(IntelError::Invalid(_)) => {
                self.skipped += 1;
                None
            }
            Err(e) => {
                // A database fault is not a bad value; count it and say so in the log.
                tracing::warn!(error = %e, "intel import could not store a value");
                self.skipped += 1;
                None
            }
        }
    }
}

/// Picks the importer from the content: JSON is STIX, a header with `value` is CSV, else a list.
pub fn import_auto(
    store: &IocStore,
    text: &str,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    let head = text.trim_start_matches('\u{feff}').trim_start();
    if (head.starts_with('{') || head.starts_with('['))
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(head)
    {
        if crate::misp::is_misp_event(&doc) {
            return crate::misp::import_misp_event(store, &doc, source, now);
        }
        if let Ok(objects) = stix_objects(&doc) {
            return store
                .in_chunks(|chunk| import_stix_objects(store, chunk, &objects, source, now));
        }
    }
    let first = head
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("");
    let cells: Vec<String> = first
        .split(',')
        .map(|c| c.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    if cells.len() > 1 && cells.iter().any(|c| c == "value") && cells.iter().any(|c| c == "type") {
        return import_csv(store, head, source, now);
    }
    Ok(import_list(store, head, source, now))
}

// ---------------------------------------------------------------- plain lists

/// One value per line. `#` starts a comment; blank lines are ignored; a hosts-file line
/// (`0.0.0.0 evil.example`) takes its second word. The type of each line is detected.
pub fn import_list(
    store: &IocStore,
    text: &str,
    source: &str,
    now: OffsetDateTime,
) -> ImportReport {
    store
        .in_chunks(|chunk| list_rows(store, chunk, text, source, now))
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "intel list import could not commit");
            ImportReport::default()
        })
}

fn list_rows(
    store: &IocStore,
    chunk: &mut Chunk<'_>,
    text: &str,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    let (values, skipped) = parse_list(text, source);
    let mut report = ImportReport {
        skipped,
        ..ImportReport::default()
    };
    for n in &values {
        report.add(store, n, now);
        chunk.step()?;
    }
    Ok(report)
}

/// The values of a plain list, with the count of lines that were not values.
pub(crate) fn parse_list(text: &str, source: &str) -> (Vec<NewIoc>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or("");
        let value = match (words.next(), first) {
            (Some(second), "0.0.0.0" | "127.0.0.1" | "::1") => second,
            (Some(_), _) => {
                skipped += 1;
                continue;
            }
            (None, v) => v,
        };
        match detect(value) {
            Some((t, v)) => out.push(NewIoc::new(t, &v, source)),
            None => skipped += 1,
        }
    }
    (out, skipped)
}

// ------------------------------------------------------------------ MISP CSV

/// Maps a MISP attribute type to an IOC type and says which side of `a|b` holds the value.
pub(crate) fn misp_type(t: &str) -> Option<(IocType, usize)> {
    let t = t.trim().to_ascii_lowercase();
    let (head, tail) = match t.split_once('|') {
        Some((h, r)) => (h.to_owned(), Some(r.to_owned())),
        None => (t.clone(), None),
    };
    let kind = |s: &str| -> Option<IocType> {
        Some(match s {
            "ip" | "ip-src" | "ip-dst" => IocType::Ip,
            "cidr" => IocType::Cidr,
            "domain" | "hostname" => IocType::Domain,
            "url" | "uri" | "link" => IocType::Url,
            "md5"
            | "sha1"
            | "sha256"
            | "sha512"
            | "hash"
            | "x509-fingerprint-md5"
            | "x509-fingerprint-sha1"
            | "x509-fingerprint-sha256" => IocType::Hash,
            "ja3-fingerprint-md5"
            | "hassh-md5"
            | "hasshserver-md5"
            | "ja4-fingerprint"
            | "fingerprint" => IocType::Fingerprint,
            "email" | "email-src" | "email-dst" | "email-reply-to" | "whois-registrant-email" => {
                IocType::Email
            }
            _ => return None,
        })
    };
    match tail {
        // `filename|sha256` carries the hash on the right; `ip-src|port` the address on the left.
        Some(_) if head == "filename" => kind(t.split_once('|')?.1).map(|k| (k, 1)),
        Some(_) => kind(&head).map(|k| (k, 0)),
        None => kind(&head).map(|k| (k, 0)),
    }
}

fn severity_from(s: &str) -> Option<Severity> {
    serde_json::from_value(serde_json::Value::String(s.trim().to_ascii_lowercase())).ok()
}

/// CSV with `type` and `value` columns (a MISP export, or any file with those headers).
/// A header row naming `value` is used if present; without one, column 1 is the type and
/// column 2 the value. Optional columns: `comment` or `description`, `tags`, `category`,
/// `confidence`, `severity`. Lines starting with `#` are comments.
pub fn import_csv(
    store: &IocStore,
    text: &str,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    store.in_chunks(|chunk| csv_rows(store, chunk, text, source, now))
}

fn csv_rows(
    store: &IocStore,
    chunk: &mut Chunk<'_>,
    text: &str,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .comment(Some(b'#'))
        .trim(csv::Trim::All)
        .from_reader(text.trim_start_matches('\u{feff}').as_bytes());
    let mut records = rdr.records();
    let mut report = ImportReport::default();
    let mut cols: HashMap<String, usize> = HashMap::new();
    let mut pending = None;
    if let Some(first) = records.next() {
        let first = first.map_err(|e| IntelError::Invalid(format!("csv: {e}")))?;
        let names: Vec<String> = first.iter().map(|c| c.to_ascii_lowercase()).collect();
        if names.iter().any(|c| c == "value") {
            for (i, n) in names.into_iter().enumerate() {
                cols.entry(n).or_insert(i);
            }
        } else {
            cols.insert("type".into(), 0);
            cols.insert("value".into(), 1);
            pending = Some(first);
        }
    }
    let (tcol, vcol) = (cols.get("type").copied(), cols.get("value").copied());
    let Some(vcol) = vcol else {
        return Err(IntelError::Invalid("csv has no `value` column".into()));
    };
    for rec in pending.into_iter().map(Ok).chain(records) {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        let cell = |name: &str| {
            cols.get(name)
                .and_then(|i| rec.get(*i))
                .filter(|s| !s.is_empty())
        };
        let raw_value = rec.get(vcol).unwrap_or("");
        if raw_value.is_empty() {
            continue;
        }
        let typed = tcol.and_then(|i| rec.get(i)).and_then(misp_type);
        let (t, value) = match typed {
            Some((t, side)) => {
                let v = raw_value.split('|').nth(side).unwrap_or(raw_value);
                (t, refang(v))
            }
            // An unknown or missing type column: work the type out from the value.
            None => match detect(raw_value) {
                Some((t, v)) => (t, v),
                None => {
                    report.skipped += 1;
                    continue;
                }
            },
        };
        let mut n = NewIoc::new(t, &value, source);
        if let Some(c) = cell("comment").or_else(|| cell("description")) {
            n.description = c.to_owned();
        }
        for col in ["tags", "category"] {
            if let Some(c) = cell(col) {
                n.tags.extend(
                    c.split([',', ';'])
                        .map(|t| t.trim().to_ascii_lowercase())
                        .filter(|t| !t.is_empty()),
                );
            }
        }
        if let Some(c) = cell("confidence").and_then(|c| c.parse::<u8>().ok()) {
            n.confidence = c.min(100);
        }
        if let Some(s) = cell("severity").and_then(severity_from) {
            n.severity = s;
        }
        report.add(store, &n, now);
        chunk.step()?;
    }
    Ok(report)
}

// ---------------------------------------------------------------------- STIX

/// Splits at top-level occurrences of `kw` (outside quotes and brackets).
fn split_top<'a>(s: &'a str, kw: &str) -> Vec<&'a str> {
    let b = s.as_bytes();
    let (mut depth, mut quote, mut start, mut i) = (0i32, false, 0usize, 0usize);
    let mut parts = Vec::new();
    while i < b.len() {
        match b[i] {
            b'\\' if quote => i += 1,
            b'\'' => quote = !quote,
            b'(' | b'[' if !quote => depth += 1,
            b')' | b']' if !quote => depth -= 1,
            c if !quote
                && depth == 0
                && c.is_ascii_alphabetic()
                && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
                && s[i..].len() >= kw.len()
                && s[i..i + kw.len()].eq_ignore_ascii_case(kw)
                && s[i + kw.len()..]
                    .chars()
                    .next()
                    .is_none_or(|n| !n.is_ascii_alphanumeric()) =>
            {
                parts.push(&s[start..i]);
                i += kw.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// Removes one pair of brackets or parentheses that wraps the whole text.
fn unwrap_group(s: &str) -> &str {
    let s = s.trim();
    let b = s.as_bytes();
    let (Some(&first), Some(&last)) = (b.first(), b.last()) else {
        return s;
    };
    if !matches!((first, last), (b'[', b']') | (b'(', b')')) {
        return s;
    }
    // The opener must close at the very end, not earlier (`[a] OR [b]`).
    let (mut depth, mut quote, mut i) = (0i32, false, 0usize);
    while i < b.len() {
        match b[i] {
            b'\\' if quote => i += 1,
            b'\'' => quote = !quote,
            b'(' | b'[' if !quote => depth += 1,
            b')' | b']' if !quote => {
                depth -= 1;
                if depth == 0 && i != b.len() - 1 {
                    return s;
                }
            }
            _ => {}
        }
        i += 1;
    }
    s[1..s.len() - 1].trim()
}

fn unquote(s: &str) -> Option<String> {
    let s = s.trim();
    let inner = s.strip_prefix('\'')?.strip_suffix('\'')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.push(chars.next()?);
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn stix_type(path: &str, value: &str) -> Option<IocType> {
    let path = path.trim().to_ascii_lowercase().replace('\'', "");
    match path.as_str() {
        "ipv4-addr:value" | "ipv6-addr:value" => Some(if value.contains('/') {
            IocType::Cidr
        } else {
            IocType::Ip
        }),
        "domain-name:value" => Some(IocType::Domain),
        "url:value" => Some(IocType::Url),
        "email-addr:value" => Some(IocType::Email),
        p if p.starts_with("file:hashes.") || p.starts_with("x509-certificate:hashes.") => {
            Some(IocType::Hash)
        }
        "x-fingerprint:value" => Some(IocType::Fingerprint),
        _ => None,
    }
}

/// Reads the simple patterns: comparisons `path = 'value'` or `path IN ('a', 'b')`, joined by
/// OR, optionally in separate brackets. Anything else (AND, FOLLOWEDBY, NOT, other operators)
/// is unsupported and counted as skipped. Returns the indicators and the skip count.
pub fn parse_pattern(pattern: &str) -> (Vec<(IocType, String)>, usize) {
    fn walk(expr: &str, out: &mut Vec<(IocType, String)>, skipped: &mut usize) {
        let expr = unwrap_group(expr);
        let ors = split_top(expr, "OR");
        if ors.len() > 1 {
            for part in ors {
                walk(part, out, skipped);
            }
            return;
        }
        if split_top(expr, "AND").len() > 1
            || split_top(expr, "FOLLOWEDBY").len() > 1
            || split_top(expr, "NOT").len() > 1
        {
            *skipped += 1;
            return;
        }
        // `path = 'v'` or `path IN ('a','b')`; the operator sits outside quotes.
        let (path, op, rest) = if let Some(i) = expr.find(" IN ") {
            (&expr[..i], "IN", &expr[i + 4..])
        } else if let Some(i) = expr.find(" = ") {
            (&expr[..i], "=", &expr[i + 3..])
        } else {
            *skipped += 1;
            return;
        };
        let values: Vec<String> = if op == "IN" {
            let list = unwrap_group(rest);
            let mut vals = Vec::new();
            let mut cur = String::new();
            let (mut quote, mut esc) = (false, false);
            for c in list.chars() {
                if esc {
                    cur.push('\\');
                    cur.push(c);
                    esc = false;
                } else if quote && c == '\\' {
                    esc = true;
                } else if c == '\'' {
                    quote = !quote;
                    cur.push(c);
                } else if c == ',' && !quote {
                    vals.extend(unquote(&cur));
                    cur.clear();
                } else if quote || !c.is_whitespace() {
                    cur.push(c);
                }
            }
            vals.extend(unquote(&cur));
            vals
        } else {
            unquote(rest).into_iter().collect()
        };
        if values.is_empty() {
            *skipped += 1;
        }
        for v in values {
            match stix_type(path, &v) {
                Some(t) => out.push((t, v)),
                None => *skipped += 1,
            }
        }
    }
    let mut out = Vec::new();
    let mut skipped = 0;
    walk(pattern, &mut out, &mut skipped);
    (out, skipped)
}

use crate::graph::parse_time;

/// The objects of a STIX bundle, a bare array or a single object.
pub(crate) fn stix_objects(doc: &serde_json::Value) -> Result<Vec<&serde_json::Value>> {
    Ok(match doc {
        serde_json::Value::Array(a) => a.iter().collect(),
        v if v.get("objects").is_some_and(|o| o.is_array()) => {
            v["objects"].as_array().into_iter().flatten().collect()
        }
        v if v.get("type").is_some() => vec![v],
        _ => return Err(IntelError::Invalid("not a STIX bundle".into())),
    })
}

/// A STIX 2.1 bundle (or a bare array or single object). Indicators with a supported pattern
/// become IOCs, with `valid_until` as the expiry. Domain objects (actors, malware, attack
/// patterns, reports, ...) go into the knowledge graph, and relationship, sighting and report
/// references become its edges. An indicator object keeps a `pattern` edge to each value.
pub fn import_stix(
    store: &IocStore,
    json: &str,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    let doc: serde_json::Value =
        serde_json::from_str(json).map_err(|e| IntelError::Invalid(format!("not JSON: {e}")))?;
    let objects = stix_objects(&doc)?;
    store.in_chunks(|chunk| import_stix_objects(store, chunk, &objects, source, now))
}

/// The TLP level a marking definition stands for: the STIX 2.1 and TLP 2.0 standard ids, or a
/// `tlp` definition in the bundle itself.
pub(crate) fn tlp_of_marking(id: &str, bundle: &HashMap<String, String>) -> Option<String> {
    let std = match id {
        "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
        | "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487" => "clear",
        "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
        | "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb" => "green",
        "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
        | "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421" => "amber",
        "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003" => "amber+strict",
        "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"
        | "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1" => "red",
        _ => return bundle.get(id).cloned(),
    };
    Some(std.to_owned())
}

/// The TLP word in a marking definition object, if it is one.
fn bundle_tlp(o: &serde_json::Value) -> Option<String> {
    let raw = o["definition"]["tlp"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            o["name"].as_str().and_then(|n| {
                n.to_ascii_lowercase()
                    .strip_prefix("tlp:")
                    .map(str::to_owned)
            })
        })?;
    let t = raw.trim().to_ascii_lowercase();
    Some(if t == "white" { "clear".into() } else { t })
}

/// The import of already parsed STIX objects, inside the caller's [`IocStore::in_chunks`] run.
pub(crate) fn import_stix_objects(
    store: &IocStore,
    chunk: &mut Chunk<'_>,
    objects: &[&serde_json::Value],
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    use crate::graph::{KEPT, add_edge, store_object};
    let mut report = ImportReport::default();
    // STIX indicator id to the indicator references its pattern names.
    let mut refs: HashMap<String, Vec<String>> = HashMap::new();
    let mut known: std::collections::HashSet<String> = std::collections::HashSet::new();
    let markings: HashMap<String, String> = objects
        .iter()
        .filter(|o| o["type"] == "marking-definition")
        .filter_map(|o| Some((o["id"].as_str()?.to_owned(), bundle_tlp(o)?)))
        .collect();
    for o in objects {
        let kind = o["type"].as_str().unwrap_or("");
        let id = o["id"].as_str().unwrap_or("");
        if kind == "indicator" {
            let revoked = o["revoked"].as_bool().unwrap_or(false);
            let (found, skipped) = parse_pattern(o["pattern"].as_str().unwrap_or(""));
            report.skipped += skipped;
            if !revoked {
                let confidence = o["confidence"].as_u64().map_or(50, |c| c.min(100) as u8);
                let mut tags: Vec<String> = ["labels", "indicator_types"]
                    .iter()
                    .flat_map(|k| o[*k].as_array().into_iter().flatten())
                    .filter_map(|t| t.as_str().map(str::to_ascii_lowercase))
                    .collect();
                tags.dedup();
                for (t, v) in found {
                    let mut n = NewIoc::new(t, &v, source);
                    n.confidence = confidence;
                    n.severity = if confidence >= 85 {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    n.tags = tags.clone();
                    n.description = o["description"]
                        .as_str()
                        .or(o["name"].as_str())
                        .unwrap_or("")
                        .to_owned();
                    n.expires = parse_time(&o["valid_until"]);
                    n.first_seen = parse_time(&o["valid_from"]);
                    if let Some(ioc) = report.add(store, &n, now) {
                        refs.entry(id.to_owned())
                            .or_default()
                            .push(ioc_ref(ioc.ioc_type, &ioc.value));
                    }
                }
            }
        }
        if KEPT.contains(&kind) && !id.is_empty() {
            let mut obj = (*o).clone();
            if kind == "report" {
                let tlp = o["object_marking_refs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|m| m.as_str())
                    .find_map(|m| tlp_of_marking(m, &markings));
                if let Some(t) = tlp {
                    obj["x_soc_tlp"] = serde_json::Value::String(t);
                }
            }
            if store_object(&store.conn(), &obj, source, now)? {
                report.objects += 1;
            }
            known.insert(id.to_owned());
        }
        chunk.step()?;
    }
    // Each lookup and edge takes the connection on its own, so no guard is held at a step.
    let exists = |r: &str| -> rusqlite::Result<bool> {
        if known.contains(r) {
            return Ok(true);
        }
        store.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM intel_objects WHERE stix_id = ?1)",
            params![r],
            |row| row.get(0),
        )
    };
    let kept = |r: &str| KEPT.contains(&r.split("--").next().unwrap_or(""));
    for (ind, values) in &refs {
        for v in values {
            add_edge(&store.conn(), ind, "pattern", v, source, now)?;
            chunk.step()?;
        }
    }
    for o in objects {
        let kind = o["type"].as_str().unwrap_or("");
        let gone = o["revoked"].as_bool().unwrap_or(false)
            || o["x_mitre_deprecated"].as_bool().unwrap_or(false);
        let mut edges: Vec<(String, String, String)> = Vec::new();
        match kind {
            "relationship" if !gone => {
                if let (Some(f), Some(r), Some(t)) = (
                    o["source_ref"].as_str(),
                    o["relationship_type"].as_str(),
                    o["target_ref"].as_str(),
                ) {
                    edges.push((f.to_owned(), r.to_owned(), t.to_owned()));
                }
            }
            "sighting" => {
                if let Some(of) = o["sighting_of_ref"].as_str() {
                    for w in o["where_sighted_refs"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|w| w.as_str())
                    {
                        edges.push((of.to_owned(), "sighted-at".into(), w.to_owned()));
                    }
                }
            }
            "report" => {
                let id = o["id"].as_str().unwrap_or("");
                for r in o["object_refs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| r.as_str())
                {
                    edges.push((id.to_owned(), "object-ref".into(), r.to_owned()));
                    // A report naming an indicator also names its values directly.
                    for v in refs.get(r).into_iter().flatten() {
                        if add_edge(&store.conn(), id, "object-ref", v, source, now)? {
                            report.relations += 1;
                        }
                    }
                }
            }
            _ => {}
        }
        for (f, r, t) in edges {
            if kept(&f)
                && kept(&t)
                && exists(&f)?
                && exists(&t)?
                && add_edge(&store.conn(), &f, &r, &t, source, now)?
            {
                report.relations += 1;
            }
        }
        chunk.step()?;
    }
    Ok(report)
}

/// Normalizes a user-typed value for a stated type; a thin wrapper the API layer can reuse.
pub fn parse_value(t: IocType, value: &str) -> Result<String> {
    normalize(t, &refang(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn plain_list_detects_types_and_counts_skips() {
        let s = IocStore::in_memory().unwrap();
        let text = "# feed\n1.2.3.4\n10.0.0.0/8  # lan\nevil[.]example\nhxxp://bad.example/x\n\
                    0.0.0.0 ads.example\nd41d8cd98f00b204e9800998ecf8427e\nbad@evil.example\nnot an ioc\n999.1.1.1\n\n1.2.3.4\n";
        let r = import_list(&s, text, "list", t0());
        assert_eq!((r.added, r.updated, r.skipped), (7, 1, 2), "{r:?}");
        assert_eq!(r.new_iocs.len(), 7);
        assert!(s.find(IocType::Domain, "ads.example").unwrap().is_some());
        assert!(
            s.find(IocType::Url, "http://bad.example/x")
                .unwrap()
                .is_some()
        );
        assert!(s.find(IocType::Cidr, "10.0.0.0/8").unwrap().is_some());
    }

    #[test]
    fn misp_csv_maps_types_and_optional_columns() {
        let s = IocStore::in_memory().unwrap();
        let csv = "uuid,category,type,value,comment,to_ids\n\
                   1,Network activity,ip-dst,198.51.100.7,c2 server,1\n\
                   2,Network activity,domain|ip,evil.example|198.51.100.7,,1\n\
                   3,Payload delivery,filename|sha256,a.exe|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,dropper,1\n\
                   4,Payload delivery,sha1,da39a3ee5e6b4b0d3255bfef95601890afd80709,,1\n\
                   5,Other,mutex,Global\\x,,0\n\
                   6,Network activity,url,\"http://evil.example/a,b\",,1\n\
                   7,Network activity,email-src,Bad@Evil.example,,1\n";
        let r = import_csv(&s, csv, "misp", t0()).unwrap();
        assert_eq!((r.added, r.skipped), (6, 1), "{r:?}");
        let ip = s.find(IocType::Ip, "198.51.100.7").unwrap().unwrap();
        assert_eq!(ip.description, "c2 server");
        assert!(ip.tags.contains(&"network activity".to_owned()));
        assert!(s.find(IocType::Domain, "evil.example").unwrap().is_some());
        assert!(
            s.find(
                IocType::Hash,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )
            .unwrap()
            .is_some()
        );
        assert!(
            s.find(IocType::Url, "http://evil.example/a,b")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn csv_without_a_header_is_type_then_value() {
        let s = IocStore::in_memory().unwrap();
        let r = import_csv(
            &s,
            "ip-src,1.2.3.4\nweird,evil.example\ndomain,\n",
            "x",
            t0(),
        )
        .unwrap();
        assert_eq!((r.added, r.skipped), (2, 0), "{r:?}");
        assert!(import_csv(&s, "a,b\n", "x", t0()).unwrap().added == 0);
    }

    #[test]
    fn stix_patterns_parse_the_simple_forms() {
        let (v, sk) = parse_pattern("[ipv4-addr:value = '1.2.3.4']");
        assert_eq!((v, sk), (vec![(IocType::Ip, "1.2.3.4".into())], 0));
        let (v, sk) =
            parse_pattern("[ipv4-addr:value = '10.0.0.0/8' OR domain-name:value = 'evil.example']");
        assert_eq!(
            v,
            vec![
                (IocType::Cidr, "10.0.0.0/8".into()),
                (IocType::Domain, "evil.example".into())
            ]
        );
        assert_eq!(sk, 0);
        let (v, _) = parse_pattern(
            "[file:hashes.'SHA-256' = 'abc'] OR [url:value = 'http://x.example/it\\'s']",
        );
        assert_eq!(
            v,
            vec![
                (IocType::Hash, "abc".into()),
                (IocType::Url, "http://x.example/it's".into())
            ]
        );
        let (v, _) = parse_pattern("[domain-name:value IN ('a.example', 'b.example')]");
        assert_eq!(v.len(), 2);
        // An OR inside a quoted value is not an operator.
        let (v, _) = parse_pattern("[url:value = 'http://x.example/?a= OR b']");
        assert_eq!(v.len(), 1);
        // Unsupported shapes are skipped, never mis-read.
        for bad in [
            "[ipv4-addr:value = '1.2.3.4' AND domain-name:value = 'a.example']",
            "[process:name = 'cmd.exe']",
            "[ipv4-addr:value != '1.2.3.4']",
            "[a] FOLLOWEDBY [b]",
            "garbage",
            "",
        ] {
            let (v, sk) = parse_pattern(bad);
            assert!(v.is_empty() && sk > 0, "{bad}: {v:?} {sk}");
        }
    }

    const BUNDLE: &str = r#"{
      "type": "bundle", "id": "bundle--1", "objects": [
        {"type":"indicator","id":"indicator--1","pattern_type":"stix","pattern":"[ipv4-addr:value = '203.0.113.5']",
         "valid_from":"2026-01-01T00:00:00Z","valid_until":"2027-01-01T00:00:00Z","confidence":90,
         "labels":["malicious-activity"],"name":"C2 address"},
        {"type":"indicator","id":"indicator--2","pattern":"[domain-name:value = 'evil.example' OR url:value = 'http://evil.example/p']"},
        {"type":"indicator","id":"indicator--3","pattern":"[process:name = 'x']"},
        {"type":"indicator","id":"indicator--4","pattern":"[ipv4-addr:value = '198.51.100.1']","revoked":true},
        {"type":"malware","id":"malware--1","name":"Emotet"},
        {"type":"relationship","id":"relationship--1","relationship_type":"indicates","source_ref":"indicator--1","target_ref":"malware--1"},
        {"type":"relationship","id":"relationship--2","relationship_type":"indicates","source_ref":"indicator--9","target_ref":"malware--1"}
      ]}"#;

    #[test]
    fn stix_bundle_imports_indicators_expiry_and_relations() {
        let s = IocStore::in_memory().unwrap();
        let r = import_stix(&s, BUNDLE, "stix-feed", t0()).unwrap();
        assert_eq!(
            (r.added, r.updated, r.skipped, r.relations),
            (3, 0, 1, 1),
            "{r:?}"
        );
        let ip = s.find(IocType::Ip, "203.0.113.5").unwrap().unwrap();
        assert_eq!(ip.confidence, 90);
        assert_eq!(ip.severity, Severity::High);
        assert_eq!(ip.tags, vec!["malicious-activity"]);
        assert_eq!(ip.description, "C2 address");
        assert!(ip.expires.is_some());
        assert_eq!(ip.first_seen.year(), 2026);
        // The value hangs off its indicator object, which indicates the malware.
        let rels = s.relations_for(&ip).unwrap();
        assert_eq!(
            (rels[0].from.as_str(), rels[0].relation.as_str()),
            ("indicator--1", "pattern")
        );
        let linked = s.linked_to(&ioc_ref(ip.ioc_type, &ip.value)).unwrap();
        assert_eq!(
            (linked[0].kind.as_str(), linked[0].label.as_str()),
            ("malware", "Emotet")
        );
        assert!(
            s.find(IocType::Ip, "198.51.100.1").unwrap().is_none(),
            "revoked is not imported"
        );
        // Importing again updates instead of adding.
        let r2 = import_stix(&s, BUNDLE, "stix-feed", t0()).unwrap();
        assert_eq!((r2.added, r2.updated, r2.relations), (0, 3, 0));
    }

    #[test]
    fn stix_errors_and_auto_detection() {
        let s = IocStore::in_memory().unwrap();
        assert!(import_stix(&s, "not json", "x", t0()).is_err());
        assert!(import_stix(&s, "{\"hello\": 1}", "x", t0()).is_err());
        let r = import_auto(&s, BUNDLE, "a", t0()).unwrap();
        assert_eq!(r.added, 3);
        let r = import_auto(&s, "type,value\nip-dst,9.9.9.9\n", "b", t0()).unwrap();
        assert_eq!(r.added, 1);
        let r = import_auto(&s, "8.8.8.8\nevil2.example\n", "c", t0()).unwrap();
        assert_eq!(r.added, 2);
        // Broken JSON falls back to the list reader and skips the junk.
        let r = import_auto(&s, "{broken", "d", t0()).unwrap();
        assert_eq!((r.added, r.skipped), (0, 1));
    }
}
