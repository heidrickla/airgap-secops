//! Warninglists in the MISP format: values known to be benign or shared (private ranges,
//! public resolvers, CDN ranges, popular domains). A warninglisted indicator is kept and shown,
//! but never matched. A small built-in set ships, documented as partial.

use crate::error::{IntelError, Result};
use crate::model::{IocType, url_host};
use crate::store::{IocStore, from_ts, ts};
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListType {
    Cidr,
    /// The entry and its subdomains.
    Hostname,
    String,
    Substring,
    Regex,
}

impl ListType {
    fn parse(s: &str) -> Option<ListType> {
        Some(match s {
            "cidr" => ListType::Cidr,
            "hostname" => ListType::Hostname,
            "string" => ListType::String,
            "substring" => ListType::Substring,
            "regex" => ListType::Regex,
            _ => return None,
        })
    }

    fn as_str(&self) -> &'static str {
        match self {
            ListType::Cidr => "cidr",
            ListType::Hostname => "hostname",
            ListType::String => "string",
            ListType::Substring => "substring",
            ListType::Regex => "regex",
        }
    }
}

/// A list as `GET /api/intel/warninglists` shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Warninglist {
    pub id: i64,
    pub name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub list_type: ListType,
    pub version: i64,
    pub enabled: bool,
    pub builtin: bool,
    pub entries: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated: OffsetDateTime,
}

/// The reason a value is warninglisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WarnHit {
    pub list: String,
    pub entry: String,
}

/// A MISP warninglist file: `{"name","description","version","type","list"}`.
#[derive(Debug, Clone, Deserialize)]
pub struct MispWarninglist {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: i64,
    #[serde(rename = "type")]
    pub list_type: String,
    pub list: Vec<String>,
}

/// Every enabled list compiled for lookups.
#[derive(Debug, Default)]
pub struct WarnSet {
    cidrs: Vec<(IpNet, Arc<str>, String)>,
    hostnames: HashMap<String, Arc<str>>,
    strings: HashMap<String, Arc<str>>,
    substrings: Vec<(String, Arc<str>)>,
    regexes: Vec<(regex::Regex, Arc<str>, String)>,
}

impl WarnSet {
    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
            && self.hostnames.is_empty()
            && self.strings.is_empty()
            && self.substrings.is_empty()
            && self.regexes.is_empty()
    }

    fn add(&mut self, list: &Arc<str>, t: ListType, value: &str) {
        let v = value.trim();
        if v.is_empty() {
            return;
        }
        match t {
            ListType::Cidr => {
                let net = v
                    .parse::<IpNet>()
                    .ok()
                    .or_else(|| v.parse::<IpAddr>().ok().map(IpNet::from));
                if let Some(n) = net {
                    self.cidrs.push((n.trunc(), list.clone(), v.to_owned()));
                }
            }
            ListType::Hostname => {
                let h = v
                    .trim_start_matches("*.")
                    .trim_start_matches('.')
                    .trim_end_matches('.');
                self.hostnames.insert(h.to_ascii_lowercase(), list.clone());
            }
            ListType::String => {
                self.strings.insert(v.to_ascii_lowercase(), list.clone());
            }
            ListType::Substring => self.substrings.push((v.to_ascii_lowercase(), list.clone())),
            ListType::Regex => {
                if let Ok(re) = regex::RegexBuilder::new(v).size_limit(1 << 20).build() {
                    self.regexes.push((re, list.clone(), v.to_owned()));
                }
            }
        }
    }

    fn hit(list: &Arc<str>, entry: &str) -> WarnHit {
        WarnHit {
            list: list.to_string(),
            entry: entry.to_owned(),
        }
    }

    /// The first list holding the value, if any. Hostname lists apply to domains (and their
    /// subdomains) and to the domain part of an email; CIDR lists to addresses and ranges
    /// inside them; string, substring and regex lists to every type.
    pub fn check(&self, t: IocType, value: &str) -> Option<WarnHit> {
        let v = value.trim().to_ascii_lowercase();
        match t {
            IocType::Ip => {
                if let Ok(ip) = v.parse::<IpAddr>()
                    && let Some((_, l, e)) = self.cidrs.iter().find(|(n, _, _)| n.contains(&ip))
                {
                    return Some(Self::hit(l, e));
                }
            }
            IocType::Cidr => {
                if let Ok(net) = v.parse::<IpNet>()
                    && let Some((_, l, e)) = self.cidrs.iter().find(|(n, _, _)| n.contains(&net))
                {
                    return Some(Self::hit(l, e));
                }
            }
            IocType::Domain => {
                if let Some(h) = self.host_hit(&v) {
                    return Some(h);
                }
            }
            IocType::Email => {
                if let Some((_, d)) = v.rsplit_once('@')
                    && let Some(h) = self.host_hit(d)
                {
                    return Some(h);
                }
            }
            IocType::Url => {
                // Only an exact listed address in the host: a hostname list would hide every
                // phishing page on a large shared site.
                if let Some(host) = url_host(&v)
                    && let Ok(ip) = host.parse::<IpAddr>()
                    && let Some((_, l, e)) = self.cidrs.iter().find(|(n, _, _)| n.contains(&ip))
                {
                    return Some(Self::hit(l, e));
                }
            }
            IocType::Hash | IocType::Fingerprint => {}
        }
        if let Some(l) = self.strings.get(&v) {
            return Some(Self::hit(l, &v));
        }
        if let Some((e, l)) = self.substrings.iter().find(|(s, _)| v.contains(s.as_str())) {
            return Some(Self::hit(l, e));
        }
        self.regexes
            .iter()
            .find(|(re, _, _)| re.is_match(&v))
            .map(|(_, l, e)| Self::hit(l, e))
    }

    fn host_hit(&self, name: &str) -> Option<WarnHit> {
        let mut rest = name.trim_end_matches('.');
        loop {
            if let Some(l) = self.hostnames.get(rest) {
                return Some(Self::hit(l, rest));
            }
            rest = rest.split_once('.')?.1;
        }
    }
}

/// The lists that ship. They are partial on purpose (samples, not complete inventories);
/// documentation ranges stay off them because tests and examples use those as bad addresses.
const BUILTIN: &[(&str, &str, ListType, &[&str])] = &[
    (
        "Special-use address ranges",
        "Private (RFC 1918), loopback, link-local, carrier-grade NAT, multicast, reserved and unique local IPv6 ranges. Documentation ranges are left out.",
        ListType::Cidr,
        &[
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ],
    ),
    (
        "Public DNS resolvers",
        "Major public DNS resolver addresses and names (Google, Cloudflare, Quad9, OpenDNS, AdGuard). Partial.",
        ListType::Cidr,
        &[
            "8.8.8.8/32",
            "8.8.4.4/32",
            "1.1.1.1/32",
            "1.0.0.1/32",
            "9.9.9.9/32",
            "149.112.112.112/32",
            "208.67.222.222/32",
            "208.67.220.220/32",
            "94.140.14.14/32",
            "94.140.15.15/32",
            "2001:4860:4860::8888/128",
            "2001:4860:4860::8844/128",
            "2606:4700:4700::1111/128",
            "2606:4700:4700::1001/128",
            "2620:fe::fe/128",
        ],
    ),
    (
        "Public DNS resolver names",
        "Hostnames of the major public DNS resolvers. Partial.",
        ListType::Hostname,
        &[
            "dns.google",
            "one.one.one.one",
            "cloudflare-dns.com",
            "dns.quad9.net",
            "dns.adguard-dns.com",
        ],
    ),
    (
        "CDN and cloud ranges (sample)",
        "A sample of shared CDN and cloud address ranges (Cloudflare, Fastly, Google front ends), where an address says little about one tenant. Partial.",
        ListType::Cidr,
        &[
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
            "151.101.0.0/16",
            "142.250.0.0/15",
        ],
    ),
    (
        "Top benign domains (sample)",
        "A sample of very popular domains that feeds list by mistake. Applies to domain indicators and their subdomains, not to URLs on them. Partial.",
        ListType::Hostname,
        &[
            "google.com",
            "microsoft.com",
            "windowsupdate.com",
            "apple.com",
            "icloud.com",
            "amazon.com",
            "amazonaws.com",
            "cloudflare.com",
            "github.com",
            "wikipedia.org",
            "mozilla.org",
            "archlinux.org",
            "debian.org",
            "ubuntu.com",
            "office.com",
            "live.com",
        ],
    ),
];

/// Installs the built-in lists that are missing; an operator's edits to them stay.
pub(crate) fn seed(conn: &Connection) -> rusqlite::Result<()> {
    let now = ts(OffsetDateTime::now_utc());
    for (name, desc, t, values) in BUILTIN {
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM intel_warninglists WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            continue;
        }
        conn.execute(
            "INSERT INTO intel_warninglists (name, description, type, version, enabled, builtin, updated)
             VALUES (?1, ?2, ?3, 1, 1, 1, ?4)",
            params![name, desc, t.as_str(), now],
        )?;
        let id = conn.last_insert_rowid();
        for v in *values {
            conn.execute(
                "INSERT OR IGNORE INTO intel_warninglist_entries (list_id, value) VALUES (?1, ?2)",
                params![id, v],
            )?;
        }
    }
    Ok(())
}

fn row_to_list(r: &rusqlite::Row<'_>) -> rusqlite::Result<Warninglist> {
    let t: String = r.get(3)?;
    Ok(Warninglist {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        list_type: ListType::parse(&t).unwrap_or(ListType::String),
        version: r.get(4)?,
        enabled: r.get::<_, i64>(5)? != 0,
        builtin: r.get::<_, i64>(6)? != 0,
        updated: from_ts(r.get(7)?),
        entries: r.get::<_, i64>(8)?.max(0) as u64,
    })
}

const LIST_COLS: &str =
    "w.id, w.name, w.description, w.type, w.version, w.enabled, w.builtin, w.updated,
    (SELECT COUNT(*) FROM intel_warninglist_entries e WHERE e.list_id = w.id)";

impl IocStore {
    pub fn warninglists(&self) -> Result<Vec<Warninglist>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {LIST_COLS} FROM intel_warninglists w ORDER BY w.builtin DESC, w.name"
        ))?;
        let rows = stmt.query_map([], row_to_list)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn warninglist(&self, id: i64) -> Result<Option<(Warninglist, Vec<String>)>> {
        let conn = self.conn();
        let Some(list) = conn
            .query_row(
                &format!("SELECT {LIST_COLS} FROM intel_warninglists w WHERE w.id = ?1"),
                params![id],
                row_to_list,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let mut stmt = conn.prepare(
            "SELECT value FROM intel_warninglist_entries WHERE list_id = ?1 ORDER BY value LIMIT 1000",
        )?;
        let values = stmt
            .query_map(params![id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some((list, values)))
    }

    /// Imports a MISP warninglist; a list of the same name is replaced (a built-in one keeps
    /// its built-in mark). Returns the stored list. A list can hold a million entries, so the
    /// replace runs in chunked transactions: the values the list gained are added, then the
    /// ones it dropped are deleted. Between chunks a reader sees the old and new values
    /// together, never a list half empty.
    pub fn import_warninglist(&self, json: &str, now: OffsetDateTime) -> Result<Warninglist> {
        let w: MispWarninglist = serde_json::from_str(json)
            .map_err(|e| IntelError::Invalid(format!("not a MISP warninglist: {e}")))?;
        let t = ListType::parse(&w.list_type).ok_or_else(|| {
            IntelError::Invalid(format!(
                "warninglist type {:?} is not cidr, hostname, string, substring or regex",
                w.list_type
            ))
        })?;
        if w.name.trim().is_empty() {
            return Err(IntelError::Invalid("a warninglist needs a name".into()));
        }
        if t == ListType::Regex
            && let Some(bad) = w.list.iter().find(|v| regex::Regex::new(v).is_err())
        {
            return Err(IntelError::Invalid(format!("bad regex in the list: {bad}")));
        }
        let id = self.in_chunks(|chunk| {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO intel_warninglists (name, description, type, version, enabled, builtin, updated)
                 VALUES (?1, ?2, ?3, ?4, 1, 0, ?5)
                 ON CONFLICT(name) DO UPDATE SET description = excluded.description, type = excluded.type,
                   version = excluded.version, updated = excluded.updated",
                params![w.name.trim(), w.description, t.as_str(), w.version, ts(now)],
            )?;
            let id: i64 = conn.query_row(
                "SELECT id FROM intel_warninglists WHERE name = ?1",
                params![w.name.trim()],
                |r| r.get(0),
            )?;
            let held: HashSet<String> = {
                let mut stmt =
                    conn.prepare("SELECT value FROM intel_warninglist_entries WHERE list_id = ?1")?;
                let rows = stmt.query_map(params![id], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            drop(conn);
            let listed: HashSet<&str> = w
                .list
                .iter()
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .collect();
            for v in listed.iter().filter(|v| !held.contains(**v)) {
                self.conn()
                    .prepare_cached(
                        "INSERT OR IGNORE INTO intel_warninglist_entries (list_id, value)
                         VALUES (?1, ?2)",
                    )?
                    .execute(params![id, v])?;
                chunk.step()?;
            }
            for v in held.iter().filter(|v| !listed.contains(v.as_str())) {
                self.conn().execute(
                    "DELETE FROM intel_warninglist_entries WHERE list_id = ?1 AND value = ?2",
                    params![id, v],
                )?;
                chunk.step()?;
            }
            Ok(id)
        })?;
        self.warnings_changed();
        Ok(self.warninglist(id)?.expect("just stored").0)
    }

    pub fn set_warninglist_enabled(&self, id: i64, enabled: bool) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE intel_warninglists SET enabled = ?1 WHERE id = ?2",
            params![enabled, id],
        )?;
        self.warnings_changed();
        Ok(n == 1)
    }

    /// Deletes a list an operator imported; built-in lists can only be disabled.
    pub fn delete_warninglist(&self, id: i64) -> Result<bool> {
        let builtin: Option<i64> = self
            .conn()
            .query_row(
                "SELECT builtin FROM intel_warninglists WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        match builtin {
            None => return Ok(false),
            Some(b) if b != 0 => {
                return Err(IntelError::Invalid(
                    "a built-in warninglist can be disabled, not deleted".into(),
                ));
            }
            Some(_) => {}
        }
        {
            let conn = self.conn();
            conn.execute(
                "DELETE FROM intel_warninglist_entries WHERE list_id = ?1",
                params![id],
            )?;
            conn.execute("DELETE FROM intel_warninglists WHERE id = ?1", params![id])?;
        }
        self.warnings_changed();
        Ok(true)
    }

    fn warnings_changed(&self) {
        *self
            .warn_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The enabled lists, compiled once and kept until a list changes.
    pub fn warnset(&self) -> Result<Arc<WarnSet>> {
        if let Some(w) = self
            .warn_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(w);
        }
        let mut set = WarnSet::default();
        {
            let conn = self.conn();
            let mut stmt = conn.prepare(
                "SELECT w.name, w.type, e.value FROM intel_warninglists w
                 JOIN intel_warninglist_entries e ON e.list_id = w.id WHERE w.enabled = 1
                 ORDER BY w.builtin DESC, w.name",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut names: HashMap<String, Arc<str>> = HashMap::new();
            for row in rows {
                let (name, t, v) = row?;
                let Some(t) = ListType::parse(&t) else {
                    continue;
                };
                let l = names
                    .entry(name.clone())
                    .or_insert_with(|| Arc::from(name.as_str()));
                let l = l.clone();
                set.add(&l, t, &v);
            }
        }
        let set = Arc::new(set);
        *self
            .warn_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(set.clone());
        Ok(set)
    }

    /// Why a value is warninglisted, if it is.
    pub fn warninglisted(&self, t: IocType, value: &str) -> Result<Option<WarnHit>> {
        Ok(self.warnset()?.check(t, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn built_in_lists_cover_private_ranges_resolvers_and_popular_domains() {
        let s = IocStore::in_memory().unwrap();
        let hit = |t, v| s.warninglisted(t, v).unwrap().map(|h| h.list);
        assert_eq!(
            hit(IocType::Ip, "10.1.2.3").as_deref(),
            Some("Special-use address ranges")
        );
        assert!(hit(IocType::Cidr, "192.168.1.0/24").is_some());
        assert!(
            hit(IocType::Cidr, "192.0.0.0/2").is_none(),
            "wider than any entry"
        );
        assert_eq!(
            hit(IocType::Ip, "8.8.8.8").as_deref(),
            Some("Public DNS resolvers")
        );
        assert!(hit(IocType::Domain, "dns.google").is_some());
        assert!(hit(IocType::Domain, "login.microsoft.com").is_some());
        assert!(hit(IocType::Domain, "notmicrosoft.com").is_none());
        assert!(hit(IocType::Email, "x@github.com").is_some());
        assert!(
            hit(IocType::Url, "https://docs.google.com/phish").is_none(),
            "URLs on a popular site are not hidden"
        );
        for doc in ["192.0.2.66", "198.51.100.7", "203.0.113.5"] {
            assert!(hit(IocType::Ip, doc).is_none(), "{doc}");
        }
        assert!(hit(IocType::Ip, "45.1.2.3").is_none());
        assert_eq!(s.warninglists().unwrap().len(), BUILTIN.len());
        // Seeding again adds nothing.
        seed(&s.conn()).unwrap();
        assert_eq!(s.warninglists().unwrap().len(), BUILTIN.len());
    }

    #[test]
    fn misp_lists_import_replace_toggle_and_delete() {
        let s = IocStore::in_memory().unwrap();
        let json = r#"{"name":"Corp","description":"ours","version":3,"type":"substring","list":["corp.example",""]}"#;
        let w = s.import_warninglist(json, now()).unwrap();
        assert_eq!((w.entries, w.builtin, w.version), (1, false, 3));
        assert!(
            s.warninglisted(IocType::Url, "http://a.corp.example/x")
                .unwrap()
                .is_some()
        );
        let re = r#"{"name":"Corp","type":"regex","list":["^x[0-9]+\\.example$"]}"#;
        let w2 = s.import_warninglist(re, now()).unwrap();
        assert_eq!(w2.id, w.id, "same name replaces");
        assert!(
            s.warninglisted(IocType::Domain, "x12.example")
                .unwrap()
                .is_some()
        );
        assert!(
            s.warninglisted(IocType::Url, "http://a.corp.example/x")
                .unwrap()
                .is_none()
        );
        assert!(s.set_warninglist_enabled(w.id, false).unwrap());
        assert!(
            s.warninglisted(IocType::Domain, "x12.example")
                .unwrap()
                .is_none()
        );
        assert!(s.delete_warninglist(w.id).unwrap());
        assert!(!s.delete_warninglist(w.id).unwrap());
        let builtin = s.warninglists().unwrap()[0].id;
        assert!(s.delete_warninglist(builtin).is_err());
        for bad in [
            "nope",
            r#"{"name":"x","type":"ip","list":[]}"#,
            r#"{"name":"x","type":"regex","list":["("]}"#,
            r#"{"name":" ","type":"string","list":[]}"#,
        ] {
            assert!(s.import_warninglist(bad, now()).is_err(), "{bad}");
        }
        let (_, values) = s.warninglist(builtin).unwrap().unwrap();
        assert!(!values.is_empty());
    }

    #[test]
    fn a_large_list_replaces_across_chunks_by_difference() {
        let s = IocStore::in_memory()
            .unwrap()
            .with_chunk_limits(crate::ChunkLimits {
                rows: 7,
                hold: std::time::Duration::from_secs(3600),
                pause: std::time::Duration::ZERO,
            });
        let list = |r: std::ops::Range<usize>| {
            let values: Vec<String> = r.map(|i| format!("h{i}.example")).collect();
            serde_json::json!({"name": "Big", "type": "hostname", "list": values}).to_string()
        };
        let w = s.import_warninglist(&list(0..50), now()).unwrap();
        assert_eq!(w.entries, 50);
        let w = s.import_warninglist(&list(30..90), now()).unwrap();
        assert_eq!(w.entries, 60, "20 dropped, 40 added, 20 kept");
        let (_, values) = s.warninglist(w.id).unwrap().unwrap();
        assert!(values.contains(&"h30.example".to_owned()));
        assert!(values.contains(&"h89.example".to_owned()));
        assert!(!values.contains(&"h29.example".to_owned()));
    }
}
