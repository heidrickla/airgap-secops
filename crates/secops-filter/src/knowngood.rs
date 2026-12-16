//! Known-good lists: hosts, addresses and networks, domains, process paths,
//! user names, and expected services (a destination and port, optionally
//! from one source). The admin fills them; nothing is shipped in them.
//!
//! Before detection every event gets a `known-good:<kind>` tag for each list
//! it hits, so a rule can say `not tags|contains: known-good:service`, and
//! suppressions and filters can test a field with the `in_list` condition.
//! The address entries also feed the network analytics' `known_good`.

use crate::{FilterError, Result, from_ts, invalid, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::Event;
use secops_core::edge::Cidr;
use secops_store::glob_match;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use time::OffsetDateTime;

pub const TAG_PREFIX: &str = "known-good:";
const MAX_ENTRIES: i64 = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    Host,
    Ip,
    Domain,
    Process,
    User,
    Service,
}

impl ListKind {
    pub const ALL: [ListKind; 6] = [
        ListKind::Host,
        ListKind::Ip,
        ListKind::Domain,
        ListKind::Process,
        ListKind::User,
        ListKind::Service,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ListKind::Host => "host",
            ListKind::Ip => "ip",
            ListKind::Domain => "domain",
            ListKind::Process => "process",
            ListKind::User => "user",
            ListKind::Service => "service",
        }
    }

    pub fn parse(s: &str) -> Option<ListKind> {
        ListKind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    pub fn tag(&self) -> String {
        format!("{TAG_PREFIX}{}", self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownGoodEntry {
    pub id: i64,
    pub kind: ListKind,
    pub value: String,
    pub note: String,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
}

/// An expected service: `[src>]dst:port[/tcp|udp]`, where `src` and `dst`
/// are addresses or CIDR networks and an IPv6 `dst` is written `[addr]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Service {
    src: Option<Cidr>,
    dst: Cidr,
    port: u16,
    proto: Option<String>,
}

fn parse_service(s: &str) -> std::result::Result<Service, String> {
    let s = s.trim();
    let (src, rest) = match s.split_once('>') {
        Some((a, b)) => (Some(Cidr::parse(a.trim())?), b.trim()),
        None => (None, s),
    };
    let (rest, proto) = match rest.rsplit_once('/') {
        Some((a, p)) if p.eq_ignore_ascii_case("tcp") || p.eq_ignore_ascii_case("udp") => {
            (a, Some(p.to_ascii_lowercase()))
        }
        _ => (rest, None),
    };
    let (dst, port) = if let Some(r) = rest.strip_prefix('[') {
        let (a, p) = r
            .split_once("]:")
            .ok_or_else(|| format!("{s:?}: write an IPv6 service as [addr]:port"))?;
        (a, p)
    } else {
        // A CIDR destination holds a '/', so the port follows the last ':'.
        rest.rsplit_once(':')
            .ok_or_else(|| format!("{s:?} is not dst:port, src>dst:port or dst:port/tcp"))?
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("{s:?} has a bad port"))?;
    Ok(Service {
        src,
        dst: Cidr::parse(dst)?,
        port,
        proto,
    })
}

/// Checks and normalizes a list value.
pub fn normalize(kind: ListKind, value: &str) -> Result<String> {
    let v = value.trim();
    if v.is_empty() || v.len() > 512 || v.contains(char::is_control) {
        return invalid("a known-good value is 1 to 512 printable characters");
    }
    Ok(match kind {
        ListKind::Host | ListKind::User => {
            if v.contains(char::is_whitespace) {
                return invalid(format!("{v:?}: no spaces in a {}", kind.as_str()));
            }
            v.to_lowercase()
        }
        ListKind::Ip => Cidr::parse(v).map_err(FilterError::Invalid)?.to_string(),
        ListKind::Domain => {
            let d = v
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_lowercase();
            if !d.contains('.')
                || !d
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                return invalid(format!("{v:?} is not a domain name"));
            }
            d
        }
        ListKind::Process => {
            if v.contains(char::is_whitespace) && !v.starts_with('/') {
                return invalid(format!("{v:?}: a process is a path or a name"));
            }
            v.to_owned()
        }
        ListKind::Service => {
            parse_service(v).map_err(FilterError::Invalid)?;
            v.to_owned()
        }
    })
}

/// The lists as matched against events.
#[derive(Debug, Clone, Default)]
pub struct KnownGood {
    hosts: HashSet<String>,
    nets: Vec<Cidr>,
    domains: Vec<String>,
    processes: Vec<String>,
    users: HashSet<String>,
    services: Vec<Service>,
}

const DOMAIN_FIELDS: &[&str] = &[
    "dns.question.name",
    "dns.question.registered_domain",
    "url.domain",
    "tls.client.server_name",
    "domain",
    "dns.query",
    "destination.domain",
];

impl KnownGood {
    pub fn from_entries(entries: &[KnownGoodEntry], now: OffsetDateTime) -> KnownGood {
        let mut k = KnownGood::default();
        for e in entries.iter().filter(|e| e.expires.is_none_or(|x| x > now)) {
            match e.kind {
                ListKind::Host => {
                    k.hosts.insert(e.value.to_lowercase());
                }
                ListKind::Ip => {
                    if let Ok(c) = Cidr::parse(&e.value) {
                        k.nets.push(c);
                    }
                }
                ListKind::Domain => k.domains.push(e.value.to_lowercase()),
                ListKind::Process => k.processes.push(e.value.clone()),
                ListKind::User => {
                    k.users.insert(e.value.to_lowercase());
                }
                ListKind::Service => {
                    if let Ok(s) = parse_service(&e.value) {
                        k.services.push(s);
                    }
                }
            }
        }
        k
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
            && self.nets.is_empty()
            && self.domains.is_empty()
            && self.processes.is_empty()
            && self.users.is_empty()
            && self.services.is_empty()
    }

    fn ip(&self, v: &str) -> bool {
        v.parse::<IpAddr>()
            .is_ok_and(|ip| self.nets.iter().any(|n| n.contains(&ip)))
    }

    fn domain(&self, v: &str) -> bool {
        let v = v.trim_end_matches('.').to_lowercase();
        self.domains
            .iter()
            .any(|d| v == *d || v.ends_with(&format!(".{d}")))
    }

    fn process(&self, v: &str) -> bool {
        self.processes.iter().any(|p| glob_match(p, v))
    }

    /// Whether a value is on a list (`in_list` conditions). For `service`
    /// the value is `dst:port` or `src>dst:port`.
    pub fn contains(&self, kind: ListKind, _field: &str, v: &str) -> bool {
        match kind {
            ListKind::Host => self.hosts.contains(&v.to_lowercase()),
            ListKind::Ip => self.ip(v),
            ListKind::Domain => self.domain(v),
            ListKind::Process => self.process(v),
            ListKind::User => self.users.contains(&v.to_lowercase()),
            ListKind::Service => parse_service(v).is_ok_and(|s| {
                self.service_hit(
                    s.src.map(|c| c.addr()),
                    s.dst.addr(),
                    s.port,
                    s.proto.as_deref(),
                )
            }),
        }
    }

    fn service_hit(
        &self,
        src: Option<IpAddr>,
        dst: IpAddr,
        port: u16,
        proto: Option<&str>,
    ) -> bool {
        self.services.iter().any(|s| {
            s.port == port
                && s.dst.contains(&dst)
                && s.src
                    .as_ref()
                    .is_none_or(|n| src.is_some_and(|a| n.contains(&a)))
                && match (&s.proto, proto) {
                    (Some(want), Some(got)) => want.eq_ignore_ascii_case(got),
                    (Some(_), None) => false,
                    (None, _) => true,
                }
        })
    }

    /// The lists an event hits.
    pub fn hits(&self, e: &Event) -> Vec<ListKind> {
        let mut out = Vec::new();
        if self.is_empty() {
            return out;
        }
        if !self.hosts.is_empty() && self.hosts.contains(&e.host.to_lowercase()) {
            out.push(ListKind::Host);
        }
        if !self.nets.is_empty()
            && [&e.src_ip, &e.dst_ip]
                .into_iter()
                .flatten()
                .any(|ip| self.ip(ip))
        {
            out.push(ListKind::Ip);
        }
        if !self.domains.is_empty()
            && DOMAIN_FIELDS
                .iter()
                .filter_map(|f| e.fields.get(*f))
                .any(|d| self.domain(d))
        {
            out.push(ListKind::Domain);
        }
        if !self.processes.is_empty()
            && [e.fields.get("process.executable"), e.process.as_ref()]
                .into_iter()
                .flatten()
                .any(|p| self.process(p))
        {
            out.push(ListKind::Process);
        }
        if !self.users.is_empty()
            && e.user
                .as_ref()
                .is_some_and(|u| self.users.contains(&u.to_lowercase()))
        {
            out.push(ListKind::User);
        }
        if !self.services.is_empty()
            && let (Some(dst), Some(port)) = (
                e.dst_ip.as_deref().and_then(|d| d.parse::<IpAddr>().ok()),
                e.fields
                    .get("destination.port")
                    .and_then(|p| p.parse::<u16>().ok()),
            )
        {
            let src = e.src_ip.as_deref().and_then(|s| s.parse().ok());
            let proto = e.fields.get("network.transport").map(String::as_str);
            if self.service_hit(src, dst, port, proto) {
                out.push(ListKind::Service);
            }
        }
        out
    }

    /// Adds `known-good:<kind>` tags for every list the event hits.
    pub fn tag(&self, e: &mut Event) {
        for k in self.hits(e) {
            let t = k.tag();
            if !e.tags.contains(&t) {
                e.tags.push(t);
            }
        }
    }

    /// The address entries as CIDR text, for the network analytics.
    pub fn networks(&self) -> Vec<String> {
        self.nets.iter().map(ToString::to_string).collect()
    }
}

// --- storage -----------------------------------------------------------------

/// A stored entry; `None` for a kind this version does not know.
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<KnownGoodEntry>> {
    let kind: String = r.get(1)?;
    let Some(kind) = ListKind::parse(&kind) else {
        return Ok(None);
    };
    Ok(Some(KnownGoodEntry {
        id: r.get(0)?,
        kind,
        value: r.get(2)?,
        note: r.get(3)?,
        author: r.get(4)?,
        created: from_ts(r.get(5)?),
        expires: r.get::<_, Option<i64>>(6)?.map(from_ts),
    }))
}

pub fn list(conn: &Connection, kind: Option<ListKind>) -> Result<Vec<KnownGoodEntry>> {
    let mut st = conn.prepare(
        "SELECT id, kind, value, note, author, created, expires FROM noise_known_good
         WHERE ?1 IS NULL OR kind = ?1 ORDER BY kind, value",
    )?;
    let rows = st.query_map(params![kind.map(|k| k.as_str())], row)?;
    let mut out = Vec::new();
    for r in rows {
        out.extend(r?);
    }
    Ok(out)
}

/// Adds an entry; the same kind and value again updates its note and expiry.
pub fn add(
    conn: &Connection,
    kind: ListKind,
    value: &str,
    note: &str,
    expires: Option<OffsetDateTime>,
    author: &str,
    now: OffsetDateTime,
) -> Result<KnownGoodEntry> {
    let value = normalize(kind, value)?;
    if note.len() > 500 {
        return invalid("a note is at most 500 characters");
    }
    if expires.is_some_and(|e| e <= now) {
        return invalid("the expiry is in the past");
    }
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM noise_known_good", [], |r| r.get(0))?;
    if n >= MAX_ENTRIES {
        return invalid(format!(
            "the known-good lists hold at most {MAX_ENTRIES} entries"
        ));
    }
    conn.execute(
        "INSERT INTO noise_known_good (kind, value, note, author, created, expires)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(kind, value) DO UPDATE SET note = ?3, author = ?4, expires = ?6",
        params![kind.as_str(), value, note, author, ts(now), expires.map(ts)],
    )?;
    let id: i64 = conn.query_row(
        "SELECT id FROM noise_known_good WHERE kind = ?1 AND value = ?2",
        params![kind.as_str(), value],
        |r| r.get(0),
    )?;
    get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("known-good entry {id}")))
}

pub fn get(conn: &Connection, id: i64) -> Result<Option<KnownGoodEntry>> {
    let r = conn
        .query_row(
            "SELECT id, kind, value, note, author, created, expires FROM noise_known_good WHERE id = ?1",
            [id],
            row,
        )
        .optional()?;
    Ok(r.flatten())
}

pub fn remove(conn: &Connection, id: i64) -> Result<KnownGoodEntry> {
    let e =
        get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("known-good entry {id}")))?;
    conn.execute("DELETE FROM noise_known_good WHERE id = ?1", [id])?;
    Ok(e)
}

pub fn load(conn: &Connection, now: OffsetDateTime) -> Result<KnownGood> {
    Ok(KnownGood::from_entries(&list(conn, None)?, now))
}
