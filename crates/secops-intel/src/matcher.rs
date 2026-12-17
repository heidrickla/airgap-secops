//! The match set: an in-memory snapshot of active indicators, swapped whole when they change,
//! with the compiled hunts. At ingest [`Matcher::enrich_event`] tags and enriches an event,
//! buffers its sightings and returns the alerts its pattern hunts raise.

use crate::error::Result;
use crate::graph::{ACTOR_TYPES, MemAdj, linked};
use crate::hunts::{HuntSet, hunt_alert};
use crate::indicators::Matchable;
use crate::model::{Ioc, IocType, url_host};
use crate::sightings::NewSighting;
use crate::store::{IocStore, ioc_ref};
use ipnet::IpNet;
use secops_core::{Alert, Event, Severity};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use time::OffsetDateTime;

/// Sightings held between flushes at most; more are counted as dropped.
const MAX_PENDING_SIGHTINGS: usize = 50_000;
/// A pattern hunt raises at most one alert per host in this window.
const HUNT_ALERT_WINDOW: time::Duration = time::Duration::minutes(10);

/// Event fields checked for each kind of indicator.
const IP_FIELDS: &[&str] = &["src_ip", "dst_ip"];
const DOMAIN_FIELDS: &[&str] = &[
    "domain",
    "dns.query",
    "dns.question.name",
    "url.domain",
    "http.host",
    "tls.client.server_name",
];
const URL_FIELDS: &[&str] = &["url", "url.full", "http.url"];
const HASH_FIELDS: &[&str] = &[
    "hash",
    "file.sha256",
    "file.sha1",
    "file.md5",
    "file.hash.sha256",
    "process.hash.sha256",
    "tls.server.x509.sha256",
];
/// TLS and SSH fingerprints the sensor and engines record. They match fingerprint
/// indicators, and hash indicators too, since feeds list JA3 and HASSH as plain MD5.
pub(crate) const FINGERPRINT_FIELDS: &[&str] = &[
    "tls.client.ja3",
    "tls.client.ja4",
    "tls.server.ja3s",
    "tls.server.ja4s",
    "ssh.hassh",
    "ssh.hassh_server",
];
const EMAIL_FIELDS: &[&str] = &["email", "email.from", "email.to", "email.sender"];

/// One indicator matched by one event field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Hit {
    pub ioc_id: i64,
    pub ioc_type: IocType,
    pub value: String,
    pub source: String,
    pub confidence: u8,
    pub severity: Severity,
    pub tags: Vec<String>,
    /// The event field that matched, and the text in it.
    pub field: String,
    pub matched: String,
    /// The indicator's score, 0 to 99 (0 in a snapshot built without scores).
    pub score: u8,
    /// Every source that reported it, latest first.
    pub sources: Vec<String>,
    /// Intrusion sets and threat actors the graph links to it.
    pub actors: Vec<String>,
}

#[derive(Debug)]
struct Meta {
    id: i64,
    ioc_type: IocType,
    value: String,
    source: String,
    confidence: u8,
    severity: Severity,
    tags: Vec<String>,
    score: u8,
    sources: Vec<String>,
    actors: Vec<String>,
}

/// An immutable set of indicators, built once and read by many threads.
#[derive(Debug, Default)]
pub struct Snapshot {
    ips: HashMap<IpAddr, Arc<Meta>>,
    cidrs: Vec<(IpNet, Arc<Meta>)>,
    domains: HashMap<String, Arc<Meta>>,
    urls: HashMap<String, Arc<Meta>>,
    hashes: HashMap<String, Arc<Meta>>,
    emails: HashMap<String, Arc<Meta>>,
    fingerprints: HashMap<String, Arc<Meta>>,
}

impl Snapshot {
    pub fn from_iocs(iocs: &[Ioc]) -> Snapshot {
        let mut s = Snapshot::default();
        for i in iocs {
            s.insert(i, 0, vec![i.source.clone()], Vec::new());
        }
        s
    }

    /// A snapshot of scored indicators; `actors` names the actors the graph links to each.
    pub fn from_matchable(list: &[Matchable], actors: &dyn Fn(&Ioc) -> Vec<String>) -> Snapshot {
        let mut s = Snapshot::default();
        for m in list {
            s.insert(&m.ioc, m.score, m.sources.clone(), actors(&m.ioc));
        }
        s
    }

    fn insert(&mut self, i: &Ioc, score: u8, sources: Vec<String>, actors: Vec<String>) {
        let s = self;
        {
            let m = Arc::new(Meta {
                id: i.id,
                ioc_type: i.ioc_type,
                value: i.value.clone(),
                source: i.source.clone(),
                confidence: i.confidence,
                severity: i.severity,
                tags: i.tags.clone(),
                score,
                sources,
                actors,
            });
            match i.ioc_type {
                IocType::Ip => {
                    if let Ok(ip) = i.value.parse() {
                        s.ips.insert(ip, m);
                    }
                }
                IocType::Cidr => {
                    if let Ok(net) = i.value.parse() {
                        s.cidrs.push((net, m));
                    }
                }
                IocType::Domain => {
                    s.domains.insert(i.value.clone(), m);
                }
                IocType::Url => {
                    s.urls.insert(i.value.clone(), m);
                }
                IocType::Hash => {
                    s.hashes.insert(i.value.clone(), m);
                }
                IocType::Email => {
                    s.emails.insert(i.value.clone(), m);
                }
                IocType::Fingerprint => {
                    s.fingerprints.insert(i.value.clone(), m);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.ips.len()
            + self.cidrs.len()
            + self.domains.len()
            + self.urls.len()
            + self.hashes.len()
            + self.emails.len()
            + self.fingerprints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn ip(&self, ip: IpAddr) -> Vec<&Arc<Meta>> {
        let mut out: Vec<&Arc<Meta>> = self.ips.get(&ip).into_iter().collect();
        out.extend(
            self.cidrs
                .iter()
                .filter(|(n, _)| n.contains(&ip))
                .map(|(_, m)| m),
        );
        out
    }

    /// The domain itself and each parent (`a.b.evil.example` also checks `b.evil.example`
    /// and `evil.example`), so an indicator for a domain covers its subdomains.
    fn domain(&self, name: &str) -> Vec<&Arc<Meta>> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        let mut rest = name.as_str();
        loop {
            if let Some(m) = self.domains.get(rest) {
                out.push(m);
            }
            match rest.split_once('.') {
                Some((_, parent)) if parent.contains('.') => rest = parent,
                _ => return out,
            }
        }
    }

    /// Checks fields read through `get`: used for events and for retrohunt result rows.
    pub fn matches(&self, get: &dyn Fn(&str) -> Option<String>) -> Vec<Hit> {
        let mut hits: Vec<Hit> = Vec::new();
        let mut push = |m: &Arc<Meta>, field: &str, matched: &str| {
            if !hits.iter().any(|h| h.ioc_id == m.id && h.field == field) {
                hits.push(Hit {
                    ioc_id: m.id,
                    ioc_type: m.ioc_type,
                    value: m.value.clone(),
                    source: m.source.clone(),
                    confidence: m.confidence,
                    severity: m.severity,
                    tags: m.tags.clone(),
                    field: field.to_owned(),
                    matched: matched.to_owned(),
                    score: m.score,
                    sources: m.sources.clone(),
                    actors: m.actors.clone(),
                });
            }
        };
        for f in IP_FIELDS {
            if let Some(v) = get(f)
                && let Ok(ip) = v.trim().parse::<IpAddr>()
            {
                for m in self.ip(ip) {
                    push(m, f, &v);
                }
            }
        }
        for f in DOMAIN_FIELDS {
            if let Some(v) = get(f) {
                for m in self.domain(&v) {
                    push(m, f, &v);
                }
            }
        }
        for f in URL_FIELDS {
            let Some(v) = get(f) else { continue };
            let normalized =
                crate::model::normalize(IocType::Url, &v).unwrap_or_else(|_| v.clone());
            if let Some(m) = self.urls.get(&normalized) {
                push(m, f, &v);
            }
            // The host of a URL is an indicator on its own (a bad domain, or a bad address).
            if let Some(host) = url_host(&v) {
                match host.parse::<IpAddr>() {
                    Ok(ip) => self.ip(ip).into_iter().for_each(|m| push(m, f, &v)),
                    Err(_) => self.domain(&host).into_iter().for_each(|m| push(m, f, &v)),
                }
            }
        }
        for f in HASH_FIELDS {
            if let Some(v) = get(f)
                && let Some(m) = self.hashes.get(&v.trim().to_ascii_lowercase())
            {
                push(m, f, &v);
            }
        }
        for f in EMAIL_FIELDS {
            if let Some(v) = get(f)
                && let Some(m) = self.emails.get(&v.trim().to_ascii_lowercase())
            {
                push(m, f, &v);
            }
        }
        for f in FINGERPRINT_FIELDS {
            let Some(v) = get(f) else { continue };
            let key = v.trim().to_ascii_lowercase();
            for m in [self.fingerprints.get(&key), self.hashes.get(&key)]
                .into_iter()
                .flatten()
            {
                push(m, f, &v);
            }
        }
        hits
    }
}

/// The ingest-time matcher: a snapshot and the compiled hunts behind locks, plus hit counts,
/// sightings and hunt matches waiting to be saved.
pub struct Matcher {
    // Feed refreshes and manual edits can arrive together. Serialize the
    // construction of replacement snapshots, never the readers.
    rebuilding: Mutex<()>,
    snapshot: RwLock<Arc<Snapshot>>,
    hunts: RwLock<Arc<HuntSet>>,
    pending_hits: Mutex<HashMap<i64, u64>>,
    pending_sightings: Mutex<Vec<NewSighting>>,
    /// Hunt id to (matches, latest match time) not yet saved.
    pending_hunts: Mutex<HashMap<i64, (u64, OffsetDateTime)>>,
    last_hunt_alert: Mutex<HashMap<(i64, String), OffsetDateTime>>,
    dropped_sightings: AtomicU64,
    score_floor: AtomicU8,
}

impl Default for Matcher {
    fn default() -> Self {
        Matcher::new()
    }
}

/// Lowercase, no spaces: how a source name appears in an `ioc:<source>` tag.
fn tag_name(source: &str) -> String {
    source
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_whitespace() { '-' } else { c })
        .collect()
}

impl Matcher {
    pub fn new() -> Matcher {
        Matcher {
            rebuilding: Mutex::new(()),
            snapshot: RwLock::new(Arc::new(Snapshot::default())),
            hunts: RwLock::new(Arc::new(HuntSet::default())),
            pending_hits: Mutex::new(HashMap::new()),
            pending_sightings: Mutex::new(Vec::new()),
            pending_hunts: Mutex::new(HashMap::new()),
            last_hunt_alert: Mutex::new(HashMap::new()),
            dropped_sightings: AtomicU64::new(0),
            score_floor: AtomicU8::new(0),
        }
    }

    /// Indicators scoring below the floor do not match; takes effect at the next rebuild.
    pub fn set_score_floor(&self, floor: u8) {
        self.score_floor.store(floor.min(99), Ordering::Relaxed);
    }

    pub fn score_floor(&self) -> u8 {
        self.score_floor.load(Ordering::Relaxed)
    }

    /// Rebuilds the snapshot from the store and swaps it in, with the hunts. Call after any
    /// add, update, delete, expire, import, warninglist or hunt change. Only indicators that
    /// are not expired, score at least the floor and are on no enabled warninglist are loaded.
    /// Returns how many indicators are loaded.
    pub fn rebuild(&self, store: &IocStore, now: OffsetDateTime) -> Result<usize> {
        let _guard = self
            .rebuilding
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let adj = MemAdj::for_links(&store.conn())?;
        let actors = |i: &Ioc| -> Vec<String> {
            let r = ioc_ref(i.ioc_type, &i.value);
            if !adj.has(&r) {
                return Vec::new();
            }
            let mut names: Vec<String> = linked(&adj, &r)
                .into_iter()
                .filter(|n| ACTOR_TYPES.contains(&n.kind.as_str()))
                .map(|n| n.label)
                .collect();
            names.sort();
            names.dedup();
            names
        };
        let mut snap = Snapshot::default();
        store.visit_matchable(now, self.score_floor(), |m| {
            snap.insert(&m.ioc, m.score, m.sources, actors(&m.ioc));
        })?;
        let snap = Arc::new(snap);
        let hunts = Arc::new(HuntSet::load(store)?);
        let n = snap.len();
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = snap;
        *self.hunts.write().unwrap_or_else(PoisonError::into_inner) = hunts;
        Ok(n)
    }

    fn hunt_set(&self) -> Arc<HuntSet> {
        self.hunts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn push_sighting(&self, s: NewSighting) {
        let mut p = self
            .pending_sightings
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if p.len() < MAX_PENDING_SIGHTINGS {
            p.push(s);
        } else {
            self.dropped_sightings.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Sightings dropped because the buffer was full between flushes.
    pub fn dropped_sightings(&self) -> u64 {
        self.dropped_sightings.load(Ordering::Relaxed)
    }

    /// The ingest step: tags `ioc:<source>` for every matching indicator's sources, the
    /// `threat.indicator.*` fields from the best scoring one and `threat.actor` when the graph
    /// links actors; a sighting per matched indicator; pattern hunts checked (a match is
    /// counted, and raises an alert at most once per hunt and host every ten minutes); an
    /// `edr.detection` event's `yara.rule` recorded as a sighting of the YARA hunt that
    /// defines it. Returns the alerts to raise.
    pub fn enrich_event(&self, ev: &mut Event) -> Vec<Alert> {
        let hits = self.match_event(ev);
        if !hits.is_empty() {
            for h in &hits {
                for s in &h.sources {
                    let tag = format!("ioc:{}", tag_name(s));
                    if !ev.tags.contains(&tag) {
                        ev.tags.push(tag);
                    }
                }
            }
            let best = hits
                .iter()
                .max_by_key(|h| (h.score, h.severity, h.confidence))
                .expect("not empty");
            ev.fields
                .insert("threat.indicator.value".into(), best.value.clone());
            ev.fields.insert(
                "threat.indicator.type".into(),
                best.ioc_type.as_str().to_owned(),
            );
            ev.fields
                .insert("threat.indicator.score".into(), best.score.to_string());
            ev.fields
                .insert("threat.indicator.sources".into(), best.sources.join(","));
            let actors: BTreeSet<&String> = hits.iter().flat_map(|h| &h.actors).collect();
            if !actors.is_empty() {
                let list: Vec<&str> = actors.into_iter().map(String::as_str).collect();
                ev.fields.insert("threat.actor".into(), list.join(","));
            }
            let mut seen = BTreeSet::new();
            for h in &hits {
                if seen.insert(h.ioc_id) {
                    self.push_sighting(NewSighting {
                        ioc_id: Some(h.ioc_id),
                        hunt_id: None,
                        value: h.value.clone(),
                        event_id: ev.id.to_string(),
                        host: ev.host.clone(),
                        time: ev.time,
                        field: h.field.clone(),
                        matched: h.matched.clone(),
                    });
                }
            }
        }
        let hunts = self.hunt_set();
        if hunts.is_empty() {
            return Vec::new();
        }
        let mut alerts = Vec::new();
        for (h, p) in &hunts.patterns {
            let Some((field, matched)) = p.matches(ev) else {
                continue;
            };
            {
                let mut c = self
                    .pending_hunts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let e = c.entry(h.id).or_insert((0, ev.time));
                e.0 += 1;
                e.1 = e.1.max(ev.time);
            }
            let fire = {
                let mut last = self
                    .last_hunt_alert
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if last.len() > 10_000 {
                    last.retain(|_, t| ev.time - *t < HUNT_ALERT_WINDOW);
                }
                let key = (h.id, ev.host.clone());
                match last.get(&key) {
                    Some(t) if ev.time - *t < HUNT_ALERT_WINDOW && ev.time >= *t => false,
                    _ => {
                        last.insert(key, ev.time);
                        true
                    }
                }
            };
            if fire {
                self.push_sighting(NewSighting {
                    ioc_id: None,
                    hunt_id: Some(h.id),
                    value: h.name.clone(),
                    event_id: ev.id.to_string(),
                    host: ev.host.clone(),
                    time: ev.time,
                    field,
                    matched,
                });
                alerts.push(hunt_alert(h, &ev.host, &[&*ev], ev.time, false));
            }
        }
        if ev.kind == "edr.detection"
            && let Some(rule) = ev.get("yara.rule")
            && let Some(list) = hunts.yara.get(rule.trim())
        {
            // Agents scan each hunt in a namespace named by its id and report it as
            // `yara.rule_id`, which tells apart hunts that reuse a rule name.
            let by_id: Vec<&Arc<crate::hunts::Hunt>> = ev
                .get("yara.rule_id")
                .and_then(|i| i.trim().parse::<i64>().ok())
                .map(|id| list.iter().filter(|h| h.id == id).collect())
                .unwrap_or_default();
            let chosen: Vec<&Arc<crate::hunts::Hunt>> = if by_id.is_empty() {
                list.iter().collect()
            } else {
                by_id
            };
            for h in chosen {
                {
                    let mut c = self
                        .pending_hunts
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let e = c.entry(h.id).or_insert((0, ev.time));
                    e.0 += 1;
                    e.1 = e.1.max(ev.time);
                }
                self.push_sighting(NewSighting {
                    ioc_id: None,
                    hunt_id: Some(h.id),
                    value: h.name.clone(),
                    event_id: ev.id.to_string(),
                    host: ev.host.clone(),
                    time: ev.time,
                    field: "yara.rule".into(),
                    matched: ev.get("file.path").unwrap_or_else(|| rule.clone()),
                });
            }
        }
        alerts
    }

    /// Replaces the snapshot with these indicators.
    pub fn load(&self, iocs: &[Ioc]) -> usize {
        let snap = Arc::new(Snapshot::from_iocs(iocs));
        let n = snap.len();
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = snap;
        n
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Checks `src_ip`, `dst_ip`, domain, URL, hash and email fields. Counts a hit for each
    /// matched indicator; [`Matcher::flush_hits`] saves the counts.
    pub fn match_event(&self, ev: &Event) -> Vec<Hit> {
        let snap = self.snapshot();
        if snap.is_empty() {
            return Vec::new();
        }
        let hits = snap.matches(&|f| ev.get(f));
        if !hits.is_empty() {
            let mut p = self
                .pending_hits
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for id in hits.iter().map(|h| h.ioc_id).collect::<BTreeSet<_>>() {
                *p.entry(id).or_default() += 1;
            }
        }
        hits
    }

    /// `ioc:<source>` tags for the event, sorted and without repeats; the ingest callback.
    pub fn tags_for(&self, ev: &Event) -> Vec<String> {
        let snap = self.snapshot();
        if snap.is_empty() {
            return Vec::new();
        }
        let tags: BTreeSet<String> = snap
            .matches(&|f| ev.get(f))
            .iter()
            .map(|h| format!("ioc:{}", tag_name(&h.source)))
            .collect();
        tags.into_iter().collect()
    }

    /// [`Matcher::tags_for`] that also counts the hits like [`Matcher::match_event`], so
    /// ingest gets its tags and the hit counts from one pass over the snapshot.
    pub fn tag_event(&self, ev: &Event) -> Vec<String> {
        let tags: BTreeSet<String> = self
            .match_event(ev)
            .iter()
            .map(|h| format!("ioc:{}", tag_name(&h.source)))
            .collect();
        tags.into_iter().collect()
    }

    /// Whether a single value (an address, domain, URL, hash or email) is a known
    /// indicator; the `lookup ioc` callback of secops-query.
    pub fn is_known(&self, value: &str) -> bool {
        let snap = self.snapshot();
        !snap.is_empty() && !snap.matches(&|_| Some(value.to_owned())).is_empty()
    }

    /// Writes pending match counts to the store's `hits` column, and the pending sightings
    /// and hunt match counts.
    pub fn flush_hits(&self, store: &IocStore) -> Result<()> {
        let sightings = std::mem::take(
            &mut *self
                .pending_sightings
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        store.add_sightings(&sightings)?;
        let hunts = std::mem::take(
            &mut *self
                .pending_hunts
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        store.add_hunt_matches(&hunts)?;
        let taken = std::mem::take(
            &mut *self
                .pending_hits
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if taken.is_empty() {
            return Ok(());
        }
        store.add_hits(&taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NewIoc;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn matcher_with(items: &[(IocType, &str, &str)]) -> (IocStore, Matcher) {
        let store = IocStore::in_memory().unwrap();
        for (t, v, s) in items {
            store.upsert(&NewIoc::new(*t, v, s), t0()).unwrap();
        }
        let m = Matcher::new();
        assert_eq!(m.rebuild(&store, t0()).unwrap(), items.len());
        (store, m)
    }

    fn ev() -> Event {
        Event::new("syslog", "web1", "x")
    }

    #[test]
    fn matches_each_field_kind() {
        let (_, m) = matcher_with(&[
            (IocType::Ip, "203.0.113.5", "feed-a"),
            (IocType::Cidr, "198.51.100.0/24", "feed-b"),
            (IocType::Domain, "evil.example", "feed-a"),
            (IocType::Url, "http://bad.example/p", "feed-c"),
            (
                IocType::Hash,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "feed-c",
            ),
            (IocType::Email, "bad@evil.example", "feed-d"),
        ]);
        let mut e = ev();
        e.src_ip = Some("203.0.113.5".into());
        e.dst_ip = Some("198.51.100.77".into());
        let hits = m.match_event(&e);
        assert_eq!(hits.len(), 2);
        assert_eq!(
            (hits[0].field.as_str(), hits[0].source.as_str()),
            ("src_ip", "feed-a")
        );
        assert_eq!(
            (hits[1].field.as_str(), hits[1].value.as_str()),
            ("dst_ip", "198.51.100.0/24")
        );

        let mut e = ev();
        e.fields
            .insert("dns.query".into(), "C2.Evil.Example.".into());
        assert_eq!(m.match_event(&e).len(), 1, "subdomains and case match");
        let mut e = ev();
        e.fields.insert("url".into(), "HTTP://Bad.Example/p".into());
        assert_eq!(m.match_event(&e)[0].field, "url");
        let mut e = ev();
        e.fields.insert(
            "file.sha256".into(),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855".into(),
        );
        assert_eq!(m.match_event(&e).len(), 1);
        let mut e = ev();
        e.fields
            .insert("email.from".into(), "Bad@Evil.example".into());
        assert_eq!(m.match_event(&e).len(), 1);
    }

    #[test]
    fn tls_and_ssh_session_fields_match_fingerprints_hashes_and_names() {
        let ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
        let ja3 = "e7d705a3286e19ea42f587b344ee6865";
        let hassh = "ec7378c1a92f5a8dde7e8b7a1ddf33d1";
        let cert = "aa".repeat(32);
        let (_, m) = matcher_with(&[
            (IocType::Fingerprint, ja4, "ja4-feed"),
            (IocType::Hash, ja3, "sslbl"),
            (IocType::Fingerprint, hassh, "hassh-feed"),
            (IocType::Hash, &cert, "certs"),
            (IocType::Domain, "c2.evil.example", "names"),
        ]);
        let field = |k: &str, v: &str| {
            let mut e = ev();
            e.kind = "ndr.tls".into();
            e.fields.insert(k.into(), v.into());
            e
        };
        for (k, v, src) in [
            ("tls.client.ja4", ja4.to_ascii_uppercase(), "ja4-feed"),
            ("tls.client.ja3", ja3.to_owned(), "sslbl"),
            ("tls.server.ja3s", ja3.to_owned(), "sslbl"),
            ("tls.server.ja4s", ja4.to_owned(), "ja4-feed"),
            ("ssh.hassh", hassh.to_owned(), "hassh-feed"),
            ("tls.server.x509.sha256", cert.clone(), "certs"),
            ("tls.client.server_name", "C2.Evil.Example".into(), "names"),
        ] {
            let mut e = field(k, &v);
            assert!(m.enrich_event(&mut e).is_empty());
            assert_eq!(e.tags, vec![format!("ioc:{src}")], "{k}");
            assert_eq!(
                e.get("threat.indicator.value").as_deref(),
                Some(v.to_ascii_lowercase().as_str()),
                "{k}"
            );
        }
        assert_eq!(
            m.match_event(&field(
                "tls.client.ja4",
                "t13d1516h2_8daaf6152771_000000000000"
            ))
            .len(),
            0
        );
    }

    #[test]
    fn a_url_field_also_matches_its_host_as_a_domain() {
        let (_, m) = matcher_with(&[(IocType::Domain, "evil.example", "f")]);
        let mut e = ev();
        e.fields.insert(
            "http.url".into(),
            "https://cdn.evil.example:8443/a/b".into(),
        );
        assert_eq!(m.match_event(&e).len(), 1);
    }

    #[test]
    fn near_misses_do_not_match() {
        let (_, m) = matcher_with(&[
            (IocType::Domain, "evil.example", "f"),
            (IocType::Ip, "1.2.3.4", "f"),
        ]);
        let mut e = ev();
        e.fields.insert("domain".into(), "notevil.example".into());
        e.fields.insert("dns.query".into(), "example".into());
        e.src_ip = Some("1.2.3.40".into());
        e.message = "talked to 1.2.3.4 and evil.example".into();
        assert!(m.match_event(&e).is_empty());
        assert!(m.tags_for(&e).is_empty());
    }

    #[test]
    fn tags_are_sorted_unique_and_named_by_source() {
        let (_, m) = matcher_with(&[
            (IocType::Ip, "1.2.3.4", "Abuse CH"),
            (IocType::Ip, "5.6.7.8", "Abuse CH"),
            (IocType::Domain, "evil.example", "feodo"),
        ]);
        let mut e = ev();
        e.src_ip = Some("1.2.3.4".into());
        e.dst_ip = Some("5.6.7.8".into());
        e.fields.insert("domain".into(), "evil.example".into());
        assert_eq!(m.tags_for(&e), vec!["ioc:abuse-ch", "ioc:feodo"]);
    }

    #[test]
    fn rebuild_swaps_the_snapshot_and_skips_expired() {
        let (store, m) = matcher_with(&[(IocType::Ip, "1.2.3.4", "f")]);
        let mut e = ev();
        e.src_ip = Some("1.2.3.4".into());
        assert_eq!(m.match_event(&e).len(), 1);
        let held = m.snapshot();
        let mut n = NewIoc::new(IocType::Ip, "192.0.2.99", "f");
        n.expires = Some(t0() + time::Duration::hours(1));
        store.upsert(&n, t0()).unwrap();
        assert_eq!(m.rebuild(&store, t0()).unwrap(), 2);
        assert_eq!(
            held.len(),
            1,
            "readers holding the old snapshot are unaffected"
        );
        assert_eq!(
            m.rebuild(&store, t0() + time::Duration::hours(2)).unwrap(),
            1
        );
    }

    #[test]
    fn hits_are_counted_and_flushed_to_the_store() {
        let (store, m) = matcher_with(&[(IocType::Ip, "1.2.3.4", "f")]);
        let mut e = ev();
        e.src_ip = Some("1.2.3.4".into());
        e.dst_ip = Some("1.2.3.4".into());
        m.match_event(&e);
        m.match_event(&e);
        m.flush_hits(&store).unwrap();
        m.flush_hits(&store).unwrap();
        assert_eq!(store.find(IocType::Ip, "1.2.3.4").unwrap().unwrap().hits, 2);
    }

    #[test]
    fn enrichment_adds_threat_fields_sightings_and_respects_floor_and_warninglists() {
        let store = IocStore::in_memory().unwrap();
        crate::import::import_stix(
            &store,
            crate::graph::tests::MINI_ATTACK,
            "mitre-attack",
            t0(),
        )
        .unwrap();
        store
            .upsert(&NewIoc::new(IocType::Ip, "203.0.113.50", "manual"), t0())
            .unwrap();
        store
            .upsert(&NewIoc::new(IocType::Ip, "8.8.8.8", "manual"), t0())
            .unwrap();
        let mut weak = NewIoc::new(IocType::Ip, "198.51.100.200", "junk");
        weak.confidence = 0;
        store.upsert(&weak, t0()).unwrap();
        let m = Matcher::new();
        m.set_score_floor(40);
        assert_eq!(
            m.rebuild(&store, t0()).unwrap(),
            1,
            "the resolver is warninglisted, the weak one below the floor"
        );
        let mut e = ev();
        e.time = t0();
        e.src_ip = Some("203.0.113.50".into());
        e.dst_ip = Some("8.8.8.8".into());
        assert!(m.enrich_event(&mut e).is_empty());
        assert_eq!(e.tags, vec!["ioc:manual", "ioc:mitre-attack"]);
        assert_eq!(
            e.get("threat.indicator.value").as_deref(),
            Some("203.0.113.50")
        );
        assert_eq!(e.get("threat.indicator.type").as_deref(), Some("ip"));
        assert_eq!(
            e.get("threat.indicator.sources").as_deref(),
            Some("manual,mitre-attack")
        );
        assert!(
            e.get("threat.indicator.score")
                .unwrap()
                .parse::<u8>()
                .unwrap()
                >= 40
        );
        assert_eq!(e.get("threat.actor").as_deref(), Some("APT-Example"));
        let mut clean = ev();
        clean.dst_ip = Some("8.8.8.8".into());
        m.enrich_event(&mut clean);
        assert!(clean.tags.is_empty() && clean.get("threat.indicator.value").is_none());
        m.flush_hits(&store).unwrap();
        let s = store
            .sightings(&crate::sightings::SightingQuery::default())
            .unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].host.as_str(), s[0].field.as_str()),
            ("web1", "src_ip")
        );
        assert_eq!(s[0].event_id, e.id.to_string());
    }

    #[test]
    fn hunts_alert_once_per_window_and_yara_hits_become_sightings() {
        use crate::hunts::{HuntKind, HuntSpec};
        let store = IocStore::in_memory().unwrap();
        let spec = HuntSpec {
            name: "ps".into(),
            kind: HuntKind::Pattern,
            description: String::new(),
            source: String::new(),
            query: "process=powershell.exe".into(),
            conditions: vec![],
            severity: Severity::High,
            enabled: true,
        };
        let ps = store.create_hunt(&spec, "ana", t0()).unwrap();
        let yara = HuntSpec {
            name: "evil".into(),
            kind: HuntKind::Yara,
            source: "rule EvilString { strings: $a = \"x\" condition: $a }".into(),
            query: String::new(),
            ..spec
        };
        let y = store.create_hunt(&yara, "ana", t0()).unwrap();
        let m = Matcher::new();
        m.rebuild(&store, t0()).unwrap();
        let shell = |min: i64| {
            let mut e = ev();
            e.time = t0() + time::Duration::minutes(min);
            e.process = Some("powershell.exe".into());
            e
        };
        assert_eq!(m.enrich_event(&mut shell(0)).len(), 1);
        assert_eq!(m.enrich_event(&mut shell(5)).len(), 0, "inside the window");
        let a = m.enrich_event(&mut shell(11));
        assert_eq!(a[0].rule_id, format!("intel.hunt.{}", ps.id));
        let mut det = ev();
        det.kind = "edr.detection".into();
        det.fields.insert("yara.rule".into(), "EvilString".into());
        det.fields.insert("file.path".into(), "/tmp/x".into());
        assert!(m.enrich_event(&mut det).is_empty());
        m.flush_hits(&store).unwrap();
        assert_eq!(store.hunt(ps.id).unwrap().unwrap().matches, 3);
        let ys = store
            .sightings(&crate::sightings::SightingQuery {
                hunt_id: Some(y.id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!((ys.len(), ys[0].matched.as_str()), (1, "/tmp/x"));
        assert_eq!(store.hunt(y.id).unwrap().unwrap().matches, 1);

        // A second hunt reusing the rule name: the agent's `yara.rule_id` picks the one it scanned.
        let y2 = store
            .create_hunt(
                &HuntSpec {
                    name: "evil again".into(),
                    ..yara.clone()
                },
                "ana",
                t0(),
            )
            .unwrap();
        m.rebuild(&store, t0()).unwrap();
        det.fields.insert("yara.rule_id".into(), y2.id.to_string());
        m.enrich_event(&mut det);
        m.flush_hits(&store).unwrap();
        assert_eq!(store.hunt(y.id).unwrap().unwrap().matches, 1);
        assert_eq!(store.hunt(y2.id).unwrap().unwrap().matches, 1);
    }

    #[test]
    fn matching_is_fast_enough_for_ingest() {
        let items: Vec<Ioc> = (0..100_000u32)
            .map(|i| Ioc {
                id: i64::from(i),
                ioc_type: IocType::Ip,
                value: format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255),
                source: "bulk".into(),
                confidence: 50,
                severity: Severity::Medium,
                tags: vec![],
                description: String::new(),
                first_seen: t0(),
                last_seen: t0(),
                expires: None,
                hits: 0,
            })
            .collect();
        let m = Matcher::new();
        m.load(&items);
        let mut e = ev();
        e.src_ip = Some("10.0.1.44".into());
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            assert_eq!(m.match_event(&e).len(), 1);
        }
        // A generous bound that still catches an accidental linear scan over 100k entries.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }
}
