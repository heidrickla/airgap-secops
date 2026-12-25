//! Network analytics on the server: stateful detectors over `ndr.*`,
//! `zeek.*`, `suricata.*` and `edr.network` events, plus the asset inventory.
//! Each finding is an [`Alert`] with risk points and ATT&CK techniques, like
//! secops-detect's UEBA, so risk-based alerting and incidents apply.
//!
//! State lives in memory with fixed caps; what a restart would otherwise
//! lose (assets, beacon history, outbound baselines, first-seen sets and
//! the learning start) is written to SQLite tables prefixed `ndr_` on each
//! [`NetAnalytics::tick`], or at once for first-seen items.

pub mod assets;
pub mod beacon;
pub mod dns;
mod names;

use assets::Asset;
use beacon::{Pair, Server};
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Entity, EntityKind, Event, Severity, Technique};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

pub const RULE_BEACON: &str = "ndr.beacon";
pub const RULE_DNS_TUNNEL: &str = "ndr.dns-tunnel";
pub const RULE_DNS_NXDOMAIN: &str = "ndr.dns-nxdomain";
pub const RULE_NEW_DEVICE: &str = "ndr.new-device";
pub const RULE_NEW_DESTINATION: &str = "ndr.new-destination";
pub const RULE_INTERNAL_SCAN: &str = "ndr.internal-scan";
pub const RULE_PORT_SCAN: &str = "ndr.port-scan";
pub const RULE_LARGE_OUTBOUND: &str = "ndr.large-outbound";
pub const RULE_RARE_JA4: &str = "ndr.rare-ja4";
pub const RULE_CERT_SELF_SIGNED: &str = "ndr.cert-self-signed";
pub const RULE_CERT_EXPIRED: &str = "ndr.cert-expired";
pub const RULE_CERT_MISMATCH: &str = "ndr.cert-mismatch";
pub const RULE_CLEARTEXT: &str = "ndr.cleartext-credentials";

/// The tag `enrich` puts on DNS events for a registered domain never seen before.
pub const TAG_NEW_DOMAIN: &str = "ndr:new-domain";

const MAX_ASSETS: usize = 20_000;
const MAX_BEACONS: usize = 50_000;
const MAX_WINDOWS: usize = 20_000;
const MAX_SEEN_CACHE: usize = 500_000;
/// Records of one DNS answer that are read.
const MAX_ANSWER_RECORDS: usize = 32;
/// A MAC answering for more IPs than this is a router, not a device.
const ROUTER_IPS: usize = 8;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    /// Days of learning after the first event before first-seen findings fire.
    pub learning_days: u32,
    pub beacon_min_connections: usize,
    /// 0 to 100.
    pub beacon_score: f64,
    /// How far (as a fraction of the interval) a missed beat may stray.
    pub beacon_jitter: f64,
    pub beacon_min_interval_secs: f64,
    pub beacon_max_interval_secs: f64,
    pub dns_window_secs: i64,
    pub dns_unique_subdomains: usize,
    pub dns_entropy: f64,
    pub dns_txt_null: u32,
    pub dns_nxdomain: u32,
    pub dns_nxdomain_ratio: f64,
    pub scan_window_secs: i64,
    pub scan_hosts: usize,
    pub scan_ports: usize,
    pub new_destinations_per_hour: u32,
    pub outbound_min_mb: u64,
    pub outbound_sigma: f64,
    pub outbound_min_hours: u32,
    /// Hold beacon alerts while learning: candidates are still scored and
    /// listed, and one still beaconing after learning alerts then.
    pub hold_beacons_while_learning: bool,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            learning_days: 7,
            beacon_min_connections: 10,
            beacon_score: 80.0,
            beacon_jitter: 0.25,
            beacon_min_interval_secs: 10.0,
            beacon_max_interval_secs: 86_400.0,
            dns_window_secs: 600,
            dns_unique_subdomains: 150,
            dns_entropy: 3.2,
            dns_txt_null: 100,
            dns_nxdomain: 50,
            dns_nxdomain_ratio: 0.3,
            scan_window_secs: 300,
            scan_hosts: 64,
            scan_ports: 100,
            new_destinations_per_hour: 5,
            outbound_min_mb: 500,
            outbound_sigma: 4.0,
            outbound_min_hours: 48,
            hold_beacons_while_learning: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnalyticsConfig {
    /// Local networks; RFC 1918, CGNAT-free private and ULA ranges when empty.
    pub home_nets: Vec<IpNet>,
    /// Destinations never scored as beacons or new destinations (NTP pools, the SOC itself).
    pub known_good: Vec<IpNet>,
    /// Destination ports never scored as beacons or new destinations.
    pub known_good_ports: Vec<u16>,
    /// Registered domains the DNS tunneling checks skip (DNSBL and AV lookups encode data by design).
    pub dns_exclude: Vec<String>,
    pub thresholds: Thresholds,
}

impl Default for AnalyticsConfig {
    fn default() -> Self {
        AnalyticsConfig {
            home_nets: Vec::new(),
            known_good: Vec::new(),
            known_good_ports: default_known_good_ports(),
            dns_exclude: default_dns_exclude(),
            thresholds: Thresholds::default(),
        }
    }
}

pub fn default_known_good_ports() -> Vec<u16> {
    vec![53, 67, 68, 123, 137, 138, 1900, 5353, 5355]
}

pub fn default_dns_exclude() -> Vec<String> {
    [
        "spamhaus.org",
        "spamcop.net",
        "sophosxl.net",
        "barracudacentral.org",
        "surbl.org",
        "uribl.com",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Parses networks given as CIDR or as single addresses.
pub fn parse_nets(items: &[String]) -> Result<Vec<IpNet>, String> {
    items
        .iter()
        .map(|s| {
            let s = s.trim();
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("{s} is not an address or network"))
        })
        .collect()
}

fn default_home() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ]
    .iter()
    .filter_map(|n| n.parse().ok())
    .collect()
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ndr_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ndr_seen (
            kind TEXT NOT NULL, scope TEXT NOT NULL, item TEXT NOT NULL,
            first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
            PRIMARY KEY (kind, scope, item)
        );
        CREATE INDEX IF NOT EXISTS ndr_seen_last ON ndr_seen (last_seen);
        CREATE TABLE IF NOT EXISTS ndr_assets (id TEXT PRIMARY KEY, data TEXT NOT NULL, last_seen INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ndr_beacons (key TEXT PRIMARY KEY, data TEXT NOT NULL, score REAL NOT NULL, last_seen INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ndr_baselines (host TEXT PRIMARY KEY, mean REAL NOT NULL, var REAL NOT NULL, n INTEGER NOT NULL, hour INTEGER NOT NULL);",
    )
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Ewma {
    mean: f64,
    var: f64,
    n: u32,
    /// The last hour folded in.
    hour: i64,
}

impl Ewma {
    fn fold(&mut self, x: f64) {
        // About a week of hourly samples.
        const ALPHA: f64 = 2.0 / 169.0;
        if self.n == 0 {
            self.mean = x;
            self.var = 0.0;
        } else {
            let diff = x - self.mean;
            let incr = ALPHA * diff;
            self.mean += incr;
            self.var = (1.0 - ALPHA) * (self.var + diff * incr);
        }
        self.n = self.n.saturating_add(1);
    }
}

struct HourAcc {
    hour: i64,
    bytes: u64,
    alerted: bool,
}

struct DnsWin {
    start: i64,
    names: HashSet<u64>,
    total: u32,
    txt_null: u32,
    entropy_sum: f64,
    alerted: bool,
}

struct NxWin {
    start: i64,
    total: u32,
    nx: u32,
    domains: HashSet<u64>,
    alerted: bool,
}

struct ScanWin {
    start: i64,
    hosts: HashSet<IpAddr>,
    ports: HashMap<IpAddr, HashSet<u16>>,
    hosts_alerted: bool,
    ports_alerted: HashSet<IpAddr>,
}

struct Inner {
    conn: Connection,
    cfg: AnalyticsConfig,
    /// `cfg.known_good` as configured, before the known-good list is added.
    base_known_good: Vec<IpNet>,
    home: Vec<IpNet>,
    started: Option<i64>,
    assets: HashMap<String, Asset>,
    ip_index: HashMap<String, String>,
    mac_ips: HashMap<String, HashSet<String>>,
    routers: HashSet<String>,
    dirty_assets: HashSet<String>,
    beacons: HashMap<String, Pair>,
    dirty_beacons: HashSet<String>,
    answers: names::Answers,
    seen_cache: HashSet<u64>,
    dns: HashMap<(String, String), DnsWin>,
    nx: HashMap<String, NxWin>,
    scans: HashMap<String, ScanWin>,
    hours: HashMap<String, HourAcc>,
    baselines: HashMap<String, Ewma>,
    dirty_baselines: HashSet<String>,
    dest_rate: HashMap<String, (i64, u32)>,
    last_prune: i64,
}

pub struct NetAnalytics {
    inner: Mutex<Inner>,
}

#[derive(Debug, thiserror::Error)]
pub enum AnalyticsError {
    #[error("ndr database: {0}")]
    Db(#[from] rusqlite::Error),
}

fn tech(id: &str, tactic: &str) -> Technique {
    Technique {
        id: id.into(),
        tactic: tactic.into(),
    }
}

fn field<'a>(ev: &'a Event, k: &str) -> Option<&'a str> {
    ev.fields
        .get(k)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

fn num(ev: &Event, k: &str) -> u64 {
    field(ev, k)
        .and_then(|v| v.parse::<f64>().ok())
        .map_or(0, |v| v.max(0.0) as u64)
}

fn hash_of(parts: &[&str]) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

fn rfc3339(t: i64) -> String {
    OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

/// The event's time in milliseconds.
fn millis(ev: &Event) -> i64 {
    i64::try_from(ev.time.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

fn is_conn_kind(kind: &str) -> bool {
    matches!(
        kind,
        "ndr.conn" | "ndr.flow" | "zeek.conn" | "suricata.flow" | "edr.network"
    )
}

fn is_dns_kind(kind: &str) -> bool {
    matches!(kind, "ndr.dns" | "zeek.dns" | "suricata.dns")
}

fn is_tls_kind(kind: &str) -> bool {
    matches!(kind, "ndr.tls" | "zeek.ssl" | "suricata.tls")
}

/// The parts of a connection record the detectors need.
struct Conn {
    src: IpAddr,
    dst: IpAddr,
    dport: Option<u16>,
    proto: String,
    bytes_out: u64,
    bytes_in: u64,
    packets_in: u64,
    duration_ms: i64,
    cid: Option<String>,
    answered: bool,
    src_mac: Option<String>,
    dst_mac: Option<String>,
}

fn conn_of(ev: &Event) -> Option<Conn> {
    if ev.kind == "edr.network" {
        // Endpoint connections: outbound opens only.
        if ev.action.as_deref() != Some("connection_open")
            || field(ev, "network.direction") == Some("inbound")
        {
            return None;
        }
    }
    let src: IpAddr = ev.src_ip.as_deref()?.parse().ok()?;
    let dst: IpAddr = ev.dst_ip.as_deref()?.parse().ok()?;
    let state = field(ev, "conn.state").unwrap_or("");
    let bytes_in = num(ev, "network.bytes_in");
    let packets_in = num(ev, "network.packets_in");
    Some(Conn {
        src,
        dst,
        dport: field(ev, "destination.port").and_then(|p| p.parse().ok()),
        proto: field(ev, "network.transport")
            .unwrap_or("tcp")
            .to_ascii_lowercase(),
        bytes_out: num(ev, "network.bytes_out"),
        bytes_in,
        packets_in,
        duration_ms: i64::try_from(num(ev, "conn.duration_ms")).unwrap_or(i64::MAX),
        cid: field(ev, "network.community_id").map(str::to_owned),
        answered: matches!(
            state,
            "SF" | "S1" | "S2" | "S3" | "RSTO" | "RSTR" | "established" | "closed"
        ) || (state.is_empty() && packets_in > 0),
        src_mac: field(ev, "source.mac").map(str::to_ascii_lowercase),
        dst_mac: field(ev, "destination.mac").map(str::to_ascii_lowercase),
    })
}

fn unicast_mac(m: &str) -> bool {
    let first = m.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok());
    first.is_some_and(|b| b & 1 == 0) && m != "00:00:00:00:00:00"
}

/// What the API shows for an asset.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AssetView {
    pub id: String,
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub ips: Vec<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub os: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub new: bool,
    pub services: Vec<String>,
    pub server_names: Vec<String>,
    pub ja4: Vec<String>,
    pub user_agents: Vec<String>,
}

/// What the API shows for a beacon candidate.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BeaconView {
    pub src: String,
    pub dst: String,
    pub port: u16,
    pub proto: String,
    /// The TLS server name, when a DNS answer to the source confirmed it.
    pub server_name: Option<String>,
    /// Server names the client sent that are not confirmed.
    pub claimed_names: Vec<String>,
    pub count: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub interval_s: f64,
    pub interval_cv: f64,
    pub size_mean: f64,
    pub size_cv: f64,
    pub score: f64,
    pub alerted: bool,
    pub explain: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct Counts {
    pub assets: usize,
    pub new_assets: usize,
    pub beacons: usize,
}

impl NetAnalytics {
    pub fn new(conn: Connection, cfg: AnalyticsConfig) -> Result<Self, AnalyticsError> {
        init(&conn)?;
        let started = conn
            .query_row(
                "SELECT value FROM ndr_meta WHERE key = 'started'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let mut assets = HashMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT data FROM ndr_assets ORDER BY last_seen DESC LIMIT ?1")?;
            let rows = stmt.query_map(params![MAX_ASSETS as i64], |r| r.get::<_, String>(0))?;
            for row in rows {
                if let Ok(a) = serde_json::from_str::<Asset>(&row?) {
                    assets.insert(a.id.clone(), a);
                }
            }
        }
        let mut beacons = HashMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT key, data FROM ndr_beacons ORDER BY last_seen DESC LIMIT ?1")?;
            let rows = stmt.query_map(params![MAX_BEACONS as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (k, d) = row?;
                if let Ok(p) = serde_json::from_str::<Pair>(&d) {
                    beacons.insert(k, p);
                }
            }
        }
        let mut baselines = HashMap::new();
        {
            let mut stmt = conn.prepare("SELECT host, mean, var, n, hour FROM ndr_baselines")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    Ewma {
                        mean: r.get(1)?,
                        var: r.get(2)?,
                        n: r.get(3)?,
                        hour: r.get(4)?,
                    },
                ))
            })?;
            for row in rows {
                let (h, e) = row?;
                baselines.insert(h, e);
            }
        }
        let mut ip_index = HashMap::new();
        for a in assets.values() {
            for ip in &a.ips {
                ip_index.insert(ip.clone(), a.id.clone());
            }
        }
        let home = if cfg.home_nets.is_empty() {
            default_home()
        } else {
            cfg.home_nets.clone()
        };
        Ok(NetAnalytics {
            inner: Mutex::new(Inner {
                conn,
                base_known_good: cfg.known_good.clone(),
                cfg,
                home,
                started,
                assets,
                ip_index,
                mac_ips: HashMap::new(),
                routers: HashSet::new(),
                dirty_assets: HashSet::new(),
                beacons,
                dirty_beacons: HashSet::new(),
                answers: names::Answers::default(),
                seen_cache: HashSet::new(),
                dns: HashMap::new(),
                nx: HashMap::new(),
                scans: HashMap::new(),
                hours: HashMap::new(),
                baselines,
                dirty_baselines: HashSet::new(),
                dest_rate: HashMap::new(),
                last_prune: 0,
            }),
        })
    }

    /// Adds networks to the configured `known_good` (the server's known-good
    /// list feeds it); each call replaces the previous additions.
    pub fn set_extra_known_good(&self, extra: Vec<IpNet>) {
        let mut g = self.lock();
        let mut all = g.base_known_good.clone();
        all.extend(extra);
        all.dedup();
        g.cfg.known_good = all;
    }

    /// The networks never scored as beacons or new destinations, as now in force.
    pub fn known_good(&self) -> Vec<IpNet> {
        self.lock().cfg.known_good.clone()
    }

    pub fn in_memory(cfg: AnalyticsConfig) -> Result<Self, AnalyticsError> {
        NetAnalytics::new(Connection::open_in_memory()?, cfg)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds derived fields to DNS events before they are stored and matched
    /// by rules: `dns.question.registered_domain`, `dns.question.entropy` (of
    /// the labels before the registered domain) and the tag `ndr:new-domain`
    /// on a registered domain the network has not resolved before (after the
    /// learning period).
    pub fn enrich(&self, ev: &mut Event) -> Result<(), AnalyticsError> {
        if !is_dns_kind(&ev.kind) {
            return Ok(());
        }
        let Some(name) = field(ev, "dns.question.name").map(str::to_owned) else {
            return Ok(());
        };
        if dns::is_local(&name) {
            return Ok(());
        }
        let reg = dns::registered_domain(&name);
        let ent = dns::entropy(dns::subdomain(&name, &reg));
        ev.fields
            .insert("dns.question.registered_domain".into(), reg.clone());
        ev.fields
            .insert("dns.question.entropy".into(), format!("{ent:.2}"));
        let mut g = self.lock();
        let learning = g.learning(ev);
        let t = ev.time.unix_timestamp();
        if g.seen("domain", "net", &reg, t)?
            && !learning
            && !ev.tags.iter().any(|x| x == TAG_NEW_DOMAIN)
        {
            ev.tags.push(TAG_NEW_DOMAIN.into());
        }
        Ok(())
    }

    /// Feeds one event to the detectors and the inventory; returns findings.
    pub fn observe(&self, ev: &Event) -> Result<Vec<Alert>, AnalyticsError> {
        let mut g = self.lock();
        g.observe(ev)
    }

    /// Scores beacons, folds finished hours into the outbound baselines,
    /// expires windows and writes state to SQLite. Call it every minute.
    pub fn tick(&self, now: OffsetDateTime) -> Result<Vec<Alert>, AnalyticsError> {
        let mut g = self.lock();
        g.tick(now.unix_timestamp())
    }

    pub fn counts(&self, now: OffsetDateTime) -> Counts {
        let g = self.lock();
        let t = now.unix_timestamp();
        Counts {
            assets: g.assets.len(),
            new_assets: g.assets.values().filter(|a| g.is_new(a, t)).count(),
            beacons: g
                .beacons
                .values()
                .filter(|b| b.score >= g.cfg.thresholds.beacon_score)
                .count(),
        }
    }

    /// Assets matching `q` (in id, addresses, hostname, vendor, OS), most
    /// recently seen first.
    pub fn assets(
        &self,
        q: &str,
        new_only: bool,
        limit: usize,
        now: OffsetDateTime,
    ) -> Vec<AssetView> {
        let g = self.lock();
        let t = now.unix_timestamp();
        let q = q.trim().to_ascii_lowercase();
        let mut list: Vec<&Asset> = g
            .assets
            .values()
            .filter(|a| !new_only || g.is_new(a, t))
            .filter(|a| {
                q.is_empty()
                    || a.id.contains(&q)
                    || a.ips.iter().any(|i| i.contains(&q))
                    || [&a.hostname, &a.vendor, &a.os].iter().any(|v| {
                        v.as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&q))
                    })
            })
            .collect();
        list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.id.cmp(&b.id)));
        list.into_iter().take(limit).map(|a| g.view(a, t)).collect()
    }

    /// One asset by id (a MAC address or `ip:<address>`) or by any of its addresses.
    pub fn asset(&self, id: &str, now: OffsetDateTime) -> Option<AssetView> {
        let g = self.lock();
        let id = id.to_ascii_lowercase();
        let a = g
            .assets
            .get(&id)
            .or_else(|| g.ip_index.get(&id).and_then(|i| g.assets.get(i)))?;
        Some(g.view(a, now.unix_timestamp()))
    }

    /// Beacon candidates at or above `min_score`, highest first.
    pub fn beacons(&self, min_score: f64, limit: usize) -> Vec<BeaconView> {
        let g = self.lock();
        let mut list: Vec<&Pair> = g
            .beacons
            .values()
            .filter(|b| b.count > 1 && b.score >= min_score)
            .collect();
        list.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });
        list.into_iter()
            .take(limit)
            .map(|b| {
                let (server_name, claimed_names) = match b.server() {
                    Server::Confirmed(n) => (Some(n), Vec::new()),
                    Server::Claimed(names) => (None, names),
                };
                (b, server_name, claimed_names)
            })
            .map(|(b, server_name, claimed_names)| BeaconView {
                src: b.src.clone(),
                dst: b.dst.clone(),
                port: b.port,
                proto: b.proto.clone(),
                server_name,
                claimed_names,
                count: b.count,
                first_seen: rfc3339(b.first_seen),
                last_seen: rfc3339(b.last_seen),
                interval_s: (b.interval_s * 10.0).round() / 10.0,
                interval_cv: (b.interval_cv * 1000.0).round() / 1000.0,
                size_mean: b.size_mean.round(),
                size_cv: (b.size_cv * 1000.0).round() / 1000.0,
                score: b.score,
                alerted: b.alerted_at.is_some(),
                explain: b.explain.clone(),
            })
            .collect()
    }
}

impl Inner {
    fn learning(&mut self, ev: &Event) -> bool {
        let t = ev.received.unix_timestamp();
        let started = match self.started {
            Some(s) => s,
            None => {
                self.started = Some(t);
                let _ = self.conn.execute(
                    "INSERT OR REPLACE INTO ndr_meta (key, value) VALUES ('started', ?1)",
                    params![t],
                );
                t
            }
        };
        t < started + i64::from(self.cfg.thresholds.learning_days) * 86_400
    }

    fn learned_at(&self) -> i64 {
        self.started.unwrap_or(i64::MAX / 2) + i64::from(self.cfg.thresholds.learning_days) * 86_400
    }

    fn is_new(&self, a: &Asset, now: i64) -> bool {
        a.first_seen >= self.learned_at() && now - a.first_seen < 7 * 86_400
    }

    fn view(&self, a: &Asset, now: i64) -> AssetView {
        AssetView {
            id: a.id.clone(),
            mac: a.mac.clone(),
            ip: a.ip.clone(),
            ips: a.ips.clone(),
            hostname: a.hostname.clone(),
            vendor: a.vendor.clone(),
            os: a.os.clone(),
            first_seen: rfc3339(a.first_seen),
            last_seen: rfc3339(a.last_seen),
            new: self.is_new(a, now),
            services: a.services.clone(),
            server_names: a.server_names.clone(),
            ja4: a.ja4.clone(),
            user_agents: a.user_agents.clone(),
        }
    }

    fn home(&self, ip: &IpAddr) -> bool {
        self.home.iter().any(|n| n.contains(ip))
    }

    /// Whether the address is outside the local networks. Multicast and the broadcast
    /// address never leave them.
    fn external(&self, ip: &IpAddr) -> bool {
        !self.home(ip) && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    }

    fn known_good(&self, ip: &IpAddr, port: Option<u16>) -> bool {
        self.cfg.known_good.iter().any(|n| n.contains(ip))
            || port.is_some_and(|p| self.cfg.known_good_ports.contains(&p))
    }

    /// Records an item; true when it was not known before.
    fn seen(
        &mut self,
        kind: &str,
        scope: &str,
        item: &str,
        t: i64,
    ) -> Result<bool, AnalyticsError> {
        let h = hash_of(&[kind, scope, item]);
        if self.seen_cache.contains(&h) {
            return Ok(false);
        }
        if self.seen_cache.len() >= MAX_SEEN_CACHE {
            self.seen_cache.clear();
        }
        self.seen_cache.insert(h);
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO ndr_seen (kind, scope, item, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![kind, scope, item, t],
        )?;
        if inserted == 0 {
            self.conn.execute(
                "UPDATE ndr_seen SET last_seen = MAX(last_seen, ?4) WHERE kind = ?1 AND scope = ?2 AND item = ?3",
                params![kind, scope, item, t],
            )?;
        }
        Ok(inserted == 1)
    }

    #[allow(clippy::too_many_arguments)]
    fn alert(
        &self,
        rule_id: &str,
        title: &str,
        summary: String,
        risk: u32,
        techniques: Vec<Technique>,
        entities: Vec<Entity>,
        time: OffsetDateTime,
        event_ids: Vec<Uuid>,
    ) -> Alert {
        Alert {
            id: Uuid::now_v7(),
            time,
            rule_id: rule_id.to_owned(),
            title: title.to_owned(),
            severity: Severity::Low,
            risk,
            techniques,
            entities,
            event_ids,
            summary,
            server_name: None,
            incident_id: None,
        }
    }

    fn observe(&mut self, ev: &Event) -> Result<Vec<Alert>, AnalyticsError> {
        let learning = self.learning(ev);
        let t = ev.time.unix_timestamp();
        let mut alerts = Vec::new();
        let kind = ev.kind.as_str();
        if is_conn_kind(kind)
            && let Some(c) = conn_of(ev)
        {
            self.conn_assets(ev, &c, learning, &mut alerts);
            self.scan(ev, &c, &mut alerts);
            self.new_destination(ev, &c, learning, &mut alerts)?;
            self.beacon(ev, &c);
            self.outbound(ev, &c, &mut alerts);
        } else if is_dns_kind(kind) {
            self.answers(ev);
            self.dns(ev, &mut alerts);
        } else if matches!(kind, "ndr.dhcp" | "zeek.dhcp") {
            self.dhcp(ev, learning, &mut alerts);
        } else if kind == "ndr.arp" {
            if let (Some(ip), Some(mac)) = (ev.src_ip.as_deref(), field(ev, "source.mac")) {
                let mac = mac.to_ascii_lowercase();
                if let Ok(ip) = ip.parse::<IpAddr>() {
                    self.touch_asset(ev, Some(ip), Some(&mac), learning, &mut alerts);
                }
            }
        } else if is_tls_kind(kind) {
            self.server_name(ev);
            self.tls(ev, learning, &mut alerts)?;
        } else if kind == "ndr.http" || kind == "zeek.http" || kind == "suricata.http" {
            if let (Some(src), Some(ua)) = (
                ev.src_ip.as_deref().and_then(|s| s.parse().ok()),
                field(ev, "user_agent.original"),
            ) && let Some(id) = self.asset_id_for(&src)
                && let Some(a) = self.assets.get_mut(&id)
                && a.add_user_agent(ua)
            {
                self.dirty_assets.insert(id);
            }
        } else if kind == "ndr.notice" && field(ev, "notice.name") == Some("cleartext-credentials")
        {
            self.cleartext(ev, t, &mut alerts)?;
        }
        Ok(alerts)
    }

    fn asset_id_for(&self, ip: &IpAddr) -> Option<String> {
        self.ip_index.get(&ip.to_string()).cloned()
    }

    /// Finds or creates the asset for an internal address (and MAC when
    /// known); a new one after learning is a new-device finding.
    fn touch_asset(
        &mut self,
        ev: &Event,
        ip: Option<IpAddr>,
        mac: Option<&str>,
        learning: bool,
        alerts: &mut Vec<Alert>,
    ) -> Option<String> {
        let t = ev.time.unix_timestamp();
        if let Some(ip) = ip
            && !self.home(&ip)
        {
            return None;
        }
        let ip_s = ip.map(|i| i.to_string());
        let mut mac = mac.filter(|m| unicast_mac(m)).map(str::to_owned);
        if let (Some(m), Some(i)) = (&mac, &ip_s) {
            if self.routers.contains(m) {
                mac = None;
            } else {
                if self.mac_ips.len() >= MAX_ASSETS {
                    self.mac_ips.clear();
                }
                let set = self.mac_ips.entry(m.clone()).or_default();
                set.insert(i.clone());
                if set.len() > ROUTER_IPS {
                    // One MAC for many addresses: the gateway, seen for remote hosts.
                    self.routers.insert(m.clone());
                    mac = None;
                }
            }
        }
        let id = match (&mac, &ip_s) {
            (Some(m), _) => m.clone(),
            (None, Some(i)) => self
                .ip_index
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("ip:{i}")),
            (None, None) => return None,
        };
        let mut created = false;
        if !self.assets.contains_key(&id) {
            if self.assets.len() >= MAX_ASSETS {
                return None;
            }
            self.assets
                .insert(id.clone(), Asset::new(&id, mac.as_deref(), t));
            created = true;
        }
        let a = self.assets.get_mut(&id)?;
        let mut changed = created | a.seen(t);
        if let Some(i) = &ip_s {
            changed |= a.add_ip(i);
            self.ip_index.insert(i.clone(), id.clone());
        }
        if changed {
            self.dirty_assets.insert(id.clone());
        }
        if created && !learning {
            let a = &self.assets[&id];
            let who = match (&a.mac, &a.ip) {
                (Some(m), Some(i)) => format!("{m} ({i})"),
                (Some(m), None) => m.clone(),
                (None, Some(i)) => i.clone(),
                (None, None) => id.clone(),
            };
            let mut entities = Vec::new();
            if let Some(i) = &a.ip {
                entities.push(Entity::new(EntityKind::Ip, i));
            }
            let extra = [
                a.vendor.as_deref().map(|v| format!("vendor {v}")),
                field(ev, "dhcp.hostname").map(|h| format!("hostname {h}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
            if let Some(h) = field(ev, "dhcp.hostname") {
                entities.push(Entity::new(EntityKind::Host, h));
            }
            alerts.push(self.alert(
                RULE_NEW_DEVICE,
                "New device on the network",
                format!(
                    "{who} appeared on the network for the first time{}",
                    if extra.is_empty() {
                        String::new()
                    } else {
                        format!(" ({extra})")
                    }
                ),
                15,
                vec![tech("T1200", "initial-access")],
                entities,
                ev.time,
                vec![ev.id],
            ));
        }
        Some(id)
    }

    fn conn_assets(&mut self, ev: &Event, c: &Conn, learning: bool, alerts: &mut Vec<Alert>) {
        let src_mac = c.src_mac.clone();
        let dst_mac = c.dst_mac.clone();
        self.touch_asset(ev, Some(c.src), src_mac.as_deref(), learning, alerts);
        if self.home(&c.dst) {
            let id = self.touch_asset(ev, Some(c.dst), dst_mac.as_deref(), learning, alerts);
            // A responder that answered on a port is a listening service.
            if let (Some(id), Some(p)) = (id, c.dport)
                && c.answered
                && ev.kind != "ndr.flow"
                && (c.proto == "tcp" || c.packets_in > 0 || c.bytes_in > 0)
                && let Some(a) = self.assets.get_mut(&id)
                && a.add_service(&c.proto, p)
            {
                self.dirty_assets.insert(id);
            }
        }
    }

    fn dhcp(&mut self, ev: &Event, learning: bool, alerts: &mut Vec<Alert>) {
        let Some(mac) = field(ev, "source.mac").map(str::to_ascii_lowercase) else {
            return;
        };
        let ip = field(ev, "dhcp.assigned_ip")
            .and_then(|i| i.parse::<IpAddr>().ok())
            .filter(|i| !i.is_unspecified());
        // A DHCP client is on the local link, so its MAC is its own.
        let id = match ip {
            Some(ip) => self.touch_asset(ev, Some(ip), Some(&mac), learning, alerts),
            None => {
                let t = ev.time.unix_timestamp();
                if !self.assets.contains_key(&mac)
                    && self.assets.len() < MAX_ASSETS
                    && unicast_mac(&mac)
                {
                    self.assets
                        .insert(mac.clone(), Asset::new(&mac, Some(&mac), t));
                }
                self.assets.get_mut(&mac).map(|a| {
                    a.seen(t);
                    mac.clone()
                })
            }
        };
        let Some(id) = id else { return };
        if let Some(a) = self.assets.get_mut(&id) {
            let mut changed = false;
            if let Some(h) = field(ev, "dhcp.hostname") {
                changed |= a.set_hostname(h);
            }
            if let Some(v) = field(ev, "dhcp.vendor_class") {
                changed |= a.set_vendor_class(v);
            }
            if changed {
                self.dirty_assets.insert(id);
            }
        }
    }

    fn tls(
        &mut self,
        ev: &Event,
        learning: bool,
        alerts: &mut Vec<Alert>,
    ) -> Result<(), AnalyticsError> {
        let t = ev.time.unix_timestamp();
        let src: Option<IpAddr> = ev.src_ip.as_deref().and_then(|s| s.parse().ok());
        let dst: Option<IpAddr> = ev.dst_ip.as_deref().and_then(|s| s.parse().ok());
        let ja4 = field(ev, "tls.client.ja4").map(str::to_owned);
        let sni = field(ev, "tls.client.server_name").map(str::to_ascii_lowercase);
        if let Some(j) = &ja4 {
            if let Some(id) = src.and_then(|s| self.asset_id_for(&s))
                && let Some(a) = self.assets.get_mut(&id)
                && a.add_ja4(j)
            {
                self.dirty_assets.insert(id);
            }
            if self.seen("ja4", "net", j, t)? && !learning {
                let mut entities = Vec::new();
                if let Some(s) = &ev.src_ip {
                    entities.push(Entity::new(EntityKind::Ip, s));
                }
                alerts.push(self.alert(
                    RULE_RARE_JA4,
                    "TLS client fingerprint never seen on this network",
                    format!(
                        "{} made a TLS connection with JA4 {j}, a client fingerprint not seen on the network before{}",
                        ev.src_ip.as_deref().unwrap_or("a host"),
                        sni.as_deref().map(|s| format!(" (server name {s})")).unwrap_or_default()
                    ),
                    10,
                    vec![tech("T1573", "command-and-control")],
                    entities,
                    ev.time,
                    vec![ev.id],
                ));
            }
        }
        let Some(dst) = dst else { return Ok(()) };
        if self.home(&dst) {
            if let (Some(name), Some(id)) = (&sni, self.asset_id_for(&dst))
                && let Some(a) = self.assets.get_mut(&id)
                && a.add_server_name(name)
            {
                self.dirty_assets.insert(id);
            }
            return Ok(());
        }
        // Certificate checks, for external servers only.
        let subject = field(ev, "tls.server.x509.subject").map(str::to_owned);
        let names: Vec<String> = field(ev, "tls.server.x509.alternative_names")
            .map(|n| {
                n.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if subject.is_none() && names.is_empty() {
            return Ok(());
        }
        let cert_id = field(ev, "tls.server.x509.sha256")
            .map(str::to_owned)
            .or(subject.clone())
            .unwrap_or_default();
        let dst_s = dst.to_string();
        let server = sni.clone().unwrap_or_else(|| dst_s.clone());
        let mut entities = vec![Entity::new(EntityKind::Ip, &dst_s)];
        if let Some(s) = &ev.src_ip {
            entities.push(Entity::new(EntityKind::Ip, s));
        }
        if let Some(n) = &sni {
            entities.push(Entity::new(EntityKind::Domain, n));
        }
        let mut findings: Vec<(&str, &str, String, u32, Technique)> = Vec::new();
        if field(ev, "tls.server.self_signed") == Some("true") {
            findings.push((
                RULE_CERT_SELF_SIGNED,
                "External server presented a self-signed certificate",
                format!(
                    "{server} ({dst_s}) presented a self-signed certificate, subject {}",
                    subject.as_deref().unwrap_or("-")
                ),
                10,
                tech("T1573", "command-and-control"),
            ));
        }
        if let Some(na) = field(ev, "tls.server.x509.not_after").and_then(parse_time)
            && na < ev.time
        {
            findings.push((
                RULE_CERT_EXPIRED,
                "External server presented an expired certificate",
                format!(
                    "{server} ({dst_s}) presented a certificate that expired {}",
                    rfc3339(na.unix_timestamp())
                ),
                10,
                tech("T1573", "command-and-control"),
            ));
        }
        if let Some(n) = &sni
            && n.parse::<IpAddr>().is_err()
            && !crate::proto::x509::matches_server_name(n, subject.as_deref().unwrap_or(""), &names)
        {
            findings.push((
                RULE_CERT_MISMATCH,
                "Certificate does not match the requested server name",
                format!(
                    "{n} ({dst_s}) answered with a certificate for {}",
                    if names.is_empty() {
                        subject.clone().unwrap_or_default()
                    } else {
                        names.join(", ")
                    }
                ),
                20,
                tech("T1557", "credential-access"),
            ));
        }
        for (rule, title, summary, risk, technique) in findings {
            if self.seen(rule, &dst_s, &cert_id, t)? {
                alerts.push(self.alert(
                    rule,
                    title,
                    summary,
                    risk,
                    vec![technique],
                    entities.clone(),
                    ev.time,
                    vec![ev.id],
                ));
            }
        }
        Ok(())
    }

    fn cleartext(
        &mut self,
        ev: &Event,
        t: i64,
        alerts: &mut Vec<Alert>,
    ) -> Result<(), AnalyticsError> {
        let proto = field(ev, "credential.protocol").unwrap_or("unknown");
        let src = ev.src_ip.clone().unwrap_or_default();
        let dst = ev.dst_ip.clone().unwrap_or_default();
        let user = ev.user.clone().unwrap_or_default();
        // Once a day per client, server, protocol and user.
        let item = format!("{dst}|{proto}|{user}|{}", t.div_euclid(86_400));
        if !self.seen("cleartext", &src, &item, t)? {
            return Ok(());
        }
        let mut entities = vec![
            Entity::new(EntityKind::Ip, &src),
            Entity::new(EntityKind::Ip, &dst),
        ];
        if !user.is_empty() {
            entities.push(Entity::new(EntityKind::User, &user));
        }
        alerts.push(self.alert(
            RULE_CLEARTEXT,
            "Credentials sent in cleartext",
            format!(
                "{src} sent {proto} credentials{} to {dst} without encryption; anyone on the path can read them",
                if user.is_empty() { String::new() } else { format!(" for {user}") }
            ),
            25,
            vec![tech("T1552", "credential-access"), tech("T1040", "credential-access")],
            entities,
            ev.time,
            vec![ev.id],
        ));
        Ok(())
    }

    fn scan(&mut self, ev: &Event, c: &Conn, alerts: &mut Vec<Alert>) {
        if !self.home(&c.src)
            || !self.home(&c.dst)
            || c.src == c.dst
            || self.cfg.known_good.iter().any(|n| n.contains(&c.src))
        {
            return;
        }
        let t = ev.time.unix_timestamp();
        let th = self.cfg.thresholds.clone();
        if self.scans.len() >= MAX_WINDOWS {
            self.scans.retain(|_, w| t - w.start < th.scan_window_secs);
            if self.scans.len() >= MAX_WINDOWS {
                self.scans.clear();
            }
        }
        let key = c.src.to_string();
        let w = self.scans.entry(key.clone()).or_insert_with(|| ScanWin {
            start: t,
            hosts: HashSet::new(),
            ports: HashMap::new(),
            hosts_alerted: false,
            ports_alerted: HashSet::new(),
        });
        if t - w.start >= th.scan_window_secs {
            *w = ScanWin {
                start: t,
                hosts: HashSet::new(),
                ports: HashMap::new(),
                hosts_alerted: false,
                ports_alerted: HashSet::new(),
            };
        }
        if w.hosts.len() < 4096 {
            w.hosts.insert(c.dst);
        }
        let mut port_hit = None;
        if let Some(p) = c.dport
            && (w.ports.len() < 4096 || w.ports.contains_key(&c.dst))
        {
            let set = w.ports.entry(c.dst).or_default();
            if set.len() < 1024 {
                set.insert(p);
            }
            if set.len() >= th.scan_ports && !w.ports_alerted.contains(&c.dst) {
                w.ports_alerted.insert(c.dst);
                port_hit = Some(set.len());
            }
        }
        let host_hit = (w.hosts.len() >= th.scan_hosts && !w.hosts_alerted).then(|| {
            w.hosts_alerted = true;
            w.hosts.len()
        });
        let mins = th.scan_window_secs / 60;
        if let Some(n) = host_hit {
            alerts.push(self.alert(
                RULE_INTERNAL_SCAN,
                "Internal host contacted many internal addresses",
                format!("{} connected to {n} internal addresses within {mins} minutes, a sweep or worm-like fan-out", c.src),
                20,
                vec![tech("T1046", "discovery"), tech("T1018", "discovery")],
                vec![Entity::new(EntityKind::Ip, &key)],
                ev.time,
                vec![ev.id],
            ));
        }
        if let Some(n) = port_hit {
            alerts.push(self.alert(
                RULE_PORT_SCAN,
                "Internal host probed many ports on one host",
                format!(
                    "{} tried {n} ports on {} within {mins} minutes",
                    c.src, c.dst
                ),
                20,
                vec![tech("T1046", "discovery")],
                vec![
                    Entity::new(EntityKind::Ip, &key),
                    Entity::new(EntityKind::Ip, &c.dst.to_string()),
                ],
                ev.time,
                vec![ev.id],
            ));
        }
    }

    fn new_destination(
        &mut self,
        ev: &Event,
        c: &Conn,
        learning: bool,
        alerts: &mut Vec<Alert>,
    ) -> Result<(), AnalyticsError> {
        if !self.home(&c.src) || !self.external(&c.dst) || self.known_good(&c.dst, c.dport) {
            return Ok(());
        }
        // Web destinations change all day; beacon scoring watches those.
        if matches!(c.dport, Some(80 | 443)) {
            return Ok(());
        }
        let t = ev.time.unix_timestamp();
        let src = c.src.to_string();
        let dst = c.dst.to_string();
        if !self.seen("destination", &src, &dst, t)? || learning {
            return Ok(());
        }
        let hour = t.div_euclid(3600);
        if self.dest_rate.len() >= MAX_WINDOWS {
            self.dest_rate.clear();
        }
        let r = self.dest_rate.entry(src.clone()).or_insert((hour, 0));
        if r.0 != hour {
            *r = (hour, 0);
        }
        r.1 += 1;
        if r.1 > self.cfg.thresholds.new_destinations_per_hour {
            return Ok(());
        }
        let port = c
            .dport
            .map(|p| format!(":{p}/{}", c.proto))
            .unwrap_or_default();
        alerts.push(self.alert(
            RULE_NEW_DESTINATION,
            "Host contacted a new external destination",
            format!(
                "{src} connected to {dst}{port}, an external address it has not contacted before"
            ),
            5,
            vec![tech("T1071", "command-and-control")],
            vec![
                Entity::new(EntityKind::Ip, &src),
                Entity::new(EntityKind::Ip, &dst),
            ],
            ev.time,
            vec![ev.id],
        ));
        Ok(())
    }

    fn beacon(&mut self, ev: &Event, c: &Conn) {
        if !self.home(&c.src) || !self.external(&c.dst) || self.known_good(&c.dst, c.dport) {
            return;
        }
        let t_ms = millis(ev);
        let p = self.pair(c.src, c.dst, c.dport.unwrap_or(0), &c.proto, t_ms);
        p.add(
            t_ms,
            c.duration_ms,
            c.bytes_out + c.bytes_in,
            c.cid.as_deref(),
        );
        p.last_event = Some(ev.id);
    }

    /// Notes the server name of a TLS connection on its pair.
    fn server_name(&mut self, ev: &Event) {
        let (Some(src), Some(dst)) = (
            ev.src_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
            ev.dst_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        ) else {
            return;
        };
        let port = field(ev, "destination.port").and_then(|p| p.parse().ok());
        if !self.home(&src) || !self.external(&dst) || self.known_good(&dst, port) {
            return;
        }
        let sni = field(ev, "tls.client.server_name");
        if sni.is_none() && field(ev, "tls.client.ja4").is_none() {
            // The client's hello was not seen, which says nothing about the name.
            return;
        }
        let name = sni.and_then(names::host_name);
        let proto = field(ev, "network.transport")
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        let t_ms = millis(ev);
        self.pair(src, dst, port.unwrap_or(0), &proto, t_ms)
            .add_name(name, t_ms);
    }

    /// Remembers the external addresses a DNS answer gave a local client, for the name it
    /// asked and for the names of the CNAME chain in between.
    fn answers(&mut self, ev: &Event) {
        let address_lookup = field(ev, "dns.question.type")
            .is_some_and(|q| q.eq_ignore_ascii_case("A") || q.eq_ignore_ascii_case("AAAA"));
        let (true, Some(client), Some(asked), Some(list)) = (
            address_lookup,
            ev.src_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
            field(ev, "dns.question.name").and_then(names::host_name),
            field(ev, "dns.answers"),
        ) else {
            return;
        };
        if !self.home(&client) {
            return;
        }
        let mut addrs = Vec::new();
        let mut chain = vec![asked];
        for a in list.split(',').map(str::trim).take(MAX_ANSWER_RECORDS) {
            match a.parse::<IpAddr>() {
                Ok(ip) if self.external(&ip) => addrs.push(ip.to_string()),
                Ok(_) => {}
                Err(_) => chain.extend(names::host_name(a)),
            }
        }
        let client = client.to_string();
        let t = ev.time.unix_timestamp();
        for addr in &addrs {
            for name in &chain {
                self.answers.add(&client, addr, name, t);
            }
        }
    }

    /// The pair of a source and destination, made when new, and marked to be saved.
    fn pair(&mut self, src: IpAddr, dst: IpAddr, port: u16, proto: &str, t_ms: i64) -> &mut Pair {
        let key = format!("{src}|{dst}|{port}|{proto}");
        if !self.beacons.contains_key(&key) && self.beacons.len() >= MAX_BEACONS {
            // Forget the tenth least recently seen.
            let mut by_age: Vec<(i64, String)> = self
                .beacons
                .iter()
                .map(|(k, p)| (p.last_seen, k.clone()))
                .collect();
            by_age.sort();
            for (_, k) in by_age.into_iter().take(MAX_BEACONS / 10) {
                self.beacons.remove(&k);
                self.dirty_beacons.remove(&k);
            }
        }
        self.dirty_beacons.insert(key.clone());
        self.beacons
            .entry(key)
            .or_insert_with(|| Pair::new(&src.to_string(), &dst.to_string(), port, proto, t_ms))
    }

    fn outbound(&mut self, ev: &Event, c: &Conn, alerts: &mut Vec<Alert>) {
        if !self.home(&c.src) || !self.external(&c.dst) || c.bytes_out == 0 {
            return;
        }
        let t = ev.time.unix_timestamp();
        let hour = t.div_euclid(3600);
        let host = c.src.to_string();
        if self.hours.len() >= MAX_WINDOWS && !self.hours.contains_key(&host) {
            return;
        }
        let acc = self.hours.entry(host.clone()).or_insert(HourAcc {
            hour,
            bytes: 0,
            alerted: false,
        });
        if hour > acc.hour {
            let (done_hour, done_bytes) = (acc.hour, acc.bytes);
            *acc = HourAcc {
                hour,
                bytes: 0,
                alerted: false,
            };
            fold_hours(
                &mut self.baselines,
                &mut self.dirty_baselines,
                &host,
                done_hour,
                done_bytes,
                hour,
            );
        } else if hour < acc.hour {
            // Late records count toward nothing rather than the wrong hour.
            return;
        }
        let Some(acc) = self.hours.get_mut(&host) else {
            return;
        };
        acc.bytes += c.bytes_out;
        let th = &self.cfg.thresholds;
        let Some(b) = self.baselines.get(&host) else {
            return;
        };
        let limit = b.mean + th.outbound_sigma * b.var.sqrt();
        let min = th.outbound_min_mb * 1024 * 1024;
        if acc.alerted
            || b.n < th.outbound_min_hours
            || acc.bytes < min
            || (acc.bytes as f64) <= limit
        {
            return;
        }
        acc.alerted = true;
        let mb = acc.bytes as f64 / 1_048_576.0;
        let summary = format!(
            "{host} sent {mb:.0} MB to external addresses this hour (latest to {}), against a usual {:.0} MB (deviation {:.0} MB)",
            c.dst,
            b.mean / 1_048_576.0,
            b.var.sqrt() / 1_048_576.0
        );
        alerts.push(self.alert(
            RULE_LARGE_OUTBOUND,
            "Unusually large outbound transfer",
            summary,
            25,
            vec![tech("T1048", "exfiltration"), tech("T1041", "exfiltration")],
            vec![
                Entity::new(EntityKind::Ip, &host),
                Entity::new(EntityKind::Ip, &c.dst.to_string()),
            ],
            ev.time,
            vec![ev.id],
        ));
    }

    fn dns(&mut self, ev: &Event, alerts: &mut Vec<Alert>) {
        let Some(name) = field(ev, "dns.question.name").map(str::to_ascii_lowercase) else {
            return;
        };
        let Some(client) = ev.src_ip.clone() else {
            return;
        };
        if dns::is_local(&name) {
            return;
        }
        let t = ev.time.unix_timestamp();
        let th = self.cfg.thresholds.clone();
        let reg = dns::registered_domain(&name);
        let rcode = field(ev, "dns.response_code").map(str::to_ascii_uppercase);
        // NXDOMAIN storms across many domains: generated names.
        if let Some(rc) = &rcode {
            if self.nx.len() >= MAX_WINDOWS {
                self.nx.retain(|_, w| t - w.start < th.dns_window_secs);
                if self.nx.len() >= MAX_WINDOWS {
                    self.nx.clear();
                }
            }
            let w = self.nx.entry(client.clone()).or_insert_with(|| NxWin {
                start: t,
                total: 0,
                nx: 0,
                domains: HashSet::new(),
                alerted: false,
            });
            if t - w.start >= th.dns_window_secs {
                *w = NxWin {
                    start: t,
                    total: 0,
                    nx: 0,
                    domains: HashSet::new(),
                    alerted: false,
                };
            }
            w.total += 1;
            if rc == "NXDOMAIN" {
                w.nx += 1;
                if w.domains.len() < 1024 {
                    w.domains.insert(hash_of(&[&reg]));
                }
            }
            if !w.alerted
                && w.nx >= th.dns_nxdomain
                && w.domains.len() >= 20
                && f64::from(w.nx) / f64::from(w.total) >= th.dns_nxdomain_ratio
            {
                w.alerted = true;
                let (nx, total, domains) = (w.nx, w.total, w.domains.len());
                alerts.push(self.alert(
                    RULE_DNS_NXDOMAIN,
                    "Many failed lookups across many domains",
                    format!(
                        "{client} got NXDOMAIN for {nx} of {total} lookups across {domains} domains within {} minutes, typical of generated domain names",
                        th.dns_window_secs / 60
                    ),
                    20,
                    vec![tech("T1568.002", "command-and-control")],
                    vec![Entity::new(EntityKind::Ip, &client)],
                    ev.time,
                    vec![ev.id],
                ));
            }
        }
        if self
            .cfg
            .dns_exclude
            .iter()
            .any(|d| reg == *d || reg.ends_with(&format!(".{d}")))
        {
            return;
        }
        let sub = dns::subdomain(&name, &reg).to_owned();
        let qtype = field(ev, "dns.question.type")
            .unwrap_or("")
            .to_ascii_uppercase();
        if self.dns.len() >= MAX_WINDOWS {
            self.dns.retain(|_, w| t - w.start < th.dns_window_secs);
            if self.dns.len() >= MAX_WINDOWS {
                self.dns.clear();
            }
        }
        let key = (client.clone(), reg.clone());
        let w = self.dns.entry(key).or_insert_with(|| DnsWin {
            start: t,
            names: HashSet::new(),
            total: 0,
            txt_null: 0,
            entropy_sum: 0.0,
            alerted: false,
        });
        if t - w.start >= th.dns_window_secs {
            *w = DnsWin {
                start: t,
                names: HashSet::new(),
                total: 0,
                txt_null: 0,
                entropy_sum: 0.0,
                alerted: false,
            };
        }
        w.total += 1;
        if !sub.is_empty() && w.names.len() < 4096 {
            w.names.insert(hash_of(&[&sub]));
        }
        w.entropy_sum += dns::entropy(&sub);
        if qtype == "TXT" || qtype == "NULL" {
            w.txt_null += 1;
        }
        let mean_entropy = w.entropy_sum / f64::from(w.total);
        let unique = w.names.len();
        let hit = (unique >= th.dns_unique_subdomains && mean_entropy >= th.dns_entropy)
            || w.txt_null >= th.dns_txt_null;
        if !hit || w.alerted {
            return;
        }
        w.alerted = true;
        let txt = w.txt_null;
        alerts.push(self.alert(
            RULE_DNS_TUNNEL,
            "DNS lookups look like a tunnel",
            format!(
                "{client} looked up {unique} distinct names under {reg} within {} minutes (mean label entropy {mean_entropy:.2}, {txt} TXT or NULL queries), typical of data carried in DNS",
                th.dns_window_secs / 60
            ),
            30,
            vec![tech("T1071.004", "command-and-control"), tech("T1572", "command-and-control"), tech("T1048", "exfiltration")],
            vec![Entity::new(EntityKind::Ip, &client), Entity::new(EntityKind::Domain, &reg)],
            ev.time,
            vec![ev.id],
        ));
    }

    fn tick(&mut self, now: i64) -> Result<Vec<Alert>, AnalyticsError> {
        let mut alerts = Vec::new();
        let th = self.cfg.thresholds.clone();
        let learned_at = self.learned_at();
        // Beacons with new connections are scored again.
        let changed: Vec<String> = self
            .beacons
            .iter()
            .filter(|(_, p)| p.changed)
            .map(|(k, _)| k.clone())
            .collect();
        for k in changed {
            let Some(p) = self.beacons.get_mut(&k) else {
                continue;
            };
            p.changed = false;
            if p.confirm(&self.answers) {
                self.dirty_beacons.insert(k.clone());
            }
            let Some(s) = beacon::score(
                &p.intervals_ms,
                &p.sizes,
                th.beacon_min_connections,
                th.beacon_jitter,
            ) else {
                continue;
            };
            p.score = s.score;
            p.interval_s = s.interval_s;
            p.interval_cv = s.interval_cv;
            p.size_mean = s.size_mean;
            p.size_cv = s.size_cv;
            p.explain = s.explain.clone();
            self.dirty_beacons.insert(k.clone());
            let in_range = s.interval_s >= th.beacon_min_interval_secs
                && s.interval_s <= th.beacon_max_interval_secs;
            let due = p.alerted_at.is_none_or(|a| now - a >= 86_400);
            if s.score < th.beacon_score || !in_range || !due {
                continue;
            }
            if th.hold_beacons_while_learning && now < learned_at {
                continue;
            }
            p.alerted_at = Some(now);
            let (src, dst, port, proto) = (p.src.clone(), p.dst.clone(), p.port, p.proto.clone());
            let time = OffsetDateTime::from_unix_timestamp(p.last_seen)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);
            let ids = p.last_event.into_iter().collect();
            let server = p.server();
            let mut alert = self.alert(
                RULE_BEACON,
                "Regular connections look like a beacon",
                format!(
                    "{src} to {dst}:{port}/{proto}: {} (score {:.0}){}",
                    s.explain,
                    s.score,
                    server.describe()
                ),
                30,
                vec![
                    tech("T1071", "command-and-control"),
                    tech("T1573", "command-and-control"),
                ],
                vec![
                    Entity::new(EntityKind::Ip, &src),
                    Entity::new(EntityKind::Ip, &dst),
                ],
                time,
                ids,
            );
            if let Server::Confirmed(n) = server {
                alert.server_name = Some(n);
            }
            alerts.push(alert);
        }
        self.answers.expire(now);
        // Quiet hours count as zero in the outbound baselines.
        let hour = now.div_euclid(3600);
        let stale: Vec<(String, i64, u64)> = self
            .hours
            .iter()
            .filter(|(_, a)| a.hour < hour)
            .map(|(h, a)| (h.clone(), a.hour, a.bytes))
            .collect();
        for (host, h, bytes) in stale {
            fold_hours(
                &mut self.baselines,
                &mut self.dirty_baselines,
                &host,
                h,
                bytes,
                hour,
            );
            self.hours.remove(&host);
        }
        self.dns.retain(|_, w| now - w.start < th.dns_window_secs);
        self.nx.retain(|_, w| now - w.start < th.dns_window_secs);
        self.scans
            .retain(|_, w| now - w.start < th.scan_window_secs);
        self.flush(now)?;
        Ok(alerts)
    }

    fn flush(&mut self, now: i64) -> Result<(), AnalyticsError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        {
            let mut put = tx.prepare_cached(
                "INSERT OR REPLACE INTO ndr_assets (id, data, last_seen) VALUES (?1, ?2, ?3)",
            )?;
            for id in self.dirty_assets.drain() {
                if let Some(a) = self.assets.get(&id) {
                    put.execute(params![
                        id,
                        serde_json::to_string(a).unwrap_or_default(),
                        a.last_seen
                    ])?;
                }
            }
            let mut put = tx.prepare_cached("INSERT OR REPLACE INTO ndr_beacons (key, data, score, last_seen) VALUES (?1, ?2, ?3, ?4)")?;
            for k in self.dirty_beacons.drain() {
                if let Some(p) = self.beacons.get(&k) {
                    put.execute(params![
                        k,
                        serde_json::to_string(p).unwrap_or_default(),
                        p.score,
                        p.last_seen
                    ])?;
                }
            }
            let mut put = tx.prepare_cached("INSERT OR REPLACE INTO ndr_baselines (host, mean, var, n, hour) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            for h in self.dirty_baselines.drain() {
                if let Some(b) = self.baselines.get(&h) {
                    put.execute(params![h, b.mean, b.var, b.n, b.hour])?;
                }
            }
        }
        // Once a day: forget what has been idle for long, so the tables stay bounded.
        if now - self.last_prune >= 86_400 {
            self.last_prune = now;
            tx.execute(
                "DELETE FROM ndr_seen WHERE last_seen < ?1",
                params![now - 90 * 86_400],
            )?;
            tx.execute(
                "DELETE FROM ndr_assets WHERE last_seen < ?1",
                params![now - 180 * 86_400],
            )?;
            tx.execute(
                "DELETE FROM ndr_beacons WHERE last_seen < ?1",
                params![now - 14 * 86_400],
            )?;
            self.assets.retain(|_, a| a.last_seen >= now - 180 * 86_400);
            self.beacons.retain(|_, p| p.last_seen >= now - 14 * 86_400);
            let assets = &self.assets;
            self.ip_index.retain(|_, id| assets.contains_key(id));
            // Refreshes last_seen of items still in use on their next sighting.
            self.seen_cache.clear();
        }
        tx.commit()?;
        Ok(())
    }
}

fn fold_hours(
    baselines: &mut HashMap<String, Ewma>,
    dirty: &mut HashSet<String>,
    host: &str,
    done_hour: i64,
    bytes: u64,
    now_hour: i64,
) {
    if !baselines.contains_key(host) && baselines.len() >= MAX_WINDOWS {
        return;
    }
    let b = baselines.entry(host.to_owned()).or_default();
    if b.n > 0 && done_hour <= b.hour {
        return;
    }
    // Empty hours since the last fold, at most two days of them.
    if b.n > 0 {
        for _ in 0..(done_hour - b.hour - 1).clamp(0, 48) {
            b.fold(0.0);
        }
    }
    b.fold(bytes as f64);
    b.hour = done_hour;
    // Hours after it that already ended without traffic.
    for _ in 0..(now_hour - done_hour - 1).clamp(0, 48) {
        b.fold(0.0);
        b.hour += 1;
    }
    dirty.insert(host.to_owned());
}

fn parse_time(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok().or_else(|| {
        s.parse::<f64>()
            .ok()
            .and_then(|v| OffsetDateTime::from_unix_timestamp(v as i64).ok())
    })
}

#[cfg(test)]
mod tests;
