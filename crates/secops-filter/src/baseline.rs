//! Learned baselines: tightly scoped suppressions made automatically for
//! alert noise that recurs steadily, guarded against known bad actors.
//!
//! - Learning. Alerts of baseline-eligible rules are grouped by rule plus
//!   their exact entity set, and for network rules (`ndr.*`, `ndr-*`) the
//!   destination port and transport of the triggering event, for other rules
//!   the summary with its numbers generalized. Each group counts its alerts
//!   per hour ([`observe`]). A group becomes a candidate when it was seen in
//!   at least `min_hours` distinct hours on at least `min_days` distinct days
//!   inside the lookback window, never above medium severity (unless an admin
//!   opted the rule in) and none of its incidents was escalated.
//! - The guard ([`guard`]), checked before an entry is made and every minute
//!   while it is active: no entity may match an active threat-intel
//!   indicator, appear in an intel, deception, integrity or containment alert
//!   in the window, be in a deception touch or a containment or blackhole
//!   record, sit in an incident closed as a true positive or open at high or
//!   critical, have a public address in a denied country or a hosting or
//!   anonymizer network, or be named by a high or critical alert of another
//!   rule in the window.
//! - Entries are ordinary suppressions with `origin: baseline` and evidence,
//!   scoped to the rule, the exact entity set (`entities eq ...`) and the port
//!   or summary, expiring after 90 days (internal-only) or 30 (with a public
//!   address), renewed while the pattern is seen and the guard passes, capped
//!   per rule and per entity.
//! - Revocation. An active entry that fails the guard is revoked at once:
//!   its suppression goes, and the caller raises one alert naming it with what
//!   it suppressed.
//!
//! Tables: `noise_baseline` (groups and entries), `noise_baseline_obs`
//! (alerts per group and hour), `noise_baseline_incidents` (the incidents a
//! group's alerts went to) and `noise_baseline_rules` (per-rule eligibility).

use crate::cond::{Condition, Op};
use crate::suppress::{self, Origin, Suppression};
use crate::{FilterError, Result, case_ts, from_ts, hour_of, invalid, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Entity, EntityKind, Event, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

/// The alert raised when an active entry is revoked.
pub const REVOKED_RULE: &str = "noise.baseline-revoked";
/// The author of entries the baseline made on its own.
pub const AUTHOR: &str = "baseline";
/// Groups kept at most; new ones beyond this are not learned.
const MAX_GROUPS: i64 = 20_000;
/// Suppressed alerts quoted in a revocation.
const SAMPLES: usize = 5;
/// Entity kinds counted against the per-entity cap. Hosts are left out: on
/// network alerts the host is the sensor that reported the flow.
const CAPPED_KINDS: &[EntityKind] = &[EntityKind::Ip, EntityKind::Domain, EntityKind::User];

/// Rules a baseline never covers, whatever an admin says: threat-intel
/// matches, deception, integrity and tamper, containment, patching, the
/// crown-jewel sources, risk aggregates and the baseline's own alerts.
const BLOCKED: &[(&str, &str)] = &[
    ("intel.*", "threat-intel match"),
    ("ioc-*", "threat-intel match"),
    ("dns-ioc-domain", "threat-intel match"),
    ("ndr-tls-intel-match", "threat-intel match"),
    ("deception*", "deception"),
    ("edr-canary-touched", "deception"),
    ("integrity*", "integrity or tamper"),
    ("audit-log-cleared", "integrity or tamper"),
    ("win-security-log-cleared", "integrity or tamper"),
    ("win-sysmon-defender-tampering", "integrity or tamper"),
    ("win-agent-stopped", "integrity or tamper"),
    ("edr-agent-offline", "integrity or tamper"),
    ("contain*", "containment"),
    ("edr-isolation-applied", "containment"),
    ("airgap-agent isolation*", "containment"),
    ("patching-*", "patching"),
    ("edr-kev-vulnerable-package", "patching"),
    ("crown*", "crown-jewel source"),
    ("linux-crown-*", "crown-jewel source"),
    ("forge-*", "crown-jewel source"),
    ("vault-*", "crown-jewel source"),
    ("esxi-*", "crown-jewel source"),
    ("vcenter-*", "crown-jewel source"),
    ("ha-*", "crown-jewel source"),
    ("cloudflare-*", "crown-jewel source"),
    ("rba.*", "risk aggregate"),
    ("noise.*", "the baseline's own alerts"),
];

/// Rules whose alerts in an entity's window mean it is screened out, beside
/// any high or critical alert.
const SCREENING: &[&str] = &[
    "intel.*",
    "ioc-*",
    "dns-ioc-domain",
    "ndr-tls-intel-match",
    "deception*",
    "edr-canary-touched",
    "integrity*",
    "contain*",
    "edr-isolation-applied",
];

/// High alerts of these rules do not screen an entity: they are derived from
/// other alerts (risk totals) or are the baseline's own.
const DERIVED: &[&str] = &["rba.*", "noise.*"];

fn pattern_match(pat: &str, rule: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(p) => rule.starts_with(p),
        None => rule == pat,
    }
}

/// Why a rule can never be baselined, if it cannot.
pub fn blocked(rule: &str) -> Option<&'static str> {
    BLOCKED
        .iter()
        .find(|(p, _)| pattern_match(p, rule))
        .map(|(_, why)| *why)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Nothing is learned; active entries are still guarded and expire.
    Off,
    /// Candidates wait for an admin's approval.
    Propose,
    /// Candidates that pass the guard become entries.
    #[default]
    Auto,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Propose => "propose",
            Mode::Auto => "auto",
        }
    }
}

/// `[noise.baseline]` in config.toml.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BaselineConfig {
    /// For groups whose addresses are all internal: `auto` makes entries,
    /// `propose` waits for an admin, `off` learns nothing.
    pub mode: Mode,
    /// For groups with a public address or a domain; never more than `mode`.
    pub public_mode: Mode,
    /// Distinct hours a group must be seen in.
    pub min_hours: u32,
    /// Distinct days (UTC) those hours must fall on.
    pub min_days: u32,
    /// Days of observations learning and the guard look back over.
    pub lookback_days: u32,
    /// Lifetime of an entry whose addresses are all internal.
    pub internal_expiry_days: u32,
    /// Lifetime of an entry with a public address or a domain.
    pub public_expiry_days: u32,
    /// Active entries per rule at most.
    pub max_per_rule: usize,
    /// Active entries naming one address, domain or user at most.
    pub max_per_entity: usize,
    /// Rules eligible unless an admin says otherwise (`*` at the end matches a
    /// prefix). Their alerts count while low or medium; high and critical
    /// ones only when an admin opts the rule in.
    pub eligible_rules: Vec<String>,
    /// Minutes between learning runs; active entries are guarded every minute.
    pub run_minutes: u32,
}

impl Default for BaselineConfig {
    fn default() -> Self {
        BaselineConfig {
            mode: Mode::Auto,
            public_mode: Mode::Propose,
            min_hours: 24,
            min_days: 2,
            lookback_days: 14,
            internal_expiry_days: 90,
            public_expiry_days: 30,
            max_per_rule: 50,
            max_per_entity: 20,
            eligible_rules: default_eligible(),
            run_minutes: 60,
        }
    }
}

/// The behavioral and anomaly rules eligible by default.
pub fn default_eligible() -> Vec<String> {
    [
        "ndr.beacon",
        "ndr.new-destination",
        "ndr.rare-ja4",
        "ndr.cert-self-signed",
        "ndr.cert-expired",
        "ndr.cert-mismatch",
        "ndr.dns-nxdomain",
        "ndr-ssh-nonstandard-port",
        "ndr-dns-new-domain-entropy",
        "new-listening-service",
        "ueba.*",
    ]
    .map(String::from)
    .to_vec()
}

impl BaselineConfig {
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(1..=90).contains(&self.lookback_days) {
            return Err("noise.baseline.lookback_days must be 1 to 90".into());
        }
        if self.min_days == 0 || self.min_days > self.lookback_days {
            return Err("noise.baseline.min_days must be 1 to lookback_days".into());
        }
        if self.min_hours == 0 || self.min_hours > self.lookback_days * 24 {
            return Err("noise.baseline.min_hours must be 1 to lookback_days * 24".into());
        }
        for d in [self.internal_expiry_days, self.public_expiry_days] {
            if !(1..=365).contains(&d) {
                return Err("noise.baseline expiry days must be 1 to 365".into());
            }
        }
        if self.max_per_rule == 0 || self.max_per_entity == 0 {
            return Err("noise.baseline caps must be at least 1".into());
        }
        if !(5..=1440).contains(&self.run_minutes) {
            return Err("noise.baseline.run_minutes must be 5 to 1440".into());
        }
        Ok(())
    }

    /// The mode for a group: `mode` for internal-only groups, the lower of
    /// `mode` and `public_mode` for the others.
    pub fn mode_for(&self, internal: bool) -> Mode {
        if internal {
            self.mode
        } else {
            self.mode.min(self.public_mode)
        }
    }

    fn expiry_days(&self, internal: bool) -> i64 {
        i64::from(if internal {
            self.internal_expiry_days
        } else {
            self.public_expiry_days
        })
    }

    fn lookback(&self) -> Duration {
        Duration::days(i64::from(self.lookback_days))
    }
}

// --- eligibility ----------------------------------------------------------------

/// A rule's eligibility and where it comes from.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleEligibility {
    pub rule_id: String,
    pub eligible: bool,
    /// `blocked`, `override` or `default`.
    pub source: &'static str,
    pub reason: String,
    /// An admin's opt-in: high and critical alerts count too.
    pub opted_in: bool,
}

pub fn rule_eligibility(
    rule: &str,
    cfg: &BaselineConfig,
    overrides: &HashMap<String, bool>,
) -> RuleEligibility {
    let mk = |eligible, source, reason: String, opted_in| RuleEligibility {
        rule_id: rule.to_owned(),
        eligible,
        source,
        reason,
        opted_in,
    };
    if let Some(why) = blocked(rule) {
        return mk(false, "blocked", format!("never baselined: {why}"), false);
    }
    if let Some(&on) = overrides.get(rule) {
        let why = if on {
            "opted in by an admin"
        } else {
            "opted out by an admin"
        };
        return mk(on, "override", why.into(), on);
    }
    let on = cfg.eligible_rules.iter().any(|p| pattern_match(p, rule));
    let why = if on {
        "behavioral or anomaly rule, low and medium alerts"
    } else {
        "not on the eligible list"
    };
    mk(on, "default", why.into(), false)
}

pub fn rule_overrides(conn: &Connection) -> Result<HashMap<String, bool>> {
    let mut st = conn.prepare("SELECT rule_id, eligible FROM noise_baseline_rules")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Sets or clears (None) an admin's eligibility choice for a rule.
pub fn set_rule(
    conn: &Connection,
    rule: &str,
    eligible: Option<bool>,
    author: &str,
    now: OffsetDateTime,
) -> Result<()> {
    let ok = !rule.is_empty()
        && rule.len() <= 128
        && rule
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
    if !ok {
        return invalid(
            "a rule id is 1 to 128 letters, digits, dots, dashes, colons or underscores",
        );
    }
    if let Some(why) = blocked(rule) {
        return invalid(format!("{rule} is never baselined: {why}"));
    }
    match eligible {
        Some(e) => conn.execute(
            "INSERT INTO noise_baseline_rules (rule_id, eligible, author, updated) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(rule_id) DO UPDATE SET eligible = ?2, author = ?3, updated = ?4",
            params![rule, e, author, ts(now)],
        )?,
        None => conn.execute("DELETE FROM noise_baseline_rules WHERE rule_id = ?1", [rule])?,
    };
    Ok(())
}

// --- scope ----------------------------------------------------------------------

/// What one group (and its entry) covers: a rule, an exact entity set, and
/// the port and transport (network rules) or the summary pattern (others).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub rule_id: String,
    /// `kind:value`, sorted.
    pub entities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// An anchored regex over the alert's summary, numbers generalized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

fn is_network_rule(rule: &str) -> bool {
    rule.starts_with("ndr.") || rule.starts_with("ndr-")
}

/// The summary as an anchored pattern: literal text, each run of digits
/// matching any run of digits.
pub fn summary_pattern(summary: &str) -> String {
    let mut out = String::from("^");
    let mut lit = String::new();
    let mut chars = summary.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
            out.push_str(&regex::escape(&lit));
            lit.clear();
            out.push_str("\\d+");
        } else {
            lit.push(c);
        }
    }
    out.push_str(&regex::escape(&lit));
    out.push('$');
    out
}

impl Scope {
    /// The scope of an alert; `events` are its triggering events (the first
    /// one with a destination port gives port and transport).
    pub fn of(a: &Alert, events: &[Event]) -> Scope {
        let mut entities: Vec<String> = a.entities.iter().map(ToString::to_string).collect();
        entities.sort();
        entities.dedup();
        let mut s = Scope {
            rule_id: a.rule_id.clone(),
            entities,
            port: None,
            proto: None,
            summary: None,
        };
        if is_network_rule(&a.rule_id) {
            if let Some(e) = events.iter().find(|e| e.get("destination.port").is_some()) {
                s.port = e.get("destination.port");
                s.proto = e.get("network.transport").map(|p| p.to_ascii_lowercase());
            }
        } else {
            s.summary = Some(summary_pattern(&a.summary));
        }
        s
    }

    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}/{}|{}",
            self.rule_id,
            self.entities.join(","),
            self.port.as_deref().unwrap_or("-"),
            self.proto.as_deref().unwrap_or("-"),
            self.summary.as_deref().unwrap_or("-"),
        )
    }

    pub fn entity_list(&self) -> Vec<Entity> {
        self.entities
            .iter()
            .filter_map(|e| Entity::parse(e))
            .collect()
    }

    /// The suppression conditions that hold for exactly this scope.
    pub fn conditions(&self) -> Vec<Condition> {
        let mut c = vec![Condition::new("entities", Op::Eq, &self.entities.join(","))];
        if let Some(p) = &self.port {
            c.push(Condition::new("destination.port", Op::Eq, p));
        }
        if let Some(p) = &self.proto {
            c.push(Condition::new("network.transport", Op::Eq, p));
        }
        if let Some(s) = &self.summary {
            c.push(Condition::new("summary", Op::Regex, s));
        }
        c
    }

    /// Whether every address is internal and no domain is named.
    pub fn internal(&self, is_internal: &dyn Fn(IpAddr) -> bool) -> bool {
        self.entity_list().iter().all(|e| match e.kind {
            EntityKind::Ip => e.value.parse().is_ok_and(is_internal),
            EntityKind::Domain => false,
            _ => true,
        })
    }

    fn describe(&self) -> String {
        let mut s = self.entities.join(" ");
        if let Some(p) = &self.port {
            s.push_str(&format!(" port {p}"));
            if let Some(t) = &self.proto {
                s.push_str(&format!("/{t}"));
            }
        }
        s
    }
}

fn fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The id of a group: `bl-` and 16 hex digits of the key's hash.
pub fn group_id(key: &str) -> String {
    format!("bl-{:016x}", fnv64(key))
}

// --- groups ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Seen, not (or no longer) steady.
    Learning,
    /// Steady and clean; waits for an admin.
    Proposed,
    /// Steady but the guard or an escalation stops it; `note` says why.
    Refused,
    /// In force as a suppression.
    Active,
    /// Taken back by the guard or an analyst; not learned again until forgotten.
    Revoked,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Learning => "learning",
            Status::Proposed => "proposed",
            Status::Refused => "refused",
            Status::Active => "active",
            Status::Revoked => "revoked",
        }
    }

    fn parse(s: &str) -> Status {
        match s {
            "proposed" => Status::Proposed,
            "refused" => Status::Refused,
            "active" => Status::Active,
            "revoked" => Status::Revoked,
            _ => Status::Learning,
        }
    }
}

/// What a group was learned from, as of the last run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// Distinct hours and days (UTC) seen in the lookback window.
    pub hours: u32,
    pub days: u32,
    /// Alerts in the window, of which the baseline or another suppression held back.
    pub alerts: u64,
    pub suppressed: u64,
    /// Incidents the group's alerts went to, and those escalated.
    pub incidents: u64,
    pub escalated: u64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub first_seen: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_seen: Option<OffsetDateTime>,
}

/// The guard's answer for one group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardResult {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub passed: bool,
    /// Why it failed, one line per finding.
    pub reasons: Vec<String>,
    /// Checks that could not run (no indicators, no geolocation data).
    pub warnings: Vec<String>,
}

/// One group: a scope, where it stands, and its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub scope: Scope,
    pub status: Status,
    /// Every address internal, no domain.
    pub internal: bool,
    pub title: String,
    /// The latest alert's summary.
    pub sample: String,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    /// Alerts seen since the group was made.
    pub alerts: u64,
    pub max_severity: Severity,
    #[serde(default)]
    pub evidence: Evidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardResult>,
    /// Why it is proposed, refused, revoked or back to learning.
    #[serde(default)]
    pub note: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub activated: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    /// The last time the guard passed while active.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_clean: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub revoked: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
}

/// The parts of a group kept in the JSON column; the counters have columns.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    scope: Option<Scope>,
    #[serde(default)]
    evidence: Evidence,
    #[serde(default)]
    guard: Option<GuardResult>,
    #[serde(default)]
    note: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    activated: Option<OffsetDateTime>,
    #[serde(default)]
    approved_by: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    expires: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    revoked: Option<OffsetDateTime>,
    #[serde(default)]
    revoked_by: Option<String>,
}

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS noise_baseline (
            id TEXT PRIMARY KEY,
            key TEXT NOT NULL UNIQUE,
            rule_id TEXT NOT NULL,
            status TEXT NOT NULL,
            internal INTEGER NOT NULL,
            title TEXT NOT NULL,
            sample TEXT NOT NULL,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            alerts INTEGER NOT NULL,
            max_severity TEXT NOT NULL,
            last_clean INTEGER,
            json TEXT NOT NULL,
            updated INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS noise_baseline_status ON noise_baseline (status, rule_id);
         CREATE TABLE IF NOT EXISTS noise_baseline_obs (
            id TEXT NOT NULL,
            hour INTEGER NOT NULL,
            alerts INTEGER NOT NULL,
            suppressed INTEGER NOT NULL,
            PRIMARY KEY (id, hour));
         CREATE INDEX IF NOT EXISTS noise_baseline_obs_hour ON noise_baseline_obs (hour);
         CREATE TABLE IF NOT EXISTS noise_baseline_incidents (
            id TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            PRIMARY KEY (id, incident_id));
         CREATE TABLE IF NOT EXISTS noise_baseline_rules (
            rule_id TEXT PRIMARY KEY,
            eligible INTEGER NOT NULL,
            author TEXT NOT NULL,
            updated INTEGER NOT NULL);",
    )?;
    Ok(())
}

fn sev_parse(s: &str) -> Severity {
    serde_json::from_value(Value::String(s.to_owned())).unwrap_or(Severity::Info)
}

fn data<E: std::fmt::Display>(e: E) -> FilterError {
    FilterError::Data(e.to_string())
}

const GROUP_COLS: &str = "id, status, internal, title, sample, first_seen, last_seen, alerts, max_severity, last_clean, json";

fn row_group(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Group, String)> {
    let json: String = r.get(10)?;
    let g = Group {
        id: r.get(0)?,
        scope: Scope {
            rule_id: String::new(),
            entities: Vec::new(),
            port: None,
            proto: None,
            summary: None,
        },
        status: Status::parse(&r.get::<_, String>(1)?),
        internal: r.get(2)?,
        title: r.get(3)?,
        sample: r.get(4)?,
        first_seen: from_ts(r.get(5)?),
        last_seen: from_ts(r.get(6)?),
        alerts: r.get::<_, i64>(7)?.max(0) as u64,
        max_severity: sev_parse(&r.get::<_, String>(8)?),
        evidence: Evidence::default(),
        guard: None,
        note: String::new(),
        activated: None,
        approved_by: None,
        expires: None,
        last_clean: r.get::<_, Option<i64>>(9)?.map(from_ts),
        revoked: None,
        revoked_by: None,
    };
    Ok((g, json))
}

fn finish(mut g: Group, json: &str) -> Result<Group> {
    let st: State = serde_json::from_str(json).map_err(data)?;
    g.scope = st
        .scope
        .ok_or_else(|| data(format!("baseline {} has no scope", g.id)))?;
    g.evidence = st.evidence;
    g.guard = st.guard;
    g.note = st.note;
    g.activated = st.activated;
    g.approved_by = st.approved_by;
    g.expires = st.expires;
    g.revoked = st.revoked;
    g.revoked_by = st.revoked_by;
    Ok(g)
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Group>> {
    let row = conn
        .query_row(
            &format!("SELECT {GROUP_COLS} FROM noise_baseline WHERE id = ?1"),
            [id],
            row_group,
        )
        .optional()?;
    row.map(|(g, j)| finish(g, &j)).transpose()
}

/// Groups with one of the statuses (all when empty), newest first.
pub fn list(conn: &Connection, statuses: &[Status], limit: usize) -> Result<Vec<Group>> {
    let mut st = conn.prepare(&format!(
        "SELECT {GROUP_COLS} FROM noise_baseline ORDER BY last_seen DESC, id"
    ))?;
    let rows = st.query_map([], row_group)?;
    let mut out = Vec::new();
    for r in rows {
        let (g, j) = r?;
        if statuses.is_empty() || statuses.contains(&g.status) {
            out.push(finish(g, &j)?);
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

/// Writes the group's status, state and last clean check.
fn save(conn: &Connection, g: &Group, now: OffsetDateTime) -> Result<()> {
    let st = State {
        scope: Some(g.scope.clone()),
        evidence: g.evidence.clone(),
        guard: g.guard.clone(),
        note: g.note.clone(),
        activated: g.activated,
        approved_by: g.approved_by.clone(),
        expires: g.expires,
        revoked: g.revoked,
        revoked_by: g.revoked_by.clone(),
    };
    conn.execute(
        "UPDATE noise_baseline SET status = ?2, last_clean = ?3, json = ?4, updated = ?5 WHERE id = ?1",
        params![
            g.id,
            g.status.as_str(),
            g.last_clean.map(ts),
            serde_json::to_string(&st).map_err(data)?,
            ts(now)
        ],
    )?;
    Ok(())
}

/// Counts one alert of an eligible rule in its group, making the group on
/// its first alert. `suppressed` says a suppression held it back. Returns
/// the group's id, or None when the group table is full.
pub fn observe(
    conn: &Connection,
    a: &Alert,
    scope: &Scope,
    internal: bool,
    suppressed: bool,
    now: OffsetDateTime,
) -> Result<Option<String>> {
    if scope.entities.is_empty() {
        return Ok(None);
    }
    let key = scope.key();
    let id = group_id(&key);
    let t = a.time.min(now);
    let sev = a.severity.as_str();
    let n = conn.execute(
        "UPDATE noise_baseline SET last_seen = MAX(last_seen, ?2), alerts = alerts + 1, sample = ?3,
            max_severity = CASE WHEN ?4 > (CASE max_severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END)
                THEN ?5 ELSE max_severity END
         WHERE id = ?1 AND key = ?6",
        params![id, ts(t), a.summary, sev_rank(a.severity), sev, key],
    )?;
    if n == 0 {
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM noise_baseline", [], |r| r.get(0))?;
        if count >= MAX_GROUPS {
            return Ok(None);
        }
        let st = State {
            scope: Some(scope.clone()),
            ..State::default()
        };
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO noise_baseline (id, key, rule_id, status, internal, title, sample, first_seen, last_seen, alerts, max_severity, json, updated)
             VALUES (?1, ?2, ?3, 'learning', ?4, ?5, ?6, ?7, ?7, 1, ?8, ?9, ?10)",
            params![
                id,
                key,
                scope.rule_id,
                internal,
                a.title,
                a.summary,
                ts(t),
                sev,
                serde_json::to_string(&st).map_err(data)?,
                ts(now)
            ],
        )?;
        if inserted == 0 {
            // A hash collision with another key: leave this one unlearned.
            return Ok(None);
        }
    }
    conn.execute(
        "INSERT INTO noise_baseline_obs (id, hour, alerts, suppressed) VALUES (?1, ?2, 1, ?3)
         ON CONFLICT(id, hour) DO UPDATE SET alerts = alerts + 1, suppressed = suppressed + ?3",
        params![id, hour_of(t), i64::from(suppressed)],
    )?;
    Ok(Some(id))
}

fn sev_rank(s: Severity) -> i64 {
    match s {
        Severity::Debug => 0,
        Severity::Info => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

/// Notes the incident a group's alert went to (escalations are read from it).
pub fn link_incident(conn: &Connection, id: &str, incident: uuid::Uuid) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO noise_baseline_incidents (id, incident_id) VALUES (?1, ?2)",
        params![id, incident.to_string()],
    )?;
    Ok(())
}

fn evidence(conn: &Connection, g: &Group, since: OffsetDateTime) -> Result<Evidence> {
    let mut st = conn.prepare(
        "SELECT hour, alerts, suppressed FROM noise_baseline_obs WHERE id = ?1 AND hour >= ?2 ORDER BY hour",
    )?;
    let rows = st.query_map(params![g.id, ts(since)], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut e = Evidence::default();
    let mut days = BTreeSet::new();
    for r in rows {
        let (hour, n, s) = r?;
        e.hours += 1;
        days.insert(hour.div_euclid(86_400));
        e.alerts += n.max(0) as u64;
        e.suppressed += s.max(0) as u64;
        let t = from_ts(hour);
        e.first_seen.get_or_insert(t);
        e.last_seen = Some(t);
    }
    e.days = days.len() as u32;
    e.last_seen = Some(g.last_seen);
    let (incidents, escalated): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN i.status IN ('active', 'contained', 'closed_true_positive') THEN 1 ELSE 0 END), 0)
         FROM noise_baseline_incidents b JOIN case_incidents i ON i.id = b.incident_id WHERE b.id = ?1",
        [&g.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    e.incidents = incidents.max(0) as u64;
    e.escalated = escalated.max(0) as u64;
    Ok(e)
}

// --- the guard --------------------------------------------------------------------

/// What the guard reads from outside this crate's tables.
pub trait Facts {
    /// Whether the indicator store holds any active indicator.
    fn intel_active(&self) -> bool;
    /// An active indicator matching the entity (an address or a network
    /// holding it, a domain or a parent of it), described.
    fn intel(&self, e: &Entity) -> Option<String>;
    /// A deception touch by the entity (source address or user).
    fn deception(&self, e: &Entity) -> Option<String>;
    /// A containment or blackhole record for the entity, active or made since `since`.
    fn contained(&self, e: &Entity, since: OffsetDateTime) -> Option<String>;
    fn is_internal(&self, ip: IpAddr) -> bool;
    /// Whether geolocation data is loaded.
    fn geo_active(&self) -> bool;
    /// A public address in a denied country or a hosting or anonymizer network.
    fn geo(&self, ip: IpAddr) -> Option<String>;
}

fn in_list(rule: &str, list: &[&str]) -> bool {
    list.iter().any(|p| pattern_match(p, rule))
}

/// Alerts in secops-case's queue that name the entity since `since`:
/// (rule, severity, time) newest first.
fn alerts_naming(
    conn: &Connection,
    e: &Entity,
    since: OffsetDateTime,
) -> Result<Vec<(String, Severity, OffsetDateTime)>> {
    let mut st = conn.prepare(
        "SELECT a.rule_id, a.severity, a.time FROM case_alert_entities e JOIN case_alerts a ON a.id = e.alert_id
         WHERE e.kind = ?1 AND e.value = ?2 AND a.time >= ?3 ORDER BY a.time DESC LIMIT 5000",
    )?;
    let rows = st.query_map(params![e.kind.as_str(), e.value, case_ts(since)], |r| {
        Ok((
            r.get::<_, String>(0)?,
            sev_parse(&r.get::<_, String>(1)?),
            crate::from_case_ts(r.get(2)?),
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// An incident naming the entity that was closed as a true positive, or is
/// open at high or critical for a reason other than a risk total alone.
fn incident_naming(conn: &Connection, e: &Entity) -> Result<Option<String>> {
    let mut st = conn.prepare(
        "SELECT i.id, i.number, i.status, i.severity, i.closed IS NULL FROM case_incident_entities x
         JOIN case_incidents i ON i.id = x.incident_id
         WHERE x.kind = ?1 AND x.value = ?2
           AND (i.status = 'closed_true_positive' OR (i.closed IS NULL AND i.severity IN ('high', 'critical')))
         ORDER BY i.updated DESC LIMIT 50",
    )?;
    let rows: Vec<(String, i64, String, String, bool)> = st
        .query_map(params![e.kind.as_str(), e.value], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (id, number, status, severity, open) in rows {
        if status == "closed_true_positive" {
            return Ok(Some(format!(
                "{e} is in INC-{number:04}, closed as a true positive"
            )));
        }
        if !open {
            continue;
        }
        // An incident made high only by a risk total of noisy low alerts does
        // not count; one an analyst raised by hand, or with a high alert of
        // its own, does.
        let mut st = conn.prepare(
            "SELECT rule_id FROM case_alerts WHERE incident_id = ?1 AND severity IN ('high', 'critical')",
        )?;
        let high: Vec<String> = st
            .query_map([&id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if high.is_empty() || high.iter().any(|r| !in_list(r, DERIVED)) {
            return Ok(Some(format!(
                "{e} is in INC-{number:04}, open at {severity}"
            )));
        }
    }
    Ok(None)
}

/// Runs every check on a scope's entities. `since` is the start of the
/// lookback window.
pub fn guard(
    conn: &Connection,
    scope: &Scope,
    facts: &dyn Facts,
    since: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<GuardResult> {
    let mut r = GuardResult {
        time: now,
        passed: true,
        reasons: Vec::new(),
        warnings: Vec::new(),
    };
    if !facts.intel_active() {
        r.warnings.push(
            "intel screening is inactive: the indicator store has no active indicators".into(),
        );
    }
    let mut public = false;
    for e in scope.entity_list() {
        let ip: Option<IpAddr> = match e.kind {
            EntityKind::Ip => e.value.parse().ok(),
            _ => None,
        };
        if matches!(
            e.kind,
            EntityKind::Ip | EntityKind::Domain | EntityKind::Host
        ) && let Some(why) = facts.intel(&e)
        {
            r.reasons.push(why);
        }
        for (rule, sev, t) in alerts_naming(conn, &e, since)? {
            if rule == scope.rule_id || in_list(&rule, DERIVED) {
                continue;
            }
            if in_list(&rule, SCREENING) {
                r.reasons
                    .push(format!("{e} was named by {rule} at {}", fmt_time(t)));
                break;
            }
            if sev >= Severity::High {
                r.reasons.push(format!(
                    "{e} was named by the {} alert {rule} at {}",
                    sev.as_str(),
                    fmt_time(t)
                ));
                break;
            }
        }
        if let Some(why) = facts.deception(&e) {
            r.reasons.push(why);
        }
        if let Some(why) = facts.contained(&e, since) {
            r.reasons.push(why);
        }
        if let Some(why) = incident_naming(conn, &e)? {
            r.reasons.push(why);
        }
        if let Some(ip) = ip
            && !facts.is_internal(ip)
        {
            public = true;
            if let Some(why) = facts.geo(ip) {
                r.reasons.push(why);
            }
        }
    }
    if public && !facts.geo_active() {
        r.warnings
            .push("geolocation screening is inactive: no geolocation databases are loaded".into());
    }
    r.reasons.sort();
    r.reasons.dedup();
    r.passed = r.reasons.is_empty();
    Ok(r)
}

fn fmt_time(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

// --- entries ------------------------------------------------------------------------

/// What a revoked entry had suppressed.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Suppressed {
    pub count: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub first: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last: Option<OffsetDateTime>,
    /// The newest few summaries.
    pub samples: Vec<String>,
}

fn suppressed_since(conn: &Connection, id: &str, since: OffsetDateTime) -> Result<Suppressed> {
    let (count, first, last): (i64, Option<i64>, Option<i64>) = conn.query_row(
        "SELECT COUNT(*), MIN(time), MAX(time) FROM noise_suppressed_alerts WHERE suppression_id = ?1 AND time >= ?2",
        params![id, ts(since)],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut st = conn.prepare(
        "SELECT json FROM noise_suppressed_alerts WHERE suppression_id = ?1 AND time >= ?2 ORDER BY time DESC LIMIT ?3",
    )?;
    let samples = st
        .query_map(params![id, ts(since), SAMPLES as i64], |r| {
            r.get::<_, String>(0)
        })?
        .filter_map(|j| j.ok())
        .filter_map(|j| serde_json::from_str::<Alert>(&j).ok())
        .map(|a| format!("{} {}", fmt_time(a.time), a.summary))
        .collect();
    Ok(Suppressed {
        count: count.max(0) as u64,
        first: first.map(from_ts),
        last: last.map(from_ts),
        samples,
    })
}

/// An entry taken back, for the caller's alert and audit.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Revocation {
    pub group: Group,
    pub reason: String,
    /// Suppressed since the last clean check, and since the entry was made.
    pub since_clean: Suppressed,
    pub lifetime: Suppressed,
}

impl Revocation {
    /// The alert to raise for it: high, naming the entry's entities.
    pub fn alert(&self, now: OffsetDateTime) -> Alert {
        let g = &self.group;
        Alert {
            id: uuid::Uuid::now_v7(),
            time: now,
            rule_id: REVOKED_RULE.into(),
            title: "A learned baseline was revoked".into(),
            severity: Severity::High,
            risk: 20,
            techniques: Vec::new(),
            entities: g.scope.entity_list(),
            event_ids: Vec::new(),
            summary: format!(
                "Baseline {} for {} ({}) was revoked: {}. It had suppressed {} alerts since it was made ({} since the last clean check){}",
                g.id,
                g.scope.rule_id,
                g.scope.describe(),
                self.reason,
                self.lifetime.count,
                self.since_clean.count,
                match self.lifetime.samples.first() {
                    Some(s) => format!("; the latest: {s}"),
                    None => String::new(),
                }
            ),
            server_name: None,
            incident_id: None,
        }
    }
}

fn evidence_value(g: &Group) -> Value {
    json!({
        "baseline": g.id,
        "hours": g.evidence.hours,
        "days": g.evidence.days,
        "alerts": g.evidence.alerts,
        "suppressed": g.evidence.suppressed,
        "incidents": g.evidence.incidents,
        "first_seen": g.evidence.first_seen.map(fmt_time),
        "last_seen": g.evidence.last_seen.map(fmt_time),
        "guard": g.guard,
    })
}

fn suppression_for(
    g: &Group,
    author: &str,
    now: OffsetDateTime,
    expires: OffsetDateTime,
) -> Suppression {
    let mut name = format!("Baseline: {} {}", g.scope.rule_id, g.scope.describe());
    if name.len() > 120 {
        name.truncate(name.floor_char_boundary(117));
        name.push_str("...");
    }
    Suppression {
        id: g.id.clone(),
        name,
        rule: g.scope.rule_id.clone(),
        tag: String::new(),
        conditions: g.scope.conditions(),
        reason: format!(
            "Learned baseline: seen in {} hours on {} days, {} alerts, no escalation; the guard passed",
            g.evidence.hours, g.evidence.days, g.evidence.alerts
        ),
        author: author.to_owned(),
        created: now,
        expires: Some(expires),
        enabled: true,
        origin: Origin::Baseline,
        evidence: Some(evidence_value(g)),
    }
}

/// Active entries per rule and per capped entity.
fn active_counts(conn: &Connection) -> Result<(HashMap<String, usize>, HashMap<String, usize>)> {
    let mut by_rule = HashMap::new();
    let mut by_entity = HashMap::new();
    for g in list(conn, &[Status::Active], usize::MAX)? {
        *by_rule.entry(g.scope.rule_id.clone()).or_default() += 1;
        for e in g.scope.entity_list() {
            if CAPPED_KINDS.contains(&e.kind) {
                *by_entity.entry(e.to_string()).or_default() += 1;
            }
        }
    }
    Ok((by_rule, by_entity))
}

fn cap_reached(cfg: &BaselineConfig, g: &Group, conn: &Connection) -> Result<Option<String>> {
    let (by_rule, by_entity) = active_counts(conn)?;
    if by_rule.get(&g.scope.rule_id).copied().unwrap_or(0) >= cfg.max_per_rule {
        return Ok(Some(format!(
            "{} already has {} active entries (max_per_rule)",
            g.scope.rule_id, cfg.max_per_rule
        )));
    }
    for e in g.scope.entity_list() {
        let k = e.to_string();
        if CAPPED_KINDS.contains(&e.kind)
            && by_entity.get(&k).copied().unwrap_or(0) >= cfg.max_per_entity
        {
            return Ok(Some(format!(
                "{k} is already in {} active entries (max_per_entity)",
                cfg.max_per_entity
            )));
        }
    }
    Ok(None)
}

fn activate(
    conn: &Connection,
    cfg: &BaselineConfig,
    g: &mut Group,
    author: &str,
    now: OffsetDateTime,
) -> Result<Suppression> {
    let expires = now + Duration::days(cfg.expiry_days(g.internal));
    let s = suppression_for(g, author, now, expires);
    suppress::put(conn, &s, now)?;
    g.status = Status::Active;
    g.activated = Some(now);
    g.expires = Some(expires);
    g.last_clean = Some(now);
    g.revoked = None;
    g.revoked_by = None;
    g.note = if author == AUTHOR {
        "made automatically".into()
    } else {
        format!("approved by {author}")
    };
    if author != AUTHOR {
        g.approved_by = Some(author.to_owned());
    }
    save(conn, g, now)?;
    Ok(s)
}

/// Takes an active entry back: its suppression goes, the group is revoked
/// and will not be learned again until forgotten.
pub fn revoke(
    conn: &Connection,
    id: &str,
    reason: &str,
    by: &str,
    now: OffsetDateTime,
) -> Result<Revocation> {
    let mut g = get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("baseline {id}")))?;
    if g.status != Status::Active && g.status != Status::Proposed {
        return invalid(format!(
            "baseline {id} is {}, not active or proposed",
            g.status.as_str()
        ));
    }
    let lifetime = suppressed_since(conn, id, g.activated.unwrap_or(g.first_seen))?;
    let since_clean = suppressed_since(conn, id, g.last_clean.unwrap_or(g.first_seen))?;
    if suppress::get(conn, id)?.is_some_and(|s| s.origin == Origin::Baseline) {
        suppress::delete(conn, id)?;
    }
    g.status = Status::Revoked;
    g.revoked = Some(now);
    g.revoked_by = Some(by.to_owned());
    g.note = reason.to_owned();
    save(conn, &g, now)?;
    Ok(Revocation {
        group: g,
        reason: reason.to_owned(),
        since_clean,
        lifetime,
    })
}

/// An admin approves a proposed group: the guard runs again first.
pub fn approve(
    conn: &Connection,
    cfg: &BaselineConfig,
    facts: &dyn Facts,
    id: &str,
    user: &str,
    now: OffsetDateTime,
) -> Result<Group> {
    let mut g = get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("baseline {id}")))?;
    if g.status != Status::Proposed {
        return invalid(format!(
            "baseline {id} is {}; only a proposed one can be approved",
            g.status.as_str()
        ));
    }
    let r = guard(conn, &g.scope, facts, now - cfg.lookback(), now)?;
    let passed = r.passed;
    let reasons = r.reasons.join("; ");
    g.guard = Some(r);
    if !passed {
        g.status = Status::Refused;
        g.note = format!("refused by the guard: {reasons}");
        save(conn, &g, now)?;
        return invalid(format!("the guard refused it: {reasons}"));
    }
    if let Some(why) = cap_reached(cfg, &g, conn)? {
        save(conn, &g, now)?;
        return invalid(why);
    }
    activate(conn, cfg, &mut g, user, now)?;
    Ok(g)
}

/// Forgets a group that is not active, so it may be learned again.
pub fn forget(conn: &Connection, id: &str) -> Result<Group> {
    let g = get(conn, id)?.ok_or_else(|| FilterError::NotFound(format!("baseline {id}")))?;
    if g.status == Status::Active {
        return invalid("revoke an active baseline before forgetting it");
    }
    conn.execute("DELETE FROM noise_baseline WHERE id = ?1", [id])?;
    conn.execute("DELETE FROM noise_baseline_obs WHERE id = ?1", [id])?;
    conn.execute("DELETE FROM noise_baseline_incidents WHERE id = ?1", [id])?;
    Ok(g)
}

/// What a run changed.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RunReport {
    pub activated: Vec<String>,
    pub proposed: Vec<String>,
    pub refused: Vec<String>,
    pub expired: Vec<String>,
    pub renewed: usize,
    #[serde(skip)]
    pub revoked: Vec<Revocation>,
    pub revoked_ids: Vec<String>,
}

/// Avoid building a snapshot of all indicators on every minute tick when
/// there are no active suppressions to check.
pub fn has_active(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM noise_baseline WHERE status = ?1)",
        [Status::Active.as_str()],
        |r| r.get(0),
    )?)
}

/// Guards every active entry; those that fail are revoked. An entry whose
/// suppression was removed or changed by hand is revoked too. Runs every
/// minute.
pub fn check_active(
    conn: &Connection,
    cfg: &BaselineConfig,
    facts: &dyn Facts,
    now: OffsetDateTime,
) -> Result<Vec<Revocation>> {
    let mut out = Vec::new();
    for mut g in list(conn, &[Status::Active], usize::MAX)? {
        let present = suppress::get(conn, &g.id)?.is_some_and(|s| s.origin == Origin::Baseline);
        if !present {
            out.push(revoke(
                conn,
                &g.id,
                "its suppression was removed outside the baseline view",
                AUTHOR,
                now,
            )?);
            continue;
        }
        let r = guard(conn, &g.scope, facts, now - cfg.lookback(), now)?;
        if r.passed {
            g.last_clean = Some(now);
            conn.execute(
                "UPDATE noise_baseline SET last_clean = ?2 WHERE id = ?1",
                params![g.id, ts(now)],
            )?;
        } else {
            let reason = format!("the guard failed: {}", r.reasons.join("; "));
            g.guard = Some(r);
            save(conn, &g, now)?;
            out.push(revoke(conn, &g.id, &reason, AUTHOR, now)?);
        }
    }
    Ok(out)
}

/// A learning run: guards active entries, renews or expires them, and
/// turns steady, clean groups into entries or proposals.
pub fn run(
    conn: &Connection,
    cfg: &BaselineConfig,
    facts: &dyn Facts,
    now: OffsetDateTime,
) -> Result<RunReport> {
    let mut rep = RunReport {
        revoked: check_active(conn, cfg, facts, now)?,
        ..RunReport::default()
    };
    rep.revoked_ids = rep.revoked.iter().map(|r| r.group.id.clone()).collect();
    let since = now - cfg.lookback();
    let overrides = rule_overrides(conn)?;

    // Renew or expire.
    for mut g in list(conn, &[Status::Active], usize::MAX)? {
        g.evidence = evidence(conn, &g, since)?;
        let days = cfg.expiry_days(g.internal);
        let expires = g.expires.unwrap_or(now);
        if now >= expires {
            if suppress::get(conn, &g.id)?.is_some_and(|s| s.origin == Origin::Baseline) {
                suppress::delete(conn, &g.id)?;
            }
            g.status = Status::Learning;
            g.note = format!("expired; last seen {}", fmt_time(g.last_seen));
            g.expires = None;
            save(conn, &g, now)?;
            rep.expired.push(g.id.clone());
            continue;
        }
        let seen_lately = g.last_seen >= now - Duration::days(1);
        let new_expiry = now + Duration::days(days);
        if seen_lately && new_expiry - expires >= Duration::hours(1) {
            if let Some(mut s) = suppress::get(conn, &g.id)? {
                s.expires = Some(new_expiry);
                s.evidence = Some(evidence_value(&g));
                suppress::put(conn, &s, now)?;
            }
            g.expires = Some(new_expiry);
            rep.renewed += 1;
        }
        save(conn, &g, now)?;
    }

    // Learn.
    let wanted = [Status::Learning, Status::Proposed, Status::Refused];
    for mut g in list(conn, &wanted, usize::MAX)? {
        let before = (g.status, g.note.clone());
        let el = rule_eligibility(&g.scope.rule_id, cfg, &overrides);
        g.evidence = evidence(conn, &g, since)?;
        let mode = cfg.mode_for(g.internal);
        let steady = g.evidence.hours >= cfg.min_hours && g.evidence.days >= cfg.min_days;
        if !el.eligible {
            g.status = Status::Learning;
            g.note = el.reason;
        } else if g.max_severity >= Severity::High && !el.opted_in {
            g.status = Status::Learning;
            g.note = format!(
                "{} alerts were seen; high and critical ones count only when an admin opts the rule in",
                g.max_severity.as_str()
            );
        } else if !steady {
            g.status = Status::Learning;
            g.note = format!(
                "seen in {} of {} hours and {} of {} days",
                g.evidence.hours, cfg.min_hours, g.evidence.days, cfg.min_days
            );
        } else if g.evidence.escalated > 0 {
            g.status = Status::Refused;
            g.note = format!(
                "{} of its incidents were escalated (active, contained or a true positive)",
                g.evidence.escalated
            );
        } else if mode == Mode::Off {
            g.status = Status::Learning;
            g.note = "steady, but the baseline is off for this kind of group".into();
        } else {
            let r = guard(conn, &g.scope, facts, since, now)?;
            let passed = r.passed;
            let reasons = r.reasons.join("; ");
            g.guard = Some(r);
            if !passed {
                g.status = Status::Refused;
                g.note = format!("refused by the guard: {reasons}");
            } else if mode == Mode::Auto {
                match cap_reached(cfg, &g, conn)? {
                    Some(why) => {
                        g.status = Status::Proposed;
                        g.note = format!("waits for an admin: {why}");
                    }
                    None => {
                        activate(conn, cfg, &mut g, AUTHOR, now)?;
                        rep.activated.push(g.id.clone());
                        continue;
                    }
                }
            } else {
                g.status = Status::Proposed;
                g.note = if g.internal {
                    "waits for an admin (mode = propose)".into()
                } else {
                    "waits for an admin: it names a public address or a domain".into()
                };
            }
        }
        if (g.status, g.note.clone()) != before {
            match g.status {
                Status::Proposed => rep.proposed.push(g.id.clone()),
                Status::Refused => rep.refused.push(g.id.clone()),
                _ => {}
            }
        }
        save(conn, &g, now)?;
    }

    // Forget what is old: hours outside the window, groups still learning
    // that were not seen in it.
    conn.execute(
        "DELETE FROM noise_baseline_obs WHERE hour < ?1",
        [ts(since) - 3600],
    )?;
    let stale: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT id FROM noise_baseline WHERE status = 'learning' AND last_seen < ?1",
        )?;
        st.query_map([ts(since)], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    for id in stale {
        forget(conn, &id)?;
    }
    Ok(rep)
}

/// Counts per status, for the page's header.
pub fn counts(conn: &Connection) -> Result<BTreeMap<String, u64>> {
    let mut st = conn.prepare("SELECT status, COUNT(*) FROM noise_baseline GROUP BY status")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = BTreeMap::new();
    for r in rows {
        let (s, n) = r?;
        out.insert(s, n.max(0) as u64);
    }
    Ok(out)
}
