//! The containment service: one path for the UI, the API and playbooks.
//!
//! Every containment names the alert or incident it answers, has an expiry,
//! and is approved by an analyst: the analyst who clicks Contain, the analyst
//! who approved the playbook run's approval step, or an analyst answering a
//! pending request. The protected list is checked against a fresh read of
//! UniFi before anything changes. Each change is audited and put on the
//! incident's timeline through the [`Journal`].
//!
//! Outside addresses, networks and domains are blackholed the same way: one
//! alert or incident, one approval, one expiry, through the gateway's
//! secops blackhole lists ([`crate::blackhole`]).

use crate::blackhole::{self, Family, Guard, Spec};
use crate::normalize_mac;
use crate::protect::{Protected, Target};
use crate::settings::Settings;
use crate::store::{self, Filter, Kind, Record, State};
use crate::unifi::{DeviceKind, Snapshot, UnifiApi, UnifiClient, UnifiError};
use ipnet::IpNet;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// A request nobody answers lapses after this long.
pub const PENDING_HOURS: i64 = 24;
/// How long the resolved never-blackhole names are reused.
pub const GUARD_MINUTES: i64 = 10;

/// Looks a host name up: its addresses, none when it does not resolve.
pub type Resolver = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

/// The system resolver, through the standard library.
pub fn system_resolver() -> Resolver {
    Arc::new(|name: &str| {
        let mut out: Vec<IpAddr> = (name, 0u16)
            .to_socket_addrs()
            .map(|i| i.map(|a| a.ip()).collect())
            .unwrap_or_default();
        out.sort();
        out.dedup();
        out
    })
}

/// Internal hosts seen talking to some addresses.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Peers {
    /// Distinct internal hosts.
    pub hosts: u64,
    /// Connection and flow records between them and the addresses.
    pub connections: u64,
    /// Some of the hosts, busiest first.
    pub sample: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ContainError {
    #[error(
        "network containment is off: set [unifi] enabled = true and its credentials in config.toml"
    )]
    Disabled,
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Protected(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Unifi(String),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
}

pub type Result<T> = std::result::Result<T, ContainError>;

/// What the service needs from the rest of the server.
pub trait Journal: Send + Sync {
    /// Records an action in the audit log.
    fn audit(&self, user: &str, action: &str, target: &str, detail: &str);
    /// The incident an alert was grouped into (none yet is `Ok(None)`); an
    /// error when there is no such alert.
    fn alert_incident(&self, alert: Uuid) -> std::result::Result<Option<Uuid>, String>;
    fn incident_exists(&self, id: Uuid) -> bool;
    /// Adds an `action` entry to the incident's timeline.
    fn timeline(&self, incident: Uuid, author: &str, text: &str, data: Value);
    /// Who approved an approval step of this playbook run, if one was approved.
    fn run_approval(&self, run_id: &str) -> Option<String>;
    /// Hosts this server needs outside (intel feeds, the SMTP relay, Graylog),
    /// each with why; they are never blackholed.
    fn upstream_hosts(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Internal hosts that talked to any of these addresses or networks in
    /// the 24 hours before `now` (connection and flow records).
    fn peers(&self, nets: &[String], now: OffsetDateTime) -> std::result::Result<Peers, String> {
        let _ = (nets, now);
        Err("no connection records are searched here".into())
    }
}

/// A request to contain one client.
#[derive(Debug, Clone)]
pub struct Request {
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub action: Kind,
    pub minutes: Option<u32>,
    pub alert_id: Option<Uuid>,
    pub incident_id: Option<Uuid>,
    pub reason: Option<String>,
    /// Who asks: a username or `playbook:<id>`.
    pub by: String,
    /// The analyst approving it now; for the UI the one who clicked.
    pub approved_by: Option<String>,
    /// A playbook run whose approved approval step stands for the analyst.
    pub run_id: Option<String>,
    pub source: String,
    /// The browser's address, protected so nobody cuts off their own device.
    pub requester_ip: Option<String>,
    pub dry_run: bool,
    /// A blackhole's target: an address, a network (CIDR) or a domain.
    pub target: Option<String>,
    /// Allows a blackhole wider than /24 (IPv4) or /48 (IPv6).
    pub wide: bool,
}

impl Request {
    pub fn new(action: Kind, by: &str) -> Self {
        Request {
            mac: None,
            ip: None,
            action,
            minutes: None,
            alert_id: None,
            incident_id: None,
            reason: None,
            by: by.to_owned(),
            approved_by: None,
            run_id: None,
            source: "api".into(),
            requester_ip: None,
            dry_run: false,
            target: None,
            wide: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// In force now.
    Applied(Record),
    /// Stored, waiting for an analyst.
    Pending(Record),
    /// What would happen; nothing was stored or changed.
    DryRun(Value),
}

/// Whether a client may be contained, and which client it is.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Check {
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub client: Option<UnifiClient>,
    pub protected: bool,
    pub reason: Option<String>,
    pub open: Option<Record>,
}

/// Whether a target may be blackholed, what it covers and who talks to it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct BlackholeCheck {
    /// The target in its canonical form.
    pub target: String,
    pub domain: Option<String>,
    pub addresses: Vec<String>,
    /// Wider than /24 (IPv4) or /48 (IPv6).
    pub wide: bool,
    /// Wide, and the request did not allow it.
    pub wide_required: bool,
    pub allowed: bool,
    pub reason: Option<String>,
    pub peers: Option<Peers>,
    pub peers_error: Option<String>,
    pub open: Option<Record>,
}

/// A blackhole target worked out: canonical text, domain, networks.
struct Resolved {
    target: String,
    domain: Option<String>,
    nets: Vec<IpNet>,
    wide: bool,
}
/// "45 minutes", "4 hours", "2 days".
pub fn duration_text(minutes: u32) -> String {
    let plural = |n: u32, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    if minutes.is_multiple_of(1440) {
        plural(minutes / 1440, "day")
    } else if minutes.is_multiple_of(60) {
        plural(minutes / 60, "hour")
    } else {
        plural(minutes, "minute")
    }
}

fn utc(t: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    )
}

pub struct ContainService {
    conn: Mutex<Connection>,
    settings: Settings,
    api: Option<Arc<dyn UnifiApi>>,
    journal: Arc<dyn Journal>,
    base: Protected,
    cache: Mutex<Option<(OffsetDateTime, Snapshot)>>,
    /// Changes run one at a time, so two clicks cannot contain one client twice.
    ops: Mutex<()>,
    resolver: Resolver,
    /// The never-blackhole ranges with names resolved, and when.
    guard: Mutex<Option<(OffsetDateTime, Guard)>>,
}

impl ContainService {
    /// `api` is none while `[unifi]` is off: listings work, actions refuse.
    pub fn new(
        conn: Connection,
        settings: Settings,
        api: Option<Arc<dyn UnifiApi>>,
        journal: Arc<dyn Journal>,
        base: Protected,
    ) -> Result<Self> {
        store::init(&conn)?;
        Ok(ContainService {
            conn: Mutex::new(conn),
            settings,
            api,
            journal,
            base,
            cache: Mutex::new(None),
            ops: Mutex::new(()),
            resolver: system_resolver(),
            guard: Mutex::new(None),
        })
    }

    /// Replaces the resolver used for domains and never-blackhole names.
    pub fn with_resolver(mut self, r: Resolver) -> Self {
        self.resolver = r;
        self
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn api(&self) -> Result<&Arc<dyn UnifiApi>> {
        self.api.as_ref().ok_or(ContainError::Disabled)
    }

    pub fn enabled(&self) -> bool {
        self.api.is_some()
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// What the UI needs to offer containment.
    pub fn status(&self) -> Value {
        let durations: Vec<u32> = [15, 60, 240, 480, 1440, 4320, 10080]
            .into_iter()
            .filter(|m| *m <= self.settings.max_minutes)
            .collect();
        json!({
            "enabled": self.enabled(),
            "site": self.settings.site,
            "quarantine": self.settings.quarantine_network_id.is_some(),
            "quarantine_mode": match (&self.settings.quarantine_network_id, self.settings.quarantine_ips.is_empty()) {
                (None, _) => None,
                (Some(_), true) => Some("network_override"),
                (Some(_), false) => Some("fixed_ip"),
            },
            "default_minutes": self.settings.default_minutes,
            "max_minutes": self.settings.max_minutes,
            "durations": durations,
            "protected": self.base.entries(),
            "blackhole": {
                "enabled": self.api.as_ref().is_some_and(|a| a.blackhole_unsupported().is_none()),
                "unsupported": self.api.as_ref().and_then(|a| a.blackhole_unsupported()),
                "cloudflare_allowed": self.settings.allow_cloudflare,
                "never": self.settings.never_blackhole,
                "resolvers": self.settings.resolvers,
                "ntp_servers": self.settings.ntp_servers,
                "wide_v4": blackhole::WIDE_V4,
                "wide_v6": blackhole::WIDE_V6,
            },
        })
    }

    /// UniFi's clients, devices and networks; a cached copy unless `fresh`.
    pub fn snapshot(&self, now: OffsetDateTime, fresh: bool) -> Result<Snapshot> {
        let api = self.api()?;
        if !fresh {
            let c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((t, s)) = c.as_ref()
                && now - *t < Duration::seconds(self.settings.cache_seconds as i64)
                && now >= *t
            {
                return Ok(s.clone());
            }
        }
        let s = api
            .snapshot()
            .map_err(|e| ContainError::Unifi(e.to_string()))?;
        *self.cache.lock().unwrap_or_else(|p| p.into_inner()) = Some((now, s.clone()));
        Ok(s)
    }

    fn forget_cache(&self) {
        *self.cache.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    pub fn protection(&self, snap: &Snapshot, requester: Option<&str>) -> Protected {
        self.base
            .clone()
            .with_snapshot(snap)
            .with_requester(requester)
    }

    /// Finds the client by MAC or address in a snapshot. A MAC UniFi does not
    /// know is still a target (it may join later); an address must be a client's.
    fn resolve(
        snap: &Snapshot,
        mac: Option<&str>,
        ip: Option<&str>,
    ) -> Result<(String, Option<UnifiClient>)> {
        if let Some(m) = mac {
            let m = normalize_mac(m)
                .ok_or_else(|| ContainError::Invalid(format!("{m:?} is not a MAC address")))?;
            return Ok((m.clone(), snap.client(&m).cloned()));
        }
        let ip = ip.ok_or_else(|| {
            ContainError::Invalid("name the client by its MAC address or IP address".into())
        })?;
        if ip.parse::<IpAddr>().is_err() {
            return Err(ContainError::Invalid(format!(
                "{ip:?} is not an IP address"
            )));
        }
        let c = snap.client_by_ip(ip).ok_or_else(|| {
            ContainError::NotFound(format!(
                "a UniFi client with address {ip} (only devices on the UniFi network can be contained)"
            ))
        })?;
        Ok((c.mac.clone(), Some(c.clone())))
    }

    /// Whether a client may be contained, with the reason when it may not.
    pub fn check(
        &self,
        mac: Option<&str>,
        ip: Option<&str>,
        requester: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Check> {
        let snap = self.snapshot(now, false)?;
        let (mac, client) = Self::resolve(&snap, mac, ip)?;
        let ip = client
            .as_ref()
            .and_then(|c| c.ip.clone())
            .or(ip.map(str::to_owned));
        let reason = self.protection(&snap, requester).check(&Target {
            mac: Some(mac.clone()),
            ip: ip.clone(),
        });
        let open = store::open_for_mac(&self.db(), &mac)?.map(|r| r.with_time_left(now));
        Ok(Check {
            mac: Some(mac),
            ip,
            client,
            protected: reason.is_some(),
            reason,
            open,
        })
    }

    pub fn get(&self, id: Uuid, now: OffsetDateTime) -> Result<Record> {
        store::get(&self.db(), id)?
            .map(|r| r.with_time_left(now))
            .ok_or_else(|| ContainError::NotFound(format!("containment {id}")))
    }

    /// The pending or active containment of a client.
    pub fn open_for(&self, mac: &str, now: OffsetDateTime) -> Result<Option<Record>> {
        Ok(store::open_for_mac(&self.db(), mac)?.map(|r| r.with_time_left(now)))
    }

    pub fn list(&self, f: &Filter, now: OffsetDateTime) -> Result<Vec<Record>> {
        Ok(store::list(&self.db(), f)?
            .into_iter()
            .map(|r| r.with_time_left(now))
            .collect())
    }

    /// Checks a request, then applies it, stores it for approval, or (dry run)
    /// describes it.
    pub fn request(&self, req: Request, now: OffsetDateTime) -> Result<Outcome> {
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        self.api()?;
        let minutes = req.minutes.unwrap_or(self.settings.default_minutes);
        if !(1..=self.settings.max_minutes).contains(&minutes) {
            return Err(ContainError::Invalid(format!(
                "minutes must be between 1 and {}",
                self.settings.max_minutes
            )));
        }
        if req.action == Kind::Quarantine && self.settings.quarantine_network_id.is_none() {
            return Err(ContainError::Invalid(
                "quarantine is not set up: unifi.quarantine_network_id names no network".into(),
            ));
        }
        let incident_id = match (req.alert_id, req.incident_id) {
            (None, None) => {
                return Err(ContainError::Invalid(
                    "a containment names the alert or incident it answers".into(),
                ));
            }
            (Some(a), inc) => {
                let grouped = self
                    .journal
                    .alert_incident(a)
                    .map_err(|_| ContainError::NotFound(format!("alert {a}")))?;
                if let Some(i) = inc
                    && !self.journal.incident_exists(i)
                {
                    return Err(ContainError::NotFound(format!("incident {i}")));
                }
                inc.or(grouped)
            }
            (None, Some(i)) => {
                if !self.journal.incident_exists(i) {
                    return Err(ContainError::NotFound(format!("incident {i}")));
                }
                Some(i)
            }
        };
        if req.action == Kind::Blackhole {
            return self.request_blackhole(req, minutes, incident_id, now);
        }
        let snap = self.snapshot(now, true)?;
        let (mac, client) = Self::resolve(&snap, req.mac.as_deref(), req.ip.as_deref())?;
        let ip = client
            .as_ref()
            .and_then(|c| c.ip.clone())
            .or(req.ip.clone());
        let label = client
            .as_ref()
            .map(UnifiClient::label)
            .unwrap_or_else(|| mac.clone());
        if let Some(why) = self
            .protection(&snap, req.requester_ip.as_deref())
            .check(&Target {
                mac: Some(mac.clone()),
                ip: ip.clone(),
            })
        {
            if !req.dry_run {
                self.journal.audit(
                    &req.by,
                    "contain.refused",
                    &mac,
                    &format!("{} {label} refused: {why}", req.action.as_str()),
                );
            }
            return Err(ContainError::Protected(why));
        }
        if let Some(open) = store::open_for_mac(&self.db(), &mac)? {
            return Err(ContainError::Conflict(format!(
                "{label} ({mac}) already has a {} containment ({}, id {})",
                open.state.as_str(),
                open.action.as_str(),
                open.id
            )));
        }
        let rec = Record {
            id: Uuid::now_v7(),
            mac: mac.clone(),
            ip,
            label,
            action: req.action,
            state: State::Pending,
            minutes,
            reason: req.reason.clone().unwrap_or_default().trim().to_owned(),
            alert_id: req.alert_id,
            incident_id,
            source: req.source.clone(),
            run_id: req.run_id.clone(),
            requested_by: req.by.clone(),
            approved_by: None,
            created: now,
            started: None,
            expires: None,
            ended: None,
            ended_by: None,
            end_reason: None,
            last_error: None,
            quarantine_ip: None,
            seconds_left: None,
            prior: None,
            target: None,
            domain: None,
            addresses: Vec::new(),
            wide: false,
            peers: None,
        };
        let would = json!({
            "action": rec.action, "mac": rec.mac, "ip": rec.ip, "label": rec.label,
            "minutes": minutes, "incident_id": incident_id, "alert_id": rec.alert_id,
            "online": client.as_ref().map(|c| c.online),
        });
        self.submit(rec, &req, would, now)
    }

    /// The end of every request: describe it (dry run), apply it with its
    /// approver, or store it to wait for one.
    fn submit(
        &self,
        mut rec: Record,
        req: &Request,
        mut would: Value,
        now: OffsetDateTime,
    ) -> Result<Outcome> {
        let approver = req.approved_by.clone().or_else(|| {
            req.run_id
                .as_deref()
                .and_then(|r| self.journal.run_approval(r))
        });
        if req.dry_run {
            would["approval"] = json!(match &approver {
                Some(a) => format!("approved by {a}"),
                None => "waits for an analyst's approval".into(),
            });
            return Ok(Outcome::DryRun(json!({"dry_run": true, "would": would})));
        }
        match approver {
            Some(a) => {
                self.apply(&mut rec, &a, true, now)?;
                Ok(Outcome::Applied(rec.with_time_left(now)))
            }
            None => {
                store::insert(&self.db(), &rec)?;
                self.journal.audit(
                    &rec.requested_by,
                    "contain.request",
                    rec.subject(),
                    &format!(
                        "{} {} for {} waits for approval (containment {})",
                        rec.action.as_str(),
                        rec.label,
                        duration_text(rec.minutes),
                        rec.id
                    ),
                );
                self.note(
                    &rec,
                    &rec.requested_by,
                    format!(
                        "{} for {} was requested; it waits for an analyst's approval on the Containment page.",
                        doing(&rec),
                        duration_text(rec.minutes)
                    ),
                );
                Ok(Outcome::Pending(rec))
            }
        }
    }

    /// Puts a containment in force: stored as active with its expiry first, so
    /// the timer lifts it even if the server stops mid-way, then UniFi is told.
    fn apply(
        &self,
        rec: &mut Record,
        approver: &str,
        new: bool,
        now: OffsetDateTime,
    ) -> Result<()> {
        let api = self.api()?.clone();
        rec.approved_by = Some(approver.to_owned());
        rec.state = State::Active;
        rec.started = Some(now);
        rec.expires = Some(now + Duration::minutes(i64::from(rec.minutes)));
        rec.last_error = None;
        if rec.action == Kind::Quarantine {
            let in_use = store::quarantine_ips_in_use(&self.db())?;
            rec.quarantine_ip = self
                .settings
                .quarantine_ips
                .iter()
                .find(|ip| !in_use.contains(ip))
                .cloned();
            if !self.settings.quarantine_ips.is_empty() && rec.quarantine_ip.is_none() {
                return Err(ContainError::Conflict(
                    "every address in unifi.quarantine_ips is in use".into(),
                ));
            }
        }
        if new {
            store::insert(&self.db(), rec)?;
        } else {
            store::update(&self.db(), rec)?;
        }
        let result = match rec.action {
            Kind::Block => api.stamgr("block-sta", &rec.mac),
            Kind::Quarantine => self.quarantine(api.as_ref(), rec),
            Kind::Blackhole => self.sync_lists(api.as_ref(), &rec.addresses, None, approver),
        };
        self.forget_cache();
        let what = match rec.action {
            Kind::Block => "Blocked".to_owned(),
            Kind::Blackhole => "Blackholed".to_owned(),
            Kind::Quarantine => format!(
                "Moved to the quarantine network{}",
                rec.quarantine_ip
                    .as_deref()
                    .map(|i| format!(" at {i}"))
                    .unwrap_or_default()
            ),
        };
        match result {
            Ok(()) if rec.is_blackhole() => {
                store::update(&self.db(), rec)?;
                let expires = rec.expires.map(utc).unwrap_or_default();
                self.journal.audit(
                    approver,
                    "contain.blackhole",
                    rec.subject(),
                    &format!(
                        "Blackholed {} for {}, until {expires}; requested by {} (containment {})",
                        rec.who(),
                        duration_text(rec.minutes),
                        rec.requested_by,
                        rec.id
                    ),
                );
                self.note(
                    rec,
                    approver,
                    format!(
                        "Blackholed {} at the UniFi gateway for {}, approved by {approver}: traffic to and from it is dropped. It is lifted automatically at {expires}.",
                        rec.who(),
                        duration_text(rec.minutes)
                    ),
                );
                Ok(())
            }
            Ok(()) => {
                store::update(&self.db(), rec)?;
                let expires = rec.expires.map(utc).unwrap_or_default();
                self.journal.audit(
                    approver,
                    &format!("contain.{}", rec.action.as_str()),
                    &rec.mac,
                    &format!(
                        "{what}: {} ({}) for {}, until {expires}; requested by {} (containment {})",
                        rec.label,
                        rec.ip.as_deref().unwrap_or("no address"),
                        duration_text(rec.minutes),
                        rec.requested_by,
                        rec.id
                    ),
                );
                self.note(
                    rec,
                    approver,
                    format!(
                        "{what} {} ({}{}) at UniFi for {}, approved by {approver}. It is lifted automatically at {expires}.",
                        rec.label,
                        rec.mac,
                        rec.ip.as_deref().map(|i| format!(", {i}")).unwrap_or_default(),
                        duration_text(rec.minutes)
                    ),
                );
                Ok(())
            }
            Err(e) => {
                rec.state = State::Failed;
                rec.started = None;
                rec.expires = None;
                rec.quarantine_ip = None;
                rec.last_error = Some(e.to_string());
                rec.ended = Some(now);
                store::update(&self.db(), rec)?;
                if rec.is_blackhole() {
                    // A family that did change goes back to the active blackholes.
                    let _ = self.sync_lists(api.as_ref(), &rec.addresses, None, approver);
                }
                self.journal.audit(
                    approver,
                    "contain.failed",
                    rec.subject(),
                    &format!(
                        "{} {} failed: {e} (containment {})",
                        rec.action.as_str(),
                        rec.label,
                        rec.id
                    ),
                );
                self.note(
                    rec,
                    approver,
                    format!("{} failed, nothing is in force: {e}", doing(rec)),
                );
                Err(ContainError::Unifi(e.to_string()))
            }
        }
    }

    /// Saves the client's addressing, then gives it a fixed address in the
    /// quarantine network (or a network override) and makes it reconnect.
    fn quarantine(
        &self,
        api: &dyn UnifiApi,
        rec: &mut Record,
    ) -> std::result::Result<(), UnifiError> {
        let net = self
            .settings
            .quarantine_network_id
            .clone()
            .ok_or_else(|| UnifiError::Bad("no quarantine network".into()))?;
        let user = api.user(&rec.mac)?;
        let id = user["_id"]
            .as_str()
            .ok_or_else(|| UnifiError::Bad(format!("UniFi has no user record for {}", rec.mac)))?
            .to_owned();
        let keep = [
            "use_fixedip",
            "fixed_ip",
            "network_id",
            "virtual_network_override_enabled",
            "virtual_network_override_id",
        ];
        let mut fields = serde_json::Map::new();
        for k in keep {
            if let Some(v) = user.get(k) {
                fields.insert(k.into(), v.clone());
            }
        }
        rec.prior = Some(json!({"id": id, "fields": fields}));
        // The prior settings are stored before UniFi changes anything.
        store::update(&self.db(), rec).map_err(|e| UnifiError::Bad(e.to_string()))?;
        let body = match &rec.quarantine_ip {
            Some(ip) => json!({"use_fixedip": true, "network_id": net, "fixed_ip": ip}),
            None => {
                json!({"virtual_network_override_enabled": true, "virtual_network_override_id": net})
            }
        };
        api.put_user(&id, &body)?;
        api.stamgr("kick-sta", &rec.mac)
    }

    /// Lifts a containment in UniFi.
    fn undo(&self, rec: &Record) -> std::result::Result<(), UnifiError> {
        let api = self
            .api
            .as_ref()
            .ok_or_else(|| UnifiError::Unreachable("containment is off".into()))?;
        let r = match rec.action {
            Kind::Block => api.stamgr("unblock-sta", &rec.mac),
            Kind::Quarantine => {
                let prior = rec.prior.as_ref();
                let id = prior.and_then(|p| p["id"].as_str()).ok_or_else(|| {
                    UnifiError::Bad("the settings before quarantine were not saved".into())
                })?;
                let f = prior.map(|p| p["fields"].clone()).unwrap_or(Value::Null);
                let mut body = json!({
                    "use_fixedip": f["use_fixedip"].as_bool().unwrap_or(false),
                    "virtual_network_override_enabled": f["virtual_network_override_enabled"].as_bool().unwrap_or(false),
                });
                for k in ["fixed_ip", "network_id", "virtual_network_override_id"] {
                    if let Some(v) = f.get(k).filter(|v| !v.is_null()) {
                        body[k] = v.clone();
                    }
                }
                api.put_user(id, &body)?;
                api.stamgr("kick-sta", &rec.mac)
            }
            Kind::Blackhole => {
                self.sync_lists(api.as_ref(), &rec.addresses, Some(rec.id), "system")
            }
        };
        self.forget_cache();
        r
    }

    /// Ends an active containment now (an analyst's Release now, a playbook's unblock).
    pub fn release(&self, id: Uuid, by: &str, reason: &str, now: OffsetDateTime) -> Result<Record> {
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        self.api()?;
        let mut rec = store::get(&self.db(), id)?
            .ok_or_else(|| ContainError::NotFound(format!("containment {id}")))?;
        if rec.state != State::Active {
            return Err(ContainError::Conflict(format!(
                "containment {id} is {}, not active",
                rec.state.as_str()
            )));
        }
        self.end(&mut rec, State::Released, by, reason, now)?;
        Ok(rec.with_time_left(now))
    }

    /// Releases the active containment of a client, by MAC or address.
    pub fn release_client(
        &self,
        mac: Option<&str>,
        ip: Option<&str>,
        by: &str,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Record> {
        let mac = match mac {
            Some(m) => normalize_mac(m)
                .ok_or_else(|| ContainError::Invalid(format!("{m:?} is not a MAC address")))?,
            None => {
                let snap = self.snapshot(now, true)?;
                Self::resolve(&snap, None, ip)?.0
            }
        };
        let open = store::open_for_mac(&self.db(), &mac)?
            .filter(|r| r.state == State::Active)
            .ok_or_else(|| ContainError::NotFound(format!("an active containment of {mac}")))?;
        self.release(open.id, by, reason, now)
    }

    fn end(
        &self,
        rec: &mut Record,
        state: State,
        by: &str,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<()> {
        if let Err(e) = self.undo(rec) {
            rec.last_error = Some(format!("lifting it failed: {e}"));
            store::update(&self.db(), rec)?;
            self.journal.audit(
                by,
                "contain.release_failed",
                rec.subject(),
                &format!("lifting containment {} failed: {e}", rec.id),
            );
            return Err(ContainError::Unifi(e.to_string()));
        }
        rec.state = state;
        rec.ended = Some(now);
        rec.ended_by = Some(by.to_owned());
        rec.end_reason = Some(reason.trim().to_owned()).filter(|r| !r.is_empty());
        rec.last_error = None;
        store::update(&self.db(), rec)?;
        let (action, text) = match state {
            State::Expired => (
                "contain.expire",
                format!(
                    "The {} of {} expired after {} and was lifted.",
                    rec.action.as_str(),
                    rec.who(),
                    duration_text(rec.minutes)
                ),
            ),
            _ => (
                "contain.release",
                format!(
                    "{} was released from its {} by {by}{}.",
                    rec.who(),
                    rec.action.as_str(),
                    rec.end_reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                ),
            ),
        };
        self.journal.audit(
            by,
            action,
            rec.subject(),
            &format!("{text} (containment {})", rec.id),
        );
        self.note(rec, by, text);
        Ok(())
    }

    /// Answers a pending request: approval applies it, rejection closes it.
    pub fn approve(
        &self,
        id: Uuid,
        by: &str,
        approve: bool,
        comment: &str,
        requester: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Record> {
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        self.api()?;
        let mut rec = store::get(&self.db(), id)?
            .ok_or_else(|| ContainError::NotFound(format!("containment {id}")))?;
        if rec.state != State::Pending {
            return Err(ContainError::Conflict(format!(
                "containment {id} is {}, not waiting for approval",
                rec.state.as_str()
            )));
        }
        if !approve {
            rec.state = State::Rejected;
            rec.ended = Some(now);
            rec.ended_by = Some(by.to_owned());
            rec.end_reason = Some(comment.trim().to_owned()).filter(|c| !c.is_empty());
            store::update(&self.db(), &rec)?;
            self.journal.audit(
                by,
                "contain.reject",
                rec.subject(),
                &format!("declined containment {} of {}", rec.id, rec.label),
            );
            self.note(
                &rec,
                by,
                format!(
                    "{by} declined to {} {}{}.",
                    if rec.is_blackhole() {
                        "blackhole"
                    } else {
                        "contain"
                    },
                    rec.who(),
                    rec.end_reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                ),
            );
            return Ok(rec);
        }
        // The protected list and UniFi may have changed since the request.
        let snap = self.snapshot(now, true)?;
        if rec.is_blackhole() {
            if let Some(why) = self.api()?.blackhole_unsupported() {
                return Err(ContainError::Invalid(why));
            }
            let guard = self.guard(&snap, now);
            for a in &rec.addresses {
                if let Some(why) = blackhole::parse_spec(a).ok().and_then(|s| match s {
                    Spec::Net(n) => guard.check(&n),
                    Spec::Domain(_) => None,
                }) {
                    return Err(ContainError::Protected(why));
                }
            }
            self.apply(&mut rec, by, false, now)?;
            return Ok(rec.with_time_left(now));
        }
        if let Some(c) = snap.client(&rec.mac) {
            rec.ip = c.ip.clone().or(rec.ip.take());
        }
        if let Some(why) = self.protection(&snap, requester).check(&Target {
            mac: Some(rec.mac.clone()),
            ip: rec.ip.clone(),
        }) {
            return Err(ContainError::Protected(why));
        }
        self.apply(&mut rec, by, false, now)?;
        Ok(rec.with_time_left(now))
    }

    /// Lifts what is due and lapses requests nobody answered. A lift that
    /// fails stays active with its error and is tried again next time.
    pub fn tick(&self, now: OffsetDateTime) -> Result<TickReport> {
        let _ops = self.ops.lock().unwrap_or_else(|p| p.into_inner());
        let mut report = TickReport::default();
        let due = store::due(&self.db(), now)?;
        for mut rec in due {
            match self.end(&mut rec, State::Expired, "system", "expired", now) {
                Ok(()) => report.expired += 1,
                Err(_) => report.failed += 1,
            }
        }
        let stale = store::stale_pending(&self.db(), now - Duration::hours(PENDING_HOURS))?;
        for mut rec in stale {
            rec.state = State::Lapsed;
            rec.ended = Some(now);
            rec.ended_by = Some("system".into());
            rec.end_reason = Some(format!("not approved within {PENDING_HOURS} hours"));
            store::update(&self.db(), &rec)?;
            self.journal.audit(
                "system",
                "contain.lapse",
                rec.subject(),
                &format!("containment {} was not approved in time", rec.id),
            );
            self.note(
                &rec,
                "system",
                format!(
                    "The request to {} {} lapsed: nobody approved it within {PENDING_HOURS} hours.",
                    if rec.is_blackhole() {
                        "blackhole"
                    } else {
                        "contain"
                    },
                    rec.who()
                ),
            );
            report.lapsed += 1;
        }
        Ok(report)
    }

    fn note(&self, rec: &Record, author: &str, text: String) {
        if let Some(inc) = rec.incident_id {
            let data =
                json!({"containment": rec.clone().with_time_left(OffsetDateTime::now_utc())});
            self.journal.timeline(inc, author, &text, data);
        }
    }
}

/// "Containment of pixel-7 (aa:bb:..)" or "Blackholing bad.example (203.0.113.7)".
fn doing(rec: &Record) -> String {
    if rec.is_blackhole() {
        format!("Blackholing {}", rec.who())
    } else {
        format!("Containment of {}", rec.who())
    }
}

impl ContainService {
    /// What may never be blackholed now: fixed ranges, Cloudflare's unless
    /// allowed, resolvers, NTP servers, upstreams and the never list (names
    /// resolved and reused for [`GUARD_MINUTES`]), and the gateway's WAN side.
    pub fn guard(&self, snap: &Snapshot, now: OffsetDateTime) -> Guard {
        let mut g = {
            let mut cached = self.guard.lock().unwrap_or_else(|p| p.into_inner());
            match cached.as_ref() {
                Some((t, g)) if now >= *t && now - *t < Duration::minutes(GUARD_MINUTES) => {
                    g.clone()
                }
                _ => {
                    let g = self.named_guard();
                    *cached = Some((now, g.clone()));
                    g
                }
            }
        };
        for d in snap
            .devices
            .iter()
            .filter(|d| d.kind == DeviceKind::Gateway)
        {
            for a in &d.wan {
                g.add(a, "the gateway's WAN address or its next hop", &|_| {
                    Vec::new()
                });
            }
        }
        g
    }

    fn named_guard(&self) -> Guard {
        let s = &self.settings;
        let mut g = Guard::new(s.allow_cloudflare);
        let resolve = |n: &str| (self.resolver)(n);
        let system = std::fs::read_to_string("/etc/resolv.conf")
            .map(|t| blackhole::system_resolvers(&t))
            .unwrap_or_default();
        for r in s.resolvers.iter().chain(system.iter()) {
            g.add(r, "a DNS resolver the estate uses", &resolve);
        }
        for n in &s.ntp_servers {
            g.add(n, "an NTP server the estate uses", &resolve);
        }
        for (host, why) in self.journal.upstream_hosts() {
            g.add(&host, &why, &resolve);
        }
        for n in &s.never_blackhole {
            g.add(n, "on unifi.never_blackhole", &resolve);
        }
        for n in &s.protected_ips {
            g.add(n, "on unifi.protected_ips", &resolve);
        }
        for n in &s.self_ips {
            g.add(n, "this server", &resolve);
        }
        g
    }

    /// The target's canonical form, domain and networks; a domain is resolved now.
    fn resolve_target(&self, target: &str) -> Result<Resolved> {
        match blackhole::parse_spec(target).map_err(ContainError::Invalid)? {
            Spec::Net(n) => Ok(Resolved {
                target: blackhole::show(&n),
                domain: None,
                nets: vec![n],
                wide: blackhole::is_wide(&n),
            }),
            Spec::Domain(d) => {
                let mut nets: Vec<IpNet> =
                    (self.resolver)(&d).into_iter().map(IpNet::from).collect();
                nets.sort();
                nets.dedup();
                if nets.is_empty() {
                    return Err(ContainError::Invalid(format!(
                        "{d} does not resolve to any address, so there is nothing to blackhole"
                    )));
                }
                Ok(Resolved {
                    target: d.clone(),
                    domain: Some(d),
                    nets,
                    wide: false,
                })
            }
        }
    }

    /// Why a resolved target may not be blackholed, or none.
    fn refusal(&self, r: &Resolved, wide_ok: bool, guard: &Guard) -> Option<String> {
        if r.wide && !wide_ok {
            return Some(format!(
                "{} is wider than /{} (IPv4) or /{} (IPv6): blackholing it needs the wide flag",
                r.target,
                blackhole::WIDE_V4,
                blackhole::WIDE_V6
            ));
        }
        r.nets.iter().find_map(|n| {
            guard.check(n).map(|why| match &r.domain {
                Some(d) => format!("{d} resolves to {}; {why}", blackhole::show(n)),
                None => why,
            })
        })
    }

    /// An open blackhole that already covers part of the target.
    fn open_overlap(&self, r: &Resolved) -> Result<Option<Record>> {
        let open = store::open_blackholes(&self.db())?;
        Ok(open.into_iter().find(|o| {
            (r.domain.is_some() && o.domain == r.domain)
                || o.addresses.iter().filter_map(|a| blackhole::parse_spec(a).ok()).any(|s| {
                    matches!(s, Spec::Net(n) if r.nets.iter().any(|m| blackhole::overlaps(&n, m)))
                })
        }))
    }

    /// Whether a target may be blackholed, with its addresses and how many
    /// internal hosts talked to it in the last 24 hours. Changes nothing.
    pub fn check_blackhole(
        &self,
        target: &str,
        wide: bool,
        now: OffsetDateTime,
    ) -> Result<BlackholeCheck> {
        let api = self.api()?;
        let r = self.resolve_target(target)?;
        let snap = self.snapshot(now, false)?;
        let guard = self.guard(&snap, now);
        // The reason leaves the wide flag out: the dialog asks for it separately.
        let reason = api
            .blackhole_unsupported()
            .or_else(|| self.refusal(&r, true, &guard));
        let addresses: Vec<String> = r.nets.iter().map(blackhole::show).collect();
        let (peers, peers_error) = match self.journal.peers(&addresses, now) {
            Ok(p) => (Some(p), None),
            Err(e) => (None, Some(e)),
        };
        let open = self.open_overlap(&r)?.map(|o| o.with_time_left(now));
        Ok(BlackholeCheck {
            target: r.target,
            domain: r.domain,
            addresses,
            wide: r.wide,
            wide_required: r.wide && !wide,
            allowed: reason.is_none() && open.is_none() && !(r.wide && !wide),
            reason,
            peers,
            peers_error,
            open,
        })
    }

    fn request_blackhole(
        &self,
        req: Request,
        minutes: u32,
        incident_id: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<Outcome> {
        let api = self.api()?.clone();
        if let Some(why) = api.blackhole_unsupported() {
            return Err(ContainError::Invalid(why));
        }
        let target = req
            .target
            .clone()
            .or_else(|| req.ip.clone())
            .ok_or_else(|| {
                ContainError::Invalid("name the address, network or domain to blackhole".into())
            })?;
        let r = self.resolve_target(&target)?;
        let snap = self.snapshot(now, true)?;
        let guard = self.guard(&snap, now);
        if let Some(why) = self.refusal(&r, req.wide, &guard) {
            if !req.dry_run {
                self.journal.audit(
                    &req.by,
                    "contain.refused",
                    &r.target,
                    &format!("blackhole {} refused: {why}", r.target),
                );
            }
            return Err(ContainError::Protected(why));
        }
        if let Some(open) = self.open_overlap(&r)? {
            return Err(ContainError::Conflict(format!(
                "{} overlaps {}, which already has a {} blackhole (id {})",
                r.target,
                open.who(),
                open.state.as_str(),
                open.id
            )));
        }
        let addresses: Vec<String> = r.nets.iter().map(blackhole::show).collect();
        let peers = self.journal.peers(&addresses, now).ok();
        let rec = Record {
            id: Uuid::now_v7(),
            mac: String::new(),
            ip: None,
            label: r.target.clone(),
            action: Kind::Blackhole,
            state: State::Pending,
            minutes,
            reason: req.reason.clone().unwrap_or_default().trim().to_owned(),
            alert_id: req.alert_id,
            incident_id,
            source: req.source.clone(),
            run_id: req.run_id.clone(),
            requested_by: req.by.clone(),
            approved_by: None,
            created: now,
            started: None,
            expires: None,
            ended: None,
            ended_by: None,
            end_reason: None,
            last_error: None,
            quarantine_ip: None,
            seconds_left: None,
            prior: None,
            target: Some(r.target.clone()),
            domain: r.domain.clone(),
            addresses: addresses.clone(),
            wide: r.wide,
            peers: peers.as_ref().map(|p| p.hosts as i64),
        };
        let would = json!({
            "action": "blackhole", "target": r.target, "domain": r.domain,
            "addresses": addresses, "wide": r.wide, "minutes": minutes,
            "incident_id": incident_id, "alert_id": req.alert_id, "peers": peers,
        });
        self.submit(rec, &req, would, now)
    }

    /// Sets the blackhole lists of the families `addresses` touch to the
    /// active blackholes' addresses, leaving out `skip`'s.
    fn sync_lists(
        &self,
        api: &dyn UnifiApi,
        addresses: &[String],
        skip: Option<Uuid>,
        by: &str,
    ) -> std::result::Result<(), UnifiError> {
        let nets = |list: &[String]| -> Vec<IpNet> {
            list.iter()
                .filter_map(|a| match blackhole::parse_spec(a) {
                    Ok(Spec::Net(n)) => Some(n),
                    _ => None,
                })
                .collect()
        };
        let mine = nets(addresses);
        let mut families: Vec<Family> = mine.iter().map(Family::of).collect();
        families.sort();
        families.dedup();
        let all = store::blackholed_addresses(&self.db(), skip)
            .map_err(|e| UnifiError::Bad(format!("reading the blackholes: {e}")))?;
        let members = nets(&all);
        for f in families {
            let of: Vec<IpNet> = members
                .iter()
                .copied()
                .filter(|n| Family::of(n) == f)
                .collect();
            let done = api.set_blackhole(f, &of)?;
            if done.created_list || !done.created_policies.is_empty() {
                self.journal.audit(
                    by,
                    "contain.blackhole_setup",
                    &f.list_name(),
                    &format!(
                        "{}the {} drop policies: {}",
                        if done.created_list {
                            format!("Made the UniFi address list {} and ", f.list_name())
                        } else {
                            "Made ".into()
                        },
                        f.tag(),
                        if done.created_policies.is_empty() {
                            "none new".into()
                        } else {
                            done.created_policies.join(", ")
                        }
                    ),
                );
            }
        }
        Ok(())
    }

    /// Releases the active blackhole of an address, network or domain.
    pub fn release_blackhole(
        &self,
        target: &str,
        by: &str,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Record> {
        let want = match blackhole::parse_spec(target).map_err(ContainError::Invalid)? {
            Spec::Net(n) => blackhole::show(&n),
            Spec::Domain(d) => d,
        };
        let open = store::open_blackholes(&self.db())?
            .into_iter()
            .filter(|r| r.state == State::Active)
            .find(|r| {
                r.target.as_deref() == Some(want.as_str())
                    || r.domain.as_deref() == Some(want.as_str())
                    || r.addresses.contains(&want)
            })
            .ok_or_else(|| ContainError::NotFound(format!("an active blackhole of {want}")))?;
        self.release(open.id, by, reason, now)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct TickReport {
    pub expired: usize,
    pub failed: usize,
    pub lapsed: usize,
}
