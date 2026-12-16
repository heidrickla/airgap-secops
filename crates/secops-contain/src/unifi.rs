//! A client for the UniFi Network application on a UniFi OS console (UDM,
//! Network 11.x), through its classic API under `/proxy/network/api/s/<site>/`:
//! `stat/sta` (connected clients), `rest/user` (every known client, blocked
//! ones included), `stat/device` (gateway, switches, access points),
//! `rest/networkconf` (networks), `cmd/stamgr` (`block-sta`, `unblock-sta`,
//! `kick-sta`), `stat/user/<mac>` and `rest/user/<id>` (fixed IP and network
//! override, for quarantine).
//!
//! Blackholing uses the Integration API under `/proxy/network/integration/v1/`
//! (Network 9.x and later, zone-based firewall): the site's firewall zones,
//! traffic matching lists and firewall policies with their ordering. That API
//! takes an API key only; a session login gets "Missing Credentials".
//!
//! It signs in with a local API key (`X-API-KEY`) or a local user
//! (`POST /api/auth/login`, then the session cookie and `X-CSRF-Token`). The
//! blocking HTTP client is built on first use, so call it from a blocking
//! thread. Nothing here logs a secret: errors carry the path and UniFi's message.

use crate::blackhole::{Family, NAME, list_item};
use crate::normalize_mac;
use ipnet::IpNet;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum UnifiError {
    #[error("UniFi is unreachable: {0}")]
    Unreachable(String),
    #[error("UniFi refused the credentials: {0}")]
    Auth(String),
    #[error("UniFi refused the request: {0}")]
    Api(String),
    #[error("UniFi answered something unexpected: {0}")]
    Bad(String),
}

/// How the client signs in. The values never reach a log or an error.
#[derive(Clone)]
pub enum Credentials {
    ApiKey(String),
    Login { username: String, password: String },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::ApiKey(k) => write!(f, "ApiKey(<{} bytes>)", k.len()),
            Credentials::Login { username, .. } => write!(f, "Login({username}, <password>)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UnifiConfig {
    /// `https://10.0.10.1`, without a trailing slash.
    pub base_url: String,
    pub site: String,
    pub credentials: Credentials,
    /// PEM CA to trust besides the built-in roots.
    pub ca_pem: Option<Vec<u8>>,
    /// SHA-256 of the console's certificate; replaces CA checking when set.
    pub pin_sha256: Option<[u8; 32]>,
    pub timeout: Duration,
}

/// Where a client is attached: an access point (with its SSID) or a switch port.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Uplink {
    /// `ap` or `switch`.
    pub kind: String,
    pub mac: String,
    pub name: Option<String>,
    pub port: Option<u32>,
    pub ssid: Option<String>,
}

/// A UniFi client: a phone, a TV, a plug, a VM's NIC.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnifiClient {
    pub mac: String,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    /// The name an admin gave it in UniFi.
    pub name: Option<String>,
    /// Vendor from the MAC prefix, as UniFi has it.
    pub oui: Option<String>,
    pub network: Option<String>,
    pub network_id: Option<String>,
    pub wired: bool,
    pub uplink: Option<Uplink>,
    /// Unix seconds.
    pub last_seen: Option<i64>,
    /// Connected now (listed by `stat/sta`).
    pub online: bool,
    pub blocked: bool,
    /// Its reservation, when it has one.
    pub fixed_ip: Option<String>,
}

impl UnifiClient {
    /// The best name to show: the admin's, the hostname, else the MAC.
    pub fn label(&self) -> String {
        self.name
            .clone()
            .or_else(|| self.hostname.clone())
            .unwrap_or_else(|| self.mac.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Gateway,
    Switch,
    AccessPoint,
    Other,
}

impl DeviceKind {
    /// From `stat/device`'s `type`: `ugw`, `udm`, `uxg` are gateways (a UDM is
    /// a gateway with a switch and controller inside), `usw` switches, `uap`
    /// access points.
    pub fn from_type(t: &str) -> Self {
        match t {
            "ugw" | "udm" | "uxg" | "ucg" => DeviceKind::Gateway,
            "usw" => DeviceKind::Switch,
            "uap" => DeviceKind::AccessPoint,
            _ => DeviceKind::Other,
        }
    }

    pub fn noun(&self) -> &'static str {
        match self {
            DeviceKind::Gateway => "the gateway",
            DeviceKind::Switch => "a switch",
            DeviceKind::AccessPoint => "an access point",
            DeviceKind::Other => "a UniFi device",
        }
    }
}

/// An adopted UniFi device.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnifiDevice {
    pub mac: String,
    pub ip: Option<String>,
    pub name: Option<String>,
    pub model: Option<String>,
    pub kind: DeviceKind,
    /// A gateway's WAN addresses and their next hops (`wan1`, `wan2`, `uplink`).
    pub wan: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnifiNetwork {
    pub id: String,
    pub name: String,
    /// The gateway's address on it, from `ip_subnet` (`10.0.10.1/24`).
    pub gateway: Option<String>,
    pub subnet: Option<String>,
}

/// Everything listings and protection need, read in one go.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Snapshot {
    pub clients: Vec<UnifiClient>,
    pub devices: Vec<UnifiDevice>,
    pub networks: Vec<UnifiNetwork>,
}

impl Snapshot {
    pub fn client(&self, mac: &str) -> Option<&UnifiClient> {
        self.clients.iter().find(|c| c.mac == mac)
    }

    /// The client holding an address now, preferring a connected one.
    pub fn client_by_ip(&self, ip: &str) -> Option<&UnifiClient> {
        let mut hits: Vec<&UnifiClient> = self
            .clients
            .iter()
            .filter(|c| c.ip.as_deref() == Some(ip))
            .collect();
        hits.sort_by_key(|c| (!c.online, std::cmp::Reverse(c.last_seen)));
        hits.first().copied()
    }

    pub fn network_name(&self, id: &str) -> Option<&str> {
        self.networks
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.name.as_str())
    }
}

/// What the containment service needs from UniFi. [`UnifiHttp`] is the real
/// one; tests use the mock server or a fake.
pub trait UnifiApi: Send + Sync {
    fn snapshot(&self) -> Result<Snapshot, UnifiError>;
    /// `cmd/stamgr` with `block-sta`, `unblock-sta` or `kick-sta`.
    fn stamgr(&self, cmd: &str, mac: &str) -> Result<(), UnifiError>;
    /// The client's user record (`stat/user/<mac>`), `_id` included.
    fn user(&self, mac: &str) -> Result<Value, UnifiError>;
    /// Changes fields of a user record (`PUT rest/user/<id>`).
    fn put_user(&self, id: &str, body: &Value) -> Result<(), UnifiError>;
    /// Why this client cannot blackhole, or none when it can.
    fn blackhole_unsupported(&self) -> Option<String> {
        Some("this UniFi client cannot blackhole addresses".into())
    }
    /// Makes the family's secops blackhole list hold exactly `members` (never
    /// empty: the documentation placeholder is always one), creating the
    /// list and its drop policies on first use and adopting them by name
    /// after that. No other firewall policy is changed.
    fn set_blackhole(
        &self,
        family: Family,
        members: &[IpNet],
    ) -> Result<BlackholeSync, UnifiError> {
        let _ = (family, members);
        Err(UnifiError::Api(
            self.blackhole_unsupported().unwrap_or_default(),
        ))
    }
}

/// What one blackhole list update did.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct BlackholeSync {
    pub list_id: String,
    /// The list was made by this call.
    pub created_list: bool,
    /// Policies made by this call, by name.
    pub created_policies: Vec<String>,
    /// Every secops blackhole policy of the family, by name.
    pub policies: Vec<String>,
    pub members: Vec<String>,
}

/// What blackholing remembers between calls; cleared after any error.
#[derive(Debug, Clone, Default)]
struct V1Cache {
    site_id: Option<String>,
    /// Families whose list and policies were found or made.
    ready: BTreeMap<Family, (String, Vec<String>)>,
}

#[derive(Clone, Default)]
struct Session {
    cookie: String,
    csrf: Option<String>,
}

pub struct UnifiHttp {
    cfg: UnifiConfig,
    http: OnceLock<Result<reqwest::blocking::Client, String>>,
    session: Mutex<Option<Session>>,
    v1: Mutex<V1Cache>,
}

impl UnifiHttp {
    pub fn new(mut cfg: UnifiConfig) -> Self {
        cfg.base_url = cfg.base_url.trim_end_matches('/').to_owned();
        UnifiHttp {
            cfg,
            http: OnceLock::new(),
            session: Mutex::new(None),
            v1: Mutex::new(V1Cache::default()),
        }
    }

    fn http(&self) -> Result<&reqwest::blocking::Client, UnifiError> {
        self.http
            .get_or_init(|| build_http(&self.cfg))
            .as_ref()
            .map_err(|e| UnifiError::Unreachable(e.clone()))
    }

    fn site_url(&self, path: &str) -> String {
        format!(
            "{}/proxy/network/api/s/{}/{}",
            self.cfg.base_url,
            self.cfg.site,
            path.trim_start_matches('/')
        )
    }

    fn login(&self) -> Result<Session, UnifiError> {
        let Credentials::Login { username, password } = &self.cfg.credentials else {
            return Ok(Session::default());
        };
        let url = format!("{}/api/auth/login", self.cfg.base_url);
        let resp = self
            .http()?
            .post(&url)
            .json(&json!({"username": username, "password": password, "rememberMe": false}))
            .send()
            .map_err(|e| UnifiError::Unreachable(format!("{url}: {}", without_url(&e))))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(UnifiError::Auth(format!("sign-in answered {status}")));
        }
        let cookie = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .map(str::trim)
            .filter(|kv| kv.contains('='))
            .collect::<Vec<_>>()
            .join("; ");
        if cookie.is_empty() {
            return Err(UnifiError::Auth("sign-in set no session cookie".into()));
        }
        let csrf = ["x-updated-csrf-token", "x-csrf-token"]
            .iter()
            .find_map(|h| resp.headers().get(*h)?.to_str().ok().map(str::to_owned));
        Ok(Session { cookie, csrf })
    }

    /// One call to the site API; signs in when needed and once more after a 401.
    fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Vec<Value>, UnifiError> {
        let mut retried = false;
        loop {
            let session = {
                let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                if s.is_none() {
                    *s = Some(self.login()?);
                }
                s.clone().unwrap_or_default()
            };
            let url = self.site_url(path);
            let mut req = self.http()?.request(method.clone(), &url);
            match &self.cfg.credentials {
                Credentials::ApiKey(k) => req = req.header("X-API-KEY", k),
                Credentials::Login { .. } => {
                    req = req.header(reqwest::header::COOKIE, &session.cookie);
                    if let Some(c) = &session.csrf {
                        req = req.header("X-CSRF-Token", c);
                    }
                }
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req
                .send()
                .map_err(|e| UnifiError::Unreachable(format!("{path}: {}", without_url(&e))))?;
            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED
                && !retried
                && matches!(self.cfg.credentials, Credentials::Login { .. })
            {
                // The session expired: sign in again once.
                *self.session.lock().unwrap_or_else(|p| p.into_inner()) = None;
                retried = true;
                continue;
            }
            let text = resp.text().unwrap_or_default();
            let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let msg = parsed["meta"]["msg"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| status.to_string());
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                return Err(UnifiError::Auth(format!("{path}: {msg}")));
            }
            if !status.is_success() || parsed["meta"]["rc"].as_str() == Some("error") {
                return Err(UnifiError::Api(format!("{path}: {msg}")));
            }
            return match parsed.get("data") {
                Some(Value::Array(a)) => Ok(a.clone()),
                _ => Err(UnifiError::Bad(format!("{path}: no data list"))),
            };
        }
    }
}

/// Zones that are not internal: traffic from the internet, and the gateway itself.
const OUTSIDE_ZONES: [&str; 2] = ["external", "gateway"];

impl UnifiHttp {
    /// One Integration API call. API key only.
    fn v1(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, UnifiError> {
        let Credentials::ApiKey(key) = &self.cfg.credentials else {
            return Err(UnifiError::Auth(
                "blackholing needs unifi.api_key_file: UniFi's Integration API takes API keys only"
                    .into(),
            ));
        };
        let url = format!(
            "{}/proxy/network/integration/v1/{}",
            self.cfg.base_url,
            path.trim_start_matches('/')
        );
        let shown = path.split('?').next().unwrap_or(path);
        let mut req = self
            .http()?
            .request(method, &url)
            .header("X-API-KEY", key)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .map_err(|e| UnifiError::Unreachable(format!("{shown}: {}", without_url(&e))))?;
        let status = resp.status();
        let text = resp.text().unwrap_or_default();
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let msg = parsed["message"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| status.to_string());
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(UnifiError::Auth(format!("{shown}: {msg}")));
        }
        if !status.is_success() {
            return Err(UnifiError::Api(format!("{shown}: {msg}")));
        }
        Ok(parsed)
    }

    /// Every item of a paged Integration API list.
    fn v1_all(&self, path: &str) -> Result<Vec<Value>, UnifiError> {
        let mut out = Vec::new();
        let sep = if path.contains('?') { '&' } else { '?' };
        loop {
            let page = self.v1(
                reqwest::Method::GET,
                &format!("{path}{sep}offset={}&limit=200", out.len()),
                None,
            )?;
            let data = page["data"]
                .as_array()
                .ok_or_else(|| UnifiError::Bad(format!("{path}: no data list")))?;
            let total = page["totalCount"].as_u64().unwrap_or(0) as usize;
            out.extend(data.iter().cloned());
            if data.is_empty() || out.len() >= total || out.len() >= 10_000 {
                return Ok(out);
            }
        }
    }

    /// The site's Integration API id: the site whose `internalReference` (the
    /// classic name, `default`) or name is `unifi.site`.
    fn site_id(&self) -> Result<String, UnifiError> {
        if let Some(id) = self
            .v1
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .site_id
            .clone()
        {
            return Ok(id);
        }
        let sites = self.v1_all("sites")?;
        let found = sites
            .iter()
            .find(|s| s["internalReference"] == self.cfg.site.as_str())
            .or_else(|| {
                sites.iter().find(|s| {
                    s["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(&self.cfg.site))
                })
            })
            .and_then(|s| text(s, "id"))
            .ok_or_else(|| UnifiError::Api(format!("UniFi has no site {:?}", self.cfg.site)))?;
        safe_id(&found)?;
        self.v1.lock().unwrap_or_else(|p| p.into_inner()).site_id = Some(found.clone());
        Ok(found)
    }

    fn sync_blackhole(
        &self,
        family: Family,
        members: &[IpNet],
    ) -> Result<BlackholeSync, UnifiError> {
        let site = self.site_id()?;
        let list_type = match family {
            Family::V4 => "IPV4_ADDRESSES",
            Family::V6 => "IPV6_ADDRESSES",
        };
        let name = family.list_name();
        let mut items: Vec<Value> = vec![json!({"type": "IP_ADDRESS",
            "value": family.placeholder().split('/').next().unwrap_or_default()})];
        let mut shown = Vec::new();
        for m in members.iter().filter(|m| Family::of(m) == family) {
            items.push(list_item(m));
            shown.push(crate::blackhole::show(m));
        }
        let body = json!({"type": list_type, "name": name, "items": items});
        let mut out = BlackholeSync {
            members: shown,
            ..BlackholeSync::default()
        };
        let cached = self
            .v1
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ready
            .get(&family)
            .cloned();
        if let Some((list_id, policies)) = cached {
            self.v1(
                reqwest::Method::PUT,
                &format!("sites/{site}/traffic-matching-lists/{list_id}"),
                Some(&body),
            )?;
            out.list_id = list_id;
            out.policies = policies;
            return Ok(out);
        }
        // First use: find or make the list, then the policies that reference it.
        let lists = self.v1_all(&format!("sites/{site}/traffic-matching-lists"))?;
        let existing = lists
            .iter()
            .find(|l| l["name"] == name.as_str() && l["type"] == list_type)
            .and_then(|l| text(l, "id"));
        out.list_id = match existing {
            Some(id) => {
                safe_id(&id)?;
                self.v1(
                    reqwest::Method::PUT,
                    &format!("sites/{site}/traffic-matching-lists/{id}"),
                    Some(&body),
                )?;
                id
            }
            None => {
                let made = self.v1(
                    reqwest::Method::POST,
                    &format!("sites/{site}/traffic-matching-lists"),
                    Some(&body),
                )?;
                out.created_list = true;
                let id = text(&made, "id").ok_or_else(|| {
                    UnifiError::Bad("the new traffic matching list has no id".into())
                })?;
                safe_id(&id)?;
                id
            }
        };
        let (policies, created) = self.ensure_policies(&site, family, &out.list_id)?;
        out.policies = policies;
        out.created_policies = created;
        self.v1
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ready
            .insert(family, (out.list_id.clone(), out.policies.clone()));
        Ok(out)
    }

    /// The drop policies for one family: every internal zone to the list
    /// (External), and the list into every internal zone and the gateway.
    /// A zone-based policy holds one zone pair, so "both directions" is a
    /// fixed set of policies; their number does not grow with the members.
    /// Each is put first in its zone pair, ahead of the allow rules.
    fn ensure_policies(
        &self,
        site: &str,
        family: Family,
        list_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), UnifiError> {
        let zones = self.v1_all(&format!("sites/{site}/firewall/zones"))?;
        let zone =
            |v: &Value| -> Option<(String, String)> { Some((text(v, "id")?, text(v, "name")?)) };
        let all: Vec<(String, String)> = zones.iter().filter_map(zone).collect();
        let find = |n: &str| {
            all.iter()
                .find(|(_, name)| name.eq_ignore_ascii_case(n))
                .cloned()
        };
        let external = find("External").ok_or_else(|| {
            UnifiError::Api(
                "UniFi has no External firewall zone (is the zone-based firewall on?)".into(),
            )
        })?;
        let gateway = find("Gateway");
        let internal: Vec<(String, String)> = all
            .iter()
            .filter(|(_, n)| !OUTSIDE_ZONES.contains(&n.to_ascii_lowercase().as_str()))
            .cloned()
            .collect();
        // (name, source zone, destination zone, the list is the destination)
        let mut want: Vec<(String, String, String, bool)> = Vec::new();
        for (id, n) in &internal {
            want.push((
                format!("{NAME} {} {n} to External", family.tag()),
                id.clone(),
                external.0.clone(),
                true,
            ));
        }
        for (id, n) in internal.iter().chain(gateway.iter()) {
            want.push((
                format!("{NAME} {} External to {n}", family.tag()),
                external.0.clone(),
                id.clone(),
                false,
            ));
        }
        let have = self.v1_all(&format!("sites/{site}/firewall/policies"))?;
        let filter = json!({"type": "IP_ADDRESS", "ipAddressFilter": {
            "type": "TRAFFIC_MATCHING_LIST", "trafficMatchingListId": list_id, "matchOpposite": false}});
        let mut names = Vec::new();
        let mut created = Vec::new();
        for (name, src, dst, list_is_dst) in want {
            let id = match have
                .iter()
                .find(|p| p["name"] == name.as_str())
                .and_then(|p| text(p, "id"))
            {
                Some(id) => id,
                None => {
                    let (sf, df) = if list_is_dst {
                        (
                            json!({"zoneId": src}),
                            json!({"zoneId": dst, "trafficFilter": filter}),
                        )
                    } else {
                        (
                            json!({"zoneId": src, "trafficFilter": filter}),
                            json!({"zoneId": dst}),
                        )
                    };
                    let body = json!({
                        "name": name,
                        "description": "Managed by airgap-secops: drops traffic to and from blackholed addresses. Its address list changes; do not edit.",
                        "enabled": true,
                        "action": {"type": "BLOCK"},
                        "source": sf,
                        "destination": df,
                        "ipProtocolScope": {"ipVersion": match family { Family::V4 => "IPV4", Family::V6 => "IPV6" }},
                        "loggingEnabled": true,
                    });
                    let made = self.v1(
                        reqwest::Method::POST,
                        &format!("sites/{site}/firewall/policies"),
                        Some(&body),
                    )?;
                    created.push(name.clone());
                    text(&made, "id").ok_or_else(|| {
                        UnifiError::Bad("the new firewall policy has no id".into())
                    })?
                }
            };
            safe_id(&id)?;
            self.put_first(site, &src, &dst, &id)?;
            names.push(name);
        }
        Ok((names, created))
    }

    /// Puts a policy first among the user-defined policies of its zone pair.
    /// The others keep their order; nothing else about them changes.
    fn put_first(&self, site: &str, src: &str, dst: &str, id: &str) -> Result<(), UnifiError> {
        safe_id(src)?;
        safe_id(dst)?;
        let path = format!(
            "sites/{site}/firewall/policies/ordering?sourceFirewallZoneId={src}&destinationFirewallZoneId={dst}"
        );
        let cur = self.v1(reqwest::Method::GET, &path, None)?;
        let ids = |k: &str| -> Vec<String> {
            cur["orderedFirewallPolicyIds"][k]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let before = ids("beforeSystemDefined");
        let after = ids("afterSystemDefined");
        if before.first().map(String::as_str) == Some(id) {
            return Ok(());
        }
        let mut new_before = vec![id.to_owned()];
        new_before.extend(before.into_iter().filter(|x| x != id));
        let new_after: Vec<String> = after.into_iter().filter(|x| x != id).collect();
        self.v1(
            reqwest::Method::PUT,
            &path,
            Some(&json!({"orderedFirewallPolicyIds": {
                "beforeSystemDefined": new_before, "afterSystemDefined": new_after}})),
        )?;
        Ok(())
    }
}

/// Ids go into URL paths: letters, digits and dashes only.
fn safe_id(id: &str) -> Result<(), UnifiError> {
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(UnifiError::Bad(format!("{id:?} is not a UniFi id")));
    }
    Ok(())
}

/// A reqwest error's text without the URL it may carry.
fn without_url(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), "");
    }
    s.trim().trim_end_matches(':').trim().to_owned()
}

fn build_http(cfg: &UnifiConfig) -> Result<reqwest::blocking::Client, String> {
    let mut b = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(cfg.timeout)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(pin) = cfg.pin_sha256 {
        b = b.use_preconfigured_tls(pinned_tls(pin)?);
    } else if let Some(pem) = &cfg.ca_pem {
        let ca = reqwest::Certificate::from_pem(pem).map_err(|e| format!("unifi.ca_file: {e}"))?;
        b = b.add_root_certificate(ca);
    }
    b.build().map_err(|e| e.to_string())
}

/// Accepts exactly the certificate whose SHA-256 is pinned; signatures are
/// still checked, so the peer must hold that certificate's key.
#[derive(Debug)]
pub struct PinVerifier {
    sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(sha256: [u8; 32]) -> Self {
        PinVerifier {
            sha256,
            provider: ring_provider(),
        }
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if got == self.sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "the UniFi certificate is {}, not the pinned unifi.tls_sha256",
                hex::encode(got)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// ring, as the rest of the workspace and reqwest use it (see main.rs).
#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn pinned_tls(pin: [u8; 32]) -> Result<rustls::ClientConfig, String> {
    Ok(rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier::new(pin)))
        .with_no_client_auth())
}

impl UnifiApi for UnifiHttp {
    fn snapshot(&self) -> Result<Snapshot, UnifiError> {
        let devices: Vec<UnifiDevice> = self
            .call(reqwest::Method::GET, "stat/device", None)?
            .iter()
            .filter_map(parse_device)
            .collect();
        let networks: Vec<UnifiNetwork> = self
            .call(reqwest::Method::GET, "rest/networkconf", None)?
            .iter()
            .filter_map(parse_network)
            .collect();
        let online = self.call(reqwest::Method::GET, "stat/sta", None)?;
        let known = self.call(reqwest::Method::GET, "rest/user", None)?;
        let clients = merge_clients(&online, &known, &devices, &networks);
        Ok(Snapshot {
            clients,
            devices,
            networks,
        })
    }

    fn stamgr(&self, cmd: &str, mac: &str) -> Result<(), UnifiError> {
        self.call(
            reqwest::Method::POST,
            "cmd/stamgr",
            Some(&json!({"cmd": cmd, "mac": mac})),
        )
        .map(|_| ())
    }

    fn user(&self, mac: &str) -> Result<Value, UnifiError> {
        self.call(reqwest::Method::GET, &format!("stat/user/{mac}"), None)?
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::Api(format!("UniFi has no client {mac}")))
    }

    fn put_user(&self, id: &str, body: &Value) -> Result<(), UnifiError> {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(UnifiError::Bad(format!("{id:?} is not a UniFi id")));
        }
        self.call(reqwest::Method::PUT, &format!("rest/user/{id}"), Some(body))
            .map(|_| ())
    }

    fn blackhole_unsupported(&self) -> Option<String> {
        match self.cfg.credentials {
            Credentials::ApiKey(_) => None,
            Credentials::Login { .. } => Some(
                "blackholing needs unifi.api_key_file: UniFi's Integration API takes API keys only"
                    .into(),
            ),
        }
    }

    fn set_blackhole(
        &self,
        family: Family,
        members: &[IpNet],
    ) -> Result<BlackholeSync, UnifiError> {
        let r = self.sync_blackhole(family, members);
        if r.is_err() {
            // A list or policy may have been removed by hand: look again next time.
            *self.v1.lock().unwrap_or_else(|p| p.into_inner()) = V1Cache::default();
        }
        r
    }
}

fn text(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        _ => None,
    }
}

pub fn parse_device(v: &Value) -> Option<UnifiDevice> {
    Some(UnifiDevice {
        mac: normalize_mac(&text(v, "mac")?)?,
        ip: text(v, "ip"),
        name: text(v, "name"),
        model: text(v, "model"),
        kind: DeviceKind::from_type(&text(v, "type").unwrap_or_default()),
        wan: wan_addresses(v),
    })
}

/// A gateway's WAN addresses and next hops, from `wan1`, `wan2` and `uplink`.
fn wan_addresses(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for port in ["wan1", "wan2", "uplink"] {
        let p = &v[port];
        for k in ["ip", "gateway", "gateway_ip"] {
            if let Some(a) = text(p, k).filter(|a| a.parse::<std::net::IpAddr>().is_ok()) {
                out.push(a);
            }
        }
        if let Some(list) = p["ipv6"].as_array() {
            out.extend(
                list.iter()
                    .filter_map(Value::as_str)
                    .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
                    .map(str::to_owned),
            );
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn parse_network(v: &Value) -> Option<UnifiNetwork> {
    let subnet = text(v, "ip_subnet");
    Some(UnifiNetwork {
        id: text(v, "_id")?,
        name: text(v, "name").unwrap_or_default(),
        gateway: subnet
            .as_deref()
            .and_then(|s| s.split('/').next())
            .map(str::to_owned),
        subnet,
    })
}

fn uplink(v: &Value, wired: bool, devices: &[UnifiDevice]) -> Option<Uplink> {
    let name_of = |mac: &str| {
        devices
            .iter()
            .find(|d| d.mac == mac)
            .and_then(|d| d.name.clone())
    };
    if !wired && let Some(ap) = text(v, "ap_mac").and_then(|m| normalize_mac(&m)) {
        return Some(Uplink {
            kind: "ap".into(),
            name: name_of(&ap),
            mac: ap,
            port: None,
            ssid: text(v, "essid"),
        });
    }
    let sw = text(v, "sw_mac")
        .or_else(|| text(v, "last_uplink_mac"))
        .and_then(|m| normalize_mac(&m))?;
    Some(Uplink {
        kind: "switch".into(),
        name: name_of(&sw).or_else(|| text(v, "last_uplink_name")),
        port: v
            .get("sw_port")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok()),
        mac: sw,
        ssid: None,
    })
}

/// Connected clients from `stat/sta` joined with every known client from
/// `rest/user`, one per MAC: a blocked client is disconnected, so only the
/// known list still has it.
pub fn merge_clients(
    online: &[Value],
    known: &[Value],
    devices: &[UnifiDevice],
    networks: &[UnifiNetwork],
) -> Vec<UnifiClient> {
    let mut out: BTreeMap<String, UnifiClient> = BTreeMap::new();
    let net_name = |id: &Option<String>| {
        id.as_deref()
            .and_then(|i| networks.iter().find(|n| n.id == i))
            .map(|n| n.name.clone())
    };
    for (v, is_online) in online
        .iter()
        .map(|v| (v, true))
        .chain(known.iter().map(|v| (v, false)))
    {
        let Some(mac) = text(v, "mac").and_then(|m| normalize_mac(&m)) else {
            continue;
        };
        let wired = v.get("is_wired").and_then(Value::as_bool).unwrap_or(false);
        let network_id = text(v, "network_id");
        let c = UnifiClient {
            ip: text(v, "ip").or_else(|| text(v, "last_ip")),
            hostname: text(v, "hostname"),
            name: text(v, "name"),
            oui: text(v, "oui"),
            network: text(v, "network").or_else(|| net_name(&network_id)),
            network_id,
            wired,
            uplink: if is_online {
                uplink(v, wired, devices)
            } else {
                None
            },
            last_seen: v.get("last_seen").and_then(Value::as_i64),
            online: is_online,
            blocked: v.get("blocked").and_then(Value::as_bool).unwrap_or(false),
            fixed_ip: if v.get("use_fixedip").and_then(Value::as_bool) == Some(true) {
                text(v, "fixed_ip")
            } else {
                None
            },
            mac: mac.clone(),
        };
        match out.get_mut(&mac) {
            None => {
                out.insert(mac, c);
            }
            Some(have) => {
                // The connected record wins; the known one fills its gaps.
                have.blocked |= c.blocked;
                have.name = have.name.take().or(c.name);
                have.hostname = have.hostname.take().or(c.hostname);
                have.oui = have.oui.take().or(c.oui);
                have.fixed_ip = have.fixed_ip.take().or(c.fixed_ip);
                have.ip = have.ip.take().or(c.ip);
                have.network = have.network.take().or(c.network);
                have.network_id = have.network_id.take().or(c.network_id);
                have.last_seen = have.last_seen.max(c.last_seen);
            }
        }
    }
    let mut v: Vec<UnifiClient> = out.into_values().collect();
    v.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then(b.last_seen.cmp(&a.last_seen))
            .then(a.mac.cmp(&b.mac))
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn devices() -> Vec<UnifiDevice> {
        [
            json!({"mac": "74:AC:B9:00:00:01", "type": "udm", "name": "UDM Pro", "ip": "10.0.10.1"}),
            json!({"mac": "74:ac:b9:00:00:02", "type": "usw", "name": "Rack switch"}),
            json!({"mac": "74:ac:b9:00:00:03", "type": "uap", "name": "U6 Pro - Office"}),
            json!({"type": "uap"}),
        ]
        .iter()
        .filter_map(parse_device)
        .collect()
    }

    #[test]
    fn devices_and_networks_parse_with_their_kind_and_gateway() {
        let d = devices();
        assert_eq!(d.len(), 3, "a device without a MAC is skipped");
        assert_eq!(d[0].mac, "74:ac:b9:00:00:01");
        assert_eq!(d[0].kind, DeviceKind::Gateway);
        assert_eq!(d[1].kind, DeviceKind::Switch);
        assert_eq!(d[2].kind, DeviceKind::AccessPoint);
        let n = parse_network(&json!({"_id": "n1", "name": "IoT", "ip_subnet": "10.0.20.1/24"}))
            .unwrap();
        assert_eq!(n.gateway.as_deref(), Some("10.0.20.1"));
        assert!(parse_network(&json!({"name": "x"})).is_none());
    }

    #[test]
    fn clients_merge_online_and_known_with_uplinks() {
        let nets = vec![UnifiNetwork {
            id: "n-iot".into(),
            name: "IoT".into(),
            gateway: None,
            subnet: None,
        }];
        let online = vec![
            json!({"mac": "AA:BB:CC:00:00:01", "ip": "10.0.20.50", "hostname": "pixel-7", "is_wired": false,
                   "ap_mac": "74:ac:b9:00:00:03", "essid": "FBI", "network": "IoT", "network_id": "n-iot", "last_seen": 1000}),
            json!({"mac": "aa:bb:cc:00:00:02", "ip": "10.0.20.51", "is_wired": true,
                   "sw_mac": "74:ac:b9:00:00:02", "sw_port": 7, "last_seen": 900}),
        ];
        let known = vec![
            json!({"_id": "u1", "mac": "aa:bb:cc:00:00:01", "name": "Alice phone", "use_fixedip": true, "fixed_ip": "10.0.20.50"}),
            json!({"_id": "u3", "mac": "aa:bb:cc:00:00:03", "hostname": "plug", "blocked": true, "network_id": "n-iot", "last_seen": 10}),
            json!({"_id": "u4", "mac": "zz"}),
        ];
        let c = merge_clients(&online, &known, &devices(), &nets);
        assert_eq!(c.len(), 3);
        let phone = &c[0];
        assert_eq!(phone.mac, "aa:bb:cc:00:00:01");
        assert!(phone.online && !phone.blocked);
        assert_eq!(phone.label(), "Alice phone");
        assert_eq!(phone.fixed_ip.as_deref(), Some("10.0.20.50"));
        let up = phone.uplink.as_ref().unwrap();
        assert_eq!(
            (up.kind.as_str(), up.name.as_deref(), up.ssid.as_deref()),
            ("ap", Some("U6 Pro - Office"), Some("FBI"))
        );
        let tv = &c[1];
        let up = tv.uplink.as_ref().unwrap();
        assert_eq!(
            (up.kind.as_str(), up.name.as_deref(), up.port),
            ("switch", Some("Rack switch"), Some(7))
        );
        let plug = &c[2];
        assert!(!plug.online && plug.blocked && plug.uplink.is_none());
        assert_eq!(plug.network.as_deref(), Some("IoT"));
    }

    #[test]
    fn snapshot_finds_clients_by_address_preferring_connected_ones() {
        let mk = |mac: &str, online: bool, seen: i64| UnifiClient {
            mac: mac.into(),
            ip: Some("10.0.0.9".into()),
            hostname: None,
            name: None,
            oui: None,
            network: None,
            network_id: None,
            wired: false,
            uplink: None,
            last_seen: Some(seen),
            online,
            blocked: false,
            fixed_ip: None,
        };
        let s = Snapshot {
            clients: vec![mk("a", false, 50), mk("b", true, 10), mk("c", false, 60)],
            ..Snapshot::default()
        };
        assert_eq!(s.client_by_ip("10.0.0.9").unwrap().mac, "b");
        assert!(s.client_by_ip("10.0.0.1").is_none());
    }

    #[test]
    fn credentials_debug_hides_the_secret() {
        let k = format!("{:?}", Credentials::ApiKey("fake-key-123".into()));
        assert!(!k.contains("fake-key-123") && k.contains("12 bytes"));
        let l = format!(
            "{:?}",
            Credentials::Login {
                username: "svc".into(),
                password: "fake-pass".into()
            }
        );
        assert!(!l.contains("fake-pass"));
    }

    #[test]
    fn the_pin_accepts_only_the_pinned_certificate() {
        let a = rcgen::generate_simple_self_signed(vec!["unifi.local".into()]).unwrap();
        let b = rcgen::generate_simple_self_signed(vec!["unifi.local".into()]).unwrap();
        let der_a = a.cert.der().clone();
        let pin: [u8; 32] = Sha256::digest(der_a.as_ref()).into();
        let v = PinVerifier::new(pin);
        let name = ServerName::try_from("10.0.10.1").unwrap();
        assert!(
            v.verify_server_cert(&der_a, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        let err = v
            .verify_server_cert(b.cert.der(), &[], &name, &[], UnixTime::now())
            .unwrap_err();
        assert!(err.to_string().contains("pinned"), "{err}");
        assert!(!v.supported_verify_schemes().is_empty());
        pinned_tls(pin).unwrap();
    }
}
