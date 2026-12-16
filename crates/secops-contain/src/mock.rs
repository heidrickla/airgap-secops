//! A stand-in for the UniFi Network application, for tests: plain HTTP on
//! 127.0.0.1, one connection at a time, the classic API paths this crate
//! calls, an API key or a local user (cookie plus CSRF token), and a record of
//! every request. It holds a small site: a UDM Pro, a switch, an access point,
//! three networks (one for quarantine) and four clients. The values are fake.
//!
//! It also answers the Integration API (`/proxy/network/integration/v1/`) for
//! blackholing: sites, firewall zones (Internal, Hotspot, External, Gateway),
//! firewall policies with their per-zone-pair ordering, and traffic matching
//! lists, with the API key only, as UniFi does.

use crate::unifi::{Credentials, UnifiConfig};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

pub const KEY: &str = "fake-unifi-api-key-for-tests";
pub const USER: &str = "airgap-secops-test";
pub const PASSWORD: &str = "fake-unifi-password";
const TOKEN: &str = "fake-session-token";
const CSRF: &str = "fake-csrf-token";
const SITE: &str = "/proxy/network/api/s/default/";

pub const GATEWAY_MAC: &str = "74:ac:b9:00:00:01";
pub const SWITCH_MAC: &str = "74:ac:b9:00:00:02";
pub const AP_MAC: &str = "74:ac:b9:00:00:03";
/// A phone on Wi-Fi, IoT network, 10.0.20.50.
pub const PHONE_MAC: &str = "aa:bb:cc:00:00:01";
/// A TV on switch port 7, IoT network, 10.0.20.51.
pub const TV_MAC: &str = "aa:bb:cc:00:00:02";
/// A plug UniFi knows but that is not connected.
pub const PLUG_MAC: &str = "aa:bb:cc:00:00:03";
/// The secops server itself, LAN, 10.0.10.61.
pub const SOC_MAC: &str = "00:50:56:bd:00:61";
pub const QUARANTINE_NET: &str = "net-quarantine";
const V1: &str = "/proxy/network/integration/v1/";
pub const SITE_ID: &str = "88f7af54-98f8-306a-a1c7-c9349722b1f6";
pub const ZONE_INTERNAL: &str = "zone-internal";
pub const ZONE_HOTSPOT: &str = "zone-hotspot";
pub const ZONE_EXTERNAL: &str = "zone-external";
pub const ZONE_GATEWAY: &str = "zone-gateway";
/// An admin's own policy, Internal to External; blackholing must leave it alone.
pub const USER_POLICY: &str = "policy-user-allow-vpn";
pub const SYSTEM_POLICY: &str = "policy-system-allow-internet";
/// The gateway's WAN address and next hop in the sample.
pub const WAN_IP: &str = "198.51.100.2";
pub const WAN_GATEWAY: &str = "198.51.100.1";

/// One request as the stand-in saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub api_key: Option<String>,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub body: Value,
}

#[derive(Debug, Default)]
pub struct MockState {
    pub api_key: Option<String>,
    pub login: Option<(String, String)>,
    pub online: Vec<Value>,
    pub users: Vec<Value>,
    pub devices: Vec<Value>,
    pub networks: Vec<Value>,
    pub seen: Vec<Seen>,
    /// A request whose path contains the text gets this status and an error.
    pub fail: Option<(String, u16)>,
    /// The next site call answers 401, as an expired session does.
    pub expire_session: bool,
    pub logins: u32,
    pub zones: Vec<Value>,
    pub policies: Vec<Value>,
    /// (source zone, destination zone) to (before, after) the system policies.
    pub ordering: BTreeMap<(String, String), (Vec<String>, Vec<String>)>,
    pub lists: Vec<Value>,
    pub next_id: u32,
}

impl MockState {
    fn sample(&mut self) {
        self.devices = vec![
            json!({"mac": GATEWAY_MAC, "type": "udm", "model": "UDMPRO", "name": "UDM Pro", "ip": "10.0.10.1",
                   "wan1": {"ip": WAN_IP, "gateway": WAN_GATEWAY, "up": true}}),
            json!({"mac": SWITCH_MAC, "type": "usw", "model": "USL24P", "name": "Rack switch", "ip": "10.0.10.2"}),
            json!({"mac": AP_MAC, "type": "uap", "model": "U6PRO", "name": "U6 Pro - Office", "ip": "10.0.10.3"}),
        ];
        self.networks = vec![
            json!({"_id": "net-lan", "name": "LAN", "ip_subnet": "10.0.10.1/24"}),
            json!({"_id": "net-iot", "name": "IoT", "ip_subnet": "10.0.20.1/24"}),
            json!({"_id": QUARANTINE_NET, "name": "Quarantine", "ip_subnet": "10.99.0.1/24"}),
        ];
        self.online = vec![
            json!({"_id": "u-phone", "mac": PHONE_MAC, "ip": "10.0.20.50", "hostname": "pixel-7", "oui": "Google",
                   "is_wired": false, "ap_mac": AP_MAC, "essid": "FBI", "network": "IoT", "network_id": "net-iot",
                   "last_seen": 1_765_000_000}),
            json!({"_id": "u-tv", "mac": TV_MAC, "ip": "10.0.20.51", "hostname": "living-room-tv", "oui": "Samsung",
                   "is_wired": true, "sw_mac": SWITCH_MAC, "sw_port": 7, "network": "IoT", "network_id": "net-iot",
                   "last_seen": 1_765_000_000}),
            json!({"_id": "u-soc", "mac": SOC_MAC, "ip": "10.0.10.61", "hostname": "soc", "is_wired": true,
                   "sw_mac": SWITCH_MAC, "sw_port": 1, "network": "LAN", "network_id": "net-lan",
                   "last_seen": 1_765_000_000}),
        ];
        self.users = vec![
            json!({"_id": "u-phone", "mac": PHONE_MAC, "name": "Guest phone", "network_id": "net-iot",
                   "use_fixedip": true, "fixed_ip": "10.0.20.50"}),
            json!({"_id": "u-tv", "mac": TV_MAC, "network_id": "net-iot"}),
            json!({"_id": "u-soc", "mac": SOC_MAC, "name": "soc", "use_fixedip": true, "fixed_ip": "10.0.10.61"}),
            json!({"_id": "u-plug", "mac": PLUG_MAC, "hostname": "plug", "network_id": "net-iot", "last_seen": 1_700_000_000}),
        ];
        let zone = |id: &str, name: &str, origin: &str| json!({"id": id, "name": name, "networkIds": [], "metadata": {"origin": origin}});
        self.zones = vec![
            zone(ZONE_INTERNAL, "Internal", "SYSTEM_DEFINED"),
            zone(ZONE_HOTSPOT, "Hotspot", "SYSTEM_DEFINED"),
            zone(ZONE_EXTERNAL, "External", "SYSTEM_DEFINED"),
            zone(ZONE_GATEWAY, "Gateway", "SYSTEM_DEFINED"),
        ];
        self.policies = vec![
            json!({"id": SYSTEM_POLICY, "name": "Allow Internet Traffic Outbound", "enabled": true,
                   "action": {"type": "ALLOW"}, "index": 30000, "loggingEnabled": false,
                   "source": {"zoneId": ZONE_INTERNAL}, "destination": {"zoneId": ZONE_EXTERNAL},
                   "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "metadata": {"origin": "SYSTEM_DEFINED"}}),
            json!({"id": USER_POLICY, "name": "Allow office VPN", "enabled": true,
                   "action": {"type": "ALLOW"}, "index": 10000, "loggingEnabled": false,
                   "source": {"zoneId": ZONE_INTERNAL}, "destination": {"zoneId": ZONE_EXTERNAL,
                     "trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": {"type": "IP_ADDRESSES",
                       "matchOpposite": false, "items": [{"type": "IP_ADDRESS", "value": "203.0.113.200"}]}}},
                   "ipProtocolScope": {"ipVersion": "IPV4"}, "metadata": {"origin": "USER_DEFINED"}}),
        ];
        self.ordering.insert(
            (ZONE_INTERNAL.into(), ZONE_EXTERNAL.into()),
            (vec![USER_POLICY.into()], vec![]),
        );
    }

    /// The values in a traffic matching list, by name.
    pub fn list_members(&self, name: &str) -> Option<Vec<String>> {
        self.lists.iter().find(|l| l["name"] == name).map(|l| {
            l["items"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|i| i["value"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    pub fn policy(&self, name: &str) -> Option<&Value> {
        self.policies.iter().find(|p| p["name"] == name)
    }

    /// Integration API requests so far, as (method, path without the query),
    /// the path after `/v1/sites/<id>/`.
    pub fn v1_calls(&self) -> Vec<(String, String)> {
        self.seen
            .iter()
            .filter_map(|s| {
                let rest = s.path.strip_prefix(V1)?;
                let rest = rest.split('?').next().unwrap_or(rest);
                let rest = rest
                    .strip_prefix(&format!("sites/{SITE_ID}/"))
                    .unwrap_or(rest);
                Some((s.method.clone(), rest.to_owned()))
            })
            .collect()
    }

    /// The policy ids of a zone pair, before then after the system-defined ones.
    pub fn order(&self, src: &str, dst: &str) -> (Vec<String>, Vec<String>) {
        self.ordering
            .get(&(src.to_owned(), dst.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn user(&self, mac: &str) -> Option<&Value> {
        self.users.iter().find(|u| u["mac"] == mac)
    }

    pub fn is_blocked(&self, mac: &str) -> bool {
        self.user(mac).is_some_and(|u| u["blocked"] == true)
    }

    /// The `cmd/stamgr` commands so far, as (cmd, mac).
    pub fn commands(&self) -> Vec<(String, String)> {
        self.seen
            .iter()
            .filter(|s| s.path.ends_with("cmd/stamgr"))
            .map(|s| {
                (
                    s.body["cmd"].as_str().unwrap_or("").to_owned(),
                    s.body["mac"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect()
    }
}

pub struct MockUnifi {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockUnifi {
    /// A console that accepts the API key [`KEY`].
    pub fn with_key() -> Self {
        Self::start(|s| s.api_key = Some(KEY.into()))
    }

    /// A console that accepts the local user [`USER`] / [`PASSWORD`].
    pub fn with_login() -> Self {
        Self::start(|s| s.login = Some((USER.into(), PASSWORD.into())))
    }

    fn start(setup: impl FnOnce(&mut MockState)) -> Self {
        let mut st = MockState::default();
        st.sample();
        setup(&mut st);
        let state = Arc::new(Mutex::new(st));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the UniFi stand-in");
        let addr = listener.local_addr().expect("local address");
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (stop.clone(), state.clone());
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if s.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(c) = conn {
                    let _ = serve(c, &st);
                }
            }
        });
        MockUnifi {
            addr,
            state,
            stop,
            thread: Some(thread),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn state(&self) -> MutexGuard<'_, MockState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A client configuration with the credentials this console accepts.
    pub fn config(&self) -> UnifiConfig {
        let credentials = if self.state().login.is_some() {
            Credentials::Login {
                username: USER.into(),
                password: PASSWORD.into(),
            }
        } else {
            Credentials::ApiKey(KEY.into())
        };
        UnifiConfig {
            base_url: self.url(),
            site: "default".into(),
            credentials,
            ca_pem: None,
            pin_sha256: None,
            timeout: Duration::from_secs(5),
        }
    }
}

impl Drop for MockUnifi {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the accept loop so it sees the stop flag.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    }
}

fn serve(mut c: TcpStream, state: &Mutex<MockState>) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut r = BufReader::new(c.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();
    let mut len = 0usize;
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_owned();
            if k == "content-length" {
                len = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let header = |k: &str| headers.iter().find(|h| h.0 == k).map(|h| h.1.clone());
    let seen = Seen {
        method: method.clone(),
        path: path.clone(),
        api_key: header("x-api-key"),
        cookie: header("cookie"),
        csrf: header("x-csrf-token"),
        body: body.clone(),
    };
    let (code, extra, out) = {
        let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
        st.seen.push(seen.clone());
        route(&mut st, &seen)
    };
    let text = out.to_string();
    let mut resp = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        reason(code),
        text.len()
    );
    for (k, v) in extra {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(&text);
    c.write_all(resp.as_bytes())?;
    c.flush()
}

type Reply = (u16, Vec<(&'static str, String)>, Value);

fn ok(data: Vec<Value>) -> Reply {
    (200, vec![], json!({"meta": {"rc": "ok"}, "data": data}))
}

fn err(code: u16, msg: &str) -> Reply {
    (
        code,
        vec![],
        json!({"meta": {"rc": "error", "msg": msg}, "data": []}),
    )
}

fn route(st: &mut MockState, s: &Seen) -> Reply {
    if let Some((needle, code)) = &st.fail
        && s.path.contains(needle.as_str())
    {
        return err(*code, "api.err.Injected");
    }
    if let Some(rest) = s.path.strip_prefix(V1) {
        return v1(st, s, rest);
    }
    if s.path == "/api/auth/login" && s.method == "POST" {
        let good = st.login.as_ref().is_some_and(|(u, p)| {
            s.body["username"] == u.as_str() && s.body["password"] == p.as_str()
        });
        if !good {
            return (401, vec![], json!({"error": "invalid credentials"}));
        }
        st.logins += 1;
        return (
            200,
            vec![
                (
                    "Set-Cookie",
                    format!("TOKEN={TOKEN}; path=/; secure; HttpOnly"),
                ),
                ("X-CSRF-Token", CSRF.to_owned()),
            ],
            json!({"username": USER}),
        );
    }
    let Some(rest) = s.path.strip_prefix(SITE) else {
        return err(404, "api.err.NotFound");
    };
    // Authentication, the way UniFi OS checks it.
    if let Some(k) = &st.api_key {
        if s.api_key.as_deref() != Some(k.as_str()) {
            return err(401, "api.err.LoginRequired");
        }
    } else {
        let has = s
            .cookie
            .as_deref()
            .is_some_and(|c| c.contains(&format!("TOKEN={TOKEN}")));
        if !has || st.expire_session {
            st.expire_session = false;
            return err(401, "api.err.LoginRequired");
        }
        if s.method != "GET" && s.csrf.as_deref() != Some(CSRF) {
            return err(403, "api.err.InvalidCsrfToken");
        }
    }
    match (s.method.as_str(), rest) {
        ("GET", "stat/sta") => ok(st.online.clone()),
        ("GET", "rest/user") => ok(st.users.clone()),
        ("GET", "stat/device") => ok(st.devices.clone()),
        ("GET", "rest/networkconf") => ok(st.networks.clone()),
        ("GET", r) if r.starts_with("stat/user/") => {
            let mac = &r["stat/user/".len()..];
            match st.user(mac) {
                Some(u) => ok(vec![u.clone()]),
                None => err(400, "api.err.UnknownUser"),
            }
        }
        ("POST", "cmd/stamgr") => {
            let mac = s.body["mac"].as_str().unwrap_or("").to_owned();
            let known = st.user(&mac).is_some() || st.online.iter().any(|o| o["mac"] == mac);
            if !known {
                return err(400, "api.err.UnknownStation");
            }
            if st.user(&mac).is_none() {
                st.users
                    .push(json!({"_id": format!("u-{mac}"), "mac": mac}));
            }
            let user = st
                .users
                .iter_mut()
                .find(|u| u["mac"] == mac.as_str())
                .expect("added above");
            match s.body["cmd"].as_str() {
                Some("block-sta") => {
                    user["blocked"] = json!(true);
                    // UniFi keeps what it last saw of a client that drops off.
                    let seen = st.online.iter().find(|o| o["mac"] == mac.as_str()).cloned();
                    let user = st
                        .users
                        .iter_mut()
                        .find(|u| u["mac"] == mac.as_str())
                        .expect("added above");
                    if let (Some(seen), Some(obj)) = (seen, user.as_object_mut()) {
                        obj.insert("last_ip".into(), seen["ip"].clone());
                        for k in ["hostname", "oui", "is_wired", "last_seen"] {
                            obj.entry(k).or_insert(seen[k].clone());
                        }
                    }
                    st.online.retain(|o| o["mac"] != mac.as_str());
                }
                Some("unblock-sta") => user["blocked"] = json!(false),
                Some("kick-sta") => {}
                _ => return err(400, "api.err.UnknownCommand"),
            }
            ok(vec![])
        }
        ("PUT", r) if r.starts_with("rest/user/") => {
            let id = &r["rest/user/".len()..];
            let Some(u) = st.users.iter_mut().find(|u| u["_id"] == id) else {
                return err(400, "api.err.IdInvalid");
            };
            if let (Some(obj), Some(changes)) = (u.as_object_mut(), s.body.as_object()) {
                for (k, v) in changes {
                    obj.insert(k.clone(), v.clone());
                }
            }
            ok(vec![u.clone()])
        }
        _ => err(404, "api.err.NotFound"),
    }
}

fn v1_err(code: u16, msg: &str) -> Reply {
    (
        code,
        vec![],
        json!({"statusCode": code, "statusName": reason(code).to_ascii_uppercase().replace(' ', "_"), "message": msg}),
    )
}

fn page(items: &[Value], query: &str) -> Reply {
    let param = |k: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
            .and_then(|v| v.parse::<usize>().ok())
    };
    let offset = param("offset").unwrap_or(0);
    let limit = param("limit").unwrap_or(25).min(200);
    let data: Vec<Value> = items.iter().skip(offset).take(limit).cloned().collect();
    (
        200,
        vec![],
        json!({"offset": offset, "limit": limit, "count": data.len(), "totalCount": items.len(), "data": data}),
    )
}

/// Checks a traffic matching list body the way UniFi's schema does.
fn valid_list(b: &Value) -> Result<(), String> {
    let v6 = match b["type"].as_str() {
        Some("IPV4_ADDRESSES") => false,
        Some("IPV6_ADDRESSES") => true,
        other => return Err(format!("unsupported list type {other:?}")),
    };
    if b["name"].as_str().is_none_or(str::is_empty) {
        return Err("name is required".into());
    }
    let items = b["items"].as_array().ok_or("items is required")?;
    if items.is_empty() {
        return Err("items must have at least 1 element".into());
    }
    for i in items {
        let value = i["value"].as_str().unwrap_or("");
        let ok = match i["type"].as_str() {
            Some("IP_ADDRESS") => value
                .parse::<std::net::IpAddr>()
                .is_ok_and(|a| a.is_ipv6() == v6),
            Some("SUBNET") => value
                .parse::<ipnet::IpNet>()
                .is_ok_and(|n| matches!(n, ipnet::IpNet::V6(_)) == v6),
            _ => false,
        };
        if !ok {
            return Err(format!("invalid item {i}"));
        }
    }
    Ok(())
}

fn v1(st: &mut MockState, s: &Seen, rest: &str) -> Reply {
    if st
        .api_key
        .as_deref()
        .is_none_or(|k| s.api_key.as_deref() != Some(k))
    {
        return v1_err(401, "Missing Credentials");
    }
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    if path == "sites" && s.method == "GET" {
        let sites = [json!({"id": SITE_ID, "internalReference": "default", "name": "Default"})];
        return page(&sites, query);
    }
    let Some(site_rest) = path.strip_prefix(&format!("sites/{SITE_ID}/")) else {
        return v1_err(404, "site not found");
    };
    let parts: Vec<&str> = site_rest.split('/').collect();
    let id = |st: &mut MockState, prefix: &str| {
        st.next_id += 1;
        format!("{prefix}-{:04}", st.next_id)
    };
    match (s.method.as_str(), parts.as_slice()) {
        ("GET", ["firewall", "zones"]) => page(&st.zones, query),
        ("GET", ["firewall", "policies"]) => page(&st.policies, query),
        ("POST", ["firewall", "policies"]) => {
            let b = &s.body;
            let src = b["source"]["zoneId"].as_str().unwrap_or("").to_owned();
            let dst = b["destination"]["zoneId"].as_str().unwrap_or("").to_owned();
            let zone_ok = |z: &str| st.zones.iter().any(|x| x["id"] == z);
            let required = b["name"].is_string()
                && b["enabled"].is_boolean()
                && b["loggingEnabled"].is_boolean()
                && b["action"]["type"].is_string()
                && b["ipProtocolScope"]["ipVersion"].is_string();
            if !required || !zone_ok(&src) || !zone_ok(&dst) {
                return v1_err(400, "invalid firewall policy");
            }
            for side in ["source", "destination"] {
                let f = &b[side]["trafficFilter"]["ipAddressFilter"];
                if f["type"] == "TRAFFIC_MATCHING_LIST"
                    && (!f["matchOpposite"].is_boolean()
                        || !st
                            .lists
                            .iter()
                            .any(|l| l["id"] == f["trafficMatchingListId"]))
                {
                    return v1_err(400, "unknown traffic matching list");
                }
            }
            let pid = id(st, "policy");
            let mut p = b.clone();
            p["id"] = json!(pid);
            p["index"] = json!(20000 + st.next_id);
            p["metadata"] = json!({"origin": "USER_DEFINED"});
            st.policies.push(p.clone());
            // UniFi adds a new policy at the bottom of its zone pair.
            st.ordering.entry((src, dst)).or_default().1.push(pid);
            (200, vec![], p)
        }
        ("GET" | "PUT", ["firewall", "policies", "ordering"]) => {
            let param = |k: &str| {
                query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
                    .unwrap_or("")
                    .to_owned()
            };
            let key = (
                param("sourceFirewallZoneId"),
                param("destinationFirewallZoneId"),
            );
            if s.method == "PUT" {
                let ids = |k: &str| -> Vec<String> {
                    s.body["orderedFirewallPolicyIds"][k]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let (before, after) = (ids("beforeSystemDefined"), ids("afterSystemDefined"));
                let cur = st.ordering.get(&key).cloned().unwrap_or_default();
                let mut want: Vec<String> = cur.0.iter().chain(cur.1.iter()).cloned().collect();
                let mut got: Vec<String> = before.iter().chain(after.iter()).cloned().collect();
                want.sort();
                got.sort();
                if want != got {
                    return v1_err(
                        400,
                        "the ordering must name every user-defined policy of the zone pair once",
                    );
                }
                st.ordering.insert(key.clone(), (before, after));
            }
            let (before, after) = st.ordering.get(&key).cloned().unwrap_or_default();
            (
                200,
                vec![],
                json!({"orderedFirewallPolicyIds": {"beforeSystemDefined": before, "afterSystemDefined": after}}),
            )
        }
        ("PUT" | "PATCH" | "DELETE", ["firewall", "policies", _]) => (200, vec![], json!({})),
        ("GET", ["traffic-matching-lists"]) => page(&st.lists, query),
        ("POST", ["traffic-matching-lists"]) => {
            if let Err(e) = valid_list(&s.body) {
                return v1_err(400, &e);
            }
            let lid = id(st, "list");
            let mut l = s.body.clone();
            l["id"] = json!(lid);
            st.lists.push(l.clone());
            (200, vec![], l)
        }
        ("GET" | "PUT" | "DELETE", ["traffic-matching-lists", lid]) => {
            let Some(pos) = st.lists.iter().position(|l| l["id"] == *lid) else {
                return v1_err(404, "traffic matching list not found");
            };
            match s.method.as_str() {
                "GET" => (200, vec![], st.lists[pos].clone()),
                "DELETE" => {
                    st.lists.remove(pos);
                    (200, vec![], json!({}))
                }
                _ => {
                    if let Err(e) = valid_list(&s.body) {
                        return v1_err(400, &e);
                    }
                    let mut l = s.body.clone();
                    l["id"] = json!(lid);
                    st.lists[pos] = l.clone();
                    (200, vec![], l)
                }
            }
        }
        _ => v1_err(404, "not found"),
    }
}
