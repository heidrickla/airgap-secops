//! Network containment's place in the server: the service built from
//! `[unifi]`, its journal (audit log, incident timelines, alert and playbook
//! run lookups), the expiry timer, and the asset link between the network
//! sensor's inventory and UniFi's clients.

use crate::app::App;
use crate::config::Config;
use crate::db;
use anyhow::Context;
use secops_case::{Caller, EntryKind};
use secops_contain::{
    AssetRef, ContainService, Credentials, Journal, Peers, Protected, UnifiApi, UnifiConfig,
    UnifiHttp, read_secret_file,
};
use secops_core::{QueryEngine, TimeRange};
use serde_json::Value;
use std::net::{IpAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

/// Builds the service. With `[unifi]` off it still lists past containments
/// but every action answers that containment is off.
pub fn build(
    cfg: &Config,
    db_path: &Path,
    app: Arc<OnceLock<Weak<App>>>,
) -> anyhow::Result<Arc<ContainService>> {
    let s = &cfg.unifi;
    let journal = Arc::new(AppJournal { app });
    let (api, controller): (Option<Arc<dyn UnifiApi>>, Option<IpAddr>) = if s.enabled {
        let credentials = match (&s.api_key_file, &s.username, &s.password_file) {
            (Some(k), _, _) => Credentials::ApiKey(
                read_secret_file(k, "UniFi API key").map_err(anyhow::Error::msg)?,
            ),
            (None, Some(u), Some(p)) => Credentials::Login {
                username: u.clone(),
                password: read_secret_file(p, "UniFi password").map_err(anyhow::Error::msg)?,
            },
            _ => anyhow::bail!("unifi needs api_key_file, or username with password_file"),
        };
        let ca_pem = s
            .ca_file
            .as_ref()
            .map(|p| std::fs::read(p).with_context(|| format!("reading {}", p.display())))
            .transpose()?;
        let api = UnifiHttp::new(UnifiConfig {
            base_url: s.url.clone(),
            site: s.site.clone(),
            credentials,
            ca_pem,
            pin_sha256: s
                .tls_sha256
                .as_deref()
                .and_then(secops_contain::settings::parse_pin),
            timeout: Duration::from_secs(s.timeout_seconds),
        });
        (Some(Arc::new(api)), controller_ip(&s.url))
    } else {
        (None, None)
    };
    let mut own: Vec<IpAddr> = controller.and_then(source_ip).into_iter().collect();
    if !cfg.web.bind.ip().is_unspecified() {
        own.push(cfg.web.bind.ip());
    }
    let base = Protected::from_settings(s, &own, controller);
    let svc = ContainService::new(db::open(db_path)?, s.clone(), api, journal, base)
        .map_err(|e| anyhow::anyhow!("containment: {e}"))?;
    Ok(Arc::new(svc))
}

/// The console's address, from the URL (a name is looked up once, at start).
fn controller_ip(url: &str) -> Option<IpAddr> {
    let u = reqwest_free_host(url)?;
    if let Ok(ip) = u.parse::<IpAddr>() {
        return Some(ip);
    }
    (u.as_str(), 443)
        .to_socket_addrs()
        .ok()?
        .next()
        .map(|a| a.ip())
}

/// The host part of `https://host:port/...`, brackets removed.
fn reqwest_free_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let hostport = rest.split('/').next()?;
    let host = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
    };
    (!host.is_empty()).then(|| host.to_owned())
}

/// The address this server reaches the console from. Connecting a UDP socket
/// only picks a route; nothing is sent.
fn source_ip(to: IpAddr) -> Option<IpAddr> {
    let bind = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let s = UdpSocket::bind(bind).ok()?;
    s.connect((to, 443)).ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// Every 30 seconds: lift what is due, lapse what nobody answered.
pub fn tick(app: &App) {
    match app.contain.tick(OffsetDateTime::now_utc()) {
        Ok(r) if r.expired + r.failed + r.lapsed > 0 => tracing::info!(
            expired = r.expired,
            failed = r.failed,
            lapsed = r.lapsed,
            "containment timer"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "containment timer failed"),
    }
}

/// The `unifi` connector row, so playbooks can name it and admins can switch
/// containment from playbooks off on the connectors page.
pub fn install_connector(conn: &rusqlite::Connection, cfg: &Config) -> anyhow::Result<()> {
    if secops_playbook::get_connector(conn, "unifi").is_err() {
        secops_playbook::put_connector(
            conn,
            &secops_playbook::Connector {
                name: "unifi".into(),
                kind: secops_playbook::ConnectorKind::Unifi,
                base_url: if cfg.unifi.url.is_empty() {
                    "unifi".into()
                } else {
                    cfg.unifi.url.clone()
                },
                secret_ref: None,
            },
        )?;
    }
    Ok(())
}

/// The asset inventory's entries in the shape the join takes.
pub fn asset_refs(app: &App, now: OffsetDateTime) -> Vec<AssetRef> {
    app.ndr
        .assets("", false, 20_000, now)
        .into_iter()
        .map(|a| AssetRef {
            id: a.id,
            mac: a.mac,
            ip: a.ip,
            ips: a.ips,
            vendor: a.vendor,
            hostname: a.hostname,
        })
        .collect()
}

/// The service's view of the server. It is built before the App, so it
/// reaches the App through a slot filled at start.
struct AppJournal {
    app: Arc<OnceLock<Weak<App>>>,
}

impl AppJournal {
    fn app(&self) -> Option<Arc<App>> {
        self.app.get().and_then(Weak::upgrade)
    }
}

impl Journal for AppJournal {
    fn audit(&self, user: &str, action: &str, target: &str, detail: &str) {
        if let Some(app) = self.app() {
            app.audit(user, action, target, detail);
        }
    }

    fn alert_incident(&self, alert: Uuid) -> Result<Option<Uuid>, String> {
        let app = self.app().ok_or("the server is not running")?;
        let a = secops_case::get_alert(&app.db(), alert, &Caller::system())
            .map_err(|e| e.to_string())?;
        Ok(a.incident_id)
    }

    fn incident_exists(&self, id: Uuid) -> bool {
        self.app().is_some_and(|app| {
            secops_case::get_incident(&app.db(), id, &Caller::system(), OffsetDateTime::now_utc())
                .is_ok()
        })
    }

    fn timeline(&self, incident: Uuid, author: &str, text: &str, data: Value) {
        let Some(app) = self.app() else { return };
        let conn = app.db();
        let r = db::retry_case(|| {
            secops_case::add_entry(
                &conn,
                incident,
                author,
                EntryKind::Action,
                text,
                data.clone(),
                OffsetDateTime::now_utc(),
            )
        });
        if let Err(e) = r {
            tracing::warn!(error = %e, %incident, "containment not put on the timeline");
        }
    }

    fn run_approval(&self, run_id: &str) -> Option<String> {
        let app = self.app()?;
        let out: String = app
            .db()
            .query_row(
                "SELECT output FROM pb_steps WHERE run_id = ?1 AND kind = 'approve'
                 AND status = 'approved' ORDER BY seq DESC LIMIT 1",
                [run_id],
                |r| r.get(0),
            )
            .ok()?;
        let v: Value = serde_json::from_str(&out).ok()?;
        v["by"].as_str().map(str::to_owned)
    }

    /// Intel feed hosts, the intel proxy, the Graylog host, the alert mail
    /// relay and playbook connectors' hosts.
    fn upstream_hosts(&self) -> Vec<(String, String)> {
        let Some(app) = self.app() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(feeds) = app.intel.subscriptions() {
            for f in feeds {
                if let Some(h) = reqwest_free_host(&f.url) {
                    out.push((h, format!("the intel feed host of {}", f.title)));
                }
            }
        }
        if let Some(h) = app.cfg.intel.proxy.as_deref().and_then(reqwest_free_host) {
            out.push((h, "the intel feed proxy".into()));
        }
        if let Some(h) = app
            .cfg
            .graylog
            .as_ref()
            .and_then(|g| reqwest_free_host(&g.url))
        {
            out.push((h, "the Graylog host".into()));
        }
        if let Some(smtp) = app.cfg.notify.smtp.as_ref() {
            out.push((
                smtp.host.trim().to_ascii_lowercase(),
                "the alert mail relay".into(),
            ));
        }
        if let Ok(list) = secops_playbook::list_connectors(&app.db()) {
            for c in list {
                if let Some(h) = reqwest_free_host(&c.base_url) {
                    out.push((h, format!("the host of playbook connector {}", c.name)));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn peers(&self, nets: &[String], now: OffsetDateTime) -> Result<Peers, String> {
        let app = self.app().ok_or("the server is not running")?;
        peers(app.query.as_ref(), nets, now)
    }
}

/// Internal hosts in the connection and flow records of the last 24 hours
/// that talked to any of `nets`, either way round.
pub fn peers(q: &dyn QueryEngine, nets: &[String], now: OffsetDateTime) -> Result<Peers, String> {
    if nets.is_empty() {
        return Ok(Peers::default());
    }
    let quoted: Vec<String> = nets
        .iter()
        .filter(|n| {
            n.chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
        })
        .map(|n| format!("\"{n}\""))
        .collect();
    if quoted.len() != nets.len() {
        return Err("not an address list".into());
    }
    let matches = |field: &str| {
        quoted
            .iter()
            .map(|n| format!("cidrmatch({n}, {field})"))
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    let range = TimeRange {
        from: now - time::Duration::hours(24),
        to: now,
    };
    let mut hosts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for (far, near) in [("dst_ip", "src_ip"), ("src_ip", "dst_ip")] {
        let query = format!(
            "{} | where {} | stats count by {near}",
            crate::api::network::CONN_SEARCH,
            matches(far)
        );
        let res = q.run(&query, range, 10_000).map_err(|e| e.to_string())?;
        for row in res.rows {
            let Some(ip) = row.get(near).and_then(Value::as_str) else {
                continue;
            };
            if !internal(ip) {
                continue;
            }
            let n = row.get("count").and_then(Value::as_u64).unwrap_or(0);
            *hosts.entry(ip.to_owned()).or_default() += n;
        }
    }
    let mut busiest: Vec<(&String, &u64)> = hosts.iter().collect();
    busiest.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    Ok(Peers {
        hosts: hosts.len() as u64,
        connections: hosts.values().sum(),
        sample: busiest.iter().take(10).map(|(h, _)| (*h).clone()).collect(),
    })
}

/// A private, CGNAT, unique local or link-local address: a host inside.
fn internal(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            a.is_private()
                || a.is_link_local()
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        Ok(IpAddr::V6(a)) => {
            (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_console_host_comes_out_of_the_url() {
        assert_eq!(
            reqwest_free_host("https://10.0.10.1").as_deref(),
            Some("10.0.10.1")
        );
        assert_eq!(
            reqwest_free_host("https://10.0.10.1:8443/x").as_deref(),
            Some("10.0.10.1")
        );
        assert_eq!(
            reqwest_free_host("https://[fd00::1]:443").as_deref(),
            Some("fd00::1")
        );
        assert_eq!(reqwest_free_host("nonsense"), None);
        assert!(internal("10.0.20.50") && internal("100.64.1.1") && internal("fd00::1"));
        assert!(!internal("203.0.113.7") && !internal("2001:db8::1") && !internal("x"));
        assert_eq!(
            controller_ip("http://127.0.0.1:9"),
            Some("127.0.0.1".parse().unwrap())
        );
    }
}
