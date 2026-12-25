//! Context the crown-jewel rules key on, added to each event after parsing and
//! before the rules run:
//!
//! - `crown.source`: which crown-jewel source the event belongs to.
//! - `crown.new_cert`: the first broker call by a client certificate serial.
//! - `crown.new_op`: an operation the calling client (certificate or key) never ran before.
//! - `crown.new_address`: a user of the forge, vCenter, ESXi, Vaultwarden or
//!   Cloudflare Access seen from an address never seen for them.
//! - `crown.off_hours`: access outside `crown.work_hours`.
//! - `vault.via_broker`: whether a Vaultwarden login is the broker's own.
//! - `vcenter.sensitive`: the VM is in `crown.sensitive_vms`.
//! - tag `crown:host`: the event's host is in `crown.crown_hosts`.
//!
//! First-seen values are kept in SQLite. Each baseline (scope) learns silently
//! for `learning_days` from its first value, and a first value for a key with
//! nothing known yet is learned, not flagged: a brand-new client's first
//! operation is the new-certificate finding, not a new operation, and the very
//! first certificate the broker ever sees is the baseline itself.

use crate::sources::source_of;
use crate::{CrownConfig, CrownError};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::Event;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};

pub struct Baseline {
    db: Mutex<Connection>,
    learning_secs: i64,
    hours: Option<(u8, u8)>,
    offset_secs: i64,
    broker_accounts: Vec<String>,
    broker_addresses: Vec<IpAddr>,
    sensitive_vms: Vec<String>,
    crown_hosts: Vec<String>,
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS crown_seen (
            scope TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT NOT NULL,
            first INTEGER NOT NULL,
            last INTEGER NOT NULL,
            PRIMARY KEY (scope, key, value)
        );
        CREATE TABLE IF NOT EXISTS crown_scope (
            scope TEXT PRIMARY KEY,
            started INTEGER NOT NULL
        );",
    )
}

/// Event kinds whose user-and-address pairs are baselined.
const ADDRESS_KINDS: [&str; 5] = ["forge", "vcenter", "esxi", "vaultwarden", "cloudflare"];

/// Actions that are someone using access, for the off-hours mark.
const ACCESS_ACTIONS: [&str; 7] = [
    "operation_start",
    "login_success",
    "console_open",
    "config_change",
    "shell_session",
    "vm_snapshot",
    "push",
];

impl Baseline {
    pub fn new(db: Connection, cfg: &CrownConfig) -> Result<Self, CrownError> {
        init(&db)?;
        let lower = |v: &[String]| v.iter().map(|s| s.to_ascii_lowercase()).collect();
        Ok(Baseline {
            db: Mutex::new(db),
            learning_secs: i64::from(cfg.learning_days) * 86_400,
            hours: cfg.hours()?,
            offset_secs: i64::from(cfg.utc_offset_minutes) * 60,
            broker_accounts: lower(&cfg.broker_accounts),
            broker_addresses: cfg.broker_addresses.clone(),
            sensitive_vms: lower(&cfg.sensitive_vms),
            crown_hosts: lower(&cfg.crown_hosts),
        })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Adds the crown context to one event. Errors leave the event as it was
    /// for that baseline and are returned for the caller to log.
    pub fn enrich(&self, ev: &mut Event) -> Result<(), CrownError> {
        if self.crown_hosts.contains(&ev.host.to_ascii_lowercase())
            && !ev.tags.iter().any(|t| t == "crown:host")
        {
            ev.tags.push("crown:host".into());
        }
        let Some(def) = source_of(ev) else {
            return Ok(());
        };
        ev.fields.insert("crown.source".into(), def.id.into());
        let t = ev.time.unix_timestamp();
        let action = ev.action.clone().unwrap_or_default();

        if let Some((start, end)) = self.hours
            && ACCESS_ACTIONS.contains(&action.as_str())
        {
            let local = (t + self.offset_secs).rem_euclid(86_400) / 3600;
            let local = local as u8;
            let inside = if start < end {
                (start..end).contains(&local)
            } else {
                local >= start || local < end
            };
            if !inside {
                ev.fields.insert("crown.off_hours".into(), "true".into());
            }
            ev.fields
                .insert("crown.local_hour".into(), format!("{local:02}"));
        }

        match ev.kind.as_str() {
            "vault-broker" if action == "operation_start" => {
                let client = ev.get("vault.client").unwrap_or_default();
                if let Some(serial) = ev.get("vault.cert")
                    && self.touch("vault.cert", "", &serial, t)?
                {
                    ev.fields.insert("crown.new_cert".into(), "true".into());
                }
                if let Some(op) = ev.get("vault.op")
                    && !client.is_empty()
                    && self.touch("vault.op", &client, &op, t)?
                {
                    ev.fields.insert("crown.new_op".into(), "true".into());
                }
            }
            "vaultwarden" if action == "login_success" => {
                let user = ev.user.clone().unwrap_or_default().to_ascii_lowercase();
                let local = ev.src_ip.as_deref().is_none_or(|ip| {
                    ip.parse::<IpAddr>()
                        .is_ok_and(|a| a.is_loopback() || self.broker_addresses.contains(&a))
                });
                let broker = local && self.broker_accounts.contains(&user);
                ev.fields
                    .insert("vault.via_broker".into(), broker.to_string());
            }
            "vcenter" => {
                if let Some(vm) = ev.get("vcenter.vm")
                    && self.sensitive_vms.contains(&vm.to_ascii_lowercase())
                {
                    ev.fields.insert("vcenter.sensitive".into(), "true".into());
                }
            }
            _ => {}
        }

        if ADDRESS_KINDS.contains(&ev.kind.as_str())
            && action != "login_failure"
            && let (Some(user), Some(ip)) = (ev.user.clone(), ev.src_ip.clone())
            && !user.is_empty()
        {
            let scope = format!("{}.address", ev.kind);
            if self.touch(&scope, &user.to_ascii_lowercase(), &ip, t)? {
                ev.fields.insert("crown.new_address".into(), "true".into());
            }
        }
        Ok(())
    }

    /// Records a value; true when it is new for a key that already had values
    /// and the scope has finished learning.
    fn touch(&self, scope: &str, key: &str, value: &str, t: i64) -> Result<bool, CrownError> {
        let db = self.db();
        let started: i64 = match db
            .query_row(
                "SELECT started FROM crown_scope WHERE scope = ?1",
                [scope],
                |r| r.get(0),
            )
            .optional()?
        {
            Some(s) => s,
            None => {
                db.execute(
                    "INSERT INTO crown_scope (scope, started) VALUES (?1, ?2)",
                    params![scope, t],
                )?;
                t
            }
        };
        let changed = db.execute(
            "UPDATE crown_seen SET last = max(last, ?4) WHERE scope = ?1 AND key = ?2 AND value = ?3",
            params![scope, key, value, t],
        )?;
        if changed > 0 {
            return Ok(false);
        }
        let known: i64 = db.query_row(
            "SELECT count(*) FROM crown_seen WHERE scope = ?1 AND key = ?2",
            params![scope, key],
            |r| r.get(0),
        )?;
        db.execute(
            "INSERT INTO crown_seen (scope, key, value, first, last) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![scope, key, value, t],
        )?;
        let learning = t < started + self.learning_secs;
        Ok(!learning && known > 0)
    }

    /// Forgets values not seen for `days`, so a baseline follows the estate.
    pub fn prune(&self, now: i64, days: u32) -> Result<usize, CrownError> {
        Ok(self.db().execute(
            "DELETE FROM crown_seen WHERE last < ?1",
            [now - i64::from(days) * 86_400],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn base(cfg: CrownConfig) -> Baseline {
        Baseline::new(Connection::open_in_memory().unwrap(), &cfg).unwrap()
    }

    fn broker(client_cert: &str, op: &str, at: time::OffsetDateTime) -> Event {
        let mut e = Event::new("graylog", "vault", "x");
        e.kind = "vault-broker".into();
        e.time = at;
        e.action = Some("operation_start".into());
        e.fields.insert("vault.cert".into(), client_cert.into());
        e.fields
            .insert("vault.client".into(), format!("cert:{client_cert}"));
        e.fields.insert("vault.op".into(), op.into());
        e
    }

    #[test]
    fn certificates_and_operations_are_new_only_after_learning() {
        let b = base(CrownConfig {
            learning_days: 1,
            ..CrownConfig::default()
        });
        let t0 = datetime!(2026-12-15 10:00:00 UTC);
        let mut e = broker("9", "ha.entity.get", t0);
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("crown.source").as_deref(), Some("vault-broker"));
        assert!(e.get("crown.new_cert").is_none(), "learning");
        let later = t0 + time::Duration::days(2);
        let mut e = broker("9", "vault.cert.revoke.serial", later);
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("crown.new_op").as_deref(), Some("true"));
        assert!(e.get("crown.new_cert").is_none());
        let mut e = broker("12", "ha.entity.get", later);
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("crown.new_cert").as_deref(), Some("true"));
        assert!(e.get("crown.new_op").is_none(), "a new client's first op");
        let mut e = broker("12", "ha.entity.get", later);
        b.enrich(&mut e).unwrap();
        assert!(e.get("crown.new_cert").is_none() && e.get("crown.new_op").is_none());
    }

    #[test]
    fn off_hours_follow_the_local_offset_and_wrap_midnight() {
        let b = base(CrownConfig {
            work_hours: Some("07-23".into()),
            utc_offset_minutes: -480,
            ..CrownConfig::default()
        });
        // 11:00 UTC is 03:00 at UTC-8.
        let mut e = broker("9", "ha.entity.get", datetime!(2026-12-15 11:00:00 UTC));
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("crown.off_hours").as_deref(), Some("true"));
        assert_eq!(e.get("crown.local_hour").as_deref(), Some("03"));
        let mut e = broker("9", "ha.entity.get", datetime!(2026-12-15 20:00:00 UTC));
        b.enrich(&mut e).unwrap();
        assert!(e.get("crown.off_hours").is_none());
        let night = base(CrownConfig {
            work_hours: Some("22-06".into()),
            ..CrownConfig::default()
        });
        let mut e = broker("9", "x", datetime!(2026-12-15 23:00:00 UTC));
        night.enrich(&mut e).unwrap();
        assert!(e.get("crown.off_hours").is_none());
    }

    #[test]
    fn store_logins_sensitive_vms_addresses_and_hosts() {
        let b = base(CrownConfig {
            learning_days: 0,
            broker_accounts: vec!["Broker@example.com".into()],
            broker_addresses: vec!["172.17.0.1".parse().unwrap()],
            sensitive_vms: vec!["Vault".into()],
            crown_hosts: vec!["vault".into()],
            ..CrownConfig::default()
        });
        let login = |user: &str, ip: &str| {
            let mut e = Event::new("graylog", "vault", "x");
            e.kind = "vaultwarden".into();
            e.action = Some("login_success".into());
            e.user = Some(user.into());
            e.src_ip = Some(ip.into());
            e
        };
        let mut e = login("broker@example.com", "127.0.0.1");
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("vault.via_broker").as_deref(), Some("true"));
        assert!(e.tags.contains(&"crown:host".to_owned()));
        let mut e = login("broker@example.com", "10.0.0.5");
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("vault.via_broker").as_deref(), Some("false"));
        assert_eq!(e.get("crown.new_address").as_deref(), Some("true"));
        let mut e = login("broker@example.com", "172.17.0.1");
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("vault.via_broker").as_deref(), Some("true"));
        let mut e = login("alice@example.com", "172.17.0.1");
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("vault.via_broker").as_deref(), Some("false"));
        let mut e = login("alice@example.com", "127.0.0.1");
        b.enrich(&mut e).unwrap();
        assert_eq!(e.get("vault.via_broker").as_deref(), Some("false"));

        let mut v = Event::new("vcenter", "vc", "x");
        v.kind = "vcenter".into();
        v.fields.insert("vcenter.vm".into(), "vault".into());
        b.enrich(&mut v).unwrap();
        assert_eq!(v.get("vcenter.sensitive").as_deref(), Some("true"));
        assert_eq!(b.prune(i64::MAX / 2, 30).unwrap(), 5);
    }
}
