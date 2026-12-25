//! User and entity behavior analytics: per-entity baselines in SQLite and the anomalies
//! that break them. Each anomaly is a low-severity alert with its own risk, so it feeds RBA.

use rusqlite::{Connection, OptionalExtension, params};
use secops_core::{Alert, Entity, EntityKind, Event, Severity, Technique};
use std::sync::{Mutex, PoisonError};
use time::OffsetDateTime;
use uuid::Uuid;

pub const RULE_NEW_SRC_IP: &str = "ueba.user-new-src-ip";
pub const RULE_NEW_HOST: &str = "ueba.user-new-host";
pub const RULE_RARE_PROCESS: &str = "ueba.rare-process";
pub const RULE_VOLUME: &str = "ueba.volume-spike";

#[derive(Debug, Clone)]
pub struct UebaConfig {
    /// After the first event, baselines are learned without alerting for this long.
    pub learning_secs: i64,
    /// A host needs this many known processes before a new one counts as rare.
    pub min_known_processes: usize,
    /// How much hourly history the volume baseline keeps and uses.
    pub volume_days: i64,
    /// The baseline must span at least this many hours.
    pub min_volume_hours: i64,
    pub z_threshold: f64,
    /// Ignore spikes smaller than this many events in the hour.
    pub min_volume_count: i64,
    /// First-seen and process baselines idle longer than this are forgotten.
    pub baseline_ttl_days: i64,
    pub risk_new_src_ip: u32,
    pub risk_new_host: u32,
    pub risk_rare_process: u32,
    pub risk_volume: u32,
}

impl Default for UebaConfig {
    fn default() -> Self {
        UebaConfig {
            learning_secs: 7 * 86_400,
            min_known_processes: 10,
            volume_days: 14,
            min_volume_hours: 24,
            z_threshold: 3.0,
            min_volume_count: 50,
            baseline_ttl_days: 30,
            risk_new_src_ip: 15,
            risk_new_host: 20,
            risk_rare_process: 15,
            risk_volume: 20,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UebaError {
    #[error("ueba database: {0}")]
    Db(#[from] rusqlite::Error),
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ueba_seen (
            kind TEXT NOT NULL,
            scope TEXT NOT NULL,
            item TEXT NOT NULL,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            PRIMARY KEY (kind, scope, item)
        );
        CREATE INDEX IF NOT EXISTS ueba_seen_last ON ueba_seen (last_seen);
        CREATE TABLE IF NOT EXISTS ueba_volume (
            host TEXT NOT NULL,
            hour INTEGER NOT NULL,
            count INTEGER NOT NULL,
            alerted INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (host, hour)
        );
        CREATE TABLE IF NOT EXISTS ueba_meta (
            key TEXT PRIMARY KEY,
            value INTEGER NOT NULL
        );",
    )
}

pub struct Ueba {
    conn: Mutex<Connection>,
    cfg: UebaConfig,
}

fn tech(id: &str, tactic: &str) -> Technique {
    Technique {
        id: id.into(),
        tactic: tactic.into(),
    }
}

impl Ueba {
    pub fn new(conn: Connection, cfg: UebaConfig) -> Result<Ueba, UebaError> {
        init(&conn)?;
        Ok(Ueba {
            conn: Mutex::new(conn),
            cfg,
        })
    }

    pub fn in_memory(cfg: UebaConfig) -> Result<Ueba, UebaError> {
        Ueba::new(Connection::open_in_memory()?, cfg)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn meta(conn: &Connection, key: &str) -> rusqlite::Result<Option<i64>> {
        conn.query_row(
            "SELECT value FROM ueba_meta WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
    }

    fn set_meta(conn: &Connection, key: &str, value: i64) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO ueba_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Records the item and says whether it is new, plus how many items the scope had before.
    fn touch(
        conn: &Connection,
        kind: &str,
        scope: &str,
        item: &str,
        t: i64,
    ) -> rusqlite::Result<(bool, i64)> {
        let known: i64 = conn.query_row(
            "SELECT COUNT(*) FROM ueba_seen WHERE kind = ?1 AND scope = ?2",
            params![kind, scope],
            |r| r.get(0),
        )?;
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO ueba_seen (kind, scope, item, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![kind, scope, item, t],
        )?;
        if inserted == 0 {
            conn.execute(
                "UPDATE ueba_seen SET last_seen = MAX(last_seen, ?4) WHERE kind = ?1 AND scope = ?2 AND item = ?3",
                params![kind, scope, item, t],
            )?;
        }
        let is_new = inserted == 1;
        Ok((is_new, known))
    }

    /// Feeds one event into the baselines and returns any anomalies it reveals.
    pub fn observe(&self, ev: &Event) -> Result<Vec<Alert>, UebaError> {
        let conn = self.conn();
        let t = ev.time.unix_timestamp();
        let started = match Self::meta(&conn, "started")? {
            Some(s) => s,
            None => {
                Self::set_meta(&conn, "started", t)?;
                t
            }
        };
        let learning = t < started + self.cfg.learning_secs;
        let mut alerts = Vec::new();

        if ev.action.as_deref() == Some("login_success")
            && let Some(user) = ev.user.as_deref().filter(|u| !u.is_empty())
        {
            let user_e = Entity::new(EntityKind::User, user);
            let scope = user_e.value.clone();
            if let Some(ip) = ev.src_ip.as_deref().filter(|s| !s.is_empty()) {
                let (new, known) = Self::touch(&conn, "user_src_ip", &scope, ip, t)?;
                if new && known > 0 && !learning {
                    alerts.push(self.alert(
                        RULE_NEW_SRC_IP,
                        "User logged in from a new source address",
                        format!("{user} logged in from {ip}, an address not seen for this user in the baseline ({known} known)"),
                        self.cfg.risk_new_src_ip,
                        vec![tech("T1078", "initial-access")],
                        vec![user_e.clone(), Entity::new(EntityKind::Ip, ip)],
                        ev,
                    ));
                }
            }
            if !ev.host.is_empty() {
                let (new, known) = Self::touch(&conn, "user_host", &scope, &ev.host, t)?;
                if new && known > 0 && !learning {
                    alerts.push(self.alert(
                        RULE_NEW_HOST,
                        "User logged in to a new host",
                        format!("{user} logged in to {}, a host not seen for this user in the baseline ({known} known)", ev.host),
                        self.cfg.risk_new_host,
                        vec![tech("T1021.004", "lateral-movement")],
                        vec![user_e, Entity::new(EntityKind::Host, &ev.host)],
                        ev,
                    ));
                }
            }
        }

        if let Some(p) = ev.process.as_deref().filter(|p| !p.is_empty())
            && !ev.host.is_empty()
        {
            let host = ev.host.to_ascii_lowercase();
            let (new, known) = Self::touch(&conn, "host_process", &host, p, t)?;
            if new && known as usize >= self.cfg.min_known_processes && !learning {
                alerts.push(self.alert(
                    RULE_RARE_PROCESS,
                    "Process never seen before on this host",
                    format!(
                        "{p} ran on {} for the first time ({known} processes are in its baseline)",
                        ev.host
                    ),
                    self.cfg.risk_rare_process,
                    vec![tech("T1059", "execution")],
                    vec![
                        Entity::new(EntityKind::Host, &ev.host),
                        Entity::new(EntityKind::Process, p),
                    ],
                    ev,
                ));
            }
        }

        if !ev.host.is_empty() {
            conn.execute(
                "INSERT INTO ueba_volume (host, hour, count) VALUES (?1, ?2, 1)
                 ON CONFLICT(host, hour) DO UPDATE SET count = count + 1",
                params![ev.host.to_ascii_lowercase(), t.div_euclid(3600)],
            )?;
        }

        // Prune about once an hour of event time so the baseline stays bounded.
        if Self::meta(&conn, "pruned")?.is_none_or(|p| t - p >= 3600) {
            Self::set_meta(&conn, "pruned", t)?;
            Self::prune_locked(&conn, &self.cfg, t)?;
        }
        Ok(alerts)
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
        ev: &Event,
    ) -> Alert {
        Alert {
            id: Uuid::now_v7(),
            time: ev.time,
            rule_id: rule_id.to_owned(),
            title: title.to_owned(),
            severity: Severity::Low,
            risk,
            techniques,
            entities,
            event_ids: vec![ev.id],
            summary,
            server_name: None,
            incident_id: None,
        }
    }

    /// Looks at the hours completed since the last check (at most a day back) and alerts on
    /// any host whose event count was `z_threshold` standard deviations above its own history.
    /// Call it every few minutes; each host-hour alerts once.
    pub fn check_volume(&self, now: OffsetDateTime) -> Result<Vec<Alert>, UebaError> {
        let conn = self.conn();
        let last_complete = now.unix_timestamp().div_euclid(3600) - 1;
        let first = Self::meta(&conn, "volume_checked")?
            .map_or(last_complete, |c| (c + 1).max(last_complete - 23));
        let mut alerts = Vec::new();
        for hour in first..=last_complete {
            alerts.extend(self.check_hour(&conn, hour)?);
        }
        if first <= last_complete {
            Self::set_meta(&conn, "volume_checked", last_complete)?;
        }
        Ok(alerts)
    }

    fn check_hour(&self, conn: &Connection, hour: i64) -> Result<Vec<Alert>, UebaError> {
        let mut stmt = conn.prepare_cached(
            "SELECT host, count FROM ueba_volume WHERE hour = ?1 AND alerted = 0 AND count >= ?2",
        )?;
        let candidates: Vec<(String, i64)> = stmt
            .query_map(params![hour, self.cfg.min_volume_count], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<Result<_, _>>()?;
        let mut alerts = Vec::new();
        for (host, count) in candidates {
            let from = hour - self.cfg.volume_days * 24;
            let (first_hour, sum, sumsq): (Option<i64>, Option<f64>, Option<f64>) = conn
                .query_row(
                    "SELECT MIN(hour), SUM(count), SUM(count * count) FROM ueba_volume
                 WHERE host = ?1 AND hour >= ?2 AND hour < ?3",
                    params![host, from, hour],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
            let Some(first_hour) = first_hour else {
                continue;
            };
            // Hours with no events have no row; they still count as zeros inside the span.
            let n = (hour - first_hour) as f64;
            if (n as i64) < self.cfg.min_volume_hours {
                continue;
            }
            let (sum, sumsq) = (sum.unwrap_or(0.0), sumsq.unwrap_or(0.0));
            let mean = sum / n;
            let sd = (sumsq / n - mean * mean).max(0.0).sqrt().max(1.0);
            let z = (count as f64 - mean) / sd;
            if z < self.cfg.z_threshold {
                continue;
            }
            conn.execute(
                "UPDATE ueba_volume SET alerted = 1 WHERE host = ?1 AND hour = ?2",
                params![host, hour],
            )?;
            let at = OffsetDateTime::from_unix_timestamp((hour + 1) * 3600)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);
            alerts.push(Alert {
                id: Uuid::now_v7(),
                time: at,
                rule_id: RULE_VOLUME.to_owned(),
                title: "Event volume far above this host's normal".to_owned(),
                severity: Severity::Low,
                risk: self.cfg.risk_volume,
                techniques: Vec::new(),
                entities: vec![Entity::new(EntityKind::Host, &host)],
                event_ids: Vec::new(),
                summary: format!(
                    "{host} produced {count} events in one hour; its average is {mean:.1} (z-score {z:.1} over {n:.0} hours)"
                ),
                server_name: None,
                incident_id: None,
            });
        }
        Ok(alerts)
    }

    /// Drops hourly counts past the window and baseline entries idle past the TTL.
    pub fn prune(&self, now: OffsetDateTime) -> Result<(), UebaError> {
        let conn = self.conn();
        Ok(Self::prune_locked(&conn, &self.cfg, now.unix_timestamp())?)
    }

    fn prune_locked(conn: &Connection, cfg: &UebaConfig, t: i64) -> rusqlite::Result<()> {
        conn.execute(
            "DELETE FROM ueba_volume WHERE hour < ?1",
            params![t.div_euclid(3600) - (cfg.volume_days + 1) * 24],
        )?;
        conn.execute(
            "DELETE FROM ueba_seen WHERE last_seen < ?1",
            params![t - cfg.baseline_ttl_days * 86_400],
        )?;
        Ok(())
    }

    /// Row counts of the baseline tables, for tests and the admin page.
    pub fn sizes(&self) -> Result<(i64, i64), UebaError> {
        let conn = self.conn();
        let seen = conn.query_row("SELECT COUNT(*) FROM ueba_seen", [], |r| r.get(0))?;
        let vol = conn.query_row("SELECT COUNT(*) FROM ueba_volume", [], |r| r.get(0))?;
        Ok((seen, vol))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: i64 = 1_800_000_000;

    fn cfg() -> UebaConfig {
        UebaConfig {
            learning_secs: 0,
            min_known_processes: 2,
            ..UebaConfig::default()
        }
    }

    fn login(t: i64, user: &str, ip: &str, host: &str) -> Event {
        let mut e = Event::new("test", host, "login");
        e.time = OffsetDateTime::from_unix_timestamp(BASE + t).unwrap();
        e.user = Some(user.into());
        e.src_ip = Some(ip.into());
        e.action = Some("login_success".into());
        e
    }

    fn proc_ev(t: i64, host: &str, p: &str) -> Event {
        let mut e = Event::new("test", host, "x");
        e.time = OffsetDateTime::from_unix_timestamp(BASE + t).unwrap();
        e.process = Some(p.into());
        e
    }

    #[test]
    fn first_seen_source_and_host_alert_only_after_a_baseline_exists() {
        let u = Ueba::in_memory(cfg()).unwrap();
        // The first login builds the baseline; it is not an anomaly itself.
        assert!(
            u.observe(&login(0, "bob", "10.0.0.5", "web1"))
                .unwrap()
                .is_empty()
        );
        assert!(
            u.observe(&login(10, "bob", "10.0.0.5", "web1"))
                .unwrap()
                .is_empty()
        );
        let a = u.observe(&login(20, "bob", "203.0.113.9", "web1")).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule_id, RULE_NEW_SRC_IP);
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(a[0].risk, 15);
        assert!(
            a[0].entities
                .contains(&Entity::new(EntityKind::Ip, "203.0.113.9"))
        );
        // Seen now, so not again.
        assert!(
            u.observe(&login(30, "bob", "203.0.113.9", "web1"))
                .unwrap()
                .is_empty()
        );
        let a = u.observe(&login(40, "bob", "10.0.0.5", "db1")).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule_id, RULE_NEW_HOST);
        // A brand-new user has no baseline to break.
        assert!(
            u.observe(&login(50, "newbie", "1.2.3.4", "db9"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn learning_period_suppresses_alerts_but_still_learns() {
        let u = Ueba::in_memory(UebaConfig {
            learning_secs: 100,
            ..cfg()
        })
        .unwrap();
        u.observe(&login(0, "bob", "10.0.0.5", "web1")).unwrap();
        assert!(
            u.observe(&login(10, "bob", "10.0.0.6", "web1"))
                .unwrap()
                .is_empty()
        );
        assert!(
            u.observe(&login(200, "bob", "10.0.0.6", "web1"))
                .unwrap()
                .is_empty(),
            "learned during learning"
        );
        assert_eq!(
            u.observe(&login(210, "bob", "10.0.0.7", "web1"))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn rare_process_needs_a_baseline_of_known_processes() {
        let u = Ueba::in_memory(cfg()).unwrap();
        assert!(u.observe(&proc_ev(0, "web1", "sshd")).unwrap().is_empty());
        assert!(u.observe(&proc_ev(1, "web1", "nginx")).unwrap().is_empty());
        let a = u.observe(&proc_ev(2, "web1", "xmrig")).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule_id, RULE_RARE_PROCESS);
        assert!(u.observe(&proc_ev(3, "web1", "xmrig")).unwrap().is_empty());
        // Another host has its own baseline.
        assert!(u.observe(&proc_ev(4, "db1", "xmrig")).unwrap().is_empty());
    }

    #[test]
    fn volume_spike_alerts_once_per_host_hour() {
        let u = Ueba::in_memory(UebaConfig {
            min_volume_count: 20,
            ..cfg()
        })
        .unwrap();
        let hour0 = BASE.div_euclid(3600) * 3600;
        let at = |hour: i64, n: usize| {
            for i in 0..n {
                let mut e = Event::new("test", "web1", "x");
                e.time =
                    OffsetDateTime::from_unix_timestamp(hour0 + hour * 3600 + (i as i64 % 3500))
                        .unwrap();
                u.observe(&e).unwrap();
            }
        };
        for h in 0..48 {
            at(h, 5 + (h as usize % 3));
        }
        at(48, 400);
        let now = OffsetDateTime::from_unix_timestamp(hour0 + 49 * 3600 + 30).unwrap();
        let a = u.check_volume(now).unwrap();
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0].rule_id, RULE_VOLUME);
        assert_eq!(a[0].entities, vec![Entity::new(EntityKind::Host, "web1")]);
        assert!(
            u.check_volume(now).unwrap().is_empty(),
            "same hour does not repeat"
        );
    }

    #[test]
    fn volume_needs_enough_history() {
        let u = Ueba::in_memory(UebaConfig {
            min_volume_count: 5,
            ..cfg()
        })
        .unwrap();
        let hour0 = BASE.div_euclid(3600) * 3600;
        for i in 0..100 {
            let mut e = Event::new("test", "web1", "x");
            e.time = OffsetDateTime::from_unix_timestamp(hour0 + 3600 * 3 + i).unwrap();
            u.observe(&e).unwrap();
        }
        let now = OffsetDateTime::from_unix_timestamp(hour0 + 3600 * 4 + 10).unwrap();
        assert!(u.check_volume(now).unwrap().is_empty());
    }

    #[test]
    fn baselines_are_pruned() {
        let u = Ueba::in_memory(cfg()).unwrap();
        u.observe(&login(0, "bob", "10.0.0.5", "web1")).unwrap();
        u.observe(&proc_ev(0, "web1", "sshd")).unwrap();
        assert!(u.sizes().unwrap().0 > 0);
        // An event 40 days later triggers the hourly prune: idle baselines (30 days) and
        // old hourly counts (15 days) go; only what the new event itself wrote remains.
        u.observe(&proc_ev(40 * 86_400, "web2", "cron")).unwrap();
        let (seen, vol) = u.sizes().unwrap();
        assert_eq!((seen, vol), (1, 1));
    }
}
