//! Risk-based alerting: alerts add risk to their entities, scores decay, and crossing the
//! threshold raises one alert per entity per day listing what contributed. A rule that repeats on one
//! entity counts half as much each time, so different findings add up and one noisy rule does not.
//! A finding a person has explained adds nothing: its alert's incident is closed as benign or as a
//! false positive. That is read from secops-case's tables at each score, so reopening the incident
//! makes the finding count again.

use rusqlite::{Connection, params};
use secops_core::{Alert, Entity, Severity, Technique};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use time::OffsetDateTime;
use uuid::Uuid;

pub const THRESHOLD_RULE_ID: &str = "rba.threshold";

#[derive(Debug, Clone)]
pub struct RbaConfig {
    /// Score at which an entity raises the threshold alert.
    pub threshold: f64,
    pub half_life_hours: f64,
    /// Findings older than this are ignored and pruned; their decayed value is negligible.
    pub retention_days: i64,
}

impl Default for RbaConfig {
    fn default() -> Self {
        RbaConfig {
            threshold: 100.0,
            half_life_hours: 24.0,
            retention_days: 7,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RbaError {
    #[error("risk database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("incident tables: {0}")]
    Case(#[from] secops_case::CaseError),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct EntityRisk {
    pub entity: Entity,
    pub score: f64,
    /// Findings that count, so without the explained ones.
    pub findings: usize,
}

/// One alert's contribution to an entity.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Finding {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub rule_id: String,
    pub title: String,
    pub risk: u32,
    /// What it still counts for now, after decay and any repeats of its rule; zero when explained.
    pub score: f64,
    pub summary: String,
    pub alert_id: Uuid,
    /// For a throttled repeat, the queued alert that counted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repeat_of: Option<Uuid>,
    /// Its incident is closed as benign or as a false positive.
    pub explained: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct EntityDetail {
    pub entity: Entity,
    pub score: f64,
    pub findings: Vec<Finding>,
}

/// Whether finding `f` is explained. A throttled repeat has no incident of its own and goes by the
/// alert that counted it.
const EXPLAINED: &str =
    "EXISTS (SELECT 1 FROM case_alerts a JOIN case_incidents i ON i.id = a.incident_id
     WHERE a.id = COALESCE(f.repeat_of, f.alert_id)
       AND i.status IN ('closed_benign', 'closed_false_positive'))";

pub fn init(conn: &Connection) -> Result<(), RbaError> {
    secops_case::init(conn)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS risk_findings (
            id INTEGER PRIMARY KEY,
            entity TEXT NOT NULL,
            time INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            risk INTEGER NOT NULL,
            alert_id TEXT NOT NULL,
            summary TEXT NOT NULL,
            techniques TEXT NOT NULL,
            event_ids TEXT NOT NULL,
            repeat_of TEXT
        );
        CREATE INDEX IF NOT EXISTS risk_findings_entity ON risk_findings (entity, time);
        CREATE INDEX IF NOT EXISTS risk_findings_time ON risk_findings (time);
        CREATE TABLE IF NOT EXISTS risk_alerted (
            entity TEXT NOT NULL,
            day TEXT NOT NULL,
            PRIMARY KEY (entity, day)
        );",
    )?;
    let linked: bool = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('risk_findings') WHERE name = 'repeat_of'",
        [],
        |r| r.get(0),
    )?;
    if !linked {
        // Repeats throttled before the column existed: the alert that counted one is the latest
        // of its rule on its entity whose incident was open then. Case times are in nanoseconds.
        conn.execute_batch(
            "BEGIN IMMEDIATE;
            ALTER TABLE risk_findings ADD COLUMN repeat_of TEXT;
            UPDATE risk_findings AS f SET repeat_of = (
                SELECT a.id FROM case_alerts a INDEXED BY case_alerts_time
                CROSS JOIN case_alert_entities e ON e.alert_id = a.id
                CROSS JOIN case_incidents i ON i.id = a.incident_id
                WHERE a.time < (f.time + 1) * 1000000000 AND a.rule_id = f.rule_id
                  AND e.kind || ':' || e.value = f.entity
                  AND (i.closed IS NULL OR i.closed / 1000000000 >= f.time)
                ORDER BY a.time DESC LIMIT 1)
            WHERE NOT EXISTS (SELECT 1 FROM case_alerts a WHERE a.id = f.alert_id);
            COMMIT;",
        )?;
    }
    Ok(())
}

pub struct Rba {
    conn: Mutex<Connection>,
    cfg: RbaConfig,
}

struct Row {
    time: i64,
    rule_id: String,
    title: String,
    risk: u32,
    alert_id: String,
    summary: String,
    techniques: String,
    event_ids: String,
    repeat_of: Option<String>,
    explained: bool,
}

impl Rba {
    /// Takes the connection (to `data/soc.db` or an in-memory database) and creates the tables.
    pub fn new(conn: Connection, cfg: RbaConfig) -> Result<Rba, RbaError> {
        init(&conn)?;
        Ok(Rba {
            conn: Mutex::new(conn),
            cfg,
        })
    }

    pub fn in_memory(cfg: RbaConfig) -> Result<Rba, RbaError> {
        Rba::new(Connection::open_in_memory()?, cfg)
    }

    pub fn config(&self) -> &RbaConfig {
        &self.cfg
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn decayed(&self, risk: u32, age_secs: i64) -> f64 {
        let age = age_secs.max(0) as f64;
        f64::from(risk) * 0.5_f64.powf(age / (self.cfg.half_life_hours * 3600.0))
    }

    /// What each `(rule, risk, age in seconds)` of one entity counts for now, in the order given: its decayed risk,
    /// halved once for each larger one of the same rule. One rule alone never reaches twice its own risk.
    fn weigh(&self, findings: &[(&str, u32, i64)]) -> Vec<f64> {
        let mut scores: Vec<f64> = findings
            .iter()
            .map(|(_, risk, age)| self.decayed(*risk, *age))
            .collect();
        let mut order: Vec<usize> = (0..findings.len()).collect();
        order.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]));
        let mut seen: HashMap<&str, i32> = HashMap::new();
        for i in order {
            let repeats = seen.entry(findings[i].0).or_default();
            scores[i] *= 0.5_f64.powi(*repeats);
            *repeats += 1;
        }
        scores
    }

    fn weigh_rows(&self, rows: &[Row], now: i64) -> Vec<f64> {
        let findings: Vec<(&str, u32, i64)> = rows
            .iter()
            .map(|r| (r.rule_id.as_str(), r.risk, now - r.time))
            .collect();
        self.weigh(&findings)
    }

    /// One entity's findings, newest first; the explained ones only when asked for.
    fn load(
        conn: &Connection,
        entity: &str,
        since: i64,
        with_explained: bool,
    ) -> rusqlite::Result<Vec<Row>> {
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT time, rule_id, title, risk, alert_id, summary, techniques, event_ids, repeat_of,
                    {EXPLAINED} AS explained
             FROM risk_findings f
             WHERE entity = ?1 AND time >= ?2 AND (?3 OR NOT explained) ORDER BY time DESC"
        ))?;
        stmt.query_map(params![entity, since, with_explained], |r| {
            Ok(Row {
                time: r.get(0)?,
                rule_id: r.get(1)?,
                title: r.get(2)?,
                risk: r.get(3)?,
                alert_id: r.get(4)?,
                summary: r.get(5)?,
                techniques: r.get(6)?,
                event_ids: r.get(7)?,
                repeat_of: r.get(8)?,
                explained: r.get(9)?,
            })
        })?
        .collect()
    }

    /// Adds the alert's risk to each of its entities that is one thing (a process name on
    /// every host is not; the host carries that risk). Returns a "Risk threshold exceeded"
    /// alert for each entity that crossed the threshold and has not alerted today.
    /// Alerts with no risk, and the threshold alerts themselves, add nothing. `repeat_of` is the
    /// queued alert that counts this one when it is a throttled repeat.
    pub fn record(&self, alert: &Alert, repeat_of: Option<Uuid>) -> Result<Vec<Alert>, RbaError> {
        if alert.risk == 0 || alert.rule_id == THRESHOLD_RULE_ID {
            return Ok(Vec::new());
        }
        let conn = self.conn();
        let t = alert.time.unix_timestamp();
        let techniques = serde_json::to_string(&alert.techniques).unwrap_or_else(|_| "[]".into());
        let event_ids = serde_json::to_string(&alert.event_ids).unwrap_or_else(|_| "[]".into());
        let entities: Vec<&Entity> = alert.entities.iter().filter(|e| e.is_one_thing()).collect();
        for e in &entities {
            conn.execute(
                "INSERT INTO risk_findings (entity, time, rule_id, title, risk, alert_id, summary, techniques, event_ids, repeat_of)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    e.to_string(),
                    t,
                    alert.rule_id,
                    alert.title,
                    alert.risk,
                    alert.id.to_string(),
                    alert.summary,
                    techniques,
                    event_ids,
                    repeat_of.map(|id| id.to_string())
                ],
            )?;
        }
        let since = t - self.cfg.retention_days * 86_400;
        let day = alert.time.date().to_string();
        let mut raised = Vec::new();
        for e in entities {
            let key = e.to_string();
            let rows = Self::load(&conn, &key, since, false)?;
            let scores = self.weigh_rows(&rows, t);
            let score: f64 = scores.iter().sum();
            if score < self.cfg.threshold {
                continue;
            }
            let fresh = conn.execute(
                "INSERT OR IGNORE INTO risk_alerted (entity, day) VALUES (?1, ?2)",
                params![key, day],
            )?;
            if fresh == 1 {
                raised.push(self.threshold_alert(e, &scores, &rows, alert.time));
            }
        }
        Ok(raised)
    }

    fn threshold_alert(
        &self,
        entity: &Entity,
        scores: &[f64],
        rows: &[Row],
        time: OffsetDateTime,
    ) -> Alert {
        let score: f64 = scores.iter().sum();
        let mut ranked: Vec<(f64, &Row)> = scores.iter().copied().zip(rows).collect();
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let listed: Vec<String> = ranked
            .iter()
            .take(10)
            .map(|(score, r)| format!("{} (+{score:.0})", r.title))
            .collect();
        let mut techniques: Vec<Technique> = rows
            .iter()
            .flat_map(|r| serde_json::from_str::<Vec<Technique>>(&r.techniques).unwrap_or_default())
            .collect();
        techniques.sort();
        techniques.dedup();
        let mut event_ids: Vec<Uuid> = ranked
            .iter()
            .flat_map(|(_, r)| serde_json::from_str::<Vec<Uuid>>(&r.event_ids).unwrap_or_default())
            .take(50)
            .collect();
        event_ids.dedup();
        Alert {
            id: Uuid::now_v7(),
            time,
            rule_id: THRESHOLD_RULE_ID.to_owned(),
            title: "Risk threshold exceeded".to_owned(),
            severity: if score >= self.cfg.threshold * 2.0 {
                Severity::Critical
            } else {
                Severity::High
            },
            risk: 0,
            techniques,
            entities: vec![entity.clone()],
            event_ids,
            summary: format!(
                "{entity} reached a risk score of {:.0} (threshold {:.0}) from {} findings: {}",
                score,
                self.cfg.threshold,
                rows.len(),
                listed.join(", ")
            ),
            server_name: None,
            incident_id: None,
        }
    }

    /// The entities with the highest current score, highest first.
    pub fn top_entities(
        &self,
        limit: usize,
        now: OffsetDateTime,
    ) -> Result<Vec<EntityRisk>, RbaError> {
        let conn = self.conn();
        let t = now.unix_timestamp();
        let since = t - self.cfg.retention_days * 86_400;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT entity, rule_id, risk, time FROM risk_findings f
             WHERE time >= ?1 AND NOT {EXPLAINED}"
        ))?;
        let mut found: HashMap<String, Vec<(String, u32, i64)>> = HashMap::new();
        let rows = stmt.query_map(params![since], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get(1)?, r.get(2)?, t - r.get::<_, i64>(3)?),
            ))
        })?;
        for row in rows {
            let (entity, finding) = row?;
            found.entry(entity).or_default().push(finding);
        }
        let mut out: Vec<EntityRisk> = found
            .into_iter()
            .filter_map(|(k, found)| {
                let findings: Vec<(&str, u32, i64)> =
                    found.iter().map(|f| (f.0.as_str(), f.1, f.2)).collect();
                let score: f64 = self.weigh(&findings).iter().sum();
                (score >= 1.0).then_some(EntityRisk {
                    entity: Entity::parse(&k)?,
                    score,
                    findings: findings.len(),
                })
            })
            .collect();
        out.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.entity.cmp(&b.entity))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// One entity's score and findings, newest first, with the explained ones marked and scoring
    /// zero. An unknown entity scores zero.
    pub fn entity(&self, entity: &Entity, now: OffsetDateTime) -> Result<EntityDetail, RbaError> {
        let conn = self.conn();
        let t = now.unix_timestamp();
        let rows = Self::load(
            &conn,
            &entity.to_string(),
            t - self.cfg.retention_days * 86_400,
            true,
        )?;
        // Weighed on their own: an explained finding must not halve one that counts.
        let counting: Vec<(&str, u32, i64)> = rows
            .iter()
            .filter(|r| !r.explained)
            .map(|r| (r.rule_id.as_str(), r.risk, t - r.time))
            .collect();
        let mut scores = self.weigh(&counting).into_iter();
        let findings: Vec<Finding> = rows
            .iter()
            .map(|r| {
                let score = if r.explained { None } else { scores.next() };
                (r, score.unwrap_or(0.0))
            })
            .map(|(r, score)| Finding {
                time: OffsetDateTime::from_unix_timestamp(r.time)
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH),
                score,
                rule_id: r.rule_id.clone(),
                title: r.title.clone(),
                risk: r.risk,
                summary: r.summary.clone(),
                alert_id: Uuid::parse_str(&r.alert_id).unwrap_or_default(),
                repeat_of: r
                    .repeat_of
                    .as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok()),
                explained: r.explained,
            })
            .collect();
        Ok(EntityDetail {
            entity: entity.clone(),
            score: findings.iter().map(|f| f.score).sum(),
            findings,
        })
    }

    /// Drops findings past retention and old once-a-day markers. Returns findings removed.
    pub fn prune(&self, now: OffsetDateTime) -> Result<usize, RbaError> {
        let conn = self.conn();
        let cutoff = now.unix_timestamp() - self.cfg.retention_days * 86_400;
        let n = conn.execute("DELETE FROM risk_findings WHERE time < ?1", params![cutoff])?;
        let day = (now - time::Duration::days(self.cfg.retention_days))
            .date()
            .to_string();
        conn.execute("DELETE FROM risk_alerted WHERE day < ?1", params![day])?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_core::{EntityKind, IncidentStatus};

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn alert(rule: &str, risk: u32, at: OffsetDateTime, user: &str) -> Alert {
        Alert {
            id: Uuid::now_v7(),
            time: at,
            rule_id: rule.into(),
            title: format!("{rule} title"),
            severity: Severity::Medium,
            risk,
            techniques: vec![Technique {
                id: "T1110".into(),
                tactic: "credential-access".into(),
            }],
            entities: vec![Entity::new(EntityKind::User, user)],
            event_ids: vec![Uuid::now_v7()],
            summary: "s".into(),
            server_name: None,
            incident_id: None,
        }
    }

    #[test]
    fn crossing_the_threshold_raises_one_alert_per_entity_per_day() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        assert!(
            rba.record(&alert("a", 40, t0(), "bob"), None)
                .unwrap()
                .is_empty()
        );
        assert!(
            rba.record(&alert("b", 40, t0(), "bob"), None)
                .unwrap()
                .is_empty()
        );
        let raised = rba.record(&alert("c", 40, t0(), "bob"), None).unwrap();
        assert_eq!(raised.len(), 1);
        let r = &raised[0];
        assert_eq!(r.title, "Risk threshold exceeded");
        assert_eq!(r.risk, 0);
        assert!(r.summary.contains("a title") && r.summary.contains("c title"));
        assert_eq!(r.techniques.len(), 1);
        assert_eq!(r.entities, vec![Entity::new(EntityKind::User, "bob")]);
        // More risk the same day: no second alert.
        assert!(
            rba.record(&alert("d", 40, t0(), "bob"), None)
                .unwrap()
                .is_empty()
        );
        // The next day, still over the threshold, alerts again.
        let next = t0() + time::Duration::days(1);
        assert_eq!(
            rba.record(&alert("e", 90, next, "bob"), None)
                .unwrap()
                .len(),
            1
        );
        // Another entity is independent.
        assert!(
            rba.record(&alert("a", 40, t0(), "amy"), None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_process_name_on_many_hosts_adds_up_no_risk() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let mut raised = Vec::new();
        for i in 0..10 {
            let mut a = alert("a", 15, t0(), "root");
            a.entities = vec![
                Entity::new(EntityKind::Process, "systemd"),
                Entity::new(EntityKind::User, "root"),
                Entity::new(EntityKind::Host, &format!("web{i}")),
            ];
            raised.extend(rba.record(&a, None).unwrap());
        }
        assert!(raised.is_empty(), "{}", raised[0].summary);
        let top = rba.top_entities(20, t0()).unwrap();
        assert_eq!(top.len(), 10);
        assert!(top.iter().all(|r| r.entity.kind == EntityKind::Host));
    }

    #[test]
    fn one_repeating_rule_does_not_add_up_to_an_attack() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        for i in 0..40 {
            let at = t0() + time::Duration::minutes(i);
            let raised = rba
                .record(&alert("volume", 45, at, "sensor"), None)
                .unwrap();
            assert!(raised.is_empty(), "{}", raised[0].summary);
        }
        let now = t0() + time::Duration::minutes(40);
        let sensor = rba
            .entity(&Entity::new(EntityKind::User, "sensor"), now)
            .unwrap();
        assert!(
            sensor.score > 80.0 && sensor.score < 90.0,
            "{}",
            sensor.score
        );
        let top = rba.top_entities(1, now).unwrap();
        assert!((top[0].score - sensor.score).abs() < 0.01);
        // A different finding on the same entity still takes it over.
        let raised = rba
            .record(&alert("login", 30, now, "sensor"), None)
            .unwrap();
        assert_eq!(raised.len(), 1);
        assert!(raised[0].summary.contains("login title (+30)"));
    }

    #[test]
    fn score_halves_every_24_hours() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        rba.record(&alert("a", 80, t0(), "bob"), None).unwrap();
        let bob = Entity::new(EntityKind::User, "bob");
        let now = rba.entity(&bob, t0()).unwrap();
        assert!((now.score - 80.0).abs() < 0.01);
        let later = rba.entity(&bob, t0() + time::Duration::hours(24)).unwrap();
        assert!((later.score - 40.0).abs() < 0.01);
        assert_eq!(later.findings.len(), 1);
        assert_eq!(later.findings[0].risk, 80);
    }

    #[test]
    fn decay_keeps_old_findings_from_crossing() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        rba.record(&alert("a", 80, t0(), "bob"), None).unwrap();
        // 80 decayed by two days is 20, so +60 is only 80.
        let later = t0() + time::Duration::days(2);
        assert!(
            rba.record(&alert("b", 60, later, "bob"), None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn top_entities_are_ordered_and_limited() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        rba.record(&alert("a", 30, t0(), "low"), None).unwrap();
        rba.record(&alert("a", 70, t0(), "mid"), None).unwrap();
        rba.record(&alert("a", 50, t0(), "mid"), None).unwrap();
        rba.record(&alert("a", 10, t0(), "tiny"), None).unwrap();
        let top = rba.top_entities(2, t0()).unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].entity.value, "mid");
        assert_eq!(top[0].findings, 2);
        assert_eq!(top[1].entity.value, "low");
        assert!(
            rba.entity(&Entity::new(EntityKind::User, "ghost"), t0())
                .unwrap()
                .findings
                .is_empty()
        );
    }

    #[test]
    fn zero_risk_and_threshold_alerts_add_nothing_and_prune_removes_old_rows() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        assert!(
            rba.record(&alert("a", 0, t0(), "bob"), None)
                .unwrap()
                .is_empty()
        );
        assert!(
            rba.record(&alert(THRESHOLD_RULE_ID, 500, t0(), "bob"), None)
                .unwrap()
                .is_empty()
        );
        assert!(rba.top_entities(5, t0()).unwrap().is_empty());
        rba.record(&alert("a", 50, t0(), "bob"), None).unwrap();
        assert_eq!(rba.prune(t0() + time::Duration::days(30)).unwrap(), 1);
    }

    #[test]
    fn the_threshold_is_configurable() {
        let rba = Rba::in_memory(RbaConfig {
            threshold: 30.0,
            ..RbaConfig::default()
        })
        .unwrap();
        assert_eq!(
            rba.record(&alert("a", 40, t0(), "bob"), None)
                .unwrap()
                .len(),
            1
        );
    }

    /// Stores the alert as an incident's, as the server does after scoring it.
    fn queue(rba: &Rba, a: &Alert) -> Uuid {
        secops_case::ingest_alert(&rba.conn(), a, a.time)
            .unwrap()
            .incident
            .incident
            .id
    }

    fn set_status(rba: &Rba, incident: Uuid, status: IncidentStatus, now: OffsetDateTime) {
        let patch = secops_case::IncidentPatch {
            status: Some(status),
            ..Default::default()
        };
        let who = secops_case::Caller::new("analyst", true);
        secops_case::update_incident(&rba.conn(), incident, &who, &patch, now).unwrap();
    }

    fn score_of(rba: &Rba, user: &str, now: OffsetDateTime) -> (f64, f64, usize) {
        let e = Entity::new(EntityKind::User, user);
        let page = rba.entity(&e, now).unwrap();
        let top = rba.top_entities(20, now).unwrap();
        let top = top.iter().find(|r| r.entity == e);
        (
            page.score.round(),
            top.map_or(0.0, |r| r.score.round()),
            top.map_or(0, |r| r.findings),
        )
    }

    #[test]
    fn only_a_benign_or_false_positive_incident_explains_a_finding() {
        use IncidentStatus::*;
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let a = alert("a", 60, t0(), "bob");
        rba.record(&a, None).unwrap();
        assert_eq!(score_of(&rba, "bob", t0()), (60.0, 60.0, 1), "not queued");
        let incident = queue(&rba, &a);
        assert_eq!(score_of(&rba, "bob", t0()), (60.0, 60.0, 1), "new");
        // Each closing is followed by a reopening, which makes the finding count again.
        for (status, score, findings) in [
            (ClosedBenign, 0.0, 0),
            (Triage, 60.0, 1),
            (ClosedFalsePositive, 0.0, 0),
            (Active, 60.0, 1),
            (ClosedTruePositive, 60.0, 1),
            (Contained, 60.0, 1),
        ] {
            set_status(&rba, incident, status, t0());
            assert_eq!(
                score_of(&rba, "bob", t0()),
                (score, score, findings),
                "{status:?}"
            );
            let page = rba
                .entity(&Entity::new(EntityKind::User, "bob"), t0())
                .unwrap();
            assert_eq!(page.findings.len(), 1, "{status:?}: still listed");
            assert_eq!(page.findings[0].explained, findings == 0, "{status:?}");
            assert_eq!(page.findings[0].risk, 60);
        }
    }

    #[test]
    fn explained_findings_do_not_reach_the_threshold_until_reopened() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let a = alert("a", 70, t0(), "bob");
        rba.record(&a, None).unwrap();
        let incident = queue(&rba, &a);
        set_status(&rba, incident, IncidentStatus::ClosedBenign, t0());
        let raised = rba.record(&alert("b", 40, t0(), "bob"), None).unwrap();
        assert!(raised.is_empty(), "{}", raised[0].summary);
        set_status(&rba, incident, IncidentStatus::Active, t0());
        let raised = rba.record(&alert("c", 10, t0(), "bob"), None).unwrap();
        assert_eq!(raised.len(), 1);
        assert!(raised[0].summary.contains("risk score of 120"));
        assert!(raised[0].summary.contains("a title (+70)"));
    }

    #[test]
    fn the_threshold_alert_names_only_findings_that_count() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let a = alert("a", 70, t0(), "bob");
        rba.record(&a, None).unwrap();
        let incident = queue(&rba, &a);
        set_status(&rba, incident, IncidentStatus::ClosedFalsePositive, t0());
        rba.record(&alert("b", 60, t0(), "bob"), None).unwrap();
        let raised = rba.record(&alert("c", 50, t0(), "bob"), None).unwrap();
        assert_eq!(raised.len(), 1);
        assert!(raised[0].summary.contains("from 2 findings"));
        assert!(!raised[0].summary.contains("a title"));
    }

    #[test]
    fn an_explained_finding_does_not_halve_one_that_counts() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let explained = alert("a", 80, t0(), "bob");
        rba.record(&explained, None).unwrap();
        let incident = queue(&rba, &explained);
        set_status(&rba, incident, IncidentStatus::ClosedBenign, t0());
        rba.record(&alert("a", 40, t0(), "bob"), None).unwrap();
        assert_eq!(score_of(&rba, "bob", t0()), (40.0, 40.0, 1));
    }

    #[test]
    fn a_throttled_repeat_goes_by_the_incident_of_the_alert_that_counted_it() {
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let first = alert("a", 40, t0(), "bob");
        rba.record(&first, None).unwrap();
        let incident = queue(&rba, &first);
        let repeat = alert("a", 40, t0(), "bob");
        rba.record(&repeat, Some(first.id)).unwrap();
        assert_eq!(score_of(&rba, "bob", t0()), (60.0, 60.0, 2));
        set_status(&rba, incident, IncidentStatus::ClosedBenign, t0());
        assert_eq!(score_of(&rba, "bob", t0()), (0.0, 0.0, 0));
        set_status(&rba, incident, IncidentStatus::Active, t0());
        assert_eq!(score_of(&rba, "bob", t0()), (60.0, 60.0, 2));
    }

    #[test]
    fn an_older_database_links_its_repeats_to_the_alert_open_at_the_time() {
        let minutes = time::Duration::minutes;
        let rba = Rba::in_memory(RbaConfig::default()).unwrap();
        let first = alert("a", 40, t0(), "bob");
        rba.record(&first, None).unwrap();
        let incident = queue(&rba, &first);
        // One repeat while the incident was open, one alert after it closed that was never queued,
        // and one of another rule.
        let repeat = alert("a", 40, t0() + minutes(5), "bob");
        rba.record(&repeat, None).unwrap();
        set_status(
            &rba,
            incident,
            IncidentStatus::ClosedBenign,
            t0() + minutes(10),
        );
        let later = alert("a", 40, t0() + minutes(20), "bob");
        rba.record(&later, None).unwrap();
        let other = alert("b", 30, t0() + minutes(5), "bob");
        rba.record(&other, None).unwrap();
        rba.conn()
            .execute_batch("ALTER TABLE risk_findings DROP COLUMN repeat_of")
            .unwrap();
        init(&rba.conn()).unwrap();
        init(&rba.conn()).unwrap();
        let page = rba
            .entity(&Entity::new(EntityKind::User, "bob"), t0() + minutes(20))
            .unwrap();
        let explained: Vec<(Uuid, Option<Uuid>)> = page
            .findings
            .iter()
            .filter(|f| f.explained)
            .map(|f| (f.alert_id, f.repeat_of))
            .collect();
        assert_eq!(explained, [(repeat.id, Some(first.id)), (first.id, None)]);
        let counting: Vec<Uuid> = page
            .findings
            .iter()
            .filter(|f| !f.explained)
            .map(|f| f.alert_id)
            .collect();
        assert_eq!(counting, [later.id, other.id]);
    }
}
