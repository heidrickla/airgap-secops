//! The server's side of the rollout rings: who is in each ring, how each member did, ring
//! health over the soak, and moving every active rollout on.

use super::store::{self, BoxRow};
use crate::app::App;
use rusqlite::Connection;
use secops_core::{Severity, TimeRange};
use secops_edr::AgentInfo;
use secops_store::{CmpOp, Filter, Store};
use secops_update::protocol::{AppTarget, CheckinResponse, Kind};
use secops_update::request::{Action, Request};
use secops_update::rings::{self, Event, Health, MemberState, RingId, Rollout, RolloutStatus};
use secops_update::{FileKind, Snapshot};
use time::OffsetDateTime;

pub struct ServerObserver<'a> {
    pub conn: &'a Connection,
    pub boxes: Vec<BoxRow>,
    pub agents: Vec<AgentInfo>,
    pub store: Option<&'a Store>,
    pub now: i64,
    pub stale_secs: i64,
}

fn agent_kind(a: &AgentInfo) -> FileKind {
    if a.os.to_ascii_lowercase().contains("windows") {
        FileKind::AgentWindows
    } else {
        FileKind::AgentLinux
    }
}

/// The component a box's application update replaces.
pub fn component(role: &str) -> Option<&'static str> {
    match role {
        "sensor" => Some("sensor"),
        "server" => Some("server"),
        _ => None,
    }
}

impl ServerObserver<'_> {
    fn sensors(&self) -> Vec<String> {
        self.boxes
            .iter()
            .filter(|b| b.role == "sensor")
            .map(|b| b.name.clone())
            .collect()
    }

    pub fn canary(&self, chosen: Option<&str>) -> Option<String> {
        let s = self.sensors();
        match chosen {
            Some(c) if s.iter().any(|x| x == c) => Some(c.into()),
            _ => s.into_iter().next(),
        }
    }

    fn count(&self, f: Filter, from: i64, to: i64) -> u64 {
        let Some(store) = self.store else { return 0 };
        let t =
            |s: i64| OffsetDateTime::from_unix_timestamp(s).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        store
            .count(
                &f,
                TimeRange {
                    from: t(from),
                    to: t(to),
                },
            )
            .unwrap_or(0)
    }
}

impl rings::Observer for ServerObserver<'_> {
    fn members(&self, ring: RingId, kind: Kind, canary: Option<&str>) -> Vec<String> {
        let canary = self.canary(canary);
        let role = |r: &str| -> Vec<String> {
            self.boxes
                .iter()
                .filter(|b| b.role == r)
                .map(|b| b.name.clone())
                .collect()
        };
        match ring {
            RingId::Canary => canary.into_iter().collect(),
            RingId::Sensors => self
                .sensors()
                .into_iter()
                .filter(|s| Some(s) != canary.as_ref())
                .collect(),
            // Graylog has no airgap-secops binary: it takes OS updates only.
            RingId::Graylog if kind == Kind::Os => role("graylog"),
            RingId::Graylog => vec![],
            // Endpoints are not Arch appliances: they take application updates only.
            RingId::Agents if kind == Kind::App => self
                .agents
                .iter()
                .filter(|a| !a.revoked && !a.sensor)
                .map(|a| a.id.clone())
                .collect(),
            RingId::Agents => vec![],
            RingId::Server => role("server"),
        }
    }

    fn member_state(&self, r: &Rollout, member: &str, since: i64) -> MemberState {
        if let Some(a) = self.agents.iter().find(|a| a.id == member) {
            if a.version == r.target {
                return MemberState::Ok;
            }
            return match store::agent_result(self.conn, member, &r.target, since) {
                Ok(Some((res, why))) if res != "confirmed" => {
                    MemberState::Failed(format!("agent {} {res}: {why}", a.hostname))
                }
                _ => MemberState::Pending,
            };
        }
        let Some(b) = self.boxes.iter().find(|b| b.name == member) else {
            return MemberState::Failed(format!("{member} is no longer known"));
        };
        let failed = store::reports(self.conn, Some(member), Some(&r.id), since, 50)
            .unwrap_or_default()
            .into_iter()
            .find(|x| {
                matches!(
                    x.outcome.as_str(),
                    "failed" | "rolled_back" | "rollback_failed"
                )
            });
        if let Some(f) = failed {
            return MemberState::Failed(format!("{member} {}: {}", f.step, f.detail));
        }
        let on_target = match r.kind {
            Kind::Os => b.os_snapshot.as_deref() == Some(r.target.as_str()) && !b.reboot_required,
            Kind::App => {
                component(&b.role)
                    .and_then(|c| b.versions.get(c))
                    .and_then(|v| v.as_str())
                    == Some(r.target.as_str())
            }
        };
        if on_target {
            MemberState::Ok
        } else {
            MemberState::Pending
        }
    }

    fn health(&self, _ring: RingId, members: &[String], since: i64) -> Health {
        let mut h = Health::default();
        let span = (self.now - since).max(60);
        for m in members {
            if let Some(a) = self.agents.iter().find(|a| &a.id == m) {
                if !a.online {
                    h.missing_heartbeats.push(a.hostname.clone());
                }
                if let Ok(Some((_, res, t))) = store::last_agent_result(self.conn, m)
                    && t >= since
                    && res != "confirmed"
                {
                    h.crashes += 1;
                }
                continue;
            }
            let Some(b) = self.boxes.iter().find(|b| &b.name == m) else {
                continue;
            };
            if self.now - b.last_checkin > self.stale_secs {
                h.missing_heartbeats.push(m.clone());
            }
            // Health checks that failed after the update finished count as crashes.
            h.crashes += store::reports(self.conn, Some(m), None, since, 200)
                .unwrap_or_default()
                .iter()
                .filter(|x| x.step == "health" && x.outcome == "failed")
                .count() as u32;
            let errs = |from, to| {
                self.count(
                    Filter::And(vec![
                        Filter::eq("host", m),
                        Filter::cmp("severity", CmpOp::Ge, "high"),
                    ]),
                    from,
                    to,
                )
            };
            let (before, after) = (errs(since - span, since), errs(since, self.now));
            if after >= 20 && after > before.saturating_mul(3) {
                h.error_rate.push(m.clone());
            }
            if b.role == "sensor" {
                let ev = |from, to| self.count(Filter::eq("host", m), from, to);
                let (before, after) = (ev(since - span, since), ev(since, self.now));
                if before >= 100 && after * 2 < before {
                    h.event_rate_drop.push(m.clone());
                }
            }
        }
        // Alerts on the members since release, other than patching's own.
        let names: Vec<String> = members
            .iter()
            .map(|m| {
                self.agents
                    .iter()
                    .find(|a| &a.id == m)
                    .map(|a| a.hostname.clone())
                    .unwrap_or_else(|| m.clone())
            })
            .collect();
        for n in names {
            h.new_alerts += self
                .conn
                .query_row(
                    "SELECT COUNT(DISTINCT a.id) FROM case_alerts a
                     JOIN case_alert_entities e ON e.alert_id = a.id
                     WHERE e.kind = 'host' AND e.value = ?1 AND a.time >= ?2
                       AND a.rule_id NOT LIKE 'patching-%'",
                    rusqlite::params![n, since.saturating_mul(1_000_000_000)],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0) as u32;
        }
        h
    }
}

pub fn observer<'a>(app: &'a App, conn: &'a Connection, with_store: bool) -> ServerObserver<'a> {
    let now = OffsetDateTime::now_utc();
    ServerObserver {
        conn,
        boxes: store::boxes(conn).unwrap_or_default(),
        agents: app.fleet.list_agents(now).unwrap_or_default(),
        store: with_store.then_some(&*app.store),
        now: now.unix_timestamp(),
        stale_secs: app.cfg.updates.checkin_stale_minutes * 60,
    }
}

/// Moves every active rollout on and acts on what happened.
pub fn advance_all(app: &App) {
    let events: Vec<(Rollout, Vec<Event>)> = {
        let conn = app.db();
        let settings = store::settings(&conn);
        let obs = observer(app, &conn, true);
        let mut out = Vec::new();
        for mut r in store::active_rollouts(&conn).unwrap_or_default() {
            let ev = rings::advance(&mut r, &settings, &obs, obs.now);
            if !ev.is_empty() {
                let _ = store::save_rollout(&conn, &r);
                out.push((r, ev));
            }
        }
        out
    };
    for (r, evs) in events {
        for e in evs {
            on_event(app, &r, &e);
        }
    }
}

pub fn on_event(app: &App, r: &Rollout, e: &Event) {
    let what = format!("{} {}", r.kind.as_str(), r.target);
    match e {
        Event::Released(ring) => {
            super::audit(
                app,
                "system",
                "updates.ring_released",
                &r.id,
                &format!("{what} to {}", ring.as_str()),
            );
            if *ring == RingId::Server && r.kind == Kind::App {
                server_request(app, r);
            }
        }
        Event::AwaitingApproval(ring) => {
            super::audit(
                app,
                "system",
                "updates.ring_awaiting_approval",
                &r.id,
                &format!("{what}: {}", ring.as_str()),
            );
        }
        Event::Deployed(ring) | Event::Completed(ring) | Event::Skipped(ring) => {
            let act = match e {
                Event::Deployed(_) => "updates.ring_deployed",
                Event::Completed(_) => "updates.ring_completed",
                _ => "updates.ring_skipped",
            };
            super::audit(
                app,
                "system",
                act,
                &r.id,
                &format!("{what}: {}", ring.as_str()),
            );
        }
        Event::Halted { ring, reason } => {
            super::audit(
                app,
                "system",
                "updates.rollout_halted",
                &r.id,
                &format!("{what} at {}: {reason}", ring.as_str()),
            );
            super::alert(
                app,
                Some(&format!("halt:{}:{}", r.id, ring.as_str())),
                "rollout-halted",
                Severity::High,
                &format!("Update rollout halted in the {} ring", ring.as_str()),
                None,
                &format!(
                    "The {what} rollout ({}) stopped in the {} ring: {reason}. No further ring gets it until someone retries or cancels it on the Updates page.",
                    r.id,
                    ring.as_str()
                ),
            );
        }
        Event::Done => {
            super::audit(app, "system", "updates.rollout_done", &r.id, &what);
        }
    }
}

/// Asks the helper on the server's own box to run the self-update now.
pub fn server_request(app: &App, r: &Rollout) {
    let Some(bundle) = r.bundle.clone() else {
        return;
    };
    let action = Action::AppUpdate {
        bundle,
        version: r.target.clone(),
        rollback: r.rollback,
    };
    if let Err(e) = write_request(app, Some(r.id.clone()), action) {
        tracing::warn!(error = %e, "the self-update request was not written; the helper's next check-in picks it up");
    }
}

pub fn write_request(app: &App, rollout: Option<String>, action: Action) -> Result<String, String> {
    let dir = app
        .cfg
        .updates
        .requests_dir
        .as_ref()
        .ok_or("updates.requests_dir is not set")?;
    let req = Request {
        id: uuid::Uuid::now_v7().simple().to_string()[..24].to_owned(),
        rollout,
        action,
    };
    req.validate()?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!(".{}.tmp", req.id));
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(req.file_name())).map_err(|e| e.to_string())?;
    Ok(req.id)
}

/// What a box's helper should do now, from the rollouts its ring is released to.
pub fn checkin_response(app: &App, conn: &Connection, b: &BoxRow) -> CheckinResponse {
    let settings = store::settings(conn);
    let rollouts = store::rollouts(conn, 200).unwrap_or_default();
    let obs = observer(app, conn, false);
    let ring = ring_of(&obs, &settings, b);
    let mut resp = CheckinResponse {
        run_now: b.patch_now,
        acknowledged: store::acks(conn)
            .unwrap_or_default()
            .into_iter()
            .map(|a| a.0)
            .collect(),
        ..Default::default()
    };
    if let Some(ring) = ring {
        if let Some(r) = rings::target_for(&rollouts, ring, Kind::Os) {
            resp.os_target = r.target.parse::<Snapshot>().ok();
            resp.os_rollout = Some(r.id.clone());
        }
        if component(&b.role).is_some()
            && let Some(r) = rings::target_for(&rollouts, ring, Kind::App)
            && let Some(bundle) = &r.bundle
        {
            resp.app_target = Some(AppTarget {
                version: r.target.clone(),
                bundle: bundle.clone(),
                rollout: r.id.clone(),
                rollback: r.rollback,
            });
        }
    }
    resp
}

pub fn ring_of(obs: &ServerObserver<'_>, s: &rings::Settings, b: &BoxRow) -> Option<RingId> {
    match b.role.as_str() {
        "sensor" if obs.canary(s.canary.as_deref()).as_deref() == Some(b.name.as_str()) => {
            Some(RingId::Canary)
        }
        "sensor" => Some(RingId::Sensors),
        "graylog" => Some(RingId::Graylog),
        "server" => Some(RingId::Server),
        _ => None,
    }
}

/// The update an agent should take, if its ring is released to one it is not on.
pub fn agent_offer(app: &App, agent_id: &str) -> Option<secops_core::agent::UpdateOffer> {
    let conn = app.db();
    let rollouts = store::rollouts(&conn, 200).ok()?;
    let r = rings::target_for(&rollouts, RingId::Agents, Kind::App)?;
    if r.status != RolloutStatus::Active && r.status != RolloutStatus::Done {
        return None;
    }
    let a = app.fleet.agent(agent_id, OffsetDateTime::now_utc()).ok()?;
    if a.version == r.target || a.revoked || a.sensor {
        return None;
    }
    // One try per version: an agent that reverted waits for the next release or a retry.
    if let Ok(Some((res, _))) = store::agent_result(&conn, agent_id, &r.target, r.created)
        && res != "confirmed"
    {
        return None;
    }
    let bundle = r.bundle.clone()?;
    let b = store::bundle(&conn, &bundle).ok()??;
    let kind = agent_kind(&a);
    let has = b.manifest["files"]
        .as_array()
        .is_some_and(|f| f.iter().any(|x| x["kind"] == kind.as_str()));
    has.then(|| secops_core::agent::UpdateOffer {
        version: r.target.clone(),
        bundle,
        rollout: r.id.clone(),
        rollback: r.rollback,
    })
}

pub fn agent_file_kind(app: &App, agent_id: &str) -> FileKind {
    app.fleet
        .agent(agent_id, OffsetDateTime::now_utc())
        .map(|a| agent_kind(&a))
        .unwrap_or(FileKind::AgentLinux)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_update::protocol::Checkin;
    use secops_update::rings::{Mode, RingStatus, Settings};
    use secops_update::window::Window;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        store::init(&c).unwrap();
        secops_case::init(&c).unwrap();
        c
    }

    fn add(c: &Connection, name: &str, role: &str, snap: &str, now: i64) {
        store::checkin(
            c,
            &Checkin {
                name: name.into(),
                role: secops_update::health::Role::parse(role).unwrap(),
                os_snapshot: Some(snap.parse().unwrap()),
                versions: Default::default(),
                window: Window::default(),
                reboot_required: false,
                probe_snapshot: None,
                pending: vec![],
                packages: vec![],
                held: vec![],
            },
            now,
        )
        .unwrap();
    }

    fn obs(c: &Connection, now: i64) -> ServerObserver<'_> {
        ServerObserver {
            conn: c,
            boxes: store::boxes(c).unwrap(),
            agents: vec![],
            store: None,
            now,
            stale_secs: 3 * 3600,
        }
    }

    #[test]
    fn an_os_rollout_walks_the_rings_with_soak_and_approval() {
        let c = conn();
        let t0 = 1_800_000_000;
        for (n, r) in [
            ("sensor1", "sensor"),
            ("sensor2", "sensor"),
            ("graylog", "graylog"),
            ("soc", "server"),
        ] {
            add(&c, n, r, "2026-12-01", t0);
        }
        let s = Settings::default();
        let mut r = Rollout::new("r-1", Kind::Os, "2026-12-14", "admin", t0);
        let ev = rings::advance(&mut r, &s, &obs(&c, t0), t0);
        assert!(ev.contains(&Event::Released(RingId::Canary)));
        assert_eq!(r.ring(RingId::Canary).unwrap().members, vec!["sensor1"]);
        // The canary's box gets the target; the others do not yet.
        let b1 = store::get_box(&c, "sensor1").unwrap().unwrap();
        let o = obs(&c, t0);
        assert_eq!(ring_of(&o, &s, &b1), Some(RingId::Canary));
        store::save_rollout(&c, &r).unwrap();
        let rollouts = store::rollouts(&c, 10).unwrap();
        assert!(rings::target_for(&rollouts, RingId::Canary, Kind::Os).is_some());
        assert!(rings::target_for(&rollouts, RingId::Sensors, Kind::Os).is_none());
        // The canary updates and soaks for 24 hours before the sensors get it.
        add(&c, "sensor1", "sensor", "2026-12-14", t0 + 600);
        rings::advance(&mut r, &s, &obs(&c, t0 + 600), t0 + 600);
        assert_eq!(r.ring(RingId::Canary).unwrap().status, RingStatus::Soaking);
        rings::advance(&mut r, &s, &obs(&c, t0 + 3600), t0 + 3600);
        assert_eq!(r.ring(RingId::Sensors).unwrap().status, RingStatus::Pending);
        let later = t0 + 600 + 24 * 3600 + 1;
        add(&c, "sensor1", "sensor", "2026-12-14", later - 10);
        add(&c, "sensor2", "sensor", "2026-12-01", later - 10);
        add(&c, "graylog", "graylog", "2026-12-01", later - 10);
        add(&c, "soc", "server", "2026-12-01", later - 10);
        let ev = rings::advance(&mut r, &s, &obs(&c, later), later);
        assert!(ev.contains(&Event::Released(RingId::Sensors)), "{ev:?}");
        // Graylog waits for an approval by default.
        add(&c, "sensor2", "sensor", "2026-12-14", later + 60);
        let ev = rings::advance(&mut r, &s, &obs(&c, later + 60), later + 60);
        assert_eq!(ev, vec![Event::Deployed(RingId::Sensors)]);
        let much_later = later + 60 + 24 * 3600 + 1;
        for n in ["sensor1", "sensor2"] {
            add(&c, n, "sensor", "2026-12-14", much_later - 10);
        }
        add(&c, "graylog", "graylog", "2026-12-01", much_later - 10);
        add(&c, "soc", "server", "2026-12-01", much_later - 10);
        let ev = rings::advance(&mut r, &s, &obs(&c, much_later), much_later);
        assert!(
            ev.contains(&Event::AwaitingApproval(RingId::Graylog)),
            "{ev:?}"
        );
        assert_eq!(s.mode(RingId::Graylog), Mode::Approve);
    }

    #[test]
    fn a_failure_report_halts_the_rollout() {
        let c = conn();
        let t0 = 1_800_000_000;
        add(&c, "sensor1", "sensor", "2026-12-01", t0);
        let s = Settings::default();
        let mut r = Rollout::new("r-2", Kind::Os, "2026-12-14", "admin", t0);
        rings::advance(&mut r, &s, &obs(&c, t0), t0);
        store::add_report(
            &c,
            &secops_update::protocol::Report {
                name: "sensor1".into(),
                kind: Kind::Os,
                rollout: Some("r-2".into()),
                target: "2026-12-14".into(),
                step: secops_update::protocol::Step::Postflight,
                outcome: secops_update::protocol::Outcome::RolledBack,
                detail: "nftables ruleset missing".into(),
                checks: vec![],
            },
            t0 + 60,
        )
        .unwrap();
        let ev = rings::advance(&mut r, &s, &obs(&c, t0 + 120), t0 + 120);
        assert!(
            matches!(&ev[..], [Event::Halted { ring: RingId::Canary, reason }] if reason.contains("nftables")),
            "{ev:?}"
        );
        assert_eq!(r.status, RolloutStatus::Halted);
        store::save_rollout(&c, &r).unwrap();
        let rollouts = store::rollouts(&c, 10).unwrap();
        assert!(rings::target_for(&rollouts, RingId::Sensors, Kind::Os).is_none());
    }

    #[test]
    fn new_alerts_on_a_member_count_against_the_soak() {
        let c = conn();
        let t0 = 1_800_000_000i64;
        add(&c, "sensor1", "sensor", "2026-12-14", t0);
        c.execute(
            "INSERT INTO case_alerts (id, time, rule_id, severity, status, incident_id, json) VALUES ('a1', ?1, 'ssh-brute-force', 'high', 'open', '', '{}'), ('a2', ?1, 'patching-rollout-halted', 'high', 'open', '', '{}')",
            [(t0 + 100) * 1_000_000_000],
        )
        .unwrap();
        c.execute(
            "INSERT INTO case_alert_entities (alert_id, kind, value) VALUES ('a1', 'host', 'sensor1'), ('a2', 'host', 'sensor1')",
            [],
        )
        .unwrap();
        let h =
            rings::Observer::health(&obs(&c, t0 + 200), RingId::Canary, &["sensor1".into()], t0);
        assert_eq!(h.new_alerts, 1, "patching's own alerts do not count");
        let h = rings::Observer::health(
            &obs(&c, t0 + 4 * 3600),
            RingId::Canary,
            &["sensor1".into()],
            t0,
        );
        assert_eq!(h.missing_heartbeats, vec!["sensor1"]);
    }
}
