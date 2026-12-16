//! Rollout rings. A rollout carries one target (an OS snapshot date or an application
//! version) through the rings in order: the canary (one chosen sensor), the other sensors,
//! Graylog, the endpoint agents, and the secops server last. A ring is released to its
//! members only when the ring before it has been healthy for the soak time (24 hours for OS
//! updates, 2 hours for application updates by default) with no new alerts attributable to
//! it. Each ring runs automatically, waits for an approval, or is paused. Any failure halts
//! the whole rollout and raises an alert.
//!
//! This module is pure: the server stores rollouts and supplies an [`Observer`] that knows
//! the members, their reports and their health.

use crate::protocol::Kind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingId {
    Canary,
    Sensors,
    Graylog,
    Agents,
    Server,
}

pub const ORDER: [RingId; 5] = [
    RingId::Canary,
    RingId::Sensors,
    RingId::Graylog,
    RingId::Agents,
    RingId::Server,
];

impl RingId {
    pub fn as_str(&self) -> &'static str {
        match self {
            RingId::Canary => "canary",
            RingId::Sensors => "sensors",
            RingId::Graylog => "graylog",
            RingId::Agents => "agents",
            RingId::Server => "server",
        }
    }

    pub fn parse(s: &str) -> Option<RingId> {
        ORDER.into_iter().find(|r| r.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Automatic,
    Approve,
    Paused,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub modes: BTreeMap<RingId, Mode>,
    pub soak_os_hours: f64,
    pub soak_app_hours: f64,
    /// The canary sensor's name; the first sensor by name when unset.
    pub canary: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            modes: [
                (RingId::Canary, Mode::Automatic),
                (RingId::Sensors, Mode::Automatic),
                (RingId::Graylog, Mode::Approve),
                // Agents revert a bad binary by themselves, so they follow the sensors.
                (RingId::Agents, Mode::Automatic),
                (RingId::Server, Mode::Approve),
            ]
            .into(),
            soak_os_hours: 24.0,
            soak_app_hours: 2.0,
            canary: None,
        }
    }
}

impl Settings {
    pub fn mode(&self, r: RingId) -> Mode {
        self.modes
            .get(&r)
            .copied()
            .unwrap_or_else(|| Settings::default().modes[&r])
    }

    pub fn soak_secs(&self, kind: Kind) -> i64 {
        let h = match kind {
            Kind::Os => self.soak_os_hours,
            Kind::App => self.soak_app_hours,
        };
        (h.clamp(0.0, 24.0 * 30.0) * 3600.0) as i64
    }

    pub fn validate(&self) -> Result<(), String> {
        for (what, h) in [
            ("soak_os_hours", self.soak_os_hours),
            ("soak_app_hours", self.soak_app_hours),
        ] {
            if !(0.0..=720.0).contains(&h) || h.is_nan() {
                return Err(format!("{what} must be between 0 and 720"));
            }
        }
        if let Some(c) = &self.canary
            && !crate::protocol::is_name(c)
        {
            return Err("the canary is not a box name".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingStatus {
    Pending,
    AwaitingApproval,
    Paused,
    /// Released: members are updating.
    Deploying,
    /// Every member updated; healthy so far.
    Soaking,
    Done,
    Failed,
    /// No members for this kind of update.
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RingState {
    pub ring: RingId,
    pub status: RingStatus,
    #[serde(default)]
    pub members: Vec<String>,
    /// Unix seconds.
    pub started: Option<i64>,
    pub deployed: Option<i64>,
    pub approved_by: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStatus {
    Active,
    Halted,
    Done,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rollout {
    pub id: String,
    pub kind: Kind,
    /// A snapshot date (`os`) or a version (`app`).
    pub target: String,
    /// The bundle's sha256, for application rollouts.
    #[serde(default)]
    pub bundle: Option<String>,
    /// Going back on purpose.
    #[serde(default)]
    pub rollback: bool,
    pub status: RolloutStatus,
    pub rings: Vec<RingState>,
    pub created: i64,
    pub created_by: String,
    #[serde(default)]
    pub reason: Option<String>,
}

impl Rollout {
    pub fn new(id: &str, kind: Kind, target: &str, created_by: &str, now: i64) -> Rollout {
        Rollout {
            id: id.into(),
            kind,
            target: target.into(),
            bundle: None,
            rollback: false,
            status: RolloutStatus::Active,
            rings: ORDER
                .iter()
                .map(|r| RingState {
                    ring: *r,
                    status: RingStatus::Pending,
                    members: vec![],
                    started: None,
                    deployed: None,
                    approved_by: None,
                    note: String::new(),
                })
                .collect(),
            created: now,
            created_by: created_by.into(),
            reason: None,
        }
    }

    pub fn ring(&self, r: RingId) -> Option<&RingState> {
        self.rings.iter().find(|x| x.ring == r)
    }

    fn ring_mut(&mut self, r: RingId) -> Option<&mut RingState> {
        self.rings.iter_mut().find(|x| x.ring == r)
    }

    /// Whether members of `r` should be on this rollout's target now.
    pub fn released_to(&self, r: RingId) -> bool {
        match self.ring(r).map(|x| x.status) {
            Some(RingStatus::Done) => matches!(
                self.status,
                RolloutStatus::Active | RolloutStatus::Done | RolloutStatus::Halted
            ),
            Some(RingStatus::Deploying | RingStatus::Soaking) => {
                self.status == RolloutStatus::Active
            }
            _ => false,
        }
    }

    /// The ring being worked on, if the rollout is still going.
    pub fn current(&self) -> Option<&RingState> {
        if self.status != RolloutStatus::Active {
            return None;
        }
        self.rings
            .iter()
            .find(|r| !matches!(r.status, RingStatus::Done | RingStatus::Skipped))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberState {
    Pending,
    Ok,
    Failed(String),
}

/// Ring health over the soak: what counts against a release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// Service restarts or crashes after the update.
    pub crashes: u32,
    /// Members whose error log rate rose well above their own baseline.
    pub error_rate: Vec<String>,
    /// Members that stopped checking in or sending heartbeats.
    pub missing_heartbeats: Vec<String>,
    /// Sensors whose event rate dropped against their baseline.
    pub event_rate_drop: Vec<String>,
    /// New alerts on the members since the ring was released.
    pub new_alerts: u32,
}

impl Health {
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        if self.crashes > 0 {
            p.push(format!("{} process crashes", self.crashes));
        }
        if !self.error_rate.is_empty() {
            p.push(format!(
                "error log rate up on {}",
                self.error_rate.join(", ")
            ));
        }
        if !self.missing_heartbeats.is_empty() {
            p.push(format!(
                "no heartbeat from {}",
                self.missing_heartbeats.join(", ")
            ));
        }
        if !self.event_rate_drop.is_empty() {
            p.push(format!(
                "event rate dropped on {}",
                self.event_rate_drop.join(", ")
            ));
        }
        if self.new_alerts > 0 {
            p.push(format!("{} new alerts on the ring", self.new_alerts));
        }
        p
    }
}

pub trait Observer {
    /// The ring's members for this kind of update, the canary taken out of the sensors.
    fn members(&self, ring: RingId, kind: Kind, canary: Option<&str>) -> Vec<String>;
    /// How a member did on this rollout since the ring was released at `since`.
    fn member_state(&self, rollout: &Rollout, member: &str, since: i64) -> MemberState;
    fn health(&self, ring: RingId, members: &[String], since: i64) -> Health;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Released(RingId),
    AwaitingApproval(RingId),
    Deployed(RingId),
    Completed(RingId),
    Skipped(RingId),
    Halted { ring: RingId, reason: String },
    Done,
}

fn halt(r: &mut Rollout, ring: RingId, reason: String) -> Event {
    if let Some(s) = r.ring_mut(ring) {
        s.status = RingStatus::Failed;
        s.note = reason.clone();
    }
    r.status = RolloutStatus::Halted;
    r.reason = Some(format!("{}: {reason}", ring.as_str()));
    Event::Halted { ring, reason }
}

/// Moves a rollout as far as it can go now. Call on a timer and after reports.
pub fn advance(r: &mut Rollout, s: &Settings, obs: &dyn Observer, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    // Each pass either returns or moves one ring to Done or Skipped, so this ends.
    for _ in 0..=ORDER.len() {
        if r.status != RolloutStatus::Active {
            return events;
        }
        let Some(cur) = r.current().cloned() else {
            r.status = RolloutStatus::Done;
            events.push(Event::Done);
            return events;
        };
        let ring = cur.ring;
        let mode = s.mode(ring);
        match cur.status {
            RingStatus::Pending | RingStatus::Paused => {
                let members = obs.members(ring, r.kind, s.canary.as_deref());
                let st = r.ring_mut(ring).expect("ring exists");
                if members.is_empty() {
                    st.status = RingStatus::Skipped;
                    st.note = "no members".into();
                    events.push(Event::Skipped(ring));
                    continue;
                }
                st.members = members;
                match mode {
                    Mode::Paused => {
                        st.status = RingStatus::Paused;
                        return events;
                    }
                    Mode::Approve => {
                        st.status = RingStatus::AwaitingApproval;
                        events.push(Event::AwaitingApproval(ring));
                        return events;
                    }
                    Mode::Automatic => {
                        st.status = RingStatus::Deploying;
                        st.started = Some(now);
                        events.push(Event::Released(ring));
                        return events;
                    }
                }
            }
            RingStatus::AwaitingApproval => {
                if mode == Mode::Automatic {
                    let st = r.ring_mut(ring).expect("ring exists");
                    st.status = RingStatus::Deploying;
                    st.started = Some(now);
                    events.push(Event::Released(ring));
                } else if mode == Mode::Paused {
                    r.ring_mut(ring).expect("ring exists").status = RingStatus::Paused;
                }
                return events;
            }
            RingStatus::Deploying | RingStatus::Soaking => {
                let since = cur.started.unwrap_or(now);
                let mut failed = Vec::new();
                let mut pending = 0;
                for m in &cur.members {
                    match obs.member_state(r, m, since) {
                        MemberState::Ok => {}
                        MemberState::Pending => pending += 1,
                        MemberState::Failed(why) => failed.push(format!("{m}: {why}")),
                    }
                }
                if !failed.is_empty() {
                    events.push(halt(r, ring, failed.join("; ")));
                    return events;
                }
                let problems = obs.health(ring, &cur.members, since).problems();
                if !problems.is_empty() {
                    events.push(halt(r, ring, problems.join("; ")));
                    return events;
                }
                if pending > 0 {
                    return events;
                }
                let st = r.ring_mut(ring).expect("ring exists");
                if st.status == RingStatus::Deploying {
                    st.status = RingStatus::Soaking;
                    st.deployed = Some(now);
                    events.push(Event::Deployed(ring));
                }
                let soak = s.soak_secs(r.kind);
                let st = r.ring_mut(ring).expect("ring exists");
                if now - st.deployed.unwrap_or(now) < soak {
                    return events;
                }
                st.status = RingStatus::Done;
                events.push(Event::Completed(ring));
            }
            RingStatus::Done | RingStatus::Skipped | RingStatus::Failed => return events,
        }
    }
    events
}

/// An operator's approval for a ring that waits for one.
pub fn approve(r: &mut Rollout, ring: RingId, user: &str, now: i64) -> Result<(), String> {
    if r.status != RolloutStatus::Active {
        return Err("the rollout is not active".into());
    }
    let st = r.ring_mut(ring).ok_or_else(|| "no such ring".to_string())?;
    if st.status != RingStatus::AwaitingApproval {
        return Err(format!(
            "the {} ring is not waiting for approval",
            ring.as_str()
        ));
    }
    st.status = RingStatus::Deploying;
    st.started = Some(now);
    st.approved_by = Some(user.into());
    Ok(())
}

/// Stops a rollout by hand.
pub fn cancel(r: &mut Rollout, user: &str) -> Result<(), String> {
    if r.status != RolloutStatus::Active {
        return Err("the rollout is not active".into());
    }
    r.status = RolloutStatus::Cancelled;
    r.reason = Some(format!("cancelled by {user}"));
    Ok(())
}

/// Tries a halted rollout's failed ring again, ignoring reports from before.
pub fn retry(r: &mut Rollout) -> Result<(), String> {
    if r.status != RolloutStatus::Halted {
        return Err("only a halted rollout can be retried".into());
    }
    for st in r
        .rings
        .iter_mut()
        .filter(|s| s.status == RingStatus::Failed)
    {
        st.status = RingStatus::Pending;
        st.started = None;
        st.deployed = None;
        st.note.clear();
    }
    r.status = RolloutStatus::Active;
    r.reason = None;
    Ok(())
}

/// The target a member of `ring` should be on: the newest rollout of `kind` released to its
/// ring. Rollouts are given newest first.
pub fn target_for(rollouts: &[Rollout], ring: RingId, kind: Kind) -> Option<&Rollout> {
    rollouts
        .iter()
        .filter(|r| r.kind == kind)
        .find(|r| r.released_to(ring))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Obs {
        states: RefCell<BTreeMap<String, MemberState>>,
        health: RefCell<Health>,
        graylog: bool,
    }

    impl Observer for Obs {
        fn members(&self, ring: RingId, kind: Kind, canary: Option<&str>) -> Vec<String> {
            let c = canary.unwrap_or("sensor1");
            match ring {
                RingId::Canary => vec![c.into()],
                RingId::Sensors => ["sensor1", "sensor2", "sensor3", "sensor4"]
                    .iter()
                    .filter(|s| **s != c)
                    .map(|s| s.to_string())
                    .collect(),
                RingId::Graylog if self.graylog && kind == Kind::Os => vec!["graylog".into()],
                RingId::Agents if kind == Kind::App => vec!["web1".into()],
                RingId::Server => vec!["soc".into()],
                _ => vec![],
            }
        }
        fn member_state(&self, _: &Rollout, m: &str, _: i64) -> MemberState {
            self.states
                .borrow()
                .get(m)
                .cloned()
                .unwrap_or(MemberState::Pending)
        }
        fn health(&self, _: RingId, _: &[String], _: i64) -> Health {
            self.health.borrow().clone()
        }
    }

    fn all_ok(o: &Obs, names: &[&str]) {
        for n in names {
            o.states.borrow_mut().insert(n.to_string(), MemberState::Ok);
        }
    }

    fn status(r: &Rollout, ring: RingId) -> RingStatus {
        r.ring(ring).unwrap().status
    }

    const H: i64 = 3600;

    #[test]
    fn an_os_rollout_walks_the_rings_with_soak_and_approvals() {
        let o = Obs {
            graylog: true,
            ..Obs::default()
        };
        let s = Settings::default();
        let mut r = Rollout::new("r1", Kind::Os, "2026-12-14", "admin", 0);
        assert_eq!(
            advance(&mut r, &s, &o, 0),
            vec![Event::Released(RingId::Canary)]
        );
        assert!(r.released_to(RingId::Canary) && !r.released_to(RingId::Sensors));
        // The canary updates; it soaks for 24 hours before the sensors get the target.
        all_ok(&o, &["sensor1"]);
        assert_eq!(
            advance(&mut r, &s, &o, H),
            vec![Event::Deployed(RingId::Canary)]
        );
        assert!(advance(&mut r, &s, &o, 20 * H).is_empty());
        assert_eq!(
            advance(&mut r, &s, &o, 25 * H),
            vec![
                Event::Completed(RingId::Canary),
                Event::Released(RingId::Sensors)
            ]
        );
        all_ok(&o, &["sensor2", "sensor3", "sensor4"]);
        advance(&mut r, &s, &o, 26 * H);
        // Graylog waits for an approval; agents have no OS ring and are skipped later.
        assert_eq!(
            advance(&mut r, &s, &o, 50 * H),
            vec![
                Event::Completed(RingId::Sensors),
                Event::AwaitingApproval(RingId::Graylog)
            ]
        );
        assert!(
            advance(&mut r, &s, &o, 80 * H).is_empty(),
            "no approval, no release"
        );
        assert!(!r.released_to(RingId::Graylog));
        approve(&mut r, RingId::Graylog, "alice", 81 * H).unwrap();
        assert_eq!(
            r.ring(RingId::Graylog).unwrap().approved_by.as_deref(),
            Some("alice")
        );
        all_ok(&o, &["graylog"]);
        advance(&mut r, &s, &o, 82 * H);
        let ev = advance(&mut r, &s, &o, 106 * H);
        assert_eq!(
            ev,
            vec![
                Event::Completed(RingId::Graylog),
                Event::Skipped(RingId::Agents),
                Event::AwaitingApproval(RingId::Server)
            ]
        );
        approve(&mut r, RingId::Server, "alice", 107 * H).unwrap();
        all_ok(&o, &["soc"]);
        advance(&mut r, &s, &o, 108 * H);
        assert_eq!(
            advance(&mut r, &s, &o, 132 * H),
            vec![Event::Completed(RingId::Server), Event::Done]
        );
        assert_eq!(r.status, RolloutStatus::Done);
    }

    #[test]
    fn app_rollouts_soak_two_hours_and_skip_graylog() {
        let o = Obs::default();
        let mut s = Settings::default();
        s.modes.insert(RingId::Server, Mode::Automatic);
        let mut r = Rollout::new("r2", Kind::App, "0.2.0", "inbox", 0);
        advance(&mut r, &s, &o, 0);
        all_ok(
            &o,
            &["sensor1", "sensor2", "sensor3", "sensor4", "web1", "soc"],
        );
        advance(&mut r, &s, &o, 60);
        assert!(advance(&mut r, &s, &o, H).is_empty());
        let ev = advance(&mut r, &s, &o, 2 * H + 60);
        assert_eq!(
            ev,
            vec![
                Event::Completed(RingId::Canary),
                Event::Released(RingId::Sensors)
            ]
        );
        advance(&mut r, &s, &o, 2 * H + 120);
        let ev = advance(&mut r, &s, &o, 5 * H);
        assert_eq!(
            ev,
            vec![
                Event::Completed(RingId::Sensors),
                Event::Skipped(RingId::Graylog),
                Event::Released(RingId::Agents)
            ]
        );
    }

    #[test]
    fn a_failed_member_halts_the_rollout() {
        let o = Obs::default();
        let s = Settings::default();
        let mut r = Rollout::new("r3", Kind::App, "0.2.0", "admin", 0);
        advance(&mut r, &s, &o, 0);
        o.states.borrow_mut().insert(
            "sensor1".into(),
            MemberState::Failed("reverted: not healthy".into()),
        );
        let ev = advance(&mut r, &s, &o, 60);
        assert!(
            matches!(&ev[..], [Event::Halted { ring: RingId::Canary, reason }] if reason.contains("reverted"))
        );
        assert_eq!(r.status, RolloutStatus::Halted);
        assert!(
            !r.released_to(RingId::Canary),
            "a failed ring is not kept on the target"
        );
        assert!(
            advance(&mut r, &s, &o, 10 * H).is_empty(),
            "a halted rollout stays halted"
        );
        // A retry starts the failed ring over.
        o.states.borrow_mut().clear();
        retry(&mut r).unwrap();
        assert_eq!(
            advance(&mut r, &s, &o, 11 * H),
            vec![Event::Released(RingId::Canary)]
        );
    }

    #[test]
    fn health_problems_during_the_soak_halt_it() {
        let o = Obs::default();
        let s = Settings::default();
        let mut r = Rollout::new("r4", Kind::Os, "2026-12-14", "admin", 0);
        advance(&mut r, &s, &o, 0);
        all_ok(&o, &["sensor1"]);
        advance(&mut r, &s, &o, 60);
        assert_eq!(status(&r, RingId::Canary), RingStatus::Soaking);
        o.health.borrow_mut().event_rate_drop = vec!["sensor1".into()];
        o.health.borrow_mut().new_alerts = 2;
        let ev = advance(&mut r, &s, &o, 3 * H);
        match &ev[..] {
            [Event::Halted { reason, .. }] => {
                assert!(reason.contains("event rate dropped on sensor1"), "{reason}");
                assert!(reason.contains("2 new alerts"), "{reason}");
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn a_paused_ring_holds_until_its_mode_changes() {
        let o = Obs::default();
        let mut s = Settings::default();
        s.modes.insert(RingId::Canary, Mode::Paused);
        let mut r = Rollout::new("r5", Kind::App, "0.2.0", "admin", 0);
        assert!(advance(&mut r, &s, &o, 0).is_empty());
        assert_eq!(status(&r, RingId::Canary), RingStatus::Paused);
        assert!(!r.released_to(RingId::Canary));
        s.modes.insert(RingId::Canary, Mode::Automatic);
        assert_eq!(
            advance(&mut r, &s, &o, 60),
            vec![Event::Released(RingId::Canary)]
        );
        assert!(approve(&mut r, RingId::Canary, "x", 70).is_err());
    }

    #[test]
    fn the_chosen_canary_is_used_and_targets_follow_released_rings() {
        let o = Obs::default();
        let s = Settings {
            canary: Some("sensor3".into()),
            ..Settings::default()
        };
        let mut old = Rollout::new("r0", Kind::Os, "2026-12-01", "admin", 0);
        old.status = RolloutStatus::Done;
        for st in &mut old.rings {
            st.status = RingStatus::Done;
        }
        let mut r = Rollout::new("r6", Kind::Os, "2026-12-14", "admin", 10);
        advance(&mut r, &s, &o, 10);
        assert_eq!(r.ring(RingId::Canary).unwrap().members, vec!["sensor3"]);
        assert!(
            !r.ring(RingId::Sensors)
                .unwrap()
                .members
                .contains(&"sensor3".to_string())
        );
        let list = vec![r.clone(), old.clone()];
        assert_eq!(
            target_for(&list, RingId::Canary, Kind::Os).unwrap().target,
            "2026-12-14"
        );
        assert_eq!(
            target_for(&list, RingId::Sensors, Kind::Os).unwrap().target,
            "2026-12-01"
        );
        assert!(target_for(&list, RingId::Canary, Kind::App).is_none());
    }

    #[test]
    fn settings_validate() {
        assert!(Settings::default().validate().is_ok());
        let bad = Settings {
            soak_os_hours: -1.0,
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        let bad = Settings {
            canary: Some("../x".into()),
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
    }
}
