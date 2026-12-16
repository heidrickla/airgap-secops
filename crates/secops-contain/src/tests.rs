//! The service and the HTTP client against the UniFi stand-in in `mock`.
//! Nothing here reaches a real console.

use crate::mock::{self, MockUnifi};
use crate::service::{ContainError, ContainService, Journal, Outcome, Peers, Request};
use crate::store::{Filter, Kind, State};
use crate::unifi::{Credentials, UnifiApi, UnifiError, UnifiHttp};
use crate::{Protected, Settings, UnifiBackend};
use secops_playbook::{Connector, ConnectorBackend, ConnectorCall, ConnectorKind, Operation};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Default)]
struct FakeJournal {
    audits: Mutex<Vec<(String, String, String, String)>>,
    timeline: Mutex<Vec<(Uuid, String, String)>>,
    alerts: HashMap<Uuid, Option<Uuid>>,
    incidents: Vec<Uuid>,
    approvals: HashMap<String, String>,
    upstream: Vec<(String, String)>,
    peer_asks: Mutex<Vec<Vec<String>>>,
}

impl Journal for FakeJournal {
    fn audit(&self, user: &str, action: &str, target: &str, detail: &str) {
        self.audits.lock().unwrap().push((
            user.into(),
            action.into(),
            target.into(),
            detail.into(),
        ));
    }
    fn alert_incident(&self, alert: Uuid) -> Result<Option<Uuid>, String> {
        self.alerts
            .get(&alert)
            .copied()
            .ok_or_else(|| "no alert".into())
    }
    fn incident_exists(&self, id: Uuid) -> bool {
        self.incidents.contains(&id)
    }
    fn timeline(&self, incident: Uuid, author: &str, text: &str, _data: Value) {
        self.timeline
            .lock()
            .unwrap()
            .push((incident, author.into(), text.into()));
    }
    fn run_approval(&self, run_id: &str) -> Option<String> {
        self.approvals.get(run_id).cloned()
    }
    fn upstream_hosts(&self) -> Vec<(String, String)> {
        self.upstream.clone()
    }
    fn peers(&self, nets: &[String], _now: OffsetDateTime) -> Result<Peers, String> {
        self.peer_asks.lock().unwrap().push(nets.to_vec());
        Ok(Peers {
            hosts: 12,
            connections: 40,
            sample: vec!["10.0.20.50".into()],
        })
    }
}

/// Names the tests resolve; anything else does not resolve.
fn fake_resolver() -> crate::Resolver {
    Arc::new(|name: &str| {
        let ips: &[&str] = match name {
            "bad.example" => &["203.0.113.7", "2001:db8:5::7"],
            "cdn.example" => &["104.16.1.1"],
            "feeds.example" => &["198.51.100.20"],
            "time.example" => &["198.51.100.123"],
            _ => &[],
        };
        ips.iter().map(|i| i.parse().unwrap()).collect()
    })
}

impl FakeJournal {
    fn actions(&self) -> Vec<String> {
        self.audits
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.1.clone())
            .collect()
    }
    fn notes(&self) -> Vec<String> {
        self.timeline
            .lock()
            .unwrap()
            .iter()
            .map(|t| t.2.clone())
            .collect()
    }
}

struct World {
    mock: MockUnifi,
    svc: Arc<ContainService>,
    journal: Arc<FakeJournal>,
    alert: Uuid,
    incident: Uuid,
}

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap()
}

fn world_with(mock: MockUnifi, tweak: impl FnOnce(&mut Settings)) -> World {
    let alert = Uuid::now_v7();
    let incident = Uuid::now_v7();
    let mut j = FakeJournal::default();
    j.alerts.insert(alert, Some(incident));
    j.incidents.push(incident);
    j.approvals.insert("run-approved".into(), "bob".into());
    j.upstream = vec![("feeds.example".into(), "an intel feed host".into())];
    let journal = Arc::new(j);
    let mut s = Settings {
        enabled: true,
        url: mock.url(),
        api_key_file: Some("/unused".into()),
        self_ips: vec!["10.0.10.61".into()],
        admin_macs: vec!["aa:bb:cc:00:00:99".into()],
        ..Settings::default()
    };
    tweak(&mut s);
    let base = Protected::from_settings(&s, &[], None);
    let api: Arc<dyn UnifiApi> = Arc::new(UnifiHttp::new(mock.config()));
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let svc = Arc::new(
        ContainService::new(conn, s, Some(api), journal.clone(), base)
            .unwrap()
            .with_resolver(fake_resolver()),
    );
    World {
        mock,
        svc,
        journal,
        alert,
        incident,
    }
}

fn world() -> World {
    world_with(MockUnifi::with_key(), |_| {})
}

impl World {
    fn ask(&self, kind: Kind, mac: Option<&str>, ip: Option<&str>) -> Request {
        let mut r = Request::new(kind, "amy");
        r.mac = mac.map(Into::into);
        r.ip = ip.map(Into::into);
        r.alert_id = Some(self.alert);
        r.approved_by = Some("amy".into());
        r.source = "ui".into();
        r
    }

    fn hole(&self, target: &str) -> Request {
        let mut r = Request::new(Kind::Blackhole, "amy");
        r.target = Some(target.into());
        r.alert_id = Some(self.alert);
        r.approved_by = Some("amy".into());
        r.source = "ui".into();
        r
    }

    fn applied(&self, r: Request) -> crate::Record {
        match self.svc.request(r, t0()).unwrap() {
            Outcome::Applied(rec) => rec,
            other => panic!("expected applied, got {other:?}"),
        }
    }
}

// --- the HTTP client -----------------------------------------------------

#[test]
fn the_api_key_client_reads_the_site_and_sends_the_key_on_every_call() {
    let m = MockUnifi::with_key();
    let api = UnifiHttp::new(m.config());
    let s = api.snapshot().unwrap();
    assert_eq!(s.devices.len(), 3);
    assert_eq!(s.networks.len(), 3);
    assert_eq!(s.clients.len(), 4, "three connected plus one only known");
    let phone = s.client(mock::PHONE_MAC).unwrap();
    assert_eq!(phone.label(), "Guest phone");
    assert_eq!(phone.network.as_deref(), Some("IoT"));
    let up = phone.uplink.as_ref().unwrap();
    assert_eq!(up.name.as_deref(), Some("U6 Pro - Office"));
    let tv = s.client_by_ip("10.0.20.51").unwrap();
    assert_eq!(tv.uplink.as_ref().unwrap().port, Some(7));
    assert!(!s.client(mock::PLUG_MAC).unwrap().online);
    let st = m.state();
    assert!(
        st.seen
            .iter()
            .all(|r| r.api_key.as_deref() == Some(mock::KEY))
    );
    assert!(
        st.seen
            .iter()
            .all(|r| r.path.starts_with("/proxy/network/api/s/default/"))
    );
}

#[test]
fn a_wrong_key_is_an_auth_error_without_the_key_in_it() {
    let m = MockUnifi::with_key();
    let mut cfg = m.config();
    cfg.credentials = Credentials::ApiKey("fake-wrong-key".into());
    let e = UnifiHttp::new(cfg).snapshot().unwrap_err();
    assert!(matches!(e, UnifiError::Auth(_)), "{e:?}");
    assert!(!e.to_string().contains("fake-wrong-key"));
}

#[test]
fn the_login_client_keeps_its_cookie_and_csrf_and_signs_in_again_after_a_401() {
    let m = MockUnifi::with_login();
    let api = UnifiHttp::new(m.config());
    api.snapshot().unwrap();
    api.stamgr("block-sta", mock::TV_MAC).unwrap();
    assert!(m.state().is_blocked(mock::TV_MAC));
    assert_eq!(m.state().logins, 1);
    m.state().expire_session = true;
    api.stamgr("unblock-sta", mock::TV_MAC).unwrap();
    assert_eq!(m.state().logins, 2, "signed in again once");
    assert!(!m.state().is_blocked(mock::TV_MAC));
    let st = m.state();
    let post = st
        .seen
        .iter()
        .rfind(|r| r.method == "POST" && r.path.ends_with("stamgr"))
        .unwrap();
    assert!(post.csrf.is_some() && post.cookie.as_deref().unwrap().contains("TOKEN="));
    assert!(st.seen.iter().all(|r| r.api_key.is_none()));
    drop(st);
    let mut cfg = m.config();
    cfg.credentials = Credentials::Login {
        username: mock::USER.into(),
        password: "fake-wrong".into(),
    };
    assert!(matches!(
        UnifiHttp::new(cfg).snapshot(),
        Err(UnifiError::Auth(_))
    ));
}

#[test]
fn unifi_errors_carry_its_message() {
    let m = MockUnifi::with_key();
    let api = UnifiHttp::new(m.config());
    let e = api.stamgr("block-sta", "aa:bb:cc:99:99:99").unwrap_err();
    assert_eq!(
        e,
        UnifiError::Api("cmd/stamgr: api.err.UnknownStation".into())
    );
    assert!(api.put_user("../x", &json!({})).is_err());
}

// --- containment ---------------------------------------------------------

#[test]
fn an_analyst_block_names_its_alert_expires_and_is_audited_and_on_the_timeline() {
    let w = world();
    let rec = w.applied(w.ask(Kind::Block, None, Some("10.0.20.50")));
    assert_eq!(rec.mac, mock::PHONE_MAC);
    assert_eq!(rec.state, State::Active);
    assert_eq!(rec.incident_id, Some(w.incident), "the alert's incident");
    assert_eq!(rec.approved_by.as_deref(), Some("amy"));
    assert_eq!(rec.expires, Some(t0() + Duration::minutes(60)));
    assert_eq!(rec.seconds_left, Some(3600));
    assert!(w.mock.state().is_blocked(mock::PHONE_MAC));
    assert_eq!(
        w.mock.state().commands(),
        vec![("block-sta".to_owned(), mock::PHONE_MAC.to_owned())]
    );
    assert_eq!(w.journal.actions(), vec!["contain.block"]);
    let notes = w.journal.notes();
    assert!(
        notes[0].contains("Blocked Guest phone") && notes[0].contains("lifted automatically"),
        "{notes:?}"
    );
    // The same client cannot be contained twice.
    let again = w
        .svc
        .request(w.ask(Kind::Block, Some(mock::PHONE_MAC), None), t0());
    assert!(matches!(again, Err(ContainError::Conflict(_))), "{again:?}");
}

#[test]
fn a_containment_must_name_a_real_alert_or_incident_and_a_sane_time() {
    let w = world();
    let mut r = w.ask(Kind::Block, Some(mock::TV_MAC), None);
    r.alert_id = None;
    assert!(
        matches!(w.svc.request(r.clone(), t0()), Err(ContainError::Invalid(m)) if m.contains("alert or incident"))
    );
    r.incident_id = Some(Uuid::now_v7());
    assert!(matches!(
        w.svc.request(r.clone(), t0()),
        Err(ContainError::NotFound(_))
    ));
    r.incident_id = Some(w.incident);
    r.minutes = Some(0);
    assert!(matches!(
        w.svc.request(r.clone(), t0()),
        Err(ContainError::Invalid(_))
    ));
    r.minutes = Some(crate::MAX_MINUTES + 1);
    assert!(matches!(
        w.svc.request(r.clone(), t0()),
        Err(ContainError::Invalid(_))
    ));
    let mut r = w.ask(Kind::Block, Some(mock::TV_MAC), None);
    r.alert_id = Some(Uuid::now_v7());
    assert!(
        matches!(w.svc.request(r, t0()), Err(ContainError::NotFound(m)) if m.starts_with("alert"))
    );
    let r = w.ask(Kind::Block, None, Some("203.0.113.9"));
    let e = w.svc.request(r, t0()).unwrap_err();
    assert!(e.to_string().contains("UniFi network"), "{e}");
    assert!(w.mock.state().commands().is_empty());
}

#[test]
fn protected_devices_are_refused_with_a_reason_before_unifi_changes_anything() {
    let w = world();
    // (mac, ip, the requester's address, what the reason must say)
    type Case<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, &'a str);
    let cases: [Case; 7] = [
        (Some(mock::GATEWAY_MAC), None, None, "the gateway (UDM Pro)"),
        (Some(mock::SWITCH_MAC), None, None, "a switch (Rack switch)"),
        (
            Some(mock::AP_MAC),
            None,
            None,
            "an access point (U6 Pro - Office)",
        ),
        (Some(mock::SOC_MAC), None, None, "this airgap-secops server"),
        (None, Some("10.0.10.61"), None, "this airgap-secops server"),
        (
            Some("aa:bb:cc:00:00:99"),
            None,
            None,
            "administrator's own device",
        ),
        (
            Some(mock::TV_MAC),
            None,
            Some("10.0.20.51"),
            "this request comes from",
        ),
    ];
    for (mac, ip, from, want) in cases {
        let mut r = w.ask(Kind::Block, mac, ip);
        r.requester_ip = from.map(Into::into);
        match w.svc.request(r, t0()) {
            Err(ContainError::Protected(why)) => assert!(why.contains(want), "{why}"),
            other => panic!("{want}: {other:?}"),
        }
    }
    assert!(w.mock.state().commands().is_empty());
    assert!(w.journal.actions().iter().all(|a| a == "contain.refused"));
    let c = w
        .svc
        .check(Some(mock::GATEWAY_MAC), None, None, t0())
        .unwrap();
    assert!(c.protected && c.reason.unwrap().contains("UDM Pro"));
    let c = w.svc.check(None, Some("10.0.20.51"), None, t0()).unwrap();
    assert!(!c.protected && c.client.unwrap().mac == mock::TV_MAC);
}

#[test]
fn expiry_lifts_the_block_and_a_failed_lift_is_tried_again() {
    let w = world();
    let mut r = w.ask(Kind::Block, Some(mock::TV_MAC), None);
    r.minutes = Some(15);
    let rec = w.applied(r);
    assert_eq!(w.svc.tick(t0() + Duration::minutes(14)).unwrap().expired, 0);
    w.mock.state().fail = Some(("cmd/stamgr".into(), 500));
    let rep = w.svc.tick(t0() + Duration::minutes(15)).unwrap();
    assert_eq!((rep.expired, rep.failed), (0, 1));
    let still = w.svc.get(rec.id, t0() + Duration::minutes(16)).unwrap();
    assert_eq!(still.state, State::Active);
    assert!(still.last_error.unwrap().contains("lifting it failed"));
    assert_eq!(still.seconds_left, Some(0));
    w.mock.state().fail = None;
    let rep = w.svc.tick(t0() + Duration::minutes(17)).unwrap();
    assert_eq!(rep.expired, 1);
    let done = w.svc.get(rec.id, t0() + Duration::minutes(18)).unwrap();
    assert_eq!(done.state, State::Expired);
    assert_eq!(done.ended_by.as_deref(), Some("system"));
    assert!(done.last_error.is_none());
    assert!(!w.mock.state().is_blocked(mock::TV_MAC));
    assert!(w.journal.actions().contains(&"contain.expire".to_owned()));
    assert!(w.journal.notes().last().unwrap().contains("expired"));
}

#[test]
fn release_now_lifts_it_early_and_a_unifi_failure_on_apply_leaves_nothing_in_force() {
    let w = world();
    let rec = w.applied(w.ask(Kind::Block, Some(mock::TV_MAC), None));
    let r = w
        .svc
        .release(rec.id, "bob", "false positive", t0() + Duration::minutes(5))
        .unwrap();
    assert_eq!(r.state, State::Released);
    assert_eq!(r.end_reason.as_deref(), Some("false positive"));
    assert!(!w.mock.state().is_blocked(mock::TV_MAC));
    assert!(matches!(
        w.svc.release(rec.id, "bob", "", t0()),
        Err(ContainError::Conflict(_))
    ));
    w.mock.state().fail = Some(("cmd/stamgr".into(), 500));
    let e = w
        .svc
        .request(w.ask(Kind::Block, Some(mock::TV_MAC), None), t0())
        .unwrap_err();
    assert!(matches!(e, ContainError::Unifi(_)));
    let failed = &w
        .svc
        .list(
            &Filter {
                states: vec![State::Failed],
                ..Filter::default()
            },
            t0(),
        )
        .unwrap()[0];
    assert!(failed.expires.is_none() && failed.last_error.is_some());
    assert!(w.journal.actions().contains(&"contain.failed".to_owned()));
}

fn call(action: &str, body: Value) -> ConnectorCall {
    ConnectorCall {
        operation: Operation::Action,
        action: Some(action.into()),
        method: None,
        path: None,
        body,
    }
}

fn unifi_connector() -> Connector {
    Connector {
        name: "unifi".into(),
        kind: ConnectorKind::Unifi,
        base_url: "https://10.0.10.1".into(),
        secret_ref: None,
    }
}

#[test]
fn a_playbook_without_an_approved_step_waits_for_an_analyst() {
    let w = world();
    let b = UnifiBackend::new(w.svc.clone());
    let out = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "unifi.block_client",
                json!({"ip": "10.0.20.51", "alert": w.alert.to_string(), "run": "run-unapproved",
                       "author": "playbook:new-device-beaconing", "minutes": 60}),
            ),
        )
        .unwrap();
    assert_eq!(out["state"], "pending");
    assert!(
        w.mock.state().commands().is_empty(),
        "nothing before approval"
    );
    let id: Uuid = out["containment"]["id"].as_str().unwrap().parse().unwrap();
    // A second request for the same client is refused while one waits.
    assert!(
        b.call(
            &unifi_connector(),
            None,
            &call(
                "block_client",
                json!({"mac": mock::TV_MAC, "alert": w.alert.to_string()})
            )
        )
        .unwrap_err()
        .contains("already has a pending")
    );
    let r = w.svc.approve(id, "carol", true, "", None, t0()).unwrap();
    assert_eq!(r.state, State::Active);
    assert_eq!(r.approved_by.as_deref(), Some("carol"));
    assert_eq!(r.requested_by, "playbook:new-device-beaconing");
    assert!(w.mock.state().is_blocked(mock::TV_MAC));
    assert!(matches!(
        w.svc.approve(id, "carol", true, "", None, t0()),
        Err(ContainError::Conflict(_))
    ));
    // unblock_client releases it.
    let out = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "unblock_client",
                json!({"mac": mock::TV_MAC, "author": "playbook:x"}),
            ),
        )
        .unwrap();
    assert_eq!(out["state"], "released");
    assert!(!w.mock.state().is_blocked(mock::TV_MAC));
    let acts = w.journal.actions();
    assert_eq!(
        acts,
        vec!["contain.request", "contain.block", "contain.release"]
    );
}

#[test]
fn a_playbook_whose_approval_step_was_approved_blocks_at_once() {
    let w = world();
    let b = UnifiBackend::new(w.svc.clone());
    let out = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "block_client",
                json!({"ip": "10.0.20.50", "incident": w.incident.to_string(), "run": "run-approved",
                       "author": "playbook:x"}),
            ),
        )
        .unwrap();
    assert_eq!(out["state"], "active");
    assert_eq!(out["containment"]["approved_by"], "bob");
    assert_eq!(out["containment"]["minutes"], 60, "the default");
    assert!(w.mock.state().is_blocked(mock::PHONE_MAC));
    // The connector refuses protected targets with the reason as the step error.
    let e = b
        .call(
            &unifi_connector(),
            None,
            &call("block_client", json!({"mac": mock::GATEWAY_MAC, "incident": w.incident.to_string(), "run": "run-approved"})),
        )
        .unwrap_err();
    assert!(e.contains("protected"), "{e}");
    assert!(
        b.call(
            &unifi_connector(),
            None,
            &ConnectorCall {
                operation: Operation::Notify,
                ..call("block_client", json!({}))
            }
        )
        .is_err()
    );
}

#[test]
fn dry_runs_check_everything_and_change_nothing() {
    let w = world();
    let b = UnifiBackend::new(w.svc.clone());
    let out = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "block_client",
                json!({"ip": "10.0.20.50", "alert": w.alert.to_string(), "dry_run": true}),
            ),
        )
        .unwrap();
    assert_eq!(out["dry_run"], true);
    assert_eq!(out["would"]["mac"], mock::PHONE_MAC);
    assert_eq!(out["would"]["approval"], "waits for an analyst's approval");
    let e = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "block_client",
                json!({"mac": mock::SWITCH_MAC, "alert": w.alert.to_string(), "dry_run": true}),
            ),
        )
        .unwrap_err();
    assert!(e.contains("Rack switch"));
    let out = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "unblock_client",
                json!({"mac": mock::PHONE_MAC, "dry_run": true}),
            ),
        )
        .unwrap();
    assert_eq!(out["dry_run"], true);
    assert!(w.mock.state().commands().is_empty());
    assert!(w.svc.list(&Filter::default(), t0()).unwrap().is_empty());
    assert!(
        w.journal.actions().is_empty(),
        "dry runs are not audited as refusals"
    );
}

#[test]
fn quarantine_gives_a_fixed_address_and_release_puts_the_old_settings_back() {
    let w = world_with(MockUnifi::with_key(), |s| {
        s.quarantine_network_id = Some(mock::QUARANTINE_NET.into());
        s.quarantine_ips = vec!["10.99.0.10".into()];
    });
    let rec = w.applied(w.ask(Kind::Quarantine, Some(mock::PHONE_MAC), None));
    assert_eq!(rec.quarantine_ip.as_deref(), Some("10.99.0.10"));
    {
        let st = w.mock.state();
        let u = st.user(mock::PHONE_MAC).unwrap();
        assert_eq!(u["network_id"], mock::QUARANTINE_NET);
        assert_eq!(u["fixed_ip"], "10.99.0.10");
        assert_eq!(
            st.commands(),
            vec![("kick-sta".to_owned(), mock::PHONE_MAC.to_owned())]
        );
    }
    // The one quarantine address is taken.
    let e = w
        .svc
        .request(w.ask(Kind::Quarantine, Some(mock::TV_MAC), None), t0())
        .unwrap_err();
    assert!(e.to_string().contains("in use"), "{e}");
    w.svc.release(rec.id, "amy", "", t0()).unwrap();
    let st = w.mock.state();
    let u = st.user(mock::PHONE_MAC).unwrap();
    assert_eq!(u["network_id"], "net-iot");
    assert_eq!(u["fixed_ip"], "10.0.20.50");
    assert_eq!(u["use_fixedip"], true);
}

#[test]
fn quarantine_without_an_address_pool_uses_a_network_override() {
    let w = world_with(MockUnifi::with_key(), |s| {
        s.quarantine_network_id = Some(mock::QUARANTINE_NET.into());
    });
    let rec = w.applied(w.ask(Kind::Quarantine, Some(mock::TV_MAC), None));
    assert!(rec.quarantine_ip.is_none());
    assert_eq!(
        w.mock.state().user(mock::TV_MAC).unwrap()["virtual_network_override_id"],
        mock::QUARANTINE_NET
    );
    w.svc.release(rec.id, "amy", "", t0()).unwrap();
    let st = w.mock.state();
    let u = st.user(mock::TV_MAC).unwrap();
    assert_eq!(u["virtual_network_override_enabled"], false);
    assert_eq!(u["use_fixedip"], false);
    assert_eq!(u["network_id"], "net-iot");
}

#[test]
fn quarantine_is_refused_until_a_network_is_configured() {
    let w = world();
    let e = w
        .svc
        .request(w.ask(Kind::Quarantine, Some(mock::TV_MAC), None), t0())
        .unwrap_err();
    assert!(e.to_string().contains("quarantine_network_id"), "{e}");
}

#[test]
fn rejected_and_unanswered_requests_end_without_touching_unifi() {
    let w = world();
    let mut r = w.ask(Kind::Block, Some(mock::TV_MAC), None);
    r.approved_by = None;
    let Outcome::Pending(p) = w.svc.request(r.clone(), t0()).unwrap() else {
        panic!("pending")
    };
    let rej = w
        .svc
        .approve(p.id, "bob", false, "it is the TV", None, t0())
        .unwrap();
    assert_eq!(rej.state, State::Rejected);
    assert_eq!(rej.end_reason.as_deref(), Some("it is the TV"));
    let Outcome::Pending(p2) = w.svc.request(r, t0()).unwrap() else {
        panic!("pending")
    };
    assert_eq!(w.svc.tick(t0() + Duration::hours(23)).unwrap().lapsed, 0);
    assert_eq!(w.svc.tick(t0() + Duration::hours(25)).unwrap().lapsed, 1);
    assert_eq!(w.svc.get(p2.id, t0()).unwrap().state, State::Lapsed);
    assert!(w.mock.state().commands().is_empty());
}

#[test]
fn approval_checks_the_protected_list_again() {
    let w = world();
    let mut r = w.ask(Kind::Block, Some(mock::TV_MAC), None);
    r.approved_by = None;
    let Outcome::Pending(p) = w.svc.request(r, t0()).unwrap() else {
        panic!("pending")
    };
    // The approving analyst works from the TV's address.
    let e = w
        .svc
        .approve(p.id, "bob", true, "", Some("10.0.20.51"), t0())
        .unwrap_err();
    assert!(matches!(e, ContainError::Protected(_)));
    assert_eq!(w.svc.get(p.id, t0()).unwrap().state, State::Pending);
}

#[test]
fn with_unifi_off_actions_refuse_and_listings_still_work() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let svc = ContainService::new(
        conn,
        Settings::default(),
        None,
        Arc::new(FakeJournal::default()),
        Protected::default(),
    )
    .unwrap();
    assert!(!svc.enabled());
    assert_eq!(svc.status()["enabled"], false);
    let e = svc
        .request(Request::new(Kind::Block, "amy"), t0())
        .unwrap_err();
    assert!(matches!(e, ContainError::Disabled));
    assert!(svc.list(&Filter::default(), t0()).unwrap().is_empty());
    assert_eq!(svc.tick(t0()).unwrap(), Default::default());
}

#[test]
fn listings_use_the_cache_and_actions_read_unifi_fresh() {
    let w = world();
    w.svc.snapshot(t0(), false).unwrap();
    w.svc.snapshot(t0() + Duration::seconds(5), false).unwrap();
    let reads = || {
        w.mock
            .state()
            .seen
            .iter()
            .filter(|s| s.path.ends_with("stat/sta"))
            .count()
    };
    assert_eq!(reads(), 1);
    w.svc.snapshot(t0() + Duration::seconds(31), false).unwrap();
    assert_eq!(reads(), 2);
    w.applied(w.ask(Kind::Block, Some(mock::TV_MAC), None));
    assert_eq!(reads(), 3);
}

// --- blackholing outside addresses ----------------------------------------

const V4_LIST: &str = "airgap-secops-blackhole-ipv4";
const V6_LIST: &str = "airgap-secops-blackhole-ipv6";

fn ours(st: &mock::MockState) -> Vec<Value> {
    st.policies
        .iter()
        .filter(|p| {
            p["name"]
                .as_str()
                .unwrap_or("")
                .starts_with("airgap-secops-blackhole")
        })
        .cloned()
        .collect()
}

fn posts(st: &mock::MockState, what: &str) -> usize {
    st.v1_calls()
        .iter()
        .filter(|(m, p)| m == "POST" && p == what)
        .count()
}

#[test]
fn the_list_and_drop_policies_are_made_once_and_reused() {
    let w = world();
    let rec = w.applied(w.hole("203.0.113.7"));
    assert_eq!(rec.action, Kind::Blackhole);
    assert_eq!(rec.addresses, vec!["203.0.113.7"]);
    assert_eq!(rec.peers, Some(12));
    {
        let st = w.mock.state();
        assert_eq!(
            st.list_members(V4_LIST).unwrap(),
            vec!["192.0.2.1", "203.0.113.7"],
            "the documentation placeholder keeps the list from being empty"
        );
        assert!(
            st.list_members(V6_LIST).is_none(),
            "IPv6 is made on first IPv6 use"
        );
        let mine = ours(&st);
        let mut names: Vec<&str> = mine.iter().map(|p| p["name"].as_str().unwrap()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "airgap-secops-blackhole ipv4 External to Gateway",
                "airgap-secops-blackhole ipv4 External to Hotspot",
                "airgap-secops-blackhole ipv4 External to Internal",
                "airgap-secops-blackhole ipv4 Hotspot to External",
                "airgap-secops-blackhole ipv4 Internal to External",
            ]
        );
        let list_id = st.lists[0]["id"].clone();
        for p in &mine {
            assert_eq!(p["action"]["type"], "BLOCK");
            assert_eq!(p["ipProtocolScope"]["ipVersion"], "IPV4");
            let outbound = p["name"].as_str().unwrap().ends_with("to External");
            let side = if outbound { "destination" } else { "source" };
            let f = &p[side]["trafficFilter"]["ipAddressFilter"];
            assert_eq!(f["type"], "TRAFFIC_MATCHING_LIST");
            assert_eq!(f["trafficMatchingListId"], list_id);
            // First in its zone pair, ahead of every allow rule.
            let (before, _) = st.order(
                p["source"]["zoneId"].as_str().unwrap(),
                p["destination"]["zoneId"].as_str().unwrap(),
            );
            assert_eq!(before.first(), p["id"].as_str().map(str::to_owned).as_ref());
        }
        // The admin's own policy is untouched and keeps its place after ours.
        let (before, after) = st.order(mock::ZONE_INTERNAL, mock::ZONE_EXTERNAL);
        assert_eq!(before.len(), 2);
        assert_eq!(before[1], mock::USER_POLICY);
        assert!(after.is_empty());
        assert_eq!(st.policy("Allow office VPN").unwrap()["enabled"], true);
        assert!(
            !st.v1_calls().iter().any(|(m, p)| m != "GET"
                && m != "POST"
                && p.starts_with("firewall/policies/policy")),
            "no policy is edited or deleted"
        );
        assert!(
            st.v1_calls()
                .iter()
                .filter(|(m, p)| m == "PUT" && p.starts_with("firewall/policies/"))
                .all(|(_, p)| p == "firewall/policies/ordering")
        );
        assert_eq!(posts(&st, "firewall/policies"), 5);
        assert_eq!(posts(&st, "traffic-matching-lists"), 1);
    }
    assert_eq!(
        w.journal
            .actions()
            .iter()
            .filter(|a| *a == "contain.blackhole_setup")
            .count(),
        1
    );
    // A second blackhole only changes the members.
    w.applied(w.hole("203.0.113.8"));
    {
        let st = w.mock.state();
        assert_eq!(
            st.list_members(V4_LIST).unwrap(),
            vec!["192.0.2.1", "203.0.113.7", "203.0.113.8"]
        );
        assert_eq!(posts(&st, "firewall/policies"), 5);
        assert_eq!(posts(&st, "traffic-matching-lists"), 1);
        assert_eq!(
            ours(&st).len(),
            5,
            "a hundred blackholes still cost the same policies"
        );
    }
    // After a restart the list and policies are found by name and adopted.
    let again = UnifiHttp::new(w.mock.config());
    let done = again
        .set_blackhole(crate::Family::V4, &["203.0.113.7/32".parse().unwrap()])
        .unwrap();
    assert!(!done.created_list && done.created_policies.is_empty());
    assert_eq!(done.policies.len(), 5);
    let st = w.mock.state();
    assert_eq!(posts(&st, "firewall/policies"), 5);
    assert_eq!(posts(&st, "traffic-matching-lists"), 1);
    assert_eq!(
        st.list_members(V4_LIST).unwrap(),
        vec!["192.0.2.1", "203.0.113.7"]
    );
}

#[test]
fn expiry_and_release_now_take_the_member_out_again() {
    let w = world();
    let mut r = w.hole("203.0.113.7");
    r.minutes = Some(60);
    let first = w.applied(r);
    let mut r = w.hole("2001:db8:7::1");
    r.minutes = Some(120);
    let second = w.applied(r);
    assert_eq!(
        w.mock.state().list_members(V6_LIST).unwrap(),
        vec!["2001:db8::1", "2001:db8:7::1"]
    );
    assert_eq!(w.svc.tick(t0() + Duration::minutes(59)).unwrap().expired, 0);
    let rep = w.svc.tick(t0() + Duration::minutes(60)).unwrap();
    assert_eq!(rep.expired, 1);
    assert_eq!(
        w.mock.state().list_members(V4_LIST).unwrap(),
        vec!["192.0.2.1"]
    );
    assert_eq!(
        w.mock.state().list_members(V6_LIST).unwrap().len(),
        2,
        "the other family is left alone"
    );
    let done = w.svc.get(first.id, t0() + Duration::minutes(61)).unwrap();
    assert_eq!(done.state, State::Expired);
    assert!(w.journal.actions().contains(&"contain.expire".to_owned()));
    assert!(
        w.journal
            .notes()
            .last()
            .unwrap()
            .contains("The blackhole of 203.0.113.7 expired after 1 hour")
    );
    // Release now; a failed lift stays active and is tried again.
    w.mock.state().fail = Some(("traffic-matching-lists".into(), 500));
    assert!(matches!(
        w.svc
            .release(second.id, "bob", "", t0() + Duration::minutes(5)),
        Err(ContainError::Unifi(_))
    ));
    assert_eq!(w.svc.get(second.id, t0()).unwrap().state, State::Active);
    w.mock.state().fail = None;
    let r = w
        .svc
        .release_blackhole("2001:db8:7::1", "bob", "done", t0() + Duration::minutes(6))
        .unwrap();
    assert_eq!(r.state, State::Released);
    assert_eq!(
        w.mock.state().list_members(V6_LIST).unwrap(),
        vec!["2001:db8::1"]
    );
    assert!(w.journal.actions().contains(&"contain.release".to_owned()));
}

#[test]
fn protected_ranges_and_lists_are_refused_before_unifi_changes() {
    let w = world_with(MockUnifi::with_key(), |s| {
        s.resolvers = vec!["9.9.9.9".into()];
        s.ntp_servers = vec!["time.example".into()];
        s.never_blackhole = vec!["203.0.113.99".into()];
    });
    let cases = [
        ("10.1.2.3", "RFC 1918"),
        ("192.168.1.0/24", "RFC 1918"),
        ("100.64.0.1", "carrier-grade NAT"),
        ("127.0.0.1", "loopback"),
        ("169.254.10.10", "link-local"),
        ("224.0.0.251", "multicast"),
        ("ff02::1", "multicast"),
        ("fd00::5", "unique local"),
        ("104.16.1.1", "Cloudflare"),
        ("cdn.example", "Cloudflare"),
        ("9.9.9.9", "DNS resolver"),
        ("198.51.100.123", "NTP server"),
        ("198.51.100.20", "intel feed host"),
        ("203.0.113.99", "never_blackhole"),
        (mock::WAN_IP, "WAN address"),
        (mock::WAN_GATEWAY, "WAN address"),
    ];
    for (target, why) in cases {
        match w.svc.request(w.hole(target), t0()) {
            Err(ContainError::Protected(m)) => assert!(m.contains(why), "{target}: {m}"),
            other => panic!("{target} was not refused: {other:?}"),
        }
    }
    let st = w.mock.state();
    assert!(
        st.v1_calls().is_empty(),
        "nothing reached the Integration API: {:?}",
        st.v1_calls()
    );
    drop(st);
    assert_eq!(
        w.journal
            .actions()
            .iter()
            .filter(|a| *a == "contain.refused")
            .count(),
        cases.len()
    );
    assert!(w.svc.list(&Filter::default(), t0()).unwrap().is_empty());
    // Cloudflare can be allowed explicitly.
    let w = world_with(MockUnifi::with_key(), |s| s.allow_cloudflare = true);
    assert_eq!(w.applied(w.hole("104.16.1.1")).state, State::Active);
}

#[test]
fn a_wide_network_needs_the_explicit_flag() {
    let w = world();
    for target in ["203.0.112.0/23", "2001:db8:100::/47"] {
        match w.svc.request(w.hole(target), t0()) {
            Err(ContainError::Protected(m)) => assert!(m.contains("wide flag"), "{m}"),
            other => panic!("{target}: {other:?}"),
        }
    }
    let ok = w.applied(w.hole("203.0.114.0/24"));
    assert!(!ok.wide);
    let mut r = w.hole("203.0.112.0/23");
    r.wide = true;
    let wide = w.applied(r);
    assert!(wide.wide);
    assert_eq!(wide.target.as_deref(), Some("203.0.112.0/23"));
    let mut r = w.hole("2001:db8:100::/48");
    r.wide = false;
    w.applied(r);
    let st = w.mock.state();
    let items = &st.lists.iter().find(|l| l["name"] == V4_LIST).unwrap()["items"];
    assert!(
        items
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["type"] == "SUBNET" && i["value"] == "203.0.112.0/23")
    );
    drop(st);
    // Overlapping an open blackhole is a conflict.
    assert!(matches!(
        w.svc.request(w.hole("203.0.112.9"), t0()),
        Err(ContainError::Conflict(_))
    ));
    let c = w
        .svc
        .check_blackhole("203.0.110.0/23", false, t0())
        .unwrap();
    assert!(c.wide && c.wide_required && !c.allowed);
    assert!(c.reason.is_none(), "the wide flag is asked for on its own");
    let c = w.svc.check_blackhole("203.0.110.0/23", true, t0()).unwrap();
    assert!(c.allowed && !c.wide_required);
}

#[test]
fn a_domain_is_resolved_when_asked_and_its_addresses_blackholed() {
    let w = world();
    let rec = w.applied(w.hole("Bad.Example."));
    assert_eq!(rec.domain.as_deref(), Some("bad.example"));
    assert_eq!(rec.target.as_deref(), Some("bad.example"));
    assert_eq!(rec.addresses, vec!["203.0.113.7", "2001:db8:5::7"]);
    {
        let st = w.mock.state();
        assert!(
            st.list_members(V4_LIST)
                .unwrap()
                .contains(&"203.0.113.7".to_owned())
        );
        assert!(
            st.list_members(V6_LIST)
                .unwrap()
                .contains(&"2001:db8:5::7".to_owned())
        );
        assert_eq!(ours(&st).len(), 10, "five per family");
    }
    assert!(
        w.journal
            .notes()
            .last()
            .unwrap()
            .contains("Blackholed bad.example (203.0.113.7, 2001:db8:5::7)")
    );
    assert_eq!(
        w.journal.peer_asks.lock().unwrap().last().unwrap(),
        &vec!["203.0.113.7".to_owned(), "2001:db8:5::7".to_owned()]
    );
    assert!(matches!(
        w.svc.request(w.hole("203.0.113.7"), t0()),
        Err(ContainError::Conflict(_))
    ));
    assert!(matches!(
        w.svc.request(w.hole("nothing.example"), t0()),
        Err(ContainError::Invalid(m)) if m.contains("does not resolve")
    ));
    assert!(matches!(
        w.svc.request(w.hole("not a target"), t0()),
        Err(ContainError::Invalid(_))
    ));
    w.svc
        .release_blackhole("bad.example", "bob", "", t0())
        .unwrap();
    let st = w.mock.state();
    assert_eq!(st.list_members(V4_LIST).unwrap(), vec!["192.0.2.1"]);
    assert_eq!(st.list_members(V6_LIST).unwrap(), vec!["2001:db8::1"]);
}

#[test]
fn the_check_counts_peers_and_changes_nothing() {
    let w = world();
    let c = w.svc.check_blackhole("203.0.113.7", false, t0()).unwrap();
    assert!(c.allowed && c.reason.is_none() && !c.wide);
    assert_eq!(c.peers.as_ref().unwrap().hosts, 12);
    let c = w.svc.check_blackhole("10.0.0.1", false, t0()).unwrap();
    assert!(!c.allowed && c.reason.unwrap().contains("RFC 1918"));
    assert!(w.mock.state().v1_calls().is_empty());
    assert!(w.journal.audits.lock().unwrap().is_empty());
}

#[test]
fn blackholing_needs_an_api_key_and_a_failure_leaves_nothing_in_force() {
    let w = world_with(MockUnifi::with_login(), |s| {
        s.api_key_file = None;
        s.username = Some(mock::USER.into());
        s.password_file = Some("/unused".into());
    });
    match w.svc.request(w.hole("203.0.113.7"), t0()) {
        Err(ContainError::Invalid(m)) => assert!(m.contains("api_key_file"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(w.svc.status()["blackhole"]["enabled"], false);
    let w = world();
    assert_eq!(w.svc.status()["blackhole"]["enabled"], true);
    w.mock.state().fail = Some(("firewall/policies".into(), 500));
    assert!(matches!(
        w.svc.request(w.hole("203.0.113.7"), t0()),
        Err(ContainError::Unifi(_))
    ));
    let failed = &w.svc.list(&Filter::default(), t0()).unwrap()[0];
    assert_eq!(failed.state, State::Failed);
    w.mock.state().fail = None;
    // The next blackhole finds the half-made list and finishes the policies.
    w.applied(w.hole("203.0.113.8"));
    let st = w.mock.state();
    assert_eq!(st.lists.len(), 1);
    assert_eq!(
        st.list_members(V4_LIST).unwrap(),
        vec!["192.0.2.1", "203.0.113.8"]
    );
    assert_eq!(ours(&st).len(), 5);
}

#[test]
fn playbook_blackholes_dry_run_wait_and_apply() {
    let w = world();
    let b = UnifiBackend::new(w.svc.clone());
    let dry = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "unifi.blackhole_address",
                json!({"address": "203.0.113.7", "incident": w.incident.to_string(), "dry_run": true}),
            ),
        )
        .unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["would"]["target"], "203.0.113.7");
    assert_eq!(dry["would"]["peers"]["hosts"], 12);
    assert_eq!(dry["would"]["approval"], "waits for an analyst's approval");
    let refused = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "blackhole_address",
                json!({"address": "10.0.20.50", "incident": w.incident.to_string(), "dry_run": true}),
            ),
        )
        .unwrap_err();
    assert!(refused.contains("RFC 1918"), "{refused}");
    assert!(w.mock.state().v1_calls().is_empty());
    assert!(w.svc.list(&Filter::default(), t0()).unwrap().is_empty());
    let pending = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "blackhole_address",
                json!({"address": "203.0.113.7", "incident": w.incident.to_string()}),
            ),
        )
        .unwrap();
    assert_eq!(pending["state"], "pending");
    let id: Uuid = pending["containment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(w.mock.state().v1_calls().is_empty());
    let approved = w.svc.approve(id, "carol", true, "", None, t0()).unwrap();
    assert_eq!(approved.state, State::Active);
    assert_eq!(approved.approved_by.as_deref(), Some("carol"));
    let conflict = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "blackhole_address",
                json!({"domain": "bad.example", "alert": w.alert.to_string(), "run": "run-approved"}),
            ),
        )
        .unwrap_err();
    assert!(conflict.contains("overlaps"), "{conflict}");
    let dry = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "unblackhole_address",
                json!({"address": "203.0.113.7", "dry_run": "true"}),
            ),
        )
        .unwrap();
    assert_eq!(dry["would_release"]["target"], "203.0.113.7");
    assert_eq!(w.svc.get(id, t0()).unwrap().state, State::Active);
    let released = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "unblackhole_address",
                json!({"address": "203.0.113.7", "author": "playbook:x"}),
            ),
        )
        .unwrap();
    assert_eq!(released["state"], "released");
    // An approved approval step of the run stands for the analyst.
    let applied = b
        .call(
            &unifi_connector(),
            None,
            &call(
                "blackhole_address",
                json!({"domain": "bad.example", "alert": w.alert.to_string(), "run": "run-approved",
                       "author": "playbook:brute-force-triage", "minutes": 30}),
            ),
        )
        .unwrap();
    assert_eq!(applied["state"], "active");
    assert_eq!(applied["containment"]["approved_by"], "bob");
    assert_eq!(applied["containment"]["domain"], "bad.example");
}
