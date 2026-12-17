//! Automatic playbook notifications through the server and a loopback TLS receiver.

use axum::extract::{Path as RoutePath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::{Json, Router, routing::post};
use secops_case::Caller;
use secops_core::{Alert, Entity, EntityKind, Event, Incident, IncidentStatus, Severity};
use secops_intel::{IocType, NewIoc};
use secops_playbook::{Run, RunStatus};
use secops_server::auth::{Role, Session};
use secops_server::{App, Config, config, web::Auth};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use uuid::Uuid;

const IOC_PLAYBOOK: &str = "ioc-hit-enrichment";
const RISK_PLAYBOOK: &str = "risk-threshold-escalation";
const TOKEN: &str = "synthetic-ha-token";
const WAIT: Duration = Duration::from_secs(10);

async fn receive_notification(
    State(notifications): State<mpsc::UnboundedSender<Value>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let authorization = format!("Bearer {TOKEN}");
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        != Some(authorization.as_str())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    notifications.send(body).unwrap();
    Ok(Json(json!([])))
}

async fn configure_connector(app: Arc<App>, origin: &str) {
    let response = secops_server::api::connectors::put(
        State(app),
        Auth(Session {
            username: "test-admin".into(),
            role: Role::Admin,
            csrf: String::new(),
        }),
        RoutePath("home-assistant".into()),
        Json(
            serde_json::from_value(json!({
                "kind": "home-assistant",
                "url": origin,
                "secret": TOKEN,
                "enabled": true,
            }))
            .unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn raise_alert(
    app: &Arc<App>,
    rule: &str,
    playbook: &str,
    entities: Vec<Entity>,
) -> (Incident, Run) {
    let alert_id = Uuid::now_v7();
    let alert = Alert {
        id: alert_id,
        time: OffsetDateTime::now_utc(),
        rule_id: rule.into(),
        title: format!("Synthetic {rule} alert"),
        severity: Severity::Medium,
        risk: 0,
        techniques: vec![],
        entities,
        event_ids: vec![],
        summary: "Synthetic notification regression".into(),
        incident_id: None,
    };
    let writer = app.clone();
    tokio::task::spawn_blocking(move || writer.raise(vec![alert]))
        .await
        .unwrap();
    let conn = app.open_db().unwrap();
    let caller = Caller::system();
    let incident_id = secops_case::get_alert(&conn, alert_id, &caller)
        .unwrap()
        .incident_id
        .unwrap();
    wait_run(app, playbook, Some(incident_id)).await
}

async fn wait_run(app: &App, playbook: &str, incident_id: Option<Uuid>) -> (Incident, Run) {
    let conn = app.open_db().unwrap();
    // The job runs on the server's worker. Its terminal status also means any
    // synchronous connector request has already finished.
    let run = tokio::time::timeout(WAIT, async {
        let mut interval = tokio::time::interval(Duration::from_millis(25));
        loop {
            interval.tick().await;
            let runs = secops_playbook::list_runs(&conn, Some(playbook), incident_id, 2).unwrap();
            assert!(runs.len() <= 1, "duplicate {playbook} runs");
            if let Some(run) = runs.into_iter().next()
                && run.status != RunStatus::Running
            {
                break run;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{playbook} did not finish for {incident_id:?}"));
    assert_eq!(run.status, RunStatus::Done, "{playbook}: {:?}", run.error);
    assert!(!run.dry_run);
    assert_eq!(run.started_by, "system");
    let incident = secops_case::get_incident(
        &conn,
        run.incident.unwrap(),
        &Caller::system(),
        OffsetDateTime::now_utc(),
    )
    .unwrap()
    .incident
    .incident;
    (incident, run)
}

fn assert_notification(body: Value, incident: &Incident, run: &Run, message: String) {
    assert!(
        run.steps
            .iter()
            .any(|s| s.name == "tell" && s.status == "done")
    );
    assert_eq!(
        body,
        json!({
            "message": message,
            "title": "Airgap SecOps",
            "notification_id": format!("secops_{}_{}", run.playbook, incident.id),
        })
    );
}

#[tokio::test]
async fn automatic_playbooks_notify_home_assistant_only_on_their_notification_paths() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pair = secops_server::tls::resolve(None, None, dir.path(), &["127.0.0.1".into()]).unwrap();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&pair.cert, &pair.key)
        .await
        .unwrap();
    let (sender, mut received) = mpsc::unbounded_channel();
    let receiver = Router::new()
        .route(
            "/api/services/persistent_notification/create",
            post(receive_notification),
        )
        .with_state(sender);
    let handle = axum_server::Handle::new();
    let server = tokio::spawn(
        axum_server::bind_rustls("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap(), tls)
            .handle(handle.clone())
            .serve(receiver.into_make_service()),
    );
    let address = tokio::time::timeout(WAIT, handle.listening())
        .await
        .unwrap()
        .unwrap();

    let cfg = Config {
        data_dir: dir.path().join("secops"),
        ingest: config::Ingest {
            syslog_udp: None,
            syslog_tcp: None,
            gelf_udp: None,
            gelf_tcp: None,
            ..Default::default()
        },
        detect: config::Detect {
            rules_dir: workspace.join("rules"),
            playbooks_dir: workspace.join("playbooks"),
            home_assistant_ca_file: Some(pair.cert),
            ..Default::default()
        },
        intel: config::Intel {
            inbox: dir.path().join("inbox"),
            ..Default::default()
        },
        integrity: secops_server::integrity::IntegrityConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let (app, background) = App::start(cfg).await.unwrap();
    configure_connector(app.clone(), &format!("https://{address}")).await;

    let ioc = "confirmed.example.test";
    app.intel
        .upsert(
            &NewIoc::new(IocType::Domain, ioc, "manual"),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    app.intel_changed(vec![]);
    // Take the sensor's actual field through ingest, matching, detection, and
    // incident creation. A pre-filled Alert would hide dropped DNS entities.
    let mut event = Event::new("sensor", "confirmed-host", "synthetic DNS query");
    event.kind = "ndr.dns".into();
    event.src_ip = Some("192.0.2.49".into());
    event.fields.insert("dns.question.name".into(), ioc.into());
    app.submit(vec![event]).await.unwrap();
    let (incident, run) = wait_run(&app, IOC_PLAYBOOK, None).await;
    let alerts =
        secops_case::list_alerts(&app.db(), &Default::default(), &Caller::system()).unwrap();
    assert_eq!(
        alerts
            .iter()
            .map(|a| a.rule_id.as_str())
            .collect::<Vec<_>>(),
        ["dns-ioc-domain"]
    );
    assert!(
        alerts[0]
            .entities
            .contains(&Entity::new(EntityKind::Domain, ioc))
    );
    assert_eq!(incident.severity, Severity::High);
    assert_notification(
        received.try_recv().unwrap(),
        &incident,
        &run,
        format!("IOC match on confirmed-host (incident {})", incident.number),
    );

    let (incident, run) = raise_alert(
        &app,
        "dns-ioc-domain",
        IOC_PLAYBOOK,
        vec![
            Entity::new(EntityKind::Host, "unconfirmed-host"),
            Entity::new(EntityKind::Domain, "unconfirmed.example.test"),
        ],
    )
    .await;
    assert_eq!(incident.severity, Severity::Medium);
    assert!(
        run.steps
            .iter()
            .any(|s| s.name == "unconfirmed_note" && s.status == "done")
    );
    assert!(run.steps.iter().all(|s| s.kind != "notify"));
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let (incident, run) = raise_alert(
        &app,
        "rba.threshold",
        RISK_PLAYBOOK,
        vec![Entity::new(EntityKind::Host, "high-risk-host")],
    )
    .await;
    assert_eq!(incident.severity, Severity::Critical);
    assert_eq!(incident.status, IncidentStatus::Triage);
    assert_eq!(incident.assignee.as_deref(), Some("oncall"));
    assert_notification(
        received.try_recv().unwrap(),
        &incident,
        &run,
        format!(
            "Risk threshold crossed, incident {}: {}",
            incident.number, incident.title
        ),
    );
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    background.shutdown(&app).await;
    handle.shutdown();
    server.await.unwrap().unwrap();
}
