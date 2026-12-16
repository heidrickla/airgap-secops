//! Endpoint routes. `/api/agent/*` is the agent protocol (docs/DESIGN-XDR.md):
//! no session and no CSRF, each request carries `Authorization: Agent
//! <id>:<secret>` except enrollment, which spends a token. `/api/fleet/*` and
//! `/api/edr/*` are for signed-in users: viewers read, analysts run response
//! actions, admins manage tokens, policies and agents.

use crate::app::App;
use crate::auth::Role;
use crate::edr::{edr_error, request_action, result_on_timeline};
use crate::web::{ApiError, ApiResult, Auth, ClientAddr, blocking};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use secops_case::Caller;
use secops_core::Event;
use secops_core::agent::{Action, CommandResult, EnrollRequest, Heartbeat, Policy};
use secops_edr::{AuthedAgent, TreeLimits};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::io::Read;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Most events one `POST /api/agent/events` may carry.
const MAX_EVENTS: usize = 10_000;
/// Most bytes a gzip body may inflate to.
const MAX_INFLATED: u64 = 64 * 1024 * 1024;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/agent/enroll", post(enroll))
        .route("/api/agent/heartbeat", post(heartbeat))
        .route("/api/agent/policy", get(agent_policy))
        .route("/api/agent/events", post(events))
        .route("/api/agent/commands/{id}/result", post(command_result))
        .route("/api/fleet/agents", get(agents))
        .route("/api/fleet/agents/{id}", get(agent).delete(revoke_agent))
        .route(
            "/api/fleet/agents/{id}/policy",
            get(agent_policy_view)
                .put(put_agent_policy)
                .delete(delete_agent_policy),
        )
        .route("/api/fleet/agents/{id}/actions/{action}", post(action))
        .route("/api/fleet/tokens", get(tokens).post(create_token))
        .route(
            "/api/fleet/tokens/{id}",
            axum::routing::delete(revoke_token),
        )
        .route(
            "/api/fleet/policy",
            get(default_policy).put(put_default_policy),
        )
        .route("/api/fleet/commands", get(commands))
        .route("/api/fleet/commands/{id}", get(command))
        .route("/api/fleet/files/{sha256}", get(file))
        .route("/api/edr/tree", get(tree))
        .route("/api/edr/storyline", get(storyline))
}

/// The upload route, which takes bodies up to `edr.max_file_bytes`.
pub fn upload_routes() -> Router<Arc<App>> {
    Router::new().route("/api/agent/files/{command_id}", put(upload))
}

// --- the agent protocol ----------------------------------------------------

/// An authenticated agent. Extracting it checks the `Agent` header against
/// the fleet, so a handler that takes it is protected by construction.
pub struct AgentAuth(pub AuthedAgent);

impl FromRequestParts<Arc<App>> for AgentAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &Arc<App>,
    ) -> Result<Self, Self::Rejection> {
        if !app.cfg.edr.enabled {
            return Err(ApiError::not_found("endpoint agent support"));
        }
        let h = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "agent not authorized"))?
            .to_owned();
        let app = app.clone();
        let agent = blocking(move || app.fleet.authenticate(&h).map_err(edr_error)).await?;
        Ok(AgentAuth(agent))
    }
}

/// Reads a JSON body, inflating it first when it is sent gzip-encoded.
fn decode<T: DeserializeOwned>(headers: &HeaderMap, body: &[u8]) -> ApiResult<T> {
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
    let inflated;
    let bytes = if gzip {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(body)
            .take(MAX_INFLATED + 1)
            .read_to_end(&mut out)
            .map_err(|e| ApiError::bad(format!("the gzip body does not inflate: {e}")))?;
        if out.len() as u64 > MAX_INFLATED {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the body inflates past 64 MiB",
            ));
        }
        inflated = out;
        &inflated[..]
    } else {
        body
    };
    serde_json::from_slice(bytes).map_err(|e| ApiError::bad(format!("the body is not valid: {e}")))
}

async fn enroll(
    State(app): State<Arc<App>>,
    ClientAddr(addr): ClientAddr,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    if !app.cfg.edr.enabled {
        return Err(ApiError::not_found("endpoint agent support"));
    }
    let req: EnrollRequest = decode(&headers, &body)?;
    let ap = app.clone();
    let resp = blocking(move || {
        ap.fleet
            .enroll(&req, Some(&addr), OffsetDateTime::now_utc())
            .map_err(edr_error)
    })
    .await?;
    let host = app
        .fleet
        .agent(&resp.agent_id, OffsetDateTime::now_utc())
        .map(|a| a.hostname)
        .unwrap_or_default();
    app.audit(
        &format!("agent:{host}"),
        "agent.enroll",
        &host,
        &format!("agent {}", resp.agent_id),
    );
    Ok(Json(resp).into_response())
}

async fn heartbeat(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
    ClientAddr(addr): ClientAddr,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let hb: Heartbeat = decode(&headers, &body)?;
    let agent_id = agent.id.clone();
    let ap = app.clone();
    let (resp, back) = blocking(move || {
        ap.fleet
            .heartbeat(&agent, &hb, Some(&addr), OffsetDateTime::now_utc())
            .map_err(edr_error)
    })
    .await?;
    if let Some(e) = back {
        app.submit(vec![e]).await?;
    }
    let (ap, id) = (app.clone(), agent_id);
    let mut resp = resp;
    resp.update = blocking(move || Ok(crate::updates::observer::agent_offer(&ap, &id))).await?;
    Ok(Json(resp).into_response())
}

async fn agent_policy(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
) -> ApiResult<Response> {
    let (policy, version) = app.fleet.effective_policy(&agent.id).map_err(edr_error)?;
    let mut v = serde_json::to_value(policy).map_err(anyhow::Error::from)?;
    v["policy_version"] = json!(version);
    Ok(Json(v).into_response())
}

/// Whether an agent may report this kind: telemetry (`edr.*`), its
/// sensor module's records (`ndr.*`) and its decoys' and honeytoken files'
/// touches (`deception.<protocol>`, `deception.file`), never the state kinds
/// the server makes (`edr.agent`, `edr.response`, `edr.vulnerability`) nor the
/// DNS and URL touches only the server finds.
fn reportable(kind: &str) -> bool {
    ((kind.starts_with("edr.") || kind.starts_with("ndr."))
        && !matches!(kind, "edr.agent" | "edr.response" | "edr.vulnerability"))
        || secops_core::deception::agent_kind(kind)
}

/// Stamps an agent's event with who sent it, so nothing the agent claims
/// about its own identity is believed.
fn stamp(mut e: Event, agent: &AuthedAgent, now: OffsetDateTime) -> Event {
    e.id = Uuid::now_v7();
    e.received = now;
    e.source = if e.kind.starts_with("ndr.") {
        "sensor".into()
    } else {
        "agent".into()
    };
    e.host = agent.hostname.clone();
    e.fields.insert("agent.id".into(), agent.id.clone());
    e
}

async fn events(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let raw: Vec<Event> = decode(&headers, &body)?;
    if raw.len() > MAX_EVENTS {
        return Err(ApiError::bad(format!(
            "more than {MAX_EVENTS} events in one request"
        )));
    }
    let now = OffsetDateTime::now_utc();
    let total = raw.len();
    let mut events: Vec<Event> = raw
        .into_iter()
        .filter(|e| reportable(&e.kind))
        .map(|e| stamp(e, &agent, now))
        .collect();
    let refused = total - events.len();
    // The Windows agent sends raw event log records; they become the
    // platform's kinds here, keeping the record under winlog.*.
    for e in events
        .iter_mut()
        .filter(|e| e.kind == secops_winlog::RAW_KIND)
    {
        secops_winlog::normalize(e);
    }
    let ap = app.clone();
    let id = agent.id.clone();
    let events = blocking(move || {
        if let Err(e) = ap.fleet.resolve_parents(&id, &mut events) {
            tracing::warn!(error = %e, agent = %id, "resolving Windows parent processes failed");
        }
        if let Err(e) = ap.fleet.observe(&id, &events, now) {
            tracing::warn!(error = %e, agent = %id, "storyline update failed");
        }
        Ok(events)
    })
    .await?;
    let accepted = events.len();
    app.submit(events).await?;
    Ok(Json(json!({"accepted": accepted, "refused": refused})).into_response())
}

async fn command_result(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let result: CommandResult = decode(&headers, &body)?;
    let ap = app.clone();
    let (cmd, event) = blocking(move || {
        let (cmd, event) = ap
            .fleet
            .record_result(&agent, &id, &result, OffsetDateTime::now_utc())
            .map_err(edr_error)?;
        result_on_timeline(&ap, &cmd);
        Ok((cmd, event))
    })
    .await?;
    app.submit(vec![event]).await?;
    Ok(Json(cmd).into_response())
}

async fn upload(
    State(app): State<Arc<App>>,
    AgentAuth(agent): AgentAuth,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let ap = app.clone();
    let info = blocking(move || {
        ap.fleet
            .attach_file(&agent, &id, &body, OffsetDateTime::now_utc())
            .map_err(edr_error)
    })
    .await?;
    Ok(Json(info).into_response())
}

// --- fleet management --------------------------------------------------------

#[derive(Deserialize)]
struct AgentsQuery {
    host: Option<String>,
}

async fn agents(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<AgentsQuery>,
) -> ApiResult<Response> {
    let now = OffsetDateTime::now_utc();
    let list = match q.host.as_deref().filter(|h| !h.trim().is_empty()) {
        Some(h) => app.fleet.agents_on_host(h, now),
        None => app.fleet.list_agents(now),
    }
    .map_err(edr_error)?;
    Ok(Json(list).into_response())
}

async fn agent(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let now = OffsetDateTime::now_utc();
    let f = &app.fleet;
    let info = f.agent(&id, now).map_err(edr_error)?;
    let commands = f.list_commands(Some(&id), 50).map_err(edr_error)?;
    let inventory = f
        .inventory(&id)
        .map_err(edr_error)?
        .map(|(t, p)| json!({"collected": crate::util::rfc3339(t), "packages": p}));
    let policy = f.policy_view(Some(&id)).map_err(edr_error)?;
    Ok(Json(json!({
        "agent": info,
        "commands": commands,
        "inventory": inventory,
        "policy": policy,
    }))
    .into_response())
}

async fn revoke_agent(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?;
    let host = app
        .fleet
        .agent(&id, OffsetDateTime::now_utc())
        .map_err(edr_error)?
        .hostname;
    app.fleet.revoke_agent(&id).map_err(edr_error)?;
    app.audit(
        &s.username,
        "fleet.revoke_agent",
        &host,
        &format!("agent {id}"),
    );
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn agent_policy_view(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    app.fleet
        .agent(&id, OffsetDateTime::now_utc())
        .map_err(edr_error)?;
    Ok(Json(app.fleet.policy_view(Some(&id)).map_err(edr_error)?).into_response())
}

#[derive(Deserialize)]
struct PolicyBody {
    policy: Policy,
}

async fn put_agent_policy(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<PolicyBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?;
    let v = app
        .fleet
        .put_policy(Some(&id), b.policy, &s.username, OffsetDateTime::now_utc())
        .map_err(edr_error)?;
    app.audit(
        &s.username,
        "fleet.policy",
        &id,
        &format!("override, version {}", v.version),
    );
    Ok(Json(v).into_response())
}

async fn delete_agent_policy(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?;
    app.fleet.delete_override(&id).map_err(edr_error)?;
    app.audit(&s.username, "fleet.policy", &id, "override removed");
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn default_policy(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    Ok(Json(app.fleet.policy_view(None).map_err(edr_error)?).into_response())
}

async fn put_default_policy(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<PolicyBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?;
    let v = app
        .fleet
        .put_policy(None, b.policy, &s.username, OffsetDateTime::now_utc())
        .map_err(edr_error)?;
    app.audit(
        &s.username,
        "fleet.policy",
        "default",
        &format!("version {}", v.version),
    );
    Ok(Json(v).into_response())
}

/// `POST /api/fleet/agents/{id}/actions/{action}`: the body holds the
/// action's arguments and, optionally, `incident_id`.
async fn action(
    State(app): State<Arc<App>>,
    a: Auth,
    Path((id, name)): Path<(String, String)>,
    Json(mut body): Json<Value>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let incident = match body.as_object_mut().and_then(|o| o.remove("incident_id")) {
        Some(Value::String(s)) if !s.is_empty() => Some(
            Uuid::parse_str(&s).map_err(|_| ApiError::bad("incident_id is not an incident id"))?,
        ),
        _ => None,
    };
    if let Some(i) = incident {
        // The caller must be able to see the incident it files the action under.
        secops_case::get_incident(&app.db(), i, &a.caller(), OffsetDateTime::now_utc())?;
    }
    let action = Action::parse(&name, body).map_err(ApiError::bad)?;
    let ap = app.clone();
    let cmd = blocking(move || request_action(&ap, &id, action, &user, incident)).await?;
    Ok((StatusCode::CREATED, Json(cmd)).into_response())
}

async fn tokens(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    Ok(Json(
        app.fleet
            .list_tokens(OffsetDateTime::now_utc())
            .map_err(edr_error)?,
    )
    .into_response())
}

#[derive(Deserialize)]
struct TokenBody {
    #[serde(default)]
    label: String,
    hours: Option<u32>,
    max_uses: Option<u32>,
}

async fn create_token(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<TokenBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?;
    let t = app
        .fleet
        .create_token(
            &b.label,
            b.hours.unwrap_or(24),
            b.max_uses.unwrap_or(1),
            &s.username,
            OffsetDateTime::now_utc(),
        )
        .map_err(edr_error)?;
    app.audit(
        &s.username,
        "fleet.token_create",
        &t.info.id,
        &format!("{:?}, {} uses", t.info.label, t.info.max_uses),
    );
    Ok((StatusCode::CREATED, Json(t)).into_response())
}

async fn revoke_token(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?;
    let t = app
        .fleet
        .revoke_token(&id, OffsetDateTime::now_utc())
        .map_err(edr_error)?;
    app.audit(&s.username, "fleet.token_revoke", &id, "");
    Ok(Json(t).into_response())
}

#[derive(Deserialize)]
struct CommandsQuery {
    agent: Option<String>,
    limit: Option<usize>,
}

async fn commands(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<CommandsQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let list = app
        .fleet
        .list_commands(q.agent.as_deref().filter(|a| !a.is_empty()), limit)
        .map_err(edr_error)?;
    Ok(Json(list).into_response())
}

async fn command(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    Ok(Json(app.fleet.command(&id).map_err(edr_error)?).into_response())
}

/// A collected file, for analysts. It may be malware: it is sent as an
/// attachment and never rendered.
async fn file(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(sha): Path<String>,
) -> ApiResult<Response> {
    let user = a.require(Role::Analyst)?.username.clone();
    let path = app
        .fleet
        .files
        .path(&sha)
        .ok_or_else(|| ApiError::not_found("file"))?;
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    app.audit(&user, "fleet.file_download", &sha, "");
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{sha}.bin\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

// --- storyline -----------------------------------------------------------------

#[derive(Deserialize)]
struct TreeQuery {
    entity_id: String,
    max_nodes: Option<usize>,
}

async fn tree(
    State(app): State<Arc<App>>,
    _a: Auth,
    Query(q): Query<TreeQuery>,
) -> ApiResult<Response> {
    let limits = TreeLimits {
        max_nodes: q.max_nodes.unwrap_or(300).clamp(10, 2000),
        ..TreeLimits::default()
    };
    let ap = app.clone();
    let out = blocking(move || {
        let t = ap.fleet.tree(&q.entity_id, limits).map_err(edr_error)?;
        let graph = t.graph();
        let mut v = serde_json::to_value(&t).map_err(anyhow::Error::from)?;
        v["graph"] = graph;
        Ok(v)
    })
    .await?;
    Ok(Json(out).into_response())
}

#[derive(Deserialize)]
struct StorylineQuery {
    alert: Option<String>,
    incident: Option<String>,
}

/// The storyline of one alert, or of every alert on an incident.
async fn storyline(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<StorylineQuery>,
) -> ApiResult<Response> {
    let caller: Caller = a.caller();
    let parse = |s: &str, what: &str| {
        Uuid::parse_str(s).map_err(|_| ApiError::bad(format!("not an {what} id")))
    };
    let alerts = match (q.alert.as_deref(), q.incident.as_deref()) {
        (Some(id), _) => vec![secops_case::get_alert(
            &app.db(),
            parse(id, "alert")?,
            &caller,
        )?],
        (None, Some(id)) => {
            secops_case::get_incident(
                &app.db(),
                parse(id, "incident")?,
                &caller,
                OffsetDateTime::now_utc(),
            )?
            .alerts
        }
        (None, None) => return Err(ApiError::bad("give alert or incident")),
    };
    let ap = app.clone();
    let out = blocking(move || crate::edr::storyline(&ap, &alerts)).await?;
    Ok(Json(out).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agents_report_telemetry_kinds_only() {
        assert!(reportable("edr.process"));
        assert!(reportable("ndr.conn"));
        assert!(!reportable("edr.response"));
        assert!(!reportable("edr.agent"));
        assert!(
            !reportable("edr.vulnerability"),
            "the server makes these from inventories"
        );
        assert!(!reportable("alert"));
        assert!(!reportable("sshd"));
        assert!(reportable("deception.ssh"));
        assert!(reportable("deception.file"));
        assert!(!reportable("deception.dns"));
        assert!(!reportable("deception.url"));
        assert!(!reportable("deception.anything"));
    }

    #[test]
    fn stamping_replaces_what_the_agent_says_about_itself() {
        let mut e = Event::new("http", "spoofed", "x");
        e.kind = "edr.process".into();
        e.fields.insert("agent.id".into(), "someone-else".into());
        let a = AuthedAgent {
            id: "ag1".into(),
            hostname: "web1".into(),
        };
        let old = e.id;
        let s = stamp(e, &a, OffsetDateTime::now_utc());
        assert_eq!((s.source.as_str(), s.host.as_str()), ("agent", "web1"));
        assert_eq!(s.get("agent.id").as_deref(), Some("ag1"));
        assert_ne!(s.id, old);
        let mut n = Event::new("x", "y", "z");
        n.kind = "ndr.dns".into();
        assert_eq!(stamp(n, &a, OffsetDateTime::now_utc()).source, "sensor");
    }

    #[test]
    fn gzip_bodies_are_inflated() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(br#"{"a": 1}"#).unwrap();
        let body = gz.finish().unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let v: Value = decode(&h, &body).unwrap();
        assert_eq!(v["a"], 1);
        assert!(decode::<Value>(&h, b"not gzip").is_err());
        let v: Value = decode(&HeaderMap::new(), br#"[1]"#).unwrap();
        assert_eq!(v[0], 1);
    }
}
