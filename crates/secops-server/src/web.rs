//! The HTTP layer shared by every route: errors, the session extractor with
//! its CSRF check, and the session, user and audit routes.

use crate::app::App;
use crate::audit;
use crate::auth::{self, Role, Session};
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

pub const COOKIE: &str = "soc_session";

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    /// Byte offset of a query syntax error, for the search bar's underline.
    pub at: Option<usize>,
    /// Line of a rule YAML error, for the rule editor's gutter.
    pub line: Option<usize>,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
            at: None,
            line: None,
        }
    }
    pub fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    pub fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} not found"))
    }
    pub fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "your role does not allow this")
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({"error": self.message});
        if let Some(at) = self.at {
            body["at"] = json!(at);
        }
        if let Some(line) = self.line {
            body["line"] = json!(line);
        }
        (self.status, Json(body)).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %format!("{e:#}"), "request failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error, see the server log",
        )
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}

impl From<secops_case::CaseError> for ApiError {
    fn from(e: secops_case::CaseError) -> Self {
        use secops_case::CaseError as E;
        match e {
            E::NotFound(what) => ApiError::not_found(&what),
            E::Forbidden(m) => ApiError::new(StatusCode::FORBIDDEN, m),
            E::Invalid(m) | E::Query(m) => ApiError::bad(m),
            other => anyhow::Error::from(other).into(),
        }
    }
}

impl From<secops_playbook::PlaybookError> for ApiError {
    fn from(e: secops_playbook::PlaybookError) -> Self {
        use secops_playbook::PlaybookError as E;
        match e {
            E::NotFound(what) => ApiError::not_found(&what),
            E::Invalid(m) => ApiError::bad(m),
            E::NotWaiting => ApiError::conflict("the run is not waiting for approval"),
            other => anyhow::Error::from(other).into(),
        }
    }
}

impl From<secops_intel::IntelError> for ApiError {
    fn from(e: secops_intel::IntelError) -> Self {
        match e {
            secops_intel::IntelError::Invalid(m) => ApiError::bad(m),
            other => anyhow::Error::from(other).into(),
        }
    }
}

impl From<secops_core::QueryError> for ApiError {
    fn from(e: secops_core::QueryError) -> Self {
        use secops_core::QueryError as E;
        match e {
            E::Syntax { at, message } => ApiError {
                at: Some(at),
                ..ApiError::bad(message)
            },
            E::Unknown(what) => ApiError::bad(format!("unknown command or function: {what}")),
            E::Capacity => ApiError::bad(e.to_string()),
            E::Storage(m) => anyhow::anyhow!("query storage: {m}").into(),
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// Runs blocking work (SQLite, queries, hashing, playbooks) off the async workers.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("worker task failed: {e}")))?
}

pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_owned())
}

/// A signed-in caller. Extracting it checks the cookie and, for writes, the
/// CSRF header, so a handler that takes `Auth` is protected by construction.
pub struct Auth(pub Session);

impl Auth {
    pub fn require(&self, role: Role) -> ApiResult<&Session> {
        if self.0.role >= role {
            Ok(&self.0)
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// The caller as secops-case sees it, for restricted incidents.
    pub fn caller(&self) -> secops_case::Caller {
        secops_case::Caller::new(&self.0.username, self.0.role == Role::Admin)
    }
}

impl FromRequestParts<Arc<App>> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &Arc<App>,
    ) -> Result<Self, Self::Rejection> {
        let unauth = || ApiError::new(StatusCode::UNAUTHORIZED, "sign in first");
        let token = cookie_token(&parts.headers).ok_or_else(unauth)?;
        let session = auth::session(&app.db(), &token)?.ok_or_else(unauth)?;
        let write = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        if write {
            let sent = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok());
            let ok = sent.is_some_and(|s| crate::util::same_secret(s, &session.csrf));
            if !ok {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "missing or wrong CSRF token",
                ));
            }
        }
        Ok(Auth(session))
    }
}

/// The client address for the login limiter. Tests drive the router without a
/// socket, so a missing address is one shared bucket rather than an error.
pub struct ClientAddr(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_else(|| "unknown".into());
        Ok(ClientAddr(addr))
    }
}

fn session_cookie(token: &str, hours: u32) -> String {
    format!(
        "{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        u64::from(hours) * 3600
    )
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(
    State(app): State<Arc<App>>,
    ClientAddr(addr): ClientAddr,
    Json(body): Json<LoginBody>,
) -> ApiResult<Response> {
    if !app.limiter.allowed(&addr) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed sign-ins, wait 15 minutes",
        ));
    }
    let hours = app.cfg.web.session_hours;
    let a = app.clone();
    let name = body.username.clone();
    let result = blocking(move || Ok(auth::login(&a.db(), &name, &body.password, hours)?)).await?;
    match result {
        Some((token, s)) => {
            app.limiter.succeeded(&addr);
            tracing::info!(user = %s.username, %addr, "signed in");
            app.audit(&s.username, "session.login", &addr, "");
            let resp = Json(json!({"username": s.username, "role": s.role, "csrf": s.csrf}));
            Ok(([(header::SET_COOKIE, session_cookie(&token, hours))], resp).into_response())
        }
        None => {
            app.limiter.failed(&addr);
            tracing::warn!(user = %body.username, %addr, "sign-in failed");
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "wrong username or password",
            ))
        }
    }
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap, a: Auth) -> ApiResult<Response> {
    if let Some(token) = cookie_token(&headers) {
        auth::logout(&app.db(), &token)?;
    }
    app.audit(&a.0.username, "session.logout", "", "");
    let clear = format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

async fn me(Auth(s): Auth) -> Json<Session> {
    Json(s)
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    password: String,
    role: Role,
}

#[derive(Deserialize)]
struct UserChange {
    role: Option<Role>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<usize>,
}

fn find_user(app: &App, name: &str) -> ApiResult<auth::User> {
    auth::list_users(&app.db())?
        .into_iter()
        .find(|u| u.username == name)
        .ok_or_else(|| ApiError::not_found("user"))
}

async fn users_list(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    Ok(Json(auth::list_users(&app.db())?).into_response())
}

async fn users_create(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<NewUser>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let ap = app.clone();
    let (name, role) = (b.username.clone(), b.role);
    blocking(move || {
        if find_user(&ap, &b.username).is_ok() {
            return Err(ApiError::bad("that user already exists"));
        }
        auth::create_user(&ap.db(), &b.username, &b.password, b.role)
            .map_err(|e| ApiError::bad(e.to_string()))
    })
    .await?;
    app.audit(
        &s.username,
        "user.create",
        &name,
        &format!("role {}", role.as_str()),
    );
    Ok((StatusCode::CREATED, Json(find_user(&app, &name)?)).into_response())
}

async fn users_change(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
    Json(b): Json<UserChange>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    find_user(&app, &name)?;
    if let Some(role) = b.role {
        if name == s.username && role != Role::Admin {
            return Err(ApiError::bad("you cannot lower your own role"));
        }
        auth::set_role(&app.db(), &name, role).map_err(|e| ApiError::bad(e.to_string()))?;
        app.audit(&s.username, "user.role", &name, role.as_str());
    }
    if let Some(pw) = b.password {
        let (ap, n) = (app.clone(), name.clone());
        blocking(move || {
            auth::set_password(&ap.db(), &n, &pw).map_err(|e| ApiError::bad(e.to_string()))
        })
        .await?;
        app.audit(&s.username, "user.password", &name, "password reset");
    }
    Ok(Json(find_user(&app, &name)?).into_response())
}

async fn users_delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if name == s.username {
        return Err(ApiError::bad("you cannot remove yourself"));
    }
    auth::delete_user(&app.db(), &name).map_err(|e| ApiError::bad(e.to_string()))?;
    app.audit(&s.username, "user.delete", &name, "");
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn audit_list(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<Limit>,
) -> ApiResult<Response> {
    a.require(Role::Admin)?;
    let limit = q.limit.unwrap_or(200).clamp(1, 5000);
    Ok(Json(audit::list(&app.db(), limit)?).into_response())
}

/// Session, user and audit routes.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/users", get(users_list).post(users_create))
        .route(
            "/api/users/{name}",
            axum::routing::patch(users_change).delete(users_delete),
        )
        .route("/api/audit", get(audit_list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_token_finds_ours_among_others() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            "a=1; soc_session=abc123; b=2".parse().unwrap(),
        );
        assert_eq!(cookie_token(&h).as_deref(), Some("abc123"));
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "other=1".parse().unwrap());
        assert!(cookie_token(&h).is_none());
    }

    #[test]
    fn session_cookie_is_locked_down() {
        let c = session_cookie("t", 12);
        for part in ["HttpOnly", "Secure", "SameSite=Strict", "Max-Age=43200"] {
            assert!(c.contains(part), "{c}");
        }
    }

    #[test]
    fn query_syntax_errors_carry_their_offset() {
        let e = ApiError::from(secops_core::QueryError::Syntax {
            at: 7,
            message: "x".into(),
        });
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert_eq!(e.at, Some(7));
    }

    #[test]
    fn an_oversized_query_returns_actionable_feedback() {
        let e = ApiError::from(secops_core::QueryError::Capacity);
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert!(e.message.contains("narrow the time range"));
    }
}
