//! The local AI analyst's routes (docs/API.md "Analyst"). The platform
//! retrieves the data first ([`gather`]), the model gets it as quoted records
//! with citation refs, and the answer comes back as text with the refs it
//! cites. The model has no tools: nothing here changes an incident, runs a
//! playbook or touches an endpoint. Every request and answer is audited.

pub mod gather;

use crate::app::App;
use crate::auth::Role;
use crate::util;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use secops_analyst::{
    Analyst, AnalystError, Completion, Grounding, Message, ModelClient, Permit, Record, Task, cite,
    nlq, prompt,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Longest question an analyst may add.
const MAX_QUESTION: usize = 2_000;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/analyst/status", get(status))
        .route("/api/analyst/ask", post(ask))
        .route("/api/analyst/query", post(query))
        .route("/api/analyst/requests", get(requests))
}

impl From<AnalystError> for ApiError {
    fn from(e: AnalystError) -> Self {
        use AnalystError as E;
        let status = match &e {
            E::Disabled => StatusCode::CONFLICT,
            E::Busy | E::UserBusy => StatusCode::TOO_MANY_REQUESTS,
            E::Timeout => StatusCode::GATEWAY_TIMEOUT,
            E::NotAllowed(_) | E::Unreachable(_) | E::Status(..) | E::BadResponse(_) => {
                StatusCode::BAD_GATEWAY
            }
            E::Config(_) | E::Db(_) => return anyhow::anyhow!("analyst: {e}").into(),
        };
        ApiError::new(status, e.to_string())
    }
}

async fn status(State(app): State<Arc<App>>, a: Auth) -> Json<Value> {
    let c = app.analyst.config();
    let mut v = json!({
        "enabled": app.analyst.enabled(),
        "model": if app.analyst.enabled() { c.model.as_str() } else { "" },
        "streaming": c.stream,
        "notice": if app.analyst.enabled() { Analyst::notice(&c.model) } else { String::new() },
        "tasks": ["incident_summary", "alert_summary", "alert_next_steps", "explain_rule", "explain_event", "explain_tree"],
    });
    if a.0.role == Role::Admin
        && let Ok(cl) = app.analyst.client()
    {
        v["endpoint"] = json!(cl.endpoint().origin().ascii_serialization());
    }
    Json(v)
}

#[derive(Deserialize)]
pub struct AskBody {
    task: String,
    id: String,
    #[serde(default)]
    stream: bool,
    question: Option<String>,
}

fn clean_question(q: Option<String>) -> ApiResult<Option<String>> {
    let q = q.map(|q| q.trim().to_owned()).filter(|q| !q.is_empty());
    if q.as_ref().is_some_and(|q| q.chars().count() > MAX_QUESTION) {
        return Err(ApiError::bad(format!(
            "a question may be up to {MAX_QUESTION} characters"
        )));
    }
    Ok(q)
}

/// One request in flight: what was asked, on what data, and when it started.
struct Asked {
    app: Arc<App>,
    id: Uuid,
    user: String,
    task: Task,
    target: String,
    question: Option<String>,
    grounding: Grounding,
    started: Instant,
}

impl Asked {
    /// Records the request and its outcome, and returns the answer as the API shows it.
    fn finish(&self, result: &Result<Completion, AnalystError>) -> Value {
        let model = match result {
            Ok(c) => c.model.clone(),
            Err(_) => self.app.analyst.config().model.clone(),
        };
        let answer = result
            .as_ref()
            .map(|c| cite::strip_think(&c.text))
            .unwrap_or_default();
        let (cited, unknown) = cite::citations(&answer, &self.grounding.refs());
        let rec = Record {
            id: self.id.to_string(),
            time: OffsetDateTime::now_utc(),
            username: self.user.clone(),
            task: self.task.as_str().into(),
            target: self.target.clone(),
            question: self.question.clone(),
            data_ids: self.grounding.data_ids(),
            model: model.clone(),
            prompt_tokens: result.as_ref().ok().and_then(|c| c.prompt_tokens),
            completion_tokens: result.as_ref().ok().and_then(|c| c.completion_tokens),
            duration_ms: self.started.elapsed().as_millis() as u64,
            status: if result.is_ok() { "ok" } else { "error" }.into(),
            error: result.as_ref().err().map(|e| e.to_string()),
            answer: answer.clone(),
        };
        if let Err(e) = secops_analyst::store::record(&self.app.db(), &rec) {
            tracing::error!(error = %e, "analyst request not recorded");
        }
        self.app.audit(
            &self.user,
            &format!("analyst.{}", self.task.as_str()),
            &self.target,
            &format!(
                "request {} model {} records {} status {}",
                rec.id,
                rec.model,
                rec.data_ids.len(),
                rec.status
            ),
        );
        json!({
            "request_id": rec.id,
            "task": rec.task,
            "target": rec.target,
            "model": model,
            "notice": Analyst::notice(&model),
            "answer": answer,
            "citations": cited,
            "unknown_citations": unknown,
            "sources": self.grounding.sources(),
            "dropped": self.grounding.dropped,
            "tokens": {"prompt": rec.prompt_tokens, "completion": rec.completion_tokens},
            "duration_ms": rec.duration_ms,
        })
    }

    fn start_line(&self) -> Value {
        let model = self.app.analyst.config().model.clone();
        json!({
            "type": "start",
            "request_id": self.id.to_string(),
            "task": self.task.as_str(),
            "model": model,
            "notice": Analyst::notice(&model),
            "sources": self.grounding.sources(),
            "dropped": self.grounding.dropped,
        })
    }
}

fn line(v: &Value) -> Bytes {
    let mut s = v.to_string();
    s.push('\n');
    Bytes::from(s)
}

/// Streams the answer as newline-delimited JSON: `start`, then `delta` pieces,
/// then `done` (the same body a non-streaming request gets) or `error`. The
/// request is recorded whether or not the browser stays to the end.
fn stream(asked: Asked, client: Arc<ModelClient>, msgs: Vec<Message>, permit: Permit) -> Response {
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tx.send(line(&asked.start_line())).await;
        let (dtx, mut drx) = mpsc::channel::<String>(64);
        let call = client.chat(&msgs, Some(dtx));
        tokio::pin!(call);
        let result = loop {
            tokio::select! {
                r = &mut call => break r,
                Some(piece) = drx.recv() => {
                    let _ = tx.send(line(&json!({"type": "delta", "text": piece}))).await;
                }
            }
        };
        while let Ok(piece) = drx.try_recv() {
            let _ = tx
                .send(line(&json!({"type": "delta", "text": piece})))
                .await;
        }
        let a = asked;
        let r2 = result;
        let done = tokio::task::spawn_blocking(move || {
            let body = a.finish(&r2);
            (body, r2.err().map(|e| e.to_string()), a.id)
        })
        .await;
        match done {
            Ok((mut body, None, _)) => {
                body["type"] = json!("done");
                let _ = tx.send(line(&body)).await;
            }
            Ok((_, Some(err), id)) => {
                let _ = tx
                    .send(line(
                        &json!({"type": "error", "error": err, "request_id": id.to_string()}),
                    ))
                    .await;
            }
            Err(e) => {
                tracing::error!(error = %e, "analyst finish task failed");
            }
        }
    });
    let body = Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<Bytes, Infallible>(b), rx))
    }));
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

async fn ask(State(app): State<Arc<App>>, a: Auth, Json(b): Json<AskBody>) -> ApiResult<Response> {
    let task = Task::parse(&b.task).ok_or_else(|| {
        ApiError::bad(format!(
            "unknown task {:?}; see GET /api/analyst/status for the list",
            b.task
        ))
    })?;
    let id = b.id.trim().to_owned();
    if id.is_empty() || id.len() > 256 {
        return Err(ApiError::bad("give the id of what to ask about"));
    }
    let question = clean_question(b.question)?;
    let client = app.analyst.client()?;
    let user = a.0.username.clone();
    let permit = app.analyst.acquire(&user)?;
    let caller = a.caller();
    let budget = app.analyst.config().max_context_chars;
    let (ap, gid) = (app.clone(), id.clone());
    let grounding = blocking(move || gather::for_task(&ap, &caller, task, &gid, budget)).await?;
    let msgs = prompt::messages(task, &grounding, question.as_deref());
    let asked = Asked {
        app: app.clone(),
        id: Uuid::now_v7(),
        user,
        task,
        target: id,
        question,
        grounding,
        started: Instant::now(),
    };
    if b.stream {
        return Ok(stream(asked, client, msgs, permit));
    }
    let result = client.chat(&msgs, None).await;
    drop(permit);
    let (body, result) = blocking(move || {
        let body = asked.finish(&result);
        Ok((body, result))
    })
    .await?;
    result?;
    Ok(Json(body).into_response())
}

#[derive(Deserialize)]
pub struct QueryBody {
    question: String,
    from: Option<String>,
    to: Option<String>,
}

/// Plain English to a query, checked by the parser, returned for the analyst
/// to read and edit. It is never run here.
async fn query(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<QueryBody>,
) -> ApiResult<Response> {
    let question = clean_question(Some(b.question))?
        .ok_or_else(|| ApiError::bad("ask a question in plain English"))?;
    let range = util::range(
        b.from.as_deref(),
        b.to.as_deref(),
        OffsetDateTime::now_utc(),
    )?;
    let client = app.analyst.client()?;
    let user = a.0.username.clone();
    let permit = app.analyst.acquire(&user)?;
    let budget = app.analyst.config().max_context_chars.min(16_000);
    let ap = app.clone();
    let fields = blocking(move || gather::fields(&ap, range, budget)).await?;
    let started = Instant::now();
    let result = nlq::translate(&client, &question, &fields).await;
    drop(permit);
    let id = Uuid::now_v7();
    let model = result
        .as_ref()
        .map(|t| t.model.clone())
        .unwrap_or_else(|_| app.analyst.config().model.clone());
    let rec = Record {
        id: id.to_string(),
        time: OffsetDateTime::now_utc(),
        username: user.clone(),
        task: Task::Query.as_str().into(),
        target: "search".into(),
        question: Some(question),
        data_ids: fields.data_ids(),
        model: model.clone(),
        prompt_tokens: result.as_ref().ok().and_then(|t| t.prompt_tokens),
        completion_tokens: result.as_ref().ok().and_then(|t| t.completion_tokens),
        duration_ms: started.elapsed().as_millis() as u64,
        status: if result.is_ok() { "ok" } else { "error" }.into(),
        error: match &result {
            Ok(t) => t.error.clone(),
            Err(e) => Some(e.to_string()),
        },
        answer: result.as_ref().map(|t| t.query.clone()).unwrap_or_default(),
    };
    {
        let ap = app.clone();
        let rec = rec.clone();
        blocking(move || {
            secops_analyst::store::record(&ap.db(), &rec)?;
            Ok(())
        })
        .await?;
    }
    app.audit(
        &user,
        "analyst.query",
        "search",
        &format!("request {id} model {model} status {}", rec.status),
    );
    let t = result?;
    Ok(Json(json!({
        "request_id": id.to_string(),
        "query": t.query,
        "valid": t.valid,
        "error": t.error,
        "at": t.at,
        "attempts": t.attempts,
        "model": model,
        "notice": Analyst::notice(&model),
        "tokens": {"prompt": t.prompt_tokens, "completion": t.completion_tokens},
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct RequestsQuery {
    limit: Option<usize>,
    user: Option<String>,
}

/// The analyst audit: admins see everyone's requests, others their own.
async fn requests(
    State(app): State<Arc<App>>,
    a: Auth,
    Query(q): Query<RequestsQuery>,
) -> ApiResult<Response> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let user = if a.0.role == Role::Admin {
        q.user.filter(|u| !u.is_empty())
    } else {
        Some(a.0.username.clone())
    };
    let out = blocking(move || {
        Ok(secops_analyst::store::list(
            &app.db(),
            user.as_deref(),
            limit,
        )?)
    })
    .await?;
    Ok(Json(out).into_response())
}
