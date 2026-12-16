//! Detection rules: list, read, write, toggle, delete, test, ATT&CK coverage.

use crate::app::App;
use crate::auth::Role;
use crate::rules::{self, RuleSummary};
use crate::util;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use secops_core::{Event, QueryEngine, TimeRange};
use secops_detect::{Engine, Rule, RuleError, RuleKind};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Events a rule test reads at most; a test is a preview, not a replay.
const TEST_SCAN: usize = 200_000;

/// Alerts per rule in the last 24 hours, from the alert events in the store.
fn hits_24h(app: &App) -> HashMap<String, u64> {
    let now = OffsetDateTime::now_utc();
    let range = TimeRange {
        from: now - Duration::hours(24),
        to: now,
    };
    match app.query.run(
        "source=airgap-secops kind=alert | stats count by rule_id",
        range,
        10_000,
    ) {
        Ok(r) => r
            .rows
            .iter()
            .filter_map(|row| {
                let id = row.get("rule_id")?.as_str()?.to_owned();
                Some((id, row.get("count")?.as_u64()?))
            })
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "rule hit counts failed");
            HashMap::new()
        }
    }
}

fn summarize(app: &App, rule: &Rule, hits: &HashMap<String, u64>) -> RuleSummary {
    rules::summary(
        rule,
        app.shipped_rules.contains_key(&rule.id),
        hits.get(&rule.id).copied().unwrap_or(0),
    )
}

pub async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let out = blocking(move || {
        let hits = hits_24h(&app);
        let engine = app.engine();
        let mut out: Vec<RuleSummary> = engine
            .rules()
            .into_iter()
            .map(|r| summarize(&app, r, &hits))
            .collect();
        out.sort_by(|a, b| a.title.cmp(&b.title));
        Ok(out)
    })
    .await?;
    Ok(Json(out).into_response())
}

fn rule_json(app: &App, rule: &Rule) -> Value {
    let mut v = serde_json::to_value(rule).unwrap_or(Value::Null);
    let shipped = app.shipped_rules.contains_key(&rule.id);
    v["source"] = json!(if shipped { "shipped" } else { "custom" });
    v
}

pub async fn get(
    State(app): State<Arc<App>>,
    _a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let rule = app
        .engine()
        .rule(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("rule"))?;
    let yaml = match rules::custom_yaml(&app.db(), &id)? {
        Some(y) => y,
        None => app
            .shipped_rules
            .get(&id)
            .map(|s| s.text.clone())
            .unwrap_or_else(|| rule.to_yaml()),
    };
    let overridden =
        app.shipped_rules.contains_key(&id) && rules::custom_yaml(&app.db(), &id)?.is_some();
    let mut body = json!({"rule": rule_json(&app, &rule), "yaml": yaml});
    body["rule"]["overridden"] = json!(overridden);
    Ok(Json(body).into_response())
}

/// A rule that does not parse or compile is a 400 with the YAML line when known.
fn rule_error(e: RuleError) -> ApiError {
    match e {
        RuleError::Yaml { line, message, .. } => ApiError {
            line: (line > 0).then_some(line),
            ..ApiError::bad(message)
        },
        other => ApiError::bad(other.to_string()),
    }
}

#[derive(Deserialize)]
pub struct PutBody {
    yaml: String,
}

pub async fn put(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<PutBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !util::valid_slug(&id) {
        return Err(ApiError::bad(
            "rule ids are letters, digits, dots, dashes and underscores",
        ));
    }
    let rule = Rule::from_yaml(&b.yaml).map_err(rule_error)?;
    if rule.id != id {
        return Err(ApiError::bad(format!(
            "the YAML says id {:?} but the address says {id:?}",
            rule.id
        )));
    }
    if let Err(e) = rule.run_tests() {
        return Err(ApiError::bad(format!("the rule's own test fails: {e}")));
    }
    rules::save_custom(&app.db(), &id, &b.yaml, &s.username)?;
    app.engine_mut().upsert(rule.clone()).map_err(rule_error)?;
    app.audit(&s.username, "rule.update", &id, "");
    let summary = summarize(&app, &rule, &HashMap::new());
    Ok(Json(summary).into_response())
}

#[derive(Deserialize)]
pub struct ToggleBody {
    enabled: bool,
}

pub async fn toggle(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<ToggleBody>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    if !app.engine_mut().set_enabled(&id, b.enabled) {
        return Err(ApiError::not_found("rule"));
    }
    rules::set_enabled(&app.db(), &id, b.enabled)?;
    app.audit(
        &s.username,
        "rule.toggle",
        &id,
        if b.enabled { "enabled" } else { "disabled" },
    );
    let rule = app
        .engine()
        .rule(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("rule"))?;
    Ok(Json(summarize(&app, &rule, &HashMap::new())).into_response())
}

/// Deletes a custom rule. For a shipped rule with an override, removes the
/// override and brings back the shipped version; a plain shipped rule stays.
pub async fn delete(
    State(app): State<Arc<App>>,
    a: Auth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let s = a.require(Role::Admin)?.clone();
    let custom = rules::custom_yaml(&app.db(), &id)?.is_some();
    if !custom {
        if app.shipped_rules.contains_key(&id) {
            return Err(ApiError::bad(
                "shipped rules cannot be deleted; disable them instead",
            ));
        }
        return Err(ApiError::not_found("rule"));
    }
    rules::delete_custom(&app.db(), &id)?;
    {
        let mut engine = app.engine_mut();
        match app.shipped_rules.get(&id) {
            Some(shipped) => engine.upsert(shipped.rule.clone()).map_err(rule_error)?,
            None => {
                engine.remove(&id);
            }
        }
    }
    let detail = if app.shipped_rules.contains_key(&id) {
        "reverted to shipped"
    } else {
        ""
    };
    app.audit(&s.username, "rule.delete", &id, detail);
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct TestBody {
    yaml: String,
    from: Option<String>,
    to: Option<String>,
}

/// Runs a rule over stored events without raising anything: a stream rule
/// sees the range oldest first (thresholds need the order); a scheduled rule
/// runs its query once over the range.
pub async fn test(
    State(app): State<Arc<App>>,
    a: Auth,
    Json(b): Json<TestBody>,
) -> ApiResult<Response> {
    a.require(Role::Analyst)?;
    let range = util::range(
        b.from.as_deref(),
        b.to.as_deref(),
        OffsetDateTime::now_utc(),
    )?;
    let mut rule = Rule::from_yaml(&b.yaml).map_err(rule_error)?;
    rule.enabled = true;
    let out = blocking(move || test_rule(&app, rule, range)).await?;
    Ok(Json(out).into_response())
}

fn test_rule(app: &App, rule: Rule, range: TimeRange) -> ApiResult<Value> {
    if rule.kind == RuleKind::Scheduled {
        let q = rule.query.clone().unwrap_or_default();
        let rfc = &time::format_description::well_known::Rfc3339;
        let q = q
            .replace("{since}", &range.from.format(rfc).unwrap_or_default())
            .replace("{now}", &range.to.format(rfc).unwrap_or_default());
        let r = app.query.run(&q, range, 1000)?;
        return Ok(
            json!({"hits": r.rows.len(), "sample": [], "rows": r.rows.iter().take(20).collect::<Vec<_>>()}),
        );
    }
    let engine = Engine::new(vec![rule]).map_err(rule_error)?;
    let mut events: Vec<Event> = Vec::new();
    app.store
        .scan(&secops_store::Filter::All, range, &mut |e| {
            events.push(e);
            events.len() < TEST_SCAN
        })
        .map_err(anyhow::Error::from)?;
    let scanned = events.len();
    events.sort_by_key(|e| e.time);
    let mut hits = 0usize;
    let mut sample_ids = Vec::new();
    for e in &events {
        for alert in engine.evaluate(e) {
            hits += 1;
            if sample_ids.len() < 10 {
                sample_ids.extend(alert.event_ids.iter().rev().take(1).copied());
            }
        }
    }
    let sample: Vec<&Event> = sample_ids
        .iter()
        .filter_map(|id| events.iter().find(|e| e.id == *id))
        .collect();
    Ok(
        json!({"hits": hits, "sample": sample, "scanned": scanned, "truncated": scanned >= TEST_SCAN}),
    )
}

pub async fn attack(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let engine = app.engine();
    let sigma = app.sigma.enabled_rules();
    let cov = secops_detect::attack::coverage(engine.rules().into_iter().chain(&sigma));
    Ok(Json(cov).into_response())
}
