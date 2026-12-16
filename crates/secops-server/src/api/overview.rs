//! The Overview and Sources pages.

use crate::app::App;
use crate::web::{ApiResult, Auth, blocking};
use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use secops_case::AlertFilter;
use serde_json::json;
use std::sync::Arc;
use time::OffsetDateTime;

pub async fn overview(State(app): State<Arc<App>>, a: Auth) -> ApiResult<Response> {
    let caller = a.caller();
    let out = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let (incidents, recent) = {
            let db = app.db();
            let incidents = secops_case::overview(&db, &caller, now)?;
            let filter = AlertFilter {
                limit: Some(8),
                ..AlertFilter::default()
            };
            (incidents, secops_case::list_alerts(&db, &filter, &caller)?)
        };
        let top: Vec<_> = app
            .rba
            .top_entities(8, now)
            .map_err(anyhow::Error::from)?
            .into_iter()
            .map(|r| json!({"entity": r.entity.to_string(), "score": (r.score * 10.0).round() / 10.0}))
            .collect();
        let days = app.store.stats().map_err(anyhow::Error::from)?;
        let by_source: Vec<_> = app
            .stats
            .by_source(now)
            .into_iter()
            .map(|(source, count)| json!({"source": source, "count": count}))
            .collect();
        Ok(json!({
            "ingest": {"per_minute": app.stats.per_minute(now), "by_source": by_source},
            "incidents": incidents,
            "top_entities": top,
            "recent_alerts": recent,
            "storage": {
                "days": days.len(),
                "events": days.iter().map(|d| d.events).sum::<u64>(),
                "bytes": days.iter().map(|d| d.bytes).sum::<u64>(),
            },
        }))
    })
    .await?;
    Ok(Json(out).into_response())
}

pub async fn sources(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let out = blocking(move || {
        let now = OffsetDateTime::now_utc();
        let graylog = match &app.sources.graylog {
            Some(g) => {
                let st = g.status.get();
                json!({
                    "url": g.url,
                    "cursor": st.cursor.map(crate::util::rfc3339),
                    "last_pull": st.last_pull.map(crate::util::rfc3339),
                    "lag_seconds": st.lag_seconds,
                    "events_1h": app.sources.graylog_events_1h(now),
                    "error": st.last_error,
                    "enabled": true,
                })
            }
            None => json!({
                "url": "", "cursor": null, "last_pull": null, "lag_seconds": 0,
                "events_1h": 0, "error": null, "enabled": false,
            }),
        };
        let partitions = app.store.stats().map_err(anyhow::Error::from)?;
        Ok(json!({
            "listeners": app.sources.listener_rows(now),
            "graylog": graylog,
            "by_source": app.stats.sources(now),
            "retention": {"days": app.cfg.retention_days, "partitions": partitions},
        }))
    })
    .await?;
    Ok(Json(out).into_response())
}
