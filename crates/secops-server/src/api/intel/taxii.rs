//! The read-only TAXII 2.1 server and the MISP feed, outside the session: a client presents
//! a token from `POST /api/intel/taxii/clients` as a bearer token or as the Basic password.
//! Tokens are 32 random bytes and stored only as their sha256.

use crate::app::App;
use crate::web::{ApiError, ApiResult, blocking};
use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use secops_intel::taxii::{self, Page};
use serde_json::Value;
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A TAXII client with a valid token.
pub struct TaxiiAuth;

fn token_of(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = v.split_once(' ')?;
    let rest = rest.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(rest.to_owned());
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(rest)
            .ok()?;
        let raw = String::from_utf8(raw).ok()?;
        let (_, password) = raw.split_once(':')?;
        return Some(password.to_owned());
    }
    None
}

impl FromRequestParts<Arc<App>> for TaxiiAuth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &Arc<App>,
    ) -> Result<Self, Self::Rejection> {
        let refuse = || {
            let mut r = taxii_error(StatusCode::UNAUTHORIZED, "a valid client token is required");
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"airgap-secops taxii\""),
            );
            r
        };
        let token = token_of(&parts.headers).ok_or_else(refuse)?;
        match app
            .intel
            .taxii_authenticate(&token, OffsetDateTime::now_utc())
        {
            Ok(Some(_)) => Ok(TaxiiAuth),
            Ok(None) => Err(refuse()),
            Err(e) => Err(ApiError::from(e).into_response()),
        }
    }
}

/// TAXII's error message shape.
fn taxii_error(status: StatusCode, title: &str) -> Response {
    let mut r = (
        status,
        Json(serde_json::json!({"title": title, "http_status": status.as_u16().to_string()})),
    )
        .into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(taxii::MEDIA_TYPE),
    );
    r
}

fn taxii_json(v: Value) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(taxii::MEDIA_TYPE),
    );
    r
}

pub async fn discovery(_t: TaxiiAuth) -> Response {
    taxii_json(taxii::discovery())
}

pub async fn api_root(_t: TaxiiAuth) -> Response {
    taxii_json(taxii::api_root())
}

pub async fn collections(_t: TaxiiAuth) -> Response {
    taxii_json(taxii::collections())
}

pub async fn collection(_t: TaxiiAuth, Path(id): Path<String>) -> Response {
    match taxii::collection(&id) {
        Some(c) => taxii_json(c),
        None => taxii_error(StatusCode::NOT_FOUND, "no such collection"),
    }
}

fn page_of(q: &[(String, String)]) -> Result<Page, Response> {
    let bad = |m: &str| taxii_error(StatusCode::BAD_REQUEST, m);
    let mut p = Page::default();
    for (k, v) in q {
        match k.as_str() {
            "added_after" => {
                p.added_after = Some(
                    OffsetDateTime::parse(v, &Rfc3339)
                        .map_err(|_| bad("added_after is not an RFC 3339 time"))?,
                );
            }
            "limit" => p.limit = v.parse().map_err(|_| bad("limit is not a number"))?,
            "next" => p.next = Some(v.clone()),
            "match[type]" => p.types.extend(v.split(',').map(|s| s.trim().to_owned())),
            "match[id]" => p.ids.extend(v.split(',').map(|s| s.trim().to_owned())),
            _ => {}
        }
    }
    Ok(p)
}

async fn page(app: Arc<App>, id: String, q: Vec<(String, String)>, manifest: bool) -> Response {
    let p = match page_of(&q) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let ap = app.clone();
    let got: ApiResult<_> =
        blocking(move || Ok(ap.intel.taxii_objects(&id, &p, OffsetDateTime::now_utc())?)).await;
    let env = match got {
        Ok(Some(env)) => env,
        Ok(None) => return taxii_error(StatusCode::NOT_FOUND, "no such collection"),
        Err(e) => return e.into_response(),
    };
    let body = if manifest {
        env.manifest_json()
    } else {
        serde_json::to_value(&env).unwrap_or(Value::Null)
    };
    let mut r = taxii_json(body);
    for (name, v) in [
        ("x-taxii-date-added-first", env.first_header()),
        ("x-taxii-date-added-last", env.last_header()),
    ] {
        if let Some(v) = v.and_then(|v| HeaderValue::from_str(&v).ok()) {
            r.headers_mut().insert(name, v);
        }
    }
    r
}

pub async fn objects(
    State(app): State<Arc<App>>,
    _t: TaxiiAuth,
    Path(id): Path<String>,
    Query(q): Query<Vec<(String, String)>>,
) -> Response {
    page(app, id, q, false).await
}

pub async fn manifest(
    State(app): State<Arc<App>>,
    _t: TaxiiAuth,
    Path(id): Path<String>,
    Query(q): Query<Vec<(String, String)>>,
) -> Response {
    page(app, id, q, true).await
}

/// `/misp-feed/{file}`: `manifest.json`, `hashes.csv` or `<event uuid>.json`.
pub async fn misp_feed(
    State(app): State<Arc<App>>,
    _t: TaxiiAuth,
    Path(file): Path<String>,
) -> ApiResult<Response> {
    let ap = app.clone();
    let (event, manifest, hashes) =
        blocking(move || Ok(ap.intel.misp_feed(OffsetDateTime::now_utc())?)).await?;
    let uuid = secops_intel::misp::export_uuid().to_string();
    match file.as_str() {
        "manifest.json" => Ok(Json(manifest).into_response()),
        "hashes.csv" => Ok((
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            )],
            hashes,
        )
            .into_response()),
        f if f.strip_suffix(".json") == Some(uuid.as_str()) => Ok(Json(event).into_response()),
        _ => Err(ApiError::not_found("feed file")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_come_from_bearer_or_basic() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(token_of(&h).as_deref(), Some("abc"));
        let basic = base64::engine::general_purpose::STANDARD.encode("misp:tok:en");
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic}")).unwrap(),
        );
        assert_eq!(token_of(&h).as_deref(), Some("tok:en"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Digest x"));
        assert_eq!(token_of(&h), None);
    }

    #[test]
    fn paging_parameters_parse() {
        let q = vec![
            ("added_after".to_owned(), "2026-01-01T00:00:00Z".to_owned()),
            ("limit".to_owned(), "5".to_owned()),
            ("match[type]".to_owned(), "indicator,malware".to_owned()),
        ];
        let p = page_of(&q).unwrap();
        assert_eq!(p.limit, 5);
        assert_eq!(p.types, vec!["indicator", "malware"]);
        assert!(p.added_after.is_some());
        assert!(page_of(&[("limit".into(), "x".into())]).is_err());
    }
}
