//! The whole HTTP surface: every API route, the static UI for everything
//! outside `/api`, body limits and the security headers on every response.

use crate::api;
use crate::app::App;
use crate::web::{self, ApiError};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use std::sync::Arc;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;

/// Request bodies above this are refused; intel imports get [`IMPORT_LIMIT`].
pub const BODY_LIMIT: usize = 10 * 1024 * 1024;
pub const IMPORT_LIMIT: usize = 64 * 1024 * 1024;

/// Scripts and styles come only from the server. The pages set some layout
/// through `style` attributes (bar widths, grid spans), so inline style
/// attributes are allowed; inline `<style>` and `<script>` are not.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; \
frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

async fn api_not_found() -> impl IntoResponse {
    ApiError::new(StatusCode::NOT_FOUND, "no such API route")
}

pub fn router(app: Arc<App>) -> Router {
    let api = Router::new()
        .merge(web::routes())
        .merge(api::routes())
        // Anything else under /api is a JSON 404, not a UI file lookup.
        .route("/api/{*rest}", axum::routing::any(api_not_found))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));
    let ui = ServeDir::new(&app.cfg.ui_dir);
    let headers: [(HeaderName, &'static str); 6] = [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
    ];
    let upload_limit = usize::try_from(app.cfg.edr.max_file_bytes).unwrap_or(usize::MAX);
    let bundle_limit = usize::try_from(app.cfg.updates.max_bundle_mb << 20).unwrap_or(usize::MAX);
    let mut r = Router::new()
        .merge(api::import_routes().layer(DefaultBodyLimit::max(IMPORT_LIMIT)))
        .merge(api::edr::upload_routes().layer(DefaultBodyLimit::max(upload_limit)))
        .merge(api::geo::upload_routes().layer(DefaultBodyLimit::max(crate::geo::UPLOAD_LIMIT)))
        .merge(crate::updates::upload_routes().layer(DefaultBodyLimit::max(bundle_limit)))
        .merge(api.layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .merge(
            api::intel::taxii_routes()
                .layer(DefaultBodyLimit::max(BODY_LIMIT))
                .layer(SetResponseHeaderLayer::overriding(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                )),
        )
        .fallback_service(ui)
        .with_state(app);
    for (name, value) in headers {
        r = r.layer(SetResponseHeaderLayer::overriding(
            name,
            HeaderValue::from_static(value),
        ));
    }
    r
}
