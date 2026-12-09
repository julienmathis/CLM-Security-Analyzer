//! HTTP server: health, readiness and metrics, plus the administration interface.
//!
//! `/healthz`, `/readyz` and `/metrics` are public (counters only). The interface (`/`)
//! is a static single-page application embedded in the binary; everything under `/api`
//! requires the admin token. Every response carries a strict Content Security Policy:
//! no inline script, no third-party origin.

mod api;
pub mod auth;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::runtime::Shared;

/// Largest request body accepted by the API.
const MAX_BODY_BYTES: usize = 256 * 1024;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                   img-src 'self' data:; connect-src 'self'; font-src 'self'; \
                   manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; \
                   form-action 'none'";

#[derive(Debug, Clone)]
struct AppState {
    shared: Arc<Shared>,
    admin_token: Option<Arc<SecretString>>,
}

/// Binds the listening socket. Done before the engine starts, so that a busy port fails
/// the startup instead of leaving the engine running without health checks.
pub async fn bind(listen: SocketAddr) -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind(listen).await?;
    tracing::info!(%listen, "HTTP endpoint listening");
    Ok(listener)
}

/// Serves until `shutdown` flips to `true`. Without an admin token, only the health and
/// metrics endpoints are exposed.
pub async fn serve(
    listener: TcpListener,
    shared: Arc<Shared>,
    admin_token: Option<SecretString>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    axum::serve(listener, router(shared, admin_token))
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        })
        .await
}

fn router(shared: Arc<Shared>, admin_token: Option<SecretString>) -> Router {
    let ui = admin_token.is_some();
    let state = AppState {
        shared,
        admin_token: admin_token.map(Arc::new),
    };
    let mut app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics));
    if ui {
        let api = Router::new()
            .route("/api/status", get(api::status))
            .route(
                "/api/settings",
                get(api::get_settings).put(api::put_settings),
            )
            .route("/api/connection/test", post(api::test_connection))
            .route("/api/rules", get(api::list_rules).post(api::create_rule))
            .route("/api/rules/preview", post(api::preview_rule))
            .route(
                "/api/rules/{id}",
                put(api::update_rule).delete(api::delete_rule),
            )
            .route("/api/fields", get(api::fields))
            .route("/api/findings", get(api::findings))
            .route(
                "/api/findings/{fingerprint}/triage",
                post(api::triage_finding),
            )
            .route("/api/ai/models", post(api::ai_models))
            .route(
                "/api/ai/reviews",
                get(api::list_reviews).post(api::create_review),
            )
            .route("/api/ai/calls", get(api::list_calls))
            .route(
                "/api/ai/schedules",
                get(api::list_schedules).post(api::create_schedule),
            )
            .route("/api/ai/schedules/{name}", delete(api::delete_schedule))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                auth::require_token,
            ))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
        app = app
            .route("/", get(asset_index))
            .route("/assets/{name}", get(asset))
            .merge(api);
    }
    app.layer(middleware::map_response(security_headers))
        .with_state(state)
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    if state.shared.is_ready().await {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.shared.metrics.render(),
    )
}

/// Static files of the interface, embedded at compile time.
const ASSETS: &[(&str, &str, &str)] = &[
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_str!("../../ui/app.js"),
    ),
    (
        "app.css",
        "text/css; charset=utf-8",
        include_str!("../../ui/app.css"),
    ),
    (
        "logo.svg",
        "image/svg+xml",
        include_str!("../../ui/logo.svg"),
    ),
];

async fn asset_index() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("../../ui/index.html"),
    )
}

async fn asset(axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    match ASSETS.iter().find(|(n, _, _)| *n == name) {
        Some((_, mime, body)) => ([(header::CONTENT_TYPE, *mime)], *body).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            header::HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            header::HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=(), payment=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests;
