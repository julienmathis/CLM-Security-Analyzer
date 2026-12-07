//! Health, readiness and metrics endpoint.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::metrics::Metrics;
use crate::timeutil::now_secs;

#[derive(Debug, Clone)]
struct AppState {
    metrics: Arc<Metrics>,
    /// The engine is considered stuck when no cycle completed for this long.
    stale_after_secs: i64,
}

/// Binds the listening socket. Done before the engine starts, so that a busy port fails
/// the startup instead of leaving the engine running without health checks.
pub async fn bind(listen: SocketAddr) -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind(listen).await?;
    tracing::info!(%listen, "health endpoint listening");
    Ok(listener)
}

/// Serves `/healthz`, `/readyz` and `/metrics` until `shutdown` flips to `true`.
pub async fn serve(
    listener: TcpListener,
    metrics: Arc<Metrics>,
    stale_after_secs: i64,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .with_state(AppState {
            metrics,
            stale_after_secs,
        });
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        })
        .await
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let last = state.metrics.last_cycle_at.load(Ordering::Relaxed);
    if last > 0 && now_secs() - last <= state.stale_after_secs {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}
