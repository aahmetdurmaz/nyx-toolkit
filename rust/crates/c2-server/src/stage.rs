//! Staged agent download for fileless launches.
//!
//! The one-time enrollment token doubles as the download credential: while
//! it is still redeemable, `/stage/<token>` hands out the agent binary. The
//! first check-in consumes the token, so the URL stops working at the same
//! moment the agent enrolls.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::AppState;

pub async fn download(State(state): State<Arc<AppState>>, Path(token): Path<String>) -> Response {
    let path = state.agent_binary.lock().expect("agent binary").clone();
    let Some(path) = path else {
        return (StatusCode::NOT_FOUND, "staging disabled").into_response();
    };
    if !state.sessions.enrollment_valid(&token) {
        return (StatusCode::NOT_FOUND, "unknown token").into_response();
    }
    match std::fs::read(&path) {
        Ok(bytes) => {
            tracing::info!(path = %path.display(), bytes = bytes.len(), "agent staged");
            (
                [
                    (header::CONTENT_TYPE, "application/octet-stream"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                Body::from(bytes),
            )
                .into_response()
        }
        Err(error) => {
            tracing::warn!(path = %path.display(), error = %error, "agent staging read failed");
            (StatusCode::NOT_FOUND, "agent binary unavailable").into_response()
        }
    }
}
