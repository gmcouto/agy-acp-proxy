//! Error types and structured JSON HTTP error responses for `agy-proxy-web-ui`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

use agy_proxy_core::{AccountId, ControlError};

/// Errors produced when configuring, binding, or running the embedded Web UI server.
#[derive(Debug, Error)]
pub enum WebUiError {
    /// Provided per-boot authentication token was empty or contained control characters.
    #[error("invalid Web UI authentication token configuration")]
    InvalidAuthToken,
    /// Failed to initialize HMAC context for CSRF token verification.
    #[error("failed to initialize CSRF verification key: {0}")]
    Crypto(String),
    /// Requested Tailscale/Tailnet binding, but no active Tailscale interface was detected.
    #[error(
        "Tailscale network was not detected (ensure Tailscale is running, or pass `--host 0.0.0.0` to listen on all interfaces)"
    )]
    TailscaleNotDetected,
    /// Binding the Web UI TCP listener failed.
    #[error("failed to bind Web UI listener on {host}:{port}: {source}")]
    Bind {
        /// Requested bind host/IP.
        host: String,
        /// Requested port.
        port: u16,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Querying bound socket address failed.
    #[error("failed to inspect bound Web UI socket address: {0}")]
    LocalAddr(#[source] std::io::Error),
    /// HTTP server exited with an unexpected I/O error.
    #[error("Web UI HTTP server error: {0}")]
    Serve(#[source] std::io::Error),
}

/// Wire JSON error envelope `{ "error": { "code": "...", "message": "...", ... } }`.
#[derive(Debug, Clone, Serialize)]
pub struct ApiErrorEnvelope {
    /// Structured error payload.
    pub error: ApiErrorBody,
}

/// Inner error object inside [`ApiErrorEnvelope`].
#[derive(Debug, Clone, Serialize)]
pub struct ApiErrorBody {
    /// Machine-readable error identifier.
    pub code: &'static str,
    /// Human-readable diagnostic message (never contains OAuth secrets or tokens).
    pub message: String,
    /// Present on `active_lease_conflict` responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    /// Present on `active_lease_conflict` responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<usize>,
}

/// Typed HTTP API error mapped to status code + JSON payload.
#[derive(Debug, Clone)]
pub struct ApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Machine-readable error code.
    pub code: &'static str,
    /// Safe diagnostic message.
    pub message: String,
    /// Optional conflicting account ID (`409 active_lease_conflict`).
    pub account_id: Option<AccountId>,
    /// Optional active session lease count (`409 active_lease_conflict`).
    pub active_sessions: Option<usize>,
}

impl ApiError {
    /// Constructs a generic structured API error.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            account_id: None,
            active_sessions: None,
        }
    }

    /// Returns `400 Bad Request` (`invalid_input`).
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_input", message)
    }

    /// Returns `401 Unauthorized` (`unauthorized`).
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    /// Returns `403 Forbidden` (`forbidden`).
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    /// Returns `404 Not Found` (`not_found`).
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    /// Returns `413 Payload Too Large` (`payload_too_large`).
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
    }

    /// Returns `415 Unsupported Media Type` (`unsupported_media_type`).
    pub fn unsupported_media_type(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            message,
        )
    }
}

impl From<ControlError> for ApiError {
    fn from(err: ControlError) -> Self {
        match err {
            ControlError::NotFound(msg) => Self::not_found(msg),
            ControlError::InvalidInput(msg) => Self::invalid_input(msg),
            ControlError::Conflict(msg) => Self::new(StatusCode::CONFLICT, "conflict", msg),
            ControlError::ActiveLeaseConflict {
                account_id,
                active_sessions,
            } => Self {
                status: StatusCode::CONFLICT,
                code: "active_lease_conflict",
                message: format!(
                    "account '{}' has {} active session lease(s)",
                    account_id, active_sessions
                ),
                account_id: Some(account_id),
                active_sessions: Some(active_sessions),
            },
            ControlError::PreconditionFailed(msg) => {
                Self::new(StatusCode::PRECONDITION_FAILED, "precondition_failed", msg)
            }
            ControlError::Timeout(msg) => Self::new(StatusCode::GATEWAY_TIMEOUT, "timeout", msg),
            ControlError::Internal(msg) => {
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", msg)
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let envelope = ApiErrorEnvelope {
            error: ApiErrorBody {
                code: self.code,
                message: self.message,
                account_id: self.account_id,
                active_sessions: self.active_sessions,
            },
        };
        (self.status, Json(envelope)).into_response()
    }
}
