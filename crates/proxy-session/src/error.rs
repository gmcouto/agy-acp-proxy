//! Typed error definitions and JSON-RPC error mapping for `agy-proxy-session`.

use agy_proxy_acp_protocol::{
    AUTH_REQUIRED, AcpCodecError, INTERNAL_ERROR, INVALID_PARAMS, IdRemapError, JsonRpcError,
    METHOD_NOT_FOUND, QUOTA_EXCEEDED, RESOURCE_NOT_FOUND,
};
use agy_proxy_core::{DomainValidationError, IpcErrorCode, PathResolutionError};
use agy_proxy_ipc::IpcError;
use agy_proxy_quota::QuotaError;
use agy_proxy_runtime::RuntimeError;
use chrono::{DateTime, SecondsFormat, Utc};
use thiserror::Error;

/// Errors raised by `agy-proxy-session` during CLI flag parsing, daemon IPC, `--login`,
/// upstream child lifecycle, or ACP message routing.
#[derive(Debug, Error)]
pub enum ProxySessionError {
    /// Failed to parse drop-in `acp` command-line arguments.
    #[error("invalid ACP launch arguments: {0}")]
    InvalidCliArgs(String),

    /// Failed to resolve `<data_dir>` or canonicalize paths.
    #[error("path resolution failed: {0}")]
    PathResolution(#[from] PathResolutionError),

    /// ACP NDJSON codec framing or serialization failure.
    #[error("ACP protocol framing error: {0}")]
    Codec(#[from] AcpCodecError),

    /// Upstream or downstream request ID namespace exhausted.
    #[error("JSON-RPC request ID remapping failed: {0}")]
    IdRemap(#[from] IdRemapError),

    /// Underlying `agy` runtime discovery, home provisioning, or process control failed.
    #[error("Antigravity runtime error: {0}")]
    Runtime(#[from] RuntimeError),

    /// Local daemon IPC transport or handshake failure.
    #[error("daemon IPC error: {0}")]
    Ipc(#[from] IpcError),

    /// Quota/reactive SQLite inspection error.
    #[error("quota inspection error: {0}")]
    Quota(#[from] QuotaError),

    /// Daemon rejected an IPC request with a structured [`IpcErrorCode`].
    #[error("daemon returned IPC error ({code:?}): {message}")]
    DaemonRejected {
        /// Machine-readable IPC error code.
        code: IpcErrorCode,
        /// Human-readable error message.
        message: String,
        /// Optional RFC 3339 reset timestamp (populated for [`IpcErrorCode::AllAccountsCooledDown`]).
        reset_at: Option<DateTime<Utc>>,
    },

    /// OAuth URL or submission validation failed (never echoes secrets).
    #[error(transparent)]
    Validation(#[from] DomainValidationError),

    /// JSON serialization/deserialization error.
    #[error("JSON payload error: {0}")]
    Json(#[from] serde_json::Error),

    /// Local I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Upstream `agy` returned an ACP JSON-RPC error payload.
    #[error("upstream JSON-RPC error {}: {}", .0.code, .0.message)]
    UpstreamRpc(JsonRpcError),

    /// Interactive `--login` flow failed, timed out, or was cancelled by EOF.
    #[error("{0}")]
    LoginFailed(String),

    /// Operation failed due to protocol state, timeout, or internal error.
    #[error("{0}")]
    Protocol(String),
}

impl ProxySessionError {
    /// Converts this error into an ACP-compliant [`JsonRpcError`], ensuring `AUTH_REQUIRED`
    /// (`-32000`) references `web_ui_url` without ever embedding `#token=`.
    pub fn to_json_rpc_error(&self, web_ui_url: Option<&str>) -> JsonRpcError {
        match self {
            Self::UpstreamRpc(err) => err.clone(),
            Self::DaemonRejected {
                code,
                message,
                reset_at,
            } => match code {
                IpcErrorCode::AllAccountsUnauthenticated => auth_required_rpc_error(web_ui_url),
                IpcErrorCode::AllAccountsCooledDown => match reset_at {
                    Some(ts) => JsonRpcError::with_data(
                        QUOTA_EXCEEDED,
                        message.clone(),
                        serde_json::json!({
                            "resetsAt": ts.to_rfc3339_opts(SecondsFormat::Secs, true),
                        }),
                    ),
                    None => JsonRpcError::new(QUOTA_EXCEEDED, message.clone()),
                },
                IpcErrorCode::NotFound => JsonRpcError::new(RESOURCE_NOT_FOUND, message.clone()),
                IpcErrorCode::InvalidRequest => JsonRpcError::new(INVALID_PARAMS, message.clone()),
                IpcErrorCode::NoEntitledAccount
                | IpcErrorCode::NoEligibleAccount
                | IpcErrorCode::SessionLocked
                | IpcErrorCode::Unauthorized
                | IpcErrorCode::Forbidden
                | IpcErrorCode::Conflict
                | IpcErrorCode::Internal => JsonRpcError::new(INTERNAL_ERROR, message.clone()),
            },
            Self::Codec(AcpCodecError::InvalidFrame(msg)) => {
                JsonRpcError::new(INVALID_PARAMS, msg.clone())
            }
            Self::Codec(AcpCodecError::InvalidJson(err)) => {
                JsonRpcError::new(INVALID_PARAMS, format!("invalid ACP parameters: {err}"))
            }
            Self::Json(err) => {
                JsonRpcError::new(INVALID_PARAMS, format!("invalid JSON payload: {err}"))
            }
            Self::Runtime(RuntimeError::BinaryNotFound(msg)) => {
                JsonRpcError::new(INTERNAL_ERROR, msg.clone())
            }
            Self::Protocol(msg) if msg.starts_with("Method not found") => {
                JsonRpcError::new(METHOD_NOT_FOUND, msg.clone())
            }
            other => JsonRpcError::new(INTERNAL_ERROR, other.to_string()),
        }
    }
}

/// Builds the fast-fail `-32000` (`AUTH_REQUIRED`) JSON-RPC error when zero authenticated accounts
/// are available in the pool.
///
/// Security invariant: strips any `#...` fragment from `web_ui_url` so `#token=` is never leaked.
pub fn auth_required_rpc_error(web_ui_url: Option<&str>) -> JsonRpcError {
    let clean_url = web_ui_url
        .map(|raw| raw.split('#').next().unwrap_or(raw).trim())
        .filter(|s| !s.is_empty());

    let message = match clean_url {
        Some(url) => format!(
            "Authentication required: no Google Antigravity accounts are signed in. Open {url} or run `agy-acp-proxy ui` (or `agy-acp-proxy acp --login`) to sign in."
        ),
        None => "Authentication required: no Google Antigravity accounts are signed in. Run `agy-acp-proxy ui` or `agy-acp-proxy acp --login` to sign in.".to_owned(),
    };

    JsonRpcError::with_data(
        AUTH_REQUIRED,
        message,
        serde_json::json!({ "reason": "AUTH_REQUIRED" }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_rejected_maps_auth_and_quota_exceeded_codes_accurately() {
        let auth_err = ProxySessionError::DaemonRejected {
            code: IpcErrorCode::AllAccountsUnauthenticated,
            message: "no authenticated accounts".to_owned(),
            reset_at: None,
        }
        .to_json_rpc_error(Some("http://127.0.0.1:4242/#token=secret"));
        assert_eq!(auth_err.code, AUTH_REQUIRED);
        assert!(auth_err.message.contains("http://127.0.0.1:4242/"));
        assert!(!auth_err.message.contains("secret"));

        let reset_ts = DateTime::parse_from_rfc3339("2026-12-27T18:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let quota_err = ProxySessionError::DaemonRejected {
            code: IpcErrorCode::AllAccountsCooledDown,
            message: "all eligible accounts are currently cooled down".to_owned(),
            reset_at: Some(reset_ts),
        }
        .to_json_rpc_error(Some("http://127.0.0.1:4242"));
        assert_eq!(quota_err.code, QUOTA_EXCEEDED);
        assert_eq!(
            quota_err
                .data
                .as_ref()
                .and_then(|d| d.get("resetsAt"))
                .and_then(|v| v.as_str()),
            Some("2026-12-27T18:00:00Z")
        );

        for (code, msg) in [
            (
                IpcErrorCode::NoEntitledAccount,
                "no eligible account supports model 'gemini-pro-orchestrator-neon'",
            ),
            (IpcErrorCode::NoEligibleAccount, "no eligible account"),
            (
                IpcErrorCode::SessionLocked,
                "session locked by another process",
            ),
        ] {
            let rpc = ProxySessionError::DaemonRejected {
                code,
                message: msg.to_owned(),
                reset_at: None,
            }
            .to_json_rpc_error(Some("http://127.0.0.1:4242"));
            assert_eq!(
                rpc.code, INTERNAL_ERROR,
                "{code:?} must map to INTERNAL_ERROR (-32603), never AUTH_REQUIRED (-32000)"
            );
            assert_eq!(rpc.message, msg);
        }
    }
}
