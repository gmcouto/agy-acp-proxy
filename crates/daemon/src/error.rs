//! Typed errors for `agy-proxy-daemon` and conversions to [`ControlError`] / [`IpcErrorCode`].

use agy_proxy_acp_protocol::AcpCodecError;
use agy_proxy_core::{
    AccountId, ControlError, IpcErrorCode, IpcResponse, PathResolutionError, RoutingError,
};
use agy_proxy_ipc::IpcError;
use agy_proxy_quota::QuotaError;
use agy_proxy_runtime::RuntimeError;
use agy_proxy_storage::StorageError;
use agy_proxy_web_ui::WebUiError;
use thiserror::Error;

/// Convenience result alias for daemon operations.
pub type DaemonResult<T> = Result<T, DaemonError>;

/// Errors produced by daemon lifecycle, locking, routing, background probing, and control operations.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Referenced account, session, or login flow does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// Invalid input argument or configuration update.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Conflicting operation state (e.g., concurrent login refresh or terminal flow state).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Account still holds active session lease(s) and `force_drain` was not confirmed.
    #[error("account '{account_id}' has {active_sessions} active session lease(s)")]
    ActiveLeaseConflict {
        /// Account holding active leases.
        account_id: AccountId,
        /// Number of live active session leases.
        active_sessions: usize,
    },

    /// Session is already locked by another live `proxy-session` connection or upstream child.
    #[error("session '{session_id}' is locked by live process {owner_pid}")]
    SessionLocked {
        /// Session UUID v4.
        session_id: String,
        /// Owning live `proxy-session` PID.
        owner_pid: u32,
    },

    /// Precondition failed (e.g., upstream `agy` binary missing, broken, or unauthenticated).
    #[error("precondition failed: {0}")]
    PreconditionFailed(String),

    /// Operation timed out.
    #[error("timed out: {0}")]
    Timeout(String),

    /// Account routing error.
    #[error(transparent)]
    Routing(#[from] RoutingError),

    /// SQLite storage error.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// Runtime process, binary discovery, or isolated home error.
    #[error(transparent)]
    Runtime(#[from] RuntimeError),

    /// Quota probe or scheduler error.
    #[error(transparent)]
    Quota(#[from] QuotaError),

    /// Local IPC transport, lock, or discovery error.
    #[error(transparent)]
    Ipc(#[from] IpcError),

    /// Embedded Web UI server error.
    #[error(transparent)]
    WebUi(#[from] WebUiError),

    /// ACP NDJSON codec or frame error.
    #[error(transparent)]
    AcpCodec(#[from] AcpCodecError),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Data directory resolution error.
    #[error(transparent)]
    Path(#[from] PathResolutionError),

    /// Unexpected internal error.
    #[error("internal daemon error: {0}")]
    Internal(String),
}

impl From<DaemonError> for ControlError {
    fn from(err: DaemonError) -> Self {
        match err {
            DaemonError::NotFound(msg) => Self::NotFound(msg),
            DaemonError::InvalidInput(msg) => Self::InvalidInput(msg),
            DaemonError::Conflict(msg) => Self::Conflict(msg),
            DaemonError::ActiveLeaseConflict {
                account_id,
                active_sessions,
            } => Self::ActiveLeaseConflict {
                account_id,
                active_sessions,
            },
            DaemonError::SessionLocked { .. } => Self::Conflict(err.to_string()),
            DaemonError::PreconditionFailed(msg) => Self::PreconditionFailed(msg),
            DaemonError::Timeout(msg) => Self::Timeout(msg),
            DaemonError::Routing(r) => match r {
                RoutingError::NoAccountsConfigured
                | RoutingError::AllAccountsUnauthenticated
                | RoutingError::AllAccountsCooledDown { .. }
                | RoutingError::NoEntitledAccount { .. } => Self::PreconditionFailed(r.to_string()),
                RoutingError::Internal(msg) => Self::Internal(msg),
            },
            DaemonError::Storage(s) => match s {
                StorageError::NotFound(msg) => Self::NotFound(msg),
                StorageError::InvalidInput(msg) => Self::InvalidInput(msg),
                other => Self::Internal(other.to_string()),
            },
            DaemonError::Runtime(r) => match r {
                RuntimeError::Validation(v) => Self::InvalidInput(v.to_string()),
                RuntimeError::BinaryNotFound(_)
                | RuntimeError::SelfRecursionDetected(_)
                | RuntimeError::InvalidExecutable { .. }
                | RuntimeError::IncompatibleVersion { .. }
                | RuntimeError::RecursiveInvocation => Self::PreconditionFailed(r.to_string()),
                RuntimeError::LoginError { message } => Self::PreconditionFailed(message),
                other => Self::Internal(other.to_string()),
            },
            DaemonError::Quota(q) => match q {
                QuotaError::UnsupportedVersion(msg) => Self::PreconditionFailed(msg),
                QuotaError::AuthRequired { message, .. } => Self::PreconditionFailed(message),
                QuotaError::InvalidSessionId(msg) => Self::InvalidInput(msg),
                QuotaError::UntrustedSessionPath(path) => {
                    Self::InvalidInput(format!("untrusted session path '{}'", path.display()))
                }
                QuotaError::Storage(s) => DaemonError::Storage(s).into(),
                QuotaError::Runtime(r) => DaemonError::Runtime(r).into(),
                other => Self::Internal(other.to_string()),
            },
            DaemonError::Ipc(e) => Self::Internal(e.to_string()),
            DaemonError::WebUi(e) => Self::Internal(e.to_string()),
            DaemonError::AcpCodec(e) => Self::Internal(e.to_string()),
            DaemonError::Io(e) => Self::Internal(e.to_string()),
            DaemonError::Json(e) => Self::InvalidInput(e.to_string()),
            DaemonError::Path(e) => Self::Internal(e.to_string()),
            DaemonError::Internal(msg) => Self::Internal(msg),
        }
    }
}

impl DaemonError {
    /// Maps this error into an [`IpcResponse::Error`] payload for local IPC clients.
    pub fn into_ipc_response(self) -> IpcResponse {
        let message = self.to_string();
        let code = match self {
            Self::NotFound(_) => IpcErrorCode::NotFound,
            Self::InvalidInput(_) | Self::Json(_) => IpcErrorCode::InvalidRequest,
            Self::Conflict(_) | Self::ActiveLeaseConflict { .. } => IpcErrorCode::Conflict,
            Self::SessionLocked { .. } => IpcErrorCode::SessionLocked,
            Self::PreconditionFailed(_) => IpcErrorCode::InvalidRequest,
            Self::Timeout(_) => IpcErrorCode::Internal,
            Self::Routing(r) => match r {
                RoutingError::NoAccountsConfigured | RoutingError::AllAccountsUnauthenticated => {
                    IpcErrorCode::AllAccountsUnauthenticated
                }
                RoutingError::AllAccountsCooledDown { .. } => IpcErrorCode::AllAccountsCooledDown,
                RoutingError::NoEntitledAccount { .. } => IpcErrorCode::NoEntitledAccount,
                RoutingError::Internal(_) => IpcErrorCode::Internal,
            },
            Self::Storage(s) => match s {
                StorageError::NotFound(_) => IpcErrorCode::NotFound,
                StorageError::InvalidInput(_) => IpcErrorCode::InvalidRequest,
                _ => IpcErrorCode::Internal,
            },
            Self::Runtime(RuntimeError::Validation(_)) => IpcErrorCode::InvalidRequest,
            Self::Quota(QuotaError::InvalidSessionId(_) | QuotaError::UntrustedSessionPath(_)) => {
                IpcErrorCode::InvalidRequest
            }
            Self::Quota(QuotaError::Storage(StorageError::NotFound(_))) => IpcErrorCode::NotFound,
            Self::Quota(QuotaError::Storage(StorageError::InvalidInput(_))) => {
                IpcErrorCode::InvalidRequest
            }
            Self::Runtime(_)
            | Self::Quota(_)
            | Self::Ipc(_)
            | Self::WebUi(_)
            | Self::AcpCodec(_)
            | Self::Io(_)
            | Self::Path(_)
            | Self::Internal(_) => IpcErrorCode::Internal,
        };
        IpcResponse::Error { code, message }
    }
}

/// Converts a [`ControlError`] returned by control-plane methods into [`IpcResponse::Error`].
pub fn control_error_to_ipc_response(err: ControlError) -> IpcResponse {
    match err {
        ControlError::NotFound(message) => IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            message,
        },
        ControlError::InvalidInput(message) => IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message,
        },
        ControlError::Conflict(message) => IpcResponse::Error {
            code: IpcErrorCode::Conflict,
            message,
        },
        ControlError::ActiveLeaseConflict {
            account_id,
            active_sessions,
        } => IpcResponse::Error {
            code: IpcErrorCode::Conflict,
            message: format!(
                "account '{account_id}' has {active_sessions} active session lease(s)"
            ),
        },
        ControlError::PreconditionFailed(message) => IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message,
        },
        ControlError::Timeout(message) | ControlError::Internal(message) => IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_errors_map_to_expected_ipc_error_codes() {
        let cases = [
            (
                RoutingError::NoAccountsConfigured,
                IpcErrorCode::AllAccountsUnauthenticated,
            ),
            (
                RoutingError::AllAccountsUnauthenticated,
                IpcErrorCode::AllAccountsUnauthenticated,
            ),
            (
                RoutingError::AllAccountsCooledDown {
                    earliest_reset_at: None,
                },
                IpcErrorCode::AllAccountsCooledDown,
            ),
            (
                RoutingError::NoEntitledAccount {
                    model_id: "gemini-pro-orchestrator-neon".to_owned(),
                },
                IpcErrorCode::NoEntitledAccount,
            ),
            (
                RoutingError::Internal("boom".to_owned()),
                IpcErrorCode::Internal,
            ),
        ];

        for (routing_err, expected_code) in cases {
            let resp = DaemonError::Routing(routing_err).into_ipc_response();
            match resp {
                IpcResponse::Error { code, .. } => assert_eq!(code, expected_code),
                other => panic!("expected IpcResponse::Error, got {other:?}"),
            }
        }
    }
}
