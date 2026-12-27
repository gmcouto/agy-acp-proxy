//! Typed errors for proactive quota probing, scheduling, and reactive turn outcome checks.

use std::io;
use std::path::PathBuf;

use agy_proxy_core::AccountId;
use agy_proxy_runtime::RuntimeError;
use agy_proxy_storage::StorageError;
use thiserror::Error;

/// Errors returned by proactive quota probing, scheduling, and reactive session log analysis.
#[derive(Debug, Error)]
pub enum QuotaError {
    /// Upstream `agy` version is older than `1.5.22` or rejected the `usage` subcommand.
    #[error("{0}")]
    UnsupportedVersion(String),

    /// Account has no staged OAuth token or `agy usage --json` reported sign-in required.
    #[error("account '{account_id}' requires authentication: {message}")]
    AuthRequired {
        /// Account requiring sign-in.
        account_id: AccountId,
        /// Safe diagnostic message (never contains token contents).
        message: String,
        /// `true` when `<account_home>/antigravity-acp/antigravity-oauth-token` is missing or not a
        /// regular non-symlink file on disk; `false` when the token file exists and `agy usage`
        /// exited with a sign-in prompt (which may be a transient OAuth refresh error).
        token_missing: bool,
    },

    /// Account is managed/enterprise and `agy usage --json` reports that quota limits are not
    /// exposed to the CLI ("Contact your administrator for usage details").
    #[error("antigravity usage reporting is unsupported for this account: {0}")]
    QuotaReportingUnsupported(String),

    /// `agy usage --json` failed to spawn, timed out, exited non-zero, or returned invalid JSON.
    #[error("antigravity usage probe failed: {0}")]
    ProbeFailed(String),

    /// Session identifier failed the `^[\w-]+$` validation required before opening session DBs.
    #[error("invalid native session id '{0}'")]
    InvalidSessionId(String),

    /// Session log directory or `<sessionId>.db` failed canonical non-symlink/junction verification.
    #[error("untrusted or non-canonical session log path '{}'", .0.display())]
    UntrustedSessionPath(PathBuf),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Runtime process/environment/path failure.
    #[error(transparent)]
    Runtime(#[from] RuntimeError),

    /// Persistence layer failure.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// Read-only SQLite session log query failure.
    #[error("SQLite session log error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl QuotaError {
    /// Returns `true` when this error indicates `agy` does not support `usage --json` (`< 1.5.22`).
    pub fn is_unsupported_version(&self) -> bool {
        matches!(self, Self::UnsupportedVersion(_))
    }

    /// Returns `true` when this error indicates the account needs sign-in.
    pub fn is_auth_required(&self) -> bool {
        matches!(self, Self::AuthRequired { .. })
    }

    /// Returns `true` when this error indicates managed/enterprise quota reporting is unavailable.
    pub fn is_quota_reporting_unsupported(&self) -> bool {
        matches!(self, Self::QuotaReportingUnsupported(_))
    }

    /// Returns `true` when this error represents a general usage probe failure or timeout.
    pub fn is_probe_failed(&self) -> bool {
        matches!(self, Self::ProbeFailed(_))
    }
}
