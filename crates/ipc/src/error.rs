//! Typed errors for local IPC runtime paths, locks, framing, and daemon bootstrap.

use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

use agy_proxy_core::{IpcErrorCode, PathResolutionError};

/// Errors produced by local IPC transport, discovery, locking, and daemon auto-start.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Failed to resolve `<data_dir>` independently of `$HOME`.
    #[error("data directory resolution failed: {0}")]
    PathResolution(#[from] PathResolutionError),

    /// Underlying filesystem, socket, pipe, or process I/O error.
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failed for an IPC frame or `daemon.json`.
    #[error("IPC JSON codec error: {0}")]
    Json(#[from] serde_json::Error),

    /// The runtime directory failed ownership, symlink, or `0o700` permission checks.
    #[error("insecure runtime directory '{}': {reason}", path.display())]
    InsecureRuntimeDir {
        /// Path that failed validation.
        path: PathBuf,
        /// Safe diagnostic explanation.
        reason: String,
    },

    /// Another live daemon already holds `daemon.lock`.
    #[error("daemon lock is already held by another running daemon")]
    DaemonAlreadyRunning,

    /// Timed out waiting to acquire `daemon.spawn.lock`.
    #[error("timed out waiting {timeout:?} for daemon spawn lock")]
    SpawnLockTimeout {
        /// Configured wait limit.
        timeout: Duration,
    },

    /// Timed out waiting for a newly spawned daemon to publish `daemon.json` and accept `Hello`.
    #[error("timed out waiting {timeout:?} for daemon startup handshake")]
    StartupTimeout {
        /// Configured startup limit.
        timeout: Duration,
    },

    /// Failed to connect to the published IPC socket or named pipe.
    #[error("failed to connect to IPC endpoint '{endpoint}': {message}")]
    ConnectFailed {
        /// Socket path or Windows named pipe name.
        endpoint: String,
        /// Safe OS error message.
        message: String,
    },

    /// Client or server timed out during the initial `Hello` handshake.
    #[error("IPC Hello handshake timed out")]
    HandshakeTimeout,

    /// IPC connection rejected due to invalid or missing per-boot authentication token.
    #[error("IPC authentication failed: {0}")]
    Unauthorized(String),

    /// Structured error returned by the remote daemon.
    #[error("remote daemon error ({code:?}): {message}")]
    Remote {
        /// Structured error code.
        code: IpcErrorCode,
        /// Human-readable diagnostic message.
        message: String,
    },

    /// Wire framing violation, unexpected message kind, or oversized NDJSON line.
    #[error("IPC protocol error: {0}")]
    Protocol(String),

    /// The underlying IPC stream closed before a pending response completed.
    #[error("IPC connection closed")]
    Disconnected,

    /// An in-flight IPC request exceeded its response timeout.
    #[error("IPC request timed out")]
    RequestTimeout,

    /// Detached daemon child process could not be spawned or exited prematurely.
    #[error("failed to start detached daemon: {0}")]
    DaemonSpawnFailed(String),

    /// OS cryptographic random number generator (`getrandom`) failed.
    #[error("cryptographic random generation failed: {0}")]
    RandomEntropy(String),

    /// `daemon.json` failed structural or pool-identity validation.
    #[error("invalid daemon discovery metadata: {0}")]
    InvalidDiscoveryInfo(String),

    /// Outbound message queue on an authenticated IPC connection is full or closed.
    #[error("IPC connection outbound queue unavailable: {0}")]
    ChannelClosed(String),
}
