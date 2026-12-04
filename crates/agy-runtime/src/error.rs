//! Typed runtime errors and Windows handle-release retry policies for `agy-proxy-runtime`.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use agy_proxy_core::DomainValidationError;
use thiserror::Error;

/// Retry profile used for filesystem operations that can hit transient Windows file/handle locks
/// after child process termination or antivirus scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts before failing (minimum 1).
    pub max_attempts: usize,
    /// Delay between consecutive retry attempts.
    pub delay: Duration,
}

impl RetryPolicy {
    /// Default platform retry profile: up to 10 seconds (`40 * 250ms`) on Windows, single attempt
    /// on Unix (`AntigravityInstallation.ts` parity).
    pub const fn platform_default() -> Self {
        if cfg!(windows) {
            Self {
                max_attempts: 40,
                delay: Duration::from_millis(250),
            }
        } else {
            Self {
                max_attempts: 1,
                delay: Duration::ZERO,
            }
        }
    }

    /// Fast bounded retry profile intended for deterministic unit tests.
    pub const fn fast_for_tests() -> Self {
        Self {
            max_attempts: 5,
            delay: Duration::from_millis(10),
        }
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::platform_default()
    }
}

/// Returns `true` when an I/O error reflects a transient sharing/lock or permission contention
/// condition on Windows handle teardown.
pub fn is_retryable_fs_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32),
        // ERROR_LOCK_VIOLATION (33), ERROR_DIR_NOT_EMPTY (145)
        if matches!(err.raw_os_error(), Some(5 | 32 | 33 | 145)) {
            return true;
        }
    }
    false
}

/// Errors produced by `agy` binary discovery, env isolation, home provisioning, process control,
/// shim installation, and interactive `--login` flows.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// `AGY_ACP_PROXY_ACTIVE=1` was detected in the environment, indicating recursive self-spawn.
    #[error(
        "refusing recursive startup: AGY_ACP_PROXY_ACTIVE=1 indicates agy-acp-proxy invoked itself as upstream agy"
    )]
    RecursiveInvocation,

    /// No unmodified upstream `agy` / `antigravity` executable could be resolved.
    #[error("unable to locate upstream agy executable: {0}")]
    BinaryNotFound(String),

    /// Candidate path resolved to `agy-acp-proxy` or its shim inside `<data_dir>/bin`.
    #[error("rejected self-recursive candidate executable at '{}'", .0.display())]
    SelfRecursionDetected(PathBuf),

    /// Candidate path failed executable validation (missing, `.cmd`/`.bat` on Windows, symlink guard, etc.).
    #[error("invalid upstream executable '{}': {reason}", path.display())]
    InvalidExecutable {
        /// Candidate executable path.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },

    /// Upstream `agy` reported an incompatible or broken version (`< 1.5.0`).
    #[error("unsupported agy version '{version}' at '{}'", path.display())]
    IncompatibleVersion {
        /// Candidate executable path.
        path: PathBuf,
        /// Reported version string.
        version: String,
    },

    /// Spawning an upstream `agy` child process failed.
    #[error("failed to spawn '{}': {source}", program.display())]
    SpawnFailed {
        /// Executable that failed to spawn.
        program: PathBuf,
        /// Underlying OS spawn error.
        #[source]
        source: io::Error,
    },

    /// Signaling, waiting, or checking an upstream child process tree failed.
    #[error("process control operation '{operation}' failed: {source}")]
    ProcessControl {
        /// Operation label.
        operation: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Upstream child process tree failed to terminate within the shutdown timeout.
    #[error("timed out waiting for process tree {pid} to exit")]
    ShutdownTimeout {
        /// Root child PID.
        pid: u32,
    },

    /// Isolated account home or canonical shared root provisioning failed.
    #[error("failed to provision account home at '{}': {message}", path.display())]
    HomeProvision {
        /// Path where provisioning failed.
        path: PathBuf,
        /// Human-readable detail.
        message: String,
    },

    /// Creating, inspecting, or removing a symlink / NTFS junction failed.
    #[error("link operation failed for '{}' -> '{}': {source}", link.display(), target.display())]
    LinkError {
        /// Link path inside account home.
        link: PathBuf,
        /// Target path.
        target: PathBuf,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Safe deletion of an account home failed.
    #[error("safe deletion failed at '{}': {source}", path.display())]
    SafeDelete {
        /// Path that could not be removed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Installing the `<data_dir>/bin/agy[.exe]` shim or sidecar failed.
    #[error("shim installation failed at '{}': {message}", path.display())]
    ShimInstall {
        /// Shim or sidecar path.
        path: PathBuf,
        /// Human-readable detail.
        message: String,
    },

    /// Interactive `agy acp --login` flow failed or timed out (never embeds secrets).
    #[error("login flow failed: {message}")]
    LoginError {
        /// Safe, secret-redacted diagnostic message.
        message: String,
    },

    /// Strict OAuth URL or submission validation failed.
    #[error(transparent)]
    Validation(#[from] DomainValidationError),

    /// Generic I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
