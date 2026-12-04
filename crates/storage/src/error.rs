//! Error types returned by [`crate::StorageHandle`] and [`crate::ReadOnlyStorage`].

use thiserror::Error;

/// Convenience result alias for storage operations.
pub type StorageResult<T> = Result<T, StorageError>;

/// Errors raised by SQLite persistence, migrations, path normalization, or input validation.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Underlying SQLite failure.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Filesystem I/O error preparing parent directories.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Path normalization / canonicalization error.
    #[error("path normalization error: {0}")]
    Path(#[from] agy_proxy_core::PathResolutionError),

    /// JSON serialization or deserialization error.
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Referenced record or database file was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Caller supplied invalid data or violated a repository invariant.
    #[error("invalid storage input: {0}")]
    InvalidInput(String),

    /// Persisted database row could not be decoded into a valid domain type.
    #[error("corrupt persisted data: {0}")]
    CorruptData(String),

    /// Async database worker channel closed before servicing the request.
    #[error("storage worker closed")]
    Closed,

    /// Background database worker thread terminated unexpectedly.
    #[error("storage worker exited: {0}")]
    WorkerExited(String),
}
