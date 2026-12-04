//! `$HOME`-independent `<data_dir>` resolution, canonical path normalization, and `<data_dir_hash>`.

use std::path::{Component, Path, PathBuf};

use etcetera::base_strategy::BaseStrategy as _;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::constants::{AGY_ACP_PROXY_DATA_DIR_ENV, APP_NAME, DATA_DIR_SIDECAR_FILENAME};
use crate::domain::AccountId;

/// Errors raised while resolving or normalizing proxy data directories.
#[derive(Debug, Error)]
pub enum PathResolutionError {
    /// No environment override, sidecar file, or platform default directory could be determined.
    #[error("unable to determine proxy data directory from environment, sidecar, or OS defaults")]
    Unavailable,
    /// Reading the platform home/cache/data directory failed.
    #[error("failed to resolve OS default data directory: {0}")]
    PlatformDefault(String),
    /// Normalizing a relative path against the current working directory failed.
    #[error("failed to resolve current working directory: {0}")]
    CurrentDir(#[from] std::io::Error),
}

/// Resolves the platform-specific default `<data_dir>` using `etcetera`:
/// - Windows: `%LOCALAPPDATA%\agy-acp-proxy` (`Windows::cache_dir()`)
/// - macOS: `~/Library/Application Support/agy-acp-proxy` (`Apple::data_dir()`)
/// - Linux/other Unix: `$XDG_DATA_HOME/agy-acp-proxy` (`Xdg::data_dir()`)
pub fn resolve_platform_default_data_dir() -> Result<PathBuf, PathResolutionError> {
    #[cfg(target_os = "windows")]
    {
        let strategy = etcetera::base_strategy::Windows::new()
            .map_err(|err| PathResolutionError::PlatformDefault(err.to_string()))?;
        Ok(strategy.cache_dir().join(APP_NAME))
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let strategy = etcetera::base_strategy::Apple::new()
            .map_err(|err| PathResolutionError::PlatformDefault(err.to_string()))?;
        Ok(strategy.data_dir().join(APP_NAME))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    {
        let strategy = etcetera::base_strategy::Xdg::new()
            .map_err(|err| PathResolutionError::PlatformDefault(err.to_string()))?;
        Ok(strategy.data_dir().join(APP_NAME))
    }
}

/// Reads `<exe_dir>/.agy-acp-proxy-data-dir` if present and non-empty.
///
/// Relative paths inside the sidecar file are resolved relative to `exe_dir`.
pub fn read_sidecar_data_dir(exe_dir: &Path) -> Option<PathBuf> {
    let sidecar_path = exe_dir.join(DATA_DIR_SIDECAR_FILENAME);
    let raw = std::fs::read_to_string(sidecar_path).ok()?;
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = PathBuf::from(trimmed);
    if parsed.is_absolute() {
        Some(parsed)
    } else {
        Some(exe_dir.join(parsed))
    }
}

/// Pure, testable `$HOME`-independent `<data_dir>` resolution helper.
///
/// Precedence:
/// 1. Non-empty `env_data_dir` (`AGY_ACP_PROXY_DATA_DIR`)
/// 2. `.agy-acp-proxy-data-dir` sidecar inside `sidecar_exe_dir`
/// 3. `platform_default`
pub fn resolve_data_dir_with(
    env_data_dir: Option<&str>,
    sidecar_exe_dir: Option<&Path>,
    platform_default: Option<&Path>,
) -> Result<PathBuf, PathResolutionError> {
    let raw = if let Some(val) = env_data_dir.map(str::trim).filter(|s| !s.is_empty()) {
        PathBuf::from(val)
    } else if let Some(dir) = sidecar_exe_dir.and_then(read_sidecar_data_dir) {
        dir
    } else if let Some(default_dir) = platform_default {
        default_dir.to_path_buf()
    } else {
        return Err(PathResolutionError::Unavailable);
    };

    normalize_path_best_effort(&raw)
}

/// Resolves the active `<data_dir>` for the current process without assuming `$HOME` is valid.
///
/// Checks `AGY_ACP_PROXY_DATA_DIR`, then `.agy-acp-proxy-data-dir` beside `argv[0]` (preserving
/// symlink shim directories on Unix) or `std::env::current_exe()`, and falls back lazily to
/// [`resolve_platform_default_data_dir`].
pub fn resolve_data_dir() -> Result<PathBuf, PathResolutionError> {
    let env_val = std::env::var(AGY_ACP_PROXY_DATA_DIR_ENV).ok();
    if let Some(val) = env_val.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return resolve_data_dir_with(Some(val), None, None);
    }

    if let Some(argv0_dir) = invocation_arg0_dir()
        && read_sidecar_data_dir(&argv0_dir).is_some()
    {
        return resolve_data_dir_with(None, Some(&argv0_dir), None);
    }

    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
        && read_sidecar_data_dir(exe_dir).is_some()
    {
        return resolve_data_dir_with(None, Some(exe_dir), None);
    }

    let default_dir = resolve_platform_default_data_dir()?;
    resolve_data_dir_with(None, None, Some(&default_dir))
}

fn invocation_arg0_dir() -> Option<PathBuf> {
    let arg0 = std::env::args_os().next()?;
    let path = PathBuf::from(arg0);
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        None
    } else {
        Some(parent.to_path_buf())
    }
}

/// Normalizes a path without Windows `\\?\` verbatim prefixes.
///
/// If the target exists, delegates to `dunce::canonicalize`. Otherwise canonicalizes the deepest
/// existing ancestor via `dunce::canonicalize` and lexically resolves the remaining components.
pub fn normalize_path_best_effort(path: &Path) -> Result<PathBuf, PathResolutionError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if let Ok(canonical) = dunce::canonicalize(&abs) {
        return Ok(canonical);
    }

    let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = abs.as_path();
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            break;
        };
        suffix_parts.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent;
    }

    let base = dunce::canonicalize(cursor).unwrap_or_else(|_| lexical_normalize(cursor));
    let mut combined = base;
    for part in suffix_parts.into_iter().rev() {
        combined.push(part);
    }
    Ok(lexical_normalize(&combined))
}

/// Lexically collapses `.` and `..` components without filesystem access.
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Computes the stable 12-lowercase-hex SHA-256 prefix of `data_dir` for scoping local IPC paths.
pub fn data_dir_hash(data_dir: &Path) -> String {
    let normalized =
        normalize_path_best_effort(data_dir).unwrap_or_else(|_| lexical_normalize(data_dir));
    let canonical_str = normalized.to_string_lossy();
    #[cfg(windows)]
    let hash_input = canonical_str.to_ascii_lowercase();
    #[cfg(not(windows))]
    let hash_input = canonical_str.into_owned();

    let digest = Sha256::digest(hash_input.as_bytes());
    let encoded = hex::encode(digest);
    encoded.chars().take(12).collect()
}

/// Returns `<data_dir>/shared`.
pub fn default_shared_root(data_dir: &Path) -> PathBuf {
    data_dir.join("shared")
}

/// Returns `<data_dir>/accounts`.
pub fn accounts_root(data_dir: &Path) -> PathBuf {
    data_dir.join("accounts")
}

/// Returns `<data_dir>/bin`.
pub fn bin_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("bin")
}

/// Returns `<data_dir>/tmp`.
pub fn tmp_root(data_dir: &Path) -> PathBuf {
    data_dir.join("tmp")
}

/// Returns the filesystem-safe short directory path `<data_dir>/accounts/<short_id>` for an account.
pub fn account_home_dir(data_dir: &Path, account_id: &AccountId) -> PathBuf {
    accounts_root(data_dir).join(sanitize_account_dir_component(account_id.as_str()))
}

/// Sanitizes an account ID into a safe single-segment directory name.
pub fn sanitize_account_dir_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "account".to_owned()
    } else {
        cleaned
    }
}
