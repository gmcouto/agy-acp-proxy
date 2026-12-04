//! `$HOME`-independent local IPC runtime directory and endpoint layout.

#[cfg(unix)]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use agy_proxy_core::{
    APP_NAME, DAEMON_INFO_FILENAME, DAEMON_LOCK_FILENAME, DAEMON_SOCK_FILENAME,
    DAEMON_SPAWN_LOCK_FILENAME, data_dir_hash, normalize_path_best_effort, resolve_data_dir,
};

use crate::error::IpcError;

/// Maximum permitted byte length of the Unix domain socket path (`sun_path` safety margin < 108).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Resolved `$HOME`-independent runtime paths for a specific `<data_dir>` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    /// Canonical normalized `<data_dir>` (without Windows `\\?\` verbatim prefix).
    pub data_dir: PathBuf,
    /// 12-lowercase-hex SHA-256 prefix identifying `<data_dir>`.
    pub data_dir_hash: String,
    /// Directory containing lock files, atomic `daemon.json`, and (on Unix) `daemon.sock`.
    pub runtime_dir: PathBuf,
    /// Lifetime lock held exclusively by the running daemon (`daemon.lock`).
    pub daemon_lock: PathBuf,
    /// Bootstrap lock held exclusively across client auto-start (`daemon.spawn.lock`).
    pub daemon_spawn_lock: PathBuf,
    /// Atomic discovery metadata file (`daemon.json`).
    pub daemon_info: PathBuf,
    /// Unix domain socket path (`daemon.sock`) inside `runtime_dir`.
    #[cfg(unix)]
    pub daemon_sock: PathBuf,
}

impl RuntimePaths {
    /// Resolves `<data_dir>` `$HOME`-independently (`AGY_ACP_PROXY_DATA_DIR`, sidecar beside
    /// `argv[0]` / `current_exe()`, or OS platform default) and derives runtime paths.
    pub fn from_env_or_default() -> Result<Self, IpcError> {
        let data_dir = resolve_data_dir()?;
        Self::resolve(&data_dir)
    }

    /// Derives runtime paths from an explicit `<data_dir>` without reading `$HOME`.
    pub fn resolve(data_dir: &Path) -> Result<Self, IpcError> {
        #[cfg(unix)]
        {
            let xdg = std::env::var_os("XDG_RUNTIME_DIR");
            Self::resolve_with_xdg(data_dir, xdg.as_deref())
        }

        #[cfg(windows)]
        {
            let normalized_data_dir = normalize_path_best_effort(data_dir)?;
            let hash = data_dir_hash(&normalized_data_dir);
            let runtime_dir = normalized_data_dir.join("run");
            Ok(Self::from_parts(normalized_data_dir, hash, runtime_dir))
        }
    }

    /// Derives Unix runtime paths using an explicit `XDG_RUNTIME_DIR` override instead of
    /// reading the process environment.
    #[cfg(unix)]
    pub fn resolve_with_xdg(
        data_dir: &Path,
        xdg_runtime_dir: Option<&OsStr>,
    ) -> Result<Self, IpcError> {
        let normalized_data_dir = normalize_path_best_effort(data_dir)?;
        let hash = data_dir_hash(&normalized_data_dir);
        let uid = rustix::process::getuid().as_raw();
        let runtime_dir = resolve_unix_runtime_dir(&hash, uid, xdg_runtime_dir);
        Ok(Self::from_parts(normalized_data_dir, hash, runtime_dir))
    }

    fn from_parts(data_dir: PathBuf, data_dir_hash: String, runtime_dir: PathBuf) -> Self {
        let daemon_lock = runtime_dir.join(DAEMON_LOCK_FILENAME);
        let daemon_spawn_lock = runtime_dir.join(DAEMON_SPAWN_LOCK_FILENAME);
        let daemon_info = runtime_dir.join(DAEMON_INFO_FILENAME);
        #[cfg(unix)]
        let daemon_sock = runtime_dir.join(DAEMON_SOCK_FILENAME);

        Self {
            data_dir,
            data_dir_hash,
            runtime_dir,
            daemon_lock,
            daemon_spawn_lock,
            daemon_info,
            #[cfg(unix)]
            daemon_sock,
        }
    }

    /// Ensures `runtime_dir` exists and enforces restrictive permissions/ownership on Unix.
    pub fn ensure_runtime_dir(&self) -> Result<(), IpcError> {
        #[cfg(unix)]
        {
            let uid = rustix::process::getuid().as_raw();
            ensure_unix_runtime_dir_hierarchy(&self.runtime_dir, uid)
        }

        #[cfg(windows)]
        {
            std::fs::create_dir_all(&self.runtime_dir)?;
            Ok(())
        }
    }

    /// Returns the Unix domain socket path inside `runtime_dir`.
    #[cfg(unix)]
    pub fn socket_path(&self) -> &Path {
        &self.daemon_sock
    }

    /// Generates a per-boot random Windows Named Pipe path AFTER `daemon.lock` is held:
    /// `\\.\pipe\agy-acp-proxy-<user_hash>-<data_dir_hash>-<boot_nonce>`.
    #[cfg(windows)]
    pub fn new_windows_pipe_name(
        &self,
        _lock: &crate::discovery::DaemonLockGuard,
    ) -> Result<String, IpcError> {
        let user_hash = current_windows_user_hash();
        let boot_nonce = generate_boot_nonce()?;
        Ok(format_windows_pipe_name(
            &user_hash,
            &self.data_dir_hash,
            &boot_nonce,
        ))
    }
}

/// Generates 16 lowercase hex characters (8 cryptographic random bytes) for per-boot uniqueness.
pub fn generate_boot_nonce() -> Result<String, IpcError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|err| IpcError::RandomEntropy(err.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Formats a Windows Named Pipe endpoint from its hashed user/data-dir components and boot nonce.
pub fn format_windows_pipe_name(user_hash: &str, data_dir_hash: &str, boot_nonce: &str) -> String {
    format!(r"\\.\pipe\{APP_NAME}-{user_hash}-{data_dir_hash}-{boot_nonce}")
}

/// Computes the 12-lowercase-hex SHA-256 user hash from `USERNAME` and optional `USERDOMAIN`.
pub fn windows_user_hash_with(username: Option<&str>, userdomain: Option<&str>) -> String {
    let user = username.map(str::trim).filter(|s| !s.is_empty());
    let domain = userdomain.map(str::trim).filter(|s| !s.is_empty());

    let identity = match (domain, user) {
        (Some(d), Some(u)) => format!("{}\\{}", d.to_ascii_lowercase(), u.to_ascii_lowercase()),
        (None, Some(u)) => u.to_ascii_lowercase(),
        (Some(d), None) => d.to_ascii_lowercase(),
        (None, None) => "unknown-user".to_owned(),
    };

    hash_12_hex(identity.as_bytes())
}

#[cfg(windows)]
fn current_windows_user_hash() -> String {
    let username = std::env::var("USERNAME").ok();
    let userdomain = std::env::var("USERDOMAIN").ok();
    if username
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return windows_user_hash_with(username.as_deref(), userdomain.as_deref());
    }

    if let Some(sys_user) = detect_current_process_username() {
        return windows_user_hash_with(Some(&sys_user), userdomain.as_deref());
    }

    windows_user_hash_with(None, userdomain.as_deref())
}

#[cfg(windows)]
fn detect_current_process_username() -> Option<String> {
    let pid = sysinfo::Pid::from_u32(std::process::id());
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    let proc_info = system.process(pid)?;
    let user_id = proc_info.user_id()?;
    let users = sysinfo::Users::new_with_refreshed_list();
    users
        .get_user_by_id(user_id)
        .map(|user| user.name().to_owned())
}

fn hash_12_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest).chars().take(12).collect()
}

/// Computes ordered Unix runtime directory candidates obeying the `< 100` socket byte limit.
///
/// 1. `$XDG_RUNTIME_DIR/agy-acp-proxy/<data_dir_hash>` (when non-empty absolute path and socket `< 100` bytes)
/// 2. `/tmp/agy-acp-proxy-<uid>/<data_dir_hash>` (when socket `< 100` bytes)
/// 3. `/tmp/agy-p-<uid>/<data_dir_hash>` (short fallback)
#[cfg(unix)]
pub fn select_unix_runtime_dir_candidates(
    data_dir_hash: &str,
    uid: u32,
    xdg_runtime_dir: Option<&OsStr>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(3);

    if let Some(raw_xdg) = xdg_runtime_dir
        && !raw_xdg.is_empty()
    {
        let xdg_path = Path::new(raw_xdg);
        if xdg_path.is_absolute() {
            let dir = xdg_path.join(APP_NAME).join(data_dir_hash);
            if unix_socket_byte_len(&dir) < MAX_UNIX_SOCKET_PATH_BYTES {
                candidates.push(dir);
            }
        }
    }

    let tmp_primary = PathBuf::from(format!("/tmp/{APP_NAME}-{uid}")).join(data_dir_hash);
    if unix_socket_byte_len(&tmp_primary) < MAX_UNIX_SOCKET_PATH_BYTES {
        candidates.push(tmp_primary);
    }

    let tmp_short = PathBuf::from(format!("/tmp/agy-p-{uid}")).join(data_dir_hash);
    candidates.push(tmp_short);

    candidates
}

/// Cross-platform POSIX string variant of [`select_unix_runtime_dir_candidates`] so Unix
/// socket path byte-length constraints can also be unit-tested on Windows hosts.
pub fn select_unix_runtime_dir_posix(
    data_dir_hash: &str,
    uid: u32,
    xdg_runtime_dir: Option<&str>,
) -> Vec<String> {
    let mut candidates = Vec::with_capacity(3);

    if let Some(raw_xdg) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty())
        && raw_xdg.starts_with('/')
    {
        let base = raw_xdg.trim_end_matches('/');
        let base = if base.is_empty() { "/" } else { base };
        let dir = if base == "/" {
            format!("/{APP_NAME}/{data_dir_hash}")
        } else {
            format!("{base}/{APP_NAME}/{data_dir_hash}")
        };
        let sock_len = dir.len() + 1 + DAEMON_SOCK_FILENAME.len();
        if sock_len < MAX_UNIX_SOCKET_PATH_BYTES {
            candidates.push(dir);
        }
    }

    let tmp_primary = format!("/tmp/{APP_NAME}-{uid}/{data_dir_hash}");
    if tmp_primary.len() + 1 + DAEMON_SOCK_FILENAME.len() < MAX_UNIX_SOCKET_PATH_BYTES {
        candidates.push(tmp_primary);
    }

    candidates.push(format!("/tmp/agy-p-{uid}/{data_dir_hash}"));
    candidates
}

#[cfg(unix)]
fn unix_socket_byte_len(runtime_dir: &Path) -> usize {
    use std::os::unix::ffi::OsStrExt as _;
    let sock = runtime_dir.join(DAEMON_SOCK_FILENAME);
    sock.as_os_str().as_bytes().len()
}

#[cfg(unix)]
fn resolve_unix_runtime_dir(
    data_dir_hash: &str,
    uid: u32,
    xdg_runtime_dir: Option<&OsStr>,
) -> PathBuf {
    use std::os::unix::fs::MetadataExt as _;

    if let Some(raw_xdg) = xdg_runtime_dir
        && !raw_xdg.is_empty()
    {
        let xdg_path = Path::new(raw_xdg);
        if xdg_path.is_absolute() {
            let candidate = xdg_path.join(APP_NAME).join(data_dir_hash);
            if unix_socket_byte_len(&candidate) < MAX_UNIX_SOCKET_PATH_BYTES {
                let xdg_ok = std::fs::metadata(xdg_path)
                    .map(|m| m.is_dir() && m.uid() == uid)
                    .unwrap_or(false);
                if xdg_ok {
                    return candidate;
                }
            }
        }
    }

    let tmp_primary = PathBuf::from(format!("/tmp/{APP_NAME}-{uid}")).join(data_dir_hash);
    if unix_socket_byte_len(&tmp_primary) < MAX_UNIX_SOCKET_PATH_BYTES {
        return tmp_primary;
    }

    PathBuf::from(format!("/tmp/agy-p-{uid}")).join(data_dir_hash)
}

#[cfg(unix)]
fn ensure_unix_runtime_dir_hierarchy(
    runtime_dir: &Path,
    expected_uid: u32,
) -> Result<(), IpcError> {
    if let Some(parent) = runtime_dir.parent() {
        // Parent is either `<XDG_RUNTIME_DIR>/agy-acp-proxy`, `/tmp/agy-acp-proxy-<uid>`,
        // or `/tmp/agy-p-<uid>`. In all cases it must be a real dir owned by `uid` with 0o700.
        ensure_single_unix_secure_dir(parent, expected_uid)?;
    }
    ensure_single_unix_secure_dir(runtime_dir, expected_uid)?;
    Ok(())
}

#[cfg(unix)]
fn ensure_single_unix_secure_dir(dir: &Path, expected_uid: u32) -> Result<(), IpcError> {
    use std::fs::Permissions;
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(IpcError::Io(err)),
    }

    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(IpcError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: "runtime directory must be a real directory, not a symlink".to_owned(),
        });
    }

    if meta.uid() != expected_uid {
        return Err(IpcError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: format!(
                "runtime directory owned by uid {}, expected uid {expected_uid}",
                meta.uid()
            ),
        });
    }

    if (meta.mode() & 0o777) != 0o700 {
        std::fs::set_permissions(dir, Permissions::from_mode(0o700))?;
        let recheck = std::fs::symlink_metadata(dir)?;
        if (recheck.mode() & 0o777) != 0o700 {
            return Err(IpcError::InsecureRuntimeDir {
                path: dir.to_path_buf(),
                reason: format!(
                    "failed to enforce 0o700 permissions (got {:o})",
                    recheck.mode() & 0o777
                ),
            });
        }
    }

    Ok(())
}
