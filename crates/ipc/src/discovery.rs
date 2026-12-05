//! Daemon lifetime/bootstrap file locks, per-boot tokens, and atomic `daemon.json` persistence.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq as _;

use agy_proxy_core::{DAEMON_INFO_FILENAME, DaemonDiscoveryInfo};

use crate::error::IpcError;
use crate::paths::RuntimePaths;

const AUTH_TOKEN_BYTES: usize = 32;
const TEMP_SUFFIX_BYTES: usize = 8;

/// Maximum retry duration for atomic `daemon.json` rename/delete on Windows when an antivirus
/// scanner or concurrent reader briefly holds a handle.
const WINDOWS_HANDLE_RETRY_TIMEOUT: Duration = Duration::from_secs(10);
const WINDOWS_READ_RETRY_TIMEOUT: Duration = Duration::from_millis(500);

/// Generates a 64-lowercase-hex cryptographic per-boot authentication token (`32` bytes).
pub fn generate_auth_token() -> Result<String, IpcError> {
    let mut buf = [0u8; AUTH_TOKEN_BYTES];
    getrandom::fill(&mut buf).map_err(|err| IpcError::RandomEntropy(err.to_string()))?;
    Ok(hex::encode(buf))
}

/// Verifies an authentication token in constant time without leaking token prefixes.
pub fn constant_time_eq_token(provided: &str, expected: &str) -> bool {
    bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
}

/// Exclusive lifetime lock (`daemon.lock`) held by the active `daemon` process until exit.
#[derive(Debug)]
pub struct DaemonLockGuard {
    file: File,
    path: PathBuf,
}

impl DaemonLockGuard {
    /// Attempts to acquire the exclusive daemon lifetime lock without blocking.
    ///
    /// Returns [`IpcError::DaemonAlreadyRunning`] if another live daemon holds `daemon.lock`.
    pub fn acquire(paths: &RuntimePaths) -> Result<Self, IpcError> {
        paths.ensure_runtime_dir()?;
        let file = open_lock_file(&paths.daemon_lock)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                file,
                path: paths.daemon_lock.clone(),
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(IpcError::DaemonAlreadyRunning),
            Err(std::fs::TryLockError::Error(err)) => Err(IpcError::Io(err)),
        }
    }

    /// Returns the path of the held `daemon.lock` file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes stale `daemon.json` and (on Unix) stale `daemon.sock` while this lock is held.
    pub fn cleanup_stale_artifacts(&self, paths: &RuntimePaths) -> Result<(), IpcError> {
        remove_stale_artifacts_inner(paths)
    }

    /// Atomically publishes `daemon.json` while `daemon.lock` is held.
    pub fn write_discovery_info(
        &self,
        paths: &RuntimePaths,
        info: &DaemonDiscoveryInfo,
    ) -> Result<(), IpcError> {
        write_daemon_info_atomic(paths, info)
    }

    /// Removes `daemon.json` and (on Unix) `daemon.sock` during clean daemon shutdown.
    pub fn cleanup_on_shutdown(&self, paths: &RuntimePaths) -> Result<(), IpcError> {
        remove_stale_artifacts_inner(paths)
    }
}

impl Drop for DaemonLockGuard {
    fn drop(&mut self) {
        // Never unlink `daemon.lock` here to avoid POSIX inode-replacement races across waiters.
        let _ = self.file.unlock();
    }
}

/// Exclusive bootstrap lock (`daemon.spawn.lock`) held by auto-starting clients across
/// double-checked connect → detached spawn → poll `daemon.json` → authenticated `Hello`.
#[derive(Debug)]
pub struct SpawnLockGuard {
    file: File,
    path: PathBuf,
}

impl SpawnLockGuard {
    /// Acquires `daemon.spawn.lock` asynchronously using a bounded non-blocking `try_lock` loop.
    pub async fn acquire(paths: &RuntimePaths, timeout: Duration) -> Result<Self, IpcError> {
        paths.ensure_runtime_dir()?;
        let file = open_lock_file(&paths.daemon_spawn_lock)?;
        let deadline = Instant::now() + timeout;
        let mut backoff = Duration::from_millis(10);

        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Self {
                        file,
                        path: paths.daemon_spawn_lock.clone(),
                    });
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(IpcError::SpawnLockTimeout { timeout });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    tokio::time::sleep(backoff.min(remaining)).await;
                    backoff = (backoff * 2).min(Duration::from_millis(50));
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(IpcError::Io(err)),
            }
        }
    }

    /// Returns the path of the held `daemon.spawn.lock` file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpawnLockGuard {
    fn drop(&mut self) {
        // Keep the lock file inode intact across concurrent auto-starters.
        let _ = self.file.unlock();
    }
}

/// Probes whether another process currently holds `daemon.lock`.
pub fn is_daemon_lock_held(paths: &RuntimePaths) -> Result<bool, IpcError> {
    if !paths.daemon_lock.exists() {
        return Ok(false);
    }
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .open(&paths.daemon_lock)
    {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(IpcError::Io(err)),
    };

    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            Ok(false)
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(err)) => Err(IpcError::Io(err)),
    }
}

/// Removes stale `daemon.json` and (on Unix) `daemon.sock` **only** if `daemon.lock` is not held.
///
/// Returns `Ok(true)` if the lock was unheld and cleanup ran, or `Ok(false)` if a live daemon
/// holds `daemon.lock` (or `runtime_dir` does not exist yet).
pub fn cleanup_stale_if_unlocked(paths: &RuntimePaths) -> Result<bool, IpcError> {
    match std::fs::symlink_metadata(&paths.runtime_dir) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(IpcError::Io(err)),
    }

    paths.ensure_runtime_dir()?;

    let file = open_lock_file(&paths.daemon_lock)?;
    match file.try_lock() {
        Ok(()) => {
            let res = remove_stale_artifacts_inner(paths);
            let _ = file.unlock();
            res?;
            Ok(true)
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(err)) => Err(IpcError::Io(err)),
    }
}

/// Atomically writes `daemon.json` (`0o600` on Unix) via temp file, flush/sync, and retry-backed rename.
pub fn write_daemon_info_atomic(
    paths: &RuntimePaths,
    info: &DaemonDiscoveryInfo,
) -> Result<(), IpcError> {
    paths.ensure_runtime_dir()?;

    let payload = serde_json::to_vec_pretty(info)?;
    let mut suffix_bytes = [0u8; TEMP_SUFFIX_BYTES];
    getrandom::fill(&mut suffix_bytes).map_err(|err| IpcError::RandomEntropy(err.to_string()))?;
    let tmp_path = paths.runtime_dir.join(format!(
        "{DAEMON_INFO_FILENAME}.tmp-{}",
        hex::encode(suffix_bytes)
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> Result<(), IpcError> {
        #[cfg(unix)]
        enforce_unix_file_mode(&tmp_path, 0o600)?;

        file.write_all(&payload)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = rename_with_retry(&tmp_path, &paths.daemon_info, WINDOWS_HANDLE_RETRY_TIMEOUT)
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Reads and validates `daemon.json` from `runtime_dir`, returning `Ok(None)` if absent.
pub fn read_daemon_info(paths: &RuntimePaths) -> Result<Option<DaemonDiscoveryInfo>, IpcError> {
    let bytes = match read_bytes_with_retry(&paths.daemon_info, WINDOWS_READ_RETRY_TIMEOUT)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };

    let info: DaemonDiscoveryInfo = serde_json::from_slice(&bytes)?;
    if info.data_dir_hash != paths.data_dir_hash {
        return Err(IpcError::InvalidDiscoveryInfo(format!(
            "discovery metadata hash '{}' does not match expected '{}'",
            info.data_dir_hash, paths.data_dir_hash
        )));
    }
    if info.ipc_endpoint.trim().is_empty() {
        return Err(IpcError::InvalidDiscoveryInfo(
            "discovery metadata contains an empty ipc_endpoint".to_owned(),
        ));
    }
    if info.auth_token.trim().is_empty() {
        return Err(IpcError::InvalidDiscoveryInfo(
            "discovery metadata contains an empty auth_token".to_owned(),
        ));
    }
    Ok(Some(info))
}

/// Returns `false` for `Zombie` and `Dead` OS processes (critical on Linux/macOS where an exited
/// child stays in the process table as a zombie until its parent calls `waitpid()`).
pub fn is_process_status_alive(status: sysinfo::ProcessStatus) -> bool {
    !matches!(
        status,
        sysinfo::ProcessStatus::Zombie | sysinfo::ProcessStatus::Dead
    )
}

/// Checks cross-platform process liveness using `sysinfo` without unsafe code, treating
/// `Zombie` and `Dead` processes as exited.
pub fn is_pid_alive(pid: u32) -> bool {
    is_same_process_alive(pid, None)
}

/// Returns the process start time (Unix seconds) if `pid` is currently alive (non-zombie/dead).
pub fn process_start_time_secs(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let sys_pid = sysinfo::Pid::from_u32(pid);
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[sys_pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    system
        .process(sys_pid)
        .filter(|proc| is_process_status_alive(proc.status()))
        .map(sysinfo::Process::start_time)
}

/// Returns `true` only when `exe` is a verified `agy-acp-proxy` or shim executable (including
/// Windows `.exe`, rename-aside `.old-*`, and Linux `" (deleted)"` suffixes). Used by both
/// `daemon` (3-layer PID-reuse safety gate) and `cli` (`run_stop` proxy-process identification).
pub fn is_allowed_proxy_exe_path(exe: &Path) -> bool {
    let Some(raw_name) = exe.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    let trimmed = raw_name.strip_suffix(" (deleted)").unwrap_or(&raw_name);
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "agy-acp-proxy"
            | "agy-acp-proxy.exe"
            | "agy"
            | "agy.exe"
            | "antigravity"
            | "antigravity.exe"
    ) || lower.starts_with(".agy.exe.old-")
        || lower.starts_with(".agy.old-")
        || lower.starts_with(".agy-acp-proxy.exe.old-")
        || lower.starts_with(".agy-acp-proxy.old-")
}

/// If `pid` is alive (non-zombie/dead) AND its executable path passes [`is_allowed_proxy_exe_path`]
/// (failing closed when `proc.exe()` is `None`), returns `Some(start_time_secs)`.
/// Returns `None` for missing, zombie/dead, or non-proxy host processes (such as embedded test runners).
pub fn process_identity_if_allowed_proxy(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let sys_pid = sysinfo::Pid::from_u32(pid);
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[sys_pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );
    let proc = system.process(sys_pid)?;
    if !is_process_status_alive(proc.status()) {
        return None;
    }
    let exe = proc.exe()?;
    if !is_allowed_proxy_exe_path(exe) {
        return None;
    }
    Some(proc.start_time())
}

/// Checks whether `pid` is still alive (neither missing nor `Zombie`/`Dead`), and when
/// `expected_start_time` is `Some(expected)`, verifies `proc.start_time() == expected` to guard
/// against OS PID reuse. When `expected_start_time` is `None`, checks live non-zombie existence.
pub fn is_same_process_alive(pid: u32, expected_start_time: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    let sys_pid = sysinfo::Pid::from_u32(pid);
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[sys_pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    let Some(proc) = system.process(sys_pid) else {
        return false;
    };
    if !is_process_status_alive(proc.status()) {
        return false;
    }
    match expected_start_time {
        Some(expected) => proc.start_time() == expected,
        None => true,
    }
}

fn open_lock_file(path: &Path) -> Result<File, IpcError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    enforce_unix_file_mode(path, 0o600)?;
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn enforce_unix_file_mode(path: &Path, expected_mode: u32) -> Result<(), IpcError> {
    use std::fs::Permissions;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(IpcError::InsecureRuntimeDir {
            path: path.to_path_buf(),
            reason: "runtime file must not be a symlink".to_owned(),
        });
    }
    if (meta.mode() & 0o777) != expected_mode {
        std::fs::set_permissions(path, Permissions::from_mode(expected_mode))?;
    }
    Ok(())
}

fn remove_stale_artifacts_inner(paths: &RuntimePaths) -> Result<(), IpcError> {
    remove_file_with_retry(&paths.daemon_info, WINDOWS_HANDLE_RETRY_TIMEOUT)?;

    #[cfg(unix)]
    remove_file_with_retry(&paths.daemon_sock, WINDOWS_HANDLE_RETRY_TIMEOUT)?;

    Ok(())
}

fn remove_file_with_retry(path: &Path, timeout: Duration) -> Result<(), IpcError> {
    retry_on_lock_error(
        timeout,
        Duration::from_millis(20),
        Duration::from_millis(200),
        || match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
    )?;
    Ok(())
}

fn rename_with_retry(from: &Path, to: &Path, timeout: Duration) -> Result<(), IpcError> {
    retry_on_lock_error(
        timeout,
        Duration::from_millis(20),
        Duration::from_millis(200),
        || std::fs::rename(from, to),
    )?;
    Ok(())
}

fn read_bytes_with_retry(path: &Path, timeout: Duration) -> Result<Option<Vec<u8>>, IpcError> {
    let bytes = retry_on_lock_error(
        timeout,
        Duration::from_millis(10),
        Duration::from_millis(80),
        || match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        },
    )?;
    Ok(bytes)
}

fn retry_on_lock_error<T>(
    timeout: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
    mut op: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let deadline = Instant::now() + timeout;
    let mut backoff = initial_backoff;

    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) if is_retryable_fs_lock_error(&err) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(err);
                }
                std::thread::sleep(backoff.min(deadline.saturating_duration_since(now)));
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(err) => return Err(err),
        }
    }
}

fn is_retryable_fs_lock_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        err.kind() == ErrorKind::PermissionDenied
            || matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error as IoError, ErrorKind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[test]
    fn windows_handle_retry_budget_is_ten_seconds() {
        assert_eq!(WINDOWS_HANDLE_RETRY_TIMEOUT, Duration::from_secs(10));
        assert_eq!(WINDOWS_READ_RETRY_TIMEOUT, Duration::from_millis(500));
    }

    #[test]
    fn permission_denied_retry_behavior_matches_platform() {
        let perm_denied = IoError::new(ErrorKind::PermissionDenied, "permission denied");
        assert_eq!(is_retryable_fs_lock_error(&perm_denied), cfg!(windows));

        let non_retryable = IoError::new(ErrorKind::InvalidInput, "bad input");
        assert!(!is_retryable_fs_lock_error(&non_retryable));

        #[cfg(windows)]
        {
            for code in [5, 32, 33] {
                assert!(
                    is_retryable_fs_lock_error(&IoError::from_raw_os_error(code)),
                    "Windows error code {code} must be retryable"
                );
            }

            // Transient sharing violation / permission denied retries and succeeds once released.
            let attempts = AtomicUsize::new(0);
            let value = retry_on_lock_error(
                Duration::from_secs(1),
                Duration::from_millis(5),
                Duration::from_millis(20),
                || {
                    let count = attempts.fetch_add(1, Ordering::SeqCst);
                    if count < 2 {
                        Err(IoError::from_raw_os_error(32))
                    } else if count == 2 {
                        Err(IoError::new(ErrorKind::PermissionDenied, "transient lock"))
                    } else {
                        Ok("released")
                    }
                },
            )
            .expect("should succeed once lock clears");
            assert_eq!(value, "released");
            assert_eq!(attempts.load(Ordering::SeqCst), 4);

            // Exhausting retry budget returns the last retryable error instead of looping forever.
            let expired_attempts = AtomicUsize::new(0);
            let err = retry_on_lock_error(
                Duration::from_millis(25),
                Duration::from_millis(5),
                Duration::from_millis(10),
                || {
                    expired_attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<(), _>(IoError::from_raw_os_error(32))
                },
            )
            .expect_err("persistent sharing violation should time out");
            assert_eq!(err.raw_os_error(), Some(32));
            assert!(expired_attempts.load(Ordering::SeqCst) >= 2);
        }

        #[cfg(not(windows))]
        {
            for code in [1, 5, 13, 32, 33] {
                assert!(
                    !is_retryable_fs_lock_error(&IoError::from_raw_os_error(code)),
                    "Unix error code {code} must not be retried"
                );
            }

            let attempts = AtomicUsize::new(0);
            let err = retry_on_lock_error(
                Duration::from_secs(1),
                Duration::from_millis(50),
                Duration::from_millis(100),
                || {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err::<(), _>(IoError::new(ErrorKind::PermissionDenied, "EACCES"))
                },
            )
            .expect_err("Unix PermissionDenied must fail immediately");
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_transient_sharing_violation_retries_and_succeeds_once_released() {
        use std::os::windows::fs::OpenOptionsExt as _;

        use agy_proxy_core::{IPC_PROTOCOL_VERSION, PROXY_BINARY_VERSION};
        use chrono::Utc;
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("win-retry-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let token = generate_auth_token().expect("token");

        let info_v1 = DaemonDiscoveryInfo {
            protocol_version: IPC_PROTOCOL_VERSION,
            binary_version: PROXY_BINARY_VERSION.to_owned(),
            binary_fingerprint: None,
            pid: std::process::id(),
            data_dir: paths.data_dir.clone(),
            data_dir_hash: paths.data_dir_hash.clone(),
            ipc_endpoint: "endpoint-v1".to_owned(),
            auth_token: token.clone(),
            web_ui_url: "http://127.0.0.1:4242".to_owned(),
            started_at: Utc::now(),
        };
        write_daemon_info_atomic(&paths, &info_v1).expect("write v1");

        // Hold `daemon.json` with `share_mode(0)` so concurrent rename/delete hits a Windows
        // sharing/access-denied error until the background handle holder releases it.
        let held_for_rename = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&paths.daemon_info)
            .expect("open exclusive handle for rename");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            drop(held_for_rename);
        });

        let info_v2 = DaemonDiscoveryInfo {
            ipc_endpoint: "endpoint-v2".to_owned(),
            ..info_v1
        };
        write_daemon_info_atomic(&paths, &info_v2).expect("atomic rename should retry and succeed");
        releaser.join().expect("join rename releaser");

        let persisted = read_daemon_info(&paths)
            .expect("read updated")
            .expect("discovery present");
        assert_eq!(persisted.ipc_endpoint, "endpoint-v2");

        let held_for_remove = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&paths.daemon_info)
            .expect("open exclusive handle for remove");
        let immediate_err = std::fs::remove_file(&paths.daemon_info)
            .expect_err("exclusive handle blocks immediate delete");
        assert!(is_retryable_fs_lock_error(&immediate_err));

        let remove_releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            drop(held_for_remove);
        });
        remove_file_with_retry(&paths.daemon_info, WINDOWS_HANDLE_RETRY_TIMEOUT)
            .expect("remove_file_with_retry should succeed once handle is released");
        remove_releaser.join().expect("join remove releaser");
        assert!(!paths.daemon_info.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_stale_if_unlocked_rejects_symlinked_runtime_dir() {
        use std::os::unix::fs::symlink;

        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let xdg_dir = tmp.path().join("xdg");
        std::fs::create_dir_all(&xdg_dir).expect("mkdir xdg");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");

        let paths = RuntimePaths::resolve_with_xdg(&data_dir, Some(xdg_dir.as_os_str()))
            .expect("resolve unix");

        // Absent runtime_dir returns Ok(false).
        assert!(!cleanup_stale_if_unlocked(&paths).expect("missing runtime_dir"));

        let parent = paths.runtime_dir.parent().expect("runtime_dir parent");
        std::fs::create_dir_all(parent).expect("mkdir runtime parent");

        // 1. Dangling symlink at `runtime_dir` must be detected via `symlink_metadata` (not skipped
        // as NotFound) and rejected cleanly as `InsecureRuntimeDir`.
        let dangling_target = tmp.path().join("nonexistent-target");
        symlink(&dangling_target, &paths.runtime_dir).expect("create dangling symlink");
        let dangling_err = cleanup_stale_if_unlocked(&paths)
            .expect_err("dangling symlink runtime_dir must be rejected");
        assert!(matches!(dangling_err, IpcError::InsecureRuntimeDir { .. }));

        // 2. Symlink to a real directory must be rejected BEFORE opening `daemon.lock` or touching
        // any files inside the symlink target.
        std::fs::remove_file(&paths.runtime_dir).expect("remove dangling symlink");
        let real_target = tmp.path().join("real-target");
        std::fs::create_dir_all(&real_target).expect("mkdir real target");
        let target_info = real_target.join(DAEMON_INFO_FILENAME);
        std::fs::write(&target_info, b"do-not-delete").expect("write decoy daemon.json");
        symlink(&real_target, &paths.runtime_dir).expect("create symlink to real target");

        let symlink_err =
            cleanup_stale_if_unlocked(&paths).expect_err("symlinked runtime_dir must be rejected");
        assert!(matches!(symlink_err, IpcError::InsecureRuntimeDir { .. }));
        assert!(target_info.exists());
        assert!(
            !real_target
                .join(agy_proxy_core::DAEMON_LOCK_FILENAME)
                .exists()
        );
    }
}
