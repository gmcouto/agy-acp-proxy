//! Per-process isolated `TMP`/`TEMP`/`TMPDIR` lifecycle, rename-aside retirement, and dead-PID
//! orphan temp directory sweeping.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use agy_proxy_core::normalize_path_best_effort;
use sysinfo::{Pid, ProcessRefreshKind, RefreshKind, System};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{RetryPolicy, RuntimeError, is_retryable_fs_error};

/// Summary returned by [`sweep_orphan_temp_dirs`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Number of dead-PID or `.old-*` temp directories removed.
    pub removed: usize,
    /// Number of active live-PID temp directories preserved untouched.
    pub skipped_live: usize,
    /// Number of entries that failed to delete (e.g., locked by an external scanner).
    pub failed: usize,
}

/// Isolated per-process temporary directory (`<tmp_root>/<pid>-<uuid>/`).
///
/// Each upstream `agy` child process receives its own dedicated temp folder passed via
/// `TMP`, `TEMP`, and `TMPDIR` so concurrent spawns never collide on Windows PyInstaller
/// unpacks and retirement uses rename-aside + handle-release retry backoff.
#[derive(Debug)]
pub struct IsolatedTempDir {
    path: PathBuf,
    retired: bool,
    retry_policy: RetryPolicy,
}

impl IsolatedTempDir {
    /// Creates `<tmp_root>/<pid>-<uuid>/` with `0o700` permissions on Unix and the platform
    /// default Windows handle-release retry policy.
    pub fn create(tmp_root: &Path) -> Result<Self, RuntimeError> {
        Self::create_with_policy(tmp_root, RetryPolicy::platform_default())
    }

    /// Creates `<tmp_root>/<pid>-<uuid>/` with a custom [`RetryPolicy`] (useful in unit tests).
    pub fn create_with_policy(
        tmp_root: &Path,
        retry_policy: RetryPolicy,
    ) -> Result<Self, RuntimeError> {
        ensure_private_dir(tmp_root)?;
        let pid = std::process::id();
        let suffix = Uuid::new_v4().simple().to_string();
        let dir = tmp_root.join(format!("{pid}-{suffix}"));
        ensure_private_dir(&dir)?;
        let clean = normalize_path_best_effort(&dir).unwrap_or(dir);
        Ok(Self {
            path: clean,
            retired: false,
            retry_policy,
        })
    }

    /// Returns the clean path (without Windows `\\?\` verbatim prefixes) suitable for `TMP`/`TEMP`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Renames `<dir>` aside to `<dir>.old-<uuid>` synchronously and spawns an async task that
    /// deletes the retired directory with Windows handle-release retry backoff.
    ///
    /// Returns `Some(JoinHandle)` when invoked inside an active Tokio runtime, or performs
    /// synchronous cleanup and returns `None` outside Tokio.
    pub fn retire(mut self) -> Option<JoinHandle<()>> {
        self.retired = true;
        let policy = self.retry_policy;
        let target = rename_aside_for_retirement(&self.path)?;
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => Some(handle.spawn(async move {
                if let Err(err) = remove_dir_all_async(target.clone(), policy).await {
                    tracing::warn!(
                        path = %target.display(),
                        error = %err,
                        "failed to remove retired runtime temp directory"
                    );
                }
            })),
            Err(_) => {
                if let Err(err) = remove_dir_all_blocking(&target, policy) {
                    tracing::warn!(
                        path = %target.display(),
                        error = %err,
                        "failed to remove retired runtime temp directory outside tokio runtime"
                    );
                }
                None
            }
        }
    }

    /// Renames `<dir>` aside and awaits complete recursive deletion with retry backoff.
    pub async fn retire_and_wait(mut self) -> Result<(), RuntimeError> {
        self.retired = true;
        let policy = self.retry_policy;
        let Some(target) = rename_aside_for_retirement(&self.path) else {
            return Ok(());
        };
        remove_dir_all_async(target, policy)
            .await
            .map_err(RuntimeError::Io)
    }
}

impl Drop for IsolatedTempDir {
    fn drop(&mut self) {
        if self.retired {
            return;
        }
        self.retired = true;
        let policy = self.retry_policy;
        let Some(target) = rename_aside_for_retirement(&self.path) else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = remove_dir_all_async(target.clone(), policy).await {
                    tracing::warn!(
                        path = %target.display(),
                        error = %err,
                        "failed to remove dropped runtime temp directory"
                    );
                }
            });
        } else if let Err(err) = remove_dir_all_blocking(&target, policy) {
            tracing::warn!(
                path = %target.display(),
                error = %err,
                "failed to remove dropped runtime temp directory"
            );
        }
    }
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Renames `dir` to `<dir>.old-<uuid>` so the active path is cleared immediately even while
/// Windows finishes releasing process handles. Returns the path that should be deleted.
fn rename_aside_for_retirement(dir: &Path) -> Option<PathBuf> {
    if fs::symlink_metadata(dir).is_err() {
        return None;
    }
    let Some(parent) = dir.parent() else {
        return Some(dir.to_path_buf());
    };
    let Some(base_name) = dir.file_name().and_then(|n| n.to_str()) else {
        return Some(dir.to_path_buf());
    };
    let retired = parent.join(format!("{base_name}.old-{}", Uuid::new_v4().simple()));
    match fs::rename(dir, &retired) {
        Ok(()) => Some(retired),
        Err(_) => Some(dir.to_path_buf()),
    }
}

/// Sweeps orphaned `<pid>-<uuid>` and `.old-*` temp directories beneath `tmp_root` without
/// deleting active directories belonging to currently running PIDs.
pub fn sweep_orphan_temp_dirs(tmp_root: &Path) -> Result<SweepReport, RuntimeError> {
    sweep_orphan_temp_dirs_with_policy(tmp_root, RetryPolicy::platform_default())
}

/// Sweeps orphaned temp directories beneath `tmp_root` using the supplied [`RetryPolicy`].
pub fn sweep_orphan_temp_dirs_with_policy(
    tmp_root: &Path,
    retry_policy: RetryPolicy,
) -> Result<SweepReport, RuntimeError> {
    if !tmp_root.exists() {
        return Ok(SweepReport::default());
    }

    let mut system = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing()),
    );
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let mut report = SweepReport::default();
    let entries = fs::read_dir(tmp_root)?;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(error = %err, "failed to read entry during temp sweep");
                report.failed += 1;
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();

        if is_reparse_or_symlink(&path) {
            tracing::warn!(path = %path.display(), "skipping unexpected symlink/junction inside tmp_root");
            continue;
        }

        let should_remove = if name.contains(".old-") {
            true
        } else if let Some(pid) = parse_pid_prefix(&name) {
            let alive = system.process(Pid::from_u32(pid)).is_some();
            if alive {
                report.skipped_live += 1;
                false
            } else {
                true
            }
        } else {
            false
        };

        if should_remove {
            let res = if path.is_dir() {
                remove_dir_all_blocking(&path, retry_policy)
            } else {
                fs::remove_file(&path)
            };
            match res {
                Ok(()) => report.removed += 1,
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "failed to remove orphan temp dir");
                    report.failed += 1;
                }
            }
        }
    }

    Ok(report)
}

fn parse_pid_prefix(dir_name: &str) -> Option<u32> {
    let (pid_part, rest) = dir_name.split_once('-')?;
    if rest.is_empty() || pid_part.is_empty() || !pid_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid_part.parse::<u32>().ok()
}

pub(crate) fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
        if junction::exists(path).unwrap_or(false) {
            return true;
        }
    }
    false
}

/// Removes `dir` recursively on a Tokio blocking worker with retry backoff between attempts.
pub async fn remove_dir_all_async(dir: PathBuf, policy: RetryPolicy) -> io::Result<()> {
    let max_attempts = policy.max_attempts.max(1);
    for attempt in 0..max_attempts {
        let dir_clone = dir.clone();
        let res = tokio::task::spawn_blocking(move || remove_dir_all_once(&dir_clone))
            .await
            .map_err(io::Error::other)?;
        match res {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) if attempt + 1 < max_attempts && is_retryable_fs_error(&err) => {
                if !policy.delay.is_zero() {
                    tokio::time::sleep(policy.delay).await;
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Removes `dir` recursively synchronously with retry backoff between attempts.
pub fn remove_dir_all_blocking(dir: &Path, policy: RetryPolicy) -> io::Result<()> {
    let max_attempts = policy.max_attempts.max(1);
    for attempt in 0..max_attempts {
        match remove_dir_all_once(dir) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) if attempt + 1 < max_attempts && is_retryable_fs_error(&err) => {
                if !policy.delay.is_zero() {
                    std::thread::sleep(policy.delay);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn remove_dir_all_once(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if is_retryable_fs_error(&err) => {
            clear_readonly_flags_best_effort(dir);
            match fs::remove_dir_all(dir) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
        Err(err) => Err(err),
    }
}

fn clear_readonly_flags_best_effort(dir: &Path) {
    if is_reparse_or_symlink(dir) {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(dir, perms);
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if is_reparse_or_symlink(&path) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() {
                clear_readonly_flags_best_effort(&path);
            } else {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&path, perms);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn isolated_temp_dir_create_and_retire_removes_directory() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let iso =
            IsolatedTempDir::create_with_policy(&tmp_root, RetryPolicy::fast_for_tests()).unwrap();
        let path = iso.path().to_path_buf();
        assert!(path.is_dir());
        assert!(!path.to_string_lossy().starts_with(r"\\?\"));
        fs::write(path.join("unpack.bin"), b"payload").expect("write temp file");

        iso.retire_and_wait().await.expect("retire");
        assert!(!path.exists());

        // No `.old-*` leftovers remain after retire_and_wait completes.
        let leftover: Vec<_> = fs::read_dir(&tmp_root)
            .expect("readdir")
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftover.is_empty(),
            "expected clean tmp_root, got {leftover:?}"
        );
    }

    #[tokio::test]
    async fn drop_retires_directory_when_dropped_without_explicit_retire() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let path = {
            let iso = IsolatedTempDir::create_with_policy(&tmp_root, RetryPolicy::fast_for_tests())
                .unwrap();
            let p = iso.path().to_path_buf();
            fs::write(p.join("file.txt"), b"x").expect("write");
            p
        };
        // Wait briefly for spawned async Drop cleanup.
        for _ in 0..40 {
            if !path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert!(!path.exists());
    }

    #[test]
    fn drop_synchronously_cleans_up_temp_dir_outside_tokio_runtime() {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "test must run outside an active Tokio runtime"
        );
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let path = {
            let iso = IsolatedTempDir::create_with_policy(&tmp_root, RetryPolicy::fast_for_tests())
                .unwrap();
            let p = iso.path().to_path_buf();
            fs::create_dir_all(p.join("nested")).expect("mkdir nested");
            fs::write(p.join("nested").join("payload.bin"), b"data").expect("write");
            p
        };
        assert!(
            !path.exists(),
            "IsolatedTempDir::drop outside Tokio must delete temp dir synchronously"
        );
        let leftover: Vec<_> = fs::read_dir(&tmp_root)
            .expect("readdir")
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftover.is_empty(),
            "expected no .old-* leftovers in tmp_root, got {leftover:?}"
        );
    }

    #[test]
    fn sweep_orphan_temp_dirs_preserves_live_pids_and_removes_dead_and_old_dirs() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        fs::create_dir_all(&tmp_root).expect("mkdir");

        let live_pid = std::process::id();
        let live_dir = tmp_root.join(format!("{live_pid}-liveuuid"));
        fs::create_dir_all(&live_dir).expect("mkdir live");
        fs::write(live_dir.join("active.lock"), b"busy").expect("write live");

        // Obtain a guaranteed-dead PID by spawning and awaiting a short child process.
        #[cfg(windows)]
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "exit", "0"])
            .spawn()
            .expect("spawn cmd");
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn sh");
        let dead_pid = child.id();
        let _ = child.wait();

        let dead_dir = tmp_root.join(format!("{dead_pid}-deaduuid"));
        fs::create_dir_all(&dead_dir).expect("mkdir dead");
        fs::write(dead_dir.join("stale.txt"), b"stale").expect("write dead");

        let old_dir = tmp_root.join(format!("{live_pid}-some.old-1234"));
        fs::create_dir_all(&old_dir).expect("mkdir old");
        fs::write(old_dir.join("leftover.txt"), b"old").expect("write old");

        let report =
            sweep_orphan_temp_dirs_with_policy(&tmp_root, RetryPolicy::fast_for_tests()).unwrap();

        assert_eq!(report.removed, 2);
        assert_eq!(report.skipped_live, 1);
        assert_eq!(report.failed, 0);
        assert!(live_dir.exists(), "live PID temp dir MUST be preserved");
        assert!(!dead_dir.exists(), "dead PID temp dir MUST be removed");
        assert!(!old_dir.exists(), ".old-* leftover MUST be removed");
    }
}
