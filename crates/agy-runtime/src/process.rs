//! Cross-platform upstream `agy` process tree supervision via `process-wrap` (`unsafe_code = "forbid"`).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
#[cfg(windows)]
use process_wrap::tokio::{JobObject, TokioCommandWrapper};
use process_wrap::tokio::{KillOnDrop, TokioChildWrapper, TokioCommandWrap};
#[cfg(windows)]
use tokio::process::Command;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use crate::error::RuntimeError;
use crate::temp_dir::IsolatedTempDir;

/// Default grace period given to upstream `agy` after closing `stdin` (and `SIGTERM` on Unix)
/// to checkpoint SQLite WAL before hard process-tree termination.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_millis(750);
const HARD_KILL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const PGID_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Safe `process-wrap` wrapper setting `CREATE_NO_WINDOW | CREATE_SUSPENDED` on Windows after
/// `JobObject::pre_spawn` so `JobObject` can attach the suspended process without flashing a
/// console window and without requiring direct `windows` crate types.
#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
struct WindowsNoWindowCreationFlags;

#[cfg(windows)]
impl TokioCommandWrapper for WindowsNoWindowCreationFlags {
    fn pre_spawn(
        &mut self,
        command: &mut Command,
        _core: &TokioCommandWrap,
    ) -> std::io::Result<()> {
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        Ok(())
    }
}

/// Configuration for spawning a supervised upstream `agy` child process.
///
/// Custom `Debug` redacts proxy credentials in `env` (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
/// case-insensitively) so secrets never leak into logs or panic output.
pub struct SpawnProcessConfig<'a> {
    /// Path to the verified upstream `agy` / `antigravity` binary.
    pub executable: &'a Path,
    /// Arguments passed to the executable.
    pub args: Vec<OsString>,
    /// Working directory (`dunce`-cleaned).
    pub cwd: &'a Path,
    /// Scrubbed environment map (must include `TMP`/`TEMP`/`TMPDIR` pointing to `isolated_temp`).
    pub env: BTreeMap<String, String>,
    /// Dedicated per-process temp directory retired automatically after process exit.
    pub isolated_temp: IsolatedTempDir,
    /// Standard input mode.
    pub stdin: Stdio,
    /// Standard output mode.
    pub stdout: Stdio,
    /// Standard error mode.
    pub stderr: Stdio,
}

fn is_sensitive_proxy_env_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("HTTP_PROXY")
        || key.eq_ignore_ascii_case("HTTPS_PROXY")
        || key.eq_ignore_ascii_case("ALL_PROXY")
}

struct RedactedEnvMapDebug<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Debug for RedactedEnvMapDebug<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (key, value) in self.0 {
            if is_sensitive_proxy_env_key(key) {
                let redacted = agy_proxy_core::redact_proxy_url_for_display(value);
                map.entry(key, &redacted);
            } else {
                map.entry(key, value);
            }
        }
        map.finish()
    }
}

impl std::fmt::Debug for SpawnProcessConfig<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpawnProcessConfig")
            .field("executable", &self.executable)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("env", &RedactedEnvMapDebug(&self.env))
            .field("isolated_temp", &self.isolated_temp)
            .field("stdin", &self.stdin)
            .field("stdout", &self.stdout)
            .field("stderr", &self.stderr)
            .finish()
    }
}

/// Supervised upstream child process bound to a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
/// or Unix process group (`ProcessGroup::leader()`), paired with an [`IsolatedTempDir`].
pub struct ManagedAgyProcess {
    child: Option<Box<dyn TokioChildWrapper>>,
    pid: u32,
    exit_status: Option<ExitStatus>,
    isolated_temp: Option<IsolatedTempDir>,
}

impl std::fmt::Debug for ManagedAgyProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedAgyProcess")
            .field("pid", &self.pid)
            .field("exit_status", &self.exit_status)
            .field("has_temp", &self.isolated_temp.is_some())
            .finish()
    }
}

impl ManagedAgyProcess {
    /// Spawns a supervised process with piped `stdin`, `stdout`, and `stderr`.
    pub fn spawn<I, S>(
        executable: &Path,
        args: I,
        cwd: &Path,
        env: BTreeMap<String, String>,
        isolated_temp: IsolatedTempDir,
    ) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Self::spawn_with_config(SpawnProcessConfig {
            executable,
            args: args
                .into_iter()
                .map(|s| s.as_ref().to_os_string())
                .collect(),
            cwd,
            env,
            isolated_temp,
            stdin: Stdio::piped(),
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
        })
    }

    /// Spawns a supervised process using an explicit [`SpawnProcessConfig`].
    pub fn spawn_with_config(config: SpawnProcessConfig<'_>) -> Result<Self, RuntimeError> {
        let SpawnProcessConfig {
            executable,
            args,
            cwd,
            env,
            isolated_temp,
            stdin,
            stdout,
            stderr,
        } = config;

        let mut wrap = TokioCommandWrap::with_new(executable, |command| {
            command
                .args(&args)
                .current_dir(cwd)
                .env_clear()
                .envs(&env)
                .stdin(stdin)
                .stdout(stdout)
                .stderr(stderr);
        });

        #[cfg(windows)]
        {
            // Wrap KillOnDrop + JobObject first so JobObject enables JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            // then apply CREATE_NO_WINDOW | CREATE_SUSPENDED in pre_spawn before JobObject resumes.
            wrap.wrap(KillOnDrop);
            wrap.wrap(JobObject);
            wrap.wrap(WindowsNoWindowCreationFlags);
        }

        #[cfg(unix)]
        {
            wrap.wrap(KillOnDrop);
            wrap.wrap(ProcessGroup::leader());
        }

        let child = wrap.spawn().map_err(|source| RuntimeError::SpawnFailed {
            program: executable.to_path_buf(),
            source,
        })?;
        let pid = child.id().unwrap_or(0);

        Ok(Self {
            child: Some(child),
            pid,
            exit_status: None,
            isolated_temp: Some(isolated_temp),
        })
    }

    /// Returns the OS process ID of the root spawned child.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the path of the isolated per-process temp directory if not yet retired.
    pub fn isolated_temp_path(&self) -> Option<&Path> {
        self.isolated_temp.as_ref().map(|t| t.path())
    }

    /// Takes ownership of the child's `stdin` pipe.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|c| c.stdin().take())
    }

    /// Borrows a mutable reference to the child's `stdin` pipe.
    pub fn stdin_mut(&mut self) -> Option<&mut ChildStdin> {
        self.child.as_mut().and_then(|c| c.stdin().as_mut())
    }

    /// Takes ownership of the child's `stdout` pipe.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout().take())
    }

    /// Takes ownership of the child's `stderr` pipe.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr().take())
    }

    /// Non-blocking exit poll. Retires the isolated temp directory automatically once exited.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, RuntimeError> {
        self.try_wait_inner(true)
    }

    fn try_wait_inner(
        &mut self,
        retire_in_background: bool,
    ) -> Result<Option<ExitStatus>, RuntimeError> {
        if let Some(status) = self.exit_status {
            if retire_in_background {
                self.retire_temp_dir_background();
            }
            return Ok(Some(status));
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(self.exit_status);
        };
        let status = child
            .try_wait()
            .map_err(|source| RuntimeError::ProcessControl {
                operation: "try_wait",
                source,
            })?;
        if let Some(s) = status {
            self.exit_status = Some(s);
            if retire_in_background {
                self.retire_temp_dir_background();
            }
        }
        Ok(status)
    }

    /// Awaits normal child exit and retires the isolated temp directory.
    pub async fn wait(&mut self) -> Result<ExitStatus, RuntimeError> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let Some(child) = self.child.as_mut() else {
            return Err(RuntimeError::ProcessControl {
                operation: "wait",
                source: std::io::Error::other("child process handle already consumed"),
            });
        };
        let status =
            Box::into_pin(child.wait())
                .await
                .map_err(|source| RuntimeError::ProcessControl {
                    operation: "wait",
                    source,
                })?;
        self.exit_status = Some(status);
        self.retire_temp_dir_background();
        Ok(status)
    }

    /// Terminates the upstream process tree cleanly so SQLite WAL handles are fully released:
    /// 1. Drops `stdin` to signal EOF.
    /// 2. On Unix, sends `SIGTERM` to the child's process group via `rustix::process::kill_process_group`.
    /// 3. Awaits child exit up to `grace`.
    /// 4. If still running, issues `child.kill().await` + `child.wait().await` (`TerminateJobObject` on
    ///    Windows / `killpg(SIGKILL)` on Unix).
    /// 5. On Unix, polls `rustix::process::test_kill_process_group` until `ESRCH` (bounded timeout).
    /// 6. Retires the per-process [`IsolatedTempDir`].
    pub async fn graceful_shutdown(
        &mut self,
        grace: Duration,
    ) -> Result<Option<ExitStatus>, RuntimeError> {
        self.graceful_shutdown_inner(grace, true).await
    }

    /// Graceful shutdown that preserves the isolated temp directory until [`Self::reap_temp_dir`]
    /// is called, allowing callers to inspect per-child diagnostic logs (e.g. disk-full crashes)
    /// before retiring the temp directory.
    pub async fn graceful_shutdown_keep_temp(
        &mut self,
        grace: Duration,
    ) -> Result<Option<ExitStatus>, RuntimeError> {
        self.graceful_shutdown_inner(grace, false).await
    }

    /// Retires and awaits complete deletion of the isolated per-process temp directory.
    pub async fn reap_temp_dir(&mut self) -> Result<(), RuntimeError> {
        if let Some(temp) = self.isolated_temp.take() {
            temp.retire_and_wait().await?;
        }
        Ok(())
    }

    /// Graceful shutdown that also awaits complete deletion of the retired [`IsolatedTempDir`].
    pub async fn graceful_shutdown_and_reap_temp(
        &mut self,
        grace: Duration,
    ) -> Result<Option<ExitStatus>, RuntimeError> {
        let status = self.graceful_shutdown_keep_temp(grace).await?;
        self.reap_temp_dir().await?;
        Ok(status)
    }

    async fn graceful_shutdown_inner(
        &mut self,
        grace: Duration,
        retire_in_background: bool,
    ) -> Result<Option<ExitStatus>, RuntimeError> {
        // 1. Close stdin so upstream flushes WAL and exits cleanly if cooperative.
        drop(self.take_stdin());

        if let Some(status) = self.exit_status {
            if retire_in_background {
                self.retire_temp_dir_background();
            }
            return Ok(Some(status));
        }

        if let Some(status) = self.try_wait_inner(retire_in_background)? {
            return Ok(Some(status));
        }

        #[cfg(unix)]
        self.send_sigterm_to_process_group();

        // 2. Wait up to `grace` for cooperative exit.
        if let Some(child) = self.child.as_mut() {
            match tokio::time::timeout(grace, Box::into_pin(child.wait())).await {
                Ok(Ok(status)) => {
                    self.exit_status = Some(status);
                    #[cfg(unix)]
                    self.drain_or_kill_unix_pgid(Duration::from_millis(250))
                        .await?;
                    if retire_in_background {
                        self.retire_temp_dir_background();
                    }
                    return Ok(Some(status));
                }
                Ok(Err(source)) => {
                    return Err(RuntimeError::ProcessControl {
                        operation: "wait during graceful shutdown",
                        source,
                    });
                }
                Err(_) => {
                    // Grace elapsed; escalate to hard process-tree termination.
                }
            }
        }

        // 3. Hard kill process tree + await full exit.
        if let Some(child) = self.child.as_mut() {
            match tokio::time::timeout(HARD_KILL_WAIT_TIMEOUT, Box::into_pin(child.kill())).await {
                Ok(Ok(())) => {}
                Ok(Err(source)) => {
                    // If child exited right between timeout and kill, check try_wait before failing.
                    if let Ok(Some(status)) = child.try_wait() {
                        self.exit_status = Some(status);
                    } else {
                        return Err(RuntimeError::ProcessControl {
                            operation: "kill",
                            source,
                        });
                    }
                }
                Err(_) => {
                    return Err(RuntimeError::ShutdownTimeout { pid: self.pid });
                }
            }

            if self.exit_status.is_none() {
                let status =
                    tokio::time::timeout(HARD_KILL_WAIT_TIMEOUT, Box::into_pin(child.wait()))
                        .await
                        .map_err(|_| RuntimeError::ShutdownTimeout { pid: self.pid })?
                        .map_err(|source| RuntimeError::ProcessControl {
                            operation: "wait after kill",
                            source,
                        })?;
                self.exit_status = Some(status);
            }
        }

        #[cfg(unix)]
        {
            self.send_sigkill_to_process_group();
            self.wait_for_unix_pgid_esrch().await?;
        }

        if retire_in_background {
            self.retire_temp_dir_background();
        }
        Ok(self.exit_status)
    }

    fn retire_temp_dir_background(&mut self) {
        if let Some(temp) = self.isolated_temp.take() {
            let _ = temp.retire();
        }
    }

    #[cfg(unix)]
    fn unix_pid(&self) -> Option<rustix::process::Pid> {
        i32::try_from(self.pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
    }

    #[cfg(unix)]
    fn send_sigterm_to_process_group(&self) {
        let Some(pgid) = self.unix_pid() else {
            return;
        };
        match rustix::process::kill_process_group(pgid, rustix::process::Signal::TERM) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(err) => {
                tracing::debug!(pid = self.pid, error = %err, "SIGTERM to process group returned error");
            }
        }
    }

    #[cfg(unix)]
    fn send_sigkill_to_process_group(&self) {
        let Some(pgid) = self.unix_pid() else {
            return;
        };
        match rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(err) => {
                tracing::debug!(pid = self.pid, error = %err, "SIGKILL to process group returned error");
            }
        }
    }

    #[cfg(unix)]
    async fn drain_or_kill_unix_pgid(&self, soft_wait: Duration) -> Result<(), RuntimeError> {
        let Some(pgid) = self.unix_pid() else {
            return Ok(());
        };
        let soft_deadline = Instant::now() + soft_wait;
        loop {
            match rustix::process::test_kill_process_group(pgid) {
                Err(rustix::io::Errno::SRCH) => return Ok(()),
                Ok(()) | Err(_) => {
                    if Instant::now() >= soft_deadline {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        self.send_sigkill_to_process_group();
        self.wait_for_unix_pgid_esrch().await
    }

    #[cfg(unix)]
    async fn wait_for_unix_pgid_esrch(&self) -> Result<(), RuntimeError> {
        let Some(pgid) = self.unix_pid() else {
            return Ok(());
        };
        let deadline = Instant::now() + PGID_DRAIN_TIMEOUT;
        loop {
            match rustix::process::test_kill_process_group(pgid) {
                Err(rustix::io::Errno::SRCH) => return Ok(()),
                Ok(()) | Err(_) => {
                    if Instant::now() >= deadline {
                        return Err(RuntimeError::ShutdownTimeout { pid: self.pid });
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }
}

impl Drop for ManagedAgyProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if self.exit_status.is_none() {
                let _ = child.start_kill();
            }
            drop(child);
        }
        self.retire_temp_dir_background();
    }
}

#[cfg(test)]
pub(crate) fn test_is_pid_alive(pid: u32) -> bool {
    let mut system = sysinfo::System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_processes(sysinfo::ProcessRefreshKind::nothing()),
    );
    let target = sysinfo::Pid::from_u32(pid);
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[target]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    system.process(target).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::{EnvMode, build_spawn_env};
    use crate::error::RetryPolicy;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[tokio::test]
    async fn spawn_reads_stdout_and_graceful_shutdown_terminates_process_tree_and_retires_temp() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let work_dir = root.path().join("work");
        std::fs::create_dir_all(&work_dir).expect("mkdir work");

        let iso =
            IsolatedTempDir::create_with_policy(&tmp_root, RetryPolicy::fast_for_tests()).unwrap();
        let iso_path = iso.path().to_path_buf();
        let env = build_spawn_env(
            std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }),
            EnvMode::Acp {
                gemini_home: &work_dir,
                temp_dir: &iso_path,
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) =
            ("cmd", vec!["/c", "echo READY && ping -n 30 127.0.0.1 >nul"]);
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = ("sh", vec!["-c", "echo READY; sleep 30"]);

        let mut proc_handle =
            ManagedAgyProcess::spawn(Path::new(exe), args, &work_dir, env, iso).expect("spawn");
        let pid = proc_handle.pid();
        assert!(pid > 0);

        let stdout = proc_handle.take_stdout().expect("stdout");
        let mut reader = BufReader::new(stdout).lines();
        let first_line = tokio::time::timeout(Duration::from_secs(5), reader.next_line())
            .await
            .expect("line timeout")
            .expect("read line")
            .expect("READY line");
        assert!(
            first_line.contains("READY"),
            "unexpected stdout line: {first_line:?}"
        );
        assert!(
            test_is_pid_alive(pid),
            "spawned child pid {pid} should be alive before graceful_shutdown"
        );

        let _status = proc_handle
            .graceful_shutdown(Duration::from_millis(80))
            .await
            .expect("graceful shutdown");

        assert!(
            !test_is_pid_alive(pid),
            "child pid {pid} should be gone after graceful_shutdown"
        );

        // Wait briefly for async temp retirement spawned by graceful_shutdown.
        for _ in 0..40 {
            if !iso_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !iso_path.exists(),
            "isolated temp dir should be retired after shutdown"
        );
    }

    #[tokio::test]
    async fn drop_kills_child_with_cwd_isolated_temp_and_retires_temp() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");

        let iso = IsolatedTempDir::create_with_policy(
            &tmp_root,
            RetryPolicy {
                max_attempts: 40,
                delay: Duration::from_millis(25),
            },
        )
        .unwrap();
        let iso_path = iso.path().to_path_buf();
        let env = build_spawn_env(
            std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }),
            EnvMode::Login {
                gemini_home: root.path(),
                temp_dir: &iso_path,
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) =
            ("cmd", vec!["/c", "echo READY && ping -n 30 127.0.0.1 >nul"]);
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = ("sh", vec!["-c", "echo READY; sleep 30"]);

        let mut proc_handle =
            ManagedAgyProcess::spawn(Path::new(exe), args, &iso_path, env, iso).expect("spawn");
        let pid = proc_handle.pid();
        assert!(pid > 0);

        let stdout = proc_handle.take_stdout().expect("stdout");
        let mut reader = BufReader::new(stdout).lines();
        let first_line = tokio::time::timeout(Duration::from_secs(5), reader.next_line())
            .await
            .expect("line timeout")
            .expect("read line")
            .expect("READY line");
        assert!(first_line.contains("READY"));
        drop(reader);

        assert!(
            test_is_pid_alive(pid),
            "child pid {pid} should be alive before drop"
        );

        drop(proc_handle);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if !test_is_pid_alive(pid) && !iso_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        assert!(
            !test_is_pid_alive(pid),
            "ManagedAgyProcess::drop should kill child pid {pid}"
        );
        assert!(
            !iso_path.exists(),
            "ManagedAgyProcess::drop with cwd=isolated_temp should retire temp dir"
        );
    }

    #[tokio::test]
    async fn spawn_wait_cleanly_exits_and_retires_temp() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let work_dir = root.path().join("work");
        std::fs::create_dir_all(&work_dir).expect("mkdir work");

        let iso =
            IsolatedTempDir::create_with_policy(&tmp_root, RetryPolicy::fast_for_tests()).unwrap();
        let iso_path = iso.path().to_path_buf();
        let env = build_spawn_env(
            std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }),
            EnvMode::VersionProbe {
                temp_dir: &iso_path,
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) = ("cmd", vec!["/c", "exit", "0"]);
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = ("sh", vec!["-c", "exit 0"]);

        let mut proc_handle =
            ManagedAgyProcess::spawn(Path::new(exe), args, &work_dir, env, iso).expect("spawn");
        let status = proc_handle.wait().await.expect("wait");
        assert!(status.success());

        for _ in 0..40 {
            if !iso_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!iso_path.exists());
    }

    #[tokio::test]
    async fn graceful_shutdown_and_reap_temp_awaits_deletion_with_cwd_isolated_temp() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");

        let iso = IsolatedTempDir::create_with_policy(
            &tmp_root,
            RetryPolicy {
                max_attempts: 40,
                delay: Duration::from_millis(25),
            },
        )
        .expect("create isolated temp");
        let iso_path = iso.path().to_path_buf();
        std::fs::write(iso_path.join("unpack.bin"), b"payload").expect("write temp payload");

        let env = build_spawn_env(
            std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }),
            EnvMode::Login {
                gemini_home: root.path(),
                temp_dir: &iso_path,
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) =
            ("cmd", vec!["/c", "echo READY && ping -n 30 127.0.0.1 >nul"]);
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = ("sh", vec!["-c", "echo READY; sleep 30"]);

        let mut proc_handle =
            ManagedAgyProcess::spawn(Path::new(exe), args, &iso_path, env, iso).expect("spawn");
        let pid = proc_handle.pid();
        assert!(pid > 0);

        let stdout = proc_handle.take_stdout().expect("stdout");
        let mut reader = BufReader::new(stdout).lines();
        let first_line = tokio::time::timeout(Duration::from_secs(5), reader.next_line())
            .await
            .expect("line timeout")
            .expect("read line")
            .expect("READY line");
        assert!(first_line.contains("READY"));
        drop(reader);

        assert!(
            test_is_pid_alive(pid),
            "spawned child pid {pid} should be alive before graceful_shutdown_and_reap_temp"
        );

        let status = proc_handle
            .graceful_shutdown_and_reap_temp(Duration::from_millis(80))
            .await
            .expect("graceful_shutdown_and_reap_temp");
        assert!(status.is_some());

        // No polling loop: graceful_shutdown_and_reap_temp must synchronously await deletion.
        assert!(
            !test_is_pid_alive(pid),
            "child pid {pid} should be terminated immediately after graceful_shutdown_and_reap_temp"
        );
        assert!(
            !iso_path.exists(),
            "isolated temp dir should be deleted immediately after graceful_shutdown_and_reap_temp"
        );
        let old_entries: Vec<_> = std::fs::read_dir(&tmp_root)
            .expect("read tmp_root")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".old-"))
            .collect();
        assert!(
            old_entries.is_empty(),
            "expected zero .old-* entries in tmp_root, got {old_entries:?}"
        );
    }

    #[tokio::test]
    async fn graceful_shutdown_and_reap_temp_awaits_deletion_on_cooperative_exit() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");

        let iso = IsolatedTempDir::create_with_policy(
            &tmp_root,
            RetryPolicy {
                max_attempts: 40,
                delay: Duration::from_millis(25),
            },
        )
        .expect("create isolated temp");
        let iso_path = iso.path().to_path_buf();
        std::fs::write(iso_path.join("unpack.bin"), b"payload").expect("write temp payload");

        let env = build_spawn_env(
            std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }),
            EnvMode::Login {
                gemini_home: root.path(),
                temp_dir: &iso_path,
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) = ("cmd", vec!["/c", "echo READY & exit /b 0"]);
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = ("sh", vec!["-c", "echo READY; exit 0"]);

        let mut proc_handle =
            ManagedAgyProcess::spawn(Path::new(exe), args, &iso_path, env, iso).expect("spawn");
        let pid = proc_handle.pid();

        let stdout = proc_handle.take_stdout().expect("stdout");
        let mut reader = BufReader::new(stdout).lines();
        let first_line = tokio::time::timeout(Duration::from_secs(5), reader.next_line())
            .await
            .expect("line timeout")
            .expect("read line")
            .expect("READY line");
        assert!(first_line.contains("READY"));
        // Drain EOF so the child is already exited or exiting when shutdown runs.
        let _ = tokio::time::timeout(Duration::from_secs(5), reader.next_line()).await;
        drop(reader);

        let status = proc_handle
            .graceful_shutdown_and_reap_temp(Duration::from_millis(500))
            .await
            .expect("graceful_shutdown_and_reap_temp");
        assert!(status.is_some_and(|s| s.success()));

        assert!(!test_is_pid_alive(pid));
        assert!(!iso_path.exists());
        let old_entries: Vec<_> = std::fs::read_dir(&tmp_root)
            .expect("read tmp_root")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".old-"))
            .collect();
        assert!(
            old_entries.is_empty(),
            "expected zero .old-* entries in tmp_root, got {old_entries:?}"
        );
    }

    #[test]
    fn spawn_process_config_debug_redacts_proxy_credentials() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let iso =
            IsolatedTempDir::create_with_policy(&tmp_root, RetryPolicy::fast_for_tests()).unwrap();

        let secret_http = "super-secret-http-pass-111";
        let secret_https = "super-secret-https-pass-222";
        let secret_socks = "super-secret-socks-pass-333";
        let mut env = BTreeMap::new();
        env.insert(
            "HTTP_PROXY".to_owned(),
            format!("http://alice:{secret_http}@proxy.corp:8080"),
        );
        env.insert(
            "https_proxy".to_owned(),
            format!("https://bob:{secret_https}@proxy.corp:8443"),
        );
        env.insert(
            "All_Proxy".to_owned(),
            format!("socks5://carol:{secret_socks}@proxy.corp:1080"),
        );
        env.insert("NO_PROXY".to_owned(), "localhost,127.0.0.1,::1".to_owned());
        env.insert("PATH".to_owned(), "/usr/bin".to_owned());

        let cfg = SpawnProcessConfig {
            executable: Path::new("agy"),
            args: vec![OsString::from("acp")],
            cwd: root.path(),
            env,
            isolated_temp: iso,
            stdin: Stdio::piped(),
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
        };

        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains(secret_http));
        assert!(!rendered.contains(secret_https));
        assert!(!rendered.contains(secret_socks));
        assert!(rendered.contains("http://[REDACTED]@proxy.corp:8080"));
        assert!(rendered.contains("https://[REDACTED]@proxy.corp:8443"));
        assert!(rendered.contains("socks5://[REDACTED]@proxy.corp:1080"));
        assert!(rendered.contains("localhost,127.0.0.1,::1"));
    }
}
