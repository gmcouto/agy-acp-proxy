//! Detached daemon auto-start with double-checked `daemon.spawn.lock` coordination.

use std::ffi::OsString;
use std::future::Future;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

#[cfg(unix)]
use process_wrap::tokio::ProcessSession;
use process_wrap::tokio::{TokioChildWrapper, TokioCommandWrap};
use tokio::sync::mpsc;

use agy_proxy_core::{
    AGY_ACP_PROXY_DATA_DIR_ENV, DaemonDiscoveryInfo, IpcClientRole, IpcPushEvent,
};

use crate::client::{IpcClient, IpcClientConfig};
use crate::discovery::{
    SpawnLockGuard, cleanup_stale_if_unlocked, is_daemon_lock_held, read_daemon_info,
};
use crate::error::IpcError;
use crate::paths::RuntimePaths;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Tunable timeouts for client-triggered detached daemon auto-start.
#[derive(Debug, Clone)]
pub struct BootstrapOptions {
    /// Maximum wait to acquire `daemon.spawn.lock`.
    pub spawn_lock_timeout: Duration,
    /// Maximum wait for the spawned daemon to publish `daemon.json` and pass `Hello`.
    pub startup_poll_timeout: Duration,
    /// Initial polling interval while waiting for `daemon.json` / IPC readiness.
    pub poll_interval: Duration,
    /// Per-attempt connect timeout.
    pub client_connect_timeout: Duration,
    /// Per-attempt `Hello` handshake timeout.
    pub client_handshake_timeout: Duration,
    /// Default request timeout attached to the returned [`IpcClient`].
    pub client_request_timeout: Duration,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            spawn_lock_timeout: Duration::from_secs(30),
            startup_poll_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(25),
            client_connect_timeout: Duration::from_secs(3),
            client_handshake_timeout: Duration::from_secs(10),
            client_request_timeout: Duration::from_secs(60),
        }
    }
}

/// Authenticated [`IpcClient`] paired with the live [`DaemonDiscoveryInfo`] it connected to.
#[derive(Debug, Clone)]
pub struct ConnectedDaemon {
    /// Connected, authenticated duplex IPC client.
    pub client: IpcClient,
    /// Discovery metadata read from `daemon.json`.
    pub discovery: DaemonDiscoveryInfo,
}

/// Optional child process handle monitored during startup polling, then detached on drop.
pub struct SpawnedDaemonProcess {
    child: Box<dyn TokioChildWrapper>,
}

impl SpawnedDaemonProcess {
    /// Wraps a spawned detached child process for non-blocking exit checks during startup.
    pub fn new(child: Box<dyn TokioChildWrapper>) -> Self {
        Self { child }
    }

    /// Checks whether the spawned daemon process exited prematurely.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, IpcError> {
        self.child.try_wait().map_err(IpcError::Io)
    }
}

/// Ensures the background daemon for `runtime_paths` is running and returns an authenticated
/// [`ConnectedDaemon`], auto-starting a detached daemon process if needed.
pub async fn ensure_daemon_connected(
    runtime_paths: &RuntimePaths,
    exe_path: &Path,
    spawn_args: &[OsString],
    role: IpcClientRole,
    client_pid: u32,
) -> Result<ConnectedDaemon, IpcError> {
    let options = BootstrapOptions::default();
    let mut client_config = IpcClientConfig::new(role);
    client_config.client_pid = client_pid;
    client_config.connect_timeout = options.client_connect_timeout;
    client_config.handshake_timeout = options.client_handshake_timeout;
    client_config.request_timeout = options.client_request_timeout;

    ensure_daemon_connected_with(runtime_paths, client_config, None, options, || async {
        spawn_detached_daemon(runtime_paths, exe_path, spawn_args).map(Some)
    })
    .await
}

/// Ensures the background daemon is running and returns both [`ConnectedDaemon`] and an inbound
/// [`IpcPushEvent`] stream (for `proxy-session` `EvictAccountLease` notifications).
pub async fn ensure_daemon_connected_duplex(
    runtime_paths: &RuntimePaths,
    exe_path: &Path,
    spawn_args: &[OsString],
    role: IpcClientRole,
    client_pid: u32,
    options: BootstrapOptions,
) -> Result<(ConnectedDaemon, mpsc::Receiver<IpcPushEvent>), IpcError> {
    let mut client_config = IpcClientConfig::new(role);
    client_config.client_pid = client_pid;
    client_config.connect_timeout = options.client_connect_timeout;
    client_config.handshake_timeout = options.client_handshake_timeout;
    client_config.request_timeout = options.client_request_timeout;

    let (push_tx, push_rx) = mpsc::channel(client_config.push_channel_capacity.max(1));
    let connected = ensure_daemon_connected_with(
        runtime_paths,
        client_config,
        Some(push_tx),
        options,
        || async { spawn_detached_daemon(runtime_paths, exe_path, spawn_args).map(Some) },
    )
    .await?;

    Ok((connected, push_rx))
}

/// Double-checked `daemon.spawn.lock` bootstrapper parameterized by a custom `spawn_daemon`
/// callback (used directly in concurrency tests as well as [`ensure_daemon_connected`]).
pub async fn ensure_daemon_connected_with<F, Fut>(
    runtime_paths: &RuntimePaths,
    client_config: IpcClientConfig,
    push_tx: Option<mpsc::Sender<IpcPushEvent>>,
    options: BootstrapOptions,
    spawn_daemon: F,
) -> Result<ConnectedDaemon, IpcError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Option<SpawnedDaemonProcess>, IpcError>>,
{
    // 1. Fast path: connect directly without waiting for `daemon.spawn.lock`.
    if let Some(connected) =
        try_connect_existing(runtime_paths, &client_config, push_tx.as_ref()).await?
    {
        return Ok(connected);
    }

    // 2. Serialize concurrent auto-starters with `daemon.spawn.lock`.
    let _spawn_lock = SpawnLockGuard::acquire(runtime_paths, options.spawn_lock_timeout).await?;

    // 3. Double-checked connect inside `daemon.spawn.lock`.
    if let Some(connected) =
        try_connect_existing(runtime_paths, &client_config, push_tx.as_ref()).await?
    {
        return Ok(connected);
    }

    // 4. Clean up stale discovery/socket artifacts only if `daemon.lock` is not held, then spawn
    // a detached daemon (unless another daemon just grabbed `daemon.lock` externally).
    let _ = cleanup_stale_if_unlocked(runtime_paths)?;
    let mut spawned_child = if !is_daemon_lock_held(runtime_paths)? {
        spawn_daemon().await?
    } else {
        None
    };

    // 5. Poll `daemon.json` -> connect -> `Hello` while holding `daemon.spawn.lock`.
    let deadline = tokio::time::Instant::now() + options.startup_poll_timeout;
    let mut poll_delay = options.poll_interval.max(Duration::from_millis(5));

    loop {
        if let Some(connected) =
            try_connect_existing(runtime_paths, &client_config, push_tx.as_ref()).await?
        {
            return Ok(connected);
        }

        if let Some(child_proc) = spawned_child.as_mut()
            && let Some(status) = child_proc.try_wait()?
            && !status.success()
            && !is_daemon_lock_held(runtime_paths)?
        {
            if let Some(connected) =
                try_connect_existing(runtime_paths, &client_config, push_tx.as_ref()).await?
            {
                return Ok(connected);
            }
            return Err(IpcError::DaemonSpawnFailed(format!(
                "detached daemon exited prematurely with status {status}"
            )));
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(IpcError::StartupTimeout {
                timeout: options.startup_poll_timeout,
            });
        }

        let wait = poll_delay.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(wait).await;
        poll_delay = (poll_delay * 2).min(Duration::from_millis(100));
    }
}

/// Spawns `exe_path` detached from `acp`'s `stdin`/`stdout`/`stderr` pipes (`Stdio::null()`).
///
/// - Windows: `TokioCommandWrap` with `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`
/// - Unix: `TokioCommandWrap` with `ProcessSession` (`setsid` / new process group)
pub fn spawn_detached_daemon(
    runtime_paths: &RuntimePaths,
    exe_path: &Path,
    spawn_args: &[OsString],
) -> Result<SpawnedDaemonProcess, IpcError> {
    runtime_paths.ensure_runtime_dir()?;

    let mut cmd = TokioCommandWrap::with_new(exe_path, |command| {
        command
            .args(spawn_args)
            .env(AGY_ACP_PROXY_DATA_DIR_ENV, &runtime_paths.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            command.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        }
    });

    #[cfg(unix)]
    {
        cmd.wrap(ProcessSession);
    }

    let child = cmd.spawn().map_err(|err| {
        IpcError::DaemonSpawnFailed(format!(
            "failed to spawn detached daemon '{}': {err}",
            exe_path.display()
        ))
    })?;

    Ok(SpawnedDaemonProcess::new(child))
}

async fn try_connect_existing(
    runtime_paths: &RuntimePaths,
    client_config: &IpcClientConfig,
    push_tx: Option<&mpsc::Sender<IpcPushEvent>>,
) -> Result<Option<ConnectedDaemon>, IpcError> {
    let discovery = match read_daemon_info(runtime_paths) {
        Ok(Some(info)) => info,
        Ok(None) => return Ok(None),
        Err(IpcError::Json(_)) | Err(IpcError::InvalidDiscoveryInfo(_)) => return Ok(None),
        Err(err) => return Err(err),
    };

    match IpcClient::connect_to_endpoint(
        &discovery.ipc_endpoint,
        &discovery.auth_token,
        client_config.clone(),
        push_tx.cloned(),
    )
    .await
    {
        Ok(client) => Ok(Some(ConnectedDaemon { client, discovery })),
        Err(
            err @ (IpcError::ConnectFailed { .. }
            | IpcError::Disconnected
            | IpcError::HandshakeTimeout
            | IpcError::Unauthorized(_)
            | IpcError::Remote { .. }
            | IpcError::Io(_)
            | IpcError::Protocol(_)),
        ) => {
            tracing::debug!(error = %err, "existing daemon endpoint not yet ready");
            Ok(None)
        }
        Err(err) => Err(err),
    }
}
