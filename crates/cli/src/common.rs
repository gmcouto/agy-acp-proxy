//! Shared CLI helpers for `$HOME`-independent `<data_dir>` resolution, daemon IPC
//! connections, and explicit exit-code error propagation.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agy_proxy_core::{
    IpcClientRole, IpcRequest, IpcResponse, normalize_path_best_effort, resolve_data_dir,
};
use agy_proxy_ipc::{
    ConnectedDaemon, IpcClient, IpcClientConfig, RuntimePaths, ensure_daemon_connected,
    is_daemon_lock_held, read_daemon_info,
};
use anyhow::Context as _;

/// Standard IPC request timeout for fast queries/mutations.
pub const DEFAULT_CLI_IPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Extended IPC request timeout for potentially slow `agy` background operations (`refresh-models`,
/// `refresh-quota`, `refresh-auth` drain, `doctor`).
pub const LONG_CLI_IPC_TIMEOUT: Duration = Duration::from_secs(180);

const DAEMON_INFO_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const DAEMON_INFO_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Error carrying a specific process exit code and exact `stderr` message.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct CliExitError {
    /// Exit status code to return from `main`.
    pub code: u8,
    /// Message printed to `stderr` (or empty if already printed).
    pub message: String,
    /// Whether `main` should prepend `"Error: "` before `message`.
    pub prefix_error: bool,
}

impl CliExitError {
    /// Constructs an exit error with an explicit exit code and pre-formatted `stderr` message.
    pub fn exact(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            prefix_error: false,
        }
    }

    /// Constructs an exit error whose output was already emitted to `stdout`/`stderr`.
    pub fn silent(code: u8) -> Self {
        Self {
            code,
            message: String::new(),
            prefix_error: false,
        }
    }
}

/// Resolves `<data_dir>` explicitly when `--data-dir` was supplied, or `$HOME`-independently via
/// `AGY_ACP_PROXY_DATA_DIR`, `.agy-acp-proxy-data-dir` sidecar, or platform default.
///
/// Never calls `std::env::set_var`.
pub fn resolve_effective_data_dir(explicit: Option<&Path>) -> anyhow::Result<PathBuf> {
    match explicit {
        Some(path) => normalize_path_best_effort(path)
            .with_context(|| format!("failed to normalize --data-dir '{}'", path.display())),
        None => resolve_data_dir().context("failed to resolve proxy data directory"),
    }
}

/// Connects to the daemon for `data_dir`, auto-starting a detached daemon (`Stdio::null()`) when
/// none is currently running.
pub async fn connect_or_start_daemon(
    data_dir: &Path,
    role: IpcClientRole,
    port_override: Option<u16>,
) -> anyhow::Result<ConnectedDaemon> {
    connect_or_start_daemon_with_web_ui(data_dir, role, port_override, None).await
}

/// Connects to the daemon for `data_dir`, auto-starting a detached daemon (`Stdio::null()`) with
/// optional Web UI port/host overrides when none is currently running.
pub async fn connect_or_start_daemon_with_web_ui(
    data_dir: &Path,
    role: IpcClientRole,
    port_override: Option<u16>,
    host_override: Option<&str>,
) -> anyhow::Result<ConnectedDaemon> {
    let runtime_paths = RuntimePaths::resolve(data_dir).with_context(|| {
        format!(
            "failed to resolve runtime IPC paths for '{}'",
            data_dir.display()
        )
    })?;
    let exe_path =
        std::env::current_exe().context("failed to determine current executable path")?;

    let mut spawn_args = vec![
        OsString::from("daemon"),
        OsString::from("start"),
        OsString::from("--data-dir"),
        runtime_paths.data_dir.as_os_str().to_os_string(),
    ];
    if let Some(port) = port_override {
        spawn_args.push(OsString::from("--port"));
        spawn_args.push(OsString::from(port.to_string()));
    }
    if let Some(host) = host_override {
        spawn_args.push(OsString::from("--host"));
        spawn_args.push(OsString::from(host));
    }

    ensure_daemon_connected(
        &runtime_paths,
        &exe_path,
        &spawn_args,
        role,
        std::process::id(),
    )
    .await
    .map_err(anyhow::Error::from)
}

/// Connects to an already-running daemon without auto-starting a new daemon process.
pub async fn try_connect_running_daemon(
    runtime_paths: &RuntimePaths,
    role: IpcClientRole,
) -> anyhow::Result<Option<ConnectedDaemon>> {
    if !is_daemon_lock_held(runtime_paths)? {
        return Ok(None);
    }

    let deadline = tokio::time::Instant::now() + DAEMON_INFO_WAIT_TIMEOUT;
    let info = loop {
        if let Some(discovery) = read_daemon_info(runtime_paths)? {
            break discovery;
        }
        if !is_daemon_lock_held(runtime_paths)? || tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(DAEMON_INFO_POLL_INTERVAL).await;
    };

    let mut cfg = IpcClientConfig::new(role);
    cfg.request_timeout = LONG_CLI_IPC_TIMEOUT;
    let client = IpcClient::connect(&info, cfg).await?;
    Ok(Some(ConnectedDaemon {
        client,
        discovery: info,
    }))
}

/// Sends an [`IpcRequest`] with `timeout` and translates [`IpcResponse::Error`] into an `Err`.
pub async fn send_ipc(
    client: &IpcClient,
    request: IpcRequest,
    timeout: Duration,
) -> anyhow::Result<IpcResponse> {
    let resp = client.request_with_timeout(request, timeout).await?;
    match resp {
        IpcResponse::Error { code, message, .. } => {
            anyhow::bail!("daemon error ({code:?}): {message}");
        }
        other => Ok(other),
    }
}
