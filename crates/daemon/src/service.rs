//! Daemon lifecycle orchestration: `daemon.lock` acquisition, SQLite writer startup,
//! Web UI + IPC server startup, `daemon.json` publishing, and clean shutdown.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agy_proxy_core::{
    APP_NAME, ControlPlane, DaemonDiscoveryInfo, IPC_PROTOCOL_VERSION, PROXY_BINARY_VERSION,
    WebUiBindMode, current_executable_fingerprint, tmp_root,
};
use agy_proxy_ipc::{
    DaemonLockGuard, IpcServer, IpcServerConfig, RuntimePaths, generate_auth_token,
};
use agy_proxy_quota::SchedulerConfig;
use agy_proxy_runtime::{
    default_t3_state_dir, default_user_gemini_dir, ensure_canonical_shared_root,
    ensure_shim_refreshed, sweep_orphan_temp_dirs,
};
use agy_proxy_storage::StorageHandle;
use agy_proxy_web_ui::{WebUiConfig, WebUiServer};
use chrono::Utc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::background::spawn_quota_scheduler;
use crate::control::prune_missing_sessions_from_disk;
use crate::error::{DaemonError, DaemonResult};
use crate::flows::{cancel_all_active_flows, sync_drop_in_sentinel};
use crate::ipc_handler::DaemonIpcHandler;
use crate::state::{ActiveWebUi, DaemonState, DaemonStateInit, spawn_web_ui_task};

const DEFAULT_LEASE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_SCHEDULER_TICK_INTERVAL: Duration = Duration::from_secs(5);
const SHUTDOWN_SUBTASK_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration options for starting [`DaemonService`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Root proxy data directory (`AGY_ACP_PROXY_DATA_DIR`, sidecar, or OS default).
    pub data_dir: PathBuf,
    /// Optional override for the embedded Web UI bind host (`127.0.0.1`, `tailscale`, `auto`,
    /// `0.0.0.0`, or an IP address). Defaults to `DaemonSettings.web_ui_host` (`127.0.0.1`).
    pub web_ui_host_override: Option<String>,
    /// Optional override for the embedded Web UI TCP port (`0` selects ephemeral port).
    pub web_ui_port_override: Option<u16>,
    /// Allow falling back to port `0` if `preferred_port` is already in use.
    pub allow_web_ui_port_fallback: bool,
    /// Whether to start the embedded Web UI server.
    pub enable_web_ui: bool,
    /// Whether to start the background tiered quota scheduler loop.
    pub enable_quota_scheduler: bool,
    /// Base scheduler cadence parameters (overlayed dynamically with persisted settings).
    pub scheduler_config: SchedulerConfig,
    /// Interval between background quota scheduler ticks.
    pub scheduler_tick_interval: Duration,
    /// Bounded timeout awaiting `EvictAccountLease` drain on `delete_account` / `refresh_auth`.
    pub lease_drain_timeout: Duration,
    /// Optional override for T3 Code's state directory.
    pub t3_state_dir: Option<PathBuf>,
    /// Optional override for the user's `~/.gemini` skills/config directory.
    pub user_gemini_dir: Option<PathBuf>,
    /// Inherited environment snapshot used when discovering or spawning upstream `agy`.
    /// When `None`, captured once from `std::env::vars_os()`.
    pub base_env: Option<Vec<(String, String)>>,
}

impl DaemonConfig {
    /// Creates a [`DaemonConfig`] anchored at `data_dir` with production defaults.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            web_ui_host_override: None,
            web_ui_port_override: None,
            allow_web_ui_port_fallback: true,
            enable_web_ui: true,
            enable_quota_scheduler: true,
            scheduler_config: SchedulerConfig::default(),
            scheduler_tick_interval: DEFAULT_SCHEDULER_TICK_INTERVAL,
            lease_drain_timeout: DEFAULT_LEASE_DRAIN_TIMEOUT,
            t3_state_dir: None,
            user_gemini_dir: None,
            base_env: None,
        }
    }
}

/// Lifecycle entry point for `agy-proxy-daemon`.
#[derive(Debug, Default)]
pub struct DaemonService;

/// Running daemon handle providing access to discovery metadata, shared state, and shutdown.
#[derive(Debug)]
pub struct DaemonHandle {
    discovery: DaemonDiscoveryInfo,
    runtime_paths: RuntimePaths,
    state: Arc<DaemonState>,
    shutdown_token: CancellationToken,
    coordinator: JoinHandle<DaemonResult<()>>,
}

impl DaemonHandle {
    /// Returns published `daemon.json` discovery metadata (redacts `auth_token` in `Debug`).
    pub fn discovery(&self) -> &DaemonDiscoveryInfo {
        &self.discovery
    }

    /// Returns resolved local IPC runtime paths.
    pub fn runtime_paths(&self) -> &RuntimePaths {
        &self.runtime_paths
    }

    /// Returns shared [`DaemonState`].
    pub fn state(&self) -> &Arc<DaemonState> {
        &self.state
    }

    /// Returns a [`ControlPlane`] trait object backed by this running daemon.
    pub fn control_plane(&self) -> Arc<dyn ControlPlane> {
        Arc::clone(&self.state) as Arc<dyn ControlPlane>
    }

    /// Signals graceful shutdown without awaiting completion.
    pub fn shutdown(&self) {
        self.shutdown_token.cancel();
    }

    /// Signals graceful shutdown and awaits complete teardown (servers stopped, SQLite flushed,
    /// `daemon.json` / `daemon.sock` removed, and `daemon.lock` released).
    pub async fn shutdown_and_wait(self) -> DaemonResult<()> {
        self.shutdown_token.cancel();
        self.wait().await
    }

    /// Awaits natural termination (triggered via `IpcRequest::Shutdown`, signal, or [`Self::shutdown`]).
    pub async fn wait(self) -> DaemonResult<()> {
        self.coordinator
            .await
            .map_err(|err| DaemonError::Internal(format!("daemon coordinator panicked: {err}")))?
    }
}

impl DaemonService {
    /// Starts the daemon: acquires `daemon.lock`, cleans stale IPC/temp artifacts, opens the
    /// single-writer SQLite database, binds Web UI and IPC servers, publishes `daemon.json`, and
    /// launches the tiered quota scheduler.
    pub async fn start(config: DaemonConfig) -> DaemonResult<DaemonHandle> {
        let runtime_paths = RuntimePaths::resolve(&config.data_dir)?;
        runtime_paths.ensure_runtime_dir()?;

        let lock_guard = DaemonLockGuard::acquire(&runtime_paths)?;
        lock_guard.cleanup_stale_artifacts(&runtime_paths)?;

        // Clean stale temporary PyInstaller unpack directories before starting servers.
        let tmp_base = tmp_root(&runtime_paths.data_dir);
        let _ = tokio::task::spawn_blocking(move || sweep_orphan_temp_dirs(&tmp_base)).await;

        let db_path = runtime_paths.data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await?;
        let settings = storage.get_settings(&runtime_paths.data_dir).await?;

        let shared_root = settings.canonical_shared_root.clone();
        tokio::task::spawn_blocking(move || ensure_canonical_shared_root(&shared_root))
            .await
            .map_err(|err| DaemonError::Internal(format!("shared root setup panicked: {err}")))??;

        let shutdown_token = CancellationToken::new();
        let base_env = config.base_env.unwrap_or_else(capture_process_env);
        let t3_state_dir = config.t3_state_dir.or_else(default_t3_state_dir);
        let user_gemini_dir = config.user_gemini_dir.or_else(default_user_gemini_dir);

        let state = DaemonState::new_arc(DaemonStateInit {
            runtime_paths: runtime_paths.clone(),
            storage,
            settings: settings.clone(),
            scheduler_config: config.scheduler_config,
            shutdown_token: shutdown_token.clone(),
            t3_state_dir,
            user_gemini_dir,
            base_env,
            lease_drain_timeout: config.lease_drain_timeout,
            scheduler_tick_interval: config.scheduler_tick_interval,
            enable_web_ui: config.enable_web_ui,
            allow_web_ui_port_fallback: config.allow_web_ui_port_fallback,
        });

        // Prune stale session DB references, backfill cached metadata without spawning agy,
        // & sync T3 Drop-In sentinel best-effort.
        let _ = prune_missing_sessions_from_disk(&state).await;
        crate::background::backfill_account_metadata_from_local_state(&state).await;
        if let Err(err) = sync_drop_in_sentinel(&state).await {
            tracing::warn!(error = %err, "initial T3 Drop-In sentinel sync reported warning");
        }
        if let Ok(current_exe) = std::env::current_exe() {
            let data_dir_for_shim = state.data_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                ensure_shim_refreshed(&data_dir_for_shim, &current_exe)
            })
            .await;
        }

        let auth_token = generate_auth_token()?;
        let binary_fingerprint = tokio::task::spawn_blocking(current_executable_fingerprint)
            .await
            .ok()
            .flatten();

        let (web_server, web_ui_url) = if config.enable_web_ui {
            let preferred_port = config.web_ui_port_override.unwrap_or(settings.web_ui_port);
            let raw_host = config
                .web_ui_host_override
                .as_deref()
                .unwrap_or(&settings.web_ui_host);
            let bind_mode = WebUiBindMode::parse(raw_host).map_err(DaemonError::InvalidInput)?;
            let control_plane: Arc<dyn ControlPlane> = Arc::clone(&state) as Arc<dyn ControlPlane>;
            let server = WebUiServer::bind(
                control_plane,
                WebUiConfig::new(
                    preferred_port,
                    config.allow_web_ui_port_fallback,
                    auth_token.clone(),
                )
                .with_bind_mode(bind_mode),
            )
            .await?;
            let url = server.base_url();
            *state.web_ui_url.write().await = Some(url.clone());
            (Some(server), url)
        } else {
            (None, String::new())
        };

        let ipc_server = IpcServer::bind_with_config(
            &runtime_paths,
            &lock_guard,
            auth_token.clone(),
            IpcServerConfig {
                binary_fingerprint: binary_fingerprint.clone(),
                ..Default::default()
            },
        )?;
        let ipc_endpoint = ipc_server.endpoint().to_owned();

        let discovery = DaemonDiscoveryInfo {
            protocol_version: IPC_PROTOCOL_VERSION,
            binary_version: PROXY_BINARY_VERSION.to_owned(),
            binary_fingerprint,
            pid: std::process::id(),
            data_dir: runtime_paths.data_dir.clone(),
            data_dir_hash: runtime_paths.data_dir_hash.clone(),
            ipc_endpoint,
            auth_token,
            web_ui_url,
            started_at: Utc::now(),
        };

        lock_guard.write_discovery_info(&runtime_paths, &discovery)?;

        let scheduler_handle = if config.enable_quota_scheduler {
            Some(spawn_quota_scheduler(Arc::clone(&state)))
        } else {
            None
        };

        {
            let mut web_mgr = state.web_ui.lock().await;
            web_mgr.discovery = Some(discovery.clone());
            if let Some(server) = web_server {
                let bind_mode = server.bind_mode().clone();
                let bound_port = server.bound_port();
                let bound_addrs = server.bound_addrs().to_vec();
                let url = server.base_url();
                let stop_token = shutdown_token.child_token();
                let task = spawn_web_ui_task(server, stop_token.clone());
                web_mgr.active = Some(ActiveWebUi {
                    bind_mode,
                    bound_port,
                    bound_addrs,
                    web_ui_url: url,
                    stop_token,
                    task,
                });
            }
        }

        let ipc_handler = Arc::new(DaemonIpcHandler::new(Arc::clone(&state)));
        let ipc_shutdown = shutdown_token.clone();
        let ipc_handle = tokio::spawn(async move {
            ipc_server
                .serve_with_shutdown(ipc_handler, async move { ipc_shutdown.cancelled().await })
                .await
        });

        let coordinator = tokio::spawn(run_daemon_coordinator(CoordinatorArgs {
            state: Arc::clone(&state),
            runtime_paths: runtime_paths.clone(),
            lock_guard,
            shutdown_token: shutdown_token.clone(),
            scheduler_handle,
            ipc_handle,
        }));

        tracing::info!(
            binary = APP_NAME,
            pid = discovery.pid,
            data_dir = %discovery.data_dir.display(),
            ipc_endpoint = %discovery.ipc_endpoint,
            web_ui_url = %discovery.web_ui_url,
            "daemon started successfully"
        );

        Ok(DaemonHandle {
            discovery,
            runtime_paths,
            state,
            shutdown_token,
            coordinator,
        })
    }

    /// Starts [`DaemonService`] and blocks until Ctrl-C, SIGTERM (Unix), or an IPC `Shutdown`
    /// request triggers clean teardown.
    pub async fn run_until_signal(config: DaemonConfig) -> DaemonResult<()> {
        let handle = Self::start(config).await?;
        let token = handle.shutdown_token.clone();
        let signal_task = tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            token.cancel();
        });
        let result = handle.wait().await;
        signal_task.abort();
        result
    }
}

struct CoordinatorArgs {
    state: Arc<DaemonState>,
    runtime_paths: RuntimePaths,
    lock_guard: DaemonLockGuard,
    shutdown_token: CancellationToken,
    scheduler_handle: Option<JoinHandle<()>>,
    ipc_handle: JoinHandle<Result<(), agy_proxy_ipc::IpcError>>,
}

async fn run_daemon_coordinator(mut args: CoordinatorArgs) -> DaemonResult<()> {
    let mut fatal_error: Option<DaemonError> = None;

    tokio::select! {
        _ = args.shutdown_token.cancelled() => {}
        ipc_res = &mut args.ipc_handle => {
            if !args.shutdown_token.is_cancelled() {
                match ipc_res {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => fatal_error = Some(DaemonError::Ipc(err)),
                    Err(err) => fatal_error = Some(DaemonError::Internal(format!("IPC server task panicked: {err}"))),
                }
            }
            args.shutdown_token.cancel();
        }
    }

    // Cancel any active `--login` flows and stop the background scheduler cleanly.
    cancel_all_active_flows(&args.state).await;

    if let Some(sched) = args.scheduler_handle {
        await_with_timeout(sched, SHUTDOWN_SUBTASK_TIMEOUT, "quota scheduler").await;
    }
    if !args.ipc_handle.is_finished() {
        await_with_timeout(args.ipc_handle, SHUTDOWN_SUBTASK_TIMEOUT, "IPC server").await;
    }
    args.state.shutdown_web_ui(SHUTDOWN_SUBTASK_TIMEOUT).await;

    if let Err(err) = args.state.storage.flush().await {
        tracing::warn!(error = %err, "failed to flush SQLite storage on daemon shutdown");
    }

    if let Err(err) = args.lock_guard.cleanup_on_shutdown(&args.runtime_paths) {
        tracing::warn!(error = %err, "failed to clean daemon discovery artifacts on shutdown");
    }
    drop(args.lock_guard);

    match fatal_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn await_with_timeout<T>(mut handle: JoinHandle<T>, timeout: Duration, label: &str) {
    if tokio::time::timeout(timeout, &mut handle).await.is_err() {
        tracing::warn!(
            task = label,
            "timed out waiting for background task shutdown; aborting"
        );
        handle.abort();
        let _ = handle.await;
    }
}

fn capture_process_env() -> Vec<(String, String)> {
    std::env::vars_os()
        .filter_map(|(k, v)| match (k.into_string(), v.into_string()) {
            (Ok(key), Ok(val)) => Some((key, val)),
            _ => None,
        })
        .collect()
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
