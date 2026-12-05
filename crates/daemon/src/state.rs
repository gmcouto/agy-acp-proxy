//! Shared daemon state, dynamic `BackgroundAgySemaphore`, binary resolution cache,
//! IPC connection registry, and event/push fanout helpers.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, UNIX_EPOCH};

use agy_proxy_core::{
    AccountId, ControlPlane, DaemonDiscoveryInfo, DaemonSettings, DrainClientsReport,
    IpcClientRole, IpcPushEvent, LoginFlowState, RemainingClientInfo, UiEvent, WebUiBindMode,
    normalize_path_best_effort, tmp_root,
};
use agy_proxy_ipc::{
    ConnectionId, IpcClientInfo, IpcConnectionSender, RuntimePaths, is_allowed_proxy_exe_path,
    is_process_status_alive, process_start_time_secs, write_daemon_info_atomic,
};
use agy_proxy_quota::{QuotaScheduler, SchedulerConfig};
use agy_proxy_router::DefaultAccountRouter;
use agy_proxy_runtime::{
    DiscoveredAgyBinary, EnvMode, IsolatedTempDir, RuntimeError, VersionProbeOutput,
    build_spawn_env_for_platform, resolve_agy_binary_with_prober,
};
use agy_proxy_storage::StorageHandle;
use agy_proxy_web_ui::{WebUiConfig, WebUiError, WebUiServer, detect_tailscale};
use chrono::{DateTime, Utc};
use tokio::sync::{Notify, OwnedSemaphorePermit, RwLock, Semaphore, broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::{DaemonError, DaemonResult};
use crate::leases::LeaseManager;

const EVENT_CHANNEL_CAPACITY: usize = 512;
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_VERSION_OUTPUT_BYTES: usize = 64 * 1024;
const QUOTA_CANCEL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_TEST_CONCURRENCY: usize = 2;

/// Live IPC client entry tracked by the daemon for push dispatch and active demand sensing.
#[derive(Debug, Clone)]
pub struct ConnectedClient {
    /// Authenticated peer identity (`conn_id`, `client_pid`, `client_role`).
    pub info: IpcClientInfo,
    /// Duplex push sender for sending unsolicited [`IpcPushEvent`] frames.
    pub sender: IpcConnectionSender,
    /// OS process start time (Unix seconds) observed via `sysinfo` when `Hello` completed.
    pub process_start_time_secs: Option<u64>,
}

/// Command dispatched to an active interactive `--login` background task.
#[derive(Debug)]
pub(crate) enum LoginFlowCommand {
    Submit {
        code_or_url: String,
        reply: oneshot::Sender<DaemonResult<LoginFlowState>>,
    },
    Cancel {
        reply: oneshot::Sender<DaemonResult<LoginFlowState>>,
    },
}

/// In-memory active interactive `--login` or `refresh_auth` entry (holding `authorization_url`
/// strictly in memory, never broadcast over SSE).
#[derive(Debug)]
pub(crate) struct ActiveLoginFlow {
    pub state: LoginFlowState,
    pub cmd_tx: Option<mpsc::Sender<LoginFlowCommand>>,
    pub cancel_token: CancellationToken,
    pub done: Arc<Notify>,
    pub active: Arc<AtomicBool>,
}

/// Staged directory allocation for CLI `agy-acp-proxy acp --login`.
#[derive(Debug, Clone)]
pub(crate) struct StagedLoginRecord {
    pub label: String,
    pub email_hint: Option<String>,
    pub notes: Option<String>,
    pub tier: Option<String>,
    pub gemini_home: PathBuf,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedDiscovery {
    pub configured_binary: Option<PathBuf>,
    pub path_env: Option<String>,
    pub binary: DiscoveredAgyBinary,
}

#[derive(Debug)]
pub(crate) struct InFlightProbeEntry {
    token: CancellationToken,
    done: Arc<Notify>,
    active: Arc<AtomicBool>,
}

/// Cancellation-safe RAII guard removing an account's in-flight quota probe registration on drop.
#[derive(Debug)]
pub(crate) struct ProbeRunGuard {
    account_id: AccountId,
    token: CancellationToken,
    done: Arc<Notify>,
    active: Arc<AtomicBool>,
    registry: Arc<Mutex<HashMap<AccountId, InFlightProbeEntry>>>,
}

impl Drop for ProbeRunGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        {
            let mut guard = lock_mutex(&self.registry);
            if let Some(entry) = guard.get(&self.account_id)
                && Arc::ptr_eq(&entry.done, &self.done)
            {
                guard.remove(&self.account_id);
            }
        }
        let _ = &self.token;
        self.done.notify_waiters();
    }
}

#[derive(Debug)]
struct SemaphoreLimitState {
    desired_limit: usize,
    current_permits: usize,
    reducer_active: bool,
}

/// Shared bounded concurrency controller governing all background `agy` invocations (`usage --json`,
/// `refresh_models`, and `InitializeResponse` probing) while respecting live settings updates.
#[derive(Debug, Clone)]
pub struct BackgroundAgySemaphore {
    sem: Arc<Semaphore>,
    state: Arc<Mutex<SemaphoreLimitState>>,
}

impl BackgroundAgySemaphore {
    /// Creates a new [`BackgroundAgySemaphore`] with `initial_limit.max(1)` permits.
    pub fn new(initial_limit: usize) -> Self {
        let cap = initial_limit.max(1);
        Self {
            sem: Arc::new(Semaphore::new(cap)),
            state: Arc::new(Mutex::new(SemaphoreLimitState {
                desired_limit: cap,
                current_permits: cap,
                reducer_active: false,
            })),
        }
    }

    /// Exposes the underlying `Arc<Semaphore>` for sharing with [`QuotaScheduler`].
    pub fn semaphore(&self) -> &Arc<Semaphore> {
        &self.sem
    }

    /// Returns the currently configured concurrency limit.
    pub fn current_limit(&self) -> usize {
        lock_mutex(&self.state).desired_limit
    }

    /// Dynamically updates the semaphore permit count to match `new_limit.max(1)`.
    pub fn resize(&self, new_limit: usize) {
        let target = new_limit.max(1);
        let mut guard = lock_mutex(&self.state);
        guard.desired_limit = target;

        if target > guard.current_permits {
            let delta = target - guard.current_permits;
            self.sem.add_permits(delta);
            guard.current_permits = target;
            return;
        }

        while guard.current_permits > target {
            if let Ok(permit) = self.sem.try_acquire() {
                permit.forget();
                guard.current_permits -= 1;
            } else {
                break;
            }
        }

        if guard.current_permits > target
            && !guard.reducer_active
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            guard.reducer_active = true;
            let sem = Arc::clone(&self.sem);
            let state = Arc::clone(&self.state);
            handle.spawn(async move {
                loop {
                    let need_more = {
                        let st = lock_mutex(&state);
                        st.current_permits > st.desired_limit
                    };
                    if !need_more {
                        let mut st = lock_mutex(&state);
                        st.reducer_active = false;
                        break;
                    }
                    match sem.acquire().await {
                        Ok(permit) => {
                            let mut st = lock_mutex(&state);
                            if st.current_permits > st.desired_limit {
                                permit.forget();
                                st.current_permits -= 1;
                            } else {
                                drop(permit);
                                st.reducer_active = false;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    }

    /// Acquires an owned concurrency permit for executing a background `agy` process.
    pub async fn acquire_owned(&self) -> DaemonResult<OwnedSemaphorePermit> {
        Arc::clone(&self.sem)
            .acquire_owned()
            .await
            .map_err(|_| DaemonError::Internal("background agy semaphore closed".to_owned()))
    }
}

/// Live embedded Web UI listener task managed by [`WebUiManager`] for dynamic rebinding.
#[derive(Debug)]
pub(crate) struct ActiveWebUi {
    pub bind_mode: WebUiBindMode,
    pub bound_port: u16,
    pub bound_addrs: Vec<SocketAddr>,
    pub web_ui_url: String,
    pub stop_token: CancellationToken,
    pub task: JoinHandle<Result<(), WebUiError>>,
}

/// Manages the live embedded Web UI listener lifecycle and supports dynamic host/port rebinding
/// via `IpcRequest::EnsureWebUi` without restarting the daemon or dropping active ACP sessions.
#[derive(Debug)]
pub(crate) struct WebUiManager {
    pub enabled: bool,
    pub allow_port_fallback: bool,
    pub shutting_down: bool,
    pub discovery: Option<DaemonDiscoveryInfo>,
    pub active: Option<ActiveWebUi>,
}

/// Spawns a [`WebUiServer`] task that logs unexpected runtime errors if the server exits
/// before its cancellation token is triggered.
pub(crate) fn spawn_web_ui_task(
    server: WebUiServer,
    stop_token: CancellationToken,
) -> JoinHandle<Result<(), WebUiError>> {
    let stop_for_task = stop_token.clone();
    tokio::spawn(async move {
        let res = server
            .serve_with_shutdown(async move { stop_for_task.cancelled().await })
            .await;
        if let Err(ref err) = res
            && !stop_token.is_cancelled()
        {
            tracing::error!(error = %err, "embedded Web UI server exited unexpectedly");
        }
        res
    })
}

/// Core shared daemon state powering [`ControlPlane`], the duplex IPC server, and background loops.
#[derive(Debug)]
pub struct DaemonState {
    /// Canonical normalized `<data_dir>`.
    pub data_dir: PathBuf,
    /// `$HOME`-independent runtime paths (`daemon.lock`, `daemon.json`, socket/pipe).
    pub runtime_paths: RuntimePaths,
    /// Sole SQLite writer handle (`<data_dir>/proxy.db`).
    pub storage: StorageHandle,
    /// Account selector and union model catalog builder.
    pub router: DefaultAccountRouter,
    /// Connection-scoped session locks, account leases, and failover serialization.
    pub leases: LeaseManager,
    /// Bounded semaphore governing all background `agy` invocations.
    pub background_semaphore: BackgroundAgySemaphore,
    /// Bounded semaphore limiting concurrent `test_proxy` connectivity probes (2 permits).
    pub proxy_test_semaphore: Arc<Semaphore>,
    /// Tiered proactive quota probe tracker & planner.
    pub quota_scheduler: QuotaScheduler,
    /// Base scheduler cadence parameters (overlayed dynamically with `DaemonSettings`).
    pub base_scheduler_config: SchedulerConfig,
    /// Broadcast channel streaming non-secret [`UiEvent`] updates to Web UI SSE clients.
    pub event_tx: broadcast::Sender<UiEvent>,
    /// Live authenticated IPC connections keyed by [`ConnectionId`].
    pub ipc_connections: RwLock<HashMap<ConnectionId, ConnectedClient>>,
    /// Notifier woken whenever an IPC connection unregisters (used by `drain_acp_clients`).
    pub client_disconnect_notify: Notify,
    /// Set to `true` once a shutdown-bound `DrainClients` begins so latecomer `AcpProxy`
    /// connections immediately receive `DrainAndExit`.
    pub draining_for_shutdown: AtomicBool,
    /// Serializes concurrent `drain_acp_clients` calls so two CLI invocations never race into
    /// forced termination.
    pub(crate) drain_lock: tokio::sync::Mutex<()>,
    /// Active interactive Web UI / CLI `--login` flows (holds `authorization_url` in memory only).
    pub(crate) login_flows: tokio::sync::Mutex<HashMap<String, ActiveLoginFlow>>,
    /// Staged `--login` allocations created by `agy-acp-proxy acp --login`.
    pub(crate) staged_logins: tokio::sync::Mutex<HashMap<String, StagedLoginRecord>>,
    /// Currently executing per-account quota probe tokens for targeted cancellation during `refresh_auth`.
    pub(crate) in_flight_quota_probes: Arc<Mutex<HashMap<AccountId, InFlightProbeEntry>>>,
    /// Serializes cold `InitializeResponse` capability probes.
    pub(crate) init_probe_mutex: tokio::sync::Mutex<()>,
    /// Metadata-validated cache of the last resolved upstream `agy` binary.
    pub(crate) cached_binary: tokio::sync::Mutex<Option<CachedDiscovery>>,
    /// Active Web UI base URL (`http://<host>:<port>`, without `#token=`).
    pub web_ui_url: RwLock<Option<String>>,
    /// Managed Web UI listener state supporting dynamic host/port rebinding via IPC.
    pub(crate) web_ui: tokio::sync::Mutex<WebUiManager>,
    /// Root daemon shutdown cancellation token.
    pub shutdown_token: CancellationToken,
    /// Notifier waking the background quota scheduler immediately on pool activity changes.
    pub scheduler_wake: Notify,
    /// Optional T3 Code state directory override (`default_t3_state_dir()` when `None`).
    pub t3_state_dir: Option<PathBuf>,
    /// Optional user `~/.gemini` directory override (`default_user_gemini_dir()` when `None`).
    pub user_gemini_dir: Option<PathBuf>,
    /// Inherited environment snapshot used when discovering or spawning upstream `agy`.
    pub base_env: Vec<(String, String)>,
    /// Bounded timeout waiting for `EvictAccountLease` drain during `delete_account` / `refresh_auth`.
    pub lease_drain_timeout: Duration,
    /// Interval between background quota scheduler ticks.
    pub scheduler_tick_interval: Duration,
    /// Weak self-reference populated when wrapped in `Arc` via [`DaemonState::new_arc`].
    pub(crate) weak_self: Weak<DaemonState>,
}

/// Parameters for constructing [`DaemonState`].
#[derive(Debug, Clone)]
pub(crate) struct DaemonStateInit {
    pub runtime_paths: RuntimePaths,
    pub storage: StorageHandle,
    pub settings: DaemonSettings,
    pub scheduler_config: SchedulerConfig,
    pub shutdown_token: CancellationToken,
    pub t3_state_dir: Option<PathBuf>,
    pub user_gemini_dir: Option<PathBuf>,
    pub base_env: Vec<(String, String)>,
    pub lease_drain_timeout: Duration,
    pub scheduler_tick_interval: Duration,
    pub enable_web_ui: bool,
    pub allow_web_ui_port_fallback: bool,
}

impl DaemonState {
    pub(crate) fn new_arc(init: DaemonStateInit) -> Arc<Self> {
        Arc::new_cyclic(|weak| {
            let mut st = Self::new(init);
            st.weak_self = weak.clone();
            st
        })
    }

    pub(crate) fn upgrade_arc(&self) -> DaemonResult<Arc<Self>> {
        self.weak_self.upgrade().ok_or_else(|| {
            DaemonError::Internal(
                "DaemonState was not initialized via DaemonState::new_arc".to_owned(),
            )
        })
    }

    pub(crate) fn new(init: DaemonStateInit) -> Self {
        let data_dir = init.runtime_paths.data_dir.clone();
        let router = DefaultAccountRouter::new(init.storage.clone(), data_dir.clone());
        let background_semaphore = BackgroundAgySemaphore::new(init.settings.max_concurrent_probes);
        let mut scheduler_cfg = init.scheduler_config.clone();
        scheduler_cfg.max_concurrent_probes = init.settings.max_concurrent_probes.max(1);
        scheduler_cfg.hot_tier_size = init.settings.hot_tier_size.max(1);
        scheduler_cfg.proactive_switch_threshold = init.settings.proactive_switch_threshold;
        let quota_scheduler = QuotaScheduler::with_semaphore(
            Arc::clone(background_semaphore.semaphore()),
            scheduler_cfg.clone(),
        );
        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        Self {
            data_dir,
            runtime_paths: init.runtime_paths,
            storage: init.storage,
            router,
            leases: LeaseManager::new(),
            background_semaphore,
            proxy_test_semaphore: Arc::new(Semaphore::new(PROXY_TEST_CONCURRENCY)),
            quota_scheduler,
            base_scheduler_config: scheduler_cfg,
            event_tx,
            ipc_connections: RwLock::new(HashMap::new()),
            client_disconnect_notify: Notify::new(),
            draining_for_shutdown: AtomicBool::new(false),
            drain_lock: tokio::sync::Mutex::new(()),
            login_flows: tokio::sync::Mutex::new(HashMap::new()),
            staged_logins: tokio::sync::Mutex::new(HashMap::new()),
            in_flight_quota_probes: Arc::new(Mutex::new(HashMap::new())),
            init_probe_mutex: tokio::sync::Mutex::new(()),
            cached_binary: tokio::sync::Mutex::new(None),
            web_ui_url: RwLock::new(None),
            web_ui: tokio::sync::Mutex::new(WebUiManager {
                enabled: init.enable_web_ui,
                allow_port_fallback: init.allow_web_ui_port_fallback,
                shutting_down: false,
                discovery: None,
                active: None,
            }),
            shutdown_token: init.shutdown_token,
            scheduler_wake: Notify::new(),
            t3_state_dir: init.t3_state_dir,
            user_gemini_dir: init.user_gemini_dir,
            base_env: init.base_env,
            lease_drain_timeout: init.lease_drain_timeout,
            scheduler_tick_interval: init.scheduler_tick_interval,
            weak_self: Weak::new(),
        }
    }

    /// Emits a non-secret [`UiEvent`] to any subscribed SSE listeners.
    pub fn emit_event(&self, event: UiEvent) {
        let _ = self.event_tx.send(event);
    }

    /// Wakes the background quota scheduler loop early (e.g., on onboarding or client connect).
    pub fn wake_scheduler(&self) {
        self.scheduler_wake.notify_one();
    }

    /// Registers an authenticated IPC connection.
    pub async fn register_ipc_connection(
        &self,
        client: IpcClientInfo,
        sender: IpcConnectionSender,
    ) {
        let is_proxy = client.client_role == IpcClientRole::AcpProxy;
        let conn_id = client.conn_id;
        let client_pid = client.client_pid;
        let start_time = if is_proxy && client_pid != 0 && client_pid != std::process::id() {
            tokio::task::spawn_blocking(move || process_start_time_secs(client_pid))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let sender_for_latecomer = sender.clone();
        {
            let mut guard = self.ipc_connections.write().await;
            guard.insert(
                conn_id,
                ConnectedClient {
                    info: client,
                    sender,
                    process_start_time_secs: start_time,
                },
            );
        }
        if is_proxy && self.draining_for_shutdown.load(Ordering::Acquire) {
            let _ = sender_for_latecomer.try_send_push(IpcPushEvent::DrainAndExit {
                reason: "daemon shutting down".to_owned(),
                grace_ms: 0,
            });
        }
        if is_proxy {
            self.wake_scheduler();
        }
    }

    /// Unregisters an IPC connection and releases all its connection-scoped locks and leases.
    pub async fn unregister_ipc_connection(&self, conn_id: ConnectionId) {
        {
            let mut guard = self.ipc_connections.write().await;
            guard.remove(&conn_id);
        }
        self.client_disconnect_notify.notify_waiters();
        let report = self.leases.on_disconnect(conn_id);
        if report.released_session_locks > 0 || !report.released_accounts.is_empty() {
            tracing::debug!(
                conn_id = %conn_id,
                released_sessions = report.released_session_locks,
                released_accounts = report.released_accounts.len(),
                "cleaned up connection-scoped locks and leases on IPC disconnect"
            );
            for account_id in report.released_accounts {
                self.emit_event(UiEvent::AccountUpdated { account_id });
            }
            self.emit_overview_if_subscribed().await;
        }
    }

    /// Pushes an unsolicited [`IpcPushEvent`] to all currently connected IPC clients.
    pub async fn push_to_all_clients(&self, event: IpcPushEvent) {
        let senders: Vec<IpcConnectionSender> = {
            let guard = self.ipc_connections.read().await;
            guard.values().map(|c| c.sender.clone()).collect()
        };
        for sender in senders {
            if let Err(err) = sender.send_push(event.clone()).await {
                tracing::debug!(conn_id = %sender.conn_id(), error = %err, "skipping closed IPC push target");
            }
        }
    }

    /// Pushes an unsolicited [`IpcPushEvent`] strictly to connected IPC clients with matching `role`.
    pub async fn push_to_role(&self, role: IpcClientRole, event: IpcPushEvent) {
        let senders: Vec<IpcConnectionSender> = {
            let guard = self.ipc_connections.read().await;
            guard
                .values()
                .filter(|c| c.info.client_role == role)
                .map(|c| c.sender.clone())
                .collect()
        };
        for sender in senders {
            if let Err(err) = sender.send_push(event.clone()).await {
                tracing::debug!(
                    conn_id = %sender.conn_id(),
                    role = ?role,
                    error = %err,
                    "skipping closed IPC push target"
                );
            }
        }
    }

    /// Pushes `EvictAccountLease` to ALL IPC connections currently holding leases on `account_id`.
    pub async fn push_evict_account_lease(&self, account_id: &AccountId, reason: &str) {
        let conn_ids = self.leases.connections_holding_account(account_id);
        if conn_ids.is_empty() {
            return;
        }
        let senders: Vec<IpcConnectionSender> = {
            let guard = self.ipc_connections.read().await;
            conn_ids
                .into_iter()
                .filter_map(|id| guard.get(&id).map(|c| c.sender.clone()))
                .collect()
        };
        let event = IpcPushEvent::EvictAccountLease {
            account_id: account_id.clone(),
            reason: reason.to_owned(),
        };
        for sender in senders {
            if let Err(err) = sender.send_push(event.clone()).await {
                tracing::debug!(
                    conn_id = %sender.conn_id(),
                    account_id = %account_id,
                    error = %err,
                    "failed to push EvictAccountLease to IPC connection"
                );
            }
        }
    }

    /// Broadcasts [`IpcPushEvent::DrainAndExit`] to all connected `AcpProxy` clients and waits up
    /// to `timeout` for each client to close its IPC connection and exit cleanly.
    ///
    /// When `force_kill_after_timeout` is `true` and clients remain after `timeout` (and the
    /// daemon's `shutdown_token` was not externally cancelled), performs a batched, 3-layer
    /// PID-reuse-safe verified termination only on daemon-tracked `AcpProxy` PIDs.
    pub async fn drain_acp_clients(
        &self,
        reason: &str,
        timeout: Duration,
        shutdown_after: bool,
        force_kill_after_timeout: bool,
        caller_pid: u32,
    ) -> DrainClientsReport {
        let _drain_guard = self.drain_lock.lock().await;
        if shutdown_after {
            self.draining_for_shutdown.store(true, Ordering::Release);
        }

        let mut tracked: HashMap<ConnectionId, TrackedDrainTarget> = {
            let guard = self.ipc_connections.read().await;
            guard
                .iter()
                .filter(|(_, c)| c.info.client_role == IpcClientRole::AcpProxy)
                .map(|(conn_id, c)| {
                    (
                        *conn_id,
                        TrackedDrainTarget {
                            conn_id: *conn_id,
                            pid: c.info.client_pid,
                            start_time_secs: c.process_start_time_secs,
                            sender: c.sender.clone(),
                        },
                    )
                })
                .collect()
        };

        if tracked.is_empty() {
            return DrainClientsReport {
                notified_clients: 0,
                drained_clients: 0,
                force_terminated_pids: Vec::new(),
                remaining_clients: Vec::new(),
                timed_out: false,
            };
        }

        let daemon_pid = std::process::id();
        let deadline = tokio::time::Instant::now() + timeout;
        let grace_ms = timeout.as_millis().min(u64::MAX as u128) as u64;
        let drain_event = IpcPushEvent::DrainAndExit {
            reason: reason.to_owned(),
            grace_ms,
        };
        let initial_senders: Vec<IpcConnectionSender> =
            tracked.values().map(|t| t.sender.clone()).collect();
        for sender in initial_senders {
            let send_budget = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(Duration::from_millis(200));
            if send_budget.is_zero() {
                let _ = sender.try_send_push(drain_event.clone());
            } else {
                let _ =
                    tokio::time::timeout(send_budget, sender.send_push(drain_event.clone())).await;
            }
        }

        let mut drained: HashSet<ConnectionId> = HashSet::new();

        loop {
            let disconnect_notified = self.client_disconnect_notify.notified();
            tokio::pin!(disconnect_notified);
            disconnect_notified.as_mut().enable();

            let (connected_now, latecomers): (HashSet<ConnectionId>, Vec<TrackedDrainTarget>) = {
                let guard = self.ipc_connections.read().await;
                let mut connected = HashSet::with_capacity(guard.len());
                let mut new_targets = Vec::new();
                for (conn_id, c) in guard.iter() {
                    connected.insert(*conn_id);
                    if c.info.client_role == IpcClientRole::AcpProxy
                        && !tracked.contains_key(conn_id)
                    {
                        new_targets.push(TrackedDrainTarget {
                            conn_id: *conn_id,
                            pid: c.info.client_pid,
                            start_time_secs: c.process_start_time_secs,
                            sender: c.sender.clone(),
                        });
                    }
                }
                (connected, new_targets)
            };

            for latecomer in latecomers {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let remaining_ms = remaining.as_millis().min(u64::MAX as u128) as u64;
                let event = IpcPushEvent::DrainAndExit {
                    reason: reason.to_owned(),
                    grace_ms: remaining_ms,
                };
                let send_budget = remaining.min(Duration::from_millis(200));
                if send_budget.is_zero() {
                    let _ = latecomer.sender.try_send_push(event);
                } else {
                    let _ =
                        tokio::time::timeout(send_budget, latecomer.sender.send_push(event)).await;
                }
                tracked.insert(latecomer.conn_id, latecomer);
            }

            let mut disconnected_os_check: Vec<(ConnectionId, u32, Option<u64>)> = Vec::new();
            for (conn_id, target) in &tracked {
                if drained.contains(conn_id) || connected_now.contains(conn_id) {
                    continue;
                }
                if target.pid == 0 || target.pid == daemon_pid || target.pid == caller_pid {
                    drained.insert(*conn_id);
                } else {
                    disconnected_os_check.push((*conn_id, target.pid, target.start_time_secs));
                }
            }

            if !disconnected_os_check.is_empty() {
                let exited = tokio::task::spawn_blocking(move || {
                    batch_find_exited_targets(&disconnected_os_check)
                })
                .await
                .unwrap_or_default();
                drained.extend(exited);
            }

            if drained.len() == tracked.len() {
                break;
            }
            if self.shutdown_token.is_cancelled() {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }

            let poll_tick = (now + Duration::from_millis(50)).min(deadline);
            tokio::select! {
                biased;
                _ = self.shutdown_token.cancelled() => break,
                _ = &mut disconnect_notified => {},
                _ = tokio::time::sleep_until(poll_tick) => {},
            }
        }

        let connected_at_end: HashSet<ConnectionId> = {
            let guard = self.ipc_connections.read().await;
            guard.keys().copied().collect()
        };
        let mut remaining: Vec<ForceKillCandidate> = tracked
            .values()
            .filter(|t| !drained.contains(&t.conn_id))
            .map(|t| ForceKillCandidate {
                conn_id: t.conn_id,
                pid: t.pid,
                start_time_secs: t.start_time_secs,
                still_connected: connected_at_end.contains(&t.conn_id),
            })
            .collect();
        remaining.sort_by_key(|t| t.conn_id);

        let notified_clients = tracked.len();
        let mut force_terminated_pids = Vec::new();
        let mut force_terminated_conns = 0usize;

        if !remaining.is_empty() && force_kill_after_timeout && !self.shutdown_token.is_cancelled()
        {
            let candidates = remaining.clone();
            match tokio::task::spawn_blocking(move || {
                let mut backend = SysinfoProcessBackend::new();
                force_terminate_verified_targets_with(
                    &mut backend,
                    candidates,
                    daemon_pid,
                    caller_pid,
                    Duration::from_secs(1),
                    Duration::from_millis(25),
                )
            })
            .await
            {
                Ok(outcome) => {
                    force_terminated_pids = outcome.force_terminated_pids;
                    force_terminated_conns = outcome.force_terminated_conns;
                    remaining = outcome.still_remaining;
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        remaining_clients = remaining.len(),
                        "force-termination blocking task failed; preserving remaining clients"
                    );
                }
            }
        }

        let remaining_clients: Vec<RemainingClientInfo> = remaining
            .into_iter()
            .map(|t| RemainingClientInfo {
                conn_id: t.conn_id.0,
                pid: t.pid,
                start_time_secs: t.start_time_secs,
            })
            .collect();
        let drained_clients = notified_clients
            .saturating_sub(remaining_clients.len())
            .saturating_sub(force_terminated_conns);
        let timed_out = !remaining_clients.is_empty() || !force_terminated_pids.is_empty();

        DrainClientsReport {
            notified_clients,
            drained_clients,
            force_terminated_pids,
            remaining_clients,
            timed_out,
        }
    }

    /// Returns `true` when at least one `agy-acp-proxy acp` IPC client is connected or any lease is active.
    pub async fn has_active_sessions_demand(&self) -> bool {
        if self.leases.has_any_activity() {
            return true;
        }
        let guard = self.ipc_connections.read().await;
        guard
            .values()
            .any(|c| c.info.client_role == IpcClientRole::AcpProxy)
    }

    /// Returns `true` when at least one Web UI SSE subscriber is attached.
    pub fn has_sse_clients(&self) -> bool {
        self.event_tx.receiver_count() > 0
    }

    /// Builds effective [`SchedulerConfig`] reflecting live [`DaemonSettings`].
    pub fn effective_scheduler_config(&self, settings: &DaemonSettings) -> SchedulerConfig {
        let mut cfg = self.base_scheduler_config.clone();
        cfg.max_concurrent_probes = settings.max_concurrent_probes.max(1);
        cfg.hot_tier_size = settings.hot_tier_size.max(1);
        cfg.proactive_switch_threshold = settings.proactive_switch_threshold;
        cfg
    }

    /// Returns the clean `PATH` entry from `base_env` (case-insensitive for Windows).
    pub fn path_env(&self) -> Option<String> {
        self.base_env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.clone())
    }

    /// Resolves the upstream unmodified `agy` binary fresh on disk using `base_env`.
    pub async fn resolve_agy_binary_fresh(
        &self,
        explicit_override: Option<&Path>,
    ) -> DaemonResult<DiscoveredAgyBinary> {
        let settings = self.storage.get_settings(&self.data_dir).await?;
        let configured = explicit_override
            .map(Path::to_path_buf)
            .or_else(|| settings.agy_binary_path.clone());
        let path_env = self.path_env();
        let t3_state = self.t3_state_dir.clone();
        let data_dir = self.data_dir.clone();
        let base_env = self.base_env.clone();
        let current_exe = std::env::current_exe().ok();

        let discovered = tokio::task::spawn_blocking(move || {
            resolve_agy_binary_with_prober(
                configured.as_deref(),
                t3_state.as_deref(),
                &data_dir,
                path_env.as_deref(),
                current_exe.as_deref(),
                |candidate| probe_candidate_version_with_env(candidate, &data_dir, &base_env),
            )
        })
        .await
        .map_err(|err| DaemonError::Internal(format!("binary discovery task panicked: {err}")))??;

        if explicit_override.is_none() {
            let mut cache = self.cached_binary.lock().await;
            *cache = Some(CachedDiscovery {
                configured_binary: settings.agy_binary_path,
                path_env: self.path_env(),
                binary: discovered.clone(),
            });
        }

        Ok(discovered)
    }

    /// Resolves the upstream `agy` binary using metadata-validated in-memory cache when unchanged
    /// (preventing repeated `agy --version` spawns during Web UI overview polling).
    pub async fn resolve_agy_binary_cached(
        &self,
        settings: &DaemonSettings,
    ) -> DaemonResult<DiscoveredAgyBinary> {
        let path_env = self.path_env();
        {
            let cache = self.cached_binary.lock().await;
            if let Some(entry) = cache.as_ref()
                && entry.configured_binary == settings.agy_binary_path
                && entry.path_env == path_env
                && binary_metadata_matches(&entry.binary)
            {
                return Ok(entry.binary.clone());
            }
        }

        self.resolve_agy_binary_fresh(None).await
    }

    /// Registers an active quota probe for `account_id` unless one is already running.
    pub(crate) fn try_begin_quota_probe(
        &self,
        account_id: &AccountId,
    ) -> Option<(CancellationToken, ProbeRunGuard)> {
        let mut guard = lock_mutex(&self.in_flight_quota_probes);
        if guard.contains_key(account_id) {
            return None;
        }
        let token = self.shutdown_token.child_token();
        let done = Arc::new(Notify::new());
        let active = Arc::new(AtomicBool::new(true));
        guard.insert(
            account_id.clone(),
            InFlightProbeEntry {
                token: token.clone(),
                done: Arc::clone(&done),
                active: Arc::clone(&active),
            },
        );
        let run_guard = ProbeRunGuard {
            account_id: account_id.clone(),
            token: token.clone(),
            done,
            active,
            registry: Arc::clone(&self.in_flight_quota_probes),
        };
        Some((token, run_guard))
    }

    /// Waits up to `deadline` for an active quota probe on `account_id` to complete without
    /// cancelling it. Returns `true` if no probe remains active before `deadline`.
    pub(crate) async fn wait_for_in_flight_quota_probe(
        &self,
        account_id: &AccountId,
        deadline: tokio::time::Instant,
    ) -> bool {
        let waiter = {
            let guard = lock_mutex(&self.in_flight_quota_probes);
            guard
                .get(account_id)
                .map(|entry| (Arc::clone(&entry.done), Arc::clone(&entry.active)))
        };

        let Some((done, active)) = waiter else {
            return true;
        };

        while active.load(Ordering::Acquire) {
            let notified = done.notified();
            if !active.load(Ordering::Acquire) {
                break;
            }
            tokio::pin!(notified);
            tokio::select! {
                biased;
                _ = self.shutdown_token.cancelled() => return false,
                res = tokio::time::timeout_at(deadline, notified) => {
                    if res.is_err() {
                        return !active.load(Ordering::Acquire);
                    }
                }
            }
        }
        true
    }

    /// Cancels any active quota probe on `account_id` and waits for its RAII cleanup (`UsageTokenGuard`
    /// and `ManagedAgyProcess`) to finish before returning.
    pub async fn cancel_in_flight_quota_probe(&self, account_id: &AccountId) {
        let waiter = {
            let guard = lock_mutex(&self.in_flight_quota_probes);
            guard.get(account_id).map(|entry| {
                entry.token.cancel();
                (Arc::clone(&entry.done), Arc::clone(&entry.active))
            })
        };

        let Some((done, active)) = waiter else {
            return;
        };

        let deadline = tokio::time::Instant::now() + QUOTA_CANCEL_WAIT_TIMEOUT;
        while active.load(Ordering::Acquire) {
            let notified = done.notified();
            if !active.load(Ordering::Acquire) {
                break;
            }
            tokio::pin!(notified);
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                tracing::warn!(
                    account_id = %account_id,
                    "timed out waiting for cancelled quota probe cleanup"
                );
                break;
            }
        }
    }

    /// Computes normalized account home directory `<data_dir>/accounts/<short_id>`.
    pub fn account_home_for(&self, account_id: &AccountId) -> PathBuf {
        let raw = agy_proxy_core::account_home_dir(&self.data_dir, account_id);
        normalize_path_best_effort(&raw).unwrap_or(raw)
    }

    /// Broadcasts `UiEvent::OverviewUpdated` only when SSE listeners are active.
    pub(crate) async fn emit_overview_if_subscribed(&self) {
        if self.event_tx.receiver_count() == 0 {
            return;
        }
        if let Ok(overview) = crate::control::build_overview(self).await {
            self.emit_event(UiEvent::OverviewUpdated(overview));
        }
    }

    /// Ensures the embedded Web UI is listening with the requested bind host and/or port,
    /// dynamically rebinding the listener without restarting the daemon or dropping active ACP
    /// sessions.
    pub async fn ensure_web_ui(
        &self,
        bind_host: Option<&str>,
        port: Option<u16>,
    ) -> DaemonResult<(String, Vec<String>)> {
        let mut mgr = self.web_ui.lock().await;
        if mgr.shutting_down || self.shutdown_token.is_cancelled() {
            return Err(DaemonError::InvalidInput(
                "daemon is shutting down; cannot rebind Web UI".to_owned(),
            ));
        }
        if !mgr.enabled {
            return Err(DaemonError::InvalidInput(
                "embedded Web UI server is disabled on this daemon".to_owned(),
            ));
        }

        let target_mode = match bind_host {
            Some(raw) => WebUiBindMode::parse(raw).map_err(DaemonError::InvalidInput)?,
            None => match mgr.active.as_ref() {
                Some(active) => active.bind_mode.clone(),
                None => {
                    let settings = self.storage.get_settings(&self.data_dir).await?;
                    WebUiBindMode::parse(&settings.web_ui_host)
                        .map_err(DaemonError::InvalidInput)?
                }
            },
        };

        let (target_port, target_fallback) = match port {
            Some(explicit_port) => (explicit_port, false),
            None => match mgr.active.as_ref() {
                Some(active) => (active.bound_port, mgr.allow_port_fallback),
                None => {
                    let settings = self.storage.get_settings(&self.data_dir).await?;
                    (settings.web_ui_port, mgr.allow_port_fallback)
                }
            },
        };

        // Pre-probe Tailscale before tearing down a healthy existing listener so an absent
        // Tailscale interface fails fast without disrupting active Web UI/SSE clients, and so
        // explicit `--host auto` / `--host tailscale` detects newly-started Tailscale interfaces.
        let probed_tailscale = if matches!(target_mode, WebUiBindMode::Tailscale)
            || (bind_host.is_some() && matches!(target_mode, WebUiBindMode::Auto))
        {
            detect_tailscale().await
        } else {
            None
        };
        if matches!(target_mode, WebUiBindMode::Tailscale) && probed_tailscale.is_none() {
            return Err(DaemonError::WebUi(WebUiError::TailscaleNotDetected));
        }

        let tailscale_ip_matches_active = |active: &ActiveWebUi| -> bool {
            match (&target_mode, &probed_tailscale) {
                (WebUiBindMode::Tailscale, Some(ts)) => active
                    .bound_addrs
                    .iter()
                    .any(|addr| addr.ip() == std::net::IpAddr::V4(ts.ipv4)),
                (WebUiBindMode::Auto, Some(ts)) if bind_host.is_some() => active
                    .bound_addrs
                    .iter()
                    .any(|addr| addr.ip() == std::net::IpAddr::V4(ts.ipv4)),
                (WebUiBindMode::Auto, None) if bind_host.is_some() => active
                    .bound_addrs
                    .iter()
                    .all(|addr| addr.ip().is_loopback()),
                _ => true,
            }
        };

        if let Some(active) = mgr.active.as_ref()
            && !active.task.is_finished()
            && active.bind_mode == target_mode
            && (port.is_none() || port == Some(0) || port == Some(active.bound_port))
            && tailscale_ip_matches_active(active)
        {
            return Ok((
                active.web_ui_url.clone(),
                active.bound_addrs.iter().map(ToString::to_string).collect(),
            ));
        }

        let self_arc = self.upgrade_arc()?;
        let auth_token = mgr
            .discovery
            .as_ref()
            .map(|d| d.auth_token.clone())
            .ok_or_else(|| {
                DaemonError::Internal("daemon discovery metadata not initialized".to_owned())
            })?;

        let previous = mgr.active.take();
        let rollback_cfg = previous
            .as_ref()
            .map(|prev| (prev.bind_mode.clone(), prev.bound_port));

        if let Some(mut old) = previous {
            old.stop_token.cancel();
            if tokio::time::timeout(Duration::from_secs(5), &mut old.task)
                .await
                .is_err()
            {
                old.task.abort();
                let _ = old.task.await;
            }
        }

        if mgr.shutting_down || self.shutdown_token.is_cancelled() {
            return Err(DaemonError::InvalidInput(
                "daemon is shutting down; aborted Web UI rebind".to_owned(),
            ));
        }

        let control_plane: Arc<dyn ControlPlane> = Arc::clone(&self_arc) as Arc<dyn ControlPlane>;
        let web_config = WebUiConfig::new(target_port, target_fallback, auth_token.clone())
            .with_bind_mode(target_mode.clone());

        let server = match WebUiServer::bind(Arc::clone(&control_plane), web_config).await {
            Ok(server) => server,
            Err(err) => {
                let mut restored_ok = false;
                if !mgr.shutting_down
                    && !self.shutdown_token.is_cancelled()
                    && let Some((prev_mode, prev_port)) = rollback_cfg
                {
                    let restore_cfg = WebUiConfig::new(prev_port, true, auth_token)
                        .with_bind_mode(prev_mode.clone());
                    if let Ok(restored) = WebUiServer::bind(control_plane, restore_cfg).await {
                        let restored_url = restored.base_url();
                        let restored_port = restored.bound_port();
                        let restored_addrs = restored.bound_addrs().to_vec();
                        let stop_token = self.shutdown_token.child_token();
                        let task = spawn_web_ui_task(restored, stop_token.clone());
                        mgr.active = Some(ActiveWebUi {
                            bind_mode: prev_mode,
                            bound_port: restored_port,
                            bound_addrs: restored_addrs,
                            web_ui_url: restored_url.clone(),
                            stop_token,
                            task,
                        });
                        *self.web_ui_url.write().await = Some(restored_url.clone());
                        if let Some(discovery) = mgr.discovery.as_mut() {
                            discovery.web_ui_url = restored_url;
                            let _ = write_daemon_info_atomic(&self.runtime_paths, discovery);
                        }
                        restored_ok = true;
                    }
                }
                if !restored_ok {
                    *self.web_ui_url.write().await = None;
                    let shutting_down = mgr.shutting_down;
                    if let Some(discovery) = mgr.discovery.as_mut() {
                        discovery.web_ui_url.clear();
                        if !shutting_down
                            && !self.shutdown_token.is_cancelled()
                            && let Err(write_err) =
                                write_daemon_info_atomic(&self.runtime_paths, discovery)
                        {
                            tracing::warn!(
                                error = %write_err,
                                "failed to clear stale web_ui_url in daemon.json after bind failure"
                            );
                        }
                    }
                }
                return Err(DaemonError::WebUi(err));
            }
        };

        if mgr.shutting_down || self.shutdown_token.is_cancelled() {
            return Err(DaemonError::InvalidInput(
                "daemon is shutting down; aborted Web UI rebind".to_owned(),
            ));
        }

        let new_url = server.base_url();
        let new_port = server.bound_port();
        let new_addrs = server.bound_addrs().to_vec();
        let stop_token = self.shutdown_token.child_token();
        let task = spawn_web_ui_task(server, stop_token.clone());

        let bound_addr_strings: Vec<String> = new_addrs.iter().map(ToString::to_string).collect();
        // Register the live task in `mgr.active` BEFORE updating `daemon.json` so a discovery
        // write failure can never leak the bound listener or leave `mgr.active` empty.
        mgr.active = Some(ActiveWebUi {
            bind_mode: target_mode,
            bound_port: new_port,
            bound_addrs: new_addrs,
            web_ui_url: new_url.clone(),
            stop_token,
            task,
        });
        *self.web_ui_url.write().await = Some(new_url.clone());

        if let Some(discovery) = mgr.discovery.as_mut() {
            discovery.web_ui_url = new_url.clone();
            write_daemon_info_atomic(&self.runtime_paths, discovery)?;
        }

        tracing::info!(
            web_ui_url = %new_url,
            bound_addrs = ?bound_addr_strings,
            "dynamically rebound embedded Web UI listener"
        );

        Ok((new_url, bound_addr_strings))
    }

    /// Gracefully stops the active Web UI listener task during daemon teardown and blocks any
    /// subsequent dynamic rebinds.
    pub(crate) async fn shutdown_web_ui(&self, timeout: Duration) {
        let active = {
            let mut mgr = self.web_ui.lock().await;
            mgr.shutting_down = true;
            mgr.active.take()
        };
        if let Some(mut running) = active {
            running.stop_token.cancel();
            if tokio::time::timeout(timeout, &mut running.task)
                .await
                .is_err()
            {
                tracing::warn!("timed out waiting for Web UI server shutdown; aborting");
                running.task.abort();
                let _ = running.task.await;
            }
        }
    }
}

fn binary_metadata_matches(bin: &DiscoveredAgyBinary) -> bool {
    let Ok(meta) = fs::metadata(&bin.canonical_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != bin.size_bytes {
        return false;
    }
    let modified_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    modified_ms == bin.modified_unix_ms
}

fn probe_candidate_version_with_env(
    candidate: &Path,
    data_dir: &Path,
    base_env: &[(String, String)],
) -> Result<VersionProbeOutput, RuntimeError> {
    let tmp_base = tmp_root(data_dir);
    let temp = IsolatedTempDir::create(&tmp_base)?;
    let env = build_spawn_env_for_platform(
        base_env.iter().cloned(),
        EnvMode::VersionProbe {
            temp_dir: temp.path(),
        },
        None,
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let mut cmd = Command::new(candidate);
    cmd.arg("--version")
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|source| RuntimeError::SpawnFailed {
        program: candidate.to_path_buf(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || read_bounded_pipe(stdout_pipe));
    let stderr_thread = std::thread::spawn(move || read_bounded_pipe(stderr_pipe));

    let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RuntimeError::InvalidExecutable {
                        path: candidate.to_path_buf(),
                        reason: "`--version` probe timed out".to_owned(),
                    });
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RuntimeError::ProcessControl {
                    operation: "try_wait version probe",
                    source: err,
                });
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Ok(VersionProbeOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

fn read_bounded_pipe<R: std::io::Read>(pipe: Option<R>) -> String {
    let Some(pipe) = pipe else {
        return String::new();
    };
    let mut limited = pipe.take(MAX_VERSION_OUTPUT_BYTES as u64);
    let mut buf = Vec::new();
    let _ = limited.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

pub(crate) fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, Clone)]
struct TrackedDrainTarget {
    conn_id: ConnectionId,
    pid: u32,
    start_time_secs: Option<u64>,
    sender: IpcConnectionSender,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForceKillCandidate {
    conn_id: ConnectionId,
    pid: u32,
    start_time_secs: Option<u64>,
    still_connected: bool,
}

#[derive(Debug, Clone)]
struct ForceTerminateOutcome {
    force_terminated_pids: Vec<u32>,
    force_terminated_conns: usize,
    still_remaining: Vec<ForceKillCandidate>,
}

/// Checks a batch of disconnected tracked clients in a single `sysinfo::System` refresh and
/// returns the `ConnectionId`s whose OS processes have already exited (missing, `Zombie`/`Dead`,
/// or `start_time()` mismatch).
fn batch_find_exited_targets(targets: &[(ConnectionId, u32, Option<u64>)]) -> Vec<ConnectionId> {
    let sys_pids: Vec<sysinfo::Pid> = targets
        .iter()
        .map(|(_, pid, _)| sysinfo::Pid::from_u32(*pid))
        .collect();
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&sys_pids),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );

    let mut exited = Vec::new();
    for (conn_id, pid, expected_start) in targets {
        let sys_pid = sysinfo::Pid::from_u32(*pid);
        let still_alive = match system.process(sys_pid) {
            Some(proc) if is_process_status_alive(proc.status()) => match expected_start {
                Some(expected) => proc.start_time() == *expected,
                None => true,
            },
            _ => false,
        };
        if !still_alive {
            exited.push(*conn_id);
        }
    }
    exited
}

#[derive(Debug, Clone)]
struct ProcessProbeSnapshot {
    status: sysinfo::ProcessStatus,
    start_time: u64,
    exe: Option<PathBuf>,
}

trait ProcessControlBackend {
    fn refresh(&mut self, pids: &[u32], include_exe: bool);
    fn probe(&self, pid: u32) -> Option<ProcessProbeSnapshot>;
    fn send_term(&mut self, pid: u32) -> bool;
    #[cfg(unix)]
    fn send_kill(&mut self, pid: u32) -> bool;
    fn sleep(&mut self, duration: Duration);
}

struct SysinfoProcessBackend {
    system: sysinfo::System,
}

impl SysinfoProcessBackend {
    fn new() -> Self {
        Self {
            system: sysinfo::System::new(),
        }
    }
}

impl ProcessControlBackend for SysinfoProcessBackend {
    fn refresh(&mut self, pids: &[u32], include_exe: bool) {
        let sys_pids: Vec<sysinfo::Pid> = pids
            .iter()
            .copied()
            .filter(|&p| p != 0)
            .map(sysinfo::Pid::from_u32)
            .collect();
        let kind = if include_exe {
            sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always)
        } else {
            sysinfo::ProcessRefreshKind::nothing()
        };
        self.system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&sys_pids),
            true,
            kind,
        );
    }

    fn probe(&self, pid: u32) -> Option<ProcessProbeSnapshot> {
        let proc = self.system.process(sysinfo::Pid::from_u32(pid))?;
        Some(ProcessProbeSnapshot {
            status: proc.status(),
            start_time: proc.start_time(),
            exe: proc.exe().map(Path::to_path_buf),
        })
    }

    fn send_term(&mut self, pid: u32) -> bool {
        let Some(proc) = self.system.process(sysinfo::Pid::from_u32(pid)) else {
            return false;
        };
        #[cfg(unix)]
        {
            proc.kill_with(sysinfo::Signal::Term).unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            proc.kill()
        }
    }

    #[cfg(unix)]
    fn send_kill(&mut self, pid: u32) -> bool {
        let Some(proc) = self.system.process(sysinfo::Pid::from_u32(pid)) else {
            return false;
        };
        proc.kill_with(sysinfo::Signal::Kill).unwrap_or(false)
    }

    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Batched 3-layer PID-reuse-safe termination for remaining daemon-tracked `AcpProxy` targets.
///
/// - **Phase 0:** Batch-refreshes with `exe`, drops already-exited/zombie targets as cleanly
///   drained, and filters remaining targets through Layers 1–3 (`pid` bounds, exact
///   `start_time_secs` match, and fail-closed `proc.exe()` basename match).
/// - **Phase A:** Sends termination signal (`SIGTERM` on Unix, `TerminateProcess` on Windows)
///   to all verified targets in one batch.
/// - **Phase B:** Collectively polls all verified targets until exited or `phase_timeout`.
/// - **Phase C (Unix only):** Sends `SIGKILL` to verified survivors and polls collectively up to
///   `phase_timeout`.
fn force_terminate_verified_targets_with<B: ProcessControlBackend>(
    backend: &mut B,
    remaining: Vec<ForceKillCandidate>,
    daemon_pid: u32,
    caller_pid: u32,
    phase_timeout: Duration,
    poll_interval: Duration,
) -> ForceTerminateOutcome {
    let candidate_pids: Vec<u32> = remaining.iter().map(|t| t.pid).collect();
    backend.refresh(&candidate_pids, true);

    let mut still_remaining = Vec::new();
    let mut verified: Vec<ForceKillCandidate> = Vec::new();

    for target in remaining {
        // Layer 1 (PID 0): `SysinfoProcessBackend::refresh` skips PID 0, so preserve any
        // still-connected client with `pid == 0` in `still_remaining` before probing; never
        // drop it as cleanly exited or signal it.
        if target.pid == 0 {
            still_remaining.push(target);
            continue;
        }

        let Some(snap) = backend.probe(target.pid) else {
            if target.still_connected {
                // Active IPC connection whose PID cannot be probed (e.g., cross-namespace or
                // mismatched PID): never count it as cleanly drained.
                still_remaining.push(target);
            }
            // Otherwise the disconnected process already exited cleanly right at deadline.
            continue;
        };
        if !is_process_status_alive(snap.status) {
            // Zombie or Dead process is already exited.
            continue;
        }

        // Layer 1: never target daemon itself or caller CLI.
        if target.pid == daemon_pid || target.pid == caller_pid {
            still_remaining.push(target);
            continue;
        }
        // Layer 2: exact start_time_secs match required to prevent PID-reuse kills.
        let Some(expected_start) = target.start_time_secs else {
            still_remaining.push(target);
            continue;
        };
        if snap.start_time != expected_start {
            still_remaining.push(target);
            continue;
        }
        // Layer 3 (fail-closed): proc.exe() must resolve and match allowed proxy/shim names.
        let Some(ref exe_path) = snap.exe else {
            still_remaining.push(target);
            continue;
        };
        if !is_allowed_proxy_exe_path(exe_path) {
            still_remaining.push(target);
            continue;
        }

        verified.push(target);
    }

    if verified.is_empty() {
        return ForceTerminateOutcome {
            force_terminated_pids: Vec::new(),
            force_terminated_conns: 0,
            still_remaining,
        };
    }

    let mut terminated_pids_set: HashSet<u32> = HashSet::new();
    let mut terminated_pids = Vec::new();
    let mut terminated_conns = 0usize;

    // Phase A: Re-verify identity immediately before sending each termination signal in a batch.
    let mut signaled_pids: HashSet<u32> = HashSet::new();
    let mut active_verified: Vec<ForceKillCandidate> = Vec::with_capacity(verified.len());
    for target in verified {
        if signaled_pids.contains(&target.pid) {
            active_verified.push(target);
            continue;
        }
        backend.refresh(&[target.pid], true);
        let Some(snap) = backend.probe(target.pid) else {
            if target.still_connected {
                still_remaining.push(target);
            }
            continue;
        };
        if !is_process_status_alive(snap.status) {
            continue;
        }
        let identity_ok = Some(snap.start_time) == target.start_time_secs
            && snap.exe.as_deref().is_some_and(is_allowed_proxy_exe_path);
        if !identity_ok {
            still_remaining.push(target);
            continue;
        }
        signaled_pids.insert(target.pid);
        let _ = backend.send_term(target.pid);
        active_verified.push(target);
    }

    if active_verified.is_empty() {
        still_remaining.sort_by_key(|t| t.conn_id);
        return ForceTerminateOutcome {
            force_terminated_pids: Vec::new(),
            force_terminated_conns: 0,
            still_remaining,
        };
    }

    // Phase B: Collective exit poll.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut survivors = poll_verified_targets_for_exit(
        backend,
        active_verified,
        phase_timeout,
        poll_interval,
        &mut terminated_pids_set,
        &mut terminated_pids,
        &mut terminated_conns,
    );

    // Phase C (Unix only): Batch SIGKILL + collective exit poll for any remaining survivors.
    #[cfg(unix)]
    if !survivors.is_empty() {
        let mut killed_pids: HashSet<u32> = HashSet::new();
        for target in &survivors {
            if killed_pids.insert(target.pid) {
                // Re-verify start_time match from the latest refresh before sending SIGKILL.
                if let Some(snap) = backend.probe(target.pid)
                    && is_process_status_alive(snap.status)
                    && Some(snap.start_time) == target.start_time_secs
                {
                    let _ = backend.send_kill(target.pid);
                }
            }
        }
        survivors = poll_verified_targets_for_exit(
            backend,
            survivors,
            phase_timeout,
            poll_interval,
            &mut terminated_pids_set,
            &mut terminated_pids,
            &mut terminated_conns,
        );
    }

    still_remaining.extend(survivors);
    still_remaining.sort_by_key(|t| t.conn_id);

    ForceTerminateOutcome {
        force_terminated_pids: terminated_pids,
        force_terminated_conns: terminated_conns,
        still_remaining,
    }
}

fn poll_verified_targets_for_exit<B: ProcessControlBackend>(
    backend: &mut B,
    mut active: Vec<ForceKillCandidate>,
    timeout: Duration,
    poll_interval: Duration,
    terminated_pids_set: &mut HashSet<u32>,
    terminated_pids: &mut Vec<u32>,
    terminated_conns: &mut usize,
) -> Vec<ForceKillCandidate> {
    let deadline = Instant::now() + timeout;
    loop {
        let pids: Vec<u32> = active.iter().map(|t| t.pid).collect();
        backend.refresh(&pids, false);

        let mut next_active = Vec::with_capacity(active.len());
        for target in active {
            let still_same_alive = match backend.probe(target.pid) {
                Some(snap) if is_process_status_alive(snap.status) => {
                    Some(snap.start_time) == target.start_time_secs
                }
                _ => false,
            };
            if still_same_alive {
                next_active.push(target);
            } else {
                *terminated_conns += 1;
                if terminated_pids_set.insert(target.pid) {
                    terminated_pids.push(target.pid);
                }
            }
        }
        active = next_active;

        if active.is_empty() || Instant::now() >= deadline {
            break;
        }
        let sleep_dur = poll_interval.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_dur.is_zero() {
            backend.sleep(sleep_dur);
        }
    }
    active
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeProc {
        status: sysinfo::ProcessStatus,
        start_time: u64,
        exe: Option<PathBuf>,
        die_on_term: bool,
        #[cfg(unix)]
        die_on_kill: bool,
        term_count: usize,
        kill_count: usize,
    }

    struct FakeBackend {
        procs: HashMap<u32, FakeProc>,
    }

    impl FakeBackend {
        fn new() -> Self {
            Self {
                procs: HashMap::new(),
            }
        }

        fn insert(&mut self, pid: u32, proc: FakeProc) {
            self.procs.insert(pid, proc);
        }
    }

    impl ProcessControlBackend for FakeBackend {
        fn refresh(&mut self, _pids: &[u32], _include_exe: bool) {}

        fn probe(&self, pid: u32) -> Option<ProcessProbeSnapshot> {
            self.procs.get(&pid).map(|p| ProcessProbeSnapshot {
                status: p.status,
                start_time: p.start_time,
                exe: p.exe.clone(),
            })
        }

        fn send_term(&mut self, pid: u32) -> bool {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.term_count += 1;
                if p.die_on_term {
                    p.status = sysinfo::ProcessStatus::Dead;
                }
                true
            } else {
                false
            }
        }

        #[cfg(unix)]
        fn send_kill(&mut self, pid: u32) -> bool {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.kill_count += 1;
                if p.die_on_kill {
                    p.status = sysinfo::ProcessStatus::Dead;
                }
                true
            } else {
                false
            }
        }

        fn sleep(&mut self, _duration: Duration) {}
    }

    fn candidate(conn_id: u64, pid: u32, start_time_secs: Option<u64>) -> ForceKillCandidate {
        ForceKillCandidate {
            conn_id: ConnectionId(conn_id),
            pid,
            start_time_secs,
            still_connected: false,
        }
    }

    fn connected_candidate(
        conn_id: u64,
        pid: u32,
        start_time_secs: Option<u64>,
    ) -> ForceKillCandidate {
        ForceKillCandidate {
            conn_id: ConnectionId(conn_id),
            pid,
            start_time_secs,
            still_connected: true,
        }
    }

    #[test]
    fn force_terminate_enforces_three_layer_pid_reuse_safety_and_batches_targets() {
        let mut backend = FakeBackend::new();
        let daemon_pid = 1000;
        let caller_pid = 1001;

        // 1. Daemon PID itself -> refused (Layer 1).
        backend.insert(
            daemon_pid,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 100,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 2. Caller CLI PID -> refused (Layer 1).
        backend.insert(
            caller_pid,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 101,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 3. Missing start_time_secs on candidate -> refused (Layer 2).
        backend.insert(
            2001,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 200,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 4. Mismatched start_time_secs (PID reuse!) -> refused (Layer 2).
        backend.insert(
            2002,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 999,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 5. proc.exe() is None (fail-closed!) -> refused (Layer 3).
        backend.insert(
            2003,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 300,
                exe: None,
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 6. Unrelated executable name -> refused (Layer 3).
        backend.insert(
            2004,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 400,
                exe: Some(PathBuf::from("/usr/bin/python3")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 7. Already Zombie -> treated as cleanly exited without killing.
        backend.insert(
            2005,
            FakeProc {
                status: sysinfo::ProcessStatus::Zombie,
                start_time: 500,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        // 8 & 9. Two verified targets (one regular exe, one rename-aside shim) -> batched kill.
        #[cfg(windows)]
        let (verified_exe_1, verified_exe_2) = (
            PathBuf::from(r"C:\Tools\agy-acp-proxy.exe"),
            PathBuf::from(r"C:\data\bin\.agy.exe.old-deadbeef"),
        );
        #[cfg(not(windows))]
        let (verified_exe_1, verified_exe_2) = (
            PathBuf::from("/tools/agy-acp-proxy.exe"),
            PathBuf::from("/data/bin/.agy.exe.old-deadbeef"),
        );
        backend.insert(
            3001,
            FakeProc {
                status: sysinfo::ProcessStatus::Sleep,
                start_time: 600,
                exe: Some(verified_exe_1),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        backend.insert(
            3002,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 601,
                exe: Some(verified_exe_2),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );

        let outcome = force_terminate_verified_targets_with(
            &mut backend,
            vec![
                candidate(0, 0, None), // Layer 1: PID 0 (never probed/dropped as exited)
                candidate(1, daemon_pid, Some(100)),
                candidate(2, caller_pid, Some(101)),
                candidate(3, 2001, None),
                candidate(4, 2002, Some(222)),
                candidate(5, 2003, Some(300)),
                candidate(6, 2004, Some(400)),
                candidate(7, 2005, Some(500)),
                candidate(8, 3001, Some(600)),
                candidate(9, 3002, Some(601)),
                candidate(10, 9999, Some(700)), // missing / already exited
            ],
            daemon_pid,
            caller_pid,
            Duration::from_millis(50),
            Duration::from_millis(1),
        );

        assert_eq!(outcome.force_terminated_pids, vec![3001, 3002]);
        assert_eq!(outcome.force_terminated_conns, 2);
        // Zombie (conn 7) and missing (conn 10) were dropped cleanly; unsafe targets (including PID 0) remain untouched.
        let remaining_pids: Vec<u32> = outcome.still_remaining.iter().map(|c| c.pid).collect();
        assert_eq!(
            remaining_pids,
            vec![0, daemon_pid, caller_pid, 2001, 2002, 2003, 2004]
        );

        for untouched in [daemon_pid, caller_pid, 2001, 2002, 2003, 2004, 2005] {
            assert_eq!(backend.procs[&untouched].term_count, 0);
            assert_eq!(backend.procs[&untouched].kill_count, 0);
        }
        assert_eq!(backend.procs[&3001].term_count, 1);
        assert_eq!(backend.procs[&3002].term_count, 1);
    }

    #[test]
    fn force_terminate_preserves_stubborn_pid_zero_without_signaling() {
        // Case 1: PID 0 absent from backend (matches SysinfoProcessBackend::refresh skipping PID 0).
        let mut backend_absent = FakeBackend::new();
        let outcome = force_terminate_verified_targets_with(
            &mut backend_absent,
            vec![candidate(42, 0, None)],
            1000,
            1001,
            Duration::from_millis(50),
            Duration::from_millis(1),
        );
        assert!(outcome.force_terminated_pids.is_empty());
        assert_eq!(outcome.force_terminated_conns, 0);
        assert_eq!(outcome.still_remaining, vec![candidate(42, 0, None)]);

        // Case 2: Even if a backend reports a process at PID 0, it is preserved and never signaled.
        let mut backend_present = FakeBackend::new();
        backend_present.insert(
            0,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 1,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        let outcome_present = force_terminate_verified_targets_with(
            &mut backend_present,
            vec![candidate(43, 0, Some(1))],
            1000,
            1001,
            Duration::from_millis(50),
            Duration::from_millis(1),
        );
        assert!(outcome_present.force_terminated_pids.is_empty());
        assert_eq!(outcome_present.force_terminated_conns, 0);
        assert_eq!(
            outcome_present.still_remaining,
            vec![candidate(43, 0, Some(1))]
        );
        assert_eq!(backend_present.procs[&0].term_count, 0);
        assert_eq!(backend_present.procs[&0].kill_count, 0);
    }

    #[test]
    fn force_terminate_phase_0_exited_targets_yield_zero_timed_out() {
        let mut backend = FakeBackend::new();
        backend.insert(
            4001,
            FakeProc {
                status: sysinfo::ProcessStatus::Dead,
                start_time: 100,
                exe: Some(PathBuf::from("/usr/local/bin/agy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        let outcome = force_terminate_verified_targets_with(
            &mut backend,
            vec![candidate(1, 4001, Some(100)), candidate(2, 4002, Some(101))],
            1000,
            1001,
            Duration::from_millis(50),
            Duration::from_millis(1),
        );
        assert!(outcome.force_terminated_pids.is_empty());
        assert_eq!(outcome.force_terminated_conns, 0);
        assert!(outcome.still_remaining.is_empty());
        assert_eq!(backend.procs[&4001].term_count, 0);
    }

    #[test]
    fn force_terminate_preserves_still_connected_unprobeable_pid() {
        let mut backend = FakeBackend::new();
        let outcome = force_terminate_verified_targets_with(
            &mut backend,
            vec![
                connected_candidate(1, 5555, Some(100)),
                candidate(2, 5556, Some(100)),
            ],
            1000,
            1001,
            Duration::from_millis(50),
            Duration::from_millis(1),
        );
        assert!(outcome.force_terminated_pids.is_empty());
        assert_eq!(outcome.force_terminated_conns, 0);
        assert_eq!(
            outcome.still_remaining,
            vec![connected_candidate(1, 5555, Some(100))]
        );
    }

    #[test]
    fn force_terminate_deduplicates_signals_for_multiple_connections_on_same_pid() {
        let mut backend = FakeBackend::new();
        backend.insert(
            6001,
            FakeProc {
                status: sysinfo::ProcessStatus::Sleep,
                start_time: 900,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: true,
                #[cfg(unix)]
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );
        let outcome = force_terminate_verified_targets_with(
            &mut backend,
            vec![
                connected_candidate(10, 6001, Some(900)),
                connected_candidate(11, 6001, Some(900)),
            ],
            1000,
            1001,
            Duration::from_millis(50),
            Duration::from_millis(1),
        );
        assert_eq!(outcome.force_terminated_pids, vec![6001]);
        assert_eq!(outcome.force_terminated_conns, 2);
        assert!(outcome.still_remaining.is_empty());
        assert_eq!(backend.procs[&6001].term_count, 1);
    }

    #[test]
    fn force_terminate_handles_stubborn_survivors_and_unix_sigkill_escalation() {
        let mut backend = FakeBackend::new();
        // Stubborn survivor that ignores both TERM and (on Unix) KILL.
        backend.insert(
            7001,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 1000,
                exe: Some(PathBuf::from("/usr/local/bin/agy")),
                die_on_term: false,
                #[cfg(unix)]
                die_on_kill: false,
                term_count: 0,
                kill_count: 0,
            },
        );
        // Target that ignores TERM and dies on Unix SIGKILL.
        #[cfg(unix)]
        backend.insert(
            7002,
            FakeProc {
                status: sysinfo::ProcessStatus::Run,
                start_time: 1001,
                exe: Some(PathBuf::from("/usr/local/bin/agy-acp-proxy")),
                die_on_term: false,
                die_on_kill: true,
                term_count: 0,
                kill_count: 0,
            },
        );

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut candidates = vec![connected_candidate(1, 7001, Some(1000))];
        #[cfg(unix)]
        candidates.push(connected_candidate(2, 7002, Some(1001)));

        let outcome = force_terminate_verified_targets_with(
            &mut backend,
            candidates,
            1000,
            1001,
            Duration::from_millis(20),
            Duration::from_millis(1),
        );

        assert_eq!(backend.procs[&7001].term_count, 1);
        assert_eq!(
            outcome.still_remaining,
            vec![connected_candidate(1, 7001, Some(1000))]
        );
        #[cfg(unix)]
        {
            assert_eq!(backend.procs[&7001].kill_count, 1);
            assert_eq!(backend.procs[&7002].term_count, 1);
            assert_eq!(backend.procs[&7002].kill_count, 1);
            assert_eq!(outcome.force_terminated_pids, vec![7002]);
            assert_eq!(outcome.force_terminated_conns, 1);
        }
        #[cfg(not(unix))]
        {
            assert!(outcome.force_terminated_pids.is_empty());
            assert_eq!(outcome.force_terminated_conns, 0);
        }
    }
}
