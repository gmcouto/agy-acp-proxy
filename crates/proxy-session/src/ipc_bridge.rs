//! Duplex IPC bridge between `agy-proxy-session` (`acp` / `acp --login`) and the local daemon.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agy_proxy_core::{
    AccountId, AccountRecord, AuthStatus, CachedBinaryKey, CooldownReason, CooldownScope,
    DaemonSettings, ExecutableIdentity, IpcClientRole, IpcPushEvent, IpcRequest, IpcResponse,
    ModelEntitlement, PROXY_BINARY_VERSION, PersistedSessionState, ProxyRuntimeConfig,
    QUOTA_GROUP_CLAUDE_GPT, QUOTA_GROUP_GEMINI, RoutingDecision, SwitchReason,
    TurnOutcomeClassification, UnionModelCatalog, current_executable_identity,
};
use agy_proxy_ipc::{
    BootstrapOptions, IpcClient, IpcError, RuntimePaths, ensure_daemon_connected_duplex,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use tokio::sync::{Notify, mpsc};

use crate::error::ProxySessionError;

/// Cached upstream `initialize` capabilities and pool auth summary returned by the daemon.
#[derive(Debug, Clone)]
pub struct CachedInitializeSnapshot {
    /// Cached upstream JSON `InitializeResponse`, if already probed.
    pub initialize_json: Option<Value>,
    /// Binary metadata cache key.
    pub key: Option<CachedBinaryKey>,
    /// Cached `agy --version` string, if known.
    pub agy_version: Option<String>,
    /// Count of enabled authenticated accounts in the pool.
    pub authenticated_accounts: usize,
}

/// Parameters for [`DaemonBridge::failover_lease`].
#[derive(Debug, Clone)]
pub struct FailoverLeaseParams {
    /// Native 1:1 UUID v4 `sessionId`.
    pub session_id: String,
    /// Failed backend account ID.
    pub failed_account_id: AccountId,
    /// Active requested model slug, if known.
    pub requested_model: Option<String>,
    /// Audit reason recorded in `failover_events`.
    pub reason: SwitchReason,
    /// Optional cooldown scope to persist on `failed_account_id`.
    pub cooldown_scope: Option<CooldownScope>,
    /// Optional cooldown cause to persist on `failed_account_id`.
    pub cooldown_reason: Option<CooldownReason>,
    /// Optional cooldown expiration timestamp.
    pub reset_at: Option<DateTime<Utc>>,
    /// Optional updated auth status for `failed_account_id`.
    pub mark_auth_status: Option<AuthStatus>,
    /// Accounts already attempted during the current turn.
    pub excluded_accounts: Vec<AccountId>,
    /// Non-secret diagnostic detail recorded in `failover_events`.
    pub detail: Option<String>,
}

/// Configuration enabling bounded same-binary daemon reconnect on unexpected IPC disconnect.
#[derive(Debug, Clone)]
pub struct ReconnectConfig {
    /// `$HOME`-independent runtime paths (`daemon.lock`, `daemon.json`, socket/pipe).
    pub runtime_paths: RuntimePaths,
    /// Client role used during `Hello` handshake.
    pub role: IpcClientRole,
    /// Total time window to poll for a restarting daemon (never auto-spawns a new daemon).
    pub retry_window: Duration,
    /// Initial backoff between reconnect attempts.
    pub initial_backoff: Duration,
    /// Maximum backoff cap between reconnect attempts.
    pub max_backoff: Duration,
    /// Expected `PROXY_BINARY_VERSION` string.
    pub expected_binary_version: String,
    /// Startup executable identity for on-disk change & `HelloAck.binary_fingerprint` verification.
    pub startup_identity: Option<ExecutableIdentity>,
}

impl ReconnectConfig {
    /// Builds default same-binary reconnect configuration anchored at `runtime_paths`.
    pub fn new(runtime_paths: RuntimePaths, role: IpcClientRole) -> Self {
        let retry_window = std::env::var("AGY_ACP_PROXY_RECONNECT_WINDOW_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|ms| Duration::from_millis(ms.clamp(100, 120_000)))
            .unwrap_or_else(|| Duration::from_secs(6));
        let startup_identity = current_executable_identity().cloned();
        if startup_identity.is_none() {
            tracing::warn!(
                "unable to capture startup executable identity; daemon reconnect will rely on binary version check only"
            );
        }
        Self {
            runtime_paths,
            role,
            retry_window,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(250),
            expected_binary_version: PROXY_BINARY_VERSION.to_owned(),
            startup_identity,
        }
    }
}

struct BridgeConnection {
    client: IpcClient,
    web_ui_url: Option<String>,
    conn_gen: u64,
    last_endpoint: Option<String>,
    last_auth_token: Option<String>,
}

struct DaemonBridgeInner {
    data_dir: PathBuf,
    conn: RwLock<BridgeConnection>,
    reconnect_config: Option<ReconnectConfig>,
    retired: AtomicBool,
    disconnect_notify: Notify,
}

/// Thin async wrapper around a reconnectable duplex [`IpcClient`] talking to `agy-acp-proxy daemon`.
#[derive(Clone)]
pub struct DaemonBridge {
    inner: Arc<DaemonBridgeInner>,
}

impl std::fmt::Debug for DaemonBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (web_ui_url, connected, conn_gen) = {
            let guard = read_bridge_conn(&self.inner.conn);
            (
                guard.web_ui_url.clone(),
                guard.client.is_connected(),
                guard.conn_gen,
            )
        };
        f.debug_struct("DaemonBridge")
            .field("data_dir", &self.inner.data_dir)
            .field("web_ui_url", &web_ui_url)
            .field("connected", &connected)
            .field("conn_gen", &conn_gen)
            .field("retired", &self.is_retired())
            .finish()
    }
}

impl DaemonBridge {
    /// Connects to the running daemon (or auto-starts a detached daemon via `daemon.spawn.lock`)
    /// and returns a duplex bridge plus the inbound [`IpcPushEvent`] stream.
    pub async fn connect_duplex(
        data_dir: Option<&Path>,
        role: IpcClientRole,
    ) -> Result<(Self, mpsc::Receiver<IpcPushEvent>), ProxySessionError> {
        let runtime_paths = match data_dir {
            Some(dir) => RuntimePaths::resolve(dir)?,
            None => RuntimePaths::from_env_or_default()?,
        };
        // Prime the OnceLock startup executable fingerprint off Tokio worker threads.
        let _ = tokio::task::spawn_blocking(current_executable_identity).await;

        let exe_path = std::env::current_exe()?;
        let spawn_args = vec![
            OsString::from("daemon"),
            OsString::from("start"),
            OsString::from("--data-dir"),
            runtime_paths.data_dir.as_os_str().to_os_string(),
        ];

        let bootstrap_options = BootstrapOptions {
            client_request_timeout: Duration::from_secs(90),
            ..BootstrapOptions::default()
        };
        let (connected, push_rx) = ensure_daemon_connected_duplex(
            &runtime_paths,
            &exe_path,
            &spawn_args,
            role,
            std::process::id(),
            bootstrap_options,
        )
        .await?;

        let web_ui_url =
            (!connected.discovery.web_ui_url.is_empty()).then_some(connected.discovery.web_ui_url);
        let data_dir = runtime_paths.data_dir.clone();
        let reconnect_config = ReconnectConfig::new(runtime_paths, role);

        Ok((
            Self {
                inner: Arc::new(DaemonBridgeInner {
                    data_dir,
                    conn: RwLock::new(BridgeConnection {
                        client: connected.client,
                        web_ui_url,
                        conn_gen: 1,
                        last_endpoint: Some(connected.discovery.ipc_endpoint),
                        last_auth_token: Some(connected.discovery.auth_token),
                    }),
                    reconnect_config: Some(reconnect_config),
                    retired: AtomicBool::new(false),
                    disconnect_notify: Notify::new(),
                }),
            },
            push_rx,
        ))
    }

    /// Constructs a bridge directly from an already-authenticated [`IpcClient`] (for tests).
    pub fn from_parts(client: IpcClient, data_dir: PathBuf, web_ui_url: Option<String>) -> Self {
        Self {
            inner: Arc::new(DaemonBridgeInner {
                data_dir,
                conn: RwLock::new(BridgeConnection {
                    client,
                    web_ui_url,
                    conn_gen: 1,
                    last_endpoint: None,
                    last_auth_token: None,
                }),
                reconnect_config: None,
                retired: AtomicBool::new(false),
                disconnect_notify: Notify::new(),
            }),
        }
    }

    /// Constructs a bridge with explicit reconnect configuration for deterministic reconnect tests.
    pub fn from_parts_with_reconnect(
        client: IpcClient,
        web_ui_url: Option<String>,
        last_endpoint: Option<String>,
        last_auth_token: Option<String>,
        reconnect_config: ReconnectConfig,
    ) -> Self {
        let data_dir = reconnect_config.runtime_paths.data_dir.clone();
        Self {
            inner: Arc::new(DaemonBridgeInner {
                data_dir,
                conn: RwLock::new(BridgeConnection {
                    client,
                    web_ui_url,
                    conn_gen: 1,
                    last_endpoint,
                    last_auth_token,
                }),
                reconnect_config: Some(reconnect_config),
                retired: AtomicBool::new(false),
                disconnect_notify: Notify::new(),
            }),
        }
    }

    /// Returns the resolved `<data_dir>` for this daemon connection.
    pub fn data_dir(&self) -> &Path {
        &self.inner.data_dir
    }

    /// Returns the loopback Web UI base URL (`http://127.0.0.1:<port>`, never containing `#token=`).
    pub fn web_ui_url(&self) -> Option<String> {
        read_bridge_conn(&self.inner.conn).web_ui_url.clone()
    }

    /// Returns `true` while the bridge is not retired and the underlying duplex IPC transport is open.
    pub fn is_connected(&self) -> bool {
        !self.is_retired() && read_bridge_conn(&self.inner.conn).client.is_connected()
    }

    /// Returns `true` once the proxy has decided to retire and stop reconnecting.
    pub fn is_retired(&self) -> bool {
        self.inner.retired.load(Ordering::Acquire)
    }

    /// Permanently marks this bridge as retired so no further reconnect attempts run.
    pub fn mark_retired(&self) {
        self.inner.retired.store(true, Ordering::Release);
    }

    /// Returns the current monotonic connection generation (incremented on every `swap_connection`).
    pub fn connection_generation(&self) -> u64 {
        read_bridge_conn(&self.inner.conn).conn_gen
    }

    /// Fires the disconnect notifier ONLY when `expected_gen` still matches the active connection
    /// generation (preventing stale disconnect wakeups after a successful reconnect).
    pub fn notify_disconnect_if_generation(&self, expected_gen: u64) {
        let current_gen = read_bridge_conn(&self.inner.conn).conn_gen;
        if current_gen == expected_gen {
            self.inner.disconnect_notify.notify_one();
        }
    }

    /// Returns a future resolved whenever an IPC call on the active connection generation observes
    /// `IpcError::Disconnected`.
    pub fn disconnect_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.disconnect_notify.notified()
    }

    /// Atomically swaps in a freshly connected [`IpcClient`] and advances `conn_gen`.
    pub fn swap_connection(
        &self,
        new_client: IpcClient,
        new_web_ui_url: Option<String>,
        new_endpoint: String,
        new_auth_token: String,
    ) {
        let mut guard = write_bridge_conn(&self.inner.conn);
        guard.client = new_client;
        guard.web_ui_url = new_web_ui_url;
        guard.last_endpoint = Some(new_endpoint);
        guard.last_auth_token = Some(new_auth_token);
        guard.conn_gen = guard.conn_gen.saturating_add(1);
    }

    /// Returns `(last_endpoint, last_auth_token)` for skipping stale `daemon.json` entries during
    /// reconnect polling.
    pub fn last_connection_identity(&self) -> (Option<String>, Option<String>) {
        let guard = read_bridge_conn(&self.inner.conn);
        (guard.last_endpoint.clone(), guard.last_auth_token.clone())
    }

    /// Returns the configured [`ReconnectConfig`], if reconnect is enabled.
    pub fn reconnect_config(&self) -> Option<&ReconnectConfig> {
        self.inner.reconnect_config.as_ref()
    }

    async fn send(&self, request: IpcRequest) -> Result<IpcResponse, ProxySessionError> {
        let (client, conn_gen) = {
            let guard = read_bridge_conn(&self.inner.conn);
            (guard.client.clone(), guard.conn_gen)
        };
        let resp = match client.request(request).await {
            Ok(resp) => resp,
            Err(IpcError::Disconnected) => {
                self.notify_disconnect_if_generation(conn_gen);
                return Err(ProxySessionError::Ipc(IpcError::Disconnected));
            }
            Err(err) => return Err(ProxySessionError::Ipc(err)),
        };
        match resp {
            IpcResponse::Error {
                code,
                message,
                reset_at,
            } => Err(ProxySessionError::DaemonRejected {
                code,
                message,
                reset_at,
            }),
            other => Ok(other),
        }
    }

    /// Fetches the current persisted [`DaemonSettings`].
    pub async fn get_settings(&self) -> Result<DaemonSettings, ProxySessionError> {
        match self.send(IpcRequest::GetSettings).await? {
            IpcResponse::Settings(settings) => Ok(settings),
            other => Err(unexpected_ipc_response("Settings", &other)),
        }
    }

    /// Fetches the full runtime proxy configuration (`IpcClientRole::AcpProxy` only).
    ///
    /// Fails closed on any IPC or daemon error so upstream `agy` processes are never spawned
    /// without an enabled proxy configuration.
    pub async fn get_runtime_proxy_config(&self) -> Result<ProxyRuntimeConfig, ProxySessionError> {
        match self.send(IpcRequest::GetRuntimeProxyConfig).await? {
            IpcResponse::RuntimeProxyConfig(cfg) => Ok(cfg),
            other => Err(unexpected_ipc_response("RuntimeProxyConfig", &other)),
        }
    }

    /// Fetches cached `InitializeResponse` JSON and authenticated pool count from the daemon.
    pub async fn get_cached_initialize(
        &self,
        agy_binary: Option<PathBuf>,
    ) -> Result<CachedInitializeSnapshot, ProxySessionError> {
        match self
            .send(IpcRequest::GetCachedInitialize { agy_binary })
            .await?
        {
            IpcResponse::CachedInitialize {
                initialize_json,
                key,
                agy_version,
                authenticated_accounts,
            } => Ok(CachedInitializeSnapshot {
                initialize_json,
                key,
                agy_version,
                authenticated_accounts,
            }),
            other => Err(unexpected_ipc_response("CachedInitialize", &other)),
        }
    }

    /// Fetches the daemon's merged union model catalog.
    pub async fn get_union_model_catalog(&self) -> Result<UnionModelCatalog, ProxySessionError> {
        match self.send(IpcRequest::GetUnionModelCatalog).await? {
            IpcResponse::UnionCatalog(catalog) => Ok(catalog),
            other => Err(unexpected_ipc_response("UnionCatalog", &other)),
        }
    }

    /// Acquires an exclusive connection-scoped session lock and loads any persisted session state.
    pub async fn acquire_session_lock(
        &self,
        session_id: &str,
        requested_model: Option<&str>,
        owner_pid: u32,
    ) -> Result<Option<PersistedSessionState>, ProxySessionError> {
        match self
            .send(IpcRequest::AcquireSessionLock {
                session_id: session_id.to_owned(),
                requested_model: requested_model.map(str::to_owned),
                owner_pid,
            })
            .await?
        {
            IpcResponse::SessionLockAcquired { existing_state, .. } => Ok(existing_state),
            other => Err(unexpected_ipc_response("SessionLockAcquired", &other)),
        }
    }

    /// Updates or clears the recorded live upstream `agy` child PID for `session_id`.
    pub async fn update_session_upstream_pid(
        &self,
        session_id: &str,
        upstream_pid: Option<u32>,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::UpdateSessionUpstreamPid {
                session_id: session_id.to_owned(),
                upstream_pid,
            })
            .await?,
        )
    }

    /// Releases a held connection-scoped session lock.
    pub async fn release_session_lock(&self, session_id: &str) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::ReleaseSessionLock {
                session_id: session_id.to_owned(),
            })
            .await?,
        )
    }

    /// Acquires a connection-scoped `account_lease` for `session_id`.
    pub async fn acquire_account_lease(
        &self,
        session_id: &str,
        requested_model: Option<&str>,
        preferred_account_id: Option<&AccountId>,
        excluded_accounts: &[AccountId],
        allow_cooled_down_for_non_prompt: bool,
    ) -> Result<RoutingDecision, ProxySessionError> {
        match self
            .send(IpcRequest::AcquireAccountLease {
                session_id: session_id.to_owned(),
                requested_model: requested_model.map(str::to_owned),
                preferred_account_id: preferred_account_id.cloned(),
                excluded_accounts: excluded_accounts.to_vec(),
                allow_cooled_down_for_non_prompt,
            })
            .await?
        {
            IpcResponse::AccountLeaseAcquired { decision } => Ok(decision),
            other => Err(unexpected_ipc_response("AccountLeaseAcquired", &other)),
        }
    }

    /// Releases a held `account_lease` without penalizing the account (e.g. idle eviction).
    pub async fn release_account_lease(
        &self,
        session_id: &str,
        account_id: &AccountId,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::ReleaseAccountLease {
                session_id: session_id.to_owned(),
                account_id: account_id.clone(),
            })
            .await?,
        )
    }

    /// Atomically records reactive cooldown/auth state for `failed_account_id` and leases a
    /// replacement account.
    pub async fn failover_lease(
        &self,
        params: FailoverLeaseParams,
    ) -> Result<(RoutingDecision, i64), ProxySessionError> {
        match self
            .send(IpcRequest::FailoverLease {
                session_id: params.session_id,
                failed_account_id: params.failed_account_id,
                requested_model: params.requested_model,
                reason: params.reason,
                cooldown_scope: params.cooldown_scope,
                cooldown_reason: params.cooldown_reason,
                reset_at: params.reset_at,
                mark_auth_status: params.mark_auth_status,
                excluded_accounts: params.excluded_accounts,
                detail: params.detail,
            })
            .await?
        {
            IpcResponse::FailoverLeaseGranted {
                decision,
                failover_event_id,
            } => Ok((decision, failover_event_id)),
            other => Err(unexpected_ipc_response("FailoverLeaseGranted", &other)),
        }
    }

    /// Reports a turn outcome for telemetry and non-failover diagnostics.
    pub async fn record_turn_outcome(
        &self,
        session_id: &str,
        account_id: &AccountId,
        model_id: Option<&str>,
        classification: TurnOutcomeClassification,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::RecordTurnOutcome {
                session_id: session_id.to_owned(),
                account_id: account_id.clone(),
                model_id: model_id.map(str::to_owned),
                classification,
            })
            .await?,
        )
    }

    /// Persists session metadata (`mcpServers` excluded) in SQLite `sessions`.
    pub async fn save_session_state(
        &self,
        state: PersistedSessionState,
    ) -> Result<(), ProxySessionError> {
        expect_ok(self.send(IpcRequest::SaveSessionState { state }).await?)
    }

    /// Fetches persisted session metadata from SQLite `sessions`.
    pub async fn get_session_state(
        &self,
        session_id: &str,
    ) -> Result<Option<PersistedSessionState>, ProxySessionError> {
        match self
            .send(IpcRequest::GetSessionState {
                session_id: session_id.to_owned(),
            })
            .await?
        {
            IpcResponse::SessionState(state) => Ok(state),
            other => Err(unexpected_ipc_response("SessionState", &other)),
        }
    }

    /// Removes stale `sessions` rows whose `.db` files were externally deleted.
    pub async fn prune_missing_sessions(
        &self,
        existing_session_ids: Vec<String>,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::PruneMissingSessions {
                existing_session_ids,
            })
            .await?,
        )
    }

    /// Deletes a session row and associated shared session artifacts.
    pub async fn delete_session(&self, session_id: &str) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::DeleteSession {
                session_id: session_id.to_owned(),
            })
            .await?,
        )
    }

    /// Updates discovered per-account model entitlements in the daemon catalog.
    pub async fn sync_account_models(
        &self,
        account_id: &AccountId,
        models: Vec<ModelEntitlement>,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::SyncAccountModels {
                account_id: account_id.clone(),
                models,
            })
            .await?,
        )
    }

    /// Allocates an isolated staged directory for headless `acp --login`.
    pub async fn create_staged_login_account(
        &self,
        label: String,
        email_hint: Option<String>,
        notes: Option<String>,
        tier: Option<String>,
    ) -> Result<(String, PathBuf), ProxySessionError> {
        match self
            .send(IpcRequest::CreateStagedLoginAccount {
                label,
                email_hint,
                notes,
                tier,
            })
            .await?
        {
            IpcResponse::StagedLoginAccount {
                staged_id,
                gemini_home,
            } => Ok((staged_id, gemini_home)),
            other => Err(unexpected_ipc_response("StagedLoginAccount", &other)),
        }
    }

    /// Commits a staged `acp --login` directory into the active account pool after exit 0.
    pub async fn commit_staged_login_account(
        &self,
        staged_id: String,
        gemini_home: PathBuf,
        agy_version: Option<String>,
    ) -> Result<AccountRecord, ProxySessionError> {
        match self
            .send(IpcRequest::CommitStagedLoginAccount {
                staged_id,
                gemini_home,
                agy_version,
            })
            .await?
        {
            IpcResponse::CommittedAccount(record) => Ok(record),
            other => Err(unexpected_ipc_response("CommittedAccount", &other)),
        }
    }

    /// Cleans up an aborted or failed staged `acp --login` directory.
    pub async fn abort_staged_login_account(
        &self,
        staged_id: String,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::AbortStagedLoginAccount { staged_id })
                .await?,
        )
    }

    /// Synchronizes the non-secret T3 Drop-In sentinel marker (`proxy-pool-managed\n`).
    pub async fn sync_drop_in_sentinel(&self) -> Result<(), ProxySessionError> {
        expect_ok(self.send(IpcRequest::SyncDropInSentinel).await?)
    }

    /// Acknowledges completion of an `EvictAccountLease` drain for one session.
    pub async fn notify_account_lease_drained(
        &self,
        account_id: &AccountId,
        session_id: &str,
    ) -> Result<(), ProxySessionError> {
        expect_ok(
            self.send(IpcRequest::NotifyAccountLeaseDrained {
                account_id: account_id.clone(),
                session_id: session_id.to_owned(),
            })
            .await?,
        )
    }
}

/// Infers a conservative [`CooldownScope`] from an optional quota group hint and model slug.
pub fn infer_cooldown_scope(group_hint: Option<&str>, model_id: Option<&str>) -> CooldownScope {
    if let Some(group) = group_hint.map(str::trim).filter(|g| !g.is_empty()) {
        return CooldownScope::Group(group.to_owned());
    }
    let Some(raw_model) = model_id.map(str::trim).filter(|m| !m.is_empty()) else {
        return CooldownScope::Global;
    };
    let normalized = raw_model.to_lowercase();
    if normalized.starts_with("gemini") {
        CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned())
    } else if normalized.starts_with("claude")
        || normalized.starts_with("gpt")
        || matches_token_prefix(&normalized, "o1")
        || matches_token_prefix(&normalized, "o3")
        || matches_token_prefix(&normalized, "o4")
    {
        CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned())
    } else {
        CooldownScope::Model(raw_model.to_owned())
    }
}

fn matches_token_prefix(model: &str, prefix: &str) -> bool {
    model == prefix
        || model
            .strip_prefix(prefix)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|ch| matches!(ch, '-' | '_' | '.' | ':' | '/'))
}

fn read_bridge_conn(
    lock: &RwLock<BridgeConnection>,
) -> std::sync::RwLockReadGuard<'_, BridgeConnection> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_bridge_conn(
    lock: &RwLock<BridgeConnection>,
) -> std::sync::RwLockWriteGuard<'_, BridgeConnection> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn expect_ok(resp: IpcResponse) -> Result<(), ProxySessionError> {
    match resp {
        IpcResponse::Ok => Ok(()),
        other => Err(unexpected_ipc_response("Ok", &other)),
    }
}

fn unexpected_ipc_response(expected: &str, actual: &IpcResponse) -> ProxySessionError {
    ProxySessionError::Protocol(format!(
        "unexpected daemon IPC response: expected {expected}, got {actual:?}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_scope_inference_matches_antigravity_groups() {
        assert_eq!(
            infer_cooldown_scope(Some("Gemini Models"), Some("claude-sonnet-4-6")),
            CooldownScope::Group("Gemini Models".to_owned())
        );
        assert_eq!(
            infer_cooldown_scope(None, Some("gemini-3.8-flash-high")),
            CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned())
        );
        assert_eq!(
            infer_cooldown_scope(None, Some("claude-opus-4-6-thinking")),
            CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned())
        );
        assert_eq!(
            infer_cooldown_scope(None, Some("o3-mini")),
            CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned())
        );
        assert_eq!(infer_cooldown_scope(None, None), CooldownScope::Global);
    }
}
