//! Full duplex IPC request, response, push-event, and `daemon.json` discovery DTOs.

use std::fmt;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::domain::{
    AccountId, AccountPatch, AccountRecord, AccountSummary, ActiveSessionSummary, AuthStatus,
    CachedBinaryKey, CooldownReason, CooldownScope, DaemonSettings, DaemonSettingsPatch,
    DoctorReport, FailoverEventRecord, LoginFlowState, ModelEntitlement, ModelGroupOverride,
    PoolOverview, PoolUsageOutput, ProxyRuntimeConfig, ProxyTestRequest, ProxyTestResult,
    RoutingDecision, StartLoginRequest, SwitchReason, TurnOutcomeClassification, UnionModelCatalog,
};

/// Metadata atomically written to `daemon.json` (`0o600` on Unix) in the runtime IPC directory.
///
/// Custom `Debug` redacts `auth_token` so tracing/diagnostics never leak per-boot credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonDiscoveryInfo {
    /// Wire IPC protocol version.
    pub protocol_version: u32,
    /// Running `agy-acp-proxy` version string.
    pub binary_version: String,
    /// SHA-256 hex fingerprint of the running daemon executable (for same-binary reconnect checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_fingerprint: Option<String>,
    /// Daemon process ID.
    pub pid: u32,
    /// Canonical resolved `<data_dir>`.
    pub data_dir: PathBuf,
    /// 12-hex SHA-256 prefix of `data_dir`.
    pub data_dir_hash: String,
    /// Platform IPC endpoint (Unix domain socket path or `\\.\pipe\...` Windows named pipe).
    pub ipc_endpoint: String,
    /// Per-boot cryptographic hex authentication token shared by local IPC and Web UI Bearer auth.
    pub auth_token: String,
    /// Active Web UI base URL (`http://<host>:<port>`), without `#token=`.
    pub web_ui_url: String,
    /// Daemon startup timestamp.
    pub started_at: DateTime<Utc>,
}

/// Alias matching design documentation references to `daemon.json` discovery metadata.
pub type DaemonLockInfo = DaemonDiscoveryInfo;

impl fmt::Debug for DaemonDiscoveryInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonDiscoveryInfo")
            .field("protocol_version", &self.protocol_version)
            .field("binary_version", &self.binary_version)
            .field("binary_fingerprint", &self.binary_fingerprint)
            .field("pid", &self.pid)
            .field("data_dir", &self.data_dir)
            .field("data_dir_hash", &self.data_dir_hash)
            .field("ipc_endpoint", &self.ipc_endpoint)
            .field("auth_token", &"[REDACTED]")
            .field("web_ui_url", &self.web_ui_url)
            .field("started_at", &self.started_at)
            .finish()
    }
}

/// Correlation-ID framed envelope carried over duplex NDJSON IPC streams.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcEnvelope {
    /// Caller-assigned monotonic correlation identifier (`0` for unsolicited push events).
    pub id: u64,
    /// Frame payload.
    pub payload: IpcMessageKind,
}

/// Discriminated message kind inside [`IpcEnvelope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcMessageKind {
    /// Request from IPC client (`proxy-session` / `cli`) to `daemon`.
    Request(IpcRequest),
    /// Response correlated by `id` from `daemon` to client.
    Response(IpcResponse),
    /// Unsolicited server-to-client push notification (e.g. `EvictAccountLease`).
    Push(IpcPushEvent),
}

/// Role identifying an authenticated IPC client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcClientRole {
    /// `agy-acp-proxy acp` multiplexing session worker.
    AcpProxy,
    /// `agy-acp-proxy` control/management CLI subcommand.
    Cli,
    /// `agy-acp-proxy usage --json` probe client.
    UsageProbe,
}

/// Unsolicited push notifications sent from `daemon` to connected IPC clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum IpcPushEvent {
    /// Instructs `proxy-session` connections holding leases on `account_id` to drain and exit
    /// their upstream `agy` child processes immediately (for `refresh_auth` or `delete_account`).
    EvictAccountLease {
        /// Target account being drained.
        account_id: AccountId,
        /// Human-readable drain reason.
        reason: String,
    },
    /// Notifies clients that daemon settings or union model catalog changed.
    CatalogOrSettingsUpdated,
    /// Instructs `proxy-session` workers to recycle idle upstream `agy` children (and mark busy
    /// sessions for post-turn recycle) after effective proxy settings change.
    RecycleUpstreams {
        /// Human-readable reason (e.g. `"proxy_settings_changed"`).
        reason: String,
        /// Effective runtime proxy fingerprint that triggered recycling.
        proxy_fingerprint: String,
    },
    /// Instructs connected `AcpProxy` workers to stop accepting new turns, allow any active work
    /// a bounded grace period to complete, shut down child `agy` process trees cleanly, and exit.
    DrainAndExit {
        /// Human-readable drain reason (e.g., `"daemon stopping"`, `"upgrade"`).
        reason: String,
        /// Total drain grace window in milliseconds.
        grace_ms: u64,
    },
}

/// Persisted session metadata synchronized between `proxy-session` and `daemon`.
///
/// Note: `mcpServers` stay strictly in memory inside the live `proxy-session` process and are
/// intentionally excluded from SQLite persistence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedSessionState {
    /// Native 1:1 UUID v4 `sessionId`.
    pub session_id: String,
    /// Currently assigned backend account ID.
    pub active_account_id: AccountId,
    /// Session working directory.
    pub cwd: PathBuf,
    /// Currently selected model ID (may be buffered prior to `session/prompt`).
    pub selected_model: Option<String>,
    /// Currently selected runtime/permission mode ID.
    pub selected_mode: Option<String>,
    /// Additional config option values keyed by config ID.
    #[serde(default)]
    pub selected_options: Map<String, Value>,
    /// Additional allowed workspace directories.
    #[serde(default)]
    pub additional_directories: Vec<PathBuf>,
    /// Session `_meta` payload (`_meta.antigravity.systemPrompt.append`, etc.).
    pub session_meta: Option<Value>,
    /// Last turn completion timestamp.
    pub last_turn_at: Option<DateTime<Utc>>,
    /// Record update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Requests sent from `proxy-session` and `cli` to `daemon`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Authenticates an IPC connection with the per-boot token from `daemon.json`.
    Hello {
        /// Per-boot cryptographic token from `daemon.json`.
        auth_token: String,
        /// Connecting client PID.
        client_pid: u32,
        /// Client role.
        client_role: IpcClientRole,
        /// Client IPC protocol version.
        protocol_version: u32,
    },
    /// Liveness health check.
    Ping,
    /// Requests graceful daemon shutdown.
    Shutdown,
    /// Broadcasts [`IpcPushEvent::DrainAndExit`] to all connected `AcpProxy` clients and waits
    /// up to `timeout_ms` for them to close their IPC connections and exit cleanly.
    DrainClients {
        /// Human-readable drain reason logged by clients.
        reason: String,
        /// Maximum milliseconds to wait for connected `AcpProxy` clients to exit cleanly.
        timeout_ms: u64,
        /// When `true`, marks the daemon as shutting down before pushing (rejecting/draining
        /// latecomers) and triggers graceful daemon shutdown immediately before returning.
        #[serde(default)]
        shutdown_after: bool,
        /// When `true`, after `timeout_ms` elapses, verifies PID-reuse identity (`start_time_secs`
        /// + fail-closed `proc.exe()` match) and terminates remaining daemon-tracked `AcpProxy` PIDs.
        #[serde(default)]
        force_kill_after_timeout: bool,
    },
    /// Fetches current daemon settings.
    GetSettings,
    /// Applies partial daemon settings update.
    UpdateSettings {
        /// Settings patch.
        patch: DaemonSettingsPatch,
    },
    /// Fetches full runtime proxy configuration (including optional secret password).
    ///
    /// Allowed ONLY for `IpcClientRole::AcpProxy` workers; rejected with
    /// [`IpcErrorCode::Forbidden`] for `Cli` and `UsageProbe` clients.
    GetRuntimeProxyConfig,
    /// Tests connectivity to the configured or draft network proxy.
    TestProxy {
        /// Saved or draft proxy connectivity test parameters.
        request: ProxyTestRequest,
    },
    /// Returns cached `InitializeResponse` JSON (probing via `BackgroundAgySemaphore` if stale/missing)
    /// along with authenticated account count for instant zero-account `initialize`.
    GetCachedInitialize {
        /// Optional explicit `agy` binary override.
        agy_binary: Option<PathBuf>,
    },
    /// Returns the merged union model catalog and per-model `thought_level` options.
    GetUnionModelCatalog,
    /// Replaces discovered model entitlements for an account.
    SyncAccountModels {
        /// Target account ID.
        account_id: AccountId,
        /// Discovered models for this account.
        models: Vec<ModelEntitlement>,
    },
    /// Requests background model catalog discovery for one account.
    RefreshAccountModels {
        /// Target account ID.
        account_id: AccountId,
    },
    /// Acquires an exclusive connection-scoped in-memory lock on `session_id`.
    AcquireSessionLock {
        /// Native UUID v4 `sessionId`.
        session_id: String,
        /// Optional requested model ID.
        requested_model: Option<String>,
        /// Owning `proxy-session` PID.
        owner_pid: u32,
    },
    /// Records or clears the live upstream `agy` child PID for crash-recovery checks.
    UpdateSessionUpstreamPid {
        /// Native UUID v4 `sessionId`.
        session_id: String,
        /// Upstream `agy` child PID, or `None` when stopped/idle-evicted.
        upstream_pid: Option<u32>,
    },
    /// Releases a held connection-scoped session lock.
    ReleaseSessionLock {
        /// Native UUID v4 `sessionId`.
        session_id: String,
    },
    /// Acquires a connection-scoped `account_lease` for a session.
    AcquireAccountLease {
        /// Native UUID v4 `sessionId`.
        session_id: String,
        /// Optional requested model ID.
        requested_model: Option<String>,
        /// Sticky/preferred account ID if resuming or continuing a session.
        preferred_account_id: Option<AccountId>,
        /// Accounts already excluded during the current attempt/turn.
        excluded_accounts: Vec<AccountId>,
        /// Allows cooled-down fallback for non-prompt operations (`session/new`, `session/list`).
        allow_cooled_down_for_non_prompt: bool,
    },
    /// Releases a held `account_lease` without penalizing the account (e.g., idle eviction).
    ReleaseAccountLease {
        /// Native UUID v4 `sessionId`.
        session_id: String,
        /// Account being released.
        account_id: AccountId,
    },
    /// Atomically records reactive cooldown/auth failure for `failed_account_id`, releases its
    /// lease, selects the next eligible account, and acquires the replacement lease in one step.
    FailoverLease {
        /// Native UUID v4 `sessionId`.
        session_id: String,
        /// Account that encountered quota exhaustion / unentitled 404 / auth error / crash.
        failed_account_id: AccountId,
        /// Active requested model ID.
        requested_model: Option<String>,
        /// Switch reason recorded in `failover_events`.
        reason: SwitchReason,
        /// Optional cooldown scope to persist.
        cooldown_scope: Option<CooldownScope>,
        /// Optional cooldown reason to persist.
        cooldown_reason: Option<CooldownReason>,
        /// Optional cooldown reset timestamp.
        reset_at: Option<DateTime<Utc>>,
        /// Optional updated auth status for `failed_account_id`.
        mark_auth_status: Option<AuthStatus>,
        /// Accounts already tried and excluded for this turn.
        excluded_accounts: Vec<AccountId>,
        /// Safe diagnostic detail for `failover_events`.
        detail: Option<String>,
    },
    /// Reports a completed or failed turn outcome for telemetry and cooldown updates.
    RecordTurnOutcome {
        /// Native UUID v4 `sessionId`.
        session_id: String,
        /// Account that executed the turn.
        account_id: AccountId,
        /// Model ID used for the turn.
        model_id: Option<String>,
        /// Classified turn outcome.
        classification: TurnOutcomeClassification,
    },
    /// Persists updated session metadata in SQLite `sessions`.
    SaveSessionState {
        /// Session state snapshot (excluding `mcpServers`).
        state: PersistedSessionState,
    },
    /// Fetches persisted session metadata for `session/resume` or `session/load`.
    GetSessionState {
        /// Native UUID v4 `sessionId`.
        session_id: String,
    },
    /// Removes stale `sessions` rows whose `.db` files were externally deleted.
    PruneMissingSessions {
        /// Session IDs still present under `<shared>/conversations/`.
        existing_session_ids: Vec<String>,
    },
    /// Deletes a session row and associated shared session artifacts.
    DeleteSession {
        /// Native UUID v4 `sessionId`.
        session_id: String,
    },
    /// Computes pool-aggregated `usage --json` output (optionally awaiting a cold-cache probe).
    GetPoolUsage {
        /// Whether to trigger and await a bounded primary-account probe if snapshots are cold.
        wait_for_cold_probe: bool,
        /// Maximum milliseconds to wait for a cold-cache probe (e.g., `< 25_000`).
        max_wait_ms: u64,
    },
    /// Allocates a staged isolated directory for `agy-acp-proxy acp --login`.
    CreateStagedLoginAccount {
        /// Account label.
        label: String,
        /// Optional email hint.
        email_hint: Option<String>,
        /// Optional notes.
        notes: Option<String>,
        /// Optional tier.
        tier: Option<String>,
    },
    /// Commits a staged `acp --login` directory into the pool after upstream exit code `0`.
    CommitStagedLoginAccount {
        /// Staged ID returned by [`IpcRequest::CreateStagedLoginAccount`].
        staged_id: String,
        /// Isolated `GEMINI_HOME` path prepared during login.
        gemini_home: PathBuf,
        /// Detected upstream `agy` version, if known.
        agy_version: Option<String>,
    },
    /// Cleans up a staged `acp --login` directory when login is cancelled or fails.
    AbortStagedLoginAccount {
        /// Staged ID to discard.
        staged_id: String,
    },
    /// Synchronizes the non-secret T3 Drop-In sentinel token file (`proxy-pool-managed\n`).
    SyncDropInSentinel,
    /// Acknowledges completion of an `EvictAccountLease` drain for a specific session.
    NotifyAccountLeaseDrained {
        /// Drained account ID.
        account_id: AccountId,
        /// Session ID drained.
        session_id: String,
    },
    /// Control-plane query: pool overview.
    Overview,
    /// Control-plane query: list accounts.
    ListAccounts,
    /// Control-plane action: start interactive Web UI / CLI login flow.
    StartLogin {
        /// Login request details.
        req: StartLoginRequest,
    },
    /// Control-plane query: get login flow status.
    GetLoginFlow {
        /// Flow identifier.
        flow_id: String,
    },
    /// Control-plane action: submit OAuth code/callback to waiting flow.
    SubmitLogin {
        /// Flow identifier.
        flow_id: String,
        /// Authorization code or callback URL.
        code_or_url: String,
    },
    /// Control-plane action: cancel login flow.
    CancelLogin {
        /// Flow identifier.
        flow_id: String,
    },
    /// Control-plane action: drain and re-authenticate an existing account.
    RefreshAuth {
        /// Target account ID.
        account_id: AccountId,
    },
    /// Control-plane action: trigger quota refresh.
    RefreshQuota {
        /// Specific account ID, or `None` for all accounts.
        account_id: Option<AccountId>,
    },
    /// Control-plane action: clear active cooldowns for an account.
    ClearCooldown {
        /// Target account ID.
        account_id: AccountId,
    },
    /// Control-plane action: reorder account priority ranks atomically.
    ReorderAccounts {
        /// Full ordered slice of account IDs.
        ordered_ids: Vec<AccountId>,
    },
    /// Control-plane action: update account metadata.
    UpdateAccount {
        /// Target account ID.
        account_id: AccountId,
        /// Metadata patch.
        patch: AccountPatch,
    },
    /// Control-plane action: delete an account safely.
    DeleteAccount {
        /// Target account ID.
        account_id: AccountId,
        /// Whether to force-drain live leases via `EvictAccountLease`.
        force_drain: bool,
    },
    /// Control-plane query: list model-group overrides.
    ListModelGroupOverrides,
    /// Control-plane action: replace model-group overrides.
    SetModelGroupOverrides {
        /// New override rules.
        overrides: Vec<ModelGroupOverride>,
    },
    /// Control-plane query/action: run doctor checks (optionally repairing links).
    Doctor {
        /// Whether to repair broken shared/config links.
        repair_links: bool,
    },
    /// Control-plane query: list tracked sessions.
    ListSessions,
    /// Control-plane query: list recent failover audit events.
    ListFailoverEvents {
        /// Maximum number of events to return.
        limit: usize,
    },
    /// Ensures the daemon's embedded Web UI is bound to the requested host/port, dynamically
    /// rebinding the listener without restarting the daemon or dropping active ACP sessions.
    EnsureWebUi {
        /// Optional bind host (`127.0.0.1`, `tailscale`, `auto`, `0.0.0.0`, or an IP address).
        /// When `None`, preserves the currently active bind mode.
        bind_host: Option<String>,
        /// Optional TCP port. When `None`, preserves the currently bound port.
        port: Option<u16>,
    },
}

impl fmt::Debug for IpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello {
                client_pid,
                client_role,
                protocol_version,
                ..
            } => f
                .debug_struct("Hello")
                .field("auth_token", &"[REDACTED]")
                .field("client_pid", client_pid)
                .field("client_role", client_role)
                .field("protocol_version", protocol_version)
                .finish(),
            Self::SubmitLogin { flow_id, .. } => f
                .debug_struct("SubmitLogin")
                .field("flow_id", flow_id)
                .field("code_or_url", &"[REDACTED]")
                .finish(),
            Self::UpdateSettings { patch } => f
                .debug_struct("UpdateSettings")
                .field("patch", patch)
                .finish(),
            Self::TestProxy { request } => f
                .debug_struct("TestProxy")
                .field("request", request)
                .finish(),
            other => {
                // Delegate via serde JSON summary or explicit short tag to avoid holding secrets.
                let variant_name = serde_json::to_value(other)
                    .ok()
                    .and_then(|v| v.get("method").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "IpcRequest".to_owned());
                f.debug_tuple("IpcRequest").field(&variant_name).finish()
            }
        }
    }
}

/// Structured IPC error codes returned inside [`IpcResponse::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    /// Missing or invalid per-boot authentication token.
    Unauthorized,
    /// Authenticated client role is not permitted to invoke this RPC method.
    Forbidden,
    /// Malformed or invalid request arguments.
    InvalidRequest,
    /// Requested resource was not found.
    NotFound,
    /// Conflicting resource state or active lease block.
    Conflict,
    /// Session is already locked by another live `proxy-session` process.
    SessionLocked,
    /// No eligible account is currently available.
    NoEligibleAccount,
    /// Zero authenticated accounts exist in the pool.
    AllAccountsUnauthenticated,
    /// All eligible accounts are currently in cooldown.
    AllAccountsCooledDown,
    /// No eligible account is entitled to serve the requested model.
    NoEntitledAccount,
    /// Unexpected internal daemon error.
    Internal,
}

/// Identity of a daemon-tracked `AcpProxy` client that remained active past drain timeout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemainingClientInfo {
    /// Server-assigned connection identifier.
    pub conn_id: u64,
    /// Client OS PID reported in `Hello`.
    pub pid: u32,
    /// Process start timestamp (Unix seconds) observed at `Hello` registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_secs: Option<u64>,
}

/// Outcome returned by [`IpcRequest::DrainClients`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainClientsReport {
    /// Number of connected `AcpProxy` clients sent `DrainAndExit`.
    pub notified_clients: usize,
    /// Number of notified clients that exited cleanly within the drain window.
    pub drained_clients: usize,
    /// Tracked client PIDs forcefully terminated after timeout (only when `force_kill_after_timeout` is `true`).
    #[serde(default)]
    pub force_terminated_pids: Vec<u32>,
    /// Tracked clients still active when `DrainClients` returned.
    #[serde(default)]
    pub remaining_clients: Vec<RemainingClientInfo>,
    /// `true` if `timeout_ms` elapsed while one or more tracked clients were still active.
    pub timed_out: bool,
}

/// Responses sent from `daemon` to `proxy-session` / `cli`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    /// Generic success with no payload.
    Ok,
    /// Handshake acknowledgment after valid [`IpcRequest::Hello`].
    HelloAck {
        /// Negotiated IPC wire protocol version.
        protocol_version: u32,
        /// Daemon PID.
        daemon_pid: u32,
        /// Daemon binary version string.
        binary_version: String,
        /// SHA-256 hex fingerprint of the running daemon executable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binary_fingerprint: Option<String>,
        /// Backwards-compatible IPC capability tokens advertised by the daemon.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
    },
    /// Outcome of [`IpcRequest::DrainClients`].
    ClientsDrained(DrainClientsReport),
    /// Current daemon settings.
    Settings(DaemonSettings),
    /// Full runtime proxy configuration delivered strictly to `IpcClientRole::AcpProxy` workers.
    RuntimeProxyConfig(ProxyRuntimeConfig),
    /// Proxy connectivity test result.
    ProxyTest(ProxyTestResult),
    /// Cached upstream `InitializeResponse` payload and pool auth readiness count.
    CachedInitialize {
        /// Cached upstream JSON result, if probed.
        initialize_json: Option<Value>,
        /// Cache validity key.
        key: Option<CachedBinaryKey>,
        /// Discovered `agy --version`, if known.
        agy_version: Option<String>,
        /// Number of currently enabled authenticated accounts in the pool.
        authenticated_accounts: usize,
    },
    /// Merged union model catalog.
    UnionCatalog(UnionModelCatalog),
    /// Session lock acquired along with any prior persisted session state.
    SessionLockAcquired {
        /// Locked session UUID v4.
        session_id: String,
        /// Previously persisted session state, if any.
        existing_state: Option<PersistedSessionState>,
    },
    /// Account lease granted for a session.
    AccountLeaseAcquired {
        /// Routing decision and selected account record.
        decision: RoutingDecision,
    },
    /// Atomic failover lease granted after persisting cooldown/auth update.
    FailoverLeaseGranted {
        /// Replacement routing decision and account record.
        decision: RoutingDecision,
        /// Inserted `failover_events` row ID.
        failover_event_id: i64,
    },
    /// Persisted session state lookup result.
    SessionState(Option<PersistedSessionState>),
    /// Pool-aggregated `usage --json` output.
    PoolUsage(PoolUsageOutput),
    /// Allocated staged directory for `acp --login`.
    StagedLoginAccount {
        /// Staged flow ID.
        staged_id: String,
        /// Isolated `GEMINI_HOME` path prepared for `--login`.
        gemini_home: PathBuf,
    },
    /// Newly committed account record.
    CommittedAccount(AccountRecord),
    /// Pool overview response.
    Overview(PoolOverview),
    /// Listed account summaries.
    Accounts(Vec<AccountSummary>),
    /// Login flow status.
    LoginFlow(LoginFlowState),
    /// Model-group overrides list.
    ModelGroupOverrides(Vec<ModelGroupOverride>),
    /// Doctor report.
    Doctor(DoctorReport),
    /// Active sessions list.
    Sessions(Vec<ActiveSessionSummary>),
    /// Failover events list.
    FailoverEvents(Vec<FailoverEventRecord>),
    /// Confirmed live Web UI endpoint after [`IpcRequest::EnsureWebUi`].
    WebUiReady {
        /// Advertised base Web UI URL (without `#token=`).
        web_ui_url: String,
        /// All socket addresses currently bound by the Web UI server.
        bound_addrs: Vec<String>,
    },
    /// Structured error payload.
    Error {
        /// Machine-readable error code.
        code: IpcErrorCode,
        /// Human-readable error message.
        message: String,
        /// Optional RFC3339 reset timestamp (populated for [`IpcErrorCode::AllAccountsCooledDown`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reset_at: Option<DateTime<Utc>>,
    },
}

impl IpcResponse {
    /// Constructs an [`IpcResponse::Error`] without a reset timestamp.
    pub fn error(code: IpcErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
            reset_at: None,
        }
    }

    /// Constructs an [`IpcResponse::Error`] with an optional reset timestamp.
    pub fn error_with_reset_at(
        code: IpcErrorCode,
        message: impl Into<String>,
        reset_at: Option<DateTime<Utc>>,
    ) -> Self {
        Self::Error {
            code,
            message: message.into(),
            reset_at,
        }
    }
}
