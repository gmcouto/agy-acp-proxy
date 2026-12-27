//! Per-session upstream `agy` lifecycle actor, zero-output buffering, reactive inspection,
//! `toolOutlivesPrompt` awareness, Drop-In MCP mirroring, and atomic failover execution.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime};

use agy_proxy_acp_protocol::{
    AcpGeneration, AcpReader, AcpWriter, AuthLoginRequest, CancelNotification, ConfigOptionUpdate,
    DOWNSTREAM_AGENT_ID_START, EmptyMetaResponse, ForkSessionRequest, InitializeRequest,
    InitializeResponse, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, LoadSessionRequest, McpServer, PromptRequest, PromptResponse,
    RequestIdRemapper, ResumeSessionRequest, SessionConfigOption, SessionSetupResponse,
    SessionUpdate, SessionUpdateEnvelope, SetConfigOptionRequest, SetConfigOptionResponse,
    SetSessionModeRequest, SetSessionModelRequest, StateUpdate, ToolCallUpdate, UpstreamTarget,
    decode_elicitation_response, detect_generation, encode_elicitation_response_for_method,
    find_model_config_option, find_thought_level_config_option, is_valid_uuid_v4, methods,
};
use agy_proxy_core::{
    AccountId, AccountRecord, AuthStatus, CooldownReason, CooldownScope, DaemonSettings,
    IpcErrorCode, PersistedSessionState, ProxyRuntimeConfig, SwitchReason,
    TurnOutcomeClassification, normalize_path_best_effort, tmp_root,
};
use agy_proxy_quota::{
    TurnStepBaseline, classify_rpc_error, inspect_turn_outcome_resilient, snapshot_baseline,
    snapshot_steered_baseline,
};
use agy_proxy_runtime::{
    AgyVersionCapabilities, DEFAULT_MCP_READY_TIMEOUT, DEFAULT_SHUTDOWN_GRACE, DiscoveredAgyBinary,
    EnvMode, IsolatedTempDir, ManagedAgyProcess, build_spawn_env_from_process,
    default_user_gemini_dir, ensure_canonical_shared_root, is_disk_full_exit,
    mirror_builtin_skills, provision_account_home, wait_for_account_mcp_ready_with_log,
};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin};
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cli_args::AcpProxyLaunchArgs;
use crate::config_cache::{CachedRuntimeConfig, synthesized_client_generation};
use crate::error::ProxySessionError;
use crate::ipc_bridge::{DaemonBridge, FailoverLeaseParams, infer_cooldown_scope};

const INIT_RPC_TIMEOUT: Duration = Duration::from_secs(90);
const SETUP_RPC_TIMEOUT: Duration = Duration::from_secs(90);
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BUFFERED_UPDATES: usize = 64;
const MAX_BUFFERED_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_FAILOVERS_CAP: usize = 16;

/// Tracks the number of in-flight turns and session-bootstrap operations using a
/// `tokio::sync::watch` channel so idle transitions (`>0 -> 0`) can never suffer lost wakeups.
#[derive(Debug, Clone)]
pub struct ActiveWorkTracker {
    tx: Arc<watch::Sender<usize>>,
}

impl Default for ActiveWorkTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII guard decrementing [`ActiveWorkTracker`] on drop across normal completion,
/// cancellation, error, or actor exit.
#[derive(Debug)]
pub struct ActiveWorkGuard {
    tx: Arc<watch::Sender<usize>>,
}

impl ActiveWorkTracker {
    /// Creates a new tracker starting at zero active operations.
    pub fn new() -> Self {
        let (tx, _) = watch::channel(0usize);
        Self { tx: Arc::new(tx) }
    }

    /// Increments the active work count and returns an RAII guard that decrements on drop.
    pub fn enter(&self) -> ActiveWorkGuard {
        self.tx.send_modify(|n| *n = n.saturating_add(1));
        ActiveWorkGuard {
            tx: Arc::clone(&self.tx),
        }
    }

    /// Returns the current number of active tracked operations.
    pub fn count(&self) -> usize {
        *self.tx.borrow()
    }

    /// Returns a `watch::Receiver<usize>` whose `wait_for(|&n| n == 0)` is immune to lost wakeups.
    pub fn subscribe(&self) -> watch::Receiver<usize> {
        self.tx.subscribe()
    }
}

impl Drop for ActiveWorkGuard {
    fn drop(&mut self) {
        self.tx.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// Shared handle to write downstream JSON-RPC frames (`stdout`) and route agent->client callback
/// responses back to the owning session actor or bootstrap caller.
#[derive(Clone)]
pub struct DownstreamSink {
    tx: mpsc::Sender<JsonRpcMessage>,
    next_downstream_id: Arc<AtomicI32>,
    callback_routes: Arc<StdMutex<HashMap<i32, CallbackTarget>>>,
}

enum CallbackTarget {
    Session(mpsc::Sender<SessionCommand>),
    Oneshot(oneshot::Sender<JsonRpcResponse>),
}

impl std::fmt::Debug for DownstreamSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownstreamSink").finish()
    }
}

impl DownstreamSink {
    /// Creates a new downstream sink writing all ACP frames via `tx`.
    pub fn new(tx: mpsc::Sender<JsonRpcMessage>) -> Self {
        Self {
            tx,
            next_downstream_id: Arc::new(AtomicI32::new(DOWNSTREAM_AGENT_ID_START)),
            callback_routes: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    /// Sends an arbitrary downstream [`JsonRpcMessage`].
    pub async fn send_message(&self, msg: JsonRpcMessage) -> Result<(), ProxySessionError> {
        self.tx
            .send(msg)
            .await
            .map_err(|_| ProxySessionError::Protocol("downstream ACP stdout closed".to_owned()))
    }

    /// Sends a downstream JSON-RPC success response.
    pub async fn send_response(
        &self,
        id: JsonRpcId,
        result: Value,
    ) -> Result<(), ProxySessionError> {
        self.send_message(JsonRpcMessage::Response(JsonRpcResponse::result(
            id, result,
        )))
        .await
    }

    /// Sends a downstream JSON-RPC error response.
    pub async fn send_error(
        &self,
        id: JsonRpcId,
        error: JsonRpcError,
    ) -> Result<(), ProxySessionError> {
        self.send_message(JsonRpcMessage::Response(JsonRpcResponse::error(id, error)))
            .await
    }

    /// Sends a downstream JSON-RPC notification.
    pub async fn send_notification(
        &self,
        method: impl Into<String>,
        params: Option<Value>,
    ) -> Result<(), ProxySessionError> {
        self.send_message(JsonRpcMessage::Notification(JsonRpcNotification::new(
            method, params,
        )))
        .await
    }

    /// Allocates a globally unique downstream `i32` request ID for an Agent->Client callback
    /// belonging to `session_tx`, transmits the request downstream, and returns the ID.
    pub async fn send_agent_request_for_session(
        &self,
        session_tx: &mpsc::Sender<SessionCommand>,
        method: String,
        params: Option<Value>,
    ) -> Result<i32, ProxySessionError> {
        let id = self.allocate_id()?;
        if let Ok(mut guard) = self.callback_routes.lock() {
            guard.insert(id, CallbackTarget::Session(session_tx.clone()));
        }
        let msg = JsonRpcMessage::Request(JsonRpcRequest::new(JsonRpcId::from(id), method, params));
        if let Err(err) = self.send_message(msg).await {
            self.remove_callback_route(id);
            return Err(err);
        }
        Ok(id)
    }

    /// Sends an Agent->Client callback during bootstrap (before a session actor exists) and
    /// awaits the client's response via a oneshot channel.
    pub async fn send_agent_request_oneshot(
        &self,
        method: String,
        params: Option<Value>,
    ) -> Result<JsonRpcResponse, ProxySessionError> {
        let id = self.allocate_id()?;
        let (tx, rx) = oneshot::channel();
        if let Ok(mut guard) = self.callback_routes.lock() {
            guard.insert(id, CallbackTarget::Oneshot(tx));
        }
        let msg = JsonRpcMessage::Request(JsonRpcRequest::new(JsonRpcId::from(id), method, params));
        if let Err(err) = self.send_message(msg).await {
            self.remove_callback_route(id);
            return Err(err);
        }
        rx.await.map_err(|_| {
            ProxySessionError::Protocol(
                "downstream client disconnected before answering callback".to_owned(),
            )
        })
    }

    /// Removes a pending callback route when a session clears callbacks.
    pub fn remove_callback_route(&self, downstream_id: i32) {
        if let Ok(mut guard) = self.callback_routes.lock() {
            guard.remove(&downstream_id);
        }
    }

    /// Routes an incoming client JSON-RPC response to the owning session or oneshot waiter.
    pub async fn route_client_response(&self, resp: JsonRpcResponse) -> bool {
        let Some(num_id) = resp.id.as_positive_i32() else {
            return false;
        };
        let target = {
            let Ok(mut guard) = self.callback_routes.lock() else {
                return false;
            };
            guard.remove(&num_id)
        };
        match target {
            Some(CallbackTarget::Session(tx)) => {
                let _ = tx
                    .send(SessionCommand::CallbackResponse {
                        downstream_id: num_id,
                        response: resp,
                    })
                    .await;
                true
            }
            Some(CallbackTarget::Oneshot(tx)) => {
                let _ = tx.send(resp);
                true
            }
            None => false,
        }
    }

    fn allocate_id(&self) -> Result<i32, ProxySessionError> {
        loop {
            let cur = self.next_downstream_id.load(Ordering::Relaxed);
            let next = if cur >= i32::MAX - 1 {
                DOWNSTREAM_AGENT_ID_START
            } else {
                cur + 1
            };
            if self
                .next_downstream_id
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(cur);
            }
        }
    }
}

/// Complete session metadata preserved across lazy restarts and cross-account failovers.
#[derive(Debug, Clone)]
pub struct SessionMetadata {
    /// Native 1:1 UUID v4 `sessionId`.
    pub session_id: String,
    /// Currently assigned backend account ID.
    pub active_account_id: AccountId,
    /// Canonical working directory.
    pub cwd: PathBuf,
    /// Additional allowed workspace directories.
    pub additional_directories: Vec<PathBuf>,
    /// In-memory MCP server definitions (never persisted to SQLite).
    pub mcp_servers: Vec<McpServer>,
    /// Session `_meta` payload (`_meta.antigravity.systemPrompt.append`, etc.).
    pub session_meta: Option<Map<String, Value>>,
    /// Unknown top-level session setup fields (`extraRoots`, etc.).
    pub extra: Map<String, Value>,
    /// Selected model display slug (buffered until `session/prompt`).
    pub selected_model: Option<String>,
    /// Resolved router catalog model slug (`None` for unlisted custom models).
    pub routing_model: Option<String>,
    /// `true` once the client explicitly invoked `session/set_config_option("model", ...)`,
    /// `session/set_model`, or `--model`. Ensures `sync_config_to_session` binds the model on
    /// upstream `agy` even when it matches the advertised `currentValue` (`resendCurrentValue`).
    pub model_explicitly_set: bool,
    /// Selected `thought_level` slug.
    pub selected_thought_level: Option<String>,
    /// Selected mode slug.
    pub selected_mode: Option<String>,
    /// Additional non-model/thought/mode option selections.
    pub selected_options: Map<String, Value>,
    /// Latest known base `SessionConfigOption` shapes (e.g. modes, extra options).
    pub base_options: Vec<SessionConfigOption>,
    /// Last turn completion timestamp.
    pub last_turn_at: Option<DateTime<Utc>>,
}

impl SessionMetadata {
    /// Converts persistent fields (excluding `mcp_servers`) into [`PersistedSessionState`].
    pub fn to_persisted_state(&self) -> PersistedSessionState {
        let mut opts = self.selected_options.clone();
        if let Some(tl) = &self.selected_thought_level {
            opts.insert("thought_level".to_owned(), Value::String(tl.clone()));
        } else {
            opts.remove("thought_level");
        }
        PersistedSessionState {
            session_id: self.session_id.clone(),
            active_account_id: self.active_account_id.clone(),
            cwd: self.cwd.clone(),
            selected_model: self.selected_model.clone(),
            selected_mode: self.selected_mode.clone(),
            selected_options: opts,
            additional_directories: self.additional_directories.clone(),
            session_meta: self.session_meta.as_ref().map(|m| Value::Object(m.clone())),
            last_turn_at: self.last_turn_at,
            updated_at: Utc::now(),
        }
    }

    /// Reconstructs [`SessionMetadata`] from daemon SQLite [`PersistedSessionState`] when
    /// hydrating an uncached `session/load` / `session/resume`.
    pub fn from_persisted(
        state: &PersistedSessionState,
        config: &CachedRuntimeConfig,
        mcp_override: Option<Vec<McpServer>>,
        additional_dirs_override: Option<Vec<PathBuf>>,
        meta_override: Option<Map<String, Value>>,
        extra_override: Map<String, Value>,
    ) -> Self {
        let mut selected_options = state.selected_options.clone();
        let selected_thought_level = selected_options
            .remove("thought_level")
            .and_then(|v| v.as_str().map(str::to_owned));

        let routing_model = state.selected_model.as_deref().and_then(|m| {
            config
                .resolve_model_selection(m, &[])
                .ok()
                .and_then(|res| res.routing_model)
        });

        let session_meta = meta_override.or_else(|| {
            state
                .session_meta
                .as_ref()
                .and_then(Value::as_object)
                .cloned()
        });

        Self {
            session_id: state.session_id.clone(),
            active_account_id: state.active_account_id.clone(),
            cwd: state.cwd.clone(),
            additional_directories: additional_dirs_override
                .unwrap_or_else(|| state.additional_directories.clone()),
            mcp_servers: mcp_override.unwrap_or_default(),
            session_meta,
            extra: extra_override,
            selected_model: state.selected_model.clone(),
            routing_model,
            model_explicitly_set: state.selected_model.is_some(),
            selected_thought_level,
            selected_mode: state.selected_mode.clone(),
            selected_options,
            base_options: Vec::new(),
            last_turn_at: state.last_turn_at,
        }
    }

    /// Builds a proxy-internal [`ResumeSessionRequest`] for transparent cross-account handover,
    /// preserving in-memory `mcpServers`, `_meta`, `additionalDirectories`, and `extra` fields
    /// while leaving `replayFrom` `None` so history replay is skipped/suppressed.
    pub fn build_internal_resume_request(&self) -> ResumeSessionRequest {
        ResumeSessionRequest {
            session_id: self.session_id.clone(),
            cwd: self.cwd.to_string_lossy().into_owned(),
            additional_directories: if self.additional_directories.is_empty() {
                None
            } else {
                Some(
                    self.additional_directories
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                )
            },
            mcp_servers: if self.mcp_servers.is_empty() {
                None
            } else {
                Some(self.mcp_servers.clone())
            },
            replay_from: None,
            meta: self.session_meta.clone(),
            extra: self.extra.clone(),
        }
    }

    /// Updates `base_options` and initial defaults from an upstream [`SessionSetupResponse`]
    /// without clobbering user selections already buffered in memory.
    pub fn seed_from_setup_response(&mut self, setup: &SessionSetupResponse) {
        if let Some(opts) = &setup.config_options {
            self.base_options = opts.clone();
            let upstream_model = find_model_config_option(opts).and_then(|o| o.current_value_str());
            if self.selected_model.is_none()
                && let Some(model) = upstream_model
            {
                self.selected_model = Some(model.to_owned());
                if self.routing_model.is_none() {
                    self.routing_model = Some(model.to_owned());
                }
            }
            if self.selected_thought_level.is_none()
                && self.selected_model.as_deref() == upstream_model
                && let Some(tl) =
                    find_thought_level_config_option(opts).and_then(|o| o.current_value_str())
            {
                self.selected_thought_level = Some(tl.to_owned());
            }
            if self.selected_mode.is_none()
                && let Some(mode) = opts
                    .iter()
                    .find(|o| o.is_mode_option())
                    .and_then(|o| o.current_value_str())
            {
                self.selected_mode = Some(mode.to_owned());
            }
        } else {
            if self.selected_model.is_none()
                && let Some(models) = &setup.models
            {
                self.selected_model = Some(models.current_model_id.clone());
                if self.routing_model.is_none() {
                    self.routing_model = Some(models.current_model_id.clone());
                }
            }
            if self.selected_mode.is_none()
                && let Some(modes) = &setup.modes
            {
                self.selected_mode = Some(modes.current_mode_id.clone());
            }
        }
    }
}

/// Event emitted by the upstream child stdout reader task.
#[derive(Debug)]
pub enum UpstreamStreamEvent {
    /// Decoded JSON-RPC frame from upstream `agy`.
    Message(JsonRpcMessage),
    /// Codec decode/parse error while reading upstream stdout.
    ReadError(String),
    /// Upstream stdout hit EOF.
    Eof,
}

/// Errors encountered while spawning, initializing, or authenticating an upstream `agy` child.
#[derive(Debug)]
pub enum UpstreamSpawnFailure {
    /// Upstream rejected `initialize` / `authenticate` / setup with an auth/account failure
    /// requiring failover to a replacement account.
    AuthRejected {
        /// Classified auth failure (`AccountAuthFailed`, `ValidationRequired`, etc.).
        classification: TurnOutcomeClassification,
        /// Non-secret diagnostic summary.
        detail: String,
    },
    /// Fatal/non-auth failure mapped cleanly via [`ProxySessionError`].
    Fatal(ProxySessionError),
}

impl From<ProxySessionError> for UpstreamSpawnFailure {
    fn from(err: ProxySessionError) -> Self {
        Self::Fatal(err)
    }
}

/// Categorizes failures returned by [`LiveUpstream::sync_config_to_session`] so pre-turn
/// model-exclusive failover only triggers when upstream explicitly rejects the `model` option.
#[derive(Debug)]
pub enum ConfigSyncError {
    /// Upstream rejected the `model` config option with JSON-RPC `-32602` (`INVALID_PARAMS`).
    ModelRejected(ProxySessionError),
    /// Any other failure during config sync (`mode`, `thought_level`, extra options, transport,
    /// timeout, or non-`-32602` upstream RPC errors).
    Other(ProxySessionError),
}

impl ConfigSyncError {
    /// Unwraps the underlying [`ProxySessionError`].
    pub fn into_proxy_error(self) -> ProxySessionError {
        match self {
            Self::ModelRejected(err) | Self::Other(err) => err,
        }
    }
}

/// Live isolated upstream `agy acp` process bound to one backend account for one session.
pub struct LiveUpstream {
    /// Managed `agy` child process + isolated temp dir guard.
    pub process: ManagedAgyProcess,
    /// NDJSON writer targeting upstream stdin.
    pub writer: AcpWriter<ChildStdin>,
    /// Upstream<->Downstream JSON-RPC ID remapper.
    pub remapper: RequestIdRemapper,
    /// Account record running this child.
    pub account: AccountRecord,
    /// Negotiated ACP protocol generation (`Gen1` vs `Gen2`).
    pub generation: AcpGeneration,
    /// Capabilities reported by upstream `initialize`.
    pub init_response: InitializeResponse,
    /// Discovered version capabilities of the `agy` binary.
    pub version_caps: Option<AgyVersionCapabilities>,
    /// Timestamp captured immediately prior to spawn (used for `mcp/` mtime comparison).
    pub spawned_at: SystemTime,
    /// Effective log file path passed to this upstream `agy` child (`--log-file` / `--cli_log_file`
    /// or per-child `<isolated_temp>/agy.log`), used for `GetMcpServerStates` readiness polling
    /// and disk-full crash diagnosis.
    pub effective_log_file: Option<PathBuf>,
    /// Effective runtime proxy fingerprint injected when this child was spawned.
    pub(crate) spawned_proxy_fingerprint: String,
    /// Initial `configOptions` reported by upstream on `session/new` / `session/resume`.
    pub base_options: Vec<SessionConfigOption>,
    /// Whether `base_options` authoritatively describes `applied_model`'s full option set
    /// (including whether `thought_level` exists for it). Cleared if a model switch used legacy
    /// `session/set_model` or returned an empty / partial `configOptions` snapshot.
    pub base_options_authoritative: bool,
    /// Model slug currently active on this live upstream child.
    pub applied_model: Option<String>,
    /// `true` once a model selection RPC (`session/set_config_option("model", ...)` or
    /// `session/set_model`) has succeeded on this live child (`AntigravityAcpSupport.ts`
    /// `resendCurrentValue` parity).
    pub model_bound: bool,
    /// `thought_level` currently active on this live upstream child.
    pub applied_thought_level: Option<String>,
    /// Mode currently active on this live upstream child.
    pub applied_mode: Option<String>,
    /// Extra config options currently active on this live upstream child.
    pub applied_extra: Map<String, Value>,
    /// Inbound upstream JSON-RPC stream.
    pub rx: mpsc::Receiver<UpstreamStreamEvent>,
    reader_task: JoinHandle<()>,
    stderr_task: JoinHandle<()>,
}

impl std::fmt::Debug for LiveUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveUpstream")
            .field("pid", &self.process.pid())
            .field("account_id", &self.account.id)
            .field("generation", &self.generation)
            .field("spawned_proxy_fingerprint", &self.spawned_proxy_fingerprint)
            .finish()
    }
}

impl LiveUpstream {
    /// Spawns `agy acp`, runs `initialize`, validates generation parity, and completes
    /// `authenticate` / `auth/login` against `account`.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_and_init(
        agy_bin: &DiscoveredAgyBinary,
        launch_args: &AcpProxyLaunchArgs,
        settings: &DaemonSettings,
        runtime_proxy: &ProxyRuntimeConfig,
        data_dir: &Path,
        account: &AccountRecord,
        cwd: &Path,
        client_init: &InitializeRequest,
        downstream: &DownstreamSink,
    ) -> Result<Self, UpstreamSpawnFailure> {
        Self::spawn_and_init_inner(
            agy_bin,
            launch_args,
            settings,
            runtime_proxy,
            data_dir,
            account,
            cwd,
            client_init,
            downstream,
            None,
            None,
            false,
        )
        .await
    }

    /// Spawns `agy acp` and rejects any upstream `initialize` generation differing from
    /// `expected_generation`.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_and_init_expected(
        agy_bin: &DiscoveredAgyBinary,
        launch_args: &AcpProxyLaunchArgs,
        settings: &DaemonSettings,
        runtime_proxy: &ProxyRuntimeConfig,
        data_dir: &Path,
        account: &AccountRecord,
        cwd: &Path,
        client_init: &InitializeRequest,
        downstream: &DownstreamSink,
        expected_generation: Option<AcpGeneration>,
    ) -> Result<Self, UpstreamSpawnFailure> {
        Self::spawn_and_init_inner(
            agy_bin,
            launch_args,
            settings,
            runtime_proxy,
            data_dir,
            account,
            cwd,
            client_init,
            downstream,
            expected_generation,
            None,
            false,
        )
        .await
    }

    /// Cancellable variant of [`Self::spawn_and_init`] used during failover handoffs.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_and_init_cancellable(
        agy_bin: &DiscoveredAgyBinary,
        launch_args: &AcpProxyLaunchArgs,
        settings: &DaemonSettings,
        runtime_proxy: &ProxyRuntimeConfig,
        data_dir: &Path,
        account: &AccountRecord,
        cwd: &Path,
        client_init: &InitializeRequest,
        downstream: &DownstreamSink,
        cancel: CancellationToken,
    ) -> Result<Self, UpstreamSpawnFailure> {
        Self::spawn_and_init_inner(
            agy_bin,
            launch_args,
            settings,
            runtime_proxy,
            data_dir,
            account,
            cwd,
            client_init,
            downstream,
            None,
            Some(cancel),
            true,
        )
        .await
    }

    /// Cancellable variant of [`Self::spawn_and_init_expected`] enforcing generation parity.
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_and_init_cancellable_expected(
        agy_bin: &DiscoveredAgyBinary,
        launch_args: &AcpProxyLaunchArgs,
        settings: &DaemonSettings,
        runtime_proxy: &ProxyRuntimeConfig,
        data_dir: &Path,
        account: &AccountRecord,
        cwd: &Path,
        client_init: &InitializeRequest,
        downstream: &DownstreamSink,
        expected_generation: Option<AcpGeneration>,
        cancel: CancellationToken,
    ) -> Result<Self, UpstreamSpawnFailure> {
        Self::spawn_and_init_inner(
            agy_bin,
            launch_args,
            settings,
            runtime_proxy,
            data_dir,
            account,
            cwd,
            client_init,
            downstream,
            expected_generation,
            Some(cancel),
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_and_init_inner(
        agy_bin: &DiscoveredAgyBinary,
        launch_args: &AcpProxyLaunchArgs,
        settings: &DaemonSettings,
        runtime_proxy: &ProxyRuntimeConfig,
        data_dir: &Path,
        account: &AccountRecord,
        cwd: &Path,
        client_init: &InitializeRequest,
        downstream: &DownstreamSink,
        expected_generation: Option<AcpGeneration>,
        cancel: Option<CancellationToken>,
        truncate_caller_log: bool,
    ) -> Result<Self, UpstreamSpawnFailure> {
        ensure_canonical_shared_root(&settings.canonical_shared_root)
            .map_err(ProxySessionError::from)?;
        let user_gemini_dir = default_user_gemini_dir();
        provision_account_home(
            &account.gemini_home,
            &settings.canonical_shared_root,
            user_gemini_dir.as_deref(),
        )
        .map_err(ProxySessionError::from)?;

        let proxy_tmp = tmp_root(data_dir);
        let isolated_temp = IsolatedTempDir::create(&proxy_tmp).map_err(ProxySessionError::from)?;
        let spawned_proxy_fingerprint = runtime_proxy.fingerprint();
        let env = build_spawn_env_from_process(
            EnvMode::Acp {
                gemini_home: &account.gemini_home,
                temp_dir: isolated_temp.path(),
            },
            Some(runtime_proxy),
        );
        let mut acp_args = launch_args.build_upstream_acp_args(&account.gemini_home);
        let effective_log_file = if let Some(caller_log) = launch_args
            .log_file
            .as_ref()
            .or(launch_args.cli_log_file.as_ref())
        {
            if truncate_caller_log && caller_log.is_file() {
                // Clear prior child's HTTP port / crash lines so T3's first-match regex reads
                // this replacement child's port cleanly (`AntigravityAcpSupport.ts`).
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(caller_log);
            }
            Some(caller_log.clone())
        } else {
            let child_log = isolated_temp.path().join("agy.log");
            acp_args.push(std::ffi::OsString::from("--log-file"));
            acp_args.push(child_log.as_os_str().to_os_string());
            Some(child_log)
        };
        let canonical_cwd = normalize_path_best_effort(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        let spawned_at = SystemTime::now();

        let mut process =
            ManagedAgyProcess::spawn(&agy_bin.path, &acp_args, &canonical_cwd, env, isolated_temp)
                .map_err(ProxySessionError::from)?;

        let stdin = process.take_stdin().ok_or_else(|| {
            ProxySessionError::Protocol("upstream agy stdin pipe unavailable".to_owned())
        })?;
        let stdout = process.take_stdout().ok_or_else(|| {
            ProxySessionError::Protocol("upstream agy stdout pipe unavailable".to_owned())
        })?;
        let stderr = process.take_stderr();

        let (tx, rx) = mpsc::channel(256);
        let reader_task = spawn_upstream_stdout_reader(stdout, tx);
        let stderr_task = spawn_upstream_stderr_logger(stderr, account.id.clone());

        let mut upstream = Self {
            process,
            writer: AcpWriter::new(stdin),
            remapper: RequestIdRemapper::new(),
            account: account.clone(),
            generation: AcpGeneration::Gen1,
            init_response: InitializeResponse {
                protocol_version: 1,
                agent_capabilities: None,
                capabilities: None,
                auth_methods: None,
                agent_info: None,
                info: None,
                meta: None,
                extra: Map::new(),
            },
            version_caps: agy_bin.capabilities.clone(),
            spawned_at,
            effective_log_file,
            spawned_proxy_fingerprint,
            base_options: Vec::new(),
            base_options_authoritative: false,
            applied_model: None,
            model_bound: false,
            applied_thought_level: None,
            applied_mode: None,
            applied_extra: Map::new(),
            rx,
            reader_task,
            stderr_task,
        };

        let init_params = match serde_json::to_value(client_init) {
            Ok(v) => v,
            Err(err) => {
                upstream.shutdown().await;
                return Err(ProxySessionError::from(err).into());
            }
        };

        let init_val = match run_cancellable(
            cancel.as_ref(),
            upstream.send_internal_rpc(
                methods::INITIALIZE,
                Some(init_params),
                INIT_RPC_TIMEOUT,
                downstream,
                true,
            ),
        )
        .await
        {
            Ok(val) => val,
            Err(err) => {
                let fail = classify_spawn_rpc_error(err);
                upstream.shutdown().await;
                return Err(fail);
            }
        };

        let generation = detect_generation(&init_val);
        if let Some(expected) = expected_generation
            && generation != expected
        {
            upstream.shutdown().await;
            return Err(UpstreamSpawnFailure::Fatal(ProxySessionError::Protocol(
                format!(
                    "upstream agy reported ACP {generation:?}, which conflicts with negotiated client ACP {expected:?}"
                ),
            )));
        }
        let init_resp: InitializeResponse = match serde_json::from_value(init_val) {
            Ok(parsed) => parsed,
            Err(err) => {
                upstream.shutdown().await;
                return Err(ProxySessionError::from(err).into());
            }
        };
        upstream.generation = generation;
        upstream.init_response = init_resp;

        let auth_method_name = match generation {
            AcpGeneration::Gen1 => methods::AUTHENTICATE,
            AcpGeneration::Gen2 => methods::AUTH_LOGIN,
        };
        let selected_auth_id = upstream
            .init_response
            .auth_methods
            .as_ref()
            .and_then(|list| {
                list.iter()
                    .find(|m| m.effective_id() == "oauth-personal" && !m.is_terminal())
                    .or_else(|| list.iter().find(|m| !m.is_terminal()))
                    .map(|m| m.effective_id().to_owned())
            })
            .unwrap_or_else(|| "oauth-personal".to_owned());

        let auth_req = AuthLoginRequest {
            method_id: selected_auth_id,
            meta: None,
            extra: Map::new(),
        };
        let auth_params = match serde_json::to_value(auth_req) {
            Ok(v) => v,
            Err(err) => {
                upstream.shutdown().await;
                return Err(ProxySessionError::from(err).into());
            }
        };

        if let Err(err) = run_cancellable(
            cancel.as_ref(),
            upstream.send_internal_rpc(
                auth_method_name,
                Some(auth_params),
                INIT_RPC_TIMEOUT,
                downstream,
                true,
            ),
        )
        .await
        {
            let fail = classify_spawn_rpc_error(err);
            upstream.shutdown().await;
            return Err(fail);
        }

        if let Some(t3_profile) = settings.t3_profile_dir.clone() {
            let acct_home = account.gemini_home.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = mirror_builtin_skills(&acct_home, &t3_profile);
            })
            .await;
        }

        Ok(upstream)
    }

    /// Returns the OS PID of this live upstream `agy` child process.
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    /// Gracefully terminates the child process tree, checks whether the exit indicates a full disk
    /// (`code == 2` + Go log line) before retiring the isolated temp directory, reaps the temp
    /// directory, and aborts reader tasks.
    pub async fn shutdown_checking_disk_full(mut self) -> bool {
        self.reader_task.abort();
        let status = self
            .process
            .graceful_shutdown_keep_temp(DEFAULT_SHUTDOWN_GRACE)
            .await
            .ok()
            .flatten();
        let exit_code = status.and_then(|s| s.code());
        let disk_full = is_disk_full_exit(exit_code, self.effective_log_file.as_deref());
        let _ = self.process.reap_temp_dir().await;
        let _ = tokio::time::timeout(Duration::from_millis(500), self.stderr_task).await;
        disk_full
    }

    /// Gracefully terminates the child process tree, awaits full exit (checkpointing SQLite WAL),
    /// reaps the isolated per-process temp directory, and aborts reader tasks.
    pub async fn shutdown(self) {
        let _ = self.shutdown_checking_disk_full().await;
    }

    /// Sends an internal JSON-RPC request to upstream `agy` and awaits its correlated response
    /// with a fixed overall deadline, handling interleaved Agent->Client callbacks and optionally
    /// suppressing replay updates.
    pub async fn send_internal_rpc(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout_dur: Duration,
        downstream: &DownstreamSink,
        suppress_replay: bool,
    ) -> Result<Value, ProxySessionError> {
        self.send_internal_rpc_inner(
            method,
            params,
            timeout_dur,
            downstream,
            suppress_replay,
            false,
        )
        .await
    }

    /// Sends an internal JSON-RPC request whose `timeout_dur` resets on every incoming upstream
    /// notification or callback (`t3code/AcpSessionRuntime.ts` 90s activity-resetting replay
    /// timeout for `session/load`, `session/resume`, and `session/fork`).
    pub async fn send_internal_rpc_with_inactivity_timeout(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout_dur: Duration,
        downstream: &DownstreamSink,
        suppress_replay: bool,
    ) -> Result<Value, ProxySessionError> {
        self.send_internal_rpc_inner(
            method,
            params,
            timeout_dur,
            downstream,
            suppress_replay,
            true,
        )
        .await
    }

    async fn send_internal_rpc_inner(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout_dur: Duration,
        downstream: &DownstreamSink,
        suppress_replay: bool,
        reset_timeout_on_activity: bool,
    ) -> Result<Value, ProxySessionError> {
        let upstream_id = self.remapper.allocate_upstream_internal()?;
        let req = JsonRpcRequest::new(JsonRpcId::from(upstream_id), method.to_owned(), params);
        self.writer.write_request(&req).await?;

        let fut = async {
            loop {
                let maybe_ev = if reset_timeout_on_activity {
                    tokio::time::timeout(timeout_dur, self.rx.recv())
                        .await
                        .map_err(|_| {
                            ProxySessionError::Protocol(format!(
                                "timed out after {}s of inactivity waiting for upstream {method}",
                                timeout_dur.as_secs()
                            ))
                        })?
                } else {
                    self.rx.recv().await
                };

                let ev = maybe_ev.ok_or_else(|| {
                    ProxySessionError::Protocol(format!(
                        "upstream agy exited unexpectedly while awaiting {method} response"
                    ))
                })?;

                match ev {
                    UpstreamStreamEvent::Eof => {
                        return Err(ProxySessionError::Protocol(format!(
                            "upstream agy closed stdout while awaiting {method} response"
                        )));
                    }
                    UpstreamStreamEvent::ReadError(msg) => {
                        return Err(ProxySessionError::Protocol(format!(
                            "upstream agy stdout decode error during {method}: {msg}"
                        )));
                    }
                    UpstreamStreamEvent::Message(JsonRpcMessage::Response(resp)) => {
                        if resp.id.as_positive_i32() == Some(upstream_id) {
                            return resp.into_result().map_err(ProxySessionError::UpstreamRpc);
                        }
                    }
                    UpstreamStreamEvent::Message(JsonRpcMessage::Notification(notif)) => {
                        if !suppress_replay && !is_config_option_update_notif(&notif) {
                            downstream
                                .send_message(JsonRpcMessage::Notification(notif))
                                .await?;
                        }
                    }
                    UpstreamStreamEvent::Message(JsonRpcMessage::Request(agent_req)) => {
                        let method_name = agent_req.method.clone();
                        let client_resp = downstream
                            .send_agent_request_oneshot(method_name.clone(), agent_req.params)
                            .await?;
                        let translated =
                            translate_callback_response(&method_name, agent_req.id, client_resp)?;
                        self.writer.write_response(&translated).await?;
                    }
                }
            }
        };

        if reset_timeout_on_activity {
            fut.await
        } else {
            tokio::time::timeout(timeout_dur, fut).await.map_err(|_| {
                ProxySessionError::Protocol(format!(
                    "timed out after {}s waiting for upstream {method}",
                    timeout_dur.as_secs()
                ))
            })?
        }
    }

    /// Writes pending config mutations (`mode`, `model`, `thought_level`, extra options) directly
    /// onto the upstream stdin pipe without awaiting replies on `self.rx`, preserving strict pipe
    /// ordering before a concurrent follow-up `session/prompt` while an earlier prompt remains
    /// open on the wire (`t3code/packages/provider-acp/src/server/adapter.ts` `retireFinishedSilentPrompt`).
    pub async fn write_pending_config_nonblocking(
        &mut self,
        meta: &SessionMetadata,
    ) -> Result<(), ProxySessionError> {
        let sid = &meta.session_id;

        if let Some(mode) = meta.selected_mode.as_deref()
            && self.applied_mode.as_deref() != Some(mode)
        {
            let (method, params) = if let Some(mode_config_id) = self
                .base_options
                .iter()
                .find(|o| o.is_mode_option())
                .map(|o| o.effective_id().to_owned())
            {
                let req =
                    SetConfigOptionRequest::select(self.generation, sid, &mode_config_id, mode);
                (
                    methods::SESSION_SET_CONFIG_OPTION,
                    serde_json::to_value(req)?,
                )
            } else {
                let req = SetSessionModeRequest {
                    session_id: sid.clone(),
                    mode_id: mode.to_owned(),
                    meta: None,
                    extra: Map::new(),
                };
                (methods::SESSION_SET_MODE, serde_json::to_value(req)?)
            };
            let id = self.remapper.allocate_upstream_internal()?;
            let rpc = JsonRpcRequest::new(JsonRpcId::from(id), method.to_owned(), Some(params));
            self.writer.write_request(&rpc).await?;
            self.applied_mode = Some(mode.to_owned());
        }

        if let Some(display_model) = meta.selected_model.as_deref() {
            let upstream_model = self
                .pick_upstream_model_slug(display_model, meta.routing_model.as_deref())
                .to_owned();
            if self.applied_model.as_deref() != Some(upstream_model.as_str())
                || (!self.model_bound && meta.model_explicitly_set)
            {
                let model_config_id = find_model_config_option(&self.base_options)
                    .map(|o| o.effective_id().to_owned())
                    .unwrap_or_else(|| "model".to_owned());
                let req = SetConfigOptionRequest::select(
                    self.generation,
                    sid,
                    &model_config_id,
                    upstream_model.as_str(),
                );
                let params = serde_json::to_value(req)?;
                let id = self.remapper.allocate_upstream_internal()?;
                let rpc = JsonRpcRequest::new(
                    JsonRpcId::from(id),
                    methods::SESSION_SET_CONFIG_OPTION.to_owned(),
                    Some(params),
                );
                self.writer.write_request(&rpc).await?;
                self.applied_model = Some(upstream_model);
                self.model_bound = true;
                self.base_options_authoritative = false;
                self.applied_thought_level = None;
            }
        }

        if let Some(thought) = meta.selected_thought_level.as_deref()
            && self.applied_thought_level.as_deref() != Some(thought)
        {
            let (should_apply, thought_config_id) = decide_thought_level_sync(
                &self.base_options,
                self.base_options_authoritative,
                thought,
            );
            if should_apply {
                let req = SetConfigOptionRequest::select(
                    self.generation,
                    sid,
                    &thought_config_id,
                    thought,
                );
                let params = serde_json::to_value(req)?;
                let id = self.remapper.allocate_upstream_internal()?;
                let rpc = JsonRpcRequest::new(
                    JsonRpcId::from(id),
                    methods::SESSION_SET_CONFIG_OPTION.to_owned(),
                    Some(params),
                );
                self.writer.write_request(&rpc).await?;
                self.applied_thought_level = Some(thought.to_owned());
            }
        }

        for (key, value) in &meta.selected_options {
            if self.applied_extra.get(key) != Some(value) {
                let value_type = if value.is_boolean() {
                    Some("boolean".to_owned())
                } else {
                    match self.generation {
                        AcpGeneration::Gen1 => None,
                        AcpGeneration::Gen2 => Some("id".to_owned()),
                    }
                };
                let req = SetConfigOptionRequest {
                    session_id: sid.clone(),
                    config_id: key.clone(),
                    value_type,
                    value: value.clone(),
                    meta: None,
                    extra: Map::new(),
                };
                let params = serde_json::to_value(req)?;
                let id = self.remapper.allocate_upstream_internal()?;
                let rpc = JsonRpcRequest::new(
                    JsonRpcId::from(id),
                    methods::SESSION_SET_CONFIG_OPTION.to_owned(),
                    Some(params),
                );
                self.writer.write_request(&rpc).await?;
                self.applied_extra.insert(key.clone(), value.clone());
            }
        }

        Ok(())
    }

    /// Flushes any pending `mode` / `model` / `thought_level` / extra config differences onto this
    /// live upstream child before issuing `session/prompt`.
    pub async fn sync_config_to_session(
        &mut self,
        meta: &SessionMetadata,
        downstream: &DownstreamSink,
    ) -> Result<(), ConfigSyncError> {
        let sid = &meta.session_id;

        if let Some(mode) = meta.selected_mode.as_deref()
            && self.applied_mode.as_deref() != Some(mode)
        {
            if let Some(mode_config_id) = self
                .base_options
                .iter()
                .find(|o| o.is_mode_option())
                .map(|o| o.effective_id().to_owned())
            {
                let req =
                    SetConfigOptionRequest::select(self.generation, sid, &mode_config_id, mode);
                let params = serde_json::to_value(req)
                    .map_err(|e| ConfigSyncError::Other(ProxySessionError::from(e)))?;
                let resp_val = self
                    .send_internal_rpc(
                        methods::SESSION_SET_CONFIG_OPTION,
                        Some(params),
                        CONTROL_RPC_TIMEOUT,
                        downstream,
                        true,
                    )
                    .await
                    .map_err(ConfigSyncError::Other)?;
                if let Ok(parsed) = serde_json::from_value::<SetConfigOptionResponse>(resp_val)
                    && !parsed.config_options.is_empty()
                    && find_model_config_option(&parsed.config_options).is_some()
                {
                    self.base_options = parsed.config_options;
                }
            } else {
                let req = SetSessionModeRequest {
                    session_id: sid.clone(),
                    mode_id: mode.to_owned(),
                    meta: None,
                    extra: Map::new(),
                };
                let params = serde_json::to_value(req)
                    .map_err(|e| ConfigSyncError::Other(ProxySessionError::from(e)))?;
                self.send_internal_rpc(
                    methods::SESSION_SET_MODE,
                    Some(params),
                    CONTROL_RPC_TIMEOUT,
                    downstream,
                    true,
                )
                .await
                .map_err(ConfigSyncError::Other)?;
            }
            self.applied_mode = Some(mode.to_owned());
        }

        if let Some(display_model) = meta.selected_model.as_deref() {
            let upstream_model = self
                .pick_upstream_model_slug(display_model, meta.routing_model.as_deref())
                .to_owned();
            if self.applied_model.as_deref() != Some(upstream_model.as_str())
                || (!self.model_bound && meta.model_explicitly_set)
            {
                let model_config_id = find_model_config_option(&self.base_options)
                    .map(|o| o.effective_id().to_owned())
                    .unwrap_or_else(|| "model".to_owned());
                let req = SetConfigOptionRequest::select(
                    self.generation,
                    sid,
                    &model_config_id,
                    upstream_model.as_str(),
                );
                let params = serde_json::to_value(req)
                    .map_err(|e| ConfigSyncError::Other(ProxySessionError::from(e)))?;
                let result = self
                    .send_internal_rpc(
                        methods::SESSION_SET_CONFIG_OPTION,
                        Some(params),
                        CONTROL_RPC_TIMEOUT,
                        downstream,
                        true,
                    )
                    .await;
                let mut updated_from_response = false;
                match result {
                    Ok(resp_val) => {
                        if let Ok(parsed) =
                            serde_json::from_value::<SetConfigOptionResponse>(resp_val)
                            && !parsed.config_options.is_empty()
                            && let Some(actual_model) =
                                find_model_config_option(&parsed.config_options)
                                    .and_then(|o| o.current_value_str())
                                    .map(str::to_owned)
                        {
                            let matched = actual_model == upstream_model
                                || meta.routing_model.as_deref() == Some(actual_model.as_str());
                            if !matched && meta.routing_model.is_some() {
                                self.base_options = parsed.config_options;
                                self.base_options_authoritative = true;
                                self.applied_model = Some(actual_model.clone());
                                self.applied_thought_level =
                                    find_thought_level_config_option(&self.base_options)
                                        .and_then(|o| o.current_value_str().map(str::to_owned));
                                return Err(ConfigSyncError::ModelRejected(
                                    ProxySessionError::UpstreamRpc(JsonRpcError::new(
                                        agy_proxy_acp_protocol::INVALID_PARAMS,
                                        format!(
                                            "upstream remained on model '{actual_model}' instead of requested '{upstream_model}'"
                                        ),
                                    )),
                                ));
                            }
                            self.base_options = parsed.config_options;
                            self.base_options_authoritative = matched;
                            self.applied_thought_level =
                                find_thought_level_config_option(&self.base_options)
                                    .and_then(|o| o.current_value_str().map(str::to_owned));
                            updated_from_response = true;
                        } else {
                            self.base_options_authoritative = false;
                        }
                    }
                    Err(err) => {
                        // Fallback to legacy `session/set_model` ONLY if upstream rejected the method itself.
                        if matches!(&err, ProxySessionError::UpstreamRpc(rpc) if rpc.code == -32601)
                        {
                            let legacy = SetSessionModelRequest {
                                session_id: sid.clone(),
                                model_id: upstream_model.clone(),
                                meta: None,
                                extra: Map::new(),
                            };
                            let legacy_params = serde_json::to_value(legacy)
                                .map_err(|e| ConfigSyncError::Other(ProxySessionError::from(e)))?;
                            self.send_internal_rpc(
                                methods::SESSION_SET_MODEL,
                                Some(legacy_params),
                                CONTROL_RPC_TIMEOUT,
                                downstream,
                                true,
                            )
                            .await
                            .map_err(|legacy_err| {
                                if matches!(
                                    &legacy_err,
                                    ProxySessionError::UpstreamRpc(rpc) if rpc.code == -32602
                                ) {
                                    ConfigSyncError::ModelRejected(legacy_err)
                                } else {
                                    ConfigSyncError::Other(legacy_err)
                                }
                            })?;
                            self.base_options_authoritative = false;
                        } else if matches!(
                            &err,
                            ProxySessionError::UpstreamRpc(rpc) if rpc.code == -32602
                        ) {
                            return Err(ConfigSyncError::ModelRejected(err));
                        } else {
                            return Err(ConfigSyncError::Other(err));
                        }
                    }
                }
                self.applied_model = Some(upstream_model);
                self.model_bound = true;
                if !updated_from_response {
                    // Switching model via legacy `session/set_model` or an empty/partial
                    // `configOptions` response leaves `self.base_options` stale for the old model;
                    // reset `applied_thought_level` and do not trust stale `base_options` below.
                    self.applied_thought_level = None;
                }
            }
        }

        if let Some(thought) = meta.selected_thought_level.as_deref()
            && self.applied_thought_level.as_deref() != Some(thought)
        {
            let (should_apply, thought_config_id) = decide_thought_level_sync(
                &self.base_options,
                self.base_options_authoritative,
                thought,
            );
            if should_apply {
                let req = SetConfigOptionRequest::select(
                    self.generation,
                    sid,
                    &thought_config_id,
                    thought,
                );
                let params = serde_json::to_value(req)
                    .map_err(|e| ConfigSyncError::Other(ProxySessionError::from(e)))?;
                let resp_val = self
                    .send_internal_rpc(
                        methods::SESSION_SET_CONFIG_OPTION,
                        Some(params),
                        CONTROL_RPC_TIMEOUT,
                        downstream,
                        true,
                    )
                    .await
                    .map_err(ConfigSyncError::Other)?;
                if let Ok(parsed) = serde_json::from_value::<SetConfigOptionResponse>(resp_val)
                    && !parsed.config_options.is_empty()
                    && find_model_config_option(&parsed.config_options).is_some()
                {
                    self.base_options = parsed.config_options;
                }
                self.applied_thought_level = Some(thought.to_owned());
            } else {
                tracing::debug!(
                    account_id = %self.account.id,
                    model = ?self.applied_model,
                    thought_level = %thought,
                    "skipping thought_level sync because active upstream model does not support it"
                );
            }
        }

        for (key, value) in &meta.selected_options {
            if self.applied_extra.get(key) != Some(value) {
                let value_type = if value.is_boolean() {
                    Some("boolean".to_owned())
                } else {
                    match self.generation {
                        AcpGeneration::Gen1 => None,
                        AcpGeneration::Gen2 => Some("id".to_owned()),
                    }
                };
                let req = SetConfigOptionRequest {
                    session_id: sid.clone(),
                    config_id: key.clone(),
                    value_type,
                    value: value.clone(),
                    meta: None,
                    extra: Map::new(),
                };
                let params = serde_json::to_value(req)
                    .map_err(|e| ConfigSyncError::Other(ProxySessionError::from(e)))?;
                self.send_internal_rpc(
                    methods::SESSION_SET_CONFIG_OPTION,
                    Some(params),
                    CONTROL_RPC_TIMEOUT,
                    downstream,
                    true,
                )
                .await
                .map_err(ConfigSyncError::Other)?;
                self.applied_extra.insert(key.clone(), value.clone());
            }
        }

        Ok(())
    }

    /// Updates `base_options` and tracked `applied_*` fields from an upstream [`SessionSetupResponse`].
    pub fn record_setup_response(&mut self, setup: &SessionSetupResponse) {
        self.model_bound = false;
        if let Some(opts) = &setup.config_options {
            self.base_options = opts.clone();
            self.applied_model = find_model_config_option(opts)
                .and_then(|o| o.current_value_str().map(str::to_owned));
            self.base_options_authoritative = self.applied_model.is_some();
            self.applied_thought_level = find_thought_level_config_option(opts)
                .and_then(|o| o.current_value_str().map(str::to_owned));
            self.applied_mode = opts
                .iter()
                .find(|o| o.is_mode_option())
                .and_then(|o| o.current_value_str().map(str::to_owned));
            for opt in opts {
                if !opt.is_model_option()
                    && !opt.is_thought_level_option()
                    && !opt.is_mode_option()
                    && let Some(val) = &opt.current_value
                {
                    self.applied_extra
                        .insert(opt.effective_id().to_owned(), val.clone());
                }
            }
        } else {
            self.base_options_authoritative = false;
            if let Some(models) = &setup.models {
                self.applied_model = Some(models.current_model_id.clone());
            }
            if let Some(modes) = &setup.modes {
                self.applied_mode = Some(modes.current_mode_id.clone());
            }
        }
    }

    fn pick_upstream_model_slug<'a>(
        &'a self,
        display_model: &'a str,
        routing_model: Option<&'a str>,
    ) -> &'a str {
        if let Some(model_opt) = find_model_config_option(&self.base_options) {
            let items = model_opt.select_items();
            if items.iter().any(|i| i.value == display_model) {
                return display_model;
            }
            if let Some(base) = routing_model
                && items.iter().any(|i| i.value == base)
            {
                return base;
            }
        }
        display_model
    }
}

/// Determines whether `thought_level` should be synced to upstream (and under which config ID).
///
/// Only trusts `base_options` to skip `thought_level` when `base_options_authoritative` is `true`
/// (populated from a setup response or a `model` `SetConfigOptionResponse` containing a matching
/// `model` option). Switching via legacy `session/set_model` or receiving an empty/partial
/// `SetConfigOptionResponse` clears `base_options_authoritative`, in which case we still send
/// `thought_level`.
fn decide_thought_level_sync(
    base_options: &[SessionConfigOption],
    base_options_authoritative: bool,
    requested_thought: &str,
) -> (bool, String) {
    if !base_options_authoritative {
        let config_id = find_thought_level_config_option(base_options)
            .map(|o| o.effective_id().to_owned())
            .unwrap_or_else(|| "thought_level".to_owned());
        return (true, config_id);
    }

    match find_thought_level_config_option(base_options) {
        None => (false, "thought_level".to_owned()),
        Some(tl_opt) => {
            let config_id = tl_opt.effective_id().to_owned();
            let items = tl_opt.select_items();
            if !items.is_empty() && !items.iter().any(|i| i.value == requested_thought) {
                (false, config_id)
            } else {
                (true, config_id)
            }
        }
    }
}

/// Serializes a [`JsonRpcError`] into a Gen 2 `state_update.error` payload, preserving structured
/// `data` (such as `{"reason": "AUTH_REQUIRED"}`) alongside `code` and `message`.
fn rpc_error_to_gen2_value(rpc_err: &JsonRpcError) -> Value {
    let mut obj = Map::new();
    obj.insert("code".to_owned(), json!(rpc_err.code));
    obj.insert("message".to_owned(), Value::String(rpc_err.message.clone()));
    if let Some(data) = &rpc_err.data {
        obj.insert("data".to_owned(), data.clone());
    }
    Value::Object(obj)
}

/// Commands dispatched by [`crate::proxy::AcpProxyServer`] to an active session actor.
pub enum SessionCommand {
    /// Client-initiated `session/load` or `session/resume` on an already-known session.
    LoadOrResume {
        /// Original ACP method (`session/load` or `session/resume`).
        method: String,
        /// Deserialized JSON parameters.
        params: Value,
        /// Reply channel returning rewritten [`SessionSetupResponse`].
        reply: oneshot::Sender<Result<SessionSetupResponse, ProxySessionError>>,
    },
    /// Forks this session into a new 1:1 native UUID v4 session.
    Fork {
        /// Fork request payload.
        req: ForkSessionRequest,
        /// Reply channel returning cloned metadata + setup response for the forked session.
        reply: oneshot::Sender<Result<ForkedSessionResult, ProxySessionError>>,
    },
    /// Deferred `session/set_config_option`.
    SetConfigOption {
        /// Config mutation payload.
        req: SetConfigOptionRequest,
        /// Reply channel returning rewritten [`SetConfigOptionResponse`].
        reply: oneshot::Sender<Result<SetConfigOptionResponse, ProxySessionError>>,
    },
    /// Deferred legacy `session/set_model`.
    SetModel {
        /// Model mutation payload.
        req: SetSessionModelRequest,
        /// Reply channel returning `{}`.
        reply: oneshot::Sender<Result<Value, ProxySessionError>>,
    },
    /// Deferred legacy `session/set_mode`.
    SetMode {
        /// Mode mutation payload.
        req: SetSessionModeRequest,
        /// Reply channel returning `{}`.
        reply: oneshot::Sender<Result<Value, ProxySessionError>>,
    },
    /// Client `session/prompt` turn request.
    Prompt {
        /// Client's original request ID (for Gen 1 final response or Gen 2 immediate `{}` ack).
        client_req_id: JsonRpcId,
        /// Prompt request payload.
        req: PromptRequest,
        /// Signals once the RPC response (Gen 1 final OR Gen 2 `{}`) is produced or errors.
        reply: oneshot::Sender<Result<PromptResponse, ProxySessionError>>,
        /// RAII active-work guard held for the entire lifetime of the resulting `ActiveTurn`.
        turn_guard: ActiveWorkGuard,
    },
    /// Client `session/cancel` notification.
    Cancel {
        /// Cancellation payload.
        req: CancelNotification,
    },
    /// Client-initiated `mcp/message` targeted at this session.
    McpMessage {
        /// Optional JSON-RPC request ID (`None` for notification).
        expects_reply: bool,
        /// Raw JSON parameters.
        params: Value,
        /// Optional reply channel.
        reply: Option<oneshot::Sender<Result<Value, ProxySessionError>>>,
    },
    /// Extension / `document/*` / `nes/*` method scoped to this session.
    Extension {
        /// Exact ACP method name.
        method: String,
        /// Raw JSON parameters.
        params: Option<Value>,
        /// Optional reply channel (`None` when sent as notification).
        reply: Option<oneshot::Sender<Result<Value, ProxySessionError>>>,
    },
    /// Downstream client answer to an Agent->Client callback request.
    CallbackResponse {
        /// Downstream callback request ID.
        downstream_id: i32,
        /// Client response payload.
        response: JsonRpcResponse,
    },
    /// Daemon push notification requesting immediate drain of `account_id`.
    EvictAccount {
        /// Target account being refreshed or deleted.
        account_id: AccountId,
        /// Human-readable drain reason.
        reason: String,
        /// Completion notifier once upstream child exited and lease/lock released.
        ack: oneshot::Sender<bool>,
    },
    /// Periodic idle-eviction tick.
    IdleTick {
        /// Current monotonic timestamp.
        now: Instant,
        /// Configured idle timeout in seconds (`0` disables eviction).
        idle_evict_secs: u64,
    },
    /// Requests recycling the live upstream child if its `spawned_proxy_fingerprint` differs from
    /// the current cached runtime proxy configuration (immediate if idle, deferred if busy).
    RecycleIfStaleProxy {
        /// Human-readable reason (e.g. `"proxy_settings_changed"`).
        reason: String,
    },
    /// Client `session/close`.
    Close {
        /// Reply channel returning `{}`.
        reply: oneshot::Sender<Result<Value, ProxySessionError>>,
    },
    /// Re-registers session lock, live upstream PID, account lease, and persisted metadata
    /// after the proxy reconnects to a restarted same-binary daemon.
    ReattachDaemon {
        /// Completion channel returning `Ok(())` on success or an error triggering retirement.
        reply: oneshot::Sender<Result<(), ProxySessionError>>,
    },
    /// Shutdown and drain triggered by `session/delete` or proxy stdin EOF.
    ShutdownAndRelease {
        /// Ack channel once upstream process exited and daemon locks/leases released.
        reply: oneshot::Sender<()>,
    },
}

/// Output returned when a session actor executes `session/fork` cleanly.
pub struct ForkedSessionResult {
    /// New forked session ID.
    pub forked_session_id: String,
    /// Rewritten response sent back to the ACP client.
    pub response: SessionSetupResponse,
    /// Cloned metadata for spawning the new independent `SessionActorHandle`.
    pub metadata: SessionMetadata,
    /// Client `InitializeRequest` inherited from parent session.
    pub client_init: InitializeRequest,
    /// Negotiated ACP protocol generation inherited from parent session.
    pub negotiated_generation: AcpGeneration,
    /// Account that owns the newly created `<forked_id>.db`.
    pub owner_account_id: AccountId,
}

/// Cheap clonable handle for interacting with a running session actor.
#[derive(Clone)]
pub struct SessionActorHandle {
    /// Native 1:1 UUID v4 `sessionId`.
    pub session_id: String,
    /// Command sender.
    pub tx: mpsc::Sender<SessionCommand>,
}

/// Shared proxy environment injected into every [`SessionActor`].
#[derive(Clone)]
pub struct SessionRuntimeContext {
    /// Local daemon IPC bridge.
    pub bridge: DaemonBridge,
    /// Parsed launch flags (`AcpProxyLaunchArgs`).
    pub launch_args: AcpProxyLaunchArgs,
    /// Cached daemon settings, `initialize` JSON, and union model catalog.
    pub config: Arc<RwLock<CachedRuntimeConfig>>,
    /// Discovered unmodified upstream `agy` binary (refreshed lazily if needed).
    pub agy_bin: Arc<RwLock<Option<DiscoveredAgyBinary>>>,
    /// Shared downstream stdout writer & callback registry.
    pub downstream: DownstreamSink,
    /// Lost-wakeup-free active work counter covering active turns and session-bootstrap tasks.
    pub active_work: ActiveWorkTracker,
}

impl SessionRuntimeContext {
    /// Returns the discovered unmodified `agy` binary, resolving lazily if not yet cached.
    pub async fn resolve_agy_binary(&self) -> Result<DiscoveredAgyBinary, ProxySessionError> {
        {
            let guard = self.agy_bin.read().await;
            if let Some(bin) = guard.as_ref() {
                return Ok(bin.clone());
            }
        }

        let explicit_path = {
            let guard = self.config.read().await;
            guard.settings.agy_binary_path.clone()
        };
        let t3_state = agy_proxy_runtime::default_t3_state_dir();
        let path_env = std::env::var("PATH").ok();
        let discovered = agy_proxy_runtime::resolve_agy_binary(
            explicit_path.as_deref(),
            t3_state.as_deref(),
            self.bridge.data_dir(),
            path_env.as_deref(),
        )?;

        let mut guard = self.agy_bin.write().await;
        *guard = Some(discovered.clone());
        Ok(discovered)
    }
}

/// Spawns a dedicated Tokio task managing one 1:1 session lifecycle and upstream child.
#[allow(clippy::too_many_arguments)]
pub fn spawn_session_actor(
    ctx: SessionRuntimeContext,
    metadata: SessionMetadata,
    client_init: InitializeRequest,
    upstream: Option<LiveUpstream>,
    lock_held: bool,
    lease_held: bool,
) -> (SessionActorHandle, JoinHandle<()>) {
    let negotiated_generation = upstream
        .as_ref()
        .map(|u| u.generation)
        .unwrap_or_else(|| synthesized_client_generation(&client_init));
    spawn_session_actor_with_generation(
        ctx,
        metadata,
        client_init,
        negotiated_generation,
        upstream,
        lock_held,
        lease_held,
    )
}

/// Spawns a session actor pinned to an explicit negotiated [`AcpGeneration`].
#[allow(clippy::too_many_arguments)]
pub fn spawn_session_actor_with_generation(
    ctx: SessionRuntimeContext,
    metadata: SessionMetadata,
    client_init: InitializeRequest,
    negotiated_generation: AcpGeneration,
    upstream: Option<LiveUpstream>,
    lock_held: bool,
    lease_held: bool,
) -> (SessionActorHandle, JoinHandle<()>) {
    let session_id = metadata.session_id.clone();
    let (tx, rx) = mpsc::channel(128);
    let actor = SessionActor {
        ctx,
        meta: metadata,
        client_init,
        negotiated_generation,
        upstream,
        lock_held,
        lease_held,
        should_exit: false,
        active_turns: VecDeque::new(),
        pending_callbacks: HashMap::new(),
        pending_internal_replies: HashMap::new(),
        in_progress_tools: HashMap::new(),
        has_gen2_background_work: false,
        queued_commands: VecDeque::new(),
        pending_proxy_recycle: false,
        last_activity: Instant::now(),
        session_tx: tx.clone(),
    };
    let join = tokio::spawn(actor.run(rx));
    (SessionActorHandle { session_id, tx }, join)
}

#[derive(Debug, Clone, Default)]
struct ToolTrackState {
    status: Option<String>,
    title: Option<String>,
    kind: Option<String>,
    raw_input: Option<Value>,
    meta_outlives: bool,
    outlives_prompt: bool,
}

#[derive(Debug, Clone)]
struct PendingCallback {
    upstream_id: JsonRpcId,
    method: String,
}

struct ActiveTurn {
    client_req_id: JsonRpcId,
    prompt_req: PromptRequest,
    upstream_req_id: Option<i32>,
    baseline: TurnStepBaseline,
    turn_baseline: TurnStepBaseline,
    reply: Option<oneshot::Sender<Result<PromptResponse, ProxySessionError>>>,
    buffered_updates: Vec<JsonRpcMessage>,
    buffered_bytes: usize,
    flushed_output: bool,
    gen2_prompt_acked: bool,
    gen2_running_emitted: bool,
    cancel_requested: bool,
    failover_attempts: usize,
    excluded_accounts: Vec<AccountId>,
    _turn_guard: ActiveWorkGuard,
}

enum InterruptAction {
    CancelRequested,
    EvictAccount {
        account_id: AccountId,
        ack: oneshot::Sender<bool>,
    },
    Shutdown(oneshot::Sender<()>),
    Close(oneshot::Sender<Result<Value, ProxySessionError>>),
}

enum HandoffOutcome {
    Ready(Box<LiveUpstream>),
    Interrupted(InterruptAction),
    Failed(ProxySessionError),
}

struct SessionActor {
    ctx: SessionRuntimeContext,
    meta: SessionMetadata,
    client_init: InitializeRequest,
    negotiated_generation: AcpGeneration,
    upstream: Option<LiveUpstream>,
    lock_held: bool,
    lease_held: bool,
    should_exit: bool,
    active_turns: VecDeque<ActiveTurn>,
    pending_callbacks: HashMap<i32, PendingCallback>,
    pending_internal_replies: HashMap<i32, oneshot::Sender<Result<Value, ProxySessionError>>>,
    in_progress_tools: HashMap<String, ToolTrackState>,
    has_gen2_background_work: bool,
    queued_commands: VecDeque<SessionCommand>,
    pending_proxy_recycle: bool,
    last_activity: Instant,
    session_tx: mpsc::Sender<SessionCommand>,
}

impl SessionActor {
    fn target_generation(&self) -> AcpGeneration {
        if let Some(up) = &self.upstream {
            return up.generation;
        }
        self.negotiated_generation
    }

    fn has_outliving_tools(&self) -> bool {
        self.has_gen2_background_work || self.in_progress_tools.values().any(|t| t.outlives_prompt)
    }

    fn is_safe_to_recycle_upstream(&self) -> bool {
        self.active_turns.is_empty()
            && self.pending_callbacks.is_empty()
            && self.pending_internal_replies.is_empty()
            && !self.has_outliving_tools()
    }

    /// Compares the live upstream child's `spawned_proxy_fingerprint` against the authoritative
    /// current `ctx.config.proxy_fingerprint`. If stale and idle, stops the child cleanly
    /// (flushing SQLite WAL and clearing PID) and releases the account lease while keeping
    /// `self.lock_held = true`. If stale and busy, marks `pending_proxy_recycle = true`.
    async fn maybe_recycle_stale_proxy_if_idle(&mut self, reason: &str) {
        if self.upstream.is_none() {
            self.pending_proxy_recycle = false;
            return;
        }

        let current_fp = self.ctx.config.read().await.proxy_fingerprint.clone();
        let stale_account = match &self.upstream {
            Some(up) if up.spawned_proxy_fingerprint != current_fp => Some(up.account.id.clone()),
            _ => {
                self.pending_proxy_recycle = false;
                return;
            }
        };

        if !self.is_safe_to_recycle_upstream() {
            self.pending_proxy_recycle = true;
            return;
        }

        if let Some(acc_id) = stale_account {
            tracing::info!(
                session_id = %self.meta.session_id,
                account_id = %acc_id,
                reason = %reason,
                deferred = self.pending_proxy_recycle,
                "recycling idle upstream agy child due to updated proxy configuration"
            );
            self.stop_upstream_and_clear_pid().await;
            if self.lease_held {
                let _ = self
                    .ctx
                    .bridge
                    .release_account_lease(&self.meta.session_id, &acc_id)
                    .await;
                self.lease_held = false;
            }
            self.pending_proxy_recycle = false;
        }
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<SessionCommand>) {
        self.maybe_recycle_stale_proxy_if_idle("bootstrap_proxy_check")
            .await;
        let mut closed = false;
        while !closed && !self.should_exit {
            if let Some(cmd) = self.queued_commands.pop_front() {
                closed = self.handle_command(cmd, &mut cmd_rx).await;
                continue;
            }

            if let Some(up) = self.upstream.as_mut() {
                tokio::select! {
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(cmd) => closed = self.handle_command(cmd, &mut cmd_rx).await,
                            None => {
                                self.cleanup_all().await;
                                break;
                            }
                        }
                    }
                    maybe_ev = up.rx.recv() => {
                        match maybe_ev {
                            Some(ev) => self.handle_upstream_event(ev, &mut cmd_rx).await,
                            None => self.handle_upstream_disconnect(&mut cmd_rx).await,
                        }
                    }
                }
            } else {
                match cmd_rx.recv().await {
                    Some(cmd) => closed = self.handle_command(cmd, &mut cmd_rx).await,
                    None => {
                        self.cleanup_all().await;
                        break;
                    }
                }
            }
        }
    }

    async fn handle_command(
        &mut self,
        cmd: SessionCommand,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) -> bool {
        match cmd {
            SessionCommand::LoadOrResume {
                method,
                params,
                reply,
            } => {
                let res = self.on_load_or_resume(&method, params, cmd_rx).await;
                let _ = reply.send(res);
                false
            }
            SessionCommand::Fork { req, reply } => {
                let res = self.on_fork(req, cmd_rx).await;
                let _ = reply.send(res);
                false
            }
            SessionCommand::SetConfigOption { req, reply } => {
                let res = self.on_set_config_option(req).await;
                let _ = reply.send(res);
                false
            }
            SessionCommand::SetModel { req, reply } => {
                let res = self.on_set_model(req).await;
                let _ = reply.send(res);
                false
            }
            SessionCommand::SetMode { req, reply } => {
                let res = self.on_set_mode(req).await;
                let _ = reply.send(res);
                false
            }
            SessionCommand::Prompt {
                client_req_id,
                req,
                reply,
                turn_guard,
            } => {
                self.on_prompt(client_req_id, req, reply, turn_guard, cmd_rx)
                    .await;
                false
            }
            SessionCommand::Cancel { req } => {
                self.on_cancel(req).await;
                false
            }
            SessionCommand::McpMessage {
                expects_reply,
                params,
                reply,
            } => {
                self.on_session_passthrough(
                    methods::MCP_MESSAGE,
                    Some(params),
                    expects_reply,
                    reply,
                    cmd_rx,
                )
                .await;
                false
            }
            SessionCommand::Extension {
                method,
                params,
                reply,
            } => {
                let expects_reply = reply.is_some();
                self.on_session_passthrough(&method, params, expects_reply, reply, cmd_rx)
                    .await;
                false
            }
            SessionCommand::CallbackResponse {
                downstream_id,
                response,
            } => {
                self.on_callback_response(downstream_id, response).await;
                false
            }
            SessionCommand::EvictAccount {
                account_id,
                reason,
                ack,
            } => {
                let drained = self.on_evict_account(&account_id, &reason).await;
                let _ = ack.send(drained);
                false
            }
            SessionCommand::IdleTick {
                now,
                idle_evict_secs,
            } => {
                self.on_idle_tick(now, idle_evict_secs).await;
                false
            }
            SessionCommand::RecycleIfStaleProxy { reason } => {
                self.maybe_recycle_stale_proxy_if_idle(&reason).await;
                false
            }
            SessionCommand::Close { reply } => {
                let res = self.on_close().await;
                let _ = reply.send(res);
                true
            }
            SessionCommand::ReattachDaemon { reply } => {
                let res = self.on_reattach_daemon().await;
                let _ = reply.send(res);
                false
            }
            SessionCommand::ShutdownAndRelease { reply } => {
                self.abort_active_turns_with_error("Proxy session shutting down")
                    .await;
                self.cleanup_all().await;
                let _ = reply.send(());
                true
            }
        }
    }

    async fn on_set_config_option(
        &mut self,
        req: SetConfigOptionRequest,
    ) -> Result<SetConfigOptionResponse, ProxySessionError> {
        self.last_activity = Instant::now();
        let target_gen = self.target_generation();

        let config_id = req.config_id.trim();
        let is_model_mutation = config_id == "model"
            || self
                .meta
                .base_options
                .iter()
                .find(|o| o.effective_id() == config_id)
                .is_some_and(|o| o.is_model_option());

        let (resp, persisted) = {
            let cfg = self.ctx.config.read().await;
            let resp = cfg
                .apply_deferred_set_config_option(
                    &req,
                    &self.meta.base_options,
                    &mut self.meta.selected_model,
                    &mut self.meta.routing_model,
                    &mut self.meta.selected_thought_level,
                    &mut self.meta.selected_mode,
                    &mut self.meta.selected_options,
                    target_gen,
                )
                .map_err(|msg| {
                    ProxySessionError::UpstreamRpc(JsonRpcError::new(
                        agy_proxy_acp_protocol::INVALID_PARAMS,
                        msg,
                    ))
                })?;
            if is_model_mutation {
                self.meta.model_explicitly_set = true;
            }
            (resp, self.meta.to_persisted_state())
        };

        self.emit_config_option_update(&resp.config_options).await?;
        let _ = self.ctx.bridge.save_session_state(persisted).await;
        Ok(resp)
    }

    async fn on_set_model(
        &mut self,
        req: SetSessionModelRequest,
    ) -> Result<Value, ProxySessionError> {
        let synth = SetConfigOptionRequest {
            session_id: req.session_id,
            config_id: "model".to_owned(),
            value_type: None,
            value: Value::String(req.model_id),
            meta: req.meta,
            extra: req.extra,
        };
        let _ = self.on_set_config_option(synth).await?;
        serde_json::to_value(EmptyMetaResponse::default()).map_err(ProxySessionError::from)
    }

    async fn on_set_mode(
        &mut self,
        req: SetSessionModeRequest,
    ) -> Result<Value, ProxySessionError> {
        let mode_id = req.mode_id.clone();
        let synth = SetConfigOptionRequest {
            session_id: req.session_id,
            config_id: "mode".to_owned(),
            value_type: None,
            value: Value::String(mode_id.clone()),
            meta: req.meta,
            extra: req.extra,
        };
        let _ = self.on_set_config_option(synth).await?;
        self.emit_session_update_value(json!({
            "sessionUpdate": "current_mode_update",
            "currentModeId": mode_id,
        }))
        .await?;
        serde_json::to_value(EmptyMetaResponse::default()).map_err(ProxySessionError::from)
    }

    async fn on_load_or_resume(
        &mut self,
        method: &str,
        params: Value,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) -> Result<SessionSetupResponse, ProxySessionError> {
        self.last_activity = Instant::now();
        if let Ok(req) = serde_json::from_value::<ResumeSessionRequest>(params.clone()) {
            self.meta.cwd = PathBuf::from(&req.cwd);
            if let Some(dirs) = req.additional_directories {
                self.meta.additional_directories = dirs.into_iter().map(PathBuf::from).collect();
            }
            if let Some(mcps) = req.mcp_servers {
                self.meta.mcp_servers = mcps;
            }
            if let Some(m) = req.meta {
                self.meta.session_meta = Some(m);
            }
            if !req.extra.is_empty() {
                self.meta.extra = req.extra;
            }
        } else if let Ok(req) = serde_json::from_value::<LoadSessionRequest>(params.clone()) {
            self.meta.cwd = PathBuf::from(&req.cwd);
            if let Some(dirs) = req.additional_directories {
                self.meta.additional_directories = dirs.into_iter().map(PathBuf::from).collect();
            }
            if let Some(mcps) = req.mcp_servers {
                self.meta.mcp_servers = mcps;
            }
            if let Some(m) = req.meta {
                self.meta.session_meta = Some(m);
            }
            if !req.extra.is_empty() {
                self.meta.extra = req.extra;
            }
        }

        if let Some(action) = self
            .ensure_live_upstream_for_operation(true, cmd_rx)
            .await?
        {
            let err = self.handle_interrupt_immediately(action).await;
            self.release_lease_if_no_upstream().await;
            return Err(err);
        }

        let Some(up) = self.upstream.as_mut() else {
            return Err(ProxySessionError::Protocol(
                "upstream runtime missing after initialization".to_owned(),
            ));
        };

        // Client-initiated `session/load` / `session/resume`: DO NOT suppress `_meta.isReplay`!
        let val = up
            .send_internal_rpc_with_inactivity_timeout(
                method,
                Some(params),
                SETUP_RPC_TIMEOUT,
                &self.ctx.downstream,
                false,
            )
            .await?;
        let mut setup: SessionSetupResponse = serde_json::from_value(val)?;
        up.record_setup_response(&setup);
        self.meta.seed_from_setup_response(&setup);

        let settings = self.ctx.config.read().await.settings.clone();
        let _ = wait_for_account_mcp_ready_with_log(
            &up.account.gemini_home,
            settings.t3_profile_dir.as_deref(),
            up.effective_log_file.as_deref(),
            up.spawned_at,
            DEFAULT_MCP_READY_TIMEOUT,
        )
        .await;

        let target_gen = up.generation;
        {
            let cfg = self.ctx.config.read().await;
            let rewritten = cfg.build_rewritten_config_options(
                &self.meta.base_options,
                self.meta.selected_model.as_deref(),
                self.meta.selected_thought_level.as_deref(),
                self.meta.selected_mode.as_deref(),
                &self.meta.selected_options,
                target_gen,
            );
            setup.config_options = Some(rewritten);
        }
        let _ = self
            .ctx
            .bridge
            .save_session_state(self.meta.to_persisted_state())
            .await;

        Ok(setup)
    }

    async fn on_fork(
        &mut self,
        req: ForkSessionRequest,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) -> Result<ForkedSessionResult, ProxySessionError> {
        self.last_activity = Instant::now();
        if let Some(action) = self
            .ensure_live_upstream_for_operation(true, cmd_rx)
            .await?
        {
            let err = self.handle_interrupt_immediately(action).await;
            self.release_lease_if_no_upstream().await;
            return Err(err);
        }

        let Some(up) = self.upstream.as_mut() else {
            return Err(ProxySessionError::Protocol(
                "upstream runtime missing for session/fork".to_owned(),
            ));
        };
        let target_gen = up.generation;
        let owner_account_id = up.account.id.clone();

        let fork_params = serde_json::to_value(&req)?;
        let val = up
            .send_internal_rpc_with_inactivity_timeout(
                methods::SESSION_FORK,
                Some(fork_params),
                SETUP_RPC_TIMEOUT,
                &self.ctx.downstream,
                false,
            )
            .await?;
        let mut setup: SessionSetupResponse = serde_json::from_value(val)?;
        let forked_id = setup.session_id.clone().ok_or_else(|| {
            ProxySessionError::Protocol("upstream session/fork omitted sessionId".to_owned())
        })?;
        if !is_valid_uuid_v4(&forked_id) {
            return Err(ProxySessionError::Protocol(format!(
                "upstream session/fork returned non-UUID v4 sessionId '{forked_id}'"
            )));
        }

        // Immediately release `<forked_id>.db` inside the source upstream process so the new
        // forked session maintains strict 1:1 process & SQLite DB isolation.
        let close_params = json!({ "sessionId": forked_id });
        let _ = up
            .send_internal_rpc(
                methods::SESSION_CLOSE,
                Some(close_params),
                CONTROL_RPC_TIMEOUT,
                &self.ctx.downstream,
                true,
            )
            .await;

        let mut forked_meta = SessionMetadata {
            session_id: forked_id.clone(),
            active_account_id: owner_account_id.clone(),
            cwd: PathBuf::from(&req.cwd),
            additional_directories: req
                .additional_directories
                .clone()
                .map(|v| v.into_iter().map(PathBuf::from).collect())
                .unwrap_or_else(|| self.meta.additional_directories.clone()),
            mcp_servers: req
                .mcp_servers
                .clone()
                .unwrap_or_else(|| self.meta.mcp_servers.clone()),
            session_meta: req.meta.clone().or_else(|| self.meta.session_meta.clone()),
            extra: if req.extra.is_empty() {
                self.meta.extra.clone()
            } else {
                req.extra.clone()
            },
            selected_model: self.meta.selected_model.clone(),
            routing_model: self.meta.routing_model.clone(),
            model_explicitly_set: self.meta.model_explicitly_set,
            selected_thought_level: self.meta.selected_thought_level.clone(),
            selected_mode: self.meta.selected_mode.clone(),
            selected_options: self.meta.selected_options.clone(),
            base_options: setup
                .config_options
                .clone()
                .unwrap_or_else(|| self.meta.base_options.clone()),
            last_turn_at: None,
        };
        forked_meta.seed_from_setup_response(&setup);

        {
            let cfg = self.ctx.config.read().await;
            let rewritten = cfg.build_rewritten_config_options(
                &forked_meta.base_options,
                forked_meta.selected_model.as_deref(),
                forked_meta.selected_thought_level.as_deref(),
                forked_meta.selected_mode.as_deref(),
                &forked_meta.selected_options,
                target_gen,
            );
            setup.config_options = Some(rewritten);
        }

        Ok(ForkedSessionResult {
            forked_session_id: forked_id,
            response: setup,
            metadata: forked_meta,
            client_init: self.client_init.clone(),
            negotiated_generation: target_gen,
            owner_account_id,
        })
    }

    async fn on_session_passthrough(
        &mut self,
        method: &str,
        params: Option<Value>,
        expects_reply: bool,
        reply: Option<oneshot::Sender<Result<Value, ProxySessionError>>>,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        self.last_activity = Instant::now();
        match self.ensure_live_upstream_for_operation(true, cmd_rx).await {
            Ok(Some(action)) => {
                let err = self.handle_interrupt_immediately(action).await;
                self.release_lease_if_no_upstream().await;
                if let Some(tx) = reply {
                    let _ = tx.send(Err(err));
                }
                return;
            }
            Ok(None) => {}
            Err(err) => {
                self.release_lease_if_no_upstream().await;
                if let Some(tx) = reply {
                    let _ = tx.send(Err(err));
                }
                return;
            }
        }

        let turns_active = !self.active_turns.is_empty();
        let Some(up) = self.upstream.as_mut() else {
            if let Some(tx) = reply {
                let _ = tx.send(Err(ProxySessionError::Protocol(
                    "upstream runtime unavailable".to_owned(),
                )));
            }
            return;
        };

        if !expects_reply {
            let notif = JsonRpcNotification::new(method.to_owned(), params);
            if let Err(err) = up.writer.write_notification(&notif).await {
                tracing::warn!(session_id = %self.meta.session_id, error = %err, "failed forwarding notification upstream");
            }
            return;
        }

        if turns_active {
            if let Some(tx) = reply {
                match up.remapper.allocate_upstream_internal() {
                    Ok(upstream_id) => {
                        let req = JsonRpcRequest::new(
                            JsonRpcId::from(upstream_id),
                            method.to_owned(),
                            params,
                        );
                        if let Err(err) = up.writer.write_request(&req).await {
                            let _ = tx.send(Err(err.into()));
                        } else {
                            self.pending_internal_replies.insert(upstream_id, tx);
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.into()));
                    }
                }
            }
            return;
        }

        let res = up
            .send_internal_rpc(
                method,
                params,
                CONTROL_RPC_TIMEOUT,
                &self.ctx.downstream,
                false,
            )
            .await;
        if let Some(tx) = reply {
            let _ = tx.send(res);
        }
    }

    async fn on_prompt(
        &mut self,
        client_req_id: JsonRpcId,
        req: PromptRequest,
        reply: oneshot::Sender<Result<PromptResponse, ProxySessionError>>,
        turn_guard: ActiveWorkGuard,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        self.last_activity = Instant::now();

        if !self.active_turns.is_empty() {
            let supports_steering = self
                .upstream
                .as_ref()
                .and_then(|u| u.version_caps.as_ref())
                .is_some_and(|c| c.supports_prompt_steering);

            if !supports_steering {
                let _ = reply.send(Err(ProxySessionError::Protocol(
                    "concurrent prompt steering requires upstream agy >= 1.5.0".to_owned(),
                )));
                return;
            }

            let shared_root = self
                .ctx
                .config
                .read()
                .await
                .settings
                .canonical_shared_root
                .clone();
            let turn_baseline = self
                .active_turns
                .front()
                .map(|t| t.turn_baseline.clone())
                .unwrap_or_else(|| {
                    TurnStepBaseline::untrusted(&shared_root, &self.meta.session_id)
                });
            let baseline = snapshot_steered_baseline_blocking(
                &shared_root,
                &self.meta.session_id,
                &turn_baseline,
            )
            .await;

            if let Some(up) = self.upstream.as_mut()
                && let Err(err) = up.write_pending_config_nonblocking(&self.meta).await
            {
                let _ = reply.send(Err(err));
                return;
            }

            let mut turn = ActiveTurn {
                client_req_id,
                prompt_req: req,
                upstream_req_id: None,
                baseline,
                turn_baseline,
                reply: Some(reply),
                buffered_updates: Vec::new(),
                buffered_bytes: 0,
                flushed_output: false,
                gen2_prompt_acked: false,
                gen2_running_emitted: false,
                cancel_requested: false,
                failover_attempts: 0,
                excluded_accounts: Vec::new(),
                _turn_guard: turn_guard,
            };

            if let Err(err) = self.dispatch_turn_to_live_upstream(&mut turn).await {
                if let Some(tx) = turn.reply.take() {
                    let _ = tx.send(Err(err));
                }
                return;
            }
            self.active_turns.push_back(turn);
            return;
        }

        // First prompt of a turn: verify lock, pre-turn routing eligibility (unless outliving
        // tools block non-urgent pre-turn switching), lazy upstream resume, and config flush.
        if let Err(err) = self.prepare_upstream_for_new_turn(cmd_rx).await {
            let _ = reply.send(Err(err));
            return;
        }

        let shared_root = self
            .ctx
            .config
            .read()
            .await
            .settings
            .canonical_shared_root
            .clone();
        let baseline = snapshot_baseline_blocking(&shared_root, &self.meta.session_id).await;
        let turn_baseline = baseline.clone();

        let mut turn = ActiveTurn {
            client_req_id,
            prompt_req: req,
            upstream_req_id: None,
            baseline,
            turn_baseline,
            reply: Some(reply),
            buffered_updates: Vec::new(),
            buffered_bytes: 0,
            flushed_output: false,
            gen2_prompt_acked: false,
            gen2_running_emitted: false,
            cancel_requested: false,
            failover_attempts: 0,
            excluded_accounts: Vec::new(),
            _turn_guard: turn_guard,
        };

        if let Err(err) = self.dispatch_turn_to_live_upstream(&mut turn).await {
            self.active_turns.push_back(turn);
            self.handle_prompt_rpc_error_or_failover(err, cmd_rx).await;
            return;
        }
        self.active_turns.push_back(turn);
    }

    async fn prepare_upstream_for_new_turn(
        &mut self,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) -> Result<(), ProxySessionError> {
        if !self.lock_held {
            let _ = self
                .ctx
                .bridge
                .acquire_session_lock(
                    &self.meta.session_id,
                    self.meta.routing_model.as_deref(),
                    std::process::id(),
                )
                .await?;
            self.lock_held = true;
        }

        let allow_pre_turn_switch = !self.has_outliving_tools();
        let current_fp = self.ctx.config.read().await.proxy_fingerprint.clone();
        let stale_proxy = self
            .upstream
            .as_ref()
            .is_some_and(|up| up.spawned_proxy_fingerprint != current_fp);
        if stale_proxy && !allow_pre_turn_switch {
            self.pending_proxy_recycle = true;
        }
        if self.upstream.is_none() || !self.lease_held || allow_pre_turn_switch {
            let decision = self
                .ctx
                .bridge
                .acquire_account_lease(
                    &self.meta.session_id,
                    self.meta.routing_model.as_deref(),
                    Some(&self.meta.active_account_id),
                    &[],
                    false,
                )
                .await?;

            self.lease_held = true;
            let current_fp = self.ctx.config.read().await.proxy_fingerprint.clone();
            let must_switch = self.upstream.as_ref().is_some_and(|up| {
                up.account.id != decision.account.id
                    || (allow_pre_turn_switch && up.spawned_proxy_fingerprint != current_fp)
            });

            if must_switch {
                self.stop_upstream_and_clear_pid().await;
            }
            self.meta.active_account_id = decision.account.id.clone();

            if self.upstream.is_none() {
                match self
                    .spawn_and_resume_account(decision.account, true, cmd_rx)
                    .await
                {
                    HandoffOutcome::Ready(up) => {
                        self.upstream = Some(*up);
                    }
                    HandoffOutcome::Interrupted(action) => {
                        let err = self.handle_interrupt_immediately(action).await;
                        self.release_lease_if_no_upstream().await;
                        return Err(err);
                    }
                    HandoffOutcome::Failed(err) => {
                        self.release_lease_if_no_upstream().await;
                        return Err(err);
                    }
                }
            }
        }

        // Flush buffered config updates (mode -> model -> thought_level -> extra) before prompt.
        let mut config_sync_err = None;
        if let Some(up) = self.upstream.as_mut()
            && let Err(err) = up
                .sync_config_to_session(&self.meta, &self.ctx.downstream)
                .await
        {
            config_sync_err = Some(err);
        }
        if let Some(err) = config_sync_err {
            // ONLY if upstream explicitly rejected a cataloged model with -32602 during pre-turn
            // sync, cool down that model on the rejecting account and fail over cleanly.
            let mut last_err = match err {
                ConfigSyncError::ModelRejected(last_err) if self.meta.routing_model.is_some() => {
                    last_err
                }
                other => return Err(other.into_proxy_error()),
            };
            let mut failed_acc = self.meta.active_account_id.clone();
            let model_scope = self
                .meta
                .routing_model
                .clone()
                .unwrap_or_else(|| "unknown".to_owned());
            let max_hops = self.max_failovers_per_turn().await;
            let mut excluded = vec![failed_acc.clone()];
            for _ in 0..max_hops {
                self.stop_upstream_and_clear_pid().await;
                let failover_res = self
                    .ctx
                    .bridge
                    .failover_lease(FailoverLeaseParams {
                        session_id: self.meta.session_id.clone(),
                        failed_account_id: failed_acc.clone(),
                        requested_model: self.meta.routing_model.clone(),
                        reason: SwitchReason::PreTurnModelExclusive,
                        cooldown_scope: Some(CooldownScope::Model(model_scope.clone())),
                        cooldown_reason: Some(CooldownReason::UnentitledModel404),
                        reset_at: None,
                        mark_auth_status: None,
                        excluded_accounts: excluded.clone(),
                        detail: Some(
                            "upstream rejected model during pre-turn config sync".to_owned(),
                        ),
                    })
                    .await;
                let (decision, _) = match failover_res {
                    Ok(pair) => pair,
                    Err(fail_err) => {
                        if matches!(fail_err, ProxySessionError::DaemonRejected { .. }) {
                            self.lease_held = false;
                        } else {
                            self.release_lease_if_no_upstream().await;
                        }
                        return Err(fail_err);
                    }
                };
                self.lease_held = true;
                self.meta.active_account_id = decision.account.id.clone();
                match self
                    .spawn_and_resume_account(decision.account, true, cmd_rx)
                    .await
                {
                    HandoffOutcome::Ready(mut up) => {
                        match up
                            .sync_config_to_session(&self.meta, &self.ctx.downstream)
                            .await
                        {
                            Ok(()) => {
                                self.upstream = Some(*up);
                                return Ok(());
                            }
                            Err(ConfigSyncError::ModelRejected(next_err)) => {
                                last_err = next_err;
                                failed_acc = up.account.id.clone();
                                excluded.push(failed_acc.clone());
                                up.shutdown().await;
                                let _ = self
                                    .ctx
                                    .bridge
                                    .update_session_upstream_pid(&self.meta.session_id, None)
                                    .await;
                            }
                            Err(ConfigSyncError::Other(other_err)) => {
                                up.shutdown().await;
                                let _ = self
                                    .ctx
                                    .bridge
                                    .update_session_upstream_pid(&self.meta.session_id, None)
                                    .await;
                                self.release_lease_if_no_upstream().await;
                                return Err(other_err);
                            }
                        }
                    }
                    HandoffOutcome::Interrupted(action) => {
                        let int_err = self.handle_interrupt_immediately(action).await;
                        self.release_lease_if_no_upstream().await;
                        return Err(int_err);
                    }
                    HandoffOutcome::Failed(e) => {
                        self.release_lease_if_no_upstream().await;
                        return Err(e);
                    }
                }
            }
            // Record `UnentitledModel404` for the final rejecting account when `max_hops == 0`
            // or all failover hops were exhausted on a rejecting candidate.
            let _ = self
                .ctx
                .bridge
                .record_turn_outcome(
                    &self.meta.session_id,
                    &failed_acc,
                    Some(&model_scope),
                    TurnOutcomeClassification::UnentitledModel404,
                )
                .await;
            self.release_lease_if_no_upstream().await;
            return Err(last_err);
        }

        Ok(())
    }

    async fn dispatch_turn_to_live_upstream(
        &mut self,
        turn: &mut ActiveTurn,
    ) -> Result<(), ProxySessionError> {
        let Some(up) = self.upstream.as_mut() else {
            return Err(ProxySessionError::Protocol(
                "upstream child process is not running".to_owned(),
            ));
        };
        let upstream_req_id = up
            .remapper
            .allocate_upstream_for_client(turn.client_req_id.clone())?;
        let req = JsonRpcRequest::new(
            JsonRpcId::from(upstream_req_id),
            methods::SESSION_PROMPT,
            Some(serde_json::to_value(&turn.prompt_req)?),
        );
        turn.upstream_req_id = Some(upstream_req_id);
        up.writer.write_request(&req).await?;
        Ok(())
    }

    async fn ensure_live_upstream_for_operation(
        &mut self,
        allow_cooled_down_for_non_prompt: bool,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) -> Result<Option<InterruptAction>, ProxySessionError> {
        if self.upstream.is_some() {
            self.maybe_recycle_stale_proxy_if_idle("pre_operation_proxy_check")
                .await;
        }
        if self.upstream.is_some() {
            return Ok(None);
        }
        if !self.lock_held {
            let _ = self
                .ctx
                .bridge
                .acquire_session_lock(
                    &self.meta.session_id,
                    self.meta.routing_model.as_deref(),
                    std::process::id(),
                )
                .await?;
            self.lock_held = true;
        }

        let decision = self
            .ctx
            .bridge
            .acquire_account_lease(
                &self.meta.session_id,
                self.meta.routing_model.as_deref(),
                Some(&self.meta.active_account_id),
                &[],
                allow_cooled_down_for_non_prompt,
            )
            .await?;

        self.lease_held = true;
        self.meta.active_account_id = decision.account.id.clone();

        match self
            .spawn_and_resume_account(decision.account, true, cmd_rx)
            .await
        {
            HandoffOutcome::Ready(up) => {
                self.upstream = Some(*up);
                Ok(None)
            }
            HandoffOutcome::Interrupted(action) => Ok(Some(action)),
            HandoffOutcome::Failed(err) => {
                self.release_lease_if_no_upstream().await;
                Err(err)
            }
        }
    }

    async fn spawn_and_resume_account(
        &mut self,
        account: AccountRecord,
        issue_internal_resume: bool,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) -> HandoffOutcome {
        let mut current_account = account;
        let expected_gen = self.negotiated_generation;
        loop {
            let agy_bin = match self.ctx.resolve_agy_binary().await {
                Ok(b) => b,
                Err(err) => return HandoffOutcome::Failed(err),
            };
            let (settings, runtime_proxy) = {
                let cfg = self.ctx.config.read().await;
                (cfg.settings.clone(), cfg.runtime_proxy.clone())
            };
            let launch_args = self.ctx.launch_args.clone();
            let data_dir = self.ctx.bridge.data_dir().to_path_buf();
            let acc_clone = current_account.clone();
            let cwd_clone = self.meta.cwd.clone();
            let init_clone = self.client_init.clone();
            let downstream_clone = self.ctx.downstream.clone();
            let cancel_spawn = CancellationToken::new();
            let cancel_trigger = cancel_spawn.clone();

            let spawn_outcome: Result<Result<LiveUpstream, UpstreamSpawnFailure>, HandoffOutcome> = {
                let spawn_fut = async move {
                    LiveUpstream::spawn_and_init_cancellable_expected(
                        &agy_bin,
                        &launch_args,
                        &settings,
                        &runtime_proxy,
                        &data_dir,
                        &acc_clone,
                        &cwd_clone,
                        &init_clone,
                        &downstream_clone,
                        Some(expected_gen),
                        cancel_spawn,
                    )
                    .await
                };
                tokio::pin!(spawn_fut);
                let mut interrupt_action: Option<InterruptAction> = None;

                loop {
                    tokio::select! {
                        res = &mut spawn_fut => {
                            if let Some(action) = interrupt_action {
                                if let Ok(up) = res {
                                    up.shutdown().await;
                                }
                                break Err(HandoffOutcome::Interrupted(action));
                            }
                            break Ok(res);
                        }
                        maybe_cmd = cmd_rx.recv(), if interrupt_action.is_none() => {
                            match maybe_cmd {
                                Some(cmd) => {
                                    if let Some(action) = triage_handoff_cmd(
                                        cmd,
                                        &mut self.active_turns,
                                        &mut self.queued_commands,
                                        &current_account.id,
                                        &self.meta.active_account_id,
                                    ) {
                                        cancel_trigger.cancel();
                                        interrupt_action = Some(action);
                                    }
                                }
                                None => {
                                    cancel_trigger.cancel();
                                    let res = spawn_fut.await;
                                    if let Ok(up) = res {
                                        up.shutdown().await;
                                    }
                                    break Err(HandoffOutcome::Failed(ProxySessionError::Protocol(
                                        "session channel closed during handoff".to_owned(),
                                    )));
                                }
                            }
                        }
                    }
                }
            };

            let spawned_res = match spawn_outcome {
                Ok(res) => res,
                Err(early) => return early,
            };

            let mut up = match spawned_res {
                Ok(up) => up,
                Err(UpstreamSpawnFailure::AuthRejected {
                    classification,
                    detail,
                }) => {
                    let excluded_acc = current_account.id.clone();
                    match self
                        .failover_during_spawn(excluded_acc, classification, detail)
                        .await
                    {
                        Ok(next_acc) => {
                            current_account = next_acc;
                            continue;
                        }
                        Err(err) => return HandoffOutcome::Failed(err),
                    }
                }
                Err(UpstreamSpawnFailure::Fatal(err)) => return HandoffOutcome::Failed(err),
            };

            if let Err(err) = self
                .ctx
                .bridge
                .update_session_upstream_pid(&self.meta.session_id, Some(up.pid()))
                .await
            {
                up.shutdown().await;
                return HandoffOutcome::Failed(err);
            }

            if issue_internal_resume {
                let resume_req = self.meta.build_internal_resume_request();
                let resume_params = match serde_json::to_value(resume_req) {
                    Ok(v) => v,
                    Err(err) => {
                        up.shutdown().await;
                        let _ = self
                            .ctx
                            .bridge
                            .update_session_upstream_pid(&self.meta.session_id, None)
                            .await;
                        return HandoffOutcome::Failed(err.into());
                    }
                };

                let resume_outcome: Result<Result<Value, ProxySessionError>, InterruptAction> = {
                    let resume_fut = up.send_internal_rpc_with_inactivity_timeout(
                        methods::SESSION_RESUME,
                        Some(resume_params),
                        SETUP_RPC_TIMEOUT,
                        &self.ctx.downstream,
                        true, // Suppress replay & config_option_update during internal failover resume!
                    );
                    tokio::pin!(resume_fut);
                    loop {
                        tokio::select! {
                            res = &mut resume_fut => break Ok(res),
                            maybe_cmd = cmd_rx.recv() => {
                                if let Some(cmd) = maybe_cmd
                                    && let Some(action) = triage_handoff_cmd(
                                        cmd,
                                        &mut self.active_turns,
                                        &mut self.queued_commands,
                                        &current_account.id,
                                        &self.meta.active_account_id,
                                    )
                                {
                                    break Err(action);
                                }
                            }
                        }
                    }
                };

                let resume_res = match resume_outcome {
                    Ok(res) => res,
                    Err(action) => {
                        up.shutdown().await;
                        let _ = self
                            .ctx
                            .bridge
                            .update_session_upstream_pid(&self.meta.session_id, None)
                            .await;
                        return HandoffOutcome::Interrupted(action);
                    }
                };

                match resume_res {
                    Ok(val) => {
                        if let Ok(setup) = serde_json::from_value::<SessionSetupResponse>(val) {
                            up.record_setup_response(&setup);
                            if self.meta.base_options.is_empty()
                                && let Some(opts) = setup.config_options
                            {
                                self.meta.base_options = opts;
                            }
                        }
                    }
                    Err(err) => {
                        let auth_class = match &err {
                            ProxySessionError::UpstreamRpc(rpc) => classify_rpc_error(
                                i64::from(rpc.code),
                                &rpc.message,
                                rpc.data.as_ref(),
                            ),
                            _ => None,
                        };
                        up.shutdown().await;
                        let _ = self
                            .ctx
                            .bridge
                            .update_session_upstream_pid(&self.meta.session_id, None)
                            .await;
                        if let Some(classification) = auth_class {
                            match self
                                .failover_during_spawn(
                                    current_account.id.clone(),
                                    classification,
                                    err.to_string(),
                                )
                                .await
                            {
                                Ok(next_acc) => {
                                    current_account = next_acc;
                                    continue;
                                }
                                Err(e) => return HandoffOutcome::Failed(e),
                            }
                        }
                        return HandoffOutcome::Failed(err);
                    }
                }
            }

            let t3_profile_dir = self.ctx.config.read().await.settings.t3_profile_dir.clone();
            let _ = wait_for_account_mcp_ready_with_log(
                &up.account.gemini_home,
                t3_profile_dir.as_deref(),
                up.effective_log_file.as_deref(),
                up.spawned_at,
                DEFAULT_MCP_READY_TIMEOUT,
            )
            .await;

            return HandoffOutcome::Ready(Box::new(up));
        }
    }

    async fn failover_during_spawn(
        &mut self,
        failed_account_id: AccountId,
        classification: TurnOutcomeClassification,
        detail: String,
    ) -> Result<AccountRecord, ProxySessionError> {
        let (reason, cooldown_scope, cooldown_reason, mark_auth_status) = match classification {
            TurnOutcomeClassification::ValidationRequired { validation_url } => (
                SwitchReason::ReactiveValidationRequired,
                Some(CooldownScope::Global),
                Some(CooldownReason::ValidationRequired),
                Some(AuthStatus::ValidationRequired(
                    validation_url.unwrap_or_default(),
                )),
            ),
            TurnOutcomeClassification::AccountAuthFailed {
                subscription_required,
            } => (
                SwitchReason::ReactiveAccountAuthExpired,
                None,
                None,
                Some(if subscription_required {
                    AuthStatus::SubscriptionRequired
                } else {
                    AuthStatus::Unauthenticated
                }),
            ),
            _ => (
                SwitchReason::ReactiveAccountAuthExpired,
                None,
                None,
                Some(AuthStatus::Unauthenticated),
            ),
        };

        let mut excluded = self
            .active_turns
            .front()
            .map(|t| t.excluded_accounts.clone())
            .unwrap_or_default();
        if !excluded.contains(&failed_account_id) {
            excluded.push(failed_account_id.clone());
        }

        let failover_res = self
            .ctx
            .bridge
            .failover_lease(FailoverLeaseParams {
                session_id: self.meta.session_id.clone(),
                failed_account_id: failed_account_id.clone(),
                requested_model: self.meta.routing_model.clone(),
                reason,
                cooldown_scope,
                cooldown_reason,
                reset_at: None,
                mark_auth_status,
                excluded_accounts: excluded,
                detail: Some(detail),
            })
            .await;

        let (decision, _) = match failover_res {
            Ok(pair) => pair,
            Err(err) => {
                if matches!(err, ProxySessionError::DaemonRejected { .. }) {
                    self.lease_held = false;
                } else {
                    self.release_lease_if_no_upstream().await;
                }
                return Err(err);
            }
        };

        self.lease_held = true;
        self.meta.active_account_id = decision.account.id.clone();
        Ok(decision.account)
    }

    async fn handle_interrupt_immediately(&mut self, action: InterruptAction) -> ProxySessionError {
        match action {
            InterruptAction::CancelRequested => ProxySessionError::UpstreamRpc(JsonRpcError::new(
                agy_proxy_acp_protocol::REQUEST_CANCELLED,
                "Turn cancelled mid-handoff",
            )),
            InterruptAction::EvictAccount { account_id, ack } => {
                let drained = self
                    .on_evict_account(&account_id, "evicted mid-handoff")
                    .await;
                let _ = ack.send(drained);
                ProxySessionError::Protocol(format!(
                    "Account lease for '{}' was evicted during handoff",
                    account_id
                ))
            }
            InterruptAction::Shutdown(reply) => {
                self.cleanup_all().await;
                self.should_exit = true;
                let _ = reply.send(());
                ProxySessionError::Protocol("Session shut down mid-handoff".to_owned())
            }
            InterruptAction::Close(reply) => {
                let res = self.on_close().await;
                self.should_exit = true;
                let _ = reply.send(res);
                ProxySessionError::Protocol("Session closed mid-handoff".to_owned())
            }
        }
    }

    async fn handle_upstream_event(
        &mut self,
        ev: UpstreamStreamEvent,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        self.last_activity = Instant::now();
        match ev {
            UpstreamStreamEvent::Message(JsonRpcMessage::Notification(notif)) => {
                self.handle_upstream_notification(notif, cmd_rx).await;
            }
            UpstreamStreamEvent::Message(JsonRpcMessage::Request(req)) => {
                self.handle_upstream_callback_request(req).await;
            }
            UpstreamStreamEvent::Message(JsonRpcMessage::Response(resp)) => {
                self.handle_upstream_response(resp, cmd_rx).await;
            }
            UpstreamStreamEvent::ReadError(err) => {
                tracing::warn!(session_id = %self.meta.session_id, error = %err, "upstream stdout read error");
                self.handle_upstream_disconnect(cmd_rx).await;
            }
            UpstreamStreamEvent::Eof => {
                self.handle_upstream_disconnect(cmd_rx).await;
            }
        }
    }

    async fn handle_upstream_notification(
        &mut self,
        mut notif: JsonRpcNotification,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        if notif.method != methods::SESSION_UPDATE {
            let _ = self
                .ctx
                .downstream
                .send_message(JsonRpcMessage::Notification(notif))
                .await;
            return;
        }

        let Some(params) = notif.params.as_ref() else {
            return;
        };
        let Ok(mut envelope) = serde_json::from_value::<SessionUpdateEnvelope>(params.clone())
        else {
            let _ = self
                .ctx
                .downstream
                .send_message(JsonRpcMessage::Notification(notif))
                .await;
            return;
        };

        // Track `toolOutlivesPrompt` & tool statuses for root-session tool calls only.
        // Forwarded child subagent tool calls (`<childUuid>:<callId>`, `AntigravityProtocol.ts`)
        // belong to detached child sessions and must NOT pollute `in_progress_tools` or flush the
        // root turn's zero-output failover buffer.
        let mut tool_updated = false;
        let is_forwarded_child_update = match &envelope.update {
            SessionUpdate::ToolCall(tc) | SessionUpdate::ToolCallUpdate(tc) => {
                if is_forwarded_child_tool_call(&tc.tool_call_id, &self.meta.session_id) {
                    true
                } else {
                    self.update_tool_tracking(tc);
                    tool_updated = true;
                    false
                }
            }
            SessionUpdate::ToolCallContentChunk(chunk) => {
                is_forwarded_child_tool_call(&chunk.tool_call_id, &self.meta.session_id)
            }
            _ => false,
        };

        // Track ACP v2 `state_update.background` snapshots (`effect-acp/src/compat.ts`) so active
        // background terminals/tools/subagents block idle eviction and upstream recycling.
        if let SessionUpdate::StateUpdate(ref st) = envelope.update {
            self.has_gen2_background_work = st
                .background
                .as_ref()
                .is_some_and(|items| !items.is_empty());
        }

        // Rewrite any upstream `config_option_update` so Account B's subset never clobbers the union picker.
        if let SessionUpdate::ConfigOptionUpdate(ref mut cfg_upd) = envelope.update {
            let target_gen = self.target_generation();
            let rewritten = {
                let cfg = self.ctx.config.read().await;
                cfg.build_rewritten_config_options(
                    &cfg_upd.config_options,
                    self.meta.selected_model.as_deref(),
                    self.meta.selected_thought_level.as_deref(),
                    self.meta.selected_mode.as_deref(),
                    &self.meta.selected_options,
                    target_gen,
                )
            };
            cfg_upd.config_options = rewritten;
            if let Ok(serialized) = serde_json::to_value(&envelope) {
                notif.params = Some(serialized);
            }
        }

        // Intercept Gen 2 async `state_update` (`state == "idle"`).
        if let Some(state_upd) = envelope.update.as_idle_state_update().cloned()
            && !self.active_turns.is_empty()
        {
            self.finalize_active_turn_gen2(notif, state_upd, cmd_rx)
                .await;
            return;
        }

        if let SessionUpdate::StateUpdate(ref st) = envelope.update
            && st.is_running()
            && let Some(turn) = self.active_turns.front_mut()
        {
            if turn.gen2_running_emitted {
                // Suppress duplicate `running` transition across failover retries.
                return;
            }
            turn.gen2_running_emitted = true;
            let _ = self
                .ctx
                .downstream
                .send_message(JsonRpcMessage::Notification(notif))
                .await;
            return;
        }

        if let Some(turn) = self.active_turns.front_mut() {
            let is_bufferable = matches!(
                envelope.update,
                SessionUpdate::AgentMessageChunk(_)
                    | SessionUpdate::AgentThoughtChunk(_)
                    | SessionUpdate::AgentMessage(_)
                    | SessionUpdate::AgentThought(_)
                    | SessionUpdate::Notice(_)
                    | SessionUpdate::UsageUpdate(_)
            );
            let forces_flush = !is_forwarded_child_update
                && matches!(
                    envelope.update,
                    SessionUpdate::ToolCall(_)
                        | SessionUpdate::ToolCallUpdate(_)
                        | SessionUpdate::Plan(_)
                        | SessionUpdate::PlanUpdate(_)
                        | SessionUpdate::TerminalUpdate(_)
                        | SessionUpdate::TerminalOutputChunk(_)
                );

            if is_bufferable && !turn.flushed_output {
                let estimated_bytes = notif
                    .params
                    .as_ref()
                    .map(|p| p.to_string().len())
                    .unwrap_or(64);
                turn.buffered_bytes += estimated_bytes;
                turn.buffered_updates
                    .push(JsonRpcMessage::Notification(notif));

                if turn.buffered_updates.len() >= MAX_BUFFERED_UPDATES
                    || turn.buffered_bytes >= MAX_BUFFERED_BYTES
                {
                    Self::flush_turn_buffer(&self.ctx.downstream, turn).await;
                }
                return;
            }

            if forces_flush && !turn.flushed_output {
                Self::flush_turn_buffer(&self.ctx.downstream, turn).await;
            }
        }

        let _ = self
            .ctx
            .downstream
            .send_message(JsonRpcMessage::Notification(notif))
            .await;
        if tool_updated {
            self.maybe_recycle_stale_proxy_if_idle("outliving_tool_completed")
                .await;
        }
    }

    async fn handle_upstream_callback_request(&mut self, req: JsonRpcRequest) {
        if let Some(turn) = self.active_turns.front_mut()
            && !turn.flushed_output
        {
            Self::flush_turn_buffer(&self.ctx.downstream, turn).await;
        }

        let method = req.method.clone();
        match self
            .ctx
            .downstream
            .send_agent_request_for_session(&self.session_tx, method.clone(), req.params)
            .await
        {
            Ok(downstream_id) => {
                self.pending_callbacks.insert(
                    downstream_id,
                    PendingCallback {
                        upstream_id: req.id,
                        method,
                    },
                );
            }
            Err(err) => {
                tracing::warn!(
                    session_id = %self.meta.session_id,
                    error = %err,
                    "failed forwarding agent callback to client"
                );
            }
        }
    }

    async fn on_callback_response(&mut self, downstream_id: i32, response: JsonRpcResponse) {
        self.last_activity = Instant::now();
        let Some(cb) = self.pending_callbacks.remove(&downstream_id) else {
            return;
        };
        let Some(up) = self.upstream.as_mut() else {
            return;
        };
        match translate_callback_response(&cb.method, cb.upstream_id, response) {
            Ok(msg) => {
                if let Err(err) = up.writer.write_response(&msg).await {
                    tracing::warn!(
                        session_id = %self.meta.session_id,
                        error = %err,
                        "failed writing callback response to upstream"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    session_id = %self.meta.session_id,
                    error = %err,
                    "failed encoding elicitation callback response"
                );
            }
        }
        self.maybe_recycle_stale_proxy_if_idle("callback_response_settled")
            .await;
    }

    async fn handle_upstream_response(
        &mut self,
        resp: JsonRpcResponse,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        let Some(target) = self
            .upstream
            .as_mut()
            .and_then(|u| u.remapper.resolve_upstream_response(&resp.id))
        else {
            return;
        };

        if matches!(target, UpstreamTarget::Internal) {
            if let Some(internal_id) = resp.id.as_positive_i32()
                && let Some(tx) = self.pending_internal_replies.remove(&internal_id)
            {
                let outcome = resp.into_result().map_err(ProxySessionError::UpstreamRpc);
                let _ = tx.send(outcome);
            }
            self.maybe_recycle_stale_proxy_if_idle("internal_reply_settled")
                .await;
            return;
        }

        let UpstreamTarget::Client(client_req_id) = target else {
            return;
        };

        let Some(turn_idx) = self
            .active_turns
            .iter()
            .position(|t| t.client_req_id == client_req_id)
        else {
            return;
        };

        let result_val = match resp.into_result() {
            Ok(v) => v,
            Err(err) => {
                // When a non-front concurrent prompt fails while an earlier prompt remains open
                // on the wire (e.g. T3 `retireFinishedSilentPrompt` detached command + follow-up
                // turn), fail ONLY that turn without killing upstream or reordering Turn 0.
                if turn_idx > 0 {
                    if let Some(mut turn) = self.active_turns.remove(turn_idx) {
                        if let Some(cls) =
                            classify_rpc_error(i64::from(err.code), &err.message, err.data.as_ref())
                        {
                            self.record_outcome_best_effort(&cls).await;
                        }
                        Self::flush_turn_buffer(&self.ctx.downstream, &mut turn).await;
                        if let Some(tx) = turn.reply.take() {
                            let _ = tx.send(Err(ProxySessionError::UpstreamRpc(err)));
                        }
                    }
                    return;
                }
                self.handle_prompt_rpc_error_or_failover(
                    ProxySessionError::UpstreamRpc(err),
                    cmd_rx,
                )
                .await;
                return;
            }
        };

        let parsed: PromptResponse = match serde_json::from_value(result_val) {
            Ok(r) => r,
            Err(err) => {
                if let Some(mut turn) = self.active_turns.remove(turn_idx) {
                    self.maybe_recycle_stale_proxy_if_idle("prompt_parse_error_settled")
                        .await;
                    if let Some(tx) = turn.reply.take() {
                        let _ = tx.send(Err(err.into()));
                    }
                }
                return;
            }
        };

        if parsed.is_v2_ack() {
            if let Some(turn) = self.active_turns.get_mut(turn_idx)
                && !turn.gen2_prompt_acked
            {
                turn.gen2_prompt_acked = true;
                if let Some(tx) = turn.reply.take() {
                    let _ = tx.send(Ok(parsed));
                }
            }
            return;
        }

        // Gen 1 synchronous completion.
        // If a non-front concurrent prompt finishes while Turn 0 is still open on the wire
        // (e.g. T3 `retireFinishedSilentPrompt`), complete ONLY that turn without killing
        // upstream or disrupting Turn 0.
        if turn_idx > 0 {
            if let Some(mut done) = self.active_turns.remove(turn_idx) {
                if !done.cancel_requested {
                    let shared_root = self
                        .ctx
                        .config
                        .read()
                        .await
                        .settings
                        .canonical_shared_root
                        .clone();
                    let classification = inspect_turn_outcome_blocking(
                        shared_root,
                        done.baseline.clone(),
                        parsed.stop_reason.as_deref(),
                    )
                    .await;
                    self.record_outcome_best_effort(&classification).await;
                }
                Self::flush_turn_buffer(&self.ctx.downstream, &mut done).await;
                self.meta.last_turn_at = Some(Utc::now());
                let _ = self
                    .ctx
                    .bridge
                    .save_session_state(self.meta.to_persisted_state())
                    .await;
                if let Some(tx) = done.reply.take() {
                    let _ = tx.send(Ok(parsed));
                }
            }
            return;
        }
        self.finalize_active_turn_gen1(parsed, cmd_rx).await;
    }

    async fn finalize_active_turn_gen1(
        &mut self,
        resp: PromptResponse,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        let Some(turn) = self.active_turns.front() else {
            return;
        };

        if turn.cancel_requested {
            let popped = self.active_turns.pop_front();
            self.in_progress_tools
                .retain(|_, state| state.outlives_prompt);
            if let Some(mut done) = popped {
                Self::flush_turn_buffer(&self.ctx.downstream, &mut done).await;
                self.maybe_recycle_stale_proxy_if_idle("turn_cancelled_gen1")
                    .await;
                if let Some(tx) = done.reply.take() {
                    let _ = tx.send(Ok(resp));
                }
            } else {
                self.maybe_recycle_stale_proxy_if_idle("turn_cancelled_gen1")
                    .await;
            }
            return;
        }

        let shared_root = self
            .ctx
            .config
            .read()
            .await
            .settings
            .canonical_shared_root
            .clone();
        let baseline = turn.baseline.clone();
        let stop_reason = resp.stop_reason.clone();
        let classification =
            inspect_turn_outcome_blocking(shared_root, baseline, stop_reason.as_deref()).await;

        if self.should_failover_classification(&classification) && self.can_attempt_failover().await
        {
            self.execute_turn_failover(classification, cmd_rx).await;
            return;
        }

        self.complete_front_turn_gen1(resp, classification).await;
    }

    async fn finalize_active_turn_gen2(
        &mut self,
        idle_notif: JsonRpcNotification,
        state_upd: StateUpdate,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        let Some(turn) = self.active_turns.front() else {
            let _ = self
                .ctx
                .downstream
                .send_message(JsonRpcMessage::Notification(idle_notif))
                .await;
            return;
        };

        if turn.cancel_requested {
            let popped = self.active_turns.pop_front();
            self.in_progress_tools
                .retain(|_, state| state.outlives_prompt);
            if let Some(mut done) = popped {
                Self::flush_turn_buffer(&self.ctx.downstream, &mut done).await;
                self.maybe_recycle_stale_proxy_if_idle("turn_cancelled_gen2")
                    .await;
                let _ = self
                    .ctx
                    .downstream
                    .send_message(JsonRpcMessage::Notification(idle_notif))
                    .await;
            } else {
                self.maybe_recycle_stale_proxy_if_idle("turn_cancelled_gen2")
                    .await;
            }
            return;
        }

        let shared_root = self
            .ctx
            .config
            .read()
            .await
            .settings
            .canonical_shared_root
            .clone();
        let baseline = turn.baseline.clone();
        let stop_reason = state_upd.stop_reason.clone();
        let mut classification =
            inspect_turn_outcome_blocking(shared_root, baseline, stop_reason.as_deref()).await;

        if matches!(classification, TurnOutcomeClassification::Completed)
            && let Some(err_val) = state_upd.error.as_ref()
            && let Some(code) = err_val.get("code").and_then(Value::as_i64)
            && let Some(msg) = err_val.get("message").and_then(Value::as_str)
            && let Some(rpc_cls) = classify_rpc_error(code, msg, err_val.get("data"))
        {
            classification = rpc_cls;
        }

        if self.should_failover_classification(&classification) && self.can_attempt_failover().await
        {
            self.execute_turn_failover(classification, cmd_rx).await;
            return;
        }

        self.complete_front_turn_gen2(idle_notif, classification)
            .await;
    }

    async fn complete_front_turn_gen1(
        &mut self,
        resp: PromptResponse,
        classification: TurnOutcomeClassification,
    ) {
        let Some(mut done) = self.active_turns.pop_front() else {
            return;
        };

        // Clear all non-outliving tools on turn completion while retaining `toolOutlivesPrompt` work.
        self.in_progress_tools
            .retain(|_, state| state.outlives_prompt);

        // Record outcome/cooldown without switching when non-failover (or failovers exhausted).
        self.record_outcome_best_effort(&classification).await;

        Self::flush_turn_buffer(&self.ctx.downstream, &mut done).await;
        self.meta.last_turn_at = Some(Utc::now());
        let _ = self
            .ctx
            .bridge
            .save_session_state(self.meta.to_persisted_state())
            .await;

        if let Some(tx) = done.reply.take() {
            self.maybe_recycle_stale_proxy_if_idle("turn_completed_gen1")
                .await;
            let _ = tx.send(Ok(resp));
        } else {
            self.maybe_recycle_stale_proxy_if_idle("turn_completed_gen1")
                .await;
        }
    }

    async fn complete_front_turn_gen2(
        &mut self,
        idle_notif: JsonRpcNotification,
        classification: TurnOutcomeClassification,
    ) {
        let Some(mut done) = self.active_turns.pop_front() else {
            return;
        };

        // Clear all non-outliving tools on turn completion while retaining `toolOutlivesPrompt` work.
        self.in_progress_tools
            .retain(|_, state| state.outlives_prompt);

        self.record_outcome_best_effort(&classification).await;
        Self::flush_turn_buffer(&self.ctx.downstream, &mut done).await;
        self.meta.last_turn_at = Some(Utc::now());
        let _ = self
            .ctx
            .bridge
            .save_session_state(self.meta.to_persisted_state())
            .await;

        self.maybe_recycle_stale_proxy_if_idle("turn_completed_gen2")
            .await;
        let _ = self
            .ctx
            .downstream
            .send_message(JsonRpcMessage::Notification(idle_notif))
            .await;
    }

    async fn handle_prompt_rpc_error_or_failover(
        &mut self,
        err: ProxySessionError,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        if let ProxySessionError::UpstreamRpc(ref rpc) = err
            && let Some(classification) =
                classify_rpc_error(i64::from(rpc.code), &rpc.message, rpc.data.as_ref())
            && self.can_attempt_failover().await
        {
            self.execute_turn_failover(classification, cmd_rx).await;
            return;
        }

        self.in_progress_tools
            .retain(|_, state| state.outlives_prompt);
        self.release_lease_if_no_upstream().await;
        if let Some(mut turn) = self.active_turns.pop_front() {
            Self::flush_turn_buffer(&self.ctx.downstream, &mut turn).await;
            self.maybe_recycle_stale_proxy_if_idle("prompt_error_settled")
                .await;
            if let Some(tx) = turn.reply.take() {
                let _ = tx.send(Err(err));
            } else if turn.gen2_prompt_acked {
                let web_ui = self.ctx.bridge.web_ui_url();
                let rpc_err = err.to_json_rpc_error(web_ui.as_deref());
                self.emit_gen2_terminal_stop("refusal", Some(rpc_error_to_gen2_value(&rpc_err)))
                    .await;
            }
        } else {
            self.maybe_recycle_stale_proxy_if_idle("prompt_error_settled")
                .await;
        }
    }

    async fn handle_upstream_disconnect(&mut self, cmd_rx: &mut mpsc::Receiver<SessionCommand>) {
        let cancelled = self
            .active_turns
            .front()
            .is_some_and(|t| t.cancel_requested);
        // Evaluate failover eligibility BEFORE `stop_upstream_and_clear_pid()` clears
        // `in_progress_tools`, so active `in_progress` tools block crash mid-turn failover!
        let can_failover =
            !self.active_turns.is_empty() && !cancelled && self.can_attempt_failover().await;

        let disk_full = self.stop_upstream_and_clear_pid_checking_disk_full().await;
        if self.active_turns.is_empty() {
            self.clear_pending_callbacks();
            self.release_lease_if_no_upstream().await;
            return;
        }

        if cancelled {
            self.clear_pending_callbacks();
            self.release_lease_if_no_upstream().await;
            while let Some(mut turn) = self.active_turns.pop_front() {
                Self::flush_turn_buffer(&self.ctx.downstream, &mut turn).await;
                if let Some(tx) = turn.reply.take() {
                    let _ = tx.send(Ok(PromptResponse::v1("cancelled")));
                } else if turn.gen2_prompt_acked {
                    self.emit_gen2_terminal_stop("cancelled", None).await;
                }
            }
            return;
        }

        // Suppress `UpstreamCrashRecovery` failover on disk-full exits (`code == 2` + Go log line,
        // `AntigravityPromptFailure.ts`): spawning additional PyInstaller children worsens disk
        // exhaustion and masks the storage-full root cause.
        if can_failover && !disk_full {
            self.execute_turn_failover_with_reason(
                SwitchReason::UpstreamCrashRecovery,
                None,
                None,
                None,
                None,
                cmd_rx,
            )
            .await;
        } else {
            self.clear_pending_callbacks();
            self.release_lease_if_no_upstream().await;
            let err = if disk_full {
                ProxySessionError::Protocol(
                    "Antigravity could not save the turn because its disk or database was full."
                        .to_owned(),
                )
            } else {
                ProxySessionError::Protocol(
                    "upstream agy process exited unexpectedly during turn".to_owned(),
                )
            };
            while let Some(mut turn) = self.active_turns.pop_front() {
                Self::flush_turn_buffer(&self.ctx.downstream, &mut turn).await;
                if let Some(tx) = turn.reply.take() {
                    let _ = tx.send(Err(ProxySessionError::Protocol(err.to_string())));
                } else if turn.gen2_prompt_acked {
                    self.emit_gen2_terminal_error(&err.to_string()).await;
                }
            }
        }
    }

    fn should_failover_classification(&self, cls: &TurnOutcomeClassification) -> bool {
        matches!(
            cls,
            TurnOutcomeClassification::QuotaExhausted { .. }
                | TurnOutcomeClassification::ValidationRequired { .. }
                | TurnOutcomeClassification::UnentitledModel404
                | TurnOutcomeClassification::AccountAuthFailed { .. }
        )
    }

    async fn can_attempt_failover(&self) -> bool {
        // Never kill/failover the live `agy` process while outliving background tools/subagents
        // are active, or while multiple concurrent prompts exist and any of them has already
        // flushed output downstream (e.g. T3 `retireFinishedSilentPrompt` detached turn).
        if self.has_outliving_tools() {
            return false;
        }
        if self.active_turns.len() > 1 && self.active_turns.iter().any(|t| t.flushed_output) {
            return false;
        }
        let Some(turn) = self.active_turns.front() else {
            return false;
        };
        if turn.cancel_requested {
            return false;
        }
        let max_hops = self.max_failovers_per_turn().await;
        if turn.failover_attempts >= max_hops {
            return false;
        }
        is_mid_turn_continuation_safe(
            turn.flushed_output,
            self.pending_callbacks.is_empty(),
            &self.in_progress_tools,
        )
    }

    async fn max_failovers_per_turn(&self) -> usize {
        self.ctx
            .config
            .read()
            .await
            .settings
            .max_failovers_per_turn
            .min(DEFAULT_MAX_FAILOVERS_CAP)
    }

    async fn execute_turn_failover(
        &mut self,
        classification: TurnOutcomeClassification,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        let model_for_group = self
            .meta
            .routing_model
            .as_deref()
            .or(self.meta.selected_model.as_deref());

        let (reason, scope, cooldown_reason, reset_at, mark_auth) = match &classification {
            TurnOutcomeClassification::QuotaExhausted {
                group_hint,
                reset_at,
            } => (
                SwitchReason::ReactiveQuotaExhausted,
                Some(infer_cooldown_scope(group_hint.as_deref(), model_for_group)),
                Some(CooldownReason::QuotaExhausted),
                *reset_at,
                None,
            ),
            TurnOutcomeClassification::ValidationRequired { validation_url } => (
                SwitchReason::ReactiveValidationRequired,
                Some(CooldownScope::Global),
                Some(CooldownReason::ValidationRequired),
                None,
                Some(AuthStatus::ValidationRequired(
                    validation_url.clone().unwrap_or_default(),
                )),
            ),
            TurnOutcomeClassification::UnentitledModel404 => (
                SwitchReason::ReactiveUnentitledModel404,
                Some(CooldownScope::Model(
                    model_for_group.unwrap_or("unknown").to_owned(),
                )),
                Some(CooldownReason::UnentitledModel404),
                None,
                None,
            ),
            TurnOutcomeClassification::AccountAuthFailed {
                subscription_required,
            } => (
                SwitchReason::ReactiveAccountAuthExpired,
                None,
                None,
                None,
                Some(if *subscription_required {
                    AuthStatus::SubscriptionRequired
                } else {
                    AuthStatus::Unauthenticated
                }),
            ),
            _ => return,
        };

        self.execute_turn_failover_with_reason(
            reason,
            scope,
            cooldown_reason,
            reset_at,
            mark_auth,
            cmd_rx,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_turn_failover_with_reason(
        &mut self,
        mut reason: SwitchReason,
        mut cooldown_scope: Option<CooldownScope>,
        mut cooldown_reason: Option<CooldownReason>,
        mut reset_at: Option<DateTime<Utc>>,
        mut mark_auth_status: Option<AuthStatus>,
        cmd_rx: &mut mpsc::Receiver<SessionCommand>,
    ) {
        let mut detail_override: Option<String> = None;
        let new_up = loop {
            let failed_account_id = self.meta.active_account_id.clone();

            // Step 1: Stop Account A completely & await full exit (SQLite WAL checkpoint/unlock)
            // BEFORE requesting Account B or touching `<sessionId>.db`.
            self.stop_upstream_and_clear_pid().await;
            self.in_progress_tools.clear();

            let (excluded, attempt_idx) = match self.active_turns.front_mut() {
                Some(turn) => {
                    turn.buffered_updates.clear();
                    turn.buffered_bytes = 0;
                    turn.flushed_output = false;
                    turn.failover_attempts += 1;
                    if !turn.excluded_accounts.contains(&failed_account_id) {
                        turn.excluded_accounts.push(failed_account_id.clone());
                    }
                    (turn.excluded_accounts.clone(), turn.failover_attempts)
                }
                None => return,
            };

            // Step 2: Atomic daemon failover (persist cooldown/auth + select replacement + acquire lease).
            let detail = detail_override
                .take()
                .unwrap_or_else(|| format!("failover attempt #{attempt_idx}"));
            let failover_res = self
                .ctx
                .bridge
                .failover_lease(FailoverLeaseParams {
                    session_id: self.meta.session_id.clone(),
                    failed_account_id: failed_account_id.clone(),
                    requested_model: self.meta.routing_model.clone(),
                    reason,
                    cooldown_scope: cooldown_scope.take(),
                    cooldown_reason: cooldown_reason.take(),
                    reset_at: reset_at.take(),
                    mark_auth_status: mark_auth_status.take(),
                    excluded_accounts: excluded,
                    detail: Some(detail),
                })
                .await;

            let (decision, _event_id) = match failover_res {
                Ok(pair) => pair,
                Err(err) => {
                    if matches!(err, ProxySessionError::DaemonRejected { .. }) {
                        self.lease_held = false;
                    } else {
                        self.release_lease_if_no_upstream().await;
                    }
                    self.drain_active_turns_with_error(err, None).await;
                    return;
                }
            };

            self.lease_held = true;
            self.meta.active_account_id = decision.account.id.clone();

            // Step 3: Spawn Account B, init/auth, internal `session/resume` (replay suppressed!),
            // and await MCP readiness before issuing the prompt.
            let mut candidate = match self
                .spawn_and_resume_account(decision.account, true, cmd_rx)
                .await
            {
                HandoffOutcome::Ready(up) => *up,
                HandoffOutcome::Interrupted(action) => {
                    let err = self.handle_interrupt_immediately(action).await;
                    self.release_lease_if_no_upstream().await;
                    self.drain_active_turns_with_error(err, Some("cancelled"))
                        .await;
                    return;
                }
                HandoffOutcome::Failed(err) => {
                    self.release_lease_if_no_upstream().await;
                    self.drain_active_turns_with_error(err, None).await;
                    return;
                }
            };

            match candidate
                .sync_config_to_session(&self.meta, &self.ctx.downstream)
                .await
            {
                Ok(()) => break candidate,
                Err(ConfigSyncError::ModelRejected(proxy_err))
                    if self.meta.routing_model.is_some() =>
                {
                    let rejected_account = candidate.account.id.clone();
                    self.meta.active_account_id = rejected_account;
                    candidate.shutdown().await;
                    let _ = self
                        .ctx
                        .bridge
                        .update_session_upstream_pid(&self.meta.session_id, None)
                        .await;
                    let model_scope = self
                        .meta
                        .routing_model
                        .clone()
                        .unwrap_or_else(|| "unknown".to_owned());
                    if self.can_attempt_failover().await {
                        reason = SwitchReason::PreTurnModelExclusive;
                        cooldown_scope = Some(CooldownScope::Model(model_scope));
                        cooldown_reason = Some(CooldownReason::UnentitledModel404);
                        reset_at = None;
                        mark_auth_status = None;
                        detail_override = Some(
                            "upstream rejected model during mid-turn failover config sync"
                                .to_owned(),
                        );
                        continue;
                    }
                    self.record_outcome_best_effort(&TurnOutcomeClassification::UnentitledModel404)
                        .await;
                    self.release_lease_if_no_upstream().await;
                    self.drain_active_turns_with_error(proxy_err, None).await;
                    return;
                }
                Err(err) => {
                    // Never record Account A's `fallback_classification` onto Account B on a
                    // non-model config sync failure.
                    candidate.shutdown().await;
                    let _ = self
                        .ctx
                        .bridge
                        .update_session_upstream_pid(&self.meta.session_id, None)
                        .await;
                    self.release_lease_if_no_upstream().await;
                    self.drain_active_turns_with_error(err.into_proxy_error(), None)
                        .await;
                    return;
                }
            }
        };

        self.upstream = Some(new_up);

        // Step 4: Replay active prompt(s) onto Account B cleanly (taking fresh step baselines!).
        let shared_root = self
            .ctx
            .config
            .read()
            .await
            .settings
            .canonical_shared_root
            .clone();
        let mut retry_failed: Option<ProxySessionError> = None;
        let turn_count = self.active_turns.len();
        for idx in 0..turn_count {
            let new_baseline = if idx == 0 {
                snapshot_baseline_blocking(&shared_root, &self.meta.session_id).await
            } else {
                let head_base = self
                    .active_turns
                    .front()
                    .map(|t| t.turn_baseline.clone())
                    .unwrap_or_else(|| {
                        TurnStepBaseline::untrusted(&shared_root, &self.meta.session_id)
                    });
                snapshot_steered_baseline_blocking(&shared_root, &self.meta.session_id, &head_base)
                    .await
            };
            if let Some(mut turn) = self.active_turns.remove(idx) {
                if idx == 0 {
                    turn.turn_baseline = new_baseline.clone();
                }
                turn.baseline = new_baseline;
                let res = self.dispatch_turn_to_live_upstream(&mut turn).await;
                self.active_turns.insert(idx, turn);
                if let Err(err) = res {
                    retry_failed = Some(err);
                    break;
                }
            }
        }

        if let Some(err) = retry_failed {
            self.stop_upstream_and_clear_pid().await;
            self.release_lease_if_no_upstream().await;
            self.drain_active_turns_with_error(err, None).await;
        }
    }

    async fn on_cancel(&mut self, req: CancelNotification) {
        self.last_activity = Instant::now();
        for turn in &mut self.active_turns {
            turn.cancel_requested = true;
        }
        if let Some(up) = self.upstream.as_mut()
            && let Ok(params) = serde_json::to_value(req)
        {
            let notif = JsonRpcNotification::new(methods::SESSION_CANCEL, Some(params));
            let _ = up.writer.write_notification(&notif).await;
        }
    }

    async fn on_evict_account(&mut self, account_id: &AccountId, reason: &str) -> bool {
        let holds_account = self
            .upstream
            .as_ref()
            .is_some_and(|u| &u.account.id == account_id)
            || (self.lease_held && &self.meta.active_account_id == account_id);

        if !holds_account {
            return false;
        }

        tracing::info!(
            session_id = %self.meta.session_id,
            account_id = %account_id,
            reason = %reason,
            "evicting upstream account lease on daemon request"
        );

        self.abort_active_turns_with_error(&format!(
            "Account '{}' lease evicted: {reason}",
            account_id
        ))
        .await;
        self.stop_upstream_and_clear_pid().await;
        self.in_progress_tools.clear();
        self.clear_pending_callbacks();

        if self.lease_held {
            let _ = self
                .ctx
                .bridge
                .release_account_lease(&self.meta.session_id, account_id)
                .await;
            self.lease_held = false;
        }
        if self.lock_held {
            let _ = self
                .ctx
                .bridge
                .release_session_lock(&self.meta.session_id)
                .await;
            self.lock_held = false;
        }
        let _ = self
            .ctx
            .bridge
            .notify_account_lease_drained(account_id, &self.meta.session_id)
            .await;
        true
    }

    async fn on_idle_tick(&mut self, now: Instant, idle_evict_secs: u64) {
        if idle_evict_secs == 0 || self.upstream.is_none() || !self.is_safe_to_recycle_upstream() {
            return;
        }
        if now.duration_since(self.last_activity) < Duration::from_secs(idle_evict_secs) {
            return;
        }

        let acc_id = self
            .upstream
            .as_ref()
            .map(|u| u.account.id.clone())
            .unwrap_or_else(|| self.meta.active_account_id.clone());

        tracing::debug!(
            session_id = %self.meta.session_id,
            account_id = %acc_id,
            idle_secs = idle_evict_secs,
            "idle-evicting unused upstream agy child"
        );

        self.stop_upstream_and_clear_pid().await;
        if self.lease_held {
            let _ = self
                .ctx
                .bridge
                .release_account_lease(&self.meta.session_id, &acc_id)
                .await;
            self.lease_held = false;
        }
    }

    async fn on_reattach_daemon(&mut self) -> Result<(), ProxySessionError> {
        let Some((running_account_id, running_pid)) = self
            .upstream
            .as_ref()
            .map(|up| (up.account.id.clone(), up.pid()))
        else {
            // Case A: no live upstream child (idle-evicted or freshly forked).
            if self.lock_held {
                let _ = self
                    .ctx
                    .bridge
                    .acquire_session_lock(
                        &self.meta.session_id,
                        self.meta.routing_model.as_deref(),
                        std::process::id(),
                    )
                    .await?;
                self.lock_held = true;
            }
            self.lease_held = false;
            let _ = self
                .ctx
                .bridge
                .save_session_state(self.meta.to_persisted_state())
                .await;
            return Ok(());
        };

        // Case B: live upstream `agy` child is running.
        let _ = self
            .ctx
            .bridge
            .acquire_session_lock(
                &self.meta.session_id,
                self.meta.routing_model.as_deref(),
                std::process::id(),
            )
            .await?;
        self.lock_held = true;

        self.ctx
            .bridge
            .update_session_upstream_pid(&self.meta.session_id, Some(running_pid))
            .await?;

        match self
            .ctx
            .bridge
            .acquire_account_lease(
                &self.meta.session_id,
                self.meta.routing_model.as_deref(),
                Some(&running_account_id),
                &[],
                true,
            )
            .await
        {
            Ok(decision) => {
                self.lease_held = true;
                if decision.account.id == running_account_id {
                    self.meta.active_account_id = decision.account.id;
                } else {
                    self.abort_active_turns_with_error(
                        "Active account changed while the daemon restarted; retry your prompt to resume on another account.",
                    )
                    .await;
                    self.clear_pending_callbacks();
                    self.stop_upstream_and_clear_pid().await;
                    self.meta.active_account_id = decision.account.id;
                    self.release_lease_if_no_upstream().await;
                }
            }
            Err(ProxySessionError::DaemonRejected {
                code:
                    IpcErrorCode::AllAccountsUnauthenticated
                    | IpcErrorCode::NoEligibleAccount
                    | IpcErrorCode::NoEntitledAccount
                    | IpcErrorCode::AllAccountsCooledDown,
                ..
            }) => {
                self.abort_active_turns_with_error(
                    "No eligible account available after daemon restart; retry once an account is available.",
                )
                .await;
                self.clear_pending_callbacks();
                self.stop_upstream_and_clear_pid().await;
                self.lease_held = false;
            }
            Err(other) => return Err(other),
        }

        let _ = self
            .ctx
            .bridge
            .save_session_state(self.meta.to_persisted_state())
            .await;
        Ok(())
    }

    async fn on_close(&mut self) -> Result<Value, ProxySessionError> {
        self.abort_active_turns_with_error("Session closed").await;
        if let Some(up) = self.upstream.as_mut() {
            let params = json!({ "sessionId": self.meta.session_id });
            let _ = up
                .send_internal_rpc(
                    methods::SESSION_CLOSE,
                    Some(params),
                    CLOSE_RPC_TIMEOUT,
                    &self.ctx.downstream,
                    true,
                )
                .await;
        }
        self.cleanup_all().await;
        serde_json::to_value(EmptyMetaResponse::default()).map_err(ProxySessionError::from)
    }

    async fn cleanup_all(&mut self) {
        self.stop_upstream_and_clear_pid().await;
        self.clear_pending_callbacks();
        self.in_progress_tools.clear();
        if self.lease_held {
            let _ = self
                .ctx
                .bridge
                .release_account_lease(&self.meta.session_id, &self.meta.active_account_id)
                .await;
            self.lease_held = false;
        }
        if self.lock_held {
            let _ = self
                .ctx
                .bridge
                .release_session_lock(&self.meta.session_id)
                .await;
            self.lock_held = false;
        }
    }

    async fn release_lease_if_no_upstream(&mut self) {
        if self.upstream.is_none() && self.lease_held {
            let _ = self
                .ctx
                .bridge
                .release_account_lease(&self.meta.session_id, &self.meta.active_account_id)
                .await;
            self.lease_held = false;
        }
    }

    async fn drain_active_turns_with_error(
        &mut self,
        first_err: ProxySessionError,
        gen2_stop_reason: Option<&str>,
    ) {
        let web_ui = self.ctx.bridge.web_ui_url();
        let rpc_err = first_err.to_json_rpc_error(web_ui.as_deref());
        let mut first_opt = Some(first_err);
        while let Some(mut turn) = self.active_turns.pop_front() {
            if let Some(tx) = turn.reply.take() {
                let send_err = match first_opt.take() {
                    Some(e) => e,
                    None => ProxySessionError::UpstreamRpc(rpc_err.clone()),
                };
                let _ = tx.send(Err(send_err));
            } else if turn.gen2_prompt_acked {
                if let Some(reason) = gen2_stop_reason {
                    self.emit_gen2_terminal_stop(reason, None).await;
                } else {
                    self.emit_gen2_terminal_stop(
                        "refusal",
                        Some(rpc_error_to_gen2_value(&rpc_err)),
                    )
                    .await;
                }
            }
        }
        self.in_progress_tools
            .retain(|_, state| state.outlives_prompt);
        self.maybe_recycle_stale_proxy_if_idle("turns_drained_with_error")
            .await;
    }

    async fn stop_upstream_and_clear_pid(&mut self) {
        let _ = self.stop_upstream_and_clear_pid_checking_disk_full().await;
    }

    async fn stop_upstream_and_clear_pid_checking_disk_full(&mut self) -> bool {
        for (_, tx) in self.pending_internal_replies.drain() {
            let _ = tx.send(Err(ProxySessionError::Protocol(
                "upstream agy stopped before internal request completed".to_owned(),
            )));
        }
        let disk_full = if let Some(up) = self.upstream.take() {
            up.shutdown_checking_disk_full().await
        } else {
            false
        };
        self.in_progress_tools.clear();
        self.has_gen2_background_work = false;
        self.pending_proxy_recycle = false;
        if self.lock_held {
            let _ = self
                .ctx
                .bridge
                .update_session_upstream_pid(&self.meta.session_id, None)
                .await;
        }
        disk_full
    }

    fn clear_pending_callbacks(&mut self) {
        for downstream_id in self.pending_callbacks.keys().copied().collect::<Vec<_>>() {
            self.ctx.downstream.remove_callback_route(downstream_id);
        }
        self.pending_callbacks.clear();
    }

    async fn abort_active_turns_with_error(&mut self, msg: &str) {
        while let Some(mut turn) = self.active_turns.pop_front() {
            Self::flush_turn_buffer(&self.ctx.downstream, &mut turn).await;
            if let Some(tx) = turn.reply.take() {
                let _ = tx.send(Err(ProxySessionError::Protocol(msg.to_owned())));
            } else if turn.gen2_prompt_acked {
                self.emit_gen2_terminal_error(msg).await;
            }
        }
    }

    async fn record_outcome_best_effort(&self, classification: &TurnOutcomeClassification) {
        let model_hint = self
            .meta
            .routing_model
            .as_deref()
            .or(self.meta.selected_model.as_deref());
        let _ = self
            .ctx
            .bridge
            .record_turn_outcome(
                &self.meta.session_id,
                &self.meta.active_account_id,
                model_hint,
                classification.clone(),
            )
            .await;
    }

    async fn flush_turn_buffer(downstream: &DownstreamSink, turn: &mut ActiveTurn) {
        turn.flushed_output = true;
        for msg in turn.buffered_updates.drain(..) {
            let _ = downstream.send_message(msg).await;
        }
        turn.buffered_bytes = 0;
    }

    async fn emit_config_option_update(
        &self,
        options: &[SessionConfigOption],
    ) -> Result<(), ProxySessionError> {
        let update = ConfigOptionUpdate {
            config_options: options.to_vec(),
            meta: None,
            extra: Map::new(),
        };
        let payload = serde_json::to_value(SessionUpdateEnvelope {
            session_id: self.meta.session_id.clone(),
            update: SessionUpdate::ConfigOptionUpdate(update),
            meta: None,
            extra: Map::new(),
        })?;
        self.ctx
            .downstream
            .send_notification(methods::SESSION_UPDATE, Some(payload))
            .await
    }

    async fn emit_session_update_value(&self, update_val: Value) -> Result<(), ProxySessionError> {
        let payload = json!({
            "sessionId": self.meta.session_id,
            "update": update_val,
        });
        self.ctx
            .downstream
            .send_notification(methods::SESSION_UPDATE, Some(payload))
            .await
    }

    async fn emit_gen2_terminal_error(&self, message: &str) {
        self.emit_gen2_terminal_stop(
            "refusal",
            Some(json!({ "code": agy_proxy_acp_protocol::INTERNAL_ERROR, "message": message })),
        )
        .await;
    }

    async fn emit_gen2_terminal_stop(&self, stop_reason: &str, error: Option<Value>) {
        let mut update = json!({
            "sessionUpdate": "state_update",
            "state": "idle",
            "stopReason": stop_reason,
        });
        if let Some(err) = error
            && let Some(obj) = update.as_object_mut()
        {
            obj.insert("error".to_owned(), err);
        }
        let _ = self.emit_session_update_value(update).await;
    }

    fn update_tool_tracking(&mut self, tc: &ToolCallUpdate) {
        apply_tool_call_update(&mut self.in_progress_tools, tc);
    }
}

fn apply_tool_call_update(in_progress: &mut HashMap<String, ToolTrackState>, tc: &ToolCallUpdate) {
    let status = tc.status_str().map(str::to_owned);
    let is_terminal = matches!(
        status.as_deref(),
        Some("completed") | Some("failed") | Some("cancelled")
    );

    if is_terminal {
        in_progress.remove(&tc.tool_call_id);
        return;
    }

    let entry = in_progress.entry(tc.tool_call_id.clone()).or_default();
    match &tc.status {
        Some(Some(s)) => entry.status = Some(s.clone()),
        Some(None) => entry.status = None,
        None => {}
    }
    match &tc.title {
        Some(Some(t)) => entry.title = Some(t.clone()),
        Some(None) => entry.title = None,
        None => {}
    }
    match &tc.kind {
        Some(Some(k)) => entry.kind = Some(k.clone()),
        Some(None) => entry.kind = None,
        None => {}
    }
    match &tc.raw_input {
        Some(Some(v)) => entry.raw_input = Some(v.clone()),
        Some(None) => entry.raw_input = None,
        None => {}
    }
    match &tc.meta {
        Some(Some(m)) => {
            if m.contains_key("antigravityToolOutlivesPrompt")
                || m.contains_key("toolOutlivesPrompt")
            {
                entry.meta_outlives = m
                    .get("antigravityToolOutlivesPrompt")
                    .and_then(Value::as_bool)
                    == Some(true)
                    || m.get("toolOutlivesPrompt").and_then(Value::as_bool) == Some(true);
            }
        }
        Some(None) => entry.meta_outlives = false,
        None => {}
    }

    // Match `t3code/apps/server/src/provider/acp/AntigravityProtocol.ts:63-80`:
    // schedule calls (`"Run schedule"`, `"Running schedule"`) and non-daemon `execute` commands
    // outlive prompt completion unless `rawInput.IsDaemon === true`.
    let is_schedule_title = matches!(
        entry.title.as_deref(),
        Some("Run schedule") | Some("Running schedule")
    );
    let is_daemon = entry
        .raw_input
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|obj| obj.get("IsDaemon"))
        .and_then(Value::as_bool)
        == Some(true);
    let is_execute = entry.kind.as_deref() == Some("execute");
    entry.outlives_prompt = entry.meta_outlives || is_schedule_title || (is_execute && !is_daemon);
}

/// Returns `true` when `tool_call_id` follows `agy acp`'s forwarded child subagent convention
/// `<childUuid>:<callId>` where `<childUuid>` is a valid UUID distinct from `root_session_id`
/// (`t3code/apps/server/src/provider/acp/AntigravityProtocol.ts`).
fn is_forwarded_child_tool_call(tool_call_id: &str, root_session_id: &str) -> bool {
    let Some((prefix, suffix)) = tool_call_id.split_once(':') else {
        return false;
    };
    let prefix = prefix.trim();
    if suffix.trim().is_empty() || prefix.is_empty() {
        return false;
    }
    if prefix.eq_ignore_ascii_case(root_session_id.trim()) {
        return false;
    }
    uuid::Uuid::parse_str(prefix).is_ok()
}

fn is_mid_turn_continuation_safe(
    _flushed_output: bool,
    pending_callbacks_empty: bool,
    in_progress: &HashMap<String, ToolTrackState>,
) -> bool {
    let has_dangling = in_progress.values().any(|t| {
        t.outlives_prompt
            || matches!(
                t.status.as_deref(),
                None | Some("pending") | Some("in_progress")
            )
    });
    pending_callbacks_empty && !has_dangling
}

async fn run_cancellable<F>(
    cancel: Option<&CancellationToken>,
    fut: F,
) -> Result<Value, ProxySessionError>
where
    F: std::future::Future<Output = Result<Value, ProxySessionError>>,
{
    match cancel {
        Some(tok) => {
            tokio::select! {
                biased;
                _ = tok.cancelled() => Err(ProxySessionError::Protocol(
                    "upstream initialization cancelled during handoff".to_owned(),
                )),
                res = fut => res,
            }
        }
        None => fut.await,
    }
}

fn triage_handoff_cmd(
    cmd: SessionCommand,
    active_turns: &mut VecDeque<ActiveTurn>,
    queued_commands: &mut VecDeque<SessionCommand>,
    spawning_account_id: &AccountId,
    active_account_id: &AccountId,
) -> Option<InterruptAction> {
    match cmd {
        SessionCommand::Cancel { .. } => {
            if let Some(turn) = active_turns.front_mut() {
                turn.cancel_requested = true;
            }
            Some(InterruptAction::CancelRequested)
        }
        SessionCommand::EvictAccount {
            account_id,
            reason: _,
            ack,
        } if &account_id == spawning_account_id || &account_id == active_account_id => {
            Some(InterruptAction::EvictAccount { account_id, ack })
        }
        SessionCommand::Close { reply } => Some(InterruptAction::Close(reply)),
        SessionCommand::ShutdownAndRelease { reply } => Some(InterruptAction::Shutdown(reply)),
        SessionCommand::RecycleIfStaleProxy { reason } => {
            queued_commands.push_back(SessionCommand::RecycleIfStaleProxy { reason });
            None
        }
        other => {
            queued_commands.push_back(other);
            None
        }
    }
}

fn is_config_option_update_notif(notif: &JsonRpcNotification) -> bool {
    if notif.method != methods::SESSION_UPDATE {
        return false;
    }
    notif
        .params
        .as_ref()
        .and_then(|p| p.pointer("/update/sessionUpdate"))
        .and_then(Value::as_str)
        == Some("config_option_update")
}

fn translate_callback_response(
    method: &str,
    upstream_id: JsonRpcId,
    client_resp: JsonRpcResponse,
) -> Result<JsonRpcResponse, ProxySessionError> {
    match client_resp.into_result() {
        Ok(val) => {
            let final_val = if AcpGeneration::is_elicitation_method(method) {
                let flat = decode_elicitation_response(&val)?;
                encode_elicitation_response_for_method(method, flat)?
            } else {
                val
            };
            Ok(JsonRpcResponse::result(upstream_id, final_val))
        }
        Err(err) => Ok(JsonRpcResponse::error(upstream_id, err)),
    }
}

fn classify_spawn_rpc_error(err: ProxySessionError) -> UpstreamSpawnFailure {
    if let ProxySessionError::UpstreamRpc(ref rpc) = err
        && let Some(classification) =
            classify_rpc_error(i64::from(rpc.code), &rpc.message, rpc.data.as_ref())
    {
        return UpstreamSpawnFailure::AuthRejected {
            classification,
            detail: format!("upstream auth error ({}): {}", rpc.code, rpc.message),
        };
    }
    UpstreamSpawnFailure::Fatal(err)
}

async fn snapshot_baseline_blocking(shared_root: &Path, session_id: &str) -> TurnStepBaseline {
    let root = shared_root.to_path_buf();
    let sid = session_id.to_owned();
    tokio::task::spawn_blocking(move || {
        snapshot_baseline(&root, &sid).unwrap_or_else(|_| TurnStepBaseline::untrusted(&root, &sid))
    })
    .await
    .unwrap_or_else(|_| TurnStepBaseline::untrusted(shared_root, session_id))
}

async fn snapshot_steered_baseline_blocking(
    shared_root: &Path,
    session_id: &str,
    turn_baseline: &TurnStepBaseline,
) -> TurnStepBaseline {
    let root = shared_root.to_path_buf();
    let sid = session_id.to_owned();
    let base = turn_baseline.clone();
    tokio::task::spawn_blocking(move || {
        snapshot_steered_baseline(&root, &sid, &base)
            .unwrap_or_else(|_| TurnStepBaseline::untrusted(&root, &sid))
    })
    .await
    .unwrap_or_else(|_| TurnStepBaseline::untrusted(shared_root, session_id))
}

async fn inspect_turn_outcome_blocking(
    shared_root: PathBuf,
    baseline: TurnStepBaseline,
    stop_reason: Option<&str>,
) -> TurnOutcomeClassification {
    let stop = stop_reason.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        inspect_turn_outcome_resilient(
            &shared_root,
            Some(&baseline),
            stop.as_deref(),
            false,
            Some(Utc::now()),
        )
    })
    .await
    .unwrap_or_else(|_| TurnOutcomeClassification::ProviderError {
        message: "turn outcome inspection task failed".to_owned(),
        retryable: false,
    })
}

fn spawn_upstream_stdout_reader(
    stdout: tokio::process::ChildStdout,
    tx: mpsc::Sender<UpstreamStreamEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = AcpReader::new(BufReader::new(stdout));
        loop {
            match reader.read_message().await {
                Ok(Some(msg)) => {
                    if tx.send(UpstreamStreamEvent::Message(msg)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(UpstreamStreamEvent::Eof).await;
                    break;
                }
                Err(err) => {
                    let _ = tx
                        .send(UpstreamStreamEvent::ReadError(err.to_string()))
                        .await;
                    break;
                }
            }
        }
    })
}

fn spawn_upstream_stderr_logger(
    stderr: Option<ChildStderr>,
    account_id: AccountId,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(stream) = stderr else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim_end();
                    if !trimmed.is_empty() {
                        tracing::debug!(account_id = %account_id, "[agy stderr] {trimmed}");
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_resume_request_preserves_in_memory_mcp_meta_and_extra_roots() {
        let mut meta_map = Map::new();
        meta_map.insert(
            "antigravity".to_owned(),
            json!({ "systemPrompt": { "append": "Stay concise." } }),
        );
        let mut extra_map = Map::new();
        extra_map.insert("extraRoots".to_owned(), json!(["/workspace/shared"]));

        let metadata = SessionMetadata {
            session_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            active_account_id: AccountId::from("acc-2"),
            cwd: PathBuf::from("/workspace/app"),
            additional_directories: vec![PathBuf::from("/workspace/lib")],
            mcp_servers: vec![McpServer {
                server_type: Some("http".to_owned()),
                name: "docs".to_owned(),
                command: None,
                args: None,
                env: None,
                url: Some("http://127.0.0.1:9001/mcp".to_owned()),
                headers: None,
                server_id: None,
                meta: None,
                extra: Map::new(),
            }],
            session_meta: Some(meta_map.clone()),
            extra: extra_map.clone(),
            selected_model: Some("claude-opus-4-6-thinking".to_owned()),
            routing_model: Some("claude-opus-4-6-thinking".to_owned()),
            model_explicitly_set: false,
            selected_thought_level: None,
            selected_mode: Some("yolo".to_owned()),
            selected_options: Map::new(),
            base_options: Vec::new(),
            last_turn_at: None,
        };

        let resume = metadata.build_internal_resume_request();
        assert_eq!(resume.replay_from, None);
        assert_eq!(resume.cwd, "/workspace/app");
        assert_eq!(
            resume.additional_directories,
            Some(vec!["/workspace/lib".to_owned()])
        );
        assert_eq!(resume.mcp_servers.as_ref().map(Vec::len), Some(1));
        assert_eq!(
            resume.mcp_servers.as_ref().unwrap()[0].url.as_deref(),
            Some("http://127.0.0.1:9001/mcp")
        );
        assert_eq!(resume.meta, Some(meta_map));
        assert_eq!(resume.extra, extra_map);

        // SQLite persisted snapshot intentionally excludes `mcpServers`.
        let persisted = metadata.to_persisted_state();
        let serialized = serde_json::to_string(&persisted).unwrap();
        assert!(!serialized.contains("127.0.0.1:9001"));
    }

    #[test]
    fn guarded_continuation_blocks_dangling_tools_and_tracks_outliving_tools() {
        let mut tools: HashMap<String, ToolTrackState> = HashMap::new();
        let tc_start: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "tc-1",
            "status": "in_progress",
            "_meta": { "antigravityToolOutlivesPrompt": true }
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_start);

        assert!(tools.values().any(|t| t.outlives_prompt));
        assert!(
            !is_mid_turn_continuation_safe(true, true, &tools),
            "in_progress tool after flush must block mid-turn failover"
        );
        assert!(
            !is_mid_turn_continuation_safe(true, false, &HashMap::new()),
            "pending permission/elicitation callback must block mid-turn failover"
        );

        let tc_done: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "tc-1",
            "status": "completed"
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_done);

        assert!(!tools.values().any(|t| t.outlives_prompt));
        assert!(is_mid_turn_continuation_safe(true, true, &tools));
    }

    #[test]
    fn apply_tool_call_update_matches_antigravity_outlives_prompt_rules() {
        let mut tools: HashMap<String, ToolTrackState> = HashMap::new();

        // 1. `"Run schedule"` and `"Running schedule"` titles outlive prompt even if kind != execute
        //    or IsDaemon is set.
        let tc_run_sched: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "sched-1",
            "title": "Run schedule",
            "kind": "other",
            "status": "in_progress"
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_run_sched);
        assert!(tools["sched-1"].outlives_prompt);

        let tc_running_sched: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "sched-2",
            "title": "Running schedule",
            "kind": "execute",
            "rawInput": { "IsDaemon": true },
            "status": "pending"
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_running_sched);
        assert!(tools["sched-2"].outlives_prompt);

        // 2. `kind: "execute"` without `rawInput.IsDaemon == true` outlives prompt.
        let tc_exec_non_daemon: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "exec-1",
            "title": "Run command",
            "kind": "execute",
            "rawInput": { "CommandLine": "cargo test" },
            "status": "in_progress"
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_exec_non_daemon);
        assert!(tools["exec-1"].outlives_prompt);

        // 3. `kind: "execute"` with `rawInput.IsDaemon == true` does NOT outlive prompt.
        let tc_exec_daemon: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "exec-daemon",
            "title": "Run command",
            "kind": "execute",
            "rawInput": { "CommandLine": "npm run dev", "IsDaemon": true },
            "status": "in_progress"
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_exec_daemon);
        assert!(!tools["exec-daemon"].outlives_prompt);

        // 4. Incremental update adding `IsDaemon: true` to an existing `execute` tool clears outlives_prompt.
        let tc_exec_patch_daemon: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "exec-1",
            "rawInput": { "CommandLine": "cargo watch", "IsDaemon": true }
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_exec_patch_daemon);
        assert!(!tools["exec-1"].outlives_prompt);

        // 5. Non-execute / non-schedule tool (e.g. `read`) does NOT outlive prompt.
        let tc_read: ToolCallUpdate = serde_json::from_value(json!({
            "toolCallId": "read-1",
            "title": "Read file",
            "kind": "read",
            "status": "in_progress"
        }))
        .unwrap();
        apply_tool_call_update(&mut tools, &tc_read);
        assert!(!tools["read-1"].outlives_prompt);

        // Retaining only `outlives_prompt` entries clears non-outliving tools cleanly.
        tools.retain(|_, state| state.outlives_prompt);
        assert!(tools.contains_key("sched-1"));
        assert!(tools.contains_key("sched-2"));
        assert!(!tools.contains_key("exec-1"));
        assert!(!tools.contains_key("exec-daemon"));
        assert!(!tools.contains_key("read-1"));
    }

    #[test]
    fn seed_from_setup_response_preserves_thought_level_when_selected_model_differs() {
        let setup_json = json!({
            "sessionId": "00000000-0000-4000-8000-000000000001",
            "configOptions": [
                {
                    "id": "model",
                    "name": "Model",
                    "category": "model",
                    "type": "select",
                    "currentValue": "gemini-3-pro",
                    "options": [{ "value": "gemini-3-pro", "name": "Gemini 3 Pro" }]
                },
                {
                    "id": "thought_level",
                    "name": "Thought Level",
                    "category": "thought_level",
                    "type": "select",
                    "currentValue": "high",
                    "options": [{ "value": "high", "name": "High" }]
                }
            ]
        });
        let setup: SessionSetupResponse = serde_json::from_value(setup_json).unwrap();

        // Pre-selected model (`gpt-5.4`) differs from upstream default (`gemini-3-pro`):
        // must NOT seed `gemini-3-pro`'s `"high"` thought_level onto `gpt-5.4`!
        let mut meta_other_model = SessionMetadata {
            session_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            active_account_id: AccountId::from("acc-1"),
            cwd: PathBuf::from("/workspace"),
            additional_directories: Vec::new(),
            mcp_servers: Vec::new(),
            session_meta: None,
            extra: Map::new(),
            selected_model: Some("gpt-5.4".to_owned()),
            routing_model: Some("gpt-5.4".to_owned()),
            model_explicitly_set: false,
            selected_thought_level: None,
            selected_mode: None,
            selected_options: Map::new(),
            base_options: Vec::new(),
            last_turn_at: None,
        };
        meta_other_model.seed_from_setup_response(&setup);
        assert_eq!(meta_other_model.selected_model.as_deref(), Some("gpt-5.4"));
        assert_eq!(meta_other_model.selected_thought_level, None);

        // Fresh session (`selected_model: None`) seeds both model and matching thought_level.
        let mut meta_fresh = SessionMetadata {
            selected_model: None,
            routing_model: None,
            ..meta_other_model
        };
        meta_fresh.seed_from_setup_response(&setup);
        assert_eq!(meta_fresh.selected_model.as_deref(), Some("gemini-3-pro"));
        assert_eq!(meta_fresh.selected_thought_level.as_deref(), Some("high"));
    }

    #[test]
    fn decide_thought_level_sync_respects_authoritative_flag_and_custom_config_id() {
        let orchestrator_opts: Vec<SessionConfigOption> = serde_json::from_value(json!([
            {
                "id": "model",
                "name": "Model",
                "category": "model",
                "type": "select",
                "currentValue": "gemini-pro-orchestrator-argon",
                "options": []
            }
        ]))
        .unwrap();

        // 1. Authoritative options for a non-thinking model -> skip sending thought_level
        //    (consistently across Turn 1 and subsequent turns, even if model slug normalized).
        assert_eq!(
            decide_thought_level_sync(&orchestrator_opts, true, "high"),
            (false, "thought_level".to_owned())
        );

        // 2. Non-authoritative options (after legacy `session/set_model` or empty/partial
        //    response) -> MUST still apply `xhigh` instead of dropping it using stale options.
        assert_eq!(
            decide_thought_level_sync(&orchestrator_opts, false, "xhigh"),
            (true, "thought_level".to_owned())
        );

        // 3. Authoritative model using custom `"thinking"` config ID preserves `"thinking"` and
        //    skips unsupported values while allowing supported values.
        let thinking_opts: Vec<SessionConfigOption> = serde_json::from_value(json!([
            {
                "id": "model",
                "name": "Model",
                "category": "model",
                "type": "select",
                "currentValue": "gemini-4-carbon",
                "options": []
            },
            {
                "id": "thinking",
                "name": "Thinking",
                "category": "thought_level",
                "type": "select",
                "currentValue": "medium",
                "options": [
                    { "value": "low", "name": "Low" },
                    { "value": "medium", "name": "Medium" },
                    { "value": "high", "name": "High" }
                ]
            }
        ]))
        .unwrap();
        assert_eq!(
            decide_thought_level_sync(&thinking_opts, true, "high"),
            (true, "thinking".to_owned())
        );
        assert_eq!(
            decide_thought_level_sync(&thinking_opts, true, "xhigh"),
            (false, "thinking".to_owned())
        );
    }

    #[test]
    fn rpc_error_to_gen2_value_preserves_structured_data() {
        let auth_err = crate::error::auth_required_rpc_error(Some("http://127.0.0.1:4242"));
        let val = rpc_error_to_gen2_value(&auth_err);
        assert_eq!(
            val.get("code").and_then(Value::as_i64),
            Some(i64::from(agy_proxy_acp_protocol::AUTH_REQUIRED))
        );
        assert_eq!(
            val.pointer("/data/reason").and_then(Value::as_str),
            Some("AUTH_REQUIRED")
        );

        let plain_err = JsonRpcError::new(agy_proxy_acp_protocol::INTERNAL_ERROR, "cooled down");
        let plain_val = rpc_error_to_gen2_value(&plain_err);
        assert_eq!(
            plain_val.get("code").and_then(Value::as_i64),
            Some(i64::from(agy_proxy_acp_protocol::INTERNAL_ERROR))
        );
        assert!(plain_val.get("data").is_none());
    }

    #[test]
    fn forwarded_child_tool_call_detection_and_mid_turn_safety_rules() {
        let root_sid = "11111111-1111-4111-8111-111111111111";
        let child_sid = "22222222-2222-4222-8222-222222222222";

        assert!(is_forwarded_child_tool_call(
            &format!("{child_sid}:call-1"),
            root_sid
        ));
        assert!(!is_forwarded_child_tool_call(
            &format!("{root_sid}:call-1"),
            root_sid
        ));
        assert!(!is_forwarded_child_tool_call("not-a-uuid:call-1", root_sid));
        assert!(!is_forwarded_child_tool_call("tc-plain", root_sid));
        assert!(!is_forwarded_child_tool_call(
            &format!("{child_sid}:   "),
            root_sid
        ));

        // Even when `flushed_output == false`, a pending callback or outliving tool must block
        // mid-turn failover so detached commands/callbacks are never destroyed.
        assert!(!is_mid_turn_continuation_safe(
            false,
            false,
            &HashMap::new()
        ));
        let mut tools = HashMap::new();
        tools.insert(
            "exec-1".to_owned(),
            ToolTrackState {
                status: Some("in_progress".to_owned()),
                outlives_prompt: true,
                ..Default::default()
            },
        );
        assert!(!is_mid_turn_continuation_safe(false, true, &tools));
    }
}
