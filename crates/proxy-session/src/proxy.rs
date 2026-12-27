//! Stdio ACP multiplexing server (`agy-acp-proxy acp`), zero-account fast-fail,
//! session table coordination, periodic idle eviction, and duplex daemon push handling.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agy_proxy_acp_protocol::{
    AcpCodecError, AcpGeneration, AcpReader, AcpWriter, CancelNotification, CloseSessionRequest,
    DeleteSessionRequest, EmptyMetaResponse, ForkSessionRequest, InitializeRequest, JsonRpcError,
    JsonRpcId, JsonRpcMessage, JsonRpcRequest, ListSessionsRequest, ListSessionsResponse,
    LoadSessionRequest, METHOD_NOT_FOUND, NewSessionRequest, PromptRequest, REQUEST_CANCELLED,
    ResumeSessionRequest, SessionSetupResponse, SetConfigOptionRequest, SetSessionModeRequest,
    SetSessionModelRequest, detect_generation, is_valid_uuid_v4, methods,
};
use agy_proxy_core::{
    AccountId, AuthStatus, BinaryChangeStatus, CooldownReason, CooldownScope, IPC_PROTOCOL_VERSION,
    IpcClientRole, IpcErrorCode, IpcPushEvent, RoutingDecision, SwitchReason,
    TurnOutcomeClassification, normalize_path_best_effort,
};
use agy_proxy_ipc::{IpcClient, IpcClientConfig, IpcError, read_daemon_info};
use agy_proxy_quota::classify_rpc_error;
use agy_proxy_runtime::{
    DEFAULT_MCP_READY_TIMEOUT, check_current_env_not_recursive, wait_for_account_mcp_ready_with_log,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use crate::cli_args::AcpProxyLaunchArgs;
use crate::config_cache::{CachedRuntimeConfig, synthesized_client_generation};
use crate::error::{ProxySessionError, auth_required_rpc_error};
use crate::ipc_bridge::{DaemonBridge, FailoverLeaseParams};
use crate::session::{
    ActiveWorkTracker, DownstreamSink, LiveUpstream, SessionActorHandle, SessionCommand,
    SessionMetadata, SessionRuntimeContext, UpstreamSpawnFailure,
    spawn_session_actor_with_generation,
};

const IDLE_TICK_INTERVAL: Duration = Duration::from_secs(5);
const SETUP_RPC_TIMEOUT: Duration = Duration::from_secs(90);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DEFERRED_REQUESTS: usize = 64;
const DRAIN_TEARDOWN_RESERVE_MS: u64 = 1_500;
const DRAINING_REJECT_MSG: &str = "Proxy is draining for restart/upgrade; retry to reconnect";
const RECONNECT_QUEUE_FULL_MSG: &str = "Proxy reconnect queue full; retry shortly";

/// Runtime timing options governing disconnect recovery, drain teardown, and session reattachment.
#[derive(Debug, Clone)]
pub struct ProxyRuntimeOptions {
    /// Maximum time to wait for in-flight turns / session setups to finish after unexpected
    /// IPC disconnect before proceeding to reconnect or self-retire. Default: 60s.
    pub active_work_disconnect_wait: Duration,
    /// Maximum shared time budget for session teardown / response tasks on exit. Default: 5s.
    pub shutdown_drain_timeout: Duration,
    /// Per-session timeout for `SessionCommand::ReattachDaemon` after reconnect. Default: 5s.
    pub reattach_timeout: Duration,
}

impl Default for ProxyRuntimeOptions {
    fn default() -> Self {
        Self {
            active_work_disconnect_wait: Duration::from_secs(60),
            shutdown_drain_timeout: SHUTDOWN_DRAIN_TIMEOUT,
            reattach_timeout: Duration::from_secs(5),
        }
    }
}

/// Runs `agy-acp-proxy acp` against the real (or auto-started) background daemon over
/// `stdin`/`stdout`, reserving `stdout` strictly for NDJSON JSON-RPC 2.0 ACP frames.
pub async fn run_acp_stdio(args: AcpProxyLaunchArgs) -> Result<(), ProxySessionError> {
    check_current_env_not_recursive()?;
    let (bridge, push_rx) = DaemonBridge::connect_duplex(None, IpcClientRole::AcpProxy).await?;
    let settings = bridge.get_settings().await?;
    args.emit_drop_in_alignment_warning(&settings);

    run_acp_proxy_with_streams(
        args,
        bridge,
        push_rx,
        tokio::io::stdin(),
        tokio::io::stdout(),
    )
    .await
}

/// Testable stdio ACP proxy runner accepting an injected [`DaemonBridge`], duplex push stream,
/// and arbitrary async `stdin` / `stdout` streams.
pub async fn run_acp_proxy_with_streams<R, W>(
    args: AcpProxyLaunchArgs,
    bridge: DaemonBridge,
    push_rx: mpsc::Receiver<IpcPushEvent>,
    stdin: R,
    stdout: W,
) -> Result<(), ProxySessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    run_acp_proxy_with_streams_and_options(
        args,
        bridge,
        push_rx,
        stdin,
        stdout,
        ProxyRuntimeOptions::default(),
    )
    .await
}

enum DaemonLinkState {
    Connected,
    DrainingForExit {
        reason: String,
        deadline: tokio::time::Instant,
        grace_ms: u64,
    },
    DisconnectedWaitingForWork {
        deadline: tokio::time::Instant,
    },
    Recovering,
}

enum ReconnectOutcome {
    Reconnected {
        new_push_rx: mpsc::Receiver<IpcPushEvent>,
    },
    Retire {
        reason: String,
    },
}

enum BufferedPushDrainResult {
    NoDrain,
    Drained { should_break: bool },
}

/// Variant of [`run_acp_proxy_with_streams`] accepting explicit [`ProxyRuntimeOptions`] for
/// deterministic drain, reconnect, and self-retire tests.
pub async fn run_acp_proxy_with_streams_and_options<R, W>(
    args: AcpProxyLaunchArgs,
    bridge: DaemonBridge,
    mut push_rx: mpsc::Receiver<IpcPushEvent>,
    stdin: R,
    stdout: W,
    options: ProxyRuntimeOptions,
) -> Result<(), ProxySessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let initial_cfg = CachedRuntimeConfig::fetch(&bridge, None).await?;
    let (downstream_tx, mut downstream_rx) = mpsc::channel::<JsonRpcMessage>(512);
    let writer_task = tokio::spawn(async move {
        let mut writer = AcpWriter::new(stdout);
        while let Some(msg) = downstream_rx.recv().await {
            if let Err(err) = writer.write_message(&msg).await {
                tracing::warn!(error = %err, "failed writing downstream ACP frame");
                break;
            }
        }
    });

    let downstream = DownstreamSink::new(downstream_tx);
    let active_work = ActiveWorkTracker::new();
    let runtime_ctx = SessionRuntimeContext {
        bridge: bridge.clone(),
        launch_args: args,
        config: Arc::new(RwLock::new(initial_cfg)),
        agy_bin: Arc::new(RwLock::new(None)),
        downstream,
        active_work,
    };

    let state = Arc::new(ProxyState {
        ctx: runtime_ctx,
        sessions: Arc::new(RwLock::new(HashMap::new())),
        session_joins: Arc::new(Mutex::new(HashMap::new())),
        client_init: Arc::new(RwLock::new(None)),
        negotiated_gen: Arc::new(RwLock::new(None)),
        new_session_gate: Arc::new(Mutex::new(())),
        config_refresh_gate: Arc::new(Mutex::new(())),
        proxy_refresh_gate: Arc::new(Mutex::new(())),
    });

    let mut reader = AcpReader::new(BufReader::new(stdin));
    let mut response_tasks: JoinSet<()> = JoinSet::new();
    let mut push_tasks: JoinSet<()> = JoinSet::new();
    let mut idle_interval = tokio::time::interval(IDLE_TICK_INTERVAL);
    idle_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut push_closed = false;

    let mut link_state = DaemonLinkState::Connected;
    let mut recovering_task: Option<JoinHandle<ReconnectOutcome>> = None;
    let mut deferred_requests: VecDeque<JsonRpcRequest> = VecDeque::new();
    let mut work_rx = state.ctx.active_work.subscribe();
    let mut exit_teardown_deadline: Option<tokio::time::Instant> = None;

    loop {
        let wait_deadline = match &link_state {
            DaemonLinkState::DrainingForExit { deadline, .. }
            | DaemonLinkState::DisconnectedWaitingForWork { deadline } => Some(*deadline),
            DaemonLinkState::Connected | DaemonLinkState::Recovering => None,
        };
        let is_connected_state = matches!(link_state, DaemonLinkState::Connected);

        tokio::select! {
            read_res = reader.read_message() => {
                match read_res {
                    Ok(Some(msg)) => {
                        let should_break = handle_incoming_client_message(
                            Arc::clone(&state),
                            msg,
                            &mut response_tasks,
                            &mut link_state,
                            &mut recovering_task,
                            &mut push_rx,
                            &mut push_closed,
                            &mut deferred_requests,
                            &mut exit_teardown_deadline,
                            &options,
                        ).await;
                        if should_break {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(AcpCodecError::InvalidJson(err)) => {
                        tracing::warn!(error = %err, "ignoring malformed client JSON frame");
                    }
                    Err(AcpCodecError::InvalidFrame(msg)) => {
                        tracing::warn!(error = %msg, "ignoring invalid client frame");
                    }
                    Err(AcpCodecError::InvalidUtf8(err)) => {
                        tracing::warn!(error = %err, "ignoring non-UTF-8 client frame");
                    }
                    Err(AcpCodecError::LineTooLarge { max_bytes, .. }) => {
                        tracing::warn!(max_bytes, "ignoring oversized client frame");
                    }
                    Err(AcpCodecError::Io(err)) => {
                        tracing::debug!(error = %err, "client stdin I/O ended");
                        break;
                    }
                }
            }
            maybe_push = push_rx.recv(), if !push_closed => {
                match maybe_push {
                    Some(IpcPushEvent::DrainAndExit { reason, grace_ms }) => {
                        if apply_drain_and_exit(
                            &state,
                            reason,
                            grace_ms,
                            &mut response_tasks,
                            &mut link_state,
                            &mut deferred_requests,
                            &mut exit_teardown_deadline,
                            &options,
                        ) {
                            break;
                        }
                    }
                    Some(push) => {
                        let push_state = Arc::clone(&state);
                        push_tasks.spawn(async move {
                            handle_daemon_push(push_state, push).await;
                        });
                    }
                    None => {
                        push_closed = true;
                        tracing::debug!("daemon IPC push stream closed");
                        if matches!(link_state, DaemonLinkState::Connected) {
                            enter_disconnected_state(
                                &state,
                                &mut link_state,
                                &mut recovering_task,
                                &options,
                            );
                        }
                    }
                }
            }
            _ = state.ctx.bridge.disconnect_notified(), if is_connected_state => {
                if state.ctx.bridge.is_connected() {
                    continue;
                }
                match drain_buffered_pushes_before_disconnect(
                    &state,
                    &mut push_rx,
                    &mut response_tasks,
                    &mut link_state,
                    &mut deferred_requests,
                    &mut exit_teardown_deadline,
                    &options,
                ) {
                    BufferedPushDrainResult::Drained { should_break } => {
                        push_closed = true;
                        if should_break {
                            break;
                        }
                    }
                    BufferedPushDrainResult::NoDrain => {
                        push_closed = true;
                        enter_disconnected_state(
                            &state,
                            &mut link_state,
                            &mut recovering_task,
                            &options,
                        );
                    }
                }
            }
            _ = wait_for_active_work_idle(&mut work_rx), if wait_deadline.is_some() => {
                match &link_state {
                    DaemonLinkState::DrainingForExit { reason, .. } => {
                        tracing::info!(
                            reason = %reason,
                            "active work finished during drain; retiring agy-acp-proxy acp process"
                        );
                        state.ctx.bridge.mark_retired();
                        break;
                    }
                    DaemonLinkState::DisconnectedWaitingForWork { .. } => {
                        let task = tokio::spawn(attempt_daemon_reconnect(
                            Arc::clone(&state),
                            options.reattach_timeout,
                        ));
                        recovering_task = Some(task);
                        link_state = DaemonLinkState::Recovering;
                    }
                    DaemonLinkState::Connected | DaemonLinkState::Recovering => {}
                }
            }
            _ = async {
                if let Some(d) = wait_deadline {
                    tokio::time::sleep_until(d).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if wait_deadline.is_some() => {
                match &link_state {
                    DaemonLinkState::DrainingForExit {
                        reason, grace_ms, ..
                    } => {
                        tracing::info!(
                            reason = %reason,
                            grace_ms,
                            remaining_active_work = state.ctx.active_work.count(),
                            "drain grace deadline elapsed; retiring agy-acp-proxy acp process"
                        );
                        state.ctx.bridge.mark_retired();
                        break;
                    }
                    DaemonLinkState::DisconnectedWaitingForWork { .. } => {
                        tracing::warn!(
                            remaining_active_work = state.ctx.active_work.count(),
                            "active work disconnect wait elapsed; starting daemon reconnect"
                        );
                        let task = tokio::spawn(attempt_daemon_reconnect(
                            Arc::clone(&state),
                            options.reattach_timeout,
                        ));
                        recovering_task = Some(task);
                        link_state = DaemonLinkState::Recovering;
                    }
                    DaemonLinkState::Connected | DaemonLinkState::Recovering => {}
                }
            }
            join_res = async {
                if let Some(task) = recovering_task.as_mut() {
                    task.await
                } else {
                    std::future::pending().await
                }
            }, if recovering_task.is_some() => {
                recovering_task = None;
                match join_res {
                    Ok(ReconnectOutcome::Reconnected { mut new_push_rx }) => {
                        // Inspect `new_push_rx` BEFORE replaying `deferred_requests` so a
                        // replacement daemon already in `draining_for_shutdown` drains cleanly
                        // without dispatching deferred requests into a dying daemon.
                        let mut queued_drain: Option<(String, u64)> = None;
                        let mut non_drain_events = Vec::new();
                        while let Ok(ev) = new_push_rx.try_recv() {
                            match ev {
                                IpcPushEvent::DrainAndExit { reason, grace_ms } => {
                                    queued_drain = match queued_drain {
                                        Some((prev_reason, prev_grace)) if prev_grace <= grace_ms => {
                                            Some((prev_reason, prev_grace))
                                        }
                                        _ => Some((reason, grace_ms)),
                                    };
                                }
                                other => non_drain_events.push(other),
                            }
                        }

                        push_rx = new_push_rx;
                        push_closed = false;

                        if let Some((reason, grace_ms)) = queued_drain {
                            if apply_drain_and_exit(
                                &state,
                                reason,
                                grace_ms,
                                &mut response_tasks,
                                &mut link_state,
                                &mut deferred_requests,
                                &mut exit_teardown_deadline,
                                &options,
                            ) {
                                break;
                            }
                        } else {
                            tracing::info!(
                                deferred_count = deferred_requests.len(),
                                "reconnected to restarted same-binary daemon"
                            );
                            link_state = DaemonLinkState::Connected;
                            for ev in non_drain_events {
                                let push_state = Arc::clone(&state);
                                response_tasks.spawn(async move {
                                    handle_daemon_push(push_state, ev).await;
                                });
                            }
                            while let Some(req) = deferred_requests.pop_front() {
                                dispatch_request(Arc::clone(&state), req, &mut response_tasks)
                                    .await;
                            }
                        }
                    }
                    Ok(ReconnectOutcome::Retire { reason }) => {
                        tracing::info!(reason = %reason, "retiring agy-acp-proxy acp process");
                        reject_deferred_requests(
                            &state,
                            &mut response_tasks,
                            &mut deferred_requests,
                            DRAINING_REJECT_MSG,
                        );
                        state.ctx.bridge.mark_retired();
                        break;
                    }
                    Err(join_err) => {
                        tracing::warn!(error = %join_err, "daemon reconnect task failed; retiring");
                        reject_deferred_requests(
                            &state,
                            &mut response_tasks,
                            &mut deferred_requests,
                            DRAINING_REJECT_MSG,
                        );
                        state.ctx.bridge.mark_retired();
                        break;
                    }
                }
            }
            _ = idle_interval.tick(), if is_connected_state => {
                let idle_secs = state.ctx.config.read().await.settings.idle_evict_secs;
                if idle_secs > 0 {
                    let now = Instant::now();
                    let handles: Vec<SessionActorHandle> = {
                        state.sessions.read().await.values().cloned().collect()
                    };
                    for handle in handles {
                        let _ = handle.tx.try_send(SessionCommand::IdleTick {
                            now,
                            idle_evict_secs: idle_secs,
                        });
                    }
                }
            }
            Some(_) = response_tasks.join_next(), if !response_tasks.is_empty() => {}
            Some(_) = push_tasks.join_next(), if !push_tasks.is_empty() => {}
        }
    }

    // Mark bridge retired on every loop exit path (including stdin EOF and reader I/O errors)
    // before draining background tasks and sessions.
    state.ctx.bridge.mark_retired();

    // Abort any active reconnect task and background push refresh tasks BEFORE dropping `state`
    // so all `Arc<ProxyState>` (and `downstream_tx` handles) are released immediately.
    push_tasks.abort_all();
    if let Some(mut task) = recovering_task.take() {
        task.abort();
        let _ = tokio::time::timeout(Duration::from_millis(250), &mut task).await;
    }

    // Shared-deadline post-loop teardown: drain every active/idle session actor, flush in-flight
    // response tasks within the shared deadline (with a 250ms floor), re-drain any actors spawned
    // concurrently just before exit, and close stdout cleanly.
    let now = tokio::time::Instant::now();
    let teardown_deadline = exit_teardown_deadline
        .map(|d| d.max(now + Duration::from_millis(250)))
        .unwrap_or_else(|| now + options.shutdown_drain_timeout);
    shutdown_all_sessions(&state, teardown_deadline).await;

    let tasks_deadline =
        teardown_deadline.max(tokio::time::Instant::now() + Duration::from_millis(250));
    while !response_tasks.is_empty() {
        match tokio::time::timeout_at(tasks_deadline, response_tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                response_tasks.abort_all();
                break;
            }
        }
    }
    while push_tasks.join_next().await.is_some() {}

    let final_drain_deadline = exit_teardown_deadline
        .map(|d| d.max(tokio::time::Instant::now() + Duration::from_millis(250)))
        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(1));
    shutdown_all_sessions(&state, final_drain_deadline).await;
    drop(state);
    // Bound final stdout flush so a stalled host reader cannot prevent drain exit (pairs with
    // `rt.shutdown_timeout(50ms)` in `crates/cli/src/main.rs`).
    let writer_deadline = exit_teardown_deadline
        .map(|d| d.max(tokio::time::Instant::now() + Duration::from_millis(250)))
        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(1));
    let _ = tokio::time::timeout_at(writer_deadline, writer_task).await;
    Ok(())
}

async fn wait_for_active_work_idle(rx: &mut tokio::sync::watch::Receiver<usize>) {
    let _ = rx.wait_for(|&n| n == 0).await.map(|_| ());
}

fn enter_disconnected_state(
    state: &Arc<ProxyState>,
    link_state: &mut DaemonLinkState,
    recovering_task: &mut Option<JoinHandle<ReconnectOutcome>>,
    options: &ProxyRuntimeOptions,
) {
    if state.ctx.active_work.count() == 0 {
        let task = tokio::spawn(attempt_daemon_reconnect(
            Arc::clone(state),
            options.reattach_timeout,
        ));
        *recovering_task = Some(task);
        *link_state = DaemonLinkState::Recovering;
    } else {
        *link_state = DaemonLinkState::DisconnectedWaitingForWork {
            deadline: tokio::time::Instant::now() + options.active_work_disconnect_wait,
        };
    }
}

fn spawn_rpc_error(
    state: &Arc<ProxyState>,
    tasks: &mut JoinSet<()>,
    id: JsonRpcId,
    error: JsonRpcError,
) {
    let state = Arc::clone(state);
    tasks.spawn(async move {
        send_rpc_error(&state, id, error).await;
    });
}

fn reject_deferred_requests(
    state: &Arc<ProxyState>,
    tasks: &mut JoinSet<()>,
    deferred_requests: &mut VecDeque<JsonRpcRequest>,
    message: &str,
) {
    while let Some(req) = deferred_requests.pop_front() {
        spawn_rpc_error(
            state,
            tasks,
            req.id,
            JsonRpcError::new(REQUEST_CANCELLED, message),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_drain_and_exit(
    state: &Arc<ProxyState>,
    reason: String,
    grace_ms: u64,
    response_tasks: &mut JoinSet<()>,
    link_state: &mut DaemonLinkState,
    deferred_requests: &mut VecDeque<JsonRpcRequest>,
    exit_teardown_deadline: &mut Option<tokio::time::Instant>,
    options: &ProxyRuntimeOptions,
) -> bool {
    let now = tokio::time::Instant::now();
    let turn_wait_ms = grace_ms.saturating_sub(DRAIN_TEARDOWN_RESERVE_MS);
    let total_drain_budget = options.shutdown_drain_timeout.min(Duration::from_millis(
        grace_ms.max(DRAIN_TEARDOWN_RESERVE_MS),
    ));
    let total_deadline = now + total_drain_budget;
    *exit_teardown_deadline = Some(match *exit_teardown_deadline {
        Some(existing) => existing.min(total_deadline),
        None => total_deadline,
    });

    reject_deferred_requests(
        state,
        response_tasks,
        deferred_requests,
        DRAINING_REJECT_MSG,
    );

    let deadline = now + Duration::from_millis(turn_wait_ms);
    if state.ctx.active_work.count() == 0 || turn_wait_ms == 0 {
        tracing::info!(
            reason = %reason,
            grace_ms,
            "draining agy-acp-proxy acp process immediately"
        );
        state.ctx.bridge.mark_retired();
        return true;
    }

    if let DaemonLinkState::DrainingForExit {
        deadline: existing,
        grace_ms: existing_grace,
        ..
    } = link_state
    {
        *existing = (*existing).min(deadline);
        *existing_grace = (*existing_grace).min(grace_ms);
    } else {
        tracing::info!(
            reason = %reason,
            grace_ms,
            active_work = state.ctx.active_work.count(),
            "draining agy-acp-proxy acp process; waiting for active work"
        );
        *link_state = DaemonLinkState::DrainingForExit {
            reason,
            deadline,
            grace_ms,
        };
    }
    false
}

fn drain_buffered_pushes_before_disconnect(
    state: &Arc<ProxyState>,
    push_rx: &mut mpsc::Receiver<IpcPushEvent>,
    response_tasks: &mut JoinSet<()>,
    link_state: &mut DaemonLinkState,
    deferred_requests: &mut VecDeque<JsonRpcRequest>,
    exit_teardown_deadline: &mut Option<tokio::time::Instant>,
    options: &ProxyRuntimeOptions,
) -> BufferedPushDrainResult {
    let mut found_drain: Option<(String, u64)> = None;
    let mut non_drain = Vec::new();
    while let Ok(ev) = push_rx.try_recv() {
        match ev {
            IpcPushEvent::DrainAndExit { reason, grace_ms } => {
                found_drain = match found_drain {
                    Some((prev_reason, prev_grace)) if prev_grace <= grace_ms => {
                        Some((prev_reason, prev_grace))
                    }
                    _ => Some((reason, grace_ms)),
                };
            }
            other => non_drain.push(other),
        }
    }

    if let Some((reason, grace_ms)) = found_drain {
        let should_break = apply_drain_and_exit(
            state,
            reason,
            grace_ms,
            response_tasks,
            link_state,
            deferred_requests,
            exit_teardown_deadline,
            options,
        );
        return BufferedPushDrainResult::Drained { should_break };
    }

    for ev in non_drain {
        let push_state = Arc::clone(state);
        response_tasks.spawn(async move {
            handle_daemon_push(push_state, ev).await;
        });
    }
    BufferedPushDrainResult::NoDrain
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_client_message(
    state: Arc<ProxyState>,
    msg: JsonRpcMessage,
    tasks: &mut JoinSet<()>,
    link_state: &mut DaemonLinkState,
    recovering_task: &mut Option<JoinHandle<ReconnectOutcome>>,
    push_rx: &mut mpsc::Receiver<IpcPushEvent>,
    push_closed: &mut bool,
    deferred_requests: &mut VecDeque<JsonRpcRequest>,
    exit_teardown_deadline: &mut Option<tokio::time::Instant>,
    options: &ProxyRuntimeOptions,
) -> bool {
    match msg {
        JsonRpcMessage::Response(resp) => {
            let _ = state.ctx.downstream.route_client_response(resp).await;
            false
        }
        JsonRpcMessage::Notification(notif) => {
            dispatch_notification(state, notif, tasks).await;
            false
        }
        JsonRpcMessage::Request(req) => {
            if matches!(req.method.as_str(), methods::LOGOUT | methods::AUTH_LOGOUT) {
                spawn_rpc_error(
                    &state,
                    tasks,
                    req.id,
                    JsonRpcError::new(
                        METHOD_NOT_FOUND,
                        "Method not found: logout is managed via agy-acp-proxy UI or CLI",
                    ),
                );
                return false;
            }
            if matches!(
                req.method.as_str(),
                methods::SESSION_CANCEL | methods::SESSION_CLOSE | methods::MCP_MESSAGE
            ) {
                dispatch_request(state, req, tasks).await;
                return false;
            }

            match link_state {
                DaemonLinkState::Connected => {
                    if !state.ctx.bridge.is_connected() {
                        match drain_buffered_pushes_before_disconnect(
                            &state,
                            push_rx,
                            tasks,
                            link_state,
                            deferred_requests,
                            exit_teardown_deadline,
                            options,
                        ) {
                            BufferedPushDrainResult::Drained { should_break } => {
                                *push_closed = true;
                                spawn_rpc_error(
                                    &state,
                                    tasks,
                                    req.id,
                                    JsonRpcError::new(REQUEST_CANCELLED, DRAINING_REJECT_MSG),
                                );
                                return should_break;
                            }
                            BufferedPushDrainResult::NoDrain => {
                                *push_closed = true;
                                enter_disconnected_state(
                                    &state,
                                    link_state,
                                    recovering_task,
                                    options,
                                );
                                queue_or_reject_deferred(&state, tasks, req, deferred_requests);
                                return false;
                            }
                        }
                    }
                    dispatch_request(state, req, tasks).await;
                    false
                }
                DaemonLinkState::DrainingForExit { .. } => {
                    spawn_rpc_error(
                        &state,
                        tasks,
                        req.id,
                        JsonRpcError::new(REQUEST_CANCELLED, DRAINING_REJECT_MSG),
                    );
                    false
                }
                DaemonLinkState::DisconnectedWaitingForWork { .. }
                | DaemonLinkState::Recovering => {
                    queue_or_reject_deferred(&state, tasks, req, deferred_requests);
                    false
                }
            }
        }
    }
}

fn queue_or_reject_deferred(
    state: &Arc<ProxyState>,
    tasks: &mut JoinSet<()>,
    req: JsonRpcRequest,
    deferred_requests: &mut VecDeque<JsonRpcRequest>,
) {
    if deferred_requests.len() < MAX_DEFERRED_REQUESTS {
        deferred_requests.push_back(req);
    } else {
        spawn_rpc_error(
            state,
            tasks,
            req.id,
            JsonRpcError::new(REQUEST_CANCELLED, RECONNECT_QUEUE_FULL_MSG),
        );
    }
}

async fn refresh_cached_config(state: &Arc<ProxyState>) -> Result<(), ProxySessionError> {
    let _gate = state.config_refresh_gate.lock().await;
    let agy_binary = state
        .ctx
        .config
        .read()
        .await
        .settings
        .agy_binary_path
        .clone();
    let (mut settings, init_snap, catalog) = tokio::try_join!(
        state.ctx.bridge.get_settings(),
        state.ctx.bridge.get_cached_initialize(agy_binary),
        state.ctx.bridge.get_union_model_catalog(),
    )?;
    // Fetch runtime proxy config under `proxy_refresh_gate` AFTER the potentially slow
    // `get_cached_initialize` finishes so an older catalog push can never clobber a newer
    // `RecycleUpstreams` update.
    let _proxy_gate = state.proxy_refresh_gate.lock().await;
    let runtime_proxy = state.ctx.bridge.get_runtime_proxy_config().await?;
    let proxy_fingerprint = runtime_proxy.fingerprint();
    settings.proxy = runtime_proxy.to_redacted_settings();
    let proxy_changed = {
        let mut cfg = state.ctx.config.write().await;
        let changed = cfg.proxy_fingerprint != proxy_fingerprint;
        cfg.cached_initialize_json = init_snap.initialize_json;
        cfg.agy_version = init_snap.agy_version;
        cfg.authenticated_accounts = init_snap.authenticated_accounts;
        cfg.settings = settings;
        cfg.runtime_proxy = runtime_proxy;
        cfg.proxy_fingerprint = proxy_fingerprint;
        cfg.catalog = catalog;
        changed
    };
    drop(_proxy_gate);
    if proxy_changed {
        dispatch_proxy_recycle(state, "proxy_settings_changed").await;
    }
    Ok(())
}

async fn attempt_daemon_reconnect(
    state: Arc<ProxyState>,
    reattach_timeout: Duration,
) -> ReconnectOutcome {
    let Some(cfg) = state.ctx.bridge.reconnect_config().cloned() else {
        return ReconnectOutcome::Retire {
            reason: "reconnect disabled".to_owned(),
        };
    };

    // 1. Pre-connect on-disk binary check (0 ms retirement on binary upgrades).
    if let Some(id) = cfg.startup_identity.clone() {
        let status = tokio::task::spawn_blocking(move || id.check_on_disk())
            .await
            .unwrap_or(BinaryChangeStatus::Changed(
                "binary check task panicked".to_owned(),
            ));
        if let BinaryChangeStatus::Changed(why) = status {
            return ReconnectOutcome::Retire { reason: why };
        }
    }

    let (prev_endpoint, prev_token) = state.ctx.bridge.last_connection_identity();
    let deadline = tokio::time::Instant::now() + cfg.retry_window;
    let mut backoff = cfg.initial_backoff.max(Duration::from_millis(5));
    let max_backoff = cfg.max_backoff.max(backoff);

    let new_push_rx = loop {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return ReconnectOutcome::Retire {
                reason: "daemon unavailable after reconnect window".to_owned(),
            };
        }

        let runtime_paths_for_read = cfg.runtime_paths.clone();
        let read_res =
            tokio::task::spawn_blocking(move || read_daemon_info(&runtime_paths_for_read))
                .await
                .ok()
                .and_then(|res| res.ok())
                .flatten();
        if let Some(info) = read_res {
            let is_stale_same_daemon = prev_endpoint.as_deref() == Some(info.ipc_endpoint.as_str())
                && prev_token.as_deref() == Some(info.auth_token.as_str());
            if !is_stale_same_daemon {
                let mut client_cfg = IpcClientConfig::new(cfg.role);
                client_cfg.connect_timeout = remaining.min(Duration::from_millis(500));
                client_cfg.handshake_timeout = remaining.min(Duration::from_secs(2));
                client_cfg.request_timeout = Duration::from_secs(90);

                match IpcClient::connect_duplex(&info, client_cfg).await {
                    Ok((new_client, new_push_rx)) => {
                        let ack = new_client.hello_ack();
                        if ack.protocol_version != IPC_PROTOCOL_VERSION {
                            return ReconnectOutcome::Retire {
                                reason: format!(
                                    "daemon IPC protocol version {} != expected {}",
                                    ack.protocol_version, IPC_PROTOCOL_VERSION
                                ),
                            };
                        }
                        if ack.binary_version != cfg.expected_binary_version {
                            return ReconnectOutcome::Retire {
                                reason: format!(
                                    "daemon binary version '{}' != expected '{}'",
                                    ack.binary_version, cfg.expected_binary_version
                                ),
                            };
                        }
                        if let Some(ref id) = cfg.startup_identity {
                            if ack.binary_fingerprint.as_deref() != Some(id.sha256.as_str()) {
                                return ReconnectOutcome::Retire {
                                    reason: "daemon executable fingerprint mismatch".to_owned(),
                                };
                            }
                            let id_clone = id.clone();
                            let status =
                                tokio::task::spawn_blocking(move || id_clone.check_on_disk())
                                    .await
                                    .unwrap_or(BinaryChangeStatus::Changed(
                                        "binary check task panicked".to_owned(),
                                    ));
                            if let BinaryChangeStatus::Changed(why) = status {
                                return ReconnectOutcome::Retire { reason: why };
                            }
                        }

                        let web_ui = (!info.web_ui_url.is_empty()).then_some(info.web_ui_url);
                        state.ctx.bridge.swap_connection(
                            new_client,
                            web_ui,
                            info.ipc_endpoint,
                            info.auth_token,
                        );
                        break new_push_rx;
                    }
                    Err(IpcError::Remote {
                        code: IpcErrorCode::InvalidRequest,
                        message,
                    }) => {
                        return ReconnectOutcome::Retire { reason: message };
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "transient reconnect attempt failed");
                    }
                }
            }
        }

        let sleep_for =
            backoff.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if sleep_for.is_zero() {
            return ReconnectOutcome::Retire {
                reason: "daemon unavailable after reconnect window".to_owned(),
            };
        }
        tokio::time::sleep(sleep_for).await;
        backoff = (backoff * 2).min(max_backoff);
    };

    // 2. Refresh cached runtime configuration lock-free.
    if let Err(err) = refresh_cached_config(&state).await {
        return ReconnectOutcome::Retire {
            reason: format!("failed refreshing runtime config after reconnect: {err}"),
        };
    }

    // 3. Re-register session locks, live upstream PIDs, and account leases across all live actors.
    let handles: Vec<(String, SessionActorHandle)> = {
        state
            .sessions
            .read()
            .await
            .iter()
            .map(|(sid, handle)| (sid.clone(), handle.clone()))
            .collect()
    };

    for (sid, handle) in handles {
        let (reply_tx, reply_rx) = oneshot::channel();
        if handle
            .tx
            .send(SessionCommand::ReattachDaemon { reply: reply_tx })
            .await
            .is_err()
        {
            if !state.sessions.read().await.contains_key(&sid) {
                continue;
            }
            return ReconnectOutcome::Retire {
                reason: format!("session '{sid}' actor closed during reconnect"),
            };
        }

        match tokio::time::timeout(reattach_timeout, reply_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => {
                return ReconnectOutcome::Retire {
                    reason: format!("session '{sid}' re-registration failed: {err}"),
                };
            }
            Ok(Err(_)) => {
                if !state.sessions.read().await.contains_key(&sid) {
                    continue;
                }
                return ReconnectOutcome::Retire {
                    reason: format!("session '{sid}' actor dropped during reconnect"),
                };
            }
            Err(_) => {
                return ReconnectOutcome::Retire {
                    reason: format!("session '{sid}' re-registration timed out"),
                };
            }
        }
    }

    ReconnectOutcome::Reconnected { new_push_rx }
}

struct ProxyState {
    ctx: SessionRuntimeContext,
    sessions: Arc<RwLock<HashMap<String, SessionActorHandle>>>,
    session_joins: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    client_init: Arc<RwLock<Option<InitializeRequest>>>,
    negotiated_gen: Arc<RwLock<Option<AcpGeneration>>>,
    new_session_gate: Arc<Mutex<()>>,
    config_refresh_gate: Arc<Mutex<()>>,
    proxy_refresh_gate: Arc<Mutex<()>>,
}

async fn dispatch_proxy_recycle(state: &Arc<ProxyState>, reason: &str) {
    let handles: Vec<SessionActorHandle> = state.sessions.read().await.values().cloned().collect();
    for handle in handles {
        let cmd = SessionCommand::RecycleIfStaleProxy {
            reason: reason.to_owned(),
        };
        match handle.tx.try_send(cmd) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                let tx = handle.tx.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, tx.send(cmd)).await;
                });
            }
        }
    }
}

async fn handle_daemon_push(state: Arc<ProxyState>, push: IpcPushEvent) {
    match push {
        IpcPushEvent::CatalogOrSettingsUpdated => {
            if let Err(err) = refresh_cached_config(&state).await {
                tracing::warn!(error = %err, "failed refreshing cached union catalog after push");
            }
        }
        IpcPushEvent::RecycleUpstreams {
            reason,
            proxy_fingerprint,
        } => {
            // Fast path: only fetch runtime proxy config (pure SQLite read; never waits on
            // `get_cached_initialize` or `config_refresh_gate`) so idle upstreams recycle promptly.
            let _proxy_gate = state.proxy_refresh_gate.lock().await;
            let already_current =
                state.ctx.config.read().await.proxy_fingerprint == proxy_fingerprint;
            if !already_current {
                match state.ctx.bridge.get_runtime_proxy_config().await {
                    Ok(runtime_proxy) => {
                        let new_fp = runtime_proxy.fingerprint();
                        let redacted = runtime_proxy.to_redacted_settings();
                        let mut cfg = state.ctx.config.write().await;
                        cfg.settings.proxy = redacted;
                        cfg.runtime_proxy = runtime_proxy;
                        cfg.proxy_fingerprint = new_fp;
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            reason = %reason,
                            "failed refreshing runtime proxy config before recycle"
                        );
                    }
                }
            }
            drop(_proxy_gate);
            dispatch_proxy_recycle(&state, &reason).await;
        }
        IpcPushEvent::EvictAccountLease { account_id, reason } => {
            let handles: Vec<SessionActorHandle> =
                state.sessions.read().await.values().cloned().collect();
            let mut waiters = Vec::with_capacity(handles.len());
            for handle in handles {
                let (ack_tx, ack_rx) = oneshot::channel();
                if handle
                    .tx
                    .send(SessionCommand::EvictAccount {
                        account_id: account_id.clone(),
                        reason: reason.clone(),
                        ack: ack_tx,
                    })
                    .await
                    .is_ok()
                {
                    waiters.push(ack_rx);
                }
            }
            for rx in waiters {
                let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, rx).await;
            }
        }
        IpcPushEvent::DrainAndExit { .. } => {
            // Handled directly in the main proxy loop before reaching `handle_daemon_push`.
        }
    }
}

async fn shutdown_all_sessions(state: &Arc<ProxyState>, deadline: tokio::time::Instant) {
    let drained: Vec<SessionActorHandle> = {
        let mut guard = state.sessions.write().await;
        guard.drain().map(|(_, h)| h).collect()
    };
    let mut waiters = Vec::with_capacity(drained.len());
    for handle in drained {
        let (ack_tx, ack_rx) = oneshot::channel();
        if matches!(
            tokio::time::timeout_at(
                deadline,
                handle
                    .tx
                    .send(SessionCommand::ShutdownAndRelease { reply: ack_tx }),
            )
            .await,
            Ok(Ok(()))
        ) {
            waiters.push(ack_rx);
        }
    }
    for rx in waiters {
        if tokio::time::timeout_at(deadline, rx).await.is_err() {
            break;
        }
    }
    let joins: Vec<JoinHandle<()>> = {
        let mut guard = state.session_joins.lock().await;
        guard.drain().map(|(_, j)| j).collect()
    };
    for mut join in joins {
        if tokio::time::timeout_at(deadline, &mut join).await.is_err() {
            join.abort();
        }
    }
}

async fn dispatch_notification(
    state: Arc<ProxyState>,
    notif: agy_proxy_acp_protocol::JsonRpcNotification,
    tasks: &mut JoinSet<()>,
) {
    if notif.method == methods::SESSION_CANCEL {
        let Some(params) = notif.params else {
            return;
        };
        let Ok(cancel) = serde_json::from_value::<CancelNotification>(params) else {
            return;
        };
        if let Some(handle) = state.sessions.read().await.get(&cancel.session_id).cloned() {
            let _ = handle.tx.send(SessionCommand::Cancel { req: cancel }).await;
        }
        return;
    }

    if let Some(session_id) = extract_session_id_hint(notif.params.as_ref())
        && let Some(handle) = state.sessions.read().await.get(&session_id).cloned()
    {
        let method = notif.method;
        let params = notif.params;
        tasks.spawn(async move {
            let _ = handle
                .tx
                .send(SessionCommand::Extension {
                    method,
                    params,
                    reply: None,
                })
                .await;
        });
    }
}

async fn dispatch_request(state: Arc<ProxyState>, req: JsonRpcRequest, tasks: &mut JoinSet<()>) {
    let req_id = req.id.clone();
    let method = req.method.clone();
    let params = req.params.clone();

    match method.as_str() {
        methods::INITIALIZE => {
            let result = handle_initialize(&state, params).await;
            send_rpc_result(&state, req_id, result).await;
        }
        methods::AUTHENTICATE | methods::AUTH_LOGIN => {
            tasks.spawn(async move {
                let res = handle_authenticate(&state).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::LOGOUT | methods::AUTH_LOGOUT => {
            send_rpc_error(
                &state,
                req_id,
                JsonRpcError::new(
                    METHOD_NOT_FOUND,
                    "Method not found: logout is managed via agy-acp-proxy UI or CLI",
                ),
            )
            .await;
        }
        methods::PROVIDERS_LIST => {
            let res = handle_providers_list(&state).await;
            send_rpc_result(&state, req_id, res).await;
        }
        methods::PROVIDERS_SET | methods::PROVIDERS_DISABLE => {
            let res = handle_providers_mutate(&state).await;
            send_rpc_result(&state, req_id, res).await;
        }
        methods::SESSION_NEW => {
            let work_guard = state.ctx.active_work.enter();
            tasks.spawn(async move {
                let _work_guard = work_guard;
                let res = handle_session_new(&state, params).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::SESSION_LOAD | methods::SESSION_RESUME => {
            let work_guard = state.ctx.active_work.enter();
            tasks.spawn(async move {
                let _work_guard = work_guard;
                let res = handle_session_load_or_resume(&state, &method, params).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::SESSION_LIST => {
            let work_guard = state.ctx.active_work.enter();
            tasks.spawn(async move {
                let _work_guard = work_guard;
                let res = handle_session_list(&state, params).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::SESSION_FORK => {
            let work_guard = state.ctx.active_work.enter();
            tasks.spawn(async move {
                let _work_guard = work_guard;
                let res = handle_session_fork(&state, params).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::SESSION_DELETE => {
            tasks.spawn(async move {
                let res = handle_session_delete(&state, params).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::SESSION_CLOSE => {
            tasks.spawn(async move {
                let res = handle_session_close(&state, params).await;
                send_rpc_result(&state, req_id, res).await;
            });
        }
        methods::SESSION_CANCEL => {
            if let Some(p) = params
                && let Ok(cancel) = serde_json::from_value::<CancelNotification>(p)
                && let Some(handle) = state.sessions.read().await.get(&cancel.session_id).cloned()
            {
                let _ = handle.tx.send(SessionCommand::Cancel { req: cancel }).await;
            }
            send_rpc_result(&state, req_id, Ok(json!({}))).await;
        }
        methods::SESSION_SET_CONFIG_OPTION => {
            let parsed = parse_params::<SetConfigOptionRequest>(params);
            match parsed {
                Ok(parsed_req) => {
                    let sid = parsed_req.session_id.clone();
                    let maybe_handle = { state.sessions.read().await.get(&sid).cloned() };
                    if let Some(handle) = maybe_handle {
                        let (tx, rx) = oneshot::channel();
                        if handle
                            .tx
                            .send(SessionCommand::SetConfigOption {
                                req: parsed_req,
                                reply: tx,
                            })
                            .await
                            .is_ok()
                        {
                            tasks.spawn(async move {
                                let res = await_actor_reply(rx).await.and_then(|v| {
                                    serde_json::to_value(v).map_err(ProxySessionError::from)
                                });
                                send_rpc_result(&state, req_id, res).await;
                            });
                            return;
                        }
                    }
                    send_rpc_result(&state, req_id, Err(unknown_session_error(&sid))).await;
                }
                Err(err) => send_rpc_result(&state, req_id, Err(err)).await,
            }
        }
        methods::SESSION_SET_MODEL => {
            let parsed = parse_params::<SetSessionModelRequest>(params);
            match parsed {
                Ok(parsed_req) => {
                    let sid = parsed_req.session_id.clone();
                    let maybe_handle = { state.sessions.read().await.get(&sid).cloned() };
                    if let Some(handle) = maybe_handle {
                        let (tx, rx) = oneshot::channel();
                        if handle
                            .tx
                            .send(SessionCommand::SetModel {
                                req: parsed_req,
                                reply: tx,
                            })
                            .await
                            .is_ok()
                        {
                            tasks.spawn(async move {
                                let res = await_actor_reply(rx).await;
                                send_rpc_result(&state, req_id, res).await;
                            });
                            return;
                        }
                    }
                    send_rpc_result(&state, req_id, Err(unknown_session_error(&sid))).await;
                }
                Err(err) => send_rpc_result(&state, req_id, Err(err)).await,
            }
        }
        methods::SESSION_SET_MODE => {
            let parsed = parse_params::<SetSessionModeRequest>(params);
            match parsed {
                Ok(parsed_req) => {
                    let sid = parsed_req.session_id.clone();
                    let maybe_handle = { state.sessions.read().await.get(&sid).cloned() };
                    if let Some(handle) = maybe_handle {
                        let (tx, rx) = oneshot::channel();
                        if handle
                            .tx
                            .send(SessionCommand::SetMode {
                                req: parsed_req,
                                reply: tx,
                            })
                            .await
                            .is_ok()
                        {
                            tasks.spawn(async move {
                                let res = await_actor_reply(rx).await;
                                send_rpc_result(&state, req_id, res).await;
                            });
                            return;
                        }
                    }
                    send_rpc_result(&state, req_id, Err(unknown_session_error(&sid))).await;
                }
                Err(err) => send_rpc_result(&state, req_id, Err(err)).await,
            }
        }
        methods::SESSION_PROMPT => {
            let parsed = parse_params::<PromptRequest>(params);
            match parsed {
                Ok(parsed_req) => {
                    let sid = parsed_req.session_id.clone();
                    let maybe_handle = { state.sessions.read().await.get(&sid).cloned() };
                    if let Some(handle) = maybe_handle {
                        let (tx, rx) = oneshot::channel();
                        let turn_guard = state.ctx.active_work.enter();
                        let response_guard = state.ctx.active_work.enter();
                        if handle
                            .tx
                            .send(SessionCommand::Prompt {
                                client_req_id: req_id.clone(),
                                req: parsed_req,
                                reply: tx,
                                turn_guard,
                            })
                            .await
                            .is_ok()
                        {
                            tasks.spawn(async move {
                                let _response_guard = response_guard;
                                let res = await_actor_reply(rx).await.and_then(|v| {
                                    serde_json::to_value(v).map_err(ProxySessionError::from)
                                });
                                send_rpc_result(&state, req_id, res).await;
                            });
                            return;
                        }
                    }
                    send_rpc_result(&state, req_id, Err(unknown_session_error(&sid))).await;
                }
                Err(err) => send_rpc_result(&state, req_id, Err(err)).await,
            }
        }
        methods::MCP_MESSAGE => {
            let maybe_handle = if let Some(sid) = extract_session_id_hint(params.as_ref()) {
                state.sessions.read().await.get(&sid).cloned()
            } else {
                None
            };
            if let Some(handle) = maybe_handle {
                let (tx, rx) = oneshot::channel();
                if handle
                    .tx
                    .send(SessionCommand::McpMessage {
                        expects_reply: true,
                        params: params.unwrap_or_else(|| json!({})),
                        reply: Some(tx),
                    })
                    .await
                    .is_ok()
                {
                    tasks.spawn(async move {
                        let res = await_actor_reply(rx).await;
                        send_rpc_result(&state, req_id, res).await;
                    });
                    return;
                }
            }
            send_rpc_error(
                &state,
                req_id,
                JsonRpcError::new(METHOD_NOT_FOUND, "No active session for mcp/message"),
            )
            .await;
        }
        other if is_extension_or_editor_method(other) => {
            let maybe_handle = if let Some(sid) = extract_session_id_hint(params.as_ref()) {
                state.sessions.read().await.get(&sid).cloned()
            } else {
                None
            };
            if let Some(handle) = maybe_handle {
                let (tx, rx) = oneshot::channel();
                if handle
                    .tx
                    .send(SessionCommand::Extension {
                        method: method.clone(),
                        params,
                        reply: Some(tx),
                    })
                    .await
                    .is_ok()
                {
                    tasks.spawn(async move {
                        let res = await_actor_reply(rx).await;
                        send_rpc_result(&state, req_id, res).await;
                    });
                    return;
                }
            }
            send_rpc_error(
                &state,
                req_id,
                JsonRpcError::new(METHOD_NOT_FOUND, format!("Method not found: {other}")),
            )
            .await;
        }
        other => {
            send_rpc_error(
                &state,
                req_id,
                JsonRpcError::new(METHOD_NOT_FOUND, format!("Method not found: {other}")),
            )
            .await;
        }
    }
}

async fn handle_initialize(
    state: &Arc<ProxyState>,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    let req: InitializeRequest = parse_params(params)?;
    let resp = {
        let cfg = state.ctx.config.read().await;
        cfg.build_client_initialize_response(&req, None)
    };
    let negotiated = resp.generation();
    let payload = serde_json::to_value(resp).map_err(ProxySessionError::from)?;
    *state.client_init.write().await = Some(req);
    *state.negotiated_gen.write().await = Some(negotiated);
    Ok(payload)
}

async fn handle_authenticate(state: &Arc<ProxyState>) -> Result<Value, ProxySessionError> {
    let auth_count = refresh_auth_count(state).await?;
    if auth_count == 0 {
        let web_ui = state.ctx.bridge.web_ui_url();
        return Err(ProxySessionError::UpstreamRpc(auth_required_rpc_error(
            web_ui.as_deref(),
        )));
    }
    Ok(json!({}))
}

async fn handle_providers_list(state: &Arc<ProxyState>) -> Result<Value, ProxySessionError> {
    if effective_proxy_generation(state).await == AcpGeneration::Gen2 {
        Ok(json!({ "providers": [] }))
    } else {
        Err(ProxySessionError::Protocol(
            "Method not found: providers/list".to_owned(),
        ))
    }
}

async fn handle_providers_mutate(state: &Arc<ProxyState>) -> Result<Value, ProxySessionError> {
    if effective_proxy_generation(state).await == AcpGeneration::Gen2 {
        Ok(json!({}))
    } else {
        Err(ProxySessionError::Protocol(
            "Method not found: providers mutation requires Gen 2".to_owned(),
        ))
    }
}

struct SetupCleanupGuard<'a> {
    bridge: &'a DaemonBridge,
    session_lock_id: Option<String>,
    account_lease: Option<(String, AccountId)>,
    upstream_pid_session_id: Option<String>,
}

impl<'a> SetupCleanupGuard<'a> {
    fn new(bridge: &'a DaemonBridge) -> Self {
        Self {
            bridge,
            session_lock_id: None,
            account_lease: None,
            upstream_pid_session_id: None,
        }
    }

    fn track_session_lock(&mut self, session_id: impl Into<String>) {
        self.session_lock_id = Some(session_id.into());
    }

    fn track_account_lease(&mut self, lease_session_id: impl Into<String>, account_id: AccountId) {
        self.account_lease = Some((lease_session_id.into(), account_id));
    }

    fn clear_account_lease(&mut self) {
        self.account_lease = None;
    }

    fn track_upstream_pid(&mut self, session_id: impl Into<String>) {
        self.upstream_pid_session_id = Some(session_id.into());
    }

    fn clear_upstream_pid(&mut self) {
        self.upstream_pid_session_id = None;
    }

    fn disarm(&mut self) {
        self.session_lock_id = None;
        self.account_lease = None;
        self.upstream_pid_session_id = None;
    }

    async fn release_account_lease(&mut self) {
        if let Some((lease_sid, acc_id)) = self.account_lease.take() {
            let _ = self.bridge.release_account_lease(&lease_sid, &acc_id).await;
        }
    }

    async fn cleanup_all(mut self) {
        if let Some(pid_sid) = self.upstream_pid_session_id.take() {
            let _ = self
                .bridge
                .update_session_upstream_pid(&pid_sid, None)
                .await;
        }
        self.release_account_lease().await;
        if let Some(lock_sid) = self.session_lock_id.take() {
            let _ = self.bridge.release_session_lock(&lock_sid).await;
        }
    }
}

enum SetupAuthNext {
    UseLeased(Box<RoutingDecision>),
    RetryAcquire,
}

#[allow(clippy::too_many_arguments)]
async fn handle_setup_auth_failover(
    guard: &mut SetupCleanupGuard<'_>,
    bridge: &DaemonBridge,
    lease_id: &str,
    failed_account_id: &AccountId,
    requested_model: Option<&str>,
    classification: TurnOutcomeClassification,
    excluded: &[AccountId],
    detail: String,
    is_last_hop: bool,
) -> Result<SetupAuthNext, ProxySessionError> {
    match record_temp_auth_failover(
        bridge,
        lease_id,
        failed_account_id,
        requested_model,
        classification,
        excluded,
        detail,
    )
    .await
    {
        Ok((next_decision, _)) => {
            guard.track_account_lease(lease_id, next_decision.account.id.clone());
            Ok(SetupAuthNext::UseLeased(Box::new(next_decision)))
        }
        Err(err) => {
            if matches!(err, ProxySessionError::DaemonRejected { .. }) {
                guard.clear_account_lease();
            }
            if matches!(
                &err,
                ProxySessionError::DaemonRejected {
                    code: IpcErrorCode::AllAccountsUnauthenticated,
                    ..
                }
            ) {
                return Err(err);
            }
            if !is_last_hop
                && matches!(
                    &err,
                    ProxySessionError::DaemonRejected {
                        code: IpcErrorCode::AllAccountsCooledDown
                            | IpcErrorCode::NoEligibleAccount
                            | IpcErrorCode::NoEntitledAccount,
                        ..
                    }
                )
            {
                return Ok(SetupAuthNext::RetryAcquire);
            }
            Err(err)
        }
    }
}

async fn handle_session_new(
    state: &Arc<ProxyState>,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    let _gate = state.new_session_gate.lock().await;
    let req: NewSessionRequest = parse_params(params.clone())?;
    ensure_authenticated_accounts(state).await?;

    let client_init = effective_client_init(state).await;
    let expected_gen = *state.negotiated_gen.read().await;
    let model_hint = resolve_launch_model_hint(state).await;
    let max_hops = state
        .ctx
        .config
        .read()
        .await
        .settings
        .max_failovers_per_turn
        .max(1);

    let mut excluded: Vec<AccountId> = Vec::new();
    let temp_lease_id = format!("pending-{}", Uuid::new_v4());
    let cwd_buf =
        normalize_path_best_effort(Path::new(&req.cwd)).unwrap_or_else(|_| PathBuf::from(&req.cwd));

    let mut guard = SetupCleanupGuard::new(&state.ctx.bridge);
    let mut live_up: Option<LiveUpstream> = None;

    let res: Result<Value, ProxySessionError> = async {
        let mut pre_leased: Option<RoutingDecision> = None;
        let mut saw_auth_failure = false;

        for hop in 0..=max_hops {
            let is_last_hop = hop == max_hops;
            let decision = match pre_leased.take() {
                Some(dec) => dec,
                None => {
                    state
                        .ctx
                        .bridge
                        .acquire_account_lease(
                            &temp_lease_id,
                            model_hint.as_deref(),
                            None,
                            &excluded,
                            true,
                        )
                        .await?
                }
            };
            let account = decision.account;
            guard.track_account_lease(&temp_lease_id, account.id.clone());

            let (settings, runtime_proxy) = {
                let cfg = state.ctx.config.read().await;
                (cfg.settings.clone(), cfg.runtime_proxy.clone())
            };
            let agy_bin = state.ctx.resolve_agy_binary().await?;

            let up = match LiveUpstream::spawn_and_init_expected(
                &agy_bin,
                &state.ctx.launch_args,
                &settings,
                &runtime_proxy,
                state.ctx.bridge.data_dir(),
                &account,
                &cwd_buf,
                &client_init,
                &state.ctx.downstream,
                expected_gen,
            )
            .await
            {
                Ok(up) => up,
                Err(UpstreamSpawnFailure::AuthRejected {
                    classification,
                    detail,
                }) => {
                    saw_auth_failure = true;
                    excluded.push(account.id.clone());
                    match handle_setup_auth_failover(
                        &mut guard,
                        &state.ctx.bridge,
                        &temp_lease_id,
                        &account.id,
                        model_hint.as_deref(),
                        classification,
                        &excluded,
                        detail,
                        is_last_hop,
                    )
                    .await?
                    {
                        SetupAuthNext::UseLeased(dec) => {
                            pre_leased = Some(*dec);
                            continue;
                        }
                        SetupAuthNext::RetryAcquire => continue,
                    }
                }
                Err(UpstreamSpawnFailure::Fatal(err)) => return Err(err),
            };
            live_up = Some(up);

            let new_params = serde_json::to_value(&req)?;
            let setup_val = match live_up
                .as_mut()
                .ok_or_else(|| ProxySessionError::Protocol("upstream missing".to_owned()))?
                .send_internal_rpc(
                    methods::SESSION_NEW,
                    Some(new_params),
                    SETUP_RPC_TIMEOUT,
                    &state.ctx.downstream,
                    false,
                )
                .await
            {
                Ok(val) => val,
                Err(err) => {
                    let auth_cls = match &err {
                        ProxySessionError::UpstreamRpc(rpc) => {
                            classify_rpc_error(i64::from(rpc.code), &rpc.message, rpc.data.as_ref())
                        }
                        _ => None,
                    };
                    if let Some(up_done) = live_up.take() {
                        up_done.shutdown().await;
                    }
                    if let Some(cls) = auth_cls {
                        saw_auth_failure = true;
                        excluded.push(account.id.clone());
                        match handle_setup_auth_failover(
                            &mut guard,
                            &state.ctx.bridge,
                            &temp_lease_id,
                            &account.id,
                            model_hint.as_deref(),
                            cls,
                            &excluded,
                            err.to_string(),
                            is_last_hop,
                        )
                        .await?
                        {
                            SetupAuthNext::UseLeased(dec) => {
                                pre_leased = Some(*dec);
                                continue;
                            }
                            SetupAuthNext::RetryAcquire => continue,
                        }
                    }
                    return Err(err);
                }
            };

            let mut setup: SessionSetupResponse = serde_json::from_value(setup_val)?;
            let native_id = setup.session_id.clone().ok_or_else(|| {
                ProxySessionError::Protocol("upstream session/new omitted sessionId".to_owned())
            })?;
            if !is_valid_uuid_v4(&native_id) {
                return Err(ProxySessionError::Protocol(format!(
                    "upstream session/new returned non-UUID v4 sessionId '{native_id}'"
                )));
            }

            // Acquire permanent session lock + session-scoped lease, then drop temp lease.
            let _ = state
                .ctx
                .bridge
                .acquire_session_lock(&native_id, model_hint.as_deref(), std::process::id())
                .await?;
            guard.track_session_lock(&native_id);
            guard.release_account_lease().await;

            let leased = state
                .ctx
                .bridge
                .acquire_account_lease(
                    &native_id,
                    model_hint.as_deref(),
                    Some(&account.id),
                    &[],
                    true,
                )
                .await?;
            guard.track_account_lease(&native_id, leased.account.id.clone());

            let up_pid = live_up
                .as_ref()
                .map(LiveUpstream::pid)
                .ok_or_else(|| ProxySessionError::Protocol("upstream missing".to_owned()))?;
            state
                .ctx
                .bridge
                .update_session_upstream_pid(&native_id, Some(up_pid))
                .await?;
            guard.track_upstream_pid(&native_id);

            let (spawned_at, effective_log_file) = live_up
                .as_ref()
                .map(|u| (u.spawned_at, u.effective_log_file.clone()))
                .unwrap_or_else(|| (std::time::SystemTime::now(), None));
            let _ = wait_for_account_mcp_ready_with_log(
                &account.gemini_home,
                settings.t3_profile_dir.as_deref(),
                effective_log_file.as_deref(),
                spawned_at,
                DEFAULT_MCP_READY_TIMEOUT,
            )
            .await;

            let target_gen = {
                let up_ref = live_up
                    .as_mut()
                    .ok_or_else(|| ProxySessionError::Protocol("upstream missing".to_owned()))?;
                up_ref.record_setup_response(&setup);
                up_ref.generation
            };

            let additional_directories = req
                .additional_directories
                .unwrap_or_default()
                .into_iter()
                .map(|p| {
                    normalize_path_best_effort(Path::new(&p)).unwrap_or_else(|_| PathBuf::from(p))
                })
                .collect();

            let mut metadata = SessionMetadata {
                session_id: native_id.clone(),
                active_account_id: leased.account.id,
                cwd: cwd_buf,
                additional_directories,
                mcp_servers: req.mcp_servers,
                session_meta: req.meta,
                extra: req.extra,
                selected_model: None,
                routing_model: None,
                model_explicitly_set: false,
                selected_thought_level: None,
                selected_mode: None,
                selected_options: Map::new(),
                base_options: setup.config_options.clone().unwrap_or_default(),
                last_turn_at: None,
            };
            metadata.seed_from_setup_response(&setup);

            if let Some(hint) = model_hint.as_deref() {
                let cfg = state.ctx.config.read().await;
                if let Ok(resolved) = cfg.resolve_model_selection(hint, &metadata.base_options) {
                    let model_changed =
                        metadata.selected_model.as_deref() != Some(&resolved.display_model);
                    metadata.selected_model = Some(resolved.display_model);
                    metadata.routing_model = resolved.routing_model;
                    metadata.model_explicitly_set = true;
                    if let Some(tl) = resolved.inferred_thought_level {
                        metadata.selected_thought_level = Some(tl);
                    } else if model_changed {
                        metadata.selected_thought_level =
                            resolved.thought_level_descriptor.and_then(|desc| {
                                desc.current_value
                                    .or_else(|| desc.options.first().map(|c| c.value.clone()))
                            });
                    }
                }
            }

            {
                let cfg = state.ctx.config.read().await;
                let rewritten = cfg.build_rewritten_config_options(
                    &metadata.base_options,
                    metadata.selected_model.as_deref(),
                    metadata.selected_thought_level.as_deref(),
                    metadata.selected_mode.as_deref(),
                    &metadata.selected_options,
                    target_gen,
                );
                setup.config_options = Some(rewritten);
            }

            let resp_val = serde_json::to_value(&setup)?;
            let _ = state
                .ctx
                .bridge
                .save_session_state(metadata.to_persisted_state())
                .await;

            let final_up = live_up.take();
            let actor_gen = expected_gen.unwrap_or(target_gen);
            guard.disarm();
            let (handle, join) = spawn_session_actor_with_generation(
                state.ctx.clone(),
                metadata,
                client_init,
                actor_gen,
                final_up,
                true,
                true,
            );
            state
                .sessions
                .write()
                .await
                .insert(native_id.clone(), handle.clone());
            state.session_joins.lock().await.insert(native_id, join);
            let _ = handle.tx.try_send(SessionCommand::RecycleIfStaleProxy {
                reason: "post_register_proxy_check".to_owned(),
            });

            return Ok(resp_val);
        }

        if saw_auth_failure && refresh_auth_count(state).await.is_ok_and(|c| c == 0) {
            return Err(ProxySessionError::DaemonRejected {
                code: IpcErrorCode::AllAccountsUnauthenticated,
                message: "All accounts are unauthenticated".to_owned(),
                reset_at: None,
            });
        }

        Err(ProxySessionError::Protocol(
            "exhausted accounts while starting session/new".to_owned(),
        ))
    }
    .await;

    if res.is_err() {
        if let Some(up) = live_up.take() {
            up.shutdown().await;
        }
        guard.cleanup_all().await;
    }
    res
}

async fn handle_session_load_or_resume(
    state: &Arc<ProxyState>,
    method: &str,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    ensure_authenticated_accounts(state).await?;
    let raw_params = params.ok_or_else(|| {
        ProxySessionError::UpstreamRpc(JsonRpcError::new(
            agy_proxy_acp_protocol::INVALID_PARAMS,
            "missing session parameters",
        ))
    })?;

    let session_id = raw_params
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ProxySessionError::UpstreamRpc(JsonRpcError::new(
                agy_proxy_acp_protocol::INVALID_PARAMS,
                "missing parameter 'sessionId'",
            ))
        })?
        .to_owned();

    if !is_valid_uuid_v4(&session_id) {
        return Err(ProxySessionError::UpstreamRpc(JsonRpcError::new(
            agy_proxy_acp_protocol::INVALID_PARAMS,
            format!("sessionId '{session_id}' must be a valid UUID v4"),
        )));
    }

    if let Some(existing_handle) = state.sessions.read().await.get(&session_id).cloned() {
        let (tx, rx) = oneshot::channel();
        existing_handle
            .tx
            .send(SessionCommand::LoadOrResume {
                method: method.to_owned(),
                params: raw_params,
                reply: tx,
            })
            .await
            .map_err(|_| ProxySessionError::Protocol("session actor closed".to_owned()))?;
        let setup = await_actor_reply(rx).await?;
        return serde_json::to_value(setup).map_err(ProxySessionError::from);
    }

    let (setup_res, spawned_handle, spawned_join) =
        bootstrap_session_load_or_resume(state, method, &session_id, &raw_params).await?;
    let serialized = serde_json::to_value(&setup_res).map_err(ProxySessionError::from);
    match serialized {
        Ok(val) => {
            state
                .sessions
                .write()
                .await
                .insert(session_id.clone(), spawned_handle.clone());
            state
                .session_joins
                .lock()
                .await
                .insert(session_id, spawned_join);
            let _ = spawned_handle
                .tx
                .try_send(SessionCommand::RecycleIfStaleProxy {
                    reason: "post_register_proxy_check".to_owned(),
                });
            Ok(val)
        }
        Err(err) => {
            let (tx, rx) = oneshot::channel();
            if spawned_handle
                .tx
                .send(SessionCommand::ShutdownAndRelease { reply: tx })
                .await
                .is_ok()
            {
                let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, rx).await;
            }
            let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, spawned_join).await;
            Err(err)
        }
    }
}

async fn bootstrap_session_load_or_resume(
    state: &Arc<ProxyState>,
    method: &str,
    session_id: &str,
    raw_params: &Value,
) -> Result<(SessionSetupResponse, SessionActorHandle, JoinHandle<()>), ProxySessionError> {
    let mut guard = SetupCleanupGuard::new(&state.ctx.bridge);
    let mut live_up: Option<LiveUpstream> = None;

    let res: Result<(SessionSetupResponse, SessionActorHandle, JoinHandle<()>), ProxySessionError> =
        async {
            let persisted = state
                .ctx
                .bridge
                .acquire_session_lock(session_id, None, std::process::id())
                .await?;
            guard.track_session_lock(session_id);

            let (cwd_str, add_dirs_opt, mcp_opt, meta_opt, extra_map) =
                if method == methods::SESSION_LOAD {
                    let req: LoadSessionRequest = serde_json::from_value(raw_params.clone())?;
                    (
                        req.cwd,
                        req.additional_directories,
                        req.mcp_servers,
                        req.meta,
                        req.extra,
                    )
                } else {
                    let req: ResumeSessionRequest = serde_json::from_value(raw_params.clone())?;
                    (
                        req.cwd,
                        req.additional_directories,
                        req.mcp_servers,
                        req.meta,
                        req.extra,
                    )
                };

            let cwd_buf = normalize_path_best_effort(Path::new(&cwd_str))
                .unwrap_or_else(|_| PathBuf::from(&cwd_str));
            let add_dirs_bufs = add_dirs_opt.map(|dirs| {
                dirs.into_iter()
                    .map(|d| {
                        normalize_path_best_effort(Path::new(&d))
                            .unwrap_or_else(|_| PathBuf::from(d))
                    })
                    .collect()
            });

            let preferred_acc = persisted.as_ref().map(|p| p.active_account_id.clone());
            let routing_model_hint = {
                let cfg = state.ctx.config.read().await;
                persisted
                    .as_ref()
                    .and_then(|p| p.selected_model.as_deref())
                    .and_then(|m| cfg.resolve_model_selection(m, &[]).ok())
                    .and_then(|r| r.routing_model)
            };

            let client_init = effective_client_init(state).await;
            let expected_gen = *state.negotiated_gen.read().await;
            let max_hops = state
                .ctx
                .config
                .read()
                .await
                .settings
                .max_failovers_per_turn
                .max(1);
            let mut excluded: Vec<AccountId> = Vec::new();
            let mut active_account = preferred_acc;
            let mut pre_leased: Option<RoutingDecision> = None;
            let mut saw_auth_failure = false;

            for hop in 0..=max_hops {
                let is_last_hop = hop == max_hops;
                let decision = match pre_leased.take() {
                    Some(dec) => dec,
                    None => {
                        state
                            .ctx
                            .bridge
                            .acquire_account_lease(
                                session_id,
                                routing_model_hint.as_deref(),
                                active_account.as_ref(),
                                &excluded,
                                true,
                            )
                            .await?
                    }
                };

                let account = decision.account;
                guard.track_account_lease(session_id, account.id.clone());

                let (settings, runtime_proxy) = {
                    let cfg = state.ctx.config.read().await;
                    (cfg.settings.clone(), cfg.runtime_proxy.clone())
                };
                let agy_bin = state.ctx.resolve_agy_binary().await?;

                let up = match LiveUpstream::spawn_and_init_expected(
                    &agy_bin,
                    &state.ctx.launch_args,
                    &settings,
                    &runtime_proxy,
                    state.ctx.bridge.data_dir(),
                    &account,
                    &cwd_buf,
                    &client_init,
                    &state.ctx.downstream,
                    expected_gen,
                )
                .await
                {
                    Ok(up) => up,
                    Err(UpstreamSpawnFailure::AuthRejected {
                        classification,
                        detail,
                    }) => {
                        saw_auth_failure = true;
                        excluded.push(account.id.clone());
                        active_account = None;
                        match handle_setup_auth_failover(
                            &mut guard,
                            &state.ctx.bridge,
                            session_id,
                            &account.id,
                            routing_model_hint.as_deref(),
                            classification,
                            &excluded,
                            detail,
                            is_last_hop,
                        )
                        .await?
                        {
                            SetupAuthNext::UseLeased(dec) => {
                                pre_leased = Some(*dec);
                                continue;
                            }
                            SetupAuthNext::RetryAcquire => continue,
                        }
                    }
                    Err(UpstreamSpawnFailure::Fatal(err)) => return Err(err),
                };
                let up_pid = up.pid();
                let spawned_at = up.spawned_at;
                live_up = Some(up);

                state
                    .ctx
                    .bridge
                    .update_session_upstream_pid(session_id, Some(up_pid))
                    .await?;
                guard.track_upstream_pid(session_id);

                let res_val = match live_up
                    .as_mut()
                    .ok_or_else(|| ProxySessionError::Protocol("upstream missing".to_owned()))?
                    .send_internal_rpc_with_inactivity_timeout(
                        method,
                        Some(raw_params.clone()),
                        SETUP_RPC_TIMEOUT,
                        &state.ctx.downstream,
                        false, // Client-initiated `session/load`/`session/resume`: allow replay frames!
                    )
                    .await
                {
                    Ok(val) => val,
                    Err(err) => {
                        let auth_cls = match &err {
                            ProxySessionError::UpstreamRpc(rpc) => classify_rpc_error(
                                i64::from(rpc.code),
                                &rpc.message,
                                rpc.data.as_ref(),
                            ),
                            _ => None,
                        };
                        if let Some(up_done) = live_up.take() {
                            up_done.shutdown().await;
                        }
                        let _ = state
                            .ctx
                            .bridge
                            .update_session_upstream_pid(session_id, None)
                            .await;
                        guard.clear_upstream_pid();
                        if let Some(cls) = auth_cls {
                            saw_auth_failure = true;
                            excluded.push(account.id.clone());
                            active_account = None;
                            match handle_setup_auth_failover(
                                &mut guard,
                                &state.ctx.bridge,
                                session_id,
                                &account.id,
                                routing_model_hint.as_deref(),
                                cls,
                                &excluded,
                                err.to_string(),
                                is_last_hop,
                            )
                            .await?
                            {
                                SetupAuthNext::UseLeased(dec) => {
                                    pre_leased = Some(*dec);
                                    continue;
                                }
                                SetupAuthNext::RetryAcquire => continue,
                            }
                        }
                        return Err(err);
                    }
                };

                let effective_log_file =
                    live_up.as_ref().and_then(|u| u.effective_log_file.clone());
                let _ = wait_for_account_mcp_ready_with_log(
                    &account.gemini_home,
                    settings.t3_profile_dir.as_deref(),
                    effective_log_file.as_deref(),
                    spawned_at,
                    DEFAULT_MCP_READY_TIMEOUT,
                )
                .await;

                let mut setup: SessionSetupResponse = serde_json::from_value(res_val)?;
                let target_gen = {
                    let up_ref = live_up.as_mut().ok_or_else(|| {
                        ProxySessionError::Protocol("upstream missing".to_owned())
                    })?;
                    up_ref.record_setup_response(&setup);
                    up_ref.generation
                };

                let mut metadata = if let Some(ref p) = persisted {
                    let cfg = state.ctx.config.read().await;
                    let mut m = SessionMetadata::from_persisted(
                        p,
                        &cfg,
                        mcp_opt,
                        add_dirs_bufs,
                        meta_opt,
                        extra_map,
                    );
                    m.active_account_id = account.id.clone();
                    m.cwd = cwd_buf;
                    m
                } else {
                    SessionMetadata {
                        session_id: session_id.to_owned(),
                        active_account_id: account.id.clone(),
                        cwd: cwd_buf,
                        additional_directories: add_dirs_bufs.unwrap_or_default(),
                        mcp_servers: mcp_opt.unwrap_or_default(),
                        session_meta: meta_opt,
                        extra: extra_map,
                        selected_model: None,
                        routing_model: None,
                        model_explicitly_set: false,
                        selected_thought_level: None,
                        selected_mode: None,
                        selected_options: Map::new(),
                        base_options: setup.config_options.clone().unwrap_or_default(),
                        last_turn_at: None,
                    }
                };
                metadata.seed_from_setup_response(&setup);

                {
                    let cfg = state.ctx.config.read().await;
                    let rewritten = cfg.build_rewritten_config_options(
                        &metadata.base_options,
                        metadata.selected_model.as_deref(),
                        metadata.selected_thought_level.as_deref(),
                        metadata.selected_mode.as_deref(),
                        &metadata.selected_options,
                        target_gen,
                    );
                    setup.config_options = Some(rewritten);
                }

                let _ = state
                    .ctx
                    .bridge
                    .save_session_state(metadata.to_persisted_state())
                    .await;

                let final_up = live_up.take();
                let actor_gen = expected_gen.unwrap_or(target_gen);
                guard.disarm();
                let (handle, join) = spawn_session_actor_with_generation(
                    state.ctx.clone(),
                    metadata,
                    client_init,
                    actor_gen,
                    final_up,
                    true,
                    true,
                );
                return Ok((setup, handle, join));
            }

            if saw_auth_failure && refresh_auth_count(state).await.is_ok_and(|c| c == 0) {
                return Err(ProxySessionError::DaemonRejected {
                    code: IpcErrorCode::AllAccountsUnauthenticated,
                    message: "All accounts are unauthenticated".to_owned(),
                    reset_at: None,
                });
            }

            Err(ProxySessionError::Protocol(format!(
                "exhausted accounts trying to {method} session '{session_id}'"
            )))
        }
        .await;

    if res.is_err() {
        if let Some(up) = live_up.take() {
            up.shutdown().await;
        }
        guard.cleanup_all().await;
    }
    res
}

async fn handle_session_list(
    state: &Arc<ProxyState>,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    let req: ListSessionsRequest = if let Some(p) = params {
        serde_json::from_value(p)?
    } else {
        ListSessionsRequest::default()
    };

    ensure_authenticated_accounts(state).await?;

    let list_lease_id = format!("list-{}", Uuid::new_v4());
    let max_hops = state
        .ctx
        .config
        .read()
        .await
        .settings
        .max_failovers_per_turn
        .max(1);
    let mut excluded: Vec<AccountId> = Vec::new();
    let client_init = effective_client_init(state).await;
    let expected_gen = *state.negotiated_gen.read().await;
    let fallback_cwd = req
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| state.ctx.bridge.data_dir().to_path_buf());

    let mut guard = SetupCleanupGuard::new(&state.ctx.bridge);
    let mut live_up: Option<LiveUpstream> = None;

    let res: Result<ListSessionsResponse, ProxySessionError> = async {
        let mut pre_leased: Option<RoutingDecision> = None;
        let mut saw_auth_failure = false;

        for hop in 0..=max_hops {
            let is_last_hop = hop == max_hops;
            let decision = match pre_leased.take() {
                Some(dec) => dec,
                None => {
                    state
                        .ctx
                        .bridge
                        .acquire_account_lease(&list_lease_id, None, None, &excluded, true)
                        .await?
                }
            };
            let account = decision.account;
            guard.track_account_lease(&list_lease_id, account.id.clone());

            let (settings, runtime_proxy) = {
                let cfg = state.ctx.config.read().await;
                (cfg.settings.clone(), cfg.runtime_proxy.clone())
            };
            let agy_bin = state.ctx.resolve_agy_binary().await?;

            let up = match LiveUpstream::spawn_and_init_expected(
                &agy_bin,
                &state.ctx.launch_args,
                &settings,
                &runtime_proxy,
                state.ctx.bridge.data_dir(),
                &account,
                &fallback_cwd,
                &client_init,
                &state.ctx.downstream,
                expected_gen,
            )
            .await
            {
                Ok(up) => up,
                Err(UpstreamSpawnFailure::AuthRejected {
                    classification,
                    detail,
                }) => {
                    saw_auth_failure = true;
                    excluded.push(account.id.clone());
                    match handle_setup_auth_failover(
                        &mut guard,
                        &state.ctx.bridge,
                        &list_lease_id,
                        &account.id,
                        None,
                        classification,
                        &excluded,
                        detail,
                        is_last_hop,
                    )
                    .await?
                    {
                        SetupAuthNext::UseLeased(dec) => {
                            pre_leased = Some(*dec);
                            continue;
                        }
                        SetupAuthNext::RetryAcquire => continue,
                    }
                }
                Err(UpstreamSpawnFailure::Fatal(err)) => return Err(err),
            };
            live_up = Some(up);

            let list_params = serde_json::to_value(&req)?;
            let rpc_res = live_up
                .as_mut()
                .ok_or_else(|| ProxySessionError::Protocol("upstream missing".to_owned()))?
                .send_internal_rpc(
                    methods::SESSION_LIST,
                    Some(list_params),
                    SETUP_RPC_TIMEOUT,
                    &state.ctx.downstream,
                    true,
                )
                .await;
            if let Some(up_done) = live_up.take() {
                up_done.shutdown().await;
            }

            match rpc_res {
                Ok(val) => {
                    guard.release_account_lease().await;
                    let parsed: ListSessionsResponse = serde_json::from_value(val)?;
                    return Ok(parsed);
                }
                Err(err) => {
                    let auth_cls = match &err {
                        ProxySessionError::UpstreamRpc(rpc) => {
                            classify_rpc_error(i64::from(rpc.code), &rpc.message, rpc.data.as_ref())
                        }
                        _ => None,
                    };
                    if let Some(cls) = auth_cls {
                        saw_auth_failure = true;
                        excluded.push(account.id.clone());
                        match handle_setup_auth_failover(
                            &mut guard,
                            &state.ctx.bridge,
                            &list_lease_id,
                            &account.id,
                            None,
                            cls,
                            &excluded,
                            err.to_string(),
                            is_last_hop,
                        )
                        .await?
                        {
                            SetupAuthNext::UseLeased(dec) => {
                                pre_leased = Some(*dec);
                                continue;
                            }
                            SetupAuthNext::RetryAcquire => continue,
                        }
                    }
                    return Err(err);
                }
            }
        }

        if saw_auth_failure && refresh_auth_count(state).await.is_ok_and(|c| c == 0) {
            return Err(ProxySessionError::DaemonRejected {
                code: IpcErrorCode::AllAccountsUnauthenticated,
                message: "All accounts are unauthenticated".to_owned(),
                reset_at: None,
            });
        }

        Err(ProxySessionError::Protocol(
            "exhausted accounts running session/list".to_owned(),
        ))
    }
    .await;

    if let Some(up) = live_up.take() {
        up.shutdown().await;
    }
    guard.cleanup_all().await;

    let resp = res?;

    // Prune externally deleted sessions whose `<shared_root>/conversations/<id>.db` vanished.
    // Skip pruning whenever `read_dir` encounters a non-`NotFound` I/O / permission error.
    let canonical_shared_root = state
        .ctx
        .config
        .read()
        .await
        .settings
        .canonical_shared_root
        .clone();
    if let Some(existing_ids) = collect_existing_conversation_ids(&canonical_shared_root).await {
        let _ = state.ctx.bridge.prune_missing_sessions(existing_ids).await;
    }

    serde_json::to_value(resp).map_err(ProxySessionError::from)
}

async fn handle_session_fork(
    state: &Arc<ProxyState>,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    let req: ForkSessionRequest = parse_params(params)?;
    if !is_valid_uuid_v4(&req.session_id) {
        return Err(unknown_session_error(&req.session_id));
    }
    ensure_authenticated_accounts(state).await?;

    let source_handle = if let Some(h) = state.sessions.read().await.get(&req.session_id).cloned() {
        h
    } else {
        let resume_json = json!({
            "sessionId": req.session_id,
            "cwd": req.cwd,
            "additionalDirectories": req.additional_directories,
            "mcpServers": req.mcp_servers,
            "_meta": req.meta,
        });
        let (_, h, join) = bootstrap_session_load_or_resume(
            state,
            methods::SESSION_RESUME,
            &req.session_id,
            &resume_json,
        )
        .await?;
        state
            .sessions
            .write()
            .await
            .insert(req.session_id.clone(), h.clone());
        state
            .session_joins
            .lock()
            .await
            .insert(req.session_id.clone(), join);
        let _ = h.tx.try_send(SessionCommand::RecycleIfStaleProxy {
            reason: "post_register_proxy_check".to_owned(),
        });
        h
    };

    let (tx, rx) = oneshot::channel();
    source_handle
        .tx
        .send(SessionCommand::Fork { req, reply: tx })
        .await
        .map_err(|_| ProxySessionError::Protocol("source session actor closed".to_owned()))?;
    let forked = await_actor_reply(rx).await?;

    let mut guard = SetupCleanupGuard::new(&state.ctx.bridge);
    let res: Result<Value, ProxySessionError> = async {
        // Acquire independent lock + lease for the newly forked session (with `upstream: None`
        // until its first prompt, keeping strict 1:1 process & DB isolation).
        state
            .ctx
            .bridge
            .acquire_session_lock(
                &forked.forked_session_id,
                forked.metadata.routing_model.as_deref(),
                std::process::id(),
            )
            .await?;
        guard.track_session_lock(&forked.forked_session_id);

        state
            .ctx
            .bridge
            .acquire_account_lease(
                &forked.forked_session_id,
                forked.metadata.routing_model.as_deref(),
                Some(&forked.owner_account_id),
                &[],
                true,
            )
            .await?;
        guard.track_account_lease(&forked.forked_session_id, forked.owner_account_id.clone());

        let resp_val = serde_json::to_value(&forked.response)?;
        let _ = state
            .ctx
            .bridge
            .save_session_state(forked.metadata.to_persisted_state())
            .await;

        let forked_id = forked.forked_session_id.clone();
        guard.disarm();
        let (forked_handle, join) = spawn_session_actor_with_generation(
            state.ctx.clone(),
            forked.metadata,
            forked.client_init,
            forked.negotiated_generation,
            None,
            true,
            true,
        );
        state
            .sessions
            .write()
            .await
            .insert(forked_id.clone(), forked_handle);
        state.session_joins.lock().await.insert(forked_id, join);

        Ok(resp_val)
    }
    .await;

    if res.is_err() {
        guard.cleanup_all().await;
    }
    res
}

async fn handle_session_delete(
    state: &Arc<ProxyState>,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    let req: DeleteSessionRequest = parse_params(params)?;
    if !is_valid_uuid_v4(&req.session_id) {
        return Err(unknown_session_error(&req.session_id));
    }

    let existing = state.sessions.write().await.remove(&req.session_id);
    if let Some(handle) = existing {
        let (tx, rx) = oneshot::channel();
        if handle
            .tx
            .send(SessionCommand::ShutdownAndRelease { reply: tx })
            .await
            .is_ok()
        {
            let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, rx).await;
        }
    }
    let join = state.session_joins.lock().await.remove(&req.session_id);
    if let Some(j) = join {
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, j).await;
    }

    let shared_root = state
        .ctx
        .config
        .read()
        .await
        .settings
        .canonical_shared_root
        .clone();
    remove_shared_session_artifacts_blocking(shared_root, req.session_id.clone()).await?;
    state.ctx.bridge.delete_session(&req.session_id).await?;

    serde_json::to_value(EmptyMetaResponse::default()).map_err(ProxySessionError::from)
}

async fn handle_session_close(
    state: &Arc<ProxyState>,
    params: Option<Value>,
) -> Result<Value, ProxySessionError> {
    let req: CloseSessionRequest = parse_params(params)?;
    let existing = state.sessions.write().await.remove(&req.session_id);
    let join = state.session_joins.lock().await.remove(&req.session_id);
    if let Some(handle) = existing {
        let (tx, rx) = oneshot::channel();
        if handle
            .tx
            .send(SessionCommand::Close { reply: tx })
            .await
            .is_ok()
        {
            let res = await_actor_reply(rx).await;
            if let Some(j) = join {
                let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, j).await;
            }
            return res;
        }
    }
    if let Some(j) = join {
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, j).await;
    }
    serde_json::to_value(EmptyMetaResponse::default()).map_err(ProxySessionError::from)
}

async fn ensure_authenticated_accounts(state: &Arc<ProxyState>) -> Result<(), ProxySessionError> {
    let cached_count = state.ctx.config.read().await.authenticated_accounts;
    if cached_count > 0 {
        return Ok(());
    }
    let fresh_count = refresh_auth_count(state).await?;
    if fresh_count == 0 {
        let web_ui = state.ctx.bridge.web_ui_url();
        return Err(ProxySessionError::UpstreamRpc(auth_required_rpc_error(
            web_ui.as_deref(),
        )));
    }
    Ok(())
}

async fn refresh_auth_count(state: &Arc<ProxyState>) -> Result<usize, ProxySessionError> {
    let agy_path = state
        .ctx
        .config
        .read()
        .await
        .settings
        .agy_binary_path
        .clone();
    let snap = state.ctx.bridge.get_cached_initialize(agy_path).await?;
    {
        let mut cfg = state.ctx.config.write().await;
        cfg.authenticated_accounts = snap.authenticated_accounts;
        if snap.initialize_json.is_some() {
            cfg.cached_initialize_json = snap.initialize_json;
        }
        if snap.agy_version.is_some() {
            cfg.agy_version = snap.agy_version;
        }
    }
    Ok(snap.authenticated_accounts)
}

async fn effective_client_init(state: &Arc<ProxyState>) -> InitializeRequest {
    if let Some(req) = state.client_init.read().await.as_ref() {
        return req.clone();
    }
    InitializeRequest {
        protocol_version: 1,
        client_info: None,
        client_capabilities: None,
        info: None,
        capabilities: None,
        meta: None,
        extra: Map::new(),
    }
}

async fn effective_proxy_generation(state: &Arc<ProxyState>) -> AcpGeneration {
    if let Some(negotiated) = *state.negotiated_gen.read().await {
        return negotiated;
    }
    if let Some(val) = state
        .ctx
        .config
        .read()
        .await
        .cached_initialize_json
        .as_ref()
    {
        return detect_generation(val);
    }
    if let Some(req) = state.client_init.read().await.as_ref() {
        return synthesized_client_generation(req);
    }
    AcpGeneration::Gen1
}

async fn resolve_launch_model_hint(state: &Arc<ProxyState>) -> Option<String> {
    let raw = state.ctx.launch_args.model.clone()?;
    let cfg = state.ctx.config.read().await;
    cfg.resolve_model_selection(&raw, &[])
        .ok()
        .and_then(|res| res.routing_model)
}

#[allow(clippy::too_many_arguments)]
async fn record_temp_auth_failover(
    bridge: &DaemonBridge,
    session_id: &str,
    failed_account_id: &AccountId,
    requested_model: Option<&str>,
    classification: TurnOutcomeClassification,
    excluded: &[AccountId],
    detail: String,
) -> Result<(RoutingDecision, i64), ProxySessionError> {
    let (reason, scope, cooldown_reason, mark_auth) = match classification {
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

    bridge
        .failover_lease(FailoverLeaseParams {
            session_id: session_id.to_owned(),
            failed_account_id: failed_account_id.clone(),
            requested_model: requested_model.map(str::to_owned),
            reason,
            cooldown_scope: scope,
            cooldown_reason,
            reset_at: None,
            mark_auth_status: mark_auth,
            excluded_accounts: excluded.to_vec(),
            detail: Some(detail),
        })
        .await
}

fn is_symlink_or_junction(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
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

async fn collect_existing_conversation_ids(shared_root: &Path) -> Option<Vec<String>> {
    let root = shared_root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if is_symlink_or_junction(&root) {
            tracing::warn!(
                path = %root.display(),
                "skipping session pruning: canonical_shared_root is a symlink or NTFS junction"
            );
            return None;
        }
        let conv_dir = root.join("conversations");
        if is_symlink_or_junction(&conv_dir) {
            tracing::warn!(
                path = %conv_dir.display(),
                "skipping session pruning: conversations directory is a symlink or NTFS junction"
            );
            return None;
        }
        match std::fs::read_dir(&conv_dir) {
            Ok(entries) => {
                let mut ids = Vec::new();
                for entry_res in entries {
                    let Ok(entry) = entry_res else {
                        tracing::warn!(
                            path = %conv_dir.display(),
                            "skipping session pruning after partial read_dir failure"
                        );
                        return None;
                    };
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("db") {
                        continue;
                    }
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                        && is_valid_uuid_v4(stem)
                    {
                        ids.push(stem.to_owned());
                    }
                }
                Some(ids)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
            Err(err) => {
                tracing::warn!(
                    path = %conv_dir.display(),
                    error = %err,
                    "skipping session pruning after conversations read_dir failure"
                );
                None
            }
        }
    })
    .await
    .ok()
    .flatten()
}

fn ensure_real_dir_if_exists(dir: &Path) -> Result<bool, ProxySessionError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_junction(dir) || !meta.file_type().is_dir() {
                return Err(ProxySessionError::Protocol(format!(
                    "refusing to traverse symlink/junction or non-directory '{}'",
                    dir.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn remove_real_file_if_exists(file: &Path) -> Result<(), ProxySessionError> {
    match std::fs::symlink_metadata(file) {
        Ok(meta) => {
            if is_symlink_or_junction(file) || !meta.file_type().is_file() {
                return Err(ProxySessionError::Protocol(format!(
                    "refusing to delete symlink/junction or non-regular file '{}'",
                    file.display()
                )));
            }
            match std::fs::remove_file(file) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn safe_remove_real_dir_all(dir: &Path) -> Result<(), ProxySessionError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_junction(dir) || !meta.file_type().is_dir() {
                return Err(ProxySessionError::Protocol(format!(
                    "refusing to remove symlink/junction or non-directory '{}'",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }

    for entry_res in std::fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if is_symlink_or_junction(&path) {
            return Err(ProxySessionError::Protocol(format!(
                "refusing to delete through symlink or NTFS junction '{}'",
                path.display()
            )));
        }
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            safe_remove_real_dir_all(&path)?;
        } else {
            remove_real_file_if_exists(&path)?;
        }
    }

    match std::fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

async fn remove_shared_session_artifacts_blocking(
    shared_root: PathBuf,
    session_id: String,
) -> Result<(), ProxySessionError> {
    tokio::task::spawn_blocking(move || {
        // Confirm real directory continuity before removing any session files so we never
        // traverse or delete through symlinks or Windows NTFS directory junctions.
        if !ensure_real_dir_if_exists(&shared_root)? {
            return Ok(());
        }

        let conv_dir = shared_root.join("conversations");
        if ensure_real_dir_if_exists(&conv_dir)? {
            for suffix in [".db", ".db-wal", ".db-shm", ".db-journal", ".meta"] {
                let candidate = conv_dir.join(format!("{session_id}{suffix}"));
                remove_real_file_if_exists(&candidate)?;
            }
        }

        let ann_dir = shared_root.join("annotations");
        if ensure_real_dir_if_exists(&ann_dir)? {
            let ann_file = ann_dir.join(format!("{session_id}.pbtxt"));
            remove_real_file_if_exists(&ann_file)?;
        }

        let brain_root = shared_root.join("brain");
        if ensure_real_dir_if_exists(&brain_root)? {
            let brain_dir = brain_root.join(&session_id);
            safe_remove_real_dir_all(&brain_dir)?;
        }

        Ok(())
    })
    .await
    .map_err(|err| ProxySessionError::Protocol(format!("session artifact cleanup failed: {err}")))?
}

fn extract_session_id_hint(params: Option<&Value>) -> Option<String> {
    let obj = params?.as_object()?;
    obj.get("sessionId")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("_meta")
                .and_then(|m| m.get("sessionId"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
}

fn is_extension_or_editor_method(method: &str) -> bool {
    method.starts_with('_') || method.starts_with("document/") || method.starts_with("nes/")
}

fn parse_params<T: serde::de::DeserializeOwned>(
    params: Option<Value>,
) -> Result<T, ProxySessionError> {
    let val = params.unwrap_or_else(|| json!({}));
    serde_json::from_value(val).map_err(|err| {
        ProxySessionError::UpstreamRpc(JsonRpcError::new(
            agy_proxy_acp_protocol::INVALID_PARAMS,
            format!("invalid parameters: {err}"),
        ))
    })
}

fn unknown_session_error(session_id: &str) -> ProxySessionError {
    ProxySessionError::DaemonRejected {
        code: IpcErrorCode::NotFound,
        message: format!("Unknown session '{session_id}'"),
        reset_at: None,
    }
}

async fn await_actor_reply<T>(
    rx: oneshot::Receiver<Result<T, ProxySessionError>>,
) -> Result<T, ProxySessionError> {
    rx.await.map_err(|_| {
        ProxySessionError::Protocol("session actor terminated unexpectedly".to_owned())
    })?
}

async fn send_rpc_result(
    state: &Arc<ProxyState>,
    id: JsonRpcId,
    result: Result<Value, ProxySessionError>,
) {
    match result {
        Ok(val) => {
            let _ = state.ctx.downstream.send_response(id, val).await;
        }
        Err(err) => {
            let web_ui = state.ctx.bridge.web_ui_url();
            let rpc_err = err.to_json_rpc_error(web_ui.as_deref());
            let _ = state.ctx.downstream.send_error(id, rpc_err).await;
        }
    }
}

async fn send_rpc_error(state: &Arc<ProxyState>, id: JsonRpcId, err: JsonRpcError) {
    let _ = state.ctx.downstream.send_error(id, err).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collect_existing_conversation_ids_distinguishes_not_found_from_io_errors() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let shared = tmp.path().join("shared");
        std::fs::create_dir_all(&shared).expect("mkdir shared");

        // Missing `conversations/` (ErrorKind::NotFound) -> Some(empty).
        assert_eq!(
            collect_existing_conversation_ids(&shared).await,
            Some(Vec::new())
        );

        // `conversations` is a regular file (non-NotFound error) -> None (skip pruning!).
        let conv_path = shared.join("conversations");
        std::fs::write(&conv_path, b"not-a-directory").expect("write file");
        assert_eq!(collect_existing_conversation_ids(&shared).await, None);
        std::fs::remove_file(&conv_path).expect("remove file");

        // Real `conversations/` dir with valid UUID v4 `.db` + ignored files -> Some([id]).
        std::fs::create_dir_all(&conv_path).expect("mkdir conv");
        let valid_id = Uuid::new_v4().to_string();
        std::fs::write(conv_path.join(format!("{valid_id}.db")), b"sqlite").expect("write db");
        std::fs::write(conv_path.join("not-a-uuid.db"), b"ignore").expect("write non-uuid");
        assert_eq!(
            collect_existing_conversation_ids(&shared).await,
            Some(vec![valid_id])
        );
    }

    #[tokio::test]
    async fn remove_shared_session_artifacts_cleans_all_files_and_refuses_junctions_or_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let shared = tmp.path().join("shared");
        let conv_dir = shared.join("conversations");
        let ann_dir = shared.join("annotations");
        let brain_root = shared.join("brain");
        std::fs::create_dir_all(&conv_dir).expect("mkdir conv");
        std::fs::create_dir_all(&ann_dir).expect("mkdir ann");
        std::fs::create_dir_all(&brain_root).expect("mkdir brain");

        let sid = Uuid::new_v4().to_string();
        for suffix in [".db", ".db-wal", ".db-shm", ".db-journal"] {
            std::fs::write(conv_dir.join(format!("{sid}{suffix}")), b"data").expect("write db");
        }
        std::fs::write(ann_dir.join(format!("{sid}.pbtxt")), b"ann").expect("write pbtxt");
        let brain_sid = brain_root.join(&sid);
        std::fs::create_dir_all(brain_sid.join("nested")).expect("mkdir brain sid");
        std::fs::write(brain_sid.join("nested").join("artifact.txt"), b"ok")
            .expect("write brain file");

        remove_shared_session_artifacts_blocking(shared.clone(), sid.clone())
            .await
            .expect("clean delete succeeds");

        for suffix in [".db", ".db-wal", ".db-shm", ".db-journal"] {
            assert!(!conv_dir.join(format!("{sid}{suffix}")).exists());
        }
        assert!(!ann_dir.join(format!("{sid}.pbtxt")).exists());
        assert!(!brain_sid.exists());

        // Now place a junction (Windows) or symlink (Unix) at `brain/<sid2>` pointing to an
        // external directory with a protected sentinel file; deletion MUST refuse without touching target!
        let sid2 = Uuid::new_v4().to_string();
        let outside_target = tmp.path().join("outside-target");
        std::fs::create_dir_all(&outside_target).expect("mkdir outside");
        let sentinel = outside_target.join("keep-me.txt");
        std::fs::write(&sentinel, b"do not delete").expect("write sentinel");

        let linked_brain = brain_root.join(&sid2);
        #[cfg(windows)]
        junction::create(&outside_target, &linked_brain).expect("create junction");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_target, &linked_brain).expect("create symlink");

        let err = remove_shared_session_artifacts_blocking(shared.clone(), sid2.clone())
            .await
            .expect_err("must refuse deleting through junction or symlink");
        assert!(err.to_string().contains("refusing"));
        assert!(
            sentinel.exists(),
            "junction/symlink target contents must remain completely intact"
        );
    }
}
