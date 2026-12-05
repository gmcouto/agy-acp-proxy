//! Interactive `--login`, `refresh_auth`, staged CLI `--login`, and T3 Drop-In sentinel sync.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agy_proxy_core::{
    AccountId, AccountRecord, AuthStatus, IpcPushEvent, LoginFlowPhase, LoginFlowState,
    StartLoginRequest, UiEvent, normalize_path_best_effort, tmp_root,
};
use agy_proxy_quota::purge_usage_home_tokens;
use agy_proxy_runtime::{
    DEFAULT_LOGIN_COMPLETE_TIMEOUT, DEFAULT_LOGIN_URL_TIMEOUT, LoginProcessHandle,
    SentinelSyncOutcome, discover_email_from_account_logs, ensure_canonical_shared_root,
    extract_email_from_agy_line, provision_account_home, safe_delete_account_home,
    spawn_login_process_with_env, sync_t3_sentinel,
};
use chrono::Utc;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::background::{prepare_probe_home, refresh_models_for_account, refresh_quota_for};
use crate::error::{DaemonError, DaemonResult};
use crate::leases::{DrainAccountGuard, is_pid_alive};
use crate::state::{ActiveLoginFlow, DaemonState, LoginFlowCommand, StagedLoginRecord};

const FLOW_AWAITING_CODE_TIMEOUT: Duration = Duration::from_secs(600);
const FLOW_CANCEL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

struct FlowCompletionGuard {
    active: Arc<AtomicBool>,
    done: Arc<Notify>,
}

impl Drop for FlowCompletionGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.done.notify_waiters();
    }
}

/// Synchronizes the non-secret T3 Drop-In sentinel (`proxy-pool-managed\n`) at
/// `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token` according to whether at least one
/// enabled account is currently [`AuthStatus::Authenticated`].
pub async fn sync_drop_in_sentinel(
    state: &DaemonState,
) -> DaemonResult<Option<SentinelSyncOutcome>> {
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let Some(t3_profile_dir) = settings.t3_profile_dir else {
        return Ok(None);
    };
    let accounts = state.storage.list_accounts().await?;
    let has_authenticated = accounts
        .iter()
        .any(|acc| acc.enabled && acc.auth_status.is_authenticated());

    let outcome =
        tokio::task::spawn_blocking(move || sync_t3_sentinel(&t3_profile_dir, has_authenticated))
            .await
            .map_err(|err| {
                DaemonError::Internal(format!("sentinel sync task panicked: {err}"))
            })??;
    Ok(Some(outcome))
}

/// Starts an interactive `agy acp --login` flow to onboard a new account.
pub async fn start_login(
    state: &Arc<DaemonState>,
    req: StartLoginRequest,
) -> DaemonResult<LoginFlowState> {
    let label = req.label.trim().to_owned();
    if label.is_empty() {
        return Err(DaemonError::InvalidInput(
            "account label cannot be empty".to_owned(),
        ));
    }

    let settings = state.storage.get_settings(&state.data_dir).await?;
    let shared_root = settings.canonical_shared_root.clone();
    tokio::task::spawn_blocking(move || ensure_canonical_shared_root(&shared_root))
        .await
        .map_err(|err| DaemonError::Internal(format!("shared root setup panicked: {err}")))??;

    let discovered = state.resolve_agy_binary_cached(&settings).await?;
    if let Some(caps) = &discovered.capabilities
        && caps.is_broken
    {
        return Err(DaemonError::PreconditionFailed(format!(
            "upstream agy version {} is below minimum supported 1.5.0",
            caps.version
        )));
    }

    let flow_id = format!("flow-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let stage_dir_raw = tmp_root(&state.data_dir).join(format!("login-stage-{flow_id}"));
    let stage_dir_for_prep = stage_dir_raw.clone();
    tokio::task::spawn_blocking(move || prepare_probe_home(&stage_dir_for_prep))
        .await
        .map_err(|err| DaemonError::Internal(format!("login staging task panicked: {err}")))??;
    let stage_dir = normalize_path_best_effort(&stage_dir_raw).unwrap_or(stage_dir_raw);

    let runtime_proxy = match state.storage.get_proxy_runtime_config().await {
        Ok(cfg) => cfg,
        Err(err) => {
            let cleanup_dir = stage_dir.clone();
            let _ =
                tokio::task::spawn_blocking(move || safe_delete_account_home(&cleanup_dir)).await;
            return Err(DaemonError::Storage(err));
        }
    };

    let tmp_base = tmp_root(&state.data_dir);
    let handle = match spawn_login_process_with_env(
        &discovered.path,
        &stage_dir,
        &tmp_base,
        &state.base_env,
        &[],
        Some(&runtime_proxy),
    ) {
        Ok(h) => h,
        Err(err) => {
            let cleanup_dir = stage_dir.clone();
            let _ =
                tokio::task::spawn_blocking(move || safe_delete_account_home(&cleanup_dir)).await;
            return Err(DaemonError::Runtime(err));
        }
    };

    let now = Utc::now();
    let initial_state = LoginFlowState {
        flow_id: flow_id.clone(),
        account_id: None,
        label: label.clone(),
        phase: LoginFlowPhase::Starting,
        authorization_url: None,
        error: None,
        is_refresh: false,
        created_at: now,
        updated_at: now,
    };

    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let cancel_token = state.shutdown_token.child_token();
    let done = Arc::new(Notify::new());
    let active = Arc::new(AtomicBool::new(true));
    let completion_guard = FlowCompletionGuard {
        active: Arc::clone(&active),
        done: Arc::clone(&done),
    };

    {
        let mut flows = state.login_flows.lock().await;
        flows.insert(
            flow_id.clone(),
            ActiveLoginFlow {
                state: initial_state.clone(),
                cmd_tx: Some(cmd_tx),
                cancel_token: cancel_token.clone(),
                done,
                active,
            },
        );
    }

    state.emit_event(UiEvent::LoginFlowUpdated {
        flow_id: flow_id.clone(),
        phase: LoginFlowPhase::Starting,
        account_id: None,
        error: None,
    });

    let agy_version = discovered.version.as_ref().map(ToString::to_string);
    let state_bg = Arc::clone(state);
    let email_hint = normalize_opt(req.email_hint);
    let notes = normalize_opt(req.notes);
    let tier = normalize_opt(req.tier);

    tokio::spawn(async move {
        drive_login_flow(
            state_bg,
            flow_id,
            NewOrRefreshTarget::NewAccount {
                label,
                email_hint,
                notes,
                tier,
                stage_dir,
            },
            agy_version,
            handle,
            cmd_rx,
            cancel_token,
            None,
            completion_guard,
        )
        .await;
    });

    Ok(initial_state)
}

fn is_flow_entry_active(flow: &ActiveLoginFlow) -> bool {
    flow.active.load(Ordering::Acquire)
        || matches!(
            flow.state.phase,
            LoginFlowPhase::Starting | LoginFlowPhase::AwaitingCode | LoginFlowPhase::Completing
        )
}

fn has_active_flow_for_account(
    flows: &HashMap<String, ActiveLoginFlow>,
    account_id: &AccountId,
) -> bool {
    flows
        .values()
        .any(|f| f.state.account_id.as_ref() == Some(account_id) && is_flow_entry_active(f))
}

/// Returns the number of currently active login or auth-refresh flows targeting `account_id`.
pub async fn active_login_flow_count_for_account(
    state: &DaemonState,
    account_id: &AccountId,
) -> usize {
    let flows = state.login_flows.lock().await;
    flows
        .values()
        .filter(|f| f.state.account_id.as_ref() == Some(account_id) && is_flow_entry_active(f))
        .count()
}

async fn ensure_refresh_account_available(
    state: &DaemonState,
    account_id: &AccountId,
    cancel_token: &CancellationToken,
) -> DaemonResult<()> {
    if cancel_token.is_cancelled() {
        return Err(DaemonError::Conflict(format!(
            "refresh_auth for account '{account_id}' cancelled"
        )));
    }
    if state.leases.is_deleting(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently being deleted"
        )));
    }
    if state.storage.get_account(account_id).await?.is_none() {
        return Err(DaemonError::NotFound(format!(
            "account '{account_id}' not found"
        )));
    }
    Ok(())
}

/// Drains active leases, cancels in-flight quota probes, purges `usage-home`, and launches an
/// in-place `--login` refresh for `account_id` while preserving `account_id`, `priority_rank`,
/// `label`, `email_hint`, `notes`, and `tier`.
pub async fn refresh_auth(
    state: &Arc<DaemonState>,
    account_id: &AccountId,
) -> DaemonResult<LoginFlowState> {
    if state.leases.is_deleting(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently being deleted"
        )));
    }
    if state.storage.get_account(account_id).await?.is_none() {
        return Err(DaemonError::NotFound(format!(
            "account '{account_id}' not found"
        )));
    }

    {
        let flows = state.login_flows.lock().await;
        if has_active_flow_for_account(&flows, account_id) {
            return Err(DaemonError::Conflict(format!(
                "account '{account_id}' already has an active auth refresh flow"
            )));
        }
    }

    let initial_settings = state.storage.get_settings(&state.data_dir).await?;
    let discovered = state.resolve_agy_binary_cached(&initial_settings).await?;
    if let Some(caps) = &discovered.capabilities
        && caps.is_broken
    {
        return Err(DaemonError::PreconditionFailed(format!(
            "upstream agy version {} is below minimum supported 1.5.0",
            caps.version
        )));
    }

    // Acquire `routing_guard` only while registering the drain marker so concurrent
    // `FailoverLease` calls can still migrate active sessions during drain without deadlocking.
    let routing_guard = state.leases.lock_routing().await;
    if state.leases.is_deleting(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently being deleted"
        )));
    }
    let drain_guard = state.leases.begin_drain(account_id.clone());
    drop(routing_guard);

    let Some(account) = state.storage.get_account(account_id).await? else {
        drain_guard.release();
        return Err(DaemonError::NotFound(format!(
            "account '{account_id}' not found"
        )));
    };

    let flow_id = format!("flow-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now();
    let initial_state = LoginFlowState {
        flow_id: flow_id.clone(),
        account_id: Some(account.id.clone()),
        label: account.label.clone(),
        phase: LoginFlowPhase::Starting,
        authorization_url: None,
        error: None,
        is_refresh: true,
        created_at: now,
        updated_at: now,
    };

    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let cancel_token = state.shutdown_token.child_token();
    let done = Arc::new(Notify::new());
    let active = Arc::new(AtomicBool::new(true));
    let completion_guard = FlowCompletionGuard {
        active: Arc::clone(&active),
        done: Arc::clone(&done),
    };

    {
        let mut flows = state.login_flows.lock().await;
        if state.leases.is_deleting(account_id) {
            drop(flows);
            drop(completion_guard);
            drain_guard.release();
            return Err(DaemonError::Conflict(format!(
                "account '{account_id}' is currently being deleted"
            )));
        }
        if has_active_flow_for_account(&flows, account_id) {
            drop(flows);
            drop(completion_guard);
            drain_guard.release();
            return Err(DaemonError::Conflict(format!(
                "account '{account_id}' already has an active auth refresh flow"
            )));
        }
        flows.insert(
            flow_id.clone(),
            ActiveLoginFlow {
                state: initial_state.clone(),
                cmd_tx: None,
                cancel_token: cancel_token.clone(),
                done,
                active,
            },
        );
    }

    // Re-check deletion state & storage existence after registering `flow_id` so a concurrent
    // `delete_account` that already ran `cancel_active_flows_for_account` cannot race past us into
    // `provision_account_home` or `spawn_login_process`.
    if let Err(err) = ensure_refresh_account_available(state, account_id, &cancel_token).await {
        cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
        return Err(err);
    }

    state.cancel_in_flight_quota_probe(account_id).await;

    if let Err(err) = ensure_refresh_account_available(state, account_id, &cancel_token).await {
        cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
        return Err(err);
    }

    if state.leases.account_lease_count(account_id) > 0 {
        state
            .push_evict_account_lease(account_id, "refresh_auth")
            .await;
        let drain_res = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                Err(DaemonError::Conflict(format!(
                    "refresh_auth for account '{account_id}' cancelled"
                )))
            }
            res = state.leases.await_account_drain(account_id, state.lease_drain_timeout) => res,
        };
        if let Err(err) = drain_res {
            cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
            return Err(err);
        }
    }

    if let Err(err) = ensure_refresh_account_available(state, account_id, &cancel_token).await {
        cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
        return Err(err);
    }

    let settings = match state.storage.get_settings(&state.data_dir).await {
        Ok(s) => s,
        Err(err) => {
            cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
            return Err(DaemonError::Storage(err));
        }
    };

    if let Err(err) = ensure_refresh_account_available(state, account_id, &cancel_token).await {
        cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
        return Err(err);
    }

    let home_for_prep = account.gemini_home.clone();
    let shared_root = settings.canonical_shared_root.clone();
    let user_gemini = state.user_gemini_dir.clone();
    let prep_res = tokio::task::spawn_blocking(move || -> DaemonResult<()> {
        let _ = purge_usage_home_tokens(&home_for_prep);
        provision_account_home(&home_for_prep, &shared_root, user_gemini.as_deref())?;
        Ok(())
    })
    .await
    .map_err(|err| DaemonError::Internal(format!("refresh_auth home prep panicked: {err}")));
    match prep_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
            return Err(err);
        }
        Err(err) => {
            cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
            return Err(err);
        }
    }

    if let Err(err) = ensure_refresh_account_available(state, account_id, &cancel_token).await {
        cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
        return Err(err);
    }

    let runtime_proxy = match state.storage.get_proxy_runtime_config().await {
        Ok(cfg) => cfg,
        Err(err) => {
            cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
            return Err(DaemonError::Storage(err));
        }
    };

    let tmp_base = tmp_root(&state.data_dir);
    let handle = match spawn_login_process_with_env(
        &discovered.path,
        &account.gemini_home,
        &tmp_base,
        &state.base_env,
        &[],
        Some(&runtime_proxy),
    ) {
        Ok(h) => h,
        Err(err) => {
            cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
            return Err(DaemonError::Runtime(err));
        }
    };

    let aborted_after_spawn = {
        let mut flows = state.login_flows.lock().await;
        if cancel_token.is_cancelled() || state.leases.is_deleting(account_id) {
            true
        } else if let Some(entry) = flows.get_mut(&flow_id) {
            entry.cmd_tx = Some(cmd_tx);
            entry.state.updated_at = Utc::now();
            false
        } else {
            true
        }
    };

    if aborted_after_spawn {
        let _ = handle.cancel().await;
        cleanup_aborted_refresh_setup(state, &flow_id, completion_guard, drain_guard).await;
        return Err(DaemonError::Conflict(format!(
            "refresh_auth for account '{account_id}' cancelled"
        )));
    }

    state.emit_event(UiEvent::LoginFlowUpdated {
        flow_id: flow_id.clone(),
        phase: LoginFlowPhase::Starting,
        account_id: Some(account.id.clone()),
        error: None,
    });

    let agy_version = discovered.version.as_ref().map(ToString::to_string);
    let state_bg = Arc::clone(state);
    let target_account_id = account.id.clone();

    tokio::spawn(async move {
        drive_login_flow(
            state_bg,
            flow_id,
            NewOrRefreshTarget::RefreshExisting {
                account_id: target_account_id,
            },
            agy_version,
            handle,
            cmd_rx,
            cancel_token,
            Some(drain_guard),
            completion_guard,
        )
        .await;
    });

    Ok(initial_state)
}

async fn cleanup_aborted_refresh_setup(
    state: &DaemonState,
    flow_id: &str,
    completion_guard: FlowCompletionGuard,
    drain_guard: DrainAccountGuard,
) {
    {
        let mut flows = state.login_flows.lock().await;
        flows.remove(flow_id);
    }
    drain_guard.release();
    drop(completion_guard);
}

/// Retrieves flow-scoped login state (including `authorization_url` strictly for this caller).
pub async fn get_login_flow(state: &DaemonState, flow_id: &str) -> DaemonResult<LoginFlowState> {
    let flows = state.login_flows.lock().await;
    flows
        .get(flow_id)
        .map(|entry| entry.state.clone())
        .ok_or_else(|| DaemonError::NotFound(format!("login flow '{flow_id}' not found")))
}

/// Submits an authorization code or callback URL to a waiting `--login` flow and awaits completion.
pub async fn submit_login(
    state: &DaemonState,
    flow_id: &str,
    code_or_url: &str,
) -> DaemonResult<LoginFlowState> {
    let cmd_tx = {
        let flows = state.login_flows.lock().await;
        let entry = flows
            .get(flow_id)
            .ok_or_else(|| DaemonError::NotFound(format!("login flow '{flow_id}' not found")))?;
        match entry.state.phase {
            LoginFlowPhase::AwaitingCode => entry.cmd_tx.clone().ok_or_else(|| {
                DaemonError::Conflict(format!("login flow '{flow_id}' command channel closed"))
            })?,
            LoginFlowPhase::Starting => {
                return Err(DaemonError::Conflict(format!(
                    "login flow '{flow_id}' is still starting; wait for authorization URL"
                )));
            }
            LoginFlowPhase::Completing => {
                return Err(DaemonError::Conflict(format!(
                    "login flow '{flow_id}' is already completing"
                )));
            }
            LoginFlowPhase::Succeeded | LoginFlowPhase::Failed | LoginFlowPhase::Cancelled => {
                return Err(DaemonError::Conflict(format!(
                    "login flow '{flow_id}' has already finished"
                )));
            }
        }
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    cmd_tx
        .send(LoginFlowCommand::Submit {
            code_or_url: code_or_url.to_owned(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            DaemonError::Conflict(format!("login flow '{flow_id}' is no longer active"))
        })?;

    reply_rx
        .await
        .map_err(|_| DaemonError::Internal(format!("login flow '{flow_id}' task terminated")))?
}

/// Cancels an active `--login` flow and cleans up staged directories (without deleting existing
/// account homes on `refresh_auth`).
pub async fn cancel_login(state: &DaemonState, flow_id: &str) -> DaemonResult<LoginFlowState> {
    let (existing_state, cmd_tx, cancel_token, done, active) = {
        let flows = state.login_flows.lock().await;
        let entry = flows
            .get(flow_id)
            .ok_or_else(|| DaemonError::NotFound(format!("login flow '{flow_id}' not found")))?;
        (
            entry.state.clone(),
            entry.cmd_tx.clone(),
            entry.cancel_token.clone(),
            Arc::clone(&entry.done),
            Arc::clone(&entry.active),
        )
    };

    if !active.load(Ordering::Acquire)
        && matches!(
            existing_state.phase,
            LoginFlowPhase::Succeeded | LoginFlowPhase::Failed | LoginFlowPhase::Cancelled
        )
    {
        return Ok(existing_state);
    }

    if let Some(tx) = cmd_tx {
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(LoginFlowCommand::Cancel { reply: reply_tx })
            .await
            .is_ok()
            && let Ok(res) = reply_rx.await
        {
            wait_for_flow_completion(&done, &active).await;
            return res;
        }
    }

    cancel_token.cancel();
    wait_for_flow_completion(&done, &active).await;
    get_login_flow(state, flow_id).await
}

/// Cancels any active `refresh_auth` / login flow associated with `account_id` and waits for its
/// child process and drain/task guards to shut down cleanly.
pub(crate) async fn cancel_active_flows_for_account(state: &DaemonState, account_id: &AccountId) {
    let matching: Vec<(String, CancellationToken, Arc<Notify>, Arc<AtomicBool>)> = {
        let flows = state.login_flows.lock().await;
        flows
            .iter()
            .filter(|(_, f)| {
                f.state.account_id.as_ref() == Some(account_id) && is_flow_entry_active(f)
            })
            .map(|(id, f)| {
                (
                    id.clone(),
                    f.cancel_token.clone(),
                    Arc::clone(&f.done),
                    Arc::clone(&f.active),
                )
            })
            .collect()
    };

    for (flow_id, cancel_token, done, active) in matching {
        cancel_token.cancel();
        let _ = cancel_login(state, &flow_id).await;
        wait_for_flow_completion(&done, &active).await;
    }
}

async fn wait_for_flow_completion(done: &Notify, active: &AtomicBool) {
    let deadline = tokio::time::Instant::now() + FLOW_CANCEL_WAIT_TIMEOUT;
    while active.load(Ordering::Acquire) {
        let notified = done.notified();
        if !active.load(Ordering::Acquire) {
            break;
        }
        tokio::pin!(notified);
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            tracing::warn!("timed out waiting for cancelled login flow cleanup");
            break;
        }
    }
}

/// Cancels all active login flows cleanly during daemon shutdown.
pub async fn cancel_all_active_flows(state: &DaemonState) {
    let flow_ids: Vec<String> = {
        let flows = state.login_flows.lock().await;
        flows
            .iter()
            .filter(|(_, f)| is_flow_entry_active(f))
            .map(|(id, _)| id.clone())
            .collect()
    };

    for flow_id in flow_ids {
        let _ = cancel_login(state, &flow_id).await;
    }

    let staged_dirs: Vec<PathBuf> = {
        let mut staged = state.staged_logins.lock().await;
        staged.drain().map(|(_, rec)| rec.gemini_home).collect()
    };
    for dir in staged_dirs {
        let _ = tokio::task::spawn_blocking(move || safe_delete_account_home(&dir)).await;
    }
}

/// Allocates a staged isolated directory `<data_dir>/tmp/staged-<id>` for `agy-acp-proxy acp --login`.
pub async fn create_staged_login_account(
    state: &DaemonState,
    label: String,
    email_hint: Option<String>,
    notes: Option<String>,
    tier: Option<String>,
) -> DaemonResult<(String, PathBuf)> {
    let trimmed_label = label.trim().to_owned();
    if trimmed_label.is_empty() {
        return Err(DaemonError::InvalidInput(
            "account label cannot be empty".to_owned(),
        ));
    }

    let staged_id = format!("staged-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let raw_dir = tmp_root(&state.data_dir).join(&staged_id);
    let prep_dir = raw_dir.clone();
    tokio::task::spawn_blocking(move || prepare_probe_home(&prep_dir))
        .await
        .map_err(|err| DaemonError::Internal(format!("staged home prep panicked: {err}")))??;
    let clean_dir = normalize_path_best_effort(&raw_dir).unwrap_or(raw_dir);

    let record = StagedLoginRecord {
        label: trimmed_label,
        email_hint: normalize_opt(email_hint),
        notes: normalize_opt(notes),
        tier: normalize_opt(tier),
        gemini_home: clean_dir.clone(),
        created_at: Utc::now(),
    };

    {
        let mut staged = state.staged_logins.lock().await;
        staged.insert(staged_id.clone(), record);
    }

    Ok((staged_id, clean_dir))
}

/// Commits a staged `acp --login` directory into `<data_dir>/accounts/<short_id>`, provisions
/// links, inserts the `AccountRecord`, syncs Drop-In sentinel, and triggers background model & quota
/// discovery.
pub async fn commit_staged_login_account(
    state: &Arc<DaemonState>,
    staged_id: &str,
    gemini_home: &Path,
    agy_version: Option<String>,
) -> DaemonResult<AccountRecord> {
    let staged_record = {
        let mut staged = state.staged_logins.lock().await;
        staged
            .remove(staged_id)
            .ok_or_else(|| DaemonError::NotFound(format!("staged login '{staged_id}' not found")))?
    };

    let norm_input =
        normalize_path_best_effort(gemini_home).unwrap_or_else(|_| gemini_home.to_path_buf());
    if norm_input != staged_record.gemini_home {
        // Restore record so caller can inspect/abort if wrong path was supplied.
        let mut staged = state.staged_logins.lock().await;
        staged.insert(staged_id.to_owned(), staged_record);
        return Err(DaemonError::InvalidInput(
            "staged gemini_home does not match allocated staging path".to_owned(),
        ));
    }

    let account_id = AccountId::new_short();
    let final_home = state.account_home_for(&account_id);
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let shared_root = settings.canonical_shared_root.clone();
    let user_gemini = state.user_gemini_dir.clone();
    let src_home = staged_record.gemini_home.clone();
    let dst_home = final_home.clone();

    let discovered_email = tokio::task::spawn_blocking(move || -> DaemonResult<Option<String>> {
        move_staged_home(&src_home, &dst_home)?;
        provision_account_home(&dst_home, &shared_root, user_gemini.as_deref())?;
        Ok(discover_email_from_account_logs(&dst_home))
    })
    .await
    .map_err(|err| DaemonError::Internal(format!("commit staged login panicked: {err}")))??;

    let priority_rank = next_priority_rank(state).await?;
    let now = Utc::now();
    let account = AccountRecord {
        id: account_id.clone(),
        label: staged_record.label,
        email_hint: staged_record.email_hint,
        discovered_email,
        notes: staged_record.notes,
        tier: staged_record.tier,
        detected_tier: None,
        priority_rank,
        enabled: true,
        auth_status: AuthStatus::Authenticated,
        gemini_home: final_home,
        agy_version,
        last_auth_check_at: Some(now),
        created_at: staged_record.created_at,
        updated_at: now,
    };

    let inserted = state.storage.insert_account(account).await?;
    let _ = sync_drop_in_sentinel(state).await;

    state
        .quota_scheduler
        .mark_onboarding(inserted.id.clone())
        .await;
    state.wake_scheduler();
    spawn_post_login_discovery(Arc::clone(state), inserted.id.clone());

    state.emit_event(UiEvent::AccountUpdated {
        account_id: inserted.id.clone(),
    });
    state.emit_overview_if_subscribed().await;
    state
        .push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
        .await;

    Ok(inserted)
}

/// Cleans up a staged `acp --login` directory when login is cancelled or fails.
pub async fn abort_staged_login_account(state: &DaemonState, staged_id: &str) -> DaemonResult<()> {
    let removed = {
        let mut staged = state.staged_logins.lock().await;
        staged.remove(staged_id)
    };
    if let Some(rec) = removed {
        let dir = rec.gemini_home;
        tokio::task::spawn_blocking(move || safe_delete_account_home(&dir))
            .await
            .map_err(|err| {
                DaemonError::Internal(format!("abort staged cleanup panicked: {err}"))
            })??;
    }
    Ok(())
}

enum NewOrRefreshTarget {
    NewAccount {
        label: String,
        email_hint: Option<String>,
        notes: Option<String>,
        tier: Option<String>,
        stage_dir: PathBuf,
    },
    RefreshExisting {
        account_id: AccountId,
    },
}

#[allow(clippy::too_many_arguments)]
async fn drive_login_flow(
    state: Arc<DaemonState>,
    flow_id: String,
    target: NewOrRefreshTarget,
    agy_version: Option<String>,
    mut handle: LoginProcessHandle,
    mut cmd_rx: mpsc::Receiver<LoginFlowCommand>,
    cancel_token: CancellationToken,
    drain_guard: Option<DrainAccountGuard>,
    _completion_guard: FlowCompletionGuard,
) {
    let target_account_hint = match &target {
        NewOrRefreshTarget::NewAccount { .. } => None,
        NewOrRefreshTarget::RefreshExisting { account_id } => Some(account_id.clone()),
    };

    // Phase 1: Starting -> AwaitingCode
    enum PreUrlOutcome {
        Ready(agy_proxy_core::ParsedGoogleOAuthUrl),
        CancelAndReply(oneshot::Sender<DaemonResult<LoginFlowState>>),
        Abort(LoginFlowPhase, String),
    }

    let pre_url_outcome = {
        let url_fut = handle.await_authorization_url(DEFAULT_LOGIN_URL_TIMEOUT);
        tokio::pin!(url_fut);

        loop {
            tokio::select! {
                biased;
                _ = cancel_token.cancelled() => {
                    break PreUrlOutcome::Abort(LoginFlowPhase::Cancelled, "login cancelled".to_owned());
                }
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(LoginFlowCommand::Cancel { reply }) => {
                            break PreUrlOutcome::CancelAndReply(reply);
                        }
                        Some(LoginFlowCommand::Submit { reply, .. }) => {
                            let _ = reply.send(Err(DaemonError::Conflict(
                                "login flow is still waiting for Google authorization URL".to_owned(),
                            )));
                        }
                        None => {
                            break PreUrlOutcome::Abort(LoginFlowPhase::Cancelled, "login channel closed".to_owned());
                        }
                    }
                }
                res = &mut url_fut => {
                    match res {
                        Ok(parsed) => break PreUrlOutcome::Ready(parsed),
                        Err(err) => break PreUrlOutcome::Abort(LoginFlowPhase::Failed, err.to_string()),
                    }
                }
            }
        }
    };

    let parsed_oauth = match pre_url_outcome {
        PreUrlOutcome::Ready(parsed) => parsed,
        PreUrlOutcome::CancelAndReply(reply) => {
            let _ = handle.cancel().await;
            cleanup_failed_target(&target).await;
            let updated = set_flow_terminal(
                &state,
                &flow_id,
                LoginFlowPhase::Cancelled,
                target_account_hint,
                Some("login cancelled".to_owned()),
            )
            .await;
            if let Some(st) = updated {
                let _ = reply.send(Ok(st));
            }
            drop(drain_guard);
            return;
        }
        PreUrlOutcome::Abort(phase, reason) => {
            let _ = handle.cancel().await;
            cleanup_failed_target(&target).await;
            set_flow_terminal(&state, &flow_id, phase, target_account_hint, Some(reason)).await;
            drop(drain_guard);
            return;
        }
    };

    // Update flow with in-memory authorization_url (never broadcast in UiEvent).
    {
        let mut flows = state.login_flows.lock().await;
        if let Some(entry) = flows.get_mut(&flow_id) {
            entry.state.phase = LoginFlowPhase::AwaitingCode;
            entry.state.authorization_url = Some(parsed_oauth.authorization_url);
            entry.state.updated_at = Utc::now();
        }
    }
    state.emit_event(UiEvent::LoginFlowUpdated {
        flow_id: flow_id.clone(),
        phase: LoginFlowPhase::AwaitingCode,
        account_id: target_account_hint.clone(),
        error: None,
    });

    // Phase 2: Wait for Submit or Cancel
    let deadline = tokio::time::Instant::now() + FLOW_AWAITING_CODE_TIMEOUT;
    let submit_reply: oneshot::Sender<DaemonResult<LoginFlowState>>;

    loop {
        tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                let _ = handle.cancel().await;
                cleanup_failed_target(&target).await;
                set_flow_terminal(
                    &state,
                    &flow_id,
                    LoginFlowPhase::Cancelled,
                    target_account_hint,
                    Some("login cancelled".to_owned()),
                )
                .await;
                drop(drain_guard);
                return;
            }
            _ = tokio::time::sleep_until(deadline) => {
                let _ = handle.cancel().await;
                cleanup_failed_target(&target).await;
                set_flow_terminal(
                    &state,
                    &flow_id,
                    LoginFlowPhase::Failed,
                    target_account_hint,
                    Some("login flow timed out waiting for authorization code".to_owned()),
                )
                .await;
                drop(drain_guard);
                return;
            }
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(LoginFlowCommand::Cancel { reply }) => {
                        let _ = handle.cancel().await;
                        cleanup_failed_target(&target).await;
                        let updated = set_flow_terminal(
                            &state,
                            &flow_id,
                            LoginFlowPhase::Cancelled,
                            target_account_hint,
                            Some("login cancelled".to_owned()),
                        )
                        .await;
                        if let Some(st) = updated {
                            let _ = reply.send(Ok(st));
                        }
                        drop(drain_guard);
                        return;
                    }
                    Some(LoginFlowCommand::Submit { code_or_url, reply }) => {
                        match handle.submit_code_or_callback(&code_or_url).await {
                            Ok(()) => {
                                submit_reply = reply;
                                break;
                            }
                            Err(err @ agy_proxy_runtime::RuntimeError::Validation(_)) => {
                                // Keep flow alive in AwaitingCode so operator can resubmit valid code/URL.
                                let _ = reply.send(Err(DaemonError::Runtime(err)));
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                let _ = handle.cancel().await;
                                cleanup_failed_target(&target).await;
                                set_flow_terminal(
                                    &state,
                                    &flow_id,
                                    LoginFlowPhase::Failed,
                                    target_account_hint,
                                    Some(msg),
                                )
                                .await;
                                let _ = reply.send(Err(DaemonError::Runtime(err)));
                                drop(drain_guard);
                                return;
                            }
                        }
                    }
                    None => {
                        let _ = handle.cancel().await;
                        cleanup_failed_target(&target).await;
                        set_flow_terminal(
                            &state,
                            &flow_id,
                            LoginFlowPhase::Cancelled,
                            target_account_hint,
                            Some("login flow closed".to_owned()),
                        )
                        .await;
                        drop(drain_guard);
                        return;
                    }
                }
            }
        }
    }

    // Phase 3: Completing (stdin closed, waiting for agy --login exit 0)
    {
        let mut flows = state.login_flows.lock().await;
        if let Some(entry) = flows.get_mut(&flow_id) {
            entry.state.phase = LoginFlowPhase::Completing;
            entry.state.authorization_url = None;
            entry.state.updated_at = Utc::now();
            entry.cmd_tx = None;
        }
    }
    state.emit_event(UiEvent::LoginFlowUpdated {
        flow_id: flow_id.clone(),
        phase: LoginFlowPhase::Completing,
        account_id: target_account_hint.clone(),
        error: None,
    });

    let child_pid = handle.pid();
    let mut captured_email: Option<String> = None;
    let wait_res = {
        let wait_fut =
            handle.wait_for_completion_with_line_hook(DEFAULT_LOGIN_COMPLETE_TIMEOUT, |line| {
                if let Some(email) = extract_email_from_agy_line(line) {
                    captured_email = Some(email);
                }
            });
        tokio::select! {
            biased;
            _ = cancel_token.cancelled() => None,
            res = wait_fut => Some(res),
        }
    };

    let Some(wait_res) = wait_res else {
        wait_for_pid_exit(child_pid, Duration::from_secs(2)).await;
        cleanup_failed_target(&target).await;
        let updated = set_flow_terminal(
            &state,
            &flow_id,
            LoginFlowPhase::Cancelled,
            target_account_hint,
            Some("login cancelled".to_owned()),
        )
        .await;
        if let Some(st) = updated {
            let _ = submit_reply.send(Ok(st));
        }
        drop(drain_guard);
        return;
    };

    if let Err(err) = wait_res {
        cleanup_failed_target(&target).await;
        let updated = set_flow_terminal(
            &state,
            &flow_id,
            LoginFlowPhase::Failed,
            target_account_hint,
            Some(err.to_string()),
        )
        .await;
        if let Some(st) = updated {
            let _ = submit_reply.send(Ok(st));
        }
        drop(drain_guard);
        return;
    }

    if cancel_token.is_cancelled() {
        cleanup_failed_target(&target).await;
        let updated = set_flow_terminal(
            &state,
            &flow_id,
            LoginFlowPhase::Cancelled,
            target_account_hint,
            Some("login cancelled".to_owned()),
        )
        .await;
        if let Some(st) = updated {
            let _ = submit_reply.send(Ok(st));
        }
        drop(drain_guard);
        return;
    }

    // Phase 4: Commit account & sync sentinel
    let commit_res = finalize_successful_login(&state, target, agy_version, captured_email).await;
    drop(drain_guard);

    match commit_res {
        Ok(committed_account_id) => {
            let updated = set_flow_terminal(
                &state,
                &flow_id,
                LoginFlowPhase::Succeeded,
                Some(committed_account_id.clone()),
                None,
            )
            .await;

            if !cancel_token.is_cancelled() {
                state
                    .quota_scheduler
                    .mark_onboarding(committed_account_id.clone())
                    .await;
                state.wake_scheduler();
                spawn_post_login_discovery(Arc::clone(&state), committed_account_id.clone());
            }

            state.emit_event(UiEvent::AccountUpdated {
                account_id: committed_account_id,
            });
            state.emit_overview_if_subscribed().await;
            state
                .push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
                .await;

            if let Some(st) = updated {
                let _ = submit_reply.send(Ok(st));
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let updated = set_flow_terminal(
                &state,
                &flow_id,
                LoginFlowPhase::Failed,
                target_account_hint,
                Some(msg.clone()),
            )
            .await;
            if let Some(st) = updated {
                let _ = submit_reply.send(Ok(st));
            } else {
                let _ = submit_reply.send(Err(err));
            }
        }
    }
}

async fn finalize_successful_login(
    state: &DaemonState,
    target: NewOrRefreshTarget,
    agy_version: Option<String>,
    captured_email: Option<String>,
) -> DaemonResult<AccountId> {
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let now = Utc::now();

    match target {
        NewOrRefreshTarget::NewAccount {
            label,
            email_hint,
            notes,
            tier,
            stage_dir,
        } => {
            let account_id = AccountId::new_short();
            let final_home = state.account_home_for(&account_id);
            let shared_root = settings.canonical_shared_root.clone();
            let user_gemini = state.user_gemini_dir.clone();
            let dst = final_home.clone();

            let log_email = tokio::task::spawn_blocking(move || -> DaemonResult<Option<String>> {
                move_staged_home(&stage_dir, &dst)?;
                provision_account_home(&dst, &shared_root, user_gemini.as_deref())?;
                Ok(discover_email_from_account_logs(&dst))
            })
            .await
            .map_err(|err| {
                DaemonError::Internal(format!("account finalization panicked: {err}"))
            })??;

            let priority_rank = next_priority_rank(state).await?;
            let account = AccountRecord {
                id: account_id.clone(),
                label,
                email_hint,
                discovered_email: captured_email.or(log_email),
                notes,
                tier,
                detected_tier: None,
                priority_rank,
                enabled: true,
                auth_status: AuthStatus::Authenticated,
                gemini_home: final_home,
                agy_version,
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            };

            state.storage.insert_account(account).await?;
            let _ = sync_drop_in_sentinel(state).await;
            Ok(account_id)
        }
        NewOrRefreshTarget::RefreshExisting { account_id } => {
            if state.leases.is_deleting(&account_id) {
                return Err(DaemonError::Conflict(format!(
                    "account '{account_id}' is currently being deleted"
                )));
            }
            if state.storage.get_account(&account_id).await?.is_none() {
                return Err(DaemonError::NotFound(format!(
                    "account '{account_id}' not found"
                )));
            }
            let _ = state.storage.clear_account_cooldowns(&account_id).await?;
            state.router.clear_failure(&account_id).await;
            let _ = state
                .storage
                .set_account_auth_status(&account_id, AuthStatus::Authenticated, Some(now))
                .await?;
            let account_home = agy_proxy_core::account_home_dir(&state.data_dir, &account_id);
            let email = match captured_email {
                Some(email) => Some(email),
                None => tokio::task::spawn_blocking(move || {
                    discover_email_from_account_logs(&account_home)
                })
                .await
                .map_err(|err| {
                    DaemonError::Internal(format!("log email discovery panicked: {err}"))
                })?,
            };
            if let Some(email) = email {
                let _ = state
                    .storage
                    .set_account_discovered_metadata(&account_id, Some(Some(email)), None)
                    .await?;
            }
            if let Some(ver) = agy_version {
                let _ = state
                    .storage
                    .set_account_agy_version(&account_id, Some(ver))
                    .await;
            }
            let _ = sync_drop_in_sentinel(state).await;
            Ok(account_id)
        }
    }
}

async fn cleanup_failed_target(target: &NewOrRefreshTarget) {
    if let NewOrRefreshTarget::NewAccount { stage_dir, .. } = target {
        let dir = stage_dir.clone();
        let _ = tokio::task::spawn_blocking(move || safe_delete_account_home(&dir)).await;
    }
}

async fn set_flow_terminal(
    state: &DaemonState,
    flow_id: &str,
    phase: LoginFlowPhase,
    account_id: Option<AccountId>,
    error: Option<String>,
) -> Option<LoginFlowState> {
    let snapshot = {
        let mut flows = state.login_flows.lock().await;
        let entry = flows.get_mut(flow_id)?;
        entry.state.phase = phase;
        if account_id.is_some() {
            entry.state.account_id = account_id.clone();
        }
        entry.state.authorization_url = None;
        entry.state.error = error.clone();
        entry.state.updated_at = Utc::now();
        entry.cmd_tx = None;
        entry.state.clone()
    };

    state.emit_event(UiEvent::LoginFlowUpdated {
        flow_id: flow_id.to_owned(),
        phase,
        account_id: snapshot.account_id.clone(),
        error,
    });

    Some(snapshot)
}

fn spawn_post_login_discovery(state: Arc<DaemonState>, account_id: AccountId) {
    tokio::spawn(async move {
        if state.shutdown_token.is_cancelled()
            || state.leases.is_draining(&account_id)
            || state
                .storage
                .get_account(&account_id)
                .await
                .ok()
                .flatten()
                .is_none()
        {
            return;
        }
        if let Err(err) = refresh_models_for_account(&state, &account_id).await {
            tracing::debug!(
                account_id = %account_id,
                error = %err,
                "background post-login model discovery skipped"
            );
        }
        if state.shutdown_token.is_cancelled()
            || state.leases.is_draining(&account_id)
            || state
                .storage
                .get_account(&account_id)
                .await
                .ok()
                .flatten()
                .is_none()
        {
            return;
        }
        if let Err(err) = refresh_quota_for(&state, Some(&account_id)).await {
            tracing::debug!(
                account_id = %account_id,
                error = %err,
                "background post-login quota refresh skipped"
            );
        }
    });
}

async fn wait_for_pid_exit(pid: u32, timeout: Duration) {
    if pid == 0 {
        return;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let alive = tokio::task::spawn_blocking(move || is_pid_alive(pid))
            .await
            .unwrap_or(false);
        if !alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn next_priority_rank(state: &DaemonState) -> DaemonResult<i64> {
    let existing = state.storage.list_accounts().await?;
    Ok(existing
        .iter()
        .map(|a| a.priority_rank)
        .max()
        .map_or(0, |m| m.saturating_add(1)))
}

fn move_staged_home(src: &Path, dst: &Path) -> DaemonResult<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    if dst.exists() {
        safe_delete_account_home(dst)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_dir_recursive_regular(src, dst)?;
            let _ = safe_delete_account_home(src);
            Ok(())
        }
    }
}

fn copy_dir_recursive_regular(src: &Path, dst: &Path) -> DaemonResult<()> {
    fs::create_dir_all(dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_dir() {
            copy_dir_recursive_regular(&src_path, &dst_path)?;
        } else if meta.file_type().is_file() {
            fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(())
}

fn normalize_opt(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}
