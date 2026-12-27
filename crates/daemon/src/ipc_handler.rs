//! IPC server handler mapping all [`IpcRequest`] variants onto [`DaemonState`],
//! connection-scoped session locks, account leases, and atomic failover.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use agy_proxy_core::{
    AccountRouter, AuthStatus, ControlPlane, CooldownReason, CooldownRecord, CooldownScope,
    FailoverEventRecord, IPC_CAP_DRAIN_CLIENTS, IPC_PROTOCOL_VERSION, IpcClientRole, IpcErrorCode,
    IpcRequest, IpcResponse, MAX_CLIENT_DRAIN_TIMEOUT_SECS, PROXY_BINARY_VERSION,
    TurnOutcomeClassification, current_executable_fingerprint, validate_google_https_url,
};
use agy_proxy_ipc::{ConnectionId, IpcClientInfo, IpcConnectionSender, IpcServerHandler};
use agy_proxy_router::classify_model_group;
use agy_proxy_storage::NewFailoverEvent;
use chrono::Utc;

use crate::background::{
    get_or_probe_initialize, get_pool_usage, refresh_models_for_account,
    remove_session_artifacts_safely,
};
use crate::control::prune_missing_sessions_from_disk;
use crate::error::{DaemonError, DaemonResult, control_error_to_ipc_response};
use crate::flows::{
    abort_staged_login_account, commit_staged_login_account, create_staged_login_account,
    sync_drop_in_sentinel,
};
use crate::state::DaemonState;

/// Local IPC request handler backed by a shared [`DaemonState`].
#[derive(Clone, Debug)]
pub struct DaemonIpcHandler {
    state: Arc<DaemonState>,
}

impl DaemonIpcHandler {
    /// Wraps [`DaemonState`] for serving authenticated duplex IPC connections.
    pub fn new(state: Arc<DaemonState>) -> Self {
        Self { state }
    }
}

impl IpcServerHandler for DaemonIpcHandler {
    fn on_connect(
        &self,
        client: IpcClientInfo,
        sender: IpcConnectionSender,
    ) -> impl Future<Output = ()> + Send {
        let state = Arc::clone(&self.state);
        async move {
            state.register_ipc_connection(client, sender).await;
        }
    }

    fn handle_request(
        &self,
        client: &IpcClientInfo,
        request: IpcRequest,
    ) -> impl Future<Output = IpcResponse> + Send {
        let state = Arc::clone(&self.state);
        let client = client.clone();
        async move { dispatch_ipc_request(state, &client, request).await }
    }

    fn on_disconnect(&self, conn_id: ConnectionId) -> impl Future<Output = ()> + Send {
        let state = Arc::clone(&self.state);
        async move {
            state.unregister_ipc_connection(conn_id).await;
        }
    }
}

async fn dispatch_ipc_request(
    state: Arc<DaemonState>,
    client: &IpcClientInfo,
    request: IpcRequest,
) -> IpcResponse {
    match request {
        IpcRequest::Hello { .. } => IpcResponse::HelloAck {
            protocol_version: IPC_PROTOCOL_VERSION,
            daemon_pid: std::process::id(),
            binary_version: PROXY_BINARY_VERSION.to_owned(),
            binary_fingerprint: current_executable_fingerprint(),
            capabilities: vec![IPC_CAP_DRAIN_CLIENTS.to_owned()],
        },

        IpcRequest::Ping => IpcResponse::Ok,

        IpcRequest::Shutdown => {
            tracing::info!(conn_id = %client.conn_id, pid = client.client_pid, "received IPC shutdown request");
            state.shutdown_token.cancel();
            IpcResponse::Ok
        }

        IpcRequest::DrainClients {
            reason,
            timeout_ms,
            shutdown_after,
            force_kill_after_timeout,
        } => {
            let clamped_ms = timeout_ms.min(MAX_CLIENT_DRAIN_TIMEOUT_SECS.saturating_mul(1000));
            let report = state
                .drain_acp_clients(
                    &reason,
                    Duration::from_millis(clamped_ms),
                    shutdown_after,
                    force_kill_after_timeout,
                    client.client_pid,
                )
                .await;
            if shutdown_after {
                tracing::info!(
                    conn_id = %client.conn_id,
                    pid = client.client_pid,
                    notified = report.notified_clients,
                    drained = report.drained_clients,
                    force_terminated = report.force_terminated_pids.len(),
                    remaining = report.remaining_clients.len(),
                    "completed client drain; triggering daemon shutdown"
                );
                state.shutdown_token.cancel();
            }
            IpcResponse::ClientsDrained(report)
        }

        IpcRequest::GetSettings => match state.get_settings().await {
            Ok(settings) => IpcResponse::Settings(settings),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::UpdateSettings { patch } => match state.update_settings(patch).await {
            Ok(settings) => IpcResponse::Settings(settings),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::GetRuntimeProxyConfig => {
            if client.client_role != IpcClientRole::AcpProxy {
                return IpcResponse::error(
                    IpcErrorCode::Forbidden,
                    "GetRuntimeProxyConfig is restricted to ACP proxy workers",
                );
            }
            match state.storage.get_proxy_runtime_config().await {
                Ok(cfg) => IpcResponse::RuntimeProxyConfig(cfg),
                Err(err) => DaemonError::Storage(err).into_ipc_response(),
            }
        }

        IpcRequest::TestProxy { request } => match state.test_proxy(request).await {
            Ok(result) => IpcResponse::ProxyTest(result),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::GetCachedInitialize { agy_binary } => {
            match get_or_probe_initialize(&state, agy_binary.as_deref()).await {
                Ok(cached) => IpcResponse::CachedInitialize {
                    initialize_json: cached.initialize_json,
                    key: cached.key,
                    agy_version: cached.agy_version,
                    authenticated_accounts: cached.authenticated_accounts,
                },
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::GetUnionModelCatalog => match state.router.union_catalog().await {
            Ok(catalog) => IpcResponse::UnionCatalog(catalog),
            Err(err) => DaemonError::Routing(err).into_ipc_response(),
        },

        IpcRequest::SyncAccountModels { account_id, models } => {
            match handle_sync_account_models(&state, &account_id, models).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::RefreshAccountModels { account_id } => {
            match refresh_models_for_account(&state, &account_id).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::AcquireSessionLock {
            session_id,
            requested_model: _,
            owner_pid,
        } => {
            match handle_acquire_session_lock(&state, client.conn_id, &session_id, owner_pid).await
            {
                Ok(resp) => resp,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::UpdateSessionUpstreamPid {
            session_id,
            upstream_pid,
        } => {
            if let Err(err) = validate_session_id_key(&session_id) {
                return err.into_ipc_response();
            }
            match state.leases.update_session_upstream_pid(
                client.conn_id,
                &session_id,
                upstream_pid,
            ) {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::ReleaseSessionLock { session_id } => {
            if let Err(err) = validate_session_id_key(&session_id) {
                return err.into_ipc_response();
            }
            match state
                .leases
                .release_session_lock(client.conn_id, &session_id)
            {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::AcquireAccountLease {
            session_id,
            requested_model,
            preferred_account_id,
            excluded_accounts,
            allow_cooled_down_for_non_prompt,
        } => {
            match handle_acquire_account_lease(
                &state,
                client.conn_id,
                &session_id,
                requested_model.as_deref(),
                preferred_account_id.as_ref(),
                excluded_accounts,
                allow_cooled_down_for_non_prompt,
            )
            .await
            {
                Ok(resp) => resp,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::ReleaseAccountLease {
            session_id,
            account_id,
        } => {
            if let Err(err) = validate_session_id_key(&session_id) {
                return err.into_ipc_response();
            }
            state
                .leases
                .release_lease(client.conn_id, &session_id, Some(&account_id));
            state.emit_event(agy_proxy_core::UiEvent::AccountUpdated {
                account_id: account_id.clone(),
            });
            state.emit_overview_if_subscribed().await;
            state.wake_scheduler();
            IpcResponse::Ok
        }

        IpcRequest::FailoverLease {
            session_id,
            failed_account_id,
            requested_model,
            reason,
            cooldown_scope,
            cooldown_reason,
            reset_at,
            mark_auth_status,
            excluded_accounts,
            detail,
        } => {
            match handle_failover_lease(
                &state,
                client.conn_id,
                FailoverParams {
                    session_id,
                    failed_account_id,
                    requested_model,
                    reason,
                    cooldown_scope,
                    cooldown_reason,
                    reset_at,
                    mark_auth_status,
                    excluded_accounts,
                    detail,
                },
            )
            .await
            {
                Ok(resp) => resp,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::RecordTurnOutcome {
            session_id,
            account_id,
            model_id,
            classification,
        } => {
            match handle_record_turn_outcome(
                &state,
                &session_id,
                &account_id,
                model_id.as_deref(),
                classification,
            )
            .await
            {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::SaveSessionState { state: sess } => {
            if let Err(err) = validate_session_id_key(&sess.session_id) {
                return err.into_ipc_response();
            }
            let session_id = sess.session_id.clone();
            match state.storage.upsert_session(sess).await {
                Ok(_) => {
                    state.emit_event(agy_proxy_core::UiEvent::SessionUpdated { session_id });
                    IpcResponse::Ok
                }
                Err(err) => DaemonError::Storage(err).into_ipc_response(),
            }
        }

        IpcRequest::GetSessionState { session_id } => {
            if let Err(err) = validate_session_id_key(&session_id) {
                return err.into_ipc_response();
            }
            match state.storage.get_session(&session_id).await {
                Ok(found) => IpcResponse::SessionState(found),
                Err(err) => DaemonError::Storage(err).into_ipc_response(),
            }
        }

        IpcRequest::PruneMissingSessions {
            existing_session_ids,
        } => {
            let res = if existing_session_ids.is_empty() {
                prune_missing_sessions_from_disk(&state).await
            } else {
                state
                    .storage
                    .prune_missing_sessions(&existing_session_ids)
                    .await
                    .map_err(DaemonError::from)
            };
            match res {
                Ok(_) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::DeleteSession { session_id } => {
            match handle_delete_session(&state, client.conn_id, &session_id).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::GetPoolUsage {
            wait_for_cold_probe,
            max_wait_ms,
        } => match get_pool_usage(&state, wait_for_cold_probe, max_wait_ms).await {
            Ok(usage) => IpcResponse::PoolUsage(usage),
            Err(err) => err.into_ipc_response(),
        },

        IpcRequest::CreateStagedLoginAccount {
            label,
            email_hint,
            notes,
            tier,
        } => match create_staged_login_account(&state, label, email_hint, notes, tier).await {
            Ok((staged_id, gemini_home)) => IpcResponse::StagedLoginAccount {
                staged_id,
                gemini_home,
            },
            Err(err) => err.into_ipc_response(),
        },

        IpcRequest::CommitStagedLoginAccount {
            staged_id,
            gemini_home,
            agy_version,
        } => {
            match commit_staged_login_account(&state, &staged_id, &gemini_home, agy_version).await {
                Ok(account) => IpcResponse::CommittedAccount(account),
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::AbortStagedLoginAccount { staged_id } => {
            match abort_staged_login_account(&state, &staged_id).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => err.into_ipc_response(),
            }
        }

        IpcRequest::SyncDropInSentinel => match sync_drop_in_sentinel(&state).await {
            Ok(_) => IpcResponse::Ok,
            Err(err) => err.into_ipc_response(),
        },

        IpcRequest::NotifyAccountLeaseDrained {
            account_id,
            session_id,
        } => {
            if let Err(err) = validate_session_id_key(&session_id) {
                return err.into_ipc_response();
            }
            state
                .leases
                .notify_account_lease_drained(client.conn_id, &session_id, &account_id);
            state.emit_event(agy_proxy_core::UiEvent::AccountUpdated { account_id });
            state.emit_overview_if_subscribed().await;
            state.wake_scheduler();
            IpcResponse::Ok
        }

        IpcRequest::Overview => match state.overview().await {
            Ok(overview) => IpcResponse::Overview(overview),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::ListAccounts => match state.list_accounts().await {
            Ok(accounts) => IpcResponse::Accounts(accounts),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::StartLogin { req } => match state.start_login(req).await {
            Ok(flow) => IpcResponse::LoginFlow(flow),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::GetLoginFlow { flow_id } => match state.get_login_flow(&flow_id).await {
            Ok(flow) => IpcResponse::LoginFlow(flow),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::SubmitLogin {
            flow_id,
            code_or_url,
        } => match state.submit_login(&flow_id, &code_or_url).await {
            Ok(flow) => IpcResponse::LoginFlow(flow),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::CancelLogin { flow_id } => match state.cancel_login(&flow_id).await {
            Ok(flow) => IpcResponse::LoginFlow(flow),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::RefreshAuth { account_id } => match state.refresh_auth(&account_id).await {
            Ok(flow) => IpcResponse::LoginFlow(flow),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::RefreshQuota { account_id } => {
            match state.refresh_quota(account_id.as_ref()).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => control_error_to_ipc_response(err),
            }
        }

        IpcRequest::ClearCooldown { account_id } => match state.clear_cooldown(&account_id).await {
            Ok(()) => IpcResponse::Ok,
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::ReorderAccounts { ordered_ids } => {
            match state.reorder_accounts(&ordered_ids).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => control_error_to_ipc_response(err),
            }
        }

        IpcRequest::UpdateAccount { account_id, patch } => {
            match state.update_account(&account_id, patch).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => control_error_to_ipc_response(err),
            }
        }

        IpcRequest::DeleteAccount {
            account_id,
            force_drain,
        } => match state.delete_account(&account_id, force_drain).await {
            Ok(()) => IpcResponse::Ok,
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::ListModelGroupOverrides => match state.list_model_group_overrides().await {
            Ok(overrides) => IpcResponse::ModelGroupOverrides(overrides),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::SetModelGroupOverrides { overrides } => {
            match state.set_model_group_overrides(overrides).await {
                Ok(()) => IpcResponse::Ok,
                Err(err) => control_error_to_ipc_response(err),
            }
        }

        IpcRequest::Doctor { repair_links } => match state.doctor(repair_links).await {
            Ok(report) => IpcResponse::Doctor(report),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::ListSessions => match state.list_sessions().await {
            Ok(sessions) => IpcResponse::Sessions(sessions),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::ListFailoverEvents { limit } => match state.list_failover_events(limit).await {
            Ok(events) => IpcResponse::FailoverEvents(events),
            Err(err) => control_error_to_ipc_response(err),
        },

        IpcRequest::EnsureWebUi { bind_host, port } => {
            match state.ensure_web_ui(bind_host.as_deref(), port).await {
                Ok((web_ui_url, bound_addrs)) => IpcResponse::WebUiReady {
                    web_ui_url,
                    bound_addrs,
                },
                Err(err) => err.into_ipc_response(),
            }
        }
    }
}

struct FailoverParams {
    session_id: String,
    failed_account_id: agy_proxy_core::AccountId,
    requested_model: Option<String>,
    reason: agy_proxy_core::SwitchReason,
    cooldown_scope: Option<CooldownScope>,
    cooldown_reason: Option<CooldownReason>,
    reset_at: Option<chrono::DateTime<Utc>>,
    mark_auth_status: Option<AuthStatus>,
    excluded_accounts: Vec<agy_proxy_core::AccountId>,
    detail: Option<String>,
}

async fn handle_sync_account_models(
    state: &DaemonState,
    account_id: &agy_proxy_core::AccountId,
    models: Vec<agy_proxy_core::ModelEntitlement>,
) -> DaemonResult<()> {
    if state.storage.get_account(account_id).await?.is_none() {
        return Err(DaemonError::NotFound(format!(
            "account '{account_id}' not found"
        )));
    }
    state
        .storage
        .replace_account_models(account_id, models)
        .await?;
    state.emit_event(agy_proxy_core::UiEvent::AccountUpdated {
        account_id: account_id.clone(),
    });
    state
        .push_to_all_clients(agy_proxy_core::IpcPushEvent::CatalogOrSettingsUpdated)
        .await;
    Ok(())
}

async fn handle_acquire_session_lock(
    state: &DaemonState,
    conn_id: ConnectionId,
    session_id: &str,
    owner_pid: u32,
) -> DaemonResult<IpcResponse> {
    validate_session_id_key(session_id)?;
    state
        .leases
        .acquire_session_lock(conn_id, session_id, owner_pid)
        .await?;
    let existing_state = state.storage.get_session(session_id).await?;
    Ok(IpcResponse::SessionLockAcquired {
        session_id: session_id.to_owned(),
        existing_state,
    })
}

async fn handle_acquire_account_lease(
    state: &DaemonState,
    conn_id: ConnectionId,
    session_id: &str,
    requested_model: Option<&str>,
    preferred_account_id: Option<&agy_proxy_core::AccountId>,
    excluded_accounts: Vec<agy_proxy_core::AccountId>,
    allow_cooled_down_for_non_prompt: bool,
) -> DaemonResult<IpcResponse> {
    validate_session_id_key(session_id)?;
    let _routing_guard = state.leases.lock_routing().await;
    state
        .leases
        .ensure_session_unlocked_or_owned(conn_id, session_id)?;

    let mut excluded_set: HashSet<agy_proxy_core::AccountId> =
        excluded_accounts.into_iter().collect();
    excluded_set.extend(state.leases.draining_accounts());

    let active_leases = state.leases.active_lease_counts();
    let decision = state
        .router
        .select_account(
            requested_model,
            preferred_account_id,
            &excluded_set,
            &active_leases,
            allow_cooled_down_for_non_prompt,
        )
        .await?;

    state
        .leases
        .acquire_lease(conn_id, session_id, decision.account.id.clone())?;

    let account_id = decision.account.id.clone();
    drop(_routing_guard);

    state.emit_event(agy_proxy_core::UiEvent::AccountUpdated { account_id });
    state.emit_overview_if_subscribed().await;
    state.wake_scheduler();

    Ok(IpcResponse::AccountLeaseAcquired { decision })
}

async fn handle_failover_lease(
    state: &DaemonState,
    conn_id: ConnectionId,
    params: FailoverParams,
) -> DaemonResult<IpcResponse> {
    validate_session_id_key(&params.session_id)?;
    let _routing_guard = state.leases.lock_routing().await;
    state
        .leases
        .ensure_session_unlocked_or_owned(conn_id, &params.session_id)?;

    let now = Utc::now();

    // 1. Persist cooldown and/or auth status on `failed_account_id`.
    if let Some(scope) = params.cooldown_scope {
        let cooldown = CooldownRecord {
            account_id: params.failed_account_id.clone(),
            scope,
            reason: params
                .cooldown_reason
                .unwrap_or(CooldownReason::RateLimited429),
            reset_at: params.reset_at,
            created_at: now,
        };
        state.storage.upsert_cooldown(cooldown).await?;
        if let Some(reset_ts) = params.reset_at {
            state
                .quota_scheduler
                .observe_reset_at(&params.failed_account_id, reset_ts)
                .await;
        }
    }

    let mut auth_status_changed = false;
    if let Some(auth_status) = params.mark_auth_status {
        let sanitized = match auth_status {
            AuthStatus::ValidationRequired(validation_url) => AuthStatus::ValidationRequired(
                validate_google_https_url(&validation_url).unwrap_or_default(),
            ),
            other => other,
        };
        if state
            .storage
            .get_account(&params.failed_account_id)
            .await?
            .is_some()
        {
            state
                .storage
                .set_account_auth_status(&params.failed_account_id, sanitized, Some(now))
                .await?;
            auth_status_changed = true;
        }
    }

    let _ = state
        .router
        .record_failure(&params.failed_account_id, now)
        .await;

    // 2. Release `failed_account_id` lease for `(conn_id, session_id)`.
    state
        .leases
        .release_lease(conn_id, &params.session_id, Some(&params.failed_account_id));

    // 3. Select next eligible account under serialized critical section.
    let mut excluded_set: HashSet<agy_proxy_core::AccountId> =
        params.excluded_accounts.into_iter().collect();
    excluded_set.insert(params.failed_account_id.clone());
    excluded_set.extend(state.leases.draining_accounts());

    let active_leases = state.leases.active_lease_counts();
    let decision = match state
        .router
        .select_account(
            params.requested_model.as_deref(),
            None,
            &excluded_set,
            &active_leases,
            false,
        )
        .await
    {
        Ok(decision) => decision,
        Err(err) => {
            drop(_routing_guard);
            if auth_status_changed {
                let _ = sync_drop_in_sentinel(state).await;
            }
            state.emit_event(agy_proxy_core::UiEvent::AccountUpdated {
                account_id: params.failed_account_id,
            });
            state.emit_overview_if_subscribed().await;
            state.wake_scheduler();
            return Err(DaemonError::Routing(err));
        }
    };

    // 4. Acquire replacement lease on selected account.
    state
        .leases
        .acquire_lease(conn_id, &params.session_id, decision.account.id.clone())?;

    // 5. Record `failover_events` row and update persisted session owner if present.
    let failover_event_id = state
        .storage
        .record_failover_event(NewFailoverEvent {
            session_id: params.session_id.clone(),
            from_account_id: Some(params.failed_account_id.clone()),
            to_account_id: decision.account.id.clone(),
            model_id: params.requested_model.clone(),
            reason: params.reason,
            detail: params.detail.clone(),
            created_at: now,
        })
        .await?;

    if let Some(mut existing_sess) = state.storage.get_session(&params.session_id).await? {
        existing_sess.active_account_id = decision.account.id.clone();
        existing_sess.updated_at = now;
        let _ = state.storage.upsert_session(existing_sess).await;
    }

    drop(_routing_guard);

    if auth_status_changed {
        let _ = sync_drop_in_sentinel(state).await;
    }

    state.emit_event(agy_proxy_core::UiEvent::FailoverRecorded(
        FailoverEventRecord {
            id: failover_event_id,
            session_id: params.session_id,
            from_account_id: Some(params.failed_account_id.clone()),
            to_account_id: decision.account.id.clone(),
            model_id: params.requested_model,
            reason: params.reason,
            detail: params.detail,
            created_at: now,
        },
    ));
    state.emit_event(agy_proxy_core::UiEvent::AccountUpdated {
        account_id: params.failed_account_id,
    });
    state.emit_event(agy_proxy_core::UiEvent::AccountUpdated {
        account_id: decision.account.id.clone(),
    });
    state.emit_overview_if_subscribed().await;
    state.wake_scheduler();

    Ok(IpcResponse::FailoverLeaseGranted {
        decision,
        failover_event_id,
    })
}

async fn handle_record_turn_outcome(
    state: &DaemonState,
    session_id: &str,
    account_id: &agy_proxy_core::AccountId,
    model_id: Option<&str>,
    classification: TurnOutcomeClassification,
) -> DaemonResult<()> {
    validate_session_id_key(session_id)?;
    let now = Utc::now();

    match classification {
        TurnOutcomeClassification::Completed => {
            let _ = state.router.clear_failure(account_id).await;
            if let Some(mut existing_sess) = state.storage.get_session(session_id).await? {
                existing_sess.last_turn_at = Some(now);
                existing_sess.updated_at = now;
                let _ = state.storage.upsert_session(existing_sess).await;
            }
            state.emit_event(agy_proxy_core::UiEvent::SessionUpdated {
                session_id: session_id.to_owned(),
            });
            return Ok(());
        }
        TurnOutcomeClassification::QuotaExhausted {
            group_hint,
            reset_at,
        } => {
            let overrides = state.storage.list_model_group_overrides().await?;
            let scope = group_hint
                .or_else(|| model_id.and_then(|m| classify_model_group(m, &overrides)))
                .map(CooldownScope::Group)
                .unwrap_or(CooldownScope::Global);
            state
                .storage
                .upsert_cooldown(CooldownRecord {
                    account_id: account_id.clone(),
                    scope,
                    reason: CooldownReason::QuotaExhausted,
                    reset_at,
                    created_at: now,
                })
                .await?;
            if let Some(reset_ts) = reset_at {
                state
                    .quota_scheduler
                    .observe_reset_at(account_id, reset_ts)
                    .await;
            }
            let _ = state.router.record_failure(account_id, now).await;
        }
        TurnOutcomeClassification::ValidationRequired { validation_url } => {
            let sanitized = validation_url
                .as_deref()
                .and_then(validate_google_https_url)
                .unwrap_or_default();
            if state.storage.get_account(account_id).await?.is_some() {
                state
                    .storage
                    .set_account_auth_status(
                        account_id,
                        AuthStatus::ValidationRequired(sanitized),
                        Some(now),
                    )
                    .await?;
                let _ = sync_drop_in_sentinel(state).await;
            }
            state
                .storage
                .upsert_cooldown(CooldownRecord {
                    account_id: account_id.clone(),
                    scope: CooldownScope::Global,
                    reason: CooldownReason::ValidationRequired,
                    reset_at: None,
                    created_at: now,
                })
                .await?;
            let _ = state.router.record_failure(account_id, now).await;
        }
        TurnOutcomeClassification::UnentitledModel404 => {
            if let Some(model) = model_id {
                state
                    .storage
                    .upsert_cooldown(CooldownRecord {
                        account_id: account_id.clone(),
                        scope: CooldownScope::Model(model.to_owned()),
                        reason: CooldownReason::UnentitledModel404,
                        reset_at: None,
                        created_at: now,
                    })
                    .await?;
            }
            let _ = state.router.record_failure(account_id, now).await;
        }
        TurnOutcomeClassification::AccountAuthFailed {
            subscription_required,
        } => {
            let next_auth = if subscription_required {
                AuthStatus::SubscriptionRequired
            } else {
                AuthStatus::Unauthenticated
            };
            if state.storage.get_account(account_id).await?.is_some() {
                state
                    .storage
                    .set_account_auth_status(account_id, next_auth, Some(now))
                    .await?;
                let _ = sync_drop_in_sentinel(state).await;
            }
            let _ = state.router.record_failure(account_id, now).await;
        }
        TurnOutcomeClassification::TransientEdge404
        | TurnOutcomeClassification::BrokenSessionSignature
        | TurnOutcomeClassification::BrokenSessionMedia { .. }
        | TurnOutcomeClassification::ProviderError { .. } => {
            // Never record cooldowns or account auth errors for transient edge 404s,
            // corrupted thinking signatures or invalid media (`threadDisposition: broken`),
            // or generic errors.
            return Ok(());
        }
    }

    state.emit_event(agy_proxy_core::UiEvent::AccountUpdated {
        account_id: account_id.clone(),
    });
    state.emit_overview_if_subscribed().await;
    state.wake_scheduler();
    Ok(())
}

async fn handle_delete_session(
    state: &DaemonState,
    conn_id: ConnectionId,
    session_id: &str,
) -> DaemonResult<()> {
    validate_session_id_key(session_id)?;
    state
        .leases
        .ensure_session_unlocked_or_owned(conn_id, session_id)?;

    let settings = state.storage.get_settings(&state.data_dir).await?;
    let shared_root = settings.canonical_shared_root;
    let sid_owned = session_id.to_owned();
    tokio::task::spawn_blocking(move || remove_session_artifacts_safely(&shared_root, &sid_owned))
        .await
        .map_err(|err| DaemonError::Internal(format!("session deletion panicked: {err}")))??;

    state.storage.delete_session(session_id).await?;
    Ok(())
}

fn validate_session_id_key(session_id: &str) -> DaemonResult<()> {
    let trimmed = session_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(DaemonError::InvalidInput(format!(
            "invalid session_id '{session_id}'"
        )));
    }
    Ok(())
}
