//! Shared `BackgroundAgySemaphore` operations: cached `InitializeResponse` probing,
//! per-account model catalog discovery, cold-cache `usage --json` wait, and tiered quota polling.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agy_proxy_acp_protocol::{
    AcpGeneration, AcpReader, AcpWriter, AuthLoginRequest, ContentBlock, DeleteSessionRequest,
    Implementation, InitializeRequest, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcRequest,
    JsonRpcResponse, NewSessionRequest, PromptRequest, PromptResponse, SessionConfigOption,
    SessionSetupResponse, SessionUpdate, SessionUpdateEnvelope, SetConfigOptionRequest,
    SetConfigOptionResponse, SetSessionModelRequest, detect_generation, find_model_config_option,
    find_thought_level_config_option, methods,
};
use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, ANTIGRAVITY_USAGE_MIN_VERSION, AccountId, AccountTestRequest,
    AccountTestResult, AuthStatus, CachedBinaryKey, CooldownReason, CooldownScope, IpcPushEvent,
    MAX_ACCOUNT_TEST_PROMPT_BYTES, ModelEntitlement, PROXY_BINARY_VERSION, PROXY_SETTINGS_JSON,
    PoolUsageOutput, QuotaSource, SETTINGS_FILENAME, ThoughtLevelOption, TurnOutcomeClassification,
    UiEvent, normalize_path_best_effort, tmp_root, validate_google_https_url,
};
use agy_proxy_quota::{
    DEFAULT_USAGE_PROBE_TIMEOUT, QuotaError, RefreshTrigger, ScheduledProbe, SchedulerPoolInput,
    TurnStepBaseline, aggregate_pool_usage, classify_rpc_error, classify_step_and_stop_reason,
    has_regular_oauth_token, inspect_turn_outcome_detailed, is_valid_session_id,
    probe_account_usage, select_due_accounts, snapshot_baseline,
};
use agy_proxy_runtime::{
    DEFAULT_SHUTDOWN_GRACE, DiscoveredAgyBinary, EnvMode, IsolatedTempDir, ManagedAgyProcess,
    build_spawn_env_for_platform, clean_process_path_arg, provision_account_home,
};
use chrono::Utc;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt as _, BufReader};
use tokio::process::ChildStderr;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::control::paths_equal_platform;
use crate::error::{DaemonError, DaemonResult};
use crate::flows::sync_drop_in_sentinel;
use crate::state::DaemonState;

const INIT_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const MODEL_PROBE_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const ACCOUNT_TEST_PROMPT_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_ACCOUNT_TEST_RESPONSE_BYTES: usize = 32_768;
const MAX_COLD_USAGE_WAIT_MS: u64 = 25_000;

/// Result returned by [`get_or_probe_initialize`].
#[derive(Debug, Clone)]
pub struct CachedInitializeInfo {
    /// Cached or freshly probed `InitializeResponse` JSON payload.
    pub initialize_json: Option<Value>,
    /// Cache key corresponding to `initialize_json`.
    pub key: Option<CachedBinaryKey>,
    /// Upstream `agy --version`, if known.
    pub agy_version: Option<String>,
    /// Count of enabled authenticated accounts currently in the pool.
    pub authenticated_accounts: usize,
}

/// Returns a cached upstream `InitializeResponse` when `CachedBinaryKey` matches the current
/// `agy` binary on disk, or acquires `BackgroundAgySemaphore` and probes `agy acp` once in a
/// temporary isolated `GEMINI_HOME` when stale or missing.
pub async fn get_or_probe_initialize(
    state: &DaemonState,
    agy_binary_override: Option<&Path>,
) -> DaemonResult<CachedInitializeInfo> {
    let authenticated_accounts = count_authenticated_accounts(state).await?;
    let _probe_guard = state.init_probe_mutex.lock().await;

    let settings = state.storage.get_settings(&state.data_dir).await?;
    let discovered = match state.resolve_agy_binary_fresh(agy_binary_override).await {
        Ok(bin) => bin,
        Err(err) => {
            if agy_binary_override.is_some() || settings.agy_binary_path.is_some() {
                return Err(err);
            }
            tracing::warn!(error = %err, "upstream agy binary unavailable during initialize probe");
            return Ok(CachedInitializeInfo {
                initialize_json: settings.cached_initialize_json,
                key: settings.cached_initialize_key,
                agy_version: None,
                authenticated_accounts,
            });
        }
    };

    let current_key = discovered.to_cached_binary_key();
    if let (Some(cached_json), Some(cached_key)) = (
        settings.cached_initialize_json.as_ref(),
        settings.cached_initialize_key.as_ref(),
    ) && cached_binary_keys_match(cached_key, &current_key)
    {
        return Ok(CachedInitializeInfo {
            initialize_json: Some(cached_json.clone()),
            key: Some(cached_key.clone()),
            agy_version: current_key.agy_version,
            authenticated_accounts,
        });
    }

    let _permit = state.background_semaphore.acquire_owned().await?;
    let init_json = probe_initialize_response(state, &discovered).await?;

    state
        .storage
        .save_cached_initialize(Some(init_json.clone()), Some(current_key.clone()))
        .await?;

    Ok(CachedInitializeInfo {
        initialize_json: Some(init_json),
        key: Some(current_key.clone()),
        agy_version: current_key.agy_version,
        authenticated_accounts,
    })
}

fn cached_binary_keys_match(cached: &CachedBinaryKey, current: &CachedBinaryKey) -> bool {
    paths_equal_platform(&cached.path, &current.path)
        && cached.size_bytes == current.size_bytes
        && cached.modified_unix_ms == current.modified_unix_ms
        && cached.agy_version == current.agy_version
}

async fn probe_initialize_response(
    state: &DaemonState,
    discovered: &DiscoveredAgyBinary,
) -> DaemonResult<Value> {
    let runtime_proxy = state.storage.get_proxy_runtime_config().await?;
    let tmp_base = tmp_root(&state.data_dir);
    let probe_home = IsolatedTempDir::create(&tmp_base)?;
    prepare_probe_home(probe_home.path())?;

    let proc_temp = IsolatedTempDir::create(&tmp_base)?;
    let env = build_spawn_env_for_platform(
        state.base_env.iter().cloned(),
        EnvMode::Acp {
            gemini_home: probe_home.path(),
            temp_dir: proc_temp.path(),
        },
        Some(&runtime_proxy),
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let clean_home = clean_process_path_arg(probe_home.path());
    let args = vec![
        "acp".to_owned(),
        "--gemini-dir".to_owned(),
        clean_home.to_string_lossy().into_owned(),
        "--app-data-dir".to_owned(),
        ANTIGRAVITY_APP_DATA_DIR.to_owned(),
    ];

    let cwd = clean_process_path_arg(proc_temp.path());
    let mut process = ManagedAgyProcess::spawn(&discovered.path, args, &cwd, env, proc_temp)?;

    let res = run_initialize_handshake(&mut process).await;
    let _ = process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
    let _ = probe_home.retire_and_wait().await;
    res
}

async fn run_initialize_handshake(process: &mut ManagedAgyProcess) -> DaemonResult<Value> {
    let stdin = process
        .take_stdin()
        .ok_or_else(|| DaemonError::Internal("probe agy stdin pipe unavailable".to_owned()))?;
    let stdout = process
        .take_stdout()
        .ok_or_else(|| DaemonError::Internal("probe agy stdout pipe unavailable".to_owned()))?;
    let stderr_task = process.take_stderr().map(spawn_silent_stderr_drain);

    let mut writer = AcpWriter::new(stdin);
    let mut reader = AcpReader::new(BufReader::new(stdout));

    let req = negotiating_initialize_request();
    let rpc_req = JsonRpcRequest::from_params(JsonRpcId::from(1), methods::INITIALIZE, &req)?;
    writer.write_request(&rpc_req).await?;

    let mut captured_notifications = Vec::new();
    let result = send_and_await_response(
        &mut reader,
        &JsonRpcId::from(1),
        INIT_PROBE_TIMEOUT,
        &mut captured_notifications,
    )
    .await;

    drop(writer);
    drop(reader);
    if let Some(task) = stderr_task {
        let _ = task.await;
    }

    result
}

/// Probes `account_id`'s live `agy acp` process under `BackgroundAgySemaphore` to discover all
/// offered models and each model's per-model `thought_level` options, cleans up the disposable
/// probe session files, persists `ModelEntitlement`s, and broadcasts catalog update events.
pub async fn refresh_models_for_account(
    state: &DaemonState,
    account_id: &AccountId,
) -> DaemonResult<()> {
    let account = state
        .storage
        .get_account(account_id)
        .await?
        .ok_or_else(|| DaemonError::NotFound(format!("account '{account_id}' not found")))?;

    if !account.auth_status.is_authenticated() {
        let can_recover = account.auth_status == AuthStatus::Unauthenticated
            && has_regular_oauth_token(&account.gemini_home);
        if !can_recover {
            return Err(DaemonError::PreconditionFailed(format!(
                "account '{account_id}' is not authenticated"
            )));
        }
    }
    if state.leases.is_draining(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently draining"
        )));
    }

    let settings = state.storage.get_settings(&state.data_dir).await?;
    let account_home = account.gemini_home.clone();
    let shared_root = settings.canonical_shared_root.clone();
    let user_gemini = state.user_gemini_dir.clone();
    tokio::task::spawn_blocking(move || {
        provision_account_home(&account_home, &shared_root, user_gemini.as_deref())
    })
    .await
    .map_err(|err| DaemonError::Internal(format!("account provisioning task panicked: {err}")))??;

    let discovered = state.resolve_agy_binary_fresh(None).await?;
    let ver_str = discovered.version.as_ref().map(ToString::to_string);
    if ver_str != account.agy_version {
        let _ = state
            .storage
            .set_account_agy_version(account_id, ver_str)
            .await;
    }

    let _permit = state.background_semaphore.acquire_owned().await?;
    if state.leases.is_draining(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently draining"
        )));
    }

    let runtime_proxy = state.storage.get_proxy_runtime_config().await?;
    let tmp_base = tmp_root(&state.data_dir);
    let proc_temp = IsolatedTempDir::create(&tmp_base)?;
    let env = build_spawn_env_for_platform(
        state.base_env.iter().cloned(),
        EnvMode::Acp {
            gemini_home: &account.gemini_home,
            temp_dir: proc_temp.path(),
        },
        Some(&runtime_proxy),
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let clean_home = clean_process_path_arg(&account.gemini_home);
    let args = vec![
        "acp".to_owned(),
        "--gemini-dir".to_owned(),
        clean_home.to_string_lossy().into_owned(),
        "--app-data-dir".to_owned(),
        ANTIGRAVITY_APP_DATA_DIR.to_owned(),
    ];

    let mut process =
        ManagedAgyProcess::spawn(&discovered.path, args, &clean_home, env, proc_temp)?;

    let mut probe_session_id: Option<String> = None;
    let probe_res = run_model_discovery_session(
        state,
        account_id,
        &mut process,
        &clean_home,
        &mut probe_session_id,
    )
    .await;

    let _ = process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;

    if let Some(sid) = probe_session_id.as_deref() {
        let shared = settings.canonical_shared_root.clone();
        let sid_owned = sid.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            remove_session_artifacts_safely(&shared, &sid_owned)
        })
        .await;
        let _ = state.storage.delete_session(sid).await;
    }

    let (entitlements, detected_tier) = probe_res?;
    state
        .storage
        .replace_account_models(account_id, entitlements)
        .await?;
    if !state.leases.is_draining(account_id)
        && let Ok(Some(latest)) = state.storage.get_account(account_id).await
        && latest.auth_status == AuthStatus::Unauthenticated
        && has_regular_oauth_token(&latest.gemini_home)
    {
        let _ = state
            .storage
            .set_account_auth_status(account_id, AuthStatus::Authenticated, Some(Utc::now()))
            .await;
        state.router.clear_failure(account_id).await;
        let _ = sync_drop_in_sentinel(state).await;
        state.wake_scheduler();
    }
    let home = account.gemini_home.clone();
    let log_email = tokio::task::spawn_blocking(move || {
        agy_proxy_runtime::discover_email_from_account_logs(&home)
    })
    .await
    .ok()
    .flatten();
    let email_update = if log_email.is_some() && log_email != account.discovered_email {
        Some(log_email)
    } else {
        None
    };
    let tier_update = match detected_tier {
        Some(tier) if account.detected_tier.as_deref() != Some(tier.as_str()) => Some(Some(tier)),
        _ => None,
    };
    if email_update.is_some() || tier_update.is_some() {
        tracing::debug!(
            account_id = %account_id,
            updated_email = email_update.is_some(),
            updated_tier = tier_update.is_some(),
            "persisted discovered account metadata after model refresh"
        );
        let _ = state
            .storage
            .set_account_discovered_metadata(account_id, email_update, tier_update)
            .await;
    }

    state.emit_event(UiEvent::AccountUpdated {
        account_id: account_id.clone(),
    });
    state.emit_overview_if_subscribed().await;
    state
        .push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
        .await;

    Ok(())
}

async fn run_model_discovery_session(
    state: &DaemonState,
    account_id: &AccountId,
    process: &mut ManagedAgyProcess,
    cwd: &Path,
    probe_session_id_out: &mut Option<String>,
) -> DaemonResult<(Vec<ModelEntitlement>, Option<String>)> {
    let stdin = process
        .take_stdin()
        .ok_or_else(|| DaemonError::Internal("model probe stdin pipe unavailable".to_owned()))?;
    let stdout = process
        .take_stdout()
        .ok_or_else(|| DaemonError::Internal("model probe stdout pipe unavailable".to_owned()))?;
    let stderr_task = process.take_stderr().map(spawn_silent_stderr_drain);

    let mut writer = AcpWriter::new(stdin);
    let mut reader = AcpReader::new(BufReader::new(stdout));
    let mut next_id: i32 = 1;

    let res = discover_models_rpc_loop(
        state,
        account_id,
        &mut writer,
        &mut reader,
        &mut next_id,
        cwd,
        probe_session_id_out,
    )
    .await;

    drop(writer);
    drop(reader);
    if let Some(task) = stderr_task {
        let _ = task.await;
    }

    res
}

async fn discover_models_rpc_loop<W, R>(
    state: &DaemonState,
    account_id: &AccountId,
    writer: &mut AcpWriter<W>,
    reader: &mut AcpReader<BufReader<R>>,
    next_id: &mut i32,
    cwd: &Path,
    probe_session_id_out: &mut Option<String>,
) -> DaemonResult<(Vec<ModelEntitlement>, Option<String>)>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    let init_id = allocate_rpc_id(next_id);
    let init_req = negotiating_initialize_request();
    let init_rpc = JsonRpcRequest::from_params(init_id.clone(), methods::INITIALIZE, &init_req)?;
    writer.write_request(&init_rpc).await?;
    let mut ignored = Vec::new();
    let init_val =
        send_and_await_response(reader, &init_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored).await?;
    let generation = detect_generation(&init_val);

    // Authenticate
    let auth_id = allocate_rpc_id(next_id);
    let auth_req = AuthLoginRequest {
        method_id: "oauth-personal".to_owned(),
        meta: None,
        extra: Map::new(),
    };
    let auth_rpc =
        JsonRpcRequest::from_params(auth_id.clone(), generation.auth_login_method(), &auth_req)?;
    writer.write_request(&auth_rpc).await?;

    let mut discovered_tier: Option<String> = None;
    match send_and_await_response_raw(reader, &auth_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored)
        .await?
    {
        Ok(auth_val) => {
            discovered_tier = agy_proxy_quota::extract_tier_from_authenticate_result(&auth_val);
        }
        Err(rpc_err) => {
            if let Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required,
            }) = classify_rpc_error(
                i64::from(rpc_err.code),
                &rpc_err.message,
                rpc_err.data.as_ref(),
            ) {
                let new_status = if subscription_required {
                    AuthStatus::SubscriptionRequired
                } else {
                    AuthStatus::Unauthenticated
                };
                let _ = state
                    .storage
                    .set_account_auth_status(account_id, new_status, Some(Utc::now()))
                    .await;
                let _ = sync_drop_in_sentinel(state).await;
                state.emit_event(UiEvent::AccountUpdated {
                    account_id: account_id.clone(),
                });
                state.emit_overview_if_subscribed().await;
                return Err(DaemonError::PreconditionFailed(format!(
                    "account '{account_id}' authentication failed: {}",
                    rpc_err.message
                )));
            }
            if rpc_err.code != agy_proxy_acp_protocol::METHOD_NOT_FOUND {
                return Err(DaemonError::PreconditionFailed(format!(
                    "upstream authenticate failed ({}): {}",
                    rpc_err.code, rpc_err.message
                )));
            }
        }
    }

    // session/new
    let new_id = allocate_rpc_id(next_id);
    let new_req = NewSessionRequest {
        cwd: cwd.to_string_lossy().into_owned(),
        additional_directories: None,
        mcp_servers: Vec::new(),
        meta: None,
        extra: Map::new(),
    };
    let new_rpc = JsonRpcRequest::from_params(new_id.clone(), methods::SESSION_NEW, &new_req)?;
    writer.write_request(&new_rpc).await?;

    let setup_val =
        match send_and_await_response_raw(reader, &new_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored)
            .await?
        {
            Ok(val) => val,
            Err(rpc_err) => {
                if let Some(TurnOutcomeClassification::AccountAuthFailed {
                    subscription_required,
                }) = classify_rpc_error(
                    i64::from(rpc_err.code),
                    &rpc_err.message,
                    rpc_err.data.as_ref(),
                ) {
                    let new_status = if subscription_required {
                        AuthStatus::SubscriptionRequired
                    } else {
                        AuthStatus::Unauthenticated
                    };
                    let _ = state
                        .storage
                        .set_account_auth_status(account_id, new_status, Some(Utc::now()))
                        .await;
                    let _ = sync_drop_in_sentinel(state).await;
                    state.emit_event(UiEvent::AccountUpdated {
                        account_id: account_id.clone(),
                    });
                    state.emit_overview_if_subscribed().await;
                }
                return Err(DaemonError::PreconditionFailed(format!(
                    "session/new failed during model probe ({}): {}",
                    rpc_err.code, rpc_err.message
                )));
            }
        };

    let setup: SessionSetupResponse = serde_json::from_value(setup_val)?;
    let probe_sid = setup.session_id.clone().ok_or_else(|| {
        DaemonError::Internal("upstream session/new response did not include sessionId".to_owned())
    })?;
    *probe_session_id_out = Some(probe_sid.clone());

    let now = Utc::now();
    let config_options = setup.config_options.clone().unwrap_or_default();

    struct OfferedModel {
        id: String,
        display_name: String,
        description: Option<String>,
        extra: Map<String, Value>,
    }

    let (uses_config_options, model_config_id, default_model_id, offered_models) =
        if let Some(model_opt) = find_model_config_option(&config_options) {
            let items: Vec<OfferedModel> = model_opt
                .select_items()
                .into_iter()
                .map(|item| OfferedModel {
                    id: item.value.clone(),
                    display_name: item.name.clone(),
                    description: item.description.clone(),
                    extra: item.extra.clone(),
                })
                .collect();
            (
                true,
                model_opt.effective_id().to_owned(),
                model_opt.current_value_str().map(str::to_owned),
                items,
            )
        } else if let Some(legacy) = setup.models.as_ref() {
            let items: Vec<OfferedModel> = legacy
                .available_models
                .iter()
                .map(|m| OfferedModel {
                    id: m.model_id.clone(),
                    display_name: m.name.clone(),
                    description: m.description.clone(),
                    extra: m.extra.clone(),
                })
                .collect();
            (
                false,
                "model".to_owned(),
                Some(legacy.current_model_id.clone()),
                items,
            )
        } else {
            (true, "model".to_owned(), None, Vec::new())
        };

    let mut entitlements = Vec::with_capacity(offered_models.len());

    for offered in offered_models {
        let mut updates = Vec::new();
        let thought_level = if uses_config_options {
            let set_id = allocate_rpc_id(next_id);
            let set_req = SetConfigOptionRequest::select(
                generation,
                &probe_sid,
                &model_config_id,
                &offered.id,
            );
            let set_rpc = JsonRpcRequest::from_params(
                set_id.clone(),
                methods::SESSION_SET_CONFIG_OPTION,
                &set_req,
            )?;
            writer.write_request(&set_rpc).await?;

            match send_and_await_response_raw(
                reader,
                &set_id,
                MODEL_PROBE_RPC_TIMEOUT,
                &mut updates,
            )
            .await?
            {
                Ok(resp_val) => {
                    let parsed: SetConfigOptionResponse = serde_json::from_value(resp_val)?;
                    extract_thought_level_from_response_or_updates(
                        &offered.id,
                        &parsed.config_options,
                        &updates,
                    )
                }
                Err(rpc_err) => {
                    tracing::debug!(
                        account_id = %account_id,
                        model_id = %offered.id,
                        code = rpc_err.code,
                        message = %rpc_err.message,
                        "model switch during probe failed; continuing"
                    );
                    None
                }
            }
        } else {
            let set_id = allocate_rpc_id(next_id);
            let set_req = SetSessionModelRequest {
                session_id: probe_sid.clone(),
                model_id: offered.id.clone(),
                meta: None,
                extra: Map::new(),
            };
            let set_rpc =
                JsonRpcRequest::from_params(set_id.clone(), methods::SESSION_SET_MODEL, &set_req)?;
            writer.write_request(&set_rpc).await?;

            match send_and_await_response_raw(
                reader,
                &set_id,
                MODEL_PROBE_RPC_TIMEOUT,
                &mut updates,
            )
            .await?
            {
                Ok(_) => extract_thought_level_from_response_or_updates(&offered.id, &[], &updates),
                Err(_) => None,
            }
        };

        let mut raw_map = offered.extra;
        if let Some(desc) = offered.description {
            raw_map.insert("description".to_owned(), Value::String(desc));
        }
        let raw_options_json = if raw_map.is_empty() {
            None
        } else {
            Some(Value::Object(raw_map))
        };

        entitlements.push(ModelEntitlement {
            account_id: account_id.clone(),
            model_id: offered.id.clone(),
            display_name: offered.display_name,
            is_default: default_model_id.as_deref() == Some(offered.id.as_str()),
            thought_level,
            raw_options_json,
            updated_at: now,
        });
    }

    // Best-effort upstream session/delete before graceful shutdown and explicit artifact cleanup.
    let del_id = allocate_rpc_id(next_id);
    let del_req = DeleteSessionRequest {
        session_id: probe_sid,
        meta: None,
        extra: Map::new(),
    };
    let del_rpc = JsonRpcRequest::from_params(del_id.clone(), methods::SESSION_DELETE, &del_req)?;
    if writer.write_request(&del_rpc).await.is_ok() {
        let _ = send_and_await_response_raw(reader, &del_id, Duration::from_secs(5), &mut ignored)
            .await;
    }

    Ok((entitlements, discovered_tier))
}

fn extract_thought_level_from_response_or_updates(
    expected_model_id: &str,
    response_options: &[SessionConfigOption],
    updates: &[Value],
) -> Option<ThoughtLevelOption> {
    // When `session/set_config_option` returns a non-empty `configOptions` snapshot, treat that
    // response as authoritative for `expected_model_id`: omitting `thought_level` means the model
    // does not support it, and if upstream silently stayed on a different model we must not
    // attribute that model's `thought_level` to `expected_model_id`. Never fall back to buffered
    // `session/update` notifications that may belong to the previously probed model.
    if !response_options.is_empty() {
        if let Some(model_opt) = find_model_config_option(response_options)
            && model_opt.current_value_str() != Some(expected_model_id)
        {
            return None;
        }
        return find_thought_level_config_option(response_options)
            .and_then(|opt| opt.to_core_thought_level());
    }

    // Legacy `session/set_model` (or an empty `configOptions` response) relies on `session/update`
    // (`config_option_update`) notifications. Prefer a notification whose active model explicitly
    // matches `expected_model_id` (authoritative even when it omits `thought_level`), skip
    // notifications belonging to another model, and only fall back to a model-less notification if
    // it actually carries `thought_level` and no model-bearing notification matched.
    let mut fallback_modelless_thought_level = None;
    let mut saw_mismatched_model = false;
    for notif in updates.iter().rev() {
        if let Some(config_arr) = notif.pointer("/update/configOptions")
            && let Ok(parsed) =
                serde_json::from_value::<Vec<SessionConfigOption>>(config_arr.clone())
        {
            if let Some(model_opt) = find_model_config_option(&parsed) {
                if model_opt.current_value_str() == Some(expected_model_id) {
                    return find_thought_level_config_option(&parsed)
                        .and_then(|opt| opt.to_core_thought_level());
                }
                saw_mismatched_model = true;
                continue;
            }
            if !saw_mismatched_model
                && fallback_modelless_thought_level.is_none()
                && let Some(opt) = find_thought_level_config_option(&parsed)
            {
                fallback_modelless_thought_level = opt.to_core_thought_level();
            }
        }
    }
    fallback_modelless_thought_level
}

struct EarlyTestFailure {
    error: String,
    classification: TurnOutcomeClassification,
}

struct AccountTestSessionOutcome {
    effective_model: Option<String>,
    response_text: String,
    stop_reason: Option<String>,
    prompt_latency_ms: Option<u64>,
    baseline: Option<TurnStepBaseline>,
    early_failure: Option<EarlyTestFailure>,
    gen2_state_error: Option<Value>,
}

struct PromptExecResult {
    response_text: String,
    stop_reason: Option<String>,
    prompt_latency_ms: Option<u64>,
    early_failure: Option<EarlyTestFailure>,
    gen2_state_error: Option<Value>,
}

/// Runs a live disposable single-prompt diagnostic test against `account_id`. Works even on
/// disabled or flagged seats. Failures never mutate stored cooldowns, auth status, or model
/// entitlements; a passing test clears stale non-authenticated status (and any
/// `CooldownReason::ValidationRequired` global cooldown when recovering from `ValidationRequired`).
pub async fn test_account_prompt(
    state: &DaemonState,
    account_id: &AccountId,
    req: AccountTestRequest,
) -> DaemonResult<AccountTestResult> {
    let prompt = req.prompt.trim().to_owned();
    if prompt.is_empty() {
        return Err(DaemonError::InvalidInput(
            "test prompt cannot be empty".to_owned(),
        ));
    }
    if prompt.len() > MAX_ACCOUNT_TEST_PROMPT_BYTES {
        return Err(DaemonError::InvalidInput(format!(
            "test prompt exceeds maximum size of {MAX_ACCOUNT_TEST_PROMPT_BYTES} bytes"
        )));
    }
    let requested_model = req
        .model_id
        .map(|m| m.trim().to_owned())
        .filter(|m| !m.is_empty());

    let account = state
        .storage
        .get_account(account_id)
        .await?
        .ok_or_else(|| DaemonError::NotFound(format!("account '{account_id}' not found")))?;

    if state.leases.is_draining(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently draining"
        )));
    }

    let settings = state.storage.get_settings(&state.data_dir).await?;
    let account_home = account.gemini_home.clone();
    let shared_root = settings.canonical_shared_root.clone();
    let user_gemini = state.user_gemini_dir.clone();
    tokio::task::spawn_blocking(move || {
        provision_account_home(&account_home, &shared_root, user_gemini.as_deref())
    })
    .await
    .map_err(|err| DaemonError::Internal(format!("account provisioning task panicked: {err}")))??;

    let discovered = state.resolve_agy_binary_fresh(None).await?;
    let _permit = state.background_semaphore.acquire_owned().await?;
    if state.leases.is_draining(account_id) {
        return Err(DaemonError::Conflict(format!(
            "account '{account_id}' is currently draining"
        )));
    }

    let runtime_proxy = state.storage.get_proxy_runtime_config().await?;
    let tmp_base = tmp_root(&state.data_dir);
    let proc_temp = IsolatedTempDir::create(&tmp_base)?;
    let raw_cwd = proc_temp.path().join("test-cwd");
    fs::create_dir_all(&raw_cwd)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&raw_cwd, fs::Permissions::from_mode(0o700))?;
    }

    let env = build_spawn_env_for_platform(
        state.base_env.iter().cloned(),
        EnvMode::Acp {
            gemini_home: &account.gemini_home,
            temp_dir: proc_temp.path(),
        },
        Some(&runtime_proxy),
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let clean_home = clean_process_path_arg(&account.gemini_home);
    let test_cwd = clean_process_path_arg(&raw_cwd);
    let args = vec![
        "acp".to_owned(),
        "--gemini-dir".to_owned(),
        clean_home.to_string_lossy().into_owned(),
        "--app-data-dir".to_owned(),
        ANTIGRAVITY_APP_DATA_DIR.to_owned(),
    ];

    let total_started = Instant::now();
    let mut process = ManagedAgyProcess::spawn(&discovered.path, args, &test_cwd, env, proc_temp)?;

    let mut probe_session_id: Option<String> = None;
    let exec_res = run_account_test_process(
        &mut process,
        &test_cwd,
        &settings.canonical_shared_root,
        requested_model.as_deref(),
        &prompt,
        &mut probe_session_id,
    )
    .await;

    // Wait for child exit so SQLite WAL checkpoints before inspecting `<probe_sid>.db`.
    let _ = process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;

    let result = finalize_account_test_result(
        account_id,
        requested_model,
        &settings.canonical_shared_root,
        exec_res,
        total_started,
    )
    .await;

    if let Some(sid) = probe_session_id.as_deref() {
        let shared = settings.canonical_shared_root.clone();
        let sid_owned = sid.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            remove_session_artifacts_safely(&shared, &sid_owned)
        })
        .await;
        let _ = state.storage.delete_session(sid).await;
    }

    if result.ok
        && !state.leases.is_draining(account_id)
        && let Ok(Some(latest)) = state.storage.get_account(account_id).await
        && !latest.auth_status.is_authenticated()
        && has_regular_oauth_token(&latest.gemini_home)
    {
        let now = Utc::now();
        let _ = state
            .storage
            .set_account_auth_status(account_id, AuthStatus::Authenticated, Some(now))
            .await;
        if matches!(latest.auth_status, AuthStatus::ValidationRequired(_))
            && let Ok(cooldowns) = state
                .storage
                .list_active_cooldowns_for_account(account_id, now)
                .await
            && cooldowns.iter().any(|cd| {
                cd.scope == CooldownScope::Global && cd.reason == CooldownReason::ValidationRequired
            })
        {
            let _ = state
                .storage
                .clear_cooldown(account_id, &CooldownScope::Global)
                .await;
        }
        state.router.clear_failure(account_id).await;
        let _ = sync_drop_in_sentinel(state).await;
        state.emit_event(UiEvent::AccountUpdated {
            account_id: account_id.clone(),
        });
        state.emit_overview_if_subscribed().await;
        state
            .push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
            .await;
        state.wake_scheduler();
    }

    Ok(result)
}

async fn run_account_test_process(
    process: &mut ManagedAgyProcess,
    cwd: &Path,
    shared_root: &Path,
    requested_model: Option<&str>,
    prompt: &str,
    probe_session_id_out: &mut Option<String>,
) -> DaemonResult<AccountTestSessionOutcome> {
    let stdin = process
        .take_stdin()
        .ok_or_else(|| DaemonError::Internal("account test stdin pipe unavailable".to_owned()))?;
    let stdout = process
        .take_stdout()
        .ok_or_else(|| DaemonError::Internal("account test stdout pipe unavailable".to_owned()))?;
    let stderr_task = process.take_stderr().map(spawn_silent_stderr_drain);

    let mut writer = AcpWriter::new(stdin);
    let mut reader = AcpReader::new(BufReader::new(stdout));
    let mut next_id: i32 = 1;

    let res = run_account_test_rpc_loop(
        &mut writer,
        &mut reader,
        &mut next_id,
        cwd,
        shared_root,
        requested_model,
        prompt,
        probe_session_id_out,
    )
    .await;

    drop(writer);
    drop(reader);
    if let Some(task) = stderr_task {
        let _ = task.await;
    }

    res
}

#[allow(clippy::too_many_arguments)]
async fn run_account_test_rpc_loop<W, R>(
    writer: &mut AcpWriter<W>,
    reader: &mut AcpReader<BufReader<R>>,
    next_id: &mut i32,
    cwd: &Path,
    shared_root: &Path,
    requested_model: Option<&str>,
    prompt: &str,
    probe_session_id_out: &mut Option<String>,
) -> DaemonResult<AccountTestSessionOutcome>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    let init_id = allocate_rpc_id(next_id);
    let init_req = negotiating_initialize_request();
    let init_rpc = JsonRpcRequest::from_params(init_id.clone(), methods::INITIALIZE, &init_req)?;
    writer.write_request(&init_rpc).await?;
    let mut ignored = Vec::new();
    let init_val =
        match send_and_await_response_raw(reader, &init_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored)
            .await?
        {
            Ok(val) => val,
            Err(rpc_err) => {
                return Ok(early_failure_outcome(
                    None,
                    None,
                    format!("initialize failed ({}): {}", rpc_err.code, rpc_err.message),
                    classify_rpc_error_fallback(i64::from(rpc_err.code), &rpc_err.message),
                ));
            }
        };
    let generation = detect_generation(&init_val);

    let auth_id = allocate_rpc_id(next_id);
    let auth_req = AuthLoginRequest {
        method_id: "oauth-personal".to_owned(),
        meta: None,
        extra: Map::new(),
    };
    let auth_rpc =
        JsonRpcRequest::from_params(auth_id.clone(), generation.auth_login_method(), &auth_req)?;
    writer.write_request(&auth_rpc).await?;

    if let Err(rpc_err) =
        send_and_await_response_raw(reader, &auth_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored).await?
        && rpc_err.code != agy_proxy_acp_protocol::METHOD_NOT_FOUND
    {
        return Ok(early_failure_outcome(
            None,
            None,
            format!(
                "authenticate failed ({}): {}",
                rpc_err.code, rpc_err.message
            ),
            classify_rpc_error_fallback(i64::from(rpc_err.code), &rpc_err.message),
        ));
    }

    let new_id = allocate_rpc_id(next_id);
    let new_req = NewSessionRequest {
        cwd: cwd.to_string_lossy().into_owned(),
        additional_directories: None,
        mcp_servers: Vec::new(),
        meta: None,
        extra: Map::new(),
    };
    let new_rpc = JsonRpcRequest::from_params(new_id.clone(), methods::SESSION_NEW, &new_req)?;
    writer.write_request(&new_rpc).await?;

    let setup_val =
        match send_and_await_response_raw(reader, &new_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored)
            .await?
        {
            Ok(val) => val,
            Err(rpc_err) => {
                return Ok(early_failure_outcome(
                    None,
                    None,
                    format!("session/new failed ({}): {}", rpc_err.code, rpc_err.message),
                    classify_rpc_error_fallback(i64::from(rpc_err.code), &rpc_err.message),
                ));
            }
        };

    let setup: SessionSetupResponse = serde_json::from_value(setup_val)?;
    let probe_sid = setup.session_id.clone().ok_or_else(|| {
        DaemonError::Internal("upstream session/new response did not include sessionId".to_owned())
    })?;
    *probe_session_id_out = Some(probe_sid.clone());

    let config_options = setup.config_options.clone().unwrap_or_default();
    let (uses_config_options, model_config_id, default_model) =
        if let Some(model_opt) = find_model_config_option(&config_options) {
            (
                true,
                model_opt.effective_id().to_owned(),
                model_opt.current_value_str().map(str::to_owned),
            )
        } else if let Some(legacy) = setup.models.as_ref() {
            (
                false,
                "model".to_owned(),
                Some(legacy.current_model_id.clone()),
            )
        } else {
            (true, "model".to_owned(), None)
        };

    let mut effective_model = default_model.clone();
    if let Some(target_model) = requested_model {
        match switch_model_for_account_test(
            writer,
            reader,
            next_id,
            generation,
            &probe_sid,
            uses_config_options,
            &model_config_id,
            target_model,
            default_model.as_deref(),
        )
        .await?
        {
            Ok(resolved_model) => {
                effective_model = resolved_model.or_else(|| Some(target_model.to_owned()));
            }
            Err(failure) => {
                return Ok(early_failure_outcome(
                    default_model,
                    None,
                    failure.error,
                    failure.classification,
                ));
            }
        }
    }

    let shared_for_base = shared_root.to_path_buf();
    let sid_for_base = probe_sid.clone();
    let baseline = match tokio::task::spawn_blocking(move || {
        snapshot_baseline(&shared_for_base, &sid_for_base)
    })
    .await
    {
        Ok(Ok(base)) => base,
        _ => TurnStepBaseline::untrusted(shared_root, &probe_sid),
    };

    let prompt_exec =
        dispatch_and_await_test_prompt(writer, reader, next_id, generation, &probe_sid, prompt)
            .await?;

    Ok(AccountTestSessionOutcome {
        effective_model,
        response_text: prompt_exec.response_text,
        stop_reason: prompt_exec.stop_reason,
        prompt_latency_ms: prompt_exec.prompt_latency_ms,
        baseline: Some(baseline),
        early_failure: prompt_exec.early_failure,
        gen2_state_error: prompt_exec.gen2_state_error,
    })
}

#[allow(clippy::too_many_arguments)]
async fn switch_model_for_account_test<W, R>(
    writer: &mut AcpWriter<W>,
    reader: &mut AcpReader<BufReader<R>>,
    next_id: &mut i32,
    generation: AcpGeneration,
    session_id: &str,
    uses_config_options: bool,
    model_config_id: &str,
    target_model: &str,
    default_model: Option<&str>,
) -> DaemonResult<Result<Option<String>, EarlyTestFailure>>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    if !uses_config_options {
        return send_legacy_set_model_for_test(
            writer,
            reader,
            next_id,
            session_id,
            target_model,
            default_model,
        )
        .await;
    }

    let mut updates = Vec::new();
    let set_id = allocate_rpc_id(next_id);
    let set_req =
        SetConfigOptionRequest::select(generation, session_id, model_config_id, target_model);
    let set_rpc =
        JsonRpcRequest::from_params(set_id.clone(), methods::SESSION_SET_CONFIG_OPTION, &set_req)?;
    writer.write_request(&set_rpc).await?;

    let actual_model =
        match send_and_await_response_raw(reader, &set_id, MODEL_PROBE_RPC_TIMEOUT, &mut updates)
            .await?
        {
            Ok(resp_val) => {
                let parsed: SetConfigOptionResponse = serde_json::from_value(resp_val)?;
                extract_model_from_options_or_updates(&parsed.config_options, &updates)
            }
            Err(rpc_err) if rpc_err.code == agy_proxy_acp_protocol::METHOD_NOT_FOUND => {
                return send_legacy_set_model_for_test(
                    writer,
                    reader,
                    next_id,
                    session_id,
                    target_model,
                    default_model,
                )
                .await;
            }
            Err(rpc_err) => {
                return Ok(Err(model_rejection_failure(
                    target_model,
                    i64::from(rpc_err.code),
                    &rpc_err.message,
                )));
            }
        };

    if let Some(actual) = actual_model.as_deref()
        && actual != target_model
    {
        return Ok(Err(EarlyTestFailure {
            error: format!(
                "requested model '{target_model}' is unavailable on this account (active model remained '{actual}')"
            ),
            classification: TurnOutcomeClassification::UnentitledModel404,
        }));
    }

    Ok(Ok(Some(
        actual_model.unwrap_or_else(|| target_model.to_owned()),
    )))
}

async fn send_legacy_set_model_for_test<W, R>(
    writer: &mut AcpWriter<W>,
    reader: &mut AcpReader<BufReader<R>>,
    next_id: &mut i32,
    session_id: &str,
    target_model: &str,
    default_model: Option<&str>,
) -> DaemonResult<Result<Option<String>, EarlyTestFailure>>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    let set_id = allocate_rpc_id(next_id);
    let set_req = SetSessionModelRequest {
        session_id: session_id.to_owned(),
        model_id: target_model.to_owned(),
        meta: None,
        extra: Map::new(),
    };
    let set_rpc =
        JsonRpcRequest::from_params(set_id.clone(), methods::SESSION_SET_MODEL, &set_req)?;
    writer.write_request(&set_rpc).await?;

    let mut updates = Vec::new();
    match send_and_await_response_raw(reader, &set_id, MODEL_PROBE_RPC_TIMEOUT, &mut updates)
        .await?
    {
        Ok(_) => {
            let actual_model = extract_model_from_options_or_updates(&[], &updates);
            if let Some(actual) = actual_model.as_deref()
                && actual != target_model
            {
                return Ok(Err(EarlyTestFailure {
                    error: format!(
                        "requested model '{target_model}' is unavailable on this account (active model remained '{actual}')"
                    ),
                    classification: TurnOutcomeClassification::UnentitledModel404,
                }));
            }
            Ok(Ok(Some(
                actual_model
                    .or_else(|| {
                        default_model
                            .map(str::to_owned)
                            .filter(|d| d == target_model)
                    })
                    .unwrap_or_else(|| target_model.to_owned()),
            )))
        }
        Err(rpc_err) => Ok(Err(model_rejection_failure(
            target_model,
            i64::from(rpc_err.code),
            &rpc_err.message,
        ))),
    }
}

fn extract_model_from_options_or_updates(
    response_options: &[SessionConfigOption],
    updates: &[Value],
) -> Option<String> {
    if let Some(opt) = find_model_config_option(response_options)
        && let Some(val) = opt.current_value_str()
    {
        return Some(val.to_owned());
    }
    for notif in updates.iter().rev() {
        if let Some(config_arr) = notif.pointer("/update/configOptions")
            && let Ok(parsed) =
                serde_json::from_value::<Vec<SessionConfigOption>>(config_arr.clone())
            && let Some(opt) = find_model_config_option(&parsed)
            && let Some(val) = opt.current_value_str()
        {
            return Some(val.to_owned());
        }
    }
    None
}

async fn dispatch_and_await_test_prompt<W, R>(
    writer: &mut AcpWriter<W>,
    reader: &mut AcpReader<BufReader<R>>,
    next_id: &mut i32,
    generation: AcpGeneration,
    session_id: &str,
    prompt: &str,
) -> DaemonResult<PromptExecResult>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    let prompt_id = allocate_rpc_id(next_id);
    let prompt_req = PromptRequest {
        session_id: session_id.to_owned(),
        prompt: vec![ContentBlock::text(prompt)],
        meta: None,
        extra: Map::new(),
    };
    let prompt_rpc =
        JsonRpcRequest::from_params(prompt_id.clone(), methods::SESSION_PROMPT, &prompt_req)?;

    let prompt_started = Instant::now();
    writer.write_request(&prompt_rpc).await?;

    let deadline = prompt_started + ACCOUNT_TEST_PROMPT_TIMEOUT;
    let mut chunk_text = String::new();
    let mut upsert_text = String::new();
    let mut waiting_v2_idle = false;

    let (stop_reason, gen2_state_error) = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let latency_ms =
                u64::try_from(prompt_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Ok(PromptExecResult {
                response_text: pick_test_response_text(chunk_text, upsert_text),
                stop_reason: None,
                prompt_latency_ms: Some(latency_ms),
                early_failure: Some(EarlyTestFailure {
                    error: format!(
                        "Timed out waiting for upstream response after {}s.",
                        ACCOUNT_TEST_PROMPT_TIMEOUT.as_secs()
                    ),
                    classification: TurnOutcomeClassification::ProviderError {
                        message: "Timed out waiting for upstream response.".to_owned(),
                        retryable: true,
                    },
                }),
                gen2_state_error: None,
            });
        }

        let msg_opt = match tokio::time::timeout(remaining, reader.read_message()).await {
            Ok(res) => res?,
            Err(_) => {
                let latency_ms =
                    u64::try_from(prompt_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                return Ok(PromptExecResult {
                    response_text: pick_test_response_text(chunk_text, upsert_text),
                    stop_reason: None,
                    prompt_latency_ms: Some(latency_ms),
                    early_failure: Some(EarlyTestFailure {
                        error: format!(
                            "Timed out waiting for upstream response after {}s.",
                            ACCOUNT_TEST_PROMPT_TIMEOUT.as_secs()
                        ),
                        classification: TurnOutcomeClassification::ProviderError {
                            message: "Timed out waiting for upstream response.".to_owned(),
                            retryable: true,
                        },
                    }),
                    gen2_state_error: None,
                });
            }
        };

        let Some(msg) = msg_opt else {
            let latency_ms =
                u64::try_from(prompt_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Ok(PromptExecResult {
                response_text: pick_test_response_text(chunk_text, upsert_text),
                stop_reason: None,
                prompt_latency_ms: Some(latency_ms),
                early_failure: Some(EarlyTestFailure {
                    error: "Upstream ACP process exited unexpectedly before completing prompt."
                        .to_owned(),
                    classification: TurnOutcomeClassification::ProviderError {
                        message: "Upstream ACP process exited unexpectedly.".to_owned(),
                        retryable: true,
                    },
                }),
                gen2_state_error: None,
            });
        };

        match msg {
            JsonRpcMessage::Response(resp) if resp.id == prompt_id => match resp.into_result() {
                Ok(val) => {
                    let parsed: PromptResponse = serde_json::from_value(val)?;
                    if parsed.is_v2_ack() {
                        waiting_v2_idle = true;
                    } else {
                        break (parsed.stop_reason, parsed.error);
                    }
                }
                Err(rpc_err) => {
                    let latency_ms =
                        u64::try_from(prompt_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let msg = format!(
                        "session/prompt failed ({}): {}",
                        rpc_err.code, rpc_err.message
                    );
                    return Ok(PromptExecResult {
                        response_text: pick_test_response_text(chunk_text, upsert_text),
                        stop_reason: None,
                        prompt_latency_ms: Some(latency_ms),
                        early_failure: Some(EarlyTestFailure {
                            error: msg,
                            classification: classify_rpc_error_fallback(
                                i64::from(rpc_err.code),
                                &rpc_err.message,
                            ),
                        }),
                        gen2_state_error: None,
                    });
                }
            },
            JsonRpcMessage::Notification(notif) if notif.method == methods::SESSION_UPDATE => {
                let Some(params) = notif.params else {
                    continue;
                };
                let Ok(env) = serde_json::from_value::<SessionUpdateEnvelope>(params) else {
                    continue;
                };
                if env.is_replay() {
                    continue;
                }
                match &env.update {
                    SessionUpdate::AgentMessageChunk(chunk) => {
                        if let Some(text) = chunk.content.as_text() {
                            push_bounded_test_text(&mut chunk_text, text);
                        }
                    }
                    SessionUpdate::AgentMessage(upsert) => {
                        if let Some(Some(blocks)) = &upsert.content {
                            let mut combined = String::new();
                            for block in blocks {
                                if let Some(text) = block.as_text() {
                                    combined.push_str(text);
                                }
                            }
                            if !combined.is_empty() {
                                upsert_text = combined;
                            }
                        }
                    }
                    SessionUpdate::StateUpdate(state_upd)
                        if (waiting_v2_idle || matches!(generation, AcpGeneration::Gen2))
                            && state_upd.is_idle() =>
                    {
                        if let Some(prompt_resp) = state_upd.into_prompt_response() {
                            break (prompt_resp.stop_reason, prompt_resp.error);
                        }
                        break (Some("end_turn".to_owned()), None);
                    }
                    _ => {}
                }
            }
            JsonRpcMessage::Request(incoming) => {
                // Reject interactive permission/elicitation requests immediately so diagnostic turns never hang.
                let err_resp = JsonRpcResponse::error(
                    incoming.id,
                    JsonRpcError::new(
                        agy_proxy_acp_protocol::INVALID_REQUEST,
                        "interactive client requests are disabled during account test",
                    ),
                );
                let _ = writer.write_response(&err_resp).await;
            }
            JsonRpcMessage::Response(_) | JsonRpcMessage::Notification(_) => {}
        }
    };

    let latency_ms = u64::try_from(prompt_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(PromptExecResult {
        response_text: pick_test_response_text(chunk_text, upsert_text),
        stop_reason,
        prompt_latency_ms: Some(latency_ms),
        early_failure: None,
        gen2_state_error,
    })
}

async fn finalize_account_test_result(
    account_id: &AccountId,
    requested_model: Option<String>,
    shared_root: &Path,
    exec_res: DaemonResult<AccountTestSessionOutcome>,
    total_started: Instant,
) -> AccountTestResult {
    let total_latency_ms = u64::try_from(total_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let completed_at = Utc::now();

    let outcome = match exec_res {
        Ok(outcome) => outcome,
        Err(err) => {
            let msg = err.to_string();
            return AccountTestResult {
                account_id: account_id.clone(),
                requested_model,
                effective_model: None,
                ok: false,
                response_text: String::new(),
                error: Some(msg.clone()),
                stop_reason: None,
                classification: Some(TurnOutcomeClassification::ProviderError {
                    message: msg,
                    retryable: true,
                }),
                validation_url: None,
                total_latency_ms,
                prompt_latency_ms: None,
                completed_at,
            };
        }
    };

    if let Some(early) = outcome.early_failure {
        return AccountTestResult {
            account_id: account_id.clone(),
            requested_model,
            effective_model: outcome.effective_model,
            ok: false,
            response_text: outcome.response_text,
            error: Some(early.error),
            stop_reason: outcome.stop_reason,
            classification: Some(early.classification),
            validation_url: None,
            total_latency_ms,
            prompt_latency_ms: outcome.prompt_latency_ms,
            completed_at,
        };
    }

    let mut classification = if let Some(baseline) = outcome.baseline {
        let shared_owned = shared_root.to_path_buf();
        let stop_owned = outcome.stop_reason.clone();
        match tokio::task::spawn_blocking(move || {
            inspect_turn_outcome_detailed(
                &shared_owned,
                &baseline,
                stop_owned.as_deref(),
                false,
                Some(completed_at),
            )
        })
        .await
        {
            Ok(Ok(detailed)) => detailed.classification,
            _ => classify_step_and_stop_reason(
                outcome.stop_reason.as_deref(),
                None,
                false,
                Some(completed_at),
            ),
        }
    } else {
        classify_step_and_stop_reason(
            outcome.stop_reason.as_deref(),
            None,
            false,
            Some(completed_at),
        )
    };

    if matches!(classification, TurnOutcomeClassification::Completed)
        && let Some(err_val) = outcome.gen2_state_error.as_ref()
    {
        let code = err_val.get("code").and_then(Value::as_i64);
        let msg = err_val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Upstream returned prompt error");
        classification = code
            .and_then(|c| classify_rpc_error(c, msg, err_val.get("data")))
            .unwrap_or(TurnOutcomeClassification::ProviderError {
                message: msg.to_owned(),
                retryable: false,
            });
    }

    if let TurnOutcomeClassification::ValidationRequired {
        validation_url: ref mut cls_url,
    } = classification
    {
        *cls_url = cls_url.as_deref().and_then(validate_google_https_url);
    }

    let (ok, error, validation_url) = summarize_classification_for_test(&classification);

    AccountTestResult {
        account_id: account_id.clone(),
        requested_model,
        effective_model: outcome.effective_model,
        ok,
        response_text: outcome.response_text,
        error,
        stop_reason: outcome.stop_reason,
        classification: Some(classification),
        validation_url,
        total_latency_ms,
        prompt_latency_ms: outcome.prompt_latency_ms,
        completed_at,
    }
}

fn summarize_classification_for_test(
    classification: &TurnOutcomeClassification,
) -> (bool, Option<String>, Option<String>) {
    match classification {
        TurnOutcomeClassification::Completed => (true, None, None),
        TurnOutcomeClassification::QuotaExhausted {
            group_hint,
            reset_at,
        } => {
            let mut detail = String::from("Account exhausted quota / rate limited");
            if let Some(group) = group_hint {
                detail.push_str(&format!(" ({group})"));
            }
            if let Some(ts) = reset_at {
                detail.push_str(&format!(" — resets at {}", ts.to_rfc3339()));
            }
            (false, Some(detail), None)
        }
        TurnOutcomeClassification::ValidationRequired { validation_url } => {
            let safe_url = validation_url
                .as_deref()
                .and_then(validate_google_https_url);
            (
                false,
                Some("Account requires Google verification (403 VALIDATION_REQUIRED).".to_owned()),
                safe_url,
            )
        }
        TurnOutcomeClassification::UnentitledModel404 => (
            false,
            Some("Requested model is not entitled on this account (HTTP 404).".to_owned()),
            None,
        ),
        TurnOutcomeClassification::TransientEdge404 => (
            false,
            Some("Upstream returned HTTP 404 after partial model output.".to_owned()),
            None,
        ),
        TurnOutcomeClassification::BrokenSessionSignature => (
            false,
            Some("Upstream rejected thinking signature (INVALID_THINKING_SIGNATURE).".to_owned()),
            None,
        ),
        TurnOutcomeClassification::BrokenSessionMedia { message } => {
            (false, Some(message.clone()), None)
        }
        TurnOutcomeClassification::AccountAuthFailed {
            subscription_required,
        } => {
            let msg = if *subscription_required {
                "Account requires an active Google Antigravity subscription (SUBSCRIPTION_REQUIRED)."
            } else {
                "Account authentication failed or subscription access was rejected."
            };
            (false, Some(msg.to_owned()), None)
        }
        TurnOutcomeClassification::ProviderError { message, .. } => {
            (false, Some(message.clone()), None)
        }
    }
}

fn early_failure_outcome(
    effective_model: Option<String>,
    prompt_latency_ms: Option<u64>,
    error: String,
    classification: TurnOutcomeClassification,
) -> AccountTestSessionOutcome {
    AccountTestSessionOutcome {
        effective_model,
        response_text: String::new(),
        stop_reason: None,
        prompt_latency_ms,
        baseline: None,
        early_failure: Some(EarlyTestFailure {
            error,
            classification,
        }),
        gen2_state_error: None,
    }
}

fn classify_rpc_error_fallback(code: i64, message: &str) -> TurnOutcomeClassification {
    classify_rpc_error(code, message, None).unwrap_or(TurnOutcomeClassification::ProviderError {
        message: message.to_owned(),
        retryable: false,
    })
}

fn model_rejection_failure(target_model: &str, code: i64, message: &str) -> EarlyTestFailure {
    let classification = classify_rpc_error(code, message, None)
        .unwrap_or(TurnOutcomeClassification::UnentitledModel404);
    EarlyTestFailure {
        error: format!("model '{target_model}' rejected ({code}): {message}"),
        classification,
    }
}

fn pick_test_response_text(chunk_text: String, upsert_text: String) -> String {
    let raw = if chunk_text.is_empty() {
        upsert_text
    } else {
        chunk_text
    };
    truncate_utf8_with_notice(&raw, MAX_ACCOUNT_TEST_RESPONSE_BYTES)
}

fn push_bounded_test_text(buf: &mut String, addition: &str) {
    if buf.len() >= MAX_ACCOUNT_TEST_RESPONSE_BYTES + 64 {
        return;
    }
    let remaining = (MAX_ACCOUNT_TEST_RESPONSE_BYTES + 64).saturating_sub(buf.len());
    if addition.len() <= remaining {
        buf.push_str(addition);
    } else {
        let mut end = remaining;
        while end > 0 && !addition.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&addition[..end]);
    }
}

fn truncate_utf8_with_notice(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push_str("\n...[truncated]");
    out
}

/// Computes pool-aggregated `agy usage --json` output, optionally waiting up to `max_wait_ms`
/// for a cold-cache primary-account probe when enabled authenticated accounts have no cached
/// proactive snapshots yet.
pub async fn get_pool_usage(
    state: &DaemonState,
    wait_for_cold_probe: bool,
    max_wait_ms: u64,
) -> DaemonResult<PoolUsageOutput> {
    let mut accounts = state.storage.list_accounts().await?;
    let mut all_buckets = state.storage.list_all_quota_buckets().await?;
    let mut active_cooldowns = state.storage.list_active_cooldowns(Utc::now()).await?;
    let settings = state.storage.get_settings(&state.data_dir).await?;

    let discovered = state.resolve_agy_binary_cached(&settings).await.ok();
    let mut agy_version = discovered
        .as_ref()
        .and_then(|bin| bin.version.as_ref().map(ToString::to_string))
        .or_else(|| {
            settings
                .cached_initialize_key
                .as_ref()
                .and_then(|k| k.agy_version.clone())
        });

    let draining = state.leases.draining_accounts();
    let eligible_primary = accounts
        .iter()
        .find(|acc| {
            acc.enabled && acc.auth_status.is_authenticated() && !draining.contains(&acc.id)
        })
        .cloned();

    let has_any_proactive = accounts
        .iter()
        .filter(|acc| {
            acc.enabled && acc.auth_status.is_authenticated() && !draining.contains(&acc.id)
        })
        .any(|acc| {
            all_buckets
                .iter()
                .any(|b| b.account_id == acc.id && b.source == QuotaSource::ProactiveUsageCli)
        });

    let supports_usage_probe = discovered
        .as_ref()
        .and_then(|bin| bin.capabilities.as_ref())
        .is_none_or(|caps| caps.supports_usage_cli);

    if wait_for_cold_probe
        && max_wait_ms > 0
        && !has_any_proactive
        && supports_usage_probe
        && let (Some(primary), Some(bin)) = (eligible_primary, discovered.as_ref())
    {
        let budget = Duration::from_millis(max_wait_ms.min(MAX_COLD_USAGE_WAIT_MS));
        let deadline = Instant::now() + budget;

        if !state.leases.is_draining(&primary.id) {
            if let Some((probe_token, run_guard)) = state.try_begin_quota_probe(&primary.id) {
                let permit_opt = tokio::select! {
                    biased;
                    _ = probe_token.cancelled() => None,
                    _ = state.shutdown_token.cancelled() => None,
                    res = tokio::time::timeout_at(deadline, state.background_semaphore.acquire_owned()) => {
                        match res {
                            Ok(Ok(p)) => Some(p),
                            _ => None,
                        }
                    }
                };

                if let Some(_permit) = permit_opt {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if !remaining.is_zero()
                        && !probe_token.is_cancelled()
                        && !state.leases.is_draining(&primary.id)
                    {
                        let runtime_proxy = state.storage.get_proxy_runtime_config().await?;
                        let tmp_base = tmp_root(&state.data_dir);
                        let probe_fut = probe_account_usage(
                            &bin.path,
                            agy_version.as_deref(),
                            &primary.id,
                            &primary.gemini_home,
                            &tmp_base,
                            &state.base_env,
                            Some(&runtime_proxy),
                            remaining,
                        );

                        let outcome_opt = tokio::select! {
                            biased;
                            _ = probe_token.cancelled() => None,
                            _ = state.shutdown_token.cancelled() => None,
                            res = probe_fut => Some(res),
                        };

                        if let Some(outcome) = outcome_opt
                            && !probe_token.is_cancelled()
                            && !state.leases.is_draining(&primary.id)
                        {
                            match outcome {
                                Ok(probe_res) => {
                                    let buckets_copy = probe_res.buckets.clone();
                                    let cli_output = probe_res.cli_output;
                                    state
                                        .storage
                                        .replace_account_quota_buckets(
                                            &primary.id,
                                            probe_res.buckets,
                                        )
                                        .await?;
                                    let acp_budget =
                                        deadline.saturating_duration_since(Instant::now());
                                    let _ = sync_account_metadata_after_quota_probe(
                                        state,
                                        &primary.id,
                                        bin,
                                        &buckets_copy,
                                        Some(&cli_output),
                                        &probe_token,
                                        acp_budget,
                                    )
                                    .await;
                                    state
                                        .quota_scheduler
                                        .record_probe_outcome(
                                            &primary.id,
                                            probe_res.observed_at,
                                            None,
                                            true,
                                        )
                                        .await;
                                    state.emit_event(UiEvent::AccountUpdated {
                                        account_id: primary.id.clone(),
                                    });
                                    state.emit_event(UiEvent::QuotaRefreshed {
                                        account_id: Some(primary.id),
                                    });
                                    state.emit_overview_if_subscribed().await;

                                    all_buckets = state.storage.list_all_quota_buckets().await?;
                                    active_cooldowns =
                                        state.storage.list_active_cooldowns(Utc::now()).await?;
                                }
                                Err(QuotaError::UnsupportedVersion(_)) => {
                                    agy_version = Some("1.5.1".to_owned());
                                }
                                Err(QuotaError::QuotaReportingUnsupported(msg)) => {
                                    let now = Utc::now();
                                    state
                                        .quota_scheduler
                                        .record_probe_outcome(&primary.id, now, None, true)
                                        .await;
                                    tracing::info!(
                                        account_id = %primary.id,
                                        reason = %msg,
                                        "account does not report CLI usage limits (managed/enterprise)"
                                    );
                                }
                                Err(QuotaError::AuthRequired {
                                    token_missing: true,
                                    ..
                                }) => {
                                    let now = Utc::now();
                                    let _ = state
                                        .storage
                                        .set_account_auth_status(
                                            &primary.id,
                                            AuthStatus::Unauthenticated,
                                            Some(now),
                                        )
                                        .await;
                                    let _ = sync_drop_in_sentinel(state).await;
                                    state.emit_event(UiEvent::AccountUpdated {
                                        account_id: primary.id,
                                    });
                                    state.emit_overview_if_subscribed().await;
                                    accounts = state.storage.list_accounts().await?;
                                }
                                Err(
                                    err @ QuotaError::AuthRequired {
                                        token_missing: false,
                                        ..
                                    },
                                ) => {
                                    let now = Utc::now();
                                    state
                                        .quota_scheduler
                                        .record_probe_outcome(&primary.id, now, None, false)
                                        .await;
                                    tracing::warn!(
                                        account_id = %primary.id,
                                        error = %err,
                                        "cold usage probe reported sign-in required while token file exists; preserving auth status"
                                    );
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        account_id = %primary.id,
                                        error = %err,
                                        "cold pool usage probe failed within budget"
                                    );
                                }
                            }
                        }
                    }
                }
                drop(run_guard);
            } else {
                // Another probe is already active on `primary.id`; wait briefly up to `deadline`
                // for it to finish and re-read SQLite buckets rather than racing on `usage-home`.
                let _ = state
                    .wait_for_in_flight_quota_probe(&primary.id, deadline)
                    .await;
                accounts = state.storage.list_accounts().await?;
                all_buckets = state.storage.list_all_quota_buckets().await?;
                active_cooldowns = state.storage.list_active_cooldowns(Utc::now()).await?;
            }
        }
    }

    Ok(aggregate_pool_usage(
        &accounts,
        &all_buckets,
        &active_cooldowns,
        agy_version.as_deref(),
        Utc::now(),
    ))
}

/// Triggers a bounded proactive quota refresh for a single account or the entire eligible pool.
pub async fn refresh_quota_for(
    state: &Arc<DaemonState>,
    target_account_id: Option<&AccountId>,
) -> DaemonResult<()> {
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let accounts = state.storage.list_accounts().await?;

    if let Some(target_id) = target_account_id {
        let Some(target) = accounts.iter().find(|a| a.id == *target_id) else {
            return Err(DaemonError::NotFound(format!(
                "account '{target_id}' not found"
            )));
        };
        if !target.enabled {
            return Err(DaemonError::PreconditionFailed(format!(
                "account '{target_id}' is disabled"
            )));
        }
        if !target.auth_status.is_authenticated() {
            let can_recover = target.auth_status == AuthStatus::Unauthenticated
                && has_regular_oauth_token(&target.gemini_home);
            if !can_recover {
                return Err(DaemonError::PreconditionFailed(format!(
                    "account '{target_id}' requires authentication"
                )));
            }
        }
    }

    let discovered = state.resolve_agy_binary_fresh(None).await?;
    if let Some(caps) = &discovered.capabilities
        && !caps.supports_usage_cli
    {
        return Err(DaemonError::PreconditionFailed(format!(
            "Update Antigravity to {ANTIGRAVITY_USAGE_MIN_VERSION} or newer to see limits (found {}).",
            caps.version
        )));
    }

    let trigger = match target_account_id {
        Some(id) => RefreshTrigger::ManualAccount(id.clone()),
        None => RefreshTrigger::ManualAll,
    };

    let buckets = state.storage.list_all_quota_buckets().await?;
    let cooldowns = state.storage.list_active_cooldowns(Utc::now()).await?;
    let leased_accounts: HashSet<AccountId> =
        state.leases.active_lease_counts().into_keys().collect();
    let tracking = state.quota_scheduler.tracking_snapshot().await;
    let sched_cfg = state.effective_scheduler_config(&settings);
    let now = Utc::now();

    let planned = select_due_accounts(
        &SchedulerPoolInput {
            accounts: &accounts,
            buckets: &buckets,
            cooldowns: &cooldowns,
            leased_accounts: &leased_accounts,
            tracking: &tracking,
            has_active_sessions: true,
            has_sse_clients: true,
            trigger,
        },
        &sched_cfg,
        now,
    );

    if planned.is_empty() {
        return Ok(());
    }

    let errors = execute_probe_batch(
        state,
        &discovered,
        &accounts,
        planned,
        sched_cfg.max_concurrent_probes,
    )
    .await;

    state.emit_event(UiEvent::QuotaRefreshed {
        account_id: target_account_id.cloned(),
    });
    state.emit_overview_if_subscribed().await;

    if let Some(target_id) = target_account_id
        && let Some(err) = errors
            .into_iter()
            .find(|(id, _)| id == target_id)
            .map(|(_, e)| e)
    {
        return Err(err);
    }

    Ok(())
}

/// Spawns the tiered, demand-driven background `QuotaScheduler` loop until `state.shutdown_token`
/// cancels.
pub fn spawn_quota_scheduler(state: Arc<DaemonState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff_ticks = 0u32;

        loop {
            if state.shutdown_token.is_cancelled() {
                break;
            }

            let has_sessions = state.has_active_sessions_demand().await;
            let has_sse = state.has_sse_clients();
            let active_demand = has_sessions || has_sse;

            match run_scheduler_tick(&state, has_sessions, has_sse).await {
                Ok(probed_count) => {
                    if probed_count > 0 || active_demand {
                        backoff_ticks = 0;
                    } else {
                        backoff_ticks = backoff_ticks.saturating_add(1).min(4);
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "quota scheduler tick skipped");
                    backoff_ticks = backoff_ticks.saturating_add(1).min(4);
                }
            }

            let wait_dur = if active_demand {
                state.scheduler_tick_interval
            } else {
                // Back off smoothly when zero proxy IPC clients and zero Web UI SSE clients exist.
                let mult = 2u32.saturating_pow(backoff_ticks.min(3));
                state.scheduler_tick_interval.saturating_mul(mult)
            };

            tokio::select! {
                biased;
                _ = state.shutdown_token.cancelled() => break,
                _ = state.scheduler_wake.notified() => {
                    backoff_ticks = 0;
                }
                _ = tokio::time::sleep(wait_dur) => {}
            }
        }
    })
}

pub(crate) async fn run_scheduler_tick(
    state: &Arc<DaemonState>,
    has_active_sessions: bool,
    has_sse_clients: bool,
) -> DaemonResult<usize> {
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let accounts = state.storage.list_accounts().await?;
    if !accounts
        .iter()
        .any(|acc| acc.enabled && acc.auth_status.is_authenticated())
    {
        return Ok(0);
    }

    let discovered = match state.resolve_agy_binary_cached(&settings).await {
        Ok(bin) => bin,
        Err(_) => return Ok(0),
    };
    if let Some(caps) = &discovered.capabilities
        && !caps.supports_usage_cli
    {
        return Ok(0);
    }

    let now = Utc::now();
    let buckets = state.storage.list_all_quota_buckets().await?;
    let cooldowns = state.storage.list_active_cooldowns(now).await?;
    for cd in &cooldowns {
        if let Some(reset_at) = cd.reset_at {
            state
                .quota_scheduler
                .observe_reset_at(&cd.account_id, reset_at)
                .await;
        }
    }

    let leased_accounts: HashSet<AccountId> =
        state.leases.active_lease_counts().into_keys().collect();
    let tracking = state.quota_scheduler.tracking_snapshot().await;
    let sched_cfg = state.effective_scheduler_config(&settings);

    let planned = select_due_accounts(
        &SchedulerPoolInput {
            accounts: &accounts,
            buckets: &buckets,
            cooldowns: &cooldowns,
            leased_accounts: &leased_accounts,
            tracking: &tracking,
            has_active_sessions,
            has_sse_clients,
            trigger: RefreshTrigger::Scheduled,
        },
        &sched_cfg,
        now,
    );

    if planned.is_empty() {
        let _ = state.storage.prune_expired_cooldowns(now).await;
        return Ok(0);
    }

    let probed_count = planned.len();
    execute_probe_batch(
        state,
        &discovered,
        &accounts,
        planned,
        sched_cfg.max_concurrent_probes,
    )
    .await;

    let _ = state.storage.prune_expired_cooldowns(Utc::now()).await;
    state.emit_event(UiEvent::QuotaRefreshed { account_id: None });
    state.emit_overview_if_subscribed().await;

    Ok(probed_count)
}

async fn execute_probe_batch(
    state: &Arc<DaemonState>,
    discovered: &DiscoveredAgyBinary,
    accounts: &[agy_proxy_core::AccountRecord],
    planned: Vec<ScheduledProbe>,
    max_concurrent_probes: usize,
) -> Vec<(AccountId, DaemonError)> {
    let account_map: HashMap<&AccountId, &agy_proxy_core::AccountRecord> =
        accounts.iter().map(|acc| (&acc.id, acc)).collect();
    let max_in_flight = max_concurrent_probes.max(1);
    let mut join_set: JoinSet<Option<(AccountId, DaemonError)>> = JoinSet::new();
    let mut errors = Vec::new();

    for item in planned {
        if state.shutdown_token.is_cancelled() {
            break;
        }
        if state.leases.is_draining(&item.account_id) {
            continue;
        }
        let Some(acc) = account_map.get(&item.account_id).copied() else {
            continue;
        };
        let Some((probe_token, run_guard)) = state.try_begin_quota_probe(&item.account_id) else {
            continue;
        };

        while join_set.len() >= max_in_flight {
            if let Some(Ok(Some(err_pair))) = join_set.join_next().await {
                errors.push(err_pair);
            }
        }

        let permit = tokio::select! {
            biased;
            _ = probe_token.cancelled() => continue,
            _ = state.shutdown_token.cancelled() => break,
            res = state.background_semaphore.acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        if probe_token.is_cancelled() || state.leases.is_draining(&item.account_id) {
            continue;
        }

        let state_clone = Arc::clone(state);
        let discovered_clone = discovered.clone();
        let agy_path = discovered.path.clone();
        let agy_ver = discovered.version.as_ref().map(ToString::to_string);
        let account_id = acc.id.clone();
        let account_home = acc.gemini_home.clone();
        let reason = item.reason;

        join_set.spawn(async move {
            let _permit = permit;
            let _run_guard = run_guard;
            if probe_token.is_cancelled() || state_clone.leases.is_draining(&account_id) {
                return None;
            }

            let runtime_proxy = match state_clone.storage.get_proxy_runtime_config().await {
                Ok(cfg) => cfg,
                Err(err) => return Some((account_id, DaemonError::Storage(err))),
            };
            let tmp_base = tmp_root(&state_clone.data_dir);
            let probe_fut = probe_account_usage(
                &agy_path,
                agy_ver.as_deref(),
                &account_id,
                &account_home,
                &tmp_base,
                &state_clone.base_env,
                Some(&runtime_proxy),
                DEFAULT_USAGE_PROBE_TIMEOUT,
            );

            let outcome = tokio::select! {
                biased;
                _ = probe_token.cancelled() => return None,
                res = probe_fut => res,
            };

            if probe_token.is_cancelled() || state_clone.leases.is_draining(&account_id) {
                return None;
            }

            let now = Utc::now();
            match outcome {
                Ok(probe_res) => {
                    let buckets_copy = probe_res.buckets.clone();
                    let cli_output = probe_res.cli_output;
                    if let Err(err) = state_clone
                        .storage
                        .replace_account_quota_buckets(&account_id, probe_res.buckets)
                        .await
                    {
                        return Some((account_id, DaemonError::Storage(err)));
                    }
                    let mut recovered_auth = false;
                    if !probe_token.is_cancelled()
                        && !state_clone.leases.is_draining(&account_id)
                        && let Ok(Some(latest)) = state_clone.storage.get_account(&account_id).await
                        && latest.auth_status == AuthStatus::Unauthenticated
                        && has_regular_oauth_token(&latest.gemini_home)
                    {
                        let _ = state_clone
                            .storage
                            .set_account_auth_status(&account_id, AuthStatus::Authenticated, Some(now))
                            .await;
                        state_clone.router.clear_failure(&account_id).await;
                        let _ = sync_drop_in_sentinel(&state_clone).await;
                        state_clone.emit_event(UiEvent::AccountUpdated {
                            account_id: account_id.clone(),
                        });
                        state_clone.emit_overview_if_subscribed().await;
                        state_clone
                            .push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
                            .await;
                        state_clone.wake_scheduler();
                        recovered_auth = true;
                    }
                    let metadata_changed = sync_account_metadata_after_quota_probe(
                        &state_clone,
                        &account_id,
                        &discovered_clone,
                        &buckets_copy,
                        Some(&cli_output),
                        &probe_token,
                        Duration::from_secs(15),
                    )
                    .await;

                    let verified_reset = match reason {
                        agy_proxy_quota::ProbeReason::CooldownResetElapsed { reset_at } => {
                            Some(reset_at)
                        }
                        _ => None,
                    };
                    if let Ok(cooldowns) = state_clone
                        .storage
                        .list_active_cooldowns_for_account(&account_id, now)
                        .await
                    {
                        for cd in cooldowns {
                            if cd.reset_at.is_some_and(|r| r <= now)
                                && matches!(
                                    cd.scope,
                                    CooldownScope::Global | CooldownScope::Group(_)
                                )
                            {
                                let _ = state_clone
                                    .storage
                                    .clear_cooldown(&account_id, &cd.scope)
                                    .await;
                            }
                        }
                    }

                    state_clone
                        .quota_scheduler
                        .record_probe_outcome(
                            &account_id,
                            probe_res.observed_at,
                            verified_reset,
                            true,
                        )
                        .await;
                    if !recovered_auth || metadata_changed {
                        state_clone.emit_event(UiEvent::AccountUpdated {
                            account_id: account_id.clone(),
                        });
                    }
                    None
                }
                Err(err @ QuotaError::AuthRequired { token_missing, .. }) => {
                    state_clone
                        .quota_scheduler
                        .record_probe_outcome(&account_id, now, None, false)
                        .await;
                    if token_missing {
                        let _ = state_clone
                            .storage
                            .set_account_auth_status(
                                &account_id,
                                AuthStatus::Unauthenticated,
                                Some(now),
                            )
                            .await;
                        let _ = sync_drop_in_sentinel(&state_clone).await;
                        state_clone.emit_event(UiEvent::AccountUpdated {
                            account_id: account_id.clone(),
                        });
                    } else {
                        tracing::warn!(
                            account_id = %account_id,
                            error = %err,
                            "usage probe reported sign-in required while token file exists; preserving auth status"
                        );
                    }
                    Some((account_id, DaemonError::Quota(err)))
                }
                Err(QuotaError::QuotaReportingUnsupported(msg)) => {
                    // Managed/enterprise account does not expose CLI quota limits; record as
                    // completed without failure backoff so scheduler doesn't retry-storm.
                    state_clone
                        .quota_scheduler
                        .record_probe_outcome(&account_id, now, None, true)
                        .await;
                    tracing::info!(
                        account_id = %account_id,
                        reason = %msg,
                        "account does not report CLI usage limits (managed/enterprise)"
                    );
                    None
                }
                Err(err) => {
                    state_clone
                        .quota_scheduler
                        .record_probe_outcome(&account_id, now, None, false)
                        .await;
                    Some((account_id, DaemonError::Quota(err)))
                }
            }
        });
    }

    while let Some(joined) = join_set.join_next().await {
        if let Ok(Some(err_pair)) = joined {
            errors.push(err_pair);
        }
    }

    errors
}

/// Safely removes disposable session artifacts (`conversations/<id>.db*`, `brain/<id>`,
/// `annotations/<id>.pbtxt`) from `shared_root` without traversing symlinks or NTFS junctions.
pub fn remove_session_artifacts_safely(shared_root: &Path, session_id: &str) -> DaemonResult<()> {
    if !is_valid_session_id(session_id) {
        return Err(DaemonError::InvalidInput(format!(
            "invalid session_id '{session_id}'"
        )));
    }

    let conv_dir = shared_root.join("conversations");
    for suffix in [".db", ".db-wal", ".db-shm", ".db-journal", ".meta"] {
        let candidate = conv_dir.join(format!("{session_id}{suffix}"));
        if fs::symlink_metadata(&candidate).is_ok() && !is_link_or_junction(&candidate) {
            let _ = fs::remove_file(&candidate);
        }
    }

    let brain_dir = shared_root.join("brain").join(session_id);
    if fs::symlink_metadata(&brain_dir).is_ok() {
        if is_link_or_junction(&brain_dir) {
            unlink_reparse(&brain_dir);
        } else if brain_dir.is_dir() {
            let _ = fs::remove_dir_all(&brain_dir);
        }
    }

    let annotation = shared_root
        .join("annotations")
        .join(format!("{session_id}.pbtxt"));
    if fs::symlink_metadata(&annotation).is_ok() && !is_link_or_junction(&annotation) {
        let _ = fs::remove_file(&annotation);
    }

    Ok(())
}

fn is_link_or_junction(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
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
    }
    false
}

fn unlink_reparse(path: &Path) {
    #[cfg(windows)]
    {
        let _ = fs::remove_dir(path).or_else(|_| fs::remove_file(path));
    }
    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(path);
    }
}

pub(crate) fn prepare_probe_home(home_dir: &Path) -> DaemonResult<()> {
    let acp_dir = home_dir.join(ANTIGRAVITY_APP_DATA_DIR);
    fs::create_dir_all(&acp_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(home_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&acp_dir, fs::Permissions::from_mode(0o700))?;
    }

    let settings_path = acp_dir.join(SETTINGS_FILENAME);
    fs::write(&settings_path, PROXY_SETTINGS_JSON.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

async fn count_authenticated_accounts(state: &DaemonState) -> DaemonResult<usize> {
    let accounts = state.storage.list_accounts().await?;
    Ok(accounts
        .iter()
        .filter(|acc| acc.enabled && acc.auth_status.is_authenticated())
        .count())
}

fn negotiating_initialize_request() -> InitializeRequest {
    let impl_info = Implementation {
        name: "agy-acp-proxy".to_owned(),
        title: None,
        version: PROXY_BINARY_VERSION.to_owned(),
        meta: None,
        extra: Map::new(),
    };
    InitializeRequest {
        protocol_version: 2,
        client_info: Some(impl_info.clone()),
        client_capabilities: Some(json!({
            "auth": { "terminal": true },
            "elicitation": { "url": {} },
            "fs": { "readTextFile": false, "writeTextFile": false },
            "terminal": false,
        })),
        info: Some(impl_info),
        capabilities: Some(json!({
            "auth": { "terminal": {} },
            "elicitation": { "url": {} },
        })),
        meta: None,
        extra: Map::new(),
    }
}

fn allocate_rpc_id(next_id: &mut i32) -> JsonRpcId {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    JsonRpcId::from(id)
}

async fn send_and_await_response<R>(
    reader: &mut AcpReader<BufReader<R>>,
    expected_id: &JsonRpcId,
    timeout: Duration,
    captured_notifications: &mut Vec<Value>,
) -> DaemonResult<Value>
where
    R: tokio::io::AsyncRead + Unpin,
{
    match send_and_await_response_raw(reader, expected_id, timeout, captured_notifications).await? {
        Ok(val) => Ok(val),
        Err(err) => Err(DaemonError::PreconditionFailed(format!(
            "upstream ACP RPC error ({}): {}",
            err.code, err.message
        ))),
    }
}

async fn send_and_await_response_raw<R>(
    reader: &mut AcpReader<BufReader<R>>,
    expected_id: &JsonRpcId,
    timeout: Duration,
    captured_notifications: &mut Vec<Value>,
) -> DaemonResult<Result<Value, agy_proxy_acp_protocol::JsonRpcError>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DaemonError::Timeout(
                "timed out waiting for upstream ACP response".to_owned(),
            ));
        }

        let msg_opt = tokio::time::timeout(remaining, reader.read_message())
            .await
            .map_err(|_| {
                DaemonError::Timeout("timed out waiting for upstream ACP response".to_owned())
            })??;

        let Some(msg) = msg_opt else {
            return Err(DaemonError::Internal(
                "upstream ACP process closed stdout unexpectedly".to_owned(),
            ));
        };

        match msg {
            JsonRpcMessage::Response(resp) if resp.id == *expected_id => {
                return Ok(resp.into_result());
            }
            JsonRpcMessage::Notification(notif) => {
                if notif.method == methods::SESSION_UPDATE
                    && let Some(params) = notif.params
                {
                    captured_notifications.push(params);
                }
            }
            JsonRpcMessage::Response(_) | JsonRpcMessage::Request(_) => {}
        }
    }
}

fn spawn_silent_stderr_drain(mut stderr: ChildStderr) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
}

/// Scans `<canonical_shared_root>/conversations/*.db` and returns clean session IDs on disk.
pub fn scan_existing_shared_session_ids(shared_root: &Path) -> Vec<String> {
    let conv_dir = shared_root.join("conversations");
    let Ok(entries) = fs::read_dir(&conv_dir) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("db")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && is_valid_session_id(stem)
        {
            ids.push(stem.to_owned());
        }
    }
    ids.sort();
    ids
}

fn supports_acp_tier_probe(init_val: &Value) -> bool {
    let check_caps = |caps: Option<&Value>| -> bool {
        caps.and_then(|c| c.get("_meta"))
            .and_then(|m| m.get("antigravity"))
            .and_then(|a| a.get("tier"))
            .and_then(|t| t.as_bool())
            == Some(true)
    };
    check_caps(init_val.get("agentCapabilities")) || check_caps(init_val.get("capabilities"))
}

async fn run_tier_probe_rpc_loop<W, R>(
    writer: &mut AcpWriter<W>,
    reader: &mut AcpReader<BufReader<R>>,
    next_id: &mut i32,
) -> DaemonResult<Option<String>>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    let init_id = allocate_rpc_id(next_id);
    let init_req = negotiating_initialize_request();
    let init_rpc = JsonRpcRequest::from_params(init_id.clone(), methods::INITIALIZE, &init_req)?;
    writer.write_request(&init_rpc).await?;
    let mut ignored = Vec::new();
    let init_val =
        match send_and_await_response_raw(reader, &init_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored)
            .await?
        {
            Ok(val) => val,
            Err(_) => return Ok(None),
        };

    if !supports_acp_tier_probe(&init_val) {
        return Ok(None);
    }

    let generation = detect_generation(&init_val);
    let auth_id = allocate_rpc_id(next_id);
    let auth_req = AuthLoginRequest {
        method_id: "oauth-personal".to_owned(),
        meta: None,
        extra: Map::new(),
    };
    let auth_rpc =
        JsonRpcRequest::from_params(auth_id.clone(), generation.auth_login_method(), &auth_req)?;
    writer.write_request(&auth_rpc).await?;

    match send_and_await_response_raw(reader, &auth_id, MODEL_PROBE_RPC_TIMEOUT, &mut ignored)
        .await?
    {
        Ok(auth_val) => Ok(agy_proxy_quota::extract_tier_from_authenticate_result(
            &auth_val,
        )),
        Err(rpc_err) => {
            tracing::debug!(
                code = rpc_err.code,
                "upstream ACP tier probe authenticate returned RPC error"
            );
            Ok(None)
        }
    }
}

/// Probes `agy acp` `authenticate` `_meta.antigravity.tier` while the caller ALREADY holds
/// `BackgroundAgySemaphore`. Never acquires `background_semaphore`, never calls
/// `provision_account_home` (preserving link state for `doctor`), and never runs `session/new`.
async fn probe_account_tier_via_acp_held_permit(
    state: &DaemonState,
    account: &agy_proxy_core::AccountRecord,
    discovered: &DiscoveredAgyBinary,
    cancel_token: &CancellationToken,
    timeout: Duration,
) -> Option<String> {
    if cancel_token.is_cancelled()
        || timeout < Duration::from_secs(1)
        || state.leases.is_draining(&account.id)
        || !account.gemini_home.is_dir()
    {
        return None;
    }

    let Ok(runtime_proxy) = state.storage.get_proxy_runtime_config().await else {
        tracing::warn!(
            account_id = %account.id,
            "skipping ACP tier probe because proxy runtime config could not be loaded"
        );
        return None;
    };

    let tmp_base = tmp_root(&state.data_dir);
    let Ok(proc_temp) = IsolatedTempDir::create(&tmp_base) else {
        return None;
    };
    let raw_cwd = proc_temp.path().join("tier-probe-cwd");
    if fs::create_dir_all(&raw_cwd).is_err() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if fs::set_permissions(&raw_cwd, fs::Permissions::from_mode(0o700)).is_err() {
            return None;
        }
    }

    let env = build_spawn_env_for_platform(
        state.base_env.iter().cloned(),
        EnvMode::Acp {
            gemini_home: &account.gemini_home,
            temp_dir: proc_temp.path(),
        },
        Some(&runtime_proxy),
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let clean_home = clean_process_path_arg(&account.gemini_home);
    let probe_cwd = clean_process_path_arg(&raw_cwd);
    let args = vec![
        "acp".to_owned(),
        "--gemini-dir".to_owned(),
        clean_home.to_string_lossy().into_owned(),
        "--app-data-dir".to_owned(),
        ANTIGRAVITY_APP_DATA_DIR.to_owned(),
    ];

    let Ok(mut process) =
        ManagedAgyProcess::spawn(&discovered.path, args, &probe_cwd, env, proc_temp)
    else {
        return None;
    };

    let (Some(stdin), Some(stdout)) = (process.take_stdin(), process.take_stdout()) else {
        let _ = process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
        return None;
    };
    let stderr_task = process.take_stderr().map(spawn_silent_stderr_drain);

    let mut writer = AcpWriter::new(stdin);
    let mut reader = AcpReader::new(BufReader::new(stdout));
    let mut next_id: i32 = 1;

    let detected = tokio::select! {
        biased;
        _ = cancel_token.cancelled() => None,
        res = tokio::time::timeout(
            timeout,
            run_tier_probe_rpc_loop(&mut writer, &mut reader, &mut next_id),
        ) => match res {
            Ok(Ok(tier)) => tier,
            _ => None,
        },
    };

    drop(writer);
    drop(reader);
    let _ = process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
    if let Some(task) = stderr_task {
        let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
    }

    detected
}

async fn sync_account_metadata_after_quota_probe(
    state: &DaemonState,
    account_id: &AccountId,
    discovered: &DiscoveredAgyBinary,
    buckets: &[agy_proxy_core::QuotaBucketSnapshot],
    cli_output: Option<&agy_proxy_core::UsageCliOutput>,
    cancel_token: &CancellationToken,
    acp_tier_timeout: Duration,
) -> bool {
    let Ok(Some(account)) = state.storage.get_account(account_id).await else {
        return false;
    };

    let cli_tier = cli_output.and_then(agy_proxy_quota::extract_tier_from_usage_cli_output);
    let needs_acp_tier = account.detected_tier.is_none()
        || agy_proxy_quota::quota_buckets_contradict_detected_tier(
            account.detected_tier.as_deref(),
            buckets,
        );

    let mut next_detected_tier: Option<String> = None;
    if let Some(tier) = cli_tier {
        next_detected_tier = Some(tier);
    } else if needs_acp_tier {
        if let Some(tier) = probe_account_tier_via_acp_held_permit(
            state,
            &account,
            discovered,
            cancel_token,
            acp_tier_timeout,
        )
        .await
        {
            next_detected_tier = Some(tier);
        } else {
            let models = state
                .storage
                .list_account_models(account_id)
                .await
                .unwrap_or_default();
            if let Some(tier) = agy_proxy_quota::infer_tier_from_quota_and_models(buckets, &models)
            {
                next_detected_tier = Some(tier);
            }
        }
    }

    // Scan local logs after any ACP tier probe above so fresh `acp-server-*.log` lines are included.
    let home = account.gemini_home.clone();
    let log_email = tokio::task::spawn_blocking(move || {
        agy_proxy_runtime::discover_email_from_account_logs(&home)
    })
    .await
    .ok()
    .flatten();
    let discovered_email_update = if log_email.is_some() && log_email != account.discovered_email {
        Some(log_email)
    } else {
        None
    };

    let detected_tier_update = match next_detected_tier {
        Some(tier) if account.detected_tier.as_deref() != Some(tier.as_str()) => Some(Some(tier)),
        _ => None,
    };

    if discovered_email_update.is_some() || detected_tier_update.is_some() {
        tracing::debug!(
            account_id = %account_id,
            updated_email = discovered_email_update.is_some(),
            updated_tier = detected_tier_update.is_some(),
            "persisted discovered account metadata after quota probe"
        );
        let _ = state
            .storage
            .set_account_discovered_metadata(
                account_id,
                discovered_email_update,
                detected_tier_update,
            )
            .await;
        return true;
    }
    false
}

/// Best-effort zero-spawn backfill of `discovered_email` (from existing `agy` logs) and
/// unambiguous `detected_tier` (`Antigravity Starter Quota` from cached weekly-only quota
/// buckets) on daemon startup. Never modifies user-supplied `tier` or `email_hint`.
pub async fn backfill_account_metadata_from_local_state(state: &DaemonState) {
    let Ok(accounts) = state.storage.list_accounts().await else {
        return;
    };
    let all_buckets = state
        .storage
        .list_all_quota_buckets()
        .await
        .unwrap_or_default();
    let mut buckets_by_account: HashMap<AccountId, Vec<agy_proxy_core::QuotaBucketSnapshot>> =
        HashMap::new();
    for bucket in all_buckets {
        buckets_by_account
            .entry(bucket.account_id.clone())
            .or_default()
            .push(bucket);
    }

    let missing_email_homes: Vec<(AccountId, PathBuf)> = accounts
        .iter()
        .filter(|acct| acct.discovered_email.is_none())
        .map(|acct| (acct.id.clone(), acct.gemini_home.clone()))
        .collect();

    let discovered_emails: HashMap<AccountId, String> = if missing_email_homes.is_empty() {
        HashMap::new()
    } else {
        tokio::task::spawn_blocking(move || {
            let mut out = HashMap::new();
            for (account_id, home) in missing_email_homes {
                if let Some(email) = agy_proxy_runtime::discover_email_from_account_logs(&home) {
                    out.insert(account_id, email);
                }
            }
            out
        })
        .await
        .unwrap_or_default()
    };

    for acct in accounts {
        let email_update = discovered_emails.get(&acct.id).cloned().map(Some);

        let tier_update = if acct.detected_tier.is_none() {
            let buckets = buckets_by_account
                .get(&acct.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if buckets.is_empty() {
                None
            } else {
                let models = state
                    .storage
                    .list_account_models(&acct.id)
                    .await
                    .unwrap_or_default();
                agy_proxy_quota::infer_tier_from_quota_and_models(buckets, &models).map(Some)
            }
        } else {
            None
        };

        if email_update.is_some() || tier_update.is_some() {
            tracing::debug!(
                account_id = %acct.id,
                backfilled_email = email_update.is_some(),
                backfilled_tier = tier_update.is_some(),
                "backfilled account metadata from local state"
            );
            let _ = state
                .storage
                .set_account_discovered_metadata(&acct.id, email_update, tier_update)
                .await;
        }
    }
}

/// Normalizes a path for passing to external processes or DB storage without `\\?\` prefixes.
#[allow(dead_code)]
pub(crate) fn clean_path(path: &Path) -> std::path::PathBuf {
    normalize_path_best_effort(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use agy_proxy_core::{
        AccountRecord, ControlPlane, CooldownReason, DaemonSettingsPatch, IpcClientRole,
        IpcRequest, IpcResponse, OAUTH_TOKEN_FILENAME, QuotaBucketSnapshot, QuotaWindowKind,
        SwitchReason, TurnOutcomeClassification, account_home_dir, resolve_mock_agy_bin,
    };
    use agy_proxy_ipc::{ConnectionId, IpcClientInfo, IpcServerHandler, RuntimePaths};
    use agy_proxy_quota::{ProbeReason, SchedulerConfig};
    use agy_proxy_runtime::{ensure_canonical_shared_root, provision_account_home, shim_filename};
    use agy_proxy_storage::StorageHandle;
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use crate::ipc_handler::DaemonIpcHandler;
    use crate::state::DaemonStateInit;

    async fn make_test_state(scenario: Value) -> (TempDir, Arc<DaemonState>, PathBuf) {
        let temp = TempDir::new().expect("tempdir");
        let data_dir = temp.path().join("data");
        let bin_dir = temp.path().join("upstream-bin");
        fs::create_dir_all(&data_dir).expect("mkdir data");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");

        let mock_src = resolve_mock_agy_bin().expect("mock-agy");
        let bin_path = bin_dir.join(shim_filename());
        fs::copy(&mock_src, &bin_path).expect("copy mock-agy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = fs::metadata(&bin_path).expect("stat").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&bin_path, perms).expect("chmod");
        }

        let scenario_path = temp.path().join("scenario.json");
        fs::write(
            &scenario_path,
            serde_json::to_vec_pretty(&scenario).expect("serialize scenario"),
        )
        .expect("write scenario");

        let runtime_paths = RuntimePaths::resolve(&data_dir).expect("runtime paths");
        runtime_paths
            .ensure_runtime_dir()
            .expect("ensure runtime dir");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open storage");
        let settings = storage.get_settings(&data_dir).await.expect("get settings");
        ensure_canonical_shared_root(&settings.canonical_shared_root).expect("shared root");

        let path_env = agy_proxy_runtime::discovery::join_path_env(std::slice::from_ref(&bin_dir))
            .expect("path");
        let base_env = vec![
            ("PATH".to_owned(), path_env),
            (
                "MOCK_AGY_SCENARIO".to_owned(),
                scenario_path.to_string_lossy().into_owned(),
            ),
        ];

        let scheduler_config = SchedulerConfig {
            hot_active_base_interval: chrono::Duration::minutes(5),
            hot_active_jitter_max: chrono::Duration::zero(),
            failed_retry_backoff: chrono::Duration::zero(),
            ..Default::default()
        };

        let state = DaemonState::new_arc(DaemonStateInit {
            runtime_paths,
            storage,
            settings,
            scheduler_config,
            shutdown_token: CancellationToken::new(),
            t3_state_dir: None,
            user_gemini_dir: None,
            base_env,
            lease_drain_timeout: Duration::from_secs(5),
            scheduler_tick_interval: Duration::from_secs(5),
            enable_web_ui: false,
            allow_web_ui_port_fallback: true,
        });

        state
            .update_settings(DaemonSettingsPatch {
                agy_binary_path: Some(Some(bin_path.clone())),
                ..Default::default()
            })
            .await
            .expect("configure agy path");

        (temp, state, bin_path)
    }

    async fn add_account_with_baseline_bucket(
        state: &DaemonState,
        id: &str,
        rank: i64,
        observed_at: chrono::DateTime<Utc>,
    ) -> AccountRecord {
        let settings = state
            .storage
            .get_settings(&state.data_dir)
            .await
            .expect("settings");
        let account_id = AccountId(id.to_owned());
        let home = account_home_dir(&state.data_dir, &account_id);
        provision_account_home(&home, &settings.canonical_shared_root, None)
            .expect("provision home");
        let tok = home
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join(OAUTH_TOKEN_FILENAME);
        fs::write(&tok, format!("tok-{id}\n")).expect("write token");
        let clean_home = normalize_path_best_effort(&home).unwrap_or(home);
        let now = Utc::now();
        let rec = AccountRecord {
            id: account_id.clone(),
            label: id.to_owned(),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: None,
            detected_tier: None,
            priority_rank: rank,
            enabled: true,
            auth_status: AuthStatus::Authenticated,
            gemini_home: clean_home,
            agy_version: Some("1.6.0".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now - chrono::Duration::minutes(1),
            updated_at: now,
        };
        let inserted = state.storage.insert_account(rec).await.expect("insert");
        state
            .storage
            .replace_account_quota_buckets(
                &account_id,
                vec![QuotaBucketSnapshot {
                    account_id: account_id.clone(),
                    group_name: "Gemini Models".to_owned(),
                    bucket_id: "gemini-5h".to_owned(),
                    window: QuotaWindowKind::FiveHour,
                    remaining_fraction: 0.8,
                    resets_at: None,
                    source: QuotaSource::ProactiveUsageCli,
                    observed_at,
                }],
            )
            .await
            .expect("insert baseline bucket");
        inserted
    }

    #[tokio::test]
    async fn short_reactive_cooldown_expired_before_tick_emits_verification_probe() {
        let future_reset = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let (_temp, state, _bin) = make_test_state(json!({
            "version": "1.6.0",
            "usage_groups": [
                {
                    "name": "Gemini Models",
                    "buckets": [
                        {
                            "id": "gemini-5h",
                            "name": "Gemini 5h",
                            "window": "5h",
                            "remaining_fraction": 0.95,
                            "reset_time": future_reset
                        }
                    ]
                }
            ]
        }))
        .await;

        let baseline = Utc::now() - chrono::Duration::seconds(10);
        let acct1 = add_account_with_baseline_bucket(&state, "acct-1", 0, baseline).await;
        let acct2 = add_account_with_baseline_bucket(&state, "acct-2", 1, baseline).await;

        let ipc = DaemonIpcHandler::new(Arc::clone(&state));
        let client_info = IpcClientInfo {
            conn_id: ConnectionId(1),
            client_pid: std::process::id(),
            client_role: IpcClientRole::AcpProxy,
        };

        let sid1 = Uuid::new_v4().to_string();
        let sid2 = Uuid::new_v4().to_string();
        assert!(matches!(
            ipc.handle_request(
                &client_info,
                IpcRequest::AcquireSessionLock {
                    session_id: sid1.clone(),
                    requested_model: None,
                    owner_pid: std::process::id(),
                },
            )
            .await,
            IpcResponse::SessionLockAcquired { .. }
        ));
        assert!(matches!(
            ipc.handle_request(
                &client_info,
                IpcRequest::AcquireAccountLease {
                    session_id: sid1.clone(),
                    requested_model: None,
                    preferred_account_id: Some(acct1.id.clone()),
                    excluded_accounts: vec![],
                    allow_cooled_down_for_non_prompt: false,
                },
            )
            .await,
            IpcResponse::AccountLeaseAcquired { .. }
        ));
        assert!(matches!(
            ipc.handle_request(
                &client_info,
                IpcRequest::AcquireSessionLock {
                    session_id: sid2.clone(),
                    requested_model: None,
                    owner_pid: std::process::id(),
                },
            )
            .await,
            IpcResponse::SessionLockAcquired { .. }
        ));
        assert!(matches!(
            ipc.handle_request(
                &client_info,
                IpcRequest::AcquireAccountLease {
                    session_id: sid2.clone(),
                    requested_model: None,
                    preferred_account_id: Some(acct2.id.clone()),
                    excluded_accounts: vec![],
                    allow_cooled_down_for_non_prompt: false,
                },
            )
            .await,
            IpcResponse::AccountLeaseAcquired { .. }
        ));

        let reset_1 = Utc::now() + chrono::Duration::milliseconds(40);
        assert!(matches!(
            ipc.handle_request(
                &client_info,
                IpcRequest::RecordTurnOutcome {
                    session_id: sid1.clone(),
                    account_id: acct1.id.clone(),
                    model_id: Some("gemini-2.5-pro".to_owned()),
                    classification: TurnOutcomeClassification::QuotaExhausted {
                        group_hint: Some("Gemini Models".to_owned()),
                        reset_at: Some(reset_1),
                    },
                },
            )
            .await,
            IpcResponse::Ok
        ));

        let reset_2 = Utc::now() + chrono::Duration::milliseconds(40);
        assert!(matches!(
            ipc.handle_request(
                &client_info,
                IpcRequest::FailoverLease {
                    session_id: sid2.clone(),
                    failed_account_id: acct2.id.clone(),
                    requested_model: Some("gemini-2.5-pro".to_owned()),
                    reason: SwitchReason::ReactiveQuotaExhausted,
                    cooldown_scope: Some(CooldownScope::Global),
                    cooldown_reason: Some(CooldownReason::RateLimited429),
                    reset_at: Some(reset_2),
                    mark_auth_status: None,
                    excluded_accounts: vec![acct1.id.clone()],
                    detail: Some("short 429".to_owned()),
                },
            )
            .await,
            IpcResponse::Error {
                code: agy_proxy_core::IpcErrorCode::AllAccountsCooledDown,
                ..
            }
        ));

        // Both short reset timestamps must be recorded in `quota_scheduler` immediately.
        let snap_before = state.quota_scheduler.tracking_snapshot().await;
        assert_eq!(
            snap_before
                .get(&acct1.id)
                .and_then(|t| t.last_known_reset_at),
            Some(reset_1)
        );
        assert_eq!(
            snap_before
                .get(&acct2.id)
                .and_then(|t| t.last_known_reset_at),
            Some(reset_2)
        );

        // Sleep past both short cooldown expiries BEFORE `run_scheduler_tick` runs.
        tokio::time::sleep(Duration::from_millis(90)).await;

        let now = Utc::now();
        let settings = state
            .storage
            .get_settings(&state.data_dir)
            .await
            .expect("settings");
        let accounts = state.storage.list_accounts().await.expect("accounts");
        let buckets = state
            .storage
            .list_all_quota_buckets()
            .await
            .expect("buckets");
        let active_cooldowns = state
            .storage
            .list_active_cooldowns(now)
            .await
            .expect("active cooldowns");
        assert!(
            active_cooldowns.is_empty(),
            "short cooldowns must have already expired before scheduler tick"
        );

        let leased: HashSet<AccountId> = state.leases.active_lease_counts().into_keys().collect();
        let cfg = state.effective_scheduler_config(&settings);
        let planned = select_due_accounts(
            &SchedulerPoolInput {
                accounts: &accounts,
                buckets: &buckets,
                cooldowns: &active_cooldowns,
                leased_accounts: &leased,
                tracking: &snap_before,
                has_active_sessions: true,
                has_sse_clients: false,
                trigger: RefreshTrigger::Scheduled,
            },
            &cfg,
            now,
        );
        assert_eq!(planned.len(), 2);
        assert!(planned.iter().any(|p| {
            p.account_id == acct1.id
                && p.reason == ProbeReason::CooldownResetElapsed { reset_at: reset_1 }
        }));
        assert!(planned.iter().any(|p| {
            p.account_id == acct2.id
                && p.reason == ProbeReason::CooldownResetElapsed { reset_at: reset_2 }
        }));

        let probed = run_scheduler_tick(&state, true, false)
            .await
            .expect("scheduler tick");
        assert_eq!(probed, 2);

        let snap_after = state.quota_scheduler.tracking_snapshot().await;
        assert_eq!(
            snap_after
                .get(&acct1.id)
                .and_then(|t| t.last_verified_reset_at),
            Some(reset_1)
        );
        assert_eq!(
            snap_after
                .get(&acct2.id)
                .and_then(|t| t.last_verified_reset_at),
            Some(reset_2)
        );
    }

    #[tokio::test]
    async fn get_pool_usage_unsupported_version_sets_1_5_0_unconditionally() {
        let (_temp, state, _bin) = make_test_state(json!({
            "version": "1.6.0",
            "usage_error": {
                "exit_code": 2,
                "stderr": "Error: unexpected argument \"usage\"."
            }
        }))
        .await;

        let settings = state
            .storage
            .get_settings(&state.data_dir)
            .await
            .expect("settings");
        let account_id = AccountId("acct-old".to_owned());
        let home = account_home_dir(&state.data_dir, &account_id);
        provision_account_home(&home, &settings.canonical_shared_root, None)
            .expect("provision home");
        fs::write(
            home.join(ANTIGRAVITY_APP_DATA_DIR)
                .join(OAUTH_TOKEN_FILENAME),
            b"tok-old\n",
        )
        .expect("write token");
        let clean_home = normalize_path_best_effort(&home).unwrap_or(home);
        let now = Utc::now();
        state
            .storage
            .insert_account(AccountRecord {
                id: account_id,
                label: "Old CLI".to_owned(),
                email_hint: None,
                discovered_email: None,
                notes: None,
                tier: None,
                detected_tier: None,
                priority_rank: 0,
                enabled: true,
                auth_status: AuthStatus::Authenticated,
                gemini_home: clean_home,
                agy_version: Some("1.6.0".to_owned()),
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("insert account");

        let usage = get_pool_usage(&state, true, 5_000)
            .await
            .expect("get_pool_usage");
        assert!(!usage.supported);
        assert!(usage.signed_in);
    }

    #[test]
    fn extract_thought_level_ignores_stale_update_from_previous_model_when_response_omits_it() {
        let orchestrator_response = vec![
            SessionConfigOption {
                id: Some("model".to_owned()),
                config_id: None,
                name: "Model".to_owned(),
                description: None,
                category: Some("model".to_owned()),
                option_type: "select".to_owned(),
                current_value: Some(Value::String("gemini-pro-orchestrator-neon".to_owned())),
                options: None,
                meta: None,
                extra: Map::new(),
            },
            SessionConfigOption {
                id: Some("mode".to_owned()),
                config_id: None,
                name: "Mode".to_owned(),
                description: None,
                category: Some("mode".to_owned()),
                option_type: "select".to_owned(),
                current_value: Some(Value::String("default".to_owned())),
                options: None,
                meta: None,
                extra: Map::new(),
            },
        ];

        // Trailing async `config_option_update` from the previously probed `gemini-4-hydrogen`.
        let stale_hydrogen_update = json!({
            "sessionId": "probe-sid",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [
                    {
                        "id": "model",
                        "name": "Model",
                        "category": "model",
                        "type": "select",
                        "currentValue": "gemini-4-hydrogen",
                        "options": []
                    },
                    {
                        "id": "thought_level",
                        "name": "Thinking Level",
                        "category": "thought_level",
                        "type": "select",
                        "currentValue": "high",
                        "options": [
                            { "value": "low", "name": "Low" },
                            { "value": "high", "name": "High" },
                            { "value": "xhigh", "name": "Extra" }
                        ]
                    }
                ]
            }
        });

        let extracted = extract_thought_level_from_response_or_updates(
            "gemini-pro-orchestrator-neon",
            &orchestrator_response,
            std::slice::from_ref(&stale_hydrogen_update),
        );
        assert!(
            extracted.is_none(),
            "authoritative SetConfigOptionResponse omitting thought_level must not inherit stale update"
        );

        // Legacy `session/set_model` path (empty response_options) must also ignore mismatched
        // updates from the previous model.
        let legacy_mismatched = extract_thought_level_from_response_or_updates(
            "gemini-pro-orchestrator-neon",
            &[],
            std::slice::from_ref(&stale_hydrogen_update),
        );
        assert!(
            legacy_mismatched.is_none(),
            "legacy path must ignore config_option_update belonging to a different model"
        );

        // Legacy path with matching model omitting thought_level must return None even when an
        // earlier update in the same buffer had thought_level for another model.
        let matching_orchestrator_update = json!({
            "sessionId": "probe-sid",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [
                    {
                        "id": "model",
                        "name": "Model",
                        "category": "model",
                        "type": "select",
                        "currentValue": "gemini-pro-orchestrator-neon",
                        "options": []
                    }
                ]
            }
        });
        let legacy_matching_none = extract_thought_level_from_response_or_updates(
            "gemini-pro-orchestrator-neon",
            &[],
            &[stale_hydrogen_update.clone(), matching_orchestrator_update],
        );
        assert!(legacy_matching_none.is_none());

        // Legacy path with matching model carrying thought_level still extracts it cleanly.
        let legacy_matching_some = extract_thought_level_from_response_or_updates(
            "gemini-4-hydrogen",
            &[],
            std::slice::from_ref(&stale_hydrogen_update),
        );
        assert_eq!(
            legacy_matching_some
                .as_ref()
                .and_then(|tl| tl.current_value.as_deref()),
            Some("high")
        );

        // Non-empty `response_options` where upstream silently stayed on a different model must
        // NOT attribute that other model's `thought_level` to `expected_model_id`.
        let mismatched_response = vec![
            SessionConfigOption {
                id: Some("model".to_owned()),
                config_id: None,
                name: "Model".to_owned(),
                description: None,
                category: Some("model".to_owned()),
                option_type: "select".to_owned(),
                current_value: Some(Value::String("gemini-4-hydrogen".to_owned())),
                options: None,
                meta: None,
                extra: Map::new(),
            },
            SessionConfigOption {
                id: Some("thought_level".to_owned()),
                config_id: None,
                name: "Thinking Level".to_owned(),
                description: None,
                category: Some("thought_level".to_owned()),
                option_type: "select".to_owned(),
                current_value: Some(Value::String("high".to_owned())),
                options: None,
                meta: None,
                extra: Map::new(),
            },
        ];
        assert!(
            extract_thought_level_from_response_or_updates(
                "gemini-pro-orchestrator-neon",
                &mismatched_response,
                &[],
            )
            .is_none(),
            "mismatched non-empty response_options must not leak previous model's thought_level"
        );

        // Legacy path: a trailing model-less `mode`-only update must NOT mask an earlier matching
        // model update carrying `thought_level`.
        let mode_only_update = json!({
            "sessionId": "probe-sid",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [
                    {
                        "id": "mode",
                        "name": "Mode",
                        "category": "mode",
                        "type": "select",
                        "currentValue": "default",
                        "options": []
                    }
                ]
            }
        });
        let legacy_with_trailing_mode = extract_thought_level_from_response_or_updates(
            "gemini-4-hydrogen",
            &[],
            &[stale_hydrogen_update.clone(), mode_only_update],
        );
        assert_eq!(
            legacy_with_trailing_mode
                .as_ref()
                .and_then(|tl| tl.current_value.as_deref()),
            Some("high"),
            "trailing model-less mode update must not short-circuit matching model update"
        );

        // Legacy path: a model-less `thought_level` update that chronologically PRECEDED a
        // mismatched model update must NOT bleed onto `expected_model_id`.
        let older_modelless_tl = json!({
            "sessionId": "probe-sid",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [
                    {
                        "id": "thought_level",
                        "name": "Thinking Level",
                        "category": "thought_level",
                        "type": "select",
                        "currentValue": "high",
                        "options": [{ "value": "high", "name": "High" }]
                    }
                ]
            }
        });
        assert!(
            extract_thought_level_from_response_or_updates(
                "gemini-pro-orchestrator-neon",
                &[],
                &[older_modelless_tl, stale_hydrogen_update],
            )
            .is_none(),
            "model-less thought_level preceding a mismatched model update must not bleed"
        );
    }
}
