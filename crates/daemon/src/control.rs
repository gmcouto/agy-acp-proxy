//! Implementation of the [`ControlPlane`] trait for [`DaemonState`], pool overview aggregation,
//! account deletion/drain, settings synchronization, and `doctor` diagnostics.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, AccountHealthState, AccountHomeInspection, AccountId, AccountPatch,
    AccountRecord, AccountSummary, AccountTestRequest, AccountTestResult, ActiveSessionSummary,
    ControlError, ControlPlane, CooldownRecord, CooldownScope, DaemonSettings, DaemonSettingsPatch,
    DoctorCheck, DoctorCheckStatus, DoctorReport, FailoverEventRecord, IpcClientRole, IpcPushEvent,
    LinkHealthStatus, LoginFlowState, ModelEntitlement, ModelGroupOverride, OAUTH_TOKEN_FILENAME,
    PoolOverview, ProxyRuntimeConfig, ProxyScheme, ProxyTestRequest, ProxyTestResult,
    QuotaBucketSnapshot, SENTINEL_TOKEN_CONTENT, SHARED_ANTIGRAVITY_SUBDIRS, StartLoginRequest,
    UiEvent, normalize_path_best_effort, redact_proxy_url_for_display, tmp_root,
    validate_and_normalize_proxy_url,
};
use agy_proxy_quota::{effective_group_state, purge_usage_home_tokens, summarize_pool_groups};
use agy_proxy_runtime::{
    DEFAULT_PROXY_TEST_TIMEOUT, SentinelSyncOutcome, default_t3_state_dir,
    ensure_canonical_shared_root, ensure_shim_refreshed, inspect_account_home,
    is_antigravity_cli_name, parse_agy_version, provision_account_home, safe_delete_account_home,
    shim_filename, sweep_orphan_temp_dirs, sync_t3_sentinel, test_proxy_connectivity,
    validate_ca_cert_file,
};
use agy_proxy_storage::StorageError;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::broadcast;

use crate::background::{
    refresh_models_for_account, refresh_quota_for, scan_existing_shared_session_ids,
    test_account_prompt,
};
use crate::error::{DaemonError, DaemonResult};
use crate::flows::{
    cancel_active_flows_for_account, cancel_login, get_login_flow, refresh_auth, start_login,
    submit_login, sync_drop_in_sentinel,
};
use crate::state::{DaemonState, lock_mutex};

/// Prunes SQLite `sessions` rows whose shared `<sessionId>.db` disappeared on disk.
pub(crate) async fn prune_missing_sessions_from_disk(state: &DaemonState) -> DaemonResult<usize> {
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let shared_root = settings.canonical_shared_root;
    let existing =
        tokio::task::spawn_blocking(move || scan_existing_shared_session_ids(&shared_root))
            .await
            .map_err(|err| DaemonError::Internal(format!("session scan panicked: {err}")))?;
    let removed = state.storage.prune_missing_sessions(&existing).await?;
    Ok(removed)
}

/// Computes the pool-wide [`PoolOverview`] snapshot for CLI, IPC, and Web UI consumers.
pub(crate) async fn build_overview(state: &DaemonState) -> DaemonResult<PoolOverview> {
    let now = Utc::now();
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let accounts = state.storage.list_accounts().await?;
    let all_buckets = state.storage.list_all_quota_buckets().await?;
    let active_cooldowns = state.storage.list_active_cooldowns(now).await?;
    let lease_counts = state.leases.active_lease_counts();
    let active_session_count: usize = lease_counts.values().sum();

    let discovered = state.resolve_agy_binary_cached(&settings).await.ok();
    let (agy_binary, agy_version, proactive_usage_supported) = match discovered {
        Some(bin) => (
            Some(bin.path),
            bin.version.map(|v| v.to_string()),
            bin.capabilities
                .as_ref()
                .is_some_and(|c| c.supports_usage_cli),
        ),
        None => (None, None, false),
    };

    let buckets_by_account = group_buckets_by_account(&all_buckets);
    let cooldowns_by_account = group_cooldowns_by_account(&active_cooldowns);

    let mut healthy_accounts = 0usize;
    let mut cooling_down_accounts = 0usize;
    let mut needs_auth_accounts = 0usize;
    let mut validation_required_accounts = 0usize;
    let mut subscription_required_accounts = 0usize;
    let mut disabled_accounts = 0usize;
    let mut next_recovery_at: Option<DateTime<Utc>> = None;

    for account in &accounts {
        let acc_buckets = buckets_by_account
            .get(&account.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let acc_cooldowns = cooldowns_by_account
            .get(&account.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        match classify_account_health(
            account,
            acc_buckets,
            acc_cooldowns,
            &all_buckets,
            &active_cooldowns,
            settings.proactive_switch_threshold,
            now,
        ) {
            AccountHealthState::Healthy => healthy_accounts += 1,
            AccountHealthState::CoolingDown => {
                cooling_down_accounts += 1;
                if let Some(rec) = earliest_account_recovery(
                    account,
                    acc_buckets,
                    acc_cooldowns,
                    &all_buckets,
                    &active_cooldowns,
                    settings.proactive_switch_threshold,
                    now,
                ) {
                    next_recovery_at = Some(match next_recovery_at {
                        Some(prev) => prev.min(rec),
                        None => rec,
                    });
                }
            }
            AccountHealthState::NeedsAuth => needs_auth_accounts += 1,
            AccountHealthState::ValidationRequired => validation_required_accounts += 1,
            AccountHealthState::SubscriptionRequired => subscription_required_accounts += 1,
            AccountHealthState::Disabled => disabled_accounts += 1,
        }
    }

    let group_summaries = summarize_pool_groups(
        &accounts,
        &all_buckets,
        &active_cooldowns,
        settings.proactive_switch_threshold,
        now,
    );

    let web_ui_url = state.web_ui_url.read().await.clone();

    Ok(PoolOverview {
        total_accounts: accounts.len(),
        healthy_accounts,
        cooling_down_accounts,
        needs_auth_accounts,
        validation_required_accounts,
        subscription_required_accounts,
        disabled_accounts,
        active_session_count,
        agy_binary,
        agy_version,
        proactive_usage_supported,
        next_recovery_at,
        group_summaries,
        web_ui_url,
        proxy: settings.proxy,
    })
}

/// Computes enriched [`AccountSummary`] entries ordered by priority rank.
pub(crate) async fn build_account_summaries(
    state: &DaemonState,
) -> DaemonResult<Vec<AccountSummary>> {
    let now = Utc::now();
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let accounts = state.storage.list_accounts().await?;
    let all_buckets = state.storage.list_all_quota_buckets().await?;
    let active_cooldowns = state.storage.list_active_cooldowns(now).await?;
    let all_models = state.storage.list_all_models().await?;
    let lease_counts = state.leases.active_lease_counts();

    let buckets_by_account = group_buckets_by_account(&all_buckets);
    let cooldowns_by_account = group_cooldowns_by_account(&active_cooldowns);
    let mut models_by_account: HashMap<AccountId, Vec<ModelEntitlement>> = HashMap::new();
    for model in all_models {
        models_by_account
            .entry(model.account_id.clone())
            .or_default()
            .push(model);
    }

    let mut out = Vec::with_capacity(accounts.len());
    for account in accounts {
        let acc_buckets = buckets_by_account
            .get(&account.id)
            .cloned()
            .unwrap_or_default();
        let acc_cooldowns = cooldowns_by_account
            .get(&account.id)
            .cloned()
            .unwrap_or_default();
        let health = classify_account_health(
            &account,
            &acc_buckets,
            &acc_cooldowns,
            &all_buckets,
            &active_cooldowns,
            settings.proactive_switch_threshold,
            now,
        );
        let entitled_models = models_by_account.remove(&account.id).unwrap_or_default();
        let active_session_count = lease_counts.get(&account.id).copied().unwrap_or(0);

        out.push(AccountSummary {
            record: account,
            health,
            quota_buckets: acc_buckets,
            cooldowns: acc_cooldowns,
            entitled_models,
            active_session_count,
        });
    }

    Ok(out)
}

#[async_trait]
impl ControlPlane for DaemonState {
    async fn overview(&self) -> Result<PoolOverview, ControlError> {
        build_overview(self).await.map_err(ControlError::from)
    }

    async fn list_accounts(&self) -> Result<Vec<AccountSummary>, ControlError> {
        build_account_summaries(self)
            .await
            .map_err(ControlError::from)
    }

    async fn inspect_account_home(
        &self,
        account_id: &AccountId,
    ) -> Result<AccountHomeInspection, ControlError> {
        let account = self
            .storage
            .get_account(account_id)
            .await
            .map_err(DaemonError::from)?
            .ok_or_else(|| ControlError::NotFound(format!("account '{account_id}' not found")))?;
        let settings = self
            .storage
            .get_settings(&self.data_dir)
            .await
            .map_err(DaemonError::from)?;
        let id = account.id.clone();
        let home = account.gemini_home;
        let shared = settings.canonical_shared_root;
        let user_gemini = self.user_gemini_dir.clone();

        tokio::task::spawn_blocking(move || {
            inspect_account_home(&id, &home, &shared, user_gemini.as_deref())
        })
        .await
        .map_err(|err| ControlError::Internal(format!("home inspection panicked: {err}")))?
        .map_err(|err| ControlError::from(DaemonError::Runtime(err)))
    }

    async fn start_login(&self, req: StartLoginRequest) -> Result<LoginFlowState, ControlError> {
        let state = self.upgrade_arc().map_err(ControlError::from)?;
        start_login(&state, req).await.map_err(ControlError::from)
    }

    async fn get_login_flow(&self, flow_id: &str) -> Result<LoginFlowState, ControlError> {
        get_login_flow(self, flow_id)
            .await
            .map_err(ControlError::from)
    }

    async fn submit_login(
        &self,
        flow_id: &str,
        code_or_url: &str,
    ) -> Result<LoginFlowState, ControlError> {
        submit_login(self, flow_id, code_or_url)
            .await
            .map_err(ControlError::from)
    }

    async fn cancel_login(&self, flow_id: &str) -> Result<LoginFlowState, ControlError> {
        cancel_login(self, flow_id)
            .await
            .map_err(ControlError::from)
    }

    async fn refresh_auth(&self, account_id: &AccountId) -> Result<LoginFlowState, ControlError> {
        let state = self.upgrade_arc().map_err(ControlError::from)?;
        refresh_auth(&state, account_id)
            .await
            .map_err(ControlError::from)
    }

    async fn refresh_quota(&self, account_id: Option<&AccountId>) -> Result<(), ControlError> {
        if let Some(id) = account_id {
            let exists = self
                .storage
                .get_account(id)
                .await
                .map_err(DaemonError::from)?
                .is_some();
            if !exists {
                return Err(ControlError::NotFound(format!("account '{id}' not found")));
            }
        }
        let state = self.upgrade_arc().map_err(ControlError::from)?;
        refresh_quota_for(&state, account_id)
            .await
            .map_err(ControlError::from)
    }

    async fn refresh_models(&self, account_id: &AccountId) -> Result<(), ControlError> {
        refresh_models_for_account(self, account_id)
            .await
            .map_err(ControlError::from)
    }

    async fn test_account(
        &self,
        account_id: &AccountId,
        req: AccountTestRequest,
    ) -> Result<AccountTestResult, ControlError> {
        test_account_prompt(self, account_id, req)
            .await
            .map_err(ControlError::from)
    }

    async fn clear_cooldown(&self, account_id: &AccountId) -> Result<(), ControlError> {
        let exists = self
            .storage
            .get_account(account_id)
            .await
            .map_err(DaemonError::from)?
            .is_some();
        if !exists {
            return Err(ControlError::NotFound(format!(
                "account '{account_id}' not found"
            )));
        }

        self.storage
            .clear_account_cooldowns(account_id)
            .await
            .map_err(DaemonError::from)?;
        self.router.clear_failure(account_id).await;
        self.emit_event(UiEvent::AccountUpdated {
            account_id: account_id.clone(),
        });
        self.emit_overview_if_subscribed().await;
        self.wake_scheduler();
        Ok(())
    }

    async fn reorder_accounts(&self, ordered_ids: &[AccountId]) -> Result<(), ControlError> {
        self.storage
            .reorder_accounts(ordered_ids)
            .await
            .map_err(DaemonError::from)?;
        if let Some(first) = ordered_ids.first() {
            self.emit_event(UiEvent::AccountUpdated {
                account_id: first.clone(),
            });
        }
        self.emit_event(UiEvent::SettingsUpdated);
        self.emit_overview_if_subscribed().await;
        self.push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
            .await;
        self.wake_scheduler();
        Ok(())
    }

    async fn update_account(
        &self,
        account_id: &AccountId,
        mut patch: AccountPatch,
    ) -> Result<(), ControlError> {
        if let Some(label) = &patch.label {
            let trimmed = label.trim().to_owned();
            if trimmed.is_empty() {
                return Err(ControlError::InvalidInput(
                    "account label cannot be empty".to_owned(),
                ));
            }
            patch.label = Some(trimmed);
        }
        patch.email_hint = patch
            .email_hint
            .map(|opt| opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()));
        patch.tier = patch
            .tier
            .map(|opt| opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()));

        let enabled_changed = patch.enabled.is_some();
        self.storage
            .update_account(account_id, patch)
            .await
            .map_err(DaemonError::from)?;

        if enabled_changed {
            sync_drop_in_sentinel(self)
                .await
                .map_err(ControlError::from)?;
        }

        self.emit_event(UiEvent::AccountUpdated {
            account_id: account_id.clone(),
        });
        self.emit_overview_if_subscribed().await;
        self.push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
            .await;
        self.wake_scheduler();
        Ok(())
    }

    async fn delete_account(
        &self,
        account_id: &AccountId,
        force_drain: bool,
    ) -> Result<(), ControlError> {
        let account = self
            .storage
            .get_account(account_id)
            .await
            .map_err(DaemonError::from)?
            .ok_or_else(|| ControlError::NotFound(format!("account '{account_id}' not found")))?;

        // Acquire `routing_guard` only while registering the delete & drain markers so concurrent
        // `FailoverLease` calls can still migrate active sessions during drain without deadlocking.
        let routing_guard = self.leases.lock_routing().await;
        if self.leases.is_deleting(account_id) {
            return Err(ControlError::Conflict(format!(
                "account '{account_id}' is already being deleted"
            )));
        }
        let delete_guard = self.leases.begin_delete(account_id.clone());
        let drain_guard = self.leases.begin_drain(account_id.clone());
        drop(routing_guard);

        let active_leases = self.leases.account_lease_count(account_id);
        if active_leases > 0 {
            if !force_drain {
                drain_guard.release();
                delete_guard.release();
                return Err(ControlError::ActiveLeaseConflict {
                    account_id: account_id.clone(),
                    active_sessions: active_leases,
                });
            }

            self.push_evict_account_lease(account_id, "account deletion requested")
                .await;
            if let Err(err) = self
                .leases
                .await_account_drain(account_id, self.lease_drain_timeout)
                .await
            {
                drain_guard.release();
                delete_guard.release();
                return Err(ControlError::from(err));
            }
        }

        self.cancel_in_flight_quota_probe(account_id).await;
        cancel_active_flows_for_account(self, account_id).await;

        let home_to_delete = account.gemini_home.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            if home_to_delete.exists() {
                safe_delete_account_home(&home_to_delete)?;
            }
            Ok::<_, agy_proxy_runtime::RuntimeError>(())
        })
        .await
        .map_err(|err| ControlError::Internal(format!("account home cleanup panicked: {err}")))?
        {
            drain_guard.release();
            delete_guard.release();
            return Err(ControlError::from(DaemonError::Runtime(err)));
        }

        self.storage
            .delete_account(account_id)
            .await
            .map_err(DaemonError::from)?;
        self.quota_scheduler.remove_account(account_id).await;
        self.router.clear_failure(account_id).await;
        drain_guard.release();
        delete_guard.release();

        sync_drop_in_sentinel(self)
            .await
            .map_err(ControlError::from)?;

        self.emit_event(UiEvent::AccountDeleted {
            account_id: account_id.clone(),
        });
        self.emit_overview_if_subscribed().await;
        self.push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
            .await;
        self.wake_scheduler();
        Ok(())
    }

    async fn list_model_group_overrides(&self) -> Result<Vec<ModelGroupOverride>, ControlError> {
        self.storage
            .list_model_group_overrides()
            .await
            .map_err(|err| ControlError::from(DaemonError::Storage(err)))
    }

    async fn set_model_group_overrides(
        &self,
        overrides: Vec<ModelGroupOverride>,
    ) -> Result<(), ControlError> {
        for rule in &overrides {
            if rule.model_pattern.trim().is_empty() || rule.group_name.trim().is_empty() {
                return Err(ControlError::InvalidInput(
                    "model-group override pattern and group_name must be non-empty".to_owned(),
                ));
            }
        }

        self.storage
            .replace_model_group_overrides(overrides)
            .await
            .map_err(DaemonError::from)?;
        self.emit_event(UiEvent::SettingsUpdated);
        self.emit_overview_if_subscribed().await;
        self.push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
            .await;
        self.wake_scheduler();
        Ok(())
    }

    async fn get_settings(&self) -> Result<DaemonSettings, ControlError> {
        self.storage
            .get_settings(&self.data_dir)
            .await
            .map_err(|err| ControlError::from(DaemonError::Storage(err)))
    }

    async fn update_settings(
        &self,
        patch: DaemonSettingsPatch,
    ) -> Result<DaemonSettings, ControlError> {
        validate_settings_patch(&patch)?;

        let old_settings = self
            .storage
            .get_settings(&self.data_dir)
            .await
            .map_err(DaemonError::from)?;
        let old_proxy_fp = match self.storage.get_proxy_runtime_config().await {
            Ok(cfg) => Some(cfg.fingerprint()),
            Err(StorageError::InvalidInput(_)) => None,
            Err(err) => return Err(DaemonError::from(err).into()),
        };
        let existing_accounts = self
            .storage
            .list_accounts()
            .await
            .map_err(DaemonError::from)?;

        if let Some(proxy_patch) = &patch.proxy {
            let candidate_proxy_enabled = proxy_patch.enabled.unwrap_or(old_settings.proxy.enabled);
            let candidate_ca_cert_path = match &proxy_patch.ca_cert_path {
                Some(Some(path)) => Some(path.clone()),
                Some(None) => None,
                None => old_settings.proxy.ca_cert_path.clone(),
            };
            if candidate_proxy_enabled && let Some(ca_path) = candidate_ca_cert_path {
                tokio::task::spawn_blocking(move || validate_ca_cert_file(&ca_path))
                    .await
                    .map_err(|err| {
                        ControlError::Internal(format!("CA certificate validation panicked: {err}"))
                    })?
                    .map_err(ControlError::InvalidInput)?;
            }
        }

        let candidate_shared = patch
            .canonical_shared_root
            .as_deref()
            .unwrap_or(&old_settings.canonical_shared_root);
        let candidate_t3 = match &patch.t3_profile_dir {
            Some(Some(dir)) => Some(dir.as_path()),
            Some(None) => None,
            None => old_settings.t3_profile_dir.as_deref(),
        };

        let shared_root_changed = patch.canonical_shared_root.is_some();
        if shared_root_changed || patch.t3_profile_dir.is_some() {
            let shared_for_check = candidate_shared.to_path_buf();
            let accounts_for_check = existing_accounts.clone();
            tokio::task::spawn_blocking(move || {
                validate_canonical_shared_root(&shared_for_check, &accounts_for_check)
            })
            .await
            .map_err(|err| {
                ControlError::Internal(format!("shared root validation panicked: {err}"))
            })??;
        }
        if let Some(t3_dir) = candidate_t3 {
            let t3_for_check = t3_dir.to_path_buf();
            let shared_for_check = candidate_shared.to_path_buf();
            let accounts_for_check = existing_accounts;
            tokio::task::spawn_blocking(move || {
                validate_t3_profile_separation(&t3_for_check, &shared_for_check)?;
                validate_t3_profile_not_account_home(&t3_for_check, &accounts_for_check)
            })
            .await
            .map_err(|err| {
                ControlError::Internal(format!("t3_profile_dir validation panicked: {err}"))
            })??;
        }

        let agy_binary_changed = patch.agy_binary_path.is_some();

        let new_settings = self
            .storage
            .apply_settings_patch(&self.data_dir, patch)
            .await
            .map_err(DaemonError::from)?;
        let new_proxy_fp = match self.storage.get_proxy_runtime_config().await {
            Ok(cfg) => Some(cfg.fingerprint()),
            Err(StorageError::InvalidInput(_)) => None,
            Err(err) => return Err(DaemonError::from(err).into()),
        };

        if old_settings.t3_profile_dir != new_settings.t3_profile_dir
            && let Some(old_t3_dir) = old_settings.t3_profile_dir
        {
            let _ = tokio::task::spawn_blocking(move || sync_t3_sentinel(&old_t3_dir, false)).await;
        }

        if shared_root_changed {
            let shared_for_init = new_settings.canonical_shared_root.clone();
            tokio::task::spawn_blocking(move || ensure_canonical_shared_root(&shared_for_init))
                .await
                .map_err(|err| {
                    ControlError::Internal(format!("shared root setup panicked: {err}"))
                })?
                .map_err(|err| ControlError::from(DaemonError::Runtime(err)))?;

            let accounts = self
                .storage
                .list_accounts()
                .await
                .map_err(DaemonError::from)?;
            for account in accounts {
                let home = account.gemini_home;
                let shared = new_settings.canonical_shared_root.clone();
                let user_gemini = self.user_gemini_dir.clone();
                tokio::task::spawn_blocking(move || {
                    provision_account_home(&home, &shared, user_gemini.as_deref())
                })
                .await
                .map_err(|err| {
                    ControlError::Internal(format!("account home re-provision panicked: {err}"))
                })?
                .map_err(|err| ControlError::from(DaemonError::Runtime(err)))?;
            }
        }

        self.background_semaphore
            .resize(new_settings.max_concurrent_probes);

        if agy_binary_changed {
            *self.cached_binary.lock().await = None;
            self.storage
                .save_cached_initialize(None, None)
                .await
                .map_err(DaemonError::from)?;
        }

        sync_drop_in_sentinel(self)
            .await
            .map_err(ControlError::from)?;

        self.emit_event(UiEvent::SettingsUpdated);
        self.emit_overview_if_subscribed().await;
        self.push_to_all_clients(IpcPushEvent::CatalogOrSettingsUpdated)
            .await;
        if let Some(fp) = new_proxy_fp
            && old_proxy_fp.as_deref() != Some(fp.as_str())
        {
            self.push_to_role(
                IpcClientRole::AcpProxy,
                IpcPushEvent::RecycleUpstreams {
                    reason: "proxy_settings_changed".to_owned(),
                    proxy_fingerprint: fp,
                },
            )
            .await;
        }
        self.wake_scheduler();
        Ok(new_settings)
    }

    async fn test_proxy(&self, request: ProxyTestRequest) -> Result<ProxyTestResult, ControlError> {
        let _permit = tokio::time::timeout(
            Duration::from_millis(500),
            self.proxy_test_semaphore.acquire(),
        )
        .await
        .map_err(|_| {
            ControlError::Conflict("Too many concurrent proxy tests; try again shortly.".to_owned())
        })?
        .map_err(|_| ControlError::Internal("proxy test semaphore closed".to_owned()))?;

        let saved = match self.storage.get_proxy_runtime_config().await {
            Ok(cfg) => cfg,
            Err(StorageError::InvalidInput(_))
                if request.url.is_some() && !request.use_saved_password =>
            {
                ProxyRuntimeConfig::default()
            }
            Err(err) => return Err(DaemonError::from(err).into()),
        };
        let saved_canonical_url = saved.url.as_deref().map(|raw| {
            validate_and_normalize_proxy_url(raw)
                .map(|ep| ep.canonical_url)
                .unwrap_or_else(|_| raw.to_owned())
        });

        let parsed_request_url = match request.url.as_deref() {
            Some(raw) => {
                let parsed =
                    validate_and_normalize_proxy_url(raw).map_err(ControlError::InvalidInput)?;
                let has_inline_creds =
                    parsed.extracted_username.is_some() || parsed.extracted_password.is_some();
                if has_inline_creds && (request.username.is_some() || request.password.is_some()) {
                    return Err(ControlError::InvalidInput(
                        "proxy URL inline credentials cannot be combined with explicit username or password fields"
                            .to_owned(),
                    ));
                }
                Some(parsed)
            }
            None => None,
        };

        let resolved_url = match &parsed_request_url {
            Some(parsed) => Some(parsed.canonical_url.clone()),
            None => saved_canonical_url.clone(),
        };

        let inline_username = parsed_request_url
            .as_ref()
            .and_then(|ep| ep.extracted_username.clone());
        let inline_password = parsed_request_url
            .as_ref()
            .and_then(|ep| ep.extracted_password.clone());

        let explicit_or_inline_username = inline_username.or_else(|| request.username.clone());
        let explicit_or_inline_password = inline_password.or_else(|| request.password.clone());

        let is_same_saved_url = resolved_url.is_some() && resolved_url == saved_canonical_url;

        let resolved_username = match explicit_or_inline_username {
            Some(user) => Some(user),
            None if request.url.is_none() || (request.use_saved_password && is_same_saved_url) => {
                saved.username.clone()
            }
            None => None,
        };

        let effective_password = if request.use_saved_password {
            if request.password.is_some()
                || parsed_request_url
                    .as_ref()
                    .is_some_and(|ep| ep.extracted_password.is_some())
            {
                return Err(ControlError::InvalidInput(
                    "use_saved_password cannot be combined with an explicit or inline proxy password"
                        .to_owned(),
                ));
            }
            let url_matches = request.url.is_none() || is_same_saved_url;
            let username_matches = resolved_username == saved.username;
            if !url_matches || !username_matches {
                return Err(ControlError::InvalidInput(
                    "Cannot reuse the saved proxy password with a different proxy URL or username; supply the password explicitly."
                        .to_owned(),
                ));
            }
            saved.password.clone()
        } else {
            explicit_or_inline_password
        };

        let effective_ca_cert_path = match request.ca_cert_path {
            Some(path) => Some(path),
            None if is_same_saved_url => saved.ca_cert_path.clone(),
            None => None,
        };

        if resolved_url.is_none() {
            return Ok(ProxyTestResult {
                ok: false,
                scheme: None,
                redacted_url: String::new(),
                latency_ms: 0,
                stage: "validation".to_owned(),
                message: "No proxy URL configured or provided.".to_owned(),
            });
        }

        let candidate = ProxyRuntimeConfig {
            enabled: true,
            url: resolved_url,
            username: resolved_username,
            password: effective_password,
            no_proxy: Vec::new(),
            ca_cert_path: effective_ca_cert_path,
        };

        Ok(test_proxy_connectivity(&candidate, DEFAULT_PROXY_TEST_TIMEOUT).await)
    }

    async fn doctor(&self, repair_links: bool) -> Result<DoctorReport, ControlError> {
        run_doctor_checks(self, repair_links)
            .await
            .map_err(ControlError::from)
    }

    async fn list_sessions(&self) -> Result<Vec<ActiveSessionSummary>, ControlError> {
        let _ = prune_missing_sessions_from_disk(self).await;
        let rows = self
            .storage
            .list_sessions()
            .await
            .map_err(DaemonError::from)?;
        let locks = self.leases.session_locks_snapshot();

        let summaries = rows
            .into_iter()
            .map(|row| {
                let lock = locks.get(&row.session_id);
                ActiveSessionSummary {
                    session_id: row.session_id,
                    active_account_id: row.active_account_id,
                    cwd: row.cwd,
                    selected_model: row.selected_model,
                    selected_mode: row.selected_mode,
                    additional_directories: row.additional_directories,
                    session_meta: row.session_meta,
                    upstream_pid: lock.and_then(|l| l.upstream_pid),
                    has_live_lock: lock.is_some(),
                    last_turn_at: row.last_turn_at,
                    updated_at: row.updated_at,
                }
            })
            .collect();

        Ok(summaries)
    }

    async fn list_failover_events(
        &self,
        limit: usize,
    ) -> Result<Vec<FailoverEventRecord>, ControlError> {
        let clamped = limit.clamp(1, 500);
        self.storage
            .list_failover_events(clamped)
            .await
            .map_err(|err| ControlError::from(DaemonError::Storage(err)))
    }

    fn subscribe_events(&self) -> broadcast::Receiver<UiEvent> {
        self.event_tx.subscribe()
    }
}

fn validate_settings_patch(patch: &DaemonSettingsPatch) -> Result<(), ControlError> {
    if let Some(0) = patch.max_concurrent_probes {
        return Err(ControlError::InvalidInput(
            "max_concurrent_probes must be >= 1".to_owned(),
        ));
    }
    if let Some(0) = patch.hot_tier_size {
        return Err(ControlError::InvalidInput(
            "hot_tier_size must be >= 1".to_owned(),
        ));
    }
    if let Some(threshold) = patch.proactive_switch_threshold
        && (!threshold.is_finite() || !(0.0..=1.0).contains(&threshold))
    {
        return Err(ControlError::InvalidInput(
            "proactive_switch_threshold must be finite and between 0.0 and 1.0".to_owned(),
        ));
    }
    if let Some(custom_models) = &patch.custom_models {
        for model in custom_models {
            if model.trim().is_empty() {
                return Err(ControlError::InvalidInput(
                    "custom_models entries must be non-empty".to_owned(),
                ));
            }
        }
    }
    if let Some(Some(binary_path)) = &patch.agy_binary_path {
        if !is_antigravity_cli_name(binary_path) {
            return Err(ControlError::InvalidInput(
                "agy_binary_path executable filename must be 'agy' or 'antigravity'".to_owned(),
            ));
        }
        agy_proxy_runtime::discovery::validate_local_executable(binary_path)
            .map_err(|err| ControlError::InvalidInput(err.to_string()))?;
    }
    Ok(())
}

fn strip_trailing_separators(path: &Path) -> PathBuf {
    let rebuilt: PathBuf = path.components().collect();
    if rebuilt.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        rebuilt
    }
}

fn ensure_existing_real_dir(path: &Path, label: &str) -> Result<(), ControlError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || is_windows_reparse(path) {
            return Err(ControlError::InvalidInput(format!(
                "{label} must be a real directory, not a symlink or junction"
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(ControlError::InvalidInput(format!(
                "{label} must be a directory"
            )));
        }
    }
    Ok(())
}

fn validate_canonical_shared_root(
    shared_root: &Path,
    accounts: &[AccountRecord],
) -> Result<(), ControlError> {
    let raw_shared = strip_trailing_separators(shared_root);
    ensure_existing_real_dir(&raw_shared, "canonical_shared_root")?;
    if std::fs::symlink_metadata(&raw_shared).is_ok() {
        for sub in SHARED_ANTIGRAVITY_SUBDIRS {
            let sub_path = raw_shared.join(sub);
            ensure_existing_real_dir(
                &sub_path,
                &format!("canonical_shared_root subdirectory '{sub}'"),
            )?;
        }
    }

    let norm_shared =
        normalize_path_best_effort(&raw_shared).unwrap_or_else(|_| raw_shared.clone());
    for account in accounts {
        let norm_home = normalize_path_best_effort(&account.gemini_home)
            .unwrap_or_else(|_| account.gemini_home.clone());
        let norm_home_acp = norm_home.join(ANTIGRAVITY_APP_DATA_DIR);
        if paths_equal_platform(&norm_home, &norm_shared)
            || paths_equal_platform(&norm_home_acp, &norm_shared)
            || path_starts_with_platform(&norm_shared, &norm_home)
            || path_starts_with_platform(&norm_home, &norm_shared)
        {
            return Err(ControlError::InvalidInput(format!(
                "canonical_shared_root must be strictly separate from account '{}' home directory",
                account.id
            )));
        }
    }

    Ok(())
}

fn validate_t3_profile_not_account_home(
    t3_profile_dir: &Path,
    accounts: &[AccountRecord],
) -> Result<(), ControlError> {
    let raw_t3 = strip_trailing_separators(t3_profile_dir);
    let norm_t3 = normalize_path_best_effort(&raw_t3).unwrap_or(raw_t3);
    for account in accounts {
        let norm_home = normalize_path_best_effort(&account.gemini_home)
            .unwrap_or_else(|_| account.gemini_home.clone());
        if paths_equal_platform(&norm_home, &norm_t3)
            || path_starts_with_platform(&norm_t3, &norm_home)
            || path_starts_with_platform(&norm_home, &norm_t3)
        {
            return Err(ControlError::InvalidInput(format!(
                "t3_profile_dir must be strictly separate from account '{}' home directory",
                account.id
            )));
        }
    }
    Ok(())
}

fn validate_t3_profile_separation(
    t3_profile_dir: &Path,
    shared_root: &Path,
) -> Result<(), ControlError> {
    let raw_t3 = strip_trailing_separators(t3_profile_dir);
    ensure_existing_real_dir(&raw_t3, "t3_profile_dir")?;
    let raw_t3_acp = raw_t3.join(ANTIGRAVITY_APP_DATA_DIR);
    ensure_existing_real_dir(&raw_t3_acp, "t3_profile_dir/antigravity-acp")?;

    let norm_t3 = normalize_path_best_effort(&raw_t3).unwrap_or(raw_t3);
    let raw_shared = strip_trailing_separators(shared_root);
    let norm_shared = normalize_path_best_effort(&raw_shared).unwrap_or(raw_shared);
    let norm_t3_acp = norm_t3.join(ANTIGRAVITY_APP_DATA_DIR);

    if paths_equal_platform(&norm_t3, &norm_shared)
        || path_starts_with_platform(&norm_t3, &norm_shared)
        || (path_starts_with_platform(&norm_shared, &norm_t3)
            && !paths_equal_platform(&norm_shared, &norm_t3_acp))
    {
        return Err(ControlError::InvalidInput(
            "t3_profile_dir must be strictly separate from canonical_shared_root (except <t3_profile_dir>/antigravity-acp)"
                .to_owned(),
        ));
    }

    Ok(())
}

fn path_starts_with_platform(path: &Path, base: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut p_comps = path.components();
        for b_comp in base.components() {
            let Some(p_comp) = p_comps.next() else {
                return false;
            };
            if !p_comp
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&b_comp.as_os_str().to_string_lossy())
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        path.starts_with(base)
    }
}

pub(crate) fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

#[cfg(windows)]
fn is_windows_reparse(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    std::fs::symlink_metadata(path)
        .map(|meta| (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_windows_reparse(_path: &Path) -> bool {
    false
}

async fn run_doctor_checks(state: &DaemonState, repair_links: bool) -> DaemonResult<DoctorReport> {
    let settings = state.storage.get_settings(&state.data_dir).await?;
    let mut checks = Vec::new();

    // 1. Upstream `agy` binary discovery & self-recursion check.
    let (agy_binary, agy_version, proactive_usage_supported) = match state
        .resolve_agy_binary_fresh(None)
        .await
    {
        Ok(bin) => {
            let version = bin.version.map(|v| v.to_string());
            let proactive = bin
                .capabilities
                .as_ref()
                .is_some_and(|c| c.supports_usage_cli);
            let status = if bin.capabilities.as_ref().is_some_and(|c| c.is_broken) {
                DoctorCheckStatus::Fail
            } else if !proactive {
                DoctorCheckStatus::Warn
            } else {
                DoctorCheckStatus::Pass
            };
            let message = match (&version, status) {
                (Some(v), DoctorCheckStatus::Pass) => format!(
                    "Resolved upstream agy '{}' (version {v}); proactive usage supported.",
                    bin.path.display()
                ),
                (Some(v), DoctorCheckStatus::Warn) => format!(
                    "Resolved upstream agy '{}' (version {v}); upgrade to >= 1.5.22 for proactive usage polling.",
                    bin.path.display()
                ),
                (Some(v), DoctorCheckStatus::Fail) => format!(
                    "Resolved upstream agy '{}' (version {v}) is below minimum 1.5.0.",
                    bin.path.display()
                ),
                (None, _) => format!(
                    "Resolved upstream agy '{}' (version could not be parsed).",
                    bin.path.display()
                ),
            };
            checks.push(DoctorCheck {
                name: "agy_binary".to_owned(),
                status,
                message,
                repaired: false,
            });
            (Some(bin.path), version, proactive)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "agy_binary".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Upstream agy binary discovery failed: {err}"),
                repaired: false,
            });
            (None, None, false)
        }
    };

    // 2. Data directory & IPC runtime directory hygiene.
    checks.push(check_data_dir_hygiene(state));

    // 3. Canonical shared root structure.
    let shared_for_check = settings.canonical_shared_root.clone();
    let shared_check = tokio::task::spawn_blocking(move || {
        check_canonical_shared_root(&shared_for_check, repair_links)
    })
    .await
    .map_err(|err| DaemonError::Internal(format!("shared root doctor task panicked: {err}")))?;
    checks.push(shared_check);

    // 4. Per-account home layouts, links/junctions, and stale usage-home tokens.
    let accounts = state.storage.list_accounts().await?;
    checks.push(
        check_and_repair_account_homes(
            state,
            &accounts,
            &settings.canonical_shared_root,
            repair_links,
        )
        .await?,
    );

    // 5. Shim executable freshness & Drop-In sentinel alignment.
    checks.push(check_shim_and_drop_in(state, &settings, &accounts, repair_links).await);

    // 6. Temporary directory hygiene.
    checks.push(check_temp_dir_hygiene(&state.data_dir, repair_links).await);

    // 7. Sessions DB vs shared conversations/*.db consistency.
    checks.push(check_sessions_consistency(state, repair_links).await?);

    // 8. Application-wide network proxy configuration, CA certificate, secret file hygiene, and reachability.
    checks.push(check_proxy_config(state, &settings, agy_version.as_deref(), repair_links).await?);

    let overall_status = checks
        .iter()
        .map(|c| c.status)
        .max_by_key(|status| match status {
            DoctorCheckStatus::Pass => 0u8,
            DoctorCheckStatus::Warn => 1,
            DoctorCheckStatus::Fail => 2,
        })
        .unwrap_or(DoctorCheckStatus::Pass);

    state.emit_event(UiEvent::DoctorCompleted);

    Ok(DoctorReport {
        overall_status,
        checks,
        agy_binary,
        agy_version,
        proactive_usage_supported,
        data_dir: state.data_dir.clone(),
        canonical_shared_root: settings.canonical_shared_root,
        t3_profile_dir: settings.t3_profile_dir,
    })
}

fn check_data_dir_hygiene(state: &DaemonState) -> DoctorCheck {
    let custom_env = state
        .base_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("AGY_ACP_PROXY_DATA_DIR"))
        .map(|(_, v)| PathBuf::from(v));

    #[cfg(windows)]
    {
        if let Some(custom) = custom_env {
            let lowered = custom.to_string_lossy().to_ascii_lowercase();
            let looks_shared = lowered.contains("\\users\\public")
                || lowered.contains("\\programdata\\")
                || lowered.starts_with("c:\\temp");
            if looks_shared {
                return DoctorCheck {
                    name: "data_dir_permissions".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    message: format!(
                        "Custom AGY_ACP_PROXY_DATA_DIR '{}' may reside under a shared directory; prefer a per-user ACL directory.",
                        state.data_dir.display()
                    ),
                    repaired: false,
                };
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = std::fs::metadata(&state.data_dir) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return DoctorCheck {
                    name: "data_dir_permissions".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    message: format!(
                        "Data directory '{}' has permissive mode {:04o}; recommend 0700{}.",
                        state.data_dir.display(),
                        mode,
                        if custom_env.is_some() {
                            " (custom AGY_ACP_PROXY_DATA_DIR)"
                        } else {
                            ""
                        }
                    ),
                    repaired: false,
                };
            }
        }
    }

    let _ = custom_env;
    DoctorCheck {
        name: "data_dir_permissions".to_owned(),
        status: DoctorCheckStatus::Pass,
        message: format!(
            "Data directory '{}' and runtime IPC dir '{}' are accessible.",
            state.data_dir.display(),
            state.runtime_paths.runtime_dir.display()
        ),
        repaired: false,
    }
}

fn check_canonical_shared_root(shared_root: &Path, repair: bool) -> DoctorCheck {
    let raw_shared = strip_trailing_separators(shared_root);
    if let Err(err) = ensure_existing_real_dir(&raw_shared, "canonical_shared_root") {
        return DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: err.to_string(),
            repaired: false,
        };
    }
    for sub in SHARED_ANTIGRAVITY_SUBDIRS {
        if let Err(err) = ensure_existing_real_dir(
            &raw_shared.join(sub),
            &format!("canonical_shared_root subdirectory '{sub}'"),
        ) {
            return DoctorCheck {
                name: "canonical_shared_root".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: err.to_string(),
                repaired: false,
            };
        }
    }

    let missing: Vec<&str> = SHARED_ANTIGRAVITY_SUBDIRS
        .iter()
        .copied()
        .filter(|sub| !raw_shared.join(sub).is_dir())
        .collect();

    if missing.is_empty() {
        return DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "Canonical shared root '{}' is intact.",
                shared_root.display()
            ),
            repaired: false,
        };
    }

    if repair {
        match ensure_canonical_shared_root(shared_root) {
            Ok(()) => DoctorCheck {
                name: "canonical_shared_root".to_owned(),
                status: DoctorCheckStatus::Pass,
                message: format!(
                    "Repaired missing shared directories ({}) under '{}'.",
                    missing.join(", "),
                    shared_root.display()
                ),
                repaired: true,
            },
            Err(err) => DoctorCheck {
                name: "canonical_shared_root".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Failed to repair canonical shared root: {err}"),
                repaired: false,
            },
        }
    } else {
        DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "Canonical shared root '{}' is missing subdirectories ({}); run doctor --fix to repair.",
                shared_root.display(),
                missing.join(", ")
            ),
            repaired: false,
        }
    }
}

async fn check_and_repair_account_homes(
    state: &DaemonState,
    accounts: &[AccountRecord],
    shared_root: &Path,
    repair_links: bool,
) -> DaemonResult<DoctorCheck> {
    if accounts.is_empty() {
        return Ok(DoctorCheck {
            name: "account_homes".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: "No registered accounts yet.".to_owned(),
            repaired: false,
        });
    }

    let mut broken_details = Vec::new();
    let mut repaired_any = false;
    let mut has_missing_token_warning = false;

    for account in accounts {
        let id = account.id.clone();
        let home = account.gemini_home.clone();
        let shared = shared_root.to_path_buf();
        let user_gemini = state.user_gemini_dir.clone();
        let expected_auth = account.auth_status.is_authenticated();
        let in_flight_probes = Arc::clone(&state.in_flight_quota_probes);

        let (inspection, repaired_here, probe_active) = tokio::task::spawn_blocking(move || {
            let first = inspect_account_home(&id, &home, &shared, user_gemini.as_deref())?;
            let needs_link_fix = first
                .links
                .iter()
                .any(|entry| entry.status != LinkHealthStatus::Healthy)
                || !first.settings_present;
            let mut probe_active = lock_mutex(&in_flight_probes).contains_key(&id);
            let mut did_repair = false;
            let final_insp = if repair_links
                && (needs_link_fix || (first.usage_home_token_present && !probe_active))
            {
                if needs_link_fix {
                    provision_account_home(&home, &shared, user_gemini.as_deref())?;
                    did_repair = true;
                }
                if first.usage_home_token_present {
                    let probe_guard = lock_mutex(&in_flight_probes);
                    if probe_guard.contains_key(&id) {
                        probe_active = true;
                    } else {
                        purge_usage_home_tokens(&home).map_err(|err| {
                            agy_proxy_runtime::RuntimeError::HomeProvision {
                                path: home.clone(),
                                message: err.to_string(),
                            }
                        })?;
                        did_repair = true;
                    }
                }
                if did_repair {
                    inspect_account_home(&id, &home, &shared, user_gemini.as_deref())?
                } else {
                    first
                }
            } else {
                first
            };
            probe_active |= lock_mutex(&in_flight_probes).contains_key(&id);
            Ok::<_, agy_proxy_runtime::RuntimeError>((final_insp, did_repair, probe_active))
        })
        .await
        .map_err(|err| DaemonError::Internal(format!("account home check panicked: {err}")))??;

        repaired_any |= repaired_here;

        let bad_links: Vec<&str> = inspection
            .links
            .iter()
            .filter(|entry| entry.status != LinkHealthStatus::Healthy)
            .map(|entry| entry.relative_path.as_str())
            .collect();
        if !bad_links.is_empty() || !inspection.settings_present {
            broken_details.push(format!("{} ({})", account.label, bad_links.join(", ")));
        }
        if expected_auth && !inspection.token_present {
            has_missing_token_warning = true;
            broken_details.push(format!("{} (missing OAuth token file)", account.label));
        }
        if inspection.usage_home_token_present && !probe_active {
            has_missing_token_warning = true;
            broken_details.push(format!("{} (stale usage-home token copy)", account.label));
        }
    }

    if broken_details.is_empty() {
        return Ok(DoctorCheck {
            name: "account_homes".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: if repaired_any {
                format!(
                    "Repaired isolated home links for {} account(s).",
                    accounts.len()
                )
            } else {
                format!("All {} account home(s) are healthy.", accounts.len())
            },
            repaired: repaired_any,
        });
    }

    let status = if has_missing_token_warning && !repair_links {
        DoctorCheckStatus::Warn
    } else if repair_links {
        DoctorCheckStatus::Fail
    } else {
        DoctorCheckStatus::Warn
    };

    Ok(DoctorCheck {
        name: "account_homes".to_owned(),
        status,
        message: format!(
            "Issues found in account homes: {}",
            broken_details.join("; ")
        ),
        repaired: repaired_any,
    })
}

async fn check_shim_and_drop_in(
    state: &DaemonState,
    settings: &DaemonSettings,
    accounts: &[AccountRecord],
    repair_links: bool,
) -> DoctorCheck {
    let shim_path = agy_proxy_core::bin_dir(&state.data_dir).join(shim_filename());
    let mut repaired = false;
    let mut notes = Vec::new();
    let mut status = DoctorCheckStatus::Pass;

    if shim_path.exists() {
        if repair_links && let Ok(current_exe) = std::env::current_exe() {
            match ensure_shim_refreshed(&state.data_dir, &current_exe) {
                Ok(true) => {
                    repaired = true;
                    notes.push("refreshed installed shim binary".to_owned());
                }
                Ok(false) => {}
                Err(err) => {
                    status = DoctorCheckStatus::Warn;
                    notes.push(format!("could not verify/refresh shim: {err}"));
                }
            }
        }
    } else {
        notes.push("no PATH/T3 shim installed yet (optional)".to_owned());
    }

    if let Some(t3_dir) = &settings.t3_profile_dir {
        if let Err(err) = validate_t3_profile_separation(t3_dir, &settings.canonical_shared_root) {
            status = DoctorCheckStatus::Fail;
            notes.push(err.to_string());
        } else {
            let token_path = t3_dir
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join(OAUTH_TOKEN_FILENAME);
            let has_auth = accounts
                .iter()
                .any(|acc| acc.enabled && acc.auth_status.is_authenticated());
            let token_exists = std::fs::symlink_metadata(&token_path).is_ok();
            if has_auth && !token_exists && repair_links {
                if let Ok(Some(_)) = sync_drop_in_sentinel(state).await {
                    repaired = true;
                    notes.push("synchronized T3 Drop-In sentinel".to_owned());
                }
            } else if has_auth && !token_exists {
                status = DoctorCheckStatus::Warn;
                notes.push(
                    "T3 Drop-In sentinel missing despite authenticated accounts (run doctor --fix)"
                        .to_owned(),
                );
            } else if !has_auth && token_exists {
                if is_t3_sentinel_marker(&token_path) {
                    if repair_links {
                        match sync_drop_in_sentinel(state).await {
                            Ok(Some(SentinelSyncOutcome::Removed)) => {
                                repaired = true;
                                notes.push("removed stale T3 Drop-In sentinel".to_owned());
                            }
                            Ok(_) => {}
                            Err(err) => {
                                status = DoctorCheckStatus::Warn;
                                notes.push(format!(
                                    "failed to clean stale T3 Drop-In sentinel: {err}"
                                ));
                            }
                        }
                    } else {
                        status = DoctorCheckStatus::Warn;
                        notes.push(
                            "stale T3 Drop-In sentinel present with 0 authenticated accounts (run doctor --fix)"
                                .to_owned(),
                        );
                    }
                } else {
                    notes.push(format!(
                        "T3 Drop-In configured at '{}' (user token preserved)",
                        t3_dir.display()
                    ));
                }
            } else if let Some(default_t3) = state
                .t3_state_dir
                .as_ref()
                .cloned()
                .or_else(default_t3_state_dir)
            {
                let _ = default_t3;
                notes.push(format!("T3 Drop-In configured at '{}'", t3_dir.display()));
            }
        }
    }

    DoctorCheck {
        name: "shim_and_drop_in".to_owned(),
        status,
        message: if notes.is_empty() {
            "Shim and Drop-In configuration look good.".to_owned()
        } else {
            notes.join("; ")
        },
        repaired,
    }
}

fn is_t3_sentinel_marker(token_path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(token_path) else {
        return false;
    };
    if meta.file_type().is_symlink()
        || is_windows_reparse(token_path)
        || !meta.file_type().is_file()
        || meta.len() != SENTINEL_TOKEN_CONTENT.len() as u64
    {
        return false;
    }
    std::fs::read(token_path)
        .map(|bytes| bytes == SENTINEL_TOKEN_CONTENT.as_bytes())
        .unwrap_or(false)
}

async fn check_temp_dir_hygiene(data_dir: &Path, repair_links: bool) -> DoctorCheck {
    let tmp_base = tmp_root(data_dir);
    if !repair_links {
        let count = match std::fs::read_dir(&tmp_base) {
            Ok(rd) => rd.filter_map(Result::ok).count(),
            Err(_) => 0,
        };
        return DoctorCheck {
            name: "temp_dirs".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "{count} active/pending entry(ies) under '{}'.",
                tmp_base.display()
            ),
            repaired: false,
        };
    }

    match tokio::task::spawn_blocking(move || sweep_orphan_temp_dirs(&tmp_base)).await {
        Ok(Ok(report)) => DoctorCheck {
            name: "temp_dirs".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "Swept {} orphaned temp dir(s) ({} kept active/failed).",
                report.removed, report.failed
            ),
            repaired: report.removed > 0,
        },
        Ok(Err(err)) => DoctorCheck {
            name: "temp_dirs".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!("Temp directory sweep reported warning: {err}"),
            repaired: false,
        },
        Err(err) => DoctorCheck {
            name: "temp_dirs".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!("Temp directory sweep panicked: {err}"),
            repaired: false,
        },
    }
}

async fn check_sessions_consistency(
    state: &DaemonState,
    repair_links: bool,
) -> DaemonResult<DoctorCheck> {
    if repair_links {
        let pruned = prune_missing_sessions_from_disk(state).await?;
        return Ok(DoctorCheck {
            name: "sessions_consistency".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!("Pruned {pruned} stale session row(s) missing on disk."),
            repaired: pruned > 0,
        });
    }

    let settings = state.storage.get_settings(&state.data_dir).await?;
    let shared_root = settings.canonical_shared_root;
    let existing: HashSet<String> =
        tokio::task::spawn_blocking(move || scan_existing_shared_session_ids(&shared_root))
            .await
            .map_err(|err| DaemonError::Internal(format!("session scan panicked: {err}")))?
            .into_iter()
            .collect();
    let rows = state.storage.list_sessions().await?;
    let missing_count = rows
        .iter()
        .filter(|row| !existing.contains(&row.session_id))
        .count();

    if missing_count == 0 {
        Ok(DoctorCheck {
            name: "sessions_consistency".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!("All {} session record(s) match disk.", rows.len()),
            repaired: false,
        })
    } else {
        Ok(DoctorCheck {
            name: "sessions_consistency".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "{missing_count} session record(s) reference missing .db files; run doctor --fix to prune."
            ),
            repaired: false,
        })
    }
}

async fn check_proxy_config(
    state: &DaemonState,
    settings: &DaemonSettings,
    agy_version: Option<&str>,
    repair_links: bool,
) -> DaemonResult<DoctorCheck> {
    if !settings.proxy.enabled {
        let mut ambient_keys: Vec<&'static str> = Vec::new();
        for candidate in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            if state
                .base_env
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(candidate) && !v.trim().is_empty())
            {
                ambient_keys.push(candidate);
            }
        }
        let message = if ambient_keys.is_empty() {
            "Application-wide proxy disabled (direct connection).".to_owned()
        } else {
            format!(
                "Application-wide proxy disabled (direct connection; ambient host proxy env detected: {}).",
                ambient_keys.join(", ")
            )
        };
        return Ok(DoctorCheck {
            name: "proxy_config".to_owned(),
            status: DoctorCheckStatus::Pass,
            message,
            repaired: false,
        });
    }

    let Some(raw_url) = settings.proxy.url.as_deref() else {
        return Ok(DoctorCheck {
            name: "proxy_config".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: "Application-wide proxy is enabled, but proxy.url is not configured."
                .to_owned(),
            repaired: false,
        });
    };

    let endpoint = match validate_and_normalize_proxy_url(raw_url) {
        Ok(ep) => ep,
        Err(err) => {
            let redacted = redact_proxy_url_for_display(raw_url);
            return Ok(DoctorCheck {
                name: "proxy_config".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Configured proxy URL '{redacted}' is invalid: {err}"),
                repaired: false,
            });
        }
    };

    if let Some(ca_path) = settings.proxy.ca_cert_path.clone() {
        let ca_check = tokio::task::spawn_blocking(move || validate_ca_cert_file(&ca_path))
            .await
            .map_err(|err| {
                DaemonError::Internal(format!("proxy CA doctor check panicked: {err}"))
            })?;
        if let Err(err) = ca_check {
            return Ok(DoctorCheck {
                name: "proxy_config".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!(
                    "Proxy CA certificate validation failed ({}): {err}",
                    endpoint.canonical_url
                ),
                repaired: false,
            });
        }
    }

    let mut status = DoctorCheckStatus::Pass;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut repaired = false;
    let mut warnings: Vec<String> = Vec::new();

    if endpoint.scheme == ProxyScheme::Socks5
        && let Some(ver) = agy_version.and_then(parse_agy_version)
        && (ver.major < 1
            || (ver.major == 1
                && (ver.minor < 5
                    || (ver.minor == 5
                        && (ver.patch < 16 || (ver.patch == 16 && !ver.pre.is_empty()))))))
    {
        status = DoctorCheckStatus::Warn;
        warnings.push(
            "SOCKS5 proxy may fail on agy < 1.5.16 (legacy Python builds lack python-socks); upgrade agy or use an HTTP proxy"
                .to_owned(),
        );
    }

    if settings.proxy.has_password {
        #[cfg(unix)]
        {
            let db_path = state.data_dir.join("proxy.db");
            let (perm_warnings, perm_repaired) = tokio::task::spawn_blocking(move || {
                check_and_repair_proxy_db_permissions_unix(&db_path, repair_links)
            })
            .await
            .map_err(|err| {
                DaemonError::Internal(format!("proxy DB permission check panicked: {err}"))
            })?;
            repaired |= perm_repaired;
            if !perm_warnings.is_empty() {
                status = DoctorCheckStatus::Warn;
                warnings.extend(perm_warnings);
            }
        }
        #[cfg(windows)]
        {
            let _ = repair_links;
            if is_shared_windows_location(&state.data_dir.to_string_lossy()) {
                status = DoctorCheckStatus::Warn;
                warnings.push(
                    "Proxy credentials are stored under a shared Windows directory; prefer a per-user ACL directory"
                        .to_owned(),
                );
            }
        }
    }

    let runtime_proxy = state.storage.get_proxy_runtime_config().await?;
    let probe = test_proxy_connectivity(&runtime_proxy, Duration::from_secs(3)).await;

    let base_message = if probe.ok && probe.stage == "tls_note" {
        format!(
            "Proxy TCP reachable (TLS/auth unverified; verified by agy): {} ({}ms)",
            probe.redacted_url, probe.latency_ms
        )
    } else if probe.ok {
        format!(
            "Proxy reachable: {} ({}ms)",
            probe.redacted_url, probe.latency_ms
        )
    } else {
        status = DoctorCheckStatus::Warn;
        format!(
            "Proxy configured ({}) but unreachable: {}",
            probe.redacted_url, probe.message
        )
    };

    let message = if warnings.is_empty() {
        base_message
    } else {
        format!("{base_message}; {}", warnings.join("; "))
    };

    Ok(DoctorCheck {
        name: "proxy_config".to_owned(),
        status,
        message,
        repaired,
    })
}

/// Returns `true` when `raw_path` points inside a shared/public Windows directory (`Users\Public`,
/// `Users\Default`, `ProgramData`, `Windows\Temp`, drive-root `\Temp`, or UNC network share).
#[cfg(any(windows, test))]
fn is_shared_windows_location(raw_path: &str) -> bool {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let stripped = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .unwrap_or_else(|| trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed).to_owned());

    let normalized = stripped.replace('/', "\\").to_ascii_lowercase();
    let clean = normalized.trim_end_matches('\\');

    // UNC network share (`\\server\share`)
    if clean.starts_with(r"\\") {
        return true;
    }

    if contains_windows_prefix_dir(clean, r"\users\public")
        || contains_windows_prefix_dir(clean, r"\users\default")
        || contains_windows_prefix_dir(clean, r"\programdata")
        || contains_windows_prefix_dir(clean, r"\windows\temp")
    {
        return true;
    }

    // Drive-root `\temp` (e.g. `C:\Temp` or `D:\Temp\foo`), without false-positiving on
    // per-user `%LOCALAPPDATA%\Temp` (`C:\Users\<user>\AppData\Local\Temp`).
    let bytes = clean.as_bytes();
    if bytes.len() >= 7 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let after_drive = &clean[2..];
        if after_drive == r"\temp" || after_drive.starts_with(r"\temp\") {
            return true;
        }
    }

    false
}

#[cfg(any(windows, test))]
fn contains_windows_prefix_dir(lower_clean_path: &str, needle: &str) -> bool {
    if let Some(pos) = lower_clean_path.find(needle) {
        let after = &lower_clean_path[pos + needle.len()..];
        return after.is_empty() || after.starts_with('\\');
    }
    false
}

#[cfg(unix)]
fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(unix)]
fn check_and_repair_proxy_db_permissions_unix(db_path: &Path, repair: bool) -> (Vec<String>, bool) {
    use std::os::unix::fs::PermissionsExt as _;

    let candidates = [
        db_path.to_path_buf(),
        sqlite_sidecar_path(db_path, "-wal"),
        sqlite_sidecar_path(db_path, "-shm"),
    ];

    let mut needs_repair = false;
    let mut warnings = Vec::new();
    for path in &candidates {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!(
                "SQLite file '{}' is a symlink; refusing to modify permissions for stored proxy credentials",
                path.display()
            ));
            continue;
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            if repair {
                needs_repair = true;
            } else {
                warnings.push(format!(
                    "SQLite file '{}' has permissive mode {:04o} while proxy password is saved; run doctor --fix to restrict to 0600",
                    path.display(),
                    mode
                ));
            }
        }
    }

    let mut repaired = false;
    if repair && needs_repair {
        match agy_proxy_storage::enforce_db_file_permissions_unix(db_path) {
            Ok(()) => {
                repaired = true;
                for path in &candidates {
                    let Ok(meta) = std::fs::symlink_metadata(path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o077) != 0 {
                        warnings.push(format!(
                            "SQLite file '{}' still has permissive mode {:04o} after chmod 0600",
                            path.display(),
                            mode
                        ));
                    }
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "failed to tighten SQLite permissions to 0600: {err}"
                ));
            }
        }
    }

    (warnings, repaired)
}

fn group_buckets_by_account(
    buckets: &[QuotaBucketSnapshot],
) -> HashMap<AccountId, Vec<QuotaBucketSnapshot>> {
    let mut map: HashMap<AccountId, Vec<QuotaBucketSnapshot>> = HashMap::new();
    for bucket in buckets {
        map.entry(bucket.account_id.clone())
            .or_default()
            .push(bucket.clone());
    }
    map
}

fn group_cooldowns_by_account(
    cooldowns: &[CooldownRecord],
) -> HashMap<AccountId, Vec<CooldownRecord>> {
    let mut map: HashMap<AccountId, Vec<CooldownRecord>> = HashMap::new();
    for cd in cooldowns {
        map.entry(cd.account_id.clone())
            .or_default()
            .push(cd.clone());
    }
    map
}

fn classify_account_health(
    account: &AccountRecord,
    account_buckets: &[QuotaBucketSnapshot],
    account_cooldowns: &[CooldownRecord],
    all_buckets: &[QuotaBucketSnapshot],
    active_cooldowns: &[CooldownRecord],
    threshold: f64,
    now: DateTime<Utc>,
) -> AccountHealthState {
    if !account.enabled {
        return AccountHealthState::Disabled;
    }

    match &account.auth_status {
        agy_proxy_core::AuthStatus::Unauthenticated => return AccountHealthState::NeedsAuth,
        agy_proxy_core::AuthStatus::ValidationRequired { .. } => {
            return AccountHealthState::ValidationRequired;
        }
        agy_proxy_core::AuthStatus::SubscriptionRequired => {
            return AccountHealthState::SubscriptionRequired;
        }
        agy_proxy_core::AuthStatus::Authenticated => {}
    }

    let has_global_or_group_cooldown = account_cooldowns.iter().any(|cd| {
        cd.reset_at.is_none_or(|r| r > now)
            && matches!(cd.scope, CooldownScope::Global | CooldownScope::Group(_))
    });
    if has_global_or_group_cooldown {
        return AccountHealthState::CoolingDown;
    }

    let groups: HashSet<&str> = account_buckets
        .iter()
        .map(|b| b.group_name.as_str())
        .collect();
    if !groups.is_empty()
        && groups.iter().all(|group_name| {
            effective_group_state(
                &account.id,
                group_name,
                all_buckets,
                active_cooldowns,
                threshold,
                now,
            )
            .is_exhausted
        })
    {
        return AccountHealthState::CoolingDown;
    }

    AccountHealthState::Healthy
}

fn earliest_account_recovery(
    account: &AccountRecord,
    account_buckets: &[QuotaBucketSnapshot],
    account_cooldowns: &[CooldownRecord],
    all_buckets: &[QuotaBucketSnapshot],
    active_cooldowns: &[CooldownRecord],
    threshold: f64,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let mut best: Option<DateTime<Utc>> = None;

    for cd in account_cooldowns {
        if let Some(reset_at) = cd.reset_at
            && reset_at > now
            && matches!(cd.scope, CooldownScope::Global | CooldownScope::Group(_))
        {
            best = Some(best.map_or(reset_at, |prev| prev.min(reset_at)));
        }
    }

    let groups: HashSet<&str> = account_buckets
        .iter()
        .map(|b| b.group_name.as_str())
        .collect();
    for group_name in groups {
        let eff = effective_group_state(
            &account.id,
            group_name,
            all_buckets,
            active_cooldowns,
            threshold,
            now,
        );
        if eff.is_exhausted
            && let Some(reset_at) = eff.resets_at
            && reset_at > now
        {
            best = Some(best.map_or(reset_at, |prev| prev.min(reset_at)));
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_core::{AuthStatus, account_home_dir, resolve_mock_agy_bin};
    use agy_proxy_ipc::RuntimePaths;
    use agy_proxy_quota::SchedulerConfig;
    use agy_proxy_storage::StorageHandle;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;

    use crate::state::DaemonStateInit;

    #[tokio::test]
    async fn doctor_repair_skips_usage_home_purge_while_probe_in_flight() {
        let temp = TempDir::new().expect("tempdir");
        let data_dir = temp.path().join("data");
        let bin_dir = temp.path().join("bin");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        std::fs::create_dir_all(&bin_dir).expect("mkdir bin");

        let mock_src = resolve_mock_agy_bin().expect("mock-agy");
        let bin_path = bin_dir.join(shim_filename());
        std::fs::copy(&mock_src, &bin_path).expect("copy mock-agy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = std::fs::metadata(&bin_path).expect("stat").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bin_path, perms).expect("chmod");
        }

        let scenario_path = temp.path().join("scenario.json");
        std::fs::write(&scenario_path, b"{\"version\":\"1.6.0\"}").expect("write scenario");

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

        let state = DaemonState::new_arc(DaemonStateInit {
            runtime_paths,
            storage,
            settings: settings.clone(),
            scheduler_config: SchedulerConfig::default(),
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
                agy_binary_path: Some(Some(bin_path)),
                ..Default::default()
            })
            .await
            .expect("update settings");

        let account_id = AccountId("acct-probe".to_owned());
        let raw_home = account_home_dir(&data_dir, &account_id);
        provision_account_home(&raw_home, &settings.canonical_shared_root, None)
            .expect("provision home");
        std::fs::write(
            raw_home
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join(OAUTH_TOKEN_FILENAME),
            b"tok-probe\n",
        )
        .expect("write account token");
        let clean_home = normalize_path_best_effort(&raw_home).unwrap_or(raw_home);
        let now = Utc::now();
        state
            .storage
            .insert_account(AccountRecord {
                id: account_id.clone(),
                label: "In-Flight Probe Acc".to_owned(),
                email_hint: None,
                discovered_email: None,
                notes: None,
                tier: None,
                detected_tier: None,
                priority_rank: 0,
                enabled: true,
                auth_status: AuthStatus::Authenticated,
                gemini_home: clean_home.clone(),
                agy_version: Some("1.6.0".to_owned()),
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("insert account");

        let usage_token_dir = clean_home
            .join("usage-home")
            .join(".gemini")
            .join("antigravity-cli");
        std::fs::create_dir_all(&usage_token_dir).expect("mkdir usage-home");
        let usage_token_path = usage_token_dir.join(OAUTH_TOKEN_FILENAME);
        std::fs::write(&usage_token_path, b"in-flight-copy\n").expect("write staged token");

        // While probe is registered in `in_flight_quota_probes`, `doctor(true)` must NOT purge `usage-home`.
        let (_token, run_guard) = state
            .try_begin_quota_probe(&account_id)
            .expect("register active probe");
        let report_active = state
            .doctor(true)
            .await
            .expect("doctor during active probe");
        assert!(
            usage_token_path.exists(),
            "doctor(true) must skip purge_usage_home_tokens while probe is in flight"
        );
        let homes_check_active = report_active
            .checks
            .iter()
            .find(|c| c.name == "account_homes")
            .expect("account_homes check present");
        assert_eq!(homes_check_active.status, DoctorCheckStatus::Pass);

        // Once the in-flight probe completes and drops its guard, `doctor(true)` purges the stale token.
        drop(run_guard);
        let report_stale = state
            .doctor(true)
            .await
            .expect("doctor after probe finished");
        assert!(
            !usage_token_path.exists(),
            "doctor(true) must purge leftover usage-home token when no probe is active"
        );
        let homes_check_stale = report_stale
            .checks
            .iter()
            .find(|c| c.name == "account_homes")
            .expect("account_homes check present");
        assert_eq!(homes_check_stale.status, DoctorCheckStatus::Pass);
        assert!(homes_check_stale.repaired);
    }

    #[test]
    fn shared_windows_location_matches_shared_dirs_without_prefix_false_positives() {
        // Positive cases: shared/public Windows locations, verbatim prefixes, forward slashes, UNC.
        for shared in [
            r"C:\Users\Public",
            r"C:\Users\Public\agy-pool",
            r"\\?\C:\Users\Public\agy-pool",
            "C:/Users/Public/agy-pool/",
            r"C:\Users\Default",
            r"C:\Users\Default\agy-pool",
            r"C:\ProgramData",
            r"C:\ProgramData\agy-pool",
            r"C:\Windows\Temp",
            r"C:\Windows\Temp\agy-pool",
            r"C:\Temp",
            r"C:\Temp\",
            r"D:\Temp\agy-pool",
            r"\\?\D:\Temp\agy-pool",
            "d:/temp/agy-pool",
            r"\\server\share\agy-pool",
            r"\\?\UNC\server\share\agy-pool",
        ] {
            assert!(
                is_shared_windows_location(shared),
                "expected '{shared}' to be flagged as a shared Windows location"
            );
        }

        // Negative cases: non-shared directories, boundary-adjacent names, per-user AppData\Local\Temp.
        for private in [
            "",
            "   ",
            r"C:\TempData",
            r"C:\TempData\agy-pool",
            r"D:\Temporary\agy-pool",
            r"C:\Users\PublicRelations",
            r"C:\Users\PublicRelations\agy-pool",
            r"C:\Users\DefaultUser\agy-pool",
            r"C:\ProgramDataBackup\agy-pool",
            r"C:\Windows\TempFiles\agy-pool",
            r"C:\Users\alice\AppData\Local\Temp\agy-pool",
            r"C:\Users\alice\AppData\Local\agy-acp-proxy",
            r"\\?\C:\Users\alice\AppData\Local\agy-acp-proxy",
        ] {
            assert!(
                !is_shared_windows_location(private),
                "expected '{private}' NOT to be flagged as a shared Windows location"
            );
        }
    }
}
