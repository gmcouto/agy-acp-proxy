//! Core async service boundaries separating routing, control plane, Web UI, and daemon.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::domain::{
    AccountHomeInspection, AccountId, AccountPatch, AccountSummary, AccountTestRequest,
    AccountTestResult, ActiveSessionSummary, ControlError, DaemonSettings, DaemonSettingsPatch,
    DoctorReport, FailoverEventRecord, LoginFlowState, MergedModelEntry, ModelGroupOverride,
    PoolOverview, ProxyTestRequest, ProxyTestResult, RoutingDecision, RoutingError,
    StartLoginRequest, UiEvent,
};

/// Selects eligible backend Antigravity accounts and exposes the merged union model catalog.
#[async_trait]
pub trait AccountRouter: Send + Sync {
    /// Selects the highest-ranked eligible backend account for `requested_model`.
    ///
    /// When `allow_cooled_down_for_non_prompt` is `true` (used by `session/new`, `session/list`,
    /// and model discovery), falls back to the soonest-to-reset account if all enabled
    /// authenticated accounts are in quota cooldown, while still excluding unauthenticated,
    /// `ValidationRequired`, `SubscriptionRequired`, and unentitled-model accounts.
    async fn select_account(
        &self,
        requested_model: Option<&str>,
        current_account: Option<&AccountId>,
        excluded_accounts: &HashSet<AccountId>,
        active_leases: &HashMap<AccountId, usize>,
        allow_cooled_down_for_non_prompt: bool,
    ) -> Result<RoutingDecision, RoutingError>;

    /// Builds the merged union model catalog across all enabled authenticated accounts.
    async fn union_model_catalog(&self) -> Result<Vec<MergedModelEntry>, RoutingError>;
}

/// Daemon control-plane interface consumed by `web-ui` without circular crate dependencies.
#[async_trait]
pub trait ControlPlane: Send + Sync {
    /// Returns the high-level pool health summary and group quota metrics.
    async fn overview(&self) -> Result<PoolOverview, ControlError>;

    /// Lists all registered accounts with their cached quotas, cooldowns, models, and live leases.
    async fn list_accounts(&self) -> Result<Vec<AccountSummary>, ControlError>;

    /// Inspects non-secret filesystem layout and symlink/junction health for an account.
    async fn inspect_account_home(
        &self,
        account_id: &AccountId,
    ) -> Result<AccountHomeInspection, ControlError>;

    /// Starts an interactive `agy acp --login` flow to onboard a new account.
    async fn start_login(&self, req: StartLoginRequest) -> Result<LoginFlowState, ControlError>;

    /// Retrieves flow-scoped login state (including `authorization_url` for the caller).
    async fn get_login_flow(&self, flow_id: &str) -> Result<LoginFlowState, ControlError>;

    /// Submits a Google OAuth authorization code or callback URL to a waiting `--login` flow.
    async fn submit_login(
        &self,
        flow_id: &str,
        code_or_url: &str,
    ) -> Result<LoginFlowState, ControlError>;

    /// Cancels an active `--login` flow and cleans up staged directories.
    async fn cancel_login(&self, flow_id: &str) -> Result<LoginFlowState, ControlError>;

    /// Drains leases for `account_id`, purges `usage-home`, and starts an in-place `--login` refresh.
    async fn refresh_auth(&self, account_id: &AccountId) -> Result<LoginFlowState, ControlError>;

    /// Triggers bounded proactive quota refresh for one account or the full pool.
    async fn refresh_quota(&self, account_id: Option<&AccountId>) -> Result<(), ControlError>;

    /// Probes and refreshes cached model entitlements and `thought_level` options for an account.
    async fn refresh_models(&self, account_id: &AccountId) -> Result<(), ControlError>;

    /// Runs a live disposable single-prompt diagnostic against `account_id` and returns latency and output.
    async fn test_account(
        &self,
        account_id: &AccountId,
        req: AccountTestRequest,
    ) -> Result<AccountTestResult, ControlError>;

    /// Clears active reactive cooldowns for `account_id`.
    async fn clear_cooldown(&self, account_id: &AccountId) -> Result<(), ControlError>;

    /// Atomically updates priority ranks according to the supplied ordered account ID slice.
    async fn reorder_accounts(&self, ordered_ids: &[AccountId]) -> Result<(), ControlError>;

    /// Updates mutable metadata (`label`, `email_hint`, `notes`, `tier`, `enabled`, `priority_rank`).
    async fn update_account(
        &self,
        account_id: &AccountId,
        patch: AccountPatch,
    ) -> Result<(), ControlError>;

    /// Removes an account and safely unlinks junctions/symlinks without touching shared data.
    async fn delete_account(
        &self,
        account_id: &AccountId,
        force_drain: bool,
    ) -> Result<(), ControlError>;

    /// Lists configured model-pattern to quota-group overrides.
    async fn list_model_group_overrides(&self) -> Result<Vec<ModelGroupOverride>, ControlError>;

    /// Replaces configured model-pattern to quota-group overrides.
    async fn set_model_group_overrides(
        &self,
        overrides: Vec<ModelGroupOverride>,
    ) -> Result<(), ControlError>;

    /// Returns current persistent daemon settings.
    async fn get_settings(&self) -> Result<DaemonSettings, ControlError>;

    /// Applies partial updates to persistent daemon settings.
    async fn update_settings(
        &self,
        patch: DaemonSettingsPatch,
    ) -> Result<DaemonSettings, ControlError>;

    /// Tests connectivity to the saved or draft application-wide network proxy.
    async fn test_proxy(&self, request: ProxyTestRequest) -> Result<ProxyTestResult, ControlError>;

    /// Runs diagnostic health checks (and repairs shared/config links when `repair_links` is true).
    async fn doctor(&self, repair_links: bool) -> Result<DoctorReport, ControlError>;

    /// Lists tracked ACP sessions along with live lock/PID metadata.
    async fn list_sessions(&self) -> Result<Vec<ActiveSessionSummary>, ControlError>;

    /// Lists recent account failover events in reverse chronological order.
    async fn list_failover_events(
        &self,
        limit: usize,
    ) -> Result<Vec<FailoverEventRecord>, ControlError>;

    /// Subscribes to non-secret control-plane events for Web UI SSE streaming.
    fn subscribe_events(&self) -> broadcast::Receiver<UiEvent>;
}
