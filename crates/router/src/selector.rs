//! Deterministic account routing engine and SQLite-backed [`DefaultAccountRouter`].

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use agy_proxy_core::{
    AccountId, AccountRecord, AccountRouter, CooldownReason, CooldownRecord, CooldownScope,
    DaemonSettings, MergedModelEntry, ModelEntitlement, ModelGroupOverride, QuotaBucketSnapshot,
    RoutingDecision, RoutingError, SwitchReason, UnionModelCatalog,
};
use agy_proxy_quota::effective_group_state;
use agy_proxy_storage::StorageHandle;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;

use crate::catalog::build_union_catalog;
use crate::group::classify_model_group;

/// Complete immutable pool snapshot consumed by [`select_account_from_snapshot`].
#[derive(Debug, Clone)]
pub struct RouterSnapshot<'a> {
    /// All registered accounts in the pool.
    pub accounts: &'a [AccountRecord],
    /// Discovered model entitlements across accounts.
    pub models: &'a [ModelEntitlement],
    /// Cached proactive quota buckets across accounts.
    pub quota_buckets: &'a [QuotaBucketSnapshot],
    /// Cooldown entries (expired entries with `reset_at <= now` are ignored safely).
    pub cooldowns: &'a [CooldownRecord],
    /// User-configured model-pattern to quota-group overrides.
    pub model_group_overrides: &'a [ModelGroupOverride],
    /// Persistent daemon routing settings (`proactive_switch_threshold`,
    /// `max_concurrent_sessions_per_account`, etc.).
    pub settings: &'a DaemonSettings,
    /// Optional per-account last reactive failure timestamps used as a ranking tie-breaker.
    pub last_failed_at: &'a HashMap<AccountId, DateTime<Utc>>,
}

/// Parameters governing a single routing decision in [`select_account_from_snapshot`].
#[derive(Debug, Clone)]
pub struct SelectionParams<'a> {
    /// Target model ID requested by the turn/session, if known.
    pub requested_model: Option<&'a str>,
    /// Currently assigned sticky account ID, if any.
    pub current_account: Option<&'a AccountId>,
    /// Accounts explicitly excluded for this attempt (e.g., already tried in this turn).
    pub excluded_accounts: &'a HashSet<AccountId>,
    /// Live `account_leases` counts keyed by account ID for soft burst concurrency spreading.
    pub active_leases: &'a HashMap<AccountId, usize>,
    /// Allows fallback to the soonest-to-reset quota-cooled account for non-prompt operations
    /// (`session/new`, `session/list`, model discovery) while still excluding auth, validation,
    /// excluded, and unentitled-model accounts.
    pub allow_cooled_down_for_non_prompt: bool,
    /// Evaluation timestamp used for cooldown expiry and future reset sorting.
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntitlementMatch {
    Any,
    Explicit,
    UnknownCatalog,
    NotEntitled,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum CooldownFilterState {
    Available {
        effective_remaining: Option<f64>,
    },
    QuotaCooledDown {
        effective_remaining: Option<f64>,
        future_reset_at: Option<DateTime<Utc>>,
    },
    BlockedValidation,
    BlockedModel,
}

#[derive(Debug, Clone)]
struct EvaluatedCandidate<'a> {
    account: &'a AccountRecord,
    entitlement: EntitlementMatch,
    cooldown_state: CooldownFilterState,
    active_leases: usize,
    last_failed_at: Option<DateTime<Utc>>,
}

/// Pure, deterministic account selector operating over an immutable [`RouterSnapshot`].
///
/// Implements the full filtering, non-prompt cooldown fallback, entitlement resolution, sticky
/// preservation, and soft burst concurrency ranking rules.
pub fn select_account_from_snapshot(
    input: &RouterSnapshot<'_>,
    params: &SelectionParams<'_>,
) -> Result<RoutingDecision, RoutingError> {
    if input.accounts.is_empty() {
        return Err(RoutingError::NoAccountsConfigured);
    }

    let enabled_authenticated: Vec<&AccountRecord> = input
        .accounts
        .iter()
        .filter(|acc| acc.enabled && acc.auth_status.is_authenticated())
        .collect();
    if enabled_authenticated.is_empty() {
        return Err(RoutingError::AllAccountsUnauthenticated);
    }

    let requested_model = params
        .requested_model
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_group =
        requested_model.and_then(|m| classify_model_group(m, input.model_group_overrides));
    let threshold = sanitize_threshold(input.settings.proactive_switch_threshold);

    let mut models_by_account: HashMap<&AccountId, HashSet<&str>> = HashMap::new();
    for entry in input.models {
        let model_id = entry.model_id.trim();
        if !model_id.is_empty() {
            models_by_account
                .entry(&entry.account_id)
                .or_default()
                .insert(model_id);
        }
    }

    let mut buckets_by_account: HashMap<&AccountId, Vec<QuotaBucketSnapshot>> = HashMap::new();
    for bucket in input.quota_buckets {
        buckets_by_account
            .entry(&bucket.account_id)
            .or_default()
            .push(bucket.clone());
    }

    let mut cooldowns_by_account: HashMap<&AccountId, Vec<CooldownRecord>> = HashMap::new();
    for cd in input.cooldowns {
        if cd.reset_at.is_none_or(|r| r > params.now) {
            cooldowns_by_account
                .entry(&cd.account_id)
                .or_default()
                .push(cd.clone());
        }
    }

    let non_excluded: Vec<&AccountRecord> = enabled_authenticated
        .iter()
        .copied()
        .filter(|acc| !params.excluded_accounts.contains(&acc.id))
        .collect();

    if non_excluded.is_empty() {
        let earliest_reset_at = enabled_authenticated
            .iter()
            .filter_map(|acc| {
                let acct_buckets = buckets_by_account
                    .get(&acc.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let acct_cooldowns = cooldowns_by_account
                    .get(&acc.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                match evaluate_cooldown_state(
                    acc,
                    requested_model,
                    target_group.as_deref(),
                    acct_buckets,
                    acct_cooldowns,
                    threshold,
                    params.now,
                ) {
                    CooldownFilterState::QuotaCooledDown {
                        future_reset_at, ..
                    } => future_reset_at,
                    _ => None,
                }
            })
            .min();
        return Err(RoutingError::AllAccountsCooledDown { earliest_reset_at });
    }

    let evaluated: Vec<EvaluatedCandidate<'_>> = non_excluded
        .into_iter()
        .map(|account| {
            let entitlement =
                evaluate_entitlement(requested_model, models_by_account.get(&account.id));
            let acct_buckets = buckets_by_account
                .get(&account.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let acct_cooldowns = cooldowns_by_account
                .get(&account.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let cooldown_state = evaluate_cooldown_state(
                account,
                requested_model,
                target_group.as_deref(),
                acct_buckets,
                acct_cooldowns,
                threshold,
                params.now,
            );
            EvaluatedCandidate {
                account,
                entitlement,
                cooldown_state,
                active_leases: params.active_leases.get(&account.id).copied().unwrap_or(0),
                last_failed_at: input.last_failed_at.get(&account.id).copied(),
            }
        })
        .collect();

    // Step 3 + Step 5: filter uncooled candidates, then resolve entitlement (explicit -> unknown).
    let uncooled_available: Vec<&EvaluatedCandidate<'_>> = evaluated
        .iter()
        .filter(|cand| matches!(cand.cooldown_state, CooldownFilterState::Available { .. }))
        .collect();

    let mut eligible_uncooled = filter_by_entitlement(&uncooled_available, requested_model);

    if !eligible_uncooled.is_empty() {
        // Step 6: sticky `current_account` wins if eligible and strictly above threshold (when known).
        if let Some(curr_id) = params.current_account
            && let Some(sticky) = eligible_uncooled
                .iter()
                .copied()
                .find(|cand| cand.account.id == *curr_id)
        {
            let eff = match sticky.cooldown_state {
                CooldownFilterState::Available {
                    effective_remaining,
                } => effective_remaining,
                _ => None,
            };
            if eff.is_none_or(|rem| rem > threshold) {
                return Ok(RoutingDecision {
                    account: sticky.account.clone(),
                    reason: SwitchReason::InitialRoute,
                    fallback_cooldown: false,
                    effective_remaining_fraction: eff,
                });
            }
        }

        let cap = input.settings.max_concurrent_sessions_per_account;
        eligible_uncooled.sort_by(|a, b| compare_ranked_candidates(a, b, cap));
        let chosen = eligible_uncooled[0];
        let eff = match chosen.cooldown_state {
            CooldownFilterState::Available {
                effective_remaining,
            } => effective_remaining,
            _ => None,
        };
        let reason = determine_switch_reason(
            input.accounts,
            params.current_account,
            &chosen.account.id,
            requested_model,
            &models_by_account,
            &cooldowns_by_account,
        );

        return Ok(RoutingDecision {
            account: chosen.account.clone(),
            reason,
            fallback_cooldown: false,
            effective_remaining_fraction: eff,
        });
    }

    // Step 4: check candidates eliminated solely by quota/rate-limit cooldowns or proactive exhaustion.
    let quota_cooled_all: Vec<&EvaluatedCandidate<'_>> = evaluated
        .iter()
        .filter(|cand| {
            matches!(
                cand.cooldown_state,
                CooldownFilterState::QuotaCooledDown { .. }
            )
        })
        .collect();

    let mut quota_cooled_entitled = filter_by_entitlement(&quota_cooled_all, requested_model);

    if !quota_cooled_entitled.is_empty() {
        let earliest_reset_at = quota_cooled_entitled
            .iter()
            .filter_map(|cand| match cand.cooldown_state {
                CooldownFilterState::QuotaCooledDown {
                    future_reset_at, ..
                } => future_reset_at,
                _ => None,
            })
            .min();

        if !params.allow_cooled_down_for_non_prompt {
            return Err(RoutingError::AllAccountsCooledDown { earliest_reset_at });
        }

        quota_cooled_entitled.sort_by(compare_cooled_down_fallback);
        let chosen = quota_cooled_entitled[0];
        let eff = match chosen.cooldown_state {
            CooldownFilterState::QuotaCooledDown {
                effective_remaining,
                ..
            } => effective_remaining,
            _ => None,
        };
        let reason = determine_switch_reason(
            input.accounts,
            params.current_account,
            &chosen.account.id,
            requested_model,
            &models_by_account,
            &cooldowns_by_account,
        );

        return Ok(RoutingDecision {
            account: chosen.account.clone(),
            reason,
            fallback_cooldown: true,
            effective_remaining_fraction: eff,
        });
    }

    // Explain why zero candidates qualified when no quota-cooled fallback exists.
    let any_validation_blocked = evaluated
        .iter()
        .any(|cand| matches!(cand.cooldown_state, CooldownFilterState::BlockedValidation));
    let any_model_rejection = evaluated.iter().any(|cand| {
        matches!(cand.cooldown_state, CooldownFilterState::BlockedModel)
            || cand.entitlement == EntitlementMatch::NotEntitled
    });

    if any_model_rejection && let Some(model_id) = requested_model {
        return Err(RoutingError::NoEntitledAccount {
            model_id: model_id.to_owned(),
        });
    }

    if any_validation_blocked {
        return Err(RoutingError::AllAccountsUnauthenticated);
    }

    if let Some(model_id) = requested_model {
        return Err(RoutingError::NoEntitledAccount {
            model_id: model_id.to_owned(),
        });
    }

    Err(RoutingError::AllAccountsCooledDown {
        earliest_reset_at: None,
    })
}

fn sanitize_threshold(raw: f64) -> f64 {
    if raw.is_finite() {
        raw.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn evaluate_entitlement(
    requested_model: Option<&str>,
    account_models: Option<&HashSet<&str>>,
) -> EntitlementMatch {
    let Some(model) = requested_model else {
        return EntitlementMatch::Any;
    };
    match account_models {
        Some(set) if !set.is_empty() => {
            if set.contains(model) {
                EntitlementMatch::Explicit
            } else {
                EntitlementMatch::NotEntitled
            }
        }
        _ => EntitlementMatch::UnknownCatalog,
    }
}

fn evaluate_cooldown_state(
    account: &AccountRecord,
    requested_model: Option<&str>,
    target_group: Option<&str>,
    acct_buckets: &[QuotaBucketSnapshot],
    acct_cooldowns: &[CooldownRecord],
    threshold: f64,
    now: DateTime<Utc>,
) -> CooldownFilterState {
    // Hard non-quota rejections (never eligible for `allow_cooled_down_for_non_prompt` fallback).
    // Check `ValidationRequired` in its own pass first so slice order in `input.cooldowns` never
    // lets a model-scoped cooldown shadow an account-level validation requirement.
    for cd in acct_cooldowns {
        if cd.reason == CooldownReason::ValidationRequired
            && match &cd.scope {
                CooldownScope::Global => true,
                CooldownScope::Group(g) => target_group == Some(g.as_str()),
                CooldownScope::Model(m) => requested_model == Some(m.as_str()),
            }
        {
            return CooldownFilterState::BlockedValidation;
        }
    }
    for cd in acct_cooldowns {
        if let Some(req_model) = requested_model
            && let CooldownScope::Model(cd_model) = &cd.scope
            && cd_model == req_model
        {
            return CooldownFilterState::BlockedModel;
        }
    }

    // Active global quota/rate-limit cooldown always blocks regardless of model group.
    let global_quota_cds: Vec<&CooldownRecord> = acct_cooldowns
        .iter()
        .filter(|cd| matches!(cd.scope, CooldownScope::Global))
        .collect();

    if let Some(group) = target_group {
        let state = effective_group_state(
            &account.id,
            group,
            acct_buckets,
            acct_cooldowns,
            threshold,
            now,
        );
        if state.is_exhausted {
            return CooldownFilterState::QuotaCooledDown {
                effective_remaining: Some(state.effective_remaining),
                future_reset_at: state.resets_at.filter(|ts| *ts > now),
            };
        }
        return CooldownFilterState::Available {
            effective_remaining: state.has_buckets.then_some(state.effective_remaining),
        };
    }

    if !global_quota_cds.is_empty() {
        let future_reset_at = global_quota_cds
            .iter()
            .filter_map(|cd| cd.reset_at)
            .filter(|ts| *ts > now)
            .max();
        return CooldownFilterState::QuotaCooledDown {
            effective_remaining: Some(0.0),
            future_reset_at,
        };
    }

    CooldownFilterState::Available {
        effective_remaining: None,
    }
}

fn filter_by_entitlement<'a>(
    candidates: &[&'a EvaluatedCandidate<'a>],
    requested_model: Option<&str>,
) -> Vec<&'a EvaluatedCandidate<'a>> {
    if requested_model.is_none() {
        return candidates.to_vec();
    }

    let explicit: Vec<&'a EvaluatedCandidate<'a>> = candidates
        .iter()
        .copied()
        .filter(|cand| cand.entitlement == EntitlementMatch::Explicit)
        .collect();
    if !explicit.is_empty() {
        return explicit;
    }

    candidates
        .iter()
        .copied()
        .filter(|cand| cand.entitlement == EntitlementMatch::UnknownCatalog)
        .collect()
}

fn effective_for_ranking(cand: &EvaluatedCandidate<'_>) -> f64 {
    let raw = match cand.cooldown_state {
        CooldownFilterState::Available {
            effective_remaining,
        }
        | CooldownFilterState::QuotaCooledDown {
            effective_remaining,
            ..
        } => effective_remaining,
        _ => None,
    };
    match raw {
        Some(v) if v.is_finite() => v.clamp(0.0, 1.0),
        _ => 1.0,
    }
}

fn compare_ranked_candidates(
    a: &EvaluatedCandidate<'_>,
    b: &EvaluatedCandidate<'_>,
    cap: usize,
) -> std::cmp::Ordering {
    let a_over_cap = cap > 0 && a.active_leases >= cap;
    let b_over_cap = cap > 0 && b.active_leases >= cap;

    a_over_cap
        .cmp(&b_over_cap)
        .then_with(|| a.account.priority_rank.cmp(&b.account.priority_rank))
        .then_with(|| effective_for_ranking(b).total_cmp(&effective_for_ranking(a)))
        .then_with(|| a.active_leases.cmp(&b.active_leases))
        .then_with(|| a.last_failed_at.cmp(&b.last_failed_at))
        .then_with(|| a.account.created_at.cmp(&b.account.created_at))
        .then_with(|| a.account.id.cmp(&b.account.id))
}

fn compare_cooled_down_fallback(
    a: &&EvaluatedCandidate<'_>,
    b: &&EvaluatedCandidate<'_>,
) -> std::cmp::Ordering {
    let a_reset = match a.cooldown_state {
        CooldownFilterState::QuotaCooledDown {
            future_reset_at, ..
        } => future_reset_at,
        _ => None,
    };
    let b_reset = match b.cooldown_state {
        CooldownFilterState::QuotaCooledDown {
            future_reset_at, ..
        } => future_reset_at,
        _ => None,
    };

    // Known future reset timestamps come strictly before `None`, ordered soonest first.
    a_reset
        .is_none()
        .cmp(&b_reset.is_none())
        .then_with(|| a_reset.cmp(&b_reset))
        .then_with(|| a.account.priority_rank.cmp(&b.account.priority_rank))
        .then_with(|| a.active_leases.cmp(&b.active_leases))
        .then_with(|| a.last_failed_at.cmp(&b.last_failed_at))
        .then_with(|| a.account.created_at.cmp(&b.account.created_at))
        .then_with(|| a.account.id.cmp(&b.account.id))
}

fn determine_switch_reason(
    accounts: &[AccountRecord],
    current_account: Option<&AccountId>,
    selected_id: &AccountId,
    requested_model: Option<&str>,
    models_by_account: &HashMap<&AccountId, HashSet<&str>>,
    cooldowns_by_account: &HashMap<&AccountId, Vec<CooldownRecord>>,
) -> SwitchReason {
    let Some(curr_id) = current_account else {
        return SwitchReason::InitialRoute;
    };
    if curr_id == selected_id {
        return SwitchReason::InitialRoute;
    }
    if !accounts.iter().any(|acc| acc.id == *curr_id) {
        return SwitchReason::InitialRoute;
    }

    if let Some(model) = requested_model {
        let model_blocked_cd = cooldowns_by_account.get(curr_id).is_some_and(|cds| {
            cds.iter()
                .any(|cd| matches!(&cd.scope, CooldownScope::Model(m) if m == model))
        });
        let missing_from_known_catalog = match models_by_account.get(curr_id) {
            Some(set) if !set.is_empty() => !set.contains(model),
            _ => false,
        };
        let current_is_unknown_catalog = models_by_account
            .get(curr_id)
            .is_none_or(|set| set.is_empty());
        let selected_explicitly_entitled = models_by_account
            .get(selected_id)
            .is_some_and(|set| set.contains(model));

        if model_blocked_cd
            || missing_from_known_catalog
            || (current_is_unknown_catalog && selected_explicitly_entitled)
        {
            return SwitchReason::PreTurnModelExclusive;
        }
    }

    SwitchReason::PreTurnExhausted
}

/// Live SQLite-backed [`AccountRouter`] implementation used by `daemon`.
#[derive(Debug, Clone)]
pub struct DefaultAccountRouter {
    storage: StorageHandle,
    data_dir: PathBuf,
    last_failed_at: Arc<RwLock<HashMap<AccountId, DateTime<Utc>>>>,
}

impl DefaultAccountRouter {
    /// Creates a [`DefaultAccountRouter`] backed by `storage` and anchored at `data_dir`.
    pub fn new(storage: StorageHandle, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            storage,
            data_dir: data_dir.into(),
            last_failed_at: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Creates a [`DefaultAccountRouter`] pre-seeded with `last_failed_at` timestamps.
    pub fn with_last_failed_at(
        storage: StorageHandle,
        data_dir: impl Into<PathBuf>,
        last_failed_at: HashMap<AccountId, DateTime<Utc>>,
    ) -> Self {
        Self {
            storage,
            data_dir: data_dir.into(),
            last_failed_at: Arc::new(RwLock::new(last_failed_at)),
        }
    }

    /// Records the most recent failure timestamp for `account_id` used in ranking tie-breaks.
    pub async fn record_failure(&self, account_id: &AccountId, failed_at: DateTime<Utc>) {
        let mut guard = self.last_failed_at.write().await;
        guard
            .entry(account_id.clone())
            .and_modify(|prev| *prev = (*prev).max(failed_at))
            .or_insert(failed_at);
    }

    /// Clears recorded failure history for `account_id` (e.g., on manual cooldown clear or deletion).
    pub async fn clear_failure(&self, account_id: &AccountId) {
        let mut guard = self.last_failed_at.write().await;
        guard.remove(account_id);
    }

    /// Replaces the entire in-memory `last_failed_at` map.
    pub async fn set_last_failed_at(&self, map: HashMap<AccountId, DateTime<Utc>>) {
        let mut guard = self.last_failed_at.write().await;
        *guard = map;
    }

    /// Runs account selection evaluated at an explicit `now` timestamp against live SQLite state.
    pub async fn select_account_at(
        &self,
        requested_model: Option<&str>,
        current_account: Option<&AccountId>,
        excluded_accounts: &HashSet<AccountId>,
        active_leases: &HashMap<AccountId, usize>,
        allow_cooled_down_for_non_prompt: bool,
        now: DateTime<Utc>,
    ) -> Result<RoutingDecision, RoutingError> {
        let (accounts, models, quota_buckets, cooldowns, model_group_overrides, settings) =
            tokio::try_join!(
                self.storage.list_accounts(),
                self.storage.list_all_models(),
                self.storage.list_all_quota_buckets(),
                self.storage.list_active_cooldowns(now),
                self.storage.list_model_group_overrides(),
                self.storage.get_settings(&self.data_dir),
            )
            .map_err(|err| RoutingError::Internal(err.to_string()))?;

        let last_failed_at = self.last_failed_at.read().await.clone();
        let snapshot = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &quota_buckets,
            cooldowns: &cooldowns,
            model_group_overrides: &model_group_overrides,
            settings: &settings,
            last_failed_at: &last_failed_at,
        };
        let params = SelectionParams {
            requested_model,
            current_account,
            excluded_accounts,
            active_leases,
            allow_cooled_down_for_non_prompt,
            now,
        };

        select_account_from_snapshot(&snapshot, &params)
    }

    /// Builds the full [`UnionModelCatalog`] (including `default_model_id` and `cached_at`)
    /// from live SQLite state.
    pub async fn union_catalog(&self) -> Result<UnionModelCatalog, RoutingError> {
        let (accounts, models, settings) = tokio::try_join!(
            self.storage.list_accounts(),
            self.storage.list_all_models(),
            self.storage.get_settings(&self.data_dir),
        )
        .map_err(|err| RoutingError::Internal(err.to_string()))?;

        Ok(build_union_catalog(
            &accounts,
            &models,
            &settings.custom_models,
            Utc::now(),
        ))
    }
}

#[async_trait]
impl AccountRouter for DefaultAccountRouter {
    async fn select_account(
        &self,
        requested_model: Option<&str>,
        current_account: Option<&AccountId>,
        excluded_accounts: &HashSet<AccountId>,
        active_leases: &HashMap<AccountId, usize>,
        allow_cooled_down_for_non_prompt: bool,
    ) -> Result<RoutingDecision, RoutingError> {
        self.select_account_at(
            requested_model,
            current_account,
            excluded_accounts,
            active_leases,
            allow_cooled_down_for_non_prompt,
            Utc::now(),
        )
        .await
    }

    async fn union_model_catalog(&self) -> Result<Vec<MergedModelEntry>, RoutingError> {
        Ok(self.union_catalog().await?.models)
    }
}

#[cfg(test)]
mod tests {
    use agy_proxy_core::{
        AuthStatus, QUOTA_GROUP_CLAUDE_GPT, QUOTA_GROUP_GEMINI, QuotaSource, QuotaWindowKind,
    };
    use chrono::{Duration, TimeZone};
    use tempfile::TempDir;

    use super::*;

    fn ts_at(hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 4, hour, min, 0).unwrap()
    }

    fn default_settings() -> DaemonSettings {
        DaemonSettings::with_defaults(std::path::Path::new("/tmp/agy-router-test"))
    }

    fn make_account(id: &str, rank: i64, enabled: bool, auth_status: AuthStatus) -> AccountRecord {
        let created = ts_at(0, 0);
        AccountRecord {
            id: AccountId::from(id),
            label: id.to_owned(),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: Some("pro".to_owned()),
            detected_tier: None,
            priority_rank: rank,
            enabled,
            auth_status,
            gemini_home: PathBuf::from(format!("/tmp/accounts/{id}")),
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(created),
            created_at: created,
            updated_at: created,
        }
    }

    fn make_model(acct: &str, model_id: &str, is_default: bool) -> ModelEntitlement {
        ModelEntitlement {
            account_id: AccountId::from(acct),
            model_id: model_id.to_owned(),
            display_name: model_id.to_owned(),
            is_default,
            thought_level: None,
            raw_options_json: None,
            updated_at: ts_at(0, 5),
        }
    }

    fn make_bucket(
        acct: &str,
        group: &str,
        bucket_id: &str,
        window: QuotaWindowKind,
        remaining_fraction: f64,
        resets_at: Option<DateTime<Utc>>,
    ) -> QuotaBucketSnapshot {
        QuotaBucketSnapshot {
            account_id: AccountId::from(acct),
            group_name: group.to_owned(),
            bucket_id: bucket_id.to_owned(),
            window,
            remaining_fraction,
            resets_at,
            source: QuotaSource::ProactiveUsageCli,
            observed_at: ts_at(1, 0),
        }
    }

    #[test]
    fn empty_pool_and_unauthenticated_pool_errors() {
        let settings = default_settings();
        let excluded = HashSet::new();
        let leases = HashMap::new();
        let failed = HashMap::new();
        let now = ts_at(2, 0);

        let empty_snap = RouterSnapshot {
            accounts: &[],
            models: &[],
            quota_buckets: &[],
            cooldowns: &[],
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };
        let params = SelectionParams {
            requested_model: Some("gemini-2.5-pro"),
            current_account: None,
            excluded_accounts: &excluded,
            active_leases: &leases,
            allow_cooled_down_for_non_prompt: true,
            now,
        };
        assert_eq!(
            select_account_from_snapshot(&empty_snap, &params),
            Err(RoutingError::NoAccountsConfigured)
        );

        let unauth_accounts = vec![
            make_account("a1", 0, false, AuthStatus::Authenticated),
            make_account("a2", 1, true, AuthStatus::Unauthenticated),
            make_account(
                "a3",
                2,
                true,
                AuthStatus::ValidationRequired(
                    "https://accounts.google.com/v3/signin/continue?plt=1".to_owned(),
                ),
            ),
            make_account("a4", 3, true, AuthStatus::SubscriptionRequired),
        ];
        let unauth_snap = RouterSnapshot {
            accounts: &unauth_accounts,
            ..empty_snap
        };
        assert_eq!(
            select_account_from_snapshot(&unauth_snap, &params),
            Err(RoutingError::AllAccountsUnauthenticated)
        );
    }

    #[test]
    fn fifty_plus_accounts_priority_soft_cap_spreading_and_cap_zero_strict_priority() {
        let now = ts_at(2, 0);
        let mut accounts = Vec::new();
        let mut models = Vec::new();
        let mut buckets = Vec::new();

        // Construct 55 accounts in reverse order to ensure input order doesn't matter.
        for i in (0..55_i64).rev() {
            let id = format!("acct-{i:02}");
            accounts.push(make_account(&id, i, true, AuthStatus::Authenticated));
            models.push(make_model(&id, "gemini-2.5-pro", true));
            buckets.push(make_bucket(
                &id,
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                1.0,
                None,
            ));
        }

        let mut settings = default_settings();
        settings.max_concurrent_sessions_per_account = 2;

        let excluded = HashSet::new();
        let failed = HashMap::new();
        let mut leases: HashMap<AccountId, usize> = HashMap::new();

        // First 2 sessions go to rank 0 (`acct-00`), then 2 spill to `acct-01`, then `acct-02`.
        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &buckets,
            cooldowns: &[],
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };
        let d1 = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("d1");
        assert_eq!(d1.account.id, AccountId::from("acct-00"));
        assert_eq!(d1.reason, SwitchReason::InitialRoute);

        leases.insert(AccountId::from("acct-00"), 1);
        let d2 = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("d2");
        assert_eq!(d2.account.id, AccountId::from("acct-00"));

        leases.insert(AccountId::from("acct-00"), 2);
        let d3 = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("d3");
        assert_eq!(d3.account.id, AccountId::from("acct-01"));

        // Saturate accounts 0..50 at cap 2 -> acct-50 is picked under cap!
        for i in 0..50 {
            leases.insert(AccountId::from(format!("acct-{i:02}")), 2);
        }
        let d51 = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("d51");
        assert_eq!(d51.account.id, AccountId::from("acct-50"));

        // When cap == 0, soft cap is disabled -> strict priority always returns `acct-00`.
        let mut strict_settings = settings;
        strict_settings.max_concurrent_sessions_per_account = 0;
        let strict_snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &buckets,
            cooldowns: &[],
            model_group_overrides: &[],
            settings: &strict_settings,
            last_failed_at: &failed,
        };
        let d_strict = select_account_from_snapshot(
            &strict_snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("strict priority");
        assert_eq!(d_strict.account.id, AccountId::from("acct-00"));
    }

    #[test]
    fn ranking_tie_breakers_quota_leases_and_last_failed_at() {
        let now = ts_at(2, 0);
        // Same priority_rank = 0 across 4 accounts.
        let accounts = vec![
            make_account("acct-low-quota", 0, true, AuthStatus::Authenticated),
            make_account("acct-leased", 0, true, AuthStatus::Authenticated),
            make_account("acct-failed-recently", 0, true, AuthStatus::Authenticated),
            make_account("acct-best", 0, true, AuthStatus::Authenticated),
        ];
        let models = vec![
            make_model("acct-low-quota", "gemini-2.5-pro", true),
            make_model("acct-leased", "gemini-2.5-pro", true),
            make_model("acct-failed-recently", "gemini-2.5-pro", true),
            make_model("acct-best", "gemini-2.5-pro", true),
        ];
        let buckets = vec![
            make_bucket(
                "acct-low-quota",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.40,
                None,
            ),
            make_bucket(
                "acct-leased",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.90,
                None,
            ),
            make_bucket(
                "acct-failed-recently",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.90,
                None,
            ),
            make_bucket(
                "acct-best",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.90,
                None,
            ),
        ];
        let mut settings = default_settings();
        settings.max_concurrent_sessions_per_account = 3;

        let mut leases = HashMap::new();
        leases.insert(AccountId::from("acct-leased"), 1);

        let mut failed = HashMap::new();
        failed.insert(AccountId::from("acct-failed-recently"), ts_at(1, 50));

        let excluded = HashSet::new();
        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &buckets,
            cooldowns: &[],
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };
        let params = SelectionParams {
            requested_model: Some("gemini-2.5-pro"),
            current_account: None,
            excluded_accounts: &excluded,
            active_leases: &leases,
            allow_cooled_down_for_non_prompt: false,
            now,
        };

        let winner = select_account_from_snapshot(&snap, &params).expect("winner");
        assert_eq!(winner.account.id, AccountId::from("acct-best"));

        // Exclude `acct-best`: `acct-failed-recently` (0 leases) beats `acct-leased` (1 lease),
        // and both beat `acct-low-quota` (0.40 < 0.90).
        let mut excl2 = HashSet::new();
        excl2.insert(AccountId::from("acct-best"));
        let second = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                excluded_accounts: &excl2,
                ..params
            },
        )
        .expect("second");
        assert_eq!(second.account.id, AccountId::from("acct-failed-recently"));
    }

    #[test]
    fn sticky_kept_above_threshold_and_switches_pre_turn_exhausted_when_at_or_below() {
        let now = ts_at(2, 0);
        let accounts = vec![
            make_account("acct-0", 0, true, AuthStatus::Authenticated),
            make_account("acct-1", 1, true, AuthStatus::Authenticated),
        ];
        let models = vec![
            make_model("acct-0", "gemini-2.5-pro", true),
            make_model("acct-1", "gemini-2.5-pro", true),
        ];
        let mut settings = default_settings();
        settings.proactive_switch_threshold = 0.15;
        settings.max_concurrent_sessions_per_account = 1;

        let mut leases = HashMap::new();
        // Even when acct-1 is already at cap, sticky acct-1 stays sticky while > threshold!
        leases.insert(AccountId::from("acct-1"), 2);

        let excluded = HashSet::new();
        let failed = HashMap::new();
        let healthy_buckets = vec![
            make_bucket(
                "acct-0",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.90,
                None,
            ),
            make_bucket(
                "acct-1",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.20,
                None,
            ),
        ];
        let curr = AccountId::from("acct-1");
        let params = SelectionParams {
            requested_model: Some("gemini-2.5-pro"),
            current_account: Some(&curr),
            excluded_accounts: &excluded,
            active_leases: &leases,
            allow_cooled_down_for_non_prompt: false,
            now,
        };

        let kept = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &accounts,
                models: &models,
                quota_buckets: &healthy_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &params,
        )
        .expect("sticky kept");
        assert_eq!(kept.account.id, AccountId::from("acct-1"));
        assert_eq!(kept.reason, SwitchReason::InitialRoute);
        assert_eq!(kept.effective_remaining_fraction, Some(0.20));

        // Dropping acct-1 to exact threshold (0.15 <= 0.15) triggers PreTurnExhausted to acct-0.
        let low_buckets = vec![
            healthy_buckets[0].clone(),
            make_bucket(
                "acct-1",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.15,
                Some(now + Duration::hours(2)),
            ),
        ];
        let switched = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &accounts,
                models: &models,
                quota_buckets: &low_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &params,
        )
        .expect("switched");
        assert_eq!(switched.account.id, AccountId::from("acct-0"));
        assert_eq!(switched.reason, SwitchReason::PreTurnExhausted);
        assert!(!switched.fallback_cooldown);
    }

    #[test]
    fn model_exclusive_routing_no_entitled_error_and_unknown_catalog_fallback() {
        let now = ts_at(2, 0);
        let accounts = vec![
            make_account("acct-gemini-only", 0, true, AuthStatus::Authenticated),
            make_account("acct-claude-pro", 1, true, AuthStatus::Authenticated),
            make_account("acct-unknown", 2, true, AuthStatus::Authenticated),
        ];
        let models = vec![
            make_model("acct-gemini-only", "gemini-2.5-pro", true),
            make_model("acct-claude-pro", "gemini-2.5-pro", false),
            make_model("acct-claude-pro", "claude-opus-4-6", true),
        ];
        let settings = default_settings();
        let excluded = HashSet::new();
        let leases = HashMap::new();
        let failed = HashMap::new();
        let curr = AccountId::from("acct-gemini-only");

        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &[],
            cooldowns: &[],
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };

        // Explicitly entitled `acct-claude-pro` wins over `acct-unknown` and marks PreTurnModelExclusive.
        let decision = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("claude-opus-4-6"),
                current_account: Some(&curr),
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("exclusive switch");
        assert_eq!(decision.account.id, AccountId::from("acct-claude-pro"));
        assert_eq!(decision.reason, SwitchReason::PreTurnModelExclusive);

        // If `acct-claude-pro` is cooled down on Claude, fall back to `acct-unknown` (empty catalog)!
        let cooldowns = vec![CooldownRecord {
            account_id: AccountId::from("acct-claude-pro"),
            scope: CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(now + Duration::minutes(30)),
            created_at: now,
        }];
        let fallback_unknown = select_account_from_snapshot(
            &RouterSnapshot {
                cooldowns: &cooldowns,
                ..snap
            },
            &SelectionParams {
                requested_model: Some("claude-opus-4-6"),
                current_account: Some(&curr),
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("unknown catalog fallback");
        assert_eq!(fallback_unknown.account.id, AccountId::from("acct-unknown"));
        assert_eq!(fallback_unknown.reason, SwitchReason::PreTurnModelExclusive);

        // When NO account has unknown catalog and none support the requested model -> NoEntitledAccount.
        let known_only_accounts = &accounts[..2];
        assert_eq!(
            select_account_from_snapshot(
                &RouterSnapshot {
                    accounts: known_only_accounts,
                    ..snap
                },
                &SelectionParams {
                    requested_model: Some("nonexistent-model-z"),
                    current_account: None,
                    excluded_accounts: &excluded,
                    active_leases: &leases,
                    allow_cooled_down_for_non_prompt: true,
                    now,
                },
            ),
            Err(RoutingError::NoEntitledAccount {
                model_id: "nonexistent-model-z".to_owned(),
            })
        );
    }

    #[test]
    fn non_prompt_cooled_down_fallback_respects_hard_exclusions_and_soonest_reset() {
        let now = ts_at(2, 0);
        let reset_late = now + Duration::minutes(45);
        let reset_soon = now + Duration::minutes(5);
        let reset_expired = now - Duration::seconds(1);

        let accounts = vec![
            make_account("acct-validation-cd", 0, true, AuthStatus::Authenticated),
            make_account("acct-model-404", 1, true, AuthStatus::Authenticated),
            make_account("acct-excluded", 2, true, AuthStatus::Authenticated),
            make_account("acct-late", 3, true, AuthStatus::Authenticated),
            make_account("acct-soon", 4, true, AuthStatus::Authenticated),
            make_account("acct-unauth", 5, true, AuthStatus::Unauthenticated),
            make_account("acct-sub-req", 6, true, AuthStatus::SubscriptionRequired),
            make_account(
                "acct-validation-auth",
                7,
                true,
                AuthStatus::ValidationRequired(
                    "https://accounts.google.com/v3/signin/continue?plt=abc".to_owned(),
                ),
            ),
        ];
        let models: Vec<ModelEntitlement> = accounts
            .iter()
            .map(|a| make_model(&a.id.0, "claude-opus-4-6", true))
            .collect();

        let cooldowns = vec![
            CooldownRecord {
                account_id: AccountId::from("acct-validation-cd"),
                scope: CooldownScope::Global,
                reason: CooldownReason::ValidationRequired,
                reset_at: Some(now + Duration::minutes(1)),
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-model-404"),
                scope: CooldownScope::Model("claude-opus-4-6".to_owned()),
                reason: CooldownReason::UnentitledModel404,
                reset_at: None,
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-late"),
                scope: CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned()),
                reason: CooldownReason::QuotaExhausted,
                reset_at: Some(reset_late),
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-soon"),
                scope: CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned()),
                reason: CooldownReason::RateLimited429,
                reset_at: Some(reset_soon),
                created_at: now,
            },
        ];

        let mut excluded = HashSet::new();
        excluded.insert(AccountId::from("acct-excluded"));
        let leases = HashMap::new();
        let failed = HashMap::new();
        let settings = default_settings();

        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &[],
            cooldowns: &cooldowns,
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };

        // With allow_cooled_down_for_non_prompt = false -> AllAccountsCooledDown with soonest reset.
        let err = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("claude-opus-4-6"),
                current_account: None,
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect_err("all cooled down");
        assert_eq!(
            err,
            RoutingError::AllAccountsCooledDown {
                earliest_reset_at: Some(reset_soon),
            }
        );

        // With allow_cooled_down_for_non_prompt = true -> picks `acct-soon`, NEVER validation/404/excluded.
        let curr = AccountId::from("acct-late");
        let fallback = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("claude-opus-4-6"),
                current_account: Some(&curr),
                excluded_accounts: &excluded,
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect("non-prompt fallback");
        assert_eq!(fallback.account.id, AccountId::from("acct-soon"));
        assert!(fallback.fallback_cooldown);
        assert_eq!(fallback.reason, SwitchReason::PreTurnExhausted);

        // If ONLY validation-blocked / 404 accounts remain, non-prompt fallback NEVER chooses them.
        let non_fallback_accounts = vec![accounts[0].clone(), accounts[1].clone()];
        let hard_blocked_err = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &non_fallback_accounts,
                ..snap
            },
            &SelectionParams {
                requested_model: Some("claude-opus-4-6"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect_err("must never fall back to validation/model404");
        assert_eq!(
            hard_blocked_err,
            RoutingError::NoEntitledAccount {
                model_id: "claude-opus-4-6".to_owned()
            }
        );

        // Expired cooldown (`reset_at <= now`) is automatically ignored -> normal healthy route.
        let expired_cds = vec![CooldownRecord {
            account_id: AccountId::from("acct-late"),
            scope: CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(reset_expired),
            created_at: now - Duration::hours(1),
        }];
        let recovered = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &accounts[3..=4],
                models: &models,
                quota_buckets: &[],
                cooldowns: &expired_cds,
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("claude-opus-4-6"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &leases,
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("expired cooldown recovered");
        assert_eq!(recovered.account.id, AccountId::from("acct-late"));
        assert!(!recovered.fallback_cooldown);
    }

    #[test]
    fn unrecognized_model_ignores_unrelated_group_cooldowns_and_honors_global_and_model_scopes() {
        let now = ts_at(2, 0);
        let accounts = vec![
            make_account("acct-0", 0, true, AuthStatus::Authenticated),
            make_account("acct-1", 1, true, AuthStatus::Authenticated),
        ];
        let models = vec![
            make_model("acct-0", "future-model-alpha", true),
            make_model("acct-1", "future-model-alpha", true),
        ];
        // acct-0 only has Gemini group cooldown, which should NOT block unrecognized `future-model-alpha`.
        let cooldowns = vec![CooldownRecord {
            account_id: AccountId::from("acct-0"),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(now + Duration::minutes(10)),
            created_at: now,
        }];
        let settings = default_settings();
        let failed = HashMap::new();
        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &[],
            cooldowns: &cooldowns,
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };
        let d1 = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("future-model-alpha"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("future model still allowed");
        assert_eq!(d1.account.id, AccountId::from("acct-0"));
        assert_eq!(d1.effective_remaining_fraction, None);

        // Global cooldown OR Model cooldown DOES reject acct-0 for `future-model-alpha`.
        let model_cds = vec![CooldownRecord {
            account_id: AccountId::from("acct-0"),
            scope: CooldownScope::Model("future-model-alpha".to_owned()),
            reason: CooldownReason::UnentitledModel404,
            reset_at: None,
            created_at: now,
        }];
        let d2 = select_account_from_snapshot(
            &RouterSnapshot {
                cooldowns: &model_cds,
                ..snap
            },
            &SelectionParams {
                requested_model: Some("future-model-alpha"),
                current_account: Some(&AccountId::from("acct-0")),
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect("falls over to acct-1");
        assert_eq!(d2.account.id, AccountId::from("acct-1"));
        assert_eq!(d2.reason, SwitchReason::PreTurnModelExclusive);
    }

    #[test]
    fn validation_required_precedes_model_cooldown_regardless_of_slice_order() {
        let now = ts_at(2, 0);
        let acct_both = make_account("acct-both", 0, true, AuthStatus::Authenticated);
        let acct_val_only = make_account("acct-val-only", 1, true, AuthStatus::Authenticated);
        let acct_cooled = make_account("acct-cooled", 2, true, AuthStatus::Authenticated);
        let acct_healthy = make_account("acct-healthy", 3, true, AuthStatus::Authenticated);
        let models = vec![
            make_model("acct-both", "gemini-2.5-pro", true),
            make_model("acct-val-only", "gemini-2.5-pro", true),
            make_model("acct-cooled", "gemini-2.5-pro", true),
            make_model("acct-healthy", "gemini-2.5-pro", true),
        ];
        let settings = default_settings();
        let failed = HashMap::new();
        let reset_soon = now + Duration::minutes(12);

        let model_cd = CooldownRecord {
            account_id: AccountId::from("acct-both"),
            scope: CooldownScope::Model("gemini-2.5-pro".to_owned()),
            reason: CooldownReason::UnentitledModel404,
            reset_at: None,
            created_at: now,
        };

        // Test ValidationRequired across Global, matching Group, and matching Model scopes.
        for validation_scope in [
            CooldownScope::Global,
            CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            CooldownScope::Model("gemini-2.5-pro".to_owned()),
        ] {
            let validation_cd = CooldownRecord {
                account_id: AccountId::from("acct-both"),
                scope: validation_scope,
                reason: CooldownReason::ValidationRequired,
                reset_at: None,
                created_at: now,
            };

            let single_accounts = [acct_both.clone()];
            let two_val_accounts = [acct_both.clone(), acct_val_only.clone()];
            let val_other_cd = CooldownRecord {
                account_id: AccountId::from("acct-val-only"),
                scope: CooldownScope::Global,
                reason: CooldownReason::ValidationRequired,
                reset_at: None,
                created_at: now,
            };

            for allow_non_prompt in [false, true] {
                let params = SelectionParams {
                    requested_model: Some("gemini-2.5-pro"),
                    current_account: None,
                    excluded_accounts: &HashSet::new(),
                    active_leases: &HashMap::new(),
                    allow_cooled_down_for_non_prompt: allow_non_prompt,
                    now,
                };

                // Order A: ValidationRequired precedes Model(req_model).
                let cds_val_first = vec![validation_cd.clone(), model_cd.clone()];
                // Order B: Model(req_model) precedes ValidationRequired.
                let cds_model_first = vec![model_cd.clone(), validation_cd.clone()];

                let err_val_first = select_account_from_snapshot(
                    &RouterSnapshot {
                        accounts: &single_accounts,
                        models: &models,
                        quota_buckets: &[],
                        cooldowns: &cds_val_first,
                        model_group_overrides: &[],
                        settings: &settings,
                        last_failed_at: &failed,
                    },
                    &params,
                );
                let err_model_first = select_account_from_snapshot(
                    &RouterSnapshot {
                        accounts: &single_accounts,
                        models: &models,
                        quota_buckets: &[],
                        cooldowns: &cds_model_first,
                        model_group_overrides: &[],
                        settings: &settings,
                        last_failed_at: &failed,
                    },
                    &params,
                );
                assert_eq!(err_val_first, Err(RoutingError::AllAccountsUnauthenticated));
                assert_eq!(err_model_first, err_val_first);

                // With a second ValidationRequired account, both orders still agree on AllAccountsUnauthenticated.
                let pair_val_first = vec![
                    validation_cd.clone(),
                    model_cd.clone(),
                    val_other_cd.clone(),
                ];
                let pair_model_first = vec![
                    model_cd.clone(),
                    val_other_cd.clone(),
                    validation_cd.clone(),
                ];
                let pair_res_a = select_account_from_snapshot(
                    &RouterSnapshot {
                        accounts: &two_val_accounts,
                        models: &models,
                        quota_buckets: &[],
                        cooldowns: &pair_val_first,
                        model_group_overrides: &[],
                        settings: &settings,
                        last_failed_at: &failed,
                    },
                    &params,
                );
                let pair_res_b = select_account_from_snapshot(
                    &RouterSnapshot {
                        accounts: &two_val_accounts,
                        models: &models,
                        quota_buckets: &[],
                        cooldowns: &pair_model_first,
                        model_group_overrides: &[],
                        settings: &settings,
                        last_failed_at: &failed,
                    },
                    &params,
                );
                assert_eq!(pair_res_a, Err(RoutingError::AllAccountsUnauthenticated));
                assert_eq!(pair_res_b, pair_res_a);
            }

            // With an additional quota-cooled account, both orders agree on non-prompt fallback & error.
            let cooled_accounts = [acct_both.clone(), acct_cooled.clone()];
            let cooled_cd = CooldownRecord {
                account_id: AccountId::from("acct-cooled"),
                scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
                reason: CooldownReason::QuotaExhausted,
                reset_at: Some(reset_soon),
                created_at: now,
            };
            let cds_a = vec![validation_cd.clone(), model_cd.clone(), cooled_cd.clone()];
            let cds_b = vec![model_cd.clone(), cooled_cd, validation_cd.clone()];

            for allow_non_prompt in [false, true] {
                let params = SelectionParams {
                    requested_model: Some("gemini-2.5-pro"),
                    current_account: Some(&acct_both.id),
                    excluded_accounts: &HashSet::new(),
                    active_leases: &HashMap::new(),
                    allow_cooled_down_for_non_prompt: allow_non_prompt,
                    now,
                };
                let res_a = select_account_from_snapshot(
                    &RouterSnapshot {
                        accounts: &cooled_accounts,
                        models: &models,
                        quota_buckets: &[],
                        cooldowns: &cds_a,
                        model_group_overrides: &[],
                        settings: &settings,
                        last_failed_at: &failed,
                    },
                    &params,
                );
                let res_b = select_account_from_snapshot(
                    &RouterSnapshot {
                        accounts: &cooled_accounts,
                        models: &models,
                        quota_buckets: &[],
                        cooldowns: &cds_b,
                        model_group_overrides: &[],
                        settings: &settings,
                        last_failed_at: &failed,
                    },
                    &params,
                );
                assert_eq!(res_a, res_b);
                if allow_non_prompt {
                    let decision = res_a.expect("fallback to quota-cooled acct");
                    assert_eq!(decision.account.id, acct_cooled.id);
                    assert!(decision.fallback_cooldown);
                } else {
                    assert_eq!(
                        res_a,
                        Err(RoutingError::AllAccountsCooledDown {
                            earliest_reset_at: Some(reset_soon),
                        })
                    );
                }
            }

            // With an additional healthy account, both orders produce the exact same RoutingDecision.
            let healthy_accounts = [acct_both.clone(), acct_healthy.clone()];
            let healthy_params = SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: Some(&acct_both.id),
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            };
            let ok_a = select_account_from_snapshot(
                &RouterSnapshot {
                    accounts: &healthy_accounts,
                    models: &models,
                    quota_buckets: &[],
                    cooldowns: &cds_val_first_pair(&validation_cd, &model_cd),
                    model_group_overrides: &[],
                    settings: &settings,
                    last_failed_at: &failed,
                },
                &healthy_params,
            )
            .expect("select healthy a");
            let ok_b = select_account_from_snapshot(
                &RouterSnapshot {
                    accounts: &healthy_accounts,
                    models: &models,
                    quota_buckets: &[],
                    cooldowns: &cds_model_first_pair(&validation_cd, &model_cd),
                    model_group_overrides: &[],
                    settings: &settings,
                    last_failed_at: &failed,
                },
                &healthy_params,
            )
            .expect("select healthy b");
            assert_eq!(ok_a, ok_b);
            assert_eq!(ok_a.account.id, acct_healthy.id);
        }
    }

    fn cds_val_first_pair(val: &CooldownRecord, model: &CooldownRecord) -> Vec<CooldownRecord> {
        vec![val.clone(), model.clone()]
    }

    fn cds_model_first_pair(val: &CooldownRecord, model: &CooldownRecord) -> Vec<CooldownRecord> {
        vec![model.clone(), val.clone()]
    }

    #[test]
    fn unrecognized_model_non_prompt_fallback_picks_soonest_global_and_never_model_blocked() {
        let now = ts_at(2, 0);
        let model_id = "future-model-alpha";
        assert_eq!(classify_model_group(model_id, &[]), None);

        let reset_blocked_earliest = now + Duration::minutes(1);
        let reset_soon = now + Duration::minutes(5);
        let reset_late = now + Duration::minutes(30);

        // Give `acct-model-blocked` highest rank and earliest Global reset, plus Model(m) block.
        let accounts = vec![
            make_account("acct-model-blocked", 0, true, AuthStatus::Authenticated),
            make_account("acct-global-late", 1, true, AuthStatus::Authenticated),
            make_account("acct-global-soon", 2, true, AuthStatus::Authenticated),
        ];
        let models = vec![
            make_model("acct-model-blocked", model_id, true),
            make_model("acct-global-late", model_id, true),
            make_model("acct-global-soon", model_id, true),
        ];
        let cooldowns = vec![
            CooldownRecord {
                account_id: AccountId::from("acct-model-blocked"),
                scope: CooldownScope::Global,
                reason: CooldownReason::QuotaExhausted,
                reset_at: Some(reset_blocked_earliest),
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-model-blocked"),
                scope: CooldownScope::Model(model_id.to_owned()),
                reason: CooldownReason::UnentitledModel404,
                reset_at: None,
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-global-late"),
                scope: CooldownScope::Global,
                reason: CooldownReason::QuotaExhausted,
                reset_at: Some(reset_late),
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-global-soon"),
                scope: CooldownScope::Global,
                reason: CooldownReason::RateLimited429,
                reset_at: Some(reset_soon),
                created_at: now,
            },
        ];
        let settings = default_settings();
        let failed = HashMap::new();
        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &[],
            cooldowns: &cooldowns,
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };

        // Non-prompt == false reports AllAccountsCooledDown with soonest *eligible* global reset (5m, not 1m).
        let prompt_err = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some(model_id),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect_err("all eligible accounts globally cooled down");
        assert_eq!(
            prompt_err,
            RoutingError::AllAccountsCooledDown {
                earliest_reset_at: Some(reset_soon),
            }
        );

        // Non-prompt == true picks soonest-to-reset globally cooled account (`acct-global-soon`),
        // NEVER falling back to `acct-model-blocked` despite its rank 0 and 1m Global reset.
        let picked = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some(model_id),
                current_account: Some(&AccountId::from("acct-global-late")),
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect("non-prompt fallback selects soonest globally cooled account");
        assert_eq!(picked.account.id, AccountId::from("acct-global-soon"));
        assert!(picked.fallback_cooldown);
        assert_eq!(picked.reason, SwitchReason::PreTurnExhausted);
        assert_eq!(picked.effective_remaining_fraction, Some(0.0));

        // If ONLY Model(m)-blocked accounts remain (even with Global quota cooldowns), return NoEntitledAccount.
        let acct_model_only = make_account("acct-model-only", 3, true, AuthStatus::Authenticated);
        let only_model_blocked = [accounts[0].clone(), acct_model_only];
        let mut only_model_models = models.clone();
        only_model_models.push(make_model("acct-model-only", model_id, true));
        let mut forward_cds = cooldowns.clone();
        forward_cds.push(CooldownRecord {
            account_id: AccountId::from("acct-model-only"),
            scope: CooldownScope::Model(model_id.to_owned()),
            reason: CooldownReason::UnentitledModel404,
            reset_at: None,
            created_at: now,
        });
        let mut reversed_cds = forward_cds.clone();
        reversed_cds.reverse();
        for cds in [&forward_cds[..], &reversed_cds[..]] {
            let err = select_account_from_snapshot(
                &RouterSnapshot {
                    accounts: &only_model_blocked,
                    models: &only_model_models,
                    cooldowns: cds,
                    ..snap
                },
                &SelectionParams {
                    requested_model: Some(model_id),
                    current_account: None,
                    excluded_accounts: &HashSet::new(),
                    active_leases: &HashMap::new(),
                    allow_cooled_down_for_non_prompt: true,
                    now,
                },
            )
            .expect_err("only Model(m)-blocked accounts remain");
            assert_eq!(
                err,
                RoutingError::NoEntitledAccount {
                    model_id: model_id.to_owned(),
                }
            );
        }
    }

    #[test]
    fn nan_threshold_and_remaining_fraction_never_panic_or_leak() {
        let now = ts_at(2, 0);
        let mut settings = default_settings();
        settings.proactive_switch_threshold = f64::NAN;
        settings.max_concurrent_sessions_per_account = 4;
        let failed = HashMap::new();

        // 1. Sticky preservation and depletion with NaN threshold & NaN remaining_fraction.
        let sticky_accounts = vec![
            make_account("acct-0", 0, true, AuthStatus::Authenticated),
            make_account("acct-1", 1, true, AuthStatus::Authenticated),
        ];
        let sticky_models = vec![
            make_model("acct-0", "gemini-2.5-pro", true),
            make_model("acct-1", "gemini-2.5-pro", true),
        ];
        let sticky_nan_only_buckets = vec![
            make_bucket(
                "acct-0",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.90,
                None,
            ),
            make_bucket(
                "acct-1",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                f64::NAN,
                None,
            ),
        ];
        let sticky_nan_kept = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &sticky_accounts,
                models: &sticky_models,
                quota_buckets: &sticky_nan_only_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: Some(&AccountId::from("acct-1")),
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("sticky acct-1 with NaN bucket should remain sticky without panic");
        assert_eq!(sticky_nan_kept.account.id, AccountId::from("acct-1"));
        assert_eq!(sticky_nan_kept.reason, SwitchReason::InitialRoute);
        assert_eq!(sticky_nan_kept.effective_remaining_fraction, None);

        // Sticky account with finite positive remaining_fraction stays sticky when threshold is NaN (-> 0.0).
        let sticky_finite_buckets = vec![
            sticky_nan_only_buckets[0].clone(),
            make_bucket(
                "acct-1",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.25,
                None,
            ),
        ];
        let sticky_finite_kept = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &sticky_accounts,
                models: &sticky_models,
                quota_buckets: &sticky_finite_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: Some(&AccountId::from("acct-1")),
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("sticky acct-1 > sanitized threshold 0.0");
        assert_eq!(sticky_finite_kept.account.id, AccountId::from("acct-1"));
        assert_eq!(sticky_finite_kept.effective_remaining_fraction, Some(0.25));

        // Sticky account at 0.0 switches cleanly when threshold is NaN (-> 0.0).
        let sticky_zero_buckets = vec![
            sticky_nan_only_buckets[0].clone(),
            make_bucket(
                "acct-1",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.0,
                Some(now + Duration::hours(1)),
            ),
        ];
        let sticky_switched = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &sticky_accounts,
                models: &sticky_models,
                quota_buckets: &sticky_zero_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: Some(&AccountId::from("acct-1")),
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("sticky acct-1 depleted at 0.0 switches to acct-0");
        assert_eq!(sticky_switched.account.id, AccountId::from("acct-0"));
        assert_eq!(sticky_switched.reason, SwitchReason::PreTurnExhausted);
        assert_eq!(sticky_switched.effective_remaining_fraction, Some(0.90));

        // 2. Ranking across tied priority_rank accounts mixing NaN-only, NaN+finite, and finite buckets.
        let mut rank_accounts = vec![
            make_account("acct-finite-low", 0, true, AuthStatus::Authenticated),
            make_account("acct-nan-mixed", 0, true, AuthStatus::Authenticated),
            make_account("acct-nan-only-b", 0, true, AuthStatus::Authenticated),
            make_account("acct-nan-only-a", 0, true, AuthStatus::Authenticated),
        ];
        let rank_models: Vec<ModelEntitlement> = rank_accounts
            .iter()
            .map(|a| make_model(&a.id.0, "gemini-2.5-pro", true))
            .collect();
        let mut rank_buckets = vec![
            make_bucket(
                "acct-finite-low",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.40,
                None,
            ),
            make_bucket(
                "acct-nan-mixed",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                f64::NAN,
                None,
            ),
            make_bucket(
                "acct-nan-mixed",
                QUOTA_GROUP_GEMINI,
                "gemini-weekly",
                QuotaWindowKind::Weekly,
                0.80,
                None,
            ),
            make_bucket(
                "acct-nan-only-b",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                f64::NAN,
                None,
            ),
            make_bucket(
                "acct-nan-only-a",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                f64::NAN,
                None,
            ),
        ];

        let ranked_first = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &rank_accounts,
                models: &rank_models,
                quota_buckets: &rank_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("NaN ranking never panics");
        assert_eq!(ranked_first.account.id, AccountId::from("acct-nan-only-a"));
        assert_eq!(ranked_first.effective_remaining_fraction, None);
        assert!(
            ranked_first
                .effective_remaining_fraction
                .is_none_or(f64::is_finite)
        );

        // Input reversal preserves deterministic total ordering without panics or NaN leakage.
        rank_accounts.reverse();
        rank_buckets.reverse();
        let ranked_reversed = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &rank_accounts,
                models: &rank_models,
                quota_buckets: &rank_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("reversed NaN ranking never panics");
        assert_eq!(ranked_reversed, ranked_first);

        // Excluding the NaN-only accounts picks `acct-nan-mixed` (0.80) over `acct-finite-low` (0.40).
        let mut excl_nan_only = HashSet::new();
        excl_nan_only.insert(AccountId::from("acct-nan-only-a"));
        excl_nan_only.insert(AccountId::from("acct-nan-only-b"));
        let ranked_mixed = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &rank_accounts,
                models: &rank_models,
                quota_buckets: &rank_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &excl_nan_only,
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: false,
                now,
            },
        )
        .expect("mixed NaN+finite resolves to finite 0.80");
        assert_eq!(ranked_mixed.account.id, AccountId::from("acct-nan-mixed"));
        assert_eq!(ranked_mixed.effective_remaining_fraction, Some(0.80));
        assert!(
            ranked_mixed
                .effective_remaining_fraction
                .is_none_or(f64::is_finite)
        );

        // 3. Exhausted fallback with NaN + 0.0 buckets never leaks NaN into effective_remaining_fraction.
        let exhausted_buckets = vec![
            make_bucket(
                "acct-0",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                f64::NAN,
                None,
            ),
            make_bucket(
                "acct-0",
                QUOTA_GROUP_GEMINI,
                "gemini-weekly",
                QuotaWindowKind::Weekly,
                0.0,
                Some(now + Duration::minutes(10)),
            ),
            make_bucket(
                "acct-1",
                QUOTA_GROUP_GEMINI,
                "gemini-5h",
                QuotaWindowKind::FiveHour,
                0.0,
                Some(now + Duration::minutes(20)),
            ),
        ];
        let exhausted_fallback = select_account_from_snapshot(
            &RouterSnapshot {
                accounts: &sticky_accounts,
                models: &sticky_models,
                quota_buckets: &exhausted_buckets,
                cooldowns: &[],
                model_group_overrides: &[],
                settings: &settings,
                last_failed_at: &failed,
            },
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect("exhausted fallback with NaN bucket never leaks NaN");
        assert_eq!(exhausted_fallback.account.id, AccountId::from("acct-0"));
        assert!(exhausted_fallback.fallback_cooldown);
        assert_eq!(exhausted_fallback.effective_remaining_fraction, Some(0.0));
    }

    #[tokio::test]
    async fn default_account_router_end_to_end_against_storage_handle() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await.expect("open storage");

        let mut a1 = make_account("acct-1", 0, true, AuthStatus::Authenticated);
        a1.gemini_home = data_dir.join("accounts/acct-1");
        let mut a2 = make_account("acct-2", 1, true, AuthStatus::Authenticated);
        a2.gemini_home = data_dir.join("accounts/acct-2");

        storage.insert_account(a1).await.expect("insert a1");
        storage.insert_account(a2).await.expect("insert a2");

        storage
            .replace_account_models(
                &AccountId::from("acct-1"),
                vec![make_model("acct-1", "gemini-2.5-pro", true)],
            )
            .await
            .expect("models a1");
        storage
            .replace_account_models(
                &AccountId::from("acct-2"),
                vec![
                    make_model("acct-2", "gemini-2.5-pro", false),
                    make_model("acct-2", "claude-opus-4-6", true),
                ],
            )
            .await
            .expect("models a2");

        storage
            .replace_account_quota_buckets(
                &AccountId::from("acct-1"),
                vec![make_bucket(
                    "acct-1",
                    QUOTA_GROUP_GEMINI,
                    "gemini-5h",
                    QuotaWindowKind::FiveHour,
                    0.85,
                    None,
                )],
            )
            .await
            .expect("quotas a1");
        storage
            .replace_account_quota_buckets(
                &AccountId::from("acct-2"),
                vec![make_bucket(
                    "acct-2",
                    QUOTA_GROUP_CLAUDE_GPT,
                    "3p-5h",
                    QuotaWindowKind::FiveHour,
                    0.75,
                    None,
                )],
            )
            .await
            .expect("quotas a2");

        let router = DefaultAccountRouter::new(storage.clone(), &data_dir);

        // Union catalog exposes both models with accurate exclusivity flags.
        let catalog = router.union_model_catalog().await.expect("catalog");
        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog[0].model_id, "gemini-2.5-pro");
        assert!(!catalog[0].is_exclusive);
        assert_eq!(catalog[1].model_id, "claude-opus-4-6");
        assert!(catalog[1].is_exclusive);

        // Initial Gemini route selects acct-1 (rank 0).
        let d_gemini = router
            .select_account(
                Some("gemini-2.5-pro"),
                None,
                &HashSet::new(),
                &HashMap::new(),
                false,
            )
            .await
            .expect("select gemini");
        assert_eq!(d_gemini.account.id, AccountId::from("acct-1"));
        assert_eq!(d_gemini.effective_remaining_fraction, Some(0.85));

        // Exclusive Claude route from sticky acct-1 switches to acct-2 with PreTurnModelExclusive.
        let d_claude = router
            .select_account(
                Some("claude-opus-4-6"),
                Some(&AccountId::from("acct-1")),
                &HashSet::new(),
                &HashMap::new(),
                false,
            )
            .await
            .expect("select claude");
        assert_eq!(d_claude.account.id, AccountId::from("acct-2"));
        assert_eq!(d_claude.reason, SwitchReason::PreTurnModelExclusive);

        // Cooldown on acct-1 Gemini shifts Gemini route to acct-2, and expiry restores acct-1.
        let now = Utc::now();
        let reset_at = now + Duration::minutes(15);
        storage
            .upsert_cooldown(CooldownRecord {
                account_id: AccountId::from("acct-1"),
                scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
                reason: CooldownReason::RateLimited429,
                reset_at: Some(reset_at),
                created_at: now,
            })
            .await
            .expect("upsert cooldown");

        let d_failover = router
            .select_account_at(
                Some("gemini-2.5-pro"),
                Some(&AccountId::from("acct-1")),
                &HashSet::new(),
                &HashMap::new(),
                false,
                now,
            )
            .await
            .expect("failover to acct-2");
        assert_eq!(d_failover.account.id, AccountId::from("acct-2"));
        assert_eq!(d_failover.reason, SwitchReason::PreTurnExhausted);

        // Once reset_at has passed, acct-1 automatically comes back into rotation.
        let d_recovered = router
            .select_account_at(
                Some("gemini-2.5-pro"),
                None,
                &HashSet::new(),
                &HashMap::new(),
                false,
                reset_at + Duration::seconds(1),
            )
            .await
            .expect("acct-1 recovered");
        assert_eq!(d_recovered.account.id, AccountId::from("acct-1"));

        // Failure tie-breaker + model_group_overrides + requested_model: None end-to-end.
        storage
            .update_account(
                &AccountId::from("acct-2"),
                agy_proxy_core::AccountPatch {
                    priority_rank: Some(0),
                    ..Default::default()
                },
            )
            .await
            .expect("tie priority rank at 0");
        storage
            .replace_model_group_overrides(vec![ModelGroupOverride {
                model_pattern: "custom-model-*".to_owned(),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                updated_at: now,
            }])
            .await
            .expect("save overrides");
        storage
            .replace_account_models(
                &AccountId::from("acct-1"),
                vec![
                    make_model("acct-1", "gemini-2.5-pro", true),
                    make_model("acct-1", "custom-model-v1", false),
                ],
            )
            .await
            .expect("models a1");
        storage
            .replace_account_models(
                &AccountId::from("acct-2"),
                vec![
                    make_model("acct-2", "gemini-2.5-pro", false),
                    make_model("acct-2", "custom-model-v1", false),
                    make_model("acct-2", "claude-opus-4-6", true),
                ],
            )
            .await
            .expect("models a2");
        storage
            .replace_account_quota_buckets(
                &AccountId::from("acct-2"),
                vec![make_bucket(
                    "acct-2",
                    QUOTA_GROUP_GEMINI,
                    "gemini-5h",
                    QuotaWindowKind::FiveHour,
                    0.85,
                    None,
                )],
            )
            .await
            .expect("match gemini quota on a2");

        // Record failure on acct-1 -> tied at rank 0 & quota 0.85, acct-2 (no failure) wins!
        router.record_failure(&AccountId::from("acct-1"), now).await;
        let d_tie = router
            .select_account_at(
                Some("custom-model-v1"),
                None,
                &HashSet::new(),
                &HashMap::new(),
                false,
                reset_at + Duration::seconds(1),
            )
            .await
            .expect("tie break picks acct-2");
        assert_eq!(d_tie.account.id, AccountId::from("acct-2"));

        // Clearing acct-1 failure and failing acct-2 flips winner back to acct-1.
        router.clear_failure(&AccountId::from("acct-1")).await;
        router.record_failure(&AccountId::from("acct-2"), now).await;
        let d_tie2 = router
            .select_account_at(
                None,
                None,
                &HashSet::new(),
                &HashMap::new(),
                true,
                reset_at + Duration::seconds(1),
            )
            .await
            .expect("none model picks acct-1");
        assert_eq!(d_tie2.account.id, AccountId::from("acct-1"));

        storage.close().await.expect("close storage");
    }

    #[test]
    fn soonest_future_reset_beats_unknown_none_reset_and_all_excluded_errors_cleanly() {
        let now = ts_at(2, 0);
        let accounts = vec![
            make_account("acct-indefinite", 0, true, AuthStatus::Authenticated),
            make_account("acct-known-reset", 1, true, AuthStatus::Authenticated),
        ];
        let models = vec![
            make_model("acct-indefinite", "gemini-2.5-pro", true),
            make_model("acct-known-reset", "gemini-2.5-pro", true),
        ];
        let future_reset = now + Duration::minutes(20);
        let cooldowns = vec![
            CooldownRecord {
                account_id: AccountId::from("acct-indefinite"),
                scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
                reason: CooldownReason::QuotaExhausted,
                reset_at: None,
                created_at: now,
            },
            CooldownRecord {
                account_id: AccountId::from("acct-known-reset"),
                scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
                reason: CooldownReason::QuotaExhausted,
                reset_at: Some(future_reset),
                created_at: now,
            },
        ];
        let settings = default_settings();
        let failed = HashMap::new();
        let snap = RouterSnapshot {
            accounts: &accounts,
            models: &models,
            quota_buckets: &[],
            cooldowns: &cooldowns,
            model_group_overrides: &[],
            settings: &settings,
            last_failed_at: &failed,
        };

        let picked = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &HashSet::new(),
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect("known future reset beats None");
        assert_eq!(picked.account.id, AccountId::from("acct-known-reset"));
        assert!(picked.fallback_cooldown);

        // Excluding all enabled authenticated accounts never falls back even when allowed.
        let mut all_excl = HashSet::new();
        all_excl.insert(AccountId::from("acct-indefinite"));
        all_excl.insert(AccountId::from("acct-known-reset"));
        let err = select_account_from_snapshot(
            &snap,
            &SelectionParams {
                requested_model: Some("gemini-2.5-pro"),
                current_account: None,
                excluded_accounts: &all_excl,
                active_leases: &HashMap::new(),
                allow_cooled_down_for_non_prompt: true,
                now,
            },
        )
        .expect_err("excluded accounts must never be selected");
        assert_eq!(
            err,
            RoutingError::AllAccountsCooledDown {
                earliest_reset_at: Some(future_reset),
            }
        );
    }
}
