//! Proactive Antigravity quota probing, tiered bounded scheduler, and reactive turn outcome
//! classification (`AntigravityTurnOutcome.ts` and `antigravityUsageLimits.ts` parity).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod error;
pub mod proactive;
pub mod reactive;
pub mod scheduler;
pub mod tier;

pub use agy_proxy_core as core;
pub use error::QuotaError;
pub use proactive::{
    AccountUsageProbeResult, ActiveOAuthTokenKind, DEFAULT_USAGE_PROBE_TIMEOUT,
    EPOCH_ZERO_RESET_TIME, EffectiveGroupState, MAX_USAGE_STDERR_BYTES, MAX_USAGE_STDOUT_BYTES,
    USAGE_SYNC_TEMP_PREFIX, UsageTokenGuard, account_token_path, aggregate_pool_usage,
    allow_unified_login, allow_unified_login_from_env, effective_group_state, epoch_zero_utc,
    has_active_oauth_token, has_regular_oauth_token, parse_usage_cli_output, probe_account_usage,
    purge_usage_home_tokens, resolve_active_oauth_token, summarize_pool_groups,
};
pub use reactive::{
    DONE_STEP_STATUS, DetailedTurnOutcome, ERROR_STEP_TYPE, MAX_ERROR_PAYLOAD_BYTES,
    PLANNER_RESPONSE_STEP_TYPE, SessionFileIdentity, TurnStepBaseline, classify_rpc_auth_error,
    classify_rpc_error, classify_step_and_stop_reason, extract_rpc_error_data_detail,
    extract_rpc_quota_reset_at, inspect_turn_outcome, inspect_turn_outcome_detailed,
    inspect_turn_outcome_resilient, is_proxy_or_transport_error, is_valid_session_id,
    reset_at_from, snapshot_baseline, snapshot_steered_baseline, verification_error_info,
};
pub use scheduler::{
    AccountProbeTracking, ProbeReason, ProbeTier, QuotaScheduler, RefreshTrigger, ScheduledProbe,
    SchedulerConfig, SchedulerPoolInput, SchedulerQuery, select_due_accounts,
};
pub use tier::{
    extract_tier_from_authenticate_result, extract_tier_from_usage_cli_output,
    infer_tier_from_quota_and_models, quota_buckets_contradict_detected_tier,
};
