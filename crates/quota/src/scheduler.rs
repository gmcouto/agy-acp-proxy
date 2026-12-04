//! Tiered, demand-driven, bounded-concurrency proactive quota refresh scheduler.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;

use agy_proxy_core::{
    AccountId, AccountRecord, CooldownRecord, CooldownScope, DEFAULT_HOT_TIER_SIZE,
    DEFAULT_PROACTIVE_SWITCH_THRESHOLD, QuotaBucketSnapshot, default_max_concurrent_probes,
};
use chrono::{DateTime, Duration, Utc};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::proactive::effective_group_state;

/// Configuration governing tiered quota refresh cadences and bounded concurrency.
#[derive(Debug, Clone, PartialEq)]
pub struct SchedulerConfig {
    /// Maximum concurrent `agy usage --json` probes (default: `1` Windows, `2` Unix).
    pub max_concurrent_probes: usize,
    /// Number of top-priority eligible standby accounts included in the hot tier (default: `5`).
    pub hot_tier_size: usize,
    /// Base hot-tier polling cadence when sessions or Web UI SSE clients are active (default: `5m`).
    pub hot_active_base_interval: Duration,
    /// Upper bound of deterministic per-account jitter added to `hot_active_base_interval`
    /// (default: `5m`, producing a 5–10 min window).
    pub hot_active_jitter_max: Duration,
    /// Idle hot-tier cadence when neither sessions nor Web UI SSE clients are active
    /// (default: `Some(60m)`; set to `None` to pause background polling completely while idle).
    pub idle_interval: Option<Duration>,
    /// Low background cadence for deep-bench accounts (`ranks K+1..N`, default: `Some(60m)`).
    pub deep_bench_interval: Option<Duration>,
    /// Hot-tier effective remaining threshold at or below which deep-bench accounts warm up early
    /// (default: `0.25`).
    pub hot_low_quota_threshold: f64,
    /// Minimum backoff between failed probe attempts on the same account (default: `60s`).
    pub failed_retry_backoff: Duration,
    /// Proactive switch threshold used to decide if a bucket/group is depleted (default: `0.0`).
    pub proactive_switch_threshold: f64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_probes: default_max_concurrent_probes(),
            hot_tier_size: DEFAULT_HOT_TIER_SIZE,
            hot_active_base_interval: Duration::minutes(5),
            hot_active_jitter_max: Duration::minutes(5),
            idle_interval: Some(Duration::minutes(60)),
            deep_bench_interval: Some(Duration::minutes(60)),
            hot_low_quota_threshold: 0.25,
            failed_retry_backoff: Duration::seconds(60),
            proactive_switch_threshold: DEFAULT_PROACTIVE_SWITCH_THRESHOLD,
        }
    }
}

/// Trigger mode for planning quota probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshTrigger {
    /// Periodic background tick.
    Scheduled,
    /// Operator requested "Refresh All Quotas" across all eligible accounts.
    ManualAll,
    /// Operator or onboarding requested an explicit probe of one specific account.
    ManualAccount(AccountId),
}

/// Tier classification assigned to a scheduled probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProbeTier {
    /// Post-cooldown verification right after `reset_at` elapses (`!last_probed_after_reset`).
    CooledDownVerification,
    /// Top `hot_tier_size` standby accounts + actively leased accounts.
    Hot,
    /// Remaining eligible standby accounts (`ranks K+1..N`).
    DeepBench,
}

/// Reason an account was selected for a proactive quota probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeReason {
    /// Explicit manual refresh (`ManualAll` / `ManualAccount`).
    ManualRefresh,
    /// Newly onboarded or re-authenticated account.
    Onboarding,
    /// Cooldown or depleted bucket `reset_at` elapsed and no probe has run since.
    CooldownResetElapsed {
        /// The reset timestamp that elapsed.
        reset_at: DateTime<Utc>,
    },
    /// Actively leased account refreshed on active cadence.
    HotTierActiveLease,
    /// Top-priority standby account refreshed on 5–10 min active cadence.
    HotTierStandby,
    /// Hot-tier account refreshed on backed-off idle cadence.
    HotTierIdle,
    /// Deep-bench account promoted because hot-tier quota is running low.
    DeepBenchLowHotQuota,
    /// Deep-bench account refreshed on low background cadence.
    DeepBenchBackground,
}

/// Planned probe entry returned by [`select_due_accounts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledProbe {
    /// Account to probe.
    pub account_id: AccountId,
    /// Tier classification.
    pub tier: ProbeTier,
    /// Trigger reason.
    pub reason: ProbeReason,
    /// Account priority rank for tie-breaking.
    pub priority_rank: i64,
}

/// Per-account tracking metadata maintained by [`QuotaScheduler`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountProbeTracking {
    /// Timestamp of the last completed probe (success).
    pub last_probed_at: Option<DateTime<Utc>>,
    /// Timestamp of the last probe attempt (success or failure).
    pub last_attempt_at: Option<DateTime<Utc>>,
    /// Latest elapsed `reset_at` timestamp already verified by a post-reset probe.
    pub last_verified_reset_at: Option<DateTime<Utc>>,
    /// Latest observed cooldown/depletion reset timestamp so post-reset verification still runs
    /// even after expired rows are pruned from SQLite `cooldowns`.
    pub last_known_reset_at: Option<DateTime<Utc>>,
    /// `true` when the account was just onboarded/re-authed and has not been probed yet.
    pub pending_onboarding: bool,
}

/// Inputs passed to [`QuotaScheduler::plan_due_accounts`] (without external tracking map).
#[derive(Debug, Clone)]
pub struct SchedulerQuery<'a> {
    /// All registered accounts in the pool.
    pub accounts: &'a [AccountRecord],
    /// Cached proactive quota buckets across the pool.
    pub buckets: &'a [QuotaBucketSnapshot],
    /// Active (and optionally recently elapsed) cooldowns across the pool.
    pub cooldowns: &'a [CooldownRecord],
    /// Accounts currently holding live session leases.
    pub leased_accounts: &'a HashSet<AccountId>,
    /// `true` if at least one ACP session is active.
    pub has_active_sessions: bool,
    /// `true` if at least one Web UI SSE client is connected.
    pub has_sse_clients: bool,
    /// Trigger mode (`Scheduled`, `ManualAll`, `ManualAccount`).
    pub trigger: RefreshTrigger,
}

/// Snapshot of pool state supplied to [`select_due_accounts`].
#[derive(Debug, Clone)]
pub struct SchedulerPoolInput<'a> {
    /// All registered accounts in the pool.
    pub accounts: &'a [AccountRecord],
    /// Cached proactive quota buckets across the pool.
    pub buckets: &'a [QuotaBucketSnapshot],
    /// Active (and optionally recently elapsed) cooldowns across the pool.
    pub cooldowns: &'a [CooldownRecord],
    /// Accounts currently holding live session leases.
    pub leased_accounts: &'a HashSet<AccountId>,
    /// Per-account probe tracking state (optional; defaults to empty if omitted).
    pub tracking: &'a HashMap<AccountId, AccountProbeTracking>,
    /// `true` if at least one ACP session is active.
    pub has_active_sessions: bool,
    /// `true` if at least one Web UI SSE client is connected.
    pub has_sse_clients: bool,
    /// Trigger mode (`Scheduled`, `ManualAll`, `ManualAccount`).
    pub trigger: RefreshTrigger,
}

/// Plans which accounts are due for proactive `agy usage --json` probing at `now`, respecting:
/// - Zero polling of cooled-down accounts while `reset_at > now`, followed by a single verification
///   probe once `reset_at` elapses (`!last_probed_after_reset`).
/// - 5–10 min jittered hot-tier cadence ONLY when `has_active_sessions || has_sse_clients`
///   (backing off to `idle_interval` or paused when completely idle).
/// - Lazy deep-bench probing on onboarding, manual Refresh All, hot-tier low quota, or 60-min
///   background cadence.
pub fn select_due_accounts(
    input: &SchedulerPoolInput<'_>,
    config: &SchedulerConfig,
    now: DateTime<Utc>,
) -> Vec<ScheduledProbe> {
    let mut eligible: Vec<&AccountRecord> = input
        .accounts
        .iter()
        .filter(|acc| {
            if !acc.enabled {
                return false;
            }
            if acc.auth_status.is_authenticated() {
                return true;
            }
            matches!(
                (&input.trigger, &acc.auth_status),
                (
                    RefreshTrigger::ManualAccount(target),
                    agy_proxy_core::AuthStatus::Unauthenticated
                ) if *target == acc.id
            )
        })
        .collect();
    eligible.sort_by(|a, b| {
        a.priority_rank
            .cmp(&b.priority_rank)
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    if eligible.is_empty() {
        return Vec::new();
    }

    let mut buckets_by_account: HashMap<&AccountId, Vec<QuotaBucketSnapshot>> = HashMap::new();
    for b in input.buckets {
        buckets_by_account
            .entry(&b.account_id)
            .or_default()
            .push(b.clone());
    }

    let mut cooldowns_by_account: HashMap<&AccountId, Vec<CooldownRecord>> = HashMap::new();
    for cd in input.cooldowns {
        if matches!(cd.scope, CooldownScope::Global | CooldownScope::Group(_)) {
            cooldowns_by_account
                .entry(&cd.account_id)
                .or_default()
                .push(cd.clone());
        }
    }

    let active_demand = input.has_active_sessions || input.has_sse_clients;

    // First pass: evaluate cooldown suppression and post-reset verification per account.
    struct AccountEval<'a> {
        account: &'a AccountRecord,
        is_leased: bool,
        is_cooled_down: bool,
        elapsed_reset_to_verify: Option<DateTime<Utc>>,
        last_probed_at: Option<DateTime<Utc>>,
        last_attempt_at: Option<DateTime<Utc>>,
        pending_onboarding: bool,
        min_group_remaining: Option<f64>,
        group_remaining: HashMap<String, f64>,
    }

    let mut evals = Vec::with_capacity(eligible.len());
    for acc in &eligible {
        let acct_buckets = buckets_by_account
            .get(&acc.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let acct_cooldowns = cooldowns_by_account
            .get(&acc.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let tracking = input.tracking.get(&acc.id);
        let is_leased = input.leased_accounts.contains(&acc.id);

        let bucket_observed_max = acct_buckets.iter().map(|b| b.observed_at).max();
        let last_probed_at =
            max_opt_utc(bucket_observed_max, tracking.and_then(|t| t.last_probed_at));
        let last_attempt_at = tracking.and_then(|t| t.last_attempt_at);
        let last_verified_reset_at = tracking.and_then(|t| t.last_verified_reset_at);
        let pending_onboarding = tracking.is_some_and(|t| t.pending_onboarding);

        let is_reset_verified = |reset_ts: DateTime<Utc>| -> bool {
            let probed_after = last_probed_at.is_some_and(|p| p >= reset_ts);
            let verified_after = last_verified_reset_at.is_some_and(|v| v >= reset_ts);
            probed_after || verified_after
        };

        let threshold = if config.proactive_switch_threshold.is_finite() {
            config.proactive_switch_threshold.clamp(0.0, 1.0)
        } else {
            0.0
        };

        let mut has_indefinite_cd = false;
        let mut has_global_future_cd = false;
        let mut has_any_future_group_cd = false;
        let mut elapsed_global_resets: Vec<DateTime<Utc>> = Vec::new();
        let mut active_cd_groups: HashSet<String> = HashSet::new();
        let mut elapsed_group_resets: HashMap<String, DateTime<Utc>> = HashMap::new();

        for cd in acct_cooldowns {
            match (&cd.scope, cd.reset_at) {
                (CooldownScope::Global, None) => {
                    has_indefinite_cd = true;
                }
                (CooldownScope::Group(g), None) => {
                    has_indefinite_cd = true;
                    active_cd_groups.insert(g.clone());
                }
                (CooldownScope::Global, Some(r)) if r > now => {
                    has_global_future_cd = true;
                }
                (CooldownScope::Group(g), Some(r)) if r > now => {
                    has_any_future_group_cd = true;
                    active_cd_groups.insert(g.clone());
                }
                (CooldownScope::Global, Some(r)) => {
                    elapsed_global_resets.push(r);
                }
                (CooldownScope::Group(g), Some(r)) => {
                    elapsed_group_resets
                        .entry(g.clone())
                        .and_modify(|prev| *prev = (*prev).max(r))
                        .or_insert(r);
                }
                (CooldownScope::Model(_), _) => {}
            }
        }

        let mut group_names: HashSet<String> =
            acct_buckets.iter().map(|b| b.group_name.clone()).collect();
        for cd in acct_cooldowns {
            if let CooldownScope::Group(g) = &cd.scope {
                group_names.insert(g.clone());
            }
        }

        let mut group_remaining = HashMap::new();
        let mut min_group_remaining: Option<f64> = None;
        let mut all_groups_actively_blocked = !group_names.is_empty();
        let mut elapsed_resets: Vec<DateTime<Utc>> = Vec::new();

        if !has_indefinite_cd && !has_global_future_cd {
            elapsed_resets.extend(elapsed_global_resets);
            if let Some(tracked_reset) = tracking.and_then(|t| t.last_known_reset_at)
                && tracked_reset <= now
            {
                elapsed_resets.push(tracked_reset);
            }
        }

        for g in &group_names {
            let state = effective_group_state(
                &acc.id,
                g,
                acct_buckets,
                acct_cooldowns,
                config.proactive_switch_threshold,
                now,
            );
            if state.has_buckets || state.is_exhausted {
                group_remaining.insert(g.clone(), state.effective_remaining);
                min_group_remaining = Some(match min_group_remaining {
                    Some(prev) => prev.min(state.effective_remaining),
                    None => state.effective_remaining,
                });
            }

            // Separate active cooldown/depletion blocking from unverified elapsed resets so
            // `is_cooled_down` never suppresses `CooldownResetElapsed` once `resets_at <= now`.
            let group_actively_blocked =
                if has_indefinite_cd || has_global_future_cd || active_cd_groups.contains(g) {
                    true
                } else {
                    let mut has_depleted_without_reset = false;
                    let mut max_depleted_reset: Option<DateTime<Utc>> = None;

                    for b in acct_buckets.iter().filter(|b| b.group_name == *g) {
                        if b.remaining_fraction.is_finite()
                            && b.remaining_fraction.clamp(0.0, 1.0) <= threshold
                        {
                            match b.resets_at {
                                Some(r) => {
                                    max_depleted_reset = Some(match max_depleted_reset {
                                        Some(prev) => prev.max(r),
                                        None => r,
                                    });
                                }
                                None => {
                                    has_depleted_without_reset = true;
                                }
                            }
                        }
                    }

                    if has_depleted_without_reset {
                        true
                    } else if let Some(bucket_reset) = max_depleted_reset {
                        if bucket_reset > now {
                            true
                        } else {
                            let effective_reset = match elapsed_group_resets.get(g).copied() {
                                Some(cd_r) => cd_r.max(bucket_reset),
                                None => bucket_reset,
                            };
                            if is_reset_verified(effective_reset) {
                                true
                            } else {
                                elapsed_resets.push(effective_reset);
                                false
                            }
                        }
                    } else {
                        if let Some(cd_r) = elapsed_group_resets.get(g).copied() {
                            elapsed_resets.push(cd_r);
                        }
                        false
                    }
                };

            if !group_actively_blocked {
                all_groups_actively_blocked = false;
            }
        }

        let is_cooled_down = has_indefinite_cd
            || has_global_future_cd
            || all_groups_actively_blocked
            || (has_any_future_group_cd && !is_leased);

        let max_elapsed_reset = elapsed_resets.into_iter().max();
        let elapsed_reset_to_verify =
            if !has_indefinite_cd && !has_global_future_cd && !all_groups_actively_blocked {
                max_elapsed_reset.filter(|&reset_ts| {
                    let recent_failed_attempt = last_attempt_at
                        .is_some_and(|a| a >= reset_ts && (now - a) < config.failed_retry_backoff);
                    !is_reset_verified(reset_ts) && !recent_failed_attempt
                })
            } else {
                None
            };

        evals.push(AccountEval {
            account: acc,
            is_leased,
            is_cooled_down,
            elapsed_reset_to_verify,
            last_probed_at,
            last_attempt_at,
            pending_onboarding,
            min_group_remaining,
            group_remaining,
        });
    }

    // Assign Hot tier = top `hot_tier_size` non-cooled-down priority accounts + leased accounts.
    let mut hot_ids: HashSet<AccountId> = HashSet::new();
    let mut standby_hot_count = 0usize;
    for ev in &evals {
        if ev.is_cooled_down {
            continue;
        }
        if ev.is_leased || standby_hot_count < config.hot_tier_size {
            hot_ids.insert(ev.account.id.clone());
            if !ev.is_leased {
                standby_hot_count += 1;
            }
        }
    }

    // Determine whether hot-tier effective quota is running low across any known group.
    let quota_refs: Vec<AccountQuotaRef<'_>> = evals
        .iter()
        .map(|ev| AccountQuotaRef {
            account_id: &ev.account.id,
            min_group_remaining: ev.min_group_remaining,
            group_remaining: &ev.group_remaining,
        })
        .collect();
    let hot_tier_low = is_hot_tier_quota_low(&quota_refs, &hot_ids, config.hot_low_quota_threshold);

    let mut scheduled = Vec::new();
    for ev in &evals {
        let acc = ev.account;
        let is_manual_target = match &input.trigger {
            RefreshTrigger::Scheduled => false,
            RefreshTrigger::ManualAll => true,
            RefreshTrigger::ManualAccount(target) => *target == acc.id,
        };

        // On ManualAccount(target), skip unrelated accounts.
        if let RefreshTrigger::ManualAccount(target) = &input.trigger
            && *target != acc.id
        {
            continue;
        }

        if is_manual_target {
            let tier = if hot_ids.contains(&acc.id) {
                ProbeTier::Hot
            } else {
                ProbeTier::DeepBench
            };
            scheduled.push(ScheduledProbe {
                account_id: acc.id.clone(),
                tier,
                reason: ProbeReason::ManualRefresh,
                priority_rank: acc.priority_rank,
            });
            continue;
        }

        // When completely idle and `idle_interval` is `None`, pause all scheduled background
        // polling until an ACP session or Web UI SSE stream becomes active.
        if !active_demand && config.idle_interval.is_none() {
            continue;
        }

        // Single verification probe right after `reset_at` elapses (`!last_probed_after_reset`).
        // Checked before `ev.is_cooled_down` so an unrelated group's future cooldown
        // (`has_any_future_group_cd && !is_leased`) never suppresses verification of a group
        // whose reset just elapsed (`elapsed_reset_to_verify` is already `None` under global,
        // indefinite, or all-groups-blocked cooldowns).
        if let Some(reset_at) = ev.elapsed_reset_to_verify {
            scheduled.push(ScheduledProbe {
                account_id: acc.id.clone(),
                tier: ProbeTier::CooledDownVerification,
                reason: ProbeReason::CooldownResetElapsed { reset_at },
                priority_rank: acc.priority_rank,
            });
            continue;
        }

        // Cooled-down tier (`reset_at > now` or already verified still-depleted):
        // ZERO proactive polling during active cooldown.
        if ev.is_cooled_down {
            continue;
        }

        // Prevent tight-looping on transient probe failures.
        if ev
            .last_attempt_at
            .is_some_and(|a| (now - a) < config.failed_retry_backoff)
        {
            continue;
        }

        let is_hot = hot_ids.contains(&acc.id);
        if is_hot {
            if ev.pending_onboarding {
                scheduled.push(ScheduledProbe {
                    account_id: acc.id.clone(),
                    tier: ProbeTier::Hot,
                    reason: ProbeReason::Onboarding,
                    priority_rank: acc.priority_rank,
                });
                continue;
            }

            if active_demand {
                let interval = active_jittered_interval(&acc.id, config);
                let due = ev
                    .last_probed_at
                    .is_none_or(|last| (now - last) >= interval);
                if due {
                    let reason = if ev.is_leased {
                        ProbeReason::HotTierActiveLease
                    } else {
                        ProbeReason::HotTierStandby
                    };
                    scheduled.push(ScheduledProbe {
                        account_id: acc.id.clone(),
                        tier: ProbeTier::Hot,
                        reason,
                        priority_rank: acc.priority_rank,
                    });
                }
            } else if let Some(idle_interval) = config.idle_interval {
                let anchor = ev.last_probed_at.unwrap_or(acc.created_at);
                if (now - anchor) >= idle_interval {
                    scheduled.push(ScheduledProbe {
                        account_id: acc.id.clone(),
                        tier: ProbeTier::Hot,
                        reason: ProbeReason::HotTierIdle,
                        priority_rank: acc.priority_rank,
                    });
                }
            }
        } else {
            // Deep bench (ranks K+1..N)
            if ev.pending_onboarding {
                scheduled.push(ScheduledProbe {
                    account_id: acc.id.clone(),
                    tier: ProbeTier::DeepBench,
                    reason: ProbeReason::Onboarding,
                    priority_rank: acc.priority_rank,
                });
                continue;
            }

            if active_demand && hot_tier_low {
                let interval = active_jittered_interval(&acc.id, config);
                if ev
                    .last_probed_at
                    .is_none_or(|last| (now - last) >= interval)
                {
                    scheduled.push(ScheduledProbe {
                        account_id: acc.id.clone(),
                        tier: ProbeTier::DeepBench,
                        reason: ProbeReason::DeepBenchLowHotQuota,
                        priority_rank: acc.priority_rank,
                    });
                    continue;
                }
            }

            let background_allowed = active_demand || config.idle_interval.is_some();
            if background_allowed && let Some(bench_interval) = config.deep_bench_interval {
                let effective_interval = if active_demand {
                    bench_interval
                } else if let Some(idle_dur) = config.idle_interval {
                    bench_interval.max(idle_dur)
                } else {
                    bench_interval
                };
                let anchor = ev.last_probed_at.unwrap_or(acc.created_at);
                if (now - anchor) >= effective_interval {
                    scheduled.push(ScheduledProbe {
                        account_id: acc.id.clone(),
                        tier: ProbeTier::DeepBench,
                        reason: ProbeReason::DeepBenchBackground,
                        priority_rank: acc.priority_rank,
                    });
                }
            }
        }
    }

    // Order by urgency: verification / onboarding / manual -> active leases -> hot standby -> bench.
    scheduled.sort_by_key(|item| {
        let urgency = match item.reason {
            ProbeReason::ManualRefresh => 0u8,
            ProbeReason::Onboarding => 1,
            ProbeReason::CooldownResetElapsed { .. } => 2,
            ProbeReason::HotTierActiveLease => 3,
            ProbeReason::HotTierStandby => 4,
            ProbeReason::DeepBenchLowHotQuota => 5,
            ProbeReason::HotTierIdle => 6,
            ProbeReason::DeepBenchBackground => 7,
        };
        (urgency, item.priority_rank)
    });

    scheduled
}

fn is_hot_tier_quota_low<T>(evals: &[T], hot_ids: &HashSet<AccountId>, threshold: f64) -> bool
where
    T: HotQuotaStats,
{
    let low_thresh = if threshold.is_finite() {
        threshold.clamp(0.0, 1.0)
    } else {
        0.25
    };

    let mut per_group: HashMap<&str, (f64, usize)> = HashMap::new();
    let mut min_overall_sum = 0.0f64;
    let mut min_overall_count = 0usize;

    for ev in evals {
        if !hot_ids.contains(ev.account_id()) {
            continue;
        }
        if let Some(min_rem) = ev.min_group_remaining() {
            min_overall_sum += min_rem;
            min_overall_count += 1;
        }
        for (group, rem) in ev.group_remaining() {
            let entry = per_group.entry(group.as_str()).or_insert((0.0, 0));
            entry.0 += *rem;
            entry.1 += 1;
        }
    }

    if min_overall_count == 0 {
        return false;
    }

    if (min_overall_sum / (min_overall_count as f64)) <= low_thresh {
        return true;
    }

    per_group
        .into_values()
        .any(|(sum, count)| count > 0 && (sum / (count as f64)) <= low_thresh)
}

trait HotQuotaStats {
    fn account_id(&self) -> &AccountId;
    fn min_group_remaining(&self) -> Option<f64>;
    fn group_remaining(&self) -> &HashMap<String, f64>;
}

// Implement HotQuotaStats locally inside select_due_accounts? Rust doesn't allow trait impls for
// function-local structs cleanly outside, so let's keep AccountEval module-private instead.
struct AccountQuotaRef<'a> {
    account_id: &'a AccountId,
    min_group_remaining: Option<f64>,
    group_remaining: &'a HashMap<String, f64>,
}

impl HotQuotaStats for AccountQuotaRef<'_> {
    fn account_id(&self) -> &AccountId {
        self.account_id
    }

    fn min_group_remaining(&self) -> Option<f64> {
        self.min_group_remaining
    }

    fn group_remaining(&self) -> &HashMap<String, f64> {
        self.group_remaining
    }
}

/// Bounded-concurrency scheduler wrapping an `Arc<tokio::sync::Semaphore>` (typically shared with
/// the daemon's `BackgroundAgySemaphore`) and per-account probe history.
#[derive(Debug, Clone)]
pub struct QuotaScheduler {
    semaphore: Arc<Semaphore>,
    config: SchedulerConfig,
    tracking: Arc<Mutex<HashMap<AccountId, AccountProbeTracking>>>,
}

impl QuotaScheduler {
    /// Creates a new [`QuotaScheduler`] owning a fresh `Semaphore` sized to
    /// `config.max_concurrent_probes.max(1)`.
    pub fn new(config: SchedulerConfig) -> Self {
        let permits = config.max_concurrent_probes.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(permits)),
            config,
            tracking: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Creates a [`QuotaScheduler`] sharing an existing `Arc<Semaphore>` (e.g., daemon's
    /// `BackgroundAgySemaphore`) so quota probes share concurrency limits with model/init probes.
    pub fn with_semaphore(semaphore: Arc<Semaphore>, config: SchedulerConfig) -> Self {
        Self {
            semaphore,
            config,
            tracking: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns a reference to the underlying concurrency semaphore.
    pub fn semaphore(&self) -> &Arc<Semaphore> {
        &self.semaphore
    }

    /// Returns the active [`SchedulerConfig`].
    pub fn config(&self) -> &SchedulerConfig {
        &self.config
    }

    /// Marks `account_id` as newly onboarded/re-authed so its deep-bench/hot-tier onboarding probe
    /// is prioritized immediately.
    pub async fn mark_onboarding(&self, account_id: AccountId) {
        let mut guard = self.tracking.lock().await;
        guard.entry(account_id).or_default().pending_onboarding = true;
    }

    /// Records an observed cooldown or depletion reset timestamp so post-reset verification still
    /// triggers even after expired cooldown rows are pruned from SQLite.
    pub async fn observe_reset_at(&self, account_id: &AccountId, reset_at: DateTime<Utc>) {
        let mut guard = self.tracking.lock().await;
        let entry = guard.entry(account_id.clone()).or_default();
        entry.last_known_reset_at = Some(match entry.last_known_reset_at {
            Some(prev) => prev.max(reset_at),
            None => reset_at,
        });
    }

    /// Records the completion of a probe attempt for `account_id`.
    pub async fn record_probe_outcome(
        &self,
        account_id: &AccountId,
        attempted_at: DateTime<Utc>,
        verified_reset_at: Option<DateTime<Utc>>,
        succeeded: bool,
    ) {
        let mut guard = self.tracking.lock().await;
        let entry = guard.entry(account_id.clone()).or_default();
        entry.last_attempt_at = Some(attempted_at);
        entry.pending_onboarding = false;
        if succeeded {
            entry.last_probed_at = Some(attempted_at);
            if let Some(reset_ts) = verified_reset_at {
                entry.last_verified_reset_at = Some(match entry.last_verified_reset_at {
                    Some(prev) => prev.max(reset_ts),
                    None => reset_ts,
                });
            } else if let Some(known) = entry.last_known_reset_at
                && known <= attempted_at
            {
                entry.last_verified_reset_at = Some(match entry.last_verified_reset_at {
                    Some(prev) => prev.max(known),
                    None => known,
                });
            }
        }
    }

    /// Removes per-account tracking state when an account is deleted.
    pub async fn remove_account(&self, account_id: &AccountId) {
        let mut guard = self.tracking.lock().await;
        guard.remove(account_id);
    }

    /// Returns a snapshot of the internal tracking map for inspection or testing.
    pub async fn tracking_snapshot(&self) -> HashMap<AccountId, AccountProbeTracking> {
        self.tracking.lock().await.clone()
    }

    /// Plans due accounts against the current pool state and tracked probe history.
    pub async fn plan_due_accounts(
        &self,
        query: SchedulerQuery<'_>,
        now: DateTime<Utc>,
    ) -> Vec<ScheduledProbe> {
        let tracking = self.tracking.lock().await.clone();
        let input = SchedulerPoolInput {
            accounts: query.accounts,
            buckets: query.buckets,
            cooldowns: query.cooldowns,
            leased_accounts: query.leased_accounts,
            tracking: &tracking,
            has_active_sessions: query.has_active_sessions,
            has_sse_clients: query.has_sse_clients,
            trigger: query.trigger,
        };
        select_due_accounts(&input, &self.config, now)
    }

    /// Executes `items` concurrently while guaranteeing in-flight probes NEVER exceed
    /// `self.semaphore`'s permit count (`max_concurrent_probes`).
    ///
    /// Permits are acquired from `self.semaphore` BEFORE spawning each task into the [`JoinSet`],
    /// and held until the task completes or is dropped.
    pub async fn run_bounded_batch<I, R, F, Fut>(&self, items: Vec<I>, probe_fn: F) -> Vec<R>
    where
        I: Send + 'static,
        R: Send + 'static,
        F: Fn(I) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
    {
        let probe_fn = Arc::new(probe_fn);
        let max_in_flight = self.config.max_concurrent_probes.max(1);
        let mut join_set = JoinSet::new();
        let mut results = Vec::with_capacity(items.len());

        for item in items {
            while join_set.len() >= max_in_flight {
                if let Some(joined) = join_set.join_next().await
                    && let Ok(val) = joined
                {
                    results.push(val);
                }
            }

            let Ok(permit) = Arc::clone(&self.semaphore).acquire_owned().await else {
                break;
            };
            let f = Arc::clone(&probe_fn);
            join_set.spawn(async move {
                let _permit = permit;
                f(item).await
            });
        }

        while let Some(joined) = join_set.join_next().await {
            if let Ok(val) = joined {
                results.push(val);
            }
        }

        results
    }
}

fn active_jittered_interval(account_id: &AccountId, config: &SchedulerConfig) -> Duration {
    config.hot_active_base_interval + deterministic_jitter(account_id, config.hot_active_jitter_max)
}

fn deterministic_jitter(account_id: &AccountId, max_jitter: Duration) -> Duration {
    let max_secs = max_jitter.num_seconds();
    if max_secs <= 0 {
        return Duration::zero();
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in account_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let span = u64::try_from(max_secs).unwrap_or(0).saturating_add(1);
    let offset = i64::try_from(hash % span).unwrap_or(0);
    Duration::seconds(offset)
}

fn max_opt_utc(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agy_proxy_core::{
        AuthStatus, CooldownReason, QUOTA_GROUP_CLAUDE_GPT, QUOTA_GROUP_GEMINI, QuotaSource,
        QuotaWindowKind,
    };
    use chrono::TimeZone;

    use super::*;

    fn test_account(id: &str, rank: i64, created_at: DateTime<Utc>) -> AccountRecord {
        AccountRecord {
            id: AccountId::from(id),
            label: id.to_owned(),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: Some("pro".to_owned()),
            detected_tier: None,
            priority_rank: rank,
            enabled: true,
            auth_status: AuthStatus::Authenticated,
            gemini_home: PathBuf::from(format!("/tmp/accounts/{id}")),
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(created_at),
            created_at,
            updated_at: created_at,
        }
    }

    fn test_bucket(
        account_id: &str,
        remaining: f64,
        resets_at: Option<DateTime<Utc>>,
        observed_at: DateTime<Utc>,
    ) -> QuotaBucketSnapshot {
        QuotaBucketSnapshot {
            account_id: AccountId::from(account_id),
            group_name: QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: QuotaWindowKind::FiveHour,
            remaining_fraction: remaining,
            resets_at,
            source: QuotaSource::ProactiveUsageCli,
            observed_at,
        }
    }

    #[tokio::test]
    async fn bounded_batch_never_exceeds_max_concurrent_probes_1_and_2() {
        for limit in [1usize, 2usize] {
            let config = SchedulerConfig {
                max_concurrent_probes: limit,
                ..Default::default()
            };
            let scheduler = QuotaScheduler::new(config);
            let in_flight = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));

            let items: Vec<usize> = (0..12).collect();
            let results = scheduler
                .run_bounded_batch(items, {
                    let in_flight = Arc::clone(&in_flight);
                    let peak = Arc::clone(&peak);
                    move |idx| {
                        let in_flight = Arc::clone(&in_flight);
                        let peak = Arc::clone(&peak);
                        async move {
                            let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(cur, Ordering::SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            idx
                        }
                    }
                })
                .await;

            assert_eq!(results.len(), 12);
            assert!(
                peak.load(Ordering::SeqCst) <= limit,
                "peak concurrency {} exceeded limit {limit}",
                peak.load(Ordering::SeqCst)
            );
            assert_eq!(peak.load(Ordering::SeqCst), limit);
        }

        // Also respects external permit held on a shared BackgroundAgySemaphore.
        let shared_sem = Arc::new(Semaphore::new(2));
        let held_permit = Arc::clone(&shared_sem)
            .acquire_owned()
            .await
            .expect("permit");
        let scheduler = QuotaScheduler::with_semaphore(
            shared_sem,
            SchedulerConfig {
                max_concurrent_probes: 2,
                ..Default::default()
            },
        );
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let results = scheduler
            .run_bounded_batch((0..5).collect(), {
                let in_flight = Arc::clone(&in_flight);
                let peak = Arc::clone(&peak);
                move |idx| {
                    let in_flight = Arc::clone(&in_flight);
                    let peak = Arc::clone(&peak);
                    async move {
                        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        idx
                    }
                }
            })
            .await;
        assert_eq!(results.len(), 5);
        assert_eq!(peak.load(Ordering::SeqCst), 1);
        drop(held_permit);
    }

    #[tokio::test]
    async fn tiered_scheduler_separates_cooled_hot_idle_and_deep_bench_across_50_accounts() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
        let mut accounts = Vec::new();
        let mut buckets = Vec::new();
        for i in 0..50usize {
            let id = format!("acct-{i:02}");
            accounts.push(test_account(&id, i as i64, t0));
            // Probed at t0 with healthy quota 0.8.
            buckets.push(test_bucket(&id, 0.8, None, t0));
        }

        let config = SchedulerConfig {
            max_concurrent_probes: 1,
            hot_tier_size: 4,
            hot_active_base_interval: Duration::minutes(5),
            hot_active_jitter_max: Duration::minutes(5),
            idle_interval: Some(Duration::minutes(60)),
            deep_bench_interval: Some(Duration::minutes(60)),
            hot_low_quota_threshold: 0.25,
            failed_retry_backoff: Duration::seconds(60),
            proactive_switch_threshold: 0.0,
        };
        let scheduler = QuotaScheduler::new(config.clone());

        // Add active cooldown on acct-00 until t0 + 30m -> acct-00 is cooled down,
        // so hot tier shifts to acct-01..acct-04 (plus leased acct-20).
        let reset_at = t0 + Duration::minutes(30);
        let cooldowns = vec![CooldownRecord {
            account_id: AccountId::from("acct-00"),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(reset_at),
            created_at: t0,
        }];
        scheduler
            .observe_reset_at(&AccountId::from("acct-00"), reset_at)
            .await;

        let mut leased = HashSet::new();
        leased.insert(AccountId::from("acct-20"));

        // 1. At t0 + 11m with active sessions:
        //    - acct-00 (cooled down until +30m): ZERO polling!
        //    - acct-01..04 + acct-20 (hot tier, >10m elapsed): all 5 due!
        //    - deep bench (acct-05..49, excluding acct-20): NOT due (only 11m < 60m)!
        let t_11m = t0 + Duration::minutes(11);
        let due_active = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &cooldowns,
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_11m,
            )
            .await;
        let due_ids: HashSet<AccountId> = due_active.iter().map(|p| p.account_id.clone()).collect();
        assert!(!due_ids.contains(&AccountId::from("acct-00")));
        for expected_hot in ["acct-01", "acct-02", "acct-03", "acct-04", "acct-20"] {
            assert!(
                due_ids.contains(&AccountId::from(expected_hot)),
                "expected {expected_hot} in hot due set"
            );
        }
        assert_eq!(due_ids.len(), 5);

        // 2. Same t0 + 11m when completely IDLE (no active sessions, no SSE clients):
        //    - Hot tier backs off to 60 min -> ZERO probes at +11m!
        let due_idle_11m = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &cooldowns,
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_11m,
            )
            .await;
        assert!(due_idle_11m.is_empty());

        // 3. When paused while idle (idle_interval = None), even at +65m hot tier does not poll.
        let paused_scheduler = QuotaScheduler::new(SchedulerConfig {
            idle_interval: None,
            ..config.clone()
        });
        let due_paused = paused_scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &cooldowns,
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t0 + Duration::minutes(65),
            )
            .await;
        assert!(due_paused.is_empty());

        // 4. Right after cooldown reset_at (+30m) elapses (at +31m), even after pruning cooldowns
        //    from SQLite (`&[]`), acct-00 gets ONE CooldownResetElapsed verification probe.
        for b in &mut buckets {
            b.observed_at = t0 + Duration::minutes(25);
        }
        let t_31m = t0 + Duration::minutes(31);
        let due_post_reset = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_31m,
            )
            .await;
        let acct0_probe = due_post_reset
            .iter()
            .find(|p| p.account_id == AccountId::from("acct-00"))
            .expect("post-reset verification probe expected for acct-00");
        assert_eq!(acct0_probe.tier, ProbeTier::CooledDownVerification);
        assert_eq!(
            acct0_probe.reason,
            ProbeReason::CooldownResetElapsed { reset_at }
        );

        // Record that verification probe succeeded at t_31m; immediate re-plan at t_31m + 10s
        // must NOT repeat the verification probe!
        scheduler
            .record_probe_outcome(&AccountId::from("acct-00"), t_31m, Some(reset_at), true)
            .await;
        let due_after_verify = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_31m + Duration::seconds(10),
            )
            .await;
        assert!(
            !due_after_verify
                .iter()
                .any(|p| p.account_id == AccountId::from("acct-00"))
        );

        // 5. Onboarding probe triggers deep-bench account immediately; ManualAll triggers all 50.
        scheduler.mark_onboarding(AccountId::from("acct-49")).await;
        let due_onboard = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_31m + Duration::seconds(10),
            )
            .await;
        assert!(
            due_onboard
                .iter()
                .any(|p| p.account_id == AccountId::from("acct-49")
                    && p.reason == ProbeReason::Onboarding)
        );
        scheduler
            .record_probe_outcome(
                &AccountId::from("acct-49"),
                t_31m + Duration::seconds(10),
                None,
                true,
            )
            .await;

        let due_manual_all = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::ManualAll,
                },
                t_31m + Duration::seconds(20),
            )
            .await;
        assert_eq!(due_manual_all.len(), 50);

        // 6. Hot-tier low quota (<= 0.25) promotes stale deep-bench accounts early (> 5m).
        for b in &mut buckets {
            if matches!(
                b.account_id.as_str(),
                "acct-00" | "acct-01" | "acct-02" | "acct-03" | "acct-20"
            ) {
                b.remaining_fraction = 0.10;
            }
            b.observed_at = t0 + Duration::minutes(20);
        }
        let due_low_hot = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t0 + Duration::minutes(26),
            )
            .await;
        assert!(due_low_hot.iter().any(
            |p| p.tier == ProbeTier::DeepBench && p.reason == ProbeReason::DeepBenchLowHotQuota
        ));
    }

    #[tokio::test]
    async fn proactive_depleted_bucket_verifies_once_after_reset_with_and_without_cooldown_record()
    {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
        let reset_at = t0 + Duration::minutes(30);
        let t_11m = t0 + Duration::minutes(11);
        let t_31m = t0 + Duration::minutes(31);
        let t_after = t_31m + Duration::seconds(10);

        let acct_id = AccountId::from("acct-depleted");
        let accounts = vec![test_account("acct-depleted", 0, t0)];
        let stale_depleted_buckets = vec![test_bucket("acct-depleted", 0.0, Some(reset_at), t0)];
        let leased = HashSet::new();

        // Subcase A: Proactive depleted bucket only (`cooldowns = &[]`).
        let scheduler_a = QuotaScheduler::new(SchedulerConfig::default());
        let due_11m_no_cd = scheduler_a
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &stale_depleted_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_11m,
            )
            .await;
        assert!(
            due_11m_no_cd.is_empty(),
            "depleted account before resets_at must receive zero probes"
        );

        let due_31m_no_cd = scheduler_a
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &stale_depleted_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_31m,
            )
            .await;
        assert_eq!(due_31m_no_cd.len(), 1);
        assert_eq!(due_31m_no_cd[0].account_id, acct_id);
        assert_eq!(due_31m_no_cd[0].tier, ProbeTier::CooledDownVerification);
        assert_eq!(
            due_31m_no_cd[0].reason,
            ProbeReason::CooldownResetElapsed { reset_at }
        );

        // Once verified (even if verified_reset_at is None and stale 0.0 bucket remains),
        // zero repeated verification probes fire.
        scheduler_a
            .record_probe_outcome(&acct_id, t_31m, None, true)
            .await;
        let due_after_no_cd = scheduler_a
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &stale_depleted_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_after,
            )
            .await;
        assert!(
            due_after_no_cd.is_empty(),
            "must not repeat verification probe after record_probe_outcome(..., true)"
        );

        // Subcase B: Depleted proactive bucket WITH a reactive CooldownRecord.
        let scheduler_b = QuotaScheduler::new(SchedulerConfig::default());
        let cooldowns = vec![CooldownRecord {
            account_id: acct_id.clone(),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(reset_at),
            created_at: t0,
        }];
        scheduler_b.observe_reset_at(&acct_id, reset_at).await;

        let due_11m_with_cd = scheduler_b
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &stale_depleted_buckets,
                    cooldowns: &cooldowns,
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_11m,
            )
            .await;
        assert!(due_11m_with_cd.is_empty());

        // Still produces one CooldownResetElapsed whether the expired CooldownRecord is present
        // or already pruned from SQLite (`&[]`).
        for active_cds in [cooldowns.as_slice(), &[]] {
            let due_31m_with_cd = scheduler_b
                .plan_due_accounts(
                    SchedulerQuery {
                        accounts: &accounts,
                        buckets: &stale_depleted_buckets,
                        cooldowns: active_cds,
                        leased_accounts: &leased,
                        has_active_sessions: true,
                        has_sse_clients: false,
                        trigger: RefreshTrigger::Scheduled,
                    },
                    t_31m,
                )
                .await;
            assert_eq!(due_31m_with_cd.len(), 1);
            assert_eq!(due_31m_with_cd[0].tier, ProbeTier::CooledDownVerification);
            assert_eq!(
                due_31m_with_cd[0].reason,
                ProbeReason::CooldownResetElapsed { reset_at }
            );
        }

        scheduler_b
            .record_probe_outcome(&acct_id, t_31m, Some(reset_at), true)
            .await;
        let due_after_with_cd = scheduler_b
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &stale_depleted_buckets,
                    cooldowns: &cooldowns,
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_after,
            )
            .await;
        assert!(due_after_with_cd.is_empty());

        // Subcase C: Multi-window depletion in the same group (`gemini-5h` at +30m, `gemini-weekly`
        // at +5h) stays cooled down until +5h, then verifies once at +5h1m.
        let weekly_reset = t0 + Duration::hours(5);
        let multi_window_buckets = vec![
            test_bucket("acct-depleted", 0.0, Some(reset_at), t0),
            QuotaBucketSnapshot {
                account_id: acct_id.clone(),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-weekly".to_owned(),
                window: QuotaWindowKind::Weekly,
                remaining_fraction: 0.0,
                resets_at: Some(weekly_reset),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: t0,
            },
        ];
        let scheduler_c = QuotaScheduler::new(SchedulerConfig::default());
        assert!(
            scheduler_c
                .plan_due_accounts(
                    SchedulerQuery {
                        accounts: &accounts,
                        buckets: &multi_window_buckets,
                        cooldowns: &[],
                        leased_accounts: &leased,
                        has_active_sessions: true,
                        has_sse_clients: false,
                        trigger: RefreshTrigger::Scheduled,
                    },
                    t_31m,
                )
                .await
                .is_empty()
        );
        let due_weekly = scheduler_c
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &multi_window_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                weekly_reset + Duration::minutes(1),
            )
            .await;
        assert_eq!(due_weekly.len(), 1);
        assert_eq!(due_weekly[0].tier, ProbeTier::CooledDownVerification);
        assert_eq!(
            due_weekly[0].reason,
            ProbeReason::CooldownResetElapsed {
                reset_at: weekly_reset
            }
        );

        // Subcase D: Two distinct groups where Gemini resets at +30m while Claude still has a
        // future cooldown at +2h -> Gemini reset still triggers one verification probe at +31m.
        let claude_reset = t0 + Duration::hours(2);
        let scheduler_d = QuotaScheduler::new(SchedulerConfig::default());
        let two_group_cds = vec![CooldownRecord {
            account_id: acct_id.clone(),
            scope: CooldownScope::Group(QUOTA_GROUP_CLAUDE_GPT.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(claude_reset),
            created_at: t0,
        }];
        let due_two_group_31m = scheduler_d
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &stale_depleted_buckets,
                    cooldowns: &two_group_cds,
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t_31m,
            )
            .await;
        assert_eq!(due_two_group_31m.len(), 1);
        assert_eq!(due_two_group_31m[0].tier, ProbeTier::CooledDownVerification);
        assert_eq!(
            due_two_group_31m[0].reason,
            ProbeReason::CooldownResetElapsed { reset_at }
        );
        scheduler_d
            .record_probe_outcome(&acct_id, t_31m, Some(reset_at), true)
            .await;
        assert!(
            scheduler_d
                .plan_due_accounts(
                    SchedulerQuery {
                        accounts: &accounts,
                        buckets: &stale_depleted_buckets,
                        cooldowns: &two_group_cds,
                        leased_accounts: &leased,
                        has_active_sessions: true,
                        has_sse_clients: false,
                        trigger: RefreshTrigger::Scheduled,
                    },
                    t_after,
                )
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn deep_bench_respects_active_demand_jitter_background_cadence_and_manual_account() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
        let config = SchedulerConfig {
            max_concurrent_probes: 2,
            hot_tier_size: 2,
            hot_active_base_interval: Duration::minutes(5),
            hot_active_jitter_max: Duration::minutes(5),
            idle_interval: Some(Duration::minutes(60)),
            deep_bench_interval: Some(Duration::minutes(60)),
            hot_low_quota_threshold: 0.25,
            failed_retry_backoff: Duration::seconds(60),
            proactive_switch_threshold: 0.0,
        };
        let scheduler = QuotaScheduler::new(config.clone());

        let mut accounts = Vec::new();
        let mut low_hot_buckets = Vec::new();
        let mut healthy_buckets = Vec::new();
        for i in 0..10usize {
            let id = format!("bench-acct-{i:02}");
            accounts.push(test_account(&id, i as i64, t0));
            let hot_low_frac = if i < 2 { 0.10 } else { 0.80 };
            low_hot_buckets.push(test_bucket(&id, hot_low_frac, None, t0));
            healthy_buckets.push(test_bucket(&id, 0.80, None, t0));
        }
        let leased = HashSet::new();

        // 1. Even when `hot_tier_low` is true (hot accounts at 0.10 <= 0.25), when completely idle
        //    (`has_active_sessions == false && has_sse_clients == false`) at t0 + 11m, ZERO
        //    `DeepBenchLowHotQuota` probes may run.
        let due_idle_low_hot = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &low_hot_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t0 + Duration::minutes(11),
            )
            .await;
        assert!(
            !due_idle_low_hot
                .iter()
                .any(|p| p.reason == ProbeReason::DeepBenchLowHotQuota),
            "must not run DeepBenchLowHotQuota while completely idle"
        );
        assert!(due_idle_low_hot.is_empty());

        // 2. With active demand (`has_sse_clients == true`), `DeepBenchLowHotQuota` uses
        //    per-account jitter (`hot_active_base_interval + jitter`), so at +6m only a subset
        //    (not all 8 deep-bench accounts in lockstep) fires, and by +11m all 8 are due.
        let due_sse_6m = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &low_hot_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: true,
                    trigger: RefreshTrigger::Scheduled,
                },
                t0 + Duration::minutes(6),
            )
            .await;
        let low_hot_6m: HashSet<AccountId> = due_sse_6m
            .iter()
            .filter(|p| {
                p.tier == ProbeTier::DeepBench && p.reason == ProbeReason::DeepBenchLowHotQuota
            })
            .map(|p| p.account_id.clone())
            .collect();
        let expected_6m_count = (2..10usize)
            .filter(|i| {
                let id = AccountId::from(format!("bench-acct-{i:02}"));
                Duration::minutes(6) >= active_jittered_interval(&id, &config)
            })
            .count();
        assert_eq!(low_hot_6m.len(), expected_6m_count);
        assert!(
            low_hot_6m.len() < 8,
            "jitter must prevent all 8 deep-bench accounts from firing in lockstep at +6m"
        );

        let due_sse_11m = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &low_hot_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: true,
                    trigger: RefreshTrigger::Scheduled,
                },
                t0 + Duration::minutes(11),
            )
            .await;
        let low_hot_11m: HashSet<AccountId> = due_sse_11m
            .iter()
            .filter(|p| {
                p.tier == ProbeTier::DeepBench && p.reason == ProbeReason::DeepBenchLowHotQuota
            })
            .map(|p| p.account_id.clone())
            .collect();
        assert_eq!(low_hot_11m.len(), 8);

        // 3. With healthy hot-tier quota (0.80), deep-bench accounts follow `DeepBenchBackground`
        //    60m cadence: zero DeepBenchBackground probes at +59m, all 8 due at +60m.
        let due_bg_59m = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &healthy_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: true,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::Scheduled,
                },
                t0 + Duration::minutes(59),
            )
            .await;
        assert!(
            !due_bg_59m
                .iter()
                .any(|p| p.reason == ProbeReason::DeepBenchBackground)
        );

        for (sessions, sse) in [(true, false), (false, false)] {
            let due_bg_60m = scheduler
                .plan_due_accounts(
                    SchedulerQuery {
                        accounts: &accounts,
                        buckets: &healthy_buckets,
                        cooldowns: &[],
                        leased_accounts: &leased,
                        has_active_sessions: sessions,
                        has_sse_clients: sse,
                        trigger: RefreshTrigger::Scheduled,
                    },
                    t0 + Duration::minutes(60),
                )
                .await;
            let bg_ids: HashSet<AccountId> = due_bg_60m
                .iter()
                .filter(|p| {
                    p.tier == ProbeTier::DeepBench && p.reason == ProbeReason::DeepBenchBackground
                })
                .map(|p| p.account_id.clone())
                .collect();
            assert_eq!(bg_ids.len(), 8);
            for i in 2..10usize {
                assert!(bg_ids.contains(&AccountId::from(format!("bench-acct-{i:02}"))));
            }
        }

        // 4. `RefreshTrigger::ManualAccount(target)` schedules ONLY that targeted account.
        let target_bench = AccountId::from("bench-acct-07");
        let manual_bench = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &healthy_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::ManualAccount(target_bench.clone()),
                },
                t0 + Duration::minutes(1),
            )
            .await;
        assert_eq!(manual_bench.len(), 1);
        assert_eq!(manual_bench[0].account_id, target_bench);
        assert_eq!(manual_bench[0].tier, ProbeTier::DeepBench);
        assert_eq!(manual_bench[0].reason, ProbeReason::ManualRefresh);

        let target_hot = AccountId::from("bench-acct-00");
        let manual_hot = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &healthy_buckets,
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::ManualAccount(target_hot.clone()),
                },
                t0 + Duration::minutes(1),
            )
            .await;
        assert_eq!(manual_hot.len(), 1);
        assert_eq!(manual_hot[0].account_id, target_hot);
        assert_eq!(manual_hot[0].tier, ProbeTier::Hot);
        assert_eq!(manual_hot[0].reason, ProbeReason::ManualRefresh);
    }

    #[tokio::test]
    async fn manual_account_trigger_allows_unauthenticated_target_only_while_scheduled_and_manual_all_skip()
     {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
        let mut unauth = test_account("acct-unauth", 0, t0);
        unauth.auth_status = AuthStatus::Unauthenticated;

        let mut val_req = test_account("acct-val", 1, t0);
        val_req.auth_status =
            AuthStatus::ValidationRequired("https://accounts.google.com/v3/signin".to_owned());

        let mut sub_req = test_account("acct-sub", 2, t0);
        sub_req.auth_status = AuthStatus::SubscriptionRequired;

        let mut disabled_unauth = test_account("acct-disabled-unauth", 3, t0);
        disabled_unauth.enabled = false;
        disabled_unauth.auth_status = AuthStatus::Unauthenticated;

        let accounts = vec![unauth, val_req, sub_req, disabled_unauth];
        let leased = HashSet::new();
        let scheduler = QuotaScheduler::new(SchedulerConfig::default());

        // Scheduled and ManualAll skip all non-authenticated accounts.
        for trigger in [RefreshTrigger::Scheduled, RefreshTrigger::ManualAll] {
            let due = scheduler
                .plan_due_accounts(
                    SchedulerQuery {
                        accounts: &accounts,
                        buckets: &[],
                        cooldowns: &[],
                        leased_accounts: &leased,
                        has_active_sessions: true,
                        has_sse_clients: true,
                        trigger,
                    },
                    t0 + Duration::minutes(15),
                )
                .await;
            assert!(due.is_empty(), "non-authenticated seats must be skipped");
        }

        // ManualAccount on enabled Unauthenticated target schedules it.
        let due_unauth = scheduler
            .plan_due_accounts(
                SchedulerQuery {
                    accounts: &accounts,
                    buckets: &[],
                    cooldowns: &[],
                    leased_accounts: &leased,
                    has_active_sessions: false,
                    has_sse_clients: false,
                    trigger: RefreshTrigger::ManualAccount(AccountId::from("acct-unauth")),
                },
                t0 + Duration::minutes(1),
            )
            .await;
        assert_eq!(due_unauth.len(), 1);
        assert_eq!(due_unauth[0].account_id, AccountId::from("acct-unauth"));
        assert_eq!(due_unauth[0].reason, ProbeReason::ManualRefresh);

        // ManualAccount on ValidationRequired, SubscriptionRequired, or disabled Unauthenticated returns empty.
        for id in ["acct-val", "acct-sub", "acct-disabled-unauth"] {
            let due = scheduler
                .plan_due_accounts(
                    SchedulerQuery {
                        accounts: &accounts,
                        buckets: &[],
                        cooldowns: &[],
                        leased_accounts: &leased,
                        has_active_sessions: false,
                        has_sse_clients: false,
                        trigger: RefreshTrigger::ManualAccount(AccountId::from(id)),
                    },
                    t0 + Duration::minutes(1),
                )
                .await;
            assert!(
                due.is_empty(),
                "ManualAccount for {id} must not be scheduled"
            );
        }
    }
}
