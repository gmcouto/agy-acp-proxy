//! Core domain models, classifications, usage DTOs, and control-plane types.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::constants::{
    ANTIGRAVITY_OAUTH_CALLBACK_URI, COOLDOWN_GROUP_SCOPE_PREFIX, COOLDOWN_MODEL_SCOPE_PREFIX,
    DEFAULT_HOT_TIER_SIZE, DEFAULT_IDLE_EVICT_SECS, DEFAULT_MAX_CONCURRENT_SESSIONS_PER_ACCOUNT,
    DEFAULT_MAX_FAILOVERS_PER_TURN, DEFAULT_PROACTIVE_SWITCH_THRESHOLD, DEFAULT_WEB_UI_HOST,
    DEFAULT_WEB_UI_PORT, default_max_concurrent_probes,
};
use crate::paths::default_shared_root;
pub use crate::proxy::{
    ParsedProxyEndpoint, ProxyRuntimeConfig, ProxyScheme, ProxySettings, ProxySettingsPatch,
    ProxyTestRequest, ProxyTestResult, normalize_no_proxy_entries, redact_proxy_url_for_display,
    validate_and_normalize_proxy_url, validate_proxy_credentials,
};

/// Stable identifier for a managed Antigravity account (`<short_id>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AccountId(pub String);

impl AccountId {
    /// Generates a compact URL- and filesystem-safe account identifier.
    pub fn new_short() -> Self {
        let id = Uuid::new_v4().simple().to_string();
        Self(format!("acct-{}", &id[..12]))
    }

    /// Borrows the underlying identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for AccountId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for AccountId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl AsRef<str> for AccountId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Authentication state tracked per account without ever inspecting token contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "validation_url", rename_all = "snake_case")]
pub enum AuthStatus {
    /// Account has a valid isolated login and is eligible for routing.
    Authenticated,
    /// Account needs `agy acp --login` authentication or re-authentication.
    Unauthenticated,
    /// Google returned `403 VALIDATION_REQUIRED`; holds a validated Google HTTPS verification URL.
    ValidationRequired(String),
    /// Upstream `agy` reported `SUBSCRIPTION_REQUIRED`.
    SubscriptionRequired,
}

impl AuthStatus {
    /// Returns `true` when the account is authenticated and not blocked on auth/verification.
    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated)
    }

    /// Stable database status string corresponding to this variant.
    pub fn as_db_str(&self) -> &'static str {
        match self {
            Self::Authenticated => "authenticated",
            Self::Unauthenticated => "unauthenticated",
            Self::ValidationRequired(_) => "validation_required",
            Self::SubscriptionRequired => "subscription_required",
        }
    }

    /// Optional validated HTTPS URL when in `ValidationRequired`.
    pub fn validation_url(&self) -> Option<&str> {
        match self {
            Self::ValidationRequired(url) => Some(url.as_str()),
            _ => None,
        }
    }

    /// Reconstructs `AuthStatus` from persisted SQLite columns.
    pub fn from_db(status: &str, validation_url: Option<String>) -> Result<Self, String> {
        match status {
            "authenticated" => Ok(Self::Authenticated),
            "unauthenticated" => Ok(Self::Unauthenticated),
            "validation_required" => {
                let validated = validation_url
                    .as_deref()
                    .and_then(validate_google_https_url)
                    .unwrap_or_default();
                Ok(Self::ValidationRequired(validated))
            }
            "subscription_required" => Ok(Self::SubscriptionRequired),
            other => Err(format!("unknown auth_status '{other}'")),
        }
    }
}

/// Persisted metadata for a managed backend Google Antigravity account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Short unique account ID.
    pub id: AccountId,
    /// User-assigned searchable display label.
    pub label: String,
    /// Optional user-entered email hint (never extracted from OAuth tokens).
    pub email_hint: Option<String>,
    /// Email address automatically discovered from `agy` login/runtime logs (never read from OAuth tokens).
    #[serde(default)]
    pub discovered_email: Option<String>,
    /// Optional user notes for distinguishing subscriptions.
    pub notes: Option<String>,
    /// Optional user-entered subscription tier label (e.g., `"pro"`, `"ultra"`).
    pub tier: Option<String>,
    /// Subscription tier automatically detected from upstream `agy` (`_meta.antigravity.tier`) or latest quota check.
    #[serde(default)]
    pub detected_tier: Option<String>,
    /// Ascending priority order (lower number = preferred first).
    pub priority_rank: i64,
    /// Whether the account is enabled in rotation.
    pub enabled: bool,
    /// Current authentication / verification state.
    pub auth_status: AuthStatus,
    /// Canonical isolated `GEMINI_HOME` path for this account (`<data_dir>/accounts/<id>`).
    pub gemini_home: PathBuf,
    /// Last observed upstream `agy` version used with this account.
    pub agy_version: Option<String>,
    /// Timestamp of the last auth check, if known.
    pub last_auth_check_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

impl AccountRecord {
    /// Returns the effective subscription tier (`tier` override first, otherwise `detected_tier`).
    pub fn effective_tier(&self) -> Option<&str> {
        self.tier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.detected_tier
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    /// Returns the effective account email (`discovered_email` first, otherwise `email_hint`).
    pub fn effective_email(&self) -> Option<&str> {
        self.discovered_email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.email_hint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }
}

/// Derived high-level pool health classification for UI badges and filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountHealthState {
    /// Enabled, authenticated, and not in global/all-group cooldown.
    Healthy,
    /// Enabled and authenticated, but currently experiencing cooldown(s).
    CoolingDown,
    /// Account needs `agy acp --login`.
    NeedsAuth,
    /// Account requires Google account verification via HTTPS URL.
    ValidationRequired,
    /// Account lacks an active Antigravity subscription.
    SubscriptionRequired,
    /// Manually disabled by the operator.
    Disabled,
}

/// Enriched account view served to Web UI and CLI listings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Base persisted account record.
    pub record: AccountRecord,
    /// Derived health summary.
    pub health: AccountHealthState,
    /// Cached quota buckets for this account.
    pub quota_buckets: Vec<QuotaBucketSnapshot>,
    /// Active cooldowns recorded for this account.
    pub cooldowns: Vec<CooldownRecord>,
    /// Entitled models discovered for this account.
    pub entitled_models: Vec<ModelEntitlement>,
    /// Number of currently live `account_leases` held on this account.
    pub active_session_count: usize,
}

/// Partial mutation patch applied to an existing account's metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPatch {
    /// Updated display label.
    pub label: Option<String>,
    /// Updated email hint (`Some(None)` clears it).
    pub email_hint: Option<Option<String>>,
    /// Updated notes (`Some(None)` clears it).
    pub notes: Option<Option<String>>,
    /// Updated tier (`Some(None)` clears it).
    pub tier: Option<Option<String>>,
    /// Updated enabled flag.
    pub enabled: Option<bool>,
    /// Updated priority rank.
    pub priority_rank: Option<i64>,
}

/// Metered time window kind reported by `agy usage --json`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaWindowKind {
    /// 5-hour rolling session window (`"5h"`).
    FiveHour,
    /// 7-day rolling weekly window (`"weekly"`).
    Weekly,
    /// Any future/custom window identifier emitted by `agy`.
    Other(String),
}

impl QuotaWindowKind {
    /// Parses a wire window string from `agy usage --json`.
    pub fn from_wire_str(raw: &str) -> Self {
        match raw.trim() {
            "5h" => Self::FiveHour,
            "weekly" => Self::Weekly,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Returns the wire string used by `agy usage --json`.
    pub fn as_wire_str(&self) -> &str {
        match self {
            Self::FiveHour => "5h",
            Self::Weekly => "weekly",
            Self::Other(other) => other.as_str(),
        }
    }

    /// Duration in minutes matching `t3code`'s `antigravityUsageLimits.ts`.
    pub fn window_duration_mins(&self) -> Option<u32> {
        match self {
            Self::FiveHour => Some(5 * 60),
            Self::Weekly => Some(7 * 24 * 60),
            Self::Other(_) => None,
        }
    }
}

/// Origin of a quota bucket observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSource {
    /// Observed via `agy usage --json`.
    ProactiveUsageCli,
    /// Inferred from a reactive `step_type = 17` / `refusal` turn error.
    ReactiveErrorStep,
}

/// Single metered quota bucket snapshot for an `(account, group, bucket, window)` tuple.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaBucketSnapshot {
    /// Account owning this quota observation.
    pub account_id: AccountId,
    /// Quota pool group name (e.g., `"Gemini Models"`, `"Claude and GPT models"`).
    pub group_name: String,
    /// Upstream bucket identifier (e.g., `"gemini-5h"`, `"gemini-weekly"`, `"3p-5h"`).
    pub bucket_id: String,
    /// Window kind (`5h`, `weekly`, or custom).
    pub window: QuotaWindowKind,
    /// Normalized remaining capacity in `[0.0, 1.0]`.
    pub remaining_fraction: f64,
    /// Reset timestamp; `None` for untouched epoch-0 buckets (`1970-01-01T00:00:00Z`).
    pub resets_at: Option<DateTime<Utc>>,
    /// Observation source.
    pub source: QuotaSource,
    /// Timestamp when this snapshot was observed.
    pub observed_at: DateTime<Utc>,
}

/// Scope of an active account cooldown.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum CooldownScope {
    /// Blocks all models/groups (`"*"`).
    Global,
    /// Blocks a specific quota pool group (e.g., `"Gemini Models"`).
    Group(String),
    /// Marks a specific model unentitled or locked out (`"model:<model_id>"`).
    Model(String),
}

impl CooldownScope {
    /// Encodes this scope as a deterministic SQLite `scope_key`.
    pub fn to_scope_key(&self) -> String {
        match self {
            Self::Global => "*".to_owned(),
            Self::Group(group) => format!("{COOLDOWN_GROUP_SCOPE_PREFIX}{group}"),
            Self::Model(model) => format!("{COOLDOWN_MODEL_SCOPE_PREFIX}{model}"),
        }
    }

    /// Decodes a persisted SQLite `scope_key` back into [`CooldownScope`].
    pub fn from_scope_key(key: &str) -> Self {
        if key == "*" {
            Self::Global
        } else if let Some(model) = key.strip_prefix(COOLDOWN_MODEL_SCOPE_PREFIX) {
            Self::Model(model.to_owned())
        } else if let Some(group) = key.strip_prefix(COOLDOWN_GROUP_SCOPE_PREFIX) {
            Self::Group(group.to_owned())
        } else {
            Self::Group(key.to_owned())
        }
    }
}

/// Cause recorded for a cooldown row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CooldownReason {
    /// Upstream reported `QUOTA_EXHAUSTED`.
    QuotaExhausted,
    /// Upstream reported HTTP `429` / `RESOURCE_EXHAUSTED`.
    RateLimited429,
    /// Google requested account verification (`403 VALIDATION_REQUIRED`).
    ValidationRequired,
    /// Account returned `404` before `PLANNER_RESPONSE` (`reachedModel == false`).
    UnentitledModel404,
}

/// Active or historical cooldown entry persisted in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownRecord {
    /// Affected account.
    pub account_id: AccountId,
    /// Cooldown scope.
    pub scope: CooldownScope,
    /// Trigger reason.
    pub reason: CooldownReason,
    /// Optional reset timestamp (`None` means manual clear or auth/entitlement refresh required).
    pub reset_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Choice item inside a select `SessionConfigOption`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectChoice {
    /// Value identifier sent to `session/set_config_option`.
    pub value: String,
    /// Human-readable option name.
    pub name: String,
    /// Optional option description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Forward-compatible extra fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Per-model `thought_level` config option descriptor discovered from upstream `agy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThoughtLevelOption {
    /// Config option identifier (typically `"thought_level"`).
    pub id: String,
    /// Display label.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Config category (typically `Some("thought_level")`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Default/current value reported for this model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_value: Option<String>,
    /// Available select values for this model.
    #[serde(default)]
    pub options: Vec<SelectChoice>,
    /// Forward-compatible extra fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Model entitlement and discovered `thought_level` options cached for one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEntitlement {
    /// Owning account.
    pub account_id: AccountId,
    /// Model slug ID.
    pub model_id: String,
    /// Display name reported by `agy`.
    pub display_name: String,
    /// Whether this model was the account's default selection.
    pub is_default: bool,
    /// Per-model thinking/reasoning option descriptor if supported.
    pub thought_level: Option<ThoughtLevelOption>,
    /// Optional full JSON descriptor persisted in `account_models.options_json`.
    pub raw_options_json: Option<Value>,
    /// Last discovery timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Unified model catalog entry merged across all enabled authenticated accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedModelEntry {
    /// Model slug ID.
    pub model_id: String,
    /// Best available display name across entitled accounts.
    pub display_name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Whether any account marks this model as default.
    pub is_default: bool,
    /// Merged `thought_level` option descriptor if applicable.
    pub thought_level: Option<ThoughtLevelOption>,
    /// Enabled authenticated accounts currently entitled to serve this model.
    pub entitled_accounts: Vec<AccountId>,
    /// `true` when fewer than all eligible accounts offer this model.
    pub is_exclusive: bool,
}

/// Aggregated union model catalog served to ACP clients and deferred `set_config_option` calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnionModelCatalog {
    /// Merged models ordered consistently for client pickers.
    pub models: Vec<MergedModelEntry>,
    /// Preferred default model ID if known.
    pub default_model_id: Option<String>,
    /// Timestamp when the union view was computed.
    pub cached_at: DateTime<Utc>,
}

/// User-configured override mapping a model name/glob pattern to a quota group name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelGroupOverride {
    /// Exact model ID or glob pattern (e.g., `"gemini-*"`, `"claude-opus-*"`).
    pub model_pattern: String,
    /// Target quota group name (e.g., `"Gemini Models"`, `"Claude and GPT models"`).
    pub group_name: String,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Reactive classification of a completed or errored Antigravity turn (`AntigravityTurnOutcome` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TurnOutcomeClassification {
    /// Turn completed cleanly with no fatal `step_type = 17` error.
    Completed,
    /// Account hit quota exhaustion (`QUOTA_EXHAUSTED` or `429 RESOURCE_EXHAUSTED`).
    QuotaExhausted {
        /// Inferred quota group hint if available.
        group_hint: Option<String>,
        /// Parsed reset timestamp if present in error details or Go duration string.
        reset_at: Option<DateTime<Utc>>,
    },
    /// Google requested verification (`403 VALIDATION_REQUIRED`).
    ValidationRequired {
        /// Strictly validated Google HTTPS verification URL, if present.
        validation_url: Option<String>,
    },
    /// Upstream returned HTTP `404` before any `step_type = 15` (`PLANNER_RESPONSE`) in this turn.
    UnentitledModel404,
    /// Upstream returned HTTP `404` after `step_type = 15` (`reachedModel == true`); transient only.
    TransientEdge404,
    /// Claude rejected a corrupted thinking signature (`INVALID_THINKING_SIGNATURE`).
    /// Must NEVER cool down or fail over; passed through so T3 marks thread broken.
    BrokenSessionSignature,
    /// Upstream rejected oversized or corrupted inline media (`INLINE_MEDIA_BUDGET_EXCEEDED`
    /// or `400 INVALID_ARGUMENT` / `INVALID_MEDIA`).
    /// Must NEVER cool down or fail over; passed through so T3 marks thread broken.
    BrokenSessionMedia {
        /// Human-readable diagnostic error message.
        message: String,
    },
    /// Upstream RPC returned `-32000`, `-32603 "No browser is available here"`, or `SUBSCRIPTION_REQUIRED`.
    AccountAuthFailed {
        /// `true` when `SUBSCRIPTION_REQUIRED` was detected.
        subscription_required: bool,
    },
    /// Other upstream error not indicating quota or auth failure.
    ProviderError {
        /// Human-readable error message.
        message: String,
        /// Whether the error may succeed on retry.
        retryable: bool,
    },
}

/// Reason a routing decision or account switch occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchReason {
    /// Initial selection when starting or resuming a session.
    InitialRoute,
    /// Proactive pre-turn switch because sticky account quota fell at/below threshold.
    PreTurnExhausted,
    /// Pre-turn switch because the requested model is not entitled on the sticky account.
    PreTurnModelExclusive,
    /// Reactive failover after `QUOTA_EXHAUSTED` or `429 RESOURCE_EXHAUSTED`.
    ReactiveQuotaExhausted,
    /// Reactive failover after `403 VALIDATION_REQUIRED`.
    ReactiveValidationRequired,
    /// Reactive failover after `404` prior to `PLANNER_RESPONSE`.
    ReactiveUnentitledModel404,
    /// Reactive failover after `-32000` / auth failure / `SUBSCRIPTION_REQUIRED`.
    ReactiveAccountAuthExpired,
    /// Failover after unexpected upstream process crash.
    UpstreamCrashRecovery,
}

/// Result returned by [`AccountRouter::select_account`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingDecision {
    /// Selected account record.
    pub account: AccountRecord,
    /// Reason this account was chosen or switched to.
    pub reason: SwitchReason,
    /// `true` if selected via `allow_cooled_down_for_non_prompt` fallback.
    pub fallback_cooldown: bool,
    /// Effective minimum remaining quota fraction for the requested model's group, if known.
    pub effective_remaining_fraction: Option<f64>,
}

/// Errors returned by [`AccountRouter::select_account`].
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutingError {
    /// Zero accounts are registered in the pool.
    #[error("no accounts are configured in the pool")]
    NoAccountsConfigured,
    /// Registered/enabled accounts exist, but none are authenticated.
    #[error("all enabled accounts require authentication")]
    AllAccountsUnauthenticated,
    /// Enabled authenticated accounts exist, but all are currently in cooldown.
    #[error("all eligible accounts are currently in cooldown")]
    AllAccountsCooledDown {
        /// Earliest known reset timestamp across cooled-down accounts, if any.
        earliest_reset_at: Option<DateTime<Utc>>,
    },
    /// No enabled authenticated uncooled account is entitled to serve the requested model.
    #[error("no eligible account supports model '{model_id}'")]
    NoEntitledAccount {
        /// Requested model ID.
        model_id: String,
    },
    /// Unexpected storage or internal routing error.
    #[error("internal routing error: {0}")]
    Internal(String),
}

/// Single quota bucket object matching `agy usage --json` (`antigravityUsageLimits.ts`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageBucketOutput {
    /// Upstream bucket identifier (e.g., `"gemini-weekly"`, `"gemini-5h"`, `"3p-5h"`).
    pub id: String,
    /// Human-readable bucket label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Window tag (`"5h"`, `"weekly"`, or custom).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// Remaining capacity fraction in `[0.0, 1.0]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_fraction: Option<f64>,
    /// RFC3339 reset timestamp; `"1970-01-01T00:00:00Z"` when untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_time: Option<String>,
}

/// Quota group object matching `agy usage --json` (`antigravityUsageLimits.ts`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageGroupOutput {
    /// Group name (e.g., `"Gemini Models"`, `"Claude and GPT models"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional descriptive note (e.g., managed/enterprise admin quota message).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<Value>,
    /// Buckets belonging to this quota group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buckets: Option<Vec<UsageBucketOutput>>,
}

/// `command.data` payload matching `agy usage --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageDataOutput {
    /// Metered quota groups.
    #[serde(default)]
    pub groups: Vec<UsageGroupOutput>,
    /// Forward-compatible upstream fields (e.g. `tier`, `plan`).
    #[serde(flatten, default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

/// `command` object matching `agy usage --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageCommandOutput {
    /// Command identifier; must equal `"usage"` for `antigravityUsageLimits.ts`.
    pub name: String,
    /// Usage data payload.
    pub data: UsageDataOutput,
}

/// Top-level JSON stdout format emitted by `agy usage --json` and `agy-acp-proxy usage --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageCliOutput {
    /// Empty string in `agy usage --json`.
    #[serde(default)]
    pub conversation_id: String,
    /// `"SUCCESS"` when valid.
    pub status: String,
    /// Empty string in `agy usage --json`.
    #[serde(default)]
    pub response: String,
    /// Command envelope.
    pub command: UsageCommandOutput,
    /// Forward-compatible top-level upstream fields (e.g. `tier`, `plan`).
    #[serde(flatten, default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

/// Daemon/CLI pool-aggregated usage response wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolUsageOutput {
    /// `true` when upstream `agy` supports proactive `usage --json` (`>= 1.5.22`).
    pub supported: bool,
    /// `true` when at least one enabled account is authenticated.
    pub signed_in: bool,
    /// Diagnostic reason if `supported` or `signed_in` is false.
    pub unsupported_reason: Option<String>,
    /// Number of enabled authenticated accounts included in the aggregation.
    pub accounts_included: usize,
    /// Timestamp when pool usage was aggregated.
    pub computed_at: DateTime<Utc>,
    /// Valid `agy usage --json` payload ready for `stdout` when available.
    pub cli_output: Option<UsageCliOutput>,
}

/// Cache key validating a stored upstream `InitializeResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedBinaryKey {
    /// Canonical `dunce` path to the upstream `agy` executable.
    pub path: PathBuf,
    /// Executable file size in bytes.
    pub size_bytes: u64,
    /// Last modified timestamp in Unix milliseconds.
    pub modified_unix_ms: i64,
    /// Reported `agy --version` string if known.
    pub agy_version: Option<String>,
}

fn default_web_ui_host() -> String {
    DEFAULT_WEB_UI_HOST.to_owned()
}

/// Bind strategy for the embedded Web UI HTTP/SSE listener.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebUiBindMode {
    /// Loopback only (`127.0.0.1`). Default and safest mode.
    #[default]
    Loopback,
    /// Bind to the detected Tailscale/Tailnet IPv4 interface (plus `127.0.0.1` loopback);
    /// returns an error if Tailscale is not detected.
    Tailscale,
    /// Automatically bind to Tailscale/Tailnet (plus `127.0.0.1`) when detected, otherwise fall
    /// back to `127.0.0.1` loopback only.
    Auto,
    /// Bind to all IPv4 interfaces (`0.0.0.0`).
    AllInterfaces,
    /// Bind to an explicit IPv4 or IPv6 address (e.g., `100.64.1.2`, `192.168.1.50`, `::1`, `::`).
    Explicit(IpAddr),
}

impl WebUiBindMode {
    /// Parses a user-supplied host/bind specifier (`127.0.0.1`, `localhost`, `tailscale`,
    /// `tailnet`, `auto`, `0.0.0.0`, `all`, or an IPv4/IPv6 literal).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(
                "web UI bind host cannot be empty (use 127.0.0.1, tailscale, auto, 0.0.0.0, or an IP address)"
                    .to_owned(),
            );
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "127.0.0.1" | "localhost" | "loopback" => return Ok(Self::Loopback),
            "tailscale" | "tailnet" => return Ok(Self::Tailscale),
            "auto" => return Ok(Self::Auto),
            "0.0.0.0" | "all" | "any" => return Ok(Self::AllInterfaces),
            _ => {}
        }

        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        match unbracketed.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if ip == Ipv4Addr::LOCALHOST => Ok(Self::Loopback),
            Ok(IpAddr::V4(ip)) if ip == Ipv4Addr::UNSPECIFIED => Ok(Self::AllInterfaces),
            Ok(ip) => Ok(Self::Explicit(ip)),
            Err(_) => Err(format!(
                "invalid web UI bind host '{trimmed}'; expected 127.0.0.1, tailscale, auto, 0.0.0.0, or a valid IPv4/IPv6 address"
            )),
        }
    }

    /// Returns the canonical string form persisted in `DaemonSettings.web_ui_host` and CLI flags.
    pub fn as_canonical_str(&self) -> String {
        match self {
            Self::Loopback => DEFAULT_WEB_UI_HOST.to_owned(),
            Self::Tailscale => "tailscale".to_owned(),
            Self::Auto => "auto".to_owned(),
            Self::AllInterfaces => "0.0.0.0".to_owned(),
            Self::Explicit(ip) => ip.to_string(),
        }
    }
}

impl fmt::Display for WebUiBindMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_canonical_str())
    }
}

impl FromStr for WebUiBindMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Persistent daemon configuration stored in SQLite `daemon_settings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonSettings {
    /// Optional explicit path to the real unmodified `agy` executable.
    pub agy_binary_path: Option<PathBuf>,
    /// Static canonical root holding shared `conversations/`, `brain/`, `annotations/`, `implicit/`.
    pub canonical_shared_root: PathBuf,
    /// Separate T3 Drop-In profile directory (`<t3_state>/providers/antigravity/<64-hex>`), if enabled.
    pub t3_profile_dir: Option<PathBuf>,
    /// Preferred Web UI bind host (`127.0.0.1`, `tailscale`, `auto`, `0.0.0.0`, or an IP address).
    #[serde(default = "default_web_ui_host")]
    pub web_ui_host: String,
    /// Preferred Web UI port (default `4242`).
    pub web_ui_port: u16,
    /// Bounded worker pool concurrency for `agy usage --json`.
    pub max_concurrent_probes: usize,
    /// Soft burst concurrency cap per account before spilling to next priority rank (`0` disables cap).
    pub max_concurrent_sessions_per_account: usize,
    /// Proactive switch threshold (`0.0` switches only when exhausted).
    pub proactive_switch_threshold: f64,
    /// Idle eviction timeout (seconds) for unused upstream `agy acp` processes.
    pub idle_evict_secs: u64,
    /// Maximum failover hops per turn.
    pub max_failovers_per_turn: usize,
    /// Number of top-priority eligible accounts refreshed in the hot tier.
    pub hot_tier_size: usize,
    /// Cached upstream `InitializeResponse` JSON used for zero-account/instant `initialize`.
    pub cached_initialize_json: Option<Value>,
    /// Cache validity key for `cached_initialize_json`.
    pub cached_initialize_key: Option<CachedBinaryKey>,
    /// Optional custom model slugs preserved across catalog merges.
    #[serde(default)]
    pub custom_models: Vec<String>,
    /// Redacted application-wide network proxy settings (never contains plaintext password).
    #[serde(default)]
    pub proxy: ProxySettings,
}

impl DaemonSettings {
    /// Constructs default settings anchored under `data_dir`.
    pub fn with_defaults(data_dir: &std::path::Path) -> Self {
        Self {
            agy_binary_path: None,
            canonical_shared_root: default_shared_root(data_dir),
            t3_profile_dir: None,
            web_ui_host: default_web_ui_host(),
            web_ui_port: DEFAULT_WEB_UI_PORT,
            max_concurrent_probes: default_max_concurrent_probes(),
            max_concurrent_sessions_per_account: DEFAULT_MAX_CONCURRENT_SESSIONS_PER_ACCOUNT,
            proactive_switch_threshold: DEFAULT_PROACTIVE_SWITCH_THRESHOLD,
            idle_evict_secs: DEFAULT_IDLE_EVICT_SECS,
            max_failovers_per_turn: DEFAULT_MAX_FAILOVERS_PER_TURN,
            hot_tier_size: DEFAULT_HOT_TIER_SIZE,
            cached_initialize_json: None,
            cached_initialize_key: None,
            custom_models: Vec::new(),
            proxy: ProxySettings::default(),
        }
    }
}

/// Partial settings update submitted via Web UI, CLI `config set`, or `install-shim`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DaemonSettingsPatch {
    /// Update explicit `agy` binary path (`Some(None)` resets to auto-discovery).
    pub agy_binary_path: Option<Option<PathBuf>>,
    /// Update static `canonical_shared_root`.
    pub canonical_shared_root: Option<PathBuf>,
    /// Update `t3_profile_dir` (`Some(None)` detaches Drop-In profile mode).
    pub t3_profile_dir: Option<Option<PathBuf>>,
    /// Update preferred Web UI bind host (`127.0.0.1`, `tailscale`, `auto`, `0.0.0.0`, or an IP).
    #[serde(default)]
    pub web_ui_host: Option<String>,
    /// Update preferred Web UI port.
    pub web_ui_port: Option<u16>,
    /// Update bounded background quota probe concurrency.
    pub max_concurrent_probes: Option<usize>,
    /// Update soft per-account active session cap (`0` disables cap).
    pub max_concurrent_sessions_per_account: Option<usize>,
    /// Update proactive quota switch threshold.
    pub proactive_switch_threshold: Option<f64>,
    /// Update upstream idle eviction timeout in seconds.
    pub idle_evict_secs: Option<u64>,
    /// Update max failover attempts per turn.
    pub max_failovers_per_turn: Option<usize>,
    /// Update hot-tier account count.
    pub hot_tier_size: Option<usize>,
    /// Update custom model slugs.
    pub custom_models: Option<Vec<String>>,
    /// Partial update to application-wide network proxy settings.
    #[serde(default)]
    pub proxy: Option<ProxySettingsPatch>,
}

/// Lifecycle phase of an interactive Web UI / daemon `--login` OAuth flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginFlowPhase {
    /// Spawning `agy acp --login` and awaiting the Google authorization URL on stdout.
    Starting,
    /// Google authorization URL is ready; awaiting user authorization code or callback URL.
    AwaitingCode,
    /// Submitted code/callback to `agy` stdin; awaiting exit status 0.
    Completing,
    /// Account authenticated and committed to pool.
    Succeeded,
    /// Login process exited with an error or timed out.
    Failed,
    /// Flow cancelled by user or timed out before completion.
    Cancelled,
}

/// Flow-scoped state returned by `POST /api/accounts/login/start` and `GET /api/accounts/login/:flow_id`.
///
/// Security invariant: `authorization_url` is returned ONLY on owner/flow-scoped calls and MUST
/// NEVER be broadcast over global SSE (`UiEvent`). Custom `Debug` redacts `authorization_url`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginFlowState {
    /// Unique flow identifier.
    pub flow_id: String,
    /// Target account ID (populated immediately for `refresh_auth`, or upon completion for new accounts).
    pub account_id: Option<AccountId>,
    /// User-entered account label.
    pub label: String,
    /// Current lifecycle phase.
    pub phase: LoginFlowPhase,
    /// Validated Google OAuth URL (`https://accounts.google.com/o/oauth2/auth?...`).
    pub authorization_url: Option<String>,
    /// Safe diagnostic message on failure (never containing secrets or tokens).
    pub error: Option<String>,
    /// `true` when refreshing an existing account's auth in place.
    pub is_refresh: bool,
    /// Flow creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for LoginFlowState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_authorization_url = self.authorization_url.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("LoginFlowState")
            .field("flow_id", &self.flow_id)
            .field("account_id", &self.account_id)
            .field("label", &self.label)
            .field("phase", &self.phase)
            .field("authorization_url", &redacted_authorization_url)
            .field("error", &self.error)
            .field("is_refresh", &self.is_refresh)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Request payload to onboard a new account via `agy acp --login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartLoginRequest {
    /// Required display label for the account.
    pub label: String,
    /// Optional user-entered email hint.
    pub email_hint: Option<String>,
    /// Optional user notes.
    pub notes: Option<String>,
    /// Optional tier tag (e.g., `"pro"`, `"ultra"`).
    pub tier: Option<String>,
}

/// Status level for an individual `doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    /// Check passed with no issues.
    Pass,
    /// Non-fatal issue or advisory warning.
    Warn,
    /// Fatal configuration, permission, or runtime issue.
    Fail,
}

/// Single diagnostic entry in a [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Machine-friendly check identifier.
    pub name: String,
    /// Result severity.
    pub status: DoctorCheckStatus,
    /// Human-readable explanation and remediation hint.
    pub message: String,
    /// `true` if `doctor --fix` / `repair_links` repaired this item automatically.
    pub repaired: bool,
}

/// Complete system health report produced by `doctor` and `GET /api/doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Worst status across all individual checks.
    pub overall_status: DoctorCheckStatus,
    /// Ordered list of diagnostic checks.
    pub checks: Vec<DoctorCheck>,
    /// Resolved real upstream `agy` executable path, if found.
    pub agy_binary: Option<PathBuf>,
    /// Upstream `agy --version`, if detected.
    pub agy_version: Option<String>,
    /// Whether proactive `agy usage --json` is supported (`>= 1.5.22`).
    pub proactive_usage_supported: bool,
    /// Active resolved `<data_dir>`.
    pub data_dir: PathBuf,
    /// Active `canonical_shared_root`.
    pub canonical_shared_root: PathBuf,
    /// Configured `t3_profile_dir`, if set.
    pub t3_profile_dir: Option<PathBuf>,
}

/// Summary of an active or recently persisted ACP session tracked by the daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveSessionSummary {
    /// Native 1:1 UUID v4 `sessionId`.
    pub session_id: String,
    /// Account currently assigned to this session.
    pub active_account_id: AccountId,
    /// Session working directory.
    pub cwd: PathBuf,
    /// Selected model ID.
    pub selected_model: Option<String>,
    /// Selected permission/runtime mode ID.
    pub selected_mode: Option<String>,
    /// Additional workspace directories.
    pub additional_directories: Vec<PathBuf>,
    /// Preserved `_meta` object from `session/new` / `session/resume`.
    pub session_meta: Option<Value>,
    /// Live upstream child PID if a `proxy-session` currently holds the session lock.
    pub upstream_pid: Option<u32>,
    /// Whether an in-memory `session_lock` is currently held by a live `proxy-session`.
    pub has_live_lock: bool,
    /// Last turn completion/start timestamp.
    pub last_turn_at: Option<DateTime<Utc>>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Audit log row recording an account switch or failover event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverEventRecord {
    /// Auto-incrementing SQLite row ID.
    pub id: i64,
    /// Session UUID v4.
    pub session_id: String,
    /// Previous account ID if switching from an existing account.
    pub from_account_id: Option<AccountId>,
    /// Target account ID switched to.
    pub to_account_id: AccountId,
    /// Requested model ID at the time of switch, if any.
    pub model_id: Option<String>,
    /// Reason for switching.
    pub reason: SwitchReason,
    /// Safe diagnostic detail (never containing OAuth tokens or raw secrets).
    pub detail: Option<String>,
    /// Timestamp when the failover occurred.
    pub created_at: DateTime<Utc>,
}

/// Health status of a single shared or user-config symlink / NTFS junction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkHealthStatus {
    /// Link exists and resolves to the expected target.
    Healthy,
    /// Link exists as a symlink/junction, but its target is missing or unreadable.
    Broken,
    /// Link path does not exist.
    Missing,
    /// Path exists as a plain file/directory rather than a link (or managed copy).
    NotALink,
    /// Link resolves to a different directory than expected.
    WrongTarget,
}

/// Non-secret link inspection entry for an isolated account home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLinkEntry {
    /// Relative path beneath `<account_home>` (e.g., `"antigravity-acp/conversations"`).
    pub relative_path: String,
    /// Expected target path.
    pub expected_target: PathBuf,
    /// Actual resolved target path, if readable.
    pub actual_target: Option<PathBuf>,
    /// Observed link health.
    pub status: LinkHealthStatus,
}

/// Non-secret filesystem inspection metadata for `GET /api/accounts/:id/home`.
///
/// Strictly reports presence booleans, paths, and link health — never token contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountHomeInspection {
    /// Account identifier.
    pub account_id: AccountId,
    /// Isolated `GEMINI_HOME` path.
    pub gemini_home: PathBuf,
    /// Whether `antigravity-acp/settings.json` exists.
    pub settings_present: bool,
    /// Whether `antigravity-acp/antigravity-oauth-token` exists.
    pub token_present: bool,
    /// Whether `antigravity-acp/acp_token.json` exists.
    pub acp_token_present: bool,
    /// Whether stale token artifact exists in `usage-home` (should normally be `false`).
    pub usage_home_token_present: bool,
    /// Health status of shared and user-config links.
    pub links: Vec<AccountLinkEntry>,
}

/// Pool-level summary for one quota group (`Gemini Models`, `Claude and GPT models`, etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolGroupQuotaSummary {
    /// Quota group name.
    pub group_name: String,
    /// Mean remaining capacity across included accounts for each window (`5h`, `weekly`, ...).
    pub windows: Vec<QuotaBucketSnapshot>,
    /// Pool-wide minimum remaining fraction across windows.
    pub min_remaining_fraction: f64,
    /// Earliest non-epoch future reset timestamp among cooled/depleted accounts.
    pub earliest_reset_at: Option<DateTime<Utc>>,
    /// Count of accounts currently exhausted or in cooldown for this group.
    pub exhausted_accounts: usize,
    /// Total enabled authenticated accounts included in this summary.
    pub total_accounts: usize,
}

/// High-level pool health snapshot rendered in the Web UI header and `daemon status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolOverview {
    /// Total registered accounts.
    pub total_accounts: usize,
    /// Healthy, enabled, authenticated accounts available immediately.
    pub healthy_accounts: usize,
    /// Accounts currently in quota/rate-limit cooldown.
    pub cooling_down_accounts: usize,
    /// Accounts in `Unauthenticated` state.
    pub needs_auth_accounts: usize,
    /// Accounts in `ValidationRequired` state.
    pub validation_required_accounts: usize,
    /// Accounts in `SubscriptionRequired` state.
    pub subscription_required_accounts: usize,
    /// Accounts disabled by the user.
    pub disabled_accounts: usize,
    /// Number of currently active `account_leases` / sessions.
    pub active_session_count: usize,
    /// Discovered upstream `agy` executable path.
    pub agy_binary: Option<PathBuf>,
    /// Discovered upstream `agy --version` string.
    pub agy_version: Option<String>,
    /// Whether proactive `agy usage --json` is supported (`>= 1.5.22`).
    pub proactive_usage_supported: bool,
    /// Earliest future cooldown recovery timestamp across the pool, if any.
    pub next_recovery_at: Option<DateTime<Utc>>,
    /// Per-group pool summaries.
    pub group_summaries: Vec<PoolGroupQuotaSummary>,
    /// Loopback base URL of the embedded Web UI (without `#token=`).
    pub web_ui_url: Option<String>,
    /// Redacted application-wide network proxy settings.
    #[serde(default)]
    pub proxy: ProxySettings,
}

/// Non-secret events streamed over `GET /api/events` (SSE).
///
/// Security invariant: NEVER include `authorization_url`, OAuth `state`, or token strings in `UiEvent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum UiEvent {
    /// Pool overview metrics changed.
    OverviewUpdated(PoolOverview),
    /// An account's metadata, auth state, cooldowns, or quota changed.
    AccountUpdated {
        /// Affected account ID.
        account_id: AccountId,
    },
    /// An account was removed from the pool.
    AccountDeleted {
        /// Removed account ID.
        account_id: AccountId,
    },
    /// Quota refresh completed for one account or the entire pool.
    QuotaRefreshed {
        /// Specific account ID, or `None` for a pool-wide refresh.
        account_id: Option<AccountId>,
    },
    /// Non-secret login flow phase transition (fetch `GET /api/accounts/login/:flow_id` for URL).
    LoginFlowUpdated {
        /// Flow identifier.
        flow_id: String,
        /// Current flow phase.
        phase: LoginFlowPhase,
        /// Target account ID if bound.
        account_id: Option<AccountId>,
        /// Optional safe error message.
        error: Option<String>,
    },
    /// Active session state updated.
    SessionUpdated {
        /// Native session UUID v4.
        session_id: String,
    },
    /// A session failover event was recorded.
    FailoverRecorded(FailoverEventRecord),
    /// Daemon settings or model-group overrides changed.
    SettingsUpdated,
    /// Doctor check completed.
    DoctorCompleted,
}

/// Request payload to run a live single-turn diagnostic test against one specific account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTestRequest {
    /// Optional target model ID to test (`None` tests the account's default model).
    #[serde(default)]
    pub model_id: Option<String>,
    /// Prompt text sent to the account in an isolated disposable session.
    pub prompt: String,
}

/// Result returned by running a live diagnostic test prompt against one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTestResult {
    /// Account identifier tested.
    pub account_id: AccountId,
    /// Model ID explicitly requested by the user, if any.
    pub requested_model: Option<String>,
    /// Actual upstream model ID active on the session when the prompt ran.
    pub effective_model: Option<String>,
    /// `true` when the upstream turn completed cleanly with `Completed`.
    pub ok: bool,
    /// Assistant reply text accumulated from `agent_message_chunk` / `agent_message` updates.
    pub response_text: String,
    /// Diagnostic failure detail when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Upstream `stopReason`, if a prompt turn returned one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// Classified error/turn outcome when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<TurnOutcomeClassification>,
    /// Validated Google verification URL if the account hit `VALIDATION_REQUIRED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_url: Option<String>,
    /// End-to-end diagnostic latency in milliseconds (spawn + init + auth + new session + prompt).
    pub total_latency_ms: u64,
    /// Latency in milliseconds from sending `session/prompt` to turn completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_latency_ms: Option<u64>,
    /// UTC timestamp when the diagnostic completed.
    pub completed_at: DateTime<Utc>,
}

/// Errors returned by [`crate::traits::ControlPlane`] implementations.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlError {
    /// Referenced account, session, or login flow does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// Invalid request parameter or unsafe URL/path input.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Conflicting operation state (e.g., duplicate account label or flow already finished).
    #[error("conflict: {0}")]
    Conflict(String),
    /// Account still holds active session lease(s) and `force_drain` was not confirmed.
    #[error("account '{account_id}' has {active_sessions} active session lease(s)")]
    ActiveLeaseConflict {
        /// Account holding active leases.
        account_id: AccountId,
        /// Number of live active session leases.
        active_sessions: usize,
    },
    /// Precondition failed (e.g., upstream `agy` binary missing or incompatible).
    #[error("precondition failed: {0}")]
    PreconditionFailed(String),
    /// Operation timed out.
    #[error("timed out: {0}")]
    Timeout(String),
    /// Unexpected internal error.
    #[error("internal error: {0}")]
    Internal(String),
}

const MAX_VERIFICATION_URL_BYTES: usize = 4_096;
const MAX_AUTHORIZATION_URL_BYTES: usize = 16_384;
const MAX_OAUTH_STATE_CHARS: usize = 512;
const MAX_OAUTH_RAW_CODE_LEN: usize = 2_048;

/// Safe, secret-redacting validation error for Google OAuth and verification URLs/inputs.
///
/// Security invariant: error variants and messages NEVER echo raw input URLs, OAuth codes, or `state`.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainValidationError {
    /// Input was empty or exceeded its maximum allowed byte/character length.
    #[error("invalid length for Google OAuth URL or submission input")]
    InvalidLength,
    /// Input contained forbidden whitespace or control characters.
    #[error("forbidden whitespace or control character in Google OAuth URL or submission input")]
    ForbiddenWhitespaceOrControl,
    /// Input could not be parsed as a valid URL.
    #[error("malformed Google OAuth URL or callback URL")]
    MalformedUrl,
    /// URL scheme, host, port, path, userinfo, or fragment did not match the strict Google allowlist.
    #[error("Google OAuth URL origin, path, port, or fragment is not allowed")]
    DisallowedOriginOrPath,
    /// Query parameters (`redirect_uri`, `response_type`, `state`, or `code`) failed strict validation.
    #[error("Google OAuth URL query parameters failed validation")]
    InvalidQueryParameters,
    /// Callback `redirect_uri` or `state` did not match the pending login flow.
    #[error("OAuth callback did not match the active login flow")]
    FlowMismatch,
    /// Raw authorization code or callback URL format was rejected.
    #[error("invalid Google OAuth authorization code or callback URL")]
    InvalidSubmissionFormat,
}

impl From<DomainValidationError> for ControlError {
    fn from(value: DomainValidationError) -> Self {
        Self::InvalidInput(value.to_string())
    }
}

/// OAuth authorization flow mode emitted by `agy acp --login` or native ACP auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationUrlKind {
    /// Manual code copy/paste flow (`/o/oauth2/auth` -> `https://antigravity.google/oauth-callback`).
    Code,
    /// Localhost loopback callback flow (`/o/oauth2/v2/auth` -> `http://127.0.0.1:<port>/`).
    Loopback,
}

/// Validated Google OAuth authorization URL and extracted flow parameters (`redirect_uri`, `state`).
///
/// Custom `Debug` redacts `authorization_url` and `state` to prevent secret leakage into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedGoogleOAuthUrl {
    /// Exact validated Google authorization URL (preserved without re-serialization).
    pub authorization_url: String,
    /// Validated `redirect_uri` extracted from the query string.
    pub redirect_uri: String,
    /// Validated `state` token extracted from the query string.
    pub state: String,
}

impl fmt::Debug for ParsedGoogleOAuthUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedGoogleOAuthUrl")
            .field("authorization_url", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("state", &"[REDACTED]")
            .finish()
    }
}

fn is_js_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

fn is_disallowed_url_char(ch: char) -> bool {
    is_js_whitespace(ch) || ch.is_control()
}

fn trim_js_whitespace(raw: &str) -> &str {
    raw.trim_matches(is_js_whitespace)
}

fn parse_loopback_redirect_uri(uri: &str) -> Option<u16> {
    let rest = uri.strip_prefix("http://127.0.0.1:")?;
    let port_str = rest.strip_suffix('/')?;
    if !(1..=5).contains(&port_str.len())
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port < 1_024 {
        return None;
    }
    let parsed = Url::parse(uri).ok()?;
    if parsed.scheme() != "http"
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.port() != Some(port)
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    Some(port)
}

fn is_valid_raw_oauth_code(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && trimmed.len() <= MAX_OAUTH_RAW_CODE_LEN
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'~' | b'-'))
}

/// Strictly validates a Google account verification URL (`GoogleAccountVerificationUrl` parity).
///
/// Trims whitespace, enforces `1..=4_096` bytes, forbids whitespace (`\s`), control characters
/// (`\p{Cc}`), `\`, `#`, userinfo, and non-default ports, and requires
/// `https://accounts.google.com/signin/continue?...` or
/// `https://accounts.google.com/v3/signin/continue?...` with a non-empty query string.
/// Returns the exact trimmed URL string without re-serializing.
pub fn validate_google_https_url(raw: &str) -> Option<String> {
    let trimmed = trim_js_whitespace(raw);
    if trimmed.is_empty() || trimmed.len() > MAX_VERIFICATION_URL_BYTES {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| is_disallowed_url_char(ch) || ch == '\\' || ch == '#')
    {
        return None;
    }
    let query = trimmed
        .strip_prefix("https://accounts.google.com/signin/continue?")
        .or_else(|| trimmed.strip_prefix("https://accounts.google.com/v3/signin/continue?"))?;
    if query.is_empty() {
        return None;
    }

    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("accounts.google.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "/signin/continue" | "/v3/signin/continue")
        || parsed.query().is_none_or(str::is_empty)
    {
        return None;
    }

    Some(trimmed.to_owned())
}

/// Strictly parses and validates a Google OAuth authorization URL (`parseAntigravityAuthorizationUrl` parity).
///
/// Enforces exact `https://accounts.google.com` origin, empty userinfo/port/fragment, zero
/// whitespace/control chars on `raw`, `<= 16_384` bytes, unique `response_type=code`, unique
/// non-empty `1..=512`-char `state` without decoded whitespace/control chars, and mode-specific
/// path + `redirect_uri` checks (`Code` vs `Loopback`). Preserves the exact validated string.
pub fn parse_google_oauth_authorization_url(
    raw: &str,
    kind: AuthorizationUrlKind,
) -> Result<ParsedGoogleOAuthUrl, DomainValidationError> {
    if raw.is_empty() || raw.len() > MAX_AUTHORIZATION_URL_BYTES {
        return Err(DomainValidationError::InvalidLength);
    }
    if raw.chars().any(is_disallowed_url_char) {
        return Err(DomainValidationError::ForbiddenWhitespaceOrControl);
    }
    if raw.contains('#') {
        return Err(DomainValidationError::DisallowedOriginOrPath);
    }

    let parsed = Url::parse(raw).map_err(|_| DomainValidationError::MalformedUrl)?;
    let expected_path = match kind {
        AuthorizationUrlKind::Code => "/o/oauth2/auth",
        AuthorizationUrlKind::Loopback => "/o/oauth2/v2/auth",
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("accounts.google.com")
        || parsed.port().is_some()
        || parsed.path() != expected_path
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(DomainValidationError::DisallowedOriginOrPath);
    }

    let mut state_count = 0usize;
    let mut state_val: Option<String> = None;
    let mut redirect_count = 0usize;
    let mut redirect_val: Option<String> = None;
    let mut response_type_count = 0usize;
    let mut response_type_val: Option<String> = None;

    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "state" => {
                state_count += 1;
                state_val = Some(value.into_owned());
            }
            "redirect_uri" => {
                redirect_count += 1;
                redirect_val = Some(value.into_owned());
            }
            "response_type" => {
                response_type_count += 1;
                response_type_val = Some(value.into_owned());
            }
            _ => {}
        }
    }

    if state_count != 1
        || redirect_count != 1
        || response_type_count != 1
        || response_type_val.as_deref() != Some("code")
    {
        return Err(DomainValidationError::InvalidQueryParameters);
    }

    let state = state_val.ok_or(DomainValidationError::InvalidQueryParameters)?;
    let state_chars = state.chars().count();
    if state_chars == 0
        || state_chars > MAX_OAUTH_STATE_CHARS
        || state.chars().any(is_disallowed_url_char)
    {
        return Err(DomainValidationError::InvalidQueryParameters);
    }

    let redirect_uri = redirect_val.ok_or(DomainValidationError::InvalidQueryParameters)?;
    let redirect_valid = match kind {
        AuthorizationUrlKind::Code => redirect_uri == ANTIGRAVITY_OAUTH_CALLBACK_URI,
        AuthorizationUrlKind::Loopback => parse_loopback_redirect_uri(&redirect_uri).is_some(),
    };
    if !redirect_valid {
        return Err(DomainValidationError::InvalidQueryParameters);
    }

    Ok(ParsedGoogleOAuthUrl {
        authorization_url: raw.to_owned(),
        redirect_uri,
        state,
    })
}

/// Strictly validates the Google OAuth authorization URL printed by `agy acp --login` (`Code` mode).
pub fn validate_google_oauth_authorization_url(raw: &str) -> Result<String, DomainValidationError> {
    parse_google_oauth_authorization_url(raw, AuthorizationUrlKind::Code)
        .map(|parsed| parsed.authorization_url)
}

fn validate_oauth_submission_impl(
    pending: Option<&ParsedGoogleOAuthUrl>,
    raw: &str,
) -> Result<String, DomainValidationError> {
    let trimmed = trim_js_whitespace(raw);
    if trimmed.is_empty() {
        return Err(DomainValidationError::InvalidLength);
    }
    if is_valid_raw_oauth_code(trimmed) {
        return Ok(trimmed.to_owned());
    }
    if trimmed.len() > MAX_AUTHORIZATION_URL_BYTES {
        return Err(DomainValidationError::InvalidLength);
    }
    if trimmed.chars().any(is_disallowed_url_char) {
        return Err(DomainValidationError::ForbiddenWhitespaceOrControl);
    }

    let parsed = Url::parse(trimmed).map_err(|_| DomainValidationError::InvalidSubmissionFormat)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainValidationError::DisallowedOriginOrPath);
    }

    let origin_and_path = format!("{}{}", parsed.origin().ascii_serialization(), parsed.path());
    let origin_allowed = origin_and_path == ANTIGRAVITY_OAUTH_CALLBACK_URI
        || parse_loopback_redirect_uri(&origin_and_path).is_some();
    if !origin_allowed {
        return Err(DomainValidationError::DisallowedOriginOrPath);
    }
    if let Some(flow) = pending
        && origin_and_path != flow.redirect_uri
    {
        return Err(DomainValidationError::FlowMismatch);
    }

    let mut code_count = 0usize;
    let mut code_val: Option<String> = None;
    let mut state_count = 0usize;
    let mut state_val: Option<String> = None;

    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "code" => {
                code_count += 1;
                code_val = Some(value.into_owned());
            }
            "state" => {
                state_count += 1;
                state_val = Some(value.into_owned());
            }
            _ => {}
        }
    }

    if code_count != 1 || state_count != 1 {
        return Err(DomainValidationError::InvalidQueryParameters);
    }
    if code_val.is_none_or(|c| c.is_empty()) {
        return Err(DomainValidationError::InvalidQueryParameters);
    }
    let state = state_val
        .filter(|s| !s.is_empty())
        .ok_or(DomainValidationError::InvalidQueryParameters)?;

    if let Some(flow) = pending
        && state != flow.state
    {
        return Err(DomainValidationError::FlowMismatch);
    }

    Ok(trimmed.to_owned())
}

/// Validates user-submitted OAuth authorization codes or callback URLs before writing to `agy` stdin.
///
/// Accepts ONLY a raw authorization code (`^[A-Za-z0-9_./~-]{1,2048}$`) or a trusted Antigravity
/// callback URL (`https://antigravity.google/oauth-callback` or `http://127.0.0.1:<1024..=65535>/`)
/// with unique non-empty `code` and `state` query parameters and zero whitespace/control characters.
pub fn validate_oauth_submission_input(raw: &str) -> Result<String, ControlError> {
    validate_oauth_submission_impl(None, raw).map_err(ControlError::from)
}

/// Validates a user-submitted OAuth authorization code or callback URL against a pending login flow.
///
/// Matches `t3code`'s `antigravityLoginResponse`: raw codes pass as trimmed strings, while callback
/// URLs must additionally match `pending.redirect_uri` and `pending.state`.
pub fn validate_oauth_submission_for_flow(
    pending: &ParsedGoogleOAuthUrl,
    raw: &str,
) -> Result<String, DomainValidationError> {
    validate_oauth_submission_impl(Some(pending), raw)
}
