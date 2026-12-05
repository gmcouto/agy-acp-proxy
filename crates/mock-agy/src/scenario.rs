//! Scripted scenario configuration for `mock-agy`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::non_empty_env;

/// Default simulated `agy` version string.
pub const DEFAULT_MOCK_VERSION: &str = "1.5.22";

/// ACP wire generation simulated by `mock-agy acp`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationMode {
    /// ACP Generation 1 (`agentInfo`, synchronous `session/prompt`, `authenticate`, `session/load`).
    #[default]
    #[serde(alias = "gen_1")]
    Gen1,
    /// ACP Generation 2 (`info`, `configId`/`methodId`, immediate `{}` + async `state_update`).
    #[serde(alias = "gen_2")]
    Gen2,
}

/// Configurable authentication failure modes for ACP RPCs.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum AuthErrorConfig {
    /// Named preset: `"-32000"`, `"-32603_no_browser"`, `"SUBSCRIPTION_REQUIRED"`.
    Preset(String),
    /// Explicit JSON-RPC error payload.
    Custom {
        /// JSON-RPC error code.
        code: i64,
        /// JSON-RPC error message.
        message: String,
        /// Optional JSON-RPC error data.
        #[serde(default)]
        data: Option<Value>,
        /// Optional method filter (`"all"`, `"authenticate"`, `"session_new"`, `"prompt"`).
        #[serde(default)]
        on: Option<String>,
    },
}

impl AuthErrorConfig {
    /// Resolves `(code, message, data)` if this error applies to the given RPC method.
    pub fn resolve_for_method(&self, method: &str) -> Option<(i64, String, Option<Value>)> {
        match self {
            Self::Preset(preset) => Some(resolve_auth_preset(preset)),
            Self::Custom {
                code,
                message,
                data,
                on,
            } => {
                if let Some(target) = on.as_deref()
                    && target != "all"
                    && !method_matches_target(method, target)
                {
                    return None;
                }
                Some((*code, message.clone(), data.clone()))
            }
        }
    }
}

fn method_matches_target(method: &str, target: &str) -> bool {
    match target {
        "authenticate" => matches!(method, "authenticate" | "auth/login"),
        "session_new" => method == "session/new",
        "prompt" => method == "session/prompt",
        other => method == other,
    }
}

fn resolve_auth_preset(preset: &str) -> (i64, String, Option<Value>) {
    match preset {
        "-32603_no_browser" | "no_browser" => (
            -32603,
            "No browser is available here (no graphical display)".to_owned(),
            None,
        ),
        "SUBSCRIPTION_REQUIRED" | "subscription_required" => (
            -32000,
            "SUBSCRIPTION_REQUIRED: An active Google Antigravity subscription is required."
                .to_owned(),
            None,
        ),
        _ => (-32000, "Authentication required".to_owned(), None),
    }
}

/// Scripted behavior for `agy acp --login`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LoginScenarioConfig {
    /// Optional custom OAuth URL printed to stdout.
    pub auth_url: Option<String>,
    /// Optional simulated authenticated Google email written to mock login logs.
    pub email: Option<String>,
    /// Reject every submitted code/callback and exit non-zero.
    pub reject: bool,
    /// Specific trimmed code/callback inputs that should fail login.
    pub reject_codes: Vec<String>,
    /// Error text emitted to stderr when login is rejected.
    pub error_message: Option<String>,
    /// Exit code returned when login fails (defaults to `1`).
    pub exit_code: Option<i32>,
    /// Token file contents written on successful login.
    pub token_content: Option<String>,
}

/// Single quota bucket specification for `agy usage --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageBucketSpec {
    /// Bucket ID (e.g., `"gemini-weekly"`, `"gemini-5h"`, `"3p-5h"`).
    pub id: String,
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Window identifier (`"5h"`, `"weekly"`, ...).
    #[serde(default)]
    pub window: Option<String>,
    /// Remaining quota fraction in `[0.0, 1.0]`.
    pub remaining_fraction: f64,
    /// RFC3339 reset timestamp or `"1970-01-01T00:00:00Z"` when untouched.
    pub reset_time: String,
}

/// Quota group specification for `agy usage --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageGroupSpec {
    /// Group name (e.g., `"Gemini Models"`, `"Claude and GPT models"`).
    pub name: String,
    /// Buckets within this quota group.
    pub buckets: Vec<UsageBucketSpec>,
}

/// Scripted failure response for `agy usage --json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct UsageErrorSpec {
    /// Non-zero exit code (default `1`).
    pub exit_code: i32,
    /// Message printed to stderr.
    pub stderr: Option<String>,
    /// Optional payload printed to stdout.
    pub stdout: Option<String>,
}

impl Default for UsageErrorSpec {
    fn default() -> Self {
        Self {
            exit_code: 1,
            stderr: Some("Error: failed to fetch usage".to_owned()),
            stdout: None,
        }
    }
}

/// Per-token usage override entry inside `usage_by_token`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct UsageOverrideSpec {
    /// Raw JSON override emitted verbatim on `usage --json`.
    pub usage_output: Option<Value>,
    /// Structured groups override emitted inside `UsageCliOutput`.
    pub usage_groups: Option<Vec<UsageGroupSpec>>,
    /// Simulated failure for this token.
    pub usage_error: Option<UsageErrorSpec>,
    /// Optional replacement token payload atomically written to `usage-home` on `usage --json`
    /// success to simulate `agy usage` refreshing an expired OAuth access token.
    pub usage_rewrite_token: Option<String>,
}

/// Model descriptor offered by `mock-agy` in `configOptions`.
#[derive(Debug, Clone, Deserialize)]
pub struct ModelSpec {
    /// Model slug ID.
    pub id: String,
    /// Display label.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional model description.
    #[serde(default)]
    pub description: Option<String>,
    /// Supported `thought_level` values (empty omits the `thought_level` option).
    #[serde(default)]
    pub thought_levels: Vec<String>,
    /// Default `thought_level` value when this model is selected.
    #[serde(default)]
    pub default_thought_level: Option<String>,
}

/// Runtime mode descriptor offered by `mock-agy`.
#[derive(Debug, Clone, Deserialize)]
pub struct ModeSpec {
    /// Mode ID (e.g., `"default"`, `"auto"`).
    pub id: String,
    /// Display label.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
}

/// Outcome kind for a simulated `session/prompt` turn.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnActionKind {
    /// Normal completion writing `step_type = 15, status = 3` and `end_turn`.
    #[default]
    Success,
    /// Inserts `step_type = 17` (`QUOTA_EXHAUSTED`) and returns `stopReason: "refusal"`.
    QuotaExhaustedRefusal,
    /// Streams optional error chunk, inserts `step_type = 17` (`RESOURCE_EXHAUSTED (code 429)`), returns `end_turn`.
    #[serde(
        rename = "rate_limited_429_end_turn",
        alias = "rate_limited429_end_turn"
    )]
    RateLimited429EndTurn,
    /// Inserts `step_type = 17` balanced 403 `VALIDATION_REQUIRED` JSON, returns `end_turn`.
    ValidationRequired,
    /// Inserts `step_type = 17` 404 WITHOUT `step_type = 15`, returns `end_turn`.
    #[serde(
        rename = "unentitled_404_before_model",
        alias = "unentitled404_before_model"
    )]
    Unentitled404BeforeModel,
    /// Inserts `step_type = 15 (status = 3)` THEN `step_type = 17` 404, returns `end_turn`.
    #[serde(
        rename = "transient_404_after_model",
        alias = "transient404_after_model"
    )]
    Transient404AfterModel,
    /// Inserts `step_type = 17` with `messages.0.content.1.thinking.signature: Field required`, returns `end_turn`.
    InvalidThinkingSignature,
    /// Exits non-zero immediately mid-turn without sending prompt completion.
    CrashMidTurn,
    /// Returns JSON-RPC `-32000` auth error on `session/prompt`.
    #[serde(rename = "auth_error_32000", alias = "auth_error32000")]
    AuthError32000,
    /// Returns JSON-RPC `-32603` `"No browser is available here"` on `session/prompt`.
    #[serde(rename = "no_browser_32603", alias = "no_browser32603")]
    NoBrowser32603,
    /// Returns JSON-RPC `-32000` `"SUBSCRIPTION_REQUIRED"` on `session/prompt`.
    SubscriptionRequired,
    /// Writes `step_type = 15` quoting quota text (no `step_type = 17`) to verify text-only non-false-positive.
    QuotedNotice,
}

/// Permission option specification for `session/request_permission`.
#[derive(Debug, Clone, Deserialize)]
pub struct PermissionOptionSpec {
    /// Opaque option ID returned in `selected.optionId`.
    pub option_id: String,
    /// Display name.
    pub name: String,
    /// ACP option kind (`"allow_once"`, `"allow_always"`, `"reject_once"`).
    pub kind: String,
    /// Optional `agy.security.warning` `_meta` payload.
    #[serde(default)]
    pub security_warning: Option<String>,
}

/// Scripted `session/request_permission` prompt interruption.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PermissionPromptSpec {
    /// Emit an `interaction_*` question style permission prompt.
    pub interaction: bool,
    /// Explicit `toolCallId` override.
    pub tool_call_id: Option<String>,
    /// Question or command title.
    pub title: Option<String>,
    /// ACP tool kind (`"execute"`, `"other"`, ...).
    pub kind: Option<String>,
    /// Permission choices offered to the client.
    pub options: Vec<PermissionOptionSpec>,
}

/// Single option inside an `ask_question` elicitation field.
#[derive(Debug, Clone, Deserialize)]
pub struct AskQuestionChoiceSpec {
    /// Choice constant value.
    pub value: String,
    /// Choice display title.
    pub title: String,
}

/// Scripted `ask_question` elicitation request sent during a prompt turn.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AskQuestionSpec {
    /// RPC method (`"elicitation/create"`, `"session/elicitation"`, or `"_session/elicitation"`).
    pub method: Option<String>,
    /// Elicitation message header.
    pub message: Option<String>,
    /// Form question field ID (defaults to `"q1"`).
    pub question_id: Option<String>,
    /// Question title displayed to user.
    pub question_title: Option<String>,
    /// Single-choice options.
    pub options: Vec<AskQuestionChoiceSpec>,
    /// Include companion `qN_other` free-text field (default `true`).
    pub include_other: Option<bool>,
}

/// Plan checklist step emitted via `plan` or `Run update_steps`.
#[derive(Debug, Clone, Deserialize)]
pub struct PlanStepSpec {
    /// Step title/content.
    pub title: String,
    /// Step status (`"pending"`, `"in_progress"`, `"completed"`, `"done"`).
    #[serde(default = "default_plan_status")]
    pub status: String,
    /// Priority (`"high"`, `"medium"`, `"low"`).
    #[serde(default = "default_plan_priority")]
    pub priority: String,
}

fn default_plan_status() -> String {
    "in_progress".to_owned()
}

fn default_plan_priority() -> String {
    "medium".to_owned()
}

/// Usage token counts attached to `PromptResponse` / Gen 2 `state_update`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageCountsSpec {
    /// Input token count.
    pub input_tokens: u64,
    /// Output token count.
    pub output_tokens: u64,
    /// Total token count.
    pub total_tokens: u64,
}

/// Behavior configuration for a single `session/prompt` turn.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TurnActionSpec {
    /// Outcome behavior kind.
    #[serde(alias = "kind")]
    pub action: TurnActionKind,
    /// Explicit assistant reply text.
    pub reply: Option<String>,
    /// Explicit reasoning/thought text chunk.
    pub thought: Option<String>,
    /// Suppress default `agent_thought_chunk` emission.
    pub omit_thought: bool,
    /// Explicit sequence of assistant message text chunks (overrides `reply` chunking).
    pub chunks: Vec<String>,
    /// Delay (ms) held mid-turn while holding the SQLite write lock (for cancel/steer/lock tests).
    pub delay_ms: Option<u64>,
    /// Wait up to N ms for a steering `session/prompt`, returning immediately once steered.
    pub wait_for_steer_ms: Option<u64>,
    /// Override `quotaResetTimeStamp` embedded in `step_type = 17`.
    pub reset_timestamp: Option<String>,
    /// Override `quotaResetDelay` embedded in `step_type = 17` (e.g. `"120s"`).
    pub reset_delay: Option<String>,
    /// Override `retryDelay` embedded in `step_type = 17`.
    pub retry_delay: Option<String>,
    /// Override `Resets in <GoDuration>` embedded in `step_type = 17` (e.g. `"1h5m"`, `"200µs"`).
    pub resets_in: Option<String>,
    /// Raw verbatim `step_type = 17` text override.
    pub error_text: Option<String>,
    /// Override `validation_url` inside `VALIDATION_REQUIRED` JSON payload.
    pub validation_url: Option<String>,
    /// Explicit error chat chunk streamed before `end_turn`/`refusal`/`crash_mid_turn`.
    pub stream_chunk: Option<String>,
    /// Suppress streaming error chat chunks on fault outcomes.
    pub omit_chunk: bool,
    /// Non-zero exit code for `crash_mid_turn` (default `1`).
    pub exit_code: Option<i32>,
    /// Also insert a `step_type = 8` (`TOOL`) step before final step.
    pub use_tool: Option<bool>,
    /// Send a `session/request_permission` request and await client response before finishing.
    pub permission: Option<PermissionPromptSpec>,
    /// Send an `ask_question` elicitation request and await client response before finishing.
    pub elicitation: Option<AskQuestionSpec>,
    /// Plan entries emitted during this turn.
    pub plan: Vec<PlanStepSpec>,
    /// Emit plan as raw `agy` `Run update_steps` `tool_call` instead of ACP `plan` update.
    pub raw_update_steps: bool,
    /// Additional `<profile>/mcp/<server>` directories to touch during this turn.
    pub touch_mcp_servers: Vec<String>,
    /// Token usage metrics returned in completion.
    pub usage: Option<UsageCountsSpec>,
    /// Emit a Gen 2 `agent_message` upsert instead of `agent_message_chunk` (defaults to `true` in Gen 2).
    pub use_message_upsert: Option<bool>,
}

/// Conditional turn rule matched against incoming prompt text or selected model.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MatchedTurnRule {
    /// Substring match against concatenated prompt text blocks.
    pub prompt_contains: Option<String>,
    /// Exact trimmed match against concatenated prompt text blocks.
    pub prompt_equals: Option<String>,
    /// Exact match against active session model ID.
    pub model: Option<String>,
    /// Prefix match against active session model ID.
    pub model_prefix: Option<String>,
    /// Match at most once in this process.
    pub once: bool,
    /// Action specification executed when matched.
    #[serde(flatten)]
    pub spec: TurnActionSpec,
}

/// Pre-seeded session definition for `session/list` / `session/load` / `session/resume`.
#[derive(Debug, Clone, Deserialize)]
pub struct InitialSessionSpec {
    /// Session UUID v4.
    pub session_id: String,
    /// Session workspace path.
    pub cwd: PathBuf,
    /// Historical prompt/reply pairs written into `<session_id>.db`.
    #[serde(default)]
    pub history: Vec<HistoryPairSpec>,
}

/// Single prompt/reply pair used to pre-populate a seeded session DB.
#[derive(Debug, Clone, Deserialize)]
pub struct HistoryPairSpec {
    /// User prompt text (`step_type = 14`).
    pub user: String,
    /// Assistant reply text (`step_type = 15`).
    pub assistant: String,
}

/// Complete scenario configuration loaded by `mock-agy`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MockScenario {
    /// Reported `agy --version` and `agentInfo.version` (default `"1.5.22"`).
    pub version: Option<String>,
    /// Optional NDJSON trace log file recording every spawn and RPC call.
    pub trace_file: Option<PathBuf>,
    /// Protocol generation (`"gen1"` default or `"gen2"`).
    pub generation: GenerationMode,
    /// Simulated auth error across post-initialize RPCs.
    pub auth_error: Option<AuthErrorConfig>,
    /// Require `<gemini_dir>/<app_data_dir>/antigravity-oauth-token` to exist (default `true`).
    pub require_auth_token: Option<bool>,
    /// Scripted `--login` flow overrides.
    pub login: Option<LoginScenarioConfig>,
    /// Raw JSON override emitted verbatim by `usage --json`.
    pub usage_output: Option<Value>,
    /// Structured groups override emitted by `usage --json`.
    pub usage_groups: Option<Vec<UsageGroupSpec>>,
    /// Error simulation for `usage --json`.
    pub usage_error: Option<UsageErrorSpec>,
    /// Optional replacement token payload atomically written to `usage-home` on `usage --json`
    /// success to simulate `agy usage` refreshing an expired OAuth access token.
    pub usage_rewrite_token: Option<String>,
    /// Token-keyed `usage --json` overrides for multi-account pool tests.
    pub usage_by_token: HashMap<String, UsageOverrideSpec>,
    /// Custom offered models and per-model `thought_level` options.
    pub models: Option<Vec<ModelSpec>>,
    /// Default model ID selected on `session/new`.
    pub default_model: Option<String>,
    /// Custom runtime modes.
    pub modes: Option<Vec<ModeSpec>>,
    /// Default mode ID selected on `session/new`.
    pub default_mode: Option<String>,
    /// Additional config option JSON objects appended to `configOptions`.
    pub extra_config_options: Vec<Value>,
    /// Advertise `mcpCapabilities.http: true` (default `false`, matching live `agy 1.5.16`).
    pub advertise_http_mcp: Option<bool>,
    /// Advertise `sessionCapabilities.delete: {}` (default `false`, matching live `agy 1.5.16`).
    pub advertise_session_delete: Option<bool>,
    /// Advertise `agentCapabilities.auth.logout: {}` (default `true`, matching live `agy 1.5.16`).
    pub advertise_logout: Option<bool>,
    /// Advertise `_meta.antigravity.systemPrompt.append: true` (default `true`).
    pub system_prompt_append: Option<bool>,
    /// Advertise `_meta.antigravity.tier: true` on `initialize` (defaults to `true` when `tier_name` or `tier_id` is set).
    pub advertise_tier: Option<bool>,
    /// Simulated Google subscription tier display name returned by `authenticate` (`_meta.antigravity.tier.name`).
    pub tier_name: Option<String>,
    /// Simulated Google subscription tier identifier returned by `authenticate` (`_meta.antigravity.tier.id`).
    pub tier_id: Option<String>,
    /// Simulated Google account email logged during `acp` `authenticate` / `acp --login`.
    pub auth_email: Option<String>,
    /// Emit `config_option_update` whenever `session/set_config_option` runs (default `true`).
    pub emit_config_option_update_on_set: Option<bool>,
    /// Emit historical replay notifications during `session/resume` even without `replayFrom` (for proxy replay-suppression tests).
    pub emit_replay_on_resume: bool,
    /// Emit `config_option_update` during `session/resume` (for proxy config rewrite tests).
    pub emit_config_option_update_on_resume: bool,
    /// When `true`, `session/set_config_option("model", ...)` returns `Ok` with the unchanged
    /// `configOptions` snapshot without actually switching models (for silent-mismatch tests).
    pub ignore_model_switch: bool,
    /// `<profile>/mcp/<server>` names whose mtime should be updated on session start/resume/prompt.
    pub mcp_servers_to_touch: Vec<String>,
    /// Pre-seeded sessions written into `conversations/<id>.db` on startup.
    pub initial_sessions: Vec<InitialSessionSpec>,
    /// Optional artificial `initialize` response delay in milliseconds.
    pub initialize_delay_ms: Option<u64>,
    /// Sequential queue of prompt behaviors consumed by turn index.
    pub turns: Vec<TurnActionSpec>,
    /// Repeat last entry of `turns` once the queue reaches the end.
    pub repeat_last_turn: bool,
    /// Conditional turn rules checked before `turns` queue.
    pub match_turns: Vec<MatchedTurnRule>,
    /// Fallback turn specification when `turns` is exhausted.
    pub default_turn: Option<TurnActionSpec>,
    /// Hold `PRAGMA locking_mode = EXCLUSIVE` on opened session DBs until `session/close` or exit.
    pub exclusive_db_lock: bool,
    /// Per-account overrides keyed by `gemini_dir` path or directory basename.
    pub accounts: HashMap<String, Box<MockScenario>>,
}

impl MockScenario {
    /// Returns the default offered models when scenario omits `models`.
    pub fn effective_models(&self) -> Vec<ModelSpec> {
        self.models.clone().unwrap_or_else(default_models)
    }

    /// Returns the default offered modes when scenario omits `modes`.
    pub fn effective_modes(&self) -> Vec<ModeSpec> {
        self.modes.clone().unwrap_or_else(default_modes)
    }

    /// Returns the default selected model ID.
    pub fn effective_default_model(&self, models: &[ModelSpec]) -> String {
        if let Some(explicit) = &self.default_model {
            return explicit.clone();
        }
        models
            .first()
            .map(|m| m.id.clone())
            .unwrap_or_else(|| "gemini-3-pro".to_owned())
    }

    /// Returns the default selected mode ID.
    pub fn effective_default_mode(&self, modes: &[ModeSpec]) -> String {
        if let Some(explicit) = &self.default_mode {
            return explicit.clone();
        }
        modes
            .first()
            .map(|m| m.id.clone())
            .unwrap_or_else(|| "default".to_owned())
    }
}

fn default_models() -> Vec<ModelSpec> {
    vec![
        ModelSpec {
            id: "gemini-3-pro".to_owned(),
            name: Some("Gemini 3 Pro".to_owned()),
            description: Some("Google Gemini 3 Pro".to_owned()),
            thought_levels: vec!["low".to_owned(), "high".to_owned()],
            default_thought_level: Some("high".to_owned()),
        },
        ModelSpec {
            id: "gemini-3-flash".to_owned(),
            name: Some("Gemini 3 Flash".to_owned()),
            description: Some("Google Gemini 3 Flash".to_owned()),
            thought_levels: vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()],
            default_thought_level: Some("medium".to_owned()),
        },
        ModelSpec {
            id: "claude-opus-4-6".to_owned(),
            name: Some("Claude Opus 4.6".to_owned()),
            description: Some("Anthropic Claude Opus 4.6".to_owned()),
            thought_levels: vec![
                "none".to_owned(),
                "low".to_owned(),
                "medium".to_owned(),
                "high".to_owned(),
            ],
            default_thought_level: Some("high".to_owned()),
        },
        ModelSpec {
            id: "gpt-5.4".to_owned(),
            name: Some("GPT-5.4".to_owned()),
            description: Some("OpenAI GPT-5.4".to_owned()),
            thought_levels: Vec::new(),
            default_thought_level: None,
        },
    ]
}

fn default_modes() -> Vec<ModeSpec> {
    vec![
        ModeSpec {
            id: "default".to_owned(),
            name: Some("Default".to_owned()),
            description: Some("Ask before sensitive actions".to_owned()),
        },
        ModeSpec {
            id: "auto".to_owned(),
            name: Some("Auto".to_owned()),
            description: Some("Automatic mode".to_owned()),
        },
    ]
}

/// Loads [`MockScenario`] from `MOCK_AGY_SCENARIO` (inline JSON or file path),
/// `<gemini_dir>/mock-scenario.json`, or `<home>/mock-scenario.json` / `<home>/../mock-scenario.json`.
pub fn load_scenario(
    gemini_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<MockScenario, String> {
    let mut scenario = if let Some(raw) = non_empty_env("MOCK_AGY_SCENARIO") {
        parse_scenario_env(&raw)?
    } else if let Some(dir) = gemini_dir
        && dir.join("mock-scenario.json").is_file()
    {
        read_scenario_file(&dir.join("mock-scenario.json"))?
    } else if let Some(home) = home_dir {
        let direct = home.join("mock-scenario.json");
        let parent = home.parent().map(|p| p.join("mock-scenario.json"));
        if direct.is_file() {
            read_scenario_file(&direct)?
        } else if let Some(parent_file) = parent
            && parent_file.is_file()
        {
            read_scenario_file(&parent_file)?
        } else {
            MockScenario::default()
        }
    } else {
        MockScenario::default()
    };

    if let Some(dir) = gemini_dir {
        scenario = apply_account_override(scenario, dir);
    }

    Ok(scenario)
}

fn parse_scenario_env(raw: &str) -> Result<MockScenario, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|e| format!("failed to parse inline MOCK_AGY_SCENARIO JSON: {e}"))
    } else {
        read_scenario_file(Path::new(trimmed))
    }
}

fn read_scenario_file(path: &Path) -> Result<MockScenario, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read scenario file '{}': {e}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|e| format!("failed to parse scenario file '{}': {e}", path.display()))
}

fn apply_account_override(mut base: MockScenario, gemini_dir: &Path) -> MockScenario {
    if base.accounts.is_empty() {
        return base;
    }
    let dir_str = gemini_dir.to_string_lossy().to_string();
    let basename = gemini_dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string());
    let matched = base
        .accounts
        .remove(&dir_str)
        .or_else(|| basename.and_then(|name| base.accounts.remove(&name)));
    if let Some(override_cfg) = matched {
        let mut merged = *override_cfg;
        if merged.version.is_none() {
            merged.version = base.version;
        }
        if merged.trace_file.is_none() {
            merged.trace_file = base.trace_file;
        }
        if merged.require_auth_token.is_none() {
            merged.require_auth_token = base.require_auth_token;
        }
        return merged;
    }
    base
}

/// Resolves the effective reported `agy` version (`MOCK_AGY_VERSION` > scenario `version` > `"1.5.22"`).
pub fn resolve_effective_version(scenario: &MockScenario) -> String {
    non_empty_env("MOCK_AGY_VERSION")
        .or_else(|| {
            scenario
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| DEFAULT_MOCK_VERSION.to_owned())
}

/// Resolves the optional trace file path (`MOCK_AGY_TRACE_FILE` > scenario `trace_file`).
pub fn resolve_trace_file(scenario: &MockScenario) -> Option<PathBuf> {
    non_empty_env("MOCK_AGY_TRACE_FILE")
        .map(PathBuf::from)
        .or_else(|| scenario.trace_file.clone())
}

/// Parses a `major.minor.patch` tuple from a version string (`"1.5.22"`, `"v1.5.16"`, `"agy_acp_server_1.1.1"`).
pub fn parse_semver_tuple(version: &str) -> Option<(u64, u64, u64)> {
    let trimmed = version
        .trim()
        .trim_start_matches("agy_acp_server_")
        .trim_start_matches('v');
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = if patch_digits.is_empty() {
        0
    } else {
        patch_digits.parse::<u64>().ok()?
    };
    Some((major, minor, patch))
}

/// Returns `true` when `version` parses as strictly older than `minimum`.
pub fn is_version_below(version: &str, minimum: (u64, u64, u64)) -> bool {
    parse_semver_tuple(version).is_some_and(|parsed| parsed < minimum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_matches_t3_expectations() {
        assert_eq!(parse_semver_tuple("1.5.22"), Some((1, 5, 22)));
        assert_eq!(parse_semver_tuple("v1.5.16"), Some((1, 5, 16)));
        assert_eq!(parse_semver_tuple("agy_acp_server_1.1.1"), Some((1, 1, 1)));
        assert!(is_version_below("1.5.16", (1, 5, 22)));
        assert!(is_version_below("1.5.21", (1, 5, 22)));
        assert!(!is_version_below("1.5.22", (1, 5, 22)));
        assert!(!is_version_below("1.6.0", (1, 5, 22)));
    }
}
