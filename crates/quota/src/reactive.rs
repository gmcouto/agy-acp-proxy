//! Reactive Antigravity turn-outcome classification (`AntigravityTurnOutcome.ts` parity).
//!
//! Snapshots `<shared_root>/conversations/<sessionId>.db` `max(idx)` before each `session/prompt`,
//! inspects only the final appended step (`idx > prompt_start_idx`, `substr(step_payload, 1, 16384)`)
//! on both `end_turn` and `refusal`, verifies non-symlink/non-junction DB path continuity, and
//! mirrors T3 Code's exact error classification and reset timestamp extraction rules.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use agy_proxy_core::{TurnOutcomeClassification, validate_google_https_url};
use chrono::{DateTime, TimeDelta, Utc};
use regex::Regex;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Deserialize;

use crate::error::QuotaError;
use crate::proactive::is_symlink_or_reparse;

/// `CORTEX_STEP_TYPE_PLANNER_RESPONSE` — the model answered within this turn.
pub const PLANNER_RESPONSE_STEP_TYPE: i64 = 15;
/// `CORTEX_STEP_TYPE_ERROR_MESSAGE` — native trajectory error step.
pub const ERROR_STEP_TYPE: i64 = 17;
/// `CORTEX_STEP_STATUS_DONE` — completed step status.
pub const DONE_STEP_STATUS: i64 = 3;
/// Maximum payload prefix read from `steps.step_payload` (16 KiB).
pub const MAX_ERROR_PAYLOAD_BYTES: i64 = 16_384;

const SQLITE_READ_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

static API_ERROR_PREFIX_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"Error (\d{3}), Message: ").ok());
static API_ERROR_STATUS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^([A-Z_]+|\d{3}[^,\n]*)").ok());
static STATUS_ERROR_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"([A-Z_]+|\d{3}) \(code (\d{3})\): (\P{Cc}+)").ok());
static ERROR_JSON_START_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\{\s*"error"\s*:"#).ok());
static QUOTA_EXHAUSTED_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\breason"?\s*:\s*"?QUOTA_EXHAUSTED\b"#).ok());
static INVALID_THINKING_SIGNATURE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\bmessages\.\d+\.content\.\d+(?:\.thinking\.signature: Field required|: Invalid `signature` in `thinking` block)",
    )
    .ok()
});
static INLINE_MEDIA_BUDGET_EXCEEDED_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bmediaresolve: request inline media budget exceeded\b").ok());
static INVALID_MEDIA_MESSAGE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^Unable to process input: the file or media data is empty, corrupted, or malformed\.",
    )
    .ok()
});
static INVALID_MEDIA_GO_DETAILS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\breason:INVALID_MEDIA\b").ok());
static STREAM_IDLE_TIMEOUT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\brequest failed: stream idle timeout\b").ok());
static NETWORK_ISSUE_BANNER_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)encountered a network issue connecting to the server").ok());
static TRANSPORT_ERROR_LINE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bunexpected EOF\b|\bEOF\b|\bconnection reset by peer\b|\bbroken pipe\b|\bnetwork is unreachable\b|\bno such host\b|\bTLS handshake timeout\b|\bi/o timeout\b|\bcontext deadline exceeded\b|\bconnection refused\b|\buse of closed network connection\b)",
    )
    .ok()
});
static RESET_TIMESTAMP_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\bquotaResetTimeStamp"?\s*:\s*"?([^\s\]",}]+)"#).ok());
static RESET_DELAY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"\bquotaResetDelay"?\s*:\s*"?((?:\d+(?:\.\d+)?(?:ns|us|µs|μs|ms|h|m|s))+)(?:[\s\]",}]|$)"#).ok()
});
static RETRY_DELAY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"\bretryDelay"?\s*:\s*"?((?:\d+(?:\.\d+)?(?:ns|us|µs|μs|ms|h|m|s))+)(?:[\s\]",}]|$)"#,
    )
    .ok()
});
static RESETS_IN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bResets in ((?:\d+(?:\.\d+)?(?:ns|us|µs|μs|ms|h|m|s))+)").ok());
static GO_DURATION_PART_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|h|m|s)").ok());
static PROXY_407_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bhttp(?:/\d(?:\.\d)?)?\s+407\b|\b(?:status(?:\s+code)?|code|error)\s*[:=\s]\s*407\b|\b407\s+proxy\b|\(407\))",
    )
    .ok()
});

/// File identity captured on `<shared_root>/conversations/<sessionId>.db` to verify continuity
/// across a turn without accepting swapped or linked session DB files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFileIdentity {
    /// Canonical path to `<sessionId>.db`.
    pub canonical_path: PathBuf,
    /// File size in bytes at snapshot time.
    pub size_bytes: u64,
    /// File creation timestamp (`birthtime`) when supported by the filesystem.
    pub created: Option<SystemTime>,
    /// Unix device ID.
    #[cfg(unix)]
    pub dev: u64,
    /// Unix inode number.
    #[cfg(unix)]
    pub ino: u64,
}

impl SessionFileIdentity {
    fn from_metadata(canonical_path: PathBuf, meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                canonical_path,
                size_bytes: meta.len(),
                created: meta.created().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                canonical_path,
                size_bytes: meta.len(),
                created: meta.created().ok(),
            }
        }
    }

    fn matches_continuity(&self, after: &Self) -> bool {
        if !paths_equal_platform(&self.canonical_path, &after.canonical_path) {
            return false;
        }
        #[cfg(unix)]
        {
            self.dev == after.dev && self.ino == after.ino
        }
        #[cfg(not(unix))]
        {
            if after.size_bytes < self.size_bytes {
                return false;
            }
            match (self.created, after.created) {
                (Some(before_c), Some(after_c)) => before_c == after_c,
                _ => true,
            }
        }
    }
}

/// Pre-prompt step index and file identity baseline captured from `<sessionId>.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnStepBaseline {
    /// Canonical `shared_root` path.
    pub canonical_shared_root: PathBuf,
    /// Native session ID matching `^[\w-]+$`.
    pub session_id: String,
    /// Highest `steps.idx` prior to this individual `session/prompt` (`-1` if missing).
    pub prompt_start_idx: i64,
    /// Highest `steps.idx` prior to the start of the whole turn (preserved across prompt steers).
    pub turn_start_idx: i64,
    /// File identity of `<sessionId>.db` before the prompt (`None` if DB did not exist yet).
    pub file_identity: Option<SessionFileIdentity>,
    /// `false` only for typed-only fallback baselines when DB verification is unavailable.
    pub trusted: bool,
}

impl TurnStepBaseline {
    /// Constructs a typed-only baseline when the session DB cannot be trusted or read,
    /// ensuring typed `stopReason: "refusal"` still fails cleanly without trusting peer logs.
    pub fn untrusted(shared_root: &Path, session_id: impl Into<String>) -> Self {
        Self {
            canonical_shared_root: shared_root.to_path_buf(),
            session_id: session_id.into(),
            prompt_start_idx: -1,
            turn_start_idx: -1,
            file_identity: None,
            trusted: false,
        }
    }
}

/// Detailed reactive inspection output including raw step metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedTurnOutcome {
    /// Classified turn outcome.
    pub classification: TurnOutcomeClassification,
    /// `true` if any `step_type = 15` (`PLANNER_RESPONSE`) appeared since `turn_start_idx`.
    pub reached_model: bool,
    /// Final step type observed after `prompt_start_idx`, if any.
    pub last_step_type: Option<i64>,
    /// Final step status observed after `prompt_start_idx`, if any.
    pub last_step_status: Option<i64>,
    /// `true` when `retired == true`, classification is `Completed`, and final step is `15` (`DONE`).
    pub retired_planner_done: bool,
}

/// Validates that `session_id` matches JS `^[\w-]+$` (`[A-Za-z0-9_-]+`).
pub fn is_valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Captures `max(idx)` and DB file identity from `<shared_root>/conversations/<sessionId>.db`
/// before dispatching `session/prompt`.
///
/// Rejects invalid `session_id`s, missing/symlinked/junctioned `conversations/` directories,
/// and symlinked/junctioned `<sessionId>.db` files (including dangling symlinks). Missing DB or
/// missing `steps` table yields `prompt_start_idx = -1`.
pub fn snapshot_baseline(
    shared_root: &Path,
    session_id: &str,
) -> Result<TurnStepBaseline, QuotaError> {
    if !is_valid_session_id(session_id) {
        return Err(QuotaError::InvalidSessionId(session_id.to_owned()));
    }

    let (canonical_root, _conv_dir, db_path, file_identity) =
        verify_session_paths(shared_root, session_id)?;

    let prompt_start_idx = match &file_identity {
        None => -1,
        Some(_) => read_last_step_index(&db_path)?,
    };

    Ok(TurnStepBaseline {
        canonical_shared_root: canonical_root,
        session_id: session_id.to_owned(),
        prompt_start_idx,
        turn_start_idx: prompt_start_idx,
        file_identity,
        trusted: true,
    })
}

/// Captures a baseline for a steered follow-up prompt within an active turn, preserving
/// `turn_baseline.turn_start_idx` when referring to the same canonical session DB file.
pub fn snapshot_steered_baseline(
    shared_root: &Path,
    session_id: &str,
    turn_baseline: &TurnStepBaseline,
) -> Result<TurnStepBaseline, QuotaError> {
    let mut next = snapshot_baseline(shared_root, session_id)?;
    let same_turn = turn_baseline.trusted
        && paths_equal_platform(
            &turn_baseline.canonical_shared_root,
            &next.canonical_shared_root,
        )
        && turn_baseline.session_id == next.session_id
        && turn_baseline.turn_start_idx <= next.prompt_start_idx
        && match (&turn_baseline.file_identity, &next.file_identity) {
            (None, _) => true,
            (Some(before_id), Some(after_id)) => before_id.matches_continuity(after_id),
            (Some(_), None) => false,
        };

    if same_turn {
        next.turn_start_idx = turn_baseline.turn_start_idx;
    }
    Ok(next)
}

/// Inspects the final trajectory step appended since `baseline.prompt_start_idx` (and checks
/// whether `step_type = 15` occurred since `baseline.turn_start_idx`) on turn completion.
///
/// Only classifies errors when `step_type == 17` OR `stop_reason == Some("refusal")`.
pub fn inspect_turn_outcome(
    shared_root: &Path,
    baseline: &TurnStepBaseline,
    stop_reason: Option<&str>,
    retired: bool,
    now: Option<DateTime<Utc>>,
) -> Result<TurnOutcomeClassification, QuotaError> {
    inspect_turn_outcome_detailed(shared_root, baseline, stop_reason, retired, now)
        .map(|detail| detail.classification)
}

/// Detailed version of [`inspect_turn_outcome`] returning step metadata alongside classification.
pub fn inspect_turn_outcome_detailed(
    shared_root: &Path,
    baseline: &TurnStepBaseline,
    stop_reason: Option<&str>,
    retired: bool,
    now: Option<DateTime<Utc>>,
) -> Result<DetailedTurnOutcome, QuotaError> {
    if !is_valid_session_id(&baseline.session_id) {
        return Err(QuotaError::InvalidSessionId(baseline.session_id.clone()));
    }

    let effective_now = if retired { None } else { now };
    if !baseline.trusted {
        let classification = classify_step_and_stop_reason(stop_reason, None, false, effective_now);
        return Ok(DetailedTurnOutcome {
            classification,
            reached_model: false,
            last_step_type: None,
            last_step_status: None,
            retired_planner_done: false,
        });
    }

    let (_canonical_root, _conv_dir, db_path, after_identity) =
        verify_session_paths(shared_root, &baseline.session_id)?;

    let step = match (&baseline.file_identity, &after_identity) {
        (Some(before_id), Some(after_id)) => {
            if !before_id.matches_continuity(after_id) {
                return Err(QuotaError::UntrustedSessionPath(db_path));
            }
            read_last_step_after(&db_path, baseline.prompt_start_idx, baseline.turn_start_idx)?
        }
        (Some(_), None) => {
            return Err(QuotaError::UntrustedSessionPath(db_path));
        }
        (None, Some(_)) => {
            read_last_step_after(&db_path, baseline.prompt_start_idx, baseline.turn_start_idx)?
        }
        (None, None) => None,
    };

    let reached_model = step.as_ref().is_some_and(|s| s.reached_model);
    let last_step_type = step.as_ref().map(|s| s.step_type);
    let last_step_status = step.as_ref().and_then(|s| s.status);

    let error_text = step
        .as_ref()
        .filter(|s| s.step_type == ERROR_STEP_TYPE)
        .map(|s| String::from_utf8_lossy(&s.payload).into_owned());

    let classification = classify_step_and_stop_reason(
        stop_reason,
        error_text.as_deref(),
        reached_model,
        effective_now,
    );

    let retired_planner_done = retired
        && matches!(classification, TurnOutcomeClassification::Completed)
        && last_step_type == Some(PLANNER_RESPONSE_STEP_TYPE)
        && last_step_status == Some(DONE_STEP_STATUS);

    Ok(DetailedTurnOutcome {
        classification,
        reached_model,
        last_step_type,
        last_step_status,
        retired_planner_done,
    })
}

/// Resilient wrapper matching `watchAntigravityPromptOutcome`: logs a warning and falls back to
/// typed `stopReason` classification (`refusal` -> `QuotaExhausted`, else `Completed`) whenever the
/// session DB is missing, corrupt, symlinked, or unreadable.
pub fn inspect_turn_outcome_resilient(
    shared_root: &Path,
    baseline: Option<&TurnStepBaseline>,
    stop_reason: Option<&str>,
    retired: bool,
    now: Option<DateTime<Utc>>,
) -> TurnOutcomeClassification {
    let effective_now = if retired { None } else { now };
    let Some(base) = baseline else {
        return classify_step_and_stop_reason(stop_reason, None, false, effective_now);
    };
    match inspect_turn_outcome(shared_root, base, stop_reason, retired, now) {
        Ok(classification) => classification,
        Err(err) => {
            tracing::warn!(
                session_id = %base.session_id,
                error = %err,
                "could not verify or read Antigravity session log; falling back to typed stopReason"
            );
            classify_step_and_stop_reason(stop_reason, None, false, effective_now)
        }
    }
}

/// Pure classifier mapping `(stop_reason, error_step_text, reached_model, now)` into
/// [`TurnOutcomeClassification`] following exact `AntigravityTurnOutcome.ts` precedence.
pub fn classify_step_and_stop_reason(
    stop_reason: Option<&str>,
    error_step_text: Option<&str>,
    reached_model: bool,
    now: Option<DateTime<Utc>>,
) -> TurnOutcomeClassification {
    let is_refusal = stop_reason == Some("refusal");
    if error_step_text.is_none() && !is_refusal {
        return TurnOutcomeClassification::Completed;
    }

    let text = error_step_text.unwrap_or("");
    let api_error = extract_api_error(text).or_else(|| extract_status_error(text));

    // Precedence 1: stop_reason == "refusal" OR QUOTA_EXHAUSTED
    if is_refusal
        || QUOTA_EXHAUSTED_RE
            .as_ref()
            .is_some_and(|re| re.is_match(text))
    {
        return TurnOutcomeClassification::QuotaExhausted {
            group_hint: None,
            reset_at: reset_at_from(text, now),
        };
    }

    // Precedence 2: INVALID_THINKING_SIGNATURE (never cool down or fail over)
    if INVALID_THINKING_SIGNATURE_RE
        .as_ref()
        .is_some_and(|re| re.is_match(text))
    {
        return TurnOutcomeClassification::BrokenSessionSignature;
    }

    // Precedence 2b: INLINE_MEDIA_BUDGET_EXCEEDED (never cool down or fail over; broken thread)
    if INLINE_MEDIA_BUDGET_EXCEEDED_RE
        .as_ref()
        .is_some_and(|re| re.is_match(text))
    {
        return TurnOutcomeClassification::BrokenSessionMedia {
            message:
                "Antigravity rejected the turn because inline media exceeded the request budget."
                    .to_owned(),
        };
    }

    // Precedence 3: balanced-JSON 403 PERMISSION_DENIED VALIDATION_REQUIRED
    if let Some(validation_url) = verification_error_info(text) {
        return TurnOutcomeClassification::ValidationRequired { validation_url };
    }

    let Some((http_status, message, status_name)) = api_error else {
        if STREAM_IDLE_TIMEOUT_RE
            .as_ref()
            .is_some_and(|re| re.is_match(text))
            || NETWORK_ISSUE_BANNER_RE
                .as_ref()
                .is_some_and(|re| re.is_match(text))
            || TRANSPORT_ERROR_LINE_RE
                .as_ref()
                .is_some_and(|re| re.is_match(text))
        {
            return TurnOutcomeClassification::ProviderError {
                message: "Antigravity lost the network stream before the turn finished.".to_owned(),
                retryable: true,
            };
        }
        return TurnOutcomeClassification::ProviderError {
            message: "Antigravity stopped this turn because of an error.".to_owned(),
            retryable: false,
        };
    };

    // Precedence 3b: 400 INVALID_ARGUMENT INVALID_MEDIA (never cool down or fail over; broken thread)
    if http_status == 400
        && status_name == "INVALID_ARGUMENT"
        && is_invalid_media_error(text, &message)
    {
        return TurnOutcomeClassification::BrokenSessionMedia {
            message: message.trim().to_owned(),
        };
    }

    // Precedence 4: 429 or RESOURCE_EXHAUSTED
    if http_status == 429 || status_name == "RESOURCE_EXHAUSTED" {
        return TurnOutcomeClassification::QuotaExhausted {
            group_hint: None,
            reset_at: reset_at_from(text, now),
        };
    }

    // Precedence 5: 404 before vs after PLANNER_RESPONSE (reached_model)
    if http_status == 404 {
        return if reached_model {
            TurnOutcomeClassification::TransientEdge404
        } else {
            TurnOutcomeClassification::UnentitledModel404
        };
    }

    // Precedence 6: 5xx retryable vs 4xx non-retryable provider error
    TurnOutcomeClassification::ProviderError {
        message: message.trim().to_owned(),
        retryable: http_status >= 500,
    }
}

const PROXY_OR_TRANSPORT_MARKERS: &[&str] = &[
    "proxyconnect",
    "socks connect",
    "socks5",
    "proxy authentication required",
    "bad proxy",
    "unsupported proxy",
    "connectex",
    "connection refused",
    "connection reset by peer",
    "forcibly closed by the remote host",
    "no route to host",
    "network is unreachable",
    "i/o timeout",
    "unexpected eof",
    "dial tcp",
    "tls handshake timeout",
    "x509:",
    "failed to verify certificate",
    "no such host",
    "broken pipe",
    "context deadline exceeded",
    "use of closed network connection",
    "stream idle timeout",
    "stream reading error",
    "network issue connecting to the server",
];

/// Returns `true` when `message` indicates a proxy or network-transport error rather than an
/// upstream Google account authentication failure.
///
/// Guards [`classify_rpc_auth_error`] so JSON-RPC `-32000` errors caused by an unreachable,
/// misconfigured, or auth-failing proxy never mark pool accounts `Unauthenticated` or remove the
/// T3 Drop-In sentinel.
pub fn is_proxy_or_transport_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if PROXY_OR_TRANSPORT_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return true;
    }
    PROXY_407_RE.as_ref().is_some_and(|re| re.is_match(message))
}

/// Extracts optional human-readable detail text from a JSON-RPC `error.data` payload (`string` or
/// `{ "details": "<string>" }`, matching `t3code/packages/provider-acp-registry/src/server/auth.ts`).
pub fn extract_rpc_error_data_detail(data: Option<&serde_json::Value>) -> Option<&str> {
    let val = data?;
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then_some(trimmed);
    }
    val.get("details")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Extracts an RFC 3339 `resetsAt` timestamp from a JSON-RPC `-32003` (`QUOTA_EXCEEDED`) `error.data`
/// payload (`t3code/packages/provider-acp-registry/src/server/adapter.ts`).
pub fn extract_rpc_quota_reset_at(data: Option<&serde_json::Value>) -> Option<DateTime<Utc>> {
    let raw = data?
        .get("resetsAt")
        .and_then(serde_json::Value::as_str)?
        .trim();
    if raw.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Classifies upstream JSON-RPC error `(code, message, data)` responses for ACP v1.36.0 quota
/// exhaustion (`-32003` with optional `data.resetsAt`) and sign-in / subscription errors (`-32000`,
/// `-32603` `"No browser is available here"`, or `"SUBSCRIPTION_REQUIRED"` in either `message` or
/// `data`/`data.details`), excluding proxy and network-transport failures.
pub fn classify_rpc_error(
    code: i64,
    message: &str,
    data: Option<&serde_json::Value>,
) -> Option<TurnOutcomeClassification> {
    if code == i64::from(agy_proxy_acp_protocol::QUOTA_EXCEEDED) {
        let reset_at = extract_rpc_quota_reset_at(data).or_else(|| reset_at_from(message, None));
        return Some(TurnOutcomeClassification::QuotaExhausted {
            group_hint: None,
            reset_at,
        });
    }

    let detail = extract_rpc_error_data_detail(data);
    if message.contains("SUBSCRIPTION_REQUIRED")
        || detail.is_some_and(|d| d.contains("SUBSCRIPTION_REQUIRED"))
    {
        return Some(TurnOutcomeClassification::AccountAuthFailed {
            subscription_required: true,
        });
    }
    if is_proxy_or_transport_error(message) || detail.is_some_and(is_proxy_or_transport_error) {
        return None;
    }
    if code == -32000
        || (code == -32603
            && (message.starts_with("No browser is available here")
                || detail.is_some_and(|d| d.starts_with("No browser is available here"))))
    {
        return Some(TurnOutcomeClassification::AccountAuthFailed {
            subscription_required: false,
        });
    }
    None
}

/// Classifies upstream JSON-RPC error `(code, message)` responses without `error.data`.
/// Prefer [`classify_rpc_error`] whenever `error.data` is available.
pub fn classify_rpc_auth_error(code: i64, message: &str) -> Option<TurnOutcomeClassification> {
    classify_rpc_error(code, message, None)
}

#[derive(Debug)]
struct LastStepRow {
    step_type: i64,
    status: Option<i64>,
    payload: Vec<u8>,
    reached_model: bool,
}

fn verify_session_paths(
    shared_root: &Path,
    session_id: &str,
) -> Result<(PathBuf, PathBuf, PathBuf, Option<SessionFileIdentity>), QuotaError> {
    let root_meta = fs::symlink_metadata(shared_root)
        .map_err(|_| QuotaError::UntrustedSessionPath(shared_root.to_path_buf()))?;
    if is_symlink_or_reparse(shared_root, &root_meta) || !root_meta.file_type().is_dir() {
        return Err(QuotaError::UntrustedSessionPath(shared_root.to_path_buf()));
    }
    let canonical_root = dunce::canonicalize(shared_root)?;

    let conv_dir = canonical_root.join("conversations");
    let conv_meta = fs::symlink_metadata(&conv_dir)
        .map_err(|_| QuotaError::UntrustedSessionPath(conv_dir.clone()))?;
    if is_symlink_or_reparse(&conv_dir, &conv_meta) || !conv_meta.file_type().is_dir() {
        return Err(QuotaError::UntrustedSessionPath(conv_dir));
    }
    let conv_canon = dunce::canonicalize(&conv_dir)?;
    if !paths_equal_platform(&conv_canon, &conv_dir) {
        return Err(QuotaError::UntrustedSessionPath(conv_dir));
    }

    let db_path = conv_canon.join(format!("{session_id}.db"));
    let file_identity = match fs::symlink_metadata(&db_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err(QuotaError::UntrustedSessionPath(db_path)),
        Ok(db_meta) => {
            if is_symlink_or_reparse(&db_path, &db_meta) || !db_meta.file_type().is_file() {
                return Err(QuotaError::UntrustedSessionPath(db_path));
            }
            let db_canon = dunce::canonicalize(&db_path)?;
            if !paths_equal_platform(&db_canon, &db_path) {
                return Err(QuotaError::UntrustedSessionPath(db_path));
            }
            Some(SessionFileIdentity::from_metadata(db_canon, &db_meta))
        }
    };

    Ok((canonical_root, conv_canon, db_path, file_identity))
}

fn open_read_only_steps_db(db_path: &Path) -> Result<Option<Connection>, QuotaError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(SQLITE_READ_BUSY_TIMEOUT)?;

    let has_steps: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'steps'",
            [],
            |row| row.get(0),
        )
        .optional()?;

    if has_steps.is_some() {
        Ok(Some(conn))
    } else {
        Ok(None)
    }
}

fn read_last_step_index(db_path: &Path) -> Result<i64, QuotaError> {
    let Some(conn) = open_read_only_steps_db(db_path)? else {
        return Ok(-1);
    };
    let idx: Option<i64> =
        conn.query_row("SELECT max(idx) AS idx FROM steps", [], |row| row.get(0))?;
    Ok(idx.unwrap_or(-1))
}

fn read_last_step_after(
    db_path: &Path,
    prompt_start_idx: i64,
    turn_start_idx: i64,
) -> Result<Option<LastStepRow>, QuotaError> {
    let Some(conn) = open_read_only_steps_db(db_path)? else {
        return Ok(None);
    };

    let has_status: bool = conn
        .query_row(
            "SELECT 1 FROM pragma_table_info('steps') WHERE name = 'status'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .is_some();

    let sql = if has_status {
        "SELECT step_type, status, substr(step_payload, 1, ?1) FROM steps WHERE idx > ?2 ORDER BY idx DESC LIMIT 1"
    } else {
        "SELECT step_type, NULL, substr(step_payload, 1, ?1) FROM steps WHERE idx > ?2 ORDER BY idx DESC LIMIT 1"
    };

    let maybe_row: Option<(i64, Option<i64>, Vec<u8>)> = conn
        .query_row(
            sql,
            rusqlite::params![MAX_ERROR_PAYLOAD_BYTES, prompt_start_idx],
            |row| {
                let step_type: i64 = row.get(0)?;
                let status: Option<i64> = row.get(1)?;
                let payload = match row.get_ref(2)? {
                    ValueRef::Blob(b) => b.to_vec(),
                    ValueRef::Text(t) => t.to_vec(),
                    _ => Vec::new(),
                };
                Ok((step_type, status, payload))
            },
        )
        .optional()?;

    let Some((step_type, status, payload)) = maybe_row else {
        return Ok(None);
    };

    let reached_model = conn
        .query_row(
            "SELECT 1 FROM steps WHERE idx > ?1 AND step_type = ?2 LIMIT 1",
            rusqlite::params![turn_start_idx, PLANNER_RESPONSE_STEP_TYPE],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .is_some();

    Ok(Some(LastStepRow {
        step_type,
        status,
        payload,
        reached_model,
    }))
}

fn extract_api_error(text: &str) -> Option<(u16, String, String)> {
    let prefix_re = API_ERROR_PREFIX_RE.as_ref()?;
    let status_re = API_ERROR_STATUS_RE.as_ref()?;

    for cap in prefix_re.captures_iter(text) {
        let full = cap.get(0)?;
        let http_status: u16 = cap.get(1)?.as_str().parse().ok()?;
        let body_start = full.end();
        let rest = &text[body_start..];
        let Some(status_rel) = rest.find(", Status: ") else {
            continue;
        };
        let message = &rest[..status_rel];
        if message.is_empty() || prefix_re.is_match(message) {
            continue;
        }
        let after_status = &rest[status_rel + ", Status: ".len()..];
        let Some(status_match) = status_re.find(after_status) else {
            continue;
        };
        return Some((
            http_status,
            message.to_owned(),
            status_match.as_str().to_owned(),
        ));
    }
    None
}

fn is_invalid_media_error(text: &str, message: &str) -> bool {
    if INVALID_MEDIA_MESSAGE_RE
        .as_ref()
        .is_some_and(|re| re.is_match(message.trim()))
        || INVALID_MEDIA_GO_DETAILS_RE
            .as_ref()
            .is_some_and(|re| re.is_match(text))
    {
        return true;
    }
    let Some(re) = ERROR_JSON_START_RE.as_ref() else {
        return false;
    };
    for found in re.find_iter(text) {
        let Some(json_slice) = balanced_json_object(text, found.start()) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<ErrorJsonEnvelope>(json_slice) else {
            continue;
        };
        if parsed.error.details.iter().any(|detail| {
            detail.get("reason").and_then(serde_json::Value::as_str) == Some("INVALID_MEDIA")
        }) {
            return true;
        }
    }
    false
}

fn extract_status_error(text: &str) -> Option<(u16, String, String)> {
    let re = STATUS_ERROR_RE.as_ref()?;
    for cap in re.captures_iter(text) {
        let whole = cap.get(0)?;
        let status_name = cap.get(1)?.as_str();
        // Only reject preceding uppercase/underscore when status_name is symbolic (`[A-Z_]+`);
        // a numeric status like `429 (code 429)` in protobuf blobs may be preceded by an ASCII
        // uppercase length byte (`AntigravityTurnOutcome.ts`).
        if status_name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_uppercase() || *b == b'_')
        {
            let prev_char = text[..whole.start()].chars().next_back();
            if prev_char.is_some_and(|c| c.is_ascii_uppercase() || c == '_') {
                continue;
            }
        }
        let http_status: u16 = cap.get(2)?.as_str().parse().ok()?;
        let message = cap.get(3)?.as_str().to_owned();
        return Some((http_status, message, status_name.to_owned()));
    }
    None
}

fn balanced_json_object(text: &str, start: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for (offset, &byte) in bytes.iter().enumerate().skip(start) {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }

        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return text.get(start..=offset);
                }
            }
            _ => {}
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct ErrorJsonEnvelope {
    error: ErrorJsonBody,
}

#[derive(Debug, Deserialize)]
struct ErrorJsonBody {
    code: i64,
    status: String,
    details: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ValidationErrorInfo {
    #[serde(rename = "@type")]
    type_url: String,
    domain: String,
    reason: String,
    #[serde(default)]
    metadata: Option<ValidationErrorMetadata>,
}

#[derive(Debug, Deserialize)]
struct ValidationErrorMetadata {
    #[serde(default)]
    validation_url: Option<serde_json::Value>,
}

/// Scans `text` for balanced `{"error": ...}` JSON blocks matching HTTP 403 `PERMISSION_DENIED`
/// `google.rpc.ErrorInfo` (`cloudcode-pa.googleapis.com` + `VALIDATION_REQUIRED`), returning
/// `Some(Option<validated_https_url>)` when matched.
pub fn verification_error_info(text: &str) -> Option<Option<String>> {
    let start_re = ERROR_JSON_START_RE.as_ref()?;
    for mat in start_re.find_iter(text) {
        let Some(slice) = balanced_json_object(text, mat.start()) else {
            continue;
        };
        let Ok(envelope) = serde_json::from_str::<ErrorJsonEnvelope>(slice) else {
            continue;
        };
        if envelope.error.code != 403 || envelope.error.status != "PERMISSION_DENIED" {
            continue;
        }
        for detail in envelope.error.details {
            let Ok(info) = serde_json::from_value::<ValidationErrorInfo>(detail) else {
                continue;
            };
            if info.type_url == "type.googleapis.com/google.rpc.ErrorInfo"
                && info.domain == "cloudcode-pa.googleapis.com"
                && info.reason == "VALIDATION_REQUIRED"
            {
                let validated =
                    info.metadata
                        .and_then(|m| m.validation_url)
                        .and_then(|v| match v {
                            serde_json::Value::String(s) => validate_google_https_url(&s),
                            _ => None,
                        });
                return Some(validated);
            }
        }
    }
    None
}

/// Extracts a quota/retry reset timestamp from error text following `AntigravityTurnOutcome.ts`
/// precedence (`quotaResetTimeStamp` > `quotaResetDelay` > `retryDelay` > `Resets in <GoDuration>`).
///
/// Relative delays are ignored when `now` is `None` (e.g., retired turns).
pub fn reset_at_from(text: &str, now: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    if let Some(cap) = RESET_TIMESTAMP_RE.as_ref().and_then(|re| re.captures(text))
        && let Some(raw_ts) = cap.get(1).map(|m| m.as_str())
        && let Ok(parsed) = DateTime::parse_from_rfc3339(raw_ts)
    {
        return Some(parsed.with_timezone(&Utc));
    }

    let anchor = now?;
    let delay_str = RESET_DELAY_RE
        .as_ref()
        .and_then(|re| re.captures(text))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .or_else(|| {
            RETRY_DELAY_RE
                .as_ref()
                .and_then(|re| re.captures(text))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
        })
        .or_else(|| extract_resets_in_duration(text))?;

    let delta = parse_go_duration(delay_str)?;
    Some(anchor + delta)
}

fn extract_resets_in_duration(text: &str) -> Option<&str> {
    let re = RESETS_IN_RE.as_ref()?;
    for cap in re.captures_iter(text) {
        let full = cap.get(0)?;
        let dur_match = cap.get(1)?;
        let rest = &text[full.end()..];
        let invalid_suffix = match rest.chars().next() {
            Some(c) if c.is_alphanumeric() || c == '_' => true,
            Some('.') => rest.chars().nth(1).is_some_and(|c| c.is_ascii_digit()),
            _ => false,
        };
        if !invalid_suffix {
            return Some(dur_match.as_str());
        }
    }
    None
}

fn parse_go_duration(delay: &str) -> Option<TimeDelta> {
    let re = GO_DURATION_PART_RE.as_ref()?;
    let mut total_ns: f64 = 0.0;
    for cap in re.captures_iter(delay) {
        let amount: f64 = cap.get(1)?.as_str().parse().ok()?;
        let unit = cap.get(2)?.as_str();
        let unit_ns = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            _ => 0.0,
        };
        total_ns += amount * unit_ns;
    }

    if !total_ns.is_finite() || total_ns <= 0.0 {
        return None;
    }
    let rounded_ns = total_ns.round();
    if rounded_ns <= 0.0 || rounded_ns > (i64::MAX as f64) {
        return None;
    }
    Some(TimeDelta::nanoseconds(rounded_ns as i64))
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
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

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use tempfile::TempDir;

    use super::*;

    const USER_INPUT: i64 = 14;
    const PLANNER_RESPONSE: i64 = 15;
    const TOOL: i64 = 8;
    const ERROR_MESSAGE: i64 = 17;

    fn error_payload(error: &str) -> Vec<u8> {
        let mut buf = vec![0x0a, 0x24];
        buf.extend_from_slice(
            format!(
                "Agent execution terminated due to error.\u{0012}agent executor error: {error}: {error}\n(1) attached stack trace\n  -- stack trace:"
            )
            .as_bytes(),
        );
        buf
    }

    fn setup_shared_root() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().expect("tempdir");
        let shared = tmp.path().join("shared");
        fs::create_dir_all(shared.join("conversations")).expect("mkdir conversations");
        (tmp, shared)
    }

    fn append_steps(shared_root: &Path, session_id: &str, steps: &[(i64, &[u8])]) {
        let db_path = shared_root
            .join("conversations")
            .join(format!("{session_id}.db"));
        let conn = Connection::open(&db_path).expect("open session db");
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_type INTEGER, step_payload BLOB)",
        )
        .expect("create steps");
        let base_idx: i64 = conn
            .query_row("SELECT COALESCE(MAX(idx), -1) + 1 FROM steps", [], |r| {
                r.get(0)
            })
            .expect("next idx");
        let mut stmt = conn
            .prepare("INSERT INTO steps VALUES (?1, ?2, ?3)")
            .expect("prepare");
        for (offset, &(step_type, payload)) in steps.iter().enumerate() {
            let idx = base_idx + i64::try_from(offset).expect("offset");
            stmt.execute(rusqlite::params![idx, step_type, payload])
                .expect("insert step");
        }
    }

    fn verification_error(url: Option<&str>, compact: bool) -> Vec<u8> {
        let mut metadata = serde_json::Map::new();
        if let Some(u) = url {
            metadata.insert(
                "validation_url".to_owned(),
                serde_json::Value::String(u.to_owned()),
            );
        }
        let response = serde_json::json!({
            "error": {
                "code": 403,
                "details": [
                    { "@type": "type.googleapis.com/google.rpc.Help", "links": [] },
                    {
                        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                        "domain": "cloudcode-pa.googleapis.com",
                        "metadata": metadata,
                        "reason": "VALIDATION_REQUIRED"
                    }
                ],
                "message": "Verify your account to continue.",
                "status": "PERMISSION_DENIED"
            }
        });
        let body = if compact {
            serde_json::to_string(&response).expect("compact json")
        } else {
            serde_json::to_string_pretty(&response).expect("pretty json")
        };
        error_payload(&format!(
            "Verification Required\u{0012}PERMISSION_DENIED (code 403): Verify your account to continue.\u{001a}HTTP 403 Forbidden\n\n{body}\n"
        ))
    }

    fn json_quota_error(metadata: serde_json::Value, compact: bool) -> Vec<u8> {
        let response = serde_json::json!({
            "error": {
                "code": 429,
                "details": [
                    {
                        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                        "domain": "cloudcode-pa.googleapis.com",
                        "metadata": metadata,
                        "reason": "QUOTA_EXHAUSTED"
                    },
                    { "@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "42s" }
                ],
                "message": "Quota exhausted for test model.",
                "status": "RESOURCE_EXHAUSTED"
            }
        });
        let body = if compact {
            serde_json::to_string(&response).expect("compact")
        } else {
            serde_json::to_string_pretty(&response).expect("pretty")
        };
        error_payload(&format!(
            "RESOURCE_EXHAUSTED (code 429): Quota exhausted for test model.\u{001a}HTTP 429 Too Many Requests\n\n{body}\n"
        ))
    }

    #[test]
    fn turn_outcome_parity_with_antigravity_turn_outcome_tests() {
        let (_tmp, shared) = setup_shared_root();
        let session_id = "e6aba774-5472-4277-b6ee-27b2e05570a7";
        let now = Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap();

        let quota_err = error_payload(
            "Error 429, Message: Quota exhausted for test model., Status: RESOURCE_EXHAUSTED, Details: [map[@type:type.googleapis.com/google.rpc.RetryInfo retryDelay:42s] map[@type:type.googleapis.com/google.rpc.ErrorInfo domain:googleapis.com metadata:map[quotaResetDelay:3600s quotaResetTimeStamp:soon] reason:QUOTA_EXHAUSTED]]",
        );
        let rate_limit_err = error_payload(
            "Error 429, Message: Resource has been exhausted (e.g. check quota)., Status: RESOURCE_EXHAUSTED, Details: [map[@type:type.googleapis.com/google.rpc.ErrorInfo domain:cloudcode-pa.googleapis.com reason:RATE_LIMIT_EXCEEDED] map[@type:type.googleapis.com/google.rpc.RetryInfo retryDelay:42s]]",
        );
        let retired_quota_err = error_payload(
            "Error 429, Message: Quota exhausted for test model., Status: RESOURCE_EXHAUSTED, Details: [map[@type:type.googleapis.com/google.rpc.ErrorInfo domain:googleapis.com metadata:map[quotaResetDelay:3600s quotaResetTimeStamp:2026-11-09T01:05:00Z] reason:QUOTA_EXHAUSTED]]",
        );
        let invalid_arg_err = error_payload(
            "Error 400, Message: Request contains an invalid argument., Status: INVALID_ARGUMENT, Details: []",
        );
        let mut bad_gateway_err = error_payload(
            "Error 502, Message: Bad Gateway: Failed to connect to backend API, Status: 502 Bad Gateway, Details: []",
        );
        bad_gateway_err.extend_from_slice(b"\nThe model is currently unreachable.");
        let missing_sig_err = error_payload(
            r#"Error 400, Message: {"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0.thinking.signature: Field required"},"request_id":"req_vrtx_test"}, Status: INVALID_ARGUMENT, Details: []"#,
        );
        let invalid_sig_err = error_payload(
            r#"Error 400, Message: {"type":"error","error":{"type":"invalid_request_error","message":"messages.3.content.0: Invalid `signature` in `thinking` block"}}, Status: INVALID_ARGUMENT, Details: []"#,
        );
        let not_found_err = error_payload(
            "Error 404, Message: Requested entity was not found., Status: NOT_FOUND, Details: []",
        );
        let mut status_not_found_err = vec![0x12, 0x37];
        status_not_found_err
            .extend_from_slice(br#"NOT_FOUND (code 404): Requested entity was not found."#);
        status_not_found_err.extend_from_slice(&[0x1a, 0x80, 0x01]);
        status_not_found_err.extend_from_slice(
            br#"HTTP 404 Not Found

{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}"#,
        );
        let mut status_quota_err = vec![0x12, 0x6e];
        status_quota_err.extend_from_slice(
            b"RESOURCE_EXHAUSTED (code 429): Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 4m42s.",
        );
        let quoted_notice = b"Usage Limit Reached\n\nYou have reached your current quota for this period. Your limit will reset in 1 hour.";

        let run_turn = |steps: &[(i64, &[u8])],
                        stop_reason: Option<&str>,
                        retired: bool|
         -> TurnOutcomeClassification {
            let base = snapshot_baseline(&shared, session_id).expect("baseline");
            append_steps(&shared, session_id, steps);
            inspect_turn_outcome(&shared, &base, stop_reason, retired, Some(now))
                .expect("inspect outcome")
        };

        let input = b"Run the fixture.";
        let reply = b"FIXTURE_OK";

        // 1. First prompt creates session log cleanly -> Completed.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (PLANNER_RESPONSE, reply)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::Completed
        );

        // 2. QUOTA_ERROR: unparsable `soon` falls through to `quotaResetDelay:3600s` over `retryDelay:42s`.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &quota_err)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: Some(Utc.with_ymd_and_hms(1970, 1, 1, 1, 0, 0).unwrap()),
            }
        );

        // 3. STATUS_QUOTA_ERROR with `Resets in 4m42s.`.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &status_quota_err)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: Some(Utc.with_ymd_and_hms(1970, 1, 1, 0, 4, 42).unwrap()),
            }
        );

        // 4. Compact & pretty JSON quota errors.
        for compact in [false, true] {
            let q_abs = json_quota_error(
                serde_json::json!({
                    "quotaResetDelay": "3600s",
                    "quotaResetTimeStamp": "2026-11-09T01:05:00Z"
                }),
                compact,
            );
            assert_eq!(
                run_turn(
                    &[(USER_INPUT, input), (ERROR_MESSAGE, &q_abs)],
                    Some("end_turn"),
                    false
                ),
                TurnOutcomeClassification::QuotaExhausted {
                    group_hint: None,
                    reset_at: Some(Utc.with_ymd_and_hms(2026, 11, 9, 1, 5, 0).unwrap()),
                }
            );

            let q_delay =
                json_quota_error(serde_json::json!({ "quotaResetDelay": "3600s" }), compact);
            assert_eq!(
                run_turn(
                    &[(USER_INPUT, input), (ERROR_MESSAGE, &q_delay)],
                    Some("end_turn"),
                    false
                ),
                TurnOutcomeClassification::QuotaExhausted {
                    group_hint: None,
                    reset_at: Some(Utc.with_ymd_and_hms(1970, 1, 1, 1, 0, 0).unwrap()),
                }
            );

            let q_retry = json_quota_error(serde_json::json!({}), compact);
            assert_eq!(
                run_turn(
                    &[(USER_INPUT, input), (ERROR_MESSAGE, &q_retry)],
                    Some("end_turn"),
                    false
                ),
                TurnOutcomeClassification::QuotaExhausted {
                    group_hint: None,
                    reset_at: Some(Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 42).unwrap()),
                }
            );
        }

        // 5. QUOTED_NOTICE in PLANNER_RESPONSE (step_type = 15) -> Completed!
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (PLANNER_RESPONSE, quoted_notice)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::Completed
        );

        // 6. RATE_LIMIT_ERROR -> QuotaExhausted + retryDelay 42s.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &rate_limit_err)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: Some(Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 42).unwrap()),
            }
        );

        // 7. INVALID_ARGUMENT -> non-retryable ProviderError; BAD_GATEWAY -> retryable ProviderError.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &invalid_arg_err)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::ProviderError {
                message: "Request contains an invalid argument.".to_owned(),
                retryable: false,
            }
        );
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &bad_gateway_err)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::ProviderError {
                message: "Bad Gateway: Failed to connect to backend API".to_owned(),
                retryable: true,
            }
        );

        // 8. Retired mode drops relative delays while keeping absolute timestamps.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &rate_limit_err)],
                Some("end_turn"),
                true
            ),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: None,
            }
        );
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &retired_quota_err)],
                Some("end_turn"),
                true
            ),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: Some(Utc.with_ymd_and_hms(2026, 11, 9, 1, 5, 0).unwrap()),
            }
        );

        // 9. 404 after PLANNER_RESPONSE -> TransientEdge404; before -> UnentitledModel404.
        for err in [&not_found_err, &status_not_found_err] {
            assert_eq!(
                run_turn(
                    &[
                        (USER_INPUT, input),
                        (PLANNER_RESPONSE, reply),
                        (TOOL, reply),
                        (ERROR_MESSAGE, err),
                    ],
                    Some("end_turn"),
                    false
                ),
                TurnOutcomeClassification::TransientEdge404
            );
        }
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (ERROR_MESSAGE, &status_not_found_err)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::UnentitledModel404
        );

        // 10. Prompt steering (`turn_start_idx` vs `prompt_start_idx`).
        let run_steered = |before: &[(i64, &[u8])], after: &[(i64, &[u8])]| {
            let turn_start = snapshot_baseline(&shared, session_id).expect("turn start");
            append_steps(&shared, session_id, before);
            let check_base =
                snapshot_steered_baseline(&shared, session_id, &turn_start).expect("steered");
            append_steps(&shared, session_id, after);
            inspect_turn_outcome(&shared, &check_base, Some("end_turn"), false, Some(now))
                .expect("steered inspect")
        };

        assert_eq!(
            run_steered(
                &[(USER_INPUT, input), (PLANNER_RESPONSE, reply)],
                &[(USER_INPUT, input), (ERROR_MESSAGE, &not_found_err)],
            ),
            TurnOutcomeClassification::TransientEdge404
        );
        assert_eq!(
            run_steered(
                &[(USER_INPUT, input)],
                &[(USER_INPUT, input), (ERROR_MESSAGE, &not_found_err)],
            ),
            TurnOutcomeClassification::UnentitledModel404
        );
        let error_before_steer = [
            (USER_INPUT, input.as_slice()),
            (PLANNER_RESPONSE, reply.as_slice()),
            (ERROR_MESSAGE, not_found_err.as_slice()),
        ];
        assert_eq!(
            run_steered(
                &error_before_steer,
                &[(USER_INPUT, input), (PLANNER_RESPONSE, reply)],
            ),
            TurnOutcomeClassification::Completed
        );
        assert_eq!(
            run_steered(&error_before_steer, &[]),
            TurnOutcomeClassification::Completed
        );

        // 11. Balanced-JSON VALIDATION_REQUIRED (valid vs untrusted URLs; ignored in step_type=15).
        let valid_v3 =
            "https://accounts.google.com/v3/signin/continue?plt=fixture&flowName=GlifWebSignIn";
        let valid_v1 = "https://accounts.google.com/signin/continue?sarp=1&scc=1&plt=fixture&flowName=GlifWebSignIn";
        for (url, compact, accepted) in [
            (Some(valid_v3), false, true),
            (Some(valid_v1), true, true),
            (None, false, false),
            (
                Some("https://accounts.google.com.example.invalid/v3/signin/continue?plt=fixture"),
                false,
                false,
            ),
            (
                Some("https://accounts.google.com/v3/signin/continue?plt=fixture\u{0007}"),
                false,
                false,
            ),
        ] {
            let payload = verification_error(url, compact);
            assert_eq!(
                run_turn(
                    &[(USER_INPUT, input), (ERROR_MESSAGE, &payload)],
                    Some("end_turn"),
                    false
                ),
                TurnOutcomeClassification::ValidationRequired {
                    validation_url: if accepted {
                        url.map(str::to_owned)
                    } else {
                        None
                    }
                }
            );
        }
        let planner_verif = verification_error(Some(valid_v3), false);
        assert_eq!(
            run_turn(
                &[(PLANNER_RESPONSE, &planner_verif)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::Completed
        );

        // 12. INVALID_THINKING_SIGNATURE -> BrokenSessionSignature.
        for sig_err in [&missing_sig_err, &invalid_sig_err] {
            assert_eq!(
                run_turn(
                    &[(USER_INPUT, input), (ERROR_MESSAGE, sig_err)],
                    Some("end_turn"),
                    false
                ),
                TurnOutcomeClassification::BrokenSessionSignature
            );
        }

        // 13. Tool followed by ERROR_MESSAGE still fails with QuotaExhausted.
        assert_eq!(
            run_turn(
                &[
                    (USER_INPUT, input),
                    (PLANNER_RESPONSE, reply),
                    (TOOL, reply),
                    (ERROR_MESSAGE, &quota_err),
                ],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: Some(Utc.with_ymd_and_hms(1970, 1, 1, 1, 0, 0).unwrap()),
            }
        );

        // 14. Clean turn followed by typed `refusal` with no new steps -> QuotaExhausted.
        assert_eq!(
            run_turn(
                &[(USER_INPUT, input), (PLANNER_RESPONSE, reply)],
                Some("end_turn"),
                false
            ),
            TurnOutcomeClassification::Completed
        );
        assert_eq!(
            run_turn(&[], Some("refusal"), false),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: None,
            }
        );
    }

    #[test]
    fn go_durations_support_both_micro_symbols_and_precedence() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();

        // Both U+00B5 (µs) and U+03BC (μs) work in `Resets in ...` and `quotaResetDelay`.
        let r_b5 = reset_at_from("Resets in 500\u{00B5}s.", Some(now)).expect("U+00B5");
        assert_eq!(r_b5, now + TimeDelta::microseconds(500));

        let r_3bc = reset_at_from("Resets in 500\u{03BC}s.", Some(now)).expect("U+03BC");
        assert_eq!(r_3bc, now + TimeDelta::microseconds(500));

        let r_compound = reset_at_from("Resets in 1h2m3s4ms5us6ns.", Some(now)).expect("compound");
        assert_eq!(
            r_compound,
            now + TimeDelta::hours(1)
                + TimeDelta::minutes(2)
                + TimeDelta::seconds(3)
                + TimeDelta::milliseconds(4)
                + TimeDelta::microseconds(5)
                + TimeDelta::nanoseconds(6)
        );

        // Precedence: quotaResetTimeStamp > quotaResetDelay > retryDelay > Resets in
        let text = r#"quotaResetTimeStamp: "2026-12-05T00:00:00Z" quotaResetDelay: "60s" retryDelay: "10s" Resets in 5s."#;
        assert_eq!(
            reset_at_from(text, Some(now)),
            Some(Utc.with_ymd_and_hms(2026, 12, 5, 0, 0, 0).unwrap())
        );

        // Invalid `Resets in 4m42s_extra` or `Resets in 1s.2` rejected.
        assert_eq!(reset_at_from("Resets in 4m42s_extra", Some(now)), None);
        assert_eq!(reset_at_from("Resets in 1s.2", Some(now)), None);
    }

    #[test]
    fn missing_db_missing_table_invalid_session_id_and_rpc_auth_errors() {
        let (_tmp, shared) = setup_shared_root();
        let sid = "0d9c2b4e-1111-4222-8333-944455556666";

        // Invalid session IDs rejected.
        assert!(matches!(
            snapshot_baseline(&shared, "../escape"),
            Err(QuotaError::InvalidSessionId(_))
        ));
        assert!(matches!(
            snapshot_baseline(&shared, ""),
            Err(QuotaError::InvalidSessionId(_))
        ));

        // Missing DB yields prompt_start_idx = -1, and `refusal` still classifies cleanly.
        let base_missing = snapshot_baseline(&shared, sid).expect("missing db baseline");
        assert_eq!(base_missing.prompt_start_idx, -1);
        assert_eq!(base_missing.turn_start_idx, -1);
        assert!(base_missing.file_identity.is_none());
        assert_eq!(
            inspect_turn_outcome(&shared, &base_missing, Some("refusal"), false, None)
                .expect("refusal on missing db"),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: None
            }
        );

        // DB without `steps` table yields prompt_start_idx = -1.
        let db_path = shared.join("conversations").join(format!("{sid}.db"));
        {
            let conn = Connection::open(&db_path).expect("open empty db");
            conn.execute_batch("CREATE TABLE meta (k TEXT PRIMARY KEY)")
                .expect("create meta");
        }
        let base_no_table = snapshot_baseline(&shared, sid).expect("no steps table");
        assert_eq!(base_no_table.prompt_start_idx, -1);

        // RPC auth classification parity.
        assert_eq!(
            classify_rpc_auth_error(-32000, "Authentication required"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: false
            })
        );
        assert_eq!(
            classify_rpc_auth_error(-32603, "No browser is available here (no display)"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: false
            })
        );
        assert_eq!(classify_rpc_auth_error(-32603, "Internal error"), None);
        assert_eq!(
            classify_rpc_auth_error(-32000, "SUBSCRIPTION_REQUIRED: upgrade plan"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: true
            })
        );
    }

    #[test]
    fn symlink_junction_and_corrupt_db_protection_keeps_typed_refusal() {
        let (_tmp, shared) = setup_shared_root();
        let own = "e6aba774-5472-4277-b6ee-27b2e05570a7";
        let peer = "0d9c2b4e-1111-4222-8333-944455556666";

        append_steps(&shared, peer, &[(USER_INPUT, b"peer")]);
        let own_db = shared.join("conversations").join(format!("{own}.db"));
        let peer_db = shared.join("conversations").join(format!("{peer}.db"));

        // Corrupt DB rejects direct inspect while resilient fallback preserves typed refusal.
        fs::write(&own_db, "not a database").expect("write corrupt db");
        assert!(snapshot_baseline(&shared, own).is_err());
        assert_eq!(
            inspect_turn_outcome_resilient(&shared, None, Some("end_turn"), false, None),
            TurnOutcomeClassification::Completed
        );
        assert_eq!(
            inspect_turn_outcome_resilient(&shared, None, Some("refusal"), false, None),
            TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: None
            }
        );
        fs::remove_file(&own_db).expect("remove corrupt");

        // Test symlinked file on Unix (or Windows if symlink privilege exists; always test dangling/junction!).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&peer_db, &own_db).expect("symlink own -> peer");
            assert!(matches!(
                snapshot_baseline(&shared, own),
                Err(QuotaError::UntrustedSessionPath(_))
            ));
            let _ = fs::remove_file(&own_db);

            // Dangling symlink (path.exists() == false!) must also be rejected!
            let missing_target = shared.join("conversations").join("missing.db");
            std::os::unix::fs::symlink(&missing_target, &own_db).expect("dangling symlink");
            assert!(matches!(
                snapshot_baseline(&shared, own),
                Err(QuotaError::UntrustedSessionPath(_))
            ));
            let _ = fs::remove_file(&own_db);
        }

        // Test Windows NTFS junction on `conversations/` (works without admin or Developer Mode).
        #[cfg(windows)]
        {
            let _ = peer_db;
            let alt_shared = shared.parent().expect("parent").join("alt_shared");
            let alt_conv = alt_shared.join("conversations");
            let real_conv = shared.join("conversations");
            fs::create_dir_all(&alt_shared).expect("mkdir alt_shared");
            let status = std::process::Command::new("cmd")
                .arg("/c")
                .arg("mklink")
                .arg("/J")
                .arg(&alt_conv)
                .arg(&real_conv)
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J should succeed on Windows");
            assert!(matches!(
                snapshot_baseline(&alt_shared, peer),
                Err(QuotaError::UntrustedSessionPath(_))
            ));
            let _ = fs::remove_dir(&alt_conv);
        }

        // Retired planner done detection via `inspect_turn_outcome_detailed`.
        let sid_done = "11111111-2222-4333-8444-555555555555";
        let base_done = snapshot_baseline(&shared, sid_done).expect("baseline done");
        {
            let db_path = shared.join("conversations").join(format!("{sid_done}.db"));
            let conn = Connection::open(&db_path).expect("open done db");
            conn.execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, step_payload BLOB)",
            )
            .expect("create steps");
            conn.execute(
                "INSERT INTO steps VALUES (0, ?1, ?2, ?3)",
                rusqlite::params![
                    PLANNER_RESPONSE_STEP_TYPE,
                    DONE_STEP_STATUS,
                    b"all done".as_slice()
                ],
            )
            .expect("insert done step");
        }
        let detail = inspect_turn_outcome_detailed(&shared, &base_done, None, true, None)
            .expect("detailed outcome");
        assert_eq!(detail.classification, TurnOutcomeClassification::Completed);
        assert!(detail.retired_planner_done);

        // Continuity mismatch: removing or replacing DB between baseline and inspect is rejected.
        let base_present = snapshot_baseline(&shared, sid_done).expect("baseline with present db");
        assert!(base_present.file_identity.is_some());
        let db_done_path = shared.join("conversations").join(format!("{sid_done}.db"));
        fs::remove_file(&db_done_path).expect("remove db");
        assert!(matches!(
            inspect_turn_outcome(&shared, &base_present, Some("end_turn"), false, None),
            Err(QuotaError::UntrustedSessionPath(_))
        ));
    }

    #[test]
    fn classify_rpc_auth_error_ignores_proxy_and_transport_failures_while_keeping_real_auth_errors()
    {
        let transport_messages = [
            "Post \"https://oauth2.googleapis.com/token\": proxyconnect tcp: dial tcp 127.0.0.1:8080: connectex: No connection could be made because the target machine actively refused it.",
            "socks connect tcp 127.0.0.1:1080->oauth2.googleapis.com:443: EOF",
            "SOCKS5 handshake failed: authentication rejected",
            "Proxy Authentication Required (407)",
            "HTTP 407 from upstream proxy",
            "HTTP/1.1 407",
            "status=407",
            "(407)",
            "407 Proxy error",
            "Bad Proxy response during tunnel setup",
            "connectex: No connection could be made",
            "dial tcp 127.0.0.1:3128: connection refused",
            "dial tcp 10.0.0.5:8080: no route to host",
            "dial tcp 127.0.0.1:8080: i/o timeout",
            "read tcp 127.0.0.1:8080: unexpected EOF",
            "net/http: TLS handshake timeout",
            "dial tcp: network is unreachable",
            "x509: certificate signed by unknown authority",
            "tls: failed to verify certificate",
            "wsarecv: An existing connection was forcibly closed by the remote host.",
        ];

        for msg in transport_messages {
            assert!(
                is_proxy_or_transport_error(msg),
                "expected transport/proxy error detection for: {msg}"
            );
            assert_eq!(
                classify_rpc_auth_error(-32000, msg),
                None,
                "proxy/transport -32000 must NOT mark account unauthenticated: {msg}"
            );
        }

        // Incidental `407` tokens or numeric substrings containing `407` must not false-positive.
        for non_proxy_407_msg in [
            "Authentication required (request 40721)",
            "Authentication required (req_407)",
            "Authentication required at 12:34:56.407 UTC",
        ] {
            assert!(
                !is_proxy_or_transport_error(non_proxy_407_msg),
                "incidental 407 must NOT trigger proxy error detection: {non_proxy_407_msg}"
            );
            assert_eq!(
                classify_rpc_auth_error(-32000, non_proxy_407_msg),
                Some(TurnOutcomeClassification::AccountAuthFailed {
                    subscription_required: false,
                }),
                "incidental 407 must still classify as AccountAuthFailed: {non_proxy_407_msg}"
            );
        }

        // Real auth and subscription errors continue classifying identically.
        assert_eq!(
            classify_rpc_auth_error(-32000, "Authentication required"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: false,
            })
        );
        assert_eq!(
            classify_rpc_auth_error(-32603, "No browser is available here"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: false,
            })
        );
        assert_eq!(
            classify_rpc_auth_error(-32000, "SUBSCRIPTION_REQUIRED: upgrade plan"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: true,
            })
        );
        assert_eq!(
            classify_rpc_auth_error(-32603, "SUBSCRIPTION_REQUIRED: plan expired"),
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: true,
            })
        );
    }

    #[test]
    fn numeric_status_errors_media_errors_transport_lines_and_acp_32003_classify_accurately() {
        // 1. Numeric HTTP status error, including preceded by an ASCII uppercase protobuf length byte.
        let num_429 = classify_step_and_stop_reason(
            Some("end_turn"),
            Some("A429 (code 429): Too Many Requests; Resets in 10m"),
            false,
            Some(
                DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
        );
        assert!(matches!(
            num_429,
            TurnOutcomeClassification::QuotaExhausted {
                reset_at: Some(_),
                ..
            }
        ));

        let num_404 = classify_step_and_stop_reason(
            Some("end_turn"),
            Some("B404 (code 404): Model not found"),
            false,
            None,
        );
        assert_eq!(num_404, TurnOutcomeClassification::UnentitledModel404);

        // 2. INLINE_MEDIA_BUDGET_EXCEEDED and 400 INVALID_ARGUMENT INVALID_MEDIA -> BrokenSessionMedia.
        let media_budget = classify_step_and_stop_reason(
            Some("end_turn"),
            Some("mediaresolve: request inline media budget exceeded (32 MiB > 30 MiB)"),
            false,
            None,
        );
        assert!(matches!(
            media_budget,
            TurnOutcomeClassification::BrokenSessionMedia { .. }
        ));

        let invalid_media_go = classify_step_and_stop_reason(
            Some("end_turn"),
            Some("INVALID_ARGUMENT (code 400): bad attachment reason:INVALID_MEDIA"),
            false,
            None,
        );
        assert!(matches!(
            invalid_media_go,
            TurnOutcomeClassification::BrokenSessionMedia { .. }
        ));

        let invalid_media_json = classify_step_and_stop_reason(
            Some("end_turn"),
            Some(
                r#"INVALID_ARGUMENT (code 400): bad payload {"error":{"code":400,"status":"INVALID_ARGUMENT","details":[{"reason":"INVALID_MEDIA"}]}}"#,
            ),
            false,
            None,
        );
        assert!(matches!(
            invalid_media_json,
            TurnOutcomeClassification::BrokenSessionMedia { .. }
        ));

        // 3. Stream idle timeout / transport lines -> retryable ProviderError.
        let idle_timeout = classify_step_and_stop_reason(
            Some("end_turn"),
            Some("request failed: stream idle timeout"),
            true,
            None,
        );
        assert!(matches!(
            idle_timeout,
            TurnOutcomeClassification::ProviderError {
                retryable: true,
                ..
            }
        ));

        // 4. Expanded transport markers protect -32000 from false Unauthenticated.
        assert!(is_proxy_or_transport_error("write tcp: broken pipe"));
        assert!(is_proxy_or_transport_error("context deadline exceeded"));
        assert!(is_proxy_or_transport_error(
            "use of closed network connection"
        ));
        assert_eq!(
            classify_rpc_error(-32000, "stream idle timeout", None),
            None
        );

        // 5. ACP v1.36.0 -32003 QUOTA_EXCEEDED with data.resetsAt & data.details auth inspection.
        let quota_rpc = classify_rpc_error(
            -32003,
            "Quota exceeded",
            Some(&serde_json::json!({ "resetsAt": "2026-12-27T18:30:00Z" })),
        );
        assert_eq!(
            quota_rpc,
            Some(TurnOutcomeClassification::QuotaExhausted {
                group_hint: None,
                reset_at: Some(
                    DateTime::parse_from_rfc3339("2026-12-27T18:30:00Z")
                        .unwrap()
                        .with_timezone(&Utc)
                ),
            })
        );

        let data_sub = classify_rpc_error(
            -32603,
            "Internal error",
            Some(&serde_json::json!({ "details": "SUBSCRIPTION_REQUIRED" })),
        );
        assert_eq!(
            data_sub,
            Some(TurnOutcomeClassification::AccountAuthFailed {
                subscription_required: true,
            })
        );
    }
}
