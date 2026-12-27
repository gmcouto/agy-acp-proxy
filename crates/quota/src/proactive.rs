//! Proactive `agy usage --json` runner, RAII `UsageTokenGuard`, epoch-0 normalization,
//! multi-window exhaustion math, and pool-aggregated usage formatting.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

pub use agy_proxy_core::USAGE_SYNC_TEMP_PREFIX;
use agy_proxy_core::{
    AGY_UNIFIED_LOGIN_ENV, ANTIGRAVITY_APP_DATA_DIR, ANTIGRAVITY_USAGE_MIN_VERSION, AccountId,
    AccountRecord, CooldownRecord, CooldownScope, OAUTH_TOKEN_FILENAME,
    OAUTH_UNIFIED_SESSION_MARKER_FILENAME, OAUTH_UNIFIED_TOKEN_FILENAME, PoolGroupQuotaSummary,
    PoolUsageOutput, ProxyRuntimeConfig, QUOTA_GROUP_CLAUDE_GPT, QUOTA_GROUP_GEMINI,
    QuotaBucketSnapshot, QuotaSource, QuotaWindowKind, USAGE_TEMP_PREFIX, UsageBucketOutput,
    UsageCliOutput, UsageCommandOutput, UsageDataOutput, UsageGroupOutput,
    normalize_path_best_effort,
};
use agy_proxy_runtime::{
    EnvMode, IsolatedTempDir, ManagedAgyProcess, SpawnProcessConfig, build_spawn_env_for_platform,
    classify_agy_version, parse_agy_version,
};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use regex::Regex;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::QuotaError;

/// Default timeout for a single `agy usage --json` probe (`antigravityUsageLimits.ts`).
pub const DEFAULT_USAGE_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum stdout bytes buffered from `agy usage --json` (256 KiB).
pub const MAX_USAGE_STDOUT_BYTES: usize = 256 * 1024;

/// Maximum stderr bytes buffered from `agy usage --json` (16 KiB).
pub const MAX_USAGE_STDERR_BYTES: usize = 16 * 1024;

/// Canonical epoch-0 RFC3339 timestamp string emitted for untouched quota buckets.
pub const EPOCH_ZERO_RESET_TIME: &str = "1970-01-01T00:00:00Z";

const PROCESS_SHUTDOWN_GRACE: Duration = Duration::from_millis(200);

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);
static PLEASE_SIGN_IN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)please sign in").ok());

/// Successful result from probing a single account via `agy usage --json`.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountUsageProbeResult {
    /// Target account probed.
    pub account_id: AccountId,
    /// Normalized quota snapshots extracted from `agy usage --json`.
    pub buckets: Vec<QuotaBucketSnapshot>,
    /// Raw parsed `UsageCliOutput` envelope.
    pub cli_output: UsageCliOutput,
    /// UTC timestamp when the probe completed.
    pub observed_at: DateTime<Utc>,
}

/// Effective aggregated state of one `(account, quota_group)` pair.
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveGroupState {
    /// Minimum remaining fraction across all windows in the group (or `0.0` if in cooldown).
    pub effective_remaining: f64,
    /// `true` when under an active `*` / `group:<name>` cooldown or `effective_remaining <= threshold`.
    pub is_exhausted: bool,
    /// Earliest recovery timestamp (`max` across depleted windows or active cooldowns), if known.
    pub resets_at: Option<DateTime<Utc>>,
    /// `true` if at least one proactive bucket snapshot exists for this group.
    pub has_buckets: bool,
}

/// Opaque filesystem metadata snapshot used to detect whether an unmodified `agy` process updated
/// a token file without ever reading, parsing, hashing, or logging its contents.
///
/// Note: on coarse filesystem timestamp ticks (~15.6 ms Windows, ~1–4 ms Linux), an in-place
/// rewrite of identical byte length within a single tick could compare equal. In production, real
/// `agy usage --json` invocations take >100 ms; tests should use atomic rename or distinct lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMetadataSnapshot {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileMetadataSnapshot {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

/// RAII drop guard managing the ephemeral copy of an account's opaque OAuth token inside
/// `<account_home>/usage-home/.gemini/antigravity-cli/antigravity-oauth-token`.
///
/// `agy usage --json` ignores `GEMINI_HOME` and reads from `HOME` / `USERPROFILE`, so this guard
/// atomically copies the raw file bytes via `std::fs::copy` + temp/rename (`0o700` dirs / `0o600`
/// file on Unix) without ever reading, parsing, or logging the file contents, optionally syncs
/// back a refreshed opaque file if `agy usage --json` updated it, and removes the staged copy
/// Active OAuth token flavor inside an `agy` profile (`t3code/antigravityUsageLimits.ts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveOAuthTokenKind {
    /// Legacy `antigravity-oauth-token`.
    Legacy,
    /// Unified `antigravity-oauth-token-unified` selected by `antigravity-oauth-token-unified-session`.
    Unified,
}

/// Returns whether `AGY_UNIFIED_LOGIN` is enabled in `base_env` (enabled by default when unset,
/// or when set to `""`, `"1"`, `"true"`, or `"on"` case-insensitively).
pub fn allow_unified_login(base_env: &[(String, String)]) -> bool {
    let mut matched: Option<&str> = None;
    for (k, v) in base_env {
        if k.eq_ignore_ascii_case(AGY_UNIFIED_LOGIN_ENV) {
            matched = Some(v.as_str());
        }
    }
    match matched {
        None => true,
        Some(raw) => matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "" | "1" | "true" | "on"
        ),
    }
}

/// Returns whether `AGY_UNIFIED_LOGIN` is enabled in the current process environment.
pub fn allow_unified_login_from_env() -> bool {
    match std::env::var(AGY_UNIFIED_LOGIN_ENV) {
        Ok(raw) => matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "" | "1" | "true" | "on"
        ),
        Err(_) => true,
    }
}

/// Resolves the active opaque OAuth token file for `account_home` following `agy >= 1.5.30` and
/// `t3code/antigravityUsageLimits.ts`: when `allow_unified` is `true` and
/// `antigravity-oauth-token-unified-session` is present, strictly selects
/// `antigravity-oauth-token-unified` (never falling back to the legacy file); otherwise selects
/// `antigravity-oauth-token`.
pub fn resolve_active_oauth_token(
    account_home: &Path,
    allow_unified: bool,
) -> Option<(ActiveOAuthTokenKind, PathBuf)> {
    let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
    let unified_marker = acp_dir.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME);
    let (kind, path) = if allow_unified && fs::symlink_metadata(&unified_marker).is_ok() {
        (
            ActiveOAuthTokenKind::Unified,
            acp_dir.join(OAUTH_UNIFIED_TOKEN_FILENAME),
        )
    } else {
        (
            ActiveOAuthTokenKind::Legacy,
            acp_dir.join(OAUTH_TOKEN_FILENAME),
        )
    };
    let ok = fs::symlink_metadata(&path)
        .map(|meta| {
            !is_symlink_or_reparse(&path, &meta) && meta.file_type().is_file() && meta.len() > 0
        })
        .unwrap_or(false);
    ok.then_some((kind, path))
}

/// deterministically on `cleanup()` or `Drop`.
#[derive(Debug)]
pub struct UsageTokenGuard {
    account_home: PathBuf,
    allow_unified: bool,
    token_kind: ActiveOAuthTokenKind,
    src_token_path: PathBuf,
    src_snapshot: FileMetadataSnapshot,
    usage_home: PathBuf,
    usage_token_path: PathBuf,
    usage_marker_path: Option<PathBuf>,
    staged_snapshot: FileMetadataSnapshot,
    cleaned: bool,
}

impl UsageTokenGuard {
    /// Atomically stages the active opaque OAuth token (`antigravity-oauth-token` or
    /// `antigravity-oauth-token-unified` + session marker) into
    /// `<account_home>/usage-home/.gemini/antigravity-cli/` using the current process's
    /// `AGY_UNIFIED_LOGIN` setting.
    pub fn stage(account_home: &Path) -> Result<Self, QuotaError> {
        Self::stage_with_unified(account_home, allow_unified_login_from_env())
    }

    /// Variant of [`Self::stage`] accepting an explicit `allow_unified` flag (derived from
    /// [`allow_unified_login`] on the daemon/caller environment).
    pub fn stage_with_unified(
        account_home: &Path,
        allow_unified: bool,
    ) -> Result<Self, QuotaError> {
        let Some((token_kind, src_token)) = resolve_active_oauth_token(account_home, allow_unified)
        else {
            return Err(QuotaError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source OAuth token path is not a non-empty regular non-symlink file",
            )));
        };
        let src_meta = fs::symlink_metadata(&src_token)?;
        let src_snapshot = FileMetadataSnapshot::from_metadata(&src_meta);

        let usage_home = account_home.join("usage-home");
        let dot_gemini = usage_home.join(".gemini");
        let antigravity_cli = dot_gemini.join("antigravity-cli");
        ensure_private_dir(&usage_home)?;
        ensure_private_dir(&dot_gemini)?;
        ensure_private_dir(&antigravity_cli)?;

        let (token_filename, stale_filename) = match token_kind {
            ActiveOAuthTokenKind::Legacy => (OAUTH_TOKEN_FILENAME, OAUTH_UNIFIED_TOKEN_FILENAME),
            ActiveOAuthTokenKind::Unified => (OAUTH_UNIFIED_TOKEN_FILENAME, OAUTH_TOKEN_FILENAME),
        };
        let _ = remove_file_if_present(&antigravity_cli.join(stale_filename));
        let marker_raw_path = antigravity_cli.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME);
        if token_kind == ActiveOAuthTokenKind::Legacy {
            let _ = remove_file_if_present(&marker_raw_path);
        }

        let usage_token_path = antigravity_cli.join(token_filename);
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path =
            antigravity_cli.join(format!("{USAGE_TEMP_PREFIX}{}-{seq}", std::process::id()));

        if let Err(err) = fs::copy(&src_token, &temp_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(QuotaError::Io(err));
        }

        if let Err(err) = enforce_file_0600(&temp_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(QuotaError::Io(err));
        }

        if let Err(err) = fs::rename(&temp_path, &usage_token_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(QuotaError::Io(err));
        }

        if token_kind == ActiveOAuthTokenKind::Unified
            && let Err(err) =
                fs::write(&marker_raw_path, b"").and_then(|()| enforce_file_0600(&marker_raw_path))
        {
            let _ = fs::remove_file(&usage_token_path);
            let _ = fs::remove_file(&marker_raw_path);
            return Err(QuotaError::Io(err));
        }

        let staged_meta = match fs::symlink_metadata(&usage_token_path) {
            Ok(meta) => meta,
            Err(err) => {
                let _ = fs::remove_file(&usage_token_path);
                let _ = fs::remove_file(&marker_raw_path);
                return Err(QuotaError::Io(err));
            }
        };
        let staged_snapshot = FileMetadataSnapshot::from_metadata(&staged_meta);

        let clean_usage_home =
            normalize_path_best_effort(&usage_home).unwrap_or_else(|_| usage_home.clone());
        let clean_cli_dir = clean_usage_home.join(".gemini").join("antigravity-cli");
        let clean_token_path = clean_cli_dir.join(token_filename);
        let clean_marker_path = (token_kind == ActiveOAuthTokenKind::Unified)
            .then(|| clean_cli_dir.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME));

        Ok(Self {
            account_home: account_home.to_path_buf(),
            allow_unified,
            token_kind,
            src_token_path: src_token,
            src_snapshot,
            usage_home: clean_usage_home,
            usage_token_path: clean_token_path,
            usage_marker_path: clean_marker_path,
            staged_snapshot,
            cleaned: false,
        })
    }

    /// Returns the clean `usage-home` directory path (`HOME` / `USERPROFILE` for `agy usage`).
    pub fn usage_home(&self) -> &Path {
        &self.usage_home
    }

    /// Returns the staged token path inside `usage-home`.
    pub fn token_path(&self) -> &Path {
        &self.usage_token_path
    }

    /// Returns the flavor of the staged OAuth token (`Legacy` vs `Unified`).
    pub fn token_kind(&self) -> ActiveOAuthTokenKind {
        self.token_kind
    }

    /// If `agy usage --json` modified the staged opaque token file inside `usage-home`, atomically
    /// copies it back to `<account_home>/antigravity-acp/<active_token>` with `0o600`
    /// permissions, provided the source token file (and active token mode) was NOT concurrently
    /// modified or deleted.
    ///
    /// Returns `Ok(true)` when a refreshed token was synced back, or `Ok(false)` when no update
    /// was needed or sync-back was skipped to avoid clobbering concurrent changes.
    pub fn sync_back_if_refreshed(&self) -> Result<bool, QuotaError> {
        if self.cleaned {
            return Ok(false);
        }

        let staged_meta = match fs::symlink_metadata(&self.usage_token_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(QuotaError::Io(err)),
        };
        if is_symlink_or_reparse(&self.usage_token_path, &staged_meta)
            || !staged_meta.file_type().is_file()
            || staged_meta.len() == 0
        {
            return Ok(false);
        }

        let after_staged = FileMetadataSnapshot::from_metadata(&staged_meta);
        if after_staged == self.staged_snapshot {
            return Ok(false);
        }

        if !self.source_matches_snapshot() {
            return Ok(false);
        }

        let Some(parent) = self.src_token_path.parent() else {
            return Ok(false);
        };
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(
            "{USAGE_SYNC_TEMP_PREFIX}{}-{seq}",
            std::process::id()
        ));

        if let Err(err) = fs::copy(&self.usage_token_path, &temp_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(QuotaError::Io(err));
        }

        if let Err(err) = enforce_file_0600(&temp_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(QuotaError::Io(err));
        }

        // Narrow TOCTOU window: re-verify source is still the exact regular non-symlink file we
        // staged from before atomically replacing it.
        if !self.source_matches_snapshot() {
            let _ = fs::remove_file(&temp_path);
            return Ok(false);
        }

        if let Err(err) = fs::rename(&temp_path, &self.src_token_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(QuotaError::Io(err));
        }

        Ok(true)
    }

    fn source_matches_snapshot(&self) -> bool {
        let Some((current_kind, current_path)) =
            resolve_active_oauth_token(&self.account_home, self.allow_unified)
        else {
            return false;
        };
        if current_kind != self.token_kind || current_path != self.src_token_path {
            return false;
        }
        let Ok(meta) = fs::symlink_metadata(&self.src_token_path) else {
            return false;
        };
        if is_symlink_or_reparse(&self.src_token_path, &meta) || !meta.file_type().is_file() {
            return false;
        }
        FileMetadataSnapshot::from_metadata(&meta) == self.src_snapshot
    }

    /// Explicitly removes the staged token file (and unified session marker, if any) inside `usage-home`.
    pub fn cleanup(&mut self) -> Result<(), QuotaError> {
        if self.cleaned {
            return Ok(());
        }
        remove_file_if_present(&self.usage_token_path)?;
        if let Some(marker) = &self.usage_marker_path {
            remove_file_if_present(marker)?;
        }
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for UsageTokenGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let token_res = remove_file_if_present(&self.usage_token_path);
        let marker_res = self
            .usage_marker_path
            .as_ref()
            .map(|p| remove_file_if_present(p))
            .transpose();
        if let Err(err) = token_res {
            tracing::warn!(
                path = %self.usage_token_path.display(),
                error = %err,
                "failed to remove staged usage-home token file on drop"
            );
        } else if let Err(err) = marker_res {
            tracing::warn!(
                error = %err,
                "failed to remove staged usage-home unified marker file on drop"
            );
        } else {
            self.cleaned = true;
        }
    }
}

/// Removes any staged or leftover OAuth token / unified-session artifacts from
/// `<account_home>/usage-home/.gemini/antigravity-cli/` as well as any orphaned
/// `.antigravity-oauth-token.sync-*` temp files from `<account_home>/antigravity-acp/`
/// (never touching `<account_home>/antigravity-acp/antigravity-oauth-token*`).
pub fn purge_usage_home_tokens(account_home: &Path) -> Result<usize, QuotaError> {
    let cli_dir = usage_cli_dir(account_home);
    let mut removed = 0usize;

    for filename in [
        OAUTH_TOKEN_FILENAME,
        OAUTH_UNIFIED_TOKEN_FILENAME,
        OAUTH_UNIFIED_SESSION_MARKER_FILENAME,
    ] {
        let path = cli_dir.join(filename);
        if remove_file_if_present(&path)? {
            removed += 1;
        }
    }

    match fs::read_dir(&cli_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(USAGE_TEMP_PREFIX) && remove_file_if_present(&entry.path())?
                {
                    removed += 1;
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(QuotaError::Io(err)),
    }

    let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
    match fs::read_dir(&acp_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(USAGE_SYNC_TEMP_PREFIX)
                    && remove_file_if_present(&entry.path())?
                {
                    removed += 1;
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(QuotaError::Io(err)),
    }

    Ok(removed)
}

/// Returns `<account_home>/antigravity-acp/antigravity-oauth-token`.
pub fn account_token_path(account_home: &Path) -> PathBuf {
    account_home
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME)
}

/// Returns `true` when `account_home` has an active non-empty regular non-symlink OAuth token
/// (either unified or legacy per `AGY_UNIFIED_LOGIN` in `base_env`).
pub fn has_active_oauth_token(account_home: &Path, base_env: &[(String, String)]) -> bool {
    resolve_active_oauth_token(account_home, allow_unified_login(base_env)).is_some()
}

/// Returns `true` when `account_home` has an active non-empty, regular, non-symlink OAuth token
/// file (using the current process's `AGY_UNIFIED_LOGIN` setting).
pub fn has_regular_oauth_token(account_home: &Path) -> bool {
    resolve_active_oauth_token(account_home, allow_unified_login_from_env()).is_some()
}

fn usage_cli_dir(account_home: &Path) -> PathBuf {
    account_home
        .join("usage-home")
        .join(".gemini")
        .join("antigravity-cli")
}

/// Runs `<agy_bin> usage --json` in an isolated `usage-home` and isolated temp directory,
/// enforcing version checks, pre-spawn token checks, proxy environment configuration, bounded
/// stdout/stderr caps, and process-tree cleanup on timeout.
#[allow(clippy::too_many_arguments)]
pub async fn probe_account_usage(
    agy_bin: &Path,
    agy_version: Option<&str>,
    account_id: &AccountId,
    account_home: &Path,
    tmp_root: &Path,
    base_env: &[(String, String)],
    proxy: Option<&ProxyRuntimeConfig>,
    timeout: Duration,
) -> Result<AccountUsageProbeResult, QuotaError> {
    if let Some(raw_ver) = agy_version
        && let Some(parsed) = parse_agy_version(raw_ver)
    {
        let caps = classify_agy_version(&parsed);
        if !caps.supports_usage_cli {
            return Err(QuotaError::UnsupportedVersion(format!(
                "Update Antigravity to {ANTIGRAVITY_USAGE_MIN_VERSION} or newer to see limits (found {parsed})."
            )));
        }
    }

    let allow_unified = allow_unified_login(base_env);
    if resolve_active_oauth_token(account_home, allow_unified).is_none() {
        let _ = purge_usage_home_tokens(account_home);
        return Err(QuotaError::AuthRequired {
            account_id: account_id.clone(),
            message: "Sign in with Google to see Antigravity limits.".to_owned(),
            token_missing: true,
        });
    }

    let mut token_guard = UsageTokenGuard::stage_with_unified(account_home, allow_unified)?;
    let isolated_temp = IsolatedTempDir::create(tmp_root)?;
    let spawn_env = build_spawn_env_for_platform(
        base_env.iter().cloned(),
        EnvMode::Usage {
            usage_home: token_guard.usage_home(),
            temp_dir: isolated_temp.path(),
        },
        proxy,
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let mut proc_handle = ManagedAgyProcess::spawn_with_config(SpawnProcessConfig {
        executable: agy_bin,
        args: vec!["usage".into(), "--json".into()],
        cwd: token_guard.usage_home(),
        env: spawn_env,
        isolated_temp,
        stdin: Stdio::null(),
        stdout: Stdio::piped(),
        stderr: Stdio::piped(),
    })?;

    let stdout_pipe = proc_handle.take_stdout();
    let stderr_pipe = proc_handle.take_stderr();

    let run_result = tokio::time::timeout(timeout, async {
        let stdout_fut = read_capped_stream(stdout_pipe, MAX_USAGE_STDOUT_BYTES);
        let stderr_fut = read_capped_stream(stderr_pipe, MAX_USAGE_STDERR_BYTES);
        let wait_fut = proc_handle.wait();
        tokio::join!(stdout_fut, stderr_fut, wait_fut)
    })
    .await;

    let (stdout_cap, stderr_cap, status) = match run_result {
        Ok((stdout_res, stderr_res, wait_res)) => {
            let status = wait_res?;
            let stdout_cap = stdout_res?;
            let stderr_cap = stderr_res?;
            (stdout_cap, stderr_cap, status)
        }
        Err(_elapsed) => {
            let _ = proc_handle.graceful_shutdown(PROCESS_SHUTDOWN_GRACE).await;
            let _ = token_guard.cleanup();
            return Err(QuotaError::ProbeFailed(format!(
                "agy usage --json timed out after {}s",
                timeout.as_secs()
            )));
        }
    };

    if status.success() {
        if stdout_cap.truncated {
            let _ = token_guard.cleanup();
            return Err(QuotaError::ProbeFailed(format!(
                "agy usage --json stdout exceeded {MAX_USAGE_STDOUT_BYTES} bytes"
            )));
        }
        let now = Utc::now();
        let parsed = parse_usage_cli_output(account_id, &stdout_cap.text, now);
        match parsed {
            Ok((buckets, cli_output)) => {
                match token_guard.sync_back_if_refreshed() {
                    Ok(true) => {
                        tracing::debug!(
                            account_id = %account_id,
                            "synced refreshed OAuth token from usage-home back to account home"
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            account_id = %account_id,
                            error = %err,
                            "best-effort OAuth token sync-back from usage-home failed"
                        );
                    }
                }
                token_guard.cleanup()?;
                return Ok(AccountUsageProbeResult {
                    account_id: account_id.clone(),
                    buckets,
                    cli_output,
                    observed_at: now,
                });
            }
            Err(err) => {
                let _ = token_guard.cleanup();
                return Err(err);
            }
        }
    }

    let _ = token_guard.cleanup();

    let stderr_text = stderr_cap.text.trim();
    if PLEASE_SIGN_IN_RE
        .as_ref()
        .is_some_and(|re| re.is_match(stderr_text))
    {
        return Err(QuotaError::AuthRequired {
            account_id: account_id.clone(),
            message: "Sign in with Google to see Antigravity limits.".to_owned(),
            token_missing: false,
        });
    }

    if stderr_text.contains("unexpected argument \"usage\"") {
        return Err(QuotaError::UnsupportedVersion(format!(
            "Update Antigravity to {ANTIGRAVITY_USAGE_MIN_VERSION} or newer to see limits."
        )));
    }

    let code_detail = status
        .code()
        .map_or_else(|| "signal".to_owned(), |c| format!("exit code {c}"));
    let detail = if stderr_text.is_empty() {
        code_detail
    } else {
        format!("{code_detail}: {stderr_text}")
    };
    tracing::warn!(account_id = %account_id, exit_code = ?status.code(), "antigravity usage probe failed");
    Err(QuotaError::ProbeFailed(format!(
        "Could not read Antigravity limits ({detail})."
    )))
}

struct CappedStreamOutput {
    text: String,
    truncated: bool,
}

async fn read_capped_stream<R>(
    pipe: Option<R>,
    max_bytes: usize,
) -> Result<CappedStreamOutput, QuotaError>
where
    R: AsyncRead + Unpin,
{
    let Some(mut reader) = pipe else {
        return Ok(CappedStreamOutput {
            text: String::new(),
            truncated: false,
        });
    };

    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        // Keep draining after truncation so the child never stalls on a full pipe.
        if truncated {
            continue;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if n > remaining {
            out.extend_from_slice(&buf[..remaining]);
            truncated = true;
        } else {
            out.extend_from_slice(&buf[..n]);
        }
    }

    Ok(CappedStreamOutput {
        text: String::from_utf8_lossy(&out).into_owned(),
        truncated,
    })
}

/// Parses raw `agy usage --json` stdout into normalized [`QuotaBucketSnapshot`] entries and the
/// decoded [`UsageCliOutput`] envelope.
///
/// Mirrors `antigravityUsageLimits.ts`:
/// - Requires `status == "SUCCESS"` and `command.name == "usage"`.
/// - Skips buckets without finite `remaining_fraction`; clamps `[0.0, 1.0]`.
/// - Normalizes untouched epoch-0 timestamps (`timestamp_millis <= 0`) to `resets_at = None`.
/// - Fails with [`QuotaError::ProbeFailed`] if zero usable quota buckets were returned.
pub fn parse_usage_cli_output(
    account_id: &AccountId,
    raw_json: &str,
    now: DateTime<Utc>,
) -> Result<(Vec<QuotaBucketSnapshot>, UsageCliOutput), QuotaError> {
    let trimmed = raw_json.trim();
    let parsed: UsageCliOutput = serde_json::from_str(trimmed)
        .map_err(|err| QuotaError::ProbeFailed(format!("invalid usage JSON output: {err}")))?;

    if parsed.status != "SUCCESS" || parsed.command.name != "usage" {
        return Err(QuotaError::ProbeFailed(format!(
            "unexpected usage response status='{}', command='{}'",
            parsed.status, parsed.command.name
        )));
    }

    let mut snapshots = Vec::new();
    for group in &parsed.command.data.groups {
        let explicit_group_name = group
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let Some(buckets) = group.buckets.as_deref() else {
            continue;
        };

        for bucket in buckets {
            let Some(fraction) = bucket.remaining_fraction else {
                continue;
            };
            if !fraction.is_finite() {
                continue;
            }
            let group_name = explicit_group_name
                .map(str::to_owned)
                .unwrap_or_else(|| infer_group_name_from_bucket_id(&bucket.id));
            let clamped = fraction.clamp(0.0, 1.0);
            let window = QuotaWindowKind::from_wire_str(bucket.window.as_deref().unwrap_or(""));
            let resets_at = parse_non_epoch_reset_time(bucket.reset_time.as_deref());

            snapshots.push(QuotaBucketSnapshot {
                account_id: account_id.clone(),
                group_name,
                bucket_id: bucket.id.clone(),
                window,
                remaining_fraction: clamped,
                resets_at,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            });
        }
    }

    if snapshots.is_empty() {
        let all_empty_buckets = !parsed.command.data.groups.is_empty()
            && parsed
                .command
                .data
                .groups
                .iter()
                .all(|g| g.buckets.as_deref().unwrap_or(&[]).is_empty());
        let admin_managed = all_empty_buckets
            && parsed.command.data.groups.iter().any(|g| {
                g.description
                    .as_ref()
                    .and_then(|v| v.as_str())
                    .is_some_and(|desc| {
                        desc.to_ascii_lowercase()
                            .contains("contact your administrator for usage details")
                    })
            });
        if admin_managed {
            return Err(QuotaError::QuotaReportingUnsupported(
                "Managed Antigravity account does not report CLI usage limits (contact your administrator for usage details).".to_owned(),
            ));
        }
        return Err(QuotaError::ProbeFailed(
            "Antigravity did not return usable quota information.".to_owned(),
        ));
    }

    Ok((snapshots, parsed))
}

fn infer_group_name_from_bucket_id(bucket_id: &str) -> String {
    let lower = bucket_id.trim().to_ascii_lowercase();
    if lower.starts_with("gemini-") {
        QUOTA_GROUP_GEMINI.to_owned()
    } else if lower.starts_with("3p-") {
        QUOTA_GROUP_CLAUDE_GPT.to_owned()
    } else {
        "Antigravity".to_owned()
    }
}

fn parse_non_epoch_reset_time(raw: Option<&str>) -> Option<DateTime<Utc>> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let dt = DateTime::parse_from_rfc3339(trimmed)
        .ok()?
        .with_timezone(&Utc);
    // An untouched bucket emits `1970-01-01T00:00:00Z` (`timestamp_millis <= 0`).
    (dt.timestamp_millis() > 0).then_some(dt)
}

/// Computes the effective capacity and exhaustion state for `(account_id, group_name)` at `now`,
/// combining reactive cooldowns (`*` and `group:<group_name>`) with multi-window proactive buckets.
pub fn effective_group_state(
    account_id: &AccountId,
    group_name: &str,
    buckets: &[QuotaBucketSnapshot],
    active_cooldowns: &[CooldownRecord],
    proactive_switch_threshold: f64,
    now: DateTime<Utc>,
) -> EffectiveGroupState {
    let threshold = if proactive_switch_threshold.is_finite() {
        proactive_switch_threshold.clamp(0.0, 1.0)
    } else {
        0.0
    };

    let group_buckets: Vec<&QuotaBucketSnapshot> = buckets
        .iter()
        .filter(|b| b.account_id == *account_id && b.group_name == group_name)
        .collect();
    let has_buckets = !group_buckets.is_empty();

    let matching_cooldowns: Vec<&CooldownRecord> = active_cooldowns
        .iter()
        .filter(|cd| {
            cd.account_id == *account_id
                && cd.reset_at.is_none_or(|r| r > now)
                && match &cd.scope {
                    CooldownScope::Global => true,
                    CooldownScope::Group(g) => g == group_name,
                    CooldownScope::Model(_) => false,
                }
        })
        .collect();

    if !matching_cooldowns.is_empty() {
        let resets_at = matching_cooldowns.iter().filter_map(|cd| cd.reset_at).max();
        return EffectiveGroupState {
            effective_remaining: 0.0,
            is_exhausted: true,
            resets_at,
            has_buckets,
        };
    }

    if !has_buckets {
        return EffectiveGroupState {
            effective_remaining: 1.0,
            is_exhausted: false,
            resets_at: None,
            has_buckets: false,
        };
    }

    let mut min_fraction = f64::INFINITY;
    let mut depleted_reset: Option<DateTime<Utc>> = None;

    for bucket in group_buckets {
        let frac = if bucket.remaining_fraction.is_finite() {
            bucket.remaining_fraction.clamp(0.0, 1.0)
        } else {
            continue;
        };
        if frac < min_fraction {
            min_fraction = frac;
        }
        if frac <= threshold
            && let Some(reset) = bucket.resets_at
        {
            depleted_reset = Some(match depleted_reset {
                Some(prev) => prev.max(reset),
                None => reset,
            });
        }
    }

    if !min_fraction.is_finite() {
        return EffectiveGroupState {
            effective_remaining: 1.0,
            is_exhausted: false,
            resets_at: None,
            has_buckets: false,
        };
    }

    EffectiveGroupState {
        effective_remaining: min_fraction,
        is_exhausted: min_fraction <= threshold,
        resets_at: if min_fraction <= threshold {
            depleted_reset
        } else {
            None
        },
        has_buckets: true,
    }
}

/// Aggregates cached quota buckets and active reactive cooldowns across all enabled authenticated
/// accounts into [`PoolUsageOutput`] and [`UsageCliOutput`] matching `antigravityUsageLimits.ts`.
pub fn aggregate_pool_usage(
    accounts: &[AccountRecord],
    all_buckets: &[QuotaBucketSnapshot],
    active_cooldowns: &[CooldownRecord],
    agy_version: Option<&str>,
    now: DateTime<Utc>,
) -> PoolUsageOutput {
    let eligible_ids: HashSet<&AccountId> = accounts
        .iter()
        .filter(|acc| acc.enabled && acc.auth_status.is_authenticated())
        .map(|acc| &acc.id)
        .collect();
    let signed_in = !eligible_ids.is_empty();

    if let Some(raw_ver) = agy_version
        && let Some(parsed) = parse_agy_version(raw_ver)
    {
        let caps = classify_agy_version(&parsed);
        if !caps.supports_usage_cli {
            return PoolUsageOutput {
                supported: false,
                signed_in,
                unsupported_reason: Some(format!(
                    "Update Antigravity to {ANTIGRAVITY_USAGE_MIN_VERSION} or newer to see limits."
                )),
                accounts_included: 0,
                computed_at: now,
                cli_output: None,
            };
        }
    }

    if !signed_in {
        return PoolUsageOutput {
            supported: true,
            signed_in: false,
            unsupported_reason: Some("Sign in with Google to see Antigravity limits.".to_owned()),
            accounts_included: 0,
            computed_at: now,
            cli_output: None,
        };
    }

    let latest_buckets = deduplicate_latest_buckets(all_buckets, &eligible_ids);
    if latest_buckets.is_empty() {
        return PoolUsageOutput {
            supported: true,
            signed_in: true,
            unsupported_reason: None,
            accounts_included: 0,
            computed_at: now,
            cli_output: None,
        };
    }

    let cooldown_index = index_active_group_cooldowns(active_cooldowns, &eligible_ids, now);

    // Keyed by (group_name, bucket_id, window_wire) -> list of effective (remaining, future_reset)
    type BucketGroupKey = (String, String, String);
    type EffectiveWindowEntry = (f64, Option<DateTime<Utc>>);
    let mut grouped: BTreeMap<BucketGroupKey, Vec<EffectiveWindowEntry>> = BTreeMap::new();
    let mut included_accounts: HashSet<AccountId> = HashSet::new();

    for bucket in latest_buckets {
        included_accounts.insert(bucket.account_id.clone());
        let (eff_remaining, eff_reset) =
            effective_bucket_with_cooldown(&bucket, cooldown_index.get(&bucket.account_id), now);
        grouped
            .entry((
                bucket.group_name.clone(),
                bucket.bucket_id.clone(),
                bucket.window.as_wire_str().to_owned(),
            ))
            .or_default()
            .push((eff_remaining, eff_reset));
    }

    let mut groups_map: BTreeMap<String, Vec<UsageBucketOutput>> = BTreeMap::new();
    for ((group_name, bucket_id, window_wire), entries) in grouped {
        let count = entries.len();
        if count == 0 {
            continue;
        }
        let sum: f64 = entries.iter().map(|(rem, _)| *rem).sum();
        let mean = (sum / (count as f64)).clamp(0.0, 1.0);
        let earliest_future_reset = entries
            .iter()
            .filter_map(|(_, reset)| *reset)
            .filter(|ts| *ts > now)
            .min();

        let reset_time = earliest_future_reset
            .map(format_rfc3339_utc)
            .unwrap_or_else(|| EPOCH_ZERO_RESET_TIME.to_owned());

        let window_kind = QuotaWindowKind::from_wire_str(&window_wire);
        let bucket_out = UsageBucketOutput {
            id: bucket_id,
            name: default_bucket_display_name(&window_kind),
            window: Some(window_wire),
            remaining_fraction: Some(mean),
            reset_time: Some(reset_time),
        };
        groups_map.entry(group_name).or_default().push(bucket_out);
    }

    let groups: Vec<UsageGroupOutput> = groups_map
        .into_iter()
        .map(|(name, buckets)| UsageGroupOutput {
            name: Some(name),
            description: None,
            buckets: Some(buckets),
        })
        .collect();

    let cli_output = UsageCliOutput {
        conversation_id: String::new(),
        status: "SUCCESS".to_owned(),
        response: String::new(),
        command: UsageCommandOutput {
            name: "usage".to_owned(),
            data: UsageDataOutput {
                groups,
                extra: serde_json::Map::new(),
            },
        },
        extra: serde_json::Map::new(),
    };

    PoolUsageOutput {
        supported: true,
        signed_in: true,
        unsupported_reason: None,
        accounts_included: included_accounts.len(),
        computed_at: now,
        cli_output: Some(cli_output),
    }
}

/// Computes per-group pool quota summaries suitable for `PoolOverview.group_summaries`.
pub fn summarize_pool_groups(
    accounts: &[AccountRecord],
    all_buckets: &[QuotaBucketSnapshot],
    active_cooldowns: &[CooldownRecord],
    proactive_switch_threshold: f64,
    now: DateTime<Utc>,
) -> Vec<PoolGroupQuotaSummary> {
    let eligible_accounts: Vec<&AccountRecord> = accounts
        .iter()
        .filter(|acc| acc.enabled && acc.auth_status.is_authenticated())
        .collect();
    if eligible_accounts.is_empty() {
        return Vec::new();
    }

    let eligible_ids: HashSet<&AccountId> = eligible_accounts.iter().map(|a| &a.id).collect();
    let latest_buckets = deduplicate_latest_buckets(all_buckets, &eligible_ids);
    let cooldown_index = index_active_group_cooldowns(active_cooldowns, &eligible_ids, now);

    let mut group_names: HashSet<String> = HashSet::new();
    for b in &latest_buckets {
        group_names.insert(b.group_name.clone());
    }
    for cd in active_cooldowns {
        if eligible_ids.contains(&cd.account_id)
            && cd.reset_at.is_none_or(|r| r > now)
            && let CooldownScope::Group(g) = &cd.scope
        {
            group_names.insert(g.clone());
        }
    }

    let mut sorted_groups: Vec<String> = group_names.into_iter().collect();
    sorted_groups.sort();

    type WindowKey = (String, String);
    type WindowEntry = (f64, Option<DateTime<Utc>>);
    let mut summaries = Vec::with_capacity(sorted_groups.len());
    for group_name in sorted_groups {
        let mut window_acc: BTreeMap<WindowKey, Vec<WindowEntry>> = BTreeMap::new();
        for b in latest_buckets.iter().filter(|b| b.group_name == group_name) {
            let (eff_rem, eff_reset) =
                effective_bucket_with_cooldown(b, cooldown_index.get(&b.account_id), now);
            window_acc
                .entry((b.bucket_id.clone(), b.window.as_wire_str().to_owned()))
                .or_default()
                .push((eff_rem, eff_reset));
        }

        let windows: Vec<QuotaBucketSnapshot> = window_acc
            .into_iter()
            .filter_map(|((bucket_id, window_wire), entries)| {
                if entries.is_empty() {
                    return None;
                }
                let mean = (entries.iter().map(|(r, _)| *r).sum::<f64>() / (entries.len() as f64))
                    .clamp(0.0, 1.0);
                let earliest_reset = entries
                    .iter()
                    .filter_map(|(_, ts)| *ts)
                    .filter(|ts| *ts > now)
                    .min();
                Some(QuotaBucketSnapshot {
                    account_id: AccountId::from("pool"),
                    group_name: group_name.clone(),
                    bucket_id,
                    window: QuotaWindowKind::from_wire_str(&window_wire),
                    remaining_fraction: mean,
                    resets_at: earliest_reset,
                    source: QuotaSource::ProactiveUsageCli,
                    observed_at: now,
                })
            })
            .collect();

        let mut exhausted_accounts = 0usize;
        let mut earliest_reset_at: Option<DateTime<Utc>> = None;
        let mut total_accounts = 0usize;

        for acc in &eligible_accounts {
            let state = effective_group_state(
                &acc.id,
                &group_name,
                &latest_buckets,
                active_cooldowns,
                proactive_switch_threshold,
                now,
            );
            if state.has_buckets || state.is_exhausted {
                total_accounts += 1;
                if state.is_exhausted {
                    exhausted_accounts += 1;
                    if let Some(ts) = state.resets_at.filter(|ts| *ts > now) {
                        earliest_reset_at = Some(match earliest_reset_at {
                            Some(prev) => prev.min(ts),
                            None => ts,
                        });
                    }
                }
            }
        }

        let min_remaining_fraction = windows
            .iter()
            .map(|w| w.remaining_fraction)
            .fold(f64::INFINITY, f64::min);
        let min_remaining_fraction = if min_remaining_fraction.is_finite() {
            min_remaining_fraction
        } else if exhausted_accounts > 0 {
            0.0
        } else {
            1.0
        };

        summaries.push(PoolGroupQuotaSummary {
            group_name,
            windows,
            min_remaining_fraction,
            earliest_reset_at,
            exhausted_accounts,
            total_accounts,
        });
    }

    summaries
}

#[derive(Default)]
struct AccountGroupCooldowns {
    global: Option<Option<DateTime<Utc>>>,
    groups: HashMap<String, Option<DateTime<Utc>>>,
}

fn index_active_group_cooldowns(
    cooldowns: &[CooldownRecord],
    eligible_ids: &HashSet<&AccountId>,
    now: DateTime<Utc>,
) -> HashMap<AccountId, AccountGroupCooldowns> {
    let mut index: HashMap<AccountId, AccountGroupCooldowns> = HashMap::new();
    for cd in cooldowns {
        if !eligible_ids.contains(&cd.account_id) || cd.reset_at.is_some_and(|r| r <= now) {
            continue;
        }
        let entry = index.entry(cd.account_id.clone()).or_default();
        match &cd.scope {
            CooldownScope::Global => {
                entry.global = Some(match entry.global {
                    Some(prev) => max_opt_utc(prev, cd.reset_at),
                    None => cd.reset_at,
                });
            }
            CooldownScope::Group(group) => {
                let prev = entry.groups.get(group).copied().flatten();
                entry
                    .groups
                    .insert(group.clone(), max_opt_utc(prev, cd.reset_at));
            }
            CooldownScope::Model(_) => {}
        }
    }
    index
}

fn effective_bucket_with_cooldown(
    bucket: &QuotaBucketSnapshot,
    cooldowns: Option<&AccountGroupCooldowns>,
    now: DateTime<Utc>,
) -> (f64, Option<DateTime<Utc>>) {
    let raw_rem = if bucket.remaining_fraction.is_finite() {
        bucket.remaining_fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let bucket_future_reset = bucket.resets_at.filter(|ts| *ts > now);

    let Some(cd) = cooldowns else {
        return (raw_rem, bucket_future_reset);
    };

    let group_cd = cd.groups.get(&bucket.group_name).copied();
    if cd.global.is_some() || group_cd.is_some() {
        let cd_reset = max_opt_utc(cd.global.flatten(), group_cd.flatten()).filter(|ts| *ts > now);
        return (0.0, cd_reset.or(bucket_future_reset));
    }

    (raw_rem, bucket_future_reset)
}

fn deduplicate_latest_buckets(
    all_buckets: &[QuotaBucketSnapshot],
    eligible_ids: &HashSet<&AccountId>,
) -> Vec<QuotaBucketSnapshot> {
    let mut latest: HashMap<(AccountId, String, String, String), QuotaBucketSnapshot> =
        HashMap::new();
    for bucket in all_buckets {
        if !eligible_ids.contains(&bucket.account_id) || !bucket.remaining_fraction.is_finite() {
            continue;
        }
        let key = (
            bucket.account_id.clone(),
            bucket.group_name.clone(),
            bucket.bucket_id.clone(),
            bucket.window.as_wire_str().to_owned(),
        );
        match latest.get(&key) {
            Some(existing) if existing.observed_at > bucket.observed_at => {}
            _ => {
                let mut cloned = bucket.clone();
                cloned.remaining_fraction = cloned.remaining_fraction.clamp(0.0, 1.0);
                cloned.resets_at = cloned.resets_at.filter(|ts| ts.timestamp_millis() > 0);
                latest.insert(key, cloned);
            }
        }
    }
    latest.into_values().collect()
}

fn default_bucket_display_name(window: &QuotaWindowKind) -> Option<String> {
    match window {
        QuotaWindowKind::FiveHour => Some("Five Hour Limit Remaining".to_owned()),
        QuotaWindowKind::Weekly => Some("Weekly Limit Remaining".to_owned()),
        QuotaWindowKind::Other(label) => {
            let trimmed = label.trim();
            (!trimmed.is_empty()).then(|| format!("{trimmed} Limit Remaining"))
        }
    }
}

fn format_rfc3339_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Formats UTC timestamp `0` (`1970-01-01T00:00:00Z`) for untouched buckets.
pub fn epoch_zero_utc() -> DateTime<Utc> {
    Utc.timestamp_nanos(0)
}

fn max_opt_utc(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), QuotaError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(path, &meta) || !meta.file_type().is_dir())
    {
        return Err(QuotaError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "expected regular directory at '{}', found link or non-dir",
                path.display()
            ),
        )));
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn enforce_file_0600(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn remove_file_if_present(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

pub(crate) fn is_symlink_or_reparse(path: &Path, meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let _ = path;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_core::{
        AuthStatus, CooldownReason, QUOTA_GROUP_CLAUDE_GPT, QUOTA_GROUP_GEMINI,
        resolve_mock_agy_bin,
    };
    use tempfile::TempDir;

    fn make_account(id: &str, rank: i64, enabled: bool, auth: AuthStatus) -> AccountRecord {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap();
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
            auth_status: auth,
            gemini_home: PathBuf::from(format!("/tmp/accounts/{id}")),
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    fn write_account_token(account_home: &Path, content: &str) {
        let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
        fs::create_dir_all(&acp_dir).expect("mkdir acp_dir");
        fs::write(acp_dir.join(OAUTH_TOKEN_FILENAME), content).expect("write token");
    }

    #[test]
    fn usage_token_guard_stages_and_cleans_up_on_drop_and_early_return() {
        let tmp = TempDir::new().expect("tempdir");
        let account_home = tmp.path().join("acct-1");
        write_account_token(&account_home, "opaque-secret-token-bytes");

        let staged_path = {
            let mut guard = UsageTokenGuard::stage(&account_home).expect("stage");
            let staged = guard.token_path().to_path_buf();
            assert!(staged.is_file());
            assert_eq!(
                fs::read_to_string(&staged).expect("read staged"),
                "opaque-secret-token-bytes"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let file_mode = fs::metadata(&staged).expect("meta").permissions().mode() & 0o777;
                assert_eq!(file_mode, 0o600);
                let dir_mode = fs::metadata(staged.parent().expect("parent"))
                    .expect("dir meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(dir_mode, 0o700);
            }
            guard.cleanup().expect("explicit cleanup");
            assert!(!staged.exists());
            staged
        };
        assert!(!staged_path.exists());

        // Early return / Drop without calling cleanup() still removes the token file.
        let staged_on_drop = {
            let guard = UsageTokenGuard::stage(&account_home).expect("stage 2");
            let staged = guard.token_path().to_path_buf();
            assert!(staged.is_file());
            staged
        };
        assert!(!staged_on_drop.exists());

        // purge_usage_home_tokens cleans stale tokens and .tmp-* leftovers.
        let cli_dir = usage_cli_dir(&account_home);
        fs::create_dir_all(&cli_dir).expect("mkdir cli_dir");
        fs::write(cli_dir.join(OAUTH_TOKEN_FILENAME), "stale").expect("stale");
        fs::write(cli_dir.join(format!("{USAGE_TEMP_PREFIX}999-1")), "tmp").expect("tmp");
        let purged = purge_usage_home_tokens(&account_home).expect("purge");
        assert_eq!(purged, 2);
        assert!(!cli_dir.join(OAUTH_TOKEN_FILENAME).exists());
    }

    #[test]
    fn parse_usage_cli_output_matches_t3code_fixture_and_epoch0_normalization() {
        let sample = r#"{
          "conversation_id": "",
          "status": "SUCCESS",
          "response": "",
          "command": {
            "name": "usage",
            "data": {
              "groups": [
                {
                  "name": "Gemini Models",
                  "buckets": [
                    {
                      "id": "gemini-weekly",
                      "name": "Weekly Limit Remaining",
                      "window": "weekly",
                      "remaining_fraction": 0.4327886402606964,
                      "reset_time": "2026-12-08T06:54:52Z"
                    },
                    {
                      "id": "gemini-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "remaining_fraction": 0,
                      "reset_time": "2026-12-02T20:37:12Z"
                    }
                  ]
                },
                {
                  "name": "Claude and GPT models",
                  "buckets": [
                    {
                      "id": "3p-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "remaining_fraction": 1.5,
                      "reset_time": "1970-01-01T00:00:00Z"
                    },
                    {
                      "id": "missing-frac",
                      "window": "5h"
                    }
                  ]
                }
              ]
            }
          }
        }"#;

        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        let acct = AccountId::from("acct-1");
        let (buckets, _cli) = parse_usage_cli_output(&acct, sample, now).expect("parse usage");
        assert_eq!(buckets.len(), 3);

        let weekly = buckets
            .iter()
            .find(|b| b.bucket_id == "gemini-weekly")
            .expect("weekly");
        assert!((weekly.remaining_fraction - 0.4327886402606964).abs() < 1e-12);
        assert_eq!(
            weekly.resets_at,
            Some(Utc.with_ymd_and_hms(2026, 12, 8, 6, 54, 52).unwrap())
        );

        let g5h = buckets
            .iter()
            .find(|b| b.bucket_id == "gemini-5h")
            .expect("5h");
        assert_eq!(g5h.remaining_fraction, 0.0);
        assert_eq!(
            g5h.resets_at,
            Some(Utc.with_ymd_and_hms(2026, 12, 2, 20, 37, 12).unwrap())
        );

        // Epoch-0 reset_time MUST normalize to None, and fraction > 1.0 clamps to 1.0.
        let claude = buckets
            .iter()
            .find(|b| b.bucket_id == "3p-5h")
            .expect("3p-5h");
        assert_eq!(claude.remaining_fraction, 1.0);
        assert_eq!(claude.resets_at, None);

        // Empty / invalid statuses fail as ProbeFailed.
        assert!(
            parse_usage_cli_output(
                &acct,
                r#"{"status":"SUCCESS","command":{"name":"usage","data":{}}}"#,
                now
            )
            .is_err()
        );
        assert!(
            parse_usage_cli_output(
                &acct,
                r#"{"status":"ERROR","command":{"name":"usage","data":{"groups":[]}}}"#,
                now
            )
            .is_err()
        );
    }

    #[test]
    fn effective_group_state_handles_multi_window_and_cooldown_overrides() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        let reset_5h = Utc.with_ymd_and_hms(2026, 12, 4, 6, 0, 0).unwrap();
        let reset_weekly = Utc.with_ymd_and_hms(2026, 12, 8, 6, 0, 0).unwrap();
        let acct = AccountId::from("acct-1");

        // 5h exhausted + weekly healthy -> exhausted until 5h reset (not weekly reset!).
        let buckets = vec![
            QuotaBucketSnapshot {
                account_id: acct.clone(),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.0,
                resets_at: Some(reset_5h),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: acct.clone(),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-weekly".to_owned(),
                window: QuotaWindowKind::Weekly,
                remaining_fraction: 0.45,
                resets_at: Some(reset_weekly),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
        ];

        let state = effective_group_state(&acct, QUOTA_GROUP_GEMINI, &buckets, &[], 0.0, now);
        assert_eq!(state.effective_remaining, 0.0);
        assert!(state.is_exhausted);
        assert_eq!(state.resets_at, Some(reset_5h));

        // Both depleted -> max(resets_at) = reset_weekly.
        let mut both_depleted = buckets.clone();
        both_depleted[1].remaining_fraction = 0.0;
        let state_both =
            effective_group_state(&acct, QUOTA_GROUP_GEMINI, &both_depleted, &[], 0.0, now);
        assert_eq!(state_both.resets_at, Some(reset_weekly));

        // Healthy buckets overridden by active group cooldown -> 0.0 until cooldown reset.
        let mut healthy = buckets;
        healthy[0].remaining_fraction = 0.80;
        let cd_reset = Utc.with_ymd_and_hms(2026, 12, 4, 2, 0, 0).unwrap();
        let cooldowns = vec![CooldownRecord {
            account_id: acct.clone(),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::RateLimited429,
            reset_at: Some(cd_reset),
            created_at: now,
        }];
        let state_cd =
            effective_group_state(&acct, QUOTA_GROUP_GEMINI, &healthy, &cooldowns, 0.0, now);
        assert_eq!(state_cd.effective_remaining, 0.0);
        assert!(state_cd.is_exhausted);
        assert_eq!(state_cd.resets_at, Some(cd_reset));

        // Global cooldown overrides any group.
        let global_cd = vec![CooldownRecord {
            account_id: acct.clone(),
            scope: CooldownScope::Global,
            reason: CooldownReason::ValidationRequired,
            reset_at: None,
            created_at: now,
        }];
        let state_global = effective_group_state(
            &acct,
            QUOTA_GROUP_CLAUDE_GPT,
            &healthy,
            &global_cd,
            0.0,
            now,
        );
        assert_eq!(state_global.effective_remaining, 0.0);
        assert!(state_global.is_exhausted);
        assert_eq!(state_global.resets_at, None);
    }

    #[test]
    fn aggregate_pool_usage_handles_55_accounts_cooldowns_and_epoch0() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        let future_reset_early = Utc.with_ymd_and_hms(2026, 12, 4, 3, 0, 0).unwrap();
        let future_reset_late = Utc.with_ymd_and_hms(2026, 12, 4, 5, 0, 0).unwrap();

        let mut accounts = Vec::new();
        let mut buckets = Vec::new();
        let mut cooldowns = Vec::new();

        // 55 enabled authenticated accounts, plus 2 disabled/unauthenticated excluded accounts.
        for i in 0..55usize {
            let id = format!("acct-{i:02}");
            accounts.push(make_account(&id, i as i64, true, AuthStatus::Authenticated));

            // First 15 accounts have 0.0 in gemini-5h (or reactive cooldown), remaining 40 have 1.0.
            let g_frac = if i < 10 { 0.0 } else { 1.0 };
            let g_reset = if i < 10 {
                Some(if i == 0 {
                    future_reset_early
                } else {
                    future_reset_late
                })
            } else {
                None
            };
            buckets.push(QuotaBucketSnapshot {
                account_id: AccountId::from(id.as_str()),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: g_frac,
                resets_at: g_reset,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            });

            // Untouched Claude bucket (epoch-0 -> resets_at = None) across all 55 accounts.
            buckets.push(QuotaBucketSnapshot {
                account_id: AccountId::from(id.as_str()),
                group_name: QUOTA_GROUP_CLAUDE_GPT.to_owned(),
                bucket_id: "3p-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 1.0,
                resets_at: None,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            });
        }

        // Reactive cooldowns:
        // - acct-10 has Group(Gemini) cooldown -> overrides 1.0 -> 0.0 until future_reset_early
        // - acct-11 has Global cooldown -> overrides BOTH Gemini & Claude -> 0.0
        // - acct-12 has Model cooldown -> must NOT zero out quota group!
        cooldowns.push(CooldownRecord {
            account_id: AccountId::from("acct-10"),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::RateLimited429,
            reset_at: Some(future_reset_early),
            created_at: now,
        });
        cooldowns.push(CooldownRecord {
            account_id: AccountId::from("acct-11"),
            scope: CooldownScope::Global,
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(future_reset_late),
            created_at: now,
        });
        cooldowns.push(CooldownRecord {
            account_id: AccountId::from("acct-12"),
            scope: CooldownScope::Model("gemini-3-pro".to_owned()),
            reason: CooldownReason::UnentitledModel404,
            reset_at: None,
            created_at: now,
        });

        // Disabled & unauthenticated accounts must be ignored completely.
        accounts.push(make_account(
            "disabled",
            99,
            false,
            AuthStatus::Authenticated,
        ));
        accounts.push(make_account(
            "unauthed",
            100,
            true,
            AuthStatus::Unauthenticated,
        ));
        buckets.push(QuotaBucketSnapshot {
            account_id: AccountId::from("disabled"),
            group_name: QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: QuotaWindowKind::FiveHour,
            remaining_fraction: 0.0,
            resets_at: Some(Utc.with_ymd_and_hms(2026, 12, 4, 1, 5, 0).unwrap()),
            source: QuotaSource::ProactiveUsageCli,
            observed_at: now,
        });

        let pool = aggregate_pool_usage(&accounts, &buckets, &cooldowns, Some("1.5.22"), now);
        assert!(pool.supported);
        assert!(pool.signed_in);
        assert_eq!(pool.accounts_included, 55);

        let cli = pool.cli_output.expect("cli output");
        assert_eq!(cli.status, "SUCCESS");
        assert_eq!(cli.command.name, "usage");

        let gemini_group = cli
            .command
            .data
            .groups
            .iter()
            .find(|g| g.name.as_deref() == Some(QUOTA_GROUP_GEMINI))
            .expect("gemini group");
        let gemini_bucket = &gemini_group.buckets.as_ref().expect("buckets")[0];
        // 55 - 12 (0..10 proactive + acct-10 + acct-11 reactive) = 43 at 1.0
        let expected_gemini_mean = 43.0 / 55.0;
        assert!(
            (gemini_bucket.remaining_fraction.expect("mean") - expected_gemini_mean).abs() < 1e-12
        );
        assert_eq!(
            gemini_bucket.reset_time.as_deref(),
            Some("2026-12-04T03:00:00Z")
        );

        let claude_group = cli
            .command
            .data
            .groups
            .iter()
            .find(|g| g.name.as_deref() == Some(QUOTA_GROUP_CLAUDE_GPT))
            .expect("claude group");
        let claude_bucket = &claude_group.buckets.as_ref().expect("buckets")[0];
        // acct-11 has Global cooldown -> 54/55
        let expected_claude_mean = 54.0 / 55.0;
        assert!(
            (claude_bucket.remaining_fraction.expect("mean") - expected_claude_mean).abs() < 1e-12
        );
        // acct-11 global cooldown carries future_reset_late
        assert_eq!(
            claude_bucket.reset_time.as_deref(),
            Some("2026-12-04T05:00:00Z")
        );

        // Version < 1.5.22 -> supported: false.
        let unsupported =
            aggregate_pool_usage(&accounts, &buckets, &cooldowns, Some("1.5.21"), now);
        assert!(!unsupported.supported);
        assert!(unsupported.signed_in);
        assert!(unsupported.cli_output.is_none());

        // Zero enabled authenticated accounts -> signed_in: false.
        let signed_out =
            aggregate_pool_usage(&accounts[55..], &buckets, &cooldowns, Some("1.5.22"), now);
        assert!(signed_out.supported);
        assert!(!signed_out.signed_in);
        assert!(signed_out.cli_output.is_none());
    }

    #[tokio::test]
    async fn probe_account_usage_against_mock_agy_covers_success_errors_and_guard_cleanup() {
        let mock_agy = resolve_mock_agy_bin().expect("resolve mock-agy");
        let tmp = TempDir::new().expect("tempdir");
        let tmp_root = tmp.path().join("tmp");
        let acct_id = AccountId::from("acct-mock");

        // 1. Missing token before spawning -> cleans stale usage-home token & returns AuthRequired.
        let acct_missing = tmp.path().join("acct-missing");
        let stale_cli = usage_cli_dir(&acct_missing);
        fs::create_dir_all(&stale_cli).expect("mkdir stale");
        fs::write(stale_cli.join(OAUTH_TOKEN_FILENAME), "stale").expect("write stale");
        let err_missing = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_missing,
            &tmp_root,
            &[],
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("missing token must fail");
        assert!(err_missing.is_auth_required());
        assert!(!stale_cli.join(OAUTH_TOKEN_FILENAME).exists());

        // 2. Known version < 1.5.22 -> UnsupportedVersion without spawning.
        let acct_ok = tmp.path().join("acct-ok");
        write_account_token(&acct_ok, "valid-tok");
        let err_old_ver = probe_account_usage(
            &mock_agy,
            Some("1.5.21"),
            &acct_id,
            &acct_ok,
            &tmp_root,
            &[],
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("1.5.21 must fail");
        assert!(err_old_ver.is_unsupported_version());

        // 3. Unversioned runtime rejecting `usage` (`mock-agy` with version 1.5.16) -> UnsupportedVersion.
        let base_env_1516 = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            r#"{"version":"1.5.16"}"#.to_owned(),
        )];
        let err_unversioned_old = probe_account_usage(
            &mock_agy,
            None,
            &acct_id,
            &acct_ok,
            &tmp_root,
            &base_env_1516,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("1.5.16 unexpected argument usage");
        assert!(err_unversioned_old.is_unsupported_version());
        assert!(
            !usage_cli_dir(&acct_ok).join(OAUTH_TOKEN_FILENAME).exists(),
            "token guard must clean up after error"
        );

        // 4. Stderr `Please sign in` -> AuthRequired.
        let base_env_sign_in = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            r#"{"version":"1.5.22","usage_error":{"exit_code":1,"stderr":"Error: Please sign in to view account usage."}}"#.to_owned(),
        )];
        let err_sign_in = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_ok,
            &tmp_root,
            &base_env_sign_in,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("please sign in");
        assert!(err_sign_in.is_auth_required());

        // 5. Generic error -> ProbeFailed.
        let base_env_fail = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            r#"{"version":"1.5.22","usage_error":{"exit_code":1,"stderr":"Error: network unreachable"}}"#
                .to_owned(),
        )];
        let err_fail = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_ok,
            &tmp_root,
            &base_env_fail,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("network error");
        assert!(err_fail.is_probe_failed());

        // 6. Successful probe against mock-agy 1.5.22 + epoch-0 untouched bucket + guard cleaned up.
        let base_env_ok = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            r#"{"version":"1.5.22"}"#.to_owned(),
        )];
        let ok = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_ok,
            &tmp_root,
            &base_env_ok,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect("probe success");
        assert_eq!(ok.buckets.len(), 3);
        let claude = ok
            .buckets
            .iter()
            .find(|b| b.bucket_id == "3p-5h")
            .expect("3p-5h");
        assert_eq!(claude.resets_at, None);
        assert!(
            !usage_cli_dir(&acct_ok).join(OAUTH_TOKEN_FILENAME).exists(),
            "token guard must remove staged token after success"
        );

        // 7. Tiny timeout triggers process-tree kill and cleans up token guard cleanly.
        let err_timeout = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_ok,
            &tmp_root,
            &base_env_ok,
            None,
            Duration::from_nanos(1),
        )
        .await
        .expect_err("1ns timeout should expire");
        assert!(err_timeout.is_probe_failed());
        assert!(
            !usage_cli_dir(&acct_ok).join(OAUTH_TOKEN_FILENAME).exists(),
            "token guard must clean up after timeout"
        );
    }

    #[test]
    fn aggregate_pool_usage_exhausted_pool_selects_earliest_future_reset_and_ignores_past() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        let past = Utc.with_ymd_and_hms(2026, 12, 4, 0, 55, 0).unwrap();
        let earliest_future = Utc.with_ymd_and_hms(2026, 12, 4, 1, 20, 0).unwrap();
        let later_future = Utc.with_ymd_and_hms(2026, 12, 4, 3, 0, 0).unwrap();

        let accounts = vec![
            make_account("acct-1", 0, true, AuthStatus::Authenticated),
            make_account("acct-2", 1, true, AuthStatus::Authenticated),
            make_account("acct-3", 2, true, AuthStatus::Authenticated),
            make_account("acct-4", 3, true, AuthStatus::Authenticated),
        ];
        let buckets = vec![
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-1"),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.0,
                resets_at: Some(past),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-2"),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.0,
                resets_at: Some(now),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-3"),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.0,
                resets_at: Some(later_future),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-4"),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.0,
                resets_at: Some(earliest_future),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
        ];

        let pool = aggregate_pool_usage(&accounts, &buckets, &[], Some("1.5.22"), now);
        assert_eq!(pool.accounts_included, 4);
        let cli = pool.cli_output.expect("cli output");
        let bucket = &cli.command.data.groups[0]
            .buckets
            .as_ref()
            .expect("buckets")[0];
        assert_eq!(bucket.remaining_fraction, Some(0.0));
        assert_eq!(bucket.reset_time.as_deref(), Some("2026-12-04T01:20:00Z"));

        // When all exhausted accounts have only past / `<= now` reset timestamps, reset_time falls
        // back to epoch-0.
        let all_past_pool =
            aggregate_pool_usage(&accounts[..2], &buckets[..2], &[], Some("1.5.22"), now);
        let all_past_cli = all_past_pool.cli_output.expect("cli");
        let all_past_bucket = &all_past_cli.command.data.groups[0]
            .buckets
            .as_ref()
            .expect("buckets")[0];
        assert_eq!(all_past_bucket.remaining_fraction, Some(0.0));
        assert_eq!(
            all_past_bucket.reset_time.as_deref(),
            Some(EPOCH_ZERO_RESET_TIME)
        );

        // Active reactive cooldown with an earlier future timestamp also wins over later bucket
        // resets while still ignoring past bucket timestamps.
        let cd_reset = Utc.with_ymd_and_hms(2026, 12, 4, 1, 10, 0).unwrap();
        let cooldowns = vec![CooldownRecord {
            account_id: AccountId::from("acct-1"),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::RateLimited429,
            reset_at: Some(cd_reset),
            created_at: now,
        }];
        let pool_with_cd =
            aggregate_pool_usage(&accounts, &buckets, &cooldowns, Some("1.5.22"), now);
        let cli_with_cd = pool_with_cd.cli_output.expect("cli with cd");
        let bucket_with_cd = &cli_with_cd.command.data.groups[0]
            .buckets
            .as_ref()
            .expect("buckets")[0];
        assert_eq!(bucket_with_cd.remaining_fraction, Some(0.0));
        assert_eq!(
            bucket_with_cd.reset_time.as_deref(),
            Some("2026-12-04T01:10:00Z")
        );
    }

    #[test]
    fn aggregate_pool_usage_all_untouched_epoch0_returns_full_mean_and_epoch0_reset_time() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        let accounts = vec![
            make_account("acct-1", 0, true, AuthStatus::Authenticated),
            make_account("acct-2", 1, true, AuthStatus::Authenticated),
            make_account("acct-3", 2, true, AuthStatus::Authenticated),
        ];
        let buckets = vec![
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-1"),
                group_name: QUOTA_GROUP_CLAUDE_GPT.to_owned(),
                bucket_id: "3p-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 1.0,
                resets_at: None,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-2"),
                group_name: QUOTA_GROUP_CLAUDE_GPT.to_owned(),
                bucket_id: "3p-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 1.0,
                resets_at: Some(epoch_zero_utc()),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-3"),
                group_name: QUOTA_GROUP_CLAUDE_GPT.to_owned(),
                bucket_id: "3p-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 1.0,
                resets_at: None,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
        ];

        let pool = aggregate_pool_usage(&accounts, &buckets, &[], Some("1.5.22"), now);
        assert_eq!(pool.accounts_included, 3);
        let cli = pool.cli_output.expect("cli output");
        let bucket = &cli.command.data.groups[0]
            .buckets
            .as_ref()
            .expect("buckets")[0];
        assert_eq!(bucket.remaining_fraction, Some(1.0));
        assert_eq!(bucket.reset_time.as_deref(), Some(EPOCH_ZERO_RESET_TIME));
    }

    #[tokio::test]
    async fn probe_account_usage_enforces_stdout_256kib_and_stderr_16kib_caps() {
        let mock_agy = resolve_mock_agy_bin().expect("resolve mock-agy");
        let tmp = TempDir::new().expect("tempdir");
        let tmp_root = tmp.path().join("tmp");
        let acct_id = AccountId::from("acct-caps");
        let acct_home = tmp.path().join("acct-caps");
        write_account_token(&acct_home, "valid-tok");

        // 1. Stdout > 256 KiB triggers truncation failure even when child exits 0.
        let oversized_stdout_scenario = serde_json::json!({
            "version": "1.5.22",
            "usage_output": {
                "conversation_id": "",
                "status": "SUCCESS",
                "response": "a".repeat(MAX_USAGE_STDOUT_BYTES + 4096),
                "command": {
                    "name": "usage",
                    "data": { "groups": [] }
                }
            }
        });
        let stdout_scenario_path = tmp.path().join("scenario-oversized-stdout.json");
        fs::write(
            &stdout_scenario_path,
            serde_json::to_string(&oversized_stdout_scenario).expect("serialize stdout scenario"),
        )
        .expect("write stdout scenario");

        let env_stdout = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            stdout_scenario_path.to_string_lossy().into_owned(),
        )];
        let err_stdout = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_home,
            &tmp_root,
            &env_stdout,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("stdout > 256 KiB must fail");
        assert!(err_stdout.is_probe_failed());
        assert!(
            err_stdout
                .to_string()
                .contains(&format!("exceeded {MAX_USAGE_STDOUT_BYTES} bytes")),
            "unexpected stdout truncation error: {err_stdout}"
        );
        assert!(
            !usage_cli_dir(&acct_home)
                .join(OAUTH_TOKEN_FILENAME)
                .exists(),
            "token guard must clean up after stdout overflow"
        );

        // 2. Stderr > 16 KiB is capped at MAX_USAGE_STDERR_BYTES without stalling or bloating error.
        let oversized_stderr = format!("HEAD_MARKER:{}:TAIL_MARKER", "x".repeat(32 * 1024));
        let oversized_stderr_scenario = serde_json::json!({
            "version": "1.5.22",
            "usage_error": {
                "exit_code": 1,
                "stderr": oversized_stderr
            }
        });
        let stderr_scenario_path = tmp.path().join("scenario-oversized-stderr.json");
        fs::write(
            &stderr_scenario_path,
            serde_json::to_string(&oversized_stderr_scenario).expect("serialize stderr scenario"),
        )
        .expect("write stderr scenario");

        let env_stderr = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            stderr_scenario_path.to_string_lossy().into_owned(),
        )];
        let err_stderr = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_home,
            &tmp_root,
            &env_stderr,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("stderr error must return ProbeFailed");
        assert!(err_stderr.is_probe_failed());
        let msg = err_stderr.to_string();
        assert!(msg.contains("HEAD_MARKER:"));
        assert!(!msg.contains("TAIL_MARKER"));
        assert!(
            msg.len() <= MAX_USAGE_STDERR_BYTES + 256,
            "error message length {} exceeded 16 KiB cap + framing overhead",
            msg.len()
        );
        assert!(
            !usage_cli_dir(&acct_home)
                .join(OAUTH_TOKEN_FILENAME)
                .exists(),
            "token guard must clean up after stderr overflow"
        );
    }

    #[test]
    fn summarize_pool_groups_computes_exhausted_counts_and_earliest_reset() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        let reset_a = Utc.with_ymd_and_hms(2026, 12, 4, 2, 0, 0).unwrap();
        let reset_b = Utc.with_ymd_and_hms(2026, 12, 4, 4, 0, 0).unwrap();

        let accounts = vec![
            make_account("acct-1", 0, true, AuthStatus::Authenticated),
            make_account("acct-2", 1, true, AuthStatus::Authenticated),
        ];
        let buckets = vec![
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-1"),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.0,
                resets_at: Some(reset_b),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
            QuotaBucketSnapshot {
                account_id: AccountId::from("acct-2"),
                group_name: QUOTA_GROUP_GEMINI.to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: 0.8,
                resets_at: None,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            },
        ];
        let cooldowns = vec![CooldownRecord {
            account_id: AccountId::from("acct-1"),
            scope: CooldownScope::Group(QUOTA_GROUP_GEMINI.to_owned()),
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(reset_a),
            created_at: now,
        }];

        let summaries = summarize_pool_groups(&accounts, &buckets, &cooldowns, 0.0, now);
        assert_eq!(summaries.len(), 1);
        let s = &summaries[0];
        assert_eq!(s.group_name, QUOTA_GROUP_GEMINI);
        assert_eq!(s.total_accounts, 2);
        assert_eq!(s.exhausted_accounts, 1);
        assert!((s.min_remaining_fraction - 0.4).abs() < 1e-12);
        assert_eq!(s.earliest_reset_at, Some(reset_a));
    }

    #[test]
    fn usage_token_guard_sync_back_handles_refresh_noop_concurrent_change_and_orphan_cleanup() {
        let tmp = TempDir::new().expect("tempdir");
        let acct_home = tmp.path().join("acct-sync");
        let src_token = account_token_path(&acct_home);
        fs::create_dir_all(src_token.parent().expect("parent")).expect("mkdir acp");
        fs::write(&src_token, "initial-opaque-token\n").expect("write initial");

        // 1. Unchanged staged token -> sync_back_if_refreshed is a no-op.
        {
            let mut guard = UsageTokenGuard::stage(&acct_home).expect("stage 1");
            assert!(
                !guard.sync_back_if_refreshed().expect("sync noop"),
                "unchanged staged token must return Ok(false)"
            );
            guard.cleanup().expect("cleanup 1");
            assert_eq!(
                fs::read_to_string(&src_token).expect("read src 1"),
                "initial-opaque-token\n"
            );
        }

        // 2. Modified staged token -> synced back atomically, usage-home cleaned.
        {
            let mut guard = UsageTokenGuard::stage(&acct_home).expect("stage 2");
            let refreshed_payload = "refreshed-opaque-token-payload-longer\n";
            fs::write(guard.token_path(), refreshed_payload).expect("rewrite staged");
            assert!(
                guard.sync_back_if_refreshed().expect("sync refreshed"),
                "modified staged token must be synced back"
            );
            guard.cleanup().expect("cleanup 2");
            assert_eq!(
                fs::read_to_string(&src_token).expect("read src 2"),
                refreshed_payload
            );
            assert!(
                !guard.token_path().exists(),
                "staged token must be removed after cleanup"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = fs::symlink_metadata(&src_token)
                    .expect("src meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "synced token must preserve 0o600 permissions");
            }
        }

        // 3. Concurrent modification of source token -> refuse to overwrite.
        {
            let mut guard = UsageTokenGuard::stage(&acct_home).expect("stage 3");
            fs::write(guard.token_path(), "usage-stale-refresh-payload-12345\n")
                .expect("rewrite staged 3");
            fs::write(&src_token, "concurrent-acp-fresher-token-9999999999\n")
                .expect("concurrent src update");
            assert!(
                !guard
                    .sync_back_if_refreshed()
                    .expect("sync skipped on concurrent update"),
                "must NOT clobber concurrently modified source token"
            );
            guard.cleanup().expect("cleanup 3");
            assert_eq!(
                fs::read_to_string(&src_token).expect("read src 3"),
                "concurrent-acp-fresher-token-9999999999\n"
            );
        }

        // 4. Empty (0-byte) staged token -> refuse to overwrite.
        {
            let mut guard = UsageTokenGuard::stage(&acct_home).expect("stage 4");
            fs::write(guard.token_path(), "").expect("truncate staged");
            assert!(
                !guard
                    .sync_back_if_refreshed()
                    .expect("sync skipped on empty staged"),
                "must NOT overwrite source token with 0-byte staged file"
            );
            guard.cleanup().expect("cleanup 4");
            assert_eq!(
                fs::read_to_string(&src_token).expect("read src 4"),
                "concurrent-acp-fresher-token-9999999999\n"
            );
        }

        // 5. Concurrent deletion of source token -> refuse to resurrect.
        {
            let mut guard = UsageTokenGuard::stage(&acct_home).expect("stage 5");
            fs::write(guard.token_path(), "refreshed-after-logout-xyz\n")
                .expect("rewrite staged 5");
            fs::remove_file(&src_token).expect("simulate logout deleting src");
            assert!(
                !guard
                    .sync_back_if_refreshed()
                    .expect("sync skipped on deleted src"),
                "must NOT resurrect deleted source token"
            );
            guard.cleanup().expect("cleanup 5");
            assert!(!src_token.exists(), "deleted source token must stay absent");
        }

        // 6. purge_usage_home_tokens cleans orphan `.antigravity-oauth-token.sync-*` temp files
        //    without touching the real `antigravity-oauth-token`.
        fs::write(&src_token, "keep-real-token\n").expect("write real token");
        let orphan_sync = src_token
            .parent()
            .expect("parent")
            .join(format!("{USAGE_SYNC_TEMP_PREFIX}999-1"));
        fs::write(&orphan_sync, "orphan-temp").expect("write orphan sync temp");
        let removed = purge_usage_home_tokens(&acct_home).expect("purge");
        assert!(removed >= 1, "expected orphan sync temp file to be purged");
        assert!(!orphan_sync.exists(), "orphan sync temp must be removed");
        assert_eq!(
            fs::read_to_string(&src_token).expect("real token intact"),
            "keep-real-token\n"
        );
    }

    #[tokio::test]
    async fn probe_account_usage_distinguishes_missing_token_from_sign_in_stderr_and_syncs_refreshed_token()
     {
        let mock_agy = resolve_mock_agy_bin().expect("resolve mock-agy");
        let tmp = TempDir::new().expect("tempdir");
        let tmp_root = tmp.path().join("tmp");
        let acct_id = AccountId::from("acct-token-sync");

        // 1. Missing token -> token_missing: true.
        let acct_missing = tmp.path().join("acct-missing");
        let err_missing = probe_account_usage(
            &mock_agy,
            Some("1.5.24"),
            &acct_id,
            &acct_missing,
            &tmp_root,
            &[],
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("missing token should fail");
        assert!(
            matches!(
                err_missing,
                QuotaError::AuthRequired {
                    token_missing: true,
                    ..
                }
            ),
            "expected AuthRequired {{ token_missing: true }}, got: {err_missing:?}"
        );

        // 1b. 0-byte empty token -> has_regular_oauth_token == false, stage fails, and
        //     probe_account_usage returns AuthRequired { token_missing: true }.
        let acct_empty = tmp.path().join("acct-empty");
        let empty_token = account_token_path(&acct_empty);
        fs::create_dir_all(empty_token.parent().expect("parent")).expect("mkdir acp empty");
        fs::write(&empty_token, "").expect("write 0-byte token");
        assert!(
            !has_regular_oauth_token(&acct_empty),
            "0-byte token must not count as a regular OAuth token"
        );
        assert!(
            UsageTokenGuard::stage(&acct_empty).is_err(),
            "UsageTokenGuard::stage must reject 0-byte source token"
        );
        let err_empty = probe_account_usage(
            &mock_agy,
            Some("1.5.24"),
            &acct_id,
            &acct_empty,
            &tmp_root,
            &[],
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("0-byte token should fail");
        assert!(
            matches!(
                err_empty,
                QuotaError::AuthRequired {
                    token_missing: true,
                    ..
                }
            ),
            "expected AuthRequired {{ token_missing: true }} for 0-byte token, got: {err_empty:?}"
        );

        // 2. Existing token + `Please sign in` stderr -> token_missing: false.
        let acct_present = tmp.path().join("acct-present");
        let src_token = account_token_path(&acct_present);
        fs::create_dir_all(src_token.parent().expect("parent")).expect("mkdir acp");
        fs::write(&src_token, "tok-original\n").expect("write token");

        let sign_in_scenario = tmp.path().join("scenario-signin.json");
        fs::write(
            &sign_in_scenario,
            r#"{"version":"1.5.24","usage_error":{"exit_code":1,"stderr":"Error: Please sign in to view account usage."}}"#,
        )
        .expect("write sign-in scenario");
        let env_sign_in = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            sign_in_scenario.to_string_lossy().into_owned(),
        )];
        let err_sign_in = probe_account_usage(
            &mock_agy,
            Some("1.5.24"),
            &acct_id,
            &acct_present,
            &tmp_root,
            &env_sign_in,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect_err("sign-in stderr should fail");
        assert!(
            matches!(
                err_sign_in,
                QuotaError::AuthRequired {
                    token_missing: false,
                    ..
                }
            ),
            "expected AuthRequired {{ token_missing: false }}, got: {err_sign_in:?}"
        );
        assert!(
            !usage_cli_dir(&acct_present)
                .join(OAUTH_TOKEN_FILENAME)
                .exists(),
            "staged usage token must be cleaned up on sign-in error"
        );

        // 3. Successful probe that refreshes token in usage-home -> synced back to src_token.
        let refresh_scenario = tmp.path().join("scenario-refresh.json");
        fs::write(
            &refresh_scenario,
            r#"{"version":"1.5.24","usage_rewrite_token":"tok-refreshed-by-usage-cli-v2\n"}"#,
        )
        .expect("write refresh scenario");
        let env_refresh = vec![(
            "MOCK_AGY_SCENARIO".to_owned(),
            refresh_scenario.to_string_lossy().into_owned(),
        )];
        let probe_res = probe_account_usage(
            &mock_agy,
            Some("1.5.24"),
            &acct_id,
            &acct_present,
            &tmp_root,
            &env_refresh,
            None,
            Duration::from_secs(10),
        )
        .await
        .expect("refreshing usage probe should succeed");
        assert!(!probe_res.buckets.is_empty());
        assert_eq!(
            fs::read_to_string(&src_token).expect("read synced token"),
            "tok-refreshed-by-usage-cli-v2\n"
        );
        assert!(
            !usage_cli_dir(&acct_present)
                .join(OAUTH_TOKEN_FILENAME)
                .exists(),
            "staged usage token must be removed after sync-back"
        );
    }

    #[tokio::test]
    async fn probe_account_usage_injects_active_proxy_env_into_mock_agy_trace() {
        let mock_agy = resolve_mock_agy_bin().expect("resolve mock-agy");
        let tmp = TempDir::new().expect("tempdir");
        let tmp_root = tmp.path().join("tmp");
        let acct_id = AccountId::from("acct-proxy-usage");
        let acct_home = tmp.path().join("acct-proxy-usage");
        write_account_token(&acct_home, "valid-tok");

        let corp_ca = tmp.path().join("corp-ca.pem");
        fs::write(
            &corp_ca,
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca");

        let trace_enabled = tmp.path().join("trace-enabled.ndjson");
        let base_env_enabled = vec![
            (
                "MOCK_AGY_SCENARIO".to_owned(),
                r#"{"version":"1.5.22"}"#.to_owned(),
            ),
            (
                "MOCK_AGY_TRACE_FILE".to_owned(),
                trace_enabled.to_string_lossy().into_owned(),
            ),
            ("Http_Proxy".to_owned(), "http://stale:1111".to_owned()),
            ("no_proxy".to_owned(), "stale.local".to_owned()),
        ];

        let active_proxy = ProxyRuntimeConfig {
            enabled: true,
            url: Some("socks5h://PROXY.CORP:1080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("p@ss:word".to_owned()),
            no_proxy: vec![".internal.corp".to_owned(), "[::1]".to_owned()],
            ca_cert_path: Some(corp_ca.clone()),
        };

        let ok = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_home,
            &tmp_root,
            &base_env_enabled,
            Some(&active_proxy),
            Duration::from_secs(10),
        )
        .await
        .expect("usage probe with active proxy should succeed");
        assert!(!ok.buckets.is_empty());

        let trace_raw = fs::read_to_string(&trace_enabled).expect("read enabled trace");
        let spawn_entry: serde_json::Value = trace_raw
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|v| v.get("event").and_then(|e| e.as_str()) == Some("spawn"))
            .expect("spawn trace entry");
        assert_eq!(
            spawn_entry.get("mode").and_then(|m| m.as_str()),
            Some("usage")
        );

        let proxy_env = spawn_entry
            .get("proxy_env")
            .and_then(|v| v.as_object())
            .expect("proxy_env object");
        let expected_url = "socks5://alice:p%40ss%3Aword@proxy.corp:1080";
        let expected_no_proxy = "localhost,127.0.0.1,::1,.internal.corp";
        let expected_ca = dunce::simplified(
            &normalize_path_best_effort(&corp_ca).unwrap_or_else(|_| corp_ca.clone()),
        )
        .to_string_lossy()
        .into_owned();

        assert_eq!(
            proxy_env.get("HTTP_PROXY").and_then(|v| v.as_str()),
            Some(expected_url)
        );
        assert_eq!(
            proxy_env.get("HTTPS_PROXY").and_then(|v| v.as_str()),
            Some(expected_url)
        );
        assert_eq!(
            proxy_env.get("ALL_PROXY").and_then(|v| v.as_str()),
            Some(expected_url)
        );
        assert_eq!(
            proxy_env.get("NO_PROXY").and_then(|v| v.as_str()),
            Some(expected_no_proxy)
        );
        assert_eq!(
            proxy_env.get("AGY_CA_CERT").and_then(|v| v.as_str()),
            Some(expected_ca.as_str())
        );

        #[cfg(unix)]
        {
            assert_eq!(
                proxy_env.get("http_proxy").and_then(|v| v.as_str()),
                Some(expected_url)
            );
            assert_eq!(
                proxy_env.get("https_proxy").and_then(|v| v.as_str()),
                Some(expected_url)
            );
            assert_eq!(
                proxy_env.get("all_proxy").and_then(|v| v.as_str()),
                Some(expected_url)
            );
            assert_eq!(
                proxy_env.get("no_proxy").and_then(|v| v.as_str()),
                Some(expected_no_proxy)
            );
        }

        #[cfg(windows)]
        {
            assert!(
                proxy_env
                    .get("http_proxy")
                    .is_some_and(serde_json::Value::is_null),
                "Windows usage env must not inject lowercase http_proxy"
            );
            assert!(
                proxy_env
                    .get("https_proxy")
                    .is_some_and(serde_json::Value::is_null),
                "Windows usage env must not inject lowercase https_proxy"
            );
            assert!(
                proxy_env
                    .get("all_proxy")
                    .is_some_and(serde_json::Value::is_null),
                "Windows usage env must not inject lowercase all_proxy"
            );
            assert!(
                proxy_env
                    .get("no_proxy")
                    .is_some_and(serde_json::Value::is_null),
                "Windows usage env must not inject lowercase no_proxy"
            );
        }

        // Disabled proxy config must NOT inject configured URL and preserves ambient env.
        let trace_disabled = tmp.path().join("trace-disabled.ndjson");
        let base_env_disabled = vec![
            (
                "MOCK_AGY_SCENARIO".to_owned(),
                r#"{"version":"1.5.22"}"#.to_owned(),
            ),
            (
                "MOCK_AGY_TRACE_FILE".to_owned(),
                trace_disabled.to_string_lossy().into_owned(),
            ),
            ("HTTP_PROXY".to_owned(), "http://ambient:8080".to_owned()),
        ];
        let disabled_proxy = ProxyRuntimeConfig {
            enabled: false,
            url: Some("http://ignored:9999".to_owned()),
            username: Some("bob".to_owned()),
            password: Some("secret".to_owned()),
            no_proxy: vec![".ignored.local".to_owned()],
            ca_cert_path: Some(corp_ca),
        };
        let ok_disabled = probe_account_usage(
            &mock_agy,
            Some("1.5.22"),
            &acct_id,
            &acct_home,
            &tmp_root,
            &base_env_disabled,
            Some(&disabled_proxy),
            Duration::from_secs(10),
        )
        .await
        .expect("usage probe with disabled proxy should succeed");
        assert!(!ok_disabled.buckets.is_empty());

        let disabled_raw = fs::read_to_string(&trace_disabled).expect("read disabled trace");
        let disabled_spawn: serde_json::Value = disabled_raw
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|v| v.get("event").and_then(|e| e.as_str()) == Some("spawn"))
            .expect("disabled spawn trace entry");
        let disabled_proxy_env = disabled_spawn
            .get("proxy_env")
            .and_then(|v| v.as_object())
            .expect("disabled proxy_env object");
        assert_eq!(
            disabled_proxy_env
                .get("HTTP_PROXY")
                .and_then(|v| v.as_str()),
            Some("http://ambient:8080")
        );
        assert!(
            disabled_proxy_env
                .get("ALL_PROXY")
                .is_some_and(serde_json::Value::is_null)
        );
        assert!(
            disabled_proxy_env
                .get("AGY_CA_CERT")
                .is_some_and(serde_json::Value::is_null)
        );
    }

    #[test]
    fn unified_oauth_token_staging_selection_and_purge_match_agy_1_5_30() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let acct_home = tmp.path().join("acct-unified");
        let acp_dir = acct_home.join(ANTIGRAVITY_APP_DATA_DIR);
        fs::create_dir_all(&acp_dir).expect("mkdir acp");

        // Legacy token present, unified marker present WITHOUT unified token -> must NOT fall back
        // to legacy when unified login is enabled (`antigravityUsageLimits.ts`).
        fs::write(acp_dir.join(OAUTH_TOKEN_FILENAME), "legacy-token").expect("legacy");
        fs::write(acp_dir.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME), "").expect("marker");
        assert!(resolve_active_oauth_token(&acct_home, true).is_none());
        // With AGY_UNIFIED_LOGIN=0 (`allow_unified=false`), falls back to legacy token.
        assert_eq!(
            resolve_active_oauth_token(&acct_home, false).map(|(k, _)| k),
            Some(ActiveOAuthTokenKind::Legacy)
        );
        assert!(!allow_unified_login(&[(
            "AGY_UNIFIED_LOGIN".to_owned(),
            "0".to_owned()
        )]));
        assert!(allow_unified_login(&[]));

        // Add unified token -> selects Unified and stages both unified token and marker.
        fs::write(acp_dir.join(OAUTH_UNIFIED_TOKEN_FILENAME), "unified-token").expect("unified");
        let mut guard =
            UsageTokenGuard::stage_with_unified(&acct_home, true).expect("stage unified");
        assert_eq!(guard.token_kind(), ActiveOAuthTokenKind::Unified);
        assert!(guard.token_path().is_file());
        assert!(
            guard
                .usage_home()
                .join(".gemini")
                .join("antigravity-cli")
                .join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME)
                .is_file()
        );
        guard.cleanup().expect("cleanup unified");
        assert!(!guard.token_path().exists());
        assert!(
            !guard
                .usage_home()
                .join(".gemini")
                .join("antigravity-cli")
                .join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME)
                .exists()
        );
    }

    #[test]
    fn parse_usage_cli_output_handles_managed_admin_description_and_bucket_id_inference() {
        let acct = AccountId::from("acct-managed");
        let now = Utc::now();

        let managed_json = r#"{
            "conversation_id": "",
            "status": "SUCCESS",
            "response": "",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [{
                        "name": "Managed",
                        "description": "Contact your administrator for usage details.",
                        "buckets": []
                    }]
                }
            }
        }"#;
        let err = parse_usage_cli_output(&acct, managed_json, now)
            .expect_err("managed account must return QuotaReportingUnsupported");
        assert!(err.is_quota_reporting_unsupported());

        let unnamed_group_json = r#"{
            "conversation_id": "",
            "status": "SUCCESS",
            "response": "",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [{
                        "buckets": [
                            {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.7, "reset_time": "2026-12-28T00:00:00Z"},
                            {"id": "3p-5h", "window": "5h", "remaining_fraction": 0.5, "reset_time": "2026-12-28T00:00:00Z"}
                        ]
                    }]
                }
            }
        }"#;
        let (buckets, _) = parse_usage_cli_output(&acct, unnamed_group_json, now)
            .expect("bucket id prefix inference should succeed");
        assert_eq!(buckets[0].group_name, QUOTA_GROUP_GEMINI);
        assert_eq!(buckets[1].group_name, QUOTA_GROUP_CLAUDE_GPT);
    }
}
