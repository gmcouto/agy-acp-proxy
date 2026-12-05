//! Serialization, timestamp, enum, path, and settings hydration helpers for SQLite rows.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    AuthStatus, CachedBinaryKey, CooldownReason, DaemonSettings, DaemonSettingsPatch,
    ParsedProxyEndpoint, ProxyRuntimeConfig, ProxySettingsPatch, QuotaSource, SwitchReason,
    ThoughtLevelOption, WebUiBindMode, normalize_no_proxy_entries, normalize_path_best_effort,
    redact_proxy_url_for_display, validate_and_normalize_proxy_url, validate_google_https_url,
    validate_proxy_credentials,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{StorageError, StorageResult};

pub(crate) const SETTING_AGY_BINARY_PATH: &str = "agy_binary_path";
pub(crate) const SETTING_CANONICAL_SHARED_ROOT: &str = "canonical_shared_root";
pub(crate) const SETTING_T3_PROFILE_DIR: &str = "t3_profile_dir";
pub(crate) const SETTING_WEB_UI_HOST: &str = "web_ui_host";
pub(crate) const SETTING_WEB_UI_PORT: &str = "web_ui_port";
pub(crate) const SETTING_MAX_CONCURRENT_PROBES: &str = "max_concurrent_probes";
pub(crate) const SETTING_MAX_CONCURRENT_SESSIONS_PER_ACCOUNT: &str =
    "max_concurrent_sessions_per_account";
pub(crate) const SETTING_PROACTIVE_SWITCH_THRESHOLD: &str = "proactive_switch_threshold";
pub(crate) const SETTING_IDLE_EVICT_SECS: &str = "idle_evict_secs";
pub(crate) const SETTING_MAX_FAILOVERS_PER_TURN: &str = "max_failovers_per_turn";
pub(crate) const SETTING_HOT_TIER_SIZE: &str = "hot_tier_size";
pub(crate) const SETTING_CACHED_INITIALIZE_JSON: &str = "cached_initialize_json";
pub(crate) const SETTING_CACHED_INITIALIZE_KEY: &str = "cached_initialize_key";
pub(crate) const SETTING_CUSTOM_MODELS: &str = "custom_models";
pub(crate) const SETTING_PROXY_ENABLED: &str = "proxy_enabled";
pub(crate) const SETTING_PROXY_URL: &str = "proxy_url";
pub(crate) const SETTING_PROXY_USERNAME: &str = "proxy_username";
pub(crate) const SETTING_PROXY_PASSWORD: &str = "proxy_password";
pub(crate) const SETTING_PROXY_NO_PROXY: &str = "proxy_no_proxy";
pub(crate) const SETTING_PROXY_CA_CERT_PATH: &str = "proxy_ca_cert_path";
const SETTING_LEGACY_BLOB: &str = "daemon_settings";

/// Fixed-width UTC RFC3339 format so SQLite lexical comparisons match chronological order
/// across sub-second boundaries (`Z` vs `.` ASCII order).
pub(crate) fn format_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn format_opt_utc(dt: Option<DateTime<Utc>>) -> Option<String> {
    dt.map(format_utc)
}

pub(crate) fn parse_utc(raw: &str, field: &str) -> StorageResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| StorageError::CorruptData(format!("invalid timestamp for '{field}': {err}")))
}

pub(crate) fn parse_opt_utc(
    raw: Option<String>,
    field: &str,
) -> StorageResult<Option<DateTime<Utc>>> {
    raw.map(|value| parse_utc(&value, field)).transpose()
}

pub(crate) fn normalize_path(path: &Path) -> StorageResult<PathBuf> {
    Ok(normalize_path_best_effort(path)?)
}

pub(crate) fn path_to_db_string(path: &Path) -> StorageResult<String> {
    let normalized = normalize_path(path)?;
    Ok(normalized.to_string_lossy().into_owned())
}

pub(crate) fn auth_status_to_db(
    status: &AuthStatus,
) -> StorageResult<(&'static str, Option<String>)> {
    let db_str = status.as_db_str();
    let validation_url = match status {
        AuthStatus::ValidationRequired(url) if !url.is_empty() => {
            let validated = validate_google_https_url(url).ok_or_else(|| {
                StorageError::InvalidInput(
                    "validation_url must be a valid Google HTTPS verification URL".to_owned(),
                )
            })?;
            Some(validated)
        }
        _ => None,
    };
    Ok((db_str, validation_url))
}

pub(crate) fn quota_source_to_db(source: QuotaSource) -> &'static str {
    match source {
        QuotaSource::ProactiveUsageCli => "proactive_usage_cli",
        QuotaSource::ReactiveErrorStep => "reactive_error_step",
    }
}

pub(crate) fn quota_source_from_db(raw: &str) -> StorageResult<QuotaSource> {
    match raw {
        "proactive_usage_cli" => Ok(QuotaSource::ProactiveUsageCli),
        "reactive_error_step" => Ok(QuotaSource::ReactiveErrorStep),
        other => Err(StorageError::CorruptData(format!(
            "unknown quota_buckets.source '{other}'"
        ))),
    }
}

pub(crate) fn cooldown_reason_to_db(reason: CooldownReason) -> &'static str {
    match reason {
        CooldownReason::QuotaExhausted => "quota_exhausted",
        CooldownReason::RateLimited429 => "rate_limited_429",
        CooldownReason::ValidationRequired => "validation_required",
        CooldownReason::UnentitledModel404 => "unentitled_model_404",
    }
}

pub(crate) fn cooldown_reason_from_db(raw: &str) -> StorageResult<CooldownReason> {
    match raw {
        "quota_exhausted" => Ok(CooldownReason::QuotaExhausted),
        "rate_limited_429" => Ok(CooldownReason::RateLimited429),
        "validation_required" => Ok(CooldownReason::ValidationRequired),
        "unentitled_model_404" => Ok(CooldownReason::UnentitledModel404),
        other => Err(StorageError::CorruptData(format!(
            "unknown cooldowns.reason '{other}'"
        ))),
    }
}

pub(crate) fn switch_reason_to_db(reason: SwitchReason) -> &'static str {
    match reason {
        SwitchReason::InitialRoute => "initial_route",
        SwitchReason::PreTurnExhausted => "pre_turn_exhausted",
        SwitchReason::PreTurnModelExclusive => "pre_turn_model_exclusive",
        SwitchReason::ReactiveQuotaExhausted => "reactive_quota_exhausted",
        SwitchReason::ReactiveValidationRequired => "reactive_validation_required",
        SwitchReason::ReactiveUnentitledModel404 => "reactive_unentitled_model_404",
        SwitchReason::ReactiveAccountAuthExpired => "reactive_account_auth_expired",
        SwitchReason::UpstreamCrashRecovery => "upstream_crash_recovery",
    }
}

pub(crate) fn switch_reason_from_db(raw: &str) -> StorageResult<SwitchReason> {
    match raw {
        "initial_route" => Ok(SwitchReason::InitialRoute),
        "pre_turn_exhausted" => Ok(SwitchReason::PreTurnExhausted),
        "pre_turn_model_exclusive" => Ok(SwitchReason::PreTurnModelExclusive),
        "reactive_quota_exhausted" => Ok(SwitchReason::ReactiveQuotaExhausted),
        "reactive_validation_required" => Ok(SwitchReason::ReactiveValidationRequired),
        "reactive_unentitled_model_404" => Ok(SwitchReason::ReactiveUnentitledModel404),
        "reactive_account_auth_expired" => Ok(SwitchReason::ReactiveAccountAuthExpired),
        "upstream_crash_recovery" => Ok(SwitchReason::UpstreamCrashRecovery),
        other => Err(StorageError::CorruptData(format!(
            "unknown failover_events.reason '{other}'"
        ))),
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredModelOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thought_level: Option<ThoughtLevelOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_options_json: Option<Value>,
}

pub(crate) fn encode_model_options(
    thought_level: Option<&ThoughtLevelOption>,
    raw_options_json: Option<&Value>,
) -> StorageResult<Option<String>> {
    if thought_level.is_none() && raw_options_json.is_none() {
        return Ok(None);
    }
    let payload = StoredModelOptions {
        thought_level: thought_level.cloned(),
        raw_options_json: raw_options_json.cloned(),
    };
    Ok(Some(serde_json::to_string(&payload)?))
}

pub(crate) fn decode_model_options(
    raw: Option<&str>,
) -> StorageResult<(Option<ThoughtLevelOption>, Option<Value>)> {
    let Some(raw) = raw else {
        return Ok((None, None));
    };
    let value: Value = serde_json::from_str(raw)?;
    if let Some(obj) = value.as_object()
        && (obj.contains_key("thought_level") || obj.contains_key("raw_options_json"))
    {
        let stored: StoredModelOptions = serde_json::from_value(value)?;
        return Ok((stored.thought_level, stored.raw_options_json));
    }

    if let Some(obj) = value.as_object()
        && obj.get("id").and_then(Value::as_str).is_some()
        && obj.get("name").and_then(Value::as_str).is_some()
        && let Ok(thought_level) = serde_json::from_value::<ThoughtLevelOption>(value.clone())
    {
        return Ok((Some(thought_level), Some(value)));
    }

    Ok((None, Some(value)))
}

pub(crate) fn validate_proactive_switch_threshold(value: f64) -> StorageResult<()> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(StorageError::InvalidInput(
            "proactive_switch_threshold must be a finite value within [0.0, 1.0]".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn normalize_ca_cert_path(path: &Path) -> StorageResult<PathBuf> {
    let raw = path.to_string_lossy();
    if raw.chars().any(char::is_control) {
        return Err(StorageError::InvalidInput(
            "proxy.ca_cert_path must not contain control characters".to_owned(),
        ));
    }
    if raw.trim().is_empty() {
        return Err(StorageError::InvalidInput(
            "proxy.ca_cert_path cannot be empty".to_owned(),
        ));
    }
    normalize_path(path)
}

pub(crate) fn normalize_daemon_settings(
    mut settings: DaemonSettings,
) -> StorageResult<DaemonSettings> {
    validate_proactive_switch_threshold(settings.proactive_switch_threshold)?;
    let parsed_host =
        WebUiBindMode::parse(&settings.web_ui_host).map_err(StorageError::InvalidInput)?;
    settings.web_ui_host = parsed_host.as_canonical_str();
    settings.agy_binary_path = settings
        .agy_binary_path
        .as_deref()
        .map(normalize_path)
        .transpose()?;
    settings.canonical_shared_root = normalize_path(&settings.canonical_shared_root)?;
    settings.t3_profile_dir = settings
        .t3_profile_dir
        .as_deref()
        .map(normalize_path)
        .transpose()?;
    if let Some(key) = settings.cached_initialize_key.as_mut() {
        key.path = normalize_path(&key.path)?;
    }

    let proxy_scheme = match settings.proxy.url.as_deref() {
        Some(raw) => {
            let parsed =
                validate_and_normalize_proxy_url(raw).map_err(StorageError::InvalidInput)?;
            if parsed.extracted_username.is_some() || parsed.extracted_password.is_some() {
                return Err(StorageError::InvalidInput(
                    "proxy.url must not contain inline credentials in DaemonSettings".to_owned(),
                ));
            }
            settings.proxy.url = Some(parsed.canonical_url);
            Some(parsed.scheme)
        }
        None => None,
    };
    if settings.proxy.enabled && settings.proxy.url.is_none() {
        return Err(StorageError::InvalidInput(
            "proxy.url must be set before enabling the proxy".to_owned(),
        ));
    }
    if settings.proxy.url.is_none() || settings.proxy.username.is_none() {
        settings.proxy.has_password = false;
    }
    let password_sentinel = settings.proxy.has_password.then_some("x");
    validate_proxy_credentials(
        proxy_scheme,
        settings.proxy.username.as_deref(),
        password_sentinel,
        settings.proxy.enabled,
    )
    .map_err(StorageError::InvalidInput)?;
    settings.proxy.no_proxy =
        normalize_no_proxy_entries(&settings.proxy.no_proxy).map_err(StorageError::InvalidInput)?;
    settings.proxy.ca_cert_path = settings
        .proxy
        .ca_cert_path
        .as_deref()
        .map(normalize_ca_cert_path)
        .transpose()?;

    Ok(settings)
}

pub(crate) fn serialize_daemon_settings_entries(
    settings: &DaemonSettings,
) -> StorageResult<Vec<(&'static str, String)>> {
    Ok(vec![
        (
            SETTING_AGY_BINARY_PATH,
            serde_json::to_string(&settings.agy_binary_path)?,
        ),
        (
            SETTING_CANONICAL_SHARED_ROOT,
            serde_json::to_string(&settings.canonical_shared_root)?,
        ),
        (
            SETTING_T3_PROFILE_DIR,
            serde_json::to_string(&settings.t3_profile_dir)?,
        ),
        (
            SETTING_WEB_UI_HOST,
            serde_json::to_string(&settings.web_ui_host)?,
        ),
        (
            SETTING_WEB_UI_PORT,
            serde_json::to_string(&settings.web_ui_port)?,
        ),
        (
            SETTING_MAX_CONCURRENT_PROBES,
            serde_json::to_string(&settings.max_concurrent_probes)?,
        ),
        (
            SETTING_MAX_CONCURRENT_SESSIONS_PER_ACCOUNT,
            serde_json::to_string(&settings.max_concurrent_sessions_per_account)?,
        ),
        (
            SETTING_PROACTIVE_SWITCH_THRESHOLD,
            serde_json::to_string(&settings.proactive_switch_threshold)?,
        ),
        (
            SETTING_IDLE_EVICT_SECS,
            serde_json::to_string(&settings.idle_evict_secs)?,
        ),
        (
            SETTING_MAX_FAILOVERS_PER_TURN,
            serde_json::to_string(&settings.max_failovers_per_turn)?,
        ),
        (
            SETTING_HOT_TIER_SIZE,
            serde_json::to_string(&settings.hot_tier_size)?,
        ),
        (
            SETTING_CACHED_INITIALIZE_JSON,
            serde_json::to_string(&settings.cached_initialize_json)?,
        ),
        (
            SETTING_CACHED_INITIALIZE_KEY,
            serde_json::to_string(&settings.cached_initialize_key)?,
        ),
        (
            SETTING_CUSTOM_MODELS,
            serde_json::to_string(&settings.custom_models)?,
        ),
        (
            SETTING_PROXY_ENABLED,
            serde_json::to_string(&settings.proxy.enabled)?,
        ),
        (
            SETTING_PROXY_URL,
            serde_json::to_string(&settings.proxy.url)?,
        ),
        (
            SETTING_PROXY_USERNAME,
            serde_json::to_string(&settings.proxy.username)?,
        ),
        (
            SETTING_PROXY_NO_PROXY,
            serde_json::to_string(&settings.proxy.no_proxy)?,
        ),
        (
            SETTING_PROXY_CA_CERT_PATH,
            serde_json::to_string(&settings.proxy.ca_cert_path)?,
        ),
    ])
}

fn apply_setting_key(settings: &mut DaemonSettings, key: &str, value: Value) -> StorageResult<()> {
    match key {
        SETTING_AGY_BINARY_PATH => {
            settings.agy_binary_path = serde_json::from_value::<Option<PathBuf>>(value)?;
        }
        SETTING_CANONICAL_SHARED_ROOT => {
            settings.canonical_shared_root = serde_json::from_value::<PathBuf>(value)?;
        }
        SETTING_T3_PROFILE_DIR => {
            settings.t3_profile_dir = serde_json::from_value::<Option<PathBuf>>(value)?;
        }
        SETTING_WEB_UI_HOST => {
            let raw = serde_json::from_value::<String>(value)?;
            let parsed = WebUiBindMode::parse(&raw).map_err(StorageError::InvalidInput)?;
            settings.web_ui_host = parsed.as_canonical_str();
        }
        SETTING_WEB_UI_PORT => {
            settings.web_ui_port = serde_json::from_value::<u16>(value)?;
        }
        SETTING_MAX_CONCURRENT_PROBES => {
            settings.max_concurrent_probes = serde_json::from_value::<usize>(value)?;
        }
        SETTING_MAX_CONCURRENT_SESSIONS_PER_ACCOUNT => {
            settings.max_concurrent_sessions_per_account = serde_json::from_value::<usize>(value)?;
        }
        SETTING_PROACTIVE_SWITCH_THRESHOLD => {
            let threshold = serde_json::from_value::<f64>(value)?;
            validate_proactive_switch_threshold(threshold)?;
            settings.proactive_switch_threshold = threshold;
        }
        SETTING_IDLE_EVICT_SECS => {
            settings.idle_evict_secs = serde_json::from_value::<u64>(value)?;
        }
        SETTING_MAX_FAILOVERS_PER_TURN => {
            settings.max_failovers_per_turn = serde_json::from_value::<usize>(value)?;
        }
        SETTING_HOT_TIER_SIZE => {
            settings.hot_tier_size = serde_json::from_value::<usize>(value)?;
        }
        SETTING_CACHED_INITIALIZE_JSON => {
            settings.cached_initialize_json = serde_json::from_value::<Option<Value>>(value)?;
        }
        SETTING_CACHED_INITIALIZE_KEY => {
            settings.cached_initialize_key =
                serde_json::from_value::<Option<CachedBinaryKey>>(value)?;
        }
        SETTING_CUSTOM_MODELS => {
            settings.custom_models = serde_json::from_value::<Vec<String>>(value)?;
        }
        SETTING_PROXY_ENABLED => {
            settings.proxy.enabled = serde_json::from_value::<bool>(value)?;
        }
        SETTING_PROXY_URL => {
            settings.proxy.url = serde_json::from_value::<Option<String>>(value)?.map(|raw| {
                validate_and_normalize_proxy_url(&raw)
                    .map(|ep| ep.canonical_url)
                    .unwrap_or_else(|_| redact_proxy_url_for_display(&raw))
            });
        }
        SETTING_PROXY_USERNAME => {
            settings.proxy.username = serde_json::from_value::<Option<String>>(value)?;
        }
        SETTING_PROXY_PASSWORD => {
            // Secret key: strictly convert to boolean presence flag and drop immediately.
            settings.proxy.has_password = matches!(&value, Value::String(s) if !s.is_empty());
            drop(value);
        }
        SETTING_PROXY_NO_PROXY => {
            settings.proxy.no_proxy = serde_json::from_value::<Vec<String>>(value)?;
        }
        SETTING_PROXY_CA_CERT_PATH => {
            settings.proxy.ca_cert_path = serde_json::from_value::<Option<PathBuf>>(value)?;
        }
        _ => {}
    }
    Ok(())
}

fn is_proxy_setting_key(key: &str) -> bool {
    matches!(
        key,
        SETTING_PROXY_ENABLED
            | SETTING_PROXY_URL
            | SETTING_PROXY_USERNAME
            | SETTING_PROXY_PASSWORD
            | SETTING_PROXY_NO_PROXY
            | SETTING_PROXY_CA_CERT_PATH
    )
}

pub(crate) fn hydrate_daemon_settings(
    data_dir: &Path,
    rows: &[(String, String)],
) -> StorageResult<DaemonSettings> {
    let normalized_data_dir = normalize_path(data_dir)?;
    let mut settings = DaemonSettings::with_defaults(&normalized_data_dir);

    let mut parsed_map: HashMap<&str, Value> = HashMap::with_capacity(rows.len());
    for (key, value_json) in rows {
        let value: Value = serde_json::from_str(value_json)?;
        parsed_map.insert(key.as_str(), value);
    }

    if let Some(Value::Object(obj)) = parsed_map.remove(SETTING_LEGACY_BLOB) {
        for (key, value) in obj {
            if is_proxy_setting_key(&key) {
                continue;
            }
            apply_setting_key(&mut settings, &key, value)?;
        }
    }

    for (key, value) in parsed_map {
        apply_setting_key(&mut settings, key, value)?;
    }

    Ok(settings)
}

pub(crate) fn hydrate_proxy_runtime_config(
    rows: &[(String, String)],
) -> StorageResult<ProxyRuntimeConfig> {
    let mut cfg = ProxyRuntimeConfig::default();
    for (key, value_json) in rows {
        match key.as_str() {
            SETTING_PROXY_ENABLED => {
                cfg.enabled = serde_json::from_str::<bool>(value_json)?;
            }
            SETTING_PROXY_URL => {
                cfg.url = serde_json::from_str::<Option<String>>(value_json)?;
            }
            SETTING_PROXY_USERNAME => {
                cfg.username = serde_json::from_str::<Option<String>>(value_json)?;
            }
            SETTING_PROXY_PASSWORD => {
                cfg.password =
                    serde_json::from_str::<Option<String>>(value_json)?.filter(|s| !s.is_empty());
            }
            SETTING_PROXY_NO_PROXY => {
                cfg.no_proxy = serde_json::from_str::<Vec<String>>(value_json)?;
            }
            SETTING_PROXY_CA_CERT_PATH => {
                cfg.ca_cert_path = serde_json::from_str::<Option<PathBuf>>(value_json)?;
            }
            _ => {}
        }
    }
    Ok(cfg)
}

pub(crate) fn merge_proxy_settings_patch(
    existing: ProxyRuntimeConfig,
    patch: ProxySettingsPatch,
) -> StorageResult<ProxyRuntimeConfig> {
    // 1. Parse & normalize patch.url (if Some(Some(raw))) and reject conflicting inline creds.
    let parsed_patch_url: Option<ParsedProxyEndpoint> = match &patch.url {
        Some(Some(raw)) => {
            let parsed =
                validate_and_normalize_proxy_url(raw).map_err(StorageError::InvalidInput)?;
            let has_inline_creds =
                parsed.extracted_username.is_some() || parsed.extracted_password.is_some();
            if has_inline_creds && (patch.username.is_some() || patch.password.is_some()) {
                return Err(StorageError::InvalidInput(
                    "proxy URL inline credentials cannot be combined with explicit username or password fields in the same update".to_owned(),
                ));
            }
            Some(parsed)
        }
        Some(None) | None => None,
    };

    let inline_username = parsed_patch_url
        .as_ref()
        .and_then(|ep| ep.extracted_username.as_deref());
    let inline_password = parsed_patch_url
        .as_ref()
        .and_then(|ep| ep.extracted_password.as_deref());

    // 2. Auto-clear first (before anti-exfiltration pivot guard).
    //    An inline user-only URL (`http://user@host:port`, with no inline password and no explicit
    //    `patch.password`) replaces credentials with username-only and clears any previously saved
    //    password (matching CLI `config set proxy-url`/`config proxy set` and Web UI `PATCH /api/settings`).
    let inline_user_only = inline_username.is_some() && inline_password.is_none();
    let auto_clear_password =
        matches!(patch.url, Some(None)) || matches!(patch.username, Some(None)) || inline_user_only;

    // 3. Anti-exfiltration pivot guard: runs only when an existing saved password would
    //    otherwise be retained.
    let would_retain_existing_password = existing.password.is_some()
        && patch.password.is_none()
        && inline_password.is_none()
        && !auto_clear_password;

    if would_retain_existing_password {
        let existing_canonical_url = existing.url.as_deref().map(|raw| {
            validate_and_normalize_proxy_url(raw)
                .map(|ep| ep.canonical_url)
                .unwrap_or_else(|_| raw.to_owned())
        });
        let url_changed = parsed_patch_url.as_ref().is_some_and(|parsed| {
            existing_canonical_url.as_deref() != Some(parsed.canonical_url.as_str())
        });
        let username_changed = match &patch.username {
            Some(Some(new_user)) => {
                !new_user.is_empty() && existing.username.as_deref() != Some(new_user.as_str())
            }
            Some(None) => false,
            None => inline_username
                .is_some_and(|user| !user.is_empty() && existing.username.as_deref() != Some(user)),
        };

        if url_changed || username_changed {
            return Err(StorageError::InvalidInput(
                "Changing proxy URL or username while a password is saved requires supplying a new password or explicitly clearing saved credentials.".to_owned(),
            ));
        }
    }

    // 4. Apply merged fields.
    let mut effective = existing;

    if let Some(parsed) = parsed_patch_url {
        effective.url = Some(parsed.canonical_url);
        if let Some(user) = parsed.extracted_username {
            effective.username = Some(user);
            if parsed.extracted_password.is_none() {
                effective.password = None;
            }
        }
        if let Some(pass) = parsed.extracted_password {
            effective.password = Some(pass);
        }
    } else if matches!(patch.url, Some(None)) {
        effective.url = None;
        effective.username = None;
        effective.password = None;
    }

    match patch.username {
        Some(Some(user)) => {
            effective.username = Some(user);
        }
        Some(None) => {
            effective.username = None;
            effective.password = None;
        }
        None => {}
    }

    match patch.password {
        Some(Some(pass)) => {
            effective.password = Some(pass);
        }
        Some(None) => {
            effective.password = None;
        }
        None => {}
    }

    if let Some(enabled) = patch.enabled {
        effective.enabled = enabled;
    }

    if let Some(no_proxy) = patch.no_proxy {
        effective.no_proxy =
            normalize_no_proxy_entries(&no_proxy).map_err(StorageError::InvalidInput)?;
    } else {
        effective.no_proxy =
            normalize_no_proxy_entries(&effective.no_proxy).map_err(StorageError::InvalidInput)?;
    }

    match patch.ca_cert_path {
        Some(Some(path)) => {
            effective.ca_cert_path = Some(normalize_ca_cert_path(&path)?);
        }
        Some(None) => {
            effective.ca_cert_path = None;
        }
        None => {
            if let Some(path) = effective.ca_cert_path.as_deref() {
                effective.ca_cert_path = Some(normalize_ca_cert_path(path)?);
            }
        }
    }

    // 5. Validate merged post-patch state.
    let effective_scheme = match effective.url.as_deref() {
        Some(raw) => {
            let parsed =
                validate_and_normalize_proxy_url(raw).map_err(StorageError::InvalidInput)?;
            effective.url = Some(parsed.canonical_url);
            Some(parsed.scheme)
        }
        None => None,
    };

    if effective.enabled && effective.url.is_none() {
        return Err(StorageError::InvalidInput(
            "proxy.url must be set before enabling the proxy".to_owned(),
        ));
    }

    if effective.password.is_some() && effective.url.is_none() {
        return Err(StorageError::InvalidInput(
            "proxy.url must be set before saving proxy.password".to_owned(),
        ));
    }

    validate_proxy_credentials(
        effective_scheme,
        effective.username.as_deref(),
        effective.password.as_deref(),
        effective.enabled,
    )
    .map_err(StorageError::InvalidInput)?;

    Ok(effective)
}

pub(crate) fn apply_patch_to_settings(
    settings: &mut DaemonSettings,
    patch: DaemonSettingsPatch,
) -> StorageResult<()> {
    if let Some(agy_binary_path) = patch.agy_binary_path {
        settings.agy_binary_path = agy_binary_path.as_deref().map(normalize_path).transpose()?;
    }
    if let Some(canonical_shared_root) = patch.canonical_shared_root {
        settings.canonical_shared_root = normalize_path(&canonical_shared_root)?;
    }
    if let Some(t3_profile_dir) = patch.t3_profile_dir {
        settings.t3_profile_dir = t3_profile_dir.as_deref().map(normalize_path).transpose()?;
    }
    if let Some(web_ui_host) = patch.web_ui_host {
        let parsed = WebUiBindMode::parse(&web_ui_host).map_err(StorageError::InvalidInput)?;
        settings.web_ui_host = parsed.as_canonical_str();
    }
    if let Some(web_ui_port) = patch.web_ui_port {
        settings.web_ui_port = web_ui_port;
    }
    if let Some(max_concurrent_probes) = patch.max_concurrent_probes {
        settings.max_concurrent_probes = max_concurrent_probes;
    }
    if let Some(cap) = patch.max_concurrent_sessions_per_account {
        settings.max_concurrent_sessions_per_account = cap;
    }
    if let Some(threshold) = patch.proactive_switch_threshold {
        validate_proactive_switch_threshold(threshold)?;
        settings.proactive_switch_threshold = threshold;
    }
    if let Some(idle_evict_secs) = patch.idle_evict_secs {
        settings.idle_evict_secs = idle_evict_secs;
    }
    if let Some(max_failovers_per_turn) = patch.max_failovers_per_turn {
        settings.max_failovers_per_turn = max_failovers_per_turn;
    }
    if let Some(hot_tier_size) = patch.hot_tier_size {
        settings.hot_tier_size = hot_tier_size;
    }
    if let Some(custom_models) = patch.custom_models {
        settings.custom_models = custom_models;
    }
    Ok(())
}

pub(crate) fn normalize_cached_binary_key(
    key: Option<CachedBinaryKey>,
) -> StorageResult<Option<CachedBinaryKey>> {
    key.map(|mut entry| {
        entry.path = normalize_path(&entry.path)?;
        Ok(entry)
    })
    .transpose()
}
