//! Pure SQLite query and transaction implementations shared by [`crate::StorageHandle`] and [`crate::ReadOnlyStorage`].

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    AccountId, AccountPatch, AccountRecord, AuthStatus, CachedBinaryKey, CooldownRecord,
    CooldownScope, DaemonSettings, DaemonSettingsPatch, FailoverEventRecord, ModelEntitlement,
    ModelGroupOverride, PersistedSessionState, ProxyRuntimeConfig, QuotaBucketSnapshot,
    QuotaWindowKind, SwitchReason,
};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use rusqlite::{Connection, Row, TransactionBehavior, params};

use crate::codec::{
    SETTING_CACHED_INITIALIZE_JSON, SETTING_CACHED_INITIALIZE_KEY, SETTING_PROXY_CA_CERT_PATH,
    SETTING_PROXY_ENABLED, SETTING_PROXY_NO_PROXY, SETTING_PROXY_PASSWORD, SETTING_PROXY_URL,
    SETTING_PROXY_USERNAME, apply_patch_to_settings, auth_status_to_db, cooldown_reason_from_db,
    cooldown_reason_to_db, decode_model_options, encode_model_options, format_opt_utc, format_utc,
    hydrate_daemon_settings, hydrate_proxy_runtime_config, merge_proxy_settings_patch,
    normalize_cached_binary_key, normalize_daemon_settings, parse_opt_utc, parse_utc,
    path_to_db_string, quota_source_from_db, quota_source_to_db, serialize_daemon_settings_entries,
    switch_reason_from_db, switch_reason_to_db,
};
use crate::error::{StorageError, StorageResult};

const ACCOUNT_COLUMNS: &str = "id, label, email_hint, discovered_email, notes, tier, detected_tier, priority_rank, enabled, auth_status, validation_url, gemini_home, agy_version, last_auth_check_at, created_at, updated_at";

/// Input payload for appending an audit row into `failover_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFailoverEvent {
    /// Native 1:1 UUID v4 `sessionId`.
    pub session_id: String,
    /// Previous account ID if switching away from an existing account.
    pub from_account_id: Option<AccountId>,
    /// Replacement account ID switched to.
    pub to_account_id: AccountId,
    /// Requested model ID at the time of switch, if known.
    pub model_id: Option<String>,
    /// Reason for switching.
    pub reason: SwitchReason,
    /// Safe diagnostic detail (never containing OAuth tokens or raw secrets).
    pub detail: Option<String>,
    /// Timestamp when the failover occurred.
    pub created_at: DateTime<Utc>,
}

fn decode_account_row(row: &Row<'_>) -> StorageResult<AccountRecord> {
    let id: String = row.get(0)?;
    let label: String = row.get(1)?;
    let email_hint: Option<String> = row.get(2)?;
    let discovered_email: Option<String> = row.get(3)?;
    let notes: Option<String> = row.get(4)?;
    let tier: Option<String> = row.get(5)?;
    let detected_tier: Option<String> = row.get(6)?;
    let priority_rank: i64 = row.get(7)?;
    let enabled: i64 = row.get(8)?;
    let auth_status_str: String = row.get(9)?;
    let validation_url: Option<String> = row.get(10)?;
    let gemini_home: String = row.get(11)?;
    let agy_version: Option<String> = row.get(12)?;
    let last_auth_check_at_str: Option<String> = row.get(13)?;
    let created_at_str: String = row.get(14)?;
    let updated_at_str: String = row.get(15)?;

    let auth_status =
        AuthStatus::from_db(&auth_status_str, validation_url).map_err(StorageError::CorruptData)?;

    Ok(AccountRecord {
        id: AccountId::from(id),
        label,
        email_hint,
        discovered_email,
        notes,
        tier,
        detected_tier,
        priority_rank,
        enabled: enabled != 0,
        auth_status,
        gemini_home: PathBuf::from(gemini_home),
        agy_version,
        last_auth_check_at: parse_opt_utc(last_auth_check_at_str, "accounts.last_auth_check_at")?,
        created_at: parse_utc(&created_at_str, "accounts.created_at")?,
        updated_at: parse_utc(&updated_at_str, "accounts.updated_at")?,
    })
}

fn decode_model_row(row: &Row<'_>) -> StorageResult<ModelEntitlement> {
    let account_id: String = row.get(0)?;
    let model_id: String = row.get(1)?;
    let display_name: String = row.get(2)?;
    let is_default: i64 = row.get(3)?;
    let options_json: Option<String> = row.get(4)?;
    let updated_at_str: String = row.get(5)?;

    let (thought_level, raw_options_json) = decode_model_options(options_json.as_deref())?;

    Ok(ModelEntitlement {
        account_id: AccountId::from(account_id),
        model_id,
        display_name,
        is_default: is_default != 0,
        thought_level,
        raw_options_json,
        updated_at: parse_utc(&updated_at_str, "account_models.updated_at")?,
    })
}

fn decode_override_row(row: &Row<'_>) -> StorageResult<ModelGroupOverride> {
    let model_pattern: String = row.get(0)?;
    let group_name: String = row.get(1)?;
    let updated_at_str: String = row.get(2)?;

    Ok(ModelGroupOverride {
        model_pattern,
        group_name,
        updated_at: parse_utc(&updated_at_str, "model_group_overrides.updated_at")?,
    })
}

fn decode_quota_bucket_row(row: &Row<'_>) -> StorageResult<QuotaBucketSnapshot> {
    let account_id: String = row.get(0)?;
    let group_name: String = row.get(1)?;
    let bucket_id: String = row.get(2)?;
    let window_str: String = row.get(3)?;
    let remaining_fraction: f64 = row.get(4)?;
    let resets_at_str: Option<String> = row.get(5)?;
    let source_str: String = row.get(6)?;
    let observed_at_str: String = row.get(7)?;

    Ok(QuotaBucketSnapshot {
        account_id: AccountId::from(account_id),
        group_name,
        bucket_id,
        window: QuotaWindowKind::from_wire_str(&window_str),
        remaining_fraction,
        resets_at: parse_opt_utc(resets_at_str, "quota_buckets.resets_at")?,
        source: quota_source_from_db(&source_str)?,
        observed_at: parse_utc(&observed_at_str, "quota_buckets.observed_at")?,
    })
}

fn decode_cooldown_row(row: &Row<'_>) -> StorageResult<CooldownRecord> {
    let account_id: String = row.get(0)?;
    let scope_key: String = row.get(1)?;
    let reason_str: String = row.get(2)?;
    let reset_at_str: Option<String> = row.get(3)?;
    let created_at_str: String = row.get(4)?;

    Ok(CooldownRecord {
        account_id: AccountId::from(account_id),
        scope: CooldownScope::from_scope_key(&scope_key),
        reason: cooldown_reason_from_db(&reason_str)?,
        reset_at: parse_opt_utc(reset_at_str, "cooldowns.reset_at")?,
        created_at: parse_utc(&created_at_str, "cooldowns.created_at")?,
    })
}

fn decode_session_row(row: &Row<'_>) -> StorageResult<PersistedSessionState> {
    let session_id: String = row.get(0)?;
    let active_account_id: String = row.get(1)?;
    let cwd: String = row.get(2)?;
    let selected_model: Option<String> = row.get(3)?;
    let selected_mode: Option<String> = row.get(4)?;
    let selected_options_json: String = row.get(5)?;
    let additional_directories_json: String = row.get(6)?;
    let session_meta_json: Option<String> = row.get(7)?;
    let last_turn_at_str: Option<String> = row.get(8)?;
    let updated_at_str: String = row.get(9)?;

    let selected_options: Map<String, Value> = serde_json::from_str(&selected_options_json)?;
    let additional_directories: Vec<PathBuf> = serde_json::from_str(&additional_directories_json)?;
    let session_meta: Option<Value> = session_meta_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(PersistedSessionState {
        session_id,
        active_account_id: AccountId::from(active_account_id),
        cwd: PathBuf::from(cwd),
        selected_model,
        selected_mode,
        selected_options,
        additional_directories,
        session_meta,
        last_turn_at: parse_opt_utc(last_turn_at_str, "sessions.last_turn_at")?,
        updated_at: parse_utc(&updated_at_str, "sessions.updated_at")?,
    })
}

fn decode_failover_event_row(row: &Row<'_>) -> StorageResult<FailoverEventRecord> {
    let id: i64 = row.get(0)?;
    let session_id: String = row.get(1)?;
    let from_account_id: Option<String> = row.get(2)?;
    let to_account_id: String = row.get(3)?;
    let model_id: Option<String> = row.get(4)?;
    let reason_str: String = row.get(5)?;
    let detail: Option<String> = row.get(6)?;
    let created_at_str: String = row.get(7)?;

    Ok(FailoverEventRecord {
        id,
        session_id,
        from_account_id: from_account_id.map(AccountId::from),
        to_account_id: AccountId::from(to_account_id),
        model_id,
        reason: switch_reason_from_db(&reason_str)?,
        detail,
        created_at: parse_utc(&created_at_str, "failover_events.created_at")?,
    })
}

fn ensure_account_exists(conn: &Connection, account_id: &AccountId) -> StorageResult<()> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?1)",
        [account_id.as_str()],
        |row| row.get::<_, i64>(0).map(|flag| flag != 0),
    )?;
    if !exists {
        return Err(StorageError::NotFound(format!(
            "account '{}' not found",
            account_id
        )));
    }
    Ok(())
}

pub(crate) fn insert_account(
    conn: &Connection,
    mut account: AccountRecord,
) -> StorageResult<AccountRecord> {
    let normalized_home = crate::codec::normalize_path(&account.gemini_home)?;
    let home_str = normalized_home.to_string_lossy().into_owned();
    account.gemini_home = normalized_home;

    let (status_str, validation_url) = auth_status_to_db(&account.auth_status)?;
    if let AuthStatus::ValidationRequired(_) = &account.auth_status {
        account.auth_status = AuthStatus::from_db(status_str, validation_url.clone())
            .map_err(|err| StorageError::InvalidInput(format!("invalid validation_url: {err}")))?;
    }

    conn.execute(
        "INSERT INTO accounts (
            id, label, email_hint, discovered_email, notes, tier, detected_tier, priority_rank, enabled,
            auth_status, validation_url, gemini_home, agy_version,
            last_auth_check_at, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            account.id.as_str(),
            account.label,
            account.email_hint,
            account.discovered_email,
            account.notes,
            account.tier,
            account.detected_tier,
            account.priority_rank,
            i64::from(account.enabled),
            status_str,
            validation_url,
            home_str,
            account.agy_version,
            format_opt_utc(account.last_auth_check_at),
            format_utc(account.created_at),
            format_utc(account.updated_at),
        ],
    )?;

    Ok(account)
}

pub(crate) fn get_account(
    conn: &Connection,
    account_id: &AccountId,
) -> StorageResult<Option<AccountRecord>> {
    let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE id = ?1");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([account_id.as_str()])?;
    match rows.next()? {
        Some(row) => Ok(Some(decode_account_row(row)?)),
        None => Ok(None),
    }
}

pub(crate) fn list_accounts(conn: &Connection) -> StorageResult<Vec<AccountRecord>> {
    let sql = format!(
        "SELECT {ACCOUNT_COLUMNS} FROM accounts ORDER BY priority_rank ASC, created_at ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_account_row(row)?);
    }
    Ok(out)
}

pub(crate) fn update_account(
    conn: &mut Connection,
    account_id: &AccountId,
    patch: AccountPatch,
) -> StorageResult<AccountRecord> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut account = get_account(&tx, account_id)?
        .ok_or_else(|| StorageError::NotFound(format!("account '{account_id}' not found")))?;

    if let Some(label) = patch.label {
        account.label = label;
    }
    if let Some(email_hint) = patch.email_hint {
        account.email_hint = email_hint;
    }
    if let Some(notes) = patch.notes {
        account.notes = notes;
    }
    if let Some(tier) = patch.tier {
        account.tier = tier;
    }
    if let Some(enabled) = patch.enabled {
        account.enabled = enabled;
    }
    if let Some(priority_rank) = patch.priority_rank {
        account.priority_rank = priority_rank;
    }
    account.updated_at = Utc::now();

    tx.execute(
        "UPDATE accounts
         SET label = ?2, email_hint = ?3, notes = ?4, tier = ?5, enabled = ?6, priority_rank = ?7, updated_at = ?8
         WHERE id = ?1",
        params![
            account.id.as_str(),
            account.label,
            account.email_hint,
            account.notes,
            account.tier,
            i64::from(account.enabled),
            account.priority_rank,
            format_utc(account.updated_at),
        ],
    )?;

    tx.commit()?;
    Ok(account)
}

pub(crate) fn set_account_auth_status(
    conn: &mut Connection,
    account_id: &AccountId,
    auth_status: AuthStatus,
    last_auth_check_at: Option<DateTime<Utc>>,
) -> StorageResult<AccountRecord> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut account = get_account(&tx, account_id)?
        .ok_or_else(|| StorageError::NotFound(format!("account '{account_id}' not found")))?;

    let (status_str, validation_url) = auth_status_to_db(&auth_status)?;
    account.auth_status = AuthStatus::from_db(status_str, validation_url.clone())
        .map_err(StorageError::CorruptData)?;
    if let Some(checked_at) = last_auth_check_at {
        account.last_auth_check_at = Some(checked_at);
    }
    account.updated_at = Utc::now();

    tx.execute(
        "UPDATE accounts
         SET auth_status = ?2, validation_url = ?3, last_auth_check_at = ?4, updated_at = ?5
         WHERE id = ?1",
        params![
            account.id.as_str(),
            status_str,
            validation_url,
            format_opt_utc(account.last_auth_check_at),
            format_utc(account.updated_at),
        ],
    )?;

    tx.commit()?;
    Ok(account)
}

pub(crate) fn set_account_agy_version(
    conn: &mut Connection,
    account_id: &AccountId,
    agy_version: Option<String>,
) -> StorageResult<AccountRecord> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut account = get_account(&tx, account_id)?
        .ok_or_else(|| StorageError::NotFound(format!("account '{account_id}' not found")))?;

    account.agy_version = agy_version;
    account.updated_at = Utc::now();

    tx.execute(
        "UPDATE accounts SET agy_version = ?2, updated_at = ?3 WHERE id = ?1",
        params![
            account.id.as_str(),
            account.agy_version,
            format_utc(account.updated_at),
        ],
    )?;

    tx.commit()?;
    Ok(account)
}

pub(crate) fn set_account_discovered_metadata(
    conn: &mut Connection,
    account_id: &AccountId,
    discovered_email: Option<Option<String>>,
    detected_tier: Option<Option<String>>,
) -> StorageResult<AccountRecord> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut account = get_account(&tx, account_id)?
        .ok_or_else(|| StorageError::NotFound(format!("account '{account_id}' not found")))?;

    if let Some(email) = discovered_email {
        account.discovered_email = email;
    }
    if let Some(tier) = detected_tier {
        account.detected_tier = tier;
    }
    account.updated_at = Utc::now();

    tx.execute(
        "UPDATE accounts SET discovered_email = ?2, detected_tier = ?3, updated_at = ?4 WHERE id = ?1",
        params![
            account.id.as_str(),
            account.discovered_email,
            account.detected_tier,
            format_utc(account.updated_at),
        ],
    )?;

    tx.commit()?;
    Ok(account)
}

pub(crate) fn reorder_accounts(
    conn: &mut Connection,
    ordered_ids: &[AccountId],
) -> StorageResult<()> {
    let mut seen = HashSet::with_capacity(ordered_ids.len());
    for id in ordered_ids {
        if !seen.insert(id.as_str()) {
            return Err(StorageError::InvalidInput(format!(
                "duplicate account_id '{id}' in reorder_accounts"
            )));
        }
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut existing = HashSet::new();
    {
        let mut stmt = tx.prepare("SELECT id FROM accounts")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            existing.insert(id);
        }
    }

    for id in ordered_ids {
        if !existing.contains(id.as_str()) {
            return Err(StorageError::NotFound(format!(
                "account '{id}' not found in reorder_accounts"
            )));
        }
    }
    if ordered_ids.len() != existing.len() {
        return Err(StorageError::InvalidInput(format!(
            "reorder_accounts requires all {} account IDs (received {})",
            existing.len(),
            ordered_ids.len()
        )));
    }

    let now_str = format_utc(Utc::now());
    {
        let mut stmt =
            tx.prepare("UPDATE accounts SET priority_rank = ?1, updated_at = ?2 WHERE id = ?3")?;
        for (rank, id) in ordered_ids.iter().enumerate() {
            let rank_i64 = i64::try_from(rank).map_err(|_| {
                StorageError::InvalidInput("priority_rank overflowed i64".to_owned())
            })?;
            stmt.execute(params![rank_i64, &now_str, id.as_str()])?;
        }
    }

    tx.commit()?;
    Ok(())
}

/// Deletes an account and cascades `account_models`, `quota_buckets`, and `cooldowns`.
///
/// Because `sessions.active_account_id` enforces `ON DELETE RESTRICT`, any existing `sessions` rows
/// referencing `account_id` are reassigned within the same transaction to the highest-priority
/// remaining account (preferring enabled + authenticated accounts), or deleted when removing the
/// last account in the pool.
pub(crate) fn delete_account(conn: &mut Connection, account_id: &AccountId) -> StorageResult<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure_account_exists(&tx, account_id)?;

    let fallback_account_id: Option<String> = {
        let mut stmt = tx.prepare(
            "SELECT id FROM accounts
             WHERE id != ?1
             ORDER BY enabled DESC,
                      CASE WHEN auth_status = 'authenticated' THEN 0 ELSE 1 END ASC,
                      priority_rank ASC,
                      created_at ASC
             LIMIT 1",
        )?;
        let mut rows = stmt.query([account_id.as_str()])?;
        rows.next()?.map(|row| row.get(0)).transpose()?
    };

    if let Some(fallback_id) = fallback_account_id {
        tx.execute(
            "UPDATE sessions SET active_account_id = ?1, updated_at = ?2 WHERE active_account_id = ?3",
            params![fallback_id, format_utc(Utc::now()), account_id.as_str()],
        )?;
    } else {
        tx.execute(
            "DELETE FROM sessions WHERE active_account_id = ?1",
            [account_id.as_str()],
        )?;
    }

    tx.execute("DELETE FROM accounts WHERE id = ?1", [account_id.as_str()])?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn replace_account_models(
    conn: &mut Connection,
    account_id: &AccountId,
    models: Vec<ModelEntitlement>,
) -> StorageResult<()> {
    for model in &models {
        if model.account_id != *account_id {
            return Err(StorageError::InvalidInput(format!(
                "model '{}' belongs to account '{}', expected '{}'",
                model.model_id, model.account_id, account_id
            )));
        }
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure_account_exists(&tx, account_id)?;
    tx.execute(
        "DELETE FROM account_models WHERE account_id = ?1",
        [account_id.as_str()],
    )?;

    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO account_models (
                account_id, model_id, display_name, is_default, options_json, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for model in models {
            let options_json = encode_model_options(
                model.thought_level.as_ref(),
                model.raw_options_json.as_ref(),
            )?;
            stmt.execute(params![
                account_id.as_str(),
                model.model_id,
                model.display_name,
                i64::from(model.is_default),
                options_json,
                format_utc(model.updated_at),
            ])?;
        }
    }

    tx.commit()?;
    Ok(())
}

pub(crate) fn list_account_models(
    conn: &Connection,
    account_id: &AccountId,
) -> StorageResult<Vec<ModelEntitlement>> {
    let mut stmt = conn.prepare(
        "SELECT account_id, model_id, display_name, is_default, options_json, updated_at
         FROM account_models
         WHERE account_id = ?1
         ORDER BY is_default DESC, model_id ASC",
    )?;
    let mut rows = stmt.query([account_id.as_str()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_model_row(row)?);
    }
    Ok(out)
}

pub(crate) fn list_all_models(conn: &Connection) -> StorageResult<Vec<ModelEntitlement>> {
    let mut stmt = conn.prepare(
        "SELECT account_id, model_id, display_name, is_default, options_json, updated_at
         FROM account_models
         ORDER BY account_id ASC, is_default DESC, model_id ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_model_row(row)?);
    }
    Ok(out)
}

pub(crate) fn list_model_group_overrides(
    conn: &Connection,
) -> StorageResult<Vec<ModelGroupOverride>> {
    let mut stmt = conn.prepare(
        "SELECT model_pattern, group_name, updated_at
         FROM model_group_overrides
         ORDER BY model_pattern ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_override_row(row)?);
    }
    Ok(out)
}

pub(crate) fn replace_model_group_overrides(
    conn: &mut Connection,
    overrides: Vec<ModelGroupOverride>,
) -> StorageResult<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM model_group_overrides", [])?;

    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO model_group_overrides (model_pattern, group_name, updated_at)
             VALUES (?1, ?2, ?3)",
        )?;
        for entry in overrides {
            stmt.execute(params![
                entry.model_pattern,
                entry.group_name,
                format_utc(entry.updated_at),
            ])?;
        }
    }

    tx.commit()?;
    Ok(())
}

fn validate_quota_bucket(bucket: &QuotaBucketSnapshot) -> StorageResult<()> {
    if !bucket.remaining_fraction.is_finite() {
        return Err(StorageError::InvalidInput(format!(
            "quota bucket '{}/{}' has non-finite remaining_fraction",
            bucket.group_name, bucket.bucket_id
        )));
    }
    Ok(())
}

pub(crate) fn replace_account_quota_buckets(
    conn: &mut Connection,
    account_id: &AccountId,
    buckets: Vec<QuotaBucketSnapshot>,
) -> StorageResult<()> {
    for bucket in &buckets {
        if bucket.account_id != *account_id {
            return Err(StorageError::InvalidInput(format!(
                "quota bucket '{}/{}' belongs to account '{}', expected '{}'",
                bucket.group_name, bucket.bucket_id, bucket.account_id, account_id
            )));
        }
        validate_quota_bucket(bucket)?;
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure_account_exists(&tx, account_id)?;
    tx.execute(
        "DELETE FROM quota_buckets WHERE account_id = ?1",
        [account_id.as_str()],
    )?;

    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO quota_buckets (
                account_id, group_name, bucket_id, window, remaining_fraction, resets_at, source, observed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for bucket in buckets {
            stmt.execute(params![
                account_id.as_str(),
                bucket.group_name,
                bucket.bucket_id,
                bucket.window.as_wire_str(),
                bucket.remaining_fraction,
                format_opt_utc(bucket.resets_at),
                quota_source_to_db(bucket.source),
                format_utc(bucket.observed_at),
            ])?;
        }
    }

    tx.commit()?;
    Ok(())
}

pub(crate) fn upsert_quota_buckets(
    conn: &mut Connection,
    buckets: Vec<QuotaBucketSnapshot>,
) -> StorageResult<()> {
    for bucket in &buckets {
        validate_quota_bucket(bucket)?;
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO quota_buckets (
                account_id, group_name, bucket_id, window, remaining_fraction, resets_at, source, observed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(account_id, group_name, bucket_id, window) DO UPDATE SET
                remaining_fraction = excluded.remaining_fraction,
                resets_at = excluded.resets_at,
                source = excluded.source,
                observed_at = excluded.observed_at",
        )?;
        for bucket in buckets {
            stmt.execute(params![
                bucket.account_id.as_str(),
                bucket.group_name,
                bucket.bucket_id,
                bucket.window.as_wire_str(),
                bucket.remaining_fraction,
                format_opt_utc(bucket.resets_at),
                quota_source_to_db(bucket.source),
                format_utc(bucket.observed_at),
            ])?;
        }
    }

    tx.commit()?;
    Ok(())
}

pub(crate) fn list_quota_buckets_for_account(
    conn: &Connection,
    account_id: &AccountId,
) -> StorageResult<Vec<QuotaBucketSnapshot>> {
    let mut stmt = conn.prepare(
        "SELECT account_id, group_name, bucket_id, window, remaining_fraction, resets_at, source, observed_at
         FROM quota_buckets
         WHERE account_id = ?1
         ORDER BY group_name ASC, bucket_id ASC, window ASC",
    )?;
    let mut rows = stmt.query([account_id.as_str()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_quota_bucket_row(row)?);
    }
    Ok(out)
}

pub(crate) fn list_all_quota_buckets(conn: &Connection) -> StorageResult<Vec<QuotaBucketSnapshot>> {
    let mut stmt = conn.prepare(
        "SELECT account_id, group_name, bucket_id, window, remaining_fraction, resets_at, source, observed_at
         FROM quota_buckets
         ORDER BY account_id ASC, group_name ASC, bucket_id ASC, window ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_quota_bucket_row(row)?);
    }
    Ok(out)
}

pub(crate) fn upsert_cooldown(conn: &Connection, cooldown: CooldownRecord) -> StorageResult<()> {
    conn.execute(
        "INSERT INTO cooldowns (account_id, scope_key, reason, reset_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(account_id, scope_key) DO UPDATE SET
             reason = excluded.reason,
             reset_at = excluded.reset_at,
             created_at = excluded.created_at",
        params![
            cooldown.account_id.as_str(),
            cooldown.scope.to_scope_key(),
            cooldown_reason_to_db(cooldown.reason),
            format_opt_utc(cooldown.reset_at),
            format_utc(cooldown.created_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn clear_account_cooldowns(
    conn: &Connection,
    account_id: &AccountId,
) -> StorageResult<usize> {
    let count = conn.execute(
        "DELETE FROM cooldowns WHERE account_id = ?1",
        [account_id.as_str()],
    )?;
    Ok(count)
}

pub(crate) fn clear_cooldown(
    conn: &Connection,
    account_id: &AccountId,
    scope: &CooldownScope,
) -> StorageResult<bool> {
    let count = conn.execute(
        "DELETE FROM cooldowns WHERE account_id = ?1 AND scope_key = ?2",
        params![account_id.as_str(), scope.to_scope_key()],
    )?;
    Ok(count > 0)
}

pub(crate) fn list_active_cooldowns(
    conn: &Connection,
    now: DateTime<Utc>,
) -> StorageResult<Vec<CooldownRecord>> {
    let now_str = format_utc(now);
    let mut stmt = conn.prepare(
        "SELECT account_id, scope_key, reason, reset_at, created_at
         FROM cooldowns
         WHERE reset_at IS NULL OR reset_at > ?1
         ORDER BY account_id ASC, scope_key ASC",
    )?;
    let mut rows = stmt.query([now_str])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_cooldown_row(row)?);
    }
    Ok(out)
}

pub(crate) fn list_active_cooldowns_for_account(
    conn: &Connection,
    account_id: &AccountId,
    now: DateTime<Utc>,
) -> StorageResult<Vec<CooldownRecord>> {
    let now_str = format_utc(now);
    let mut stmt = conn.prepare(
        "SELECT account_id, scope_key, reason, reset_at, created_at
         FROM cooldowns
         WHERE account_id = ?1 AND (reset_at IS NULL OR reset_at > ?2)
         ORDER BY scope_key ASC",
    )?;
    let mut rows = stmt.query(params![account_id.as_str(), now_str])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_cooldown_row(row)?);
    }
    Ok(out)
}

pub(crate) fn prune_expired_cooldowns(
    conn: &Connection,
    now: DateTime<Utc>,
) -> StorageResult<usize> {
    let now_str = format_utc(now);
    let deleted = conn.execute(
        "DELETE FROM cooldowns WHERE reset_at IS NOT NULL AND reset_at <= ?1",
        [now_str],
    )?;
    Ok(deleted)
}

pub(crate) fn upsert_session(
    conn: &Connection,
    mut state: PersistedSessionState,
) -> StorageResult<PersistedSessionState> {
    let cwd_str = path_to_db_string(&state.cwd)?;
    state.cwd = PathBuf::from(&cwd_str);
    state.additional_directories = state
        .additional_directories
        .iter()
        .map(|dir| crate::codec::normalize_path(dir))
        .collect::<StorageResult<Vec<_>>>()?;

    let selected_options_json = serde_json::to_string(&state.selected_options)?;
    let additional_directories_json = serde_json::to_string(&state.additional_directories)?;
    let session_meta_json = state
        .session_meta
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;

    conn.execute(
        "INSERT INTO sessions (
            session_id, active_account_id, cwd, selected_model, selected_mode,
            selected_options_json, additional_directories_json, session_meta_json,
            last_turn_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(session_id) DO UPDATE SET
            active_account_id = excluded.active_account_id,
            cwd = excluded.cwd,
            selected_model = excluded.selected_model,
            selected_mode = excluded.selected_mode,
            selected_options_json = excluded.selected_options_json,
            additional_directories_json = excluded.additional_directories_json,
            session_meta_json = excluded.session_meta_json,
            last_turn_at = excluded.last_turn_at,
            updated_at = excluded.updated_at",
        params![
            state.session_id,
            state.active_account_id.as_str(),
            cwd_str,
            state.selected_model,
            state.selected_mode,
            selected_options_json,
            additional_directories_json,
            session_meta_json,
            format_opt_utc(state.last_turn_at),
            format_utc(state.updated_at),
        ],
    )?;

    Ok(state)
}

pub(crate) fn get_session(
    conn: &Connection,
    session_id: &str,
) -> StorageResult<Option<PersistedSessionState>> {
    let mut stmt = conn.prepare(
        "SELECT session_id, active_account_id, cwd, selected_model, selected_mode,
                selected_options_json, additional_directories_json, session_meta_json,
                last_turn_at, updated_at
         FROM sessions
         WHERE session_id = ?1",
    )?;
    let mut rows = stmt.query([session_id])?;
    match rows.next()? {
        Some(row) => Ok(Some(decode_session_row(row)?)),
        None => Ok(None),
    }
}

pub(crate) fn list_sessions(conn: &Connection) -> StorageResult<Vec<PersistedSessionState>> {
    let mut stmt = conn.prepare(
        "SELECT session_id, active_account_id, cwd, selected_model, selected_mode,
                selected_options_json, additional_directories_json, session_meta_json,
                last_turn_at, updated_at
         FROM sessions
         ORDER BY updated_at DESC, session_id ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_session_row(row)?);
    }
    Ok(out)
}

pub(crate) fn delete_session(conn: &Connection, session_id: &str) -> StorageResult<bool> {
    let deleted = conn.execute("DELETE FROM sessions WHERE session_id = ?1", [session_id])?;
    Ok(deleted > 0)
}

pub(crate) fn prune_missing_sessions(
    conn: &mut Connection,
    existing_ids: &[String],
) -> StorageResult<usize> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if existing_ids.is_empty() {
        let deleted = tx.execute("DELETE FROM sessions", [])?;
        tx.commit()?;
        return Ok(deleted);
    }

    let keep: HashSet<&str> = existing_ids.iter().map(String::as_str).collect();
    let mut stale = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT session_id FROM sessions")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if !keep.contains(id.as_str()) {
                stale.push(id);
            }
        }
    }

    let mut deleted = 0usize;
    if !stale.is_empty() {
        let mut del_stmt = tx.prepare("DELETE FROM sessions WHERE session_id = ?1")?;
        for id in stale {
            deleted += del_stmt.execute([id])?;
        }
    }

    tx.commit()?;
    Ok(deleted)
}

pub(crate) fn reassign_sessions_account(
    conn: &mut Connection,
    from_account_id: &AccountId,
    to_account_id: &AccountId,
) -> StorageResult<usize> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure_account_exists(&tx, to_account_id)?;
    let updated = tx.execute(
        "UPDATE sessions SET active_account_id = ?1, updated_at = ?2 WHERE active_account_id = ?3",
        params![
            to_account_id.as_str(),
            format_utc(Utc::now()),
            from_account_id.as_str()
        ],
    )?;
    tx.commit()?;
    Ok(updated)
}

pub(crate) fn delete_sessions_for_account(
    conn: &Connection,
    account_id: &AccountId,
) -> StorageResult<usize> {
    let deleted = conn.execute(
        "DELETE FROM sessions WHERE active_account_id = ?1",
        [account_id.as_str()],
    )?;
    Ok(deleted)
}

pub(crate) fn record_failover_event(
    conn: &Connection,
    event: NewFailoverEvent,
) -> StorageResult<i64> {
    conn.execute(
        "INSERT INTO failover_events (
            session_id, from_account_id, to_account_id, model_id, reason, detail, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.session_id,
            event.from_account_id.as_ref().map(AccountId::as_str),
            event.to_account_id.as_str(),
            event.model_id,
            switch_reason_to_db(event.reason),
            event.detail,
            format_utc(event.created_at),
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn list_failover_events(
    conn: &Connection,
    limit: usize,
) -> StorageResult<Vec<FailoverEventRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(
        "SELECT id, session_id, from_account_id, to_account_id, model_id, reason, detail, created_at
         FROM failover_events
         ORDER BY created_at DESC, id DESC
         LIMIT ?1",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_failover_event_row(row)?);
    }
    Ok(out)
}

fn read_all_settings_rows(conn: &Connection) -> StorageResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare("SELECT key, value_json FROM daemon_settings")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push((row.get(0)?, row.get(1)?));
    }
    Ok(out)
}

pub(crate) fn get_settings(conn: &Connection, data_dir: &Path) -> StorageResult<DaemonSettings> {
    let rows = read_all_settings_rows(conn)?;
    hydrate_daemon_settings(data_dir, &rows)
}

pub(crate) fn get_proxy_runtime_config(conn: &Connection) -> StorageResult<ProxyRuntimeConfig> {
    let mut stmt = conn.prepare(
        "SELECT key, value_json FROM daemon_settings WHERE key IN (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    let mut rows = stmt.query(params![
        SETTING_PROXY_ENABLED,
        SETTING_PROXY_URL,
        SETTING_PROXY_USERNAME,
        SETTING_PROXY_PASSWORD,
        SETTING_PROXY_NO_PROXY,
        SETTING_PROXY_CA_CERT_PATH,
    ])?;
    let mut pairs = Vec::new();
    while let Some(row) = rows.next()? {
        pairs.push((row.get(0)?, row.get(1)?));
    }
    let cfg = hydrate_proxy_runtime_config(&pairs)?;
    if cfg.is_active() && cfg.parse_endpoint().is_err() {
        return Err(StorageError::InvalidInput(
            "stored proxy_url is invalid".to_owned(),
        ));
    }
    Ok(cfg)
}

fn write_daemon_settings_tx(
    tx: &rusqlite::Transaction<'_>,
    settings: &DaemonSettings,
) -> StorageResult<()> {
    tx.execute(
        "DELETE FROM daemon_settings WHERE key = 'daemon_settings'",
        [],
    )?;
    let entries = serialize_daemon_settings_entries(settings)?;
    let mut stmt = tx.prepare(
        "INSERT INTO daemon_settings (key, value_json)
         VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
    )?;
    for (key, value_json) in entries {
        stmt.execute(params![key, value_json])?;
    }
    Ok(())
}

pub(crate) fn save_settings(conn: &mut Connection, settings: DaemonSettings) -> StorageResult<()> {
    let normalized = normalize_daemon_settings(settings)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    write_daemon_settings_tx(&tx, &normalized)?;
    if !normalized.proxy.has_password
        || normalized.proxy.url.is_none()
        || normalized.proxy.username.is_none()
    {
        tx.execute(
            "DELETE FROM daemon_settings WHERE key = ?1",
            [SETTING_PROXY_PASSWORD],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn apply_settings_patch(
    conn: &mut Connection,
    data_dir: &Path,
    mut patch: DaemonSettingsPatch,
) -> StorageResult<DaemonSettings> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let rows = read_all_settings_rows(&tx)?;
    let mut settings = hydrate_daemon_settings(data_dir, &rows)?;
    let proxy_patch = patch.proxy.take();
    apply_patch_to_settings(&mut settings, patch)?;

    let updated_password: Option<Option<String>> = if let Some(proxy_patch) = proxy_patch {
        let existing_proxy = hydrate_proxy_runtime_config(&rows)?;
        let effective_proxy = merge_proxy_settings_patch(existing_proxy, proxy_patch)?;
        settings.proxy = effective_proxy.to_redacted_settings();
        Some(effective_proxy.password)
    } else {
        None
    };

    let normalized = normalize_daemon_settings(settings)?;
    write_daemon_settings_tx(&tx, &normalized)?;

    if let Some(password) = updated_password {
        if let Some(secret) = password.as_deref() {
            let encoded = serde_json::to_string(secret)?;
            tx.execute(
                "INSERT INTO daemon_settings (key, value_json)
                 VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                params![SETTING_PROXY_PASSWORD, encoded],
            )?;
        } else {
            tx.execute(
                "DELETE FROM daemon_settings WHERE key = ?1",
                [SETTING_PROXY_PASSWORD],
            )?;
        }
    }

    tx.commit()?;
    Ok(normalized)
}

pub(crate) fn save_cached_initialize(
    conn: &mut Connection,
    initialize_json: Option<Value>,
    key: Option<CachedBinaryKey>,
) -> StorageResult<()> {
    let normalized_key = normalize_cached_binary_key(key)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let init_str = serde_json::to_string(&initialize_json)?;
    let key_str = serde_json::to_string(&normalized_key)?;
    tx.execute(
        "INSERT INTO daemon_settings (key, value_json)
         VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![SETTING_CACHED_INITIALIZE_JSON, init_str],
    )?;
    tx.execute(
        "INSERT INTO daemon_settings (key, value_json)
         VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![SETTING_CACHED_INITIALIZE_KEY, key_str],
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn get_setting_json(conn: &Connection, key: &str) -> StorageResult<Option<Value>> {
    let mut stmt = conn.prepare("SELECT value_json FROM daemon_settings WHERE key = ?1")?;
    let mut rows = stmt.query([key])?;
    match rows.next()? {
        Some(row) => {
            let raw: String = row.get(0)?;
            Ok(Some(serde_json::from_str(&raw)?))
        }
        None => Ok(None),
    }
}

pub(crate) fn set_setting_json(conn: &Connection, key: &str, value: Value) -> StorageResult<()> {
    let encoded = serde_json::to_string(&value)?;
    conn.execute(
        "INSERT INTO daemon_settings (key, value_json)
         VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![key, encoded],
    )?;
    Ok(())
}

pub(crate) fn delete_setting(conn: &Connection, key: &str) -> StorageResult<bool> {
    let deleted = conn.execute("DELETE FROM daemon_settings WHERE key = ?1", [key])?;
    Ok(deleted > 0)
}
