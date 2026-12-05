//! Async single-writer SQLite actor bridge (`StorageHandle`) and read-only handle (`ReadOnlyStorage`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agy_proxy_core::{
    AccountId, AccountPatch, AccountRecord, AuthStatus, CachedBinaryKey, CooldownRecord,
    CooldownScope, DaemonSettings, DaemonSettingsPatch, FailoverEventRecord, ModelEntitlement,
    ModelGroupOverride, PersistedSessionState, ProxyRuntimeConfig, QuotaBucketSnapshot,
    normalize_path_best_effort,
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::codec::SETTING_PROXY_PASSWORD;
use crate::error::{StorageError, StorageResult};
use crate::migrations::{apply_migrations, read_schema_version};
use crate::queries::{self, NewFailoverEvent};

const CHANNEL_CAPACITY: usize = 512;
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

type ReplyTx<T> = oneshot::Sender<StorageResult<T>>;

enum DbCommand {
    Flush {
        reply: ReplyTx<()>,
    },
    SchemaVersion {
        reply: ReplyTx<Option<i64>>,
    },
    InsertAccount {
        account: AccountRecord,
        reply: ReplyTx<AccountRecord>,
    },
    GetAccount {
        account_id: AccountId,
        reply: ReplyTx<Option<AccountRecord>>,
    },
    ListAccounts {
        reply: ReplyTx<Vec<AccountRecord>>,
    },
    UpdateAccount {
        account_id: AccountId,
        patch: AccountPatch,
        reply: ReplyTx<AccountRecord>,
    },
    SetAccountAuthStatus {
        account_id: AccountId,
        auth_status: AuthStatus,
        last_auth_check_at: Option<DateTime<Utc>>,
        reply: ReplyTx<AccountRecord>,
    },
    SetAccountAgyVersion {
        account_id: AccountId,
        agy_version: Option<String>,
        reply: ReplyTx<AccountRecord>,
    },
    SetAccountDiscoveredMetadata {
        account_id: AccountId,
        discovered_email: Option<Option<String>>,
        detected_tier: Option<Option<String>>,
        reply: ReplyTx<AccountRecord>,
    },
    ReorderAccounts {
        ordered_ids: Vec<AccountId>,
        reply: ReplyTx<()>,
    },
    DeleteAccount {
        account_id: AccountId,
        reply: ReplyTx<()>,
    },
    ReplaceAccountModels {
        account_id: AccountId,
        models: Vec<ModelEntitlement>,
        reply: ReplyTx<()>,
    },
    ListAccountModels {
        account_id: AccountId,
        reply: ReplyTx<Vec<ModelEntitlement>>,
    },
    ListAllModels {
        reply: ReplyTx<Vec<ModelEntitlement>>,
    },
    ListModelGroupOverrides {
        reply: ReplyTx<Vec<ModelGroupOverride>>,
    },
    ReplaceModelGroupOverrides {
        overrides: Vec<ModelGroupOverride>,
        reply: ReplyTx<()>,
    },
    ReplaceAccountQuotaBuckets {
        account_id: AccountId,
        buckets: Vec<QuotaBucketSnapshot>,
        reply: ReplyTx<()>,
    },
    UpsertQuotaBuckets {
        buckets: Vec<QuotaBucketSnapshot>,
        reply: ReplyTx<()>,
    },
    ListQuotaBucketsForAccount {
        account_id: AccountId,
        reply: ReplyTx<Vec<QuotaBucketSnapshot>>,
    },
    ListAllQuotaBuckets {
        reply: ReplyTx<Vec<QuotaBucketSnapshot>>,
    },
    UpsertCooldown {
        cooldown: CooldownRecord,
        reply: ReplyTx<()>,
    },
    ClearAccountCooldowns {
        account_id: AccountId,
        reply: ReplyTx<usize>,
    },
    ClearCooldown {
        account_id: AccountId,
        scope: CooldownScope,
        reply: ReplyTx<bool>,
    },
    ListActiveCooldowns {
        now: DateTime<Utc>,
        reply: ReplyTx<Vec<CooldownRecord>>,
    },
    ListActiveCooldownsForAccount {
        account_id: AccountId,
        now: DateTime<Utc>,
        reply: ReplyTx<Vec<CooldownRecord>>,
    },
    PruneExpiredCooldowns {
        now: DateTime<Utc>,
        reply: ReplyTx<usize>,
    },
    UpsertSession {
        state: PersistedSessionState,
        reply: ReplyTx<PersistedSessionState>,
    },
    GetSession {
        session_id: String,
        reply: ReplyTx<Option<PersistedSessionState>>,
    },
    ListSessions {
        reply: ReplyTx<Vec<PersistedSessionState>>,
    },
    DeleteSession {
        session_id: String,
        reply: ReplyTx<bool>,
    },
    PruneMissingSessions {
        existing_ids: Vec<String>,
        reply: ReplyTx<usize>,
    },
    ReassignSessionsAccount {
        from_account_id: AccountId,
        to_account_id: AccountId,
        reply: ReplyTx<usize>,
    },
    DeleteSessionsForAccount {
        account_id: AccountId,
        reply: ReplyTx<usize>,
    },
    RecordFailoverEvent {
        event: NewFailoverEvent,
        reply: ReplyTx<i64>,
    },
    ListFailoverEvents {
        limit: usize,
        reply: ReplyTx<Vec<FailoverEventRecord>>,
    },
    GetSettings {
        data_dir: PathBuf,
        reply: ReplyTx<DaemonSettings>,
    },
    GetProxyRuntimeConfig {
        reply: ReplyTx<ProxyRuntimeConfig>,
    },
    SaveSettings {
        settings: DaemonSettings,
        reply: ReplyTx<()>,
    },
    ApplySettingsPatch {
        data_dir: PathBuf,
        patch: DaemonSettingsPatch,
        reply: ReplyTx<DaemonSettings>,
    },
    SaveCachedInitialize {
        initialize_json: Option<Value>,
        key: Option<CachedBinaryKey>,
        reply: ReplyTx<()>,
    },
    GetSettingJson {
        key: String,
        reply: ReplyTx<Option<Value>>,
    },
    SetSettingJson {
        key: String,
        value: Value,
        reply: ReplyTx<()>,
    },
    DeleteSetting {
        key: String,
        reply: ReplyTx<bool>,
    },
}

struct StorageInner {
    tx: Option<mpsc::Sender<DbCommand>>,
    worker: Option<std::thread::JoinHandle<()>>,
    db_path: PathBuf,
}

impl std::fmt::Debug for StorageInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageInner")
            .field("db_path", &self.db_path)
            .field("channel_open", &self.tx.is_some())
            .finish()
    }
}

impl Drop for StorageInner {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Async handle to the single-writer SQLite persistence actor.
///
/// Cloning [`StorageHandle`] shares the same underlying `mpsc` command channel. When the last
/// handle is dropped (or [`StorageHandle::close`] is awaited on the last handle), the channel
/// closes, the dedicated `agy-sqlite-writer` OS thread drains all pending commands, and the SQLite
/// connection is cleanly closed.
#[derive(Clone, Debug)]
pub struct StorageHandle {
    inner: Arc<StorageInner>,
}

impl StorageHandle {
    /// Opens or creates the SQLite database at `db_path` on a dedicated `agy-sqlite-writer` OS
    /// thread, configures `WAL`/`busy_timeout = 5000`/`synchronous = NORMAL`/`foreign_keys = ON`,
    /// and applies embedded migrations idempotently.
    pub async fn open(db_path: impl AsRef<Path>) -> StorageResult<Self> {
        let requested_path = db_path.as_ref().to_path_buf();
        let (tx, mut rx) = mpsc::channel::<DbCommand>(CHANNEL_CAPACITY);
        let (init_tx, init_rx) = oneshot::channel::<StorageResult<PathBuf>>();

        let worker = std::thread::Builder::new()
            .name("agy-sqlite-writer".to_owned())
            .spawn(move || {
                let (mut conn, canonical_path) = match open_writer_connection(&requested_path) {
                    Ok((conn, canonical_path)) => {
                        let _ = init_tx.send(Ok(canonical_path.clone()));
                        (conn, canonical_path)
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };

                while let Some(cmd) = rx.blocking_recv() {
                    dispatch_command(&mut conn, &canonical_path, cmd);
                }
            })?;

        let canonical_path = match init_rx.await {
            Ok(Ok(path)) => path,
            Ok(Err(err)) => {
                let _ = worker.join();
                return Err(err);
            }
            Err(_) => {
                let _ = worker.join();
                return Err(StorageError::WorkerExited(
                    "database initialization aborted before reporting status".to_owned(),
                ));
            }
        };

        Ok(Self {
            inner: Arc::new(StorageInner {
                tx: Some(tx),
                worker: Some(worker),
                db_path: canonical_path,
            }),
        })
    }

    /// Returns the canonicalized path to the SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.inner.db_path
    }

    /// Waits for all queued commands preceding this call to complete on the writer thread.
    pub async fn flush(&self) -> StorageResult<()> {
        self.call(|reply| DbCommand::Flush { reply }).await
    }

    /// Drops this handle and, if it was the last clone, drains queued writes and awaits worker exit
    /// via `spawn_blocking`.
    pub async fn close(self) -> StorageResult<()> {
        if let Ok(mut inner) = Arc::try_unwrap(self.inner) {
            drop(inner.tx.take());
            if let Some(handle) = inner.worker.take() {
                tokio::task::spawn_blocking(move || {
                    handle
                        .join()
                        .map_err(|_| StorageError::WorkerExited("worker thread panicked".into()))
                })
                .await
                .map_err(|err| StorageError::WorkerExited(err.to_string()))??;
            }
        }
        Ok(())
    }

    async fn call<T>(&self, build: impl FnOnce(ReplyTx<T>) -> DbCommand) -> StorageResult<T> {
        let tx = self.inner.tx.as_ref().ok_or(StorageError::Closed)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(build(reply_tx))
            .await
            .map_err(|_| StorageError::Closed)?;
        reply_rx
            .await
            .map_err(|_| StorageError::WorkerExited("worker dropped reply channel".to_owned()))?
    }

    /// Returns the highest applied migration version, if any.
    pub async fn schema_version(&self) -> StorageResult<Option<i64>> {
        self.call(|reply| DbCommand::SchemaVersion { reply }).await
    }

    /// Inserts a new managed account record, normalizing `gemini_home`.
    pub async fn insert_account(&self, account: AccountRecord) -> StorageResult<AccountRecord> {
        self.call(|reply| DbCommand::InsertAccount { account, reply })
            .await
    }

    /// Fetches a single account by ID.
    pub async fn get_account(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Option<AccountRecord>> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::GetAccount { account_id, reply })
            .await
    }

    /// Lists all accounts ordered by `priority_rank ASC, created_at ASC`.
    pub async fn list_accounts(&self) -> StorageResult<Vec<AccountRecord>> {
        self.call(|reply| DbCommand::ListAccounts { reply }).await
    }

    /// Applies an [`AccountPatch`] atomically and returns the updated account.
    pub async fn update_account(
        &self,
        account_id: &AccountId,
        patch: AccountPatch,
    ) -> StorageResult<AccountRecord> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::UpdateAccount {
            account_id,
            patch,
            reply,
        })
        .await
    }

    /// Updates an account's authentication status and optional check timestamp.
    pub async fn set_account_auth_status(
        &self,
        account_id: &AccountId,
        auth_status: AuthStatus,
        last_auth_check_at: Option<DateTime<Utc>>,
    ) -> StorageResult<AccountRecord> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::SetAccountAuthStatus {
            account_id,
            auth_status,
            last_auth_check_at,
            reply,
        })
        .await
    }

    /// Updates the last observed upstream `agy` version for an account.
    pub async fn set_account_agy_version(
        &self,
        account_id: &AccountId,
        agy_version: Option<String>,
    ) -> StorageResult<AccountRecord> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::SetAccountAgyVersion {
            account_id,
            agy_version,
            reply,
        })
        .await
    }

    /// Updates auto-discovered email and/or auto-detected tier metadata without altering
    /// manual user fields (`email_hint`, `tier`).
    pub async fn set_account_discovered_metadata(
        &self,
        account_id: &AccountId,
        discovered_email: Option<Option<String>>,
        detected_tier: Option<Option<String>>,
    ) -> StorageResult<AccountRecord> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::SetAccountDiscoveredMetadata {
            account_id,
            discovered_email,
            detected_tier,
            reply,
        })
        .await
    }

    /// Atomically validates the full unique account ID set and assigns contiguous `0..N` ranks.
    pub async fn reorder_accounts(&self, ordered_ids: &[AccountId]) -> StorageResult<()> {
        let ordered_ids = ordered_ids.to_vec();
        self.call(|reply| DbCommand::ReorderAccounts { ordered_ids, reply })
            .await
    }

    /// Deletes an account inside a transaction, safely reassigning or cleaning `sessions` FKs and
    /// cascading `account_models`, `quota_buckets`, and `cooldowns`.
    pub async fn delete_account(&self, account_id: &AccountId) -> StorageResult<()> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::DeleteAccount { account_id, reply })
            .await
    }

    /// Atomically replaces all discovered model entitlements for `account_id`.
    pub async fn replace_account_models(
        &self,
        account_id: &AccountId,
        models: Vec<ModelEntitlement>,
    ) -> StorageResult<()> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::ReplaceAccountModels {
            account_id,
            models,
            reply,
        })
        .await
    }

    /// Lists cached model entitlements for one account.
    pub async fn list_account_models(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Vec<ModelEntitlement>> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::ListAccountModels { account_id, reply })
            .await
    }

    /// Lists cached model entitlements across all accounts.
    pub async fn list_all_models(&self) -> StorageResult<Vec<ModelEntitlement>> {
        self.call(|reply| DbCommand::ListAllModels { reply }).await
    }

    /// Lists all configured model-pattern to quota-group overrides.
    pub async fn list_model_group_overrides(&self) -> StorageResult<Vec<ModelGroupOverride>> {
        self.call(|reply| DbCommand::ListModelGroupOverrides { reply })
            .await
    }

    /// Atomically replaces all model-pattern to quota-group overrides.
    pub async fn replace_model_group_overrides(
        &self,
        overrides: Vec<ModelGroupOverride>,
    ) -> StorageResult<()> {
        self.call(|reply| DbCommand::ReplaceModelGroupOverrides { overrides, reply })
            .await
    }

    /// Atomically replaces all cached quota buckets for `account_id`.
    pub async fn replace_account_quota_buckets(
        &self,
        account_id: &AccountId,
        buckets: Vec<QuotaBucketSnapshot>,
    ) -> StorageResult<()> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::ReplaceAccountQuotaBuckets {
            account_id,
            buckets,
            reply,
        })
        .await
    }

    /// Upserts one or more quota bucket snapshots atomically.
    pub async fn upsert_quota_buckets(
        &self,
        buckets: Vec<QuotaBucketSnapshot>,
    ) -> StorageResult<()> {
        self.call(|reply| DbCommand::UpsertQuotaBuckets { buckets, reply })
            .await
    }

    /// Lists cached quota buckets for a single account.
    pub async fn list_quota_buckets_for_account(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Vec<QuotaBucketSnapshot>> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::ListQuotaBucketsForAccount { account_id, reply })
            .await
    }

    /// Lists cached quota buckets across all accounts.
    pub async fn list_all_quota_buckets(&self) -> StorageResult<Vec<QuotaBucketSnapshot>> {
        self.call(|reply| DbCommand::ListAllQuotaBuckets { reply })
            .await
    }

    /// Inserts or updates a scoped cooldown record for an account.
    pub async fn upsert_cooldown(&self, cooldown: CooldownRecord) -> StorageResult<()> {
        self.call(|reply| DbCommand::UpsertCooldown { cooldown, reply })
            .await
    }

    /// Clears all cooldowns for `account_id` and returns the number of removed rows.
    pub async fn clear_account_cooldowns(&self, account_id: &AccountId) -> StorageResult<usize> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::ClearAccountCooldowns { account_id, reply })
            .await
    }

    /// Clears a single scoped cooldown for `account_id`.
    pub async fn clear_cooldown(
        &self,
        account_id: &AccountId,
        scope: &CooldownScope,
    ) -> StorageResult<bool> {
        let account_id = account_id.clone();
        let scope = scope.clone();
        self.call(|reply| DbCommand::ClearCooldown {
            account_id,
            scope,
            reply,
        })
        .await
    }

    /// Lists all active cooldowns at `now` (`reset_at IS NULL OR reset_at > now`).
    pub async fn list_active_cooldowns(
        &self,
        now: DateTime<Utc>,
    ) -> StorageResult<Vec<CooldownRecord>> {
        self.call(|reply| DbCommand::ListActiveCooldowns { now, reply })
            .await
    }

    /// Lists active cooldowns for a single account at `now`.
    pub async fn list_active_cooldowns_for_account(
        &self,
        account_id: &AccountId,
        now: DateTime<Utc>,
    ) -> StorageResult<Vec<CooldownRecord>> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::ListActiveCooldownsForAccount {
            account_id,
            now,
            reply,
        })
        .await
    }

    /// Deletes expired cooldowns (`reset_at IS NOT NULL AND reset_at <= now`) while preserving
    /// manual/indefinite cooldowns (`reset_at IS NULL`).
    pub async fn prune_expired_cooldowns(&self, now: DateTime<Utc>) -> StorageResult<usize> {
        self.call(|reply| DbCommand::PruneExpiredCooldowns { now, reply })
            .await
    }

    /// Inserts or updates persisted session metadata (excluding in-memory `mcpServers`).
    pub async fn upsert_session(
        &self,
        state: PersistedSessionState,
    ) -> StorageResult<PersistedSessionState> {
        self.call(|reply| DbCommand::UpsertSession { state, reply })
            .await
    }

    /// Fetches persisted session metadata by UUID v4 `session_id`.
    pub async fn get_session(
        &self,
        session_id: &str,
    ) -> StorageResult<Option<PersistedSessionState>> {
        let session_id = session_id.to_owned();
        self.call(|reply| DbCommand::GetSession { session_id, reply })
            .await
    }

    /// Lists persisted sessions ordered by `updated_at DESC`.
    pub async fn list_sessions(&self) -> StorageResult<Vec<PersistedSessionState>> {
        self.call(|reply| DbCommand::ListSessions { reply }).await
    }

    /// Deletes a single persisted session row by `session_id`.
    pub async fn delete_session(&self, session_id: &str) -> StorageResult<bool> {
        let session_id = session_id.to_owned();
        self.call(|reply| DbCommand::DeleteSession { session_id, reply })
            .await
    }

    /// Deletes persisted `sessions` rows whose `session_id` is absent from `existing_ids`.
    pub async fn prune_missing_sessions(&self, existing_ids: &[String]) -> StorageResult<usize> {
        let existing_ids = existing_ids.to_vec();
        self.call(|reply| DbCommand::PruneMissingSessions {
            existing_ids,
            reply,
        })
        .await
    }

    /// Reassigns all `sessions` owned by `from_account_id` to `to_account_id`.
    pub async fn reassign_sessions_account(
        &self,
        from_account_id: &AccountId,
        to_account_id: &AccountId,
    ) -> StorageResult<usize> {
        let from_account_id = from_account_id.clone();
        let to_account_id = to_account_id.clone();
        self.call(|reply| DbCommand::ReassignSessionsAccount {
            from_account_id,
            to_account_id,
            reply,
        })
        .await
    }

    /// Deletes all `sessions` rows assigned to `account_id`.
    pub async fn delete_sessions_for_account(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<usize> {
        let account_id = account_id.clone();
        self.call(|reply| DbCommand::DeleteSessionsForAccount { account_id, reply })
            .await
    }

    /// Appends a failover audit event and returns its assigned `id`.
    pub async fn record_failover_event(&self, event: NewFailoverEvent) -> StorageResult<i64> {
        self.call(|reply| DbCommand::RecordFailoverEvent { event, reply })
            .await
    }

    /// Lists recent failover audit events in reverse chronological order.
    pub async fn list_failover_events(
        &self,
        limit: usize,
    ) -> StorageResult<Vec<FailoverEventRecord>> {
        self.call(|reply| DbCommand::ListFailoverEvents { limit, reply })
            .await
    }

    /// Loads [`DaemonSettings`], hydrating unset or partial keys with
    /// [`DaemonSettings::with_defaults`].
    pub async fn get_settings(&self, data_dir: &Path) -> StorageResult<DaemonSettings> {
        let data_dir = data_dir.to_path_buf();
        self.call(|reply| DbCommand::GetSettings { data_dir, reply })
            .await
    }

    /// Loads full runtime proxy configuration (including any stored password) for daemon use.
    pub async fn get_proxy_runtime_config(&self) -> StorageResult<ProxyRuntimeConfig> {
        self.call(|reply| DbCommand::GetProxyRuntimeConfig { reply })
            .await
    }

    /// Persists full [`DaemonSettings`] atomically after normalizing configured paths.
    pub async fn save_settings(&self, settings: DaemonSettings) -> StorageResult<()> {
        self.call(|reply| DbCommand::SaveSettings { settings, reply })
            .await
    }

    /// Atomically loads settings hydrated from `data_dir`, applies `patch`, normalizes paths,
    /// saves, and returns the updated [`DaemonSettings`].
    pub async fn apply_settings_patch(
        &self,
        data_dir: &Path,
        patch: DaemonSettingsPatch,
    ) -> StorageResult<DaemonSettings> {
        let data_dir = data_dir.to_path_buf();
        self.call(|reply| DbCommand::ApplySettingsPatch {
            data_dir,
            patch,
            reply,
        })
        .await
    }

    /// Atomically updates `cached_initialize_json` and `cached_initialize_key` in `daemon_settings`.
    pub async fn save_cached_initialize(
        &self,
        initialize_json: Option<Value>,
        key: Option<CachedBinaryKey>,
    ) -> StorageResult<()> {
        self.call(|reply| DbCommand::SaveCachedInitialize {
            initialize_json,
            key,
            reply,
        })
        .await
    }

    /// Fetches a raw JSON value from `daemon_settings` by key.
    pub async fn get_setting_json(&self, key: &str) -> StorageResult<Option<Value>> {
        let key = key.to_owned();
        self.call(|reply| DbCommand::GetSettingJson { key, reply })
            .await
    }

    /// Upserts a raw JSON value into `daemon_settings` by key.
    pub async fn set_setting_json(&self, key: &str, value: Value) -> StorageResult<()> {
        let key = key.to_owned();
        self.call(|reply| DbCommand::SetSettingJson { key, value, reply })
            .await
    }

    /// Deletes a raw setting row from `daemon_settings` by key.
    pub async fn delete_setting(&self, key: &str) -> StorageResult<bool> {
        let key = key.to_owned();
        self.call(|reply| DbCommand::DeleteSetting { key, reply })
            .await
    }
}

#[cfg(unix)]
fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Enforces `0o600` file permissions on `db_path`, `<db_path>-wal`, and `<db_path>-shm` on Unix.
///
/// Missing files and symlinks are skipped safely. On non-Unix platforms this is a no-op.
pub fn enforce_db_file_permissions_unix(db_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let targets = [
            db_path.to_path_buf(),
            sqlite_sidecar_path(db_path, "-wal"),
            sqlite_sidecar_path(db_path, "-shm"),
        ];
        for path in targets {
            match std::fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if !meta.file_type().is_symlink() {
                        let perms = std::fs::Permissions::from_mode(0o600);
                        std::fs::set_permissions(&path, perms)?;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = db_path;
        Ok(())
    }
}

fn open_writer_connection(requested_path: &Path) -> StorageResult<(Connection, PathBuf)> {
    if let Some(parent) = requested_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }

    let canonical_path = normalize_path_best_effort(requested_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        if !canonical_path.exists() {
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&canonical_path)
            {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(StorageError::Io(err)),
            }
        }
    }

    let mut conn = Connection::open(&canonical_path)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;

    let journal_mode: String =
        conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        tracing::warn!(%journal_mode, "SQLite did not enter WAL mode");
    }

    conn.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")?;
    enforce_db_file_permissions_unix(&canonical_path)?;
    apply_migrations(&mut conn)?;
    enforce_db_file_permissions_unix(&canonical_path)?;

    Ok((conn, canonical_path))
}

fn dispatch_command(conn: &mut Connection, db_path: &Path, cmd: DbCommand) {
    match cmd {
        DbCommand::Flush { reply } => {
            let _ = reply.send(Ok(()));
        }
        DbCommand::SchemaVersion { reply } => {
            let _ = reply.send(read_schema_version(conn));
        }
        DbCommand::InsertAccount { account, reply } => {
            let _ = reply.send(queries::insert_account(conn, account));
        }
        DbCommand::GetAccount { account_id, reply } => {
            let _ = reply.send(queries::get_account(conn, &account_id));
        }
        DbCommand::ListAccounts { reply } => {
            let _ = reply.send(queries::list_accounts(conn));
        }
        DbCommand::UpdateAccount {
            account_id,
            patch,
            reply,
        } => {
            let _ = reply.send(queries::update_account(conn, &account_id, patch));
        }
        DbCommand::SetAccountAuthStatus {
            account_id,
            auth_status,
            last_auth_check_at,
            reply,
        } => {
            let _ = reply.send(queries::set_account_auth_status(
                conn,
                &account_id,
                auth_status,
                last_auth_check_at,
            ));
        }
        DbCommand::SetAccountAgyVersion {
            account_id,
            agy_version,
            reply,
        } => {
            let _ = reply.send(queries::set_account_agy_version(
                conn,
                &account_id,
                agy_version,
            ));
        }
        DbCommand::SetAccountDiscoveredMetadata {
            account_id,
            discovered_email,
            detected_tier,
            reply,
        } => {
            let _ = reply.send(queries::set_account_discovered_metadata(
                conn,
                &account_id,
                discovered_email,
                detected_tier,
            ));
        }
        DbCommand::ReorderAccounts { ordered_ids, reply } => {
            let _ = reply.send(queries::reorder_accounts(conn, &ordered_ids));
        }
        DbCommand::DeleteAccount { account_id, reply } => {
            let _ = reply.send(queries::delete_account(conn, &account_id));
        }
        DbCommand::ReplaceAccountModels {
            account_id,
            models,
            reply,
        } => {
            let _ = reply.send(queries::replace_account_models(conn, &account_id, models));
        }
        DbCommand::ListAccountModels { account_id, reply } => {
            let _ = reply.send(queries::list_account_models(conn, &account_id));
        }
        DbCommand::ListAllModels { reply } => {
            let _ = reply.send(queries::list_all_models(conn));
        }
        DbCommand::ListModelGroupOverrides { reply } => {
            let _ = reply.send(queries::list_model_group_overrides(conn));
        }
        DbCommand::ReplaceModelGroupOverrides { overrides, reply } => {
            let _ = reply.send(queries::replace_model_group_overrides(conn, overrides));
        }
        DbCommand::ReplaceAccountQuotaBuckets {
            account_id,
            buckets,
            reply,
        } => {
            let _ = reply.send(queries::replace_account_quota_buckets(
                conn,
                &account_id,
                buckets,
            ));
        }
        DbCommand::UpsertQuotaBuckets { buckets, reply } => {
            let _ = reply.send(queries::upsert_quota_buckets(conn, buckets));
        }
        DbCommand::ListQuotaBucketsForAccount { account_id, reply } => {
            let _ = reply.send(queries::list_quota_buckets_for_account(conn, &account_id));
        }
        DbCommand::ListAllQuotaBuckets { reply } => {
            let _ = reply.send(queries::list_all_quota_buckets(conn));
        }
        DbCommand::UpsertCooldown { cooldown, reply } => {
            let _ = reply.send(queries::upsert_cooldown(conn, cooldown));
        }
        DbCommand::ClearAccountCooldowns { account_id, reply } => {
            let _ = reply.send(queries::clear_account_cooldowns(conn, &account_id));
        }
        DbCommand::ClearCooldown {
            account_id,
            scope,
            reply,
        } => {
            let _ = reply.send(queries::clear_cooldown(conn, &account_id, &scope));
        }
        DbCommand::ListActiveCooldowns { now, reply } => {
            let _ = reply.send(queries::list_active_cooldowns(conn, now));
        }
        DbCommand::ListActiveCooldownsForAccount {
            account_id,
            now,
            reply,
        } => {
            let _ = reply.send(queries::list_active_cooldowns_for_account(
                conn,
                &account_id,
                now,
            ));
        }
        DbCommand::PruneExpiredCooldowns { now, reply } => {
            let _ = reply.send(queries::prune_expired_cooldowns(conn, now));
        }
        DbCommand::UpsertSession { state, reply } => {
            let _ = reply.send(queries::upsert_session(conn, state));
        }
        DbCommand::GetSession { session_id, reply } => {
            let _ = reply.send(queries::get_session(conn, &session_id));
        }
        DbCommand::ListSessions { reply } => {
            let _ = reply.send(queries::list_sessions(conn));
        }
        DbCommand::DeleteSession { session_id, reply } => {
            let _ = reply.send(queries::delete_session(conn, &session_id));
        }
        DbCommand::PruneMissingSessions {
            existing_ids,
            reply,
        } => {
            let _ = reply.send(queries::prune_missing_sessions(conn, &existing_ids));
        }
        DbCommand::ReassignSessionsAccount {
            from_account_id,
            to_account_id,
            reply,
        } => {
            let _ = reply.send(queries::reassign_sessions_account(
                conn,
                &from_account_id,
                &to_account_id,
            ));
        }
        DbCommand::DeleteSessionsForAccount { account_id, reply } => {
            let _ = reply.send(queries::delete_sessions_for_account(conn, &account_id));
        }
        DbCommand::RecordFailoverEvent { event, reply } => {
            let _ = reply.send(queries::record_failover_event(conn, event));
        }
        DbCommand::ListFailoverEvents { limit, reply } => {
            let _ = reply.send(queries::list_failover_events(conn, limit));
        }
        DbCommand::GetSettings { data_dir, reply } => {
            let _ = reply.send(queries::get_settings(conn, &data_dir));
        }
        DbCommand::GetProxyRuntimeConfig { reply } => {
            let _ = reply.send(queries::get_proxy_runtime_config(conn));
        }
        DbCommand::SaveSettings { settings, reply } => {
            let _ = reply.send(queries::save_settings(conn, settings));
        }
        DbCommand::ApplySettingsPatch {
            data_dir,
            patch,
            reply,
        } => {
            let touches_proxy = patch.proxy.is_some();
            let result =
                queries::apply_settings_patch(conn, &data_dir, patch).and_then(|settings| {
                    if touches_proxy {
                        enforce_db_file_permissions_unix(db_path)?;
                    }
                    Ok(settings)
                });
            let _ = reply.send(result);
        }
        DbCommand::SaveCachedInitialize {
            initialize_json,
            key,
            reply,
        } => {
            let _ = reply.send(queries::save_cached_initialize(conn, initialize_json, key));
        }
        DbCommand::GetSettingJson { key, reply } => {
            let _ = reply.send(queries::get_setting_json(conn, &key));
        }
        DbCommand::SetSettingJson { key, value, reply } => {
            let _ = reply.send(queries::set_setting_json(conn, &key, value));
        }
        DbCommand::DeleteSetting { key, reply } => {
            let _ = reply.send(queries::delete_setting(conn, &key));
        }
    }
}

/// Strictly read-only SQLite reader intended for offline `doctor` diagnostics.
///
/// Opens with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` and `busy_timeout = 5000`, never
/// creates missing database files, never runs migrations, and never mutates database state.
#[derive(Debug)]
pub struct ReadOnlyStorage {
    conn: Connection,
    db_path: PathBuf,
}

impl ReadOnlyStorage {
    /// Opens an existing SQLite database strictly in read-only mode.
    pub fn open(db_path: impl AsRef<Path>) -> StorageResult<Self> {
        let canonical_path = normalize_path_best_effort(db_path.as_ref())?;
        if !canonical_path.is_file() {
            return Err(StorageError::NotFound(format!(
                "database file does not exist: {}",
                canonical_path.display()
            )));
        }

        let conn = Connection::open_with_flags(
            &canonical_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA foreign_keys = ON;")?;

        Ok(Self {
            conn,
            db_path: canonical_path,
        })
    }

    /// Returns the canonicalized path to the SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the highest applied migration version, if `schema_migrations` exists.
    pub fn schema_version(&self) -> StorageResult<Option<i64>> {
        read_schema_version(&self.conn)
    }

    /// Fetches a single account by ID.
    pub fn get_account(&self, account_id: &AccountId) -> StorageResult<Option<AccountRecord>> {
        queries::get_account(&self.conn, account_id)
    }

    /// Lists all accounts ordered by `priority_rank ASC, created_at ASC`.
    pub fn list_accounts(&self) -> StorageResult<Vec<AccountRecord>> {
        queries::list_accounts(&self.conn)
    }

    /// Lists cached model entitlements for one account.
    pub fn list_account_models(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Vec<ModelEntitlement>> {
        queries::list_account_models(&self.conn, account_id)
    }

    /// Lists cached model entitlements across all accounts.
    pub fn list_all_models(&self) -> StorageResult<Vec<ModelEntitlement>> {
        queries::list_all_models(&self.conn)
    }

    /// Lists all configured model-pattern to quota-group overrides.
    pub fn list_model_group_overrides(&self) -> StorageResult<Vec<ModelGroupOverride>> {
        queries::list_model_group_overrides(&self.conn)
    }

    /// Lists cached quota buckets for a single account.
    pub fn list_quota_buckets_for_account(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Vec<QuotaBucketSnapshot>> {
        queries::list_quota_buckets_for_account(&self.conn, account_id)
    }

    /// Lists cached quota buckets across all accounts.
    pub fn list_all_quota_buckets(&self) -> StorageResult<Vec<QuotaBucketSnapshot>> {
        queries::list_all_quota_buckets(&self.conn)
    }

    /// Lists active cooldowns at `now` (`reset_at IS NULL OR reset_at > now`).
    pub fn list_active_cooldowns(&self, now: DateTime<Utc>) -> StorageResult<Vec<CooldownRecord>> {
        queries::list_active_cooldowns(&self.conn, now)
    }

    /// Lists active cooldowns for a single account at `now`.
    pub fn list_active_cooldowns_for_account(
        &self,
        account_id: &AccountId,
        now: DateTime<Utc>,
    ) -> StorageResult<Vec<CooldownRecord>> {
        queries::list_active_cooldowns_for_account(&self.conn, account_id, now)
    }

    /// Fetches persisted session metadata by `session_id`.
    pub fn get_session(&self, session_id: &str) -> StorageResult<Option<PersistedSessionState>> {
        queries::get_session(&self.conn, session_id)
    }

    /// Lists persisted sessions ordered by `updated_at DESC`.
    pub fn list_sessions(&self) -> StorageResult<Vec<PersistedSessionState>> {
        queries::list_sessions(&self.conn)
    }

    /// Lists recent failover audit events in reverse chronological order.
    pub fn list_failover_events(&self, limit: usize) -> StorageResult<Vec<FailoverEventRecord>> {
        queries::list_failover_events(&self.conn, limit)
    }

    /// Loads [`DaemonSettings`], hydrating unset or partial keys with
    /// [`DaemonSettings::with_defaults`].
    pub fn get_settings(&self, data_dir: &Path) -> StorageResult<DaemonSettings> {
        queries::get_settings(&self.conn, data_dir)
    }

    /// Fetches a raw JSON setting value by key.
    ///
    /// Refuses restricted secret keys (such as `proxy_password`) for defense-in-depth.
    pub fn get_setting_json(&self, key: &str) -> StorageResult<Option<Value>> {
        if key == SETTING_PROXY_PASSWORD {
            return Err(StorageError::InvalidInput(
                "restricted setting key".to_owned(),
            ));
        }
        queries::get_setting_json(&self.conn, key)
    }
}
