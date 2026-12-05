//! Bundled SQLite state persistence, single-writer actor bridge, and versioned migrations.
//!
//! `daemon` owns [`StorageHandle`] as the sole SQLite writer for `agy-acp-proxy`'s state database,
//! executing all SQLite I/O on a dedicated OS thread (`agy-sqlite-writer`) over `tokio::sync::mpsc`
//! and `oneshot` so Tokio async workers never block. Offline `doctor` diagnostics use
//! [`ReadOnlyStorage`] with `SQLITE_OPEN_READ_ONLY`.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod codec;
mod error;
mod handle;
mod migrations;
mod queries;

pub use agy_proxy_core as core;
pub use error::{StorageError, StorageResult};
pub use handle::{ReadOnlyStorage, StorageHandle, enforce_db_file_permissions_unix};
pub use queries::NewFailoverEvent;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use agy_proxy_core::{
        AccountId, AccountPatch, AccountRecord, AuthStatus, CachedBinaryKey, CooldownReason,
        CooldownRecord, CooldownScope, DaemonSettingsPatch, ModelEntitlement, ModelGroupOverride,
        PersistedSessionState, ProxyRuntimeConfig, ProxySettings, ProxySettingsPatch,
        QuotaBucketSnapshot, QuotaSource, QuotaWindowKind, SelectChoice, SwitchReason,
        ThoughtLevelOption, normalize_path_best_effort,
    };
    use chrono::{Duration, TimeZone, Utc};
    use serde_json::{Map, json};
    use tempfile::TempDir;

    use super::*;

    fn sample_account(id: &str, label: &str, rank: i64, home: PathBuf) -> AccountRecord {
        let now = Utc.with_ymd_and_hms(2026, 12, 3, 12, 0, 0).unwrap();
        AccountRecord {
            id: AccountId::from(id),
            label: label.to_owned(),
            email_hint: Some(format!("{id}@example.com")),
            discovered_email: None,
            notes: Some("primary pool".to_owned()),
            tier: Some("ultra".to_owned()),
            detected_tier: None,
            priority_rank: rank,
            enabled: true,
            auth_status: AuthStatus::Authenticated,
            gemini_home: home,
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    fn sample_thought_level() -> ThoughtLevelOption {
        let mut extra = Map::new();
        extra.insert("vendor".to_owned(), json!("antigravity"));
        ThoughtLevelOption {
            id: "thought_level".to_owned(),
            name: "Thinking Effort".to_owned(),
            description: Some("Controls reasoning depth".to_owned()),
            category: Some("thought_level".to_owned()),
            current_value: Some("high".to_owned()),
            options: vec![
                SelectChoice {
                    value: "low".to_owned(),
                    name: "Low".to_owned(),
                    description: None,
                    extra: Map::new(),
                },
                SelectChoice {
                    value: "high".to_owned(),
                    name: "High".to_owned(),
                    description: Some("Maximum reasoning".to_owned()),
                    extra: Map::new(),
                },
            ],
            extra,
        }
    }

    #[tokio::test]
    async fn migration_is_idempotent_across_reopens() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("nested").join("proxy.db");

        let storage = StorageHandle::open(&db_path).await.expect("first open");
        assert_eq!(storage.schema_version().await.expect("version"), Some(2));
        assert!(!storage.db_path().to_string_lossy().starts_with(r"\\?\"));

        let acct = sample_account("acct-1", "Main", 0, tmp.path().join("accounts/acct-1"));
        storage.insert_account(acct).await.expect("insert");
        storage.close().await.expect("close first handle");

        let reopened = StorageHandle::open(&db_path).await.expect("reopen");
        assert_eq!(reopened.schema_version().await.expect("version"), Some(2));
        let accounts = reopened.list_accounts().await.expect("list");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, AccountId::from("acct-1"));
    }

    #[tokio::test]
    async fn migration_v1_to_v2_and_discovered_metadata_preserve_manual_fields() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("v1-upgrade.db");

        {
            let conn = rusqlite::Connection::open(&db_path).expect("open raw v1 sqlite");
            conn.execute_batch(include_str!("../migrations/0001_init.sql"))
                .expect("apply v1 schema");
            conn.execute_batch(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-12-03T12:00:00Z');
                 INSERT INTO accounts (
                     id, label, email_hint, notes, tier, priority_rank, enabled,
                     auth_status, validation_url, gemini_home, agy_version,
                     last_auth_check_at, created_at, updated_at
                 ) VALUES (
                     'acct-v1', 'Legacy', 'hint@example.com', 'keep note', 'manual-pro',
                     0, 1, 'authenticated', NULL, '/tmp/acct-v1', '1.5.22',
                     '2026-12-03T12:00:00Z', '2026-12-03T12:00:00Z', '2026-12-03T12:00:00Z'
                 );",
            )
            .expect("seed v1 row");
        }

        let storage = StorageHandle::open(&db_path).await.expect("upgrade to v2");
        assert_eq!(storage.schema_version().await.expect("version"), Some(2));

        let initial = storage
            .get_account(&AccountId::from("acct-v1"))
            .await
            .expect("get account")
            .expect("legacy account exists");
        assert_eq!(initial.email_hint.as_deref(), Some("hint@example.com"));
        assert_eq!(initial.tier.as_deref(), Some("manual-pro"));
        assert_eq!(initial.discovered_email, None);
        assert_eq!(initial.detected_tier, None);

        let updated = storage
            .set_account_discovered_metadata(
                &AccountId::from("acct-v1"),
                Some(Some("real@example.com".to_owned())),
                Some(Some("Google AI Ultra".to_owned())),
            )
            .await
            .expect("set discovered metadata");
        assert_eq!(updated.email_hint.as_deref(), Some("hint@example.com"));
        assert_eq!(updated.tier.as_deref(), Some("manual-pro"));
        assert_eq!(
            updated.discovered_email.as_deref(),
            Some("real@example.com")
        );
        assert_eq!(updated.detected_tier.as_deref(), Some("Google AI Ultra"));
        assert_eq!(updated.effective_tier(), Some("manual-pro"));
        assert_eq!(updated.effective_email(), Some("real@example.com"));

        // Clearing manual tier via AccountPatch leaves detected_tier intact and exposes it.
        let cleared = storage
            .update_account(
                &AccountId::from("acct-v1"),
                AccountPatch {
                    tier: Some(None),
                    ..Default::default()
                },
            )
            .await
            .expect("clear manual tier");
        assert_eq!(cleared.tier, None);
        assert_eq!(cleared.detected_tier.as_deref(), Some("Google AI Ultra"));
        assert_eq!(cleared.effective_tier(), Some("Google AI Ultra"));
    }

    #[tokio::test]
    async fn concurrent_async_writes_and_reads_via_tokio_join() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("concurrent.db");
        let storage = StorageHandle::open(&db_path).await.expect("open");

        let mut tasks = Vec::new();
        for idx in 0..24_i64 {
            let handle = storage.clone();
            let home = tmp.path().join(format!("accounts/acct-{idx}"));
            tasks.push(tokio::spawn(async move {
                let id = format!("acct-{idx:02}");
                let acct = sample_account(&id, &format!("Acct {idx}"), idx, home);
                handle.insert_account(acct).await?;

                let bucket = QuotaBucketSnapshot {
                    account_id: AccountId::from(id.as_str()),
                    group_name: "Gemini Models".to_owned(),
                    bucket_id: "gemini-5h".to_owned(),
                    window: QuotaWindowKind::FiveHour,
                    remaining_fraction: 0.75,
                    resets_at: None,
                    source: QuotaSource::ProactiveUsageCli,
                    observed_at: Utc::now(),
                };
                handle.upsert_quota_buckets(vec![bucket]).await?;

                let listed = handle.list_accounts().await?;
                assert!(!listed.is_empty());
                Ok::<_, StorageError>(())
            }));
        }

        for task in tasks {
            task.await.expect("join").expect("concurrent storage op");
        }

        let (accounts, buckets, settings) = tokio::join!(
            storage.list_accounts(),
            storage.list_all_quota_buckets(),
            storage.get_settings(tmp.path()),
        );
        assert_eq!(accounts.expect("accounts").len(), 24);
        assert_eq!(buckets.expect("buckets").len(), 24);
        assert_eq!(
            settings.expect("settings").canonical_shared_root,
            normalize_path_best_effort(&tmp.path().join("shared")).expect("norm")
        );
    }

    #[tokio::test]
    async fn reorder_accounts_is_atomic_and_rolls_back_on_unknown_id() {
        let tmp = TempDir::new().expect("tempdir");
        let storage = StorageHandle::open(tmp.path().join("reorder.db"))
            .await
            .expect("open");

        for (rank, id) in [(0, "acct-a"), (1, "acct-b"), (2, "acct-c")] {
            storage
                .insert_account(sample_account(
                    id,
                    id,
                    rank,
                    tmp.path().join(format!("accounts/{id}")),
                ))
                .await
                .expect("insert");
        }

        storage
            .reorder_accounts(&[
                AccountId::from("acct-c"),
                AccountId::from("acct-a"),
                AccountId::from("acct-b"),
            ])
            .await
            .expect("valid reorder");

        let ordered: Vec<String> = storage
            .list_accounts()
            .await
            .expect("list")
            .into_iter()
            .map(|a| format!("{}:{}", a.id, a.priority_rank))
            .collect();
        assert_eq!(ordered, vec!["acct-c:0", "acct-a:1", "acct-b:2"]);

        let err_unknown = storage
            .reorder_accounts(&[
                AccountId::from("acct-a"),
                AccountId::from("acct-b"),
                AccountId::from("acct-unknown"),
            ])
            .await
            .expect_err("unknown id must fail");
        assert!(matches!(err_unknown, StorageError::NotFound(_)));

        let err_partial = storage
            .reorder_accounts(&[AccountId::from("acct-a"), AccountId::from("acct-b")])
            .await
            .expect_err("partial list must fail");
        assert!(matches!(err_partial, StorageError::InvalidInput(_)));

        let err_dup = storage
            .reorder_accounts(&[
                AccountId::from("acct-a"),
                AccountId::from("acct-a"),
                AccountId::from("acct-b"),
            ])
            .await
            .expect_err("duplicate id must fail");
        assert!(matches!(err_dup, StorageError::InvalidInput(_)));

        // Ranks must remain unchanged after failed transactions.
        let unchanged: Vec<String> = storage
            .list_accounts()
            .await
            .expect("list")
            .into_iter()
            .map(|a| format!("{}:{}", a.id, a.priority_rank))
            .collect();
        assert_eq!(unchanged, vec!["acct-c:0", "acct-a:1", "acct-b:2"]);
    }

    #[tokio::test]
    async fn scoped_cooldown_expiry_preserves_future_and_indefinite_cooldowns() {
        let tmp = TempDir::new().expect("tempdir");
        let storage = StorageHandle::open(tmp.path().join("cooldowns.db"))
            .await
            .expect("open");

        let acct = sample_account("acct-1", "Main", 0, tmp.path().join("accounts/acct-1"));
        storage.insert_account(acct).await.expect("insert");

        let now = Utc.with_ymd_and_hms(2026, 12, 3, 15, 0, 0).unwrap();
        let past_ns = now - Duration::nanoseconds(1);
        let exact_now = now;
        let future_ns = now + Duration::nanoseconds(1);

        let cooldowns = [
            CooldownRecord {
                account_id: AccountId::from("acct-1"),
                scope: CooldownScope::Group("Gemini Models".to_owned()),
                reason: CooldownReason::QuotaExhausted,
                reset_at: Some(past_ns),
                created_at: now - Duration::minutes(10),
            },
            CooldownRecord {
                account_id: AccountId::from("acct-1"),
                scope: CooldownScope::Group("Claude and GPT models".to_owned()),
                reason: CooldownReason::RateLimited429,
                reset_at: Some(exact_now),
                created_at: now - Duration::minutes(5),
            },
            CooldownRecord {
                account_id: AccountId::from("acct-1"),
                scope: CooldownScope::Global,
                reason: CooldownReason::ValidationRequired,
                reset_at: Some(future_ns),
                created_at: now - Duration::minutes(1),
            },
            CooldownRecord {
                account_id: AccountId::from("acct-1"),
                scope: CooldownScope::Model("claude-opus-4-6".to_owned()),
                reason: CooldownReason::UnentitledModel404,
                reset_at: None,
                created_at: now - Duration::hours(1),
            },
        ];

        for cd in cooldowns {
            storage.upsert_cooldown(cd).await.expect("upsert cooldown");
        }

        let active = storage.list_active_cooldowns(now).await.expect("active");
        assert_eq!(active.len(), 2);
        assert!(
            active
                .iter()
                .any(|c| c.scope == CooldownScope::Global && c.reset_at == Some(future_ns))
        );
        assert!(active.iter().any(|c| {
            c.scope == CooldownScope::Model("claude-opus-4-6".to_owned()) && c.reset_at.is_none()
        }));

        let pruned = storage.prune_expired_cooldowns(now).await.expect("prune");
        assert_eq!(pruned, 2);

        let after_prune = storage
            .list_active_cooldowns_for_account(&AccountId::from("acct-1"), now)
            .await
            .expect("remaining");
        assert_eq!(after_prune.len(), 2);

        let cleared_single = storage
            .clear_cooldown(&AccountId::from("acct-1"), &CooldownScope::Global)
            .await
            .expect("clear single");
        assert!(cleared_single);
        assert_eq!(
            storage
                .list_active_cooldowns(now)
                .await
                .expect("active")
                .len(),
            1
        );

        let cleared_all = storage
            .clear_account_cooldowns(&AccountId::from("acct-1"))
            .await
            .expect("clear all");
        assert_eq!(cleared_all, 1);
        assert!(
            storage
                .list_active_cooldowns(now)
                .await
                .expect("empty")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn delete_account_cascades_children_and_handles_sessions_fk_safely() {
        let tmp = TempDir::new().expect("tempdir");
        let storage = StorageHandle::open(tmp.path().join("delete.db"))
            .await
            .expect("open");

        let acct_a = sample_account("acct-a", "A", 0, tmp.path().join("accounts/acct-a"));
        let acct_b = sample_account("acct-b", "B", 1, tmp.path().join("accounts/acct-b"));
        storage.insert_account(acct_a).await.expect("insert A");
        storage.insert_account(acct_b).await.expect("insert B");

        let now = Utc::now();
        for acct in ["acct-a", "acct-b"] {
            storage
                .replace_account_models(
                    &AccountId::from(acct),
                    vec![ModelEntitlement {
                        account_id: AccountId::from(acct),
                        model_id: "gemini-2.5-pro".to_owned(),
                        display_name: "Gemini 2.5 Pro".to_owned(),
                        is_default: true,
                        thought_level: Some(sample_thought_level()),
                        raw_options_json: Some(json!({"family": "gemini"})),
                        updated_at: now,
                    }],
                )
                .await
                .expect("models");

            storage
                .replace_account_quota_buckets(
                    &AccountId::from(acct),
                    vec![QuotaBucketSnapshot {
                        account_id: AccountId::from(acct),
                        group_name: "Gemini Models".to_owned(),
                        bucket_id: "gemini-5h".to_owned(),
                        window: QuotaWindowKind::FiveHour,
                        remaining_fraction: 0.9,
                        resets_at: None,
                        source: QuotaSource::ProactiveUsageCli,
                        observed_at: now,
                    }],
                )
                .await
                .expect("quotas");

            storage
                .upsert_cooldown(CooldownRecord {
                    account_id: AccountId::from(acct),
                    scope: CooldownScope::Group("Gemini Models".to_owned()),
                    reason: CooldownReason::QuotaExhausted,
                    reset_at: Some(now + Duration::minutes(30)),
                    created_at: now,
                })
                .await
                .expect("cooldown");
        }

        let session = PersistedSessionState {
            session_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            active_account_id: AccountId::from("acct-a"),
            cwd: tmp.path().join("workspace"),
            selected_model: Some("gemini-2.5-pro".to_owned()),
            selected_mode: Some("yolo".to_owned()),
            selected_options: Map::from_iter([("thought_level".to_owned(), json!("high"))]),
            additional_directories: vec![tmp.path().join("extra")],
            session_meta: Some(json!({"antigravity": {"systemPrompt": {"append": "hi"}}})),
            last_turn_at: Some(now),
            updated_at: now,
        };
        storage
            .upsert_session(session)
            .await
            .expect("upsert session");

        // Deleting acct-a while acct-b exists cascades acct-a children and reassigns session to acct-b.
        storage
            .delete_account(&AccountId::from("acct-a"))
            .await
            .expect("delete acct-a");

        assert!(
            storage
                .get_account(&AccountId::from("acct-a"))
                .await
                .expect("get")
                .is_none()
        );
        assert!(
            storage
                .list_account_models(&AccountId::from("acct-a"))
                .await
                .expect("models a")
                .is_empty()
        );
        assert!(
            storage
                .list_quota_buckets_for_account(&AccountId::from("acct-a"))
                .await
                .expect("quotas a")
                .is_empty()
        );
        assert!(
            storage
                .list_active_cooldowns_for_account(&AccountId::from("acct-a"), now)
                .await
                .expect("cooldowns a")
                .is_empty()
        );

        let reassigned = storage
            .get_session("11111111-1111-4111-8111-111111111111")
            .await
            .expect("get session")
            .expect("session preserved");
        assert_eq!(reassigned.active_account_id, AccountId::from("acct-b"));
        assert_eq!(storage.list_all_models().await.expect("models b").len(), 1);

        // Deleting the last remaining account removes remaining session rows cleanly too.
        storage
            .delete_account(&AccountId::from("acct-b"))
            .await
            .expect("delete acct-b");
        assert!(
            storage
                .list_accounts()
                .await
                .expect("empty accts")
                .is_empty()
        );
        assert!(
            storage
                .list_sessions()
                .await
                .expect("empty sessions")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn daemon_settings_defaults_patch_cached_initialize_and_readonly_queries() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("proxy.db");
        let missing_db = tmp.path().join("does-not-exist.db");

        // ReadOnlyStorage must refuse missing DB and never create it.
        assert!(matches!(
            ReadOnlyStorage::open(&missing_db),
            Err(StorageError::NotFound(_))
        ));
        assert!(!missing_db.exists());

        let storage = StorageHandle::open(&db_path).await.expect("open");
        let defaults = storage.get_settings(&data_dir).await.expect("defaults");
        assert_eq!(defaults.web_ui_port, 4242);
        assert_eq!(
            defaults.canonical_shared_root,
            normalize_path_best_effort(&data_dir.join("shared")).expect("norm")
        );

        // Raw partial key hydration.
        storage
            .set_setting_json("web_ui_port", json!(5151))
            .await
            .expect("set raw");
        assert_eq!(
            storage
                .get_setting_json("web_ui_port")
                .await
                .expect("get raw"),
            Some(json!(5151))
        );
        let partial = storage.get_settings(&data_dir).await.expect("partial");
        assert_eq!(partial.web_ui_port, 5151);
        assert_eq!(partial.idle_evict_secs, defaults.idle_evict_secs);

        // Save cached initialize response and binary key.
        let fake_bin = tmp.path().join("bin").join("agy");
        std::fs::create_dir_all(fake_bin.parent().expect("parent")).expect("mkdir");
        std::fs::write(&fake_bin, "bin").expect("write");
        let init_json = json!({
            "protocolVersion": 2,
            "agentInfo": { "name": "Antigravity", "version": "1.5.22" }
        });
        let init_key = CachedBinaryKey {
            path: fake_bin.clone(),
            size_bytes: 3,
            modified_unix_ms: 1_700_000_000_000,
            agy_version: Some("1.5.22".to_owned()),
        };
        storage
            .save_cached_initialize(Some(init_json.clone()), Some(init_key.clone()))
            .await
            .expect("save init cache");

        // Apply settings patch and confirm cached initialize persists + paths normalize.
        let custom_shared = tmp.path().join("custom-shared");
        let t3_profile = tmp.path().join("t3-profile");
        let patched = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    agy_binary_path: Some(Some(fake_bin.clone())),
                    canonical_shared_root: Some(custom_shared.clone()),
                    t3_profile_dir: Some(Some(t3_profile.clone())),
                    web_ui_port: Some(4999),
                    proactive_switch_threshold: Some(0.1),
                    custom_models: Some(vec!["gemini-3.8-flash-high".to_owned()]),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("patch");
        assert_eq!(patched.web_ui_port, 4999);
        assert_eq!(patched.proactive_switch_threshold, 0.1);
        assert_eq!(patched.cached_initialize_json, Some(init_json.clone()));
        assert_eq!(
            patched.agy_binary_path,
            Some(normalize_path_best_effort(&fake_bin).expect("norm"))
        );
        assert_eq!(
            patched.canonical_shared_root,
            normalize_path_best_effort(&custom_shared).expect("norm")
        );
        assert_eq!(
            patched.t3_profile_dir,
            Some(normalize_path_best_effort(&t3_profile).expect("norm"))
        );
        assert_eq!(
            patched.custom_models,
            vec!["gemini-3.8-flash-high".to_owned()]
        );

        // Save full settings clearing t3_profile_dir.
        let mut updated = patched.clone();
        updated.t3_profile_dir = None;
        storage.save_settings(updated.clone()).await.expect("save");
        assert_eq!(storage.get_settings(&data_dir).await.expect("get"), updated);

        // Populate accounts, overrides, sessions, failover events and verify ReadOnlyStorage.
        let mut acct = sample_account("acct-ro", "RO Test", 0, tmp.path().join("accounts/acct-ro"));
        acct.auth_status = AuthStatus::ValidationRequired(
            "https://accounts.google.com/v3/signin/continue?plt=fixture".to_owned(),
        );
        storage.insert_account(acct).await.expect("insert");
        storage
            .update_account(
                &AccountId::from("acct-ro"),
                AccountPatch {
                    notes: Some(Some("updated note".to_owned())),
                    tier: Some(None),
                    ..AccountPatch::default()
                },
            )
            .await
            .expect("patch acct");
        storage
            .set_account_auth_status(
                &AccountId::from("acct-ro"),
                AuthStatus::Authenticated,
                Some(Utc::now()),
            )
            .await
            .expect("set auth");
        storage
            .set_account_agy_version(&AccountId::from("acct-ro"), Some("1.5.23".to_owned()))
            .await
            .expect("set version");

        storage
            .replace_model_group_overrides(vec![ModelGroupOverride {
                model_pattern: "claude-*".to_owned(),
                group_name: "Claude and GPT models".to_owned(),
                updated_at: Utc::now(),
            }])
            .await
            .expect("overrides");

        let event_id = storage
            .record_failover_event(NewFailoverEvent {
                session_id: "22222222-2222-4222-8222-222222222222".to_owned(),
                from_account_id: Some(AccountId::from("acct-old")),
                to_account_id: AccountId::from("acct-ro"),
                model_id: Some("claude-opus-4-6".to_owned()),
                reason: SwitchReason::ReactiveQuotaExhausted,
                detail: Some("429 RESOURCE_EXHAUSTED".to_owned()),
                created_at: Utc::now(),
            })
            .await
            .expect("record event");
        assert!(event_id > 0);

        let now = Utc::now();
        for sid in [
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
        ] {
            storage
                .upsert_session(PersistedSessionState {
                    session_id: sid.to_owned(),
                    active_account_id: AccountId::from("acct-ro"),
                    cwd: tmp.path().join("proj"),
                    selected_model: None,
                    selected_mode: None,
                    selected_options: Map::new(),
                    additional_directories: Vec::new(),
                    session_meta: None,
                    last_turn_at: None,
                    updated_at: now,
                })
                .await
                .expect("session");
        }
        let pruned_sessions = storage
            .prune_missing_sessions(&["22222222-2222-4222-8222-222222222222".to_owned()])
            .await
            .expect("prune missing");
        assert_eq!(pruned_sessions, 1);

        storage.flush().await.expect("flush");

        // Open ReadOnlyStorage concurrently with active WAL writer.
        let ro_db_path = db_path.clone();
        let ro_data_dir = data_dir.clone();
        let (ro_accounts, ro_settings, ro_overrides, ro_sessions, ro_events) =
            tokio::task::spawn_blocking(move || {
                let ro = ReadOnlyStorage::open(&ro_db_path)?;
                assert_eq!(ro.schema_version()?, Some(2));
                Ok::<_, StorageError>((
                    ro.list_accounts()?,
                    ro.get_settings(&ro_data_dir)?,
                    ro.list_model_group_overrides()?,
                    ro.list_sessions()?,
                    ro.list_failover_events(10)?,
                ))
            })
            .await
            .expect("join ro")
            .expect("ro queries");

        assert_eq!(ro_accounts.len(), 1);
        assert_eq!(ro_accounts[0].notes.as_deref(), Some("updated note"));
        assert_eq!(ro_accounts[0].tier, None);
        assert_eq!(ro_accounts[0].agy_version.as_deref(), Some("1.5.23"));
        assert_eq!(ro_settings, updated);
        assert_eq!(ro_overrides.len(), 1);
        assert_eq!(ro_sessions.len(), 1);
        assert_eq!(
            ro_sessions[0].session_id,
            "22222222-2222-4222-8222-222222222222"
        );
        assert_eq!(ro_events.len(), 1);
        assert_eq!(ro_events[0].id, event_id);

        // Verify ReadOnlyStorage queries for models, quotas, cooldowns, and single records.
        assert!(ro_accounts[0].auth_status.is_authenticated());
        let ro_ro = tokio::task::spawn_blocking({
            let db = db_path.clone();
            move || {
                let ro = ReadOnlyStorage::open(&db)?;
                assert!(ro.get_account(&AccountId::from("acct-ro"))?.is_some());
                assert!(
                    ro.get_session("22222222-2222-4222-8222-222222222222")?
                        .is_some()
                );
                assert_eq!(
                    ro.get_setting_json("cached_initialize_json")?,
                    Some(init_json)
                );
                assert!(ro.list_all_models()?.is_empty());
                assert!(ro.list_all_quota_buckets()?.is_empty());
                assert!(ro.list_active_cooldowns(Utc::now())?.is_empty());
                Ok::<_, StorageError>(())
            }
        })
        .await
        .expect("join ro_ro");
        assert!(ro_ro.is_ok());

        storage.close().await.expect("close");
    }

    #[tokio::test]
    async fn drop_drains_queued_writes_and_persists_sessions_without_mcp_servers() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("drain.db");

        {
            let storage = StorageHandle::open(&db_path).await.expect("open");
            for rank in 0..5_i64 {
                let id = format!("acct-{rank}");
                storage
                    .insert_account(sample_account(
                        &id,
                        &id,
                        rank,
                        tmp.path().join(format!("accounts/{id}")),
                    ))
                    .await
                    .expect("insert");
            }
            // Drop without explicit close() to verify Drop drains and joins worker cleanly.
        }

        let ro = ReadOnlyStorage::open(&db_path).expect("read only open");
        assert_eq!(ro.list_accounts().expect("list").len(), 5);

        // Verify sessions table has no mcp_servers column (in-memory only invariant).
        let conn = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("raw ro open");
        let mut stmt = conn
            .prepare("PRAGMA table_info(sessions)")
            .expect("table_info");
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect");
        assert!(!cols.iter().any(|c| c.contains("mcp")));
    }

    #[tokio::test]
    async fn failover_events_and_session_reassignment_work_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let storage = StorageHandle::open(tmp.path().join("sessions_events.db"))
            .await
            .expect("open");

        storage
            .insert_account(sample_account(
                "acct-1",
                "One",
                0,
                tmp.path().join("accounts/acct-1"),
            ))
            .await
            .expect("acct-1");
        storage
            .insert_account(sample_account(
                "acct-2",
                "Two",
                1,
                tmp.path().join("accounts/acct-2"),
            ))
            .await
            .expect("acct-2");

        let t0 = Utc.with_ymd_and_hms(2026, 12, 3, 10, 0, 0).unwrap();
        let t1 = t0 + Duration::seconds(5);
        let t2 = t0 + Duration::seconds(10);

        storage
            .upsert_session(PersistedSessionState {
                session_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                active_account_id: AccountId::from("acct-1"),
                cwd: tmp.path().join("ws"),
                selected_model: Some("gemini-2.5-pro".to_owned()),
                selected_mode: None,
                selected_options: Map::new(),
                additional_directories: Vec::new(),
                session_meta: None,
                last_turn_at: Some(t0),
                updated_at: t0,
            })
            .await
            .expect("upsert");

        let reassigned = storage
            .reassign_sessions_account(&AccountId::from("acct-1"), &AccountId::from("acct-2"))
            .await
            .expect("reassign");
        assert_eq!(reassigned, 1);
        assert_eq!(
            storage
                .get_session("33333333-3333-4333-8333-333333333333")
                .await
                .expect("get")
                .expect("some")
                .active_account_id,
            AccountId::from("acct-2")
        );

        let id1 = storage
            .record_failover_event(NewFailoverEvent {
                session_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                from_account_id: Some(AccountId::from("acct-1")),
                to_account_id: AccountId::from("acct-2"),
                model_id: Some("gemini-2.5-pro".to_owned()),
                reason: SwitchReason::PreTurnExhausted,
                detail: None,
                created_at: t1,
            })
            .await
            .expect("e1");
        let id2 = storage
            .record_failover_event(NewFailoverEvent {
                session_id: "33333333-3333-4333-8333-333333333333".to_owned(),
                from_account_id: Some(AccountId::from("acct-2")),
                to_account_id: AccountId::from("acct-1"),
                model_id: Some("claude-opus-4-6".to_owned()),
                reason: SwitchReason::ReactiveUnentitledModel404,
                detail: Some("404 prior to PLANNER_RESPONSE".to_owned()),
                created_at: t2,
            })
            .await
            .expect("e2");
        assert!(id2 > id1);

        let zero_limit = storage.list_failover_events(0).await.expect("limit 0");
        assert!(zero_limit.is_empty());

        let latest = storage.list_failover_events(1).await.expect("limit 1");
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].id, id2);
        assert_eq!(latest[0].reason, SwitchReason::ReactiveUnentitledModel404);

        let deleted_session = storage
            .delete_session("33333333-3333-4333-8333-333333333333")
            .await
            .expect("delete session");
        assert!(deleted_session);
        assert!(
            !storage
                .delete_session("33333333-3333-4333-8333-333333333333")
                .await
                .expect("delete missing session")
        );
    }

    #[tokio::test]
    async fn models_and_quota_roundtrip_preserves_options_and_rejects_invalid_inputs() {
        let tmp = TempDir::new().expect("tempdir");
        let storage = StorageHandle::open(tmp.path().join("roundtrip.db"))
            .await
            .expect("open");

        let acct = sample_account("acct-1", "One", 0, tmp.path().join("accounts/acct-1"));
        storage.insert_account(acct).await.expect("insert");

        let now = Utc.with_ymd_and_hms(2026, 12, 3, 18, 30, 0).unwrap();
        let models = vec![
            ModelEntitlement {
                account_id: AccountId::from("acct-1"),
                model_id: "claude-opus-4-6".to_owned(),
                display_name: "Claude Opus 4.6".to_owned(),
                is_default: true,
                thought_level: Some(sample_thought_level()),
                raw_options_json: Some(json!({"supportsImages": true})),
                updated_at: now,
            },
            ModelEntitlement {
                account_id: AccountId::from("acct-1"),
                model_id: "gemini-2.5-flash".to_owned(),
                display_name: "Gemini 2.5 Flash".to_owned(),
                is_default: false,
                thought_level: None,
                raw_options_json: None,
                updated_at: now,
            },
        ];
        storage
            .replace_account_models(&AccountId::from("acct-1"), models.clone())
            .await
            .expect("replace models");
        let loaded_models = storage
            .list_account_models(&AccountId::from("acct-1"))
            .await
            .expect("list models");
        assert_eq!(loaded_models, models);

        let err_bad_float = storage
            .upsert_quota_buckets(vec![QuotaBucketSnapshot {
                account_id: AccountId::from("acct-1"),
                group_name: "Gemini Models".to_owned(),
                bucket_id: "gemini-5h".to_owned(),
                window: QuotaWindowKind::FiveHour,
                remaining_fraction: f64::NAN,
                resets_at: None,
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            }])
            .await
            .expect_err("NaN must be rejected");
        assert!(matches!(err_bad_float, StorageError::InvalidInput(_)));

        let err_bad_url = storage
            .set_account_auth_status(
                &AccountId::from("acct-1"),
                AuthStatus::ValidationRequired("http://evil.invalid/phish".to_owned()),
                None,
            )
            .await
            .expect_err("unsafe validation URL must be rejected");
        assert!(matches!(err_bad_url, StorageError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn edge_cases_missing_accounts_settings_blob_and_uninitialized_readonly() {
        let tmp = TempDir::new().expect("tempdir");
        let empty_db = tmp.path().join("empty.sqlite");
        {
            let _raw = rusqlite::Connection::open(&empty_db).expect("create empty sqlite");
        }
        let ro_empty = ReadOnlyStorage::open(&empty_db).expect("open unmigrated ro");
        assert_eq!(ro_empty.schema_version().expect("schema_version"), None);
        assert!(ro_empty.list_accounts().is_err());

        let db_path = tmp.path().join("edge.db");
        let storage = StorageHandle::open(&db_path).await.expect("open");

        let missing_id = AccountId::from("acct-missing");
        assert!(matches!(
            storage.delete_account(&missing_id).await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            storage
                .replace_account_models(&missing_id, Vec::new())
                .await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            storage
                .replace_account_quota_buckets(&missing_id, Vec::new())
                .await,
            Err(StorageError::NotFound(_))
        ));

        // Legacy blob hydration + custom setting key preservation across patch/save.
        storage
            .set_setting_json("custom_meta", json!({"keep": true}))
            .await
            .expect("custom meta");
        storage
            .set_setting_json(
                "daemon_settings",
                json!({"web_ui_port": 7777, "hot_tier_size": 9}),
            )
            .await
            .expect("legacy blob");
        let hydrated = storage.get_settings(tmp.path()).await.expect("hydrated");
        assert_eq!(hydrated.web_ui_port, 7777);
        assert_eq!(hydrated.hot_tier_size, 9);

        let patched = storage
            .apply_settings_patch(
                tmp.path(),
                DaemonSettingsPatch {
                    idle_evict_secs: Some(120),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("patch");
        assert_eq!(patched.web_ui_port, 7777);
        assert_eq!(patched.idle_evict_secs, 120);
        assert_eq!(
            storage
                .get_setting_json("custom_meta")
                .await
                .expect("custom meta kept"),
            Some(json!({"keep": true}))
        );
        assert_eq!(
            storage
                .get_setting_json("daemon_settings")
                .await
                .expect("legacy blob cleaned"),
            None
        );
        assert!(
            storage
                .delete_setting("custom_meta")
                .await
                .expect("delete setting")
        );
        assert_eq!(
            storage
                .get_setting_json("custom_meta")
                .await
                .expect("deleted"),
            None
        );

        // Verify delete_sessions_for_account cleans sessions explicitly.
        storage
            .insert_account(sample_account(
                "acct-s",
                "Sess",
                0,
                tmp.path().join("accounts/acct-s"),
            ))
            .await
            .expect("insert acct-s");
        storage
            .upsert_session(PersistedSessionState {
                session_id: "44444444-4444-4444-8444-444444444444".to_owned(),
                active_account_id: AccountId::from("acct-s"),
                cwd: tmp.path().join("proj"),
                selected_model: None,
                selected_mode: None,
                selected_options: Map::new(),
                additional_directories: Vec::new(),
                session_meta: None,
                last_turn_at: None,
                updated_at: Utc::now(),
            })
            .await
            .expect("upsert session");
        assert_eq!(
            storage
                .delete_sessions_for_account(&AccountId::from("acct-s"))
                .await
                .expect("delete sessions"),
            1
        );
        assert!(storage.list_sessions().await.expect("empty").is_empty());
    }

    #[tokio::test]
    async fn proxy_settings_roundtrip_redaction_and_runtime_config() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("proxy.db");
        let ca_path = tmp.path().join("certs").join("corp-ca.pem");
        let storage = StorageHandle::open(&db_path).await.expect("open");

        let secret = "super-secret-proxy-pass-!@#";
        let patched = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("HTTP://PROXY.CORP.LOCAL:8080/".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(secret.to_owned())),
                        no_proxy: Some(vec![
                            " .corp.local ".to_owned(),
                            "[::1]".to_owned(),
                            "LOCALHOST".to_owned(),
                            ".CORP.LOCAL".to_owned(),
                        ]),
                        ca_cert_path: Some(Some(ca_path.clone())),
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("apply proxy patch");

        assert!(patched.proxy.enabled);
        assert_eq!(
            patched.proxy.url.as_deref(),
            Some("http://proxy.corp.local:8080")
        );
        assert_eq!(patched.proxy.username.as_deref(), Some("alice"));
        assert!(patched.proxy.has_password);
        assert_eq!(patched.proxy.no_proxy, vec![".corp.local".to_owned()]);
        assert_eq!(
            patched.proxy.ca_cert_path,
            Some(normalize_path_best_effort(&ca_path).expect("norm ca"))
        );

        let serialized = serde_json::to_string(&patched).expect("serialize settings");
        assert!(!serialized.contains(secret));
        let debug_rendered = format!("{patched:?}");
        assert!(!debug_rendered.contains(secret));

        let loaded = storage.get_settings(&data_dir).await.expect("get_settings");
        assert_eq!(loaded, patched);
        assert!(loaded.proxy.has_password);

        let runtime = storage
            .get_proxy_runtime_config()
            .await
            .expect("get_proxy_runtime_config");
        assert!(runtime.enabled);
        assert_eq!(runtime.url.as_deref(), Some("http://proxy.corp.local:8080"));
        assert_eq!(runtime.username.as_deref(), Some("alice"));
        assert_eq!(runtime.password.as_deref(), Some(secret));
        assert_eq!(runtime.no_proxy, vec![".corp.local".to_owned()]);
        assert_eq!(
            runtime.ca_cert_path,
            Some(normalize_path_best_effort(&ca_path).expect("norm ca"))
        );

        // ReadOnlyStorage blocks raw access to proxy_password while still hydrating has_password.
        let ro = ReadOnlyStorage::open(&db_path).expect("open ro");
        let ro_err = ro
            .get_setting_json("proxy_password")
            .expect_err("proxy_password must be blocked in ReadOnlyStorage");
        assert!(matches!(
            ro_err,
            StorageError::InvalidInput(ref msg) if msg == "restricted setting key"
        ));
        let ro_settings = ro.get_settings(&data_dir).expect("ro get_settings");
        assert!(ro_settings.proxy.has_password);
        assert_eq!(ro_settings, patched);
        assert!(
            !serde_json::to_string(&ro_settings)
                .expect("json")
                .contains(secret)
        );
        enforce_db_file_permissions_unix(&db_path).expect("enforce db perms");
    }

    #[tokio::test]
    async fn proxy_patch_preserves_password_on_non_pivot_and_blocks_exfiltration_pivots() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        let secret = "corp-saved-pw-42";
        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("seed proxy");

        // Non-pivot proxy update (no_proxy + enabled + re-sending identical canonical URL/username)
        // preserves existing password when patch.password is None.
        let after_non_pivot = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(false),
                        url: Some(Some("HTTP://PROXY.CORP:8080/".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: None,
                        no_proxy: Some(vec![".internal.corp".to_owned()]),
                        ca_cert_path: None,
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("non-pivot patch must preserve password");
        assert!(!after_non_pivot.proxy.enabled);
        assert!(after_non_pivot.proxy.has_password);
        assert_eq!(
            after_non_pivot.proxy.no_proxy,
            vec![".internal.corp".to_owned()]
        );
        assert_eq!(
            storage
                .get_proxy_runtime_config()
                .await
                .expect("runtime")
                .password
                .as_deref(),
            Some(secret)
        );

        // Non-proxy settings patch also preserves saved proxy password untouched.
        let after_port = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    web_ui_port: Some(4343),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("non-proxy patch");
        assert_eq!(after_port.web_ui_port, 4343);
        assert!(after_port.proxy.has_password);
        assert_eq!(
            storage
                .get_proxy_runtime_config()
                .await
                .expect("runtime")
                .password
                .as_deref(),
            Some(secret)
        );

        let expected_pivot_msg = "Changing proxy URL or username while a password is saved requires supplying a new password or explicitly clearing saved credentials.";

        // Pivot 1: Changing URL while password is saved and patch.password is None -> reject.
        let err_url_pivot = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://evil.example:8080".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("URL pivot must fail");
        assert!(matches!(
            err_url_pivot,
            StorageError::InvalidInput(ref msg) if msg == expected_pivot_msg
        ));

        // Pivot 2: Changing username while password is saved and patch.password is None -> reject.
        let err_user_pivot = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        username: Some(Some("bob".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("username pivot must fail");
        assert!(matches!(
            err_user_pivot,
            StorageError::InvalidInput(ref msg) if msg == expected_pivot_msg
        ));

        // Pivot 3: Simultaneous non-inline URL + username change without new password -> reject.
        let err_combined_pivot = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://evil.example:8080".to_owned())),
                        username: Some(Some("bob".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("combined non-inline URL + username pivot must fail");
        assert!(matches!(
            err_combined_pivot,
            StorageError::InvalidInput(ref msg) if msg == expected_pivot_msg
        ));

        // State must remain completely unchanged after rejected pivots.
        let intact = storage.get_proxy_runtime_config().await.expect("intact");
        assert_eq!(intact.url.as_deref(), Some("http://proxy.corp:8080"));
        assert_eq!(intact.username.as_deref(), Some("alice"));
        assert_eq!(intact.password.as_deref(), Some(secret));

        // Explicit new password allows URL + username pivot cleanly.
        let pivoted = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("socks5h://new.corp:1080".to_owned())),
                        username: Some(Some("bob".to_owned())),
                        password: Some(Some("new-pw-99".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("pivot with new password succeeds");
        assert_eq!(pivoted.proxy.url.as_deref(), Some("socks5://new.corp:1080"));
        assert_eq!(pivoted.proxy.username.as_deref(), Some("bob"));
        assert!(pivoted.proxy.has_password);
        let runtime_after = storage.get_proxy_runtime_config().await.expect("runtime");
        assert_eq!(runtime_after.password.as_deref(), Some("new-pw-99"));
    }

    #[tokio::test]
    async fn proxy_patch_auto_clears_credentials_and_handles_inline_url_creds() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        // Inline URL credentials extract username & password and strip them from canonical_url.
        let inline_set = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some(format!(
                            "{}://{}:{}@{}",
                            "http", "user%40corp", "p%3Ass%2Fword", "proxy.corp:8080"
                        ))),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("inline credentials extracted");
        assert_eq!(
            inline_set.proxy.url.as_deref(),
            Some("http://proxy.corp:8080")
        );
        assert_eq!(inline_set.proxy.username.as_deref(), Some("user@corp"));
        assert!(inline_set.proxy.has_password);
        let rt = storage.get_proxy_runtime_config().await.expect("rt");
        assert_eq!(rt.password.as_deref(), Some("p:ss/word"));

        // Conflict: inline credentials + explicit username or password in same patch -> reject.
        let err_conflict_user = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://alice:pw@proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("inline + explicit username must conflict");
        assert!(matches!(err_conflict_user, StorageError::InvalidInput(_)));

        let err_conflict_pass = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://alice:pw@proxy.corp:8080".to_owned())),
                        password: Some(None),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("inline + explicit password clear must conflict");
        assert!(matches!(err_conflict_pass, StorageError::InvalidInput(_)));

        // Auto-clear BEFORE pivot guard: { url: Some(Some(new)), username: Some(None), password: None } succeeds!
        let cleared_user_and_pivoted = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://noauth.corp:3128".to_owned())),
                        username: Some(None),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("auto-clear username with new URL must succeed");
        assert_eq!(
            cleared_user_and_pivoted.proxy.url.as_deref(),
            Some("http://noauth.corp:3128")
        );
        assert_eq!(cleared_user_and_pivoted.proxy.username, None);
        assert!(!cleared_user_and_pivoted.proxy.has_password);
        let rt_cleared = storage
            .get_proxy_runtime_config()
            .await
            .expect("rt cleared");
        assert_eq!(rt_cleared.password, None);

        // Re-populate creds, then clear URL with enabled=false -> auto-clears username & password.
        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some(format!(
                            "{}://{}:{}@{}",
                            "http", "alice", "secret2", "proxy.corp:8080"
                        ))),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("re-seed creds");

        // Clearing URL while enabled remains true must be rejected.
        let err_clear_while_enabled = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(None),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("clearing url while enabled must fail");
        assert!(matches!(
            err_clear_while_enabled,
            StorageError::InvalidInput(_)
        ));

        let cleared_url = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(false),
                        url: Some(None),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("clear url while disabling");
        assert!(!cleared_url.proxy.enabled);
        assert_eq!(cleared_url.proxy.url, None);
        assert_eq!(cleared_url.proxy.username, None);
        assert!(!cleared_url.proxy.has_password);
        let rt_empty = storage.get_proxy_runtime_config().await.expect("rt empty");
        assert_eq!(rt_empty.url, None);
        assert_eq!(rt_empty.username, None);
        assert_eq!(rt_empty.password, None);

        // Validation edge cases: empty password, SOCKS5 enabled with username-only, control char in ca_cert_path.
        let err_empty_pw = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(String::new())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("empty password must fail");
        assert!(matches!(err_empty_pw, StorageError::InvalidInput(_)));

        let err_socks5_no_pw = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("socks5://proxy.corp:1080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("enabled socks5 with username-only must fail");
        assert!(matches!(err_socks5_no_pw, StorageError::InvalidInput(_)));

        let err_ctrl_ca = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        ca_cert_path: Some(Some(PathBuf::from("/etc/ssl/bad\ncacert.pem"))),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("control char in ca_cert_path must fail");
        assert!(matches!(err_ctrl_ca, StorageError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn save_settings_preserves_or_deletes_proxy_password_safely() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        let secret = "do-not-clobber-pw";
        let seeded = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("seed");
        assert!(seeded.proxy.has_password);

        // Calling save_settings with has_password == true must NOT clobber the stored password.
        let mut modified = seeded.clone();
        modified.web_ui_port = 5252;
        storage
            .save_settings(modified.clone())
            .await
            .expect("save preserving password");
        let reloaded = storage.get_settings(&data_dir).await.expect("reloaded");
        assert_eq!(reloaded.web_ui_port, 5252);
        assert!(reloaded.proxy.has_password);
        assert_eq!(
            storage
                .get_proxy_runtime_config()
                .await
                .expect("rt")
                .password
                .as_deref(),
            Some(secret)
        );

        // save_settings rejects inline credentials in DaemonSettings.proxy.url.
        let mut bad_inline = reloaded.clone();
        bad_inline.proxy.url = Some(format!(
            "{}://{}:{}@{}",
            "http", "alice", "leak", "proxy.corp:8080"
        ));
        let err_inline = storage
            .save_settings(bad_inline)
            .await
            .expect_err("inline creds in DaemonSettings must fail");
        assert!(matches!(err_inline, StorageError::InvalidInput(_)));

        // Calling save_settings with has_password == false deletes SETTING_PROXY_PASSWORD.
        let mut clear_pw = reloaded.clone();
        clear_pw.proxy.has_password = false;
        storage
            .save_settings(clear_pw)
            .await
            .expect("save deleting password");
        let after_clear = storage.get_settings(&data_dir).await.expect("after clear");
        assert!(!after_clear.proxy.has_password);
        assert_eq!(
            storage
                .get_proxy_runtime_config()
                .await
                .expect("rt")
                .password,
            None
        );

        // Re-seed password, then clear username via save_settings (even if has_password still true) -> deletes password.
        let reseeded = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        password: Some(Some(secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("reseed");
        assert!(reseeded.proxy.has_password);
        let mut clear_user = reseeded;
        clear_user.proxy.username = None;
        storage
            .save_settings(clear_user)
            .await
            .expect("save clearing username");
        let after_user_clear = storage
            .get_settings(&data_dir)
            .await
            .expect("after user clear");
        assert!(!after_user_clear.proxy.has_password);
        assert_eq!(
            storage
                .get_proxy_runtime_config()
                .await
                .expect("rt")
                .password,
            None
        );
    }

    #[tokio::test]
    async fn proxy_patch_rejects_password_without_url_initial_and_simultaneous_clear() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        let expected_msg = "proxy.url must be set before saving proxy.password";

        // 1. Initial url == None with password == Some(Some(...)) must be rejected.
        let err_initial = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some("orphan-secret".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("password without initial url must fail");
        assert!(matches!(
            err_initial,
            StorageError::InvalidInput(ref msg) if msg == expected_msg
        ));
        assert!(
            !storage
                .get_settings(&data_dir)
                .await
                .expect("get_settings")
                .proxy
                .has_password
        );
        assert_eq!(
            storage
                .get_proxy_runtime_config()
                .await
                .expect("runtime")
                .password,
            None
        );

        // Seed a valid disabled proxy with saved credentials.
        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(false),
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some("saved-pw".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("seed proxy");

        // 2. Simultaneous url: Some(None) + password: Some(Some(...)) must be rejected.
        let err_simultaneous = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(None),
                        password: Some(Some("new-orphan-secret".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("simultaneous url clear and password save must fail");
        assert!(matches!(
            err_simultaneous,
            StorageError::InvalidInput(ref msg) if msg == expected_msg
        ));

        // Previous valid proxy configuration must remain intact after rollback.
        let intact = storage.get_proxy_runtime_config().await.expect("intact");
        assert_eq!(intact.url.as_deref(), Some("http://proxy.corp:8080"));
        assert_eq!(intact.username.as_deref(), Some("alice"));
        assert_eq!(intact.password.as_deref(), Some("saved-pw"));
    }

    #[tokio::test]
    async fn save_settings_roundtrips_enabled_socks5_with_saved_password() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        let secret = "socks5-saved-secret";
        let seeded = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("socks5://socks.corp:1080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("seed socks5");
        assert!(seeded.proxy.enabled);
        assert_eq!(
            seeded.proxy.url.as_deref(),
            Some("socks5://socks.corp:1080")
        );
        assert_eq!(seeded.proxy.username.as_deref(), Some("alice"));
        assert!(seeded.proxy.has_password);

        let mut updated = seeded;
        updated.web_ui_port = 5353;
        storage
            .save_settings(updated.clone())
            .await
            .expect("save_settings socks5 roundtrip");

        let reloaded = storage.get_settings(&data_dir).await.expect("reloaded");
        assert_eq!(reloaded, updated);
        assert!(reloaded.proxy.enabled);
        assert_eq!(
            reloaded.proxy.url.as_deref(),
            Some("socks5://socks.corp:1080")
        );
        assert_eq!(reloaded.proxy.username.as_deref(), Some("alice"));
        assert!(reloaded.proxy.has_password);

        let runtime = storage
            .get_proxy_runtime_config()
            .await
            .expect("runtime config");
        assert!(runtime.enabled);
        assert_eq!(runtime.url.as_deref(), Some("socks5://socks.corp:1080"));
        assert_eq!(runtime.username.as_deref(), Some("alice"));
        assert_eq!(runtime.password.as_deref(), Some(secret));
    }

    #[tokio::test]
    async fn proxy_password_preserves_leading_and_trailing_whitespace() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        let padded_secret = "   secret   ";
        let patched = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(padded_secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("apply padded password");

        assert!(patched.proxy.has_password);
        let runtime = storage
            .get_proxy_runtime_config()
            .await
            .expect("runtime config");
        assert_eq!(runtime.password.as_deref(), Some(padded_secret));
    }

    #[tokio::test]
    async fn proxy_inline_user_only_url_clears_saved_password_while_non_inline_pivots_reject() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let storage = StorageHandle::open(data_dir.join("proxy.db"))
            .await
            .expect("open");

        let secret = "saved-pivot-secret";
        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("http://a:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("seed proxy");

        let expected_pivot_msg = "Changing proxy URL or username while a password is saved requires supplying a new password or explicitly clearing saved credentials.";

        // Direct non-inline URL change with password: None STILL fails the anti-exfiltration pivot guard.
        let err_url_pivot = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://b:8080".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("non-inline URL pivot must fail");
        assert!(matches!(
            err_url_pivot,
            StorageError::InvalidInput(ref msg) if msg == expected_pivot_msg
        ));

        // Direct explicit username change with password: None STILL fails the anti-exfiltration pivot guard.
        let err_user_pivot = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        username: Some(Some("bob".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("explicit username pivot must fail");
        assert!(matches!(
            err_user_pivot,
            StorageError::InvalidInput(ref msg) if msg == expected_pivot_msg
        ));

        // Empty explicit username must still be rejected.
        let err_empty_username = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        username: Some(Some(String::new())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect_err("empty username must fail");
        assert!(matches!(err_empty_username, StorageError::InvalidInput(_)));

        // Saved credentials remain completely intact after rejected attempts.
        let intact = storage.get_proxy_runtime_config().await.expect("intact");
        assert_eq!(intact.url.as_deref(), Some("http://a:8080"));
        assert_eq!(intact.username.as_deref(), Some("alice"));
        assert_eq!(intact.password.as_deref(), Some(secret));

        // Inline user-only URL (`http://bob@host:8080`) clears any previously stored password cleanly.
        let after_inline_bob = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://bob@host:8080".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("inline user-only URL must clear old password cleanly");
        assert_eq!(
            after_inline_bob.proxy.url.as_deref(),
            Some("http://host:8080")
        );
        assert_eq!(after_inline_bob.proxy.username.as_deref(), Some("bob"));
        assert!(!after_inline_bob.proxy.has_password);
        let rt_bob = storage.get_proxy_runtime_config().await.expect("rt bob");
        assert_eq!(rt_bob.url.as_deref(), Some("http://host:8080"));
        assert_eq!(rt_bob.username.as_deref(), Some("bob"));
        assert_eq!(rt_bob.password, None);

        // Re-seed saved password on http://a:8080 for alice, then switch via inline same-user
        // changed-host URL (`http://alice@b:8080`): clears old password cleanly with zero leak risk.
        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://a:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some(secret.to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("re-seed proxy");

        let after_inline_host = storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        url: Some(Some("http://alice@b:8080".to_owned())),
                        password: None,
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("inline same-user changed-host URL must clear old password cleanly");
        assert_eq!(
            after_inline_host.proxy.url.as_deref(),
            Some("http://b:8080")
        );
        assert_eq!(after_inline_host.proxy.username.as_deref(), Some("alice"));
        assert!(!after_inline_host.proxy.has_password);
        let rt_host = storage.get_proxy_runtime_config().await.expect("rt host");
        assert_eq!(rt_host.url.as_deref(), Some("http://b:8080"));
        assert_eq!(rt_host.username.as_deref(), Some("alice"));
        assert_eq!(rt_host.password, None);
    }

    #[tokio::test]
    async fn get_proxy_runtime_config_fails_closed_on_tampered_invalid_proxy_url() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await.expect("open");

        // Seed a valid active proxy configuration first, then close and manually tamper on disk.
        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("seed valid proxy");
        storage.close().await.expect("close before tamper");

        let raw_secret = "tampered-inline-secret";
        {
            let conn = rusqlite::Connection::open(&db_path).expect("raw sqlite open");
            let tampered_json =
                serde_json::to_string(&Some("socks4://127.0.0.1:1080")).expect("json");
            conn.execute(
                "UPDATE daemon_settings SET value_json = ?1 WHERE key = 'proxy_url'",
                [tampered_json],
            )
            .expect("tamper proxy_url");
        }

        let reopened = StorageHandle::open(&db_path).await.expect("reopen");
        let err = reopened
            .get_proxy_runtime_config()
            .await
            .expect_err("active tampered socks4 proxy_url must fail closed");
        assert!(matches!(
            err,
            StorageError::InvalidInput(ref msg) if msg == "stored proxy_url is invalid"
        ));

        // Verify raw URL/secrets are never echoed in the error even if tampered with inline creds.
        reopened
            .set_setting_json(
                "proxy_url",
                json!(format!("socks4://alice:{raw_secret}@127.0.0.1:1080")),
            )
            .await
            .expect("set tampered secret url");
        let err_secret = reopened
            .get_proxy_runtime_config()
            .await
            .expect_err("tampered inline-cred socks4 proxy_url must fail closed");
        let err_display = err_secret.to_string();
        assert!(matches!(
            err_secret,
            StorageError::InvalidInput(ref msg) if msg == "stored proxy_url is invalid"
        ));
        assert!(!err_display.contains("socks4"));
        assert!(!err_display.contains(raw_secret));

        // Inactive (proxy_enabled = false) does not fail closed and allows recovery.
        reopened
            .set_setting_json("proxy_enabled", json!(false))
            .await
            .expect("disable proxy");
        let inactive = reopened
            .get_proxy_runtime_config()
            .await
            .expect("inactive tampered proxy should not error");
        assert!(!inactive.is_active());
    }

    #[tokio::test]
    async fn legacy_settings_blob_ignores_proxy_keys_consistently() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await.expect("open");

        storage
            .set_setting_json(
                "daemon_settings",
                json!({
                    "web_ui_port": 6666,
                    "proxy_enabled": true,
                    "proxy_url": "http://legacy-proxy.invalid:8080",
                    "proxy_username": "legacy-user",
                    "proxy_password": "legacy-secret-password",
                    "proxy_no_proxy": [".legacy.local"],
                    "proxy_ca_cert_path": "/etc/ssl/legacy-ca.pem"
                }),
            )
            .await
            .expect("seed legacy blob with proxy keys");

        let settings = storage.get_settings(&data_dir).await.expect("get_settings");
        assert_eq!(settings.web_ui_port, 6666);
        assert_eq!(settings.proxy, ProxySettings::default());
        assert!(!settings.proxy.has_password);

        let runtime = storage
            .get_proxy_runtime_config()
            .await
            .expect("get_proxy_runtime_config");
        assert_eq!(runtime, ProxyRuntimeConfig::default());

        let ro = ReadOnlyStorage::open(&db_path).expect("open ro");
        let ro_settings = ro.get_settings(&data_dir).expect("ro get_settings");
        assert_eq!(ro_settings, settings);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_db_and_wal_shm_files_enforce_0600_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await.expect("open");

        let check_mode = |path: &std::path::Path| {
            let meta = std::fs::symlink_metadata(path).expect("metadata");
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "expected 0o600 on {}",
                path.display()
            );
        };

        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);

        let mut shm_os = db_path.as_os_str().to_os_string();
        shm_os.push("-shm");
        let shm_path = PathBuf::from(shm_os);

        check_mode(&db_path);
        if wal_path.exists() {
            check_mode(&wal_path);
        }
        if shm_path.exists() {
            check_mode(&shm_path);
        }

        // Loosen permissions intentionally, then apply a proxy patch and verify 0o600 is restored.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen db");
        if wal_path.exists() {
            std::fs::set_permissions(&wal_path, std::fs::Permissions::from_mode(0o644))
                .expect("loosen wal");
        }
        if shm_path.exists() {
            std::fs::set_permissions(&shm_path, std::fs::Permissions::from_mode(0o644))
                .expect("loosen shm");
        }

        storage
            .apply_settings_patch(
                &data_dir,
                DaemonSettingsPatch {
                    proxy: Some(ProxySettingsPatch {
                        enabled: Some(true),
                        url: Some(Some("http://proxy.corp:8080".to_owned())),
                        username: Some(Some("alice".to_owned())),
                        password: Some(Some("unix-secret".to_owned())),
                        ..ProxySettingsPatch::default()
                    }),
                    ..DaemonSettingsPatch::default()
                },
            )
            .await
            .expect("apply proxy patch");

        check_mode(&db_path);
        assert!(wal_path.exists(), "expected WAL file after write");
        assert!(shm_path.exists(), "expected SHM file after write");
        check_mode(&wal_path);
        check_mode(&shm_path);
    }
}
