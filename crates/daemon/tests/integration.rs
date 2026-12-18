//! Concurrency, lifecycle, and `mock-agy` integration tests for `agy-proxy-daemon`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, AccountId, AccountPatch, AccountRecord, AccountTestRequest,
    AuthStatus, ControlError, CooldownReason, CooldownRecord, CooldownScope, DaemonSettingsPatch,
    DoctorCheckStatus, IpcClientRole, IpcErrorCode, IpcPushEvent, IpcRequest, IpcResponse,
    LoginFlowPhase, ModelEntitlement, OAUTH_TOKEN_FILENAME, PersistedSessionState, PoolOverview,
    ProxyScheme, ProxySettingsPatch, ProxyTestRequest, SENTINEL_TOKEN_CONTENT, StartLoginRequest,
    SwitchReason, TurnOutcomeClassification, default_shared_root, normalize_path_best_effort,
    resolve_mock_agy_bin,
};
use agy_proxy_daemon::leases::is_pid_alive;
use agy_proxy_daemon::{DaemonConfig, DaemonHandle, DaemonService};
use agy_proxy_ipc::{DaemonLockGuard, IpcClient, IpcClientConfig};
use agy_proxy_runtime::{ensure_canonical_shared_root, provision_account_home, shim_filename};
use chrono::Utc;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use uuid::Uuid;

struct MockAgyHarness {
    _temp: TempDir,
    data_dir: PathBuf,
    upstream_bin_dir: PathBuf,
    upstream_bin_path: PathBuf,
    scenario_path: PathBuf,
    t3_state_dir: PathBuf,
    t3_profile_dir: PathBuf,
    user_gemini_dir: PathBuf,
}

impl MockAgyHarness {
    fn new(scenario: serde_json::Value) -> Self {
        let temp = TempDir::new().expect("create integration test temp dir");
        let root = temp.path().to_path_buf();

        let data_dir = root.join("data");
        let upstream_bin_dir = root.join("upstream-bin");
        let t3_state_dir = root.join("t3-state");
        let t3_profile_dir = t3_state_dir
            .join("providers")
            .join("antigravity")
            .join("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        let user_gemini_dir = root.join("user-gemini");

        fs::create_dir_all(&data_dir).expect("create data_dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 data_dir");
        }
        fs::create_dir_all(&upstream_bin_dir).expect("create upstream-bin");
        fs::create_dir_all(&t3_profile_dir).expect("create t3_profile_dir");
        fs::create_dir_all(&user_gemini_dir).expect("create user_gemini_dir");

        let mock_src = resolve_mock_agy_bin().expect("locate mock-agy binary");
        let upstream_bin_path = upstream_bin_dir.join(shim_filename());
        fs::copy(&mock_src, &upstream_bin_path).expect("copy mock-agy binary as agy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = fs::metadata(&upstream_bin_path)
                .expect("stat copied mock binary")
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&upstream_bin_path, perms).expect("chmod +x mock binary");
        }

        let scenario_path = root.join("mock-scenario.json");
        fs::write(
            &scenario_path,
            serde_json::to_vec_pretty(&scenario).expect("serialize scenario"),
        )
        .expect("write scenario JSON");

        Self {
            _temp: temp,
            data_dir,
            upstream_bin_dir,
            upstream_bin_path,
            scenario_path,
            t3_state_dir,
            t3_profile_dir,
            user_gemini_dir,
        }
    }

    fn base_env(&self) -> Vec<(String, String)> {
        let mut env = Vec::new();
        for (k, v) in std::env::vars_os() {
            if let (Ok(key), Ok(val)) = (k.into_string(), v.into_string())
                && !key.eq_ignore_ascii_case("PATH")
                && !key.eq_ignore_ascii_case("MOCK_AGY_SCENARIO")
                && !key.eq_ignore_ascii_case("AGY_ACP_PROXY_ACTIVE")
            {
                env.push((key, val));
            }
        }
        let path_joined = agy_proxy_runtime::discovery::join_path_env(std::slice::from_ref(
            &self.upstream_bin_dir,
        ))
        .expect("join PATH");
        env.push(("PATH".to_owned(), path_joined));
        env.push((
            "MOCK_AGY_SCENARIO".to_owned(),
            self.scenario_path.to_string_lossy().into_owned(),
        ));
        env
    }

    fn daemon_config(&self) -> DaemonConfig {
        let mut cfg = DaemonConfig::new(&self.data_dir);
        cfg.web_ui_port_override = Some(0);
        cfg.allow_web_ui_port_fallback = true;
        cfg.enable_web_ui = false;
        cfg.enable_quota_scheduler = false;
        // Must strictly exceed the longest in-test drain observation window (GetPoolUsage
        // `max_wait_ms: 15_000` plus assertion time) so tests that withhold
        // `NotifyAccountLeaseDrained` never observe a surprise drain timeout on slow CI runners.
        cfg.lease_drain_timeout = Duration::from_secs(30);
        cfg.scheduler_tick_interval = Duration::from_millis(200);
        cfg.t3_state_dir = Some(self.t3_state_dir.clone());
        cfg.user_gemini_dir = Some(self.user_gemini_dir.clone());
        cfg.base_env = Some(self.base_env());
        cfg
    }

    fn write_scenario(&self, scenario: serde_json::Value) {
        fs::write(
            &self.scenario_path,
            serde_json::to_vec_pretty(&scenario).expect("serialize scenario"),
        )
        .expect("rewrite scenario JSON");
    }

    async fn insert_account(
        &self,
        handle: &DaemonHandle,
        id: &str,
        label: &str,
        priority_rank: i64,
        token_content: &str,
    ) -> AccountRecord {
        let settings = handle
            .state()
            .storage
            .get_settings(&self.data_dir)
            .await
            .expect("read settings");
        ensure_canonical_shared_root(&settings.canonical_shared_root).expect("shared root");

        let account_id = AccountId(id.to_owned());
        let raw_home = agy_proxy_core::account_home_dir(&self.data_dir, &account_id);
        provision_account_home(
            &raw_home,
            &settings.canonical_shared_root,
            Some(&self.user_gemini_dir),
        )
        .expect("provision account home");

        let token_path = raw_home
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join(OAUTH_TOKEN_FILENAME);
        fs::write(&token_path, token_content.as_bytes()).expect("write opaque mock token");

        let norm_home = normalize_path_best_effort(&raw_home).unwrap_or(raw_home);
        let now = Utc::now();
        let record = AccountRecord {
            id: account_id,
            label: label.to_owned(),
            email_hint: Some(format!("{id}@example.com")),
            discovered_email: None,
            notes: Some(format!("note for {id}")),
            tier: Some("pro".to_owned()),
            detected_tier: None,
            priority_rank,
            enabled: true,
            gemini_home: norm_home,
            auth_status: AuthStatus::Authenticated,
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        handle
            .state()
            .storage
            .insert_account(record)
            .await
            .expect("insert account")
    }
}

fn spawn_exited_mock_pid(bin: &Path) -> u32 {
    let mut child = Command::new(bin)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn transient child process");
    let pid = child.id();
    let _ = child.wait().expect("wait transient child process");
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while is_pid_alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !is_pid_alive(pid),
        "expected transient PID {pid} to be dead for crash-recovery test"
    );
    pid
}

#[tokio::test]
async fn ipc_disconnect_releases_locks_and_leases_and_dead_pid_recovers() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.22" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Account 1", 0, "tok-1")
        .await;

    let session_a = Uuid::new_v4().to_string();
    let (client1, _rx1) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect client1");

    // 1. Live lock blocks second client with SessionLocked.
    let lock_resp = client1
        .request(IpcRequest::AcquireSessionLock {
            session_id: session_a.clone(),
            requested_model: None,
            owner_pid: std::process::id(),
        })
        .await
        .expect("client1 lock rpc");
    assert!(matches!(lock_resp, IpcResponse::SessionLockAcquired { .. }));

    let lease_resp = client1
        .request(IpcRequest::AcquireAccountLease {
            session_id: session_a.clone(),
            requested_model: None,
            preferred_account_id: None,
            excluded_accounts: vec![],
            allow_cooled_down_for_non_prompt: false,
        })
        .await
        .expect("client1 lease rpc");
    assert!(matches!(
        lease_resp,
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == acct1.id
    ));
    assert_eq!(daemon.state().leases.account_lease_count(&acct1.id), 1);

    let (client2, _rx2) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect client2");

    let blocked = client2
        .request(IpcRequest::AcquireSessionLock {
            session_id: session_a.clone(),
            requested_model: None,
            owner_pid: std::process::id(),
        })
        .await
        .expect("client2 blocked lock rpc");
    assert!(matches!(
        blocked,
        IpcResponse::Error {
            code: IpcErrorCode::SessionLocked,
            ..
        }
    ));

    // 2. Dropping client1 immediately releases its session_locks AND account_leases.
    drop(client1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while daemon.state().leases.account_lease_count(&acct1.id) > 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(daemon.state().leases.account_lease_count(&acct1.id), 0);

    let recovered_after_drop = client2
        .request(IpcRequest::AcquireSessionLock {
            session_id: session_a.clone(),
            requested_model: None,
            owner_pid: std::process::id(),
        })
        .await
        .expect("client2 lock after disconnect");
    assert!(matches!(
        recovered_after_drop,
        IpcResponse::SessionLockAcquired { .. }
    ));

    // 3. Dead-PID crash recovery over IPC when BOTH owner_pid and upstream_pid are dead.
    let dead_owner_pid = spawn_exited_mock_pid(&harness.upstream_bin_path);
    let dead_upstream_pid = spawn_exited_mock_pid(&harness.upstream_bin_path);
    let session_b = Uuid::new_v4().to_string();

    let (client_stale, _rx_s) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect client_stale");

    assert!(matches!(
        client_stale
            .request(IpcRequest::AcquireSessionLock {
                session_id: session_b.clone(),
                requested_model: None,
                owner_pid: dead_owner_pid,
            })
            .await
            .expect("stale owner lock"),
        IpcResponse::SessionLockAcquired { .. }
    ));

    // With a live upstream PID, even a dead owner_pid stays protected.
    let mut live_upstream = Command::new(&harness.upstream_bin_path)
        .arg("acp")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live mock upstream");
    let live_up_pid = live_upstream.id();
    assert!(matches!(
        client_stale
            .request(IpcRequest::UpdateSessionUpstreamPid {
                session_id: session_b.clone(),
                upstream_pid: Some(live_up_pid),
            })
            .await
            .expect("set live upstream pid"),
        IpcResponse::Ok
    ));

    let blocked_live_upstream = client2
        .request(IpcRequest::AcquireSessionLock {
            session_id: session_b.clone(),
            requested_model: None,
            owner_pid: std::process::id(),
        })
        .await
        .expect("client2 blocked by live upstream");
    assert!(matches!(
        blocked_live_upstream,
        IpcResponse::Error {
            code: IpcErrorCode::SessionLocked,
            ..
        }
    ));

    // Kill the live upstream child and point upstream_pid to an exited PID -> takeover succeeds.
    let _ = live_upstream.kill();
    let _ = live_upstream.wait();
    assert!(matches!(
        client_stale
            .request(IpcRequest::UpdateSessionUpstreamPid {
                session_id: session_b.clone(),
                upstream_pid: Some(dead_upstream_pid),
            })
            .await
            .expect("update to dead upstream pid"),
        IpcResponse::Ok
    ));

    let crash_recovered = client2
        .request(IpcRequest::AcquireSessionLock {
            session_id: session_b.clone(),
            requested_model: None,
            owner_pid: std::process::id(),
        })
        .await
        .expect("client2 dead-PID crash recovery");
    assert!(matches!(
        crash_recovered,
        IpcResponse::SessionLockAcquired { .. }
    ));

    drop(client_stale);
    drop(client2);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn delete_account_evict_drain_and_refresh_auth_preserve_identity() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.22" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();

    control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(harness.t3_profile_dir.clone())),
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure t3_profile_dir and agy_binary_path");

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Primary One", 0, "tok-1")
        .await;
    let acct2 = harness
        .insert_account(&daemon, "acct-2", "Secondary Two", 1, "tok-2")
        .await;

    // Shared conversations marker must survive account deletion untouched.
    let shared_root = default_shared_root(&harness.data_dir);
    let shared_marker = shared_root
        .join("conversations")
        .join("keep-shared-session.db");
    fs::write(&shared_marker, b"shared-sqlite-bytes").expect("write shared marker");

    // Lease acct-1 on a duplex IPC client.
    let (client, mut push_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect duplex proxy client");
    let sess1 = Uuid::new_v4().to_string();
    assert!(matches!(
        client
            .request(IpcRequest::AcquireSessionLock {
                session_id: sess1.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock sess1"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        client
            .request(IpcRequest::AcquireAccountLease {
                session_id: sess1.clone(),
                requested_model: None,
                preferred_account_id: Some(acct1.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease acct-1"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == acct1.id
    ));

    // Without force_drain, delete_account refuses with ActiveLeaseConflict.
    let conflict = control.delete_account(&acct1.id, false).await;
    assert!(matches!(
        conflict,
        Err(agy_proxy_core::ControlError::ActiveLeaseConflict {
            ref account_id,
            active_sessions: 1,
        }) if *account_id == acct1.id
    ));

    // With force_drain == true, daemon pushes EvictAccountLease and waits for NotifyAccountLeaseDrained.
    let control_del = Arc::clone(&control);
    let acct1_id = acct1.id.clone();
    let del_task = tokio::spawn(async move { control_del.delete_account(&acct1_id, true).await });

    let evict = tokio::time::timeout(Duration::from_secs(3), push_rx.recv())
        .await
        .expect("timed out awaiting EvictAccountLease for delete")
        .expect("push channel closed");
    assert!(matches!(
        evict,
        IpcPushEvent::EvictAccountLease { ref account_id, .. } if *account_id == acct1.id
    ));
    assert!(matches!(
        client
            .request(IpcRequest::NotifyAccountLeaseDrained {
                account_id: acct1.id.clone(),
                session_id: sess1.clone(),
            })
            .await
            .expect("ack drain"),
        IpcResponse::Ok
    ));

    del_task
        .await
        .expect("join delete_account task")
        .expect("force delete_account succeeded");
    assert!(
        !acct1.gemini_home.exists(),
        "deleted account home must be removed"
    );
    assert!(
        shared_marker.exists(),
        "deleting an account with junctions/symlinks must NEVER delete shared conversations"
    );

    let sentinel_path = harness
        .t3_profile_dir
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    assert_eq!(
        fs::read_to_string(&sentinel_path).expect("sentinel remains while acct-2 exists"),
        SENTINEL_TOKEN_CONTENT
    );

    // Prepare acct-2 for refresh_auth: active lease + stale usage-home token + cooldown + SSE watcher.
    let sess2 = Uuid::new_v4().to_string();
    assert!(matches!(
        client
            .request(IpcRequest::AcquireSessionLock {
                session_id: sess2.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock sess2"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        client
            .request(IpcRequest::AcquireAccountLease {
                session_id: sess2.clone(),
                requested_model: None,
                preferred_account_id: Some(acct2.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease acct-2"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == acct2.id
    ));

    let stale_usage_token_dir = acct2
        .gemini_home
        .join("usage-home")
        .join(".gemini")
        .join("antigravity-cli");
    fs::create_dir_all(&stale_usage_token_dir).expect("create stale usage-home dir");
    let stale_usage_token = stale_usage_token_dir.join(OAUTH_TOKEN_FILENAME);
    fs::write(&stale_usage_token, b"stale-usage-copy").expect("write stale usage token");

    daemon
        .state()
        .storage
        .upsert_cooldown(CooldownRecord {
            account_id: acct2.id.clone(),
            scope: CooldownScope::Global,
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            created_at: Utc::now(),
        })
        .await
        .expect("insert stale cooldown");

    let mut ui_events = control.subscribe_events();
    let control_refresh = Arc::clone(&control);
    let acct2_id = acct2.id.clone();
    let refresh_task = tokio::spawn(async move { control_refresh.refresh_auth(&acct2_id).await });

    // Drain acct-2 lease upon EvictAccountLease push.
    loop {
        let recv_res = tokio::time::timeout(Duration::from_secs(12), push_rx.recv()).await;
        let pushed = match recv_res {
            Ok(Some(ev)) => ev,
            Ok(None) => panic!("push channel closed unexpectedly"),
            Err(_) => {
                let holding = daemon.state().leases.connections_holding_account(&acct2.id);
                let connected_len = daemon.state().ipc_connections.read().await.len();
                if refresh_task.is_finished() {
                    panic!(
                        "refresh_auth exited before sending EvictAccountLease: {:?}",
                        refresh_task.await
                    );
                }
                panic!(
                    "timed out awaiting EvictAccountLease for refresh_auth (active leases={}, holding={holding:?}, connected_ipc={connected_len})",
                    daemon.state().leases.account_lease_count(&acct2.id)
                );
            }
        };
        if let IpcPushEvent::EvictAccountLease { account_id, .. } = pushed
            && account_id == acct2.id
        {
            assert!(matches!(
                client
                    .request(IpcRequest::NotifyAccountLeaseDrained {
                        account_id: acct2.id.clone(),
                        session_id: sess2.clone(),
                    })
                    .await
                    .expect("ack refresh_auth drain"),
                IpcResponse::Ok
            ));
            break;
        }
    }

    let flow = refresh_task
        .await
        .expect("join refresh_auth")
        .expect("refresh_auth started");
    assert!(
        !stale_usage_token.exists(),
        "usage-home token must be purged"
    );

    // Poll get_login_flow until AwaitingCode; verify authorization_url is present there
    // and NEVER leaked via UiEvent broadcasts.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let awaiting_flow = loop {
        let current = control
            .get_login_flow(&flow.flow_id)
            .await
            .expect("get_login_flow");
        if current.phase == LoginFlowPhase::AwaitingCode {
            break current;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for AwaitingCode phase; current={:?}",
            current.phase
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let auth_url = awaiting_flow
        .authorization_url
        .as_deref()
        .expect("authorization_url available on flow-scoped query");
    assert!(auth_url.starts_with("https://accounts.google.com/o/oauth2/auth"));

    while let Ok(ev) = ui_events.try_recv() {
        let serialized = serde_json::to_string(&ev).expect("serialize UiEvent");
        assert!(
            !serialized.contains("accounts.google.com") && !serialized.contains("mockstate123"),
            "UiEvent must NEVER leak OAuth authorization URLs or state: {serialized}"
        );
    }

    let finished = control
        .submit_login(&flow.flow_id, "4/0mock-valid-code")
        .await
        .expect("submit_login");
    assert_eq!(finished.phase, LoginFlowPhase::Succeeded);
    assert_eq!(finished.account_id.as_ref(), Some(&acct2.id));

    let accounts = control.list_accounts().await.expect("list_accounts");
    assert_eq!(accounts.len(), 1);
    let refreshed = &accounts[0];
    assert_eq!(refreshed.record.id, acct2.id);
    assert_eq!(refreshed.record.label, "Secondary Two");
    assert_eq!(refreshed.record.priority_rank, 1);
    assert_eq!(
        refreshed.record.email_hint.as_deref(),
        Some("acct-2@example.com")
    );
    assert_eq!(refreshed.record.notes.as_deref(), Some("note for acct-2"));
    assert_eq!(refreshed.record.tier.as_deref(), Some("pro"));
    assert_eq!(refreshed.record.auth_status, AuthStatus::Authenticated);
    assert!(
        refreshed.cooldowns.is_empty(),
        "stale cooldowns should be cleared on refresh_auth completion"
    );

    drop(client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn five_concurrent_failover_lease_requests_prevent_stampede() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.22" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            max_concurrent_sessions_per_account: Some(2),
            ..Default::default()
        })
        .await
        .expect("set max_concurrent_sessions_per_account=2");

    let a1 = harness
        .insert_account(&daemon, "acct-1", "Account 1", 0, "tok-1")
        .await;
    let a2 = harness
        .insert_account(&daemon, "acct-2", "Account 2", 1, "tok-2")
        .await;
    let a3 = harness
        .insert_account(&daemon, "acct-3", "Account 3", 2, "tok-3")
        .await;
    let a4 = harness
        .insert_account(&daemon, "acct-4", "Account 4", 3, "tok-4")
        .await;

    let mut clients = Vec::new();
    let mut session_ids = Vec::new();
    for _ in 0..5 {
        let client = IpcClient::connect(
            daemon.discovery(),
            IpcClientConfig::new(IpcClientRole::AcpProxy),
        )
        .await
        .expect("connect proxy client");
        let sid = Uuid::new_v4().to_string();
        assert!(matches!(
            client
                .request(IpcRequest::AcquireSessionLock {
                    session_id: sid.clone(),
                    requested_model: None,
                    owner_pid: std::process::id(),
                })
                .await
                .expect("lock"),
            IpcResponse::SessionLockAcquired { .. }
        ));
        assert!(matches!(
            client
                .request(IpcRequest::AcquireAccountLease {
                    session_id: sid.clone(),
                    requested_model: Some("gemini-2.5-pro".to_owned()),
                    preferred_account_id: Some(a1.id.clone()),
                    excluded_accounts: vec![],
                    allow_cooled_down_for_non_prompt: false,
                })
                .await
                .expect("initial lease"),
            IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == a1.id
        ));
        clients.push(client);
        session_ids.push(sid);
    }
    assert_eq!(daemon.state().leases.account_lease_count(&a1.id), 5);

    let reset_at = Utc::now() + chrono::Duration::minutes(15);
    let mut join_set = tokio::task::JoinSet::new();
    for (client, sid) in clients.iter().cloned().zip(session_ids.iter().cloned()) {
        let failed_id = a1.id.clone();
        join_set.spawn(async move {
            client
                .request(IpcRequest::FailoverLease {
                    session_id: sid,
                    failed_account_id: failed_id,
                    requested_model: Some("gemini-2.5-pro".to_owned()),
                    reason: SwitchReason::ReactiveQuotaExhausted,
                    cooldown_scope: Some(CooldownScope::Global),
                    cooldown_reason: Some(CooldownReason::QuotaExhausted),
                    reset_at: Some(reset_at),
                    mark_auth_status: None,
                    excluded_accounts: vec![],
                    detail: Some("429 quota depleted".to_owned()),
                })
                .await
        });
    }

    let mut assigned = HashMap::<AccountId, usize>::new();
    while let Some(res) = join_set.join_next().await {
        let resp = res.expect("join failover task").expect("IPC failover call");
        match resp {
            IpcResponse::FailoverLeaseGranted { decision, .. } => {
                *assigned.entry(decision.account.id).or_insert(0) += 1;
            }
            other => panic!("unexpected FailoverLease response: {other:?}"),
        }
    }

    assert_eq!(
        assigned.get(&a1.id).copied().unwrap_or(0),
        0,
        "exhausted account must receive zero replacement leases"
    );
    assert_eq!(assigned.get(&a2.id).copied().unwrap_or(0), 2);
    assert_eq!(assigned.get(&a3.id).copied().unwrap_or(0), 2);
    assert_eq!(assigned.get(&a4.id).copied().unwrap_or(0), 1);
    assert_eq!(daemon.state().leases.account_lease_count(&a1.id), 0);

    let events = control
        .list_failover_events(20)
        .await
        .expect("list failover events");
    assert_eq!(events.len(), 5);
    assert!(
        events
            .iter()
            .all(|e| e.from_account_id.as_ref() == Some(&a1.id))
    );

    drop(clients);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn refresh_models_probes_mock_agy_and_cleans_disposable_session_files() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.5.22",
        "advertise_session_delete": true,
        "default_model": "gemini-2.5-pro",
        "models": [
            {
                "id": "gemini-2.5-pro",
                "name": "Gemini 2.5 Pro",
                "thought_levels": ["low", "high"],
                "default_thought_level": "low"
            },
            {
                "id": "claude-sonnet-4",
                "name": "Claude Sonnet 4",
                "thought_levels": ["off", "medium", "high"],
                "default_thought_level": "medium"
            }
        ]
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("set explicit agy path");

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Model Probe Acc", 0, "tok-model-1")
        .await;

    control
        .refresh_models(&acct1.id)
        .await
        .expect("refresh_models succeeded");

    let accounts = control.list_accounts().await.expect("list_accounts");
    assert_eq!(accounts.len(), 1);
    let models = &accounts[0].entitled_models;
    assert_eq!(models.len(), 2);

    let gemini = models
        .iter()
        .find(|m| m.model_id == "gemini-2.5-pro")
        .expect("gemini-2.5-pro stored");
    let gemini_choices: Vec<&str> = gemini
        .thought_level
        .as_ref()
        .expect("gemini thought_level")
        .options
        .iter()
        .map(|c| c.value.as_str())
        .collect();
    assert_eq!(gemini_choices, vec!["low", "high"]);

    let claude = models
        .iter()
        .find(|m| m.model_id == "claude-sonnet-4")
        .expect("claude-sonnet-4 stored");
    let claude_choices: Vec<&str> = claude
        .thought_level
        .as_ref()
        .expect("claude thought_level")
        .options
        .iter()
        .map(|c| c.value.as_str())
        .collect();
    assert_eq!(claude_choices, vec!["off", "medium", "high"]);

    // Verify UnionModelCatalog reflects discovered models over IPC.
    let client = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect IPC client");
    let catalog_resp = client
        .request(IpcRequest::GetUnionModelCatalog)
        .await
        .expect("GetUnionModelCatalog");
    match catalog_resp {
        IpcResponse::UnionCatalog(catalog) => {
            let ids: HashSet<&str> = catalog.models.iter().map(|m| m.model_id.as_str()).collect();
            assert!(ids.contains("gemini-2.5-pro"));
            assert!(ids.contains("claude-sonnet-4"));
        }
        other => panic!("unexpected GetUnionModelCatalog response: {other:?}"),
    }

    // Disposable probe session artifacts must be deleted completely from canonical_shared_root.
    let shared_conv = default_shared_root(&harness.data_dir).join("conversations");
    let leftover_dbs: Vec<_> = fs::read_dir(&shared_conv)
        .expect("read conversations dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".db"))
        .collect();
    assert!(
        leftover_dbs.is_empty(),
        "expected disposable probe session DBs to be cleaned up, found: {leftover_dbs:?}"
    );

    drop(client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn cached_initialize_invalidates_when_binary_metadata_changes() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.5.22",
        "advertise_http_mcp": false
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("set agy binary path");

    let client = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect IPC client");

    let first_resp = client
        .request(IpcRequest::GetCachedInitialize { agy_binary: None })
        .await
        .expect("first GetCachedInitialize");
    let first_key = match first_resp {
        IpcResponse::CachedInitialize {
            initialize_json,
            key,
            agy_version,
            ..
        } => {
            let init_val = initialize_json.expect("first probe returned InitializeResponse JSON");
            assert_ne!(
                init_val
                    .pointer("/agentCapabilities/mcpCapabilities/http")
                    .and_then(|v| v.as_bool()),
                Some(true)
            );
            assert_eq!(agy_version.as_deref(), Some("1.5.22"));
            key.expect("first key stored")
        }
        other => panic!("unexpected first GetCachedInitialize: {other:?}"),
    };

    // Update scenario AND bump binary modified timestamp so CachedBinaryKey invalidates.
    harness.write_scenario(json!({
        "version": "1.6.1",
        "advertise_http_mcp": true
    }));
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&harness.upstream_bin_path)
        .expect("open binary for mtime update");
    file.set_modified(SystemTime::now() + Duration::from_secs(5))
        .expect("bump mtime on upstream binary");
    drop(file);

    let second_resp = client
        .request(IpcRequest::GetCachedInitialize { agy_binary: None })
        .await
        .expect("second GetCachedInitialize");
    match second_resp {
        IpcResponse::CachedInitialize {
            initialize_json,
            key,
            agy_version,
            ..
        } => {
            let init_val =
                initialize_json.expect("second probe returned updated InitializeResponse");
            assert_eq!(
                init_val
                    .pointer("/agentCapabilities/mcpCapabilities/http")
                    .and_then(|v| v.as_bool()),
                Some(true)
            );
            assert_eq!(agy_version.as_deref(), Some("1.6.1"));
            let second_key = key.expect("second key stored");
            assert_ne!(
                second_key, first_key,
                "CachedBinaryKey must change and re-probe when upstream binary metadata changes"
            );
        }
        other => panic!("unexpected second GetCachedInitialize: {other:?}"),
    }

    drop(client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn cold_pool_usage_wait_populates_snapshots_within_timeout() {
    let future_reset = (Utc::now() + chrono::Duration::hours(3)).to_rfc3339();
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Gemini 5h",
                        "window": "5h",
                        "remaining_fraction": 0.75,
                        "reset_time": future_reset
                    }
                ]
            }
        ]
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Cold Usage Acc", 0, "tok-cold")
        .await;

    let before = daemon
        .state()
        .storage
        .list_quota_buckets_for_account(&acct1.id)
        .await
        .expect("list empty buckets");
    assert!(before.is_empty());

    let client = IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect CLI IPC client");

    let resp = client
        .request(IpcRequest::GetPoolUsage {
            wait_for_cold_probe: true,
            max_wait_ms: 15_000,
        })
        .await
        .expect("GetPoolUsage");

    match resp {
        IpcResponse::PoolUsage(usage) => {
            assert!(usage.supported);
            assert!(usage.signed_in);
            assert_eq!(usage.accounts_included, 1);
            let cli_output = usage.cli_output.expect("cli_output present");
            let groups = &cli_output.command.data.groups;
            assert!(!groups.is_empty());
            let gemini_group = groups
                .iter()
                .find(|g| g.name.as_deref() == Some("Gemini Models"))
                .expect("Gemini Models group returned");
            let buckets = gemini_group.buckets.as_deref().expect("buckets present");
            assert_eq!(buckets.len(), 1);
            let frac = buckets[0].remaining_fraction.expect("remaining_fraction");
            assert!((frac - 0.75).abs() < 1e-6);
        }
        other => panic!("unexpected GetPoolUsage response: {other:?}"),
    }

    let after = daemon
        .state()
        .storage
        .list_quota_buckets_for_account(&acct1.id)
        .await
        .expect("list populated buckets");
    assert!(!after.is_empty());

    drop(client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn drop_in_sentinel_transitions_and_never_touches_real_user_token() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.22" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();

    control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(harness.t3_profile_dir.clone())),
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure t3_profile_dir");

    let sentinel_path = harness
        .t3_profile_dir
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    assert!(!sentinel_path.exists(), "0 accounts -> sentinel absent");

    // 0 -> 1 via start_login + submit_login
    let started = control
        .start_login(StartLoginRequest {
            label: "Onboarded Acc".to_owned(),
            email_hint: None,
            notes: None,
            tier: None,
        })
        .await
        .expect("start_login");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let st = control
            .get_login_flow(&started.flow_id)
            .await
            .expect("poll flow");
        if st.phase == LoginFlowPhase::AwaitingCode {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "login flow timed out"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let done = control
        .submit_login(&started.flow_id, "4/0mock-login-code")
        .await
        .expect("submit_login");
    assert_eq!(done.phase, LoginFlowPhase::Succeeded);
    let new_account_id = done.account_id.expect("committed account_id");
    assert_eq!(
        fs::read_to_string(&sentinel_path).expect("sentinel created on 0->1"),
        SENTINEL_TOKEN_CONTENT
    );

    // 1 -> 0 via disable removes sentinel.
    control
        .update_account(
            &new_account_id,
            AccountPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable account");
    assert!(
        !sentinel_path.exists(),
        "sentinel must be removed when authenticated enabled pool drops to 0"
    );

    // 0 -> 1 restores sentinel.
    control
        .update_account(
            &new_account_id,
            AccountPatch {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .expect("re-enable account");
    assert_eq!(
        fs::read_to_string(&sentinel_path).expect("sentinel restored"),
        SENTINEL_TOKEN_CONTENT
    );

    // Pre-existing real user token must NEVER be overwritten or deleted!
    let real_profile = harness._temp.path().join("t3-real-token-profile");
    let real_token_path = real_profile
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    fs::create_dir_all(real_token_path.parent().expect("parent")).expect("mkdir");
    fs::write(&real_token_path, b"real-oauth-token-secret-bytes\n").expect("write real token");

    control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(real_profile)),
            ..Default::default()
        })
        .await
        .expect("switch to profile with real token");
    assert_eq!(
        fs::read_to_string(&real_token_path).expect("read real token"),
        "real-oauth-token-secret-bytes\n"
    );

    // Disable account (pool -> 0) and verify real user token is STILL untouched!
    control
        .update_account(
            &new_account_id,
            AccountPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable account");
    assert_eq!(
        fs::read_to_string(&real_token_path).expect("real user token untouched"),
        "real-oauth-token-secret-bytes\n"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn daemon_service_web_ui_bearer_auth_and_shutdown_cleanup() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.22" }));
    let mut cfg = harness.daemon_config();
    cfg.enable_web_ui = true;

    let daemon = DaemonService::start(cfg)
        .await
        .expect("start daemon with Web UI");
    let discovery = daemon.discovery().clone();
    let runtime_paths = daemon.runtime_paths().clone();

    assert!(runtime_paths.daemon_info.exists(), "daemon.json published");
    assert!(
        discovery.web_ui_url.starts_with("http://127.0.0.1:"),
        "expected loopback web_ui_url, got {}",
        discovery.web_ui_url
    );

    let host_port = discovery
        .web_ui_url
        .strip_prefix("http://")
        .expect("http prefix")
        .to_owned();

    // Unauthenticated request -> 401 Unauthorized.
    let (status_unauth, _) = raw_http_get(&host_port, "/api/overview", None).await;
    assert_eq!(status_unauth, 401);

    // Authenticated Bearer request -> 200 OK + valid PoolOverview JSON.
    let (status_auth, body_auth) =
        raw_http_get(&host_port, "/api/overview", Some(&discovery.auth_token)).await;
    assert_eq!(status_auth, 200);
    let overview: PoolOverview =
        serde_json::from_str(&body_auth).expect("parse PoolOverview JSON from /api/overview");
    assert_eq!(overview.total_accounts, 0);

    // Shutdown via IPC Shutdown cleanly tears down daemon, removes daemon.json, releases daemon.lock.
    let cli = IpcClient::connect(&discovery, IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect CLI client");
    assert!(matches!(
        cli.request(IpcRequest::Shutdown)
            .await
            .expect("IPC Shutdown"),
        IpcResponse::Ok
    ));
    drop(cli);

    daemon.wait().await.expect("daemon exited cleanly");
    assert!(
        !runtime_paths.daemon_info.exists(),
        "daemon.json must be removed on clean shutdown"
    );

    let lock_reacquired = DaemonLockGuard::acquire(&runtime_paths)
        .expect("daemon.lock must be released after clean shutdown");
    drop(lock_reacquired);
}

async fn raw_http_get(host_port: &str, path: &str, bearer: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(host_port)
        .await
        .expect("connect Web UI loopback listener");

    let auth_header = match bearer {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_header}Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write HTTP request");

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .expect("read HTTP response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP header separator");
    let status_line = head.lines().next().expect("HTTP status line");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .expect("parse HTTP status code");
    (code, body.to_owned())
}

#[tokio::test]
async fn tiered_scheduler_pauses_when_idle_and_polls_when_client_subscribes() {
    let future_reset = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Gemini 5h",
                        "window": "5h",
                        "remaining_fraction": 0.9,
                        "reset_time": future_reset
                    }
                ]
            }
        ]
    }));

    let mut cfg = harness.daemon_config();
    cfg.enable_quota_scheduler = true;
    cfg.scheduler_tick_interval = Duration::from_millis(50);
    cfg.scheduler_config.hot_active_base_interval = chrono::Duration::milliseconds(50);
    cfg.scheduler_config.hot_active_jitter_max = chrono::Duration::zero();
    cfg.scheduler_config.idle_interval = None;

    let daemon = DaemonService::start(cfg).await.expect("start daemon");
    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Scheduled Acc", 0, "tok-sched")
        .await;

    // While zero AcpProxy connections AND zero SSE clients exist, scheduler stays paused.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let idle_buckets = daemon
        .state()
        .storage
        .list_quota_buckets_for_account(&acct1.id)
        .await
        .expect("list idle buckets");
    assert!(
        idle_buckets.is_empty(),
        "tiered quota scheduler must pause/back off with zero proxy or SSE demand"
    );

    // Connect an AcpProxy IPC client -> wakes scheduler and populates buckets cleanly.
    let _proxy_client = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy client");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let active_buckets = loop {
        let rows = daemon
            .state()
            .storage
            .list_quota_buckets_for_account(&acct1.id)
            .await
            .expect("list active buckets");
        if !rows.is_empty() {
            break rows;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for active scheduler probe after AcpProxy connected"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    };
    assert!(
        active_buckets
            .iter()
            .any(|b| b.group_name == "Gemini Models" && (b.remaining_fraction - 0.9).abs() < 1e-6)
    );

    drop(_proxy_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn staged_cli_login_commit_abort_and_doctor_link_repair() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("set agy binary path");

    let cli = IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect CLI IPC client");

    // 1. Create and abort staged login dir.
    let (aborted_id, aborted_home) = match cli
        .request(IpcRequest::CreateStagedLoginAccount {
            label: "Aborted CLI Acc".to_owned(),
            email_hint: None,
            notes: None,
            tier: None,
        })
        .await
        .expect("create aborted stage")
    {
        IpcResponse::StagedLoginAccount {
            staged_id,
            gemini_home,
        } => (staged_id, gemini_home),
        other => panic!("unexpected StagedLoginAccount response: {other:?}"),
    };
    assert!(aborted_home.is_dir());

    assert!(matches!(
        cli.request(IpcRequest::AbortStagedLoginAccount {
            staged_id: aborted_id,
        })
        .await
        .expect("abort stage"),
        IpcResponse::Ok
    ));
    assert!(!aborted_home.exists());
    assert!(control.list_accounts().await.expect("list").is_empty());

    // 2. Create, simulate `agy acp --login` writing token, and commit staged login dir.
    let (staged_id, staged_home) = match cli
        .request(IpcRequest::CreateStagedLoginAccount {
            label: "Committed CLI Acc".to_owned(),
            email_hint: Some("cli@example.com".to_owned()),
            notes: Some("via cli".to_owned()),
            tier: Some("ultra".to_owned()),
        })
        .await
        .expect("create commit stage")
    {
        IpcResponse::StagedLoginAccount {
            staged_id,
            gemini_home,
        } => (staged_id, gemini_home),
        other => panic!("unexpected StagedLoginAccount response: {other:?}"),
    };

    let token_path = staged_home
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    fs::write(&token_path, b"mock-cli-oauth-token\n").expect("write mock CLI token");

    let committed = match cli
        .request(IpcRequest::CommitStagedLoginAccount {
            staged_id,
            gemini_home: staged_home.clone(),
            agy_version: Some("1.6.0".to_owned()),
        })
        .await
        .expect("commit stage")
    {
        IpcResponse::CommittedAccount(acc) => acc,
        other => panic!("unexpected CommittedAccount response: {other:?}"),
    };
    assert_eq!(committed.label, "Committed CLI Acc");
    assert_eq!(committed.auth_status, AuthStatus::Authenticated);
    assert!(committed.gemini_home.is_dir());

    // Wait for background post-login discovery (which re-provisions links during model probe)
    // before mutating the link for doctor repair verification.
    let probe_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let accs = control.list_accounts().await.expect("list accounts");
        if accs
            .iter()
            .find(|a| a.record.id == committed.id)
            .is_some_and(|a| !a.entitled_models.is_empty())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < probe_deadline,
            "timed out awaiting post-login background model discovery"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Remove a shared link under the account home and verify `doctor(true)` repairs it.
    let broken_link = committed
        .gemini_home
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join("conversations");
    #[cfg(windows)]
    fs::remove_dir(&broken_link).expect("unlink Windows junction");
    #[cfg(not(windows))]
    fs::remove_file(&broken_link).expect("unlink Unix symlink");

    let before_report = control.doctor(false).await.expect("doctor check");
    assert_ne!(
        before_report.overall_status,
        agy_proxy_core::DoctorCheckStatus::Pass
    );

    let fixed_report = control.doctor(true).await.expect("doctor repair");
    assert_eq!(
        fixed_report.overall_status,
        agy_proxy_core::DoctorCheckStatus::Pass
    );
    assert!(
        fixed_report
            .checks
            .iter()
            .any(|c| c.name == "account_homes" && c.repaired)
    );

    let inspection = control
        .inspect_account_home(&committed.id)
        .await
        .expect("inspect repaired account home");
    assert!(inspection.token_present);
    assert!(
        inspection
            .links
            .iter()
            .all(|l| l.status == agy_proxy_core::LinkHealthStatus::Healthy)
    );

    drop(cli);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn drain_race_never_grants_lease_on_deleting_or_refreshing_account() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            max_concurrent_sessions_per_account: Some(50),
            ..Default::default()
        })
        .await
        .expect("configure settings");

    let a1 = harness
        .insert_account(&daemon, "acct-1", "Account 1", 0, "tok-1")
        .await;
    let a2 = harness
        .insert_account(&daemon, "acct-2", "Account 2", 1, "tok-2")
        .await;
    let a3 = harness
        .insert_account(&daemon, "acct-3", "Account 3", 2, "tok-3")
        .await;
    let a4 = harness
        .insert_account(&daemon, "acct-4", "Account 4", 3, "tok-4")
        .await;

    let (evict_client, mut evict_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect evict client");

    // Acquire a lease on `a1` so `delete_account(a1, true)` enters drain and waits.
    let s_evict = Uuid::new_v4().to_string();
    assert!(matches!(
        evict_client
            .request(IpcRequest::AcquireSessionLock {
                session_id: s_evict.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock s_evict"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        evict_client
            .request(IpcRequest::AcquireAccountLease {
                session_id: s_evict.clone(),
                requested_model: None,
                preferred_account_id: Some(a1.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease a1"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == a1.id
    ));

    // Pre-acquire leases on `a4` for racing `FailoverLease` requests during `a1` drain.
    let race_client = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect race client");
    let mut failover_sids = Vec::new();
    for _ in 0..4 {
        let sid = Uuid::new_v4().to_string();
        assert!(matches!(
            race_client
                .request(IpcRequest::AcquireSessionLock {
                    session_id: sid.clone(),
                    requested_model: None,
                    owner_pid: std::process::id(),
                })
                .await
                .expect("lock failover sid"),
            IpcResponse::SessionLockAcquired { .. }
        ));
        assert!(matches!(
            race_client
                .request(IpcRequest::AcquireAccountLease {
                    session_id: sid.clone(),
                    requested_model: None,
                    preferred_account_id: Some(a4.id.clone()),
                    excluded_accounts: vec![],
                    allow_cooled_down_for_non_prompt: false,
                })
                .await
                .expect("lease a4"),
            IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == a4.id
        ));
        failover_sids.push(sid);
    }

    // 1. Start `delete_account(a1, true)` and wait until `a1` is draining.
    let del_control = Arc::clone(&control);
    let a1_id = a1.id.clone();
    let del_task = tokio::spawn(async move { del_control.delete_account(&a1_id, true).await });

    let evict_msg = tokio::time::timeout(Duration::from_secs(5), evict_rx.recv())
        .await
        .expect("await EvictAccountLease for a1")
        .expect("evict channel open");
    assert!(matches!(
        evict_msg,
        IpcPushEvent::EvictAccountLease { ref account_id, .. } if *account_id == a1.id
    ));
    assert!(daemon.state().leases.is_draining(&a1.id));

    // Race concurrent `AcquireAccountLease` (with preferred `a1`) and `FailoverLease` while `a1` is draining.
    let mut race_set = tokio::task::JoinSet::new();
    for i in 0..8 {
        let client = race_client.clone();
        let preferred = if i % 2 == 0 {
            Some(a1.id.clone())
        } else {
            None
        };
        race_set.spawn(async move {
            let sid = Uuid::new_v4().to_string();
            let _ = client
                .request(IpcRequest::AcquireSessionLock {
                    session_id: sid.clone(),
                    requested_model: None,
                    owner_pid: std::process::id(),
                })
                .await
                .expect("lock race sid");
            client
                .request(IpcRequest::AcquireAccountLease {
                    session_id: sid,
                    requested_model: None,
                    preferred_account_id: preferred,
                    excluded_accounts: vec![],
                    allow_cooled_down_for_non_prompt: false,
                })
                .await
                .expect("acquire race lease")
        });
    }
    for sid in failover_sids {
        let client = race_client.clone();
        let failed = a4.id.clone();
        race_set.spawn(async move {
            client
                .request(IpcRequest::FailoverLease {
                    session_id: sid,
                    failed_account_id: failed,
                    requested_model: None,
                    reason: SwitchReason::PreTurnExhausted,
                    cooldown_scope: None,
                    cooldown_reason: None,
                    reset_at: None,
                    mark_auth_status: None,
                    excluded_accounts: vec![],
                    detail: None,
                })
                .await
                .expect("failover race lease")
        });
    }

    while let Some(res) = race_set.join_next().await {
        match res.expect("join race task") {
            IpcResponse::AccountLeaseAcquired { decision }
            | IpcResponse::FailoverLeaseGranted { decision, .. } => {
                assert_ne!(
                    decision.account.id, a1.id,
                    "draining account must NEVER receive a lease"
                );
            }
            other => panic!("unexpected lease response during drain: {other:?}"),
        }
    }
    assert_eq!(daemon.state().leases.account_lease_count(&a1.id), 1);

    // Migrate `s_evict` off `a1` via `FailoverLease` *during* drain (verifies routing_guard was dropped).
    match evict_client
        .request(IpcRequest::FailoverLease {
            session_id: s_evict.clone(),
            failed_account_id: a1.id.clone(),
            requested_model: None,
            reason: SwitchReason::PreTurnExhausted,
            cooldown_scope: None,
            cooldown_reason: None,
            reset_at: None,
            mark_auth_status: None,
            excluded_accounts: vec![],
            detail: Some("migrating off draining a1".to_owned()),
        })
        .await
        .expect("FailoverLease off draining a1")
    {
        IpcResponse::FailoverLeaseGranted { decision, .. } => {
            assert_eq!(decision.account.id, a2.id);
        }
        other => panic!("unexpected FailoverLease response: {other:?}"),
    }

    del_task
        .await
        .expect("join delete_account")
        .expect("delete_account succeeded");
    assert_eq!(daemon.state().leases.account_lease_count(&a1.id), 0);

    // Drop `race_client` from Part 1 so only `s_evict` holds a lease on `a2`.
    drop(race_client);
    let wait_a2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while daemon.state().leases.account_lease_count(&a2.id) > 1
        && tokio::time::Instant::now() < wait_a2
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(daemon.state().leases.account_lease_count(&a2.id), 1);

    let race_client2 = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect race_client2");

    // 2. Now `s_evict` holds the sole lease on `a2`. Race `refresh_auth(a2)` against `AcquireAccountLease` / `FailoverLease`.
    let refresh_control = Arc::clone(&control);
    let a2_id = a2.id.clone();
    let refresh_task = tokio::spawn(async move { refresh_control.refresh_auth(&a2_id).await });

    loop {
        let ev = tokio::time::timeout(Duration::from_secs(15), evict_rx.recv())
            .await
            .expect("await EvictAccountLease for a2")
            .expect("evict channel open");
        if let IpcPushEvent::EvictAccountLease { account_id, .. } = ev
            && account_id == a2.id
        {
            break;
        }
    }
    assert!(daemon.state().leases.is_draining(&a2.id));

    let mut refresh_race = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let client = race_client2.clone();
        let preferred = a2.id.clone();
        refresh_race.spawn(async move {
            let sid = Uuid::new_v4().to_string();
            let _ = client
                .request(IpcRequest::AcquireSessionLock {
                    session_id: sid.clone(),
                    requested_model: None,
                    owner_pid: std::process::id(),
                })
                .await
                .expect("lock");
            client
                .request(IpcRequest::AcquireAccountLease {
                    session_id: sid,
                    requested_model: None,
                    preferred_account_id: Some(preferred),
                    excluded_accounts: vec![],
                    allow_cooled_down_for_non_prompt: false,
                })
                .await
                .expect("acquire lease during refresh_auth drain")
        });
    }
    while let Some(res) = refresh_race.join_next().await {
        match res.expect("join refresh race") {
            IpcResponse::AccountLeaseAcquired { decision } => {
                assert_ne!(
                    decision.account.id, a2.id,
                    "account draining for refresh_auth must NEVER receive a lease"
                );
            }
            other => panic!("unexpected AcquireAccountLease response: {other:?}"),
        }
    }

    // Migrate `s_evict` off `a2` via `FailoverLease` during `refresh_auth` drain.
    match evict_client
        .request(IpcRequest::FailoverLease {
            session_id: s_evict.clone(),
            failed_account_id: a2.id.clone(),
            requested_model: None,
            reason: SwitchReason::PreTurnExhausted,
            cooldown_scope: None,
            cooldown_reason: None,
            reset_at: None,
            mark_auth_status: None,
            excluded_accounts: vec![],
            detail: Some("migrating off refreshing a2".to_owned()),
        })
        .await
        .expect("FailoverLease off refreshing a2")
    {
        IpcResponse::FailoverLeaseGranted { decision, .. } => {
            assert_ne!(decision.account.id, a1.id);
            assert_ne!(decision.account.id, a2.id);
        }
        other => panic!("unexpected FailoverLease response: {other:?}"),
    }

    let flow = refresh_task
        .await
        .expect("join refresh_auth")
        .expect("refresh_auth succeeded");
    assert_eq!(daemon.state().leases.account_lease_count(&a2.id), 0);
    let _ = control.cancel_login(&flow.flow_id).await;

    // 3. Unsynchronized simultaneous `tokio::join!` race between `delete_account(a3, true)` and `AcquireAccountLease`.
    drop(race_client2);
    drop(evict_client);
    let wait_a3 = tokio::time::Instant::now() + Duration::from_secs(3);
    while daemon.state().leases.account_lease_count(&a3.id) > 0
        && tokio::time::Instant::now() < wait_a3
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (race_duplex, mut race_push_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect duplex race");
    let responder = tokio::spawn(async move {
        let mut drained = Vec::new();
        while let Some(ev) = race_push_rx.recv().await {
            if let IpcPushEvent::EvictAccountLease { account_id, .. } = ev {
                drained.push(account_id);
            }
        }
        drained
    });

    let del3_control = Arc::clone(&control);
    let a3_id = a3.id.clone();
    let del3_fut = async move { del3_control.delete_account(&a3_id, true).await };
    let race_duplex_for_tasks = race_duplex.clone();
    let a3_for_tasks = a3.id.clone();
    let race3_fut = async move {
        let mut handles = Vec::new();
        for _ in 0..10 {
            let cli = race_duplex_for_tasks.clone();
            let pref = a3_for_tasks.clone();
            handles.push(tokio::spawn(async move {
                let sid = Uuid::new_v4().to_string();
                let _ = cli
                    .request(IpcRequest::AcquireSessionLock {
                        session_id: sid.clone(),
                        requested_model: None,
                        owner_pid: std::process::id(),
                    })
                    .await;
                let resp = cli
                    .request(IpcRequest::AcquireAccountLease {
                        session_id: sid.clone(),
                        requested_model: None,
                        preferred_account_id: Some(pref.clone()),
                        excluded_accounts: vec![],
                        allow_cooled_down_for_non_prompt: false,
                    })
                    .await;
                if let Ok(IpcResponse::AccountLeaseAcquired { decision }) = resp
                    && decision.account.id == pref
                {
                    let _ = cli
                        .request(IpcRequest::NotifyAccountLeaseDrained {
                            account_id: pref,
                            session_id: sid,
                        })
                        .await;
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    };

    let (del3_res, ()) = tokio::join!(del3_fut, race3_fut);
    del3_res.expect("simultaneous delete_account(a3, true) succeeded");
    assert_eq!(daemon.state().leases.account_lease_count(&a3.id), 0);

    // After deletion completes, no future AcquireAccountLease may ever return `a3`.
    let post_sid = Uuid::new_v4().to_string();
    let _ = race_duplex
        .request(IpcRequest::AcquireSessionLock {
            session_id: post_sid.clone(),
            requested_model: None,
            owner_pid: std::process::id(),
        })
        .await;
    match race_duplex
        .request(IpcRequest::AcquireAccountLease {
            session_id: post_sid,
            requested_model: None,
            preferred_account_id: Some(a3.id.clone()),
            excluded_accounts: vec![],
            allow_cooled_down_for_non_prompt: false,
        })
        .await
        .expect("post-delete lease rpc")
    {
        IpcResponse::AccountLeaseAcquired { decision } => {
            assert_ne!(
                decision.account.id, a3.id,
                "deleted account a3 must NEVER receive a lease"
            );
            assert!(decision.account.id == a2.id || decision.account.id == a4.id);
        }
        other => panic!("unexpected post-delete lease response: {other:?}"),
    }
    assert_eq!(daemon.state().leases.account_lease_count(&a3.id), 0);

    drop(race_duplex);
    let _ = responder.await;
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn get_pool_usage_concurrent_with_refresh_quota_and_refresh_auth_clean() {
    let future_reset = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Gemini 5h",
                        "window": "5h",
                        "remaining_fraction": 0.88,
                        "reset_time": future_reset
                    }
                ]
            }
        ]
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            max_concurrent_probes: Some(2),
            ..Default::default()
        })
        .await
        .expect("configure max_concurrent_probes=2");

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Primary Usage", 0, "tok-u1")
        .await;
    let acct2 = harness
        .insert_account(&daemon, "acct-2", "Secondary Usage", 1, "tok-u2")
        .await;

    let cli = IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect CLI client");

    // 1. Race cold `GetPoolUsage` against `refresh_quota(None)` across multiple cold rounds.
    for _ in 0..3 {
        daemon
            .state()
            .storage
            .replace_account_quota_buckets(&acct1.id, vec![])
            .await
            .expect("clear acct1 buckets");
        daemon
            .state()
            .storage
            .replace_account_quota_buckets(&acct2.id, vec![])
            .await
            .expect("clear acct2 buckets");

        let (usage_resp, refresh_res) = tokio::join!(
            cli.request(IpcRequest::GetPoolUsage {
                wait_for_cold_probe: true,
                max_wait_ms: 15_000,
            }),
            control.refresh_quota(None),
        );
        refresh_res.expect("refresh_quota(None) succeeded");
        match usage_resp.expect("GetPoolUsage rpc") {
            IpcResponse::PoolUsage(usage) => {
                assert!(usage.supported);
                assert!(usage.signed_in);
                assert!(usage.accounts_included >= 1);
            }
            other => panic!("unexpected GetPoolUsage response: {other:?}"),
        }

        let accounts = control.list_accounts().await.expect("list accounts");
        assert!(
            accounts
                .iter()
                .all(|a| a.record.auth_status == AuthStatus::Authenticated),
            "concurrent usage probes must never falsely mark accounts Unauthenticated"
        );
        for acc in [&acct1, &acct2] {
            let insp = control
                .inspect_account_home(&acc.id)
                .await
                .expect("inspect home");
            assert!(
                !insp.usage_home_token_present,
                "usage-home token must be clean for {}",
                acc.id
            );
        }
    }

    // 2. While `acct-1` is draining in `refresh_auth`, `GetPoolUsage` and `refresh_quota(None)`
    // must skip `acct-1` cleanly and probe `acct-2` instead.
    daemon
        .state()
        .storage
        .replace_account_quota_buckets(&acct1.id, vec![])
        .await
        .expect("clear acct1 buckets");
    daemon
        .state()
        .storage
        .replace_account_quota_buckets(&acct2.id, vec![])
        .await
        .expect("clear acct2 buckets");

    let (proxy_client, mut push_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy");
    let sid = Uuid::new_v4().to_string();
    assert!(matches!(
        proxy_client
            .request(IpcRequest::AcquireSessionLock {
                session_id: sid.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        proxy_client
            .request(IpcRequest::AcquireAccountLease {
                session_id: sid.clone(),
                requested_model: None,
                preferred_account_id: Some(acct1.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease acct1"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == acct1.id
    ));

    let refresh_ctl = Arc::clone(&control);
    let acct1_id = acct1.id.clone();
    let refresh_task = tokio::spawn(async move { refresh_ctl.refresh_auth(&acct1_id).await });
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), push_rx.recv())
            .await
            .expect("await EvictAccountLease")
            .expect("push channel open");
        if let IpcPushEvent::EvictAccountLease { account_id, .. } = ev
            && account_id == acct1.id
        {
            break;
        }
    }
    assert!(daemon.state().leases.is_draining(&acct1.id));

    let (usage_during_drain, refresh_during_drain) = tokio::join!(
        cli.request(IpcRequest::GetPoolUsage {
            wait_for_cold_probe: true,
            max_wait_ms: 15_000,
        }),
        control.refresh_quota(None),
    );
    refresh_during_drain.expect("refresh_quota during acct1 drain");
    // Drain invariant: the 30s drain window must comfortably outlast the concurrent
    // GetPoolUsage/refresh_quota work above; a silent drain timeout here would let a
    // post-drain probe write acct1 buckets and masquerade as a draining-skip failure.
    assert!(
        daemon.state().leases.is_draining(&acct1.id),
        "acct1 drain must remain active throughout concurrent GetPoolUsage and refresh_quota"
    );
    match usage_during_drain.expect("GetPoolUsage during acct1 drain") {
        IpcResponse::PoolUsage(usage) => {
            assert!(usage.supported);
            assert!(usage.signed_in);
            assert_eq!(usage.accounts_included, 1);
        }
        other => panic!("unexpected GetPoolUsage response: {other:?}"),
    }

    let acct1_buckets = daemon
        .state()
        .storage
        .list_quota_buckets_for_account(&acct1.id)
        .await
        .expect("list acct1 buckets");
    assert!(
        acct1_buckets.is_empty(),
        "draining acct1 must be skipped by both GetPoolUsage and refresh_quota"
    );
    let acct2_buckets = daemon
        .state()
        .storage
        .list_quota_buckets_for_account(&acct2.id)
        .await
        .expect("list acct2 buckets");
    assert!(
        !acct2_buckets.is_empty(),
        "non-draining acct2 must be cold-probed when acct1 is draining"
    );

    // When all enabled authenticated accounts are draining (`acct2` disabled), `GetPoolUsage` returns cleanly without probing `acct1`.
    control
        .update_account(
            &acct2.id,
            AccountPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable acct2");
    match cli
        .request(IpcRequest::GetPoolUsage {
            wait_for_cold_probe: true,
            max_wait_ms: 400,
        })
        .await
        .expect("GetPoolUsage when all authenticated draining")
    {
        IpcResponse::PoolUsage(usage) => {
            assert_eq!(usage.accounts_included, 0);
        }
        other => panic!("unexpected response: {other:?}"),
    }
    // Drain invariant (second phase): still draining after the short-wait GetPoolUsage.
    assert!(
        daemon.state().leases.is_draining(&acct1.id),
        "acct1 drain must remain active after all-draining GetPoolUsage"
    );
    assert!(
        daemon
            .state()
            .storage
            .list_quota_buckets_for_account(&acct1.id)
            .await
            .expect("acct1 buckets")
            .is_empty()
    );

    // Finish drain ack and cancel refresh_auth flow cleanly.
    assert!(matches!(
        proxy_client
            .request(IpcRequest::NotifyAccountLeaseDrained {
                account_id: acct1.id.clone(),
                session_id: sid,
            })
            .await
            .expect("ack drain"),
        IpcResponse::Ok
    ));
    let flow = refresh_task
        .await
        .expect("join refresh_auth")
        .expect("refresh_auth succeeded");
    let _ = control.cancel_login(&flow.flow_id).await;

    let acct1_insp = control
        .inspect_account_home(&acct1.id)
        .await
        .expect("inspect acct1");
    assert!(!acct1_insp.usage_home_token_present);
    let acct1_after = control
        .list_accounts()
        .await
        .expect("list")
        .into_iter()
        .find(|a| a.record.id == acct1.id)
        .expect("acct1 still present");
    assert_eq!(acct1_after.record.auth_status, AuthStatus::Authenticated);

    drop(cli);
    drop(proxy_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn short_cooldown_verification_and_delete_account_cleans_scheduler_and_router() {
    let future_reset = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Gemini 5h",
                        "window": "5h",
                        "remaining_fraction": 0.92,
                        "reset_time": future_reset
                    }
                ]
            }
        ]
    }));

    let mut cfg = harness.daemon_config();
    cfg.enable_quota_scheduler = true;
    cfg.scheduler_tick_interval = Duration::from_secs(30);
    cfg.scheduler_config.hot_active_base_interval = chrono::Duration::minutes(5);
    cfg.scheduler_config.hot_active_jitter_max = chrono::Duration::zero();
    cfg.scheduler_config.failed_retry_backoff = chrono::Duration::zero();

    let daemon = DaemonService::start(cfg).await.expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Short Cooldown 1", 0, "tok-s1")
        .await;
    let _acct2 = harness
        .insert_account(&daemon, "acct-2", "Standby 2", 1, "tok-s2")
        .await;

    // Populate baseline quota snapshots so normal hot-tier polling is suppressed for 5 minutes.
    control
        .refresh_quota(None)
        .await
        .expect("baseline refresh_quota");

    let proxy = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy");
    let sid = Uuid::new_v4().to_string();
    assert!(matches!(
        proxy
            .request(IpcRequest::AcquireSessionLock {
                session_id: sid.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        proxy
            .request(IpcRequest::AcquireAccountLease {
                session_id: sid.clone(),
                requested_model: Some("gemini-2.5-pro".to_owned()),
                preferred_account_id: Some(acct1.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease acct1"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == acct1.id
    ));

    let short_reset = Utc::now() + chrono::Duration::milliseconds(60);
    assert!(matches!(
        proxy
            .request(IpcRequest::RecordTurnOutcome {
                session_id: sid.clone(),
                account_id: acct1.id.clone(),
                model_id: Some("gemini-2.5-pro".to_owned()),
                classification: TurnOutcomeClassification::QuotaExhausted {
                    group_hint: Some("Gemini Models".to_owned()),
                    reset_at: Some(short_reset),
                },
            })
            .await
            .expect("RecordTurnOutcome"),
        IpcResponse::Ok
    ));

    let snap_immediate = daemon.state().quota_scheduler.tracking_snapshot().await;
    assert_eq!(
        snap_immediate
            .get(&acct1.id)
            .and_then(|t| t.last_known_reset_at),
        Some(short_reset)
    );

    // Wait until the short cooldown expires BEFORE waking the scheduler tick.
    tokio::time::sleep(Duration::from_millis(120)).await;
    daemon.state().wake_scheduler();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snap = daemon.state().quota_scheduler.tracking_snapshot().await;
        if snap.get(&acct1.id).and_then(|t| t.last_verified_reset_at) == Some(short_reset) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out awaiting CooldownResetElapsed verification probe for expired short cooldown"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(matches!(
        proxy
            .request(IpcRequest::ReleaseAccountLease {
                session_id: sid,
                account_id: acct1.id.clone(),
            })
            .await
            .expect("release acct1 lease"),
        IpcResponse::Ok
    ));

    // Deleting `acct1` must remove its tracking entry from `quota_scheduler`.
    control
        .delete_account(&acct1.id, true)
        .await
        .expect("delete acct1");
    let snap_after_delete = daemon.state().quota_scheduler.tracking_snapshot().await;
    assert!(
        !snap_after_delete.contains_key(&acct1.id),
        "delete_account must purge quota_scheduler tracking for deleted account"
    );

    drop(proxy);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn failover_lease_exhaustion_returns_all_cooled_down_and_no_entitled_account() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let a1 = harness
        .insert_account(&daemon, "acct-1", "Account 1", 0, "tok-1")
        .await;
    let a2 = harness
        .insert_account(&daemon, "acct-2", "Account 2", 1, "tok-2")
        .await;

    let now = Utc::now();
    // Case A: `a2` is already cooled down -> failover from `a1` returns `AllAccountsCooledDown` with 0 leases remaining.
    daemon
        .state()
        .storage
        .upsert_cooldown(CooldownRecord {
            account_id: a2.id.clone(),
            scope: CooldownScope::Global,
            reason: CooldownReason::QuotaExhausted,
            reset_at: Some(now + chrono::Duration::minutes(10)),
            created_at: now,
        })
        .await
        .expect("cool down a2");

    let proxy = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy");
    let sid1 = Uuid::new_v4().to_string();
    assert!(matches!(
        proxy
            .request(IpcRequest::AcquireSessionLock {
                session_id: sid1.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock sid1"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        proxy
            .request(IpcRequest::AcquireAccountLease {
                session_id: sid1.clone(),
                requested_model: Some("gemini-2.5-pro".to_owned()),
                preferred_account_id: Some(a1.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease a1"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == a1.id
    ));

    let resp_cooled = proxy
        .request(IpcRequest::FailoverLease {
            session_id: sid1,
            failed_account_id: a1.id.clone(),
            requested_model: Some("gemini-2.5-pro".to_owned()),
            reason: SwitchReason::ReactiveQuotaExhausted,
            cooldown_scope: Some(CooldownScope::Global),
            cooldown_reason: Some(CooldownReason::RateLimited429),
            reset_at: Some(now + chrono::Duration::minutes(5)),
            mark_auth_status: None,
            excluded_accounts: vec![],
            detail: Some("all cooled down".to_owned()),
        })
        .await
        .expect("failover rpc");
    assert!(matches!(
        resp_cooled,
        IpcResponse::Error {
            code: IpcErrorCode::AllAccountsCooledDown,
            ..
        }
    ));
    assert_eq!(daemon.state().leases.account_lease_count(&a1.id), 0);
    assert_eq!(daemon.state().leases.account_lease_count(&a2.id), 0);

    // Case B: Clear cooldowns and give `a1`+`a2` catalogs where only `a1` has `claude-opus-4-6`.
    daemon
        .state()
        .storage
        .clear_account_cooldowns(&a1.id)
        .await
        .expect("clear a1");
    daemon
        .state()
        .storage
        .clear_account_cooldowns(&a2.id)
        .await
        .expect("clear a2");
    daemon
        .state()
        .storage
        .replace_account_models(
            &a1.id,
            vec![ModelEntitlement {
                account_id: a1.id.clone(),
                model_id: "claude-opus-4-6".to_owned(),
                display_name: "Claude Opus 4.6".to_owned(),
                is_default: true,
                thought_level: None,
                raw_options_json: None,
                updated_at: now,
            }],
        )
        .await
        .expect("models a1");
    daemon
        .state()
        .storage
        .replace_account_models(
            &a2.id,
            vec![ModelEntitlement {
                account_id: a2.id.clone(),
                model_id: "gemini-2.5-pro".to_owned(),
                display_name: "Gemini 2.5 Pro".to_owned(),
                is_default: true,
                thought_level: None,
                raw_options_json: None,
                updated_at: now,
            }],
        )
        .await
        .expect("models a2");

    let sid2 = Uuid::new_v4().to_string();
    assert!(matches!(
        proxy
            .request(IpcRequest::AcquireSessionLock {
                session_id: sid2.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock sid2"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        proxy
            .request(IpcRequest::AcquireAccountLease {
                session_id: sid2.clone(),
                requested_model: Some("claude-opus-4-6".to_owned()),
                preferred_account_id: Some(a1.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease a1 for claude"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == a1.id
    ));

    let resp_unentitled = proxy
        .request(IpcRequest::FailoverLease {
            session_id: sid2,
            failed_account_id: a1.id.clone(),
            requested_model: Some("claude-opus-4-6".to_owned()),
            reason: SwitchReason::ReactiveUnentitledModel404,
            cooldown_scope: Some(CooldownScope::Model("claude-opus-4-6".to_owned())),
            cooldown_reason: Some(CooldownReason::UnentitledModel404),
            reset_at: None,
            mark_auth_status: None,
            excluded_accounts: vec![],
            detail: Some("404 unentitled".to_owned()),
        })
        .await
        .expect("failover unentitled rpc");
    assert!(matches!(
        resp_unentitled,
        IpcResponse::Error {
            code: IpcErrorCode::NoEntitledAccount,
            ..
        }
    ));
    assert_eq!(daemon.state().leases.account_lease_count(&a1.id), 0);
    assert_eq!(daemon.state().leases.account_lease_count(&a2.id), 0);

    drop(proxy);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn update_settings_rejects_overlapping_or_symlink_paths_without_committing() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Account 1", 0, "tok-1")
        .await;
    control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(harness.t3_profile_dir.clone())),
            ..Default::default()
        })
        .await
        .expect("configure valid t3_profile_dir");

    let initial_settings = control.get_settings().await.expect("get initial settings");

    // 1. Reject `t3_profile_dir == canonical_shared_root`.
    let err_same_t3 = control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(initial_settings.canonical_shared_root.clone())),
            ..Default::default()
        })
        .await
        .expect_err("must reject t3_profile_dir == canonical_shared_root");
    assert!(matches!(err_same_t3, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    // 2. Reject `canonical_shared_root == t3_profile_dir`.
    let err_same_shared = control
        .update_settings(DaemonSettingsPatch {
            canonical_shared_root: Some(harness.t3_profile_dir.clone()),
            ..Default::default()
        })
        .await
        .expect_err("must reject canonical_shared_root == t3_profile_dir");
    assert!(matches!(err_same_shared, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    // 3. Reject `canonical_shared_root == account_home` before committing to SQLite.
    let err_acct_overlap = control
        .update_settings(DaemonSettingsPatch {
            canonical_shared_root: Some(acct1.gemini_home.clone()),
            ..Default::default()
        })
        .await
        .expect_err("must reject canonical_shared_root == account_home");
    assert!(matches!(err_acct_overlap, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    // 4. Reject symlink (Unix) / NTFS junction (Windows) `canonical_shared_root` before committing.
    let real_target = harness._temp.path().join("real-shared-target");
    let link_shared = harness._temp.path().join("symlink-shared-root");
    fs::create_dir_all(&real_target).expect("create real target");
    create_test_dir_link(&link_shared, &real_target);

    let err_symlink = control
        .update_settings(DaemonSettingsPatch {
            canonical_shared_root: Some(link_shared.clone()),
            ..Default::default()
        })
        .await
        .expect_err("must reject symlink/junction canonical_shared_root");
    assert!(matches!(err_symlink, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    remove_test_dir_link(&link_shared);

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn external_session_db_deletion_pruned_by_list_sessions_and_prune_rpc() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Session Owner", 0, "tok-1")
        .await;
    let shared_conv = default_shared_root(&harness.data_dir).join("conversations");
    fs::create_dir_all(&shared_conv).expect("mkdir conversations");

    let sid1 = Uuid::new_v4().to_string();
    let sid2 = Uuid::new_v4().to_string();
    let db1 = shared_conv.join(format!("{sid1}.db"));
    let db2 = shared_conv.join(format!("{sid2}.db"));
    fs::write(&db1, b"mock-sqlite-1").expect("write db1");
    fs::write(&db2, b"mock-sqlite-2").expect("write db2");

    let proxy = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy");
    let now = Utc::now();
    for sid in [&sid1, &sid2] {
        assert!(matches!(
            proxy
                .request(IpcRequest::SaveSessionState {
                    state: PersistedSessionState {
                        session_id: sid.clone(),
                        active_account_id: acct1.id.clone(),
                        cwd: harness._temp.path().to_path_buf(),
                        selected_model: Some("gemini-2.5-pro".to_owned()),
                        selected_mode: Some("default".to_owned()),
                        selected_options: serde_json::Map::new(),
                        additional_directories: vec![],
                        session_meta: None,
                        last_turn_at: Some(now),
                        updated_at: now,
                    },
                })
                .await
                .expect("SaveSessionState"),
            IpcResponse::Ok
        ));
    }

    let initial_sessions = control
        .list_sessions()
        .await
        .expect("list initial sessions");
    assert_eq!(initial_sessions.len(), 2);

    // Externally delete `db1` -> `list_sessions` automatically prunes `sid1`.
    fs::remove_file(&db1).expect("externally delete db1");
    let after_list = control
        .list_sessions()
        .await
        .expect("list after db1 delete");
    assert_eq!(after_list.len(), 1);
    assert_eq!(after_list[0].session_id, sid2);

    // Externally delete `db2` -> `PruneMissingSessions` prunes `sid2`.
    fs::remove_file(&db2).expect("externally delete db2");
    assert!(matches!(
        proxy
            .request(IpcRequest::PruneMissingSessions {
                existing_session_ids: vec![],
            })
            .await
            .expect("PruneMissingSessions"),
        IpcResponse::Ok
    ));
    let after_prune = control.list_sessions().await.expect("list after prune");
    assert!(after_prune.is_empty());

    drop(proxy);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn doctor_cleans_stale_sentinel_when_zero_authenticated_and_preserves_user_token() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();

    control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(harness.t3_profile_dir.clone())),
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure t3_profile_dir");

    let sentinel_path = harness
        .t3_profile_dir
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    fs::create_dir_all(sentinel_path.parent().expect("parent")).expect("mkdir");

    // 1. Stale `proxy-pool-managed\n` sentinel when 0 accounts are authenticated.
    fs::write(&sentinel_path, SENTINEL_TOKEN_CONTENT.as_bytes()).expect("write stale sentinel");

    let check_report = control.doctor(false).await.expect("doctor(false)");
    let shim_check_warn = check_report
        .checks
        .iter()
        .find(|c| c.name == "shim_and_drop_in")
        .expect("shim_and_drop_in check");
    assert_eq!(shim_check_warn.status, DoctorCheckStatus::Warn);
    assert!(
        sentinel_path.exists(),
        "doctor(false) must only warn without removing sentinel"
    );

    let repair_report = control.doctor(true).await.expect("doctor(true)");
    let shim_check_fixed = repair_report
        .checks
        .iter()
        .find(|c| c.name == "shim_and_drop_in")
        .expect("shim_and_drop_in check");
    assert_eq!(shim_check_fixed.status, DoctorCheckStatus::Pass);
    assert!(shim_check_fixed.repaired);
    assert!(
        !sentinel_path.exists(),
        "doctor(true) must remove stale sentinel when 0 accounts are authenticated"
    );

    // 2. Real user OAuth token when 0 accounts are authenticated must NEVER be warned or removed.
    let real_token = b"real-user-oauth-secret-token\n";
    fs::write(&sentinel_path, real_token).expect("write real user token");

    let user_check = control
        .doctor(false)
        .await
        .expect("doctor(false) user token");
    let shim_user_check = user_check
        .checks
        .iter()
        .find(|c| c.name == "shim_and_drop_in")
        .expect("shim_and_drop_in check");
    assert_eq!(shim_user_check.status, DoctorCheckStatus::Pass);

    let user_repair = control.doctor(true).await.expect("doctor(true) user token");
    let shim_user_repair = user_repair
        .checks
        .iter()
        .find(|c| c.name == "shim_and_drop_in")
        .expect("shim_and_drop_in check");
    assert_eq!(shim_user_repair.status, DoctorCheckStatus::Pass);
    assert!(!shim_user_repair.repaired);
    assert_eq!(
        fs::read(&sentinel_path).expect("real user token intact"),
        real_token
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn delete_account_cancels_active_refresh_auth_flow_before_home_deletion() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "Active Refresh Acc", 0, "tok-1")
        .await;

    let flow = control
        .refresh_auth(&acct1.id)
        .await
        .expect("start refresh_auth");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let st = control
            .get_login_flow(&flow.flow_id)
            .await
            .expect("poll flow");
        if st.phase == LoginFlowPhase::AwaitingCode {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out awaiting AwaitingCode phase"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Deleting the account while `refresh_auth` holds a live `agy --login` child must cancel the
    // login flow cleanly and delete `acct1.gemini_home` without handle-lock conflicts.
    control
        .delete_account(&acct1.id, true)
        .await
        .expect("delete_account while refresh_auth active");

    assert!(!acct1.gemini_home.exists(), "account home must be deleted");
    assert!(control.list_accounts().await.expect("list").is_empty());
    let final_flow = control
        .get_login_flow(&flow.flow_id)
        .await
        .expect("get cancelled flow");
    assert_eq!(final_flow.phase, LoginFlowPhase::Cancelled);

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

fn create_test_dir_link(link_path: &Path, target_path: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target_path, link_path).expect("create Unix symlink");
    #[cfg(windows)]
    {
        let out = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link_path)
            .arg(target_path)
            .output()
            .expect("create Windows junction via mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn remove_test_dir_link(link_path: &Path) {
    #[cfg(windows)]
    let _ = fs::remove_dir(link_path);
    #[cfg(not(windows))]
    let _ = fs::remove_file(link_path);
}

#[tokio::test]
async fn update_settings_allows_canonical_t3_drop_in_shared_root_and_rejects_invalid_subpaths() {
    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();

    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct1 = harness
        .insert_account(&daemon, "acct-1", "DropIn Account", 0, "tok-1")
        .await;
    let initial_settings = control.get_settings().await.expect("get initial settings");

    let profile = harness._temp.path().join("t3-dropin-profile");
    fs::create_dir_all(&profile).expect("create t3 profile dir");

    // 1. Invalid child subpath `<t3_profile_dir>/other` rejected BEFORE SQLite commit.
    let err_other = control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(profile.clone())),
            canonical_shared_root: Some(profile.join("other")),
            ..Default::default()
        })
        .await
        .expect_err("must reject <t3_profile_dir>/other");
    assert!(matches!(err_other, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    // 2. Invalid nested subpath `<t3_profile_dir>/antigravity-acp/conversations` rejected BEFORE SQLite commit.
    let err_nested = control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(profile.clone())),
            canonical_shared_root: Some(
                profile.join(ANTIGRAVITY_APP_DATA_DIR).join("conversations"),
            ),
            ..Default::default()
        })
        .await
        .expect_err("must reject <t3_profile_dir>/antigravity-acp/conversations");
    assert!(matches!(err_nested, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    // 3. `t3_profile_dir == acct.gemini_home` rejected BEFORE SQLite commit.
    let err_acct_home = control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(acct1.gemini_home.clone())),
            ..Default::default()
        })
        .await
        .expect_err("must reject t3_profile_dir == account home");
    assert!(matches!(err_acct_home, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        initial_settings
    );

    // 4. Canonical T3 Drop-In shared root `<t3_profile_dir>/antigravity-acp` SUCCEEDS,
    //    and both `doctor(false)` and `doctor(true)` report `DoctorCheckStatus::Pass`.
    let canonical_dropin_shared = profile.join(ANTIGRAVITY_APP_DATA_DIR);
    let updated = control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(profile.clone())),
            canonical_shared_root: Some(canonical_dropin_shared.clone()),
            ..Default::default()
        })
        .await
        .expect("canonical <t3_profile_dir>/antigravity-acp must succeed");

    let norm_profile = normalize_path_best_effort(&profile).unwrap_or_else(|_| profile.clone());
    let norm_shared = normalize_path_best_effort(&canonical_dropin_shared)
        .unwrap_or_else(|_| canonical_dropin_shared.clone());
    assert_eq!(updated.t3_profile_dir.as_ref(), Some(&norm_profile));
    assert_eq!(updated.canonical_shared_root, norm_shared);

    for repair in [false, true] {
        let report = control.doctor(repair).await.expect("run doctor");
        assert_eq!(
            report.overall_status,
            DoctorCheckStatus::Pass,
            "doctor(repair={repair}) failed: {:?}",
            report.checks
        );
        for check_name in ["canonical_shared_root", "account_homes", "shim_and_drop_in"] {
            let check = report
                .checks
                .iter()
                .find(|c| c.name == check_name)
                .unwrap_or_else(|| panic!("missing doctor check {check_name}"));
            assert_eq!(
                check.status,
                DoctorCheckStatus::Pass,
                "doctor check {check_name} failed: {check:?}"
            );
        }
    }

    // 5. Even when ONLY `t3_profile_dir` changes, `validate_canonical_shared_root` runs and
    //    rejects symlinked/junctioned subdirs under `<t3_profile_dir>/antigravity-acp` BEFORE commit.
    let profile2 = harness._temp.path().join("t3-dropin-symlinked");
    let shared2 = profile2.join(ANTIGRAVITY_APP_DATA_DIR);
    fs::create_dir_all(&shared2).expect("mkdir profile2 antigravity-acp");
    control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(None),
            canonical_shared_root: Some(shared2.clone()),
            ..Default::default()
        })
        .await
        .expect("set canonical_shared_root to profile2/antigravity-acp without t3_profile_dir");
    let before_symlink_check = control.get_settings().await.expect("get settings before");

    let link_target = harness._temp.path().join("symlink-conv-target");
    fs::create_dir_all(&link_target).expect("mkdir link target");
    let symlinked_conv = shared2.join("conversations");
    fs::remove_dir_all(&symlinked_conv).expect("remove real conversations dir");
    create_test_dir_link(&symlinked_conv, &link_target);

    let err_only_t3 = control
        .update_settings(DaemonSettingsPatch {
            t3_profile_dir: Some(Some(profile2.clone())),
            ..Default::default()
        })
        .await
        .expect_err("must reject symlinked subdir under canonical_shared_root when only t3_profile_dir changes");
    assert!(matches!(err_only_t3, ControlError::InvalidInput(_)));
    assert_eq!(
        control.get_settings().await.expect("settings unchanged"),
        before_symlink_check
    );

    remove_test_dir_link(&symlinked_conv);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn concurrent_refresh_auth_and_delete_account_leaves_no_home_flow_or_orphan() {
    use agy_proxy_core::{accounts_root, tmp_root};
    use agy_proxy_daemon::flows::active_login_flow_count_for_account;

    let harness = MockAgyHarness::new(json!({ "version": "1.6.0" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    for round in 0..4 {
        let acct = harness
            .insert_account(
                &daemon,
                &format!("acct-race-{round}"),
                &format!("Race Account {round}"),
                round,
                "tok-race",
            )
            .await;

        let refresh_ctl = Arc::clone(&control);
        let delete_ctl = Arc::clone(&control);
        let id_r = acct.id.clone();
        let id_d = acct.id.clone();

        let (refresh_res, delete_res) = tokio::join!(
            async move {
                if round % 2 == 1 {
                    tokio::task::yield_now().await;
                }
                refresh_ctl.refresh_auth(&id_r).await
            },
            async move {
                if round % 2 == 0 {
                    tokio::task::yield_now().await;
                }
                delete_ctl.delete_account(&id_d, true).await
            }
        );

        delete_res.expect("delete_account(true) must succeed during concurrent refresh_auth race");
        match refresh_res {
            Ok(flow) => {
                if let Ok(st) = control.get_login_flow(&flow.flow_id).await {
                    assert_eq!(
                        st.phase,
                        LoginFlowPhase::Cancelled,
                        "winning refresh_auth flow must end Cancelled after delete_account"
                    );
                }
            }
            Err(err) => {
                assert!(
                    matches!(err, ControlError::Conflict(_) | ControlError::NotFound(_)),
                    "unexpected refresh_auth error during delete race: {err:?}"
                );
            }
        }

        assert!(
            !acct.gemini_home.exists() && fs::symlink_metadata(&acct.gemini_home).is_err(),
            "account home '{}' must not exist after race round {round}",
            acct.gemini_home.display()
        );
        assert_eq!(
            active_login_flow_count_for_account(daemon.state(), &acct.id).await,
            0,
            "zero active login flows must remain for '{}' after race round {round}",
            acct.id
        );
        assert!(
            !daemon.state().leases.is_deleting(&acct.id),
            "delete guard must be released after round {round}"
        );
        assert!(
            !daemon.state().leases.is_draining(&acct.id),
            "drain guard must be released after round {round}"
        );
        assert!(
            control
                .list_accounts()
                .await
                .expect("list_accounts")
                .iter()
                .all(|a| a.record.id != acct.id),
            "deleted account must not exist in SQLite after round {round}"
        );
    }

    // Also verify a race when an active IPC lease exists on the account and is evicted & drained.
    let leased_acct = harness
        .insert_account(&daemon, "acct-race-leased", "Leased Race", 99, "tok-leased")
        .await;
    let (client, mut push_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect duplex client");
    let sid = Uuid::new_v4().to_string();
    assert!(matches!(
        client
            .request(IpcRequest::AcquireSessionLock {
                session_id: sid.clone(),
                requested_model: None,
                owner_pid: std::process::id(),
            })
            .await
            .expect("lock"),
        IpcResponse::SessionLockAcquired { .. }
    ));
    assert!(matches!(
        client
            .request(IpcRequest::AcquireAccountLease {
                session_id: sid.clone(),
                requested_model: None,
                preferred_account_id: Some(leased_acct.id.clone()),
                excluded_accounts: vec![],
                allow_cooled_down_for_non_prompt: false,
            })
            .await
            .expect("lease"),
        IpcResponse::AccountLeaseAcquired { decision } if decision.account.id == leased_acct.id
    ));

    let client_drain = client.clone();
    let target_id = leased_acct.id.clone();
    let sid_drain = sid.clone();
    let drain_responder = tokio::spawn(async move {
        while let Some(ev) = push_rx.recv().await {
            if let IpcPushEvent::EvictAccountLease { account_id, .. } = ev
                && account_id == target_id
            {
                let _ = client_drain
                    .request(IpcRequest::NotifyAccountLeaseDrained {
                        account_id: target_id.clone(),
                        session_id: sid_drain.clone(),
                    })
                    .await;
                break;
            }
        }
    });

    let refresh_ctl = Arc::clone(&control);
    let delete_ctl = Arc::clone(&control);
    let id_r = leased_acct.id.clone();
    let id_d = leased_acct.id.clone();
    let (refresh_res, delete_res) = tokio::join!(
        async move { refresh_ctl.refresh_auth(&id_r).await },
        async move { delete_ctl.delete_account(&id_d, true).await }
    );
    delete_res.expect("delete_account(true) with active lease must succeed");
    if let Err(err) = refresh_res {
        assert!(matches!(
            err,
            ControlError::Conflict(_) | ControlError::NotFound(_)
        ));
    }
    drain_responder.abort();
    drop(client);

    assert!(
        !leased_acct.gemini_home.exists()
            && fs::symlink_metadata(&leased_acct.gemini_home).is_err(),
        "leased account home must not exist after race"
    );
    assert_eq!(
        active_login_flow_count_for_account(daemon.state(), &leased_acct.id).await,
        0
    );

    // Ensure no orphan account homes remain and any retired process temp dirs finish cleanup.
    let accts_dir = accounts_root(&harness.data_dir);
    if accts_dir.exists() {
        assert_eq!(
            fs::read_dir(&accts_dir)
                .expect("read accounts_root")
                .count(),
            0,
            "zero orphan account directories may remain"
        );
    }

    let tmp_dir = tmp_root(&harness.data_dir);
    let tmp_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let count = if tmp_dir.exists() {
            fs::read_dir(&tmp_dir).expect("read tmp_root").count()
        } else {
            0
        };
        if count == 0 || tokio::time::Instant::now() >= tmp_deadline {
            assert_eq!(count, 0, "zero orphan temp directories may remain");
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn test_account_prompt_succeeds_measures_latency_and_cleans_up_disposable_session() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "default_turn": {
            "action": "success",
            "reply": "7"
        }
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct = harness
        .insert_account(&daemon, "acct-test-ok", "Test OK", 0, "tok-ok")
        .await;

    let res = control
        .test_account(
            &acct.id,
            AccountTestRequest {
                model_id: Some("gemini-3-flash".to_owned()),
                prompt: "How much is 2 + 5?".to_owned(),
            },
        )
        .await
        .expect("test_account should succeed");

    assert!(res.ok, "expected ok result, got: {res:?}");
    assert!(
        res.response_text.contains('7'),
        "expected response_text to contain '7', got '{}'",
        res.response_text
    );
    assert_eq!(res.requested_model.as_deref(), Some("gemini-3-flash"));
    assert_eq!(res.effective_model.as_deref(), Some("gemini-3-flash"));
    assert!(res.prompt_latency_ms.is_some());
    assert_eq!(res.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(
        res.classification,
        Some(TurnOutcomeClassification::Completed)
    );
    assert!(res.error.is_none());

    let settings = daemon
        .state()
        .storage
        .get_settings(&harness.data_dir)
        .await
        .expect("get settings");
    let conv_dir = settings.canonical_shared_root.join("conversations");
    let leftover_conv = if conv_dir.exists() {
        fs::read_dir(&conv_dir).expect("read conversations").count()
    } else {
        0
    };
    assert_eq!(
        leftover_conv, 0,
        "disposable diagnostic session artifacts must be cleaned up"
    );
    assert!(
        daemon
            .state()
            .storage
            .list_sessions()
            .await
            .expect("list sessions")
            .is_empty(),
        "disposable diagnostic session must not persist in proxy SQLite"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn test_account_prompt_reports_unentitled_model_without_mutating_cooldowns() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "models": [
            {
                "id": "gemini-4-hydrogen",
                "name": "Gemini 4 Hydrogen"
            }
        ],
        "default_model": "gemini-4-hydrogen"
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct = harness
        .insert_account(&daemon, "acct-test-free", "Free Seat", 0, "tok-free")
        .await;

    let res = control
        .test_account(
            &acct.id,
            AccountTestRequest {
                model_id: Some("gemini-4-neon".to_owned()),
                prompt: "How much is 2 + 5?".to_owned(),
            },
        )
        .await
        .expect("test_account should return structured failure");

    assert!(!res.ok, "expected failure for unentitled model");
    assert_eq!(
        res.classification,
        Some(TurnOutcomeClassification::UnentitledModel404)
    );
    assert!(res.error.is_some());

    assert!(
        daemon
            .state()
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns")
            .is_empty(),
        "diagnostic test must not write cooldowns"
    );
    let stored = daemon
        .state()
        .storage
        .get_account(&acct.id)
        .await
        .expect("get account")
        .expect("account present");
    assert_eq!(stored.auth_status, AuthStatus::Authenticated);

    let settings = daemon
        .state()
        .storage
        .get_settings(&harness.data_dir)
        .await
        .expect("get settings");
    let conv_dir = settings.canonical_shared_root.join("conversations");
    let leftover_conv = if conv_dir.exists() {
        fs::read_dir(&conv_dir).expect("read conversations").count()
    } else {
        0
    };
    assert_eq!(
        leftover_conv, 0,
        "disposable diagnostic session artifacts must be cleaned up on model rejection"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn test_account_prompt_allows_disabled_account_and_classifies_validation_required_without_mutation()
 {
    let validation_url = "https://accounts.google.com/v3/signin/continue?plt=test-diag";
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "default_turn": {
            "action": "validation_required",
            "validation_url": validation_url
        }
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct = harness
        .insert_account(
            &daemon,
            "acct-test-disabled",
            "Disabled Flagged",
            0,
            "tok-flag",
        )
        .await;
    control
        .update_account(
            &acct.id,
            AccountPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable account");

    let res = control
        .test_account(
            &acct.id,
            AccountTestRequest {
                model_id: None,
                prompt: "How much is 2 + 5?".to_owned(),
            },
        )
        .await
        .expect("disabled account test should still run");

    assert!(!res.ok, "expected ValidationRequired failure result");
    assert!(
        matches!(
            res.classification,
            Some(TurnOutcomeClassification::ValidationRequired { .. })
        ),
        "unexpected classification: {:?}",
        res.classification
    );
    assert_eq!(res.validation_url.as_deref(), Some(validation_url));
    assert!(res.error.is_some());

    let stored = daemon
        .state()
        .storage
        .get_account(&acct.id)
        .await
        .expect("get account")
        .expect("account present");
    assert!(!stored.enabled, "account enabled state must stay false");
    assert_eq!(
        stored.auth_status,
        AuthStatus::Authenticated,
        "diagnostic test must NOT mutate stored auth_status"
    );
    assert!(
        daemon
            .state()
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns")
            .is_empty(),
        "diagnostic test must NOT write cooldowns"
    );

    let settings = daemon
        .state()
        .storage
        .get_settings(&harness.data_dir)
        .await
        .expect("get settings");
    let conv_dir = settings.canonical_shared_root.join("conversations");
    let leftover_conv = if conv_dir.exists() {
        fs::read_dir(&conv_dir).expect("read conversations").count()
    } else {
        0
    };
    assert_eq!(
        leftover_conv, 0,
        "disposable diagnostic session artifacts must be cleaned up on validation error"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn login_and_refresh_models_discover_email_and_google_tier_string() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.5.24",
        "advertise_tier": true,
        "tier_name": "Google AI Pro · Trial",
        "tier_id": "g1-pro-tier",
        "auth_email": "trial.user@example.com",
        "login": {
            "email": "trial.user@example.com"
        },
        "models": [
            { "id": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen" }
        ]
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let started = control
        .start_login(StartLoginRequest {
            label: "Trial Account".to_owned(),
            email_hint: None,
            notes: None,
            tier: None,
        })
        .await
        .expect("start_login");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let flow = control
            .get_login_flow(&started.flow_id)
            .await
            .expect("poll login flow");
        if flow.phase == LoginFlowPhase::AwaitingCode {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "login flow timed out waiting for AwaitingCode"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let finished = control
        .submit_login(&started.flow_id, "4/0mock-trial-code")
        .await
        .expect("submit_login");
    assert_eq!(finished.phase, LoginFlowPhase::Succeeded);
    let acct_id = finished.account_id.expect("committed account_id");

    let accounts_after_login = control.list_accounts().await.expect("list after login");
    let logged_in = accounts_after_login
        .iter()
        .find(|a| a.record.id == acct_id)
        .expect("logged in account");
    assert_eq!(
        logged_in.record.discovered_email.as_deref(),
        Some("trial.user@example.com")
    );
    assert!(logged_in.record.tier.is_none());

    control
        .refresh_models(&acct_id)
        .await
        .expect("refresh_models for logged-in account");

    let accounts_after_models = control.list_accounts().await.expect("list after models");
    let after_models = accounts_after_models
        .iter()
        .find(|a| a.record.id == acct_id)
        .expect("account after refresh_models");
    assert_eq!(
        after_models.record.discovered_email.as_deref(),
        Some("trial.user@example.com")
    );
    assert_eq!(
        after_models.record.detected_tier.as_deref(),
        Some("Google AI Pro · Trial")
    );
    assert_eq!(
        after_models.record.effective_tier(),
        Some("Google AI Pro · Trial")
    );
    assert!(after_models.record.tier.is_none());
    assert!(after_models.record.email_hint.is_none());

    // Also verify refresh_models alone discovers email + tier from ACP authenticate/logs for a seeded account.
    let seeded = harness
        .insert_account(&daemon, "acct-seeded", "Seeded Seat", 1, "tok-seeded")
        .await;
    control
        .refresh_models(&seeded.id)
        .await
        .expect("refresh_models for seeded account");

    let accounts_with_seeded = control.list_accounts().await.expect("list with seeded");
    let seeded_summary = accounts_with_seeded
        .iter()
        .find(|a| a.record.id == seeded.id)
        .expect("seeded account");
    assert_eq!(
        seeded_summary.record.discovered_email.as_deref(),
        Some("trial.user@example.com")
    );
    assert_eq!(
        seeded_summary.record.detected_tier.as_deref(),
        Some("Google AI Pro · Trial")
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn quota_refresh_autodetects_tier_respects_manual_override_and_detects_tier_change() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.5.24",
        "advertise_tier": true,
        "tier_name": "Antigravity Starter Quota",
        "tier_id": "free-tier",
        "auth_email": "starter.user@example.com",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-weekly",
                        "name": "Weekly Limit Remaining",
                        "window": "weekly",
                        "remaining_fraction": 0.9,
                        "reset_time": "2026-12-09T00:00:00Z"
                    }
                ]
            }
        ]
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct = harness
        .insert_account(&daemon, "acct-tier-switch", "Tier Switch", 0, "tok-free")
        .await;
    control
        .update_account(
            &acct.id,
            agy_proxy_core::AccountPatch {
                tier: Some(None),
                ..Default::default()
            },
        )
        .await
        .expect("clear initial seeded manual tier");

    control
        .refresh_quota(Some(&acct.id))
        .await
        .expect("refresh_quota free tier");

    let initial = control.list_accounts().await.expect("list initial");
    assert_eq!(
        initial[0].record.detected_tier.as_deref(),
        Some("Antigravity Starter Quota")
    );
    assert!(initial[0].record.tier.is_none());
    assert_eq!(
        initial[0].record.effective_tier(),
        Some("Antigravity Starter Quota")
    );
    assert_eq!(
        initial[0].record.discovered_email.as_deref(),
        Some("starter.user@example.com")
    );

    // Manual tier override hides auto-detected tier without erasing `detected_tier`.
    control
        .update_account(
            &acct.id,
            agy_proxy_core::AccountPatch {
                tier: Some(Some("Custom Override".to_owned())),
                ..Default::default()
            },
        )
        .await
        .expect("set manual tier override");
    let overridden = &control.list_accounts().await.expect("list overridden")[0].record;
    assert_eq!(overridden.tier.as_deref(), Some("Custom Override"));
    assert_eq!(
        overridden.detected_tier.as_deref(),
        Some("Antigravity Starter Quota")
    );
    assert_eq!(overridden.effective_tier(), Some("Custom Override"));

    // Clearing manual tier override immediately resurfaces `detected_tier`.
    control
        .update_account(
            &acct.id,
            agy_proxy_core::AccountPatch {
                tier: Some(None),
                ..Default::default()
            },
        )
        .await
        .expect("clear manual tier override");
    let cleared = &control.list_accounts().await.expect("list cleared")[0].record;
    assert!(cleared.tier.is_none());
    assert_eq!(
        cleared.detected_tier.as_deref(),
        Some("Antigravity Starter Quota")
    );
    assert_eq!(cleared.effective_tier(), Some("Antigravity Starter Quota"));

    // Upgrade account plan to Google AI Pro (5h + weekly + 3p) -> contradiction triggers ACP re-probe.
    harness.write_scenario(json!({
        "version": "1.5.24",
        "advertise_tier": true,
        "tier_name": "Google AI Pro",
        "tier_id": "g1-pro-tier",
        "auth_email": "starter.user@example.com",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Five Hour Limit Remaining",
                        "window": "5h",
                        "remaining_fraction": 1.0,
                        "reset_time": "2026-12-09T05:00:00Z"
                    },
                    {
                        "id": "gemini-weekly",
                        "name": "Weekly Limit Remaining",
                        "window": "weekly",
                        "remaining_fraction": 0.85,
                        "reset_time": "2026-12-09T00:00:00Z"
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
                        "remaining_fraction": 1.0,
                        "reset_time": "2026-12-09T05:00:00Z"
                    }
                ]
            }
        ]
    }));

    control
        .refresh_quota(Some(&acct.id))
        .await
        .expect("refresh_quota upgraded pro");

    let upgraded = control.list_accounts().await.expect("list upgraded");
    assert_eq!(
        upgraded[0].record.detected_tier.as_deref(),
        Some("Google AI Pro")
    );
    assert_eq!(upgraded[0].record.effective_tier(), Some("Google AI Pro"));

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn daemon_startup_backfills_discovered_email_from_existing_logs_without_spawning_agy() {
    use agy_proxy_core::{QuotaBucketSnapshot, QuotaSource, QuotaWindowKind};
    use agy_proxy_storage::StorageHandle;

    let harness = MockAgyHarness::new(json!({ "version": "1.5.24" }));
    let storage = StorageHandle::open(harness.data_dir.join("proxy.db"))
        .await
        .expect("open storage");
    let settings = storage
        .get_settings(&harness.data_dir)
        .await
        .expect("get settings");
    agy_proxy_runtime::ensure_canonical_shared_root(&settings.canonical_shared_root)
        .expect("shared root");

    let now = Utc::now();
    let free_id = AccountId::from("acct-backfill-free");
    let free_home = agy_proxy_core::account_home_dir(&harness.data_dir, &free_id);
    agy_proxy_runtime::provision_account_home(&free_home, &settings.canonical_shared_root, None)
        .expect("provision free_home");
    fs::create_dir_all(free_home.join(ANTIGRAVITY_APP_DATA_DIR).join("log"))
        .expect("mkdir free log");
    fs::write(
        free_home
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join("log")
            .join("acp-login-legacy.log"),
        "2026-12-04T12:00:00Z INFO applyAuthResult: email=legacy.user@example.com, authMethod=consumer, quotaProject=\n",
    )
    .expect("write free login log");

    storage
        .insert_account(AccountRecord {
            id: free_id.clone(),
            label: "Legacy Free".to_owned(),
            email_hint: Some("manual@hint.test".to_owned()),
            discovered_email: None,
            notes: None,
            tier: Some("free".to_owned()),
            detected_tier: None,
            priority_rank: 0,
            enabled: true,
            auth_status: AuthStatus::Authenticated,
            agy_version: Some("1.5.24".to_owned()),
            last_auth_check_at: Some(now),
            gemini_home: free_home,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert free account");
    storage
        .replace_account_quota_buckets(
            &free_id,
            vec![QuotaBucketSnapshot {
                account_id: free_id.clone(),
                group_name: "Gemini Models".to_owned(),
                bucket_id: "gemini-weekly".to_owned(),
                window: QuotaWindowKind::Weekly,
                remaining_fraction: 0.95,
                resets_at: Some(now + chrono::Duration::days(3)),
                source: QuotaSource::ProactiveUsageCli,
                observed_at: now,
            }],
        )
        .await
        .expect("insert free weekly bucket");

    // Account with 5h + weekly buckets must NOT be guessed as Pro vs Plus vs Trial at startup.
    let ambiguous_id = AccountId::from("acct-backfill-5h");
    let ambiguous_home = agy_proxy_core::account_home_dir(&harness.data_dir, &ambiguous_id);
    agy_proxy_runtime::provision_account_home(
        &ambiguous_home,
        &settings.canonical_shared_root,
        None,
    )
    .expect("provision ambiguous_home");
    fs::create_dir_all(ambiguous_home.join(ANTIGRAVITY_APP_DATA_DIR).join("log"))
        .expect("mkdir ambiguous log");
    fs::write(
        ambiguous_home
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join("log")
            .join("acp-server-legacy.log"),
        "consumerOAuth: authenticated successfully as pro.user@example.com\n",
    )
    .expect("write ambiguous server log");

    storage
        .insert_account(AccountRecord {
            id: ambiguous_id.clone(),
            label: "Legacy 5h".to_owned(),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: None,
            detected_tier: None,
            priority_rank: 1,
            enabled: true,
            auth_status: AuthStatus::Authenticated,
            agy_version: Some("1.5.24".to_owned()),
            last_auth_check_at: Some(now),
            gemini_home: ambiguous_home,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert ambiguous account");
    storage
        .replace_account_quota_buckets(
            &ambiguous_id,
            vec![
                QuotaBucketSnapshot {
                    account_id: ambiguous_id.clone(),
                    group_name: "Gemini Models".to_owned(),
                    bucket_id: "gemini-5h".to_owned(),
                    window: QuotaWindowKind::FiveHour,
                    remaining_fraction: 0.8,
                    resets_at: Some(now + chrono::Duration::hours(4)),
                    source: QuotaSource::ProactiveUsageCli,
                    observed_at: now,
                },
                QuotaBucketSnapshot {
                    account_id: ambiguous_id.clone(),
                    group_name: "Gemini Models".to_owned(),
                    bucket_id: "gemini-weekly".to_owned(),
                    window: QuotaWindowKind::Weekly,
                    remaining_fraction: 0.7,
                    resets_at: Some(now + chrono::Duration::days(3)),
                    source: QuotaSource::ProactiveUsageCli,
                    observed_at: now,
                },
            ],
        )
        .await
        .expect("insert ambiguous buckets");
    drop(storage);

    // Strip PATH and leave agy_binary_path unset so startup backfill cannot spawn agy.
    let mut cfg = harness.daemon_config();
    cfg.base_env = Some(
        cfg.base_env
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("PATH"))
            .collect(),
    );
    let daemon = DaemonService::start(cfg)
        .await
        .expect("start daemon with zero-spawn backfill");

    let accounts = daemon
        .control_plane()
        .list_accounts()
        .await
        .expect("list accounts");
    assert_eq!(accounts.len(), 2);

    let free_rec = &accounts
        .iter()
        .find(|a| a.record.id == free_id)
        .expect("free account")
        .record;
    assert_eq!(
        free_rec.discovered_email.as_deref(),
        Some("legacy.user@example.com")
    );
    assert_eq!(
        free_rec.detected_tier.as_deref(),
        Some("Antigravity Starter Quota")
    );
    assert_eq!(free_rec.tier.as_deref(), Some("free"));
    assert_eq!(free_rec.email_hint.as_deref(), Some("manual@hint.test"));

    let ambig_rec = &accounts
        .iter()
        .find(|a| a.record.id == ambiguous_id)
        .expect("ambiguous account")
        .record;
    assert_eq!(
        ambig_rec.discovered_email.as_deref(),
        Some("pro.user@example.com")
    );
    assert!(
        ambig_rec.detected_tier.is_none(),
        "must not guess tier name from 5h+weekly buckets at startup"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn usage_probe_syncs_back_refreshed_token_to_account_home() {
    let refreshed_payload = "tok-refreshed-by-usage-cli-longer-v2\n";
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "usage_rewrite_token": refreshed_payload,
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct = harness
        .insert_account(&daemon, "acct-sync-back", "Sync Seat", 0, "tok-old")
        .await;
    let src_token = acct
        .gemini_home
        .join("antigravity-acp")
        .join("antigravity-oauth-token");
    assert_eq!(
        fs::read_to_string(&src_token).expect("read initial token"),
        "tok-old"
    );

    control
        .refresh_quota(Some(&acct.id))
        .await
        .expect("refresh_quota should succeed");

    assert_eq!(
        fs::read_to_string(&src_token).expect("read synced token"),
        refreshed_payload,
        "refreshed opaque token from usage-home must be synced back to account home"
    );
    let usage_token = acct
        .gemini_home
        .join("usage-home")
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token");
    assert!(
        !usage_token.exists(),
        "staged usage-home token must be removed after sync-back"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn usage_probe_transient_sign_in_error_preserves_authenticated_status_while_missing_token_marks_needs_auth()
 {
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "usage_error": {
            "exit_code": 1,
            "stderr": "Error: Please sign in to view account usage."
        }
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct_present = harness
        .insert_account(
            &daemon,
            "acct-transient-signin",
            "Transient Signin",
            0,
            "tok-present",
        )
        .await;
    let acct_missing = harness
        .insert_account(
            &daemon,
            "acct-missing-token",
            "Missing Token",
            1,
            "tok-to-remove",
        )
        .await;
    fs::remove_file(
        acct_missing
            .gemini_home
            .join("antigravity-acp")
            .join("antigravity-oauth-token"),
    )
    .expect("remove missing-token account's token file");

    // 1. Account with token file on disk hitting `Please sign in` returns error to manual caller
    //    but MUST remain AuthStatus::Authenticated.
    let err_present = control
        .refresh_quota(Some(&acct_present.id))
        .await
        .expect_err("manual refresh_quota should surface usage error");
    assert!(
        err_present.to_string().contains("Sign in"),
        "unexpected error: {err_present}"
    );
    let stored_present = daemon
        .state()
        .storage
        .get_account(&acct_present.id)
        .await
        .expect("get acct_present")
        .expect("acct_present exists");
    assert_eq!(
        stored_present.auth_status,
        AuthStatus::Authenticated,
        "transient usage CLI sign-in error must NOT flip Authenticated -> Unauthenticated when token exists"
    );

    // 2. Account whose token file is genuinely missing MUST flip to AuthStatus::Unauthenticated.
    let _ = control
        .refresh_quota(Some(&acct_missing.id))
        .await
        .expect_err("missing token should fail refresh_quota");
    let stored_missing = daemon
        .state()
        .storage
        .get_account(&acct_missing.id)
        .await
        .expect("get acct_missing")
        .expect("acct_missing exists");
    assert_eq!(
        stored_missing.auth_status,
        AuthStatus::Unauthenticated,
        "missing token file must flip account to Unauthenticated"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn needs_auth_account_recovers_via_manual_refresh_quota_refresh_models_and_test() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "default_turn": {
            "action": "success",
            "reply": "pong"
        }
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    let acct = harness
        .insert_account(&daemon, "acct-recover", "Recoverable Seat", 0, "tok-valid")
        .await;
    let acct_no_token = harness
        .insert_account(
            &daemon,
            "acct-no-token",
            "No Token Seat",
            1,
            "tok-will-delete",
        )
        .await;
    fs::remove_file(
        acct_no_token
            .gemini_home
            .join("antigravity-acp")
            .join("antigravity-oauth-token"),
    )
    .expect("remove token for acct_no_token");
    daemon
        .state()
        .storage
        .set_account_auth_status(
            &acct_no_token.id,
            AuthStatus::Unauthenticated,
            Some(Utc::now()),
        )
        .await
        .expect("mark acct_no_token unauthenticated");

    // Missing token file -> manual refresh_quota and refresh_models still fail PreconditionFailed.
    assert!(
        control
            .refresh_quota(Some(&acct_no_token.id))
            .await
            .is_err(),
        "refresh_quota without token file must fail"
    );
    assert!(
        control.refresh_models(&acct_no_token.id).await.is_err(),
        "refresh_models without token file must fail"
    );

    // 1. Recover from Unauthenticated via manual refresh_quota(Some(&id)).
    daemon
        .state()
        .storage
        .set_account_auth_status(&acct.id, AuthStatus::Unauthenticated, Some(Utc::now()))
        .await
        .expect("mark unauth 1");
    control
        .refresh_quota(Some(&acct.id))
        .await
        .expect("manual refresh_quota should recover Unauthenticated seat with valid token");
    let after_quota = daemon
        .state()
        .storage
        .get_account(&acct.id)
        .await
        .expect("get after quota")
        .expect("exists");
    assert_eq!(after_quota.auth_status, AuthStatus::Authenticated);

    // 2. Recover from Unauthenticated via manual refresh_models(&id).
    daemon
        .state()
        .storage
        .set_account_auth_status(&acct.id, AuthStatus::Unauthenticated, Some(Utc::now()))
        .await
        .expect("mark unauth 2");
    control
        .refresh_models(&acct.id)
        .await
        .expect("manual refresh_models should recover Unauthenticated seat with valid token");
    let after_models = daemon
        .state()
        .storage
        .get_account(&acct.id)
        .await
        .expect("get after models")
        .expect("exists");
    assert_eq!(after_models.auth_status, AuthStatus::Authenticated);

    // 3. Recover from Unauthenticated via passing test_account(&id, ...).
    daemon
        .state()
        .storage
        .set_account_auth_status(&acct.id, AuthStatus::Unauthenticated, Some(Utc::now()))
        .await
        .expect("mark unauth 3");
    let test_res = control
        .test_account(
            &acct.id,
            AccountTestRequest {
                model_id: None,
                prompt: "ping".to_owned(),
            },
        )
        .await
        .expect("test_account should succeed");
    assert!(test_res.ok, "expected passing test_account result");
    let after_test = daemon
        .state()
        .storage
        .get_account(&acct.id)
        .await
        .expect("get after test")
        .expect("exists");
    assert_eq!(after_test.auth_status, AuthStatus::Authenticated);

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn validation_required_subscription_required_and_disabled_recovery_rules() {
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "default_turn": {
            "action": "success",
            "reply": "verified ok"
        }
    }));

    let t3_profile_dir = harness._temp.path().join("t3-profile");
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            t3_profile_dir: Some(Some(t3_profile_dir.clone())),
            ..Default::default()
        })
        .await
        .expect("configure settings");

    let now = Utc::now();

    // 1. ValidationRequired + ValidationRequired global cooldown + unrelated UnentitledModel404 cooldown.
    let acct_val = harness
        .insert_account(&daemon, "acct-val-rec", "Val Seat", 0, "tok-val")
        .await;
    let val_url = "https://accounts.google.com/v3/signin/continue?plt=test".to_owned();
    daemon
        .state()
        .storage
        .set_account_auth_status(
            &acct_val.id,
            AuthStatus::ValidationRequired(val_url.clone()),
            Some(now),
        )
        .await
        .expect("set ValidationRequired");
    daemon
        .state()
        .storage
        .upsert_cooldown(CooldownRecord {
            account_id: acct_val.id.clone(),
            scope: CooldownScope::Global,
            reason: CooldownReason::ValidationRequired,
            reset_at: None,
            created_at: now,
        })
        .await
        .expect("insert global ValidationRequired cooldown");
    daemon
        .state()
        .storage
        .upsert_cooldown(CooldownRecord {
            account_id: acct_val.id.clone(),
            scope: CooldownScope::Model("claude-opus-4-6-thinking".to_owned()),
            reason: CooldownReason::UnentitledModel404,
            reset_at: None,
            created_at: now,
        })
        .await
        .expect("insert unrelated model cooldown");

    // refresh_quota and refresh_models MUST reject ValidationRequired without mutating state.
    assert!(
        control.refresh_quota(Some(&acct_val.id)).await.is_err(),
        "refresh_quota must reject ValidationRequired"
    );
    assert!(
        control.refresh_models(&acct_val.id).await.is_err(),
        "refresh_models must reject ValidationRequired"
    );
    assert_eq!(
        daemon
            .state()
            .storage
            .get_account(&acct_val.id)
            .await
            .expect("get val")
            .expect("exists")
            .auth_status,
        AuthStatus::ValidationRequired(val_url)
    );

    // Passing test_account restores Authenticated, clears ValidationRequired global cooldown,
    // and preserves unrelated model cooldown.
    let val_test = control
        .test_account(
            &acct_val.id,
            AccountTestRequest {
                model_id: None,
                prompt: "hello".to_owned(),
            },
        )
        .await
        .expect("test_account on ValidationRequired seat");
    assert!(val_test.ok);
    let val_after = daemon
        .state()
        .storage
        .get_account(&acct_val.id)
        .await
        .expect("get val after")
        .expect("exists");
    assert_eq!(val_after.auth_status, AuthStatus::Authenticated);
    let val_cooldowns = daemon
        .state()
        .storage
        .list_active_cooldowns_for_account(&acct_val.id, Utc::now())
        .await
        .expect("list cooldowns");
    assert!(
        !val_cooldowns
            .iter()
            .any(|c| c.scope == CooldownScope::Global),
        "ValidationRequired global cooldown must be cleared after passing live test"
    );
    assert!(
        val_cooldowns.iter().any(|c| {
            c.scope == CooldownScope::Model("claude-opus-4-6-thinking".to_owned())
                && c.reason == CooldownReason::UnentitledModel404
        }),
        "unrelated model cooldown must be preserved"
    );

    // 2. SubscriptionRequired: refresh_quota & refresh_models reject; passing test_account recovers.
    let acct_sub = harness
        .insert_account(&daemon, "acct-sub-rec", "Sub Seat", 1, "tok-sub")
        .await;
    daemon
        .state()
        .storage
        .set_account_auth_status(&acct_sub.id, AuthStatus::SubscriptionRequired, Some(now))
        .await
        .expect("set SubscriptionRequired");
    assert!(control.refresh_quota(Some(&acct_sub.id)).await.is_err());
    assert!(control.refresh_models(&acct_sub.id).await.is_err());
    let sub_test = control
        .test_account(
            &acct_sub.id,
            AccountTestRequest {
                model_id: None,
                prompt: "hello".to_owned(),
            },
        )
        .await
        .expect("test_account on SubscriptionRequired seat");
    assert!(sub_test.ok);
    assert_eq!(
        daemon
            .state()
            .storage
            .get_account(&acct_sub.id)
            .await
            .expect("get sub after")
            .expect("exists")
            .auth_status,
        AuthStatus::Authenticated
    );

    // 3. Disabled Unauthenticated account: refresh_quota rejects; passing test_account restores
    //    auth_status = Authenticated while keeping enabled = false and NOT activating sentinel
    //    when no enabled authenticated accounts exist.
    control
        .delete_account(&acct_val.id, true)
        .await
        .expect("delete acct_val");
    control
        .delete_account(&acct_sub.id, true)
        .await
        .expect("delete acct_sub");
    let acct_dis = harness
        .insert_account(&daemon, "acct-dis-unauth", "Disabled Seat", 2, "tok-dis")
        .await;
    control
        .update_account(
            &acct_dis.id,
            AccountPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable seat");
    daemon
        .state()
        .storage
        .set_account_auth_status(&acct_dis.id, AuthStatus::Unauthenticated, Some(now))
        .await
        .expect("set Unauthenticated");
    assert!(
        control.refresh_quota(Some(&acct_dis.id)).await.is_err(),
        "refresh_quota must still reject disabled seat"
    );
    let dis_test = control
        .test_account(
            &acct_dis.id,
            AccountTestRequest {
                model_id: None,
                prompt: "hello".to_owned(),
            },
        )
        .await
        .expect("test_account on disabled Unauthenticated seat");
    assert!(dis_test.ok);
    let dis_after = daemon
        .state()
        .storage
        .get_account(&acct_dis.id)
        .await
        .expect("get dis after")
        .expect("exists");
    assert_eq!(dis_after.auth_status, AuthStatus::Authenticated);
    assert!(!dis_after.enabled, "disabled flag must remain false");
    let sentinel_path = t3_profile_dir
        .join("antigravity-acp")
        .join("antigravity-oauth-token");
    assert!(
        !sentinel_path.exists(),
        "disabled-only authenticated seat must NOT write T3 drop-in sentinel"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn zero_byte_token_and_concurrent_logout_do_not_falsely_recover_and_recovery_dedupes_account_updated()
 {
    let harness = MockAgyHarness::new(json!({
        "version": "1.6.0",
        "require_auth_token": false,
        "default_turn": {
            "action": "success",
            "reply": "ok"
        }
    }));

    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let control = daemon.control_plane();
    control
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(harness.upstream_bin_path.clone())),
            ..Default::default()
        })
        .await
        .expect("configure agy binary");

    // 1. 0-byte token file flips to Unauthenticated on refresh_quota and cannot recover via
    //    manual refresh_quota, refresh_models, or test_account (even if mock-agy succeeded).
    let acct_empty = harness
        .insert_account(&daemon, "acct-zero-byte", "Zero Byte", 0, "tok-init")
        .await;
    let empty_tok_path = acct_empty
        .gemini_home
        .join("antigravity-acp")
        .join("antigravity-oauth-token");
    fs::write(&empty_tok_path, "").expect("truncate token to 0 bytes");

    assert!(
        control.refresh_quota(Some(&acct_empty.id)).await.is_err(),
        "0-byte token must fail refresh_quota"
    );
    assert_eq!(
        daemon
            .state()
            .storage
            .get_account(&acct_empty.id)
            .await
            .expect("get empty")
            .expect("exists")
            .auth_status,
        AuthStatus::Unauthenticated,
        "0-byte token must be treated as token_missing: true and mark Unauthenticated"
    );
    assert!(control.refresh_quota(Some(&acct_empty.id)).await.is_err());
    assert!(control.refresh_models(&acct_empty.id).await.is_err());

    let empty_test = control
        .test_account(
            &acct_empty.id,
            AccountTestRequest {
                model_id: None,
                prompt: "ping".to_owned(),
            },
        )
        .await
        .expect("test_account runs even with require_auth_token: false");
    assert!(empty_test.ok);
    assert_eq!(
        daemon
            .state()
            .storage
            .get_account(&acct_empty.id)
            .await
            .expect("get empty after test")
            .expect("exists")
            .auth_status,
        AuthStatus::Unauthenticated,
        "test_account must NOT flip Unauthenticated -> Authenticated when token file is 0-byte"
    );

    // 2. Deleted token file (simulating concurrent logout) must also prevent test_account from
    //    restoring Authenticated.
    fs::remove_file(&empty_tok_path).expect("remove token file");
    let deleted_test = control
        .test_account(
            &acct_empty.id,
            AccountTestRequest {
                model_id: None,
                prompt: "ping".to_owned(),
            },
        )
        .await
        .expect("test_account with missing token");
    assert!(deleted_test.ok);
    assert_eq!(
        daemon
            .state()
            .storage
            .get_account(&acct_empty.id)
            .await
            .expect("get deleted after test")
            .expect("exists")
            .auth_status,
        AuthStatus::Unauthenticated,
        "test_account must NOT flip Unauthenticated -> Authenticated when token file is missing"
    );

    // 3. Recovering an Unauthenticated account via refresh_quota with unchanged metadata emits
    //    exactly ONE UiEvent::AccountUpdated for that account.
    let acct_dedupe = harness
        .insert_account(&daemon, "acct-dedupe", "Dedupe Seat", 1, "tok-dedupe")
        .await;
    // Prime discovered metadata once so the recovery refresh has metadata_changed == false.
    control
        .refresh_quota(Some(&acct_dedupe.id))
        .await
        .expect("prime metadata");
    daemon
        .state()
        .storage
        .set_account_auth_status(
            &acct_dedupe.id,
            AuthStatus::Unauthenticated,
            Some(Utc::now()),
        )
        .await
        .expect("mark unauth for dedupe test");

    let mut events_rx = control.subscribe_events();
    control
        .refresh_quota(Some(&acct_dedupe.id))
        .await
        .expect("recover via refresh_quota");

    let mut account_updated_count = 0usize;
    while let Ok(ev) = events_rx.try_recv() {
        if let agy_proxy_core::UiEvent::AccountUpdated { account_id } = ev
            && account_id == acct_dedupe.id
        {
            account_updated_count += 1;
        }
    }
    assert_eq!(
        account_updated_count, 1,
        "expected exactly one UiEvent::AccountUpdated on Unauthenticated recovery with unchanged metadata"
    );

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn ensure_web_ui_dynamically_rebinds_live_daemon_between_loopback_and_all_interfaces() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("rebind-pool");
    fs::create_dir_all(&data_dir).expect("mkdir");

    let mut cfg = DaemonConfig::new(&data_dir);
    cfg.web_ui_port_override = Some(0);
    cfg.allow_web_ui_port_fallback = true;
    cfg.enable_web_ui = true;
    cfg.enable_quota_scheduler = false;
    cfg.t3_state_dir = Some(tmp.path().join("empty-t3-state"));
    cfg.user_gemini_dir = Some(tmp.path().join("empty-user-gemini"));

    let daemon = DaemonService::start(cfg).await.expect("start daemon");
    let initial_url = daemon.discovery().web_ui_url.clone();
    assert!(
        initial_url.starts_with("http://127.0.0.1:"),
        "default daemon should start on loopback: {initial_url}"
    );
    let initial_port: u16 = initial_url
        .rsplit_once(':')
        .expect("port")
        .1
        .parse()
        .expect("u16 port");

    let client = IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect ipc");

    // Rebind live daemon Web UI from 127.0.0.1 -> 0.0.0.0 via IPC without restarting daemon.
    let resp = client
        .request(IpcRequest::EnsureWebUi {
            bind_host: Some("0.0.0.0".to_owned()),
            port: None,
        })
        .await
        .expect("EnsureWebUi 0.0.0.0");
    let (rebound_url, bound_addrs) = match resp {
        IpcResponse::WebUiReady {
            web_ui_url,
            bound_addrs,
        } => (web_ui_url, bound_addrs),
        other => panic!("expected WebUiReady, got {other:?}"),
    };
    assert!(
        bound_addrs.iter().any(|addr| addr.starts_with("0.0.0.0:")),
        "expected 0.0.0.0 in bound_addrs, got {bound_addrs:?}"
    );
    assert!(
        rebound_url.ends_with(&format!(":{initial_port}")),
        "expected rebind to preserve port {initial_port}, got {rebound_url}"
    );

    // Discovery file `daemon.json` must reflect the updated Web UI URL.
    let persisted = agy_proxy_ipc::read_daemon_info(daemon.runtime_paths())
        .expect("read daemon.json")
        .expect("daemon.json present");
    assert_eq!(persisted.web_ui_url, rebound_url);
    assert_eq!(persisted.pid, daemon.discovery().pid);

    // Rebind back to strict loopback 127.0.0.1.
    let back = client
        .request(IpcRequest::EnsureWebUi {
            bind_host: Some("127.0.0.1".to_owned()),
            port: None,
        })
        .await
        .expect("EnsureWebUi 127.0.0.1");
    match back {
        IpcResponse::WebUiReady {
            web_ui_url,
            bound_addrs,
        } => {
            assert_eq!(web_ui_url, format!("http://127.0.0.1:{initial_port}"));
            assert_eq!(bound_addrs, vec![format!("127.0.0.1:{initial_port}")]);
        }
        other => panic!("expected WebUiReady, got {other:?}"),
    }

    drop(client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn ensure_web_ui_rolls_back_on_bind_failure_and_rejects_when_disabled() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    // 1. When `enable_web_ui == false`, EnsureWebUi returns InvalidRequest.
    let tmp = TempDir::new().expect("tempdir");
    let disabled_dir = tmp.path().join("disabled-ui");
    fs::create_dir_all(&disabled_dir).expect("mkdir");
    let mut disabled_cfg = DaemonConfig::new(&disabled_dir);
    disabled_cfg.enable_web_ui = false;
    disabled_cfg.enable_quota_scheduler = false;
    disabled_cfg.t3_state_dir = Some(tmp.path().join("empty-t3-1"));
    disabled_cfg.user_gemini_dir = Some(tmp.path().join("empty-gem-1"));
    let disabled_daemon = DaemonService::start(disabled_cfg)
        .await
        .expect("start disabled daemon");
    let disabled_client = IpcClient::connect(
        disabled_daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::Cli),
    )
    .await
    .expect("connect disabled ipc");
    let disabled_resp = disabled_client
        .request(IpcRequest::EnsureWebUi {
            bind_host: Some("0.0.0.0".to_owned()),
            port: None,
        })
        .await
        .expect("EnsureWebUi disabled");
    assert!(matches!(
        disabled_resp,
        IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            ..
        }
    ));
    drop(disabled_client);
    disabled_daemon
        .shutdown_and_wait()
        .await
        .expect("shutdown disabled daemon");

    // 2. When rebinding to an occupied explicit port fails, the previous listener is restored
    //    and continues serving authenticated HTTP traffic.
    let rollback_dir = tmp.path().join("rollback-ui");
    fs::create_dir_all(&rollback_dir).expect("mkdir");
    let mut cfg = DaemonConfig::new(&rollback_dir);
    cfg.web_ui_port_override = Some(0);
    cfg.allow_web_ui_port_fallback = true;
    cfg.enable_web_ui = true;
    cfg.enable_quota_scheduler = false;
    cfg.t3_state_dir = Some(tmp.path().join("empty-t3-2"));
    cfg.user_gemini_dir = Some(tmp.path().join("empty-gem-2"));

    let daemon = DaemonService::start(cfg).await.expect("start daemon");
    let initial_url = daemon.discovery().web_ui_url.clone();
    let token = daemon.discovery().auth_token.clone();

    let occupied = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind occupied port");
    let occupied_port = occupied.local_addr().expect("local_addr").port();

    let client = IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect ipc");

    let fail_resp = client
        .request(IpcRequest::EnsureWebUi {
            bind_host: Some("127.0.0.1".to_owned()),
            port: Some(occupied_port),
        })
        .await
        .expect("EnsureWebUi occupied port");
    assert!(
        matches!(fail_resp, IpcResponse::Error { .. }),
        "expected Error on occupied port, got {fail_resp:?}"
    );
    drop(occupied);

    // Verify the restored listener still serves 200 OK on `/api/overview`.
    let persisted = agy_proxy_ipc::read_daemon_info(daemon.runtime_paths())
        .expect("read daemon.json")
        .expect("daemon.json present");
    assert_eq!(persisted.web_ui_url, initial_url);
    let host_port = persisted
        .web_ui_url
        .strip_prefix("http://")
        .expect("http prefix");
    let mut stream = TcpStream::connect(host_port)
        .await
        .expect("connect restored web ui");
    let raw_req = format!(
        "GET /api/overview HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(raw_req.as_bytes())
        .await
        .expect("write req");
    let mut resp_buf = String::new();
    stream
        .read_to_string(&mut resp_buf)
        .await
        .expect("read resp");
    assert!(
        resp_buf.starts_with("HTTP/1.1 200 OK"),
        "expected restored Web UI to return 200 OK, got: {resp_buf}"
    );

    drop(client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

fn test_encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn spawn_mock_http_connect_proxy(
    expected_credentials: Option<(&str, &str)>,
) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::net::TcpListener;

    let expected_basic_b64 = expected_credentials
        .map(|(user, pass)| test_encode_base64(format!("{user}:{pass}").as_bytes()));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock HTTP proxy");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let expected_basic_b64 = expected_basic_b64.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut headers = Vec::new();
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            headers.push(line);
                        }
                    }
                }
                let authorized = match expected_basic_b64.as_deref() {
                    None => true,
                    Some(expected) => {
                        let expected_header = format!("proxy-authorization: basic {expected}");
                        headers
                            .iter()
                            .any(|h| h.trim().eq_ignore_ascii_case(&expected_header))
                    }
                };
                let mut stream = reader.into_inner();
                let resp = if authorized {
                    b"HTTP/1.1 200 Connection Established\r\n\r\n".as_slice()
                } else {
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".as_slice()
                };
                let _ = stream.write_all(resp).await;
                let _ = stream.flush().await;
            });
        }
    });
    (port, handle)
}

async fn spawn_mock_socks5_proxy(
    expected_user: &'static str,
    expected_pass: &'static str,
) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock SOCKS5 proxy");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).await.is_err() || head[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(head[1])];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = stream.write_all(&[0x05, 0xFF]).await;
                    return;
                }
                if stream.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }

                let mut ver_ulen = [0u8; 2];
                if stream.read_exact(&mut ver_ulen).await.is_err() || ver_ulen[0] != 0x01 {
                    return;
                }
                let mut user = vec![0u8; usize::from(ver_ulen[1])];
                if stream.read_exact(&mut user).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if stream.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut pass = vec![0u8; usize::from(plen[0])];
                if stream.read_exact(&mut pass).await.is_err() {
                    return;
                }
                if user != expected_user.as_bytes() || pass != expected_pass.as_bytes() {
                    let _ = stream.write_all(&[0x01, 0x01]).await;
                    return;
                }
                if stream.write_all(&[0x01, 0x00]).await.is_err() {
                    return;
                }

                let mut req_head = [0u8; 4];
                if stream.read_exact(&mut req_head).await.is_err() {
                    return;
                }
                if req_head[3] == 0x03 {
                    let mut dlen = [0u8; 1];
                    if stream.read_exact(&mut dlen).await.is_err() {
                        return;
                    }
                    let mut rest = vec![0u8; usize::from(dlen[0]) + 2];
                    if stream.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                }
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                    .await;
                let _ = stream.flush().await;
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn proxy_runtime_config_ipc_enforces_acp_proxy_role_and_redacts_public_surfaces() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.24" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let secret_pw = "super-secret-proxy-password-999";
    let cli_client =
        IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect CLI client");
    let usage_client = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::UsageProbe),
    )
    .await
    .expect("connect UsageProbe client");
    let acp_client = IpcClient::connect(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy client");

    // Save authenticated proxy settings via CLI IPC.
    let updated = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                proxy: Some(ProxySettingsPatch {
                    enabled: Some(true),
                    url: Some(Some("socks5h://127.0.0.1:1080".to_owned())),
                    username: Some(Some("alice".to_owned())),
                    password: Some(Some(secret_pw.to_owned())),
                    no_proxy: Some(vec![".internal.corp".to_owned()]),
                    ca_cert_path: None,
                }),
                ..Default::default()
            },
        })
        .await
        .expect("update proxy settings");
    match &updated {
        IpcResponse::Settings(settings) => {
            assert!(settings.proxy.enabled);
            assert_eq!(
                settings.proxy.url.as_deref(),
                Some("socks5://127.0.0.1:1080")
            );
            assert_eq!(settings.proxy.username.as_deref(), Some("alice"));
            assert!(settings.proxy.has_password);
            assert_eq!(settings.proxy.no_proxy, vec![".internal.corp"]);
        }
        other => panic!("expected Settings, got {other:?}"),
    }
    let updated_json = serde_json::to_string(&updated).expect("serialize settings");
    assert!(!updated_json.contains(secret_pw));

    // Overview also exposes redacted ProxySettings without secrets.
    let overview_resp = cli_client
        .request(IpcRequest::Overview)
        .await
        .expect("overview rpc");
    match &overview_resp {
        IpcResponse::Overview(overview) => {
            assert!(overview.proxy.enabled);
            assert_eq!(
                overview.proxy.url.as_deref(),
                Some("socks5://127.0.0.1:1080")
            );
            assert!(overview.proxy.has_password);
        }
        other => panic!("expected Overview, got {other:?}"),
    }
    let overview_json = serde_json::to_string(&overview_resp).expect("serialize overview");
    assert!(!overview_json.contains(secret_pw));

    // GetRuntimeProxyConfig succeeds ONLY for AcpProxy.
    let acp_resp = acp_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("acp GetRuntimeProxyConfig");
    match acp_resp {
        IpcResponse::RuntimeProxyConfig(cfg) => {
            assert!(cfg.enabled);
            assert_eq!(cfg.url.as_deref(), Some("socks5://127.0.0.1:1080"));
            assert_eq!(cfg.username.as_deref(), Some("alice"));
            assert_eq!(cfg.password.as_deref(), Some(secret_pw));
            assert_eq!(cfg.no_proxy, vec![".internal.corp"]);
        }
        other => panic!("expected RuntimeProxyConfig for AcpProxy, got {other:?}"),
    }

    // Cli role MUST receive IpcErrorCode::Forbidden.
    let cli_resp = cli_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("cli GetRuntimeProxyConfig");
    assert!(
        matches!(
            cli_resp,
            IpcResponse::Error {
                code: IpcErrorCode::Forbidden,
                ..
            }
        ),
        "expected Forbidden for Cli role, got {cli_resp:?}"
    );

    // UsageProbe role MUST ALSO receive IpcErrorCode::Forbidden.
    let usage_resp = usage_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("usage GetRuntimeProxyConfig");
    assert!(
        matches!(
            usage_resp,
            IpcResponse::Error {
                code: IpcErrorCode::Forbidden,
                ..
            }
        ),
        "expected Forbidden for UsageProbe role, got {usage_resp:?}"
    );

    drop(acp_client);
    drop(cli_client);
    drop(usage_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn proxy_settings_update_pushes_recycle_upstreams_only_to_acp_proxy_and_validates_ca_cert() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.24" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let (acp_client, mut acp_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect duplex AcpProxy");
    let (cli_client, mut cli_rx) =
        IpcClient::connect_duplex(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect duplex Cli");
    let (_usage_client, mut usage_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::UsageProbe),
    )
    .await
    .expect("connect duplex UsageProbe");

    // 1. Pre-validation rejects invalid/non-PEM CA cert when enabling proxy without persisting.
    let bad_ca = harness.data_dir.join("not-a-cert.txt");
    fs::write(&bad_ca, b"definitely-not-a-pem-cert").expect("write bad ca");
    let invalid_ca_resp = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                proxy: Some(ProxySettingsPatch {
                    enabled: Some(true),
                    url: Some(Some("http://127.0.0.1:8888".to_owned())),
                    ca_cert_path: Some(Some(bad_ca.clone())),
                    ..Default::default()
                }),
                ..Default::default()
            },
        })
        .await
        .expect("update with invalid CA");
    assert!(
        matches!(
            invalid_ca_resp,
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            }
        ),
        "expected InvalidRequest for invalid CA cert, got {invalid_ca_resp:?}"
    );
    let after_failed = daemon
        .control_plane()
        .get_settings()
        .await
        .expect("get settings after rejected CA");
    assert!(!after_failed.proxy.enabled);
    assert!(after_failed.proxy.url.is_none());

    // 1b. Staging a broken CA cert while `enabled: false` and then enabling with
    // `{ enabled: Some(true), ca_cert_path: None }` still rejects pre-persist via the merged CA check.
    let stage_bad_ca_resp = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                proxy: Some(ProxySettingsPatch {
                    enabled: Some(false),
                    url: Some(Some("http://127.0.0.1:8888".to_owned())),
                    ca_cert_path: Some(Some(bad_ca.clone())),
                    ..Default::default()
                }),
                ..Default::default()
            },
        })
        .await
        .expect("stage broken CA while disabled");
    let expected_bad_ca = dunce::canonicalize(&bad_ca).unwrap_or_else(|_| bad_ca.clone());
    match stage_bad_ca_resp {
        IpcResponse::Settings(settings) => {
            assert!(!settings.proxy.enabled);
            assert_eq!(
                settings.proxy.ca_cert_path.as_deref(),
                Some(expected_bad_ca.as_path())
            );
        }
        other => panic!("expected Settings when staging disabled proxy, got {other:?}"),
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), acp_rx.recv())
            .await
            .expect("acp stage recv")
            .expect("acp stage push"),
        IpcPushEvent::CatalogOrSettingsUpdated
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), cli_rx.recv())
            .await
            .expect("cli stage recv")
            .expect("cli stage push"),
        IpcPushEvent::CatalogOrSettingsUpdated
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), usage_rx.recv())
            .await
            .expect("usage stage recv")
            .expect("usage stage push"),
        IpcPushEvent::CatalogOrSettingsUpdated
    );

    let enable_staged_bad_ca_resp = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                proxy: Some(ProxySettingsPatch {
                    enabled: Some(true),
                    ca_cert_path: None,
                    ..Default::default()
                }),
                ..Default::default()
            },
        })
        .await
        .expect("enable proxy with staged broken CA");
    assert!(
        matches!(
            enable_staged_bad_ca_resp,
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            }
        ),
        "expected InvalidRequest when enabling with staged broken CA cert, got {enable_staged_bad_ca_resp:?}"
    );
    let after_staged_reject = daemon
        .control_plane()
        .get_settings()
        .await
        .expect("get settings after staged CA reject");
    assert!(!after_staged_reject.proxy.enabled);
    assert_eq!(
        after_staged_reject.proxy.ca_cert_path.as_deref(),
        Some(expected_bad_ca.as_path())
    );

    // 2. Non-proxy setting update pushes CatalogOrSettingsUpdated but NEVER RecycleUpstreams.
    let non_proxy_resp = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                hot_tier_size: Some(5),
                ..Default::default()
            },
        })
        .await
        .expect("non-proxy update");
    assert!(matches!(non_proxy_resp, IpcResponse::Settings(_)));

    let acp_ev = tokio::time::timeout(Duration::from_secs(2), acp_rx.recv())
        .await
        .expect("acp recv")
        .expect("acp push");
    assert_eq!(acp_ev, IpcPushEvent::CatalogOrSettingsUpdated);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), acp_rx.recv())
            .await
            .is_err(),
        "non-proxy update must not emit RecycleUpstreams"
    );

    let cli_ev = tokio::time::timeout(Duration::from_secs(2), cli_rx.recv())
        .await
        .expect("cli recv")
        .expect("cli push");
    assert_eq!(cli_ev, IpcPushEvent::CatalogOrSettingsUpdated);
    let usage_ev = tokio::time::timeout(Duration::from_secs(2), usage_rx.recv())
        .await
        .expect("usage recv")
        .expect("usage push");
    assert_eq!(usage_ev, IpcPushEvent::CatalogOrSettingsUpdated);

    // 3. Valid proxy setting change emits RecycleUpstreams ONLY to AcpProxy.
    let valid_ca = harness.data_dir.join("corp-ca.pem");
    fs::write(
        &valid_ca,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("write valid ca");
    let proxy_resp = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                proxy: Some(ProxySettingsPatch {
                    enabled: Some(true),
                    url: Some(Some("http://127.0.0.1:8888".to_owned())),
                    ca_cert_path: Some(Some(valid_ca)),
                    ..Default::default()
                }),
                ..Default::default()
            },
        })
        .await
        .expect("valid proxy update");
    assert!(matches!(proxy_resp, IpcResponse::Settings(_)));

    let expected_fp = match acp_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("get runtime proxy")
    {
        IpcResponse::RuntimeProxyConfig(cfg) => cfg.fingerprint(),
        other => panic!("expected RuntimeProxyConfig, got {other:?}"),
    };

    let mut acp_events = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), acp_rx.recv())
            .await
            .expect("acp event")
            .expect("acp stream open");
        acp_events.push(ev);
    }
    assert!(acp_events.contains(&IpcPushEvent::CatalogOrSettingsUpdated));
    assert!(acp_events.contains(&IpcPushEvent::RecycleUpstreams {
        reason: "proxy_settings_changed".to_owned(),
        proxy_fingerprint: expected_fp,
    }));

    // Cli and UsageProbe receive CatalogOrSettingsUpdated ONLY (no RecycleUpstreams).
    let cli_ev2 = tokio::time::timeout(Duration::from_secs(2), cli_rx.recv())
        .await
        .expect("cli recv 2")
        .expect("cli push 2");
    assert_eq!(cli_ev2, IpcPushEvent::CatalogOrSettingsUpdated);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cli_rx.recv())
            .await
            .is_err(),
        "Cli client must not receive RecycleUpstreams"
    );

    let usage_ev2 = tokio::time::timeout(Duration::from_secs(2), usage_rx.recv())
        .await
        .expect("usage recv 2")
        .expect("usage push 2");
    assert_eq!(usage_ev2, IpcPushEvent::CatalogOrSettingsUpdated);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), usage_rx.recv())
            .await
            .is_err(),
        "UsageProbe client must not receive RecycleUpstreams"
    );

    drop(acp_client);
    drop(cli_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn test_proxy_enforces_anti_exfiltration_saved_password_and_concurrency_cap() {
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let harness = MockAgyHarness::new(json!({ "version": "1.5.24" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let (http_port, http_task) = spawn_mock_http_connect_proxy(Some(("alice", "s3cr3t-pw"))).await;
    let (socks_port, socks_task) = spawn_mock_socks5_proxy("socksuser", "sockspass").await;
    let saved_url = format!("http://127.0.0.1:{http_port}");

    let cp = daemon.control_plane();
    cp.update_settings(DaemonSettingsPatch {
        proxy: Some(ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some(saved_url.clone())),
            username: Some(Some("alice".to_owned())),
            password: Some(Some("s3cr3t-pw".to_owned())),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("save authenticated proxy");

    // 1. Saved-password test succeeds (both with omitted URL/user and explicit matching URL/user).
    let ok_omitted = cp
        .test_proxy(ProxyTestRequest {
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect("test saved proxy omitted");
    assert!(ok_omitted.ok, "expected ok: {ok_omitted:?}");
    assert_eq!(ok_omitted.scheme, Some(ProxyScheme::Http));
    assert_eq!(ok_omitted.stage, "ok");

    let ok_explicit = cp
        .test_proxy(ProxyTestRequest {
            url: Some(saved_url.clone()),
            username: Some("alice".to_owned()),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect("test saved proxy matching");
    assert!(ok_explicit.ok, "expected ok: {ok_explicit:?}");

    // 2. Draft SOCKS5 proxy with explicit credentials succeeds via IPC TestProxy.
    let cli_client =
        IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect CLI");
    let socks_resp = cli_client
        .request(IpcRequest::TestProxy {
            request: ProxyTestRequest {
                url: Some(format!("socks5://127.0.0.1:{socks_port}")),
                username: Some("socksuser".to_owned()),
                password: Some("sockspass".to_owned()),
                use_saved_password: false,
                ca_cert_path: None,
            },
        })
        .await
        .expect("IPC TestProxy socks5");
    match socks_resp {
        IpcResponse::ProxyTest(res) => {
            assert!(res.ok, "expected SOCKS5 test ok, got {res:?}");
            assert_eq!(res.scheme, Some(ProxyScheme::Socks5));
            assert_eq!(res.stage, "ok");
        }
        other => panic!("expected ProxyTest, got {other:?}"),
    }

    // 3. Anti-exfiltration rejections when `use_saved_password: true`:
    // 3a. Different draft URL.
    let err_diff_url = cp
        .test_proxy(ProxyTestRequest {
            url: Some(format!("http://127.0.0.1:{socks_port}")),
            username: Some("alice".to_owned()),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect_err("must reject saved password with different URL");
    assert!(matches!(err_diff_url, ControlError::InvalidInput(_)));

    // 3b. Different explicit username.
    let err_diff_user = cp
        .test_proxy(ProxyTestRequest {
            url: Some(saved_url.clone()),
            username: Some("otheruser".to_owned()),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect_err("must reject saved password with different username");
    assert!(matches!(err_diff_user, ControlError::InvalidInput(_)));

    // 3c. Inline `otheruser@savedhost` with `use_saved_password: true`.
    let err_inline_user = cp
        .test_proxy(ProxyTestRequest {
            url: Some(format!("http://otheruser@127.0.0.1:{http_port}")),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect_err("must reject saved password with different inline username");
    assert!(matches!(err_inline_user, ControlError::InvalidInput(_)));

    // 3d. `use_saved_password: true` combined with explicit or inline password.
    let err_with_pw = cp
        .test_proxy(ProxyTestRequest {
            url: Some(saved_url),
            username: Some("alice".to_owned()),
            password: Some("explicit-pw".to_owned()),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect_err("must reject use_saved_password with explicit password");
    assert!(matches!(err_with_pw, ControlError::InvalidInput(_)));

    let err_with_inline_pw = cp
        .test_proxy(ProxyTestRequest {
            url: Some(format!("http://alice:inline-pw@127.0.0.1:{http_port}")),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect_err("must reject use_saved_password with inline password");
    assert!(matches!(err_with_inline_pw, ControlError::InvalidInput(_)));

    // 4. Concurrency semaphore (2 permits): 3rd concurrent test fails with Conflict within ~500ms.
    let stall_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling listener");
    let stall_port = stall_listener.local_addr().expect("stall addr").port();
    let release = Arc::new(Notify::new());
    let release_srv = Arc::clone(&release);
    let accepted_tx = Arc::new(tokio::sync::Semaphore::new(0));
    let accepted_srv = Arc::clone(&accepted_tx);
    let stall_task = tokio::spawn(async move {
        let mut conns = Vec::new();
        for _ in 0..2 {
            if let Ok((stream, _)) = stall_listener.accept().await {
                conns.push(stream);
                accepted_srv.add_permits(1);
            }
        }
        release_srv.notified().await;
        drop(conns);
    });

    let stall_req = ProxyTestRequest {
        url: Some(format!("http://127.0.0.1:{stall_port}")),
        use_saved_password: false,
        ..Default::default()
    };
    let cp1 = Arc::clone(&cp);
    let req1 = stall_req.clone();
    let t1 = tokio::spawn(async move { cp1.test_proxy(req1).await });
    let cp2 = Arc::clone(&cp);
    let req2 = stall_req.clone();
    let t2 = tokio::spawn(async move { cp2.test_proxy(req2).await });

    // Wait until both stalling connections are accepted and holding both semaphore permits.
    tokio::time::timeout(Duration::from_secs(3), accepted_tx.acquire_many(2))
        .await
        .expect("two stalling connections accepted")
        .expect("semaphore open")
        .forget();

    let third_err = cp
        .test_proxy(stall_req)
        .await
        .expect_err("3rd concurrent proxy test must fail with Conflict");
    assert!(
        matches!(third_err, ControlError::Conflict(_)),
        "expected Conflict for 3rd concurrent test, got {third_err:?}"
    );

    release.notify_waiters();
    let _ = t1.await;
    let _ = t2.await;
    stall_task.abort();
    http_task.abort();
    socks_task.abort();
    drop(cli_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn doctor_proxy_config_reports_disabled_reachable_unreachable_ca_fail_legacy_socks5_and_no_password_leak()
 {
    use tokio::net::TcpListener;

    let harness = MockAgyHarness::new(json!({ "version": "1.5.24" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let cp = daemon.control_plane();

    let find_proxy_check = |report: &agy_proxy_core::DoctorReport| {
        report
            .checks
            .iter()
            .find(|c| c.name == "proxy_config")
            .cloned()
            .expect("proxy_config doctor check must exist")
    };

    // 1. Disabled proxy -> Pass.
    let disabled_report = cp.doctor(false).await.expect("doctor disabled");
    let disabled_check = find_proxy_check(&disabled_report);
    assert_eq!(disabled_check.status, DoctorCheckStatus::Pass);
    assert!(disabled_check.message.contains("disabled"));

    // 2. Enabled reachable authenticated proxy -> Pass and zero password leak.
    let doctor_pw = ["doc", "pw", "777"].join("-");
    let (http_port, http_task) =
        spawn_mock_http_connect_proxy(Some(("docuser", doctor_pw.as_str()))).await;
    let ca_path = harness.data_dir.join("doctor-ca.pem");
    fs::write(
        &ca_path,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("write doctor ca");

    cp.update_settings(DaemonSettingsPatch {
        proxy: Some(ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some(format!("http://127.0.0.1:{http_port}"))),
            username: Some(Some("docuser".to_owned())),
            password: Some(Some(doctor_pw.clone())),
            ca_cert_path: Some(Some(ca_path.clone())),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("enable reachable proxy");

    let reachable_report = cp.doctor(false).await.expect("doctor reachable");
    let reachable_check = find_proxy_check(&reachable_report);
    assert_eq!(
        reachable_check.status,
        DoctorCheckStatus::Pass,
        "expected Pass for reachable proxy, got: {}",
        reachable_check.message
    );
    assert!(reachable_check.message.contains("Proxy reachable:"));
    let reachable_json = serde_json::to_string(&reachable_report).expect("serialize doctor");
    assert!(!reachable_json.contains(&doctor_pw));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let db_path = harness.data_dir.join("proxy.db");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644))
            .expect("chmod proxy.db 0644");

        let perm_warn_report = cp.doctor(false).await.expect("doctor permissive db");
        let perm_warn_check = find_proxy_check(&perm_warn_report);
        assert_eq!(
            perm_warn_check.status,
            DoctorCheckStatus::Warn,
            "expected Warn for 0644 proxy.db with saved password, got: {}",
            perm_warn_check.message
        );
        assert!(!perm_warn_check.repaired);

        let perm_fix_report = cp.doctor(true).await.expect("doctor repair db perms");
        let perm_fix_check = find_proxy_check(&perm_fix_report);
        assert_eq!(
            perm_fix_check.status,
            DoctorCheckStatus::Pass,
            "expected Pass after repairing proxy.db permissions, got: {}",
            perm_fix_check.message
        );
        assert!(
            perm_fix_check.repaired,
            "expected repaired == true after tightening proxy.db permissions"
        );
        let repaired_mode = fs::metadata(&db_path)
            .expect("stat repaired proxy.db")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(repaired_mode, 0o600);
    }

    // 3. Corrupted/missing CA cert on disk -> Fail (still zero password leak).
    fs::write(&ca_path, b"not-a-valid-pem").expect("corrupt ca file");
    let ca_fail_report = cp.doctor(false).await.expect("doctor ca fail");
    let ca_fail_check = find_proxy_check(&ca_fail_report);
    assert_eq!(ca_fail_check.status, DoctorCheckStatus::Fail);
    assert!(ca_fail_check.message.contains("CA certificate"));
    assert!(!ca_fail_check.message.contains(&doctor_pw));

    // Restore valid CA, then point at an unreachable closed port -> Warn.
    fs::write(
        &ca_path,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("restore doctor ca");
    let dead_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let dead_port = dead_listener.local_addr().expect("dead addr").port();
    drop(dead_listener);

    cp.update_settings(DaemonSettingsPatch {
        proxy: Some(ProxySettingsPatch {
            url: Some(Some(format!("http://127.0.0.1:{dead_port}"))),
            username: Some(Some("docuser".to_owned())),
            password: Some(Some(doctor_pw.clone())),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("point at unreachable proxy");

    let unreachable_report = cp.doctor(false).await.expect("doctor unreachable");
    let unreachable_check = find_proxy_check(&unreachable_report);
    assert_eq!(unreachable_check.status, DoctorCheckStatus::Warn);
    assert!(unreachable_check.message.contains("unreachable"));
    assert!(!unreachable_check.message.contains(&doctor_pw));

    // 4. Legacy agy (< 1.5.16) + reachable SOCKS5 proxy -> Warn mentioning 1.5.16 / python-socks.
    let (socks_port, socks_task) = spawn_mock_socks5_proxy("suser", "spass").await;
    harness.write_scenario(json!({ "version": "1.5.15" }));
    cp.update_settings(DaemonSettingsPatch {
        proxy: Some(ProxySettingsPatch {
            url: Some(Some(format!("socks5://127.0.0.1:{socks_port}"))),
            username: Some(Some("suser".to_owned())),
            password: Some(Some("spass".to_owned())),
            ca_cert_path: Some(None),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("configure socks5 proxy");

    let legacy_report = cp.doctor(false).await.expect("doctor legacy socks5");
    let legacy_check = find_proxy_check(&legacy_report);
    assert_eq!(legacy_check.status, DoctorCheckStatus::Warn);
    assert!(
        legacy_check.message.contains("1.5.16") && legacy_check.message.contains("python-socks"),
        "expected legacy SOCKS5 warning, got: {}",
        legacy_check.message
    );
    assert!(!legacy_check.message.contains("spass"));

    http_task.abort();
    socks_task.abort();
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn daemon_spawns_inject_active_proxy_env_in_refresh_models_test_account_and_usage_probes() {
    let trace_tmp = TempDir::new().expect("trace temp dir");
    let trace_path = trace_tmp.path().join("mock-agy-trace.ndjson");

    let harness = MockAgyHarness::new(json!({
        "version": "1.5.24",
        "trace_file": trace_path.to_string_lossy().to_string(),
        "default_turn": {
            "action": "success",
            "reply": "proxy trace reply ok"
        }
    }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let acct = harness
        .insert_account(&daemon, "acct-proxy-trace", "Proxy Trace", 0, "tok-trace")
        .await;

    let ca_path = harness.data_dir.join("trace-ca.pem");
    fs::write(
        &ca_path,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("write trace ca");

    let cp = daemon.control_plane();
    cp.update_settings(DaemonSettingsPatch {
        proxy: Some(ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some("socks5://127.0.0.1:1080".to_owned())),
            username: Some(Some("traceuser".to_owned())),
            password: Some(Some("tracepass".to_owned())),
            no_proxy: Some(vec![".corp.internal".to_owned()]),
            ca_cert_path: Some(Some(ca_path.clone())),
        }),
        ..Default::default()
    })
    .await
    .expect("enable proxy for trace test");

    // 1. refresh_models spawns `agy acp`.
    cp.refresh_models(&acct.id)
        .await
        .expect("refresh_models with proxy");

    // 2. test_account spawns `agy acp`.
    let test_res = cp
        .test_account(
            &acct.id,
            AccountTestRequest {
                model_id: None,
                prompt: "hello through proxy".to_owned(),
            },
        )
        .await
        .expect("test_account with proxy");
    assert!(test_res.ok, "expected test_account ok: {test_res:?}");

    // 3. refresh_quota spawns `agy usage --json`.
    cp.refresh_quota(Some(&acct.id))
        .await
        .expect("refresh_quota with proxy");

    let trace_raw = fs::read_to_string(&trace_path).expect("read mock-agy trace file");
    let spawns: Vec<serde_json::Value> = trace_raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("parse trace json"))
        .filter(|val| val.get("event").and_then(|v| v.as_str()) == Some("spawn"))
        .collect();

    let expected_url = "socks5://traceuser:tracepass@127.0.0.1:1080";
    let expected_no_proxy = "localhost,127.0.0.1,::1,.corp.internal";

    let acp_spawns: Vec<&serde_json::Value> = spawns
        .iter()
        .filter(|e| e.get("mode").and_then(|v| v.as_str()) == Some("acp"))
        .collect();
    assert!(
        acp_spawns.len() >= 2,
        "expected at least 2 acp spawns (refresh_models + test_account), found {}",
        acp_spawns.len()
    );

    let usage_spawns: Vec<&serde_json::Value> = spawns
        .iter()
        .filter(|e| e.get("mode").and_then(|v| v.as_str()) == Some("usage"))
        .collect();
    assert!(
        !usage_spawns.is_empty(),
        "expected at least 1 usage spawn from refresh_quota"
    );

    for spawn in acp_spawns.iter().chain(usage_spawns.iter()) {
        let proxy_env = spawn
            .get("proxy_env")
            .expect("mock-agy spawn must include proxy_env");
        assert_eq!(
            proxy_env.get("HTTP_PROXY").and_then(|v| v.as_str()),
            Some(expected_url),
            "HTTP_PROXY mismatch in spawn: {spawn}"
        );
        assert_eq!(
            proxy_env.get("HTTPS_PROXY").and_then(|v| v.as_str()),
            Some(expected_url),
            "HTTPS_PROXY mismatch in spawn: {spawn}"
        );
        assert_eq!(
            proxy_env.get("ALL_PROXY").and_then(|v| v.as_str()),
            Some(expected_url),
            "ALL_PROXY mismatch in spawn: {spawn}"
        );
        assert_eq!(
            proxy_env.get("NO_PROXY").and_then(|v| v.as_str()),
            Some(expected_no_proxy),
            "NO_PROXY mismatch in spawn: {spawn}"
        );
        assert!(
            proxy_env
                .get("AGY_CA_CERT")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.ends_with("trace-ca.pem")),
            "AGY_CA_CERT mismatch in spawn: {spawn}"
        );
        #[cfg(not(windows))]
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
    }

    // Offline `--version` probe must NEVER receive proxy credentials.
    let version_spawns: Vec<&serde_json::Value> = spawns
        .iter()
        .filter(|e| e.get("mode").and_then(|v| v.as_str()) == Some("version"))
        .collect();
    assert!(
        !version_spawns.is_empty(),
        "expected at least 1 version probe spawn"
    );
    for vspawn in version_spawns {
        let proxy_env = vspawn.get("proxy_env").expect("proxy_env present");
        assert!(
            proxy_env.get("HTTP_PROXY").is_none_or(|v| v.is_null())
                || !proxy_env["HTTP_PROXY"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("tracepass"),
            "--version probe must never receive proxy credentials: {vspawn}"
        );
    }

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn tampered_proxy_url_fails_closed_for_runtime_but_allows_draft_test_and_settings_recovery() {
    let harness = MockAgyHarness::new(json!({ "version": "1.5.24" }));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let cp = daemon.control_plane();

    let (http_port, http_task) = spawn_mock_http_connect_proxy(None).await;
    let valid_url = format!("http://127.0.0.1:{http_port}");

    let (acp_client, mut acp_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect AcpProxy client");

    // Manually tamper SQLite to simulate a corrupted active proxy_url.
    daemon
        .state()
        .storage
        .set_setting_json("proxy_enabled", json!(true))
        .await
        .expect("tamper proxy_enabled");
    daemon
        .state()
        .storage
        .set_setting_json("proxy_url", json!("socks4://127.0.0.1:1080"))
        .await
        .expect("tamper proxy_url");

    // (a) GetRuntimeProxyConfig (even from AcpProxy) still fails closed with InvalidRequest.
    let runtime_resp = acp_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("IPC GetRuntimeProxyConfig");
    assert!(
        matches!(
            runtime_resp,
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            }
        ),
        "expected InvalidRequest for tampered active proxy_url, got {runtime_resp:?}"
    );

    // (b) test_proxy with a valid local draft URL and use_saved_password: false succeeds,
    //     while use_saved_password: true or empty draft still fails closed.
    let draft_ok = cp
        .test_proxy(ProxyTestRequest {
            url: Some(valid_url.clone()),
            use_saved_password: false,
            ..Default::default()
        })
        .await
        .expect("draft proxy test should succeed despite tampered saved URL");
    assert!(draft_ok.ok, "expected ok: {draft_ok:?}");
    assert_eq!(draft_ok.scheme, Some(ProxyScheme::Http));

    let saved_pw_err = cp
        .test_proxy(ProxyTestRequest {
            url: Some(valid_url.clone()),
            use_saved_password: true,
            ..Default::default()
        })
        .await
        .expect_err("use_saved_password: true must fail closed when saved proxy_url is tampered");
    assert!(
        matches!(saved_pw_err, ControlError::InvalidInput(_)),
        "expected InvalidInput, got {saved_pw_err:?}"
    );

    let empty_draft_err = cp
        .test_proxy(ProxyTestRequest {
            url: None,
            use_saved_password: false,
            ..Default::default()
        })
        .await
        .expect_err("empty draft test_proxy must fail closed when saved proxy_url is tampered");
    assert!(
        matches!(empty_draft_err, ControlError::InvalidInput(_)),
        "expected InvalidInput, got {empty_draft_err:?}"
    );

    // (c1) An unrelated web_ui_port-only patch is rejected cleanly pre-commit by storage
    //      validation without mutating web_ui_port or emitting push events.
    let original_port = cp
        .get_settings()
        .await
        .expect("get original settings")
        .web_ui_port;
    let candidate_port = if original_port == 19876 { 19877 } else { 19876 };
    let cli_client =
        IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect CLI client");
    let unrelated_resp = cli_client
        .request(IpcRequest::UpdateSettings {
            patch: DaemonSettingsPatch {
                web_ui_port: Some(candidate_port),
                ..Default::default()
            },
        })
        .await
        .expect("IPC UpdateSettings web_ui_port");
    assert!(
        matches!(
            unrelated_resp,
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            }
        ),
        "expected InvalidRequest pre-commit rejection for unrelated patch while proxy_url is tampered, got {unrelated_resp:?}"
    );
    assert_eq!(
        cp.get_settings()
            .await
            .expect("get settings after rejected unrelated patch")
            .web_ui_port,
        original_port,
        "rejected unrelated patch must not mutate web_ui_port"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), acp_rx.recv())
            .await
            .is_err(),
        "rejected unrelated patch must not emit push events"
    );
    drop(cli_client);

    // (c2) Repairing the corrupted proxy_url succeeds and emits RecycleUpstreams to AcpProxy.
    let repaired = cp
        .update_settings(DaemonSettingsPatch {
            proxy: Some(ProxySettingsPatch {
                url: Some(Some(valid_url.clone())),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("repair tampered proxy_url");
    assert!(repaired.proxy.enabled);
    assert_eq!(repaired.proxy.url.as_deref(), Some(valid_url.as_str()));

    let repaired_fp = match acp_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("get repaired runtime proxy")
    {
        IpcResponse::RuntimeProxyConfig(cfg) => cfg.fingerprint(),
        other => panic!("expected RuntimeProxyConfig after repair, got {other:?}"),
    };

    let mut repair_events = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), acp_rx.recv())
            .await
            .expect("acp repair recv")
            .expect("acp repair stream open");
        repair_events.push(ev);
    }
    assert!(repair_events.contains(&IpcPushEvent::CatalogOrSettingsUpdated));
    assert!(repair_events.contains(&IpcPushEvent::RecycleUpstreams {
        reason: "proxy_settings_changed".to_owned(),
        proxy_fingerprint: repaired_fp,
    }));

    // (c3) Re-tamper and clear (enabled: false, url: None) -> succeeds and emits RecycleUpstreams.
    daemon
        .state()
        .storage
        .set_setting_json("proxy_url", json!("socks4://127.0.0.1:1080"))
        .await
        .expect("re-tamper proxy_url");

    let cleared = cp
        .update_settings(DaemonSettingsPatch {
            proxy: Some(ProxySettingsPatch {
                enabled: Some(false),
                url: Some(None),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("clear tampered proxy config");
    assert!(!cleared.proxy.enabled);
    assert!(cleared.proxy.url.is_none());

    let cleared_fp = match acp_client
        .request(IpcRequest::GetRuntimeProxyConfig)
        .await
        .expect("get cleared runtime proxy")
    {
        IpcResponse::RuntimeProxyConfig(cfg) => cfg.fingerprint(),
        other => panic!("expected RuntimeProxyConfig after clear, got {other:?}"),
    };

    let mut clear_events = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), acp_rx.recv())
            .await
            .expect("acp clear recv")
            .expect("acp clear stream open");
        clear_events.push(ev);
    }
    assert!(clear_events.contains(&IpcPushEvent::CatalogOrSettingsUpdated));
    assert!(clear_events.contains(&IpcPushEvent::RecycleUpstreams {
        reason: "proxy_settings_changed".to_owned(),
        proxy_fingerprint: cleared_fp,
    }));

    http_task.abort();
    drop(acp_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn drain_clients_notifies_only_acp_proxy_clients_and_waits_for_clean_disconnect() {
    let harness = MockAgyHarness::new(json!({}));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let (acp1, mut push1) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect acp1");
    let (acp2, mut push2) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect acp2");
    let (cli_client, mut cli_push) =
        IpcClient::connect_duplex(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect cli");

    let drain_task = tokio::spawn({
        let cli = cli_client.clone();
        async move {
            cli.request(IpcRequest::DrainClients {
                reason: "upgrade test".to_owned(),
                timeout_ms: 5_000,
                shutdown_after: false,
                force_kill_after_timeout: false,
            })
            .await
        }
    });

    let ev1 = tokio::time::timeout(Duration::from_secs(2), push1.recv())
        .await
        .expect("acp1 push timeout")
        .expect("acp1 push event");
    let ev2 = tokio::time::timeout(Duration::from_secs(2), push2.recv())
        .await
        .expect("acp2 push timeout")
        .expect("acp2 push event");
    assert_eq!(
        ev1,
        IpcPushEvent::DrainAndExit {
            reason: "upgrade test".to_owned(),
            grace_ms: 5_000,
        }
    );
    assert_eq!(ev2, ev1);

    // Cli connection must NOT receive DrainAndExit.
    assert!(cli_push.try_recv().is_err());

    // Simulate clean ACP client shutdown by dropping both connections.
    drop(acp1);
    drop(acp2);

    let resp = tokio::time::timeout(Duration::from_secs(3), drain_task)
        .await
        .expect("drain_task timeout")
        .expect("join drain_task")
        .expect("drain IPC ok");
    match resp {
        IpcResponse::ClientsDrained(report) => {
            assert_eq!(report.notified_clients, 2);
            assert_eq!(report.drained_clients, 2);
            assert!(report.force_terminated_pids.is_empty());
            assert!(report.remaining_clients.is_empty());
            assert!(!report.timed_out);
        }
        other => panic!("expected ClientsDrained, got {other:?}"),
    }

    drop(cli_client);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn drain_clients_times_out_when_client_stays_connected() {
    let harness = MockAgyHarness::new(json!({}));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let mut acp_cfg = IpcClientConfig::new(IpcClientRole::AcpProxy);
    acp_cfg.client_pid = 42_424;
    let (acp_stubborn, mut push_rx) = IpcClient::connect_duplex(daemon.discovery(), acp_cfg)
        .await
        .expect("connect stubborn acp");
    let cli = IpcClient::connect(daemon.discovery(), IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect cli");

    let resp = cli
        .request(IpcRequest::DrainClients {
            reason: "timeout check".to_owned(),
            timeout_ms: 150,
            shutdown_after: false,
            force_kill_after_timeout: false,
        })
        .await
        .expect("drain request");

    let ev = tokio::time::timeout(Duration::from_secs(1), push_rx.recv())
        .await
        .expect("push timeout")
        .expect("push event");
    assert!(matches!(ev, IpcPushEvent::DrainAndExit { .. }));

    match resp {
        IpcResponse::ClientsDrained(report) => {
            assert_eq!(report.notified_clients, 1);
            assert_eq!(report.drained_clients, 0);
            assert!(report.timed_out);
            assert_eq!(report.remaining_clients.len(), 1);
            assert_eq!(report.remaining_clients[0].pid, 42_424);
        }
        other => panic!("expected ClientsDrained, got {other:?}"),
    }

    drop(acp_stubborn);
    drop(cli);
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn drain_clients_shutdown_after_drains_latecomer_and_stops_daemon() {
    let harness = MockAgyHarness::new(json!({}));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");
    let discovery = daemon.discovery().clone();
    let runtime_paths = daemon.runtime_paths().clone();

    let (acp1, mut push1) =
        IpcClient::connect_duplex(&discovery, IpcClientConfig::new(IpcClientRole::AcpProxy))
            .await
            .expect("connect acp1");
    let cli = IpcClient::connect(&discovery, IpcClientConfig::new(IpcClientRole::Cli))
        .await
        .expect("connect cli");

    let drain_task = tokio::spawn({
        let cli = cli.clone();
        async move {
            cli.request(IpcRequest::DrainClients {
                reason: "daemon stopping".to_owned(),
                timeout_ms: 3_000,
                shutdown_after: true,
                force_kill_after_timeout: false,
            })
            .await
        }
    });

    // Wait for initial client to receive DrainAndExit (proves draining_for_shutdown is active).
    let ev1 = tokio::time::timeout(Duration::from_secs(2), push1.recv())
        .await
        .expect("acp1 push timeout")
        .expect("acp1 event");
    assert!(matches!(ev1, IpcPushEvent::DrainAndExit { .. }));

    // Connect a latecomer AcpProxy while drain is in progress -> must receive DrainAndExit immediately!
    let (latecomer, mut late_push) =
        IpcClient::connect_duplex(&discovery, IpcClientConfig::new(IpcClientRole::AcpProxy))
            .await
            .expect("connect latecomer");
    let late_ev = tokio::time::timeout(Duration::from_secs(2), late_push.recv())
        .await
        .expect("latecomer push timeout")
        .expect("latecomer event");
    assert!(matches!(late_ev, IpcPushEvent::DrainAndExit { .. }));

    // Both clients disconnect cleanly.
    drop(acp1);
    drop(latecomer);

    let resp = tokio::time::timeout(Duration::from_secs(3), drain_task)
        .await
        .expect("drain timeout")
        .expect("join drain")
        .expect("drain ipc ok");
    match resp {
        IpcResponse::ClientsDrained(report) => {
            assert!(!report.timed_out);
            assert!(report.remaining_clients.is_empty());
            assert!(report.notified_clients >= 1);
            assert_eq!(report.drained_clients, report.notified_clients);
        }
        other => panic!("expected ClientsDrained, got {other:?}"),
    }

    drop(cli);
    // Daemon must stop automatically because `shutdown_after: true` cancelled shutdown_token.
    tokio::time::timeout(Duration::from_secs(5), daemon.wait())
        .await
        .expect("daemon wait timeout")
        .expect("daemon exited cleanly");

    assert!(!agy_proxy_ipc::is_daemon_lock_held(&runtime_paths).expect("lock check"));
    assert!(
        agy_proxy_ipc::read_daemon_info(&runtime_paths)
            .expect("read daemon.json")
            .is_none()
    );
}

#[tokio::test]
async fn drain_clients_returns_early_on_external_shutdown_token_cancel() {
    let harness = MockAgyHarness::new(json!({}));
    let daemon = DaemonService::start(harness.daemon_config())
        .await
        .expect("start daemon");

    let (acp_hold, mut push_rx) = IpcClient::connect_duplex(
        daemon.discovery(),
        IpcClientConfig::new(IpcClientRole::AcpProxy),
    )
    .await
    .expect("connect acp");

    let state = Arc::clone(daemon.state());
    let drain_task = tokio::spawn(async move {
        state
            .drain_acp_clients("signal test", Duration::from_secs(30), false, true, 0)
            .await
    });

    // Wait until DrainAndExit is pushed so we know drain_acp_clients is in its wait loop.
    let ev = tokio::time::timeout(Duration::from_secs(2), push_rx.recv())
        .await
        .expect("push timeout")
        .expect("push event");
    assert!(matches!(ev, IpcPushEvent::DrainAndExit { .. }));

    // Cancel external shutdown_token -> drain_acp_clients must break promptly and skip force_kill!
    let started = std::time::Instant::now();
    daemon.shutdown();
    let report = tokio::time::timeout(Duration::from_secs(2), drain_task)
        .await
        .expect("drain_acp_clients must return early on shutdown_token cancel")
        .expect("join drain");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(report.notified_clients, 1);
    assert!(report.force_terminated_pids.is_empty());

    drop(acp_hold);
    daemon.wait().await.expect("daemon wait");
}
