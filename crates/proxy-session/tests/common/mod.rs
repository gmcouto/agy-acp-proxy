use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use agy_proxy_acp_protocol::{AcpReader, AcpWriter, JsonRpcId, JsonRpcMessage, JsonRpcRequest};
use agy_proxy_core::test_support::resolve_mock_agy_bin;
use agy_proxy_core::{
    AccountId, AccountRecord, AuthStatus, CooldownReason, CooldownRecord, CooldownScope,
    DaemonDiscoveryInfo, DaemonSettings, DaemonSettingsPatch, IPC_PROTOCOL_VERSION, IpcClientRole,
    IpcErrorCode, IpcPushEvent, IpcRequest, IpcResponse, ModelEntitlement, PROXY_BINARY_VERSION,
    ProxyRuntimeConfig, ProxySettingsPatch, RoutingError, TurnOutcomeClassification,
    account_home_dir, data_dir_hash, default_shared_root, normalize_path_best_effort,
};
use agy_proxy_ipc::{
    ConnectionId, DaemonLockGuard, IpcClient, IpcClientConfig, IpcConnectionSender, IpcServer,
    IpcServerConfig, IpcServerHandler, RuntimePaths, generate_auth_token, write_daemon_info_atomic,
};
use agy_proxy_router::{DefaultAccountRouter, build_union_catalog};
use agy_proxy_runtime::{
    ensure_canonical_shared_root, provision_account_home, shim_filename, sync_t3_sentinel,
};
use agy_proxy_session::{
    AcpProxyLaunchArgs, DaemonBridge, ProxyRuntimeOptions, ReconnectConfig,
    run_acp_proxy_with_streams, run_acp_proxy_with_streams_and_options,
};
use agy_proxy_storage::{NewFailoverEvent, StorageHandle};
use chrono::Utc;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{BufReader, DuplexStream};
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;

pub struct TestDaemon {
    pub _temp: TempDir,
    pub data_dir: PathBuf,
    pub runtime_paths: RuntimePaths,
    pub shared_root: PathBuf,
    pub t3_profile_dir: Option<PathBuf>,
    pub mock_agy_bin: PathBuf,
    pub storage: StorageHandle,
    pub state: Arc<TestDaemonState>,
    pub discovery: DaemonDiscoveryInfo,
    pub _lock: Option<DaemonLockGuard>,
    shutdown_notify: Arc<Notify>,
    server_task: Option<JoinHandle<()>>,
}

pub struct TestDaemonState {
    pub data_dir: PathBuf,
    pub storage: StorageHandle,
    pub router: DefaultAccountRouter,
    pub web_ui_url: String,
    pub connections: RwLock<HashMap<ConnectionId, (IpcClientRole, IpcConnectionSender)>>,
    pub runtime_proxy: RwLock<ProxyRuntimeConfig>,
    pub fail_runtime_proxy_config: AtomicBool,
    pub staged_login_scenario: RwLock<Option<Value>>,
    pub session_locks: RwLock<HashMap<String, (ConnectionId, u32)>>,
    pub upstream_pids: RwLock<HashMap<String, Option<u32>>>,
    pub active_leases: RwLock<HashMap<(ConnectionId, String), AccountId>>,
    pub staged_logins: Mutex<HashMap<String, StagedLoginEntry>>,
    pub aborted_staged: Mutex<Vec<String>>,
    pub drained_notifications: Mutex<Vec<(AccountId, String)>>,
    pub sentinel_syncs: AtomicUsize,
    pub next_id: AtomicI64,
    pub draining_for_shutdown: AtomicBool,
}

pub type StagedLoginEntry = (
    PathBuf,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

impl TestDaemon {
    pub async fn start(with_t3_profile: bool) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let data_dir =
            normalize_path_best_effort(&temp.path().join("data")).expect("norm data_dir");
        fs::create_dir_all(&data_dir).expect("create data_dir");
        let shared_root = default_shared_root(&data_dir);
        ensure_canonical_shared_root(&shared_root).expect("shared root");

        let t3_profile_dir = if with_t3_profile {
            let p = normalize_path_best_effort(&temp.path().join("t3_profile")).expect("norm t3");
            fs::create_dir_all(p.join("antigravity-acp")).expect("t3 profile dir");
            Some(p)
        } else {
            None
        };

        let db_path = data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await.expect("open storage");

        let mock_bin_raw = resolve_mock_agy_bin().expect("resolve mock-agy binary");
        let real_bin_dir = temp.path().join("real-agy-bin");
        fs::create_dir_all(&real_bin_dir).expect("create real-agy-bin");
        let mock_bin =
            normalize_path_best_effort(&real_bin_dir.join(shim_filename())).expect("norm mock_bin");
        fs::copy(&mock_bin_raw, &mock_bin).expect("copy mock-agy as agy executable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = fs::metadata(&mock_bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&mock_bin, perms).unwrap();
        }

        let mut settings = DaemonSettings::with_defaults(&data_dir);
        settings.agy_binary_path = Some(mock_bin.clone());
        settings.canonical_shared_root = shared_root.clone();
        settings.t3_profile_dir = t3_profile_dir.clone();
        settings.max_concurrent_sessions_per_account = 1;
        settings.max_failovers_per_turn = 4;
        storage
            .save_settings(settings)
            .await
            .expect("save settings");

        let router = DefaultAccountRouter::new(storage.clone(), data_dir.clone());
        let web_ui_url = "http://127.0.0.1:4242".to_owned();
        let state = Arc::new(TestDaemonState {
            data_dir: data_dir.clone(),
            storage: storage.clone(),
            router: router.clone(),
            web_ui_url: web_ui_url.clone(),
            connections: RwLock::new(HashMap::new()),
            runtime_proxy: RwLock::new(ProxyRuntimeConfig::default()),
            fail_runtime_proxy_config: AtomicBool::new(false),
            staged_login_scenario: RwLock::new(None),
            session_locks: RwLock::new(HashMap::new()),
            upstream_pids: RwLock::new(HashMap::new()),
            active_leases: RwLock::new(HashMap::new()),
            staged_logins: Mutex::new(HashMap::new()),
            aborted_staged: Mutex::new(Vec::new()),
            drained_notifications: Mutex::new(Vec::new()),
            sentinel_syncs: AtomicUsize::new(0),
            next_id: AtomicI64::new(1),
            draining_for_shutdown: AtomicBool::new(false),
        });

        let runtime_paths = RuntimePaths::resolve(&data_dir).expect("runtime paths");
        let lock = DaemonLockGuard::acquire(&runtime_paths).expect("daemon lock");
        lock.cleanup_stale_artifacts(&runtime_paths)
            .expect("cleanup stale");
        let auth_token = generate_auth_token().expect("auth token");
        let server_cfg = IpcServerConfig::default();
        let fingerprint = server_cfg.binary_fingerprint.clone();
        let server = IpcServer::bind_with_config(&runtime_paths, &lock, &auth_token, server_cfg)
            .expect("ipc bind");
        let discovery = DaemonDiscoveryInfo {
            protocol_version: IPC_PROTOCOL_VERSION,
            binary_version: PROXY_BINARY_VERSION.to_owned(),
            binary_fingerprint: fingerprint,
            pid: std::process::id(),
            data_dir: data_dir.clone(),
            data_dir_hash: data_dir_hash(&data_dir),
            ipc_endpoint: server.endpoint().to_owned(),
            auth_token,
            web_ui_url,
            started_at: Utc::now(),
        };
        write_daemon_info_atomic(&runtime_paths, &discovery).expect("write daemon.json");

        let shutdown_notify = Arc::new(Notify::new());
        let shutdown_wait = Arc::clone(&shutdown_notify);
        let state_srv = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve_with_shutdown(state_srv, async move { shutdown_wait.notified().await })
                .await;
        });

        Self {
            _temp: temp,
            data_dir,
            runtime_paths,
            shared_root,
            t3_profile_dir,
            mock_agy_bin: mock_bin,
            storage,
            state,
            discovery,
            _lock: Some(lock),
            shutdown_notify,
            server_task: Some(server_task),
        }
    }

    pub async fn set_cached_initialize(&self, init_json: Value, version: Option<&str>) {
        self.storage
            .save_cached_initialize(Some(init_json), None)
            .await
            .expect("save cached init");
        if let Some(ver) = version {
            let mut accounts = self.storage.list_accounts().await.expect("list");
            for acc in accounts.drain(..) {
                let _ = self
                    .storage
                    .set_account_agy_version(&acc.id, Some(ver.to_owned()))
                    .await;
            }
        }
    }

    pub async fn update_settings_patch(&self, patch: DaemonSettingsPatch) {
        let old_fp = self
            .storage
            .get_proxy_runtime_config()
            .await
            .expect("read old proxy config")
            .fingerprint();
        self.storage
            .apply_settings_patch(&self.data_dir, patch)
            .await
            .expect("apply settings patch");
        let new_proxy = self
            .storage
            .get_proxy_runtime_config()
            .await
            .expect("read new proxy config");
        let new_fp = new_proxy.fingerprint();
        *self.state.runtime_proxy.write().await = new_proxy;
        self.push_catalog_or_settings_updated().await;
        if old_fp != new_fp {
            self.push_recycle_upstreams("proxy_settings_changed", new_fp)
                .await;
        }
    }

    #[allow(dead_code)]
    pub async fn update_proxy_patch(&self, patch: ProxySettingsPatch) {
        self.update_settings_patch(DaemonSettingsPatch {
            proxy: Some(patch),
            ..DaemonSettingsPatch::default()
        })
        .await;
    }

    pub async fn add_account(
        &self,
        id: &str,
        priority_rank: i64,
        scenario_json: Value,
        with_token: bool,
        models: Vec<ModelEntitlement>,
    ) -> AccountRecord {
        let home =
            normalize_path_best_effort(&account_home_dir(&self.data_dir, &AccountId::from(id)))
                .expect("norm home");
        provision_account_home(&home, &self.shared_root, None).expect("provision home");
        fs::write(
            home.join("mock-scenario.json"),
            serde_json::to_vec_pretty(&scenario_json).expect("serialize scenario"),
        )
        .expect("write mock-scenario.json");

        if with_token {
            let token_path = home.join("antigravity-acp").join("antigravity-oauth-token");
            fs::write(&token_path, format!("mock-token-{id}\n")).expect("write mock token");
        }

        let now = Utc::now();
        let record = AccountRecord {
            id: AccountId::from(id),
            label: format!("Account {id}"),
            email_hint: Some(format!("{id}@example.com")),
            discovered_email: None,
            notes: None,
            tier: Some("pro".to_owned()),
            detected_tier: None,
            priority_rank,
            enabled: true,
            auth_status: if with_token {
                AuthStatus::Authenticated
            } else {
                AuthStatus::Unauthenticated
            },
            gemini_home: home,
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        self.storage
            .insert_account(record.clone())
            .await
            .expect("insert account");

        if !models.is_empty() {
            self.storage
                .replace_account_models(&record.id, models)
                .await
                .expect("replace models");
        }
        record
    }

    pub async fn connect_bridge(&self) -> (DaemonBridge, mpsc::Receiver<IpcPushEvent>) {
        self.connect_bridge_with_role(IpcClientRole::AcpProxy).await
    }

    pub async fn connect_bridge_with_role(
        &self,
        role: IpcClientRole,
    ) -> (DaemonBridge, mpsc::Receiver<IpcPushEvent>) {
        let cfg = IpcClientConfig::new(role);
        let (client, push_rx) = IpcClient::connect_duplex(&self.discovery, cfg)
            .await
            .expect("connect_duplex");
        (
            DaemonBridge::from_parts(
                client,
                self.data_dir.clone(),
                Some(self.state.web_ui_url.clone()),
            ),
            push_rx,
        )
    }

    pub async fn push_evict_account(&self, account_id: &str, reason: &str) {
        let senders: Vec<IpcConnectionSender> = {
            self.state
                .connections
                .read()
                .await
                .values()
                .map(|(_, s)| s.clone())
                .collect()
        };
        for sender in senders {
            let _ = sender
                .send_push(IpcPushEvent::EvictAccountLease {
                    account_id: AccountId::from(account_id),
                    reason: reason.to_owned(),
                })
                .await;
        }
    }

    pub async fn push_catalog_or_settings_updated(&self) {
        let senders: Vec<IpcConnectionSender> = {
            self.state
                .connections
                .read()
                .await
                .values()
                .map(|(_, s)| s.clone())
                .collect()
        };
        for sender in senders {
            let _ = sender
                .send_push(IpcPushEvent::CatalogOrSettingsUpdated)
                .await;
        }
    }

    #[allow(dead_code)]
    pub async fn push_recycle_upstreams(&self, reason: &str, proxy_fingerprint: String) {
        let senders: Vec<IpcConnectionSender> = {
            self.state
                .connections
                .read()
                .await
                .values()
                .filter(|(role, _)| *role == IpcClientRole::AcpProxy)
                .map(|(_, s)| s.clone())
                .collect()
        };
        for sender in senders {
            let _ = sender
                .send_push(IpcPushEvent::RecycleUpstreams {
                    reason: reason.to_owned(),
                    proxy_fingerprint: proxy_fingerprint.clone(),
                })
                .await;
        }
    }

    #[allow(dead_code)]
    pub async fn push_drain_and_exit(&self, reason: &str, grace_ms: u64) {
        let senders: Vec<IpcConnectionSender> = {
            self.state
                .connections
                .read()
                .await
                .values()
                .filter(|(role, _)| *role == IpcClientRole::AcpProxy)
                .map(|(_, s)| s.clone())
                .collect()
        };
        for sender in senders {
            let _ = sender
                .send_push(IpcPushEvent::DrainAndExit {
                    reason: reason.to_owned(),
                    grace_ms,
                })
                .await;
        }
    }

    pub async fn stop_server_only(&mut self, clear_discovery: bool) {
        self.shutdown_notify.notify_waiters();
        if let Some(task) = self.server_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        if clear_discovery && let Some(ref lock) = self._lock {
            let _ = lock.cleanup_on_shutdown(&self.runtime_paths);
        }
        self._lock = None;
        self.state.connections.write().await.clear();
        self.state.session_locks.write().await.clear();
        self.state.upstream_pids.write().await.clear();
        self.state.active_leases.write().await.clear();
    }

    pub async fn restart_with_config(
        &mut self,
        server_cfg: IpcServerConfig,
        draining_for_shutdown: bool,
    ) {
        self.restart_with_config_and_locks(server_cfg, draining_for_shutdown, Vec::new())
            .await;
    }

    /// Restarts the IPC server, seeding any competing `session_locks` entries **before**
    /// binding the new IPC endpoint, writing `daemon.json`, or accepting connections.
    pub async fn restart_with_config_and_locks(
        &mut self,
        server_cfg: IpcServerConfig,
        draining_for_shutdown: bool,
        seed_session_locks: Vec<(String, ConnectionId, u32)>,
    ) {
        self.stop_server_only(true).await;
        self.state
            .draining_for_shutdown
            .store(draining_for_shutdown, Ordering::Release);
        if !seed_session_locks.is_empty() {
            let mut locks = self.state.session_locks.write().await;
            for (session_id, owner_conn, owner_pid) in seed_session_locks {
                locks.insert(session_id, (owner_conn, owner_pid));
            }
        }

        let lock = DaemonLockGuard::acquire(&self.runtime_paths).expect("re-acquire daemon lock");
        let auth_token = generate_auth_token().expect("fresh auth token");
        let bin_version = server_cfg.binary_version.clone();
        let bin_fingerprint = server_cfg.binary_fingerprint.clone();
        let server =
            IpcServer::bind_with_config(&self.runtime_paths, &lock, &auth_token, server_cfg)
                .expect("rebind ipc server");
        let discovery = DaemonDiscoveryInfo {
            protocol_version: IPC_PROTOCOL_VERSION,
            binary_version: bin_version,
            binary_fingerprint: bin_fingerprint,
            pid: std::process::id(),
            data_dir: self.data_dir.clone(),
            data_dir_hash: self.runtime_paths.data_dir_hash.clone(),
            ipc_endpoint: server.endpoint().to_owned(),
            auth_token,
            web_ui_url: self.state.web_ui_url.clone(),
            started_at: Utc::now(),
        };
        write_daemon_info_atomic(&self.runtime_paths, &discovery).expect("rewrite daemon.json");

        let shutdown_notify = Arc::new(Notify::new());
        let shutdown_wait = Arc::clone(&shutdown_notify);
        let state_srv = Arc::clone(&self.state);
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve_with_shutdown(state_srv, async move { shutdown_wait.notified().await })
                .await;
        });

        self.discovery = discovery;
        self._lock = Some(lock);
        self.shutdown_notify = shutdown_notify;
        self.server_task = Some(server_task);
    }

    pub async fn connect_bridge_with_reconnect(
        &self,
        reconnect_cfg: ReconnectConfig,
    ) -> (DaemonBridge, mpsc::Receiver<IpcPushEvent>) {
        let cfg = IpcClientConfig::new(IpcClientRole::AcpProxy);
        let (client, push_rx) = IpcClient::connect_duplex(&self.discovery, cfg)
            .await
            .expect("connect_duplex");
        (
            DaemonBridge::from_parts_with_reconnect(
                client,
                Some(self.state.web_ui_url.clone()),
                Some(self.discovery.ipc_endpoint.clone()),
                Some(self.discovery.auth_token.clone()),
                reconnect_cfg,
            ),
            push_rx,
        )
    }

    pub async fn spawn_acp_client_with_reconnect(
        &self,
        launch_args: AcpProxyLaunchArgs,
        reconnect_cfg: ReconnectConfig,
        options: ProxyRuntimeOptions,
    ) -> (TestAcpClient, DaemonBridge) {
        let (bridge, push_rx) = self.connect_bridge_with_reconnect(reconnect_cfg).await;
        let bridge_handle = bridge.clone();
        let (client_to_proxy, proxy_stdin) = tokio::io::duplex(64 * 1024);
        let (proxy_stdout, proxy_to_client) = tokio::io::duplex(64 * 1024);

        let proxy_task = tokio::spawn(async move {
            run_acp_proxy_with_streams_and_options(
                launch_args,
                bridge,
                push_rx,
                proxy_stdin,
                proxy_stdout,
                options,
            )
            .await
        });

        (
            TestAcpClient {
                writer: AcpWriter::new(client_to_proxy),
                reader: AcpReader::new(BufReader::new(proxy_to_client)),
                next_id: 1,
                proxy_task: Some(proxy_task),
            },
            bridge_handle,
        )
    }

    pub fn default_reconnect_config(&self) -> ReconnectConfig {
        let mut cfg = ReconnectConfig::new(self.runtime_paths.clone(), IpcClientRole::AcpProxy);
        cfg.startup_identity = None;
        cfg
    }
    pub async fn spawn_acp_client(&self, launch_args: AcpProxyLaunchArgs) -> TestAcpClient {
        let (bridge, push_rx) = self.connect_bridge().await;
        let (client_to_proxy, proxy_stdin) = tokio::io::duplex(64 * 1024);
        let (proxy_stdout, proxy_to_client) = tokio::io::duplex(64 * 1024);

        let proxy_task = tokio::spawn(async move {
            run_acp_proxy_with_streams(launch_args, bridge, push_rx, proxy_stdin, proxy_stdout)
                .await
        });

        TestAcpClient {
            writer: AcpWriter::new(client_to_proxy),
            reader: AcpReader::new(BufReader::new(proxy_to_client)),
            next_id: 1,
            proxy_task: Some(proxy_task),
        }
    }

    pub async fn shutdown(mut self) {
        self.shutdown_notify.notify_waiters();
        if let Some(task) = self.server_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let _ = self.storage.close().await;
    }
}

pub struct TestAcpClient {
    pub writer: AcpWriter<DuplexStream>,
    pub reader: AcpReader<BufReader<DuplexStream>>,
    next_id: i64,
    proxy_task: Option<JoinHandle<Result<(), agy_proxy_session::ProxySessionError>>>,
}

impl TestAcpClient {
    pub async fn call(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> (
        Result<Value, agy_proxy_acp_protocol::JsonRpcError>,
        Vec<JsonRpcMessage>,
    ) {
        let id = self.next_id;
        self.next_id += 1;
        let req = JsonRpcRequest::new(JsonRpcId::from(id), method.to_owned(), params);
        self.writer.write_request(&req).await.expect("write req");

        let mut side_messages = Vec::new();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(20), self.reader.read_message())
                .await
                .expect("timed out waiting for proxy response")
                .expect("read message")
                .expect("unexpected EOF waiting for proxy response");

            match msg {
                JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(id) => {
                    return (resp.into_result(), side_messages);
                }
                other => side_messages.push(other),
            }
        }
    }

    pub async fn send_request(&mut self, method: &str, params: Option<Value>) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        let req = JsonRpcRequest::new(JsonRpcId::from(id), method.to_owned(), params);
        self.writer.write_request(&req).await.expect("write req");
        id
    }

    pub async fn wait_for_response(
        &mut self,
        expected_id: i64,
    ) -> (
        Result<Value, agy_proxy_acp_protocol::JsonRpcError>,
        Vec<JsonRpcMessage>,
    ) {
        let mut side_messages = Vec::new();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(20), self.reader.read_message())
                .await
                .expect("timed out waiting for proxy response")
                .expect("read message")
                .expect("unexpected EOF waiting for proxy response");

            match msg {
                JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(expected_id) => {
                    return (resp.into_result(), side_messages);
                }
                other => side_messages.push(other),
            }
        }
    }

    pub async fn wait_for_exit(
        mut self,
        timeout: Duration,
    ) -> Result<(), agy_proxy_session::ProxySessionError> {
        let task = self.proxy_task.take().expect("proxy task present");
        tokio::time::timeout(timeout, task)
            .await
            .expect("timed out waiting for proxy exit")
            .expect("proxy task join")
    }

    pub async fn read_next_message(&mut self) -> JsonRpcMessage {
        tokio::time::timeout(Duration::from_secs(20), self.reader.read_message())
            .await
            .expect("timed out waiting for message")
            .expect("read message")
            .expect("unexpected EOF")
    }

    pub async fn close_and_wait(mut self) {
        drop(self.writer);
        if let Some(task) = self.proxy_task.take() {
            let res = tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .expect("proxy exit timeout")
                .expect("proxy task join");
            res.expect("proxy clean exit");
        }
    }
}

impl IpcServerHandler for TestDaemonState {
    async fn on_connect(&self, client: agy_proxy_ipc::IpcClientInfo, sender: IpcConnectionSender) {
        let late_sender = sender.clone();
        self.connections
            .write()
            .await
            .insert(client.conn_id, (client.client_role, sender));
        if client.client_role == IpcClientRole::AcpProxy
            && self.draining_for_shutdown.load(Ordering::Acquire)
        {
            let _ = late_sender.try_send_push(IpcPushEvent::DrainAndExit {
                reason: "daemon shutting down".to_owned(),
                grace_ms: 0,
            });
        }
    }

    async fn on_disconnect(&self, conn_id: ConnectionId) {
        self.connections.write().await.remove(&conn_id);
        self.session_locks
            .write()
            .await
            .retain(|_, (owner_conn, _)| *owner_conn != conn_id);
        self.active_leases
            .write()
            .await
            .retain(|(owner_conn, _), _| *owner_conn != conn_id);
    }

    async fn handle_request(
        &self,
        client: &agy_proxy_ipc::IpcClientInfo,
        request: IpcRequest,
    ) -> IpcResponse {
        match request {
            IpcRequest::Ping => IpcResponse::Ok,
            IpcRequest::GetSettings => match self.storage.get_settings(&self.data_dir).await {
                Ok(settings) => IpcResponse::Settings(settings),
                Err(err) => err_resp(IpcErrorCode::Internal, err.to_string()),
            },
            IpcRequest::GetRuntimeProxyConfig => {
                if client.client_role != IpcClientRole::AcpProxy {
                    return err_resp(
                        IpcErrorCode::Forbidden,
                        "GetRuntimeProxyConfig is restricted to AcpProxy clients".to_owned(),
                    );
                }
                if self.fail_runtime_proxy_config.load(Ordering::Relaxed) {
                    return err_resp(
                        IpcErrorCode::Internal,
                        "simulated runtime proxy config fetch failure".to_owned(),
                    );
                }
                match self.storage.get_proxy_runtime_config().await {
                    Ok(cfg) => {
                        *self.runtime_proxy.write().await = cfg.clone();
                        IpcResponse::RuntimeProxyConfig(cfg)
                    }
                    Err(err) => err_resp(IpcErrorCode::Internal, err.to_string()),
                }
            }
            IpcRequest::GetCachedInitialize { .. } => {
                let settings = match self.storage.get_settings(&self.data_dir).await {
                    Ok(s) => s,
                    Err(err) => return err_resp(IpcErrorCode::Internal, err.to_string()),
                };
                let accounts = self.storage.list_accounts().await.unwrap_or_default();
                let auth_count = accounts
                    .iter()
                    .filter(|a| a.enabled && a.auth_status.is_authenticated())
                    .count();
                let agy_version = accounts.iter().find_map(|a| a.agy_version.clone());
                IpcResponse::CachedInitialize {
                    initialize_json: settings.cached_initialize_json,
                    key: settings.cached_initialize_key,
                    agy_version,
                    authenticated_accounts: auth_count,
                }
            }
            IpcRequest::GetUnionModelCatalog => {
                let accounts = self.storage.list_accounts().await.unwrap_or_default();
                let models = self.storage.list_all_models().await.unwrap_or_default();
                let settings = match self.storage.get_settings(&self.data_dir).await {
                    Ok(s) => s,
                    Err(err) => return err_resp(IpcErrorCode::Internal, err.to_string()),
                };
                let catalog =
                    build_union_catalog(&accounts, &models, &settings.custom_models, Utc::now());
                IpcResponse::UnionCatalog(catalog)
            }
            IpcRequest::AcquireSessionLock {
                session_id,
                owner_pid,
                ..
            } => {
                {
                    let mut locks = self.session_locks.write().await;
                    if let Some((owner_conn, existing_pid)) = locks.get(&session_id)
                        && *owner_conn != client.conn_id
                    {
                        return err_resp(
                            IpcErrorCode::SessionLocked,
                            format!("session '{session_id}' locked by pid {existing_pid}"),
                        );
                    }
                    locks.insert(session_id.clone(), (client.conn_id, owner_pid));
                }
                let existing_state = self.storage.get_session(&session_id).await.unwrap_or(None);
                IpcResponse::SessionLockAcquired {
                    session_id,
                    existing_state,
                }
            }
            IpcRequest::UpdateSessionUpstreamPid {
                session_id,
                upstream_pid,
            } => {
                self.upstream_pids
                    .write()
                    .await
                    .insert(session_id, upstream_pid);
                IpcResponse::Ok
            }
            IpcRequest::ReleaseSessionLock { session_id } => {
                let mut locks = self.session_locks.write().await;
                if locks
                    .get(&session_id)
                    .is_some_and(|(owner, _)| *owner == client.conn_id)
                {
                    locks.remove(&session_id);
                }
                IpcResponse::Ok
            }
            IpcRequest::AcquireAccountLease {
                session_id,
                requested_model,
                preferred_account_id,
                excluded_accounts,
                allow_cooled_down_for_non_prompt,
            } => {
                let lease_counts = self
                    .active_lease_counts_excluding(client.conn_id, &session_id)
                    .await;
                let excluded: HashSet<AccountId> = excluded_accounts.into_iter().collect();
                match self
                    .router
                    .select_account_at(
                        requested_model.as_deref(),
                        preferred_account_id.as_ref(),
                        &excluded,
                        &lease_counts,
                        allow_cooled_down_for_non_prompt,
                        Utc::now(),
                    )
                    .await
                {
                    Ok(decision) => {
                        self.active_leases
                            .write()
                            .await
                            .insert((client.conn_id, session_id), decision.account.id.clone());
                        IpcResponse::AccountLeaseAcquired { decision }
                    }
                    Err(err) => routing_err_to_ipc(err),
                }
            }
            IpcRequest::ReleaseAccountLease { session_id, .. } => {
                self.active_leases
                    .write()
                    .await
                    .remove(&(client.conn_id, session_id));
                IpcResponse::Ok
            }
            IpcRequest::FailoverLease {
                session_id,
                failed_account_id,
                requested_model,
                reason,
                cooldown_scope,
                cooldown_reason,
                reset_at,
                mark_auth_status,
                excluded_accounts,
                detail,
            } => {
                self.active_leases
                    .write()
                    .await
                    .remove(&(client.conn_id, session_id.clone()));

                let now = Utc::now();
                self.router.record_failure(&failed_account_id, now).await;

                if let Some(status) = mark_auth_status {
                    let _ = self
                        .storage
                        .set_account_auth_status(&failed_account_id, status, Some(now))
                        .await;
                }
                if let (Some(scope), Some(cd_reason)) = (cooldown_scope, cooldown_reason) {
                    let _ = self
                        .storage
                        .upsert_cooldown(CooldownRecord {
                            account_id: failed_account_id.clone(),
                            scope,
                            reason: cd_reason,
                            reset_at,
                            created_at: now,
                        })
                        .await;
                }

                let lease_counts = self
                    .active_lease_counts_excluding(client.conn_id, &session_id)
                    .await;
                let mut excluded: HashSet<AccountId> = excluded_accounts.into_iter().collect();
                excluded.insert(failed_account_id.clone());

                let decision = match self
                    .router
                    .select_account_at(
                        requested_model.as_deref(),
                        None,
                        &excluded,
                        &lease_counts,
                        false,
                        now,
                    )
                    .await
                {
                    Ok(dec) => dec,
                    Err(err) => return routing_err_to_ipc(err),
                };

                self.active_leases.write().await.insert(
                    (client.conn_id, session_id.clone()),
                    decision.account.id.clone(),
                );

                let event_id = self
                    .storage
                    .record_failover_event(NewFailoverEvent {
                        session_id,
                        from_account_id: Some(failed_account_id),
                        to_account_id: decision.account.id.clone(),
                        model_id: requested_model,
                        reason,
                        detail,
                        created_at: now,
                    })
                    .await
                    .unwrap_or(1);

                IpcResponse::FailoverLeaseGranted {
                    decision,
                    failover_event_id: event_id,
                }
            }
            IpcRequest::RecordTurnOutcome {
                account_id,
                model_id,
                classification,
                ..
            } => {
                // BrokenSessionSignature & TransientEdge404 NEVER record cooldowns!
                match classification {
                    TurnOutcomeClassification::Completed
                    | TurnOutcomeClassification::BrokenSessionSignature
                    | TurnOutcomeClassification::TransientEdge404
                    | TurnOutcomeClassification::ProviderError { .. } => {}
                    TurnOutcomeClassification::QuotaExhausted {
                        group_hint,
                        reset_at,
                    } => {
                        let scope =
                            agy_proxy_session::infer_cooldown_scope(group_hint.as_deref(), None);
                        let _ = self
                            .storage
                            .upsert_cooldown(CooldownRecord {
                                account_id,
                                scope,
                                reason: CooldownReason::QuotaExhausted,
                                reset_at,
                                created_at: Utc::now(),
                            })
                            .await;
                    }
                    TurnOutcomeClassification::ValidationRequired { validation_url } => {
                        let _ = self
                            .storage
                            .set_account_auth_status(
                                &account_id,
                                AuthStatus::ValidationRequired(validation_url.unwrap_or_default()),
                                Some(Utc::now()),
                            )
                            .await;
                    }
                    TurnOutcomeClassification::UnentitledModel404 => {
                        if let Some(model) = model_id {
                            let _ = self
                                .storage
                                .upsert_cooldown(CooldownRecord {
                                    account_id,
                                    scope: CooldownScope::Model(model),
                                    reason: CooldownReason::UnentitledModel404,
                                    reset_at: None,
                                    created_at: Utc::now(),
                                })
                                .await;
                        }
                    }
                    TurnOutcomeClassification::AccountAuthFailed {
                        subscription_required,
                    } => {
                        let status = if subscription_required {
                            AuthStatus::SubscriptionRequired
                        } else {
                            AuthStatus::Unauthenticated
                        };
                        let _ = self
                            .storage
                            .set_account_auth_status(&account_id, status, Some(Utc::now()))
                            .await;
                    }
                    TurnOutcomeClassification::BrokenSessionMedia { .. } => {}
                }
                IpcResponse::Ok
            }
            IpcRequest::SaveSessionState { state } => {
                match self.storage.upsert_session(state).await {
                    Ok(_) => IpcResponse::Ok,
                    Err(err) => err_resp(IpcErrorCode::Internal, err.to_string()),
                }
            }
            IpcRequest::GetSessionState { session_id } => {
                match self.storage.get_session(&session_id).await {
                    Ok(state) => IpcResponse::SessionState(state),
                    Err(err) => err_resp(IpcErrorCode::Internal, err.to_string()),
                }
            }
            IpcRequest::PruneMissingSessions {
                existing_session_ids,
            } => {
                let _ = self
                    .storage
                    .prune_missing_sessions(&existing_session_ids)
                    .await;
                IpcResponse::Ok
            }
            IpcRequest::DeleteSession { session_id } => {
                let _ = self.storage.delete_session(&session_id).await;
                IpcResponse::Ok
            }
            IpcRequest::CreateStagedLoginAccount {
                label,
                email_hint,
                notes,
                tier,
            } => {
                let staged_id = format!("staged-{}", Uuid::new_v4());
                let staged_dir = self
                    .data_dir
                    .join("tmp")
                    .join("staged-logins")
                    .join(&staged_id);
                let _ = fs::create_dir_all(&staged_dir);
                if let Some(scenario) = self.staged_login_scenario.read().await.as_ref()
                    && let Ok(bytes) = serde_json::to_vec_pretty(scenario)
                {
                    let _ = fs::write(staged_dir.join("mock-scenario.json"), bytes);
                }
                let canon = normalize_path_best_effort(&staged_dir).unwrap_or(staged_dir);
                self.staged_logins.lock().await.insert(
                    staged_id.clone(),
                    (canon.clone(), label, email_hint, notes, tier),
                );
                IpcResponse::StagedLoginAccount {
                    staged_id,
                    gemini_home: canon,
                }
            }
            IpcRequest::CommitStagedLoginAccount {
                staged_id,
                gemini_home,
                agy_version,
            } => {
                let meta = self.staged_logins.lock().await.remove(&staged_id);
                let (label, email_hint, notes, tier) = match meta {
                    Some((_, l, e, n, t)) => (l, e, n, t),
                    None => ("Account".to_owned(), None, None, None),
                };
                let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
                let acc_id = AccountId::from(format!("acc-login-{seq}"));
                let final_home = account_home_dir(&self.data_dir, &acc_id);
                let _ = fs::rename(&gemini_home, &final_home);
                let settings = self
                    .storage
                    .get_settings(&self.data_dir)
                    .await
                    .unwrap_or_else(|_| DaemonSettings::with_defaults(&self.data_dir));
                let _ = provision_account_home(&final_home, &settings.canonical_shared_root, None);
                let now = Utc::now();
                let record = AccountRecord {
                    id: acc_id,
                    label,
                    email_hint,
                    discovered_email: None,
                    notes,
                    tier,
                    detected_tier: None,
                    priority_rank: seq,
                    enabled: true,
                    auth_status: AuthStatus::Authenticated,
                    gemini_home: normalize_path_best_effort(&final_home).unwrap_or(final_home),
                    agy_version,
                    last_auth_check_at: Some(now),
                    created_at: now,
                    updated_at: now,
                };
                match self.storage.insert_account(record.clone()).await {
                    Ok(saved) => IpcResponse::CommittedAccount(saved),
                    Err(err) => err_resp(IpcErrorCode::Internal, err.to_string()),
                }
            }
            IpcRequest::AbortStagedLoginAccount { staged_id } => {
                self.aborted_staged.lock().await.push(staged_id.clone());
                if let Some((dir, ..)) = self.staged_logins.lock().await.remove(&staged_id) {
                    let _ = fs::remove_dir_all(dir);
                }
                IpcResponse::Ok
            }
            IpcRequest::SyncDropInSentinel => {
                self.sentinel_syncs.fetch_add(1, Ordering::Relaxed);
                if let Ok(settings) = self.storage.get_settings(&self.data_dir).await
                    && let Some(t3_profile) = settings.t3_profile_dir
                {
                    let auth_count = self
                        .storage
                        .list_accounts()
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|a| a.enabled && a.auth_status.is_authenticated())
                        .count();
                    let _ = sync_t3_sentinel(&t3_profile, auth_count > 0);
                }
                IpcResponse::Ok
            }
            IpcRequest::NotifyAccountLeaseDrained {
                account_id,
                session_id,
            } => {
                self.drained_notifications
                    .lock()
                    .await
                    .push((account_id, session_id));
                IpcResponse::Ok
            }
            _ => err_resp(
                IpcErrorCode::InvalidRequest,
                "unsupported test IPC method".to_owned(),
            ),
        }
    }
}

impl TestDaemonState {
    async fn active_lease_counts_excluding(
        &self,
        caller_conn: ConnectionId,
        caller_session: &str,
    ) -> HashMap<AccountId, usize> {
        let mut counts = HashMap::new();
        for ((conn_id, sid), acc_id) in self.active_leases.read().await.iter() {
            if *conn_id == caller_conn && sid == caller_session {
                continue;
            }
            *counts.entry(acc_id.clone()).or_insert(0) += 1;
        }
        counts
    }
}

fn err_resp(code: IpcErrorCode, message: String) -> IpcResponse {
    IpcResponse::error(code, message)
}

fn routing_err_to_ipc(err: RoutingError) -> IpcResponse {
    match err {
        RoutingError::NoAccountsConfigured | RoutingError::AllAccountsUnauthenticated => {
            err_resp(IpcErrorCode::AllAccountsUnauthenticated, err.to_string())
        }
        RoutingError::AllAccountsCooledDown { earliest_reset_at } => {
            IpcResponse::error_with_reset_at(
                IpcErrorCode::AllAccountsCooledDown,
                err.to_string(),
                earliest_reset_at,
            )
        }
        RoutingError::NoEntitledAccount { .. } => {
            err_resp(IpcErrorCode::NoEntitledAccount, err.to_string())
        }
        RoutingError::Internal(msg) => err_resp(IpcErrorCode::Internal, msg),
    }
}

pub fn make_entitlement(
    account_id: &str,
    model_id: &str,
    display_name: &str,
    is_default: bool,
    thought_levels: &[&str],
) -> ModelEntitlement {
    let thought = if thought_levels.is_empty() {
        None
    } else {
        Some(agy_proxy_core::ThoughtLevelOption {
            id: "thought_level".to_owned(),
            name: "Thinking Level".to_owned(),
            description: None,
            category: Some("thought_level".to_owned()),
            current_value: Some(thought_levels[0].to_owned()),
            options: thought_levels
                .iter()
                .map(|lvl| agy_proxy_core::SelectChoice {
                    value: (*lvl).to_owned(),
                    name: (*lvl).to_owned(),
                    description: None,
                    extra: serde_json::Map::new(),
                })
                .collect(),
            extra: serde_json::Map::new(),
        })
    };
    ModelEntitlement {
        account_id: AccountId::from(account_id),
        model_id: model_id.to_owned(),
        display_name: display_name.to_owned(),
        is_default,
        thought_level: thought,
        raw_options_json: None,
        updated_at: Utc::now(),
    }
}

pub fn count_trace_events(trace_path: &Path) -> Vec<Value> {
    let Ok(raw) = fs::read_to_string(trace_path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}
