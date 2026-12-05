//! Cross-platform duplex IPC transport, runtime layout, locking, and daemon auto-start.
//!
//! # Architecture
//! - **Runtime Layout (`paths`):** Resolves a `$HOME`-independent runtime directory scoped by
//!   `<data_dir_hash>` (`$XDG_RUNTIME_DIR/agy-acp-proxy/<hash>` or `/tmp/...` under 100 bytes on
//!   Unix; `<data_dir>\run\` + per-boot random Named Pipe on Windows).
//! - **Locks & Discovery (`discovery`):** Separates `daemon.lock` (daemon lifetime lock) from
//!   `daemon.spawn.lock` (auto-start client lock) and publishes `daemon.json` atomically (`0o600`
//!   on Unix) with a per-boot 256-bit cryptographic auth token.
//! - **Duplex Transport (`transport`, `server`, `client`):** Bounded 16 MiB NDJSON framing over
//!   `tokio::io::split`, supporting concurrent request/response correlation alongside unsolicited
//!   server-to-client push events (`EvictAccountLease`) and instant `on_disconnect` cleanup.
//! - **Auto-Start (`bootstrap`):** Double-checked connect -> `daemon.spawn.lock` -> detached
//!   process spawn (`Stdio::null()`) -> readiness poll.

pub mod bootstrap;
pub mod client;
pub mod discovery;
pub mod error;
pub mod paths;
pub mod server;
pub mod transport;

pub use agy_proxy_core as core;

pub use bootstrap::{
    BootstrapOptions, ConnectedDaemon, SpawnedDaemonProcess, ensure_daemon_connected,
    ensure_daemon_connected_duplex, ensure_daemon_connected_with, spawn_detached_daemon,
};
pub use client::{HelloAckInfo, IpcClient, IpcClientConfig};
pub use discovery::{
    DaemonLockGuard, SpawnLockGuard, cleanup_stale_if_unlocked, constant_time_eq_token,
    generate_auth_token, is_allowed_proxy_exe_path, is_daemon_lock_held, is_pid_alive,
    is_process_status_alive, is_same_process_alive, process_identity_if_allowed_proxy,
    process_start_time_secs, read_daemon_info, write_daemon_info_atomic,
};
pub use error::IpcError;
#[cfg(unix)]
pub use paths::select_unix_runtime_dir_candidates;
pub use paths::{
    MAX_UNIX_SOCKET_PATH_BYTES, RuntimePaths, format_windows_pipe_name, generate_boot_nonce,
    select_unix_runtime_dir_posix, windows_user_hash_with,
};
pub use server::{
    ConnectionId, IpcClientInfo, IpcConnectionSender, IpcServer, IpcServerConfig, IpcServerHandler,
};
pub use transport::{IpcFrameReader, IpcFrameWriter, MAX_IPC_LINE_BYTES, split_ipc_stream};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    #[cfg(unix)]
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use chrono::Utc;
    use tempfile::TempDir;
    use tokio::sync::{Barrier, Notify, mpsc};

    use agy_proxy_core::{
        AccountId, DaemonDiscoveryInfo, DaemonSettings, IPC_CAP_DRAIN_CLIENTS,
        IPC_PROTOCOL_VERSION, IpcClientRole, IpcEnvelope, IpcErrorCode, IpcMessageKind,
        IpcPushEvent, IpcRequest, IpcResponse, PROXY_BINARY_VERSION,
        current_executable_fingerprint,
    };

    use super::*;

    struct TestHandler {
        connects: AtomicUsize,
        disconnects: AtomicUsize,
        senders: Mutex<HashMap<ConnectionId, IpcConnectionSender>>,
        disconnect_notify: Notify,
        slow_delay: Option<Duration>,
    }

    impl TestHandler {
        fn new(slow_delay: Option<Duration>) -> Self {
            Self {
                connects: AtomicUsize::new(0),
                disconnects: AtomicUsize::new(0),
                senders: Mutex::new(HashMap::new()),
                disconnect_notify: Notify::new(),
                slow_delay,
            }
        }

        fn active_senders(&self) -> Vec<IpcConnectionSender> {
            self.senders
                .lock()
                .expect("lock senders")
                .values()
                .cloned()
                .collect()
        }
    }

    impl IpcServerHandler for TestHandler {
        async fn on_connect(&self, client: IpcClientInfo, sender: IpcConnectionSender) {
            self.connects.fetch_add(1, Ordering::SeqCst);
            self.senders
                .lock()
                .expect("lock senders")
                .insert(client.conn_id, sender);
        }

        async fn handle_request(
            &self,
            _client: &IpcClientInfo,
            request: IpcRequest,
        ) -> IpcResponse {
            match request {
                IpcRequest::Ping => IpcResponse::Ok,
                IpcRequest::GetSettings => {
                    if let Some(delay) = self.slow_delay {
                        tokio::time::sleep(delay).await;
                    }
                    IpcResponse::Settings(DaemonSettings::with_defaults(std::path::Path::new(
                        "test-data",
                    )))
                }
                other => IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("unexpected test request: {other:?}"),
                },
            }
        }

        async fn on_disconnect(&self, conn_id: ConnectionId) {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
            self.senders.lock().expect("lock senders").remove(&conn_id);
            self.disconnect_notify.notify_waiters();
        }
    }

    fn build_discovery(
        paths: &RuntimePaths,
        endpoint: String,
        auth_token: String,
    ) -> DaemonDiscoveryInfo {
        DaemonDiscoveryInfo {
            protocol_version: IPC_PROTOCOL_VERSION,
            binary_version: PROXY_BINARY_VERSION.to_owned(),
            binary_fingerprint: current_executable_fingerprint(),
            pid: std::process::id(),
            data_dir: paths.data_dir.clone(),
            data_dir_hash: paths.data_dir_hash.clone(),
            ipc_endpoint: endpoint,
            auth_token,
            web_ui_url: "http://127.0.0.1:4242".to_owned(),
            started_at: Utc::now(),
        }
    }

    #[test]
    fn unix_socket_candidate_selection_enforces_under_100_byte_limit() {
        let hash = "0123456789ab";
        let cands = select_unix_runtime_dir_posix(hash, 1000, Some("/run/user/1000"));
        assert_eq!(cands[0], "/run/user/1000/agy-acp-proxy/0123456789ab");

        // Construct an XDG_RUNTIME_DIR whose `daemon.sock` is exactly 100 bytes (must be rejected!).
        // `/agy-acp-proxy/` (15) + hash (12) + `/daemon.sock` (12) = 39 bytes suffix.
        // 100 - 39 = 61 bytes base path -> total 100 bytes >= 100!
        let boundary_xdg_str = format!("/{}", "a".repeat(60));
        assert_eq!(boundary_xdg_str.len(), 61);
        let cands_boundary = select_unix_runtime_dir_posix(hash, 1000, Some(&boundary_xdg_str));
        assert_eq!(cands_boundary[0], "/tmp/agy-acp-proxy-1000/0123456789ab");

        // 60-byte base -> 99 bytes total < 100 -> allowed!
        let ok_xdg_str = format!("/{}", "a".repeat(59));
        let cands_ok = select_unix_runtime_dir_posix(hash, 1000, Some(&ok_xdg_str));
        assert_eq!(cands_ok[0], format!("{ok_xdg_str}/agy-acp-proxy/{hash}"));

        // Relative or empty XDG_RUNTIME_DIR is ignored.
        let cands_rel = select_unix_runtime_dir_posix(hash, 1000, Some("relative/dir"));
        assert_eq!(cands_rel[0], "/tmp/agy-acp-proxy-1000/0123456789ab");
        let cands_empty = select_unix_runtime_dir_posix(hash, 1000, Some("   "));
        assert_eq!(cands_empty[0], "/tmp/agy-acp-proxy-1000/0123456789ab");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let tmp = TempDir::new().expect("tempdir");
            let xdg_dir = tmp.path().join("xdg");
            std::fs::create_dir_all(&xdg_dir).expect("mkdir xdg");
            let data_dir = tmp.path().join("data");
            std::fs::create_dir_all(&data_dir).expect("mkdir data");

            let cands_unix =
                select_unix_runtime_dir_candidates(hash, 1000, Some(OsStr::new("/run/user/1000")));
            assert_eq!(
                cands_unix[0],
                std::path::PathBuf::from("/run/user/1000/agy-acp-proxy/0123456789ab")
            );

            let resolved = RuntimePaths::resolve_with_xdg(&data_dir, Some(xdg_dir.as_os_str()))
                .expect("resolve unix");
            resolved.ensure_runtime_dir().expect("ensure 0700");
            let mode = std::fs::symlink_metadata(&resolved.runtime_dir)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[cfg(windows)]
    fn is_lowercase_hex_len(value: &str, expected_len: usize) -> bool {
        value.len() == expected_len
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[test]
    fn windows_pipe_name_formatting_uses_user_and_data_dir_hashes() {
        let u1 = windows_user_hash_with(Some("Alice"), Some("CORP"));
        let u2 = windows_user_hash_with(Some("alice"), Some("corp"));
        let u3 = windows_user_hash_with(Some("Bob"), Some("CORP"));
        assert_eq!(u1.len(), 12);
        assert_eq!(u1, u2);
        assert_ne!(u1, u3);

        let pipe = format_windows_pipe_name(&u1, "0123456789ab", "0123456789abcdef");
        assert!(pipe.starts_with(r"\\.\pipe\agy-acp-proxy-"));
        assert!(pipe.ends_with("-0123456789ab-0123456789abcdef"));

        #[cfg(windows)]
        {
            let tmp = TempDir::new().expect("tempdir");
            let data_dir = tmp.path().join("pipe-pool");
            std::fs::create_dir_all(&data_dir).expect("mkdir");
            let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
            let lock = DaemonLockGuard::acquire(&paths).expect("lock");
            let generated = paths.new_windows_pipe_name(&lock).expect("new pipe name");
            let suffix = generated
                .strip_prefix(r"\\.\pipe\agy-acp-proxy-")
                .expect("windows pipe prefix");
            let parts: Vec<&str> = suffix.split('-').collect();
            assert_eq!(parts.len(), 3, "unexpected pipe name: {generated}");
            assert!(
                is_lowercase_hex_len(parts[0], 12),
                "expected 12 lowercase hex user hash, got '{}'",
                parts[0]
            );
            assert_eq!(parts[1], paths.data_dir_hash);
            assert!(
                is_lowercase_hex_len(parts[1], 12),
                "expected 12 lowercase hex data_dir_hash, got '{}'",
                parts[1]
            );
            assert!(
                is_lowercase_hex_len(parts[2], 16),
                "expected 16 lowercase hex boot_nonce, got '{}'",
                parts[2]
            );

            let generated_second = paths
                .new_windows_pipe_name(&lock)
                .expect("second pipe name");
            assert_ne!(generated, generated_second);
        }
    }

    #[tokio::test]
    async fn parallel_distinct_data_dirs_have_isolated_locks_discovery_and_endpoints() {
        let tmp = TempDir::new().expect("tempdir");
        let dir_a = tmp.path().join("pool-a");
        let dir_b = tmp.path().join("pool-b");
        std::fs::create_dir_all(&dir_a).expect("mkdir a");
        std::fs::create_dir_all(&dir_b).expect("mkdir b");

        let paths_a = RuntimePaths::resolve(&dir_a).expect("resolve a");
        let paths_b = RuntimePaths::resolve(&dir_b).expect("resolve b");

        assert_ne!(paths_a.data_dir_hash, paths_b.data_dir_hash);
        assert_ne!(paths_a.runtime_dir, paths_b.runtime_dir);
        assert_ne!(paths_a.daemon_lock, paths_b.daemon_lock);
        assert_ne!(paths_a.daemon_info, paths_b.daemon_info);

        let lock_a = DaemonLockGuard::acquire(&paths_a).expect("lock a");
        let lock_b = DaemonLockGuard::acquire(&paths_b).expect("lock b");

        // Second lock attempt on the same data_dir fails cleanly.
        assert!(matches!(
            DaemonLockGuard::acquire(&paths_a),
            Err(IpcError::DaemonAlreadyRunning)
        ));

        let token_a = generate_auth_token().expect("token a");
        let token_b = generate_auth_token().expect("token b");
        assert_eq!(token_a.len(), 64);
        assert_ne!(token_a, token_b);

        let server_a = IpcServer::bind(&paths_a, &lock_a, token_a.clone()).expect("bind a");
        let server_b = IpcServer::bind(&paths_b, &lock_b, token_b.clone()).expect("bind b");
        assert_ne!(server_a.endpoint(), server_b.endpoint());

        let info_a = build_discovery(&paths_a, server_a.endpoint().to_owned(), token_a);
        let info_b = build_discovery(&paths_b, server_b.endpoint().to_owned(), token_b);
        lock_a
            .write_discovery_info(&paths_a, &info_a)
            .expect("write a");
        lock_b
            .write_discovery_info(&paths_b, &info_b)
            .expect("write b");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            for paths in [&paths_a, &paths_b] {
                let info_mode = std::fs::symlink_metadata(&paths.daemon_info)
                    .expect("daemon.json meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(info_mode, 0o600);

                let sock_mode = std::fs::symlink_metadata(&paths.daemon_sock)
                    .expect("daemon.sock meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(sock_mode, 0o600);
            }
        }

        let shutdown_a = Arc::new(Notify::new());
        let shutdown_b = Arc::new(Notify::new());
        let handler_a = Arc::new(TestHandler::new(None));
        let handler_b = Arc::new(TestHandler::new(None));

        let task_a = tokio::spawn({
            let shutdown = Arc::clone(&shutdown_a);
            let handler = Arc::clone(&handler_a);
            async move {
                server_a
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });
        let task_b = tokio::spawn({
            let shutdown = Arc::clone(&shutdown_b);
            let handler = Arc::clone(&handler_b);
            async move {
                server_b
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        let read_a = read_daemon_info(&paths_a)
            .expect("read a")
            .expect("some info a");
        let read_b = read_daemon_info(&paths_b)
            .expect("read b")
            .expect("some info b");
        assert_eq!(read_a.ipc_endpoint, info_a.ipc_endpoint);
        assert_eq!(read_b.ipc_endpoint, info_b.ipc_endpoint);

        let client_a = IpcClient::connect(&read_a, IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect a");
        let client_b = IpcClient::connect(&read_b, IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect b");

        assert_eq!(
            client_a.request(IpcRequest::Ping).await.expect("ping a"),
            IpcResponse::Ok
        );
        assert_eq!(
            client_b.request(IpcRequest::Ping).await.expect("ping b"),
            IpcResponse::Ok
        );

        drop(client_a);
        drop(client_b);
        shutdown_a.notify_one();
        shutdown_b.notify_one();
        task_a.await.expect("join a").expect("server a ok");
        task_b.await.expect("join b").expect("server b ok");
    }

    #[tokio::test]
    async fn simultaneous_autostart_race_spawns_only_one_daemon_for_eight_clients() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("race-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = Arc::new(RuntimePaths::resolve(&data_dir).expect("resolve"));

        let spawn_count = Arc::new(AtomicUsize::new(0));
        let server_shutdown = Arc::new(Notify::new());
        let server_task = Arc::new(tokio::sync::Mutex::new(None));
        let barrier = Arc::new(Barrier::new(8));

        let mut handles = Vec::new();
        for idx in 0..8usize {
            let paths = Arc::clone(&paths);
            let spawn_count = Arc::clone(&spawn_count);
            let server_shutdown = Arc::clone(&server_shutdown);
            let server_task = Arc::clone(&server_task);
            let barrier = Arc::clone(&barrier);

            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let mut config = IpcClientConfig::new(IpcClientRole::AcpProxy);
                config.client_pid = 10_000 + idx as u32;
                let options = BootstrapOptions {
                    spawn_lock_timeout: Duration::from_secs(10),
                    startup_poll_timeout: Duration::from_secs(10),
                    poll_interval: Duration::from_millis(10),
                    ..BootstrapOptions::default()
                };

                ensure_daemon_connected_with(&paths, config, None, options, || {
                    let paths = Arc::clone(&paths);
                    let spawn_count = Arc::clone(&spawn_count);
                    let server_shutdown = Arc::clone(&server_shutdown);
                    let server_task = Arc::clone(&server_task);
                    async move {
                        spawn_count.fetch_add(1, Ordering::SeqCst);
                        // Simulate realistic startup latency while still holding `daemon.spawn.lock`.
                        let join = tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            let lock = DaemonLockGuard::acquire(&paths).expect("daemon lock");
                            let token = generate_auth_token().expect("token");
                            let server =
                                IpcServer::bind(&paths, &lock, token.clone()).expect("bind");
                            let info = build_discovery(&paths, server.endpoint().to_owned(), token);
                            lock.write_discovery_info(&paths, &info)
                                .expect("write discovery");
                            let handler = Arc::new(TestHandler::new(None));
                            let shutdown = Arc::clone(&server_shutdown);
                            let res = server
                                .serve_with_shutdown(handler, async move {
                                    shutdown.notified().await;
                                })
                                .await;
                            let _ = lock.cleanup_on_shutdown(&paths);
                            res
                        });
                        *server_task.lock().await = Some(join);
                        Ok(None)
                    }
                })
                .await
            }));
        }

        let mut clients = Vec::new();
        for handle in handles {
            let connected = handle.await.expect("join client task").expect("connected");
            assert_eq!(
                connected
                    .client
                    .request(IpcRequest::Ping)
                    .await
                    .expect("ping"),
                IpcResponse::Ok
            );
            clients.push(connected);
        }

        assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

        drop(clients);
        server_shutdown.notify_waiters();
        if let Some(join) = server_task.lock().await.take() {
            join.await.expect("join server").expect("server clean");
        }
    }

    #[tokio::test]
    async fn stale_discovery_and_socket_recovered_only_when_daemon_lock_unlocked() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("stale-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        paths.ensure_runtime_dir().expect("ensure runtime dir");

        #[cfg(unix)]
        let stale_endpoint = paths.daemon_sock.to_string_lossy().into_owned();
        #[cfg(windows)]
        let stale_endpoint =
            format_windows_pipe_name("000000000000", &paths.data_dir_hash, "0000000000000000");

        let stale_info = build_discovery(
            &paths,
            stale_endpoint,
            generate_auth_token().expect("token"),
        );
        write_daemon_info_atomic(&paths, &stale_info).expect("write stale info");
        #[cfg(unix)]
        {
            std::fs::write(&paths.daemon_sock, b"stale").expect("write stale sock");
        }

        // Guardrail: when `daemon.lock` IS held, cleanup MUST do nothing!
        let held_lock = DaemonLockGuard::acquire(&paths).expect("acquire lock");
        assert!(!cleanup_stale_if_unlocked(&paths).expect("check locked"));
        assert!(paths.daemon_info.exists());
        #[cfg(unix)]
        assert!(paths.daemon_sock.exists());
        drop(held_lock);

        // Now `daemon.lock` is released: cleanup removes stale artifacts cleanly.
        assert!(cleanup_stale_if_unlocked(&paths).expect("cleanup unlocked"));
        assert!(!paths.daemon_info.exists());
        #[cfg(unix)]
        assert!(!paths.daemon_sock.exists());

        // Also verify full recovery via `ensure_daemon_connected_with` from stale `daemon.json`.
        write_daemon_info_atomic(&paths, &stale_info).expect("re-write stale info");
        let server_shutdown = Arc::new(Notify::new());
        let server_task = Arc::new(tokio::sync::Mutex::new(None));
        let paths_arc = Arc::new(paths.clone());

        let connected = ensure_daemon_connected_with(
            &paths,
            IpcClientConfig::new(IpcClientRole::Cli),
            None,
            BootstrapOptions::default(),
            || {
                let paths = Arc::clone(&paths_arc);
                let server_shutdown = Arc::clone(&server_shutdown);
                let server_task = Arc::clone(&server_task);
                async move {
                    let lock = DaemonLockGuard::acquire(&paths).expect("daemon lock");
                    let token = generate_auth_token().expect("token");
                    let server = IpcServer::bind(&paths, &lock, token.clone()).expect("bind");
                    let info = build_discovery(&paths, server.endpoint().to_owned(), token);
                    lock.write_discovery_info(&paths, &info)
                        .expect("write info");
                    let handler = Arc::new(TestHandler::new(None));
                    let join = tokio::spawn(async move {
                        let _keep_lock = lock;
                        let shutdown = Arc::clone(&server_shutdown);
                        server
                            .serve_with_shutdown(handler, async move { shutdown.notified().await })
                            .await
                    });
                    *server_task.lock().await = Some(join);
                    Ok(None)
                }
            },
        )
        .await
        .expect("recover from stale daemon.json");

        assert_ne!(connected.discovery.auth_token, stale_info.auth_token);
        assert_eq!(
            connected
                .client
                .request(IpcRequest::Ping)
                .await
                .expect("ping"),
            IpcResponse::Ok
        );

        drop(connected);
        server_shutdown.notify_waiters();
        if let Some(join) = server_task.lock().await.take() {
            join.await.expect("join").expect("ok");
        }
    }

    #[tokio::test]
    async fn duplex_push_evict_account_lease_delivers_concurrently_with_requests() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("duplex-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let lock = DaemonLockGuard::acquire(&paths).expect("lock");
        let token = generate_auth_token().expect("token");
        let server = IpcServer::bind(&paths, &lock, token.clone()).expect("bind");
        let info = build_discovery(&paths, server.endpoint().to_owned(), token);

        let handler = Arc::new(TestHandler::new(Some(Duration::from_millis(25))));
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            let shutdown = Arc::clone(&shutdown);
            async move {
                server
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        let (client, mut push_rx) =
            IpcClient::connect_duplex(&info, IpcClientConfig::new(IpcClientRole::AcpProxy))
                .await
                .expect("connect duplex");

        // Send concurrent slow + fast requests while server pushes EvictAccountLease events.
        let mut req_tasks = Vec::new();
        for idx in 0..10usize {
            let c = client.clone();
            req_tasks.push(tokio::spawn(async move {
                if idx % 2 == 0 {
                    c.request(IpcRequest::GetSettings).await
                } else {
                    c.request(IpcRequest::Ping).await
                }
            }));
        }

        let senders = handler.active_senders();
        assert_eq!(senders.len(), 1);
        for i in 0..3 {
            senders[0]
                .send_push(IpcPushEvent::EvictAccountLease {
                    account_id: AccountId::from(format!("acct-{i}")),
                    reason: "refresh_auth".to_owned(),
                })
                .await
                .expect("send push");
        }

        for i in 0..3 {
            let event = tokio::time::timeout(Duration::from_secs(3), push_rx.recv())
                .await
                .expect("push timeout")
                .expect("push event");
            assert_eq!(
                event,
                IpcPushEvent::EvictAccountLease {
                    account_id: AccountId::from(format!("acct-{i}")),
                    reason: "refresh_auth".to_owned(),
                }
            );
        }

        for (idx, task) in req_tasks.into_iter().enumerate() {
            let resp = task.await.expect("join req").expect("ipc resp");
            if idx % 2 == 0 {
                assert!(matches!(resp, IpcResponse::Settings(_)));
            } else {
                assert_eq!(resp, IpcResponse::Ok);
            }
        }

        drop(client);
        shutdown.notify_waiters();
        server_task.await.expect("join server").expect("server ok");
    }

    #[tokio::test]
    async fn invalid_auth_token_rejected_and_eof_triggers_on_disconnect() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("auth-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let lock = DaemonLockGuard::acquire(&paths).expect("lock");
        let token = generate_auth_token().expect("token");
        let server = IpcServer::bind(&paths, &lock, token.clone()).expect("bind");
        let info = build_discovery(&paths, server.endpoint().to_owned(), token);

        let handler = Arc::new(TestHandler::new(None));
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            let shutdown = Arc::clone(&shutdown);
            async move {
                server
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        let bad_err = IpcClient::connect_to_endpoint(
            &info.ipc_endpoint,
            "wrong-token-0000000000000000000000000000000000000000000000000000",
            IpcClientConfig::new(IpcClientRole::Cli),
            None,
        )
        .await
        .expect_err("wrong token must be rejected");
        assert!(matches!(bad_err, IpcError::Unauthorized(_)));
        assert_eq!(handler.connects.load(Ordering::SeqCst), 0);
        assert_eq!(handler.disconnects.load(Ordering::SeqCst), 0);

        // Valid connection triggers on_connect, and dropping it triggers on_disconnect immediately.
        let client = IpcClient::connect(&info, IpcClientConfig::new(IpcClientRole::AcpProxy))
            .await
            .expect("valid auth");
        assert_eq!(handler.connects.load(Ordering::SeqCst), 1);
        assert_eq!(handler.disconnects.load(Ordering::SeqCst), 0);

        let notified = handler.disconnect_notify.notified();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("disconnect notification");
        assert_eq!(handler.disconnects.load(Ordering::SeqCst), 1);

        // Consecutive connections work seamlessly (exercises pre-created Windows pipe instances).
        for _ in 0..8 {
            let c = IpcClient::connect(&info, IpcClientConfig::new(IpcClientRole::Cli))
                .await
                .expect("consecutive connect");
            assert_eq!(
                c.request(IpcRequest::Ping).await.expect("ping"),
                IpcResponse::Ok
            );
        }

        shutdown.notify_waiters();
        server_task.await.expect("join").expect("ok");
    }

    #[tokio::test]
    async fn framing_rejects_oversized_ndjson_lines_and_malformed_frames() {
        use tokio::io::AsyncWriteExt as _;

        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (mut reader, mut writer) = split_ipc_stream(server_side, 128);
        let (_c_reader, mut c_writer) = split_ipc_stream(client_side, 1024);

        let oversized = IpcEnvelope {
            id: 1,
            payload: IpcMessageKind::Request(IpcRequest::DeleteSession {
                session_id: "x".repeat(256),
            }),
        };
        assert!(matches!(
            writer.send_envelope(&oversized).await,
            Err(IpcError::Protocol(_))
        ));

        c_writer
            .send_envelope(&oversized)
            .await
            .expect("client sends >128 bytes");
        assert!(matches!(
            reader.next_envelope().await,
            Err(IpcError::Protocol(_))
        ));

        let (mut raw_client, raw_server) = tokio::io::duplex(64 * 1024);
        let (mut raw_reader, _raw_writer) = split_ipc_stream(raw_server, 1024);

        raw_client
            .write_all(b"{not-json\n")
            .await
            .expect("write malformed json");
        assert!(matches!(
            raw_reader.next_envelope().await,
            Err(IpcError::Json(_))
        ));

        raw_client
            .write_all(b"\n")
            .await
            .expect("write empty frame");
        assert!(matches!(
            raw_reader.next_envelope().await,
            Err(IpcError::Protocol(_))
        ));

        raw_client
            .write_all(b"   \n")
            .await
            .expect("write whitespace frame");
        assert!(matches!(
            raw_reader.next_envelope().await,
            Err(IpcError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn detached_process_spawn_smoke_succeeds() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("detached-smoke");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");

        #[cfg(windows)]
        let (exe, args) = (
            std::path::PathBuf::from("cmd.exe"),
            vec![
                std::ffi::OsString::from("/C"),
                std::ffi::OsString::from("exit 0"),
            ],
        );
        #[cfg(unix)]
        let (exe, args) = (
            std::path::PathBuf::from("/bin/sh"),
            vec![
                std::ffi::OsString::from("-c"),
                std::ffi::OsString::from("exit 0"),
            ],
        );

        let mut proc_handle = spawn_detached_daemon(&paths, &exe, &args).expect("spawn detached");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = proc_handle.try_wait().expect("try_wait") {
                assert!(status.success());
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "detached smoke command timed out"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn spawn_lock_timeout_and_push_channel_helper_work() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("lock-timeout");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");

        let guard = SpawnLockGuard::acquire(&paths, Duration::from_secs(1))
            .await
            .expect("first spawn lock");
        let err = SpawnLockGuard::acquire(&paths, Duration::from_millis(60))
            .await
            .expect_err("second spawn lock should time out");
        assert!(matches!(err, IpcError::SpawnLockTimeout { .. }));
        drop(guard);

        let (tx, _rx) = mpsc::channel::<IpcPushEvent>(4);
        assert!(!tx.is_closed());
    }

    #[test]
    fn atomic_discovery_leaves_no_temp_files_and_validates_hash_and_pid() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("atomic-pool");
        let other_dir = tmp.path().join("other-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        std::fs::create_dir_all(&other_dir).expect("mkdir other");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let other_paths = RuntimePaths::resolve(&other_dir).expect("resolve other");

        let token = generate_auth_token().expect("token");
        assert!(constant_time_eq_token(&token, &token));
        assert!(!constant_time_eq_token(&token, "short"));

        let info = build_discovery(&paths, "endpoint-1".to_owned(), token.clone());
        write_daemon_info_atomic(&paths, &info).expect("write first");
        let info2 = build_discovery(&paths, "endpoint-2".to_owned(), token);
        write_daemon_info_atomic(&paths, &info2).expect("overwrite atomic");

        let read_back = read_daemon_info(&paths)
            .expect("read")
            .expect("some discovery");
        assert_eq!(read_back.ipc_endpoint, "endpoint-2");

        // Ensure no `.tmp-*` files remain in runtime_dir.
        let tmp_leftovers: Vec<_> = std::fs::read_dir(&paths.runtime_dir)
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains("daemon.json.tmp-")
            })
            .collect();
        assert!(tmp_leftovers.is_empty());

        // Mismatched hash in another pool's runtime dir must be rejected.
        write_daemon_info_atomic(&other_paths, &info2).expect("write mismatched");
        assert!(matches!(
            read_daemon_info(&other_paths),
            Err(IpcError::InvalidDiscoveryInfo(_))
        ));

        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));
    }

    #[tokio::test]
    async fn server_rejects_non_hello_and_handshake_timeout() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("handshake-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let lock = DaemonLockGuard::acquire(&paths).expect("lock");
        let token = generate_auth_token().expect("token");
        let server_cfg = IpcServerConfig {
            handshake_timeout: Duration::from_millis(80),
            ..IpcServerConfig::default()
        };
        let server = IpcServer::bind_with_config(&paths, &lock, token, server_cfg).expect("bind");
        let endpoint = server.endpoint().to_owned();

        let handler = Arc::new(TestHandler::new(None));
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            let shutdown = Arc::clone(&shutdown);
            async move {
                server
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        // 1. Send `Ping` before `Hello` -> server returns InvalidRequest and closes.
        #[cfg(unix)]
        let raw_stream = tokio::net::UnixStream::connect(&endpoint)
            .await
            .expect("connect unix");
        #[cfg(windows)]
        let raw_stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&endpoint)
            .expect("connect pipe");

        let (mut r, mut w) = split_ipc_stream(raw_stream, MAX_IPC_LINE_BYTES);
        w.send_envelope(&IpcEnvelope {
            id: 7,
            payload: IpcMessageKind::Request(IpcRequest::Ping),
        })
        .await
        .expect("send ping");
        let reply = r
            .next_envelope()
            .await
            .expect("read reply")
            .expect("error frame");
        assert!(matches!(
            reply.payload,
            IpcMessageKind::Response(IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            })
        ));
        assert!(
            r.next_envelope().await.is_err() || r.next_envelope().await.ok().flatten().is_none()
        );

        // 2. Connect and stay silent -> server times out handshake cleanly.
        #[cfg(unix)]
        let silent_stream = tokio::net::UnixStream::connect(&endpoint)
            .await
            .expect("connect unix silent");
        #[cfg(windows)]
        let silent_stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&endpoint)
            .expect("connect pipe silent");

        let (mut sr, _sw) = split_ipc_stream(silent_stream, MAX_IPC_LINE_BYTES);
        let closed = tokio::time::timeout(Duration::from_secs(2), sr.next_envelope())
            .await
            .expect("handshake timeout should close stream");
        assert!(matches!(closed, Ok(None) | Err(_)));
        assert_eq!(handler.connects.load(Ordering::SeqCst), 0);

        shutdown.notify_waiters();
        server_task.await.expect("join").expect("ok");
    }

    #[tokio::test]
    async fn bootstrap_fast_path_skips_spawn_and_fails_fast_on_premature_exit() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("bootstrap-edge");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");

        // Premature non-zero exit fails fast instead of waiting 15s timeout.
        #[cfg(windows)]
        let (exe, fail_args) = (
            std::path::PathBuf::from("cmd.exe"),
            vec![
                std::ffi::OsString::from("/C"),
                std::ffi::OsString::from("exit 42"),
            ],
        );
        #[cfg(unix)]
        let (exe, fail_args) = (
            std::path::PathBuf::from("/bin/sh"),
            vec![
                std::ffi::OsString::from("-c"),
                std::ffi::OsString::from("exit 42"),
            ],
        );

        let opts = BootstrapOptions {
            startup_poll_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_millis(10),
            ..BootstrapOptions::default()
        };
        let fail_err = ensure_daemon_connected_with(
            &paths,
            IpcClientConfig::new(IpcClientRole::Cli),
            None,
            opts.clone(),
            || async { spawn_detached_daemon(&paths, &exe, &fail_args).map(Some) },
        )
        .await
        .expect_err("premature non-zero daemon exit must fail fast");
        assert!(matches!(fail_err, IpcError::DaemonSpawnFailed(_)));

        // When daemon is already alive, fast-path connects without calling spawn callback.
        let lock = DaemonLockGuard::acquire(&paths).expect("lock");
        let token = generate_auth_token().expect("token");
        let server = IpcServer::bind(&paths, &lock, token.clone()).expect("bind");
        let info = build_discovery(&paths, server.endpoint().to_owned(), token);
        lock.write_discovery_info(&paths, &info).expect("write");

        let handler = Arc::new(TestHandler::new(None));
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            let shutdown = Arc::clone(&shutdown);
            async move {
                server
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        let spawned = Arc::new(AtomicUsize::new(0));
        let connected = ensure_daemon_connected_with(
            &paths,
            IpcClientConfig::new(IpcClientRole::Cli),
            None,
            opts,
            || {
                let spawned = Arc::clone(&spawned);
                async move {
                    spawned.fetch_add(1, Ordering::SeqCst);
                    Ok(None)
                }
            },
        )
        .await
        .expect("fast path connect");
        assert_eq!(spawned.load(Ordering::SeqCst), 0);
        assert_eq!(
            connected
                .client
                .request(IpcRequest::Ping)
                .await
                .expect("ping"),
            IpcResponse::Ok
        );

        drop(connected);
        shutdown.notify_waiters();
        server_task.await.expect("join").expect("ok");
    }

    #[tokio::test]
    async fn ipc_client_is_connected_turns_false_immediately_on_server_drop() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("drop-connected");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let lock = DaemonLockGuard::acquire(&paths).expect("lock");
        let token = generate_auth_token().expect("token");
        let server = IpcServer::bind(&paths, &lock, token.clone()).expect("bind");
        let info = build_discovery(&paths, server.endpoint().to_owned(), token);

        let handler = Arc::new(TestHandler::new(None));
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            let shutdown = Arc::clone(&shutdown);
            async move {
                server
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        let client = IpcClient::connect(&info, IpcClientConfig::new(IpcClientRole::AcpProxy))
            .await
            .expect("connect");
        assert!(client.is_connected());

        // Shut down server while client is completely idle (no writes sent).
        shutdown.notify_waiters();
        server_task.await.expect("join").expect("server ok");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while client.is_connected() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "client.is_connected() stayed true after server EOF"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Subsequent request fails immediately with Disconnected (never waiting 60s request_timeout).
        let started = std::time::Instant::now();
        let err = client
            .request(IpcRequest::Ping)
            .await
            .expect_err("ping on closed client must fail");
        assert!(matches!(err, IpcError::Disconnected));
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "expected immediate fail-fast, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn ipc_client_writer_error_symmetrically_closes_push_stream() {
        use std::io::{self, ErrorKind};
        use std::pin::Pin;
        use std::sync::atomic::AtomicBool;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct FailAfterHandshakeStream {
            inner: tokio::io::DuplexStream,
            fail_writes: Arc<AtomicBool>,
        }

        impl AsyncRead for FailAfterHandshakeStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for FailAfterHandshakeStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_writes.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::BrokenPipe,
                        "injected write failure",
                    )));
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.fail_writes.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::BrokenPipe,
                        "injected flush failure",
                    )));
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (client_duplex, server_duplex) = tokio::io::duplex(16 * 1024);
        let fail_writes = Arc::new(AtomicBool::new(false));
        let wrapped = FailAfterHandshakeStream {
            inner: client_duplex,
            fail_writes: Arc::clone(&fail_writes),
        };

        // Keep server side alive & silent after sending HelloAck so reader would otherwise block forever.
        let server_task = tokio::spawn(async move {
            let (mut r, mut w) = split_ipc_stream(server_duplex, MAX_IPC_LINE_BYTES);
            let hello = r.next_envelope().await.expect("read hello").expect("hello");
            let ack = IpcEnvelope {
                id: hello.id,
                payload: IpcMessageKind::Response(IpcResponse::HelloAck {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    daemon_pid: std::process::id(),
                    binary_version: PROXY_BINARY_VERSION.to_owned(),
                    binary_fingerprint: Some("f".repeat(64)),
                    capabilities: vec![IPC_CAP_DRAIN_CLIENTS.to_owned()],
                }),
            };
            w.send_envelope(&ack).await.expect("send ack");
            // Keep both halves alive until task is aborted.
            std::future::pending::<()>().await;
            drop((r, w));
        });

        let (push_tx, mut push_rx) = mpsc::channel(8);
        let client = IpcClient::from_stream(
            wrapped,
            "tok",
            IpcClientConfig::new(IpcClientRole::AcpProxy),
            Some(push_tx),
        )
        .await
        .expect("handshake");
        assert!(client.is_connected());

        // Inject write error while server read half stays open.
        fail_writes.store(true, Ordering::Release);
        let err = client
            .request(IpcRequest::Ping)
            .await
            .expect_err("write error must fail request");
        assert!(matches!(err, IpcError::Disconnected));
        assert!(!client.is_connected());

        // Writer cancellation must immediately terminate reader and close push_rx.
        let next_push = tokio::time::timeout(Duration::from_secs(2), push_rx.recv())
            .await
            .expect("push_rx must close promptly on writer failure");
        assert!(next_push.is_none());

        server_task.abort();
    }

    #[tokio::test]
    async fn writer_error_cancels_reader_even_when_push_channel_is_full() {
        use std::io::{self, ErrorKind};
        use std::pin::Pin;
        use std::sync::atomic::AtomicBool;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct FailAfterHandshakeStream {
            inner: tokio::io::DuplexStream,
            fail_writes: Arc<AtomicBool>,
        }

        impl AsyncRead for FailAfterHandshakeStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for FailAfterHandshakeStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_writes.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::BrokenPipe,
                        "injected write failure",
                    )));
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.fail_writes.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::BrokenPipe,
                        "injected flush failure",
                    )));
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (client_duplex, server_duplex) = tokio::io::duplex(16 * 1024);
        let fail_writes = Arc::new(AtomicBool::new(false));
        let wrapped = FailAfterHandshakeStream {
            inner: client_duplex,
            fail_writes: Arc::clone(&fail_writes),
        };

        let pushes_sent = Arc::new(Notify::new());
        let pushes_sent_srv = Arc::clone(&pushes_sent);
        let server_task = tokio::spawn(async move {
            let (mut r, mut w) = split_ipc_stream(server_duplex, MAX_IPC_LINE_BYTES);
            let hello = r.next_envelope().await.expect("read hello").expect("hello");
            let ack = IpcEnvelope {
                id: hello.id,
                payload: IpcMessageKind::Response(IpcResponse::HelloAck {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    daemon_pid: std::process::id(),
                    binary_version: PROXY_BINARY_VERSION.to_owned(),
                    binary_fingerprint: Some("f".repeat(64)),
                    capabilities: vec![IPC_CAP_DRAIN_CLIENTS.to_owned()],
                }),
            };
            w.send_envelope(&ack).await.expect("send ack");

            // Send 2 push frames into a capacity-1 push_rx so the reader blocks on the 2nd send.
            for _ in 0..2 {
                let push = IpcEnvelope {
                    id: 0,
                    payload: IpcMessageKind::Push(IpcPushEvent::CatalogOrSettingsUpdated),
                };
                w.send_envelope(&push).await.expect("send push");
            }
            pushes_sent_srv.notify_one();
            std::future::pending::<()>().await;
            drop((r, w));
        });

        let (push_tx, mut push_rx) = mpsc::channel(1);
        let push_tx_watcher = push_tx.clone();
        let client = IpcClient::from_stream(
            wrapped,
            "tok",
            IpcClientConfig::new(IpcClientRole::AcpProxy),
            Some(push_tx),
        )
        .await
        .expect("handshake");

        // Wait until the server has sent both pushes and the first push fills the capacity-1 channel.
        pushes_sent.notified().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while push_tx_watcher.capacity() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("push channel should become full");
        // Drop our watcher clone so only the reader task holds a Sender; when reader exits,
        // `push_rx` will observe closure right after the 1 buffered item.
        drop(push_tx_watcher);
        // Yield briefly so the reader advances to the 2nd push frame and parks on `tx.send(event)`.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Inject write error while `push_rx` is still full and undrained.
        fail_writes.store(true, Ordering::Release);
        let err = client
            .request(IpcRequest::Ping)
            .await
            .expect_err("write error must fail request");
        assert!(matches!(err, IpcError::Disconnected));
        assert!(!client.is_connected());

        // Drain the single buffered push item; reader must have exited already so the very next
        // recv returns `None` immediately (without the 2nd push hanging teardown).
        let first = tokio::time::timeout(Duration::from_secs(2), push_rx.recv())
            .await
            .expect("buffered push available");
        assert!(matches!(
            first,
            Some(IpcPushEvent::CatalogOrSettingsUpdated)
        ));
        let closed = tokio::time::timeout(Duration::from_secs(2), push_rx.recv())
            .await
            .expect("reader must exit promptly despite full push_rx");
        assert!(closed.is_none());

        server_task.abort();
    }

    #[tokio::test]
    async fn hello_ack_advertises_fingerprint_and_capabilities() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("hello-ack-caps");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        let paths = RuntimePaths::resolve(&data_dir).expect("resolve");
        let lock = DaemonLockGuard::acquire(&paths).expect("lock");
        let token = generate_auth_token().expect("token");
        let custom_cfg = IpcServerConfig {
            binary_version: "9.9.9-test".to_owned(),
            binary_fingerprint: Some("ab".repeat(32)),
            capabilities: vec![IPC_CAP_DRAIN_CLIENTS.to_owned()],
            ..IpcServerConfig::default()
        };
        let server =
            IpcServer::bind_with_config(&paths, &lock, token.clone(), custom_cfg).expect("bind");
        let info = build_discovery(&paths, server.endpoint().to_owned(), token);

        let handler = Arc::new(TestHandler::new(None));
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            let shutdown = Arc::clone(&shutdown);
            async move {
                server
                    .serve_with_shutdown(handler, async move { shutdown.notified().await })
                    .await
            }
        });

        let client = IpcClient::connect(&info, IpcClientConfig::new(IpcClientRole::Cli))
            .await
            .expect("connect");
        let ack = client.hello_ack();
        assert_eq!(ack.binary_version, "9.9.9-test");
        assert_eq!(
            ack.binary_fingerprint.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert!(ack.supports_capability(IPC_CAP_DRAIN_CLIENTS));
        assert!(!ack.supports_capability("unknown_cap"));

        drop(client);
        shutdown.notify_waiters();
        server_task.await.expect("join").expect("ok");
    }

    #[test]
    fn process_status_treats_zombie_and_dead_as_not_alive() {
        assert!(!is_process_status_alive(sysinfo::ProcessStatus::Zombie));
        assert!(!is_process_status_alive(sysinfo::ProcessStatus::Dead));
        assert!(is_process_status_alive(sysinfo::ProcessStatus::Run));
        assert!(is_process_status_alive(sysinfo::ProcessStatus::Sleep));

        let pid = std::process::id();
        let start = process_start_time_secs(pid).expect("current pid start time");
        assert!(is_same_process_alive(pid, None));
        assert!(is_same_process_alive(pid, Some(start)));
        assert!(!is_same_process_alive(pid, Some(start.wrapping_add(12345))));
        assert!(!is_same_process_alive(0, None));
        assert_eq!(process_start_time_secs(0), None);
    }

    #[test]
    fn is_allowed_proxy_exe_path_matches_only_proxy_and_shim_names() {
        use std::path::Path;

        for allowed in [
            "/usr/local/bin/agy-acp-proxy",
            "/tools/agy-acp-proxy.exe",
            "/home/alice/.local/share/agy-acp-proxy/bin/agy",
            "/data/bin/agy.exe",
            "/opt/antigravity/antigravity",
            "/tools/ANTIGRAVITY.EXE",
            "/data/bin/.agy.exe.old-1234abcd",
            "/tmp/bin/.agy.old-1234",
            "/local/bin/.agy-acp-proxy.exe.old-abcd",
            "/usr/local/bin/.agy-acp-proxy.old-9999",
            "/usr/local/bin/agy-acp-proxy (deleted)",
            "/home/alice/.local/share/agy-acp-proxy/bin/agy (deleted)",
        ] {
            assert!(
                is_allowed_proxy_exe_path(Path::new(allowed)),
                "expected allowed proxy exe path: {allowed}"
            );
        }

        #[cfg(windows)]
        for allowed_win in [
            r"C:\Users\Alice\bin\agy-acp-proxy.exe",
            r"C:\Users\Alice\AppData\Local\agy-acp-proxy\bin\agy.exe",
            r"C:\Tools\ANTIGRAVITY.EXE",
            r"C:\Users\Alice\AppData\Local\agy-acp-proxy\bin\.agy.exe.old-1234abcd",
            r"C:\Users\Alice\.local\bin\.agy-acp-proxy.exe.old-abcd",
        ] {
            assert!(
                is_allowed_proxy_exe_path(Path::new(allowed_win)),
                "expected allowed Windows proxy exe path: {allowed_win}"
            );
        }

        for rejected in [
            "",
            "/windows/system32/notepad.exe",
            "/usr/bin/python",
            "/bin/bash",
            "/tools/agy-other.exe",
            "/target/debug/deps/e2e-abc123.exe",
            "/tmp/target/debug/deps/cli_smoke-deadbeef",
        ] {
            assert!(
                !is_allowed_proxy_exe_path(Path::new(rejected)),
                "expected rejected exe path: {rejected}"
            );
        }

        #[cfg(windows)]
        for rejected_win in [
            r"C:\Windows\System32\notepad.exe",
            r"C:\Tools\agy-other.exe",
            r"C:\target\debug\deps\e2e-abc123.exe",
        ] {
            assert!(
                !is_allowed_proxy_exe_path(Path::new(rejected_win)),
                "expected rejected Windows exe path: {rejected_win}"
            );
        }

        // On Unix, a backslash is a literal filename byte, never a directory separator.
        #[cfg(not(windows))]
        assert!(!is_allowed_proxy_exe_path(Path::new(r"/tmp/evil\agy")));

        // The cargo test runner executable is never an allowed proxy exe.
        assert_eq!(process_identity_if_allowed_proxy(std::process::id()), None);
        assert_eq!(process_identity_if_allowed_proxy(0), None);
    }
}
