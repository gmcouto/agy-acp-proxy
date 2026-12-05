//! Cross-platform duplex IPC server (Unix domain sockets / Windows named pipes).

use std::fmt;
use std::future::Future;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use agy_proxy_core::{
    IPC_CAP_DRAIN_CLIENTS, IPC_PROTOCOL_VERSION, IpcClientRole, IpcEnvelope, IpcErrorCode,
    IpcMessageKind, IpcPushEvent, IpcRequest, IpcResponse, PROXY_BINARY_VERSION,
    current_executable_fingerprint,
};

use crate::discovery::{DaemonLockGuard, constant_time_eq_token};
use crate::error::IpcError;
use crate::paths::RuntimePaths;
use crate::transport::{MAX_IPC_LINE_BYTES, split_ipc_stream};

/// Opaque per-connection identifier assigned by [`IpcServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionId(pub u64);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn-{}", self.0)
    }
}

/// Authenticated peer identity passed to [`IpcServerHandler`] callbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcClientInfo {
    /// Server-assigned connection identifier.
    pub conn_id: ConnectionId,
    /// Client PID reported in [`IpcRequest::Hello`].
    pub client_pid: u32,
    /// Client role reported in [`IpcRequest::Hello`].
    pub client_role: IpcClientRole,
}

/// Cloneable sender handle allowing the daemon to push unsolicited [`IpcPushEvent`] frames
/// (such as `EvictAccountLease`) to a specific connected IPC client at any time.
#[derive(Debug, Clone)]
pub struct IpcConnectionSender {
    conn_id: ConnectionId,
    outbound_tx: mpsc::Sender<IpcEnvelope>,
}

impl IpcConnectionSender {
    /// Returns the connection identifier associated with this sender.
    pub fn conn_id(&self) -> ConnectionId {
        self.conn_id
    }

    /// Returns `true` if the underlying connection has already closed.
    pub fn is_closed(&self) -> bool {
        self.outbound_tx.is_closed()
    }

    /// Queues an unsolicited push notification (`id = 0`) to this client.
    pub async fn send_push(&self, event: IpcPushEvent) -> Result<(), IpcError> {
        let envelope = IpcEnvelope {
            id: 0,
            payload: IpcMessageKind::Push(event),
        };
        self.outbound_tx
            .send(envelope)
            .await
            .map_err(|_| IpcError::ChannelClosed(format!("connection {} closed", self.conn_id)))
    }

    /// Attempts to queue an unsolicited push notification without awaiting.
    pub fn try_send_push(&self, event: IpcPushEvent) -> Result<(), IpcError> {
        let envelope = IpcEnvelope {
            id: 0,
            payload: IpcMessageKind::Push(event),
        };
        self.outbound_tx
            .try_send(envelope)
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => IpcError::ChannelClosed(format!(
                    "connection {} outbound queue full",
                    self.conn_id
                )),
                mpsc::error::TrySendError::Closed(_) => {
                    IpcError::ChannelClosed(format!("connection {} closed", self.conn_id))
                }
            })
    }
}

/// Tunable parameters for [`IpcServer`].
#[derive(Debug, Clone)]
pub struct IpcServerConfig {
    /// Maximum wait for the initial authenticated [`IpcRequest::Hello`] frame.
    pub handshake_timeout: Duration,
    /// Maximum concurrent in-flight requests handled per client connection.
    pub max_concurrent_requests_per_connection: usize,
    /// Maximum NDJSON line size in bytes (defaults to 16 MiB).
    pub max_line_bytes: usize,
    /// Bounded outbound queue depth per connection.
    pub outbound_queue_capacity: usize,
    /// Binary version string advertised in [`IpcResponse::HelloAck`].
    pub binary_version: String,
    /// Executable SHA-256 hex fingerprint advertised in [`IpcResponse::HelloAck`].
    pub binary_fingerprint: Option<String>,
    /// IPC capability tokens advertised in [`IpcResponse::HelloAck`].
    pub capabilities: Vec<String>,
}

impl Default for IpcServerConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            max_concurrent_requests_per_connection: 64,
            max_line_bytes: MAX_IPC_LINE_BYTES,
            outbound_queue_capacity: 256,
            binary_version: PROXY_BINARY_VERSION.to_owned(),
            binary_fingerprint: current_executable_fingerprint(),
            capabilities: vec![IPC_CAP_DRAIN_CLIENTS.to_owned()],
        }
    }
}

/// Async server callback trait implemented by `daemon` (and test servers).
pub trait IpcServerHandler: Send + Sync + 'static {
    /// Invoked once [`IpcRequest::Hello`] passes authentication and before `HelloAck` is sent.
    fn on_connect(
        &self,
        _client: IpcClientInfo,
        _sender: IpcConnectionSender,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Handles a single authenticated request on `client` and returns its [`IpcResponse`].
    fn handle_request(
        &self,
        client: &IpcClientInfo,
        request: IpcRequest,
    ) -> impl Future<Output = IpcResponse> + Send;

    /// Invoked immediately upon EOF, stream error, or shutdown so connection-scoped locks and
    /// account leases can be released right away.
    fn on_disconnect(&self, _conn_id: ConnectionId) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// Bound local IPC server listening on a Unix domain socket or Windows Named Pipe.
pub struct IpcServer {
    endpoint: String,
    auth_token: Arc<str>,
    config: IpcServerConfig,
    next_conn_id: AtomicU64,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(windows)]
    first_pipe_server: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl fmt::Debug for IpcServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcServer")
            .field("endpoint", &self.endpoint)
            .field("auth_token", &"[REDACTED]")
            .field("config", &self.config)
            .finish()
    }
}

impl IpcServer {
    /// Binds a local IPC server using default configuration.
    ///
    /// Requiring `&DaemonLockGuard` enforces at compile time that `daemon.lock` is held before
    /// cleaning stale sockets or generating a per-boot Windows Named Pipe.
    pub fn bind(
        paths: &RuntimePaths,
        lock: &DaemonLockGuard,
        auth_token: impl Into<String>,
    ) -> Result<Self, IpcError> {
        Self::bind_with_config(paths, lock, auth_token, IpcServerConfig::default())
    }

    /// Binds a local IPC server with custom [`IpcServerConfig`].
    pub fn bind_with_config(
        paths: &RuntimePaths,
        lock: &DaemonLockGuard,
        auth_token: impl Into<String>,
        config: IpcServerConfig,
    ) -> Result<Self, IpcError> {
        if lock.path() != paths.daemon_lock {
            return Err(IpcError::Protocol(
                "DaemonLockGuard does not belong to the target RuntimePaths".to_owned(),
            ));
        }

        let token = auth_token.into();
        if token.trim().is_empty() {
            return Err(IpcError::Unauthorized(
                "IPC server auth_token must not be empty".to_owned(),
            ));
        }

        paths.ensure_runtime_dir()?;

        #[cfg(unix)]
        {
            match std::fs::remove_file(&paths.daemon_sock) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(IpcError::Io(err)),
            }

            let listener = tokio::net::UnixListener::bind(&paths.daemon_sock)?;
            crate::discovery::enforce_unix_file_mode(&paths.daemon_sock, 0o600)?;
            let endpoint = paths.daemon_sock.to_string_lossy().into_owned();

            Ok(Self {
                endpoint,
                auth_token: Arc::from(token),
                config,
                next_conn_id: AtomicU64::new(1),
                listener,
                socket_path: paths.daemon_sock.clone(),
            })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            let endpoint = paths.new_windows_pipe_name(lock)?;
            let first_pipe_server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&endpoint)?;

            Ok(Self {
                endpoint,
                auth_token: Arc::from(token),
                config,
                next_conn_id: AtomicU64::new(1),
                first_pipe_server,
            })
        }
    }

    /// Returns the bound IPC endpoint (`daemon.sock` path on Unix, `\\.\pipe\...` on Windows).
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Runs the accept loop indefinitely until an unrecoverable listener error occurs.
    pub async fn serve<H: IpcServerHandler>(self, handler: Arc<H>) -> Result<(), IpcError> {
        self.serve_with_shutdown(handler, std::future::pending::<()>())
            .await
    }

    /// Runs the accept loop until `shutdown` resolves, then signals active connections to drain.
    pub async fn serve_with_shutdown<H, F>(
        self,
        handler: Arc<H>,
        shutdown: F,
    ) -> Result<(), IpcError>
    where
        H: IpcServerHandler,
        F: Future<Output = ()> + Send,
    {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut conn_tasks = JoinSet::new();
        tokio::pin!(shutdown);

        #[cfg(unix)]
        let accept_res = self
            .run_unix_accept_loop(&handler, &shutdown_rx, &mut conn_tasks, &mut shutdown)
            .await;

        #[cfg(windows)]
        let accept_res = self
            .run_windows_accept_loop(&handler, &shutdown_rx, &mut conn_tasks, &mut shutdown)
            .await;

        let _ = shutdown_tx.send(true);

        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !conn_tasks.is_empty() {
            match tokio::time::timeout_at(drain_deadline, conn_tasks.join_next()).await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    conn_tasks.abort_all();
                    break;
                }
            }
        }

        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }

        accept_res
    }

    #[cfg(unix)]
    async fn run_unix_accept_loop<H, F>(
        &self,
        handler: &Arc<H>,
        shutdown_rx: &watch::Receiver<bool>,
        conn_tasks: &mut JoinSet<()>,
        shutdown: &mut std::pin::Pin<&mut F>,
    ) -> Result<(), IpcError>
    where
        H: IpcServerHandler,
        F: Future<Output = ()> + Send,
    {
        loop {
            reap_finished_tasks(conn_tasks);

            let stream = tokio::select! {
                biased;
                _ = &mut *shutdown => break,
                res = self.listener.accept() => match res {
                    Ok((stream, _addr)) => stream,
                    Err(err) => {
                        tracing::warn!(error = %err, "Unix IPC listener accept failed");
                        return Err(IpcError::Io(err));
                    }
                },
            };

            let conn_id = ConnectionId(self.next_conn_id.fetch_add(1, Ordering::Relaxed));
            let expected_token = Arc::clone(&self.auth_token);
            let config = self.config.clone();
            let handler = Arc::clone(handler);
            let conn_shutdown = shutdown_rx.clone();
            conn_tasks.spawn(async move {
                handle_connection(
                    stream,
                    conn_id,
                    expected_token,
                    config,
                    handler,
                    conn_shutdown,
                )
                .await;
            });
        }
        Ok(())
    }

    #[cfg(windows)]
    async fn run_windows_accept_loop<H, F>(
        self,
        handler: &Arc<H>,
        shutdown_rx: &watch::Receiver<bool>,
        conn_tasks: &mut JoinSet<()>,
        shutdown: &mut std::pin::Pin<&mut F>,
    ) -> Result<(), IpcError>
    where
        H: IpcServerHandler,
        F: Future<Output = ()> + Send,
    {
        use tokio::net::windows::named_pipe::ServerOptions;

        let endpoint = self.endpoint;
        let auth_token = self.auth_token;
        let config = self.config;
        let next_conn_id = self.next_conn_id;
        let mut current_server = self.first_pipe_server;

        loop {
            reap_finished_tasks(conn_tasks);

            let connect_res = tokio::select! {
                biased;
                _ = &mut *shutdown => break,
                res = current_server.connect() => res,
            };

            // Pre-create the NEXT pipe server instance BEFORE spawning the accepted connection's
            // handler task so consecutive clients never hit a missing pipe window.
            let next_server = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&endpoint)?;
            let connected_stream = std::mem::replace(&mut current_server, next_server);

            if let Err(err) = connect_res {
                tracing::debug!(error = %err, "NamedPipeServer::connect returned error before handshake");
                drop(connected_stream);
                continue;
            }

            let conn_id = ConnectionId(next_conn_id.fetch_add(1, Ordering::Relaxed));
            let expected_token = Arc::clone(&auth_token);
            let conn_config = config.clone();
            let conn_handler = Arc::clone(handler);
            let conn_shutdown = shutdown_rx.clone();
            conn_tasks.spawn(async move {
                handle_connection(
                    connected_stream,
                    conn_id,
                    expected_token,
                    conn_config,
                    conn_handler,
                    conn_shutdown,
                )
                .await;
            });
        }

        drop(current_server);
        Ok(())
    }
}

fn reap_finished_tasks(tasks: &mut JoinSet<()>) {
    while tasks.try_join_next().is_some() {}
}

async fn handle_connection<S, H>(
    stream: S,
    conn_id: ConnectionId,
    expected_token: Arc<str>,
    config: IpcServerConfig,
    handler: Arc<H>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
    H: IpcServerHandler,
{
    let (mut reader, mut writer) = split_ipc_stream(stream, config.max_line_bytes);

    let handshake_frame = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return,
        res = tokio::time::timeout(config.handshake_timeout, reader.next_envelope()) => res,
    };

    let (hello_id, client_info) = match handshake_frame {
        Err(_elapsed) => {
            tracing::debug!(conn_id = %conn_id, "IPC client timed out during Hello handshake");
            return;
        }
        Ok(Ok(None)) => return,
        Ok(Ok(Some(env))) => match env.payload {
            IpcMessageKind::Request(IpcRequest::Hello {
                auth_token,
                client_pid,
                client_role,
                protocol_version,
            }) => {
                if !constant_time_eq_token(&auth_token, &expected_token) {
                    let err_env = IpcEnvelope {
                        id: env.id,
                        payload: IpcMessageKind::Response(IpcResponse::Error {
                            code: IpcErrorCode::Unauthorized,
                            message: "invalid IPC authentication token".to_owned(),
                        }),
                    };
                    let _ = writer.send_envelope(&err_env).await;
                    return;
                }
                if protocol_version != IPC_PROTOCOL_VERSION {
                    let err_env = IpcEnvelope {
                        id: env.id,
                        payload: IpcMessageKind::Response(IpcResponse::Error {
                            code: IpcErrorCode::InvalidRequest,
                            message: format!(
                                "unsupported IPC protocol version {protocol_version}; expected {IPC_PROTOCOL_VERSION}"
                            ),
                        }),
                    };
                    let _ = writer.send_envelope(&err_env).await;
                    return;
                }
                (
                    env.id,
                    IpcClientInfo {
                        conn_id,
                        client_pid,
                        client_role,
                    },
                )
            }
            IpcMessageKind::Request(_) => {
                let err_env = IpcEnvelope {
                    id: env.id,
                    payload: IpcMessageKind::Response(IpcResponse::Error {
                        code: IpcErrorCode::InvalidRequest,
                        message: "first IPC request must be Hello".to_owned(),
                    }),
                };
                let _ = writer.send_envelope(&err_env).await;
                return;
            }
            IpcMessageKind::Response(_) | IpcMessageKind::Push(_) => {
                let err_env = IpcEnvelope {
                    id: env.id,
                    payload: IpcMessageKind::Response(IpcResponse::Error {
                        code: IpcErrorCode::InvalidRequest,
                        message: "unexpected IPC frame kind before Hello".to_owned(),
                    }),
                };
                let _ = writer.send_envelope(&err_env).await;
                return;
            }
        },
        Ok(Err(err)) => {
            tracing::debug!(conn_id = %conn_id, error = %err, "IPC handshake read failed");
            return;
        }
    };

    let (outbound_tx, mut outbound_rx) =
        mpsc::channel::<IpcEnvelope>(config.outbound_queue_capacity);
    let sender = IpcConnectionSender {
        conn_id,
        outbound_tx: outbound_tx.clone(),
    };

    // Register connection before sending HelloAck so subsequent client requests or server push
    // events never race ahead of `on_connect`.
    handler.on_connect(client_info.clone(), sender).await;

    let hello_ack = IpcEnvelope {
        id: hello_id,
        payload: IpcMessageKind::Response(IpcResponse::HelloAck {
            protocol_version: IPC_PROTOCOL_VERSION,
            daemon_pid: std::process::id(),
            binary_version: config.binary_version.clone(),
            binary_fingerprint: config.binary_fingerprint.clone(),
            capabilities: config.capabilities.clone(),
        }),
    };
    if writer.send_envelope(&hello_ack).await.is_err() {
        handler.on_disconnect(conn_id).await;
        return;
    }

    let writer_task = tokio::spawn(async move {
        while let Some(envelope) = outbound_rx.recv().await {
            if writer.send_envelope(&envelope).await.is_err() {
                break;
            }
        }
    });

    let max_conc = config.max_concurrent_requests_per_connection.max(1);
    let req_semaphore = Arc::new(Semaphore::new(max_conc));
    let mut server_shutting_down = false;

    loop {
        let next_frame = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                server_shutting_down = true;
                break;
            }
            frame = reader.next_envelope() => frame,
        };

        match next_frame {
            Ok(None) => break,
            Ok(Some(env)) => match env.payload {
                IpcMessageKind::Request(IpcRequest::Hello { .. }) => {
                    let err_env = IpcEnvelope {
                        id: env.id,
                        payload: IpcMessageKind::Response(IpcResponse::Error {
                            code: IpcErrorCode::InvalidRequest,
                            message: "Hello already completed on this connection".to_owned(),
                        }),
                    };
                    if outbound_tx.send(err_env).await.is_err() {
                        break;
                    }
                }
                IpcMessageKind::Request(req) => {
                    let permit = tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => {
                            server_shutting_down = true;
                            break;
                        }
                        res = req_semaphore.clone().acquire_owned() => match res {
                            Ok(permit) => permit,
                            Err(_) => break,
                        }
                    };
                    let req_handler = Arc::clone(&handler);
                    let req_client = client_info.clone();
                    let req_outbound = outbound_tx.clone();
                    let req_id = env.id;
                    tokio::spawn(async move {
                        let _permit = permit;
                        let response = req_handler.handle_request(&req_client, req).await;
                        let resp_env = IpcEnvelope {
                            id: req_id,
                            payload: IpcMessageKind::Response(response),
                        };
                        let _ = req_outbound.send(resp_env).await;
                    });
                }
                IpcMessageKind::Response(_) | IpcMessageKind::Push(_) => {
                    let err_env = IpcEnvelope {
                        id: env.id,
                        payload: IpcMessageKind::Response(IpcResponse::Error {
                            code: IpcErrorCode::InvalidRequest,
                            message: "clients may only send IPC request frames".to_owned(),
                        }),
                    };
                    if outbound_tx.send(err_env).await.is_err() {
                        break;
                    }
                }
            },
            Err(err) => {
                tracing::debug!(conn_id = %conn_id, error = %err, "IPC connection read error");
                break;
            }
        }
    }

    // Fire disconnect callback immediately so `daemon` cleans up session locks & account leases.
    handler.on_disconnect(conn_id).await;

    if server_shutting_down {
        // Give in-flight request handlers (e.g. `Shutdown` -> `Ok`) a brief window to enqueue.
        if let Ok(max_u32) = u32::try_from(max_conc) {
            let _ = tokio::time::timeout(
                Duration::from_millis(150),
                req_semaphore.acquire_many(max_u32),
            )
            .await;
        }
    }

    drop(outbound_tx);
    let writer_abort = writer_task.abort_handle();
    if tokio::time::timeout(Duration::from_millis(250), writer_task)
        .await
        .is_err()
    {
        writer_abort.abort();
        tracing::debug!(conn_id = %conn_id, "IPC writer drain timed out on shutdown");
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}
