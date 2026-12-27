//! Duplex correlation-ID IPC client with Windows `ERROR_PIPE_BUSY` retry and push dispatch.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;

use agy_proxy_core::{
    DaemonDiscoveryInfo, IPC_PROTOCOL_VERSION, IpcClientRole, IpcEnvelope, IpcErrorCode,
    IpcMessageKind, IpcPushEvent, IpcRequest, IpcResponse,
};

use crate::error::IpcError;
use crate::transport::{MAX_IPC_LINE_BYTES, split_ipc_stream};

type PendingMap = Mutex<HashMap<u64, oneshot::Sender<Result<IpcResponse, IpcError>>>>;

/// Configuration for [`IpcClient`] connection, handshake, and request timeouts.
#[derive(Debug, Clone)]
pub struct IpcClientConfig {
    /// Role reported in [`IpcRequest::Hello`].
    pub role: IpcClientRole,
    /// Client PID reported in [`IpcRequest::Hello`].
    pub client_pid: u32,
    /// Maximum time spent connecting (including Windows `ERROR_PIPE_BUSY` backoff).
    pub connect_timeout: Duration,
    /// Maximum wait for [`IpcResponse::HelloAck`].
    pub handshake_timeout: Duration,
    /// Default request/response timeout for [`IpcClient::request`].
    pub request_timeout: Duration,
    /// Maximum NDJSON line length in bytes (defaults to 16 MiB).
    pub max_line_bytes: usize,
    /// Bounded outbound request queue capacity.
    pub outbound_queue_capacity: usize,
    /// Channel capacity created by [`IpcClient::connect_duplex`].
    pub push_channel_capacity: usize,
}

impl IpcClientConfig {
    /// Builds default client configuration for the given [`IpcClientRole`].
    pub fn new(role: IpcClientRole) -> Self {
        Self {
            role,
            client_pid: std::process::id(),
            connect_timeout: Duration::from_secs(3),
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
            max_line_bytes: MAX_IPC_LINE_BYTES,
            outbound_queue_capacity: 128,
            push_channel_capacity: 256,
        }
    }
}

/// Handshake metadata returned by the daemon in [`IpcResponse::HelloAck`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloAckInfo {
    /// Negotiated IPC wire protocol version.
    pub protocol_version: u32,
    /// Running daemon process ID.
    pub daemon_pid: u32,
    /// Running daemon binary version.
    pub binary_version: String,
    /// SHA-256 hex fingerprint of the running daemon executable, if advertised.
    pub binary_fingerprint: Option<String>,
    /// Backwards-compatible IPC capability tokens advertised by the daemon.
    pub capabilities: Vec<String>,
}

impl HelloAckInfo {
    /// Returns `true` if the daemon advertised the given capability token in `HelloAck`.
    pub fn supports_capability(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|c| c == cap)
    }
}

#[derive(Debug)]
struct IpcClientInner {
    hello_ack: HelloAckInfo,
    next_id: AtomicU64,
    connected: Arc<AtomicBool>,
    outbound_tx: mpsc::Sender<IpcEnvelope>,
    pending: Arc<PendingMap>,
    default_request_timeout: Duration,
    reader_abort: AbortHandle,
    writer_abort: AbortHandle,
}

impl Drop for IpcClientInner {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::Release);
        self.reader_abort.abort();
        self.writer_abort.abort();
        drain_pending_with_disconnect(&self.pending);
    }
}

/// Multiplexed, duplex local IPC client supporting correlated concurrent requests and unsolicited
/// server push events (`EvictAccountLease`, etc.).
#[derive(Debug, Clone)]
pub struct IpcClient {
    inner: Arc<IpcClientInner>,
}

impl IpcClient {
    /// Connects to the daemon described by `discovery`, authenticates via `Hello`, and ignores
    /// unsolicited push events.
    pub async fn connect(
        discovery: &DaemonDiscoveryInfo,
        config: IpcClientConfig,
    ) -> Result<Self, IpcError> {
        Self::connect_to_endpoint(&discovery.ipc_endpoint, &discovery.auth_token, config, None)
            .await
    }

    /// Connects to the daemon described by `discovery`, authenticates via `Hello`, and returns both
    /// the client and a receiver stream for incoming [`IpcPushEvent`] notifications.
    pub async fn connect_duplex(
        discovery: &DaemonDiscoveryInfo,
        config: IpcClientConfig,
    ) -> Result<(Self, mpsc::Receiver<IpcPushEvent>), IpcError> {
        let cap = config.push_channel_capacity.max(1);
        let (push_tx, push_rx) = mpsc::channel(cap);
        let client = Self::connect_to_endpoint(
            &discovery.ipc_endpoint,
            &discovery.auth_token,
            config,
            Some(push_tx),
        )
        .await?;
        Ok((client, push_rx))
    }

    /// Connects directly to an IPC endpoint (`daemon.sock` or `\\.\pipe\...`), completes
    /// authenticated `Hello` handshake, and dispatches incoming push events to `push_tx`.
    pub async fn connect_to_endpoint(
        endpoint: &str,
        auth_token: &str,
        config: IpcClientConfig,
        push_tx: Option<mpsc::Sender<IpcPushEvent>>,
    ) -> Result<Self, IpcError> {
        let stream = connect_raw_stream(endpoint, config.connect_timeout).await?;
        Self::from_stream(stream, auth_token, config, push_tx).await
    }

    pub(crate) async fn from_stream<S>(
        stream: S,
        auth_token: &str,
        config: IpcClientConfig,
        push_tx: Option<mpsc::Sender<IpcPushEvent>>,
    ) -> Result<Self, IpcError>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut reader, mut writer) = split_ipc_stream(stream, config.max_line_bytes);

        let hello_id = 1u64;
        let hello_env = IpcEnvelope {
            id: hello_id,
            payload: IpcMessageKind::Request(IpcRequest::Hello {
                auth_token: auth_token.to_owned(),
                client_pid: config.client_pid,
                client_role: config.role,
                protocol_version: IPC_PROTOCOL_VERSION,
            }),
        };

        tokio::time::timeout(config.handshake_timeout, writer.send_envelope(&hello_env))
            .await
            .map_err(|_| IpcError::HandshakeTimeout)??;

        let ack_env = tokio::time::timeout(config.handshake_timeout, reader.next_envelope())
            .await
            .map_err(|_| IpcError::HandshakeTimeout)??
            .ok_or(IpcError::Disconnected)?;

        if ack_env.id != hello_id {
            return Err(IpcError::Protocol(format!(
                "expected HelloAck correlation id {hello_id}, got {}",
                ack_env.id
            )));
        }

        let hello_ack = match ack_env.payload {
            IpcMessageKind::Response(IpcResponse::HelloAck {
                protocol_version,
                daemon_pid,
                binary_version,
                binary_fingerprint,
                capabilities,
            }) => HelloAckInfo {
                protocol_version,
                daemon_pid,
                binary_version,
                binary_fingerprint,
                capabilities,
            },
            IpcMessageKind::Response(IpcResponse::Error {
                code: IpcErrorCode::Unauthorized,
                message,
                ..
            }) => return Err(IpcError::Unauthorized(message)),
            IpcMessageKind::Response(IpcResponse::Error { code, message, .. }) => {
                return Err(IpcError::Remote { code, message });
            }
            _ => {
                return Err(IpcError::Protocol(
                    "unexpected IPC frame received instead of HelloAck".to_owned(),
                ));
            }
        };

        let pending: Arc<PendingMap> = Arc::new(Mutex::new(HashMap::new()));
        let connected = Arc::new(AtomicBool::new(true));
        let io_cancel = CancellationToken::new();
        let (outbound_tx, mut outbound_rx) =
            mpsc::channel::<IpcEnvelope>(config.outbound_queue_capacity.max(1));

        let writer_connected = Arc::clone(&connected);
        let writer_pending = Arc::clone(&pending);
        let writer_io_cancel = io_cancel.clone();
        let writer_handle = tokio::spawn(async move {
            while let Some(env) = outbound_rx.recv().await {
                if writer.send_envelope(&env).await.is_err() {
                    break;
                }
            }
            writer_connected.store(false, Ordering::Release);
            drain_pending_with_disconnect(&writer_pending);
            writer_io_cancel.cancel();
        });

        let writer_abort_for_reader = writer_handle.abort_handle();
        let reader_connected = Arc::clone(&connected);
        let reader_pending = Arc::clone(&pending);
        let reader_io_cancel = io_cancel;
        let reader_handle = tokio::spawn(async move {
            loop {
                let next_frame = tokio::select! {
                    biased;
                    _ = reader_io_cancel.cancelled() => break,
                    frame = reader.next_envelope() => frame,
                };
                match next_frame {
                    Ok(Some(env)) => match env.payload {
                        IpcMessageKind::Response(resp) => {
                            let waiter = {
                                let mut guard = lock_pending(&reader_pending);
                                guard.remove(&env.id)
                            };
                            if let Some(tx) = waiter {
                                let _ = tx.send(Ok(resp));
                            }
                        }
                        IpcMessageKind::Push(event) => {
                            if let Some(tx) = &push_tx {
                                // If the caller dropped the receiver, keep servicing requests cleanly.
                                // Race against `reader_io_cancel` so writer-error teardown cannot
                                // stall on a full `push_rx` channel.
                                tokio::select! {
                                    biased;
                                    _ = reader_io_cancel.cancelled() => break,
                                    _ = tx.send(event) => {}
                                }
                            }
                        }
                        IpcMessageKind::Request(_) => {
                            tracing::warn!(
                                id = env.id,
                                "IPC client received unexpected request frame from server"
                            );
                        }
                    },
                    Ok(None) => break,
                    Err(err) => {
                        tracing::debug!(error = %err, "IPC client reader terminated");
                        break;
                    }
                }
            }

            reader_connected.store(false, Ordering::Release);
            drain_pending_with_disconnect(&reader_pending);
            writer_abort_for_reader.abort();
        });

        Ok(Self {
            inner: Arc::new(IpcClientInner {
                hello_ack,
                next_id: AtomicU64::new(2),
                connected,
                outbound_tx,
                pending,
                default_request_timeout: config.request_timeout,
                reader_abort: reader_handle.abort_handle(),
                writer_abort: writer_handle.abort_handle(),
            }),
        })
    }

    /// Returns the daemon metadata received during the `Hello` handshake.
    pub fn hello_ack(&self) -> &HelloAckInfo {
        &self.inner.hello_ack
    }

    /// Returns `true` if the client background reader/writer tasks are still active.
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::Acquire) && !self.inner.outbound_tx.is_closed()
    }

    /// Sends an [`IpcRequest`] and awaits its correlated [`IpcResponse`] using the default timeout.
    pub async fn request(&self, request: IpcRequest) -> Result<IpcResponse, IpcError> {
        self.request_with_timeout(request, self.inner.default_request_timeout)
            .await
    }

    /// Sends an [`IpcRequest`] and awaits its correlated [`IpcResponse`] within `timeout`.
    pub async fn request_with_timeout(
        &self,
        request: IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, IpcError> {
        if !self.is_connected() {
            return Err(IpcError::Disconnected);
        }

        let id = self.allocate_request_id();
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut guard = lock_pending(&self.inner.pending);
            if !self.inner.connected.load(Ordering::Acquire) {
                return Err(IpcError::Disconnected);
            }
            guard.insert(id, resp_tx);
        }
        let mut pending_guard = PendingCleanupGuard {
            id,
            pending: Arc::clone(&self.inner.pending),
            armed: true,
        };

        let env = IpcEnvelope {
            id,
            payload: IpcMessageKind::Request(request),
        };
        if self.inner.outbound_tx.send(env).await.is_err() {
            return Err(IpcError::Disconnected);
        }

        let response = match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(res)) => {
                pending_guard.armed = false;
                res
            }
            Ok(Err(_)) => {
                pending_guard.armed = false;
                Err(IpcError::Disconnected)
            }
            Err(_) => Err(IpcError::RequestTimeout),
        };

        drop(pending_guard);
        response
    }

    fn allocate_request_id(&self) -> u64 {
        loop {
            let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

struct PendingCleanupGuard {
    id: u64,
    pending: Arc<PendingMap>,
    armed: bool,
}

impl Drop for PendingCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = lock_pending(&self.pending);
            guard.remove(&self.id);
        }
    }
}

fn lock_pending(
    pending: &PendingMap,
) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<Result<IpcResponse, IpcError>>>> {
    pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn drain_pending_with_disconnect(pending: &PendingMap) {
    let waiters = {
        let mut guard = lock_pending(pending);
        guard.drain().map(|(_, tx)| tx).collect::<Vec<_>>()
    };
    for tx in waiters {
        let _ = tx.send(Err(IpcError::Disconnected));
    }
}

#[cfg(unix)]
async fn connect_raw_stream(
    endpoint: &str,
    timeout: Duration,
) -> Result<tokio::net::UnixStream, IpcError> {
    match tokio::time::timeout(timeout, tokio::net::UnixStream::connect(endpoint)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => Err(IpcError::ConnectFailed {
            endpoint: endpoint.to_owned(),
            message: err.to_string(),
        }),
        Err(_) => Err(IpcError::ConnectFailed {
            endpoint: endpoint.to_owned(),
            message: format!("timed out after {timeout:?}"),
        }),
    }
}

#[cfg(windows)]
async fn connect_raw_stream(
    endpoint: &str,
    timeout: Duration,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, IpcError> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut backoff = Duration::from_millis(5);

    loop {
        match ClientOptions::new().open(endpoint) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(IpcError::ConnectFailed {
                        endpoint: endpoint.to_owned(),
                        message: err.to_string(),
                    });
                }
                let jitter = Duration::from_millis(random_jitter_ms(8));
                let wait = (backoff + jitter).min(deadline.saturating_duration_since(now));
                tokio::time::sleep(wait).await;
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(err) => {
                return Err(IpcError::ConnectFailed {
                    endpoint: endpoint.to_owned(),
                    message: err.to_string(),
                });
            }
        }
    }
}

#[cfg(windows)]
fn random_jitter_ms(max_exclusive: u64) -> u64 {
    if max_exclusive == 0 {
        return 0;
    }
    let mut byte = [0u8; 1];
    if getrandom::fill(&mut byte).is_ok() {
        u64::from(byte[0]) % max_exclusive
    } else {
        0
    }
}
