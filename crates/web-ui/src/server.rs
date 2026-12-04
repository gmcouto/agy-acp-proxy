//! TCP listener binding (loopback, Tailscale/Tailnet, explicit IP, or `0.0.0.0`) and Axum HTTP/SSE
//! server lifecycle.

use std::fmt;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use futures_util::future::try_join_all;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use agy_proxy_core::{ControlPlane, DEFAULT_WEB_UI_PORT, WebUiBindMode};

use crate::error::WebUiError;
use crate::network::{
    TailscaleInfo, detect_best_lan_ipv4, detect_tailscale, format_url_host,
    is_tailscale_cgnat_ipv4, is_tailscale_ipv6,
};
use crate::routes::build_router;
use crate::security::{HostPolicy, SecurityConfig};

/// Configuration for binding and authenticating the embedded Web UI server.
///
/// Custom [`fmt::Debug`] redacts `auth_token`.
#[derive(Clone)]
pub struct WebUiConfig {
    /// Preferred TCP port (defaults to [`DEFAULT_WEB_UI_PORT`]).
    pub preferred_port: u16,
    /// Falls back to an ephemeral port (`0`) if `preferred_port` is already in use.
    pub allow_port_fallback: bool,
    /// Per-boot bearer/CSRF token shared with `daemon.json`.
    pub auth_token: String,
    /// Network bind strategy (defaults to [`WebUiBindMode::Loopback`]).
    pub bind_mode: WebUiBindMode,
}

impl WebUiConfig {
    /// Creates a new loopback Web UI server configuration.
    pub fn new(
        preferred_port: u16,
        allow_port_fallback: bool,
        auth_token: impl Into<String>,
    ) -> Self {
        Self {
            preferred_port,
            allow_port_fallback,
            auth_token: auth_token.into(),
            bind_mode: WebUiBindMode::Loopback,
        }
    }

    /// Creates a default loopback configuration on `127.0.0.1:4242` with port-0 fallback enabled.
    pub fn with_default_port(auth_token: impl Into<String>) -> Self {
        Self::new(DEFAULT_WEB_UI_PORT, true, auth_token)
    }

    /// Overrides the listener [`WebUiBindMode`] (e.g., `Tailscale`, `Auto`, `AllInterfaces`, or an IP).
    pub fn with_bind_mode(mut self, bind_mode: WebUiBindMode) -> Self {
        self.bind_mode = bind_mode;
        self
    }
}

impl fmt::Debug for WebUiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebUiConfig")
            .field("preferred_port", &self.preferred_port)
            .field("allow_port_fallback", &self.allow_port_fallback)
            .field("bind_mode", &self.bind_mode)
            .field("auth_token", &"[REDACTED]")
            .finish()
    }
}

/// Bound HTTP/SSE server ready to serve the embedded Web UI and REST API.
///
/// Custom [`fmt::Debug`] redacts `auth_token`.
pub struct WebUiServer {
    listeners: Vec<TcpListener>,
    bound_addrs: Vec<SocketAddr>,
    advertise_host: String,
    bind_mode: WebUiBindMode,
    router: Router,
    auth_token: String,
}

impl fmt::Debug for WebUiServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebUiServer")
            .field("bound_addrs", &self.bound_addrs)
            .field("advertise_host", &self.advertise_host)
            .field("bind_mode", &self.bind_mode)
            .field("auth_token", &"[REDACTED]")
            .finish()
    }
}

impl WebUiServer {
    /// Binds according to `config.bind_mode` and initializes security middleware with the actual
    /// bound port and host policy.
    pub async fn bind(
        control_plane: Arc<dyn ControlPlane>,
        config: WebUiConfig,
    ) -> Result<Self, WebUiError> {
        let needs_tailscale = match config.bind_mode {
            WebUiBindMode::Loopback => false,
            WebUiBindMode::Tailscale | WebUiBindMode::Auto | WebUiBindMode::AllInterfaces => true,
            WebUiBindMode::Explicit(ip) => {
                ip.is_unspecified()
                    || match ip {
                        IpAddr::V4(v4) => is_tailscale_cgnat_ipv4(v4),
                        IpAddr::V6(v6) => is_tailscale_ipv6(v6),
                    }
            }
        };
        let detected_tailscale = if needs_tailscale {
            detect_tailscale().await
        } else {
            None
        };

        let needs_lan = matches!(config.bind_mode, WebUiBindMode::AllInterfaces)
            && detected_tailscale.is_none();
        let detected_lan = if needs_lan {
            detect_best_lan_ipv4().await
        } else {
            None
        };

        Self::bind_with_detected(control_plane, config, detected_tailscale, detected_lan).await
    }

    /// Deterministic bind entry point accepting pre-probed Tailscale and LAN network info
    /// (useful for tests on environments without Tailscale installed).
    pub async fn bind_with_detected(
        control_plane: Arc<dyn ControlPlane>,
        config: WebUiConfig,
        detected_tailscale: Option<TailscaleInfo>,
        detected_lan: Option<Ipv4Addr>,
    ) -> Result<Self, WebUiError> {
        // Validate token and HMAC derivation before opening any listening sockets.
        let _ = SecurityConfig::new(0, config.auth_token.clone())?;

        let (listeners, bound_addrs, advertise_host, host_policy) = match &config.bind_mode {
            WebUiBindMode::Loopback => {
                bind_loopback_only(config.preferred_port, config.allow_port_fallback).await?
            }
            WebUiBindMode::Tailscale => {
                let ts = detected_tailscale.ok_or(WebUiError::TailscaleNotDetected)?;
                bind_tailscale_with_loopback(&ts, config.preferred_port, config.allow_port_fallback)
                    .await?
            }
            WebUiBindMode::Auto => {
                if let Some(ts) = detected_tailscale.as_ref() {
                    match bind_tailscale_with_loopback(
                        ts,
                        config.preferred_port,
                        config.allow_port_fallback,
                    )
                    .await
                    {
                        Ok(bound) => bound,
                        Err(WebUiError::Bind { source, .. })
                            if source.kind() == ErrorKind::AddrNotAvailable =>
                        {
                            tracing::warn!(
                                tailscale_ip = %ts.ipv4,
                                error = %source,
                                "Tailscale IP is not locally bindable (e.g. userspace-networking); falling back to 127.0.0.1 loopback"
                            );
                            bind_loopback_only(config.preferred_port, config.allow_port_fallback)
                                .await?
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    tracing::info!(
                        "Tailscale network not detected for --host auto; falling back to 127.0.0.1 loopback"
                    );
                    bind_loopback_only(config.preferred_port, config.allow_port_fallback).await?
                }
            }
            WebUiBindMode::AllInterfaces => {
                let listener = bind_listener(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    config.preferred_port,
                    config.allow_port_fallback,
                )
                .await?;
                let bound_addr = listener.local_addr().map_err(WebUiError::LocalAddr)?;
                let advertise = detected_tailscale
                    .as_ref()
                    .map(|ts| ts.ipv4.to_string())
                    .or_else(|| detected_lan.map(|ip| ip.to_string()))
                    .unwrap_or_else(|| Ipv4Addr::LOCALHOST.to_string());
                (
                    vec![listener],
                    vec![bound_addr],
                    advertise,
                    HostPolicy::AnyHostOnBoundPort,
                )
            }
            WebUiBindMode::Explicit(ip) => {
                let listener =
                    bind_listener(*ip, config.preferred_port, config.allow_port_fallback).await?;
                let bound_addr = listener.local_addr().map_err(WebUiError::LocalAddr)?;
                if ip.is_unspecified() {
                    let advertise = match ip {
                        IpAddr::V6(_) => detected_tailscale
                            .as_ref()
                            .and_then(|ts| ts.ipv6)
                            .map(|v6| format_url_host(IpAddr::V6(v6)))
                            .unwrap_or_else(|| "[::1]".to_owned()),
                        IpAddr::V4(_) => detected_tailscale
                            .as_ref()
                            .map(|ts| ts.ipv4.to_string())
                            .or_else(|| detected_lan.map(|lan| lan.to_string()))
                            .unwrap_or_else(|| Ipv4Addr::LOCALHOST.to_string()),
                    };
                    (
                        vec![listener],
                        vec![bound_addr],
                        advertise,
                        HostPolicy::AnyHostOnBoundPort,
                    )
                } else {
                    let formatted = format_url_host(*ip);
                    let mut allowed = vec![
                        formatted.clone(),
                        "127.0.0.1".to_owned(),
                        "localhost".to_owned(),
                    ];
                    if let Some(ts) = detected_tailscale.as_ref()
                        && (IpAddr::V4(ts.ipv4) == *ip
                            || ts.ipv6.is_some_and(|v6| IpAddr::V6(v6) == *ip))
                    {
                        append_tailscale_allowed_hosts(&mut allowed, ts);
                    }
                    (
                        vec![listener],
                        vec![bound_addr],
                        formatted,
                        HostPolicy::allowlist(allowed),
                    )
                }
            }
        };

        let bound_port = bound_addrs[0].port();
        let security =
            SecurityConfig::with_host_policy(bound_port, config.auth_token.clone(), host_policy)?;
        let router = build_router(control_plane, security);

        let base_url = format!("http://{advertise_host}:{bound_port}");
        if matches!(config.bind_mode, WebUiBindMode::Loopback)
            || bound_addrs.iter().all(|addr| addr.ip().is_loopback())
        {
            tracing::info!(
                url = %base_url,
                bound_addrs = ?bound_addrs,
                "bound embedded Web UI server on loopback"
            );
        } else {
            tracing::warn!(
                url = %base_url,
                bound_addrs = ?bound_addrs,
                bind_mode = %config.bind_mode,
                "bound embedded Web UI server on network interface (protected by per-boot Bearer token)"
            );
        }

        Ok(Self {
            listeners,
            bound_addrs,
            advertise_host,
            bind_mode: config.bind_mode,
            router,
            auth_token: config.auth_token,
        })
    }

    /// Returns the primary bound socket address.
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addrs[0]
    }

    /// Returns all bound socket addresses (may contain both Tailscale IP and `127.0.0.1`).
    pub fn bound_addrs(&self) -> &[SocketAddr] {
        &self.bound_addrs
    }

    /// Returns the actual bound TCP port.
    pub fn bound_port(&self) -> u16 {
        self.bound_addrs[0].port()
    }

    /// Returns the configured [`WebUiBindMode`].
    pub fn bind_mode(&self) -> &WebUiBindMode {
        &self.bind_mode
    }

    /// Returns the advertised base Web UI URL (`http://<host>:<port>`) without `#token=`.
    pub fn base_url(&self) -> String {
        format!("http://{}:{}", self.advertise_host, self.bound_port())
    }

    /// Returns the tokenized browser launch URL (`http://<host>:<port>/#token=<token>`).
    pub fn tokenized_url(&self) -> String {
        format!(
            "http://{}:{}/#token={}",
            self.advertise_host,
            self.bound_port(),
            self.auth_token
        )
    }

    /// Clones the underlying Axum [`Router`] (useful for inspection or custom harnesses).
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Serves HTTP/SSE traffic across all bound listeners until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(mut self, shutdown: F) -> Result<(), WebUiError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.listeners.len() == 1 {
            let listener = self.listeners.remove(0);
            return axum::serve(listener, self.router)
                .with_graceful_shutdown(shutdown)
                .await
                .map_err(WebUiError::Serve);
        }

        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let _shutdown_watcher = AbortOnDrop(tokio::spawn(async move {
            shutdown.await;
            cancel_trigger.cancel();
        }));

        let router = self.router;
        let futures = self.listeners.into_iter().map(|listener| {
            let router = router.clone();
            let cancel_for_listener = cancel.clone();
            let cancel_on_err = cancel.clone();
            async move {
                let res = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        cancel_for_listener.cancelled().await;
                    })
                    .await
                    .map_err(WebUiError::Serve);
                if res.is_err() {
                    cancel_on_err.cancel();
                }
                res
            }
        });

        let result = try_join_all(futures).await.map(|_| ());
        cancel.cancel();
        result
    }

    /// Serves HTTP/SSE traffic indefinitely until an unrecoverable error occurs.
    pub async fn serve(self) -> Result<(), WebUiError> {
        self.serve_with_shutdown(std::future::pending::<()>()).await
    }
}

async fn bind_loopback_only(
    preferred_port: u16,
    allow_port_fallback: bool,
) -> Result<(Vec<TcpListener>, Vec<SocketAddr>, String, HostPolicy), WebUiError> {
    let listener = bind_listener(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port,
        allow_port_fallback,
    )
    .await?;
    let bound_addr = listener.local_addr().map_err(WebUiError::LocalAddr)?;
    Ok((
        vec![listener],
        vec![bound_addr],
        Ipv4Addr::LOCALHOST.to_string(),
        HostPolicy::loopback(),
    ))
}

async fn bind_tailscale_with_loopback(
    ts: &TailscaleInfo,
    preferred_port: u16,
    allow_port_fallback: bool,
) -> Result<(Vec<TcpListener>, Vec<SocketAddr>, String, HostPolicy), WebUiError> {
    let ts_listener =
        bind_listener(IpAddr::V4(ts.ipv4), preferred_port, allow_port_fallback).await?;
    let ts_addr = ts_listener.local_addr().map_err(WebUiError::LocalAddr)?;
    let bound_port = ts_addr.port();

    let mut listeners = vec![ts_listener];
    let mut bound_addrs = vec![ts_addr];

    // Also bind 127.0.0.1 on the same port (best-effort) so local loopback clients continue to work.
    if !ts.ipv4.is_loopback() {
        let loopback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_port);
        match TcpListener::bind(loopback_addr).await {
            Ok(loopback_listener) => {
                if let Ok(addr) = loopback_listener.local_addr() {
                    listeners.push(loopback_listener);
                    bound_addrs.push(addr);
                }
            }
            Err(err) => {
                tracing::warn!(
                    port = bound_port,
                    error = %err,
                    "bound Tailscale Web UI listener, but companion 127.0.0.1 listener could not bind on the same port"
                );
            }
        }
    }

    let mut allowed = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    append_tailscale_allowed_hosts(&mut allowed, ts);

    Ok((
        listeners,
        bound_addrs,
        ts.ipv4.to_string(),
        HostPolicy::allowlist(allowed),
    ))
}

fn append_tailscale_allowed_hosts(allowed: &mut Vec<String>, ts: &TailscaleInfo) {
    allowed.push(ts.ipv4.to_string());
    if let Some(v6) = ts.ipv6 {
        allowed.push(format_url_host(IpAddr::V6(v6)));
    }
    if let Some(dns) = &ts.magic_dns_name {
        allowed.push(dns.clone());
    }
    if let Some(short) = &ts.short_host_name {
        allowed.push(short.clone());
    }
}

async fn bind_listener(
    ip: IpAddr,
    preferred_port: u16,
    allow_port_fallback: bool,
) -> Result<TcpListener, WebUiError> {
    let preferred_addr = SocketAddr::new(ip, preferred_port);
    match TcpListener::bind(preferred_addr).await {
        Ok(listener) => Ok(listener),
        Err(err)
            if err.kind() == ErrorKind::AddrInUse && allow_port_fallback && preferred_port != 0 =>
        {
            tracing::warn!(
                host = %ip,
                preferred_port,
                "preferred Web UI port already in use; falling back to ephemeral port"
            );
            let fallback_addr = SocketAddr::new(ip, 0);
            TcpListener::bind(fallback_addr)
                .await
                .map_err(|fallback_err| WebUiError::Bind {
                    host: ip.to_string(),
                    port: 0,
                    source: fallback_err,
                })
        }
        Err(err) => Err(WebUiError::Bind {
            host: ip.to_string(),
            port: preferred_port,
            source: err,
        }),
    }
}
