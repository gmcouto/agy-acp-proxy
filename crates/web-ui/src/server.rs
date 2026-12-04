//! Loopback TCP listener binding and Axum HTTP/SSE server lifecycle.

use std::fmt;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use agy_proxy_core::{ControlPlane, DEFAULT_WEB_UI_PORT};

use crate::error::WebUiError;
use crate::routes::build_router;
use crate::security::SecurityConfig;

/// Configuration for binding and authenticating the embedded Web UI server.
///
/// Custom [`fmt::Debug`] redacts `auth_token`.
#[derive(Clone)]
pub struct WebUiConfig {
    /// Preferred loopback port (defaults to [`DEFAULT_WEB_UI_PORT`]).
    pub preferred_port: u16,
    /// Falls back to an ephemeral port (`0`) if `preferred_port` is already in use.
    pub allow_port_fallback: bool,
    /// Per-boot bearer/CSRF token shared with `daemon.json`.
    pub auth_token: String,
}

impl WebUiConfig {
    /// Creates a new Web UI server configuration.
    pub fn new(
        preferred_port: u16,
        allow_port_fallback: bool,
        auth_token: impl Into<String>,
    ) -> Self {
        Self {
            preferred_port,
            allow_port_fallback,
            auth_token: auth_token.into(),
        }
    }

    /// Creates a default configuration on `127.0.0.1:4242` with port-0 fallback enabled.
    pub fn with_default_port(auth_token: impl Into<String>) -> Self {
        Self::new(DEFAULT_WEB_UI_PORT, true, auth_token)
    }
}

impl fmt::Debug for WebUiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebUiConfig")
            .field("preferred_port", &self.preferred_port)
            .field("allow_port_fallback", &self.allow_port_fallback)
            .field("auth_token", &"[REDACTED]")
            .finish()
    }
}

/// Bound loopback HTTP/SSE server ready to serve the embedded Web UI and REST API.
///
/// Custom [`fmt::Debug`] redacts `auth_token`.
pub struct WebUiServer {
    listener: TcpListener,
    bound_addr: SocketAddr,
    router: Router,
    auth_token: String,
}

impl fmt::Debug for WebUiServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebUiServer")
            .field("bound_addr", &self.bound_addr)
            .field("auth_token", &"[REDACTED]")
            .finish()
    }
}

impl WebUiServer {
    /// Binds strictly to `127.0.0.1` and initializes security middleware with the actual bound port.
    pub async fn bind(
        control_plane: Arc<dyn ControlPlane>,
        config: WebUiConfig,
    ) -> Result<Self, WebUiError> {
        // Validate token and HMAC derivation before opening a listening socket.
        let _ = SecurityConfig::new(0, config.auth_token.clone())?;

        let listener =
            bind_loopback_listener(config.preferred_port, config.allow_port_fallback).await?;
        let bound_addr = listener.local_addr().map_err(WebUiError::LocalAddr)?;
        let bound_port = bound_addr.port();

        let security = SecurityConfig::new(bound_port, config.auth_token.clone())?;
        let router = build_router(control_plane, security);

        tracing::info!(
            url = %format!("http://127.0.0.1:{bound_port}"),
            "bound embedded Web UI server on loopback"
        );

        Ok(Self {
            listener,
            bound_addr,
            router,
            auth_token: config.auth_token,
        })
    }

    /// Returns the actual bound loopback socket address (`127.0.0.1:<port>`).
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Returns the actual bound TCP port.
    pub fn bound_port(&self) -> u16 {
        self.bound_addr.port()
    }

    /// Returns the base loopback Web UI URL (`http://127.0.0.1:<port>`) without `#token=`.
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.bound_addr.port())
    }

    /// Returns the tokenized browser launch URL (`http://127.0.0.1:<port>/#token=<token>`).
    pub fn tokenized_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/#token={}",
            self.bound_addr.port(),
            self.auth_token
        )
    }

    /// Clones the underlying Axum [`Router`] (useful for inspection or custom harnesses).
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Serves HTTP/SSE traffic until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<(), WebUiError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        axum::serve(self.listener, self.router)
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(WebUiError::Serve)
    }

    /// Serves HTTP/SSE traffic indefinitely until an unrecoverable error occurs.
    pub async fn serve(self) -> Result<(), WebUiError> {
        axum::serve(self.listener, self.router)
            .await
            .map_err(WebUiError::Serve)
    }
}

async fn bind_loopback_listener(
    preferred_port: u16,
    allow_port_fallback: bool,
) -> Result<TcpListener, WebUiError> {
    let preferred_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, preferred_port));
    match TcpListener::bind(preferred_addr).await {
        Ok(listener) => Ok(listener),
        Err(err)
            if err.kind() == ErrorKind::AddrInUse && allow_port_fallback && preferred_port != 0 =>
        {
            tracing::warn!(
                preferred_port,
                "preferred Web UI port already in use; falling back to ephemeral loopback port"
            );
            let fallback_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            TcpListener::bind(fallback_addr)
                .await
                .map_err(|fallback_err| WebUiError::Bind {
                    port: 0,
                    source: fallback_err,
                })
        }
        Err(err) => Err(WebUiError::Bind {
            port: preferred_port,
            source: err,
        }),
    }
}
