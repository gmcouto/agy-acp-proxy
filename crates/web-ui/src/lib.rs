//! Embedded Axum HTTP/SSE server and bundled frontend for `agy-acp-proxy`.

pub mod error;
pub mod routes;
pub mod security;
pub mod server;

use rust_embed::Embed;

pub use agy_proxy_core as core;
pub use error::{ApiError, ApiErrorBody, ApiErrorEnvelope, WebUiError};
pub use routes::build_router;
pub use security::{
    CSP_HEADER_VALUE, CSRF_HMAC_MESSAGE, MAX_API_BODY_BYTES, SecurityConfig,
    apply_security_headers, compute_csrf_hmac_hex, is_api_path, security_middleware,
};
pub use server::{WebUiConfig, WebUiServer};

/// Embedded static assets for the local control-plane Web UI.
#[derive(Embed)]
#[folder = "frontend/"]
pub struct FrontendAssets;

#[cfg(test)]
mod tests {
    use super::FrontendAssets;

    #[test]
    fn embeds_frontend_assets() {
        assert!(FrontendAssets::get("index.html").is_some());
        assert!(FrontendAssets::get("styles.css").is_some());
        assert!(FrontendAssets::get("app.js").is_some());
        assert!(FrontendAssets::get("icon.svg").is_some());
    }
}
