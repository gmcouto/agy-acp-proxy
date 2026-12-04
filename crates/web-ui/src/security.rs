//! HTTP security middleware enforcing loopback `Host`, Bearer auth, CSRF, and response headers.

use std::fmt;

use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST,
    ORIGIN, REFERRER_POLICY, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use agy_proxy_core::CSRF_HEADER_NAME;

use crate::error::{ApiError, WebUiError};

type HmacSha256 = Hmac<Sha256>;

/// Maximum request body size accepted on mutating `/api/*` endpoints (2 MiB).
pub const MAX_API_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Static domain separation tag used to derive `X-Agy-Proxy-Csrf` HMAC tokens.
pub const CSRF_HMAC_MESSAGE: &[u8] = b"agy-acp-proxy-csrf";

/// Strict Content-Security-Policy applied to all Web UI and API responses.
pub const CSP_HEADER_VALUE: &str = "default-src 'self'; frame-ancestors 'none'";

const SEC_FETCH_SITE_HEADER: &str = "sec-fetch-site";

/// Host/Origin validation policy enforced by [`security_middleware`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostPolicy {
    /// Strict allowlist of lowercase hostnames/IPs without port (e.g. `127.0.0.1`, `localhost`,
    /// `100.99.24.73`, `[::1]`, `node.tail1234.ts.net`). Provides DNS rebinding protection.
    Allowlist(Vec<String>),
    /// Wildcard bind (`0.0.0.0` or `::`): allows any syntactically valid host on the exact bound
    /// port, and requires mutating `Origin` headers (when present) to match `http://<Host>`.
    AnyHostOnBoundPort,
}

impl HostPolicy {
    /// Default strict loopback allowlist (`127.0.0.1` and `localhost`).
    pub fn loopback() -> Self {
        Self::Allowlist(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
    }

    /// Strict allowlist normalized to lowercase unique entries.
    pub fn allowlist(hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut normalized = Vec::new();
        for host in hosts {
            let entry = host.into().trim().to_ascii_lowercase();
            if !entry.is_empty() && !normalized.contains(&entry) {
                normalized.push(entry);
            }
        }
        Self::Allowlist(normalized)
    }
}

/// Runtime security configuration enforced on every incoming HTTP request.
///
/// Custom [`fmt::Debug`] implementation redacts the bearer token and derived HMAC secrets.
#[derive(Clone)]
pub struct SecurityConfig {
    bound_port: u16,
    expected_port_str: String,
    host_policy: HostPolicy,
    auth_token: String,
    csrf_hmac_lower: String,
    csrf_hmac_upper: String,
}

impl SecurityConfig {
    /// Constructs a [`SecurityConfig`] bound to `bound_port` with the default loopback-only
    /// `Host` allowlist (`127.0.0.1` and `localhost`) and guarded by `auth_token`.
    pub fn new(bound_port: u16, auth_token: impl Into<String>) -> Result<Self, WebUiError> {
        Self::with_host_policy(bound_port, auth_token, HostPolicy::loopback())
    }

    /// Constructs a [`SecurityConfig`] with an explicit [`HostPolicy`] for `bound_port`.
    pub fn with_host_policy(
        bound_port: u16,
        auth_token: impl Into<String>,
        host_policy: HostPolicy,
    ) -> Result<Self, WebUiError> {
        let auth_token = auth_token.into();
        if auth_token.is_empty() || auth_token.chars().any(char::is_control) {
            return Err(WebUiError::InvalidAuthToken);
        }

        let csrf_hmac_lower = compute_csrf_hmac_hex(&auth_token)?;
        let csrf_hmac_upper = csrf_hmac_lower.to_ascii_uppercase();

        Ok(Self {
            bound_port,
            expected_port_str: bound_port.to_string(),
            host_policy,
            auth_token,
            csrf_hmac_lower,
            csrf_hmac_upper,
        })
    }

    /// Returns the actual bound TCP port.
    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    /// Returns the active [`HostPolicy`].
    pub fn host_policy(&self) -> &HostPolicy {
        &self.host_policy
    }
}

impl fmt::Debug for SecurityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityConfig")
            .field("bound_port", &self.bound_port)
            .field("host_policy", &self.host_policy)
            .field("auth_token", &"[REDACTED]")
            .field("csrf_hmac_lower", &"[REDACTED]")
            .finish()
    }
}

/// Computes `hex(HMAC-SHA256(auth_token, "agy-acp-proxy-csrf"))` in lowercase hex.
pub fn compute_csrf_hmac_hex(auth_token: &str) -> Result<String, WebUiError> {
    let mut mac = HmacSha256::new_from_slice(auth_token.as_bytes())
        .map_err(|err| WebUiError::Crypto(err.to_string()))?;
    mac.update(CSRF_HMAC_MESSAGE);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Outer security middleware enforcing:
/// 1. Dynamic loopback `Host` allowlist on ALL routes (`/` , `/assets/*`, `/api/*`, `/api/events`).
/// 2. Path traversal sanity check on raw request path.
/// 3. Constant-time `Authorization: Bearer <token>` on ALL `/api/*` routes (no `?token=` fallback).
/// 4. Strict `Origin`, `Sec-Fetch-Site`, `X-Agy-Proxy-Csrf`, and JSON `Content-Type` checks on
///    mutating `/api/*` requests.
/// 5. Security response headers (`CSP`, `nosniff`, `no-referrer`, plus `no-store` on `/api/*`).
pub async fn security_middleware(
    State(config): State<SecurityConfig>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let is_api = is_api_path(&path);

    let request_host = match validate_request_host(&req, &config) {
        Ok(host) => host,
        Err(err_resp) => return finalize_error_response(err_resp, is_api),
    };

    if !is_safe_uri_path(&path) {
        return finalize_error_response(
            ApiError::forbidden("malformed or unsafe request path").into_response(),
            is_api,
        );
    }

    let req = if is_api {
        if let Err(err_resp) = validate_bearer_auth(req.headers(), &config) {
            return finalize_error_response(err_resp, true);
        }

        if is_mutating_method(req.method()) {
            match validate_mutation_and_buffer_body(req, &config, &request_host).await {
                Ok(rebuilt_req) => rebuilt_req,
                Err(err_resp) => return finalize_error_response(err_resp, true),
            }
        } else {
            req
        }
    } else {
        req
    };

    let method = req.method().clone();
    let mut response = next.run(req).await;
    apply_security_headers(&mut response, is_api);

    tracing::debug!(
        method = %method,
        path = %path,
        status = %response.status().as_u16(),
        "handled web-ui HTTP request"
    );

    response
}

/// Returns `true` when `path` targets the `/api/*` surface.
pub fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

fn is_mutating_method(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}

fn is_safe_uri_path(path: &str) -> bool {
    if path.contains('\\') || path.contains('\0') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    for segment in lower.split('/') {
        if matches!(segment, ".." | "%2e%2e" | ".%2e" | "%2e.") {
            return false;
        }
    }
    true
}

fn is_valid_host_syntax(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    if let Some(ipv6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ipv6.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.contains('[') || host.contains(']') || host.contains(':') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_allowed_host_value(raw: &str, config: &SecurityConfig) -> bool {
    if raw.is_empty()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains('/')
        || raw.contains('@')
        || raw.contains('\\')
    {
        return false;
    }
    let Some((host, port)) = raw.rsplit_once(':') else {
        return false;
    };
    if port != config.expected_port_str {
        return false;
    }
    match &config.host_policy {
        HostPolicy::Allowlist(allowed) => allowed
            .iter()
            .any(|candidate| host.eq_ignore_ascii_case(candidate)),
        HostPolicy::AnyHostOnBoundPort => is_valid_host_syntax(host),
    }
}

fn validate_request_host(req: &Request<Body>, config: &SecurityConfig) -> Result<String, Response> {
    if let Some(authority) = req.uri().authority()
        && !is_allowed_host_value(authority.as_str(), config)
    {
        return Err(ApiError::forbidden("forbidden request URI authority").into_response());
    }

    let mut host_iter = req.headers().get_all(HOST).iter();
    let Some(host_val) = host_iter.next() else {
        return Err(ApiError::forbidden("missing Host header").into_response());
    };
    if host_iter.next().is_some() {
        return Err(ApiError::forbidden("multiple Host headers are not allowed").into_response());
    }

    let Ok(host_str) = host_val.to_str() else {
        return Err(ApiError::forbidden("invalid Host header encoding").into_response());
    };
    if !is_allowed_host_value(host_str, config) {
        return Err(ApiError::forbidden("forbidden Host header").into_response());
    }
    if let Some(authority) = req.uri().authority()
        && !authority.as_str().eq_ignore_ascii_case(host_str)
    {
        return Err(
            ApiError::forbidden("request URI authority does not match Host header").into_response(),
        );
    }

    Ok(host_str.to_owned())
}

fn validate_bearer_auth(headers: &HeaderMap, config: &SecurityConfig) -> Result<(), Response> {
    let mut auth_iter = headers.get_all(AUTHORIZATION).iter();
    let Some(auth_val) = auth_iter.next() else {
        return Err(unauthorized_response());
    };
    if auth_iter.next().is_some() {
        return Err(unauthorized_response());
    }

    let Ok(auth_str) = auth_val.to_str() else {
        return Err(unauthorized_response());
    };
    let Some((scheme, provided_token)) = auth_str.split_once(' ') else {
        return Err(unauthorized_response());
    };
    if !scheme.eq_ignore_ascii_case("bearer") || provided_token.is_empty() {
        return Err(unauthorized_response());
    }

    if !constant_time_eq(provided_token.as_bytes(), config.auth_token.as_bytes()) {
        return Err(unauthorized_response());
    }

    Ok(())
}

fn unauthorized_response() -> Response {
    let mut resp = ApiError::unauthorized("missing or invalid bearer token").into_response();
    resp.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

async fn validate_mutation_and_buffer_body(
    req: Request<Body>,
    config: &SecurityConfig,
    request_host: &str,
) -> Result<Request<Body>, Response> {
    validate_origin_header(req.headers(), config, request_host)?;
    validate_sec_fetch_site_header(req.headers())?;
    validate_csrf_header(req.headers(), config)?;

    let declared_len = parse_content_length(req.headers())?;
    if declared_len > 0 {
        validate_json_content_type(req.headers())?;
    }

    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, MAX_API_BODY_BYTES).await.map_err(|_| {
        ApiError::payload_too_large("request body exceeds maximum allowed size").into_response()
    })?;

    if !bytes.is_empty() {
        validate_json_content_type(&parts.headers)?;
    }

    Ok(Request::from_parts(parts, Body::from(bytes)))
}

fn validate_origin_header(
    headers: &HeaderMap,
    config: &SecurityConfig,
    request_host: &str,
) -> Result<(), Response> {
    let mut origin_iter = headers.get_all(ORIGIN).iter();
    let Some(origin_val) = origin_iter.next() else {
        return Ok(());
    };
    if origin_iter.next().is_some() {
        return Err(ApiError::forbidden("multiple Origin headers are not allowed").into_response());
    }
    let Ok(origin_str) = origin_val.to_str() else {
        return Err(ApiError::forbidden("invalid Origin header").into_response());
    };
    let Some(host_port) = origin_str.strip_prefix("http://") else {
        return Err(ApiError::forbidden("forbidden Origin scheme").into_response());
    };
    if !host_port.eq_ignore_ascii_case(request_host) || !is_allowed_host_value(host_port, config) {
        return Err(ApiError::forbidden("forbidden Origin header").into_response());
    }
    Ok(())
}

fn validate_sec_fetch_site_header(headers: &HeaderMap) -> Result<(), Response> {
    let header_name = HeaderName::from_static(SEC_FETCH_SITE_HEADER);
    let mut iter = headers.get_all(&header_name).iter();
    let Some(val) = iter.next() else {
        return Ok(());
    };
    if iter.next().is_some() {
        return Err(ApiError::forbidden("multiple Sec-Fetch-Site headers").into_response());
    }
    let Ok(val_str) = val.to_str() else {
        return Err(ApiError::forbidden("invalid Sec-Fetch-Site header").into_response());
    };
    if val_str.eq_ignore_ascii_case("same-origin") || val_str.eq_ignore_ascii_case("none") {
        Ok(())
    } else {
        Err(ApiError::forbidden("forbidden Sec-Fetch-Site header").into_response())
    }
}

fn validate_csrf_header(headers: &HeaderMap, config: &SecurityConfig) -> Result<(), Response> {
    let header_name = HeaderName::from_static(CSRF_HEADER_NAME);
    let mut iter = headers.get_all(&header_name).iter();
    let Some(val) = iter.next() else {
        return Err(ApiError::forbidden("missing X-Agy-Proxy-Csrf header").into_response());
    };
    if iter.next().is_some() {
        return Err(ApiError::forbidden("multiple X-Agy-Proxy-Csrf headers").into_response());
    }
    let Ok(provided) = val.to_str() else {
        return Err(ApiError::forbidden("invalid X-Agy-Proxy-Csrf header").into_response());
    };
    let bytes = provided.as_bytes();
    let raw_match = bytes.ct_eq(config.auth_token.as_bytes());
    let hmac_lower_match = bytes.ct_eq(config.csrf_hmac_lower.as_bytes());
    let hmac_upper_match = bytes.ct_eq(config.csrf_hmac_upper.as_bytes());
    if !bool::from(raw_match | hmac_lower_match | hmac_upper_match) {
        return Err(ApiError::forbidden("invalid X-Agy-Proxy-Csrf header").into_response());
    }
    Ok(())
}

fn parse_content_length(headers: &HeaderMap) -> Result<usize, Response> {
    let mut iter = headers.get_all(CONTENT_LENGTH).iter();
    let Some(val) = iter.next() else {
        return Ok(0);
    };
    if iter.next().is_some() {
        return Err(ApiError::invalid_input("multiple Content-Length headers").into_response());
    }
    let Ok(raw) = val.to_str() else {
        return Err(ApiError::invalid_input("invalid Content-Length header").into_response());
    };
    let len: usize = raw
        .trim()
        .parse()
        .map_err(|_| ApiError::invalid_input("invalid Content-Length header").into_response())?;
    if len > MAX_API_BODY_BYTES {
        return Err(ApiError::payload_too_large(
            "Content-Length exceeds maximum allowed body size",
        )
        .into_response());
    }
    Ok(len)
}

fn validate_json_content_type(headers: &HeaderMap) -> Result<(), Response> {
    let mut iter = headers.get_all(CONTENT_TYPE).iter();
    let Some(val) = iter.next() else {
        return Err(
            ApiError::unsupported_media_type("Content-Type: application/json is required")
                .into_response(),
        );
    };
    if iter.next().is_some() {
        return Err(ApiError::unsupported_media_type(
            "multiple Content-Type headers are not allowed",
        )
        .into_response());
    }
    let Ok(ct_str) = val.to_str() else {
        return Err(
            ApiError::unsupported_media_type("invalid Content-Type header").into_response(),
        );
    };
    let Some(essence) = ct_str.split(';').next().map(str::trim) else {
        return Err(
            ApiError::unsupported_media_type("invalid Content-Type header").into_response(),
        );
    };
    if !essence.eq_ignore_ascii_case("application/json") {
        return Err(
            ApiError::unsupported_media_type("Content-Type must be application/json")
                .into_response(),
        );
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn finalize_error_response(mut resp: Response, is_api: bool) -> Response {
    apply_security_headers(&mut resp, is_api);
    resp
}

/// Inserts required security response headers on every HTTP response.
pub fn apply_security_headers(resp: &mut Response, is_api: bool) {
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if is_api {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Helper for tests or non-API responses needing status verification.
pub fn is_valid_csrf_header_value(value: &str, config: &SecurityConfig) -> bool {
    let bytes = value.as_bytes();
    bool::from(
        bytes.ct_eq(config.auth_token.as_bytes())
            | bytes.ct_eq(config.csrf_hmac_lower.as_bytes())
            | bytes.ct_eq(config.csrf_hmac_upper.as_bytes()),
    )
}

/// Checks if a status code is an auth/security rejection (`401`/`403`/`415`).
pub fn is_security_rejection(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::UNSUPPORTED_MEDIA_TYPE
    )
}
