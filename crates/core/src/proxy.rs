//! Application-wide network proxy domain types, URL/credential validation, and redaction helpers.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::{Host, Url};

use crate::constants::{
    MANDATORY_NO_PROXY_HOSTS, MAX_HTTP_PROXY_CRED_BYTES, MAX_NO_PROXY_ENTRIES,
    MAX_NO_PROXY_ENTRY_LEN, MAX_SOCKS5_PROXY_CRED_BYTES,
};

/// Supported normalized proxy schemes for `agy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme {
    /// Plain HTTP `CONNECT` proxy (`http://`).
    Http,
    /// TLS-encrypted HTTPS `CONNECT` proxy (`https://`).
    Https,
    /// SOCKS5 proxy (`socks5://`; `socks5h://` is normalized to `socks5://`).
    Socks5,
}

impl ProxyScheme {
    /// Canonical lowercase scheme string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
        }
    }

    /// Default TCP port for this proxy scheme.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
            Self::Socks5 => 1080,
        }
    }
}

impl fmt::Display for ProxyScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed, canonicalized proxy endpoint exported from `crates/core` so runtime and daemon crates
/// share a single authoritative URL parser.
///
/// Custom `Debug` redacts `extracted_password` to prevent accidental secret leakage.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedProxyEndpoint {
    /// Normalized proxy scheme.
    pub scheme: ProxyScheme,
    /// Lowercased DNS hostname or IP literal (IPv6 WITHOUT outer brackets, e.g. `::1`,
    /// ready for `TcpStream::connect((host.as_str(), port))`).
    pub host: String,
    /// TCP port (`1..=65535`).
    pub port: u16,
    /// Canonical credential-free URL (`http://host:port`, `https://host:port`, or `socks5://[::1]:1080`).
    pub canonical_url: String,
    /// `true` when the caller supplied `socks5h://` and it was normalized to `socks5://`.
    pub normalized_from_socks5h: bool,
    /// Optional username extracted and RFC 3986 percent-decoded from inline `user[:pass]@`.
    pub extracted_username: Option<String>,
    /// Optional password extracted and RFC 3986 percent-decoded from inline `user:pass@`.
    pub extracted_password: Option<String>,
}

impl fmt::Debug for ParsedProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_password = self.extracted_password.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ParsedProxyEndpoint")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("canonical_url", &self.canonical_url)
            .field("normalized_from_socks5h", &self.normalized_from_socks5h)
            .field("extracted_username", &self.extracted_username)
            .field("extracted_password", &redacted_password)
            .finish()
    }
}

/// Redacted, display-safe application-wide proxy settings included in `DaemonSettings` and `PoolOverview`.
///
/// Never contains plaintext proxy passwords; safe for CLI output, `GET /api/settings`,
/// `GET /api/overview`, `doctor`, SSE, and debug logging.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    /// Whether the application-wide proxy is active for spawned `agy` instances.
    #[serde(default)]
    pub enabled: bool,
    /// Credential-free canonical proxy endpoint URL (`http://host:port`, `https://host:port`,
    /// or `socks5://host:port`; `socks5h://` is normalized to `socks5://`).
    #[serde(default)]
    pub url: Option<String>,
    /// Optional proxy authentication username (never embeds password).
    #[serde(default)]
    pub username: Option<String>,
    /// Indicates whether a proxy password is stored in SQLite (plaintext is never returned).
    #[serde(default)]
    pub has_password: bool,
    /// User-configured additional `NO_PROXY` bypass entries (loopback hosts are always merged at runtime).
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Optional PEM CA certificate path for TLS-inspecting corporate proxies (`AGY_CA_CERT`).
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
}

/// Partial update patch for proxy settings (`None` = unchanged; `Some(None)` = clear).
///
/// Custom `Debug` redacts both `password` and any inline userinfo in `url`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettingsPatch {
    /// Update proxy enablement flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Update proxy endpoint URL (`Some(None)` clears URL and saved credentials).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub url: Option<Option<String>>,
    /// Update proxy username (`Some(None)` clears username and saved password).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub username: Option<Option<String>>,
    /// `None` = preserve existing password (rejected if URL or username changed);
    /// `Some(None)` = clear password; `Some(Some(pw))` = set password.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub password: Option<Option<String>>,
    /// Replace user-configured `NO_PROXY` bypass entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_proxy: Option<Vec<String>>,
    /// Update custom CA certificate path (`Some(None)` clears it).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub ca_cert_path: Option<Option<PathBuf>>,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

impl fmt::Debug for ProxySettingsPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_url = self
            .url
            .as_ref()
            .map(|inner| inner.as_deref().map(redact_proxy_url_for_display));
        let redacted_password = self
            .password
            .as_ref()
            .map(|inner| inner.as_ref().map(|_| "[REDACTED]"));
        f.debug_struct("ProxySettingsPatch")
            .field("enabled", &self.enabled)
            .field("url", &redacted_url)
            .field("username", &self.username)
            .field("password", &redacted_password)
            .field("no_proxy", &self.no_proxy)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

/// Full runtime proxy configuration (including optional secret password) used ONLY inside
/// `daemon` and sent strictly to `IpcClientRole::AcpProxy` workers.
///
/// Custom `Debug` redacts both `password` and any inline userinfo in `url`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRuntimeConfig {
    /// Whether proxying is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Canonical credential-free proxy URL.
    #[serde(default)]
    pub url: Option<String>,
    /// Optional proxy authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional proxy authentication password (secret).
    #[serde(default)]
    pub password: Option<String>,
    /// User-configured additional `NO_PROXY` entries.
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Optional custom CA certificate bundle path (`AGY_CA_CERT`).
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
}

impl fmt::Debug for ProxyRuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_url = self.url.as_deref().map(redact_proxy_url_for_display);
        let redacted_password = self.password.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ProxyRuntimeConfig")
            .field("enabled", &self.enabled)
            .field("url", &redacted_url)
            .field("username", &self.username)
            .field("password", &redacted_password)
            .field("no_proxy", &self.no_proxy)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

impl ProxyRuntimeConfig {
    /// Returns `true` when proxying is enabled and a non-empty proxy URL is configured.
    pub fn is_active(&self) -> bool {
        self.enabled && self.url.as_deref().is_some_and(|u| !u.trim().is_empty())
    }

    /// Parses and validates `self.url` when present.
    pub fn parse_endpoint(&self) -> Result<Option<ParsedProxyEndpoint>, String> {
        match self.url.as_deref() {
            None => Ok(None),
            Some(raw) => validate_and_normalize_proxy_url(raw).map(Some),
        }
    }

    /// Builds the effective proxy URL injected into `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`,
    /// applying RFC 3986 userinfo percent-encoding (without double-encoding) and IPv6
    /// single-bracketing. Returns `None` when inactive or invalid.
    pub fn effective_env_url(&self) -> Option<String> {
        if !self.is_active() {
            return None;
        }
        let endpoint = self.parse_endpoint().ok().flatten()?;
        let explicit_username = self.username.as_deref().filter(|u| !u.is_empty());
        let explicit_password = self.password.as_deref().filter(|p| !p.is_empty());
        let (username, password) = if explicit_username.is_some() || explicit_password.is_some() {
            (explicit_username, explicit_password)
        } else {
            (
                endpoint.extracted_username.as_deref(),
                endpoint.extracted_password.as_deref(),
            )
        };

        let formatted_host = format_host_for_url(&endpoint.host);
        match (username, password) {
            (Some(user), Some(pass)) => Some(format!(
                "{}://{}:{}@{}:{}",
                endpoint.scheme.as_str(),
                percent_encode_userinfo(user),
                percent_encode_userinfo(pass),
                formatted_host,
                endpoint.port
            )),
            (Some(user), None) => Some(format!(
                "{}://{}@{}:{}",
                endpoint.scheme.as_str(),
                percent_encode_userinfo(user),
                formatted_host,
                endpoint.port
            )),
            (None, _) => Some(endpoint.canonical_url),
        }
    }

    /// Computes the effective comma-separated `NO_PROXY` string by merging
    /// [`MANDATORY_NO_PROXY_HOSTS`] with deduplicated user entries (normalizing `[::1]` -> `::1`).
    pub fn effective_no_proxy(&self) -> String {
        let mut out: Vec<String> = Vec::with_capacity(
            MANDATORY_NO_PROXY_HOSTS
                .len()
                .saturating_add(self.no_proxy.len()),
        );
        let mut seen: HashSet<String> = HashSet::new();

        for host in MANDATORY_NO_PROXY_HOSTS {
            let key = host.to_ascii_lowercase();
            if seen.insert(key) {
                out.push((*host).to_owned());
            }
        }

        for entry in &self.no_proxy {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = normalize_no_proxy_entry_canonical(trimmed);
            let key = normalized.to_ascii_lowercase();
            if seen.insert(key) {
                out.push(normalized.to_owned());
            }
        }

        out.join(",")
    }

    /// Computes a deterministic, constant-length, secret-free SHA-256 hex digest of the effective
    /// runtime proxy configuration `(is_active, effective_env_url, effective_no_proxy, ca_cert_path)`.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"agy-proxy-runtime-fp-v1\0");
        if self.is_active() {
            hasher.update(b"1\0");
            let env_url = self.effective_env_url().unwrap_or_default();
            hasher.update((env_url.len() as u64).to_le_bytes());
            hasher.update(env_url.as_bytes());
            let no_proxy = self.effective_no_proxy();
            hasher.update((no_proxy.len() as u64).to_le_bytes());
            hasher.update(no_proxy.as_bytes());
            if let Some(ca_path) = &self.ca_cert_path {
                hasher.update(b"1");
                let ca_str = ca_path.to_string_lossy();
                hasher.update((ca_str.len() as u64).to_le_bytes());
                hasher.update(ca_str.as_bytes());
            } else {
                hasher.update(b"0");
            }
        } else {
            hasher.update(b"0\0");
        }
        hex::encode(hasher.finalize())
    }

    /// Projects this runtime config into display-safe redacted [`ProxySettings`].
    pub fn to_redacted_settings(&self) -> ProxySettings {
        let redacted_url = self.url.as_deref().map(|raw| {
            validate_and_normalize_proxy_url(raw)
                .map(|ep| ep.canonical_url)
                .unwrap_or_else(|_| redact_proxy_url_for_display(raw))
        });
        ProxySettings {
            enabled: self.enabled,
            url: redacted_url,
            username: self.username.clone(),
            has_password: self.password.as_deref().is_some_and(|p| !p.is_empty()),
            no_proxy: self.no_proxy.clone(),
            ca_cert_path: self.ca_cert_path.clone(),
        }
    }
}

/// Connectivity-test request (tests saved proxy when all overrides are omitted, or an unsaved draft).
///
/// Custom `Debug` redacts both `password` and any inline userinfo in `url`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTestRequest {
    /// Optional draft proxy URL override.
    #[serde(default)]
    pub url: Option<String>,
    /// Optional draft proxy username override.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional draft proxy password override.
    #[serde(default)]
    pub password: Option<String>,
    /// Reuse the saved password ONLY when `url` matches the saved canonical URL (or is omitted)
    /// AND `username` matches the saved username (or is omitted).
    #[serde(default)]
    pub use_saved_password: bool,
    /// Optional draft custom CA certificate path override.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
}

impl fmt::Debug for ProxyTestRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_url = self.url.as_deref().map(redact_proxy_url_for_display);
        let redacted_password = self.password.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ProxyTestRequest")
            .field("url", &redacted_url)
            .field("username", &self.username)
            .field("password", &redacted_password)
            .field("use_saved_password", &self.use_saved_password)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

/// Result returned by probing proxy connectivity (`POST /api/settings/proxy/test` or `config proxy test`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTestResult {
    /// `true` when connectivity verification succeeded.
    pub ok: bool,
    /// Parsed proxy scheme when validation succeeded.
    pub scheme: Option<ProxyScheme>,
    /// Credential-free display URL tested.
    pub redacted_url: String,
    /// Round-trip duration in milliseconds.
    pub latency_ms: u64,
    /// One of `"validation"`, `"tcp_connect"`, `"proxy_auth"`, `"tunnel_handshake"`, `"tls_note"`, `"ok"`.
    pub stage: String,
    /// Human-readable status or safe error summary (never contains secrets).
    pub message: String,
}

/// Validates and normalizes a proxy URL according to `agy`'s supported schemes and strict
/// authority/credential rules.
///
/// - Accepts `http://`, `https://`, `socks5://`, and `socks5h://` (normalized to `socks5://`).
/// - Rejects `socks4://`/`socks4a://` and unknown schemes.
/// - Re-validates authority host strictly (defending against WHATWG non-special `socks5://` opaque
///   hosts), lowercases DNS hostnames, strips outer IPv6 brackets in `host`, and single-brackets
///   IPv6 in `canonical_url`.
/// - Defaults missing ports (`80`/`443`/`1080`) and rejects port `0`.
/// - Rejects non-empty paths (other than `""`/`"/"`), queries, fragments, control chars, and
///   embedded whitespace.
/// - Extracts and RFC 3986 percent-decodes inline `user[:pass]@` credentials while stripping them
///   from `canonical_url`.
pub fn validate_and_normalize_proxy_url(raw: &str) -> Result<ParsedProxyEndpoint, String> {
    if raw.chars().any(char::is_control) {
        return Err("proxy URL must not contain control characters".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("proxy URL cannot be empty".to_owned());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("proxy URL must not contain whitespace or control characters".to_owned());
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        "invalid proxy URL; expected http://host:port, https://host:port, or socks5://host:port"
            .to_owned()
    })?;

    let (scheme, normalized_from_socks5h) = match parsed.scheme() {
        "http" => (ProxyScheme::Http, false),
        "https" => (ProxyScheme::Https, false),
        "socks5" => (ProxyScheme::Socks5, false),
        "socks5h" => (ProxyScheme::Socks5, true),
        "socks4" | "socks4a" => {
            return Err(
                "SOCKS4/SOCKS4a is not supported by agy; use a socks5://, http://, or https:// proxy instead."
                    .to_owned(),
            );
        }
        other => {
            return Err(format!(
                "unsupported proxy scheme '{other}'; expected http, https, or socks5"
            ));
        }
    };

    if parsed.cannot_be_a_base() {
        return Err(
            "invalid proxy URL; expected scheme://host:port format with '//' authority".to_owned(),
        );
    }

    let Some(after_scheme) = trimmed
        .get(parsed.scheme().len()..)
        .and_then(|rest| rest.strip_prefix("://"))
    else {
        return Err(
            "invalid proxy URL; expected scheme://host:port format with '//' authority".to_owned(),
        );
    };
    if after_scheme.starts_with('/') || after_scheme.starts_with('\\') {
        return Err(
            "invalid proxy URL; expected scheme://host:port format without extra leading slashes"
                .to_owned(),
        );
    }

    if parsed.query().is_some() {
        return Err("proxy URL must not contain a query string".to_owned());
    }
    if parsed.fragment().is_some() {
        return Err("proxy URL must not contain a fragment".to_owned());
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err("proxy URL must not contain a path".to_owned());
    }

    let port = match parsed.port() {
        Some(0) => return Err("proxy URL port must be between 1 and 65535".to_owned()),
        Some(p) => p,
        None => scheme.default_port(),
    };

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "proxy URL must include a hostname or IP address".to_owned())?;
    let host = validate_and_normalize_proxy_host(raw_host)?;

    check_raw_authority_userinfo(trimmed)?;
    let (extracted_username, extracted_password) = extract_inline_credentials(&parsed, scheme)?;

    let formatted_host = format_host_for_url(&host);
    let canonical_url = format!("{}://{formatted_host}:{port}", scheme.as_str());

    Ok(ParsedProxyEndpoint {
        scheme,
        host,
        port,
        canonical_url,
        normalized_from_socks5h,
        extracted_username,
        extracted_password,
    })
}

/// Validates proxy credentials against character, delimiter, length, and scheme pairing rules.
pub fn validate_proxy_credentials(
    scheme: Option<ProxyScheme>,
    username: Option<&str>,
    password: Option<&str>,
    enabled: bool,
) -> Result<(), String> {
    if password.is_some() && username.is_none() {
        return Err("proxy.username is required when proxy.password is set".to_owned());
    }

    let max_bytes = match scheme {
        Some(ProxyScheme::Socks5) => MAX_SOCKS5_PROXY_CRED_BYTES,
        Some(ProxyScheme::Http | ProxyScheme::Https) | None => MAX_HTTP_PROXY_CRED_BYTES,
    };

    if let Some(user) = username {
        if user.is_empty() {
            return Err("proxy username cannot be empty".to_owned());
        }
        if user.chars().any(char::is_control) {
            return Err("proxy username must not contain control characters".to_owned());
        }
        if matches!(scheme, Some(ProxyScheme::Http | ProxyScheme::Https)) && user.contains(':') {
            return Err("HTTP/HTTPS proxy username must not contain ':'".to_owned());
        }
        if user.len() > max_bytes {
            return Err(format!(
                "proxy username exceeds maximum length of {max_bytes} UTF-8 bytes"
            ));
        }
    }

    if let Some(pass) = password {
        if pass.is_empty() {
            return Err("proxy password cannot be empty".to_owned());
        }
        if pass.chars().any(char::is_control) {
            return Err("proxy password must not contain control characters".to_owned());
        }
        if pass.len() > max_bytes {
            return Err(format!(
                "proxy password exceeds maximum length of {max_bytes} UTF-8 bytes"
            ));
        }
    }

    if enabled && username.is_some() && password.is_none() && scheme == Some(ProxyScheme::Socks5) {
        return Err(
            "SOCKS5 authentication requires both username and password (RFC 1929)".to_owned(),
        );
    }

    Ok(())
}

/// Validates, trims, and deduplicates user-configured `NO_PROXY` bypass entries.
///
/// - Enforces entry count `<= MAX_NO_PROXY_ENTRIES` (`128`) and entry length
///   `<= MAX_NO_PROXY_ENTRY_LEN` (`255`).
/// - Rejects control characters, embedded whitespace, commas `,`, and semicolons `;`.
/// - Deduplicates case-insensitively while normalizing `[::1]` -> `::1` against
///   [`MANDATORY_NO_PROXY_HOSTS`].
pub fn normalize_no_proxy_entries(entries: &[String]) -> Result<Vec<String>, String> {
    if entries.len() > MAX_NO_PROXY_ENTRIES {
        return Err(format!(
            "no_proxy cannot exceed {MAX_NO_PROXY_ENTRIES} entries"
        ));
    }

    let mut seen: HashSet<String> = MANDATORY_NO_PROXY_HOSTS
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let mut normalized = Vec::new();

    for raw in entries {
        if raw.chars().any(char::is_control) {
            return Err("no_proxy entries must not contain control characters".to_owned());
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_NO_PROXY_ENTRY_LEN {
            return Err(format!(
                "no_proxy entry exceeds maximum length of {MAX_NO_PROXY_ENTRY_LEN} characters"
            ));
        }
        if trimmed
            .chars()
            .any(|c| c == ',' || c == ';' || c.is_whitespace() || c.is_control())
        {
            return Err(
                "no_proxy entries must not contain commas, semicolons, whitespace, or control characters"
                    .to_owned(),
            );
        }
        let canonical = normalize_no_proxy_entry_canonical(trimmed);
        let dedup_key = canonical.to_ascii_lowercase();
        if seen.insert(dedup_key) {
            normalized.push(canonical.to_owned());
        }
    }

    Ok(normalized)
}

/// Redacts any inline credentials from a proxy URL string for safe `Debug` or error display.
///
/// Guaranteed never to echo inline `user:pass@` secrets, even when `raw` is malformed or uses an
/// unsupported scheme.
pub fn redact_proxy_url_for_display(raw: &str) -> String {
    if let Ok(endpoint) = validate_and_normalize_proxy_url(raw) {
        if endpoint.extracted_username.is_some() || endpoint.extracted_password.is_some() {
            let formatted_host = format_host_for_url(&endpoint.host);
            return format!(
                "{}://[REDACTED]@{}:{}",
                endpoint.scheme.as_str(),
                formatted_host,
                endpoint.port
            );
        }
        return endpoint.canonical_url;
    }

    let sanitized: String = raw.trim().chars().filter(|c| !c.is_control()).collect();

    if let Some(scheme_pos) = sanitized.find("://") {
        let prefix = &sanitized[..scheme_pos + 3];
        if prefix.contains('@') {
            return "[REDACTED]".to_owned();
        }
        let rest = &sanitized[scheme_pos + 3..];
        let auth_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let suffix = &rest[auth_end..];
        if suffix.contains('@') {
            return format!("{prefix}[REDACTED]");
        }
        if let Some(at_pos) = authority.rfind('@') {
            let host_part = &authority[at_pos + 1..];
            return format!("{prefix}[REDACTED]@{host_part}{suffix}");
        }
        return sanitized;
    }

    if sanitized.contains('@') {
        return "[REDACTED]".to_owned();
    }

    sanitized
}

fn normalize_no_proxy_entry_canonical(entry: &str) -> &str {
    if entry.eq_ignore_ascii_case("[::1]") {
        "::1"
    } else {
        entry
    }
}

fn format_host_for_url(host: &str) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    }
}

fn validate_and_normalize_proxy_host(raw_host: &str) -> Result<String, String> {
    if raw_host.is_empty() {
        return Err("proxy URL host cannot be empty".to_owned());
    }
    if raw_host.contains('%') {
        return Err("proxy URL host must not contain percent-encoding".to_owned());
    }
    if raw_host.contains('\\') {
        return Err("proxy URL host must not contain backslashes".to_owned());
    }
    if raw_host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("proxy URL host must not contain whitespace or control characters".to_owned());
    }

    // Re-parse under special scheme `http://` to defeat WHATWG non-special `socks5://` opaque
    // host acceptance and normalize domain casing / IP literals uniformly.
    let probe_url = Url::parse(&format!("http://{raw_host}"))
        .map_err(|_| "invalid proxy URL host".to_owned())?;
    if probe_url.port().is_some()
        || !probe_url.username().is_empty()
        || probe_url.password().is_some()
        || probe_url.query().is_some()
        || probe_url.fragment().is_some()
        || (probe_url.path() != "/" && !probe_url.path().is_empty())
    {
        return Err("invalid proxy URL host".to_owned());
    }

    match probe_url.host() {
        Some(Host::Ipv4(v4)) => Ok(v4.to_string()),
        Some(Host::Ipv6(v6)) => Ok(v6.to_string()),
        Some(Host::Domain(domain)) => {
            if domain.is_empty() || domain.len() > 255 {
                return Err("proxy URL hostname must be between 1 and 255 characters".to_owned());
            }
            if domain.starts_with('.') || domain.ends_with('.') {
                return Err("invalid proxy URL hostname".to_owned());
            }
            for label in domain.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                    })
                {
                    return Err("invalid proxy URL hostname".to_owned());
                }
            }
            Ok(domain.to_owned())
        }
        None => Err("proxy URL must include a hostname or IP address".to_owned()),
    }
}

fn check_raw_authority_userinfo(trimmed: &str) -> Result<(), String> {
    if let Some((_, rest)) = trimmed.split_once("://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if userinfo.is_empty() {
                return Err("proxy URL must not contain empty userinfo before '@'".to_owned());
            }
            if let Some((user_part, pass_part)) = userinfo.split_once(':') {
                if user_part.is_empty() {
                    return Err("proxy.username is required when proxy.password is set".to_owned());
                }
                if pass_part.is_empty() {
                    return Err("proxy password cannot be empty".to_owned());
                }
            }
        }
    }
    Ok(())
}

fn extract_inline_credentials(
    parsed: &Url,
    scheme: ProxyScheme,
) -> Result<(Option<String>, Option<String>), String> {
    let raw_user = parsed.username();
    let raw_pass = parsed.password();

    if raw_user.is_empty() && raw_pass.is_none() {
        return Ok((None, None));
    }
    if raw_user.is_empty() && raw_pass.is_some() {
        return Err("proxy.username is required when proxy.password is set".to_owned());
    }

    let decoded_user = percent_decode_rfc3986(raw_user)
        .map_err(|_| "invalid percent-encoding in proxy URL username".to_owned())?;
    let decoded_pass = match raw_pass {
        None => None,
        Some("") => return Err("proxy password cannot be empty".to_owned()),
        Some(raw_p) => Some(
            percent_decode_rfc3986(raw_p)
                .map_err(|_| "invalid percent-encoding in proxy URL password".to_owned())?,
        ),
    };

    validate_proxy_credentials(
        Some(scheme),
        Some(decoded_user.as_str()),
        decoded_pass.as_deref(),
        false,
    )?;

    Ok((Some(decoded_user), decoded_pass))
}

fn percent_encode_userinfo(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn percent_decode_rfc3986(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
