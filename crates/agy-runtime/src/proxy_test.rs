//! Pure-Rust proxy connectivity testing (`http://`, `https://`, `socks5://`) and bounded
//! custom CA certificate PEM validation (`AGY_CA_CERT`).
//!
//! Uses only `std` and `tokio::net::TcpStream` (`unsafe_code = "forbid"`, zero new crates).
//! Always probes the fixed target `oauth2.googleapis.com:443` and immediately closes the tunnel
//! once established, never sending OAuth tokens or user payloads.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;
use std::time::{Duration, Instant};

use agy_proxy_core::{
    MAX_CA_CERT_BYTES, ProxyRuntimeConfig, ProxyScheme, ProxyTestResult,
    redact_proxy_url_for_display, validate_proxy_credentials,
};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;

/// Default total deadline for a single proxy connectivity test.
pub const DEFAULT_PROXY_TEST_TIMEOUT: Duration = Duration::from_secs(10);

const PROXY_TEST_TARGET_HOST: &str = "oauth2.googleapis.com";
const PROXY_TEST_TARGET_PORT: u16 = 443;
const MAX_HTTP_CONNECT_RESPONSE_BYTES: u64 = 8 * 1024;
const MAX_REASON_PHRASE_BYTES: usize = 128;
const PEM_CERT_BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END_MARKER: &str = "-----END CERTIFICATE-----";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Validates a custom proxy CA certificate bundle file (`AGY_CA_CERT`).
///
/// Follows symlinks via `std::fs::metadata` so standard Linux/Nix CA bundles work, rejects
/// non-regular files (directories, FIFOs, sockets, devices), enforces
/// `0 < len <= MAX_CA_CERT_BYTES` (`4 MiB`), and performs a bounded read verifying that at least
/// one complete `-----BEGIN CERTIFICATE-----` ... `-----END CERTIFICATE-----` PEM block is present
/// and that every certificate block has valid base64 decoding to an ASN.1 DER `SEQUENCE` (`0x30`).
/// Never includes file contents in returned error messages.
pub fn validate_ca_cert_file(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err("CA certificate path cannot be empty".to_owned());
    }
    if raw.chars().any(char::is_control) {
        return Err("CA certificate path must not contain control characters".to_owned());
    }

    let meta =
        fs::metadata(path).map_err(|err| format!("CA certificate file is not readable: {err}"))?;
    if !meta.file_type().is_file() {
        return Err("CA certificate path must be a regular file".to_owned());
    }
    let file_len = meta.len();
    if file_len == 0 {
        return Err("CA certificate file is empty".to_owned());
    }
    if file_len > MAX_CA_CERT_BYTES {
        return Err(format!(
            "CA certificate file exceeds maximum size of {MAX_CA_CERT_BYTES} bytes"
        ));
    }

    let file =
        File::open(path).map_err(|err| format!("failed to open CA certificate file: {err}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CA_CERT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read CA certificate file: {err}"))?;

    if bytes.is_empty() {
        return Err("CA certificate file is empty".to_owned());
    }
    if (bytes.len() as u64) > MAX_CA_CERT_BYTES {
        return Err(format!(
            "CA certificate file exceeds maximum size of {MAX_CA_CERT_BYTES} bytes"
        ));
    }
    validate_pem_certificate_bundle(&bytes)?;

    Ok(())
}

/// Probes connectivity and handshake/authentication against the configured proxy endpoint under
/// a bounded total `timeout`, returning a redacted [`ProxyTestResult`].
///
/// Does not require `config.enabled == true` so operators can test draft proxy settings before
/// enabling them. Validates `config.ca_cert_path` before connecting for all proxy schemes.
pub async fn test_proxy_connectivity(
    config: &ProxyRuntimeConfig,
    timeout: Duration,
) -> ProxyTestResult {
    let started = Instant::now();
    let initial_redacted_url = config
        .url
        .as_deref()
        .map(redact_proxy_url_for_display)
        .unwrap_or_default();

    let endpoint = match config.parse_endpoint() {
        Ok(Some(ep)) => ep,
        Ok(None) => {
            return ProxyTestResult {
                ok: false,
                scheme: None,
                redacted_url: String::new(),
                latency_ms: elapsed_ms(started),
                stage: "validation".to_owned(),
                message: "Proxy URL is not configured".to_owned(),
            };
        }
        Err(err) => {
            return ProxyTestResult {
                ok: false,
                scheme: None,
                redacted_url: initial_redacted_url,
                latency_ms: elapsed_ms(started),
                stage: "validation".to_owned(),
                message: err,
            };
        }
    };

    let scheme = endpoint.scheme;
    let redacted_url = endpoint.canonical_url.clone();

    let (username, password) = if config.username.is_some() || config.password.is_some() {
        (config.username.as_deref(), config.password.as_deref())
    } else {
        (
            endpoint.extracted_username.as_deref(),
            endpoint.extracted_password.as_deref(),
        )
    };

    if let Err(err) = validate_proxy_credentials(Some(scheme), username, password, true) {
        return ProxyTestResult {
            ok: false,
            scheme: Some(scheme),
            redacted_url,
            latency_ms: elapsed_ms(started),
            stage: "validation".to_owned(),
            message: err,
        };
    }

    if let Some(ca_path) = config.ca_cert_path.clone() {
        let check = tokio::task::spawn_blocking(move || validate_ca_cert_file(&ca_path)).await;
        match check {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return ProxyTestResult {
                    ok: false,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: "validation".to_owned(),
                    message: err,
                };
            }
            Err(join_err) => {
                return ProxyTestResult {
                    ok: false,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: "validation".to_owned(),
                    message: format!("CA certificate validation task failed: {join_err}"),
                };
            }
        }
    }

    let deadline = tokio::time::Instant::now() + timeout;

    let mut stream = match tokio::time::timeout_at(
        deadline,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return ProxyTestResult {
                ok: false,
                scheme: Some(scheme),
                redacted_url,
                latency_ms: elapsed_ms(started),
                stage: "tcp_connect".to_owned(),
                message: format!("Failed to connect to proxy: {err}"),
            };
        }
        Err(_) => {
            return ProxyTestResult {
                ok: false,
                scheme: Some(scheme),
                redacted_url,
                latency_ms: elapsed_ms(started),
                stage: "tcp_connect".to_owned(),
                message: format!(
                    "Timed out connecting to proxy after {}ms",
                    timeout.as_millis()
                ),
            };
        }
    };

    match scheme {
        ProxyScheme::Https => {
            drop(stream);
            ProxyTestResult {
                ok: true,
                scheme: Some(scheme),
                redacted_url,
                latency_ms: elapsed_ms(started),
                stage: "tls_note".to_owned(),
                message: "TCP connection to HTTPS proxy succeeded (TCP-only check; TLS handshake, CA verification, and proxy authentication are not verified here and will be performed by agy)"
                    .to_owned(),
            }
        }
        ProxyScheme::Http => {
            let outcome = tokio::time::timeout_at(
                deadline,
                probe_http_connect(&mut stream, username, password),
            )
            .await;
            match outcome {
                Ok(Ok(message)) => ProxyTestResult {
                    ok: true,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: "ok".to_owned(),
                    message,
                },
                Ok(Err((stage, message))) => ProxyTestResult {
                    ok: false,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: stage.to_owned(),
                    message,
                },
                Err(_) => ProxyTestResult {
                    ok: false,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: "tunnel_handshake".to_owned(),
                    message: "Timed out waiting for HTTP CONNECT response from proxy".to_owned(),
                },
            }
        }
        ProxyScheme::Socks5 => {
            let outcome = tokio::time::timeout_at(
                deadline,
                probe_socks5_connect(&mut stream, username, password),
            )
            .await;
            match outcome {
                Ok(Ok(message)) => ProxyTestResult {
                    ok: true,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: "ok".to_owned(),
                    message,
                },
                Ok(Err((stage, message))) => ProxyTestResult {
                    ok: false,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: stage.to_owned(),
                    message,
                },
                Err(_) => ProxyTestResult {
                    ok: false,
                    scheme: Some(scheme),
                    redacted_url,
                    latency_ms: elapsed_ms(started),
                    stage: "tunnel_handshake".to_owned(),
                    message: "Timed out during SOCKS5 proxy handshake".to_owned(),
                },
            }
        }
    }
}

async fn probe_http_connect(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<String, (&'static str, String)> {
    let mut request = format!(
        "CONNECT {PROXY_TEST_TARGET_HOST}:{PROXY_TEST_TARGET_PORT} HTTP/1.1\r\n\
         Host: {PROXY_TEST_TARGET_HOST}:{PROXY_TEST_TARGET_PORT}\r\n"
    );
    if let Some(user) = username {
        let pass = password.unwrap_or("");
        let raw_cred = format!("{user}:{pass}");
        let encoded = encode_base64(raw_cred.as_bytes());
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    stream.write_all(request.as_bytes()).await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to send HTTP CONNECT request: {err}"),
        )
    })?;
    stream.flush().await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to flush HTTP CONNECT request: {err}"),
        )
    })?;

    // Strictly cap reading to 8 KiB and stop at the very first status line (never reading headers or body).
    let limited = stream.take(MAX_HTTP_CONNECT_RESPONSE_BYTES);
    let mut reader = BufReader::new(limited);
    let mut raw_line = Vec::new();
    reader
        .read_until(b'\n', &mut raw_line)
        .await
        .map_err(|err| {
            (
                "tunnel_handshake",
                format!("Failed to read HTTP CONNECT response: {err}"),
            )
        })?;

    if raw_line.is_empty() {
        return Err((
            "tunnel_handshake",
            "Proxy closed connection before sending an HTTP status line".to_owned(),
        ));
    }
    if !raw_line.ends_with(b"\n") {
        if (raw_line.len() as u64) >= MAX_HTTP_CONNECT_RESPONSE_BYTES {
            return Err((
                "tunnel_handshake",
                "HTTP proxy status line exceeded 8 KiB limit".to_owned(),
            ));
        }
        return Err((
            "tunnel_handshake",
            "Proxy closed connection with an incomplete HTTP status line".to_owned(),
        ));
    }

    raw_line.pop(); // '\n'
    if raw_line.last() == Some(&b'\r') {
        raw_line.pop();
    }

    let rest = raw_line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| raw_line.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(|| {
            (
                "tunnel_handshake",
                "Proxy returned a non-HTTP or unsupported HTTP status line".to_owned(),
            )
        })?;

    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return Err((
            "tunnel_handshake",
            "Proxy returned an invalid HTTP status code".to_owned(),
        ));
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return Err((
            "tunnel_handshake",
            "Proxy returned an invalid HTTP status line".to_owned(),
        ));
    }

    let code_str = std::str::from_utf8(&rest[..3]).map_err(|_| {
        (
            "tunnel_handshake",
            "Proxy returned an invalid HTTP status code".to_owned(),
        )
    })?;
    let status_code = code_str.parse::<u16>().map_err(|_| {
        (
            "tunnel_handshake",
            "Proxy returned an invalid HTTP status code".to_owned(),
        )
    })?;

    match status_code {
        200 => Ok(format!(
            "HTTP CONNECT tunnel to {PROXY_TEST_TARGET_HOST}:{PROXY_TEST_TARGET_PORT} succeeded"
        )),
        407 => Err((
            "proxy_auth",
            "Proxy rejected authentication (HTTP 407)".to_owned(),
        )),
        other => {
            let reason = sanitize_reason_phrase(rest.get(4..).unwrap_or(b""));
            let msg = if reason.is_empty() {
                format!("Proxy rejected HTTP CONNECT with status {other}")
            } else {
                format!("Proxy rejected HTTP CONNECT with status {other} ({reason})")
            };
            Err(("tunnel_handshake", msg))
        }
    }
}

async fn probe_socks5_connect(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<String, (&'static str, String)> {
    let has_creds = username.is_some() && password.is_some();
    let greeting: &[u8] = if has_creds {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };

    stream.write_all(greeting).await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to send SOCKS5 greeting: {err}"),
        )
    })?;
    stream.flush().await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to flush SOCKS5 greeting: {err}"),
        )
    })?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to read SOCKS5 greeting reply: {err}"),
        )
    })?;

    if method_reply[0] != 0x05 {
        return Err((
            "tunnel_handshake",
            format!(
                "SOCKS5 proxy returned unexpected protocol version 0x{:02x}",
                method_reply[0]
            ),
        ));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let (Some(user), Some(pass)) = (username, password) else {
                return Err((
                    "proxy_auth",
                    "SOCKS5 proxy required username/password authentication".to_owned(),
                ));
            };
            let ulen = u8::try_from(user.len()).map_err(|_| {
                (
                    "validation",
                    "SOCKS5 username exceeds 255-byte RFC 1929 limit".to_owned(),
                )
            })?;
            let plen = u8::try_from(pass.len()).map_err(|_| {
                (
                    "validation",
                    "SOCKS5 password exceeds 255-byte RFC 1929 limit".to_owned(),
                )
            })?;
            if ulen == 0 || plen == 0 {
                return Err((
                    "validation",
                    "SOCKS5 username and password must be between 1 and 255 bytes".to_owned(),
                ));
            }

            let mut auth_packet = Vec::with_capacity(3 + usize::from(ulen) + usize::from(plen));
            auth_packet.push(0x01);
            auth_packet.push(ulen);
            auth_packet.extend_from_slice(user.as_bytes());
            auth_packet.push(plen);
            auth_packet.extend_from_slice(pass.as_bytes());

            stream.write_all(&auth_packet).await.map_err(|err| {
                (
                    "proxy_auth",
                    format!("Failed to send SOCKS5 authentication packet: {err}"),
                )
            })?;
            stream.flush().await.map_err(|err| {
                (
                    "proxy_auth",
                    format!("Failed to flush SOCKS5 authentication packet: {err}"),
                )
            })?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await.map_err(|err| {
                (
                    "proxy_auth",
                    format!("Failed to read SOCKS5 authentication reply: {err}"),
                )
            })?;

            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err((
                    "proxy_auth",
                    "SOCKS5 proxy rejected username/password authentication".to_owned(),
                ));
            }
        }
        0xFF => {
            return Err((
                "proxy_auth",
                "SOCKS5 proxy rejected offered authentication methods".to_owned(),
            ));
        }
        other => {
            return Err((
                "proxy_auth",
                format!("SOCKS5 proxy selected unsupported authentication method 0x{other:02x}"),
            ));
        }
    }

    let host_bytes = PROXY_TEST_TARGET_HOST.as_bytes();
    let host_len = u8::try_from(host_bytes.len()).map_err(|_| {
        (
            "tunnel_handshake",
            "SOCKS5 target hostname exceeds 255 bytes".to_owned(),
        )
    })?;
    let mut connect_req = Vec::with_capacity(7 + host_bytes.len());
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_len]);
    connect_req.extend_from_slice(host_bytes);
    connect_req.extend_from_slice(&PROXY_TEST_TARGET_PORT.to_be_bytes());

    stream.write_all(&connect_req).await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to send SOCKS5 CONNECT request: {err}"),
        )
    })?;
    stream.flush().await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to flush SOCKS5 CONNECT request: {err}"),
        )
    })?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.map_err(|err| {
        (
            "tunnel_handshake",
            format!("Failed to read SOCKS5 CONNECT reply header: {err}"),
        )
    })?;

    if header[0] != 0x05 {
        return Err((
            "tunnel_handshake",
            format!(
                "SOCKS5 proxy returned unexpected reply version 0x{:02x}",
                header[0]
            ),
        ));
    }

    let rep = header[1];
    if rep != 0x00 {
        return Err((
            "tunnel_handshake",
            format!(
                "SOCKS5 CONNECT failed: {} (0x{rep:02x})",
                socks5_reply_error_description(rep)
            ),
        ));
    }

    let atyp = header[3];
    match atyp {
        0x01 => {
            let mut bnd = [0u8; 6];
            stream.read_exact(&mut bnd).await.map_err(|err| {
                (
                    "tunnel_handshake",
                    format!("Failed to read SOCKS5 IPv4 bind address: {err}"),
                )
            })?;
        }
        0x04 => {
            let mut bnd = [0u8; 18];
            stream.read_exact(&mut bnd).await.map_err(|err| {
                (
                    "tunnel_handshake",
                    format!("Failed to read SOCKS5 IPv6 bind address: {err}"),
                )
            })?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await.map_err(|err| {
                (
                    "tunnel_handshake",
                    format!("Failed to read SOCKS5 domain bind address length: {err}"),
                )
            })?;
            let mut bnd = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut bnd).await.map_err(|err| {
                (
                    "tunnel_handshake",
                    format!("Failed to read SOCKS5 domain bind address: {err}"),
                )
            })?;
        }
        other => {
            return Err((
                "tunnel_handshake",
                format!("SOCKS5 proxy returned unsupported bind address type 0x{other:02x}"),
            ));
        }
    }

    Ok(format!(
        "SOCKS5 tunnel to {PROXY_TEST_TARGET_HOST}:{PROXY_TEST_TARGET_PORT} succeeded"
    ))
}

fn socks5_reply_error_description(rep: u8) -> &'static str {
    match rep {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unassigned SOCKS5 error",
    }
}

fn sanitize_reason_phrase(raw: &[u8]) -> String {
    let mut out = String::new();
    for &b in raw {
        if (0x20..=0x7E).contains(&b) {
            if out.is_empty() && b == b' ' {
                continue;
            }
            if out.len() >= MAX_REASON_PHRASE_BYTES {
                break;
            }
            out.push(b as char);
        }
    }
    out.trim_end().to_owned()
}

fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn validate_pem_certificate_bundle(bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "CA certificate file is not valid UTF-8 PEM text".to_owned())?;

    let mut in_block = false;
    let mut b64_buf: Vec<u8> = Vec::new();
    let mut valid_blocks: usize = 0;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == PEM_CERT_BEGIN_MARKER {
            if in_block {
                return Err(
                    "CA certificate file contains a nested or unclosed PEM certificate block"
                        .to_owned(),
                );
            }
            in_block = true;
            b64_buf.clear();
            continue;
        }
        if line == PEM_CERT_END_MARKER {
            if !in_block {
                return Err(
                    "CA certificate file contains a stray '-----END CERTIFICATE-----' footer"
                        .to_owned(),
                );
            }
            let der = decode_pem_base64(&b64_buf).ok_or_else(|| {
                "CA certificate file contains a PEM certificate block with invalid base64 data"
                    .to_owned()
            })?;
            if der.len() < 2 || der[0] != 0x30 {
                return Err(
                    "CA certificate file contains a PEM certificate block that is not a valid DER X.509 SEQUENCE"
                        .to_owned(),
                );
            }
            valid_blocks = valid_blocks.saturating_add(1);
            in_block = false;
            b64_buf.clear();
            continue;
        }
        if in_block {
            if line.is_empty() {
                continue;
            }
            b64_buf.extend_from_slice(line.as_bytes());
        }
    }

    if in_block {
        return Err(
            "CA certificate file contains a truncated PEM certificate block missing '-----END CERTIFICATE-----'"
                .to_owned(),
        );
    }

    if valid_blocks == 0 {
        return Err(
            "CA certificate file does not contain a PEM '-----BEGIN CERTIFICATE-----' header"
                .to_owned(),
        );
    }

    Ok(())
}

fn decode_pem_base64(input: &[u8]) -> Option<Vec<u8>> {
    let (chunks, remainder) = input.as_chunks::<4>();
    if chunks.is_empty() || !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = base64_value(chunk[0])?;
        let b = base64_value(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';

        if (c_pad || d_pad) && !is_last {
            return None;
        }
        if c_pad && !d_pad {
            return None;
        }

        if c_pad {
            // Two padding chars (`==`): 1 output byte, lower 4 bits of `b` must be zero.
            if (b & 0x0F) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if d_pad {
            // One padding char (`=`): 2 output bytes, lower 2 bits of `c` must be zero.
            let c = base64_value(chunk[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = base64_value(chunk[2])?;
            let d = base64_value(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn base64_matches_rfc4648_test_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"alice:p@ss:word!", "YWxpY2U6cEBzczp3b3JkIQ=="),
            (&[0x00, 0xFF, 0xFB], "AP/7"),
            (&[0xFF], "/w=="),
            (&[0xFF, 0xFE], "//4="),
            ("café".as_bytes(), "Y2Fmw6k="),
            ("café:日本語".as_bytes(), "Y2Fmw6k65pel5pys6Kqe"),
        ];
        for (input, expected) in vectors {
            assert_eq!(encode_base64(input), *expected);
        }
    }

    #[test]
    fn validate_ca_cert_file_checks_pem_size_type_and_path_safety() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Valid PEM file passes.
        let valid_pem = tmp.path().join("corp-ca.pem");
        fs::write(
            &valid_pem,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write pem");
        assert!(validate_ca_cert_file(&valid_pem).is_ok());

        // Missing file rejected.
        let missing = tmp.path().join("does-not-exist.pem");
        assert!(validate_ca_cert_file(&missing).is_err());

        // Directory rejected.
        let dir = tmp.path().join("cert-dir");
        fs::create_dir(&dir).expect("mkdir");
        assert!(
            validate_ca_cert_file(&dir)
                .expect_err("directory must fail")
                .contains("regular file")
        );

        // Empty file rejected.
        let empty = tmp.path().join("empty.pem");
        fs::write(&empty, b"").expect("write empty");
        assert!(
            validate_ca_cert_file(&empty)
                .expect_err("empty must fail")
                .contains("empty")
        );

        // Non-PEM file rejected without leaking contents.
        let secret_marker = "TOP-SECRET-NON-PEM-CONTENT-999";
        let non_pem = tmp.path().join("not-a-cert.txt");
        fs::write(&non_pem, secret_marker).expect("write non-pem");
        let err = validate_ca_cert_file(&non_pem).expect_err("non-pem must fail");
        assert!(!err.contains(secret_marker));
        assert!(err.contains("BEGIN CERTIFICATE"));

        // Oversized (> 4 MiB) file rejected.
        let oversized = tmp.path().join("too-big.pem");
        let mut big_bytes = b"-----BEGIN CERTIFICATE-----\n".to_vec();
        big_bytes.resize((MAX_CA_CERT_BYTES as usize) + 16, b'A');
        fs::write(&oversized, big_bytes).expect("write oversized");
        assert!(
            validate_ca_cert_file(&oversized)
                .expect_err("oversized must fail")
                .contains("exceeds maximum size")
        );

        // Multi-certificate bundle with comments and CRLF line endings passes.
        let bundle_pem = tmp.path().join("bundle.pem");
        fs::write(
            &bundle_pem,
            "# Corporate Root CA\r\n-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----\r\n\r\n# Intermediate CA\r\n-----BEGIN CERTIFICATE-----\r\nMIIBIjAN\r\n-----END CERTIFICATE-----\r\n",
        )
        .expect("write bundle");
        assert!(validate_ca_cert_file(&bundle_pem).is_ok());

        // Header-only / truncated PEM without END marker rejected.
        let truncated = tmp.path().join("truncated.pem");
        fs::write(&truncated, "-----BEGIN CERTIFICATE-----\nMIIB\n").expect("write truncated");
        assert!(
            validate_ca_cert_file(&truncated)
                .expect_err("truncated PEM must fail")
                .contains("END CERTIFICATE")
        );

        // Empty PEM body rejected.
        let empty_body = tmp.path().join("empty-body.pem");
        fs::write(
            &empty_body,
            "-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n",
        )
        .expect("write empty body");
        assert!(
            validate_ca_cert_file(&empty_body)
                .expect_err("empty PEM body must fail")
                .contains("invalid base64")
        );

        // Invalid base64 inside PEM block rejected without leaking contents.
        let bad_b64 = tmp.path().join("bad-b64.pem");
        fs::write(
            &bad_b64,
            "-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n",
        )
        .expect("write bad b64");
        let bad_b64_err = validate_ca_cert_file(&bad_b64).expect_err("bad base64 must fail");
        assert!(!bad_b64_err.contains("NOT_VALID_BASE64"));
        assert!(bad_b64_err.contains("invalid base64"));

        // Valid base64 that does not decode to a DER SEQUENCE (0x30) rejected.
        let non_der = tmp.path().join("non-der.pem");
        fs::write(
            &non_der,
            "-----BEGIN CERTIFICATE-----\nSGVsbG8=\n-----END CERTIFICATE-----\n",
        )
        .expect("write non-der");
        assert!(
            validate_ca_cert_file(&non_der)
                .expect_err("non-DER base64 must fail")
                .contains("SEQUENCE")
        );

        // Control chars in path rejected.
        assert!(validate_ca_cert_file(Path::new("/tmp/bad\npath.pem")).is_err());
        assert!(validate_ca_cert_file(Path::new("   ")).is_err());
    }

    async fn spawn_one_shot_tcp_server<F, Fut>(handler: F) -> (u16, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                handler(stream).await;
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn http_connect_200_succeeds_and_verifies_fixed_target() {
        let (port, server) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut reader = BufReader::new(&mut stream);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.expect("read line");
                if n == 0 || line == "\r\n" {
                    break;
                }
                lines.push(line);
            }
            assert_eq!(
                lines.first().map(String::as_str),
                Some("CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\n")
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l == "Host: oauth2.googleapis.com:443\r\n")
            );
            assert!(
                !lines
                    .iter()
                    .any(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"))
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n")
                .await
                .expect("write response");
        })
        .await;

        let cfg = ProxyRuntimeConfig {
            enabled: false, // Draft config must still be testable.
            url: Some(format!("http://127.0.0.1:{port}")),
            ..Default::default()
        };
        let res = test_proxy_connectivity(&cfg, Duration::from_secs(5)).await;
        server.await.expect("server join");

        assert!(res.ok, "expected ok, got {res:?}");
        assert_eq!(res.scheme, Some(ProxyScheme::Http));
        assert_eq!(res.stage, "ok");
        assert_eq!(res.redacted_url, format!("http://127.0.0.1:{port}"));
    }

    #[tokio::test]
    async fn http_connect_sends_basic_auth_and_handles_407_without_leaking_password() {
        let secret = "super-secret-http-pw-407!";
        let expected_b64 = encode_base64(format!("alice:{secret}").as_bytes());
        let expected_header = format!("Proxy-Authorization: Basic {expected_b64}\r\n");

        // 1. Accepted auth -> 200.
        let expected_hdr_ok = expected_header.clone();
        let (port_ok, server_ok) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut reader = BufReader::new(&mut stream);
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.expect("read line");
                if n == 0 || line == "\r\n" {
                    break;
                }
                headers.push(line);
            }
            assert!(
                headers.contains(&expected_hdr_ok),
                "missing expected Proxy-Authorization header in {headers:?}"
            );
            stream
                .write_all(b"HTTP/1.0 200 OK\r\n\r\n")
                .await
                .expect("write 200");
        })
        .await;

        let cfg_ok = ProxyRuntimeConfig {
            enabled: true,
            url: Some(format!("http://127.0.0.1:{port_ok}")),
            username: Some("alice".to_owned()),
            password: Some(secret.to_owned()),
            ..Default::default()
        };
        let res_ok = test_proxy_connectivity(&cfg_ok, Duration::from_secs(5)).await;
        server_ok.await.expect("server join");
        assert!(res_ok.ok, "expected ok, got {res_ok:?}");
        assert_eq!(res_ok.stage, "ok");
        assert!(!res_ok.redacted_url.contains(secret));
        assert!(!res_ok.message.contains(secret));

        // 2. Rejected auth -> 407.
        let (port_407, server_407) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\n\r\nsecret body",
                )
                .await
                .expect("write 407");
        })
        .await;

        let cfg_407 = ProxyRuntimeConfig {
            enabled: true,
            url: Some(format!("http://alice:{secret}@127.0.0.1:{port_407}")),
            ..Default::default()
        };
        let res_407 = test_proxy_connectivity(&cfg_407, Duration::from_secs(5)).await;
        server_407.await.expect("server join");
        assert!(!res_407.ok);
        assert_eq!(res_407.stage, "proxy_auth");
        assert!(res_407.message.contains("407"));
        assert!(!res_407.redacted_url.contains(secret));
        assert!(!res_407.message.contains(secret));
        assert!(!res_407.message.contains("secret body"));
    }

    #[tokio::test]
    async fn http_connect_truncates_reason_phrase_and_rejects_oversized_garbage_response() {
        // 1. Non-200 status with control chars + >128-byte reason phrase is sanitized and truncated.
        let (port_502, server_502) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let long_reason = format!("Bad\x07\x1bGateway {}", "X".repeat(200));
            let resp = format!("HTTP/1.1 502 {long_reason}\r\nX-Secret: leaked\r\n\r\n");
            let _ = stream.write_all(resp.as_bytes()).await;
        })
        .await;

        let cfg_502 = ProxyRuntimeConfig {
            url: Some(format!("http://127.0.0.1:{port_502}")),
            ..Default::default()
        };
        let res_502 = test_proxy_connectivity(&cfg_502, Duration::from_secs(5)).await;
        server_502.await.expect("server join");
        assert!(!res_502.ok);
        assert_eq!(res_502.stage, "tunnel_handshake");
        assert!(res_502.message.contains("502"));
        assert!(!res_502.message.contains('\x07'));
        assert!(!res_502.message.contains('\x1b'));
        assert!(!res_502.message.contains("leaked"));
        // Reason inside parentheses is capped at 128 bytes.
        let paren_start = res_502.message.find('(').expect("reason parens");
        let paren_end = res_502.message.rfind(')').expect("reason parens close");
        assert!(paren_end - paren_start - 1 <= MAX_REASON_PHRASE_BYTES);

        // 2. Oversized (>8 KiB) garbage with no newline is rejected cleanly under cap.
        let (port_big, server_big) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let junk = vec![b'A'; 16 * 1024];
            let _ = stream.write_all(&junk).await;
        })
        .await;

        let cfg_big = ProxyRuntimeConfig {
            url: Some(format!("http://127.0.0.1:{port_big}")),
            ..Default::default()
        };
        let res_big = test_proxy_connectivity(&cfg_big, Duration::from_secs(5)).await;
        server_big.await.expect("server join");
        assert!(!res_big.ok);
        assert_eq!(res_big.stage, "tunnel_handshake");
        assert!(res_big.message.contains("8 KiB"));
    }

    #[tokio::test]
    async fn socks5_no_auth_and_all_bnd_addr_types_succeed() {
        for (atyp, bnd_payload) in [
            (0x01u8, vec![127, 0, 0, 1, 0x1F, 0x90]), // IPv4 + port
            (0x04u8, {
                let mut v = vec![0u8; 16];
                v[15] = 1;
                v.extend_from_slice(&[0x1F, 0x90]);
                v
            }), // IPv6 + port
            (0x03u8, {
                let domain = b"proxy.local";
                let mut v = vec![domain.len() as u8];
                v.extend_from_slice(domain);
                v.extend_from_slice(&[0x04, 0x38]);
                v
            }), // Domain + port
        ] {
            let (port, server) = spawn_one_shot_tcp_server(move |mut stream| async move {
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.expect("greeting");
                assert_eq!(greeting, [0x05, 0x01, 0x00]);
                stream.write_all(&[0x05, 0x00]).await.expect("method reply");

                let mut req_head = [0u8; 5];
                stream.read_exact(&mut req_head).await.expect("req head");
                assert_eq!(&req_head[..4], &[0x05, 0x01, 0x00, 0x03]);
                let domain_len = usize::from(req_head[4]);
                let mut target = vec![0u8; domain_len + 2];
                stream.read_exact(&mut target).await.expect("target");
                assert_eq!(&target[..domain_len], PROXY_TEST_TARGET_HOST.as_bytes());
                assert_eq!(&target[domain_len..], &PROXY_TEST_TARGET_PORT.to_be_bytes());

                let mut reply = vec![0x05, 0x00, 0x00, atyp];
                reply.extend_from_slice(&bnd_payload);
                stream.write_all(&reply).await.expect("reply");
            })
            .await;

            let cfg = ProxyRuntimeConfig {
                url: Some(format!("socks5://127.0.0.1:{port}")),
                ..Default::default()
            };
            let res = test_proxy_connectivity(&cfg, Duration::from_secs(5)).await;
            server.await.expect("server join");
            assert!(res.ok, "atyp 0x{atyp:02x} expected ok, got {res:?}");
            assert_eq!(res.scheme, Some(ProxyScheme::Socks5));
            assert_eq!(res.stage, "ok");
        }
    }

    #[tokio::test]
    async fn socks5_rfc1929_auth_pass_fail_and_method_rejection() {
        let secret = "socks5-secret-pass!";

        // 1. Auth passes.
        let (port_ok, server_ok) = spawn_one_shot_tcp_server(move |mut stream| async move {
            let mut greeting = [0u8; 4];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            stream.write_all(&[0x05, 0x02]).await.expect("select 0x02");

            let mut auth_head = [0u8; 2];
            stream.read_exact(&mut auth_head).await.expect("auth head");
            assert_eq!(auth_head[0], 0x01);
            let mut user = vec![0u8; usize::from(auth_head[1])];
            stream.read_exact(&mut user).await.expect("user");
            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await.expect("plen");
            let mut pass = vec![0u8; usize::from(plen[0])];
            stream.read_exact(&mut pass).await.expect("pass");
            assert_eq!(user, b"alice");
            assert_eq!(pass, secret.as_bytes());

            stream.write_all(&[0x01, 0x00]).await.expect("auth ok");

            let mut req_head = [0u8; 5];
            stream.read_exact(&mut req_head).await.expect("req head");
            let mut tail = vec![0u8; usize::from(req_head[4]) + 2];
            stream.read_exact(&mut tail).await.expect("req tail");
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .expect("connect ok");
        })
        .await;

        let cfg_ok = ProxyRuntimeConfig {
            url: Some(format!("socks5h://127.0.0.1:{port_ok}")),
            username: Some("alice".to_owned()),
            password: Some(secret.to_owned()),
            ..Default::default()
        };
        let res_ok = test_proxy_connectivity(&cfg_ok, Duration::from_secs(5)).await;
        server_ok.await.expect("server join");
        assert!(res_ok.ok, "expected ok, got {res_ok:?}");
        assert_eq!(res_ok.stage, "ok");
        assert_eq!(res_ok.redacted_url, format!("socks5://127.0.0.1:{port_ok}"));
        assert!(!res_ok.message.contains(secret));

        // 2. Auth fails (status 0x01).
        let (port_fail, server_fail) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut greeting = [0u8; 4];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[0x05, 0x02]).await.expect("select 0x02");
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf).await;
            stream.write_all(&[0x01, 0x01]).await.expect("auth fail");
        })
        .await;

        let cfg_fail = ProxyRuntimeConfig {
            url: Some(format!("socks5://127.0.0.1:{port_fail}")),
            username: Some("alice".to_owned()),
            password: Some(secret.to_owned()),
            ..Default::default()
        };
        let res_fail = test_proxy_connectivity(&cfg_fail, Duration::from_secs(5)).await;
        server_fail.await.expect("server join");
        assert!(!res_fail.ok);
        assert_eq!(res_fail.stage, "proxy_auth");
        assert!(!res_fail.message.contains(secret));
        assert!(!res_fail.redacted_url.contains(secret));

        // 3. Server rejects offered methods (0xFF).
        let (port_ff, server_ff) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[0x05, 0xFF]).await.expect("reject 0xFF");
        })
        .await;

        let cfg_ff = ProxyRuntimeConfig {
            url: Some(format!("socks5://127.0.0.1:{port_ff}")),
            ..Default::default()
        };
        let res_ff = test_proxy_connectivity(&cfg_ff, Duration::from_secs(5)).await;
        server_ff.await.expect("server join");
        assert!(!res_ff.ok);
        assert_eq!(res_ff.stage, "proxy_auth");
    }

    #[tokio::test]
    async fn socks5_rep_nonzero_fails_immediately_even_if_server_closes_after_header() {
        let (port, server) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[0x05, 0x00]).await.expect("no auth");

            let mut req_head = [0u8; 5];
            stream.read_exact(&mut req_head).await.expect("req head");
            let mut tail = vec![0u8; usize::from(req_head[4]) + 2];
            stream.read_exact(&mut tail).await.expect("req tail");

            // Write ONLY the 4-byte error header with REP = 0x05 (connection refused) and close!
            stream
                .write_all(&[0x05, 0x05, 0x00, 0x01])
                .await
                .expect("write rep 0x05");
        })
        .await;

        let cfg = ProxyRuntimeConfig {
            url: Some(format!("socks5://127.0.0.1:{port}")),
            ..Default::default()
        };
        let res = test_proxy_connectivity(&cfg, Duration::from_secs(5)).await;
        server.await.expect("server join");
        assert!(!res.ok);
        assert_eq!(res.stage, "tunnel_handshake");
        assert!(res.message.contains("connection refused"));
        assert!(res.message.contains("0x05"));
    }

    #[tokio::test]
    async fn socks5_rejects_unexpected_method_selection_and_unsupported_atyp() {
        // (a) Server selects 0x02 (username/password) when client sent no credentials.
        let (port_auth_req, server_auth_req) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x02]).await.expect("select 0x02");
        })
        .await;

        let cfg_auth_req = ProxyRuntimeConfig {
            url: Some(format!("socks5://127.0.0.1:{port_auth_req}")),
            ..Default::default()
        };
        let res_auth_req = test_proxy_connectivity(&cfg_auth_req, Duration::from_secs(5)).await;
        server_auth_req.await.expect("server join");
        assert!(!res_auth_req.ok);
        assert_eq!(res_auth_req.scheme, Some(ProxyScheme::Socks5));
        assert_eq!(res_auth_req.stage, "proxy_auth");
        assert!(res_auth_req.message.contains("username/password"));

        // (b) Server selects unexpected method byte 0x01 (GSSAPI).
        let (port_bad_method, server_bad_method) =
            spawn_one_shot_tcp_server(|mut stream| async move {
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.expect("greeting");
                assert_eq!(greeting, [0x05, 0x01, 0x00]);
                stream.write_all(&[0x05, 0x01]).await.expect("select 0x01");
            })
            .await;

        let cfg_bad_method = ProxyRuntimeConfig {
            url: Some(format!("socks5://127.0.0.1:{port_bad_method}")),
            ..Default::default()
        };
        let res_bad_method = test_proxy_connectivity(&cfg_bad_method, Duration::from_secs(5)).await;
        server_bad_method.await.expect("server join");
        assert!(!res_bad_method.ok);
        assert_eq!(res_bad_method.scheme, Some(ProxyScheme::Socks5));
        assert_eq!(res_bad_method.stage, "proxy_auth");
        assert!(res_bad_method.message.contains("0x01"));

        // (c) Server returns unsupported ATYP 0x09 on CONNECT reply.
        let (port_bad_atyp, server_bad_atyp) = spawn_one_shot_tcp_server(|mut stream| async move {
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).await.expect("no auth");

            let mut req_head = [0u8; 5];
            stream.read_exact(&mut req_head).await.expect("req head");
            let mut tail = vec![0u8; usize::from(req_head[4]) + 2];
            stream.read_exact(&mut tail).await.expect("req tail");

            stream
                .write_all(&[0x05, 0x00, 0x00, 0x09])
                .await
                .expect("write unsupported atyp 0x09");
        })
        .await;

        let cfg_bad_atyp = ProxyRuntimeConfig {
            url: Some(format!("socks5://127.0.0.1:{port_bad_atyp}")),
            ..Default::default()
        };
        let res_bad_atyp = test_proxy_connectivity(&cfg_bad_atyp, Duration::from_secs(5)).await;
        server_bad_atyp.await.expect("server join");
        assert!(!res_bad_atyp.ok);
        assert_eq!(res_bad_atyp.scheme, Some(ProxyScheme::Socks5));
        assert_eq!(res_bad_atyp.stage, "tunnel_handshake");
        assert!(res_bad_atyp.message.contains("0x09"));
    }

    #[tokio::test]
    async fn https_tcp_reachability_and_all_schemes_validate_ca_cert_before_connect() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let valid_pem = tmp.path().join("valid.pem");
        fs::write(
            &valid_pem,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write valid pem");
        let bad_pem = tmp.path().join("bad.pem");
        fs::write(&bad_pem, "not a certificate").expect("write bad pem");

        // All schemes reject invalid CA cert at validation stage BEFORE connecting.
        for url in [
            "http://127.0.0.1:1",
            "https://127.0.0.1:1",
            "socks5://127.0.0.1:1",
        ] {
            let cfg = ProxyRuntimeConfig {
                url: Some(url.to_owned()),
                ca_cert_path: Some(bad_pem.clone()),
                ..Default::default()
            };
            let res = test_proxy_connectivity(&cfg, Duration::from_secs(5)).await;
            assert!(!res.ok, "expected CA failure for {url}");
            assert_eq!(
                res.stage, "validation",
                "expected validation stage for {url}"
            );
        }

        // HTTPS with valid CA cert succeeds at TCP connect with stage "tls_note".
        let (port, server) = spawn_one_shot_tcp_server(|_stream| async move {}).await;
        let cfg = ProxyRuntimeConfig {
            url: Some(format!("https://127.0.0.1:{port}")),
            ca_cert_path: Some(valid_pem),
            ..Default::default()
        };
        let res = test_proxy_connectivity(&cfg, Duration::from_secs(5)).await;
        server.await.expect("server join");
        assert!(res.ok, "expected ok for https tcp connect, got {res:?}");
        assert_eq!(res.scheme, Some(ProxyScheme::Https));
        assert_eq!(res.stage, "tls_note");
        assert!(
            res.message
                .contains("TCP connection to HTTPS proxy succeeded")
        );
    }

    #[tokio::test]
    async fn unreachable_port_returns_tcp_connect_failure() {
        // Bind and immediately drop a loopback listener to obtain an unused port.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let cfg = ProxyRuntimeConfig {
            url: Some(format!("http://127.0.0.1:{port}")),
            ..Default::default()
        };
        let res = test_proxy_connectivity(&cfg, Duration::from_secs(3)).await;
        assert!(!res.ok);
        assert_eq!(res.scheme, Some(ProxyScheme::Http));
        assert_eq!(res.stage, "tcp_connect");
    }

    #[tokio::test]
    async fn silent_stalling_proxy_times_out_cleanly() {
        let (port, server) = spawn_one_shot_tcp_server(|stream| async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(stream);
        })
        .await;

        let cfg = ProxyRuntimeConfig {
            url: Some(format!("http://127.0.0.1:{port}")),
            ..Default::default()
        };
        let res = test_proxy_connectivity(&cfg, Duration::from_millis(120)).await;
        assert!(!res.ok);
        assert_eq!(res.scheme, Some(ProxyScheme::Http));
        assert_eq!(res.stage, "tunnel_handshake");
        assert!(res.message.contains("Timed out"));
        server.abort();
    }
}
