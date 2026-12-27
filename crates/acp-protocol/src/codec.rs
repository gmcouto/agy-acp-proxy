//! Strict newline-delimited JSON-RPC 2.0 (NDJSON) codec for ACP transports.
//!
//! Mirrors `t3code/packages/effect-acp/src/protocol.ts`:
//! - Skips blank/whitespace-only lines.
//! - Rejects any non-blank complete line containing malformed JSON or invalid JSON-RPC 2.0 frames.
//! - Tolerates an incomplete/truncated trailing line (including truncated UTF-8) ONLY at clean EOF
//!   so an upstream crash exit status can be surfaced cleanly.
//! - Enforces a bounded 64 MiB maximum line size (`MAX_LINE_BYTES`) to accommodate T3 Code's
//!   30 MiB decoded (~40 MiB base64) inline media prompt budget plus surrounding JSON overhead.
//! - Never writes diagnostics or errors to `stdout`.

use std::fmt;
use std::pin::Pin;

use bytes::{BufMut, BytesMut};
use futures_util::Stream;
use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{Decoder, Encoder};

/// JSON-RPC protocol version string required on all frames.
pub const JSONRPC_VERSION: &str = "2.0";

/// Maximum permitted NDJSON line length in bytes (`64 MiB`).
///
/// T3 Code allows up to `30 MiB` of decoded inline images and `10 MiB` WAV audio (`~40 MiB` base64)
/// in a single `session/prompt` frame (`AntigravityAcpSupport.ts`).
pub const MAX_LINE_BYTES: usize = 64 * 1024 * 1024;

/// JSON-RPC 2.0 error code: Invalid JSON was received by the server.
pub const PARSE_ERROR: i32 = -32700;
/// JSON-RPC 2.0 error code: The JSON sent is not a valid Request object.
pub const INVALID_REQUEST: i32 = -32600;
/// JSON-RPC 2.0 error code: The method does not exist / is not available.
pub const METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC 2.0 error code: Invalid method parameter(s).
pub const INVALID_PARAMS: i32 = -32602;
/// JSON-RPC 2.0 error code: Internal JSON-RPC error.
pub const INTERNAL_ERROR: i32 = -32603;
/// ACP JSON-RPC error code: Request was cancelled.
pub const REQUEST_CANCELLED: i32 = -32800;
/// ACP JSON-RPC error code: Authentication is required before continuing.
pub const AUTH_REQUIRED: i32 = -32000;
/// ACP JSON-RPC error code: Referenced session or resource was not found.
pub const RESOURCE_NOT_FOUND: i32 = -32002;
/// ACP JSON-RPC error code (v1.36.0): Account or pool quota has been exceeded.
///
/// May carry `data: { "resetsAt": "<RFC3339>" }` (`packages/provider-acp-registry/src/server/adapter.ts`).
pub const QUOTA_EXCEEDED: i32 = -32003;

/// Typed errors produced by the strict ACP NDJSON codec.
#[derive(Debug, Error)]
pub enum AcpCodecError {
    /// Underlying transport I/O error.
    #[error("I/O error on ACP NDJSON stream: {0}")]
    Io(#[from] std::io::Error),
    /// Frame line exceeded the configured byte ceiling.
    #[error("ACP NDJSON line exceeded maximum size of {max_bytes} bytes")]
    LineTooLarge {
        /// Maximum permitted bytes for a single line.
        max_bytes: usize,
    },
    /// Complete line contained invalid UTF-8 bytes.
    #[error("ACP NDJSON line is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    /// Non-blank complete line failed JSON parsing or encoding.
    #[error("malformed JSON in ACP NDJSON frame: {0}")]
    InvalidJson(#[from] serde_json::Error),
    /// Parsed JSON violated strict JSON-RPC 2.0 frame requirements.
    #[error("invalid JSON-RPC 2.0 frame: {0}")]
    InvalidFrame(String),
}

/// JSON-RPC 2.0 request/response identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    /// 64-bit signed integer identifier.
    Number(i64),
    /// String identifier.
    String(String),
    /// Explicit JSON `null` identifier (permitted on error responses).
    Null,
}

impl JsonRpcId {
    /// Returns the numeric identifier if this ID is a [`JsonRpcId::Number`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the string identifier if this ID is a [`JsonRpcId::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns `true` if this ID is [`JsonRpcId::Null`].
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Attempts to convert a positive numeric identifier into `i32`.
    pub fn as_positive_i32(&self) -> Option<i32> {
        match self {
            Self::Number(n) if *n > 0 => i32::try_from(*n).ok(),
            _ => None,
        }
    }
}

impl fmt::Display for JsonRpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
            Self::Null => f.write_str("null"),
        }
    }
}

impl From<i32> for JsonRpcId {
    fn from(value: i32) -> Self {
        Self::Number(i64::from(value))
    }
}

impl From<i64> for JsonRpcId {
    fn from(value: i64) -> Self {
        Self::Number(value)
    }
}

impl From<String> for JsonRpcId {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for JsonRpcId {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Integer error code (`-32700`, `-32600`, `-32000`, etc.).
    pub code: i32,
    /// Concise error message.
    pub message: String,
    /// Optional structured error details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Creates a new JSON-RPC error without extra `data`.
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Creates a new JSON-RPC error with optional `data`.
    pub fn with_data(code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

impl fmt::Display for JsonRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON-RPC error {}: {}", self.code, self.message)
    }
}

/// JSON-RPC 2.0 request frame (contains `"id"` and `"method"`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcRequest {
    /// Protocol version string (must equal `"2.0"`).
    pub jsonrpc: String,
    /// Correlation identifier.
    pub id: JsonRpcId,
    /// Method name.
    pub method: String,
    /// Optional structured parameters (`Object`, `Array`, or `None`).
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Constructs a new JSON-RPC 2.0 request.
    pub fn new(id: JsonRpcId, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.into(),
            params,
        }
    }

    /// Constructs a request by serializing `params` into a JSON value.
    pub fn from_params<T: Serialize>(
        id: JsonRpcId,
        method: impl Into<String>,
        params: &T,
    ) -> Result<Self, AcpCodecError> {
        let value = serde_json::to_value(params)?;
        validate_optional_params(Some(&value))?;
        Ok(Self::new(id, method, Some(value)))
    }
}

impl Serialize for JsonRpcRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 3 + usize::from(self.params.is_some());
        let mut map = serializer.serialize_map(Some(field_count))?;
        map.serialize_entry("jsonrpc", &self.jsonrpc)?;
        map.serialize_entry("id", &self.id)?;
        map.serialize_entry("method", &self.method)?;
        if let Some(params) = &self.params {
            map.serialize_entry("params", params)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for JsonRpcRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        parse_request_map(map).map_err(de::Error::custom)
    }
}

/// JSON-RPC 2.0 notification frame (contains `"method"` and MUST omit `"id"`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcNotification {
    /// Protocol version string (must equal `"2.0"`).
    pub jsonrpc: String,
    /// Notification method name.
    pub method: String,
    /// Optional structured parameters (`Object`, `Array`, or `None`).
    pub params: Option<Value>,
}

impl JsonRpcNotification {
    /// Constructs a new JSON-RPC 2.0 notification (with no `"id"`).
    pub fn new(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: method.into(),
            params,
        }
    }

    /// Constructs a notification by serializing `params` into a JSON value.
    pub fn from_params<T: Serialize>(
        method: impl Into<String>,
        params: &T,
    ) -> Result<Self, AcpCodecError> {
        let value = serde_json::to_value(params)?;
        validate_optional_params(Some(&value))?;
        Ok(Self::new(method, Some(value)))
    }
}

impl Serialize for JsonRpcNotification {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 2 + usize::from(self.params.is_some());
        let mut map = serializer.serialize_map(Some(field_count))?;
        map.serialize_entry("jsonrpc", &self.jsonrpc)?;
        map.serialize_entry("method", &self.method)?;
        if let Some(params) = &self.params {
            map.serialize_entry("params", params)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for JsonRpcNotification {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        parse_notification_map(map).map_err(de::Error::custom)
    }
}

/// Exclusive outcome payload of a JSON-RPC 2.0 response.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcResponseOutcome {
    /// Successful result (including `Value::Null` when `"result": null` was returned).
    Result(Value),
    /// Structured JSON-RPC error.
    Error(JsonRpcError),
}

/// JSON-RPC 2.0 response frame (contains `"id"` and strictly one of `"result"` or `"error"`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponse {
    /// Protocol version string (must equal `"2.0"`).
    pub jsonrpc: String,
    /// Correlation identifier matching the originating request.
    pub id: JsonRpcId,
    /// Response outcome (`Result` or `Error`).
    pub outcome: JsonRpcResponseOutcome,
}

impl JsonRpcResponse {
    /// Constructs a successful response with a JSON `Value`.
    pub fn result(id: JsonRpcId, value: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            outcome: JsonRpcResponseOutcome::Result(value),
        }
    }

    /// Constructs a successful response by serializing `value`.
    pub fn from_result<T: Serialize>(id: JsonRpcId, value: &T) -> Result<Self, AcpCodecError> {
        Ok(Self::result(id, serde_json::to_value(value)?))
    }

    /// Constructs an error response.
    pub fn error(id: JsonRpcId, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            outcome: JsonRpcResponseOutcome::Error(error),
        }
    }

    /// Returns `true` when this response carries a result.
    pub fn is_ok(&self) -> bool {
        matches!(self.outcome, JsonRpcResponseOutcome::Result(_))
    }

    /// Returns `true` when this response carries an error.
    pub fn is_err(&self) -> bool {
        matches!(self.outcome, JsonRpcResponseOutcome::Error(_))
    }

    /// Borrows the result JSON value if this is a success response.
    pub fn result_value(&self) -> Option<&Value> {
        match &self.outcome {
            JsonRpcResponseOutcome::Result(value) => Some(value),
            JsonRpcResponseOutcome::Error(_) => None,
        }
    }

    /// Borrows the error object if this is an error response.
    pub fn error_value(&self) -> Option<&JsonRpcError> {
        match &self.outcome {
            JsonRpcResponseOutcome::Error(err) => Some(err),
            JsonRpcResponseOutcome::Result(_) => None,
        }
    }

    /// Converts this response into a standard `Result<Value, JsonRpcError>`.
    pub fn into_result(self) -> Result<Value, JsonRpcError> {
        match self.outcome {
            JsonRpcResponseOutcome::Result(value) => Ok(value),
            JsonRpcResponseOutcome::Error(err) => Err(err),
        }
    }
}

impl Serialize for JsonRpcResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("jsonrpc", &self.jsonrpc)?;
        map.serialize_entry("id", &self.id)?;
        match &self.outcome {
            JsonRpcResponseOutcome::Result(result) => {
                map.serialize_entry("result", result)?;
            }
            JsonRpcResponseOutcome::Error(error) => {
                map.serialize_entry("error", error)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for JsonRpcResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        parse_response_map(map).map_err(de::Error::custom)
    }
}

/// Discriminated JSON-RPC 2.0 frame transported over NDJSON.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcMessage {
    /// Request expecting a matching [`JsonRpcResponse`].
    Request(JsonRpcRequest),
    /// Response correlated by `id` to a prior [`JsonRpcRequest`].
    Response(JsonRpcResponse),
    /// One-way notification (MUST omit `"id"`).
    Notification(JsonRpcNotification),
}

impl JsonRpcMessage {
    /// Returns the correlation ID for requests and responses, or `None` for notifications.
    pub fn id(&self) -> Option<&JsonRpcId> {
        match self {
            Self::Request(req) => Some(&req.id),
            Self::Response(resp) => Some(&resp.id),
            Self::Notification(_) => None,
        }
    }

    /// Returns the method name for requests and notifications, or `None` for responses.
    pub fn method(&self) -> Option<&str> {
        match self {
            Self::Request(req) => Some(&req.method),
            Self::Notification(notif) => Some(&notif.method),
            Self::Response(_) => None,
        }
    }

    /// Returns a reference to the inner [`JsonRpcRequest`], if any.
    pub fn as_request(&self) -> Option<&JsonRpcRequest> {
        match self {
            Self::Request(req) => Some(req),
            _ => None,
        }
    }

    /// Returns a reference to the inner [`JsonRpcResponse`], if any.
    pub fn as_response(&self) -> Option<&JsonRpcResponse> {
        match self {
            Self::Response(resp) => Some(resp),
            _ => None,
        }
    }

    /// Returns a reference to the inner [`JsonRpcNotification`], if any.
    pub fn as_notification(&self) -> Option<&JsonRpcNotification> {
        match self {
            Self::Notification(notif) => Some(notif),
            _ => None,
        }
    }
}

impl From<JsonRpcRequest> for JsonRpcMessage {
    fn from(value: JsonRpcRequest) -> Self {
        Self::Request(value)
    }
}

impl From<JsonRpcResponse> for JsonRpcMessage {
    fn from(value: JsonRpcResponse) -> Self {
        Self::Response(value)
    }
}

impl From<JsonRpcNotification> for JsonRpcMessage {
    fn from(value: JsonRpcNotification) -> Self {
        Self::Notification(value)
    }
}

impl Serialize for JsonRpcMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Request(req) => req.serialize(serializer),
            Self::Response(resp) => resp.serialize(serializer),
            Self::Notification(notif) => notif.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for JsonRpcMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        parse_message_value(value).map_err(de::Error::custom)
    }
}

fn validate_jsonrpc_version(map: &Map<String, Value>) -> Result<String, AcpCodecError> {
    let version = map
        .get("jsonrpc")
        .and_then(Value::as_str)
        .ok_or_else(|| AcpCodecError::InvalidFrame("missing string field 'jsonrpc'".to_owned()))?;
    if version != JSONRPC_VERSION {
        return Err(AcpCodecError::InvalidFrame(format!(
            "unsupported jsonrpc version '{version}'"
        )));
    }
    Ok(version.to_owned())
}

fn validate_optional_params(params: Option<&Value>) -> Result<(), AcpCodecError> {
    match params {
        None | Some(Value::Null | Value::Object(_) | Value::Array(_)) => Ok(()),
        Some(_) => Err(AcpCodecError::InvalidFrame(
            "JSON-RPC 'params' must be an object, array, or null".to_owned(),
        )),
    }
}

fn take_normalized_params(map: &mut Map<String, Value>) -> Result<Option<Value>, AcpCodecError> {
    let params = map.remove("params");
    validate_optional_params(params.as_ref())?;
    Ok(match params {
        Some(Value::Null) | None => None,
        Some(other) => Some(other),
    })
}

fn parse_id(value: Value) -> Result<JsonRpcId, AcpCodecError> {
    serde_json::from_value(value)
        .map_err(|err| AcpCodecError::InvalidFrame(format!("invalid JSON-RPC 'id': {err}")))
}

fn parse_request_map(mut map: Map<String, Value>) -> Result<JsonRpcRequest, AcpCodecError> {
    let jsonrpc = validate_jsonrpc_version(&map)?;
    if map.contains_key("result") || map.contains_key("error") {
        return Err(AcpCodecError::InvalidFrame(
            "request frame cannot contain 'result' or 'error'".to_owned(),
        ));
    }
    let id_value = map
        .remove("id")
        .ok_or_else(|| AcpCodecError::InvalidFrame("request frame missing 'id'".to_owned()))?;
    let id = parse_id(id_value)?;
    let method = match map.remove("method") {
        Some(Value::String(m)) if !m.is_empty() => m,
        Some(Value::String(_)) => {
            return Err(AcpCodecError::InvalidFrame(
                "request 'method' must not be empty".to_owned(),
            ));
        }
        _ => {
            return Err(AcpCodecError::InvalidFrame(
                "request frame missing string 'method'".to_owned(),
            ));
        }
    };
    let params = take_normalized_params(&mut map)?;
    Ok(JsonRpcRequest {
        jsonrpc,
        id,
        method,
        params,
    })
}

fn parse_notification_map(
    mut map: Map<String, Value>,
) -> Result<JsonRpcNotification, AcpCodecError> {
    let jsonrpc = validate_jsonrpc_version(&map)?;
    if map.contains_key("id") {
        return Err(AcpCodecError::InvalidFrame(
            "notification frame MUST NOT contain 'id'".to_owned(),
        ));
    }
    if map.contains_key("result") || map.contains_key("error") {
        return Err(AcpCodecError::InvalidFrame(
            "notification frame cannot contain 'result' or 'error'".to_owned(),
        ));
    }
    let method = match map.remove("method") {
        Some(Value::String(m)) if !m.is_empty() => m,
        Some(Value::String(_)) => {
            return Err(AcpCodecError::InvalidFrame(
                "notification 'method' must not be empty".to_owned(),
            ));
        }
        _ => {
            return Err(AcpCodecError::InvalidFrame(
                "notification frame missing string 'method'".to_owned(),
            ));
        }
    };
    let params = take_normalized_params(&mut map)?;
    Ok(JsonRpcNotification {
        jsonrpc,
        method,
        params,
    })
}

fn parse_response_map(mut map: Map<String, Value>) -> Result<JsonRpcResponse, AcpCodecError> {
    let jsonrpc = validate_jsonrpc_version(&map)?;
    if map.contains_key("method") {
        return Err(AcpCodecError::InvalidFrame(
            "response frame cannot contain 'method'".to_owned(),
        ));
    }
    let id_value = map
        .remove("id")
        .ok_or_else(|| AcpCodecError::InvalidFrame("response frame missing 'id'".to_owned()))?;
    let id = parse_id(id_value)?;
    let has_result = map.contains_key("result");
    let has_error = map.contains_key("error");
    if has_result == has_error {
        return Err(AcpCodecError::InvalidFrame(
            "response frame must contain strictly one of 'result' or 'error'".to_owned(),
        ));
    }
    let outcome = if has_result {
        let value = map.remove("result").unwrap_or(Value::Null);
        JsonRpcResponseOutcome::Result(value)
    } else {
        let err_val = map.remove("error").unwrap_or(Value::Null);
        let err: JsonRpcError = serde_json::from_value(err_val).map_err(|err| {
            AcpCodecError::InvalidFrame(format!("invalid JSON-RPC 'error' object: {err}"))
        })?;
        JsonRpcResponseOutcome::Error(err)
    };
    Ok(JsonRpcResponse {
        jsonrpc,
        id,
        outcome,
    })
}

fn parse_message_value(value: Value) -> Result<JsonRpcMessage, AcpCodecError> {
    let Value::Object(map) = value else {
        return Err(AcpCodecError::InvalidFrame(
            "JSON-RPC 2.0 frame must be a JSON object".to_owned(),
        ));
    };
    if map.contains_key("method") {
        if map.contains_key("id") {
            Ok(JsonRpcMessage::Request(parse_request_map(map)?))
        } else {
            Ok(JsonRpcMessage::Notification(parse_notification_map(map)?))
        }
    } else {
        Ok(JsonRpcMessage::Response(parse_response_map(map)?))
    }
}

/// Parses a single non-blank NDJSON line strictly into a [`JsonRpcMessage`].
pub fn decode_ndjson_line(line: &str) -> Result<JsonRpcMessage, AcpCodecError> {
    let value: Value = serde_json::from_str(line)?;
    parse_message_value(value)
}

/// Encodes a [`JsonRpcMessage`] as compact single-line JSON followed by `\n`.
pub fn encode_ndjson_line(
    msg: &JsonRpcMessage,
    max_line_bytes: usize,
) -> Result<Vec<u8>, AcpCodecError> {
    let mut bytes = serde_json::to_vec(msg)?;
    if bytes.len() > max_line_bytes {
        return Err(AcpCodecError::LineTooLarge {
            max_bytes: max_line_bytes,
        });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// Async NDJSON reader enforcing `MAX_LINE_BYTES`, skipping blank lines, and tolerating an
/// incomplete/truncated trailing line ONLY at clean EOF.
pub struct AcpReader<R> {
    reader: R,
    max_line_bytes: usize,
}

impl<R: AsyncBufRead + Unpin> AcpReader<R> {
    /// Creates an [`AcpReader`] with the default [`MAX_LINE_BYTES`] (`16 MiB`) limit.
    pub fn new(reader: R) -> Self {
        Self::with_max_line_bytes(reader, MAX_LINE_BYTES)
    }

    /// Creates an [`AcpReader`] with a custom maximum line byte limit.
    pub fn with_max_line_bytes(reader: R, max_line_bytes: usize) -> Self {
        Self {
            reader,
            max_line_bytes,
        }
    }

    /// Returns a shared reference to the underlying buffered reader.
    pub fn get_ref(&self) -> &R {
        &self.reader
    }

    /// Returns a mutable reference to the underlying buffered reader.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    /// Unwraps the inner buffered reader.
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Reads the next [`JsonRpcMessage`] from the NDJSON stream, returning `Ok(None)` on clean EOF.
    pub async fn read_message(&mut self) -> Result<Option<JsonRpcMessage>, AcpCodecError> {
        loop {
            let mut line_bytes = Vec::new();
            let terminated_by_newline = self.read_bounded_line(&mut line_bytes).await?;

            if line_bytes.is_empty() && !terminated_by_newline {
                return Ok(None);
            }

            if terminated_by_newline {
                if line_bytes.ends_with(b"\r") {
                    line_bytes.pop();
                }
                let line = std::str::from_utf8(&line_bytes)?;
                if line.trim().is_empty() {
                    continue;
                }
                return decode_ndjson_line(line).map(Some);
            }

            // Reached clean EOF without a trailing '\n'.
            // Matching `t3code/packages/effect-acp/src/protocol.ts`: tolerate truncated/incomplete
            // fragments at clean EOF so the caller reports process exit status cleanly instead.
            let Ok(line) = std::str::from_utf8(&line_bytes) else {
                tracing::debug!(
                    byte_len = line_bytes.len(),
                    "ignoring truncated non-UTF-8 trailing ACP line at clean EOF"
                );
                return Ok(None);
            };
            if line.trim().is_empty() {
                return Ok(None);
            }
            match decode_ndjson_line(line) {
                Ok(msg) => return Ok(Some(msg)),
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        byte_len = line_bytes.len(),
                        "ignoring truncated incomplete ACP line at clean EOF"
                    );
                    return Ok(None);
                }
            }
        }
    }

    /// Converts this reader into a [`Stream`] yielding [`JsonRpcMessage`] items.
    pub fn into_stream(
        self,
    ) -> Pin<Box<dyn Stream<Item = Result<JsonRpcMessage, AcpCodecError>> + Send>>
    where
        R: Send + 'static,
    {
        Box::pin(futures_util::stream::try_unfold(
            self,
            |mut reader| async move {
                match reader.read_message().await? {
                    Some(msg) => Ok(Some((msg, reader))),
                    None => Ok(None),
                }
            },
        ))
    }

    async fn read_bounded_line(&mut self, out: &mut Vec<u8>) -> Result<bool, AcpCodecError> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                return Ok(false);
            }
            if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
                if out.len().saturating_add(newline_pos) > self.max_line_bytes {
                    self.reader.consume(newline_pos + 1);
                    return Err(AcpCodecError::LineTooLarge {
                        max_bytes: self.max_line_bytes,
                    });
                }
                out.extend_from_slice(&available[..newline_pos]);
                self.reader.consume(newline_pos + 1);
                return Ok(true);
            }
            if out.len().saturating_add(available.len()) > self.max_line_bytes {
                let consumed = available.len();
                self.reader.consume(consumed);
                return Err(AcpCodecError::LineTooLarge {
                    max_bytes: self.max_line_bytes,
                });
            }
            out.extend_from_slice(available);
            let consumed = available.len();
            self.reader.consume(consumed);
        }
    }
}

/// Async NDJSON writer flushing each serialized JSON-RPC 2.0 line immediately.
pub struct AcpWriter<W> {
    writer: W,
    max_line_bytes: usize,
}

impl<W: AsyncWrite + Unpin> AcpWriter<W> {
    /// Creates an [`AcpWriter`] with the default [`MAX_LINE_BYTES`] (`16 MiB`) limit.
    pub fn new(writer: W) -> Self {
        Self::with_max_line_bytes(writer, MAX_LINE_BYTES)
    }

    /// Creates an [`AcpWriter`] with a custom maximum line byte limit.
    pub fn with_max_line_bytes(writer: W, max_line_bytes: usize) -> Self {
        Self {
            writer,
            max_line_bytes,
        }
    }

    /// Returns a shared reference to the underlying writer.
    pub fn get_ref(&self) -> &W {
        &self.writer
    }

    /// Returns a mutable reference to the underlying writer.
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    /// Unwraps the inner writer.
    pub fn into_inner(self) -> W {
        self.writer
    }

    /// Serializes and flushes a [`JsonRpcMessage`] as a single NDJSON line.
    pub async fn write_message(&mut self, msg: &JsonRpcMessage) -> Result<(), AcpCodecError> {
        let encoded = encode_ndjson_line(msg, self.max_line_bytes)?;
        self.writer.write_all(&encoded).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Serializes and flushes a [`JsonRpcRequest`].
    pub async fn write_request(&mut self, req: &JsonRpcRequest) -> Result<(), AcpCodecError> {
        let encoded = encode_ndjson_value_line(req, self.max_line_bytes)?;
        self.writer.write_all(&encoded).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Serializes and flushes a [`JsonRpcResponse`].
    pub async fn write_response(&mut self, resp: &JsonRpcResponse) -> Result<(), AcpCodecError> {
        let encoded = encode_ndjson_value_line(resp, self.max_line_bytes)?;
        self.writer.write_all(&encoded).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Serializes and flushes a [`JsonRpcNotification`] (omitting `"id"`).
    pub async fn write_notification(
        &mut self,
        notif: &JsonRpcNotification,
    ) -> Result<(), AcpCodecError> {
        let encoded = encode_ndjson_value_line(notif, self.max_line_bytes)?;
        self.writer.write_all(&encoded).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Flushes the underlying writer.
    pub async fn flush(&mut self) -> Result<(), AcpCodecError> {
        self.writer.flush().await?;
        Ok(())
    }
}

fn encode_ndjson_value_line<T: Serialize>(
    value: &T,
    max_line_bytes: usize,
) -> Result<Vec<u8>, AcpCodecError> {
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() > max_line_bytes {
        return Err(AcpCodecError::LineTooLarge {
            max_bytes: max_line_bytes,
        });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// `tokio-util` `Decoder`/`Encoder` codec implementing the exact same strict NDJSON semantics.
#[derive(Debug, Clone)]
pub struct NdjsonCodec {
    max_line_bytes: usize,
}

impl Default for NdjsonCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl NdjsonCodec {
    /// Creates an [`NdjsonCodec`] with the default [`MAX_LINE_BYTES`] (`16 MiB`) limit.
    pub fn new() -> Self {
        Self {
            max_line_bytes: MAX_LINE_BYTES,
        }
    }

    /// Creates an [`NdjsonCodec`] with a custom line limit.
    pub fn with_max_line_bytes(max_line_bytes: usize) -> Self {
        Self { max_line_bytes }
    }
}

impl Decoder for NdjsonCodec {
    type Item = JsonRpcMessage;
    type Error = AcpCodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        loop {
            let Some(newline_pos) = src.iter().position(|&b| b == b'\n') else {
                if src.len() > self.max_line_bytes {
                    src.clear();
                    return Err(AcpCodecError::LineTooLarge {
                        max_bytes: self.max_line_bytes,
                    });
                }
                return Ok(None);
            };
            if newline_pos > self.max_line_bytes {
                let _ = src.split_to(newline_pos + 1);
                return Err(AcpCodecError::LineTooLarge {
                    max_bytes: self.max_line_bytes,
                });
            }
            let mut line_bytes = src.split_to(newline_pos + 1);
            // Strip trailing '\n' and optional '\r'.
            line_bytes.truncate(newline_pos);
            if line_bytes.ends_with(b"\r") {
                line_bytes.truncate(line_bytes.len().saturating_sub(1));
            }
            let line = std::str::from_utf8(&line_bytes)?;
            if line.trim().is_empty() {
                continue;
            }
            return decode_ndjson_line(line).map(Some);
        }
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if let Some(msg) = self.decode(buf)? {
            return Ok(Some(msg));
        }
        if buf.is_empty() {
            return Ok(None);
        }
        let remaining = buf.split_to(buf.len());
        let Ok(line) = std::str::from_utf8(&remaining) else {
            tracing::debug!(
                byte_len = remaining.len(),
                "ignoring truncated non-UTF-8 trailing ACP line at clean EOF"
            );
            return Ok(None);
        };
        if line.trim().is_empty() {
            return Ok(None);
        }
        match decode_ndjson_line(line) {
            Ok(msg) => Ok(Some(msg)),
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    byte_len = remaining.len(),
                    "ignoring truncated incomplete ACP line at clean EOF"
                );
                Ok(None)
            }
        }
    }
}

impl Encoder<JsonRpcMessage> for NdjsonCodec {
    type Error = AcpCodecError;

    fn encode(&mut self, item: JsonRpcMessage, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let line = encode_ndjson_line(&item, self.max_line_bytes)?;
        dst.reserve(line.len());
        dst.put_slice(&line);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use futures_util::StreamExt;
    use tokio::io::BufReader;
    use tokio_util::codec::{Decoder, Encoder, FramedRead};

    use super::*;

    #[test]
    fn error_code_constants_match_spec() {
        assert_eq!(PARSE_ERROR, -32700);
        assert_eq!(INVALID_REQUEST, -32600);
        assert_eq!(METHOD_NOT_FOUND, -32601);
        assert_eq!(INVALID_PARAMS, -32602);
        assert_eq!(INTERNAL_ERROR, -32603);
        assert_eq!(REQUEST_CANCELLED, -32800);
        assert_eq!(AUTH_REQUIRED, -32000);
        assert_eq!(RESOURCE_NOT_FOUND, -32002);
        assert_eq!(QUOTA_EXCEEDED, -32003);
        assert_eq!(MAX_LINE_BYTES, 64 * 1024 * 1024);
    }

    #[test]
    fn notifications_omit_id_and_reject_id_on_decode() {
        let notif = JsonRpcMessage::Notification(JsonRpcNotification::new(
            "session/update",
            Some(serde_json::json!({ "sessionId": "abc" })),
        ));
        let wire = serde_json::to_string(&notif).unwrap();
        let parsed_val: Value = serde_json::from_str(&wire).unwrap();
        assert!(parsed_val.get("id").is_none(), "notification must omit id");

        let direct_err =
            serde_json::from_str::<JsonRpcNotification>(r#"{"jsonrpc":"2.0","id":1,"method":"x"}"#);
        assert!(direct_err.is_err());

        let msg_with_null_id =
            decode_ndjson_line(r#"{"jsonrpc":"2.0","id":null,"method":"initialize"}"#).unwrap();
        assert!(matches!(
            msg_with_null_id,
            JsonRpcMessage::Request(JsonRpcRequest {
                id: JsonRpcId::Null,
                ..
            })
        ));
    }

    #[test]
    fn response_distinguishes_null_result_from_missing_and_error() {
        let ok_null = decode_ndjson_line(r#"{"jsonrpc":"2.0","id":1,"result":null}"#).unwrap();
        let resp = ok_null.as_response().unwrap();
        assert!(resp.is_ok());
        assert_eq!(resp.result_value(), Some(&Value::Null));
        let reencoded = serde_json::to_string(&ok_null).unwrap();
        let v: Value = serde_json::from_str(&reencoded).unwrap();
        assert!(v.as_object().unwrap().contains_key("result"));
        assert_eq!(v["result"], Value::Null);

        assert!(decode_ndjson_line(r#"{"jsonrpc":"2.0","id":1}"#).is_err());
        assert!(
            decode_ndjson_line(
                r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32603,"message":"oops"}}"#
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn reader_skips_blank_lines_and_tolerates_truncated_trailing_line_at_eof() {
        let input = concat!(
            "\n",
            "   \r\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":2}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"session/cancel\",\"params\":{\"sessionId\":\"s1\"}}\r\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"truncated_without_newline"
        );
        let mut reader = AcpReader::new(BufReader::new(Cursor::new(input.as_bytes())));
        let m1 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m1.method(), Some("initialize"));
        assert_eq!(m1.id(), Some(&JsonRpcId::Number(1)));

        let m2 = reader.read_message().await.unwrap().unwrap();
        assert!(m2.as_notification().is_some());
        assert_eq!(m2.method(), Some("session/cancel"));

        // Truncated incomplete line without trailing newline at clean EOF must be tolerated.
        assert_eq!(reader.read_message().await.unwrap(), None);
    }

    #[tokio::test]
    async fn reader_tolerates_complete_message_at_eof_without_newline_and_invalid_utf8_at_eof() {
        let complete_no_nl = r#"{"jsonrpc":"2.0","id":"r1","result":{}}"#;
        let mut reader = AcpReader::new(BufReader::new(Cursor::new(complete_no_nl.as_bytes())));
        let msg = reader.read_message().await.unwrap().unwrap();
        assert_eq!(msg.id(), Some(&JsonRpcId::String("r1".to_owned())));
        assert_eq!(reader.read_message().await.unwrap(), None);

        let mut bad_utf8_at_eof =
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n{\"partial\":\"".to_vec();
        bad_utf8_at_eof.extend_from_slice(&[0xff, 0xfe]);
        let mut reader2 = AcpReader::new(BufReader::new(Cursor::new(bad_utf8_at_eof)));
        assert!(reader2.read_message().await.unwrap().is_some());
        assert_eq!(reader2.read_message().await.unwrap(), None);
    }

    #[tokio::test]
    async fn reader_rejects_malformed_terminated_line_and_oversized_line() {
        let malformed = "{not valid json}\n";
        let mut reader = AcpReader::new(BufReader::new(Cursor::new(malformed.as_bytes())));
        let err = reader.read_message().await.unwrap_err();
        assert!(matches!(err, AcpCodecError::InvalidJson(_)));

        let bad_frame = "{\"foo\":\"bar\"}\n";
        let mut reader2 = AcpReader::new(BufReader::new(Cursor::new(bad_frame.as_bytes())));
        let err2 = reader2.read_message().await.unwrap_err();
        assert!(matches!(err2, AcpCodecError::InvalidFrame(_)));

        let oversized = format!("{}\n", "a".repeat(200));
        let mut reader3 =
            AcpReader::with_max_line_bytes(BufReader::new(Cursor::new(oversized.as_bytes())), 64);
        let err3 = reader3.read_message().await.unwrap_err();
        assert!(matches!(
            err3,
            AcpCodecError::LineTooLarge { max_bytes: 64 }
        ));
    }

    #[tokio::test]
    async fn writer_and_framed_codec_roundtrip() {
        let mut buf = Vec::new();
        {
            let mut writer = AcpWriter::new(&mut buf);
            writer
                .write_request(&JsonRpcRequest::new(
                    JsonRpcId::Number(7),
                    "session/prompt",
                    Some(serde_json::json!({ "sessionId": "u1", "prompt": [] })),
                ))
                .await
                .unwrap();
            writer
                .write_response(&JsonRpcResponse::error(
                    JsonRpcId::Number(7),
                    JsonRpcError::new(AUTH_REQUIRED, "Authentication required"),
                ))
                .await
                .unwrap();
        }
        let mut framed = FramedRead::new(Cursor::new(buf), NdjsonCodec::new());
        let first = framed.next().await.unwrap().unwrap();
        let second = framed.next().await.unwrap().unwrap();
        assert_eq!(first.id(), Some(&JsonRpcId::Number(7)));
        assert_eq!(
            second.as_response().unwrap().error_value().unwrap().code,
            AUTH_REQUIRED
        );
        assert!(framed.next().await.is_none());

        // NdjsonCodec Encoder + AcpReader::into_stream verification
        let mut encoded = BytesMut::new();
        let mut encoder = NdjsonCodec::new();
        encoder
            .encode(
                JsonRpcMessage::Notification(JsonRpcNotification::new(
                    "session/cancel",
                    Some(serde_json::json!({ "sessionId": "s" })),
                )),
                &mut encoded,
            )
            .unwrap();
        let written = std::str::from_utf8(&encoded).unwrap();
        assert!(written.ends_with('\n'));
        assert!(!written.contains("\"id\""));

        let stream_reader = AcpReader::new(BufReader::new(Cursor::new(encoded.to_vec())));
        let items: Vec<JsonRpcMessage> = stream_reader
            .into_stream()
            .map(|r| r.unwrap())
            .collect()
            .await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].method(), Some("session/cancel"));

        // Verify decode_eof on NdjsonCodec ignores truncated trailing fragment cleanly
        let mut truncated = BytesMut::from(&b"{\"jsonrpc\":\"2.0\",\"method\":\"partial"[..]);
        assert_eq!(encoder.decode_eof(&mut truncated).unwrap(), None);
    }
}
