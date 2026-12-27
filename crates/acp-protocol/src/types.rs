//! ACP Generation 1 and Generation 2 wire types, method constants, and normalization helpers.
//!
//! All structs preserve unknown fields, vendor `_meta`, and `_*` extensions losslessly via
//! `#[serde(flatten)] pub extra: Map<String, Value>`. Generation detection follows
//! `t3code/packages/effect-acp/src/client.ts:720-724`: Generation 2 is identified strictly by
//! the presence of `"info"` as an object on `InitializeResponse` (NOT `protocolVersion`).

use std::collections::BTreeMap;

use agy_proxy_core::{SelectChoice, ThoughtLevelOption};
use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::codec::JsonRpcId;

/// Serde helper distinguishing omitted JSON fields (`None`), explicit `null` (`Some(None)`),
/// and concrete values (`Some(Some(T))`) for ACP v2 patch-semantics fields.
pub mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Deserializes a present field (`null` -> `Some(None)`, `val` -> `Some(Some(val))`).
    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }

    /// Serializes `Some(None)` as `null` and `Some(Some(v))` as `v` (`None` is skipped by caller).
    pub fn serialize<T, S>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize,
        S: Serializer,
    {
        match value {
            Some(Some(inner)) => inner.serialize(serializer),
            Some(None) => serializer.serialize_none(),
            None => serializer.serialize_none(),
        }
    }
}

/// Exact ACP JSON-RPC method names across Generation 1 and Generation 2.
pub mod methods {
    // --- Lifecycle & Auth (Client -> Agent) ---
    /// Handshake method (Gen 1 & Gen 2).
    pub const INITIALIZE: &str = "initialize";
    /// Authentication method in ACP Generation 1.
    pub const AUTHENTICATE: &str = "authenticate";
    /// Authentication method in ACP Generation 2.
    pub const AUTH_LOGIN: &str = "auth/login";
    /// Logout method in ACP Generation 1.
    pub const LOGOUT: &str = "logout";
    /// Logout method in ACP Generation 2.
    pub const AUTH_LOGOUT: &str = "auth/logout";

    // --- Providers (Client -> Agent, ACP v2 unstable) ---
    /// Lists configurable LLM providers.
    pub const PROVIDERS_LIST: &str = "providers/list";
    /// Replaces configuration for an LLM provider.
    pub const PROVIDERS_SET: &str = "providers/set";
    /// Disables an LLM provider.
    pub const PROVIDERS_DISABLE: &str = "providers/disable";

    // --- Session Lifecycle & Turns (Client -> Agent) ---
    /// Creates a new session.
    pub const SESSION_NEW: &str = "session/new";
    /// Loads and replays an existing session (ACP Generation 1).
    pub const SESSION_LOAD: &str = "session/load";
    /// Resumes an existing session (Gen 1 without replay; Gen 2 optional `replayFrom`).
    pub const SESSION_RESUME: &str = "session/resume";
    /// Lists existing sessions.
    pub const SESSION_LIST: &str = "session/list";
    /// Forks an existing session.
    pub const SESSION_FORK: &str = "session/fork";
    /// Deletes a persisted session.
    pub const SESSION_DELETE: &str = "session/delete";
    /// Closes an active session.
    pub const SESSION_CLOSE: &str = "session/close";
    /// Dispatches a user prompt turn (and steers running turns in `agy >= 1.5.0`).
    pub const SESSION_PROMPT: &str = "session/prompt";
    /// Cancels ongoing operations in a session (notification).
    pub const SESSION_CANCEL: &str = "session/cancel";
    /// Updates a session configuration option (`model`, `thought_level`, `mode`, etc.).
    pub const SESSION_SET_CONFIG_OPTION: &str = "session/set_config_option";
    /// Legacy Gen 1 model selection method.
    pub const SESSION_SET_MODEL: &str = "session/set_model";
    /// Legacy Gen 1 mode selection method.
    pub const SESSION_SET_MODE: &str = "session/set_mode";

    // --- NES & Document Notifications (Client -> Agent pass-through) ---
    /// Starts an NES session.
    pub const NES_START: &str = "nes/start";
    /// Requests NES suggestions.
    pub const NES_SUGGEST: &str = "nes/suggest";
    /// Accepts an NES suggestion (notification).
    pub const NES_ACCEPT: &str = "nes/accept";
    /// Rejects an NES suggestion (notification).
    pub const NES_REJECT: &str = "nes/reject";
    /// Closes an NES session.
    pub const NES_CLOSE: &str = "nes/close";
    /// Document opened notification.
    pub const DOCUMENT_DID_OPEN: &str = "document/didOpen";
    /// Document changed notification.
    pub const DOCUMENT_DID_CHANGE: &str = "document/didChange";
    /// Document closed notification.
    pub const DOCUMENT_DID_CLOSE: &str = "document/didClose";
    /// Document saved notification.
    pub const DOCUMENT_DID_SAVE: &str = "document/didSave";
    /// Document focused notification.
    pub const DOCUMENT_DID_FOCUS: &str = "document/didFocus";

    // --- Client Callbacks & Notifications (Agent -> Client) ---
    /// Streaming session update notification.
    pub const SESSION_UPDATE: &str = "session/update";
    /// Tool/command execution permission prompt (request).
    pub const SESSION_REQUEST_PERMISSION: &str = "session/request_permission";
    /// Elicitation request (Gen 2 & newer Gen 1).
    pub const ELICITATION_CREATE: &str = "elicitation/create";
    /// Elicitation completion notification (Gen 2 & newer Gen 1).
    pub const ELICITATION_COMPLETE: &str = "elicitation/complete";
    /// Legacy Gen 1 elicitation request returning nested `{ action: { ... }, _meta? }`.
    pub const SESSION_ELICITATION: &str = "session/elicitation";
    /// Unstable legacy Gen 1 elicitation request returning nested `{ action: { ... }, _meta? }`.
    pub const UNSTABLE_SESSION_ELICITATION: &str = "_session/elicitation";
    /// Legacy Gen 1 elicitation completion notification.
    pub const SESSION_ELICITATION_COMPLETE: &str = "session/elicitation/complete";

    // --- MCP-over-ACP (Bidirectional) ---
    /// Opens an MCP-over-ACP connection.
    pub const MCP_CONNECT: &str = "mcp/connect";
    /// Exchanges an MCP-over-ACP request or notification.
    pub const MCP_MESSAGE: &str = "mcp/message";
    /// Closes an MCP-over-ACP connection.
    pub const MCP_DISCONNECT: &str = "mcp/disconnect";

    // --- Client File System & Terminal Methods (Agent -> Client) ---
    /// Reads a text file from the client workspace.
    pub const FS_READ_TEXT_FILE: &str = "fs/read_text_file";
    /// Writes a text file in the client workspace.
    pub const FS_WRITE_TEXT_FILE: &str = "fs/write_text_file";
    /// Creates an interactive terminal on the client.
    pub const TERMINAL_CREATE: &str = "terminal/create";
    /// Reads terminal output and status.
    pub const TERMINAL_OUTPUT: &str = "terminal/output";
    /// Waits for terminal process exit.
    pub const TERMINAL_WAIT_FOR_EXIT: &str = "terminal/wait_for_exit";
    /// Kills the terminal command without releasing it.
    pub const TERMINAL_KILL: &str = "terminal/kill";
    /// Releases terminal resources on the client.
    pub const TERMINAL_RELEASE: &str = "terminal/release";
}

/// Discriminates ACP protocol generations (`client.ts:720-724`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpGeneration {
    /// ACP Generation 1 (`agentInfo` / `agentCapabilities`, synchronous `session/prompt`, `authenticate`).
    Gen1,
    /// ACP Generation 2 (`info` / `capabilities`, async `state_update`, `auth/login`, `configId`).
    Gen2,
}

impl AcpGeneration {
    /// Returns the login RPC method name for this generation (`"authenticate"` vs `"auth/login"`).
    pub fn auth_login_method(self) -> &'static str {
        match self {
            Self::Gen1 => methods::AUTHENTICATE,
            Self::Gen2 => methods::AUTH_LOGIN,
        }
    }

    /// Returns the logout RPC method name for this generation (`"logout"` vs `"auth/logout"`).
    pub fn auth_logout_method(self) -> &'static str {
        match self {
            Self::Gen1 => methods::LOGOUT,
            Self::Gen2 => methods::AUTH_LOGOUT,
        }
    }

    /// Returns `true` when `method` is either Gen 1 `authenticate` or Gen 2 `auth/login`.
    pub fn is_auth_login_method(method: &str) -> bool {
        matches!(method, methods::AUTHENTICATE | methods::AUTH_LOGIN)
    }

    /// Returns `true` when `method` is either Gen 1 `logout` or Gen 2 `auth/logout`.
    pub fn is_auth_logout_method(method: &str) -> bool {
        matches!(method, methods::LOGOUT | methods::AUTH_LOGOUT)
    }

    /// Returns `true` when `method` is any supported elicitation request method.
    pub fn is_elicitation_method(method: &str) -> bool {
        matches!(
            method,
            methods::ELICITATION_CREATE
                | methods::SESSION_ELICITATION
                | methods::UNSTABLE_SESSION_ELICITATION
        )
    }

    /// Returns `true` when `method` expects the legacy nested `{ action: { action, content? }, _meta? }` response.
    pub fn uses_nested_elicitation_response(method: &str) -> bool {
        matches!(
            method,
            methods::SESSION_ELICITATION | methods::UNSTABLE_SESSION_ELICITATION
        )
    }

    /// Returns `true` when `method` is an elicitation completion notification.
    pub fn is_elicitation_complete_method(method: &str) -> bool {
        matches!(
            method,
            methods::ELICITATION_COMPLETE | methods::SESSION_ELICITATION_COMPLETE
        )
    }
}

/// Detects the ACP protocol generation from an `InitializeResponse` JSON value.
///
/// Matches `t3code/packages/effect-acp/src/client.ts:720-724`: returns [`AcpGeneration::Gen2`]
/// if and only if `"info"` is present as a non-null object key on `initialize_response`.
/// (`antigravity-initialize.json` reports `protocolVersion: 2` with `agentInfo` -> [`AcpGeneration::Gen1`].)
pub fn detect_generation(initialize_response: &Value) -> AcpGeneration {
    match initialize_response.as_object() {
        Some(obj) if obj.get("info").is_some_and(Value::is_object) => AcpGeneration::Gen2,
        _ => AcpGeneration::Gen1,
    }
}

/// Returns `true` when `session_id` is a valid UUID v4 string (`Schema.isUUID(4)` parity).
pub fn is_valid_uuid_v4(session_id: &str) -> bool {
    uuid::Uuid::parse_str(session_id)
        .ok()
        .is_some_and(|id| id.get_version() == Some(uuid::Version::Random))
}

/// Implementation metadata (`clientInfo` / `agentInfo` in Gen 1, `info` in Gen 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Implementation {
    /// Programmatic identifier.
    pub name: String,
    /// Optional human-friendly title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Implementation version string.
    pub version: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Environment variable entry (`{ name, value }`) used in Gen 2 `AuthMethod` and `McpServer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVariable {
    /// Variable name.
    pub name: String,
    /// Variable value.
    pub value: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Terminal auth `env` payload normalized across Gen 1 (`Map<String, String>`) and Gen 2 (`Vec<EnvVariable>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthMethodEnv {
    /// ACP Generation 1 format (`{ "KEY": "VAL" }`).
    Map(BTreeMap<String, String>),
    /// ACP Generation 2 format (`[{ "name": "KEY", "value": "VAL" }]`).
    List(Vec<EnvVariable>),
}

/// Authentication method entry advertised in `InitializeResponse::auth_methods`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthMethod {
    /// Gen 1 method identifier (`id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Gen 2 method identifier (`methodId`).
    #[serde(rename = "methodId", default, skip_serializing_if = "Option::is_none")]
    pub method_id: Option<String>,
    /// Method type (`"agent"`, `"terminal"`, `"env_var"`, or custom extension).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub method_type: Option<String>,
    /// Human-readable display name.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Extra CLI args for `"terminal"` methods (e.g., `["--login"]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    /// Extra environment variables for `"terminal"` methods (`Map` in v1, `Vec` in v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<AuthMethodEnv>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields (including `"vars"`, `"link"` for `"env_var"`).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl AuthMethod {
    /// Constructs an agent-handled auth method (`oauth-personal`, etc.).
    pub fn agent(
        generation: AcpGeneration,
        id: impl Into<String>,
        name: impl Into<String>,
        description: Option<String>,
    ) -> Self {
        let id = id.into();
        let (id_field, method_id_field, method_type) = match generation {
            AcpGeneration::Gen1 => (Some(id), None, None),
            AcpGeneration::Gen2 => (None, Some(id), Some("agent".to_owned())),
        };
        Self {
            id: id_field,
            method_id: method_id_field,
            method_type,
            name: name.into(),
            description,
            args: None,
            env: None,
            meta: None,
            extra: Map::new(),
        }
    }

    /// Constructs a terminal-based auth method (e.g., `oauth-personal-terminal`, `args: ["--login"]`).
    pub fn terminal(
        generation: AcpGeneration,
        id: impl Into<String>,
        name: impl Into<String>,
        description: Option<String>,
        args: Option<Vec<String>>,
        env: Option<AuthMethodEnv>,
    ) -> Self {
        let id = id.into();
        let (id_field, method_id_field) = match generation {
            AcpGeneration::Gen1 => (Some(id), None),
            AcpGeneration::Gen2 => (None, Some(id)),
        };
        Self {
            id: id_field,
            method_id: method_id_field,
            method_type: Some("terminal".to_owned()),
            name: name.into(),
            description,
            args,
            env,
            meta: None,
            extra: Map::new(),
        }
    }

    /// Synthesizes the proxy's `"oauth-personal"` agent auth method for `generation`.
    pub fn oauth_personal(generation: AcpGeneration) -> Self {
        Self::agent(
            generation,
            "oauth-personal",
            "Log in with Google",
            Some("Log in with your Google account".to_owned()),
        )
    }

    /// Synthesizes the proxy's `"oauth-personal-terminal"` (`--login`) terminal auth method for `generation`.
    pub fn oauth_personal_terminal(generation: AcpGeneration) -> Self {
        Self::terminal(
            generation,
            "oauth-personal-terminal",
            "Log in with Google",
            Some("Log in with a Google Antigravity account in the terminal".to_owned()),
            Some(vec!["--login".to_owned()]),
            None,
        )
    }

    /// Returns the normalized identifier (`methodId` in v2, `id` in v1).
    pub fn effective_id(&self) -> &str {
        self.method_id
            .as_deref()
            .or(self.id.as_deref())
            .unwrap_or("")
    }

    /// Returns the normalized method type (`"agent"` when omitted in v1).
    pub fn effective_type(&self) -> &str {
        self.method_type.as_deref().unwrap_or("agent")
    }

    /// Returns `true` when this method has `type: "terminal"`.
    pub fn is_terminal(&self) -> bool {
        self.effective_type() == "terminal"
    }

    /// Returns `true` when this method is an agent-handled auth method.
    pub fn is_agent(&self) -> bool {
        self.effective_type() == "agent"
    }

    /// Returns `true` when this method has `type: "env_var"`.
    pub fn is_env_var(&self) -> bool {
        self.effective_type() == "env_var"
    }

    /// Returns normalized `(name, value)` pairs regardless of v1 `Map` vs v2 `Vec` wire encoding.
    pub fn normalized_env(&self) -> Vec<(String, String)> {
        match &self.env {
            Some(AuthMethodEnv::Map(map)) => {
                map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
            Some(AuthMethodEnv::List(list)) => list
                .iter()
                .map(|e| (e.name.clone(), e.value.clone()))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Converts this [`AuthMethod`] cleanly into the wire shape of `target_gen`.
    pub fn into_generation(mut self, target_gen: AcpGeneration) -> Self {
        let effective = self.effective_id().to_owned();
        match target_gen {
            AcpGeneration::Gen1 => {
                self.id = Some(effective);
                self.method_id = None;
                if let Some(AuthMethodEnv::List(list)) = self.env {
                    let map = list
                        .into_iter()
                        .map(|item| (item.name, item.value))
                        .collect();
                    self.env = Some(AuthMethodEnv::Map(map));
                }
            }
            AcpGeneration::Gen2 => {
                self.id = None;
                self.method_id = Some(effective);
                if self.method_type.is_none() {
                    self.method_type = Some("agent".to_owned());
                }
                if let Some(AuthMethodEnv::Map(map)) = self.env {
                    let list = map
                        .into_iter()
                        .map(|(name, value)| EnvVariable {
                            name,
                            value,
                            meta: None,
                            extra: Map::new(),
                        })
                        .collect();
                    self.env = Some(AuthMethodEnv::List(list));
                }
            }
        }
        self
    }
}

/// Parameters for `initialize` sent by an ACP client (supports negotiating v1 + v2 fields).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeRequest {
    /// Requested ACP protocol version (`1` or `2`).
    pub protocol_version: u32,
    /// ACP Gen 1 client implementation metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_info: Option<Implementation>,
    /// ACP Gen 1 client capabilities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_capabilities: Option<Value>,
    /// ACP Gen 2 client implementation metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info: Option<Implementation>,
    /// ACP Gen 2 client capabilities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl InitializeRequest {
    /// Returns the client implementation metadata from either `info` (v2) or `clientInfo` (v1).
    pub fn effective_client_info(&self) -> Option<&Implementation> {
        self.info.as_ref().or(self.client_info.as_ref())
    }

    /// Returns `true` when the client advertised terminal auth support (`auth.terminal == true` in
    /// v1 or `auth.terminal: {}` in v2) under either `clientCapabilities` or `capabilities`.
    pub fn supports_terminal_auth(&self) -> bool {
        let check_caps = |caps: Option<&Value>| -> bool {
            caps.and_then(|v| v.get("auth"))
                .and_then(|v| v.get("terminal"))
                .is_some_and(is_capability_enabled)
        };
        check_caps(self.client_capabilities.as_ref()) || check_caps(self.capabilities.as_ref())
    }
}

/// Response to `initialize` across ACP Generation 1 and Generation 2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResponse {
    /// Negotiated ACP protocol version.
    pub protocol_version: u32,
    /// ACP Gen 1 agent capabilities (`agentCapabilities`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_capabilities: Option<Value>,
    /// ACP Gen 2 agent capabilities (`capabilities`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
    /// Advertised authentication methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_methods: Option<Vec<AuthMethod>>,
    /// ACP Gen 1 agent metadata (`agentInfo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_info: Option<Implementation>,
    /// ACP Gen 2 agent metadata (`info`). Presence as an object selects Gen 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info: Option<Implementation>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl InitializeResponse {
    /// Returns [`AcpGeneration::Gen2`] iff `info` is present (ignoring `protocolVersion`).
    pub fn generation(&self) -> AcpGeneration {
        if self.info.is_some() {
            AcpGeneration::Gen2
        } else {
            AcpGeneration::Gen1
        }
    }

    /// Returns the agent implementation metadata (`info` in Gen 2, `agentInfo` in Gen 1).
    pub fn effective_agent_info(&self) -> Option<&Implementation> {
        self.info.as_ref().or(self.agent_info.as_ref())
    }

    /// Returns the upstream agent version string if present.
    pub fn agent_version(&self) -> Option<&str> {
        self.effective_agent_info()
            .map(|info| info.version.as_str())
    }

    /// Updates `info.version` / `agentInfo.version` when present.
    pub fn set_agent_version(&mut self, version: impl Into<String>) {
        let ver = version.into();
        if let Some(info) = self.info.as_mut() {
            info.version = ver.clone();
        }
        if let Some(agent_info) = self.agent_info.as_mut() {
            agent_info.version = ver;
        }
    }

    /// Strips `auth.logout` from `agentCapabilities` / `capabilities` so ACP clients never log out
    /// an arbitrary pool account via RPC.
    pub fn strip_auth_logout(&mut self) {
        strip_logout_from_caps(self.agent_capabilities.as_mut());
        strip_logout_from_caps(self.capabilities.as_mut());
    }

    /// Sets or clears `mcpCapabilities.http` (Gen 1) or `capabilities.session.mcp.http` (Gen 2).
    pub fn set_mcp_http_capability(&mut self, enabled: bool) {
        match self.generation() {
            AcpGeneration::Gen1 => {
                with_ensured_object(&mut self.agent_capabilities, |caps| {
                    with_ensured_child_object(caps, "mcpCapabilities", |mcp| {
                        if enabled {
                            mcp.insert("http".to_owned(), Value::Bool(true));
                        } else {
                            mcp.remove("http");
                        }
                    });
                });
            }
            AcpGeneration::Gen2 => {
                with_ensured_object(&mut self.capabilities, |caps| {
                    with_ensured_child_object(caps, "session", |session| {
                        with_ensured_child_object(session, "mcp", |mcp| {
                            if enabled {
                                mcp.insert("http".to_owned(), json!({}));
                            } else {
                                mcp.remove("http");
                            }
                        });
                    });
                });
            }
        }
    }

    /// Sets or clears `sessionCapabilities.delete` (Gen 1, syncing `session_capabilities` if
    /// present) or `capabilities.session.delete` (Gen 2).
    pub fn set_session_delete_capability(&mut self, enabled: bool) {
        match self.generation() {
            AcpGeneration::Gen1 => {
                with_ensured_object(&mut self.agent_capabilities, |caps| {
                    with_ensured_child_object(caps, "sessionCapabilities", |sess| {
                        if enabled {
                            sess.insert("delete".to_owned(), json!({}));
                        } else {
                            sess.remove("delete");
                        }
                    });
                    if let Some(Value::Object(snake)) = caps.get_mut("session_capabilities") {
                        if enabled {
                            snake.insert("delete".to_owned(), json!({}));
                        } else {
                            snake.remove("delete");
                        }
                    }
                });
            }
            AcpGeneration::Gen2 => {
                with_ensured_object(&mut self.capabilities, |caps| {
                    with_ensured_child_object(caps, "session", |session| {
                        if enabled {
                            session.insert("delete".to_owned(), json!({}));
                        } else {
                            session.remove("delete");
                        }
                    });
                });
            }
        }
    }

    /// Synthesizes or replaces `authMethods` for the proxy's `oauth-personal` pool contract:
    /// - When `client_supports_terminal_auth == true`: advertises `oauth-personal-terminal` (`type: "terminal"`, `args: ["--login"]`).
    /// - When `client_supports_terminal_auth == false`: preserves upstream's `oauth-personal` (or synthesizes it as agent-handled auth without `terminal`).
    pub fn configure_auth_methods(&mut self, client_supports_terminal_auth: bool) {
        let generation = self.generation();
        if client_supports_terminal_auth {
            self.auth_methods = Some(vec![AuthMethod::oauth_personal_terminal(generation)]);
            return;
        }

        let preserved = self
            .auth_methods
            .take()
            .unwrap_or_default()
            .into_iter()
            .find(|m| m.effective_id() == "oauth-personal" && !m.is_terminal())
            .map(|mut m| {
                m.args = None;
                m.env = None;
                m.into_generation(generation)
            })
            .unwrap_or_else(|| AuthMethod::oauth_personal(generation));

        self.auth_methods = Some(vec![preserved]);
    }

    /// Returns `true` when `_meta.antigravity.systemPrompt.append === true` in capabilities
    /// (`AntigravityAcpSupport.ts:95-104`).
    pub fn supports_system_prompt_append(&self) -> bool {
        let check = |caps: Option<&Value>| -> bool {
            caps.and_then(|c| c.get("_meta"))
                .and_then(|m| m.get("antigravity"))
                .and_then(|a| a.get("systemPrompt"))
                .and_then(|sp| sp.get("append"))
                .and_then(Value::as_bool)
                == Some(true)
        };
        check(self.agent_capabilities.as_ref()) || check(self.capabilities.as_ref())
    }
}

fn is_capability_enabled(val: &Value) -> bool {
    matches!(val, Value::Bool(true) | Value::Object(_))
}

fn strip_logout_from_caps(caps_opt: Option<&mut Value>) {
    let Some(Value::Object(caps)) = caps_opt else {
        return;
    };
    let should_remove_auth = if let Some(Value::Object(auth)) = caps.get_mut("auth") {
        auth.remove("logout");
        auth.is_empty()
    } else {
        false
    };
    if should_remove_auth {
        caps.remove("auth");
    }
}

fn with_ensured_object<F>(slot: &mut Option<Value>, f: F)
where
    F: FnOnce(&mut Map<String, Value>),
{
    let mut map = match slot.take() {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    f(&mut map);
    *slot = Some(Value::Object(map));
}

fn with_ensured_child_object<F>(parent: &mut Map<String, Value>, key: &str, f: F)
where
    F: FnOnce(&mut Map<String, Value>),
{
    let mut map = match parent.remove(key) {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    f(&mut map);
    parent.insert(key.to_owned(), Value::Object(map));
}

/// Request parameters for `authenticate` (Gen 1) and `auth/login` (Gen 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthLoginRequest {
    /// Auth method identifier advertised in `InitializeResponse::auth_methods`.
    pub method_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `authenticate` / `auth/login` / `logout` / `auth/logout`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmptyMetaResponse {
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `logout` (Gen 1) and `auth/logout` (Gen 2).
pub type AuthLogoutRequest = EmptyMetaResponse;
/// Response payload for `authenticate` / `auth/login`.
pub type AuthLoginResponse = EmptyMetaResponse;
/// Response payload for `logout` / `auth/logout`.
pub type AuthLogoutResponse = EmptyMetaResponse;

/// Selectable item inside a `SessionConfigOption` (`type: "select"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectOptionItem {
    /// Unique option value identifier.
    pub value: String,
    /// Human-readable display label.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl From<&SelectChoice> for SelectOptionItem {
    fn from(choice: &SelectChoice) -> Self {
        Self {
            value: choice.value.clone(),
            name: choice.name.clone(),
            description: choice.description.clone(),
            meta: None,
            extra: choice.extra.clone(),
        }
    }
}

impl From<&SelectOptionItem> for SelectChoice {
    fn from(item: &SelectOptionItem) -> Self {
        Self {
            value: item.value.clone(),
            name: item.name.clone(),
            description: item.description.clone(),
            extra: item.extra.clone(),
        }
    }
}

/// Group header containing select options (uses `group` in Gen 1 and `groupId` in Gen 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectOptionGroup {
    /// Gen 1 group identifier (`group`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Gen 2 group identifier (`groupId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Human-readable group name.
    pub name: String,
    /// Select items inside this group.
    pub options: Vec<SelectOptionItem>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SelectOptionGroup {
    /// Returns the normalized group ID (`groupId` in v2, `group` in v1).
    pub fn effective_id(&self) -> &str {
        self.group_id
            .as_deref()
            .or(self.group.as_deref())
            .unwrap_or("")
    }

    /// Normalizes `group` / `groupId` for the specified [`AcpGeneration`].
    pub fn into_generation(mut self, target_gen: AcpGeneration) -> Self {
        let id = self.effective_id().to_owned();
        match target_gen {
            AcpGeneration::Gen1 => {
                self.group = Some(id);
                self.group_id = None;
            }
            AcpGeneration::Gen2 => {
                self.group = None;
                self.group_id = Some(id);
            }
        }
        self
    }
}

/// Possible option collections for a `"select"` [`SessionConfigOption`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SelectOptions {
    /// Ungrouped flat list of choices.
    Flat(Vec<SelectOptionItem>),
    /// Choices grouped under named headers.
    Grouped(Vec<SelectOptionGroup>),
}

impl SelectOptions {
    /// Flattens grouped or ungrouped options into a single slice of references.
    pub fn flatten(&self) -> Vec<&SelectOptionItem> {
        match self {
            Self::Flat(items) => items.iter().collect(),
            Self::Grouped(groups) => groups.iter().flat_map(|g| g.options.iter()).collect(),
        }
    }

    /// Flattens grouped or ungrouped options into owned [`SelectOptionItem`] values.
    pub fn flatten_owned(&self) -> Vec<SelectOptionItem> {
        match self {
            Self::Flat(items) => items.clone(),
            Self::Grouped(groups) => groups.iter().flat_map(|g| g.options.clone()).collect(),
        }
    }

    /// Returns `true` when `value` matches any item's `value`.
    pub fn contains_value(&self, value: &str) -> bool {
        self.flatten().into_iter().any(|item| item.value == value)
    }

    /// Normalizes grouped option identifiers (`group` vs `groupId`) for `target_gen`.
    pub fn into_generation(self, target_gen: AcpGeneration) -> Self {
        match self {
            Self::Flat(items) => Self::Flat(items),
            Self::Grouped(groups) => Self::Grouped(
                groups
                    .into_iter()
                    .map(|g| g.into_generation(target_gen))
                    .collect(),
            ),
        }
    }
}

/// Session configuration option normalizing Gen 1 (`id`) and Gen 2 (`configId`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfigOption {
    /// Gen 1 option identifier (`id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Gen 2 option identifier (`configId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_id: Option<String>,
    /// Human-readable option label.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional semantic category (`"model"`, `"thought_level"`, `"thinking"`, `"mode"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Option type discriminator (`"select"`, `"boolean"`, or custom extension).
    #[serde(rename = "type")]
    pub option_type: String,
    /// Current selected value (string for `"select"`, bool for `"boolean"`, or custom JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_value: Option<Value>,
    /// Selectable choices when `option_type == "select"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<SelectOptions>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SessionConfigOption {
    /// Returns the normalized identifier (`configId` in v2, `id` in v1).
    pub fn effective_id(&self) -> &str {
        self.config_id
            .as_deref()
            .or(self.id.as_deref())
            .unwrap_or("")
    }

    /// Sets `id` / `configId` according to `target_gen`.
    pub fn set_id_for_generation(&mut self, target_gen: AcpGeneration, id: impl Into<String>) {
        let id = id.into();
        match target_gen {
            AcpGeneration::Gen1 => {
                self.id = Some(id);
                self.config_id = None;
            }
            AcpGeneration::Gen2 => {
                self.id = None;
                self.config_id = Some(id);
            }
        }
    }

    /// Returns `true` when `option_type == "select"`.
    pub fn is_select(&self) -> bool {
        self.option_type == "select"
    }

    /// Returns `true` when `option_type == "boolean"`.
    pub fn is_boolean(&self) -> bool {
        self.option_type == "boolean"
    }

    /// Returns `current_value` if it is a JSON string.
    pub fn current_value_str(&self) -> Option<&str> {
        self.current_value.as_ref().and_then(Value::as_str)
    }

    /// Returns `current_value` if it is a JSON boolean.
    pub fn current_value_bool(&self) -> Option<bool> {
        self.current_value.as_ref().and_then(Value::as_bool)
    }

    /// Sets `current_value` to a string value.
    pub fn set_current_value_str(&mut self, value: impl Into<String>) {
        self.current_value = Some(Value::String(value.into()));
    }

    /// Returns `true` when this select option represents the model picker (`runtimeModel.ts:427`).
    pub fn is_model_option(&self) -> bool {
        self.is_select()
            && (self.category.as_deref() == Some("model") || self.effective_id() == "model")
            && !self.effective_id().trim().is_empty()
    }

    /// Returns `true` when this select option represents reasoning/thinking effort (`sessionConfig.ts:33`).
    pub fn is_thought_level_option(&self) -> bool {
        self.is_select()
            && matches!(
                self.category.as_deref(),
                Some("thought_level") | Some("thinking")
            )
    }

    /// Returns `true` when this select option represents session mode.
    pub fn is_mode_option(&self) -> bool {
        self.is_select()
            && (self.category.as_deref() == Some("mode") || self.effective_id() == "mode")
    }

    /// Flattens selectable choices if this is a `"select"` option.
    pub fn select_items(&self) -> Vec<&SelectOptionItem> {
        self.options
            .as_ref()
            .map(SelectOptions::flatten)
            .unwrap_or_default()
    }

    /// Normalizes `id`/`configId` and grouped select option IDs for `target_gen`.
    pub fn into_generation(mut self, target_gen: AcpGeneration) -> Self {
        let id = self.effective_id().to_owned();
        self.set_id_for_generation(target_gen, id);
        if let Some(opts) = self.options.take() {
            self.options = Some(opts.into_generation(target_gen));
        }
        self
    }

    /// Converts this option into [`agy_proxy_core::ThoughtLevelOption`] when it is a
    /// `thought_level` / `thinking` select option.
    pub fn to_core_thought_level(&self) -> Option<ThoughtLevelOption> {
        if !self.is_thought_level_option() {
            return None;
        }
        let choices = self
            .select_items()
            .into_iter()
            .map(SelectChoice::from)
            .collect();
        Some(ThoughtLevelOption {
            id: self.effective_id().to_owned(),
            name: self.name.clone(),
            description: self.description.clone(),
            category: self.category.clone(),
            current_value: self.current_value_str().map(str::to_owned),
            options: choices,
            extra: self.extra.clone(),
        })
    }

    /// Builds a [`SessionConfigOption`] from a cached [`agy_proxy_core::ThoughtLevelOption`].
    pub fn from_core_thought_level(opt: &ThoughtLevelOption, target_gen: AcpGeneration) -> Self {
        let items: Vec<SelectOptionItem> = opt.options.iter().map(SelectOptionItem::from).collect();
        let current = opt
            .current_value
            .clone()
            .or_else(|| items.first().map(|i| i.value.clone()))
            .unwrap_or_default();
        let mut config = Self {
            id: None,
            config_id: None,
            name: opt.name.clone(),
            description: opt.description.clone(),
            category: opt
                .category
                .clone()
                .or_else(|| Some("thought_level".to_owned())),
            option_type: "select".to_owned(),
            current_value: Some(Value::String(current)),
            options: Some(SelectOptions::Flat(items)),
            meta: None,
            extra: opt.extra.clone(),
        };
        config.set_id_for_generation(target_gen, opt.id.clone());
        config
    }
}

/// Finds the model selector option (`category == "model"` or `id == "model"`).
pub fn find_model_config_option(options: &[SessionConfigOption]) -> Option<&SessionConfigOption> {
    options.iter().find(|opt| opt.is_model_option())
}

/// Mutable variant of [`find_model_config_option`].
pub fn find_model_config_option_mut(
    options: &mut [SessionConfigOption],
) -> Option<&mut SessionConfigOption> {
    options.iter_mut().find(|opt| opt.is_model_option())
}

/// Finds the thinking/reasoning effort option (`category` `"thought_level"` or `"thinking"`).
pub fn find_thought_level_config_option(
    options: &[SessionConfigOption],
) -> Option<&SessionConfigOption> {
    options.iter().find(|opt| opt.is_thought_level_option())
}

/// Mutable variant of [`find_thought_level_config_option`].
pub fn find_thought_level_config_option_mut(
    options: &mut [SessionConfigOption],
) -> Option<&mut SessionConfigOption> {
    options.iter_mut().find(|opt| opt.is_thought_level_option())
}

/// Finds any [`SessionConfigOption`] matching `config_id` across both Gen 1 (`id`) and Gen 2 (`configId`).
pub fn find_config_option<'a>(
    options: &'a [SessionConfigOption],
    config_id: &str,
) -> Option<&'a SessionConfigOption> {
    let trimmed = config_id.trim();
    options
        .iter()
        .find(|opt| opt.effective_id().trim() == trimmed)
}

/// Rewrites `configOptions` with the proxy's merged union model list, selected model ID, optional
/// per-model `thought_level` descriptor (removing stale `thought_level` when the model has none),
/// and target generation wire keys (`id` vs `configId`).
pub fn rewrite_model_and_thought_options(
    options: &mut Vec<SessionConfigOption>,
    selected_model: &str,
    merged_models: &[SelectOptionItem],
    thought_level: Option<SessionConfigOption>,
    selected_thought_level: Option<&str>,
    target_gen: AcpGeneration,
) {
    if let Some(model_opt) = find_model_config_option_mut(options) {
        model_opt.set_current_value_str(selected_model);
        if !merged_models.is_empty() {
            model_opt.options = Some(SelectOptions::Flat(merged_models.to_vec()));
        }
    } else if !merged_models.is_empty() {
        let mut model_opt = SessionConfigOption {
            id: None,
            config_id: None,
            name: "Model".to_owned(),
            description: None,
            category: Some("model".to_owned()),
            option_type: "select".to_owned(),
            current_value: Some(Value::String(selected_model.to_owned())),
            options: Some(SelectOptions::Flat(merged_models.to_vec())),
            meta: None,
            extra: Map::new(),
        };
        model_opt.set_id_for_generation(target_gen, "model");
        options.insert(0, model_opt);
    }

    // Remove existing thought_level option(s) and replace with the active model's descriptor if any.
    options.retain(|opt| !opt.is_thought_level_option());
    if let Some(mut tl) = thought_level {
        if let Some(requested_tl) = selected_thought_level
            && tl
                .options
                .as_ref()
                .is_some_and(|opts| opts.contains_value(requested_tl))
        {
            tl.set_current_value_str(requested_tl);
        }
        options.push(tl);
    }

    for opt in options.iter_mut() {
        let normalized = opt.clone().into_generation(target_gen);
        *opt = normalized;
    }
}

/// Parameters for `session/set_config_option`.
///
/// - Gen 1 select: omits `"type"` (`value_type: None`).
/// - Gen 1 / Gen 2 boolean: sets `"type": "boolean"`.
/// - Gen 2 select: sets `"type": "id"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetConfigOptionRequest {
    /// Target session ID.
    pub session_id: String,
    /// Target configuration option ID.
    pub config_id: String,
    /// Optional value type discriminator (`None` for v1 select, `"id"` for v2 select, `"boolean"` for toggles).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    /// Value payload (string ID, boolean, or custom JSON).
    pub value: Value,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SetConfigOptionRequest {
    /// Constructs a select-value request formatted for `generation` (`type` omitted in Gen 1, `"id"` in Gen 2).
    pub fn select(
        generation: AcpGeneration,
        session_id: impl Into<String>,
        config_id: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            config_id: config_id.into(),
            value_type: match generation {
                AcpGeneration::Gen1 => None,
                AcpGeneration::Gen2 => Some("id".to_owned()),
            },
            value: Value::String(value.into()),
            meta: None,
            extra: Map::new(),
        }
    }

    /// Constructs a boolean toggle request (`type: "boolean"` in both Gen 1 and Gen 2).
    pub fn boolean(
        session_id: impl Into<String>,
        config_id: impl Into<String>,
        value: bool,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            config_id: config_id.into(),
            value_type: Some("boolean".to_owned()),
            value: Value::Bool(value),
            meta: None,
            extra: Map::new(),
        }
    }

    /// Returns the string value when `value` is a JSON string.
    pub fn value_str(&self) -> Option<&str> {
        self.value.as_str()
    }

    /// Returns the boolean value when `value` is a JSON boolean.
    pub fn value_bool(&self) -> Option<bool> {
        self.value.as_bool()
    }

    /// Rewrites `value_type` cleanly to match `target_gen`.
    pub fn into_generation(mut self, target_gen: AcpGeneration) -> Self {
        if self.value.is_string() && matches!(self.value_type.as_deref(), None | Some("id")) {
            self.value_type = match target_gen {
                AcpGeneration::Gen1 => None,
                AcpGeneration::Gen2 => Some("id".to_owned()),
            };
        }
        self
    }
}

/// Response payload for `session/set_config_option`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetConfigOptionResponse {
    /// Full set of session configuration options and their current values.
    pub config_options: Vec<SessionConfigOption>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy Gen 1 request parameters for `session/set_model`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetSessionModelRequest {
    /// Target session ID.
    pub session_id: String,
    /// Selected model ID.
    pub model_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy Gen 1 response payload for `session/set_model`.
pub type SetSessionModelResponse = EmptyMetaResponse;

/// Legacy Gen 1 request parameters for `session/set_mode`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetSessionModeRequest {
    /// Target session ID.
    pub session_id: String,
    /// Selected mode ID.
    pub mode_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy Gen 1 response payload for `session/set_mode`.
pub type SetSessionModeResponse = EmptyMetaResponse;

/// MCP server configuration passed in `session/new`, `session/load`, `session/resume`, and `session/fork`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServer {
    /// Transport discriminator (`"stdio"`, `"http"`, `"sse"`, `"acp"`, or custom; omitted for v1 stdio).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub server_type: Option<String>,
    /// Human-readable MCP server name.
    pub name: String,
    /// Executable path for stdio servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// CLI arguments for stdio servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    /// Environment variables for stdio servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<EnvVariable>>,
    /// Endpoint URL for `http` / `sse` servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// HTTP headers for `http` / `sse` servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<Value>>,
    /// ACP transport server ID for `type: "acp"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl McpServer {
    /// Returns the effective transport name (`"stdio"` when `type` is omitted and `command` is present).
    pub fn effective_type(&self) -> Option<&str> {
        self.server_type
            .as_deref()
            .or_else(|| self.command.as_ref().map(|_| "stdio"))
    }

    /// Normalizes stdio servers to carry `"type": "stdio"` in ACP Generation 2.
    pub fn into_generation(mut self, target_gen: AcpGeneration) -> Self {
        if target_gen == AcpGeneration::Gen2 && self.server_type.is_none() && self.command.is_some()
        {
            self.server_type = Some("stdio".to_owned());
        }
        self
    }
}

/// Request parameters for `session/new`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSessionRequest {
    /// Absolute working directory path.
    pub cwd: String,
    /// Optional additional workspace roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_directories: Option<Vec<String>>,
    /// MCP server configurations (kept in-memory only by `proxy-session`).
    #[serde(default)]
    pub mcp_servers: Vec<McpServer>,
    /// Reserved ACP `_meta` object (e.g., `_meta.antigravity.systemPrompt.append`).
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields (`extraRoots`, etc.) preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for Generation 1 `session/load`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadSessionRequest {
    /// Target session ID.
    pub session_id: String,
    /// Absolute working directory path.
    pub cwd: String,
    /// Optional additional workspace roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_directories: Option<Vec<String>>,
    /// Optional MCP server configurations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<McpServer>>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Inclusive replay cursor on Generation 2 `session/resume` (`{ "type": "start" }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayFrom {
    /// Cursor kind (`"start"` or custom extension).
    #[serde(rename = "type")]
    pub cursor_type: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ReplayFrom {
    /// Constructs `{ "type": "start" }` to request full replay on Gen 2 `session/resume`.
    pub fn start() -> Self {
        Self {
            cursor_type: "start".to_owned(),
            meta: None,
            extra: Map::new(),
        }
    }

    /// Returns `true` when this cursor requests replaying from the start of the session.
    pub fn is_start(&self) -> bool {
        self.cursor_type == "start"
    }
}

/// Request parameters for `session/resume` across Gen 1 and Gen 2 (`replayFrom`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeSessionRequest {
    /// Target session ID.
    pub session_id: String,
    /// Absolute working directory path.
    pub cwd: String,
    /// Optional additional workspace roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_directories: Option<Vec<String>>,
    /// Optional MCP server configurations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<McpServer>>,
    /// Optional Gen 2 replay cursor (`Some(ReplayFrom::start())` replaces v1 `session/load`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_from: Option<ReplayFrom>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ResumeSessionRequest {
    /// Converts a Gen 1 [`LoadSessionRequest`] into a [`ResumeSessionRequest`], optionally setting
    /// `replayFrom: { type: "start" }`.
    pub fn from_load_request(req: LoadSessionRequest, replay_from_start: bool) -> Self {
        Self {
            session_id: req.session_id,
            cwd: req.cwd,
            additional_directories: req.additional_directories,
            mcp_servers: req.mcp_servers,
            replay_from: replay_from_start.then(ReplayFrom::start),
            meta: req.meta,
            extra: req.extra,
        }
    }
}

/// Legacy ACP session mode descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionMode {
    /// Mode identifier (`default`, `auto`, `auto_edit`, `yolo`, etc.).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy ACP `modes` state block on session setup responses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionModeState {
    /// Currently active mode ID.
    pub current_mode_id: String,
    /// Available modes.
    pub available_modes: Vec<SessionMode>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy unstable ACP model descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyModelInfo {
    /// Model identifier.
    pub model_id: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy unstable ACP `models` state block on session setup responses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionModelState {
    /// Currently active model ID.
    pub current_model_id: String,
    /// Available models.
    pub available_models: Vec<LegacyModelInfo>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Unified response payload for `session/new`, `session/load`, `session/resume`, and `session/fork`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSetupResponse {
    /// Assigned session UUID v4 (present on `session/new` and `session/fork`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Current session configuration options (`model`, `thought_level`, `mode`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_options: Option<Vec<SessionConfigOption>>,
    /// Legacy `modes` block (pre-`configOptions` v1 agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modes: Option<SessionModeState>,
    /// Legacy unstable `models` block (pre-`configOptions` v1 agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<SessionModelState>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `session/list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListSessionsRequest {
    /// Optional working directory filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Optional pagination cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Session summary entry inside [`ListSessionsResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    /// Session UUID v4.
    pub session_id: String,
    /// Session working directory.
    pub cwd: String,
    /// Additional workspace roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_directories: Option<Vec<String>>,
    /// Optional human-readable title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional RFC 3339 / ISO 8601 timestamp of last activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `session/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListSessionsResponse {
    /// Listed sessions.
    pub sessions: Vec<SessionInfo>,
    /// Optional cursor for fetching the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `session/delete`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteSessionRequest {
    /// Session ID to delete.
    pub session_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `session/delete`.
pub type DeleteSessionResponse = EmptyMetaResponse;

/// Request parameters for `session/fork`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForkSessionRequest {
    /// Source session ID to fork.
    pub session_id: String,
    /// Absolute working directory path.
    pub cwd: String,
    /// Optional additional workspace roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_directories: Option<Vec<String>>,
    /// Optional MCP servers for the forked session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<McpServer>>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `session/close`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseSessionRequest {
    /// Session ID to close.
    pub session_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `session/close`.
pub type CloseSessionResponse = EmptyMetaResponse;

/// Token usage report returned in `PromptResponse` (v1) or `state_update` idle (v2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    /// Input tokens consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    /// Output tokens generated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    /// Sum of all token types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    /// Cached input tokens read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_read_tokens: Option<u64>,
    /// Cached input tokens written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_write_tokens: Option<u64>,
    /// Reasoning / thought tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_tokens: Option<u64>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Text block payload inside [`ContentBlock::Text`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextContentBlock {
    /// Text string.
    pub text: String,
    /// Optional content annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Image block payload inside [`ContentBlock::Image`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageContentBlock {
    /// Base64-encoded image bytes.
    pub data: String,
    /// Image MIME type.
    pub mime_type: String,
    /// Optional source URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Optional content annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Audio block payload inside [`ContentBlock::Audio`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioContentBlock {
    /// Base64-encoded audio bytes.
    pub data: String,
    /// Audio MIME type.
    pub mime_type: String,
    /// Optional content annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Resource link payload inside [`ContentBlock::ResourceLink`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceLinkContentBlock {
    /// Resource URI.
    pub uri: String,
    /// Resource name.
    pub name: String,
    /// Optional display title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional MIME type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional byte size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Optional content annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Embedded resource payload inside [`ContentBlock::Resource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmbeddedResourceContentBlock {
    /// Embedded text or blob resource contents.
    pub resource: Value,
    /// Optional content annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Prompt or message content block preserving unknown variants losslessly.
#[derive(Debug, Clone, PartialEq)]
pub enum ContentBlock {
    /// Plain text block (`"type": "text"`).
    Text(TextContentBlock),
    /// Base64 image block (`"type": "image"`).
    Image(ImageContentBlock),
    /// Base64 audio block (`"type": "audio"`).
    Audio(AudioContentBlock),
    /// Referenced resource URI (`"type": "resource_link"`).
    ResourceLink(ResourceLinkContentBlock),
    /// Embedded resource contents (`"type": "resource"`).
    Resource(EmbeddedResourceContentBlock),
    /// Unknown or future content block type preserved verbatim.
    Unknown {
        /// Discriminator string from `"type"`.
        block_type: String,
        /// Full raw JSON object.
        raw: Map<String, Value>,
    },
}

impl ContentBlock {
    /// Constructs a plain [`ContentBlock::Text`].
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text(TextContentBlock {
            text: text.into(),
            annotations: None,
            meta: None,
            extra: Map::new(),
        })
    }

    /// Returns the text payload if this block is [`ContentBlock::Text`].
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(inner) => Some(inner.text.as_str()),
            _ => None,
        }
    }
}

impl Serialize for ContentBlock {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Text(inner) => serialize_tagged("type", "text", inner, serializer),
            Self::Image(inner) => serialize_tagged("type", "image", inner, serializer),
            Self::Audio(inner) => serialize_tagged("type", "audio", inner, serializer),
            Self::ResourceLink(inner) => {
                serialize_tagged("type", "resource_link", inner, serializer)
            }
            Self::Resource(inner) => serialize_tagged("type", "resource", inner, serializer),
            Self::Unknown { raw, .. } => raw.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ContentBlock {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(deserializer)?;
        let Some(tag) = map.get("type").and_then(Value::as_str).map(str::to_owned) else {
            return Err(de::Error::missing_field("type"));
        };
        let raw_copy = map.clone();
        map.remove("type");
        let val = Value::Object(map);
        match tag.as_str() {
            "text" => serde_json::from_value(val)
                .map(Self::Text)
                .map_err(de::Error::custom),
            "image" => serde_json::from_value(val)
                .map(Self::Image)
                .map_err(de::Error::custom),
            "audio" => serde_json::from_value(val)
                .map(Self::Audio)
                .map_err(de::Error::custom),
            "resource_link" => serde_json::from_value(val)
                .map(Self::ResourceLink)
                .map_err(de::Error::custom),
            "resource" => serde_json::from_value(val)
                .map(Self::Resource)
                .map_err(de::Error::custom),
            _ => Ok(Self::Unknown {
                block_type: tag,
                raw: raw_copy,
            }),
        }
    }
}

/// Request parameters for `session/prompt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptRequest {
    /// Target session UUID v4.
    pub session_id: String,
    /// Content blocks composing the user message.
    pub prompt: Vec<ContentBlock>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `session/prompt`.
///
/// - ACP Generation 1 returns synchronously upon turn completion with `stopReason` (and optional `usage`).
/// - ACP Generation 2 returns immediately upon acceptance (`stopReason: None`, `{ _meta? }`), and
///   delivers completion asynchronously via `session/update` (`state_update` with `state: "idle"`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptResponse {
    /// Stop reason (`"end_turn"`, `"max_tokens"`, `"max_turn_requests"`, `"refusal"`, `"cancelled"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// Optional token usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Optional error payload (when reported by Gen 2 / custom agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl PromptResponse {
    /// Constructs a Generation 1 synchronous prompt completion response.
    pub fn v1(stop_reason: impl Into<String>) -> Self {
        Self {
            stop_reason: Some(stop_reason.into()),
            usage: None,
            error: None,
            meta: None,
            extra: Map::new(),
        }
    }

    /// Constructs a Generation 2 immediate acceptance acknowledgment (`{}`).
    pub fn v2_ack() -> Self {
        Self::default()
    }

    /// Returns `true` when this response is an immediate Gen 2 ack (`stopReason` omitted).
    pub fn is_v2_ack(&self) -> bool {
        self.stop_reason.is_none()
    }
}

/// Notification parameters for `session/cancel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelNotification {
    /// Session ID whose ongoing operations should be cancelled.
    pub session_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// File location affected by a tool call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallLocation {
    /// Workspace-relative or absolute file path.
    pub path: String,
    /// Optional 1-based line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Content item inside [`ToolCallContent::Content`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallWrappedContent {
    /// Inner content block.
    pub content: ContentBlock,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Diff item inside [`ToolCallContent::Diff`] supporting both v1 (`path`/`oldText`/`newText`) and
/// v2 (`changes`/`patch`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallDiffContent {
    /// Gen 1 affected file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Gen 1 prior text snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_text: Option<String>,
    /// Gen 1 replacement text snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_text: Option<String>,
    /// Gen 2 structured diff changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Vec<Value>>,
    /// Gen 2 renderable patch text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Terminal display reference inside [`ToolCallContent::Terminal`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallTerminalContent {
    /// Terminal identifier.
    pub terminal_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Tool call output item preserving unknown future variants losslessly.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolCallContent {
    /// Wrapped standard [`ContentBlock`] (`"type": "content"`).
    Content(ToolCallWrappedContent),
    /// File diff (`"type": "diff"`).
    Diff(ToolCallDiffContent),
    /// Terminal display reference (`"type": "terminal"`).
    Terminal(ToolCallTerminalContent),
    /// Unknown or future tool call content item preserved verbatim.
    Unknown {
        /// Discriminator string from `"type"`.
        content_type: String,
        /// Full raw JSON object.
        raw: Map<String, Value>,
    },
}

impl Serialize for ToolCallContent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Content(inner) => serialize_tagged("type", "content", inner, serializer),
            Self::Diff(inner) => serialize_tagged("type", "diff", inner, serializer),
            Self::Terminal(inner) => serialize_tagged("type", "terminal", inner, serializer),
            Self::Unknown { raw, .. } => raw.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ToolCallContent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(deserializer)?;
        let Some(tag) = map.get("type").and_then(Value::as_str).map(str::to_owned) else {
            return Err(de::Error::missing_field("type"));
        };
        let raw_copy = map.clone();
        map.remove("type");
        let val = Value::Object(map);
        match tag.as_str() {
            "content" => serde_json::from_value(val)
                .map(Self::Content)
                .map_err(de::Error::custom),
            "diff" => serde_json::from_value(val)
                .map(Self::Diff)
                .map_err(de::Error::custom),
            "terminal" => serde_json::from_value(val)
                .map(Self::Terminal)
                .map_err(de::Error::custom),
            _ => Ok(Self::Unknown {
                content_type: tag,
                raw: raw_copy,
            }),
        }
    }
}

/// Tool call creation (`tool_call`) or patch upsert (`tool_call_update`).
///
/// Uses `double_option` on patchable fields so explicit `null` (such as Gen 1 `name: null` vs
/// Gen 2 clear signals) round-trips faithfully without collapsing into omitted fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallUpdate {
    /// Unique identifier for this tool call within the session.
    pub tool_call_id: String,
    /// Optional programmatic tool name (supports omitted vs `null` vs string).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub name: Option<Option<String>>,
    /// Human-readable title describing the tool invocation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub title: Option<Option<String>>,
    /// Tool category (`"read"`, `"edit"`, `"execute"`, `"search"`, `"other"`, etc.).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub kind: Option<Option<String>>,
    /// Tool execution status (`"pending"`, `"in_progress"`, `"completed"`, `"failed"`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub status: Option<Option<String>>,
    /// Tool output content items.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub content: Option<Option<Vec<ToolCallContent>>>,
    /// Affected file locations.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub locations: Option<Option<Vec<ToolCallLocation>>>,
    /// Raw input JSON payload.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub raw_input: Option<Option<Value>>,
    /// Raw output JSON payload.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub raw_output: Option<Option<Value>>,
    /// Reserved ACP `_meta` object (supports explicit `null` patch signal).
    #[serde(
        rename = "_meta",
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub meta: Option<Option<Map<String, Value>>>,
    /// Forward-compatible unknown fields (`command_result`, etc.) preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ToolCallUpdate {
    /// Returns the flattened status string if currently present and non-null.
    pub fn status_str(&self) -> Option<&str> {
        self.status.as_ref().and_then(|s| s.as_deref())
    }

    /// Returns the flattened title string if currently present and non-null.
    pub fn title_str(&self) -> Option<&str> {
        self.title.as_ref().and_then(|t| t.as_deref())
    }

    /// Returns the flattened kind string if currently present and non-null.
    pub fn kind_str(&self) -> Option<&str> {
        self.kind.as_ref().and_then(|k| k.as_deref())
    }

    /// Strips `"name": null` to omitted (`None`) when normalizing v1 tool calls for v2 consumers
    /// (`client.ts:533-540`).
    pub fn strip_null_name(&mut self) {
        if matches!(self.name, Some(None)) {
            self.name = None;
        }
    }
}

/// Streamed message chunk payload (`user_message_chunk`, `agent_message_chunk`, `agent_thought_chunk`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageChunkUpdate {
    /// Message ID shared by all chunks belonging to the same message (required in v2, optional in v1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// Single streamed content block.
    pub content: ContentBlock,
    /// Chunk-scoped ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Gen 2 message upsert payload (`user_message`, `agent_message`, `agent_thought`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageUpsertUpdate {
    /// Message identifier.
    pub message_id: String,
    /// Complete replacement content (`None` = unchanged, `Some(None)` = clear, `Some(Some(vec))` = replace).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub content: Option<Option<Vec<ContentBlock>>>,
    /// Reserved ACP `_meta` patch field.
    #[serde(
        rename = "_meta",
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub meta: Option<Option<Map<String, Value>>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Streamed tool call content item (`tool_call_content_chunk`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallContentChunkUpdate {
    /// Owning tool call ID.
    pub tool_call_id: String,
    /// Single content item appended to the tool call.
    pub content: ToolCallContent,
    /// Chunk-scoped ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Execution plan entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanEntry {
    /// Task description.
    pub content: String,
    /// Entry priority (`"high"`, `"medium"`, `"low"`).
    pub priority: String,
    /// Entry status (`"pending"`, `"in_progress"`, `"completed"`, etc.).
    pub status: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy Gen 1 `plan` update payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanLegacyUpdate {
    /// Plan entries.
    pub entries: Vec<PlanEntry>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Structured plan content inside `plan_update`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanUpdateContent {
    /// Content discriminator (`"items"`, `"file"`, `"markdown"`, or custom).
    #[serde(rename = "type")]
    pub plan_type: String,
    /// Plan identifier.
    pub plan_id: String,
    /// Entries when `type == "items"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<PlanEntry>>,
    /// File URI when `type == "file"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Markdown text when `type == "markdown"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Plan upsert payload (`plan_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanUpdate {
    /// Updated plan content.
    pub plan: PlanUpdateContent,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Plan removal payload (`plan_removed`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanRemovedUpdate {
    /// Removed plan ID.
    pub plan_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Slash command descriptor inside `available_commands_update`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AvailableCommand {
    /// Command name.
    pub name: String,
    /// Command description.
    pub description: String,
    /// Optional command input spec (v1 `{ hint }` or v2 `{ type: "text", hint }`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Available slash commands payload (`available_commands_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AvailableCommandsUpdate {
    /// Advertised commands.
    pub available_commands: Vec<AvailableCommand>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Full configuration option replacement payload (`config_option_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigOptionUpdate {
    /// Full set of active session configuration options.
    pub config_options: Vec<SessionConfigOption>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy Gen 1 active mode change payload (`current_mode_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrentModeUpdate {
    /// Active mode ID.
    pub current_mode_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Context window & cost update payload (`usage_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageUpdate {
    /// Tokens currently in context.
    pub used: u64,
    /// Total context window size in tokens.
    pub size: u64,
    /// Optional cumulative session cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// ACP Generation 2 session lifecycle state update (`state_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateUpdate {
    /// Lifecycle state (`"running"`, `"idle"`, `"requires_action"`, or custom).
    pub state: String,
    /// Present on `"idle"` transitions when ending a prompt turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// Optional token usage on `"idle"` transitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Optional error payload on `"idle"` failure transitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    /// Optional ACP v2 snapshot of active background work (`terminal`, `tool_call`, `subagent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<Vec<Value>>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl StateUpdate {
    /// Returns `true` when `state == "idle"`.
    pub fn is_idle(&self) -> bool {
        self.state == "idle"
    }

    /// Returns `true` when `state == "running"`.
    pub fn is_running(&self) -> bool {
        self.state == "running"
    }

    /// Returns `true` when `state == "requires_action"`.
    pub fn is_requires_action(&self) -> bool {
        self.state == "requires_action"
    }

    /// Synthesizes a normalized [`PromptResponse`] from a Gen 2 `state_update` (`state: "idle"`),
    /// defaulting `stopReason` to `"end_turn"` if omitted (`client.ts:843-848`).
    pub fn into_prompt_response(&self) -> Option<PromptResponse> {
        if !self.is_idle() {
            return None;
        }
        Some(PromptResponse {
            stop_reason: Some(
                self.stop_reason
                    .clone()
                    .unwrap_or_else(|| "end_turn".to_owned()),
            ),
            usage: self.usage.clone(),
            error: self.error.clone(),
            meta: self.meta.clone(),
            extra: self.extra.clone(),
        })
    }
}

/// Session notice payload (`notice`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoticeUpdate {
    /// Notice severity (`"info"`, `"warning"`, `"error"`, etc.).
    pub severity: String,
    /// Short notice title.
    pub title: String,
    /// Optional detailed description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Terminal process exit status (`terminal_update` / `terminal/output`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalExitStatus {
    /// Numeric process exit code if exited normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// Signal name if terminated by signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Agent-owned terminal state upsert (`terminal_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalUpdate {
    /// Terminal identifier.
    pub terminal_id: String,
    /// Command string.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub command: Option<Option<String>>,
    /// Working directory path.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub cwd: Option<Option<String>>,
    /// Authoritative output snapshot.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub output: Option<Option<Value>>,
    /// Process exit status.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub exit_status: Option<Option<TerminalExitStatus>>,
    /// Reserved ACP `_meta` patch field.
    #[serde(
        rename = "_meta",
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub meta: Option<Option<Map<String, Value>>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Streamed base64 terminal output chunk (`terminal_output_chunk`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalOutputChunkUpdate {
    /// Terminal identifier.
    pub terminal_id: String,
    /// Base64-encoded terminal output bytes.
    pub data: String,
    /// Chunk-scoped ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Session metadata patch (`session_info_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfoUpdate {
    /// Updated title (`Some(None)` clears title).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub title: Option<Option<String>>,
    /// Updated RFC 3339 activity timestamp (`Some(None)` clears timestamp).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub updated_at: Option<Option<String>>,
    /// Reserved ACP `_meta` patch field.
    #[serde(
        rename = "_meta",
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub meta: Option<Option<Map<String, Value>>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Context compaction upsert (`compaction_update`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionUpdate {
    /// Compaction identifier.
    pub compaction_id: String,
    /// Lifecycle status (`"in_progress"`, `"completed"`, `"failed"`, etc.).
    pub status: String,
    /// Optional replacement summary blocks (`Some(None)` clears summary).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub summary: Option<Option<Vec<ContentBlock>>>,
    /// Optional failure reason.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub error: Option<Option<String>>,
    /// Reserved ACP `_meta` patch field.
    #[serde(
        rename = "_meta",
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub meta: Option<Option<Map<String, Value>>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Streamed compaction summary chunk (`compaction_summary_chunk`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionSummaryChunkUpdate {
    /// Owning compaction identifier.
    pub compaction_id: String,
    /// Single summary content block.
    pub content: ContentBlock,
    /// Chunk-scoped ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// All Generation 1 and Generation 2 `session/update` variants plus an unknown catch-all.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionUpdate {
    /// Streamed user message chunk (`user_message_chunk`).
    UserMessageChunk(MessageChunkUpdate),
    /// Streamed assistant message chunk (`agent_message_chunk`).
    AgentMessageChunk(MessageChunkUpdate),
    /// Streamed assistant thought/reasoning chunk (`agent_thought_chunk`).
    AgentThoughtChunk(MessageChunkUpdate),
    /// Gen 2 user message upsert (`user_message`).
    UserMessage(MessageUpsertUpdate),
    /// Gen 2 assistant message upsert (`agent_message`).
    AgentMessage(MessageUpsertUpdate),
    /// Gen 2 assistant thought upsert (`agent_thought`).
    AgentThought(MessageUpsertUpdate),
    /// Gen 1 tool call announcement (`tool_call`).
    ToolCall(ToolCallUpdate),
    /// Tool call upsert (`tool_call_update`).
    ToolCallUpdate(ToolCallUpdate),
    /// Streamed tool call content chunk (`tool_call_content_chunk`).
    ToolCallContentChunk(ToolCallContentChunkUpdate),
    /// Gen 1 plan replacement (`plan`).
    Plan(PlanLegacyUpdate),
    /// Plan upsert (`plan_update`).
    PlanUpdate(PlanUpdate),
    /// Plan removal (`plan_removed`).
    PlanRemoved(PlanRemovedUpdate),
    /// Available slash commands update (`available_commands_update`).
    AvailableCommandsUpdate(AvailableCommandsUpdate),
    /// Full session config options replacement (`config_option_update`).
    ConfigOptionUpdate(ConfigOptionUpdate),
    /// Legacy Gen 1 active mode change (`current_mode_update`).
    CurrentModeUpdate(CurrentModeUpdate),
    /// Context window and cost update (`usage_update`).
    UsageUpdate(UsageUpdate),
    /// Gen 2 session lifecycle state transition (`state_update`).
    StateUpdate(StateUpdate),
    /// Session notice (`notice`).
    Notice(NoticeUpdate),
    /// Terminal state upsert (`terminal_update`).
    TerminalUpdate(TerminalUpdate),
    /// Streamed base64 terminal output chunk (`terminal_output_chunk`).
    TerminalOutputChunk(TerminalOutputChunkUpdate),
    /// Session title / timestamp metadata patch (`session_info_update`).
    SessionInfoUpdate(SessionInfoUpdate),
    /// Context compaction upsert (`compaction_update`).
    CompactionUpdate(CompactionUpdate),
    /// Streamed compaction summary chunk (`compaction_summary_chunk`).
    CompactionSummaryChunk(CompactionSummaryChunkUpdate),
    /// Unknown or future `sessionUpdate` variant preserved verbatim.
    Unknown {
        /// Discriminator string from `"sessionUpdate"`.
        session_update: String,
        /// Full raw JSON object.
        raw: Map<String, Value>,
    },
}

impl SessionUpdate {
    /// Returns the wire `"sessionUpdate"` discriminator tag for this update.
    pub fn kind_name(&self) -> &str {
        match self {
            Self::UserMessageChunk(_) => "user_message_chunk",
            Self::AgentMessageChunk(_) => "agent_message_chunk",
            Self::AgentThoughtChunk(_) => "agent_thought_chunk",
            Self::UserMessage(_) => "user_message",
            Self::AgentMessage(_) => "agent_message",
            Self::AgentThought(_) => "agent_thought",
            Self::ToolCall(_) => "tool_call",
            Self::ToolCallUpdate(_) => "tool_call_update",
            Self::ToolCallContentChunk(_) => "tool_call_content_chunk",
            Self::Plan(_) => "plan",
            Self::PlanUpdate(_) => "plan_update",
            Self::PlanRemoved(_) => "plan_removed",
            Self::AvailableCommandsUpdate(_) => "available_commands_update",
            Self::ConfigOptionUpdate(_) => "config_option_update",
            Self::CurrentModeUpdate(_) => "current_mode_update",
            Self::UsageUpdate(_) => "usage_update",
            Self::StateUpdate(_) => "state_update",
            Self::Notice(_) => "notice",
            Self::TerminalUpdate(_) => "terminal_update",
            Self::TerminalOutputChunk(_) => "terminal_output_chunk",
            Self::SessionInfoUpdate(_) => "session_info_update",
            Self::CompactionUpdate(_) => "compaction_update",
            Self::CompactionSummaryChunk(_) => "compaction_summary_chunk",
            Self::Unknown { session_update, .. } => session_update.as_str(),
        }
    }

    /// Returns the inner [`StateUpdate`] if this update is `state_update` with `state == "idle"`.
    pub fn as_idle_state_update(&self) -> Option<&StateUpdate> {
        match self {
            Self::StateUpdate(st) if st.is_idle() => Some(st),
            _ => None,
        }
    }

    /// Returns `_meta` if present on this update variant.
    pub fn meta(&self) -> Option<&Map<String, Value>> {
        match self {
            Self::UserMessageChunk(u) | Self::AgentMessageChunk(u) | Self::AgentThoughtChunk(u) => {
                u.meta.as_ref()
            }
            Self::UserMessage(u) | Self::AgentMessage(u) | Self::AgentThought(u) => {
                u.meta.as_ref().and_then(|m| m.as_ref())
            }
            Self::ToolCall(u) | Self::ToolCallUpdate(u) => u.meta.as_ref().and_then(|m| m.as_ref()),
            Self::ToolCallContentChunk(u) => u.meta.as_ref(),
            Self::Plan(u) => u.meta.as_ref(),
            Self::PlanUpdate(u) => u.meta.as_ref(),
            Self::PlanRemoved(u) => u.meta.as_ref(),
            Self::AvailableCommandsUpdate(u) => u.meta.as_ref(),
            Self::ConfigOptionUpdate(u) => u.meta.as_ref(),
            Self::CurrentModeUpdate(u) => u.meta.as_ref(),
            Self::UsageUpdate(u) => u.meta.as_ref(),
            Self::StateUpdate(u) => u.meta.as_ref(),
            Self::Notice(u) => u.meta.as_ref(),
            Self::TerminalUpdate(u) => u.meta.as_ref().and_then(|m| m.as_ref()),
            Self::TerminalOutputChunk(u) => u.meta.as_ref(),
            Self::SessionInfoUpdate(u) => u.meta.as_ref().and_then(|m| m.as_ref()),
            Self::CompactionUpdate(u) => u.meta.as_ref().and_then(|m| m.as_ref()),
            Self::CompactionSummaryChunk(u) => u.meta.as_ref(),
            Self::Unknown { raw, .. } => raw.get("_meta").and_then(Value::as_object),
        }
    }
}

impl Serialize for SessionUpdate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::UserMessageChunk(u) => {
                serialize_tagged("sessionUpdate", "user_message_chunk", u, serializer)
            }
            Self::AgentMessageChunk(u) => {
                serialize_tagged("sessionUpdate", "agent_message_chunk", u, serializer)
            }
            Self::AgentThoughtChunk(u) => {
                serialize_tagged("sessionUpdate", "agent_thought_chunk", u, serializer)
            }
            Self::UserMessage(u) => {
                serialize_tagged("sessionUpdate", "user_message", u, serializer)
            }
            Self::AgentMessage(u) => {
                serialize_tagged("sessionUpdate", "agent_message", u, serializer)
            }
            Self::AgentThought(u) => {
                serialize_tagged("sessionUpdate", "agent_thought", u, serializer)
            }
            Self::ToolCall(u) => serialize_tagged("sessionUpdate", "tool_call", u, serializer),
            Self::ToolCallUpdate(u) => {
                serialize_tagged("sessionUpdate", "tool_call_update", u, serializer)
            }
            Self::ToolCallContentChunk(u) => {
                serialize_tagged("sessionUpdate", "tool_call_content_chunk", u, serializer)
            }
            Self::Plan(u) => serialize_tagged("sessionUpdate", "plan", u, serializer),
            Self::PlanUpdate(u) => serialize_tagged("sessionUpdate", "plan_update", u, serializer),
            Self::PlanRemoved(u) => {
                serialize_tagged("sessionUpdate", "plan_removed", u, serializer)
            }
            Self::AvailableCommandsUpdate(u) => {
                serialize_tagged("sessionUpdate", "available_commands_update", u, serializer)
            }
            Self::ConfigOptionUpdate(u) => {
                serialize_tagged("sessionUpdate", "config_option_update", u, serializer)
            }
            Self::CurrentModeUpdate(u) => {
                serialize_tagged("sessionUpdate", "current_mode_update", u, serializer)
            }
            Self::UsageUpdate(u) => {
                serialize_tagged("sessionUpdate", "usage_update", u, serializer)
            }
            Self::StateUpdate(u) => {
                serialize_tagged("sessionUpdate", "state_update", u, serializer)
            }
            Self::Notice(u) => serialize_tagged("sessionUpdate", "notice", u, serializer),
            Self::TerminalUpdate(u) => {
                serialize_tagged("sessionUpdate", "terminal_update", u, serializer)
            }
            Self::TerminalOutputChunk(u) => {
                serialize_tagged("sessionUpdate", "terminal_output_chunk", u, serializer)
            }
            Self::SessionInfoUpdate(u) => {
                serialize_tagged("sessionUpdate", "session_info_update", u, serializer)
            }
            Self::CompactionUpdate(u) => {
                serialize_tagged("sessionUpdate", "compaction_update", u, serializer)
            }
            Self::CompactionSummaryChunk(u) => {
                serialize_tagged("sessionUpdate", "compaction_summary_chunk", u, serializer)
            }
            Self::Unknown { raw, .. } => raw.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SessionUpdate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(deserializer)?;
        let Some(tag) = map
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return Err(de::Error::missing_field("sessionUpdate"));
        };
        let raw_copy = map.clone();
        map.remove("sessionUpdate");
        let val = Value::Object(map);
        match tag.as_str() {
            "user_message_chunk" => serde_json::from_value(val)
                .map(Self::UserMessageChunk)
                .map_err(de::Error::custom),
            "agent_message_chunk" => serde_json::from_value(val)
                .map(Self::AgentMessageChunk)
                .map_err(de::Error::custom),
            "agent_thought_chunk" => serde_json::from_value(val)
                .map(Self::AgentThoughtChunk)
                .map_err(de::Error::custom),
            "user_message" => serde_json::from_value(val)
                .map(Self::UserMessage)
                .map_err(de::Error::custom),
            "agent_message" => serde_json::from_value(val)
                .map(Self::AgentMessage)
                .map_err(de::Error::custom),
            "agent_thought" => serde_json::from_value(val)
                .map(Self::AgentThought)
                .map_err(de::Error::custom),
            "tool_call" => serde_json::from_value(val)
                .map(Self::ToolCall)
                .map_err(de::Error::custom),
            "tool_call_update" => serde_json::from_value(val)
                .map(Self::ToolCallUpdate)
                .map_err(de::Error::custom),
            "tool_call_content_chunk" => serde_json::from_value(val)
                .map(Self::ToolCallContentChunk)
                .map_err(de::Error::custom),
            "plan" => serde_json::from_value(val)
                .map(Self::Plan)
                .map_err(de::Error::custom),
            "plan_update" => serde_json::from_value(val)
                .map(Self::PlanUpdate)
                .map_err(de::Error::custom),
            "plan_removed" => serde_json::from_value(val)
                .map(Self::PlanRemoved)
                .map_err(de::Error::custom),
            "available_commands_update" => serde_json::from_value(val)
                .map(Self::AvailableCommandsUpdate)
                .map_err(de::Error::custom),
            "config_option_update" => serde_json::from_value(val)
                .map(Self::ConfigOptionUpdate)
                .map_err(de::Error::custom),
            "current_mode_update" => serde_json::from_value(val)
                .map(Self::CurrentModeUpdate)
                .map_err(de::Error::custom),
            "usage_update" => serde_json::from_value(val)
                .map(Self::UsageUpdate)
                .map_err(de::Error::custom),
            "state_update" => serde_json::from_value(val)
                .map(Self::StateUpdate)
                .map_err(de::Error::custom),
            "notice" => match serde_json::from_value::<NoticeUpdate>(val) {
                Ok(notice) => Ok(Self::Notice(notice)),
                Err(_) => Ok(Self::Unknown {
                    session_update: tag,
                    raw: raw_copy,
                }),
            },
            "terminal_update" => serde_json::from_value(val)
                .map(Self::TerminalUpdate)
                .map_err(de::Error::custom),
            "terminal_output_chunk" => serde_json::from_value(val)
                .map(Self::TerminalOutputChunk)
                .map_err(de::Error::custom),
            "session_info_update" => serde_json::from_value(val)
                .map(Self::SessionInfoUpdate)
                .map_err(de::Error::custom),
            "compaction_update" => serde_json::from_value(val)
                .map(Self::CompactionUpdate)
                .map_err(de::Error::custom),
            "compaction_summary_chunk" => serde_json::from_value(val)
                .map(Self::CompactionSummaryChunk)
                .map_err(de::Error::custom),
            _ => Ok(Self::Unknown {
                session_update: tag,
                raw: raw_copy,
            }),
        }
    }
}

/// Top-level `session/update` notification parameter envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionUpdateEnvelope {
    /// Native 1:1 session UUID v4.
    pub session_id: String,
    /// Update payload.
    pub update: SessionUpdate,
    /// Reserved ACP `_meta` object (`isReplay: true` during `session/load` or failover replay).
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SessionUpdateEnvelope {
    /// Returns `true` when `_meta.isReplay === true` (`runtimeModel.ts:1492-1495`).
    pub fn is_replay(&self) -> bool {
        let top_replay = self
            .meta
            .as_ref()
            .and_then(|m| m.get("isReplay"))
            .and_then(Value::as_bool)
            == Some(true);
        let inner_replay = self
            .update
            .meta()
            .and_then(|m| m.get("isReplay"))
            .and_then(Value::as_bool)
            == Some(true);
        top_replay || inner_replay
    }
}

/// Permission choice option inside `session/request_permission`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionOption {
    /// Unique option identifier.
    pub option_id: String,
    /// Human-readable option name.
    pub name: String,
    /// Option kind (`"allow_once"`, `"allow_always"`, `"reject_once"`, `"reject_always"`, etc.).
    pub kind: String,
    /// Reserved ACP `_meta` object (e.g., `"agy.security.warning"`).
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Structured Gen 2 subject context inside `session/request_permission`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPermissionSubject {
    /// Subject discriminator (`"tool_call"`, `"command"`, or custom).
    #[serde(rename = "type")]
    pub subject_type: String,
    /// Embedded tool call when `type == "tool_call"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call: Option<ToolCallUpdate>,
    /// Command string when `type == "command"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Working directory when `type == "command"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Optional associated tool call ID when `type == "command"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Optional associated terminal ID when `type == "command"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_id: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Parameters for Agent->Client `session/request_permission` (normalizing v1 `toolCall` and v2 `subject`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPermissionParams {
    /// Target session ID.
    pub session_id: String,
    /// Gen 2 prompt title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Gen 2 optional explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Gen 2 structured subject (`tool_call` or `command`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<RequestPermissionSubject>,
    /// Gen 1 tool call details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call: Option<ToolCallUpdate>,
    /// Available permission options.
    pub options: Vec<PermissionOption>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl RequestPermissionParams {
    /// Resolves a normalized [`ToolCallUpdate`] across Gen 1 `toolCall` and Gen 2 `subject`
    /// (`client.ts:740-758`).
    pub fn effective_tool_call(&self, fallback_id: &str) -> ToolCallUpdate {
        if let Some(tc) = &self.tool_call {
            return tc.clone();
        }
        if let Some(subject) = &self.subject {
            if subject.subject_type == "tool_call"
                && let Some(tc) = &subject.tool_call
            {
                return tc.clone();
            }
            let id = subject
                .tool_call_id
                .clone()
                .unwrap_or_else(|| fallback_id.to_owned());
            let kind = if subject.subject_type == "command" {
                Some(Some("execute".to_owned()))
            } else {
                Some(Some("other".to_owned()))
            };
            return ToolCallUpdate {
                tool_call_id: id,
                name: None,
                title: Some(self.title.clone()),
                kind,
                status: None,
                content: None,
                locations: None,
                raw_input: None,
                raw_output: None,
                meta: None,
                extra: Map::new(),
            };
        }
        ToolCallUpdate {
            tool_call_id: fallback_id.to_owned(),
            name: None,
            title: Some(self.title.clone()),
            kind: None,
            status: None,
            content: None,
            locations: None,
            raw_input: None,
            raw_output: None,
            meta: None,
            extra: Map::new(),
        }
    }
}

/// Response payload for `session/request_permission`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPermissionResponse {
    /// Outcome object (`{ outcome: "selected", optionId }` or `{ outcome: "cancelled" }`).
    pub outcome: Value,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `elicitation/create`, `session/elicitation`, and `_session/elicitation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElicitationRequest {
    /// Human-readable message describing what input is needed.
    pub message: String,
    /// Elicitation mode (`"form"`, `"url"`, or custom).
    pub mode: String,
    /// JSON Schema for `"form"` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_schema: Option<Value>,
    /// Elicitation ID for `"url"` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elicitation_id: Option<String>,
    /// Target URL for `"url"` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Owning session ID for session-scoped elicitations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional tool call ID within `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Originating request ID for request-scoped elicitations (outside a session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<JsonRpcId>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Flat elicitation response used by `elicitation/create`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElicitationResponse {
    /// User decision (`"accept"`, `"decline"`, `"cancel"`, or custom).
    pub action: String,
    /// Form answers when `action == "accept"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Map<String, Value>>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Legacy nested elicitation response wrapper (`{ action: { action, content? }, _meta? }`)
/// used by `session/elicitation` and `_session/elicitation` (`rpc.ts:321-330`, `client.ts:960-983`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyNestedElicitationResponse {
    /// Inner elicitation action payload.
    pub action: ElicitationResponse,
    /// Outer reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ElicitationResponse {
    /// Wraps this flat response into the legacy `{ action: { action, content? }, _meta? }` envelope,
    /// hoisting `_meta` to the outer object (`client.ts:967-970`).
    pub fn into_legacy_nested(mut self) -> LegacyNestedElicitationResponse {
        let outer_meta = self.meta.take();
        LegacyNestedElicitationResponse {
            action: self,
            meta: outer_meta,
            extra: Map::new(),
        }
    }
}

impl LegacyNestedElicitationResponse {
    /// Unwraps this nested response into a flat [`ElicitationResponse`], preserving `_meta`.
    pub fn into_flat(mut self) -> ElicitationResponse {
        if self.action.meta.is_none() {
            self.action.meta = self.meta;
        }
        self.action
    }
}

/// Parses an elicitation response `Value` from either flat (`elicitation/create`) or nested
/// (`session/elicitation`, `_session/elicitation`) wire form into [`ElicitationResponse`].
pub fn decode_elicitation_response(
    value: &Value,
) -> Result<ElicitationResponse, serde_json::Error> {
    if value
        .as_object()
        .and_then(|m| m.get("action"))
        .is_some_and(Value::is_object)
    {
        let nested: LegacyNestedElicitationResponse = serde_json::from_value(value.clone())?;
        Ok(nested.into_flat())
    } else {
        serde_json::from_value(value.clone())
    }
}

/// Encodes a normalized [`ElicitationResponse`] into the wire form expected by `method`
/// (nested `{ action, _meta? }` for `session/elicitation` / `_session/elicitation`, flat otherwise).
pub fn encode_elicitation_response_for_method(
    method: &str,
    response: ElicitationResponse,
) -> Result<Value, serde_json::Error> {
    if AcpGeneration::uses_nested_elicitation_response(method) {
        serde_json::to_value(response.into_legacy_nested())
    } else {
        serde_json::to_value(response)
    }
}

/// Notification parameters for `elicitation/complete` and `session/elicitation/complete`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElicitationCompleteNotification {
    /// Identifier of the completed URL elicitation.
    pub elicitation_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Parameters for `mcp/message` (shared by both JSON-RPC requests and notifications).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpMessagePayload {
    /// MCP-over-ACP connection identifier.
    pub connection_id: String,
    /// Inner MCP method name.
    pub method: String,
    /// Optional inner MCP params object/value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `mcp/connect`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConnectRequest {
    /// Target ACP-transport MCP server identifier (`McpServer::server_id`).
    pub server_id: String,
    /// Optional session ID associated with the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `mcp/connect`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConnectResponse {
    /// Unique identifier assigned to the opened MCP-over-ACP connection.
    pub connection_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `mcp/disconnect`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDisconnectRequest {
    /// Connection identifier to close.
    pub connection_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `mcp/disconnect`.
pub type McpDisconnectResponse = EmptyMetaResponse;

/// Request parameters for `providers/list`.
pub type ListProvidersRequest = EmptyMetaResponse;

/// Current non-secret routing configuration reported inside [`ProviderInfo`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderCurrentConfig {
    /// LLM wire protocol (`"openai"`, `"anthropic"`, `"gemini"`, etc.).
    pub api_type: String,
    /// Base URL used by this provider.
    pub base_url: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Configurable LLM provider entry inside [`ListProvidersResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderInfo {
    /// Provider identifier (e.g., `"main"`, `"openai"`).
    pub provider_id: String,
    /// Supported protocol types.
    pub supported: Vec<String>,
    /// Whether this provider is mandatory and cannot be disabled.
    pub required: bool,
    /// Current effective configuration (`None` when disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<ProviderCurrentConfig>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `providers/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListProvidersResponse {
    /// Configurable providers.
    pub providers: Vec<ProviderInfo>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Request parameters for `providers/set`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetProviderRequest {
    /// Provider identifier to configure.
    pub provider_id: String,
    /// Protocol type.
    pub api_type: String,
    /// Base URL for requests sent through this provider.
    pub base_url: String,
    /// Optional HTTP headers map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `providers/set`.
pub type SetProviderResponse = EmptyMetaResponse;

/// Request parameters for `providers/disable`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisableProviderRequest {
    /// Provider identifier to disable.
    pub provider_id: String,
    /// Reserved ACP `_meta` object.
    #[serde(rename = "_meta", default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, Value>>,
    /// Forward-compatible unknown fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Response payload for `providers/disable`.
pub type DisableProviderResponse = EmptyMetaResponse;

fn serialize_tagged<T: Serialize, S: Serializer>(
    tag_key: &str,
    tag_val: &str,
    inner: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let val = serde_json::to_value(inner).map_err(serde::ser::Error::custom)?;
    let Value::Object(obj) = val else {
        return Err(serde::ser::Error::custom(
            "tagged ACP value did not serialize to a JSON object",
        ));
    };
    let mut map = serializer.serialize_map(Some(obj.len() + 1))?;
    map.serialize_entry(tag_key, tag_val)?;
    for (k, v) in obj {
        map.serialize_entry(&k, &v)?;
    }
    map.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_detection_checks_info_key_not_protocol_version() {
        let gen1_with_v2_proto = json!({
            "protocolVersion": 2,
            "agentInfo": { "name": "antigravity-acp", "version": "agy_acp_server_1.1.1" }
        });
        assert_eq!(detect_generation(&gen1_with_v2_proto), AcpGeneration::Gen1);

        let gen2 = json!({
            "protocolVersion": 2,
            "info": { "name": "claude-acp", "version": "2.0.0" }
        });
        assert_eq!(detect_generation(&gen2), AcpGeneration::Gen2);

        let null_info = json!({
            "protocolVersion": 2,
            "info": null,
            "agentInfo": { "name": "agy", "version": "1.5.16" }
        });
        assert_eq!(detect_generation(&null_info), AcpGeneration::Gen1);
    }

    #[test]
    fn auth_method_normalizes_v1_and_v2_shapes() {
        let v1_json = json!({
            "id": "term-login",
            "type": "terminal",
            "name": "Terminal",
            "args": ["--login"],
            "env": { "FOO": "bar", "BAZ": "qux" },
            "customExt": 42
        });
        let v1: AuthMethod = serde_json::from_value(v1_json).unwrap();
        assert_eq!(v1.effective_id(), "term-login");
        assert!(v1.is_terminal());
        assert_eq!(
            v1.normalized_env(),
            vec![
                ("BAZ".to_owned(), "qux".to_owned()),
                ("FOO".to_owned(), "bar".to_owned())
            ]
        );

        let v2 = v1.into_generation(AcpGeneration::Gen2);
        let v2_val = serde_json::to_value(&v2).unwrap();
        assert_eq!(v2_val["methodId"], "term-login");
        assert!(v2_val.get("id").is_none());
        assert!(v2_val["env"].is_array());
        assert_eq!(v2_val["customExt"], 42);

        let roundtrip_v1 = v2.into_generation(AcpGeneration::Gen1);
        let roundtrip_val = serde_json::to_value(&roundtrip_v1).unwrap();
        assert_eq!(roundtrip_val["id"], "term-login");
        assert!(roundtrip_val["env"].is_object());
    }

    #[test]
    fn config_option_and_set_request_handle_v1_and_v2() {
        let v2_opt_json = json!({
            "configId": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": "gemini-2.5-pro",
            "options": [
                {
                    "groupId": "google",
                    "name": "Google",
                    "options": [{ "value": "gemini-2.5-pro", "name": "Gemini 2.5 Pro" }]
                }
            ],
            "xVendor": true
        });
        let opt: SessionConfigOption = serde_json::from_value(v2_opt_json).unwrap();
        assert!(opt.is_model_option());
        assert_eq!(opt.effective_id(), "model");
        assert_eq!(opt.select_items().len(), 1);
        assert_eq!(opt.extra.get("xVendor"), Some(&json!(true)));

        let v1_opt = opt.into_generation(AcpGeneration::Gen1);
        let v1_val = serde_json::to_value(&v1_opt).unwrap();
        assert_eq!(v1_val["id"], "model");
        assert!(v1_val.get("configId").is_none());
        assert_eq!(v1_val["options"][0]["group"], "google");
        assert!(v1_val["options"][0].get("groupId").is_none());

        let set_v1 = SetConfigOptionRequest::select(AcpGeneration::Gen1, "s1", "model", "m1");
        let set_v1_val = serde_json::to_value(&set_v1).unwrap();
        assert!(set_v1_val.get("type").is_none());

        let set_v2 = SetConfigOptionRequest::select(AcpGeneration::Gen2, "s1", "model", "m1");
        let set_v2_val = serde_json::to_value(&set_v2).unwrap();
        assert_eq!(set_v2_val["type"], "id");

        let set_bool = SetConfigOptionRequest::boolean("s1", "fast_mode", true);
        assert_eq!(serde_json::to_value(&set_bool).unwrap()["type"], "boolean");
    }

    #[test]
    fn session_updates_preserve_all_variants_patch_nulls_and_unknowns() {
        let updates = [
            json!({"sessionId":"s1","update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"hi"}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","messageId":"m1","content":{"type":"text","text":"ok"}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"thinking"}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"user_message","messageId":"u1","content":null,"_meta":null}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"agent_message","messageId":"a1","content":[{"type":"text","text":"full"}]}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"agent_thought","messageId":"t1","content":[]}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"tool_call","toolCallId":"tc1","title":"Run","name":null}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"tool_call_update","toolCallId":"tc1","status":"completed","command_result":{"exit":0}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"tool_call_content_chunk","toolCallId":"tc1","content":{"type":"diff","path":"a.rs","newText":"fn a(){}"}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"plan","entries":[{"content":"step 1","priority":"high","status":"pending"}]}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"plan_update","plan":{"type":"markdown","planId":"p1","content":"# Plan"}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"plan_removed","planId":"p1"}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"available_commands_update","availableCommands":[{"name":"help","description":"Show help"}]}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"config_option_update","configOptions":[]}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"current_mode_update","currentModeId":"auto"}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"usage_update","used":100,"size":1000}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"state_update","state":"idle","stopReason":"end_turn"}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"notice","severity":"info","title":"Notice"}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"terminal_update","terminalId":"term1","exitStatus":{"exitCode":0}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"terminal_output_chunk","terminalId":"term1","data":"aGk="}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"session_info_update","title":null,"updatedAt":"2026-12-04T00:00:00Z"}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"compaction_update","compactionId":"c1","status":"completed"}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"compaction_summary_chunk","compactionId":"c1","content":{"type":"text","text":"summary"}}}),
            json!({"sessionId":"s1","update":{"sessionUpdate":"_future_vendor_update","nested":{"a":1}},"_meta":{"isReplay":true}}),
        ];

        for raw in updates {
            let env: SessionUpdateEnvelope = serde_json::from_value(raw.clone()).unwrap();
            let reserialized = serde_json::to_value(&env).unwrap();
            assert_eq!(reserialized["sessionId"], raw["sessionId"]);
            assert_eq!(
                reserialized["update"]["sessionUpdate"],
                raw["update"]["sessionUpdate"]
            );
        }

        // Verify explicit `null` patch semantics preserved on `tool_call.name: null` and `user_message._meta: null`.
        let null_name_env: SessionUpdateEnvelope = serde_json::from_value(
            json!({"sessionId":"s1","update":{"sessionUpdate":"tool_call","toolCallId":"tc1","title":"Run","name":null}}),
        )
        .unwrap();
        let re = serde_json::to_value(&null_name_env).unwrap();
        assert!(re["update"].as_object().unwrap().contains_key("name"));
        assert_eq!(re["update"]["name"], Value::Null);
    }

    #[test]
    fn legacy_nested_and_flat_elicitation_responses_convert_cleanly() {
        let flat = ElicitationResponse {
            action: "accept".to_owned(),
            content: Some([("q1".to_owned(), json!("yes"))].into_iter().collect()),
            meta: Some([("trace".to_owned(), json!(1))].into_iter().collect()),
            extra: Map::new(),
        };
        let encoded_legacy = encode_elicitation_response_for_method(
            methods::UNSTABLE_SESSION_ELICITATION,
            flat.clone(),
        )
        .unwrap();
        assert_eq!(encoded_legacy["action"]["action"], "accept");
        assert_eq!(encoded_legacy["action"]["content"]["q1"], "yes");
        assert_eq!(encoded_legacy["_meta"]["trace"], 1);
        assert!(encoded_legacy["action"].get("_meta").is_none());

        let decoded = decode_elicitation_response(&encoded_legacy).unwrap();
        assert_eq!(decoded, flat);
    }

    #[test]
    fn uuid_v4_validator_works() {
        let valid = uuid::Uuid::new_v4().to_string();
        assert!(is_valid_uuid_v4(&valid));
        assert!(!is_valid_uuid_v4("not-a-uuid"));
        assert!(!is_valid_uuid_v4("00000000-0000-1000-8000-000000000000"));
    }
}
