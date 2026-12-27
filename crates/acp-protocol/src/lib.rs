//! Strict NDJSON JSON-RPC 2.0 codec, ACP Generation 1 & 2 types, and `i32`-safe ID remapping.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod codec;
pub mod id_remap;
pub mod types;

pub use agy_proxy_core as core;
pub use codec::{
    AUTH_REQUIRED, AcpCodecError, AcpReader, AcpWriter, INTERNAL_ERROR, INVALID_PARAMS,
    INVALID_REQUEST, JSONRPC_VERSION, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, JsonRpcResponseOutcome, MAX_LINE_BYTES, METHOD_NOT_FOUND,
    NdjsonCodec, PARSE_ERROR, QUOTA_EXCEEDED, REQUEST_CANCELLED, RESOURCE_NOT_FOUND,
    decode_ndjson_line, encode_ndjson_line,
};
pub use id_remap::{
    DOWNSTREAM_AGENT_ID_START, IdRemapError, RequestIdRemapper, ResetMappings, UPSTREAM_ID_MIN,
    UpstreamTarget,
};
pub use types::{
    AcpGeneration, AudioContentBlock, AuthLoginRequest, AuthLoginResponse, AuthLogoutRequest,
    AuthLogoutResponse, AuthMethod, AuthMethodEnv, AvailableCommand, AvailableCommandsUpdate,
    CancelNotification, CloseSessionRequest, CloseSessionResponse, CompactionSummaryChunkUpdate,
    CompactionUpdate, ConfigOptionUpdate, ContentBlock, CurrentModeUpdate, DeleteSessionRequest,
    DeleteSessionResponse, DisableProviderRequest, DisableProviderResponse,
    ElicitationCompleteNotification, ElicitationRequest, ElicitationResponse,
    EmbeddedResourceContentBlock, EmptyMetaResponse, EnvVariable, ForkSessionRequest,
    ImageContentBlock, Implementation, InitializeRequest, InitializeResponse, LegacyModelInfo,
    LegacyNestedElicitationResponse, ListProvidersRequest, ListProvidersResponse,
    ListSessionsRequest, ListSessionsResponse, LoadSessionRequest, McpConnectRequest,
    McpConnectResponse, McpDisconnectRequest, McpDisconnectResponse, McpMessagePayload, McpServer,
    MessageChunkUpdate, MessageUpsertUpdate, NewSessionRequest, NoticeUpdate, PermissionOption,
    PlanEntry, PlanLegacyUpdate, PlanRemovedUpdate, PlanUpdate, PlanUpdateContent, PromptRequest,
    PromptResponse, ProviderCurrentConfig, ProviderInfo, ReplayFrom, RequestPermissionParams,
    RequestPermissionResponse, RequestPermissionSubject, ResourceLinkContentBlock,
    ResumeSessionRequest, SelectOptionGroup, SelectOptionItem, SelectOptions, SessionConfigOption,
    SessionInfo, SessionInfoUpdate, SessionMode, SessionModeState, SessionModelState,
    SessionSetupResponse, SessionUpdate, SessionUpdateEnvelope, SetConfigOptionRequest,
    SetConfigOptionResponse, SetProviderRequest, SetProviderResponse, SetSessionModeRequest,
    SetSessionModeResponse, SetSessionModelRequest, SetSessionModelResponse, StateUpdate,
    TerminalExitStatus, TerminalOutputChunkUpdate, TerminalUpdate, TextContentBlock,
    ToolCallContent, ToolCallContentChunkUpdate, ToolCallDiffContent, ToolCallLocation,
    ToolCallTerminalContent, ToolCallUpdate, ToolCallWrappedContent, Usage, UsageUpdate,
    decode_elicitation_response, detect_generation, encode_elicitation_response_for_method,
    find_config_option, find_model_config_option, find_model_config_option_mut,
    find_thought_level_config_option, find_thought_level_config_option_mut, is_valid_uuid_v4,
    methods, rewrite_model_and_thought_options,
};
