//! Stdio ACP multiplexer session engine, `--login` flow, deferred capability cache,
//! duplex daemon bridge, and transparent cross-account failover coordinator.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod cli_args;
pub mod config_cache;
pub mod error;
pub mod ipc_bridge;
pub mod login_flow;
pub mod proxy;
pub mod session;

pub use agy_proxy_core as core;
pub use cli_args::AcpProxyLaunchArgs;
pub use config_cache::{
    CachedRuntimeConfig, FALLBACK_ADVERTISED_AGY_VERSION, ResolvedModelSelection,
};
pub use error::{ProxySessionError, auth_required_rpc_error};
pub use ipc_bridge::{
    CachedInitializeSnapshot, DaemonBridge, FailoverLeaseParams, ReconnectConfig,
    infer_cooldown_scope,
};
pub use login_flow::{run_acp_login, run_acp_login_with_io, run_acp_login_with_streams};
pub use proxy::{
    ProxyRuntimeOptions, run_acp_proxy_with_streams, run_acp_proxy_with_streams_and_options,
    run_acp_stdio,
};
pub use session::{
    ActiveWorkGuard, ActiveWorkTracker, ConfigSyncError, DownstreamSink, ForkedSessionResult,
    LiveUpstream, SessionActorHandle, SessionCommand, SessionMetadata, SessionRuntimeContext,
    UpstreamSpawnFailure, UpstreamStreamEvent,
};
