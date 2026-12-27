//! Shared constants for `agy-acp-proxy` across runtime, IPC, storage, and UI crates.

/// Application name used in platform data directories and runtime paths.
pub const APP_NAME: &str = "agy-acp-proxy";

/// Current binary package version reported to clients and stored in `daemon.json`.
pub const PROXY_BINARY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Wire protocol version for local daemon IPC handshakes.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// IPC capability token advertised in `HelloAck.capabilities` when the daemon supports
/// [`crate::IpcRequest::DrainClients`] and [`crate::IpcPushEvent::DrainAndExit`].
pub const IPC_CAP_DRAIN_CLIENTS: &str = "drain_clients";

/// Default grace timeout (seconds) when draining connected `agy-acp-proxy acp` clients.
pub const DEFAULT_CLIENT_DRAIN_TIMEOUT_SECS: u64 = 5;

/// Upper bound (seconds) enforced across CLI parsing, RPC timeout calculation, and daemon
/// `DrainClients` handling.
pub const MAX_CLIENT_DRAIN_TIMEOUT_SECS: u64 = 120;

/// Environment variable set on all spawned upstream `agy` child processes to prevent self-recursion.
pub const AGY_ACP_PROXY_ACTIVE_ENV: &str = "AGY_ACP_PROXY_ACTIVE";

/// Environment variable overriding the `<data_dir>` root.
pub const AGY_ACP_PROXY_DATA_DIR_ENV: &str = "AGY_ACP_PROXY_DATA_DIR";

/// Sidecar file placed alongside the `<data_dir>/bin/agy[.exe]` shim so `usage --json`
/// resolves `<data_dir>` independently of `$HOME` / `$USERPROFILE`.
pub const DATA_DIR_SIDECAR_FILENAME: &str = ".agy-acp-proxy-data-dir";

/// Minimum upstream `agy` version supporting ACP features required by T3 Code (`antigravityServesT3Code`).
pub const ANTIGRAVITY_MIN_ACP_VERSION: &str = "1.5.1";

/// Minimum upstream `agy` version supporting `agy usage --json`.
pub const ANTIGRAVITY_USAGE_MIN_VERSION: &str = "1.5.22";

/// Minimum upstream `agy` version supporting `_meta.antigravity.eagerMcpServers`.
pub const ANTIGRAVITY_EAGER_MCP_MIN_VERSION: &str = "1.5.26";

/// Minimum upstream `agy` version expanding leading `~` in user `skills.json` paths
/// and defaulting to unified login tokens (`AGY_UNIFIED_LOGIN`).
pub const ANTIGRAVITY_SKILLS_HOME_MIN_VERSION: &str = "1.5.30";

/// Antigravity app-data folder name passed via `--app-data-dir`.
pub const ANTIGRAVITY_APP_DATA_DIR: &str = "antigravity-acp";

/// Non-secret sentinel file contents written to `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token`
/// when `>= 1` pool accounts are authenticated. Never contains real credentials.
pub const SENTINEL_TOKEN_CONTENT: &str = "proxy-pool-managed\n";

/// OAuth token filename managed exclusively by unmodified `agy`.
pub const OAUTH_TOKEN_FILENAME: &str = "antigravity-oauth-token";

/// Unified OAuth token filename used by `agy >= 1.5.30` when `AGY_UNIFIED_LOGIN` is active.
pub const OAUTH_UNIFIED_TOKEN_FILENAME: &str = "antigravity-oauth-token-unified";

/// Session marker filename indicating an `agy >= 1.5.30` profile uses the unified OAuth token.
pub const OAUTH_UNIFIED_SESSION_MARKER_FILENAME: &str = "antigravity-oauth-token-unified-session";

/// Environment variable controlling `agy >= 1.5.30` unified login token mode (enabled by default when unset).
pub const AGY_UNIFIED_LOGIN_ENV: &str = "AGY_UNIFIED_LOGIN";

/// Temporary file prefix used when staging opaque OAuth tokens into `usage-home`.
pub const USAGE_TEMP_PREFIX: &str = ".antigravity-oauth-token.tmp-";

/// Temporary file prefix used when atomically syncing refreshed opaque OAuth tokens back to
/// `<account_home>/antigravity-acp/`.
pub const USAGE_SYNC_TEMP_PREFIX: &str = ".antigravity-oauth-token.sync-";

/// Secondary ACP token filename managed exclusively by unmodified `agy`.
pub const ACP_TOKEN_FILENAME: &str = "acp_token.json";

/// Antigravity settings filename inside `<account_home>/antigravity-acp/`.
pub const SETTINGS_FILENAME: &str = "settings.json";

/// Settings payload instructing `agy` to store personal OAuth state per isolated home.
pub const PROXY_SETTINGS_JSON: &str = "{\"auth\":{\"type\":\"oauth-personal\"}}\n";

/// Subdirectories under `antigravity-acp/` shared across all accounts via symlinks or NTFS junctions.
pub const SHARED_ANTIGRAVITY_SUBDIRS: [&str; 4] =
    ["conversations", "brain", "annotations", "implicit"];

/// Subdirectories under `antigravity-acp/` kept strictly private per account.
pub const PRIVATE_ANTIGRAVITY_SUBDIRS: [&str; 4] = ["cache", "log", "crashes", "mcp"];

/// Runtime lock file held exclusively by the live daemon for its entire lifetime.
pub const DAEMON_LOCK_FILENAME: &str = "daemon.lock";

/// Runtime bootstrap lock file serialized across clients auto-starting the daemon.
pub const DAEMON_SPAWN_LOCK_FILENAME: &str = "daemon.spawn.lock";

/// Atomic JSON metadata file publishing daemon PID, IPC endpoint, auth token, and Web UI URL.
pub const DAEMON_INFO_FILENAME: &str = "daemon.json";

/// Unix domain socket filename inside the `$HOME`-independent runtime directory.
pub const DAEMON_SOCK_FILENAME: &str = "daemon.sock";

/// Custom CSRF header required on mutating Web UI `/api/*` requests.
pub const CSRF_HEADER_NAME: &str = "x-agy-proxy-csrf";

/// Default loopback port for the embedded Web UI HTTP/SSE server.
pub const DEFAULT_WEB_UI_PORT: u16 = 4242;

/// Default bind host for the embedded Web UI HTTP/SSE server (loopback only).
pub const DEFAULT_WEB_UI_HOST: &str = "127.0.0.1";

/// Default idle eviction timeout (seconds) for unused upstream `agy acp` child processes.
pub const DEFAULT_IDLE_EVICT_SECS: u64 = 600;

/// Default soft concurrency cap (`active_leases` per account before spilling to next priority rank).
pub const DEFAULT_MAX_CONCURRENT_SESSIONS_PER_ACCOUNT: usize = 2;

/// Default hard cap on reactive failover hops attempted for a single turn.
pub const DEFAULT_MAX_FAILOVERS_PER_TURN: usize = 10;

/// Default remaining-quota fraction threshold at or below which a group triggers proactive switching.
pub const DEFAULT_PROACTIVE_SWITCH_THRESHOLD: f64 = 0.0;

/// Default number of top-priority eligible accounts kept in the hot quota refresh tier.
pub const DEFAULT_HOT_TIER_SIZE: usize = 5;

/// Default bounded concurrency for background `agy usage --json` probes.
pub const fn default_max_concurrent_probes() -> usize {
    if cfg!(windows) { 1 } else { 2 }
}

/// Official Google OAuth authorization endpoint prefix emitted by `agy acp --login`.
pub const GOOGLE_OAUTH_AUTH_PREFIX: &str = "https://accounts.google.com/o/oauth2/auth";

/// Official Antigravity OAuth callback redirect URI.
pub const ANTIGRAVITY_OAUTH_CALLBACK_URI: &str = "https://antigravity.google/oauth-callback";

/// Well-known Antigravity quota group name for Gemini models.
pub const QUOTA_GROUP_GEMINI: &str = "Gemini Models";

/// Well-known Antigravity quota group name for third-party Claude/GPT/OpenAI models.
pub const QUOTA_GROUP_CLAUDE_GPT: &str = "Claude and GPT models";

/// Prefix used in `cooldowns.scope_key` for per-model unentitlement/lockouts.
pub const COOLDOWN_MODEL_SCOPE_PREFIX: &str = "model:";

/// Prefix used in `cooldowns.scope_key` for quota-group cooldowns.
pub const COOLDOWN_GROUP_SCOPE_PREFIX: &str = "group:";

/// Pre-filled diagnostic prompt used by the Web UI Account Test dialog.
pub const DEFAULT_ACCOUNT_TEST_PROMPT: &str = "How much is 2 + 5?";

/// Maximum byte length allowed for an ad-hoc Web UI Account Test prompt.
pub const MAX_ACCOUNT_TEST_PROMPT_BYTES: usize = 8_192;

/// Mandatory loopback bypass hosts always merged into `NO_PROXY` when proxying is enabled,
/// preventing local HTTP MCP servers (T3 Code / IDE MCP) and Web UI traffic from looping
/// through the upstream proxy.
pub const MANDATORY_NO_PROXY_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// Maximum allowed size for a custom proxy CA certificate PEM file (`4 MiB`).
pub const MAX_CA_CERT_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum user-configured `no_proxy` entries (prevents env-block overflow).
pub const MAX_NO_PROXY_ENTRIES: usize = 128;

/// Maximum length of a single `no_proxy` entry.
pub const MAX_NO_PROXY_ENTRY_LEN: usize = 255;

/// Maximum UTF-8 byte length for HTTP/HTTPS proxy username or password.
pub const MAX_HTTP_PROXY_CRED_BYTES: usize = 1024;

/// Maximum UTF-8 byte length for SOCKS5 RFC 1929 username or password (`u8` length field).
pub const MAX_SOCKS5_PROXY_CRED_BYTES: usize = 255;
