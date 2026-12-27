# Changelog

All notable changes to `agy-acp-proxy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-27

## [0.4.2] - 2026-12-05

## [0.4.1] - 2026-12-05

## [0.4.0] - 2026-12-05

## [0.3.0] - 2026-12-04

## [0.2.1] - 2026-12-04

## [0.2.0] - 2026-12-04

## [0.1.0] - 2026-12-04

Initial release of `agy-acp-proxy`, a cross-platform Rust Agent Client Protocol (ACP) multiplexing proxy for managing pools of Google Antigravity (`agy`) accounts behind a single provider registration.

### Added

- **ACP Multiplexing Proxy (`crates/proxy-session`, `crates/acp-protocol`):**
  - Strict newline-delimited JSON-RPC 2.0 (`stdin`/`stdout`) proxy supporting both ACP Generation 1 and Generation 2 (`"info" in InitializeResponse` detection, Generation 2 async `state_update`, `configId`, `methodId`, `subject`, `replayFrom`, `auth/login`, `auth/logout`), lossless `#[serde(flatten)]` vendor/`_meta` pass-through, and `i32`-safe bidirectional request ID remapping.
  - Strict 1:1 native upstream UUID v4 `sessionId` pass-through for seamless compatibility with T3 Code session inspectors and SQLite conversation logs.
  - Lazy on-demand upstream `agy acp` spawning per active session, idle eviction (`idle-evict-secs`, default `600s`), process-tree termination via `process-wrap` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows, process groups / `killpg` on Unix), and `stop -> await exit -> resume` single-writer SQLite handoff across accounts.
  - Union model catalog aggregation across enabled authenticated accounts with deferred `session/set_config_option` / `session/set_model` handling, per-model `thought_level` option rewriting, `config_option_update` normalization, replay suppression during proxy failover `session/resume` (while preserving replay for client `session/load`), full session replay (`InitializeRequest`, `cwd`, in-memory `mcpServers`, `additionalDirectories`, `extraRoots`, `_meta`), prompt steering (`agy >= 1.5.0`), mid-handoff `session/cancel`, `session/delete`, zero-output retries, and guarded mid-turn failover.
  - Cached upstream `InitializeResponse` mirroring `agy` `agentInfo.version`, stripping `agentCapabilities.auth.logout`, advertising `mcpCapabilities.http` and `sessionCapabilities.delete`, conditional `terminal` auth negotiation (`--login`), fast `-32000` handling at zero authenticated accounts, and staged `agy-acp-proxy acp --login` proxying.

- **Hybrid Quota Engine, Reactive Error Detection & Account Router (`crates/quota`, `crates/router`):**
  - Proactive `agy usage --json` probing (`agy >= 1.5.22`, with graceful fallback for `< 1.5.22`) using ephemeral private `usage-home` directories (`0o600` atomic token staging + RAII cleanup), epoch-0 (`1970-01-01T00:00:00Z`) untouched-bucket normalization, multi-window exhaustion math (`5h`, `weekly`), and a tiered demand-driven bounded worker pool (`probe-concurrency` defaulting to `1` on Windows and `2` on Unix).
  - Reactive turn-outcome inspection (`AntigravityTurnOutcome` parity) monitoring both `stopReason: "refusal"` and `end_turn` + `step_type = 17` rows in `<shared>/conversations/<sessionId>.db` (`idx > prompt_start_idx`, `ORDER BY idx DESC LIMIT 1`, 16 KiB `substr` bound), classifying `QUOTA_EXHAUSTED`, `429 RESOURCE_EXHAUSTED`, `403 VALIDATION_REQUIRED`, `404` before vs. after `step_type = 15` (`PLANNER_RESPONSE`), `INVALID_THINKING_SIGNATURE` pass-through, and `-32000`/`SUBSCRIPTION_REQUIRED`.
  - Priority, entitlement, soft burst concurrency cap (`max-concurrent-sessions`), sticky-session routing, non-prompt cooled-down fallback, and customizable model-to-quota-group overrides (`Gemini Models`, `Claude and GPT models`, glob patterns).
  - Pool-aggregated `agy-acp-proxy usage --json` output reflecting live reactive cooldowns and cold-cache primary probing.

- **Per-Account Isolation, Shared History & T3 Drop-In Integration (`crates/agy-runtime`, `crates/daemon`):**
  - Isolated per-account `GEMINI_HOME` provisioning (`--gemini-dir`, `--app-data-dir antigravity-acp`, `SSH_CONNECTION` file-storage bypass, `AGY_ACP_FORCE_FILE_STORAGE=1`, case-insensitive ambient Google/Gemini env scrubbing, Linux CA bundle detection, per-process isolated `TMP`/`TEMP`/`TMPDIR` with rename-aside cleanup and startup orphan sweeping).
  - Cross-platform linking of shared `conversations/`, `brain/`, `annotations/`, `implicit/` and user `~/.gemini` skills/config via POSIX symlinks on Unix, non-elevated NTFS directory junctions on Windows, and `.t3-rule-copies.json` manifest-tracked config copies on Windows, with safe junction-aware account deletion.
  - Self-recursion guard (`AGY_ACP_PROXY_ACTIVE=1`, `<data_dir>/bin` exclusion, canonical path/identity + `--version` checks).
  - T3 Code Drop-In support via `install-shim [--t3-profile <dir|auto>]` (binary shim + `.agy-acp-proxy-data-dir` sidecar), non-secret `proxy-pool-managed\n` sentinel syncing, and post-update `antigravity-acp/mcp/` mtime mirroring.

- **Daemon, Cross-Platform Local IPC & Bundled SQLite Storage (`crates/daemon`, `crates/ipc`, `crates/storage`):**
  - Sole-writer bundled SQLite store (`WAL`, `busy_timeout = 5000`, `synchronous = NORMAL`, `foreign_keys = ON`) accessed via a dedicated blocking bridge.
  - `<data_dir_hash>`-scoped `$HOME`-independent local IPC (`daemon.lock`, `daemon.spawn.lock`, atomic `0o600` `daemon.json`, Unix domain sockets `< 100` bytes, and per-boot random Windows Named Pipes with `reject_remote_clients(true)`), plus connection-scoped `session_locks`, `account_leases`, atomic `failover_lease`, and duplex `EvictAccountLease` notifications.

- **Embedded Web UI, CLI & Test Harness (`crates/web-ui`, `crates/cli`, `crates/mock-agy`):**
  - Loopback-only (`127.0.0.1`) embedded vanilla HTML/CSS/ES control plane (`rust-embed`) hardened with dynamic `Host` allowlisting, constant-time `Authorization: Bearer` authentication across all `/api/*` GET/SSE/mutating routes, `Origin`/`Sec-Fetch-Site`/`Content-Type`/`X-Agy-Proxy-Csrf` validation, strict CSP/response headers, and flow-scoped Google OAuth onboarding.
  - Single-binary CLI (`acp`, `daemon`, `ui`, `usage`, `accounts`, `config`, `install-shim`, `doctor`, `--version`) including read-only offline `doctor` diagnostics (Linux ARM64 4 KiB page check, data-dir permission/ACL checks, shim integrity, stale temp inspection) and a standalone deterministic `mock-agy` test harness.

[Unreleased]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/gmcouto/agy-acp-proxy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/gmcouto/agy-acp-proxy/releases/tag/v0.1.0
