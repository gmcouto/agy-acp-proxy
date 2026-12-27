# AGENTS.md — Engineering Guide for `agy-acp-proxy`

This document defines the architectural invariants, protocol requirements, Rust engineering standards, and workflow rules for human contributors and AI coding agents working on `agy-acp-proxy`.

---

## 1. Project Purpose & High-Level Vision

`agy-acp-proxy` is an open-source, cross-platform Rust application implementing the **Agent Client Protocol (ACP)** as a transparent multiplexing proxy in front of Google's official Antigravity CLI (`agy`).

Its primary objective is:

> **With a single provider registration in T3 Code (or any generic ACP harness), seamlessly use dozens of Google Antigravity subscriptions (`T3 Code → agy-acp-proxy → AGY`) with automatic account switching on quota depletion or when specific models are only entitled on specific accounts.**

The client sees **one provider**, **one unified model catalog**, and **one continuous session history**, while `agy-acp-proxy` manages the entire backend account pool, priority ordering, quota cache, isolated per-account home directories, and transparent failover.

*(Scope note: v1 targets `oauth-personal` Google Antigravity subscriptions authenticated through `agy acp --login`.)*

---

## 2. Non-Negotiable Invariants

1. **Unmodified `agy` only — zero OAuth token touching:**
   - All model inference, agent loops, tool execution, login (`agy acp --login`), and usage probing (`agy usage --json`) MUST execute inside the official, unmodified `agy` binary (`agy` / `agy.exe` / `antigravity`).
   - NEVER read, parse, decrypt, refresh, store, or transmit `antigravity-oauth-token`, `acp_token.json`, or raw Google API bearer credentials outside `agy`.
   - Token files are treated purely as opaque artifacts owned by `agy` (only atomically copied into a private `usage-home` with `0o600` permissions when invoking `agy usage --json`, then deleted via an RAII guard).
   - Exception for T3 Drop-In `Usage → Limits` gate (`antigravityUsageLimits.ts`): when `t3_profile_dir` (kept separate from `canonical_shared_root`) is configured, writing/removing the non-secret sentinel marker (`proxy-pool-managed\n`, `0o600`) at `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token` as authenticated pool count transitions `0 <-> >= 1` is permitted because it contains zero credentials—ONLY when the file is absent or already contains `proxy-pool-managed\n` (never overwrite or delete a pre-existing user token).
2. **Self-recursion guard (fork-bomb prevention):**
   - Because T3 Code requires executables/shims named `agy` / `agy.exe` (or `antigravity`), `agy-runtime` MUST NEVER resolve `agy-acp-proxy` (or its own shims/hardlinks/copies) as the upstream `agy` binary.
   - Enforce: (a) skip `<data_dir>/bin` during `PATH` scanning; (b) `dunce::canonicalize` path comparison + file-identity/hash check against `std::env::current_exe()` + verify upstream `--version` is not `agy-acp-proxy`; and (c) set `AGY_ACP_PROXY_ACTIVE=1` in upstream `agy` spawn environments and fail fast at startup if `AGY_ACP_PROXY_ACTIVE=1` is already present.
3. **Single provider facade, lazy on-demand spawning & isolated temp dirs:**
   - Do NOT pre-spawn `N` persistent `agy acp` processes for `N` registered accounts. Each `agy` binary is a PyInstaller one-file bundle that unpacks ~140 MB–1 GB into `TEMP` on launch and holds substantial RAM.
   - Spawn `agy acp` lazily on demand only for accounts actively serving live sessions (or transient metadata discovery), and idle-evict unused child processes cleanly.
   - Pass an isolated per-process temp directory (`<data_dir>/tmp/<pid>-<uuid>/`) via `TMP`/`TEMP`/`TMPDIR` on every `agy` spawn and retire/delete it asynchronously after child exit (never share a swept temp directory across concurrent live `agy` processes on Windows).
4. **Tiered, demand-driven, bounded-concurrency quota refresh:**
   - Never poll `N` accounts every 5 minutes unconditionally when dozens of accounts exist—that creates a ~1 GB/launch PyInstaller unpack storm.
   - Proactive `agy usage --json` probes MUST run through a bounded worker pool (default `max_concurrent_probes = 1` on Windows, `2` on Linux/macOS) with jittered tiered scheduling: prioritize top-priority standby + actively leased accounts (paused/backed off when no sessions or Web UI SSE clients are active), stop polling cooled-down accounts until `reset_at` elapses, and probe deep-bench accounts lazily/on demand.
5. **Strict `stdout` purity in `acp` mode:**
   - When running `agy-acp-proxy acp`, `stdout` is reserved exclusively for valid newline-delimited JSON-RPC 2.0 (NDJSON) ACP frames.
   - Every log line, panic hook, trace, or diagnostic MUST write to `stderr` or daemon log files—never `stdout`.
   - When `agy-acp-proxy acp` auto-spawns `agy-acp-proxy daemon`, the detached daemon MUST NOT inherit `acp`'s `stdout`/`stdin` pipes (`Stdio::null()`).
6. **Cross-process single-writer SQLite safety & strict 1:1 UUID v4 `sessionId`:**
   - `agy` persists conversations as SQLite databases (`<sessionId>.db`). Two `agy` processes must NEVER write to the same `<sessionId>.db` concurrently—neither inside one proxy process nor across multiple `agy-acp-proxy acp` processes.
   - `daemon` is the sole writer for `agy-acp-proxy`'s own SQLite DB and maintains connection-scoped in-memory `session_locks` and `account_leases` (released automatically if a client disconnects or crashes).
   - Before switching an active session from Account A to Account B, terminate Account A's `agy` process tree, await full exit (so SQLite WAL checkpoints/unlocks), and only then issue `session/resume` on Account B.
   - **`virtual_session_id` MUST equal the native upstream `agy` UUID v4 `sessionId` (1:1 pass-through)** so T3's `AntigravityTextGeneration`, `AntigravityTurnOutcome`, `AntigravityChildWork`, and `AntigravitySessionFiles` (`Schema.isUUID(4)` + `<sessionId>.db`) work seamlessly.
7. **Upstream `pingdotgg/t3code` compatibility reference:**
   - Do not re-add `t3code` as a git submodule or vendor its source tree into this repository.
   - Track the last-verified upstream `pingdotgg/t3code` commit in [docs/t3code-reference.md](docs/t3code-reference.md) and update it periodically as upstream Antigravity/ACP behavior evolves.
8. **Cross-platform Windows + Unix parity:**
   - Use **NTFS directory junctions** (via `junction` crate) on Windows and POSIX symlinks on Unix for shared directories so standard non-elevated Windows users need neither Administrator nor Developer Mode.
   - Use `dunce::canonicalize` whenever canonicalizing paths passed to external processes or stored in SQLite (avoids Windows `\\?\` verbatim prefixes that break Python/PyInstaller).
   - Scrub Google/Gemini environment variables **case-insensitively** (critical on Windows).
   - Never delete link targets when removing an account: on Windows `std::fs::symlink_metadata().file_type().is_symlink()` returns `false` for NTFS junctions, so you MUST check `junction::exists(path)` and delete junctions via `junction::delete(path)` / `remove_dir(path)` before `remove_dir_all`.
9. **Security & privacy:**
   - Bind the embedded Web UI and REST/SSE API strictly to `127.0.0.1` (loopback only).
   - Enforce dynamic `Host` allowlist (`127.0.0.1:<bound_port>`, `localhost:<bound_port>`) on **ALL** HTTP routes including `GET` and `SSE` (DNS rebinding protection).
   - Enforce `Authorization: Bearer <token>` (constant-time verified against the per-boot `0o600` token in `daemon.json`) on **ALL `/api/*` routes** (every `GET`—including `GET /api/accounts/login/:flow_id`, `GET /api/accounts`, `GET /api/accounts/:id/home`, `GET /api/sessions`, `GET /api/events` SSE via `fetch()`—and every mutating route; never `?token=` query params), leaving **only** static UI shell routes (`/`, `/assets/*`) unauthenticated so the Access Token entry gate can render.
   - Enforce `Origin` (matching allowed loopback hosts), `Sec-Fetch-Site` (reject `cross-site`/`same-site`; allow absent for non-browser CLI callers), `Content-Type: application/json` (on mutations with a body), and `X-Agy-Proxy-Csrf` equal to (or HMAC-derived from) the per-boot token on mutating `/api/*` routes; strip `#token=` via `history.replaceState`; set `CSP` (`default-src 'self'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
   - Protect local IPC in a `$HOME`-independent location scoped by `<data_dir_hash>` (12-hex SHA-256 prefix of the `$HOME`-independently resolved canonical `<data_dir>`, via `AGY_ACP_PROXY_DATA_DIR`, `.agy-acp-proxy-data-dir` sidecar beside `argv[0]`, or platform default):
     - Unix: `$XDG_RUNTIME_DIR/agy-acp-proxy/<data_dir_hash>/` (fallback `/tmp/agy-acp-proxy-<uid>/<data_dir_hash>/`, or `/tmp/agy-p-<uid>/<data_dir_hash>/` if `$XDG_RUNTIME_DIR` would push `daemon.sock` to `>= 100` bytes; UID via `rustix::process::getuid()`, `0o700` dir / `0o600` files) holding `daemon.lock`, `daemon.spawn.lock`, `daemon.json`, and `daemon.sock`.
     - Windows: `<data_dir>\run\` (`%LOCALAPPDATA%\agy-acp-proxy\run\` by default, user-ACL protected; isolated per temp dir in parallel tests; `doctor` warns if custom `AGY_ACP_PROXY_DATA_DIR` points to a shared directory) holding `daemon.lock`, `daemon.spawn.lock`, and `daemon.json`, plus `reject_remote_clients(true)` and a **per-boot cryptographic random pipe suffix** (`\\.\pipe\agy-acp-proxy-<user_hash>-<data_dir_hash>-<boot_nonce>`) alongside the per-boot IPC/UI auth token.
   - Enforce restrictive permissions (`0o700` dirs, `0o600` files) on private account directories on Unix.
   - Never log OAuth codes, authorization redirect URLs containing codes/state, `daemon.json` auth tokens, `#token=` fragments, or token file contents; validate all Google OAuth URLs, stdin codes/callbacks, and `VALIDATION_REQUIRED` `validation_url`s (strict `https` + Google domain check) strictly.

---

## 3. Ground-Truth Reference Map (Upstream `pingdotgg/t3code`)

Upstream [`pingdotgg/t3code`](https://github.com/pingdotgg/t3code) (pinned reference commit tracked in [docs/t3code-reference.md](docs/t3code-reference.md)) is our authoritative specification for how T3 Code interacts with `agy` and generic ACP agents. Consult these upstream files when designing or modifying protocol, runtime, or quota code, and bump the commit reference in [docs/t3code-reference.md](docs/t3code-reference.md) periodically after auditing upstream changes:

| Area | `pingdotgg/t3code` File(s) | Key Facts Encoded |
| ---- | ----------------- | ----------------- |
| **Per-account `agy` isolation & env** | `apps/server/src/provider/antigravityAuthSupport.ts` | `--gemini-dir <dir> --app-data-dir antigravity-acp [--log-file <file>]`; `GEMINI_HOME`; `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 0`; `AGY_ACP_FORCE_FILE_STORAGE=1`; `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` (required on `agy >= 1.5.30`); `AGY_CLI_DISABLE_AUTO_UPDATE=true`; `PYTHONUNBUFFERED=1`; `ELECTRON_RUN_AS_NODE=1`; `MISE_CONFIG_DIR`/`MISE_DATA_DIR` anchoring on Unix usage probes; case-insensitive removal of ambient `GEMINI_API_KEY`, `GOOGLE_*`, `GCLOUD_PROJECT`, `AGY_*`, `BROWSER`, `CHROME_CRASHPAD_PIPE_NAME`; Linux CA bundle (`NIX_SSL_CERT_FILE` first, when both `SSL_CERT_FILE` and `SSL_CERT_DIR` are unset); `settings.json` (`{"auth":{"type":"oauth-personal"}}`); generated `config/skills.json` (`inherits`/`entries`) + `config/rules` + `config/plugins` + custom symlink preservation; `--login` URL (`https://accounts.google.com/o/oauth2/auth`, `https://antigravity.google/oauth-callback`) & strict code/callback validation. |
| **Installation, version & shim gate** | `apps/server/src/provider/AntigravityInstallation.ts`<br>`apps/server/src/provider/VendorCliInstallation.ts`<br>`apps/server/src/provider/localBinaryProbe.ts`<br>`apps/server/src/provider/antigravityCliRelease.ts`<br>`apps/server/src/provider/ModelManifest.ts` | `isAntigravityCli` requires executable/realpath basename matching `/^(?:agy|antigravity)(?:\.(?:exe|cmd|bat))?$/iu`; discovery prefers compatible `PATH` (including `~/.local/bin` / `%LOCALAPPDATA%\agy\bin`) before T3 managed runtime `<t3_state>/tools/antigravity-acp/<platform>-<arch>/active.json`; Windows handle-release retry backoff (10s @ 250ms); Linux ARM64 4 KiB page check; `versionPattern` & `< 1.5.1` `broken` refusal. |
| **Driver orchestration & `--login`** | `apps/server/src/provider/Drivers/AntigravityDriver.ts` | Spawns `agy acp --login` (without `DISPLAY`/`WAYLAND_DISPLAY`), reads Google OAuth URL on stdout and accepts code/URL on stdin, iterates all models on first auth (`publishCatalog`) to discover per-model `thought_level` options, cleans up disposable probe sessions via `removeAntigravitySessionFiles`, maps runtime modes (`yolo`/`auto_edit`/`auto`/`default`). |
| **Auth state machine** | `apps/server/src/provider/AntigravityAuth.ts` | Single-flight auth/logout locking, 90s startup / 30s Google reachability timeouts, `SUBSCRIPTION_REQUIRED`, `-32000`/`-32603` auth errors, `logout` capability check, owner-scoped auth URL visibility. |
| **Provider snapshot & model capabilities** | `apps/server/src/provider/AntigravityProvider.ts` | Builds `ServerProvider` from `session/new` `configOptions` / legacy `models`, tracks per-model `thought_level` (authoritative defaults from probes + live learning without overwriting defaults), `supportsAudioInput` from `promptCapabilities.audio`, tracks `usageLimits` (5 min refresh), handles `onConfigOptionsUpdated` and `onAvailableCommands`. |
| **Proactive usage limits (`agy usage --json`)** | `apps/server/src/provider/antigravityUsageLimits.ts`<br>`apps/server/src/provider/antigravityUsageLimits.test.ts` | Requires `agy >= 1.5.22`; invoked as `agy --log-file <usageHome>/usage.log usage --json` in ephemeral `t3-agy-usage-*` home; supports unified login tokens (`antigravity-oauth-token-unified` + `antigravity-oauth-token-unified-session` when `AGY_UNIFIED_LOGIN` is enabled) alongside legacy `antigravity-oauth-token`; JSON schema (`status == "SUCCESS"`, `command.name == "usage"`, `groups[]` with optional `description` for admin-managed empty-bucket accounts, `buckets`: `gemini-*`, `3p-*`, epoch `1970-01-01T00:00:00Z` untouched). |
| **Reactive turn error & quota parsing** | `apps/server/src/provider/acp/AntigravityTurnOutcome.ts`<br>`apps/server/src/provider/acp/AntigravityPromptFailure.ts` | Inspects `conversations/<sessionId>.db` `steps` (`step_type = 17` error steps, 16 KiB `substr` bound) on **both** `end_turn` and `refusal`; `API_ERROR` + `STATUS_ERROR` (incl. numeric HTTP status codes like `429 (code 429)`); parses `QUOTA_EXHAUSTED`, `RESOURCE_EXHAUSTED (code 429)`, `quotaResetTimeStamp`, `quotaResetDelay`, `retryDelay`, `Resets in <GoDuration>` (incl. `µs`/`μs`), balanced-JSON `VALIDATION_REQUIRED` (`403` + `validation_url`), `INVALID_THINKING_SIGNATURE`, `INLINE_MEDIA_BUDGET_EXCEEDED`, `400 INVALID_ARGUMENT INVALID_MEDIA` (`threadDisposition: "broken"`), `STREAM_IDLE_TIMEOUT` / transport lines, `404` before vs after `step_type = 15` (`reachedModel`), and disk-full exit code `2` diagnostics (`diagnoseAntigravityExit`). |
| **ACP quirks, text gen & payload normalization** | `apps/server/src/provider/acp/AntigravityAcpSupport.ts`<br>`apps/server/src/provider/acp/AntigravityConfig.ts`<br>`apps/server/src/provider/acp/AntigravityProtocol.ts`<br>`apps/server/src/mcp/antigravityToolCall.ts`<br>`apps/server/src/orchestration-v2/Adapters/AntigravityAdapter.ts`<br>`apps/server/src/textGeneration/AntigravityTextGeneration.ts`<br>`apps/server/src/provider/acp/AntigravityClientFiles.ts` | `_meta.antigravity.systemPrompt.append`, `_meta.antigravity.eagerMcpServers` (`>= 1.5.26`), `antigravityServesT3Code` (`>= 1.5.1`), `antigravitySteersWithPrompt` (`>= 1.5.0`), `antigravityExpandsSkillsConfigHome` (`>= 1.5.30`), `resendCurrentValue: true` & `allowUnlistedValue: true` on `session/set_config_option("model")`, `30 MiB` inline media budget, legacy model family slugs (`gemini-3.8-flash-high`), unadvertised HTTP MCP acceptance, `waitForAntigravityProfileMcpServers` (10s `GetMcpServerStates` via `--log-file` HTTP port + plugin MCP `<plugin>_<server>`), forwarded child tool calls (`<childUuid>:<callId>`), `interaction_*` permission questions, `ask_question` elicitation forms, `agy.security.warning` `_meta`, `Run update_steps` → ACP `plan`, `client_view_file` read repair, post-settle continuations (`wakeOnDetachedRequest`, `replyEndsWithUsageUpdate`, `retireFinishedSilentPrompt`), UUID v4 `sessionId` checks in text generation. |
| **Session DB ownership, symlinks & subagents** | `apps/server/src/provider/acp/AntigravityProfilePaths.ts`<br>`apps/server/src/provider/acp/AntigravitySessionFiles.ts`<br>`apps/server/src/provider/acp/AntigravityChildWork.ts` | `antigravityManagedPath()` requires canonical non-symlink paths beneath `profileDirectory` for **both** `conversations/<sessionId>.db` and `brain/<childId>/...` + `realpath(logUri) === expected` + `dev/ino` check; `retireAntigravityRuntimeTempDirs` safe rename-aside temp cleanup; `trajectory_metadata_blob` protobuf fields. |
| **Skills & user config links** | `apps/server/src/provider/Drivers/AntigravitySkills.ts` | Generated `config/skills.json` (`inherits`/`entries` referencing `~/.gemini`), `config/rules`, `config/plugins`, `config/config.json`, `config/mcp_config.json`, `antigravity-acp/builtin/skills`, `AGENTS.md`, `GEMINI.md`, Windows junction vs POSIX symlink + managed copy fallback + custom symlink preservation. |
| **Token/cost usage DB scanner** | `apps/server/src/provider/Drivers/AntigravityUsage.ts`<br>`apps/server/src/provider/Drivers/antigravityUsageReader.ts` | `ANTIGRAVITY_DATA_DIR`, `~/.gemini/antigravity*`, `gen_metadata`/`steps` protobuf layouts, `MODEL_IDS`, `antigravityRateModel` normalization (Gemini `-b`/`-h` variants), symlink skip & `realPath` deduplication. |
| **Generic ACP & Registry behavior** | `packages/provider-acp/src/server/AcpSessionRuntime.ts`<br>`packages/provider-acp/src/server/adapter.ts`<br>`packages/provider-acp/src/server/capabilities.ts`<br>`packages/provider-acp-registry/src/server/probe.ts`<br>`packages/provider-acp-registry/src/server/adapter.ts`<br>`packages/provider-acp-registry/src/server/auth.ts`<br>`packages/provider-acp-registry/src/server/AcpRegistrySupport.ts` | `isAntigravityCli` filename gate in Local ACP (`wakeOnDetachedRequest`, `deferMcpTools: "proxy"`, `enablePostSettleContinuation`), `-32003` (`ACP_QUOTA_EXCEEDED`) + `data.resetsAt`, `error.data` / `data.details` auth diagnostics, 90s activity-resetting `session/load` timeout, 10s `session/close` stop budget, `validateLocalExecutable` rejecting `.cmd`/`.bat` on Windows, `probe.ts` `discoverAcpRegistryModelOptions`, `session/load` vs `session/resume`, `session/delete`, URL/terminal auth elicitation. |
| **Wire protocol, ACP v1 vs v2 & fixtures** | `packages/effect-acp/src/protocol.ts`<br>`packages/effect-acp/src/client.ts`<br>`packages/effect-acp/src/rpc.ts`<br>`packages/effect-acp/src/compat.ts`<br>`packages/effect-acp/src/_generated/meta.gen.ts`<br>`packages/effect-acp/test/fixtures/antigravity-initialize.json` | Strict NDJSON parsing (64 MiB frame ceiling for 30 MiB inline media), v1 vs v2 generation detection (`"info" in InitializeResponse`), v2 async `state_update` (incl. `background` snapshot) on `session/prompt`, `prompt_suggestions_update`, open JSON-RPC error codes (`-32003`), `session/elicitation` / `_session/elicitation`, Agent→Client `mcp/message` notifications, `providers/*`, `AGENT_METHODS`, `CLIENT_METHODS`, `i32` ID bounds. |
| **User docs** | `docs/user/providers-antigravity.md`<br>`docs/user/providers-acp.md` | Exact user-facing setup flows, supported platforms, and T3 settings terminology. |

---

## 4. Cargo Workspace & Crate Boundaries

When Phase 0 bootstraps the Cargo workspace, organize code into focused crates under `crates/` with a strict **acyclic** dependency graph:

| Crate | Responsibility | Depends On |
| ----- | -------------- | ---------- |
| `core` | Shared domain structs/enums (`AccountRecord`, `QuotaBucketSnapshot`, `CooldownRecord`, `CooldownScope`, `ModelEntitlement`, `SwitchReason`, `PoolUsageOutput`, `DaemonSettings`, `LoginFlowState`, `DoctorReport`, etc.), `ControlPlane` & `AccountRouter` traits, full IPC request/response DTOs, shared path/config constants | (none internal) |
| `mock-agy` | Standalone dev/test deterministic fake `agy` binary (`acp`, `--login`, `usage --json`, `--version`, `end_turn` + `step_type=17`, `refusal`, `404` before/after `reachedModel`, `INVALID_THINKING_SIGNATURE`, `-32000`, `SUBSCRIPTION_REQUIRED`, prompt steering, `mcp/` mtimes, `session/resume`) | (none internal — uses raw `serde_json` + `rusqlite`) |
| `acp-protocol` | NDJSON JSON-RPC 2.0 codec, ACP Generation 1 & Generation 2 types (`#[serde(flatten)]` extra fields), bidirectional `i32`-safe ID remapping | `core` |
| `storage` | Bundled SQLite schema (`WAL`, `busy_timeout = 5000`, `synchronous = NORMAL`), migrations, dedicated async blocking bridge (`spawn_blocking` / actor), typed repositories | `core` |
| `agy-runtime` | `agy`/`antigravity` discovery & self-recursion guard, `dunce` paths, case-insensitive env scrubber, per-account home & symlink/`junction` manager, `.t3-rule-copies.json` config copy manifest, per-process temp dir lifecycle, `process-wrap` tree supervisor, shim installer + `.agy-acp-proxy-data-dir` sidecar locator, `--login` OAuth runner | `core` |
| `ipc` | Cross-platform duplex IPC transport (UDS `< 100` bytes / Windows Named Pipe `\\.\pipe\agy-acp-proxy-<user_hash>-<data_dir_hash>-<boot_nonce>` with `reject_remote_clients`, `first_pipe_instance`, pre-created next instance + `ERROR_PIPE_BUSY` retry, per-boot auth token), separate `daemon.lock` + `daemon.spawn.lock`, atomic `daemon.json` in `<data_dir_hash>`-scoped `$HOME`-independent runtime dir (`<data_dir>\run\` on Windows), detached daemon auto-start (`process_group`/`ProcessSession` + `Stdio::null()`) | `core` |
| `quota` | Proactive `agy usage --json` runner (atomic `0o600` `usage-home` copy + RAII cleanup, tiered bounded worker pool, epoch-0 & multi-window normalizer, pool aggregator incl. reactive cooldowns) + reactive `AntigravityTurnOutcome`-compatible DB/stream parser | `core`, `acp-protocol`, `agy-runtime`, `storage` |
| `router` | Model-to-quota-group classifier (`o1`/`o3`/`o4`/etc.), union model catalog aggregation, eligibility & concurrency-capped priority/entitlement/quota selector (`active_leases` + non-prompt cooled-down fallback), cooldown filtering | `core`, `storage`, `quota` |
| `web-ui` | Embedded Axum HTTP/SSE server (`127.0.0.1`), dynamic `Host`/CORS-Origin/`Sec-Fetch-Site`/CSRF/CSP + Bearer SSE security middleware, REST + flow-scoped login + SSE endpoints, embedded zero-Node frontend (`rust-embed`), wired solely against `Arc<dyn ControlPlane>` | `core` |
| `proxy-session` | Stdio ACP server (`agy-acp-proxy acp`), 1:1 native UUID v4 session router, deferred `set_config_option` + `config_option_update` rewriting, full session state replay, replay suppression on failover only, zero-output/guarded failover, Drop-In sentinel & `mcp/` mtime mirroring, duplex IPC client (handles `EvictAccountLease`) | `core`, `acp-protocol`, `agy-runtime`, `ipc`, `quota` |
| `daemon` | Long-lived background service & **sole SQLite writer**: implements `ControlPlane`, connection-scoped `session_locks` + `account_leases` + atomic failover lease, shared `BackgroundAgySemaphore` & cached `InitializeResponse`, tiered quota scheduler, `--login` flow manager, duplex IPC server, hosts `web-ui` | `core`, `acp-protocol`, `storage`, `agy-runtime`, `quota`, `router`, `ipc`, `web-ui` |
| `cli` | Single binary entrypoint (`agy-acp-proxy`): `acp`, `daemon`, `ui`, `usage`, `accounts`, `config`, `install-shim`, `doctor`, `--version`; `$HOME`-independent shim data-dir locator; supports `agy` drop-in flags | `core`, `ipc`, `agy-runtime`, `proxy-session`, `daemon`, `storage` (read-only offline `doctor`) |

**Subagent ownership rule:** Each parallel subagent owns only its assigned crate(s). Shared types, traits (`ControlPlane`, `AccountRouter`), or IPC DTO changes MUST land in `crates/core` before dispatching downstream parallel waves.

---

## 5. ACP Protocol & T3 Code Compatibility Requirements

### Transport, Framing & ACP Generations (v1 vs v2)
- Strictly newline-delimited JSON-RPC 2.0 over `stdin`/`stdout`.
- Preserve unknown JSON fields (`#[serde(flatten)] extra: Map<String, Value>`) on all ACP structs so future ACP fields and vendor `_meta` payloads pass through losslessly.
- Remap upstream vs downstream JSON-RPC request IDs cleanly (staying within signed 32-bit integers where numeric IDs are generated, avoiding collisions across account switches).
- **ACP Generation 1 vs Generation 2 (`packages/effect-acp/src/client.ts:710-767, 1255-1308`):**
  - Detect generation from `"info" in InitializeResponse` (note: `antigravity-initialize.json` returns `protocolVersion: 2` WITH `agentInfo` → Generation 1!).
  - In Generation 2, `session/prompt` returns `{}` immediately and turn completion arrives asynchronously via `session/update` (`sessionUpdate: "state_update"`, `state: "idle"`, `stopReason`, `usage`, `error`); `configOptions` use `configId`; `authMethods` use `methodId`; `session/request_permission` uses `subject`; `session/resume` carries `replayFrom`; `auth/login` & `auth/logout` replace `authenticate` & `logout`. Enforce consistent generation between client and backend `agy`.

### Required Client → Agent Methods
- Lifecycle, Auth & Providers: `initialize`, `authenticate`, `auth/login`, `logout`, `auth/logout`, `providers/list`, `providers/set`, `providers/disable`
- Session Management: `session/new`, `session/resume`, `session/load`, `session/list`, `session/fork`, `session/delete`, `session/close`
- Turns & Config: `session/prompt`, `session/cancel`, `session/set_config_option`, `session/set_model` (legacy v1), `session/set_mode` (legacy v1)
- MCP & Extensions: `mcp/message`, plus arbitrary extension methods (`_*`) and `document/*` / `nes/*` pass-through when upstream supports them.

### Required Agent → Client Callbacks & Notifications
- Notifications: `session/update` (all v1 & v2 variants including `agent_message_chunk`, `agent_thought_chunk`, `tool_call`, `tool_call_update`, `plan`, `available_commands_update`, `config_option_update`, `current_mode_update`, `usage_update`, `state_update`, `notice`, `user_message_chunk`, `terminal_update`, `plan_update`, `session_info_update`, `compaction_update`, etc.), `elicitation/complete`, `session/elicitation/complete`, `mcp/message` (notification form), and `_*` extension notifications.
- Requests from Agent: `session/request_permission`, `elicitation/create`, `session/elicitation` / `_session/elicitation` (note nested `{ action: { action, content? }, _meta? }` response wrapper on legacy `session/elicitation` & `_session/elicitation` vs flat `{ action, content? }` on `elicitation/create`), `fs/read_text_file`, `fs/write_text_file`, `terminal/create`, `terminal/output`, `terminal/wait_for_exit`, `terminal/kill`, `terminal/release`, `mcp/connect`, `mcp/message`, `mcp/disconnect`, and unknown `_*` extension requests.

### T3-Specific Requirements
1. **Honest & compatible `initialize` (with cached capabilities):**
   - Cache upstream `InitializeResponse` in `daemon_settings` (keyed by canonical `agy` path + file size/mtime via a unified `BackgroundAgySemaphore`, or `agy --version` fallback) so `initialize` replies immediately even at 0 authenticated accounts without spawning a 1 GB process.
   - Mirror the real underlying `agy` `agentInfo.version` (`>= 1.5.1 < 2`, e.g., `1.5.22`; NEVER `0.1.0`, which `model-manifest.json` rejects as `broken`), and forward upstream `agentCapabilities` (including `_meta.antigravity`).
   - Strip `agentCapabilities.auth.logout` so T3 never inadvertently wipes an arbitrary single account from the pool.
   - Advertise `mcpCapabilities.http: true` when supported so Local ACP mode retains HTTP MCP support, and advertise `sessionCapabilities.delete: {}` so Local ACP probes clean up disposable probe sessions via `session/delete`.
2. **Auth & Zero-Account Cold-Start:**
   - In `initialize`: advertise `{ id: "oauth-personal-terminal", type: "terminal", args: ["--login"] }` **only** when `clientCapabilities.auth?.terminal === true` (so T3 Local ACP `[...resolved.spawn.args, "--login"]` spawns `<shim> acp --login` in PTY and generic clients run `agy-acp-proxy acp --login`; never pass a `terminal` method to RPC `authenticate`). When `clientCapabilities.auth?.terminal !== true`, keep upstream's `"oauth-personal"` (implicit `type: "agent"`).
   - If `>= 1` backend account is ready, `authenticate` / `auth/login` succeeds with `{}` directly.
   - If `0` accounts are configured: `session/new`, `session/load`, `session/resume`, **and** `authenticate(methodId)` / `auth/login` MUST **fail fast immediately** with `-32000` (`AUTH_REQUIRED`, referencing `http://127.0.0.1:<port>` / `agy-acp-proxy ui`, never embedding `#token=`), with zero URL-elicitation blocking (preventing Local ACP `probe.ts`'s 60s `probe_failed` timeout and triggering Option A's `--login` flow cleanly).
   - `agy-acp-proxy acp --login` creates a new managed account (staged and committed only on exit 0), proxies `agy acp --login` stdout/stdin verbatim, and updates the Drop-In sentinel if `t3_profile_dir` / `--gemini-dir` applies.
3. **Union Model Catalog & Deferred Model Switching:**
   - Merge `configOptions[id="model"]` (and legacy `models.availableModels`) + per-model `thought_level` descriptors across all enabled authenticated accounts (daemon model discovery loops `session/set_config_option("model", m)` across each account's offered models and deletes disposable probe files).
   - Answer `session/set_config_option` (`model`, `thought_level`) and `session/set_model` immediately from cached union `account_models`: dynamically rewrite `model.currentValue` (supporting legacy slugs like `gemini-3.8-flash-high` and `customModels`) AND swap/insert/omit the `thought_level` descriptor in both `SetSessionConfigOptionResponse` and an emitted `config_option_update`, buffering pending changes until `session/prompt` so T3's 24-model probe loops never time out.
   - Rewrite/suppress Account B's `config_option_update` after failover so its partial model list does not overwrite the client's union picker.
4. **Full Session State, Replay & Reactive DB Inspection:**
   - Preserve and replay `InitializeRequest`, `cwd`, `mcpServers` (in-memory only, never persisted to SQLite), `additionalDirectories`, `extraRoots`, `sessionMeta` (`_meta.antigravity.systemPrompt.append`), `mode`, `model`, `thought_level`, and config options on every failover `session/resume`.
   - Suppress historical replayed `session/update` frames **only** during proxy-internal failover `session/resume`; preserve replay frames on client-initiated `session/load`.
   - Snapshot `max(idx)` before every `session/prompt` (missing DB = `-1`; track `turnStartIndex` across steers) and inspect `ORDER BY idx DESC LIMIT 1` (`idx > prompt_start_idx`) on every turn completion.
   - Support concurrent prompt steering (`agy >= 1.5.0`), mid-handoff `session/cancel`, post-settle continuations (`wakeOnDetachedRequest`), outliving background work awareness (`toolOutlivesPrompt`), and pruning externally deleted probe `sessions` rows.
5. **T3 Drop-In Shim & Profile Support (`Option A`):**
   - Provide `agy-acp-proxy install-shim [--t3-profile <dir|auto>]` creating `<data_dir>/bin/agy[.exe]` (prefer NTFS hardlink/symlink on Windows, or auto-refresh copy on version mismatch; never `.cmd`/`.bat`) plus sidecar `.agy-acp-proxy-data-dir` checked via `argv[0]`'s parent so `usage --json` still resolves `<data_dir>` even when T3 overrides `HOME`/`USERPROFILE` to `<t3_profile>/usage-home` (and forbid `usage --json` from spawning a phantom daemon in `usage-home`).
   - Accept `--gemini-dir`, `--app-data-dir` (always pinning upstream `agy` to `--app-data-dir antigravity-acp`), `--add-dir`, `--agent`, `--sandbox`, `--dangerously-skip-permissions`, `--cli_log_file`, `--log-file`, `--ide-mcp-port`, `--login`, etc.
   - Keep `t3_profile_dir` separate from `canonical_shared_root`, honor `AntigravityProfilePaths.ts` non-symlink real paths (`conversations/` + `brain/`, plus `annotations/` and `implicit/`), and NEVER link `mcp_config.json` or `hooks.json` into `<t3_profile>/config/` (preserves `AntigravityTextGeneration`).
   - Maintain non-secret sentinel (`proxy-pool-managed\n`) at `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token` across `0 <-> >= 1` pool auth transitions (never overwriting real user tokens), mirror `antigravity-acp/mcp/<name>` mtimes ONLY after upstream updates them (and await Account B's `mcp/` readiness on failover), and emit pool-aggregated `agy usage --json` (reflecting reactive cooldowns + running a `< 25s` cold-cache primary probe if needed).

---

## 6. Per-Account Isolation & Shared Filesystem Layout

Each managed account `<id>` gets an isolated home directory under `<data_dir>/accounts/<short_id>/` (kept outside `~/.gemini/` and outside T3's `providers/antigravity/` directory so `AntigravityUsage.ts` never double-counts sessions):

### Private Per Account (NEVER Linked or Shared)
- `antigravity-acp/antigravity-oauth-token` (legacy OAuth token written by `agy`)
- `antigravity-acp/antigravity-oauth-token-unified` & `antigravity-acp/antigravity-oauth-token-unified-session` (`agy >= 1.5.30` unified login token + marker)
- `antigravity-acp/acp_token.json`
- `antigravity-acp/settings.json` (`{"auth":{"type":"oauth-personal"}}\n`, written before spawn)
- `antigravity-acp/installation_id`
- `antigravity-acp/cache/`, `log/`, `crashes/`, `mcp/`
- `usage-home/` (private `HOME`/`USERPROFILE` scratch root for `agy usage --json`; active token written atomically with `0o600` and deleted via RAII drop guard)

### Shared Across All Accounts (Linked to Static `canonical_shared_root`)
- `antigravity-acp/conversations/` (POSIX symlink / Windows NTFS junction)
- `antigravity-acp/brain/` (POSIX symlink / Windows NTFS junction)
- `antigravity-acp/annotations/` (POSIX symlink / Windows NTFS junction)
- `antigravity-acp/implicit/` (POSIX symlink / Windows NTFS junction)
- User customizations synced from the user's real `~/.gemini` when present (preserving custom user symlinks and using a `.t3-rule-copies.json` hash manifest on Windows so per-account edits aren't clobbered while refreshing on every `agy` spawn): generated `config/skills.json` (`inherits`/`entries` referencing `~/.gemini/config/skills.json` and `~/.gemini/{config,antigravity-cli}/skills`, retiring legacy skill dir links), `config/rules/`, `config/plugins/`, `config/config.json`, `config/mcp_config.json`, `AGENTS.md`, `GEMINI.md` (and mirroring `<account_home>/antigravity-acp/builtin/skills` into `<t3_profile_dir>/antigravity-acp/builtin/skills` in Drop-In mode).

*(Verify during Phase 0 Spike 0.2 whether `conversation_summaries.db`, `jetbox_summaries_proto.pb`, and `jetski_state.pbtxt` should be shared or kept private per account.)*

### Spawn Environment Contract (`agy acp` and `agy acp --login`)
- Arguments: `["acp", "--gemini-dir", <account_home>, "--app-data-dir", "antigravity-acp", ...forwarded_flags]`
- Environment:
  - Case-insensitively strip: `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`, `GOOGLE_CLOUD_QUOTA_PROJECT`, `GOOGLE_GENAI_USE_VERTEXAI`, `GCLOUD_PROJECT`, `CLOUDSDK_CORE_PROJECT`, `AGY_ACP_CCPA_PROJECT`, `AGY_ACP_ENABLE_OAUTH`, `GEMINI_HOME`, `AGY_ACP_FORCE_FILE_STORAGE`, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, `AGY_CLI_DISABLE_AUTO_UPDATE`, `BROWSER`, `PYTHONUNBUFFERED`, `ELECTRON_RUN_AS_NODE`, `CHROME_CRASHPAD_PIPE_NAME`, `TMP`, `TEMP`, `TMPDIR`.
  - For `--login`: also strip `DISPLAY` and `WAYLAND_DISPLAY` so `agy` prints the Google OAuth URL instead of trying to open a browser.
  - Set:
    - `GEMINI_HOME=<account_home>`
    - `SSH_CONNECTION=<existing_non_empty_or_"127.0.0.1 0 127.0.0.1 0">`
    - `AGY_ACP_FORCE_FILE_STORAGE=1`
    - `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`
    - `AGY_CLI_DISABLE_AUTO_UPDATE=true`
    - `PYTHONUNBUFFERED=1`
    - `ELECTRON_RUN_AS_NODE=1`
    - `AGY_ACP_PROXY_ACTIVE=1` (self-recursion guard)
    - `TMP` / `TEMP` / `TMPDIR` = `<isolated_per_process_temp_dir>`
    - `SSL_CERT_FILE=<detected_linux_ca_bundle>` (Linux only, checking `NIX_SSL_CERT_FILE` first, ONLY when both `SSL_CERT_FILE` and `SSL_CERT_DIR` are unset).
- Windows spawn flags: pass `CREATE_NO_WINDOW` (`0x0800_0000`) and attach a Windows Job Object via `process-wrap` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).

### Spawn Environment Contract (`agy usage --json`)
- Case-insensitively strip the same ambient vars (plus `HOMEDRIVE`/`HOMEPATH` on Windows), anchor Unix `MISE_CONFIG_DIR`/`MISE_DATA_DIR` to the real `HOME` before overriding `HOME`, set `HOME=<usage_home>`, `USERPROFILE=<usage_home>`, `SSH_CONNECTION`, `AGY_ACP_FORCE_FILE_STORAGE=1`, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, `AGY_ACP_PROXY_ACTIVE=1`, isolated `TMP`/`TEMP`/`TMPDIR`, and Linux `SSL_CERT_FILE` when applicable.

---

## 7. Rust & Cross-Platform Best Practices

- **Toolchain & Edition:** Pin a concrete stable toolchain (e.g., `"1.89.0"` or newer) in `rust-toolchain.toml` and set `edition = "2024"` + `rust-version = "1.89"` in root `Cargo.toml` (enables safe `std::fs::File::try_lock()`).
- **Safety:** Enforce `[workspace.lints.rust] unsafe_code = "forbid"` in root `Cargo.toml`. Implement safe `process-wrap` Windows Job Object / Unix process-session tree termination, Unix-only `rustix` UID/page-size/pgid checks, `sysinfo` cross-platform PID liveness checks, and path handling cleanly using safe crates—avoid FFI everywhere, and protect local IPC/UI using per-boot cryptographic tokens (`0o600` `daemon.json`), `reject_remote_clients(true)`, and per-boot random Windows pipe suffixes rather than unsafe Win32 DACL FFI.
- **Recommended Dependencies:**
  - Async & IPC: `tokio`, `tokio-util`, `async-trait` (for `dyn ControlPlane` / `dyn AccountRouter` objects)
  - Process, OS & Filesystem: `process-wrap` (`default-features = false, features = ["tokio1"]` cross-platform; gate `process-group` + `process-session` under `[target.'cfg(unix)'.dependencies]` and `creation-flags` + `job-object` under `[target.'cfg(windows)'.dependencies]`), `rustix` (`features = ["process", "param"]`, gated under `[target.'cfg(unix)'.dependencies]`), `sysinfo` (`0.38`, `MIT`, MSRV 1.88 compatible with `rust-version = "1.89"`, cross-platform `upstream_pid` liveness checks), `dunce`, `junction` (gated under `[target.'cfg(windows)'.dependencies]`), `etcetera` (`0.11`, `MIT OR Apache-2.0`, MSRV 1.87 compatible with `rust-version = "1.89"`, using OS-specific `Windows::cache_dir()` for `%LOCALAPPDATA%`, `Apple::data_dir()`, and `Xdg::data_dir()`; avoids `directories` / `MPL-2.0` `option-ext`)
  - HTTP / Web UI: `axum`, `tower-http`, `rust-embed`
  - Storage: `rusqlite` (`bundled` feature — zero external SQLite dependency across musl/macOS/Windows)
  - Serialization & CLI: `serde`, `serde_json`, `clap` (derive)
  - Logging & Errors: `tracing`, `tracing-subscriber` (strictly `stderr` or file appender), `thiserror`, `anyhow`
  - Time, Crypto & IDs: `chrono` (or `time`), `uuid`, `getrandom`, `sha2` / `hex`, `url`
- **Release Profile:** Configure `[profile.release]` (`strip = true`, `lto = "thin"`, `codegen-units = 1`).
- **Code Quality:**
  - No `.unwrap()` or `.expect()` in non-test production code; propagate typed errors cleanly.
  - Keep functions single-purpose with shallow nesting; extract shared helpers rather than duplicating platform or protocol branches.
  - Write concise doc comments on all public structs, traits, and functions, explaining non-obvious "why" details (PyInstaller unpacks, Windows junctions, SQLite single-writer locks, `AntigravityTurnOutcome` behavior).
- **Supply Chain:** Maintain `deny.toml` (`cargo-deny`) allowing verified permissive transitive SPDX licenses (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`) while keeping `agy-acp-proxy` dual-licensed `MIT OR Apache-2.0`, banning **`openssl-sys`** (so static Linux `musl` cross-builds never break), and running `cargo audit` in CI.

---

## 8. Testing & Verification Gates

Every change in this workspace must pass all three checks cleanly before it is considered done (and any Web UI/UX change must also pass the Web UX Visual Evaluation gate below):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Testing Requirements
- **Unit tests** in every crate (`core`, `acp-protocol`, `storage`, `agy-runtime`, `ipc`, `quota`, `router`, `web-ui`, `proxy-session`, `daemon`).
- **Cross-crate `mock-agy` test resolution:** Because Cargo only sets `CARGO_BIN_EXE_mock-agy` inside `crates/mock-agy` (and only compiles `[[bin]]` targets during `cargo test --workspace` when the crate has an integration test under `crates/mock-agy/tests/*.rs`), `crates/mock-agy` MUST include a smoke integration test under `crates/mock-agy/tests/`, AND external crate test helpers MUST use a `OnceLock`-guarded `cargo build --bin mock-agy` fallback (`CARGO_TARGET_DIR`-aware) alongside checking `target/<profile>/mock-agy{EXE_SUFFIX}` relative to `std::env::current_exe()` so both `cargo test --workspace` and single-crate `cargo test -p <crate>` runs work seamlessly.
- **Deterministic integration & E2E tests** powered by `mock-agy` covering:
  1. `initialize` → `session/new` → `session/prompt` roundtrip (ACP Generation 1 and Generation 2).
  2. Tiered proactive switch when primary account quota is exhausted (`0.0` in either `5h` or `weekly` window, ignoring epoch-0 untouched buckets).
  3. Reactive mid-session failover on **both** `stopReason: "refusal"` and `stopReason: "end_turn"` + `step_type = 17` (`QUOTA_EXHAUSTED`, `429 RESOURCE_EXHAUSTED`), verifying zero leaked errors, old `agy` exits before `session/resume` on next account, and shared session DB receives resumed turn.
  4. Non-quota reactive classifications: `INVALID_THINKING_SIGNATURE` passed through without cooling down or failing over (`threadDisposition: "broken"`); HTTP `404` before `reachedModel` marks `(account, model)` unentitled and fails over vs `404` after `reachedModel` is treated as transient; `-32000`/`SUBSCRIPTION_REQUIRED` retires only that account and fails over; `VALIDATION_REQUIRED` pauses account with verified HTTPS `validation_url`.
  5. Model-exclusive routing + deferred `session/set_config_option` during 24-model probe loops without spawning extra `agy` processes until `session/prompt`.
  6. Quota reset timestamp expiry automatically restoring an account into rotation.
  7. Safe account deletion verifying `shared/conversations/` and `shared/brain/` remain completely intact (junctions unlinked before `remove_dir_all`), and self-recursion guard rejecting `agy-acp-proxy` shims during `agy` binary discovery.
  8. Cross-process session lock & daemon auto-start concurrency lock (`daemon.lock` + atomic `daemon.json`, two simultaneous `agy-acp-proxy acp` launches start only one daemon, anti-stampede failover across 5 concurrent sessions).
  9. `agy-acp-proxy usage --json` pool-aggregated output, `< 1.5.22` fallback, and Web UI security (`Host` DNS rebinding rejection on GET/SSE, `Authorization: Bearer` enforcement on **all** `/api/*` routes including GET/SSE, CSRF/Origin checks, `0o600` token gating).

### Web UX Visual Evaluation (Mandatory for Web UI/UX Work)
- **Always evaluate Web UX with screenshots:** Never evaluate `crates/web-ui` layout, styling, or UX purely from source code or API/DOM checks. Render the UI in a browser and capture screenshots of the affected views and interactive states.
- **Compare before and after on every change:** Whenever making Web UX/UI changes, capture baseline (**before**) screenshots prior to editing and matching (**after**) screenshots under the same viewport and state conditions after editing, then compare them directly.
- **Use computer vision to verify improvement:** Inspect the **before** and **after** screenshots using computer vision / multimodal image inspection to verify that the change is genuinely better (visual hierarchy, alignment, readability, contrast, spacing, responsiveness) and introduces no visual regressions (clipping, overflow, overlap, or broken layout).
- **Report to a human when necessary:** When visual inspection reveals regressions, trade-offs, ambiguity about whether the change is actually better, or when screenshot capture/visual verification cannot be completed, report the findings (with the before/after screenshots when available) to a human for review rather than shipping unverified UX changes.

---

## 9. Git, GitHub Workflows & Subagent Workflow

- **Commit Hygiene:** Use Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, `refactor:`, `test:`). Never commit user credentials or `.db` test artifacts.
- **CI (`.github/workflows/ci.yml`):**
  - Run `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace` on `ubuntu-latest`, `macos-latest`, and `windows-latest`, plus `cargo-deny` / `cargo-audit`.
- **Release (`.github/workflows/release.yml`):**
  - Tag-triggered (`v*`) cross-platform builds for all 8 targets (`x86_64`/`aarch64` Linux `gnu.2.28` + `musl` via pinned `zig` + `cargo-zigbuild`, macOS `aarch64` + `x86_64` via `macos-14`/`macos-15` with `MACOSX_DEPLOYMENT_TARGET=11.0`, Windows `x86_64` + `aarch64` via `windows-11-arm` or `ilammy/msvc-dev-cmd` `amd64_arm64`), producing `.tar.gz`/`.zip` archives, `SHA256SUMS`, and GitHub Release notes.
- **Subagent Execution:** Respect the crate boundaries and non-overlapping ownership rules in §4, and run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` to verify changes.
