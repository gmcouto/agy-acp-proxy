# Architecture — `agy-acp-proxy`

> High-level architectural overview of `agy-acp-proxy` (`T3 Code → agy-acp-proxy → AGY`).
> For detailed engineering invariants and upstream `pingdotgg/t3code` protocol references (tracked in [t3code-reference.md](t3code-reference.md)), see [AGENTS.md](../AGENTS.md). For contributor rules and workspace verification gates, see [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## 1. Dual-Role Single-Binary Topology

A single compiled Rust binary (`agy-acp-proxy`) serves both the stdio ACP frontend and the long-lived local background daemon:

```text
┌───────────────────────────────┐
│   T3 Code / Zed / ACP Client  │  Single registered provider, merged union model catalog
└──────────────┬────────────────┘
               │ stdin/stdout NDJSON JSON-RPC 2.0 (ACP Generation 1 / 2)
               ▼
┌───────────────────────────────┐        Local IPC (UDS / Named Pipe)        ┌─────────────────────────────────┐
│     agy-acp-proxy acp         │◄──────────────────────────────────────────►│      agy-acp-proxy daemon       │
│  • 1:1 UUID v4 Session Map    │  session_lock, account_lease,              │  • Sole SQLite Writer (bundled) │
│  • Deferred Model Switch      │  atomic failover_lease, report exhaustion, │  • Tiered Quota Pool (conc 1–2) │
│  • Full State & Replay Supp.  │  union catalog, EvictAccountLease          │  • Account Home & Link Manager  │
│  • Stop→Flush→Resume Handoff  │                                            │  • Embedded Web UI (127.0.0.1)  │
└──────────────┬────────────────┘                                            └─────────────────────────────────┘
               │ lazy on-demand spawn (isolated GEMINI_HOME + SSH_CONNECTION + isolated TMP/TEMP/TMPDIR)
               ▼
┌──────────────────────────────────────────────────────────┐
│ Unmodified `agy acp --gemini-dir <acct_home>`            │
│   ├── Private: antigravity-oauth-token, settings, cache, │
│   │            log, crashes, mcp, usage-home             │
│   ├── Linked to canonical_shared_root (symlink/junction):│
│   │     conversations/, brain/, annotations/, implicit/  │
│   └── Linked to ~/.gemini/ (symlink/junction/copy):      │
│         config/skills, antigravity-cli/skills, rules, MCP│
└──────────────────────────────────────────────────────────┘
```

### Roles
- **`agy-acp-proxy daemon`** — Long-lived local service and **sole SQLite writer**:
  - Owns the SQLite database (accounts, priority order, model entitlements, cached quotas/reset timestamps, sessions, failover audit events, settings).
  - Coordinates all background `agy` invocations through a shared `BackgroundAgySemaphore` (tiered quota probes, model catalog discovery, cached `InitializeResponse` probing).
  - Holds connection-scoped in-memory `session_locks` and `account_leases` (released automatically on IPC disconnect/crash), executes atomic `failover_lease` allocation, and pushes duplex `EvictAccountLease` drain notifications to active `acp` processes.
  - Manages account homes, symlink/junction repair, Drop-In sentinel sync, `--login` OAuth flows, and the embedded HTTP/SSE Web UI (`127.0.0.1`).
- **`agy-acp-proxy acp`** — Stdio NDJSON JSON-RPC 2.0 server spawned per probe/session by T3 Code or any ACP client:
  - Auto-starts the daemon detached (`Stdio::null()` so `stdout` stays strictly pure NDJSON).
  - Supervises its own upstream `agy acp` children lazily on demand (never pre-spawning `N` processes for `N` accounts), isolates one upstream handle per concurrent virtual session, and idle-evicts unused children.
- **`agy-acp-proxy usage --json`** — Anchors `<data_dir>` independently of `$HOME`/`$USERPROFILE` (via `.agy-acp-proxy-data-dir` sidecar beside the shim and `$HOME`-independent runtime dir), avoids spawning a phantom daemon inside `usage-home`, factors active reactive cooldowns immediately, and emits pool-aggregated capacity in `agy usage --json` format.
- **`agy-acp-proxy install-shim`** — Installs a real binary shim named `agy` (Unix) / `agy.exe` (Windows) in `<data_dir>/bin/` (never `.cmd`/`.bat`) with a `.agy-acp-proxy-data-dir` sidecar so T3 Code's `isAntigravityCli` filename gate passes while self-recursion guards prevent the proxy from ever spawning itself.

---

## 2. Per-Account Isolation, Shared Store & T3 Drop-In Bridges

1. **Unmodified `agy` & Zero Token Touching:** All inference, login (`agy acp --login`), and usage probing (`agy usage --json`) run inside the official unmodified `agy` binary. OAuth token files are treated as opaque files owned by `agy`.
2. **Isolated Homes & Scrubbed Environment:** Each managed account lives under `<data_dir>/accounts/<short_id>/` (outside `~/.gemini/` and `<t3_state>/providers/antigravity/` so T3's usage scanner never double-counts proxy sessions). Every upstream spawn passes `--gemini-dir <account_home> --app-data-dir antigravity-acp`, sets `GEMINI_HOME`, `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 0`, `AGY_ACP_FORCE_FILE_STORAGE=1`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, `PYTHONUNBUFFERED=1`, `ELECTRON_RUN_AS_NODE=1`, and case-insensitively scrubs ambient Google/Gemini env vars.
3. **Per-Process Isolated Temp Dirs:** Because `agy` is a PyInstaller bundle unpacking ~140 MB–1 GB into `TEMP`, every `agy` spawn receives a dedicated `<data_dir>/tmp/<pid>-<uuid>/` via `TMP`/`TEMP`/`TMPDIR`, retired via rename-aside + async delete with Windows handle-release retry backoff after exit.
4. **Cross-Platform Shared Session Linking & Safe Deletion:**
   - `conversations/`, `brain/`, `annotations/`, and `implicit/` link to a static `canonical_shared_root` (`<data_dir>/shared/` by default, or `<t3_profile>/antigravity-acp` in Drop-In mode) via POSIX symlinks on Unix and non-elevated **NTFS directory junctions** on Windows.
   - User `~/.gemini/` skills link via symlinks/junctions; config files (`config/skills.json`, `config/mcp_config.json`, `AGENTS.md`, `GEMINI.md`) use symlinks on Unix and `.t3-rule-copies.json` hash-tracked copies on Windows.
   - Account deletion unlinks both symlinks and Windows NTFS junctions (`junction::exists` + `junction::delete`) before `remove_dir_all` so the canonical shared store is never touched.
5. **T3 Drop-In Compatibility Bridges:**
   - Pointing `canonical_shared_root` at `<t3_profile_dir>/antigravity-acp` satisfies `antigravityManagedPath()` non-symlink checks for `conversations/<sessionId>.db` and `brain/<childId>/...`.
   - Maintaining a non-secret sentinel (`proxy-pool-managed\n`, `0o600`) at `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token` when authenticated pool count transitions `0 <-> >= 1` (never overwriting a real user token) satisfies T3's `Usage → Limits` gate.
   - Mirroring `antigravity-acp/mcp/<name>` mtimes into `<t3_profile>/antigravity-acp/mcp/<name>` after upstream updates prevents T3's 5s `waitForAntigravityProfileMcpServers` stall.

---

## 3. Hybrid Quota Engine & Account Routing

### Proactive Polling (`agy >= 1.5.22`)
- Copies the account's opaque token atomically (`0o600`) into a private `usage-home` with an RAII cleanup guard and runs `agy usage --json` through a bounded worker pool (default concurrency `1` on Windows, `2` on Unix).
- **Tiered, demand-driven scheduling:** Top-priority + actively leased accounts refresh every 5–10 min only while an ACP session or Web UI SSE client is active (backing off when idle); cooled-down accounts are not polled until `reset_at` elapses; deep-bench accounts probe lazily.
- Normalizes untouched epoch-0 (`1970-01-01T00:00:00Z`) buckets to `resets_at: None` and computes multi-window exhaustion via `min(remaining_fraction)` across windows (`5h`, `weekly`) and `max(resets_at)` across depleted windows.
- Falls back cleanly on `agy < 1.5.22` to reactive-only tracking.

### Reactive Detection (All `agy` Versions — Ground Truth)
- Snapshots `max(idx)` in `<shared>/conversations/<sessionId>.db` before every `session/prompt` and inspects the final step (`ORDER BY idx DESC LIMIT 1`, bounded 16 KiB `substr`) on **both** `end_turn` and `refusal`:
  - `QUOTA_EXHAUSTED` / `429 RESOURCE_EXHAUSTED` → cool down `(account_id, group_key)` until `reset_at` and fail over.
  - `VALIDATION_REQUIRED` (`403` + `https` Google `validation_url`) → pause account (`ValidationRequired`) and fail over.
  - `404` before `step_type = 15` (`reachedModel == false`) → mark `(account_id, model_id)` unentitled and fail over; `404` after `reachedModel == true` → transient error without account cooldown.
  - `INVALID_THINKING_SIGNATURE` → **never** cool down or fail over; pass through so T3 marks the thread broken and starts a fresh native session.
  - Upstream `-32000` / `-32603 "No browser is available here"` / `SUBSCRIPTION_REQUIRED` → transition only that account and fail over.

### Routing Priority
1. Filter to `enabled && Authenticated`, excluding accounts cooled down globally (`*`), on the model's quota group (`gemini*` → `Gemini Models`; `claude*`/`gpt*`/`o1*`/`o3*`/`o4*` → `Claude and GPT models`, plus user overrides), or on `model:<requested>`. Non-prompt operations (`session/new`, `session/list`, `refresh_models`) fall back to the soonest-to-reset account if all accounts are in quota cooldown.
2. Filter by cached model entitlement (falling back to unknown accounts when none match yet).
3. Rank by: healthy sticky account (above `proactive_switch_threshold`) → soft burst concurrency cap (`active_leases < max_concurrent_sessions_per_account`) → `priority_rank` ascending → higher remaining fraction → fewer active leases → least-recently-failed.

---

## 4. Seamless Mid-Session Failover & ACP Compatibility

- **1:1 Native UUID v4 `sessionId`:** `virtual_session_id` equals the native `agy` UUID v4 `sessionId` verbatim so T3 session DB, text generation, and subagent inspection work transparently.
- **ACP Generation 1 & 2:** Detects generation via `"info" in InitializeResponse` (not `protocolVersion`), supporting both synchronous `PromptResponse` (v1) and async `state_update` idle completion (v2), preserving unknown fields (`#[serde(flatten)]`) and remapping JSON-RPC IDs safely within `i32` bounds.
- **Deferred Model Switching:** Answers `session/set_config_option("model", X)` / `session/set_model` immediately from the daemon's cached union model + `thought_level` catalog, buffering pending changes until `session/prompt` so T3's 24-model discovery probes never time out.
- **Single-Writer SQLite Handoff (`stop → flush → resume`):**
  1. Gracefully close Account A's upstream `agy` (`stdin` close + `SIGTERM` on Unix, bounded WAL-checkpoint grace) → force-kill process tree (`TerminateJobObject` / `killpg(SIGKILL)`) → await full exit and process-group/SQLite lock release.
  2. Atomically acquire Account B via daemon `failover_lease`.
  3. Replay cached `InitializeRequest`, `cwd`, in-memory `mcpServers`, `additionalDirectories`, `extraRoots`, `_meta`, `mode`, `model`, and `thought_level` onto Account B and issue `session/resume` with the same `sessionId`.
  4. Suppress historical replayed `session/update` notifications only during proxy-internal failover (preserving replay on client-initiated `session/load`) and normalize `config_option_update` so Account B's partial catalog never overwrites the union picker.

---

## 5. Local IPC & Web UI Security Model

- **Local IPC:** Scoped by `<data_dir_hash>` (12-hex SHA-256 of canonical `<data_dir>`) in a `$HOME`-independent runtime directory (`$XDG_RUNTIME_DIR/agy-acp-proxy/<hash>/` or `/tmp/...` `< 100` bytes on Unix with `0o700`/`0o600`; `<data_dir>\run\` on Windows). Uses separate `daemon.lock`, `daemon.spawn.lock`, atomic `0o600` `daemon.json`, and on Windows a per-boot random Named Pipe suffix (`\\.\pipe\agy-acp-proxy-<user_hash>-<data_dir_hash>-<boot_nonce>`) with `reject_remote_clients(true)` plus a per-boot cryptographic auth token.
- **Embedded Web UI (`127.0.0.1` only):** Enforces dynamic `Host` allowlist (`127.0.0.1:<port>`, `localhost:<port>`) on all routes (DNS rebinding protection), constant-time `Authorization: Bearer <token>` on every `/api/*` route (including `GET` and `fetch()`-based SSE; static shell `/` & `/assets/*` render the token gate), plus `Origin`, `Sec-Fetch-Site`, `Content-Type: application/json`, and `X-Agy-Proxy-Csrf` on mutations, alongside strict `CSP`, `nosniff`, `no-referrer`, and `no-store` headers.
