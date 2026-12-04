# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

---

## Reporting a Vulnerability

Please **do not** report suspected security vulnerabilities in public GitHub issues, discussions, or pull requests.

Report vulnerabilities privately through GitHub Security Advisories:

- **Private Vulnerability Reporting:** <https://github.com/gmcouto/agy-acp-proxy/security/advisories/new>

When submitting a report, please include:

- Affected `agy-acp-proxy` version (`agy-acp-proxy --version`), OS, and CPU architecture.
- Component or surface involved (`acp`, `daemon`, `ipc`, `web-ui`, `agy-runtime`, `cli`).
- Clear reproduction steps or a minimal proof of concept.
- Assessment of impact (e.g., local privilege boundary, DNS rebinding, CSRF, credential exposure).

We will acknowledge receipt promptly, investigate, and coordinate disclosure once a fix is ready.

---

## Security Architecture & Guarantees

### 1. Memory & Toolchain Safety

- **Zero `unsafe` Rust:** `[workspace.lints.rust] unsafe_code = "forbid"` is enforced across every workspace crate in [Cargo.toml](Cargo.toml).
- **No process-global environment mutation:** `std::env::set_var` and `std::env::remove_var` are never called; child process environments are constructed in explicit maps and scrubbed case-insensitively before spawning `agy`.
- **Supply-chain controls:** [deny.toml](deny.toml) restricts transitive dependency licenses and bans `openssl-sys`, while CI runs `cargo deny check licenses bans` and `cargo audit`.

### 2. Unmodified `agy` & Zero OAuth Token Exposure

- `agy-acp-proxy` spawns the official, unmodified `agy` binary for all inference, `agy acp --login`, and `agy usage --json`.
- The proxy **never** reads, parses, decrypts, refreshes, stores, or transmits `antigravity-oauth-token`, `acp_token.json`, or raw Google API bearer credentials.
- For proactive `agy usage --json` checks, the opaque token file is atomically staged (temp + rename, `0o600` on Unix) into a private per-account `usage-home` directory and removed via the RAII `UsageTokenGuard` `Drop` (as well as explicit `cleanup()`), with additional `usage-home` token sweeps on missing-token `probe_account_usage`, `refresh-auth`, account `delete` (which removes the isolated account home after cancelling in-flight probes), and `doctor --fix` / `repair_links` (skipping active in-flight probes in the online daemon).
- In T3 Code Drop-In mode (`t3_profile_dir` kept separate from `canonical_shared_root` and account homes), `daemon` and `install-shim` manage only the non-secret sentinel marker `proxy-pool-managed\n` (`0o600` on Unix) at `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token`, and never overwrite or delete a pre-existing user OAuth token or symlink.
- Per-boot access tokens, `#token=` URL fragments, OAuth authorization URLs, authorization codes, and callback URLs are never logged and are redacted in `Debug` implementations (`SecurityConfig`, `WebUiConfig`, `LoginFlowState`, `DaemonDiscoveryInfo`) and `daemon status` output.

### 3. Embedded Web UI & HTTP/SSE Hardening (`crates/web-ui`)

- **Loopback-only binding by default (opt-in Tailscale / `0.0.0.0`):** The embedded Axum server binds strictly to `127.0.0.1:<port>` by default. Operators may explicitly opt in to remote access via `--tailscale` / `--host tailscale` (binds the detected Tailscale/Tailnet IPv4 plus `127.0.0.1`), `--host auto` (Tailscale if detected, else loopback), `--host 0.0.0.0` (all interfaces), or `--host <IP>` (or persistent `config set web-ui-host <value>`).
- **Dynamic `Host` allowlist (DNS rebinding protection):** Every HTTP route (`/`, `/assets/*`, `/api/*`, `/api/events`) requires a single valid `Host` header (and matching URI authority, if present) on the exact bound listener port. In loopback, Tailscale, and explicit-IP modes, `Host` and `Origin` are restricted to the strict allowlist (loopback + bound IP + detected Tailscale MagicDNS names). In explicit `0.0.0.0` / `::` wildcard mode, `Host` must match `<valid-host>:<bound_port>` and mutating `Origin` headers must match `http://<Host>` exactly.
- **Constant-time Bearer authentication on all `/api/*` routes:** Every `/api/*` endpoint (`GET`, `GET /api/events` SSE, and all mutating endpoints) requires `Authorization: Bearer <token>`, constant-time compared (`subtle::ConstantTimeEq`) against the per-boot 256-bit (32-byte) cryptographic random token from `daemon.json`. Query-string `?token=` parameters are never accepted.
- **Unauthenticated static shell & fragment scrubbing:** Only static shell routes (`/`, `/assets/*`) load without Bearer auth so the Access Token entry gate can render. When opened via `agy-acp-proxy ui` (`http://127.0.0.1:<port>/#token=<token>`), the frontend saves the token in `sessionStorage`, strips `#token=` from browser history via `window.history.replaceState`, and consumes `/api/events` SSE via `fetch()` + `ReadableStream` with Bearer headers.
- **CSRF & payload validation on mutating `/api/*` routes:**
  - `Origin` (when present) must use `http://` and match the request's validated `Host` header (and active `Host` allowlist in loopback/Tailscale/explicit-IP modes).
  - `Sec-Fetch-Site` (when present) permits only `same-origin` or `none` (blocking `cross-site` and `same-site`; absent is permitted for non-browser CLI/API clients).
  - `X-Agy-Proxy-Csrf` is required and constant-time verified against the per-boot token or `HMAC-SHA256(auth_token, "agy-acp-proxy-csrf")`.
  - `Content-Type: application/json` is required whenever a mutation carries a non-empty body (capped at `2 MiB`).
- **Response headers & path safety:**
  - `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store` on all `/api/*` responses
  - Rejects backslashes, NUL bytes, `..` traversal segments, and encoded slashes (`%2f`, `%5c`) on request/asset paths.

### 4. Flow-Scoped OAuth & Strict Google URL Validation (`crates/core`, `crates/agy-runtime`, `crates/web-ui`)

- **Flow-scoped `authorization_url`:** OAuth `authorization_url` values are returned exclusively on flow-scoped login endpoints (`POST /api/accounts/login/start`, `GET /api/accounts/login/:flow_id`, `POST /api/accounts/:id/refresh-auth`) and are never broadcast over the global `/api/events` SSE stream.
- **Google OAuth URL validation:** Authorization URLs emitted by `agy acp --login` must strictly parse as `https://accounts.google.com/o/oauth2/auth` (or `/o/oauth2/v2/auth`) with zero userinfo/port/fragment/whitespace/control characters, unique `response_type=code`, unique non-empty `state`, and allowed `redirect_uri` (`https://antigravity.google/oauth-callback` or `http://127.0.0.1:<1024..=65535>/`).
- **OAuth code/callback validation:** User submissions accept only the allowed raw code charset (`[A-Za-z0-9_./~-]`, up to 2,048 bytes, no whitespace/control chars) or a matching callback URL with unique `code` and `state` matching the active login flow.
- **Account verification URL validation:** `403 VALIDATION_REQUIRED` `validation_url` strings are strictly validated (`https://accounts.google.com/signin/continue?...` or `/v3/signin/continue?...`, no userinfo, port, fragment, backslash, whitespace, or control chars) before persistence or display.

### 5. Local IPC, Filesystem Isolation & Fork-Bomb Prevention (`crates/ipc`, `crates/agy-runtime`, `crates/cli`)

- **`<data_dir_hash>`-scoped `$HOME`-independent IPC:** Runtime locks (`daemon.lock`, `daemon.spawn.lock`), atomic `daemon.json`, and sockets are scoped by the 12-hex SHA-256 prefix of the canonical `<data_dir>`:
  - **Unix:** Stored under `$XDG_RUNTIME_DIR/agy-acp-proxy/<data_dir_hash>/` (or `/tmp/agy-acp-proxy-<uid>/<data_dir_hash>/` / `/tmp/agy-p-<uid>/<data_dir_hash>/` to stay below the 100-byte `sun_path` safety margin) with `0o700` directories, `0o600` `daemon.json` and `daemon.sock`, and `rustix::process::getuid()` ownership verification.
  - **Windows:** Stored under `<data_dir>\run\` (`%LOCALAPPDATA%\agy-acp-proxy\run\` by default, user-ACL protected), paired with per-boot random Named Pipes (`\\.\pipe\agy-acp-proxy-<user_hash>-<data_dir_hash>-<boot_nonce>`) created with `reject_remote_clients(true)` and `first_pipe_instance(true)` plus per-boot IPC `Hello` token verification. `agy-acp-proxy doctor` warns if `AGY_ACP_PROXY_DATA_DIR` points to shared/public directories or world/group-readable permissions.
- **Per-account permissions & safe removal:** Unix account directories are provisioned with `0o700` and `settings.json` with `0o600`. Account removal safely unlinks POSIX symlinks and Windows NTFS junctions prior to `remove_dir_all` so shared conversation stores are never touched.
- **Self-recursion guard:** `agy-acp-proxy` sets `AGY_ACP_PROXY_ACTIVE=1` on upstream `agy` spawns, exits immediately if `AGY_ACP_PROXY_ACTIVE=1` is already set, skips `<data_dir>/bin` during `PATH` scanning, and rejects upstream candidates whose canonical path, file identity, or `--version` output matches `agy-acp-proxy`.

---

## Threat Model Scope & Operator Responsibilities

- `agy-acp-proxy` is designed for **single-user local workstations** (and SSH-tunneled or Tailscale-connected remote sessions). Do not share `AGY_ACP_PROXY_DATA_DIR` across untrusted multi-user accounts. When opting into `--host 0.0.0.0` (or a LAN IP), note that HTTP traffic and Bearer tokens travel over cleartext HTTP on that network (prefer `--tailscale` for WireGuard-encrypted remote access, or `ssh -L` port forwarding) and any valid `Host:<bound_port>` can load the unauthenticated static shell (`/`, `/assets/*`) while `/api/*` remains Bearer-authenticated.
- Ensure your use of multiple Google accounts and Antigravity subscriptions complies with Google's Antigravity Terms of Service and applicable subscription terms.
