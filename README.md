<img src="assets/icon.svg" width="64" height="64" alt="">

# agy-acp-proxy

An open-source, cross-platform **Rust Agent Client Protocol (ACP) proxy** that lets **T3 Code** (and any generic ACP harness) register a **single provider** while transparently rotating and multiplexing across **dozens of Google Antigravity (`agy`) accounts** in the backend.

> **Designed strictly for a single user expanding their own subscription capacity.** The account pool is meant to hold *your* subscriptions — one person running the subscriptions they own from their own machine, side by side. It is **not** a tool for sharing, reselling, or splitting entitlements across multiple users, which Google's Antigravity Terms of Service (Section 6) explicitly prohibit. Every request runs inside the **official, unmodified `agy` binary**, and `agy-acp-proxy` never reads, inspects, parses, or transmits your Antigravity OAuth tokens — login, inference, and usage probing all happen inside `agy` itself.

---

## Install

### Prerequisite

- **Official Antigravity CLI (`agy`):** version **1.5.1 or newer** (`1.5.22+` recommended for proactive `agy usage --json` quota polling).

### Quick Install (Recommended)

The installer downloads the latest prebuilt binary from GitHub Releases for your OS and CPU architecture, verifies its `SHA256SUMS` checksum, installs it into a per-user `bin` directory, adds that directory to your `PATH`, and **automatically registers the `Antigravity Proxy` provider in T3 Code** when T3 Code is detected.

**macOS & Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/gmcouto/agy-acp-proxy/master/scripts/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/gmcouto/agy-acp-proxy/master/scripts/install.ps1 | iex
```

<details>
<summary>Installer options (pin version, custom install directory, skip PATH or T3 setup)</summary>

Both installers support environment variables (and CLI flags when run locally):

| Option | Environment Variable | CLI Flag | Default |
| ------ | -------------------- | -------- | ------- |
| Pin a specific release tag | `AGY_ACP_PROXY_VERSION=v0.1.0` | `--version` / `-Version` | Latest release |
| Custom install directory | `AGY_ACP_PROXY_INSTALL_DIR=<dir>` | `--install-dir` / `-InstallDir` | `~/.local/bin` (Unix) / `%LOCALAPPDATA%\Programs\agy-acp-proxy\bin` (Windows) |
| Skip modifying `PATH` | `AGY_ACP_PROXY_NO_MODIFY_PATH=1` | `--no-modify-path` / `-NoModifyPath` | `0` (modifies `PATH`) |
| Skip automatic T3 Code registration | `AGY_ACP_PROXY_NO_T3_SETUP=1` | `--no-t3-setup` / `-NoT3Setup` | `0` (registers T3 provider if T3 is detected) |

Examples:

```bash
# macOS / Linux
AGY_ACP_PROXY_VERSION=v0.1.0 curl -fsSL https://raw.githubusercontent.com/gmcouto/agy-acp-proxy/master/scripts/install.sh | sh
```

```powershell
# Windows (PowerShell)
$env:AGY_ACP_PROXY_VERSION = "v0.1.0"; irm https://raw.githubusercontent.com/gmcouto/agy-acp-proxy/master/scripts/install.ps1 | iex
```

</details>

Prefer manual download or compiling yourself? See [Supported Platforms & Build from Source](#supported-platforms--build-from-source) below.

---

## Setup

### 1. Start the Web UI & Add Your Google Accounts

```bash
# Start the local daemon and open the embedded Web UI (default: http://127.0.0.1:4242)
agy-acp-proxy ui
```

In the Web UI:
1. Click **+ Add Account**, enter a clear label and optional email hint/notes/tier (e.g., `work-ultra`, `personal-pro`), and click **Start Google Sign-In**.
2. Open the generated Google OAuth URL **in an incognito/private window or a dedicated browser profile** for each subscription so Google doesn't auto-sign into the same account twice, then paste the authorization code (or redirect URL) back.
3. Repeat for as many subscriptions as you want in your pool and set your preferred priority order.

*(Tip: On headless/SSH machines, run `agy-acp-proxy accounts add` directly over SSH, forward the port with `ssh -L 4242:127.0.0.1:4242 <host>`, or bind the Web UI to your Tailscale network / all interfaces with `agy-acp-proxy ui --no-open --print-url --tailscale` or `agy-acp-proxy ui --no-open --print-url --host 0.0.0.0`.)*

### 2. Open T3 Code

If you used the Quick Installer while T3 Code was already installed, **Antigravity Proxy** is already registered in your T3 Code `settings.json` (and hot-reloaded automatically—no restart required). Simply open T3 Code and select **Antigravity Proxy**!

![T3 Code Antigravity provider configured with agy-acp-proxy shim](docs/t3.png)

If you built from source, skipped auto-setup (`--no-t3-setup`), or installed T3 Code later, run one command to create the shim, align the T3 profile directory, and register the provider automatically:

```bash
agy-acp-proxy install-shim --register-t3
```

*(This creates a dedicated shim binary at `<data_dir>/bin/agy` on macOS/Linux or `%LOCALAPPDATA%\agy-acp-proxy\bin\agy.exe` on Windows—kept outside `PATH` so it never shadows the real `agy` CLI—aligns `t3-profile` and `shared-dir` (`canonical_shared_root`) with your T3 Antigravity profile, and atomically writes the `antigravity-proxy` instance to `<t3_state>/settings.json`.)*

<details>
<summary>Manual T3 Code configuration & Generic Local ACP (Option A vs Option B)</summary>

#### Option A: Manual Antigravity Drop-In Mode (Full T3 Code UX)

1. Install the shim and align your T3 profile without editing `settings.json`:
   ```bash
   agy-acp-proxy install-shim --t3-profile auto
   ```
2. In T3 Code, open **Settings → Providers → Antigravity** (or add a new Antigravity provider instance).
3. Ensure **Sign-in method** is set to **Google account**.
4. Set **Binary path** to the shim path printed above (for example, `%LOCALAPPDATA%\agy-acp-proxy\bin\agy.exe` on Windows or `<data_dir>/bin/agy` on macOS/Linux).
5. If your pool already has authenticated accounts, T3 detects readiness immediately (via the non-secret `proxy-pool-managed\n` sentinel at `<t3_profile>/antigravity-acp/antigravity-oauth-token`), and **Sign in** inside T3 can also onboard a new pool account via `--login`.

#### Option B: Generic Local ACP Command (or Zed / Any ACP Harness)

1. In T3 Code, open **Settings → Providers → Add provider → Show more → Local ACP command**.
2. Set **Command** to `<data_dir>/bin/agy[.exe]` (so T3 enables Antigravity-aware ACP flags) and **Arguments** to `acp`.
3. For other ACP-compatible clients (e.g., Zed), configure `agy-acp-proxy acp` directly.

| Capability | Option A: Antigravity Drop-In (`Binary path`) | Option B: Generic Local ACP Command |
| ---------- | --------------------------------------------- | ----------------------------------- |
| **Setup in T3 Code** | Automatic via `--register-t3` (or **Settings → Providers → Antigravity → Binary path** → `<data_dir>/bin/agy[.exe]`) | **Settings → Providers → Add provider → Show more → Local ACP command** → Command `<data_dir>/bin/agy[.exe]`, Args `acp` |
| **Single-provider multi-account rotation & failover** | Yes | Yes |
| **Union model catalog & per-model `thought_level`** | Yes | Yes |
| **Pool-aggregated `Usage → Limits` panel** | Yes (`usage --json`) | No (use proxy Web UI) |
| **Native `ask_question`, `update_steps` plans, subagent inspector, `client_view_file` repair, prompt steering** | Yes (`AntigravityAdapterV2`) | Partial (`wakeOnDetachedRequest`, `deferMcpTools`, post-settle continuations when shim is named `agy[.exe]`) |
| **Shared store constraint** | Requires `shared-dir` (`canonical_shared_root`) pointed at `<t3_profile>/antigravity-acp` (real non-symlink dirs) | Zero coupling to T3 profile directories |

</details>

### 3. Verify Your Setup

```bash
agy-acp-proxy doctor
agy-acp-proxy usage
```

---

## Why `agy-acp-proxy`?

- **Single registration, endless pool:** Register `agy-acp-proxy` once in T3 Code. The client sees one provider, one merged model list, and one continuous conversation thread while the proxy routes across your entire pool of personal Google Antigravity accounts (`#1 → #2 → ... → #N`). *(v1 targets `oauth-personal` Google subscriptions via `agy acp --login`.)*
- **Single-user by design:** The pool exists to expand **one person's** subscription capacity — your own subscriptions, your own machine, your own quota. Failover switches to another of *your* accounts only when the current one is depleted; no entitlement is ever shared, resold, or exposed to another user. This stays on the permitted side of Antigravity ToS Section 6, which prohibits pooling entitlements *across multiple users* — not one user using the subscriptions they own.
- **Seamless mid-session switching:** When an account exhausts its quota—or when you pick a model entitled only on another account—the proxy cleanly stops the current `agy` process, waits for SQLite to flush, and resumes the exact same native UUID v4 `sessionId` on the next eligible account via the shared session store.
- **Official unmodified `agy` underneath:** `agy-acp-proxy` spawns the official `agy` binary directly (`agy acp`, `agy acp --login`, `agy usage --json`) and never reads, parses, extracts, or replays Google OAuth tokens outside `agy`.
- **Zero OAuth key touching or inspection:** Your Antigravity OAuth keys remain opaque artifacts owned entirely by `agy`. The proxy only ever points `agy` at the right isolated per-account home (and, for `usage` probes, atomically copies the token file into a private scratch home with restrictive permissions, used solely by `agy` itself, then deletes it). No component of this project reads token contents, decodes claims, refreshes tokens, or sends them anywhere — model traffic never leaves the official runtime.
- **Built for dozens of accounts:** Upstream `agy acp` processes are spawned **lazily on demand** (never pre-spawning `N` heavyweight processes at startup), and proactive quota polling uses a **tiered, demand-driven bounded worker pool** so idle accounts consume near-zero RAM, CPU, and disk I/O.

---

## Features

- **Internal Account & Priority Store (SQLite):** Stores registered accounts (labels, optional email hints, notes, plan tiers), user-defined priority order, account status, discovered per-account model catalogs, and failover audit history.
- **Hybrid Quota Cache (Proactive + Reactive):**
  - **Proactive (`agy >= 1.5.22`):** Runs `agy usage --json` in a private per-account `usage-home` through a tiered, demand-driven worker pool (prioritizing active/top-priority accounts and recently expired cooldowns; pausing cooled-down accounts until `reset_at`), caching remaining quota fractions and exact reset timestamps per group (e.g., `Gemini Models`, `Claude and GPT models`) and window (`5h`, `weekly`).
  - **Reactive (all `agy` versions, including `< 1.5.22`):** Watches both `PromptResponse.stopReason === "refusal"` and new `step_type = 17` error rows in `<shared>/conversations/<sessionId>.db` (since Antigravity also surfaces `429 RESOURCE_EXHAUSTED`, `QUOTA_EXHAUSTED`, `VALIDATION_REQUIRED`, and `404` on `end_turn`) to trigger instant cooldowns, unentitled-model marking, and transparent failover.
- **Per-Account Isolated Homes with Shared Session State:**
  - Forces file-backed per-account OAuth storage (`--gemini-dir`, `GEMINI_HOME`, `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 0`, `AGY_ACP_FORCE_FILE_STORAGE=1`, case-insensitive ambient Google/Gemini env scrubbing) so dozens of accounts coexist on Windows, macOS, and Linux without colliding in the OS keyring.
  - Links `conversations/`, `brain/`, `annotations/`, and `implicit/` into a single canonical shared directory using POSIX symlinks on Unix and non-elevated **NTFS directory junctions** on Windows.
  - Links user customizations (`config/skills/`, `antigravity-cli/skills/`, `config/skills.json`, `config/mcp_config.json`, `AGENTS.md`, `GEMINI.md`) from your `~/.gemini/` directory into each managed account home (using `.t3-rule-copies.json` manifest-tracked copies on Windows).
- **Model-Aware Routing & Union Catalog:** Aggregates models and per-model `thought_level` options across all enabled authenticated accounts, deferring cross-account switching until `session/prompt` so T3's model discovery probes stay fast and selecting an exclusive model automatically routes to an entitled account.
- **Pool-Aggregated Limits & T3 Drop-In Support:** `agy-acp-proxy usage --json` emits pool-aggregated capacity per quota group and window in `agy usage --json` format (factoring in active reactive cooldowns immediately and running a bounded cold-cache probe when needed) so T3 Code's **Usage → Limits** panel reflects your combined pool.
- **Scalable Embedded Web UI:** Local web dashboard (`127.0.0.1:4242` default) designed for managing dozens of accounts: pool summary bar, search & status filters, drag/rank priority ordering, per-account & per-group quota bars with reset countdowns, Google OAuth `--login` onboarding, credential refresh (`refresh-auth`), cooldown/verification recovery, live session/failover SSE stream, and safe account deletion.

---

## Architecture & How It Works

```text
T3 Code / Generic ACP Client (sees 1 provider, 1 merged model catalog, 1 session history)
   │  stdio NDJSON JSON-RPC 2.0 (ACP v1 / v2)
   ▼
agy-acp-proxy acp ◄──── local IPC ────► agy-acp-proxy daemon
   │                                       ├── SQLite Store (accounts, priority, quotas, sessions)
   │  lazy on-demand spawn                 ├── Tiered Demand-Driven Quota Scheduler (bounded pool)
   │  (stop & flush on switch)             ├── Connection-Scoped Session Locks & Account Leases
   │                                       └── Embedded Web UI (127.0.0.1:4242)
   ▼
Unmodified `agy acp` (per-account isolated GEMINI_HOME)
   ├── Private per account: OAuth token, settings, cache, logs, mcp, usage-home
   ├── Linked to canonical shared store (symlink / NTFS junction):
   │     conversations/, brain/, annotations/, implicit/
   └── Linked to user ~/.gemini/ (symlink / NTFS junction / managed copy):
         config/skills/, antigravity-cli/skills/, config/skills.json, config/mcp_config.json, AGENTS.md, GEMINI.md
```

### How Account Isolation & Seamless Switching Work

1. **Private credentials per account:** Each account gets an isolated `GEMINI_HOME` under `<data_dir>/accounts/<short_id>/` where unmodified `agy` stores `antigravity-acp/antigravity-oauth-token`, `settings.json`, `cache/`, `log/`, `crashes/`, `mcp/`, and `usage-home/`.
2. **Canonical shared session store:** One real canonical directory (`canonical_shared_root`, configurable—defaults to `<data_dir>/shared/`, or bound to your T3 Antigravity profile's `antigravity-acp/` subfolder (`<t3_profile>/antigravity-acp/`) in Drop-In mode, or `~/.gemini/antigravity-cli/`) holds `conversations/`, `brain/`, `annotations/`, and `implicit/`. Each account home points those folders at the canonical store via symlinks / NTFS junctions so every account sees the exact same session databases and artifacts.
3. **Cross-process single-writer SQLite handoff:** Two `agy` processes must never write to the same `<sessionId>.db` concurrently. The daemon tracks connection-scoped session locks and account leases; before switching an active session from Account A to Account B, `agy-acp-proxy` terminates Account A's `agy` process tree, waits for full exit (WAL flush), and only then issues `session/resume` on Account B using the same native UUID v4 `sessionId`.

### Default Data Directories

By default (`<data_dir>`), `agy-acp-proxy` stores its SQLite database, isolated account homes, binary shims, and per-process temp directories under:

- **Windows:** `%LOCALAPPDATA%\agy-acp-proxy`
- **macOS:** `~/Library/Application Support/agy-acp-proxy`
- **Linux:** `$XDG_DATA_HOME/agy-acp-proxy` (fallback `~/.local/share/agy-acp-proxy`)

Override resolution order: `--data-dir <PATH>` → `AGY_ACP_PROXY_DATA_DIR` → `.agy-acp-proxy-data-dir` sidecar beside the invoked binary/shim → OS platform default.

---

## CLI Reference

Every subcommand accepts the global `--data-dir <PATH>` flag.

| Command | Description |
| ------- | ----------- |
| `agy-acp-proxy acp [flags]` | Run the stdio ACP proxy server (auto-starts daemon if needed). Supports `agy acp` drop-in flags (`--gemini-dir`, `--app-data-dir`, `--add-dir`, `--agent`, `--sandbox`, `--dangerously-skip-permissions`, `--cli_log_file`, `--log-file`, `--ide-mcp-port`, `--login`, etc.). |
| `agy-acp-proxy daemon [start\|status\|stop] [--port <PORT>] [--host <HOST> \| --tailscale] [--foreground]` | Run or manage the background daemon (`status [--json]` emits safe pool/session status without auth tokens; `stop` shuts down cleanly via IPC). |
| `agy-acp-proxy ui [--port <PORT>] [--host <HOST> \| --tailscale] [--print-url] [--no-open]` | Ensure the daemon is running (dynamically rebinding the Web UI if `--host`/`--tailscale`/`--port` is passed), print the authenticated URL, and optionally open it in a browser. `--host` accepts `127.0.0.1` (default), `tailscale`, `auto` (Tailscale if detected, else loopback), `0.0.0.0`, or an explicit IP. |
| `agy-acp-proxy usage [--json]` | Print pool quota summary or emit pool-aggregated `agy usage --json` output. |
| `agy-acp-proxy accounts <subcmd>` | Manage pool accounts: `list [--json]`, `add [--label <LABEL>] [--email-hint <EMAIL>] [--notes <NOTES>] [--tier <TIER>]`, `refresh-auth <ID>`, `refresh-quota [ID]`, `refresh-models <ID>`, `clear-cooldown <ID>`, `reorder <ID>...`, `enable <ID>`, `disable <ID>`, `remove <ID> [--force-drain]`, `status [ID] [--json]`. |
| `agy-acp-proxy config <get [--json] \| set <KEY> <VALUE> [--json]>` | Inspect or update persistent daemon settings (see keys below). |
| `agy-acp-proxy install-shim [--register-t3 [--t3-instance <ID>] [--t3-name <NAME>] [--t3-state-dir <DIR>] [--if-t3-present]] [--t3-profile <DIR\|auto>] [--json]` | Create `<data_dir>/bin/agy[.exe]` + `.agy-acp-proxy-data-dir` sidecar, optionally align `t3-profile` / `shared-dir`, or with `--register-t3` atomically register/update the provider in T3 Code's `settings.json` (`--if-t3-present` skips registration cleanly when T3 Code is not installed). |
| `agy-acp-proxy doctor [--fix] [--json]` | Run online or read-only offline checks across `agy` binary & version, self-recursion safety, permissions/ACLs, Linux ARM64 4 KiB pages, shim integrity, symlink/junction health, Drop-In sentinel, and stale temp dirs (`--fix` repairs links, stale shims, stale `usage-home` tokens, and orphan temp dirs). |
| `agy-acp-proxy --version` | Print version information. |

### Configuration Keys (`agy-acp-proxy config set <KEY> <VALUE>`)

| Key | Alias | Default | Description |
| --- | ----- | ------- | ----------- |
| `shared-dir` | `canonical-shared-root` | `<data_dir>/shared` | Canonical directory holding shared `conversations/`, `brain/`, `annotations/`, `implicit/`. |
| `t3-profile` | `t3-profile-dir` | `none` | T3 Antigravity profile directory for Drop-In mode (`none` detaches). |
| `agy-bin` | `agy-binary-path` | `auto` | Explicit path to unmodified `agy` executable (`auto` restores auto-discovery). |
| `probe-concurrency` | `max-concurrent-probes` | `1` (Win) / `2` (Unix) | Bounded concurrent worker count (`>= 1`) for background `agy usage --json` probes. |
| `max-concurrent-sessions` | `max-concurrent-sessions-per-account` | `2` | Soft burst concurrency cap per account before spilling to the next rank (`0` disables cap). |
| `proactive-switch-threshold` | — | `0.0` | Remaining fraction (`0.0..=1.0`) at or below which proactive switching triggers. |
| `idle-evict-secs` | — | `600` | Seconds of inactivity before evicting unused upstream `agy acp` processes. |
| `max-failovers` | `max-failovers-per-turn` | `10` | Maximum reactive failover hops attempted on a single turn. |
| `hot-tier-size` | — | `5` | Number of top-priority eligible accounts (`>= 1`) kept in the hot quota tier. |
| `web-ui-host` | `web-ui-bind` | `127.0.0.1` | Default bind host for the embedded Web UI (`127.0.0.1`, `tailscale`, `auto`, `0.0.0.0`, or an explicit IP). |
| `web-ui-port` | — | `4242` | Preferred port for the embedded Web UI (`0` picks an ephemeral port). |
| `custom-models` | — | `(none)` | Comma-separated list of custom model slugs preserved across catalog merges (empty clears). |

---

## Supported Platforms & Build from Source

### Prebuilt Binaries (GitHub Releases)

Tag-triggered [GitHub Releases](https://github.com/gmcouto/agy-acp-proxy/releases) publish archives and `SHA256SUMS` for:

| OS      | Architecture  | Target Triple                  | Archive Format |
| ------- | ------------- | ------------------------------ | -------------- |
| Linux   | x86_64        | `x86_64-unknown-linux-gnu`     | `.tar.gz`      |
| Linux   | x86_64        | `x86_64-unknown-linux-musl`    | `.tar.gz`      |
| Linux   | ARM64         | `aarch64-unknown-linux-gnu`    | `.tar.gz`      |
| Linux   | ARM64         | `aarch64-unknown-linux-musl`   | `.tar.gz`      |
| macOS   | Apple Silicon | `aarch64-apple-darwin`         | `.tar.gz`      |
| macOS   | Intel         | `x86_64-apple-darwin`          | `.tar.gz`      |
| Windows | x86_64        | `x86_64-pc-windows-msvc`       | `.zip`         |
| Windows | ARM64         | `aarch64-pc-windows-msvc`      | `.zip`         |

### Build from Source

Requires the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`1.99.1`, `edition = "2024"`, MSRV `1.89`):

```bash
git clone https://github.com/gmcouto/agy-acp-proxy.git
cd agy-acp-proxy
cargo build --release
```

---

## Repository Structure

```text
agy-acp-proxy/
├── .github/            # CI and 8-target GitHub Actions release workflows
├── assets/             # Project icon and visual assets
├── crates/             # Rust Cargo workspace crates (see CONTRIBUTING.md)
├── docs/               # Architecture overview, upstream t3code ref, T3 setup screenshot, and smoke checklist
├── scripts/            # Cross-platform installers (install.sh, install.ps1) and release helpers
├── AGENTS.md           # Engineering rules, protocol reference map, and agent guide
├── CHANGELOG.md        # Release changelog
├── Cargo.toml          # Workspace manifest and shared dependency/lint configuration
├── CONTRIBUTING.md     # Contributor workflow, DAG boundaries, and verification rules
├── deny.toml           # cargo-deny license and crate ban policy
├── README.md           # This file
├── rust-toolchain.toml # Pinned Rust toolchain (1.99.1)
└── SECURITY.md         # Security architecture and vulnerability reporting policy
```

---

## Development, Testing & CI

Run the full workspace verification suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All integration and end-to-end tests run deterministically against an internal `mock-agy` binary simulating `agy acp`, `--login`, `usage --json`, quota exhaustion (`refusal` and `end_turn` + `step_type = 17`), reset timestamps, `VALIDATION_REQUIRED`, and model-exclusive accounts without making real network calls. See [CONTRIBUTING.md](CONTRIBUTING.md) for workspace DAG boundaries and coding invariants.

---

## Security, Privacy & Terms Notice

- **Zero token extraction:** `agy-acp-proxy` never reads, parses, modifies, or transmits Google OAuth credentials outside unmodified `agy`.
- **Loopback-only by default (opt-in Tailscale / `0.0.0.0`):** The embedded Web UI binds strictly to `127.0.0.1` by default (with opt-in `--tailscale` / `--host auto` / `--host 0.0.0.0` for remote access) with dynamic `Host` validation on all routes (DNS rebinding protection), constant-time `Authorization: Bearer` authentication on all `/api/*` endpoints (including `GET` and SSE), `Origin` + `Sec-Fetch-Site` + `Content-Type` + `X-Agy-Proxy-Csrf` checks on mutations, strict CSP/response headers, and `<data_dir_hash>`-scoped local IPC protected by per-boot tokens (`0o600` `daemon.json` and per-boot Windows Named Pipe suffixes). See [SECURITY.md](SECURITY.md) for full details and responsible disclosure instructions.
- **Terms & Compliance — single-user tool:** This project is built for **one user expanding the capacity of the subscriptions they personally own**. Google's Antigravity Terms of Service (Section 6) permit running the unmodified Antigravity harness through supported interfaces (including ACP, custom agents, MCP servers, and supported prompt extensions) while prohibiting using OAuth credentials outside the official runtime, repurposing the harness as a raw model proxy, and sharing, pooling, or reselling entitlements **across multiple users**. `agy-acp-proxy` is designed to operate entirely within the permitted model: it drives the official unmodified `agy` binary, never touches or inspects OAuth tokens, and its pool is meant exclusively for a single user's own subscriptions. Using this software (or any tool) to share a subscription between multiple people would violate those terms — please don't. Enforcement of the terms is automated and has, as of December 2026, produced suspensions of even compliant setups (typically reversed on appeal); users remain solely responsible for ensuring their use complies with Google's Antigravity Terms of Service and applicable plan rules.

---

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Dual-licensed under either **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
