# T3 Code Live Integration Smoke Checklist (`T3 Code → agy-acp-proxy → AGY`)

Use this checklist to verify live end-to-end compatibility with **T3 Code** and the official **Google Antigravity CLI (`agy`)** across both integration modes:

- **Option A:** Antigravity Drop-In (**Binary path** shim) — full Antigravity UX including **Usage → Limits**, subagent inspector, `ask_question`, `update_steps`, and `--login`
- **Option B:** Generic Local ACP Command — zero coupling to T3 profile directories while preserving Antigravity ACP extensions via the `agy[.exe]` executable name

---

## 0. Prerequisites & Environment Baseline

1. **Official `agy` binary installed:** Verify `agy --version` (or `<t3_state>/tools/antigravity-acp/...`) is **`1.5.1` or newer** (`1.5.22+` required for **Usage → Limits** and proactive `agy usage --json` polling).
2. **`agy-acp-proxy` built/installed:** Verify `agy-acp-proxy --version` exits `0`.
3. **Diagnostic preflight:** Run `agy-acp-proxy doctor` and verify:
   - `agy_binary` resolves the real unmodified `agy` executable (never `<data_dir>/bin/agy[.exe]`).
   - `self_recursion_env` passes (`AGY_ACP_PROXY_ACTIVE` is unset).
   - `data_dir_permissions` passes (`0700` on Unix; per-user ACL directory on Windows).
   - On Linux ARM64 hosts, `linux_arm64_page_size` reports `4096` bytes (`4 KiB` kernel pages).
4. **Account pool prepared (at least 2 accounts):**
   - Run `agy-acp-proxy ui` (or `agy-acp-proxy accounts add --label <name>`).
   - Onboard at least **2** personal Google Antigravity subscriptions via separate incognito/private windows or dedicated browser profiles so Google does not auto-reuse the same session.
   - Confirm `agy-acp-proxy accounts list` shows all accounts as `healthy` in your desired priority rank (`0`, `1`, ...).

---

## Option A: Antigravity Drop-In Mode (`Binary path` Shim)

### A1. Shim Installation & T3 Profile Alignment
- [ ] Run `agy-acp-proxy install-shim --t3-profile auto` (or pass `--t3-profile <path_to_t3_antigravity_profile>` if multiple profiles exist).
- [ ] Confirm output prints:
  - `Shim path`: `<data_dir>/bin/agy` (Unix) or `<data_dir>/bin/agy.exe` (Windows — never `.cmd`/`.bat`).
  - `Data dir sidecar`: `<data_dir>/bin/.agy-acp-proxy-data-dir` pointing to `<data_dir>`.
  - `Shared root`: `<t3_profile_dir>/antigravity-acp` (real non-symlink directories for `conversations/`, `brain/`, `annotations/`, `implicit/`).
- [ ] Confirm `<t3_profile_dir>/config/mcp_config.json` and `<t3_profile_dir>/config/hooks.json` were **not** created by the proxy (preserves T3 Antigravity text generation).
- [ ] Confirm `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token` contains the non-secret sentinel `proxy-pool-managed\n` (when `>= 1` pool accounts are authenticated) and never overwrites a pre-existing user OAuth credential.
- [ ] Configure T3 Code: **Settings → Providers → Antigravity**:
  - **Binary path:** `<data_dir>/bin/agy` (or `<data_dir>/bin/agy.exe` on Windows).
  - **Sign-in method:** **Google account**.

### A2. Cold Start & `--login` Onboarding
- [ ] With `>= 1` authenticated pool accounts, T3 Code marks Antigravity ready immediately without re-prompting for sign-in.
- [ ] *(Optional zero-account test)* Temporarily disable/remove accounts so `0` authenticated accounts remain:
  - Verify T3 fails fast (no 60s probe hang) and surfaces sign-in / Web UI guidance (`proxy-pool-managed\n` sentinel removed when pool drops to `0`).
  - Click **Sign in** in T3 Code, open the printed Google OAuth URL in an incognito/private browser window, paste the authorization code or callback URL, and verify the new account commits to `agy-acp-proxy accounts list` and restores the sentinel.

### A3. Union Model Catalog & Per-Model `thought_level`
- [ ] Open a new T3 Code thread on the Antigravity provider.
- [ ] Open the model picker and verify models offered across all enabled pool accounts appear in one merged list (including any account-exclusive models).
- [ ] Switch across several models with different reasoning capabilities (e.g., Gemini Pro/Flash, Claude, GPT) and verify the **Thinking / `thought_level`** selector updates immediately without UI lag or spawning redundant `agy` processes (`agy-acp-proxy daemon status` stays lean).

### A4. `Usage → Limits` (`agy >= 1.5.22`)
- [ ] Open **Usage → Limits** in T3 Code.
- [ ] Confirm **Gemini Models** (`5h` and `weekly`) and **Claude and GPT models** (`5h`) limits render cleanly and match `agy-acp-proxy usage --json`.
- [ ] Confirm `<t3_profile_dir>/usage-home/` contains **no** phantom `proxy.db` or `daemon.json`.
- [ ] *(If testing against `agy < 1.5.22`)* Confirm T3 gracefully reports the Antigravity `1.5.22+` upgrade notice (`unexpected argument "usage"` exit `2`) while chat turns and reactive failover continue working normally.

### A5. Native Antigravity UX (`ask_question`, `update_steps`, Subagent View, Text Gen)
- [ ] **`ask_question` elicitation / `interaction_*` permission:** Prompt the agent to ask a clarifying choice question (`ask_question` or permission dialog); answer it in T3 Code and confirm the turn completes using your selection.
- [ ] **`update_steps` plan rendering:** Prompt a multi-step coding task that updates a plan; verify T3 Code displays live plan step updates (`pending` / `in_progress` / `completed`).
- [ ] **Subagent view:** Trigger a task that spawns a subagent; open **Subagent work** (**Work** on mobile) in T3 Code and verify child transcripts load cleanly (proves `<t3_profile_dir>/antigravity-acp/brain/<childId>/...` passes T3's non-symlink `antigravityManagedPath` check).
- [ ] **Text generation:** Verify thread title / commit message generation completes cleanly when configured under **Settings → Threads → Text generation model**.

### A6. Mid-Session Account Failover (`#1 → #2`)
- [ ] With an active thread running on priority `#1` (`agy-acp-proxy daemon status` shows the session leased to account `#1`), trigger quota exhaustion on `#1` (either natural `429 RESOURCE_EXHAUSTED` / `QUOTA_EXHAUSTED` or temporarily disabling/depleting `#1` before/during a turn).
- [ ] Verify the active turn **recovers seamlessly** on priority `#2` (exact same UUID v4 `sessionId` and continuous conversation history in `<t3_profile_dir>/antigravity-acp/conversations/<sessionId>.db`), with **no** upstream quota error text leaked into the assistant message.
- [ ] Verify `agy-acp-proxy ui` (Live Failover Events) and `agy-acp-proxy accounts status` record account `#1` as `cooling_down` with its parsed reset timestamp and show the active session reassigned to `#2`.
- [ ] Re-check **Usage → Limits** in T3 Code and confirm the pool average and earliest reset countdown updated immediately after the reactive cooldown.

---

## Option B: Generic Local ACP Command

### B1. Shim & T3 Local ACP Configuration
- [ ] Run `agy-acp-proxy install-shim` (without `--t3-profile` if keeping `canonical_shared_root` at `<data_dir>/shared/`).
- [ ] Open T3 Code: **Settings → Providers → Add provider → Show more → Local ACP command**.
- [ ] Configure:
  - **Command:** `<data_dir>/bin/agy` (Unix) or `<data_dir>/bin/agy.exe` (Windows — naming the shim `agy[.exe]` activates T3's Antigravity-aware Local ACP flags: `wakeOnDetachedRequest`, `deferMcpTools: "proxy"`, and post-settle continuations).
  - **Arguments:** `acp` (single literal argument row).
- [ ] Save and verify the provider initializes cleanly using the cached upstream `agentInfo.version` (`>= 1.5.1`).

### B2. `--login` (Terminal Auth) & Model Discovery
- [ ] *(Zero-account check)* If `0` accounts are authenticated, verify the provider fails fast instead of hanging 60s in `discoverAcpRegistryModelOptions`, and advertises terminal auth (`--login`).
- [ ] Trigger terminal sign-in (or add accounts via `agy-acp-proxy ui` / `accounts add`) and confirm provider refresh succeeds immediately.
- [ ] Verify the model picker populates with the merged union catalog and `thought_level` options across all enabled accounts within a couple of seconds (no 30s batch timeout).

### B3. Interactive Turns, `ask_question`, `update_steps`, Subagents & Failover
- [ ] Verify normal streaming responses, `ask_question` elicitations, `update_steps` plans, and any configured HTTP MCP servers work end-to-end.
- [ ] Verify subagent activity / tool outputs render cleanly.
- [ ] Exhaust priority account `#1` mid-session and confirm the turn transparently resumes the exact same `sessionId` on account `#2` (`#1 → #2`) with zero user-visible errors or duplicate replay messages in chat.
- [ ] Confirm **Usage → Limits** note: generic Local ACP providers do not invoke `agy usage --json`; verify pool quota telemetry in `agy-acp-proxy ui` or `agy-acp-proxy usage`.

---

## Post-Smoke Hygiene & Safe Deletion Check

- [ ] Run `agy-acp-proxy doctor` and verify `overall_status: PASS`.
- [ ] Create a test thread, verify `agy-acp-proxy accounts remove <unused_or_active_acct> --force-drain` cleanly deletes that account's isolated home under `<data_dir>/accounts/<id>/` while leaving `<shared>/conversations/` and `<shared>/brain/` 100% intact, and verify resuming the thread in T3 Code continues seamlessly on the remaining pool accounts.
