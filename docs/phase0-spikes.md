# Phase 0 Empirical Spikes (0.1–0.3)

Verified against local `agy.exe` (`1.5.16`) on Windows (`x86_64`) and upstream `pingdotgg/t3code` (formerly checked out as the read-only `t3code/` submodule; now tracked in [t3code-reference.md](t3code-reference.md)). All live probes ran inside isolated temporary directories (`%TEMP%\agy-spike-*`) without accessing user `~/.gemini` or `~/.t3/userdata/providers/antigravity/*` credentials; all temporary directories were deleted after verification.

---

## Spike 0.1 — Live `agy 1.5.16` Wire, Login, Usage & Unpack Probe

### 1. Binary & Version Verification
- **Binary path:** `%LOCALAPPDATA%\agy\bin\agy.exe` (`240,597,392` bytes / ~229.45 MiB).
- **`agy.exe --version`:**
  - Exit code: `0`
  - `stdout`: `1.5.16`
  - `stderr`: *(empty)*
  - Elapsed: ~14 s on first cold process launch (OS/AV cold paging of the 240 MB executable), `132 ms` on warm subsequent launches.
- **Runtime architecture note (from isolated `acp-server-*.log`):** Local Windows `agy.exe 1.5.16` is a compiled Go binary (`serve.go:30] Starting ACP server ..., isJetski=false`, `server.go:2782] Language server version: 1.5.16`, `workflow_python.go:21] run_workflow Python: interpreter "", embedded true`), not a PyInstaller one-file unpacker.

### 2. Live `initialize` & `session/new` Wire Probe (`acp`)
Spawned:
```text
agy.exe acp --gemini-dir <tmp_home> --app-data-dir antigravity-acp
```
With `<tmp_home>\antigravity-acp\settings.json` = `{"auth":{"type":"oauth-personal"}}`, scrubbed ambient `GEMINI_API_KEY`, `GOOGLE_*`, `GCLOUD_PROJECT`, `CLOUDSDK_CORE_PROJECT`, `AGY_*`, `BROWSER`, `DISPLAY`, `WAYLAND_DISPLAY`, `PYTHONUNBUFFERED`, `ELECTRON_RUN_AS_NODE`, `CHROME_CRASHPAD_PIPE_NAME`, `TMP`/`TEMP`/`TMPDIR`, and explicit:
- `GEMINI_HOME=<tmp_home>`
- `HOME=<tmp_userprofile>`, `USERPROFILE=<tmp_userprofile>`
- `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 0`
- `AGY_ACP_FORCE_FILE_STORAGE=1`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, `PYTHONUNBUFFERED=1`, `ELECTRON_RUN_AS_NODE=1`
- `TMP=<tmp_unpack>`, `TEMP=<tmp_unpack>`, `TMPDIR=<tmp_unpack>`

#### Negotiating `initialize` Request Sent
Sent `protocolVersion: 2` with both v2 (`info`, `capabilities`) and v1 (`clientInfo`, `clientCapabilities`):
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": 2,
    "info": { "name": "agy-acp-proxy-spike", "version": "0.0.0" },
    "capabilities": { "auth": { "terminal": {} }, "elicitation": { "url": {} } },
    "clientCapabilities": {
      "auth": { "terminal": true },
      "elicitation": { "url": {} },
      "fs": { "readTextFile": false, "writeTextFile": false },
      "terminal": false
    },
    "clientInfo": { "name": "agy-acp-proxy-spike", "version": "0.0.0" }
  }
}
```

#### Raw NDJSON Responses Observed (`stdout`, `stderr` empty)
1. **`initialize` response (133 ms):**
   ```json
   {"jsonrpc":"2.0","result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true,"load_session":true,"promptCapabilities":{"image":true,"audio":false,"embeddedContext":true},"sessionCapabilities":{"resume":{},"close":{},"load":{},"list":{},"additionalDirectories":{}},"session_capabilities":{"resume":{},"close":{},"load":{},"list":{},"additionalDirectories":{}},"auth":{"logout":{}},"_meta":{"antigravity":{"tier":true,"systemPrompt":{"append":true}}}},"agentInfo":{"name":"Antigravity ACP Server","version":"1.5.16"},"authMethods":[{"id":"oauth-personal","name":"Log in with Google","description":"Log in with your Google account"},{"id":"oauth-business","name":"Log in with Gemini Enterprise","description":"Log in with your Gemini Enterprise account"},{"id":"gemini-api-key","name":"Gemini API key","description":"Use an API key with Gemini Developer API"},{"id":"agent-platform","name":"Gemini Enterprise Agent Platform","description":"Use Gemini Enterprise Agent Platform (formerly Vertex AI) with Application Default Credentials"},{"id":"terminal-login","name":"Log in from the terminal","description":"Log in with your Google account by pasting a code in a terminal; works over SSH","type":"terminal","args":["--login"]}]},"id":1}
   ```
2. **`session/new` response when unauthenticated (`{"cwd": ..., "mcpServers": []}`):**
   ```json
   {"jsonrpc":"2.0","error":{"code":-32000,"message":"Authentication required"},"id":2}
   ```

#### Protocol Verification Matrix
| Field / Behavior | Observed on `agy.exe 1.5.16` | Proxy Implementation Implication |
| --- | --- | --- |
| `"info"` key in `InitializeResponse` | **Absent** (`agentInfo` present; `protocolVersion: 1`) | **ACP Generation 1** per `t3code/packages/effect-acp/src/client.ts:723` (`"info" in response`). |
| `agentInfo` | `{"name":"Antigravity ACP Server","version":"1.5.16"}` | Preserve exact upstream `agentInfo.version` (`1.5.16`); never replace with `0.1.0`. (Note fixture `antigravity-initialize.json` had `"antigravity-acp"` / `"agy_acp_server_1.1.1"`.) |
| `agentCapabilities.mcpCapabilities` | **Absent** (not advertised on `1.5.16`) | `agy` accepts unadvertised HTTP MCP (`t3code/apps/server/src/provider/acp/AntigravityAcpSupport.ts:129-130`, `t3code/packages/provider-acp/src/server/AcpSessionRuntime.ts:2380-2398`, `t3code/apps/server/src/provider/acp/AcpJsonRpcConnection.test.ts:646-705`); proxy should still advertise `mcpCapabilities.http: true` when supported or configured for Local ACP parity. |
| `agentCapabilities.sessionCapabilities` | `{"resume":{},"close":{},"load":{},"list":{},"additionalDirectories":{}}` (also duplicated as `session_capabilities`) | Preserve all fields (`#[serde(flatten)]` extra). Note `delete` is **not** advertised by `agy 1.5.16`, while proxy adds `sessionCapabilities.delete: {}`. |
| `agentCapabilities.auth.logout` | `{}` (present) | Proxy MUST strip `agentCapabilities.auth.logout` when responding to clients so T3 never logs out an arbitrary pool account. |
| `agentCapabilities._meta` | `{"antigravity":{"tier":true,"systemPrompt":{"append":true}}}` | Preserve `_meta` fields verbatim. |
| `authMethods` | **4 methods** when `auth.terminal` is omitted (`oauth-personal`, `oauth-business`, `gemini-api-key`, `agent-platform`); **5th method** `{"id":"terminal-login", "type":"terminal", "args":["--login"]}` added **only** when `capabilities.auth.terminal` / `clientCapabilities.auth.terminal: true` is sent. | Proxy should dynamically mirror this capability negotiation: advertise `{ id: "oauth-personal-terminal", type: "terminal", args: ["--login"] }` **only** when `clientCapabilities.auth?.terminal === true` (or `capabilities.auth?.terminal` in v2). |
| Unauthenticated `session/new` | JSON-RPC error `code: -32000`, `message: "Authentication required"` | Match `-32000` (`AUTH_REQUIRED`) when pool has 0 authenticated accounts. |

### 2a. Unauthenticated `-32000` Boundary & Post-Auth Wire Contracts (`t3code/` Ground-Truth)

- **Why post-auth live RPCs stopped at `-32000`:** Because Spike 0.1 ran `agy.exe 1.5.16 acp` inside an isolated `--gemini-dir <tmp_home>` without touching existing user credentials (`~/.gemini` or `~/.t3/userdata/providers/antigravity/*`), `initialize` completed (`id: 1`), while `session/new` returned JSON-RPC error `code: -32000` (`"Authentication required"`). Per `t3code/apps/server/src/provider/antigravityAuthSupport.ts:166-176` (`isAntigravitySignInRequiredError`), `-32000` (and headless `authenticate` error `-32603` `"No browser is available here"`) gates all post-auth session RPCs (`session/new`, `session/set_config_option`, `session/prompt`, `session/resume`, and `session/update` streams). Live authenticated NDJSON capture is deferred to the live `T3 Code → agy-acp-proxy → AGY` smoke checklist ([t3-smoke-checklist.md](t3-smoke-checklist.md)), while deterministic `mock-agy` integration tests cover every post-auth path. The exact wire contracts below are verified against `t3code/`:

1. **`session/new` & `mcpCapabilities.http` Acceptance (Spike 0.1(a)):**
   - **Wire schema:** `NewSessionRequest` requires `{ cwd, mcpServers }` plus optional `additionalDirectories` and `_meta` (`t3code/packages/effect-acp/src/_generated/schema-v1.gen.ts:5322-5354`, `schema.gen.ts:5082-5110`, `compat.ts:151-153`); `NewSessionResponse` returns `{ sessionId, configOptions?, modes?, models?, _meta? }` (`compat.ts:172-178`).
   - **HTTP MCP transport filtering:** While the older fixture `t3code/packages/effect-acp/test/fixtures/antigravity-initialize.json:10-13` (`agy_acp_server_1.1.1`) advertised `mcpCapabilities: { http: true, sse: true }`, live `agy.exe 1.5.16` omitted `mcpCapabilities` altogether. `t3code/apps/server/src/provider/acp/AntigravityAcpSupport.ts:129-130` records the same behavior on `1.5.22` (`// agy 1.5.22 advertises no mcpCapabilities but accepts the user's HTTP MCP servers.`) and sets `acceptsUnadvertisedHttpMcp: true`.
   - `t3code/packages/provider-acp/src/server/AcpSessionRuntime.ts:2380-2398` (`sessionMcpServers`) selects `acpMcpServers` when `mcpCapabilities?.acp === true`, `httpMcpServers` when `mcpCapabilities?.http === true`, else `mcpServers`, and only preserves `type === "http"` servers when `mcpCapabilities?.http === true || options.acceptsUnadvertisedHttpMcp === true`.
   - `t3code/apps/server/src/provider/acp/AcpJsonRpcConnection.test.ts:646-705` verifies that against an agent advertising no `mcpCapabilities`, `acceptsUnadvertisedHttpMcp: true` retains HTTP MCP entries (`["t3-code", "better-auth"]`) on `session/new`, whereas omitting it drops `"better-auth"`.
   - **Proxy implication:** Pass `mcpServers` (including `type: "http"`) through verbatim to upstream `agy`, and advertise `mcpCapabilities.http: true` in the proxy's `initialize` response (when supported/configured) so generic Local ACP clients do not strip HTTP MCP servers.

2. **`session/set_config_option` Wire Contract (ACP v1 vs v2):**
   - **Request (`schema-v1.gen.ts:2935-2979`, `schema.gen.ts:2940-2980`, `compat.ts:219-232`, `AcpSessionRuntime.ts:2291-2303`, `client.ts:1255-1276`):**
     - **ACP v1 (`agy 1.5.16`):** `{ sessionId, configId, value: string, _meta? }` (`type` omitted by default for string value IDs per `schema-v1.gen.ts:2977`) or `{ sessionId, configId, type: "boolean", value: boolean, _meta? }`.
     - **ACP v2:** Adds explicit `type: "id"` for string values (`{ sessionId, configId, type: "id", value, _meta? }`) alongside `type: "boolean"`.
   - **Response (`schema-v1.gen.ts:7170-7190`, `schema.gen.ts:7400-7420`, `compat.ts:234-237`):** `{ configOptions: SessionConfigOption[], _meta? }`. Note that v1 `SessionConfigOption` uses key `id` (`schema-v1.gen.ts:5961`), whereas v2 uses `configId` (`schema.gen.ts:6011`, normalized to `id` in `client.ts:335-364`).
   - **Antigravity semantics:** `thought_level` (`category: "thought_level"`) options vary per model (`AntigravityDriver.ts:658-666`, `AntigravityAcpSupport.ts:271-276`); legacy slugs such as `gemini-3.8-flash-high` are forwarded via `allowUnlistedValue: true` (`AntigravityAcpSupport.ts:282-338`); and any `config_option_update` received while a `session/set_config_option` call is in flight supersedes the older RPC response (`AcpSessionRuntime.ts:2304-2324`).

3. **`session/prompt` Wire Contract (ACP v1 vs v2):**
   - **Request (`schema-v1.gen.ts:5282-5303`, `schema.gen.ts:5986-6007`, `compat.ts:243-245`, `AcpSessionRuntime.ts:2892-2895`):** `{ sessionId, prompt: ContentBlock[], _meta? }` supporting `text`, `image`, `audio`, `resource_link`, and `resource` blocks (`compat.ts:11-21`).
   - **Response (`client.ts:1277-1308`):**
     - **ACP v1 (`agy 1.5.16`):** RPC returns synchronously on completion with `{ stopReason, usage?, _meta? }` (`schema-v1.gen.ts:3487-3510`), where `StopReason` is `"end_turn" | "max_tokens" | "max_turn_requests" | "refusal" | "cancelled"` (`schema-v1.gen.ts:1188-1206`).
     - **ACP v2:** RPC returns `{ _meta? }` immediately on acceptance (`schema.gen.ts:1387-1402`); turn completion is delivered asynchronously via `session/update` (`sessionUpdate: "state_update"`, `state: "idle"`, `stopReason`, `usage`, `error`, `_meta` — `client.ts:833-850`, `protocol.ts:171-184`, `compat.ts:321-327`, with extensible `string` `StopReason` at `schema.gen.ts:518-545`).
   - **Prompt steering & cancellation:** `agy >= 1.5.0` steers an active turn via another `session/prompt` (`AntigravityAcpSupport.ts:80-87`, `apps/server/src/orchestration-v2/Adapters/AntigravityAdapterV2.ts:312`, `packages/provider-acp/src/server/adapter.ts:11548-11724, 12019`); `cancelBehavior: "wait-for-prompt"` serializes `session/cancel` behind the prompt dispatch permit (`AntigravityAcpSupport.ts:128`, `AcpSessionRuntime.ts:132, 2967-2970`).

4. **`session/resume` Wire Contract:**
   - **Request (`schema-v1.gen.ts:5434-5472`, `schema.gen.ts:5152-5197`, `compat.ts:154-157`, `AcpSessionRuntime.ts:2483-2495, 2735-2752`):**
     - **ACP v1 (`agy 1.5.16`, `AntigravityAcpSupport.ts:127` `resumeMethod: "resume"`):** `{ sessionId, cwd, additionalDirectories?, mcpServers?, _meta? }`. Resumes an existing session **without** replaying historical messages (unlike `session/load`, per `schema-v1.gen.ts:5470`).
     - **ACP v2:** Adds optional `replayFrom?: ReplayFrom | null` (omitted/`null` = resume without replay; `{ type: "start" }` replaces v1 `session/load` — `client.ts:571-581, 1164-1166, 1202-1206`).
   - **Response (`schema-v1.gen.ts:7141-7168`, `schema.gen.ts:7376-7398`, `compat.ts:180-187`):** `{ configOptions?, modes?, models?, _meta? }`. Because a cold resume may emit default `configOptions`, `AntigravityAcpSupport.ts:308` requires never overwriting a saved model/thinking/mode selection with cold-resume defaults.

5. **`session/update` Wire Contract:**
   - **Notification (`schema-v1.gen.ts:7248-7268`, `schema.gen.ts:7538-7558`, `compat.ts:378-382`):** `{ jsonrpc: "2.0", method: "session/update", params: { sessionId, update, _meta? } }`. Replay frames carry `params._meta.isReplay === true` (`runtimeModel.ts:1492-1495`).
   - **Update variants (`compat.ts:300-376`, `client.ts:375-557`, `schema-v1.gen.ts:6606-7021`, `schema.gen.ts:6740-7315`):**
     - Content streams & upserts: `user_message_chunk`, `agent_message_chunk`, `agent_thought_chunk` (`{ content, messageId?, _meta? }`), plus v2 `user_message`, `agent_message`, `agent_thought`.
     - Tools & terminals: `tool_call`, `tool_call_update` (v1 `name: null` stripped to omitted in v2 at `client.ts:533-540`), `tool_call_content_chunk`, `terminal_update`, `terminal_output_chunk`.
     - Configuration & commands: `config_option_update` (replaces the full `configOptions` array per `AcpSessionRuntime.ts:3100-3107` and `probe.ts:683`), `current_mode_update`, `available_commands_update`.
     - Plans, notices, usage, & lifecycle: `plan`, `plan_update`, `plan_removed`, `notice`, `session_info_update`, `usage_update`, `compaction_update`, `compaction_summary_chunk`, and v2 `state_update` (`running` / `idle` / `requires_action`).
   - **Proxy implication:** Preserve unknown fields/variants losslessly (`#[serde(flatten)] extra`), drop `_meta.isReplay` replay notifications only during proxy-internal failover `session/resume` (keeping replay for client `session/load`), and rewrite/suppress Account B's `config_option_update` so Account B does not overwrite T3's union catalog.

### 2b. Spike 0.1(b) / Risk #5: `QUOTA_EXHAUSTED` & `429` Error Chunks Prior to `end_turn` / `refusal`

- **Empirical boundary:** Live `QUOTA_EXHAUSTED` / `429` wire frames could **not** be triggered in Spike 0.1 because unauthenticated `agy.exe 1.5.16` probing halted at `-32000 "Authentication required"` without accessing user credentials. Live timing against `agy` is deferred to the Wave 4 live T3 smoke test, while Wave 1 (`mock-agy`) and Wave 3 (`proxy-session`) cover both `refusal` and `end_turn` + `step_type = 17` deterministically.
- **Verified `t3code/` contract (`AntigravityTurnOutcome.ts:222-242, 309-312` & `AntigravityTurnOutcome.test.ts:18-122`):**
  - `AntigravityTurnOutcome.ts:309-312`: *"Antigravity reports an upstream API failure as a chat message and `end_turn`. Its session log ends that turn with an error step, so the check reads only steps the current prompt added, read-only, from this session's own unlinked database. Without that evidence a typed `refusal` still fails the turn."*
  - `AntigravityTurnOutcome.ts:222-242` (with regex/SQLite logic at `17-78, 123-147, 275-285`): Only the SDK's `QUOTA_EXHAUSTED` stop reason is mapped to `stopReason: "refusal"` (`AntigravityTurnOutcome.ts:226-227`). HTTP `429 RESOURCE_EXHAUSTED` rate/quota errors (plus `VALIDATION_REQUIRED` `403`, `404`, `502`, and `INVALID_THINKING_SIGNATURE`) typically emit an assistant chat message (`agent_message_chunk`) and resolve `session/prompt` with `stopReason: "end_turn"`, appending a final `ERROR_MESSAGE` row (`step_type = 17`) to `conversations/<sessionId>.db` (`ORDER BY idx DESC LIMIT 1` where `idx > prompt_start_idx`, `substr(step_payload, 1, 16384)`). Crucially, a turn can also emit `PLANNER_RESPONSE` (`step_type = 15`) and `TOOL` (`step_type = 8`) chunks before terminating in an `ERROR_MESSAGE` (`step_type = 17`) quota failure (`AntigravityTurnOutcome.test.ts:422-437`).
  - `AntigravityTurnOutcome.test.ts:18-122`: Concrete verified payloads include Go-harness `QUOTA_ERROR` / `RATE_LIMIT_ERROR` / `RETIRED_QUOTA_ERROR` (`Error 429, Message: ..., Status: RESOURCE_EXHAUSTED, Details: [... reason:QUOTA_EXHAUSTED / RATE_LIMIT_EXCEEDED]` with `Agent execution terminated due to error...` and trailing stack trace, lines `18-35`), Antigravity 1.5 `STATUS_QUOTA_ERROR` (`RESOURCE_EXHAUSTED (code 429): Individual quota reached... Resets in 4m42s.`, lines `89-95`), and `jsonQuotaError` (`RESOURCE_EXHAUSTED (code 429)...` + pretty-printed or compact HTTP `429` JSON body, lines `96-118`). Conversely, `QUOTED_NOTICE` (`"Usage Limit Reached\n\nYou have reached your current quota for this period. Your limit will reset in 1 hour."` at lines `119-122`, tested at lines `226-238`) is stored as `PLANNER_RESPONSE` (`step_type = 15`), proving chat text alone cannot distinguish a quoted notice from a real quota error.
- **Exact proxy design implications (`Risk #5`):**
  1. **Zero-output / buffered failover (default path):** Snapshot `max(idx)` from `<shared>/conversations/<sessionId>.db` before every `session/prompt` (tracking both `turn_start_idx` and `prompt_start_idx`), and inspect the final step (`step_type = 17`) on **both** `end_turn` and `refusal`. Buffer initial `agent_message_chunk` output until non-error progress/tool execution occurs (or suppress error-notice text on zero-output / error-only turns) so when Account A hits `QUOTA_EXHAUSTED` / `429 RESOURCE_EXHAUSTED` / `VALIDATION_REQUIRED` / unentitled `404` (`reachedModel == false`) / `-32000`, `proxy-session` withholds Account A's chat error message, records the cooldown via atomic `failover_lease`, terminates Account A and awaits SQLite unlock, `session/resume`s on Account B, and replays the prompt seamlessly (up to `max_failovers_per_turn`).
  2. **Guarded mid-turn continuation vs clean failure:** When real partial assistant output or tool calls were **already** flushed downstream before quota exhaustion (`step_type = 15` / `TOOL` followed by `step_type = 17` or `refusal`), `proxy-session` performs a guarded continuation on Account B **only** if zero pending permissions/elicitations and zero dangling `in_progress` tool calls exist; otherwise it persists Account A's cooldown and returns a clean retryable failure rather than duplicating text or stranding open `in_progress` tool calls.
  3. **Ground-truth classification:** Never classify quota exhaustion from `agent_message_chunk` text alone (avoids false positives on `QUOTED_NOTICE`), and never cool down or fail over on `INVALID_THINKING_SIGNATURE` (`AntigravityTurnOutcome.ts:243-254`, `threadDisposition: "broken"`).

### 3. Temp Unpack Inspection & Rename-Aside Cleanup
- During live `agy acp` execution (`initialize` + `session/new`), `<tmp_unpack>` (`TMP`/`TEMP`/`TMPDIR`) contained **0 files, 0 dirs, 0 bytes** on `1.5.16` (because `1.5.16` is a Go binary rather than a PyInstaller bundle, and unpacks its ~677 KB `builtin/` skills/plugins directly into `<tmp_home>\antigravity-acp\builtin\`).
- Renaming `<tmp_unpack>` to `<tmp_unpack>.old` and recursively deleting after process exit succeeded immediately (`renameAsideSuccess: true`, zero handle errors).
- **Design rule retained:** Keep per-process isolated `TMP`/`TEMP`/`TMPDIR` (`<data_dir>/tmp/<pid>-<uuid>/`) and rename-aside cleanup with Windows handle-release retry backoff (`AntigravitySessionFiles.ts:178-201`) because older/other-platform `agy` releases (e.g., PyInstaller/Electron bundles) and Python workflow/MCP subprocesses write large temp trees into `TEMP`.

### 4. Files Created by `agy 1.5.16` Inside `<tmp_home>`
After `initialize` + `session/new`, `<tmp_home>` contained:
- **`<tmp_home>\antigravity-acp\`:**
  - `brain/`, `conversations/` (empty dirs created eagerly)
  - `builtin/` (`.checksum`, `.manifest`, `keep.txt`, `plugins/swarm/...`, `skills/...` — ~677 KB unpacked builtin assets)
  - `conversation_summaries.db` (`20,480` bytes; SQLite table `conversation_summaries` reconciled from `conversations/*.db` on startup per `reconcile_summaries.go`)
  - `crashes/crash_<pid>_<uuid>.log` (`0` bytes)
  - `implicit/<uuid>.pb` (`433–451` bytes)
  - `installation_id` (`36` bytes UUID)
  - `jetski_state.pbtxt` (`583` bytes; stores `post_onboarding`, `installation_uuid`, and `migrations` keys `3, 4, 5, 11`)
  - `log/acp-server-<timestamp>-<pid>.log` (`~12–13` KB)
  - `settings.json` (`35` bytes)
- **`<tmp_home>\config\`:**
  - `.migrated` (`0` bytes)
  - `config.json` (`65` bytes: `{"plugins":{"swarm":{"enabled":true}}}`)
  - `mcp_config.json` (`0` bytes placeholder created by `agy`)
  - `projects/` (empty dir)
- **`<tmp_userprofile>`:** completely empty (`[]`), confirming `--gemini-dir` + `GEMINI_HOME` + `SSH_CONNECTION` fully isolated `agy 1.5.16` from `USERPROFILE`/`HOME`.
- **Log detail note:** `acp-server-*.log` reported `composite_token_storage.go:135] Using file-based token storage because SSH session detected`, and `connector.go:108` warned if `APPDATA` is omitted (`%AppData% is not defined`) — keep Windows `APPDATA`/`LOCALAPPDATA` or handle benign secret-storage log warnings cleanly.

### 5. Live `agy.exe acp --login` Probe
Spawned:
```text
agy.exe acp --gemini-dir <tmp_home> --app-data-dir antigravity-acp --login
```
With `BROWSER`, `DISPLAY`, `WAYLAND_DISPLAY`, `GOOGLE_*`, `AGY_*`, etc. scrubbed and isolated `TMP`/`TEMP`/`TMPDIR`.
- **Browser launch:** None launched.
- **`stderr`:** *(empty)*
- **`stdout` lines emitted (3 lines):**
  1. `Open this link in a browser to log in with Google:`
  2. `  https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=<REDACTED>&code_challenge=<REDACTED>&code_challenge_method=S256&prompt=consent&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fuserinfo.email+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fuserinfo.profile+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcclog+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fexperimentsandconfigs+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Faicode+openid&state=<REDACTED>`
  3. `Then paste the authorization code, or the full URL of the page you land on, and press Enter:`
- **Parser requirement:** Notice line 2 is **2-space-indented** (`line.trim()` starts with `https://accounts.google.com/o/oauth2/auth`), matching `AntigravityDriver.ts:608-610` (`Stream.map((line) => line.trim())` + `startsWith("https://accounts.google.com/")`) rather than a single-line `"Open the following link to authenticate the ACP server: "` prefix. Our `--login` stdout parser must handle both trimmed standalone `https://accounts.google.com/` lines and `ANTIGRAVITY_AUTH_STDOUT_PREFIX` lines.
- Terminated cleanly without signing in (`exitCode: 1` after `stdin.end()` + `taskkill`).

### 6. Live `agy.exe usage --json` Probe (`1.5.16`) vs `>= 1.5.22` Schema (`t3code/`)
Spawned `agy.exe usage --json` with `HOME=<tmp_usage_home>`, `USERPROFILE=<tmp_usage_home>`, `HOMEDRIVE`/`HOMEPATH` removed, `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 0`, `AGY_ACP_FORCE_FILE_STORAGE=1`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, and `TMP`/`TEMP`/`TMPDIR=<tmp_unpack3>`:
- **Exit code:** `2` (`elapsedMs: 127`)
- **`stdout`:** *(empty)*
- **`stderr`:**
  ```text
  Error: unexpected argument "usage".
  Prompts are read only from -p/--print, -i/--prompt-interactive, or stdin, so this argument would have been ignored.
  ```
- Matches `t3code/apps/server/src/provider/antigravityUsageLimits.ts:196` (`/unexpected argument "usage"/`) and `t3code/apps/server/src/provider/antigravityUsageLimits.test.ts:130-142` verbatim. Proactive quota probing requires `agy >= 1.5.22` (`ANTIGRAVITY_USAGE_MIN_VERSION = "1.5.22"`, line `32`); on `< 1.5.22`, the proxy marks proactive usage unsupported cleanly and relies on reactive turn-outcome tracking. (On `>= 1.5.22` when signed out, `agy usage --json` exits non-zero with `/please sign in/i` per `antigravityUsageLimits.ts:188` and `antigravityUsageLimits.test.ts:144-147`.)

#### Verified `>= 1.5.22` `agy usage --json` Output Schema (`antigravityUsageLimits.test.ts:11-53`, `antigravityUsageLimits.ts:38-112`)
Recorded directly from `agy usage --json` `1.5.22` in `t3code/apps/server/src/provider/antigravityUsageLimits.test.ts:11-53`:
```json
{
  "conversation_id": "",
  "status": "SUCCESS",
  "response": "",
  "command": {
    "name": "usage",
    "data": {
      "groups": [
        {
          "name": "Gemini Models",
          "buckets": [
            {
              "id": "gemini-weekly",
              "name": "Weekly Limit Remaining",
              "window": "weekly",
              "remaining_fraction": 0.4327886402606964,
              "reset_time": "2026-12-08T06:54:52Z"
            },
            {
              "id": "gemini-5h",
              "name": "Five Hour Limit Remaining",
              "window": "5h",
              "remaining_fraction": 0,
              "reset_time": "2026-12-02T20:37:12Z"
            }
          ]
        },
        {
          "name": "Claude and GPT models",
          "buckets": [
            {
              "id": "3p-5h",
              "name": "Five Hour Limit Remaining",
              "window": "5h",
              "remaining_fraction": 1,
              "reset_time": "1970-01-01T00:00:00Z"
            }
          ]
        }
      ]
    }
  }
}
```
- **Schema & parser rules (`antigravityUsageLimits.ts:38-112`):**
  - Top-level `status` MUST equal `"SUCCESS"` and `command.name` MUST equal `"usage"` (with `command.data.groups` array); non-matching payloads fail as `probeFailed` (`antigravityUsageLimits.test.ts:154-157`).
  - `groups[].name` identifies independent quota pools (`"Gemini Models"`, `"Claude and GPT models"`); `buckets[].window` maps `"5h"` → `300`-minute session window and `"weekly"` → `10080`-minute weekly window (lines `62-68`), while `remaining_fraction` is checked with `Number.isFinite` and converted via `(1 - fraction) * 100` (lines `86-102`).
  - **Untouched bucket sentinel (`antigravityUsageLimits.ts:90-94`, `antigravityUsageLimits.test.ts:45-46`):** An untouched bucket emits `"reset_time": "1970-01-01T00:00:00Z"` (`epochMillis <= 0`), which MUST normalize to `resets_at: None` (`resetsAt` omitted) so unused full quotas are never treated as expired cooldowns.

---

## Spike 0.2 — Shared Directory & Windows NTFS Junction Verification

### 0. Verification Boundary (`Empirically Verified` vs `Inferred from t3code/` & Deferred Tests)
- **Live cross-account `session/resume` NOT executed in Spike 0.2:** An end-to-end live **Home A turn → stop Home A → Home B `session/resume`** could not be executed against `agy.exe 1.5.16` in isolated temp dirs because Spike 0.2 strictly avoided touching user Google OAuth credentials (`session/new` returned `-32000 "Authentication required"` without signing into two real accounts).
- **Empirically verified in Spike 0.2:**
  - Windows NTFS directory junctions (`mklink /J`) share `<canonical_shared>/{conversations,brain,annotations,implicit}` across two isolated account directories with bidirectional read/write visibility, canonical `realpath` resolution, clean non-destructive unlinking (`cmd /c rmdir`), and non-destructive deletion of `acct_a` while `acct_b` and `<canonical_shared>` stay 100% intact (plus `rustc 1.99.1` vs `rust-version = "1.89"` `is_symlink()` semantics).
  - `agy.exe 1.5.16` eager file/directory creation under isolated `--gemini-dir` + `--app-data-dir antigravity-acp` (Spike 0.1 §4), complete `USERPROFILE`/`HOME` isolation under `SSH_CONNECTION`, and live `acp-server-*.log` proof (`reconcile_summaries.go:94`, `store_client.go:714`, `connector.go:108`) that `agy` reconciles `conversation_summaries.db` from `conversations/*.db` at startup and mutates `jetski_state.pbtxt` / `config/plugins/` per instance.
- **Inferred from `t3code/` & `agy 1.5.16` capabilities/logs:**
  - Because `agy` stores trajectory steps, artifacts, annotations, and implicit state inside `conversations/`, `brain/`, `annotations/`, and `implicit/` (`AntigravitySessionFiles.ts`, `AntigravityTurnOutcome.ts`, `AntigravityChildWork.ts`, `AntigravityProfilePaths.ts`) and rebuilds `conversation_summaries.db` from `conversations/*.db` (`reconcile_summaries.go:94`), linking those 4 shared subdirectories while isolating `conversation_summaries.db`, `jetbox_summaries_proto.pb`, `jetski_state.pbtxt`, and `config/plugins/` enables clean cross-account `session/resume` (via `agy`'s advertised `sessionCapabilities.resume: {}`) without SQLite write contention or cross-account plugin/migration corruption.
- **Deferred end-to-end verification gates:**
  - **Deterministic integration tests (`crates/mock-agy` & `crates/proxy-session`):** Verify Home A turn → graceful tree stop + SQLite lock release wait → Home B `session/resume` against shared `<sessionId>.db` (asserting single-writer SQLite exclusivity, `mcp/` mtime readiness, failover replay suppression vs `session/load` replay preservation, and `config_option_update` normalization).
  - **Live `T3 Code → agy-acp-proxy → AGY` smoke checklist ([t3-smoke-checklist.md](t3-smoke-checklist.md)):** Verifies live authenticated Home A turn → stop → Home B `session/resume` across real Google Antigravity accounts in both Drop-In (`Binary path` shim) and Local ACP modes.

### 1. Empirical Windows Junction Test
Inside an isolated `%TEMP%\agy-spike-*` workspace:
1. Created `<canonical_shared>/{conversations,brain,annotations,implicit}` with test data (`conversations/test.db`, `brain/child-1/note.txt`, `annotations/test.pbtxt`, `implicit/state.txt`).
2. Created two isolated account roots `acct_a\antigravity-acp` and `acct_b\antigravity-acp`, and linked all 4 subdirectories from both via `cmd /c mklink /J <link> <target>`.
3. Verified cross-account read/write visibility through both junctions (`acct_a` appended to `brain/child-1/note.txt`, `acct_b` read it and created `conversations/from-b.txt`, `acct_a` read it; `realpathSync` resolved both to `<canonical_shared>`).
4. Tested metadata detection differences:
   - **Node `fs.lstatSync`:** `isSymbolicLink() == true`, `isDirectory() == false`.
   - **Rust `rustc 1.99.1` `std::fs::symlink_metadata`:** `file_type().is_symlink() == true`, `file_type().is_dir() == false` (while `metadata().is_dir() == true`).
   - **Invariant retained:** Always check **both** `symlink_metadata().file_type().is_symlink()` and `junction::exists(path)` and unlink via `junction::delete(path)` / `remove_dir(path)` before `remove_dir_all` (because `rust-version = "1.89"` and older Windows stdlib semantics did not classify NTFS mount points as `is_symlink() == true`).
5. Unlinked `acct_a`'s 4 junctions via `cmd /c rmdir <junction>` and deleted `acct_a` recursively (`acct_a` removed, `acctAExistsAfterDelete: false`).
6. Verified `<canonical_shared>` and `acct_b` retained 100% of files and data intact.

### 2. Verified Share-vs-Private Directory Layout
Cross-verified against `AntigravitySessionFiles.ts`, `AntigravityProfilePaths.ts`, `antigravityAuthSupport.ts`, `AntigravitySkills.ts`, `antigravityUsageReader.ts`, and `agy 1.5.16` runtime behavior:

| Path (under `<account_home>`) | Placement | Mechanism / Rationale |
| --- | --- | --- |
| `antigravity-acp/conversations/` | **Shared** (`canonical_shared_root`) | POSIX symlink / Windows NTFS junction. Holds `<sessionId>.db` (+ WAL/SHM/journal). Required for cross-account `session/resume` and T3 `AntigravityTurnOutcome` / `AntigravitySessionFiles`. |
| `antigravity-acp/brain/` | **Shared** (`canonical_shared_root`) | POSIX symlink / Windows NTFS junction. Holds per-session artifacts & subagent `.system_generated/logs/transcript.jsonl` (`AntigravityChildWork.ts`). |
| `antigravity-acp/annotations/` | **Shared** (`canonical_shared_root`) | POSIX symlink / Windows NTFS junction. Holds `<sessionId>.pbtxt` (`AntigravitySessionFiles.ts:163`). |
| `antigravity-acp/implicit/` | **Shared** (`canonical_shared_root`) | POSIX symlink / Windows NTFS junction. Holds implicit state `.pb` files. |
| `antigravity-acp/conversation_summaries.db` | **Private per account** | Empirical log (`reconcile_summaries.go:94`, `store_client.go:714`): `agy` reconciles this SQLite index from `conversations/*.db` on startup. Sharing would cause concurrent SQLite writes/stale `not_fully_idle` flags across accounts. (`antigravityUsageReader.ts:283` ignores it.) |
| `antigravity-acp/jetski_state.pbtxt` | **Private per account** | Stores per-instance `installation_uuid`, onboarding steps, and migration status (`migrations: { 3, 4, 5, 11 }`). |
| `antigravity-acp/jetbox_summaries_proto.pb` | **Private per account** | Legacy summary index artifact (not emitted by `1.5.16`, kept private if created by other releases for the same reason as `conversation_summaries.db`). |
| `antigravity-acp/antigravity-oauth-token`, `acp_token.json` | **Private per account** | Per-account credentials owned exclusively by `agy` (never parsed/read by proxy). |
| `antigravity-acp/settings.json` | **Private per account** | `{"auth":{"type":"oauth-personal"}}\n` written per account. |
| `antigravity-acp/installation_id` | **Private per account** | Per-profile UUID generated by `agy`. |
| `antigravity-acp/cache/`, `log/`, `crashes/`, `mcp/`, `builtin/` | **Private per account** | Process-specific logs, crash files, unpacked `builtin/` assets, and per-account MCP state (`AntigravityAcpSupport.ts:599`). |
| `usage-home/` | **Private per account** | Ephemeral `HOME`/`USERPROFILE` scratch root for `agy usage --json`; token copied atomically `0o600` and deleted via RAII drop guard (`antigravityUsageLimits.ts:133-170`). |
| `config/skills/`, `antigravity-cli/skills/` | **Linked from `~/.gemini`** | POSIX symlink / Windows NTFS junction (after clearing empty dirs / dangling links). |
| `config/skills.json`, `config/mcp_config.json`, `AGENTS.md`, `GEMINI.md` | **Linked / Managed copy from `~/.gemini`** | POSIX symlink on Unix; `.t3-rule-copies.json` hash-tracked copy on Windows (clearing `agy`'s 0-byte `mcp_config.json` placeholder first, and never writing into `<t3_profile>/config/`). |
| `config/plugins/` (and `config/config.json`, `config/.migrated`) | **Private per account** (default) | `agy 1.5.16` runs startup migrations (`MIGRATION_ID_PLUGIN_ENABLEMENT`, `MIGRATION_ID_BUILTIN_SIDECARS_TO_PLUGINS`), seeds `config/config.json`, and tracks plugin auth (`connector.go:108`); keeping `config/plugins/` private avoids concurrent mutation and plugin auth cross-contamination (`AntigravitySkills.ts:485-527`). |

---

## Spike 0.3 — T3 Code Dual-Mode Contract Verification

Cross-verified directly against `t3code/` source files:

1. **`isAntigravityCli` Filename Gate & Windows Binary Requirement:**
   - `t3code/apps/server/src/provider/AntigravityInstallation.ts:170-174` (lines 578, 599):
     ```ts
     /^(?:agy|antigravity)(?:\.(?:exe|cmd|bat))?$/iu
     ```
     Tested against `candidate` and `realPath(candidate)` basename (`cliExecutableName` at line 200: `agy.exe` on `win32`, `antigravity` on Unix).
   - `t3code/packages/provider-acp-registry/src/server/adapter.ts:201-205, 279-281, 320-323`:
     ```ts
     /^(?:agy|antigravity)(?:\.(?:exe|cmd|bat))?$/i
     ```
     Enables `wakeOnDetachedRequest: true`, `replyEndsWithUsageUpdate: true`, `deferMcpTools: "proxy"`, `enablePostSettleContinuation`, and `deferFinalizeForBackgroundWork` in Local ACP mode.
   - `t3code/packages/provider-acp-registry/src/server/AcpRegistrySupport.ts:2048-2057`:
     `validateLocalExecutable` rejects `/\.(?:cmd|bat)$/iu` on `win32`. Therefore `<data_dir>/bin/agy.exe` (Windows) and `<data_dir>/bin/agy` (Unix) MUST be a real compiled executable (hardlink, symlink, or auto-refreshed binary copy of `agy-acp-proxy`), never a `.cmd`/`.bat` wrapper.

2. **`antigravityManagedPath` Realpath & Non-Symlink Constraint (`conversations/` & `brain/`):**
   - `t3code/apps/server/src/provider/acp/AntigravityProfilePaths.ts:11-37`:
     Walks every segment below `profileRoot = realpath(profileDirectory)`, calling `lstat(current)` at each step, rejecting if `info.isSymbolicLink()` (which on Node/libuv Windows is `true` for both symlinks and NTFS junctions) or wrong file/dir type, and asserting `realpath(current) === current`.
   - Enforced on `["antigravity-acp", "conversations", "<sessionId>.db"]` (`AntigravityTurnOutcome.ts:327,330,376`, `AntigravitySessionFiles.ts:64`) and `["antigravity-acp", "brain", childId, ".system_generated", "logs", "transcript.jsonl"]` + `realpath(logUri) === expected` (`AntigravityChildWork.ts:951,972,1047,...`).
   - **Alignment rule:** In T3 Drop-In mode, `<t3_profile_dir>/antigravity-acp/{conversations,brain,annotations,implicit}` MUST be real directories (not links). Set `canonical_shared_root = <t3_profile_dir>/antigravity-acp` (keeping `t3_profile_dir = <t3_state>/providers/antigravity/<64-hex>` separate in config), and link all proxy-managed account homes `<data_dir>/accounts/<short_id>/antigravity-acp/{conversations,brain,annotations,implicit}` **into** `canonical_shared_root`. Also **never** link `mcp_config.json` or `hooks.json` into `<t3_profile_dir>/config/`, because `isAntigravityTextGenerationAvailable` (`AntigravityTextGeneration.ts:72-94`) disables Antigravity text generation whenever non-empty `hooks.json` or `mcp_config.json` exists there.

3. **Non-Secret Sentinel Rule (`antigravity-oauth-token`) & `$HOME`-Independent Usage Discovery:**
   - `t3code/apps/server/src/provider/antigravityUsageLimits.ts:132-209`:
     `makeAntigravityUsageProbe` checks `fs.exists(<t3_profile>/antigravity-acp/antigravity-oauth-token)` before running `agy usage --json`; if missing, it immediately reports `"Sign in with Google to see Antigravity limits."` without spawning the shim. When present, it copies the file (`0o600`) to `<t3_profile>/usage-home/.gemini/antigravity-cli/antigravity-oauth-token` and runs `<shim> usage --json` with `HOME`/`USERPROFILE=<t3_profile>/usage-home` and `HOMEDRIVE`/`HOMEPATH` stripped.
   - **Alignment rule:** Maintain the non-secret sentinel marker (`proxy-pool-managed\n`, `0o600` on Unix) at `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token` as authenticated pool count transitions `0 <-> >= 1` — **only** creating or removing it when absent or matching `proxy-pool-managed\n` verbatim (never overwriting or deleting an existing user credential). Correspondingly, `agy-acp-proxy usage --json` MUST resolve `<data_dir>` / daemon IPC via `AGY_ACP_PROXY_DATA_DIR`, the `.agy-acp-proxy-data-dir` sidecar beside `argv[0]`, or `$HOME`-independent platform runtime/cache dirs (never spawning a phantom daemon inside `usage-home`).

4. **`waitForAntigravityProfileMcpServers` Mtime Mirroring:**
   - `t3code/apps/server/src/provider/acp/AntigravityAcpSupport.ts:587-611`:
     Reads `<t3_profile>/config/mcp_config.json` and polls `fs.stat(<t3_profile>/antigravity-acp/mcp/<name>)` every `100 ms` up to `5 s` until every enabled server's `mtime >= spawnedAt`.
   - **Alignment rule:** Because upstream `agy` writes `<account_home>/antigravity-acp/mcp/<name>`, in Drop-In mode `proxy-session` watches `<account_home>/antigravity-acp/mcp/<name>` and mirrors/touches `<t3_profile_dir>/antigravity-acp/mcp/<name>` **only after** upstream updates it, and awaits Account B's `mcp/<name>` readiness on failover before sending the resumed prompt.

5. **`config_option_update`, `publishCatalog` & `discoverAcpRegistryModelOptions`:**
   - **Drop-In (`AntigravityDriver.ts:638-667`, `AntigravityProvider.ts:560-577`):** `publishCatalog` forks a listener passing `ConfigOptionsUpdated` to `onConfigOptionsUpdated(..., { fromCatalogProbe: true })`, then loops sequentially over every model calling `runtime.setModel(model.value)` to observe per-model `thought_level` options. Critically, `onConfigOptionsUpdated` during a live session (without `fromCatalogProbe`) **still replaces `state.draft.models`** (`AntigravityProvider.ts:567-575`).
   - **Local ACP (`probe.ts:432-489, 636-645, 683-689`):** `discoverAcpRegistryModelOptions` iterates offered models in concurrent batches of `MODEL_DISCOVERY_BATCH_SIZE = 24` with `MODEL_DISCOVERY_BATCH_TIMEOUT = "30 seconds"`, calling `runtime.setConfigOption(modelOption.id, modelId)` and verifying `currentModelId === modelId`, then resending `originalModelId` (`resendCurrentValue: true`). Line 683 explicitly treats `config_option_update` as replacing the full option set.
   - **Alignment rule:**
     1. Serve `session/set_config_option("model", X)` and legacy `session/set_model` instantaneously from daemon-cached `account_models`, returning updated `configOptions` AND emitting `session/update` (`config_option_update`) with `model.currentValue = X` and `X`'s cached `thought_level` option while deferring upstream switches until `session/prompt` (avoiding the 30 s batch timeout and avoiding extra `agy` spawns).
     2. During proxy-internal failover `session/resume` to Account B, suppress/rewrite Account B's `config_option_update` so Account B's partial model list does not overwrite T3's merged union model catalog.
