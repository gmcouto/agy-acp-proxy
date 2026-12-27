# Upstream `pingdotgg/t3code` Reference

`agy-acp-proxy` tracks the upstream [pingdotgg/t3code](https://github.com/pingdotgg/t3code) repository as our compatibility reference for T3 Code's Antigravity provider and ACP integration—without embedding `t3code` as a git submodule.

## Last Verified Upstream Commit

| Field | Value |
| ----- | ----- |
| **Repository** | https://github.com/pingdotgg/t3code |
| **Commit** | `3633144be6d6d7f26581b35a65e9de26253f776e` |
| **Commit Date** | `2026-12-27` (`2026-12-27 08:20:31 -0800`) |
| **Commit Subject** | `fix(web): keep the Diff panel on the repository you choose (#66875)` |
| **Snapshot Tree** | https://github.com/pingdotgg/t3code/tree/3633144be6d6d7f26581b35a65e9de26253f776e |
| **Diff to `main`** | https://github.com/pingdotgg/t3code/compare/3633144be6d6d7f26581b35a65e9de26253f776e...main *(GitHub Compare caps at 300 files / 250 commits)* |

## Periodic Update Procedure

Periodically check upstream `pingdotgg/t3code` for Antigravity or ACP compatibility changes and update the pinned commit above:

1. **Inspect upstream changes since the pinned commit (without hitting GitHub's 300-file Compare cap):**
   Use a temporary blobless clone (downloads commit/tree metadata only, no working tree checkout) and diff the tracked paths directly:
   ```bash
   git clone --filter=blob:none --no-checkout https://github.com/pingdotgg/t3code.git /tmp/t3code-ref
   git -C /tmp/t3code-ref diff --name-only 3633144be6d6d7f26581b35a65e9de26253f776e..origin/main -- \
     apps/server/src/provider \
     apps/server/src/mcp \
     apps/server/src/orchestration-v2/Adapters \
     apps/server/src/textGeneration \
     packages/provider-acp \
     packages/provider-acp-registry \
     packages/effect-acp \
     docs/user
   ```
   Then inspect any changed files with `git -C /tmp/t3code-ref diff 3633144be6d6d7f26581b35a65e9de26253f776e..origin/main -- <path>` and delete `/tmp/t3code-ref` when finished.
2. **Review changes in key protocol/provider paths** (see full file map in [AGENTS.md](../AGENTS.md#3-ground-truth-reference-map-upstream-pingdotggt3code)):
   - `apps/server/src/provider/antigravityAuthSupport.ts`
   - `apps/server/src/provider/antigravityUsageLimits.ts`
   - `apps/server/src/provider/AntigravityInstallation.ts`, `VendorCliInstallation.ts`, `localBinaryProbe.ts`, `antigravityCliRelease.ts`, `ModelManifest.ts`, `model-manifest.json`
   - `apps/server/src/provider/AntigravityAuth.ts` & `AntigravityProvider.ts`
   - `apps/server/src/provider/Drivers/AntigravityDriver.ts`, `AntigravitySkills.ts`, `AntigravityUsage.ts`, `antigravityUsageReader.ts`
   - `apps/server/src/provider/acp/Antigravity*.ts` (including `AntigravityConfig.ts`, `AntigravityPromptFailure.ts`, `AntigravityTurnOutcome.ts`, `AntigravityAcpSupport.ts`, `AntigravityProtocol.ts`, `AntigravityChildWork.ts`, `AntigravitySessionFiles.ts`)
   - `apps/server/src/mcp/antigravityToolCall.ts`
   - `apps/server/src/orchestration-v2/Adapters/AntigravityAdapter.ts`
   - `apps/server/src/textGeneration/AntigravityTextGeneration.ts`
   - `packages/provider-acp/` & `packages/provider-acp-registry/`
   - `packages/effect-acp/`
   - `docs/user/providers-antigravity.md` & `docs/user/providers-acp.md`
3. **Apply any required proxy compatibility updates** and run the workspace checks:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. **Update this file** (`Commit`, `Commit Date`, `Commit Subject`, `Snapshot Tree`, `Diff to main`, and the `git diff` commands above) along with any changed notes in [AGENTS.md](../AGENTS.md).
