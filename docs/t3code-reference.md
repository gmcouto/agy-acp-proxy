# Upstream `pingdotgg/t3code` Reference

`agy-acp-proxy` tracks the upstream [pingdotgg/t3code](https://github.com/pingdotgg/t3code) repository as our compatibility reference for T3 Code's Antigravity provider and ACP integration—without embedding `t3code` as a git submodule.

## Last Verified Upstream Commit

| Field | Value |
| ----- | ----- |
| **Repository** | `https://github.com/pingdotgg/t3code` |
| **Commit** | `62c98d9d50631f8b29c6eada597fd7425e219884` |
| **Commit Date** | `2026-12-03` (`2026-12-03 15:51:54 -0800`) |
| **Commit Subject** | `fix(acp): long sign-in errors no longer end with a broken character (#48381)` |
| **Snapshot Tree** | https://github.com/pingdotgg/t3code/tree/62c98d9d50631f8b29c6eada597fd7425e219884 |
| **Diff to `main`** | https://github.com/pingdotgg/t3code/compare/62c98d9d50631f8b29c6eada597fd7425e219884...main |

## Periodic Update Procedure

Periodically check upstream `pingdotgg/t3code` for Antigravity or ACP compatibility changes and update the pinned commit above:

1. **Inspect upstream changes since the pinned commit:**
   - Open the **Diff to `main`** link above, or inspect via GitHub CLI:
     ```bash
     gh api "repos/pingdotgg/t3code/compare/62c98d9d50631f8b29c6eada597fd7425e219884...main" \
       --jq '.files[].filename' | grep -E '(antigravity|Antigravity|provider-acp|effect-acp)'
     ```
2. **Review changes in key protocol/provider paths** (see full file map in [AGENTS.md](../AGENTS.md#3-ground-truth-reference-map-upstream-pingdotggt3code)):
   - `apps/server/src/provider/antigravityAuthSupport.ts`
   - `apps/server/src/provider/antigravityUsageLimits.ts`
   - `apps/server/src/provider/AntigravityInstallation.ts`
   - `apps/server/src/provider/AntigravityAuth.ts` & `AntigravityProvider.ts`
   - `apps/server/src/provider/Drivers/AntigravityDriver.ts`, `AntigravitySkills.ts`, `AntigravityUsage.ts`
   - `apps/server/src/provider/acp/Antigravity*.ts`
   - `apps/server/src/orchestration-v2/Adapters/AntigravityAdapterV2.ts`
   - `apps/server/src/textGeneration/AntigravityTextGeneration.ts`
   - `packages/provider-acp/` & `packages/provider-acp-registry/`
   - `packages/effect-acp/`
3. **Apply any required proxy compatibility updates** and verify `cargo fmt`, `cargo clippy`, and `cargo test --workspace`.
4. **Update this file** (`Commit`, `Commit Date`, `Commit Subject`, `Snapshot Tree`, `Diff to main`, and the `gh api` example) along with any changed notes in [AGENTS.md](../AGENTS.md).
