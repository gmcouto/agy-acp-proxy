# Contributing to `agy-acp-proxy`

Thank you for contributing to `agy-acp-proxy`! Please review the architectural invariants, crate boundaries, safety rules, and verification gates below before submitting a pull request.

High-level architecture lives in [docs/architecture.md](docs/architecture.md), and detailed engineering specifications and protocol references live in [AGENTS.md](AGENTS.md).

---

## Prerequisites

- **Rust toolchain:** Pinned in [rust-toolchain.toml](rust-toolchain.toml) (`1.99.1` with `rustfmt` and `clippy`; workspace `edition = "2024"`, `rust-version = "1.89"`).
- **Clone without submodules:**

  ```bash
  git clone https://github.com/gmcouto/agy-acp-proxy.git
  cd agy-acp-proxy
  ```

  *(Do **not** require `t3code/` submodule initialization for normal builds or CI. All tests run deterministically offline via `crates/mock-agy`.)*

- **Optional live CLI:** Official Antigravity CLI (`agy` `1.5.1+`, `1.5.22+` for proactive `agy usage --json`) is only needed if you want to run manual end-to-end checks against real Antigravity sessions.

---

## Critical Rule: `t3code/` Is Strictly Read-Only

The `t3code/` directory (`pingdotgg/t3code`) is a read-only protocol and architecture reference submodule:

- **NEVER** edit, format, lint, or commit patches inside `t3code/`.
- Keep `t3code/` excluded from Cargo workspaces, `rustfmt`, `clippy`, `cargo-deny`, and GitHub Actions checkouts (`submodules: false`).

---

## Workspace Crate Boundaries (Acyclic DAG)

Every internal crate dependency strictly points downward from a higher topological layer to a lower layer (see [AGENTS.md](AGENTS.md) §4). Never introduce upward or circular dependencies—place shared domain types, traits (`ControlPlane`, `AccountRouter`), and IPC DTOs in `crates/core`:

| Layer | Crate (`crates/<dir>`) | Package Name | Internal Dependencies |
| :---: | ---------------------- | ------------ | --------------------- |
| **5** | `cli` | `agy-acp-proxy` | `daemon`, `proxy-session`, `ipc`, `agy-runtime`, `storage` (read-only), `core` |
| **4** | `daemon` | `agy-proxy-daemon` | `router`, `quota`, `web-ui`, `ipc`, `acp-protocol`, `agy-runtime`, `storage`, `core` |
| **3** | `proxy-session` | `agy-proxy-session` | `quota`, `ipc`, `acp-protocol`, `agy-runtime`, `core` |
| **3** | `router` | `agy-proxy-router` | `quota`, `storage`, `core` |
| **2** | `quota` | `agy-proxy-quota` | `acp-protocol`, `agy-runtime`, `storage`, `core` |
| **1** | `acp-protocol` | `agy-proxy-acp-protocol` | `core` |
| **1** | `storage` | `agy-proxy-storage` | `core` |
| **1** | `agy-runtime` | `agy-proxy-runtime` | `core` |
| **1** | `ipc` | `agy-proxy-ipc` | `core` |
| **1** | `web-ui` | `agy-proxy-web-ui` | `core` |
| **0** | `core` | `agy-proxy-core` | *(none)* |
| **0** | `mock-agy` | `mock-agy` | *(none — standalone dev/test binary)* |

---

## Safety, Security & Cross-Platform Engineering Rules

1. **Zero `unsafe` code (`unsafe_code = "forbid"`):**
   - Root [Cargo.toml](Cargo.toml) enforces `[workspace.lints.rust] unsafe_code = "forbid"`.
   - Use safe OS/filesystem crates (`process-wrap`, `rustix`, `sysinfo`, `junction`, `etcetera`, `dunce`) rather than raw FFI.
2. **No `.unwrap()` or `.expect()` in production code:**
   - Propagate typed errors cleanly using `thiserror` / `anyhow`. All workspace crates must maintain zero `.unwrap()` / `.expect()` calls in non-test production code, enforced via crate-level `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` in `acp-protocol`, `cli`, `daemon`, `proxy-session`, `quota`, `router`, and `storage`.
3. **Never call `std::env::set_var` or `std::env::remove_var`:**
   - Process-wide environment mutation is `unsafe` in Rust 2024. Pass explicit environment maps/closures into testable helpers, and configure child processes with `Command::env` / `Command::env_clear`.
4. **Zero OAuth token or secret handling:**
   - Never read, parse, decrypt, refresh, store, or log `antigravity-oauth-token`, `acp_token.json`, `daemon.json` auth tokens, `#token=` URL fragments, or Google OAuth authorization redirect URLs/codes/`state`.
   - Treat `agy` OAuth files solely as opaque files owned by unmodified `agy`.
5. **Strict `stdout` purity in `acp` and `usage --json` modes:**
   - In `acp` mode, `stdout` is reserved exclusively for valid newline-delimited JSON-RPC 2.0 frames.
   - All logs, traces, and panic hooks must go to `stderr` or log files. Detached background daemons must spawn with `Stdio::null()`.
6. **Path canonicalization & Windows NTFS junction hygiene:**
   - Use `dunce::canonicalize` / `normalize_path_best_effort` for paths passed to external processes or persisted in SQLite (avoiding `\\?\` verbatim prefixes that break Python/PyInstaller).
   - On Windows, `std::fs::symlink_metadata().file_type().is_symlink()` returns **false** for NTFS directory junctions. Always check `junction::exists(path)` (and reparse point attributes) and delete junctions via `junction::delete(path)` / `remove_dir(path)` before calling `remove_dir_all`.
   - Scrub Google/Gemini environment variables case-insensitively (`eq_ignore_ascii_case`).
7. **Supply-chain policy ([deny.toml](deny.toml)):**
   - Keep `agy-acp-proxy` dual-licensed `MIT OR Apache-2.0`, allow only verified permissive transitive licenses, and keep **`openssl-sys` banned** so static Linux `musl` cross-builds stay clean.
8. **Web UI changes:**
   - `crates/web-ui/frontend/` uses zero-Node vanilla HTML, CSS, and ES modules embedded via `rust-embed`.
   - Visually inspect rendered screenshots before and after any Web UI/UX change across interactive states and viewports.

---

## Testing & Verification

Every PR must pass all workspace checks cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Optional supply-chain and advisory verification (also enforced in [ci.yml](.github/workflows/ci.yml)):

```bash
cargo deny check licenses bans
cargo audit
```

### Testing with `mock-agy`

All integration and end-to-end tests run offline against `crates/mock-agy`:

- `crates/mock-agy` has zero internal workspace dependencies and simulates `agy --version`, `agy acp --login`, `agy usage --json`, Generation 1/2 ACP sessions, prompt steering, `refusal`, `end_turn` + `step_type = 17`, `404` entitlement vs. transient errors, `INVALID_THINKING_SIGNATURE`, `VALIDATION_REQUIRED`, `-32000`/`SUBSCRIPTION_REQUIRED`, and `mcp/` mtime updates.
- `crates/mock-agy/tests/smoke.rs` ensures `cargo test --workspace` always compiles the `mock-agy` binary.
- Downstream crates resolve the test binary through `agy_proxy_core::resolve_mock_agy_bin()` (behind `feature = "test-support"`), which uses a `OnceLock`-guarded `cargo build --bin mock-agy` fallback (`CARGO_TARGET_DIR`-aware) so single-crate runs (`cargo test -p agy-proxy-session`) also work seamlessly.

---

## Commit & Pull Request Guidelines

- **Conventional Commits:** Prefix commit messages cleanly (`feat:`, `fix:`, `docs:`, `ci:`, `refactor:`, `test:`).
- **Keep diffs focused:** Avoid unrelated formatting churn and never commit test `.db` artifacts, local credentials, or edits inside `t3code/`.
- **Licensing:** By submitting a contribution, you agree that your contribution is dual-licensed under **MIT** and **Apache-2.0** ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
