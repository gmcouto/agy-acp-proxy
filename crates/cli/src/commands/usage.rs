//! `agy-acp-proxy usage [--json]` command handler.

use std::path::{Path, PathBuf};
use std::time::Duration;

use agy_proxy_core::{
    AGY_ACP_PROXY_DATA_DIR_ENV, IpcClientRole, IpcRequest, IpcResponse, PoolUsageOutput,
    UsageCliOutput, read_sidecar_data_dir,
};
use agy_proxy_ipc::{RuntimePaths, is_daemon_lock_held, read_daemon_info};

use crate::cli::UsageArgs;
use crate::common::{
    CliExitError, connect_or_start_daemon, resolve_effective_data_dir, send_ipc,
    try_connect_running_daemon,
};

const USAGE_IPC_TIMEOUT: Duration = Duration::from_secs(30);
const USAGE_COLD_PROBE_WAIT_MS: u64 = 24_000;
const SIGN_IN_STDERR_MSG: &str = "Error: Please sign in to view account usage.";
const PROBE_FAILED_STDERR_MSG: &str =
    "Error: Could not read Antigravity limits. Refresh provider status to retry.";
const UNSUPPORTED_STDERR_MSG: &str = "Error: unexpected argument \"usage\".\nPrompts are read only from -p/--print, -i/--prompt-interactive, or stdin, so this argument would have been ignored.";

/// Runs `agy-acp-proxy usage [--json]`, resolving `<data_dir>` independently of `$HOME` and
/// never spawning a phantom daemon when uninitialized or pointed at a `usage-home` scratch root.
pub async fn run(args: UsageArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;
    let argv0 = std::env::args_os().next().map(PathBuf::from);
    let current_exe = std::env::current_exe().ok();
    let env_data_dir =
        std::env::var_os(AGY_ACP_PROXY_DATA_DIR_ENV).map(|v| v.to_string_lossy().into_owned());
    let has_explicit_or_env_or_sidecar = detect_explicit_env_or_sidecar_with(
        data_dir,
        env_data_dir.as_deref(),
        argv0.as_deref(),
        current_exe.as_deref(),
    );

    let runtime_paths = RuntimePaths::resolve(&resolved_data_dir)?;
    let lock_held = is_daemon_lock_held(&runtime_paths).unwrap_or(false);
    let discovery_present = read_daemon_info(&runtime_paths).ok().flatten().is_some();
    let has_live_daemon = lock_held && discovery_present;
    let has_initialized_db = resolved_data_dir.join("proxy.db").is_file();

    if !can_query_usage_pool(
        &resolved_data_dir,
        has_live_daemon,
        has_initialized_db,
        has_explicit_or_env_or_sidecar,
    ) {
        return Err(CliExitError::exact(1, SIGN_IN_STDERR_MSG).into());
    }

    let connected = if has_live_daemon {
        match try_connect_running_daemon(&runtime_paths, IpcClientRole::UsageProbe).await? {
            Some(conn) => conn,
            None if has_initialized_db => {
                connect_or_start_daemon(&resolved_data_dir, IpcClientRole::UsageProbe, None).await?
            }
            None => return Err(CliExitError::exact(1, SIGN_IN_STDERR_MSG).into()),
        }
    } else {
        connect_or_start_daemon(&resolved_data_dir, IpcClientRole::UsageProbe, None).await?
    };

    let resp = send_ipc(
        &connected.client,
        IpcRequest::GetPoolUsage {
            wait_for_cold_probe: true,
            max_wait_ms: USAGE_COLD_PROBE_WAIT_MS,
        },
        USAGE_IPC_TIMEOUT,
    )
    .await?;

    let output = match resp {
        IpcResponse::PoolUsage(output) => output,
        other => anyhow::bail!("unexpected daemon response to GetPoolUsage: {other:?}"),
    };

    emit_pool_usage_output(&output, args.json)
}

/// Returns `true` when `<data_dir>` was resolved from `--data-dir`, `AGY_ACP_PROXY_DATA_DIR`,
/// or a `.agy-acp-proxy-data-dir` sidecar beside `argv[0]` or `current_exe()`.
pub fn detect_explicit_env_or_sidecar_with(
    explicit_data_dir: Option<&Path>,
    env_data_dir: Option<&str>,
    argv0: Option<&Path>,
    current_exe: Option<&Path>,
) -> bool {
    if explicit_data_dir.is_some() {
        return true;
    }
    if env_data_dir.is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    if let Some(parent) = argv0
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        && read_sidecar_data_dir(parent).is_some()
    {
        return true;
    }
    if let Some(parent) = current_exe
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        && read_sidecar_data_dir(parent).is_some()
    {
        return true;
    }
    false
}

/// Gate preventing `usage --json` from spawning a phantom daemon when uninitialized or inside
/// T3 Code's ephemeral `usage-home` override.
pub fn can_query_usage_pool(
    data_dir: &Path,
    has_live_daemon: bool,
    has_initialized_db: bool,
    has_explicit_data_dir: bool,
) -> bool {
    if !has_live_daemon && !has_initialized_db {
        return false;
    }
    if !has_explicit_data_dir && !has_live_daemon && path_contains_usage_home(data_dir) {
        return false;
    }
    true
}

fn path_contains_usage_home(path: &Path) -> bool {
    path.components().any(|comp| {
        let lower = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        lower == "usage-home" || lower.starts_with("t3-agy-usage-")
    })
}

fn emit_pool_usage_output(output: &PoolUsageOutput, json: bool) -> anyhow::Result<()> {
    if !output.supported {
        return Err(CliExitError::exact(2, UNSUPPORTED_STDERR_MSG).into());
    }
    if !output.signed_in {
        return Err(CliExitError::exact(1, SIGN_IN_STDERR_MSG).into());
    }
    let Some(cli_output) = output.cli_output.as_ref() else {
        return Err(CliExitError::exact(1, PROBE_FAILED_STDERR_MSG).into());
    };

    if json {
        println!("{}", serde_json::to_string_pretty(cli_output)?);
    } else {
        print_human_usage(output, cli_output);
    }

    Ok(())
}

fn print_human_usage(output: &PoolUsageOutput, cli: &UsageCliOutput) {
    println!(
        "Pool Usage ({} account(s) included, computed at {})",
        output.accounts_included,
        output.computed_at.to_rfc3339()
    );
    for group in &cli.command.data.groups {
        let group_name = group.name.as_deref().unwrap_or("Antigravity");
        println!("\n[{group_name}]");
        if let Some(buckets) = &group.buckets {
            for bucket in buckets {
                let pct = bucket
                    .remaining_fraction
                    .map(|f| format!("{:.1}%", (f * 100.0).clamp(0.0, 100.0)))
                    .unwrap_or_else(|| "-".to_owned());
                let window = bucket.window.as_deref().unwrap_or("-");
                let reset = match bucket.reset_time.as_deref() {
                    Some("1970-01-01T00:00:00Z") | None => "untouched".to_owned(),
                    Some(ts) => ts.to_owned(),
                };
                println!(
                    "  {:<16} window={:<8} remaining={:<7} reset={}",
                    bucket.id, window, pct, reset
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phantom_daemon_guard_blocks_uninitialized_and_usage_home_paths() {
        let normal = Path::new("/home/alice/.local/share/agy-acp-proxy");
        assert!(!can_query_usage_pool(normal, false, false, false));
        assert!(can_query_usage_pool(normal, true, false, false));
        assert!(can_query_usage_pool(normal, false, true, false));

        let in_usage_home = Path::new(
            "/home/alice/.t3/userdata/providers/antigravity/abc/usage-home/.local/share/agy-acp-proxy",
        );
        assert!(!can_query_usage_pool(in_usage_home, false, false, false));
        assert!(!can_query_usage_pool(in_usage_home, false, true, false));
        assert!(can_query_usage_pool(in_usage_home, true, false, false));
    }

    #[test]
    fn emit_pool_usage_maps_unsupported_and_signed_out_to_exact_exit_codes() {
        let now = chrono::Utc::now();
        let unsupported = PoolUsageOutput {
            supported: false,
            signed_in: true,
            unsupported_reason: Some("old agy".to_owned()),
            accounts_included: 0,
            computed_at: now,
            cli_output: None,
        };
        let err_unsupported = emit_pool_usage_output(&unsupported, true)
            .expect_err("must fail")
            .downcast::<CliExitError>()
            .expect("CliExitError");
        assert_eq!(err_unsupported.code, 2);
        assert!(
            err_unsupported
                .message
                .contains("unexpected argument \"usage\"")
        );

        let signed_out = PoolUsageOutput {
            supported: true,
            signed_in: false,
            unsupported_reason: None,
            accounts_included: 0,
            computed_at: now,
            cli_output: None,
        };
        let err_signed_out = emit_pool_usage_output(&signed_out, true)
            .expect_err("must fail")
            .downcast::<CliExitError>()
            .expect("CliExitError");
        assert_eq!(err_signed_out.code, 1);
        assert_eq!(err_signed_out.message, SIGN_IN_STDERR_MSG);
    }

    #[test]
    fn emit_pool_usage_maps_signed_in_missing_buckets_to_probe_failed_not_sign_in() {
        let now = chrono::Utc::now();
        let probe_failed = PoolUsageOutput {
            supported: true,
            signed_in: true,
            unsupported_reason: None,
            accounts_included: 0,
            computed_at: now,
            cli_output: None,
        };

        for json in [true, false] {
            let err = emit_pool_usage_output(&probe_failed, json)
                .expect_err("signed-in missing buckets must fail with probeFailed error")
                .downcast::<CliExitError>()
                .expect("CliExitError");
            assert_eq!(err.code, 1);
            assert_eq!(err.message, PROBE_FAILED_STDERR_MSG);
            assert!(
                !err.message.to_ascii_lowercase().contains("please sign in"),
                "probe failure must not trigger T3 Code's sign-in gate: {}",
                err.message
            );
            assert!(
                !err.message.contains("unexpected argument \"usage\""),
                "probe failure must not trigger T3 Code's unsupported-version gate: {}",
                err.message
            );
        }
    }

    #[test]
    fn sidecar_detection_honors_argv0_and_current_exe_while_keeping_uninitialized_blocked() {
        use agy_proxy_core::{DATA_DIR_SIDECAR_FILENAME, resolve_data_dir_with};
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let usage_home = tmp.path().join("t3-profile").join("usage-home");
        let real_data_dir = usage_home.join("real-pool");
        let shim_bin_dir = tmp.path().join("shim-bin");
        let exe_fallback_dir = tmp.path().join("exe-bin");
        std::fs::create_dir_all(&usage_home).expect("mkdir usage-home");
        std::fs::create_dir_all(&real_data_dir).expect("mkdir real-pool");
        std::fs::create_dir_all(&shim_bin_dir).expect("mkdir shim-bin");
        std::fs::create_dir_all(&exe_fallback_dir).expect("mkdir exe-bin");

        let argv0_shim = shim_bin_dir.join("agy");
        let bare_argv0 = Path::new("agy");
        let fallback_exe = exe_fallback_dir.join("agy-acp-proxy");
        let fallback_default = usage_home.join("platform-default");

        // Without sidecar, env, or explicit flag -> false and uninitialized usage-home blocked.
        assert!(!detect_explicit_env_or_sidecar_with(
            None,
            None,
            Some(&argv0_shim),
            Some(&fallback_exe),
        ));
        assert!(!can_query_usage_pool(
            &fallback_default,
            false,
            false,
            false
        ));

        // Sidecar beside `argv[0]` (e.g. Unix symlink shim invocation under `HOME=<usage-home>`)
        // is detected even when `current_exe()` lives in a separate directory without a sidecar.
        std::fs::write(
            shim_bin_dir.join(DATA_DIR_SIDECAR_FILENAME),
            format!("{}\n", real_data_dir.display()),
        )
        .expect("write argv0 sidecar");

        let detected_argv0 = detect_explicit_env_or_sidecar_with(
            None,
            Some("   "),
            Some(&argv0_shim),
            Some(&fallback_exe),
        );
        assert!(detected_argv0);

        let resolved_via_sidecar =
            resolve_data_dir_with(None, Some(&shim_bin_dir), Some(&fallback_default))
                .expect("resolve sidecar");
        assert_eq!(
            resolved_via_sidecar,
            agy_proxy_core::normalize_path_best_effort(&real_data_dir).expect("normalize")
        );

        // Even with sidecar present, uninitialized `proxy.db` + no live daemon remains blocked!
        assert!(!can_query_usage_pool(
            &resolved_via_sidecar,
            false,
            false,
            detected_argv0
        ));
        // Once initialized (or live daemon), sidecar bypasses the `usage-home` path block.
        assert!(can_query_usage_pool(
            &resolved_via_sidecar,
            false,
            true,
            detected_argv0
        ));

        // When `argv[0]` has no parent directory (e.g. bare `agy` on PATH), fallback to `current_exe()`.
        std::fs::write(
            exe_fallback_dir.join(DATA_DIR_SIDECAR_FILENAME),
            format!("{}\n", real_data_dir.display()),
        )
        .expect("write current_exe sidecar");
        assert!(detect_explicit_env_or_sidecar_with(
            None,
            None,
            Some(bare_argv0),
            Some(&fallback_exe),
        ));

        // Phantom-daemon guard also blocks T3's new ephemeral `t3-agy-usage-*` temp home dirs.
        assert!(path_contains_usage_home(Path::new(
            "/tmp/t3-agy-usage-abc123/.local/share/agy-acp-proxy"
        )));
        assert!(!can_query_usage_pool(
            Path::new("/tmp/t3-agy-usage-abc123/.local/share/agy-acp-proxy"),
            false,
            true,
            false
        ));
    }
}
