//! Subprocess binary tests for `agy-acp-proxy` verifying `--version`, fail-fast
//! `AGY_ACP_PROXY_ACTIVE=1` self-recursion guard, `usage --json` non-spawning guard inside
//! `usage-home`, and read-only offline `doctor --json`.

use std::fs;
use std::path::Path;
use std::process::Command;

use agy_proxy_core::{
    AGY_ACP_PROXY_ACTIVE_ENV, AGY_ACP_PROXY_DATA_DIR_ENV, ANTIGRAVITY_APP_DATA_DIR, AccountId,
    AccountRecord, AuthStatus, DATA_DIR_SIDECAR_FILENAME, DaemonDiscoveryInfo, DaemonSettingsPatch,
    DoctorCheckStatus, DoctorReport, OAUTH_TOKEN_FILENAME, PROXY_BINARY_VERSION, UsageCliOutput,
    account_home_dir, bin_dir, resolve_mock_agy_bin, tmp_root,
};
use agy_proxy_daemon::{DaemonConfig, DaemonService};
use agy_proxy_ipc::{RuntimePaths, write_daemon_info_atomic};
use chrono::Utc;
use tempfile::TempDir;

fn proxy_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_agy-acp-proxy"))
}

fn shim_filename() -> &'static str {
    if cfg!(windows) { "agy.exe" } else { "agy" }
}

#[test]
fn version_flag_prints_expected_banner() {
    let out = Command::new(proxy_bin())
        .arg("--version")
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .output()
        .expect("run --version");

    assert!(out.status.success(), "status={:?}", out.status);
    assert!(out.stderr.is_empty(), "unexpected stderr: {:?}", out.stderr);
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert_eq!(
        stdout.trim(),
        format!("agy-acp-proxy {PROXY_BINARY_VERSION}")
    );
}

#[test]
fn recursive_env_guard_exits_nonzero_on_stderr_with_zero_stdout() {
    for args in [
        vec!["--version"],
        vec!["acp"],
        vec!["usage", "--json"],
        vec!["doctor", "--json"],
    ] {
        let out = Command::new(proxy_bin())
            .args(&args)
            .env(AGY_ACP_PROXY_ACTIVE_ENV, "1")
            .output()
            .expect("spawn recursive invocation");

        assert!(
            !out.status.success(),
            "recursive invocation for {args:?} must fail"
        );
        assert!(
            out.stdout.is_empty(),
            "recursive invocation for {args:?} leaked stdout: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("AGY_ACP_PROXY_ACTIVE=1"),
            "expected recursion guard message on stderr for {args:?}, got: {stderr}"
        );
    }
}

#[test]
fn usage_json_refuses_phantom_daemon_spawn_when_home_points_to_usage_home() {
    let tmp = TempDir::new().expect("tempdir");
    let usage_home = tmp.path().join("t3-profile").join("usage-home");
    fs::create_dir_all(&usage_home).expect("mkdir usage-home");

    let out = Command::new(proxy_bin())
        .args(["usage", "--json"])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .env_remove(AGY_ACP_PROXY_DATA_DIR_ENV)
        .env("HOME", &usage_home)
        .env("USERPROFILE", &usage_home)
        .env("LOCALAPPDATA", usage_home.join("local"))
        .env("XDG_DATA_HOME", usage_home.join("xdg-data"))
        .env("XDG_RUNTIME_DIR", usage_home.join("xdg-runtime"))
        .output()
        .expect("run usage --json");

    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stdout.is_empty(),
        "expected zero stdout on unsigned-in usage --json, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim(),
        "Error: Please sign in to view account usage."
    );

    // Must never initialize proxy.db, daemon.lock, or runtime artifacts inside usage-home.
    let entries: Vec<_> = fs::read_dir(&usage_home)
        .expect("readdir usage-home")
        .filter_map(Result::ok)
        .collect();
    assert!(
        entries.is_empty(),
        "expected usage-home to remain completely untouched, found: {entries:?}"
    );
}

#[test]
fn offline_doctor_json_runs_readonly_without_creating_db_and_reports_local_checks() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("isolated-pool");
    fs::create_dir_all(&data_dir).expect("mkdir data_dir");

    // Place mock-agy on PATH as `agy[.exe]` so `agy_binary` resolves cleanly.
    let mock_bin_dir = tmp.path().join("mock-path");
    fs::create_dir_all(&mock_bin_dir).expect("mkdir mock-path");
    let mock_src = resolve_mock_agy_bin().expect("resolve mock-agy");
    let agy_on_path = mock_bin_dir.join(shim_filename());
    fs::copy(&mock_src, &agy_on_path).expect("copy mock-agy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&agy_on_path, fs::Permissions::from_mode(0o755))
            .expect("chmod mock agy");
    }

    let scenario_path = tmp.path().join("scenario.json");
    fs::write(&scenario_path, br#"{"version":"1.5.22"}"#).expect("write scenario");

    // Create a mismatched shim binary copy and a dead-PID temp artifact to verify detection.
    let shim_dir = bin_dir(&data_dir);
    fs::create_dir_all(&shim_dir).expect("mkdir bin");
    fs::write(shim_dir.join(shim_filename()), b"mismatched-shim-bytes").expect("write stale shim");
    fs::write(
        shim_dir.join(DATA_DIR_SIDECAR_FILENAME),
        format!("{}\n", data_dir.display()),
    )
    .expect("write sidecar");

    let stale_old_dir = tmp_root(&data_dir).join("999999-old.old-dead");
    fs::create_dir_all(&stale_old_dir).expect("mkdir stale tmp");
    fs::write(stale_old_dir.join("unpack.bin"), vec![b'Z'; 2048]).expect("write stale file");

    let path_env = std::env::join_paths([mock_bin_dir]).expect("join PATH");
    let out = Command::new(proxy_bin())
        .args([
            "--data-dir",
            data_dir.to_string_lossy().as_ref(),
            "doctor",
            "--json",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .env("PATH", path_env)
        .env("MOCK_AGY_SCENARIO", &scenario_path)
        .output()
        .expect("run doctor --json");

    assert!(
        out.status.success(),
        "doctor --json should succeed with warnings only; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !data_dir.join("proxy.db").exists(),
        "offline doctor must never create proxy.db"
    );

    let report: DoctorReport =
        serde_json::from_slice(&out.stdout).expect("parse DoctorReport JSON");
    assert_eq!(report.agy_version.as_deref(), Some("1.5.22"));
    assert!(report.proactive_usage_supported);

    let shim_check = report
        .checks
        .iter()
        .find(|c| c.name == "shim_binary")
        .expect("shim_binary check");
    assert_eq!(shim_check.status, DoctorCheckStatus::Warn);

    let stale_tmp_check = report
        .checks
        .iter()
        .find(|c| c.name == "stale_temp_dirs")
        .expect("stale_temp_dirs check");
    assert_eq!(stale_tmp_check.status, DoctorCheckStatus::Warn);
    assert!(stale_tmp_check.message.contains("2048 byte(s)"));
}

#[tokio::test]
async fn usage_json_resolves_sidecar_under_usage_home_and_keeps_uninitialized_blocked() {
    let tmp = TempDir::new().expect("tempdir");
    let usage_home = tmp.path().join("t3-profile").join("usage-home");
    let real_pool = usage_home.join("real-pool");
    let local_app_data = usage_home.join("local");
    let xdg_data_home = usage_home.join("xdg-data");
    fs::create_dir_all(&real_pool).expect("mkdir real_pool");
    fs::create_dir_all(&local_app_data).expect("mkdir local");
    fs::create_dir_all(&xdg_data_home).expect("mkdir xdg");

    // 1. Install the shim and sidecar pointing to `<real_pool>`.
    let install_out = Command::new(proxy_bin())
        .args([
            "--data-dir",
            real_pool.to_string_lossy().as_ref(),
            "install-shim",
            "--json",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .output()
        .expect("run install-shim");
    assert!(
        install_out.status.success(),
        "install-shim failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    let installed_shim = bin_dir(&real_pool).join(shim_filename());
    assert!(installed_shim.exists());

    // 2. While pool is uninitialized, invoking the shim via `usage --json` under `HOME=<usage-home>`
    //    MUST still fail with exit 1 and NEVER spawn a phantom daemon or create `proxy.db`.
    let uninit_shim = installed_shim.clone();
    let uninit_usage_home = usage_home.clone();
    let uninit_local = local_app_data.clone();
    let uninit_xdg = xdg_data_home.clone();
    let uninit_out = tokio::task::spawn_blocking(move || {
        Command::new(&uninit_shim)
            .args(["usage", "--json"])
            .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .env_remove(AGY_ACP_PROXY_DATA_DIR_ENV)
            .env("HOME", &uninit_usage_home)
            .env("USERPROFILE", &uninit_usage_home)
            .env("LOCALAPPDATA", &uninit_local)
            .env("XDG_DATA_HOME", &uninit_xdg)
            .output()
    })
    .await
    .expect("join uninit")
    .expect("run uninit shim");
    assert_eq!(uninit_out.status.code(), Some(1));
    assert!(uninit_out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&uninit_out.stderr).trim(),
        "Error: Please sign in to view account usage."
    );
    assert!(!real_pool.join("proxy.db").exists());
    assert!(!local_app_data.join("agy-acp-proxy").exists());
    assert!(!xdg_data_home.join("agy-acp-proxy").exists());

    // 3. Start a live daemon for `<real_pool>` with mock-agy + 1 authenticated account and verify
    //    the shim resolves `<real_pool>` via `.agy-acp-proxy-data-dir` even under `HOME=<usage-home>`.
    let mock_bin_dir = tmp.path().join("mock-bin");
    fs::create_dir_all(&mock_bin_dir).expect("mkdir mock-bin");
    let mock_src = resolve_mock_agy_bin().expect("resolve mock-agy");
    let mock_agy = mock_bin_dir.join(shim_filename());
    fs::copy(&mock_src, &mock_agy).expect("copy mock-agy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&mock_agy, fs::Permissions::from_mode(0o755)).expect("chmod mock agy");
    }

    let scenario_path = tmp.path().join("usage-scenario.json");
    fs::write(
        &scenario_path,
        br#"{"version":"1.5.22","usage":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.8,"reset_time":"2026-12-08T10:00:00Z"}]}]}}"#,
    )
    .expect("write scenario");

    let mut base_env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let key = k.into_string().ok()?;
            let val = v.into_string().ok()?;
            if key.eq_ignore_ascii_case("PATH")
                || key.eq_ignore_ascii_case("MOCK_AGY_SCENARIO")
                || key.eq_ignore_ascii_case(AGY_ACP_PROXY_ACTIVE_ENV)
            {
                return None;
            }
            Some((key, val))
        })
        .collect();
    base_env.push((
        "PATH".to_owned(),
        std::env::join_paths([&mock_bin_dir])
            .expect("join PATH")
            .to_string_lossy()
            .into_owned(),
    ));
    base_env.push((
        "MOCK_AGY_SCENARIO".to_owned(),
        scenario_path.to_string_lossy().into_owned(),
    ));

    let mut cfg = DaemonConfig::new(&real_pool);
    cfg.enable_web_ui = false;
    cfg.enable_quota_scheduler = false;
    cfg.t3_state_dir = Some(tmp.path().join("empty-t3-state"));
    cfg.user_gemini_dir = Some(tmp.path().join("empty-user-gemini"));
    cfg.base_env = Some(base_env);

    let daemon = DaemonService::start(cfg).await.expect("start daemon");
    daemon
        .control_plane()
        .update_settings(DaemonSettingsPatch {
            agy_binary_path: Some(Some(mock_agy)),
            ..Default::default()
        })
        .await
        .expect("set agy binary");

    let acct_id = AccountId::from("acct-sidecar-1");
    let acct_home = account_home_dir(&real_pool, &acct_id);
    let acp_dir = acct_home.join(ANTIGRAVITY_APP_DATA_DIR);
    fs::create_dir_all(&acp_dir).expect("mkdir acct acp dir");
    fs::write(acp_dir.join(OAUTH_TOKEN_FILENAME), b"mock-opaque-token").expect("write mock token");
    let now = Utc::now();
    daemon
        .state()
        .storage
        .insert_account(AccountRecord {
            id: acct_id,
            label: "Sidecar Account".to_owned(),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: None,
            detected_tier: None,
            gemini_home: acct_home,
            priority_rank: 0,
            enabled: true,
            auth_status: AuthStatus::Authenticated,
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert account");

    // Re-run `install-shim` via `proxy_bin()` so the shim points to `agy-acp-proxy` rather than
    // the test-runner binary refreshed by `DaemonService::start`'s `current_exe()`.
    let refresh_out = Command::new(proxy_bin())
        .args([
            "--data-dir",
            real_pool.to_string_lossy().as_ref(),
            "install-shim",
            "--json",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .output()
        .expect("refresh shim to proxy_bin");
    assert!(
        refresh_out.status.success(),
        "refresh install-shim failed: {}",
        String::from_utf8_lossy(&refresh_out.stderr)
    );

    let live_shim = installed_shim.clone();
    let live_usage_home = usage_home.clone();
    let live_local = local_app_data.clone();
    let live_xdg = xdg_data_home.clone();
    let live_out = tokio::task::spawn_blocking(move || {
        Command::new(&live_shim)
            .args(["usage", "--json"])
            .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .env_remove(AGY_ACP_PROXY_DATA_DIR_ENV)
            .env("HOME", &live_usage_home)
            .env("USERPROFILE", &live_usage_home)
            .env("LOCALAPPDATA", &live_local)
            .env("XDG_DATA_HOME", &live_xdg)
            .output()
    })
    .await
    .expect("join live")
    .expect("run live shim");

    assert!(
        live_out.status.success(),
        "shim usage --json failed: stderr={}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let parsed: UsageCliOutput =
        serde_json::from_slice(&live_out.stdout).expect("parse UsageCliOutput JSON");
    assert_eq!(parsed.status, "SUCCESS");
    assert_eq!(parsed.command.name, "usage");
    assert!(!parsed.command.data.groups.is_empty());
    assert!(!local_app_data.join("agy-acp-proxy").exists());
    assert!(!xdg_data_home.join("agy-acp-proxy").exists());

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[test]
fn daemon_status_json_clears_stale_discovery_fields_when_not_locked() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("crashed-pool");
    fs::create_dir_all(&data_dir).expect("mkdir data_dir");

    let runtime_paths = RuntimePaths::resolve(&data_dir).expect("resolve runtime paths");
    runtime_paths.ensure_runtime_dir().expect("mkdir runtime");
    let stale_info = DaemonDiscoveryInfo {
        protocol_version: 1,
        binary_version: "0.1.0-crashed".to_owned(),
        pid: 888_888,
        data_dir: runtime_paths.data_dir.clone(),
        data_dir_hash: runtime_paths.data_dir_hash.clone(),
        ipc_endpoint: r"\\.\pipe\stale-pipe".to_owned(),
        auth_token: "stale-secret-token".to_owned(),
        web_ui_url: "http://127.0.0.1:4242/#token=stale-secret-token".to_owned(),
        started_at: Utc::now(),
    };
    write_daemon_info_atomic(&runtime_paths, &stale_info).expect("write stale daemon.json");

    let out = Command::new(proxy_bin())
        .args([
            "--data-dir",
            data_dir.to_string_lossy().as_ref(),
            "daemon",
            "status",
            "--json",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .output()
        .expect("run daemon status --json");

    assert!(
        out.status.success(),
        "daemon status --json failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains("stale-secret-token"));
    assert!(!stdout_str.contains("888888"));
    assert!(!stdout_str.contains("stale-pipe"));

    let val: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse status JSON");
    assert_eq!(val["running"], serde_json::json!(false));
    assert_eq!(val["lock_held"], serde_json::json!(false));
    assert!(val["pid"].is_null(), "stale pid must be null: {val}");
    assert!(
        val["binary_version"].is_null(),
        "stale binary_version must be null: {val}"
    );
    assert!(
        val["protocol_version"].is_null(),
        "stale protocol_version must be null: {val}"
    );
    assert!(
        val["ipc_endpoint"].is_null(),
        "stale ipc_endpoint must be null: {val}"
    );
    assert!(
        val["web_ui_url"].is_null(),
        "stale web_ui_url must be null: {val}"
    );
    assert!(
        val["started_at"].is_null(),
        "stale started_at must be null: {val}"
    );
}

#[test]
fn cli_ui_no_open_print_url_with_host_0_0_0_0_starts_and_prints_reachable_url() {
    use std::fs::File;
    use std::process::Stdio;

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("ui-host-pool");
    fs::create_dir_all(&data_dir).expect("mkdir");

    // Capture stdout/stderr via files rather than anonymous pipes so Windows detached-daemon
    // handle inheritance cannot block waiting for pipe EOF.
    let stdout_path = tmp.path().join("ui.stdout");
    let stderr_path = tmp.path().join("ui.stderr");
    let stdout_file = File::create(&stdout_path).expect("create stdout file");
    let stderr_file = File::create(&stderr_path).expect("create stderr file");

    let status = Command::new(proxy_bin())
        .args([
            "--data-dir",
            data_dir.to_string_lossy().as_ref(),
            "ui",
            "--no-open",
            "--print-url",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .status()
        .expect("run ui --no-open --print-url --host 0.0.0.0");

    // Also verify dynamically rebinding the now-running daemon back to 127.0.0.1.
    let rebind_stdout_path = tmp.path().join("rebind.stdout");
    let rebind_stderr_path = tmp.path().join("rebind.stderr");
    let rebind_status = Command::new(proxy_bin())
        .args([
            "--data-dir",
            data_dir.to_string_lossy().as_ref(),
            "ui",
            "--no-open",
            "--print-url",
            "--host",
            "127.0.0.1",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .stdout(Stdio::from(
            File::create(&rebind_stdout_path).expect("create rebind stdout"),
        ))
        .stderr(Stdio::from(
            File::create(&rebind_stderr_path).expect("create rebind stderr"),
        ))
        .status()
        .expect("run ui --host 127.0.0.1");

    // Always clean up the auto-started daemon even if assertions fail.
    let stop_status = Command::new(proxy_bin())
        .args([
            "--data-dir",
            data_dir.to_string_lossy().as_ref(),
            "daemon",
            "stop",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .status();

    let stdout_str = fs::read_to_string(&stdout_path).unwrap_or_default();
    let stderr_str = fs::read_to_string(&stderr_path).unwrap_or_default();
    assert!(
        status.success(),
        "ui --host 0.0.0.0 failed: stdout={stdout_str} stderr={stderr_str}"
    );
    let printed = stdout_str.trim();
    assert!(
        printed.starts_with("http://") && printed.contains("/#token="),
        "expected tokenized HTTP URL, got: {printed:?}"
    );
    assert!(
        !printed.starts_with("http://0.0.0.0:"),
        "printed URL must advertise a reachable IP, never 0.0.0.0: {printed:?}"
    );

    let rebind_stdout = fs::read_to_string(&rebind_stdout_path).unwrap_or_default();
    let rebind_stderr = fs::read_to_string(&rebind_stderr_path).unwrap_or_default();
    assert!(
        rebind_status.success(),
        "ui --host 127.0.0.1 rebind failed: stdout={rebind_stdout} stderr={rebind_stderr}"
    );
    assert!(
        rebind_stdout.trim().starts_with("http://127.0.0.1:") && rebind_stdout.contains("/#token="),
        "expected rebound loopback URL, got: {rebind_stdout:?}"
    );

    assert!(
        stop_status.is_ok_and(|s| s.success()),
        "expected daemon stop to succeed cleanly"
    );
}
