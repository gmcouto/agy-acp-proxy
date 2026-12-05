//! Subprocess binary tests for `agy-acp-proxy` verifying `--version`, fail-fast
//! `AGY_ACP_PROXY_ACTIVE=1` self-recursion guard, `usage --json` non-spawning guard inside
//! `usage-home`, and read-only offline `doctor --json`.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use agy_proxy_core::{
    AGY_ACP_PROXY_ACTIVE_ENV, AGY_ACP_PROXY_DATA_DIR_ENV, ANTIGRAVITY_APP_DATA_DIR, AccountId,
    AccountRecord, AuthStatus, DATA_DIR_SIDECAR_FILENAME, DaemonDiscoveryInfo, DaemonSettings,
    DaemonSettingsPatch, DoctorCheckStatus, DoctorReport, OAUTH_TOKEN_FILENAME,
    PROXY_BINARY_VERSION, ProxySettings, ProxySettingsPatch, ProxyTestResult, UsageCliOutput,
    account_home_dir, bin_dir, resolve_mock_agy_bin, tmp_root,
};
use agy_proxy_daemon::{DaemonConfig, DaemonService};
use agy_proxy_ipc::{RuntimePaths, is_daemon_lock_held, write_daemon_info_atomic};
use agy_proxy_storage::StorageHandle;
use chrono::Utc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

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
        binary_fingerprint: None,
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

fn run_cli_with_stdin(
    data_dir: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> std::process::Output {
    let mut cmd = Command::new(proxy_bin());
    cmd.args(["--data-dir", data_dir.to_string_lossy().as_ref()])
        .args(args)
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn agy-acp-proxy");
    if let Some(bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(bytes).expect("write stdin bytes");
        drop(stdin);
    }
    child.wait_with_output().expect("wait agy-acp-proxy")
}

#[tokio::test]
async fn offline_config_get_proxy_show_and_doctor_never_start_daemon_create_db_or_leak_password() {
    let tmp = TempDir::new().expect("tempdir");
    let fresh_dir = tmp.path().join("fresh-pool");
    fs::create_dir_all(&fresh_dir).expect("mkdir fresh");
    let fresh_rt = RuntimePaths::resolve(&fresh_dir).expect("resolve fresh runtime paths");

    // 1. Completely fresh data_dir: `config get`, `config proxy show`, `config proxy show --json`
    //    must succeed offline without starting daemon or creating proxy.db.
    let get_out = run_cli_with_stdin(&fresh_dir, &["config", "get"], None);
    assert!(
        get_out.status.success(),
        "config get failed: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    let get_stdout = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_stdout.contains("proxy-enabled:               false"));
    assert!(get_stdout.contains("proxy-url:                   none"));
    assert!(get_stdout.contains("proxy-username:              none"));
    assert!(get_stdout.contains("proxy-password:              (none)"));
    assert!(
        get_stdout.contains("proxy-no-proxy:              (default: localhost, 127.0.0.1, ::1)")
    );
    assert!(get_stdout.contains("proxy-ca-cert:               none"));
    assert!(!fresh_dir.join("proxy.db").exists());
    assert!(!is_daemon_lock_held(&fresh_rt).expect("lock check"));

    let show_out = run_cli_with_stdin(&fresh_dir, &["config", "proxy", "show"], None);
    assert!(show_out.status.success());
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(show_stdout.contains("proxy-enabled:               false"));
    assert!(!fresh_dir.join("proxy.db").exists());
    assert!(!is_daemon_lock_held(&fresh_rt).expect("lock check"));

    let show_json_out =
        run_cli_with_stdin(&fresh_dir, &["config", "proxy", "show", "--json"], None);
    assert!(show_json_out.status.success());
    let parsed_proxy: ProxySettings =
        serde_json::from_slice(&show_json_out.stdout).expect("parse ProxySettings JSON");
    assert_eq!(parsed_proxy, ProxySettings::default());
    assert!(!fresh_dir.join("proxy.db").exists());
    assert!(!is_daemon_lock_held(&fresh_rt).expect("lock check"));

    // 2. Pre-seeded proxy.db with enabled proxy + saved password pointing to a closed loopback
    //    port: offline `config get`, `config proxy show`, and `doctor --json` perform ZERO network
    //    I/O, NEVER start daemon, and NEVER leak the plaintext password.
    let seeded_dir = tmp.path().join("seeded-pool");
    fs::create_dir_all(&seeded_dir).expect("mkdir seeded");
    let seeded_rt = RuntimePaths::resolve(&seeded_dir).expect("resolve seeded runtime paths");

    let closed_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind closed port");
    let closed_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);

    let mock_bin_dir = tmp.path().join("mock-bin");
    fs::create_dir_all(&mock_bin_dir).expect("mkdir mock-bin");
    let mock_src = resolve_mock_agy_bin().expect("resolve mock-agy");
    let mock_agy = mock_bin_dir.join(shim_filename());
    fs::copy(&mock_src, &mock_agy).expect("copy mock-agy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&mock_agy, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let secret_pw = "offline-top-secret-password-9876";
    let storage = StorageHandle::open(seeded_dir.join("proxy.db"))
        .await
        .expect("open storage");
    storage
        .apply_settings_patch(
            &seeded_dir,
            DaemonSettingsPatch {
                agy_binary_path: Some(Some(mock_agy)),
                proxy: Some(ProxySettingsPatch {
                    enabled: Some(true),
                    url: Some(Some(format!("http://127.0.0.1:{closed_port}"))),
                    username: Some(Some("alice".to_owned())),
                    password: Some(Some(secret_pw.to_owned())),
                    no_proxy: Some(vec![".corp.internal".to_owned()]),
                    ca_cert_path: None,
                }),
                ..Default::default()
            },
        )
        .await
        .expect("seed proxy settings");
    storage.close().await.expect("close storage");

    let seeded_get = run_cli_with_stdin(&seeded_dir, &["config", "get", "--json"], None);
    assert!(seeded_get.status.success());
    let seeded_get_str = String::from_utf8_lossy(&seeded_get.stdout);
    assert!(!seeded_get_str.contains(secret_pw));
    let parsed_settings: DaemonSettings =
        serde_json::from_slice(&seeded_get.stdout).expect("parse DaemonSettings");
    assert!(parsed_settings.proxy.enabled);
    assert!(parsed_settings.proxy.has_password);
    assert_eq!(parsed_settings.proxy.username.as_deref(), Some("alice"));
    assert!(!is_daemon_lock_held(&seeded_rt).expect("lock check"));

    let seeded_show = run_cli_with_stdin(&seeded_dir, &["config", "proxy", "show"], None);
    assert!(seeded_show.status.success());
    let seeded_show_str = String::from_utf8_lossy(&seeded_show.stdout);
    assert!(seeded_show_str.contains("proxy-password:              (set)"));
    assert!(seeded_show_str.contains(".corp.internal (always includes localhost, 127.0.0.1, ::1)"));
    assert!(!seeded_show_str.contains(secret_pw));

    let scenario_path = tmp.path().join("doctor-scenario.json");
    fs::write(&scenario_path, br#"{"version":"1.5.24"}"#).expect("write scenario");
    let doctor_out = Command::new(proxy_bin())
        .args([
            "--data-dir",
            seeded_dir.to_string_lossy().as_ref(),
            "doctor",
            "--json",
        ])
        .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
        .env("MOCK_AGY_SCENARIO", &scenario_path)
        .output()
        .expect("run offline doctor");
    assert!(
        doctor_out.status.success(),
        "offline doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    let doctor_stderr = String::from_utf8_lossy(&doctor_out.stderr);
    assert!(!doctor_stdout.contains(secret_pw));
    assert!(!doctor_stderr.contains(secret_pw));
    let report: DoctorReport =
        serde_json::from_slice(&doctor_out.stdout).expect("parse DoctorReport");
    let proxy_check = report
        .checks
        .iter()
        .find(|c| c.name == "proxy_config")
        .expect("proxy_config check present");
    assert_eq!(
        proxy_check.status,
        DoctorCheckStatus::Pass,
        "offline doctor must skip network probe on closed port: {proxy_check:?}"
    );
    assert!(proxy_check.message.contains("offline check"));
    assert!(!is_daemon_lock_held(&seeded_rt).expect("lock check"));
}

#[tokio::test]
async fn config_set_and_proxy_subcommands_cover_auth_pivots_normalization_and_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("proxy-cli-pool");
    fs::create_dir_all(&data_dir).expect("mkdir");

    let mut cfg = DaemonConfig::new(&data_dir);
    cfg.enable_web_ui = false;
    cfg.enable_quota_scheduler = false;
    cfg.t3_state_dir = Some(tmp.path().join("empty-t3"));
    cfg.user_gemini_dir = Some(tmp.path().join("empty-gemini"));
    let daemon = DaemonService::start(cfg).await.expect("start daemon");

    // 1. `config set` socks5h normalization + socks4 rejection + leading-hyphen & spaced passwords.
    let d1 = data_dir.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d1,
            &["config", "set", "proxy-url", "socks5h://PROXY.LOCAL:1080"],
            None,
        )
    })
    .await
    .expect("join");
    assert!(
        out.status.success(),
        "set socks5h failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("normalized socks5h:// to socks5://"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("socks5://proxy.local:1080"));

    let d_s4 = data_dir.clone();
    let out_s4 = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_s4,
            &["config", "set", "proxy-url", "socks4://127.0.0.1:1080"],
            None,
        )
    })
    .await
    .expect("join");
    assert!(!out_s4.status.success());
    assert!(String::from_utf8_lossy(&out_s4.stderr).contains("SOCKS4"));

    let d_u = data_dir.clone();
    let out_u = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(&d_u, &["config", "set", "proxy-username", "alice"], None)
    })
    .await
    .expect("join");
    assert!(out_u.status.success());

    // Leading-hyphen password works via `allow_hyphen_values = true`.
    let d_hpw = data_dir.clone();
    let out_hpw = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_hpw,
            &["config", "set", "proxy-password", "-hyphen-secret"],
            None,
        )
    })
    .await
    .expect("join");
    assert!(
        out_hpw.status.success(),
        "hyphen password failed: {}",
        String::from_utf8_lossy(&out_hpw.stderr)
    );
    assert!(String::from_utf8_lossy(&out_hpw.stderr).contains("--password-stdin"));
    assert!(!String::from_utf8_lossy(&out_hpw.stdout).contains("-hyphen-secret"));
    assert!(
        String::from_utf8_lossy(&out_hpw.stdout).contains("proxy-password:              (set)")
    );
    assert_eq!(
        daemon
            .state()
            .storage
            .get_proxy_runtime_config()
            .await
            .expect("rt")
            .password
            .as_deref(),
        Some("-hyphen-secret")
    );

    // Leading/trailing whitespace in password is preserved verbatim (never trimmed).
    let d_spw = data_dir.clone();
    let out_spw = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_spw,
            &["config", "set", "proxy-password", "  keep spaces  "],
            None,
        )
    })
    .await
    .expect("join");
    assert!(out_spw.status.success());
    assert_eq!(
        daemon
            .state()
            .storage
            .get_proxy_runtime_config()
            .await
            .expect("rt")
            .password
            .as_deref(),
        Some("  keep spaces  ")
    );

    // 2. `config proxy set` with `--password-stdin` (preserves spaces, strips CRLF) + `--json`.
    let d_pset = data_dir.clone();
    let out_pset = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_pset,
            &[
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8081",
                "--username",
                "bob",
                "--password-stdin",
                "--no-proxy",
                ".internal.corp,10.0.0.0/8",
                "--json",
            ],
            Some(b"  piped-secret-42  \r\n"),
        )
    })
    .await
    .expect("join");
    assert!(
        out_pset.status.success(),
        "config proxy set failed: {}",
        String::from_utf8_lossy(&out_pset.stderr)
    );
    assert!(!String::from_utf8_lossy(&out_pset.stdout).contains("piped-secret-42"));
    assert!(!String::from_utf8_lossy(&out_pset.stderr).contains("piped-secret-42"));
    let pset_json: ProxySettings =
        serde_json::from_slice(&out_pset.stdout).expect("parse ProxySettings");
    assert!(pset_json.enabled);
    assert_eq!(pset_json.url.as_deref(), Some("http://127.0.0.1:8081"));
    assert_eq!(pset_json.username.as_deref(), Some("bob"));
    assert!(pset_json.has_password);
    assert_eq!(
        pset_json.no_proxy,
        vec![".internal.corp".to_owned(), "10.0.0.0/8".to_owned()]
    );
    assert_eq!(
        daemon
            .state()
            .storage
            .get_proxy_runtime_config()
            .await
            .expect("rt")
            .password
            .as_deref(),
        Some("  piped-secret-42  ")
    );

    // `daemon status` shows one-line Proxy enabled summary.
    let d_st = data_dir.clone();
    let out_st =
        tokio::task::spawn_blocking(move || run_cli_with_stdin(&d_st, &["daemon", "status"], None))
            .await
            .expect("join");
    assert!(out_st.status.success());
    let st_stdout = String::from_utf8_lossy(&out_st.stdout);
    assert!(
        st_stdout.contains("enabled (http://127.0.0.1:8081)"),
        "expected daemon status proxy summary, got:\n{st_stdout}"
    );
    assert!(!st_stdout.contains("piped-secret-42"));

    // 3. URL pivot auto-clears saved password when no auth flags are supplied.
    let d_piv1 = data_dir.clone();
    let out_piv1 = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_piv1,
            &["config", "proxy", "set", "http://127.0.0.1:8082", "--json"],
            None,
        )
    })
    .await
    .expect("join");
    assert!(
        out_piv1.status.success(),
        "url pivot with saved password failed: {}",
        String::from_utf8_lossy(&out_piv1.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_piv1.stderr)
            .contains("Cleared previously saved credentials because the proxy endpoint changed")
    );
    let piv1_json: ProxySettings = serde_json::from_slice(&out_piv1.stdout).expect("parse");
    assert_eq!(piv1_json.url.as_deref(), Some("http://127.0.0.1:8082"));
    assert_eq!(piv1_json.username, None);
    assert!(!piv1_json.has_password);

    // 4. URL pivot auto-clears username-only HTTP auth when switching to SOCKS5.
    let d_hu = data_dir.clone();
    let out_hu = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_hu,
            &[
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8083",
                "--username",
                "httpuser",
            ],
            None,
        )
    })
    .await
    .expect("join");
    assert!(out_hu.status.success());

    let d_piv2 = data_dir.clone();
    let out_piv2 = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_piv2,
            &[
                "config",
                "proxy",
                "set",
                "socks5://127.0.0.1:1080",
                "--json",
            ],
            None,
        )
    })
    .await
    .expect("join");
    assert!(
        out_piv2.status.success(),
        "HTTP username-only -> SOCKS5 pivot failed: {}",
        String::from_utf8_lossy(&out_piv2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_piv2.stderr)
            .contains("Cleared previously saved credentials because the proxy endpoint changed")
    );
    let piv2_json: ProxySettings = serde_json::from_slice(&out_piv2.stdout).expect("parse");
    assert_eq!(piv2_json.url.as_deref(), Some("socks5://127.0.0.1:1080"));
    assert_eq!(piv2_json.username, None);
    assert!(!piv2_json.has_password);

    // 5. Conflict and validation checks (`--enable` + `--disable`, `--clear-auth` + inline creds, `socks4://`).
    for bad_args in [
        vec![
            "config",
            "proxy",
            "set",
            "http://127.0.0.1:8080",
            "--enable",
            "--disable",
        ],
        vec![
            "config",
            "proxy",
            "set",
            "http://alice:pw@127.0.0.1:8080",
            "--clear-auth",
        ],
        vec!["config", "proxy", "set", "socks4://127.0.0.1:1080"],
    ] {
        let d_bad = data_dir.clone();
        let bad_owned: Vec<String> = bad_args.iter().map(|s| (*s).to_owned()).collect();
        let res = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = bad_owned.iter().map(String::as_str).collect();
            run_cli_with_stdin(&d_bad, &refs, None)
        })
        .await
        .expect("join");
        assert!(
            !res.status.success(),
            "expected failure for {bad_args:?}, got stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
    }

    // 6. `--disable`, `disable`, and `clear`.
    let d_dis_set = data_dir.clone();
    let out_dis_set = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d_dis_set,
            &[
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8084",
                "--disable",
                "--json",
            ],
            None,
        )
    })
    .await
    .expect("join");
    assert!(out_dis_set.status.success());
    let dis_set_json: ProxySettings = serde_json::from_slice(&out_dis_set.stdout).expect("parse");
    assert!(!dis_set_json.enabled);
    assert_eq!(dis_set_json.url.as_deref(), Some("http://127.0.0.1:8084"));

    let d_en = data_dir.clone();
    let out_en = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(&d_en, &["config", "proxy", "enable"], None)
    })
    .await
    .expect("join");
    assert!(out_en.status.success());
    assert!(
        String::from_utf8_lossy(&out_en.stdout).contains("Idle agy instances are being recycled")
    );

    let d_dis = data_dir.clone();
    let out_dis = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(&d_dis, &["config", "proxy", "disable"], None)
    })
    .await
    .expect("join");
    assert!(out_dis.status.success());
    assert!(String::from_utf8_lossy(&out_dis.stdout).contains("Proxy disabled."));

    let d_clr = data_dir.clone();
    let out_clr = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(&d_clr, &["config", "proxy", "clear", "--json"], None)
    })
    .await
    .expect("join");
    assert!(out_clr.status.success());
    let clr_json: ProxySettings = serde_json::from_slice(&out_clr.stdout).expect("parse");
    assert_eq!(clr_json, ProxySettings::default());

    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}

#[tokio::test]
async fn config_proxy_test_exits_zero_on_pass_and_nonzero_on_auth_or_connect_failure() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("proxy-test-pool");
    fs::create_dir_all(&data_dir).expect("mkdir");

    let mut cfg = DaemonConfig::new(&data_dir);
    cfg.enable_web_ui = false;
    cfg.enable_quota_scheduler = false;
    cfg.t3_state_dir = Some(tmp.path().join("empty-t3"));
    cfg.user_gemini_dir = Some(tmp.path().join("empty-gemini"));
    let daemon = DaemonService::start(cfg).await.expect("start daemon");

    // Local HTTP CONNECT mock proxy expecting Basic auth `alice:http-pw-99`.
    let expected_http_auth_header = {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let raw = b"alice:http-pw-99";
        let mut b64 = String::with_capacity(raw.len().div_ceil(3) * 4);
        for chunk in raw.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[(n & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        format!("Proxy-Authorization: Basic {b64}")
    };
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http proxy");
    let http_port = http_listener.local_addr().expect("addr").port();
    let http_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = http_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains(&expected_http_auth_header) {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
            } else {
                let _ = sock
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    .await;
            }
            let _ = sock.shutdown().await;
        }
    });

    // Local SOCKS5 mock proxy (RFC 1928/1929) accepting `socksuser:socks-pw-77`.
    let socks_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind socks5 proxy");
    let socks_port = socks_listener.local_addr().expect("addr").port();
    let socks_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = socks_listener.accept().await {
            let mut hdr = [0u8; 2];
            if sock.read_exact(&mut hdr).await.is_ok() {
                let mut methods = vec![0u8; usize::from(hdr[1])];
                let _ = sock.read_exact(&mut methods).await;
                let _ = sock.write_all(&[0x05, 0x02]).await;

                let mut auth_hdr = [0u8; 2];
                let _ = sock.read_exact(&mut auth_hdr).await;
                let mut ubuf = vec![0u8; usize::from(auth_hdr[1])];
                let _ = sock.read_exact(&mut ubuf).await;
                let mut plen = [0u8; 1];
                let _ = sock.read_exact(&mut plen).await;
                let mut pbuf = vec![0u8; usize::from(plen[0])];
                let _ = sock.read_exact(&mut pbuf).await;

                let auth_ok = ubuf == b"socksuser" && pbuf == b"socks-pw-77";
                let _ = sock
                    .write_all(&[0x01, if auth_ok { 0x00 } else { 0x01 }])
                    .await;
                if auth_ok {
                    let mut req_hdr = [0u8; 4];
                    let _ = sock.read_exact(&mut req_hdr).await;
                    if req_hdr[3] == 0x03 {
                        let mut dlen = [0u8; 1];
                        let _ = sock.read_exact(&mut dlen).await;
                        let mut rest = vec![0u8; usize::from(dlen[0]) + 2];
                        let _ = sock.read_exact(&mut rest).await;
                    }
                    let _ = sock
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                        .await;
                }
            }
            let _ = sock.shutdown().await;
        }
    });

    // Save HTTP proxy with credentials via `config proxy set --password-stdin`.
    let http_url = format!("http://127.0.0.1:{http_port}");
    let d1 = data_dir.clone();
    let http_url_clone = http_url.clone();
    let set_out = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d1,
            &[
                "config",
                "proxy",
                "set",
                &http_url_clone,
                "--username",
                "alice",
                "--password-stdin",
            ],
            Some(b"http-pw-99\n"),
        )
    })
    .await
    .expect("join");
    assert!(
        set_out.status.success(),
        "set http proxy failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    // 1. `config proxy test --json` with saved credentials -> exit 0, ok == true.
    let d2 = data_dir.clone();
    let pass_out = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(&d2, &["config", "proxy", "test", "--json"], None)
    })
    .await
    .expect("join");
    assert!(
        pass_out.status.success(),
        "saved HTTP proxy test should exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_res: ProxyTestResult = serde_json::from_slice(&pass_out.stdout).expect("parse result");
    assert!(pass_res.ok);
    assert_eq!(pass_res.stage, "ok");

    // 2. Wrong password override -> exit 1, ok == false, stage == "proxy_auth".
    let d3 = data_dir.clone();
    let http_url_wrong = http_url.clone();
    let auth_fail_out = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d3,
            &[
                "config",
                "proxy",
                "test",
                "--url",
                &http_url_wrong,
                "--username",
                "alice",
                "--password-stdin",
                "--json",
            ],
            Some(b"wrong-password\n"),
        )
    })
    .await
    .expect("join");
    assert_eq!(auth_fail_out.status.code(), Some(1));
    let auth_fail_res: ProxyTestResult =
        serde_json::from_slice(&auth_fail_out.stdout).expect("parse auth fail result");
    assert!(!auth_fail_res.ok);
    assert_eq!(auth_fail_res.stage, "proxy_auth");

    // 3. Draft SOCKS5 proxy test with valid RFC 1929 auth -> exit 0, ok == true.
    let socks_url = format!("socks5://127.0.0.1:{socks_port}");
    let d4 = data_dir.clone();
    let socks_out = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d4,
            &[
                "config",
                "proxy",
                "test",
                "--url",
                &socks_url,
                "--username",
                "socksuser",
                "--password-stdin",
                "--json",
            ],
            Some(b"socks-pw-77\n"),
        )
    })
    .await
    .expect("join");
    assert!(
        socks_out.status.success(),
        "draft SOCKS5 proxy test should exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&socks_out.stdout),
        String::from_utf8_lossy(&socks_out.stderr)
    );
    let socks_res: ProxyTestResult =
        serde_json::from_slice(&socks_out.stdout).expect("parse socks result");
    assert!(socks_res.ok);
    assert_eq!(socks_res.stage, "ok");

    // 4. Unreachable closed port -> exit 1, ok == false, stage == "tcp_connect".
    let closed_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind closed port");
    let closed_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);
    let closed_url = format!("http://127.0.0.1:{closed_port}");
    let d5 = data_dir.clone();
    let closed_out = tokio::task::spawn_blocking(move || {
        run_cli_with_stdin(
            &d5,
            &["config", "proxy", "test", "--url", &closed_url, "--json"],
            None,
        )
    })
    .await
    .expect("join");
    assert_eq!(closed_out.status.code(), Some(1));
    let closed_res: ProxyTestResult =
        serde_json::from_slice(&closed_out.stdout).expect("parse closed result");
    assert!(!closed_res.ok);
    assert_eq!(closed_res.stage, "tcp_connect");

    let _ = http_task.await;
    let _ = socks_task.await;
    daemon.shutdown_and_wait().await.expect("shutdown daemon");
}
