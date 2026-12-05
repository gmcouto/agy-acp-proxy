//! Full binary end-to-end tests invoking the real compiled `agy-acp-proxy` executable
//! against deterministic `mock-agy` scenarios in isolated `TempDir` environments.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agy_proxy_acp_protocol::{
    AcpReader, AcpWriter, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcRequest,
    is_valid_uuid_v4, methods,
};
use agy_proxy_core::{
    AGY_ACP_PROXY_ACTIVE_ENV, AGY_ACP_PROXY_DATA_DIR_ENV, ANTIGRAVITY_APP_DATA_DIR,
    AccountHealthState, AccountId, AccountRecord, AccountSummary, AuthStatus, CSRF_HEADER_NAME,
    DATA_DIR_SIDECAR_FILENAME, DaemonDiscoveryInfo, DaemonSettings, DoctorCheckStatus,
    DoctorReport, ModelEntitlement, OAUTH_TOKEN_FILENAME, PoolOverview, ProxySettings,
    SelectChoice, ThoughtLevelOption, UsageCliOutput, account_home_dir, bin_dir,
    default_shared_root, normalize_path_best_effort, test_support::resolve_mock_agy_bin,
};
use agy_proxy_ipc::{RuntimePaths, is_daemon_lock_held, read_daemon_info};
use agy_proxy_runtime::{ensure_canonical_shared_root, provision_account_home, shim_filename};
use agy_proxy_storage::StorageHandle;
use chrono::Utc;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};
use sysinfo::{Pid, ProcessRefreshKind, RefreshKind, System};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::Barrier;
use tokio::task::{JoinHandle, JoinSet};

const E2E_TIMEOUT: Duration = Duration::from_secs(45);

fn proxy_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_agy-acp-proxy"))
}

fn shim_file_name() -> &'static str {
    shim_filename()
}

/// Isolated test environment with RAII `Drop` guarantees so no child `agy-acp-proxy` or detached
/// daemon processes survive assertion failures or panics.
struct E2eEnv {
    // Keep `_temp` listed first? No: `Drop::drop` runs BEFORE field destructors, so daemon/child
    // cleanup completes before `TempDir` removes the workspace directory.
    _temp: TempDir,
    root: PathBuf,
    data_dir: PathBuf,
    shared_root: PathBuf,
    mock_bin_dir: PathBuf,
    mock_agy_path: PathBuf,
    isolated_home: PathBuf,
    isolated_local_appdata: PathBuf,
    isolated_xdg_data: PathBuf,
    isolated_t3_state: PathBuf,
    tracked_data_dirs: Vec<PathBuf>,
    tracked_child_pids: Arc<Mutex<Vec<u32>>>,
}

impl E2eEnv {
    fn new() -> Self {
        let temp = TempDir::new().expect("create E2E TempDir");
        let root = normalize_path_best_effort(temp.path()).expect("normalize temp root");
        let data_dir = root.join("pool-data");
        let shared_root = default_shared_root(&data_dir);
        let mock_bin_dir = root.join("mock-bin");
        let isolated_home = root.join("isolated-home");
        let isolated_local_appdata = root.join("isolated-localappdata");
        let isolated_xdg_data = root.join("isolated-xdg-data");
        let isolated_t3_state = root.join("isolated-t3-state");

        for dir in [
            &data_dir,
            &mock_bin_dir,
            &isolated_home,
            &isolated_local_appdata,
            &isolated_xdg_data,
            &isolated_t3_state,
        ] {
            fs::create_dir_all(dir).expect("create isolated test dir");
        }

        let mock_src = resolve_mock_agy_bin().expect("resolve mock-agy binary");
        let mock_agy_path = mock_bin_dir.join(shim_file_name());
        fs::copy(&mock_src, &mock_agy_path).expect("copy mock-agy as agy");
        set_executable_perms(&mock_agy_path);

        Self {
            _temp: temp,
            root,
            data_dir: data_dir.clone(),
            shared_root,
            mock_bin_dir,
            mock_agy_path,
            isolated_home,
            isolated_local_appdata,
            isolated_xdg_data,
            isolated_t3_state,
            tracked_data_dirs: vec![data_dir],
            tracked_child_pids: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn workspace_dir(&self, name: &str) -> PathBuf {
        let ws = self.root.join("workspaces").join(name);
        fs::create_dir_all(&ws).expect("create test workspace");
        ws
    }

    fn register_child_pid(&self, pid: u32) {
        if let Ok(mut guard) = self.tracked_child_pids.lock() {
            guard.push(pid);
        }
    }

    fn configure_std_cmd(&self, cmd: &mut Command, include_data_dir_env: bool) {
        cmd.env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .env_remove("MOCK_AGY_SCENARIO")
            .env_remove("MOCK_AGY_VERSION")
            .env_remove("MOCK_AGY_TRACE_FILE")
            .env("HOME", &self.isolated_home)
            .env("USERPROFILE", &self.isolated_home)
            .env("LOCALAPPDATA", &self.isolated_local_appdata)
            .env("APPDATA", &self.isolated_local_appdata)
            .env("XDG_DATA_HOME", &self.isolated_xdg_data)
            .env("T3CODE_STATE_DIR", &self.isolated_t3_state)
            .env("T3CODE_HOME", &self.isolated_t3_state)
            .env("PATH", join_path_dirs(&[&self.mock_bin_dir]));
        if include_data_dir_env {
            cmd.env(AGY_ACP_PROXY_DATA_DIR_ENV, &self.data_dir);
        } else {
            cmd.env_remove(AGY_ACP_PROXY_DATA_DIR_ENV);
        }
    }

    fn configure_tokio_cmd(&self, cmd: &mut TokioCommand, include_data_dir_env: bool) {
        cmd.env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .env_remove("MOCK_AGY_SCENARIO")
            .env_remove("MOCK_AGY_VERSION")
            .env_remove("MOCK_AGY_TRACE_FILE")
            .env("HOME", &self.isolated_home)
            .env("USERPROFILE", &self.isolated_home)
            .env("LOCALAPPDATA", &self.isolated_local_appdata)
            .env("APPDATA", &self.isolated_local_appdata)
            .env("XDG_DATA_HOME", &self.isolated_xdg_data)
            .env("T3CODE_STATE_DIR", &self.isolated_t3_state)
            .env("T3CODE_HOME", &self.isolated_t3_state)
            .env("PATH", join_path_dirs(&[&self.mock_bin_dir]));
        if include_data_dir_env {
            cmd.env(AGY_ACP_PROXY_DATA_DIR_ENV, &self.data_dir);
        } else {
            cmd.env_remove(AGY_ACP_PROXY_DATA_DIR_ENV);
        }
    }

    fn run_cli_with_extra_env(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> std::process::Output {
        let mut cmd = Command::new(proxy_bin());
        cmd.args(args);
        self.configure_std_cmd(&mut cmd, true);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("execute agy-acp-proxy CLI")
    }

    fn run_cli(&self, args: &[&str]) -> std::process::Output {
        self.run_cli_with_extra_env(args, &[])
    }

    fn run_cli_ok(&self, args: &[&str]) -> std::process::Output {
        let out = self.run_cli(args);
        assert!(
            out.status.success(),
            "CLI command {:?} failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    async fn seed_accounts(
        &self,
        specs: Vec<SeedAccountSpec>,
        settings_patch: impl FnOnce(&mut DaemonSettings),
    ) {
        ensure_canonical_shared_root(&self.shared_root).expect("ensure canonical_shared_root");
        let db_path = self.data_dir.join("proxy.db");
        let storage = StorageHandle::open(&db_path).await.expect("open proxy.db");

        let mut settings = DaemonSettings::with_defaults(&self.data_dir);
        settings.agy_binary_path = Some(self.mock_agy_path.clone());
        settings.canonical_shared_root = self.shared_root.clone();
        settings_patch(&mut settings);
        storage
            .save_settings(settings)
            .await
            .expect("save DaemonSettings");

        let now = Utc::now();
        for spec in specs {
            let acct_id = AccountId::from(spec.id.as_str());
            let home = normalize_path_best_effort(&account_home_dir(&self.data_dir, &acct_id))
                .expect("normalize account home");
            provision_account_home(&home, &self.shared_root, None).expect("provision home");

            if let Some(scenario) = spec.scenario {
                fs::write(
                    home.join("mock-scenario.json"),
                    serde_json::to_vec_pretty(&scenario).expect("serialize scenario"),
                )
                .expect("write mock-scenario.json");
            }

            let token_path = home
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join(OAUTH_TOKEN_FILENAME);
            fs::write(&token_path, format!("mock-opaque-token-{}\n", spec.id))
                .expect("write mock oauth token");

            let record = AccountRecord {
                id: acct_id.clone(),
                label: spec.label,
                email_hint: Some(format!("{}@example.com", spec.id)),
                discovered_email: None,
                notes: None,
                tier: Some("pro".to_owned()),
                detected_tier: None,
                priority_rank: spec.priority_rank,
                enabled: spec.enabled,
                auth_status: AuthStatus::Authenticated,
                gemini_home: home,
                agy_version: Some(spec.agy_version),
                last_auth_check_at: Some(now),
                created_at: now,
                updated_at: now,
            };
            storage
                .insert_account(record)
                .await
                .expect("insert seeded account");

            if spec.seed_default_models {
                storage
                    .replace_account_models(&acct_id, default_model_entitlements(&acct_id))
                    .await
                    .expect("seed default model entitlements");
            }
        }

        storage.flush().await.expect("flush seeded storage");
        storage.close().await.expect("close seeded storage");
    }

    async fn spawn_daemon_start(&self, extra_env: &[(&str, &str)]) -> SpawnedDaemonGuard {
        let mut cmd = TokioCommand::new(proxy_bin());
        cmd.args([
            "--data-dir",
            self.data_dir.to_string_lossy().as_ref(),
            "daemon",
            "start",
            "--port",
            "0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
        self.configure_tokio_cmd(&mut cmd, true);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn daemon start");
        if let Some(pid) = child.id() {
            self.register_child_pid(pid);
        }

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_handle = child.stderr.take().map(|stderr| {
            let buf = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = buf.lock() {
                        guard.push_str(&line);
                    }
                    line.clear();
                }
            })
        });

        let runtime_paths = RuntimePaths::resolve(&self.data_dir).expect("resolve runtime paths");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let discovery = loop {
            if let Ok(Some(status)) = child.try_wait() {
                let err_txt = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
                panic!("daemon start exited prematurely ({status}): {err_txt}");
            }
            if is_daemon_lock_held(&runtime_paths).unwrap_or(false)
                && let Ok(Some(info)) = read_daemon_info(&runtime_paths)
                && TcpStream::connect(extract_host_port(&info.web_ui_url))
                    .await
                    .is_ok()
            {
                break info;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for daemon start Web UI readiness"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        SpawnedDaemonGuard {
            child: Some(child),
            stderr_task: stderr_handle,
            discovery,
        }
    }

    async fn stop_daemon(&self) {
        let runtime_paths = match RuntimePaths::resolve(&self.data_dir) {
            Ok(p) => p,
            Err(_) => return,
        };
        let recorded_pid = read_daemon_info(&runtime_paths)
            .ok()
            .flatten()
            .map(|d| d.pid);
        if is_daemon_lock_held(&runtime_paths).unwrap_or(false) {
            let mut cmd = TokioCommand::new(proxy_bin());
            cmd.args([
                "--data-dir",
                self.data_dir.to_string_lossy().as_ref(),
                "daemon",
                "stop",
            ]);
            self.configure_tokio_cmd(&mut cmd, true);
            let _ = tokio::time::timeout(Duration::from_secs(10), cmd.output()).await;
        }
        if let Some(pid) = recorded_pid {
            wait_or_kill_pid(pid, Duration::from_secs(3));
        }
    }

    async fn spawn_acp_client(&self, extra_env: &[(&str, &str)]) -> AcpStdioClient {
        self.spawn_acp_client_with_exe(proxy_bin(), &["acp"], true, extra_env)
            .await
    }

    async fn spawn_acp_client_with_exe(
        &self,
        exe: &Path,
        args: &[&str],
        include_data_dir_env: bool,
        extra_env: &[(&str, &str)],
    ) -> AcpStdioClient {
        let mut cmd = TokioCommand::new(exe);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        self.configure_tokio_cmd(&mut cmd, include_data_dir_env);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn acp stdio client");
        if let Some(pid) = child.id() {
            self.register_child_pid(pid);
        }

        let stdin = child.stdin.take().expect("acp child stdin");
        let stdout = child.stdout.take().expect("acp child stdout");
        let stderr = child.stderr.take().expect("acp child stderr");

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_buf_clone = Arc::clone(&stderr_buf);
        let stderr_task = tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            while let Ok(n) = reader.read_line(&mut line).await {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = stderr_buf_clone.lock() {
                    guard.push_str(&line);
                }
                line.clear();
            }
        });

        AcpStdioClient {
            child: Some(child),
            writer: Some(AcpWriter::new(stdin)),
            reader: AcpReader::new(BufReader::new(stdout)),
            stderr_buf,
            stderr_task: Some(stderr_task),
            next_id: 1,
        }
    }
}

impl Drop for E2eEnv {
    fn drop(&mut self) {
        if let Ok(mut pids) = self.tracked_child_pids.lock() {
            for pid in pids.drain(..) {
                kill_pid_if_alive(pid);
            }
        }

        for dir in &self.tracked_data_dirs {
            let Ok(runtime_paths) = RuntimePaths::resolve(dir) else {
                continue;
            };
            let recorded_pid = read_daemon_info(&runtime_paths)
                .ok()
                .flatten()
                .map(|d| d.pid);
            if is_daemon_lock_held(&runtime_paths).unwrap_or(false) {
                let mut cmd = Command::new(proxy_bin());
                cmd.args([
                    "--data-dir",
                    dir.to_string_lossy().as_ref(),
                    "daemon",
                    "stop",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
                self.configure_std_cmd(&mut cmd, true);
                let _ = cmd.status();
            }
            if let Some(pid) = recorded_pid {
                wait_or_kill_pid(pid, Duration::from_secs(3));
            }
        }
    }
}

struct SpawnedDaemonGuard {
    child: Option<Child>,
    stderr_task: Option<JoinHandle<()>>,
    discovery: DaemonDiscoveryInfo,
}

impl SpawnedDaemonGuard {
    async fn wait_exit(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().expect("daemon child present");
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("timed out waiting for daemon child exit")
            .expect("wait daemon child");
        if let Some(task) = self.stderr_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        status
    }
}

impl Drop for SpawnedDaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

struct AcpStdioClient {
    child: Option<Child>,
    writer: Option<AcpWriter<tokio::process::ChildStdin>>,
    reader: AcpReader<BufReader<tokio::process::ChildStdout>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_task: Option<JoinHandle<()>>,
    next_id: i32,
}

impl AcpStdioClient {
    async fn call(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> (Result<Value, JsonRpcError>, Vec<JsonRpcMessage>) {
        let id = self.next_id;
        self.next_id += 1;
        let rpc_id = JsonRpcId::from(id);
        let req = JsonRpcRequest::new(rpc_id.clone(), method, params);
        self.writer
            .as_mut()
            .expect("stdin open")
            .write_request(&req)
            .await
            .expect("write ACP JSON-RPC request");

        let mut side_messages = Vec::new();
        let deadline = tokio::time::Instant::now() + E2E_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for ACP response to {method} (id={id}); stderr={}",
                self.stderr_text()
            );
            let msg = tokio::time::timeout(remaining, self.reader.read_message())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out reading ACP message for {method}; stderr={}",
                        self.stderr_text()
                    )
                })
                .unwrap_or_else(|err| {
                    panic!(
                        "ACP NDJSON decode error during {method}: {err}; stderr={}",
                        self.stderr_text()
                    )
                })
                .unwrap_or_else(|| {
                    panic!(
                        "unexpected EOF waiting for {method} response; stderr={}",
                        self.stderr_text()
                    )
                });

            match msg {
                JsonRpcMessage::Response(resp) if resp.id == rpc_id => {
                    return (resp.into_result(), side_messages);
                }
                other => side_messages.push(other),
            }
        }
    }

    fn stderr_text(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    async fn close_and_wait(mut self) -> (std::process::ExitStatus, String) {
        drop(self.writer.take());
        let mut child = self.child.take().expect("child present");
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("timed out waiting for acp child exit")
            .expect("wait acp child");
        if let Some(task) = self.stderr_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        let stderr = self.stderr_text();
        (status, stderr)
    }
}

impl Drop for AcpStdioClient {
    fn drop(&mut self) {
        drop(self.writer.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

struct SeedAccountSpec {
    id: String,
    label: String,
    priority_rank: i64,
    enabled: bool,
    agy_version: String,
    scenario: Option<Value>,
    seed_default_models: bool,
}

impl SeedAccountSpec {
    fn healthy(id: &str, priority_rank: i64, scenario: Option<Value>) -> Self {
        Self {
            id: id.to_owned(),
            label: format!("Account {id}"),
            priority_rank,
            enabled: true,
            agy_version: "1.5.22".to_owned(),
            scenario,
            seed_default_models: true,
        }
    }
}

fn default_model_entitlements(account_id: &AccountId) -> Vec<ModelEntitlement> {
    let now = Utc::now();
    let specs = [
        (
            "gemini-3-pro",
            "Gemini 3 Pro",
            true,
            vec!["low", "high"],
            Some("high"),
        ),
        (
            "gemini-3-flash",
            "Gemini 3 Flash",
            false,
            vec!["low", "medium", "high"],
            Some("medium"),
        ),
        (
            "claude-opus-4-6",
            "Claude Opus 4.6",
            false,
            vec!["none", "low", "medium", "high"],
            Some("high"),
        ),
        ("gpt-5.4", "GPT-5.4", false, vec![], None),
    ];

    specs
        .into_iter()
        .map(|(id, name, is_default, levels, default_lvl)| {
            let thought_level = if levels.is_empty() {
                None
            } else {
                Some(ThoughtLevelOption {
                    id: "thought_level".to_owned(),
                    name: "Thought Level".to_owned(),
                    description: None,
                    category: Some("thought_level".to_owned()),
                    current_value: default_lvl.map(str::to_owned),
                    options: levels
                        .iter()
                        .map(|lvl| SelectChoice {
                            value: (*lvl).to_owned(),
                            name: (*lvl).to_owned(),
                            description: None,
                            extra: Map::new(),
                        })
                        .collect(),
                    extra: Map::new(),
                })
            };
            ModelEntitlement {
                account_id: account_id.clone(),
                model_id: id.to_owned(),
                display_name: name.to_owned(),
                is_default,
                thought_level,
                raw_options_json: None,
                updated_at: now,
            }
        })
        .collect()
}

fn collect_streamed_text(side_messages: &[JsonRpcMessage]) -> String {
    let mut out = String::new();
    for msg in side_messages {
        if let JsonRpcMessage::Notification(notif) = msg
            && notif.method == methods::SESSION_UPDATE
            && let Some(params) = &notif.params
            && let Some(kind) = params
                .pointer("/update/sessionUpdate")
                .and_then(Value::as_str)
            && matches!(kind, "agent_message_chunk" | "agent_message")
            && let Some(text) = params
                .pointer("/update/content/text")
                .and_then(Value::as_str)
        {
            out.push_str(text);
        }
    }
    out
}

fn set_executable_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn join_path_dirs(dirs: &[&Path]) -> OsString {
    std::env::join_paths(dirs.iter().copied()).expect("join PATH directories")
}

fn extract_host_port(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .split('/')
        .next()
        .unwrap_or(trimmed)
        .to_owned()
}

fn is_pid_alive_sysinfo(pid: u32) -> bool {
    let mut system = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing()),
    );
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );
    system.process(Pid::from_u32(pid)).is_some()
}

fn kill_pid_if_alive(pid: u32) {
    let mut system = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing()),
    );
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );
    if let Some(proc_ref) = system.process(Pid::from_u32(pid)) {
        let _ = proc_ref.kill();
    }
}

fn wait_or_kill_pid(pid: u32, wait_timeout: Duration) {
    let deadline = std::time::Instant::now() + wait_timeout;
    while is_pid_alive_sysinfo(pid) {
        if std::time::Instant::now() >= deadline {
            kill_pid_if_alive(pid);
            let kill_deadline = std::time::Instant::now() + Duration::from_secs(2);
            while is_pid_alive_sysinfo(pid) && std::time::Instant::now() < kill_deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

async fn send_raw_http_request(
    addr: &str,
    raw_request: &str,
) -> (u16, HashMap<String, String>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect HTTP TcpStream");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write raw HTTP request");
    stream.flush().await.expect("flush raw HTTP request");

    let mut response_bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        stream.read_to_end(&mut response_bytes),
    )
    .await
    .expect("timed out reading HTTP response")
    .expect("read raw HTTP response");

    let header_end = response_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header separator");
    let header_text = std::str::from_utf8(&response_bytes[..header_end]).expect("utf8 headers");
    let body = response_bytes[header_end + 4..].to_vec();

    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("parse HTTP status code");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    (status_code, headers, body)
}

fn assert_common_security_headers(headers: &HashMap<String, String>, expect_no_store: bool) {
    assert_eq!(
        headers.get("content-security-policy").map(String::as_str),
        Some("default-src 'self'; frame-ancestors 'none'")
    );
    assert_eq!(
        headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    if expect_no_store {
        assert_eq!(
            headers.get("cache-control").map(String::as_str),
            Some("no-store")
        );
    }
}

#[tokio::test]
async fn e2e_30_account_pool_rotation_and_priority_order() {
    let env = E2eEnv::new();

    // Seed 29 accounts (acct-01..acct-29) then onboard the 30th account via real `accounts add` CLI.
    let mut specs = Vec::with_capacity(29);
    for idx in 1..=29 {
        let id = format!("acct-{idx:02}");
        let scenario = match idx {
            5 => json!({
                "version": "1.5.22",
                "exclusive_db_lock": true,
                "turns": [
                    {
                        "action": "quota_exhausted_refusal",
                        "stream_chunk": "LEAKED_HOP_1_ACCT05",
                        "reset_delay": "300s"
                    }
                ]
            }),
            12 => json!({
                "version": "1.5.22",
                "exclusive_db_lock": false,
                "turns": [
                    {
                        "action": "rate_limited_429_end_turn",
                        "stream_chunk": "LEAKED_HOP_2_ACCT12",
                        "reset_delay": "300s"
                    }
                ]
            }),
            25 => json!({
                "version": "1.5.22",
                "exclusive_db_lock": true,
                "turns": [
                    {
                        "action": "quota_exhausted_refusal",
                        "stream_chunk": "LEAKED_HOP_3_ACCT25",
                        "reset_delay": "300s"
                    }
                ]
            }),
            _ => json!({
                "version": "1.5.22",
                "turns": [
                    {
                        "action": "success",
                        "reply": format!("Reply from {id} inside 30-account pool")
                    }
                ]
            }),
        };
        specs.push(SeedAccountSpec::healthy(
            &id,
            i64::from(idx - 1),
            Some(scenario),
        ));
    }

    env.seed_accounts(specs, |settings| {
        settings.max_concurrent_sessions_per_account = 2;
        settings.max_failovers_per_turn = 10;
    })
    .await;

    // Onboard the 30th account through the real `accounts add` binary flow against `mock-agy --login`.
    let mut add_cmd = TokioCommand::new(proxy_bin());
    add_cmd
        .args(["accounts", "add", "--label", "Seat 30", "--tier", "ultra"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    env.configure_tokio_cmd(&mut add_cmd, true);

    let mut add_child = add_cmd.spawn().expect("spawn accounts add");
    let mut add_stdin = add_child.stdin.take().expect("accounts add stdin");
    let add_stdout = add_child.stdout.take().expect("accounts add stdout");
    let add_stderr = add_child.stderr.take().expect("accounts add stderr");

    let stderr_collect = tokio::spawn(async move {
        let mut r = BufReader::new(add_stderr);
        let mut buf = String::new();
        let _ = r.read_to_string(&mut buf).await;
        buf
    });

    let mut out_reader = BufReader::new(add_stdout);
    let mut saw_google_url = false;
    let mut add_output = String::new();
    let mut line = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    while tokio::time::Instant::now() < deadline {
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(30), out_reader.read_line(&mut line))
            .await
            .expect("timed out reading accounts add stdout")
            .expect("read accounts add stdout");
        if n == 0 {
            break;
        }
        add_output.push_str(&line);
        if line
            .trim()
            .starts_with("https://accounts.google.com/o/oauth2/auth")
        {
            saw_google_url = true;
            add_stdin
                .write_all(b"4/0mock-code-seat-30\n")
                .await
                .expect("write mock oauth code");
            add_stdin.flush().await.expect("flush mock oauth code");
            drop(add_stdin);
            break;
        }
    }
    assert!(
        saw_google_url,
        "accounts add did not print OAuth URL; output={add_output}"
    );
    let add_status = match tokio::time::timeout(Duration::from_secs(20), add_child.wait()).await {
        Ok(res) => res.expect("wait accounts add"),
        Err(_) => {
            let _ = add_child.start_kill();
            let _ = add_child.wait().await;
            let err_now = tokio::time::timeout(Duration::from_millis(250), stderr_collect)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            panic!(
                "timed out waiting for accounts add exit after submitting code; stdout_so_far={add_output}; stderr={err_now}"
            );
        }
    };
    // Note: if `accounts add` auto-started a detached daemon on Windows, `CreateProcessW`
    // may keep pipe handles inherited until daemon stops, so only drain with a short bound.
    let mut rest = String::new();
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        out_reader.read_to_string(&mut rest),
    )
    .await;
    add_output.push_str(&rest);
    let add_err_text = tokio::time::timeout(Duration::from_millis(250), stderr_collect)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    assert!(
        add_status.success(),
        "accounts add failed ({add_status:?}): stdout={add_output}, stderr={add_err_text}"
    );

    // Verify 30 accounts exist via `accounts list --json`.
    let list_out = env.run_cli_ok(&["accounts", "list", "--json"]);
    let initial_accounts: Vec<AccountSummary> =
        serde_json::from_slice(&list_out.stdout).expect("parse accounts list --json");
    assert_eq!(initial_accounts.len(), 30);
    assert_eq!(initial_accounts[0].record.id.as_str(), "acct-01");
    assert_eq!(initial_accounts[29].record.label, "Seat 30");
    let seat30_id = initial_accounts[29].record.id.0.clone();

    // Reorder priority: acct-05 -> acct-12 -> acct-25 -> acct-07 -> (remaining 26 accounts).
    let mut reordered_ids = vec![
        "acct-05".to_owned(),
        "acct-12".to_owned(),
        "acct-25".to_owned(),
        "acct-07".to_owned(),
    ];
    for acc in &initial_accounts {
        let id = &acc.record.id.0;
        if !reordered_ids.contains(id) {
            reordered_ids.push(id.clone());
        }
    }
    assert_eq!(reordered_ids.len(), 30);

    let mut reorder_args: Vec<&str> = vec!["accounts", "reorder"];
    for id in &reordered_ids {
        reorder_args.push(id.as_str());
    }
    env.run_cli_ok(&reorder_args);

    let list_after_out = env.run_cli_ok(&["accounts", "list", "--json"]);
    let reordered_accounts: Vec<AccountSummary> =
        serde_json::from_slice(&list_after_out.stdout).expect("parse reordered list JSON");
    assert_eq!(reordered_accounts.len(), 30);
    assert_eq!(reordered_accounts[0].record.id.as_str(), "acct-05");
    assert_eq!(reordered_accounts[1].record.id.as_str(), "acct-12");
    assert_eq!(reordered_accounts[2].record.id.as_str(), "acct-25");
    assert_eq!(reordered_accounts[3].record.id.as_str(), "acct-07");
    assert!(
        reordered_accounts
            .iter()
            .any(|a| a.record.id.0 == seat30_id),
        "30th onboarded account must remain in reordered list"
    );

    // Run real `agy-acp-proxy acp` session triggering a 3-hop QUOTA_EXHAUSTED cascade:
    // acct-05 (refusal) -> acct-12 (429 end_turn) -> acct-25 (refusal) -> acct-07 (success).
    let ws = env.workspace_dir("pool-30");
    let mut client = env.spawn_acp_client(&[]).await;
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init_res.is_ok(), "initialize failed: {init_res:?}");

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    assert!(is_valid_uuid_v4(&sid));

    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "rotate through exhausted top priorities" }]
            })),
        )
        .await;
    let prompt_val = prompt_res.expect("multi-hop failover prompt should succeed");
    assert_eq!(prompt_val["stopReason"], json!("end_turn"));

    let text = collect_streamed_text(&side);
    assert!(
        text.contains("Reply from acct-07 inside 30-account pool"),
        "expected reply from 4th priority account acct-07, got: {text}"
    );
    for leaked in [
        "LEAKED_HOP_1_ACCT05",
        "LEAKED_HOP_2_ACCT12",
        "LEAKED_HOP_3_ACCT25",
    ] {
        assert!(
            !text.contains(leaked),
            "leaked exhausted chunk {leaked} downstream: {text}"
        );
    }

    let (status, _stderr) = client.close_and_wait().await;
    assert!(status.success(), "acp exited cleanly: {status:?}");

    // Verify acct-05, acct-12, acct-25 entered cooldown and acct-07 remains healthy.
    let post_list = env.run_cli_ok(&["accounts", "list", "--json"]);
    let post_accounts: Vec<AccountSummary> =
        serde_json::from_slice(&post_list.stdout).expect("parse post accounts list");
    for cooled in ["acct-05", "acct-12", "acct-25"] {
        let entry = post_accounts
            .iter()
            .find(|a| a.record.id.as_str() == cooled)
            .expect("cooled account present");
        assert_eq!(
            entry.health,
            AccountHealthState::CoolingDown,
            "expected {cooled} to be cooling_down"
        );
    }
    let acct07 = post_accounts
        .iter()
        .find(|a| a.record.id.as_str() == "acct-07")
        .expect("acct-07 present");
    assert_eq!(acct07.health, AccountHealthState::Healthy);

    let daemon_status_out = env.run_cli_ok(&["daemon", "status", "--json"]);
    let daemon_status: Value =
        serde_json::from_slice(&daemon_status_out.stdout).expect("daemon status JSON");
    let sessions = daemon_status["sessions"]
        .as_array()
        .expect("sessions array");
    let session_entry = sessions
        .iter()
        .find(|s| s["session_id"].as_str() == Some(sid.as_str()))
        .expect("tracked session in daemon status");
    assert_eq!(session_entry["active_account_id"], json!("acct-07"));

    env.stop_daemon().await;
}

#[tokio::test]
async fn e2e_concurrent_acp_daemon_autostart_starts_single_daemon() {
    let env = E2eEnv::new();
    let runtime_paths = RuntimePaths::resolve(&env.data_dir).expect("runtime paths");
    assert!(
        !is_daemon_lock_held(&runtime_paths).unwrap_or(true),
        "no pre-started daemon should exist"
    );

    // Spawn 3 `agy-acp-proxy acp` processes simultaneously against the fresh `<data_dir>`
    // to race `daemon.spawn.lock` / `daemon.lock` / `daemon.json` creation.
    let barrier = Arc::new(Barrier::new(3));
    let mut join_set = JoinSet::new();

    for idx in 0..3 {
        let b = Arc::clone(&barrier);
        let mut cmd = TokioCommand::new(proxy_bin());
        cmd.arg("acp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        env.configure_tokio_cmd(&mut cmd, true);
        let tracked = Arc::clone(&env.tracked_child_pids);

        join_set.spawn(async move {
            b.wait().await;
            let mut child = cmd.spawn().expect("spawn concurrent acp");
            if let Some(pid) = child.id()
                && let Ok(mut g) = tracked.lock()
            {
                g.push(pid);
            }
            let stdin = child.stdin.take().expect("stdin");
            let stdout = child.stdout.take().expect("stdout");
            let stderr = child.stderr.take().expect("stderr");

            let stderr_buf = Arc::new(Mutex::new(String::new()));
            let stderr_ref = Arc::clone(&stderr_buf);
            let stderr_task = tokio::spawn(async move {
                let mut r = BufReader::new(stderr);
                let mut s = String::new();
                let _ = r.read_to_string(&mut s).await;
                if let Ok(mut g) = stderr_ref.lock() {
                    *g = s;
                }
            });

            let mut client = AcpStdioClient {
                child: Some(child),
                writer: Some(AcpWriter::new(stdin)),
                reader: AcpReader::new(BufReader::new(stdout)),
                stderr_buf,
                stderr_task: Some(stderr_task),
                next_id: 1,
            };

            let (init_res, _) = client
                .call(
                    methods::INITIALIZE,
                    Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
                )
                .await;
            let init_val = init_res.unwrap_or_else(|e| panic!("client {idx} initialize err: {e}"));
            assert_eq!(init_val["agentInfo"]["version"], json!("1.5.22"));

            let (status, err_out) = client.close_and_wait().await;
            assert!(
                status.success(),
                "concurrent acp client {idx} failed ({status:?}): {err_out}"
            );
        });
    }

    while let Some(res) = join_set.join_next().await {
        res.expect("concurrent acp task succeeded");
    }

    assert!(
        is_daemon_lock_held(&runtime_paths).expect("check daemon lock"),
        "single shared daemon should hold daemon.lock"
    );
    let info_before = read_daemon_info(&runtime_paths)
        .expect("read daemon.json")
        .expect("daemon.json must exist");
    assert!(is_pid_alive_sysinfo(info_before.pid));

    // Verify `daemon status --json` reports the exact same single PID.
    let status_out = env.run_cli_ok(&["daemon", "status", "--json"]);
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("daemon status");
    assert_eq!(status_json["running"], json!(true));
    assert_eq!(status_json["pid"], json!(info_before.pid));

    // Stop cleanly and confirm discovery/lock files are removed.
    env.stop_daemon().await;
    assert!(
        !is_daemon_lock_held(&runtime_paths).unwrap_or(true),
        "daemon.lock must be released after stop"
    );
    assert!(
        read_daemon_info(&runtime_paths).ok().flatten().is_none(),
        "daemon.json must be cleaned up on shutdown"
    );
}

#[tokio::test]
async fn e2e_five_concurrent_sessions_anti_stampede_failover() {
    let env = E2eEnv::new();

    // Start with `max_concurrent_sessions_per_account = 5` so all 5 concurrent clients initially
    // lease `acct-1` (rank 0), then enforce `max_concurrent_sessions_per_account = 1` via CLI
    // before all 5 simultaneously send `session/prompt` and exhaust `acct-1`.
    let mut specs = vec![SeedAccountSpec::healthy(
        "acct-1",
        0,
        Some(json!({
            "version": "1.5.22",
            "exclusive_db_lock": false,
            "repeat_last_turn": true,
            "turns": [
                {
                    "action": "rate_limited_429_end_turn",
                    "delay_ms": 80,
                    "stream_chunk": "LEAKED_ACCT1_429",
                    "reset_delay": "300s"
                }
            ]
        })),
    )];

    for idx in 2..=6 {
        let id = format!("acct-{idx}");
        specs.push(SeedAccountSpec::healthy(
            &id,
            i64::from(idx - 1),
            Some(json!({
                "version": "1.5.22",
                "exclusive_db_lock": true,
                "turns": [
                    {
                        "action": "success",
                        "reply": format!("Recovered cleanly on {id}")
                    }
                ]
            })),
        ));
    }

    env.seed_accounts(specs, |settings| {
        settings.max_concurrent_sessions_per_account = 5;
        settings.max_failovers_per_turn = 8;
    })
    .await;

    let _daemon = env.spawn_daemon_start(&[]).await;

    let mut clients = Vec::with_capacity(5);
    let mut session_ids = Vec::with_capacity(5);
    for idx in 0..5 {
        let ws = env.workspace_dir(&format!("stampede-{idx}"));
        let mut client = env.spawn_acp_client(&[]).await;
        let (init_res, _) = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        assert!(init_res.is_ok());

        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.expect("session/new")["sessionId"]
            .as_str()
            .expect("sessionId")
            .to_owned();
        clients.push(client);
        session_ids.push(sid);
    }

    // Confirm all 5 sessions currently hold live leases on acct-1.
    let pre_accounts: Vec<AccountSummary> =
        serde_json::from_slice(&env.run_cli_ok(&["accounts", "list", "--json"]).stdout)
            .expect("accounts list before prompt");
    let pre_acct1 = pre_accounts
        .iter()
        .find(|a| a.record.id.as_str() == "acct-1")
        .expect("acct-1 present");
    assert_eq!(
        pre_acct1.active_session_count, 5,
        "all 5 sessions must initially lease acct-1"
    );

    // Enforce anti-stampede soft concurrency cap = 1 across the live daemon and connected proxies.
    env.run_cli_ok(&["config", "set", "max-concurrent-sessions", "1"]);

    // Trigger simultaneous `session/prompt` across all 5 stdio ACP clients.
    let barrier = Arc::new(Barrier::new(5));
    let mut join_set = JoinSet::new();
    for (mut client, sid) in clients.into_iter().zip(session_ids.into_iter()) {
        let b = Arc::clone(&barrier);
        join_set.spawn(async move {
            b.wait().await;
            let (prompt_res, side) = client
                .call(
                    methods::SESSION_PROMPT,
                    Some(json!({
                        "sessionId": sid,
                        "prompt": [{ "type": "text", "text": "concurrent depletion prompt" }]
                    })),
                )
                .await;
            let val = prompt_res.unwrap_or_else(|err| {
                panic!("concurrent session {sid} failed instead of failing over: {err}")
            });
            assert_eq!(val["stopReason"], json!("end_turn"));

            let text = collect_streamed_text(&side);
            assert!(
                !text.contains("LEAKED_ACCT1_429"),
                "leaked error text in {sid}: {text}"
            );
            assert!(
                text.contains("Recovered cleanly on acct-"),
                "missing recovery reply in {sid}: {text}"
            );
            (client, sid, text)
        });
    }

    let mut recovered_clients = Vec::new();
    let mut assigned_replies = HashSet::new();
    while let Some(res) = join_set.join_next().await {
        let (client, sid, text) = res.expect("join concurrent prompt task");
        let marker = text
            .split("Recovered cleanly on ")
            .nth(1)
            .expect("account id marker")
            .trim()
            .to_owned();
        assigned_replies.insert(marker);
        recovered_clients.push((client, sid));
    }

    // All 5 sessions MUST spread across the 5 healthy accounts acct-2..acct-6 (no stampede into acct-2!).
    assert_eq!(
        assigned_replies.len(),
        5,
        "expected 5 distinct recovery accounts, got: {assigned_replies:?}"
    );
    for idx in 2..=6 {
        assert!(
            assigned_replies.contains(&format!("acct-{idx}")),
            "expected acct-{idx} to receive one spread session, got: {assigned_replies:?}"
        );
    }

    // Inspect live daemon status while all 5 sessions remain open: acct-1 has 0 leases & cooling_down,
    // while acct-2..acct-6 each hold exactly 1 lease.
    let mid_accounts: Vec<AccountSummary> =
        serde_json::from_slice(&env.run_cli_ok(&["accounts", "list", "--json"]).stdout)
            .expect("accounts list after simultaneous failover");
    let mid_acct1 = mid_accounts
        .iter()
        .find(|a| a.record.id.as_str() == "acct-1")
        .expect("acct-1");
    assert_eq!(mid_acct1.active_session_count, 0);
    assert_eq!(mid_acct1.health, AccountHealthState::CoolingDown);
    for idx in 2..=6 {
        let id = format!("acct-{idx}");
        let acc = mid_accounts
            .iter()
            .find(|a| a.record.id.as_str() == id)
            .expect("healthy account");
        assert_eq!(
            acc.active_session_count, 1,
            "expected anti-stampede cap=1 on {id}"
        );
    }

    for (client, _sid) in recovered_clients {
        let (status, err_txt) = client.close_and_wait().await;
        assert!(status.success(), "acp exit error: {err_txt}");
    }

    env.stop_daemon().await;
}

#[tokio::test]
async fn e2e_usage_json_via_shim_under_usage_home_override() {
    let env = E2eEnv::new();

    let usage_scenario = json!({
        "version": "1.5.22",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Five Hour Limit Remaining",
                        "window": "5h",
                        "remaining_fraction": 1.0,
                        "reset_time": "1970-01-01T00:00:00Z"
                    },
                    {
                        "id": "gemini-weekly",
                        "name": "Weekly Limit Remaining",
                        "window": "weekly",
                        "remaining_fraction": 1.0,
                        "reset_time": "1970-01-01T00:00:00Z"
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
                        "remaining_fraction": 1.0,
                        "reset_time": "1970-01-01T00:00:00Z"
                    }
                ]
            }
        ],
        "turns": [
            {
                "action": "rate_limited_429_end_turn",
                "reset_delay": "600s",
                "stream_chunk": "LEAKED_USAGE_429"
            }
        ]
    });

    let acct2_scenario = json!({
        "version": "1.5.22",
        "usage_groups": usage_scenario["usage_groups"].clone(),
        "turns": [
            {
                "action": "success",
                "reply": "Success on acct-2 after acct-1 cooldown"
            }
        ]
    });

    env.seed_accounts(
        vec![
            SeedAccountSpec::healthy("acct-1", 0, Some(usage_scenario)),
            SeedAccountSpec::healthy("acct-2", 1, Some(acct2_scenario)),
        ],
        |_| {},
    )
    .await;

    // 1. Install real `<data_dir>/bin/agy[.exe]` + `.agy-acp-proxy-data-dir` sidecar.
    env.run_cli_ok(&["install-shim", "--json"]);
    let installed_shim = bin_dir(&env.data_dir).join(shim_file_name());
    let sidecar_path = bin_dir(&env.data_dir).join(DATA_DIR_SIDECAR_FILENAME);
    assert!(installed_shim.is_file(), "shim must exist");
    assert!(sidecar_path.is_file(), "sidecar must exist");

    let _daemon = env.spawn_daemon_start(&[]).await;

    // Populate proactive usage snapshots for BOTH accounts in the pool.
    env.run_cli_ok(&["accounts", "refresh-quota"]);

    // 2. Execute installed shim `<data_dir>/bin/agy[.exe] usage --json` with HOME/USERPROFILE
    //    overridden to an empty `<tmp_usage_home>` and NO `AGY_ACP_PROXY_DATA_DIR` in env.
    let tmp_usage_home = env.root.join("t3-profile").join("usage-home");
    let usage_local_appdata = env.root.join("usage-isolated-local");
    let usage_xdg_data = env.root.join("usage-isolated-xdg");
    fs::create_dir_all(&tmp_usage_home).expect("mkdir usage-home");
    fs::create_dir_all(&usage_local_appdata).expect("mkdir usage local");
    fs::create_dir_all(&usage_xdg_data).expect("mkdir usage xdg");

    let run_shim_usage = || {
        let mut cmd = Command::new(&installed_shim);
        cmd.args(["usage", "--json"])
            .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .env_remove(AGY_ACP_PROXY_DATA_DIR_ENV)
            .env("HOME", &tmp_usage_home)
            .env("USERPROFILE", &tmp_usage_home)
            .env("LOCALAPPDATA", &usage_local_appdata)
            .env("APPDATA", &usage_local_appdata)
            .env("XDG_DATA_HOME", &usage_xdg_data)
            .env("PATH", join_path_dirs(&[&env.mock_bin_dir]));
        cmd.output().expect("run installed shim usage --json")
    };

    let initial_usage_out = run_shim_usage();
    assert!(
        initial_usage_out.status.success(),
        "shim usage --json failed: stderr={}",
        String::from_utf8_lossy(&initial_usage_out.stderr)
    );
    let initial_parsed: UsageCliOutput =
        serde_json::from_slice(&initial_usage_out.stdout).expect("parse initial UsageCliOutput");
    assert_eq!(initial_parsed.status, "SUCCESS");
    assert_eq!(initial_parsed.command.name, "usage");
    let initial_gemini = initial_parsed
        .command
        .data
        .groups
        .iter()
        .find(|g| g.name.as_deref() == Some("Gemini Models"))
        .expect("Gemini Models group");
    assert!(
        initial_parsed
            .command
            .data
            .groups
            .iter()
            .any(|g| g.name.as_deref() == Some("Claude and GPT models"))
    );
    let initial_5h = initial_gemini
        .buckets
        .as_ref()
        .expect("buckets")
        .iter()
        .find(|b| b.id == "gemini-5h")
        .expect("gemini-5h");
    assert_eq!(initial_5h.remaining_fraction, Some(1.0));
    assert_eq!(
        initial_5h.reset_time.as_deref(),
        Some("1970-01-01T00:00:00Z")
    );

    // 3. Trigger a reactive cooldown on `acct-1` via a real `acp` turn (`429` + `reset_delay=600s`).
    let ws = env.workspace_dir("usage-cooldown");
    let mut client = env.spawn_acp_client(&[]).await;
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init_res.is_ok());
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "trigger reactive cooldown" }]
            })),
        )
        .await;
    assert_eq!(prompt_res.expect("prompt")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("Success on acct-2"));
    let (acp_exit, _) = client.close_and_wait().await;
    assert!(acp_exit.success());

    // 4. Re-run shim `usage --json` under `HOME`/`USERPROFILE=<tmp_usage_home>` without `AGY_ACP_PROXY_DATA_DIR`.
    //    Pool mean for Gemini Models drops immediately from 1.0 -> 0.5 with a future `reset_time`.
    let after_usage_out = run_shim_usage();
    assert!(
        after_usage_out.status.success(),
        "post-cooldown shim usage --json failed: stderr={}",
        String::from_utf8_lossy(&after_usage_out.stderr)
    );
    let after_parsed: UsageCliOutput = serde_json::from_slice(&after_usage_out.stdout)
        .expect("parse post-cooldown UsageCliOutput");
    let after_gemini = after_parsed
        .command
        .data
        .groups
        .iter()
        .find(|g| g.name.as_deref() == Some("Gemini Models"))
        .expect("Gemini Models group after cooldown");
    let after_5h = after_gemini
        .buckets
        .as_ref()
        .expect("buckets")
        .iter()
        .find(|b| b.id == "gemini-5h")
        .expect("gemini-5h");
    let frac = after_5h.remaining_fraction.expect("remaining_fraction");
    assert!(
        (frac - 0.5).abs() < 1e-6,
        "expected reduced pool mean 0.5 after 1/2 accounts cooled down, got {frac}"
    );
    let reset_ts = after_5h.reset_time.as_deref().expect("reset_time");
    assert_ne!(reset_ts, "1970-01-01T00:00:00Z");
    let parsed_reset = chrono::DateTime::parse_from_rfc3339(reset_ts).expect("valid RFC3339");
    assert!(
        parsed_reset.with_timezone(&Utc) > Utc::now(),
        "expected future reset_time after reactive cooldown, got {reset_ts}"
    );

    // Confirm ZERO phantom `daemon.json`, `proxy.db`, or files were created in `<tmp_usage_home>`
    // or fallback LOCALAPPDATA / XDG_DATA_HOME directories.
    let usage_home_entries: Vec<_> = fs::read_dir(&tmp_usage_home)
        .expect("readdir usage-home")
        .filter_map(Result::ok)
        .collect();
    assert!(
        usage_home_entries.is_empty(),
        "expected zero files inside <tmp_usage_home>, found: {usage_home_entries:?}"
    );
    assert!(!usage_local_appdata.join("agy-acp-proxy").exists());
    assert!(!usage_xdg_data.join("agy-acp-proxy").exists());

    env.stop_daemon().await;
}

#[tokio::test]
async fn e2e_legacy_agy_version_usage_fallback_and_reactive_failover() {
    let env = E2eEnv::new();

    let mut acct1 = SeedAccountSpec::healthy(
        "acct-1",
        0,
        Some(json!({
            "version": "1.5.16",
            "exclusive_db_lock": false,
            "turns": [
                {
                    "action": "rate_limited_429_end_turn",
                    "stream_chunk": "LEAKED_LEGACY_1516_ERROR",
                    "reset_delay": "180s"
                }
            ]
        })),
    );
    acct1.agy_version = "1.5.16".to_owned();

    let mut acct2 = SeedAccountSpec::healthy(
        "acct-2",
        1,
        Some(json!({
            "version": "1.5.16",
            "exclusive_db_lock": true,
            "turns": [
                {
                    "action": "success",
                    "reply": "Reactive 1.5.16 failover reply!"
                }
            ]
        })),
    );
    acct2.agy_version = "1.5.16".to_owned();

    env.seed_accounts(vec![acct1, acct2], |_| {}).await;

    let _daemon = env
        .spawn_daemon_start(&[("MOCK_AGY_VERSION", "1.5.16")])
        .await;

    // 1. `usage --json` on `< 1.5.22` MUST exit with code 2 and exact `unexpected argument "usage"`.
    let usage_out =
        env.run_cli_with_extra_env(&["usage", "--json"], &[("MOCK_AGY_VERSION", "1.5.16")]);
    assert_eq!(
        usage_out.status.code(),
        Some(2),
        "expected exit code 2 on < 1.5.22 usage --json; stderr={}",
        String::from_utf8_lossy(&usage_out.stderr)
    );
    assert!(
        usage_out.stdout.is_empty(),
        "expected zero stdout on unsupported usage --json"
    );
    let usage_stderr = String::from_utf8_lossy(&usage_out.stderr);
    assert!(
        usage_stderr.contains("unexpected argument \"usage\""),
        "expected unexpected argument \"usage\" on stderr, got: {usage_stderr}"
    );

    // 2. `acp` still executes reactive failover on `end_turn` + `step_type = 17` cleanly.
    let ws = env.workspace_dir("legacy-1516");
    let mut client = env
        .spawn_acp_client(&[("MOCK_AGY_VERSION", "1.5.16")])
        .await;
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let init_val = init_res.expect("initialize");
    assert_eq!(init_val["agentInfo"]["version"], json!("1.5.16"));

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();

    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "test 1.5.16 reactive failover" }]
            })),
        )
        .await;
    assert_eq!(prompt_res.expect("prompt")["stopReason"], json!("end_turn"));

    let text = collect_streamed_text(&side);
    assert!(text.contains("Reactive 1.5.16 failover reply!"));
    assert!(!text.contains("LEAKED_LEGACY_1516_ERROR"));

    let (status, _) = client.close_and_wait().await;
    assert!(status.success());

    let post_accounts: Vec<AccountSummary> =
        serde_json::from_slice(&env.run_cli_ok(&["accounts", "list", "--json"]).stdout)
            .expect("accounts list");
    assert_eq!(
        post_accounts
            .iter()
            .find(|a| a.record.id.as_str() == "acct-1")
            .expect("acct-1")
            .health,
        AccountHealthState::CoolingDown
    );

    env.stop_daemon().await;
}

#[test]
fn e2e_install_shim_and_self_recursion_guard() {
    let env = E2eEnv::new();
    let mock_t3_profile = env
        .isolated_t3_state
        .join("providers")
        .join("antigravity")
        .join("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    fs::create_dir_all(&mock_t3_profile).expect("mkdir mock_t3_profile");

    // 1. Run `install-shim --t3-profile <mock_t3_profile> --json`.
    let install_out = env.run_cli_ok(&[
        "install-shim",
        "--t3-profile",
        mock_t3_profile.to_string_lossy().as_ref(),
        "--json",
    ]);
    let install_json: Value =
        serde_json::from_slice(&install_out.stdout).expect("parse install-shim JSON");

    let expected_shim = bin_dir(&env.data_dir).join(shim_file_name());
    let expected_sidecar = bin_dir(&env.data_dir).join(DATA_DIR_SIDECAR_FILENAME);
    let expected_shared = mock_t3_profile.join(ANTIGRAVITY_APP_DATA_DIR);

    assert!(expected_shim.is_file(), "installed shim missing");
    assert!(expected_sidecar.is_file(), "sidecar file missing");
    assert_eq!(
        normalize_path_best_effort(Path::new(
            install_json["shim_path"].as_str().expect("shim_path")
        ))
        .expect("norm shim"),
        normalize_path_best_effort(&expected_shim).expect("norm expected shim")
    );
    assert_eq!(
        normalize_path_best_effort(Path::new(
            install_json["t3_profile_dir"]
                .as_str()
                .expect("t3_profile_dir")
        ))
        .expect("norm t3"),
        normalize_path_best_effort(&mock_t3_profile).expect("norm expected t3")
    );
    assert_eq!(
        normalize_path_best_effort(Path::new(
            install_json["canonical_shared_root"]
                .as_str()
                .expect("canonical_shared_root")
        ))
        .expect("norm shared"),
        normalize_path_best_effort(&expected_shared).expect("norm expected shared")
    );

    let sidecar_contents = fs::read_to_string(&expected_sidecar).expect("read sidecar");
    assert_eq!(
        normalize_path_best_effort(Path::new(sidecar_contents.trim())).expect("norm sidecar path"),
        normalize_path_best_effort(&env.data_dir).expect("norm data_dir")
    );

    // Ensure `<t3_profile>/antigravity-acp/{conversations,brain,annotations,implicit}` are real
    // non-symlink directories and `config/{mcp_config,hooks}.json` are NOT created.
    for sub in ["conversations", "brain", "annotations", "implicit"] {
        let p = expected_shared.join(sub);
        assert!(p.is_dir(), "expected real shared subdir {}", p.display());
        assert!(
            !fs::symlink_metadata(&p)
                .expect("lstat shared sub")
                .file_type()
                .is_symlink(),
            "{} must not be a symlink",
            p.display()
        );
    }
    assert!(
        !mock_t3_profile
            .join("config")
            .join("mcp_config.json")
            .exists()
    );
    assert!(!mock_t3_profile.join("config").join("hooks.json").exists());

    // 2. Point `PATH` at `<data_dir>/bin` FIRST before `<mock_bin_dir>`: `doctor --json` MUST skip
    //    its own shim and resolve `mock-agy` from `<mock_bin_dir>`.
    let shim_first_path = join_path_dirs(&[&bin_dir(&env.data_dir), &env.mock_bin_dir]);
    let mut doc_cmd = Command::new(proxy_bin());
    doc_cmd.args(["doctor", "--json"]);
    env.configure_std_cmd(&mut doc_cmd, true);
    doc_cmd.env("PATH", &shim_first_path);
    let doc_out = doc_cmd.output().expect("run doctor with shim-first PATH");
    assert!(
        doc_out.status.success(),
        "doctor failed with shim-first PATH: stderr={}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let report: DoctorReport = serde_json::from_slice(&doc_out.stdout).expect("parse DoctorReport");
    let discovered = report.agy_binary.expect("discovered agy_binary");
    assert_ne!(
        normalize_path_best_effort(&discovered).expect("norm discovered"),
        normalize_path_best_effort(&expected_shim).expect("norm shim"),
        "doctor resolved its own shim instead of skipping <data_dir>/bin!"
    );
    assert_eq!(
        normalize_path_best_effort(&discovered).expect("norm discovered"),
        normalize_path_best_effort(&env.mock_agy_path).expect("norm mock_agy")
    );
    assert_eq!(
        report
            .checks
            .iter()
            .find(|c| c.name == "shim_binary")
            .expect("shim_binary")
            .status,
        DoctorCheckStatus::Pass
    );

    // 3. With ONLY `<data_dir>/bin` on `PATH` and no real upstream `agy`, `doctor` MUST refuse to
    //    select the shim (`agy_binary == None`).
    let shim_only_path = join_path_dirs(&[&bin_dir(&env.data_dir)]);
    let mut doc_only_cmd = Command::new(proxy_bin());
    doc_only_cmd.args(["doctor", "--json"]);
    env.configure_std_cmd(&mut doc_only_cmd, true);
    doc_only_cmd.env("PATH", &shim_only_path);
    let doc_only_out = doc_only_cmd.output().expect("run doctor shim-only");
    assert_eq!(doc_only_out.status.code(), Some(1));
    let doc_only_report: DoctorReport =
        serde_json::from_slice(&doc_only_out.stdout).expect("parse shim-only DoctorReport");
    assert!(
        doc_only_report.agy_binary.is_none(),
        "shim-only PATH must never resolve shim as upstream agy: {:?}",
        doc_only_report.agy_binary
    );

    // 4. Running either `agy-acp-proxy` or the installed shim with `AGY_ACP_PROXY_ACTIVE=1`
    //    must fail fast on `stderr` with zero `stdout`.
    for (bin, args) in [
        (proxy_bin(), vec!["--version"]),
        (proxy_bin(), vec!["acp"]),
        (expected_shim.as_path(), vec!["acp"]),
        (expected_shim.as_path(), vec!["usage", "--json"]),
    ] {
        let mut rec_cmd = Command::new(bin);
        rec_cmd.args(&args);
        env.configure_std_cmd(&mut rec_cmd, true);
        rec_cmd.env(AGY_ACP_PROXY_ACTIVE_ENV, "1");
        let rec_out = rec_cmd.output().expect("run recursive guard check");
        assert!(
            !rec_out.status.success(),
            "AGY_ACP_PROXY_ACTIVE=1 must exit non-zero for {} {:?}",
            bin.display(),
            args
        );
        assert!(
            rec_out.stdout.is_empty(),
            "AGY_ACP_PROXY_ACTIVE=1 leaked stdout for {} {:?}: {}",
            bin.display(),
            args,
            String::from_utf8_lossy(&rec_out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&rec_out.stderr).contains(AGY_ACP_PROXY_ACTIVE_ENV),
            "expected AGY_ACP_PROXY_ACTIVE on stderr"
        );
    }
}

#[tokio::test]
async fn e2e_safe_account_deletion_preserves_shared_history() {
    let env = E2eEnv::new();

    env.seed_accounts(
        vec![
            SeedAccountSpec::healthy(
                "acct-1",
                0,
                Some(json!({
                    "version": "1.5.22",
                    "exclusive_db_lock": true,
                    "turns": [
                        { "action": "success", "reply": "Turn 1 created by acct-1!" }
                    ]
                })),
            ),
            SeedAccountSpec::healthy(
                "acct-2",
                1,
                Some(json!({
                    "version": "1.5.22",
                    "exclusive_db_lock": true,
                    "turns": [
                        { "action": "success", "reply": "Turn 2 resumed on acct-2!" }
                    ]
                })),
            ),
        ],
        |_| {},
    )
    .await;

    let ws = env.workspace_dir("safe-delete");

    // 1. Run Turn 1 via Account 1, producing `<shared>/conversations/<sessionId>.db` and shared brain artifact.
    let mut client1 = env.spawn_acp_client(&[]).await;
    let (init1, _) = client1
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init1.is_ok());

    let (new_res, _) = client1
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();

    let (turn1_res, turn1_side) = client1
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "hello turn 1" }]
            })),
        )
        .await;
    assert_eq!(turn1_res.expect("turn 1")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&turn1_side).contains("Turn 1 created by acct-1!"));

    let shared_db = env
        .shared_root
        .join("conversations")
        .join(format!("{sid}.db"));
    assert!(shared_db.is_file(), "shared conversation DB must exist");

    let shared_brain_dir = env.shared_root.join("brain").join(&sid);
    fs::create_dir_all(&shared_brain_dir).expect("mkdir shared brain session dir");
    let shared_note = shared_brain_dir.join("note.txt");
    fs::write(&shared_note, b"shared brain artifact preserved\n").expect("write brain note.txt");

    let acct1_home = account_home_dir(&env.data_dir, &AccountId::from("acct-1"));
    assert!(acct1_home.is_dir());

    // 2. Delete acct-1 with `--force-drain` WHILE `client1` holds its active lease.
    env.run_cli_ok(&["accounts", "remove", "acct-1", "--force-drain"]);

    // Verify Account 1 home is deleted while shared files remain 100% intact.
    assert!(!acct1_home.exists(), "acct-1 home must be removed");
    assert!(
        shared_db.is_file(),
        "shared <sessionId>.db must remain intact"
    );
    assert_eq!(
        fs::read_to_string(&shared_note).expect("read preserved note.txt"),
        "shared brain artifact preserved\n"
    );

    let (status1, _) = client1.close_and_wait().await;
    assert!(status1.success());

    // 3. Resume the exact same `sessionId` via Account 2 in a fresh `acp` process.
    let mut client2 = env.spawn_acp_client(&[]).await;
    let (init2, _) = client2
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init2.is_ok());

    let (resume_res, _) = client2
        .call(
            methods::SESSION_RESUME,
            Some(json!({
                "sessionId": sid,
                "cwd": ws,
                "mcpServers": []
            })),
        )
        .await;
    assert!(
        resume_res.is_ok(),
        "Account 2 session/resume failed: {resume_res:?}"
    );

    let (turn2_res, turn2_side) = client2
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "hello turn 2" }]
            })),
        )
        .await;
    assert_eq!(turn2_res.expect("turn 2")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&turn2_side).contains("Turn 2 resumed on acct-2!"));

    let (status2, _) = client2.close_and_wait().await;
    assert!(status2.success());

    // Verify `<shared>/conversations/<sessionId>.db` holds steps from BOTH Account 1 and Account 2.
    let conn = Connection::open_with_flags(
        &shared_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open shared session DB read-only");
    let step_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM steps", [], |r| r.get(0))
        .expect("count steps");
    assert!(
        step_count >= 4,
        "expected both turns persisted in shared DB, found {step_count} steps"
    );

    env.stop_daemon().await;
}

#[tokio::test]
async fn e2e_live_daemon_web_ui_security_and_sse() {
    let env = E2eEnv::new();

    let usage_scenario = json!({
        "version": "1.5.22",
        "usage_groups": [
            {
                "name": "Gemini Models",
                "buckets": [
                    {
                        "id": "gemini-5h",
                        "name": "Five Hour Limit Remaining",
                        "window": "5h",
                        "remaining_fraction": 0.9,
                        "reset_time": "2026-12-08T10:00:00Z"
                    }
                ]
            }
        ]
    });

    env.seed_accounts(
        vec![SeedAccountSpec::healthy("acct-1", 0, Some(usage_scenario))],
        |_| {},
    )
    .await;

    let mut daemon_guard = env.spawn_daemon_start(&[]).await;
    let discovery = daemon_guard.discovery.clone();
    let addr = extract_host_port(&discovery.web_ui_url);
    let port: u16 = addr
        .rsplit_once(':')
        .expect("host:port")
        .1
        .parse()
        .expect("parse bound port");
    let token = discovery.auth_token.clone();
    assert!(!token.is_empty());

    // 1. DNS rebinding (`Host: evil.example:<port>`) rejected with 403 across `/`, `/api/overview`, `/api/events`.
    for (path, with_auth) in [("/", false), ("/api/overview", true), ("/api/events", true)] {
        let auth_hdr = if with_auth {
            format!("Authorization: Bearer {token}\r\n")
        } else {
            String::new()
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: evil.example:{port}\r\n{auth_hdr}Connection: close\r\n\r\n"
        );
        let (code, headers, _) = send_raw_http_request(&addr, &req).await;
        assert_eq!(code, 403, "expected 403 for evil Host on {path}");
        assert_common_security_headers(&headers, path.starts_with("/api/"));
    }

    // 2. Unauthenticated AND `?token=<valid>` rejected with 401 on `/api/overview` & `/api/events`.
    for path in ["/api/overview", "/api/events"] {
        let req_unauth =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        let (code_unauth, headers_unauth, _) = send_raw_http_request(&addr, &req_unauth).await;
        assert_eq!(code_unauth, 401, "expected 401 unauthenticated on {path}");
        assert_eq!(
            headers_unauth.get("www-authenticate").map(String::as_str),
            Some("Bearer")
        );
        assert_common_security_headers(&headers_unauth, true);

        let req_query = format!(
            "GET {path}?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        let (code_query, headers_query, _) = send_raw_http_request(&addr, &req_query).await;
        assert_eq!(
            code_query, 401,
            "?token= query param must never authenticate {path}"
        );
        assert_common_security_headers(&headers_query, true);
    }

    // 3. Authenticated `POST /api/accounts/refresh-all` without CSRF, with `Sec-Fetch-Site: cross-site`,
    //    or with bad `Origin` rejected with 403.
    let bad_mutation_reqs = [
        (
            "missing CSRF",
            format!(
                "POST /api/accounts/refresh-all HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "Sec-Fetch-Site: cross-site",
            format!(
                "POST /api/accounts/refresh-all HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n{CSRF_HEADER_NAME}: {token}\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        ),
        (
            "bad Origin",
            format!(
                "POST /api/accounts/refresh-all HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n{CSRF_HEADER_NAME}: {token}\r\nOrigin: https://evil.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        ),
    ];
    for (label, raw) in bad_mutation_reqs {
        let (code, headers, _) = send_raw_http_request(&addr, &raw).await;
        assert_eq!(code, 403, "expected 403 for {label}");
        assert_common_security_headers(&headers, true);
    }

    // 4. Valid `GET /`, `GET /api/overview`, `GET /api/accounts` succeed with required headers.
    let (root_code, root_headers, root_body) = send_raw_http_request(
        &addr,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(root_code, 200);
    assert_common_security_headers(&root_headers, false);
    assert!(
        String::from_utf8_lossy(&root_body).contains("<html")
            || String::from_utf8_lossy(&root_body).contains("<!doctype html"),
        "expected static HTML shell"
    );

    let (ov_code, ov_headers, ov_body) = send_raw_http_request(
        &addr,
        &format!(
            "GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(ov_code, 200);
    assert_common_security_headers(&ov_headers, true);
    let overview: PoolOverview = serde_json::from_slice(&ov_body).expect("parse PoolOverview");
    assert_eq!(overview.total_accounts, 1);

    let (acc_code, acc_headers, acc_body) = send_raw_http_request(
        &addr,
        &format!(
            "GET /api/accounts HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(acc_code, 200);
    assert_common_security_headers(&acc_headers, true);
    let accounts: Vec<AccountSummary> =
        serde_json::from_slice(&acc_body).expect("parse AccountSummary list");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].record.id.as_str(), "acct-1");

    // 5. Live `GET /api/events` SSE stream with valid Bearer + Host, triggered by valid `POST /api/accounts/refresh-all`.
    let mut sse_stream = TcpStream::connect(&addr)
        .await
        .expect("connect SSE TcpStream");
    sse_stream
        .write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write SSE request");

    let mut sse_reader = BufReader::new(sse_stream);
    let mut header_map = HashMap::new();
    let mut status_line = String::new();
    sse_reader
        .read_line(&mut status_line)
        .await
        .expect("read SSE status line");
    assert!(
        status_line.contains("200"),
        "expected 200 OK on SSE, got: {status_line}"
    );
    loop {
        let mut line = String::new();
        sse_reader
            .read_line(&mut line)
            .await
            .expect("read SSE header line");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            header_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    assert_common_security_headers(&header_map, true);
    assert!(
        header_map
            .get("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
    );

    // Trigger a live quota refresh mutation with valid Bearer + CSRF + Origin + Sec-Fetch-Site.
    let (mut_code, mut_headers, _) = send_raw_http_request(
        &addr,
        &format!(
            "POST /api/accounts/refresh-all HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n{CSRF_HEADER_NAME}: {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(mut_code, 200);
    assert_common_security_headers(&mut_headers, true);

    let mut sse_payload = String::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !sse_payload.contains("quota_refreshed") && !sse_payload.contains("overview_updated")
        {
            let mut line = String::new();
            let n = sse_reader
                .read_line(&mut line)
                .await
                .expect("read SSE line");
            assert!(n > 0, "SSE closed unexpectedly");
            sse_payload.push_str(&line);
        }
    })
    .await
    .expect("timed out waiting for live SSE event");
    assert!(!sse_payload.contains(&token), "SSE leaked auth_token");

    drop(sse_reader);
    env.stop_daemon().await;
    let exit_status = daemon_guard.wait_exit().await;
    assert!(
        exit_status.success(),
        "daemon start exited cleanly after stop: {exit_status:?}"
    );
}

#[test]
fn e2e_doctor_live_agy_discovery_smoke() {
    let env = E2eEnv::new();

    // Install shim in `<data_dir>/bin` first, then run `doctor --json` with `<data_dir>/bin`
    // prepended to the host's inherited `PATH` while keeping HOME/USERPROFILE/T3CODE_STATE_DIR
    // completely isolated from user `~/.gemini` and `~/.t3`.
    env.run_cli_ok(&["install-shim", "--json"]);
    let shim_bin_dir = bin_dir(&env.data_dir);
    let shim_path = normalize_path_best_effort(&shim_bin_dir.join(shim_file_name()))
        .expect("normalize shim path");

    let mut path_entries = vec![shim_bin_dir];
    if let Some(host_path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&host_path));
    }
    let joined_path = std::env::join_paths(path_entries).expect("join host PATH");

    let mut cmd = Command::new(proxy_bin());
    cmd.args(["doctor", "--json"]);
    env.configure_std_cmd(&mut cmd, true);
    cmd.env("PATH", joined_path);
    let out = cmd.output().expect("run doctor --json against host PATH");

    // Ensure offline doctor never touches user credentials or creates `proxy.db` in `<data_dir>`.
    assert!(
        !env.data_dir.join("proxy.db").exists(),
        "offline doctor must never create proxy.db"
    );

    let report: DoctorReport = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "doctor --json produced invalid JSON ({err}); stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });

    let self_rec = report
        .checks
        .iter()
        .find(|c| c.name == "self_recursion_env")
        .expect("self_recursion_env check");
    assert_eq!(self_rec.status, DoctorCheckStatus::Pass);

    let shim_check = report
        .checks
        .iter()
        .find(|c| c.name == "shim_binary")
        .expect("shim_binary check");
    assert_eq!(shim_check.status, DoctorCheckStatus::Pass);

    let agy_check = report
        .checks
        .iter()
        .find(|c| c.name == "agy_binary")
        .expect("agy_binary check");

    if let Some(found) = &report.agy_binary {
        let norm_found = normalize_path_best_effort(found).expect("normalize found agy");
        assert_ne!(
            norm_found, shim_path,
            "doctor must NEVER resolve its own shim as upstream agy"
        );
        assert!(
            !norm_found.starts_with(bin_dir(&env.data_dir)),
            "discovered agy must not reside in <data_dir>/bin"
        );
        assert!(
            matches!(
                agy_check.status,
                DoctorCheckStatus::Pass | DoctorCheckStatus::Warn | DoctorCheckStatus::Fail
            ),
            "unexpected agy_binary check status: {:?}",
            agy_check
        );
        if report.overall_status == DoctorCheckStatus::Fail {
            assert_eq!(out.status.code(), Some(1));
        } else {
            assert!(out.status.success());
        }
    } else {
        // Minimal CI runners without `agy` installed must exit predictably with code 1 and
        // report discovery failure (never a false self-recursion or shim resolution).
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(report.overall_status, DoctorCheckStatus::Fail);
        assert_eq!(agy_check.status, DoctorCheckStatus::Fail);
        assert!(
            !agy_check.message.contains("AGY_ACP_PROXY_ACTIVE"),
            "missing local agy must not misreport self-recursion: {}",
            agy_check.message
        );
    }

    // Confirm isolated HOME/T3 state remained completely free of unexpected writes.
    assert!(!env.isolated_home.join(".gemini").exists());
}

fn read_trace_entries(trace_path: &Path) -> Vec<Value> {
    let Ok(content) = fs::read_to_string(trace_path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect()
}

#[tokio::test]
async fn e2e_cli_proxy_set_env_injection_and_live_child_recycle_on_disable() {
    use std::io::Write as _;

    let env = E2eEnv::new();
    let trace_path = env.root.join("proxy-e2e-trace.ndjson");
    let ca_cert_path = env.root.join("corp-ca.pem");
    fs::write(
        &ca_cert_path,
        "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
    )
    .expect("write corp CA PEM");
    let canonical_ca_cert =
        normalize_path_best_effort(&ca_cert_path).expect("normalize CA cert path");

    // Seed 1 healthy account with a trace-logging mock-agy scenario.
    env.seed_accounts(
        vec![SeedAccountSpec::healthy(
            "acct-proxy",
            0,
            Some(json!({
                "version": "1.5.24",
                "trace_file": trace_path.to_string_lossy(),
                "turns": [
                    {
                        "action": "success",
                        "reply": "turn-reply-ok"
                    }
                ]
            })),
        )],
        |_| {},
    )
    .await;

    // Strip any ambient host proxy variables from spawned daemon and ACP client so assertions
    // about post-disable absence are deterministic on any host machine.
    let strip_proxy_env_tokio = |cmd: &mut TokioCommand| {
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "AGY_CA_CERT",
        ] {
            cmd.env_remove(key);
        }
    };

    // 1. Start the real daemon binary with clean proxy env.
    let mut daemon_cmd = TokioCommand::new(proxy_bin());
    daemon_cmd
        .args([
            "--data-dir",
            env.data_dir.to_string_lossy().as_ref(),
            "daemon",
            "start",
            "--port",
            "0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    env.configure_tokio_cmd(&mut daemon_cmd, true);
    strip_proxy_env_tokio(&mut daemon_cmd);

    let mut daemon_child = daemon_cmd.spawn().expect("spawn daemon start");
    if let Some(pid) = daemon_child.id() {
        env.register_child_pid(pid);
    }
    let daemon_stderr = daemon_child.stderr.take().expect("daemon stderr");
    let daemon_stderr_buf = Arc::new(Mutex::new(String::new()));
    let daemon_stderr_buf_c = Arc::clone(&daemon_stderr_buf);
    let daemon_stderr_task = tokio::spawn(async move {
        let mut reader = BufReader::new(daemon_stderr);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line).await {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = daemon_stderr_buf_c.lock() {
                g.push_str(&line);
            }
            line.clear();
        }
    });

    let runtime_paths = RuntimePaths::resolve(&env.data_dir).expect("resolve runtime paths");
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(Some(st)) = daemon_child.try_wait() {
            let err_txt = daemon_stderr_buf
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            panic!("daemon exited early ({st}): {err_txt}");
        }
        if is_daemon_lock_held(&runtime_paths).unwrap_or(false)
            && let Ok(Some(info)) = read_daemon_info(&runtime_paths)
            && TcpStream::connect(extract_host_port(&info.web_ui_url))
                .await
                .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < ready_deadline,
            "timed out waiting for daemon readiness"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 2. Configure application-wide proxy via real CLI `config proxy set` with `--password-stdin`,
    //    `--no-proxy`, and `--ca-cert`.
    let mut set_cmd = Command::new(proxy_bin());
    set_cmd
        .args([
            "config",
            "proxy",
            "set",
            "http://127.0.0.1:18080",
            "--username",
            "alice",
            "--password-stdin",
            "--no-proxy",
            ".internal.corp,10.0.0.0/8",
            "--ca-cert",
            ca_cert_path.to_string_lossy().as_ref(),
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    env.configure_std_cmd(&mut set_cmd, true);

    let set_out = tokio::task::spawn_blocking(move || {
        let mut child = set_cmd.spawn().expect("spawn config proxy set");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(b"s3cr3t@pw\n")
            .expect("write proxy password to stdin");
        drop(stdin);
        child.wait_with_output().expect("wait config proxy set")
    })
    .await
    .expect("join config proxy set");
    assert!(
        set_out.status.success(),
        "config proxy set failed: stdout={} stderr={}",
        String::from_utf8_lossy(&set_out.stdout),
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_stdout = String::from_utf8_lossy(&set_out.stdout);
    let set_stderr = String::from_utf8_lossy(&set_out.stderr);
    assert!(!set_stdout.contains("s3cr3t@pw"));
    assert!(!set_stderr.contains("s3cr3t@pw"));
    let configured: ProxySettings =
        serde_json::from_slice(&set_out.stdout).expect("parse ProxySettings JSON");
    assert!(configured.enabled);
    assert!(configured.has_password);
    assert_eq!(configured.url.as_deref(), Some("http://127.0.0.1:18080"));
    assert_eq!(configured.username.as_deref(), Some("alice"));

    // 3. Spawn real `agy-acp-proxy acp` (with clean ambient proxy env) and run turn 1.
    let mut acp_cmd = TokioCommand::new(proxy_bin());
    acp_cmd
        .args(["acp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    env.configure_tokio_cmd(&mut acp_cmd, true);
    strip_proxy_env_tokio(&mut acp_cmd);

    let mut acp_child = acp_cmd.spawn().expect("spawn acp");
    if let Some(pid) = acp_child.id() {
        env.register_child_pid(pid);
    }
    let acp_stdin = acp_child.stdin.take().expect("acp stdin");
    let acp_stdout = acp_child.stdout.take().expect("acp stdout");
    let acp_stderr = acp_child.stderr.take().expect("acp stderr");
    let acp_stderr_buf = Arc::new(Mutex::new(String::new()));
    let acp_stderr_buf_c = Arc::clone(&acp_stderr_buf);
    let acp_stderr_task = tokio::spawn(async move {
        let mut reader = BufReader::new(acp_stderr);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line).await {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = acp_stderr_buf_c.lock() {
                g.push_str(&line);
            }
            line.clear();
        }
    });
    let mut client = AcpStdioClient {
        child: Some(acp_child),
        writer: Some(AcpWriter::new(acp_stdin)),
        reader: AcpReader::new(BufReader::new(acp_stdout)),
        stderr_buf: acp_stderr_buf,
        stderr_task: Some(acp_stderr_task),
        next_id: 1,
    };

    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init_res.is_ok(), "initialize failed: {init_res:?}");

    let ws = env.workspace_dir("proxy-e2e");
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    assert!(is_valid_uuid_v4(&sid));

    let (turn1_res, turn1_side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "hello through proxy" }]
            })),
        )
        .await;
    assert_eq!(
        turn1_res.expect("turn 1 succeeded")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&turn1_side).contains("turn-reply-ok"));

    // 4. Inspect mock-agy spawn trace #1 for exact proxy env + platform casing!
    let entries_after_turn1 = read_trace_entries(&trace_path);
    let acp_spawns_1: Vec<&Value> = entries_after_turn1
        .iter()
        .filter(|e| e["event"] == "spawn" && e["mode"] == "acp")
        .collect();
    assert!(
        !acp_spawns_1.is_empty(),
        "expected at least one mock-agy acp spawn in trace: {entries_after_turn1:?}"
    );
    // Use the session's live spawn (the last `acp` spawn, in case daemon did an initialize probe first).
    let spawn1 = acp_spawns_1.last().expect("live acp spawn #1");
    let pid1 = spawn1["pid"].as_u64().expect("spawn1 pid");
    let expected_env_url = "http://alice:s3cr3t%40pw@127.0.0.1:18080";
    let expected_no_proxy = "localhost,127.0.0.1,::1,.internal.corp,10.0.0.0/8";
    let penv1 = &spawn1["proxy_env"];
    assert_eq!(penv1["HTTP_PROXY"].as_str(), Some(expected_env_url));
    assert_eq!(penv1["HTTPS_PROXY"].as_str(), Some(expected_env_url));
    assert_eq!(penv1["ALL_PROXY"].as_str(), Some(expected_env_url));
    assert_eq!(penv1["NO_PROXY"].as_str(), Some(expected_no_proxy));
    let actual_ca = penv1["AGY_CA_CERT"]
        .as_str()
        .expect("AGY_CA_CERT must be injected");
    assert_eq!(
        normalize_path_best_effort(Path::new(actual_ca)).expect("norm actual ca"),
        canonical_ca_cert
    );
    #[cfg(windows)]
    {
        assert!(
            penv1["http_proxy"].is_null(),
            "Windows must inject uppercase-only proxy env: {penv1}"
        );
        assert!(penv1["https_proxy"].is_null());
        assert!(penv1["all_proxy"].is_null());
        assert!(penv1["no_proxy"].is_null());
    }
    #[cfg(not(windows))]
    {
        assert_eq!(penv1["http_proxy"].as_str(), Some(expected_env_url));
        assert_eq!(penv1["https_proxy"].as_str(), Some(expected_env_url));
        assert_eq!(penv1["all_proxy"].as_str(), Some(expected_env_url));
        assert_eq!(penv1["no_proxy"].as_str(), Some(expected_no_proxy));
    }

    // 5. While `agy-acp-proxy acp` is live and idle, disable the proxy via CLI and verify
    //    `pid1` exits promptly due to live idle-child recycling!
    let dis_out = env.run_cli_ok(&["config", "proxy", "disable"]);
    assert!(
        String::from_utf8_lossy(&dis_out.stdout).contains("Proxy disabled."),
        "expected disable confirmation: {}",
        String::from_utf8_lossy(&dis_out.stdout)
    );

    let recycle_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let pid1_u32 = u32::try_from(pid1).expect("pid1 fits in u32");
    loop {
        let entries = read_trace_entries(&trace_path);
        let pid1_exited = entries
            .iter()
            .any(|e| e["event"] == "exit" && e["mode"] == "acp" && e["pid"].as_u64() == Some(pid1))
            || !is_pid_alive_sysinfo(pid1_u32);
        if pid1_exited {
            break;
        }
        assert!(
            tokio::time::Instant::now() < recycle_deadline,
            "timed out waiting for live idle mock-agy pid={pid1} to recycle after `config proxy disable`; trace={entries:?}; acp_stderr={}",
            client.stderr_text()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 6. Send turn 2 on the SAME ACP session and verify a fresh mock-agy spawns with ZERO injected
    //    proxy env variables!
    let (turn2_res, turn2_side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "hello after proxy disabled" }]
            })),
        )
        .await;
    assert_eq!(
        turn2_res.expect("turn 2 succeeded")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&turn2_side).contains("turn-reply-ok"));

    let entries_after_turn2 = read_trace_entries(&trace_path);
    let acp_spawns_2: Vec<&Value> = entries_after_turn2
        .iter()
        .filter(|e| e["event"] == "spawn" && e["mode"] == "acp")
        .collect();
    assert!(
        acp_spawns_2.len() > acp_spawns_1.len(),
        "expected a fresh mock-agy spawn after recycle; before={} after={}",
        acp_spawns_1.len(),
        acp_spawns_2.len()
    );
    let spawn2 = acp_spawns_2.last().expect("live acp spawn #2");
    let pid2 = spawn2["pid"].as_u64().expect("spawn2 pid");
    assert_ne!(pid2, pid1, "fresh child must have a new PID");
    let penv2 = &spawn2["proxy_env"];
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "AGY_CA_CERT",
    ] {
        assert!(
            penv2[key].is_null(),
            "post-disable spawn must not have {key} injected: {penv2}"
        );
    }

    let (acp_status, _) = client.close_and_wait().await;
    assert!(acp_status.success(), "acp client exited cleanly");

    let stop_out = env.run_cli_ok(&["daemon", "stop"]);
    assert!(
        stop_out.status.success(),
        "daemon stop CLI failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    let daemon_status = tokio::time::timeout(Duration::from_secs(15), daemon_child.wait())
        .await
        .expect("daemon exit timeout")
        .expect("daemon wait");
    let _ = tokio::time::timeout(Duration::from_secs(2), daemon_stderr_task).await;
    let daemon_err = daemon_stderr_buf
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert!(
        daemon_status.success(),
        "daemon exited cleanly (status={daemon_status:?}): {daemon_err}"
    );
}

#[tokio::test]
async fn e2e_daemon_stop_drains_live_acp_client_and_releases_child() {
    let env = E2eEnv::new();
    let trace_file = env.root.join("drain-trace.ndjson");

    env.seed_accounts(
        vec![SeedAccountSpec::healthy(
            "acct-1",
            0,
            Some(json!({
                "version": "1.5.22",
                "trace_file": trace_file,
                "turns": [{
                    "action": "success",
                    "reply": "Warm reply before drain"
                }]
            })),
        )],
        |_| {},
    )
    .await;

    let mut daemon_guard = env.spawn_daemon_start(&[]).await;
    let ws = env.workspace_dir("drain-ws");

    let mut client = env.spawn_acp_client(&[]).await;
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init_res.is_ok(), "initialize failed: {init_res:?}");

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();

    let (turn_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "hello before drain" }]
            })),
        )
        .await;
    assert_eq!(turn_res.expect("turn 1")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("Warm reply before drain"));

    // Extract the live session's upstream `mock-agy` PID (the latest `acp` spawn in the trace,
    // skipping any earlier transient metadata-discovery probe spawn).
    let trace_raw = fs::read_to_string(&trace_file).expect("read trace_file");
    let mock_pid = trace_raw
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| {
            (v.get("event").and_then(Value::as_str) == Some("spawn")
                && v.get("mode").and_then(Value::as_str) == Some("acp"))
            .then(|| v.get("pid").and_then(Value::as_u64))
            .flatten()
        })
        .next_back()
        .expect("spawned mock-agy acp pid") as u32;
    assert!(
        agy_proxy_ipc::is_pid_alive(mock_pid),
        "mock-agy child pid {mock_pid} should be alive before drain"
    );

    // Run `agy-acp-proxy daemon stop --drain-clients` BEFORE reaping `client.child`!
    // On Linux/macOS this leaves the exited `acp` child as a zombie until `wait()` below,
    // directly exercising zombie-safe OS exit detection.
    let stop_data_dir = env.data_dir.clone();
    let stop_home = env.isolated_home.clone();
    let stop_local = env.isolated_local_appdata.clone();
    let stop_xdg = env.isolated_xdg_data.clone();
    let stop_t3 = env.isolated_t3_state.clone();
    let stop_mock_bin = env.mock_bin_dir.clone();
    let stop_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(proxy_bin());
        cmd.args(["daemon", "stop", "--drain-clients"])
            .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .env(AGY_ACP_PROXY_DATA_DIR_ENV, &stop_data_dir)
            .env("HOME", &stop_home)
            .env("USERPROFILE", &stop_home)
            .env("LOCALAPPDATA", &stop_local)
            .env("APPDATA", &stop_local)
            .env("XDG_DATA_HOME", &stop_xdg)
            .env("T3CODE_STATE_DIR", &stop_t3)
            .env("T3CODE_HOME", &stop_t3)
            .env("PATH", join_path_dirs(&[&stop_mock_bin]));
        cmd.output().expect("run daemon stop --drain-clients")
    })
    .await
    .expect("join stop task");

    let stop_stdout = String::from_utf8_lossy(&stop_out.stdout);
    let stop_stderr = String::from_utf8_lossy(&stop_out.stderr);
    assert!(
        stop_out.status.success(),
        "daemon stop --drain-clients failed: stdout={stop_stdout} stderr={stop_stderr}"
    );
    assert!(
        stop_stdout.contains("Drained 1/1 active ACP client(s)."),
        "expected Drained 1/1 in stdout, got: {stop_stdout} (stderr={stop_stderr})"
    );
    assert!(
        stop_stdout.contains("Daemon stopped."),
        "expected Daemon stopped. in stdout, got: {stop_stdout}"
    );

    // Verify `acp` stdout stayed strictly valid JSON-RPC until clean EOF, then reap `acp` child.
    let eof = tokio::time::timeout(Duration::from_secs(5), client.reader.read_message())
        .await
        .expect("read acp stdout eof timeout")
        .expect("acp stdout remained valid JSON-RPC until EOF");
    assert!(eof.is_none());

    let mut acp_child = client.child.take().expect("acp child");
    let acp_status = tokio::time::timeout(Duration::from_secs(5), acp_child.wait())
        .await
        .expect("wait acp exit")
        .expect("acp wait ok");
    assert!(acp_status.success(), "acp must exit 0, got {acp_status:?}");

    let daemon_status = daemon_guard.wait_exit().await;
    assert!(daemon_status.success());

    assert!(
        !agy_proxy_ipc::is_pid_alive(mock_pid),
        "upstream mock-agy child pid {mock_pid} must be dead after drain"
    );
    let runtime_paths = RuntimePaths::resolve(&env.data_dir).expect("runtime paths");
    assert!(!is_daemon_lock_held(&runtime_paths).expect("lock check"));
}

#[tokio::test]
async fn e2e_same_binary_daemon_restart_reconnects_live_acp_client() {
    let env = E2eEnv::new();

    env.seed_accounts(
        vec![SeedAccountSpec::healthy(
            "acct-1",
            0,
            Some(json!({
                "version": "1.5.22",
                "repeat_last_turn": true,
                "turns": [
                    { "action": "success", "reply": "Turn 1 on daemon #1" },
                    { "action": "success", "reply": "Turn 2 after hot daemon restart!" }
                ]
            })),
        )],
        |_| {},
    )
    .await;

    let mut daemon1 = env.spawn_daemon_start(&[]).await;
    let ws = env.workspace_dir("hot-restart-ws");

    // Widen reconnect window on loaded CI runners so multi-step daemon stop + start never races
    // the 6 s production default.
    let mut client = env
        .spawn_acp_client(&[("AGY_ACP_PROXY_RECONNECT_WINDOW_MS", "30000")])
        .await;
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    assert!(init_res.is_ok());

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.expect("session/new")["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();

    let (t1, s1) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "turn 1" }]
            })),
        )
        .await;
    assert_eq!(t1.expect("turn 1")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s1).contains("Turn 1 on daemon #1"));

    // Stop daemon 1 WITHOUT draining ACP clients, then immediately start daemon 2.
    let stop_out = env.run_cli_ok(&["daemon", "stop", "--no-drain-clients"]);
    assert!(
        String::from_utf8_lossy(&stop_out.stdout).contains("Daemon stopped."),
        "expected Daemon stopped."
    );
    let d1_status = daemon1.wait_exit().await;
    assert!(d1_status.success());

    let mut daemon2 = env.spawn_daemon_start(&[]).await;

    // Send turn 2 on the EXISTING `acp` process -> seamlessly reconnects and succeeds!
    let (t2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "turn 2" }]
            })),
        )
        .await;
    assert_eq!(
        t2.expect("turn 2 must succeed without -32603")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&s2).contains("Turn 2 after hot daemon restart!"));

    // Verify daemon 2's `daemon status --json` shows the re-registered live session lock!
    let status_out = env.run_cli_ok(&["daemon", "status", "--json"]);
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status JSON");
    let sessions = status_json["sessions"].as_array().expect("sessions array");
    let live_sess = sessions
        .iter()
        .find(|s| s["session_id"].as_str() == Some(sid.as_str()))
        .expect("re-registered session present in daemon 2");
    assert_eq!(live_sess["has_live_lock"], json!(true));

    let (acp_exit, acp_err) = client.close_and_wait().await;
    assert!(acp_exit.success(), "acp clean exit: {acp_err}");
    env.stop_daemon().await;
    let d2_status = daemon2.wait_exit().await;
    assert!(d2_status.success());
}

#[tokio::test]
async fn e2e_daemon_stop_legacy_daemon_without_drain_capability() {
    use agy_proxy_core::{IPC_PROTOCOL_VERSION, IpcErrorCode, IpcRequest, IpcResponse};
    use agy_proxy_ipc::{
        DaemonLockGuard, IpcClientInfo, IpcServer, IpcServerConfig, IpcServerHandler,
        generate_auth_token, write_daemon_info_atomic,
    };

    struct LegacyDaemonHandler {
        shutdown: Arc<tokio::sync::Notify>,
    }

    impl IpcServerHandler for LegacyDaemonHandler {
        async fn handle_request(
            &self,
            _client: &IpcClientInfo,
            request: IpcRequest,
        ) -> IpcResponse {
            match request {
                IpcRequest::Shutdown => {
                    self.shutdown.notify_waiters();
                    IpcResponse::Ok
                }
                IpcRequest::Ping => IpcResponse::Ok,
                other => IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("legacy v0.3.0 daemon does not support {other:?}"),
                },
            }
        }
    }

    let env = E2eEnv::new();
    let runtime_paths = RuntimePaths::resolve(&env.data_dir).expect("runtime paths");
    let lock = DaemonLockGuard::acquire(&runtime_paths).expect("acquire lock");
    let token = generate_auth_token().expect("token");
    let legacy_cfg = IpcServerConfig {
        binary_version: "0.3.0".to_owned(),
        binary_fingerprint: None,
        capabilities: Vec::new(),
        ..IpcServerConfig::default()
    };
    let server = IpcServer::bind_with_config(&runtime_paths, &lock, token.clone(), legacy_cfg)
        .expect("bind");
    let info = DaemonDiscoveryInfo {
        protocol_version: IPC_PROTOCOL_VERSION,
        binary_version: "0.3.0".to_owned(),
        binary_fingerprint: None,
        pid: std::process::id(),
        data_dir: runtime_paths.data_dir.clone(),
        data_dir_hash: runtime_paths.data_dir_hash.clone(),
        ipc_endpoint: server.endpoint().to_owned(),
        auth_token: token,
        web_ui_url: String::new(),
        started_at: Utc::now(),
    };
    write_daemon_info_atomic(&runtime_paths, &info).expect("write legacy daemon.json");

    let shutdown = Arc::new(tokio::sync::Notify::new());
    let handler = Arc::new(LegacyDaemonHandler {
        shutdown: Arc::clone(&shutdown),
    });
    let server_paths = runtime_paths.clone();
    let server_task = tokio::spawn(async move {
        let _ = server
            .serve_with_shutdown(handler, async move { shutdown.notified().await })
            .await;
        let _ = lock.cleanup_on_shutdown(&server_paths);
        drop(lock);
    });

    let started = std::time::Instant::now();
    let stop_data_dir = env.data_dir.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(proxy_bin())
            .args([
                "--data-dir",
                stop_data_dir.to_string_lossy().as_ref(),
                "daemon",
                "stop",
                "--drain-clients",
            ])
            .env_remove(AGY_ACP_PROXY_ACTIVE_ENV)
            .output()
            .expect("run daemon stop against legacy server")
    })
    .await
    .expect("join stop");

    server_task.await.expect("legacy server exited");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "daemon stop legacy fallback failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Daemon stopped."),
        "expected Daemon stopped. on stdout, got: {stdout}"
    );
    assert!(
        stderr.contains("does not support graceful client drain"),
        "expected legacy fallback notice on stderr, got: {stderr}"
    );
    // Must complete promptly without waiting 2s for the test-runner host PID to exit!
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "legacy stop took unexpectedly long: {:?}",
        started.elapsed()
    );
}
