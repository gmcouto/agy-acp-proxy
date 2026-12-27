mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use agy_proxy_acp_protocol::{
    AUTH_REQUIRED, INTERNAL_ERROR, INVALID_PARAMS, JsonRpcId, JsonRpcMessage, JsonRpcResponse,
    REQUEST_CANCELLED, methods,
};
use agy_proxy_core::{
    AccountId, AuthStatus, CooldownReason, CooldownScope, DaemonSettingsPatch, IpcClientRole,
    IpcErrorCode, ProxySettingsPatch, SENTINEL_TOKEN_CONTENT, SwitchReason,
    test_support::resolve_mock_agy_bin,
};
use agy_proxy_runtime::{DiscoveredAgyBinary, resolve_agy_binary, shim_filename};
use agy_proxy_session::{AcpProxyLaunchArgs, run_acp_login_with_streams};
use chrono::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;

use common::{TestDaemon, count_trace_events, make_entitlement};

const WRAPPER_SOURCE: &str = r#"
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct HookState {
    prompt_before_resp: Vec<(String, String)>,
    replace_dir_on_list: Option<PathBuf>,
    crash_on_perm: bool,
    pending_injects: Vec<(String, String, String)>,
    list_req_id: Option<String>,
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let pos = line.find(&needle)?;
    let rest = &line[pos + needle.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn extract_json_id(line: &str) -> Option<String> {
    let needle = "\"id\":";
    let pos = line.find(needle)?;
    let rest = line[pos + needle.len()..].trim_start();
    if let Some(after_q) = rest.strip_prefix('"') {
        let end = after_q.find('"')?;
        return Some(format!("\"{}\"", &after_q[..end]));
    }
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if digits.is_empty() { None } else { Some(digits) }
}

fn find_gemini_dir(args: &[String]) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--gemini-dir" && i + 1 < args.len() {
            return Some(PathBuf::from(&args[i + 1]));
        }
        if let Some(rest) = args[i].strip_prefix("--gemini-dir=") {
            return Some(PathBuf::from(rest));
        }
        i += 1;
    }
    None
}

fn main() {
    let exe = env::current_exe().expect("current_exe");
    let real_bin_txt = exe.parent().expect("parent").join("real_mock_agy_path.txt");
    let real_bin = PathBuf::from(fs::read_to_string(real_bin_txt).expect("read real path").trim());
    let args: Vec<String> = env::args().skip(1).collect();

    let is_acp = args.iter().any(|a| a == "acp") && !args.iter().any(|a| a == "--login");
    let directives_path = find_gemini_dir(&args).map(|d| d.join("wrapper-directives.txt"));
    let directives: Vec<String> = directives_path
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|raw| {
            raw.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    if !is_acp || directives.is_empty() {
        let status = Command::new(&real_bin)
            .args(&args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .expect("spawn real mock-agy");
        std::process::exit(status.code().unwrap_or(1));
    }

    let mut state = HookState {
        prompt_before_resp: Vec::new(),
        replace_dir_on_list: None,
        crash_on_perm: false,
        pending_injects: Vec::new(),
        list_req_id: None,
    };

    for line in directives {
        if let Some(rest) = line.strip_prefix("ON_PROMPT_BEFORE_RESPONSE|") {
            if let Some((needle, json_line)) = rest.split_once('|') {
                state.prompt_before_resp.push((needle.to_owned(), json_line.to_owned()));
            }
        } else if let Some(rest) = line.strip_prefix("ON_RPC_REPLACE_DIR_WITH_FILE|session/list|") {
            state.replace_dir_on_list = Some(PathBuf::from(rest.trim()));
        } else if line == "ON_PERMISSION_CRASH" {
            state.crash_on_perm = true;
        }
    }

    let mut child = Command::new(&real_bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn piped mock-agy");

    let mut child_stdin = child.stdin.take().expect("child stdin");
    let child_stdout = child.stdout.take().expect("child stdout");
    let shared = Arc::new(Mutex::new(state));
    let shared_in = Arc::clone(&shared);

    let in_thread = thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if let Some(method) = extract_json_str(trimmed, "method") {
                        let req_id = extract_json_id(trimmed);
                        let sid = extract_json_str(trimmed, "sessionId").unwrap_or_default();
                        let mut guard = shared_in.lock().expect("lock state");
                        if method == "session/prompt" {
                            if let Some(id) = req_id {
                                let matches: Vec<String> = guard
                                    .prompt_before_resp
                                    .iter()
                                    .filter(|(needle, _)| trimmed.contains(needle.as_str()))
                                    .map(|(_, payload)| payload.clone())
                                    .collect();
                                for payload in matches {
                                    guard.pending_injects.push((id.clone(), sid.clone(), payload));
                                }
                            }
                        } else if method == "session/list" && guard.replace_dir_on_list.is_some() {
                            guard.list_req_id = req_id;
                        }
                    }
                    if child_stdin.write_all(line.as_bytes()).is_err() {
                        break;
                    }
                    let _ = child_stdin.flush();
                }
            }
        }
    });

    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut reader = BufReader::new(child_stdout);
    let mut line = String::new();
    let mut crashed = false;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                let is_request_or_notif = trimmed.contains("\"method\":");
                let mut should_crash_perm = false;
                let mut injects_to_write: Vec<String> = Vec::new();
                let mut dir_to_replace: Option<PathBuf> = None;

                {
                    let mut guard = shared.lock().expect("lock state");
                    if !is_request_or_notif {
                        if let Some(resp_id) = extract_json_id(trimmed) {
                            if guard.list_req_id.as_deref() == Some(resp_id.as_str()) {
                                guard.list_req_id = None;
                                dir_to_replace = guard.replace_dir_on_list.take();
                            }
                            let mut idx = 0;
                            while idx < guard.pending_injects.len() {
                                if guard.pending_injects[idx].0 == resp_id {
                                    let (_, sid, payload) = guard.pending_injects.remove(idx);
                                    injects_to_write.push(payload.replace("$SID", &sid));
                                } else {
                                    idx += 1;
                                }
                            }
                        }
                    } else if guard.crash_on_perm
                        && trimmed.contains("\"method\":\"session/request_permission\"")
                    {
                        should_crash_perm = true;
                    }
                }

                if let Some(dir) = dir_to_replace {
                    let _ = fs::remove_dir_all(&dir);
                    let _ = fs::write(&dir, b"not-a-dir");
                }

                for inj in injects_to_write {
                    let _ = writeln!(out, "{inj}");
                    let _ = out.flush();
                }

                let _ = out.write_all(line.as_bytes());
                let _ = out.flush();

                if should_crash_perm {
                    thread::sleep(Duration::from_millis(80));
                    let _ = child.kill();
                    let _ = child.wait();
                    crashed = true;
                    break;
                }
            }
        }
    }

    if crashed {
        std::process::exit(1);
    }
    let status = child.wait().expect("wait child");
    drop(in_thread);
    std::process::exit(status.code().unwrap_or(0));
}
"#;

fn scripted_wrapper_binary() -> &'static Path {
    static WRAPPER: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    let (_, bin_path) = WRAPPER.get_or_init(|| {
        let dir = tempfile::tempdir().expect("wrapper tempdir");
        let real_mock = resolve_mock_agy_bin().expect("resolve real mock-agy");
        fs::write(
            dir.path().join("real_mock_agy_path.txt"),
            real_mock.to_string_lossy().as_bytes(),
        )
        .expect("write real_mock_agy_path.txt");

        let src_path = dir.path().join("wrapper.rs");
        fs::write(&src_path, WRAPPER_SOURCE).expect("write wrapper.rs");

        let out_bin = dir.path().join(shim_filename());
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let status = Command::new(rustc)
            .args(["--edition", "2021", "-o"])
            .arg(&out_bin)
            .arg(&src_path)
            .status()
            .expect("invoke rustc for wrapper");
        assert!(status.success(), "compiling scripted wrapper failed");
        (
            dir,
            agy_proxy_core::normalize_path_best_effort(&out_bin).expect("norm wrapper"),
        )
    });
    bin_path.as_path()
}

fn write_wrapper_directives(gemini_home: &Path, lines: &[String]) {
    fs::write(
        gemini_home.join("wrapper-directives.txt"),
        format!("{}\n", lines.join("\n")),
    )
    .expect("write wrapper-directives.txt");
}

fn workspace_dir(daemon: &TestDaemon) -> PathBuf {
    let ws = daemon.data_dir.parent().unwrap().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    agy_proxy_core::normalize_path_best_effort(&ws).unwrap()
}

fn discover_mock_bin(daemon: &TestDaemon) -> DiscoveredAgyBinary {
    resolve_agy_binary(Some(&daemon.mock_agy_bin), None, &daemon.data_dir, None).unwrap()
}

fn collect_streamed_text(messages: &[JsonRpcMessage]) -> String {
    let mut out = String::new();
    for msg in messages {
        if let JsonRpcMessage::Notification(notif) = msg
            && notif.method == methods::SESSION_UPDATE
            && let Some(params) = notif.params.as_ref()
            && let Some(update) = params.get("update")
        {
            match update.get("sessionUpdate").and_then(Value::as_str) {
                Some("agent_message_chunk") => {
                    if let Some(txt) = update.pointer("/content/text").and_then(Value::as_str) {
                        out.push_str(txt);
                    }
                }
                Some("agent_message") => {
                    if let Some(arr) = update.get("content").and_then(Value::as_array) {
                        for block in arr {
                            if let Some(txt) = block.get("text").and_then(Value::as_str) {
                                out.push_str(txt);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

#[tokio::test]
async fn zero_account_fast_fail_and_instant_cached_initialize() {
    let daemon = TestDaemon::start(false).await;
    daemon
        .set_cached_initialize(
            json!({
                "protocolVersion": 2,
                "agentInfo": { "name": "Antigravity ACP Server", "version": "1.5.22" },
                "agentCapabilities": {
                    "loadSession": true,
                    "auth": { "logout": {} }
                },
                "authMethods": [{ "id": "oauth-personal", "name": "Google", "type": "agent" }],
                "_meta": { "antigravity": { "systemPrompt": { "append": true } } }
            }),
            Some("1.5.22"),
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;

    // 1. Instant cached `initialize` without terminal auth capability.
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({
                "protocolVersion": 1,
                "clientCapabilities": {}
            })),
        )
        .await;
    let init_val = init_res.expect("initialize ok");
    assert!(init_val.pointer("/agentCapabilities/auth/logout").is_none());
    assert_eq!(
        init_val.pointer("/agentCapabilities/mcpCapabilities/http"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        init_val.pointer("/agentCapabilities/sessionCapabilities/delete"),
        Some(&json!({}))
    );
    assert_eq!(
        init_val.pointer("/authMethods/0/id"),
        Some(&Value::String("oauth-personal".to_owned()))
    );
    assert_eq!(
        init_val.pointer("/_meta/antigravity/systemPrompt/append"),
        Some(&Value::Bool(true))
    );

    // 2. Conditional `oauth-personal-terminal` ONLY when `supports_terminal_auth` is true.
    let (init_term_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({
                "protocolVersion": 1,
                "clientCapabilities": { "auth": { "terminal": true } }
            })),
        )
        .await;
    let init_term = init_term_res.expect("terminal initialize ok");
    assert_eq!(
        init_term.pointer("/authMethods/0/id"),
        Some(&Value::String("oauth-personal-terminal".to_owned()))
    );
    assert_eq!(
        init_term.pointer("/authMethods/0/args"),
        Some(&json!(["--login"]))
    );

    // 3. Zero-account fast-fail `-32000` on `authenticate`, `auth/login`, `session/new`, `session/load`, `session/resume`.
    let ws = workspace_dir(&daemon);
    let random_sid = uuid::Uuid::new_v4().to_string();
    for (method, params) in [
        (
            methods::AUTHENTICATE,
            Some(json!({ "methodId": "oauth-personal" })),
        ),
        (
            methods::AUTH_LOGIN,
            Some(json!({ "methodId": "oauth-personal" })),
        ),
        (
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        ),
        (
            methods::SESSION_LOAD,
            Some(json!({ "sessionId": random_sid, "cwd": ws, "mcpServers": [] })),
        ),
        (
            methods::SESSION_RESUME,
            Some(json!({ "sessionId": random_sid, "cwd": ws, "mcpServers": [] })),
        ),
    ] {
        let (res, _) = client.call(method, params).await;
        let err = res.expect_err("zero accounts must fast-fail");
        assert_eq!(err.code, AUTH_REQUIRED, "method {method} expected -32000");
        assert!(
            err.message.contains("http://127.0.0.1:4242"),
            "error should mention web_ui_url: {}",
            err.message
        );
        assert!(!err.message.contains("#token="));
    }

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn gen1_and_gen2_initialize_session_new_and_prompt_roundtrips() {
    // Gen 1 test
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "generation": "gen1",
                    "turns": [{ "action": "success", "reply": "Hello from Gen1!" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &["low", "high"],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let (init_res, _) = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        assert!(init_res.is_ok());

        let (auth_res, _) = client
            .call(
                methods::AUTHENTICATE,
                Some(json!({ "methodId": "oauth-personal" })),
            )
            .await;
        assert_eq!(auth_res.unwrap(), json!({}));

        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let new_val = new_res.unwrap();
        let sid = new_val["sessionId"].as_str().unwrap().to_owned();
        assert!(agy_proxy_acp_protocol::is_valid_uuid_v4(&sid));

        let (prompt_res, side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({
                    "sessionId": sid,
                    "prompt": [{ "type": "text", "text": "ping" }]
                })),
            )
            .await;
        assert_eq!(prompt_res.unwrap()["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&side).contains("Hello from Gen1!"));

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // Gen 2 test
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .set_cached_initialize(
                json!({
                    "protocolVersion": 2,
                    "info": { "name": "Antigravity ACP Server", "version": "1.5.22" },
                    "capabilities": { "session": {}, "auth": { "logout": {} } },
                    "authMethods": [{ "methodId": "oauth-personal", "name": "Google", "type": "agent" }]
                }),
                Some("1.5.22"),
            )
            .await;
        daemon
            .add_account(
                "acc-g2",
                1,
                json!({
                    "generation": "gen2",
                    "turns": [{ "action": "success", "reply": "Hello from Gen2!" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-g2",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &["medium"],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let (init_res, _) = client
            .call(
                methods::INITIALIZE,
                Some(json!({
                    "protocolVersion": 2,
                    "info": { "name": "T3Code", "version": "1.0.0" },
                    "capabilities": {}
                })),
            )
            .await;
        let init_val = init_res.unwrap();
        assert!(init_val.get("info").is_some());
        assert!(init_val.pointer("/capabilities/auth/logout").is_none());

        let (auth_res, _) = client
            .call(
                methods::AUTH_LOGIN,
                Some(json!({ "methodId": "oauth-personal" })),
            )
            .await;
        assert_eq!(auth_res.unwrap(), json!({}));

        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (prompt_ack, mut side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({
                    "sessionId": sid,
                    "prompt": [{ "type": "text", "text": "hello gen2" }]
                })),
            )
            .await;
        assert_eq!(prompt_ack.unwrap(), json!({}));

        // Wait for Gen 2 async `state_update` (`state: "idle"`).
        let mut saw_idle = false;
        while !saw_idle {
            for msg in &side {
                if let JsonRpcMessage::Notification(n) = msg
                    && let Some(p) = &n.params
                    && p.pointer("/update/sessionUpdate").and_then(Value::as_str)
                        == Some("state_update")
                    && p.pointer("/update/state").and_then(Value::as_str) == Some("idle")
                {
                    assert_eq!(p.pointer("/update/stopReason"), Some(&json!("end_turn")));
                    saw_idle = true;
                }
            }
            if !saw_idle {
                side.push(client.read_next_message().await);
            }
        }
        assert!(collect_streamed_text(&side).contains("Hello from Gen2!"));

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn failover_on_refusal_and_end_turn_429_suppresses_leaked_errors_and_replay() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_b = daemon.data_dir.join("trace-b.ndjson");

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "exclusive_db_lock": true,
                "models": [
                    { "id": "gemini-3-flash", "name": "Gemini 3 Flash", "thought_levels": ["medium", "high"] }
                ],
                "turns": [
                    {
                        "action": "quota_exhausted_refusal",
                        "stream_chunk": "LEAKED_QUOTA_ERROR_TEXT",
                        "reset_delay": "300s"
                    }
                ]
            }),
            true,
            vec![make_entitlement("acc-1", "gemini-3-flash", "Gemini 3 Flash", true, &["medium", "high"])],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "exclusive_db_lock": false,
                "trace_file": trace_b,
                "emit_replay_on_resume": true,
                "emit_config_option_update_on_resume": true,
                "models": [
                    { "id": "gemini-3-flash", "name": "Gemini 3 Flash", "thought_levels": ["medium", "high"] }
                ],
                "turns": [
                    {
                        "action": "rate_limited_429_end_turn",
                        "stream_chunk": "LEAKED_429_TEXT"
                    }
                ]
            }),
            true,
            vec![make_entitlement("acc-2", "gemini-3-flash", "Gemini 3 Flash", true, &["medium", "high"])],
        )
        .await;

    daemon
        .add_account(
            "acc-3",
            3,
            json!({
                "exclusive_db_lock": true,
                "emit_replay_on_resume": true,
                "emit_config_option_update_on_resume": true,
                "models": [
                    { "id": "gemini-3-flash", "name": "Gemini 3 Flash", "thought_levels": ["medium", "high"] }
                ],
                "turns": [
                    { "action": "success", "reply": "Final reply from acc-3!" }
                ]
            }),
            true,
            vec![make_entitlement("acc-3", "gemini-3-flash", "Gemini 3 Flash", true, &["medium", "high"])],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({
                "cwd": ws,
                "mcpServers": [
                    { "type": "http", "name": "docs-mcp", "url": "http://127.0.0.1:9999/mcp" }
                ],
                "_meta": { "antigravity": { "systemPrompt": { "append": "Keep tests exact." } } },
                "extraRoots": ["/tmp/extra-root"]
            })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // Prompt triggers failover cascade:
    // acc-1 (QUOTA_EXHAUSTED refusal) -> acc-2 (end_turn + 429 step_type=17) -> acc-3 (success).
    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "run cascade" }]
            })),
        )
        .await;
    assert_eq!(prompt_res.unwrap()["stopReason"], json!("end_turn"));

    let text = collect_streamed_text(&side);
    assert!(text.contains("Final reply from acc-3!"));
    assert!(!text.contains("LEAKED_QUOTA_ERROR_TEXT"));
    assert!(!text.contains("LEAKED_429_TEXT"));

    // Internal failover `session/resume` MUST suppress `_meta.isReplay` and `config_option_update`!
    for msg in &side {
        if let JsonRpcMessage::Notification(notif) = msg
            && let Some(p) = &notif.params
        {
            assert_ne!(
                p.pointer("/_meta/isReplay").and_then(Value::as_bool),
                Some(true),
                "internal failover resume leaked replay frame: {p}"
            );
            assert_ne!(
                p.pointer("/update/sessionUpdate").and_then(Value::as_str),
                Some("config_option_update"),
                "internal failover resume leaked upstream config_option_update"
            );
        }
    }

    // Verify acc-2 received in-memory `mcpServers`, `_meta`, and `extraRoots` during resume!
    let trace_entries = count_trace_events(&trace_b);
    assert!(
        trace_entries
            .iter()
            .any(|ev| ev.get("method").and_then(Value::as_str) == Some("session/resume")),
        "expected session/resume on acc-2"
    );

    // Verify both acc-1 and acc-2 have active cooldowns persisted and session reassigned to acc-3.
    let cooldowns = daemon
        .storage
        .list_active_cooldowns(Utc::now())
        .await
        .unwrap();
    assert!(
        cooldowns
            .iter()
            .any(|c| c.account_id == AccountId::from("acc-1"))
    );
    assert!(
        cooldowns
            .iter()
            .any(|c| c.account_id == AccountId::from("acc-2"))
    );
    let persisted = daemon.storage.get_session(&sid).await.unwrap().unwrap();
    assert_eq!(persisted.active_account_id, AccountId::from("acc-3"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn unentitled_404_before_vs_transient_404_after_and_invalid_thinking_signature() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "models": [{ "id": "claude-opus-4-6", "name": "Claude Opus" }],
                "turns": [
                    { "action": "unentitled_404_before_model", "stream_chunk": "LEAKED_404" }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "claude-opus-4-6",
                "Claude Opus",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "models": [{ "id": "claude-opus-4-6", "name": "Claude Opus" }],
                "turns": [
                    { "action": "success", "reply": "Served after unentitled 404!" },
                    { "action": "transient_404_after_model", "stream_chunk": "Transient edge 404 passed through" },
                    { "action": "invalid_thinking_signature", "stream_chunk": "Signature broken passed through" }
                ]
            }),
            true,
            vec![make_entitlement("acc-2", "claude-opus-4-6", "Claude Opus", true, &[])],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // 1. 404 before step_type=15 -> marks (acc-1, model) unentitled and fails over to acc-2!
    let (p1, s1) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t1" }] })),
        )
        .await;
    assert_eq!(p1.unwrap()["stopReason"], json!("end_turn"));
    let t1 = collect_streamed_text(&s1);
    assert!(t1.contains("Served after unentitled 404!"));
    assert!(!t1.contains("LEAKED_404"));

    let acc1_cds = daemon
        .storage
        .list_active_cooldowns_for_account(&AccountId::from("acc-1"), Utc::now())
        .await
        .unwrap();
    assert!(
        acc1_cds
            .iter()
            .any(|c| c.reason == CooldownReason::UnentitledModel404
                && matches!(c.scope, CooldownScope::Model(_)))
    );

    // 2. 404 AFTER step_type=15 -> transient only, NO cooldown, NO failover!
    let (p2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t2" }] })),
        )
        .await;
    assert_eq!(p2.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s2).contains("Transient edge 404 passed through"));

    // 3. INVALID_THINKING_SIGNATURE -> passed straight through, ZERO cooldown on acc-2!
    let (p3, s3) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t3" }] })),
        )
        .await;
    assert_eq!(p3.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s3).contains("Signature broken passed through"));

    let acc2_cds = daemon
        .storage
        .list_active_cooldowns_for_account(&AccountId::from("acc-2"), Utc::now())
        .await
        .unwrap();
    assert!(
        acc2_cds.is_empty(),
        "acc-2 must have zero cooldowns: {acc2_cds:?}"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn auth_errors_32000_no_browser_32603_and_subscription_required_retire_only_offending_account()
 {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "turns": [{ "action": "no_browser_32603" }] }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({ "turns": [{ "action": "subscription_required" }] }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-3",
            3,
            json!({ "turns": [{ "action": "success", "reply": "Authenticated survivor acc-3!" }] }),
            true,
            vec![make_entitlement(
                "acc-3",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "go" }] })),
        )
        .await;
    assert_eq!(prompt_res.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("Authenticated survivor acc-3!"));

    let a1 = daemon
        .storage
        .get_account(&AccountId::from("acc-1"))
        .await
        .unwrap()
        .unwrap();
    let a2 = daemon
        .storage
        .get_account(&AccountId::from("acc-2"))
        .await
        .unwrap()
        .unwrap();
    let a3 = daemon
        .storage
        .get_account(&AccountId::from("acc-3"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a1.auth_status, AuthStatus::Unauthenticated);
    assert_eq!(a2.auth_status, AuthStatus::SubscriptionRequired);
    assert_eq!(a3.auth_status, AuthStatus::Authenticated);

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn deferred_set_config_option_legacy_slugs_custom_models_and_pre_turn_exclusive_switch() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_acc1 = daemon.data_dir.join("trace-acc1.ndjson");

    daemon
        .update_settings_patch(DaemonSettingsPatch {
            custom_models: Some(vec!["custom-preview-v1".to_owned()]),
            ..DaemonSettingsPatch::default()
        })
        .await;

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "trace_file": trace_acc1,
                "models": [
                    { "id": "gemini-3.8-flash", "name": "Gemini 3.8 Flash", "thought_levels": ["low", "medium", "high"], "default_thought_level": "medium" }
                ],
                "turns": [
                    { "action": "success", "reply": "Acc1 legacy reply" }
                ]
            }),
            true,
            vec![make_entitlement("acc-1", "gemini-3.8-flash", "Gemini 3.8 Flash", true, &["low", "medium", "high"])],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "models": [
                    { "id": "claude-opus-4-6", "name": "Claude Opus 4.6", "thought_levels": ["low", "high"], "default_thought_level": "high" }
                ],
                "turns": [
                    { "action": "success", "reply": "Acc2 exclusive reply" }
                ]
            }),
            true,
            vec![make_entitlement("acc-2", "claude-opus-4-6", "Claude Opus 4.6", false, &["low", "high"])],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let new_val = new_res.unwrap();
    let sid = new_val["sessionId"].as_str().unwrap().to_owned();

    // Union picker in `session/new` includes acc-2 exclusive model + custom model.
    let new_models = new_val["configOptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == "model")
        .unwrap()["options"]
        .as_array()
        .unwrap();
    assert!(new_models.iter().any(|o| o["value"] == "claude-opus-4-6"));
    assert!(new_models.iter().any(|o| o["value"] == "custom-preview-v1"));

    // Deferred legacy slug (`gemini-3.8-flash-high`) updates immediately without touching acc-1 upstream.
    let (set1_res, side1) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(
                json!({ "sessionId": sid, "configId": "model", "value": "gemini-3.8-flash-high" }),
            ),
        )
        .await;
    let set1_val = set1_res.unwrap();
    let set1_model = set1_val["configOptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == "model")
        .unwrap();
    assert_eq!(set1_model["currentValue"], json!("gemini-3.8-flash-high"));
    assert!(side1.iter().any(|m| matches!(m, JsonRpcMessage::Notification(n) if n.params.as_ref().and_then(|p| p.pointer("/update/sessionUpdate")).and_then(Value::as_str) == Some("config_option_update"))));

    // Confirm 0 `session/set_config_option` calls reached acc-1 yet!
    let before_prompt_traces = count_trace_events(&trace_acc1);
    assert!(
        !before_prompt_traces
            .iter()
            .any(|ev| ev.get("method").and_then(Value::as_str) == Some("session/set_config_option"))
    );

    // Switch to custom model cleanly from cache.
    let (set_custom, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({ "sessionId": sid, "configId": "model", "value": "custom-preview-v1" })),
        )
        .await;
    assert!(set_custom.is_ok());

    // Switch to acc-2's exclusive `claude-opus-4-6` cleanly from cache, THEN prompt!
    let (set_excl, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({ "sessionId": sid, "configId": "model", "value": "claude-opus-4-6" })),
        )
        .await;
    assert!(set_excl.is_ok());

    let (p_res, p_side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "use opus" }] })),
        )
        .await;
    assert_eq!(p_res.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&p_side).contains("Acc2 exclusive reply"));

    let persisted = daemon.storage.get_session(&sid).await.unwrap().unwrap();
    assert_eq!(persisted.active_account_id, AccountId::from("acc-2"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn drop_in_mcp_mirror_syncs_after_upstream_and_on_failover() {
    let daemon = TestDaemon::start(true).await;
    let ws = workspace_dir(&daemon);
    let t3_profile = daemon.t3_profile_dir.clone().unwrap();

    let acc1 = daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "mcp_servers_to_touch": ["local-tools"],
                "turns": [{ "action": "quota_exhausted_refusal" }]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;
    fs::create_dir_all(acc1.gemini_home.join("config")).unwrap();
    fs::write(
        acc1.gemini_home.join("config").join("mcp_config.json"),
        json!({ "mcpServers": { "local-tools": { "command": "echo" } } }).to_string(),
    )
    .unwrap();

    let acc2 = daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "mcp_servers_to_touch": ["local-tools"],
                "turns": [{ "action": "success", "reply": "MCP mirrored onto acc-2!" }]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;
    fs::create_dir_all(acc2.gemini_home.join("config")).unwrap();
    fs::write(
        acc2.gemini_home.join("config").join("mcp_config.json"),
        json!({ "mcpServers": { "local-tools": { "command": "echo" } } }).to_string(),
    )
    .unwrap();

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let mirrored_dir = t3_profile
        .join("antigravity-acp")
        .join("mcp")
        .join("local-tools");
    assert!(
        mirrored_dir.exists(),
        "Drop-In MCP dir should mirror after session/new"
    );
    let acc1_mtime = fs::metadata(&mirrored_dir).unwrap().modified().unwrap();

    tokio::time::sleep(Duration::from_millis(25)).await;
    let before_failover = SystemTime::now();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let (p_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "failover with mcp" }] })),
        )
        .await;
    assert_eq!(p_res.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("MCP mirrored onto acc-2!"));

    let acc2_mtime = fs::metadata(&mirrored_dir).unwrap().modified().unwrap();
    assert!(acc2_mtime >= acc1_mtime && acc2_mtime >= before_failover);

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn acp_login_streams_google_url_commits_and_aborts_on_invalid_submission() {
    let daemon = TestDaemon::start(true).await;
    let (bridge, _push_rx) = daemon.connect_bridge().await;
    let agy_bin = discover_mock_bin(&daemon);
    let settings = bridge.get_settings().await.unwrap();

    // 1. Valid `--login` with Drop-In mismatch flag writes alignment warning strictly to stderr.
    let launch = AcpProxyLaunchArgs {
        login: true,
        gemini_dir: Some(daemon.data_dir.join("wrong-drop-in-dir")),
        ..AcpProxyLaunchArgs::default()
    };

    let (mut stdin_tx, stdin_rx) = tokio::io::duplex(4096);
    use tokio::io::AsyncWriteExt as _;
    stdin_tx.write_all(b"4/0mock-auth-code\n").await.unwrap();
    drop(stdin_tx);

    let mut stdout_buf = Vec::<u8>::new();
    let mut stderr_buf = Vec::<u8>::new();
    run_acp_login_with_streams(
        &launch,
        &bridge,
        &agy_bin,
        &settings,
        stdin_rx,
        &mut stdout_buf,
        &mut stderr_buf,
    )
    .await
    .expect("--login succeeds");

    let stdout_str = String::from_utf8_lossy(&stdout_buf);
    let stderr_str = String::from_utf8_lossy(&stderr_buf);
    assert!(stdout_str.contains("https://accounts.google.com/o/oauth2/auth"));
    assert!(!stdout_str.contains("WARNING"));
    assert!(stderr_str.contains("Drop-In"));

    let accounts = daemon.storage.list_accounts().await.unwrap();
    assert_eq!(accounts.len(), 1);
    let sentinel_path = daemon
        .t3_profile_dir
        .as_ref()
        .unwrap()
        .join("antigravity-acp")
        .join("antigravity-oauth-token");
    assert_eq!(
        fs::read_to_string(sentinel_path).unwrap(),
        SENTINEL_TOKEN_CONTENT
    );

    // 2. Invalid/EOF submission aborts staged directory cleanly.
    let (stdin_tx2, stdin_rx2) = tokio::io::duplex(4096);
    drop(stdin_tx2);
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let err = run_acp_login_with_streams(
        &AcpProxyLaunchArgs {
            login: true,
            ..AcpProxyLaunchArgs::default()
        },
        &bridge,
        &agy_bin,
        &settings,
        stdin_rx2,
        &mut stdout2,
        &mut stderr2,
    )
    .await
    .expect_err("EOF stdin must abort staged login");
    assert!(err.to_string().contains("stdin closed"));
    assert_eq!(daemon.state.aborted_staged.lock().await.len(), 1);

    daemon.shutdown().await;
}

#[tokio::test]
async fn duplex_eviction_idle_eviction_fork_list_prune_delete_and_callbacks() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "exclusive_db_lock": false,
                "match_turns": [
                    {
                        "prompt_contains": "ask me",
                        "action": "success",
                        "permission": {
                            "title": "Run tool?",
                            "options": [{ "option_id": "allow-1", "name": "Allow", "kind": "allow_once" }]
                        },
                        "elicitation": {
                            "method": "session/elicitation",
                            "message": "Pick env",
                            "question_id": "env",
                            "question_title": "Env",
                            "options": [{ "value": "prod", "title": "Prod" }]
                        },
                        "reply": "Turn1 approved!"
                    }
                ]
            }),
            true,
            vec![make_entitlement("acc-1", "gemini-3-pro", "Gemini", true, &[])],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // 1. Prompt with permission + legacy nested `session/elicitation` callbacks in flight.
    let prompt_req = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(99_i64),
        methods::SESSION_PROMPT,
        Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "ask me" }] })),
    );
    client.writer.write_request(&prompt_req).await.unwrap();

    let mut prompt_reply = None;
    let mut collected_msgs = Vec::new();
    while prompt_reply.is_none() {
        match client.read_next_message().await {
            JsonRpcMessage::Request(cb) if cb.method == methods::SESSION_REQUEST_PERMISSION => {
                let opt_id = cb
                    .params
                    .as_ref()
                    .and_then(|p| p.pointer("/options/0/optionId"))
                    .and_then(Value::as_str)
                    .unwrap_or("allow-1");
                let resp = JsonRpcResponse::result(
                    cb.id,
                    json!({ "outcome": { "outcome": "selected", "optionId": opt_id } }),
                );
                client.writer.write_response(&resp).await.unwrap();
            }
            JsonRpcMessage::Request(cb) if cb.method == methods::SESSION_ELICITATION => {
                let resp = JsonRpcResponse::result(
                    cb.id,
                    json!({ "action": "accept", "content": { "env": "prod" } }),
                );
                client.writer.write_response(&resp).await.unwrap();
            }
            JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(99_i64) => {
                prompt_reply = Some(resp.into_result().unwrap());
            }
            other => collected_msgs.push(other),
        }
    }
    assert_eq!(prompt_reply.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&collected_msgs).contains("Turn1 approved!"));

    // 2. `session/fork` preserves independent 1:1 session isolation.
    let (fork_res, _) = client
        .call(
            methods::SESSION_FORK,
            Some(json!({ "sessionId": sid, "cwd": ws })),
        )
        .await;
    let forked_sid = fork_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    assert_ne!(forked_sid, sid);
    assert!(agy_proxy_acp_protocol::is_valid_uuid_v4(&forked_sid));

    let (fork_prompt, fork_side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": forked_sid, "prompt": [{ "type": "text", "text": "hello fork" }] })),
        )
        .await;
    assert_eq!(fork_prompt.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&fork_side).contains("Mock reply"));

    // 3. `session/list` + external DB deletion pruning via `PruneMissingSessions`.
    let orphan_id = uuid::Uuid::new_v4().to_string();
    let orphan_state = agy_proxy_core::PersistedSessionState {
        session_id: orphan_id.clone(),
        active_account_id: AccountId::from("acc-1"),
        cwd: ws.clone(),
        selected_model: None,
        selected_mode: None,
        selected_options: serde_json::Map::new(),
        additional_directories: Vec::new(),
        session_meta: None,
        last_turn_at: None,
        updated_at: Utc::now(),
    };
    daemon.storage.upsert_session(orphan_state).await.unwrap();
    let (list_res, _) = client.call(methods::SESSION_LIST, Some(json!({}))).await;
    assert!(list_res.is_ok());
    assert!(
        daemon
            .storage
            .get_session(&orphan_id)
            .await
            .unwrap()
            .is_none(),
        "externally deleted session DB should be pruned by session/list"
    );

    // 4. `session/delete` cleans session artifacts & stops upstream cleanly.
    let (del_res, _) = client
        .call(
            methods::SESSION_DELETE,
            Some(json!({ "sessionId": forked_sid })),
        )
        .await;
    assert_eq!(del_res.unwrap(), json!({}));
    assert!(
        !daemon
            .shared_root
            .join("conversations")
            .join(format!("{forked_sid}.db"))
            .exists()
    );

    // 5. Duplex push `EvictAccountLease` drains remaining live child cleanly & reports `NotifyAccountLeaseDrained`.
    daemon.push_evict_account("acc-1", "test refresh").await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !daemon.state.drained_notifications.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("EvictAccountLease drain ACK");
    assert_eq!(
        daemon
            .state
            .upstream_pids
            .read()
            .await
            .get(&sid)
            .copied()
            .flatten(),
        None
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn idle_eviction_releases_lease_and_clears_pid() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    daemon
        .update_settings_patch(DaemonSettingsPatch {
            idle_evict_secs: Some(1),
            ..DaemonSettingsPatch::default()
        })
        .await;

    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "turns": [{ "action": "success", "reply": "hi" }] }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    assert!(
        daemon
            .state
            .upstream_pids
            .read()
            .await
            .get(&sid)
            .copied()
            .flatten()
            .is_some()
    );

    // Wait for `idle_tick` (5s interval) + 1s idle threshold -> evicts upstream & clears PID.
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let pid = daemon
                .state
                .upstream_pids
                .read()
                .await
                .get(&sid)
                .copied()
                .flatten();
            let leases_empty = daemon.state.active_leases.read().await.is_empty();
            if pid.is_none() && leases_empty {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("idle eviction did not release lease and clear PID");

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn client_session_load_preserves_replay_while_rewriting_config_options() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let seeded_sid = uuid::Uuid::new_v4().to_string();

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "initial_sessions": [{
                    "session_id": seeded_sid,
                    "cwd": ws,
                    "history": [{ "user": "past question", "assistant": "past answer" }]
                }],
                "models": [
                    { "id": "gemini-3-flash", "name": "Gemini 3 Flash", "thought_levels": ["medium"] }
                ]
            }),
            true,
            vec![make_entitlement("acc-1", "gemini-3-flash", "Gemini 3 Flash", true, &["medium"])],
        )
        .await;
    daemon
        .add_account(
            "acc-2",
            2,
            json!({}),
            true,
            vec![make_entitlement(
                "acc-2",
                "claude-opus-4-6",
                "Claude Opus 4.6",
                false,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    let (load_res, side) = client
        .call(
            methods::SESSION_LOAD,
            Some(json!({
                "sessionId": seeded_sid,
                "cwd": ws,
                "mcpServers": []
            })),
        )
        .await;
    let load_val = load_res.unwrap();

    // Rewritten `configOptions` includes union model `claude-opus-4-6` even though acc-1 only lists Gemini.
    let models = load_val["configOptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == "model")
        .unwrap()["options"]
        .as_array()
        .unwrap();
    assert!(models.iter().any(|o| o["value"] == "claude-opus-4-6"));

    // Client-initiated `session/load` preserves `_meta.isReplay: true` updates!
    assert!(
        side.iter().any(|m| {
            matches!(m, JsonRpcMessage::Notification(n)
                if n.params.as_ref().and_then(|p| p.pointer("/_meta/isReplay")).and_then(Value::as_bool) == Some(true))
        }),
        "client-initiated session/load must pass replay history through"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn guarded_mid_turn_blocks_failover_when_permission_or_in_progress_tool_pending() {
    // Verify `tool_call` with `in_progress` status after buffer flush blocks mid-turn failover so
    // partial tool executions are never duplicated onto another account.
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_b = daemon.data_dir.join("trace-b-guarded.ndjson");

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [
                    {
                        "action": "rate_limited_429_end_turn",
                        "permission": {
                            "title": "Delete file?",
                            "options": [{ "option_id": "allow-1", "name": "Allow", "kind": "allow_once" }]
                        }
                    }
                ]
            }),
            true,
            vec![make_entitlement("acc-1", "gemini-3-pro", "Gemini", true, &[])],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "trace_file": trace_b,
                "turns": [{ "action": "success", "reply": "Should succeed only when safe!" }]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // Case A: Client answers permission (`pending_callbacks` becomes empty, `in_progress_tools` empty),
    // so mid-turn continuation on 429 IS safe -> fails over to acc-2 cleanly!
    let prompt_req = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(77_i64),
        methods::SESSION_PROMPT,
        Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "guarded safe" }] })),
    );
    client.writer.write_request(&prompt_req).await.unwrap();

    let mut prompt_reply = None;
    let mut side = Vec::new();
    while prompt_reply.is_none() {
        match client.read_next_message().await {
            JsonRpcMessage::Request(cb) if cb.method == methods::SESSION_REQUEST_PERMISSION => {
                let resp = JsonRpcResponse::result(
                    cb.id,
                    json!({ "outcome": { "outcome": "selected", "optionId": "allow-1" } }),
                );
                client.writer.write_response(&resp).await.unwrap();
            }
            JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(77_i64) => {
                prompt_reply = Some(resp.into_result().unwrap());
            }
            other => side.push(other),
        }
    }
    assert_eq!(prompt_reply.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("Should succeed only when safe!"));

    client.close_and_wait().await;
    daemon.shutdown().await;

    // Case B1: Live `in_progress` tool call after buffer flush (`forces_flush`) on Account A
    // BLOCKS mid-turn failover on 429 so partial tool work is never duplicated onto Account B!
    {
        let daemon_b1 = TestDaemon::start(false).await;
        let ws_b1 = workspace_dir(&daemon_b1);
        let trace_b1 = daemon_b1.data_dir.join("trace-b1-blocked.ndjson");
        daemon_b1
            .update_settings_patch(DaemonSettingsPatch {
                agy_binary_path: Some(Some(scripted_wrapper_binary().to_path_buf())),
                ..DaemonSettingsPatch::default()
            })
            .await;

        let acc1 = daemon_b1
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [{
                        "action": "rate_limited_429_end_turn",
                        "stream_chunk": "Partial tool chunk before 429"
                    }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;
        write_wrapper_directives(
            &acc1.gemini_home,
            &[
                r#"ON_PROMPT_BEFORE_RESPONSE|blocked tool|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"tool_call","toolCallId":"edit-1","title":"Edit file","kind":"edit","status":"in_progress"}}}"#.to_owned(),
            ],
        );

        daemon_b1
            .add_account(
                "acc-2",
                2,
                json!({
                    "trace_file": trace_b1,
                    "turns": [{ "action": "success", "reply": "MUST NOT RUN" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-2",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client_b1 = daemon_b1
            .spawn_acp_client(AcpProxyLaunchArgs::default())
            .await;
        let _ = client_b1
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client_b1
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws_b1, "mcpServers": [] })),
            )
            .await;
        let sid_b1 = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (p_res, p_side) = client_b1
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid_b1, "prompt": [{ "type": "text", "text": "blocked tool" }] })),
            )
            .await;
        assert_eq!(p_res.unwrap()["stopReason"], json!("end_turn"));
        assert!(!collect_streamed_text(&p_side).contains("MUST NOT RUN"));
        assert!(
            count_trace_events(&trace_b1).is_empty(),
            "in_progress tool after flush must block mid-turn failover onto acc-2"
        );
        let persisted = daemon_b1
            .storage
            .get_session(&sid_b1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.active_account_id, AccountId::from("acc-1"));

        client_b1.close_and_wait().await;
        daemon_b1.shutdown().await;
    }

    // Case B2: Unanswered `session/request_permission` callback in flight when Account A crashes
    // mid-turn BLOCKS mid-turn failover and returns a clean error without switching to Account B!
    {
        let daemon_b2 = TestDaemon::start(false).await;
        let ws_b2 = workspace_dir(&daemon_b2);
        let trace_b2 = daemon_b2.data_dir.join("trace-b2-perm-blocked.ndjson");
        daemon_b2
            .update_settings_patch(DaemonSettingsPatch {
                agy_binary_path: Some(Some(scripted_wrapper_binary().to_path_buf())),
                ..DaemonSettingsPatch::default()
            })
            .await;

        let acc1 = daemon_b2
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [{
                        "action": "success",
                        "permission": {
                            "title": "Approve destructive action?",
                            "options": [{ "option_id": "allow-1", "name": "Allow", "kind": "allow_once" }]
                        }
                    }]
                }),
                true,
                vec![make_entitlement("acc-1", "gemini-3-pro", "Gemini", true, &[])],
            )
            .await;
        write_wrapper_directives(&acc1.gemini_home, &["ON_PERMISSION_CRASH".to_owned()]);

        daemon_b2
            .add_account(
                "acc-2",
                2,
                json!({
                    "trace_file": trace_b2,
                    "turns": [{ "action": "success", "reply": "MUST NOT RUN" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-2",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client_b2 = daemon_b2
            .spawn_acp_client(AcpProxyLaunchArgs::default())
            .await;
        let _ = client_b2
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client_b2
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws_b2, "mcpServers": [] })),
            )
            .await;
        let sid_b2 = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let prompt_req = agy_proxy_acp_protocol::JsonRpcRequest::new(
            JsonRpcId::from(88_i64),
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid_b2, "prompt": [{ "type": "text", "text": "perm crash" }] }),
            ),
        );
        client_b2.writer.write_request(&prompt_req).await.unwrap();

        let mut saw_perm_req = false;
        let prompt_err = loop {
            match client_b2.read_next_message().await {
                JsonRpcMessage::Request(cb) if cb.method == methods::SESSION_REQUEST_PERMISSION => {
                    // Intentionally do NOT answer `session/request_permission`.
                    saw_perm_req = true;
                }
                JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(88_i64) => {
                    break resp
                        .into_result()
                        .expect_err("must fail cleanly without failover");
                }
                _ => {}
            }
        };
        assert!(saw_perm_req);
        assert!(prompt_err.message.contains("exited unexpectedly"));
        assert!(
            count_trace_events(&trace_b2).is_empty(),
            "unanswered permission callback must block mid-turn failover onto acc-2"
        );
        assert!(daemon_b2.state.active_leases.read().await.is_empty());

        client_b2.close_and_wait().await;
        daemon_b2.shutdown().await;
    }
}

#[tokio::test]
async fn concurrent_prompt_steering_and_mid_handoff_cancel_work_cleanly() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "match_turns": [
                    {
                        "prompt_contains": "base",
                        "action": "success",
                        "wait_for_steer_ms": 1500,
                        "reply": "Steered base turn"
                    },
                    {
                        "prompt_contains": "long",
                        "action": "success",
                        "delay_ms": 3000,
                        "reply": "Should cancel"
                    }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // 1. Send first prompt + immediate steered prompt on live `agy >= 1.5.0`.
    let p1 = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(201_i64),
        methods::SESSION_PROMPT,
        Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "base" }] })),
    );
    client.writer.write_request(&p1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let p2 = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(202_i64),
        methods::SESSION_PROMPT,
        Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "steer!" }] })),
    );
    client.writer.write_request(&p2).await.unwrap();

    let mut r1 = None;
    let mut r2 = None;
    while r1.is_none() || r2.is_none() {
        match client.read_next_message().await {
            JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(201_i64) => {
                r1 = Some(resp.into_result().unwrap());
            }
            JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(202_i64) => {
                r2 = Some(resp.into_result().unwrap());
            }
            _ => {}
        }
    }
    assert_eq!(r1.unwrap()["stopReason"], json!("end_turn"));
    assert_eq!(r2.unwrap()["stopReason"], json!("end_turn"));

    // 2. Send long prompt + immediate `session/cancel` -> completes with `cancelled`.
    let p3 = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(203_i64),
        methods::SESSION_PROMPT,
        Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "long" }] })),
    );
    client.writer.write_request(&p3).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let cancel_notif = agy_proxy_acp_protocol::JsonRpcNotification::new(
        methods::SESSION_CANCEL,
        Some(json!({ "sessionId": sid })),
    );
    client
        .writer
        .write_notification(&cancel_notif)
        .await
        .unwrap();

    let cancel_resp = loop {
        match client.read_next_message().await {
            JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(203_i64) => {
                break resp.into_result().unwrap();
            }
            _ => {}
        }
    };
    assert_eq!(cancel_resp["stopReason"], json!("cancelled"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn validation_required_and_proactive_pre_turn_quota_switch_work_cleanly() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .update_settings_patch(DaemonSettingsPatch {
            proactive_switch_threshold: Some(0.10),
            ..DaemonSettingsPatch::default()
        })
        .await;

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [
                    {
                        "action": "validation_required",
                        "validation_url": "https://accounts.google.com/signin/continue?s=mock-check",
                        "stream_chunk": "LEAKED_VERIFY_URL"
                    }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "turns": [
                    { "action": "success", "reply": "Turn1 on acc-2 after validation failover" }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-3",
            3,
            json!({
                "turns": [
                    { "action": "success", "reply": "Turn2 on acc-3 via proactive PreTurnExhausted" }
                ]
            }),
            true,
            vec![make_entitlement("acc-3", "gemini-3-pro", "Gemini", true, &[])],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // 1. ValidationRequired on acc-1 fails over cleanly to acc-2 and marks ValidationRequired URL.
    let (p1, s1) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t1" }] })),
        )
        .await;
    assert_eq!(p1.unwrap()["stopReason"], json!("end_turn"));
    let t1 = collect_streamed_text(&s1);
    assert!(t1.contains("Turn1 on acc-2"));
    assert!(!t1.contains("LEAKED_VERIFY_URL"));

    let acc1 = daemon
        .storage
        .get_account(&AccountId::from("acc-1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        acc1.auth_status,
        AuthStatus::ValidationRequired(
            "https://accounts.google.com/signin/continue?s=mock-check".to_owned()
        )
    );

    // 2. Drop acc-2's cached quota below 0.10 threshold -> next prompt proactively switches to acc-3 BEFORE prompting acc-2!
    daemon
        .storage
        .upsert_quota_buckets(vec![agy_proxy_core::QuotaBucketSnapshot {
            account_id: AccountId::from("acc-2"),
            group_name: agy_proxy_core::QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: agy_proxy_core::QuotaWindowKind::FiveHour,
            remaining_fraction: 0.05,
            resets_at: Some(Utc::now() + chrono::Duration::hours(2)),
            source: agy_proxy_core::QuotaSource::ProactiveUsageCli,
            observed_at: Utc::now(),
        }])
        .await
        .unwrap();

    let (p2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t2" }] })),
        )
        .await;
    assert_eq!(p2.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s2).contains("Turn2 on acc-3"));

    let persisted = daemon.storage.get_session(&sid).await.unwrap().unwrap();
    assert_eq!(persisted.active_account_id, AccountId::from("acc-3"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn mid_handoff_cancel_interrupts_spawn_and_releases_lease() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_b = daemon.data_dir.join("trace-b-mid-handoff-cancel.ndjson");

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [{ "action": "quota_exhausted_refusal" }]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "trace_file": trace_b,
                "initialize_delay_ms": 3500,
                "turns": [{ "action": "success", "reply": "Should never finish" }]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let prompt_req = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(301_i64),
        methods::SESSION_PROMPT,
        Some(
            json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "trigger handoff" }] }),
        ),
    );
    client.writer.write_request(&prompt_req).await.unwrap();

    // Wait until acc-2's `initialize` RPC is actively in flight inside `spawn_and_resume_account`.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if count_trace_events(&trace_b)
                .iter()
                .any(|ev| ev.get("method").and_then(Value::as_str) == Some("initialize"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("acc-2 initialize should start during handoff");

    let start_cancel = std::time::Instant::now();
    let cancel_notif = agy_proxy_acp_protocol::JsonRpcNotification::new(
        methods::SESSION_CANCEL,
        Some(json!({ "sessionId": sid })),
    );
    client
        .writer
        .write_notification(&cancel_notif)
        .await
        .unwrap();

    let cancel_err = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let JsonRpcMessage::Response(resp) = client.read_next_message().await
                && resp.id == JsonRpcId::from(301_i64)
            {
                break resp
                    .into_result()
                    .expect_err("mid-handoff cancel returns error");
            }
        }
    })
    .await
    .expect("mid-handoff cancel must abort promptly before 3500ms initialize delay");

    assert!(start_cancel.elapsed() < Duration::from_secs(2));
    assert_eq!(cancel_err.code, REQUEST_CANCELLED);
    assert!(daemon.state.active_leases.read().await.is_empty());
    assert_eq!(
        daemon
            .state
            .upstream_pids
            .read()
            .await
            .get(&sid)
            .copied()
            .flatten(),
        None
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn crash_mid_turn_recovers_onto_replacement_account_and_records_upstream_crash_recovery() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [{
                    "action": "crash_mid_turn",
                    "omit_thought": true,
                    "stream_chunk": "LEAKED_CRASH_PARTIAL",
                    "exit_code": 2
                }]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "turns": [{ "action": "success", "reply": "Recovered cleanly on acc-2!" }]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "crash test" }] })),
        )
        .await;
    assert_eq!(prompt_res.unwrap()["stopReason"], json!("end_turn"));
    let text = collect_streamed_text(&side);
    assert!(text.contains("Recovered cleanly on acc-2!"));
    assert!(!text.contains("LEAKED_CRASH_PARTIAL"));

    let events = daemon.storage.list_failover_events(10).await.unwrap();
    assert!(
        events
            .iter()
            .any(|ev| ev.session_id == sid && ev.reason == SwitchReason::UpstreamCrashRecovery)
    );
    let persisted = daemon.storage.get_session(&sid).await.unwrap().unwrap();
    assert_eq!(persisted.active_account_id, AccountId::from("acc-2"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn tool_outlives_prompt_defers_pre_turn_switch_and_completed_or_stopped_turns_never_poison_failovers()
 {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_acc1 = daemon.data_dir.join("trace-outlives-1.ndjson");
    let trace_acc2 = daemon.data_dir.join("trace-outlives-2.ndjson");

    daemon
        .update_settings_patch(DaemonSettingsPatch {
            agy_binary_path: Some(Some(scripted_wrapper_binary().to_path_buf())),
            proactive_switch_threshold: Some(0.10),
            ..DaemonSettingsPatch::default()
        })
        .await;

    let acc1 = daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "trace_file": trace_acc1,
                "match_turns": [
                    {
                        "prompt_contains": "start schedule",
                        "action": "success",
                        "reply": "Scheduled job running"
                    },
                    {
                        "prompt_contains": "finish schedule",
                        "action": "success",
                        "reply": "Still on acc-1 while schedule active"
                    },
                    {
                        "prompt_contains": "non-outliving",
                        "action": "success",
                        "reply": "Read tool finished turn"
                    },
                    {
                        "prompt_contains": "flushed 429",
                        "action": "rate_limited_429_end_turn",
                        "stream_chunk": "A".repeat(70000)
                    }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;
    write_wrapper_directives(
        &acc1.gemini_home,
        &[
            r#"ON_PROMPT_BEFORE_RESPONSE|start schedule|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"tool_call","toolCallId":"sched-1","title":"Run schedule","kind":"other","status":"in_progress"}}}"#.to_owned(),
            r#"ON_PROMPT_BEFORE_RESPONSE|finish schedule|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"tool_call_update","toolCallId":"sched-1","status":"completed"}}}"#.to_owned(),
            r#"ON_PROMPT_BEFORE_RESPONSE|non-outliving|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"tool_call","toolCallId":"read-1","title":"Read file","kind":"read","status":"in_progress"}}}"#.to_owned(),
        ],
    );

    let acc2 = daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "trace_file": trace_acc2,
                "match_turns": [
                    {
                        "prompt_contains": "after schedule",
                        "action": "success",
                        "reply": "Switched to acc-2 after schedule finished!"
                    },
                    {
                        "prompt_contains": "flushed 429",
                        "action": "success",
                        "reply": "Recovered after non-outliving turn!"
                    },
                    {
                        "prompt_contains": "after evict",
                        "action": "success",
                        "reply": "Switched to acc-2 after upstream stop!"
                    }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // 1. Turn 1 starts `"Run schedule"` (`outlives_prompt: true`) and completes `end_turn`.
    let (p1, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "start schedule" }] })),
        )
        .await;
    assert_eq!(p1.unwrap()["stopReason"], json!("end_turn"));

    // Lower acc-1's proactive quota below 0.10 so pre-turn routing WOULD normally switch to acc-2.
    daemon
        .storage
        .upsert_quota_buckets(vec![agy_proxy_core::QuotaBucketSnapshot {
            account_id: AccountId::from("acc-1"),
            group_name: agy_proxy_core::QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: agy_proxy_core::QuotaWindowKind::FiveHour,
            remaining_fraction: 0.02,
            resets_at: Some(Utc::now() + chrono::Duration::hours(2)),
            source: agy_proxy_core::QuotaSource::ProactiveUsageCli,
            observed_at: Utc::now(),
        }])
        .await
        .unwrap();

    // 2. Turn 2 MUST stay on acc-1 because `sched-1` (`Run schedule`) is still in progress!
    //    During Turn 2, `sched-1` transitions to `"completed"`.
    let (p2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "finish schedule" }] })),
        )
        .await;
    assert_eq!(p2.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s2).contains("Still on acc-1 while schedule active"));
    assert!(count_trace_events(&trace_acc2).is_empty());

    // 3. Now that `sched-1` completed, Turn 3 allows pre-turn switching onto acc-2!
    let (p3, s3) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "after schedule" }] })),
        )
        .await;
    assert_eq!(p3.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s3).contains("Switched to acc-2 after schedule finished!"));

    // Close `sid` before opening the next verification sessions.
    let (close1_res, _) = client
        .call(methods::SESSION_CLOSE, Some(json!({ "sessionId": sid })))
        .await;
    assert!(close1_res.is_ok());

    // 4. Verify stopping upstream (`EvictAccountLease`) clears outliving tools completely:
    // Restore acc-1 quota above threshold (no cooldown yet) so `sid3` starts on acc-1.
    daemon
        .storage
        .upsert_quota_buckets(vec![agy_proxy_core::QuotaBucketSnapshot {
            account_id: AccountId::from("acc-1"),
            group_name: agy_proxy_core::QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: agy_proxy_core::QuotaWindowKind::FiveHour,
            remaining_fraction: 0.90,
            resets_at: Some(Utc::now() + chrono::Duration::hours(2)),
            source: agy_proxy_core::QuotaSource::ProactiveUsageCli,
            observed_at: Utc::now(),
        }])
        .await
        .unwrap();

    let (new3_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid3 = new3_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let _ = acc2;
    let (s3_t1, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid3, "prompt": [{ "type": "text", "text": "start schedule" }] })),
        )
        .await;
    assert_eq!(s3_t1.unwrap()["stopReason"], json!("end_turn"));
    assert_eq!(
        daemon
            .storage
            .get_session(&sid3)
            .await
            .unwrap()
            .unwrap()
            .active_account_id,
        AccountId::from("acc-1")
    );

    daemon
        .push_evict_account("acc-1", "stop upstream clears outliving tools")
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if daemon
                .state
                .upstream_pids
                .read()
                .await
                .get(&sid3)
                .copied()
                .flatten()
                .is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("eviction drains sid3");

    // Drop acc-1 quota below threshold; because `stop_upstream_and_clear_pid` / eviction cleared `sched-1`,
    // `sid3`'s next prompt switches cleanly to acc-2!
    daemon
        .storage
        .upsert_quota_buckets(vec![agy_proxy_core::QuotaBucketSnapshot {
            account_id: AccountId::from("acc-1"),
            group_name: agy_proxy_core::QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: agy_proxy_core::QuotaWindowKind::FiveHour,
            remaining_fraction: 0.01,
            resets_at: Some(Utc::now() + chrono::Duration::hours(2)),
            source: agy_proxy_core::QuotaSource::ProactiveUsageCli,
            observed_at: Utc::now(),
        }])
        .await
        .unwrap();
    let (s3_t2, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid3, "prompt": [{ "type": "text", "text": "after evict" }] }),
            ),
        )
        .await;
    assert_eq!(s3_t2.unwrap()["stopReason"], json!("end_turn"));
    let sid3_persisted = daemon.storage.get_session(&sid3).await.unwrap().unwrap();
    assert_eq!(sid3_persisted.active_account_id, AccountId::from("acc-2"));

    let (close3_res, _) = client
        .call(methods::SESSION_CLOSE, Some(json!({ "sessionId": sid3 })))
        .await;
    assert!(close3_res.is_ok());

    // 5. Verify completed turns with non-outliving `in_progress` tools never poison later failovers.
    daemon
        .storage
        .upsert_quota_buckets(vec![agy_proxy_core::QuotaBucketSnapshot {
            account_id: AccountId::from("acc-1"),
            group_name: agy_proxy_core::QUOTA_GROUP_GEMINI.to_owned(),
            bucket_id: "gemini-5h".to_owned(),
            window: agy_proxy_core::QuotaWindowKind::FiveHour,
            remaining_fraction: 0.90,
            resets_at: Some(Utc::now() + chrono::Duration::hours(2)),
            source: agy_proxy_core::QuotaSource::ProactiveUsageCli,
            observed_at: Utc::now(),
        }])
        .await
        .unwrap();

    let (new2_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid2 = new2_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // Emit non-outliving `kind: "read", status: "in_progress"` without `"completed"` before end_turn.
    let (r1, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid2, "prompt": [{ "type": "text", "text": "non-outliving" }] })),
        )
        .await;
    assert_eq!(r1.unwrap()["stopReason"], json!("end_turn"));

    // Next turn flushes >64KB output then hits 429: MUST NOT be blocked by Turn 1's stale `read-1`!
    let (r2, rs2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid2, "prompt": [{ "type": "text", "text": "flushed 429" }] }),
            ),
        )
        .await;
    assert_eq!(r2.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&rs2).contains("Recovered after non-outliving turn!"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn negotiating_initialize_at_zero_accounts_selects_gen1_and_enforces_upstream_generation() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;

    // 1. T3's `toNegotiatingInitializeRequest` (`protocolVersion: 2` + `info` + `clientCapabilities`)
    //    at 0 cached accounts MUST synthesize Gen 1 (`agentInfo`, NO `"info"` key!).
    let (init_res, _) = client
        .call(
            methods::INITIALIZE,
            Some(json!({
                "protocolVersion": 2,
                "info": { "name": "t3code", "version": "1.0.0" },
                "capabilities": {},
                "clientInfo": { "name": "t3code", "version": "1.0.0" },
                "clientCapabilities": { "auth": { "terminal": true } }
            })),
        )
        .await;
    let init_val = init_res.expect("negotiating initialize ok");
    assert!(
        init_val.get("agentInfo").is_some(),
        "expected agentInfo in {init_val}"
    );
    assert!(
        init_val.get("info").is_none(),
        "must NOT include 'info' key in {init_val}"
    );
    assert_eq!(
        init_val.pointer("/authMethods/0/id"),
        Some(&Value::String("oauth-personal-terminal".to_owned()))
    );

    // Negotiated Gen 1 must reject Gen 2-only `providers/list` with -32601.
    let (prov_res, _) = client.call(methods::PROVIDERS_LIST, None).await;
    let prov_err = prov_res.expect_err("Gen 1 must reject providers/list");
    assert_eq!(prov_err.code, agy_proxy_acp_protocol::METHOD_NOT_FOUND);

    // 2. Add a Gen 2 account first -> generation enforcement MUST reject mismatched Gen 2 upstream!
    daemon
        .add_account(
            "acc-gen2-mismatch",
            1,
            json!({ "generation": "gen2" }),
            true,
            vec![make_entitlement(
                "acc-gen2-mismatch",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;
    let (mismatch_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let mismatch_err = mismatch_res.expect_err("mismatched upstream generation must error");
    assert!(mismatch_err.message.contains("conflicts with negotiated"));
    assert!(daemon.state.active_leases.read().await.is_empty());
    assert!(daemon.state.session_locks.read().await.is_empty());

    // Disable mismatched Gen 2 account and add a valid Gen 1 account -> clean Gen 1 turns succeed!
    daemon
        .storage
        .delete_account(&AccountId::from("acc-gen2-mismatch"))
        .await
        .unwrap();
    daemon
        .add_account(
            "acc-gen1",
            1,
            json!({
                "generation": "gen1",
                "turns": [{ "action": "success", "reply": "Gen1 after negotiating init!" }]
            }),
            true,
            vec![make_entitlement(
                "acc-gen1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let (prompt_res, side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "hello" }] })),
        )
        .await;
    assert_eq!(prompt_res.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("Gen1 after negotiating init!"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn all_accounts_unauthenticated_during_session_new_and_load_returns_32000_without_leaks() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    // Seed acc-1 as Authenticated in DB, but configure upstream to reject with -32000 auth error.
    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "auth_error": "-32000" }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let new_err =
        new_res.expect_err("all accounts failing auth during session/new must return -32000");
    assert_eq!(new_err.code, AUTH_REQUIRED);
    assert!(new_err.message.contains("http://127.0.0.1:4242"));
    assert!(!new_err.message.contains("#token="));
    assert!(daemon.state.active_leases.read().await.is_empty());
    assert!(daemon.state.session_locks.read().await.is_empty());

    // Re-enable acc-1 as Authenticated in DB with broken auth, then test `session/load`.
    daemon
        .storage
        .set_account_auth_status(&AccountId::from("acc-1"), AuthStatus::Authenticated, None)
        .await
        .unwrap();
    let random_sid = uuid::Uuid::new_v4().to_string();
    let (load_res, _) = client
        .call(
            methods::SESSION_LOAD,
            Some(json!({ "sessionId": random_sid, "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let load_err =
        load_res.expect_err("all accounts failing auth during session/load must return -32000");
    assert_eq!(load_err.code, AUTH_REQUIRED);
    assert!(load_err.message.contains("http://127.0.0.1:4242"));
    assert!(!load_err.message.contains("#token="));
    assert!(daemon.state.active_leases.read().await.is_empty());
    assert!(daemon.state.session_locks.read().await.is_empty());

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn spawn_binary_and_rpc_failures_in_new_list_and_fork_leave_zero_leaked_leases_or_locks() {
    // 1. Non-existent `agy_binary_path` during `session/new` & `session/list` leaves zero leases/locks.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .add_account(
                "acc-1",
                1,
                json!({}),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;
        daemon
            .update_settings_patch(DaemonSettingsPatch {
                agy_binary_path: Some(Some(daemon.data_dir.join("missing-agy-binary.exe"))),
                ..DaemonSettingsPatch::default()
            })
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;

        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        assert!(new_res.is_err());
        assert!(daemon.state.active_leases.read().await.is_empty());
        assert!(daemon.state.session_locks.read().await.is_empty());

        let (list_res, _) = client.call(methods::SESSION_LIST, Some(json!({}))).await;
        assert!(list_res.is_err());
        assert!(daemon.state.active_leases.read().await.is_empty());
        assert!(daemon.state.session_locks.read().await.is_empty());

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // 2. Upstream RPC failure (`-32602` on empty cwd) in `session/new` & lease failure in `session/fork`
    //    leave zero leaked leases/locks.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .add_account(
                "acc-1",
                1,
                json!({ "turns": [{ "action": "success", "reply": "ok" }] }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;

        // `session/new` with empty cwd -> upstream returns -32602 invalid params; temp lease must release!
        let (bad_new, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": "", "mcpServers": [] })),
            )
            .await;
        assert_eq!(bad_new.expect_err("empty cwd must fail").code, -32602);
        assert!(daemon.state.active_leases.read().await.is_empty());
        assert!(daemon.state.session_locks.read().await.is_empty());

        // Start a valid source session, then mark acc-1 Unauthenticated so `session/fork` succeeds
        // on source `up` + acquires `forked_session_id` lock, then fails `acquire_account_lease` ->
        // `forked_session_id` lock MUST be released!
        let (ok_new, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let src_sid = ok_new.unwrap()["sessionId"].as_str().unwrap().to_owned();
        daemon
            .storage
            .set_account_auth_status(&AccountId::from("acc-1"), AuthStatus::Unauthenticated, None)
            .await
            .unwrap();

        let (fork_res, _) = client
            .call(
                methods::SESSION_FORK,
                Some(json!({ "sessionId": src_sid, "cwd": ws })),
            )
            .await;
        assert_eq!(fork_res.expect_err("fork lease fail").code, AUTH_REQUIRED);
        // Only the original source session lock/lease should exist — zero leaked fork locks!
        let locks = daemon.state.session_locks.read().await;
        assert_eq!(locks.len(), 1);
        assert!(locks.contains_key(&src_sid));
        drop(locks);
        assert_eq!(daemon.state.active_leases.read().await.len(), 1);

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn steered_prompt_drains_cleanly_on_failover_failure_and_usage_update_is_suppressed_on_zero_output_retry()
 {
    // 1. Steered second prompt fails cleanly when failover fails AFTER leasing Account B,
    //    with zero leaked `active_leases`.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [{
                        "action": "quota_exhausted_refusal",
                        "wait_for_steer_ms": 1500
                    }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;
        daemon
            .add_account(
                "acc-2",
                2,
                json!({ "auth_error": "-32000" }),
                true,
                vec![make_entitlement(
                    "acc-2",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let p1 = agy_proxy_acp_protocol::JsonRpcRequest::new(
            JsonRpcId::from(401_i64),
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "base steer fail" }] }),
            ),
        );
        client.writer.write_request(&p1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let p2 = agy_proxy_acp_protocol::JsonRpcRequest::new(
            JsonRpcId::from(402_i64),
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "steered follow-up" }] }),
            ),
        );
        client.writer.write_request(&p2).await.unwrap();

        let mut e1 = None;
        let mut e2 = None;
        tokio::time::timeout(Duration::from_secs(10), async {
            while e1.is_none() || e2.is_none() {
                match client.read_next_message().await {
                    JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(401_i64) => {
                        e1 = Some(resp.into_result().expect_err("p1 must fail cleanly"));
                    }
                    JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(402_i64) => {
                        e2 = Some(
                            resp.into_result()
                                .expect_err("steered p2 must drain cleanly"),
                        );
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("both base and steered prompts must receive errors when failover fails");

        // `acc-1` is still authenticated (only cooled down after quota exhaustion) while `acc-2`
        // failed auth, so routing returns `AllAccountsCooledDown` -> ACP v1.36.0 `QUOTA_EXCEEDED`
        // (-32003), NOT `AUTH_REQUIRED` (-32000).
        assert_eq!(e1.unwrap().code, agy_proxy_acp_protocol::QUOTA_EXCEEDED);
        assert_eq!(e2.unwrap().code, agy_proxy_acp_protocol::QUOTA_EXCEEDED);
        assert!(daemon.state.active_leases.read().await.is_empty());

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // 2. Silent zero-output retry suppresses Account A's `usage_update` while forwarding Account B's.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .update_settings_patch(DaemonSettingsPatch {
                agy_binary_path: Some(Some(scripted_wrapper_binary().to_path_buf())),
                ..DaemonSettingsPatch::default()
            })
            .await;

        let acc1 = daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [{ "action": "quota_exhausted_refusal" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;
        write_wrapper_directives(
            &acc1.gemini_home,
            &[
                r#"ON_PROMPT_BEFORE_RESPONSE|usage retry|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"usage_update","used":999,"size":1000}}}"#.to_owned(),
            ],
        );

        let acc2 = daemon
            .add_account(
                "acc-2",
                2,
                json!({
                    "turns": [{ "action": "success", "reply": "Clean reply from acc-2!" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-2",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;
        write_wrapper_directives(
            &acc2.gemini_home,
            &[
                r#"ON_PROMPT_BEFORE_RESPONSE|usage retry|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"usage_update","used":42,"size":1000}}}"#.to_owned(),
            ],
        );

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (p_res, side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "usage retry" }] })),
            )
            .await;
        assert_eq!(p_res.unwrap()["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&side).contains("Clean reply from acc-2!"));

        let usages: Vec<u64> = side
            .iter()
            .filter_map(|m| {
                let JsonRpcMessage::Notification(n) = m else {
                    return None;
                };
                let upd = n.params.as_ref()?.get("update")?;
                if upd.get("sessionUpdate").and_then(Value::as_str) == Some("usage_update") {
                    upd.get("used").and_then(Value::as_u64)
                } else {
                    None
                }
            })
            .collect();
        assert!(
            usages.contains(&42),
            "expected acc-2 usage_update 42: {usages:?}"
        );
        assert!(
            !usages.contains(&999),
            "leaked acc-1 usage_update 999: {usages:?}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn session_delete_cleans_all_artifacts_refuses_junction_and_session_list_skips_prune_on_io_error()
 {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    daemon
        .update_settings_patch(DaemonSettingsPatch {
            agy_binary_path: Some(Some(scripted_wrapper_binary().to_path_buf())),
            ..DaemonSettingsPatch::default()
        })
        .await;

    let acc1 = daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [{ "action": "success", "reply": "artifact test" }]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    // 1. Create a session, seed `.db-journal`, `annotations/<id>.pbtxt`, `brain/<id>/`, and verify
    //    `session/delete` cleans all of them.
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid1 = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let conv_dir = daemon.shared_root.join("conversations");
    let ann_dir = daemon.shared_root.join("annotations");
    let brain_dir = daemon.shared_root.join("brain").join(&sid1);
    fs::create_dir_all(&ann_dir).unwrap();
    fs::create_dir_all(&brain_dir).unwrap();
    fs::write(conv_dir.join(format!("{sid1}.db-journal")), b"journal").unwrap();
    fs::write(ann_dir.join(format!("{sid1}.pbtxt")), b"annotation").unwrap();
    fs::write(brain_dir.join("note.md"), b"brain").unwrap();

    let (del1, _) = client
        .call(methods::SESSION_DELETE, Some(json!({ "sessionId": sid1 })))
        .await;
    assert_eq!(del1.unwrap(), json!({}));
    assert!(!conv_dir.join(format!("{sid1}.db")).exists());
    assert!(!conv_dir.join(format!("{sid1}.db-journal")).exists());
    assert!(!ann_dir.join(format!("{sid1}.pbtxt")).exists());
    assert!(!brain_dir.exists());

    // 2. Junction/symlink at `brain/<sid2>` MUST cause `session/delete` to refuse without deleting
    //    files in the junction/symlink target!
    let sid2 = uuid::Uuid::new_v4().to_string();
    let target_dir = daemon
        .data_dir
        .parent()
        .unwrap()
        .join("protected-brain-target");
    fs::create_dir_all(&target_dir).unwrap();
    let protected_file = target_dir.join("precious.txt");
    fs::write(&protected_file, b"keep").unwrap();
    let linked_brain = daemon.shared_root.join("brain").join(&sid2);
    #[cfg(windows)]
    junction::create(&target_dir, &linked_brain).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_dir, &linked_brain).unwrap();

    let (del2, _) = client
        .call(methods::SESSION_DELETE, Some(json!({ "sessionId": sid2 })))
        .await;
    assert!(del2.is_err());
    assert!(protected_file.exists());

    // 3. `session/list` encountering a non-`NotFound` `read_dir` error skips `PruneMissingSessions`
    //    so existing persisted session rows are NOT deleted!
    let keep_sid = uuid::Uuid::new_v4().to_string();
    daemon
        .storage
        .upsert_session(agy_proxy_core::PersistedSessionState {
            session_id: keep_sid.clone(),
            active_account_id: AccountId::from("acc-1"),
            cwd: ws.clone(),
            selected_model: None,
            selected_mode: None,
            selected_options: serde_json::Map::new(),
            additional_directories: Vec::new(),
            session_meta: None,
            last_turn_at: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    write_wrapper_directives(
        &acc1.gemini_home,
        &[format!(
            "ON_RPC_REPLACE_DIR_WITH_FILE|session/list|{}",
            conv_dir.display()
        )],
    );

    let (list_res, _) = client.call(methods::SESSION_LIST, Some(json!({}))).await;
    assert!(list_res.is_ok());
    assert!(
        daemon
            .storage
            .get_session(&keep_sid)
            .await
            .unwrap()
            .is_some(),
        "session/list must NOT prune sessions when read_dir fails with non-NotFound error"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

fn spawn_events(trace_path: &Path) -> Vec<Value> {
    count_trace_events(trace_path)
        .into_iter()
        .filter(|e| e.get("event").and_then(Value::as_str) == Some("spawn"))
        .collect()
}

fn assert_proxy_env_matches(
    spawn_entry: &Value,
    expected_url: &str,
    expected_no_proxy: &str,
    expected_ca_cert: Option<&str>,
) {
    let proxy_env = spawn_entry
        .get("proxy_env")
        .expect("spawn entry must include proxy_env");
    assert_eq!(
        proxy_env.get("HTTP_PROXY").and_then(Value::as_str),
        Some(expected_url)
    );
    assert_eq!(
        proxy_env.get("HTTPS_PROXY").and_then(Value::as_str),
        Some(expected_url)
    );
    assert_eq!(
        proxy_env.get("ALL_PROXY").and_then(Value::as_str),
        Some(expected_url)
    );
    assert_eq!(
        proxy_env.get("NO_PROXY").and_then(Value::as_str),
        Some(expected_no_proxy)
    );
    if cfg!(windows) {
        for lower in ["http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
            assert_eq!(
                proxy_env.get(lower).and_then(Value::as_str),
                None,
                "Windows spawn must not duplicate lowercase {lower}"
            );
        }
    } else {
        for lower in ["http_proxy", "https_proxy", "all_proxy"] {
            assert_eq!(
                proxy_env.get(lower).and_then(Value::as_str),
                Some(expected_url),
                "Unix spawn must set lowercase {lower}"
            );
        }
        assert_eq!(
            proxy_env.get("no_proxy").and_then(Value::as_str),
            Some(expected_no_proxy)
        );
    }
    if let Some(ca) = expected_ca_cert {
        assert_eq!(
            proxy_env.get("AGY_CA_CERT").and_then(Value::as_str),
            Some(ca)
        );
    }
}

async fn wait_for_idle_recycle(daemon: &TestDaemon, sid: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let leases_empty = daemon.state.active_leases.read().await.is_empty();
            let pid_cleared = daemon
                .state
                .upstream_pids
                .read()
                .await
                .get(sid)
                .copied()
                .flatten()
                .is_none();
            if leases_empty && pid_cleared {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("timed out waiting for idle proxy recycle");
}

#[tokio::test]
async fn proxy_env_propagates_across_new_load_resume_list_failover_and_cold_login() {
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncWriteExt as _;

    let daemon = TestDaemon::start(true).await;
    let ws = workspace_dir(&daemon);
    let ca_cert = daemon.data_dir.join("corp-ca.pem");
    fs::write(
        &ca_cert,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let expected_ca =
        dunce::simplified(&agy_proxy_core::normalize_path_best_effort(&ca_cert).unwrap())
            .to_string_lossy()
            .into_owned();

    daemon
        .update_proxy_patch(ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some("socks5h://127.0.0.1:1080".to_owned())),
            username: Some(Some("alice".to_owned())),
            password: Some(Some("p@ss:word".to_owned())),
            no_proxy: Some(vec![".corp.local".to_owned(), "10.0.0.0/8".to_owned()]),
            ca_cert_path: Some(Some(ca_cert.clone())),
        })
        .await;

    let expected_url = "socks5://alice:p%40ss%3Aword@127.0.0.1:1080";
    let expected_no_proxy = "localhost,127.0.0.1,::1,.corp.local,10.0.0.0/8";

    // Role enforcement check: `Cli` clients must be rejected with `IpcErrorCode::Forbidden`.
    let (cli_bridge, _cli_push) = daemon.connect_bridge_with_role(IpcClientRole::Cli).await;
    let role_err = cli_bridge
        .get_runtime_proxy_config()
        .await
        .expect_err("Cli role must not fetch runtime proxy secrets");
    assert!(matches!(
        role_err,
        agy_proxy_session::ProxySessionError::DaemonRejected {
            code: IpcErrorCode::Forbidden,
            ..
        }
    ));

    // 1. 0-account cold-start `acp --login`: first verify fail-closed when daemon rejects config fetch.
    let (login_bridge, _login_push) = daemon.connect_bridge().await;
    let agy_bin = discover_mock_bin(&daemon);
    let settings = login_bridge.get_settings().await.unwrap();
    let login_trace = daemon.data_dir.join("trace-login.ndjson");
    *daemon.state.staged_login_scenario.write().await = Some(json!({
        "trace_file": login_trace,
    }));

    daemon
        .state
        .fail_runtime_proxy_config
        .store(true, Ordering::Relaxed);
    let (mut fail_stdin_tx, fail_stdin_rx) = tokio::io::duplex(4096);
    fail_stdin_tx.write_all(b"4/0unused\n").await.unwrap();
    drop(fail_stdin_tx);
    let mut fail_out = Vec::new();
    let mut fail_err = Vec::new();
    let login_fail = run_acp_login_with_streams(
        &AcpProxyLaunchArgs {
            login: true,
            ..AcpProxyLaunchArgs::default()
        },
        &login_bridge,
        &agy_bin,
        &settings,
        fail_stdin_rx,
        &mut fail_out,
        &mut fail_err,
    )
    .await
    .expect_err("login must fail closed if GetRuntimeProxyConfig fails");
    assert!(login_fail.to_string().contains("runtime proxy config"));
    assert!(
        spawn_events(&login_trace).is_empty(),
        "fail-closed login must NOT spawn agy without proxy"
    );
    assert_eq!(daemon.state.aborted_staged.lock().await.len(), 1);
    daemon
        .state
        .fail_runtime_proxy_config
        .store(false, Ordering::Relaxed);

    // Now succeed cold-start `acp --login` and assert proxy env on the `"login"` spawn trace!
    let (mut stdin_tx, stdin_rx) = tokio::io::duplex(4096);
    stdin_tx.write_all(b"4/0valid-proxy-login\n").await.unwrap();
    drop(stdin_tx);
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    run_acp_login_with_streams(
        &AcpProxyLaunchArgs {
            login: true,
            ..AcpProxyLaunchArgs::default()
        },
        &login_bridge,
        &agy_bin,
        &settings,
        stdin_rx,
        &mut stdout_buf,
        &mut stderr_buf,
    )
    .await
    .expect("cold-start --login succeeds");

    let login_spawns = spawn_events(&login_trace);
    assert_eq!(login_spawns.len(), 1);
    assert_eq!(
        login_spawns[0].get("mode").and_then(Value::as_str),
        Some("login")
    );
    assert_proxy_env_matches(
        &login_spawns[0],
        expected_url,
        expected_no_proxy,
        Some(&expected_ca),
    );

    // Remove the login-committed account so our two scripted accounts control exact routing.
    for acc in daemon.storage.list_accounts().await.unwrap() {
        daemon.storage.delete_account(&acc.id).await.unwrap();
    }

    // 2. `session/new`, failover (`acc-1` -> `acc-2`), `session/list`, `session/load`, `session/resume`.
    let trace_acc1 = daemon.data_dir.join("trace-proxy-acc1.ndjson");
    let trace_acc2 = daemon.data_dir.join("trace-proxy-acc2.ndjson");
    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "trace_file": trace_acc1,
                "turns": [
                    { "action": "quota_exhausted_refusal", "reset_delay": "300s" }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;
    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "trace_file": trace_acc2,
                "turns": [
                    { "action": "success", "reply": "Failover succeeded via proxy!" }
                ],
                "repeat_last_turn": true
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;

    let mut client1 = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client1
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    // `session/new` on acc-1
    let (new_res, _) = client1
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let acc1_spawns = spawn_events(&trace_acc1);
    assert_eq!(acc1_spawns.len(), 1);
    assert_proxy_env_matches(
        &acc1_spawns[0],
        expected_url,
        expected_no_proxy,
        Some(&expected_ca),
    );

    // Failover from acc-1 to acc-2
    let (prompt_res, side) = client1
        .call(
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "trigger failover" }] }),
            ),
        )
        .await;
    assert_eq!(prompt_res.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&side).contains("Failover succeeded via proxy!"));
    let acc2_spawns_after_failover = spawn_events(&trace_acc2);
    assert_eq!(acc2_spawns_after_failover.len(), 1);
    assert_proxy_env_matches(
        &acc2_spawns_after_failover[0],
        expected_url,
        expected_no_proxy,
        Some(&expected_ca),
    );

    // `session/list`
    let before_list_acc1 = spawn_events(&trace_acc1).len();
    let before_list_acc2 = spawn_events(&trace_acc2).len();
    let (list_res, _) = client1.call(methods::SESSION_LIST, Some(json!({}))).await;
    assert!(list_res.is_ok());
    let after_list_acc1 = spawn_events(&trace_acc1);
    let after_list_acc2 = spawn_events(&trace_acc2);
    assert_eq!(
        (after_list_acc1.len() - before_list_acc1) + (after_list_acc2.len() - before_list_acc2),
        1,
        "session/list must spawn exactly one transient agy child"
    );
    let list_spawn = if after_list_acc2.len() > before_list_acc2 {
        after_list_acc2.last().unwrap()
    } else {
        after_list_acc1.last().unwrap()
    };
    assert_proxy_env_matches(
        list_spawn,
        expected_url,
        expected_no_proxy,
        Some(&expected_ca),
    );

    client1.close_and_wait().await;

    // `session/load` in a fresh proxy client
    let before_load_acc2 = spawn_events(&trace_acc2).len();
    let mut client2 = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client2
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (load_res, _) = client2
        .call(
            methods::SESSION_LOAD,
            Some(json!({ "sessionId": sid, "cwd": ws, "mcpServers": [] })),
        )
        .await;
    assert!(load_res.is_ok());
    let after_load_acc2 = spawn_events(&trace_acc2);
    assert_eq!(after_load_acc2.len(), before_load_acc2 + 1);
    assert_proxy_env_matches(
        after_load_acc2.last().unwrap(),
        expected_url,
        expected_no_proxy,
        Some(&expected_ca),
    );
    client2.close_and_wait().await;

    // `session/resume` in a fresh proxy client
    let before_resume_acc2 = spawn_events(&trace_acc2).len();
    let mut client3 = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client3
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (resume_res, _) = client3
        .call(
            methods::SESSION_RESUME,
            Some(json!({ "sessionId": sid, "cwd": ws, "mcpServers": [] })),
        )
        .await;
    assert!(resume_res.is_ok());
    let after_resume_acc2 = spawn_events(&trace_acc2);
    assert_eq!(after_resume_acc2.len(), before_resume_acc2 + 1);
    assert_proxy_env_matches(
        after_resume_acc2.last().unwrap(),
        expected_url,
        expected_no_proxy,
        Some(&expected_ca),
    );

    client3.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn proxy_enable_change_and_disable_recycle_idle_child_keeping_lock_and_releasing_lease() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_acc1 = daemon.data_dir.join("trace-recycle-idle.ndjson");

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "trace_file": trace_acc1,
                "turns": [{ "action": "success", "reply": "ok" }],
                "repeat_last_turn": true
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // Prompt 1 with proxy disabled
    let (p1, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 1" }] })),
        )
        .await;
    assert_eq!(p1.unwrap()["stopReason"], json!("end_turn"));
    let spawns1 = spawn_events(&trace_acc1);
    assert_eq!(spawns1.len(), 1);
    let pid1 = spawns1[0]["pid"].as_u64().unwrap();
    assert!(daemon.state.session_locks.read().await.contains_key(&sid));
    assert_eq!(daemon.state.active_leases.read().await.len(), 1);

    // 1. Enable proxy -> idle child recycles immediately (lease released, lock KEPT!)
    daemon
        .update_proxy_patch(ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some("http://127.0.0.1:8111".to_owned())),
            no_proxy: Some(vec![".one.local".to_owned()]),
            ..ProxySettingsPatch::default()
        })
        .await;
    wait_for_idle_recycle(&daemon, &sid).await;
    assert!(
        daemon.state.session_locks.read().await.contains_key(&sid),
        "idle proxy recycle MUST keep session_lock held"
    );

    // Prompt 2 spawns a new child with proxy #1
    let (p2, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 2" }] })),
        )
        .await;
    assert_eq!(p2.unwrap()["stopReason"], json!("end_turn"));
    let spawns2 = spawn_events(&trace_acc1);
    assert_eq!(spawns2.len(), 2);
    let pid2 = spawns2[1]["pid"].as_u64().unwrap();
    assert_ne!(pid1, pid2);
    assert_proxy_env_matches(
        &spawns2[1],
        "http://127.0.0.1:8111",
        "localhost,127.0.0.1,::1,.one.local",
        None,
    );

    // 2. Change proxy -> idle child recycles again (lease released, lock KEPT)
    daemon
        .update_proxy_patch(ProxySettingsPatch {
            url: Some(Some("socks5://127.0.0.1:1081".to_owned())),
            no_proxy: Some(vec![".two.local".to_owned()]),
            ..ProxySettingsPatch::default()
        })
        .await;
    wait_for_idle_recycle(&daemon, &sid).await;
    assert!(daemon.state.session_locks.read().await.contains_key(&sid));

    let (p3, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 3" }] })),
        )
        .await;
    assert_eq!(p3.unwrap()["stopReason"], json!("end_turn"));
    let spawns3 = spawn_events(&trace_acc1);
    assert_eq!(spawns3.len(), 3);
    let pid3 = spawns3[2]["pid"].as_u64().unwrap();
    assert_ne!(pid2, pid3);
    assert_proxy_env_matches(
        &spawns3[2],
        "socks5://127.0.0.1:1081",
        "localhost,127.0.0.1,::1,.two.local",
        None,
    );

    // 3. Disable proxy -> idle child recycles again (lease released, lock KEPT)
    daemon
        .update_proxy_patch(ProxySettingsPatch {
            enabled: Some(false),
            ..ProxySettingsPatch::default()
        })
        .await;
    wait_for_idle_recycle(&daemon, &sid).await;
    assert!(daemon.state.session_locks.read().await.contains_key(&sid));

    let (p4, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 4" }] })),
        )
        .await;
    assert_eq!(p4.unwrap()["stopReason"], json!("end_turn"));
    let spawns4 = spawn_events(&trace_acc1);
    assert_eq!(spawns4.len(), 4);
    let pid4 = spawns4[3]["pid"].as_u64().unwrap();
    assert_ne!(pid3, pid4);
    assert_ne!(
        spawns4[3]["proxy_env"]["HTTP_PROXY"].as_str(),
        Some("socks5://127.0.0.1:1081"),
        "disabled proxy must not inject previous proxy URL"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn proxy_change_defers_recycle_during_active_turn_and_outliving_tools_then_recycles() {
    // Part A: Active turn completes cleanly before recycling; next prompt launches with new proxy.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        let trace_acc1 = daemon.data_dir.join("trace-busy-turn.ndjson");

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "trace_file": trace_acc1,
                    "match_turns": [
                        { "prompt_contains": "slow turn 1", "action": "success", "reply": "Turn 1 finished cleanly", "delay_ms": 400 },
                        { "prompt_contains": "turn 2", "action": "success", "reply": "Turn 2 via new proxy" }
                    ]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
        let pid1 = spawn_events(&trace_acc1)[0]["pid"].as_u64().unwrap();
        let initial_upstream_pid = daemon
            .state
            .upstream_pids
            .read()
            .await
            .get(&sid)
            .copied()
            .flatten()
            .expect("initial upstream pid recorded");
        assert_eq!(initial_upstream_pid, pid1 as u32);

        // Start turn 1 without awaiting yet so we can change proxy mid-turn.
        let p1_req = agy_proxy_acp_protocol::JsonRpcRequest::new(
            JsonRpcId::from(701_i64),
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "slow turn 1" }] }),
            ),
        );
        client.writer.write_request(&p1_req).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Change proxy while turn 1 is actively running.
        daemon
            .update_proxy_patch(ProxySettingsPatch {
                enabled: Some(true),
                url: Some(Some("http://127.0.0.1:8222".to_owned())),
                ..ProxySettingsPatch::default()
            })
            .await;

        // Wait for turn 1 response — must complete cleanly on PID 1 without interruption!
        let mut p1_result = None;
        let mut p1_side = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            while p1_result.is_none() {
                match client.read_next_message().await {
                    JsonRpcMessage::Response(resp) if resp.id == JsonRpcId::from(701_i64) => {
                        p1_result = Some(resp.into_result());
                    }
                    other => p1_side.push(other),
                }
            }
        })
        .await
        .expect("turn 1 must complete cleanly");
        assert_eq!(p1_result.unwrap().unwrap()["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&p1_side).contains("Turn 1 finished cleanly"));

        // Immediately after turn 1 settles, stale PID 1 must be recycled while session lock stays held.
        wait_for_idle_recycle(&daemon, &sid).await;
        assert!(daemon.state.session_locks.read().await.contains_key(&sid));

        // Turn 2 launches a new child with the new proxy env.
        let (p2_res, p2_side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 2" }] })),
            )
            .await;
        assert_eq!(p2_res.unwrap()["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&p2_side).contains("Turn 2 via new proxy"));
        let spawns = spawn_events(&trace_acc1);
        assert_eq!(spawns.len(), 2);
        assert_ne!(spawns[1]["pid"].as_u64().unwrap(), pid1);
        assert_proxy_env_matches(
            &spawns[1],
            "http://127.0.0.1:8222",
            "localhost,127.0.0.1,::1",
            None,
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // Part B: `has_outliving_tools()` defers recycle across turns until outliving tool finishes.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        let trace_acc1 = daemon.data_dir.join("trace-outliving-proxy.ndjson");

        daemon
            .update_settings_patch(DaemonSettingsPatch {
                agy_binary_path: Some(Some(scripted_wrapper_binary().to_path_buf())),
                ..DaemonSettingsPatch::default()
            })
            .await;

        let acc1 = daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "trace_file": trace_acc1,
                    "match_turns": [
                        { "prompt_contains": "start sched", "action": "success", "reply": "started outliving tool" },
                        { "prompt_contains": "finish sched", "action": "success", "reply": "completed outliving tool" },
                        { "prompt_contains": "turn 3", "action": "success", "reply": "after recycle via proxy" }
                    ]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;
        write_wrapper_directives(
            &acc1.gemini_home,
            &[
                r#"ON_PROMPT_BEFORE_RESPONSE|start sched|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"tool_call","toolCallId":"sched-proxy-1","title":"Run schedule","kind":"other","status":"in_progress"}}}"#.to_owned(),
                r#"ON_PROMPT_BEFORE_RESPONSE|finish sched|{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"$SID","update":{"sessionUpdate":"tool_call_update","toolCallId":"sched-proxy-1","status":"completed"}}}"#.to_owned(),
            ],
        );

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
        let pid1 = spawn_events(&trace_acc1)[0]["pid"].as_u64().unwrap();
        let initial_upstream_pid = daemon
            .state
            .upstream_pids
            .read()
            .await
            .get(&sid)
            .copied()
            .flatten()
            .expect("initial upstream pid recorded");

        // Turn 1 starts an outliving tool (`"Run schedule"`).
        let (p1, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(
                    json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "start sched" }] }),
                ),
            )
            .await;
        assert_eq!(p1.unwrap()["stopReason"], json!("end_turn"));

        // Update proxy while `"Run schedule"` is still active — MUST NOT recycle yet!
        daemon
            .update_proxy_patch(ProxySettingsPatch {
                enabled: Some(true),
                url: Some(Some("http://127.0.0.1:8333".to_owned())),
                ..ProxySettingsPatch::default()
            })
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            daemon.state.active_leases.read().await.len(),
            1,
            "outliving tool must defer proxy recycle"
        );
        assert_eq!(
            daemon
                .state
                .upstream_pids
                .read()
                .await
                .get(&sid)
                .copied()
                .flatten(),
            Some(initial_upstream_pid),
            "upstream PID must remain alive while outliving tool runs"
        );

        // Turn 2 runs on the SAME PID (pre-turn switch deferred while outliving tool active)
        // and finishes `"Run schedule"` (`status: "completed"`).
        let (p2, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(
                    json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "finish sched" }] }),
                ),
            )
            .await;
        assert_eq!(p2.unwrap()["stopReason"], json!("end_turn"));
        assert_eq!(
            spawn_events(&trace_acc1).len(),
            1,
            "turn 2 must still execute on original child before outliving tool completes"
        );

        // Once the outliving tool finishes and turn 2 settles, stale PID 1 MUST recycle cleanly!
        wait_for_idle_recycle(&daemon, &sid).await;
        assert!(daemon.state.session_locks.read().await.contains_key(&sid));

        // Turn 3 spawns PID 2 with the updated proxy env.
        let (p3, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 3" }] })),
            )
            .await;
        assert_eq!(p3.unwrap()["stopReason"], json!("end_turn"));
        let spawns = spawn_events(&trace_acc1);
        assert_eq!(spawns.len(), 2);
        assert_ne!(spawns[1]["pid"].as_u64().unwrap(), pid1);
        assert_proxy_env_matches(
            &spawns[1],
            "http://127.0.0.1:8333",
            "localhost,127.0.0.1,::1",
            None,
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn proxy_change_during_session_new_bootstrap_recycles_on_actor_entry() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_acc1 = daemon.data_dir.join("trace-mid-bootstrap.ndjson");

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "trace_file": trace_acc1,
                "initialize_delay_ms": 400,
                "turns": [{ "action": "success", "reply": "post-bootstrap proxy reply" }],
                "repeat_last_turn": true
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;

    // Issue `session/new` without awaiting immediately; update proxy while `initialize` is delayed
    // and BEFORE the session actor is registered in `ProxyState.sessions`.
    let new_req = agy_proxy_acp_protocol::JsonRpcRequest::new(
        JsonRpcId::from(801_i64),
        methods::SESSION_NEW,
        Some(json!({ "cwd": ws, "mcpServers": [] })),
    );
    client.writer.write_request(&new_req).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    daemon
        .update_proxy_patch(ProxySettingsPatch {
            enabled: Some(true),
            url: Some(Some("http://127.0.0.1:8444".to_owned())),
            ..ProxySettingsPatch::default()
        })
        .await;

    let mut new_result = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        while new_result.is_none() {
            if let JsonRpcMessage::Response(resp) = client.read_next_message().await
                && resp.id == JsonRpcId::from(801_i64)
            {
                new_result = Some(resp.into_result());
            }
        }
    })
    .await
    .expect("session/new must complete");
    let sid = new_result.unwrap().unwrap()["sessionId"]
        .as_str()
        .unwrap()
        .to_owned();

    // `SessionActor::run` entry check (and post-register check) MUST recycle the stale bootstrap child!
    wait_for_idle_recycle(&daemon, &sid).await;
    assert!(daemon.state.session_locks.read().await.contains_key(&sid));

    let spawns_before_prompt = spawn_events(&trace_acc1);
    assert_eq!(spawns_before_prompt.len(), 1);
    let bootstrap_pid = spawns_before_prompt[0]["pid"].as_u64().unwrap();

    // Next prompt spawns a fresh child carrying the new proxy env.
    let (p_res, p_side) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "hello" }] })),
        )
        .await;
    assert_eq!(p_res.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&p_side).contains("post-bootstrap proxy reply"));

    let spawns_after_prompt = spawn_events(&trace_acc1);
    assert_eq!(spawns_after_prompt.len(), 2);
    assert_ne!(
        spawns_after_prompt[1]["pid"].as_u64().unwrap(),
        bootstrap_pid
    );
    assert_proxy_env_matches(
        &spawns_after_prompt[1],
        "http://127.0.0.1:8444",
        "localhost,127.0.0.1,::1",
        None,
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn unreachable_proxy_rpc_32000_and_step_17_preserve_pool_auth_cooldowns_and_sentinel() {
    let daemon = TestDaemon::start(true).await;
    let ws = workspace_dir(&daemon);

    // 1. JSON-RPC `-32000` with `proxyconnect` on `session/prompt`: must fail cleanly without
    //    unauthenticating `acc-1`, adding cooldowns, failing over, or wiping the T3 sentinel.
    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "auth_error": {
                    "code": -32000,
                    "message": "Post \"https://oauth2.googleapis.com/token\": proxyconnect tcp: dial tcp 127.0.0.1:1: connect: connection refused",
                    "on": "prompt"
                }
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;
    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "turns": [{
                    "action": "rate_limited_429_end_turn",
                    "error_text": "Post \"https://generativelanguage.googleapis.com/v1\": proxyconnect tcp: dial tcp 127.0.0.1:1: connect: connection refused"
                }]
            }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;

    // Seed the T3 Drop-In sentinel so we can prove proxy failures never wipe it.
    let (bridge, _push) = daemon.connect_bridge().await;
    bridge.sync_drop_in_sentinel().await.unwrap();
    let sentinel_path = daemon
        .t3_profile_dir
        .as_ref()
        .unwrap()
        .join("antigravity-acp")
        .join("antigravity-oauth-token");
    assert_eq!(
        fs::read_to_string(&sentinel_path).unwrap(),
        SENTINEL_TOKEN_CONTENT
    );

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (prompt_err_res, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "proxy down" }] })),
        )
        .await;
    let rpc_err = prompt_err_res.expect_err("unreachable proxy -32000 must surface error");
    assert_eq!(rpc_err.code, AUTH_REQUIRED);
    assert!(rpc_err.message.contains("proxyconnect"));

    let acc1 = daemon
        .storage
        .get_account(&AccountId::from("acc-1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acc1.auth_status, AuthStatus::Authenticated);
    assert!(
        daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        daemon
            .storage
            .list_failover_events(20)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read_to_string(&sentinel_path).unwrap(),
        SENTINEL_TOKEN_CONTENT
    );

    client.close_and_wait().await;

    // 2. `step_type = 17` with `proxyconnect` text on `acc-2` (disable acc-1 so acc-2 runs):
    //    must settle cleanly without cooling down or unauthenticating `acc-2`.
    let _ = daemon
        .storage
        .update_account(
            &acc1.id,
            agy_proxy_core::AccountPatch {
                enabled: Some(false),
                ..agy_proxy_core::AccountPatch::default()
            },
        )
        .await
        .unwrap();

    let mut client2 = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client2
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res2, _) = client2
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid2 = new_res2.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (p2_res, _) = client2
        .call(
            methods::SESSION_PROMPT,
            Some(
                json!({ "sessionId": sid2, "prompt": [{ "type": "text", "text": "step 17 proxy error" }] }),
            ),
        )
        .await;
    assert_eq!(p2_res.unwrap()["stopReason"], json!("end_turn"));

    let acc2 = daemon
        .storage
        .get_account(&AccountId::from("acc-2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acc2.auth_status, AuthStatus::Authenticated);
    assert!(
        daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        daemon
            .storage
            .list_failover_events(20)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read_to_string(&sentinel_path).unwrap(),
        SENTINEL_TOKEN_CONTENT
    );

    client2.close_and_wait().await;

    // 3. JSON-RPC `-32000` with `socks connect` on `authenticate` during `session/new`:
    //    must fail cleanly without unauthenticating `acc-3` or failing over.
    let _ = daemon
        .storage
        .update_account(
            &acc2.id,
            agy_proxy_core::AccountPatch {
                enabled: Some(false),
                ..agy_proxy_core::AccountPatch::default()
            },
        )
        .await
        .unwrap();
    daemon
        .add_account(
            "acc-3",
            3,
            json!({
                "auth_error": {
                    "code": -32000,
                    "message": "Get \"https://play.googleapis.com\": socks connect tcp 127.0.0.1:1080->play.googleapis.com:443: connect: connection refused",
                    "on": "authenticate"
                }
            }),
            true,
            vec![make_entitlement(
                "acc-3",
                "gemini-3-pro",
                "Gemini 3 Pro",
                true,
                &[],
            )],
        )
        .await;

    let mut client3 = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client3
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_err_res, _) = client3
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let auth_rpc_err = new_err_res.expect_err("unreachable socks5 -32000 must surface error");
    assert_eq!(auth_rpc_err.code, AUTH_REQUIRED);
    assert!(auth_rpc_err.message.contains("socks connect"));

    let acc3 = daemon
        .storage
        .get_account(&AccountId::from("acc-3"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acc3.auth_status, AuthStatus::Authenticated);
    assert!(
        daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        daemon
            .storage
            .list_failover_events(20)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read_to_string(&sentinel_path).unwrap(),
        SENTINEL_TOKEN_CONTENT
    );

    client3.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn drain_and_exit_while_idle_shuts_down_upstream_and_reaps_temp_dir() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [{ "action": "success", "reply": "Warm reply" }]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (mut client, _bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            daemon.default_reconnect_config(),
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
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
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (turn_res, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "hi" }] })),
        )
        .await;
    assert_eq!(turn_res.unwrap()["stopReason"], json!("end_turn"));

    let upstream_pid = daemon
        .state
        .upstream_pids
        .read()
        .await
        .get(&sid)
        .copied()
        .flatten()
        .expect("live upstream pid");
    assert!(agy_proxy_ipc::is_pid_alive(upstream_pid));

    // Push DrainAndExit while idle -> proxy exits cleanly without waiting for stdin EOF.
    daemon.push_drain_and_exit("daemon stopping", 5_000).await;

    // Downstream stdout closes cleanly with zero stray non-JSON-RPC frames.
    let eof = tokio::time::timeout(Duration::from_secs(5), client.reader.read_message())
        .await
        .expect("read eof timeout")
        .expect("valid framing until EOF");
    assert!(eof.is_none());

    client
        .wait_for_exit(Duration::from_secs(5))
        .await
        .expect("proxy exited Ok(())");

    // Upstream child process must have exited cleanly and temp dir must be reaped.
    assert!(!agy_proxy_ipc::is_pid_alive(upstream_pid));
    let tmp_base = agy_proxy_core::tmp_root(&daemon.data_dir);
    let remaining_tmps: Vec<_> = fs::read_dir(&tmp_base)
        .map(|rd| rd.filter_map(Result::ok).collect())
        .unwrap_or_default();
    assert!(
        remaining_tmps.is_empty(),
        "expected isolated temp dir to be reaped, found: {remaining_tmps:?}"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn drain_and_exit_during_active_turn_rejects_new_prompts_with_32800_and_delivers_gen1_response()
 {
    // Part A: Active turn with permission callback completes within grace window and delivers Gen 1 PromptResponse.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [{
                        "action": "success",
                        "reply": "Completed after permission during drain!",
                        "permission": {
                            "title": "Allow test command?",
                            "kind": "execute",
                            "options": [
                                { "option_id": "allow", "name": "Allow", "kind": "allow_once" }
                            ]
                        }
                    }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let (mut client, _bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                daemon.default_reconnect_config(),
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;

        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        // Start turn 1 which pauses awaiting `session/request_permission`.
        let p1_id = client
            .send_request(
                methods::SESSION_PROMPT,
                Some(
                    json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "run perm" }] }),
                ),
            )
            .await;

        // Wait until downstream receives the Agent->Client permission request.
        let perm_req_id = loop {
            match client.read_next_message().await {
                JsonRpcMessage::Request(req)
                    if req.method == methods::SESSION_REQUEST_PERMISSION =>
                {
                    break req.id;
                }
                _ => {}
            }
        };

        // Push DrainAndExit with 5s grace window while turn 1 is active.
        daemon.push_drain_and_exit("upgrade", 5_000).await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        // A new `session/prompt` arriving during drain MUST be rejected with -32800 (NEVER -32000).
        let (rejected_new_prompt, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(
                    json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "blocked" }] }),
                ),
            )
            .await;
        let rej_err = rejected_new_prompt.expect_err("new prompt during drain must be rejected");
        assert_eq!(rej_err.code, REQUEST_CANCELLED);
        assert_ne!(rej_err.code, AUTH_REQUIRED);

        // Answer the permission callback -> MUST still route cleanly during DrainingForExit!
        client
            .writer
            .write_response(&agy_proxy_acp_protocol::JsonRpcResponse::result(
                perm_req_id,
                json!({ "outcome": { "outcome": "selected", "optionId": "allow" } }),
            ))
            .await
            .expect("write permission response");

        // Turn 1 MUST deliver its Gen 1 PromptResponse cleanly before proxy exits!
        let (p1_res, side) = client.wait_for_response(p1_id).await;
        assert_eq!(p1_res.expect("turn 1 ok")["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&side).contains("Completed after permission during drain!"));

        client
            .wait_for_exit(Duration::from_secs(5))
            .await
            .expect("proxy exits cleanly after delivering turn 1");
        daemon.shutdown().await;
    }

    // Part B: Active turn exceeding drain grace budget exits cleanly within bounded time.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [{ "action": "success", "reply": "too slow", "delay_ms": 10_000 }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let (mut client, _bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                daemon.default_reconnect_config(),
                agy_proxy_session::ProxyRuntimeOptions {
                    shutdown_drain_timeout: Duration::from_secs(2),
                    ..Default::default()
                },
            )
            .await;

        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let _ = client
            .send_request(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "slow" }] })),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        let started = std::time::Instant::now();
        // grace_ms = 1700 => turn_wait_ms = 200ms, teardown budget <= 1700ms.
        daemon.push_drain_and_exit("short grace", 1_700).await;
        client
            .wait_for_exit(Duration::from_secs(4))
            .await
            .expect("bounded drain exit");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "drain exceeded bounded time: {:?}",
            started.elapsed()
        );
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn fast_eof_drain_and_exit_and_queued_drain_on_new_push_rx_retire_immediately() {
    // (a) Fast-EOF: daemon pushes DrainAndExit { grace_ms: 0 } and immediately drops IPC socket.
    {
        let mut daemon = TestDaemon::start(false).await;
        let mut reconnect_cfg = daemon.default_reconnect_config();
        reconnect_cfg.retry_window = Duration::from_secs(6);

        let (mut client, _bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                reconnect_cfg,
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;

        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;

        let started = std::time::Instant::now();
        daemon.push_drain_and_exit("fast eof upgrade", 0).await;
        daemon.stop_server_only(true).await;

        client
            .wait_for_exit(Duration::from_secs(2))
            .await
            .expect("fast-EOF drain exits immediately");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "must NOT stall for 6s retry_window, elapsed={:?}",
            started.elapsed()
        );
        daemon.shutdown().await;
    }

    // (b) Replacement daemon already has `draining_for_shutdown == true`: buffered request during
    //     Recovering MUST be rejected with -32800 (NEVER -32000) and proxy exits cleanly.
    {
        let mut daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .add_account(
                "acc-1",
                1,
                json!({ "turns": [{ "action": "success", "reply": "ok" }] }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let mut reconnect_cfg = daemon.default_reconnect_config();
        reconnect_cfg.retry_window = Duration::from_secs(5);

        let (mut client, bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                reconnect_cfg,
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;

        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;

        // Stop daemon and wait until the client IPC bridge observes disconnect (entering
        // Recovering) before sending the buffered request.
        daemon.stop_server_only(true).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while bridge.is_connected() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("bridge observes disconnect");

        let buffered_id = client
            .send_request(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Restart replacement daemon with `draining_for_shutdown = true` -> immediately pushes
        // `DrainAndExit { grace_ms: 0 }` on connect!
        daemon
            .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), true)
            .await;

        let (res, _) = client.wait_for_response(buffered_id).await;
        let err =
            res.expect_err("buffered request must be rejected on draining replacement daemon");
        assert_eq!(err.code, REQUEST_CANCELLED);
        assert_ne!(err.code, AUTH_REQUIRED);

        client
            .wait_for_exit(Duration::from_secs(3))
            .await
            .expect("proxy exits cleanly after draining replacement daemon");
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn same_binary_daemon_restart_while_idle_reconnects_and_continues_session_seamlessly() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "repeat_last_turn": true,
                "turns": [
                    { "action": "success", "reply": "Turn 1 before restart" },
                    { "action": "success", "reply": "Turn 2 after restart!" }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (mut client, bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            daemon.default_reconnect_config(),
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (t1, s1) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 1" }] })),
        )
        .await;
    assert_eq!(t1.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s1).contains("Turn 1 before restart"));
    let old_gen = bridge.connection_generation();

    // Restart daemon with fresh auth_token and matching binary version/fingerprint.
    daemon
        .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), false)
        .await;

    // Wait for automatic reconnect and session lock/lease/PID re-registration.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if bridge.connection_generation() > old_gen
                && daemon.state.session_locks.read().await.contains_key(&sid)
                && daemon
                    .state
                    .upstream_pids
                    .read()
                    .await
                    .get(&sid)
                    .copied()
                    .flatten()
                    .is_some()
                && !daemon.state.active_leases.read().await.is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("proxy must reconnect and re-register lock, lease, and upstream_pid");

    // Stale disconnect wakeup from old connection generation MUST NOT trigger a false disconnect!
    bridge.notify_disconnect_if_generation(old_gen);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(bridge.is_connected());
    assert_eq!(bridge.connection_generation(), old_gen + 1);

    // Turn 2 on the same session succeeds seamlessly with zero -32603 errors!
    let (t2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 2" }] })),
        )
        .await;
    assert_eq!(
        t2.expect("turn 2 must succeed")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&s2).contains("Turn 2 after restart!"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn same_binary_daemon_restart_during_active_turn_and_pre_lock_session_new_recovers_cleanly() {
    // (a) Active turn finishes cleanly on live mock-agy child -> reconnects -> turn 2 succeeds.
    {
        let mut daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "turns": [
                        { "action": "success", "reply": "Slow turn 1 finished!", "delay_ms": 500 },
                        { "action": "success", "reply": "Turn 2 after mid-turn restart!" }
                    ]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let (mut client, bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                daemon.default_reconnect_config(),
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;

        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
        let old_gen = bridge.connection_generation();

        let t1_id = client
            .send_request(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "slow 1" }] })),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Restart daemon right in the middle of active turn 1.
        daemon
            .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), false)
            .await;

        let (t1_res, t1_side) = client.wait_for_response(t1_id).await;
        assert_eq!(t1_res.expect("turn 1 ok")["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&t1_side).contains("Slow turn 1 finished!"));

        // Wait for reconnect after ActiveWorkGuard dropped.
        tokio::time::timeout(Duration::from_secs(5), async {
            while bridge.connection_generation() == old_gen {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("reconnect after turn 1");

        let (t2_res, t2_side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "turn 2" }] })),
            )
            .await;
        assert_eq!(t2_res.expect("turn 2 ok")["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&t2_side).contains("Turn 2 after mid-turn restart!"));

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // (b) Pre-lock setup (`session/new` mid-spawn before `acquire_session_lock`): fails cleanly on
    //     dead IPC call, tears down child, reconnects immediately, and retry `session/new` succeeds!
    {
        let mut daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "initialize_delay_ms": 400,
                    "turns": [{ "action": "success", "reply": "After retry session/new" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini",
                    true,
                    &[],
                )],
            )
            .await;

        let (mut client, bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                daemon.default_reconnect_config(),
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;

        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let old_gen = bridge.connection_generation();

        let new1_id = client
            .send_request(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Restart daemon while `session/new` is waiting for `mock-agy` initialize (pre-lock).
        daemon
            .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), false)
            .await;

        let (new1_res, _) = client.wait_for_response(new1_id).await;
        assert!(
            new1_res.is_err(),
            "pre-lock session/new on dead daemon must fail fast and clean up"
        );

        // Proxy reconnects automatically once SetupCleanupGuard + ActiveWorkGuard drop.
        tokio::time::timeout(Duration::from_secs(5), async {
            while bridge.connection_generation() == old_gen {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("reconnect after failed pre-lock session/new");

        // Retry `session/new` succeeds cleanly without -32603!
        let (new2_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid2 = new2_res.expect("retry session/new ok")["sessionId"]
            .as_str()
            .unwrap()
            .to_owned();
        let (p_res, p_side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid2, "prompt": [{ "type": "text", "text": "hi" }] })),
            )
            .await;
        assert_eq!(p_res.expect("prompt ok")["stopReason"], json!("end_turn"));
        assert!(collect_streamed_text(&p_side).contains("After retry session/new"));

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn reattach_daemon_when_previous_account_disabled_stops_old_child_and_avoids_lease_leak() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "turns": [{ "action": "success", "reply": "From acc-1" }] }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;
    daemon
        .add_account(
            "acc-2",
            2,
            json!({ "turns": [{ "action": "success", "reply": "Resumed on acc-2!" }] }),
            true,
            vec![make_entitlement(
                "acc-2",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (mut client, bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            daemon.default_reconnect_config(),
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let (t1, s1) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t1" }] })),
        )
        .await;
    assert_eq!(t1.unwrap()["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s1).contains("From acc-1"));
    let old_pid = daemon
        .state
        .upstream_pids
        .read()
        .await
        .get(&sid)
        .copied()
        .flatten()
        .expect("acc-1 pid");
    let old_gen = bridge.connection_generation();

    // Disable acc-1 while daemon restarts.
    daemon
        .storage
        .update_account(
            &AccountId::from("acc-1"),
            agy_proxy_core::AccountPatch {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("disable acc-1");
    daemon
        .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), false)
        .await;

    // Wait for reconnect + reattach to finish stopping old child and releasing unused replacement lease!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if bridge.connection_generation() > old_gen
                && daemon.state.session_locks.read().await.contains_key(&sid)
                && daemon
                    .state
                    .upstream_pids
                    .read()
                    .await
                    .get(&sid)
                    .copied()
                    .flatten()
                    .is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reattach after disabling acc-1");

    assert!(!agy_proxy_ipc::is_pid_alive(old_pid));
    assert!(
        daemon.state.active_leases.read().await.is_empty(),
        "unused replacement lease must be released when upstream stops"
    );

    // Next prompt seamlessly resumes on surviving acc-2!
    let (t2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t2" }] })),
        )
        .await;
    assert_eq!(t2.expect("t2 ok")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&s2).contains("Resumed on acc-2!"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn prompt_arriving_during_reconnect_window_is_deferred_and_succeeds_transparently() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "turns": [
                    { "action": "success", "reply": "Turn 1" },
                    { "action": "success", "reply": "Deferred turn 2 succeeded!" }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (mut client, bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            daemon.default_reconnect_config(),
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let (t1, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t1" }] })),
        )
        .await;
    assert_eq!(t1.unwrap()["stopReason"], json!("end_turn"));

    // Drop daemon, wait until the client IPC bridge observes EOF (entering the reconnect window),
    // send turn 2 while daemon is down, then bring daemon back 250ms later.
    daemon.stop_server_only(true).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while bridge.is_connected() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("bridge observes disconnect");
    let t2_id = client
        .send_request(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t2" }] })),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    daemon
        .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), false)
        .await;

    let (t2_res, t2_side) = client.wait_for_response(t2_id).await;
    assert_eq!(
        t2_res.expect("deferred turn 2 ok")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&t2_side).contains("Deferred turn 2 succeeded!"));

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn on_disk_binary_change_triggers_immediate_self_retire() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "turns": [{ "action": "success", "reply": "ok" }] }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let fake_exe = daemon.data_dir.join("fake-proxy-exe.bin");
    fs::write(&fake_exe, b"original-proxy-binary-v0.3.0").expect("write fake exe");
    let startup_id = agy_proxy_core::ExecutableIdentity::from_path(&fake_exe).expect("identity");

    let mut reconnect_cfg = daemon.default_reconnect_config();
    reconnect_cfg.startup_identity = Some(startup_id);
    reconnect_cfg.retry_window = Duration::from_secs(6);

    let (mut client, _bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            reconnect_cfg,
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let pid = daemon
        .state
        .upstream_pids
        .read()
        .await
        .get(&sid)
        .copied()
        .flatten()
        .expect("upstream pid");

    // Overwrite on-disk binary with new bytes (keeping semver unchanged!).
    fs::write(&fake_exe, b"upgraded-proxy-binary-v0.3.0").expect("overwrite fake exe");

    let started = std::time::Instant::now();
    daemon.stop_server_only(true).await;

    client
        .wait_for_exit(Duration::from_secs(2))
        .await
        .expect("immediate self-retire on binary change");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "expected immediate retire without waiting 6s retry_window, elapsed={:?}",
        started.elapsed()
    );
    assert!(!agy_proxy_ipc::is_pid_alive(pid));

    daemon.shutdown().await;
}

#[tokio::test]
async fn daemon_version_or_fingerprint_mismatch_triggers_self_retire() {
    // 1. Different binary_version.
    {
        let mut daemon = TestDaemon::start(false).await;
        let (mut client, _bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                daemon.default_reconnect_config(),
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;

        let new_cfg = agy_proxy_ipc::IpcServerConfig {
            binary_version: "9.9.9-upgraded".to_owned(),
            ..Default::default()
        };
        daemon.restart_with_config(new_cfg, false).await;

        client
            .wait_for_exit(Duration::from_secs(3))
            .await
            .expect("self-retire on binary_version mismatch");
        daemon.shutdown().await;
    }

    // 2. Same binary_version, different binary_fingerprint.
    {
        let mut daemon = TestDaemon::start(false).await;
        let fake_exe = daemon.data_dir.join("same-semver-exe.bin");
        fs::write(&fake_exe, b"build-a-bytes").expect("write fake exe");
        let startup_id =
            agy_proxy_core::ExecutableIdentity::from_path(&fake_exe).expect("identity");

        let mut reconnect_cfg = daemon.default_reconnect_config();
        reconnect_cfg.startup_identity = Some(startup_id);

        let (mut client, _bridge) = daemon
            .spawn_acp_client_with_reconnect(
                AcpProxyLaunchArgs::default(),
                reconnect_cfg,
                agy_proxy_session::ProxyRuntimeOptions::default(),
            )
            .await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;

        let new_cfg = agy_proxy_ipc::IpcServerConfig {
            binary_fingerprint: Some("0".repeat(64)),
            ..Default::default()
        };
        daemon.restart_with_config(new_cfg, false).await;

        client
            .wait_for_exit(Duration::from_secs(3))
            .await
            .expect("self-retire on binary_fingerprint mismatch");
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn reconnect_failure_when_daemon_stays_down_triggers_clean_self_retire() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "turns": [{ "action": "success", "reply": "ok" }] }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let mut reconnect_cfg = daemon.default_reconnect_config();
    reconnect_cfg.retry_window = Duration::from_millis(250);
    reconnect_cfg.initial_backoff = Duration::from_millis(25);
    reconnect_cfg.max_backoff = Duration::from_millis(50);

    let (mut client, _bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            reconnect_cfg,
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let pid = daemon
        .state
        .upstream_pids
        .read()
        .await
        .get(&sid)
        .copied()
        .flatten()
        .expect("upstream pid");

    // Stop daemon and do NOT restart it -> proxy retires cleanly after retry_window.
    daemon.stop_server_only(true).await;

    client
        .wait_for_exit(Duration::from_secs(3))
        .await
        .expect("self-retire on reconnect timeout");
    assert!(!agy_proxy_ipc::is_pid_alive(pid));
    daemon.shutdown().await;
}

#[tokio::test]
async fn session_lock_contention_on_reconnect_triggers_clean_self_retire() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .add_account(
            "acc-1",
            1,
            json!({ "turns": [{ "action": "success", "reply": "ok" }] }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (mut client, bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            daemon.default_reconnect_config(),
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // Stop daemon, wait until bridge observes disconnect, then restart with a competing lock
    // seeded BEFORE `daemon.json` is written and connections are accepted (zero startup race).
    daemon.stop_server_only(true).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while bridge.is_connected() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("bridge observes disconnect");
    daemon
        .restart_with_config_and_locks(
            agy_proxy_ipc::IpcServerConfig::default(),
            false,
            vec![(sid.clone(), agy_proxy_ipc::ConnectionId(999_999), 88_888)],
        )
        .await;

    client
        .wait_for_exit(Duration::from_secs(4))
        .await
        .expect("proxy must self-retire cleanly on SessionLocked contention");
    daemon.shutdown().await;
}

#[tokio::test]
async fn concurrent_session_close_during_recovering_preserves_healthy_sibling_session() {
    let mut daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    daemon
        .update_settings_patch(DaemonSettingsPatch {
            max_concurrent_sessions_per_account: Some(2),
            ..Default::default()
        })
        .await;

    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "repeat_last_turn": true,
                "turns": [
                    { "action": "success", "reply": "S2 still alive after S1 closed during Recovering!" }
                ]
            }),
            true,
            vec![make_entitlement(
                "acc-1",
                "gemini-3-pro",
                "Gemini",
                true,
                &[],
            )],
        )
        .await;

    let (mut client, bridge) = daemon
        .spawn_acp_client_with_reconnect(
            AcpProxyLaunchArgs::default(),
            daemon.default_reconnect_config(),
            agy_proxy_session::ProxyRuntimeOptions::default(),
        )
        .await;

    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new1, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid1 = new1.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let (new2, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid2 = new2.unwrap()["sessionId"].as_str().unwrap().to_owned();
    let old_gen = bridge.connection_generation();

    // Stop daemon and wait until the client IPC bridge observes disconnect (entering Recovering),
    // then close S1 while Recovering!
    daemon.stop_server_only(true).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while bridge.is_connected() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("bridge observes disconnect");

    let (close1_res, _) = client
        .call(methods::SESSION_CLOSE, Some(json!({ "sessionId": sid1 })))
        .await;
    assert!(
        close1_res.is_ok(),
        "session/close must work during Recovering"
    );

    // Restart daemon -> Recovering skips removed S1 and reattaches S2!
    daemon
        .restart_with_config(agy_proxy_ipc::IpcServerConfig::default(), false)
        .await;

    tokio::time::timeout(Duration::from_secs(5), async {
        while bridge.connection_generation() == old_gen
            || !daemon.state.session_locks.read().await.contains_key(&sid2)
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("S2 must reattach cleanly");

    let (t2, s2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid2, "prompt": [{ "type": "text", "text": "hello s2" }] })),
        )
        .await;
    assert_eq!(t2.expect("S2 prompt ok")["stopReason"], json!("end_turn"));
    assert!(
        collect_streamed_text(&s2).contains("S2 still alive after S1 closed during Recovering!")
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn orchestrator_model_without_thought_level_succeeds_even_with_stale_cached_thought_level() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);

    let scenario = json!({
        "models": [
            {
                "id": "gemini-4-neon",
                "name": "Gemini 4 Neon",
                "thought_levels": ["low", "medium", "high", "xhigh"],
                "default_thought_level": "high"
            },
            {
                "id": "gemini-pro-orchestrator-neon",
                "name": "Orchestrator (Neon)",
                "thought_levels": []
            },
            {
                "id": "gemini-pro-orchestrator-argon",
                "name": "Orchestrator (Argon)",
                "thought_levels": []
            }
        ],
        "turns": [
            { "action": "success", "reply": "Orchestrator Argon reply ok" },
            { "action": "success", "reply": "Orchestrator Neon reply ok" }
        ]
    });

    for (id, rank) in [("acc-1", 1), ("acc-2", 2)] {
        daemon
            .add_account(
                id,
                rank,
                scenario.clone(),
                true,
                vec![
                    make_entitlement(
                        id,
                        "gemini-4-neon",
                        "Gemini 4 Neon",
                        true,
                        &["low", "medium", "high", "xhigh"],
                    ),
                    // Simulate a stale/polluted DB catalog entry where `gemini-pro-orchestrator-neon`
                    // still carries cached `thought_level` options even though upstream omits them.
                    make_entitlement(
                        id,
                        "gemini-pro-orchestrator-neon",
                        "Orchestrator (Neon)",
                        false,
                        &["low", "medium", "high", "xhigh"],
                    ),
                    // Clean catalog entry with no `thought_level`.
                    make_entitlement(
                        id,
                        "gemini-pro-orchestrator-argon",
                        "Orchestrator (Argon)",
                        false,
                        &[],
                    ),
                ],
            )
            .await;
    }

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    // 1. Switch to `gemini-pro-orchestrator-argon` (thought_level: None in catalog).
    //    `SetConfigOptionResponse` MUST strip `thought_level`, and prompting MUST succeed on acc-1
    //    without sending a stale `thought_level` RPC or creating any cooldowns.
    let (set_argon, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({
                "sessionId": sid,
                "configId": "model",
                "value": "gemini-pro-orchestrator-argon"
            })),
        )
        .await;
    let argon_opts = set_argon.expect("set model argon")["configOptions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !argon_opts.iter().any(|o| {
            o.get("id").and_then(Value::as_str) == Some("thought_level")
                || o.get("category").and_then(Value::as_str) == Some("thought_level")
        }),
        "Orchestrator (Argon) must not advertise thought_level inherited from default model: {argon_opts:?}"
    );

    let (p1, u1) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "test argon" }]
            })),
        )
        .await;
    assert_eq!(
        p1.expect("argon prompt ok")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&u1).contains("Orchestrator Argon reply ok"));

    // 2. Switch to `gemini-pro-orchestrator-neon` (which has STALE cached `thought_level` in DB)
    //    and send `thought_level = "low"` (as T3 Code does when the cached catalog exposes it).
    //    `sync_config_to_session` must inspect upstream's SetConfigOptionResponse after switching
    //    model, see that upstream omits `thought_level`, skip sending `thought_level`, and succeed!
    let (set_neon, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({
                "sessionId": sid,
                "configId": "model",
                "value": "gemini-pro-orchestrator-neon"
            })),
        )
        .await;
    assert!(set_neon.is_ok());
    let (set_tl, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({
                "sessionId": sid,
                "configId": "thought_level",
                "value": "low"
            })),
        )
        .await;
    assert!(set_tl.is_ok());

    let (p2, u2) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({
                "sessionId": sid,
                "prompt": [{ "type": "text", "text": "test neon" }]
            })),
        )
        .await;
    assert_eq!(p2.expect("neon prompt ok")["stopReason"], json!("end_turn"));
    assert!(collect_streamed_text(&u2).contains("Orchestrator Neon reply ok"));

    // Confirm zero spurious cooldowns and zero failovers occurred across both turns.
    let cooldowns = daemon
        .storage
        .list_active_cooldowns(Utc::now())
        .await
        .expect("list cooldowns");
    assert!(
        cooldowns.is_empty(),
        "successful orchestrator turns must not record any cooldowns: {cooldowns:?}"
    );
    let events = daemon
        .storage
        .list_failover_events(10)
        .await
        .expect("list failovers");
    assert!(
        events.is_empty(),
        "successful orchestrator turns must not trigger failover: {events:?}"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn pre_turn_non_model_invalid_params_never_marks_unentitled_404_and_multi_hop_model_rejection_tracks_each_account()
 {
    // Part A: When upstream accepts `model` during pre-turn sync and rejects a non-model config
    // option with `-32602`, proxy MUST return `-32602` directly and MUST NOT record
    // `UnentitledModel404` or fail over.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }],
                    "extra_config_options": [{
                        "id": "custom_flag",
                        "name": "Custom Flag",
                        "type": "select",
                        "currentValue": "off",
                        "options": [
                            { "value": "off", "name": "Off" },
                            { "value": "on", "name": "On" }
                        ]
                    }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        daemon
            .add_account(
                "acc-2",
                2,
                json!({
                    "models": [{ "id": "claude-exclusive", "name": "Claude Exclusive", "thought_levels": [] }]
                }),
                true,
                vec![make_entitlement(
                    "acc-2",
                    "claude-exclusive",
                    "Claude Exclusive",
                    false,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        // Buffer `custom_flag = "on"` (valid on acc-1) and switch to `claude-exclusive` (routed to acc-2).
        let (set_flag, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({
                    "sessionId": sid,
                    "configId": "custom_flag",
                    "value": "on"
                })),
            )
            .await;
        assert!(set_flag.is_ok());

        let (set_model, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({
                    "sessionId": sid,
                    "configId": "model",
                    "value": "claude-exclusive"
                })),
            )
            .await;
        assert!(set_model.is_ok());

        // On `session/prompt`, acc-2 accepts `model = claude-exclusive` and rejects `custom_flag`
        // with `-32602`. Proxy must NOT mark `claude-exclusive` unentitled and must NOT emit `-32000`.
        let (prompt_res, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({
                    "sessionId": sid,
                    "prompt": [{ "type": "text", "text": "hello" }]
                })),
            )
            .await;
        let rpc_err = prompt_res.expect_err("unknown extra config option on acc-2 must fail");
        assert_eq!(rpc_err.code, INVALID_PARAMS);
        assert!(
            rpc_err.message.contains("custom_flag"),
            "error should reference rejected extra option: {}",
            rpc_err.message
        );

        let cooldowns = daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns");
        assert!(
            cooldowns.is_empty(),
            "non-model -32602 must never record UnentitledModel404 cooldown: {cooldowns:?}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // Part B: When multiple accounts genuinely reject a cataloged `model` with `-32602` during
    // pre-turn config sync, EACH rejecting account gets cooled down for that model (no stale
    // `failed_acc`), and pool exhaustion returns `INTERNAL_ERROR` (-32603) instead of `AUTH_REQUIRED`.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        let scenario = json!({
            "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }]
        });
        for (id, rank) in [("acc-1", 1), ("acc-2", 2)] {
            daemon
                .add_account(
                    id,
                    rank,
                    scenario.clone(),
                    true,
                    vec![
                        make_entitlement(id, "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                        // Claim `ghost-model` in catalog even though upstream mock-agy rejects it with -32602.
                        make_entitlement(id, "ghost-model", "Ghost Model", false, &[]),
                    ],
                )
                .await;
        }
        // Include a 3rd authenticated account that does not have `ghost-model` in its catalog,
        // matching real multi-tier pools so exhaustion produces `NoEntitledAccount` (`ghost-model`).
        daemon
            .add_account(
                "acc-3",
                3,
                scenario,
                true,
                vec![make_entitlement(
                    "acc-3",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (set_ghost, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({
                    "sessionId": sid,
                    "configId": "model",
                    "value": "ghost-model"
                })),
            )
            .await;
        assert!(set_ghost.is_ok());

        let (prompt_res, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({
                    "sessionId": sid,
                    "prompt": [{ "type": "text", "text": "try ghost" }]
                })),
            )
            .await;
        let rpc_err = prompt_res.expect_err("unentitled ghost-model on all accounts must fail");
        assert_eq!(
            rpc_err.code, INTERNAL_ERROR,
            "NoEntitledAccount exhaustion must return INTERNAL_ERROR (-32603), never AUTH_REQUIRED (-32000)"
        );
        assert!(
            rpc_err.message.contains("ghost-model"),
            "error message should preserve model context: {}",
            rpc_err.message
        );

        let cooldowns = daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns");
        for acc in ["acc-1", "acc-2"] {
            assert!(
                cooldowns.iter().any(|cd| {
                    cd.account_id == AccountId::from(acc)
                        && cd.scope == CooldownScope::Model("ghost-model".to_owned())
                        && cd.reason == CooldownReason::UnentitledModel404
                }),
                "both acc-1 and acc-2 must receive UnentitledModel404 cooldown; missing {acc} in {cooldowns:?}"
            );
        }

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn pre_turn_model_rejection_records_cooldown_when_max_failovers_zero_or_exhausted() {
    // 1. `max_failovers_per_turn == 0`: acc-1 rejects `ghost-model` with -32602 -> must still
    //    record `UnentitledModel404` on acc-1 and return -32602.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .update_settings_patch(DaemonSettingsPatch {
                max_failovers_per_turn: Some(0),
                ..Default::default()
            })
            .await;

        daemon
            .add_account(
                "acc-1",
                1,
                json!({ "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }] }),
                true,
                vec![
                    make_entitlement("acc-1", "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                    make_entitlement("acc-1", "ghost-model", "Ghost Model", false, &[]),
                ],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (set_ghost, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({ "sessionId": sid, "configId": "model", "value": "ghost-model" })),
            )
            .await;
        assert!(set_ghost.is_ok());

        let (prompt_res, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "hi" }] })),
            )
            .await;
        assert_eq!(
            prompt_res.expect_err("ghost must fail").code,
            INVALID_PARAMS
        );

        let cooldowns = daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns");
        assert!(
            cooldowns.iter().any(|cd| {
                cd.account_id == AccountId::from("acc-1")
                    && cd.scope == CooldownScope::Model("ghost-model".to_owned())
                    && cd.reason == CooldownReason::UnentitledModel404
            }),
            "acc-1 must receive UnentitledModel404 even when max_failovers_per_turn == 0: {cooldowns:?}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // 2. `max_failovers_per_turn == 1` with 2 rejecting accounts: acc-1 fails over to acc-2,
    //    acc-2 rejects -> loop exits at max_hops and MUST record `UnentitledModel404` on acc-2 too!
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);
        daemon
            .update_settings_patch(DaemonSettingsPatch {
                max_failovers_per_turn: Some(1),
                ..Default::default()
            })
            .await;

        let scenario = json!({ "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }] });
        for (id, rank) in [("acc-1", 1), ("acc-2", 2)] {
            daemon
                .add_account(
                    id,
                    rank,
                    scenario.clone(),
                    true,
                    vec![
                        make_entitlement(id, "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                        make_entitlement(id, "ghost-model", "Ghost Model", false, &[]),
                    ],
                )
                .await;
        }

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (set_ghost, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({ "sessionId": sid, "configId": "model", "value": "ghost-model" })),
            )
            .await;
        assert!(set_ghost.is_ok());

        let (prompt_res, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "hi" }] })),
            )
            .await;
        assert_eq!(
            prompt_res.expect_err("ghost must fail").code,
            INVALID_PARAMS
        );

        let cooldowns = daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns");
        for acc in ["acc-1", "acc-2"] {
            assert!(
                cooldowns.iter().any(|cd| {
                    cd.account_id == AccountId::from(acc)
                        && cd.scope == CooldownScope::Model("ghost-model".to_owned())
                        && cd.reason == CooldownReason::UnentitledModel404
                }),
                "exhausting max_failovers_per_turn=1 must record UnentitledModel404 on {acc}: {cooldowns:?}"
            );
        }

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn mid_turn_failover_config_sync_failure_never_poisons_target_account_and_retries_model_rejection()
 {
    // 1. Account A fails mid-turn with `quota_exhausted_refusal`, proxy fails over to Account B,
    //    and Account B fails `sync_config_to_session` with `ConfigSyncError::Other` (`custom_flag`
    //    rejected with -32602). Account B MUST NOT be poisoned with Account A's `QuotaExhausted`!
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-a",
                1,
                json!({
                    "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }],
                    "extra_config_options": [{
                        "id": "custom_flag",
                        "name": "Custom Flag",
                        "type": "select",
                        "currentValue": "off",
                        "options": [
                            { "value": "off", "name": "Off" },
                            { "value": "on", "name": "On" }
                        ]
                    }],
                    "turns": [{ "action": "quota_exhausted_refusal" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-a",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        daemon
            .add_account(
                "acc-b",
                2,
                json!({
                    "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }],
                    "turns": [{ "action": "success", "reply": "should not reach prompt" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-b",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (set_flag, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({ "sessionId": sid, "configId": "custom_flag", "value": "on" })),
            )
            .await;
        assert!(set_flag.is_ok());

        let (prompt_res, _) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "go" }] })),
            )
            .await;
        let err = prompt_res.expect_err("acc-b rejecting custom_flag must surface -32602");
        assert_eq!(err.code, INVALID_PARAMS);
        assert!(err.message.contains("custom_flag"));

        let cooldowns = daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns");
        assert!(
            cooldowns
                .iter()
                .any(|cd| cd.account_id == AccountId::from("acc-a")),
            "acc-a must retain its quota cooldown: {cooldowns:?}"
        );
        assert!(
            !cooldowns
                .iter()
                .any(|cd| cd.account_id == AccountId::from("acc-b")),
            "acc-b must NOT be poisoned with acc-a's quota cooldown on non-model sync failure: {cooldowns:?}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // 2. Account A hits `quota_exhausted_refusal` on `exclusive-pro`, fails over to Account B
    //    which rejects `exclusive-pro` with `ConfigSyncError::ModelRejected` (-32602), and proxy
    //    continues failing over to Account C which succeeds! Account B gets `UnentitledModel404`
    //    (NOT Account A's `QuotaExhausted`).
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-a",
                1,
                json!({
                    "models": [
                        { "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] },
                        { "id": "exclusive-pro", "name": "Exclusive Pro", "thought_levels": [] }
                    ],
                    "turns": [{ "action": "quota_exhausted_refusal" }]
                }),
                true,
                vec![
                    make_entitlement("acc-a", "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                    make_entitlement("acc-a", "exclusive-pro", "Exclusive Pro", false, &[]),
                ],
            )
            .await;

        // acc-b claims `exclusive-pro` in catalog, but upstream mock-agy only serves `gemini-3-pro`.
        daemon
            .add_account(
                "acc-b",
                2,
                json!({
                    "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }]
                }),
                true,
                vec![
                    make_entitlement("acc-b", "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                    make_entitlement("acc-b", "exclusive-pro", "Exclusive Pro", false, &[]),
                ],
            )
            .await;

        daemon
            .add_account(
                "acc-c",
                3,
                json!({
                    "models": [
                        { "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] },
                        { "id": "exclusive-pro", "name": "Exclusive Pro", "thought_levels": [] }
                    ],
                    "turns": [{ "action": "success", "reply": "Recovered on Account C!" }]
                }),
                true,
                vec![
                    make_entitlement("acc-c", "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                    make_entitlement("acc-c", "exclusive-pro", "Exclusive Pro", false, &[]),
                ],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (set_model, _) = client
            .call(
                methods::SESSION_SET_CONFIG_OPTION,
                Some(json!({ "sessionId": sid, "configId": "model", "value": "exclusive-pro" })),
            )
            .await;
        assert!(set_model.is_ok());

        let (prompt_res, updates) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "go" }] })),
            )
            .await;
        assert_eq!(
            prompt_res.expect("account C recovery ok")["stopReason"],
            json!("end_turn")
        );
        assert!(collect_streamed_text(&updates).contains("Recovered on Account C!"));

        let cooldowns = daemon
            .storage
            .list_active_cooldowns(Utc::now())
            .await
            .expect("list cooldowns");
        assert!(
            cooldowns.iter().any(|cd| {
                cd.account_id == AccountId::from("acc-b")
                    && cd.scope == CooldownScope::Model("exclusive-pro".to_owned())
                    && cd.reason == CooldownReason::UnentitledModel404
            }),
            "acc-b must receive UnentitledModel404 on exclusive-pro: {cooldowns:?}"
        );
        assert!(
            !cooldowns.iter().any(|cd| {
                cd.account_id == AccountId::from("acc-b")
                    && cd.reason == CooldownReason::QuotaExhausted
            }),
            "acc-b must NOT inherit acc-a's QuotaExhausted cooldown: {cooldowns:?}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn gen2_terminal_errors_emit_internal_error_for_non_auth_and_auth_required_for_unauthenticated()
 {
    // Helper that waits for a Gen 2 `state_update` (`state == "idle"`) and returns its `error` field.
    async fn await_gen2_idle_error(
        client: &mut common::TestAcpClient,
        initial: Vec<JsonRpcMessage>,
    ) -> Value {
        let mut msgs = initial;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                for msg in &msgs {
                    if let JsonRpcMessage::Notification(n) = msg
                        && let Some(p) = &n.params
                        && p.pointer("/update/sessionUpdate").and_then(Value::as_str)
                            == Some("state_update")
                        && p.pointer("/update/state").and_then(Value::as_str) == Some("idle")
                    {
                        return p.pointer("/update/error").cloned().unwrap_or(Value::Null);
                    }
                }
                msgs.push(client.read_next_message().await);
            }
        })
        .await
        .expect("timed out waiting for Gen 2 idle state_update")
    }

    // 1. AllAccountsCooledDown on Gen 2 failover exhaustion -> `INTERNAL_ERROR` (-32603), NEVER -32000.
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "generation": "gen2",
                    "turns": [{ "action": "quota_exhausted_refusal" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({
                    "protocolVersion": 2,
                    "info": { "name": "T3Code", "version": "1.0.0" },
                    "capabilities": {}
                })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (ack, side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "go" }] })),
            )
            .await;
        assert_eq!(ack.unwrap(), json!({}));

        let err = await_gen2_idle_error(&mut client, side).await;
        assert_eq!(
            err.get("code").and_then(Value::as_i64),
            Some(i64::from(agy_proxy_acp_protocol::QUOTA_EXCEEDED)),
            "Gen 2 AllAccountsCooledDown must emit QUOTA_EXCEEDED (-32003), got: {err}"
        );
        assert!(
            err.get("data")
                .and_then(|d| d.get("resetsAt"))
                .and_then(Value::as_str)
                .is_some(),
            "Gen 2 AllAccountsCooledDown must include data.resetsAt, got: {err}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }

    // 2. AllAccountsUnauthenticated on Gen 2 async failover exhaustion (e.g. validation_required
    //    after immediate `{}` prompt ack) -> `state_update(idle)` emits `AUTH_REQUIRED` (-32000).
    {
        let daemon = TestDaemon::start(false).await;
        let ws = workspace_dir(&daemon);

        daemon
            .add_account(
                "acc-1",
                1,
                json!({
                    "generation": "gen2",
                    "turns": [{ "action": "validation_required" }]
                }),
                true,
                vec![make_entitlement(
                    "acc-1",
                    "gemini-3-pro",
                    "Gemini 3 Pro",
                    true,
                    &[],
                )],
            )
            .await;

        let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
        let _ = client
            .call(
                methods::INITIALIZE,
                Some(json!({
                    "protocolVersion": 2,
                    "info": { "name": "T3Code", "version": "1.0.0" },
                    "capabilities": {}
                })),
            )
            .await;
        let (new_res, _) = client
            .call(
                methods::SESSION_NEW,
                Some(json!({ "cwd": ws, "mcpServers": [] })),
            )
            .await;
        let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

        let (ack, side) = client
            .call(
                methods::SESSION_PROMPT,
                Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "go" }] })),
            )
            .await;
        assert_eq!(ack.unwrap(), json!({}));

        let err = await_gen2_idle_error(&mut client, side).await;
        assert_eq!(
            err.get("code").and_then(Value::as_i64),
            Some(i64::from(AUTH_REQUIRED)),
            "Gen 2 AllAccountsUnauthenticated must emit AUTH_REQUIRED (-32000), got: {err}"
        );
        assert_eq!(
            err.pointer("/data/reason").and_then(Value::as_str),
            Some("AUTH_REQUIRED"),
            "Gen 2 AUTH_REQUIRED error must preserve structured data.reason, got: {err}"
        );

        client.close_and_wait().await;
        daemon.shutdown().await;
    }
}

#[tokio::test]
async fn silent_model_switch_mismatch_fails_over_instead_of_prompting_wrong_model() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    let trace_acc1 = daemon.data_dir.join("trace-silent-acc1.ndjson");

    // acc-1 returns `Ok` on `session/set_config_option("model", "exclusive-pro")` while silently
    // remaining on `gemini-3-pro` (`ignore_model_switch: true`). Proxy must detect the mismatch,
    // NEVER send `session/prompt` to acc-1, cool down `exclusive-pro` on acc-1, and fail over to acc-2!
    daemon
        .add_account(
            "acc-1",
            1,
            json!({
                "trace_file": trace_acc1,
                "ignore_model_switch": true,
                "models": [
                    { "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": ["high"] },
                    { "id": "exclusive-pro", "name": "Exclusive Pro", "thought_levels": [] }
                ],
                "turns": [{ "action": "success", "reply": "WRONG MODEL REPLY FROM ACC-1" }]
            }),
            true,
            vec![
                make_entitlement("acc-1", "gemini-3-pro", "Gemini 3 Pro", true, &["high"]),
                make_entitlement("acc-1", "exclusive-pro", "Exclusive Pro", false, &[]),
            ],
        )
        .await;

    daemon
        .add_account(
            "acc-2",
            2,
            json!({
                "models": [
                    { "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": ["high"] },
                    { "id": "exclusive-pro", "name": "Exclusive Pro", "thought_levels": [] }
                ],
                "turns": [{ "action": "success", "reply": "Correct Exclusive Pro reply from acc-2!" }]
            }),
            true,
            vec![
                make_entitlement("acc-2", "gemini-3-pro", "Gemini 3 Pro", true, &["high"]),
                make_entitlement("acc-2", "exclusive-pro", "Exclusive Pro", false, &[]),
            ],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (set_res, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({ "sessionId": sid, "configId": "model", "value": "exclusive-pro" })),
        )
        .await;
    assert!(set_res.is_ok());

    let (prompt_res, updates) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "hello" }] })),
        )
        .await;
    assert_eq!(
        prompt_res.expect("failover to acc-2 ok")["stopReason"],
        json!("end_turn")
    );
    assert!(collect_streamed_text(&updates).contains("Correct Exclusive Pro reply from acc-2!"));
    assert!(
        !count_trace_events(&trace_acc1)
            .iter()
            .any(|ev| ev.get("method").and_then(Value::as_str) == Some("session/prompt")),
        "proxy must never dispatch session/prompt to an account that silently remained on the wrong model"
    );

    let cooldowns = daemon
        .storage
        .list_active_cooldowns(Utc::now())
        .await
        .expect("list cooldowns");
    assert!(
        cooldowns.iter().any(|cd| {
            cd.account_id == AccountId::from("acc-1")
                && cd.scope == CooldownScope::Model("exclusive-pro".to_owned())
                && cd.reason == CooldownReason::UnentitledModel404
        }),
        "acc-1 must receive UnentitledModel404 cooldown after silent model mismatch: {cooldowns:?}"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn mid_turn_failover_model_rejection_at_max_failovers_records_unentitled_404() {
    let daemon = TestDaemon::start(false).await;
    let ws = workspace_dir(&daemon);
    daemon
        .update_settings_patch(DaemonSettingsPatch {
            max_failovers_per_turn: Some(1),
            ..Default::default()
        })
        .await;

    daemon
        .add_account(
            "acc-a",
            1,
            json!({
                "models": [
                    { "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] },
                    { "id": "exclusive-pro", "name": "Exclusive Pro", "thought_levels": [] }
                ],
                "turns": [{ "action": "quota_exhausted_refusal" }]
            }),
            true,
            vec![
                make_entitlement("acc-a", "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                make_entitlement("acc-a", "exclusive-pro", "Exclusive Pro", false, &[]),
            ],
        )
        .await;

    daemon
        .add_account(
            "acc-b",
            2,
            json!({
                "models": [{ "id": "gemini-3-pro", "name": "Gemini 3 Pro", "thought_levels": [] }]
            }),
            true,
            vec![
                make_entitlement("acc-b", "gemini-3-pro", "Gemini 3 Pro", true, &[]),
                make_entitlement("acc-b", "exclusive-pro", "Exclusive Pro", false, &[]),
            ],
        )
        .await;

    let mut client = daemon.spawn_acp_client(AcpProxyLaunchArgs::default()).await;
    let _ = client
        .call(
            methods::INITIALIZE,
            Some(json!({ "protocolVersion": 1, "clientCapabilities": {} })),
        )
        .await;
    let (new_res, _) = client
        .call(
            methods::SESSION_NEW,
            Some(json!({ "cwd": ws, "mcpServers": [] })),
        )
        .await;
    let sid = new_res.unwrap()["sessionId"].as_str().unwrap().to_owned();

    let (set_res, _) = client
        .call(
            methods::SESSION_SET_CONFIG_OPTION,
            Some(json!({ "sessionId": sid, "configId": "model", "value": "exclusive-pro" })),
        )
        .await;
    assert!(set_res.is_ok());

    let (prompt_res, _) = client
        .call(
            methods::SESSION_PROMPT,
            Some(json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "go" }] })),
        )
        .await;
    assert_eq!(
        prompt_res
            .expect_err("max_failovers=1 exhaustion on acc-b model rejection must fail")
            .code,
        INVALID_PARAMS
    );

    let cooldowns = daemon
        .storage
        .list_active_cooldowns(Utc::now())
        .await
        .expect("list cooldowns");
    assert!(
        cooldowns.iter().any(|cd| {
            cd.account_id == AccountId::from("acc-b")
                && cd.scope == CooldownScope::Model("exclusive-pro".to_owned())
                && cd.reason == CooldownReason::UnentitledModel404
        }),
        "acc-b must receive UnentitledModel404 even when mid-turn max_failovers is exhausted: {cooldowns:?}"
    );
    assert!(
        !cooldowns.iter().any(|cd| {
            cd.account_id == AccountId::from("acc-b") && cd.reason == CooldownReason::QuotaExhausted
        }),
        "acc-b must NOT inherit acc-a's QuotaExhausted cooldown: {cooldowns:?}"
    );

    client.close_and_wait().await;
    daemon.shutdown().await;
}
