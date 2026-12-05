use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, SystemTime};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use tempfile::TempDir;
use uuid::Uuid;

fn mock_agy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mock-agy")
}

struct AcpClientHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl AcpClientHarness {
    fn spawn(
        gemini_dir: &Path,
        scenario_json: Option<&Value>,
        extra_envs: &[(&str, &str)],
    ) -> Self {
        let mut cmd = Command::new(mock_agy_bin());
        cmd.arg("acp")
            .arg("--gemini-dir")
            .arg(gemini_dir)
            .arg("--app-data-dir")
            .arg("antigravity-acp")
            .env_remove("MOCK_AGY_SCENARIO")
            .env_remove("MOCK_AGY_VERSION")
            .env_remove("MOCK_AGY_TRACE_FILE")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(scenario) = scenario_json {
            cmd.env("MOCK_AGY_SCENARIO", scenario.to_string());
        }
        for &(k, v) in extra_envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn mock-agy acp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        }
    }

    fn send_json(&mut self, val: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        let line = serde_json::to_string(val).expect("serialize");
        writeln!(stdin, "{line}").expect("write stdin");
        stdin.flush().expect("flush stdin");
    }

    fn send_request(&mut self, method: &str, params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        id
    }

    fn send_notification(&mut self, method: &str, params: Value) {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }));
    }

    fn read_frame(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read stdout line");
        if n == 0 {
            return None;
        }
        Some(serde_json::from_str(line.trim()).expect("valid JSON-RPC frame"))
    }

    fn call_and_collect(&mut self, method: &str, params: Value) -> (Value, Vec<Value>) {
        let req_id = self.send_request(method, params);
        let mut frames = Vec::new();
        loop {
            let Some(frame) = self.read_frame() else {
                let mut stderr_buf = String::new();
                if let Some(mut stderr) = self.child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut stderr, &mut stderr_buf);
                }
                let status = self.child.wait();
                panic!(
                    "unexpected EOF waiting for RPC '{method}' response (status={status:?}, stderr={stderr_buf:?})"
                );
            };
            if frame.get("method").is_none() && frame.get("id") == Some(&json!(req_id)) {
                return (frame, frames);
            }
            frames.push(frame);
        }
    }

    fn close_and_wait(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        self.child.wait().expect("wait mock-agy exit")
    }
}

fn write_token(gemini_dir: &Path) {
    let profile = gemini_dir.join("antigravity-acp");
    fs::create_dir_all(&profile).expect("mkdir profile");
    fs::write(
        profile.join("antigravity-oauth-token"),
        "mock-oauth-token\n",
    )
    .expect("write token");
}

fn read_db_steps(db_path: &Path) -> Vec<(i64, i64, Option<i64>, String)> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open session db read-only");
    let mut stmt = conn
        .prepare(
            "SELECT idx, step_type, status, CAST(step_payload AS BLOB) FROM steps ORDER BY idx ASC",
        )
        .expect("prepare");
    stmt.query_map([], |row| {
        let idx: i64 = row.get(0)?;
        let stype: i64 = row.get(1)?;
        let status: Option<i64> = row.get(2)?;
        let payload: Vec<u8> = row.get(3)?;
        Ok((
            idx,
            stype,
            status,
            String::from_utf8_lossy(&payload).into_owned(),
        ))
    })
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

#[test]
fn version_default_and_overrides() {
    let default_out = Command::new(mock_agy_bin())
        .arg("--version")
        .env_remove("MOCK_AGY_VERSION")
        .env_remove("MOCK_AGY_SCENARIO")
        .output()
        .expect("run --version");
    assert!(default_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&default_out.stdout).trim(),
        "1.5.22"
    );

    let env_out = Command::new(mock_agy_bin())
        .arg("--version")
        .env("MOCK_AGY_VERSION", "1.5.16")
        .env_remove("MOCK_AGY_SCENARIO")
        .output()
        .expect("run --version env override");
    assert!(env_out.status.success());
    assert_eq!(String::from_utf8_lossy(&env_out.stdout).trim(), "1.5.16");

    let scenario_out = Command::new(mock_agy_bin())
        .arg("--version")
        .env_remove("MOCK_AGY_VERSION")
        .env("MOCK_AGY_SCENARIO", r#"{"version":"1.6.0"}"#)
        .output()
        .expect("run --version scenario override");
    assert!(scenario_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&scenario_out.stdout).trim(),
        "1.6.0"
    );
}

#[test]
fn usage_json_handles_missing_token_legacy_version_and_epoch_zero() {
    let dir = TempDir::new().expect("tempdir");
    let home = dir.path().join("usage-home");
    fs::create_dir_all(&home).expect("mkdir home");

    // 1. Missing token fails with exit 1 + exact sign-in prompt.
    let missing = Command::new(mock_agy_bin())
        .args(["usage", "--json"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env_remove("MOCK_AGY_VERSION")
        .env_remove("MOCK_AGY_SCENARIO")
        .output()
        .expect("run usage missing token");
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing.stderr)
            .contains("Error: Please sign in to view account usage.")
    );

    // 2. Version < 1.5.22 exits 2 with exact legacy fallback message.
    let legacy = Command::new(mock_agy_bin())
        .args(["usage", "--json"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("MOCK_AGY_VERSION", "1.5.16")
        .env_remove("MOCK_AGY_SCENARIO")
        .output()
        .expect("run usage < 1.5.22");
    assert_eq!(legacy.status.code(), Some(2));
    let legacy_stderr = String::from_utf8_lossy(&legacy.stderr);
    assert_eq!(
        legacy_stderr,
        "Error: unexpected argument \"usage\".\n\
         Prompts are read only from -p/--print, -i/--prompt-interactive, or stdin, so this argument would have been ignored.\n"
    );

    // 3. Token present emits valid UsageCliOutput JSON with epoch-0 untouched bucket.
    let token_dir = home.join(".gemini").join("antigravity-cli");
    fs::create_dir_all(&token_dir).expect("mkdir token dir");
    fs::write(token_dir.join("antigravity-oauth-token"), "mock-token").expect("write token");

    let valid = Command::new(mock_agy_bin())
        .args(["usage", "--json"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env_remove("MOCK_AGY_VERSION")
        .env_remove("MOCK_AGY_SCENARIO")
        .output()
        .expect("run usage valid");
    assert!(valid.status.success());
    let parsed: Value = serde_json::from_slice(&valid.stdout).expect("valid usage JSON");
    assert_eq!(parsed["status"], "SUCCESS");
    assert_eq!(parsed["command"]["name"], "usage");
    let groups = parsed["command"]["data"]["groups"]
        .as_array()
        .expect("groups array");
    assert_eq!(groups[0]["name"], "Gemini Models");
    assert_eq!(groups[0]["buckets"][0]["id"], "gemini-weekly");
    assert_eq!(groups[0]["buckets"][1]["id"], "gemini-5h");
    assert_eq!(groups[1]["name"], "Claude and GPT models");
    assert_eq!(groups[1]["buckets"][0]["id"], "3p-5h");
    assert_eq!(
        groups[1]["buckets"][0]["reset_time"],
        "1970-01-01T00:00:00Z"
    );
}

#[test]
fn acp_login_prints_indented_url_and_writes_token_and_settings() {
    let dir = TempDir::new().expect("tempdir");
    let gemini_dir = dir.path().join("acct-login");

    let mut child = Command::new(mock_agy_bin())
        .args(["acp", "--login", "--gemini-dir"])
        .arg(&gemini_dir)
        .args(["--app-data-dir", "antigravity-acp"])
        .env_remove("MOCK_AGY_SCENARIO")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn acp --login");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    let mut line1 = String::new();
    let mut line2 = String::new();
    stdout.read_line(&mut line1).expect("read prompt line");
    stdout.read_line(&mut line2).expect("read url line");
    assert_eq!(
        line1,
        "Open the following link to authenticate the ACP server:\n"
    );
    assert!(
        line2.starts_with("  https://accounts.google.com/o/oauth2/auth?"),
        "expected 2-space indented OAuth URL, got: {line2:?}"
    );
    assert!(line2.contains("redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback"));

    writeln!(stdin, "4/0AmockAuthCode123").expect("write code");
    stdin.flush().expect("flush");
    drop(stdin);

    let status = child.wait().expect("wait login");
    assert!(status.success());

    let profile = gemini_dir.join("antigravity-acp");
    assert!(profile.join("antigravity-oauth-token").is_file());
    let settings = fs::read_to_string(profile.join("settings.json")).expect("read settings.json");
    assert!(settings.contains("oauth-personal"));
}

#[test]
fn gen1_roundtrip_model_switching_db_steps_and_resume_across_instances() {
    let dir = TempDir::new().expect("tempdir");
    let gemini_dir = dir.path().join("acct-gen1");
    let trace_path = dir.path().join("trace.jsonl");
    write_token(&gemini_dir);

    let scenario = json!({
        "generation": "gen1",
        "trace_file": trace_path,
        "mcp_servers_to_touch": ["t3-code"],
        "turns": [
            { "action": "success", "reply": "First turn reply" },
            { "action": "success", "reply": "Resumed turn reply" }
        ]
    });

    let mut client1 = AcpClientHarness::spawn(&gemini_dir, Some(&scenario), &[]);

    // 1. Initialize (terminal auth capability adds 5th method; NO "info" key).
    let (init_resp, _) = client1.call_and_collect(
        "initialize",
        json!({
            "protocolVersion": 2,
            "clientCapabilities": { "auth": { "terminal": true } },
            "clientInfo": { "name": "smoke-test", "version": "0.1.0" }
        }),
    );
    let init_res = &init_resp["result"];
    assert_eq!(init_res["protocolVersion"], 1);
    assert!(init_res.get("info").is_none());
    assert_eq!(init_res["agentInfo"]["version"], "1.5.22");
    assert_eq!(
        init_res["authMethods"]
            .as_array()
            .expect("authMethods")
            .len(),
        5
    );

    // 2. session/new -> UUID v4 sessionId + mcp/<server> touched.
    let (new_resp, _) = client1.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    assert_eq!(
        Uuid::parse_str(&session_id)
            .expect("uuid")
            .get_version_num(),
        4
    );
    assert!(
        gemini_dir
            .join("antigravity-acp")
            .join("mcp")
            .join("t3-code")
            .is_dir()
    );

    // 3. session/set_config_option switches models & updates/omits thought_level + emits config_option_update.
    let (set_claude, frames_claude) = client1.call_and_collect(
        "session/set_config_option",
        json!({ "sessionId": session_id, "configId": "model", "value": "claude-opus-4-6" }),
    );
    let claude_opts = set_claude["result"]["configOptions"]
        .as_array()
        .expect("configOptions");
    assert!(
        claude_opts
            .iter()
            .any(|o| o["id"] == "thought_level" && o["options"].as_array().unwrap().len() == 4)
    );
    assert!(frames_claude.iter().any(|f| {
        f["method"] == "session/update"
            && f["params"]["update"]["sessionUpdate"] == "config_option_update"
    }));

    let (set_gpt, _) = client1.call_and_collect(
        "session/set_config_option",
        json!({ "sessionId": session_id, "configId": "model", "value": "gpt-5.4" }),
    );
    assert!(
        !set_gpt["result"]["configOptions"]
            .as_array()
            .expect("configOptions")
            .iter()
            .any(|o| o["id"] == "thought_level")
    );

    // 4. session/prompt writes step_type=15, status=3 + trajectory_metadata_blob.
    let (prompt_resp, prompt_updates) = client1.call_and_collect(
        "session/prompt",
        json!({
            "sessionId": session_id,
            "prompt": [{ "type": "text", "text": "Hello Turn 1" }]
        }),
    );
    assert_eq!(prompt_resp["result"]["stopReason"], "end_turn");
    assert!(
        prompt_updates
            .iter()
            .any(|u| { u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk" })
    );
    assert!(prompt_updates.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
            && u["params"]["update"]["content"]["text"] == "First turn reply"
    }));

    let db_path = gemini_dir
        .join("antigravity-acp")
        .join("conversations")
        .join(format!("{session_id}.db"));
    let steps = read_db_steps(&db_path);
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].1, 14);
    assert_eq!(steps[1].1, 15);
    assert_eq!(steps[1].2, Some(3));
    assert_eq!(steps[1].3, "First turn reply");

    // Verify trajectory_metadata_blob exists and typeof(step_payload) is 'blob'.
    {
        let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open db");
        let meta_count: i64 = conn
            .query_row("SELECT count(*) FROM trajectory_metadata_blob", [], |r| {
                r.get(0)
            })
            .expect("meta count");
        assert_eq!(meta_count, 1);
        let payload_type: String = conn
            .query_row("SELECT typeof(step_payload) FROM steps LIMIT 1", [], |r| {
                r.get(0)
            })
            .expect("typeof");
        assert_eq!(payload_type, "blob");
    }

    assert!(client1.close_and_wait().success());

    // 5. Second instance resumes the exact same session and appends Turn 2.
    let scenario_inst2 = json!({
        "generation": "gen1",
        "trace_file": trace_path,
        "turns": [{ "action": "success", "reply": "Resumed turn reply" }]
    });
    let mut client2 = AcpClientHarness::spawn(&gemini_dir, Some(&scenario_inst2), &[]);
    let (_, _) = client2.call_and_collect(
        "initialize",
        json!({ "protocolVersion": 2, "clientCapabilities": {} }),
    );
    let (resume_resp, resume_updates) = client2.call_and_collect(
        "session/resume",
        json!({
            "sessionId": session_id,
            "cwd": dir.path().to_string_lossy(),
            "mcpServers": []
        }),
    );
    assert!(resume_resp.get("result").is_some());
    assert!(
        resume_updates.is_empty(),
        "session/resume must not emit replay frames"
    );

    let (prompt2_resp, _) = client2.call_and_collect(
        "session/prompt",
        json!({
            "sessionId": session_id,
            "prompt": [{ "type": "text", "text": "Hello Turn 2" }]
        }),
    );
    assert_eq!(prompt2_resp["result"]["stopReason"], "end_turn");
    assert!(client2.close_and_wait().success());

    let steps_after = read_db_steps(&db_path);
    assert_eq!(steps_after.len(), 4);
    assert_eq!(steps_after[3].1, 15);
    assert_eq!(steps_after[3].3, "Resumed turn reply");

    // 6. Third instance runs session/load (verifies replay _meta.isReplay == true) and session/delete.
    let mut client3 = AcpClientHarness::spawn(&gemini_dir, Some(&scenario_inst2), &[]);
    let (_, _) = client3.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (_, load_updates) = client3.call_and_collect(
        "session/load",
        json!({ "sessionId": session_id, "cwd": dir.path().to_string_lossy() }),
    );
    assert_eq!(load_updates.len(), 4);
    assert!(
        load_updates
            .iter()
            .all(|u| u["params"]["_meta"]["isReplay"] == true)
    );

    let (del_resp, _) =
        client3.call_and_collect("session/delete", json!({ "sessionId": session_id }));
    assert!(del_resp.get("result").is_some());
    assert!(!db_path.exists());
    assert!(client3.close_and_wait().success());

    // 7. Trace file captured spawns and RPC calls without any token secret.
    let trace_text = fs::read_to_string(&trace_path).expect("read trace");
    assert!(trace_text.contains(r#""event":"spawn""#));
    assert!(trace_text.contains(r#""method":"session/resume""#));
    assert!(!trace_text.contains("mock-oauth-token"));
}

#[test]
fn gen2_roundtrip_async_state_update_and_config_id() {
    let dir = TempDir::new().expect("tempdir");
    let gemini_dir = dir.path().join("acct-gen2");
    write_token(&gemini_dir);

    let scenario = json!({
        "generation": "gen2",
        "turns": [{ "action": "success", "reply": "Gen2 async answer" }]
    });

    let mut client = AcpClientHarness::spawn(&gemini_dir, Some(&scenario), &[]);
    let (init_resp, _) = client.call_and_collect(
        "initialize",
        json!({
            "protocolVersion": 2,
            "info": { "name": "smoke-gen2", "version": "0.1.0" },
            "capabilities": { "auth": { "terminal": {} } }
        }),
    );
    let init_res = &init_resp["result"];
    assert!(init_res.get("info").is_some(), "Gen2 must return 'info'");
    assert!(init_res.get("agentInfo").is_none());
    assert_eq!(init_res["authMethods"][0]["methodId"], "oauth-personal");

    let (new_resp, _) = client.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    assert_eq!(new_resp["result"]["configOptions"][0]["configId"], "model");

    let (set_resp, _) = client.call_and_collect(
        "session/set_config_option",
        json!({
            "sessionId": session_id,
            "configId": "model",
            "type": "id",
            "value": "claude-opus-4-6"
        }),
    );
    assert_eq!(
        set_resp["result"]["configOptions"][0]["currentValue"],
        "claude-opus-4-6"
    );

    // Gen 2 session/prompt returns {} immediately, then streams updates and state_update(idle).
    let (prompt_ack, _) = client.call_and_collect(
        "session/prompt",
        json!({
            "sessionId": session_id,
            "prompt": [{ "type": "text", "text": "Gen2 prompt" }]
        }),
    );
    assert_eq!(prompt_ack["result"], json!({}));

    let mut saw_agent_message = false;
    let mut saw_idle = false;
    for _ in 0..10 {
        let frame = client.read_frame().expect("gen2 notification");
        let update = &frame["params"]["update"];
        if update["sessionUpdate"] == "agent_message" {
            assert_eq!(update["content"][0]["text"], "Gen2 async answer");
            saw_agent_message = true;
        }
        if update["sessionUpdate"] == "state_update" && update["state"] == "idle" {
            assert_eq!(update["stopReason"], "end_turn");
            saw_idle = true;
            break;
        }
    }
    assert!(saw_agent_message && saw_idle);
    assert!(client.close_and_wait().success());
}

#[test]
fn fault_modes_write_expected_step_type_17_and_stop_reasons() {
    let dir = TempDir::new().expect("tempdir");
    let gemini_dir = dir.path().join("acct-faults");
    write_token(&gemini_dir);

    let scenario = json!({
        "generation": "gen1",
        "turns": [
            { "action": "quota_exhausted_refusal" },
            { "action": "rate_limited_429_end_turn", "reset_delay": "120s" },
            { "action": "rate_limited_429_end_turn", "resets_in": "200µs" },
            { "action": "validation_required" },
            { "action": "unentitled_404_before_model" },
            { "action": "transient_404_after_model" },
            { "action": "invalid_thinking_signature" }
        ]
    });

    let mut client = AcpClientHarness::spawn(&gemini_dir, Some(&scenario), &[]);
    let (_, _) = client.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (new_resp, _) = client.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let sid = new_resp["result"]["sessionId"].as_str().unwrap().to_owned();
    let db_path = gemini_dir
        .join("antigravity-acp")
        .join("conversations")
        .join(format!("{sid}.db"));

    // 0: QUOTA_EXHAUSTED refusal
    let (r0, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t0" }] }),
    );
    assert_eq!(r0["result"]["stopReason"], "refusal");
    let steps = read_db_steps(&db_path);
    assert_eq!(steps.last().unwrap().1, 17);
    assert!(steps.last().unwrap().3.contains("QUOTA_EXHAUSTED"));

    // 1: 429 end_turn with quotaResetDelay
    let (r1, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t1" }] }),
    );
    assert_eq!(r1["result"]["stopReason"], "end_turn");
    let steps = read_db_steps(&db_path);
    assert_eq!(steps.last().unwrap().1, 17);
    assert!(
        steps
            .last()
            .unwrap()
            .3
            .contains("RESOURCE_EXHAUSTED (code 429)")
    );
    assert!(steps.last().unwrap().3.contains("120s"));

    // 2: 429 end_turn with Resets in 200µs
    let (r2, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t2" }] }),
    );
    assert_eq!(r2["result"]["stopReason"], "end_turn");
    let steps = read_db_steps(&db_path);
    assert!(steps.last().unwrap().3.contains("Resets in 200µs"));

    // 3: VALIDATION_REQUIRED 403 balanced JSON
    let (r3, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t3" }] }),
    );
    assert_eq!(r3["result"]["stopReason"], "end_turn");
    let steps = read_db_steps(&db_path);
    assert!(steps.last().unwrap().3.contains("VALIDATION_REQUIRED"));
    assert!(
        steps
            .last()
            .unwrap()
            .3
            .contains("https://accounts.google.com/v3/signin/continue?dsh=mock")
    );

    // 4: 404 before model (NO step_type=15 in turn)
    let before_count = read_db_steps(&db_path).len();
    let (r4, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t4" }] }),
    );
    assert_eq!(r4["result"]["stopReason"], "end_turn");
    let steps = read_db_steps(&db_path);
    let turn4_steps = &steps[before_count..];
    assert!(!turn4_steps.iter().any(|s| s.1 == 15));
    assert_eq!(turn4_steps.last().unwrap().1, 17);
    assert!(
        turn4_steps
            .last()
            .unwrap()
            .3
            .contains("Error 404, Message: model not found, Status: NOT_FOUND")
    );

    // 5: 404 after model (HAS step_type=15 status=3 THEN step_type=17)
    let before_count = read_db_steps(&db_path).len();
    let (r5, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t5" }] }),
    );
    assert_eq!(r5["result"]["stopReason"], "end_turn");
    let steps = read_db_steps(&db_path);
    let turn5_steps = &steps[before_count..];
    assert!(turn5_steps.iter().any(|s| s.1 == 15 && s.2 == Some(3)));
    assert_eq!(turn5_steps.last().unwrap().1, 17);
    assert!(
        turn5_steps
            .last()
            .unwrap()
            .3
            .contains("Error 404, Message: temporary edge error, Status: NOT_FOUND")
    );

    // 6: INVALID_THINKING_SIGNATURE
    let (r6, _) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "t6" }] }),
    );
    assert_eq!(r6["result"]["stopReason"], "end_turn");
    let steps = read_db_steps(&db_path);
    assert_eq!(steps.last().unwrap().1, 17);
    assert!(
        steps
            .last()
            .unwrap()
            .3
            .contains("messages.0.content.1.thinking.signature: Field required")
    );

    assert!(client.close_and_wait().success());
}

#[test]
fn concurrent_writer_exclusivity_and_crash_and_interactive_flows() {
    let dir = TempDir::new().expect("tempdir");
    let gemini_dir = dir.path().join("acct-excl");
    write_token(&gemini_dir);

    // 1. Exclusive SQLite lock causes concurrent writer on second instance to fail loudly.
    let excl_scenario = json!({ "exclusive_db_lock": true });
    let mut c1 = AcpClientHarness::spawn(&gemini_dir, Some(&excl_scenario), &[]);
    let (_, _) = c1.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (new_resp, _) = c1.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let sid = new_resp["result"]["sessionId"].as_str().unwrap().to_owned();

    let mut c2 = AcpClientHarness::spawn(&gemini_dir, Some(&excl_scenario), &[]);
    let (_, _) = c2.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (res_err, _) = c2.call_and_collect(
        "session/resume",
        json!({ "sessionId": sid, "cwd": dir.path().to_string_lossy() }),
    );
    assert_eq!(res_err["error"]["code"], -32000);
    assert!(c2.close_and_wait().success());
    assert!(c1.close_and_wait().success());

    // 2. Crash mid-turn exits non-zero immediately without PromptResponse.
    let crash_scenario = json!({
        "turns": [{ "action": "crash_mid_turn", "exit_code": 7, "stream_chunk": "partial before crash" }]
    });
    let mut crash_client = AcpClientHarness::spawn(&gemini_dir, Some(&crash_scenario), &[]);
    let (_, _) = crash_client.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (new_resp, _) = crash_client.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let crash_sid = new_resp["result"]["sessionId"].as_str().unwrap().to_owned();
    let _ = crash_client.send_request(
        "session/prompt",
        json!({ "sessionId": crash_sid, "prompt": [{ "type": "text", "text": "go" }] }),
    );
    let chunk = crash_client.read_frame().expect("partial chunk");
    assert_eq!(
        chunk["params"]["update"]["content"]["text"],
        "partial before crash"
    );
    assert!(
        crash_client.read_frame().is_none(),
        "expected immediate EOF on crash"
    );
    let status = crash_client.close_and_wait();
    assert_eq!(status.code(), Some(7));

    // 3. Interactive permission (interaction_*) + ask_question + plan + prompt steering.
    let interactive_scenario = json!({
        "turns": [
            {
                "action": "success",
                "plan": [{ "title": "Inspect workspace", "status": "done" }],
                "permission": { "interaction": true },
                "elicitation": { "method": "elicitation/create", "question_id": "q1" }
            },
            {
                "action": "success",
                "wait_for_steer_ms": 2000,
                "reply": "Primary done"
            }
        ]
    });
    let mut iclient = AcpClientHarness::spawn(&gemini_dir, Some(&interactive_scenario), &[]);
    let (_, _) = iclient.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (new_resp, _) = iclient.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let isid = new_resp["result"]["sessionId"].as_str().unwrap().to_owned();

    let p1_id = iclient.send_request(
        "session/prompt",
        json!({ "sessionId": isid, "prompt": [{ "type": "text", "text": "interactive" }] }),
    );
    let mut saw_plan = false;
    let mut saw_perm = false;
    let mut saw_elicit = false;
    loop {
        let frame = iclient.read_frame().expect("frame");
        if frame.get("method").and_then(Value::as_str) == Some("session/request_permission") {
            assert!(
                frame["params"]["toolCall"]["toolCallId"]
                    .as_str()
                    .unwrap()
                    .starts_with("interaction_")
            );
            saw_perm = true;
            iclient.send_json(&json!({
                "jsonrpc": "2.0",
                "id": frame["id"],
                "result": { "outcome": { "outcome": "selected", "optionId": "1" } }
            }));
        } else if frame.get("method").and_then(Value::as_str) == Some("elicitation/create") {
            saw_elicit = true;
            iclient.send_json(&json!({
                "jsonrpc": "2.0",
                "id": frame["id"],
                "result": { "action": "accept", "content": { "q1": "2" } }
            }));
        } else if frame.pointer("/params/update/sessionUpdate") == Some(&json!("plan")) {
            saw_plan = true;
        } else if frame.get("method").is_none() && frame.get("id") == Some(&json!(p1_id)) {
            assert_eq!(frame["result"]["stopReason"], "end_turn");
            break;
        }
    }
    assert!(saw_plan && saw_perm && saw_elicit);

    // Prompt steering test + mcp mtime sanity check.
    let steer_p1 = iclient.send_request(
        "session/prompt",
        json!({ "sessionId": isid, "prompt": [{ "type": "text", "text": "slow start" }] }),
    );
    let started_frame = iclient.read_frame().expect("thought frame");
    assert_eq!(
        started_frame["params"]["update"]["sessionUpdate"],
        "agent_thought_chunk"
    );
    let steer_p2 = iclient.send_request(
        "session/prompt",
        json!({ "sessionId": isid, "prompt": [{ "type": "text", "text": "steer now" }] }),
    );
    let mut done_ids = Vec::new();
    while done_ids.len() < 2 {
        let frame = iclient.read_frame().expect("steer completion frame");
        if frame.get("method").is_none() {
            assert_eq!(frame["result"]["stopReason"], "end_turn");
            done_ids.push(frame["id"].as_i64().unwrap());
        }
    }
    assert!(done_ids.contains(&steer_p1) && done_ids.contains(&steer_p2));

    // Cancellation test (delay_ms + session/cancel).
    let cancel_scenario = json!({
        "turns": [{ "action": "success", "delay_ms": 3000 }]
    });
    assert!(iclient.close_and_wait().success());

    let mut cclient = AcpClientHarness::spawn(&gemini_dir, Some(&cancel_scenario), &[]);
    let (_, _) = cclient.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (new_resp, _) = cclient.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let csid = new_resp["result"]["sessionId"].as_str().unwrap().to_owned();
    let cancel_req_id = cclient.send_request(
        "session/prompt",
        json!({ "sessionId": csid, "prompt": [{ "type": "text", "text": "cancel me" }] }),
    );
    let _thought = cclient.read_frame().expect("thought before cancel");
    cclient.send_notification("session/cancel", json!({ "sessionId": csid }));
    loop {
        let frame = cclient.read_frame().expect("cancel response");
        if frame.get("method").is_none() && frame.get("id") == Some(&json!(cancel_req_id)) {
            assert_eq!(frame["result"]["stopReason"], "cancelled");
            break;
        }
    }
    assert!(cclient.close_and_wait().success());

    // Auth error presets check (-32000, -32603_no_browser, SUBSCRIPTION_REQUIRED).
    for (preset, expected_code, expected_substr) in [
        ("-32000", -32000, "Authentication required"),
        ("-32603_no_browser", -32603, "No browser is available here"),
        ("SUBSCRIPTION_REQUIRED", -32000, "SUBSCRIPTION_REQUIRED"),
    ] {
        let auth_sc = json!({ "auth_error": preset });
        let mut aclient = AcpClientHarness::spawn(&gemini_dir, Some(&auth_sc), &[]);
        let (_, _) = aclient.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
        let (err_resp, _) = aclient.call_and_collect(
            "session/new",
            json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
        );
        assert_eq!(err_resp["error"]["code"], expected_code);
        assert!(
            err_resp["error"]["message"]
                .as_str()
                .unwrap()
                .contains(expected_substr)
        );
        assert!(aclient.close_and_wait().success());
    }

    // Verify mcp/<server> touch produces recent directory mtime.
    let mcp_dir = dir.path().join("acct-mcp");
    write_token(&mcp_dir);
    let before = SystemTime::now() - Duration::from_secs(2);
    let mcp_sc = json!({ "mcp_servers_to_touch": ["srv-alpha"] });
    let mut mclient = AcpClientHarness::spawn(&mcp_dir, Some(&mcp_sc), &[]);
    let (_, _) = mclient.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (_, _) = mclient.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let mtime = fs::metadata(
        mcp_dir
            .join("antigravity-acp")
            .join("mcp")
            .join("srv-alpha"),
    )
    .expect("stat mcp server")
    .modified()
    .expect("mtime");
    assert!(mtime >= before);
    assert!(mclient.close_and_wait().success());
}

#[test]
fn lifecycle_methods_file_scenarios_login_rejection_and_missing_token() {
    let dir = TempDir::new().expect("tempdir");

    // 1. Empty stdin on acp --login fails cleanly without creating token.
    let reject_dir = dir.path().join("acct-login-empty");
    let mut empty_login = Command::new(mock_agy_bin())
        .args(["acp", "--login", "--gemini-dir"])
        .arg(&reject_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn empty login");
    drop(empty_login.stdin.take());
    let empty_status = empty_login.wait().expect("wait");
    assert!(!empty_status.success());
    assert!(
        !reject_dir
            .join("antigravity-acp")
            .join("antigravity-oauth-token")
            .exists()
    );

    // 2. Missing token in ACP mode fails authenticate (-32603 no browser) and session/new (-32000).
    let no_tok_dir = dir.path().join("acct-no-token");
    fs::create_dir_all(&no_tok_dir).expect("mkdir");
    let mut no_tok = AcpClientHarness::spawn(&no_tok_dir, None, &[]);
    let (_, _) = no_tok.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (auth_err, _) =
        no_tok.call_and_collect("authenticate", json!({ "methodId": "oauth-personal" }));
    assert_eq!(auth_err["error"]["code"], -32603);
    let (new_err, _) = no_tok.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    assert_eq!(new_err["error"]["code"], -32000);
    assert!(no_tok.close_and_wait().success());

    // 3. Per-account <gemini_dir>/mock-scenario.json (without MOCK_AGY_SCENARIO env) +
    //    extra_config_options + match_turns + set_model/set_mode/fork/list/close/logout.
    let acct_dir = dir.path().join("acct-file-scenario");
    write_token(&acct_dir);
    let file_scenario = json!({
        "models": [
            { "id": "custom-gemini", "name": "Custom Gemini", "thought_levels": ["low", "high"], "default_thought_level": "low" }
        ],
        "default_model": "custom-gemini",
        "extra_config_options": [
            { "id": "strict_mode", "name": "Strict Mode", "type": "boolean", "currentValue": false }
        ],
        "match_turns": [
            {
                "prompt_contains": "trigger-plan",
                "raw_update_steps": true,
                "plan": [{ "title": "Step One", "status": "done" }],
                "reply": "Planned reply"
            }
        ]
    });
    fs::write(
        acct_dir.join("mock-scenario.json"),
        serde_json::to_string_pretty(&file_scenario).unwrap(),
    )
    .expect("write mock-scenario.json");

    let mut client = AcpClientHarness::spawn(&acct_dir, None, &[]);
    let (_, _) = client.call_and_collect("initialize", json!({ "protocolVersion": 1 }));
    let (auth_ok, _) =
        client.call_and_collect("authenticate", json!({ "methodId": "oauth-personal" }));
    assert_eq!(auth_ok["result"], json!({}));

    let (new_resp, _) = client.call_and_collect(
        "session/new",
        json!({ "cwd": dir.path().to_string_lossy(), "mcpServers": [] }),
    );
    let sid = new_resp["result"]["sessionId"].as_str().unwrap().to_owned();
    let opts = new_resp["result"]["configOptions"].as_array().unwrap();
    assert!(
        opts.iter()
            .any(|o| o["id"] == "strict_mode" && o["currentValue"] == false)
    );

    let (set_bool, _) = client.call_and_collect(
        "session/set_config_option",
        json!({ "sessionId": sid, "configId": "strict_mode", "value": true }),
    );
    assert!(
        set_bool["result"]["configOptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["id"] == "strict_mode" && o["currentValue"] == true)
    );

    let (set_model_ok, _) = client.call_and_collect(
        "session/set_model",
        json!({ "sessionId": sid, "modelId": "custom-gemini-high" }),
    );
    assert_eq!(set_model_ok["result"], json!({}));
    let (set_mode_ok, mode_updates) = client.call_and_collect(
        "session/set_mode",
        json!({ "sessionId": sid, "modeId": "auto" }),
    );
    assert_eq!(set_mode_ok["result"], json!({}));
    assert!(mode_updates.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "current_mode_update"
            && u["params"]["update"]["currentModeId"] == "auto"
    }));

    let (plan_resp, plan_updates) = client.call_and_collect(
        "session/prompt",
        json!({ "sessionId": sid, "prompt": [{ "type": "text", "text": "please trigger-plan" }] }),
    );
    assert_eq!(plan_resp["result"]["stopReason"], "end_turn");
    assert!(plan_updates.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "tool_call"
            && u["params"]["update"]["title"] == "Run update_steps"
    }));

    let (fork_resp, _) = client.call_and_collect(
        "session/fork",
        json!({ "sessionId": sid, "cwd": dir.path().to_string_lossy() }),
    );
    let forked_id = fork_resp["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(forked_id, sid);

    let (list_resp, _) = client.call_and_collect("session/list", json!({}));
    let listed = list_resp["result"]["sessions"].as_array().unwrap();
    assert!(listed.iter().any(|s| s["sessionId"] == sid));
    assert!(listed.iter().any(|s| s["sessionId"] == forked_id));

    let (close_resp, _) = client.call_and_collect("session/close", json!({ "sessionId": sid }));
    assert_eq!(close_resp["result"], json!({}));

    let (logout_resp, _) = client.call_and_collect("logout", json!({}));
    assert_eq!(logout_resp["result"], json!({}));
    assert!(
        !acct_dir
            .join("antigravity-acp")
            .join("antigravity-oauth-token")
            .exists()
    );
    assert!(client.close_and_wait().success());

    // 4. MOCK_AGY_SCENARIO pointing to a JSON file path works for --version & usage.
    let scenario_file = dir.path().join("file-scenario.json");
    fs::write(&scenario_file, r#"{"version":"1.5.99"}"#).expect("write scenario file");
    let ver_out = Command::new(mock_agy_bin())
        .arg("--version")
        .env("MOCK_AGY_SCENARIO", &scenario_file)
        .env_remove("MOCK_AGY_VERSION")
        .output()
        .expect("run --version with file scenario");
    assert!(ver_out.status.success());
    assert_eq!(String::from_utf8_lossy(&ver_out.stdout).trim(), "1.5.99");
}

#[test]
fn trace_spawn_captures_exact_case_proxy_env() {
    let dir = TempDir::new().expect("tempdir");
    let trace_path = dir.path().join("proxy-trace.jsonl");

    // Start from an env-cleared command and copy non-proxy/non-mock vars so Windows'
    // case-insensitive `Command` env map preserves the exact casing of proxy keys set below.
    let clean_cmd = || {
        let mut cmd = Command::new(mock_agy_bin());
        cmd.arg("--version").env_clear();
        for (k, v) in std::env::vars_os() {
            let key_upper = k.to_string_lossy().to_ascii_uppercase();
            if matches!(
                key_upper.as_str(),
                "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "ALL_PROXY"
                    | "NO_PROXY"
                    | "AGY_CA_CERT"
                    | "MOCK_AGY_SCENARIO"
                    | "MOCK_AGY_VERSION"
                    | "MOCK_AGY_TRACE_FILE"
            ) {
                continue;
            }
            cmd.env(k, v);
        }
        cmd.env("MOCK_AGY_TRACE_FILE", &trace_path);
        cmd
    };

    // 1. Set uppercase HTTP_PROXY, NO_PROXY, and AGY_CA_CERT only; lowercase keys must be null
    //    even on case-insensitive Windows environments.
    let upper_out = clean_cmd()
        .env("HTTP_PROXY", "http://testuser:testpass@127.0.0.1:8080")
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("AGY_CA_CERT", "/mock/corp-ca.pem")
        .output()
        .expect("run --version with uppercase proxy env");
    assert!(upper_out.status.success());

    // 2. Set lowercase https_proxy only; uppercase HTTPS_PROXY must be null.
    let lower_out = clean_cmd()
        .env("https_proxy", "socks5://127.0.0.1:1080")
        .output()
        .expect("run --version with lowercase proxy env");
    assert!(lower_out.status.success());

    let trace_text = fs::read_to_string(&trace_path).expect("read proxy trace");
    let spawn_events: Vec<Value> = trace_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid trace json"))
        .filter(|entry| entry["event"] == "spawn")
        .collect();
    assert_eq!(spawn_events.len(), 2);

    let upper_proxy = &spawn_events[0]["proxy_env"];
    assert_eq!(
        upper_proxy["HTTP_PROXY"],
        "http://testuser:testpass@127.0.0.1:8080"
    );
    assert_eq!(upper_proxy["NO_PROXY"], "localhost,127.0.0.1,::1");
    assert_eq!(upper_proxy["AGY_CA_CERT"], "/mock/corp-ca.pem");
    assert!(upper_proxy["HTTPS_PROXY"].is_null());
    assert!(upper_proxy["ALL_PROXY"].is_null());
    assert!(
        upper_proxy["http_proxy"].is_null(),
        "http_proxy must remain null when only uppercase HTTP_PROXY is set"
    );
    assert!(upper_proxy["https_proxy"].is_null());
    assert!(upper_proxy["all_proxy"].is_null());
    assert!(
        upper_proxy["no_proxy"].is_null(),
        "no_proxy must remain null when only uppercase NO_PROXY is set"
    );

    let lower_proxy = &spawn_events[1]["proxy_env"];
    assert_eq!(lower_proxy["https_proxy"], "socks5://127.0.0.1:1080");
    assert!(
        lower_proxy["HTTPS_PROXY"].is_null(),
        "HTTPS_PROXY must remain null when only lowercase https_proxy is set"
    );
    assert!(lower_proxy["HTTP_PROXY"].is_null());
    assert!(lower_proxy["http_proxy"].is_null());
    assert!(lower_proxy["AGY_CA_CERT"].is_null());
}
