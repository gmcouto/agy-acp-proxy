//! Stdio NDJSON JSON-RPC 2.0 ACP server supporting Generation 1 and Generation 2.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::cli::non_empty_env;
use crate::db::{
    STEP_STATUS_DONE, STEP_TYPE_ERROR_MESSAGE, STEP_TYPE_PLANNER_RESPONSE, STEP_TYPE_TOOL,
    STEP_TYPE_USER_INPUT, clone_session_db, init_session_db, insert_steps_in_tx,
    is_safe_session_id, open_session_db, read_all_steps, remove_session_artifacts,
    scan_conversation_dbs, session_db_path,
};
use crate::scenario::{
    AskQuestionSpec, GenerationMode, MatchedTurnRule, MockScenario, ModeSpec, ModelSpec,
    PermissionPromptSpec, PlanStepSpec, TurnActionKind, TurnActionSpec, UsageCountsSpec,
};
use crate::trace::TraceLogger;

const DEFAULT_VALIDATION_URL: &str = "https://accounts.google.com/v3/signin/continue?dsh=mock";

enum StdinEvent {
    Message(Value),
    ParseError(String),
    Eof,
}

struct SessionState {
    session_id: String,
    cwd: PathBuf,
    additional_directories: Vec<PathBuf>,
    current_model: String,
    current_thought_level: Option<String>,
    current_mode: String,
    extra_option_values: HashMap<String, Value>,
    updated_at: String,
    db_conn: Option<Connection>,
}

/// Runs the ACP stdio server loop until stdin hits EOF.
pub fn run_acp_server(
    scenario: MockScenario,
    version: String,
    gemini_dir: PathBuf,
    app_data_dir: String,
    trace: TraceLogger,
) -> ExitCode {
    trace.log_spawn("acp", Some(&gemini_dir), Some(&app_data_dir));
    let profile_dir = gemini_dir.join(&app_data_dir);

    let mut server = AcpServer::new(scenario, version, profile_dir, trace);
    if let Err(err) = server.seed_initial_sessions() {
        eprintln!("mock-agy failed to seed initial sessions: {err}");
        server.trace.log_exit("acp", 1);
        return ExitCode::from(1);
    }

    let rx = spawn_stdin_reader();
    let code = server.event_loop(&rx);
    server.trace.log_exit("acp", code);
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}

fn spawn_stdin_reader() -> Receiver<StdinEvent> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => {
                    let _ = tx.send(StdinEvent::Eof);
                    break;
                }
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(val) => {
                            if tx.send(StdinEvent::Message(val)).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            if tx
                                .send(StdinEvent::ParseError(format!("invalid JSON frame: {err}")))
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                Err(_) => {
                    let _ = tx.send(StdinEvent::Eof);
                    break;
                }
            }
        }
    });
    rx
}

struct AcpServer {
    scenario: MockScenario,
    version: String,
    profile_dir: PathBuf,
    trace: TraceLogger,
    models: Vec<ModelSpec>,
    modes: Vec<ModeSpec>,
    default_model: String,
    default_mode: String,
    client_supports_terminal_auth: bool,
    sessions: HashMap<String, SessionState>,
    turn_cursor: usize,
    used_match_rules: HashSet<usize>,
    pending_messages: VecDeque<Value>,
    next_server_req_id: i64,
}

impl AcpServer {
    fn new(
        scenario: MockScenario,
        version: String,
        profile_dir: PathBuf,
        trace: TraceLogger,
    ) -> Self {
        let models = scenario.effective_models();
        let modes = scenario.effective_modes();
        let default_model = scenario.effective_default_model(&models);
        let default_mode = scenario.effective_default_mode(&modes);
        Self {
            scenario,
            version,
            profile_dir,
            trace,
            models,
            modes,
            default_model,
            default_mode,
            client_supports_terminal_auth: false,
            sessions: HashMap::new(),
            turn_cursor: 0,
            used_match_rules: HashSet::new(),
            pending_messages: VecDeque::new(),
            next_server_req_id: 1_000_000,
        }
    }

    fn seed_initial_sessions(&mut self) -> Result<(), String> {
        for seed in &self.scenario.initial_sessions {
            if !is_safe_session_id(&seed.session_id) {
                return Err(format!("invalid initial session id '{}'", seed.session_id));
            }
            let db_path = session_db_path(&self.profile_dir, &seed.session_id);
            let mut conn = open_session_db(&db_path, self.scenario.exclusive_db_lock)?;
            init_session_db(&mut conn, &seed.session_id, &seed.cwd)?;
            if !seed.history.is_empty() {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| format!("failed to begin seed tx: {e}"))?;
                let mut rows: Vec<(i64, Option<i64>, &[u8])> =
                    Vec::with_capacity(seed.history.len() * 2);
                for pair in &seed.history {
                    rows.push((
                        STEP_TYPE_USER_INPUT,
                        Some(STEP_STATUS_DONE),
                        pair.user.as_bytes(),
                    ));
                    rows.push((
                        STEP_TYPE_PLANNER_RESPONSE,
                        Some(STEP_STATUS_DONE),
                        pair.assistant.as_bytes(),
                    ));
                }
                insert_steps_in_tx(&tx, &rows)?;
                tx.commit()
                    .map_err(|e| format!("failed to commit seed tx: {e}"))?;
            }
            let state = self.make_session_state(
                seed.session_id.clone(),
                seed.cwd.clone(),
                Vec::new(),
                None,
            );
            // Keep seeded DB closed until session/load or session/resume opens it.
            drop(conn);
            self.sessions.insert(seed.session_id.clone(), state);
        }
        Ok(())
    }

    fn event_loop(&mut self, rx: &Receiver<StdinEvent>) -> i32 {
        loop {
            let msg = if let Some(queued) = self.pending_messages.pop_front() {
                queued
            } else {
                match rx.recv() {
                    Ok(StdinEvent::Message(val)) => val,
                    Ok(StdinEvent::ParseError(err)) => {
                        let _ = send_error(None, -32700, &err, None);
                        continue;
                    }
                    Ok(StdinEvent::Eof) | Err(_) => break,
                }
            };
            self.dispatch_message(msg, rx);
        }
        0
    }

    fn dispatch_message(&mut self, msg: Value, rx: &Receiver<StdinEvent>) {
        let Some(obj) = msg.as_object() else {
            let _ = send_error(None, -32600, "Invalid JSON-RPC request", None);
            return;
        };

        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // Unexpected stray response without matching pending waiter; ignore safely.
            return;
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        let session_id_hint = params
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let model_hint = session_id_hint
            .as_deref()
            .and_then(|sid| self.sessions.get(sid))
            .map(|s| s.current_model.clone());

        self.trace.log_rpc(
            method,
            id.as_ref(),
            session_id_hint.as_deref(),
            model_hint.as_deref(),
        );

        let result = match method {
            "initialize" => self.handle_initialize(&params),
            "authenticate" | "auth/login" => self.handle_authenticate(method),
            "logout" | "auth/logout" => self.handle_logout(),
            "providers/list" => self.handle_providers_list(),
            "providers/set" | "providers/disable" => self.handle_providers_mutate(),
            "session/new" => self.handle_session_new(&params),
            "session/set_config_option" => self.handle_set_config_option(&params),
            "session/set_model" => self.handle_set_model(&params),
            "session/set_mode" => self.handle_set_mode(&params),
            "session/resume" => self.handle_session_resume(method, &params),
            "session/load" => self.handle_session_resume(method, &params),
            "session/list" => self.handle_session_list(),
            "session/delete" => self.handle_session_delete(&params),
            "session/fork" => self.handle_session_fork(&params),
            "session/close" => self.handle_session_close(&params),
            "session/cancel" => return,
            "session/prompt" => {
                self.handle_session_prompt(id, &params, rx);
                return;
            }
            other => Err((-32601, format!("Method not found: {other}"), None)),
        };

        if let Some(req_id) = id {
            match result {
                Ok(payload) => {
                    let _ = send_response(&req_id, &payload);
                }
                Err((code, message, data)) => {
                    let _ = send_error(Some(&req_id), code, &message, data.as_ref());
                }
            }
        }
    }

    fn handle_initialize(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        if let Some(delay_ms) = self.scenario.initialize_delay_ms {
            thread::sleep(Duration::from_millis(delay_ms));
        }

        let terminal_v1 = params
            .pointer("/clientCapabilities/auth/terminal")
            .and_then(Value::as_bool)
            == Some(true);
        let terminal_v2 = params
            .pointer("/capabilities/auth/terminal")
            .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false));
        self.client_supports_terminal_auth = terminal_v1 || terminal_v2;

        let system_prompt_append = self.scenario.system_prompt_append.unwrap_or(true);
        let advertise_http = self.scenario.advertise_http_mcp.unwrap_or(false);
        let advertise_delete = self.scenario.advertise_session_delete.unwrap_or(false);
        let advertise_logout = self.scenario.advertise_logout.unwrap_or(true);

        match self.scenario.generation {
            GenerationMode::Gen1 => {
                let mut session_caps = json!({
                    "resume": {},
                    "close": {},
                    "load": {},
                    "list": {},
                    "fork": {},
                    "additionalDirectories": {},
                });
                if advertise_delete && let Some(map) = session_caps.as_object_mut() {
                    map.insert("delete".to_owned(), json!({}));
                }

                let mut caps = Map::new();
                caps.insert("loadSession".to_owned(), json!(true));
                caps.insert(
                    "promptCapabilities".to_owned(),
                    json!({
                        "image": true,
                        "audio": false,
                        "embeddedContext": true,
                    }),
                );
                if advertise_http {
                    caps.insert(
                        "mcpCapabilities".to_owned(),
                        json!({ "http": true, "sse": true, "stdio": true }),
                    );
                }
                caps.insert("sessionCapabilities".to_owned(), session_caps);
                if advertise_logout {
                    caps.insert("auth".to_owned(), json!({ "logout": {} }));
                }
                let mut antigravity_meta = Map::new();
                if self.scenario.advertise_tier.unwrap_or(false)
                    || self.scenario.tier_name.is_some()
                    || self.scenario.tier_id.is_some()
                {
                    antigravity_meta.insert("tier".to_owned(), Value::Bool(true));
                }
                antigravity_meta.insert(
                    "systemPrompt".to_owned(),
                    json!({ "append": system_prompt_append }),
                );
                caps.insert(
                    "_meta".to_owned(),
                    json!({ "antigravity": Value::Object(antigravity_meta) }),
                );

                let mut auth_methods = vec![
                    json!({
                        "id": "oauth-personal",
                        "name": "Log in with Google",
                        "description": "Log in with your Google account"
                    }),
                    json!({
                        "id": "oauth-business",
                        "name": "Log in with Gemini Enterprise",
                        "description": "Log in with your Gemini Enterprise account"
                    }),
                    json!({
                        "id": "gemini-api-key",
                        "name": "Gemini API key",
                        "description": "Use an API key with Gemini Developer API"
                    }),
                    json!({
                        "id": "agent-platform",
                        "name": "Gemini Enterprise Agent Platform",
                        "description": "Use Gemini Enterprise Agent Platform"
                    }),
                ];
                if self.client_supports_terminal_auth {
                    auth_methods.push(json!({
                        "id": "terminal-login",
                        "name": "Log in from the terminal",
                        "description": "Log in with your Google account by pasting a code in a terminal; works over SSH",
                        "type": "terminal",
                        "args": ["--login"]
                    }));
                }

                Ok(json!({
                    "protocolVersion": 1,
                    "agentCapabilities": caps,
                    "agentInfo": {
                        "name": "Antigravity ACP Server",
                        "version": self.version,
                    },
                    "authMethods": auth_methods,
                }))
            }
            GenerationMode::Gen2 => {
                let mut session_caps = Map::new();
                session_caps.insert(
                    "prompt".to_owned(),
                    json!({
                        "image": true,
                        "audio": false,
                        "embeddedContext": true,
                    }),
                );
                session_caps.insert("additionalDirectories".to_owned(), json!({}));
                session_caps.insert("fork".to_owned(), json!({}));
                if advertise_delete {
                    session_caps.insert("delete".to_owned(), json!({}));
                }
                if advertise_http {
                    session_caps.insert(
                        "mcp".to_owned(),
                        json!({ "http": true, "sse": true, "stdio": true }),
                    );
                }

                let mut caps = Map::new();
                caps.insert("session".to_owned(), Value::Object(session_caps));
                if advertise_logout {
                    caps.insert("auth".to_owned(), json!({}));
                }
                caps.insert("providers".to_owned(), json!({}));
                let mut antigravity_meta = Map::new();
                if self.scenario.advertise_tier.unwrap_or(false)
                    || self.scenario.tier_name.is_some()
                    || self.scenario.tier_id.is_some()
                {
                    antigravity_meta.insert("tier".to_owned(), Value::Bool(true));
                }
                antigravity_meta.insert(
                    "systemPrompt".to_owned(),
                    json!({ "append": system_prompt_append }),
                );
                caps.insert(
                    "_meta".to_owned(),
                    json!({ "antigravity": Value::Object(antigravity_meta) }),
                );

                let mut auth_methods = vec![
                    json!({
                        "type": "agent",
                        "methodId": "oauth-personal",
                        "name": "Log in with Google",
                        "description": "Log in with your Google account"
                    }),
                    json!({
                        "type": "agent",
                        "methodId": "oauth-business",
                        "name": "Log in with Gemini Enterprise",
                        "description": "Log in with your Gemini Enterprise account"
                    }),
                ];
                if self.client_supports_terminal_auth {
                    auth_methods.push(json!({
                        "type": "terminal",
                        "methodId": "terminal-login",
                        "name": "Log in from the terminal",
                        "description": "Log in with your Google account by pasting a code in a terminal",
                        "args": ["--login"]
                    }));
                }

                Ok(json!({
                    "protocolVersion": 2,
                    "info": {
                        "name": "Antigravity ACP Server",
                        "version": self.version,
                    },
                    "capabilities": caps,
                    "authMethods": auth_methods,
                }))
            }
        }
    }

    fn handle_authenticate(&self, method: &str) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_auth(method)?;
        if let Some(email) = &self.scenario.auth_email {
            let log_dir = self.profile_dir.join("log");
            let _ = std::fs::create_dir_all(&log_dir);
            let _ = std::fs::write(
                log_dir.join("acp-server-mock.log"),
                format!("applyAuthResult: email={email}, authMethod=consumer, quotaProject=\n"),
            );
        }
        if self.scenario.tier_name.is_some() || self.scenario.tier_id.is_some() {
            let mut tier_obj = serde_json::Map::new();
            if let Some(name) = &self.scenario.tier_name {
                tier_obj.insert("name".to_owned(), Value::String(name.clone()));
            }
            if let Some(id) = &self.scenario.tier_id {
                tier_obj.insert("id".to_owned(), Value::String(id.clone()));
            }
            tier_obj.insert(
                "upgradeUri".to_owned(),
                Value::String("https://one.google.com/ai".to_owned()),
            );
            return Ok(json!({
                "_meta": {
                    "antigravity": {
                        "tier": Value::Object(tier_obj)
                    }
                }
            }));
        }
        Ok(json!({}))
    }

    fn handle_logout(&mut self) -> Result<Value, (i64, String, Option<Value>)> {
        for name in ["antigravity-oauth-token", "acp_token.json"] {
            let p = self.profile_dir.join(name);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
        Ok(json!({}))
    }

    fn handle_providers_list(&self) -> Result<Value, (i64, String, Option<Value>)> {
        if self.scenario.generation != GenerationMode::Gen2 {
            return Err((-32601, "Method not found: providers/list".to_owned(), None));
        }
        Ok(json!({ "providers": [] }))
    }

    fn handle_providers_mutate(&self) -> Result<Value, (i64, String, Option<Value>)> {
        if self.scenario.generation != GenerationMode::Gen2 {
            return Err((-32601, "Method not found".to_owned(), None));
        }
        Ok(json!({}))
    }

    fn check_auth(&self, method: &str) -> Result<(), (i64, String, Option<Value>)> {
        if let Some(err_cfg) = &self.scenario.auth_error
            && let Some(resolved) = err_cfg.resolve_for_method(method)
        {
            return Err(resolved);
        }
        if self.scenario.require_auth_token.unwrap_or(true)
            && !self.profile_dir.join("antigravity-oauth-token").is_file()
        {
            if matches!(method, "authenticate" | "auth/login")
                && non_empty_env("DISPLAY").is_none()
                && non_empty_env("WAYLAND_DISPLAY").is_none()
            {
                return Err((
                    -32603,
                    "No browser is available here (no graphical display)".to_owned(),
                    None,
                ));
            }
            return Err((-32000, "Authentication required".to_owned(), None));
        }
        Ok(())
    }

    fn handle_session_new(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_auth("session/new")?;

        let cwd = params
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| (-32602, "missing required parameter 'cwd'".to_owned(), None))?;

        let additional_directories = extract_path_list(params.get("additionalDirectories"));
        let session_id = Uuid::new_v4().to_string();
        let db_path = session_db_path(&self.profile_dir, &session_id);
        let mut conn = open_session_db(&db_path, self.scenario.exclusive_db_lock)
            .map_err(|e| (-32000, e, None))?;
        init_session_db(&mut conn, &session_id, &cwd).map_err(|e| (-32000, e, None))?;

        self.touch_mcp_servers(&[]);

        let session =
            self.make_session_state(session_id.clone(), cwd, additional_directories, Some(conn));
        let config_options = self.build_config_options(&session);
        let modes_obj = self.build_legacy_modes(&session);
        self.sessions.insert(session_id.clone(), session);

        let mut resp = Map::new();
        resp.insert("sessionId".to_owned(), Value::String(session_id));
        resp.insert("configOptions".to_owned(), Value::Array(config_options));
        if self.scenario.generation == GenerationMode::Gen1 {
            resp.insert("modes".to_owned(), modes_obj);
        }
        Ok(Value::Object(resp))
    }

    fn handle_set_config_option(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        let session_id = required_str(params, "sessionId")?;
        let config_id = required_str(params, "configId")?;
        let value = params
            .get("value")
            .cloned()
            .ok_or_else(|| (-32602, "missing parameter 'value'".to_owned(), None))?;

        if !self.sessions.contains_key(&session_id) {
            return Err((-32602, format!("Unknown session '{session_id}'"), None));
        }

        match config_id.as_str() {
            "model" => {
                let requested = value
                    .as_str()
                    .ok_or_else(|| (-32602, "'model' value must be a string".to_owned(), None))?;
                if !self.scenario.ignore_model_switch {
                    self.apply_model_selection(&session_id, requested)?;
                }
            }
            "thought_level" => {
                let requested = value.as_str().ok_or_else(|| {
                    (
                        -32602,
                        "'thought_level' value must be a string".to_owned(),
                        None,
                    )
                })?;
                let active_model = self
                    .sessions
                    .get(&session_id)
                    .map(|s| s.current_model.clone())
                    .unwrap_or_default();
                let model_spec = self.find_model(&active_model).ok_or_else(|| {
                    (
                        -32602,
                        format!("Unknown active model '{active_model}'"),
                        None,
                    )
                })?;
                if !model_spec.thought_levels.iter().any(|lvl| lvl == requested) {
                    return Err((
                        -32602,
                        format!(
                            "Thought level '{requested}' is unavailable for model '{active_model}'"
                        ),
                        None,
                    ));
                }
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.current_thought_level = Some(requested.to_owned());
                    session.updated_at = Utc::now().to_rfc3339();
                }
            }
            "mode" => {
                let requested = value
                    .as_str()
                    .ok_or_else(|| (-32602, "'mode' value must be a string".to_owned(), None))?;
                if !self.modes.iter().any(|m| m.id == requested) {
                    return Err((-32602, format!("Unknown mode '{requested}'"), None));
                }
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.current_mode = requested.to_owned();
                    session.updated_at = Utc::now().to_rfc3339();
                }
            }
            other => {
                let allowed = self.scenario.extra_config_options.iter().any(|opt| {
                    opt.get("id").and_then(Value::as_str) == Some(other)
                        || opt.get("configId").and_then(Value::as_str) == Some(other)
                });
                if !allowed {
                    return Err((-32602, format!("Unknown config option '{other}'"), None));
                }
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.extra_option_values.insert(other.to_owned(), value);
                    session.updated_at = Utc::now().to_rfc3339();
                }
            }
        }

        let config_options = self
            .sessions
            .get(&session_id)
            .map(|s| self.build_config_options(s))
            .unwrap_or_default();

        if self
            .scenario
            .emit_config_option_update_on_set
            .unwrap_or(true)
        {
            self.emit_config_option_update(&session_id, &config_options);
        }

        Ok(json!({ "configOptions": config_options }))
    }

    fn handle_set_model(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        let session_id = required_str(params, "sessionId")?;
        let model_id = required_str(params, "modelId")?;
        if !self.sessions.contains_key(&session_id) {
            return Err((-32602, format!("Unknown session '{session_id}'"), None));
        }
        self.apply_model_selection(&session_id, &model_id)?;
        let config_options = self
            .sessions
            .get(&session_id)
            .map(|s| self.build_config_options(s))
            .unwrap_or_default();
        self.emit_config_option_update(&session_id, &config_options);
        Ok(json!({}))
    }

    fn handle_set_mode(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        let session_id = required_str(params, "sessionId")?;
        let mode_id = required_str(params, "modeId")?;
        if !self.sessions.contains_key(&session_id) {
            return Err((-32602, format!("Unknown session '{session_id}'"), None));
        }
        if !self.modes.iter().any(|m| m.id == mode_id) {
            return Err((-32602, format!("Unknown mode '{mode_id}'"), None));
        }
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.current_mode = mode_id.clone();
            session.updated_at = Utc::now().to_rfc3339();
        }
        let _ = send_notification(
            "session/update",
            &json!({
                "sessionId": session_id,
                "update": {
                    "sessionUpdate": "current_mode_update",
                    "currentModeId": mode_id,
                }
            }),
        );
        let config_options = self
            .sessions
            .get(&session_id)
            .map(|s| self.build_config_options(s))
            .unwrap_or_default();
        self.emit_config_option_update(&session_id, &config_options);
        Ok(json!({}))
    }

    fn handle_session_resume(
        &mut self,
        method: &str,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_auth(method)?;
        let session_id = required_str(params, "sessionId")?;
        if !is_safe_session_id(&session_id) {
            return Err((-32602, format!("Invalid sessionId '{session_id}'"), None));
        }
        let cwd = params
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| self.sessions.get(&session_id).map(|s| s.cwd.clone()))
            .unwrap_or_else(|| PathBuf::from("."));
        let additional_directories = extract_path_list(params.get("additionalDirectories"));

        let db_path = session_db_path(&self.profile_dir, &session_id);
        if !db_path.is_file() {
            return Err((-32004, format!("Session '{session_id}' not found"), None));
        }

        let mut existing_conn = self
            .sessions
            .get_mut(&session_id)
            .and_then(|s| s.db_conn.take());
        let mut conn = if let Some(conn) = existing_conn.take() {
            conn
        } else {
            open_session_db(&db_path, self.scenario.exclusive_db_lock)
                .map_err(|e| (-32000, e, None))?
        };
        init_session_db(&mut conn, &session_id, &cwd).map_err(|e| (-32000, e, None))?;
        let history = read_all_steps(&conn).map_err(|e| (-32000, e, None))?;

        let mut session = if let Some(mut existing) = self.sessions.remove(&session_id) {
            existing.cwd = cwd;
            if !additional_directories.is_empty() {
                existing.additional_directories = additional_directories;
            }
            existing.db_conn = Some(conn);
            existing.updated_at = Utc::now().to_rfc3339();
            existing
        } else {
            self.make_session_state(session_id.clone(), cwd, additional_directories, Some(conn))
        };

        let config_options = self.build_config_options(&session);
        let modes_obj = self.build_legacy_modes(&session);
        session.updated_at = Utc::now().to_rfc3339();
        self.sessions.insert(session_id.clone(), session);

        self.touch_mcp_servers(&[]);

        let gen2_replay = self.scenario.generation == GenerationMode::Gen2
            && params.pointer("/replayFrom/type").and_then(Value::as_str) == Some("start");
        let should_replay = method == "session/load"
            || gen2_replay
            || (method == "session/resume" && self.scenario.emit_replay_on_resume);

        if should_replay {
            self.emit_historical_replay(&session_id, &history);
        }
        if method == "session/resume" && self.scenario.emit_config_option_update_on_resume {
            self.emit_config_option_update(&session_id, &config_options);
        }

        let mut resp = Map::new();
        resp.insert("configOptions".to_owned(), Value::Array(config_options));
        if self.scenario.generation == GenerationMode::Gen1 {
            resp.insert("modes".to_owned(), modes_obj);
        }
        Ok(Value::Object(resp))
    }

    fn handle_session_list(&self) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_auth("session/list")?;
        let mut listed: HashMap<String, Value> = HashMap::new();
        for disk in scan_conversation_dbs(&self.profile_dir) {
            listed.insert(
                disk.session_id.clone(),
                json!({
                    "sessionId": disk.session_id,
                    "cwd": disk.cwd.to_string_lossy().into_owned(),
                }),
            );
        }
        for session in self.sessions.values() {
            let mut obj = Map::new();
            obj.insert(
                "sessionId".to_owned(),
                Value::String(session.session_id.clone()),
            );
            obj.insert(
                "cwd".to_owned(),
                Value::String(session.cwd.to_string_lossy().into_owned()),
            );
            if !session.additional_directories.is_empty() {
                obj.insert(
                    "additionalDirectories".to_owned(),
                    Value::Array(
                        session
                            .additional_directories
                            .iter()
                            .map(|p| Value::String(p.to_string_lossy().into_owned()))
                            .collect(),
                    ),
                );
            }
            obj.insert(
                "updatedAt".to_owned(),
                Value::String(session.updated_at.clone()),
            );
            listed.insert(session.session_id.clone(), Value::Object(obj));
        }
        let mut sessions: Vec<Value> = listed.into_values().collect();
        sessions.sort_by(|a, b| {
            let sa = a.get("sessionId").and_then(Value::as_str).unwrap_or("");
            let sb = b.get("sessionId").and_then(Value::as_str).unwrap_or("");
            sa.cmp(sb)
        });
        Ok(json!({ "sessions": sessions }))
    }

    fn handle_session_delete(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        let session_id = required_str(params, "sessionId")?;
        if !is_safe_session_id(&session_id) {
            return Err((-32602, format!("Invalid sessionId '{session_id}'"), None));
        }
        if let Some(mut session) = self.sessions.remove(&session_id) {
            drop(session.db_conn.take());
        }
        remove_session_artifacts(&self.profile_dir, &session_id).map_err(|e| (-32000, e, None))?;
        Ok(json!({}))
    }

    fn handle_session_fork(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_auth("session/fork")?;
        let source_id = required_str(params, "sessionId")?;
        if !is_safe_session_id(&source_id) {
            return Err((-32602, format!("Invalid sessionId '{source_id}'"), None));
        }
        let source_cwd = self
            .sessions
            .get(&source_id)
            .map(|s| s.cwd.clone())
            .or_else(|| params.get("cwd").and_then(Value::as_str).map(PathBuf::from))
            .ok_or_else(|| (-32004, format!("Session '{source_id}' not found"), None))?;

        let forked_id = Uuid::new_v4().to_string();
        let conn = clone_session_db(
            &self.profile_dir,
            &source_id,
            &forked_id,
            &source_cwd,
            self.scenario.exclusive_db_lock,
        )
        .map_err(|e| (-32000, e, None))?;

        let additional = self
            .sessions
            .get(&source_id)
            .map(|s| s.additional_directories.clone())
            .unwrap_or_default();
        let mut forked =
            self.make_session_state(forked_id.clone(), source_cwd, additional, Some(conn));
        if let Some(src) = self.sessions.get(&source_id) {
            forked.current_model = src.current_model.clone();
            forked.current_thought_level = src.current_thought_level.clone();
            forked.current_mode = src.current_mode.clone();
            forked.extra_option_values = src.extra_option_values.clone();
        }
        let config_options = self.build_config_options(&forked);
        let modes_obj = self.build_legacy_modes(&forked);
        self.sessions.insert(forked_id.clone(), forked);

        let mut resp = Map::new();
        resp.insert("sessionId".to_owned(), Value::String(forked_id));
        resp.insert("configOptions".to_owned(), Value::Array(config_options));
        if self.scenario.generation == GenerationMode::Gen1 {
            resp.insert("modes".to_owned(), modes_obj);
        }
        Ok(Value::Object(resp))
    }

    fn handle_session_close(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        let session_id = required_str(params, "sessionId")?;
        if let Some(mut session) = self.sessions.remove(&session_id) {
            drop(session.db_conn.take());
        }
        Ok(json!({}))
    }

    fn handle_session_prompt(
        &mut self,
        id: Option<Value>,
        params: &Value,
        rx: &Receiver<StdinEvent>,
    ) {
        if let Err((code, msg, data)) = self.check_auth("session/prompt") {
            if let Some(req_id) = id {
                let _ = send_error(Some(&req_id), code, &msg, data.as_ref());
            }
            return;
        }

        let session_id = match required_str(params, "sessionId") {
            Ok(sid) => sid,
            Err((code, msg, data)) => {
                if let Some(req_id) = id {
                    let _ = send_error(Some(&req_id), code, &msg, data.as_ref());
                }
                return;
            }
        };
        if !self.sessions.contains_key(&session_id) {
            if let Some(req_id) = id {
                let _ = send_error(
                    Some(&req_id),
                    -32602,
                    &format!("Unknown session '{session_id}'"),
                    None,
                );
            }
            return;
        }

        let prompt_text = extract_prompt_text(params);
        let active_model = self
            .sessions
            .get(&session_id)
            .map(|s| s.current_model.clone())
            .unwrap_or_else(|| self.default_model.clone());
        let action = self.select_turn_action(&prompt_text, &active_model);

        match action.action {
            TurnActionKind::AuthError32000 => {
                if let Some(req_id) = id {
                    let _ = send_error(Some(&req_id), -32000, "Authentication required", None);
                }
                return;
            }
            TurnActionKind::NoBrowser32603 => {
                if let Some(req_id) = id {
                    let _ = send_error(
                        Some(&req_id),
                        -32603,
                        "No browser is available here (no graphical display)",
                        None,
                    );
                }
                return;
            }
            TurnActionKind::SubscriptionRequired => {
                if let Some(req_id) = id {
                    let _ = send_error(
                        Some(&req_id),
                        -32000,
                        "SUBSCRIPTION_REQUIRED: An active Google Antigravity subscription is required.",
                        None,
                    );
                }
                return;
            }
            _ => {}
        }

        // Take DB connection temporarily and acquire BEGIN IMMEDIATE so concurrent writers fail loudly.
        let (cwd, mut conn) = {
            let Some(session) = self.sessions.get_mut(&session_id) else {
                return;
            };
            let cwd = session.cwd.clone();
            let conn = match session.db_conn.take() {
                Some(c) => c,
                None => match open_session_db(
                    &session_db_path(&self.profile_dir, &session_id),
                    self.scenario.exclusive_db_lock,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!("mock-agy SQLite error: {err}");
                        if let Some(req_id) = id {
                            let _ = send_error(Some(&req_id), -32000, &err, None);
                        }
                        return;
                    }
                },
            };
            (cwd, conn)
        };

        let tx_outcome = self.run_prompt_tx(
            &mut conn,
            id.as_ref(),
            &session_id,
            &cwd,
            &active_model,
            &prompt_text,
            &action,
            rx,
        );

        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.db_conn = Some(conn);
            session.updated_at = Utc::now().to_rfc3339();
        }

        match tx_outcome {
            PromptTxOutcome::Done {
                stop_reason,
                steered,
            } => {
                self.finish_prompt(id.as_ref(), &session_id, stop_reason, action.usage);
                for (steer_id, steer_stop, steer_usage) in steered {
                    self.finish_prompt(steer_id.as_ref(), &session_id, steer_stop, steer_usage);
                }
            }
            PromptTxOutcome::Cancelled => {
                self.finish_prompt(id.as_ref(), &session_id, "cancelled", action.usage);
            }
            PromptTxOutcome::RpcError {
                msg,
                after_gen2_ack,
            } => {
                eprintln!("{msg}");
                if !after_gen2_ack && let Some(req_id) = id {
                    let _ = send_error(Some(&req_id), -32000, &msg, None);
                }
            }
            PromptTxOutcome::Eof => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_prompt_tx(
        &mut self,
        conn: &mut Connection,
        id: Option<&Value>,
        session_id: &str,
        cwd: &Path,
        active_model: &str,
        prompt_text: &str,
        action: &TurnActionSpec,
        rx: &Receiver<StdinEvent>,
    ) -> PromptTxOutcome {
        let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(err) => {
                return PromptTxOutcome::RpcError {
                    msg: format!("SQLite concurrent writer error (busy_timeout=0): {err}"),
                    after_gen2_ack: false,
                };
            }
        };

        if self.scenario.generation == GenerationMode::Gen2 {
            if let Some(req_id) = id {
                let _ = send_response(req_id, &json!({}));
            }
            let _ = send_notification(
                "session/update",
                &json!({
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "state_update",
                        "state": "running"
                    }
                }),
            );
        }

        self.touch_mcp_servers(&action.touch_mcp_servers);

        let mut thought_emitted = false;
        let wait_ms = action.wait_for_steer_ms.or(action.delay_ms).unwrap_or(0);
        if wait_ms > 0 && action.action == TurnActionKind::Success && !action.omit_thought {
            let thought = action
                .thought
                .clone()
                .unwrap_or_else(|| format!("Reasoning with {active_model}"));
            self.emit_thought_update(session_id, &thought, action.use_message_upsert);
            thought_emitted = true;
        }

        let mut steered_requests: Vec<(Option<Value>, String, TurnActionSpec)> = Vec::new();
        if wait_ms > 0 {
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            loop {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                match rx.recv_timeout(remaining) {
                    Ok(StdinEvent::Message(msg)) => {
                        if is_cancel_for_session(&msg, session_id) {
                            return PromptTxOutcome::Cancelled;
                        }
                        if let Some((steer_id, steer_text)) = extract_steer_prompt(&msg, session_id)
                        {
                            if self.scenario.generation == GenerationMode::Gen2
                                && let Some(ref sid) = steer_id
                            {
                                let _ = send_response(sid, &json!({}));
                            }
                            let steer_action = self.select_turn_action(&steer_text, active_model);
                            steered_requests.push((steer_id, steer_text, steer_action));
                            if action.wait_for_steer_ms.is_some() {
                                break;
                            }
                        } else {
                            self.pending_messages.push_back(msg);
                        }
                    }
                    Ok(StdinEvent::ParseError(err)) => {
                        let _ = send_error(None, -32700, &err, None);
                    }
                    Ok(StdinEvent::Eof) | Err(RecvTimeoutError::Disconnected) => {
                        return PromptTxOutcome::Eof;
                    }
                    Err(RecvTimeoutError::Timeout) => break,
                }
            }
        }

        if !action.plan.is_empty() {
            self.emit_plan(session_id, &action.plan, action.raw_update_steps);
        }

        let mut interaction_summary: Option<String> = None;
        if let Some(perm) = &action.permission {
            match self.run_permission_request(session_id, perm, rx) {
                WaitOutcome::Responded(summary) => interaction_summary = summary,
                WaitOutcome::Cancelled => return PromptTxOutcome::Cancelled,
                WaitOutcome::Eof => return PromptTxOutcome::Eof,
            }
        }

        if let Some(elicit) = &action.elicitation {
            match self.run_elicitation_request(session_id, elicit, rx) {
                WaitOutcome::Responded(summary) => {
                    if summary.is_some() {
                        interaction_summary = summary;
                    }
                }
                WaitOutcome::Cancelled => return PromptTxOutcome::Cancelled,
                WaitOutcome::Eof => return PromptTxOutcome::Eof,
            }
        }

        if action.action == TurnActionKind::CrashMidTurn {
            if let Some(chunk) = action.stream_chunk.as_deref().or(action.reply.as_deref()) {
                self.emit_message_update(session_id, chunk, action.use_message_upsert);
            }
            drop(tx);
            let exit_code = action.exit_code.unwrap_or(1).clamp(1, 255);
            self.trace.log_exit("acp", exit_code);
            std::process::exit(exit_code);
        }

        let stop_reason = self.execute_turn_body(
            &tx,
            session_id,
            cwd,
            active_model,
            prompt_text,
            interaction_summary.as_deref(),
            action,
            thought_emitted,
        );

        let mut steered = Vec::new();
        for (steer_id, steer_text, steer_action) in steered_requests {
            let steer_stop = self.execute_turn_body(
                &tx,
                session_id,
                cwd,
                active_model,
                &steer_text,
                None,
                &steer_action,
                false,
            );
            steered.push((steer_id, steer_stop, steer_action.usage));
        }

        if let Err(err) = tx.commit() {
            return PromptTxOutcome::RpcError {
                msg: format!("failed to commit session turn steps: {err}"),
                after_gen2_ack: self.scenario.generation == GenerationMode::Gen2,
            };
        }

        PromptTxOutcome::Done {
            stop_reason,
            steered,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_turn_body(
        &self,
        tx: &rusqlite::Transaction<'_>,
        session_id: &str,
        _cwd: &Path,
        model: &str,
        prompt_text: &str,
        interaction_summary: Option<&str>,
        action: &TurnActionSpec,
        thought_already_emitted: bool,
    ) -> &'static str {
        let mut steps_to_insert: Vec<(i64, Option<i64>, Vec<u8>)> = vec![(
            STEP_TYPE_USER_INPUT,
            Some(STEP_STATUS_DONE),
            prompt_text.as_bytes().to_vec(),
        )];

        let stop_reason = match action.action {
            TurnActionKind::Success | TurnActionKind::QuotedNotice => {
                if action.action == TurnActionKind::Success
                    && !action.omit_thought
                    && !thought_already_emitted
                {
                    let thought = action
                        .thought
                        .clone()
                        .unwrap_or_else(|| format!("Reasoning with {model}"));
                    self.emit_thought_update(session_id, &thought, action.use_message_upsert);
                }

                let final_reply = if action.action == TurnActionKind::QuotedNotice {
                    action.reply.clone().unwrap_or_else(|| {
                        "Usage Limit Reached\n\nYou have reached your current quota for this period. Your limit will reset in 1 hour.".to_owned()
                    })
                } else if !action.chunks.is_empty() {
                    action.chunks.join("")
                } else if let Some(explicit) = &action.reply {
                    explicit.clone()
                } else if let Some(choice) = interaction_summary {
                    format!("Mock reply from {model} ({choice}): {prompt_text}")
                } else {
                    format!("Mock reply from {model}: {prompt_text}")
                };

                if !action.chunks.is_empty() {
                    for chunk in &action.chunks {
                        self.emit_message_update(session_id, chunk, action.use_message_upsert);
                    }
                } else {
                    self.emit_message_update(session_id, &final_reply, action.use_message_upsert);
                }

                if action.use_tool.unwrap_or(false) {
                    steps_to_insert.push((
                        STEP_TYPE_TOOL,
                        Some(STEP_STATUS_DONE),
                        b"mock_tool_output".to_vec(),
                    ));
                }
                steps_to_insert.push((
                    STEP_TYPE_PLANNER_RESPONSE,
                    Some(STEP_STATUS_DONE),
                    final_reply.into_bytes(),
                ));
                "end_turn"
            }
            TurnActionKind::QuotaExhaustedRefusal => {
                if let Some(chunk) = &action.stream_chunk {
                    self.emit_message_update(session_id, chunk, action.use_message_upsert);
                }
                let payload = build_quota_exhausted_payload(action);
                steps_to_insert.push((
                    STEP_TYPE_ERROR_MESSAGE,
                    Some(STEP_STATUS_DONE),
                    payload.into_bytes(),
                ));
                "refusal"
            }
            TurnActionKind::RateLimited429EndTurn => {
                if !action.omit_chunk {
                    let chunk = action
                        .stream_chunk
                        .as_deref()
                        .unwrap_or("RESOURCE_EXHAUSTED (code 429): Rate limit exceeded.");
                    self.emit_message_update(session_id, chunk, action.use_message_upsert);
                }
                let payload = build_rate_limited_429_payload(action);
                steps_to_insert.push((
                    STEP_TYPE_ERROR_MESSAGE,
                    Some(STEP_STATUS_DONE),
                    payload.into_bytes(),
                ));
                "end_turn"
            }
            TurnActionKind::ValidationRequired => {
                if !action.omit_chunk {
                    let chunk = action
                        .stream_chunk
                        .as_deref()
                        .unwrap_or("Verify your Google account, then retry this turn.");
                    self.emit_message_update(session_id, chunk, action.use_message_upsert);
                }
                let payload = build_validation_required_payload(action);
                steps_to_insert.push((
                    STEP_TYPE_ERROR_MESSAGE,
                    Some(STEP_STATUS_DONE),
                    payload.into_bytes(),
                ));
                "end_turn"
            }
            TurnActionKind::Unentitled404BeforeModel => {
                if !action.omit_chunk {
                    let chunk = action
                        .stream_chunk
                        .as_deref()
                        .unwrap_or("Error 404: model not found.");
                    self.emit_message_update(session_id, chunk, action.use_message_upsert);
                }
                let payload = action.error_text.clone().unwrap_or_else(|| {
                    "Error 404, Message: model not found, Status: NOT_FOUND".to_owned()
                });
                steps_to_insert.push((
                    STEP_TYPE_ERROR_MESSAGE,
                    Some(STEP_STATUS_DONE),
                    payload.into_bytes(),
                ));
                "end_turn"
            }
            TurnActionKind::Transient404AfterModel => {
                if !action.omit_chunk {
                    let chunk = action
                        .stream_chunk
                        .as_deref()
                        .unwrap_or("Partial response before edge error...");
                    self.emit_message_update(session_id, chunk, action.use_message_upsert);
                }
                steps_to_insert.push((
                    STEP_TYPE_PLANNER_RESPONSE,
                    Some(STEP_STATUS_DONE),
                    b"Partial response before edge error...".to_vec(),
                ));
                let payload = action.error_text.clone().unwrap_or_else(|| {
                    "Error 404, Message: temporary edge error, Status: NOT_FOUND".to_owned()
                });
                steps_to_insert.push((
                    STEP_TYPE_ERROR_MESSAGE,
                    Some(STEP_STATUS_DONE),
                    payload.into_bytes(),
                ));
                "end_turn"
            }
            TurnActionKind::InvalidThinkingSignature => {
                if !action.omit_chunk {
                    let chunk = action
                        .stream_chunk
                        .as_deref()
                        .unwrap_or("Invalid thinking signature in saved conversation.");
                    self.emit_message_update(session_id, chunk, action.use_message_upsert);
                }
                let payload = action.error_text.clone().unwrap_or_else(|| {
                    r#"Error 400, Message: {"type":"error","error":{"type":"invalid_request_error","message":"messages.0.content.1.thinking.signature: Field required"}}, Status: INVALID_ARGUMENT, Details: []"#.to_owned()
                });
                steps_to_insert.push((
                    STEP_TYPE_ERROR_MESSAGE,
                    Some(STEP_STATUS_DONE),
                    payload.into_bytes(),
                ));
                "end_turn"
            }
            TurnActionKind::CrashMidTurn
            | TurnActionKind::AuthError32000
            | TurnActionKind::NoBrowser32603
            | TurnActionKind::SubscriptionRequired => "end_turn",
        };

        let borrowed: Vec<(i64, Option<i64>, &[u8])> = steps_to_insert
            .iter()
            .map(|(t, s, bytes)| (*t, *s, bytes.as_slice()))
            .collect();
        if let Err(err) = insert_steps_in_tx(tx, &borrowed) {
            eprintln!("mock-agy failed to insert steps: {err}");
        }
        stop_reason
    }

    fn finish_prompt(
        &self,
        id: Option<&Value>,
        session_id: &str,
        stop_reason: &str,
        usage: Option<UsageCountsSpec>,
    ) {
        let usage_val = usage
            .map(|u| serde_json::to_value(u).unwrap_or_else(|_| json!({})))
            .unwrap_or_else(|| json!({ "inputTokens": 12, "outputTokens": 6, "totalTokens": 18 }));

        match self.scenario.generation {
            GenerationMode::Gen1 => {
                if let Some(req_id) = id {
                    let _ = send_response(
                        req_id,
                        &json!({
                            "stopReason": stop_reason,
                            "usage": usage_val,
                        }),
                    );
                }
            }
            GenerationMode::Gen2 => {
                let _ = send_notification(
                    "session/update",
                    &json!({
                        "sessionId": session_id,
                        "update": {
                            "sessionUpdate": "state_update",
                            "state": "idle",
                            "stopReason": stop_reason,
                            "usage": usage_val,
                        }
                    }),
                );
            }
        }
    }

    fn run_permission_request(
        &mut self,
        session_id: &str,
        perm: &PermissionPromptSpec,
        rx: &Receiver<StdinEvent>,
    ) -> WaitOutcome {
        let req_id = Value::Number(self.next_server_req_id.into());
        self.next_server_req_id += 1;

        let tool_call_id = perm.tool_call_id.clone().unwrap_or_else(|| {
            if perm.interaction {
                "interaction_9960062f".to_owned()
            } else {
                "command_mock_1".to_owned()
            }
        });
        let title = perm.title.clone().unwrap_or_else(|| {
            if perm.interaction {
                "Which result label should be used?".to_owned()
            } else {
                "Run command".to_owned()
            }
        });
        let kind = perm.kind.clone().unwrap_or_else(|| {
            if perm.interaction {
                "other".to_owned()
            } else {
                "execute".to_owned()
            }
        });

        let options: Vec<Value> = if perm.options.is_empty() {
            if perm.interaction {
                vec![
                    json!({ "optionId": "1", "name": "Verified", "kind": "allow_once" }),
                    json!({ "optionId": "2", "name": "Needs review", "kind": "allow_once" }),
                ]
            } else {
                vec![
                    json!({ "optionId": "allow-once", "name": "Allow", "kind": "allow_once" }),
                    json!({ "optionId": "deny-once", "name": "Deny", "kind": "reject_once" }),
                ]
            }
        } else {
            perm.options
                .iter()
                .map(|o| {
                    let mut obj = Map::new();
                    obj.insert("optionId".to_owned(), Value::String(o.option_id.clone()));
                    obj.insert("name".to_owned(), Value::String(o.name.clone()));
                    obj.insert("kind".to_owned(), Value::String(o.kind.clone()));
                    if let Some(warn) = &o.security_warning {
                        obj.insert(
                            "_meta".to_owned(),
                            json!({
                                "agy.security.warning": {
                                    "severity": "high",
                                    "title": "Security warning",
                                    "message": warn
                                }
                            }),
                        );
                    }
                    Value::Object(obj)
                })
                .collect()
        };

        let tool_call = json!({
            "toolCallId": tool_call_id,
            "status": "pending",
            "title": title,
            "kind": kind,
            "rawInput": {},
        });

        let params = match self.scenario.generation {
            GenerationMode::Gen1 => json!({
                "sessionId": session_id,
                "toolCall": tool_call,
                "options": options,
            }),
            GenerationMode::Gen2 => json!({
                "sessionId": session_id,
                "title": title,
                "subject": {
                    "type": "tool_call",
                    "toolCall": tool_call,
                },
                "options": options,
            }),
        };

        if send_request(&req_id, "session/request_permission", &params).is_err() {
            return WaitOutcome::Eof;
        }

        match self.wait_for_client_response(&req_id, session_id, rx) {
            ClientReply::Result(val) => {
                let selected = val
                    .pointer("/outcome/optionId")
                    .and_then(Value::as_str)
                    .map(|id| format!("selected={id}"));
                WaitOutcome::Responded(selected)
            }
            ClientReply::Cancelled => WaitOutcome::Cancelled,
            ClientReply::Eof => WaitOutcome::Eof,
        }
    }

    fn run_elicitation_request(
        &mut self,
        session_id: &str,
        elicit: &AskQuestionSpec,
        rx: &Receiver<StdinEvent>,
    ) -> WaitOutcome {
        let req_id = Value::Number(self.next_server_req_id.into());
        self.next_server_req_id += 1;

        let method = elicit
            .method
            .as_deref()
            .unwrap_or("elicitation/create")
            .to_owned();
        let qid = elicit.question_id.as_deref().unwrap_or("q1");
        let q_title = elicit
            .question_title
            .as_deref()
            .unwrap_or("Which deploy target should we use?");
        let message = elicit
            .message
            .as_deref()
            .unwrap_or("The agent has 1 question.");

        let one_of: Vec<Value> = if elicit.options.is_empty() {
            vec![
                json!({ "const": "1", "title": "staging" }),
                json!({ "const": "2", "title": "production" }),
            ]
        } else {
            elicit
                .options
                .iter()
                .map(|c| json!({ "const": c.value, "title": c.title }))
                .collect()
        };

        let mut props = Map::new();
        props.insert(
            qid.to_owned(),
            json!({
                "type": "string",
                "title": q_title,
                "oneOf": one_of,
            }),
        );
        if elicit.include_other.unwrap_or(true) {
            props.insert(
                format!("{qid}_other"),
                json!({
                    "type": "string",
                    "title": "Other",
                    "description": "Optional free-form answer",
                }),
            );
        }

        let params = json!({
            "sessionId": session_id,
            "mode": "form",
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": props,
            }
        });

        if send_request(&req_id, &method, &params).is_err() {
            return WaitOutcome::Eof;
        }

        match self.wait_for_client_response(&req_id, session_id, rx) {
            ClientReply::Result(val) => {
                let action_str = val
                    .pointer("/action/action")
                    .or_else(|| val.get("action"))
                    .and_then(Value::as_str)
                    .unwrap_or("accept");
                let content = val
                    .pointer("/action/content")
                    .or_else(|| val.get("content"));
                let summary = content
                    .and_then(|c| c.get(qid))
                    .and_then(Value::as_str)
                    .map(|ans| format!("elicitation={action_str}:{ans}"))
                    .or_else(|| Some(format!("elicitation={action_str}")));
                WaitOutcome::Responded(summary)
            }
            ClientReply::Cancelled => WaitOutcome::Cancelled,
            ClientReply::Eof => WaitOutcome::Eof,
        }
    }

    fn wait_for_client_response(
        &mut self,
        expected_id: &Value,
        session_id: &str,
        rx: &Receiver<StdinEvent>,
    ) -> ClientReply {
        loop {
            match rx.recv() {
                Ok(StdinEvent::Message(msg)) => {
                    if msg.get("method").is_none() && msg.get("id") == Some(expected_id) {
                        let result = msg.get("result").cloned().unwrap_or_else(|| json!({}));
                        return ClientReply::Result(result);
                    }
                    if is_cancel_for_session(&msg, session_id) {
                        return ClientReply::Cancelled;
                    }
                    self.pending_messages.push_back(msg);
                }
                Ok(StdinEvent::ParseError(err)) => {
                    let _ = send_error(None, -32700, &err, None);
                }
                Ok(StdinEvent::Eof) | Err(_) => return ClientReply::Eof,
            }
        }
    }

    fn emit_plan(&self, session_id: &str, steps: &[PlanStepSpec], raw_update_steps: bool) {
        if raw_update_steps {
            let raw_steps: Vec<Value> = steps
                .iter()
                .map(|s| json!({ "title": s.title, "status": s.status }))
                .collect();
            let _ = send_notification(
                "session/update",
                &json!({
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "tool_call",
                        "toolCallId": "update_steps_1",
                        "title": "Run update_steps",
                        "kind": "other",
                        "status": "completed",
                        "rawInput": { "steps": raw_steps },
                    }
                }),
            );
        } else {
            let entries: Vec<Value> = steps
                .iter()
                .map(|s| {
                    let status = if s.status == "done" {
                        "completed"
                    } else {
                        s.status.as_str()
                    };
                    json!({
                        "content": s.title,
                        "priority": s.priority,
                        "status": status,
                    })
                })
                .collect();
            let _ = send_notification(
                "session/update",
                &json!({
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "plan",
                        "entries": entries,
                    }
                }),
            );
        }
    }

    fn emit_thought_update(&self, session_id: &str, text: &str, use_upsert: Option<bool>) {
        let gen2_upsert =
            self.scenario.generation == GenerationMode::Gen2 && use_upsert.unwrap_or(true);
        let update = if gen2_upsert {
            json!({
                "sessionUpdate": "agent_thought",
                "messageId": Uuid::new_v4().to_string(),
                "content": [{ "type": "text", "text": text }],
            })
        } else {
            json!({
                "sessionUpdate": "agent_thought_chunk",
                "content": { "type": "text", "text": text },
            })
        };
        let _ = send_notification(
            "session/update",
            &json!({ "sessionId": session_id, "update": update }),
        );
    }

    fn emit_message_update(&self, session_id: &str, text: &str, use_upsert: Option<bool>) {
        let gen2_upsert =
            self.scenario.generation == GenerationMode::Gen2 && use_upsert.unwrap_or(true);
        let update = if gen2_upsert {
            json!({
                "sessionUpdate": "agent_message",
                "messageId": Uuid::new_v4().to_string(),
                "content": [{ "type": "text", "text": text }],
            })
        } else {
            json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": text },
            })
        };
        let _ = send_notification(
            "session/update",
            &json!({ "sessionId": session_id, "update": update }),
        );
    }

    fn emit_historical_replay(&self, session_id: &str, steps: &[crate::db::StoredStep]) {
        for step in steps {
            let text = String::from_utf8_lossy(&step.payload).into_owned();
            let update = match step.step_type {
                STEP_TYPE_USER_INPUT => {
                    if self.scenario.generation == GenerationMode::Gen2 {
                        json!({
                            "sessionUpdate": "user_message",
                            "messageId": format!("replay-{}", step.idx),
                            "content": [{ "type": "text", "text": text }],
                        })
                    } else {
                        json!({
                            "sessionUpdate": "user_message_chunk",
                            "content": { "type": "text", "text": text },
                        })
                    }
                }
                STEP_TYPE_PLANNER_RESPONSE => {
                    if self.scenario.generation == GenerationMode::Gen2 {
                        json!({
                            "sessionUpdate": "agent_message",
                            "messageId": format!("replay-{}", step.idx),
                            "content": [{ "type": "text", "text": text }],
                        })
                    } else {
                        json!({
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": text },
                        })
                    }
                }
                _ => continue,
            };
            let _ = send_notification(
                "session/update",
                &json!({
                    "sessionId": session_id,
                    "update": update,
                    "_meta": { "isReplay": true },
                }),
            );
        }
    }

    fn emit_config_option_update(&self, session_id: &str, config_options: &[Value]) {
        let _ = send_notification(
            "session/update",
            &json!({
                "sessionId": session_id,
                "update": {
                    "sessionUpdate": "config_option_update",
                    "configOptions": config_options,
                }
            }),
        );
    }

    fn select_turn_action(&mut self, prompt_text: &str, model: &str) -> TurnActionSpec {
        for (idx, rule) in self.scenario.match_turns.iter().enumerate() {
            if rule.once && self.used_match_rules.contains(&idx) {
                continue;
            }
            if rule_matches(rule, prompt_text, model) {
                if rule.once {
                    self.used_match_rules.insert(idx);
                }
                return rule.spec.clone();
            }
        }
        if let Some(action) = self.scenario.turns.get(self.turn_cursor).cloned() {
            self.turn_cursor += 1;
            return action;
        }
        if self.scenario.repeat_last_turn
            && let Some(last) = self.scenario.turns.last().cloned()
        {
            return last;
        }
        self.scenario.default_turn.clone().unwrap_or_default()
    }

    fn touch_mcp_servers(&self, per_turn_servers: &[String]) {
        let mcp_root = self.profile_dir.join("mcp");
        for server in self
            .scenario
            .mcp_servers_to_touch
            .iter()
            .chain(per_turn_servers.iter())
        {
            if server.trim().is_empty()
                || server.contains('/')
                || server.contains('\\')
                || server.contains("..")
            {
                continue;
            }
            let server_dir = mcp_root.join(server);
            if fs::create_dir_all(&server_dir).is_ok() {
                let marker = server_dir.join(".ready");
                if let Ok(mut file) = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&marker)
                {
                    let _ = writeln!(file, "{}", Utc::now().to_rfc3339());
                }
                let _ = fs::remove_file(&marker);
            }
        }
    }

    fn make_session_state(
        &self,
        session_id: String,
        cwd: PathBuf,
        additional_directories: Vec<PathBuf>,
        db_conn: Option<Connection>,
    ) -> SessionState {
        let model = self.default_model.clone();
        let thought = self.default_thought_for_model(&model);
        SessionState {
            session_id,
            cwd,
            additional_directories,
            current_model: model,
            current_thought_level: thought,
            current_mode: self.default_mode.clone(),
            extra_option_values: HashMap::new(),
            updated_at: Utc::now().to_rfc3339(),
            db_conn,
        }
    }

    fn find_model(&self, model_id: &str) -> Option<&ModelSpec> {
        self.models.iter().find(|m| m.id == model_id)
    }

    fn resolve_model_and_thought(&self, requested: &str) -> Option<(String, Option<String>)> {
        if let Some(exact) = self.find_model(requested) {
            return Some((exact.id.clone(), None));
        }
        // Legacy slug support (e.g. "gemini-3.8-flash-high").
        let mut best: Option<&ModelSpec> = None;
        for candidate in &self.models {
            let prefix = format!("{}-", candidate.id);
            if requested.starts_with(&prefix)
                && best.is_none_or(|b| candidate.id.len() > b.id.len())
            {
                best = Some(candidate);
            }
        }
        let family = best?;
        let suffix = requested.strip_prefix(&format!("{}-", family.id))?;
        let thought = if family.thought_levels.iter().any(|l| l == suffix) {
            Some(suffix.to_owned())
        } else {
            None
        };
        Some((family.id.clone(), thought))
    }

    fn apply_model_selection(
        &mut self,
        session_id: &str,
        requested: &str,
    ) -> Result<(), (i64, String, Option<Value>)> {
        let Some((resolved_model, legacy_thought)) = self.resolve_model_and_thought(requested)
        else {
            return Err((
                -32602,
                format!("Antigravity model '{requested}' is unavailable."),
                None,
            ));
        };
        let model_spec = self.find_model(&resolved_model).cloned();
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.current_model = resolved_model.clone();
            if let Some(spec) = model_spec {
                if spec.thought_levels.is_empty() {
                    session.current_thought_level = None;
                } else if let Some(lt) = legacy_thought {
                    session.current_thought_level = Some(lt);
                } else if let Some(prev) = &session.current_thought_level
                    && spec.thought_levels.iter().any(|l| l == prev)
                {
                    // Preserve compatible previous thought level across model switches.
                } else {
                    session.current_thought_level = spec
                        .default_thought_level
                        .or_else(|| spec.thought_levels.first().cloned());
                }
            }
            session.updated_at = Utc::now().to_rfc3339();
        }
        Ok(())
    }

    fn default_thought_for_model(&self, model_id: &str) -> Option<String> {
        let spec = self.find_model(model_id)?;
        if spec.thought_levels.is_empty() {
            return None;
        }
        spec.default_thought_level
            .clone()
            .or_else(|| spec.thought_levels.first().cloned())
    }

    fn config_id_key(&self) -> &'static str {
        match self.scenario.generation {
            GenerationMode::Gen1 => "id",
            GenerationMode::Gen2 => "configId",
        }
    }

    fn build_config_options(&self, session: &SessionState) -> Vec<Value> {
        let id_key = self.config_id_key();
        let mut options_out = Vec::new();

        let model_choices: Vec<Value> = self
            .models
            .iter()
            .map(|m| {
                let mut obj = Map::new();
                obj.insert("value".to_owned(), Value::String(m.id.clone()));
                obj.insert(
                    "name".to_owned(),
                    Value::String(m.name.clone().unwrap_or_else(|| m.id.clone())),
                );
                if let Some(desc) = &m.description {
                    obj.insert("description".to_owned(), Value::String(desc.clone()));
                }
                Value::Object(obj)
            })
            .collect();

        let mut model_opt = Map::new();
        model_opt.insert(id_key.to_owned(), Value::String("model".to_owned()));
        model_opt.insert("name".to_owned(), Value::String("Model".to_owned()));
        model_opt.insert("category".to_owned(), Value::String("model".to_owned()));
        model_opt.insert("type".to_owned(), Value::String("select".to_owned()));
        model_opt.insert(
            "currentValue".to_owned(),
            Value::String(session.current_model.clone()),
        );
        model_opt.insert("options".to_owned(), Value::Array(model_choices));
        options_out.push(Value::Object(model_opt));

        if let Some(spec) = self.find_model(&session.current_model)
            && !spec.thought_levels.is_empty()
        {
            let thought_choices: Vec<Value> = spec
                .thought_levels
                .iter()
                .map(|lvl| json!({ "value": lvl, "name": capitalize_label(lvl) }))
                .collect();
            let current_thought = session
                .current_thought_level
                .clone()
                .or_else(|| spec.default_thought_level.clone())
                .unwrap_or_else(|| spec.thought_levels[0].clone());

            let mut thought_opt = Map::new();
            thought_opt.insert(id_key.to_owned(), Value::String("thought_level".to_owned()));
            thought_opt.insert("name".to_owned(), Value::String("Thought Level".to_owned()));
            thought_opt.insert(
                "category".to_owned(),
                Value::String("thought_level".to_owned()),
            );
            thought_opt.insert("type".to_owned(), Value::String("select".to_owned()));
            thought_opt.insert("currentValue".to_owned(), Value::String(current_thought));
            thought_opt.insert("options".to_owned(), Value::Array(thought_choices));
            options_out.push(Value::Object(thought_opt));
        }

        let mode_choices: Vec<Value> = self
            .modes
            .iter()
            .map(|m| {
                let mut obj = Map::new();
                obj.insert("value".to_owned(), Value::String(m.id.clone()));
                obj.insert(
                    "name".to_owned(),
                    Value::String(m.name.clone().unwrap_or_else(|| m.id.clone())),
                );
                if let Some(desc) = &m.description {
                    obj.insert("description".to_owned(), Value::String(desc.clone()));
                }
                Value::Object(obj)
            })
            .collect();
        let mut mode_opt = Map::new();
        mode_opt.insert(id_key.to_owned(), Value::String("mode".to_owned()));
        mode_opt.insert("name".to_owned(), Value::String("Mode".to_owned()));
        mode_opt.insert("category".to_owned(), Value::String("mode".to_owned()));
        mode_opt.insert("type".to_owned(), Value::String("select".to_owned()));
        mode_opt.insert(
            "currentValue".to_owned(),
            Value::String(session.current_mode.clone()),
        );
        mode_opt.insert("options".to_owned(), Value::Array(mode_choices));
        options_out.push(Value::Object(mode_opt));

        for extra in &self.scenario.extra_config_options {
            if let Some(mut obj) = extra.as_object().cloned() {
                let raw_id = obj
                    .remove("id")
                    .or_else(|| obj.remove("configId"))
                    .unwrap_or_else(|| Value::String("custom".to_owned()));
                if let Some(id_str) = raw_id.as_str()
                    && let Some(override_val) = session.extra_option_values.get(id_str)
                {
                    obj.insert("currentValue".to_owned(), override_val.clone());
                }
                obj.insert(id_key.to_owned(), raw_id);
                options_out.push(Value::Object(obj));
            }
        }

        options_out
    }

    fn build_legacy_modes(&self, session: &SessionState) -> Value {
        let available: Vec<Value> = self
            .modes
            .iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "name": m.name.clone().unwrap_or_else(|| m.id.clone()),
                    "description": m.description,
                })
            })
            .collect();
        json!({
            "currentModeId": session.current_mode,
            "availableModes": available,
        })
    }
}

enum ClientReply {
    Result(Value),
    Cancelled,
    Eof,
}

enum WaitOutcome {
    Responded(Option<String>),
    Cancelled,
    Eof,
}

enum PromptTxOutcome {
    Done {
        stop_reason: &'static str,
        steered: Vec<(Option<Value>, &'static str, Option<UsageCountsSpec>)>,
    },
    Cancelled,
    RpcError {
        msg: String,
        after_gen2_ack: bool,
    },
    Eof,
}

fn rule_matches(rule: &MatchedTurnRule, prompt_text: &str, model: &str) -> bool {
    if let Some(needle) = &rule.prompt_contains
        && !prompt_text.contains(needle)
    {
        return false;
    }
    if let Some(exact) = &rule.prompt_equals
        && prompt_text.trim() != exact.trim()
    {
        return false;
    }
    if let Some(m) = &rule.model
        && model != m
    {
        return false;
    }
    if let Some(prefix) = &rule.model_prefix
        && !model.starts_with(prefix)
    {
        return false;
    }
    true
}

fn required_str(params: &Value, key: &str) -> Result<String, (i64, String, Option<Value>)> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| (-32602, format!("missing required string '{key}'"), None))
}

fn extract_path_list(val: Option<&Value>) -> Vec<PathBuf> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_prompt_text(params: &Value) -> String {
    params
        .get("prompt")
        .and_then(Value::as_array)
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|b| {
                    if b.get("type").and_then(Value::as_str) == Some("text") {
                        b.get("text").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

fn is_cancel_for_session(msg: &Value, session_id: &str) -> bool {
    msg.get("method").and_then(Value::as_str) == Some("session/cancel")
        && msg.pointer("/params/sessionId").and_then(Value::as_str) == Some(session_id)
}

fn extract_steer_prompt(msg: &Value, session_id: &str) -> Option<(Option<Value>, String)> {
    if msg.get("method").and_then(Value::as_str) != Some("session/prompt") {
        return None;
    }
    let params = msg.get("params")?;
    if params.get("sessionId").and_then(Value::as_str) != Some(session_id) {
        return None;
    }
    Some((msg.get("id").cloned(), extract_prompt_text(params)))
}

fn build_quota_exhausted_payload(action: &TurnActionSpec) -> String {
    if let Some(custom) = &action.error_text {
        return custom.clone();
    }
    let mut meta_parts = Vec::new();
    if let Some(ts) = &action.reset_timestamp {
        meta_parts.push(format!("quotaResetTimeStamp:{ts}"));
    }
    if let Some(delay) = &action.reset_delay {
        meta_parts.push(format!("quotaResetDelay:{delay}"));
    }
    let reset_phrase = action
        .resets_in
        .as_deref()
        .map(|d| format!(" Resets in {d}."))
        .unwrap_or_else(|| {
            if meta_parts.is_empty() {
                " Resets in 1h5m.".to_owned()
            } else {
                String::new()
            }
        });
    let meta = if meta_parts.is_empty() {
        String::new()
    } else {
        format!(" metadata:map[{}]", meta_parts.join(" "))
    };
    format!(
        "Error 429, Message: Quota exhausted for model., Status: RESOURCE_EXHAUSTED, Details: [map[@type:type.googleapis.com/google.rpc.ErrorInfo domain:cloudcode-pa.googleapis.com{meta} reason:QUOTA_EXHAUSTED]]{reset_phrase}"
    )
}

fn build_rate_limited_429_payload(action: &TurnActionSpec) -> String {
    if let Some(custom) = &action.error_text {
        return custom.clone();
    }
    let mut clauses = Vec::new();
    if let Some(ts) = &action.reset_timestamp {
        clauses.push(format!("quotaResetTimeStamp: \"{ts}\""));
    }
    if let Some(delay) = &action.reset_delay {
        clauses.push(format!("quotaResetDelay: \"{delay}\""));
    }
    if let Some(retry) = &action.retry_delay {
        clauses.push(format!("retryDelay: \"{retry}\""));
    }
    if let Some(resets) = &action.resets_in {
        clauses.push(format!("Resets in {resets}."));
    }
    if clauses.is_empty() {
        clauses.push("quotaResetDelay: \"120s\"".to_owned());
    }
    format!(
        "RESOURCE_EXHAUSTED (code 429): Individual quota reached. {}",
        clauses.join(" ")
    )
}

fn build_validation_required_payload(action: &TurnActionSpec) -> String {
    if let Some(custom) = &action.error_text {
        return custom.clone();
    }
    let url = action
        .validation_url
        .as_deref()
        .unwrap_or(DEFAULT_VALIDATION_URL);
    let body = json!({
        "error": {
            "code": 403,
            "status": "PERMISSION_DENIED",
            "message": "Verify your account to continue.",
            "details": [
                {
                    "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                    "domain": "cloudcode-pa.googleapis.com",
                    "reason": "VALIDATION_REQUIRED",
                    "metadata": {
                        "validation_url": url,
                    }
                }
            ]
        }
    });
    let pretty = serde_json::to_string_pretty(&body).unwrap_or_default();
    format!(
        "PERMISSION_DENIED (code 403): Verify your account to continue.\nHTTP 403 Forbidden\n\n{pretty}\n"
    )
}

fn capitalize_label(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn write_ndjson(val: &Value) -> io::Result<()> {
    let serialized = serde_json::to_string(val).map_err(io::Error::other)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(serialized.as_bytes())?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

fn send_response(id: &Value, result: &Value) -> io::Result<()> {
    write_ndjson(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
}

fn send_error(
    id: Option<&Value>,
    code: i64,
    message: &str,
    data: Option<&Value>,
) -> io::Result<()> {
    let mut err = Map::new();
    err.insert("code".to_owned(), Value::Number(code.into()));
    err.insert("message".to_owned(), Value::String(message.to_owned()));
    if let Some(d) = data {
        err.insert("data".to_owned(), d.clone());
    }
    let mut frame = Map::new();
    frame.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    frame.insert("id".to_owned(), id.cloned().unwrap_or(Value::Null));
    frame.insert("error".to_owned(), Value::Object(err));
    write_ndjson(&Value::Object(frame))
}

fn send_notification(method: &str, params: &Value) -> io::Result<()> {
    write_ndjson(&json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
    }))
}

fn send_request(id: &Value, method: &str, params: &Value) -> io::Result<()> {
    write_ndjson(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }))
}
