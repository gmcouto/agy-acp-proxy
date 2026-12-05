//! Optional NDJSON trace logging for test assertions.
//!
//! Note: `proxy_env` in `spawn` trace entries records raw proxy environment
//! variables (including synthetic test credentials) strictly for dev/test
//! assertions in `mock-agy`; this binary is never active in production.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{Value, json};

/// Appends structured NDJSON invocation and RPC records to `trace_file`.
#[derive(Debug, Clone)]
pub struct TraceLogger {
    path: Option<PathBuf>,
}

impl TraceLogger {
    /// Creates a new trace logger targeting `path` if specified.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }

    /// Logs process startup arguments, isolation directories, and exact-case proxy env vars.
    ///
    /// Raw proxy environment tracing (`proxy_env`) is strictly dev/test-only for
    /// synthetic test credentials and cross-platform casing assertions; `mock-agy`
    /// is never active in production.
    pub fn log_spawn(&self, mode: &str, gemini_dir: Option<&Path>, app_data_dir: Option<&str>) {
        let Some(path) = &self.path else {
            return;
        };
        let args: Vec<String> = std::env::args().collect();
        // Collect exact-case keys via `std::env::vars()` because `std::env::var` is
        // case-insensitive on Windows and would falsely return `HTTP_PROXY` for `http_proxy`.
        let env_map: HashMap<String, String> = std::env::vars().collect();
        let exact_env = |key: &str| env_map.get(key).cloned();
        let entry = json!({
            "timestamp": Utc::now().to_rfc3339(),
            "event": "spawn",
            "pid": std::process::id(),
            "mode": mode,
            "args": args,
            "gemini_dir": gemini_dir.map(|p| p.to_string_lossy().into_owned()),
            "app_data_dir": app_data_dir,
            "env_gemini_home": std::env::var("GEMINI_HOME").ok(),
            "env_tmp": std::env::var("TMP").ok(),
            "env_proxy_active": std::env::var("AGY_ACP_PROXY_ACTIVE").ok(),
            "proxy_env": {
                "HTTP_PROXY": exact_env("HTTP_PROXY"),
                "HTTPS_PROXY": exact_env("HTTPS_PROXY"),
                "ALL_PROXY": exact_env("ALL_PROXY"),
                "NO_PROXY": exact_env("NO_PROXY"),
                "http_proxy": exact_env("http_proxy"),
                "https_proxy": exact_env("https_proxy"),
                "all_proxy": exact_env("all_proxy"),
                "no_proxy": exact_env("no_proxy"),
                "AGY_CA_CERT": exact_env("AGY_CA_CERT"),
            },
        });
        Self::append_line(path, &entry);
    }

    /// Logs an inbound JSON-RPC request or notification method without token data.
    pub fn log_rpc(
        &self,
        method: &str,
        id: Option<&Value>,
        session_id: Option<&str>,
        model: Option<&str>,
    ) {
        let Some(path) = &self.path else {
            return;
        };
        let entry = json!({
            "timestamp": Utc::now().to_rfc3339(),
            "event": "rpc",
            "pid": std::process::id(),
            "method": method,
            "id": id,
            "session_id": session_id,
            "model": model,
        });
        Self::append_line(path, &entry);
    }

    /// Logs process exit code for spawn count verification.
    pub fn log_exit(&self, mode: &str, code: i32) {
        let Some(path) = &self.path else {
            return;
        };
        let entry = json!({
            "timestamp": Utc::now().to_rfc3339(),
            "event": "exit",
            "pid": std::process::id(),
            "mode": mode,
            "code": code,
        });
        Self::append_line(path, &entry);
    }

    fn append_line(path: &Path, entry: &Value) {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let Ok(mut line) = serde_json::to_string(entry) else {
            return;
        };
        line.push('\n');
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = file.write_all(line.as_bytes());
        }
    }
}
