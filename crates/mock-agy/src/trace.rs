//! Optional non-secret NDJSON trace logging for test assertions.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{Value, json};

/// Appends structured non-secret NDJSON invocation and RPC records to `trace_file`.
#[derive(Debug, Clone)]
pub struct TraceLogger {
    path: Option<PathBuf>,
}

impl TraceLogger {
    /// Creates a new trace logger targeting `path` if specified.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }

    /// Logs process startup arguments and non-secret isolation directories.
    pub fn log_spawn(&self, mode: &str, gemini_dir: Option<&Path>, app_data_dir: Option<&str>) {
        let Some(path) = &self.path else {
            return;
        };
        let args: Vec<String> = std::env::args().collect();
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
