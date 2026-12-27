//! Command-line argument parsing and environment path helpers for `mock-agy`.

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand};

/// Default Antigravity application data subdirectory beneath `--gemini-dir`.
pub const DEFAULT_APP_DATA_DIR: &str = "antigravity-acp";

/// Top-level CLI entrypoint mirroring Google Antigravity CLI (`agy`) flags.
#[derive(Debug, Parser)]
#[command(
    name = "agy",
    disable_version_flag = true,
    about = "Deterministic mock agy binary"
)]
pub struct Cli {
    /// Print configured version string and exit.
    #[arg(short = 'V', long = "version", global = true)]
    pub version: bool,

    /// Global log file path accepted before `usage` or `acp` (`t3code/antigravityUsageLimits.ts`).
    #[arg(long = "log-file", global = true)]
    pub log_file: Option<PathBuf>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Supported `agy` subcommands simulated by `mock-agy`.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the stdio ACP JSON-RPC server or run interactive `--login`.
    Acp(AcpArgs),
    /// Emit Antigravity usage quota JSON (`>= 1.5.22`) or legacy error (`< 1.5.22`).
    Usage(UsageArgs),
}

/// Arguments accepted by `agy acp`.
#[derive(Debug, Clone, Args)]
pub struct AcpArgs {
    /// Run interactive OAuth `--login` flow instead of starting ACP stdio server.
    #[arg(long)]
    pub login: bool,

    /// Isolated `GEMINI_HOME` profile root.
    #[arg(long = "gemini-dir")]
    pub gemini_dir: Option<PathBuf>,

    /// Subdirectory beneath `--gemini-dir` storing app data (typically `antigravity-acp`).
    #[arg(long = "app-data-dir")]
    pub app_data_dir: Option<String>,

    /// Additional workspace directories passed to `agy acp`.
    #[arg(long = "add-dir", action = ArgAction::Append)]
    pub add_dir: Vec<PathBuf>,

    /// Agent mode or profile name.
    #[arg(long)]
    pub agent: Option<String>,

    /// Enable sandbox mode flag.
    #[arg(long)]
    pub sandbox: bool,

    /// Enable dangerous skip-permissions mode flag.
    #[arg(long = "dangerously-skip-permissions")]
    pub dangerously_skip_permissions: bool,

    /// Optional CLI log file flag accepted for drop-in compatibility.
    #[arg(long = "cli_log_file")]
    pub cli_log_file: Option<PathBuf>,

    /// Optional IDE MCP port accepted for drop-in compatibility.
    #[arg(long = "ide-mcp-port")]
    pub ide_mcp_port: Option<u16>,

    /// Optional model override flag accepted for drop-in compatibility.
    #[arg(long)]
    pub model: Option<String>,

    /// Extra trailing positional or forwarded flags.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub extra: Vec<String>,
}

/// Arguments accepted by `agy usage`.
#[derive(Debug, Clone, Args)]
pub struct UsageArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

    /// Extra trailing flags.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub extra: Vec<String>,
}

/// Reads an environment variable if present and non-empty after trimming.
pub fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
}

/// Reads a path environment variable if present and non-empty.
pub fn non_empty_env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
}

/// Resolves the active user home directory (`USERPROFILE` / `HOME`).
///
/// Mirrors `antigravityUsageLimits.ts` where `agy usage --json` inspects
/// `<HOME/USERPROFILE>/.gemini/antigravity-cli/antigravity-oauth-token`.
pub fn resolve_user_home_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        non_empty_env_path("USERPROFILE").or_else(|| non_empty_env_path("HOME"))
    } else {
        non_empty_env_path("HOME").or_else(|| non_empty_env_path("USERPROFILE"))
    }
}

/// Resolves `--gemini-dir` from CLI arg, `GEMINI_HOME`, or `<home>/.gemini`.
pub fn resolve_gemini_dir(cli_gemini_dir: Option<&PathBuf>) -> Option<PathBuf> {
    if let Some(dir) = cli_gemini_dir {
        return Some(dir.clone());
    }
    if let Some(dir) = non_empty_env_path("GEMINI_HOME") {
        return Some(dir);
    }
    resolve_user_home_dir().map(|home| home.join(".gemini"))
}

/// Resolves `--app-data-dir`, defaulting to `antigravity-acp`.
pub fn resolve_app_data_dir(cli_app_data_dir: Option<&str>) -> String {
    cli_app_data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_APP_DATA_DIR)
        .to_owned()
}
