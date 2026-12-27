//! Single-binary entrypoint for `agy-acp-proxy`.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod cli;
mod commands;
mod common;

use std::io::Write as _;
use std::process::ExitCode;
use std::time::Duration;

use agy_proxy_runtime::check_current_env_not_recursive;
use clap::Parser as _;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Commands};
use crate::common::CliExitError;

fn main() -> ExitCode {
    // 1. Fail-fast self-recursion guard BEFORE initializing Tokio, tracing, or parsing args.
    if let Err(err) = check_current_env_not_recursive() {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "Error: {err}");
        let _ = stderr.flush();
        return ExitCode::from(1);
    }

    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let code = u8::try_from(err.exit_code()).unwrap_or(2);
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    // 2. Enforce strict `stdout` purity (`acp` JSON-RPC / `usage --json`) via stderr-only panic
    //    hook and stderr-only tracing filtered to `warn` by default.
    let default_log_level = match &cli.command {
        Commands::Acp(_) | Commands::Usage(_) => {
            install_stderr_panic_hook();
            "warn"
        }
        Commands::Daemon(_) => "info",
        _ => "warn",
    };
    init_stderr_tracing(default_log_level);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "Error: failed to initialize async runtime: {err}");
            return ExitCode::from(1);
        }
    };

    let is_acp_command = matches!(&cli.command, Commands::Acp(_));
    let exit_code = match rt.block_on(dispatch(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if let Some(exit_err) = err.downcast_ref::<CliExitError>() {
                if !exit_err.message.is_empty() {
                    let mut stderr = std::io::stderr().lock();
                    if exit_err.prefix_error {
                        let _ = writeln!(stderr, "Error: {}", exit_err.message);
                    } else {
                        let _ = writeln!(stderr, "{}", exit_err.message);
                    }
                    let _ = stderr.flush();
                }
                ExitCode::from(exit_err.code)
            } else {
                let mut stderr = std::io::stderr().lock();
                let _ = writeln!(stderr, "Error: {err:#}");
                let _ = stderr.flush();
                ExitCode::from(1)
            }
        }
    };

    if is_acp_command {
        // `tokio::io::stdin()` runs an uninterruptible blocking read on Tokio's blocking pool.
        // When `agy-acp-proxy acp` exits via `DrainAndExit` or self-retirement while the parent
        // host (e.g. T3 Code) still keeps stdin open, `Runtime::drop()` would otherwise block
        // indefinitely waiting for that stdin thread. All sessions, upstream children, IPC links,
        // and stdout frames are already torn down before `dispatch()` returns.
        rt.shutdown_timeout(Duration::from_millis(50));
    }

    exit_code
}

async fn dispatch(cli: Cli) -> anyhow::Result<()> {
    let data_dir = cli.data_dir.as_deref();
    match cli.command {
        Commands::Acp(mut args) => {
            if let Some(log_file) = cli.log_file
                && !args
                    .raw_args
                    .iter()
                    .any(|a| a == "--log-file" || a.to_string_lossy().starts_with("--log-file="))
            {
                let mut prefixed = Vec::with_capacity(args.raw_args.len() + 2);
                prefixed.push(std::ffi::OsString::from("--log-file"));
                prefixed.push(log_file.into_os_string());
                prefixed.extend(args.raw_args);
                args.raw_args = prefixed;
            }
            commands::acp::run(args, data_dir).await
        }
        Commands::Daemon(args) => commands::daemon::run(args, data_dir).await,
        Commands::Ui(args) => commands::ui::run(args, data_dir).await,
        Commands::Usage(args) => commands::usage::run(args, data_dir).await,
        Commands::Accounts(args) => commands::accounts::run(args, data_dir).await,
        Commands::Config(args) => commands::config::run(args, data_dir).await,
        Commands::InstallShim(args) => commands::install_shim::run(args, data_dir).await,
        Commands::Doctor(args) => commands::doctor::run(args, data_dir).await,
    }
}

fn install_stderr_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "agy-acp-proxy panic: {info}");
        let _ = stderr.flush();
    }));
}

fn init_stderr_tracing(default_level: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}
