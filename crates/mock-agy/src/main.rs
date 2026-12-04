//! Deterministic standalone mock `agy` binary for integration and E2E testing.

mod acp;
mod cli;
mod db;
mod login;
mod scenario;
mod trace;
mod usage;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Commands, resolve_app_data_dir, resolve_gemini_dir, resolve_user_home_dir};
use crate::scenario::{load_scenario, resolve_effective_version, resolve_trace_file};
use crate::trace::TraceLogger;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code().clamp(0, 255)).unwrap_or(2));
        }
    };

    if cli.version {
        let home = resolve_user_home_dir();
        let scenario = match load_scenario(None, home.as_deref()) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        };
        let version = resolve_effective_version(&scenario);
        let trace = TraceLogger::new(resolve_trace_file(&scenario));
        trace.log_spawn("version", None, None);
        println!("{version}");
        trace.log_exit("version", 0);
        return ExitCode::SUCCESS;
    }

    match cli.command {
        Some(Commands::Usage(_usage_args)) => {
            let home = resolve_user_home_dir();
            let scenario = match load_scenario(None, home.as_deref()) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            };
            let version = resolve_effective_version(&scenario);
            let trace = TraceLogger::new(resolve_trace_file(&scenario));
            usage::run_usage(&scenario, &version, &trace)
        }
        Some(Commands::Acp(acp_args)) => {
            let gemini_dir = resolve_gemini_dir(acp_args.gemini_dir.as_ref())
                .unwrap_or_else(|| PathBuf::from(".gemini"));
            let app_data_dir = resolve_app_data_dir(acp_args.app_data_dir.as_deref());
            let home = resolve_user_home_dir();
            let scenario = match load_scenario(Some(&gemini_dir), home.as_deref()) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            };
            let version = resolve_effective_version(&scenario);
            let trace = TraceLogger::new(resolve_trace_file(&scenario));

            if acp_args.login {
                login::run_login(&scenario, &gemini_dir, &app_data_dir, &trace)
            } else {
                acp::run_acp_server(scenario, version, gemini_dir, app_data_dir, trace)
            }
        }
        None => {
            eprintln!("Usage: agy [--version] <usage --json | acp [OPTIONS]>");
            ExitCode::from(2)
        }
    }
}
