//! `agy usage --json` simulation matching `t3code/antigravityUsageLimits.ts`.

use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use serde_json::{Value, json};

use crate::cli::resolve_user_home_dir;
use crate::scenario::{
    MockScenario, UsageBucketSpec, UsageErrorSpec, UsageGroupSpec, is_version_below,
};
use crate::trace::TraceLogger;

/// Executes the `usage` subcommand and returns the process exit code.
pub fn run_usage(scenario: &MockScenario, version: &str, trace: &TraceLogger) -> ExitCode {
    let home = resolve_user_home_dir();
    trace.log_spawn("usage", None, None);

    if is_version_below(version, (1, 5, 22)) {
        eprint!(
            "Error: unexpected argument \"usage\".\n\
             Prompts are read only from -p/--print, -i/--prompt-interactive, or stdin, so this argument would have been ignored.\n"
        );
        trace.log_exit("usage", 2);
        return ExitCode::from(2);
    }

    let Some(home_dir) = home else {
        eprintln!("Error: Please sign in to view account usage.");
        trace.log_exit("usage", 1);
        return ExitCode::from(1);
    };

    let cli_dir = home_dir.join(".gemini").join("antigravity-cli");
    let allow_unified = std::env::var("AGY_UNIFIED_LOGIN")
        .ok()
        .map(|val| {
            matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "" | "1" | "true" | "on"
            )
        })
        .unwrap_or(true);
    let unified_marker = cli_dir.join("antigravity-oauth-token-unified-session");
    let token_path = if allow_unified && unified_marker.exists() {
        cli_dir.join("antigravity-oauth-token-unified")
    } else {
        cli_dir.join("antigravity-oauth-token")
    };
    if !token_path.is_file() {
        eprintln!("Error: Please sign in to view account usage.");
        trace.log_exit("usage", 1);
        return ExitCode::from(1);
    }

    let token_override = if !scenario.usage_by_token.is_empty() {
        fs::read_to_string(&token_path)
            .ok()
            .and_then(|raw| scenario.usage_by_token.get(raw.trim()))
    } else {
        None
    };

    let effective_error = token_override
        .and_then(|o| o.usage_error.as_ref())
        .or(scenario.usage_error.as_ref());
    if let Some(err) = effective_error {
        return emit_usage_error(err, trace);
    }

    let payload = if let Some(raw_output) = token_override
        .and_then(|o| o.usage_output.as_ref())
        .or(scenario.usage_output.as_ref())
    {
        raw_output.clone()
    } else {
        let groups = token_override
            .and_then(|o| o.usage_groups.as_ref())
            .or(scenario.usage_groups.as_ref())
            .cloned()
            .unwrap_or_else(default_usage_groups);
        build_usage_cli_output(&groups)
    };

    let effective_rewrite = token_override
        .and_then(|o| o.usage_rewrite_token.as_deref())
        .or(scenario.usage_rewrite_token.as_deref());
    if let Some(new_token) = effective_rewrite {
        let tmp_path = token_path.with_extension(format!("mock-refresh-{}", std::process::id()));
        if fs::write(&tmp_path, new_token).is_err() || fs::rename(&tmp_path, &token_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            eprintln!("Error: failed to simulate OAuth token refresh in usage-home");
            trace.log_exit("usage", 1);
            return ExitCode::from(1);
        }
    }

    match serde_json::to_string(&payload) {
        Ok(line) => {
            let mut stdout = io::stdout().lock();
            if writeln!(stdout, "{line}").is_err() || stdout.flush().is_err() {
                trace.log_exit("usage", 1);
                return ExitCode::from(1);
            }
            trace.log_exit("usage", 0);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: failed to serialize mock usage output: {err}");
            trace.log_exit("usage", 1);
            ExitCode::from(1)
        }
    }
}

fn emit_usage_error(err: &UsageErrorSpec, trace: &TraceLogger) -> ExitCode {
    if let Some(stdout_msg) = &err.stdout {
        println!("{stdout_msg}");
    }
    if let Some(stderr_msg) = &err.stderr {
        eprintln!("{stderr_msg}");
    }
    let code = u8::try_from(err.exit_code.clamp(1, 255)).unwrap_or(1);
    trace.log_exit("usage", i32::from(code));
    ExitCode::from(code)
}

fn build_usage_cli_output(groups: &[UsageGroupSpec]) -> Value {
    json!({
        "conversation_id": "",
        "status": "SUCCESS",
        "response": "",
        "command": {
            "name": "usage",
            "data": {
                "groups": groups,
            }
        }
    })
}

fn default_usage_groups() -> Vec<UsageGroupSpec> {
    vec![
        UsageGroupSpec {
            name: "Gemini Models".to_owned(),
            buckets: vec![
                UsageBucketSpec {
                    id: "gemini-weekly".to_owned(),
                    name: Some("Weekly Limit Remaining".to_owned()),
                    window: Some("weekly".to_owned()),
                    remaining_fraction: 0.4327886402606964,
                    reset_time: "2026-12-08T06:54:52Z".to_owned(),
                },
                UsageBucketSpec {
                    id: "gemini-5h".to_owned(),
                    name: Some("Five Hour Limit Remaining".to_owned()),
                    window: Some("5h".to_owned()),
                    remaining_fraction: 0.85,
                    reset_time: "2026-12-08T01:00:00Z".to_owned(),
                },
            ],
        },
        UsageGroupSpec {
            name: "Claude and GPT models".to_owned(),
            buckets: vec![UsageBucketSpec {
                id: "3p-5h".to_owned(),
                name: Some("Five Hour Limit Remaining".to_owned()),
                window: Some("5h".to_owned()),
                remaining_fraction: 1.0,
                reset_time: "1970-01-01T00:00:00Z".to_owned(),
            }],
        },
    ]
}
