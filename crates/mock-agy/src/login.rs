//! `agy acp --login` interactive OAuth flow simulation.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use crate::scenario::MockScenario;
use crate::trace::TraceLogger;

const DEFAULT_LOGIN_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/auth?response_type=code&client_id=mock&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&state=mockstate123";
const DEFAULT_SETTINGS_JSON: &str = "{\"auth\":{\"type\":\"oauth-personal\"}}\n";

/// Executes interactive `acp --login`, printing the OAuth URL and writing the token on valid stdin input.
pub fn run_login(
    scenario: &MockScenario,
    gemini_dir: &Path,
    app_data_dir: &str,
    trace: &TraceLogger,
) -> ExitCode {
    trace.log_spawn("login", Some(gemini_dir), Some(app_data_dir));

    let login_cfg = scenario.login.as_ref();
    let url = login_cfg
        .and_then(|cfg| cfg.auth_url.as_deref())
        .unwrap_or(DEFAULT_LOGIN_AUTH_URL);

    {
        let mut stdout = io::stdout().lock();
        if writeln!(
            stdout,
            "Open the following link to authenticate the ACP server:\n  {url}"
        )
        .is_err()
            || stdout.flush().is_err()
        {
            trace.log_exit("login", 1);
            return ExitCode::from(1);
        }
    }

    let mut line = String::new();
    let bytes_read = match io::stdin().lock().read_line(&mut line) {
        Ok(n) => n,
        Err(err) => {
            eprintln!("Error: failed to read authorization code: {err}");
            trace.log_exit("login", 1);
            return ExitCode::from(1);
        }
    };

    let trimmed = line.trim();
    if bytes_read == 0 || trimmed.is_empty() {
        eprintln!("Error: authorization code cannot be empty.");
        trace.log_exit("login", 1);
        return ExitCode::from(1);
    }

    if let Some(cfg) = login_cfg
        && (cfg.reject || cfg.reject_codes.iter().any(|bad| bad == trimmed))
    {
        let msg = cfg
            .error_message
            .as_deref()
            .unwrap_or("Error: invalid authorization code.");
        eprintln!("{msg}");
        let exit_code = cfg.exit_code.unwrap_or(1).clamp(1, 255);
        trace.log_exit("login", exit_code);
        return ExitCode::from(u8::try_from(exit_code).unwrap_or(1));
    }

    let profile_dir = gemini_dir.join(app_data_dir);
    if let Err(err) = write_login_artifacts(&profile_dir, login_cfg, scenario.auth_email.as_deref())
    {
        eprintln!("Error: failed to persist mock login state: {err}");
        trace.log_exit("login", 1);
        return ExitCode::from(1);
    }

    trace.log_exit("login", 0);
    ExitCode::SUCCESS
}

fn write_login_artifacts(
    profile_dir: &Path,
    login_cfg: Option<&crate::scenario::LoginScenarioConfig>,
    auth_email: Option<&str>,
) -> io::Result<()> {
    fs::create_dir_all(profile_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(profile_dir, fs::Permissions::from_mode(0o700));
    }

    let settings_path = profile_dir.join("settings.json");
    fs::write(&settings_path, DEFAULT_SETTINGS_JSON)?;

    let token_content = login_cfg
        .and_then(|cfg| cfg.token_content.as_deref())
        .unwrap_or("mock-oauth-token\n");
    let token_path = profile_dir.join("antigravity-oauth-token");
    fs::write(&token_path, token_content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600));
    }

    if let Some(email) = login_cfg
        .and_then(|cfg| cfg.email.as_deref())
        .or(auth_email)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let log_dir = profile_dir.join("log");
        fs::create_dir_all(&log_dir)?;
        let log_path = log_dir.join("acp-login-mock.log");
        let content = format!(
            "I1204 11:00:20.502616 180 browser.go:167] consumerOAuth: authenticated successfully as {email}\n\
             I1204 11:00:20.502616 180 server_oauth.go:221] applyAuthResult: email={email}, authMethod=consumer, quotaProject=\n"
        );
        fs::write(&log_path, content)?;
    }

    Ok(())
}
