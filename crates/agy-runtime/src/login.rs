//! Headless interactive `agy acp --login` runner with strict Google OAuth URL and
//! authorization code/callback validation (zero secret logging).

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::time::SystemTime;

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, AuthorizationUrlKind, ParsedGoogleOAuthUrl, ProxyRuntimeConfig,
    parse_google_oauth_authorization_url, validate_oauth_submission_for_flow,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStderr, ChildStdout};
use tokio::task::JoinHandle;

#[cfg(test)]
use crate::env::build_spawn_env_from_process;
use crate::env::{EnvMode, build_spawn_env_for_platform};
use crate::error::RuntimeError;
use crate::process::{DEFAULT_SHUTDOWN_GRACE, ManagedAgyProcess};
use crate::temp_dir::{IsolatedTempDir, is_reparse_or_symlink};

/// Single-line prefix emitted by some `agy` builds before the Google OAuth URL.
pub const ANTIGRAVITY_AUTH_STDOUT_PREFIX: &str =
    "Open the following link to authenticate the ACP server: ";
const MAX_LOGIN_LINE_BYTES: usize = 32 * 1024;
/// Default startup timeout awaiting the Google authorization URL on `agy --login` stdout.
pub const DEFAULT_LOGIN_URL_TIMEOUT: Duration = Duration::from_secs(90);
/// Default completion timeout after submitting an OAuth code or callback URL to stdin.
pub const DEFAULT_LOGIN_COMPLETE_TIMEOUT: Duration = Duration::from_secs(90);

/// Parses a single stdout line emitted by `agy acp --login`.
///
/// Handles both 2-space-indented standalone URLs (observed in live `agy 1.5.16`) and
/// `ANTIGRAVITY_AUTH_STDOUT_PREFIX`-prefixed lines, strictly validating the URL in `Code` mode.
/// Returns `None` for non-URL prompt lines. Never logs the URL, `state`, or code.
pub fn extract_oauth_url_from_login_line(
    line: &str,
) -> Option<Result<ParsedGoogleOAuthUrl, RuntimeError>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = trimmed
        .strip_prefix(ANTIGRAVITY_AUTH_STDOUT_PREFIX)
        .map(str::trim)
        .unwrap_or(trimmed);

    if !candidate.starts_with("https://accounts.google.com/") {
        return None;
    }

    match parse_google_oauth_authorization_url(candidate, AuthorizationUrlKind::Code) {
        Ok(parsed) => Some(Ok(parsed)),
        Err(err) => Some(Err(RuntimeError::Validation(err))),
    }
}

/// Supervised handle for a running `agy acp --gemini-dir <home> --app-data-dir antigravity-acp --login` process.
///
/// Security invariant: `Debug` and error messages NEVER contain the Google OAuth `authorization_url`,
/// `state`, authorization codes, or callback URLs.
pub struct LoginProcessHandle {
    process: ManagedAgyProcess,
    stdout_reader: Option<BufReader<ChildStdout>>,
    stderr_drain_task: Option<JoinHandle<()>>,
    pending_oauth: Option<ParsedGoogleOAuthUrl>,
}

impl std::fmt::Debug for LoginProcessHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginProcessHandle")
            .field("pid", &self.process.pid())
            .field("has_pending_oauth", &self.pending_oauth.is_some())
            .finish()
    }
}

/// Spawns `agy acp --gemini-dir <gemini_home> --app-data-dir antigravity-acp --login` inside an
/// isolated environment (`DISPLAY`/`WAYLAND_DISPLAY`/`BROWSER`/Google vars stripped, isolated
/// per-process temp dir).
pub fn spawn_login_process(
    executable: &Path,
    gemini_home: &Path,
    tmp_root: &Path,
    extra_args: &[OsString],
    proxy: Option<&ProxyRuntimeConfig>,
) -> Result<LoginProcessHandle, RuntimeError> {
    let base_env: Vec<(String, String)> = std::env::vars().collect();
    spawn_login_process_with_env(
        executable,
        gemini_home,
        tmp_root,
        &base_env,
        extra_args,
        proxy,
    )
}

/// Spawns `agy acp --gemini-dir <home> --app-data-dir antigravity-acp --login` using an explicit
/// `base_env` snapshot (for isolated daemon and test environments) and returns a supervised
/// [`LoginProcessHandle`].
pub fn spawn_login_process_with_env(
    executable: &Path,
    gemini_home: &Path,
    tmp_root: &Path,
    base_env: &[(String, String)],
    extra_args: &[OsString],
    proxy: Option<&ProxyRuntimeConfig>,
) -> Result<LoginProcessHandle, RuntimeError> {
    let isolated_temp = IsolatedTempDir::create(tmp_root)?;
    let env = build_spawn_env_for_platform(
        base_env.iter().cloned(),
        EnvMode::Login {
            gemini_home,
            temp_dir: isolated_temp.path(),
        },
        proxy,
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    );

    let mut args: Vec<OsString> = Vec::with_capacity(6 + extra_args.len());
    args.push(OsString::from("acp"));
    args.push(OsString::from("--gemini-dir"));
    args.push(gemini_home.as_os_str().to_os_string());
    args.push(OsString::from("--app-data-dir"));
    args.push(OsString::from(ANTIGRAVITY_APP_DATA_DIR));
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--login") {
        args.push(OsString::from("--login"));
    }

    let cwd = isolated_temp.path().to_path_buf();
    let mut process = ManagedAgyProcess::spawn(executable, args, &cwd, env, isolated_temp)?;
    let stdout_reader = process.take_stdout().map(BufReader::new);
    let stderr_drain_task = process.take_stderr().map(spawn_silent_stderr_drain);

    Ok(LoginProcessHandle {
        process,
        stdout_reader,
        stderr_drain_task,
        pending_oauth: None,
    })
}

impl LoginProcessHandle {
    /// Returns the child OS PID.
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    /// Returns the validated pending [`ParsedGoogleOAuthUrl`] once received from stdout.
    pub fn pending_oauth(&self) -> Option<&ParsedGoogleOAuthUrl> {
        self.pending_oauth.as_ref()
    }

    /// Reads stdout lines until a valid Google OAuth authorization URL arrives or `timeout` elapses.
    pub async fn await_authorization_url(
        &mut self,
        timeout: Duration,
    ) -> Result<ParsedGoogleOAuthUrl, RuntimeError> {
        self.await_authorization_url_with_line_hook(timeout, |_| {})
            .await
    }

    /// Variant of [`Self::await_authorization_url`] invoking `on_line` for each stdout line read
    /// (after validating any OAuth URL line, so callers like `acp --login` can forward safe prompt
    /// output cleanly).
    pub async fn await_authorization_url_with_line_hook<F>(
        &mut self,
        timeout: Duration,
        mut on_line: F,
    ) -> Result<ParsedGoogleOAuthUrl, RuntimeError>
    where
        F: FnMut(&str),
    {
        if let Some(existing) = &self.pending_oauth {
            return Ok(existing.clone());
        }
        let Some(reader) = self.stdout_reader.as_mut() else {
            return Err(RuntimeError::LoginError {
                message: "login process stdout pipe is unavailable".to_owned(),
            });
        };

        let result = tokio::time::timeout(timeout, async {
            loop {
                let Some(line) = read_bounded_line(reader, MAX_LOGIN_LINE_BYTES).await? else {
                    return Err(RuntimeError::LoginError {
                        message: "agy --login exited before emitting a Google sign-in URL"
                            .to_owned(),
                    });
                };
                if let Some(extracted) = extract_oauth_url_from_login_line(&line) {
                    let parsed = extracted?;
                    on_line(&line);
                    return Ok(parsed);
                }
                on_line(&line);
            }
        })
        .await;

        match result {
            Ok(Ok(parsed)) => {
                self.pending_oauth = Some(parsed.clone());
                Ok(parsed)
            }
            Ok(Err(err)) => {
                let _ = self.process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                Err(err)
            }
            Err(_) => {
                let _ = self.process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                Err(RuntimeError::LoginError {
                    message: "timed out waiting for Google sign-in URL from agy --login".to_owned(),
                })
            }
        }
    }

    /// Strictly validates `code_or_url` against the pending OAuth flow and writes it to `agy`'s
    /// stdin followed by `\n`, then closes stdin.
    pub async fn submit_code_or_callback(&mut self, code_or_url: &str) -> Result<(), RuntimeError> {
        let pending = self
            .pending_oauth
            .as_ref()
            .ok_or_else(|| RuntimeError::LoginError {
                message: "cannot submit OAuth code before receiving Google authorization URL"
                    .to_owned(),
            })?;
        let validated = validate_oauth_submission_for_flow(pending, code_or_url)?;

        let Some(mut stdin) = self.process.take_stdin() else {
            return Err(RuntimeError::LoginError {
                message: "login process stdin pipe already closed".to_owned(),
            });
        };

        let line = format!("{validated}\n");
        stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|err| RuntimeError::LoginError {
                message: format!("failed to write OAuth submission to agy stdin: {err}"),
            })?;
        stdin
            .flush()
            .await
            .map_err(|err| RuntimeError::LoginError {
                message: format!("failed to flush OAuth submission to agy stdin: {err}"),
            })?;
        drop(stdin);
        Ok(())
    }

    /// Drains remaining stdout lines and waits for `agy --login` to exit with status `0`.
    pub async fn wait_for_completion(self, timeout: Duration) -> Result<(), RuntimeError> {
        self.wait_for_completion_with_line_hook(timeout, |_| {})
            .await
    }

    /// Variant of [`Self::wait_for_completion`] invoking `on_line` for each remaining stdout line.
    pub async fn wait_for_completion_with_line_hook<F>(
        mut self,
        timeout: Duration,
        mut on_line: F,
    ) -> Result<(), RuntimeError>
    where
        F: FnMut(&str),
    {
        let mut reader_opt = self.stdout_reader.take();
        let wait_fut = async {
            if let Some(reader) = reader_opt.as_mut() {
                while let Some(line) = read_bounded_line(reader, MAX_LOGIN_LINE_BYTES).await? {
                    on_line(&line);
                }
            }
            self.process.wait().await
        };

        let status = match tokio::time::timeout(timeout, wait_fut).await {
            Ok(Ok(status)) => status,
            Ok(Err(err)) => {
                let _ = self.process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                return Err(err);
            }
            Err(_) => {
                let _ = self.process.graceful_shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                return Err(RuntimeError::LoginError {
                    message: "timed out waiting for agy --login to finish authentication"
                        .to_owned(),
                });
            }
        };

        if let Some(task) = self.stderr_drain_task.take() {
            let _ = task.await;
        }

        if !status.success() {
            return Err(RuntimeError::LoginError {
                message: format!(
                    "agy --login exited with non-zero status ({})",
                    status
                        .code()
                        .map_or_else(|| "signal".to_owned(), |c| c.to_string())
                ),
            });
        }

        Ok(())
    }

    /// Cancels an active `--login` child process cleanly and retires its isolated temp directory.
    pub async fn cancel(mut self) -> Result<(), RuntimeError> {
        let _ = self
            .process
            .graceful_shutdown(DEFAULT_SHUTDOWN_GRACE)
            .await?;
        if let Some(task) = self.stderr_drain_task.take() {
            let _ = task.await;
        }
        Ok(())
    }
}

fn spawn_silent_stderr_drain(mut stderr: ChildStderr) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, RuntimeError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(RuntimeError::Io)?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let to_take = pos + 1;
            if line.len() + to_take > max_bytes {
                return Err(RuntimeError::LoginError {
                    message: "agy --login output line exceeded maximum allowed byte limit"
                        .to_owned(),
                });
            }
            line.extend_from_slice(&available[..pos]);
            reader.consume(to_take);
            break;
        }

        if line.len() + available.len() > max_bytes {
            return Err(RuntimeError::LoginError {
                message: "agy --login output line exceeded maximum allowed byte limit".to_owned(),
            });
        }
        line.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

const MAX_LOG_EMAIL_SCAN_BYTES: u64 = 64 * 1024;
const MAX_LOG_FILES_PER_DIR: usize = 3;

/// Extracts a validated email address from a single plaintext `agy` login stdout line or runtime
/// log line (matching `applyAuthResult: email=...`, `authenticated successfully as ...`, and
/// `authenticated as ...`). Never logs the extracted email.
pub fn extract_email_from_agy_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();

    if let Some(pos) = lower.find("applyauthresult:") {
        let after = &lower[pos..];
        if let Some(email_rel) = after.find("email=") {
            let start = pos + email_rel + "email=".len();
            if let Some(parsed) = parse_email_token_prefix(&line[start..]) {
                return Some(parsed);
            }
        }
    }

    for marker in ["authenticated successfully as ", "authenticated as "] {
        if let Some(pos) = lower.find(marker) {
            let start = pos + marker.len();
            if let Some(parsed) = parse_email_token_prefix(&line[start..]) {
                return Some(parsed);
            }
        }
    }

    None
}

/// Scans only plaintext `agy` runtime/login log files under `account_home` (newest 3 files per
/// directory, bounded at 64 KiB each, rejecting symlinks/junctions) to discover the signed-in
/// Google email address without ever touching `antigravity-oauth-token` or `acp_token.json`.
pub fn discover_email_from_account_logs(account_home: &Path) -> Option<String> {
    if is_reparse_or_symlink(account_home) {
        return None;
    }

    let search_dirs: &[(&[&str], &[&str])] = &[
        (
            &[ANTIGRAVITY_APP_DATA_DIR, "log"],
            &["acp-login-", "acp-server-"],
        ),
        (
            &["usage-home", ".gemini", "antigravity-cli", "log"],
            &["cli-"],
        ),
    ];

    for (segments, prefixes) in search_dirs {
        let Some(log_dir) = resolve_safe_subdir(account_home, segments) else {
            continue;
        };
        if let Some(email) = scan_log_dir_for_email(&log_dir, prefixes) {
            return Some(email);
        }
    }

    None
}

fn resolve_safe_subdir(base: &Path, segments: &[&str]) -> Option<PathBuf> {
    let mut current = base.to_path_buf();
    for segment in segments {
        current.push(segment);
        if is_reparse_or_symlink(&current) {
            return None;
        }
        let Ok(meta) = fs::symlink_metadata(&current) else {
            return None;
        };
        if !meta.file_type().is_dir() {
            return None;
        }
    }
    Some(current)
}

fn scan_log_dir_for_email(log_dir: &Path, prefixes: &[&str]) -> Option<String> {
    struct CandidateLog {
        name: String,
        modified: SystemTime,
        path: PathBuf,
    }

    let Ok(entries) = fs::read_dir(log_dir) else {
        return None;
    };

    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if is_reparse_or_symlink(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        let matches_prefix = prefixes.iter().any(|p| lower.starts_with(p));
        if !matches_prefix || !lower.ends_with(".log") {
            continue;
        }
        candidates.push(CandidateLog {
            name,
            modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            path,
        });
    }

    // Prefer newer file mtime first, then embedded `YYYYMMDD_HHMMSS` filename timestamp, then name.
    candidates.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| log_timestamp_key(&b.name).cmp(&log_timestamp_key(&a.name)))
            .then_with(|| b.name.cmp(&a.name))
    });

    for candidate in candidates.into_iter().take(MAX_LOG_FILES_PER_DIR) {
        if let Some(email) = scan_bounded_log_file_for_email(&candidate.path) {
            return Some(email);
        }
    }

    None
}

fn log_timestamp_key(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    if bytes.len() < 15 {
        return None;
    }
    for i in 0..=bytes.len() - 15 {
        let win = &bytes[i..i + 15];
        if win[8] == b'_'
            && win[..8].iter().all(u8::is_ascii_digit)
            && win[9..].iter().all(u8::is_ascii_digit)
        {
            return std::str::from_utf8(win).ok();
        }
    }
    None
}

fn scan_bounded_log_file_for_email(path: &Path) -> Option<String> {
    if is_reparse_or_symlink(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }

    let mut file = File::open(path).ok()?;
    let tail_offset = meta.len().saturating_sub(MAX_LOG_EMAIL_SCAN_BYTES);
    if tail_offset > 0 && file.seek(SeekFrom::Start(tail_offset)).is_err() {
        return None;
    }
    let mut limited = file.take(MAX_LOG_EMAIL_SCAN_BYTES);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);

    for line in text.lines().rev() {
        if let Some(email) = extract_email_from_agy_line(line) {
            return Some(email);
        }
    }

    None
}

fn parse_email_token_prefix(raw: &str) -> Option<String> {
    let trimmed_start = raw
        .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\'' || c == '"' || c == '`');
    let end = trimmed_start
        .find(|c: char| {
            c.is_ascii_whitespace()
                || matches!(c, ',' | ';' | ')' | ']' | '>' | '<' | '"' | '\'' | '`')
        })
        .unwrap_or(trimmed_start.len());
    let candidate = trimmed_start[..end].trim_end_matches(['.', '!', '?']);
    if is_valid_discovered_email(candidate) {
        Some(candidate.to_owned())
    } else {
        None
    }
}

fn is_valid_discovered_email(candidate: &str) -> bool {
    if candidate.len() < 3 || candidate.len() > 254 {
        return false;
    }
    if !candidate.bytes().all(|b| {
        (0x21..=0x7e).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b',' | b';')
    }) {
        return false;
    }
    let Some((local, domain)) = candidate.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.contains('@') {
        return false;
    }
    domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_core::DomainValidationError;

    #[test]
    fn extract_oauth_url_handles_indented_and_prefixed_lines_and_rejects_bad_urls() {
        let valid_url = "https://accounts.google.com/o/oauth2/auth?access_type=offline&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&state=secret-state-xyz";

        assert!(extract_oauth_url_from_login_line("Open this link in a browser:").is_none());
        assert!(extract_oauth_url_from_login_line("   ").is_none());

        // Live agy 1.5.16 2-space indented URL.
        let indented = format!("  {valid_url}");
        let parsed_indented = extract_oauth_url_from_login_line(&indented)
            .expect("should match")
            .expect("should validate");
        assert_eq!(parsed_indented.authorization_url, valid_url);
        assert_eq!(parsed_indented.state, "secret-state-xyz");

        // Legacy prefixed format.
        let prefixed = format!("{ANTIGRAVITY_AUTH_STDOUT_PREFIX}{valid_url}");
        let parsed_prefixed = extract_oauth_url_from_login_line(&prefixed)
            .expect("should match")
            .expect("should validate");
        assert_eq!(parsed_prefixed.authorization_url, valid_url);

        // Wrong path or wrong redirect_uri on accounts.google.com must fail cleanly without leaking state.
        let bad_redirect = valid_url.replace(
            "https%3A%2F%2Fantigravity.google%2Foauth-callback",
            "https%3A%2F%2Fevil.example%2Fcb",
        );
        let err = extract_oauth_url_from_login_line(&format!("  {bad_redirect}"))
            .expect("should match accounts.google.com prefix")
            .expect_err("must reject bad redirect_uri");
        assert!(matches!(
            err,
            RuntimeError::Validation(DomainValidationError::InvalidQueryParameters)
        ));
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains("secret-state-xyz"));
        assert!(!rendered.contains(&bad_redirect));
    }

    #[tokio::test]
    async fn login_handle_awaits_url_validates_submission_and_completes() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let work_dir = root.path().join("work");
        std::fs::create_dir_all(&work_dir).expect("mkdir work");

        let iso = IsolatedTempDir::create_with_policy(
            &tmp_root,
            crate::error::RetryPolicy {
                max_attempts: 40,
                delay: Duration::from_millis(25),
            },
        )
        .unwrap();
        let env = build_spawn_env_from_process(
            EnvMode::Login {
                gemini_home: &work_dir,
                temp_dir: iso.path(),
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) = (
            "powershell",
            vec![
                "-NoProfile",
                "-Command",
                "Write-Output 'Open this link:'; Write-Output '  https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&state=flow-xyz'; $line = [Console]::In.ReadLine(); if ($line -eq '4/0AvalidCode') { exit 0 } else { exit 2 }",
            ],
        );
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = (
            "sh",
            vec![
                "-c",
                "printf 'Open this link:\\n  https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%%3A%%2F%%2Fantigravity.google%%2Foauth-callback&state=flow-xyz\\n'; IFS= read -r line; if [ \"$line\" = '4/0AvalidCode' ]; then exit 0; else exit 2; fi",
            ],
        );

        let mut process =
            ManagedAgyProcess::spawn(Path::new(exe), args, &work_dir, env, iso).expect("spawn");
        let stdout_reader = process.take_stdout().map(BufReader::new);
        let stderr_drain_task = process.take_stderr().map(spawn_silent_stderr_drain);
        let mut handle = LoginProcessHandle {
            process,
            stdout_reader,
            stderr_drain_task,
            pending_oauth: None,
        };

        let parsed = handle
            .await_authorization_url(Duration::from_secs(10))
            .await
            .expect("await auth url");
        assert_eq!(parsed.state, "flow-xyz");

        // Flow state mismatch rejected before writing stdin.
        let bad_cb =
            "https://antigravity.google/oauth-callback?state=wrong-state&code=4%2F0AvalidCode";
        let err = handle
            .submit_code_or_callback(bad_cb)
            .await
            .expect_err("mismatched callback state must fail");
        assert!(matches!(
            err,
            RuntimeError::Validation(DomainValidationError::FlowMismatch)
        ));

        // Valid code passes and completes with exit status 0.
        handle
            .submit_code_or_callback("  4/0AvalidCode ")
            .await
            .expect("submit valid code");
        handle
            .wait_for_completion(Duration::from_secs(10))
            .await
            .expect("wait login completion");
    }

    #[tokio::test]
    async fn await_authorization_url_terminates_child_on_malformed_google_url() {
        let root = tempfile::tempdir().expect("tempdir");
        let tmp_root = root.path().join("tmp");
        let work_dir = root.path().join("work");
        std::fs::create_dir_all(&work_dir).expect("mkdir work");

        let iso = IsolatedTempDir::create_with_policy(
            &tmp_root,
            crate::error::RetryPolicy {
                max_attempts: 40,
                delay: Duration::from_millis(25),
            },
        )
        .unwrap();
        let iso_path = iso.path().to_path_buf();
        let env = build_spawn_env_from_process(
            EnvMode::Login {
                gemini_home: &work_dir,
                temp_dir: &iso_path,
            },
            None,
        );

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) = (
            "powershell",
            vec![
                "-NoProfile",
                "-Command",
                "Write-Output '  https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&state=flow-bad'; Start-Sleep -Seconds 30",
            ],
        );
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = (
            "sh",
            vec![
                "-c",
                "printf '  https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%%3A%%2F%%2Fevil.example%%2Fcb&state=flow-bad\\n'; sleep 30",
            ],
        );

        let cwd = iso_path.clone();
        let mut process =
            ManagedAgyProcess::spawn(Path::new(exe), args, &cwd, env, iso).expect("spawn");
        let pid = process.pid();
        let stdout_reader = process.take_stdout().map(BufReader::new);
        let stderr_drain_task = process.take_stderr().map(spawn_silent_stderr_drain);
        let mut handle = LoginProcessHandle {
            process,
            stdout_reader,
            stderr_drain_task,
            pending_oauth: None,
        };

        let err = handle
            .await_authorization_url(Duration::from_secs(10))
            .await
            .expect_err("malformed Google OAuth URL must fail");
        assert!(matches!(
            err,
            RuntimeError::Validation(DomainValidationError::InvalidQueryParameters)
        ));

        assert!(
            !crate::process::test_is_pid_alive(pid),
            "login child pid {pid} should be terminated after malformed OAuth URL"
        );

        for _ in 0..100 {
            if !iso_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !iso_path.exists(),
            "isolated temp dir should be retired after malformed OAuth URL shutdown"
        );
    }

    fn spawn_test_login_handle(
        root: &Path,
        exe: &str,
        args: Vec<&str>,
    ) -> (LoginProcessHandle, std::path::PathBuf, std::path::PathBuf) {
        let tmp_root = root.join("tmp");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&work_dir).expect("mkdir work");

        let iso = IsolatedTempDir::create_with_policy(
            &tmp_root,
            crate::error::RetryPolicy {
                max_attempts: 40,
                delay: Duration::from_millis(25),
            },
        )
        .expect("create isolated temp");
        let iso_path = iso.path().to_path_buf();
        let env = build_spawn_env_from_process(
            EnvMode::Login {
                gemini_home: &work_dir,
                temp_dir: &iso_path,
            },
            None,
        );

        let cwd = iso_path.clone();
        let mut process =
            ManagedAgyProcess::spawn(Path::new(exe), args, &cwd, env, iso).expect("spawn");
        let stdout_reader = process.take_stdout().map(BufReader::new);
        let stderr_drain_task = process.take_stderr().map(spawn_silent_stderr_drain);
        let handle = LoginProcessHandle {
            process,
            stdout_reader,
            stderr_drain_task,
            pending_oauth: None,
        };
        (handle, tmp_root, iso_path)
    }

    async fn assert_temp_retired_and_cleaned(tmp_root: &Path, iso_path: &Path) {
        for _ in 0..80 {
            let has_old = std::fs::read_dir(tmp_root)
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().contains(".old-"));
            if !iso_path.exists() && !has_old {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !iso_path.exists(),
            "isolated temp dir {} should be retired after login shutdown",
            iso_path.display()
        );
        let old_entries: Vec<_> = std::fs::read_dir(tmp_root)
            .expect("read tmp_root")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".old-"))
            .collect();
        assert!(
            old_entries.is_empty(),
            "expected zero .old-* entries in tmp_root, got {old_entries:?}"
        );
    }

    #[tokio::test]
    async fn await_authorization_url_terminates_child_when_stdout_closes_without_url() {
        let root = tempfile::tempdir().expect("tempdir");

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) =
            ("cmd", vec!["/c", "echo Initializing... & exit /b 2"]);
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = (
            "sh",
            vec!["-c", "printf 'Initializing...\\n'; exec >&-; sleep 30"],
        );

        let (mut handle, tmp_root, iso_path) = spawn_test_login_handle(root.path(), exe, args);
        let pid = handle.pid();
        let mut seen_lines = Vec::new();

        let err = handle
            .await_authorization_url_with_line_hook(Duration::from_secs(10), |line| {
                seen_lines.push(line.to_owned());
            })
            .await
            .expect_err("closing stdout without OAuth URL must fail");

        assert!(
            matches!(err, RuntimeError::LoginError { .. }),
            "expected RuntimeError::LoginError, got {err:?}"
        );
        assert!(
            seen_lines.iter().any(|l| l.contains("Initializing")),
            "expected non-URL stdout line before EOF, got {seen_lines:?}"
        );
        assert!(
            !crate::process::test_is_pid_alive(pid),
            "login child pid {pid} should be terminated when stdout closes without OAuth URL"
        );
        assert_temp_retired_and_cleaned(&tmp_root, &iso_path).await;
    }

    #[tokio::test]
    async fn await_authorization_url_terminates_lingering_child_on_timeout() {
        let root = tempfile::tempdir().expect("tempdir");

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) = (
            "cmd",
            vec!["/c", "echo Waiting... & ping -n 30 127.0.0.1 >nul"],
        );
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = ("sh", vec!["-c", "printf 'Waiting...\\n'; sleep 30"]);

        let (mut handle, tmp_root, iso_path) = spawn_test_login_handle(root.path(), exe, args);
        let pid = handle.pid();

        let err = handle
            .await_authorization_url(Duration::from_millis(120))
            .await
            .expect_err("timeout without OAuth URL must fail");

        assert!(
            matches!(
                err,
                RuntimeError::LoginError { ref message } if message.contains("timed out")
            ),
            "expected timeout RuntimeError::LoginError, got {err:?}"
        );
        assert!(
            !crate::process::test_is_pid_alive(pid),
            "lingering login child pid {pid} should be killed after URL timeout"
        );
        assert_temp_retired_and_cleaned(&tmp_root, &iso_path).await;
    }

    #[tokio::test]
    async fn wait_for_completion_handles_premature_nonzero_exit_and_retires_temp() {
        let root = tempfile::tempdir().expect("tempdir");

        #[cfg(windows)]
        let (exe, args): (&str, Vec<&str>) = (
            "powershell",
            vec![
                "-NoProfile",
                "-Command",
                "Write-Output 'Open this link:'; Write-Output '  https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&state=flow-premature'; exit 3",
            ],
        );
        #[cfg(not(windows))]
        let (exe, args): (&str, Vec<&str>) = (
            "sh",
            vec![
                "-c",
                "printf 'Open this link:\\n  https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%%3A%%2F%%2Fantigravity.google%%2Foauth-callback&state=flow-premature\\n'; exit 3",
            ],
        );

        let (mut handle, tmp_root, iso_path) = spawn_test_login_handle(root.path(), exe, args);
        let pid = handle.pid();

        let parsed = handle
            .await_authorization_url(Duration::from_secs(10))
            .await
            .expect("await auth url");
        assert_eq!(parsed.state, "flow-premature");

        let err = handle
            .wait_for_completion(Duration::from_secs(10))
            .await
            .expect_err("premature non-zero exit must fail wait_for_completion");

        assert!(
            matches!(
                err,
                RuntimeError::LoginError { ref message } if message.contains("non-zero status (3)")
            ),
            "expected non-zero status RuntimeError::LoginError, got {err:?}"
        );
        assert!(
            !crate::process::test_is_pid_alive(pid),
            "prematurely exited child pid {pid} should not be alive"
        );
        assert_temp_retired_and_cleaned(&tmp_root, &iso_path).await;
    }

    #[test]
    fn extract_email_from_agy_line_parses_real_formats_and_rejects_invalid() {
        assert_eq!(
            extract_email_from_agy_line(
                "I1204 10:18:55.812052 101 browser.go:167] consumerOAuth: authenticated successfully as Alice.Dev+1@example.com"
            )
            .as_deref(),
            Some("Alice.Dev+1@example.com")
        );
        assert_eq!(
            extract_email_from_agy_line(
                "I1204 10:18:55.812052 101 server_oauth.go:221] applyAuthResult: email=bob@company.co.uk, authMethod=consumer, quotaProject="
            )
            .as_deref(),
            Some("bob@company.co.uk")
        );
        assert_eq!(
            extract_email_from_agy_line("Authenticated as carol@example.org.").as_deref(),
            Some("carol@example.org")
        );
        // UTF-8 prefix before ASCII marker preserves char boundaries safely.
        assert_eq!(
            extract_email_from_agy_line(
                "Log: café · authenticated successfully as utf8@example.com"
            )
            .as_deref(),
            Some("utf8@example.com")
        );

        assert_eq!(
            extract_email_from_agy_line("applyAuthResult: email=not-an-email, authMethod=consumer"),
            None
        );
        assert_eq!(
            extract_email_from_agy_line("applyAuthResult: email=@missinglocal.com"),
            None
        );
        assert_eq!(
            extract_email_from_agy_line("applyAuthResult: email=bad@nodot"),
            None
        );
        assert_eq!(
            extract_email_from_agy_line("authenticated successfully as bad@@two.com"),
            None
        );
        assert_eq!(
            extract_email_from_agy_line("random log line user@example.com"),
            None
        );
    }

    #[test]
    fn discover_email_prefers_newest_log_never_reads_tokens_and_rejects_links() {
        let root = tempfile::tempdir().expect("tempdir");
        let acct_home = root.path().join("acct-1");
        let acp_dir = acct_home.join(ANTIGRAVITY_APP_DATA_DIR);
        let acp_log_dir = acp_dir.join("log");
        let cli_log_dir = acct_home
            .join("usage-home")
            .join(".gemini")
            .join("antigravity-cli")
            .join("log");
        fs::create_dir_all(&acp_log_dir).expect("mkdir acp log");
        fs::create_dir_all(&cli_log_dir).expect("mkdir cli log");

        // Write sentinel token files that MUST never be read for email discovery.
        fs::write(
            acp_dir.join(agy_proxy_core::OAUTH_TOKEN_FILENAME),
            r#"{"email":"secret-token-never-read@example.com"}"#,
        )
        .expect("write oauth token");

        // Older CLI log vs newer ACP login/server logs -> newest ACP log wins.
        fs::write(
            cli_log_dir.join("cli-20261204_120000.log"),
            "I1204 server_oauth.go:221] applyAuthResult: email=cli@example.com, authMethod=consumer\n",
        )
        .expect("write cli log");
        fs::write(
            acp_log_dir.join("acp-login-20261204_100000-100.log"),
            "I1204 browser.go:167] consumerOAuth: authenticated successfully as old@example.com\n",
        )
        .expect("write old acp log");
        fs::write(
            acp_log_dir.join("acp-server-20261204_110000-200.log"),
            "I1204 server_oauth.go:221] applyAuthResult: email=newest@example.com, authMethod=consumer, quotaProject=\n",
        )
        .expect("write newest acp log");

        assert_eq!(
            discover_email_from_account_logs(&acct_home).as_deref(),
            Some("newest@example.com")
        );

        // Falls back to usage-home cli log when antigravity-acp log dir has no emails.
        let cli_only_home = root.path().join("acct-cli-only");
        let cli_only_logs = cli_only_home
            .join("usage-home")
            .join(".gemini")
            .join("antigravity-cli")
            .join("log");
        fs::create_dir_all(&cli_only_logs).expect("mkdir cli only");
        fs::write(
            cli_only_logs.join("cli-20261204_120500.log"),
            "I1204 server_oauth.go:221] applyAuthResult: email=usage@example.com, authMethod=consumer\n",
        )
        .expect("write cli log");
        assert_eq!(
            discover_email_from_account_logs(&cli_only_home).as_deref(),
            Some("usage@example.com")
        );

        // Newer acp-login-* beats >= 3 older acp-server-* logs (mtime / embedded YYYYMMDD_HHMMSS),
        // even though "acp-server-" > "acp-login-" lexicographically.
        let refresh_home = root.path().join("acct-refreshed");
        let refresh_logs = refresh_home.join(ANTIGRAVITY_APP_DATA_DIR).join("log");
        fs::create_dir_all(&refresh_logs).expect("mkdir refreshed log");
        for i in 1..=4 {
            fs::write(
                refresh_logs.join(format!("acp-server-20261204_0{i}0000-{i}.log")),
                "I1204 server_oauth.go:221] applyAuthResult: email=old-seat@example.com, authMethod=consumer\n",
            )
            .expect("write old server log");
        }
        std::thread::sleep(Duration::from_millis(25));
        fs::write(
            refresh_logs.join("acp-login-20261205_010000-99.log"),
            "I1205 browser.go:167] consumerOAuth: authenticated successfully as fresh-seat@example.com\n",
        )
        .expect("write fresh login log");
        assert_eq!(
            discover_email_from_account_logs(&refresh_home).as_deref(),
            Some("fresh-seat@example.com")
        );

        // Logs exceeding 64 KiB still discover auth email written in the tail 64 KiB window.
        let big_home = root.path().join("acct-big-log");
        let big_logs = big_home.join(ANTIGRAVITY_APP_DATA_DIR).join("log");
        fs::create_dir_all(&big_logs).expect("mkdir big log");
        let mut big_content = "noise line without email\n".repeat(3200);
        big_content.push_str("I1205 server_oauth.go:221] applyAuthResult: email=tail@example.com, authMethod=consumer\n");
        fs::write(
            big_logs.join("acp-server-20261205_020000-1.log"),
            big_content,
        )
        .expect("write big log");
        assert_eq!(
            discover_email_from_account_logs(&big_home).as_deref(),
            Some("tail@example.com")
        );

        // Unrelated logs/tokens with no matching auth lines yield None.
        let empty_home = root.path().join("acct-empty");
        let empty_acp = empty_home.join(ANTIGRAVITY_APP_DATA_DIR);
        fs::create_dir_all(&empty_acp).expect("mkdir empty acp");
        fs::write(
            empty_acp.join(agy_proxy_core::OAUTH_TOKEN_FILENAME),
            "applyAuthResult: email=must-not-read-token@example.com\n",
        )
        .expect("write opaque token");
        assert_eq!(discover_email_from_account_logs(&empty_home), None);

        // Linked/junction log directory MUST be refused cleanly.
        let linked_home = root.path().join("acct-linked");
        fs::create_dir_all(linked_home.join(ANTIGRAVITY_APP_DATA_DIR)).expect("mkdir linked acp");
        let outside_logs = root.path().join("outside-logs");
        fs::create_dir_all(&outside_logs).expect("mkdir outside");
        fs::write(
            outside_logs.join("acp-login-20261204_130000-1.log"),
            "I1204 browser.go:167] consumerOAuth: authenticated successfully as link-escape@example.com\n",
        )
        .expect("write outside log");

        let linked_log_dir = linked_home.join(ANTIGRAVITY_APP_DATA_DIR).join("log");
        #[cfg(windows)]
        junction::create(&outside_logs, &linked_log_dir).expect("create test junction");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_logs, &linked_log_dir).expect("create test symlink");

        assert_eq!(
            discover_email_from_account_logs(&linked_home),
            None,
            "symlinks/junctions inside log hierarchy must be rejected"
        );
    }
}
