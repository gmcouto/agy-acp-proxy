//! Headless `agy acp --login` flow forwarding upstream Google OAuth stdout verbatim while
//! staging, validating, committing, or aborting isolated accounts in the daemon pool.

use std::io;
use std::path::Path;

use agy_proxy_core::{DaemonSettings, IpcClientRole, tmp_root, validate_oauth_submission_for_flow};
use agy_proxy_runtime::{
    DEFAULT_LOGIN_COMPLETE_TIMEOUT, DEFAULT_LOGIN_URL_TIMEOUT, DiscoveredAgyBinary,
    LoginProcessHandle, check_current_env_not_recursive, default_t3_state_dir,
    default_user_gemini_dir, ensure_canonical_shared_root, provision_account_home,
    resolve_agy_binary, spawn_login_process,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::cli_args::AcpProxyLaunchArgs;
use crate::error::ProxySessionError;
use crate::ipc_bridge::DaemonBridge;

const MAX_LOGIN_STDIN_BYTES: usize = 16 * 1024;

/// Executes `agy-acp-proxy acp --login` against the running (or auto-started) daemon and
/// the real `agy` CLI, streaming upstream stdout verbatim to `stdout` and diagnostics to `stderr`.
pub async fn run_acp_login(args: &AcpProxyLaunchArgs) -> Result<(), ProxySessionError> {
    check_current_env_not_recursive()?;

    let (bridge, push_rx) = DaemonBridge::connect_duplex(None, IpcClientRole::AcpProxy).await?;
    // `--login` does not hold long-lived session leases; drain/drop push channel on exit.
    drop(push_rx);

    let settings = bridge.get_settings().await?;
    let t3_state = default_t3_state_dir();
    let path_env = std::env::var("PATH").ok();
    let agy_bin = resolve_agy_binary(
        settings.agy_binary_path.as_deref(),
        t3_state.as_deref(),
        bridge.data_dir(),
        path_env.as_deref(),
    )?;

    run_acp_login_with_streams(
        args,
        &bridge,
        &agy_bin,
        &settings,
        tokio::io::stdin(),
        tokio::io::stdout(),
        tokio::io::stderr(),
    )
    .await
}

/// Testable `--login` entrypoint accepting injected daemon bridge, discovered `agy`, stdin, and stdout.
pub async fn run_acp_login_with_io<R, W>(
    args: &AcpProxyLaunchArgs,
    bridge: &DaemonBridge,
    agy_bin: &DiscoveredAgyBinary,
    stdin: R,
    stdout: W,
) -> Result<(), ProxySessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let settings = bridge.get_settings().await?;
    run_acp_login_with_streams(
        args,
        bridge,
        agy_bin,
        &settings,
        stdin,
        stdout,
        tokio::io::stderr(),
    )
    .await
}

/// Full injectable `--login` runner controlling `stdin`, `stdout`, and `stderr` sinks cleanly.
pub async fn run_acp_login_with_streams<R, W, E>(
    args: &AcpProxyLaunchArgs,
    bridge: &DaemonBridge,
    agy_bin: &DiscoveredAgyBinary,
    settings: &DaemonSettings,
    stdin: R,
    mut stdout: W,
    mut stderr: E,
) -> Result<(), ProxySessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    if let Some(warning) = args.check_drop_in_alignment(settings) {
        let _ = stderr
            .write_all(format!("WARNING: {warning}\n").as_bytes())
            .await;
        let _ = stderr.flush().await;
    }

    let label = args
        .login_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Antigravity Account")
        .to_owned();

    let (staged_id, gemini_home) = bridge
        .create_staged_login_account(
            label,
            args.login_email_hint.clone(),
            args.login_notes.clone(),
            args.login_tier.clone(),
        )
        .await?;

    let outcome = execute_staged_login(
        args,
        bridge,
        agy_bin,
        &settings.canonical_shared_root,
        &staged_id,
        &gemini_home,
        stdin,
        &mut stdout,
    )
    .await;

    if let Err(err) = outcome {
        if let Err(abort_err) = bridge.abort_staged_login_account(staged_id).await {
            tracing::warn!(error = %abort_err, "failed to abort staged login directory");
        }
        return Err(err);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_staged_login<R, W>(
    args: &AcpProxyLaunchArgs,
    bridge: &DaemonBridge,
    agy_bin: &DiscoveredAgyBinary,
    canonical_shared_root: &Path,
    staged_id: &str,
    gemini_home: &Path,
    stdin: R,
    stdout: &mut W,
) -> Result<(), ProxySessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    ensure_canonical_shared_root(canonical_shared_root)?;
    let user_gemini_dir = default_user_gemini_dir();
    provision_account_home(
        gemini_home,
        canonical_shared_root,
        user_gemini_dir.as_deref(),
    )?;

    let runtime_proxy = bridge.get_runtime_proxy_config().await?;
    let extra_args = args.forwarded_upstream_args();
    let proxy_tmp_root = tmp_root(bridge.data_dir());
    let mut handle = spawn_login_process(
        &agy_bin.path,
        gemini_home,
        &proxy_tmp_root,
        &extra_args,
        Some(&runtime_proxy),
    )?;

    let parsed_oauth = match stream_until_oauth_url(&mut handle, stdout).await {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = handle.cancel().await;
            return Err(err);
        }
    };

    let mut stdin_reader = BufReader::new(stdin);
    let submitted_line =
        match read_bounded_stdin_line(&mut stdin_reader, MAX_LOGIN_STDIN_BYTES).await {
            Ok(Some(line)) if !line.trim().is_empty() => line,
            Ok(_) => {
                let _ = handle.cancel().await;
                return Err(ProxySessionError::LoginFailed(
                    "stdin closed before receiving Google OAuth code or callback URL".to_owned(),
                ));
            }
            Err(err) => {
                let _ = handle.cancel().await;
                return Err(err);
            }
        };

    let validated = match validate_oauth_submission_for_flow(&parsed_oauth, &submitted_line) {
        Ok(code) => code,
        Err(err) => {
            let _ = handle.cancel().await;
            return Err(ProxySessionError::Validation(err));
        }
    };

    if let Err(err) = handle.submit_code_or_callback(&validated).await {
        let _ = handle.cancel().await;
        return Err(err.into());
    }

    stream_until_login_complete(handle, stdout).await?;

    let agy_version = agy_bin.version.as_ref().map(ToString::to_string);
    let _committed = bridge
        .commit_staged_login_account(staged_id.to_owned(), gemini_home.to_path_buf(), agy_version)
        .await?;
    bridge.sync_drop_in_sentinel().await?;

    Ok(())
}

async fn stream_until_oauth_url<W>(
    handle: &mut LoginProcessHandle,
    stdout: &mut W,
) -> Result<agy_proxy_core::ParsedGoogleOAuthUrl, ProxySessionError>
where
    W: AsyncWrite + Unpin,
{
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();

    let url_fut = async move {
        let tx = line_tx;
        handle
            .await_authorization_url_with_line_hook(DEFAULT_LOGIN_URL_TIMEOUT, |line| {
                let _ = tx.send(line.to_owned());
            })
            .await
    };

    let write_fut = forward_lines_to_stdout(&mut line_rx, stdout);
    let (url_res, write_res) = tokio::join!(url_fut, write_fut);

    write_res?;
    Ok(url_res?)
}

async fn stream_until_login_complete<W>(
    handle: LoginProcessHandle,
    stdout: &mut W,
) -> Result<(), ProxySessionError>
where
    W: AsyncWrite + Unpin,
{
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();

    let wait_fut = async move {
        let tx = line_tx;
        handle
            .wait_for_completion_with_line_hook(DEFAULT_LOGIN_COMPLETE_TIMEOUT, |line| {
                let _ = tx.send(line.to_owned());
            })
            .await
    };

    let write_fut = forward_lines_to_stdout(&mut line_rx, stdout);
    let (wait_res, write_res) = tokio::join!(wait_fut, write_fut);

    write_res?;
    Ok(wait_res?)
}

async fn forward_lines_to_stdout<W>(
    rx: &mut mpsc::UnboundedReceiver<String>,
    stdout: &mut W,
) -> Result<(), io::Error>
where
    W: AsyncWrite + Unpin,
{
    while let Some(line) = rx.recv().await {
        stdout.write_all(line.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
}

async fn read_bounded_stdin_line<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, ProxySessionError>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if buf.len() + take_len > max_bytes {
                return Err(ProxySessionError::LoginFailed(
                    "OAuth stdin line exceeded maximum permitted byte length".to_owned(),
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take_len);
            break;
        }

        if buf.len() + available.len() > max_bytes {
            return Err(ProxySessionError::LoginFailed(
                "OAuth stdin line exceeded maximum permitted byte length".to_owned(),
            ));
        }
        buf.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }

    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_stdin_line_handles_crlf_and_eof() {
        let mut empty = BufReader::new(&b""[..]);
        assert_eq!(read_bounded_stdin_line(&mut empty, 64).await.unwrap(), None);

        let mut crlf = BufReader::new(&b"4/0test-auth-code\r\nignored-line"[..]);
        assert_eq!(
            read_bounded_stdin_line(&mut crlf, 64).await.unwrap(),
            Some("4/0test-auth-code".to_owned())
        );

        let mut too_long = BufReader::new(&b"0123456789abcdef"[..]);
        let err = read_bounded_stdin_line(&mut too_long, 8)
            .await
            .expect_err("oversized stdin line must error");
        assert!(matches!(err, ProxySessionError::LoginFailed(_)));
    }
}
