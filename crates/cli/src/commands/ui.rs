//! `agy-acp-proxy ui [--port <port>] [--host <host> | --tailscale] [--print-url] [--no-open]`
//! command handler.

use std::path::Path;

use agy_proxy_core::{IpcClientRole, IpcRequest, IpcResponse, WebUiBindMode};

use crate::cli::UiArgs;
use crate::common::{
    DEFAULT_CLI_IPC_TIMEOUT, connect_or_start_daemon_with_web_ui, resolve_effective_data_dir,
    send_ipc,
};

/// Ensures the daemon is running for `<data_dir>`, optionally rebinding the Web UI listener to
/// the requested `--host` / `--tailscale` / `--port` without restarting the daemon, constructs
/// `http://<host>:<port>/#token=<token>`, prints it if requested, and opens the browser unless
/// `--no-open` is set.
pub async fn run(args: UiArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;

    let requested_mode = resolve_requested_bind_mode(args.host.as_deref(), args.tailscale)?;
    if matches!(requested_mode, Some(WebUiBindMode::Tailscale))
        && agy_proxy_daemon::detect_tailscale().await.is_none()
    {
        anyhow::bail!(
            "Tailscale network was not detected (ensure Tailscale is running, or pass `--host 0.0.0.0` to listen on all interfaces)"
        );
    }

    let requested_host = requested_mode.as_ref().map(WebUiBindMode::as_canonical_str);

    let connected = connect_or_start_daemon_with_web_ui(
        &resolved_data_dir,
        IpcClientRole::Cli,
        args.port,
        requested_host.as_deref(),
    )
    .await?;

    // Always call `EnsureWebUi` (instant fast-path when healthy and unchanged, dynamically
    // rebinds on `--host`/`--port` changes, and automatically resurrects the Web UI if its task
    // exited unexpectedly).
    let raw_web_ui_url = match send_ipc(
        &connected.client,
        IpcRequest::EnsureWebUi {
            bind_host: requested_host,
            port: args.port,
        },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::WebUiReady { web_ui_url, .. } => web_ui_url,
        other => anyhow::bail!("unexpected daemon response to EnsureWebUi: {other:?}"),
    };

    let base_url = raw_web_ui_url
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('/');
    if base_url.is_empty() {
        anyhow::bail!(
            "running daemon at '{}' did not publish a Web UI URL",
            connected.discovery.data_dir.display()
        );
    }

    let authenticated_url = format!("{base_url}/#token={}", connected.discovery.auth_token);

    if args.print_url || args.no_open {
        println!("{authenticated_url}");
    }

    if !args.no_open {
        open::that(&authenticated_url).map_err(|err| {
            anyhow::anyhow!(
                "failed to open browser for Web UI at {base_url} ({err}); re-run with `--no-open --print-url` to print the access URL"
            )
        })?;
        if !args.print_url {
            println!("Opened Web UI at {base_url}");
        }
    }

    Ok(())
}

fn resolve_requested_bind_mode(
    host: Option<&str>,
    tailscale: bool,
) -> anyhow::Result<Option<WebUiBindMode>> {
    if tailscale {
        return Ok(Some(WebUiBindMode::Tailscale));
    }
    host.map(|raw| WebUiBindMode::parse(raw).map_err(anyhow::Error::msg))
        .transpose()
}
