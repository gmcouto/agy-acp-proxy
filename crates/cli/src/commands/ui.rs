//! `agy-acp-proxy ui [--port <port>] [--print-url] [--no-open]` command handler.

use std::path::Path;

use agy_proxy_core::IpcClientRole;

use crate::cli::UiArgs;
use crate::common::{connect_or_start_daemon, resolve_effective_data_dir};

/// Ensures the daemon is running for `<data_dir>`, constructs `http://127.0.0.1:<port>/#token=<token>`,
/// prints it if requested, and opens the browser unless `--no-open` is set.
pub async fn run(args: UiArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;
    let connected =
        connect_or_start_daemon(&resolved_data_dir, IpcClientRole::Cli, args.port).await?;

    let base_url = connected
        .discovery
        .web_ui_url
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
