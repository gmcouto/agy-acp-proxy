//! `agy-acp-proxy acp [flags...]` command handler.

use std::path::Path;

use agy_proxy_core::{IpcClientRole, normalize_path_best_effort};
use agy_proxy_runtime::{
    check_current_env_not_recursive, default_t3_state_dir, resolve_agy_binary,
};
use agy_proxy_session::{
    AcpProxyLaunchArgs, DaemonBridge, run_acp_login, run_acp_login_with_streams,
    run_acp_proxy_with_streams, run_acp_stdio,
};

use crate::cli::AcpArgs;

/// Runs `agy-acp-proxy acp` (`--login` flow or stdio NDJSON ACP multiplexer), forwarding any
/// explicit `--data-dir` without mutating process environment variables.
pub async fn run(args: AcpArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    check_current_env_not_recursive()?;
    let parsed = AcpProxyLaunchArgs::parse(args.raw_args)?;

    match data_dir {
        None => {
            if parsed.login {
                run_acp_login(&parsed).await?;
            } else {
                run_acp_stdio(parsed).await?;
            }
        }
        Some(explicit_dir) => {
            let resolved = normalize_path_best_effort(explicit_dir)?;
            let (bridge, push_rx) =
                DaemonBridge::connect_duplex(Some(&resolved), IpcClientRole::AcpProxy).await?;

            if parsed.login {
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
                    &parsed,
                    &bridge,
                    &agy_bin,
                    &settings,
                    tokio::io::stdin(),
                    tokio::io::stdout(),
                    tokio::io::stderr(),
                )
                .await?;
            } else {
                let settings = bridge.get_settings().await?;
                parsed.emit_drop_in_alignment_warning(&settings);
                run_acp_proxy_with_streams(
                    parsed,
                    bridge,
                    push_rx,
                    tokio::io::stdin(),
                    tokio::io::stdout(),
                )
                .await?;
            }
        }
    }

    Ok(())
}
