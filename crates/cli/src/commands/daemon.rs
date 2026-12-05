//! `agy-acp-proxy daemon [start|status|stop]` command handlers.

use std::path::{Path, PathBuf};
use std::time::Duration;

use agy_proxy_core::{
    AccountSummary, ActiveSessionSummary, IPC_CAP_DRAIN_CLIENTS, IpcClientRole, IpcRequest,
    IpcResponse, MAX_CLIENT_DRAIN_TIMEOUT_SECS, PoolOverview, WebUiBindMode,
    redact_proxy_url_for_display,
};
use agy_proxy_daemon::{DaemonConfig, DaemonService};
use agy_proxy_ipc::{
    RuntimePaths, cleanup_stale_if_unlocked, is_daemon_lock_held, is_same_process_alive,
    process_identity_if_allowed_proxy, read_daemon_info,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::cli::{DaemonArgs, DaemonCommand};
use crate::common::{
    DEFAULT_CLI_IPC_TIMEOUT, resolve_effective_data_dir, send_ipc, try_connect_running_daemon,
};

const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_STOP_POLL: Duration = Duration::from_millis(25);

#[derive(Debug, Serialize)]
struct SafeDaemonStatus {
    running: bool,
    lock_held: bool,
    data_dir: PathBuf,
    data_dir_hash: String,
    runtime_dir: PathBuf,
    pid: Option<u32>,
    binary_version: Option<String>,
    protocol_version: Option<u32>,
    ipc_endpoint: Option<String>,
    web_ui_url: Option<String>,
    started_at: Option<DateTime<Utc>>,
    overview: Option<PoolOverview>,
    accounts: Vec<AccountSummary>,
    sessions: Vec<ActiveSessionSummary>,
}

/// Runs `agy-acp-proxy daemon [start|status|stop]`.
pub async fn run(args: DaemonArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;

    match args.action {
        None => {
            let host = resolve_host_override(args.host.as_deref(), args.tailscale)?;
            run_start(&resolved_data_dir, args.port, host).await
        }
        Some(DaemonCommand::Start {
            port,
            host,
            tailscale,
            ..
        }) => {
            let effective_host = resolve_host_override(
                host.as_deref().or(args.host.as_deref()),
                tailscale || args.tailscale,
            )?;
            run_start(&resolved_data_dir, port.or(args.port), effective_host).await
        }
        Some(DaemonCommand::Status { json }) => run_status(&resolved_data_dir, json).await,
        Some(DaemonCommand::Stop {
            no_drain_clients,
            drain_timeout,
            force,
            ..
        }) => run_stop(&resolved_data_dir, !no_drain_clients, drain_timeout, force).await,
    }
}

fn resolve_host_override(host: Option<&str>, tailscale: bool) -> anyhow::Result<Option<String>> {
    if host.is_some() && tailscale {
        anyhow::bail!("cannot combine `--tailscale` with `--host` / `--bind`");
    }
    if tailscale {
        return Ok(Some(WebUiBindMode::Tailscale.as_canonical_str()));
    }
    host.map(|raw| {
        WebUiBindMode::parse(raw)
            .map(|mode| mode.as_canonical_str())
            .map_err(anyhow::Error::msg)
    })
    .transpose()
}

async fn run_start(
    data_dir: &Path,
    port_override: Option<u16>,
    host_override: Option<String>,
) -> anyhow::Result<()> {
    let mut config = DaemonConfig::new(data_dir);
    if let Some(port) = port_override {
        config.web_ui_port_override = Some(port);
        config.allow_web_ui_port_fallback = false;
    }
    if let Some(host) = host_override {
        config.web_ui_host_override = Some(host);
    }
    DaemonService::run_until_signal(config).await?;
    Ok(())
}

async fn run_status(data_dir: &Path, json: bool) -> anyhow::Result<()> {
    let status = collect_daemon_status(data_dir).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        print_human_status(&status);
    }

    Ok(())
}

async fn collect_daemon_status(data_dir: &Path) -> anyhow::Result<SafeDaemonStatus> {
    let runtime_paths = RuntimePaths::resolve(data_dir)?;
    let lock_held = is_daemon_lock_held(&runtime_paths)?;
    let discovery = if lock_held {
        read_daemon_info(&runtime_paths)?
    } else {
        None
    };

    let mut status = SafeDaemonStatus {
        running: false,
        lock_held,
        data_dir: runtime_paths.data_dir.clone(),
        data_dir_hash: runtime_paths.data_dir_hash.clone(),
        runtime_dir: runtime_paths.runtime_dir.clone(),
        pid: discovery.as_ref().map(|d| d.pid),
        binary_version: discovery.as_ref().map(|d| d.binary_version.clone()),
        protocol_version: discovery.as_ref().map(|d| d.protocol_version),
        ipc_endpoint: discovery.as_ref().map(|d| d.ipc_endpoint.clone()),
        web_ui_url: discovery
            .as_ref()
            .map(|d| sanitize_base_url(&d.web_ui_url))
            .filter(|s| !s.is_empty()),
        started_at: discovery.as_ref().map(|d| d.started_at),
        overview: None,
        accounts: Vec::new(),
        sessions: Vec::new(),
    };

    if lock_held
        && let Some(conn) = try_connect_running_daemon(&runtime_paths, IpcClientRole::Cli).await?
    {
        status.running = true;
        status.pid = Some(conn.discovery.pid);
        status.binary_version = Some(conn.discovery.binary_version.clone());
        status.protocol_version = Some(conn.discovery.protocol_version);
        status.ipc_endpoint = Some(conn.discovery.ipc_endpoint.clone());
        let clean_ui = sanitize_base_url(&conn.discovery.web_ui_url);
        status.web_ui_url = (!clean_ui.is_empty()).then_some(clean_ui);
        status.started_at = Some(conn.discovery.started_at);

        let (overview_res, accounts_res, sessions_res) = tokio::join!(
            send_ipc(&conn.client, IpcRequest::Overview, DEFAULT_CLI_IPC_TIMEOUT),
            send_ipc(
                &conn.client,
                IpcRequest::ListAccounts,
                DEFAULT_CLI_IPC_TIMEOUT
            ),
            send_ipc(
                &conn.client,
                IpcRequest::ListSessions,
                DEFAULT_CLI_IPC_TIMEOUT
            ),
        );

        if let Ok(IpcResponse::Overview(overview)) = overview_res {
            status.overview = Some(overview);
        }
        if let Ok(IpcResponse::Accounts(accounts)) = accounts_res {
            status.accounts = accounts;
        }
        if let Ok(IpcResponse::Sessions(sessions)) = sessions_res {
            status.sessions = sessions;
        }
    }

    Ok(status)
}

async fn run_stop(
    data_dir: &Path,
    drain_clients: bool,
    drain_timeout_secs: u64,
    force: bool,
) -> anyhow::Result<()> {
    let drain_timeout_secs = drain_timeout_secs.min(MAX_CLIENT_DRAIN_TIMEOUT_SECS);
    let runtime_paths = RuntimePaths::resolve(data_dir)?;
    let lock_held = is_daemon_lock_held(&runtime_paths)?;

    if !lock_held {
        let cleaned = cleanup_stale_if_unlocked(&runtime_paths)?;
        if cleaned {
            println!("Daemon is not running (cleaned up stale runtime artifacts).");
        } else {
            println!("Daemon is not running.");
        }
        return Ok(());
    }

    let Some(conn) = try_connect_running_daemon(&runtime_paths, IpcClientRole::Cli).await? else {
        anyhow::bail!(
            "daemon lock is held at '{}', but discovery endpoint is not reachable yet",
            runtime_paths.daemon_lock.display()
        );
    };

    let daemon_pid = conn.discovery.pid;
    let wait_for_daemon_start_time = if daemon_pid != 0 && daemon_pid != std::process::id() {
        tokio::task::spawn_blocking(move || process_identity_if_allowed_proxy(daemon_pid))
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let supports_drain = conn
        .client
        .hello_ack()
        .supports_capability(IPC_CAP_DRAIN_CLIENTS);

    if drain_clients && supports_drain {
        let rpc_timeout =
            Duration::from_secs(drain_timeout_secs).saturating_add(Duration::from_secs(10));
        let resp = send_ipc(
            &conn.client,
            IpcRequest::DrainClients {
                reason: "daemon stopping".to_owned(),
                timeout_ms: drain_timeout_secs.saturating_mul(1000),
                shutdown_after: true,
                force_kill_after_timeout: force,
            },
            rpc_timeout,
        )
        .await?;
        match resp {
            IpcResponse::ClientsDrained(report) => {
                if report.notified_clients > 0 {
                    println!(
                        "Drained {}/{} active ACP client(s).",
                        report.drained_clients, report.notified_clients
                    );
                    if !report.force_terminated_pids.is_empty() {
                        println!(
                            "Force-terminated tracked ACP client PID(s): {:?}",
                            report.force_terminated_pids
                        );
                    }
                    if !report.remaining_clients.is_empty() {
                        let remaining_pids: Vec<u32> =
                            report.remaining_clients.iter().map(|c| c.pid).collect();
                        eprintln!(
                            "Warning: {} active ACP client(s) remained past drain timeout (PIDs: {remaining_pids:?}). Re-run with `--force` if they are stuck.",
                            report.remaining_clients.len()
                        );
                    }
                }
            }
            other => anyhow::bail!("unexpected daemon response to DrainClients: {other:?}"),
        }
    } else {
        if drain_clients && !supports_drain {
            eprintln!(
                "Running daemon (v{}) does not support graceful client drain; stopping daemon directly.",
                conn.client.hello_ack().binary_version
            );
        }
        match send_ipc(&conn.client, IpcRequest::Shutdown, DEFAULT_CLI_IPC_TIMEOUT).await? {
            IpcResponse::Ok => {}
            other => anyhow::bail!("unexpected daemon response to Shutdown: {other:?}"),
        }
    }
    drop(conn);

    let deadline = tokio::time::Instant::now() + DAEMON_STOP_TIMEOUT;
    loop {
        let still_locked = is_daemon_lock_held(&runtime_paths)?;
        let info_present = read_daemon_info(&runtime_paths)?.is_some();
        if !still_locked && !info_present {
            if let Some(expected_start) = wait_for_daemon_start_time {
                let exit_deadline =
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(2));
                loop {
                    let alive = tokio::task::spawn_blocking(move || {
                        is_same_process_alive(daemon_pid, Some(expected_start))
                    })
                    .await
                    .unwrap_or(false);
                    if !alive {
                        break;
                    }
                    if tokio::time::Instant::now() >= exit_deadline {
                        tracing::debug!(
                            pid = daemon_pid,
                            "daemon process still tearing down after lock release grace window"
                        );
                        break;
                    }
                    tokio::time::sleep(DAEMON_STOP_POLL).await;
                }
            }
            println!("Daemon stopped.");
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for daemon at '{}' to release lock and discovery files",
                runtime_paths.runtime_dir.display()
            );
        }
        tokio::time::sleep(DAEMON_STOP_POLL).await;
    }
}

fn sanitize_base_url(raw: &str) -> String {
    raw.split('#').next().unwrap_or(raw).trim().to_owned()
}

fn print_human_status(status: &SafeDaemonStatus) {
    println!(
        "Daemon:      {}",
        if status.running {
            "running"
        } else if status.lock_held {
            "starting/locked"
        } else {
            "stopped"
        }
    );
    println!("Data dir:    {}", status.data_dir.display());
    println!("Runtime dir: {}", status.runtime_dir.display());
    if let Some(pid) = status.pid {
        println!("PID:         {pid}");
    }
    if let Some(ver) = &status.binary_version {
        println!("Version:     {ver}");
    }
    if let Some(endpoint) = &status.ipc_endpoint {
        println!("IPC:         {endpoint}");
    }
    if let Some(url) = &status.web_ui_url {
        println!("Web UI:      {url}");
    }
    if let Some(overview) = &status.overview {
        println!(
            "Accounts:    {} total ({} healthy, {} cooling down, {} needs auth, {} validation required, {} disabled)",
            overview.total_accounts,
            overview.healthy_accounts,
            overview.cooling_down_accounts,
            overview.needs_auth_accounts,
            overview.validation_required_accounts,
            overview.disabled_accounts
        );
        println!(
            "Sessions:    {} active lease(s)",
            overview.active_session_count
        );
        if overview.proxy.enabled {
            let redacted = overview
                .proxy
                .url
                .as_deref()
                .map(redact_proxy_url_for_display)
                .unwrap_or_else(|| "none".to_owned());
            println!("Proxy:       enabled ({redacted})");
        }
    }
    if !status.sessions.is_empty() {
        println!("Tracked sessions ({}):", status.sessions.len());
        for sess in &status.sessions {
            println!(
                "  - {} [acct={}, live_lock={}, model={}]",
                sess.session_id,
                sess.active_account_id,
                sess.has_live_lock,
                sess.selected_model.as_deref().unwrap_or("-")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_host_override_rejects_cross_level_tailscale_and_host_conflict() {
        assert!(resolve_host_override(Some("0.0.0.0"), true).is_err());
        assert_eq!(
            resolve_host_override(None, true).expect("tailscale"),
            Some("tailscale".to_owned())
        );
        assert_eq!(
            resolve_host_override(Some("all"), false).expect("all"),
            Some("0.0.0.0".to_owned())
        );
    }

    #[test]
    fn daemon_status_serialization_never_contains_auth_token_or_fragment() {
        let status = SafeDaemonStatus {
            running: true,
            lock_held: true,
            data_dir: PathBuf::from("/tmp/pool"),
            data_dir_hash: "0123456789ab".to_owned(),
            runtime_dir: PathBuf::from("/tmp/run"),
            pid: Some(1234),
            binary_version: Some("0.1.0".to_owned()),
            protocol_version: Some(1),
            ipc_endpoint: Some("/tmp/run/daemon.sock".to_owned()),
            web_ui_url: Some(sanitize_base_url("http://127.0.0.1:4242/#token=secret")),
            started_at: None,
            overview: None,
            accounts: Vec::new(),
            sessions: Vec::new(),
        };
        let json = serde_json::to_string(&status).expect("serialize status");
        assert!(!json.contains("auth_token"));
        assert!(!json.contains("#token="));
        assert!(!json.contains("secret"));
        assert_eq!(status.web_ui_url.as_deref(), Some("http://127.0.0.1:4242/"));
    }

    #[tokio::test]
    async fn daemon_status_clears_stale_discovery_fields_when_lock_is_not_held() {
        use agy_proxy_core::DaemonDiscoveryInfo;
        use agy_proxy_ipc::write_daemon_info_atomic;
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        let runtime_paths = RuntimePaths::resolve(&data_dir).expect("resolve runtime paths");
        runtime_paths
            .ensure_runtime_dir()
            .expect("ensure runtime dir");

        let stale_info = DaemonDiscoveryInfo {
            protocol_version: 1,
            binary_version: "0.1.0-crashed".to_owned(),
            binary_fingerprint: None,
            pid: 999_999,
            data_dir: runtime_paths.data_dir.clone(),
            data_dir_hash: runtime_paths.data_dir_hash.clone(),
            ipc_endpoint: r"\\.\pipe\stale-crashed-pipe".to_owned(),
            auth_token: "secret-crashed-token".to_owned(),
            web_ui_url: "http://127.0.0.1:4242/#token=secret-crashed-token".to_owned(),
            started_at: Utc::now(),
        };
        write_daemon_info_atomic(&runtime_paths, &stale_info).expect("write stale daemon.json");

        // 1. No daemon lock held -> all stale discovery fields MUST be None.
        let unlocked_status = collect_daemon_status(&data_dir)
            .await
            .expect("collect unlocked status");
        assert!(!unlocked_status.running);
        assert!(!unlocked_status.lock_held);
        assert_eq!(unlocked_status.pid, None);
        assert_eq!(unlocked_status.binary_version, None);
        assert_eq!(unlocked_status.protocol_version, None);
        assert_eq!(unlocked_status.ipc_endpoint, None);
        assert_eq!(unlocked_status.web_ui_url, None);
        assert_eq!(unlocked_status.started_at, None);

        // 2. When a live daemon holds `daemon.lock` (`lock_held == true`), discovery fields are
        //    populated from the live instance and `#token=` is stripped from `web_ui_url`.
        let mut cfg = DaemonConfig::new(&data_dir);
        cfg.web_ui_port_override = Some(0);
        cfg.allow_web_ui_port_fallback = true;
        cfg.enable_web_ui = true;
        cfg.enable_quota_scheduler = false;
        cfg.t3_state_dir = Some(tmp.path().join("empty-t3-state"));
        cfg.user_gemini_dir = Some(tmp.path().join("empty-user-gemini"));

        let daemon = DaemonService::start(cfg).await.expect("start daemon");
        let live_status = collect_daemon_status(&data_dir)
            .await
            .expect("collect live status");
        assert!(live_status.running);
        assert!(live_status.lock_held);
        assert_eq!(live_status.pid, Some(std::process::id()));
        assert!(live_status.binary_version.is_some());
        assert_eq!(live_status.protocol_version, Some(1));
        assert_eq!(
            live_status.ipc_endpoint.as_deref(),
            Some(daemon.discovery().ipc_endpoint.as_str())
        );
        let ui_url = live_status.web_ui_url.as_deref().expect("web_ui_url");
        assert!(ui_url.starts_with("http://127.0.0.1:"));
        assert!(!ui_url.contains("#token="));
        assert!(!ui_url.contains(&daemon.discovery().auth_token));
        assert!(live_status.started_at.is_some());

        daemon.shutdown_and_wait().await.expect("shutdown daemon");
    }
}
