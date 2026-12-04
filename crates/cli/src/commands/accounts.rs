//! `agy-acp-proxy accounts ...` command handlers.

use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use agy_proxy_core::{
    AccountHealthState, AccountId, AccountPatch, AccountSummary, AuthStatus, IpcClientRole,
    IpcRequest, IpcResponse, LoginFlowPhase, LoginFlowState, PoolOverview, StartLoginRequest,
    validate_oauth_submission_input,
};
use agy_proxy_ipc::IpcClient;
use tokio::io::{AsyncBufReadExt as _, BufReader};

use crate::cli::{AccountsArgs, AccountsCommand};
use crate::common::{
    DEFAULT_CLI_IPC_TIMEOUT, LONG_CLI_IPC_TIMEOUT, connect_or_start_daemon,
    resolve_effective_data_dir, send_ipc,
};

const LOGIN_POLL_INTERVAL: Duration = Duration::from_millis(150);
const LOGIN_AWAIT_URL_TIMEOUT: Duration = Duration::from_secs(90);
const LOGIN_COMPLETE_TIMEOUT: Duration = Duration::from_secs(120);

/// Runs `agy-acp-proxy accounts <subcommand>`.
pub async fn run(args: AccountsArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;
    let connected = connect_or_start_daemon(&resolved_data_dir, IpcClientRole::Cli, None).await?;
    let client = &connected.client;

    match args.command {
        AccountsCommand::List { json } => handle_list(client, json).await,
        AccountsCommand::Add {
            label,
            email_hint,
            notes,
            tier,
        } => handle_add(client, label, email_hint, notes, tier).await,
        AccountsCommand::RefreshAuth { account_id } => {
            handle_refresh_auth(client, AccountId::from(account_id)).await
        }
        AccountsCommand::RefreshQuota { account_id } => {
            handle_refresh_quota(client, account_id.map(AccountId::from)).await
        }
        AccountsCommand::RefreshModels { account_id } => {
            handle_refresh_models(client, AccountId::from(account_id)).await
        }
        AccountsCommand::ClearCooldown { account_id } => {
            handle_clear_cooldown(client, AccountId::from(account_id)).await
        }
        AccountsCommand::Reorder { ordered_ids } => {
            let ids: Vec<AccountId> = ordered_ids.into_iter().map(AccountId::from).collect();
            handle_reorder(client, ids).await
        }
        AccountsCommand::Enable { account_id } => {
            handle_set_enabled(client, AccountId::from(account_id), true).await
        }
        AccountsCommand::Disable { account_id } => {
            handle_set_enabled(client, AccountId::from(account_id), false).await
        }
        AccountsCommand::Remove {
            account_id,
            force_drain,
        } => handle_remove(client, AccountId::from(account_id), force_drain).await,
        AccountsCommand::Status { account_id, json } => {
            handle_status(client, account_id.map(AccountId::from), json).await
        }
    }
}

async fn handle_list(client: &IpcClient, json: bool) -> anyhow::Result<()> {
    let accounts = fetch_accounts(client).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&accounts)?);
        return Ok(());
    }
    if accounts.is_empty() {
        println!(
            "No accounts registered. Run `agy-acp-proxy accounts add` or `agy-acp-proxy ui` to sign in."
        );
        return Ok(());
    }

    println!(
        "{:<5} {:<18} {:<20} {:<18} {:<8} {:<8} {:<8}",
        "RANK", "ID", "LABEL", "HEALTH", "MODELS", "QUOTAS", "SESSIONS"
    );
    for acc in &accounts {
        let rank = acc.record.priority_rank;
        let id = acc.record.id.as_str();
        let label = truncate_cell(&acc.record.label, 19);
        let health = format_health(acc.health);
        println!(
            "{:<5} {:<18} {:<20} {:<18} {:<8} {:<8} {:<8}",
            rank,
            id,
            label,
            health,
            acc.entitled_models.len(),
            acc.quota_buckets.len(),
            acc.active_session_count
        );
    }
    Ok(())
}

async fn handle_add(
    client: &IpcClient,
    label: Option<String>,
    email_hint: Option<String>,
    notes: Option<String>,
    tier: Option<String>,
) -> anyhow::Result<()> {
    let resolved_label = match label.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(l) => l,
        None => prompt_required_label().await?,
    };

    let flow = match send_ipc(
        client,
        IpcRequest::StartLogin {
            req: StartLoginRequest {
                label: resolved_label,
                email_hint,
                notes,
                tier,
            },
        },
        LONG_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::LoginFlow(flow) => flow,
        other => anyhow::bail!("unexpected response to StartLogin: {other:?}"),
    };

    drive_interactive_login_flow(client, flow).await
}

async fn handle_refresh_auth(client: &IpcClient, account_id: AccountId) -> anyhow::Result<()> {
    println!("Starting credential refresh for account '{account_id}'...");
    let flow = match send_ipc(
        client,
        IpcRequest::RefreshAuth { account_id },
        LONG_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::LoginFlow(flow) => flow,
        other => anyhow::bail!("unexpected response to RefreshAuth: {other:?}"),
    };

    drive_interactive_login_flow(client, flow).await
}

async fn handle_refresh_quota(
    client: &IpcClient,
    account_id: Option<AccountId>,
) -> anyhow::Result<()> {
    let target_label = account_id
        .as_ref()
        .map(|id| format!("account '{id}'"))
        .unwrap_or_else(|| "all eligible accounts".to_owned());
    match send_ipc(
        client,
        IpcRequest::RefreshQuota { account_id },
        LONG_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {
            println!("Quota refresh completed for {target_label}.");
            Ok(())
        }
        other => anyhow::bail!("unexpected response to RefreshQuota: {other:?}"),
    }
}

async fn handle_refresh_models(client: &IpcClient, account_id: AccountId) -> anyhow::Result<()> {
    match send_ipc(
        client,
        IpcRequest::RefreshAccountModels {
            account_id: account_id.clone(),
        },
        LONG_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {
            println!("Model catalog refreshed for account '{account_id}'.");
            Ok(())
        }
        other => anyhow::bail!("unexpected response to RefreshAccountModels: {other:?}"),
    }
}

async fn handle_clear_cooldown(client: &IpcClient, account_id: AccountId) -> anyhow::Result<()> {
    match send_ipc(
        client,
        IpcRequest::ClearCooldown {
            account_id: account_id.clone(),
        },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {
            println!("Cleared active cooldowns for account '{account_id}'.");
            Ok(())
        }
        other => anyhow::bail!("unexpected response to ClearCooldown: {other:?}"),
    }
}

async fn handle_reorder(client: &IpcClient, ordered_ids: Vec<AccountId>) -> anyhow::Result<()> {
    match send_ipc(
        client,
        IpcRequest::ReorderAccounts { ordered_ids },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {
            println!("Updated account priority order.");
            Ok(())
        }
        other => anyhow::bail!("unexpected response to ReorderAccounts: {other:?}"),
    }
}

async fn handle_set_enabled(
    client: &IpcClient,
    account_id: AccountId,
    enabled: bool,
) -> anyhow::Result<()> {
    match send_ipc(
        client,
        IpcRequest::UpdateAccount {
            account_id: account_id.clone(),
            patch: AccountPatch {
                enabled: Some(enabled),
                ..Default::default()
            },
        },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {
            println!(
                "Account '{account_id}' {}.",
                if enabled { "enabled" } else { "disabled" }
            );
            Ok(())
        }
        other => anyhow::bail!("unexpected response to UpdateAccount: {other:?}"),
    }
}

async fn handle_remove(
    client: &IpcClient,
    account_id: AccountId,
    force_drain: bool,
) -> anyhow::Result<()> {
    match send_ipc(
        client,
        IpcRequest::DeleteAccount {
            account_id: account_id.clone(),
            force_drain,
        },
        LONG_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {
            println!("Removed account '{account_id}' (shared session history preserved).");
            Ok(())
        }
        other => anyhow::bail!("unexpected response to DeleteAccount: {other:?}"),
    }
}

async fn handle_status(
    client: &IpcClient,
    account_id: Option<AccountId>,
    json: bool,
) -> anyhow::Result<()> {
    let overview = fetch_overview(client).await?;
    let accounts = fetch_accounts(client).await?;

    if let Some(target_id) = account_id {
        let Some(summary) = accounts.into_iter().find(|a| a.record.id == target_id) else {
            anyhow::bail!("account '{target_id}' not found");
        };
        if json {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            print_single_account_status(&summary);
        }
        return Ok(());
    }

    if json {
        let payload = serde_json::json!({
            "overview": overview,
            "accounts": accounts,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!(
        "Pool: {} total | {} healthy | {} cooling down | {} needs auth | {} validation required | {} disabled | {} active session(s)",
        overview.total_accounts,
        overview.healthy_accounts,
        overview.cooling_down_accounts,
        overview.needs_auth_accounts,
        overview.validation_required_accounts,
        overview.disabled_accounts,
        overview.active_session_count,
    );
    if let Some(bin) = &overview.agy_binary {
        println!(
            "Upstream agy: {} ({}; usage CLI supported: {})",
            bin.display(),
            overview.agy_version.as_deref().unwrap_or("unknown"),
            overview.proactive_usage_supported
        );
    }
    if accounts.is_empty() {
        println!("\nNo accounts registered.");
    } else {
        println!();
        for summary in &accounts {
            print_single_account_status(summary);
            println!();
        }
    }
    Ok(())
}

async fn fetch_overview(client: &IpcClient) -> anyhow::Result<PoolOverview> {
    match send_ipc(client, IpcRequest::Overview, DEFAULT_CLI_IPC_TIMEOUT).await? {
        IpcResponse::Overview(overview) => Ok(overview),
        other => anyhow::bail!("unexpected response to Overview: {other:?}"),
    }
}

async fn fetch_accounts(client: &IpcClient) -> anyhow::Result<Vec<AccountSummary>> {
    match send_ipc(client, IpcRequest::ListAccounts, DEFAULT_CLI_IPC_TIMEOUT).await? {
        IpcResponse::Accounts(accounts) => Ok(accounts),
        other => anyhow::bail!("unexpected response to ListAccounts: {other:?}"),
    }
}

async fn prompt_required_label() -> anyhow::Result<String> {
    eprint!("Account label: ");
    let _ = std::io::stderr().flush();
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut line = String::new();
    let n = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            anyhow::bail!("cancelled before entering account label");
        }
        res = reader.read_line(&mut line) => res?,
    };
    if n == 0 {
        anyhow::bail!("stdin closed before receiving account label");
    }
    let trimmed = line.trim().to_owned();
    if trimmed.is_empty() {
        anyhow::bail!("account label cannot be empty");
    }
    Ok(trimmed)
}

/// Polls `GetLoginFlow`, displays the Google OAuth URL + incognito tip once, reads the
/// authorization code/callback from stdin (cancelling on EOF or Ctrl-C), submits via
/// `SubmitLogin`, and awaits terminal completion.
async fn drive_interactive_login_flow(
    client: &IpcClient,
    initial: LoginFlowState,
) -> anyhow::Result<()> {
    let flow_id = initial.flow_id.clone();

    let awaiting = match await_login_url(client, initial).await {
        Ok(state) => state,
        Err(err) => {
            let _ = cancel_flow_best_effort(client, &flow_id).await;
            return Err(err);
        }
    };

    if awaiting.phase == LoginFlowPhase::Succeeded {
        print_login_success(&awaiting);
        return Ok(());
    }

    let Some(auth_url) = awaiting.authorization_url.as_deref() else {
        let _ = cancel_flow_best_effort(client, &flow_id).await;
        anyhow::bail!("login flow entered AwaitingCode without an authorization URL");
    };

    println!("\nOpen the following Google OAuth URL in your browser:");
    println!(
        "Tip: Use an incognito/private browser window or dedicated browser profile for each account so Google does not reuse an existing session.\n"
    );
    println!("{auth_url}\n");
    eprint!("Paste Google authorization code or callback URL: ");
    let _ = std::io::stderr().flush();

    let mut stdin_reader = BufReader::new(tokio::io::stdin());
    let mut line = String::new();
    let read_res = tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => {
            let _ = cancel_flow_best_effort(client, &flow_id).await;
            anyhow::bail!("login flow cancelled by Ctrl-C");
        }
        res = stdin_reader.read_line(&mut line) => res,
    };

    let bytes_read = match read_res {
        Ok(n) => n,
        Err(err) => {
            let _ = cancel_flow_best_effort(client, &flow_id).await;
            return Err(err.into());
        }
    };

    let trimmed = line.trim();
    if bytes_read == 0 || trimmed.is_empty() {
        let _ = cancel_flow_best_effort(client, &flow_id).await;
        anyhow::bail!("stdin closed before receiving Google OAuth code or callback URL");
    }

    let validated = match validate_oauth_submission_input(trimmed) {
        Ok(v) => v,
        Err(err) => {
            let _ = cancel_flow_best_effort(client, &flow_id).await;
            return Err(err.into());
        }
    };

    let submitted_state = match send_ipc(
        client,
        IpcRequest::SubmitLogin {
            flow_id: flow_id.clone(),
            code_or_url: validated,
        },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await
    {
        Ok(IpcResponse::LoginFlow(flow)) => flow,
        Ok(other) => {
            let _ = cancel_flow_best_effort(client, &flow_id).await;
            anyhow::bail!("unexpected response to SubmitLogin: {other:?}");
        }
        Err(err) => {
            let _ = cancel_flow_best_effort(client, &flow_id).await;
            return Err(err);
        }
    };

    let final_state = await_login_completion(client, submitted_state).await?;
    print_login_success(&final_state);
    Ok(())
}

async fn await_login_url(
    client: &IpcClient,
    mut current: LoginFlowState,
) -> anyhow::Result<LoginFlowState> {
    let deadline = tokio::time::Instant::now() + LOGIN_AWAIT_URL_TIMEOUT;
    loop {
        match current.phase {
            LoginFlowPhase::AwaitingCode if current.authorization_url.is_some() => {
                return Ok(current);
            }
            LoginFlowPhase::Succeeded => return Ok(current),
            LoginFlowPhase::Failed => {
                anyhow::bail!(
                    "{}",
                    current
                        .error
                        .unwrap_or_else(|| "login flow failed".to_owned())
                );
            }
            LoginFlowPhase::Cancelled => {
                anyhow::bail!("login flow was cancelled");
            }
            LoginFlowPhase::Starting
            | LoginFlowPhase::AwaitingCode
            | LoginFlowPhase::Completing => {}
        }

        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for Google OAuth URL from agy");
        }

        tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => {
                anyhow::bail!("login flow cancelled by Ctrl-C");
            }
            _ = tokio::time::sleep(LOGIN_POLL_INTERVAL) => {}
        }

        current = fetch_login_flow(client, &current.flow_id).await?;
    }
}

async fn await_login_completion(
    client: &IpcClient,
    mut current: LoginFlowState,
) -> anyhow::Result<LoginFlowState> {
    let deadline = tokio::time::Instant::now() + LOGIN_COMPLETE_TIMEOUT;
    loop {
        match current.phase {
            LoginFlowPhase::Succeeded => return Ok(current),
            LoginFlowPhase::Failed => {
                anyhow::bail!(
                    "{}",
                    current
                        .error
                        .unwrap_or_else(|| "login flow failed".to_owned())
                );
            }
            LoginFlowPhase::Cancelled => {
                anyhow::bail!("login flow was cancelled");
            }
            LoginFlowPhase::Starting
            | LoginFlowPhase::AwaitingCode
            | LoginFlowPhase::Completing => {}
        }

        if tokio::time::Instant::now() >= deadline {
            let _ = cancel_flow_best_effort(client, &current.flow_id).await;
            anyhow::bail!("timed out waiting for login completion");
        }

        tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => {
                let _ = cancel_flow_best_effort(client, &current.flow_id).await;
                anyhow::bail!("login flow cancelled by Ctrl-C");
            }
            _ = tokio::time::sleep(LOGIN_POLL_INTERVAL) => {}
        }

        current = fetch_login_flow(client, &current.flow_id).await?;
    }
}

async fn fetch_login_flow(client: &IpcClient, flow_id: &str) -> anyhow::Result<LoginFlowState> {
    match send_ipc(
        client,
        IpcRequest::GetLoginFlow {
            flow_id: flow_id.to_owned(),
        },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::LoginFlow(flow) => Ok(flow),
        other => anyhow::bail!("unexpected response to GetLoginFlow: {other:?}"),
    }
}

async fn cancel_flow_best_effort(client: &IpcClient, flow_id: &str) -> anyhow::Result<()> {
    let _ = send_ipc(
        client,
        IpcRequest::CancelLogin {
            flow_id: flow_id.to_owned(),
        },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?;
    Ok(())
}

fn print_login_success(flow: &LoginFlowState) {
    match &flow.account_id {
        Some(id) => println!(
            "Successfully authenticated account '{}' ({}).",
            flow.label, id
        ),
        None => println!("Successfully authenticated account '{}'.", flow.label),
    }
}

fn print_single_account_status(summary: &AccountSummary) {
    let rec = &summary.record;
    println!(
        "{} ({}) [rank={}, enabled={}, health={}]",
        rec.label,
        rec.id,
        rec.priority_rank,
        rec.enabled,
        format_health(summary.health),
    );
    if let Some(tier) = rec.effective_tier() {
        let has_manual_tier = rec
            .tier
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let auto_suffix = if !has_manual_tier && rec.detected_tier.is_some() {
            " (auto)"
        } else {
            ""
        };
        println!("  Tier: {tier}{auto_suffix}");
    }
    if let Some(hint) = &rec.email_hint {
        println!("  Email hint: {}", hint);
    }
    if let Some(notes) = &rec.notes {
        println!("  Notes: {}", notes);
    }
    println!("  Home: {}", rec.gemini_home.display());
    println!(
        "  Active sessions: {} | Entitled models: {}",
        summary.active_session_count,
        summary.entitled_models.len()
    );
    if let AuthStatus::ValidationRequired(url) = &rec.auth_status
        && !url.is_empty()
    {
        println!("  Validation URL: {url}");
    }
    if !summary.cooldowns.is_empty() {
        for cd in &summary.cooldowns {
            println!(
                "  Cooldown: scope={}, reason={:?}, reset_at={}",
                cd.scope.to_scope_key(),
                cd.reason,
                cd.reset_at
                    .map(|ts| ts.to_rfc3339())
                    .unwrap_or_else(|| "manual".to_owned())
            );
        }
    }
    if !summary.quota_buckets.is_empty() {
        for bucket in &summary.quota_buckets {
            println!(
                "  Quota: {} / {} ({}) = {:.1}% (reset={})",
                bucket.group_name,
                bucket.bucket_id,
                bucket.window.as_wire_str(),
                (bucket.remaining_fraction * 100.0).clamp(0.0, 100.0),
                bucket
                    .resets_at
                    .map(|ts| ts.to_rfc3339())
                    .unwrap_or_else(|| "untouched".to_owned())
            );
        }
    }
}

fn format_health(health: AccountHealthState) -> &'static str {
    match health {
        AccountHealthState::Healthy => "healthy",
        AccountHealthState::CoolingDown => "cooling_down",
        AccountHealthState::NeedsAuth => "needs_auth",
        AccountHealthState::ValidationRequired => "validation_required",
        AccountHealthState::SubscriptionRequired => "subscription_required",
        AccountHealthState::Disabled => "disabled",
    }
}

fn truncate_cell(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars >= 3 {
        let trimmed: String = collected.chars().take(max_chars - 3).collect();
        format!("{trimmed}...")
    } else {
        collected
    }
}
