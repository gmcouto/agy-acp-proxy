//! `agy-acp-proxy config <get|set|proxy>` command handlers.

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    DaemonSettings, DaemonSettingsPatch, IpcClientRole, IpcRequest, IpcResponse,
    ParsedProxyEndpoint, ProxySettings, ProxySettingsPatch, ProxyTestRequest, ProxyTestResult,
    WebUiBindMode, normalize_no_proxy_entries, validate_and_normalize_proxy_url,
    validate_proxy_credentials,
};
use agy_proxy_ipc::{IpcClient, RuntimePaths};
use agy_proxy_storage::ReadOnlyStorage;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, BufReader};

use crate::cli::{ConfigArgs, ConfigCommand, ConfigProxyArgs, ConfigProxyCommand};
use crate::common::{
    CliExitError, DEFAULT_CLI_IPC_TIMEOUT, connect_or_start_daemon, resolve_effective_data_dir,
    send_ipc, try_connect_running_daemon,
};

/// Maximum UTF-8 byte length accepted when reading a proxy password from stdin (`4 KiB`).
const MAX_STDIN_PASSWORD_BYTES: u64 = 4096;

/// Runs `agy-acp-proxy config <get|set|proxy>`.
pub async fn run(args: ConfigArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;

    match args.command {
        ConfigCommand::Get { json } => handle_get(&resolved_data_dir, json).await,
        ConfigCommand::Set { key, value, json } => {
            handle_set(&resolved_data_dir, &key, &value, json).await
        }
        ConfigCommand::Proxy(proxy_args) => handle_proxy(&resolved_data_dir, proxy_args).await,
    }
}

async fn handle_get(data_dir: &Path, json: bool) -> anyhow::Result<()> {
    let settings = load_settings_online_or_offline(data_dir).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&settings)?);
    } else {
        print_human_settings(&settings);
    }
    Ok(())
}

async fn load_settings_online_or_offline(data_dir: &Path) -> anyhow::Result<DaemonSettings> {
    let runtime_paths = RuntimePaths::resolve(data_dir)?;
    if let Some(conn) = try_connect_running_daemon(&runtime_paths, IpcClientRole::Cli).await? {
        return fetch_settings(&conn.client).await;
    }

    let db_path = data_dir.join("proxy.db");
    if db_path.is_file() {
        let data_dir_owned = data_dir.to_path_buf();
        let loaded = tokio::task::spawn_blocking(move || {
            let ro = ReadOnlyStorage::open(&db_path)?;
            ro.get_settings(&data_dir_owned)
        })
        .await??;
        return Ok(loaded);
    }

    Ok(DaemonSettings::with_defaults(data_dir))
}

async fn fetch_settings(client: &IpcClient) -> anyhow::Result<DaemonSettings> {
    match send_ipc(client, IpcRequest::GetSettings, DEFAULT_CLI_IPC_TIMEOUT).await? {
        IpcResponse::Settings(settings) => Ok(settings),
        other => anyhow::bail!("unexpected daemon response to GetSettings: {other:?}"),
    }
}

async fn apply_settings_update(
    client: &IpcClient,
    patch: DaemonSettingsPatch,
) -> anyhow::Result<DaemonSettings> {
    match send_ipc(
        client,
        IpcRequest::UpdateSettings { patch },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Settings(settings) => Ok(settings),
        other => anyhow::bail!("unexpected daemon response to UpdateSettings: {other:?}"),
    }
}

#[derive(Debug, Default)]
struct ParsedConfigSet {
    patch: DaemonSettingsPatch,
    stderr_notes: Vec<String>,
}

async fn handle_set(data_dir: &Path, key: &str, value: &str, json: bool) -> anyhow::Result<()> {
    let parsed = parse_config_set_with_notes(key, value)?;
    for note in &parsed.stderr_notes {
        eprintln!("{note}");
    }

    let touches_proxy = parsed.patch.proxy.is_some();
    let password_mutated = parsed
        .patch
        .proxy
        .as_ref()
        .is_some_and(|p| matches!(p.password, Some(Some(_))));

    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let before_proxy = if touches_proxy {
        Some(fetch_settings(&connected.client).await?.proxy)
    } else {
        None
    };

    let updated = apply_settings_update(&connected.client, parsed.patch).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&updated)?);
    } else {
        println!("Updated setting '{key}'.");
        if matches!(
            key.trim().to_ascii_lowercase().replace('_', "-").as_str(),
            "web-ui-host" | "web-ui-bind"
        ) {
            println!(
                "Note: run `agy-acp-proxy ui --host {}` (or restart the daemon) to apply to the running Web UI.",
                updated.web_ui_host
            );
        }
        if let Some(before) = &before_proxy {
            print_proxy_recycle_notice_if_changed(before, &updated.proxy, password_mutated);
        }
        print_human_settings(&updated);
    }
    Ok(())
}

async fn handle_proxy(data_dir: &Path, args: ConfigProxyArgs) -> anyhow::Result<()> {
    match args.command {
        ConfigProxyCommand::Show { json } => handle_proxy_show(data_dir, json).await,
        ConfigProxyCommand::Set {
            url,
            enable: _,
            disable,
            username,
            password_stdin,
            clear_auth,
            no_proxy,
            ca_cert,
            json,
        } => {
            handle_proxy_set(
                data_dir,
                ProxySetParams {
                    url,
                    disable,
                    username,
                    password_stdin,
                    clear_auth,
                    no_proxy,
                    ca_cert,
                    json,
                },
            )
            .await
        }
        ConfigProxyCommand::Enable { json } => handle_proxy_enable(data_dir, json).await,
        ConfigProxyCommand::Disable { json } => handle_proxy_disable(data_dir, json).await,
        ConfigProxyCommand::Clear { json } => handle_proxy_clear(data_dir, json).await,
        ConfigProxyCommand::Test {
            url,
            username,
            password_stdin,
            ca_cert,
            json,
        } => handle_proxy_test(data_dir, url, username, password_stdin, ca_cert, json).await,
    }
}

async fn handle_proxy_show(data_dir: &Path, json: bool) -> anyhow::Result<()> {
    let settings = load_settings_online_or_offline(data_dir).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&settings.proxy)?);
    } else {
        print_human_proxy_settings(&settings.proxy);
    }
    Ok(())
}

struct ProxySetParams {
    url: String,
    disable: bool,
    username: Option<String>,
    password_stdin: bool,
    clear_auth: bool,
    no_proxy: Option<String>,
    ca_cert: Option<String>,
    json: bool,
}

async fn handle_proxy_set(data_dir: &Path, params: ProxySetParams) -> anyhow::Result<()> {
    let endpoint = validate_and_normalize_proxy_url(&params.url).map_err(anyhow::Error::msg)?;
    let has_inline_creds =
        endpoint.extracted_username.is_some() || endpoint.extracted_password.is_some();

    if params.clear_auth && has_inline_creds {
        anyhow::bail!("--clear-auth cannot be combined with inline credentials in proxy URL");
    }
    if params.password_stdin && endpoint.extracted_password.is_some() {
        anyhow::bail!("--password-stdin cannot be combined with an inline password in proxy URL");
    }
    if params.username.is_some() && has_inline_creds {
        anyhow::bail!("--username cannot be combined with inline credentials in proxy URL");
    }

    if let Some(ref raw_user) = params.username {
        validate_proxy_credentials(Some(endpoint.scheme), Some(raw_user), None, false)
            .map_err(anyhow::Error::msg)?;
    }

    let parsed_no_proxy = match params.no_proxy.as_deref() {
        Some(raw) => Some(parse_no_proxy_arg(raw)?),
        None => None,
    };
    let parsed_ca_cert = match params.ca_cert.as_deref() {
        Some(raw) => Some(parse_ca_cert_arg(raw)?),
        None => None,
    };

    let stdin_password = if params.password_stdin {
        Some(read_password_from_stdin().await?)
    } else {
        None
    };

    if endpoint.extracted_password.is_some() {
        eprintln!(
            "Notice: inline proxy password in URL is visible in process arguments; prefer 'agy-acp-proxy config proxy set <URL> --username <USER> --password-stdin'."
        );
    }
    if endpoint.normalized_from_socks5h {
        eprintln!(
            "Note: normalized socks5h:// to socks5:// (agy uses remote DNS resolution with socks5://)."
        );
    }

    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let current = fetch_settings(&connected.client).await?;

    let current_canonical_url = current.proxy.url.as_deref().map(|raw| {
        validate_and_normalize_proxy_url(raw)
            .map(|ep| ep.canonical_url)
            .unwrap_or_else(|_| raw.to_owned())
    });
    let url_changed = current_canonical_url.as_deref() != Some(endpoint.canonical_url.as_str());
    let no_auth_specified = !has_inline_creds
        && params.username.is_none()
        && !params.password_stdin
        && !params.clear_auth;
    let had_saved_auth = current.proxy.has_password || current.proxy.username.is_some();

    let (patch_username, patch_password) = if params.clear_auth {
        (Some(None), Some(None))
    } else if no_auth_specified && url_changed && had_saved_auth {
        eprintln!("Cleared previously saved credentials because the proxy endpoint changed");
        (Some(None), Some(None))
    } else {
        let resolved_username = endpoint.extracted_username.clone().or(params.username);
        let resolved_password = endpoint.extracted_password.clone().or(stdin_password);
        let patch_password = if let Some(pw) = resolved_password {
            Some(Some(pw))
        } else if endpoint.extracted_username.is_some() {
            // Inline `user@host:port` without a password explicitly clears any stale saved password.
            Some(None)
        } else {
            None
        };
        (resolved_username.map(Some), patch_password)
    };

    let password_mutated = matches!(patch_password, Some(Some(_)));
    let proxy_patch = ProxySettingsPatch {
        enabled: Some(!params.disable),
        url: Some(Some(endpoint.canonical_url)),
        username: patch_username,
        password: patch_password,
        no_proxy: parsed_no_proxy,
        ca_cert_path: parsed_ca_cert,
    };

    let updated = apply_settings_update(
        &connected.client,
        DaemonSettingsPatch {
            proxy: Some(proxy_patch),
            ..Default::default()
        },
    )
    .await?;

    if params.json {
        println!("{}", serde_json::to_string_pretty(&updated.proxy)?);
    } else {
        if !print_proxy_recycle_notice_if_changed(&current.proxy, &updated.proxy, password_mutated)
        {
            println!("Proxy settings saved.");
        }
        print_human_proxy_settings(&updated.proxy);
    }
    Ok(())
}

async fn handle_proxy_enable(data_dir: &Path, json: bool) -> anyhow::Result<()> {
    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let current = fetch_settings(&connected.client).await?;
    let updated = apply_settings_update(
        &connected.client,
        DaemonSettingsPatch {
            proxy: Some(ProxySettingsPatch {
                enabled: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&updated.proxy)?);
    } else {
        if !print_proxy_recycle_notice_if_changed(&current.proxy, &updated.proxy, false) {
            println!("Proxy is already enabled.");
        }
        print_human_proxy_settings(&updated.proxy);
    }
    Ok(())
}

async fn handle_proxy_disable(data_dir: &Path, json: bool) -> anyhow::Result<()> {
    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let current = fetch_settings(&connected.client).await?;
    let updated = apply_settings_update(
        &connected.client,
        DaemonSettingsPatch {
            proxy: Some(ProxySettingsPatch {
                enabled: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&updated.proxy)?);
    } else {
        if !print_proxy_recycle_notice_if_changed(&current.proxy, &updated.proxy, false) {
            println!("Proxy is already disabled.");
        }
        print_human_proxy_settings(&updated.proxy);
    }
    Ok(())
}

async fn handle_proxy_clear(data_dir: &Path, json: bool) -> anyhow::Result<()> {
    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let current = fetch_settings(&connected.client).await?;
    let updated = apply_settings_update(
        &connected.client,
        DaemonSettingsPatch {
            proxy: Some(ProxySettingsPatch {
                enabled: Some(false),
                url: Some(None),
                username: Some(None),
                password: Some(None),
                no_proxy: Some(Vec::new()),
                ca_cert_path: Some(None),
            }),
            ..Default::default()
        },
    )
    .await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&updated.proxy)?);
    } else {
        if !print_proxy_recycle_notice_if_changed(&current.proxy, &updated.proxy, false) {
            println!("Cleared saved proxy configuration.");
        }
        print_human_proxy_settings(&updated.proxy);
    }
    Ok(())
}

async fn handle_proxy_test(
    data_dir: &Path,
    url: Option<String>,
    username: Option<String>,
    password_stdin: bool,
    ca_cert: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let parsed_url: Option<ParsedProxyEndpoint> = match url.as_deref() {
        Some(raw) => {
            let ep = validate_and_normalize_proxy_url(raw).map_err(anyhow::Error::msg)?;
            let has_inline_creds =
                ep.extracted_username.is_some() || ep.extracted_password.is_some();
            if password_stdin && ep.extracted_password.is_some() {
                anyhow::bail!(
                    "--password-stdin cannot be combined with an inline password in proxy URL"
                );
            }
            if username.is_some() && has_inline_creds {
                anyhow::bail!("--username cannot be combined with inline credentials in proxy URL");
            }
            if ep.extracted_password.is_some() {
                eprintln!(
                    "Notice: inline proxy password in URL is visible in process arguments; prefer '--password-stdin'."
                );
            }
            if ep.normalized_from_socks5h {
                eprintln!(
                    "Note: normalized socks5h:// to socks5:// (agy uses remote DNS resolution with socks5://)."
                );
            }
            Some(ep)
        }
        None => None,
    };

    let ca_cert_path = match ca_cert.as_deref() {
        Some(raw) => {
            if raw.chars().any(char::is_control) {
                anyhow::bail!("--ca-cert must not contain control characters");
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--ca-cert cannot be empty");
            }
            Some(PathBuf::from(trimmed))
        }
        None => None,
    };

    let stdin_password = if password_stdin {
        Some(read_password_from_stdin().await?)
    } else {
        None
    };

    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let current = fetch_settings(&connected.client).await?;

    let request = build_proxy_test_request(
        &current.proxy,
        parsed_url.as_ref(),
        username,
        stdin_password,
        ca_cert_path,
    );

    let result: ProxyTestResult = match send_ipc(
        &connected.client,
        IpcRequest::TestProxy { request },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::ProxyTest(res) => res,
        other => anyhow::bail!("unexpected daemon response to TestProxy: {other:?}"),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        let status_label = if result.ok && result.stage == "tls_note" {
            "PARTIAL (TCP-only)"
        } else if result.ok {
            "OK"
        } else {
            "FAILED"
        };
        let target = if result.redacted_url.is_empty() {
            "(none)"
        } else {
            result.redacted_url.as_str()
        };
        println!(
            "Proxy test {status_label} [{}] ({}ms) {target}: {}",
            result.stage, result.latency_ms, result.message
        );
    }

    if !result.ok {
        return Err(CliExitError::silent(1).into());
    }
    Ok(())
}

fn build_proxy_test_request(
    saved: &ProxySettings,
    parsed_url: Option<&ParsedProxyEndpoint>,
    explicit_username: Option<String>,
    stdin_password: Option<String>,
    ca_cert_path: Option<PathBuf>,
) -> ProxyTestRequest {
    let saved_canonical_url = saved.url.as_deref().map(|raw| {
        validate_and_normalize_proxy_url(raw)
            .map(|ep| ep.canonical_url)
            .unwrap_or_else(|_| raw.to_owned())
    });

    let inline_username = parsed_url.and_then(|ep| ep.extracted_username.clone());
    let inline_password = parsed_url.and_then(|ep| ep.extracted_password.clone());
    let resolved_username = inline_username.or(explicit_username);
    let resolved_password = inline_password.or(stdin_password);

    let url_matches = match parsed_url {
        None => true,
        Some(ep) => saved_canonical_url.as_deref() == Some(ep.canonical_url.as_str()),
    };
    let username_matches = match resolved_username.as_deref() {
        None => true,
        Some(u) => saved.username.as_deref() == Some(u),
    };

    let use_saved_password = resolved_password.is_none() && url_matches && username_matches;

    ProxyTestRequest {
        url: parsed_url.map(|ep| ep.canonical_url.clone()),
        username: resolved_username,
        password: resolved_password,
        use_saved_password,
        ca_cert_path,
    }
}

async fn read_password_from_stdin() -> anyhow::Result<String> {
    if std::io::stdin().is_terminal() {
        eprint!("Proxy password (input will echo; pipe via stdin to hide): ");
        let _ = std::io::stderr().flush();
    }

    let stdin = tokio::io::stdin();
    tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => {
            anyhow::bail!("cancelled before receiving proxy password");
        }
        res = read_password_from_reader(stdin) => res,
    }
}

async fn read_password_from_reader<R>(reader: R) -> anyhow::Result<String>
where
    R: AsyncRead + Unpin,
{
    let mut limited = BufReader::new(reader.take(MAX_STDIN_PASSWORD_BYTES + 1));
    let mut raw_bytes = Vec::new();
    let n = limited.read_until(b'\n', &mut raw_bytes).await?;
    if n == 0 {
        anyhow::bail!("stdin closed (EOF) before receiving proxy password");
    }

    if raw_bytes.last() == Some(&b'\n') {
        raw_bytes.pop();
        if raw_bytes.last() == Some(&b'\r') {
            raw_bytes.pop();
        }
    } else if raw_bytes.last() == Some(&b'\r') {
        raw_bytes.pop();
    }

    if (raw_bytes.len() as u64) > MAX_STDIN_PASSWORD_BYTES {
        anyhow::bail!(
            "proxy password from stdin exceeds maximum length of {MAX_STDIN_PASSWORD_BYTES} bytes"
        );
    }

    let password = String::from_utf8(raw_bytes)
        .map_err(|_| anyhow::anyhow!("proxy password from stdin must be valid UTF-8"))?;
    if password.is_empty() {
        anyhow::bail!("proxy password from stdin cannot be empty");
    }
    if password.chars().any(char::is_control) {
        anyhow::bail!("proxy password must not contain control characters");
    }

    Ok(password)
}

fn parse_no_proxy_arg(raw: &str) -> anyhow::Result<Vec<String>> {
    if raw.chars().any(char::is_control) {
        anyhow::bail!("proxy-no-proxy must not contain control characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let entries: Vec<String> = trimmed.split(',').map(str::to_owned).collect();
    normalize_no_proxy_entries(&entries).map_err(anyhow::Error::msg)
}

fn parse_ca_cert_arg(raw: &str) -> anyhow::Result<Option<PathBuf>> {
    if raw.chars().any(char::is_control) {
        anyhow::bail!("proxy-ca-cert must not contain control characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(trimmed)))
    }
}

fn proxy_routing_changed(
    before: &ProxySettings,
    after: &ProxySettings,
    password_mutated: bool,
) -> bool {
    let was_active = before.enabled && before.url.is_some();
    let is_active = after.enabled && after.url.is_some();
    if !was_active && !is_active {
        return false;
    }
    if was_active != is_active {
        return true;
    }
    before != after || password_mutated
}

fn print_proxy_recycle_notice_if_changed(
    before: &ProxySettings,
    after: &ProxySettings,
    password_mutated: bool,
) -> bool {
    if !proxy_routing_changed(before, after, password_mutated) {
        return false;
    }

    let is_active = after.enabled && after.url.is_some();
    if is_active {
        let redacted_url = after.url.as_deref().unwrap_or("none");
        println!(
            "Proxy applied ({redacted_url}). Idle agy instances are being recycled; active sessions will switch on their next turn. Note: any in-progress login flow must be restarted to use the new proxy."
        );
    } else {
        println!(
            "Proxy disabled. Idle agy instances are being recycled; active sessions will switch to direct/system routing on their next turn."
        );
    }
    true
}

/// Parses a `config set <key> <value>` pair into a validated [`DaemonSettingsPatch`].
#[cfg(test)]
pub fn parse_config_set_patch(key: &str, value: &str) -> anyhow::Result<DaemonSettingsPatch> {
    parse_config_set_with_notes(key, value).map(|parsed| parsed.patch)
}

fn parse_config_set_with_notes(key: &str, value: &str) -> anyhow::Result<ParsedConfigSet> {
    let normalized_key = key.trim().to_ascii_lowercase().replace('_', "-");
    let trimmed_val = value.trim();
    let mut patch = DaemonSettingsPatch::default();
    let mut stderr_notes = Vec::new();

    match normalized_key.as_str() {
        "shared-dir" | "canonical-shared-root" => {
            if trimmed_val.is_empty() {
                anyhow::bail!("shared-dir cannot be empty");
            }
            patch.canonical_shared_root = Some(PathBuf::from(trimmed_val));
        }
        "t3-profile" | "t3-profile-dir" => {
            if trimmed_val.is_empty() || trimmed_val.eq_ignore_ascii_case("none") {
                patch.t3_profile_dir = Some(None);
            } else {
                patch.t3_profile_dir = Some(Some(PathBuf::from(trimmed_val)));
            }
        }
        "agy-bin" | "agy-binary-path" => {
            if trimmed_val.is_empty() || trimmed_val.eq_ignore_ascii_case("auto") {
                patch.agy_binary_path = Some(None);
            } else {
                patch.agy_binary_path = Some(Some(PathBuf::from(trimmed_val)));
            }
        }
        "probe-concurrency" | "max-concurrent-probes" => {
            let parsed = trimmed_val.parse::<usize>().map_err(|err| {
                anyhow::anyhow!("invalid probe-concurrency '{trimmed_val}': {err}")
            })?;
            if parsed == 0 {
                anyhow::bail!("probe-concurrency must be >= 1");
            }
            patch.max_concurrent_probes = Some(parsed);
        }
        "max-concurrent-sessions" | "max-concurrent-sessions-per-account" => {
            let parsed = trimmed_val.parse::<usize>().map_err(|err| {
                anyhow::anyhow!("invalid max-concurrent-sessions '{trimmed_val}': {err}")
            })?;
            patch.max_concurrent_sessions_per_account = Some(parsed);
        }
        "proactive-switch-threshold" => {
            let parsed = trimmed_val.parse::<f64>().map_err(|err| {
                anyhow::anyhow!("invalid proactive-switch-threshold '{trimmed_val}': {err}")
            })?;
            if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
                anyhow::bail!("proactive-switch-threshold must be finite and between 0.0 and 1.0");
            }
            patch.proactive_switch_threshold = Some(parsed);
        }
        "idle-evict-secs" => {
            let parsed = trimmed_val
                .parse::<u64>()
                .map_err(|err| anyhow::anyhow!("invalid idle-evict-secs '{trimmed_val}': {err}"))?;
            patch.idle_evict_secs = Some(parsed);
        }
        "max-failovers" | "max-failovers-per-turn" => {
            let parsed = trimmed_val
                .parse::<usize>()
                .map_err(|err| anyhow::anyhow!("invalid max-failovers '{trimmed_val}': {err}"))?;
            patch.max_failovers_per_turn = Some(parsed);
        }
        "hot-tier-size" => {
            let parsed = trimmed_val
                .parse::<usize>()
                .map_err(|err| anyhow::anyhow!("invalid hot-tier-size '{trimmed_val}': {err}"))?;
            if parsed == 0 {
                anyhow::bail!("hot-tier-size must be >= 1");
            }
            patch.hot_tier_size = Some(parsed);
        }
        "web-ui-host" | "web-ui-bind" => {
            let parsed = WebUiBindMode::parse(trimmed_val).map_err(anyhow::Error::msg)?;
            patch.web_ui_host = Some(parsed.as_canonical_str());
        }
        "web-ui-port" => {
            let parsed = trimmed_val
                .parse::<u16>()
                .map_err(|err| anyhow::anyhow!("invalid web-ui-port '{trimmed_val}': {err}"))?;
            patch.web_ui_port = Some(parsed);
        }
        "custom-models" => {
            let list = if trimmed_val.is_empty() {
                Vec::new()
            } else {
                trimmed_val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            };
            patch.custom_models = Some(list);
        }
        "proxy-enabled" => {
            let enabled = match trimmed_val.to_ascii_lowercase().as_str() {
                "true" | "1" | "on" => true,
                "false" | "0" | "off" => false,
                _ => anyhow::bail!(
                    "invalid proxy-enabled '{trimmed_val}'; expected true, false, 1, 0, on, or off"
                ),
            };
            patch.proxy = Some(ProxySettingsPatch {
                enabled: Some(enabled),
                ..Default::default()
            });
        }
        "proxy-url" => {
            if value.chars().any(char::is_control) {
                anyhow::bail!("proxy-url must not contain control characters");
            }
            if trimmed_val.is_empty() || trimmed_val.eq_ignore_ascii_case("none") {
                patch.proxy = Some(ProxySettingsPatch {
                    url: Some(None),
                    username: Some(None),
                    password: Some(None),
                    ..Default::default()
                });
            } else {
                let endpoint =
                    validate_and_normalize_proxy_url(trimmed_val).map_err(anyhow::Error::msg)?;
                if endpoint.normalized_from_socks5h {
                    stderr_notes.push(
                        "Note: normalized socks5h:// to socks5:// (agy uses remote DNS resolution with socks5://)."
                            .to_owned(),
                    );
                }
                let mut proxy_patch = ProxySettingsPatch {
                    url: Some(Some(endpoint.canonical_url)),
                    ..Default::default()
                };
                if let Some(user) = endpoint.extracted_username {
                    proxy_patch.username = Some(Some(user));
                    if let Some(pass) = endpoint.extracted_password {
                        proxy_patch.password = Some(Some(pass));
                        stderr_notes.push(
                            "Notice: inline proxy password in URL is visible in process arguments; prefer 'agy-acp-proxy config proxy set <URL> --username <USER> --password-stdin'."
                                .to_owned(),
                        );
                    } else {
                        proxy_patch.password = Some(None);
                    }
                }
                patch.proxy = Some(proxy_patch);
            }
        }
        "proxy-username" => {
            if value.chars().any(char::is_control) {
                anyhow::bail!("proxy-username must not contain control characters");
            }
            if trimmed_val.is_empty() || trimmed_val.eq_ignore_ascii_case("none") {
                patch.proxy = Some(ProxySettingsPatch {
                    username: Some(None),
                    password: Some(None),
                    ..Default::default()
                });
            } else {
                validate_proxy_credentials(None, Some(trimmed_val), None, false)
                    .map_err(anyhow::Error::msg)?;
                patch.proxy = Some(ProxySettingsPatch {
                    username: Some(Some(trimmed_val.to_owned())),
                    ..Default::default()
                });
            }
        }
        "proxy-password" => {
            // Preserve exact password bytes without `.trim()`; only match literal "none" case-insensitively.
            if value.eq_ignore_ascii_case("none") {
                patch.proxy = Some(ProxySettingsPatch {
                    password: Some(None),
                    ..Default::default()
                });
            } else {
                if value.is_empty() {
                    anyhow::bail!("proxy password cannot be empty (use 'none' to clear)");
                }
                if value.chars().any(char::is_control) {
                    anyhow::bail!("proxy password must not contain control characters");
                }
                stderr_notes.push(
                    "Notice: passing proxy passwords on the command line exposes them in process arguments and shell history; prefer 'agy-acp-proxy config proxy set <URL> --username <USER> --password-stdin'."
                        .to_owned(),
                );
                patch.proxy = Some(ProxySettingsPatch {
                    password: Some(Some(value.to_owned())),
                    ..Default::default()
                });
            }
        }
        "proxy-no-proxy" => {
            let entries = parse_no_proxy_arg(value)?;
            patch.proxy = Some(ProxySettingsPatch {
                no_proxy: Some(entries),
                ..Default::default()
            });
        }
        "proxy-ca-cert" => {
            let ca_cert = parse_ca_cert_arg(value)?;
            patch.proxy = Some(ProxySettingsPatch {
                ca_cert_path: Some(ca_cert),
                ..Default::default()
            });
        }
        other => {
            anyhow::bail!(
                "unknown config key '{other}'; supported keys: shared-dir, t3-profile, agy-bin, probe-concurrency, max-concurrent-sessions, proactive-switch-threshold, idle-evict-secs, max-failovers, hot-tier-size, web-ui-host, web-ui-port, custom-models, proxy-enabled, proxy-url, proxy-username, proxy-password, proxy-no-proxy, proxy-ca-cert"
            );
        }
    }

    Ok(ParsedConfigSet {
        patch,
        stderr_notes,
    })
}

fn print_human_settings(settings: &DaemonSettings) {
    println!(
        "agy-bin:                     {}",
        settings
            .agy_binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "auto".to_owned())
    );
    println!(
        "shared-dir:                  {}",
        settings.canonical_shared_root.display()
    );
    println!(
        "t3-profile:                  {}",
        settings
            .t3_profile_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_owned())
    );
    println!("web-ui-host:                 {}", settings.web_ui_host);
    println!("web-ui-port:                 {}", settings.web_ui_port);
    println!(
        "probe-concurrency:           {}",
        settings.max_concurrent_probes
    );
    println!(
        "max-concurrent-sessions:     {}",
        settings.max_concurrent_sessions_per_account
    );
    println!(
        "proactive-switch-threshold:  {}",
        settings.proactive_switch_threshold
    );
    println!("idle-evict-secs:             {}", settings.idle_evict_secs);
    println!(
        "max-failovers:               {}",
        settings.max_failovers_per_turn
    );
    println!("hot-tier-size:               {}", settings.hot_tier_size);
    println!(
        "custom-models:               {}",
        if settings.custom_models.is_empty() {
            "(none)".to_owned()
        } else {
            settings.custom_models.join(", ")
        }
    );
    print_human_proxy_settings(&settings.proxy);
}

fn print_human_proxy_settings(proxy: &ProxySettings) {
    println!("proxy-enabled:               {}", proxy.enabled);
    println!(
        "proxy-url:                   {}",
        proxy.url.as_deref().unwrap_or("none")
    );
    println!(
        "proxy-username:              {}",
        proxy.username.as_deref().unwrap_or("none")
    );
    println!(
        "proxy-password:              {}",
        if proxy.has_password {
            "(set)"
        } else {
            "(none)"
        }
    );
    println!(
        "proxy-no-proxy:              {}",
        if proxy.no_proxy.is_empty() {
            "(default: localhost, 127.0.0.1, ::1)".to_owned()
        } else {
            format!(
                "{} (always includes localhost, 127.0.0.1, ::1)",
                proxy.no_proxy.join(", ")
            )
        }
    );
    println!(
        "proxy-ca-cert:               {}",
        proxy
            .ca_cert_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_owned())
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_config_set_keys_and_rejects_invalid_values() {
        let p = parse_config_set_patch("shared-dir", "/tmp/shared").expect("shared-dir");
        assert_eq!(p.canonical_shared_root, Some(PathBuf::from("/tmp/shared")));
        assert!(parse_config_set_patch("shared-dir", "   ").is_err());

        let p = parse_config_set_patch("t3-profile", "/tmp/t3-prof").expect("t3-profile");
        assert_eq!(p.t3_profile_dir, Some(Some(PathBuf::from("/tmp/t3-prof"))));
        assert_eq!(
            parse_config_set_patch("t3-profile", "none")
                .expect("clear t3")
                .t3_profile_dir,
            Some(None)
        );
        assert_eq!(
            parse_config_set_patch("t3-profile", "")
                .expect("empty t3")
                .t3_profile_dir,
            Some(None)
        );

        let p = parse_config_set_patch("agy-bin", "/usr/bin/agy").expect("agy-bin");
        assert_eq!(p.agy_binary_path, Some(Some(PathBuf::from("/usr/bin/agy"))));
        assert_eq!(
            parse_config_set_patch("agy-bin", "AUTO")
                .expect("auto agy-bin")
                .agy_binary_path,
            Some(None)
        );
        assert_eq!(
            parse_config_set_patch("agy-bin", "")
                .expect("empty agy-bin")
                .agy_binary_path,
            Some(None)
        );

        assert_eq!(
            parse_config_set_patch("probe-concurrency", "3")
                .expect("probe")
                .max_concurrent_probes,
            Some(3)
        );
        assert!(parse_config_set_patch("probe-concurrency", "0").is_err());

        assert_eq!(
            parse_config_set_patch("max-concurrent-sessions", "0")
                .expect("sessions")
                .max_concurrent_sessions_per_account,
            Some(0)
        );

        assert_eq!(
            parse_config_set_patch("proactive-switch-threshold", "0.15")
                .expect("threshold")
                .proactive_switch_threshold,
            Some(0.15)
        );
        assert!(parse_config_set_patch("proactive-switch-threshold", "1.5").is_err());
        assert!(parse_config_set_patch("proactive-switch-threshold", "NaN").is_err());

        assert_eq!(
            parse_config_set_patch("idle-evict-secs", "900")
                .expect("idle")
                .idle_evict_secs,
            Some(900)
        );
        assert_eq!(
            parse_config_set_patch("max-failovers", "5")
                .expect("failovers")
                .max_failovers_per_turn,
            Some(5)
        );
        assert_eq!(
            parse_config_set_patch("hot-tier-size", "4")
                .expect("hot-tier")
                .hot_tier_size,
            Some(4)
        );
        assert!(parse_config_set_patch("hot-tier-size", "0").is_err());

        assert_eq!(
            parse_config_set_patch("web-ui-host", "tailscale")
                .expect("web-ui-host tailscale")
                .web_ui_host
                .as_deref(),
            Some("tailscale")
        );
        assert_eq!(
            parse_config_set_patch("web-ui-bind", "0.0.0.0")
                .expect("web-ui-bind 0.0.0.0")
                .web_ui_host
                .as_deref(),
            Some("0.0.0.0")
        );
        assert_eq!(
            parse_config_set_patch("web-ui-host", "auto")
                .expect("web-ui-host auto")
                .web_ui_host
                .as_deref(),
            Some("auto")
        );
        assert_eq!(
            parse_config_set_patch("web-ui-host", "localhost")
                .expect("web-ui-host localhost")
                .web_ui_host
                .as_deref(),
            Some("127.0.0.1")
        );
        assert!(parse_config_set_patch("web-ui-host", "not-an-ip.example").is_err());

        assert_eq!(
            parse_config_set_patch("web-ui-port", "4545")
                .expect("port")
                .web_ui_port,
            Some(4545)
        );
        assert_eq!(
            parse_config_set_patch("custom-models", "gemini-3.8-flash-high, claude-opus-4-6 , ")
                .expect("custom-models")
                .custom_models,
            Some(vec![
                "gemini-3.8-flash-high".to_owned(),
                "claude-opus-4-6".to_owned(),
            ])
        );
        assert_eq!(
            parse_config_set_patch("custom-models", "")
                .expect("clear custom-models")
                .custom_models,
            Some(Vec::new())
        );

        let unknown_err = parse_config_set_patch("unknown-key", "val")
            .expect_err("unknown key must fail")
            .to_string();
        for key in [
            "proxy-enabled",
            "proxy-url",
            "proxy-username",
            "proxy-password",
            "proxy-no-proxy",
            "proxy-ca-cert",
        ] {
            assert!(
                unknown_err.contains(key),
                "unknown-key error should list '{key}': {unknown_err}"
            );
        }

        // Proxy keys
        for (raw, expected) in [
            ("true", true),
            ("1", true),
            ("ON", true),
            ("false", false),
            ("0", false),
            ("off", false),
        ] {
            let p = parse_config_set_patch("proxy-enabled", raw).expect("proxy-enabled");
            assert_eq!(p.proxy.expect("proxy").enabled, Some(expected));
        }
        assert!(parse_config_set_patch("proxy-enabled", "maybe").is_err());

        let parsed_socks5h =
            parse_config_set_with_notes("proxy-url", "socks5h://PROXY.CORP:1080").expect("socks5h");
        let proxy_patch = parsed_socks5h.patch.proxy.expect("proxy patch");
        assert_eq!(
            proxy_patch.url,
            Some(Some("socks5://proxy.corp:1080".to_owned()))
        );
        assert!(
            parsed_socks5h
                .stderr_notes
                .iter()
                .any(|n| n.contains("normalized socks5h:// to socks5://"))
        );

        let parsed_inline =
            parse_config_set_with_notes("proxy-url", "http://alice:p%40ss@127.0.0.1:8080")
                .expect("inline user:pass");
        let inline_patch = parsed_inline.patch.proxy.expect("inline proxy patch");
        assert_eq!(
            inline_patch.url,
            Some(Some("http://127.0.0.1:8080".to_owned()))
        );
        assert_eq!(inline_patch.username, Some(Some("alice".to_owned())));
        assert_eq!(inline_patch.password, Some(Some("p@ss".to_owned())));
        assert!(
            parsed_inline
                .stderr_notes
                .iter()
                .any(|n| n.contains("--password-stdin"))
        );

        let user_only = parse_config_set_patch("proxy-url", "http://alice@127.0.0.1:8080")
            .expect("inline user@");
        let user_only_patch = user_only.proxy.expect("user-only proxy patch");
        assert_eq!(user_only_patch.username, Some(Some("alice".to_owned())));
        assert_eq!(user_only_patch.password, Some(None));

        let clear_url = parse_config_set_patch("proxy-url", "none").expect("clear proxy-url");
        let clear_url_patch = clear_url.proxy.expect("clear url patch");
        assert_eq!(clear_url_patch.url, Some(None));
        assert_eq!(clear_url_patch.username, Some(None));
        assert_eq!(clear_url_patch.password, Some(None));

        assert!(parse_config_set_patch("proxy-url", "socks4://127.0.0.1:1080").is_err());
        assert!(parse_config_set_patch("proxy-url", "http://127.0.0.1:8080\n").is_err());
        assert!(parse_config_set_patch("proxy-url", "\thttp://127.0.0.1:8080").is_err());
        assert!(parse_config_set_patch("proxy-url", "none\r\n").is_err());

        let clear_user =
            parse_config_set_patch("proxy-username", "none").expect("clear proxy-username");
        let clear_user_patch = clear_user.proxy.expect("clear user patch");
        assert_eq!(clear_user_patch.username, Some(None));
        assert_eq!(clear_user_patch.password, Some(None));
        assert!(parse_config_set_patch("proxy-username", "alice\n").is_err());
        assert!(parse_config_set_patch("proxy-username", "\talice").is_err());
        assert!(parse_config_set_patch("proxy-username", "none\n").is_err());

        // proxy-password must NOT trim leading/trailing spaces and must support leading hyphens.
        let spaced_pw = parse_config_set_with_notes("proxy-password", "  -keep spaces  ")
            .expect("spaced password");
        assert_eq!(
            spaced_pw.patch.proxy.expect("pw patch").password,
            Some(Some("  -keep spaces  ".to_owned()))
        );
        assert!(
            spaced_pw
                .stderr_notes
                .iter()
                .any(|n| n.contains("--password-stdin"))
        );
        assert_eq!(
            parse_config_set_patch("proxy-password", "NONE")
                .expect("clear pw")
                .proxy
                .expect("pw patch")
                .password,
            Some(None)
        );
        assert!(parse_config_set_patch("proxy-password", "").is_err());
        assert!(parse_config_set_patch("proxy-password", "bad\npass").is_err());

        let no_proxy =
            parse_config_set_patch("proxy-no-proxy", ".corp.local, 10.0.0.0/8, localhost")
                .expect("no-proxy");
        assert_eq!(
            no_proxy.proxy.expect("np patch").no_proxy,
            Some(vec![".corp.local".to_owned(), "10.0.0.0/8".to_owned()])
        );
        assert_eq!(
            parse_config_set_patch("proxy-no-proxy", "none")
                .expect("clear no-proxy")
                .proxy
                .expect("np patch")
                .no_proxy,
            Some(Vec::new())
        );

        assert_eq!(
            parse_config_set_patch("proxy-ca-cert", "/etc/ssl/corp.pem")
                .expect("ca-cert")
                .proxy
                .expect("ca patch")
                .ca_cert_path,
            Some(Some(PathBuf::from("/etc/ssl/corp.pem")))
        );
        assert_eq!(
            parse_config_set_patch("proxy-ca-cert", "none")
                .expect("clear ca-cert")
                .proxy
                .expect("ca patch")
                .ca_cert_path,
            Some(None)
        );
    }

    #[tokio::test]
    async fn read_password_from_reader_preserves_spaces_strips_eol_and_enforces_limits() {
        assert_eq!(
            read_password_from_reader(b"  secret pass  \n".as_slice())
                .await
                .expect("lf"),
            "  secret pass  "
        );
        assert_eq!(
            read_password_from_reader(b"  secret pass  \r\n".as_slice())
                .await
                .expect("crlf"),
            "  secret pass  "
        );
        assert_eq!(
            read_password_from_reader(b"-no-newline ".as_slice())
                .await
                .expect("eof"),
            "-no-newline "
        );
        assert!(read_password_from_reader(b"".as_slice()).await.is_err());
        assert!(read_password_from_reader(b"\r\n".as_slice()).await.is_err());
        assert!(
            read_password_from_reader(b"bad\x07bell\n".as_slice())
                .await
                .is_err()
        );
        let too_big = vec![b'a'; (MAX_STDIN_PASSWORD_BYTES as usize) + 1];
        assert!(read_password_from_reader(too_big.as_slice()).await.is_err());
    }

    #[test]
    fn build_proxy_test_request_enforces_saved_password_reuse_conditions() {
        let saved = ProxySettings {
            enabled: true,
            url: Some("http://127.0.0.1:8080".to_owned()),
            username: Some("alice".to_owned()),
            has_password: true,
            no_proxy: Vec::new(),
            ca_cert_path: None,
        };

        // Omitted overrides -> reuse saved password.
        let req = build_proxy_test_request(&saved, None, None, None, None);
        assert!(req.use_saved_password);

        // Matching canonical URL + matching username -> reuse saved password.
        let same_ep = validate_and_normalize_proxy_url("http://127.0.0.1:8080").expect("ep");
        let req =
            build_proxy_test_request(&saved, Some(&same_ep), Some("alice".to_owned()), None, None);
        assert!(req.use_saved_password);

        // Different URL -> MUST NOT reuse saved password.
        let other_ep = validate_and_normalize_proxy_url("http://127.0.0.1:9090").expect("ep");
        let req = build_proxy_test_request(&saved, Some(&other_ep), None, None, None);
        assert!(!req.use_saved_password);

        // Different username -> MUST NOT reuse saved password.
        let req =
            build_proxy_test_request(&saved, Some(&same_ep), Some("bob".to_owned()), None, None);
        assert!(!req.use_saved_password);

        // Explicit stdin password -> MUST NOT reuse saved password.
        let req = build_proxy_test_request(
            &saved,
            Some(&same_ep),
            None,
            Some("new-pw".to_owned()),
            None,
        );
        assert!(!req.use_saved_password);

        // Inline different username without password -> MUST NOT reuse saved password.
        let inline_other_user_ep =
            validate_and_normalize_proxy_url("http://bob@127.0.0.1:8080").expect("ep");
        let req = build_proxy_test_request(&saved, Some(&inline_other_user_ep), None, None, None);
        assert!(!req.use_saved_password);
        assert_eq!(req.url.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(req.username.as_deref(), Some("bob"));
        assert_eq!(req.password, None);

        // Inline password in URL -> MUST NOT reuse saved password.
        let inline_ep =
            validate_and_normalize_proxy_url("http://alice:inline-pw@127.0.0.1:8080").expect("ep");
        let req = build_proxy_test_request(&saved, Some(&inline_ep), None, None, None);
        assert!(!req.use_saved_password);
        assert_eq!(req.url.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(req.username.as_deref(), Some("alice"));
        assert_eq!(req.password.as_deref(), Some("inline-pw"));
    }

    #[test]
    fn proxy_routing_changed_detects_effective_changes_accurately() {
        let disabled_a = ProxySettings::default();
        let disabled_b = ProxySettings {
            enabled: false,
            url: Some("http://127.0.0.1:8080".to_owned()),
            ..Default::default()
        };
        let enabled_a = ProxySettings {
            enabled: true,
            url: Some("http://127.0.0.1:8080".to_owned()),
            ..Default::default()
        };
        let enabled_a_with_pw = ProxySettings {
            enabled: true,
            url: Some("http://127.0.0.1:8080".to_owned()),
            has_password: true,
            ..Default::default()
        };
        let enabled_b = ProxySettings {
            enabled: true,
            url: Some("socks5://127.0.0.1:1080".to_owned()),
            ..Default::default()
        };

        assert!(!proxy_routing_changed(&disabled_a, &disabled_b, false));
        assert!(proxy_routing_changed(&disabled_b, &enabled_a, false));
        assert!(proxy_routing_changed(&enabled_a, &disabled_b, false));
        assert!(!proxy_routing_changed(&enabled_a, &enabled_a, false));
        assert!(proxy_routing_changed(&enabled_a, &enabled_a, true));
        assert!(proxy_routing_changed(&enabled_a_with_pw, &enabled_a, false));
        assert!(proxy_routing_changed(&enabled_a, &enabled_b, false));
    }

    #[tokio::test]
    async fn offline_config_get_falls_back_to_defaults_without_creating_proxy_db() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("fresh-pool");
        std::fs::create_dir_all(&data_dir).expect("mkdir");

        let settings = load_settings_online_or_offline(&data_dir)
            .await
            .expect("load offline defaults");
        assert!(!data_dir.join("proxy.db").exists());
        assert_eq!(settings, DaemonSettings::with_defaults(&data_dir));
    }
}
