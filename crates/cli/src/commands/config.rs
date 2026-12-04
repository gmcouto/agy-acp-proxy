//! `agy-acp-proxy config <get|set>` command handlers.

use std::path::{Path, PathBuf};

use agy_proxy_core::{
    DaemonSettings, DaemonSettingsPatch, IpcClientRole, IpcRequest, IpcResponse, WebUiBindMode,
};
use agy_proxy_ipc::RuntimePaths;
use agy_proxy_storage::ReadOnlyStorage;

use crate::cli::{ConfigArgs, ConfigCommand};
use crate::common::{
    DEFAULT_CLI_IPC_TIMEOUT, connect_or_start_daemon, resolve_effective_data_dir, send_ipc,
    try_connect_running_daemon,
};

/// Runs `agy-acp-proxy config <get|set>`.
pub async fn run(args: ConfigArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;

    match args.command {
        ConfigCommand::Get { json } => handle_get(&resolved_data_dir, json).await,
        ConfigCommand::Set { key, value, json } => {
            handle_set(&resolved_data_dir, &key, &value, json).await
        }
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
        return match send_ipc(
            &conn.client,
            IpcRequest::GetSettings,
            DEFAULT_CLI_IPC_TIMEOUT,
        )
        .await?
        {
            IpcResponse::Settings(settings) => Ok(settings),
            other => anyhow::bail!("unexpected daemon response to GetSettings: {other:?}"),
        };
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

async fn handle_set(data_dir: &Path, key: &str, value: &str, json: bool) -> anyhow::Result<()> {
    let patch = parse_config_set_patch(key, value)?;
    let connected = connect_or_start_daemon(data_dir, IpcClientRole::Cli, None).await?;
    let updated = match send_ipc(
        &connected.client,
        IpcRequest::UpdateSettings { patch },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Settings(settings) => settings,
        other => anyhow::bail!("unexpected daemon response to UpdateSettings: {other:?}"),
    };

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
        print_human_settings(&updated);
    }
    Ok(())
}

/// Parses a `config set <key> <value>` pair into a validated [`DaemonSettingsPatch`].
pub fn parse_config_set_patch(key: &str, value: &str) -> anyhow::Result<DaemonSettingsPatch> {
    let normalized_key = key.trim().to_ascii_lowercase().replace('_', "-");
    let trimmed_val = value.trim();
    let mut patch = DaemonSettingsPatch::default();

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
        other => {
            anyhow::bail!(
                "unknown config key '{other}'; supported keys: shared-dir, t3-profile, agy-bin, probe-concurrency, max-concurrent-sessions, proactive-switch-threshold, idle-evict-secs, max-failovers, hot-tier-size, web-ui-host, web-ui-port, custom-models"
            );
        }
    }

    Ok(patch)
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

        assert!(parse_config_set_patch("unknown-key", "val").is_err());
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
