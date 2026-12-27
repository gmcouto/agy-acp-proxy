//! `clap` command-line interface definitions for `agy-acp-proxy`.

use std::ffi::OsString;
use std::path::PathBuf;

use agy_proxy_core::{DEFAULT_CLIENT_DRAIN_TIMEOUT_SECS, MAX_CLIENT_DRAIN_TIMEOUT_SECS};
use clap::{Args, Parser, Subcommand};

/// Top-level CLI parser for `agy-acp-proxy`.
#[derive(Debug, Parser)]
#[command(
    name = "agy-acp-proxy",
    version,
    about = "ACP multiplexing proxy and Google Antigravity account pool manager"
)]
pub struct Cli {
    /// Override proxy data directory (defaults to AGY_ACP_PROXY_DATA_DIR, sidecar, or platform data dir).
    #[arg(long = "data-dir", global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Drop-in compatibility flag accepted before `usage` or `acp` (`t3code/antigravityUsageLimits.ts`
    /// invokes `agy --log-file <usageHome>/usage.log usage --json`). Non-global so trailing
    /// `agy acp --log-file <path>` flags remain in [`AcpArgs::raw_args`].
    #[arg(long = "log-file", hide = true, value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the stdio ACP proxy server (or `agy acp --login`), auto-starting the daemon if needed.
    Acp(AcpArgs),
    /// Run or manage the background daemon (SQLite writer, quota scheduler, IPC, Web UI).
    Daemon(DaemonArgs),
    /// Ensure the daemon is running and open (or print) the authenticated Web UI URL.
    Ui(UiArgs),
    /// Emit pool-aggregated usage limits in `agy usage --json` format or a summary table.
    Usage(UsageArgs),
    /// Manage backend Google Antigravity accounts in the pool.
    Accounts(AccountsArgs),
    /// Inspect or update persistent daemon configuration settings.
    Config(ConfigArgs),
    /// Install the `<data_dir>/bin/agy[.exe]` shim for T3 Code and optionally align a T3 profile.
    #[command(name = "install-shim")]
    InstallShim(InstallShimArgs),
    /// Run diagnostic health checks across binary discovery, permissions, links, shim, and temp dirs.
    Doctor(DoctorArgs),
}

/// Arguments accepted by `agy-acp-proxy acp [flags...]`.
#[derive(Debug, Args)]
pub struct AcpArgs {
    /// Permissive drop-in `agy acp` flags (`--gemini-dir`, `--app-data-dir`, `--login`, etc.).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub raw_args: Vec<OsString>,
}

/// Arguments accepted by `agy-acp-proxy daemon [start|status|stop]`.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Preferred TCP port for the embedded Web UI (`--port <port>`).
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Bind host for the embedded Web UI: `127.0.0.1` (default), `tailscale`, `auto`
    /// (Tailscale if detected, else `127.0.0.1`), `0.0.0.0` (all interfaces), or an explicit IP.
    #[arg(long, visible_alias = "bind", value_name = "HOST")]
    pub host: Option<String>,

    /// Shorthand for `--host tailscale`: bind the Web UI to the detected Tailscale/Tailnet IP
    /// (plus `127.0.0.1` loopback).
    #[arg(long, conflicts_with = "host")]
    pub tailscale: bool,

    /// Run the daemon in the foreground (default behavior).
    #[arg(long)]
    pub foreground: bool,

    /// Optional daemon management action (defaults to `start`).
    #[command(subcommand)]
    pub action: Option<DaemonCommand>,
}

/// Actions under `agy-acp-proxy daemon`.
#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Start the daemon in the foreground until Ctrl-C, SIGTERM, or IPC Shutdown.
    Start {
        /// Preferred TCP port for the embedded Web UI.
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,

        /// Bind host for the embedded Web UI (`127.0.0.1`, `tailscale`, `auto`, `0.0.0.0`, or an IP).
        #[arg(long, visible_alias = "bind", value_name = "HOST")]
        host: Option<String>,

        /// Shorthand for `--host tailscale`: bind the Web UI to the detected Tailscale/Tailnet IP.
        #[arg(long, conflicts_with = "host")]
        tailscale: bool,

        /// Run the daemon in the foreground (default behavior).
        #[arg(long)]
        foreground: bool,
    },
    /// Inspect running daemon status, pool overview, and active sessions.
    Status {
        /// Emit machine-readable JSON output (never includes auth tokens).
        #[arg(long)]
        json: bool,
    },
    /// Gracefully stop the running daemon via IPC (draining connected ACP clients by default).
    Stop {
        /// Explicitly drain connected `agy-acp-proxy acp` clients before stopping (default behavior).
        #[arg(long = "drain-clients", conflicts_with = "no_drain_clients")]
        drain_clients: bool,

        /// Stop only the daemon without draining connected `agy-acp-proxy acp` clients
        /// (allows same-binary ACP workers to reconnect seamlessly after a fast daemon restart).
        #[arg(long = "no-drain-clients", conflicts_with = "drain_clients")]
        no_drain_clients: bool,

        /// Maximum seconds to wait for connected ACP clients to drain cleanly before stopping (0..=120).
        #[arg(
            long = "drain-timeout",
            value_name = "SECS",
            default_value_t = DEFAULT_CLIENT_DRAIN_TIMEOUT_SECS,
            value_parser = clap::value_parser!(u64).range(0..=MAX_CLIENT_DRAIN_TIMEOUT_SECS),
        )]
        drain_timeout: u64,

        /// After the graceful drain timeout elapses, terminate any remaining daemon-tracked
        /// `agy-acp-proxy acp` processes verified by PID start time and executable name.
        #[arg(long)]
        force: bool,
    },
}

/// Arguments accepted by `agy-acp-proxy ui`.
#[derive(Debug, Args)]
pub struct UiArgs {
    /// Preferred Web UI port when starting or rebinding the daemon.
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Bind host for the Web UI: `127.0.0.1` (default), `tailscale`, `auto`
    /// (Tailscale if detected, else `127.0.0.1`), `0.0.0.0` (all interfaces), or an explicit IP.
    #[arg(long, visible_alias = "bind", value_name = "HOST")]
    pub host: Option<String>,

    /// Shorthand for `--host tailscale`: bind the Web UI to the detected Tailscale/Tailnet IP
    /// (plus `127.0.0.1` loopback).
    #[arg(long, conflicts_with = "host")]
    pub tailscale: bool,

    /// Print the authenticated Web UI URL (`http://<host>:<port>/#token=<token>`) to stdout.
    #[arg(long = "print-url")]
    pub print_url: bool,

    /// Do not launch a browser window (prints the authenticated URL to stdout).
    #[arg(long = "no-open")]
    pub no_open: bool,
}

/// Arguments accepted by `agy-acp-proxy usage`.
#[derive(Debug, Args)]
pub struct UsageArgs {
    /// Emit `agy usage --json` compatible JSON output to stdout.
    #[arg(long)]
    pub json: bool,

    /// Drop-in compatibility flag accepted after `usage` if passed by external callers.
    #[arg(long = "log-file", hide = true, value_name = "PATH")]
    pub log_file: Option<PathBuf>,
}

/// Arguments accepted by `agy-acp-proxy accounts`.
#[derive(Debug, Args)]
pub struct AccountsArgs {
    /// Account management subcommand.
    #[command(subcommand)]
    pub command: AccountsCommand,
}

/// Actions under `agy-acp-proxy accounts`.
#[derive(Debug, Subcommand)]
pub enum AccountsCommand {
    /// List registered accounts ordered by priority rank.
    List {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Onboard a new Google Antigravity account interactively via `agy acp --login`.
    Add {
        /// Display label for the new account (prompted interactively if omitted).
        #[arg(long)]
        label: Option<String>,

        /// Optional user-entered email hint.
        #[arg(long = "email-hint", visible_alias = "email")]
        email_hint: Option<String>,

        /// Optional operator notes.
        #[arg(long)]
        notes: Option<String>,

        /// Optional subscription tier label (e.g. pro, ultra).
        #[arg(long)]
        tier: Option<String>,
    },
    /// Drain active leases and re-authenticate an existing account in place.
    #[command(name = "refresh-auth")]
    RefreshAuth {
        /// Account identifier to re-authenticate.
        account_id: String,
    },
    /// Trigger proactive quota probing (`agy usage --json`) for one account or the entire pool.
    #[command(name = "refresh-quota")]
    RefreshQuota {
        /// Optional account identifier; omits to refresh all eligible accounts.
        account_id: Option<String>,
    },
    /// Discover and refresh cached model entitlements and per-model thought levels for an account.
    #[command(name = "refresh-models")]
    RefreshModels {
        /// Account identifier to refresh models for.
        account_id: String,
    },
    /// Clear active reactive cooldowns for an account.
    #[command(name = "clear-cooldown")]
    ClearCooldown {
        /// Account identifier whose cooldowns should be cleared.
        account_id: String,
    },
    /// Atomically reorder account priority ranks (supply all account IDs in priority order).
    Reorder {
        /// Full ordered list of account IDs (highest priority first).
        #[arg(required = true, num_args = 1..)]
        ordered_ids: Vec<String>,
    },
    /// Enable an account in routing rotation.
    Enable {
        /// Account identifier to enable.
        account_id: String,
    },
    /// Disable an account from routing rotation.
    Disable {
        /// Account identifier to disable.
        account_id: String,
    },
    /// Remove an account and safely unlink shared junctions/symlinks without deleting history.
    Remove {
        /// Account identifier to remove.
        account_id: String,

        /// Force-drain live session leases before removing the account.
        #[arg(long = "force-drain", visible_alias = "force")]
        force_drain: bool,
    },
    /// Show detailed pool and account status (quotas, cooldowns, models, active sessions).
    Status {
        /// Optional account identifier to inspect in detail.
        account_id: Option<String>,

        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Arguments accepted by `agy-acp-proxy config`.
#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Configuration action.
    #[command(subcommand)]
    pub command: ConfigCommand,
}

/// Actions under `agy-acp-proxy config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print current daemon configuration settings.
    Get {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Update a persistent daemon configuration setting.
    Set {
        /// Setting key (`shared-dir`, `t3-profile`, `agy-bin`, `probe-concurrency`,
        /// `max-concurrent-sessions`, `proactive-switch-threshold`, `idle-evict-secs`,
        /// `max-failovers`, `hot-tier-size`, `web-ui-host`, `web-ui-port`, `custom-models`,
        /// `proxy-enabled`, `proxy-url`, `proxy-username`, `proxy-password`, `proxy-no-proxy`,
        /// `proxy-ca-cert`).
        key: String,

        /// Setting value.
        #[arg(allow_hyphen_values = true)]
        value: String,

        /// Emit updated settings as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Manage application-wide network proxy settings for all `agy` instances.
    Proxy(ConfigProxyArgs),
}

/// Arguments accepted by `agy-acp-proxy config proxy <action>`.
#[derive(Debug, Args)]
pub struct ConfigProxyArgs {
    /// Proxy configuration action.
    #[command(subcommand)]
    pub command: ConfigProxyCommand,
}

/// Actions under `agy-acp-proxy config proxy`.
#[derive(Debug, Subcommand)]
pub enum ConfigProxyCommand {
    /// Print current redacted application-wide proxy settings (offline-safe).
    Show {
        /// Emit redacted `ProxySettings` JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Set and enable (by default) the application-wide proxy endpoint.
    Set {
        /// Proxy URL (`http://host:port`, `https://host:port`, or `socks5://host:port`;
        /// `socks5h://` is normalized to `socks5://`).
        url: String,

        /// Enable the proxy (default behavior; accepted as an explicit synonym).
        #[arg(long, conflicts_with = "disable")]
        enable: bool,

        /// Save the proxy configuration in disabled state.
        #[arg(long, conflicts_with = "enable")]
        disable: bool,

        /// Optional proxy authentication username.
        #[arg(long)]
        username: Option<String>,

        /// Read proxy authentication password from stdin.
        #[arg(long = "password-stdin")]
        password_stdin: bool,

        /// Clear saved proxy authentication username and password.
        #[arg(long = "clear-auth", conflicts_with_all = ["username", "password_stdin"])]
        clear_auth: bool,

        /// Comma-separated additional `NO_PROXY` bypass entries (`.example.com,10.0.0.0/8`),
        /// or `none` to clear user extras.
        #[arg(long = "no-proxy")]
        no_proxy: Option<String>,

        /// Path to custom PEM CA certificate bundle (`AGY_CA_CERT`), or `none` to clear.
        #[arg(long = "ca-cert")]
        ca_cert: Option<String>,

        /// Emit updated redacted `ProxySettings` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Enable the configured application-wide proxy.
    Enable {
        /// Emit updated redacted `ProxySettings` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Disable the application-wide proxy without clearing saved settings.
    Disable {
        /// Emit updated redacted `ProxySettings` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Disable and clear all saved application-wide proxy settings and credentials.
    Clear {
        /// Emit updated redacted `ProxySettings` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Test connectivity against the saved proxy or an unsaved draft configuration.
    Test {
        /// Optional draft proxy URL override.
        #[arg(long)]
        url: Option<String>,

        /// Optional draft proxy username override.
        #[arg(long)]
        username: Option<String>,

        /// Read draft proxy password from stdin.
        #[arg(long = "password-stdin")]
        password_stdin: bool,

        /// Optional draft custom PEM CA certificate path (`AGY_CA_CERT`).
        #[arg(long = "ca-cert")]
        ca_cert: Option<String>,

        /// Emit `ProxyTestResult` as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Arguments accepted by `agy-acp-proxy install-shim`.
#[derive(Debug, Default, Args)]
pub struct InstallShimArgs {
    /// Align with a T3 Code Antigravity profile (`auto` or an explicit profile directory).
    #[arg(long = "t3-profile", value_name = "DIR|auto")]
    pub t3_profile: Option<String>,

    /// Register/update an Antigravity provider instance in T3 Code's `settings.json`,
    /// create/align its profile directory, and configure Drop-In mode.
    #[arg(long = "register-t3", conflicts_with = "t3_profile")]
    pub register_t3: bool,

    /// Override the T3 `ProviderInstanceId` (default: reuse existing shim-pointing instance or `antigravity-proxy`).
    #[arg(long = "t3-instance", value_name = "ID", requires = "register_t3")]
    pub t3_instance: Option<String>,

    /// Display name for the provider in T3 Code (default: `Antigravity Proxy`, or preserve existing on update).
    #[arg(long = "t3-name", value_name = "NAME", requires = "register_t3")]
    pub t3_name: Option<String>,

    /// Explicit T3 Code state directory (default: auto-detected from T3CODE_STATE_DIR, T3CODE_HOME, ~/.t3/userdata, or ~/.t3/dev).
    #[arg(long = "t3-state-dir", value_name = "DIR", requires = "register_t3")]
    pub t3_state_dir: Option<PathBuf>,

    /// Best-effort mode: if no existing T3 Code installation is detected (and `--t3-state-dir` is not passed),
    /// still install/refresh the shim and exit cleanly without creating `~/.t3`.
    #[arg(long = "if-t3-present", requires = "register_t3")]
    pub if_t3_present: bool,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments accepted by `agy-acp-proxy doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Repair broken shared/account links, stale shims, stale usage-home tokens, and orphan temp dirs.
    #[arg(long)]
    pub fix: bool,

    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_session::AcpProxyLaunchArgs;
    use clap::CommandFactory as _;

    #[test]
    fn clap_command_tree_validates_cleanly() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_permissive_acp_drop_in_flags_and_global_data_dir() {
        let cli = Cli::try_parse_from([
            "agy-acp-proxy",
            "--data-dir",
            "/tmp/my-pool",
            "acp",
            "--gemini-dir",
            "/tmp/t3-prof",
            "--app-data-dir",
            "antigravity-acp",
            "--add-dir",
            "/ws/a",
            "--agent",
            "coder",
            "--sandbox",
            "--dangerously-skip-permissions",
            "--cli_log_file",
            "/tmp/cli.log",
            "--log-file",
            "/tmp/acp.log",
            "--ide-mcp-port",
            "9988",
            "--model",
            "gemini-3-pro",
            "--unknown-dropin",
            "val",
            "--login",
            "--",
            "--extra-after-dash",
        ])
        .expect("parse acp drop-in flags");

        assert_eq!(cli.data_dir, Some(PathBuf::from("/tmp/my-pool")));
        let Commands::Acp(acp) = cli.command else {
            panic!("expected Acp command");
        };
        let parsed = AcpProxyLaunchArgs::parse(acp.raw_args).expect("parse AcpProxyLaunchArgs");
        assert!(parsed.login);
        assert_eq!(parsed.gemini_dir, Some(PathBuf::from("/tmp/t3-prof")));
        assert_eq!(parsed.app_data_dir.as_deref(), Some("antigravity-acp"));
        assert_eq!(parsed.add_dirs, vec![PathBuf::from("/ws/a")]);
        assert_eq!(parsed.agent.as_deref(), Some("coder"));
        assert!(parsed.sandbox);
        assert!(parsed.dangerously_skip_permissions);
        assert_eq!(parsed.cli_log_file, Some(PathBuf::from("/tmp/cli.log")));
        assert_eq!(parsed.log_file, Some(PathBuf::from("/tmp/acp.log")));
        assert_eq!(parsed.ide_mcp_port, Some(9988));
        assert_eq!(parsed.model.as_deref(), Some("gemini-3-pro"));
        assert_eq!(
            parsed.extra_args,
            vec![
                OsString::from("--unknown-dropin"),
                OsString::from("val"),
                OsString::from("--"),
                OsString::from("--extra-after-dash"),
            ]
        );

        let cli_after = Cli::try_parse_from([
            "agy-acp-proxy",
            "acp",
            "--data-dir",
            "/tmp/after-pool",
            "--gemini-dir",
            "/tmp/t3-prof",
        ])
        .expect("parse data-dir right after acp");
        assert_eq!(cli_after.data_dir, Some(PathBuf::from("/tmp/after-pool")));
        let Commands::Acp(acp_after) = cli_after.command else {
            panic!("expected Acp command");
        };
        let parsed_after = AcpProxyLaunchArgs::parse(acp_after.raw_args).expect("parse");
        assert_eq!(parsed_after.gemini_dir, Some(PathBuf::from("/tmp/t3-prof")));
    }

    #[test]
    fn parses_daemon_start_with_trailing_data_dir_and_subcommands() {
        let cli_bare = Cli::try_parse_from(["agy-acp-proxy", "daemon", "--port", "4545"])
            .expect("parse bare daemon");
        match cli_bare.command {
            Commands::Daemon(d) => {
                assert_eq!(d.port, Some(4545));
                assert!(d.action.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Exact command line spawned by `DaemonBridge::connect_duplex` in `proxy-session`
        let cli_start = Cli::try_parse_from([
            "agy-acp-proxy",
            "daemon",
            "start",
            "--data-dir",
            "/var/lib/agy-pool",
            "--port",
            "5050",
            "--foreground",
        ])
        .expect("parse daemon start");
        assert_eq!(cli_start.data_dir, Some(PathBuf::from("/var/lib/agy-pool")));
        match cli_start.command {
            Commands::Daemon(DaemonArgs {
                action:
                    Some(DaemonCommand::Start {
                        port,
                        host: None,
                        tailscale: false,
                        foreground: true,
                    }),
                ..
            }) => {
                assert_eq!(port, Some(5050));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(matches!(
            Cli::try_parse_from(["agy-acp-proxy", "daemon", "status", "--json"])
                .expect("daemon status")
                .command,
            Commands::Daemon(DaemonArgs {
                action: Some(DaemonCommand::Status { json: true }),
                ..
            })
        ));

        assert!(matches!(
            Cli::try_parse_from(["agy-acp-proxy", "daemon", "stop"])
                .expect("daemon stop")
                .command,
            Commands::Daemon(DaemonArgs {
                action: Some(DaemonCommand::Stop {
                    drain_clients: false,
                    no_drain_clients: false,
                    drain_timeout: DEFAULT_CLIENT_DRAIN_TIMEOUT_SECS,
                    force: false,
                }),
                ..
            })
        ));

        assert!(matches!(
            Cli::try_parse_from([
                "agy-acp-proxy",
                "daemon",
                "stop",
                "--drain-clients",
                "--drain-timeout",
                "0",
                "--force",
            ])
            .expect("daemon stop --drain-clients --drain-timeout 0 --force")
            .command,
            Commands::Daemon(DaemonArgs {
                action: Some(DaemonCommand::Stop {
                    drain_clients: true,
                    no_drain_clients: false,
                    drain_timeout: 0,
                    force: true,
                }),
                ..
            })
        ));

        assert!(matches!(
            Cli::try_parse_from([
                "agy-acp-proxy",
                "daemon",
                "stop",
                "--no-drain-clients",
                "--drain-timeout",
                "120",
            ])
            .expect("daemon stop --no-drain-clients --drain-timeout 120")
            .command,
            Commands::Daemon(DaemonArgs {
                action: Some(DaemonCommand::Stop {
                    drain_clients: false,
                    no_drain_clients: true,
                    drain_timeout: 120,
                    force: false,
                }),
                ..
            })
        ));

        assert!(
            Cli::try_parse_from(["agy-acp-proxy", "daemon", "stop", "--drain-timeout", "121"])
                .is_err(),
            "--drain-timeout above MAX_CLIENT_DRAIN_TIMEOUT_SECS must be rejected"
        );
        assert!(
            Cli::try_parse_from([
                "agy-acp-proxy",
                "daemon",
                "stop",
                "--drain-clients",
                "--no-drain-clients",
            ])
            .is_err(),
            "--drain-clients and --no-drain-clients must conflict"
        );
    }

    #[test]
    fn parses_ui_usage_accounts_config_install_shim_and_doctor() {
        assert!(matches!(
            Cli::try_parse_from([
                "agy-acp-proxy",
                "ui",
                "--port",
                "4321",
                "--host",
                "0.0.0.0",
                "--print-url",
                "--no-open"
            ])
            .expect("ui")
            .command,
            Commands::Ui(UiArgs {
                port: Some(4321),
                host: Some(ref h),
                tailscale: false,
                print_url: true,
                no_open: true,
            }) if h == "0.0.0.0"
        ));

        assert!(matches!(
            Cli::try_parse_from([
                "agy-acp-proxy",
                "ui",
                "--tailscale",
                "--print-url",
                "--no-open"
            ])
            .expect("ui --tailscale")
            .command,
            Commands::Ui(UiArgs {
                port: None,
                host: None,
                tailscale: true,
                print_url: true,
                no_open: true,
            })
        ));

        assert!(
            Cli::try_parse_from(["agy-acp-proxy", "ui", "--tailscale", "--host", "0.0.0.0"])
                .is_err(),
            "--tailscale and --host must conflict"
        );

        assert!(matches!(
            Cli::try_parse_from(["agy-acp-proxy", "ui", "--bind", "auto", "--no-open"])
                .expect("ui --bind alias")
                .command,
            Commands::Ui(UiArgs {
                host: Some(ref h),
                tailscale: false,
                no_open: true,
                ..
            }) if h == "auto"
        ));

        assert!(matches!(
            Cli::try_parse_from(["agy-acp-proxy", "daemon", "start", "--bind", "tailscale"])
                .expect("daemon start --bind alias")
                .command,
            Commands::Daemon(DaemonArgs {
                action: Some(DaemonCommand::Start {
                    host: Some(ref h),
                    tailscale: false,
                    ..
                }),
                ..
            }) if h == "tailscale"
        ));

        assert!(matches!(
            Cli::try_parse_from(["agy-acp-proxy", "usage", "--json"])
                .expect("usage")
                .command,
            Commands::Usage(UsageArgs { json: true, .. })
        ));

        // T3 Code Drop-In (`antigravityUsageLimits.ts`) invokes `agy --log-file <usageHome>/usage.log usage --json`.
        let parsed_t3_usage = Cli::try_parse_from([
            "agy",
            "--log-file",
            "/tmp/t3-agy-usage-abc/usage.log",
            "usage",
            "--json",
        ])
        .expect("t3 drop-in --log-file before usage --json");
        assert_eq!(
            parsed_t3_usage.log_file,
            Some(PathBuf::from("/tmp/t3-agy-usage-abc/usage.log"))
        );
        assert!(matches!(
            parsed_t3_usage.command,
            Commands::Usage(UsageArgs { json: true, .. })
        ));

        // `agy acp --help` must trigger clap DisplayHelp (exit code 0), never hang stdin.
        let acp_help_err = Cli::try_parse_from(["agy", "acp", "--help"])
            .expect_err("acp --help should display help");
        assert_eq!(acp_help_err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert_eq!(acp_help_err.exit_code(), 0);

        for args in [
            vec!["agy-acp-proxy", "accounts", "list", "--json"],
            vec![
                "agy-acp-proxy",
                "accounts",
                "add",
                "--label",
                "work",
                "--tier",
                "ultra",
            ],
            vec!["agy-acp-proxy", "accounts", "refresh-auth", "acct-1"],
            vec!["agy-acp-proxy", "accounts", "refresh-quota"],
            vec!["agy-acp-proxy", "accounts", "refresh-quota", "acct-1"],
            vec!["agy-acp-proxy", "accounts", "refresh-models", "acct-1"],
            vec!["agy-acp-proxy", "accounts", "clear-cooldown", "acct-1"],
            vec!["agy-acp-proxy", "accounts", "reorder", "acct-2", "acct-1"],
            vec!["agy-acp-proxy", "accounts", "enable", "acct-1"],
            vec!["agy-acp-proxy", "accounts", "disable", "acct-1"],
            vec![
                "agy-acp-proxy",
                "accounts",
                "remove",
                "acct-1",
                "--force-drain",
            ],
            vec!["agy-acp-proxy", "accounts", "status", "acct-1", "--json"],
            vec!["agy-acp-proxy", "config", "get", "--json"],
            vec!["agy-acp-proxy", "config", "set", "probe-concurrency", "2"],
            vec![
                "agy-acp-proxy",
                "config",
                "set",
                "proxy-password",
                "-leading-hyphen-secret",
                "--json",
            ],
            vec!["agy-acp-proxy", "config", "proxy", "show", "--json"],
            vec![
                "agy-acp-proxy",
                "config",
                "proxy",
                "set",
                "socks5://127.0.0.1:1080",
                "--enable",
                "--username",
                "alice",
                "--password-stdin",
                "--no-proxy",
                ".internal.corp,10.0.0.0/8",
                "--ca-cert",
                "/etc/ssl/corp.pem",
                "--json",
            ],
            vec![
                "agy-acp-proxy",
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8080",
                "--disable",
                "--clear-auth",
            ],
            vec!["agy-acp-proxy", "config", "proxy", "enable", "--json"],
            vec!["agy-acp-proxy", "config", "proxy", "disable", "--json"],
            vec!["agy-acp-proxy", "config", "proxy", "clear", "--json"],
            vec![
                "agy-acp-proxy",
                "config",
                "proxy",
                "test",
                "--url",
                "http://127.0.0.1:8080",
                "--username",
                "alice",
                "--password-stdin",
                "--ca-cert",
                "/etc/ssl/corp.pem",
                "--json",
            ],
            vec![
                "agy-acp-proxy",
                "install-shim",
                "--t3-profile",
                "auto",
                "--json",
            ],
            vec!["agy-acp-proxy", "doctor", "--fix", "--json"],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_ok(),
                "expected CLI parse success for {args:?}"
            );
        }

        // Verify clap conflicts on `config proxy set`.
        for conflicting in [
            vec![
                "agy-acp-proxy",
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8080",
                "--enable",
                "--disable",
            ],
            vec![
                "agy-acp-proxy",
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8080",
                "--clear-auth",
                "--username",
                "alice",
            ],
            vec![
                "agy-acp-proxy",
                "config",
                "proxy",
                "set",
                "http://127.0.0.1:8080",
                "--clear-auth",
                "--password-stdin",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&conflicting).is_err(),
                "expected CLI conflict rejection for {conflicting:?}"
            );
        }
    }
}
