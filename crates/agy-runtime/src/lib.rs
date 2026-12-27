//! Upstream `agy` discovery, environment scrubbing, isolated home provisioning,
//! process tree supervision, shim installation, and `--login` execution.

pub mod discovery;
pub mod env;
pub mod error;
pub mod home;
pub mod login;
pub mod process;
pub mod proxy_test;
pub mod shim;
pub mod t3_settings;
pub mod temp_dir;

pub use agy_proxy_core as core;
pub use discovery::{
    AgyBinarySource, AgyVersionCapabilities, DiscoveredAgyBinary, VersionProbeOutput,
    check_current_env_not_recursive, check_not_recursive_env, classify_agy_version,
    is_antigravity_cli_name, parse_agy_version, probe_candidate_version_sync,
    probe_candidate_version_sync_with_timeout, resolve_agy_binary, resolve_agy_binary_with_prober,
    validate_local_executable, vendor_cli_install_dirs, with_vendor_cli_install_path,
};
pub use env::{
    DEFAULT_SSH_CONNECTION, EnvMode, LINUX_CA_BUNDLE_CANDIDATES, build_spawn_env,
    build_spawn_env_for_platform, build_spawn_env_from_process, clean_process_path_arg,
    detect_linux_ca_bundle,
};
pub use error::{RetryPolicy, RuntimeError};
pub use home::{
    DEFAULT_MCP_READY_TIMEOUT, McpSyncReport, SentinelSyncOutcome, default_user_gemini_dir,
    ensure_canonical_shared_root, inspect_account_home, is_disk_full_exit, mirror_builtin_skills,
    parse_language_server_http_port_from_log, provision_account_home,
    read_antigravity_profile_mcp_names, safe_delete_account_home,
    safe_delete_account_home_with_policy, sync_t3_sentinel, sync_windows_rule_copies,
    wait_for_account_mcp_ready_and_mirror, wait_for_account_mcp_ready_with_log,
};
pub use login::{
    ANTIGRAVITY_AUTH_STDOUT_PREFIX, DEFAULT_LOGIN_COMPLETE_TIMEOUT, DEFAULT_LOGIN_URL_TIMEOUT,
    LoginProcessHandle, discover_email_from_account_logs, extract_email_from_agy_line,
    extract_oauth_url_from_login_line, spawn_login_process, spawn_login_process_with_env,
};
pub use process::{DEFAULT_SHUTDOWN_GRACE, ManagedAgyProcess, SpawnProcessConfig};
pub use proxy_test::{DEFAULT_PROXY_TEST_TIMEOUT, test_proxy_connectivity, validate_ca_cert_file};
pub use shim::{
    ShimInstallResult, ShimLinkKind, T3ProfileSelection, default_t3_state_dir,
    default_t3_state_dir_with, detect_installed_t3_state_dir, detect_installed_t3_state_dir_with,
    detect_single_t3_profile_dir, ensure_shim_refreshed, expand_tilde, install_shim,
    install_shim_with_t3_state, shim_filename, sweep_retired_shims, t3_state_dir_has_installation,
};
pub use t3_settings::{
    DEFAULT_T3_DISPLAY_NAME, DEFAULT_T3_INSTANCE_ID, T3ProviderRegistrationPlan,
    T3ProviderRegistrationResult, T3RegistrationAction, apply_t3_provider_registration,
    compute_t3_antigravity_profile_dir, plan_t3_provider_registration,
    resolve_settings_target_path, strip_jsonc, validate_t3_display_name, validate_t3_instance_id,
};
pub use temp_dir::{
    IsolatedTempDir, SweepReport, sweep_orphan_temp_dirs, sweep_orphan_temp_dirs_with_policy,
};
