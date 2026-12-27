//! Case-insensitive environment scrubbing and spawn environment profiles (`acp`, `--login`, `usage`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agy_proxy_core::{AGY_ACP_PROXY_ACTIVE_ENV, ProxyRuntimeConfig, normalize_path_best_effort};

/// Default fallback `SSH_CONNECTION` value used to instruct unmodified `agy` to store tokens in
/// isolated files rather than the shared OS keyring (`antigravityAuthSupport.ts`).
pub const DEFAULT_SSH_CONNECTION: &str = "127.0.0.1 0 127.0.0.1 0";

/// Ambient keys stripped case-insensitively by `t3code`'s `antigravityAuthSupport.ts`,
/// plus `TMP`, `TEMP`, `TMPDIR`, and `AGY_ACP_PROXY_ACTIVE`.
const STRIPPED_KEYS_UPPER: &[&str] = &[
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GCLOUD_PROJECT",
    "CLOUDSDK_CORE_PROJECT",
    "AGY_ACP_CCPA_PROJECT",
    "AGY_ACP_ENABLE_OAUTH",
    "AGY_ACP_FORCE_FILE_STORAGE",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    "AGY_CLI_DISABLE_AUTO_UPDATE",
    "GEMINI_HOME",
    "BROWSER",
    "PYTHONUNBUFFERED",
    "ELECTRON_RUN_AS_NODE",
    "CHROME_CRASHPAD_PIPE_NAME",
    "TMP",
    "TEMP",
    "TMPDIR",
    AGY_ACP_PROXY_ACTIVE_ENV,
];

/// Standard Linux CA bundle search locations checked after `NIX_SSL_CERT_FILE`.
pub const LINUX_CA_BUNDLE_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// Spawn environment profile matching `agy` subcommand requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvMode<'a> {
    /// Interactive ACP server (`agy acp --gemini-dir <gemini_home> --app-data-dir antigravity-acp`).
    Acp {
        /// Isolated per-account `GEMINI_HOME` directory.
        gemini_home: &'a Path,
        /// Per-process isolated temp directory (`TMP` / `TEMP` / `TMPDIR`).
        temp_dir: &'a Path,
    },
    /// Headless OAuth terminal login (`agy acp --gemini-dir <gemini_home> ... --login`).
    /// Identical to [`EnvMode::Acp`] except `DISPLAY` and `WAYLAND_DISPLAY` are stripped.
    Login {
        /// Isolated per-account `GEMINI_HOME` directory.
        gemini_home: &'a Path,
        /// Per-process isolated temp directory (`TMP` / `TEMP` / `TMPDIR`).
        temp_dir: &'a Path,
    },
    /// Proactive quota read (`agy usage --json`) using private `usage-home` for `HOME`/`USERPROFILE`.
    Usage {
        /// Ephemeral private `usage-home` directory holding only the copied OAuth token.
        usage_home: &'a Path,
        /// Per-process isolated temp directory (`TMP` / `TEMP` / `TMPDIR`).
        temp_dir: &'a Path,
    },
    /// Lightweight `--version` binary verification probe.
    VersionProbe {
        /// Per-process isolated temp directory (`TMP` / `TEMP` / `TMPDIR`).
        temp_dir: &'a Path,
    },
}

fn is_stripped_base_key(upper_key: &str) -> bool {
    STRIPPED_KEYS_UPPER.contains(&upper_key)
}

fn is_absolute_unix_or_native(candidate: &str, is_linux: bool) -> bool {
    if is_linux {
        candidate.starts_with('/')
    } else {
        Path::new(candidate).is_absolute()
    }
}

fn format_clean_path(path: &Path) -> String {
    let cleaned = normalize_path_best_effort(path).unwrap_or_else(|_| path.to_path_buf());
    dunce::simplified(&cleaned).to_string_lossy().into_owned()
}

/// Detects the first readable Linux CA bundle path when both `SSL_CERT_FILE` and `SSL_CERT_DIR`
/// are unset in `base_env`, prioritizing `NIX_SSL_CERT_FILE`.
pub fn detect_linux_ca_bundle_with<'a, I, F>(
    is_linux: bool,
    base_env: I,
    mut path_exists: F,
) -> Option<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
    F: FnMut(&Path) -> bool,
{
    if !is_linux {
        return None;
    }

    let mut ssl_cert_file_set = false;
    let mut ssl_cert_dir_set = false;
    let mut nix_ssl_cert_file: Option<String> = None;

    for (key, value) in base_env {
        if key == "SSL_CERT_FILE" {
            ssl_cert_file_set = true;
        } else if key == "SSL_CERT_DIR" {
            ssl_cert_dir_set = true;
        } else if key == "NIX_SSL_CERT_FILE" && !value.is_empty() {
            nix_ssl_cert_file = Some(value.to_owned());
        }
    }

    if ssl_cert_file_set || ssl_cert_dir_set {
        return None;
    }

    nix_ssl_cert_file
        .into_iter()
        .chain(LINUX_CA_BUNDLE_CANDIDATES.iter().map(|s| (*s).to_owned()))
        .find(|candidate| {
            is_absolute_unix_or_native(candidate, true) && path_exists(Path::new(candidate))
        })
}

/// Detects the Linux CA bundle path on the host filesystem using `Path::exists`.
pub fn detect_linux_ca_bundle(base_env: &[(String, String)]) -> Option<String> {
    detect_linux_ca_bundle_with(
        cfg!(target_os = "linux"),
        base_env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        |p| p.exists(),
    )
}

/// Builds a scrubbed environment map from the current process environment (`std::env::vars_os()`).
pub fn build_spawn_env_from_process(
    mode: EnvMode<'_>,
    proxy: Option<&ProxyRuntimeConfig>,
) -> BTreeMap<String, String> {
    let pairs: Vec<(String, String)> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    build_spawn_env(pairs, mode, proxy)
}

/// Pure, testable environment builder accepting explicit `base_env` key-value pairs.
///
/// Strips ambient Google/Gemini/Electron/temp variables case-insensitively and sets only the
/// required isolation variables for the requested [`EnvMode`]. When `proxy` is active, strips
/// ambient proxy variables case-insensitively and injects the configured proxy settings.
/// Never calls `std::env::set_var`.
pub fn build_spawn_env<I>(
    base_env: I,
    mode: EnvMode<'_>,
    proxy: Option<&ProxyRuntimeConfig>,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    build_spawn_env_for_platform(
        base_env,
        mode,
        proxy,
        cfg!(target_os = "linux"),
        cfg!(windows),
        |p| p.exists(),
    )
}

/// Platform-parameterized variant of [`build_spawn_env`] enabling deterministic cross-platform
/// testing of Linux CA bundle selection, Windows `HOMEDRIVE`/`HOMEPATH` stripping, and
/// Windows vs Unix proxy environment variable casing.
pub fn build_spawn_env_for_platform<I, F>(
    base_env: I,
    mode: EnvMode<'_>,
    proxy: Option<&ProxyRuntimeConfig>,
    is_linux: bool,
    is_windows: bool,
    path_exists: F,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
    F: FnMut(&Path) -> bool,
{
    let raw_pairs: Vec<(String, String)> = base_env.into_iter().collect();

    let linux_ca_bundle = detect_linux_ca_bundle_with(
        is_linux,
        raw_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        path_exists,
    );

    let mut existing_ssh_connection: Option<String> = None;
    let mut existing_real_home: Option<String> = None;
    let mut existing_mise_config_dir: Option<String> = None;
    let mut existing_mise_data_dir: Option<String> = None;
    let mut existing_xdg_config_home: Option<String> = None;
    let mut existing_xdg_data_home: Option<String> = None;
    for (k, v) in &raw_pairs {
        if k.eq_ignore_ascii_case("SSH_CONNECTION") && !v.trim().is_empty() {
            existing_ssh_connection = Some(v.clone());
        } else if !is_windows && k == "HOME" && !v.trim().is_empty() {
            existing_real_home = Some(v.clone());
        } else if !is_windows && k == "MISE_CONFIG_DIR" && !v.trim().is_empty() {
            existing_mise_config_dir = Some(v.clone());
        } else if !is_windows && k == "MISE_DATA_DIR" && !v.trim().is_empty() {
            existing_mise_data_dir = Some(v.clone());
        } else if !is_windows && k == "XDG_CONFIG_HOME" && !v.trim().is_empty() {
            existing_xdg_config_home = Some(v.clone());
        } else if !is_windows && k == "XDG_DATA_HOME" && !v.trim().is_empty() {
            existing_xdg_data_home = Some(v.clone());
        }
    }

    let strip_display = matches!(mode, EnvMode::Login { .. } | EnvMode::VersionProbe { .. });
    let is_usage = matches!(mode, EnvMode::Usage { .. });
    let active_proxy: Option<(&ProxyRuntimeConfig, String)> =
        proxy
            .filter(|cfg| cfg.is_active())
            .and_then(|cfg| match cfg.effective_env_url() {
                Some(url) => Some((cfg, url)),
                None => {
                    tracing::warn!(
                        "proxy is enabled but its URL is invalid or unresolvable; preserving ambient proxy environment"
                    );
                    None
                }
            });
    let strip_proxy_vars = active_proxy.is_some();
    let strip_agy_ca_cert = active_proxy
        .as_ref()
        .is_some_and(|(cfg, _)| cfg.ca_cert_path.is_some());

    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (key, value) in raw_pairs {
        let upper = key.to_ascii_uppercase();
        if is_stripped_base_key(&upper) {
            continue;
        }
        if upper == "SSH_CONNECTION" {
            continue;
        }
        if strip_display && (upper == "DISPLAY" || upper == "WAYLAND_DISPLAY") {
            continue;
        }
        if is_usage && (upper == "HOME" || upper == "USERPROFILE") {
            continue;
        }
        if is_usage && is_windows && (upper == "HOMEDRIVE" || upper == "HOMEPATH") {
            continue;
        }
        if strip_proxy_vars
            && matches!(
                upper.as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
            )
        {
            continue;
        }
        if strip_agy_ca_cert && upper == "AGY_CA_CERT" {
            continue;
        }
        // On Windows, collapse case-only variants by inserting with the caller's latest value,
        // while keeping original casing for non-stripped ambient keys (e.g., `Path` / `PATH`).
        if is_windows
            && let Some(existing_key) = out
                .keys()
                .find(|existing| existing.eq_ignore_ascii_case(&key))
                .cloned()
        {
            out.remove(&existing_key);
        }
        out.insert(key, value);
    }

    if let Some(ca_bundle) = linux_ca_bundle {
        out.insert("SSL_CERT_FILE".to_owned(), ca_bundle);
    }

    let temp_dir = match &mode {
        EnvMode::Acp { temp_dir, .. }
        | EnvMode::Login { temp_dir, .. }
        | EnvMode::Usage { temp_dir, .. }
        | EnvMode::VersionProbe { temp_dir } => format_clean_path(temp_dir),
    };
    out.insert("TMP".to_owned(), temp_dir.clone());
    out.insert("TEMP".to_owned(), temp_dir.clone());
    out.insert("TMPDIR".to_owned(), temp_dir);

    out.insert("AGY_ACP_FORCE_FILE_STORAGE".to_owned(), "1".to_owned());
    out.insert(
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_owned(),
        "1".to_owned(),
    );
    out.insert("AGY_CLI_DISABLE_AUTO_UPDATE".to_owned(), "true".to_owned());
    out.insert(AGY_ACP_PROXY_ACTIVE_ENV.to_owned(), "1".to_owned());

    match mode {
        EnvMode::Acp { gemini_home, .. } | EnvMode::Login { gemini_home, .. } => {
            let ssh = existing_ssh_connection.unwrap_or_else(|| DEFAULT_SSH_CONNECTION.to_owned());
            out.insert("SSH_CONNECTION".to_owned(), ssh);
            out.insert("GEMINI_HOME".to_owned(), format_clean_path(gemini_home));
            out.insert("PYTHONUNBUFFERED".to_owned(), "1".to_owned());
            out.insert("ELECTRON_RUN_AS_NODE".to_owned(), "1".to_owned());
        }
        EnvMode::Usage { usage_home, .. } => {
            let ssh = existing_ssh_connection.unwrap_or_else(|| DEFAULT_SSH_CONNECTION.to_owned());
            let clean_home = format_clean_path(usage_home);
            out.insert("SSH_CONNECTION".to_owned(), ssh);
            out.insert("HOME".to_owned(), clean_home.clone());
            out.insert("USERPROFILE".to_owned(), clean_home);
            // Anchor mise directories to the real HOME before overriding HOME to usage_home,
            // preventing `mise`-managed `agy` shims from failing (`antigravityAuthSupport.ts`).
            if !is_windows && let Some(real_home) = existing_real_home {
                if existing_mise_config_dir.is_none() {
                    let config_root =
                        existing_xdg_config_home.unwrap_or_else(|| format!("{real_home}/.config"));
                    out.insert("MISE_CONFIG_DIR".to_owned(), format!("{config_root}/mise"));
                }
                if existing_mise_data_dir.is_none() {
                    let data_root = existing_xdg_data_home
                        .unwrap_or_else(|| format!("{real_home}/.local/share"));
                    out.insert("MISE_DATA_DIR".to_owned(), format!("{data_root}/mise"));
                }
            }
        }
        EnvMode::VersionProbe { .. } => {}
    }

    if let Some((cfg, effective_url)) = active_proxy {
        let effective_no_proxy = cfg.effective_no_proxy();
        out.insert("HTTP_PROXY".to_owned(), effective_url.clone());
        out.insert("HTTPS_PROXY".to_owned(), effective_url.clone());
        out.insert("ALL_PROXY".to_owned(), effective_url.clone());
        out.insert("NO_PROXY".to_owned(), effective_no_proxy.clone());
        if !is_windows {
            out.insert("http_proxy".to_owned(), effective_url.clone());
            out.insert("https_proxy".to_owned(), effective_url.clone());
            out.insert("all_proxy".to_owned(), effective_url);
            out.insert("no_proxy".to_owned(), effective_no_proxy);
        }
        if let Some(ca_path) = &cfg.ca_cert_path {
            out.insert("AGY_CA_CERT".to_owned(), format_clean_path(ca_path));
        }
    }

    out
}

/// Normalizes a path into a clean string without `\\?\` prefixes for passing to child processes.
pub fn clean_process_path_arg(path: &Path) -> PathBuf {
    normalize_path_best_effort(path).unwrap_or_else(|_| dunce::simplified(path).to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_noisy_env() -> Vec<(String, String)> {
        vec![
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("gemini_api_key".to_owned(), "secret-gemini".to_owned()),
            ("Google_Api_Key".to_owned(), "secret-google".to_owned()),
            (
                "GOOGLE_APPLICATION_CREDENTIALS".to_owned(),
                "/tmp/creds.json".to_owned(),
            ),
            ("google_cloud_project".to_owned(), "proj".to_owned()),
            ("GOOGLE_CLOUD_LOCATION".to_owned(), "us-central1".to_owned()),
            (
                "GOOGLE_CLOUD_QUOTA_PROJECT".to_owned(),
                "quota-proj".to_owned(),
            ),
            ("GOOGLE_GENAI_USE_VERTEXAI".to_owned(), "1".to_owned()),
            ("gcloud_project".to_owned(), "gcloud".to_owned()),
            ("CLOUDSDK_CORE_PROJECT".to_owned(), "cloudsdk".to_owned()),
            ("AGY_ACP_CCPA_PROJECT".to_owned(), "ccpa".to_owned()),
            ("AGY_ACP_ENABLE_OAUTH".to_owned(), "1".to_owned()),
            ("agy_acp_force_file_storage".to_owned(), "0".to_owned()),
            ("AGY_CLI_DISABLE_AUTO_UPDATE".to_owned(), "false".to_owned()),
            ("gemini_home".to_owned(), "/wrong/home".to_owned()),
            ("Browser".to_owned(), "firefox".to_owned()),
            ("pythonunbuffered".to_owned(), "0".to_owned()),
            ("electron_run_as_node".to_owned(), "0".to_owned()),
            ("chrome_crashpad_pipe_name".to_owned(), "pipe".to_owned()),
            ("tmp".to_owned(), "/old/tmp".to_owned()),
            ("Temp".to_owned(), "/old/temp".to_owned()),
            ("TMPDIR".to_owned(), "/old/tmpdir".to_owned()),
            ("display".to_owned(), ":0".to_owned()),
            ("Wayland_Display".to_owned(), "wayland-0".to_owned()),
            ("homedrive".to_owned(), "C:".to_owned()),
            ("HomePath".to_owned(), "\\Users\\real".to_owned()),
            ("HOME".to_owned(), "/home/real".to_owned()),
            ("userprofile".to_owned(), "C:\\Users\\real".to_owned()),
        ]
    }

    fn has_key_ci(map: &BTreeMap<String, String>, needle: &str) -> bool {
        map.keys().any(|k| k.eq_ignore_ascii_case(needle))
    }

    #[test]
    fn acp_env_strips_all_sensitive_keys_case_insensitively_and_sets_isolation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-1");
        let isolated_tmp = tmp.path().join("tmp-1");

        let env = build_spawn_env_for_platform(
            sample_noisy_env(),
            EnvMode::Acp {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            None,
            false,
            true,
            |_| false,
        );

        for forbidden in [
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GOOGLE_CLOUD_PROJECT",
            "GOOGLE_CLOUD_LOCATION",
            "GOOGLE_CLOUD_QUOTA_PROJECT",
            "GOOGLE_GENAI_USE_VERTEXAI",
            "GCLOUD_PROJECT",
            "CLOUDSDK_CORE_PROJECT",
            "AGY_ACP_CCPA_PROJECT",
            "AGY_ACP_ENABLE_OAUTH",
            "BROWSER",
            "CHROME_CRASHPAD_PIPE_NAME",
        ] {
            assert!(
                !has_key_ci(&env, forbidden),
                "expected {forbidden} to be stripped"
            );
        }

        // DISPLAY and WAYLAND_DISPLAY are kept in Acp mode (case preserved), stripped in Login mode.
        assert!(has_key_ci(&env, "DISPLAY"));
        assert!(has_key_ci(&env, "WAYLAND_DISPLAY"));

        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(
            env.get("SSH_CONNECTION").map(String::as_str),
            Some(DEFAULT_SSH_CONNECTION)
        );
        assert_eq!(
            env.get("AGY_ACP_FORCE_FILE_STORAGE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get("AGY_CLI_DISABLE_AUTO_UPDATE").map(String::as_str),
            Some("true")
        );
        assert_eq!(env.get("PYTHONUNBUFFERED").map(String::as_str), Some("1"));
        assert_eq!(
            env.get("ELECTRON_RUN_AS_NODE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get(AGY_ACP_PROXY_ACTIVE_ENV).map(String::as_str),
            Some("1")
        );
        assert!(!env.contains_key("gemini_home"));
        assert!(!env.contains_key("tmp"));
        assert!(!env.contains_key("Temp"));
        let expected_home = format_clean_path(&gemini_home);
        let expected_tmp = format_clean_path(&isolated_tmp);
        assert_eq!(env.get("GEMINI_HOME"), Some(&expected_home));
        assert_eq!(env.get("TMP"), Some(&expected_tmp));
        assert_eq!(env.get("TEMP"), Some(&expected_tmp));
        assert_eq!(env.get("TMPDIR"), Some(&expected_tmp));
    }

    #[test]
    fn login_env_strips_display_and_wayland_case_insensitively() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-login");
        let isolated_tmp = tmp.path().join("tmp-login");

        let mut base = sample_noisy_env();
        base.push((
            "ssh_connection".to_owned(),
            "10.0.0.2 2222 10.0.0.1 22".to_owned(),
        ));

        let env = build_spawn_env_for_platform(
            base,
            EnvMode::Login {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            None,
            false,
            true,
            |_| false,
        );

        assert!(!has_key_ci(&env, "DISPLAY"));
        assert!(!has_key_ci(&env, "WAYLAND_DISPLAY"));
        assert!(!env.contains_key("ssh_connection"));
        assert_eq!(
            env.get("SSH_CONNECTION").map(String::as_str),
            Some("10.0.0.2 2222 10.0.0.1 22")
        );
        assert!(env.contains_key("GEMINI_HOME"));
    }

    #[test]
    fn usage_env_isolates_home_and_strips_homedrive_on_windows_without_browser_electron() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let usage_home = tmp.path().join("usage-home");
        let isolated_tmp = tmp.path().join("tmp-usage");

        let env = build_spawn_env_for_platform(
            sample_noisy_env(),
            EnvMode::Usage {
                usage_home: &usage_home,
                temp_dir: &isolated_tmp,
            },
            None,
            false,
            true,
            |_| false,
        );

        assert!(!has_key_ci(&env, "HOMEDRIVE"));
        assert!(!has_key_ci(&env, "HOMEPATH"));
        assert!(!has_key_ci(&env, "GEMINI_HOME"));
        assert!(!has_key_ci(&env, "BROWSER"));
        assert!(!has_key_ci(&env, "PYTHONUNBUFFERED"));
        assert!(!has_key_ci(&env, "ELECTRON_RUN_AS_NODE"));
        assert!(!env.contains_key("userprofile"));

        let expected_usage = format_clean_path(&usage_home);
        assert_eq!(env.get("HOME"), Some(&expected_usage));
        assert_eq!(env.get("USERPROFILE"), Some(&expected_usage));
        assert_eq!(
            env.get(AGY_ACP_PROXY_ACTIVE_ENV).map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn linux_ca_bundle_honors_nix_first_and_respects_existing_ssl_vars() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dummy_tmp = tmp.path().join("t");
        let dummy_home = tmp.path().join("h");

        // 1. NIX_SSL_CERT_FILE wins over /etc/ssl/... when both SSL_CERT_FILE and SSL_CERT_DIR are unset.
        let env_nix = build_spawn_env_for_platform(
            vec![(
                "NIX_SSL_CERT_FILE".to_owned(),
                "/nix/store/ca-bundle.crt".to_owned(),
            )],
            EnvMode::Acp {
                gemini_home: &dummy_home,
                temp_dir: &dummy_tmp,
            },
            None,
            true,
            false,
            |p| p == Path::new("/nix/store/ca-bundle.crt") || p == Path::new("/etc/ssl/cert.pem"),
        );
        assert_eq!(
            env_nix.get("SSL_CERT_FILE").map(String::as_str),
            Some("/nix/store/ca-bundle.crt")
        );

        // 2. Falls back to standard Linux bundle order when NIX_SSL_CERT_FILE is absent or relative.
        let env_std = build_spawn_env_for_platform(
            vec![("NIX_SSL_CERT_FILE".to_owned(), "relative/ca.pem".to_owned())],
            EnvMode::Usage {
                usage_home: &dummy_home,
                temp_dir: &dummy_tmp,
            },
            None,
            true,
            false,
            |p| p == Path::new("/etc/ssl/certs/ca-certificates.crt"),
        );
        assert_eq!(
            env_std.get("SSL_CERT_FILE").map(String::as_str),
            Some("/etc/ssl/certs/ca-certificates.crt")
        );

        // 3. Untouched when SSL_CERT_DIR or SSL_CERT_FILE is already present.
        let env_ssl_dir = build_spawn_env_for_platform(
            vec![("SSL_CERT_DIR".to_owned(), "/custom/certs".to_owned())],
            EnvMode::Acp {
                gemini_home: &dummy_home,
                temp_dir: &dummy_tmp,
            },
            None,
            true,
            false,
            |_| true,
        );
        assert!(!env_ssl_dir.contains_key("SSL_CERT_FILE"));

        let env_ssl_file = build_spawn_env_for_platform(
            vec![("SSL_CERT_FILE".to_owned(), "/custom/ca.pem".to_owned())],
            EnvMode::Acp {
                gemini_home: &dummy_home,
                temp_dir: &dummy_tmp,
            },
            None,
            true,
            false,
            |_| true,
        );
        assert_eq!(
            env_ssl_file.get("SSL_CERT_FILE").map(String::as_str),
            Some("/custom/ca.pem")
        );

        // 4. Never sets SSL_CERT_FILE on non-Linux hosts.
        let env_win = build_spawn_env_for_platform(
            vec![],
            EnvMode::Acp {
                gemini_home: &dummy_home,
                temp_dir: &dummy_tmp,
            },
            None,
            false,
            true,
            |_| true,
        );
        assert!(!env_win.contains_key("SSL_CERT_FILE"));
    }

    #[test]
    fn active_proxy_windows_sets_uppercase_only_strips_mixed_case_and_merges_no_proxy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-proxy-win");
        let isolated_tmp = tmp.path().join("tmp-proxy-win");

        let base = vec![
            ("PATH".to_owned(), r"C:\Windows\System32".to_owned()),
            ("Http_Proxy".to_owned(), "http://ambient:1111".to_owned()),
            ("https_proxy".to_owned(), "http://ambient:2222".to_owned()),
            ("All_Proxy".to_owned(), "socks5://ambient:3333".to_owned()),
            ("no_proxy".to_owned(), "old.local".to_owned()),
            ("agy_ca_cert".to_owned(), "/ambient/ca.pem".to_owned()),
        ];

        let proxy = ProxyRuntimeConfig {
            enabled: true,
            url: Some("socks5h://PROXY.CORP:1080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("p@ss:word".to_owned()),
            no_proxy: vec![
                ".internal.corp".to_owned(),
                "[::1]".to_owned(),
                "10.0.0.0/8".to_owned(),
            ],
            ca_cert_path: None,
        };

        let env = build_spawn_env_for_platform(
            base,
            EnvMode::Acp {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            Some(&proxy),
            false,
            true,
            |_| false,
        );

        let expected_url = "socks5://alice:p%40ss%3Aword@proxy.corp:1080";
        let expected_no_proxy = "localhost,127.0.0.1,::1,.internal.corp,10.0.0.0/8";
        assert_eq!(
            env.get("HTTP_PROXY").map(String::as_str),
            Some(expected_url)
        );
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some(expected_url)
        );
        assert_eq!(env.get("ALL_PROXY").map(String::as_str), Some(expected_url));
        assert_eq!(
            env.get("NO_PROXY").map(String::as_str),
            Some(expected_no_proxy)
        );

        // Windows must NOT contain lowercase or mixed-case duplicates.
        for disallowed in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "Http_Proxy",
            "All_Proxy",
        ] {
            assert!(
                !env.contains_key(disallowed),
                "unexpected duplicate/mixed-case proxy key on Windows: {disallowed}"
            );
        }

        // Ambient AGY_CA_CERT is preserved when proxy.ca_cert_path is None.
        assert_eq!(
            env.get("agy_ca_cert").map(String::as_str),
            Some("/ambient/ca.pem")
        );
    }

    #[test]
    fn active_proxy_unix_sets_both_cases_and_injects_ca_cert_without_clobbering_ssl_cert_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-proxy-unix");
        let isolated_tmp = tmp.path().join("tmp-proxy-unix");
        let corp_ca = tmp.path().join("corp-ca.pem");

        let base = vec![
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("Http_Proxy".to_owned(), "http://stale:8080".to_owned()),
            ("Https_Proxy".to_owned(), "http://stale:8080".to_owned()),
            ("All_Proxy".to_owned(), "http://stale:8080".to_owned()),
            ("No_Proxy".to_owned(), "stale.local".to_owned()),
            ("agy_ca_cert".to_owned(), "/old/ambient-ca.pem".to_owned()),
            (
                "SSL_CERT_FILE".to_owned(),
                "/etc/ssl/certs/ca-certificates.crt".to_owned(),
            ),
        ];

        let proxy = ProxyRuntimeConfig {
            enabled: true,
            url: Some("http://127.0.0.1:8080".to_owned()),
            username: None,
            password: None,
            no_proxy: vec![".corp.example".to_owned()],
            ca_cert_path: Some(corp_ca.clone()),
        };

        let env = build_spawn_env_for_platform(
            base,
            EnvMode::Acp {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            Some(&proxy),
            true,
            false,
            |_| true,
        );

        let expected_url = "http://127.0.0.1:8080";
        let expected_no_proxy = "localhost,127.0.0.1,::1,.corp.example";
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            assert_eq!(
                env.get(key).map(String::as_str),
                Some(expected_url),
                "key {key}"
            );
        }
        for key in ["NO_PROXY", "no_proxy"] {
            assert_eq!(
                env.get(key).map(String::as_str),
                Some(expected_no_proxy),
                "key {key}"
            );
        }

        // Mixed-case ambient leftovers must be stripped.
        for stale in [
            "Http_Proxy",
            "Https_Proxy",
            "All_Proxy",
            "No_Proxy",
            "agy_ca_cert",
        ] {
            assert!(
                !env.contains_key(stale),
                "expected stale key {stale} stripped"
            );
        }

        // AGY_CA_CERT injected cleanly while SSL_CERT_FILE stays untouched.
        assert_eq!(env.get("AGY_CA_CERT"), Some(&format_clean_path(&corp_ca)));
        assert_eq!(
            env.get("SSL_CERT_FILE").map(String::as_str),
            Some("/etc/ssl/certs/ca-certificates.crt")
        );
    }

    #[test]
    fn disabled_or_absent_proxy_preserves_ambient_proxy_and_ca_cert_vars() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-disabled");
        let isolated_tmp = tmp.path().join("tmp-disabled");

        let base = vec![
            ("HTTP_PROXY".to_owned(), "http://ambient:8080".to_owned()),
            ("https_proxy".to_owned(), "http://ambient:8443".to_owned()),
            ("ALL_PROXY".to_owned(), "socks5://ambient:1080".to_owned()),
            ("NO_PROXY".to_owned(), "corp.local".to_owned()),
            ("AGY_CA_CERT".to_owned(), "/ambient/corp.pem".to_owned()),
        ];

        let disabled = ProxyRuntimeConfig {
            enabled: false,
            url: Some("http://ignored:9999".to_owned()),
            username: Some("bob".to_owned()),
            password: Some("secret".to_owned()),
            no_proxy: vec![".ignored.local".to_owned()],
            ca_cert_path: Some(PathBuf::from("/ignored/ca.pem")),
        };

        for proxy_opt in [None, Some(&disabled)] {
            let env = build_spawn_env_for_platform(
                base.clone(),
                EnvMode::Acp {
                    gemini_home: &gemini_home,
                    temp_dir: &isolated_tmp,
                },
                proxy_opt,
                true,
                false,
                |_| false,
            );
            assert_eq!(
                env.get("HTTP_PROXY").map(String::as_str),
                Some("http://ambient:8080")
            );
            assert_eq!(
                env.get("https_proxy").map(String::as_str),
                Some("http://ambient:8443")
            );
            assert_eq!(
                env.get("ALL_PROXY").map(String::as_str),
                Some("socks5://ambient:1080")
            );
            assert_eq!(env.get("NO_PROXY").map(String::as_str), Some("corp.local"));
            assert_eq!(
                env.get("AGY_CA_CERT").map(String::as_str),
                Some("/ambient/corp.pem")
            );
            assert!(!env.contains_key("http_proxy"));
        }
    }

    #[test]
    fn enabled_proxy_with_invalid_url_preserves_ambient_proxy_and_ca_cert_vars() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-invalid-proxy");
        let isolated_tmp = tmp.path().join("tmp-invalid-proxy");

        let base = vec![
            ("HTTP_PROXY".to_owned(), "http://ambient:8080".to_owned()),
            ("https_proxy".to_owned(), "http://ambient:8443".to_owned()),
            ("ALL_PROXY".to_owned(), "socks5://ambient:1080".to_owned()),
            ("NO_PROXY".to_owned(), "corp.local".to_owned()),
            ("AGY_CA_CERT".to_owned(), "/ambient/corp.pem".to_owned()),
        ];

        let invalid_proxy = ProxyRuntimeConfig {
            enabled: true,
            url: Some("socks4://127.0.0.1:1080".to_owned()),
            username: Some("alice".to_owned()),
            password: Some("super-secret".to_owned()),
            no_proxy: vec![".ignored.local".to_owned()],
            ca_cert_path: Some(PathBuf::from("/ignored/ca.pem")),
        };

        let env = build_spawn_env_for_platform(
            base,
            EnvMode::Acp {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            Some(&invalid_proxy),
            true,
            false,
            |_| false,
        );

        assert_eq!(
            env.get("HTTP_PROXY").map(String::as_str),
            Some("http://ambient:8080")
        );
        assert_eq!(
            env.get("https_proxy").map(String::as_str),
            Some("http://ambient:8443")
        );
        assert_eq!(
            env.get("ALL_PROXY").map(String::as_str),
            Some("socks5://ambient:1080")
        );
        assert_eq!(env.get("NO_PROXY").map(String::as_str), Some("corp.local"));
        assert_eq!(
            env.get("AGY_CA_CERT").map(String::as_str),
            Some("/ambient/corp.pem")
        );
        assert!(!env.contains_key("http_proxy"));
        assert!(!env.contains_key("HTTPS_PROXY"));
        assert!(!env.contains_key("all_proxy"));
        assert!(!env.contains_key("no_proxy"));
    }

    #[test]
    fn forces_cli_file_token_storage_and_anchors_unix_mise_dirs_for_usage_mode() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini_home = tmp.path().join("acct-1");
        let usage_home = tmp.path().join("usage-home");
        let isolated_tmp = tmp.path().join("tmp-1");

        // 1. Ambient AGY_CLI_FORCE_FILE_TOKEN_STORAGE is stripped case-insensitively and set to "1".
        let base_acp = vec![
            (
                "agy_cli_force_file_token_storage".to_owned(),
                "0".to_owned(),
            ),
            ("HOME".to_owned(), "/home/alice".to_owned()),
        ];
        let env_acp = build_spawn_env_for_platform(
            base_acp.clone(),
            EnvMode::Acp {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            None,
            true,
            false,
            |_| false,
        );
        assert_eq!(
            env_acp
                .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                .map(String::as_str),
            Some("1")
        );
        assert!(!env_acp.contains_key("agy_cli_force_file_token_storage"));

        let env_login = build_spawn_env_for_platform(
            base_acp,
            EnvMode::Login {
                gemini_home: &gemini_home,
                temp_dir: &isolated_tmp,
            },
            None,
            true,
            false,
            |_| false,
        );
        assert_eq!(
            env_login
                .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                .map(String::as_str),
            Some("1")
        );

        // 2. Unix EnvMode::Usage anchors MISE_CONFIG_DIR / MISE_DATA_DIR to real HOME (and XDG_*).
        let env_usage_default = build_spawn_env_for_platform(
            vec![("HOME".to_owned(), "/home/alice".to_owned())],
            EnvMode::Usage {
                usage_home: &usage_home,
                temp_dir: &isolated_tmp,
            },
            None,
            true,
            false,
            |_| false,
        );
        assert_eq!(
            env_usage_default
                .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env_usage_default.get("MISE_CONFIG_DIR").map(String::as_str),
            Some("/home/alice/.config/mise")
        );
        assert_eq!(
            env_usage_default.get("MISE_DATA_DIR").map(String::as_str),
            Some("/home/alice/.local/share/mise")
        );

        let env_usage_xdg = build_spawn_env_for_platform(
            vec![
                ("HOME".to_owned(), "/home/alice".to_owned()),
                ("XDG_CONFIG_HOME".to_owned(), "/custom/cfg".to_owned()),
                ("MISE_DATA_DIR".to_owned(), "/explicit/mise-data".to_owned()),
            ],
            EnvMode::Usage {
                usage_home: &usage_home,
                temp_dir: &isolated_tmp,
            },
            None,
            false,
            false,
            |_| false,
        );
        assert_eq!(
            env_usage_xdg.get("MISE_CONFIG_DIR").map(String::as_str),
            Some("/custom/cfg/mise")
        );
        assert_eq!(
            env_usage_xdg.get("MISE_DATA_DIR").map(String::as_str),
            Some("/explicit/mise-data")
        );
    }
}
