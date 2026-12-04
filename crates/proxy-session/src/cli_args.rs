//! Permissive drop-in `agy acp` flag parser and T3 Drop-In alignment diagnostics.

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};

use agy_proxy_core::{ANTIGRAVITY_APP_DATA_DIR, DaemonSettings, normalize_path_best_effort};

use crate::error::ProxySessionError;

/// Permissive representation of `agy acp` / `agy-acp-proxy acp` command-line flags.
///
/// Accepts all known T3 Code Drop-In and upstream `agy` flags while preserving unknown flags for
/// pass-through, and always pins upstream `agy` invocations to `--gemini-dir <account_home>` and
/// `--app-data-dir antigravity-acp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcpProxyLaunchArgs {
    /// `--login` flag requesting headless Google OAuth onboarding.
    pub login: bool,
    /// Optional `--gemini-dir <dir>` passed by T3 Drop-In or external callers.
    pub gemini_dir: Option<PathBuf>,
    /// Optional `--app-data-dir <dir>` passed by callers (stripped when spawning upstream `agy`).
    pub app_data_dir: Option<String>,
    /// Repeatable `--add-dir <dir>` workspace roots forwarded to upstream `agy`.
    pub add_dirs: Vec<PathBuf>,
    /// Optional `--agent <name>` forwarded to upstream `agy`.
    pub agent: Option<String>,
    /// `--sandbox` flag forwarded to upstream `agy`.
    pub sandbox: bool,
    /// `--dangerously-skip-permissions` flag forwarded to upstream `agy`.
    pub dangerously_skip_permissions: bool,
    /// Optional `--cli_log_file <path>` forwarded to upstream `agy`.
    pub cli_log_file: Option<PathBuf>,
    /// Optional `--log-file <path>` forwarded to upstream `agy`.
    pub log_file: Option<PathBuf>,
    /// Optional `--ide-mcp-port <port>` forwarded to upstream `agy`.
    pub ide_mcp_port: Option<u16>,
    /// Optional `--model <slug>` forwarded to upstream `agy` and used as initial model hint.
    pub model: Option<String>,
    /// Optional proxy-side account label override for `acp --login`.
    pub login_label: Option<String>,
    /// Optional proxy-side email hint for `acp --login`.
    pub login_email_hint: Option<String>,
    /// Optional proxy-side notes for `acp --login`.
    pub login_notes: Option<String>,
    /// Optional proxy-side tier for `acp --login`.
    pub login_tier: Option<String>,
    /// Unknown flags and positional arguments preserved in original order for upstream forwarding.
    pub extra_args: Vec<OsString>,
}

impl AcpProxyLaunchArgs {
    /// Parses trailing `acp` arguments permissively from an iterator of `OsString`s.
    pub fn parse<I, S>(args: I) -> Result<Self, ProxySessionError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
        let mut parsed = Self::default();
        let mut idx = 0usize;
        let mut after_double_dash = false;

        while idx < raw.len() {
            let arg = &raw[idx];
            let s = arg.to_string_lossy();

            if after_double_dash {
                parsed.extra_args.push(arg.clone());
                idx += 1;
                continue;
            }

            if s == "--" {
                after_double_dash = true;
                parsed.extra_args.push(arg.clone());
                idx += 1;
                continue;
            }

            if s == "--login" {
                parsed.login = true;
                idx += 1;
                continue;
            }
            if s == "--sandbox" {
                parsed.sandbox = true;
                idx += 1;
                continue;
            }
            if s == "--dangerously-skip-permissions" {
                parsed.dangerously_skip_permissions = true;
                idx += 1;
                continue;
            }

            if let Some(val) = take_flag_value(&raw, &mut idx, "--gemini-dir")? {
                parsed.gemini_dir = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--app-data-dir")? {
                parsed.app_data_dir = Some(val.to_string_lossy().into_owned());
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--add-dir")? {
                parsed.add_dirs.push(PathBuf::from(val));
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--agent")? {
                parsed.agent = Some(val.to_string_lossy().into_owned());
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--cli_log_file")? {
                parsed.cli_log_file = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--log-file")? {
                parsed.log_file = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--ide-mcp-port")? {
                let text = val.to_string_lossy();
                let port = text.parse::<u16>().map_err(|err| {
                    ProxySessionError::InvalidCliArgs(format!(
                        "invalid value '{text}' for --ide-mcp-port: {err}"
                    ))
                })?;
                parsed.ide_mcp_port = Some(port);
                continue;
            }
            if let Some(val) = take_flag_value(&raw, &mut idx, "--model")? {
                parsed.model = Some(val.to_string_lossy().into_owned());
                continue;
            }

            parsed.extra_args.push(arg.clone());
            idx += 1;
        }

        Ok(parsed)
    }

    /// Builds the argument tail forwarded to upstream `agy` after `acp --gemini-dir <home> --app-data-dir antigravity-acp`.
    ///
    /// Always excludes `--gemini-dir`, `--app-data-dir`, and `--login` so upstream `agy` stays
    /// pinned to the active account's isolated home and `antigravity-acp`.
    pub fn forwarded_upstream_args(&self) -> Vec<OsString> {
        let mut out = Vec::new();
        for dir in &self.add_dirs {
            out.push(OsString::from("--add-dir"));
            out.push(dir.as_os_str().to_os_string());
        }
        if let Some(agent) = &self.agent {
            out.push(OsString::from("--agent"));
            out.push(OsString::from(agent));
        }
        if self.sandbox {
            out.push(OsString::from("--sandbox"));
        }
        if self.dangerously_skip_permissions {
            out.push(OsString::from("--dangerously-skip-permissions"));
        }
        if let Some(cli_log) = &self.cli_log_file {
            out.push(OsString::from("--cli_log_file"));
            out.push(cli_log.as_os_str().to_os_string());
        }
        if let Some(log_file) = &self.log_file {
            out.push(OsString::from("--log-file"));
            out.push(log_file.as_os_str().to_os_string());
        }
        if let Some(port) = self.ide_mcp_port {
            out.push(OsString::from("--ide-mcp-port"));
            out.push(OsString::from(port.to_string()));
        }
        if let Some(model) = &self.model {
            out.push(OsString::from("--model"));
            out.push(OsString::from(model));
        }
        out.extend(self.extra_args.iter().cloned());
        out
    }

    /// Builds the complete argument vector passed to upstream `agy` for an ACP session process:
    /// `["acp", "--gemini-dir", <account_home>, "--app-data-dir", "antigravity-acp", ...forwarded]`.
    pub fn build_upstream_acp_args(&self, account_home: &Path) -> Vec<OsString> {
        let mut args = vec![
            OsString::from("acp"),
            OsString::from("--gemini-dir"),
            account_home.as_os_str().to_os_string(),
            OsString::from("--app-data-dir"),
            OsString::from(ANTIGRAVITY_APP_DATA_DIR),
        ];
        args.extend(self.forwarded_upstream_args());
        args
    }

    /// Checks whether `--gemini-dir <dir>` aligns with `settings.t3_profile_dir` and
    /// `settings.canonical_shared_root`, returning a warning message when misaligned.
    pub fn check_drop_in_alignment(&self, settings: &DaemonSettings) -> Option<String> {
        let passed_gemini = self.gemini_dir.as_deref()?;
        let norm_gemini = normalize_path_best_effort(passed_gemini)
            .unwrap_or_else(|_| passed_gemini.to_path_buf());
        let expected_shared = norm_gemini.join(ANTIGRAVITY_APP_DATA_DIR);
        let norm_expected_shared = normalize_path_best_effort(&expected_shared)
            .unwrap_or_else(|_| expected_shared.clone());
        let norm_canonical_shared = normalize_path_best_effort(&settings.canonical_shared_root)
            .unwrap_or_else(|_| settings.canonical_shared_root.clone());

        let mut issues = Vec::new();

        if !paths_equal_platform(&norm_expected_shared, &norm_canonical_shared) {
            issues.push(format!(
                "join(--gemini-dir, \"{ANTIGRAVITY_APP_DATA_DIR}\") ({}) != canonical_shared_root ({})",
                norm_expected_shared.display(),
                norm_canonical_shared.display()
            ));
        }

        match settings.t3_profile_dir.as_deref() {
            Some(configured_profile) => {
                let norm_profile = normalize_path_best_effort(configured_profile)
                    .unwrap_or_else(|_| configured_profile.to_path_buf());
                if !paths_equal_platform(&norm_gemini, &norm_profile) {
                    issues.push(format!(
                        "--gemini-dir ({}) != t3_profile_dir ({})",
                        norm_gemini.display(),
                        norm_profile.display()
                    ));
                }
            }
            None => {
                issues.push(format!(
                    "--gemini-dir ({}) was passed while t3_profile_dir is unset",
                    norm_gemini.display()
                ));
            }
        }

        if let Some(custom_app_data) = self.app_data_dir.as_deref()
            && custom_app_data != ANTIGRAVITY_APP_DATA_DIR
        {
            issues.push(format!(
                "--app-data-dir '{}' was overridden to '{ANTIGRAVITY_APP_DATA_DIR}'",
                custom_app_data
            ));
        }

        if issues.is_empty() {
            None
        } else {
            Some(format!(
                "T3 Drop-In alignment warning: {}. Run `agy-acp-proxy install-shim --t3-profile \"{}\"` to align shared session DB paths.",
                issues.join("; "),
                norm_gemini.display()
            ))
        }
    }

    /// Emits any Drop-In alignment warning strictly to `stderr` (never `stdout`).
    pub fn emit_drop_in_alignment_warning(&self, settings: &DaemonSettings) {
        let mut stderr = std::io::stderr();
        self.emit_drop_in_alignment_warning_to(settings, &mut stderr);
    }

    /// Emits any Drop-In alignment warning into `stderr_writer` and `tracing::warn!` (never `stdout`).
    pub fn emit_drop_in_alignment_warning_to(
        &self,
        settings: &DaemonSettings,
        stderr_writer: &mut dyn Write,
    ) {
        if let Some(warning) = self.check_drop_in_alignment(settings) {
            tracing::warn!("{warning}");
            let _ = writeln!(stderr_writer, "{warning}");
            let _ = stderr_writer.flush();
        }
    }
}

fn take_flag_value(
    args: &[OsString],
    idx: &mut usize,
    flag: &str,
) -> Result<Option<OsString>, ProxySessionError> {
    let cur = args[*idx].to_string_lossy();
    if cur == flag {
        let Some(next) = args.get(*idx + 1) else {
            return Err(ProxySessionError::InvalidCliArgs(format!(
                "flag {flag} requires a value"
            )));
        };
        *idx += 2;
        return Ok(Some(next.clone()));
    }

    let prefix = format!("{flag}=");
    if let Some(suffix) = cur.strip_prefix(&prefix) {
        *idx += 1;
        return Ok(Some(OsString::from(suffix)));
    }

    let _ = OsStr::new("");
    Ok(None)
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_drop_in_flags_and_preserves_unknown_args_while_pinning_app_data_dir() {
        let args = AcpProxyLaunchArgs::parse([
            "--gemini-dir",
            "/tmp/t3-profile",
            "--app-data-dir=custom-subdir",
            "--add-dir",
            "/workspace/one",
            "--add-dir=/workspace/two",
            "--agent",
            "coder",
            "--sandbox",
            "--dangerously-skip-permissions",
            "--cli_log_file",
            "/tmp/cli.log",
            "--log-file=/tmp/acp.log",
            "--ide-mcp-port",
            "9123",
            "--model",
            "gemini-3-pro",
            "--unknown-flag",
            "foo",
            "--login",
        ])
        .expect("parse args");

        assert!(args.login);
        assert_eq!(args.gemini_dir, Some(PathBuf::from("/tmp/t3-profile")));
        assert_eq!(args.app_data_dir.as_deref(), Some("custom-subdir"));
        assert_eq!(
            args.add_dirs,
            vec![
                PathBuf::from("/workspace/one"),
                PathBuf::from("/workspace/two")
            ]
        );
        assert_eq!(args.agent.as_deref(), Some("coder"));
        assert!(args.sandbox);
        assert!(args.dangerously_skip_permissions);
        assert_eq!(args.cli_log_file, Some(PathBuf::from("/tmp/cli.log")));
        assert_eq!(args.log_file, Some(PathBuf::from("/tmp/acp.log")));
        assert_eq!(args.ide_mcp_port, Some(9123));
        assert_eq!(args.model.as_deref(), Some("gemini-3-pro"));
        assert_eq!(
            args.extra_args,
            vec![OsString::from("--unknown-flag"), OsString::from("foo")]
        );

        let acct_home = PathBuf::from("/data/accounts/acct-1");
        let upstream = args.build_upstream_acp_args(&acct_home);
        assert_eq!(upstream[0], "acp");
        assert_eq!(upstream[1], "--gemini-dir");
        assert_eq!(upstream[2], acct_home.as_os_str());
        assert_eq!(upstream[3], "--app-data-dir");
        assert_eq!(upstream[4], ANTIGRAVITY_APP_DATA_DIR);
        assert!(!upstream.iter().any(|a| a == "--login"));
        assert!(!upstream.iter().any(|a| a == "custom-subdir"));
        assert!(upstream.iter().any(|a| a == "--unknown-flag"));
        assert!(upstream.iter().any(|a| a == "--sandbox"));
        assert!(
            upstream
                .iter()
                .any(|a| a == "--dangerously-skip-permissions")
        );
    }

    #[test]
    fn drop_in_alignment_warning_detects_mismatches_and_writes_only_to_stderr() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let t3_profile = tmp.path().join("t3-profile");
        let other_shared = tmp.path().join("other-shared");
        std::fs::create_dir_all(&t3_profile).expect("mkdir t3");
        std::fs::create_dir_all(&other_shared).expect("mkdir other");

        let args = AcpProxyLaunchArgs::parse([
            "--gemini-dir",
            t3_profile.to_string_lossy().as_ref(),
            "--app-data-dir",
            ANTIGRAVITY_APP_DATA_DIR,
        ])
        .expect("parse");

        let mut settings = DaemonSettings::with_defaults(tmp.path());
        settings.canonical_shared_root = other_shared;
        settings.t3_profile_dir = None;

        let mut buf = Vec::new();
        args.emit_drop_in_alignment_warning_to(&settings, &mut buf);
        let output = String::from_utf8(buf).expect("utf8");
        assert!(output.contains("T3 Drop-In alignment warning"));
        assert!(output.contains("canonical_shared_root"));
        assert!(output.contains("t3_profile_dir is unset"));

        // Aligned settings emit no warning.
        settings.t3_profile_dir = Some(t3_profile.clone());
        settings.canonical_shared_root = t3_profile.join(ANTIGRAVITY_APP_DATA_DIR);
        let mut aligned_buf = Vec::new();
        args.emit_drop_in_alignment_warning_to(&settings, &mut aligned_buf);
        assert!(aligned_buf.is_empty());
    }
}
