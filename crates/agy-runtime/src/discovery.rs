//! Upstream `agy` / `antigravity` binary discovery, semver parsing, and self-recursion guard.

use std::ffi::OsStr;
use std::fs::{self};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use agy_proxy_core::{
    AGY_ACP_PROXY_ACTIVE_ENV, CachedBinaryKey, bin_dir, normalize_path_best_effort,
};
use regex::Regex;
use semver::Version;
use serde::Deserialize;

use crate::env::{EnvMode, build_spawn_env_from_process};
use crate::error::RuntimeError;
use crate::temp_dir::{IsolatedTempDir, is_reparse_or_symlink};

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_VERSION_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_MANAGED_RECORD_BYTES: u64 = 8 * 1024;

static VERSION_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:v|agy_acp_server_)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)").ok()
});

/// Discovery origin of a verified upstream `agy` executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgyBinarySource {
    /// Explicitly configured path or command in daemon settings / CLI flag.
    Explicit,
    /// T3 Code managed installation under `<t3_state>/tools/antigravity-acp/<platform>-<arch>`.
    T3Managed,
    /// Discovered on `PATH` (skipping `<data_dir>/bin`).
    Path,
}

/// Feature compatibility flags derived from an upstream `agy` semantic version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyVersionCapabilities {
    /// Parsed semantic version.
    pub version: Version,
    /// `< 1.5.1` — refused by T3 Code as broken (`model-manifest.json` / `antigravityServesT3Code`).
    pub is_broken: bool,
    /// `>= 1.5.0` — steers an active turn via a follow-up `session/prompt`.
    pub supports_prompt_steering: bool,
    /// `>= 1.5.1` — offers models to any ACP client, not only allowlisted editors.
    pub antigravity_serves_t3_code: bool,
    /// `>= 1.5.22` — supports `agy usage --json`.
    pub supports_usage_cli: bool,
    /// `>= 1.5.26` — supports `_meta.antigravity.eagerMcpServers`.
    pub supports_eager_mcp_servers: bool,
    /// `>= 1.5.30` — expands leading `~` in user `skills.json` and defaults to unified login tokens.
    pub expands_skills_config_home: bool,
}

/// Verified upstream unmodified `agy` / `antigravity` executable metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredAgyBinary {
    /// Clean non-`\\?\` path to invoke the executable.
    pub path: PathBuf,
    /// Canonical resolved executable path (`dunce::canonicalize`).
    pub canonical_path: PathBuf,
    /// Discovery origin (`Explicit`, `T3Managed`, or `Path`).
    pub source: AgyBinarySource,
    /// Raw stdout output reported by `<binary> --version`.
    pub raw_version_output: String,
    /// Parsed semantic version, if `--version` matched the expected version pattern.
    pub version: Option<Version>,
    /// Compatibility flags derived from `version`.
    pub capabilities: Option<AgyVersionCapabilities>,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Last modification timestamp in Unix milliseconds.
    pub modified_unix_ms: i64,
}

impl DiscoveredAgyBinary {
    /// Builds a [`CachedBinaryKey`] suitable for invalidating cached `InitializeResponse` payloads.
    pub fn to_cached_binary_key(&self) -> CachedBinaryKey {
        CachedBinaryKey {
            path: self.canonical_path.clone(),
            size_bytes: self.size_bytes,
            modified_unix_ms: self.modified_unix_ms,
            agy_version: self.version.as_ref().map(ToString::to_string),
        }
    }
}

/// Output captured from running `<candidate> --version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionProbeOutput {
    /// Process exit success (`code == 0`).
    pub success: bool,
    /// Captured `stdout` text.
    pub stdout: String,
    /// Captured `stderr` text.
    pub stderr: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActiveReleaseRecord {
    release_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstalledReleaseRecord {
    release_id: String,
    version: String,
    executable: InstalledExecutableMeta,
}

#[derive(Debug, Deserialize)]
struct InstalledExecutableMeta {
    name: String,
    bytes: u64,
}

/// Returns `true` when `path`'s basename matches `(?i)^(?:agy|antigravity)(?:\.(?:exe|cmd|bat))?$`.
pub fn is_antigravity_cli_name(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = strip_suffix_ci(base, ".exe")
        .or_else(|| strip_suffix_ci(base, ".cmd"))
        .or_else(|| strip_suffix_ci(base, ".bat"))
        .unwrap_or(base);
    stem.eq_ignore_ascii_case("agy") || stem.eq_ignore_ascii_case("antigravity")
}

fn strip_suffix_ci<'a>(value: &'a str, suffix: &str) -> Option<&'a str> {
    if value.len() < suffix.len() {
        return None;
    }
    let split = value.len() - suffix.len();
    if value.is_char_boundary(split) && value[split..].eq_ignore_ascii_case(suffix) {
        Some(&value[..split])
    } else {
        None
    }
}

/// Validates that a local ACP executable is a real runnable binary (rejecting `.cmd`/`.bat` batch
/// wrappers on Windows, matching `AcpRegistrySupport.ts`'s `validateLocalExecutable`).
pub fn validate_local_executable(path: &Path) -> Result<(), RuntimeError> {
    validate_local_executable_for_platform(path, cfg!(windows))
}

/// Platform-parameterized variant of [`validate_local_executable`] for deterministic unit tests.
pub fn validate_local_executable_for_platform(
    path: &Path,
    is_windows: bool,
) -> Result<(), RuntimeError> {
    let raw = path.to_string_lossy();
    if is_windows
        && (strip_suffix_ci(&raw, ".cmd").is_some() || strip_suffix_ci(&raw, ".bat").is_some())
    {
        return Err(RuntimeError::InvalidExecutable {
            path: path.to_path_buf(),
            reason: "Windows .cmd/.bat batch wrappers are not supported without a shell".to_owned(),
        });
    }

    let meta = fs::metadata(path).map_err(|err| RuntimeError::InvalidExecutable {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    if !meta.is_file() {
        return Err(RuntimeError::InvalidExecutable {
            path: path.to_path_buf(),
            reason: "path is not a regular file".to_owned(),
        });
    }

    #[cfg(unix)]
    if !is_windows {
        use std::os::unix::fs::PermissionsExt as _;
        if (meta.permissions().mode() & 0o111) == 0 {
            return Err(RuntimeError::InvalidExecutable {
                path: path.to_path_buf(),
                reason: "file is missing Unix executable permission bits".to_owned(),
            });
        }
    }

    Ok(())
}

/// Parses an upstream `agy --version` / `agentInfo.version` string matching
/// `^(?:v|agy_acp_server_)?(\d+\.\d+\.\d+)(?:-[0-9A-Za-z.-]+)?`.
pub fn parse_agy_version(raw: &str) -> Option<Version> {
    let trimmed = raw.trim();
    let regex = VERSION_RE.as_ref()?;
    let captures = regex.captures(trimmed)?;
    let ver_str = captures.get(1)?.as_str();
    Version::parse(ver_str).ok()
}

/// Classifies compatibility capabilities for a parsed upstream `agy` version.
pub fn classify_agy_version(version: &Version) -> AgyVersionCapabilities {
    AgyVersionCapabilities {
        is_broken: *version < Version::new(1, 5, 1),
        supports_prompt_steering: *version >= Version::new(1, 5, 0),
        antigravity_serves_t3_code: *version >= Version::new(1, 5, 1),
        supports_usage_cli: *version >= Version::new(1, 5, 22),
        supports_eager_mcp_servers: *version >= Version::new(1, 5, 26),
        expands_skills_config_home: *version >= Version::new(1, 5, 30),
        version: version.clone(),
    }
}

/// Fails fast if `AGY_ACP_PROXY_ACTIVE=1` is present in the supplied environment pairs
/// (case-insensitive key check).
pub fn check_not_recursive_env<I>(env_pairs: I) -> Result<(), RuntimeError>
where
    I: IntoIterator<Item = (String, String)>,
{
    for (key, value) in env_pairs {
        if key.eq_ignore_ascii_case(AGY_ACP_PROXY_ACTIVE_ENV) && value.trim() == "1" {
            return Err(RuntimeError::RecursiveInvocation);
        }
    }
    Ok(())
}

/// Fails fast if `AGY_ACP_PROXY_ACTIVE=1` is present in the current process environment.
pub fn check_current_env_not_recursive() -> Result<(), RuntimeError> {
    let pairs = std::env::vars_os().map(|(k, v)| {
        (
            k.to_string_lossy().into_owned(),
            v.to_string_lossy().into_owned(),
        )
    });
    check_not_recursive_env(pairs)
}

/// Standard standalone vendor CLI install directories (`t3code/AntigravityInstallation.ts` /
/// `withVendorCliInstallPath`): `~/.local/bin` on Unix, `%LOCALAPPDATA%\agy\bin` (and
/// `%USERPROFILE%\AppData\Local\agy\bin`) on Windows.
pub fn vendor_cli_install_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(local).join("agy").join("bin"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let fallback = PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("agy")
                .join("bin");
            if !dirs.iter().any(|d| paths_equal_platform(d, &fallback)) {
                dirs.push(fallback);
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(home).join(".local").join("bin"));
        } else if let Ok(home) = etcetera::home_dir() {
            dirs.push(home.join(".local").join("bin"));
        }
    }
    dirs
}

/// Appends [`vendor_cli_install_dirs`] to an optional `PATH` string (deduplicated) so standalone
/// vendor-installed `agy` binaries are discovered even if the caller's `PATH` does not include
/// `~/.local/bin` or `%LOCALAPPDATA%\agy\bin`.
pub fn with_vendor_cli_install_path(path_env: Option<&str>) -> Option<String> {
    let mut dirs: Vec<PathBuf> = path_env
        .map(|s| std::env::split_paths(s).collect())
        .unwrap_or_default();
    for vendor_dir in vendor_cli_install_dirs() {
        if !dirs.iter().any(|d| paths_equal_platform(d, &vendor_dir)) {
            dirs.push(vendor_dir);
        }
    }
    if dirs.is_empty() {
        return path_env.map(str::to_owned);
    }
    join_path_env(&dirs)
        .ok()
        .or_else(|| path_env.map(str::to_owned))
}

/// Resolves the unmodified upstream `agy` binary with T3 Code's precedence (`AntigravityInstallation.ts`):
/// 1. `explicit` configured path/command
/// 2. Compatible `agy` on `PATH` (including vendor standalone install dirs, skipping `<data_dir>/bin`)
/// 3. T3 Code managed installation under `<t3_state_dir>/tools/antigravity-acp/<platform>-<arch>`
/// 4. Fallback to any remaining incompatible/unversioned `PATH` candidate
///
/// Every candidate passes the self-recursion guard (`<data_dir>/bin` exclusion, canonical path
/// equality, SHA-256 + size equality with `current_exe()`, and `<candidate> --version` probe).
pub fn resolve_agy_binary(
    explicit: Option<&Path>,
    t3_state_dir: Option<&Path>,
    data_dir: &Path,
    path_env: Option<&str>,
) -> Result<DiscoveredAgyBinary, RuntimeError> {
    let current_exe = std::env::current_exe().ok();
    let effective_path = with_vendor_cli_install_path(path_env);
    resolve_agy_binary_with_prober(
        explicit,
        t3_state_dir,
        data_dir,
        effective_path.as_deref(),
        current_exe.as_deref(),
        |candidate| probe_candidate_version_sync(candidate, data_dir),
    )
}

/// Testable core of [`resolve_agy_binary`] allowing explicit `current_exe` and version-probe injection.
pub fn resolve_agy_binary_with_prober<F>(
    explicit: Option<&Path>,
    t3_state_dir: Option<&Path>,
    data_dir: &Path,
    path_env: Option<&str>,
    current_exe: Option<&Path>,
    mut probe_version: F,
) -> Result<DiscoveredAgyBinary, RuntimeError>
where
    F: FnMut(&Path) -> Result<VersionProbeOutput, RuntimeError>,
{
    let guard_ctx = SelfRecursionContext::new(data_dir, current_exe);

    if let Some(explicit_path) = explicit
        && !explicit_path.as_os_str().is_empty()
    {
        return resolve_explicit_binary(explicit_path, path_env, &guard_ctx, &mut probe_version);
    }

    // 1. Prefer a compatible PATH candidate (matches T3 Code `AntigravityInstallation.resolve`).
    let mut path_fallback: Option<DiscoveredAgyBinary> = None;
    let mut path_err: Option<RuntimeError> = None;
    if let Some(path_str) = path_env {
        match resolve_from_path_env(path_str, &guard_ctx, &mut probe_version) {
            Ok(bin) if bin.capabilities.as_ref().is_some_and(|c| !c.is_broken) => {
                return Ok(bin);
            }
            Ok(bin) => {
                path_fallback = Some(bin);
            }
            Err(err) => {
                path_err = Some(err);
            }
        }
    }

    // 2. Fall back to T3 Code's managed installation when no compatible PATH candidate was found.
    if let Some(state_dir) = t3_state_dir
        && let Some(managed) =
            try_resolve_t3_managed_binary(state_dir, &guard_ctx, &mut probe_version)?
    {
        return Ok(managed);
    }

    // 3. Fall back to any incompatible/unversioned PATH candidate so diagnostics surface it clearly.
    if let Some(bin) = path_fallback {
        return Ok(bin);
    }
    if let Some(err) = path_err {
        return Err(err);
    }

    Err(RuntimeError::BinaryNotFound(
        "no explicit binary, PATH candidates, or T3 managed installation found".to_owned(),
    ))
}

fn resolve_explicit_binary<F>(
    explicit_path: &Path,
    path_env: Option<&str>,
    guard_ctx: &SelfRecursionContext,
    probe_version: &mut F,
) -> Result<DiscoveredAgyBinary, RuntimeError>
where
    F: FnMut(&Path) -> Result<VersionProbeOutput, RuntimeError>,
{
    resolve_explicit_binary_for_platform(
        explicit_path,
        path_env,
        None,
        cfg!(windows),
        guard_ctx,
        probe_version,
    )
}

fn resolve_explicit_binary_for_platform<F>(
    explicit_path: &Path,
    path_env: Option<&str>,
    cwd_override: Option<&Path>,
    is_windows: bool,
    guard_ctx: &SelfRecursionContext,
    probe_version: &mut F,
) -> Result<DiscoveredAgyBinary, RuntimeError>
where
    F: FnMut(&Path) -> Result<VersionProbeOutput, RuntimeError>,
{
    let raw = explicit_path.to_string_lossy();
    let has_separator = raw.contains('/') || raw.contains('\\');
    if has_separator {
        let target = match cwd_override {
            Some(cwd) if explicit_path.is_relative() => cwd.join(explicit_path),
            _ => explicit_path.to_path_buf(),
        };
        return validate_and_build_binary(
            &target,
            AgyBinarySource::Explicit,
            guard_ctx,
            probe_version,
        );
    }

    if let Some(path_str) = path_env {
        let mut last_err: Option<RuntimeError> = None;
        for dir in std::env::split_paths(path_str) {
            if dir.as_os_str().is_empty() || guard_ctx.is_in_bin_dir(&dir) {
                continue;
            }
            for candidate in candidate_paths_for_command_for_platform(&dir, &raw, is_windows) {
                if !candidate.exists() {
                    continue;
                }
                match validate_and_build_binary(
                    &candidate,
                    AgyBinarySource::Explicit,
                    guard_ctx,
                    probe_version,
                ) {
                    Ok(bin) => return Ok(bin),
                    Err(err) => last_err = Some(err),
                }
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
    }

    if is_windows {
        let cwd_candidate = match cwd_override {
            Some(cwd) if explicit_path.is_relative() => cwd.join(explicit_path),
            _ => explicit_path.to_path_buf(),
        };
        if cwd_candidate.exists() {
            return validate_and_build_binary(
                &cwd_candidate,
                AgyBinarySource::Explicit,
                guard_ctx,
                probe_version,
            );
        }
    }

    Err(RuntimeError::BinaryNotFound(format!(
        "configured explicit agy binary '{}' was not found",
        explicit_path.display()
    )))
}

fn candidate_paths_for_command_for_platform(
    dir: &Path,
    command: &str,
    is_windows: bool,
) -> Vec<PathBuf> {
    if is_windows {
        let mut out = vec![dir.join(command)];
        if !command.contains('.') {
            out.insert(0, dir.join(format!("{command}.exe")));
        }
        out
    } else {
        vec![dir.join(command)]
    }
}

fn try_resolve_t3_managed_binary<F>(
    t3_state_dir: &Path,
    guard_ctx: &SelfRecursionContext,
    probe_version: &mut F,
) -> Result<Option<DiscoveredAgyBinary>, RuntimeError>
where
    F: FnMut(&Path) -> Result<VersionProbeOutput, RuntimeError>,
{
    let managed_dir = t3_state_dir
        .join("tools")
        .join("antigravity-acp")
        .join(t3_platform_arch_dir());
    let active_path = managed_dir.join("active.json");
    if fs::symlink_metadata(&active_path).is_err() {
        return Ok(None);
    }

    let versions_dir = managed_dir.join("versions");
    if is_reparse_or_symlink(&managed_dir) || is_reparse_or_symlink(&versions_dir) {
        return Err(RuntimeError::InvalidExecutable {
            path: managed_dir,
            reason: "T3 managed antigravity directory must not be a symlink or junction".to_owned(),
        });
    }

    let active_text = read_bounded_regular_file(&active_path, MAX_MANAGED_RECORD_BYTES)?;
    let active: ActiveReleaseRecord = serde_json::from_str(&active_text)?;
    if !is_64_lowercase_hex(&active.release_id) {
        return Err(RuntimeError::InvalidExecutable {
            path: active_path,
            reason: "managed active.json releaseId must be 64 lowercase hex characters".to_owned(),
        });
    }

    let release_dir = versions_dir.join(&active.release_id);
    if is_reparse_or_symlink(&release_dir) {
        return Err(RuntimeError::InvalidExecutable {
            path: release_dir,
            reason: "managed release version directory must not be a symlink or junction"
                .to_owned(),
        });
    }
    let release_meta =
        fs::symlink_metadata(&release_dir).map_err(|err| RuntimeError::InvalidExecutable {
            path: release_dir.clone(),
            reason: format!("managed release directory unavailable: {err}"),
        })?;
    if !release_meta.file_type().is_dir() {
        return Err(RuntimeError::InvalidExecutable {
            path: release_dir,
            reason: "managed release version path is not a directory".to_owned(),
        });
    }

    let record_path = release_dir.join(".install-complete.json");
    let record_text = read_bounded_regular_file(&record_path, MAX_MANAGED_RECORD_BYTES)?;
    let record: InstalledReleaseRecord = serde_json::from_str(&record_text)?;

    let expected_exe_name = if cfg!(windows) {
        "agy.exe"
    } else {
        "antigravity"
    };
    if record.release_id != active.release_id
        || record.executable.name != expected_exe_name
        || record.executable.bytes == 0
        || record.version.trim().is_empty()
    {
        return Err(RuntimeError::InvalidExecutable {
            path: record_path,
            reason: "managed .install-complete.json metadata does not match active release"
                .to_owned(),
        });
    }

    let exe_path = release_dir.join(&record.executable.name);
    if is_reparse_or_symlink(&exe_path) {
        return Err(RuntimeError::InvalidExecutable {
            path: exe_path,
            reason: "managed executable must be a regular non-symlink file".to_owned(),
        });
    }
    let exe_meta =
        fs::symlink_metadata(&exe_path).map_err(|err| RuntimeError::InvalidExecutable {
            path: exe_path.clone(),
            reason: format!("managed executable missing: {err}"),
        })?;
    if !exe_meta.file_type().is_file() || exe_meta.len() != record.executable.bytes {
        return Err(RuntimeError::InvalidExecutable {
            path: exe_path,
            reason: "managed executable size or file type mismatch".to_owned(),
        });
    }

    let discovered = validate_and_build_binary(
        &exe_path,
        AgyBinarySource::T3Managed,
        guard_ctx,
        probe_version,
    )?;
    if discovered.version.is_none()
        && let Some(parsed) = parse_agy_version(&record.version)
    {
        let caps = classify_agy_version(&parsed);
        return Ok(Some(DiscoveredAgyBinary {
            version: Some(parsed),
            capabilities: Some(caps),
            ..discovered
        }));
    }
    Ok(Some(discovered))
}

fn resolve_from_path_env<F>(
    path_str: &str,
    guard_ctx: &SelfRecursionContext,
    probe_version: &mut F,
) -> Result<DiscoveredAgyBinary, RuntimeError>
where
    F: FnMut(&Path) -> Result<VersionProbeOutput, RuntimeError>,
{
    let candidate_names: &[&str] = if cfg!(windows) {
        &[
            "agy.exe",
            "agy",
            "antigravity.exe",
            "antigravity",
            "agy.cmd",
            "agy.bat",
            "antigravity.cmd",
            "antigravity.bat",
        ]
    } else {
        &["agy", "antigravity"]
    };

    let mut last_self_recursion: Option<RuntimeError> = None;
    let mut last_invalid: Option<RuntimeError> = None;
    let mut first_incompatible: Option<DiscoveredAgyBinary> = None;

    for dir in std::env::split_paths(path_str) {
        if dir.as_os_str().is_empty() || guard_ctx.is_in_bin_dir(&dir) {
            continue;
        }
        for name in candidate_names {
            let candidate = dir.join(name);
            if fs::symlink_metadata(&candidate).is_err() {
                continue;
            }
            match validate_and_build_binary(
                &candidate,
                AgyBinarySource::Path,
                guard_ctx,
                probe_version,
            ) {
                Ok(bin) if bin.capabilities.as_ref().is_some_and(|c| !c.is_broken) => {
                    return Ok(bin);
                }
                Ok(bin) => {
                    if first_incompatible.is_none() {
                        first_incompatible = Some(bin);
                    }
                }
                Err(err @ RuntimeError::SelfRecursionDetected(_)) => {
                    tracing::warn!(candidate = %candidate.display(), "skipping agy-acp-proxy shim on PATH");
                    last_self_recursion = Some(err);
                }
                Err(err) => {
                    tracing::debug!(candidate = %candidate.display(), error = %err, "skipping invalid PATH candidate");
                    last_invalid = Some(err);
                }
            }
        }
    }

    if let Some(bin) = first_incompatible {
        return Ok(bin);
    }
    if let Some(err) = last_self_recursion {
        return Err(err);
    }
    if let Some(err) = last_invalid {
        return Err(err);
    }
    Err(RuntimeError::BinaryNotFound(
        "no agy or antigravity executable found on PATH".to_owned(),
    ))
}

fn validate_and_build_binary<F>(
    candidate: &Path,
    source: AgyBinarySource,
    guard_ctx: &SelfRecursionContext,
    probe_version: &mut F,
) -> Result<DiscoveredAgyBinary, RuntimeError>
where
    F: FnMut(&Path) -> Result<VersionProbeOutput, RuntimeError>,
{
    validate_local_executable(candidate)?;

    let canonical =
        dunce::canonicalize(candidate).map_err(|err| RuntimeError::InvalidExecutable {
            path: candidate.to_path_buf(),
            reason: err.to_string(),
        })?;

    if !is_antigravity_cli_name(candidate) && !is_antigravity_cli_name(&canonical) {
        return Err(RuntimeError::InvalidExecutable {
            path: candidate.to_path_buf(),
            reason: "executable basename must match agy or antigravity".to_owned(),
        });
    }

    guard_ctx.check_candidate(candidate, &canonical)?;

    let clean_path = if candidate.is_absolute() {
        dunce::simplified(&agy_proxy_core::lexical_normalize(candidate)).to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        dunce::simplified(&agy_proxy_core::lexical_normalize(&cwd.join(candidate))).to_path_buf()
    } else {
        canonical.clone()
    };

    let probe = probe_version(&clean_path)?;
    if probe.stdout.to_ascii_lowercase().contains("agy-acp-proxy")
        || probe.stderr.to_ascii_lowercase().contains("agy-acp-proxy")
    {
        return Err(RuntimeError::SelfRecursionDetected(canonical));
    }
    if !probe.success {
        return Err(RuntimeError::InvalidExecutable {
            path: candidate.to_path_buf(),
            reason: "`--version` probe exited with non-zero status".to_owned(),
        });
    }

    let version = parse_agy_version(&probe.stdout).or_else(|| parse_agy_version(&probe.stderr));
    let capabilities = version.as_ref().map(classify_agy_version);

    let meta = fs::metadata(&canonical)?;
    let modified_unix_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);

    Ok(DiscoveredAgyBinary {
        path: clean_path,
        canonical_path: canonical,
        source,
        raw_version_output: probe.stdout.trim().to_owned(),
        version,
        capabilities,
        size_bytes: meta.len(),
        modified_unix_ms,
    })
}

struct SelfRecursionContext {
    bin_dir_normalized: PathBuf,
    bin_dir_canonical: Option<PathBuf>,
    current_exe_canonical: Option<PathBuf>,
    /// Size of `current_exe()` captured eagerly via a single `stat` (no file reads).
    current_exe_size: Option<u64>,
    /// Lazily computed bounded fingerprint of `current_exe()`, hashed only when a candidate's
    /// size actually matches (never on the hot path for the common size-mismatch case).
    current_exe_fingerprint: OnceLock<Option<(u64, String)>>,
}

impl SelfRecursionContext {
    fn new(data_dir: &Path, current_exe: Option<&Path>) -> Self {
        let raw_bin = bin_dir(data_dir);
        let bin_dir_normalized =
            normalize_path_best_effort(&raw_bin).unwrap_or_else(|_| raw_bin.clone());
        let bin_dir_canonical = dunce::canonicalize(&raw_bin).ok();

        let current_exe_canonical = current_exe.and_then(|p| dunce::canonicalize(p).ok());
        let current_exe_size = current_exe_canonical
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .map(|meta| meta.len());

        Self {
            bin_dir_normalized,
            bin_dir_canonical,
            current_exe_canonical,
            current_exe_size,
            current_exe_fingerprint: OnceLock::new(),
        }
    }

    /// Lazily computes and caches the bounded content fingerprint of `current_exe()`.
    ///
    /// Uses [`agy_proxy_core::compute_executable_fingerprint`] so oversized binaries (e.g. >250 MiB
    /// unstripped Linux debug ELFs) hash in ~10 ms instead of seconds in unoptimized builds; the
    /// previous eager full-file SHA-256 here dominated `resolve_agy_binary_fresh` on CI and let
    /// 10s `lease_drain_timeout`s expire mid-test. Returns `None` when unreadable (candidate then
    /// falls back to size-only comparison, as before).
    fn current_exe_fingerprint(&self) -> Option<(u64, String)> {
        let cached = self.current_exe_fingerprint.get_or_init(|| {
            self.current_exe_canonical
                .as_deref()
                .and_then(|p| agy_proxy_core::compute_executable_fingerprint(p).ok())
        });
        cached.clone()
    }

    fn is_in_bin_dir(&self, path: &Path) -> bool {
        let norm = normalize_path_best_effort(path).unwrap_or_else(|_| path.to_path_buf());
        if path_starts_with_platform(&norm, &self.bin_dir_normalized) {
            return true;
        }
        if let Ok(canon) = dunce::canonicalize(path) {
            if let Some(bin_canon) = &self.bin_dir_canonical
                && path_starts_with_platform(&canon, bin_canon)
            {
                return true;
            }
            if path_starts_with_platform(&canon, &self.bin_dir_normalized) {
                return true;
            }
        }
        false
    }

    fn check_candidate(&self, raw_path: &Path, canonical_path: &Path) -> Result<(), RuntimeError> {
        if self.is_in_bin_dir(raw_path) || self.is_in_bin_dir(canonical_path) {
            return Err(RuntimeError::SelfRecursionDetected(raw_path.to_path_buf()));
        }
        if let Some(cur_canon) = &self.current_exe_canonical
            && paths_equal_platform(canonical_path, cur_canon)
        {
            return Err(RuntimeError::SelfRecursionDetected(
                canonical_path.to_path_buf(),
            ));
        }
        if let Some(cur_size) = self.current_exe_size
            && let Ok(cand_meta) = fs::metadata(canonical_path)
            && cand_meta.len() == cur_size
            && let Some((cur_fp_size, cur_fp)) = self.current_exe_fingerprint()
            && cur_fp_size == cur_size
            && let Ok((_, cand_fp)) = agy_proxy_core::compute_executable_fingerprint(canonical_path)
            && cand_fp == cur_fp
        {
            return Err(RuntimeError::SelfRecursionDetected(
                canonical_path.to_path_buf(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn path_starts_with_platform(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let p_comps: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let pre_comps: Vec<String> = prefix
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        !pre_comps.is_empty() && p_comps.starts_with(&pre_comps)
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

pub(crate) fn paths_equal_platform(a: &Path, b: &Path) -> bool {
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

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<String, RuntimeError> {
    if is_reparse_or_symlink(path) {
        return Err(RuntimeError::InvalidExecutable {
            path: path.to_path_buf(),
            reason: "managed record file must not be a symlink or junction".to_owned(),
        });
    }
    let meta = fs::symlink_metadata(path).map_err(|err| RuntimeError::InvalidExecutable {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return Err(RuntimeError::InvalidExecutable {
            path: path.to_path_buf(),
            reason: "managed record file is invalid or exceeds size limit".to_owned(),
        });
    }
    fs::read_to_string(path).map_err(RuntimeError::Io)
}

fn is_64_lowercase_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn t3_platform_arch_dir() -> String {
    let platform = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{platform}-{arch}")
}

/// Runs `<candidate> --version` in an isolated temp directory with bounded timeout (30s) and clean env.
pub fn probe_candidate_version_sync(
    candidate: &Path,
    data_dir: &Path,
) -> Result<VersionProbeOutput, RuntimeError> {
    probe_candidate_version_sync_with_timeout(candidate, data_dir, VERSION_PROBE_TIMEOUT)
}

/// Runs `<candidate> --version` in an isolated temp directory with an explicit timeout and clean env.
pub fn probe_candidate_version_sync_with_timeout(
    candidate: &Path,
    data_dir: &Path,
    timeout: Duration,
) -> Result<VersionProbeOutput, RuntimeError> {
    let tmp_base = agy_proxy_core::tmp_root(data_dir);
    let temp = IsolatedTempDir::create(&tmp_base)?;
    let env = build_spawn_env_from_process(
        EnvMode::VersionProbe {
            temp_dir: temp.path(),
        },
        None,
    );

    let mut cmd = Command::new(candidate);
    cmd.arg("--version")
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|source| RuntimeError::SpawnFailed {
        program: candidate.to_path_buf(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || read_bounded_pipe(stdout_pipe));
    let stderr_thread = std::thread::spawn(move || read_bounded_pipe(stderr_pipe));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RuntimeError::InvalidExecutable {
                        path: candidate.to_path_buf(),
                        reason: "`--version` probe timed out".to_owned(),
                    });
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RuntimeError::ProcessControl {
                    operation: "try_wait version probe",
                    source: err,
                });
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Ok(VersionProbeOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

fn read_bounded_pipe<R: Read>(pipe: Option<R>) -> String {
    let Some(pipe) = pipe else {
        return String::new();
    };
    let mut limited = pipe.take(MAX_VERSION_OUTPUT_BYTES as u64);
    let mut buf = Vec::new();
    let _ = limited.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Convenience helper checking whether `candidate` passes `PATH` separator formatting.
pub fn join_path_env(paths: &[PathBuf]) -> Result<String, RuntimeError> {
    std::env::join_paths(paths)
        .map(|os| os.to_string_lossy().into_owned())
        .map_err(|e| RuntimeError::InvalidExecutable {
            path: PathBuf::new(),
            reason: format!("invalid PATH element: {e}"),
        })
}

/// Checks if a bare command basename (e.g. `OsStr`) matches Antigravity CLI naming.
pub fn is_antigravity_cli_filename(name: &OsStr) -> bool {
    is_antigravity_cli_name(Path::new(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_name_matching_and_windows_batch_validation() {
        assert!(is_antigravity_cli_name(Path::new("agy")));
        assert!(is_antigravity_cli_name(Path::new("/usr/local/bin/agy")));
        assert!(is_antigravity_cli_name(Path::new(r"C:\bin\AGY.EXE")));
        assert!(is_antigravity_cli_name(Path::new("antigravity")));
        assert!(is_antigravity_cli_name(Path::new("Antigravity.cmd")));
        assert!(is_antigravity_cli_name(Path::new("antigravity.BAT")));
        assert!(!is_antigravity_cli_name(Path::new("agy-acp-proxy.exe")));
        assert!(!is_antigravity_cli_name(Path::new("my-agy")));
        assert!(!is_antigravity_cli_name(Path::new("agy.sh")));
        assert!(!is_antigravity_cli_name(Path::new("agy/")));

        let tmp = tempfile::tempdir().expect("tempdir");
        let cmd_file = tmp.path().join("agy.cmd");
        fs::write(&cmd_file, "@echo off\n").expect("write cmd");
        let err = validate_local_executable_for_platform(&cmd_file, true)
            .expect_err("Windows .cmd must be rejected");
        assert!(matches!(err, RuntimeError::InvalidExecutable { .. }));
    }

    #[test]
    fn semver_parsing_and_capabilities_classification() {
        assert_eq!(parse_agy_version("1.5.16\n"), Some(Version::new(1, 5, 16)));
        assert_eq!(
            parse_agy_version("  v1.5.22 "),
            Some(Version::new(1, 5, 22))
        );
        assert_eq!(
            parse_agy_version("agy_acp_server_1.1.1"),
            Some(Version::new(1, 1, 1))
        );
        assert_eq!(
            parse_agy_version("1.5.22-rc.1"),
            Some(Version::parse("1.5.22-rc.1").unwrap())
        );
        assert_eq!(parse_agy_version("agy-acp-proxy 0.1.0"), None);

        let v149 = classify_agy_version(&Version::new(1, 4, 9));
        assert!(v149.is_broken);
        assert!(!v149.supports_prompt_steering);
        assert!(!v149.antigravity_serves_t3_code);
        assert!(!v149.supports_usage_cli);

        let v150 = classify_agy_version(&Version::new(1, 5, 0));
        assert!(v150.is_broken);
        assert!(v150.supports_prompt_steering);
        assert!(!v150.antigravity_serves_t3_code);
        assert!(!v150.supports_usage_cli);
        assert!(!v150.supports_eager_mcp_servers);
        assert!(!v150.expands_skills_config_home);

        let v151 = classify_agy_version(&Version::new(1, 5, 1));
        assert!(!v151.is_broken);
        assert!(v151.supports_prompt_steering);
        assert!(v151.antigravity_serves_t3_code);
        assert!(!v151.supports_usage_cli);
        assert!(!v151.supports_eager_mcp_servers);
        assert!(!v151.expands_skills_config_home);

        let v1522 = classify_agy_version(&Version::new(1, 5, 22));
        assert!(!v1522.is_broken);
        assert!(v1522.supports_prompt_steering);
        assert!(v1522.antigravity_serves_t3_code);
        assert!(v1522.supports_usage_cli);
        assert!(!v1522.supports_eager_mcp_servers);
        assert!(!v1522.expands_skills_config_home);

        let v1526 = classify_agy_version(&Version::new(1, 5, 26));
        assert!(v1526.supports_eager_mcp_servers);
        assert!(!v1526.expands_skills_config_home);

        let v1530 = classify_agy_version(&Version::new(1, 5, 30));
        assert!(v1530.supports_eager_mcp_servers);
        assert!(v1530.expands_skills_config_home);
    }

    #[test]
    fn recursive_env_guard_is_case_insensitive() {
        assert!(
            check_not_recursive_env(vec![("agy_acp_proxy_active".to_owned(), "1".to_owned())])
                .is_err()
        );
        assert!(
            check_not_recursive_env(vec![("AGY_ACP_PROXY_ACTIVE".to_owned(), " 1 ".to_owned())])
                .is_err()
        );
        assert!(
            check_not_recursive_env(vec![("AGY_ACP_PROXY_ACTIVE".to_owned(), "0".to_owned())])
                .is_ok()
        );
    }

    fn make_executable_file(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, content).expect("write exe");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
    }

    #[test]
    fn self_recursion_guard_rejects_shim_bin_and_current_exe_copy_and_falls_through_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let data_bin = agy_proxy_core::bin_dir(&data_dir);
        let copy_dir = tmp.path().join("other-bin");
        let proxy_out_dir = tmp.path().join("proxy-out-bin");
        let real_dir = tmp.path().join("real-bin");

        let exe_name = if cfg!(windows) { "agy.exe" } else { "agy" };

        // 1. Shim directly inside `<data_dir>/bin`
        let shim_in_data = data_bin.join(exe_name);
        make_executable_file(&shim_in_data, b"fake shim");

        // 2. Copy of `current_exe` placed elsewhere on PATH
        let current_exe = std::env::current_exe().expect("current_exe");
        let copied_exe = copy_dir.join(exe_name);
        fs::create_dir_all(&copy_dir).expect("mkdir copy_dir");
        fs::copy(&current_exe, &copied_exe).expect("copy current_exe");

        // 3. Different binary whose `--version` identifies as agy-acp-proxy
        let proxy_banner = proxy_out_dir.join(exe_name);
        make_executable_file(&proxy_banner, b"proxy binary v0.1.0");

        // 4. Real unmodified agy later on PATH
        let real_agy = real_dir.join(exe_name);
        make_executable_file(&real_agy, b"real agy 1.5.22 binary");

        // Explicit shim in <data_dir>/bin must be rejected.
        let err_bin = resolve_agy_binary_with_prober(
            Some(&shim_in_data),
            None,
            &data_dir,
            None,
            Some(&current_exe),
            |_| unreachable!("must reject <data_dir>/bin before probing"),
        )
        .expect_err("must reject shim inside <data_dir>/bin");
        assert!(matches!(err_bin, RuntimeError::SelfRecursionDetected(_)));

        // Explicit copy of `current_exe` must be rejected by SHA-256 + size check.
        let err_copy = resolve_agy_binary_with_prober(
            Some(&copied_exe),
            None,
            &data_dir,
            None,
            Some(&current_exe),
            |_| unreachable!("must reject current_exe copy before probing"),
        )
        .expect_err("must reject copy of current_exe");
        assert!(matches!(err_copy, RuntimeError::SelfRecursionDetected(_)));

        // Explicit `current_exe` itself must be rejected.
        let canonical_self_named = tmp.path().join("agy-self");
        fs::create_dir_all(&canonical_self_named).ok();
        let err_proxy_out = resolve_agy_binary_with_prober(
            Some(&proxy_banner),
            None,
            &data_dir,
            None,
            Some(&current_exe),
            |_| {
                Ok(VersionProbeOutput {
                    success: true,
                    stdout: "agy-acp-proxy 0.1.0\n".to_owned(),
                    stderr: String::new(),
                })
            },
        )
        .expect_err("must reject --version mentioning agy-acp-proxy");
        assert!(matches!(
            err_proxy_out,
            RuntimeError::SelfRecursionDetected(_)
        ));

        // PATH scan skips `<data_dir>/bin`, skips `copied_exe`, skips `proxy_banner`, and selects `real_agy`.
        let path_env = join_path_env(&[data_bin, copy_dir, proxy_out_dir, real_dir]).unwrap();
        let resolved = resolve_agy_binary_with_prober(
            None,
            None,
            &data_dir,
            Some(&path_env),
            Some(&current_exe),
            |cand| {
                if dunce::canonicalize(cand).ok() == dunce::canonicalize(&proxy_banner).ok() {
                    Ok(VersionProbeOutput {
                        success: true,
                        stdout: "agy-acp-proxy 0.1.0".to_owned(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(VersionProbeOutput {
                        success: true,
                        stdout: "1.5.22\n".to_owned(),
                        stderr: String::new(),
                    })
                }
            },
        )
        .expect("should resolve real_agy past shims");

        assert_eq!(
            resolved.canonical_path,
            dunce::canonicalize(&real_agy).unwrap()
        );
        assert_eq!(resolved.source, AgyBinarySource::Path);
        assert_eq!(resolved.version, Some(Version::new(1, 5, 22)));
        assert!(
            resolved
                .capabilities
                .as_ref()
                .is_some_and(|c| c.supports_usage_cli && !c.is_broken)
        );
    }

    #[test]
    fn t3_managed_active_json_validation_and_precedence() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let t3_state = tmp.path().join("t3-state");
        let release_id = "a".repeat(64);
        let managed_root = t3_state
            .join("tools")
            .join("antigravity-acp")
            .join(t3_platform_arch_dir());
        let release_dir = managed_root.join("versions").join(&release_id);
        let exe_name = if cfg!(windows) {
            "agy.exe"
        } else {
            "antigravity"
        };
        let exe_path = release_dir.join(exe_name);
        let payload = b"managed-agy-binary-bytes";
        make_executable_file(&exe_path, payload);

        fs::write(
            managed_root.join("active.json"),
            serde_json::json!({ "releaseId": release_id }).to_string(),
        )
        .expect("write active.json");
        fs::write(
            release_dir.join(".install-complete.json"),
            serde_json::json!({
                "releaseId": release_id,
                "version": "1.5.22",
                "executable": {
                    "name": exe_name,
                    "bytes": payload.len(),
                }
            })
            .to_string(),
        )
        .expect("write .install-complete.json");

        let resolved =
            resolve_agy_binary_with_prober(None, Some(&t3_state), &data_dir, None, None, |_| {
                Ok(VersionProbeOutput {
                    success: true,
                    stdout: "1.5.22".to_owned(),
                    stderr: String::new(),
                })
            })
            .expect("resolve T3 managed");
        assert_eq!(resolved.source, AgyBinarySource::T3Managed);
        assert_eq!(
            resolved.canonical_path,
            dunce::canonicalize(&exe_path).unwrap()
        );

        // Byte size mismatch must fail validation.
        fs::write(&exe_path, b"tampered").expect("tamper bytes");
        let err =
            resolve_agy_binary_with_prober(None, Some(&t3_state), &data_dir, None, None, |_| {
                Ok(VersionProbeOutput {
                    success: true,
                    stdout: "1.5.22".to_owned(),
                    stderr: String::new(),
                })
            })
            .expect_err("tampered byte count must fail");
        assert!(matches!(err, RuntimeError::InvalidExecutable { .. }));
    }

    #[test]
    fn t3_managed_rejects_symlinked_versions_dir_and_bad_release_id() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let t3_state = tmp.path().join("t3-state");
        let managed_root = t3_state
            .join("tools")
            .join("antigravity-acp")
            .join(t3_platform_arch_dir());
        fs::create_dir_all(&managed_root).expect("mkdir managed_root");
        fs::write(
            managed_root.join("active.json"),
            serde_json::json!({ "releaseId": "not-64-hex" }).to_string(),
        )
        .expect("write bad active.json");

        let err =
            resolve_agy_binary_with_prober(None, Some(&t3_state), &data_dir, None, None, |_| {
                unreachable!("must fail before probing")
            })
            .expect_err("bad releaseId must fail");
        assert!(matches!(err, RuntimeError::InvalidExecutable { .. }));

        // Symlink/junction `versions` directory must be rejected.
        let real_versions = tmp.path().join("elsewhere");
        fs::create_dir_all(&real_versions).expect("mkdir elsewhere");
        fs::write(
            managed_root.join("active.json"),
            serde_json::json!({ "releaseId": "b".repeat(64) }).to_string(),
        )
        .expect("write valid releaseId");
        #[cfg(windows)]
        junction::create(&real_versions, managed_root.join("versions")).expect("junction");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_versions, managed_root.join("versions")).expect("symlink");

        let err_sym =
            resolve_agy_binary_with_prober(None, Some(&t3_state), &data_dir, None, None, |_| {
                unreachable!("must fail on symlinked versions dir")
            })
            .expect_err("symlinked versions dir must fail");
        assert!(matches!(err_sym, RuntimeError::InvalidExecutable { .. }));
    }

    #[cfg(windows)]
    fn create_slow_version_binary(dir: &Path, pid_file: &Path) -> PathBuf {
        let src_path = dir.join("slow_agy.rs");
        let exe_path = dir.join("slow-agy.exe");
        let escaped_pid_file = pid_file.to_string_lossy().escape_default().to_string();
        let src = format!(
            "fn main() {{\n\
                 let mut args = std::env::args().skip(1);\n\
                 if args.next().as_deref() == Some(\"--warmup\") {{ return; }}\n\
                 let _ = std::fs::write(\"{escaped_pid_file}\", std::process::id().to_string());\n\
                 std::thread::sleep(std::time::Duration::from_secs(10));\n\
             }}\n"
        );
        fs::write(&src_path, src).expect("write slow_agy.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));
        let status = Command::new(rustc)
            .arg("-o")
            .arg(&exe_path)
            .arg(&src_path)
            .status()
            .expect("invoke rustc for test binary");
        assert!(status.success(), "rustc failed building slow-agy.exe");
        let warmup = Command::new(&exe_path)
            .arg("--warmup")
            .status()
            .expect("warmup slow-agy.exe");
        assert!(warmup.success(), "slow-agy.exe warmup failed");
        exe_path
    }

    #[cfg(unix)]
    fn create_slow_version_binary(dir: &Path, pid_file: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let script_path = dir.join("slow-agy");
        let escaped = pid_file.to_string_lossy().replace('\'', "'\\''");
        let script = format!("#!/bin/sh\nprintf '%s\\n' \"$$\" > '{escaped}'\nexec sleep 10\n");
        fs::write(&script_path, script).expect("write slow-agy");
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).expect("chmod");
        script_path
    }

    #[test]
    fn version_probe_timeout_is_30s_and_kills_slow_child_returning_invalid_executable() {
        assert_eq!(VERSION_PROBE_TIMEOUT, Duration::from_secs(30));

        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let pid_file = tmp.path().join("slow-child.pid");
        let slow_bin = create_slow_version_binary(tmp.path(), &pid_file);

        let started = Instant::now();
        let err = probe_candidate_version_sync_with_timeout(
            &slow_bin,
            &data_dir,
            Duration::from_millis(100),
        )
        .expect_err("slow version probe must time out");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, RuntimeError::InvalidExecutable { .. }),
            "expected InvalidExecutable on timeout, got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "timed-out probe should kill child quickly instead of waiting 10s; elapsed={elapsed:?}"
        );

        let pid_raw = fs::read_to_string(&pid_file).expect("child should write pid before timeout");
        let pid: u32 = pid_raw.trim().parse().expect("valid pid");
        let deadline = Instant::now() + Duration::from_secs(2);
        while crate::process::test_is_pid_alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !crate::process::test_is_pid_alive(pid),
            "timed-out child process (pid {pid}) should be dead after kill+wait"
        );
    }

    #[test]
    fn explicit_bare_command_ignores_unrelated_cwd_entry_and_resolves_from_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let cwd_dir = tmp.path().join("cwd");
        let win_path_dir = tmp.path().join("win-path-bin");
        let unix_path_dir = tmp.path().join("unix-path-bin");

        // Unrelated CWD `./agy` directory that must NOT shadow PATH lookup for `"agy"`.
        fs::create_dir_all(cwd_dir.join("agy")).expect("mkdir cwd/agy");
        let win_path_agy = win_path_dir.join("agy.exe");
        let unix_path_agy = unix_path_dir.join("agy");
        make_executable_file(&win_path_agy, b"real agy.exe on PATH");
        make_executable_file(&unix_path_agy, b"real agy on PATH");

        let current_exe = std::env::current_exe().expect("current_exe");
        let guard_ctx = SelfRecursionContext::new(&data_dir, Some(&current_exe));
        let win_path_env = join_path_env(&[win_path_dir]).expect("join win PATH");
        let unix_path_env = join_path_env(&[unix_path_dir]).expect("join unix PATH");
        let host_path_env = if cfg!(windows) {
            &win_path_env
        } else {
            &unix_path_env
        };
        let host_expected_path = if cfg!(windows) {
            &win_path_agy
        } else {
            &unix_path_agy
        };
        let ok_probe = |_cand: &Path| {
            Ok(VersionProbeOutput {
                success: true,
                stdout: "1.5.22\n".to_owned(),
                stderr: String::new(),
            })
        };

        // Public entrypoint resolves `explicit = Some(Path::new("agy"))` via PATH.
        let resolved_public = resolve_agy_binary_with_prober(
            Some(Path::new("agy")),
            None,
            &data_dir,
            Some(host_path_env),
            Some(&current_exe),
            ok_probe,
        )
        .expect("public explicit bare command should resolve from PATH");
        assert_eq!(
            resolved_public.canonical_path,
            dunce::canonicalize(host_expected_path).unwrap()
        );
        assert_eq!(resolved_public.source, AgyBinarySource::Explicit);

        // Even with an unrelated `./agy` in CWD on Windows or Unix, PATH takes precedence.
        for (is_windows, path_env, expected_agy) in [
            (true, win_path_env.as_str(), &win_path_agy),
            (false, unix_path_env.as_str(), &unix_path_agy),
        ] {
            let resolved = resolve_explicit_binary_for_platform(
                Path::new("agy"),
                Some(path_env),
                Some(&cwd_dir),
                is_windows,
                &guard_ctx,
                &mut |cand| ok_probe(cand),
            )
            .expect("PATH must take precedence over unrelated CWD ./agy");
            assert_eq!(
                resolved.canonical_path,
                dunce::canonicalize(expected_agy).unwrap()
            );
        }

        // Replace unrelated dir `./agy` with a valid executable in CWD:
        // - With PATH present, PATH still wins.
        // - With PATH absent, Windows falls back to CWD `./agy`, whereas Unix returns BinaryNotFound.
        fs::remove_dir_all(cwd_dir.join("agy")).expect("rm cwd/agy dir");
        let cwd_agy = cwd_dir.join("agy");
        make_executable_file(&cwd_agy, b"cwd agy fallback");

        let path_wins = resolve_explicit_binary_for_platform(
            Path::new("agy"),
            Some(&win_path_env),
            Some(&cwd_dir),
            true,
            &guard_ctx,
            &mut |cand| ok_probe(cand),
        )
        .expect("PATH must still win over CWD file");
        assert_eq!(
            path_wins.canonical_path,
            dunce::canonicalize(&win_path_agy).unwrap()
        );

        let win_fallback = resolve_explicit_binary_for_platform(
            Path::new("agy"),
            None,
            Some(&cwd_dir),
            true,
            &guard_ctx,
            &mut |cand| ok_probe(cand),
        )
        .expect("Windows should fall back to CWD when PATH yields nothing");
        assert_eq!(
            win_fallback.canonical_path,
            dunce::canonicalize(&cwd_agy).unwrap()
        );

        let unix_no_cwd = resolve_explicit_binary_for_platform(
            Path::new("agy"),
            None,
            Some(&cwd_dir),
            false,
            &guard_ctx,
            &mut |cand| ok_probe(cand),
        )
        .expect_err("Unix must not fall back to CWD without separator");
        assert!(matches!(unix_no_cwd, RuntimeError::BinaryNotFound(_)));

        // Explicit relative path with separator (`./agy`) resolves CWD directly.
        let explicit_rel = resolve_explicit_binary_for_platform(
            Path::new("./agy"),
            Some(&unix_path_env),
            Some(&cwd_dir),
            false,
            &guard_ctx,
            &mut |cand| ok_probe(cand),
        )
        .expect("explicit ./agy with separator must resolve CWD entry");
        assert_eq!(
            explicit_rel.canonical_path,
            dunce::canonicalize(&cwd_agy).unwrap()
        );
    }

    #[test]
    fn validate_and_build_binary_probes_clean_symlink_path_while_guarding_canonical() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let data_bin = agy_proxy_core::bin_dir(&data_dir);
        let real_dir = tmp.path().join("real-install");
        let link_dir = tmp.path().join("symlink-bin");
        let exe_name = if cfg!(windows) { "agy.exe" } else { "agy" };

        let real_agy = real_dir.join(exe_name);
        make_executable_file(&real_agy, b"real agy binary");

        #[cfg(windows)]
        junction::create(&real_dir, &link_dir).expect("create junction");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create dir symlink");

        let candidate = link_dir.join(exe_name);
        let expected_clean =
            dunce::simplified(&agy_proxy_core::lexical_normalize(&candidate)).to_path_buf();
        let expected_canonical = dunce::canonicalize(&real_agy).expect("canonicalize real_agy");
        assert_ne!(expected_clean, expected_canonical);

        let current_exe = std::env::current_exe().expect("current_exe");
        let mut probed_paths = Vec::new();
        let resolved = resolve_agy_binary_with_prober(
            Some(&candidate),
            None,
            &data_dir,
            None,
            Some(&current_exe),
            |probed| {
                probed_paths.push(probed.to_path_buf());
                Ok(VersionProbeOutput {
                    success: true,
                    stdout: "1.5.22\n".to_owned(),
                    stderr: String::new(),
                })
            },
        )
        .expect("symlinked candidate should resolve cleanly");

        assert_eq!(probed_paths, vec![expected_clean.clone()]);
        assert_eq!(resolved.path, expected_clean);
        assert_eq!(resolved.canonical_path, expected_canonical);

        #[cfg(unix)]
        {
            let file_link_dir = tmp.path().join("file-link-bin");
            fs::create_dir_all(&file_link_dir).expect("mkdir file_link_dir");
            let file_symlink = file_link_dir.join("agy");
            std::os::unix::fs::symlink(&real_agy, &file_symlink).expect("file symlink");
            let mut file_probed = Vec::new();
            let resolved_file = resolve_agy_binary_with_prober(
                Some(&file_symlink),
                None,
                &data_dir,
                None,
                Some(&current_exe),
                |probed| {
                    file_probed.push(probed.to_path_buf());
                    Ok(VersionProbeOutput {
                        success: true,
                        stdout: "1.5.22\n".to_owned(),
                        stderr: String::new(),
                    })
                },
            )
            .expect("file symlink candidate should resolve cleanly");
            assert_eq!(file_probed, vec![file_symlink.clone()]);
            assert_eq!(resolved_file.path, file_symlink);
            assert_eq!(resolved_file.canonical_path, expected_canonical);
        }

        // Guard against `canonical` even when accessed through an external symlink/junction:
        // 1. Symlink/junction pointing into `<data_dir>/bin` must be rejected before probing.
        make_executable_file(&data_bin.join(exe_name), b"shim binary");
        let bin_alias = tmp.path().join("alias-to-data-bin");
        #[cfg(windows)]
        junction::create(&data_bin, &bin_alias).expect("junction to data_bin");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&data_bin, &bin_alias).expect("symlink to data_bin");
        let err_bin = resolve_agy_binary_with_prober(
            Some(&bin_alias.join(exe_name)),
            None,
            &data_dir,
            None,
            Some(&current_exe),
            |_| unreachable!("must guard canonical <data_dir>/bin before probing"),
        )
        .expect_err("link pointing into <data_dir>/bin must be rejected");
        assert!(matches!(err_bin, RuntimeError::SelfRecursionDetected(_)));

        // 2. Symlink/junction pointing to a copy of `current_exe` must be rejected via canonical SHA-256.
        let self_copy_dir = tmp.path().join("self-copy-dir");
        fs::create_dir_all(&self_copy_dir).expect("mkdir self-copy-dir");
        fs::copy(&current_exe, self_copy_dir.join(exe_name)).expect("copy current_exe");
        let self_alias = tmp.path().join("alias-to-self-copy");
        #[cfg(windows)]
        junction::create(&self_copy_dir, &self_alias).expect("junction to self_copy_dir");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&self_copy_dir, &self_alias).expect("symlink to self_copy_dir");
        let err_self = resolve_agy_binary_with_prober(
            Some(&self_alias.join(exe_name)),
            None,
            &data_dir,
            None,
            Some(&current_exe),
            |_| unreachable!("must guard canonical current_exe hash before probing"),
        )
        .expect_err("link pointing to current_exe copy must be rejected");
        assert!(matches!(err_self, RuntimeError::SelfRecursionDetected(_)));
    }

    #[test]
    fn discovery_prefers_compatible_path_over_t3_managed_and_falls_back_on_broken_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let t3_state = tmp.path().join("t3-state");
        let path_dir = tmp.path().join("path-bin");

        let release_id = "b".repeat(64);
        let managed_root = t3_state
            .join("tools")
            .join("antigravity-acp")
            .join(t3_platform_arch_dir());
        let release_dir = managed_root.join("versions").join(&release_id);
        let managed_name = if cfg!(windows) {
            "agy.exe"
        } else {
            "antigravity"
        };
        let managed_exe = release_dir.join(managed_name);
        let managed_payload = b"managed-1.5.22-binary";
        make_executable_file(&managed_exe, managed_payload);
        fs::write(
            managed_root.join("active.json"),
            serde_json::json!({ "releaseId": release_id }).to_string(),
        )
        .expect("active.json");
        fs::write(
            release_dir.join(".install-complete.json"),
            serde_json::json!({
                "releaseId": release_id,
                "version": "1.5.22",
                "executable": { "name": managed_name, "bytes": managed_payload.len() }
            })
            .to_string(),
        )
        .expect(".install-complete.json");

        let path_exe_name = if cfg!(windows) { "agy.exe" } else { "agy" };
        let path_exe = path_dir.join(path_exe_name);
        make_executable_file(&path_exe, b"path-agy-binary");
        let path_env = join_path_env(&[path_dir]).expect("path env");

        // 1. Compatible PATH binary (>= 1.5.1) takes precedence over T3Managed.
        let resolved_compat = resolve_agy_binary_with_prober(
            None,
            Some(&t3_state),
            &data_dir,
            Some(&path_env),
            None,
            |cand| {
                let ver = if dunce::canonicalize(cand).ok() == dunce::canonicalize(&path_exe).ok() {
                    "1.5.30\n"
                } else {
                    "1.5.22\n"
                };
                Ok(VersionProbeOutput {
                    success: true,
                    stdout: ver.to_owned(),
                    stderr: String::new(),
                })
            },
        )
        .expect("compatible PATH wins over T3Managed");
        assert_eq!(resolved_compat.source, AgyBinarySource::Path);
        assert_eq!(resolved_compat.version, Some(Version::new(1, 5, 30)));

        // 2. Broken PATH binary (1.5.0 < 1.5.1) falls back to T3Managed.
        let resolved_fallback = resolve_agy_binary_with_prober(
            None,
            Some(&t3_state),
            &data_dir,
            Some(&path_env),
            None,
            |cand| {
                let ver = if dunce::canonicalize(cand).ok() == dunce::canonicalize(&path_exe).ok() {
                    "1.5.0\n"
                } else {
                    "1.5.22\n"
                };
                Ok(VersionProbeOutput {
                    success: true,
                    stdout: ver.to_owned(),
                    stderr: String::new(),
                })
            },
        )
        .expect("T3Managed wins when PATH binary is broken (< 1.5.1)");
        assert_eq!(resolved_fallback.source, AgyBinarySource::T3Managed);
        assert_eq!(resolved_fallback.version, Some(Version::new(1, 5, 22)));
    }
}
