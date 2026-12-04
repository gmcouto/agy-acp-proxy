//! Isolated per-account `GEMINI_HOME` provisioning, link inspection, safe unlinking,
//! non-secret T3 Drop-In sentinel sync, and MCP server mtime mirroring.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, AccountHomeInspection, AccountId, AccountLinkEntry, LinkHealthStatus,
    OAUTH_TOKEN_FILENAME, PRIVATE_ANTIGRAVITY_SUBDIRS, PROXY_SETTINGS_JSON, SENTINEL_TOKEN_CONTENT,
    SETTINGS_FILENAME, SHARED_ANTIGRAVITY_SUBDIRS, normalize_path_best_effort,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::discovery::paths_equal_platform;
use crate::error::{RetryPolicy, RuntimeError, is_retryable_fs_error};
use crate::temp_dir::{is_reparse_or_symlink, remove_dir_all_blocking};

/// Default timeout matching `t3code`'s `waitForAntigravityProfileMcpServers`.
pub const DEFAULT_MCP_READY_TIMEOUT: Duration = Duration::from_secs(5);
const MCP_POLL_INTERVAL: Duration = Duration::from_millis(100);
const RULE_COPIES_MANIFEST_FILENAME: &str = ".t3-rule-copies.json";

const USER_SKILL_REL_DIRS: [&str; 2] = ["config/skills", "antigravity-cli/skills"];
const USER_CONFIG_REL_FILES: [&str; 4] = [
    "AGENTS.md",
    "GEMINI.md",
    "config/skills.json",
    "config/mcp_config.json",
];

/// Outcome of synchronizing the non-secret T3 Drop-In sentinel file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentinelSyncOutcome {
    /// Wrote `"proxy-pool-managed\n"` (`0o600` on Unix) because authenticated accounts >= 1.
    Created,
    /// Sentinel was already present with exact `"proxy-pool-managed\n"` content.
    AlreadyPresent,
    /// Removed the sentinel because authenticated accounts dropped to 0.
    Removed,
    /// Sentinel was already absent when authenticated accounts == 0.
    AlreadyAbsent,
    /// Preserved a pre-existing user OAuth token or symlink untouched.
    PreservedUserToken,
}

/// Summary returned by [`wait_for_account_mcp_ready_and_mirror`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSyncReport {
    /// Total enabled servers listed in `<account_home>/config/mcp_config.json`.
    pub checked_servers: usize,
    /// Servers whose `<account_home>/antigravity-acp/mcp/<name>` mtime reached `spawned_at`.
    pub ready_servers: usize,
    /// Servers mirrored into `<t3_profile_dir>/antigravity-acp/mcp/<name>`.
    pub mirrored_servers: usize,
    /// `true` if `timeout` elapsed before every enabled server reported ready.
    pub timed_out: bool,
}

/// Resolves the user's real `~/.gemini` directory matching Python `os.path.expanduser` /
/// `AntigravitySkills.ts` (`USERPROFILE` then `HOMEDRIVE+HOMEPATH` on Windows, `HOME` elsewhere).
pub fn default_user_gemini_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(profile).join(".gemini"));
        }
        if let (Some(drive), Some(path)) = (
            std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
            std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
        ) {
            let mut combined = drive;
            combined.push(path);
            return Some(PathBuf::from(combined).join(".gemini"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(home).join(".gemini"));
        }
    }
    etcetera::home_dir().map(|h| h.join(".gemini")).ok()
}

/// Creates `shared_root` and `{conversations, brain, annotations, implicit}` (`0o700` on Unix)
/// and verifies none of the canonical shared directories are symlinks or NTFS junctions.
pub fn ensure_canonical_shared_root(shared_root: &Path) -> Result<(), RuntimeError> {
    if is_reparse_or_symlink(shared_root) {
        return Err(RuntimeError::HomeProvision {
            path: shared_root.to_path_buf(),
            message: "canonical_shared_root must not be a symlink or NTFS junction".to_owned(),
        });
    }
    ensure_dir_0700(shared_root)?;
    for subdir in SHARED_ANTIGRAVITY_SUBDIRS {
        let dir = shared_root.join(subdir);
        if is_reparse_or_symlink(&dir) {
            return Err(RuntimeError::HomeProvision {
                path: dir,
                message: "canonical shared subdirectory must be a real directory, not a link"
                    .to_owned(),
            });
        }
        ensure_dir_0700(&dir)?;
    }
    Ok(())
}

/// Provisions an isolated per-account `GEMINI_HOME` directory:
/// - Ensures `0o700` directories on Unix (`antigravity-acp`, private `cache`/`log`/`crashes`/`mcp`,
///   and `usage-home`).
/// - Writes `antigravity-acp/settings.json` (`{"auth":{"type":"oauth-personal"}}\n`, `0o600`).
/// - Links `{conversations, brain, annotations, implicit}` to `canonical_shared_root` via NTFS
///   junctions (Windows) or POSIX symlinks (Unix).
/// - Links user `~/.gemini` skill directories (`config/skills`, `antigravity-cli/skills`) and
///   config files (`AGENTS.md`, `GEMINI.md`, `config/skills.json`, `config/mcp_config.json`) via
///   symlinks on Unix or `.t3-rule-copies.json` manifest-tracked copies on Windows.
///
/// Never writes `mcp_config.json` or `hooks.json` into any T3 profile `config/` directory.
pub fn provision_account_home(
    account_home: &Path,
    canonical_shared_root: &Path,
    user_gemini_dir: Option<&Path>,
) -> Result<(), RuntimeError> {
    let norm_home =
        normalize_path_best_effort(account_home).unwrap_or_else(|_| account_home.to_path_buf());
    let norm_shared = normalize_path_best_effort(canonical_shared_root)
        .unwrap_or_else(|_| canonical_shared_root.to_path_buf());
    if paths_equal_platform(&norm_home, &norm_shared)
        || paths_equal_platform(&norm_home.join(ANTIGRAVITY_APP_DATA_DIR), &norm_shared)
    {
        return Err(RuntimeError::HomeProvision {
            path: account_home.to_path_buf(),
            message: "account_home must be strictly separate from canonical_shared_root".to_owned(),
        });
    }

    ensure_canonical_shared_root(canonical_shared_root)?;
    ensure_dir_0700(account_home)?;

    let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
    ensure_dir_0700(&acp_dir)?;
    for private_sub in PRIVATE_ANTIGRAVITY_SUBDIRS {
        ensure_dir_0700(&acp_dir.join(private_sub))?;
    }
    ensure_dir_0700(&account_home.join("usage-home"))?;

    let settings_path = acp_dir.join(SETTINGS_FILENAME);
    write_file_atomic_0600(&settings_path, PROXY_SETTINGS_JSON.as_bytes())?;

    for shared_sub in SHARED_ANTIGRAVITY_SUBDIRS {
        let link = acp_dir.join(shared_sub);
        let target = canonical_shared_root.join(shared_sub);
        ensure_dir_link(&link, &target, false)?;
    }

    if let Some(gemini_dir) = user_gemini_dir {
        for rel in USER_SKILL_REL_DIRS {
            let link = join_rel_segments(account_home, rel);
            let target = join_rel_segments(gemini_dir, rel);
            if let Err(err) = sync_optional_user_dir_link(&link, &target) {
                tracing::warn!(
                    link = %link.display(),
                    target = %target.display(),
                    error = %err,
                    "Antigravity user skill directory could not be linked"
                );
            }
        }

        #[cfg(unix)]
        {
            for rel in USER_CONFIG_REL_FILES {
                let link = join_rel_segments(account_home, rel);
                let target = join_rel_segments(gemini_dir, rel);
                if let Err(err) = sync_optional_user_file_link(&link, &target) {
                    tracing::warn!(
                        link = %link.display(),
                        target = %target.display(),
                        error = %err,
                        "Antigravity user config file could not be linked"
                    );
                }
            }
        }

        #[cfg(windows)]
        {
            sync_windows_rule_copies(account_home, gemini_dir)?;
        }
    }

    Ok(())
}

/// Synchronizes user config files (`AGENTS.md`, `GEMINI.md`, `config/skills.json`,
/// `config/mcp_config.json`) from `user_gemini_dir` into `account_home` using the
/// `.t3-rule-copies.json` hash/content manifest (`antigravityAuthSupport.ts` parity).
///
/// Overwrites absent or 0-byte placeholders and unchanged previously copied files, while
/// preserving any non-empty per-account user edits (removing their key from the manifest).
pub fn sync_windows_rule_copies(
    account_home: &Path,
    user_gemini_dir: &Path,
) -> Result<(), RuntimeError> {
    let manifest_path = account_home.join(RULE_COPIES_MANIFEST_FILENAME);
    let mut copies: BTreeMap<String, String> = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    for rel in USER_CONFIG_REL_FILES {
        let dest = join_rel_segments(account_home, rel);
        let src = join_rel_segments(user_gemini_dir, rel);

        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if is_reparse_or_symlink(&dest) {
                continue;
            }
            if meta.file_type().is_dir() {
                // Clear empty placeholder dir if present.
                if fs::remove_dir(&dest).is_err() {
                    copies.remove(rel);
                    continue;
                }
            }
        }

        let current = fs::read_to_string(&dest).ok();
        if let Some(cur) = &current
            && !cur.is_empty()
            && copies.get(rel).map(String::as_str) != Some(cur.as_str())
        {
            // Account owns a non-empty edit; remove tracking key and leave untouched.
            copies.remove(rel);
            continue;
        }

        match fs::read_to_string(&src) {
            Ok(source_content) => {
                if let Some(parent) = dest.parent() {
                    ensure_dir_0700(parent)?;
                }
                write_file_atomic_0600(&dest, source_content.as_bytes())?;
                copies.insert(rel.to_owned(), source_content);
            }
            Err(_) => {
                if current.is_some() {
                    let _ = fs::remove_file(&dest);
                }
                copies.remove(rel);
            }
        }
    }

    let manifest_json = serde_json::to_string(&copies)?;
    write_file_atomic_0600(&manifest_path, manifest_json.as_bytes())?;
    Ok(())
}

/// Inspects non-secret presence flags and shared/user-config link health for `account_home`.
///
/// Strictly reports metadata and paths — NEVER reads or returns token contents.
pub fn inspect_account_home(
    account_id: &AccountId,
    account_home: &Path,
    canonical_shared_root: &Path,
    user_gemini_dir: Option<&Path>,
) -> Result<AccountHomeInspection, RuntimeError> {
    let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
    let settings_present = acp_dir.join(SETTINGS_FILENAME).is_file();
    let token_path = acp_dir.join(OAUTH_TOKEN_FILENAME);
    let token_present = fs::symlink_metadata(&token_path)
        .map(|meta| {
            !is_reparse_or_symlink(&token_path) && meta.file_type().is_file() && meta.len() > 0
        })
        .unwrap_or(false);
    let acp_token_present = fs::symlink_metadata(acp_dir.join("acp_token.json")).is_ok();
    let usage_cli_dir = account_home
        .join("usage-home")
        .join(".gemini")
        .join("antigravity-cli");
    let usage_home_token_present = fs::symlink_metadata(usage_cli_dir.join(OAUTH_TOKEN_FILENAME))
        .is_ok()
        || dir_has_prefixed_entry(&usage_cli_dir, agy_proxy_core::USAGE_TEMP_PREFIX)
        || dir_has_prefixed_entry(&acp_dir, agy_proxy_core::USAGE_SYNC_TEMP_PREFIX);

    let mut links = Vec::new();
    for shared_sub in SHARED_ANTIGRAVITY_SUBDIRS {
        let rel = format!("{ANTIGRAVITY_APP_DATA_DIR}/{shared_sub}");
        let link = acp_dir.join(shared_sub);
        let target = canonical_shared_root.join(shared_sub);
        links.push(inspect_single_link(&rel, &link, &target));
    }

    if let Some(gemini_dir) = user_gemini_dir {
        for rel in USER_SKILL_REL_DIRS {
            let link = join_rel_segments(account_home, rel);
            let target = join_rel_segments(gemini_dir, rel);
            if target.exists() || fs::symlink_metadata(&link).is_ok() {
                links.push(inspect_single_link(rel, &link, &target));
            }
        }

        #[cfg(unix)]
        {
            for rel in USER_CONFIG_REL_FILES {
                let link = join_rel_segments(account_home, rel);
                let target = join_rel_segments(gemini_dir, rel);
                if target.exists() || fs::symlink_metadata(&link).is_ok() {
                    links.push(inspect_single_link(rel, &link, &target));
                }
            }
        }
    }

    let clean_home =
        normalize_path_best_effort(account_home).unwrap_or_else(|_| account_home.to_path_buf());
    Ok(AccountHomeInspection {
        account_id: account_id.clone(),
        gemini_home: clean_home,
        settings_present,
        token_present,
        acp_token_present,
        usage_home_token_present,
        links,
    })
}

fn dir_has_prefixed_entry(dir: &Path, prefix: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().starts_with(prefix))
}

/// Safely deletes an isolated account home WITHOUT touching targets of any shared junctions or
/// user `~/.gemini` symlinks.
///
/// Unlinks all known link paths AND walks subdirectories checking both
/// `symlink_metadata().file_type().is_symlink()` and Windows NTFS junction attributes
/// (`junction::exists` + `FILE_ATTRIBUTE_REPARSE_POINT`) before calling `remove_dir_all`.
pub fn safe_delete_account_home(account_home: &Path) -> Result<(), RuntimeError> {
    safe_delete_account_home_with_policy(account_home, RetryPolicy::platform_default())
}

/// Variant of [`safe_delete_account_home`] accepting a custom [`RetryPolicy`] for fast unit tests.
pub fn safe_delete_account_home_with_policy(
    account_home: &Path,
    policy: RetryPolicy,
) -> Result<(), RuntimeError> {
    let Ok(root_meta) = fs::symlink_metadata(account_home) else {
        return Ok(());
    };

    if is_reparse_or_symlink(account_home) {
        return unlink_reparse_path_with_retry(account_home, &root_meta, policy).map_err(
            |source| RuntimeError::SafeDelete {
                path: account_home.to_path_buf(),
                source,
            },
        );
    }

    if !root_meta.file_type().is_dir() {
        return remove_file_with_retry(account_home, policy).map_err(|source| {
            RuntimeError::SafeDelete {
                path: account_home.to_path_buf(),
                source,
            }
        });
    }

    // 1. Explicitly unlink all known shared & user-config link paths first.
    let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
    for shared_sub in SHARED_ANTIGRAVITY_SUBDIRS {
        unlink_if_link(&acp_dir.join(shared_sub), policy)?;
    }
    for rel in USER_SKILL_REL_DIRS
        .iter()
        .chain(USER_CONFIG_REL_FILES.iter())
    {
        unlink_if_link(&join_rel_segments(account_home, rel), policy)?;
    }

    // 2. Walk every remaining directory under `account_home` without descending into any
    // symlink or Windows NTFS junction, unlinking every link encountered.
    walk_and_unlink_all_links(account_home, policy)?;

    // 3. Only after every junction and symlink is removed, delete `account_home`.
    remove_dir_all_blocking(account_home, policy).map_err(|source| RuntimeError::SafeDelete {
        path: account_home.to_path_buf(),
        source,
    })
}

fn unlink_if_link(path: &Path, policy: RetryPolicy) -> Result<(), RuntimeError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if is_reparse_or_symlink(path) {
        unlink_reparse_path_with_retry(path, &meta, policy).map_err(|source| {
            RuntimeError::SafeDelete {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn walk_and_unlink_all_links(dir: &Path, policy: RetryPolicy) -> Result<(), RuntimeError> {
    let entries = fs::read_dir(dir).map_err(|source| RuntimeError::SafeDelete {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| RuntimeError::SafeDelete {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| RuntimeError::SafeDelete {
            path: path.clone(),
            source,
        })?;
        if is_reparse_or_symlink(&path) {
            unlink_reparse_path_with_retry(&path, &meta, policy).map_err(|source| {
                RuntimeError::SafeDelete {
                    path: path.clone(),
                    source,
                }
            })?;
        } else if meta.file_type().is_dir() {
            walk_and_unlink_all_links(&path, policy)?;
        }
    }
    Ok(())
}

/// Synchronizes the non-secret T3 Drop-In sentinel file (`proxy-pool-managed\n`, `0o600` on Unix)
/// at `<t3_profile_dir>/antigravity-acp/antigravity-oauth-token`.
///
/// Strictly writes or removes the marker ONLY when the file is absent or already matches
/// `"proxy-pool-managed\n"`, guaranteeing a real user OAuth token is never overwritten or deleted.
pub fn sync_t3_sentinel(
    t3_profile_dir: &Path,
    has_authenticated_accounts: bool,
) -> Result<SentinelSyncOutcome, RuntimeError> {
    let acp_dir = t3_profile_dir.join(ANTIGRAVITY_APP_DATA_DIR);
    let token_path = acp_dir.join(OAUTH_TOKEN_FILENAME);

    if let Ok(meta) = fs::symlink_metadata(&token_path) {
        if is_reparse_or_symlink(&token_path) || !meta.file_type().is_file() {
            return Ok(SentinelSyncOutcome::PreservedUserToken);
        }
        let existing = fs::read_to_string(&token_path).unwrap_or_default();
        if existing != SENTINEL_TOKEN_CONTENT {
            return Ok(SentinelSyncOutcome::PreservedUserToken);
        }
        if has_authenticated_accounts {
            ensure_file_0600(&token_path)?;
            return Ok(SentinelSyncOutcome::AlreadyPresent);
        }
        fs::remove_file(&token_path)?;
        return Ok(SentinelSyncOutcome::Removed);
    }

    if !has_authenticated_accounts {
        return Ok(SentinelSyncOutcome::AlreadyAbsent);
    }

    ensure_dir_0700(&acp_dir)?;
    write_file_atomic_0600(&token_path, SENTINEL_TOKEN_CONTENT.as_bytes())?;
    Ok(SentinelSyncOutcome::Created)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpConfigFile {
    #[serde(default)]
    mcp_servers: BTreeMap<String, McpServerEntry>,
}

#[derive(Debug, Deserialize)]
struct McpServerEntry {
    #[serde(default)]
    disabled: Option<bool>,
}

/// Waits for all enabled MCP servers configured in `<account_home>/config/mcp_config.json` to
/// update `<account_home>/antigravity-acp/mcp/<name>` at or after `spawned_at` (100ms poll, up to
/// `timeout`), and in Drop-In mode mirrors updated directory mtimes into
/// `<t3_profile_dir>/antigravity-acp/mcp/<name>` ONLY after upstream updates each server.
pub async fn wait_for_account_mcp_ready_and_mirror(
    account_home: &Path,
    mirror_to_t3_profile: Option<&Path>,
    spawned_at: SystemTime,
    timeout: Duration,
) -> Result<McpSyncReport, RuntimeError> {
    let mcp_config_path = account_home.join("config").join("mcp_config.json");
    let raw = match fs::read_to_string(&mcp_config_path) {
        Ok(text) if !text.trim().is_empty() => text,
        _ => {
            return Ok(McpSyncReport {
                checked_servers: 0,
                ready_servers: 0,
                mirrored_servers: 0,
                timed_out: false,
            });
        }
    };

    let parsed: McpConfigFile = match serde_json::from_str(&raw) {
        Ok(cfg) => cfg,
        Err(_) => {
            return Ok(McpSyncReport {
                checked_servers: 0,
                ready_servers: 0,
                mirrored_servers: 0,
                timed_out: false,
            });
        }
    };

    let enabled_servers: Vec<String> = parsed
        .mcp_servers
        .into_iter()
        .filter(|(_, entry)| entry.disabled != Some(true))
        .map(|(name, _)| name)
        .collect();

    if enabled_servers.is_empty() {
        return Ok(McpSyncReport {
            checked_servers: 0,
            ready_servers: 0,
            mirrored_servers: 0,
            timed_out: false,
        });
    }

    let deadline = Instant::now() + timeout;
    let mut ready_set = HashSet::new();
    let mut mirrored_set = HashSet::new();

    loop {
        for name in &enabled_servers {
            if ready_set.contains(name) {
                continue;
            }
            let server_dir = account_home
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join("mcp")
                .join(name);
            let is_ready = fs::metadata(&server_dir)
                .and_then(|meta| meta.modified())
                .map(|mtime| mtime >= spawned_at)
                .unwrap_or(false);
            if is_ready {
                ready_set.insert(name.clone());
                if let Some(t3_profile) = mirror_to_t3_profile
                    && !mirrored_set.contains(name)
                {
                    let mirror_dir = t3_profile
                        .join(ANTIGRAVITY_APP_DATA_DIR)
                        .join("mcp")
                        .join(name);
                    touch_directory_mtime(&mirror_dir)?;
                    mirrored_set.insert(name.clone());
                }
            }
        }

        if ready_set.len() == enabled_servers.len() {
            return Ok(McpSyncReport {
                checked_servers: enabled_servers.len(),
                ready_servers: ready_set.len(),
                mirrored_servers: mirrored_set.len(),
                timed_out: false,
            });
        }

        let now = Instant::now();
        if now >= deadline {
            return Ok(McpSyncReport {
                checked_servers: enabled_servers.len(),
                ready_servers: ready_set.len(),
                mirrored_servers: mirrored_set.len(),
                timed_out: true,
            });
        }

        let sleep_dur = (deadline - now).min(MCP_POLL_INTERVAL);
        tokio::time::sleep(sleep_dur).await;
    }
}

fn touch_directory_mtime(dir: &Path) -> Result<(), RuntimeError> {
    ensure_dir_0700(dir)?;
    let marker = dir.join(format!(".agy-proxy-mtime-{}", Uuid::new_v4().simple()));
    {
        let mut f = File::create(&marker)?;
        let _ = f.flush();
    }
    let _ = fs::remove_file(&marker);
    Ok(())
}

fn join_rel_segments(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |acc, seg| acc.join(seg))
}

fn ensure_dir_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn ensure_file_0600(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub(crate) fn write_file_atomic_0600(path: &Path, contents: &[u8]) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target file has no parent directory",
        ));
    };
    ensure_dir_0700(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmpfile");
    let temp_path = parent.join(format!(".{file_name}.tmp-{}", Uuid::new_v4().simple()));
    {
        let mut file = File::create(&temp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    ensure_file_0600(&temp_path)?;
    match fs::rename(&temp_path, path) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            Err(err)
        }
    }
}

fn inspect_single_link(rel: &str, link: &Path, expected_target: &Path) -> AccountLinkEntry {
    let expected_norm = normalize_path_best_effort(expected_target)
        .unwrap_or_else(|_| expected_target.to_path_buf());
    let Ok(meta) = fs::symlink_metadata(link) else {
        return AccountLinkEntry {
            relative_path: rel.to_owned(),
            expected_target: expected_norm,
            actual_target: None,
            status: LinkHealthStatus::Missing,
        };
    };

    if !is_reparse_or_symlink(link) {
        return AccountLinkEntry {
            relative_path: rel.to_owned(),
            expected_target: expected_norm,
            actual_target: None,
            status: LinkHealthStatus::NotALink,
        };
    }

    let raw_actual = read_link_or_junction_target(link, &meta);
    let Some(raw_target) = raw_actual else {
        return AccountLinkEntry {
            relative_path: rel.to_owned(),
            expected_target: expected_norm,
            actual_target: None,
            status: LinkHealthStatus::Broken,
        };
    };

    let resolved_actual = if raw_target.is_absolute() {
        raw_target
    } else {
        link.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(raw_target)
    };

    if fs::symlink_metadata(&resolved_actual).is_err() {
        return AccountLinkEntry {
            relative_path: rel.to_owned(),
            expected_target: expected_norm,
            actual_target: Some(
                normalize_path_best_effort(&resolved_actual).unwrap_or(resolved_actual),
            ),
            status: LinkHealthStatus::Broken,
        };
    }

    let actual_norm =
        normalize_path_best_effort(&resolved_actual).unwrap_or_else(|_| resolved_actual.clone());

    let same_target = match (
        dunce::canonicalize(&actual_norm),
        dunce::canonicalize(&expected_norm),
    ) {
        (Ok(a), Ok(b)) => paths_equal_platform(&a, &b),
        _ => paths_equal_platform(&actual_norm, &expected_norm),
    };

    AccountLinkEntry {
        relative_path: rel.to_owned(),
        expected_target: expected_norm,
        actual_target: Some(actual_norm),
        status: if same_target {
            LinkHealthStatus::Healthy
        } else {
            LinkHealthStatus::WrongTarget
        },
    }
}

fn read_link_or_junction_target(link: &Path, _meta: &fs::Metadata) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if junction::exists(link).unwrap_or(false)
            && let Ok(target) = junction::get_target(link)
        {
            return Some(target);
        }
    }
    fs::read_link(link).ok()
}

fn sync_optional_user_dir_link(link: &Path, target: &Path) -> Result<(), RuntimeError> {
    if !target.exists() {
        if is_reparse_or_symlink(link)
            && let Ok(meta) = fs::symlink_metadata(link)
        {
            unlink_reparse_path_with_retry(link, &meta, RetryPolicy::platform_default()).map_err(
                |source| RuntimeError::LinkError {
                    link: link.to_path_buf(),
                    target: target.to_path_buf(),
                    source,
                },
            )?;
        }
        return Ok(());
    }
    ensure_dir_link(link, target, true)
}

#[cfg(unix)]
fn sync_optional_user_file_link(link: &Path, target: &Path) -> Result<(), RuntimeError> {
    if !target.exists() {
        if is_reparse_or_symlink(link)
            && let Ok(meta) = fs::symlink_metadata(link)
        {
            unlink_reparse_path_with_retry(link, &meta, RetryPolicy::platform_default()).map_err(
                |source| RuntimeError::LinkError {
                    link: link.to_path_buf(),
                    target: target.to_path_buf(),
                    source,
                },
            )?;
        }
        return Ok(());
    }

    if let Ok(meta) = fs::symlink_metadata(link) {
        if is_reparse_or_symlink(link) {
            let entry = inspect_single_link("", link, target);
            if entry.status == LinkHealthStatus::Healthy {
                return Ok(());
            }
            unlink_reparse_path_with_retry(link, &meta, RetryPolicy::platform_default()).map_err(
                |source| RuntimeError::LinkError {
                    link: link.to_path_buf(),
                    target: target.to_path_buf(),
                    source,
                },
            )?;
        } else if meta.file_type().is_file() && meta.len() == 0 {
            fs::remove_file(link).map_err(|source| RuntimeError::LinkError {
                link: link.to_path_buf(),
                target: target.to_path_buf(),
                source,
            })?;
        } else if meta.file_type().is_dir() {
            fs::remove_dir(link).map_err(|source| RuntimeError::LinkError {
                link: link.to_path_buf(),
                target: target.to_path_buf(),
                source,
            })?;
        } else {
            return Err(RuntimeError::HomeProvision {
                path: link.to_path_buf(),
                message: "non-empty file exists at config link path".to_owned(),
            });
        }
    }

    if let Some(parent) = link.parent() {
        ensure_dir_0700(parent)?;
    }
    let clean_target = dunce::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    std::os::unix::fs::symlink(&clean_target, link).map_err(|source| RuntimeError::LinkError {
        link: link.to_path_buf(),
        target: clean_target,
        source,
    })
}

fn ensure_dir_link(
    link: &Path,
    target: &Path,
    allow_zero_byte_placeholder_cleanup: bool,
) -> Result<(), RuntimeError> {
    if let Ok(meta) = fs::symlink_metadata(link) {
        if is_reparse_or_symlink(link) {
            let inspected = inspect_single_link("", link, target);
            if inspected.status == LinkHealthStatus::Healthy {
                return Ok(());
            }
            unlink_reparse_path_with_retry(link, &meta, RetryPolicy::platform_default()).map_err(
                |source| RuntimeError::LinkError {
                    link: link.to_path_buf(),
                    target: target.to_path_buf(),
                    source,
                },
            )?;
        } else if meta.file_type().is_dir() {
            // Clear empty placeholder dir eagerly created by `agy`, while refusing to delete
            // any non-empty user directory.
            fs::remove_dir(link).map_err(|err| RuntimeError::HomeProvision {
                path: link.to_path_buf(),
                message: format!(
                    "expected link or empty directory, but existing directory could not be replaced: {err}"
                ),
            })?;
        } else if allow_zero_byte_placeholder_cleanup
            && meta.file_type().is_file()
            && meta.len() == 0
        {
            fs::remove_file(link).map_err(|source| RuntimeError::LinkError {
                link: link.to_path_buf(),
                target: target.to_path_buf(),
                source,
            })?;
        } else {
            return Err(RuntimeError::HomeProvision {
                path: link.to_path_buf(),
                message: "unexpected regular file at directory link location".to_owned(),
            });
        }
    }

    if let Some(parent) = link.parent() {
        ensure_dir_0700(parent)?;
    }

    let clean_target = dunce::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    create_dir_link(&clean_target, link).map_err(|source| RuntimeError::LinkError {
        link: link.to_path_buf(),
        target: clean_target,
        source,
    })
}

fn create_dir_link(target: &Path, link: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        junction::create(target, link)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

fn unlink_reparse_path_with_retry(
    path: &Path,
    meta: &fs::Metadata,
    policy: RetryPolicy,
) -> io::Result<()> {
    let max_attempts = policy.max_attempts.max(1);
    for attempt in 0..max_attempts {
        match unlink_reparse_path_once(path, meta) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) if attempt + 1 < max_attempts && is_retryable_fs_error(&err) => {
                if !policy.delay.is_zero() {
                    std::thread::sleep(policy.delay);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn unlink_reparse_path_once(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        if junction::exists(path).unwrap_or(false) {
            junction::delete(path)?;
            return fs::remove_dir(path);
        }
        if meta.file_type().is_symlink() {
            // Directory symlinks on Windows require remove_dir; file symlinks require remove_file.
            return match fs::remove_dir(path) {
                Ok(()) => Ok(()),
                Err(_) => fs::remove_file(path),
            };
        }
        // Dangling reparse point (`FILE_ATTRIBUTE_REPARSE_POINT` with `junction::exists == false`):
        // strip junction reparse tag if applicable, then remove empty mount dir or file.
        let _ = junction::delete(path);
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(_) => fs::remove_file(path),
        }
    }
    #[cfg(unix)]
    {
        let _ = meta;
        fs::remove_file(path)
    }
}

fn remove_file_with_retry(path: &Path, policy: RetryPolicy) -> io::Result<()> {
    let max_attempts = policy.max_attempts.max(1);
    for attempt in 0..max_attempts {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) if attempt + 1 < max_attempts && is_retryable_fs_error(&err) => {
                if !policy.delay.is_zero() {
                    std::thread::sleep(policy.delay);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_inspect_and_safe_delete_preserves_canonical_shared_and_user_gemini_files() {
        let root = tempfile::tempdir().expect("tempdir");
        let shared = root.path().join("shared");
        let user_gemini = root.path().join("user-home").join(".gemini");
        let acct_a = root.path().join("accounts").join("acct-aaa");
        let acct_b = root.path().join("accounts").join("acct-bbb");

        // Pre-populate canonical shared files + user ~/.gemini skills & rules.
        ensure_canonical_shared_root(&shared).expect("shared root");
        let shared_db = shared.join("conversations").join("session-1.db");
        let shared_brain_file = shared
            .join("brain")
            .join("child-1")
            .join("transcript.jsonl");
        fs::create_dir_all(shared_brain_file.parent().unwrap()).expect("mkdir brain");
        fs::write(&shared_db, b"sqlite-data").expect("write db");
        fs::write(&shared_brain_file, b"brain-log").expect("write brain");

        fs::create_dir_all(user_gemini.join("config").join("skills").join("my-skill"))
            .expect("mkdir skills");
        fs::write(
            user_gemini
                .join("config")
                .join("skills")
                .join("my-skill")
                .join("SKILL.md"),
            "---\nname: my-skill\n---\n",
        )
        .expect("write skill");
        fs::write(user_gemini.join("AGENTS.md"), "# User Agents\n").expect("write agents");

        // Provision Account A and Account B.
        provision_account_home(&acct_a, &shared, Some(&user_gemini)).expect("provision A");
        provision_account_home(&acct_b, &shared, Some(&user_gemini)).expect("provision B");

        // Verify Account A can read/write shared store through link.
        let via_a = acct_a
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join("conversations")
            .join("session-1.db");
        assert_eq!(fs::read(&via_a).expect("read via A"), b"sqlite-data");
        fs::write(
            acct_a
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join("conversations")
                .join("from-a.db"),
            b"new-turn",
        )
        .expect("write via A");

        // Inspect health.
        let inspection = inspect_account_home(
            &AccountId::from("acct-aaa"),
            &acct_a,
            &shared,
            Some(&user_gemini),
        )
        .expect("inspect");
        assert!(inspection.settings_present);
        assert!(!inspection.token_present);
        for link in &inspection.links {
            assert_eq!(
                link.status,
                LinkHealthStatus::Healthy,
                "expected healthy link for {}",
                link.relative_path
            );
        }

        // Delete Account A safely.
        safe_delete_account_home_with_policy(&acct_a, RetryPolicy::fast_for_tests())
            .expect("safe delete A");
        assert!(!acct_a.exists());

        // Canonical shared files and user ~/.gemini MUST survive completely intact.
        assert_eq!(fs::read(&shared_db).expect("shared db"), b"sqlite-data");
        assert_eq!(
            fs::read(shared.join("conversations").join("from-a.db")).expect("from-a"),
            b"new-turn"
        );
        assert_eq!(fs::read(&shared_brain_file).expect("brain"), b"brain-log");
        assert!(
            user_gemini
                .join("config")
                .join("skills")
                .join("my-skill")
                .join("SKILL.md")
                .is_file()
        );
        assert!(
            acct_b
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join("conversations")
                .join("from-a.db")
                .is_file()
        );
    }

    #[test]
    fn safe_delete_handles_dangling_links_and_extra_nested_links_without_touching_targets() {
        let root = tempfile::tempdir().expect("tempdir");
        let acct = root.path().join("acct");
        let external_target = root.path().join("external-precious");
        let dangling_target = root.path().join("vanished");
        fs::create_dir_all(&external_target).expect("mkdir ext");
        fs::write(external_target.join("keep.txt"), b"precious").expect("write keep");
        fs::create_dir_all(&dangling_target).expect("mkdir dangling");

        fs::create_dir_all(acct.join("nested")).expect("mkdir nested");
        create_dir_link(&external_target, &acct.join("nested").join("ext-link")).expect("ext link");
        create_dir_link(&dangling_target, &acct.join("nested").join("dead-link"))
            .expect("dead link");
        fs::remove_dir_all(&dangling_target).expect("make dangling");

        safe_delete_account_home_with_policy(&acct, RetryPolicy::fast_for_tests())
            .expect("safe delete");
        assert!(!acct.exists());
        assert_eq!(
            fs::read(external_target.join("keep.txt")).expect("keep survived"),
            b"precious"
        );
    }

    #[test]
    fn windows_rule_copies_manifest_overwrites_zero_byte_placeholders_and_preserves_user_edits() {
        let root = tempfile::tempdir().expect("tempdir");
        let account_home = root.path().join("acct");
        let user_gemini = root.path().join("user").join(".gemini");
        fs::create_dir_all(user_gemini.join("config")).expect("mkdir user config");
        fs::create_dir_all(account_home.join("config")).expect("mkdir acct config");

        fs::write(user_gemini.join("AGENTS.md"), "# Original Rules\n").expect("write AGENTS");
        fs::write(
            user_gemini.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"srv1":{}}}"#,
        )
        .expect("write mcp");
        fs::write(user_gemini.join("GEMINI.md"), "# Gemini\n").expect("write GEMINI");

        // agy created a 0-byte mcp_config.json placeholder; it MUST be overwritten.
        fs::write(account_home.join("config").join("mcp_config.json"), b"").expect("0-byte mcp");
        // Account already has a custom non-empty GEMINI.md; it MUST be preserved.
        fs::write(account_home.join("GEMINI.md"), "# Custom Account Gemini\n")
            .expect("custom GEMINI");

        sync_windows_rule_copies(&account_home, &user_gemini).expect("sync 1");

        assert_eq!(
            fs::read_to_string(account_home.join("AGENTS.md")).unwrap(),
            "# Original Rules\n"
        );
        assert_eq!(
            fs::read_to_string(account_home.join("config").join("mcp_config.json")).unwrap(),
            r#"{"mcpServers":{"srv1":{}}}"#
        );
        assert_eq!(
            fs::read_to_string(account_home.join("GEMINI.md")).unwrap(),
            "# Custom Account Gemini\n"
        );

        // Update source AGENTS.md -> since account hadn't edited it, it refreshes!
        // Edit mcp_config.json locally -> subsequent sync preserves local edit!
        fs::write(user_gemini.join("AGENTS.md"), "# Updated Rules\n").expect("update AGENTS");
        fs::write(
            account_home.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"localOverride":{}}}"#,
        )
        .expect("edit mcp locally");
        fs::write(
            user_gemini.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"globalNew":{}}}"#,
        )
        .expect("update global mcp");

        sync_windows_rule_copies(&account_home, &user_gemini).expect("sync 2");

        assert_eq!(
            fs::read_to_string(account_home.join("AGENTS.md")).unwrap(),
            "# Updated Rules\n"
        );
        assert_eq!(
            fs::read_to_string(account_home.join("config").join("mcp_config.json")).unwrap(),
            r#"{"mcpServers":{"localOverride":{}}}"#
        );

        // Removing untouched AGENTS.md from ~/.gemini removes it from account_home, while edited
        // GEMINI.md stays preserved even if removed globally.
        fs::remove_file(user_gemini.join("AGENTS.md")).expect("rm AGENTS");
        fs::remove_file(user_gemini.join("GEMINI.md")).expect("rm GEMINI");
        sync_windows_rule_copies(&account_home, &user_gemini).expect("sync 3");
        assert!(!account_home.join("AGENTS.md").exists());
        assert_eq!(
            fs::read_to_string(account_home.join("GEMINI.md")).unwrap(),
            "# Custom Account Gemini\n"
        );
    }

    #[test]
    fn sync_t3_sentinel_never_overwrites_or_deletes_real_user_token() {
        let root = tempfile::tempdir().expect("tempdir");
        let t3_profile = root.path().join("t3-profile");
        let token_path = t3_profile
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join(OAUTH_TOKEN_FILENAME);

        // 1. Absent -> created on >= 1 auth -> removed on 0 auth.
        assert_eq!(
            sync_t3_sentinel(&t3_profile, false).unwrap(),
            SentinelSyncOutcome::AlreadyAbsent
        );
        assert_eq!(
            sync_t3_sentinel(&t3_profile, true).unwrap(),
            SentinelSyncOutcome::Created
        );
        assert_eq!(
            fs::read_to_string(&token_path).unwrap(),
            SENTINEL_TOKEN_CONTENT
        );
        assert_eq!(
            sync_t3_sentinel(&t3_profile, true).unwrap(),
            SentinelSyncOutcome::AlreadyPresent
        );
        assert_eq!(
            sync_t3_sentinel(&t3_profile, false).unwrap(),
            SentinelSyncOutcome::Removed
        );
        assert!(!token_path.exists());

        // 2. Real user token present -> NEVER overwritten and NEVER deleted.
        fs::create_dir_all(token_path.parent().unwrap()).expect("mkdir");
        let real_user_bytes = b"opaque-real-user-oauth-token-payload";
        fs::write(&token_path, real_user_bytes).expect("write real token");

        assert_eq!(
            sync_t3_sentinel(&t3_profile, true).unwrap(),
            SentinelSyncOutcome::PreservedUserToken
        );
        assert_eq!(fs::read(&token_path).unwrap(), real_user_bytes);

        assert_eq!(
            sync_t3_sentinel(&t3_profile, false).unwrap(),
            SentinelSyncOutcome::PreservedUserToken
        );
        assert_eq!(fs::read(&token_path).unwrap(), real_user_bytes);
    }

    #[tokio::test]
    async fn mcp_ready_wait_mirrors_mtime_only_after_upstream_updates() {
        let root = tempfile::tempdir().expect("tempdir");
        let acct_home = root.path().join("acct");
        let t3_profile = root.path().join("t3-profile");
        fs::create_dir_all(acct_home.join("config")).expect("mkdir cfg");
        fs::write(
            acct_home.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"t3-code":{},"disabled-srv":{"disabled":true}}}"#,
        )
        .expect("write mcp_config");

        let spawned_at = SystemTime::now();
        let acct_clone = acct_home.clone();
        let updater = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mcp_dir = acct_clone
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join("mcp")
                .join("t3-code");
            fs::create_dir_all(&mcp_dir).expect("mkdir mcp");
            fs::write(mcp_dir.join("tools.json"), b"{}").expect("write mcp marker");
        });

        // Confirm mirror does NOT exist yet before upstream updates it.
        let mirror_dir = t3_profile
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join("mcp")
            .join("t3-code");
        assert!(!mirror_dir.exists());

        let report = wait_for_account_mcp_ready_and_mirror(
            &acct_home,
            Some(&t3_profile),
            spawned_at,
            Duration::from_secs(2),
        )
        .await
        .expect("wait mcp");
        updater.await.unwrap();

        assert_eq!(report.checked_servers, 1);
        assert_eq!(report.ready_servers, 1);
        assert_eq!(report.mirrored_servers, 1);
        assert!(!report.timed_out);
        assert!(mirror_dir.is_dir());
        let mirror_mtime = fs::metadata(&mirror_dir).unwrap().modified().unwrap();
        assert!(mirror_mtime >= spawned_at);
    }

    #[test]
    fn provision_replaces_empty_placeholder_refuses_non_empty_and_inspect_detects_wrong_target() {
        let root = tempfile::tempdir().expect("tempdir");
        let shared = root.path().join("shared");
        let other_shared = root.path().join("other-shared");
        let acct = root.path().join("acct");

        ensure_canonical_shared_root(&shared).expect("shared");
        ensure_canonical_shared_root(&other_shared).expect("other");

        // Pre-create empty placeholder directory for `conversations` — must be replaced cleanly.
        let conv_path = acct.join(ANTIGRAVITY_APP_DATA_DIR).join("conversations");
        fs::create_dir_all(&conv_path).expect("empty placeholder");
        provision_account_home(&acct, &shared, None).expect("provision replaces empty dir");
        assert!(is_reparse_or_symlink(&conv_path));

        // Re-point `brain` to `other_shared` and verify inspect_account_home flags WrongTarget.
        let brain_path = acct.join(ANTIGRAVITY_APP_DATA_DIR).join("brain");
        unlink_if_link(&brain_path, RetryPolicy::fast_for_tests()).expect("unlink brain");
        create_dir_link(&other_shared.join("brain"), &brain_path).expect("relink wrong target");

        let inspection = inspect_account_home(&AccountId::from("acct-1"), &acct, &shared, None)
            .expect("inspect");
        let brain_entry = inspection
            .links
            .iter()
            .find(|l| l.relative_path.ends_with("brain"))
            .expect("brain link entry");
        assert_eq!(brain_entry.status, LinkHealthStatus::WrongTarget);

        // Non-empty plain directory must NOT be silently deleted.
        let acct2 = root.path().join("acct2");
        let conv2 = acct2.join(ANTIGRAVITY_APP_DATA_DIR).join("conversations");
        fs::create_dir_all(&conv2).expect("mkdir conv2");
        fs::write(conv2.join("keep.db"), b"important").expect("write keep.db");
        let err = provision_account_home(&acct2, &shared, None)
            .expect_err("non-empty dir must not be deleted");
        assert!(matches!(err, RuntimeError::HomeProvision { .. }));
        assert_eq!(fs::read(conv2.join("keep.db")).unwrap(), b"important");

        // account_home == canonical_shared_root must be rejected.
        let err_same =
            provision_account_home(&shared, &shared, None).expect_err("same root rejected");
        assert!(matches!(err_same, RuntimeError::HomeProvision { .. }));
    }

    #[test]
    fn ensure_canonical_shared_root_rejects_symlink_or_junction_without_touching_target() {
        let root = tempfile::tempdir().expect("tempdir");
        let target = root.path().join("target-dir");
        fs::create_dir_all(&target).expect("mkdir target");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
                .expect("set target mode 0755");
        }

        let linked_shared = root.path().join("linked-shared");
        create_dir_link(&target, &linked_shared).expect("create link");

        let err = ensure_canonical_shared_root(&linked_shared)
            .expect_err("symlinked/junctioned shared_root must be rejected");
        assert!(matches!(err, RuntimeError::HomeProvision { .. }));

        for sub in SHARED_ANTIGRAVITY_SUBDIRS {
            assert!(
                !target.join(sub).exists(),
                "must not create subdir {sub} inside symlink/junction target"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&target)
                .expect("target meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o755,
                "symlink target permissions must never be modified to 0o700"
            );
        }

        // Also verify a symlinked subdirectory under a real shared_root is rejected without touching target.
        let real_shared = root.path().join("real-shared");
        fs::create_dir_all(&real_shared).expect("mkdir real_shared");
        create_dir_link(&target, &real_shared.join("conversations")).expect("link conversations");
        let err_sub = ensure_canonical_shared_root(&real_shared)
            .expect_err("symlinked shared subdirectory must be rejected");
        assert!(matches!(err_sub, RuntimeError::HomeProvision { .. }));
    }

    #[test]
    fn inspect_account_home_rejects_empty_zero_byte_oauth_token() {
        let root = tempfile::tempdir().expect("tempdir");
        let shared = root.path().join("shared");
        ensure_canonical_shared_root(&shared).expect("shared root");
        let acct_home = root.path().join("acct-empty-tok");
        provision_account_home(&acct_home, &shared, None).expect("provision");

        let token_path = acct_home
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join(OAUTH_TOKEN_FILENAME);
        fs::write(&token_path, "").expect("write 0-byte token");

        let insp_empty = inspect_account_home(
            &AccountId::from("acct-empty-tok"),
            &acct_home,
            &shared,
            None,
        )
        .expect("inspect empty");
        assert!(
            !insp_empty.token_present,
            "0-byte OAuth token must report token_present == false"
        );

        fs::write(&token_path, "opaque-token-bytes\n").expect("write non-empty token");
        let insp_non_empty = inspect_account_home(
            &AccountId::from("acct-empty-tok"),
            &acct_home,
            &shared,
            None,
        )
        .expect("inspect non-empty");
        assert!(
            insp_non_empty.token_present,
            "non-empty regular OAuth token must report token_present == true"
        );
    }
}
