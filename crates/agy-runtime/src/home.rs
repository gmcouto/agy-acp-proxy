//! Isolated per-account `GEMINI_HOME` provisioning, link inspection, safe unlinking,
//! non-secret T3 Drop-In sentinel sync, and MCP server mtime mirroring.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime};

use agy_proxy_core::{
    AGY_UNIFIED_LOGIN_ENV, ANTIGRAVITY_APP_DATA_DIR, AccountHomeInspection, AccountId,
    AccountLinkEntry, LinkHealthStatus, OAUTH_TOKEN_FILENAME,
    OAUTH_UNIFIED_SESSION_MARKER_FILENAME, OAUTH_UNIFIED_TOKEN_FILENAME,
    PRIVATE_ANTIGRAVITY_SUBDIRS, PROXY_SETTINGS_JSON, SENTINEL_TOKEN_CONTENT, SETTINGS_FILENAME,
    SHARED_ANTIGRAVITY_SUBDIRS, normalize_path_best_effort,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::discovery::paths_equal_platform;
use crate::error::{RetryPolicy, RuntimeError, is_retryable_fs_error};
use crate::temp_dir::{is_reparse_or_symlink, remove_dir_all_blocking};

/// Default timeout matching `t3code`'s `waitForAntigravityProfileMcpServers` (10 seconds).
pub const DEFAULT_MCP_READY_TIMEOUT: Duration = Duration::from_secs(10);
const MCP_EARLY_POLL_DELAYS_MS: [u64; 6] = [25, 50, 75, 100, 125, 125];
const MCP_STEADY_POLL_DELAY: Duration = Duration::from_millis(250);
const MCP_HTTP_POLL_TIMEOUT: Duration = Duration::from_millis(500);
const MCP_HTTP_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const DISK_FULL_LOG_TAIL_BYTES: u64 = 256 * 1024;
const DISK_FULL_ABORT_WINDOW_BYTES: usize = 8 * 1024;
const RULE_COPIES_MANIFEST_FILENAME: &str = ".t3-rule-copies.json";
const LEGACY_SKILLS_JSON_REL: &str = "config/skills.json";

const USER_ALWAYS_LINK_REL_DIRS: [&str; 2] = ["config/rules", "config/plugins"];
const USER_SKILL_REL_DIRS: [&str; 2] = ["config/skills", "antigravity-cli/skills"];
const USER_CONFIG_REL_FILES: [&str; 4] = [
    "AGENTS.md",
    "GEMINI.md",
    "config/mcp_config.json",
    "config/config.json",
];
const ANTIGRAVITY_PLUGIN_MANIFEST_PATHS: [&[&str]; 3] = [
    &[".antigravity-plugin", "plugin.json"],
    &[".gemini-plugin", "plugin.json"],
    &["plugin.json"],
];

static LANGUAGE_SERVER_HTTP_PORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^I.* server\.go:\d+\] Language server listening on random port at (\d+) for HTTP\r?$",
    )
    .ok()
});

static DISK_FULL_LOG_LINE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[EW]\d{4} .*\.go:\d+\] .*: (?:no space left on device|database or disk is full)\r?$",
    )
    .ok()
});

/// Outcome of generating `<account_home>/config/skills.json` referencing `~/.gemini` skills
/// (`t3code/antigravityAuthSupport.ts`'s `syncAntigravityUserSkillsConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkillsConfigSyncOutcome {
    /// Managed `config/skills.json` was synchronized (or removed when no global skills exist).
    Synced,
    /// Profile owns a custom `config/skills.json` or symlinked `config/`; preserve untouched.
    ProfileOwned,
    /// Synchronization failed; caller should fall back to linking skill directories.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SkillsConfigPathEntry {
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GeneratedProfileSkillsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inherits: Option<Vec<SkillsConfigPathEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entries: Option<Vec<SkillsConfigPathEntry>>,
}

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
        let skills_sync = sync_user_skills_config(account_home, gemini_dir);

        if skills_sync == SkillsConfigSyncOutcome::Synced {
            // Retire previously created skill directory links that point to ~/.gemini so `agy`
            // loads skills via short/canonical paths in `config/skills.json` without hitting its
            // path-length budget or cross-boundary link read restrictions.
            for rel in USER_SKILL_REL_DIRS {
                let link = join_rel_segments(account_home, rel);
                let target = join_rel_segments(gemini_dir, rel);
                if let Err(err) = retire_managed_user_link(&link, &target) {
                    tracing::warn!(
                        link = %link.display(),
                        target = %target.display(),
                        error = %err,
                        "Antigravity legacy user skill link could not be retired"
                    );
                }
            }
        } else {
            for rel in USER_SKILL_REL_DIRS {
                let link = join_rel_segments(account_home, rel);
                let target = join_rel_segments(gemini_dir, rel);
                if let Err(err) = sync_optional_user_dir_link(account_home, &link, &target) {
                    tracing::warn!(
                        link = %link.display(),
                        target = %target.display(),
                        error = %err,
                        "Antigravity user skill directory could not be linked"
                    );
                }
            }
        }

        for rel in USER_ALWAYS_LINK_REL_DIRS {
            let link = join_rel_segments(account_home, rel);
            let target = join_rel_segments(gemini_dir, rel);
            if let Err(err) = sync_optional_user_dir_link(account_home, &link, &target) {
                tracing::warn!(
                    link = %link.display(),
                    target = %target.display(),
                    error = %err,
                    "Antigravity user config directory could not be linked"
                );
            }
        }

        #[cfg(unix)]
        {
            for rel in USER_CONFIG_REL_FILES {
                let link = join_rel_segments(account_home, rel);
                let target = join_rel_segments(gemini_dir, rel);
                if let Err(err) = sync_optional_user_file_link(account_home, &link, &target) {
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
            sync_windows_rule_copies_inner(
                account_home,
                gemini_dir,
                skills_sync != SkillsConfigSyncOutcome::Failed,
            )?;
        }
    }

    Ok(())
}

fn clean_path_string(path: &Path) -> String {
    let norm = normalize_path_best_effort(path).unwrap_or_else(|_| path.to_path_buf());
    dunce::simplified(&norm).to_string_lossy().into_owned()
}

fn has_symlink_parent(root: &Path, path: &Path) -> bool {
    let mut cur = path.parent();
    while let Some(parent) = cur {
        if paths_equal_platform(parent, root) {
            break;
        }
        if is_reparse_or_symlink(parent) {
            return true;
        }
        cur = parent.parent();
    }
    false
}

fn link_points_to_target(link: &Path, expected_target: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(link) else {
        return false;
    };
    if !is_reparse_or_symlink(link) {
        return false;
    }
    let Some(raw_target) = read_link_or_junction_target(link, &meta) else {
        return false;
    };
    let resolved_actual = if raw_target.is_absolute() {
        raw_target
    } else {
        link.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(raw_target)
    };
    let actual_norm = normalize_path_best_effort(&resolved_actual).unwrap_or(resolved_actual);
    let expected_norm = normalize_path_best_effort(expected_target)
        .unwrap_or_else(|_| expected_target.to_path_buf());
    match (
        dunce::canonicalize(&actual_norm),
        dunce::canonicalize(&expected_norm),
    ) {
        (Ok(a), Ok(b)) => paths_equal_platform(&a, &b),
        _ => paths_equal_platform(&actual_norm, &expected_norm),
    }
}

fn retire_managed_user_link(link: &Path, expected_target: &Path) -> Result<(), RuntimeError> {
    if !link_points_to_target(link, expected_target) {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(link) {
        unlink_reparse_path_with_retry(link, &meta, RetryPolicy::platform_default()).map_err(
            |source| RuntimeError::LinkError {
                link: link.to_path_buf(),
                target: expected_target.to_path_buf(),
                source,
            },
        )?;
    }
    Ok(())
}

/// Synchronizes `<account_home>/config/skills.json` to reference `~/.gemini/config/skills.json`
/// (`inherits`) and `~/.gemini/{config,antigravity-cli}/skills` (`entries`) directly, matching
/// `t3code/antigravityAuthSupport.ts`'s `syncAntigravityUserSkillsConfig`.
fn sync_user_skills_config(account_home: &Path, user_gemini_dir: &Path) -> SkillsConfigSyncOutcome {
    let profile_skills_json = join_rel_segments(account_home, LEGACY_SKILLS_JSON_REL);
    if has_symlink_parent(account_home, &profile_skills_json) {
        return SkillsConfigSyncOutcome::ProfileOwned;
    }

    let user_skill_dirs: Vec<String> = USER_SKILL_REL_DIRS
        .iter()
        .map(|rel| clean_path_string(&join_rel_segments(user_gemini_dir, rel)))
        .collect();
    let user_skills_json_path = join_rel_segments(user_gemini_dir, LEGACY_SKILLS_JSON_REL);
    let user_skills_json_str = clean_path_string(&user_skills_json_path);

    let entries: Vec<SkillsConfigPathEntry> = USER_SKILL_REL_DIRS
        .iter()
        .zip(user_skill_dirs.iter())
        .filter(|(rel, _)| {
            fs::metadata(join_rel_segments(user_gemini_dir, rel)).is_ok_and(|m| m.is_dir())
        })
        .map(|(_, path)| SkillsConfigPathEntry { path: path.clone() })
        .collect();
    let inherits: Vec<SkillsConfigPathEntry> =
        if fs::metadata(&user_skills_json_path).is_ok_and(|m| m.is_file()) {
            vec![SkillsConfigPathEntry {
                path: user_skills_json_str.clone(),
            }]
        } else {
            Vec::new()
        };

    let desired = if entries.is_empty() && inherits.is_empty() {
        None
    } else {
        let payload = GeneratedProfileSkillsConfig {
            inherits: (!inherits.is_empty()).then_some(inherits),
            entries: (!entries.is_empty()).then_some(entries),
        };
        match serde_json::to_string(&payload) {
            Ok(encoded) => Some(format!("{encoded}\n")),
            Err(_) => return SkillsConfigSyncOutcome::Failed,
        }
    };

    let is_legacy_link = if is_reparse_or_symlink(&profile_skills_json) {
        if !link_points_to_target(&profile_skills_json, &user_skills_json_path) {
            return SkillsConfigSyncOutcome::ProfileOwned;
        }
        true
    } else {
        false
    };

    let current = if is_legacy_link {
        None
    } else {
        match fs::read_to_string(&profile_skills_json) {
            Ok(text) => Some(text),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return SkillsConfigSyncOutcome::Failed,
        }
    };

    if let Some(cur) = &current
        && !cur.is_empty()
        && desired.as_deref() != Some(cur.as_str())
    {
        let legacy_copy = fs::read_to_string(account_home.join(RULE_COPIES_MANIFEST_FILENAME))
            .ok()
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
            .and_then(|mut map| map.remove(LEGACY_SKILLS_JSON_REL));

        let is_generated = serde_json::from_str::<GeneratedProfileSkillsConfig>(cur)
            .ok()
            .is_some_and(|parsed| {
                let reencoded = serde_json::to_string(&parsed)
                    .ok()
                    .map(|s| format!("{s}\n"));
                let exact_match = reencoded.as_deref() == Some(cur.as_str());
                let has_inherits = parsed
                    .inherits
                    .as_ref()
                    .is_some_and(|list| list.len() == 1 && list[0].path == user_skills_json_str);
                let has_entries = parsed.entries.as_ref().is_some_and(|list| {
                    let paths: Vec<&str> = list.iter().map(|e| e.path.as_str()).collect();
                    let expected_in_order: Vec<&str> = user_skill_dirs
                        .iter()
                        .map(String::as_str)
                        .filter(|dir| paths.contains(dir))
                        .collect();
                    !paths.is_empty() && paths == expected_in_order
                });
                exact_match
                    && (parsed.inherits.is_none() || has_inherits)
                    && (parsed.entries.is_none() || has_entries)
                    && (has_inherits || has_entries)
            });

        if !is_generated && legacy_copy.as_deref() != Some(cur.as_str()) {
            return SkillsConfigSyncOutcome::ProfileOwned;
        }
    }

    match desired {
        None => {
            if (is_legacy_link || current.is_some())
                && let Err(err) = fs::remove_file(&profile_skills_json)
                && err.kind() != io::ErrorKind::NotFound
            {
                return SkillsConfigSyncOutcome::Failed;
            }
        }
        Some(desired_content) => {
            if is_legacy_link {
                // Remove the legacy symlink first before writing atomically so we never write
                // through the symlink into `~/.gemini/config/skills.json`.
                if let Ok(meta) = fs::symlink_metadata(&profile_skills_json)
                    && unlink_reparse_path_with_retry(
                        &profile_skills_json,
                        &meta,
                        RetryPolicy::platform_default(),
                    )
                    .is_err()
                {
                    return SkillsConfigSyncOutcome::Failed;
                }
                if write_file_atomic_0600(&profile_skills_json, desired_content.as_bytes()).is_err()
                {
                    return SkillsConfigSyncOutcome::Failed;
                }
            } else if current.as_deref() != Some(desired_content.as_str())
                && write_file_atomic_0600(&profile_skills_json, desired_content.as_bytes()).is_err()
            {
                return SkillsConfigSyncOutcome::Failed;
            }
        }
    }

    SkillsConfigSyncOutcome::Synced
}

/// Synchronizes user config files (`AGENTS.md`, `GEMINI.md`, `config/mcp_config.json`,
/// `config/config.json`) from `user_gemini_dir` into `account_home` using the
/// `.t3-rule-copies.json` hash/content manifest (`antigravityAuthSupport.ts` parity).
///
/// Overwrites absent or 0-byte placeholders and unchanged previously copied files, while
/// preserving any non-empty per-account user edits or custom symlinks.
pub fn sync_windows_rule_copies(
    account_home: &Path,
    user_gemini_dir: &Path,
) -> Result<(), RuntimeError> {
    sync_windows_rule_copies_inner(account_home, user_gemini_dir, true)
}

fn sync_windows_rule_copies_inner(
    account_home: &Path,
    user_gemini_dir: &Path,
    clear_legacy_skills_copy: bool,
) -> Result<(), RuntimeError> {
    let manifest_path = account_home.join(RULE_COPIES_MANIFEST_FILENAME);
    let mut copies: BTreeMap<String, String> = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    if clear_legacy_skills_copy {
        copies.remove(LEGACY_SKILLS_JSON_REL);
    }

    for rel in USER_CONFIG_REL_FILES {
        let dest = join_rel_segments(account_home, rel);
        let src = join_rel_segments(user_gemini_dir, rel);

        if has_symlink_parent(account_home, &dest) {
            copies.remove(rel);
            continue;
        }

        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if is_reparse_or_symlink(&dest) {
                copies.remove(rel);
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
    let allow_unified = std::env::var(AGY_UNIFIED_LOGIN_ENV)
        .ok()
        .map(|val| {
            matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "" | "1" | "true" | "on"
            )
        })
        .unwrap_or(true);
    let unified_marker_present =
        fs::symlink_metadata(acp_dir.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME)).is_ok();
    let active_token_path = if allow_unified && unified_marker_present {
        acp_dir.join(OAUTH_UNIFIED_TOKEN_FILENAME)
    } else {
        acp_dir.join(OAUTH_TOKEN_FILENAME)
    };
    let token_present = fs::symlink_metadata(&active_token_path)
        .map(|meta| {
            !is_reparse_or_symlink(&active_token_path)
                && meta.file_type().is_file()
                && meta.len() > 0
        })
        .unwrap_or(false);
    let acp_token_present = fs::symlink_metadata(acp_dir.join("acp_token.json")).is_ok();
    let usage_cli_dir = account_home
        .join("usage-home")
        .join(".gemini")
        .join("antigravity-cli");
    let usage_home_token_present = fs::symlink_metadata(usage_cli_dir.join(OAUTH_TOKEN_FILENAME))
        .is_ok()
        || fs::symlink_metadata(usage_cli_dir.join(OAUTH_UNIFIED_TOKEN_FILENAME)).is_ok()
        || fs::symlink_metadata(usage_cli_dir.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME)).is_ok()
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
        for rel in USER_ALWAYS_LINK_REL_DIRS {
            let link = join_rel_segments(account_home, rel);
            let target = join_rel_segments(gemini_dir, rel);
            if !has_symlink_parent(account_home, &link)
                && (target.exists() || fs::symlink_metadata(&link).is_ok())
            {
                links.push(inspect_single_link(rel, &link, &target));
            }
        }
        // Skill directories are only linked as a fallback when `config/skills.json` is not
        // managing them; inspect any existing link without falsely flagging retired links.
        for rel in USER_SKILL_REL_DIRS {
            let link = join_rel_segments(account_home, rel);
            let target = join_rel_segments(gemini_dir, rel);
            if !has_symlink_parent(account_home, &link) && fs::symlink_metadata(&link).is_ok() {
                links.push(inspect_single_link(rel, &link, &target));
            }
        }

        #[cfg(unix)]
        {
            for rel in USER_CONFIG_REL_FILES {
                let link = join_rel_segments(account_home, rel);
                let target = join_rel_segments(gemini_dir, rel);
                if !has_symlink_parent(account_home, &link)
                    && (target.exists() || fs::symlink_metadata(&link).is_ok())
                {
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
    for rel in USER_ALWAYS_LINK_REL_DIRS
        .iter()
        .chain(USER_SKILL_REL_DIRS.iter())
        .chain(USER_CONFIG_REL_FILES.iter())
        .chain(std::iter::once(&LEGACY_SKILLS_JSON_REL))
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

#[derive(Debug, Deserialize)]
struct PluginPreferencesFile {
    #[serde(default)]
    plugins: BTreeMap<String, PluginPreferenceEntry>,
}

#[derive(Debug, Deserialize)]
struct PluginPreferenceEntry {
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PluginManifestFile {
    #[serde(default)]
    disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct AntigravityMcpStatesResponse {
    #[serde(default)]
    states: Vec<AntigravityMcpServerState>,
}

#[derive(Debug, Deserialize)]
struct AntigravityMcpServerState {
    spec: AntigravityMcpServerSpec,
    status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntigravityMcpServerSpec {
    server_name: String,
}

fn read_enabled_mcp_names_from_file(config_file: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(config_file) else {
        return Vec::new();
    };
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    if trimmed.trim().is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<McpConfigFile>(trimmed) else {
        return Vec::new();
    };
    parsed
        .mcp_servers
        .into_iter()
        .filter(|(_, entry)| entry.disabled != Some(true))
        .map(|(name, _)| name)
        .collect()
}

fn is_antigravity_plugin_loaded(plugin_dir: &Path, enabled_pref: Option<bool>) -> bool {
    if enabled_pref == Some(false) {
        return false;
    }
    for segments in ANTIGRAVITY_PLUGIN_MANIFEST_PATHS {
        let mut path = plugin_dir.to_path_buf();
        for seg in segments {
            path.push(seg);
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let Ok(manifest) = serde_json::from_str::<PluginManifestFile>(stripped) else {
            return false;
        };
        return manifest.disabled != Some(true) || enabled_pref == Some(true);
    }
    false
}

/// Enumerates enabled profile MCP server names for `account_home`, matching `t3code`'s
/// `readAntigravityProfileMcpNames`:
/// - Enabled servers in `<account_home>/config/mcp_config.json`
/// - Enabled servers in loaded plugins under `<account_home>/config/plugins/<plugin>/mcp_config.json`
///   (reported by `agy`'s `GetMcpServerStates` as `<plugin>_<server>`).
pub fn read_antigravity_profile_mcp_names(account_home: &Path) -> Vec<String> {
    let config_dir = account_home.join("config");
    let mut names = read_enabled_mcp_names_from_file(&config_dir.join("mcp_config.json"));

    let plugins_dir = config_dir.join("plugins");
    let Ok(entries) = fs::read_dir(&plugins_dir) else {
        return names;
    };

    let mut plugin_names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
                entry.file_name().to_str().map(str::to_owned)
            } else {
                None
            }
        })
        .collect();
    if plugin_names.is_empty() {
        return names;
    }
    plugin_names.sort();

    let plugin_prefs = fs::read_to_string(config_dir.join("config.json"))
        .ok()
        .and_then(|raw| {
            let stripped = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            serde_json::from_str::<PluginPreferencesFile>(stripped).ok()
        })
        .map(|p| p.plugins)
        .unwrap_or_default();

    for plugin in plugin_names {
        let plugin_dir = plugins_dir.join(&plugin);
        let enabled_pref = plugin_prefs.get(&plugin).and_then(|p| p.enabled);
        if !is_antigravity_plugin_loaded(&plugin_dir, enabled_pref) {
            continue;
        }
        for srv in read_enabled_mcp_names_from_file(&plugin_dir.join("mcp_config.json")) {
            names.push(format!("{plugin}_{srv}"));
        }
    }
    names
}

/// Parses the last HTTP language server port advertised in an `agy` log file.
pub fn parse_language_server_http_port_from_log(log_file: &Path) -> Option<u16> {
    let raw = fs::read_to_string(log_file).ok()?;
    let regex = LANGUAGE_SERVER_HTTP_PORT_RE.as_ref()?;
    let mut last_port = None;
    for caps in regex.captures_iter(&raw) {
        if let Some(m) = caps.get(1)
            && let Ok(port) = m.as_str().parse::<u16>()
            && port >= 1
        {
            last_port = Some(port);
        }
    }
    last_port
}

fn is_terminal_mcp_server_status(status: &str) -> bool {
    matches!(
        status,
        "MCP_SERVER_STATUS_READY"
            | "MCP_SERVER_STATUS_ERROR"
            | "MCP_SERVER_STATUS_DISABLED_BY_ADMIN"
    )
}

/// Queries `POST http://127.0.0.1:<port>/exa.language_server_pb.LanguageServerService/GetMcpServerStates`
/// over raw loopback HTTP/1.1 (`Connect-Protocol-Version: 1`, `{}`) and returns the set of
/// `serverName`s that have reached a terminal status.
async fn query_terminal_mcp_servers_http(port: u16) -> Option<HashSet<String>> {
    let fut = async move {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        let req = format!(
            "POST /exa.language_server_pb.LanguageServerService/GetMcpServerStates HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Connect-Protocol-Version: 1\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            let remaining = MCP_HTTP_MAX_RESPONSE_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n.min(remaining)]);
        }

        let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
        let status_line = header_str.lines().next()?;
        let status_code = status_line.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        if !(200..300).contains(&status_code) {
            return None;
        }

        let is_chunked = header_str.lines().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("transfer-encoding:") && lower.contains("chunked")
        });
        let raw_body = &buf[header_end + 4..];
        let body_bytes = if is_chunked {
            decode_chunked_body(raw_body)?
        } else {
            raw_body.to_vec()
        };

        let parsed: AntigravityMcpStatesResponse = serde_json::from_slice(&body_bytes).ok()?;
        let mut complete = HashSet::new();
        for state in parsed.states {
            if is_terminal_mcp_server_status(&state.status) {
                complete.insert(state.spec.server_name);
            }
        }
        Some(complete)
    };

    tokio::time::timeout(MCP_HTTP_POLL_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
}

fn decode_chunked_body(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..crlf]).ok()?;
        let hex_size = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(hex_size, 16).ok()?;
        input = &input[crlf + 2..];
        if size == 0 {
            return Some(out);
        }
        if input.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

/// Waits for all enabled MCP servers configured in `<account_home>/config/mcp_config.json` (and
/// loaded plugins under `config/plugins/`) to report ready, and in Drop-In mode mirrors updated
/// directory mtimes into `<t3_profile_dir>/antigravity-acp/mcp/<name>`.
pub async fn wait_for_account_mcp_ready_and_mirror(
    account_home: &Path,
    mirror_to_t3_profile: Option<&Path>,
    spawned_at: SystemTime,
    timeout: Duration,
) -> Result<McpSyncReport, RuntimeError> {
    wait_for_account_mcp_ready_with_log(
        account_home,
        mirror_to_t3_profile,
        None,
        spawned_at,
        timeout,
    )
    .await
}

/// Extended variant of [`wait_for_account_mcp_ready_and_mirror`] that also inspects `log_file` for
/// the active `agy` child's HTTP port and polls `GetMcpServerStates` (`t3code/AntigravityAcpSupport.ts`),
/// falling back to `antigravity-acp/mcp/<name>` directory mtime polling when no HTTP port is logged.
pub async fn wait_for_account_mcp_ready_with_log(
    account_home: &Path,
    mirror_to_t3_profile: Option<&Path>,
    log_file: Option<&Path>,
    spawned_at: SystemTime,
    timeout: Duration,
) -> Result<McpSyncReport, RuntimeError> {
    let enabled_servers = read_antigravity_profile_mcp_names(account_home);

    if enabled_servers.is_empty() {
        return Ok(McpSyncReport {
            checked_servers: 0,
            ready_servers: 0,
            mirrored_servers: 0,
            timed_out: false,
        });
    }

    // Match `t3code/AntigravityAcpSupport.ts`: by the time `session/new` or `session/resume`
    // returns, an `agy` binary supporting `--log-file` has already written its HTTP listening
    // port. Outside Drop-In mtime mirroring mode, return immediately if no HTTP port is logged
    // rather than stalling every turn for 10s on legacy or mock binaries.
    if mirror_to_t3_profile.is_none()
        && let Some(log_path) = log_file
        && parse_language_server_http_port_from_log(log_path).is_none()
    {
        return Ok(McpSyncReport {
            checked_servers: enabled_servers.len(),
            ready_servers: 0,
            mirrored_servers: 0,
            timed_out: false,
        });
    }

    let deadline = Instant::now() + timeout;
    let mut ready_set = HashSet::new();
    let mut mirrored_set = HashSet::new();
    let mut attempt: usize = 0;

    loop {
        if let Some(log_path) = log_file
            && let Some(port) = parse_language_server_http_port_from_log(log_path)
            && let Some(http_complete) = query_terminal_mcp_servers_http(port).await
        {
            for name in &enabled_servers {
                if http_complete.contains(name) {
                    ready_set.insert(name.clone());
                }
            }
        }

        for name in &enabled_servers {
            let server_dir = account_home
                .join(ANTIGRAVITY_APP_DATA_DIR)
                .join("mcp")
                .join(name);
            let mtime_ready = fs::metadata(&server_dir)
                .and_then(|meta| meta.modified())
                .map(|mtime| mtime >= spawned_at)
                .unwrap_or(false);
            if mtime_ready {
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

        let poll_delay = MCP_EARLY_POLL_DELAYS_MS
            .get(attempt)
            .copied()
            .map(Duration::from_millis)
            .unwrap_or(MCP_STEADY_POLL_DELAY);
        attempt = attempt.saturating_add(1);
        let sleep_dur = (deadline - now).min(poll_delay);
        tokio::time::sleep(sleep_dur).await;
    }
}

/// Mirrors `agy`'s unpacked bundled skills (`<account_home>/antigravity-acp/builtin/skills`) into
/// `<t3_profile_dir>/antigravity-acp/builtin/skills` in Drop-In mode so T3 Code's skill picker
/// (`AntigravitySkills.ts`) discovers built-in system skills.
///
/// Only copies regular files (skipping symlinks/reparse points) via atomic writes so concurrent
/// `agy` processes never collide unpacking `builtin/` on Windows.
pub fn mirror_builtin_skills(
    account_home: &Path,
    t3_profile_dir: &Path,
) -> Result<usize, RuntimeError> {
    let src_root = account_home
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join("builtin")
        .join("skills");
    if is_reparse_or_symlink(&src_root) || !fs::metadata(&src_root).is_ok_and(|m| m.is_dir()) {
        return Ok(0);
    }
    let dst_root = t3_profile_dir
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join("builtin")
        .join("skills");
    if is_reparse_or_symlink(&dst_root) {
        return Ok(0);
    }
    let mut copied = 0usize;
    mirror_dir_files_recursive(&src_root, &dst_root, &mut copied)?;
    Ok(copied)
}

fn mirror_dir_files_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    copied: &mut usize,
) -> Result<(), RuntimeError> {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let src_path = entry.path();
        if is_reparse_or_symlink(&src_path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        let dst_path = dst_dir.join(entry.file_name());
        if meta.file_type().is_dir() {
            mirror_dir_files_recursive(&src_path, &dst_path, copied)?;
        } else if meta.file_type().is_file() {
            let Ok(bytes) = fs::read(&src_path) else {
                continue;
            };
            let already_same = fs::read(&dst_path).ok().as_deref() == Some(bytes.as_slice());
            if !already_same {
                write_file_atomic_0600(&dst_path, &bytes)?;
                *copied = copied.saturating_add(1);
            }
        }
    }
    Ok(())
}

/// Detects whether an upstream `agy` process exit (`code == 2`) was caused by a full disk or full
/// SQLite database (`t3code/AntigravityPromptFailure.ts`'s `diagnoseAntigravityExit`).
pub fn is_disk_full_exit(exit_code: Option<i32>, log_file: Option<&Path>) -> bool {
    if exit_code != Some(2) {
        return false;
    }
    let Some(path) = log_file else {
        return false;
    };
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    if len == 0 {
        return false;
    }
    let start = len.saturating_sub(DISK_FULL_LOG_TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return false;
    }
    let tail = String::from_utf8_lossy(&buf);
    let window: &str = if let Some(abort_pos) = tail.rfind("\nSIGABRT: abort") {
        let mut from = abort_pos.saturating_sub(DISK_FULL_ABORT_WINDOW_BYTES);
        while from < abort_pos && !tail.is_char_boundary(from) {
            from += 1;
        }
        &tail[from..abort_pos]
    } else {
        tail.as_ref()
    };
    DISK_FULL_LOG_LINE_RE
        .as_ref()
        .is_some_and(|re| re.is_match(window))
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

fn sync_optional_user_dir_link(
    account_home: &Path,
    link: &Path,
    target: &Path,
) -> Result<(), RuntimeError> {
    if has_symlink_parent(account_home, link) {
        return Ok(());
    }
    if !target.exists() {
        // Only remove links we own (pointing to `target`); preserve custom user symlinks.
        if link_points_to_target(link, target)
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
    // Preserve any existing custom symlink pointing elsewhere (`t3code/antigravityAuthSupport.ts`).
    if is_reparse_or_symlink(link) && !link_points_to_target(link, target) {
        return Ok(());
    }
    ensure_dir_link(link, target, true)
}

#[cfg(unix)]
fn sync_optional_user_file_link(
    account_home: &Path,
    link: &Path,
    target: &Path,
) -> Result<(), RuntimeError> {
    if has_symlink_parent(account_home, link) {
        return Ok(());
    }
    if !target.exists() {
        if link_points_to_target(link, target)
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
            // Preserve custom symlinks pointing elsewhere; keep healthy managed links as-is.
            return Ok(());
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

    #[test]
    fn provision_generates_skills_json_links_rules_and_plugins_and_preserves_custom_symlinks() {
        let root = tempfile::tempdir().expect("tempdir");
        let shared = root.path().join("shared");
        let user_gemini = root.path().join("user").join(".gemini");
        let acct = root.path().join("acct");

        ensure_canonical_shared_root(&shared).expect("shared");
        fs::create_dir_all(user_gemini.join("config").join("skills").join("s1")).expect("skills");
        fs::create_dir_all(user_gemini.join("config").join("rules")).expect("rules");
        fs::create_dir_all(user_gemini.join("config").join("plugins").join("plug-a"))
            .expect("plugins");
        fs::write(user_gemini.join("config").join("skills.json"), "{}\n").expect("skills.json");
        fs::write(
            user_gemini.join("config").join("rules").join("r.md"),
            "# rule",
        )
        .expect("rule");

        // Pre-create a legacy skill directory link pointing at user_gemini/config/skills; it must
        // be retired once `config/skills.json` is generated.
        fs::create_dir_all(acct.join("config")).expect("acct config");
        create_dir_link(
            &user_gemini.join("config").join("skills"),
            &acct.join("config").join("skills"),
        )
        .expect("legacy skill link");

        provision_account_home(&acct, &shared, Some(&user_gemini)).expect("provision");

        // `config/skills.json` references user_gemini skills.json (inherits) and skills dir (entries).
        let generated_raw = fs::read_to_string(acct.join("config").join("skills.json"))
            .expect("generated config/skills.json");
        let parsed: GeneratedProfileSkillsConfig =
            serde_json::from_str(&generated_raw).expect("parse skills.json");
        assert_eq!(parsed.inherits.as_ref().map(Vec::len), Some(1));
        assert_eq!(parsed.entries.as_ref().map(Vec::len), Some(1));
        assert!(
            !acct.join("config").join("skills").exists(),
            "legacy skill dir link should be retired when config/skills.json is synced"
        );
        assert!(is_reparse_or_symlink(&acct.join("config").join("rules")));
        assert!(is_reparse_or_symlink(&acct.join("config").join("plugins")));

        // Custom user-owned config/skills.json must be preserved untouched on re-provision.
        let custom_skills = "{\"include_only\":[\"my-skill\"]}\n";
        fs::write(acct.join("config").join("skills.json"), custom_skills).expect("custom skills");
        provision_account_home(&acct, &shared, Some(&user_gemini)).expect("reprovision");
        assert_eq!(
            fs::read_to_string(acct.join("config").join("skills.json")).unwrap(),
            custom_skills
        );
    }

    #[tokio::test]
    async fn profile_mcp_names_include_loaded_plugins_and_http_readiness_polls_get_mcp_server_states()
     {
        let root = tempfile::tempdir().expect("tempdir");
        let acct = root.path().join("acct");
        fs::create_dir_all(acct.join("config").join("plugins").join("alpha")).expect("alpha");
        fs::create_dir_all(acct.join("config").join("plugins").join("disabled-plug"))
            .expect("disabled-plug");
        fs::create_dir_all(acct.join("config").join("plugins").join("no-manifest"))
            .expect("no-manifest");

        fs::write(
            acct.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"base-srv":{},"off-srv":{"disabled":true}}}"#,
        )
        .expect("mcp_config");
        fs::write(
            acct.join("config")
                .join("plugins")
                .join("alpha")
                .join("plugin.json"),
            r#"{"disabled":false}"#,
        )
        .expect("alpha manifest");
        fs::write(
            acct.join("config")
                .join("plugins")
                .join("alpha")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"db":{},"skip":{"disabled":true}}}"#,
        )
        .expect("alpha mcp");
        fs::write(
            acct.join("config")
                .join("plugins")
                .join("disabled-plug")
                .join("plugin.json"),
            r#"{"disabled":true}"#,
        )
        .expect("disabled manifest");
        fs::write(
            acct.join("config")
                .join("plugins")
                .join("disabled-plug")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"nope":{}}}"#,
        )
        .expect("disabled mcp");
        fs::write(
            acct.join("config")
                .join("plugins")
                .join("no-manifest")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"nope2":{}}}"#,
        )
        .expect("no-manifest mcp");

        let names = read_antigravity_profile_mcp_names(&acct);
        assert_eq!(names, vec!["base-srv".to_owned(), "alpha_db".to_owned()]);

        // Spin up a tiny mock loopback HTTP server returning GetMcpServerStates.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let body = r#"{"states":[{"spec":{"serverName":"base-srv"},"status":"MCP_SERVER_STATUS_READY"},{"spec":{"serverName":"alpha_db"},"status":"MCP_SERVER_STATUS_ERROR"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let log_file = root.path().join("agy.log");
        fs::write(
            &log_file,
            format!(
                "I1227 12:00:00.000000 1234 server.go:99] Language server listening on random port at {port} for HTTP\n"
            ),
        )
        .expect("write log");

        let report = wait_for_account_mcp_ready_with_log(
            &acct,
            None,
            Some(&log_file),
            SystemTime::now(),
            Duration::from_secs(2),
        )
        .await
        .expect("wait mcp via http");
        server.await.unwrap();
        assert_eq!(report.checked_servers, 2);
        assert_eq!(report.ready_servers, 2);
        assert!(!report.timed_out);
    }

    #[test]
    fn mirror_builtin_skills_and_disk_full_exit_detection_work() {
        let root = tempfile::tempdir().expect("tempdir");
        let acct = root.path().join("acct");
        let t3_profile = root.path().join("t3-profile");
        let skill_file = acct
            .join(ANTIGRAVITY_APP_DATA_DIR)
            .join("builtin")
            .join("skills")
            .join("plan")
            .join("SKILL.md");
        fs::create_dir_all(skill_file.parent().unwrap()).expect("mkdir skill");
        fs::write(&skill_file, "# Plan skill\n").expect("write skill");

        let copied = mirror_builtin_skills(&acct, &t3_profile).expect("mirror");
        assert_eq!(copied, 1);
        assert_eq!(
            fs::read_to_string(
                t3_profile
                    .join(ANTIGRAVITY_APP_DATA_DIR)
                    .join("builtin")
                    .join("skills")
                    .join("plan")
                    .join("SKILL.md")
            )
            .unwrap(),
            "# Plan skill\n"
        );
        // Second call is idempotent (0 rewritten files).
        assert_eq!(mirror_builtin_skills(&acct, &t3_profile).unwrap(), 0);

        // Disk-full exit diagnostics (`AntigravityPromptFailure.ts`).
        let log_path = root.path().join("crash.log");
        fs::write(
            &log_path,
            "E1227 12:00:01.000 100 db.go:42] save step: database or disk is full\nSIGABRT: abort\n",
        )
        .expect("write crash log");
        assert!(is_disk_full_exit(Some(2), Some(&log_path)));
        assert!(!is_disk_full_exit(Some(1), Some(&log_path)));
        assert!(!is_disk_full_exit(None, Some(&log_path)));
    }
}
