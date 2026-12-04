//! Automatic T3 Code provider registration in `<t3_state>/settings.json`.
//!
//! Safely plans and atomically applies an Antigravity `providerInstances` entry pointing to
//! `agy-acp-proxy`'s `<data_dir>/bin/agy[.exe]` shim without clobbering unrelated settings,
//! other provider instances, or hand-edited JSONC formatting when already up to date.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use agy_proxy_core::normalize_path_best_effort;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::discovery::paths_equal_platform;
use crate::error::{RuntimeError, is_retryable_fs_error};
use crate::temp_dir::is_reparse_or_symlink;

/// Default T3 Code `ProviderInstanceId` registered for `agy-acp-proxy`.
pub const DEFAULT_T3_INSTANCE_ID: &str = "antigravity-proxy";

/// Default display name shown for the registered provider in T3 Code.
pub const DEFAULT_T3_DISPLAY_NAME: &str = "Antigravity Proxy";

const MAX_INSTANCE_ID_LEN: usize = 64;
const RENAME_MAX_ATTEMPTS: usize = 10;
const RENAME_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Outcome of applying a T3 Code provider registration to `settings.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T3RegistrationAction {
    /// Created a new `providerInstances.<instance_id>` entry (and `settings.json` if absent).
    Created,
    /// Updated an existing `providerInstances.<instance_id>` entry.
    Updated,
    /// Existing entry already matched the desired state; `settings.json` was not rewritten.
    AlreadyCurrent,
}

impl T3RegistrationAction {
    /// Returns the stable lowercase snake_case identifier used in CLI JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::AlreadyCurrent => "already_current",
        }
    }
}

/// Pure plan computed by [`plan_t3_provider_registration`] before any disk or DB mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct T3ProviderRegistrationPlan {
    /// T3 Code state directory (e.g. `~/.t3/userdata`).
    pub t3_state_dir: PathBuf,
    /// Resolved target `settings.json` path (follows valid file symlinks).
    pub settings_path: PathBuf,
    /// Validated `ProviderInstanceId` to create or update.
    pub instance_id: String,
    /// Resolved display name for the provider instance.
    pub display_name: String,
    /// Deterministic Antigravity profile directory (`<t3_state_dir>/providers/antigravity/<sha256>`).
    pub t3_profile_dir: PathBuf,
    /// `true` when an existing Antigravity instance pointing at our shim was automatically reused.
    pub reused_existing_instance: bool,
}

/// Result returned by [`apply_t3_provider_registration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct T3ProviderRegistrationResult {
    /// Resolved `settings.json` path that was written (or confirmed current).
    pub settings_path: PathBuf,
    /// `ProviderInstanceId` that was registered or verified.
    pub instance_id: String,
    /// Effective display name stored in `settings.json`.
    pub display_name: String,
    /// Deterministic Antigravity profile directory for this instance.
    pub t3_profile_dir: PathBuf,
    /// Whether the entry was created, updated, or already current.
    pub action: T3RegistrationAction,
}

/// Validates a T3 Code `ProviderInstanceId` (`^[a-zA-Z][a-zA-Z0-9_-]*$`, max 64 ASCII chars).
pub fn validate_t3_instance_id(id: &str) -> Result<String, RuntimeError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::ShimInstall {
            path: PathBuf::new(),
            message: "T3 provider instance ID must not be empty".to_owned(),
        });
    }
    if trimmed.len() > MAX_INSTANCE_ID_LEN {
        return Err(RuntimeError::ShimInstall {
            path: PathBuf::new(),
            message: format!(
                "T3 provider instance ID '{trimmed}' exceeds maximum length of {MAX_INSTANCE_ID_LEN} characters"
            ),
        });
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(RuntimeError::ShimInstall {
            path: PathBuf::new(),
            message: format!(
                "T3 provider instance ID '{trimmed}' must start with an ASCII letter and contain only ASCII letters, digits, '_' or '-'"
            ),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates a T3 Code provider `displayName` (non-empty after trimming).
pub fn validate_t3_display_name(name: &str) -> Result<String, RuntimeError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::ShimInstall {
            path: PathBuf::new(),
            message: "T3 provider display name must not be empty".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Computes T3 Code's deterministic Antigravity profile directory:
/// `<t3_state_dir>/providers/antigravity/<sha256_hex(instance_id)>`.
pub fn compute_t3_antigravity_profile_dir(t3_state_dir: &Path, instance_id: &str) -> PathBuf {
    let digest = Sha256::digest(instance_id.as_bytes());
    let hash = hex::encode(digest);
    t3_state_dir
        .join("providers")
        .join("antigravity")
        .join(hash)
}

/// Strips a leading UTF-8 BOM (`\u{feff}`), `//` and `/* ... */` comments (preserving string
/// literals and leaving unterminated `/*` intact so malformed JSON fails cleanly), and then
/// strips trailing commas immediately preceding `}` or `]`.
pub fn strip_jsonc(input: &str) -> String {
    let without_bom = input.strip_prefix('\u{feff}').unwrap_or(input);
    let without_comments = strip_jsonc_comments(without_bom);
    strip_trailing_commas(&without_comments)
}

fn strip_jsonc_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let mut in_string = false;
    let mut escaped = false;

    while let Some((idx, ch)) = chars.next() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }

        if ch == '/' {
            match chars.peek().copied() {
                Some((_, '/')) => {
                    chars.next();
                    while let Some((_, c)) = chars.peek().copied() {
                        if c == '\n' || c == '\r' {
                            break;
                        }
                        chars.next();
                    }
                    continue;
                }
                Some((star_idx, '*')) => {
                    let after_open = star_idx + 1;
                    if let Some(rel_end) = input[after_open..].find("*/") {
                        let end_byte = after_open + rel_end + 2;
                        // Consume the '*' and everything up to end_byte, preserving newlines
                        // and inserting a space so adjacent tokens never merge.
                        out.push(' ');
                        while let Some((pos, c)) = chars.peek().copied() {
                            if pos >= end_byte {
                                break;
                            }
                            if c == '\n' {
                                out.push('\n');
                            }
                            chars.next();
                        }
                        continue;
                    }
                    // Unterminated `/*`: do NOT swallow it so serde_json rejects malformed input.
                    let _ = idx;
                    out.push('/');
                    continue;
                }
                _ => {}
            }
        }

        out.push(ch);
    }

    out
}

fn strip_trailing_commas(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }

        if ch == ',' {
            let rest = &input[idx + 1..];
            let next_non_ws = rest
                .chars()
                .find(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'));
            if matches!(next_non_ws, Some('}' | ']')) {
                continue;
            }
        }

        out.push(ch);
    }

    out
}

/// Resolves `<t3_state_dir>/settings.json`, rejecting symlink/junction `t3_state_dir` and broken
/// `settings.json` symlinks without overwriting them.
///
/// Returns `(target_path, existed)`.
pub fn resolve_settings_target_path(t3_state_dir: &Path) -> Result<(PathBuf, bool), RuntimeError> {
    if let Ok(state_meta) = fs::symlink_metadata(t3_state_dir) {
        if is_reparse_or_symlink(t3_state_dir) {
            return Err(RuntimeError::ShimInstall {
                path: t3_state_dir.to_path_buf(),
                message: "t3_state_dir must be a real directory, not a symlink or junction"
                    .to_owned(),
            });
        }
        if !state_meta.file_type().is_dir() {
            return Err(RuntimeError::ShimInstall {
                path: t3_state_dir.to_path_buf(),
                message: "t3_state_dir exists but is not a directory".to_owned(),
            });
        }
    }

    let raw_settings = t3_state_dir.join("settings.json");
    match fs::symlink_metadata(&raw_settings) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((raw_settings, false)),
        Err(err) => Err(RuntimeError::ShimInstall {
            path: raw_settings,
            message: format!("failed to inspect T3 settings.json: {err}"),
        }),
        Ok(meta) => {
            if is_reparse_or_symlink(&raw_settings) {
                let canonical = dunce::canonicalize(&raw_settings).map_err(|err| {
                    RuntimeError::ShimInstall {
                        path: raw_settings.clone(),
                        message: format!(
                            "T3 settings.json is a broken or unreadable symlink: {err}"
                        ),
                    }
                })?;
                let target_meta =
                    fs::metadata(&canonical).map_err(|err| RuntimeError::ShimInstall {
                        path: canonical.clone(),
                        message: format!(
                            "failed to inspect T3 settings.json symlink target: {err}"
                        ),
                    })?;
                if target_meta.is_dir() || !target_meta.is_file() {
                    return Err(RuntimeError::ShimInstall {
                        path: canonical,
                        message:
                            "T3 settings.json symlink target must be a regular file, not a directory"
                                .to_owned(),
                    });
                }
                Ok((canonical, true))
            } else {
                if meta.is_dir() || !meta.is_file() {
                    return Err(RuntimeError::ShimInstall {
                        path: raw_settings,
                        message: "T3 settings.json path is a directory, not a regular file"
                            .to_owned(),
                    });
                }
                Ok((raw_settings, true))
            }
        }
    }
}

/// Computes a [`T3ProviderRegistrationPlan`] without mutating any files on disk.
pub fn plan_t3_provider_registration(
    t3_state_dir: &Path,
    shim_path: &Path,
    explicit_instance_id: Option<&str>,
    explicit_display_name: Option<&str>,
) -> Result<T3ProviderRegistrationPlan, RuntimeError> {
    let (settings_path, exists) = resolve_settings_target_path(t3_state_dir)?;
    let root = if exists {
        read_settings_root(&settings_path)?
    } else {
        Map::new()
    };

    let empty_map = Map::new();
    let provider_instances = match root.get("providerInstances") {
        None | Some(Value::Null) => &empty_map,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(RuntimeError::ShimInstall {
                path: settings_path,
                message: "T3 settings.json field 'providerInstances' must be a JSON object or null"
                    .to_owned(),
            });
        }
    };

    let clean_shim = normalize_shim_path_preserving_leaf(shim_path);

    let (instance_id, reused_existing_instance) = if let Some(explicit_id) = explicit_instance_id {
        (validate_t3_instance_id(explicit_id)?, false)
    } else {
        find_existing_shim_instance(provider_instances, &clean_shim)
            .map(|id| (id, true))
            .unwrap_or_else(|| (DEFAULT_T3_INSTANCE_ID.to_owned(), false))
    };

    if let Some(existing) = provider_instances.get(&instance_id) {
        validate_existing_antigravity_entry(&settings_path, &instance_id, existing)?;
    }

    let display_name = if let Some(explicit_name) = explicit_display_name {
        validate_t3_display_name(explicit_name)?
    } else if let Some(existing_name) = provider_instances
        .get(&instance_id)
        .and_then(Value::as_object)
        .and_then(|obj| obj.get("displayName"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        existing_name.to_owned()
    } else {
        DEFAULT_T3_DISPLAY_NAME.to_owned()
    };

    let t3_profile_dir = compute_t3_antigravity_profile_dir(t3_state_dir, &instance_id);

    Ok(T3ProviderRegistrationPlan {
        t3_state_dir: t3_state_dir.to_path_buf(),
        settings_path,
        instance_id,
        display_name,
        t3_profile_dir,
        reused_existing_instance,
    })
}

/// Applies a [`T3ProviderRegistrationPlan`] atomically to `<t3_state_dir>/settings.json`.
///
/// Re-resolves `settings.json` from `plan.t3_state_dir` and re-reads its contents immediately
/// before writing to close TOCTOU windows. Skips rewriting when the entry is already current.
pub fn apply_t3_provider_registration(
    plan: &T3ProviderRegistrationPlan,
    shim_path: &Path,
    explicit_display_name: Option<&str>,
) -> Result<T3ProviderRegistrationResult, RuntimeError> {
    let instance_id = validate_t3_instance_id(&plan.instance_id)?;
    let validated_explicit_name = explicit_display_name
        .map(validate_t3_display_name)
        .transpose()?;

    // Re-resolve from t3_state_dir right before reading/writing to close symlink-swap TOCTOU.
    let (settings_path, existed) = resolve_settings_target_path(&plan.t3_state_dir)?;

    let mut root = if existed {
        read_settings_root(&settings_path)?
    } else {
        Map::new()
    };

    match root.get("providerInstances") {
        None | Some(Value::Null) => {
            root.insert("providerInstances".to_owned(), Value::Object(Map::new()));
        }
        Some(Value::Object(_)) => {}
        Some(_) => {
            return Err(RuntimeError::ShimInstall {
                path: settings_path,
                message: "T3 settings.json field 'providerInstances' must be a JSON object or null"
                    .to_owned(),
            });
        }
    }

    let provider_instances = root
        .get_mut("providerInstances")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| RuntimeError::ShimInstall {
            path: settings_path.clone(),
            message: "T3 settings.json field 'providerInstances' is not an object".to_owned(),
        })?;

    let before_entry = if existed {
        provider_instances.get(&instance_id).cloned()
    } else {
        None
    };

    if let Some(existing) = before_entry.as_ref() {
        validate_existing_antigravity_entry(&settings_path, &instance_id, existing)?;
    }

    let mut entry_obj = before_entry
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let effective_display_name = if let Some(name) = validated_explicit_name {
        name
    } else if let Some(existing_name) = entry_obj
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        existing_name.to_owned()
    } else {
        plan.display_name.clone()
    };

    let clean_shim = normalize_shim_path_preserving_leaf(shim_path);
    let clean_shim_str = clean_shim.to_string_lossy().into_owned();

    entry_obj.insert("driver".to_owned(), Value::String("antigravity".to_owned()));
    entry_obj.insert(
        "displayName".to_owned(),
        Value::String(effective_display_name.clone()),
    );
    entry_obj.insert("enabled".to_owned(), Value::Bool(true));
    entry_obj.remove("binaryPath");

    let mut config_obj = match entry_obj.remove("config") {
        Some(Value::Object(cfg)) => cfg,
        None | Some(Value::Null) => Map::new(),
        Some(_) => {
            return Err(RuntimeError::ShimInstall {
                path: settings_path,
                message: format!(
                    "T3 providerInstances.{instance_id}.config must be a JSON object or null"
                ),
            });
        }
    };
    config_obj.remove("enabled");
    config_obj.insert(
        "authMethod".to_owned(),
        Value::String("oauth-personal".to_owned()),
    );
    config_obj.insert("binaryPath".to_owned(), Value::String(clean_shim_str));
    entry_obj.insert("config".to_owned(), Value::Object(config_obj));

    let after_entry = Value::Object(entry_obj);

    if existed && before_entry.as_ref() == Some(&after_entry) {
        return Ok(T3ProviderRegistrationResult {
            settings_path,
            instance_id,
            display_name: effective_display_name,
            t3_profile_dir: plan.t3_profile_dir.clone(),
            action: T3RegistrationAction::AlreadyCurrent,
        });
    }

    let action = if before_entry.is_some() {
        T3RegistrationAction::Updated
    } else {
        T3RegistrationAction::Created
    };

    provider_instances.insert(instance_id.clone(), after_entry);

    let mut payload = serde_json::to_string_pretty(&Value::Object(root))?;
    payload.push('\n');

    write_settings_atomic(&settings_path, payload.as_bytes(), existed)?;

    Ok(T3ProviderRegistrationResult {
        settings_path,
        instance_id,
        display_name: effective_display_name,
        t3_profile_dir: plan.t3_profile_dir.clone(),
        action,
    })
}

fn normalize_shim_path_preserving_leaf(path: &Path) -> PathBuf {
    // Canonicalize the parent directory (resolving OS-level symlinks like macOS `/var` ->
    // `/private/var` and stripping Windows `\\?\` prefixes) WITHOUT dereferencing the leaf
    // shim symlink (`<data_dir>/bin/agy` -> `agy-acp-proxy`), since T3 Code requires the
    // configured `binaryPath` basename to remain `agy` / `agy.exe`.
    if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
    {
        let norm_parent =
            normalize_path_best_effort(parent).unwrap_or_else(|_| parent.to_path_buf());
        return norm_parent.join(file_name);
    }
    path.to_path_buf()
}

fn read_settings_root(settings_path: &Path) -> Result<Map<String, Value>, RuntimeError> {
    let raw = fs::read_to_string(settings_path).map_err(|err| RuntimeError::ShimInstall {
        path: settings_path.to_path_buf(),
        message: format!("failed to read T3 settings.json: {err}"),
    })?;
    let stripped = strip_jsonc(&raw);
    let parsed: Value =
        serde_json::from_str(&stripped).map_err(|err| RuntimeError::ShimInstall {
            path: settings_path.to_path_buf(),
            message: format!("failed to parse T3 settings.json as JSON: {err}"),
        })?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(RuntimeError::ShimInstall {
            path: settings_path.to_path_buf(),
            message: "T3 settings.json root value must be a JSON object".to_owned(),
        }),
    }
}

fn find_existing_shim_instance(
    provider_instances: &Map<String, Value>,
    clean_shim: &Path,
) -> Option<String> {
    let mut matches: Vec<String> = Vec::new();
    for (key, val) in provider_instances {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("driver").and_then(Value::as_str) != Some("antigravity") {
            continue;
        }
        let candidate_bin = obj
            .get("config")
            .and_then(Value::as_object)
            .and_then(|cfg| cfg.get("binaryPath"))
            .and_then(Value::as_str)
            .or_else(|| obj.get("binaryPath").and_then(Value::as_str));
        let Some(raw_bin) = candidate_bin.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let normalized_bin = normalize_shim_path_preserving_leaf(Path::new(raw_bin));
        if paths_equal_platform(&normalized_bin, clean_shim)
            && validate_t3_instance_id(key).is_ok_and(|validated| validated == *key)
        {
            matches.push(key.clone());
        }
    }

    if matches.is_empty() {
        return None;
    }
    if matches.iter().any(|id| id == DEFAULT_T3_INSTANCE_ID) {
        return Some(DEFAULT_T3_INSTANCE_ID.to_owned());
    }
    matches.sort();
    matches.into_iter().next()
}

fn validate_existing_antigravity_entry(
    settings_path: &Path,
    instance_id: &str,
    existing: &Value,
) -> Result<(), RuntimeError> {
    let Some(obj) = existing.as_object() else {
        return Err(RuntimeError::ShimInstall {
            path: settings_path.to_path_buf(),
            message: format!(
                "existing T3 providerInstances.{instance_id} entry must be a JSON object"
            ),
        });
    };
    let driver = obj.get("driver").and_then(Value::as_str);
    if driver != Some("antigravity") {
        let found = driver.unwrap_or("<missing>");
        return Err(RuntimeError::ShimInstall {
            path: settings_path.to_path_buf(),
            message: format!(
                "refusing to overwrite T3 providerInstances.{instance_id} with driver '{found}' (expected 'antigravity')"
            ),
        });
    }
    match obj.get("config") {
        None | Some(Value::Null) | Some(Value::Object(_)) => Ok(()),
        Some(_) => Err(RuntimeError::ShimInstall {
            path: settings_path.to_path_buf(),
            message: format!(
                "existing T3 providerInstances.{instance_id}.config must be a JSON object or null"
            ),
        }),
    }
}

struct TempFileCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_settings_atomic(
    settings_path: &Path,
    bytes: &[u8],
    existed: bool,
) -> Result<(), RuntimeError> {
    let parent = settings_path
        .parent()
        .ok_or_else(|| RuntimeError::ShimInstall {
            path: settings_path.to_path_buf(),
            message: "T3 settings.json path has no parent directory".to_owned(),
        })?;
    fs::create_dir_all(parent)?;

    #[cfg(unix)]
    let target_permissions = {
        use std::os::unix::fs::PermissionsExt as _;
        if existed {
            fs::metadata(settings_path)?.permissions()
        } else {
            fs::Permissions::from_mode(0o600)
        }
    };
    #[cfg(not(unix))]
    let _ = existed;

    let tmp_path = parent.join(format!(".settings.json.tmp.{}", Uuid::new_v4().simple()));
    let mut guard = TempFileCleanupGuard::new(tmp_path.clone());

    {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;

        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
    }

    #[cfg(unix)]
    fs::set_permissions(&tmp_path, target_permissions)?;

    let mut last_err = None;
    for attempt in 1..=RENAME_MAX_ATTEMPTS {
        match fs::rename(&tmp_path, settings_path) {
            Ok(()) => {
                guard.disarm();
                return Ok(());
            }
            Err(err) if attempt < RENAME_MAX_ATTEMPTS && is_retryable_fs_error(&err) => {
                last_err = Some(err);
                thread::sleep(RENAME_RETRY_DELAY);
            }
            Err(err) => {
                return Err(RuntimeError::ShimInstall {
                    path: settings_path.to_path_buf(),
                    message: format!("failed to atomically replace T3 settings.json: {err}"),
                });
            }
        }
    }

    Err(RuntimeError::ShimInstall {
        path: settings_path.to_path_buf(),
        message: format!(
            "failed to atomically replace T3 settings.json after {RENAME_MAX_ATTEMPTS} attempts: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_t3_instance_id_accepts_valid_and_rejects_invalid() {
        assert_eq!(
            validate_t3_instance_id("antigravity-proxy").unwrap(),
            "antigravity-proxy"
        );
        assert_eq!(validate_t3_instance_id("  Proxy_1  ").unwrap(), "Proxy_1");
        assert_eq!(
            validate_t3_instance_id(&"a".repeat(64)).unwrap(),
            "a".repeat(64)
        );

        assert!(validate_t3_instance_id("").is_err());
        assert!(validate_t3_instance_id("   ").is_err());
        assert!(validate_t3_instance_id("1proxy").is_err());
        assert!(validate_t3_instance_id("-proxy").is_err());
        assert!(validate_t3_instance_id("_proxy").is_err());
        assert!(validate_t3_instance_id("my proxy").is_err());
        assert!(validate_t3_instance_id("proxy.1").is_err());
        assert!(validate_t3_instance_id("proxy/1").is_err());
        assert!(validate_t3_instance_id(&"a".repeat(65)).is_err());
    }

    #[test]
    fn compute_t3_antigravity_profile_dir_matches_t3code_known_vector() {
        let state_dir = Path::new("/userdata");
        let first = compute_t3_antigravity_profile_dir(state_dir, "antigravity");
        let second = compute_t3_antigravity_profile_dir(state_dir, "Antigravity");

        assert_eq!(
            first,
            state_dir
                .join("providers")
                .join("antigravity")
                .join("ac0a3dfd6dddb20962cecff6ee5fe65e19d3923be20e52c5ab52ff877f7e4c32")
        );
        assert_ne!(
            first.to_string_lossy().to_lowercase(),
            second.to_string_lossy().to_lowercase()
        );
    }

    #[test]
    fn strip_jsonc_handles_bom_comments_trailing_commas_and_preserves_strings() {
        let input = "\u{feff}{\n  // line comment\n  \"url\": \"https://example.com/*not-comment*/\",\n  \"win\": \"C:\\\\Users\\\\foo\\\\\",\n  /* block\n     comment */\n  \"list\": [1, 2, /* inner */ ],\n}\n";
        let stripped = strip_jsonc(input);
        let parsed: Value = serde_json::from_str(&stripped).expect("valid JSON after strip_jsonc");
        assert_eq!(parsed["url"], "https://example.com/*not-comment*/");
        assert_eq!(parsed["win"], "C:\\Users\\foo\\");
        assert_eq!(parsed["list"], serde_json::json!([1, 2]));

        // Unterminated block comment MUST NOT be swallowed; serde_json must fail.
        let malformed = "{\"a\": 1 /* unterminated";
        let stripped_bad = strip_jsonc(malformed);
        assert!(serde_json::from_str::<Value>(&stripped_bad).is_err());
    }

    #[test]
    fn plan_and_apply_creates_settings_from_scratch_and_is_idempotent() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        let shim_path = root.path().join("data").join("bin").join("agy.exe");

        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None)
            .expect("plan from scratch");
        assert_eq!(plan.instance_id, DEFAULT_T3_INSTANCE_ID);
        assert_eq!(plan.display_name, DEFAULT_T3_DISPLAY_NAME);
        assert!(!plan.reused_existing_instance);
        assert!(!state_dir.exists(), "plan must not touch disk");

        let res1 = apply_t3_provider_registration(&plan, &shim_path, None).expect("apply create");
        assert_eq!(res1.action, T3RegistrationAction::Created);
        assert!(res1.settings_path.is_file());

        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&res1.settings_path).unwrap()).unwrap();
        let entry = &parsed["providerInstances"][DEFAULT_T3_INSTANCE_ID];
        assert_eq!(entry["driver"], "antigravity");
        assert_eq!(entry["displayName"], DEFAULT_T3_DISPLAY_NAME);
        assert_eq!(entry["enabled"], true);
        assert_eq!(entry["config"]["authMethod"], "oauth-personal");
        assert_eq!(
            entry["config"]["binaryPath"],
            normalize_path_best_effort(&shim_path)
                .unwrap()
                .to_string_lossy()
                .as_ref()
        );

        // Second run is AlreadyCurrent.
        let plan2 = plan_t3_provider_registration(&state_dir, &shim_path, None, None)
            .expect("plan second run");
        assert!(plan2.reused_existing_instance);
        let res2 =
            apply_t3_provider_registration(&plan2, &shim_path, None).expect("apply idempotent");
        assert_eq!(res2.action, T3RegistrationAction::AlreadyCurrent);
    }

    #[test]
    fn update_preserves_unrelated_keys_other_providers_and_extra_fields_and_cleans_legacy_keys() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        fs::create_dir_all(&state_dir).unwrap();
        let shim_path = root.path().join("data").join("bin").join("agy");

        let initial = serde_json::json!({
            "theme": "dark",
            "sidebarWidth": 320,
            "providerInstances": {
                "codex-main": {
                    "driver": "codex",
                    "displayName": "Codex",
                    "enabled": true
                },
                "ultra": {
                    "driver": "antigravity",
                    "displayName": "Ultra",
                    "enabled": true,
                    "config": {
                        "authMethod": "oauth-personal",
                        "binaryPath": "/other/agy"
                    }
                },
                "antigravity-proxy": {
                    "driver": "antigravity",
                    "displayName": "My Custom Proxy",
                    "enabled": false,
                    "binaryPath": "/misplaced/top-level",
                    "accentColor": "#22c55e",
                    "config": {
                        "enabled": false,
                        "authMethod": "gemini-api-key",
                        "customModels": ["gemini-3.5-pro"]
                    }
                }
            }
        });
        fs::write(
            state_dir.join("settings.json"),
            serde_json::to_string_pretty(&initial).unwrap(),
        )
        .unwrap();

        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None).unwrap();
        assert_eq!(plan.display_name, "My Custom Proxy");

        let res = apply_t3_provider_registration(&plan, &shim_path, None).unwrap();
        assert_eq!(res.action, T3RegistrationAction::Updated);
        assert_eq!(res.display_name, "My Custom Proxy");

        let updated: Value =
            serde_json::from_str(&fs::read_to_string(&res.settings_path).unwrap()).unwrap();
        assert_eq!(updated["theme"], "dark");
        assert_eq!(updated["sidebarWidth"], 320);
        assert_eq!(
            updated["providerInstances"]["codex-main"]["driver"],
            "codex"
        );
        assert_eq!(
            updated["providerInstances"]["ultra"]["displayName"],
            "Ultra"
        );

        let entry = &updated["providerInstances"]["antigravity-proxy"];
        assert_eq!(entry["displayName"], "My Custom Proxy");
        assert_eq!(entry["enabled"], true);
        assert_eq!(entry["accentColor"], "#22c55e");
        assert!(entry.get("binaryPath").is_none());
        assert!(entry["config"].get("enabled").is_none());
        assert_eq!(entry["config"]["authMethod"], "oauth-personal");
        assert_eq!(
            entry["config"]["customModels"],
            serde_json::json!(["gemini-3.5-pro"])
        );
    }

    #[test]
    fn handles_null_and_rejects_non_object_provider_instances_and_config() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        fs::create_dir_all(&state_dir).unwrap();
        let shim_path = root.path().join("data").join("bin").join("agy");

        // providerInstances: null -> treated as empty object.
        fs::write(
            state_dir.join("settings.json"),
            r#"{"providerInstances": null}"#,
        )
        .unwrap();
        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None).unwrap();
        let res = apply_t3_provider_registration(&plan, &shim_path, None).unwrap();
        assert_eq!(res.action, T3RegistrationAction::Created);

        // config: null -> converted to object.
        fs::write(
            state_dir.join("settings.json"),
            r#"{"providerInstances": {"antigravity-proxy": {"driver": "antigravity", "config": null}}}"#,
        )
        .unwrap();
        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None).unwrap();
        let res = apply_t3_provider_registration(&plan, &shim_path, None).unwrap();
        assert_eq!(res.action, T3RegistrationAction::Updated);

        // providerInstances: [] -> rejected.
        fs::write(
            state_dir.join("settings.json"),
            r#"{"providerInstances": []}"#,
        )
        .unwrap();
        assert!(plan_t3_provider_registration(&state_dir, &shim_path, None, None).is_err());

        // config: "bad" -> rejected.
        fs::write(
            state_dir.join("settings.json"),
            r#"{"providerInstances": {"antigravity-proxy": {"driver": "antigravity", "config": "bad"}}}"#,
        )
        .unwrap();
        assert!(plan_t3_provider_registration(&state_dir, &shim_path, None, None).is_err());
    }

    #[test]
    fn reuses_existing_antigravity_instance_matching_normalized_shim_path() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        fs::create_dir_all(&state_dir).unwrap();
        let shim_dir = root.path().join("data").join("bin");
        fs::create_dir_all(&shim_dir).unwrap();
        let shim_path = shim_dir.join("agy.exe");

        // Store with extra whitespace and a redundant "." segment to verify normalization.
        let unnormalized = format!("  {}  ", shim_dir.join(".").join("agy.exe").display());
        let initial = serde_json::json!({
            "providerInstances": {
                "custom-agy": {
                    "driver": "antigravity",
                    "displayName": "Custom Pool",
                    "enabled": true,
                    "config": {
                        "authMethod": "oauth-personal",
                        "binaryPath": unnormalized
                    }
                }
            }
        });
        fs::write(
            state_dir.join("settings.json"),
            serde_json::to_string_pretty(&initial).unwrap(),
        )
        .unwrap();

        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None).unwrap();
        assert_eq!(plan.instance_id, "custom-agy");
        assert_eq!(plan.display_name, "Custom Pool");
        assert!(plan.reused_existing_instance);
    }

    #[test]
    fn refuses_driver_collision_and_malformed_json_without_modifying_file() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        fs::create_dir_all(&state_dir).unwrap();
        let shim_path = root.path().join("data").join("bin").join("agy");
        let settings_file = state_dir.join("settings.json");

        // Driver collision with codex.
        let codex_json = r#"{"providerInstances":{"my-inst":{"driver":"codex","enabled":true}}}"#;
        fs::write(&settings_file, codex_json).unwrap();
        assert!(
            plan_t3_provider_registration(&state_dir, &shim_path, Some("my-inst"), None).is_err()
        );
        assert_eq!(fs::read_to_string(&settings_file).unwrap(), codex_json);

        // Invalid JSON.
        let invalid_json = "{ not valid json";
        fs::write(&settings_file, invalid_json).unwrap();
        assert!(plan_t3_provider_registration(&state_dir, &shim_path, None, None).is_err());
        assert_eq!(fs::read_to_string(&settings_file).unwrap(), invalid_json);

        // Non-object JSON root.
        let array_json = "[1, 2, 3]";
        fs::write(&settings_file, array_json).unwrap();
        assert!(plan_t3_provider_registration(&state_dir, &shim_path, None, None).is_err());
        assert_eq!(fs::read_to_string(&settings_file).unwrap(), array_json);
    }

    #[test]
    fn already_current_preserves_hand_formatted_jsonc_comments() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        fs::create_dir_all(&state_dir).unwrap();
        let shim_path = root.path().join("data").join("bin").join("agy");
        let clean_shim = normalize_path_best_effort(&shim_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let hand_edited = format!(
            "// My hand-edited T3 settings\n{{\n  \"providerInstances\": {{\n    \"antigravity-proxy\": {{\n      \"driver\": \"antigravity\",\n      \"displayName\": \"Antigravity Proxy\",\n      \"enabled\": true,\n      \"config\": {{\n        \"authMethod\": \"oauth-personal\",\n        \"binaryPath\": {},\n      }},\n    }},\n  }},\n}}\n",
            serde_json::to_string(&clean_shim).unwrap()
        );
        let settings_file = state_dir.join("settings.json");
        fs::write(&settings_file, &hand_edited).unwrap();

        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None).unwrap();
        let res = apply_t3_provider_registration(&plan, &shim_path, None).unwrap();
        assert_eq!(res.action, T3RegistrationAction::AlreadyCurrent);
        assert_eq!(fs::read_to_string(&settings_file).unwrap(), hand_edited);
    }

    #[test]
    fn symlink_settings_rejects_broken_and_updates_valid_target() {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("t3-userdata");
        fs::create_dir_all(&state_dir).unwrap();
        let shim_path = root.path().join("data").join("bin").join("agy");

        let link_path = state_dir.join("settings.json");
        let missing_target = root.path().join("does-not-exist.json");

        #[cfg(unix)]
        let symlink_res = std::os::unix::fs::symlink(&missing_target, &link_path);
        #[cfg(windows)]
        let symlink_res = std::os::windows::fs::symlink_file(&missing_target, &link_path);

        if let Err(err) = symlink_res {
            // Non-elevated Windows without Developer Mode cannot create file symlinks (os error 1314).
            #[cfg(windows)]
            if err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314) {
                return;
            }
            panic!("failed to create test symlink: {err}");
        }

        // Broken symlink must be rejected without destroying the symlink itself.
        assert!(plan_t3_provider_registration(&state_dir, &shim_path, None, None).is_err());
        assert!(fs::symlink_metadata(&link_path).is_ok());

        // Now create the target file so the symlink becomes valid; registration updates target.
        fs::write(&missing_target, "{}").unwrap();
        let plan = plan_t3_provider_registration(&state_dir, &shim_path, None, None).unwrap();
        assert_eq!(
            plan.settings_path,
            dunce::canonicalize(&missing_target).unwrap()
        );
        let res = apply_t3_provider_registration(&plan, &shim_path, None).unwrap();
        assert_eq!(res.action, T3RegistrationAction::Created);

        // Symlink itself is still intact and points to the updated target.
        assert!(is_reparse_or_symlink(&link_path));
        let updated: Value =
            serde_json::from_str(&fs::read_to_string(&missing_target).unwrap()).unwrap();
        assert_eq!(
            updated["providerInstances"][DEFAULT_T3_INSTANCE_ID]["driver"],
            "antigravity"
        );
    }

    #[test]
    fn symlink_shim_preserves_agy_leaf_name_in_binary_path() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("t3-state");
        fs::create_dir_all(&state_dir).unwrap();
        let bin_dir = tmp.path().join("pool-data").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let real_exe = tmp.path().join("agy-acp-proxy");
        fs::write(&real_exe, b"fake-proxy").unwrap();
        let shim_link = bin_dir.join(if cfg!(windows) { "agy.exe" } else { "agy" });

        #[cfg(unix)]
        let link_res = std::os::unix::fs::symlink(&real_exe, &shim_link);
        #[cfg(windows)]
        let link_res = std::os::windows::fs::symlink_file(&real_exe, &shim_link);

        if let Err(err) = link_res {
            #[cfg(windows)]
            if err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314) {
                return;
            }
            panic!("failed to create test shim symlink: {err}");
        }

        let plan = plan_t3_provider_registration(&state_dir, &shim_link, None, None).unwrap();
        apply_t3_provider_registration(&plan, &shim_link, None).unwrap();

        let expected = dunce::canonicalize(&bin_dir)
            .unwrap()
            .join(shim_link.file_name().unwrap());
        let written: Value =
            serde_json::from_str(&fs::read_to_string(state_dir.join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(
            written["providerInstances"][DEFAULT_T3_INSTANCE_ID]["config"]["binaryPath"].as_str(),
            Some(expected.to_string_lossy().as_ref())
        );

        // Re-planning must recognize the existing symlink shim entry as a match and stay idempotent.
        let plan2 = plan_t3_provider_registration(&state_dir, &shim_link, None, None).unwrap();
        assert!(plan2.reused_existing_instance);
        let res2 = apply_t3_provider_registration(&plan2, &shim_link, None).unwrap();
        assert_eq!(res2.action, T3RegistrationAction::AlreadyCurrent);
    }
}
