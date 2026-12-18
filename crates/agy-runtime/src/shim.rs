//! `<data_dir>/bin/agy[.exe]` shim installer, `.agy-acp-proxy-data-dir` sidecar writer,
//! SHA-256 copy auto-refresh, and T3 Drop-In profile auto-detection.

use std::fs;
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, DATA_DIR_SIDECAR_FILENAME, bin_dir, normalize_path_best_effort,
};
use uuid::Uuid;

use crate::discovery::paths_equal_platform;
use crate::error::RuntimeError;
use crate::home::{ensure_canonical_shared_root, write_file_atomic_0600};
use crate::temp_dir::is_reparse_or_symlink;

/// Selection mode for `--t3-profile` passed to [`install_shim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum T3ProfileSelection {
    /// Auto-detect a single `<t3_state>/providers/antigravity/<64-hex>` profile directory.
    Auto,
    /// Explicit T3 profile directory path.
    Explicit(PathBuf),
}

/// How the `<data_dir>/bin/agy[.exe]` shim links to or mirrors `agy-acp-proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimLinkKind {
    /// POSIX or Windows file symlink pointing to `current_exe`.
    Symlink,
    /// NTFS or POSIX hard link sharing inode/file data with `current_exe`.
    HardLink,
    /// Standalone binary copy of `current_exe` (auto-refreshed on SHA-256 mismatch).
    Copy,
    /// Existing shim already matched `current_exe` (identity or SHA-256).
    AlreadyCurrent,
}

/// Summary returned by [`install_shim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimInstallResult {
    /// Installed shim executable path (`<data_dir>/bin/agy.exe` or `<data_dir>/bin/agy`).
    pub shim_path: PathBuf,
    /// Installed sidecar path (`<data_dir>/bin/.agy-acp-proxy-data-dir`).
    pub sidecar_path: PathBuf,
    /// Canonical `<data_dir>` written into the sidecar.
    pub data_dir: PathBuf,
    /// Link or copy mechanism used.
    pub link_kind: ShimLinkKind,
    /// `true` if an existing stale shim was replaced.
    pub refreshed: bool,
    /// Resolved `t3_profile_dir`, when configured or auto-detected.
    pub t3_profile_dir: Option<PathBuf>,
    /// Corresponding `canonical_shared_root` (`<t3_profile_dir>/antigravity-acp`) when Drop-In
    /// T3 profile alignment was configured.
    pub canonical_shared_root: Option<PathBuf>,
}

/// Returns the expected shim filename (`"agy.exe"` on Windows, `"agy"` on Unix).
pub const fn shim_filename() -> &'static str {
    if cfg!(windows) { "agy.exe" } else { "agy" }
}

/// Trims whitespace and expands `"~"` or leading `"~/"` / `"~\\"` against `home_dir`.
pub fn expand_tilde(raw: &str, home_dir: Option<&Path>) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(trimmed));
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = home_dir
    {
        return if rest.is_empty() {
            home.to_path_buf()
        } else {
            home.join(rest)
        };
    }
    PathBuf::from(trimmed)
}

/// Returns `true` when `dir` looks like an existing T3 Code state directory (contains
/// `settings.json`, `statev2.sqlite`, or a `providers/` directory).
pub fn t3_state_dir_has_installation(dir: &Path) -> bool {
    dir.join("settings.json").is_file()
        || dir.join("statev2.sqlite").is_file()
        || dir.join("providers").is_dir()
}

/// Pure, testable variant of [`default_t3_state_dir`] accepting explicit environment values and
/// home directory without mutating process-global state.
pub fn default_t3_state_dir_with(
    state_dir_env: Option<&str>,
    t3_home_env: Option<&str>,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(val) = state_dir_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(expand_tilde(val, home_dir));
    }
    if let Some(val) = t3_home_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(expand_tilde(val, home_dir).join("userdata"));
    }
    let home = home_dir?;
    let t3_root = home.join(".t3");
    let userdata = t3_root.join("userdata");
    if t3_state_dir_has_installation(&userdata) {
        return Some(userdata);
    }
    let dev = t3_root.join("dev");
    if t3_state_dir_has_installation(&dev) {
        return Some(dev);
    }
    Some(userdata)
}

/// Pure, testable variant of [`detect_installed_t3_state_dir`] accepting explicit environment
/// values and home directory.
pub fn detect_installed_t3_state_dir_with(
    state_dir_env: Option<&str>,
    t3_home_env: Option<&str>,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(val) = state_dir_env.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = expand_tilde(val, home_dir);
        return (t3_state_dir_has_installation(&candidate) || candidate.is_dir())
            .then_some(candidate);
    }
    if let Some(val) = t3_home_env.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = expand_tilde(val, home_dir).join("userdata");
        return (t3_state_dir_has_installation(&candidate) || candidate.is_dir())
            .then_some(candidate);
    }
    let home = home_dir?;
    let t3_root = home.join(".t3");
    let userdata = t3_root.join("userdata");
    if t3_state_dir_has_installation(&userdata) {
        return Some(userdata);
    }
    let dev = t3_root.join("dev");
    if t3_state_dir_has_installation(&dev) {
        return Some(dev);
    }
    None
}

/// Resolves the default T3 Code state directory (`T3CODE_STATE_DIR`, `$T3CODE_HOME/userdata`, or
/// `~/.t3/userdata`), checking `~/.t3/dev` if `userdata` is absent and `dev` exists.
pub fn default_t3_state_dir() -> Option<PathBuf> {
    let state_dir_env = std::env::var("T3CODE_STATE_DIR").ok();
    let t3_home_env = std::env::var("T3CODE_HOME").ok();
    let home_dir = etcetera::home_dir().ok();
    default_t3_state_dir_with(
        state_dir_env.as_deref(),
        t3_home_env.as_deref(),
        home_dir.as_deref(),
    )
}

/// Detects an already-installed T3 Code state directory, returning `None` if T3 Code is not
/// present on the system.
pub fn detect_installed_t3_state_dir() -> Option<PathBuf> {
    let state_dir_env = std::env::var("T3CODE_STATE_DIR").ok();
    let t3_home_env = std::env::var("T3CODE_HOME").ok();
    let home_dir = etcetera::home_dir().ok();
    detect_installed_t3_state_dir_with(
        state_dir_env.as_deref(),
        t3_home_env.as_deref(),
        home_dir.as_deref(),
    )
}

/// Detects a single `<t3_state_dir>/providers/antigravity/<64-hex>` profile directory.
///
/// Returns:
/// - `Ok(Some(path))` if exactly 1 valid 64-hex profile directory exists.
/// - `Ok(None)` if zero exist.
/// - `Err(ShimInstall)` if more than 1 profile directory exists (ambiguous for `auto`).
pub fn detect_single_t3_profile_dir(t3_state_dir: &Path) -> Result<Option<PathBuf>, RuntimeError> {
    let antigravity_dir = t3_state_dir.join("providers").join("antigravity");
    if !antigravity_dir.is_dir() {
        return Ok(None);
    }

    let mut matches = Vec::new();
    let entries = fs::read_dir(&antigravity_dir)?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_64_lowercase_hex(&name) {
            continue;
        }
        let path = entry.path();
        if !is_reparse_or_symlink(&path) && path.is_dir() {
            let clean = dunce::canonicalize(&path).unwrap_or(path);
            matches.push(clean);
        }
    }

    match matches.len() {
        0 => Ok(None),
        1 => Ok(matches.into_iter().next()),
        n => Err(RuntimeError::ShimInstall {
            path: antigravity_dir,
            message: format!(
                "found {n} T3 Antigravity profiles; pass `--t3-profile <dir>` explicitly"
            ),
        }),
    }
}

/// Installs or refreshes `<data_dir>/bin/agy[.exe]` and `<data_dir>/bin/.agy-acp-proxy-data-dir`,
/// optionally resolving `t3_profile_arg` (`Auto` or `Explicit`).
///
/// Never creates `.cmd`/`.bat` wrappers and never writes `mcp_config.json` or `hooks.json` into
/// any T3 profile `config/` directory.
pub fn install_shim(
    data_dir: &Path,
    current_exe: &Path,
    t3_profile_arg: Option<T3ProfileSelection>,
) -> Result<ShimInstallResult, RuntimeError> {
    let default_state = default_t3_state_dir();
    install_shim_with_t3_state(
        data_dir,
        current_exe,
        t3_profile_arg,
        default_state.as_deref(),
    )
}

/// Variant of [`install_shim`] accepting an explicit `t3_state_dir` for deterministic unit tests.
pub fn install_shim_with_t3_state(
    data_dir: &Path,
    current_exe: &Path,
    t3_profile_arg: Option<T3ProfileSelection>,
    t3_state_dir: Option<&Path>,
) -> Result<ShimInstallResult, RuntimeError> {
    let clean_data_dir =
        normalize_path_best_effort(data_dir).map_err(|err| RuntimeError::ShimInstall {
            path: data_dir.to_path_buf(),
            message: format!("failed to normalize data_dir: {err}"),
        })?;

    let canon_exe = dunce::canonicalize(current_exe).map_err(|err| RuntimeError::ShimInstall {
        path: current_exe.to_path_buf(),
        message: format!("current executable not accessible: {err}"),
    })?;
    let exe_meta = fs::metadata(&canon_exe)?;
    if !exe_meta.is_file() {
        return Err(RuntimeError::ShimInstall {
            path: canon_exe,
            message: "current_exe must be a regular file".to_owned(),
        });
    }

    let bin_root = bin_dir(&clean_data_dir);
    fs::create_dir_all(&bin_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&bin_root, fs::Permissions::from_mode(0o700))?;
    }
    sweep_retired_shims(&bin_root);

    let shim_path = bin_root.join(shim_filename());
    let (link_kind, refreshed) = place_shim_binary(&shim_path, &canon_exe)?;

    let sidecar_path = bin_root.join(DATA_DIR_SIDECAR_FILENAME);
    let sidecar_payload = format!("{}\n", clean_data_dir.display());
    write_file_atomic_0600(&sidecar_path, sidecar_payload.as_bytes())?;

    let (t3_profile_dir, canonical_shared_root) = match t3_profile_arg {
        None => (None, None),
        Some(T3ProfileSelection::Explicit(explicit_dir)) => {
            let clean_profile = resolve_explicit_t3_profile(&explicit_dir)?;
            let shared_root = clean_profile.join(ANTIGRAVITY_APP_DATA_DIR);
            ensure_canonical_shared_root(&shared_root)?;
            (Some(clean_profile), Some(shared_root))
        }
        Some(T3ProfileSelection::Auto) => {
            let Some(state_dir) = t3_state_dir else {
                return Err(RuntimeError::ShimInstall {
                    path: clean_data_dir,
                    message: "unable to determine T3 Code state directory for --t3-profile auto"
                        .to_owned(),
                });
            };
            let detected = detect_single_t3_profile_dir(state_dir)?.ok_or_else(|| {
                RuntimeError::ShimInstall {
                    path: state_dir.join("providers").join("antigravity"),
                    message: "no T3 Antigravity profile found; pass --t3-profile <dir> explicitly"
                        .to_owned(),
                }
            })?;
            let shared_root = detected.join(ANTIGRAVITY_APP_DATA_DIR);
            ensure_canonical_shared_root(&shared_root)?;
            (Some(detected), Some(shared_root))
        }
    };

    Ok(ShimInstallResult {
        shim_path,
        sidecar_path,
        data_dir: clean_data_dir,
        link_kind,
        refreshed,
        t3_profile_dir,
        canonical_shared_root,
    })
}

/// Best-effort cleanup of stale rename-aside shim binaries (`.agy.exe.old-*` / `.agy.old-*`)
/// left behind on Windows when an older running shim could not be deleted in place.
///
/// Never follows symlinks or reparse points and ignores sharing violations for processes that are
/// still tearing down.
pub fn sweep_retired_shims(bin_root: &Path) {
    let Ok(entries) = fs::read_dir(bin_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".agy.exe.old-") && !name.starts_with(".agy.old-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_symlink()
            && !is_reparse_or_symlink(&path)
            && meta.file_type().is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Checks if `<data_dir>/bin/agy[.exe]` exists and has stale content relative to `current_exe`
/// (e.g. after upgrading a copied shim), refreshing it in place when needed.
pub fn ensure_shim_refreshed(data_dir: &Path, current_exe: &Path) -> Result<bool, RuntimeError> {
    let bin_root = bin_dir(data_dir);
    sweep_retired_shims(&bin_root);
    let shim_path = bin_root.join(shim_filename());
    if fs::symlink_metadata(&shim_path).is_err() {
        return Ok(false);
    }
    let canon_exe = dunce::canonicalize(current_exe).map_err(|err| RuntimeError::ShimInstall {
        path: current_exe.to_path_buf(),
        message: format!("current executable not accessible: {err}"),
    })?;
    let (_, refreshed) = place_shim_binary(&shim_path, &canon_exe)?;
    Ok(refreshed)
}

fn resolve_explicit_t3_profile(dir: &Path) -> Result<PathBuf, RuntimeError> {
    if is_reparse_or_symlink(dir) {
        return Err(RuntimeError::ShimInstall {
            path: dir.to_path_buf(),
            message: "t3_profile_dir must be a real directory, not a symlink or junction"
                .to_owned(),
        });
    }
    let meta = fs::symlink_metadata(dir).map_err(|err| RuntimeError::ShimInstall {
        path: dir.to_path_buf(),
        message: format!("t3_profile_dir does not exist or is unreadable: {err}"),
    })?;
    if !meta.file_type().is_dir() {
        return Err(RuntimeError::ShimInstall {
            path: dir.to_path_buf(),
            message: "t3_profile_dir must be a directory".to_owned(),
        });
    }
    dunce::canonicalize(dir).map_err(|err| RuntimeError::ShimInstall {
        path: dir.to_path_buf(),
        message: format!("failed to canonicalize t3_profile_dir: {err}"),
    })
}

fn place_shim_binary(
    shim_path: &Path,
    canon_exe: &Path,
) -> Result<(ShimLinkKind, bool), RuntimeError> {
    let mut refreshed = false;

    if let Ok(existing_meta) = fs::symlink_metadata(shim_path) {
        // Guard against replacing the running executable with itself when invoked via shim.
        if let Ok(canon_shim) = dunce::canonicalize(shim_path)
            && paths_equal_platform(&canon_shim, canon_exe)
        {
            return Ok((ShimLinkKind::AlreadyCurrent, false));
        }

        let is_up_to_date = if is_reparse_or_symlink(shim_path) {
            dunce::canonicalize(shim_path)
                .map(|t| paths_equal_platform(&t, canon_exe))
                .unwrap_or(false)
        } else if existing_meta.file_type().is_file() {
            // Size-gate before hashing so large executables are never hashed on every refresh
            // when a cheap `stat` already proves they differ.
            existing_meta.len() == fs::metadata(canon_exe).map(|m| m.len()).unwrap_or(0)
                && matches!(
                    (
                        agy_proxy_core::compute_executable_fingerprint(shim_path),
                        agy_proxy_core::compute_executable_fingerprint(canon_exe)
                    ),
                    (Ok(a), Ok(b)) if a == b
                )
        } else {
            false
        };

        if is_up_to_date {
            return Ok((ShimLinkKind::AlreadyCurrent, false));
        }

        remove_or_retire_stale_shim(shim_path, &existing_meta)?;
        refreshed = true;
    }

    let kind = create_shim_link_or_copy(shim_path, canon_exe)?;
    Ok((kind, refreshed))
}

fn remove_or_retire_stale_shim(shim_path: &Path, meta: &fs::Metadata) -> Result<(), RuntimeError> {
    if meta.file_type().is_dir() && !is_reparse_or_symlink(shim_path) {
        fs::remove_dir(shim_path).map_err(|err| RuntimeError::ShimInstall {
            path: shim_path.to_path_buf(),
            message: format!("existing directory at shim path could not be removed: {err}"),
        })?;
        return Ok(());
    }

    #[cfg(windows)]
    {
        if junction::exists(shim_path).unwrap_or(false) {
            junction::delete(shim_path)?;
            fs::remove_dir(shim_path)?;
            return Ok(());
        }
        if meta.file_type().is_symlink() && fs::remove_dir(shim_path).is_ok() {
            return Ok(());
        }
    }

    match fs::remove_file(shim_path) {
        Ok(()) => Ok(()),
        Err(err) => {
            // On Windows, a currently running copy cannot be deleted directly, but CAN be renamed aside.
            let Some(parent) = shim_path.parent() else {
                return Err(RuntimeError::ShimInstall {
                    path: shim_path.to_path_buf(),
                    message: format!("failed to replace stale shim: {err}"),
                });
            };
            let retired = parent.join(format!(
                ".{}.old-{}",
                shim_filename(),
                Uuid::new_v4().simple()
            ));
            fs::rename(shim_path, &retired).map_err(|rename_err| RuntimeError::ShimInstall {
                path: shim_path.to_path_buf(),
                message: format!(
                    "failed to remove ({err}) or rename aside ({rename_err}) stale shim"
                ),
            })?;
            Ok(())
        }
    }
}

fn create_shim_link_or_copy(
    shim_path: &Path,
    canon_exe: &Path,
) -> Result<ShimLinkKind, RuntimeError> {
    #[cfg(windows)]
    {
        if fs::hard_link(canon_exe, shim_path).is_ok() {
            return Ok(ShimLinkKind::HardLink);
        }
        if std::os::windows::fs::symlink_file(canon_exe, shim_path).is_ok() {
            return Ok(ShimLinkKind::Symlink);
        }
        fs::copy(canon_exe, shim_path).map_err(|err| RuntimeError::ShimInstall {
            path: shim_path.to_path_buf(),
            message: format!("failed to hardlink, symlink, or copy shim executable: {err}"),
        })?;
        Ok(ShimLinkKind::Copy)
    }
    #[cfg(unix)]
    {
        if std::os::unix::fs::symlink(canon_exe, shim_path).is_ok() {
            return Ok(ShimLinkKind::Symlink);
        }
        if fs::hard_link(canon_exe, shim_path).is_ok() {
            return Ok(ShimLinkKind::HardLink);
        }
        fs::copy(canon_exe, shim_path).map_err(|err| RuntimeError::ShimInstall {
            path: shim_path.to_path_buf(),
            message: format!("failed to symlink, hardlink, or copy shim executable: {err}"),
        })?;
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(shim_path, fs::Permissions::from_mode(0o755))?;
        Ok(ShimLinkKind::Copy)
    }
}

fn is_64_lowercase_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_core::SHARED_ANTIGRAVITY_SUBDIRS;

    #[test]
    fn install_shim_creates_executable_sidecar_and_refreshes_stale_copy() {
        let root = tempfile::tempdir().expect("tempdir");
        let data_dir = root.path().join("data");
        let exe_v1 = root.path().join("agy-acp-proxy-v1.bin");
        let exe_v2 = root.path().join("agy-acp-proxy-v2.bin");
        fs::write(&exe_v1, b"proxy-v1-bytes").expect("write v1");
        fs::write(&exe_v2, b"proxy-v2-bytes-updated").expect("write v2");

        let res1 = install_shim_with_t3_state(&data_dir, &exe_v1, None, None).expect("install v1");
        assert!(res1.shim_path.is_file());
        assert_eq!(res1.shim_path.file_name().unwrap(), shim_filename());
        assert!(!res1.refreshed);

        let sidecar_content = fs::read_to_string(&res1.sidecar_path).expect("read sidecar");
        assert_eq!(
            PathBuf::from(sidecar_content.trim()),
            normalize_path_best_effort(&data_dir).unwrap()
        );
        assert_eq!(
            agy_proxy_core::read_sidecar_data_dir(res1.shim_path.parent().unwrap()),
            Some(normalize_path_best_effort(&data_dir).unwrap())
        );

        // Re-running with identical v1 reports AlreadyCurrent.
        let res_same =
            install_shim_with_t3_state(&data_dir, &exe_v1, None, None).expect("re-install v1");
        assert_eq!(res_same.link_kind, ShimLinkKind::AlreadyCurrent);
        assert!(!res_same.refreshed);

        // Upgrading to v2 refreshes the shim automatically!
        // Note: if v1 was hardlinked, overwriting exe_v1 isn't v2; here exe_v2 is a different file
        // so the bounded fingerprint differs and triggers refresh.
        let res2 = install_shim_with_t3_state(&data_dir, &exe_v2, None, None).expect("install v2");
        assert!(res2.refreshed);
        assert_eq!(
            agy_proxy_core::compute_executable_fingerprint(&res2.shim_path).unwrap(),
            agy_proxy_core::compute_executable_fingerprint(&exe_v2).unwrap()
        );
    }

    #[test]
    fn install_shim_t3_profile_auto_detection_and_shared_dir_setup_never_writes_mcp_or_hooks() {
        let root = tempfile::tempdir().expect("tempdir");
        let data_dir = root.path().join("data");
        let t3_state = root.path().join("t3-state");
        let exe = root.path().join("proxy.bin");
        fs::write(&exe, b"proxy-bin").expect("write exe");

        // 0 profiles -> fails cleanly.
        let err_none = install_shim_with_t3_state(
            &data_dir,
            &exe,
            Some(T3ProfileSelection::Auto),
            Some(&t3_state),
        )
        .expect_err("0 profiles must fail");
        assert!(matches!(err_none, RuntimeError::ShimInstall { .. }));

        // 1 profile -> succeeds, creates canonical shared subdirs, NEVER writes config/mcp_config.json or hooks.json.
        let prof1 = t3_state
            .join("providers")
            .join("antigravity")
            .join("a".repeat(64));
        fs::create_dir_all(&prof1).expect("mkdir prof1");

        let res = install_shim_with_t3_state(
            &data_dir,
            &exe,
            Some(T3ProfileSelection::Auto),
            Some(&t3_state),
        )
        .expect("auto detect single profile");
        assert_eq!(
            res.t3_profile_dir,
            Some(dunce::canonicalize(&prof1).unwrap())
        );
        assert_eq!(
            res.canonical_shared_root,
            Some(
                dunce::canonicalize(&prof1)
                    .unwrap()
                    .join(ANTIGRAVITY_APP_DATA_DIR)
            )
        );
        for sub in SHARED_ANTIGRAVITY_SUBDIRS {
            assert!(prof1.join(ANTIGRAVITY_APP_DATA_DIR).join(sub).is_dir());
        }
        assert!(!prof1.join("config").join("mcp_config.json").exists());
        assert!(!prof1.join("config").join("hooks.json").exists());

        // 2 profiles -> ambiguous error on Auto, Explicit succeeds.
        let prof2 = t3_state
            .join("providers")
            .join("antigravity")
            .join("b".repeat(64));
        fs::create_dir_all(&prof2).expect("mkdir prof2");

        let err_multi = install_shim_with_t3_state(
            &data_dir,
            &exe,
            Some(T3ProfileSelection::Auto),
            Some(&t3_state),
        )
        .expect_err("multiple profiles must be rejected for auto");
        assert!(matches!(err_multi, RuntimeError::ShimInstall { .. }));

        let res_explicit = install_shim_with_t3_state(
            &data_dir,
            &exe,
            Some(T3ProfileSelection::Explicit(prof2.clone())),
            Some(&t3_state),
        )
        .expect("explicit profile succeeds");
        assert_eq!(
            res_explicit.t3_profile_dir,
            Some(dunce::canonicalize(&prof2).unwrap())
        );
    }

    #[test]
    fn expand_tilde_handles_home_prefixes_whitespace_and_missing_home() {
        let home = PathBuf::from("/fake/home");
        assert_eq!(expand_tilde("  ~  ", Some(&home)), home);
        assert_eq!(
            expand_tilde("~/custom/t3", Some(&home)),
            home.join("custom/t3")
        );
        assert_eq!(
            expand_tilde(" ~\\custom\\t3 ", Some(&home)),
            home.join("custom\\t3")
        );
        assert_eq!(expand_tilde("~/", Some(&home)), home);
        assert_eq!(expand_tilde("~\\", Some(&home)), home);
        assert_eq!(
            expand_tilde("~other/dir", Some(&home)),
            PathBuf::from("~other/dir")
        );
        assert_eq!(expand_tilde("~/custom", None), PathBuf::from("~/custom"));
        assert_eq!(
            expand_tilde(" /abs/path ", Some(&home)),
            PathBuf::from("/abs/path")
        );
    }

    #[test]
    fn default_and_detect_t3_state_dir_with_env_overrides_and_fallbacks() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        fs::create_dir_all(&home).expect("mkdir home");

        // No T3 installation anywhere: default falls back to ~/.t3/userdata, detect returns None.
        assert_eq!(
            default_t3_state_dir_with(None, None, Some(&home)),
            Some(home.join(".t3").join("userdata"))
        );
        assert_eq!(
            detect_installed_t3_state_dir_with(None, None, Some(&home)),
            None
        );

        // Whitespace-only env vars are ignored.
        assert_eq!(
            default_t3_state_dir_with(Some("   "), Some("\t\n"), Some(&home)),
            Some(home.join(".t3").join("userdata"))
        );
        assert_eq!(
            detect_installed_t3_state_dir_with(Some("   "), Some("  "), Some(&home)),
            None
        );

        // T3CODE_HOME with leading ~/ expansion appends userdata.
        let custom_t3_home = home.join("custom-t3");
        let custom_userdata = custom_t3_home.join("userdata");
        assert_eq!(
            default_t3_state_dir_with(None, Some(" ~/custom-t3 "), Some(&home)),
            Some(custom_userdata.clone())
        );
        // Before directory exists, detect returns None; once created, detect returns Some.
        assert_eq!(
            detect_installed_t3_state_dir_with(None, Some("~/custom-t3"), Some(&home)),
            None
        );
        fs::create_dir_all(&custom_userdata).expect("mkdir custom userdata");
        assert_eq!(
            detect_installed_t3_state_dir_with(None, Some("~/custom-t3"), Some(&home)),
            Some(custom_userdata)
        );

        // T3CODE_STATE_DIR takes precedence over T3CODE_HOME and expands ~/.
        let explicit_state = home.join("explicit-state");
        assert_eq!(
            default_t3_state_dir_with(Some("~/explicit-state"), Some("~/custom-t3"), Some(&home)),
            Some(explicit_state.clone())
        );
        assert_eq!(
            detect_installed_t3_state_dir_with(
                Some("~/explicit-state"),
                Some("~/custom-t3"),
                Some(&home)
            ),
            None
        );
        fs::create_dir_all(&explicit_state).expect("mkdir explicit state");
        assert_eq!(
            detect_installed_t3_state_dir_with(
                Some("~/explicit-state"),
                Some("~/custom-t3"),
                Some(&home)
            ),
            Some(explicit_state)
        );

        // Dev fallback when ~/.t3/dev has an installation marker (statev2.sqlite) and userdata does not.
        let dev_dir = home.join(".t3").join("dev");
        fs::create_dir_all(&dev_dir).expect("mkdir dev");
        fs::write(dev_dir.join("statev2.sqlite"), b"").expect("write sqlite marker");
        assert!(t3_state_dir_has_installation(&dev_dir));
        assert_eq!(
            default_t3_state_dir_with(None, None, Some(&home)),
            Some(dev_dir.clone())
        );
        assert_eq!(
            detect_installed_t3_state_dir_with(None, None, Some(&home)),
            Some(dev_dir)
        );

        // Fresh T3 install with settings.json only (no providers/antigravity yet) in userdata wins over dev.
        let userdata_dir = home.join(".t3").join("userdata");
        fs::create_dir_all(&userdata_dir).expect("mkdir userdata");
        fs::write(userdata_dir.join("settings.json"), b"{}").expect("write settings.json");
        assert!(t3_state_dir_has_installation(&userdata_dir));
        assert_eq!(
            default_t3_state_dir_with(None, None, Some(&home)),
            Some(userdata_dir.clone())
        );
        assert_eq!(
            detect_installed_t3_state_dir_with(None, None, Some(&home)),
            Some(userdata_dir)
        );
    }

    #[test]
    fn sweep_retired_shims_removes_stale_old_files_without_touching_active_shim_or_sidecar() {
        let root = tempfile::tempdir().expect("tempdir");
        let missing_bin = root.path().join("missing-bin");
        // Missing bin_root is safely ignored.
        sweep_retired_shims(&missing_bin);

        let data_dir = root.path().join("data");
        let bin_root = bin_dir(&data_dir);
        fs::create_dir_all(&bin_root).expect("mkdir bin_root");

        let stale_win = bin_root.join(".agy.exe.old-11111111");
        let stale_unix = bin_root.join(".agy.old-22222222");
        let unrelated = bin_root.join(".other.old-33333333");
        let sidecar = bin_root.join(DATA_DIR_SIDECAR_FILENAME);
        fs::write(&stale_win, b"old-win").expect("write stale win");
        fs::write(&stale_unix, b"old-unix").expect("write stale unix");
        fs::write(&unrelated, b"keep-me").expect("write unrelated");
        fs::write(&sidecar, b"/some/data\n").expect("write sidecar");

        // ensure_shim_refreshed sweeps stale `.old-*` even when active shim is absent.
        let dummy_exe = root.path().join("proxy.bin");
        fs::write(&dummy_exe, b"proxy").expect("write dummy exe");
        let refreshed =
            ensure_shim_refreshed(&data_dir, &dummy_exe).expect("ensure_shim_refreshed");
        assert!(!refreshed);
        assert!(!stale_win.exists());
        assert!(!stale_unix.exists());
        assert!(unrelated.is_file());
        assert!(sidecar.is_file());

        // Also swept during install_shim_with_t3_state without touching the installed shim or sidecar.
        let stale_again = bin_root.join(".agy.exe.old-44444444");
        fs::write(&stale_again, b"old-again").expect("write stale again");
        let res = install_shim_with_t3_state(&data_dir, &dummy_exe, None, None).expect("install");
        assert!(!stale_again.exists());
        assert!(res.shim_path.is_file());
        assert!(res.sidecar_path.is_file());
        assert!(unrelated.is_file());
    }
}
