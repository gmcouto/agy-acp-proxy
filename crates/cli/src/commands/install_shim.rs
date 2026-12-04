//! `agy-acp-proxy install-shim [--t3-profile <dir|auto>]` command handler.

use std::fs;
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, AccountRecord, DaemonSettingsPatch, IpcClientRole, IpcRequest,
    IpcResponse, OAUTH_TOKEN_FILENAME, SENTINEL_TOKEN_CONTENT, SHARED_ANTIGRAVITY_SUBDIRS,
    normalize_path_best_effort,
};
use agy_proxy_ipc::{DaemonLockGuard, IpcError, RuntimePaths, SpawnLockGuard, is_daemon_lock_held};
use agy_proxy_runtime::{
    SentinelSyncOutcome, ShimInstallResult, ShimLinkKind, T3ProfileSelection, default_t3_state_dir,
    default_user_gemini_dir, detect_single_t3_profile_dir, ensure_canonical_shared_root,
    install_shim_with_t3_state, provision_account_home, sync_t3_sentinel,
};
use agy_proxy_storage::StorageHandle;
use anyhow::Context as _;
use serde::Serialize;

use crate::cli::InstallShimArgs;
use crate::common::{
    DEFAULT_CLI_IPC_TIMEOUT, resolve_effective_data_dir, send_ipc, try_connect_running_daemon,
};

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct InstallShimOutput {
    pub(crate) shim_path: PathBuf,
    pub(crate) sidecar_path: PathBuf,
    pub(crate) data_dir: PathBuf,
    pub(crate) link_kind: String,
    pub(crate) refreshed: bool,
    pub(crate) t3_profile_dir: Option<PathBuf>,
    pub(crate) canonical_shared_root: Option<PathBuf>,
    pub(crate) sentinel_synced: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SentinelMarkerState {
    Absent,
    Sentinel,
    UserTokenOrOther,
}

/// Runs `agy-acp-proxy install-shim [--t3-profile <dir|auto>]`.
pub async fn run(args: InstallShimArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let json = args.json;
    let current_exe =
        std::env::current_exe().context("failed to determine current agy-acp-proxy executable")?;
    let output = run_with_options(args, data_dir, &current_exe, None).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Installed shim:    {}", output.shim_path.display());
        println!(
            "Shim link mode:    {}{}",
            output.link_kind,
            if output.refreshed { " (refreshed)" } else { "" }
        );
        println!("Data dir sidecar:  {}", output.sidecar_path.display());
        println!("Resolved data dir: {}", output.data_dir.display());
        if let Some(profile) = &output.t3_profile_dir {
            println!("T3 profile dir:    {}", profile.display());
        }
        if let Some(shared) = &output.canonical_shared_root {
            println!("Shared root:       {}", shared.display());
        }
        if let Some(sentinel) = &output.sentinel_synced {
            println!("Drop-In sentinel:  {sentinel}");
        }
    }

    Ok(())
}

pub(crate) async fn run_with_options(
    args: InstallShimArgs,
    data_dir: Option<&Path>,
    reference_exe: &Path,
    t3_state_override: Option<&Path>,
) -> anyhow::Result<InstallShimOutput> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;
    let selection = parse_t3_profile_selection(args.t3_profile.as_deref());

    let exe_check = reference_exe.to_path_buf();
    tokio::task::spawn_blocking(move || validate_reference_executable(&exe_check)).await??;

    let Some(sel) = selection else {
        let data_dir_clone = resolved_data_dir.clone();
        let exe_clone = reference_exe.to_path_buf();
        let t3_state_clone = t3_state_override.map(Path::to_path_buf);
        let installed = tokio::task::spawn_blocking(move || {
            install_shim_with_t3_state(&data_dir_clone, &exe_clone, None, t3_state_clone.as_deref())
        })
        .await??;
        return Ok(build_output(installed, None));
    };

    // Resolve and validate `t3_profile` / `canonical_shared_root` BEFORE creating
    // `<t3_profile>/antigravity-acp` subdirectories or writing shim/settings changes.
    let data_dir_for_precheck = resolved_data_dir.clone();
    let t3_state_for_resolve = t3_state_override.map(Path::to_path_buf);
    let (candidate_t3, candidate_shared) = tokio::task::spawn_blocking(move || {
        let resolved_t3 = resolve_candidate_t3_profile(sel, t3_state_for_resolve.as_deref())?;
        let shared = resolved_t3.join(ANTIGRAVITY_APP_DATA_DIR);
        validate_t3_profile_filesystem_and_data_dir(&resolved_t3, &shared, &data_dir_for_precheck)?;
        Ok::<_, anyhow::Error>((resolved_t3, shared))
    })
    .await??;

    let runtime_paths = RuntimePaths::resolve(&resolved_data_dir)?;
    let (installed, sentinel_synced) = if is_daemon_lock_held(&runtime_paths)? {
        apply_t3_profile_online(
            &runtime_paths,
            &resolved_data_dir,
            reference_exe,
            t3_state_override,
            &candidate_t3,
            &candidate_shared,
        )
        .await?
    } else {
        apply_t3_profile_offline_or_fallback(
            &runtime_paths,
            &resolved_data_dir,
            reference_exe,
            t3_state_override,
            &candidate_t3,
            &candidate_shared,
        )
        .await?
    };

    Ok(build_output(installed, sentinel_synced))
}

fn parse_t3_profile_selection(raw: Option<&str>) -> Option<T3ProfileSelection> {
    raw.map(|value| {
        if value.trim().eq_ignore_ascii_case("auto") {
            T3ProfileSelection::Auto
        } else {
            T3ProfileSelection::Explicit(PathBuf::from(value.trim()))
        }
    })
}

fn build_output(
    installed: ShimInstallResult,
    sentinel_synced: Option<SentinelSyncOutcome>,
) -> InstallShimOutput {
    InstallShimOutput {
        shim_path: installed.shim_path,
        sidecar_path: installed.sidecar_path,
        data_dir: installed.data_dir,
        link_kind: format_link_kind(installed.link_kind).to_owned(),
        refreshed: installed.refreshed,
        t3_profile_dir: installed.t3_profile_dir,
        canonical_shared_root: installed.canonical_shared_root,
        sentinel_synced: sentinel_synced.map(|s| format_sentinel_outcome(s).to_owned()),
    }
}

fn validate_reference_executable(reference_exe: &Path) -> anyhow::Result<()> {
    let canon = dunce::canonicalize(reference_exe).with_context(|| {
        format!(
            "current executable '{}' is not accessible",
            reference_exe.display()
        )
    })?;
    let meta = fs::metadata(&canon)?;
    if !meta.is_file() {
        anyhow::bail!("current_exe '{}' must be a regular file", canon.display());
    }
    Ok(())
}

fn resolve_candidate_t3_profile(
    selection: T3ProfileSelection,
    t3_state_override: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    match selection {
        T3ProfileSelection::Explicit(explicit_dir) => {
            let raw_t3 = strip_trailing_separators(&explicit_dir);
            if is_reparse_or_symlink(&raw_t3) {
                anyhow::bail!("t3_profile_dir must be a real directory, not a symlink or junction");
            }
            let meta = fs::symlink_metadata(&raw_t3).with_context(|| {
                format!(
                    "t3_profile_dir '{}' does not exist or is unreadable",
                    raw_t3.display()
                )
            })?;
            if !meta.file_type().is_dir() {
                anyhow::bail!("t3_profile_dir '{}' must be a directory", raw_t3.display());
            }
            dunce::canonicalize(&raw_t3).with_context(|| {
                format!(
                    "failed to canonicalize t3_profile_dir '{}'",
                    raw_t3.display()
                )
            })
        }
        T3ProfileSelection::Auto => {
            let state_dir = t3_state_override
                .map(Path::to_path_buf)
                .or_else(default_t3_state_dir)
                .context("unable to determine T3 Code state directory for --t3-profile auto")?;
            let detected = detect_single_t3_profile_dir(&state_dir)?
                .context("no T3 Antigravity profile found; pass --t3-profile <dir> explicitly")?;
            Ok(detected)
        }
    }
}

async fn apply_t3_profile_offline_or_fallback(
    runtime_paths: &RuntimePaths,
    data_dir: &Path,
    reference_exe: &Path,
    t3_state_override: Option<&Path>,
    candidate_t3: &Path,
    candidate_shared: &Path,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let spawn_lock = SpawnLockGuard::acquire(runtime_paths, DEFAULT_CLI_IPC_TIMEOUT).await?;
    match DaemonLockGuard::acquire(runtime_paths) {
        Ok(daemon_lock) => {
            apply_t3_profile_settings_offline(
                spawn_lock,
                daemon_lock,
                data_dir,
                reference_exe,
                t3_state_override,
                candidate_t3,
                candidate_shared,
            )
            .await
        }
        Err(IpcError::DaemonAlreadyRunning) => {
            drop(spawn_lock);
            apply_t3_profile_online(
                runtime_paths,
                data_dir,
                reference_exe,
                t3_state_override,
                candidate_t3,
                candidate_shared,
            )
            .await
        }
        Err(err) => Err(err.into()),
    }
}

async fn apply_t3_profile_online(
    runtime_paths: &RuntimePaths,
    data_dir: &Path,
    reference_exe: &Path,
    t3_state_override: Option<&Path>,
    candidate_t3: &Path,
    candidate_shared: &Path,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let Some(conn) = try_connect_running_daemon(runtime_paths, IpcClientRole::Cli).await? else {
        anyhow::bail!(
            "daemon lock is held at '{}', but IPC is unreachable; stop the daemon or retry shortly",
            runtime_paths.daemon_lock.display()
        );
    };

    let existing_accounts = match send_ipc(
        &conn.client,
        IpcRequest::ListAccounts,
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Accounts(summaries) => summaries
            .into_iter()
            .map(|summary| summary.record)
            .collect::<Vec<_>>(),
        other => anyhow::bail!("unexpected daemon response to ListAccounts: {other:?}"),
    };

    let t3_for_check = candidate_t3.to_path_buf();
    let shared_for_check = candidate_shared.to_path_buf();
    let data_dir_for_check = data_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        validate_t3_profile_all(
            &t3_for_check,
            &shared_for_check,
            &data_dir_for_check,
            &existing_accounts,
        )
    })
    .await??;

    let token_path = candidate_t3
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    let token_path_pre = token_path.clone();
    let pre_sentinel_state =
        tokio::task::spawn_blocking(move || inspect_sentinel_marker_state(&token_path_pre)).await?;

    let patch = DaemonSettingsPatch {
        t3_profile_dir: Some(Some(candidate_t3.to_path_buf())),
        canonical_shared_root: Some(candidate_shared.to_path_buf()),
        ..Default::default()
    };
    match send_ipc(
        &conn.client,
        IpcRequest::UpdateSettings { patch },
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Settings(_) => {}
        other => anyhow::bail!("unexpected daemon response to UpdateSettings: {other:?}"),
    }

    match send_ipc(
        &conn.client,
        IpcRequest::SyncDropInSentinel,
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Ok => {}
        other => anyhow::bail!("unexpected daemon response to SyncDropInSentinel: {other:?}"),
    }

    let data_dir_clone = data_dir.to_path_buf();
    let exe_clone = reference_exe.to_path_buf();
    let t3_explicit = candidate_t3.to_path_buf();
    let t3_state_clone = t3_state_override.map(Path::to_path_buf);
    let installed = tokio::task::spawn_blocking(move || {
        install_shim_with_t3_state(
            &data_dir_clone,
            &exe_clone,
            Some(T3ProfileSelection::Explicit(t3_explicit)),
            t3_state_clone.as_deref(),
        )
    })
    .await??;

    let updated_accounts = match send_ipc(
        &conn.client,
        IpcRequest::ListAccounts,
        DEFAULT_CLI_IPC_TIMEOUT,
    )
    .await?
    {
        IpcResponse::Accounts(summaries) => summaries,
        other => anyhow::bail!("unexpected daemon response to ListAccounts: {other:?}"),
    };
    let has_authenticated = updated_accounts
        .iter()
        .any(|acc| acc.record.enabled && acc.record.auth_status.is_authenticated());

    let post_sentinel_state =
        tokio::task::spawn_blocking(move || inspect_sentinel_marker_state(&token_path)).await?;

    let sentinel_outcome =
        derive_online_sentinel_outcome(pre_sentinel_state, post_sentinel_state, has_authenticated);

    Ok((installed, Some(sentinel_outcome)))
}

async fn apply_t3_profile_settings_offline(
    spawn_lock: SpawnLockGuard,
    daemon_lock: DaemonLockGuard,
    data_dir: &Path,
    reference_exe: &Path,
    t3_state_override: Option<&Path>,
    candidate_t3: &Path,
    candidate_shared: &Path,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let db_path = data_dir.join("proxy.db");
    let storage = match StorageHandle::open(&db_path).await {
        Ok(storage) => storage,
        Err(err) => {
            drop(daemon_lock);
            drop(spawn_lock);
            return Err(err.into());
        }
    };

    let res = apply_t3_profile_with_storage(
        &storage,
        data_dir,
        reference_exe,
        t3_state_override,
        candidate_t3,
        candidate_shared,
    )
    .await;
    let close_res = storage.close().await;

    // Keep both IPC locks held strictly until `storage.close().await` completes.
    drop(daemon_lock);
    drop(spawn_lock);

    let outcome = res?;
    close_res?;
    Ok(outcome)
}

async fn apply_t3_profile_with_storage(
    storage: &StorageHandle,
    data_dir: &Path,
    reference_exe: &Path,
    t3_state_override: Option<&Path>,
    candidate_t3: &Path,
    candidate_shared: &Path,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let old_settings = storage.get_settings(data_dir).await?;
    let accounts = storage.list_accounts().await?;

    let t3_for_check = candidate_t3.to_path_buf();
    let shared_for_check = candidate_shared.to_path_buf();
    let data_dir_for_check = data_dir.to_path_buf();
    let accounts_for_check = accounts.clone();
    tokio::task::spawn_blocking(move || {
        validate_t3_profile_all(
            &t3_for_check,
            &shared_for_check,
            &data_dir_for_check,
            &accounts_for_check,
        )
    })
    .await??;

    // Validation succeeded BEFORE creating `<t3_profile>/antigravity-acp` subdirs or writing shim/DB.
    let data_dir_clone = data_dir.to_path_buf();
    let exe_clone = reference_exe.to_path_buf();
    let t3_explicit = candidate_t3.to_path_buf();
    let t3_state_clone = t3_state_override.map(Path::to_path_buf);
    let installed = tokio::task::spawn_blocking(move || {
        install_shim_with_t3_state(
            &data_dir_clone,
            &exe_clone,
            Some(T3ProfileSelection::Explicit(t3_explicit)),
            t3_state_clone.as_deref(),
        )
    })
    .await??;

    let patch = DaemonSettingsPatch {
        t3_profile_dir: Some(Some(candidate_t3.to_path_buf())),
        canonical_shared_root: Some(candidate_shared.to_path_buf()),
        ..Default::default()
    };
    let new_settings = storage.apply_settings_patch(data_dir, patch).await?;

    if let Some(old_t3) = old_settings.t3_profile_dir {
        let unchanged = new_settings
            .t3_profile_dir
            .as_deref()
            .is_some_and(|new_t3| paths_equal_platform(&old_t3, new_t3));
        if !unchanged {
            let _ = tokio::task::spawn_blocking(move || sync_t3_sentinel(&old_t3, false)).await;
        }
    }

    let shared_for_init = new_settings.canonical_shared_root.clone();
    let accounts_for_reprovision = accounts.clone();
    let user_gemini = default_user_gemini_dir();
    let has_authenticated = accounts
        .iter()
        .any(|acc| acc.enabled && acc.auth_status.is_authenticated());
    let t3_for_sentinel = candidate_t3.to_path_buf();

    let sentinel_outcome =
        tokio::task::spawn_blocking(move || -> anyhow::Result<SentinelSyncOutcome> {
            ensure_canonical_shared_root(&shared_for_init)?;
            for account in &accounts_for_reprovision {
                provision_account_home(
                    &account.gemini_home,
                    &shared_for_init,
                    user_gemini.as_deref(),
                )?;
            }
            let outcome = sync_t3_sentinel(&t3_for_sentinel, has_authenticated)?;
            Ok(outcome)
        })
        .await??;

    Ok((installed, Some(sentinel_outcome)))
}

fn validate_t3_profile_all(
    t3_profile: &Path,
    shared_root: &Path,
    data_dir: &Path,
    accounts: &[AccountRecord],
) -> anyhow::Result<()> {
    validate_t3_profile_filesystem_and_data_dir(t3_profile, shared_root, data_dir)?;
    validate_canonical_shared_root(shared_root, accounts)?;
    validate_t3_profile_not_account_home(t3_profile, accounts)?;
    Ok(())
}

fn validate_t3_profile_filesystem_and_data_dir(
    t3_profile: &Path,
    shared_root: &Path,
    data_dir: &Path,
) -> anyhow::Result<()> {
    validate_t3_profile_not_overlapping_data_dir(t3_profile, shared_root, data_dir)?;
    validate_t3_profile_separation(t3_profile, shared_root)?;
    validate_canonical_shared_root(shared_root, &[])?;
    Ok(())
}

fn validate_t3_profile_not_overlapping_data_dir(
    t3_profile: &Path,
    shared_root: &Path,
    data_dir: &Path,
) -> anyhow::Result<()> {
    let raw_t3 = strip_trailing_separators(t3_profile);
    let norm_t3 = normalize_path_best_effort(&raw_t3).unwrap_or(raw_t3);
    let raw_shared = strip_trailing_separators(shared_root);
    let norm_shared = normalize_path_best_effort(&raw_shared).unwrap_or(raw_shared);
    let raw_data_dir = strip_trailing_separators(data_dir);
    let norm_data_dir = normalize_path_best_effort(&raw_data_dir).unwrap_or(raw_data_dir);

    if paths_overlap(&norm_t3, &norm_data_dir) || paths_overlap(&norm_shared, &norm_data_dir) {
        anyhow::bail!(
            "t3_profile_dir / canonical_shared_root must remain strictly separate from proxy data_dir '{}'",
            norm_data_dir.display()
        );
    }
    Ok(())
}

fn validate_canonical_shared_root(
    shared_root: &Path,
    accounts: &[AccountRecord],
) -> anyhow::Result<()> {
    let raw_shared = strip_trailing_separators(shared_root);
    ensure_existing_real_dir(&raw_shared, "canonical_shared_root")?;
    if fs::symlink_metadata(&raw_shared).is_ok() {
        for sub in SHARED_ANTIGRAVITY_SUBDIRS {
            let sub_path = raw_shared.join(sub);
            ensure_existing_real_dir(
                &sub_path,
                &format!("canonical_shared_root subdirectory '{sub}'"),
            )?;
        }
    }

    let norm_shared = normalize_path_best_effort(&raw_shared).unwrap_or(raw_shared);
    for acc in accounts {
        let norm_home = normalize_path_best_effort(&acc.gemini_home)
            .unwrap_or_else(|_| acc.gemini_home.clone());
        let norm_home_acp = norm_home.join(ANTIGRAVITY_APP_DATA_DIR);
        if paths_overlap(&norm_home, &norm_shared) || paths_overlap(&norm_home_acp, &norm_shared) {
            anyhow::bail!(
                "canonical_shared_root must remain strictly separate from account '{}' home directory",
                acc.id
            );
        }
    }
    Ok(())
}

fn validate_t3_profile_not_account_home(
    t3_profile: &Path,
    accounts: &[AccountRecord],
) -> anyhow::Result<()> {
    let raw_t3 = strip_trailing_separators(t3_profile);
    let norm_t3 = normalize_path_best_effort(&raw_t3).unwrap_or(raw_t3);
    for acc in accounts {
        let norm_home = normalize_path_best_effort(&acc.gemini_home)
            .unwrap_or_else(|_| acc.gemini_home.clone());
        if paths_overlap(&norm_home, &norm_t3) {
            anyhow::bail!(
                "t3_profile_dir must remain strictly separate from account '{}' home directory",
                acc.id
            );
        }
    }
    Ok(())
}

fn validate_t3_profile_separation(t3_profile_dir: &Path, shared_root: &Path) -> anyhow::Result<()> {
    let raw_t3 = strip_trailing_separators(t3_profile_dir);
    ensure_existing_real_dir(&raw_t3, "t3_profile_dir")?;
    let raw_t3_acp = raw_t3.join(ANTIGRAVITY_APP_DATA_DIR);
    ensure_existing_real_dir(&raw_t3_acp, "t3_profile_dir/antigravity-acp")?;

    let norm_t3 = normalize_path_best_effort(&raw_t3).unwrap_or(raw_t3);
    let raw_shared = strip_trailing_separators(shared_root);
    let norm_shared = normalize_path_best_effort(&raw_shared).unwrap_or(raw_shared);
    let norm_t3_acp = norm_t3.join(ANTIGRAVITY_APP_DATA_DIR);

    if paths_equal_platform(&norm_t3, &norm_shared)
        || path_starts_with_platform(&norm_t3, &norm_shared)
        || (path_starts_with_platform(&norm_shared, &norm_t3)
            && !paths_equal_platform(&norm_shared, &norm_t3_acp))
    {
        anyhow::bail!(
            "t3_profile_dir must be strictly separate from canonical_shared_root (except <t3_profile_dir>/antigravity-acp)"
        );
    }

    Ok(())
}

fn ensure_existing_real_dir(path: &Path, label: &str) -> anyhow::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_reparse_or_symlink(path) {
            anyhow::bail!("{label} must be a real directory, not a symlink or junction");
        }
        if !meta.file_type().is_dir() {
            anyhow::bail!("{label} must be a directory");
        }
    }
    Ok(())
}

fn strip_trailing_separators(path: &Path) -> PathBuf {
    let rebuilt: PathBuf = path.components().collect();
    if rebuilt.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        rebuilt
    }
}

fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
        if junction::exists(path).unwrap_or(false) {
            return true;
        }
    }
    false
}

fn inspect_sentinel_marker_state(token_path: &Path) -> SentinelMarkerState {
    let Ok(meta) = fs::symlink_metadata(token_path) else {
        return SentinelMarkerState::Absent;
    };
    if is_reparse_or_symlink(token_path) || !meta.file_type().is_file() {
        return SentinelMarkerState::UserTokenOrOther;
    }
    if meta.len() != SENTINEL_TOKEN_CONTENT.len() as u64 {
        return SentinelMarkerState::UserTokenOrOther;
    }
    match fs::read(token_path) {
        Ok(bytes) if bytes == SENTINEL_TOKEN_CONTENT.as_bytes() => SentinelMarkerState::Sentinel,
        _ => SentinelMarkerState::UserTokenOrOther,
    }
}

fn derive_online_sentinel_outcome(
    pre: SentinelMarkerState,
    post: SentinelMarkerState,
    has_authenticated: bool,
) -> SentinelSyncOutcome {
    match post {
        SentinelMarkerState::UserTokenOrOther => SentinelSyncOutcome::PreservedUserToken,
        SentinelMarkerState::Sentinel => {
            if has_authenticated && pre != SentinelMarkerState::Sentinel {
                SentinelSyncOutcome::Created
            } else {
                SentinelSyncOutcome::AlreadyPresent
            }
        }
        SentinelMarkerState::Absent => {
            if !has_authenticated && pre == SentinelMarkerState::Sentinel {
                SentinelSyncOutcome::Removed
            } else {
                SentinelSyncOutcome::AlreadyAbsent
            }
        }
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    path_starts_with_platform(a, b) || path_starts_with_platform(b, a)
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

fn path_starts_with_platform(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut p_comps = path.components();
        for pre_comp in prefix.components() {
            let Some(p_comp) = p_comps.next() else {
                return false;
            };
            if !p_comp
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&pre_comp.as_os_str().to_string_lossy())
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

fn format_link_kind(kind: ShimLinkKind) -> &'static str {
    match kind {
        ShimLinkKind::Symlink => "symlink",
        ShimLinkKind::HardLink => "hardlink",
        ShimLinkKind::Copy => "copy",
        ShimLinkKind::AlreadyCurrent => "already_current",
    }
}

fn format_sentinel_outcome(outcome: SentinelSyncOutcome) -> &'static str {
    match outcome {
        SentinelSyncOutcome::Created => "created",
        SentinelSyncOutcome::AlreadyPresent => "already_present",
        SentinelSyncOutcome::Removed => "removed",
        SentinelSyncOutcome::AlreadyAbsent => "already_absent",
        SentinelSyncOutcome::PreservedUserToken => "preserved_user_token",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_proxy_core::{AccountId, AuthStatus, bin_dir, resolve_mock_agy_bin};
    use agy_proxy_daemon::{DaemonConfig, DaemonService};
    use agy_proxy_runtime::shim_filename;
    use chrono::Utc;
    use tempfile::TempDir;

    fn create_test_dir_link(link_path: &Path, target_path: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target_path, link_path).expect("create symlink");
        #[cfg(windows)]
        junction::create(target_path, link_path).expect("create NTFS junction");
    }

    fn remove_test_dir_link(link_path: &Path) {
        #[cfg(windows)]
        {
            let _ = junction::delete(link_path);
            let _ = fs::remove_dir(link_path);
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(link_path);
        }
    }

    fn make_test_account(id: &str, home: &Path, authenticated: bool) -> AccountRecord {
        let now = Utc::now();
        AccountRecord {
            id: AccountId::from(id),
            label: format!("Label {id}"),
            email_hint: None,
            discovered_email: None,
            notes: None,
            tier: None,
            detected_tier: None,
            gemini_home: home.to_path_buf(),
            priority_rank: 0,
            enabled: true,
            auth_status: if authenticated {
                AuthStatus::Authenticated
            } else {
                AuthStatus::Unauthenticated
            },
            agy_version: Some("1.5.22".to_owned()),
            last_auth_check_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    fn test_daemon_config(data_dir: &Path, t3_state: &Path) -> DaemonConfig {
        let mut cfg = DaemonConfig::new(data_dir);
        cfg.enable_web_ui = false;
        cfg.enable_quota_scheduler = false;
        cfg.t3_state_dir = Some(t3_state.to_path_buf());
        cfg.user_gemini_dir = Some(data_dir.join("unused-user-gemini"));
        cfg
    }

    #[tokio::test]
    async fn offline_install_shim_acquires_and_releases_daemon_lock_around_storage() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let t3_profile = tmp.path().join("t3-profile");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::create_dir_all(&t3_profile).expect("mkdir t3_profile");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        // Pre-populate an authenticated account so sentinel creation is also exercised offline.
        let acct_home = tmp.path().join("custom-acct-home");
        fs::create_dir_all(acct_home.join(ANTIGRAVITY_APP_DATA_DIR)).expect("mkdir acct home");
        let storage = StorageHandle::open(&data_dir.join("proxy.db"))
            .await
            .expect("open storage");
        storage
            .insert_account(make_test_account("acct-off-1", &acct_home, true))
            .await
            .expect("insert account");
        storage.close().await.expect("close storage");

        let out = run_with_options(
            InstallShimArgs {
                t3_profile: Some(t3_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("offline install-shim succeeds");

        let norm_t3 = dunce::canonicalize(&t3_profile).expect("canon t3");
        assert_eq!(out.t3_profile_dir.as_ref(), Some(&norm_t3));
        assert_eq!(
            out.canonical_shared_root,
            Some(norm_t3.join(ANTIGRAVITY_APP_DATA_DIR))
        );
        assert_eq!(out.sentinel_synced.as_deref(), Some("created"));

        // DaemonLockGuard and SpawnLockGuard must be cleanly released after storage closes.
        let runtime_paths = RuntimePaths::resolve(&data_dir).expect("runtime paths");
        assert!(!is_daemon_lock_held(&runtime_paths).expect("check lock"));
        let daemon_lock =
            DaemonLockGuard::acquire(&runtime_paths).expect("daemon lock must be free");
        let spawn_lock =
            SpawnLockGuard::acquire(&runtime_paths, std::time::Duration::from_millis(200))
                .await
                .expect("spawn lock must be free");
        drop(daemon_lock);
        drop(spawn_lock);

        // Verify settings were persisted offline.
        let verify_storage = StorageHandle::open(&data_dir.join("proxy.db"))
            .await
            .expect("reopen storage");
        let settings = verify_storage
            .get_settings(&data_dir)
            .await
            .expect("get settings");
        verify_storage.close().await.expect("close verify storage");
        assert_eq!(settings.t3_profile_dir, Some(norm_t3.clone()));
        assert_eq!(
            settings.canonical_shared_root,
            norm_t3.join(ANTIGRAVITY_APP_DATA_DIR)
        );
    }

    #[tokio::test]
    async fn online_install_shim_uses_ipc_update_settings_and_reports_sentinel_synced() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let t3_state = tmp.path().join("t3-state");
        let t3_profile = tmp.path().join("t3-profile");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::create_dir_all(&t3_state).expect("mkdir t3_state");
        fs::create_dir_all(&t3_profile).expect("mkdir t3_profile");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        // 1. Live daemon with 0 accounts -> online IPC path sets settings and reports `already_absent`.
        let daemon = DaemonService::start(test_daemon_config(&data_dir, &t3_state))
            .await
            .expect("start daemon");
        let runtime_paths = daemon.runtime_paths().clone();
        assert!(is_daemon_lock_held(&runtime_paths).expect("daemon holds lock"));

        let out_empty = run_with_options(
            InstallShimArgs {
                t3_profile: Some(t3_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&data_dir),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect("online install-shim with 0 accounts");
        let norm_t3 = dunce::canonicalize(&t3_profile).expect("canon t3");
        assert_eq!(out_empty.sentinel_synced.as_deref(), Some("already_absent"));
        assert_eq!(
            daemon
                .control_plane()
                .get_settings()
                .await
                .expect("live settings")
                .t3_profile_dir,
            Some(norm_t3.clone())
        );

        // Also directly verify the `DaemonAlreadyRunning` fallback branch in
        // `apply_t3_profile_offline_or_fallback` falls back to IPC `UpdateSettings`.
        let norm_shared = norm_t3.join(ANTIGRAVITY_APP_DATA_DIR);
        let (_, fallback_sentinel) = apply_t3_profile_offline_or_fallback(
            &runtime_paths,
            &data_dir,
            &ref_exe,
            Some(&t3_state),
            &norm_t3,
            &norm_shared,
        )
        .await
        .expect("fallback to IPC when DaemonLockGuard already held");
        assert_eq!(fallback_sentinel, Some(SentinelSyncOutcome::AlreadyAbsent));

        // 2. Live daemon with authenticated account -> reports `created`, then `already_present`.
        let acct_home = tmp.path().join("custom-acct-home");
        fs::create_dir_all(acct_home.join(ANTIGRAVITY_APP_DATA_DIR)).expect("mkdir acct home");
        daemon
            .state()
            .storage
            .insert_account(make_test_account("acct-on-1", &acct_home, true))
            .await
            .expect("insert authenticated account into live daemon");

        let out_created = run_with_options(
            InstallShimArgs {
                t3_profile: Some(t3_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&data_dir),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect("online install-shim creates sentinel");
        assert_eq!(out_created.sentinel_synced.as_deref(), Some("created"));

        let out_present = run_with_options(
            InstallShimArgs {
                t3_profile: Some(t3_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&data_dir),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect("online install-shim sees existing sentinel");
        assert_eq!(
            out_present.sentinel_synced.as_deref(),
            Some("already_present")
        );

        // 3. Pre-existing user OAuth token -> reports `preserved_user_token` without overwriting.
        let token_path = norm_shared.join(OAUTH_TOKEN_FILENAME);
        fs::write(&token_path, b"user-real-oauth-token-payload").expect("write user token");
        let out_preserved = run_with_options(
            InstallShimArgs {
                t3_profile: Some(t3_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&data_dir),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect("online install-shim preserves user token");
        assert_eq!(
            out_preserved.sentinel_synced.as_deref(),
            Some("preserved_user_token")
        );
        assert_eq!(
            fs::read(&token_path).expect("read token"),
            b"user-real-oauth-token-payload"
        );

        daemon.shutdown_and_wait().await.expect("shutdown daemon");

        // 4. Held `DaemonLockGuard` WITHOUT reachable IPC must fail instead of touching SQLite.
        let stale_lock = DaemonLockGuard::acquire(&runtime_paths).expect("hold daemon lock");
        let t3_profile_2 = tmp.path().join("t3-profile-2");
        fs::create_dir_all(&t3_profile_2).expect("mkdir t3_profile_2");
        let err = run_with_options(
            InstallShimArgs {
                t3_profile: Some(t3_profile_2.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&data_dir),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect_err("must refuse direct SQLite open when DaemonLockGuard is held");
        assert!(
            err.to_string().contains("IPC is unreachable"),
            "unexpected error: {err:#}"
        );
        assert!(
            !t3_profile_2.join(ANTIGRAVITY_APP_DATA_DIR).exists(),
            "must not create antigravity-acp subdirs when locked IPC fails"
        );
        drop(stale_lock);
    }

    #[tokio::test]
    async fn install_shim_rejects_overlapping_and_symlinked_targets_before_mutation_online_and_offline()
     {
        let tmp = TempDir::new().expect("tempdir");
        let ref_exe = resolve_mock_agy_bin().expect("resolve mock-agy");

        // --- A. Offline rejection cases ---
        let off_data = tmp.path().join("off-data");
        fs::create_dir_all(&off_data).expect("mkdir off_data");
        let custom_acct_home = tmp.path().join("off-acct-home");
        fs::create_dir_all(&custom_acct_home).expect("mkdir off_acct_home");

        let off_storage = StorageHandle::open(&off_data.join("proxy.db"))
            .await
            .expect("open off storage");
        let initial_off_settings = off_storage
            .get_settings(&off_data)
            .await
            .expect("get initial off settings");
        off_storage
            .insert_account(make_test_account("acct-overlap", &custom_acct_home, true))
            .await
            .expect("insert acct");
        off_storage.close().await.expect("close off storage");

        // 1. Overlapping `account.gemini_home` (exact + parent) rejected BEFORE creating `antigravity-acp` or shim.
        let err_acct = run_with_options(
            InstallShimArgs {
                t3_profile: Some(custom_acct_home.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&off_data),
            &ref_exe,
            None,
        )
        .await
        .expect_err("must reject t3_profile == account.gemini_home offline");
        assert!(
            err_acct.to_string().contains("account 'acct-overlap'"),
            "unexpected error: {err_acct:#}"
        );
        assert!(
            !custom_acct_home.join(ANTIGRAVITY_APP_DATA_DIR).exists(),
            "must NOT create antigravity-acp subdirs on rejected account home"
        );
        assert!(
            !bin_dir(&off_data).join(shim_filename()).exists(),
            "must NOT write shim when validation rejects"
        );

        // 2. Overlapping `data_dir` (t3_profile inside data_dir) rejected BEFORE creating subdirs or shim.
        let nested_in_data = off_data.join("nested-t3");
        fs::create_dir_all(&nested_in_data).expect("mkdir nested_in_data");
        let err_data = run_with_options(
            InstallShimArgs {
                t3_profile: Some(nested_in_data.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&off_data),
            &ref_exe,
            None,
        )
        .await
        .expect_err("must reject t3_profile inside data_dir offline");
        assert!(
            err_data.to_string().contains("data_dir"),
            "unexpected error: {err_data:#}"
        );
        assert!(!nested_in_data.join(ANTIGRAVITY_APP_DATA_DIR).exists());
        assert!(!bin_dir(&off_data).join(shim_filename()).exists());

        // 3. Symlinked/junctioned `antigravity-acp/conversations` rejected BEFORE shim/settings mutation.
        let sym_profile = tmp.path().join("sym-profile");
        let sym_acp = sym_profile.join(ANTIGRAVITY_APP_DATA_DIR);
        let sym_target = tmp.path().join("sym-target");
        fs::create_dir_all(&sym_acp).expect("mkdir sym_acp");
        fs::create_dir_all(&sym_target).expect("mkdir sym_target");
        let sym_conv = sym_acp.join("conversations");
        create_test_dir_link(&sym_conv, &sym_target);

        let err_sym = run_with_options(
            InstallShimArgs {
                t3_profile: Some(sym_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&off_data),
            &ref_exe,
            None,
        )
        .await
        .expect_err("must reject symlinked/junctioned antigravity-acp/conversations offline");
        assert!(
            err_sym.to_string().contains("real directory"),
            "unexpected error: {err_sym:#}"
        );
        assert!(
            !sym_acp.join("brain").exists(),
            "must NOT create remaining antigravity-acp subdirs after rejecting conversations link"
        );
        assert!(!bin_dir(&off_data).join(shim_filename()).exists());

        // Verify offline SQLite settings remained completely untouched.
        let verify_off = StorageHandle::open(&off_data.join("proxy.db"))
            .await
            .expect("reopen off");
        assert_eq!(
            verify_off.get_settings(&off_data).await.expect("settings"),
            initial_off_settings
        );
        verify_off.close().await.expect("close");

        // --- B. Online parity checks ---
        let on_data = tmp.path().join("on-data");
        let t3_state = tmp.path().join("on-t3-state");
        fs::create_dir_all(&on_data).expect("mkdir on_data");
        fs::create_dir_all(&t3_state).expect("mkdir t3_state");
        let on_acct_home = tmp.path().join("on-acct-home");
        fs::create_dir_all(on_acct_home.join(ANTIGRAVITY_APP_DATA_DIR)).expect("mkdir on_acct");

        let daemon = DaemonService::start(test_daemon_config(&on_data, &t3_state))
            .await
            .expect("start online daemon");
        daemon
            .state()
            .storage
            .insert_account(make_test_account("acct-on-overlap", &on_acct_home, true))
            .await
            .expect("insert online account");
        let initial_on_settings = daemon
            .control_plane()
            .get_settings()
            .await
            .expect("get online settings");

        // 1. Account home overlap rejected online before mutation.
        let err_on_acct = run_with_options(
            InstallShimArgs {
                t3_profile: Some(on_acct_home.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&on_data),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect_err("must reject account home overlap online");
        assert!(
            err_on_acct
                .to_string()
                .contains("account 'acct-on-overlap'")
        );
        assert!(!bin_dir(&on_data).join(shim_filename()).exists());

        // 2. data_dir overlap rejected online before mutation.
        let on_nested_data = on_data.join("nested-t3");
        fs::create_dir_all(&on_nested_data).expect("mkdir on_nested_data");
        let err_on_data = run_with_options(
            InstallShimArgs {
                t3_profile: Some(on_nested_data.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&on_data),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect_err("must reject data_dir overlap online");
        assert!(err_on_data.to_string().contains("data_dir"));
        assert!(!on_nested_data.join(ANTIGRAVITY_APP_DATA_DIR).exists());
        assert!(!bin_dir(&on_data).join(shim_filename()).exists());

        // 3. Symlinked/junctioned `antigravity-acp/conversations` rejected online before mutation.
        let err_on_sym = run_with_options(
            InstallShimArgs {
                t3_profile: Some(sym_profile.to_string_lossy().into_owned()),
                json: false,
            },
            Some(&on_data),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect_err("must reject symlinked/junctioned conversations online");
        assert!(err_on_sym.to_string().contains("real directory"));
        assert!(!sym_acp.join("brain").exists());
        assert!(!bin_dir(&on_data).join(shim_filename()).exists());

        assert_eq!(
            daemon
                .control_plane()
                .get_settings()
                .await
                .expect("online settings unchanged"),
            initial_on_settings
        );

        daemon.shutdown_and_wait().await.expect("shutdown daemon");
        remove_test_dir_link(&sym_conv);
    }
}
