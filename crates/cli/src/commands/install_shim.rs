//! `agy-acp-proxy install-shim [--t3-profile <dir|auto> | --register-t3 ...]` command handler.

use std::fs;
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    ANTIGRAVITY_APP_DATA_DIR, AccountRecord, DaemonSettingsPatch, IpcClientRole, IpcRequest,
    IpcResponse, OAUTH_TOKEN_FILENAME, SENTINEL_TOKEN_CONTENT, SHARED_ANTIGRAVITY_SUBDIRS, bin_dir,
    normalize_path_best_effort,
};
use agy_proxy_ipc::{DaemonLockGuard, IpcError, RuntimePaths, SpawnLockGuard, is_daemon_lock_held};
use agy_proxy_runtime::{
    SentinelSyncOutcome, ShimInstallResult, ShimLinkKind, T3ProfileSelection,
    apply_t3_provider_registration, default_t3_state_dir, default_user_gemini_dir,
    detect_installed_t3_state_dir, detect_single_t3_profile_dir, ensure_canonical_shared_root,
    install_shim_with_t3_state, plan_t3_provider_registration, provision_account_home,
    shim_filename, sync_t3_sentinel, t3_state_dir_has_installation,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) t3_registered: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) t3_registration_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) t3_settings_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) t3_instance_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) t3_display_name: Option<String>,
}

struct T3ProfileApplyTarget<'a> {
    data_dir: &'a Path,
    reference_exe: &'a Path,
    t3_state_override: Option<&'a Path>,
    candidate_t3: &'a Path,
    candidate_shared: &'a Path,
    create_t3_profile_if_missing: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SentinelMarkerState {
    Absent,
    Sentinel,
    UserTokenOrOther,
}

/// Runs `agy-acp-proxy install-shim [--t3-profile <dir|auto> | --register-t3 ...]`.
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
        if let Some(settings_path) = &output.t3_settings_path {
            println!("T3 settings:       {settings_path}");
        }
        if let Some(instance_id) = &output.t3_instance_id {
            if let Some(display_name) = &output.t3_display_name {
                println!("T3 instance:       {instance_id} ({display_name})");
            } else {
                println!("T3 instance:       {instance_id}");
            }
        }
        if let Some(action) = &output.t3_registration_action {
            println!("T3 registration:   {action}");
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

    let exe_check = reference_exe.to_path_buf();
    tokio::task::spawn_blocking(move || validate_reference_executable(&exe_check)).await??;

    if args.register_t3 {
        return run_register_t3(args, &resolved_data_dir, reference_exe, t3_state_override).await;
    }

    let selection = parse_t3_profile_selection(args.t3_profile.as_deref());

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
    let target = T3ProfileApplyTarget {
        data_dir: &resolved_data_dir,
        reference_exe,
        t3_state_override,
        candidate_t3: &candidate_t3,
        candidate_shared: &candidate_shared,
        create_t3_profile_if_missing: false,
    };
    let (installed, sentinel_synced) = if is_daemon_lock_held(&runtime_paths)? {
        apply_t3_profile_online(&runtime_paths, &target).await?
    } else {
        apply_t3_profile_offline_or_fallback(&runtime_paths, &target).await?
    };

    Ok(build_output(installed, sentinel_synced))
}

async fn run_register_t3(
    args: InstallShimArgs,
    resolved_data_dir: &Path,
    reference_exe: &Path,
    t3_state_override: Option<&Path>,
) -> anyhow::Result<InstallShimOutput> {
    let explicit_state_dir = args.t3_state_dir.clone();
    let if_t3_present = args.if_t3_present;
    let override_for_resolve = t3_state_override.map(Path::to_path_buf);
    let resolved_t3_state = tokio::task::spawn_blocking(move || {
        resolve_t3_state_for_registration(
            explicit_state_dir.as_deref(),
            if_t3_present,
            override_for_resolve.as_deref(),
        )
    })
    .await??;

    let Some(t3_state_dir) = resolved_t3_state else {
        let data_dir_clone = resolved_data_dir.to_path_buf();
        let exe_clone = reference_exe.to_path_buf();
        let installed = tokio::task::spawn_blocking(move || {
            install_shim_with_t3_state(&data_dir_clone, &exe_clone, None, None)
        })
        .await??;
        let mut output = build_output(installed, None);
        output.t3_registered = Some(false);
        output.t3_registration_action = Some("skipped_not_detected".to_owned());
        return Ok(output);
    };

    let data_dir_for_plan = resolved_data_dir.to_path_buf();
    let t3_state_for_plan = t3_state_dir.clone();
    let explicit_instance = args.t3_instance.clone();
    let explicit_name = args.t3_name.clone();
    let (plan, candidate_t3, candidate_shared) = tokio::task::spawn_blocking(move || {
        let clean_data_dir = normalize_path_best_effort(&data_dir_for_plan).with_context(|| {
            format!(
                "failed to normalize data_dir '{}'",
                data_dir_for_plan.display()
            )
        })?;
        let expected_shim_path = bin_dir(&clean_data_dir).join(shim_filename());
        let plan = plan_t3_provider_registration(
            &t3_state_for_plan,
            &expected_shim_path,
            explicit_instance.as_deref(),
            explicit_name.as_deref(),
        )?;

        let candidate_t3 = normalize_path_best_effort(&plan.t3_profile_dir)
            .unwrap_or_else(|_| plan.t3_profile_dir.clone());
        let candidate_shared = candidate_t3.join(ANTIGRAVITY_APP_DATA_DIR);

        // Pre-flight check existing ancestors for symlinks/junctions before mutating anything.
        ensure_existing_real_dir(&t3_state_for_plan, "t3_state_dir")?;
        let providers_dir = t3_state_for_plan.join("providers");
        ensure_existing_real_dir(&providers_dir, "t3_state_dir/providers")?;
        let providers_agy_dir = providers_dir.join("antigravity");
        ensure_existing_real_dir(&providers_agy_dir, "t3_state_dir/providers/antigravity")?;

        validate_t3_profile_filesystem_and_data_dir(
            &candidate_t3,
            &candidate_shared,
            &clean_data_dir,
        )?;

        Ok::<_, anyhow::Error>((plan, candidate_t3, candidate_shared))
    })
    .await??;

    let runtime_paths = RuntimePaths::resolve(resolved_data_dir)?;
    let target = T3ProfileApplyTarget {
        data_dir: resolved_data_dir,
        reference_exe,
        t3_state_override: Some(&t3_state_dir),
        candidate_t3: &candidate_t3,
        candidate_shared: &candidate_shared,
        create_t3_profile_if_missing: true,
    };
    let (installed, sentinel_synced) = if is_daemon_lock_held(&runtime_paths)? {
        apply_t3_profile_online(&runtime_paths, &target).await?
    } else {
        apply_t3_profile_offline_or_fallback(&runtime_paths, &target).await?
    };

    let shim_path_for_apply = installed.shim_path.clone();
    let explicit_name_for_apply = args.t3_name.clone();
    let reg_result = tokio::task::spawn_blocking(move || {
        apply_t3_provider_registration(
            &plan,
            &shim_path_for_apply,
            explicit_name_for_apply.as_deref(),
        )
    })
    .await??;

    let mut output = build_output(installed, sentinel_synced);
    output.t3_registered = Some(true);
    output.t3_registration_action = Some(reg_result.action.as_str().to_owned());
    output.t3_settings_path = Some(reg_result.settings_path.to_string_lossy().into_owned());
    output.t3_instance_id = Some(reg_result.instance_id);
    output.t3_display_name = Some(reg_result.display_name);
    Ok(output)
}

fn resolve_t3_state_for_registration(
    explicit_state_dir: Option<&Path>,
    if_t3_present: bool,
    t3_state_override: Option<&Path>,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(dir) = explicit_state_dir {
        let normalized = normalize_path_best_effort(dir)
            .with_context(|| format!("failed to normalize --t3-state-dir '{}'", dir.display()))?;
        return Ok(Some(normalized));
    }

    if if_t3_present {
        let detected = if let Some(override_dir) = t3_state_override {
            t3_state_dir_has_installation(override_dir).then(|| override_dir.to_path_buf())
        } else {
            detect_installed_t3_state_dir()
        };
        let Some(dir) = detected else {
            return Ok(None);
        };
        let normalized = normalize_path_best_effort(&dir).with_context(|| {
            format!("failed to normalize T3 state directory '{}'", dir.display())
        })?;
        return Ok(Some(normalized));
    }

    let state_dir = t3_state_override
        .map(Path::to_path_buf)
        .or_else(default_t3_state_dir)
        .context("unable to determine T3 Code state directory for --register-t3")?;
    let normalized = normalize_path_best_effort(&state_dir).with_context(|| {
        format!(
            "failed to normalize T3 state directory '{}'",
            state_dir.display()
        )
    })?;
    Ok(Some(normalized))
}

fn ensure_t3_profile_dir_created(candidate_t3: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(candidate_t3).with_context(|| {
        format!(
            "failed to create T3 profile directory '{}'",
            candidate_t3.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(candidate_t3, fs::Permissions::from_mode(0o700))?;
    }
    let canonical_t3 = dunce::canonicalize(candidate_t3).with_context(|| {
        format!(
            "failed to canonicalize T3 profile directory '{}'",
            candidate_t3.display()
        )
    })?;
    let canonical_shared = canonical_t3.join(ANTIGRAVITY_APP_DATA_DIR);
    Ok((canonical_t3, canonical_shared))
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
        t3_registered: None,
        t3_registration_action: None,
        t3_settings_path: None,
        t3_instance_id: None,
        t3_display_name: None,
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
    target: &T3ProfileApplyTarget<'_>,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let spawn_lock = SpawnLockGuard::acquire(runtime_paths, DEFAULT_CLI_IPC_TIMEOUT).await?;
    match DaemonLockGuard::acquire(runtime_paths) {
        Ok(daemon_lock) => apply_t3_profile_settings_offline(spawn_lock, daemon_lock, target).await,
        Err(IpcError::DaemonAlreadyRunning) => {
            drop(spawn_lock);
            apply_t3_profile_online(runtime_paths, target).await
        }
        Err(err) => Err(err.into()),
    }
}

async fn apply_t3_profile_online(
    runtime_paths: &RuntimePaths,
    target: &T3ProfileApplyTarget<'_>,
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

    let t3_for_check = target.candidate_t3.to_path_buf();
    let shared_for_check = target.candidate_shared.to_path_buf();
    let data_dir_for_check = target.data_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        validate_t3_profile_all(
            &t3_for_check,
            &shared_for_check,
            &data_dir_for_check,
            &existing_accounts,
        )
    })
    .await??;

    let (canonical_t3, canonical_shared) = if target.create_t3_profile_if_missing {
        let t3_to_create = target.candidate_t3.to_path_buf();
        tokio::task::spawn_blocking(move || ensure_t3_profile_dir_created(&t3_to_create)).await??
    } else {
        (
            target.candidate_t3.to_path_buf(),
            target.candidate_shared.to_path_buf(),
        )
    };

    let token_path = canonical_t3
        .join(ANTIGRAVITY_APP_DATA_DIR)
        .join(OAUTH_TOKEN_FILENAME);
    let token_path_pre = token_path.clone();
    let pre_sentinel_state =
        tokio::task::spawn_blocking(move || inspect_sentinel_marker_state(&token_path_pre)).await?;

    let patch = DaemonSettingsPatch {
        t3_profile_dir: Some(Some(canonical_t3.clone())),
        canonical_shared_root: Some(canonical_shared),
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

    let data_dir_clone = target.data_dir.to_path_buf();
    let exe_clone = target.reference_exe.to_path_buf();
    let t3_explicit = canonical_t3;
    let t3_state_clone = target.t3_state_override.map(Path::to_path_buf);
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
    target: &T3ProfileApplyTarget<'_>,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let db_path = target.data_dir.join("proxy.db");
    let storage = match StorageHandle::open(&db_path).await {
        Ok(storage) => storage,
        Err(err) => {
            drop(daemon_lock);
            drop(spawn_lock);
            return Err(err.into());
        }
    };

    let res = apply_t3_profile_with_storage(&storage, target).await;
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
    target: &T3ProfileApplyTarget<'_>,
) -> anyhow::Result<(ShimInstallResult, Option<SentinelSyncOutcome>)> {
    let old_settings = storage.get_settings(target.data_dir).await?;
    let accounts = storage.list_accounts().await?;

    let t3_for_check = target.candidate_t3.to_path_buf();
    let shared_for_check = target.candidate_shared.to_path_buf();
    let data_dir_for_check = target.data_dir.to_path_buf();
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

    // Validation succeeded BEFORE creating `t3_profile_dir`, `<t3_profile>/antigravity-acp`, or writing shim/DB.
    let (canonical_t3, canonical_shared) = if target.create_t3_profile_if_missing {
        let t3_to_create = target.candidate_t3.to_path_buf();
        tokio::task::spawn_blocking(move || ensure_t3_profile_dir_created(&t3_to_create)).await??
    } else {
        (
            target.candidate_t3.to_path_buf(),
            target.candidate_shared.to_path_buf(),
        )
    };

    let data_dir_clone = target.data_dir.to_path_buf();
    let exe_clone = target.reference_exe.to_path_buf();
    let t3_explicit = canonical_t3.clone();
    let t3_state_clone = target.t3_state_override.map(Path::to_path_buf);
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
        t3_profile_dir: Some(Some(canonical_t3.clone())),
        canonical_shared_root: Some(canonical_shared),
        ..Default::default()
    };
    let new_settings = storage.apply_settings_patch(target.data_dir, patch).await?;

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
    let t3_for_sentinel = canonical_t3;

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
    use crate::cli::{Cli, Commands};
    use agy_proxy_core::{AccountId, AuthStatus, resolve_mock_agy_bin};
    use agy_proxy_daemon::{DaemonConfig, DaemonService};
    use agy_proxy_runtime::{
        DEFAULT_T3_DISPLAY_NAME, DEFAULT_T3_INSTANCE_ID, compute_t3_antigravity_profile_dir,
    };
    use chrono::Utc;
    use clap::Parser as _;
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
                ..Default::default()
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
                ..Default::default()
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
        let fallback_target = T3ProfileApplyTarget {
            data_dir: &data_dir,
            reference_exe: &ref_exe,
            t3_state_override: Some(&t3_state),
            candidate_t3: &norm_t3,
            candidate_shared: &norm_shared,
            create_t3_profile_if_missing: false,
        };
        let (_, fallback_sentinel) =
            apply_t3_profile_offline_or_fallback(&runtime_paths, &fallback_target)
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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

    #[tokio::test]
    async fn register_t3_offline_creates_profile_aligns_sqlite_writes_settings_and_json() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let t3_state = tmp.path().join("fresh-t3-userdata");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        // Fresh T3 state dir: neither settings.json nor providers/antigravity/<hash> exists yet.
        let out = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state.clone()),
                json: true,
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("offline --register-t3 succeeds on fresh T3 state dir");

        let expected_profile = dunce::canonicalize(compute_t3_antigravity_profile_dir(
            &t3_state,
            DEFAULT_T3_INSTANCE_ID,
        ))
        .expect("profile dir must be created");
        let expected_shared = expected_profile.join(ANTIGRAVITY_APP_DATA_DIR);
        let expected_settings = dunce::canonicalize(t3_state.join("settings.json"))
            .expect("settings.json must be created");

        assert!(out.shim_path.is_file());
        assert!(out.sidecar_path.is_file());
        assert_eq!(out.t3_profile_dir, Some(expected_profile.clone()));
        assert_eq!(out.canonical_shared_root, Some(expected_shared.clone()));
        assert_eq!(out.t3_registered, Some(true));
        assert_eq!(out.t3_registration_action.as_deref(), Some("created"));
        assert_eq!(
            out.t3_settings_path.as_deref(),
            Some(expected_settings.to_string_lossy().as_ref())
        );
        assert_eq!(out.t3_instance_id.as_deref(), Some(DEFAULT_T3_INSTANCE_ID));
        assert_eq!(
            out.t3_display_name.as_deref(),
            Some(DEFAULT_T3_DISPLAY_NAME)
        );
        for sub in SHARED_ANTIGRAVITY_SUBDIRS {
            assert!(expected_shared.join(sub).is_dir());
        }

        // Verify JSON serialization contains all expected fields.
        let json_val: serde_json::Value = serde_json::to_value(&out).expect("serialize json");
        assert_eq!(json_val["t3_registered"], true);
        assert_eq!(json_val["t3_registration_action"], "created");
        assert_eq!(json_val["t3_instance_id"], DEFAULT_T3_INSTANCE_ID);
        assert_eq!(json_val["t3_display_name"], DEFAULT_T3_DISPLAY_NAME);
        assert!(json_val["t3_settings_path"].is_string());

        // Verify SQLite settings updated offline.
        let verify_storage = StorageHandle::open(&data_dir.join("proxy.db"))
            .await
            .expect("reopen storage");
        let settings = verify_storage
            .get_settings(&data_dir)
            .await
            .expect("get settings");
        verify_storage.close().await.expect("close verify storage");
        assert_eq!(settings.t3_profile_dir, Some(expected_profile));
        assert_eq!(settings.canonical_shared_root, expected_shared);

        // Verify settings.json contents.
        let raw_settings = fs::read_to_string(&expected_settings).expect("read settings.json");
        let parsed: serde_json::Value = serde_json::from_str(&raw_settings).expect("parse json");
        let inst = &parsed["providerInstances"][DEFAULT_T3_INSTANCE_ID];
        assert_eq!(inst["driver"], "antigravity");
        assert_eq!(inst["displayName"], DEFAULT_T3_DISPLAY_NAME);
        assert_eq!(inst["enabled"], true);
        assert_eq!(inst["config"]["authMethod"], "oauth-personal");
        assert_eq!(
            inst["config"]["binaryPath"].as_str(),
            Some(out.shim_path.to_string_lossy().as_ref())
        );

        // Also verify non---register-t3 JSON output omits the new optional fields for backwards compatibility.
        let plain_out = run_with_options(
            InstallShimArgs {
                json: true,
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("plain install-shim");
        let plain_json: serde_json::Value =
            serde_json::to_value(&plain_out).expect("serialize plain json");
        assert!(plain_json.get("t3_registered").is_none());
        assert!(plain_json.get("t3_registration_action").is_none());
        assert!(plain_json.get("t3_settings_path").is_none());
        assert!(plain_json.get("t3_instance_id").is_none());
        assert!(plain_json.get("t3_display_name").is_none());
    }

    #[tokio::test]
    async fn register_t3_validation_failure_does_not_create_profile_or_modify_settings() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        // 1. t3_state_dir inside data_dir -> computed t3_profile_dir overlaps data_dir.
        let nested_t3_state = data_dir.join("t3-state");
        fs::create_dir_all(&nested_t3_state).expect("mkdir nested_t3_state");
        let nested_settings = nested_t3_state.join("settings.json");
        let initial_settings_content = "{\"keep\": true}\n";
        fs::write(&nested_settings, initial_settings_content).expect("write settings");
        let expected_nested_profile =
            compute_t3_antigravity_profile_dir(&nested_t3_state, DEFAULT_T3_INSTANCE_ID);

        let err_data = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(nested_t3_state.clone()),
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect_err("must reject t3_profile overlapping data_dir");
        assert!(
            err_data.to_string().contains("data_dir"),
            "unexpected error: {err_data:#}"
        );
        assert!(
            !expected_nested_profile.exists(),
            "must NOT create t3_profile_dir on validation failure"
        );
        assert_eq!(
            fs::read_to_string(&nested_settings).expect("read settings"),
            initial_settings_content,
            "must NOT modify settings.json on validation failure"
        );
        assert!(!bin_dir(&data_dir).join(shim_filename()).exists());

        // 2. Computed t3_profile_dir overlaps an existing account's gemini_home.
        let t3_state_acct = tmp.path().join("t3-state-acct");
        fs::create_dir_all(&t3_state_acct).expect("mkdir t3_state_acct");
        let acct_settings = t3_state_acct.join("settings.json");
        fs::write(&acct_settings, initial_settings_content).expect("write settings");
        let expected_acct_profile =
            compute_t3_antigravity_profile_dir(&t3_state_acct, DEFAULT_T3_INSTANCE_ID);
        // Register an account whose gemini_home is a child of the not-yet-created profile dir.
        let overlapping_home = expected_acct_profile.join("sub-account");
        let storage = StorageHandle::open(&data_dir.join("proxy.db"))
            .await
            .expect("open storage");
        storage
            .insert_account(make_test_account(
                "acct-register-overlap",
                &overlapping_home,
                true,
            ))
            .await
            .expect("insert overlapping account");
        storage.close().await.expect("close storage");

        let err_acct = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state_acct.clone()),
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect_err("must reject t3_profile overlapping existing account home");
        assert!(
            err_acct
                .to_string()
                .contains("account 'acct-register-overlap'"),
            "unexpected error: {err_acct:#}"
        );
        assert!(
            !expected_acct_profile.exists(),
            "must NOT create t3_profile_dir when account overlap validation fails"
        );
        assert_eq!(
            fs::read_to_string(&acct_settings).expect("read settings"),
            initial_settings_content,
            "must NOT modify settings.json when account overlap validation fails"
        );
        assert!(!bin_dir(&data_dir).join(shim_filename()).exists());
    }

    #[tokio::test]
    async fn register_t3_idempotent_rerun_preserves_custom_display_name_until_overridden() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let t3_state = tmp.path().join("t3-userdata");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        // 1. Initial registration with custom display name.
        let first = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state.clone()),
                t3_name: Some("My Custom Pool".to_owned()),
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("initial registration");
        assert_eq!(first.t3_registration_action.as_deref(), Some("created"));
        assert_eq!(first.t3_display_name.as_deref(), Some("My Custom Pool"));

        // 2. Re-run without --t3-name -> already_current, preserving "My Custom Pool".
        let second = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state.clone()),
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("idempotent re-run");
        assert_eq!(
            second.t3_registration_action.as_deref(),
            Some("already_current")
        );
        assert_eq!(second.t3_display_name.as_deref(), Some("My Custom Pool"));

        // 3. Re-run with a new --t3-name -> updated with the new display name.
        let third = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state.clone()),
                t3_name: Some("Renamed Pool".to_owned()),
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("override display name");
        assert_eq!(third.t3_registration_action.as_deref(), Some("updated"));
        assert_eq!(third.t3_display_name.as_deref(), Some("Renamed Pool"));
    }

    #[tokio::test]
    async fn register_t3_reuses_existing_antigravity_instance_matching_shim_path() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let t3_state = tmp.path().join("t3-userdata");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::create_dir_all(&t3_state).expect("mkdir t3_state");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        let clean_data_dir = normalize_path_best_effort(&data_dir).expect("normalize data_dir");
        let expected_shim = bin_dir(&clean_data_dir).join(shim_filename());
        let settings_path = t3_state.join("settings.json");
        let existing_settings = serde_json::json!({
            "providerInstances": {
                "my-existing-pool": {
                    "driver": "antigravity",
                    "displayName": "Existing Pool",
                    "enabled": false,
                    "config": {
                        "binaryPath": expected_shim.to_string_lossy()
                    }
                }
            }
        });
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&existing_settings).expect("serialize"),
        )
        .expect("write existing settings.json");

        let out = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state.clone()),
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            None,
        )
        .await
        .expect("reuse existing antigravity instance");

        assert_eq!(out.t3_registered, Some(true));
        assert_eq!(out.t3_registration_action.as_deref(), Some("updated"));
        assert_eq!(out.t3_instance_id.as_deref(), Some("my-existing-pool"));
        assert_eq!(out.t3_display_name.as_deref(), Some("Existing Pool"));

        let expected_profile = dunce::canonicalize(compute_t3_antigravity_profile_dir(
            &t3_state,
            "my-existing-pool",
        ))
        .expect("reused profile dir");
        assert_eq!(out.t3_profile_dir, Some(expected_profile));

        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).expect("read"))
                .expect("parse");
        assert!(
            parsed["providerInstances"]
                .get(DEFAULT_T3_INSTANCE_ID)
                .is_none()
        );
        assert_eq!(
            parsed["providerInstances"]["my-existing-pool"]["enabled"],
            true
        );
    }

    #[tokio::test]
    async fn register_t3_if_t3_present_skips_cleanly_when_no_t3_installation_exists() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let empty_t3_state = tmp.path().join("empty-t3-state");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::create_dir_all(&empty_t3_state).expect("mkdir empty_t3_state");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        let out = run_with_options(
            InstallShimArgs {
                register_t3: true,
                if_t3_present: true,
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            Some(&empty_t3_state),
        )
        .await
        .expect("--register-t3 --if-t3-present succeeds when T3 is absent");

        assert!(out.shim_path.is_file());
        assert!(out.sidecar_path.is_file());
        assert_eq!(out.t3_profile_dir, None);
        assert_eq!(out.canonical_shared_root, None);
        assert_eq!(out.sentinel_synced, None);
        assert_eq!(out.t3_registered, Some(false));
        assert_eq!(
            out.t3_registration_action.as_deref(),
            Some("skipped_not_detected")
        );
        assert_eq!(out.t3_settings_path, None);
        assert_eq!(out.t3_instance_id, None);
        assert_eq!(out.t3_display_name, None);
        assert!(
            !empty_t3_state.join("settings.json").exists(),
            "must NOT create settings.json when skipped"
        );
        assert!(
            !empty_t3_state.join("providers").exists(),
            "must NOT create providers/ when skipped"
        );
    }

    #[test]
    fn clap_install_shim_register_t3_flag_constraints() {
        // --register-t3 + --t3-profile rejected.
        assert!(
            Cli::try_parse_from([
                "agy-acp-proxy",
                "install-shim",
                "--register-t3",
                "--t3-profile",
                "auto",
            ])
            .is_err()
        );

        // Dependent flags without --register-t3 rejected.
        for bad in [
            vec!["agy-acp-proxy", "install-shim", "--t3-instance", "my-proxy"],
            vec!["agy-acp-proxy", "install-shim", "--t3-name", "My Proxy"],
            vec!["agy-acp-proxy", "install-shim", "--t3-state-dir", "/tmp/t3"],
            vec!["agy-acp-proxy", "install-shim", "--if-t3-present"],
        ] {
            assert!(
                Cli::try_parse_from(&bad).is_err(),
                "expected clap rejection for {bad:?}"
            );
        }

        // Valid --register-t3 combination accepted.
        let cli = Cli::try_parse_from([
            "agy-acp-proxy",
            "install-shim",
            "--register-t3",
            "--t3-instance",
            "custom-agy",
            "--t3-name",
            "Custom AGY",
            "--t3-state-dir",
            "/tmp/t3-state",
            "--if-t3-present",
            "--json",
        ])
        .expect("valid --register-t3 args");
        match cli.command {
            Commands::InstallShim(parsed) => {
                assert!(parsed.register_t3);
                assert_eq!(parsed.t3_instance.as_deref(), Some("custom-agy"));
                assert_eq!(parsed.t3_name.as_deref(), Some("Custom AGY"));
                assert_eq!(parsed.t3_state_dir, Some(PathBuf::from("/tmp/t3-state")));
                assert!(parsed.if_t3_present);
                assert!(parsed.json);
                assert!(parsed.t3_profile.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[tokio::test]
    async fn register_t3_online_daemon_updates_settings_syncs_sentinel_and_writes_settings_json() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        let t3_state = tmp.path().join("online-t3-state");
        let ref_exe = tmp.path().join("proxy.exe");
        fs::create_dir_all(&data_dir).expect("mkdir data_dir");
        fs::create_dir_all(&t3_state).expect("mkdir t3_state");
        fs::write(&ref_exe, b"proxy-binary-v1").expect("write ref exe");

        let daemon = DaemonService::start(test_daemon_config(&data_dir, &t3_state))
            .await
            .expect("start daemon");
        let acct_home = tmp.path().join("online-acct-home");
        fs::create_dir_all(acct_home.join(ANTIGRAVITY_APP_DATA_DIR)).expect("mkdir acct home");
        daemon
            .state()
            .storage
            .insert_account(make_test_account("acct-reg-online-1", &acct_home, true))
            .await
            .expect("insert authenticated account");

        // Profile dir does NOT exist yet before running --register-t3 online.
        let expected_raw_profile =
            compute_t3_antigravity_profile_dir(&t3_state, DEFAULT_T3_INSTANCE_ID);
        assert!(!expected_raw_profile.exists());

        let out = run_with_options(
            InstallShimArgs {
                register_t3: true,
                t3_state_dir: Some(t3_state.clone()),
                json: true,
                ..Default::default()
            },
            Some(&data_dir),
            &ref_exe,
            Some(&t3_state),
        )
        .await
        .expect("online --register-t3 succeeds on fresh profile dir");

        let expected_profile =
            dunce::canonicalize(&expected_raw_profile).expect("profile dir created");
        let expected_shared = expected_profile.join(ANTIGRAVITY_APP_DATA_DIR);

        assert_eq!(out.t3_profile_dir, Some(expected_profile.clone()));
        assert_eq!(out.canonical_shared_root, Some(expected_shared.clone()));
        assert_eq!(out.sentinel_synced.as_deref(), Some("created"));
        assert_eq!(out.t3_registered, Some(true));
        assert_eq!(out.t3_registration_action.as_deref(), Some("created"));
        assert_eq!(out.t3_instance_id.as_deref(), Some(DEFAULT_T3_INSTANCE_ID));

        // Verify live daemon received UpdateSettings and SyncDropInSentinel.
        let live_settings = daemon
            .control_plane()
            .get_settings()
            .await
            .expect("live settings");
        assert_eq!(live_settings.t3_profile_dir, Some(expected_profile));
        assert_eq!(live_settings.canonical_shared_root, expected_shared);
        assert_eq!(
            fs::read_to_string(expected_shared.join(OAUTH_TOKEN_FILENAME))
                .expect("sentinel token written"),
            SENTINEL_TOKEN_CONTENT
        );

        // Verify settings.json written with shim path.
        let settings_path = t3_state.join("settings.json");
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).expect("read settings.json"))
                .expect("parse settings.json");
        assert_eq!(
            parsed["providerInstances"][DEFAULT_T3_INSTANCE_ID]["config"]["binaryPath"].as_str(),
            Some(out.shim_path.to_string_lossy().as_ref())
        );

        daemon.shutdown_and_wait().await.expect("shutdown daemon");
    }
}
