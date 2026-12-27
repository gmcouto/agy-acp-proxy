//! `agy-acp-proxy doctor [--fix] [--json]` diagnostics (online IPC + read-only offline).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read as _};
use std::path::{Path, PathBuf};

use agy_proxy_core::{
    AGY_ACP_PROXY_DATA_DIR_ENV, ANTIGRAVITY_APP_DATA_DIR, AccountRecord, DATA_DIR_SIDECAR_FILENAME,
    DaemonSettings, DoctorCheck, DoctorCheckStatus, DoctorReport, IpcClientRole, IpcRequest,
    IpcResponse, LinkHealthStatus, OAUTH_TOKEN_FILENAME, OAUTH_UNIFIED_SESSION_MARKER_FILENAME,
    OAUTH_UNIFIED_TOKEN_FILENAME, ProxyScheme, SENTINEL_TOKEN_CONTENT, SHARED_ANTIGRAVITY_SUBDIRS,
    USAGE_SYNC_TEMP_PREFIX, USAGE_TEMP_PREFIX, bin_dir, normalize_path_best_effort,
    read_sidecar_data_dir, redact_proxy_url_for_display, tmp_root,
    validate_and_normalize_proxy_url,
};
use agy_proxy_ipc::{RuntimePaths, is_daemon_lock_held};
use agy_proxy_runtime::{
    SentinelSyncOutcome, check_not_recursive_env, default_t3_state_dir, default_user_gemini_dir,
    ensure_canonical_shared_root, inspect_account_home, install_shim, parse_agy_version,
    probe_candidate_version_sync, provision_account_home, resolve_agy_binary_with_prober,
    shim_filename, sweep_orphan_temp_dirs, sync_t3_sentinel, validate_ca_cert_file,
};
use agy_proxy_storage::ReadOnlyStorage;
use anyhow::Context as _;
use sha2::{Digest as _, Sha256};
use sysinfo::{Pid, ProcessRefreshKind, RefreshKind, System};

use crate::cli::DoctorArgs;
use crate::common::{
    CliExitError, LONG_CLI_IPC_TIMEOUT, resolve_effective_data_dir, send_ipc,
    try_connect_running_daemon,
};

/// Runs `agy-acp-proxy doctor [--fix] [--json]`, querying the live daemon when running or
/// executing strict read-only offline diagnostics (plus optional `--fix` filesystem repairs)
/// without ever creating `proxy.db` offline.
pub async fn run(args: DoctorArgs, data_dir: Option<&Path>) -> anyhow::Result<()> {
    let resolved_data_dir = resolve_effective_data_dir(data_dir)?;
    let current_exe =
        std::env::current_exe().context("failed to determine current agy-acp-proxy executable")?;
    let env_pairs = capture_env_pairs();
    let custom_data_dir_env = find_custom_data_dir_env(&env_pairs);

    let runtime_paths = RuntimePaths::resolve(&resolved_data_dir)?;
    let mut report =
        if let Some(conn) = try_connect_running_daemon(&runtime_paths, IpcClientRole::Cli).await? {
            let daemon_report = match send_ipc(
                &conn.client,
                IpcRequest::Doctor {
                    repair_links: args.fix,
                },
                LONG_CLI_IPC_TIMEOUT,
            )
            .await?
            {
                IpcResponse::Doctor(r) => r,
                other => anyhow::bail!("unexpected daemon response to Doctor: {other:?}"),
            };
            augment_online_report(
                daemon_report,
                &resolved_data_dir,
                &current_exe,
                &env_pairs,
                custom_data_dir_env.as_deref(),
                args.fix,
            )
            .await?
        } else if is_daemon_lock_held(&runtime_paths)? {
            anyhow::bail!(
                "daemon lock is held at '{}', but IPC endpoint is unreachable",
                runtime_paths.daemon_lock.display()
            );
        } else {
            let data_dir_for_task = resolved_data_dir.clone();
            let exe_for_task = current_exe.clone();
            let env_for_task = env_pairs.clone();
            let custom_env_for_task = custom_data_dir_env.clone();
            let repair = args.fix;
            tokio::task::spawn_blocking(move || {
                run_offline_doctor_with(
                    &data_dir_for_task,
                    &exe_for_task,
                    &env_for_task,
                    custom_env_for_task.as_deref(),
                    repair,
                )
            })
            .await??
        };

    report.overall_status = compute_overall_status(&report.checks);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human_report(&report);
    }

    if report.overall_status == DoctorCheckStatus::Fail {
        return Err(CliExitError::silent(1).into());
    }
    Ok(())
}

async fn augment_online_report(
    mut report: DoctorReport,
    data_dir: &Path,
    current_exe: &Path,
    env_pairs: &[(String, String)],
    custom_data_dir_env: Option<&str>,
    repair: bool,
) -> anyhow::Result<DoctorReport> {
    let data_dir_owned = data_dir.to_path_buf();
    let exe_owned = current_exe.to_path_buf();
    let custom_owned = custom_data_dir_env.map(str::to_owned);
    let env_owned = env_pairs.to_vec();

    let local_checks = tokio::task::spawn_blocking(move || {
        collect_local_diagnostic_checks(
            &data_dir_owned,
            &exe_owned,
            &env_owned,
            custom_owned.as_deref(),
            repair,
        )
    })
    .await?;

    for check in local_checks {
        merge_or_append_check(&mut report.checks, check);
    }
    Ok(report)
}

/// Executes complete offline `doctor` diagnostics using [`ReadOnlyStorage`] (only when `proxy.db`
/// already exists — never creates `proxy.db` offline!).
pub fn run_offline_doctor_with(
    data_dir: &Path,
    reference_exe: &Path,
    env_pairs: &[(String, String)],
    custom_data_dir_env: Option<&str>,
    repair: bool,
) -> anyhow::Result<DoctorReport> {
    let normalized_data_dir =
        normalize_path_best_effort(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let db_path = normalized_data_dir.join("proxy.db");
    let db_exists = db_path.is_file();

    let (db_check, settings, accounts, tracked_session_ids) = if db_exists {
        match ReadOnlyStorage::open(&db_path) {
            Ok(ro) => {
                let schema_ver = ro.schema_version()?;
                let loaded_settings = ro.get_settings(&normalized_data_dir)?;
                let loaded_accounts = ro.list_accounts()?;
                let loaded_sessions = ro.list_sessions()?;
                let session_ids: Vec<String> =
                    loaded_sessions.into_iter().map(|s| s.session_id).collect();
                let check = DoctorCheck {
                    name: "database".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    message: format!(
                        "Read-only check opened '{}' (schema v{}, {} account(s), {} session(s)).",
                        db_path.display(),
                        schema_ver.unwrap_or(0),
                        loaded_accounts.len(),
                        session_ids.len()
                    ),
                    repaired: false,
                };
                (check, loaded_settings, loaded_accounts, session_ids)
            }
            Err(err) => {
                let check = DoctorCheck {
                    name: "database".to_owned(),
                    status: DoctorCheckStatus::Fail,
                    message: format!(
                        "Failed opening existing database '{}' in read-only mode: {err}",
                        db_path.display()
                    ),
                    repaired: false,
                };
                (
                    check,
                    DaemonSettings::with_defaults(&normalized_data_dir),
                    Vec::new(),
                    Vec::new(),
                )
            }
        }
    } else {
        let check = DoctorCheck {
            name: "database".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "No database initialized yet at '{}' (read-only offline check; no accounts registered).",
                db_path.display()
            ),
            repaired: false,
        };
        (
            check,
            DaemonSettings::with_defaults(&normalized_data_dir),
            Vec::new(),
            Vec::new(),
        )
    };

    let mut checks = Vec::new();

    // 1. Inspect `<data_dir>/tmp` BEFORE probing upstream `agy` so version-probe temp dirs
    //    cannot race with `stale_temp_dirs` or pollute `<data_dir>/tmp` when offline.
    let stale_temp_check = check_stale_temp_dirs(&normalized_data_dir, repair);

    // 2. Upstream `agy` discovery & self-recursion check (probing inside an isolated system temp dir
    //    outside `<data_dir>/tmp` so offline `!repair` leaves zero residue under `<data_dir>`).
    let path_env = find_env_value_ci(env_pairs, "PATH");
    let t3_state = resolve_t3_state_dir_from_env(env_pairs).or_else(default_t3_state_dir);
    let probe_dir = tempfile::Builder::new()
        .prefix("agy-doctor-probe-")
        .tempdir()
        .context("failed to create temporary directory for upstream agy --version probe")?;
    let resolved_agy = resolve_agy_binary_with_prober(
        settings.agy_binary_path.as_deref(),
        t3_state.as_deref(),
        &normalized_data_dir,
        path_env.as_deref(),
        Some(reference_exe),
        |candidate| probe_candidate_version_sync(candidate, probe_dir.path()),
    );
    let _ = sweep_orphan_temp_dirs(&tmp_root(probe_dir.path()));
    drop(probe_dir);

    let (agy_binary, agy_version, proactive_usage_supported, agy_check) = match resolved_agy {
        Ok(bin) => {
            let ver = bin.version.map(|v| v.to_string());
            let proactive = bin
                .capabilities
                .as_ref()
                .is_some_and(|c| c.supports_usage_cli);
            let status = if bin.capabilities.as_ref().is_some_and(|c| c.is_broken) {
                DoctorCheckStatus::Fail
            } else if !proactive {
                DoctorCheckStatus::Warn
            } else {
                DoctorCheckStatus::Pass
            };
            let message = match (&ver, status) {
                (Some(v), DoctorCheckStatus::Pass) => format!(
                    "Resolved upstream agy '{}' (version {v}); proactive usage supported.",
                    bin.path.display()
                ),
                (Some(v), DoctorCheckStatus::Warn) => format!(
                    "Resolved upstream agy '{}' (version {v}); upgrade to >= 1.5.22 for proactive usage polling.",
                    bin.path.display()
                ),
                (Some(v), DoctorCheckStatus::Fail) => format!(
                    "Resolved upstream agy '{}' (version {v}) is below minimum 1.5.1.",
                    bin.path.display()
                ),
                (None, _) => format!(
                    "Resolved upstream agy '{}' (version could not be parsed).",
                    bin.path.display()
                ),
            };
            (
                Some(bin.path),
                ver,
                proactive,
                DoctorCheck {
                    name: "agy_binary".to_owned(),
                    status,
                    message,
                    repaired: false,
                },
            )
        }
        Err(err) => (
            None,
            None,
            false,
            DoctorCheck {
                name: "agy_binary".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Upstream agy binary discovery failed: {err}"),
                repaired: false,
            },
        ),
    };
    checks.push(agy_check);
    checks.push(db_check);

    // 3. Local diagnostic checks (self-recursion env, ARM64 page size, data dir perms/ACL, shim, pre-captured stale temp dirs).
    checks.extend(collect_local_diagnostic_checks_with_temp(
        &normalized_data_dir,
        reference_exe,
        env_pairs,
        custom_data_dir_env,
        repair,
        Some(stale_temp_check),
    ));

    // 3. Canonical shared root check (safe offline check & optional repair).
    checks.push(check_canonical_shared_root_offline(
        &settings.canonical_shared_root,
        db_exists,
        repair,
    ));

    // 4. Per-account home link integrity & stale usage-home token cleanup.
    let user_gemini = default_user_gemini_dir();
    checks.push(check_account_homes_offline(
        &accounts,
        &settings.canonical_shared_root,
        user_gemini.as_deref(),
        repair,
    ));

    // 5. T3 Drop-In profile separation and sentinel check.
    if let Some(sentinel_check) = check_drop_in_sentinel_offline(&settings, &accounts, repair) {
        checks.push(sentinel_check);
    }

    // 6. Read-only sessions DB vs shared conversations/*.db consistency check.
    if !tracked_session_ids.is_empty() {
        checks.push(check_sessions_consistency_offline(
            &settings.canonical_shared_root,
            &tracked_session_ids,
        ));
    }

    // 7. Local-only application-wide proxy configuration check (zero network I/O offline).
    checks.push(check_proxy_config_offline(
        &normalized_data_dir,
        &settings,
        env_pairs,
        agy_version.as_deref(),
        repair,
    ));

    let overall_status = compute_overall_status(&checks);

    Ok(DoctorReport {
        overall_status,
        checks,
        agy_binary,
        agy_version,
        proactive_usage_supported,
        data_dir: normalized_data_dir,
        canonical_shared_root: settings.canonical_shared_root,
        t3_profile_dir: settings.t3_profile_dir,
    })
}

fn collect_local_diagnostic_checks(
    data_dir: &Path,
    reference_exe: &Path,
    env_pairs: &[(String, String)],
    custom_data_dir_env: Option<&str>,
    repair: bool,
) -> Vec<DoctorCheck> {
    collect_local_diagnostic_checks_with_temp(
        data_dir,
        reference_exe,
        env_pairs,
        custom_data_dir_env,
        repair,
        None,
    )
}

fn collect_local_diagnostic_checks_with_temp(
    data_dir: &Path,
    reference_exe: &Path,
    env_pairs: &[(String, String)],
    custom_data_dir_env: Option<&str>,
    repair: bool,
    precomputed_temp_check: Option<DoctorCheck>,
) -> Vec<DoctorCheck> {
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(unused_mut)
    )]
    let mut checks = vec![
        check_self_recursion_env(env_pairs.iter().cloned()),
        check_data_dir_permissions_with(data_dir, custom_data_dir_env),
        inspect_shim_installation(data_dir, reference_exe, repair),
        precomputed_temp_check.unwrap_or_else(|| check_stale_temp_dirs(data_dir, repair)),
    ];

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        checks.push(evaluate_linux_arm64_page_size(unix_kernel_page_size()));
    }

    checks
}

/// Verifies `AGY_ACP_PROXY_ACTIVE=1` is not active in `env_pairs`.
pub fn check_self_recursion_env<I>(env_pairs: I) -> DoctorCheck
where
    I: IntoIterator<Item = (String, String)>,
{
    match check_not_recursive_env(env_pairs) {
        Ok(()) => DoctorCheck {
            name: "self_recursion_env".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: "AGY_ACP_PROXY_ACTIVE recursion guard is clean.".to_owned(),
            repaired: false,
        },
        Err(err) => DoctorCheck {
            name: "self_recursion_env".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: err.to_string(),
            repaired: false,
        },
    }
}

/// Compile-checked Unix kernel page size helper (`rustix::param::page_size()`).
#[cfg(unix)]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64")),
    allow(dead_code)
)]
pub fn unix_kernel_page_size() -> usize {
    rustix::param::page_size()
}

/// Evaluates whether a Linux ARM64 kernel uses the 4 KiB pages required by Antigravity.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64")),
    allow(dead_code)
)]
pub fn evaluate_linux_arm64_page_size(page_size: usize) -> DoctorCheck {
    if page_size == 4096 {
        DoctorCheck {
            name: "linux_arm64_page_size".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: "Linux ARM64 kernel uses 4096-byte (4 KiB) pages.".to_owned(),
            repaired: false,
        }
    } else {
        DoctorCheck {
            name: "linux_arm64_page_size".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "Linux ARM64 kernel page size is {page_size} bytes; Google's linux-arm64 Antigravity runtime requires a 4 KiB page kernel (large-page kernels such as Asahi Linux or Raspberry Pi 5 may fail)."
            ),
            repaired: false,
        }
    }
}

/// Checks `<data_dir>` and optional `AGY_ACP_PROXY_DATA_DIR` for permissive Unix modes (`& 0o077 != 0`)
/// or shared/public Windows locations (`Users\Public`, `ProgramData`, `Windows\Temp`, etc.).
pub fn check_data_dir_permissions_with(
    data_dir: &Path,
    custom_data_dir_env: Option<&str>,
) -> DoctorCheck {
    let custom_trimmed = custom_data_dir_env.map(str::trim).filter(|s| !s.is_empty());

    #[cfg(windows)]
    {
        if let Some(custom) = custom_trimmed
            && is_shared_windows_location(custom)
        {
            return DoctorCheck {
                name: "data_dir_permissions".to_owned(),
                status: DoctorCheckStatus::Warn,
                message: format!(
                    "Custom AGY_ACP_PROXY_DATA_DIR '{custom}' resides inside a shared/public Windows location; prefer a per-user ACL directory such as %LOCALAPPDATA%\\agy-acp-proxy."
                ),
                repaired: false,
            };
        }
        let data_str = data_dir.to_string_lossy();
        if is_shared_windows_location(&data_str) {
            return DoctorCheck {
                name: "data_dir_permissions".to_owned(),
                status: DoctorCheckStatus::Warn,
                message: format!(
                    "Data directory '{}' resides inside a shared/public Windows location; prefer a per-user ACL directory.",
                    data_dir.display()
                ),
                repaired: false,
            };
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = fs::metadata(data_dir) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return DoctorCheck {
                    name: "data_dir_permissions".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    message: format!(
                        "Data directory '{}' has group/world-accessible permissions {:04o}; recommend 0700{}.",
                        data_dir.display(),
                        mode,
                        if custom_trimmed.is_some() {
                            " (custom AGY_ACP_PROXY_DATA_DIR)"
                        } else {
                            ""
                        }
                    ),
                    repaired: false,
                };
            }
        } else if let Some(custom) = custom_trimmed {
            let lowered = custom.to_ascii_lowercase();
            if lowered.starts_with("/tmp/") || lowered.starts_with("/var/tmp/") {
                return DoctorCheck {
                    name: "data_dir_permissions".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    message: format!(
                        "Custom AGY_ACP_PROXY_DATA_DIR '{custom}' is under a shared temporary directory; ensure restrictive 0700 permissions."
                    ),
                    repaired: false,
                };
            }
        }
    }

    let _ = custom_trimmed;
    DoctorCheck {
        name: "data_dir_permissions".to_owned(),
        status: DoctorCheckStatus::Pass,
        message: format!(
            "Data directory '{}' location/permissions look good.",
            data_dir.display()
        ),
        repaired: false,
    }
}

/// Returns `true` when `raw_path` points inside a shared/public Windows directory (`Users\Public`,
/// `Users\Default`, `ProgramData`, `Windows\Temp`, drive-root `\Temp`, or UNC network share).
#[cfg(any(windows, test))]
pub fn is_shared_windows_location(raw_path: &str) -> bool {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let stripped = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .unwrap_or_else(|| trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed).to_owned());

    let normalized = stripped.replace('/', "\\").to_ascii_lowercase();
    let clean = normalized.trim_end_matches('\\');

    // UNC network share (`\\server\share`)
    if clean.starts_with(r"\\") {
        return true;
    }

    if contains_windows_prefix_dir(clean, r"\users\public")
        || contains_windows_prefix_dir(clean, r"\users\default")
        || contains_windows_prefix_dir(clean, r"\programdata")
        || contains_windows_prefix_dir(clean, r"\windows\temp")
    {
        return true;
    }

    // Drive-root `\temp` (e.g. `C:\Temp` or `D:\Temp\foo`), without false-positiving on
    // per-user `%LOCALAPPDATA%\Temp` (`C:\Users\<user>\AppData\Local\Temp`).
    let bytes = clean.as_bytes();
    if bytes.len() >= 7 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let after_drive = &clean[2..];
        if after_drive == r"\temp" || after_drive.starts_with(r"\temp\") {
            return true;
        }
    }

    false
}

#[cfg(any(windows, test))]
fn contains_windows_prefix_dir(lower_clean_path: &str, needle: &str) -> bool {
    if let Some(pos) = lower_clean_path.find(needle) {
        let after = &lower_clean_path[pos + needle.len()..];
        return after.is_empty() || after.starts_with('\\');
    }
    false
}

/// Verifies `<data_dir>/bin/agy[.exe]` existence, `.agy-acp-proxy-data-dir` sidecar accuracy,
/// and symlink target or SHA-256 + size match against `reference_exe`.
pub fn inspect_shim_installation(
    data_dir: &Path,
    reference_exe: &Path,
    repair: bool,
) -> DoctorCheck {
    let bin_root = bin_dir(data_dir);
    let shim_path = bin_root.join(shim_filename());
    let sidecar_path = bin_root.join(DATA_DIR_SIDECAR_FILENAME);

    let shim_meta = fs::symlink_metadata(&shim_path).ok();
    let sidecar_exists = fs::symlink_metadata(&sidecar_path).is_ok();

    if shim_meta.is_none() && !sidecar_exists {
        return DoctorCheck {
            name: "shim_binary".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "No shim installed under '{}' yet (optional; run 'agy-acp-proxy install-shim' to configure T3 Code).",
                bin_root.display()
            ),
            repaired: false,
        };
    }

    let expected_data_dir =
        normalize_path_best_effort(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut issues = Vec::new();

    if shim_meta.is_none() {
        issues.push(format!("missing shim binary '{}'", shim_path.display()));
    } else if let Some(meta) = &shim_meta {
        if is_reparse_or_symlink(&shim_path) {
            match (
                dunce::canonicalize(&shim_path),
                dunce::canonicalize(reference_exe),
            ) {
                (Ok(target), Ok(exe)) if paths_equal_platform(&target, &exe) => {}
                (Ok(target), Ok(exe)) => issues.push(format!(
                    "shim symlink points to '{}' instead of '{}'",
                    target.display(),
                    exe.display()
                )),
                _ => issues.push(format!(
                    "shim symlink '{}' target is broken or unreadable",
                    shim_path.display()
                )),
            }
        } else if meta.file_type().is_file() {
            match (
                file_size_and_sha256(&shim_path),
                file_size_and_sha256(reference_exe),
            ) {
                (Ok(shim_id), Ok(exe_id)) if shim_id == exe_id => {}
                (Ok(_), Ok(_)) => issues.push(format!(
                    "installed shim '{}' does not match current agy-acp-proxy binary (stale/mismatched copy)",
                    shim_path.display()
                )),
                _ => issues.push(format!(
                    "unable to verify SHA-256 of shim '{}'",
                    shim_path.display()
                )),
            }
        } else {
            issues.push(format!(
                "shim path '{}' is not a regular file or symlink",
                shim_path.display()
            ));
        }
    }

    match read_sidecar_data_dir(&bin_root) {
        Some(sidecar_dir) => {
            let norm_sidecar = normalize_path_best_effort(&sidecar_dir).unwrap_or(sidecar_dir);
            if !paths_equal_platform(&norm_sidecar, &expected_data_dir) {
                issues.push(format!(
                    "sidecar '{}' points to '{}' instead of '{}'",
                    sidecar_path.display(),
                    norm_sidecar.display(),
                    expected_data_dir.display()
                ));
            }
        }
        None => {
            issues.push(format!(
                "missing or empty sidecar '{}'",
                sidecar_path.display()
            ));
        }
    }

    if issues.is_empty() {
        return DoctorCheck {
            name: "shim_binary".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "Installed shim '{}' and sidecar match current binary.",
                shim_path.display()
            ),
            repaired: false,
        };
    }

    if repair {
        match install_shim(data_dir, reference_exe, None) {
            Ok(_) => DoctorCheck {
                name: "shim_binary".to_owned(),
                status: DoctorCheckStatus::Pass,
                message: format!(
                    "Refreshed shim '{}' and sidecar (was: {}).",
                    shim_path.display(),
                    issues.join("; ")
                ),
                repaired: true,
            },
            Err(err) => DoctorCheck {
                name: "shim_binary".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Failed to repair shim '{}': {err}", shim_path.display()),
                repaired: false,
            },
        }
    } else {
        DoctorCheck {
            name: "shim_binary".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "{}; run 'agy-acp-proxy install-shim' or 'doctor --fix' to refresh.",
                issues.join("; ")
            ),
            repaired: false,
        }
    }
}

/// Inspects `<data_dir>/tmp` for orphaned dead-PID / `.old-*` entries and measures total stale byte size.
pub fn check_stale_temp_dirs(data_dir: &Path, repair: bool) -> DoctorCheck {
    let tmp_base = tmp_root(data_dir);
    if !tmp_base.exists() {
        return DoctorCheck {
            name: "stale_temp_dirs".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "Temp root '{}' has 0 stale entries (0 bytes).",
                tmp_base.display()
            ),
            repaired: false,
        };
    }

    let mut system = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing()),
    );
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let mut stale_count = 0usize;
    let mut stale_bytes = 0u64;
    let mut live_count = 0usize;
    let mut total_bytes = 0u64;

    if let Ok(entries) = fs::read_dir(&tmp_base) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_bytes = dir_or_file_bytes_no_follow(&path);
            total_bytes = total_bytes.saturating_add(entry_bytes);

            let is_live_pid = if name.contains(".old-") {
                false
            } else if let Some(pid) = parse_pid_prefix(&name) {
                system.process(Pid::from_u32(pid)).is_some()
            } else {
                false
            };

            if is_live_pid {
                live_count += 1;
            } else {
                stale_count += 1;
                stale_bytes = stale_bytes.saturating_add(entry_bytes);
            }
        }
    }

    if stale_count == 0 {
        return DoctorCheck {
            name: "stale_temp_dirs".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "No stale temp directories under '{}' ({live_count} active, {total_bytes} bytes total).",
                tmp_base.display()
            ),
            repaired: false,
        };
    }

    if repair {
        match sweep_orphan_temp_dirs(&tmp_base) {
            Ok(report) => {
                let status = if report.failed > 0 {
                    DoctorCheckStatus::Warn
                } else {
                    DoctorCheckStatus::Pass
                };
                DoctorCheck {
                    name: "stale_temp_dirs".to_owned(),
                    status,
                    message: format!(
                        "Swept {} stale temp entry(ies) (~{stale_bytes} bytes) under '{}' ({} active kept, {} failed).",
                        report.removed,
                        tmp_base.display(),
                        report.skipped_live,
                        report.failed
                    ),
                    repaired: report.removed > 0,
                }
            }
            Err(err) => DoctorCheck {
                name: "stale_temp_dirs".to_owned(),
                status: DoctorCheckStatus::Warn,
                message: format!("Temp directory sweep failed: {err}"),
                repaired: false,
            },
        }
    } else {
        DoctorCheck {
            name: "stale_temp_dirs".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "{stale_count} stale temp entry(ies) occupying {stale_bytes} byte(s) under '{}' ({live_count} active, {total_bytes} byte(s) total); run 'doctor --fix' to clean up.",
                tmp_base.display()
            ),
            repaired: false,
        }
    }
}

fn check_canonical_shared_root_offline(
    shared_root: &Path,
    db_exists: bool,
    repair: bool,
) -> DoctorCheck {
    if is_reparse_or_symlink(shared_root) {
        return DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: format!(
                "canonical_shared_root '{}' must be a real directory, not a symlink or NTFS junction.",
                shared_root.display()
            ),
            repaired: false,
        };
    }

    for sub in SHARED_ANTIGRAVITY_SUBDIRS {
        let sub_path = shared_root.join(sub);
        if is_reparse_or_symlink(&sub_path) {
            return DoctorCheck {
                name: "canonical_shared_root".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!(
                    "canonical_shared_root subdirectory '{}' must be a real directory, not a link.",
                    sub_path.display()
                ),
                repaired: false,
            };
        }
    }

    if !db_exists && !shared_root.exists() && !repair {
        return DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "Canonical shared root '{}' will be initialized on first daemon start.",
                shared_root.display()
            ),
            repaired: false,
        };
    }

    let missing: Vec<&str> = SHARED_ANTIGRAVITY_SUBDIRS
        .iter()
        .copied()
        .filter(|sub| !shared_root.join(sub).is_dir())
        .collect();

    if missing.is_empty() {
        return DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "Canonical shared root '{}' is intact.",
                shared_root.display()
            ),
            repaired: false,
        };
    }

    if repair {
        match ensure_canonical_shared_root(shared_root) {
            Ok(()) => DoctorCheck {
                name: "canonical_shared_root".to_owned(),
                status: DoctorCheckStatus::Pass,
                message: format!(
                    "Repaired missing shared subdirectories ({}) under '{}'.",
                    missing.join(", "),
                    shared_root.display()
                ),
                repaired: true,
            },
            Err(err) => DoctorCheck {
                name: "canonical_shared_root".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Failed to repair canonical shared root: {err}"),
                repaired: false,
            },
        }
    } else {
        DoctorCheck {
            name: "canonical_shared_root".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "Canonical shared root '{}' is missing subdirectories ({}); run 'doctor --fix' to repair.",
                shared_root.display(),
                missing.join(", ")
            ),
            repaired: false,
        }
    }
}

fn check_account_homes_offline(
    accounts: &[AccountRecord],
    shared_root: &Path,
    user_gemini_dir: Option<&Path>,
    repair: bool,
) -> DoctorCheck {
    if accounts.is_empty() {
        return DoctorCheck {
            name: "account_homes".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: "No registered accounts yet.".to_owned(),
            repaired: false,
        };
    }

    let mut issues = Vec::new();
    let mut repaired_any = false;

    for account in accounts {
        let mut insp = match inspect_account_home(
            &account.id,
            &account.gemini_home,
            shared_root,
            user_gemini_dir,
        ) {
            Ok(i) => i,
            Err(err) => {
                issues.push(format!("{} (inspect error: {err})", account.label));
                continue;
            }
        };

        let needs_link_fix = insp
            .links
            .iter()
            .any(|l| l.status != LinkHealthStatus::Healthy)
            || !insp.settings_present;

        if repair && (needs_link_fix || insp.usage_home_token_present) {
            if needs_link_fix {
                if let Err(err) =
                    provision_account_home(&account.gemini_home, shared_root, user_gemini_dir)
                {
                    issues.push(format!("{} (repair failed: {err})", account.label));
                } else {
                    repaired_any = true;
                }
            }
            if insp.usage_home_token_present {
                if let Err(err) = purge_stale_usage_home_tokens(&account.gemini_home) {
                    issues.push(format!(
                        "{} (usage-home token cleanup failed: {err})",
                        account.label
                    ));
                } else {
                    repaired_any = true;
                }
            }
            if let Ok(refreshed) = inspect_account_home(
                &account.id,
                &account.gemini_home,
                shared_root,
                user_gemini_dir,
            ) {
                insp = refreshed;
            }
        }

        let bad_links: Vec<&str> = insp
            .links
            .iter()
            .filter(|l| l.status != LinkHealthStatus::Healthy)
            .map(|l| l.relative_path.as_str())
            .collect();
        if !bad_links.is_empty() || !insp.settings_present {
            issues.push(format!("{} ({})", account.label, bad_links.join(", ")));
        }
        if account.auth_status.is_authenticated() && !insp.token_present {
            issues.push(format!("{} (missing OAuth token file)", account.label));
        }
        if insp.usage_home_token_present {
            issues.push(format!("{} (stale usage-home token copy)", account.label));
        }
    }

    if issues.is_empty() {
        DoctorCheck {
            name: "account_homes".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: if repaired_any {
                format!(
                    "Repaired isolated home links for {} account(s).",
                    accounts.len()
                )
            } else {
                format!("All {} account home(s) are healthy.", accounts.len())
            },
            repaired: repaired_any,
        }
    } else {
        DoctorCheck {
            name: "account_homes".to_owned(),
            status: if repair {
                DoctorCheckStatus::Fail
            } else {
                DoctorCheckStatus::Warn
            },
            message: format!("Issues found in account homes: {}", issues.join("; ")),
            repaired: repaired_any,
        }
    }
}

fn check_drop_in_sentinel_offline(
    settings: &DaemonSettings,
    accounts: &[AccountRecord],
    repair: bool,
) -> Option<DoctorCheck> {
    let t3_dir = settings.t3_profile_dir.as_deref()?;
    let norm_t3 = normalize_path_best_effort(t3_dir).unwrap_or_else(|_| t3_dir.to_path_buf());
    let norm_shared = normalize_path_best_effort(&settings.canonical_shared_root)
        .unwrap_or_else(|_| settings.canonical_shared_root.clone());
    let expected_shared = norm_t3.join(ANTIGRAVITY_APP_DATA_DIR);

    if is_reparse_or_symlink(t3_dir)
        || paths_equal_platform(&norm_t3, &norm_shared)
        || (paths_start_with_ci(&norm_shared, &norm_t3)
            && !paths_equal_platform(&norm_shared, &expected_shared))
    {
        return Some(DoctorCheck {
            name: "drop_in_sentinel".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: format!(
                "t3_profile_dir '{}' overlaps or conflicts with canonical_shared_root '{}'",
                t3_dir.display(),
                settings.canonical_shared_root.display()
            ),
            repaired: false,
        });
    }

    let has_auth = accounts
        .iter()
        .any(|a| a.enabled && a.auth_status.is_authenticated());
    let acp_dir = t3_dir.join(ANTIGRAVITY_APP_DATA_DIR);
    let token_path = acp_dir.join(OAUTH_TOKEN_FILENAME);
    let unified_marker = acp_dir.join(OAUTH_UNIFIED_SESSION_MARKER_FILENAME);
    let unified_token = acp_dir.join(OAUTH_UNIFIED_TOKEN_FILENAME);
    let token_exists = fs::symlink_metadata(&token_path).is_ok();
    let unified_marker_exists = fs::symlink_metadata(&unified_marker).is_ok();
    let unified_token_exists = fs::symlink_metadata(&unified_token).is_ok();
    let is_sentinel = is_t3_sentinel_marker(&token_path);

    if unified_marker_exists && !unified_token_exists {
        return Some(DoctorCheck {
            name: "drop_in_sentinel".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "T3 Drop-In profile '{}' has an orphan '{}' marker without '{}'; T3 Usage -> Limits will treat the profile as signed out until that stale marker is removed.",
                t3_dir.display(),
                OAUTH_UNIFIED_SESSION_MARKER_FILENAME,
                OAUTH_UNIFIED_TOKEN_FILENAME,
            ),
            repaired: false,
        });
    }

    if unified_marker_exists && unified_token_exists {
        return Some(DoctorCheck {
            name: "drop_in_sentinel".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "T3 Drop-In profile '{}' preserves pre-existing unified user OAuth token.",
                t3_dir.display()
            ),
            repaired: false,
        });
    }

    if (has_auth && token_exists) || (!has_auth && !token_exists) {
        return Some(DoctorCheck {
            name: "drop_in_sentinel".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "T3 Drop-In profile '{}' sentinel state matches pool ({} authenticated).",
                t3_dir.display(),
                if has_auth { "active" } else { "empty" }
            ),
            repaired: false,
        });
    }

    if !has_auth && token_exists && !is_sentinel {
        return Some(DoctorCheck {
            name: "drop_in_sentinel".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!(
                "T3 Drop-In profile '{}' preserves pre-existing user OAuth token.",
                t3_dir.display()
            ),
            repaired: false,
        });
    }

    if repair {
        match sync_t3_sentinel(t3_dir, has_auth) {
            Ok(outcome) => Some(DoctorCheck {
                name: "drop_in_sentinel".to_owned(),
                status: DoctorCheckStatus::Pass,
                message: format!(
                    "Synchronized T3 Drop-In sentinel at '{}' ({outcome:?}).",
                    t3_dir.display()
                ),
                repaired: matches!(
                    outcome,
                    SentinelSyncOutcome::Created | SentinelSyncOutcome::Removed
                ),
            }),
            Err(err) => Some(DoctorCheck {
                name: "drop_in_sentinel".to_owned(),
                status: DoctorCheckStatus::Warn,
                message: format!("Failed to synchronize T3 Drop-In sentinel: {err}"),
                repaired: false,
            }),
        }
    } else {
        Some(DoctorCheck {
            name: "drop_in_sentinel".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "T3 Drop-In sentinel at '{}' is out of sync (run 'doctor --fix' to repair).",
                token_path.display()
            ),
            repaired: false,
        })
    }
}

fn check_sessions_consistency_offline(shared_root: &Path, session_ids: &[String]) -> DoctorCheck {
    let conv_dir = shared_root.join("conversations");
    let mut on_disk = HashSet::new();
    if let Ok(entries) = fs::read_dir(&conv_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("db")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                on_disk.insert(stem.to_owned());
            }
        }
    }
    let missing = session_ids
        .iter()
        .filter(|sid| !on_disk.contains(sid.as_str()))
        .count();
    if missing == 0 {
        DoctorCheck {
            name: "sessions_consistency".to_owned(),
            status: DoctorCheckStatus::Pass,
            message: format!("All {} session record(s) match disk.", session_ids.len()),
            repaired: false,
        }
    } else {
        DoctorCheck {
            name: "sessions_consistency".to_owned(),
            status: DoctorCheckStatus::Warn,
            message: format!(
                "{missing} session record(s) reference missing .db files under '{}'.",
                conv_dir.display()
            ),
            repaired: false,
        }
    }
}

/// Validates saved application-wide proxy configuration strictly offline (zero network I/O, zero
/// daemon auto-start, zero `proxy.db` creation, and zero password disclosure).
pub fn check_proxy_config_offline(
    data_dir: &Path,
    settings: &DaemonSettings,
    env_pairs: &[(String, String)],
    agy_version: Option<&str>,
    repair: bool,
) -> DoctorCheck {
    if !settings.proxy.enabled {
        let mut ambient_keys: Vec<&'static str> = Vec::new();
        for candidate in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            if env_pairs
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(candidate) && !v.trim().is_empty())
            {
                ambient_keys.push(candidate);
            }
        }
        let message = if ambient_keys.is_empty() {
            "Application-wide proxy disabled (direct connection).".to_owned()
        } else {
            format!(
                "Application-wide proxy disabled (direct connection; ambient host proxy env detected: {}).",
                ambient_keys.join(", ")
            )
        };
        return DoctorCheck {
            name: "proxy_config".to_owned(),
            status: DoctorCheckStatus::Pass,
            message,
            repaired: false,
        };
    }

    let Some(raw_url) = settings.proxy.url.as_deref() else {
        return DoctorCheck {
            name: "proxy_config".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: "Application-wide proxy is enabled, but proxy.url is not configured."
                .to_owned(),
            repaired: false,
        };
    };

    let endpoint = match validate_and_normalize_proxy_url(raw_url) {
        Ok(ep) => ep,
        Err(err) => {
            let redacted = redact_proxy_url_for_display(raw_url);
            return DoctorCheck {
                name: "proxy_config".to_owned(),
                status: DoctorCheckStatus::Fail,
                message: format!("Configured proxy URL '{redacted}' is invalid: {err}"),
                repaired: false,
            };
        }
    };

    if let Some(ca_path) = settings.proxy.ca_cert_path.as_deref()
        && let Err(err) = validate_ca_cert_file(ca_path)
    {
        return DoctorCheck {
            name: "proxy_config".to_owned(),
            status: DoctorCheckStatus::Fail,
            message: format!(
                "Proxy CA certificate validation failed ({}): {err}",
                endpoint.canonical_url
            ),
            repaired: false,
        };
    }

    let mut status = DoctorCheckStatus::Pass;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut repaired = false;
    let mut warnings: Vec<String> = Vec::new();

    if endpoint.scheme == ProxyScheme::Socks5
        && let Some(ver) = agy_version.and_then(parse_agy_version)
        && (ver.major < 1
            || (ver.major == 1
                && (ver.minor < 5
                    || (ver.minor == 5
                        && (ver.patch < 16 || (ver.patch == 16 && !ver.pre.is_empty()))))))
    {
        status = DoctorCheckStatus::Warn;
        warnings.push(
            "SOCKS5 proxy may fail on agy < 1.5.16 (legacy Python builds lack python-socks); upgrade agy or use an HTTP proxy"
                .to_owned(),
        );
    }

    if settings.proxy.has_password {
        #[cfg(unix)]
        {
            let db_path = data_dir.join("proxy.db");
            let (perm_warnings, perm_repaired) =
                check_and_repair_proxy_db_permissions_unix(&db_path, repair);
            repaired |= perm_repaired;
            if !perm_warnings.is_empty() {
                status = DoctorCheckStatus::Warn;
                warnings.extend(perm_warnings);
            }
        }
        #[cfg(windows)]
        {
            let _ = repair;
            if is_shared_windows_location(&data_dir.to_string_lossy()) {
                status = DoctorCheckStatus::Warn;
                warnings.push(
                    "Proxy credentials are stored under a shared Windows directory; prefer a per-user ACL directory"
                        .to_owned(),
                );
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (data_dir, repair);
        }
    } else {
        let _ = (data_dir, repair);
    }

    let base_message = format!(
        "Proxy configured ({}; offline check — network reachability skipped)",
        endpoint.canonical_url
    );
    let message = if warnings.is_empty() {
        base_message
    } else {
        format!("{base_message}; {}", warnings.join("; "))
    };

    DoctorCheck {
        name: "proxy_config".to_owned(),
        status,
        message,
        repaired,
    }
}

#[cfg(unix)]
fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(unix)]
fn check_and_repair_proxy_db_permissions_unix(db_path: &Path, repair: bool) -> (Vec<String>, bool) {
    use std::os::unix::fs::PermissionsExt as _;

    let candidates = [
        db_path.to_path_buf(),
        sqlite_sidecar_path(db_path, "-wal"),
        sqlite_sidecar_path(db_path, "-shm"),
    ];

    let mut needs_repair = false;
    let mut warnings = Vec::new();
    for path in &candidates {
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!(
                "SQLite file '{}' is a symlink; refusing to modify permissions for stored proxy credentials",
                path.display()
            ));
            continue;
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            if repair {
                needs_repair = true;
            } else {
                warnings.push(format!(
                    "SQLite file '{}' has permissive mode {:04o} while proxy password is saved; run doctor --fix to restrict to 0600",
                    path.display(),
                    mode
                ));
            }
        }
    }

    let mut repaired = false;
    if repair && needs_repair {
        match agy_proxy_storage::enforce_db_file_permissions_unix(db_path) {
            Ok(()) => {
                repaired = true;
                for path in &candidates {
                    let Ok(meta) = fs::symlink_metadata(path) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o077) != 0 {
                        warnings.push(format!(
                            "SQLite file '{}' still has permissive mode {:04o} after chmod 0600",
                            path.display(),
                            mode
                        ));
                    }
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "Failed to enforce 0600 permissions on SQLite files for '{}': {err}",
                    db_path.display()
                ));
            }
        }
    }

    (warnings, repaired)
}

fn purge_stale_usage_home_tokens(account_home: &Path) -> io::Result<()> {
    let cli_dir = account_home
        .join("usage-home")
        .join(".gemini")
        .join("antigravity-cli");
    for filename in [
        OAUTH_TOKEN_FILENAME,
        OAUTH_UNIFIED_TOKEN_FILENAME,
        OAUTH_UNIFIED_SESSION_MARKER_FILENAME,
    ] {
        let path = cli_dir.join(filename);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    if let Ok(entries) = fs::read_dir(&cli_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(USAGE_TEMP_PREFIX) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    let acp_dir = account_home.join(ANTIGRAVITY_APP_DATA_DIR);
    if let Ok(entries) = fs::read_dir(&acp_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(USAGE_SYNC_TEMP_PREFIX) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

fn dir_or_file_bytes_no_follow(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if is_reparse_or_symlink(path) {
        return 0;
    }
    if !meta.file_type().is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_or_file_bytes_no_follow(&entry.path()));
        }
    }
    total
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

fn is_t3_sentinel_marker(token_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(token_path) else {
        return false;
    };
    if is_reparse_or_symlink(token_path)
        || !meta.file_type().is_file()
        || meta.len() != SENTINEL_TOKEN_CONTENT.len() as u64
    {
        return false;
    }
    fs::read(token_path)
        .map(|bytes| bytes == SENTINEL_TOKEN_CONTENT.as_bytes())
        .unwrap_or(false)
}

fn file_size_and_sha256(path: &Path) -> io::Result<(u64, [u8; 32])> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((size, digest))
}

fn parse_pid_prefix(dir_name: &str) -> Option<u32> {
    let (pid_part, rest) = dir_name.split_once('-')?;
    if rest.is_empty() || pid_part.is_empty() || !pid_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid_part.parse::<u32>().ok()
}

fn merge_or_append_check(checks: &mut Vec<DoctorCheck>, incoming: DoctorCheck) {
    if incoming.name == "stale_temp_dirs"
        && let Some(existing) = checks.iter_mut().find(|c| c.name == "temp_dirs")
    {
        reconcile_temp_dirs_check(existing, incoming);
        return;
    }

    if incoming.name == "shim_binary"
        && let Some(existing) = checks.iter_mut().find(|c| c.name == "shim_and_drop_in")
    {
        reconcile_shim_check(existing, incoming);
        return;
    }

    if let Some(existing) = checks.iter_mut().find(|c| c.name == incoming.name) {
        if status_rank(incoming.status) > status_rank(existing.status) {
            *existing = incoming;
        } else if incoming.repaired && !existing.repaired {
            existing.repaired = true;
        }
    } else {
        checks.push(incoming);
    }
}

fn reconcile_temp_dirs_check(existing: &mut DoctorCheck, local: DoctorCheck) {
    let combined_status = max_status(existing.status, local.status);
    let combined_repaired = existing.repaired || local.repaired;

    let merged_message = if existing.repaired && local.status == DoctorCheckStatus::Pass {
        existing.message.clone()
    } else if status_rank(local.status) > status_rank(existing.status)
        || (existing.status == DoctorCheckStatus::Pass
            && local.status == DoctorCheckStatus::Pass
            && !existing.repaired
            && !local.repaired)
    {
        local.message
    } else if existing.message == local.message {
        existing.message.clone()
    } else {
        format!("{}; {}", existing.message, local.message)
    };

    existing.status = combined_status;
    existing.repaired = combined_repaired;
    existing.message = merged_message;
}

fn reconcile_shim_check(existing: &mut DoctorCheck, local: DoctorCheck) {
    let combined_status = max_status(existing.status, local.status);
    let combined_repaired = existing.repaired || local.repaired;

    let merged_message = if existing.message.contains("no PATH/T3 shim installed yet")
        && local.message.starts_with("No shim installed under")
        && local.status == DoctorCheckStatus::Pass
        && !local.repaired
    {
        existing.message.clone()
    } else if existing.message == "Shim and Drop-In configuration look good." {
        local.message
    } else {
        let daemon_notes: Vec<&str> = existing
            .message
            .split("; ")
            .map(str::trim)
            .filter(|part| {
                !part.is_empty()
                    && !(*part == "no PATH/T3 shim installed yet (optional)"
                        && (local.status != DoctorCheckStatus::Pass || local.repaired))
            })
            .collect();
        if daemon_notes.is_empty() {
            local.message
        } else {
            format!("{}; {}", daemon_notes.join("; "), local.message)
        }
    };

    existing.status = combined_status;
    existing.repaired = combined_repaired;
    existing.message = merged_message;
}

const fn max_status(a: DoctorCheckStatus, b: DoctorCheckStatus) -> DoctorCheckStatus {
    if status_rank(b) > status_rank(a) {
        b
    } else {
        a
    }
}

fn compute_overall_status(checks: &[DoctorCheck]) -> DoctorCheckStatus {
    checks
        .iter()
        .map(|c| c.status)
        .max_by_key(|status| status_rank(*status))
        .unwrap_or(DoctorCheckStatus::Pass)
}

const fn status_rank(status: DoctorCheckStatus) -> u8 {
    match status {
        DoctorCheckStatus::Pass => 0,
        DoctorCheckStatus::Warn => 1,
        DoctorCheckStatus::Fail => 2,
    }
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

fn paths_start_with_ci(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let p: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let pre: Vec<String> = prefix
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        !pre.is_empty() && p.starts_with(&pre)
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

fn capture_env_pairs() -> Vec<(String, String)> {
    std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect()
}

fn find_env_value_ci(env_pairs: &[(String, String)], target_key: &str) -> Option<String> {
    env_pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target_key))
        .map(|(_, v)| v.clone())
}

fn resolve_t3_state_dir_from_env(env_pairs: &[(String, String)]) -> Option<PathBuf> {
    if let Some(raw) = find_env_value_ci(env_pairs, "T3CODE_STATE_DIR")
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        return Some(PathBuf::from(raw));
    }
    if let Some(raw) = find_env_value_ci(env_pairs, "T3CODE_HOME")
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        return Some(PathBuf::from(raw).join("userdata"));
    }
    None
}

fn find_custom_data_dir_env(env_pairs: &[(String, String)]) -> Option<String> {
    env_pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(AGY_ACP_PROXY_DATA_DIR_ENV))
        .map(|(_, v)| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn print_human_report(report: &DoctorReport) {
    let overall = match report.overall_status {
        DoctorCheckStatus::Pass => "PASS",
        DoctorCheckStatus::Warn => "WARN",
        DoctorCheckStatus::Fail => "FAIL",
    };
    println!("Doctor overall status: {overall}");
    println!("Data dir:              {}", report.data_dir.display());
    println!(
        "Shared root:           {}",
        report.canonical_shared_root.display()
    );
    if let Some(t3) = &report.t3_profile_dir {
        println!("T3 profile dir:        {}", t3.display());
    }
    if let Some(bin) = &report.agy_binary {
        println!(
            "Upstream agy:          {} ({})",
            bin.display(),
            report.agy_version.as_deref().unwrap_or("unknown")
        );
    }
    println!();
    for check in &report.checks {
        let tag = match check.status {
            DoctorCheckStatus::Pass => "PASS",
            DoctorCheckStatus::Warn => "WARN",
            DoctorCheckStatus::Fail => "FAIL",
        };
        let repaired_tag = if check.repaired { " [repaired]" } else { "" };
        println!("[{tag}]{repaired_tag} {}: {}", check.name, check.message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn offline_doctor_detects_shared_data_dir_mismatched_shim_stale_temp_bytes_and_no_db_create() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("pool-data");
        fs::create_dir_all(&data_dir).expect("mkdir data");

        // Reference current proxy executable bytes.
        let ref_exe = tmp.path().join("agy-acp-proxy-current.exe");
        fs::write(&ref_exe, b"new-proxy-binary-v2").expect("write ref exe");

        // Install a stale/mismatched shim binary copy and sidecar.
        let bin_root = bin_dir(&data_dir);
        fs::create_dir_all(&bin_root).expect("mkdir bin");
        let shim_path = bin_root.join(shim_filename());
        fs::write(&shim_path, b"old-stale-shim-v1").expect("write stale shim");
        fs::write(
            bin_root.join(DATA_DIR_SIDECAR_FILENAME),
            format!("{}\n", data_dir.display()),
        )
        .expect("write sidecar");

        // Spawn & await a short child to obtain a guaranteed-dead PID for stale temp detection.
        #[cfg(windows)]
        let mut dead_child = std::process::Command::new("cmd")
            .args(["/c", "exit", "0"])
            .spawn()
            .expect("spawn cmd");
        #[cfg(not(windows))]
        let mut dead_child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn sh");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        let stale_dir = tmp_root(&data_dir).join(format!("{dead_pid}-unpack-abc"));
        fs::create_dir_all(&stale_dir).expect("mkdir stale");
        let payload = vec![b'X'; 4096];
        fs::write(stale_dir.join("bundle.bin"), &payload).expect("write stale bytes");

        // Confirm proxy.db does NOT exist before running offline doctor.
        let db_path = data_dir.join("proxy.db");
        assert!(!db_path.exists());

        let report =
            run_offline_doctor_with(&data_dir, &ref_exe, &[], None, false).expect("offline doctor");

        // Must NEVER create proxy.db offline.
        assert!(
            !db_path.exists(),
            "offline doctor must never create proxy.db"
        );

        let db_check = report
            .checks
            .iter()
            .find(|c| c.name == "database")
            .expect("database check");
        assert_eq!(db_check.status, DoctorCheckStatus::Pass);

        let shim_check = report
            .checks
            .iter()
            .find(|c| c.name == "shim_binary")
            .expect("shim_binary check");
        assert_eq!(shim_check.status, DoctorCheckStatus::Warn);
        assert!(
            shim_check.message.contains("stale") || shim_check.message.contains("mismatch"),
            "unexpected shim check message: {}",
            shim_check.message
        );

        let temp_check = report
            .checks
            .iter()
            .find(|c| c.name == "stale_temp_dirs")
            .expect("stale_temp_dirs check");
        assert_eq!(temp_check.status, DoctorCheckStatus::Warn);
        assert!(
            temp_check.message.contains("4096 byte(s)"),
            "expected exact stale byte count in message, got: {}",
            temp_check.message
        );

        // Self-recursion guard detection check.
        let rec =
            check_self_recursion_env(vec![("AGY_ACP_PROXY_ACTIVE".to_owned(), "1".to_owned())]);
        assert_eq!(rec.status, DoctorCheckStatus::Fail);

        // Run with `repair = true` -> refreshes shim and sweeps stale temp bytes without creating DB!
        let repaired = run_offline_doctor_with(&data_dir, &ref_exe, &[], None, true)
            .expect("offline doctor --fix");
        assert!(!db_path.exists());
        let repaired_shim = repaired
            .checks
            .iter()
            .find(|c| c.name == "shim_binary")
            .expect("repaired shim check");
        assert_eq!(repaired_shim.status, DoctorCheckStatus::Pass);
        assert!(repaired_shim.repaired);
        assert_eq!(
            fs::read(&shim_path).expect("read refreshed shim"),
            b"new-proxy-binary-v2"
        );
        let repaired_temp = repaired
            .checks
            .iter()
            .find(|c| c.name == "stale_temp_dirs")
            .expect("repaired temp check");
        assert_eq!(repaired_temp.status, DoctorCheckStatus::Pass);
        assert!(repaired_temp.repaired);
        assert!(!stale_dir.exists());
    }

    #[test]
    fn shared_data_dir_and_arm64_page_size_checks_warn_appropriately() {
        // Shared Windows path detection (platform-independent helper).
        assert!(is_shared_windows_location(r"C:\Users\Public\agy-pool"));
        assert!(is_shared_windows_location(r"C:\ProgramData\agy-pool"));
        assert!(is_shared_windows_location(r"C:\Windows\Temp\agy-pool"));
        assert!(is_shared_windows_location(r"C:\Temp\agy-pool"));
        assert!(is_shared_windows_location(r"\\server\share\agy-pool"));
        assert!(!is_shared_windows_location(
            r"C:\Users\example-user\AppData\Local\Temp\agy-pool"
        ));
        assert!(!is_shared_windows_location(
            r"C:\Users\example-user\AppData\Local\agy-acp-proxy"
        ));

        #[cfg(windows)]
        {
            let warn = check_data_dir_permissions_with(
                Path::new(r"C:\Users\Public\agy-pool"),
                Some(r"C:\Users\Public\agy-pool"),
            );
            assert_eq!(warn.status, DoctorCheckStatus::Warn);

            let warn_win_temp = check_data_dir_permissions_with(
                Path::new(r"C:\Windows\Temp\agy-pool"),
                Some(r"C:\Windows\Temp\agy-pool"),
            );
            assert_eq!(warn_win_temp.status, DoctorCheckStatus::Warn);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let tmp = TempDir::new().expect("tempdir");
            let shared_unix_dir = tmp.path().join("world-readable-data");
            fs::create_dir_all(&shared_unix_dir).expect("mkdir");
            fs::set_permissions(&shared_unix_dir, fs::Permissions::from_mode(0o755))
                .expect("chmod 0755");
            let warn = check_data_dir_permissions_with(
                &shared_unix_dir,
                Some(shared_unix_dir.to_string_lossy().as_ref()),
            );
            assert_eq!(warn.status, DoctorCheckStatus::Warn);

            fs::set_permissions(&shared_unix_dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
            let pass = check_data_dir_permissions_with(
                &shared_unix_dir,
                Some(shared_unix_dir.to_string_lossy().as_ref()),
            );
            assert_eq!(pass.status, DoctorCheckStatus::Pass);

            assert!(unix_kernel_page_size() >= 4096);
        }

        // Linux ARM64 page size evaluator (4 KiB pass vs 16 KiB/64 KiB warn).
        assert_eq!(
            evaluate_linux_arm64_page_size(4096).status,
            DoctorCheckStatus::Pass
        );
        assert_eq!(
            evaluate_linux_arm64_page_size(16384).status,
            DoctorCheckStatus::Warn
        );
    }

    #[tokio::test]
    async fn offline_doctor_inside_tokio_runtime_passes_stale_temp_dirs_and_leaves_tmp_absent() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("clean-pool");
        fs::create_dir_all(&data_dir).expect("mkdir data");

        let ref_exe = tmp.path().join("agy-acp-proxy.exe");
        fs::write(&ref_exe, b"proxy-exe-bytes").expect("write ref exe");

        let mock_bin_dir = tmp.path().join("mock-path");
        fs::create_dir_all(&mock_bin_dir).expect("mkdir mock path");
        let mock_src = agy_proxy_core::resolve_mock_agy_bin().expect("resolve mock-agy");
        let agy_on_path = mock_bin_dir.join(shim_filename());
        fs::copy(&mock_src, &agy_on_path).expect("copy mock-agy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&agy_on_path, fs::Permissions::from_mode(0o755))
                .expect("chmod mock agy");
        }

        let isolated_t3_state = tmp.path().join("empty-t3-state");
        fs::create_dir_all(&isolated_t3_state).expect("mkdir empty t3 state");
        let path_env = std::env::join_paths([&mock_bin_dir])
            .expect("join PATH")
            .to_string_lossy()
            .into_owned();
        let env_pairs = vec![
            ("PATH".to_owned(), path_env),
            (
                "T3CODE_STATE_DIR".to_owned(),
                isolated_t3_state.to_string_lossy().into_owned(),
            ),
        ];

        assert!(!tmp_root(&data_dir).exists());

        let data_clone = data_dir.clone();
        let exe_clone = ref_exe.clone();
        let report = tokio::task::spawn_blocking(move || {
            run_offline_doctor_with(&data_clone, &exe_clone, &env_pairs, None, false)
        })
        .await
        .expect("join spawn_blocking")
        .expect("offline doctor inside tokio runtime");

        assert_eq!(report.agy_version.as_deref(), Some("1.5.22"));
        assert!(report.proactive_usage_supported);

        let stale_check = report
            .checks
            .iter()
            .find(|c| c.name == "stale_temp_dirs")
            .expect("stale_temp_dirs check");
        assert_eq!(stale_check.status, DoctorCheckStatus::Pass);
        assert!(
            stale_check.message.contains("0 stale entries"),
            "unexpected stale_temp_dirs message: {}",
            stale_check.message
        );
        assert!(
            !tmp_root(&data_dir).exists(),
            "offline !repair doctor must leave absent <data_dir>/tmp untouched"
        );
    }

    #[tokio::test]
    async fn augment_online_report_reconciles_temp_and_shim_checks_without_duplicates() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("online-pool");
        fs::create_dir_all(&data_dir).expect("mkdir data");

        let ref_exe = tmp.path().join("agy-acp-proxy.exe");
        fs::write(&ref_exe, b"proxy-v2").expect("write ref exe");

        // Create stale shim + missing sidecar AND stale `.old-*` temp dir.
        let bin_root = bin_dir(&data_dir);
        fs::create_dir_all(&bin_root).expect("mkdir bin");
        fs::write(bin_root.join(shim_filename()), b"stale-shim-v1").expect("write stale shim");

        let stale_old = tmp_root(&data_dir).join("999999-probe.old-stale");
        fs::create_dir_all(&stale_old).expect("mkdir stale");
        fs::write(stale_old.join("payload.bin"), vec![b'A'; 512]).expect("write payload");

        let daemon_report = DoctorReport {
            overall_status: DoctorCheckStatus::Pass,
            checks: vec![
                DoctorCheck {
                    name: "agy_binary".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    message: "Resolved upstream agy (1.5.22)".to_owned(),
                    repaired: false,
                },
                DoctorCheck {
                    name: "data_dir_permissions".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    message: "Data directory accessible".to_owned(),
                    repaired: false,
                },
                DoctorCheck {
                    name: "shim_and_drop_in".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    message: "T3 Drop-In configured at '/tmp/t3'".to_owned(),
                    repaired: false,
                },
                DoctorCheck {
                    name: "temp_dirs".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    message: "1 active/pending entry(ies).".to_owned(),
                    repaired: false,
                },
            ],
            agy_binary: Some(PathBuf::from("/usr/bin/agy")),
            agy_version: Some("1.5.22".to_owned()),
            proactive_usage_supported: true,
            data_dir: data_dir.clone(),
            canonical_shared_root: data_dir.join("shared"),
            t3_profile_dir: None,
        };

        let merged = augment_online_report(daemon_report, &data_dir, &ref_exe, &[], None, false)
            .await
            .expect("augment online report");

        assert_eq!(
            merged
                .checks
                .iter()
                .filter(|c| c.name == "temp_dirs" || c.name == "stale_temp_dirs")
                .count(),
            1,
            "must not emit duplicate temp_dirs/stale_temp_dirs checks: {:?}",
            merged.checks
        );
        assert_eq!(
            merged
                .checks
                .iter()
                .filter(|c| c.name == "shim_and_drop_in" || c.name == "shim_binary")
                .count(),
            1,
            "must not emit duplicate shim_and_drop_in/shim_binary checks: {:?}",
            merged.checks
        );

        let temp_check = merged
            .checks
            .iter()
            .find(|c| c.name == "temp_dirs")
            .expect("merged temp_dirs");
        assert_eq!(temp_check.status, DoctorCheckStatus::Warn);
        assert!(temp_check.message.contains("512 byte(s)"));

        let shim_check = merged
            .checks
            .iter()
            .find(|c| c.name == "shim_and_drop_in")
            .expect("merged shim_and_drop_in");
        assert_eq!(shim_check.status, DoctorCheckStatus::Warn);
        assert!(shim_check.message.contains("T3 Drop-In configured"));
        assert!(shim_check.message.contains("missing or empty sidecar"));
    }

    #[test]
    fn offline_proxy_config_check_validates_url_ca_legacy_socks5_and_ambient_env() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("pool");
        fs::create_dir_all(&data_dir).expect("mkdir");

        // 1. Disabled without ambient env -> Pass.
        let mut settings = DaemonSettings::with_defaults(&data_dir);
        let disabled = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(disabled.name, "proxy_config");
        assert_eq!(disabled.status, DoctorCheckStatus::Pass);
        assert!(disabled.message.contains("disabled"));

        // 2. Disabled with ambient env -> Pass noting only key names (never values).
        let env_pairs = vec![(
            "HTTPS_PROXY".to_owned(),
            "http://secretuser:topsecret@127.0.0.1:8080".to_owned(),
        )];
        let ambient =
            check_proxy_config_offline(&data_dir, &settings, &env_pairs, Some("1.5.24"), false);
        assert_eq!(ambient.status, DoctorCheckStatus::Pass);
        assert!(ambient.message.contains("HTTPS_PROXY"));
        assert!(!ambient.message.contains("topsecret"));

        // 3. Enabled without URL -> Fail.
        settings.proxy.enabled = true;
        settings.proxy.url = None;
        let missing_url =
            check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(missing_url.status, DoctorCheckStatus::Fail);

        // 4. Enabled with invalid URL containing secret -> Fail with redacted message.
        settings.proxy.url = Some("socks4://alice:leaked-pw@127.0.0.1:1080".to_owned());
        let bad_url = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(bad_url.status, DoctorCheckStatus::Fail);
        assert!(!bad_url.message.contains("leaked-pw"));

        // 5. Enabled with valid SOCKS5 URL + missing CA cert -> Fail.
        settings.proxy.url = Some("socks5://127.0.0.1:1080".to_owned());
        settings.proxy.ca_cert_path = Some(tmp.path().join("missing-ca.pem"));
        let bad_ca = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(bad_ca.status, DoctorCheckStatus::Fail);

        // 6. Valid PEM CA cert + legacy agy < 1.5.16 SOCKS5 -> Warn.
        let ca_path = tmp.path().join("corp-ca.pem");
        fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca");
        settings.proxy.ca_cert_path = Some(ca_path);
        let legacy = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.15"), false);
        assert_eq!(legacy.status, DoctorCheckStatus::Warn);
        assert!(legacy.message.contains("python-socks"));

        // 7. Modern agy >= 1.5.16 + valid CA cert -> Pass (zero network I/O even on unreachable port).
        let modern = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.16"), false);
        assert_eq!(modern.status, DoctorCheckStatus::Pass);
        assert!(modern.message.contains("socks5://127.0.0.1:1080"));
        assert!(!data_dir.join("proxy.db").exists());
    }

    #[cfg(windows)]
    #[test]
    fn offline_proxy_config_check_warns_on_shared_windows_location_when_password_saved() {
        let shared_dir = Path::new(r"C:\Users\Public\agy-acp-proxy-test");
        let private_dir = Path::new(r"C:\Users\TestUser\AppData\Local\agy-acp-proxy-test");

        let mut settings = DaemonSettings::with_defaults(shared_dir);
        settings.proxy.enabled = true;
        settings.proxy.url = Some("http://127.0.0.1:8080".to_owned());
        settings.proxy.has_password = true;

        let shared_warn =
            check_proxy_config_offline(shared_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(shared_warn.status, DoctorCheckStatus::Warn);
        assert!(!shared_warn.repaired);
        assert!(
            shared_warn.message.contains("shared Windows directory"),
            "expected shared Windows directory warning, got: {}",
            shared_warn.message
        );

        let private_pass =
            check_proxy_config_offline(private_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(private_pass.status, DoctorCheckStatus::Pass);
        assert!(!private_pass.repaired);

        // Without a saved password, shared location check is not emitted by proxy_config.
        settings.proxy.has_password = false;
        let no_pw = check_proxy_config_offline(shared_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(no_pw.status, DoctorCheckStatus::Pass);
    }

    #[cfg(unix)]
    #[test]
    fn offline_proxy_config_check_warns_and_repairs_db_permissions_when_password_saved_unix() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("pool");
        fs::create_dir_all(&data_dir).expect("mkdir");

        let db_path = data_dir.join("proxy.db");
        let wal_path = data_dir.join("proxy.db-wal");
        fs::write(&db_path, b"").expect("write db");
        fs::write(&wal_path, b"").expect("write wal");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).expect("chmod db 0644");
        fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644)).expect("chmod wal 0644");

        let mut settings = DaemonSettings::with_defaults(&data_dir);
        settings.proxy.enabled = true;
        settings.proxy.url = Some("http://127.0.0.1:8080".to_owned());
        settings.proxy.has_password = true;

        // Without --fix: warns on permissive 0o644 permissions and leaves mode untouched.
        let warn = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), false);
        assert_eq!(warn.status, DoctorCheckStatus::Warn);
        assert!(!warn.repaired);
        assert!(warn.message.contains("0644"), "message: {}", warn.message);
        assert_eq!(
            fs::symlink_metadata(&db_path)
                .expect("meta db")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // With --fix: repairs regular DB and sidecar files to 0o600.
        let fixed = check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), true);
        assert_eq!(fixed.status, DoctorCheckStatus::Pass);
        assert!(fixed.repaired);
        assert_eq!(
            fs::symlink_metadata(&db_path)
                .expect("meta db")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&wal_path)
                .expect("meta wal")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Symlinked sidecar must NOT have its target's permissions modified even with --fix.
        let external_target = tmp.path().join("external-target");
        fs::write(&external_target, b"").expect("write target");
        fs::set_permissions(&external_target, fs::Permissions::from_mode(0o644))
            .expect("chmod target 0644");
        let shm_link = data_dir.join("proxy.db-shm");
        symlink(&external_target, &shm_link).expect("symlink shm");

        let symlink_warn =
            check_proxy_config_offline(&data_dir, &settings, &[], Some("1.5.24"), true);
        assert_eq!(symlink_warn.status, DoctorCheckStatus::Warn);
        assert!(
            symlink_warn.message.contains("symlink"),
            "message: {}",
            symlink_warn.message
        );
        assert_eq!(
            fs::symlink_metadata(&external_target)
                .expect("meta target")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }
}
