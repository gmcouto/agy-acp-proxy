//! Shared test-support helpers gated behind the `test-support` feature.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use anyhow::{Context, bail};

static MOCK_AGY_BIN: OnceLock<Result<PathBuf, String>> = OnceLock::new();

/// Resolves (and builds once if needed) the workspace `mock-agy` test executable.
///
/// Works seamlessly under both `cargo test --workspace` (where `crates/mock-agy/tests/smoke.rs`
/// builds the binary) and single-crate `cargo test -p <crate>` invocations, as well as custom
/// `CARGO_TARGET_DIR` and release/debug profile layouts.
pub fn resolve_mock_agy_bin() -> anyhow::Result<PathBuf> {
    let result =
        MOCK_AGY_BIN.get_or_init(|| resolve_or_build_mock_agy().map_err(|e| format!("{e:#}")));
    match result {
        Ok(path) => Ok(path.clone()),
        Err(msg) => bail!("{msg}"),
    }
}

fn resolve_or_build_mock_agy() -> anyhow::Result<PathBuf> {
    let bin_name = format!("mock-agy{}", std::env::consts::EXE_SUFFIX);

    for key in ["CARGO_BIN_EXE_mock-agy", "CARGO_BIN_EXE_mock_agy"] {
        if let Some(path) = std::env::var_os(key).map(PathBuf::from)
            && path.is_file()
        {
            return Ok(dunce::canonicalize(&path).unwrap_or(path));
        }
    }

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .context("failed to locate workspace root from CARGO_MANIFEST_DIR")?
        .to_path_buf();

    let (profile_dir, is_release, target_triple) = detect_profile_dir(&workspace_root)?;
    let candidate = profile_dir.join(&bin_name);
    if candidate.is_file() {
        return Ok(dunce::canonicalize(&candidate).unwrap_or(candidate));
    }

    let cargo_bin = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    let mut cmd = Command::new(cargo_bin);
    cmd.arg("build")
        .arg("--bin")
        .arg("mock-agy")
        .arg("--manifest-path")
        .arg(workspace_root.join("Cargo.toml"));

    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        cmd.arg("--target-dir").arg(target_dir);
    }
    if is_release {
        cmd.arg("--release");
    }
    if let Some(triple) = target_triple {
        cmd.arg("--target").arg(triple);
    }

    let output = cmd
        .output()
        .context("failed to execute `cargo build --bin mock-agy`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`cargo build --bin mock-agy` failed with status {}: {stderr}",
            output.status
        );
    }

    if candidate.is_file() {
        return Ok(dunce::canonicalize(&candidate).unwrap_or(candidate));
    }

    bail!(
        "`cargo build --bin mock-agy` succeeded, but '{}' was not found",
        candidate.display()
    );
}

fn detect_profile_dir(workspace_root: &Path) -> anyhow::Result<(PathBuf, bool, Option<String>)> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(deps_dir) = exe.parent()
        && deps_dir.file_name().and_then(|n| n.to_str()) == Some("deps")
        && let Some(profile_dir) = deps_dir.parent()
    {
        let profile_name = profile_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("debug");
        let is_release = profile_name == "release";

        let target_dir = resolve_target_dir(workspace_root);
        let triple = profile_dir
            .parent()
            .filter(|parent| *parent != target_dir)
            .and_then(|parent| parent.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_owned);

        return Ok((profile_dir.to_path_buf(), is_release, triple));
    }

    let target_dir = resolve_target_dir(workspace_root);
    Ok((target_dir.join("debug"), false, None))
}

fn resolve_target_dir(workspace_root: &Path) -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(raw) if !raw.is_empty() => {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else {
                workspace_root.join(p)
            }
        }
        _ => workspace_root.join("target"),
    }
}
