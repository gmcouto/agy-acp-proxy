//! Startup executable identity capture and on-disk replacement detection.
//!
//! Used by `daemon` and `proxy-session` to verify whether a reconnecting `agy-acp-proxy acp`
//! worker matches the running daemon binary and whether its executable on disk was modified,
//! replaced, deleted, or repointed since startup.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

/// Maximum executable size (16 MiB) hashed in full; larger files (such as unstripped Linux debug
/// ELF binaries, which can exceed 250 MiB and hash slowly under unoptimized `dev` builds) use a
/// deterministic 1 MiB multi-region content fingerprint (head + 4 interior windows + tail + size).
const FULL_HASH_MAX_BYTES: u64 = 16 * 1024 * 1024;
const SAMPLED_EDGE_BYTES: usize = 256 * 1024;
const SAMPLED_INTERIOR_BYTES: usize = 128 * 1024;
const SAMPLED_DOMAIN_TAG: &[u8] = b"agy-exe-sampled-v1\0";

/// Result of verifying whether the running executable has changed on disk since startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryChangeStatus {
    /// On-disk binary still matches startup path, size, and SHA-256 digest.
    Unchanged,
    /// On-disk binary was replaced, deleted, repointed, or modified since startup.
    Changed(String),
}

/// Startup identity snapshot of the running `agy-acp-proxy` (or shim) executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableIdentity {
    /// Raw path returned by `std::env::current_exe()` (or injected test path) at startup.
    pub launch_path: PathBuf,
    /// `dunce::canonicalize(&launch_path)` resolved at startup.
    pub canonical_path: PathBuf,
    /// Executable size in bytes at startup.
    pub size_bytes: u64,
    /// Lowercase 64-hex SHA-256 digest of executable bytes at startup.
    pub sha256: String,
    /// When `true` (production `capture_current()`), also checks `std::env::current_exe()`
    /// for Linux `(deleted)` replacements and canonical path drift. Disabled for test paths.
    check_process_exe: bool,
}

static CURRENT_EXECUTABLE_IDENTITY: OnceLock<Option<ExecutableIdentity>> = OnceLock::new();

/// Streams `path` in 64 KiB chunks into SHA-256, returning `(size_bytes, lowercase_hex_digest)`.
pub fn compute_file_size_and_sha256_hex(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    hash_reader(&mut file)
}

/// Computes a deterministic 64-hex content fingerprint for an executable at `path`.
///
/// Files `<= 16 MiB` (all release binaries and test fixtures) receive a full-file SHA-256 digest.
/// Larger files (such as unstripped debug binaries) receive a deterministic 1 MiB multi-region
/// SHA-256 over size + head + 4 evenly spaced interior windows + tail so hashing stays under
/// ~10 ms even in unoptimized debug builds while remaining identical across byte-for-byte shim
/// copies.
pub fn compute_executable_fingerprint(path: &Path) -> std::io::Result<(u64, String)> {
    compute_executable_fingerprint_with_threshold(
        path,
        FULL_HASH_MAX_BYTES,
        SAMPLED_EDGE_BYTES,
        SAMPLED_INTERIOR_BYTES,
    )
}

fn compute_executable_fingerprint_with_threshold(
    path: &Path,
    full_hash_max_bytes: u64,
    edge_bytes: usize,
    interior_bytes: usize,
) -> std::io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size <= full_hash_max_bytes {
        return hash_reader(&mut file);
    }

    let mut hasher = Sha256::new();
    hasher.update(SAMPLED_DOMAIN_TAG);
    hasher.update(size.to_le_bytes());

    let mut offsets: Vec<(u64, usize)> = Vec::with_capacity(6);
    offsets.push((0, edge_bytes));
    for pct in [20u64, 40, 60, 80] {
        let pos = (size.saturating_mul(pct) / 100).min(size.saturating_sub(interior_bytes as u64));
        offsets.push((pos, interior_bytes));
    }
    offsets.push((size.saturating_sub(edge_bytes as u64), edge_bytes));

    let mut buf = vec![0u8; edge_bytes.max(interior_bytes)];
    for (offset, len) in offsets {
        file.seek(SeekFrom::Start(offset))?;
        let mut remaining = len;
        let mut filled = 0usize;
        while remaining > 0 {
            let n = match file.read(&mut buf[filled..filled + remaining]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            filled += n;
            remaining -= n;
        }
        hasher.update(offset.to_le_bytes());
        hasher.update((filled as u64).to_le_bytes());
        hasher.update(&buf[..filled]);
    }

    Ok((size, hex::encode(hasher.finalize())))
}

fn hash_reader<R: Read>(reader: &mut R) -> std::io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        total = total.saturating_add(read as u64);
        hasher.update(&buf[..read]);
    }

    Ok((total, hex::encode(hasher.finalize())))
}

/// Returns the `OnceLock`-cached startup [`ExecutableIdentity`] for the current process.
///
/// Async entrypoints should prime this once via `tokio::task::spawn_blocking` before entering
/// hot paths so hashing a large binary never blocks Tokio worker threads.
pub fn current_executable_identity() -> Option<&'static ExecutableIdentity> {
    CURRENT_EXECUTABLE_IDENTITY
        .get_or_init(ExecutableIdentity::capture_current)
        .as_ref()
}

/// Returns the cached lowercase 64-hex SHA-256 fingerprint of the current executable, if available.
pub fn current_executable_fingerprint() -> Option<String> {
    current_executable_identity().map(|id| id.sha256.clone())
}

impl ExecutableIdentity {
    /// Captures the identity of the currently running executable via `std::env::current_exe()`.
    pub fn capture_current() -> Option<Self> {
        let launch_path = std::env::current_exe().ok()?;
        let canonical_path = dunce::canonicalize(&launch_path).ok()?;
        let (size_bytes, sha256) = compute_executable_fingerprint(&canonical_path).ok()?;
        Some(Self {
            launch_path,
            canonical_path,
            size_bytes,
            sha256,
            check_process_exe: true,
        })
    }

    /// Deterministic constructor from an explicit file path for unit and integration tests.
    pub fn from_path(path: &Path) -> std::io::Result<Self> {
        let canonical_path = dunce::canonicalize(path)?;
        let (size_bytes, sha256) = compute_executable_fingerprint(path)?;
        Ok(Self {
            launch_path: path.to_path_buf(),
            canonical_path,
            size_bytes,
            sha256,
            check_process_exe: false,
        })
    }

    /// Checks whether the on-disk executable has been modified, replaced, deleted, or repointed
    /// since this identity snapshot was captured.
    pub fn check_on_disk(&self) -> BinaryChangeStatus {
        if self.check_process_exe {
            let current_exe = match std::env::current_exe() {
                Ok(path) => path,
                Err(err) => {
                    return BinaryChangeStatus::Changed(format!(
                        "current executable path is no longer resolvable: {err}"
                    ));
                }
            };
            if current_exe.to_string_lossy().ends_with(" (deleted)") {
                return BinaryChangeStatus::Changed(
                    "running executable was deleted or replaced on disk".to_owned(),
                );
            }
            match dunce::canonicalize(&current_exe) {
                Ok(canon) => {
                    if !paths_equal_platform(&canon, &self.canonical_path) {
                        return BinaryChangeStatus::Changed(format!(
                            "running executable canonical path drifted from {} to {}",
                            self.canonical_path.display(),
                            canon.display()
                        ));
                    }
                }
                Err(err) => {
                    return BinaryChangeStatus::Changed(format!(
                        "running executable canonical path could not be resolved: {err}"
                    ));
                }
            }
        }

        match compute_executable_fingerprint(&self.launch_path) {
            Ok((size, sha256)) => {
                if size != self.size_bytes || sha256 != self.sha256 {
                    return BinaryChangeStatus::Changed(format!(
                        "executable bytes changed on disk at {}",
                        self.launch_path.display()
                    ));
                }
            }
            Err(err) => {
                return BinaryChangeStatus::Changed(format!(
                    "executable at {} is no longer readable: {err}",
                    self.launch_path.display()
                ));
            }
        }

        if !paths_equal_platform(&self.canonical_path, &self.launch_path) {
            match dunce::canonicalize(&self.launch_path) {
                Ok(current_canon) => {
                    if !paths_equal_platform(&current_canon, &self.canonical_path) {
                        return BinaryChangeStatus::Changed(format!(
                            "executable symlink target changed from {} to {}",
                            self.canonical_path.display(),
                            current_canon.display()
                        ));
                    }
                }
                Err(err) => {
                    return BinaryChangeStatus::Changed(format!(
                        "executable launch path {} could not be canonicalized: {err}",
                        self.launch_path.display()
                    ));
                }
            }

            match compute_executable_fingerprint(&self.canonical_path) {
                Ok((size, sha256)) => {
                    if size != self.size_bytes || sha256 != self.sha256 {
                        return BinaryChangeStatus::Changed(format!(
                            "canonical executable bytes changed on disk at {}",
                            self.canonical_path.display()
                        ));
                    }
                }
                Err(err) => {
                    return BinaryChangeStatus::Changed(format!(
                        "canonical executable at {} is no longer readable: {err}",
                        self.canonical_path.display()
                    ));
                }
            }
        }

        BinaryChangeStatus::Unchanged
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn from_path_detects_unchanged_same_len_diff_len_and_deleted() {
        let tmp = TempDir::new().expect("tempdir");
        let bin = tmp.path().join("agy-acp-proxy.bin");
        fs::write(&bin, b"version-1-bytes!").expect("write v1");

        let id = ExecutableIdentity::from_path(&bin).expect("identity");
        assert_eq!(id.size_bytes, 16);
        assert_eq!(id.sha256.len(), 64);
        assert_eq!(id.check_on_disk(), BinaryChangeStatus::Unchanged);

        // Overwrite with same length, different bytes -> Changed.
        fs::write(&bin, b"version-2-bytes!").expect("write v2 same len");
        assert!(matches!(id.check_on_disk(), BinaryChangeStatus::Changed(_)));

        // Overwrite with different length -> Changed.
        fs::write(&bin, b"version-3-longer-payload").expect("write v3 diff len");
        assert!(matches!(id.check_on_disk(), BinaryChangeStatus::Changed(_)));

        // Restore original bytes -> Unchanged again.
        fs::write(&bin, b"version-1-bytes!").expect("restore v1");
        assert_eq!(id.check_on_disk(), BinaryChangeStatus::Unchanged);

        // Delete file -> Changed.
        fs::remove_file(&bin).expect("remove bin");
        assert!(matches!(id.check_on_disk(), BinaryChangeStatus::Changed(_)));
    }

    #[test]
    fn from_path_detects_symlink_repoint() {
        let tmp = TempDir::new().expect("tempdir");
        let target_a = tmp.path().join("target-a.bin");
        let target_b = tmp.path().join("target-b.bin");
        let link = tmp.path().join("agy-link");
        fs::write(&target_a, b"binary-payload-a").expect("write a");
        fs::write(&target_b, b"binary-payload-b").expect("write b");

        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target_a, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target_a, &link).is_ok();

        if !linked {
            // Unprivileged Windows environments without Developer Mode cannot create file symlinks.
            return;
        }

        let id = ExecutableIdentity::from_path(&link).expect("identity via symlink");
        assert_eq!(id.check_on_disk(), BinaryChangeStatus::Unchanged);

        // Repoint symlink to target_b (different bytes).
        fs::remove_file(&link).expect("remove old link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_b, &link).expect("relink b");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target_b, &link).expect("relink b");

        assert!(matches!(id.check_on_disk(), BinaryChangeStatus::Changed(_)));

        // Even if target_b has identical bytes to target_a, canonical target drift is still detected.
        fs::write(&target_b, b"binary-payload-a").expect("same bytes in b");
        assert!(matches!(id.check_on_disk(), BinaryChangeStatus::Changed(_)));
    }

    #[test]
    fn hash_reader_retries_eintr_interrupted_reads() {
        struct InterruptingReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupts_remaining: usize,
        }

        impl Read for InterruptingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.interrupts_remaining > 0 {
                    self.interrupts_remaining -= 1;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "simulated EINTR",
                    ));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = (self.data.len() - self.pos).min(buf.len()).min(4);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                self.interrupts_remaining = 1;
                Ok(take)
            }
        }

        let payload = b"interrupt-resilient-sha256-payload";
        let mut reader = InterruptingReader {
            data: payload,
            pos: 0,
            interrupts_remaining: 2,
        };
        let (size, digest) = hash_reader(&mut reader).expect("hash with EINTR retries");
        let (expected_size, expected_digest) =
            hash_reader(&mut &payload[..]).expect("direct slice hash");
        assert_eq!(size, expected_size);
        assert_eq!(digest, expected_digest);
    }

    #[test]
    fn current_executable_identity_captures_and_verifies() {
        let id = current_executable_identity().expect("current exe identity");
        assert_eq!(id.sha256.len(), 64);
        assert_eq!(
            current_executable_fingerprint().as_deref(),
            Some(id.sha256.as_str())
        );
        assert_eq!(id.check_on_disk(), BinaryChangeStatus::Unchanged);
    }

    #[test]
    fn sampled_executable_fingerprint_matches_copies_and_detects_region_or_size_changes() {
        let tmp = TempDir::new().expect("tempdir");
        let bin_a = tmp.path().join("bin-a");
        let bin_b = tmp.path().join("bin-b");

        let original: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        fs::write(&bin_a, &original).expect("write bin_a");
        fs::write(&bin_b, &original).expect("write bin_b");

        // Files <= threshold match exact full-file SHA-256.
        let full_exact = compute_file_size_and_sha256_hex(&bin_a).expect("full sha");
        let full_via_fp =
            compute_executable_fingerprint_with_threshold(&bin_a, 4096, 256, 128).expect("full fp");
        assert_eq!(full_via_fp, full_exact);

        // Files > threshold use deterministic sampled fingerprint matching across byte-identical copies.
        let (size_a, fp_a) =
            compute_executable_fingerprint_with_threshold(&bin_a, 1024, 256, 128).expect("fp_a");
        let (size_b, fp_b) =
            compute_executable_fingerprint_with_threshold(&bin_b, 1024, 256, 128).expect("fp_b");
        assert_eq!(size_a, 4096);
        assert_eq!(size_b, 4096);
        assert_eq!(fp_a.len(), 64);
        assert_eq!(fp_a, fp_b);

        // Mutating head, interior (40%), tail, or size changes the sampled fingerprint.
        for mutate_offset in [10usize, (4096 * 40) / 100 + 8, 4096 - 10] {
            let mut modified = original.clone();
            modified[mutate_offset] ^= 0xff;
            fs::write(&bin_b, &modified).expect("write modified");
            let (_, fp_mod) = compute_executable_fingerprint_with_threshold(&bin_b, 1024, 256, 128)
                .expect("fp_mod");
            assert_ne!(
                fp_mod, fp_a,
                "mutation at offset {mutate_offset} must change sampled fingerprint"
            );
        }

        let mut grown = original.clone();
        grown.push(0x42);
        fs::write(&bin_b, &grown).expect("write grown");
        let (size_grown, fp_grown) =
            compute_executable_fingerprint_with_threshold(&bin_b, 1024, 256, 128)
                .expect("fp_grown");
        assert_eq!(size_grown, 4097);
        assert_ne!(fp_grown, fp_a);
    }
}
