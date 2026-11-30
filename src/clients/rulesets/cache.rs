//! Content-addressed on-disk cache for fetched rulesets.
//!
//! Rulesets are cached under `<cache_root>/<source_id>/<commit>/`. A cache
//! entry is considered valid when that directory exists and contains a
//! `bundle_manifest.yaml` file written by [`write_cached_manifest`]. The
//! rule files of the bundle live in the same directory. Do not change this
//! layout: the scanner reads it independently.
//!
//! Next to the commit directories each source keeps a small `latest.yaml`
//! pointer ([`LatestPointer`]) recording the most recently synced commit so a
//! re-sync can report a changed SHA. It is additive and does not alter the
//! commit-directory layout.
//!
//! Every function has a `*_in` form taking an explicit cache root so that
//! tests and library callers never touch the real OS cache directory.
//!
//! # Boundary contract
//!
//! This module MUST NOT import from `src/scanner/sast/`. It operates only
//! on bytes, paths, and its own types.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::clients::rulesets::error::AcquisitionError;
use crate::clients::rulesets::manifest::BundleManifest;

// ---------------------------------------------------------------------------
// Cache root
// ---------------------------------------------------------------------------

/// Returns the cache directory root for xzardgz rulesets.
///
/// The path is constructed as `<cache_dir>/xzardgz/rulesets/` where
/// `<cache_dir>` is obtained from [`dirs::cache_dir`]. If `dirs::cache_dir`
/// returns `None`, the function falls back to `$HOME/.cache` via
/// [`dirs::home_dir`], and finally to a relative `.cache` directory.
///
/// # Returns
///
/// A [`PathBuf`] pointing at the xzardgz rulesets cache directory. The
/// directory is not created by this function.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::cache::rulesets_cache_root;
///
/// let root = rulesets_cache_root();
/// // The tail components are always the same regardless of OS.
/// assert!(root.ends_with("xzardgz/rulesets"));
/// ```
pub fn rulesets_cache_root() -> PathBuf {
    let base = dirs::cache_dir().unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".cache")
    });
    base.join("xzardgz").join("rulesets")
}

// ---------------------------------------------------------------------------
// cache_path_for
// ---------------------------------------------------------------------------

/// Returns the cache directory path for a specific source at a specific commit.
///
/// Path: `<cache_root>/<source_id>/<commit>/`
///
/// The directory is not created by this function.
///
/// # Arguments
///
/// * `source_id` - The source identifier from the sources manifest.
/// * `commit` - The resolved git commit SHA (or any string key for non-git sources).
///
/// # Returns
///
/// A [`PathBuf`] for the cache directory of `(source_id, commit)`.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::cache::cache_path_for;
///
/// let p = cache_path_for("0xdea", "abc");
/// assert!(p.ends_with("rulesets/0xdea/abc"));
/// ```
pub fn cache_path_for(source_id: &str, commit: &str) -> PathBuf {
    cache_path_in(&rulesets_cache_root(), source_id, commit)
}

/// Like [`cache_path_for`] but relative to an explicit cache `root`.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use xzardgz::clients::rulesets::cache::cache_path_in;
///
/// let p = cache_path_in(Path::new("/c"), "s", "k");
/// assert_eq!(p, Path::new("/c/s/k"));
/// ```
pub fn cache_path_in(root: &Path, source_id: &str, commit: &str) -> PathBuf {
    root.join(source_id).join(commit)
}

// ---------------------------------------------------------------------------
// is_cached
// ---------------------------------------------------------------------------

/// Returns `true` when a valid cached copy exists for `(source_id, commit)`.
///
/// A cached copy is valid when the directory returned by [`cache_path_for`]
/// exists and contains a `bundle_manifest.yaml` file.
///
/// # Arguments
///
/// * `source_id` - The source identifier from the sources manifest.
/// * `commit` - The resolved git commit SHA.
///
/// # Returns
///
/// `true` if the cache entry is present and valid; `false` otherwise.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::cache::is_cached;
///
/// assert!(!is_cached("no-such-source-xzardgz-doc", "0".repeat(40).as_str()));
/// ```
pub fn is_cached(source_id: &str, commit: &str) -> bool {
    is_cached_in(&rulesets_cache_root(), source_id, commit)
}

/// Like [`is_cached`] but relative to an explicit cache `root`.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use xzardgz::clients::rulesets::cache::is_cached_in;
///
/// assert!(!is_cached_in(Path::new("/nonexistent-root"), "s", "k"));
/// ```
pub fn is_cached_in(root: &Path, source_id: &str, commit: &str) -> bool {
    let path = cache_path_in(root, source_id, commit);
    path.is_dir() && path.join("bundle_manifest.yaml").is_file()
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Read a [`BundleManifest`] from the given cache directory.
///
/// Returns `None` if the `bundle_manifest.yaml` file is absent or cannot
/// be parsed.
fn read_manifest_from_dir(dir: &Path) -> Option<BundleManifest> {
    let path = dir.join("bundle_manifest.yaml");
    let content = std::fs::read_to_string(&path).ok()?;
    serde_yaml::from_str(&content).ok()
}

/// Serialise `manifest` to `bundle_manifest.yaml` inside `dir`.
///
/// Creates `dir` and any missing parent directories. Returns
/// [`AcquisitionError::Io`] if the directory or file cannot be written, and
/// [`AcquisitionError::ManifestParse`] if serialization fails.
fn write_manifest_to_dir(dir: &Path, manifest: &BundleManifest) -> Result<(), AcquisitionError> {
    std::fs::create_dir_all(dir).map_err(|e| AcquisitionError::Io {
        path: dir.display().to_string(),
        cause: format!("failed to create cache directory: {e}"),
    })?;
    let content = serde_yaml::to_string(manifest)
        .map_err(|e| AcquisitionError::ManifestParse(e.to_string()))?;
    let manifest_path = dir.join("bundle_manifest.yaml");
    std::fs::write(&manifest_path, content).map_err(|e| AcquisitionError::Io {
        path: manifest_path.display().to_string(),
        cause: format!("failed to write bundle_manifest.yaml: {e}"),
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// read_cached_manifest
// ---------------------------------------------------------------------------

/// Read and deserialise the [`BundleManifest`] from the cache.
///
/// Returns `None` if the cache entry does not exist or the manifest cannot
/// be parsed.
///
/// # Arguments
///
/// * `source_id` - The source identifier from the sources manifest.
/// * `commit` - The resolved git commit SHA.
///
/// # Returns
///
/// `Some(manifest)` on success, `None` if absent or parse fails.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::cache::read_cached_manifest;
///
/// assert!(read_cached_manifest("no-such-source-xzardgz-doc", "k").is_none());
/// ```
pub fn read_cached_manifest(source_id: &str, commit: &str) -> Option<BundleManifest> {
    read_cached_manifest_in(&rulesets_cache_root(), source_id, commit)
}

/// Like [`read_cached_manifest`] but relative to an explicit cache `root`.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use xzardgz::clients::rulesets::cache::read_cached_manifest_in;
///
/// assert!(read_cached_manifest_in(Path::new("/nonexistent-root"), "s", "k").is_none());
/// ```
pub fn read_cached_manifest_in(
    root: &Path,
    source_id: &str,
    commit: &str,
) -> Option<BundleManifest> {
    read_manifest_from_dir(&cache_path_in(root, source_id, commit))
}

// ---------------------------------------------------------------------------
// write_cached_manifest
// ---------------------------------------------------------------------------

/// Write a [`BundleManifest`] to the cache directory for `(source_id, commit)`.
///
/// Creates the cache directory and any missing parents. The manifest is
/// written to `bundle_manifest.yaml` within the directory.
///
/// # Arguments
///
/// * `source_id` - The source identifier from the sources manifest.
/// * `commit` - The resolved git commit SHA.
/// * `manifest` - The manifest to persist.
///
/// # Errors
///
/// Returns [`AcquisitionError::Io`] if the directory or file cannot be
/// created. Returns [`AcquisitionError::ManifestParse`] if the manifest
/// cannot be serialized.
pub fn write_cached_manifest(
    source_id: &str,
    commit: &str,
    manifest: &BundleManifest,
) -> Result<(), AcquisitionError> {
    write_cached_manifest_in(&rulesets_cache_root(), source_id, commit, manifest)
}

/// Like [`write_cached_manifest`] but relative to an explicit cache `root`.
///
/// # Errors
///
/// Same as [`write_cached_manifest`].
pub fn write_cached_manifest_in(
    root: &Path,
    source_id: &str,
    commit: &str,
    manifest: &BundleManifest,
) -> Result<(), AcquisitionError> {
    write_manifest_to_dir(&cache_path_in(root, source_id, commit), manifest)
}

// ---------------------------------------------------------------------------
// Staging and installation
// ---------------------------------------------------------------------------

/// Write `manifest` into `stage_dir` and atomically move the directory to
/// `<root>/<source_id>/<commit>/`.
///
/// `stage_dir` must be on the same filesystem as `root` (the pipeline stages
/// under `<root>/.work/`). If the destination already exists (for example a
/// concurrent sync won the race) the stage directory is discarded and the
/// existing entry is kept.
///
/// # Returns
///
/// The final cache directory.
///
/// # Errors
///
/// Returns [`AcquisitionError::Io`] if the rename fails, and any error of
/// [`write_cached_manifest_in`]-style serialisation.
pub fn install_stage_in(
    root: &Path,
    source_id: &str,
    commit: &str,
    stage_dir: &Path,
    manifest: &BundleManifest,
) -> Result<PathBuf, AcquisitionError> {
    write_manifest_to_dir(stage_dir, manifest)?;
    let dest = cache_path_in(root, source_id, commit);
    if is_cached_in(root, source_id, commit) {
        remove_dir_logged(stage_dir);
        return Ok(dest);
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AcquisitionError::Io {
            path: parent.display().to_string(),
            cause: format!("failed to create cache directory: {e}"),
        })?;
    }
    if dest.exists() {
        // Incomplete leftover without a manifest: replace it.
        std::fs::remove_dir_all(&dest).map_err(|e| AcquisitionError::Io {
            path: dest.display().to_string(),
            cause: format!("failed to remove incomplete cache entry: {e}"),
        })?;
    }
    std::fs::rename(stage_dir, &dest).map_err(|e| AcquisitionError::Io {
        path: dest.display().to_string(),
        cause: format!("failed to install cache entry: {e}"),
    })?;
    Ok(dest)
}

/// Remove a directory tree, logging (not propagating) any failure.
pub(crate) fn remove_dir_logged(dir: &Path) {
    if dir.exists()
        && let Err(e) = std::fs::remove_dir_all(dir)
    {
        tracing::warn!(path = %dir.display(), error = %e, "failed to remove temporary directory");
    }
}

// ---------------------------------------------------------------------------
// LatestPointer
// ---------------------------------------------------------------------------

/// Small per-source record of the most recently synced commit.
///
/// Stored as `<root>/<source_id>/latest.yaml`. Used to report a changed SHA
/// when a re-sync of the same branch resolves a different commit.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::cache::LatestPointer;
///
/// let p = LatestPointer {
///     resolved_commit: "a".repeat(40),
///     branch: Some("main".to_string()),
///     updated_at: "2024-01-01T00:00:00Z".to_string(),
/// };
/// let yaml = serde_yaml::to_string(&p).unwrap();
/// let back: LatestPointer = serde_yaml::from_str(&yaml).unwrap();
/// assert_eq!(p, back);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LatestPointer {
    /// The commit (or content digest for url sources) most recently synced.
    pub resolved_commit: String,
    /// The branch that was tracked when the pointer was written.
    #[serde(default)]
    pub branch: Option<String>,
    /// ISO-8601 UTC timestamp of the update.
    pub updated_at: String,
}

/// Read `<root>/<source_id>/latest.yaml`, returning `None` if absent or invalid.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use xzardgz::clients::rulesets::cache::read_latest_in;
///
/// assert!(read_latest_in(Path::new("/nonexistent-root"), "s").is_none());
/// ```
pub fn read_latest_in(root: &Path, source_id: &str) -> Option<LatestPointer> {
    let content = std::fs::read_to_string(root.join(source_id).join("latest.yaml")).ok()?;
    serde_yaml::from_str(&content).ok()
}

/// Write `<root>/<source_id>/latest.yaml`.
///
/// # Errors
///
/// Returns [`AcquisitionError::Io`] if the file cannot be written.
pub fn write_latest_in(
    root: &Path,
    source_id: &str,
    pointer: &LatestPointer,
) -> Result<(), AcquisitionError> {
    let dir = root.join(source_id);
    std::fs::create_dir_all(&dir).map_err(|e| AcquisitionError::Io {
        path: dir.display().to_string(),
        cause: format!("failed to create source cache directory: {e}"),
    })?;
    let content = serde_yaml::to_string(pointer)
        .map_err(|e| AcquisitionError::ManifestParse(e.to_string()))?;
    let path = dir.join("latest.yaml");
    std::fs::write(&path, content).map_err(|e| AcquisitionError::Io {
        path: path.display().to_string(),
        cause: format!("failed to write latest.yaml: {e}"),
    })
}

// ---------------------------------------------------------------------------
// Enumeration
// ---------------------------------------------------------------------------

/// An installed bundle discovered by [`list_cached_bundles_in`].
#[derive(Debug, Clone)]
pub struct CachedBundle {
    /// Source identifier (first directory level).
    pub source_id: String,
    /// Pin directory name (second level).
    pub commit: String,
    /// Absolute directory of the bundle.
    pub dir: PathBuf,
    /// The parsed `bundle_manifest.yaml`.
    pub manifest: BundleManifest,
    /// Whether this is the commit named by the source's `latest.yaml`.
    pub is_latest: bool,
}

/// Enumerate every valid bundle under `root`, sorted by source id then commit.
///
/// Entries without a parseable `bundle_manifest.yaml`, hidden directories
/// (such as the `.work` staging area), and non-directories are skipped.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use xzardgz::clients::rulesets::cache::list_cached_bundles_in;
///
/// assert!(list_cached_bundles_in(Path::new("/nonexistent-root")).is_empty());
/// ```
pub fn list_cached_bundles_in(root: &Path) -> Vec<CachedBundle> {
    let mut out = Vec::new();
    let Ok(sources) = std::fs::read_dir(root) else {
        return out;
    };
    for src in sources.flatten() {
        let name = src.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !src.path().is_dir() {
            continue;
        }
        let latest = read_latest_in(root, &name).map(|p| p.resolved_commit);
        let Ok(commits) = std::fs::read_dir(src.path()) else {
            continue;
        };
        for c in commits.flatten() {
            let commit = c.file_name().to_string_lossy().into_owned();
            if !c.path().is_dir() {
                continue;
            }
            if let Some(manifest) = read_manifest_from_dir(&c.path()) {
                out.push(CachedBundle {
                    source_id: name.clone(),
                    is_latest: latest.as_deref() == Some(commit.as_str()),
                    commit,
                    dir: c.path(),
                    manifest,
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.source_id, &a.commit).cmp(&(&b.source_id, &b.commit)));
    out
}

/// Like [`list_cached_bundles_in`] using the default cache root.
pub fn list_cached_bundles() -> Vec<CachedBundle> {
    list_cached_bundles_in(&rulesets_cache_root())
}

// ---------------------------------------------------------------------------
// compute_directory_digest
// ---------------------------------------------------------------------------

/// Compute a SHA-256 hex digest of a directory's contents.
///
/// Walks the directory recursively, collects all file paths, sorts them by
/// relative path for determinism, then feeds the concatenation of
/// `<relative_path>\0<file_bytes>` for each file into a SHA-256 hasher.
///
/// # Arguments
///
/// * `dir` - Root directory to hash.
///
/// # Returns
///
/// A 64-character lowercase hex string representing the SHA-256 digest.
///
/// # Errors
///
/// Returns [`AcquisitionError::Io`] if a directory entry cannot be read or
/// a file cannot be opened.
pub fn compute_directory_digest(dir: &Path) -> Result<String, AcquisitionError> {
    // Collect all file paths first so we can sort them for determinism.
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in walkdir::WalkDir::new(dir) {
        let entry = entry.map_err(|e| AcquisitionError::Io {
            path: dir.display().to_string(),
            cause: format!("directory walk error: {e}"),
        })?;
        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();

    let mut hasher = Sha256::new();
    for path in &files {
        let rel = path
            .strip_prefix(dir)
            .map_err(|e| AcquisitionError::Io {
                path: path.display().to_string(),
                cause: format!("path strip error: {e}"),
            })?
            .to_string_lossy();
        let content = std::fs::read(path).map_err(|e| AcquisitionError::Io {
            path: path.display().to_string(),
            cause: format!("failed to read file: {e}"),
        })?;
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&content);
    }

    let result = hasher.finalize();
    let hex: String = result.iter().map(|b| format!("{b:02x}")).collect();
    Ok(hex)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::clients::rulesets::license::LicenseClass;

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    fn make_tempdir() -> TempDir {
        // SAFETY: tempdir creation in tests; failure is unrecoverable test setup.
        tempfile::tempdir().expect("tempdir creation must succeed in tests")
    }

    fn make_test_manifest() -> BundleManifest {
        BundleManifest {
            source_id: "test-source".to_string(),
            resolved_commit: Some("abc123def456".to_string()),
            declared_license: Some("MIT".to_string()),
            observed_license: None,
            license_class: LicenseClass::Permissive,
            content_digest: "deadbeef".to_string(),
            rule_count: 5,
            fetched_at: "2024-01-01T00:00:00Z".to_string(),
            allowed_by_policy: true,
            source_kind: None,
            rule_licenses: Vec::new(),
            license_divergence: None,
        }
    }

    /// Return a cache path rooted at `root` rather than the system cache dir.
    ///
    /// Used in tests to avoid touching real OS directories.
    fn cache_path_for_with_root(root: &Path, source_id: &str, commit: &str) -> PathBuf {
        root.join(source_id).join(commit)
    }

    // -----------------------------------------------------------------------
    // is_cached
    // -----------------------------------------------------------------------

    #[test]
    fn test_cache_is_cached_returns_false_when_not_present() {
        // A commit SHA that is astronomically unlikely to be in any real cache.
        let result = is_cached(
            "xzardgz-test-nonexistent-source-99999",
            "0000000000000000000000000000000000000000",
        );
        assert!(
            !result,
            "is_cached must return false for a non-existent cache entry"
        );
    }

    // -----------------------------------------------------------------------
    // write / read roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn test_cache_write_then_read_manifest_roundtrip() {
        let tmp = make_tempdir();
        let cache_dir = cache_path_for_with_root(tmp.path(), "test-source", "abc123");
        let manifest = make_test_manifest();

        write_manifest_to_dir(&cache_dir, &manifest).expect("write_manifest_to_dir must succeed");

        let restored =
            read_manifest_from_dir(&cache_dir).expect("read_manifest_from_dir must return Some");

        assert_eq!(
            restored.source_id, manifest.source_id,
            "source_id must round-trip correctly"
        );
        assert_eq!(
            restored.rule_count, manifest.rule_count,
            "rule_count must round-trip correctly"
        );
        assert_eq!(
            restored.allowed_by_policy, manifest.allowed_by_policy,
            "allowed_by_policy must round-trip correctly"
        );
        assert_eq!(
            restored.content_digest, manifest.content_digest,
            "content_digest must round-trip correctly"
        );
    }

    // -----------------------------------------------------------------------
    // compute_directory_digest
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_directory_digest_same_contents_produces_same_digest() {
        let dir1 = make_tempdir();
        let dir2 = make_tempdir();

        std::fs::write(dir1.path().join("rules.yaml"), b"rules: []")
            .expect("test: write dir1 file must succeed");
        std::fs::write(dir2.path().join("rules.yaml"), b"rules: []")
            .expect("test: write dir2 file must succeed");

        let digest1 = compute_directory_digest(dir1.path()).expect("digest must succeed for dir1");
        let digest2 = compute_directory_digest(dir2.path()).expect("digest must succeed for dir2");

        assert_eq!(
            digest1, digest2,
            "identical directory contents must produce identical digests"
        );
    }

    #[test]
    fn test_compute_directory_digest_different_contents_produces_different_digest() {
        let dir1 = make_tempdir();
        let dir2 = make_tempdir();

        std::fs::write(dir1.path().join("rules.yaml"), b"rules: [one]")
            .expect("test: write dir1 file must succeed");
        std::fs::write(dir2.path().join("rules.yaml"), b"rules: [two]")
            .expect("test: write dir2 file must succeed");

        let digest1 = compute_directory_digest(dir1.path()).expect("digest must succeed for dir1");
        let digest2 = compute_directory_digest(dir2.path()).expect("digest must succeed for dir2");

        assert_ne!(
            digest1, digest2,
            "different directory contents must produce different digests"
        );
    }

    // -----------------------------------------------------------------------
    // Root-aware API
    // -----------------------------------------------------------------------

    #[test]
    fn test_write_cached_manifest_in_then_is_cached_in_returns_true() {
        let tmp = make_tempdir();
        let m = make_test_manifest();
        write_cached_manifest_in(tmp.path(), "src", "abc", &m).expect("write");
        assert!(is_cached_in(tmp.path(), "src", "abc"));
        let back = read_cached_manifest_in(tmp.path(), "src", "abc").expect("read");
        assert_eq!(back, m);
    }

    #[test]
    fn test_latest_pointer_write_then_read_roundtrips() {
        let tmp = make_tempdir();
        let p = LatestPointer {
            resolved_commit: "c".repeat(40),
            branch: Some("main".to_string()),
            updated_at: "2024-01-01T00:00:00Z".to_string(),
        };
        write_latest_in(tmp.path(), "src", &p).expect("write");
        assert_eq!(read_latest_in(tmp.path(), "src"), Some(p));
        assert!(read_latest_in(tmp.path(), "other").is_none());
    }

    #[test]
    fn test_install_stage_in_moves_stage_into_commit_directory() {
        let tmp = make_tempdir();
        let stage = tmp.path().join(".work").join("stage");
        std::fs::create_dir_all(&stage).expect("mkdir");
        std::fs::write(stage.join("rules.yaml"), b"rules: []").expect("write");
        let dest = install_stage_in(tmp.path(), "src", "k", &stage, &make_test_manifest())
            .expect("install");
        assert_eq!(dest, tmp.path().join("src").join("k"));
        assert!(dest.join("rules.yaml").is_file());
        assert!(dest.join("bundle_manifest.yaml").is_file());
        assert!(!stage.exists(), "stage must have been renamed away");
    }

    #[test]
    fn test_install_stage_in_with_existing_entry_keeps_existing_and_drops_stage() {
        let tmp = make_tempdir();
        write_cached_manifest_in(tmp.path(), "src", "k", &make_test_manifest()).expect("seed");
        std::fs::write(tmp.path().join("src").join("k").join("keep.yaml"), b"x").expect("w");
        let stage = tmp.path().join(".work").join("stage2");
        std::fs::create_dir_all(&stage).expect("mkdir");
        let dest = install_stage_in(tmp.path(), "src", "k", &stage, &make_test_manifest())
            .expect("install");
        assert!(dest.join("keep.yaml").is_file());
        assert!(!stage.exists());
    }

    #[test]
    fn test_list_cached_bundles_in_marks_latest_and_skips_hidden() {
        let tmp = make_tempdir();
        let m = make_test_manifest();
        write_cached_manifest_in(tmp.path(), "a", "c1", &m).expect("w");
        write_cached_manifest_in(tmp.path(), "a", "c2", &m).expect("w");
        write_cached_manifest_in(tmp.path(), ".work", "x", &m).expect("w");
        write_latest_in(
            tmp.path(),
            "a",
            &LatestPointer {
                resolved_commit: "c2".to_string(),
                branch: None,
                updated_at: "t".to_string(),
            },
        )
        .expect("latest");
        let list = list_cached_bundles_in(tmp.path());
        assert_eq!(list.len(), 2, "hidden dir must be skipped");
        assert!(!list[0].is_latest);
        assert!(list[1].is_latest);
        assert_eq!(list[1].commit, "c2");
    }

    #[test]
    fn test_compute_directory_digest_ignores_symlinks() {
        #[cfg(unix)]
        {
            let dir = make_tempdir();
            std::fs::write(dir.path().join("a.yaml"), b"x").expect("w");
            let before = compute_directory_digest(dir.path()).expect("digest");
            std::os::unix::fs::symlink("/etc/hosts", dir.path().join("link.yaml")).expect("ln");
            let after = compute_directory_digest(dir.path()).expect("digest");
            assert_eq!(before, after, "symlinks must not contribute to the digest");
        }
    }
}
