//! Bundle staging: turn a fetched working tree into a clean, hashable bundle.
//!
//! The functions here sit between the fetch layer and the cache. Given a
//! checked-out clone (or a downloaded file) they
//!
//! 1. resolve the manifest `subdir` safely ([`resolve_bundle_dir`]);
//! 2. walk the bundle **without following symlinks**, fail the source if a
//!    symlink points outside the bundle, and ignore symlinks that stay inside
//!    ([`stage_bundle`]);
//! 3. copy only real rule files (YAML with a top-level `rules:` sequence) and
//!    licence files into a staging directory, so the cache never contains test
//!    fixtures or arbitrary repository content;
//! 4. count the actual rules (`id:` entries under `rules:`), sample up to
//!    [`DEFAULT_SAMPLE_LIMIT`] rule files for `metadata.license`, and compute
//!    the observed licence.
//!
//! Only `serde_yaml::Value` is used to read rules; no scanner type is
//! imported.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use walkdir::WalkDir;

use crate::clients::rulesets::error::AcquisitionError;
use crate::clients::rulesets::fetch::{is_license_file_name, read_license_files};
use crate::clients::rulesets::license::{detect_license_id, select_observed_license};
use crate::clients::rulesets::sources::validate_subdir;

/// Number of rule files sampled for `metadata.license` values.
pub const DEFAULT_SAMPLE_LIMIT: usize = 50;

/// Largest rule file that will be parsed (2 MiB); larger files are skipped.
pub const DEFAULT_MAX_RULE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Tunables for [`stage_bundle`].
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::bundle::StageOptions;
///
/// let o = StageOptions::default();
/// assert_eq!(o.sample_limit, 50);
/// ```
#[derive(Debug, Clone)]
pub struct StageOptions {
    /// Maximum number of rule files whose `metadata.license` is sampled.
    pub sample_limit: usize,
    /// Rule files larger than this many bytes are skipped.
    pub max_rule_file_bytes: u64,
}

impl Default for StageOptions {
    fn default() -> Self {
        StageOptions {
            sample_limit: DEFAULT_SAMPLE_LIMIT,
            max_rule_file_bytes: DEFAULT_MAX_RULE_FILE_BYTES,
        }
    }
}

/// What [`stage_bundle`] found and copied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleScan {
    /// Number of actual rules (`id:` entries under `rules:`) copied.
    pub rule_count: usize,
    /// Number of rule files copied.
    pub rule_files: usize,
    /// Symlinks that stayed inside the bundle and were ignored.
    pub skipped_symlinks: usize,
    /// YAML files skipped because they were oversize, unparseable, or had no rules.
    pub skipped_yaml: usize,
    /// Names of the licence files that were read.
    pub license_files: Vec<String>,
    /// Distinct `metadata.license` strings found in the sampled rule files.
    pub rule_licenses: Vec<String>,
    /// Licence chosen from the licence files and sampled rule metadata (the
    /// most restrictive recognised one), or `None` if nothing was observed.
    pub observed_license: Option<String>,
}

// ---------------------------------------------------------------------------
// resolve_bundle_dir
// ---------------------------------------------------------------------------

/// Resolve the bundle directory inside a clone, applying `subdir` safely.
///
/// The `subdir` is validated lexically ([`validate_subdir`]: no `..`, no
/// absolute path), joined to the clone root, canonicalised, and required to
/// remain inside the canonicalised clone root and to be a directory. The
/// canonicalisation step also rejects a `subdir` that passes through a
/// symlink leading outside the clone.
///
/// # Arguments
///
/// * `source_id` - Used in error values.
/// * `clone_root` - The checked-out repository directory.
/// * `subdir` - Optional manifest `subdir`.
///
/// # Returns
///
/// The canonical bundle directory.
///
/// # Errors
///
/// [`AcquisitionError::SubdirRejected`] for traversal, a missing directory,
/// or a resolved path outside the clone; [`AcquisitionError::Io`] if the
/// clone root itself cannot be resolved.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::bundle::resolve_bundle_dir;
///
/// let dir = std::env::temp_dir();
/// assert!(resolve_bundle_dir("s", &dir, Some("../x")).is_err());
/// assert!(resolve_bundle_dir("s", &dir, None).is_ok());
/// ```
pub fn resolve_bundle_dir(
    source_id: &str,
    clone_root: &Path,
    subdir: Option<&str>,
) -> Result<PathBuf, AcquisitionError> {
    let root = clone_root
        .canonicalize()
        .map_err(|e| AcquisitionError::Io {
            path: clone_root.display().to_string(),
            cause: format!("cannot resolve clone directory: {e}"),
        })?;
    let Some(sub) = subdir else {
        return Ok(root);
    };
    let rel = validate_subdir(source_id, sub)?;
    let reject = |reason: String| AcquisitionError::SubdirRejected {
        source_id: source_id.to_string(),
        subdir: sub.to_string(),
        reason,
    };
    let joined = root.join(&rel);
    let canon = joined
        .canonicalize()
        .map_err(|e| reject(format!("cannot be resolved inside the repository: {e}")))?;
    if !canon.starts_with(&root) {
        return Err(reject(
            "resolves to a path outside the repository".to_string(),
        ));
    }
    if !canon.is_dir() {
        return Err(reject("is not a directory".to_string()));
    }
    Ok(canon)
}

// ---------------------------------------------------------------------------
// Lexical path helpers
// ---------------------------------------------------------------------------

/// Resolve `.` and `..` components without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns `true` when the symlink at `link` with stored `target` resolves
/// (lexically) to a path inside `bundle`.
fn symlink_stays_inside(bundle: &Path, link: &Path, target: &Path) -> bool {
    let resolved = if target.is_absolute() {
        lexical_normalize(target)
    } else {
        let parent = link.parent().unwrap_or(bundle);
        lexical_normalize(&parent.join(target))
    };
    resolved.starts_with(bundle)
}

// ---------------------------------------------------------------------------
// Rule parsing helpers
// ---------------------------------------------------------------------------

/// Count the rules in a parsed rule document: `id`-bearing mappings under a
/// top-level `rules:` sequence.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::bundle::count_rules_in_value;
///
/// let doc: serde_yaml::Value =
///     serde_yaml::from_str("rules:\n  - id: a\n  - id: b\n  - note: no id\n").unwrap();
/// assert_eq!(count_rules_in_value(&doc), 2);
/// ```
pub fn count_rules_in_value(doc: &serde_yaml::Value) -> usize {
    rule_items(doc)
        .filter(|r| r.get("id").is_some_and(serde_yaml::Value::is_string))
        .count()
}

/// Iterate over the mapping items of a document's top-level `rules:` list.
pub(crate) fn rule_items(doc: &serde_yaml::Value) -> impl Iterator<Item = &serde_yaml::Value> {
    doc.get("rules")
        .and_then(serde_yaml::Value::as_sequence)
        .into_iter()
        .flatten()
        .filter(|r| r.is_mapping())
}

/// Collect the `metadata.license` strings of every rule in `doc`.
///
/// Both a scalar and a list of scalars are accepted.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::bundle::rule_metadata_licenses;
///
/// let doc: serde_yaml::Value = serde_yaml::from_str(
///     "rules:\n  - id: a\n    metadata:\n      license: MIT\n  - id: b\n",
/// ).unwrap();
/// assert_eq!(rule_metadata_licenses(&doc), vec!["MIT".to_string()]);
/// ```
pub fn rule_metadata_licenses(doc: &serde_yaml::Value) -> Vec<String> {
    let mut out = Vec::new();
    for rule in rule_items(doc) {
        let Some(lic) = rule.get("metadata").and_then(|m| m.get("license")) else {
            continue;
        };
        match lic {
            serde_yaml::Value::String(s) => out.push(s.trim().to_string()),
            serde_yaml::Value::Sequence(seq) => {
                out.extend(
                    seq.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.trim().to_string()),
                );
            }
            _ => {}
        }
    }
    out.retain(|s| !s.is_empty());
    out
}

/// Returns `true` for semgrep test-target file names (`*.test.yaml`,
/// `*.fixed.yaml`), which are never rule files.
fn is_test_artifact(name: &str) -> bool {
    let lower = name.to_lowercase();
    [".test.yaml", ".test.yml", ".fixed.yaml", ".fixed.yml"]
        .iter()
        .any(|s| lower.ends_with(s))
}

// ---------------------------------------------------------------------------
// stage_bundle
// ---------------------------------------------------------------------------

/// Walk `bundle_dir` and copy its rule and licence files into `stage_dir`.
///
/// * Symlinks are never followed. A symlink whose target resolves outside
///   `bundle_dir` fails the source with [`AcquisitionError::SymlinkEscape`];
///   symlinks that stay inside are ignored (not copied, not counted, not
///   hashed).
/// * `.git` directories are skipped.
/// * A `.yaml`/`.yml` file is a rule file when it parses as YAML, is at most
///   [`StageOptions::max_rule_file_bytes`] long, and contains at least one
///   rule (`id:` under `rules:`). Rule files are copied preserving their
///   relative path; a `.yml` extension is normalised to `.yaml` (the engine
///   only loads `.yaml`), and a normalised name that would collide with an
///   existing file is skipped. Semgrep test targets (`*.test.yaml`,
///   `*.fixed.yaml`) are ignored.
/// * Licence files at the bundle root (or in `license_fallback_dir` when the
///   bundle has none, as when `subdir` is used) are copied for provenance and
///   their text is classified.
///
/// # Arguments
///
/// * `source_id` - Used in error values.
/// * `bundle_dir` - Canonical bundle directory ([`resolve_bundle_dir`]).
/// * `license_fallback_dir` - Directory searched for licence files when the
///   bundle root has none (typically the repository root).
/// * `stage_dir` - Destination; created if missing.
/// * `opts` - Sampling and size limits.
///
/// # Errors
///
/// [`AcquisitionError::SymlinkEscape`] for an escaping symlink,
/// [`AcquisitionError::Io`] for filesystem failures.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::bundle::{stage_bundle, StageOptions};
///
/// let src = std::env::temp_dir().join("xzardgz-doc-stage-src");
/// let dst = std::env::temp_dir().join("xzardgz-doc-stage-dst");
/// std::fs::create_dir_all(&src).unwrap();
/// std::fs::write(src.join("a.yaml"), "rules:\n  - id: r1\n    message: m\n").unwrap();
/// std::fs::write(src.join("LICENSE"), "MIT License\nPermission is hereby granted, free of charge").unwrap();
/// let scan = stage_bundle("s", &src, None, &dst, &StageOptions::default()).unwrap();
/// assert_eq!(scan.rule_count, 1);
/// assert_eq!(scan.observed_license.as_deref(), Some("MIT"));
/// ```
pub fn stage_bundle(
    source_id: &str,
    bundle_dir: &Path,
    license_fallback_dir: Option<&Path>,
    stage_dir: &Path,
    opts: &StageOptions,
) -> Result<BundleScan, AcquisitionError> {
    let io_err = |path: &Path, cause: String| AcquisitionError::Io {
        path: path.display().to_string(),
        cause,
    };
    std::fs::create_dir_all(stage_dir).map_err(|e| {
        io_err(
            stage_dir,
            format!("failed to create staging directory: {e}"),
        )
    })?;

    let mut scan = BundleScan::default();
    let mut licenses_seen: BTreeSet<String> = BTreeSet::new();
    let mut sampled_files = 0usize;
    let mut copied: BTreeSet<PathBuf> = BTreeSet::new();

    let walker = WalkDir::new(bundle_dir)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git"));

    for entry in walker {
        let entry = entry.map_err(|e| io_err(bundle_dir, format!("directory walk error: {e}")))?;
        let path = entry.path();
        let rel = path.strip_prefix(bundle_dir).unwrap_or(path).to_path_buf();

        if entry.path_is_symlink() {
            let target = std::fs::read_link(path)
                .map_err(|e| io_err(path, format!("cannot read symlink: {e}")))?;
            if !symlink_stays_inside(bundle_dir, path, &target) {
                return Err(AcquisitionError::SymlinkEscape {
                    source_id: source_id.to_string(),
                    path: rel.display().to_string(),
                    target: target.display().to_string(),
                });
            }
            scan.skipped_symlinks += 1;
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        let at_root = rel.components().count() == 1;

        if at_root && is_license_file_name(&name) {
            copy_file(path, &stage_dir.join(&rel))?;
            copied.insert(rel);
            continue;
        }

        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !(ext == "yaml" || ext == "yml") || is_test_artifact(&name) {
            continue;
        }

        let meta = entry
            .metadata()
            .map_err(|e| io_err(path, format!("cannot stat file: {e}")))?;
        if meta.len() > opts.max_rule_file_bytes {
            tracing::warn!(file = %rel.display(), size = meta.len(), "skipping oversize YAML file");
            scan.skipped_yaml += 1;
            continue;
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => {
                scan.skipped_yaml += 1;
                continue;
            }
        };
        let doc: serde_yaml::Value = match serde_yaml::from_str(&text) {
            Ok(d) => d,
            Err(_) => {
                scan.skipped_yaml += 1;
                continue;
            }
        };
        let n = count_rules_in_value(&doc);
        if n == 0 {
            scan.skipped_yaml += 1;
            continue;
        }

        let mut dest_rel = rel.clone();
        if ext == "yml" {
            dest_rel.set_extension("yaml");
        }
        if copied.contains(&dest_rel) {
            tracing::warn!(file = %rel.display(), "skipping rule file whose normalised name collides");
            scan.skipped_yaml += 1;
            continue;
        }
        let dest = stage_dir.join(&dest_rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| io_err(parent, format!("failed to create directory: {e}")))?;
        }
        std::fs::write(&dest, text.as_bytes())
            .map_err(|e| io_err(&dest, format!("failed to write rule file: {e}")))?;
        copied.insert(dest_rel);
        scan.rule_files += 1;
        scan.rule_count += n;

        if sampled_files < opts.sample_limit {
            sampled_files += 1;
            licenses_seen.extend(rule_metadata_licenses(&doc));
        }
    }

    // Licence files: bundle root first, then the fallback directory.
    let mut texts = read_license_files(bundle_dir);
    if texts.is_empty()
        && let Some(fallback) = license_fallback_dir
    {
        texts = read_license_files(fallback);
        for (name, text) in &texts {
            let dest = stage_dir.join(name);
            std::fs::write(&dest, text.as_bytes())
                .map_err(|e| io_err(&dest, format!("failed to write licence file: {e}")))?;
        }
    }
    let mut candidates: Vec<String> = Vec::new();
    for (name, text) in &texts {
        scan.license_files.push(name.clone());
        if let Some(id) = detect_license_id(text) {
            candidates.push(id);
        }
    }
    scan.rule_licenses = licenses_seen.into_iter().collect();
    candidates.extend(scan.rule_licenses.iter().cloned());
    let refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
    scan.observed_license = select_observed_license(&refs);
    Ok(scan)
}

/// Copy one regular file, creating parent directories.
fn copy_file(from: &Path, to: &Path) -> Result<(), AcquisitionError> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AcquisitionError::Io {
            path: parent.display().to_string(),
            cause: format!("failed to create directory: {e}"),
        })?;
    }
    std::fs::copy(from, to).map_err(|e| AcquisitionError::Io {
        path: to.display().to_string(),
        cause: format!("failed to copy {}: {e}", from.display()),
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> tempfile::TempDir {
        // SAFETY: test setup; failure is unrecoverable.
        tempfile::tempdir().expect("tempdir")
    }

    fn write(dir: &Path, rel: &str, content: &str) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(p, content).expect("write");
    }

    const MIT: &str =
        "MIT License\n\nPermission is hereby granted, free of charge, to any person\n";

    #[test]
    fn test_count_rules_in_value_counts_ids_not_files() {
        let doc: serde_yaml::Value =
            serde_yaml::from_str("rules:\n  - id: a\n  - id: b\n  - id: c\n  - message: x\n")
                .expect("yaml");
        assert_eq!(count_rules_in_value(&doc), 3);
    }

    #[test]
    fn test_count_rules_in_value_without_rules_key_returns_zero() {
        let doc: serde_yaml::Value = serde_yaml::from_str("foo: bar\n").expect("yaml");
        assert_eq!(count_rules_in_value(&doc), 0);
    }

    #[test]
    fn test_rule_metadata_licenses_accepts_scalar_and_list() {
        let doc: serde_yaml::Value = serde_yaml::from_str(
            "rules:\n  - id: a\n    metadata:\n      license: MIT\n  - id: b\n    metadata:\n      license: [GPL-3.0, ' ']\n",
        )
        .expect("yaml");
        assert_eq!(
            rule_metadata_licenses(&doc),
            vec!["MIT".to_string(), "GPL-3.0".to_string()]
        );
    }

    #[test]
    fn test_resolve_bundle_dir_with_valid_subdir_returns_canonical_path() {
        let root = tmp();
        std::fs::create_dir_all(root.path().join("rules/go")).expect("mkdir");
        let got = resolve_bundle_dir("s", root.path(), Some("rules/go")).expect("ok");
        assert!(got.ends_with("rules/go"));
    }

    #[test]
    fn test_resolve_bundle_dir_with_parent_component_is_rejected() {
        let root = tmp();
        std::fs::create_dir_all(root.path().join("a")).expect("mkdir");
        let err = resolve_bundle_dir("s", root.path(), Some("a/../../x")).expect_err("reject");
        assert!(matches!(err, AcquisitionError::SubdirRejected { .. }));
    }

    #[test]
    fn test_resolve_bundle_dir_with_absolute_path_is_rejected() {
        let root = tmp();
        let err = resolve_bundle_dir("s", root.path(), Some("/etc")).expect_err("reject");
        assert!(matches!(err, AcquisitionError::SubdirRejected { .. }));
    }

    #[test]
    fn test_resolve_bundle_dir_with_missing_directory_is_rejected() {
        let root = tmp();
        let err = resolve_bundle_dir("s", root.path(), Some("nope")).expect_err("reject");
        assert!(matches!(err, AcquisitionError::SubdirRejected { .. }));
    }

    #[test]
    fn test_resolve_bundle_dir_with_file_instead_of_directory_is_rejected() {
        let root = tmp();
        write(root.path(), "f.yaml", "x");
        let err = resolve_bundle_dir("s", root.path(), Some("f.yaml")).expect_err("reject");
        assert!(matches!(err, AcquisitionError::SubdirRejected { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_bundle_dir_through_symlink_escaping_clone_is_rejected() {
        let root = tmp();
        let outside = tmp();
        std::os::unix::fs::symlink(outside.path(), root.path().join("evil")).expect("ln");
        let err = resolve_bundle_dir("s", root.path(), Some("evil")).expect_err("reject");
        assert!(
            matches!(err, AcquisitionError::SubdirRejected { ref reason, .. } if reason.contains("outside")),
            "got: {err:?}"
        );
    }

    #[test]
    fn test_stage_bundle_copies_rules_and_license_and_counts_ids() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "LICENSE", MIT);
        write(
            src.path(),
            "rules/a.yaml",
            "rules:\n  - id: r1\n    metadata:\n      license: MIT\n  - id: r2\n",
        );
        write(src.path(), "rules/not_rules.yaml", "foo: bar\n");
        write(src.path(), "rules/a.test.yaml", "rules:\n  - id: t\n");
        write(src.path(), "README.md", "hi");
        let scan = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect("stage");
        assert_eq!(scan.rule_count, 2, "ids counted, not files");
        assert_eq!(scan.rule_files, 1);
        assert_eq!(scan.skipped_yaml, 1, "non-rule yaml skipped");
        assert_eq!(scan.observed_license.as_deref(), Some("MIT"));
        assert_eq!(scan.rule_licenses, vec!["MIT".to_string()]);
        assert!(dst.path().join("rules/a.yaml").is_file());
        assert!(dst.path().join("LICENSE").is_file());
        assert!(!dst.path().join("README.md").exists());
        assert!(!dst.path().join("rules/a.test.yaml").exists());
        assert!(!dst.path().join("rules/not_rules.yaml").exists());
    }

    #[test]
    fn test_stage_bundle_normalises_yml_extension_and_skips_collisions() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "b.yml", "rules:\n  - id: yml-rule\n");
        write(src.path(), "c.yaml", "rules:\n  - id: c1\n");
        write(src.path(), "c.yml", "rules:\n  - id: c2\n");
        let scan = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect("stage");
        assert!(dst.path().join("b.yaml").is_file());
        assert!(!dst.path().join("b.yml").exists());
        assert_eq!(scan.rule_count, 2, "colliding c.yml is skipped");
    }

    #[test]
    fn test_stage_bundle_skips_dot_git_directory() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), ".git/hooks/x.yaml", "rules:\n  - id: hidden\n");
        write(src.path(), "ok.yaml", "rules:\n  - id: ok\n");
        let scan = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect("stage");
        assert_eq!(scan.rule_count, 1);
    }

    #[test]
    fn test_stage_bundle_skips_oversize_yaml() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "big.yaml", "rules:\n  - id: big\n");
        let opts = StageOptions {
            sample_limit: 50,
            max_rule_file_bytes: 4,
        };
        let scan = stage_bundle("s", src.path(), None, dst.path(), &opts).expect("stage");
        assert_eq!(scan.rule_count, 0);
        assert_eq!(scan.skipped_yaml, 1);
    }

    #[test]
    fn test_stage_bundle_samples_at_most_sample_limit_files() {
        let src = tmp();
        let dst = tmp();
        for i in 0..5 {
            write(
                src.path(),
                &format!("r{i}.yaml"),
                &format!("rules:\n  - id: r{i}\n    metadata:\n      license: Lic-{i}\n"),
            );
        }
        let opts = StageOptions {
            sample_limit: 2,
            max_rule_file_bytes: DEFAULT_MAX_RULE_FILE_BYTES,
        };
        let scan = stage_bundle("s", src.path(), None, dst.path(), &opts).expect("stage");
        assert_eq!(scan.rule_count, 5, "all rules are counted");
        assert_eq!(scan.rule_licenses.len(), 2, "only 2 files sampled");
    }

    #[test]
    fn test_stage_bundle_license_fallback_dir_used_when_bundle_has_none() {
        let repo = tmp();
        let dst = tmp();
        write(repo.path(), "LICENSE", MIT);
        write(repo.path(), "sub/r.yaml", "rules:\n  - id: r\n");
        let bundle = repo.path().join("sub");
        let scan = stage_bundle(
            "s",
            &bundle,
            Some(repo.path()),
            dst.path(),
            &StageOptions::default(),
        )
        .expect("stage");
        assert_eq!(scan.observed_license.as_deref(), Some("MIT"));
        assert!(dst.path().join("LICENSE").is_file());
    }

    #[test]
    fn test_stage_bundle_without_any_license_observes_nothing() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "r.yaml", "rules:\n  - id: r\n");
        let scan = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect("stage");
        assert_eq!(scan.observed_license, None);
        assert!(scan.license_files.is_empty());
    }

    #[test]
    fn test_stage_bundle_rule_metadata_more_restrictive_than_license_file_wins() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "LICENSE", MIT);
        write(
            src.path(),
            "r.yaml",
            "rules:\n  - id: r\n    metadata:\n      license: AGPL-3.0\n",
        );
        let scan = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect("stage");
        assert_eq!(scan.observed_license.as_deref(), Some("AGPL-3.0"));
    }

    #[cfg(unix)]
    #[test]
    fn test_stage_bundle_symlink_escaping_bundle_returns_symlink_escape() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "r.yaml", "rules:\n  - id: r\n");
        std::os::unix::fs::symlink("/etc/hosts", src.path().join("link.yaml")).expect("ln");
        let err = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect_err("must fail");
        assert!(
            matches!(err, AcquisitionError::SymlinkEscape { .. }),
            "got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_stage_bundle_relative_symlink_escaping_via_parent_returns_symlink_escape() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "d/r.yaml", "rules:\n  - id: r\n");
        std::os::unix::fs::symlink("../../outside", src.path().join("d/l")).expect("ln");
        let err = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect_err("must fail");
        assert!(matches!(err, AcquisitionError::SymlinkEscape { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn test_stage_bundle_symlink_inside_bundle_is_ignored_not_copied() {
        let src = tmp();
        let dst = tmp();
        write(src.path(), "a.yaml", "rules:\n  - id: a\n");
        std::os::unix::fs::symlink("a.yaml", src.path().join("alias.yaml")).expect("ln");
        let scan = stage_bundle("s", src.path(), None, dst.path(), &StageOptions::default())
            .expect("stage");
        assert_eq!(scan.skipped_symlinks, 1);
        assert_eq!(scan.rule_count, 1, "symlink must not double-count");
        assert!(!dst.path().join("alias.yaml").exists());
    }

    #[test]
    fn test_lexical_normalize_collapses_parent_components() {
        assert_eq!(
            lexical_normalize(Path::new("/a/b/../c/./d")),
            PathBuf::from("/a/c/d")
        );
    }
}
