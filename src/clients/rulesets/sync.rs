//! The ruleset sync pipeline behind `xzardgz ruleset sync`.
//!
//! [`sync_entry`] turns one sources-manifest entry into a content-addressed
//! cache entry:
//!
//! 1. validate the entry ([`RulesetSourceEntry::to_source`]);
//! 2. determine the commit to install: the pinned `repository_commit`, or the
//!    branch tip via an `ls-remote` style lookup;
//! 3. **cache hit**: if `<cache>/<id>/<commit>/bundle_manifest.yaml` exists,
//!    no clone or download happens at all;
//! 4. otherwise fetch (shallow, no submodules) into a private work directory,
//!    resolve the full SHA, apply `subdir` safely, reject escaping symlinks,
//!    stage rule and licence files, observe the licence, hash the content,
//!    build a [`BundleManifest`], and atomically install it;
//! 5. record a per-source `latest.yaml` pointer and warn when a re-sync of the
//!    same branch resolves a different SHA.
//!
//! Failures never panic and never abort a multi-source run: each source gets a
//! [`SyncReport`] whose [`SyncStatus`] is `Synced`, `Skipped` (stale remote or
//! unimplemented mode: warn, exit success), or `Failed` (a rejection such as
//! a traversing `subdir`, an escaping symlink, or a digest mismatch).
//!
//! A denied licence is not a failure: the bundle is recorded with
//! `allowed_by_policy: false` and a [`SyncWarning::LicenseDenied`]; the
//! scanner then refuses to load it.

use std::fmt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::clients::rulesets::bundle::{StageOptions, resolve_bundle_dir, stage_bundle};
use crate::clients::rulesets::cache::{
    self, LatestPointer, compute_directory_digest, install_stage_in, is_cached_in,
    read_cached_manifest_in, read_latest_in, remove_dir_logged, rulesets_cache_root,
    write_latest_in,
};
use crate::clients::rulesets::error::AcquisitionError;
use crate::clients::rulesets::fetch::{Fetcher, GitFetchRequest};
use crate::clients::rulesets::license::{LicenseClass, LicenseDivergence};
use crate::clients::rulesets::manifest::BundleManifest;
use crate::clients::rulesets::source::{RulesetSource, Sha256Digest};
use crate::clients::rulesets::sources::{
    RulesetSourceEntry, SourcesManifest, is_full_sha, validate_source_id,
};

// ---------------------------------------------------------------------------
// Options, warnings, reports
// ---------------------------------------------------------------------------

/// Configuration of a sync run.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use xzardgz::clients::rulesets::sync::SyncOptions;
///
/// let opts = SyncOptions::new(PathBuf::from("/tmp/xzardgz-doc-cache"));
/// assert!(opts.cache_root.ends_with("xzardgz-doc-cache"));
/// ```
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Cache root: `<root>/<source_id>/<commit>/` is written beneath it.
    pub cache_root: PathBuf,
    /// Sampling and size limits for staging.
    pub stage: StageOptions,
}

impl SyncOptions {
    /// Options writing to an explicit cache root.
    pub fn new(cache_root: PathBuf) -> Self {
        SyncOptions {
            cache_root,
            stage: StageOptions::default(),
        }
    }

    /// Options writing to the default OS cache directory
    /// (see [`rulesets_cache_root`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::sync::SyncOptions;
    ///
    /// let opts = SyncOptions::with_default_cache_root();
    /// assert!(opts.cache_root.ends_with("xzardgz/rulesets"));
    /// ```
    pub fn with_default_cache_root() -> Self {
        Self::new(rulesets_cache_root())
    }
}

/// A re-sync resolved a different commit than the one recorded before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedSha {
    /// Previously recorded commit.
    pub previous: String,
    /// Commit resolved by this sync.
    pub current: String,
    /// The tracked branch.
    pub branch: String,
}

/// A non-fatal finding reported alongside a successful sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncWarning {
    /// The branch moved (or was force-pushed) since the last sync.
    ChangedSha(ChangedSha),
    /// Declared and observed licence classes differ.
    LicenseDivergence(LicenseDivergence),
    /// The default policy denies the bundle; it is recorded but will not load.
    LicenseDenied {
        /// Class that triggered the denial.
        class: LicenseClass,
        /// The licence string the class was derived from, if any.
        license: Option<String>,
    },
    /// The repository declares submodules; they were not fetched.
    SubmodulesNotFetched,
    /// The bundle contained no rules.
    NoRulesFound,
}

impl fmt::Display for SyncWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncWarning::ChangedSha(c) => write!(
                f,
                "changed SHA on branch '{}': {} -> {}",
                c.branch, c.previous, c.current
            ),
            SyncWarning::LicenseDivergence(d) => write!(f, "licence divergence: {d}"),
            SyncWarning::LicenseDenied { class, license } => write!(
                f,
                "licence denied by default policy: class {class:?} ({})",
                license.as_deref().unwrap_or("no licence observed")
            ),
            SyncWarning::SubmodulesNotFetched => {
                write!(f, "repository declares submodules; they are not fetched")
            }
            SyncWarning::NoRulesFound => write!(f, "no rules found in the bundle"),
        }
    }
}

/// Outcome category of syncing one source.
#[derive(Debug)]
pub enum SyncStatus {
    /// The bundle is installed (freshly or from cache).
    Synced {
        /// The manifest now stored in the cache.
        manifest: Box<BundleManifest>,
        /// Directory containing the bundle.
        cache_dir: PathBuf,
        /// `true` when no fetch was performed because the commit was cached.
        cache_hit: bool,
    },
    /// The source was skipped with a warning (stale remote, unimplemented mode).
    Skipped {
        /// Why it was skipped.
        reason: AcquisitionError,
    },
    /// The source was rejected (bad configuration, traversal, escaping
    /// symlink, digest mismatch, I/O failure).
    Failed {
        /// Why it failed.
        error: AcquisitionError,
    },
}

/// Per-source result of a sync.
#[derive(Debug)]
pub struct SyncReport {
    /// Source identifier.
    pub source_id: String,
    /// What happened.
    pub status: SyncStatus,
    /// Non-fatal findings.
    pub warnings: Vec<SyncWarning>,
}

impl SyncReport {
    /// Returns `true` when the source was rejected.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::error::AcquisitionError;
    /// use xzardgz::clients::rulesets::sync::{SyncReport, SyncStatus};
    ///
    /// let r = SyncReport {
    ///     source_id: "s".into(),
    ///     status: SyncStatus::Failed {
    ///         error: AcquisitionError::InvalidConfig { source_id: "s".into(), reason: "r".into() },
    ///     },
    ///     warnings: vec![],
    /// };
    /// assert!(r.is_failure());
    /// ```
    pub fn is_failure(&self) -> bool {
        matches!(self.status, SyncStatus::Failed { .. })
    }

    /// Returns the installed manifest, if the source synced.
    pub fn manifest(&self) -> Option<&BundleManifest> {
        match &self.status {
            SyncStatus::Synced { manifest, .. } => Some(manifest),
            _ => None,
        }
    }

    /// Returns the changed-SHA warning, if any.
    pub fn changed_sha(&self) -> Option<&ChangedSha> {
        self.warnings.iter().find_map(|w| match w {
            SyncWarning::ChangedSha(c) => Some(c),
            _ => None,
        })
    }
}

// ---------------------------------------------------------------------------
// Work directory guard
// ---------------------------------------------------------------------------

/// A private scratch directory under `<cache_root>/.work/`, removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create(root: &Path) -> Result<Self, AcquisitionError> {
        let dir = root.join(".work").join(ulid::Ulid::new().to_string());
        std::fs::create_dir_all(&dir).map_err(|e| AcquisitionError::Io {
            path: dir.display().to_string(),
            cause: format!("failed to create work directory: {e}"),
        })?;
        Ok(WorkDir(dir))
    }

    fn clone_dir(&self) -> PathBuf {
        self.0.join("clone")
    }

    fn stage_dir(&self) -> PathBuf {
        self.0.join("stage")
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        remove_dir_logged(&self.0);
    }
}

/// Current time as an ISO-8601 UTC string with second precision.
fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

// ---------------------------------------------------------------------------
// sync_entry
// ---------------------------------------------------------------------------

/// Sync one manifest entry. Never panics and never returns `Err`: the result
/// is classified in the returned [`SyncReport`].
///
/// # Arguments
///
/// * `id` - The manifest key.
/// * `entry` - The manifest entry.
/// * `fetcher` - Network boundary (use [`crate::clients::rulesets::fetch::Git2Fetcher`]
///   in production, a [`crate::clients::rulesets::fetch::MockFetcher`] in tests).
/// * `opts` - Cache root and limits.
///
/// # Returns
///
/// A [`SyncReport`]. Stale remotes and unimplemented modes yield
/// [`SyncStatus::Skipped`]; rejections yield [`SyncStatus::Failed`].
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::Git2Fetcher;
/// use xzardgz::clients::rulesets::sources::{RulesetSourceEntry, SourceKind};
/// use xzardgz::clients::rulesets::sync::{sync_entry, SyncOptions, SyncStatus};
///
/// // OCI sources are declared but not implemented: skipped, not failed.
/// let entry = RulesetSourceEntry {
///     repository_url: "registry.example.com/rules:v1".to_string(),
///     kind: Some(SourceKind::Oci),
///     ..Default::default()
/// };
/// let opts = SyncOptions::new(std::env::temp_dir().join("xzardgz-doc-sync"));
/// let report = sync_entry("oci-src", &entry, &Git2Fetcher::new(), &opts);
/// assert!(matches!(report.status, SyncStatus::Skipped { .. }));
/// ```
pub fn sync_entry(
    id: &str,
    entry: &RulesetSourceEntry,
    fetcher: &dyn Fetcher,
    opts: &SyncOptions,
) -> SyncReport {
    let mut warnings = Vec::new();
    let result = run_sync(id, entry, fetcher, opts, &mut warnings);
    let status = match result {
        Ok((manifest, cache_dir, cache_hit)) => SyncStatus::Synced {
            manifest: Box::new(manifest),
            cache_dir,
            cache_hit,
        },
        Err(e) if e.is_skip() => {
            tracing::warn!(source_id = %id, reason = %e, "source skipped");
            SyncStatus::Skipped { reason: e }
        }
        Err(e) => {
            tracing::warn!(source_id = %id, error = %e, "source rejected");
            SyncStatus::Failed { error: e }
        }
    };
    SyncReport {
        source_id: id.to_string(),
        status,
        warnings,
    }
}

/// Sync every enabled, non-ignored source, or just the one named.
///
/// A named source is synced even when `enabled` is `false` (explicit intent),
/// but a named source with `ignored: true` is a configuration error.
/// Sources are processed in manifest (lexicographic) order and one source's
/// outcome never affects another's.
///
/// # Arguments
///
/// * `manifest` - Parsed sources manifest.
/// * `only` - Optional single source id.
/// * `fetcher` - Network boundary.
/// * `opts` - Cache root and limits.
///
/// # Errors
///
/// [`AcquisitionError::SourceNotFound`] when `only` names a missing source;
/// [`AcquisitionError::InvalidConfig`] when it names an ignored one.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::Git2Fetcher;
/// use xzardgz::clients::rulesets::sources::parse_sources_manifest;
/// use xzardgz::clients::rulesets::sync::{sync_all, SyncOptions};
///
/// let manifest = parse_sources_manifest("a:\n  repository_url: https://x/y\n").unwrap();
/// let opts = SyncOptions::new(std::env::temp_dir().join("xzardgz-doc-sync-all"));
/// // Nothing is enabled, so nothing is fetched.
/// let reports = sync_all(&manifest, None, &Git2Fetcher::new(), &opts).unwrap();
/// assert!(reports.is_empty());
/// ```
pub fn sync_all(
    manifest: &SourcesManifest,
    only: Option<&str>,
    fetcher: &dyn Fetcher,
    opts: &SyncOptions,
) -> Result<Vec<SyncReport>, AcquisitionError> {
    if let Some(id) = only {
        let entry = manifest
            .get(id)
            .ok_or_else(|| AcquisitionError::SourceNotFound {
                source_id: id.to_string(),
            })?;
        if entry.is_ignored() {
            return Err(AcquisitionError::InvalidConfig {
                source_id: id.to_string(),
                reason: "source is marked ignored: true".to_string(),
            });
        }
        return Ok(vec![sync_entry(id, entry, fetcher, opts)]);
    }
    Ok(manifest
        .iter()
        .filter(|(_, e)| e.is_enabled() && !e.is_ignored())
        .map(|(id, e)| sync_entry(id, e, fetcher, opts))
        .collect())
}

type Installed = (BundleManifest, PathBuf, bool);

fn run_sync(
    id: &str,
    entry: &RulesetSourceEntry,
    fetcher: &dyn Fetcher,
    opts: &SyncOptions,
    warnings: &mut Vec<SyncWarning>,
) -> Result<Installed, AcquisitionError> {
    validate_source_id(id)?;
    match entry.to_source(id)? {
        RulesetSource::Git {
            url,
            branch,
            commit,
        } => sync_git(
            id,
            entry,
            &url,
            &branch,
            commit.as_deref(),
            fetcher,
            opts,
            warnings,
        ),
        RulesetSource::Url { url, digest } => {
            sync_url(id, entry, &url, &digest, fetcher, opts, warnings)
        }
        RulesetSource::Oci { reference, .. } => Err(AcquisitionError::NotImplemented {
            what: format!("OCI sources ('{reference}') are declared but not implemented"),
        }),
        RulesetSource::Path(p) => Err(AcquisitionError::NotImplemented {
            what: format!(
                "path source '{}' is resolved in place and needs no sync",
                p.display()
            ),
        }),
    }
}

// ---------------------------------------------------------------------------
// Git
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn sync_git(
    id: &str,
    entry: &RulesetSourceEntry,
    url: &str,
    branch: &str,
    commit: Option<&str>,
    fetcher: &dyn Fetcher,
    opts: &SyncOptions,
    warnings: &mut Vec<SyncWarning>,
) -> Result<Installed, AcquisitionError> {
    let root = &opts.cache_root;
    let previous = read_latest_in(root, id);

    // Which commit do we want? A pin needs no network to know.
    let expected = match commit {
        Some(c) => c.to_string(),
        None => fetcher.resolve_git_ref(id, url, branch)?,
    };
    if !is_full_sha(&expected) {
        return Err(AcquisitionError::Git {
            source_id: id.to_string(),
            cause: format!("remote reported a malformed commit id '{expected}'"),
        });
    }
    let expected = expected.to_ascii_lowercase();

    if let Some(hit) = try_cache_hit(root, id, &expected) {
        finish(
            id,
            Some(branch),
            &expected,
            hit.clone(),
            previous.as_ref(),
            root,
            warnings,
        )?;
        return Ok((hit, cache::cache_path_in(root, id, &expected), true));
    }

    let work = WorkDir::create(root)?;
    let clone_dir = work.clone_dir();
    let req = GitFetchRequest {
        source_id: id,
        url,
        branch,
        commit,
    };
    let sha = fetcher.fetch_git(&req, &clone_dir)?.to_ascii_lowercase();
    if !is_full_sha(&sha) {
        return Err(AcquisitionError::Git {
            source_id: id.to_string(),
            cause: format!("fetch returned a malformed commit id '{sha}'"),
        });
    }
    if let Some(pin) = commit
        && sha != pin
    {
        return Err(AcquisitionError::Git {
            source_id: id.to_string(),
            cause: format!("commit mismatch: pinned '{pin}', fetched '{sha}'"),
        });
    }
    // The branch may have advanced between ls-remote and the fetch.
    if sha != expected
        && let Some(hit) = try_cache_hit(root, id, &sha)
    {
        finish(
            id,
            Some(branch),
            &sha,
            hit.clone(),
            previous.as_ref(),
            root,
            warnings,
        )?;
        return Ok((hit, cache::cache_path_in(root, id, &sha), true));
    }

    let bundle_dir = resolve_bundle_dir(id, &clone_dir, entry.subdir.as_deref())?;
    let canonical_root = clone_dir.canonicalize().map_err(|e| AcquisitionError::Io {
        path: clone_dir.display().to_string(),
        cause: e.to_string(),
    })?;
    if canonical_root.join(".gitmodules").is_file() {
        warnings.push(SyncWarning::SubmodulesNotFetched);
    }
    let fallback = (bundle_dir != canonical_root).then_some(canonical_root.as_path());
    let stage_dir = work.stage_dir();
    let scan = stage_bundle(id, &bundle_dir, fallback, &stage_dir, &opts.stage)?;
    let digest = compute_directory_digest(&stage_dir)?;

    let mut manifest = BundleManifest::verified(
        id,
        "git",
        Some(sha.clone()),
        entry.license.clone(),
        scan.observed_license.clone(),
        digest,
        scan.rule_count,
        now_iso(),
    );
    manifest.rule_licenses = scan.rule_licenses.clone();
    manifest.validate_pinned()?;
    if scan.rule_count == 0 {
        warnings.push(SyncWarning::NoRulesFound);
    }

    let cache_dir = install_stage_in(root, id, &sha, &stage_dir, &manifest)?;
    finish(
        id,
        Some(branch),
        &sha,
        manifest.clone(),
        previous.as_ref(),
        root,
        warnings,
    )?;
    Ok((manifest, cache_dir, false))
}

/// Return the cached manifest for `(id, pin)` if it is present and readable.
/// An unreadable leftover entry is removed so it can be replaced.
fn try_cache_hit(root: &Path, id: &str, pin: &str) -> Option<BundleManifest> {
    if !is_cached_in(root, id, pin) {
        return None;
    }
    match read_cached_manifest_in(root, id, pin) {
        Some(m) => Some(m),
        None => {
            tracing::warn!(source_id = %id, pin = %pin, "cached manifest unreadable; refetching");
            remove_dir_logged(&cache::cache_path_in(root, id, pin));
            None
        }
    }
}

/// Shared tail of every successful sync: warnings and the latest pointer.
fn finish(
    id: &str,
    branch: Option<&str>,
    pin: &str,
    manifest: BundleManifest,
    previous: Option<&LatestPointer>,
    root: &Path,
    warnings: &mut Vec<SyncWarning>,
) -> Result<(), AcquisitionError> {
    if let (Some(prev), Some(branch)) = (previous, branch)
        && prev.resolved_commit != pin
        && prev.branch.as_deref() == Some(branch)
    {
        let changed = ChangedSha {
            previous: prev.resolved_commit.clone(),
            current: pin.to_string(),
            branch: branch.to_string(),
        };
        tracing::warn!(
            source_id = %id,
            previous = %changed.previous,
            current = %changed.current,
            "changed SHA on re-sync"
        );
        warnings.push(SyncWarning::ChangedSha(changed));
    }
    if let Some(d) = &manifest.license_divergence {
        tracing::warn!(source_id = %id, divergence = %d, "licence divergence");
        warnings.push(SyncWarning::LicenseDivergence(d.clone()));
    }
    if !manifest.allowed_by_policy {
        tracing::warn!(
            source_id = %id,
            class = ?manifest.license_class,
            "ruleset denied by licence policy"
        );
        warnings.push(SyncWarning::LicenseDenied {
            class: manifest.license_class,
            license: manifest.observed_license.clone(),
        });
    }
    write_latest_in(
        root,
        id,
        &LatestPointer {
            resolved_commit: pin.to_string(),
            branch: branch.map(str::to_string),
            updated_at: now_iso(),
        },
    )
}

// ---------------------------------------------------------------------------
// Url
// ---------------------------------------------------------------------------

/// Derive a safe local file name for a downloaded YAML source.
fn url_file_name(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path.rsplit('/').next().unwrap_or("");
    let cleaned: String = last
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let cleaned = cleaned.trim_start_matches('.').to_string();
    if cleaned.is_empty() {
        return "rules.yaml".to_string();
    }
    let lower = cleaned.to_lowercase();
    if lower.ends_with(".yaml") {
        cleaned
    } else if lower.ends_with(".yml") {
        format!("{}.yaml", &cleaned[..cleaned.len() - 4])
    } else {
        format!("{cleaned}.yaml")
    }
}

fn sync_url(
    id: &str,
    entry: &RulesetSourceEntry,
    url: &str,
    digest: &Sha256Digest,
    fetcher: &dyn Fetcher,
    opts: &SyncOptions,
    warnings: &mut Vec<SyncWarning>,
) -> Result<Installed, AcquisitionError> {
    let root = &opts.cache_root;
    if entry.subdir.is_some() {
        return Err(AcquisitionError::InvalidConfig {
            source_id: id.to_string(),
            reason: "subdir is not supported for url sources".to_string(),
        });
    }
    let pin = digest.as_hex();
    if let Some(hit) = try_cache_hit(root, id, pin) {
        finish(id, None, pin, hit.clone(), None, root, warnings)?;
        return Ok((hit, cache::cache_path_in(root, id, pin), true));
    }

    let bytes = fetcher.fetch_url(url)?;
    let actual: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual != pin {
        return Err(AcquisitionError::DigestMismatch {
            source_id: id.to_string(),
            expected: pin.to_string(),
            actual,
        });
    }
    if bytes.starts_with(&[0x1f, 0x8b]) || bytes.starts_with(b"PK\x03\x04") {
        return Err(AcquisitionError::NotImplemented {
            what: format!(
                "archive extraction for url source '{id}': only a single YAML file is supported"
            ),
        });
    }

    let work = WorkDir::create(root)?;
    let clone_dir = work.clone_dir();
    std::fs::create_dir_all(&clone_dir).map_err(|e| AcquisitionError::Io {
        path: clone_dir.display().to_string(),
        cause: e.to_string(),
    })?;
    let file = clone_dir.join(url_file_name(url));
    std::fs::write(&file, &bytes).map_err(|e| AcquisitionError::Io {
        path: file.display().to_string(),
        cause: e.to_string(),
    })?;

    let stage_dir = work.stage_dir();
    let scan = stage_bundle(id, &clone_dir, None, &stage_dir, &opts.stage)?;
    let content_digest = compute_directory_digest(&stage_dir)?;
    let mut manifest = BundleManifest::verified(
        id,
        "url",
        Some(pin.to_string()),
        entry.license.clone(),
        scan.observed_license.clone(),
        content_digest,
        scan.rule_count,
        now_iso(),
    );
    manifest.rule_licenses = scan.rule_licenses.clone();
    manifest.validate_pinned()?;
    if scan.rule_count == 0 {
        warnings.push(SyncWarning::NoRulesFound);
    }
    let cache_dir = install_stage_in(root, id, pin, &stage_dir, &manifest)?;
    finish(id, None, pin, manifest.clone(), None, root, warnings)?;
    Ok((manifest, cache_dir, false))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::rulesets::fetch::{Git2Fetcher, MockFetcher, ScriptedFailure};
    use crate::clients::rulesets::sources::SourceKind;
    use crate::clients::rulesets::testing::TestRepo;

    const MIT: &str =
        "MIT License\n\nPermission is hereby granted, free of charge, to any person\n";
    const RULE: &str = "rules:\n  - id: r1\n    message: m\n    languages: [regex]\n    severity: WARNING\n    pattern-regex: TODO\n    metadata:\n      license: MIT\n  - id: r2\n    message: m\n    languages: [regex]\n    severity: WARNING\n    pattern-regex: FIXME\n";

    fn tmp() -> tempfile::TempDir {
        // SAFETY: test setup; failure is unrecoverable.
        tempfile::tempdir().expect("tempdir")
    }

    fn entry_for(repo: &TestRepo, branch: &str) -> RulesetSourceEntry {
        RulesetSourceEntry {
            repository_url: repo.url(),
            repository_branch: Some(branch.to_string()),
            license: Some("MIT".to_string()),
            enabled: Some(true),
            ..Default::default()
        }
    }

    fn mock() -> MockFetcher<Git2Fetcher> {
        MockFetcher::new(Git2Fetcher::new())
    }

    fn mit_repo(dir: &Path) -> (TestRepo, String) {
        let repo = TestRepo::init(dir, "main").expect("init");
        let sha = repo
            .commit(&[("LICENSE", MIT), ("rules/a.yaml", RULE)], "init")
            .expect("commit");
        (repo, sha)
    }

    #[test]
    fn test_sync_entry_git_records_sha_observed_licence_and_allows_permissive() {
        let work = tmp();
        let cache = tmp();
        let (repo, sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry_for(&repo, "main"), &mock(), &opts);
        let m = report.manifest().expect("must sync").clone();
        assert_eq!(m.resolved_commit.as_deref(), Some(sha.as_str()));
        assert_eq!(m.observed_license.as_deref(), Some("MIT"));
        assert_eq!(m.license_class, LicenseClass::Permissive);
        assert!(m.allowed_by_policy);
        assert_eq!(m.rule_count, 2, "ids counted, not files");
        assert_eq!(m.source_kind.as_deref(), Some("git"));
        assert!(m.license_divergence.is_none());
        assert!(
            cache
                .path()
                .join("src")
                .join(&sha)
                .join("bundle_manifest.yaml")
                .is_file()
        );
        assert!(
            cache
                .path()
                .join("src")
                .join(&sha)
                .join("rules/a.yaml")
                .is_file()
        );
        assert!(
            !cache
                .path()
                .join(".work")
                .read_dir()
                .map(|mut d| d.next().is_some())
                .unwrap_or(false),
            "work directory must be cleaned up"
        );
    }

    #[test]
    fn test_sync_entry_second_sync_of_same_commit_is_cache_hit_with_one_fetch() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let fetcher = mock();
        let entry = entry_for(&repo, "main");
        let first = sync_entry("src", &entry, &fetcher, &opts);
        let second = sync_entry("src", &entry, &fetcher, &opts);
        assert!(matches!(
            first.status,
            SyncStatus::Synced {
                cache_hit: false,
                ..
            }
        ));
        assert!(matches!(
            second.status,
            SyncStatus::Synced {
                cache_hit: true,
                ..
            }
        ));
        assert_eq!(
            fetcher.fetch_git_count(),
            1,
            "exactly one clone for two syncs"
        );
        assert!(second.changed_sha().is_none());
    }

    #[test]
    fn test_sync_entry_pinned_commit_already_cached_performs_zero_network_operations() {
        let work = tmp();
        let cache = tmp();
        let (repo, sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let mut entry = entry_for(&repo, "main");
        entry.repository_commit = Some(sha);
        let fetcher = mock();
        sync_entry("src", &entry, &fetcher, &opts);
        let before = fetcher.total_operations();
        let again = sync_entry("src", &entry, &fetcher, &opts);
        assert!(matches!(
            again.status,
            SyncStatus::Synced {
                cache_hit: true,
                ..
            }
        ));
        assert_eq!(
            fetcher.total_operations(),
            before,
            "cache hit must not touch the network"
        );
    }

    #[test]
    fn test_sync_entry_resync_after_branch_moves_reports_changed_sha() {
        let work = tmp();
        let cache = tmp();
        let (repo, first_sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let entry = entry_for(&repo, "main");
        let fetcher = mock();
        sync_entry("src", &entry, &fetcher, &opts);
        let second_sha = repo
            .commit(&[("rules/b.yaml", RULE)], "second")
            .expect("commit");
        let report = sync_entry("src", &entry, &fetcher, &opts);
        let changed = report.changed_sha().expect("changed SHA must be reported");
        assert_eq!(changed.previous, first_sha);
        assert_eq!(changed.current, second_sha);
        assert_eq!(changed.branch, "main");
        assert_eq!(fetcher.fetch_git_count(), 2);
        let latest = read_latest_in(cache.path(), "src").expect("pointer");
        assert_eq!(latest.resolved_commit, second_sha);
    }

    #[test]
    fn test_sync_entry_pinned_non_tip_commit_is_fetched_by_deepening() {
        let work = tmp();
        let cache = tmp();
        let repo = TestRepo::init(&work.path().join("repo"), "main").expect("init");
        let old = repo
            .commit(&[("LICENSE", MIT), ("a.yaml", RULE)], "one")
            .expect("c1");
        repo.commit(&[("b.yaml", RULE)], "two").expect("c2");
        repo.commit(&[("c.yaml", RULE)], "three").expect("c3");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let mut entry = entry_for(&repo, "main");
        entry.repository_commit = Some(old.clone());
        let report = sync_entry("src", &entry, &mock(), &opts);
        let m = report.manifest().expect("pinned old commit must sync");
        assert_eq!(m.resolved_commit.as_deref(), Some(old.as_str()));
        assert_eq!(m.rule_count, 2, "only the first commit's rule file");
    }

    #[test]
    fn test_sync_entry_pinned_unknown_commit_is_skipped_as_unreachable() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let mut entry = entry_for(&repo, "main");
        entry.repository_commit = Some("1".repeat(40));
        let report = sync_entry("src", &entry, &mock(), &opts);
        match report.status {
            SyncStatus::Skipped {
                reason: AcquisitionError::CommitUnreachable { .. },
            } => {}
            other => panic!("expected CommitUnreachable skip, got {other:?}"),
        }
    }

    #[test]
    fn test_sync_entry_commons_clause_licence_is_recorded_but_denied() {
        let work = tmp();
        let cache = tmp();
        let repo = TestRepo::init(&work.path().join("repo"), "main").expect("init");
        let text = format!("{MIT}\n\"Commons Clause\" License Condition v1.0\n");
        repo.commit(&[("LICENSE", text.as_str()), ("r.yaml", RULE)], "init")
            .expect("commit");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry_for(&repo, "main"), &mock(), &opts);
        let m = report
            .manifest()
            .expect("denied bundles are still recorded");
        assert_eq!(m.license_class, LicenseClass::Restricted);
        assert!(!m.allowed_by_policy);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| matches!(w, SyncWarning::LicenseDenied { .. }))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| matches!(w, SyncWarning::LicenseDivergence(_)))
        );
    }

    #[test]
    fn test_sync_entry_no_licence_file_is_unknown_and_denied_even_if_declared_mit() {
        let work = tmp();
        let cache = tmp();
        let repo = TestRepo::init(&work.path().join("repo"), "main").expect("init");
        repo.commit(&[("r.yaml", "rules:\n  - id: r\n")], "init")
            .expect("commit");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry_for(&repo, "main"), &mock(), &opts);
        let m = report.manifest().expect("recorded");
        assert_eq!(m.license_class, LicenseClass::Unknown);
        assert!(!m.allowed_by_policy);
        assert!(
            m.license_divergence.is_some(),
            "declared MIT is unverifiable"
        );
    }

    #[test]
    fn test_sync_entry_divergent_declared_licence_is_reported() {
        let work = tmp();
        let cache = tmp();
        let repo = TestRepo::init(&work.path().join("repo"), "main").expect("init");
        let gpl = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n";
        repo.commit(
            &[("LICENSE", gpl), ("r.yaml", "rules:\n  - id: r\n")],
            "init",
        )
        .expect("commit");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry_for(&repo, "main"), &mock(), &opts);
        let m = report.manifest().expect("recorded");
        assert_eq!(m.license_class, LicenseClass::StrongCopyleft);
        let d = m.license_divergence.as_ref().expect("divergence");
        assert_eq!(d.declared_class, LicenseClass::Permissive);
        assert_eq!(d.observed_class, LicenseClass::StrongCopyleft);
    }

    #[test]
    fn test_sync_entry_subdir_applies_and_license_falls_back_to_repo_root() {
        let work = tmp();
        let cache = tmp();
        let repo = TestRepo::init(&work.path().join("repo"), "main").expect("init");
        repo.commit(
            &[
                ("LICENSE", MIT),
                ("rules/go/a.yaml", RULE),
                ("other/z.yaml", RULE),
            ],
            "init",
        )
        .expect("commit");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let mut entry = entry_for(&repo, "main");
        entry.subdir = Some("rules/go".to_string());
        let report = sync_entry("src", &entry, &mock(), &opts);
        let m = report.manifest().expect("sync");
        assert_eq!(m.rule_count, 2, "only the subdir is counted");
        assert_eq!(m.observed_license.as_deref(), Some("MIT"));
    }

    #[test]
    fn test_sync_entry_traversing_subdir_is_rejected_before_any_fetch() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let mut entry = entry_for(&repo, "main");
        entry.subdir = Some("../x".to_string());
        let fetcher = mock();
        let report = sync_entry("src", &entry, &fetcher, &opts);
        assert!(matches!(
            report.status,
            SyncStatus::Failed {
                error: AcquisitionError::SubdirRejected { .. }
            }
        ));
        assert_eq!(fetcher.total_operations(), 0);
    }

    #[test]
    fn test_sync_entry_missing_subdir_in_clone_is_rejected() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let mut entry = entry_for(&repo, "main");
        entry.subdir = Some("does/not/exist".to_string());
        let report = sync_entry("src", &entry, &mock(), &opts);
        assert!(matches!(
            report.status,
            SyncStatus::Failed {
                error: AcquisitionError::SubdirRejected { .. }
            }
        ));
        assert!(
            read_latest_in(cache.path(), "src").is_none(),
            "nothing recorded on failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_sync_entry_escaping_symlink_in_repo_is_rejected_and_not_cached() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        repo.commit_symlink("rules/evil.yaml", "../../../../etc/passwd", "link")
            .expect("link");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry_for(&repo, "main"), &mock(), &opts);
        assert!(
            matches!(
                report.status,
                SyncStatus::Failed {
                    error: AcquisitionError::SymlinkEscape { .. }
                }
            ),
            "got {:?}",
            report.status
        );
        assert!(list_none(cache.path()), "no bundle may be installed");
    }

    #[cfg(unix)]
    fn list_none(root: &Path) -> bool {
        crate::clients::rulesets::cache::list_cached_bundles_in(root).is_empty()
    }

    #[test]
    fn test_sync_entry_missing_branch_is_skipped_with_branch_not_found() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry_for(&repo, "nope"), &mock(), &opts);
        assert!(
            matches!(
                report.status,
                SyncStatus::Skipped {
                    reason: AcquisitionError::BranchNotFound { .. }
                }
            ),
            "got {:?}",
            report.status
        );
    }

    #[test]
    fn test_sync_entry_unreachable_path_is_skipped() {
        let cache = tmp();
        let entry = RulesetSourceEntry {
            repository_url: "/nonexistent/xzardgz/no-such-repo".to_string(),
            repository_branch: Some("main".to_string()),
            ..Default::default()
        };
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("src", &entry, &mock(), &opts);
        assert!(
            matches!(report.status, SyncStatus::Skipped { .. }),
            "got {:?}",
            report.status
        );
    }

    #[test]
    fn test_sync_entry_scripted_not_found_redirect_and_unreachable_are_skipped() {
        let cache = tmp();
        let opts = SyncOptions::new(cache.path().to_path_buf());
        for (failure, label) in [
            (ScriptedFailure::NotFound(404), "404"),
            (
                ScriptedFailure::Redirected("https://new.example.com/r".to_string()),
                "redirect",
            ),
            (
                ScriptedFailure::Unreachable("dns".to_string()),
                "unreachable",
            ),
            (ScriptedFailure::BranchMissing, "branch"),
        ] {
            let url = "https://example.com/org/rules";
            let fetcher = mock().fail_url(url, failure);
            let entry = RulesetSourceEntry {
                repository_url: url.to_string(),
                repository_branch: Some("main".to_string()),
                ..Default::default()
            };
            let report = sync_entry("src", &entry, &fetcher, &opts);
            match &report.status {
                SyncStatus::Skipped { reason } => {
                    assert!(reason.is_stale(), "{label}: {reason}");
                }
                other => panic!("{label}: expected skip, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_sync_all_continues_after_stale_source_and_syncs_the_rest() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let mut manifest = SourcesManifest::new();
        manifest.insert(
            "a-stale".to_string(),
            RulesetSourceEntry {
                repository_url: "/nonexistent/xzardgz/none".to_string(),
                repository_branch: Some("main".to_string()),
                enabled: Some(true),
                ..Default::default()
            },
        );
        manifest.insert("b-good".to_string(), entry_for(&repo, "main"));
        let mut disabled = entry_for(&repo, "main");
        disabled.enabled = Some(false);
        manifest.insert("c-disabled".to_string(), disabled);
        let mut ignored = entry_for(&repo, "main");
        ignored.ignored = Some(true);
        manifest.insert("d-ignored".to_string(), ignored);
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let reports = sync_all(&manifest, None, &mock(), &opts).expect("sync_all");
        assert_eq!(reports.len(), 2);
        assert!(matches!(reports[0].status, SyncStatus::Skipped { .. }));
        assert!(matches!(reports[1].status, SyncStatus::Synced { .. }));
    }

    #[test]
    fn test_sync_all_with_unknown_named_source_returns_source_not_found() {
        let cache = tmp();
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let err = sync_all(&SourcesManifest::new(), Some("x"), &mock(), &opts).expect_err("err");
        assert!(matches!(err, AcquisitionError::SourceNotFound { .. }));
    }

    #[test]
    fn test_sync_all_with_named_ignored_source_returns_invalid_config() {
        let cache = tmp();
        let mut manifest = SourcesManifest::new();
        manifest.insert(
            "x".to_string(),
            RulesetSourceEntry {
                repository_url: "https://x/y".to_string(),
                repository_branch: Some("main".to_string()),
                ignored: Some(true),
                ..Default::default()
            },
        );
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let err = sync_all(&manifest, Some("x"), &mock(), &opts).expect_err("err");
        assert!(matches!(err, AcquisitionError::InvalidConfig { .. }));
    }

    #[test]
    fn test_sync_all_named_disabled_source_is_synced() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let mut e = entry_for(&repo, "main");
        e.enabled = Some(false);
        let mut manifest = SourcesManifest::new();
        manifest.insert("x".to_string(), e);
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let reports = sync_all(&manifest, Some("x"), &mock(), &opts).expect("ok");
        assert!(matches!(reports[0].status, SyncStatus::Synced { .. }));
    }

    #[test]
    fn test_sync_entry_oci_source_is_skipped_not_implemented() {
        let cache = tmp();
        let entry = RulesetSourceEntry {
            repository_url: "registry.example.com/rules:v1".to_string(),
            kind: Some(SourceKind::Oci),
            ..Default::default()
        };
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("oci", &entry, &mock(), &opts);
        assert!(matches!(
            report.status,
            SyncStatus::Skipped {
                reason: AcquisitionError::NotImplemented { .. }
            }
        ));
    }

    #[test]
    fn test_sync_entry_unsafe_source_id_is_rejected() {
        let cache = tmp();
        let entry = RulesetSourceEntry {
            repository_url: "https://x/y".to_string(),
            repository_branch: Some("main".to_string()),
            ..Default::default()
        };
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("../evil", &entry, &mock(), &opts);
        assert!(report.is_failure());
    }

    // ------------------------------------------------------------------
    // Url sources
    // ------------------------------------------------------------------

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn url_entry(url: &str, digest: &str) -> RulesetSourceEntry {
        RulesetSourceEntry {
            repository_url: url.to_string(),
            kind: Some(SourceKind::Url),
            digest: Some(format!("sha256:{digest}")),
            license: Some("MIT".to_string()),
            enabled: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn test_sync_entry_url_with_matching_digest_installs_and_pins_digest() {
        let cache = tmp();
        let body = RULE.as_bytes().to_vec();
        let digest = sha256_hex(&body);
        let url = "https://example.com/rules/pack.yaml";
        let fetcher = mock().with_url_body(url, body);
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("u", &url_entry(url, &digest), &fetcher, &opts);
        let m = report.manifest().expect("sync");
        assert_eq!(m.resolved_commit.as_deref(), Some(digest.as_str()));
        assert_eq!(m.source_kind.as_deref(), Some("url"));
        assert_eq!(m.rule_count, 2);
        assert_eq!(
            m.observed_license.as_deref(),
            Some("MIT"),
            "from rule metadata"
        );
        assert!(m.validate_pinned().is_ok());
    }

    #[test]
    fn test_sync_entry_url_second_sync_is_cache_hit_with_one_download() {
        let cache = tmp();
        let body = RULE.as_bytes().to_vec();
        let digest = sha256_hex(&body);
        let url = "https://example.com/pack.yaml";
        let fetcher = mock().with_url_body(url, body);
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let entry = url_entry(url, &digest);
        sync_entry("u", &entry, &fetcher, &opts);
        let again = sync_entry("u", &entry, &fetcher, &opts);
        assert!(matches!(
            again.status,
            SyncStatus::Synced {
                cache_hit: true,
                ..
            }
        ));
        assert_eq!(fetcher.fetch_url_count(), 1);
    }

    #[test]
    fn test_sync_entry_url_with_digest_mismatch_fails_and_installs_nothing() {
        let cache = tmp();
        let url = "https://example.com/pack.yaml";
        let fetcher = mock().with_url_body(url, RULE.as_bytes().to_vec());
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("u", &url_entry(url, &"0".repeat(64)), &fetcher, &opts);
        assert!(matches!(
            report.status,
            SyncStatus::Failed {
                error: AcquisitionError::DigestMismatch { .. }
            }
        ));
        assert!(crate::clients::rulesets::cache::list_cached_bundles_in(cache.path()).is_empty());
    }

    #[test]
    fn test_sync_entry_url_404_and_redirect_are_skipped() {
        let cache = tmp();
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let url = "https://example.com/pack.yaml";
        for failure in [
            ScriptedFailure::NotFound(404),
            ScriptedFailure::Redirected("https://elsewhere.example.com/p.yaml".to_string()),
        ] {
            let fetcher = mock().fail_url(url, failure);
            let report = sync_entry("u", &url_entry(url, &"a".repeat(64)), &fetcher, &opts);
            assert!(matches!(report.status, SyncStatus::Skipped { .. }));
        }
    }

    #[test]
    fn test_sync_entry_url_gzip_archive_is_skipped_not_implemented() {
        let cache = tmp();
        let body = vec![0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02];
        let digest = sha256_hex(&body);
        let url = "https://example.com/rules.tar.gz";
        let fetcher = mock().with_url_body(url, body);
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("u", &url_entry(url, &digest), &fetcher, &opts);
        assert!(matches!(
            report.status,
            SyncStatus::Skipped {
                reason: AcquisitionError::NotImplemented { .. }
            }
        ));
    }

    #[test]
    fn test_sync_entry_url_with_subdir_is_invalid_config() {
        let cache = tmp();
        let mut e = url_entry("https://example.com/p.yaml", &"a".repeat(64));
        e.subdir = Some("x".to_string());
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let report = sync_entry("u", &e, &mock(), &opts);
        assert!(report.is_failure());
    }

    #[test]
    fn test_url_file_name_sanitises_and_normalises_extension() {
        assert_eq!(url_file_name("https://x/a/pack.yaml?x=1"), "pack.yaml");
        assert_eq!(url_file_name("https://x/a/pack.yml"), "pack.yaml");
        assert_eq!(url_file_name("https://x/a/pack"), "pack.yaml");
        assert_eq!(url_file_name("https://x/"), "rules.yaml");
        let odd = url_file_name("https://x/..%2f..");
        assert!(!odd.contains('/') && !odd.starts_with('.'), "got {odd}");
        assert!(odd.ends_with(".yaml"));
    }

    // ------------------------------------------------------------------
    // Pinning
    // ------------------------------------------------------------------

    #[test]
    fn test_every_git_manifest_written_has_40_hex_resolved_commit() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = mit_repo(&work.path().join("repo"));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        sync_entry("one", &entry_for(&repo, "main"), &mock(), &opts);
        sync_entry("two", &entry_for(&repo, "main"), &mock(), &opts);
        let bundles = crate::clients::rulesets::cache::list_cached_bundles_in(cache.path());
        assert_eq!(bundles.len(), 2);
        for b in bundles {
            let pin = b.manifest.resolved_commit.as_deref().expect("pin required");
            assert_eq!(pin.len(), 40);
            assert!(pin.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(b.manifest.validate_pinned().is_ok());
        }
    }
}
