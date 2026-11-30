//! Ruleset fetch layer: local path, Git, URL, and OCI acquisition.
//!
//! All network access of the acquisition layer goes through the [`Fetcher`]
//! trait so that the sync pipeline can be tested without a network and so
//! that fetches can be counted. [`Git2Fetcher`] is the production
//! implementation: git operations use `git2` (libgit2), HTTPS downloads go
//! through an [`HttpClient`] ([`ReqwestHttpClient`] by default). [`MockFetcher`]
//! wraps any fetcher, injects typed failures (404, redirect, unreachable,
//! missing branch), serves canned URL bodies, and counts calls.
//!
//! # Git behaviour
//!
//! * the pinned branch is fetched with `depth = 1`;
//! * when `repository_commit` is set and is not the branch tip, the history is
//!   deepened (50, 500, then full) and finally the commit id is requested
//!   directly; if none of that yields the commit the fetch fails with
//!   [`AcquisitionError::CommitUnreachable`];
//! * the full 40-character commit SHA is always resolved and returned;
//! * submodules are never initialised or fetched
//!   (`submodule.recurse=false`, `fetch.recurseSubmodules=false` are written
//!   into the throwaway repository, and libgit2 does not recurse on its own);
//! * tags are not downloaded.
//!
//! # Boundary contract
//!
//! This module never imports from the scanner. It operates only on bytes,
//! paths, and its own types.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use walkdir::WalkDir;

use crate::clients::rulesets::error::AcquisitionError;

/// Maximum size of a single downloaded URL source (10 MiB).
pub const MAX_URL_BYTES: usize = 10 * 1024 * 1024;

/// Maximum size of a licence file that will be read (1 MiB).
pub const MAX_LICENSE_BYTES: u64 = 1024 * 1024;

// ---------------------------------------------------------------------------
// FetchResult
// ---------------------------------------------------------------------------

/// Result of a successful fetch operation.
///
/// Consumers use [`FetchResult::path`] to locate the downloaded rule files
/// and [`FetchResult::resolved_commit`] to record the pinned SHA in the
/// bundle manifest.
#[derive(Debug, Clone)]
pub struct FetchResult {
    /// Local directory containing the fetched rule files.
    pub path: PathBuf,

    /// Resolved git commit SHA (40-char lowercase hex), or `None` for
    /// non-git sources (path, URL, OCI).
    pub resolved_commit: Option<String>,

    /// Human-readable description of where the content came from.
    ///
    /// For git sources this is the remote URL; for path sources it is the
    /// display form of the local path.
    pub fetched_from: String,
}

// ---------------------------------------------------------------------------
// Fetcher trait
// ---------------------------------------------------------------------------

/// Parameters of a git fetch.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::GitFetchRequest;
///
/// let req = GitFetchRequest {
///     source_id: "s",
///     url: "https://github.com/example/rules",
///     branch: "main",
///     commit: None,
/// };
/// assert_eq!(req.branch, "main");
/// ```
#[derive(Debug, Clone, Copy)]
pub struct GitFetchRequest<'a> {
    /// Source identifier, used for error context only.
    pub source_id: &'a str,
    /// Repository URL or local path.
    pub url: &'a str,
    /// Branch to fetch.
    pub branch: &'a str,
    /// Optional pinned full commit SHA.
    pub commit: Option<&'a str>,
}

/// The network boundary of the acquisition layer.
///
/// Implementations must report stale remotes with the typed errors
/// [`AcquisitionError::NotFound`], [`AcquisitionError::Redirected`],
/// [`AcquisitionError::Unreachable`], and [`AcquisitionError::BranchNotFound`]
/// so the sync pipeline can warn and skip instead of failing.
pub trait Fetcher: Send + Sync {
    /// Resolve the current tip commit of `branch` at `url` without cloning
    /// (a `git ls-remote` equivalent).
    ///
    /// # Errors
    ///
    /// [`AcquisitionError::Unreachable`] if the remote cannot be contacted,
    /// [`AcquisitionError::BranchNotFound`] if the branch does not exist.
    fn resolve_git_ref(
        &self,
        source_id: &str,
        url: &str,
        branch: &str,
    ) -> Result<String, AcquisitionError>;

    /// Fetch the branch (and pinned commit, if any) into `dest` and check out
    /// the working tree. Returns the full resolved commit SHA.
    ///
    /// # Errors
    ///
    /// The stale-remote errors above, [`AcquisitionError::CommitUnreachable`],
    /// [`AcquisitionError::Git`], or [`AcquisitionError::Io`].
    fn fetch_git(&self, req: &GitFetchRequest<'_>, dest: &Path)
    -> Result<String, AcquisitionError>;

    /// Download `url` and return its body (at most [`MAX_URL_BYTES`]).
    ///
    /// Redirects are never followed.
    ///
    /// # Errors
    ///
    /// [`AcquisitionError::NotFound`], [`AcquisitionError::Redirected`],
    /// [`AcquisitionError::Unreachable`], or [`AcquisitionError::Http`].
    fn fetch_url(&self, url: &str) -> Result<Vec<u8>, AcquisitionError>;
}

// ---------------------------------------------------------------------------
// HttpClient
// ---------------------------------------------------------------------------

/// Minimal blocking HTTP GET abstraction used by [`Git2Fetcher`].
///
/// Implementations must not follow redirects and must enforce `max_bytes`.
pub trait HttpClient: Send + Sync {
    /// GET `url` and return the body.
    ///
    /// # Errors
    ///
    /// 4xx maps to [`AcquisitionError::NotFound`], 3xx to
    /// [`AcquisitionError::Redirected`], transport failures and 5xx to
    /// [`AcquisitionError::Unreachable`], and an oversized body to
    /// [`AcquisitionError::Http`].
    fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, AcquisitionError>;
}

/// Production [`HttpClient`] built on the async `reqwest` already in the
/// dependency tree.
///
/// Each call runs a short-lived current-thread tokio runtime on a scoped
/// thread, so it is safe to call from inside an async context. Redirects are
/// disabled and reported as [`AcquisitionError::Redirected`].
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::ReqwestHttpClient;
///
/// let _client = ReqwestHttpClient::default();
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct ReqwestHttpClient;

impl HttpClient for ReqwestHttpClient {
    fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, AcquisitionError> {
        let unreachable = |cause: String| AcquisitionError::Unreachable {
            url: url.to_string(),
            cause,
        };
        let joined = std::thread::scope(|scope| {
            scope
                .spawn(|| -> Result<Vec<u8>, AcquisitionError> {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| unreachable(format!("cannot start runtime: {e}")))?;
                    rt.block_on(async {
                        let client = reqwest::Client::builder()
                            .redirect(reqwest::redirect::Policy::none())
                            .timeout(Duration::from_secs(60))
                            .user_agent("xzardgz-ruleset-sync")
                            .build()
                            .map_err(|e| unreachable(e.to_string()))?;
                        let mut resp = client
                            .get(url)
                            .send()
                            .await
                            .map_err(|e| unreachable(e.to_string()))?;
                        let status = resp.status();
                        if status.is_redirection() {
                            let location = resp
                                .headers()
                                .get(reqwest::header::LOCATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("(no Location header)")
                                .to_string();
                            return Err(AcquisitionError::Redirected {
                                url: url.to_string(),
                                location,
                            });
                        }
                        if status.is_client_error() {
                            return Err(AcquisitionError::NotFound {
                                url: url.to_string(),
                                status: status.as_u16(),
                            });
                        }
                        if !status.is_success() {
                            return Err(unreachable(format!("HTTP status {status}")));
                        }
                        let too_big = || AcquisitionError::Http {
                            url: url.to_string(),
                            cause: format!("response exceeds {max_bytes} bytes"),
                        };
                        if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
                            return Err(too_big());
                        }
                        let mut body = Vec::new();
                        while let Some(chunk) =
                            resp.chunk().await.map_err(|e| unreachable(e.to_string()))?
                        {
                            if body.len() + chunk.len() > max_bytes {
                                return Err(too_big());
                            }
                            body.extend_from_slice(&chunk);
                        }
                        Ok(body)
                    })
                })
                .join()
        });
        match joined {
            Ok(r) => r,
            Err(_) => Err(unreachable("http worker thread panicked".to_string())),
        }
    }
}

// ---------------------------------------------------------------------------
// Git2Fetcher
// ---------------------------------------------------------------------------

/// Production [`Fetcher`]: libgit2 for git, an [`HttpClient`] for URLs.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::Git2Fetcher;
///
/// let _fetcher = Git2Fetcher::new();
/// ```
pub struct Git2Fetcher {
    http: Box<dyn HttpClient>,
}

impl Default for Git2Fetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Git2Fetcher {
    /// Create a fetcher that downloads URL sources with [`ReqwestHttpClient`].
    pub fn new() -> Self {
        Git2Fetcher {
            http: Box::new(ReqwestHttpClient),
        }
    }

    /// Create a fetcher with a custom HTTP client (used by tests).
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::fetch::{Git2Fetcher, ReqwestHttpClient};
    ///
    /// let _f = Git2Fetcher::with_http(Box::new(ReqwestHttpClient));
    /// ```
    pub fn with_http(http: Box<dyn HttpClient>) -> Self {
        Git2Fetcher { http }
    }
}

/// Map a libgit2 error to the typed acquisition errors.
fn classify_git_error(
    source_id: &str,
    url: &str,
    branch: &str,
    e: &git2::Error,
) -> AcquisitionError {
    use git2::{ErrorClass, ErrorCode};
    let msg = e.message().to_string();
    let lower = msg.to_lowercase();
    if e.code() == ErrorCode::NotFound && lower.contains("remote ref") {
        return AcquisitionError::BranchNotFound {
            source_id: source_id.to_string(),
            url: url.to_string(),
            branch: branch.to_string(),
        };
    }
    let remote_class = matches!(
        e.class(),
        ErrorClass::Net | ErrorClass::Http | ErrorClass::Ssl | ErrorClass::Ssh | ErrorClass::Os
    );
    if remote_class || e.code() == ErrorCode::NotFound {
        return AcquisitionError::Unreachable {
            url: url.to_string(),
            cause: msg,
        };
    }
    AcquisitionError::Git {
        source_id: source_id.to_string(),
        cause: msg,
    }
}

/// Returns `true` for refspec-hostile branch names.
pub(crate) fn branch_is_unsafe(branch: &str) -> bool {
    branch.is_empty()
        || branch.starts_with('-')
        || branch.contains("..")
        || branch.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, ':' | '~' | '^' | '?' | '*' | '[' | '\\')
        })
}

impl Git2Fetcher {
    /// Run one fetch of `refspec` with an optional depth (0 = full history).
    ///
    /// libgit2's local transport (file:// and plain paths) may not support a
    /// shallow fetch; in that case the fetch is retried with full history,
    /// which is equivalent for local repositories.
    fn fetch_refspec(
        repo: &git2::Repository,
        url: &str,
        refspec: &str,
        depth: i32,
    ) -> Result<(), git2::Error> {
        let attempt = |depth: i32| -> Result<(), git2::Error> {
            let mut remote = repo.remote_anonymous(url)?;
            let mut opts = git2::FetchOptions::new();
            opts.download_tags(git2::AutotagOption::None);
            opts.update_fetchhead(false);
            if depth > 0 {
                opts.depth(depth);
            }
            remote.fetch(&[refspec], Some(&mut opts), None)
        };
        match attempt(depth) {
            Err(e) if depth > 0 && e.message().to_lowercase().contains("shallow") => attempt(0),
            other => other,
        }
    }
}

impl Fetcher for Git2Fetcher {
    fn resolve_git_ref(
        &self,
        source_id: &str,
        url: &str,
        branch: &str,
    ) -> Result<String, AcquisitionError> {
        if branch_is_unsafe(branch) {
            return Err(AcquisitionError::InvalidConfig {
                source_id: source_id.to_string(),
                reason: format!("branch name '{branch}' is not allowed"),
            });
        }
        let mut remote = git2::Remote::create_detached(url)
            .map_err(|e| classify_git_error(source_id, url, branch, &e))?;
        remote
            .connect(git2::Direction::Fetch)
            .map_err(|e| classify_git_error(source_id, url, branch, &e))?;
        let want = format!("refs/heads/{branch}");
        let found = remote
            .list()
            .map_err(|e| classify_git_error(source_id, url, branch, &e))?
            .iter()
            .find(|h| h.name() == want)
            .map(|h| h.oid().to_string());
        if let Err(e) = remote.disconnect() {
            tracing::debug!(error = %e, "ignoring disconnect failure after ls-remote");
        }
        found.ok_or_else(|| AcquisitionError::BranchNotFound {
            source_id: source_id.to_string(),
            url: url.to_string(),
            branch: branch.to_string(),
        })
    }

    fn fetch_git(
        &self,
        req: &GitFetchRequest<'_>,
        dest: &Path,
    ) -> Result<String, AcquisitionError> {
        let GitFetchRequest {
            source_id,
            url,
            branch,
            commit,
        } = *req;
        if branch_is_unsafe(branch) {
            return Err(AcquisitionError::InvalidConfig {
                source_id: source_id.to_string(),
                reason: format!("branch name '{branch}' is not allowed"),
            });
        }
        let git_err = |e: git2::Error| classify_git_error(source_id, url, branch, &e);
        std::fs::create_dir_all(dest).map_err(|e| AcquisitionError::Io {
            path: dest.display().to_string(),
            cause: format!("failed to create clone directory: {e}"),
        })?;
        let repo = git2::Repository::init(dest).map_err(git_err)?;

        // Explicitly disable submodule recursion for this repository.
        let mut cfg = repo.config().map_err(git_err)?;
        cfg.set_str("submodule.recurse", "false").map_err(git_err)?;
        cfg.set_str("fetch.recurseSubmodules", "false")
            .map_err(git_err)?;

        let tracking = format!("refs/remotes/origin/{branch}");
        let refspec = format!("+refs/heads/{branch}:{tracking}");
        Self::fetch_refspec(&repo, url, &refspec, 1).map_err(git_err)?;
        let tip = repo.refname_to_id(&tracking).map_err(git_err)?;

        let target = match commit {
            None => tip,
            Some(want) => {
                let oid =
                    git2::Oid::from_str(want).map_err(|e| AcquisitionError::InvalidConfig {
                        source_id: source_id.to_string(),
                        reason: format!("invalid pinned commit '{want}': {e}"),
                    })?;
                let mut found = oid == tip || repo.find_commit(oid).is_ok();
                for depth in [50, 500, 0] {
                    if found {
                        break;
                    }
                    Self::fetch_refspec(&repo, url, &refspec, depth).map_err(git_err)?;
                    found = repo.find_commit(oid).is_ok();
                }
                if !found {
                    // Last resort: ask for the object id directly.
                    let by_id = Self::fetch_refspec(&repo, url, want, 1);
                    found = by_id.is_ok() && repo.find_commit(oid).is_ok();
                }
                if !found {
                    return Err(AcquisitionError::CommitUnreachable {
                        source_id: source_id.to_string(),
                        commit: want.to_string(),
                    });
                }
                oid
            }
        };

        repo.set_head_detached(target).map_err(git_err)?;
        let mut checkout = git2::build::CheckoutBuilder::new();
        checkout.force();
        repo.checkout_head(Some(&mut checkout)).map_err(git_err)?;
        Ok(target.to_string())
    }

    fn fetch_url(&self, url: &str) -> Result<Vec<u8>, AcquisitionError> {
        self.http.get(url, MAX_URL_BYTES)
    }
}

// ---------------------------------------------------------------------------
// MockFetcher
// ---------------------------------------------------------------------------

/// A typed failure that [`MockFetcher`] can be scripted to return.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::ScriptedFailure;
///
/// let f = ScriptedFailure::NotFound(404);
/// assert_eq!(format!("{f:?}"), "NotFound(404)");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptedFailure {
    /// HTTP not-found with the given status.
    NotFound(u16),
    /// A redirect to the given location.
    Redirected(String),
    /// The host cannot be reached; carries the cause text.
    Unreachable(String),
    /// The remote has no such branch.
    BranchMissing,
}

/// A [`Fetcher`] decorator for tests: it counts calls, can be scripted to
/// fail for particular URLs with typed errors, and can serve canned URL
/// bodies. Anything not scripted is delegated to the wrapped fetcher.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::{
///     Fetcher, Git2Fetcher, MockFetcher, ScriptedFailure,
/// };
/// use xzardgz::clients::rulesets::error::AcquisitionError;
///
/// let mock = MockFetcher::new(Git2Fetcher::new())
///     .fail_url("https://example.com/rules.yaml", ScriptedFailure::NotFound(404));
/// let err = mock.fetch_url("https://example.com/rules.yaml").unwrap_err();
/// assert!(matches!(err, AcquisitionError::NotFound { status: 404, .. }));
/// assert_eq!(mock.fetch_url_count(), 1);
/// ```
pub struct MockFetcher<F: Fetcher> {
    inner: F,
    failures: Mutex<HashMap<String, ScriptedFailure>>,
    bodies: Mutex<HashMap<String, Vec<u8>>>,
    resolves: AtomicUsize,
    git_fetches: AtomicUsize,
    url_fetches: AtomicUsize,
}

impl<F: Fetcher> MockFetcher<F> {
    /// Wrap `inner` with no scripted behaviour.
    pub fn new(inner: F) -> Self {
        MockFetcher {
            inner,
            failures: Mutex::new(HashMap::new()),
            bodies: Mutex::new(HashMap::new()),
            resolves: AtomicUsize::new(0),
            git_fetches: AtomicUsize::new(0),
            url_fetches: AtomicUsize::new(0),
        }
    }

    /// Make every operation on `url` fail with `failure`.
    pub fn fail_url(self, url: &str, failure: ScriptedFailure) -> Self {
        self.lock_failures().insert(url.to_string(), failure);
        self
    }

    /// Serve `body` for `fetch_url(url)`.
    pub fn with_url_body(self, url: &str, body: Vec<u8>) -> Self {
        self.lock_bodies().insert(url.to_string(), body);
        self
    }

    /// Number of `resolve_git_ref` calls (ls-remote equivalents).
    pub fn resolve_count(&self) -> usize {
        self.resolves.load(Ordering::SeqCst)
    }

    /// Number of `fetch_git` calls (clones/fetches).
    pub fn fetch_git_count(&self) -> usize {
        self.git_fetches.load(Ordering::SeqCst)
    }

    /// Number of `fetch_url` calls.
    pub fn fetch_url_count(&self) -> usize {
        self.url_fetches.load(Ordering::SeqCst)
    }

    /// Total network-touching operations of every kind.
    pub fn total_operations(&self) -> usize {
        self.resolve_count() + self.fetch_git_count() + self.fetch_url_count()
    }

    fn lock_failures(&self) -> std::sync::MutexGuard<'_, HashMap<String, ScriptedFailure>> {
        // A poisoned lock only means another test thread panicked; the map is
        // still valid, so recover the guard.
        self.failures.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_bodies(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<u8>>> {
        self.bodies.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn scripted(&self, source_id: &str, url: &str, branch: &str) -> Option<AcquisitionError> {
        let failure = self.lock_failures().get(url).cloned()?;
        Some(match failure {
            ScriptedFailure::NotFound(status) => AcquisitionError::NotFound {
                url: url.to_string(),
                status,
            },
            ScriptedFailure::Redirected(location) => AcquisitionError::Redirected {
                url: url.to_string(),
                location,
            },
            ScriptedFailure::Unreachable(cause) => AcquisitionError::Unreachable {
                url: url.to_string(),
                cause,
            },
            ScriptedFailure::BranchMissing => AcquisitionError::BranchNotFound {
                source_id: source_id.to_string(),
                url: url.to_string(),
                branch: branch.to_string(),
            },
        })
    }
}

impl<F: Fetcher> Fetcher for MockFetcher<F> {
    fn resolve_git_ref(
        &self,
        source_id: &str,
        url: &str,
        branch: &str,
    ) -> Result<String, AcquisitionError> {
        self.resolves.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = self.scripted(source_id, url, branch) {
            return Err(e);
        }
        self.inner.resolve_git_ref(source_id, url, branch)
    }

    fn fetch_git(
        &self,
        req: &GitFetchRequest<'_>,
        dest: &Path,
    ) -> Result<String, AcquisitionError> {
        self.git_fetches.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = self.scripted(req.source_id, req.url, req.branch) {
            return Err(e);
        }
        self.inner.fetch_git(req, dest)
    }

    fn fetch_url(&self, url: &str) -> Result<Vec<u8>, AcquisitionError> {
        self.url_fetches.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = self.scripted("", url, "") {
            return Err(e);
        }
        if let Some(body) = self.lock_bodies().get(url).cloned() {
            return Ok(body);
        }
        self.inner.fetch_url(url)
    }
}

// ---------------------------------------------------------------------------
// fetch_path_source
// ---------------------------------------------------------------------------

/// Fetch rules from a local path source.
///
/// Simply validates that the path exists and is a directory, then returns a
/// [`FetchResult`] pointing at it. No files are copied.
///
/// # Arguments
///
/// * `source_id` - Used only in error messages for context.
/// * `path` - Local filesystem path to the directory containing YAML rule files.
///
/// # Returns
///
/// A [`FetchResult`] with `resolved_commit: None` and `fetched_from` set to
/// the display representation of `path`.
///
/// # Errors
///
/// Returns [`AcquisitionError::Io`] if `path` does not exist or is not a
/// directory.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::fetch_path_source;
///
/// // A non-existent path produces an error.
/// let result = fetch_path_source("my-rules", std::path::Path::new("/nonexistent/xzardgz-test"));
/// assert!(result.is_err());
/// ```
pub fn fetch_path_source(source_id: &str, path: &Path) -> Result<FetchResult, AcquisitionError> {
    if !path.exists() {
        return Err(AcquisitionError::Io {
            path: path.display().to_string(),
            cause: format!("path source '{}' does not exist", source_id),
        });
    }
    if !path.is_dir() {
        return Err(AcquisitionError::Io {
            path: path.display().to_string(),
            cause: format!("path source '{}' is not a directory", source_id),
        });
    }
    Ok(FetchResult {
        path: path.to_path_buf(),
        resolved_commit: None,
        fetched_from: path.display().to_string(),
    })
}

// ---------------------------------------------------------------------------
// count_yaml_files
// ---------------------------------------------------------------------------

/// Count `.yaml` and `.yml` files in a directory tree.
///
/// Walks `dir` recursively using [`walkdir`]. Files that do not have a
/// `.yaml` or `.yml` extension are ignored. Returns `0` when `dir` does not
/// exist or is not a directory.
///
/// Used to populate [`BundleManifest::rule_count`].
///
/// [`BundleManifest::rule_count`]: crate::clients::rulesets::manifest::BundleManifest::rule_count
///
/// # Arguments
///
/// * `dir` - Root directory to walk.
///
/// # Returns
///
/// The number of YAML files found under `dir`.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::count_yaml_files;
///
/// // A non-existent path returns zero without panicking.
/// let count = count_yaml_files(std::path::Path::new("/nonexistent/xzardgz-test"));
/// assert_eq!(count, 0);
/// ```
pub fn count_yaml_files(dir: &Path) -> usize {
    if !dir.is_dir() {
        return 0;
    }
    WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            matches!(
                e.path().extension().and_then(|s| s.to_str()),
                Some("yaml") | Some("yml")
            )
        })
        .count()
}

// ---------------------------------------------------------------------------
// read_license_file(s)
// ---------------------------------------------------------------------------

/// Returns `true` when a file name looks like a licence file.
///
/// Matching is case-insensitive: the name must be `license`, `licence`, or
/// `copying`, optionally followed by an extension (`.txt`, `.md`, `.rst`) or a
/// suffix introduced by `-`, `_`, or `.` (for example `LICENSE-MIT` or
/// `COPYING.LESSER`).
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::is_license_file_name;
///
/// assert!(is_license_file_name("LICENSE"));
/// assert!(is_license_file_name("Licence.md"));
/// assert!(is_license_file_name("copying.txt"));
/// assert!(is_license_file_name("LICENSE-MIT"));
/// assert!(!is_license_file_name("licensed_rules.yaml"));
/// assert!(!is_license_file_name("README.md"));
/// ```
pub fn is_license_file_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    for stem in ["license", "licence", "copying"] {
        if let Some(rest) = lower.strip_prefix(stem) {
            return rest.is_empty() || rest.starts_with(['.', '-', '_']);
        }
    }
    false
}

/// Read every licence file directly inside `dir`.
///
/// Candidates are matched by [`is_license_file_name`]. Symlinks are never
/// followed, only regular files up to [`MAX_LICENSE_BYTES`] are read, and the
/// result is sorted by file name for determinism. Non-UTF-8 bytes are
/// replaced.
///
/// # Arguments
///
/// * `dir` - Directory to search (not recursive).
///
/// # Returns
///
/// `(file_name, text)` pairs; empty when none exist.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::read_license_files;
///
/// assert!(read_license_files(std::path::Path::new("/nonexistent/xzardgz-test")).is_empty());
/// ```
pub fn read_license_files(dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_license_file_name(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_LICENSE_BYTES {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            out.push((name, String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Read the first licence file in `dir`, if any.
///
/// Case-insensitive; accepts `LICENSE`, `LICENCE`, `COPYING` and their
/// extension or suffix variants (see [`is_license_file_name`]). Returns the
/// text of the first match in file-name order. Use [`read_license_files`] to
/// see all of them.
///
/// # Arguments
///
/// * `dir` - Directory to search.
///
/// # Returns
///
/// `Some(contents)` if a licence file is found and readable; `None` otherwise.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::fetch::read_license_file;
///
/// // No licence file in a non-existent directory.
/// let result = read_license_file(std::path::Path::new("/nonexistent/xzardgz-test"));
/// assert!(result.is_none());
/// ```
pub fn read_license_file(dir: &Path) -> Option<String> {
    read_license_files(dir).into_iter().next().map(|(_, t)| t)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::TempDir;

    use super::*;

    fn make_tempdir() -> TempDir {
        // SAFETY: tempdir creation in tests; failure is unrecoverable test setup.
        tempfile::tempdir().expect("tempdir creation must succeed in tests")
    }

    // -----------------------------------------------------------------------
    // fetch_path_source
    // -----------------------------------------------------------------------

    #[test]
    fn test_fetch_path_source_with_existing_directory_returns_ok() {
        let dir = make_tempdir();
        let result = fetch_path_source("test-source", dir.path());
        assert!(
            result.is_ok(),
            "fetch_path_source must return Ok for an existing directory"
        );
        let fr = result.unwrap();
        assert_eq!(fr.path, dir.path(), "returned path must match the input");
        assert!(
            fr.resolved_commit.is_none(),
            "path source must have no resolved commit"
        );
    }

    #[test]
    fn test_fetch_path_source_with_missing_directory_returns_io_error() {
        let result = fetch_path_source(
            "test-source",
            Path::new("/nonexistent/xzardgz-fetch-path-test-99999"),
        );
        assert!(
            result.is_err(),
            "fetch_path_source must return Err for a missing directory"
        );
        assert!(
            matches!(result.unwrap_err(), AcquisitionError::Io { .. }),
            "error variant must be AcquisitionError::Io"
        );
    }

    // -----------------------------------------------------------------------
    // count_yaml_files
    // -----------------------------------------------------------------------

    #[test]
    fn test_count_yaml_files_with_yaml_files_returns_correct_count() {
        let dir = make_tempdir();
        for name in &["a.yaml", "b.yaml", "c.yaml"] {
            std::fs::write(dir.path().join(name), b"rules: []")
                .expect("test: failed to write yaml file");
        }
        // Also write a non-yaml file to confirm it is not counted.
        std::fs::write(dir.path().join("readme.txt"), b"ignore me")
            .expect("test: failed to write txt file");

        let count = count_yaml_files(dir.path());
        assert_eq!(count, 3, "expected exactly 3 yaml files, got {count}");
    }

    #[test]
    fn test_count_yaml_files_with_empty_directory_returns_zero() {
        let dir = make_tempdir();
        let count = count_yaml_files(dir.path());
        assert_eq!(
            count, 0,
            "expected 0 yaml files in an empty directory, got {count}"
        );
    }

    // -----------------------------------------------------------------------
    // read_license_file
    // -----------------------------------------------------------------------

    #[test]
    fn test_read_license_file_with_license_file_returns_some() {
        let dir = make_tempdir();
        let license_text = "MIT License\nPermission is hereby granted";
        let mut f = std::fs::File::create(dir.path().join("LICENSE"))
            .expect("test: failed to create LICENSE file");
        f.write_all(license_text.as_bytes())
            .expect("test: failed to write LICENSE file");

        let result = read_license_file(dir.path());
        assert!(
            result.is_some(),
            "read_license_file must return Some when a LICENSE file exists"
        );
        assert!(
            result.unwrap().contains("MIT License"),
            "returned content must contain the licence text"
        );
    }

    #[test]
    fn test_read_license_file_with_no_license_file_returns_none() {
        let dir = make_tempdir();
        let result = read_license_file(dir.path());
        assert!(
            result.is_none(),
            "read_license_file must return None when no licence file is present"
        );
    }
}
