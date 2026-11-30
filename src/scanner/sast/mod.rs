//! Static Application Security Testing (SAST) pipeline.
//!
//! This module provides a multi-language SAST engine for xzardgz.
//! Rules are expressed in a Semgrep-compatible YAML format and evaluated
//! against source files using a formula-based matching engine.
//!
//! # Module layout
//!
//! | Submodule  | Purpose                                                       |
//! |------------|---------------------------------------------------------------|
//! | [`engine`] | Formula evaluation and scanning engines                      |
//! | [`error`]  | [`SastError`] and supporting error types                     |
//! | [`rule`]   | Rule model: IR, metadata, and schema types                   |
//! | [`target`] | File discovery and content pre-filtering                     |
//!
//! [`SastError`]: error::SastError

pub mod ast;
pub mod config;
pub mod conformance;
pub mod embedded;
pub mod engine;
pub mod error;
pub mod fingerprint;
pub mod match_model;
pub mod output;
pub mod rule;
pub mod target;

// ---------------------------------------------------------------------------
// Imports for SastEngine facade
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use rayon::prelude::*;

use crate::scanner::sast::ast::diagnostics::ErrorNodeDensity;
use crate::scanner::sast::ast::lang::Language;
use crate::scanner::sast::ast::parse::CachedRoot;
use crate::scanner::sast::config::SastEngineConfig;
use crate::scanner::sast::engine::formula::scan_rule;
use crate::scanner::sast::engine::pattern::PatternCompiler;
use crate::scanner::sast::engine::regex_mode::RegexModeScanner;
use crate::scanner::sast::error::SastError;
use crate::scanner::sast::fingerprint::compute_fingerprint;
use crate::scanner::sast::match_model::{MatchSnippet, MetavarBinding, Position};
use crate::scanner::sast::rule::ir::RuleIr;
use crate::scanner::sast::rule::metadata::Confidence;
use crate::scanner::sast::target::discover::{DiscoveryConfig, discover_files_detailed};
use crate::scanner::sast::target::prefilter::Prefilter;

// ---------------------------------------------------------------------------
// Public output types
// ---------------------------------------------------------------------------

/// A rule that could not be evaluated during the scan.
#[derive(Debug, Clone)]
pub struct SkippedRule {
    /// Rule identifier.
    pub rule_id: String,
    /// Human-readable reason the rule was skipped.
    pub reason: String,
}

/// Summary report returned by [`SastEngine::scan`].
#[derive(Debug)]
pub struct SastScanReport {
    /// All matches found across all scanned files, sorted by (path, start, end, rule_id).
    pub matches: Vec<match_model::SastMatch>,
    /// Rules that failed to initialise (e.g. regex compile error at scan time).
    pub skipped_rules: Vec<SkippedRule>,
    /// Number of files that passed the prefilter and were fully scanned.
    pub scanned_file_count: usize,
    /// Number of files skipped (prefiltered, too large, binary, or unreadable).
    ///
    /// Includes binary and oversized files rejected during discovery. Files
    /// whose evaluation panicked are counted separately and are not included
    /// here (see [`SastScanDetail::panic_count`]).
    pub skipped_file_count: usize,
    /// Number of files where AST parsing produced errors (still scanned, but results may be incomplete).
    pub parse_error_count: usize,
    /// Number of (rule, file) pairs where the per-file match cap was hit.
    pub truncated_rule_file_pairs: usize,
    /// Total wall-clock time for the scan in milliseconds.
    pub duration_ms: u64,
}

/// Category of a per-target scan error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanErrorKind {
    /// Rule evaluation panicked for the target; the panic was contained.
    Panic,
    /// The target could not be read or validated.
    Read,
    /// The directory walk reported an error for an entry.
    Walk,
}

/// A per-target error record.
///
/// One bad target never aborts a scan; it is recorded here and the remaining
/// targets are still scanned.
#[derive(Debug, Clone)]
pub struct ScanError {
    /// The target the error relates to, when known.
    pub path: Option<PathBuf>,
    /// Error category.
    pub kind: ScanErrorKind,
    /// Human-readable description (for panics, the panic message).
    pub message: String,
}

/// A [`SastScanReport`] together with scan diagnostics.
///
/// Returned by [`SastEngine::scan_detailed`] and
/// [`SastEngine::scan_files_detailed`]. The plain `scan` and `scan_files`
/// methods return only the `report`.
#[derive(Debug)]
pub struct SastScanDetail {
    /// The standard scan report.
    pub report: SastScanReport,
    /// Per-target error records (panics, unreadable files, walk errors),
    /// ordered deterministically.
    pub errors: Vec<ScanError>,
    /// Number of files whose rule evaluation panicked. These files are
    /// counted neither as scanned nor as skipped.
    pub panic_count: usize,
    /// Number of files rejected by the prefilter (a subset of
    /// `report.skipped_file_count`). Prefiltered files are never parsed.
    pub prefiltered_file_count: usize,
    /// Number of AST parses performed by the scan.
    pub parse_count: usize,
}

// ---------------------------------------------------------------------------
// SastEngine
// ---------------------------------------------------------------------------

/// SAST scanning engine.
///
/// `SastEngine` ties together file discovery ([`target::discover`]),
/// content pre-filtering ([`target::prefilter`]), AST-based formula
/// evaluation ([`engine::formula`]), and regex scanning
/// ([`engine::regex_mode`]) into a single parallelised scan operation.
///
/// # Usage
///
/// ```no_run
/// use std::path::Path;
/// use xzardgz::scanner::sast::{SastEngine, SastScanReport};
/// use xzardgz::scanner::sast::config::SastEngineConfig;
///
/// let mut engine = SastEngine::new(SastEngineConfig::new()).unwrap();
/// // load rules via engine.with_rules(...)
/// let report = engine.scan(Path::new(".")).unwrap();
/// println!("found {} matches", report.matches.len());
/// ```
pub struct SastEngine {
    config: SastEngineConfig,
    rules: Vec<RuleIr>,
    discovery: DiscoveryConfig,
    prefilter_enabled: bool,
    /// Test hook: a file name whose rule evaluation panics on purpose.
    #[cfg(test)]
    fault_file: Option<String>,
}

/// Resolve the effective worker thread count.
///
/// `0` means "use [`std::thread::available_parallelism`]", falling back to a
/// single thread when the parallelism cannot be determined. Any other value
/// is returned unchanged.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::resolve_jobs;
///
/// assert_eq!(resolve_jobs(3), 3);
/// assert!(resolve_jobs(0) >= 1);
/// ```
pub fn resolve_jobs(jobs: usize) -> usize {
    if jobs == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        jobs
    }
}

impl SastEngine {
    /// Create a new engine with the given configuration and no rules loaded.
    ///
    /// # Arguments
    ///
    /// * `config` - Engine configuration controlling file size limits, timeouts,
    ///   match caps, and thread count.
    ///
    /// # Returns
    ///
    /// A freshly initialised `SastEngine` with an empty rule set.
    ///
    /// # Errors
    ///
    /// Currently infallible; the `Result` return type is reserved for future
    /// validation that may be added without a breaking API change.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// ```
    pub fn new(config: SastEngineConfig) -> Result<Self, SastError> {
        Ok(Self {
            config,
            rules: Vec::new(),
            discovery: DiscoveryConfig::default(),
            prefilter_enabled: true,
            #[cfg(test)]
            fault_file: None,
        })
    }

    /// Replace the engine's rule set with `rules`.
    ///
    /// This may be called multiple times; each call replaces the previous set.
    ///
    /// # Arguments
    ///
    /// * `rules` - Compiled rule IR nodes to use for the next scan.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success. Reserved for future per-rule validation.
    ///
    /// # Errors
    ///
    /// Currently infallible; returns `Ok(())` unconditionally.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let mut engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// engine.with_rules(vec![]).unwrap();
    /// ```
    pub fn with_rules(&mut self, rules: Vec<RuleIr>) -> Result<(), SastError> {
        self.rules = rules;
        Ok(())
    }

    /// Set include/exclude glob patterns for file discovery.
    ///
    /// These replace any previously configured patterns.
    ///
    /// # Arguments
    ///
    /// * `discovery` - New discovery configuration with include/exclude globs.
    ///
    /// # Returns
    ///
    /// `&mut Self` for method chaining.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    /// use xzardgz::scanner::sast::target::discover::DiscoveryConfig;
    ///
    /// let mut engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// engine.with_discovery(DiscoveryConfig {
    ///     include: vec!["**/*.rs".to_string()],
    ///     exclude: vec!["target/**".to_string()],
    /// });
    /// ```
    pub fn with_discovery(&mut self, discovery: DiscoveryConfig) -> &mut Self {
        self.discovery = discovery;
        self
    }

    /// Enable or disable the content prefilter (enabled by default).
    ///
    /// With the prefilter disabled every discovered text file is passed to
    /// the rule engine. Results must be identical either way; the toggle
    /// exists so the prefilter's soundness can be verified differentially.
    ///
    /// # Arguments
    ///
    /// * `enabled` - `false` to analyse every file.
    ///
    /// # Returns
    ///
    /// `&mut Self` for method chaining.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let mut engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// engine.with_prefilter(false);
    /// ```
    pub fn with_prefilter(&mut self, enabled: bool) -> &mut Self {
        self.prefilter_enabled = enabled;
        self
    }

    /// Scan the directory tree at `root` and return a report.
    ///
    /// This method drives its own file walk (via
    /// [`discover_files_detailed`]), applies the prefilter, then evaluates
    /// all loaded rules in parallel using Rayon. Use
    /// [`SastEngine::scan_detailed`] to also obtain per-target error records.
    ///
    /// # Arguments
    ///
    /// * `root` - Root directory to walk recursively.
    ///
    /// # Returns
    ///
    /// A [`SastScanReport`] summarising matches, skipped rules, and file counts.
    ///
    /// # Errors
    ///
    /// Returns [`SastError`] if `root` does not exist, a discovery glob is
    /// invalid, or the Rayon thread pool cannot be created.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let tmp = tempfile::TempDir::new().unwrap();
    /// std::fs::write(tmp.path().join("a.rs"), "fn main() {}").unwrap();
    /// let engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// let report = engine.scan(tmp.path()).unwrap();
    /// assert!(report.matches.is_empty());
    /// ```
    pub fn scan(&self, root: &Path) -> Result<SastScanReport, SastError> {
        self.scan_detailed(root).map(|d| d.report)
    }

    /// Scan `root` like [`SastEngine::scan`] and return diagnostics as well.
    ///
    /// # Arguments
    ///
    /// * `root` - Root directory to walk recursively.
    ///
    /// # Returns
    ///
    /// A [`SastScanDetail`] with the report, per-target error records, panic
    /// count, prefiltered-file count and AST parse count.
    ///
    /// # Errors
    ///
    /// Same as [`SastEngine::scan`].
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let tmp = tempfile::TempDir::new().unwrap();
    /// let engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// let detail = engine.scan_detailed(tmp.path()).unwrap();
    /// assert!(detail.errors.is_empty());
    /// assert_eq!(detail.parse_count, 0);
    /// ```
    pub fn scan_detailed(&self, root: &Path) -> Result<SastScanDetail, SastError> {
        let scan_start = Instant::now();
        let discovered =
            discover_files_detailed(root, &self.discovery, self.config.max_file_bytes)?;
        let pre_errors: Vec<ScanError> = discovered
            .walk_errors
            .iter()
            .map(|msg| ScanError {
                path: None,
                kind: ScanErrorKind::Walk,
                message: msg.clone(),
            })
            .collect();
        let discovery_skips = discovered.skipped_binary + discovered.skipped_too_large;
        self.run_scan(
            root,
            discovered.paths,
            discovery_skips,
            pre_errors,
            scan_start,
        )
    }

    /// Scan an explicit list of files instead of walking a directory.
    ///
    /// Intended for callers (such as plugins) that already hold a filtered
    /// file list and want to skip the walk. No glob or gitignore filtering is
    /// applied; the engine's own binary/size checks and prefilter still run.
    ///
    /// Relative entries are resolved against `root`. Every entry must lie
    /// inside `root`: entries containing `..` components, absolute entries
    /// outside `root`, and entries that resolve outside `root` through
    /// symlinks are rejected. Duplicates are removed and the list is sorted,
    /// so the result is independent of input order.
    ///
    /// # Arguments
    ///
    /// * `root` - Scan root; match paths are reported relative to it.
    /// * `files` - Files to scan.
    ///
    /// # Returns
    ///
    /// A [`SastScanReport`] for the listed files.
    ///
    /// # Errors
    ///
    /// Returns [`SastError::FileRead`] if `root` cannot be resolved or any
    /// entry lies outside `root`. A listed file that does not exist or is not
    /// a regular file does not fail the scan; it is skipped and recorded (see
    /// [`SastEngine::scan_files_detailed`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let tmp = tempfile::TempDir::new().unwrap();
    /// std::fs::write(tmp.path().join("a.rs"), "fn main() {}").unwrap();
    /// let engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    ///
    /// let ok = engine.scan_files(tmp.path(), &[PathBuf::from("a.rs")]);
    /// assert!(ok.is_ok());
    ///
    /// let outside = engine.scan_files(tmp.path(), &[PathBuf::from("../escape.rs")]);
    /// assert!(outside.is_err());
    /// ```
    pub fn scan_files(&self, root: &Path, files: &[PathBuf]) -> Result<SastScanReport, SastError> {
        self.scan_files_detailed(root, files).map(|d| d.report)
    }

    /// Scan an explicit file list like [`SastEngine::scan_files`] and return
    /// diagnostics as well.
    ///
    /// # Arguments
    ///
    /// * `root` - Scan root; match paths are reported relative to it.
    /// * `files` - Files to scan.
    ///
    /// # Returns
    ///
    /// A [`SastScanDetail`].
    ///
    /// # Errors
    ///
    /// Same as [`SastEngine::scan_files`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use xzardgz::scanner::sast::SastEngine;
    /// use xzardgz::scanner::sast::config::SastEngineConfig;
    ///
    /// let tmp = tempfile::TempDir::new().unwrap();
    /// let engine = SastEngine::new(SastEngineConfig::new()).unwrap();
    /// let detail = engine
    ///     .scan_files_detailed(tmp.path(), &[PathBuf::from("missing.rs")])
    ///     .unwrap();
    /// assert_eq!(detail.errors.len(), 1);
    /// ```
    pub fn scan_files_detailed(
        &self,
        root: &Path,
        files: &[PathBuf],
    ) -> Result<SastScanDetail, SastError> {
        let scan_start = Instant::now();
        let (paths, pre_errors) = validate_scan_files(root, files)?;
        self.run_scan(root, paths, 0, pre_errors, scan_start)
    }

    /// Test hook: make rule evaluation panic for files with this name.
    #[cfg(test)]
    pub(crate) fn inject_fault_on_file(&mut self, file_name: &str) {
        self.fault_file = Some(file_name.to_string());
    }

    /// Shared scan pipeline over an already-selected list of paths.
    ///
    /// `discovery_skips` is the number of files rejected during discovery
    /// (binary or too large) and `pre_errors` are errors recorded before the
    /// parallel phase (walk errors, invalid listed files).
    fn run_scan(
        &self,
        root: &Path,
        paths: Vec<PathBuf>,
        discovery_skips: usize,
        pre_errors: Vec<ScanError>,
        scan_start: Instant,
    ) -> Result<SastScanDetail, SastError> {
        // --- Step 1: pre-process rules ---
        // Regex rules are pre-compiled into RegexModeScanner instances; any that
        // fail to compile are recorded as skipped and excluded from the scan.
        let mut skipped_rules: Vec<SkippedRule> = Vec::new();
        let mut regex_scanners: Vec<(RuleIr, RegexModeScanner)> = Vec::new();
        let mut ast_rules: Vec<RuleIr> = Vec::new();

        for rule in &self.rules {
            if rule.applies_to_regex_mode() {
                match RegexModeScanner::new(rule) {
                    Ok(scanner) => regex_scanners.push((rule.clone(), scanner)),
                    Err(e) => skipped_rules.push(SkippedRule {
                        rule_id: rule.id.clone(),
                        reason: e.to_string(),
                    }),
                }
            } else if rule.applies_to_rust() {
                ast_rules.push(rule.clone());
            }
        }

        // --- Step 2: build the prefilter over the rules that will really run,
        // so skipped rules cannot influence which files are analysed.
        let prefilter = if self.prefilter_enabled {
            let effective: Vec<RuleIr> = ast_rules
                .iter()
                .cloned()
                .chain(regex_scanners.iter().map(|(r, _)| r.clone()))
                .collect();
            Prefilter::from_rules(&effective)
        } else {
            Prefilter::pass_all()
        };

        let ctx = ScanContext {
            root,
            ast_rules: &ast_rules,
            regex_scanners: &regex_scanners,
            prefilter: &prefilter,
            config: &self.config,
            compiler: PatternCompiler::new(),
            parse_counter: AtomicUsize::new(0),
            #[cfg(test)]
            fault_file: self.fault_file.clone(),
        };

        // --- Step 3: parallel scan ---
        let thread_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(resolve_jobs(self.config.jobs))
            .build()
            .map_err(|e| SastError::Internal(format!("failed to build thread pool: {e}")))?;

        let raw_results: Vec<(PathBuf, FileOutcome)> = thread_pool.install(|| {
            paths
                .par_iter()
                .map(|path| {
                    // Panic isolation: one bad file cannot lose results from others.
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        process_file(path, &ctx)
                    }))
                    .unwrap_or_else(|payload| FileOutcome::Panicked(panic_message(&*payload)));
                    (path.clone(), outcome)
                })
                .collect()
        });

        // --- Step 4: aggregate (results are in path order, so deterministic) ---
        let mut all_matches: Vec<match_model::SastMatch> = Vec::new();
        let mut errors = pre_errors;
        let mut scanned_file_count = 0usize;
        let mut skipped_file_count = discovery_skips;
        let mut parse_error_count = 0usize;
        let mut truncated_rule_file_pairs = 0usize;
        let mut panic_count = 0usize;
        let mut prefiltered_file_count = 0usize;

        // Listed files that failed validation were already recorded as errors
        // and count as skipped.
        skipped_file_count += errors
            .iter()
            .filter(|e| e.kind == ScanErrorKind::Read)
            .count();

        for (path, outcome) in raw_results {
            match outcome {
                FileOutcome::Scanned {
                    matches,
                    parse_error,
                    truncated_count,
                } => {
                    scanned_file_count += 1;
                    if parse_error {
                        parse_error_count += 1;
                    }
                    truncated_rule_file_pairs += truncated_count;
                    all_matches.extend(matches);
                }
                FileOutcome::Prefiltered => {
                    skipped_file_count += 1;
                    prefiltered_file_count += 1;
                }
                FileOutcome::Skipped => skipped_file_count += 1,
                FileOutcome::Unreadable(message) => {
                    skipped_file_count += 1;
                    errors.push(ScanError {
                        path: Some(path),
                        kind: ScanErrorKind::Read,
                        message,
                    });
                }
                FileOutcome::Panicked(message) => {
                    panic_count += 1;
                    errors.push(ScanError {
                        path: Some(path),
                        kind: ScanErrorKind::Panic,
                        message,
                    });
                }
            }
        }

        // Sort for determinism: (path, start, end, rule_id). The sort is
        // stable, so equal keys keep their per-file evaluation order.
        all_matches.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then(a.start.byte.cmp(&b.start.byte))
                .then(a.end.byte.cmp(&b.end.byte))
                .then(a.rule_id.cmp(&b.rule_id))
        });

        let duration_ms = scan_start.elapsed().as_millis() as u64;

        Ok(SastScanDetail {
            report: SastScanReport {
                matches: all_matches,
                skipped_rules,
                scanned_file_count,
                skipped_file_count,
                parse_error_count,
                truncated_rule_file_pairs,
                duration_ms,
            },
            errors,
            panic_count,
            prefiltered_file_count,
            parse_count: ctx.parse_counter.load(Ordering::Relaxed),
        })
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Validate and normalise an explicit file list for [`SastEngine::scan_files`].
///
/// Returns the sorted, de-duplicated paths (under `root`) to scan and the
/// per-file error records for entries that do not exist or are not regular
/// files. Entries outside `root` fail the whole call.
fn validate_scan_files(
    root: &Path,
    files: &[PathBuf],
) -> Result<(Vec<PathBuf>, Vec<ScanError>), SastError> {
    let canonical_root = root.canonicalize().map_err(|e| SastError::FileRead {
        path: root.to_string_lossy().into_owned(),
        cause: format!("cannot resolve scan root: {e}"),
    })?;

    let outside = |file: &Path| SastError::FileRead {
        path: file.to_string_lossy().into_owned(),
        cause: format!("path is outside scan root '{}'", root.display()),
    };

    let mut paths: Vec<PathBuf> = Vec::with_capacity(files.len());
    let mut errors: Vec<ScanError> = Vec::new();

    for file in files {
        if file.components().any(|c| c == Component::ParentDir) {
            return Err(outside(file));
        }
        let candidate = if file.is_absolute() {
            file.clone()
        } else {
            root.join(file)
        };
        if !candidate.starts_with(root) {
            return Err(outside(file));
        }
        match candidate.canonicalize() {
            Ok(real) => {
                if !real.starts_with(&canonical_root) {
                    return Err(outside(file));
                }
                if !real.is_file() {
                    errors.push(ScanError {
                        path: Some(candidate),
                        kind: ScanErrorKind::Read,
                        message: "not a regular file".to_string(),
                    });
                    continue;
                }
                paths.push(candidate);
            }
            Err(e) => errors.push(ScanError {
                path: Some(candidate),
                kind: ScanErrorKind::Read,
                message: format!("cannot resolve file: {e}"),
            }),
        }
    }

    paths.sort();
    paths.dedup();
    Ok((paths, errors))
}

/// Extract a readable message from a panic payload.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic with non-string payload".to_string()
    }
}

/// Immutable state shared by every per-file worker.
struct ScanContext<'a> {
    root: &'a Path,
    ast_rules: &'a [RuleIr],
    regex_scanners: &'a [(RuleIr, RegexModeScanner)],
    prefilter: &'a Prefilter,
    config: &'a SastEngineConfig,
    compiler: PatternCompiler,
    /// Number of AST parses performed (exposed for prefilter assertions).
    parse_counter: AtomicUsize,
    #[cfg(test)]
    fault_file: Option<String>,
}

/// Outcome of processing one file (private).
enum FileOutcome {
    /// The file passed all filters and was evaluated.
    Scanned {
        matches: Vec<match_model::SastMatch>,
        /// True if rule evaluation reported an error for this file.
        parse_error: bool,
        /// Number of rules whose match output was truncated.
        truncated_count: usize,
    },
    /// Rejected by the prefilter; never parsed.
    Prefiltered,
    /// Skipped because the file is binary or too large.
    Skipped,
    /// The file could not be read.
    Unreadable(String),
    /// Rule evaluation panicked (constructed by the caller on unwind).
    Panicked(String),
}

/// Process a single file against all loaded rules.
///
/// The file size is checked from metadata before any content is read, and the
/// read itself is bounded so a file that grows after the check cannot exhaust
/// memory. `ctx.root` is used to compute a repo-relative path for each match;
/// no absolute path appears in the returned matches or their fingerprints.
fn process_file(path: &Path, ctx: &ScanContext<'_>) -> FileOutcome {
    let config = ctx.config;
    let root = ctx.root;
    let compiler = &ctx.compiler;

    // Compute the repo-relative path once; used for both SastMatch.path and fingerprints.
    let rel_path: PathBuf = path
        .strip_prefix(root)
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|_| path.to_path_buf());

    // 1. Check the size via metadata BEFORE reading.
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return FileOutcome::Unreadable(format!("failed to open: {e}")),
    };
    match file.metadata() {
        Ok(meta) if meta.len() > config.max_file_bytes => return FileOutcome::Skipped,
        Ok(_) => {}
        Err(e) => return FileOutcome::Unreadable(format!("failed to stat: {e}")),
    }

    // 2. Bounded read (defends against growth after the metadata check).
    let mut content: Vec<u8> = Vec::new();
    if let Err(e) = file
        .take(config.max_file_bytes.saturating_add(1))
        .read_to_end(&mut content)
    {
        return FileOutcome::Unreadable(format!("failed to read: {e}"));
    }
    if content.len() as u64 > config.max_file_bytes {
        return FileOutcome::Skipped;
    }

    // 3. Check binary (null bytes in first 8 KiB).
    if content[..8192.min(content.len())].contains(&0u8) {
        return FileOutcome::Skipped;
    }

    // 4. Prefilter: skip files with no chance of matching any rule.
    if !ctx.prefilter.file_may_match(&content) {
        return FileOutcome::Prefiltered;
    }

    // Test hook: simulate a rule-evaluation panic for one file.
    #[cfg(test)]
    if let Some(name) = &ctx.fault_file
        && path.file_name().is_some_and(|n| n == name.as_str())
    {
        panic!("injected rule evaluation fault for {name}");
    }

    // Decode content once; shared by AST and regex paths.
    let src_cow = String::from_utf8_lossy(&content);
    let src: &str = src_cow.as_ref();

    let mut matches: Vec<match_model::SastMatch> = Vec::new();
    let mut parse_error = false;
    let mut truncated_count = 0usize;
    let lang = Language::from_path(path);
    // Per-(rule_id, path) match counter for stable fingerprints.
    let mut fp_counters: BTreeMap<String, usize> = BTreeMap::new();

    // 5. AST rules (Rust files only).
    if lang == Language::Rust && !ctx.ast_rules.is_empty() {
        use ast_grep_core::tree_sitter::LanguageExt;
        use ast_grep_language::SupportLang;
        ctx.parse_counter.fetch_add(1, Ordering::Relaxed);
        let ast_root = SupportLang::Rust.ast_grep(src);
        let density = ErrorNodeDensity::from_root(&ast_root);
        let cached = CachedRoot {
            root: ast_root,
            density,
        };

        for rule in ctx.ast_rules {
            match scan_rule(rule, &cached, compiler, config) {
                Ok((ranges, trunc)) => {
                    if trunc.is_some() {
                        truncated_count += 1;
                    }
                    for range in ranges {
                        let start_pos = Position::from_offset(src, range.start);
                        let end_pos = Position::from_offset(src, range.end);
                        let snippet = MatchSnippet::from_source(src, range.start, range.end);
                        let metavariables: BTreeMap<String, MetavarBinding> = range
                            .bindings
                            .into_iter()
                            .map(|(k, v)| {
                                let mv = MetavarBinding {
                                    text: v.text,
                                    start: Position::from_offset(src, v.start),
                                    end: Position::from_offset(src, v.end),
                                };
                                (k, mv)
                            })
                            .collect();
                        let idx = fp_counters.entry(rule.id.clone()).or_insert(0);
                        let fingerprint =
                            compute_fingerprint(&rule.id, &rel_path, &snippet.text, *idx);
                        *idx += 1;
                        let confidence = rule
                            .metadata
                            .as_ref()
                            .and_then(|m| m.confidence.clone())
                            .unwrap_or(Confidence::Unknown);
                        let metadata = rule.metadata.clone().unwrap_or_default();
                        matches.push(match_model::SastMatch {
                            rule_id: rule.id.clone(),
                            ruleset_id: String::new(),
                            message: rule.message.clone(),
                            severity: rule.severity.clone(),
                            confidence,
                            path: rel_path.clone(),
                            start: start_pos,
                            end: end_pos,
                            snippet,
                            metavariables,
                            metadata,
                            fingerprint,
                            fix: rule.fix.clone(),
                        });
                    }
                }
                Err(_) => {
                    parse_error = true;
                }
            }
        }
    }

    // 6. Regex/generic rules (all files).
    for (rule, scanner) in ctx.regex_scanners {
        match scanner.scan_bytes(&content, config.max_matches_per_file) {
            Ok(regex_matches) => {
                for m in regex_matches {
                    let start_pos = Position::from_offset(src, m.byte_start);
                    let end_pos = Position::from_offset(src, m.byte_end);
                    let snippet = MatchSnippet::from_source(src, m.byte_start, m.byte_end);
                    // Regex mode captures only text; use match start as placeholder position.
                    let metavariables: BTreeMap<String, MetavarBinding> = m
                        .metavariables
                        .into_iter()
                        .map(|(k, v)| {
                            let mv = MetavarBinding {
                                text: v,
                                start: start_pos.clone(),
                                end: start_pos.clone(),
                            };
                            (k, mv)
                        })
                        .collect();
                    let idx = fp_counters.entry(rule.id.clone()).or_insert(0);
                    let fingerprint = compute_fingerprint(&rule.id, &rel_path, &snippet.text, *idx);
                    *idx += 1;
                    let confidence = rule
                        .metadata
                        .as_ref()
                        .and_then(|meta| meta.confidence.clone())
                        .unwrap_or(Confidence::Unknown);
                    let metadata = rule.metadata.clone().unwrap_or_default();
                    matches.push(match_model::SastMatch {
                        rule_id: rule.id.clone(),
                        ruleset_id: String::new(),
                        message: rule.message.clone(),
                        severity: rule.severity.clone(),
                        confidence,
                        path: rel_path.clone(),
                        start: start_pos,
                        end: end_pos,
                        snippet,
                        metavariables,
                        metadata,
                        fingerprint,
                        fix: rule.fix.clone(),
                    });
                }
            }
            Err(_) => {
                parse_error = true;
            }
        }
    }

    FileOutcome::Scanned {
        matches,
        parse_error,
        truncated_count,
    }
}

/// Fixture source files embedded at compile time for engine integration tests.
#[cfg(test)]
mod fixtures {
    pub const MD5_POSITIVE: &str = include_str!("../../../testdata/sast/fixtures/md5_positive.rs");
    pub const MD5_NEGATIVE: &str = include_str!("../../../testdata/sast/fixtures/md5_negative.rs");
    pub const SHA1_POSITIVE: &str =
        include_str!("../../../testdata/sast/fixtures/sha1_positive.rs");
    pub const SHA1_NEGATIVE: &str =
        include_str!("../../../testdata/sast/fixtures/sha1_negative.rs");
    pub const DES_POSITIVE: &str = include_str!("../../../testdata/sast/fixtures/des_positive.rs");
    pub const DES_NEGATIVE: &str = include_str!("../../../testdata/sast/fixtures/des_negative.rs");
    pub const ELLIPSIS_ARG_POSITIVE: &str =
        include_str!("../../../testdata/sast/fixtures/ellipsis_arg_positive.rs");
    pub const ELLIPSIS_ARG_NEGATIVE: &str =
        include_str!("../../../testdata/sast/fixtures/ellipsis_arg_negative.rs");
    pub const ELLIPSIS_STMT_POSITIVE: &str =
        include_str!("../../../testdata/sast/fixtures/ellipsis_stmt_positive.rs");
}

#[cfg(test)]
mod tests {
    use crate::scanner::sast::rule::ir::CompileOutcome;
    use crate::scanner::sast::rule::parse::parse_and_compile;

    // Each entry is (rule_file_name, yaml_content).
    // The rules are loaded at compile time so the test is fully offline.
    const BUNDLED_RULES: &[(&str, &str)] = &[
        (
            "crypto/rust_weak_rsa_key.yaml",
            include_str!("rules/crypto/rust_weak_rsa_key.yaml"),
        ),
        (
            "crypto/rust_md5_usage.yaml",
            include_str!("rules/crypto/rust_md5_usage.yaml"),
        ),
        (
            "crypto/rust_sha1_usage.yaml",
            include_str!("rules/crypto/rust_sha1_usage.yaml"),
        ),
        (
            "crypto/rust_des_cipher.yaml",
            include_str!("rules/crypto/rust_des_cipher.yaml"),
        ),
        (
            "crypto/rust_rc4_cipher.yaml",
            include_str!("rules/crypto/rust_rc4_cipher.yaml"),
        ),
        (
            "security/rust_hardcoded_password.yaml",
            include_str!("rules/security/rust_hardcoded_password.yaml"),
        ),
        (
            "security/rust_unsafe_ffi.yaml",
            include_str!("rules/security/rust_unsafe_ffi.yaml"),
        ),
        (
            "security/regex_hardcoded_secret.yaml",
            include_str!("rules/security/regex_hardcoded_secret.yaml"),
        ),
    ];

    /// Every bundled first-party rule must parse as valid YAML and compile
    /// to either a Compiled or Skipped outcome without a hard parse error.
    #[test]
    fn test_bundled_rules_parse_without_hard_errors() {
        for (name, yaml) in BUNDLED_RULES {
            let outcomes = parse_and_compile(yaml)
                .unwrap_or_else(|e| panic!("rule file {name} failed YAML parse: {e}"));
            assert!(
                !outcomes.is_empty(),
                "rule file {name} produced no outcomes"
            );
            for outcome in &outcomes {
                match outcome {
                    Ok(CompileOutcome::Compiled(ir)) => {
                        assert!(!ir.id.is_empty(), "rule in {name} compiled with empty id");
                    }
                    Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                        // Skipped is acceptable; log which rule and why.
                        println!("[skip] {name}: rule '{rule_id}' skipped: {reasons:?}");
                    }
                    Err(e) => {
                        panic!("rule in {name} failed with hard parse error: {e}");
                    }
                }
            }
        }
    }

    /// Every bundled rule that targets the regex language compiles to a
    /// Compiled outcome (not Skipped) and has a regex leaf in its formula.
    #[test]
    fn test_bundled_regex_rules_compile_successfully() {
        let (name, yaml) = &BUNDLED_RULES[7]; // regex_hardcoded_secret.yaml
        let outcomes = parse_and_compile(yaml)
            .unwrap_or_else(|e| panic!("rule file {name} failed YAML parse: {e}"));
        assert_eq!(outcomes.len(), 1);
        match &outcomes[0] {
            Ok(CompileOutcome::Compiled(ir)) => {
                assert_eq!(ir.id, "regex-hardcoded-secret-assignment");
                assert!(
                    ir.applies_to_regex_mode(),
                    "regex rule must apply to regex mode"
                );
            }
            Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                panic!("regex rule '{rule_id}' was unexpectedly skipped: {reasons:?}");
            }
            Err(e) => panic!("regex rule failed: {e}"),
        }
    }

    /// The regex-mode rule for hardcoded secrets can be compiled into a
    /// working `RegexModeScanner` and detects a sample credential string.
    #[test]
    fn test_bundled_regex_rule_detects_hardcoded_secret() {
        use crate::scanner::sast::engine::regex_mode::RegexModeScanner;
        let (name, yaml) = &BUNDLED_RULES[7];
        let mut outcomes = parse_and_compile(yaml)
            .unwrap_or_else(|e| panic!("rule file {name} failed YAML parse: {e}"));
        let ir = match outcomes.remove(0) {
            Ok(CompileOutcome::Compiled(ir)) => ir,
            other => panic!("expected Compiled, got {other:?}"),
        };
        let scanner = RegexModeScanner::new(&ir).expect("regex scanner construction must succeed");
        let content = b"config.password = \"hunter2\"";
        let matches = scanner.scan_bytes(content, 10).expect("scan must succeed");
        assert!(
            !matches.is_empty(),
            "regex rule must detect hardcoded secret in sample content"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 2: engine integration tests
    // -----------------------------------------------------------------------

    /// Build a CachedRoot from an in-memory source string (no file I/O).
    fn make_cached_root_from_str(src: &str) -> crate::scanner::sast::ast::parse::CachedRoot {
        use crate::scanner::sast::ast::diagnostics::ErrorNodeDensity;
        use crate::scanner::sast::ast::parse::CachedRoot;
        use ast_grep_core::tree_sitter::LanguageExt;
        use ast_grep_language::SupportLang;
        let root = SupportLang::Rust.ast_grep(src);
        let density = ErrorNodeDensity::from_root(&root);
        CachedRoot { root, density }
    }

    /// Compile the first rule from a YAML string, panicking on any failure.
    fn compile_first_rule(yaml: &str) -> crate::scanner::sast::rule::ir::RuleIr {
        use crate::scanner::sast::rule::ir::CompileOutcome;
        use crate::scanner::sast::rule::parse::parse_and_compile;
        let outcomes = parse_and_compile(yaml).expect("YAML parse must succeed");
        assert!(
            !outcomes.is_empty(),
            "rule file must contain at least one rule"
        );
        match outcomes.into_iter().next().unwrap() {
            Ok(CompileOutcome::Compiled(ir)) => ir,
            Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                panic!("rule '{rule_id}' skipped unexpectedly: {reasons:?}")
            }
            Err(e) => panic!("rule parse error: {e}"),
        }
    }

    /// Evaluate a rule against an in-memory source string.
    fn eval_rule_on_src(
        rule: &crate::scanner::sast::rule::ir::RuleIr,
        src: &str,
    ) -> Vec<crate::scanner::sast::engine::range::RangeWithMetavars> {
        use crate::scanner::sast::config::SastEngineConfig;
        use crate::scanner::sast::engine::formula::scan_rule;
        use crate::scanner::sast::engine::pattern::PatternCompiler;
        let cached = make_cached_root_from_str(src);
        let compiler = PatternCompiler::new();
        let config = SastEngineConfig::new();
        let (matches, _) = scan_rule(rule, &cached, &compiler, &config).expect("eval must succeed");
        matches
    }

    /// MD5 rule: positive fixture must produce at least one match.
    #[test]
    fn test_fixture_md5_rule_matches_positive_fixture() {
        let rule = compile_first_rule(BUNDLED_RULES[1].1); // rust_md5_usage
        let matches = eval_rule_on_src(&rule, super::fixtures::MD5_POSITIVE);
        assert!(
            !matches.is_empty(),
            "rust-md5-usage must match md5_positive.rs"
        );
    }

    /// MD5 rule: negative fixture must produce zero matches.
    #[test]
    fn test_fixture_md5_rule_does_not_match_negative_fixture() {
        let rule = compile_first_rule(BUNDLED_RULES[1].1); // rust_md5_usage
        let matches = eval_rule_on_src(&rule, super::fixtures::MD5_NEGATIVE);
        assert!(
            matches.is_empty(),
            "rust-md5-usage must NOT match md5_negative.rs, got {matches:?}"
        );
    }

    /// SHA-1 rule: positive fixture must produce at least one match.
    #[test]
    fn test_fixture_sha1_rule_matches_positive_fixture() {
        let rule = compile_first_rule(BUNDLED_RULES[2].1); // rust_sha1_usage
        let matches = eval_rule_on_src(&rule, super::fixtures::SHA1_POSITIVE);
        assert!(
            !matches.is_empty(),
            "rust-sha1-usage must match sha1_positive.rs"
        );
    }

    /// SHA-1 rule: negative fixture must produce zero matches.
    #[test]
    fn test_fixture_sha1_rule_does_not_match_negative_fixture() {
        let rule = compile_first_rule(BUNDLED_RULES[2].1); // rust_sha1_usage
        let matches = eval_rule_on_src(&rule, super::fixtures::SHA1_NEGATIVE);
        assert!(
            matches.is_empty(),
            "rust-sha1-usage must NOT match sha1_negative.rs"
        );
    }

    /// DES cipher rule: positive fixture must produce at least one match.
    #[test]
    fn test_fixture_des_rule_matches_positive_fixture() {
        let rule = compile_first_rule(BUNDLED_RULES[3].1); // rust_des_cipher
        let matches = eval_rule_on_src(&rule, super::fixtures::DES_POSITIVE);
        assert!(
            !matches.is_empty(),
            "rust-des-cipher must match des_positive.rs"
        );
    }

    /// DES cipher rule: negative fixture must produce zero matches.
    #[test]
    fn test_fixture_des_rule_does_not_match_negative_fixture() {
        let rule = compile_first_rule(BUNDLED_RULES[3].1); // rust_des_cipher
        let matches = eval_rule_on_src(&rule, super::fixtures::DES_NEGATIVE);
        assert!(
            matches.is_empty(),
            "rust-des-cipher must NOT match des_negative.rs"
        );
    }

    /// Ellipsis rewrite: foo(...) matches foo called with multiple arguments.
    #[test]
    fn test_fixture_ellipsis_arg_list_positive_match() {
        use crate::scanner::sast::config::SastEngineConfig;
        use crate::scanner::sast::engine::formula::eval_formula;
        use crate::scanner::sast::engine::pattern::PatternCompiler;
        use crate::scanner::sast::rule::ir::{Formula, Leaf};
        let formula = Formula::Leaf(Leaf::Pattern("foo($$$)".to_string()));
        let cached = make_cached_root_from_str(super::fixtures::ELLIPSIS_ARG_POSITIVE);
        let compiler = PatternCompiler::new();
        let config = SastEngineConfig::new();
        let (matches, _) = eval_formula(&formula, &cached, &compiler, &config, "ellipsis-test")
            .expect("eval must succeed");
        assert!(
            !matches.is_empty(),
            "foo($$$) must match foo(1, 2, 3) in ellipsis_arg_positive.rs"
        );
    }

    /// Ellipsis rewrite: foo(...) does NOT match bar(...) calls.
    #[test]
    fn test_fixture_ellipsis_arg_list_negative_near_miss() {
        use crate::scanner::sast::config::SastEngineConfig;
        use crate::scanner::sast::engine::formula::eval_formula;
        use crate::scanner::sast::engine::pattern::PatternCompiler;
        use crate::scanner::sast::rule::ir::{Formula, Leaf};
        let formula = Formula::Leaf(Leaf::Pattern("foo($$$)".to_string()));
        let cached = make_cached_root_from_str(super::fixtures::ELLIPSIS_ARG_NEGATIVE);
        let compiler = PatternCompiler::new();
        let config = SastEngineConfig::new();
        let (matches, _) = eval_formula(&formula, &cached, &compiler, &config, "ellipsis-test")
            .expect("eval must succeed");
        assert!(
            matches.is_empty(),
            "foo($$$) must NOT match bar(42) in ellipsis_arg_negative.rs"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 4: SastEngine facade tests
    // -----------------------------------------------------------------------

    use std::path::PathBuf;

    use crate::scanner::sast::config::SastEngineConfig;
    use crate::scanner::sast::error::SastError;
    use crate::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};
    use crate::scanner::sast::rule::metadata::Severity;
    use crate::scanner::sast::{SastEngine, SastScanDetail, ScanErrorKind, resolve_jobs};

    fn mk_rule(id: &str, languages: &[&str], formula: Formula) -> RuleIr {
        RuleIr {
            id: id.to_string(),
            message: format!("{id} message"),
            languages: languages.iter().map(|s| s.to_string()).collect(),
            severity: Severity::Warning,
            metadata: None,
            formula,
            fix: None,
        }
    }

    fn pat(s: &str) -> Formula {
        Formula::Leaf(Leaf::Pattern(s.to_string()))
    }

    /// Rules covering Or, regex, negation and Inside formulas.
    fn differential_rules() -> Vec<RuleIr> {
        vec![
            mk_rule(
                "or-rule",
                &["rust"],
                Formula::Or(vec![pat("md5::compute($D)"), pat("sha1::digest($D)")]),
            ),
            mk_rule(
                "regex-rule",
                &["regex"],
                Formula::Leaf(Leaf::Regex(r"password\s*=\s*\S+".to_string())),
            ),
            mk_rule(
                "negation-rule",
                &["rust"],
                Formula::And {
                    conjuncts: vec![pat("foo_unsafe($A, $B)")],
                    negations: vec![pat("foo_unsafe(0, $B)")],
                    conditions: vec![],
                    focus: vec![],
                },
            ),
            mk_rule(
                "inside-rule",
                &["rust"],
                Formula::And {
                    conjuncts: vec![
                        pat("danger_call($X)"),
                        Formula::Inside(Box::new(pat("impl Server { $$$M }"))),
                    ],
                    negations: vec![],
                    conditions: vec![],
                    focus: vec![],
                },
            ),
        ]
    }

    /// Write the multi-file differential fixture tree. Returns the number of
    /// `.rs` files in it.
    fn write_differential_tree(dir: &std::path::Path) -> usize {
        let files: &[(&str, &str)] = &[
            ("a.rs", "fn a() { let d = md5::compute(b\"x\"); }\n"),
            ("b.rs", "fn b() { let d = sha1::digest(b\"y\"); }\n"),
            ("c.rs", "fn c() { foo_unsafe(1, 2); foo_unsafe(0, 2); }\n"),
            (
                "d.rs",
                "struct Server;\nimpl Server { fn run(&self) { danger_call(1); } }\n",
            ),
            ("d2.rs", "fn free() { danger_call(2); }\n"),
            ("e.rs", "fn clean() { let x = 1 + 2; }\n"),
            ("f.rs", "fn clean_two() { let y = 3 * 4; }\n"),
            ("g.txt", "config\npassword = hunter2\n"),
        ];
        for (name, body) in files {
            std::fs::write(dir.join(name), body).expect("fixture write must succeed");
        }
        files.iter().filter(|(n, _)| n.ends_with(".rs")).count()
    }

    fn engine_with(rules: Vec<RuleIr>, jobs: usize, prefilter: bool) -> SastEngine {
        let config = SastEngineConfig {
            jobs,
            ..SastEngineConfig::new()
        };
        let mut engine = SastEngine::new(config).expect("engine must construct");
        engine.with_rules(rules).expect("rules must load");
        engine.with_prefilter(prefilter);
        engine
    }

    fn matches_json(detail: &SastScanDetail) -> Vec<u8> {
        serde_json::to_vec(&detail.report.matches).expect("matches must serialise")
    }

    /// Prefilter soundness: multiple rule shapes over a multi-file tree must
    /// produce byte-identical matches with the prefilter on and off, and the
    /// prefilter must keep rejected files away from the parser.
    #[test]
    fn test_sast_engine_prefilter_soundness_differential() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let rust_files = write_differential_tree(dir.path());

        let on = engine_with(differential_rules(), 0, true)
            .scan_detailed(dir.path())
            .expect("scan with prefilter");
        let off = engine_with(differential_rules(), 0, false)
            .scan_detailed(dir.path())
            .expect("scan without prefilter");

        assert_eq!(
            matches_json(&on),
            matches_json(&off),
            "prefilter must not change the finding set"
        );

        // Every rule shape must actually produce findings in the fixture.
        for id in ["or-rule", "regex-rule", "negation-rule", "inside-rule"] {
            assert!(
                on.report.matches.iter().any(|m| m.rule_id == id),
                "rule {id} must match the fixture"
            );
        }
        // Negation: only the non-zero call is reported.
        assert_eq!(
            on.report
                .matches
                .iter()
                .filter(|m| m.rule_id == "negation-rule")
                .count(),
            1
        );
        // Inside: only the call inside `impl Server` is reported.
        assert!(
            on.report
                .matches
                .iter()
                .filter(|m| m.rule_id == "inside-rule")
                .all(|m| m.path.ends_with("d.rs"))
        );

        // Parse-counter assertions: d2.rs, e.rs and f.rs carry no signal that
        // satisfies any rule predicate and must never be parsed.
        assert_eq!(on.prefiltered_file_count, 3);
        assert_eq!(on.parse_count, rust_files - 3);
        assert_eq!(off.prefiltered_file_count, 0);
        assert_eq!(off.parse_count, rust_files);
    }

    /// An `Or` with a signal-less branch must make the rule always-analyse, so
    /// the prefilter cannot drop files that match only that branch.
    #[test]
    fn test_sast_engine_prefilter_or_with_bare_branch_is_sound() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join("a.rs"), "fn a() { md5::compute(1); }\n").expect("write");
        std::fs::write(dir.path().join("e.rs"), "fn e() { let q = 7; }\n").expect("write");

        let rules = vec![mk_rule(
            "or-bare",
            &["rust"],
            Formula::Or(vec![pat("md5::compute($X)"), pat("$Y")]),
        )];
        let on = engine_with(rules.clone(), 1, true)
            .scan_detailed(dir.path())
            .expect("scan on");
        let off = engine_with(rules, 1, false)
            .scan_detailed(dir.path())
            .expect("scan off");

        assert_eq!(matches_json(&on), matches_json(&off));
        assert!(
            on.report.matches.iter().any(|m| m.path.ends_with("e.rs")),
            "e.rs matches only the bare branch and must not be prefiltered"
        );
        assert_eq!(on.prefiltered_file_count, 0);
        assert_eq!(on.parse_count, 2);
    }

    /// A regex-mode rule that fails to compile is skipped and must not
    /// disable the prefilter for the remaining rules.
    #[test]
    fn test_sast_engine_skipped_regex_rule_does_not_disable_prefilter() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join("a.rs"), "fn a() { md5::compute(1); }\n").expect("write");
        std::fs::write(dir.path().join("e.rs"), "fn e() { let q = 7; }\n").expect("write");

        let rules = vec![
            mk_rule(
                "bad-regex",
                &["regex"],
                Formula::Leaf(Leaf::Regex("(unclosed".to_string())),
            ),
            mk_rule("md5-rule", &["rust"], pat("md5::compute($X)")),
        ];
        let detail = engine_with(rules, 1, true)
            .scan_detailed(dir.path())
            .expect("scan");
        assert_eq!(detail.report.skipped_rules.len(), 1);
        assert_eq!(detail.prefiltered_file_count, 1);
        assert_eq!(detail.report.matches.len(), 1);
    }

    /// Output must be byte-identical across repeated runs and across worker
    /// counts (1, 4, and 0 meaning available parallelism).
    #[test]
    fn test_sast_engine_output_is_deterministic_across_jobs() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        write_differential_tree(dir.path());

        let reference = engine_with(differential_rules(), 1, true)
            .scan_detailed(dir.path())
            .expect("jobs=1");
        let reference_json = matches_json(&reference);
        assert!(!reference.report.matches.is_empty());

        for jobs in [1usize, 4, 0] {
            let engine = engine_with(differential_rules(), jobs, true);
            for _ in 0..2 {
                let run = engine.scan_detailed(dir.path()).expect("scan");
                assert_eq!(
                    matches_json(&run),
                    reference_json,
                    "jobs={jobs} must produce identical output"
                );
                assert_eq!(
                    run.report.scanned_file_count,
                    reference.report.scanned_file_count
                );
                assert_eq!(
                    run.report.skipped_file_count,
                    reference.report.skipped_file_count
                );
            }
        }

        // Sorted by (path, start byte, end byte, rule id).
        let keys: Vec<_> = reference
            .report
            .matches
            .iter()
            .map(|m| (m.path.clone(), m.start.byte, m.end.byte, m.rule_id.clone()))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn test_resolve_jobs_zero_uses_available_parallelism() {
        let expected = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        assert_eq!(resolve_jobs(0), expected);
        assert!(resolve_jobs(0) >= 1);
    }

    #[test]
    fn test_resolve_jobs_explicit_value_is_unchanged() {
        assert_eq!(resolve_jobs(1), 1);
        assert_eq!(resolve_jobs(7), 7);
    }

    /// A panic while evaluating one file is recorded as a per-target error
    /// and does not lose matches from other files.
    #[test]
    fn test_sast_engine_panic_in_one_file_does_not_lose_other_results() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        for name in ["a.rs", "boom.rs", "c.rs"] {
            std::fs::write(dir.path().join(name), "fn f() { md5::compute(1); }\n").expect("write");
        }
        let rules = vec![mk_rule("md5-rule", &["rust"], pat("md5::compute($X)"))];

        let mut engine = engine_with(rules, 4, true);
        engine.inject_fault_on_file("boom.rs");
        let detail = engine.scan_detailed(dir.path()).expect("scan must survive");

        let paths: Vec<_> = detail
            .report
            .matches
            .iter()
            .map(|m| m.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(paths, vec!["a.rs".to_string(), "c.rs".to_string()]);
        assert_eq!(detail.panic_count, 1);
        assert_eq!(detail.errors.len(), 1);
        let err = &detail.errors[0];
        assert_eq!(err.kind, ScanErrorKind::Panic);
        assert!(err.path.as_ref().is_some_and(|p| p.ends_with("boom.rs")));
        assert!(
            err.message.contains("injected rule evaluation fault"),
            "panic message must be preserved: {}",
            err.message
        );
        // A panic is not a parse error and not a scanned or skipped file.
        assert_eq!(detail.report.parse_error_count, 0);
        assert_eq!(detail.report.scanned_file_count, 2);
        assert_eq!(detail.report.skipped_file_count, 0);
    }

    /// Binary and oversized files rejected at discovery are counted as skipped.
    #[test]
    fn test_sast_engine_skipped_file_count_includes_discovery_skips() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join("ok.rs"), "fn ok() {}\n").expect("write");
        std::fs::write(dir.path().join("blob.bin"), b"bin\0ary").expect("write");
        std::fs::write(dir.path().join("huge.rs"), vec![b'x'; 500]).expect("write");

        let config = SastEngineConfig {
            max_file_bytes: 200,
            ..SastEngineConfig::new()
        };
        let mut engine = SastEngine::new(config).expect("engine");
        engine
            .with_rules(vec![mk_rule("any-fn", &["rust"], pat("fn $F() {}"))])
            .expect("rules");
        let report = engine.scan(dir.path()).expect("scan");

        assert_eq!(report.scanned_file_count, 1);
        assert_eq!(report.skipped_file_count, 2);
    }

    /// File counts in the report reflect the actual number of scanned files.
    #[test]
    fn test_sast_engine_scan_counts_files_correctly() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join("a.rs"), "fn main() {}").expect("write");
        std::fs::write(dir.path().join("b.rs"), "fn main() {}").expect("write");

        let engine = engine_with(
            vec![mk_rule("always", &["rust"], pat("fn $F() {}"))],
            0,
            true,
        );
        let report = engine.scan(dir.path()).expect("scan");
        assert_eq!(report.scanned_file_count, 2);
    }

    /// Oversized files are rejected from metadata, before reading content.
    #[test]
    fn test_process_file_oversized_file_is_skipped_without_match() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let body = format!("fn f() {{ md5::compute(1); }}\n// {}\n", "x".repeat(400));
        std::fs::write(dir.path().join("big.rs"), body).expect("write");
        let config = SastEngineConfig {
            max_file_bytes: 100,
            jobs: 1,
            ..SastEngineConfig::new()
        };
        let mut engine = SastEngine::new(config).expect("engine");
        engine
            .with_rules(vec![mk_rule("md5", &["rust"], pat("md5::compute($X)"))])
            .expect("rules");
        // Use scan_files so the discovery size filter is bypassed and the
        // per-file metadata check is what rejects the file.
        let detail = engine
            .scan_files_detailed(dir.path(), &[PathBuf::from("big.rs")])
            .expect("scan_files");
        assert!(detail.report.matches.is_empty());
        assert_eq!(detail.report.skipped_file_count, 1);
        assert_eq!(detail.parse_count, 0);
    }

    // -----------------------------------------------------------------------
    // scan_files
    // -----------------------------------------------------------------------

    fn md5_engine() -> SastEngine {
        engine_with(
            vec![mk_rule("md5-rule", &["rust"], pat("md5::compute($X)"))],
            1,
            true,
        )
    }

    #[test]
    fn test_scan_files_scans_only_listed_files() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        for name in ["a.rs", "b.rs"] {
            std::fs::write(dir.path().join(name), "fn f() { md5::compute(1); }\n").expect("write");
        }
        // Mix a relative and an absolute entry; only a.rs is listed.
        let report = md5_engine()
            .scan_files(dir.path(), &[PathBuf::from("a.rs")])
            .expect("scan_files");
        assert_eq!(report.matches.len(), 1);
        assert!(report.matches[0].path.ends_with("a.rs"));
        assert!(!report.matches[0].path.is_absolute());

        let abs = dir.path().join("b.rs");
        let report = md5_engine().scan_files(dir.path(), &[abs]).expect("abs");
        assert_eq!(report.matches.len(), 1);
        assert!(report.matches[0].path.ends_with("b.rs"));
    }

    #[test]
    fn test_scan_files_matches_equal_scan_for_same_files() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        write_differential_tree(dir.path());
        let engine = engine_with(differential_rules(), 0, true);
        let walked = engine.scan_detailed(dir.path()).expect("scan");
        let listed: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        let direct = engine
            .scan_files_detailed(dir.path(), &listed)
            .expect("scan_files");
        assert_eq!(matches_json(&walked), matches_json(&direct));
    }

    #[test]
    fn test_scan_files_rejects_parent_dir_component() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let result = md5_engine().scan_files(dir.path(), &[PathBuf::from("../x.rs")]);
        assert!(matches!(result, Err(SastError::FileRead { .. })));
    }

    #[test]
    fn test_scan_files_rejects_absolute_path_outside_root() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let other = tempfile::TempDir::new().expect("tempdir");
        let outside = other.path().join("x.rs");
        std::fs::write(&outside, "fn x() {}").expect("write");
        let result = md5_engine().scan_files(dir.path(), &[outside]);
        assert!(matches!(result, Err(SastError::FileRead { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn test_scan_files_rejects_symlink_escaping_root() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let other = tempfile::TempDir::new().expect("tempdir");
        let target = other.path().join("secret.rs");
        std::fs::write(&target, "fn x() { md5::compute(1); }").expect("write");
        std::os::unix::fs::symlink(&target, dir.path().join("link.rs")).expect("symlink");
        let result = md5_engine().scan_files(dir.path(), &[PathBuf::from("link.rs")]);
        assert!(matches!(result, Err(SastError::FileRead { .. })));
    }

    #[test]
    fn test_scan_files_missing_file_is_recorded_not_fatal() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join("a.rs"), "fn f() { md5::compute(1); }\n").expect("write");
        let detail = md5_engine()
            .scan_files_detailed(
                dir.path(),
                &[PathBuf::from("a.rs"), PathBuf::from("missing.rs")],
            )
            .expect("scan_files");
        assert_eq!(detail.report.matches.len(), 1);
        assert_eq!(detail.errors.len(), 1);
        assert_eq!(detail.errors[0].kind, ScanErrorKind::Read);
        assert_eq!(detail.report.skipped_file_count, 1);
    }

    #[test]
    fn test_scan_files_deduplicates_and_ignores_input_order() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        for name in ["a.rs", "b.rs"] {
            std::fs::write(dir.path().join(name), "fn f() { md5::compute(1); }\n").expect("write");
        }
        let forward = md5_engine()
            .scan_files_detailed(
                dir.path(),
                &[
                    PathBuf::from("a.rs"),
                    PathBuf::from("b.rs"),
                    PathBuf::from("a.rs"),
                ],
            )
            .expect("forward");
        let reverse = md5_engine()
            .scan_files_detailed(dir.path(), &[PathBuf::from("b.rs"), PathBuf::from("a.rs")])
            .expect("reverse");
        assert_eq!(forward.report.matches.len(), 2);
        assert_eq!(matches_json(&forward), matches_json(&reverse));
    }

    #[test]
    fn test_scan_files_nonexistent_root_returns_error() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let missing = dir.path().join("nope");
        assert!(md5_engine().scan_files(&missing, &[]).is_err());
    }

    /// Ellipsis rewrite: function body with statement sequence matches.
    #[test]
    fn test_fixture_ellipsis_stmt_seq_positive_match() {
        use crate::scanner::sast::config::SastEngineConfig;
        use crate::scanner::sast::engine::formula::eval_formula;
        use crate::scanner::sast::engine::pattern::PatternCompiler;
        use crate::scanner::sast::rule::ir::{Formula, Leaf};
        // Match let-bindings directly in the fixture.
        // The fixture has: let x = 1; let y = x + 2; let _result = y * 3;
        // A simple let-binding pattern verifies the block/statement parsing works.
        let formula = Formula::Or(vec![Formula::Leaf(Leaf::Pattern(
            "let $VAR = $VAL".to_string(),
        ))]);
        let cached = make_cached_root_from_str(super::fixtures::ELLIPSIS_STMT_POSITIVE);
        let compiler = PatternCompiler::new();
        let config = SastEngineConfig::new();
        let (matches, _) =
            eval_formula(&formula, &cached, &compiler, &config, "ellipsis-stmt-test")
                .expect("eval must succeed");
        assert!(
            !matches.is_empty(),
            "let $VAR = $VAL must match let-bindings in ellipsis_stmt_positive.rs"
        );
        // Verify $$$BODY multi-metavar matches function body.
        let formula2 = Formula::Leaf(Leaf::Pattern("fn $F() { $$$BODY }".to_string()));
        let (matches2, _) = eval_formula(
            &formula2,
            &cached,
            &compiler,
            &config,
            "ellipsis-stmt-test2",
        )
        .expect("eval must succeed");
        assert!(
            !matches2.is_empty(),
            "fn $F() {{ $$$BODY }} must match function definition in ellipsis_stmt_positive.rs"
        );
    }
}
