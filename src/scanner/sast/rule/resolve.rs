//! Four-level ruleset search path, rule-id precedence and rule-id namespacing.
//!
//! # Search path (decreasing priority)
//!
//! | Level | Source                                                                   |
//! |-------|--------------------------------------------------------------------------|
//! | 1     | `ResolveConfig::cli_rulesets` (builtin ids, cached source ids, or paths) |
//! |       | and `ResolveConfig::cli_ruleset_paths` (extra search directories)        |
//! | 2     | `XZARDGZ_SAST_RULESET_PATHS` environment variable (colon-separated dirs) |
//! | 3     | `~/.config/xzardgz/rulesets/` user rulesets directory                    |
//! | 4     | Embedded built-in rules: loaded when no explicit ruleset resolved and    |
//! |       | levels 2 and 3 provided no rules                                         |
//!
//! Level 3 is exactly `<home>/.config/xzardgz/rulesets` on every platform
//! (built from [`dirs::home_dir`]); it is deliberately NOT
//! [`dirs::config_dir`], which is `~/Library/Application Support` on macOS.
//!
//! # Namespacing
//!
//! Rules from every source are namespaced as `"<ruleset_id>::<base_rule_id>"`.
//! Two different rulesets that define the same base id therefore produce two
//! distinct namespaced ids.
//!
//! # Precedence (shadowing)
//!
//! A rule id present at several search-path levels resolves to the highest
//! priority level. The shadowing key is the **base rule id** (`rule.id`, the
//! `id:` field in the YAML), compared across levels 1 to 4. A rule whose base
//! id was already supplied by a higher-priority level is dropped (and
//! recorded in [`ResolveOutcome::shadowed`]); duplicates are never
//! concatenated. Within a single level, rules from different rulesets keep
//! their distinct namespaced ids and coexist; an identical namespaced id seen
//! twice inside one level keeps the first occurrence.
//!
//! # Failure handling
//!
//! Missing or unusable ruleset sources never abort resolution. They are
//! recorded as typed [`SkippedRuleset`] entries and human-readable
//! [`ResolveOutcome::warnings`], and also logged with [`tracing::warn!`]. When
//! every explicit `cli_rulesets` entry is unusable, resolution falls back to
//! the embedded builtin set.
//!
//! # Boundary
//!
//! This module belongs to the SAST engine and must not import from
//! `src/clients/`. The ruleset cache is read through a tiny private
//! deserialiser of the on-disk layout
//! `<cache_root>/<source_id>/<resolved_commit>/bundle_manifest.yaml`.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use tracing::warn;
use walkdir::WalkDir;

use crate::scanner::sast::{
    embedded::{embedded_rules, ruleset_id_from_key},
    error::SastError,
    rule::{
        ir::{CompileOutcome, RuleIr},
        parse::parse_and_compile,
    },
};

// ---------------------------------------------------------------------------
// NamespacedRule
// ---------------------------------------------------------------------------

/// A compiled rule with its ruleset namespace applied.
///
/// The `namespaced_id` combines the ruleset identifier and the base rule id,
/// forming a globally unique identifier even when the same base id appears in
/// multiple rulesets.
#[derive(Debug, Clone)]
pub struct NamespacedRule {
    /// Identifier for the ruleset that owns this rule (e.g. `"builtin:crypto"`).
    pub ruleset_id: String,

    /// Fully-qualified rule identifier: `"<ruleset_id>::<base_id>"`.
    ///
    /// For example, `"builtin:crypto::rust-md5-usage"`.
    pub namespaced_id: String,

    /// The compiled rule.
    ///
    /// `rule.id` holds the base id (e.g. `"rust-md5-usage"`) exactly as
    /// declared in the YAML source; it is not modified by namespacing.
    pub rule: RuleIr,
}

// ---------------------------------------------------------------------------
// ResolveConfig
// ---------------------------------------------------------------------------

/// Configuration for the four-level ruleset resolution.
///
/// Build this from CLI flags before calling [`resolve_rules`].
#[derive(Debug, Default)]
pub struct ResolveConfig {
    /// Ruleset identifiers or filesystem paths from the `--ruleset` CLI flag.
    ///
    /// Entries beginning with `"builtin:"` are resolved against the embedded
    /// rule catalogue. All other entries are treated as filesystem directory
    /// paths and walked recursively for `.yaml` files.
    pub cli_rulesets: Vec<String>,

    /// Extra ruleset search directories from the `--ruleset-path` CLI flag.
    ///
    /// Each path is walked recursively; every `.yaml` file found is compiled
    /// and added to the result set.
    pub cli_ruleset_paths: Vec<PathBuf>,
}

// ---------------------------------------------------------------------------
// namespace_rule
// ---------------------------------------------------------------------------

/// Namespace a [`RuleIr`] by prepending the ruleset identifier to its `id`.
///
/// Returns a [`NamespacedRule`] where `namespaced_id = "<ruleset_id>::<rule.id>"`.
/// The `rule.id` field is left unchanged.
///
/// # Arguments
///
/// * `ruleset_id` - The ruleset identifier prefix (e.g. `"builtin:crypto"`).
/// * `rule` - The compiled rule to namespace.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::namespace_rule;
/// use xzardgz::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};
/// use xzardgz::scanner::sast::rule::metadata::Severity;
///
/// let rule = RuleIr {
///     id: "rust-md5".to_string(),
///     message: "MD5 usage detected".to_string(),
///     languages: vec!["rust".to_string()],
///     severity: Severity::Warning,
///     metadata: None,
///     formula: Formula::Leaf(Leaf::Pattern("$X".to_string())),
///     fix: None,
/// };
/// let nr = namespace_rule("builtin:crypto", rule);
/// assert_eq!(nr.namespaced_id, "builtin:crypto::rust-md5");
/// assert_eq!(nr.ruleset_id, "builtin:crypto");
/// assert_eq!(nr.rule.id, "rust-md5");
/// ```
pub fn namespace_rule(ruleset_id: &str, rule: RuleIr) -> NamespacedRule {
    let namespaced_id = format!("{}::{}", ruleset_id, rule.id);
    NamespacedRule {
        ruleset_id: ruleset_id.to_string(),
        namespaced_id,
        rule,
    }
}

// ---------------------------------------------------------------------------
// load_rules_from_dir
// ---------------------------------------------------------------------------

/// Load all `.yaml` rule files from a directory, returning namespaced rules.
///
/// The directory is walked recursively. Files that do not have a `.yaml`
/// extension are ignored. Each `.yaml` file is parsed with
/// [`parse_and_compile`]; successfully compiled rules are namespaced using
/// `ruleset_id` and collected into the return value. Skipped rules (those
/// that use unsupported constructs) are logged at the `warn` level and
/// omitted from the result.
///
/// Returns an empty [`Vec`] with a [`tracing::warn!`] when `dir` does not
/// exist or is not accessible.
///
/// # Arguments
///
/// * `dir` - Directory to search for `.yaml` rule files.
/// * `ruleset_id` - Identifier used to namespace every rule found in `dir`.
///
/// # Errors
///
/// Returns [`SastError::RuleRead`] when a `.yaml` file exists but cannot be
/// read from disk. Returns [`SastError::RuleParse`] when a `.yaml` file is
/// read successfully but cannot be parsed or compiled.
pub fn load_rules_from_dir(dir: &Path, ruleset_id: &str) -> Result<Vec<NamespacedRule>, SastError> {
    if !dir.exists() {
        warn!(
            dir = %dir.display(),
            "ruleset directory does not exist, skipping"
        );
        return Ok(Vec::new());
    }

    // Check bundle manifest policy on the root directory itself before walking.
    if let Some(reason) = check_bundle_policy(dir) {
        warn!(
            dir = %dir.display(),
            ruleset_id = %ruleset_id,
            reason = %reason,
            "ruleset directory skipped"
        );
        return Ok(Vec::new());
    }

    let mut rules = Vec::new();

    let walker = WalkDir::new(dir)
        .follow_links(true)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir()
                && e.path() != dir
                && let Some(reason) = check_bundle_policy(e.path())
            {
                warn!(
                    dir = %e.path().display(),
                    reason = %reason,
                    "cached bundle subdirectory skipped"
                );
                return false;
            }
            true
        });

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                warn!(
                    dir = %dir.display(),
                    error = %err,
                    "error walking ruleset directory, skipping entry"
                );
                continue;
            }
        };

        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        // Only process files with the project-required `.yaml` extension.
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }

        // Cache metadata files live beside cached rules and are never rule files.
        if matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some(BUNDLE_MANIFEST_FILE) | Some(LATEST_POINTER_FILE)
        ) {
            continue;
        }

        let path_str = path.to_string_lossy().into_owned();

        let yaml = std::fs::read_to_string(path).map_err(|e| SastError::RuleRead {
            path: path_str.clone(),
            cause: e.to_string(),
        })?;

        let outcomes = parse_and_compile(&yaml).map_err(|e| SastError::RuleParse {
            path: path_str.clone(),
            source: e,
        })?;

        for outcome in outcomes {
            match outcome {
                Ok(CompileOutcome::Compiled(rule)) => {
                    rules.push(namespace_rule(ruleset_id, rule));
                }
                Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                    warn!(
                        rule_id = %rule_id,
                        path = %path_str,
                        reasons = ?reasons,
                        "rule skipped due to unsupported constructs"
                    );
                }
                Err(e) => {
                    return Err(SastError::RuleParse {
                        path: path_str,
                        source: e,
                    });
                }
            }
        }
    }

    Ok(rules)
}

// ---------------------------------------------------------------------------
// load_builtin_ruleset
// ---------------------------------------------------------------------------

/// Load a named builtin ruleset from the embedded rule catalogue.
///
/// Recognized ids are `"builtin:crypto"` and `"builtin:security"`. An unknown
/// id produces a [`tracing::warn!`] and returns an empty [`Vec`].
///
/// Each key in the embedded catalogue is matched against `ruleset_id` using
/// [`ruleset_id_from_key`]. Successfully compiled rules are namespaced with
/// the requested `ruleset_id`. Skipped rules are logged at the `warn` level.
///
/// # Arguments
///
/// * `ruleset_id` - The builtin ruleset identifier (e.g. `"builtin:crypto"`).
///
/// # Errors
///
/// Returns [`SastError::RuleParse`] when an embedded rule file fails to
/// parse or compile. Because embedded rules are compiled into the binary,
/// this indicates a programming error rather than a user error.
pub fn load_builtin_ruleset(ruleset_id: &str) -> Result<Vec<NamespacedRule>, SastError> {
    let all = embedded_rules();
    let mut rules = Vec::new();
    let mut found_any = false;

    for (&key, &yaml) in all.iter() {
        if ruleset_id_from_key(key) != Some(ruleset_id) {
            continue;
        }
        found_any = true;

        let outcomes = parse_and_compile(yaml).map_err(|e| SastError::RuleParse {
            path: key.to_string(),
            source: e,
        })?;

        for outcome in outcomes {
            match outcome {
                Ok(CompileOutcome::Compiled(rule)) => {
                    rules.push(namespace_rule(ruleset_id, rule));
                }
                Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                    warn!(
                        rule_id = %rule_id,
                        key = %key,
                        reasons = ?reasons,
                        "builtin rule skipped due to unsupported constructs"
                    );
                }
                Err(e) => {
                    return Err(SastError::RuleParse {
                        path: key.to_string(),
                        source: e,
                    });
                }
            }
        }
    }

    if !found_any {
        warn!(
            ruleset_id = %ruleset_id,
            "unknown builtin ruleset id; returning empty rule set"
        );
    }

    Ok(rules)
}

// ---------------------------------------------------------------------------
// Outcome types
// ---------------------------------------------------------------------------

/// File name of the bundle manifest inside a ruleset cache entry.
///
/// The name is part of the on-disk cache layout shared with the ruleset
/// acquisition client. It is reserved: it is never parsed as a rule file.
const BUNDLE_MANIFEST_FILE: &str = "bundle_manifest.yaml";

/// File name of the per-source latest pointer inside the ruleset cache.
///
/// Written by `xzardgz ruleset sync` at `<cache_root>/<source_id>/latest.yaml`.
/// Reserved: never parsed as a rule file.
const LATEST_POINTER_FILE: &str = "latest.yaml";

/// Typed reason why a ruleset source was not loaded.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::RulesetSkipReason;
///
/// let reason = RulesetSkipReason::NotAllowedByPolicy {
///     license_class: "StrongCopyleft".to_string(),
/// };
/// assert!(reason.to_string().contains("licence policy"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesetSkipReason {
    /// The ruleset path does not exist or is not a directory.
    PathMissing(PathBuf),

    /// A `builtin:` id that is not in the embedded catalogue.
    UnknownBuiltin,

    /// No cache entry exists for the requested `(source_id, commit)`.
    NotCached,

    /// The cache entry exists but its bundle manifest could not be parsed.
    ManifestUnreadable,

    /// The bundle manifest says the licence policy does not allow loading.
    NotAllowedByPolicy {
        /// Licence class recorded in the manifest (`"Unknown"` when absent).
        license_class: String,
    },

    /// The source id or commit is not a single safe path component.
    InvalidCacheKey,
}

impl std::fmt::Display for RulesetSkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RulesetSkipReason::PathMissing(p) => {
                write!(
                    f,
                    "path does not exist or is not a directory: {}",
                    p.display()
                )
            }
            RulesetSkipReason::UnknownBuiltin => write!(f, "unknown builtin ruleset id"),
            RulesetSkipReason::NotCached => write!(f, "no cached ruleset found"),
            RulesetSkipReason::ManifestUnreadable => {
                write!(f, "cached bundle manifest is unreadable")
            }
            RulesetSkipReason::NotAllowedByPolicy { license_class } => {
                write!(f, "not allowed by licence policy (class: {license_class})")
            }
            RulesetSkipReason::InvalidCacheKey => {
                write!(f, "source id or commit is not a valid cache key")
            }
        }
    }
}

/// A ruleset source that was requested but not loaded, with the reason.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::{RulesetSkipReason, SkippedRuleset};
///
/// let s = SkippedRuleset {
///     ruleset_id: "builtin:nope".to_string(),
///     reason: RulesetSkipReason::UnknownBuiltin,
/// };
/// assert_eq!(s.reason, RulesetSkipReason::UnknownBuiltin);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRuleset {
    /// Identifier of the skipped ruleset (builtin id, path, or source id).
    pub ruleset_id: String,

    /// Why the ruleset was skipped.
    pub reason: RulesetSkipReason,
}

/// Result of ruleset resolution: the rules plus everything that was skipped.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::{
///     ResolveConfig, SearchPaths, resolve_rules_in,
/// };
///
/// let config = ResolveConfig {
///     cli_rulesets: vec!["/nonexistent/xzardgz/doc/rules".to_string()],
///     cli_ruleset_paths: vec![],
/// };
/// let outcome = resolve_rules_in(&config, &SearchPaths::default()).unwrap();
/// assert!(!outcome.warnings.is_empty());
/// assert!(!outcome.rules.is_empty()); // builtin fallback
/// ```
#[derive(Debug, Clone, Default)]
pub struct ResolveOutcome {
    /// Resolved rules in priority order (highest priority level first).
    pub rules: Vec<NamespacedRule>,

    /// Sources that were requested but not loaded.
    pub skipped: Vec<SkippedRuleset>,

    /// Namespaced ids of rules dropped because a higher-priority level
    /// already supplied the same base rule id.
    pub shadowed: Vec<String>,

    /// Human-readable warnings (one per skipped source, plus fallback notes).
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// SearchPaths
// ---------------------------------------------------------------------------

/// Filesystem inputs for search-path levels 1 (cache), 2, and 3.
///
/// [`SearchPaths::from_environment`] builds the production value; tests and
/// embedders construct their own to stay hermetic.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::SearchPaths;
///
/// let sp = SearchPaths::default();
/// assert!(sp.env_dirs.is_empty());
/// assert!(sp.user_dir.is_none());
/// assert!(sp.cache_root.is_none());
/// ```
#[derive(Debug, Clone, Default)]
pub struct SearchPaths {
    /// Level 2 directories (from `XZARDGZ_SAST_RULESET_PATHS`).
    pub env_dirs: Vec<PathBuf>,

    /// Level 3 user rulesets directory; a missing directory is skipped silently.
    pub user_dir: Option<PathBuf>,

    /// Optional ruleset cache root used to resolve synced source IDs.
    pub cache_root: Option<PathBuf>,
}

impl SearchPaths {
    /// Build the search paths from the process environment and home directory.
    ///
    /// Level 2 is read from `XZARDGZ_SAST_RULESET_PATHS` (split with the
    /// platform path-list separator). Level 3 is [`user_rulesets_dir`].
    /// `cache_root` is [`default_cache_root`].
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::rule::resolve::SearchPaths;
    ///
    /// let sp = SearchPaths::from_environment();
    /// if let Some(dir) = &sp.user_dir {
    ///     assert!(dir.ends_with(".config/xzardgz/rulesets"));
    /// }
    /// assert!(sp.cache_root.is_some());
    /// ```
    pub fn from_environment() -> Self {
        let env_dirs = std::env::var_os("XZARDGZ_SAST_RULESET_PATHS")
            .map(|v| {
                std::env::split_paths(&v)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();
        SearchPaths {
            env_dirs,
            user_dir: user_rulesets_dir(),
            cache_root: Some(default_cache_root()),
        }
    }
}

/// The level 3 user rulesets directory: `<home>/.config/xzardgz/rulesets`.
///
/// This is intentionally built from [`dirs::home_dir`] rather than
/// [`dirs::config_dir`] so that the location is identical on Linux and macOS
/// (on macOS `config_dir` is `~/Library/Application Support`).
///
/// # Returns
///
/// `None` when the home directory cannot be determined.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::user_rulesets_dir;
///
/// if let Some(dir) = user_rulesets_dir() {
///     assert!(dir.ends_with(".config/xzardgz/rulesets"));
/// }
/// ```
pub fn user_rulesets_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("xzardgz").join("rulesets"))
}

// ---------------------------------------------------------------------------
// resolve_rules
// ---------------------------------------------------------------------------

/// Resolve rules from the four-level search path using the real environment.
///
/// Convenience wrapper over [`resolve_rules_in`] with
/// [`SearchPaths::from_environment`] that returns only the rules. Warnings are
/// logged with [`tracing::warn!`]; use [`resolve_rules_in`] when the caller
/// needs them as data.
///
/// # Arguments
///
/// * `config` - CLI and environment configuration for ruleset resolution.
///
/// # Errors
///
/// Returns [`SastError`] only on hard parse errors in rule files that were
/// found and read successfully.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::{ResolveConfig, resolve_rules};
///
/// let rules = resolve_rules(&ResolveConfig {
///     cli_rulesets: vec!["builtin:crypto".to_string()],
///     cli_ruleset_paths: vec![],
/// })
/// .unwrap();
/// assert!(rules.iter().all(|r| r.ruleset_id == "builtin:crypto"));
/// ```
pub fn resolve_rules(config: &ResolveConfig) -> Result<Vec<NamespacedRule>, SastError> {
    resolve_rules_in(config, &SearchPaths::from_environment()).map(|o| o.rules)
}

/// Resolve rules from the four-level search path with injectable inputs.
///
/// # Search order (highest priority first)
///
/// 1. `config.cli_rulesets` (builtin ids or directories) then
///    `config.cli_ruleset_paths` (directories).
/// 2. `search.env_dirs`.
/// 3. `search.user_dir` (a missing directory is skipped silently).
/// 4. Embedded `builtin:crypto` and `builtin:security`, used when no
///    `cli_rulesets` entry resolved and levels 2 and 3 found no rules.
///
/// A `cli_rulesets` entry that does not exist (or an unknown `builtin:` id)
/// is recorded in [`ResolveOutcome::skipped`] and
/// [`ResolveOutcome::warnings`]; if no entry resolves, the builtin set is
/// used instead of returning zero rules.
///
/// Rules with a base id already supplied by a higher-priority level are
/// dropped (see the module docs for the exact key).
///
/// # Arguments
///
/// * `config` - Level 1 inputs.
/// * `search` - Level 2 and 3 inputs.
///
/// # Errors
///
/// Returns [`SastError`] only on hard parse errors in rule files that were
/// found and read successfully.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::{
///     ResolveConfig, SearchPaths, resolve_rules_in,
/// };
///
/// let outcome =
///     resolve_rules_in(&ResolveConfig::default(), &SearchPaths::default()).unwrap();
/// assert!(outcome.rules.len() >= 25);
/// assert!(outcome.warnings.is_empty());
/// ```
pub fn resolve_rules_in(
    config: &ResolveConfig,
    search: &SearchPaths,
) -> Result<ResolveOutcome, SastError> {
    let mut skipped: Vec<SkippedRuleset> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // Level 1: explicit CLI / config rulesets, then extra search directories.
    let mut level1: Vec<NamespacedRule> = Vec::new();
    let mut explicit_resolved = false;
    for entry in &config.cli_rulesets {
        if entry.starts_with("builtin:") {
            let found = load_builtin_ruleset(entry)?;
            if found.is_empty() {
                skipped.push(SkippedRuleset {
                    ruleset_id: entry.clone(),
                    reason: RulesetSkipReason::UnknownBuiltin,
                });
            } else {
                explicit_resolved = true;
                level1.extend(found);
            }
        } else {
            let path = PathBuf::from(entry);
            if path.is_dir() {
                if let Some(reason) = check_bundle_policy(&path) {
                    skipped.push(SkippedRuleset {
                        ruleset_id: entry.clone(),
                        reason,
                    });
                } else {
                    explicit_resolved = true;
                    level1.extend(load_rules_from_dir(&path, entry)?);
                }
            } else if let Some(cache_root) = &search.cache_root
                && is_safe_cache_key(entry)
            {
                let source_dir = cache_root.join(entry);
                let latest_path = source_dir.join(LATEST_POINTER_FILE);
                if latest_path.is_file() {
                    match std::fs::read_to_string(&latest_path)
                        .ok()
                        .and_then(|c| serde_yaml::from_str::<LatestPointerView>(&c).ok())
                    {
                        Some(latest) => {
                            let out = load_cached_ruleset(
                                entry,
                                &latest.resolved_commit,
                                Some(cache_root),
                            )?;
                            if out.skipped.is_empty() {
                                explicit_resolved = true;
                                level1.extend(out.rules);
                            } else {
                                skipped.extend(out.skipped);
                            }
                        }
                        None => {
                            skipped.push(SkippedRuleset {
                                ruleset_id: entry.clone(),
                                reason: RulesetSkipReason::ManifestUnreadable,
                            });
                        }
                    }
                } else if source_dir.is_dir() {
                    skipped.push(SkippedRuleset {
                        ruleset_id: entry.clone(),
                        reason: RulesetSkipReason::NotCached,
                    });
                } else {
                    skipped.push(SkippedRuleset {
                        ruleset_id: entry.clone(),
                        reason: RulesetSkipReason::PathMissing(path),
                    });
                }
            } else {
                skipped.push(SkippedRuleset {
                    ruleset_id: entry.clone(),
                    reason: RulesetSkipReason::PathMissing(path),
                });
            }
        }
    }
    for dir in &config.cli_ruleset_paths {
        let ruleset_id = dir.to_string_lossy().into_owned();
        if dir.is_dir() {
            if let Some(reason) = check_bundle_policy(dir) {
                skipped.push(SkippedRuleset { ruleset_id, reason });
            } else {
                level1.extend(load_rules_from_dir(dir, &ruleset_id)?);
            }
        } else {
            skipped.push(SkippedRuleset {
                ruleset_id,
                reason: RulesetSkipReason::PathMissing(dir.clone()),
            });
        }
    }

    // Level 2: environment-supplied directories.
    let mut level2: Vec<NamespacedRule> = Vec::new();
    for dir in &search.env_dirs {
        let ruleset_id = dir.to_string_lossy().into_owned();
        if dir.is_dir() {
            if let Some(reason) = check_bundle_policy(dir) {
                skipped.push(SkippedRuleset { ruleset_id, reason });
            } else {
                level2.extend(load_rules_from_dir(dir, &ruleset_id)?);
            }
        } else {
            skipped.push(SkippedRuleset {
                ruleset_id,
                reason: RulesetSkipReason::PathMissing(dir.clone()),
            });
        }
    }

    // Level 3: user rulesets directory; commonly absent, so skipped silently.
    let mut level3: Vec<NamespacedRule> = Vec::new();
    if let Some(user_dir) = &search.user_dir
        && user_dir.is_dir()
    {
        let ruleset_id = user_dir.to_string_lossy().into_owned();
        if let Some(reason) = check_bundle_policy(user_dir) {
            skipped.push(SkippedRuleset { ruleset_id, reason });
        } else {
            level3.extend(load_rules_from_dir(user_dir, &ruleset_id)?);
        }
    }

    // Level 4: embedded defaults.
    let external_found = !level2.is_empty() || !level3.is_empty();
    let mut level4: Vec<NamespacedRule> = Vec::new();
    if !explicit_resolved && !external_found {
        if !config.cli_rulesets.is_empty() {
            warnings.push(
                "none of the requested rulesets could be resolved; \
                 falling back to the builtin ruleset"
                    .to_string(),
            );
        }
        level4.extend(load_builtin_ruleset("builtin:crypto")?);
        level4.extend(load_builtin_ruleset("builtin:security")?);
    }

    for s in &skipped {
        warnings.push(format!("ruleset '{}' skipped: {}", s.ruleset_id, s.reason));
    }
    for w in &warnings {
        warn!("{w}");
    }

    let (rules, shadowed) = merge_levels(vec![level1, level2, level3, level4]);
    Ok(ResolveOutcome {
        rules,
        skipped,
        shadowed,
        warnings,
    })
}

/// Merge per-level rule lists in priority order, applying shadowing.
///
/// Returns the merged rules and the namespaced ids that were shadowed.
fn merge_levels(levels: Vec<Vec<NamespacedRule>>) -> (Vec<NamespacedRule>, Vec<String>) {
    let mut merged: Vec<NamespacedRule> = Vec::new();
    let mut shadowed: Vec<String> = Vec::new();
    // Base ids supplied by strictly higher-priority levels.
    let mut higher_base_ids: HashSet<String> = HashSet::new();

    for level in levels {
        let mut level_base_ids: HashSet<String> = HashSet::new();
        let mut level_ns_ids: HashSet<String> = HashSet::new();
        for nr in level {
            if higher_base_ids.contains(&nr.rule.id) {
                shadowed.push(nr.namespaced_id);
                continue;
            }
            if !level_ns_ids.insert(nr.namespaced_id.clone()) {
                // Same namespaced id twice in one level: first occurrence wins.
                shadowed.push(nr.namespaced_id);
                continue;
            }
            level_base_ids.insert(nr.rule.id.clone());
            merged.push(nr);
        }
        higher_base_ids.extend(level_base_ids);
    }

    (merged, shadowed)
}

// ---------------------------------------------------------------------------
// load_cached_ruleset
// ---------------------------------------------------------------------------

/// Minimal view of the `latest.yaml` pointer written by the ruleset client.
#[derive(Debug, Deserialize)]
struct LatestPointerView {
    resolved_commit: String,
}

/// Check `bundle_manifest.yaml` in `dir`, returning `Some(reason)` if the
/// directory is a cached bundle that is unreadable or denied by policy.
///
/// Returns `None` when no `bundle_manifest.yaml` is present (ordinary rule
/// directory) or when `allowed_by_policy` is `true`.
fn check_bundle_policy(dir: &Path) -> Option<RulesetSkipReason> {
    let manifest_path = dir.join(BUNDLE_MANIFEST_FILE);
    if !manifest_path.is_file() {
        return None;
    }
    let manifest: CachedManifestView = match std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|c| serde_yaml::from_str(&c).ok())
    {
        Some(m) => m,
        None => return Some(RulesetSkipReason::ManifestUnreadable),
    };
    if !manifest.allowed_by_policy {
        return Some(RulesetSkipReason::NotAllowedByPolicy {
            license_class: manifest
                .license_class
                .unwrap_or_else(|| "Unknown".to_string()),
        });
    }
    None
}

/// Minimal view of the `bundle_manifest.yaml` written by the ruleset client.
///
/// Only the fields the engine needs are read; unknown fields are ignored so
/// the client may extend its manifest without breaking the engine. A missing
/// `allowed_by_policy` defaults to `false` (fail closed).
#[derive(Debug, Deserialize)]
struct CachedManifestView {
    /// Whether the licence policy allowed this bundle at fetch time.
    #[serde(default)]
    allowed_by_policy: bool,

    /// Licence class name recorded at fetch time (for diagnostics).
    #[serde(default)]
    license_class: Option<String>,
}

/// The default ruleset cache root: `<cache_dir>/xzardgz/rulesets`.
///
/// Uses [`dirs::cache_dir`], falling back to `<home>/.cache`, then `.cache`.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::default_cache_root;
///
/// assert!(default_cache_root().ends_with("xzardgz/rulesets"));
/// ```
pub fn default_cache_root() -> PathBuf {
    let base = dirs::cache_dir().unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".cache")
    });
    base.join("xzardgz").join("rulesets")
}

/// Returns `true` when `s` is exactly one normal path component.
fn is_safe_cache_key(s: &str) -> bool {
    let mut comps = Path::new(s).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    )
}

/// Load rules from a cached ruleset directory installed by `xzardgz ruleset sync`.
///
/// Reads `<cache_root>/<source_id>/<commit>/bundle_manifest.yaml`, verifies
/// the manifest's `allowed_by_policy` flag, then loads and namespaces the
/// YAML rule files in that directory (the manifest file itself is skipped).
/// The cache layout is read directly; this module does not depend on the
/// ruleset client.
///
/// # Arguments
///
/// * `source_id` - The source identifier as it appears in the sources manifest.
/// * `commit` - The commit SHA the cache entry was created for.
/// * `cache_root` - Cache root; `None` uses [`default_cache_root`].
///
/// # Returns
///
/// A [`ResolveOutcome`]. When the bundle is absent, unreadable, denied by
/// policy, or the key is unsafe, `rules` is empty and `skipped` holds one
/// [`SkippedRuleset`] with the typed [`RulesetSkipReason`].
///
/// # Errors
///
/// Returns [`SastError`] if a found YAML rule file cannot be read or parsed.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::resolve::{load_cached_ruleset, RulesetSkipReason};
///
/// let dir = tempfile::tempdir().unwrap();
/// let out = load_cached_ruleset("src", "abc", Some(dir.path())).unwrap();
/// assert!(out.rules.is_empty());
/// assert_eq!(out.skipped[0].reason, RulesetSkipReason::NotCached);
/// ```
pub fn load_cached_ruleset(
    source_id: &str,
    commit: &str,
    cache_root: Option<&Path>,
) -> Result<ResolveOutcome, SastError> {
    let skip = |reason: RulesetSkipReason| -> ResolveOutcome {
        let s = SkippedRuleset {
            ruleset_id: source_id.to_string(),
            reason,
        };
        let msg = format!("ruleset '{}' skipped: {}", s.ruleset_id, s.reason);
        warn!(commit = %commit, "{msg}");
        ResolveOutcome {
            rules: Vec::new(),
            skipped: vec![s],
            shadowed: Vec::new(),
            warnings: vec![msg],
        }
    };

    if !is_safe_cache_key(source_id) || !is_safe_cache_key(commit) {
        return Ok(skip(RulesetSkipReason::InvalidCacheKey));
    }

    let root = cache_root
        .map(Path::to_path_buf)
        .unwrap_or_else(default_cache_root);
    let dir = root.join(source_id).join(commit);
    let manifest_path = dir.join(BUNDLE_MANIFEST_FILE);

    if !dir.is_dir() || !manifest_path.is_file() {
        return Ok(skip(RulesetSkipReason::NotCached));
    }

    let manifest: CachedManifestView = match std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|c| serde_yaml::from_str(&c).ok())
    {
        Some(m) => m,
        None => return Ok(skip(RulesetSkipReason::ManifestUnreadable)),
    };

    if !manifest.allowed_by_policy {
        return Ok(skip(RulesetSkipReason::NotAllowedByPolicy {
            license_class: manifest
                .license_class
                .unwrap_or_else(|| "Unknown".to_string()),
        }));
    }

    let rules = load_rules_from_dir(&dir, source_id)?;
    Ok(ResolveOutcome {
        rules,
        skipped: Vec::new(),
        shadowed: Vec::new(),
        warnings: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use tempfile::TempDir;

    use super::*;
    use crate::scanner::sast::rule::{
        ir::{Formula, Leaf},
        metadata::Severity,
    };

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn make_rule(id: &str) -> RuleIr {
        RuleIr {
            id: id.to_string(),
            message: format!("Test rule for {id}"),
            languages: vec!["rust".to_string()],
            severity: Severity::Warning,
            metadata: None,
            formula: Formula::Leaf(Leaf::Pattern("$X".to_string())),
            fix: None,
        }
    }

    fn new_dir() -> TempDir {
        // SAFETY: tempdir creation in tests; failure is unrecoverable test setup.
        TempDir::new().expect("test: failed to create temp dir")
    }

    /// Write a minimal valid YAML rule file into `dir` with the given filename and rule id.
    fn write_rule_yaml(dir: &TempDir, filename: &str, rule_id: &str) {
        let content = format!(
            "rules:\n\
             \x20 - id: {rule_id}\n\
             \x20   message: Test rule generated by resolve tests\n\
             \x20   languages:\n\
             \x20     - regex\n\
             \x20   severity: WARNING\n\
             \x20   pattern-regex: \"TODO\"\n"
        );
        // SAFETY: writing to a just-created temp dir in a test; failure is a test bug.
        std::fs::write(dir.path().join(filename), content)
            .expect("test helper: failed to write rule YAML");
    }

    // -----------------------------------------------------------------------
    // namespace_rule
    // -----------------------------------------------------------------------

    #[test]
    fn test_namespace_rule_produces_correct_namespaced_id() {
        let rule = make_rule("rust-md5");
        let nr = namespace_rule("builtin:crypto", rule);
        assert_eq!(nr.namespaced_id, "builtin:crypto::rust-md5");
        assert_eq!(nr.ruleset_id, "builtin:crypto");
        assert_eq!(nr.rule.id, "rust-md5");
    }

    // -----------------------------------------------------------------------
    // load_builtin_ruleset
    // -----------------------------------------------------------------------

    #[test]
    fn test_load_builtin_ruleset_crypto_returns_at_least_15_rules() {
        let rules = load_builtin_ruleset("builtin:crypto").expect("builtin:crypto should load");
        assert!(
            rules.len() >= 15,
            "expected at least 15 compiled crypto rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_load_builtin_ruleset_security_returns_at_least_10_rules() {
        let rules = load_builtin_ruleset("builtin:security").expect("builtin:security should load");
        assert!(
            rules.len() >= 10,
            "expected at least 10 compiled security rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_load_builtin_ruleset_unknown_id_returns_empty_vec() {
        let rules =
            load_builtin_ruleset("builtin:unknown").expect("unknown id must not return Err");
        assert!(
            rules.is_empty(),
            "expected empty vec for unknown builtin ruleset id"
        );
    }

    // -----------------------------------------------------------------------
    // load_rules_from_dir
    // -----------------------------------------------------------------------

    #[test]
    fn test_load_rules_from_dir_missing_directory_returns_empty() {
        let result = load_rules_from_dir(Path::new("/nonexistent/xzardgz/resolve/test"), "test:ns");
        assert!(
            result.is_ok(),
            "expected Ok for missing dir, got: {result:?}"
        );
        assert!(
            result.expect("already checked is_ok").is_empty(),
            "expected empty vec for missing directory"
        );
    }

    #[test]
    fn test_load_rules_from_dir_with_valid_yaml_returns_rules() {
        let dir = TempDir::new().expect("test: failed to create temp dir");
        write_rule_yaml(&dir, "my_rule.yaml", "my-test-rule");

        let rules =
            load_rules_from_dir(dir.path(), "test:ruleset").expect("should compile valid yaml");
        assert!(!rules.is_empty(), "expected at least one compiled rule");
        assert_eq!(rules[0].ruleset_id, "test:ruleset");
        assert_eq!(rules[0].namespaced_id, "test:ruleset::my-test-rule");
        assert_eq!(rules[0].rule.id, "my-test-rule");
    }

    // -----------------------------------------------------------------------
    // resolve_rules / resolve_rules_in
    // -----------------------------------------------------------------------

    #[test]
    fn test_resolve_rules_with_empty_config_loads_default_builtins() {
        // Clear the env var so we have a deterministic environment.
        temp_env::with_var("XZARDGZ_SAST_RULESET_PATHS", None::<&str>, || {
            let config = ResolveConfig {
                cli_rulesets: vec![],
                cli_ruleset_paths: vec![],
            };
            let rules = resolve_rules(&config).expect("resolve_rules must not fail");
            assert!(
                rules.len() >= 25,
                "expected at least 25 default builtin rules, got {}",
                rules.len()
            );
        });
    }

    #[test]
    fn test_resolve_rules_in_empty_config_and_search_loads_builtins_without_warnings() {
        let out = resolve_rules_in(&ResolveConfig::default(), &SearchPaths::default())
            .expect("resolve must not fail");
        assert!(out.rules.len() >= 25);
        assert!(out.warnings.is_empty());
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn test_resolve_rules_namespacing_produces_distinct_ids_across_rulesets() {
        let config = ResolveConfig {
            cli_rulesets: vec!["builtin:crypto".to_string(), "builtin:security".to_string()],
            cli_ruleset_paths: vec![],
        };
        let out =
            resolve_rules_in(&config, &SearchPaths::default()).expect("resolve must not fail");
        let mut seen: HashSet<String> = HashSet::new();
        for r in &out.rules {
            assert!(
                seen.insert(r.namespaced_id.clone()),
                "duplicate namespaced_id detected: {}",
                r.namespaced_id
            );
        }
    }

    #[test]
    fn test_resolve_rules_in_same_base_id_in_two_rulesets_yields_two_namespaced_ids() {
        let a = new_dir();
        let b = new_dir();
        write_rule_yaml(&a, "r.yaml", "shared-base-id");
        write_rule_yaml(&b, "r.yaml", "shared-base-id");
        let config = ResolveConfig {
            cli_rulesets: vec![],
            cli_ruleset_paths: vec![a.path().to_path_buf(), b.path().to_path_buf()],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("resolve");
        let ids: Vec<&str> = out
            .rules
            .iter()
            .filter(|r| r.rule.id == "shared-base-id")
            .map(|r| r.namespaced_id.as_str())
            .collect();
        assert_eq!(ids.len(), 2, "same level, different rulesets must coexist");
        assert_ne!(ids[0], ids[1]);
        assert!(ids.iter().all(|i| i.ends_with("::shared-base-id")));
        assert!(out.shadowed.is_empty());
    }

    #[test]
    fn test_search_path_precedence_higher_level_wins_for_same_rule_id() {
        let level1 = new_dir();
        let level2 = new_dir();
        let level3 = new_dir();
        write_rule_yaml(&level1, "r.yaml", "dup-rule");
        write_rule_yaml(&level2, "r.yaml", "dup-rule");
        write_rule_yaml(&level3, "r.yaml", "dup-rule");
        let config = ResolveConfig {
            cli_rulesets: vec![],
            cli_ruleset_paths: vec![level1.path().to_path_buf()],
        };
        let search = SearchPaths {
            env_dirs: vec![level2.path().to_path_buf()],
            user_dir: Some(level3.path().to_path_buf()),
            cache_root: None,
        };
        let out = resolve_rules_in(&config, &search).expect("resolve");

        let dups: Vec<&NamespacedRule> = out
            .rules
            .iter()
            .filter(|r| r.rule.id == "dup-rule")
            .collect();
        assert_eq!(dups.len(), 1, "duplicates must not be concatenated");
        assert_eq!(dups[0].ruleset_id, level1.path().to_string_lossy());
        let shadowed_l2 = format!("{}::dup-rule", level2.path().to_string_lossy());
        let shadowed_l3 = format!("{}::dup-rule", level3.path().to_string_lossy());
        assert!(out.shadowed.contains(&shadowed_l2));
        assert!(out.shadowed.contains(&shadowed_l3));
    }

    #[test]
    fn test_search_path_precedence_env_level_beats_user_level() {
        let env_dir = new_dir();
        let user_dir = new_dir();
        write_rule_yaml(&env_dir, "r.yaml", "dup-rule");
        write_rule_yaml(&user_dir, "r.yaml", "dup-rule");
        let search = SearchPaths {
            env_dirs: vec![env_dir.path().to_path_buf()],
            user_dir: Some(user_dir.path().to_path_buf()),
            cache_root: None,
        };
        let out = resolve_rules_in(&ResolveConfig::default(), &search).expect("resolve");
        let dups: Vec<&NamespacedRule> = out
            .rules
            .iter()
            .filter(|r| r.rule.id == "dup-rule")
            .collect();
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].ruleset_id, env_dir.path().to_string_lossy());
    }

    #[test]
    fn test_search_path_precedence_external_rule_shadows_builtin_with_same_id() {
        let builtin = load_builtin_ruleset("builtin:crypto").expect("builtin");
        let builtin_id = builtin[0].rule.id.clone();
        let dir = new_dir();
        write_rule_yaml(&dir, "r.yaml", &builtin_id);
        let config = ResolveConfig {
            cli_rulesets: vec![],
            cli_ruleset_paths: vec![dir.path().to_path_buf()],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("resolve");
        let same: Vec<&NamespacedRule> = out
            .rules
            .iter()
            .filter(|r| r.rule.id == builtin_id)
            .collect();
        assert_eq!(same.len(), 1);
        assert_eq!(same[0].ruleset_id, dir.path().to_string_lossy());
        assert!(
            out.shadowed
                .contains(&format!("builtin:crypto::{builtin_id}"))
        );
    }

    #[test]
    fn test_search_path_precedence_cli_ruleset_path_takes_priority() {
        let dir = new_dir();
        write_rule_yaml(&dir, "priority_rule.yaml", "priority-test-rule");

        let expected_ruleset_id = dir.path().to_string_lossy().into_owned();
        let config = ResolveConfig {
            cli_rulesets: vec![],
            cli_ruleset_paths: vec![dir.path().to_path_buf()],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("resolve");
        let nr = out
            .rules
            .iter()
            .find(|r| r.rule.id == "priority-test-rule")
            .expect("SAFETY: we just wrote this rule; it must appear in results");
        assert_eq!(nr.ruleset_id, expected_ruleset_id);
        assert_eq!(
            nr.namespaced_id,
            format!("{}::priority-test-rule", expected_ruleset_id)
        );
        // Rules from the highest level are listed first.
        assert_eq!(out.rules[0].rule.id, "priority-test-rule");
    }

    #[test]
    fn test_resolve_rules_in_user_dir_rules_suppress_builtin_fallback() {
        let user = new_dir();
        write_rule_yaml(&user, "r.yaml", "only-user-rule");
        let search = SearchPaths {
            env_dirs: vec![],
            user_dir: Some(user.path().to_path_buf()),
            cache_root: None,
        };
        let out = resolve_rules_in(&ResolveConfig::default(), &search).expect("resolve");
        assert_eq!(out.rules.len(), 1);
        assert_eq!(out.rules[0].rule.id, "only-user-rule");
    }

    #[test]
    fn test_resolve_rules_in_missing_user_dir_is_silent_and_loads_builtins() {
        let search = SearchPaths {
            env_dirs: vec![],
            user_dir: Some(PathBuf::from("/nonexistent/xzardgz/user/rulesets")),
            cache_root: None,
        };
        let out = resolve_rules_in(&ResolveConfig::default(), &search).expect("resolve");
        assert!(out.warnings.is_empty());
        assert!(out.rules.len() >= 25);
    }

    #[test]
    fn test_missing_ruleset_path_warns_and_falls_back_to_builtin() {
        let missing = "/nonexistent/xzardgz/ruleset/path";
        let config = ResolveConfig {
            cli_rulesets: vec![missing.to_string()],
            cli_ruleset_paths: vec![],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("must not fail");
        assert!(
            out.warnings.iter().any(|w| w.contains(missing)),
            "expected a warning naming the missing path: {:?}",
            out.warnings
        );
        assert!(out.warnings.iter().any(|w| w.contains("falling back")));
        assert_eq!(
            out.skipped,
            vec![SkippedRuleset {
                ruleset_id: missing.to_string(),
                reason: RulesetSkipReason::PathMissing(PathBuf::from(missing)),
            }]
        );
        assert!(out.rules.len() >= 25, "builtin rules must be loaded");
        assert!(
            out.rules
                .iter()
                .all(|r| r.ruleset_id.starts_with("builtin:"))
        );
    }

    #[test]
    fn test_missing_cli_ruleset_path_warns_and_keeps_builtin_rules() {
        let config = ResolveConfig {
            cli_rulesets: vec![],
            cli_ruleset_paths: vec![PathBuf::from("/nonexistent/xzardgz/ruleset/dir")],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("must not fail");
        assert_eq!(out.skipped.len(), 1);
        assert!(!out.warnings.is_empty());
        assert!(out.rules.len() >= 25);
    }

    #[test]
    fn test_resolve_rules_in_unknown_builtin_id_is_skipped_with_typed_reason() {
        let config = ResolveConfig {
            cli_rulesets: vec!["builtin:nope".to_string()],
            cli_ruleset_paths: vec![],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("resolve");
        assert_eq!(out.skipped[0].reason, RulesetSkipReason::UnknownBuiltin);
        assert!(out.rules.len() >= 25);
    }

    #[test]
    fn test_resolve_rules_in_valid_explicit_ruleset_does_not_fall_back() {
        let config = ResolveConfig {
            cli_rulesets: vec!["builtin:crypto".to_string()],
            cli_ruleset_paths: vec![],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("resolve");
        assert!(out.rules.iter().all(|r| r.ruleset_id == "builtin:crypto"));
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn test_user_rulesets_dir_is_dot_config_under_home() {
        if let Some(home) = dirs::home_dir() {
            assert_eq!(
                user_rulesets_dir(),
                Some(home.join(".config").join("xzardgz").join("rulesets"))
            );
        }
    }

    #[test]
    fn test_search_paths_from_environment_splits_env_var_into_dirs() {
        let joined = std::env::join_paths(["/a/one", "/b/two"]).expect("join_paths");
        temp_env::with_var("XZARDGZ_SAST_RULESET_PATHS", Some(joined), || {
            let sp = SearchPaths::from_environment();
            assert_eq!(
                sp.env_dirs,
                vec![PathBuf::from("/a/one"), PathBuf::from("/b/two")]
            );
        });
    }

    #[test]
    fn test_search_paths_from_environment_without_env_var_has_no_env_dirs() {
        temp_env::with_var("XZARDGZ_SAST_RULESET_PATHS", None::<&str>, || {
            assert!(SearchPaths::from_environment().env_dirs.is_empty());
        });
    }

    // -----------------------------------------------------------------------
    // load_cached_ruleset
    // -----------------------------------------------------------------------

    /// Create `<root>/<source>/<commit>/` with a manifest and one rule file.
    fn make_cache_entry(root: &Path, source: &str, commit: &str, manifest_yaml: &str) -> PathBuf {
        let dir = root.join(source).join(commit);
        // SAFETY: test setup in a tempdir; failure is a test bug.
        std::fs::create_dir_all(&dir).expect("create cache dir");
        std::fs::write(dir.join(BUNDLE_MANIFEST_FILE), manifest_yaml).expect("write manifest");
        std::fs::write(
            dir.join("rule.yaml"),
            "rules:\n  - id: cached-rule\n    message: cached\n    languages:\n      - regex\n    severity: WARNING\n    pattern-regex: \"TODO\"\n",
        )
        .expect("write rule");
        dir
    }

    const ALLOWED_MANIFEST: &str = "source_id: s\nresolved_commit: abc\ndeclared_license: MIT\nobserved_license: null\nlicense_class: Permissive\ncontent_digest: dead\nrule_count: 1\nfetched_at: now\nallowed_by_policy: true\nfuture_field: 7\n";

    #[test]
    fn test_load_cached_ruleset_with_no_cache_returns_not_cached_reason() {
        let root = new_dir();
        let out = load_cached_ruleset("test-source", "0000", Some(root.path())).expect("Ok");
        assert!(out.rules.is_empty());
        assert_eq!(out.skipped.len(), 1);
        assert_eq!(out.skipped[0].reason, RulesetSkipReason::NotCached);
        assert!(!out.warnings.is_empty());
    }

    #[test]
    fn test_load_cached_ruleset_allowed_bundle_loads_rules_and_ignores_unknown_fields() {
        let root = new_dir();
        make_cache_entry(root.path(), "s", "abc", ALLOWED_MANIFEST);
        let out = load_cached_ruleset("s", "abc", Some(root.path())).expect("Ok");
        assert!(out.skipped.is_empty());
        assert_eq!(out.rules.len(), 1);
        assert_eq!(out.rules[0].namespaced_id, "s::cached-rule");
    }

    #[test]
    fn test_load_cached_ruleset_denied_by_policy_returns_typed_reason() {
        let root = new_dir();
        let manifest = ALLOWED_MANIFEST
            .replace("license_class: Permissive", "license_class: StrongCopyleft")
            .replace("allowed_by_policy: true", "allowed_by_policy: false");
        make_cache_entry(root.path(), "s", "abc", &manifest);
        let out = load_cached_ruleset("s", "abc", Some(root.path())).expect("Ok");
        assert!(out.rules.is_empty());
        assert_eq!(
            out.skipped[0].reason,
            RulesetSkipReason::NotAllowedByPolicy {
                license_class: "StrongCopyleft".to_string()
            }
        );
        assert!(out.warnings[0].contains("licence policy"));
    }

    #[test]
    fn test_load_cached_ruleset_missing_policy_flag_fails_closed() {
        let root = new_dir();
        make_cache_entry(root.path(), "s", "abc", "source_id: s\n");
        let out = load_cached_ruleset("s", "abc", Some(root.path())).expect("Ok");
        assert!(out.rules.is_empty());
        assert!(matches!(
            out.skipped[0].reason,
            RulesetSkipReason::NotAllowedByPolicy { .. }
        ));
    }

    #[test]
    fn test_load_cached_ruleset_unreadable_manifest_returns_typed_reason() {
        let root = new_dir();
        make_cache_entry(
            root.path(),
            "s",
            "abc",
            "allowed_by_policy: [not, a, bool]\n",
        );
        let out = load_cached_ruleset("s", "abc", Some(root.path())).expect("Ok");
        assert_eq!(out.skipped[0].reason, RulesetSkipReason::ManifestUnreadable);
    }

    #[test]
    fn test_load_cached_ruleset_path_traversal_key_is_rejected() {
        let root = new_dir();
        let out = load_cached_ruleset("../escape", "abc", Some(root.path())).expect("Ok");
        assert_eq!(out.skipped[0].reason, RulesetSkipReason::InvalidCacheKey);
        let out = load_cached_ruleset("s", "a/b", Some(root.path())).expect("Ok");
        assert_eq!(out.skipped[0].reason, RulesetSkipReason::InvalidCacheKey);
        let out = load_cached_ruleset("", "abc", Some(root.path())).expect("Ok");
        assert_eq!(out.skipped[0].reason, RulesetSkipReason::InvalidCacheKey);
    }

    #[test]
    fn test_default_cache_root_ends_with_xzardgz_rulesets() {
        assert!(default_cache_root().ends_with("xzardgz/rulesets"));
    }

    #[test]
    fn test_load_rules_from_dir_skips_latest_yaml_and_bundle_manifest() {
        let root = new_dir();
        let dir = make_cache_entry(root.path(), "s", "abc", ALLOWED_MANIFEST);
        std::fs::write(
            root.path().join("s").join(LATEST_POINTER_FILE),
            "resolved_commit: abc\nupdated_at: now\n",
        )
        .expect("write latest.yaml");
        let rules = load_rules_from_dir(&root.path().join("s"), "s").expect("must skip metadata");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].namespaced_id, "s::cached-rule");
        assert!(dir.join(BUNDLE_MANIFEST_FILE).is_file());
    }

    #[test]
    fn test_load_rules_from_dir_skips_denied_bundle_directory() {
        let root = new_dir();
        let denied = ALLOWED_MANIFEST
            .replace("license_class: Permissive", "license_class: StrongCopyleft")
            .replace("allowed_by_policy: true", "allowed_by_policy: false");
        let dir = make_cache_entry(root.path(), "denied", "abc", &denied);
        let rules = load_rules_from_dir(&dir, "denied").expect("must not error");
        assert!(rules.is_empty(), "denied bundle must never load");
        // Walking the parent cache directory must also skip the denied subdir.
        let parent_rules = load_rules_from_dir(root.path(), "cache").expect("must not error");
        assert!(parent_rules.is_empty(), "denied subdir must never load");
    }

    #[test]
    fn test_resolve_rules_in_loads_synced_source_by_id_via_latest_pointer() {
        let root = new_dir();
        make_cache_entry(root.path(), "0xdea", "abc123", ALLOWED_MANIFEST);
        std::fs::write(
            root.path().join("0xdea").join(LATEST_POINTER_FILE),
            "resolved_commit: abc123\nbranch: main\nupdated_at: now\n",
        )
        .expect("write latest.yaml");

        let config = ResolveConfig {
            cli_rulesets: vec!["0xdea".to_string()],
            cli_ruleset_paths: vec![],
        };
        let search = SearchPaths {
            env_dirs: vec![],
            user_dir: None,
            cache_root: Some(root.path().to_path_buf()),
        };
        let out = resolve_rules_in(&config, &search).expect("resolve");
        assert!(out.skipped.is_empty(), "{:?}", out.skipped);
        assert_eq!(out.rules.len(), 1);
        assert_eq!(out.rules[0].namespaced_id, "0xdea::cached-rule");
    }

    #[test]
    fn test_resolve_rules_in_skips_denied_synced_source_by_id_with_policy_reason() {
        let root = new_dir();
        let denied = ALLOWED_MANIFEST
            .replace(
                "license_class: Permissive",
                "license_class: NetworkCopyleft",
            )
            .replace("allowed_by_policy: true", "allowed_by_policy: false");
        make_cache_entry(root.path(), "trailofbits", "def456", &denied);
        std::fs::write(
            root.path().join("trailofbits").join(LATEST_POINTER_FILE),
            "resolved_commit: def456\nbranch: main\nupdated_at: now\n",
        )
        .expect("write latest.yaml");

        let config = ResolveConfig {
            cli_rulesets: vec!["trailofbits".to_string()],
            cli_ruleset_paths: vec![],
        };
        let search = SearchPaths {
            env_dirs: vec![],
            user_dir: None,
            cache_root: Some(root.path().to_path_buf()),
        };
        let out = resolve_rules_in(&config, &search).expect("resolve");
        assert_eq!(
            out.skipped,
            vec![SkippedRuleset {
                ruleset_id: "trailofbits".to_string(),
                reason: RulesetSkipReason::NotAllowedByPolicy {
                    license_class: "NetworkCopyleft".to_string(),
                },
            }]
        );
        // Falls back to builtin rather than silently loading denied rules.
        assert!(
            out.rules
                .iter()
                .all(|r| r.ruleset_id.starts_with("builtin:"))
        );
    }

    #[test]
    fn test_resolve_rules_in_cli_ruleset_dir_with_denied_bundle_records_skip_reason() {
        let root = new_dir();
        let denied = ALLOWED_MANIFEST
            .replace("license_class: Permissive", "license_class: Restricted")
            .replace("allowed_by_policy: true", "allowed_by_policy: false");
        let dir = make_cache_entry(root.path(), "cc", "abc", &denied);

        let config = ResolveConfig {
            cli_rulesets: vec![dir.to_string_lossy().into_owned()],
            cli_ruleset_paths: vec![],
        };
        let out = resolve_rules_in(&config, &SearchPaths::default()).expect("resolve");
        assert_eq!(
            out.skipped[0].reason,
            RulesetSkipReason::NotAllowedByPolicy {
                license_class: "Restricted".to_string(),
            }
        );
        assert!(
            out.rules
                .iter()
                .all(|r| r.ruleset_id.starts_with("builtin:"))
        );
    }
}
