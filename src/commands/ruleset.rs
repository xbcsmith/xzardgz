//! Ruleset management command handler.
//!
//! Implements `ruleset list`, `ruleset sync`, `ruleset doctor`, and
//! `ruleset assess` on top of the acquisition layer in
//! [`crate::clients::rulesets`].
//!
//! # Exit-status contract
//!
//! * `sync`: a stale source (HTTP 404, redirect, unreachable host, missing
//!   branch, unreachable pin) or an unimplemented mode (OCI) is reported as a
//!   warning and skipped; the command still succeeds and the remaining
//!   sources are processed. A *rejected* source (traversing `subdir`,
//!   escaping symlink, digest mismatch, invalid configuration) makes the
//!   command return an error after every source has been processed.
//! * `doctor`: staleness and licence problems are warnings; only
//!   configuration errors (an invalid source entry or a malformed manifest)
//!   produce an error.
//! * `list` and `assess` report and succeed; `assess` of a skipped source
//!   prints the reason and succeeds.
//!
//! # Execution model
//!
//! Each public `execute_*` function accepts parsed CLI args and a [`Config`]
//! and uses the production fetcher and default cache directory. The matching
//! `execute_*_with` function takes an explicit [`Fetcher`] and cache root so
//! tests can run against local repositories and a temporary cache.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cli::{
    RulesetAssessArgs, RulesetCommands, RulesetDoctorArgs, RulesetListArgs, RulesetSyncArgs,
};
use crate::clients::rulesets::assess::{Census, census_dir};
use crate::clients::rulesets::cache::{list_cached_bundles_in, rulesets_cache_root};
use crate::clients::rulesets::error::AcquisitionError;
use crate::clients::rulesets::fetch::{Fetcher, Git2Fetcher};
use crate::clients::rulesets::license::LicenseDivergence;
use crate::clients::rulesets::source::RulesetSource;
use crate::clients::rulesets::sync::{SyncOptions, SyncReport, SyncStatus, sync_all};
use crate::clients::rulesets::{SourcesManifest, load_manifest};
use crate::config::Config;
use crate::error::{PipelineError, Result};

// ---------------------------------------------------------------------------
// Top-level dispatcher
// ---------------------------------------------------------------------------

/// Execute the `ruleset` command group.
///
/// Loads [`Config`] from the default path (`config.yaml`) and dispatches to
/// the appropriate subcommand handler. Use the `execute_*` functions directly
/// when injecting a configuration for testing.
///
/// # Arguments
///
/// * `command` - Ruleset subcommand variant parsed from the CLI.
///
/// # Errors
///
/// Returns [`PipelineError::Config`] if the configuration file exists but
/// cannot be parsed. See individual `execute_*` functions for further error
/// conditions.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::cli::{RulesetCommands, RulesetListArgs};
/// use xzardgz::commands::ruleset::execute;
///
/// # #[tokio::main]
/// # async fn main() {
/// let args = RulesetListArgs { sources_file: None };
/// execute(RulesetCommands::List(args)).await.unwrap();
/// # }
/// ```
pub async fn execute(command: RulesetCommands) -> Result<()> {
    let config = Config::load()?;
    match command {
        RulesetCommands::List(args) => execute_list(args, &config).await,
        RulesetCommands::Sync(args) => execute_sync(args, &config).await,
        RulesetCommands::Doctor(args) => execute_doctor(args, &config).await,
        RulesetCommands::Assess(args) => execute_assess(args, &config).await,
    }
}

// ---------------------------------------------------------------------------
// Manifest resolution helpers
// ---------------------------------------------------------------------------

/// Resolve the sources manifest file path from CLI args and config fallback.
///
/// Resolution order (first Some wins):
/// 1. `args_file` (explicit `--sources-file` flag)
/// 2. `config_file` (from `config.sast.ruleset_sources_file`)
/// 3. `~/.config/xzardgz/sources.yaml` if the file exists on disk
///
/// Returns `None` when no path is found.
fn resolve_sources_path(
    args_file: Option<&PathBuf>,
    config_file: Option<&PathBuf>,
) -> Option<PathBuf> {
    if let Some(p) = args_file {
        return Some(p.clone());
    }
    if let Some(p) = config_file {
        return Some(p.clone());
    }
    dirs::config_dir()
        .map(|d| d.join("xzardgz").join("sources.yaml"))
        .filter(|p| p.exists())
}

/// Load the manifest from `path`.
///
/// No path, or a path that does not exist, yields an empty manifest with a
/// warning (the command then reports that there is nothing to do). A file
/// that exists but cannot be parsed (malformed YAML, unknown field,
/// non-string source id) is a configuration error and is returned as such.
fn load_manifest_checked(path: Option<PathBuf>) -> Result<SourcesManifest> {
    match path {
        None => {
            tracing::warn!(
                "no sources manifest found; \
                 create one or pass --sources-file"
            );
            Ok(SourcesManifest::new())
        }
        Some(p) if !p.exists() => {
            tracing::warn!(path = %p.display(), "sources manifest does not exist");
            Ok(SourcesManifest::new())
        }
        Some(p) => load_manifest(&p).map_err(|e| {
            PipelineError::Config(format!("invalid sources manifest {}: {e}", p.display()))
        }),
    }
}

/// Production fetcher shared by the public entry points.
fn production_fetcher() -> Arc<dyn Fetcher> {
    Arc::new(Git2Fetcher::new())
}

/// Shorten a commit pin for display.
fn short(pin: &str) -> &str {
    pin.get(..12).unwrap_or(pin)
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

/// Execute `ruleset list`.
///
/// Prints two tables:
///
/// 1. **Installed rulesets**: every bundle found in the cache with its id,
///    pin, rule count, licence class, policy verdict, source kind, and
///    whether it is the latest synced commit.
/// 2. **Manifest sources**: every source in the sources manifest with its
///    enabled state, declared licence, and URL, plus whether a bundle is
///    installed for it.
///
/// Builtin rulesets (`builtin:crypto`, `builtin:security`) are embedded in
/// the scanner and are deliberately not enumerated here, because the
/// acquisition layer may not depend on the scanner. They are documented in
/// `docs/how-to/supply_sast_rulesets.md`.
///
/// # Arguments
///
/// * `args` - Parsed CLI arguments for `ruleset list`.
/// * `config` - Loaded pipeline configuration.
///
/// # Errors
///
/// Returns [`PipelineError::Config`] when the manifest file exists but is
/// invalid. A missing manifest is not an error.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::cli::RulesetListArgs;
/// use xzardgz::commands::ruleset::execute_list;
/// use xzardgz::config::Config;
///
/// # #[tokio::main]
/// # async fn main() {
/// let args = RulesetListArgs { sources_file: None };
/// let config = Config::default();
/// execute_list(args, &config).await.unwrap();
/// # }
/// ```
pub async fn execute_list(args: RulesetListArgs, config: &Config) -> Result<()> {
    execute_list_in(args, config, &rulesets_cache_root()).await
}

/// Like [`execute_list`] with an explicit cache root.
///
/// # Errors
///
/// Same as [`execute_list`].
pub async fn execute_list_in(
    args: RulesetListArgs,
    config: &Config,
    cache_root: &Path,
) -> Result<()> {
    let path = resolve_sources_path(
        args.sources_file.as_ref(),
        config.sast.ruleset_sources_file.as_ref(),
    );
    let manifest = load_manifest_checked(path)?;
    let bundles = list_cached_bundles_in(cache_root);

    if bundles.is_empty() {
        println!("no installed rulesets (run `xzardgz ruleset sync`)");
    } else {
        println!("Installed rulesets:");
        println!(
            "{:<20} {:<13} {:>6}  {:<16} {:<8} {:<5} {:<7} LICENCE",
            "SOURCE_ID", "PIN", "RULES", "CLASS", "POLICY", "KIND", "LATEST"
        );
        for b in &bundles {
            let m = &b.manifest;
            println!(
                "{:<20} {:<13} {:>6}  {:<16} {:<8} {:<5} {:<7} {}",
                b.source_id,
                short(&b.commit),
                m.rule_count,
                format!("{:?}", m.license_class),
                m.license_class.policy_verdict(),
                m.source_kind.as_deref().unwrap_or("-"),
                if b.is_latest { "yes" } else { "no" },
                m.observed_license.as_deref().unwrap_or("none observed"),
            );
        }
    }

    if manifest.is_empty() {
        println!("no ruleset sources found");
    } else {
        println!();
        println!("Manifest sources:");
        println!(
            "{:<20} {:<8} {:<10} {:<20} URL",
            "SOURCE_ID", "ENABLED", "INSTALLED", "DECLARED"
        );
        println!("{}", "-".repeat(80));
        for (id, src) in &manifest {
            let installed = bundles.iter().any(|b| &b.source_id == id);
            println!(
                "{:<20} {:<8} {:<10} {:<20} {}",
                id,
                if src.is_ignored() {
                    "ignored"
                } else if src.is_enabled() {
                    "yes"
                } else {
                    "no"
                },
                if installed { "yes" } else { "no" },
                src.license.as_deref().unwrap_or("unknown"),
                src.repository_url,
            );
        }
    }
    println!();
    println!(
        "builtin rulesets (builtin:crypto, builtin:security) are embedded in the binary \
         and are not listed here; see docs/how-to/supply_sast_rulesets.md"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// sync
// ---------------------------------------------------------------------------

/// Render a [`SyncReport`] as display lines.
fn render_report(report: &SyncReport) -> Vec<String> {
    let mut lines = Vec::new();
    match &report.status {
        SyncStatus::Synced {
            manifest,
            cache_hit,
            ..
        } => {
            lines.push(format!(
                "[OK]   {} - pin {} - {} rule(s) - licence {} ({:?}) - {}{}",
                report.source_id,
                short(manifest.resolved_commit.as_deref().unwrap_or("none")),
                manifest.rule_count,
                manifest
                    .observed_license
                    .as_deref()
                    .unwrap_or("none observed"),
                manifest.license_class,
                if manifest.allowed_by_policy {
                    "allowed"
                } else {
                    "DENIED by policy"
                },
                if *cache_hit { " - cache hit" } else { "" },
            ));
        }
        SyncStatus::Skipped { reason } => {
            lines.push(format!("[SKIP] {} - {reason}", report.source_id));
        }
        SyncStatus::Failed { error } => {
            lines.push(format!("[FAIL] {} - {error}", report.source_id));
        }
    }
    for w in &report.warnings {
        lines.push(format!("       warning: {w}"));
    }
    lines
}

/// Execute `ruleset sync`.
///
/// Syncs the named source, or every enabled and non-ignored source, through
/// the pipeline in [`crate::clients::rulesets::sync`]: shallow fetch at the
/// pinned branch, full commit SHA resolution, safe `subdir` and symlink
/// handling, licence observation against the fetched files, deny-by-default
/// policy, and a content-addressed cache entry. A commit that is already
/// cached is not fetched again. Per-source results are printed; stale
/// remotes and unimplemented modes are warnings and never fail the command.
///
/// # Arguments
///
/// * `args` - Parsed CLI arguments for `ruleset sync`.
/// * `config` - Loaded pipeline configuration.
///
/// # Errors
///
/// * [`PipelineError::Sast`] if a requested `source` is not in the manifest,
///   is marked `ignored`, or if one or more sources were rejected.
/// * [`PipelineError::Config`] if the manifest file exists but is invalid.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::cli::RulesetSyncArgs;
/// use xzardgz::commands::ruleset::execute_sync;
/// use xzardgz::config::Config;
///
/// # #[tokio::main]
/// # async fn main() {
/// let args = RulesetSyncArgs { source: None, sources_file: None };
/// let config = Config::default();
/// execute_sync(args, &config).await.unwrap();
/// # }
/// ```
pub async fn execute_sync(args: RulesetSyncArgs, config: &Config) -> Result<()> {
    execute_sync_with(
        args,
        config,
        production_fetcher(),
        SyncOptions::with_default_cache_root(),
    )
    .await
}

/// Like [`execute_sync`] with an injected fetcher and cache options.
///
/// # Errors
///
/// Same as [`execute_sync`].
pub async fn execute_sync_with(
    args: RulesetSyncArgs,
    config: &Config,
    fetcher: Arc<dyn Fetcher>,
    opts: SyncOptions,
) -> Result<()> {
    let path = resolve_sources_path(
        args.sources_file.as_ref(),
        config.sast.ruleset_sources_file.as_ref(),
    );
    let manifest = load_manifest_checked(path)?;
    let only = args.source.clone();

    if only.is_none() && !manifest.values().any(|e| e.is_enabled() && !e.is_ignored()) {
        println!("no enabled sources found; set enabled: true in your sources.yaml");
        return Ok(());
    }

    let reports = tokio::task::spawn_blocking(move || {
        sync_all(&manifest, only.as_deref(), fetcher.as_ref(), &opts)
    })
    .await
    .map_err(|e| PipelineError::Sast(format!("sync task failed: {e}")))?
    .map_err(|e| PipelineError::Sast(e.to_string()))?;

    let mut failed = Vec::new();
    let (mut synced, mut skipped) = (0usize, 0usize);
    for r in &reports {
        for line in render_report(r) {
            println!("{line}");
        }
        match &r.status {
            SyncStatus::Synced { .. } => synced += 1,
            SyncStatus::Skipped { .. } => skipped += 1,
            SyncStatus::Failed { .. } => failed.push(r.source_id.clone()),
        }
    }
    println!(
        "sync complete: {synced} synced, {skipped} skipped, {} rejected",
        failed.len()
    );
    if failed.is_empty() {
        Ok(())
    } else {
        Err(PipelineError::Sast(format!(
            "{} source(s) rejected: {}",
            failed.len(),
            failed.join(", ")
        )))
    }
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

/// Execute `ruleset doctor`.
///
/// Validates without scanning:
///
/// * **Configuration** (errors): every entry must convert to a valid source
///   (safe id, `https`/`ssh`/`file`/local URL for git, non-empty branch,
///   40-hex `repository_commit`, safe `subdir`, valid `digest` for url
///   sources).
/// * **Reachability** (warnings): for each enabled, non-ignored source the
///   remote is contacted: git sources via `ls-remote` (host reachable and the
///   branch exists), url sources via a download (404, redirect). OCI sources
///   warn that they are not implemented.
/// * **Licence divergence** (warnings): for every installed bundle of a
///   source, the declared licence in the manifest is compared with the
///   observed licence recorded at sync time; denied bundles are listed.
///
/// # Arguments
///
/// * `args` - Parsed CLI arguments for `ruleset doctor`.
/// * `config` - Loaded pipeline configuration.
///
/// # Errors
///
/// Returns [`PipelineError::Config`] only for configuration errors (a
/// malformed manifest or one or more invalid entries). Staleness and licence
/// findings never produce an error.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::cli::RulesetDoctorArgs;
/// use xzardgz::commands::ruleset::execute_doctor;
/// use xzardgz::config::Config;
///
/// # #[tokio::main]
/// # async fn main() {
/// let args = RulesetDoctorArgs { sources_file: None };
/// let config = Config::default();
/// execute_doctor(args, &config).await.unwrap();
/// # }
/// ```
pub async fn execute_doctor(args: RulesetDoctorArgs, config: &Config) -> Result<()> {
    execute_doctor_with(args, config, production_fetcher(), &rulesets_cache_root()).await
}

/// Like [`execute_doctor`] with an injected fetcher and cache root.
///
/// # Errors
///
/// Same as [`execute_doctor`].
pub async fn execute_doctor_with(
    args: RulesetDoctorArgs,
    config: &Config,
    fetcher: Arc<dyn Fetcher>,
    cache_root: &Path,
) -> Result<()> {
    let path = resolve_sources_path(
        args.sources_file.as_ref(),
        config.sast.ruleset_sources_file.as_ref(),
    );
    let manifest = load_manifest_checked(path)?;
    if manifest.is_empty() {
        println!("no ruleset sources to validate");
        return Ok(());
    }

    let bundles = list_cached_bundles_in(cache_root);
    let mut config_errors = 0usize;
    let mut warnings = 0usize;

    for (id, entry) in &manifest {
        let source = match entry.to_source(id) {
            Ok(s) => s,
            Err(e) => {
                println!("[ERROR] {id}: {e}");
                config_errors += 1;
                continue;
            }
        };

        if entry.is_enabled() && !entry.is_ignored() {
            let id_owned = id.clone();
            let f = Arc::clone(&fetcher);
            let probe = source.clone();
            let outcome =
                tokio::task::spawn_blocking(move || probe_source(&id_owned, &probe, f.as_ref()))
                    .await
                    .map_err(|e| PipelineError::Sast(format!("doctor task failed: {e}")))?;
            match outcome {
                Ok(msg) => println!("[OK]    {id}: {msg}"),
                Err(e) => {
                    println!("[WARN]  {id}: {e}");
                    warnings += 1;
                }
            }
        } else {
            println!("[SKIP]  {id}: disabled or ignored; not contacted");
        }

        for b in bundles.iter().filter(|b| &b.source_id == id) {
            let divergence = LicenseDivergence::detect(
                entry.license.as_deref(),
                b.manifest.observed_license.as_deref(),
            );
            if let Some(d) = divergence {
                println!("[WARN]  {id}@{}: licence divergence: {d}", short(&b.commit));
                warnings += 1;
            }
            if !b.manifest.allowed_by_policy {
                println!(
                    "[WARN]  {id}@{}: denied by licence policy (class {:?}); it will not load",
                    short(&b.commit),
                    b.manifest.license_class
                );
                warnings += 1;
            }
        }
    }

    println!(
        "doctor: {} source(s) checked, {config_errors} configuration error(s), {warnings} warning(s)",
        manifest.len()
    );
    if config_errors > 0 {
        return Err(PipelineError::Config(format!(
            "{config_errors} invalid source entr{} in the sources manifest",
            if config_errors == 1 { "y" } else { "ies" }
        )));
    }
    Ok(())
}

/// Contact a source's remote and describe the result.
fn probe_source(
    id: &str,
    source: &RulesetSource,
    fetcher: &dyn Fetcher,
) -> std::result::Result<String, AcquisitionError> {
    match source {
        RulesetSource::Git { url, branch, .. } => {
            let tip = fetcher.resolve_git_ref(id, url, branch)?;
            Ok(format!(
                "reachable; branch '{branch}' is at {}",
                short(&tip)
            ))
        }
        RulesetSource::Url { url, digest } => {
            let body = fetcher.fetch_url(url)?;
            let actual: String = {
                use sha2::{Digest, Sha256};
                Sha256::digest(&body)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            };
            if actual == digest.as_hex() {
                Ok("reachable; digest matches".to_string())
            } else {
                Err(AcquisitionError::DigestMismatch {
                    source_id: id.to_string(),
                    expected: digest.as_hex().to_string(),
                    actual,
                })
            }
        }
        RulesetSource::Oci { reference, .. } => Err(AcquisitionError::NotImplemented {
            what: format!("OCI source '{reference}'"),
        }),
        RulesetSource::Path(p) => Ok(format!("local path {}", p.display())),
    }
}

// ---------------------------------------------------------------------------
// assess
// ---------------------------------------------------------------------------

/// Print a [`Census`] as an indented block.
fn print_census(c: &Census) {
    println!("  rule files           : {}", c.rule_files);
    println!("  rules                : {}", c.rules);
    println!("  unparseable files    : {}", c.unparseable_files);
    println!("  likely supported     : {}", c.likely_supported);
    println!("  likely gated         : {}", c.likely_gated);
    println!("  (approximation: search-mode rules in rust/regex/generic count as supported;");
    println!("   the engine's compile step is the authoritative gate)");
    let table = |title: &str, map: &std::collections::BTreeMap<String, usize>| {
        if map.is_empty() {
            return;
        }
        println!("  {title}:");
        let mut rows: Vec<(&String, &usize)> = map.iter().collect();
        rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for (k, v) in rows {
            println!("    {k:<28} {v}");
        }
    };
    table("languages", &c.languages);
    table("modes", &c.modes);
    table("constructs (rules using each)", &c.constructs);
}

/// Execute `ruleset assess`.
///
/// Syncs the named source (reusing the cache when the commit is already
/// installed), then reports the licence outcome and a rule census computed
/// from `serde_yaml::Value` alone: rule count, language histogram, `mode`
/// histogram (`taint`, `join`, `search`), per-construct rule counts
/// (`pattern-either`, `pattern-inside`, ...), and an approximate
/// supported/gated split.
///
/// **Deviation from the plan:** the plan says `assess` runs the Phase 1
/// parser. That parser lives in the scanner, which the acquisition layer must
/// not import, so the split here is an approximation and is labelled as such.
/// The engine's compile step remains the authoritative gate.
///
/// # Arguments
///
/// * `args` - Parsed CLI arguments for `ruleset assess`.
/// * `config` - Loaded pipeline configuration.
///
/// # Errors
///
/// Returns [`PipelineError::Sast`] if the source is not in the manifest or
/// was rejected during the fetch; a skipped (stale) source prints its reason
/// and succeeds.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::cli::RulesetAssessArgs;
/// use xzardgz::commands::ruleset::execute_assess;
/// use xzardgz::config::Config;
///
/// # #[tokio::main]
/// # async fn main() {
/// let args = RulesetAssessArgs {
///     source: "hashicorp".to_string(),
///     sources_file: None,
/// };
/// let config = Config::default();
/// execute_assess(args, &config).await.unwrap();
/// # }
/// ```
pub async fn execute_assess(args: RulesetAssessArgs, config: &Config) -> Result<()> {
    execute_assess_with(
        args,
        config,
        production_fetcher(),
        SyncOptions::with_default_cache_root(),
    )
    .await
}

/// Like [`execute_assess`] with an injected fetcher and cache options.
///
/// # Errors
///
/// Same as [`execute_assess`].
pub async fn execute_assess_with(
    args: RulesetAssessArgs,
    config: &Config,
    fetcher: Arc<dyn Fetcher>,
    opts: SyncOptions,
) -> Result<()> {
    let path = resolve_sources_path(
        args.sources_file.as_ref(),
        config.sast.ruleset_sources_file.as_ref(),
    );
    let manifest = load_manifest_checked(path)?;
    let source_id = args.source.clone();
    if !manifest.contains_key(&source_id) {
        return Err(PipelineError::Sast(format!(
            "source '{source_id}' not found in manifest; \
             run `ruleset list` to see available sources"
        )));
    }
    let entry = manifest[&source_id].clone();

    let id_for_task = source_id.clone();
    let mut reports = tokio::task::spawn_blocking(move || {
        sync_all(&manifest, Some(&id_for_task), fetcher.as_ref(), &opts)
    })
    .await
    .map_err(|e| PipelineError::Sast(format!("assess task failed: {e}")))?
    .map_err(|e| PipelineError::Sast(e.to_string()))?;
    let report = reports
        .pop()
        .ok_or_else(|| PipelineError::Sast("assess produced no report".to_string()))?;

    println!("assess: {source_id}");
    println!("  description : {}", entry.description);
    println!("  url         : {}", entry.repository_url);
    println!(
        "  branch      : {}",
        entry.repository_branch.as_deref().unwrap_or("(none)")
    );
    println!(
        "  declared    : {}",
        entry.license.as_deref().unwrap_or("unknown")
    );
    for line in render_report(&report) {
        println!("{line}");
    }
    match &report.status {
        SyncStatus::Synced {
            manifest,
            cache_dir,
            ..
        } => {
            println!("  cache dir   : {}", cache_dir.display());
            println!(
                "  observed    : {} ({:?}, {})",
                manifest.observed_license.as_deref().unwrap_or("none"),
                manifest.license_class,
                manifest.license_class.policy_verdict()
            );
            print_census(&census_dir(cache_dir));
            Ok(())
        }
        SyncStatus::Skipped { .. } => Ok(()),
        SyncStatus::Failed { error } => Err(PipelineError::Sast(format!(
            "assess of '{source_id}' failed: {error}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::rulesets::fetch::{MockFetcher, ScriptedFailure};
    use crate::clients::rulesets::testing::TestRepo;
    use std::io::Write;
    use tempfile::{NamedTempFile, TempDir};

    const MIT: &str =
        "MIT License\n\nPermission is hereby granted, free of charge, to any person\n";
    const RULE: &str = "rules:\n  - id: r1\n    message: m\n    languages: [rust]\n    severity: WARNING\n    pattern: foo()\n  - id: r2\n    message: m\n    languages: [java]\n    severity: WARNING\n    mode: taint\n";

    fn tmp() -> TempDir {
        // SAFETY: test setup; failure is unrecoverable.
        tempfile::tempdir().expect("tempdir")
    }

    fn write_yaml(yaml: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().expect("tempfile creation must succeed");
        f.write_all(yaml.as_bytes()).expect("write must succeed");
        f
    }

    /// A disabled https source: never contacted.
    fn disabled_sources() -> NamedTempFile {
        write_yaml(
            "example:\n  description: \"Example rules\"\n  repository_url: \"https://github.com/example/rules\"\n  repository_branch: \"main\"\n  license: \"MIT\"\n  enabled: false\n",
        )
    }

    fn local_repo(dir: &Path) -> (TestRepo, String) {
        let repo = TestRepo::init(dir, "main").expect("init");
        let sha = repo
            .commit(&[("LICENSE", MIT), ("rules/a.yaml", RULE)], "init")
            .expect("commit");
        (repo, sha)
    }

    fn sources_for(repo: &TestRepo, extra: &str) -> NamedTempFile {
        write_yaml(&format!(
            "local:\n  description: local\n  repository_url: \"{}\"\n  repository_branch: main\n  license: MIT\n  enabled: true\n{extra}",
            repo.url()
        ))
    }

    fn mock() -> Arc<MockFetcher<Git2Fetcher>> {
        Arc::new(MockFetcher::new(Git2Fetcher::new()))
    }

    fn sync_args(file: &NamedTempFile, source: Option<&str>) -> RulesetSyncArgs {
        RulesetSyncArgs {
            source: source.map(str::to_string),
            sources_file: Some(file.path().to_path_buf()),
        }
    }

    // ------------------------------------------------------------------
    // list
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn test_execute_list_with_missing_sources_file_returns_ok() {
        let cache = tmp();
        let args = RulesetListArgs {
            sources_file: Some(PathBuf::from(
                "/tmp/xzardgz_test_missing_list_sources_8675309.yaml",
            )),
        };
        let result = execute_list_in(args, &Config::default(), cache.path()).await;
        assert!(result.is_ok(), "got: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_execute_list_with_valid_sources_file_returns_ok() {
        let cache = tmp();
        let file = disabled_sources();
        let args = RulesetListArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        assert!(
            execute_list_in(args, &Config::default(), cache.path())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_execute_list_with_unquoted_hex_key_returns_config_error() {
        let cache = tmp();
        let file = write_yaml("0xdea:\n  repository_url: https://example.com\n");
        let args = RulesetListArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        let err = execute_list_in(args, &Config::default(), cache.path())
            .await
            .expect_err("malformed manifest is a config error");
        assert!(matches!(err, PipelineError::Config(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_execute_list_shows_installed_bundles_after_sync() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = sources_for(&repo, "");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        execute_sync_with(sync_args(&file, None), &Config::default(), mock(), opts)
            .await
            .expect("sync");
        let bundles = list_cached_bundles_in(cache.path());
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].manifest.rule_count, 2);
        let args = RulesetListArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        assert!(
            execute_list_in(args, &Config::default(), cache.path())
                .await
                .is_ok()
        );
    }

    // ------------------------------------------------------------------
    // sync
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn test_execute_sync_with_no_enabled_sources_returns_ok_without_fetching() {
        let cache = tmp();
        let file = disabled_sources();
        let fetcher = mock();
        let opts = SyncOptions::new(cache.path().to_path_buf());
        execute_sync_with(
            sync_args(&file, None),
            &Config::default(),
            fetcher.clone(),
            opts,
        )
        .await
        .expect("ok");
        assert_eq!(fetcher.total_operations(), 0);
    }

    #[tokio::test]
    async fn test_execute_sync_with_local_repo_installs_bundle_and_second_run_is_cache_hit() {
        let work = tmp();
        let cache = tmp();
        let (repo, sha) = local_repo(&work.path().join("repo"));
        let file = sources_for(&repo, "");
        let fetcher = mock();
        for _ in 0..2 {
            let opts = SyncOptions::new(cache.path().to_path_buf());
            execute_sync_with(
                sync_args(&file, None),
                &Config::default(),
                fetcher.clone(),
                opts,
            )
            .await
            .expect("sync");
        }
        assert_eq!(fetcher.fetch_git_count(), 1);
        assert!(
            cache
                .path()
                .join("local")
                .join(&sha)
                .join("bundle_manifest.yaml")
                .is_file()
        );
    }

    #[tokio::test]
    async fn test_execute_sync_with_named_source_returns_ok() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = sources_for(&repo, "");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let result = execute_sync_with(
            sync_args(&file, Some("local")),
            &Config::default(),
            mock(),
            opts,
        )
        .await;
        assert!(result.is_ok(), "got {:?}", result.err());
    }

    #[tokio::test]
    async fn test_execute_sync_with_nonexistent_named_source_returns_err() {
        let cache = tmp();
        let file = disabled_sources();
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let result = execute_sync_with(
            sync_args(&file, Some("does-not-exist")),
            &Config::default(),
            mock(),
            opts,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_execute_sync_with_stale_source_warns_and_still_succeeds() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = write_yaml(&format!(
            "a-missing-branch:\n  repository_url: \"{0}\"\n  repository_branch: nope\n  enabled: true\nb-404:\n  repository_url: \"https://example.com/gone\"\n  repository_branch: main\n  enabled: true\nc-good:\n  repository_url: \"{0}\"\n  repository_branch: main\n  license: MIT\n  enabled: true\nd-oci:\n  repository_url: registry.example.com/rules:v1\n  kind: oci\n  enabled: true\n",
            repo.url()
        ));
        let fetcher = Arc::new(
            MockFetcher::new(Git2Fetcher::new())
                .fail_url("https://example.com/gone", ScriptedFailure::NotFound(404)),
        );
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let result =
            execute_sync_with(sync_args(&file, None), &Config::default(), fetcher, opts).await;
        assert!(
            result.is_ok(),
            "stale sources must not fail the command: {:?}",
            result.err()
        );
        assert_eq!(
            list_cached_bundles_in(cache.path()).len(),
            1,
            "good source still synced"
        );
    }

    #[tokio::test]
    async fn test_execute_sync_with_traversing_subdir_returns_err_after_processing_others() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = write_yaml(&format!(
            "a-bad:\n  repository_url: \"{0}\"\n  repository_branch: main\n  subdir: \"../x\"\n  enabled: true\nb-good:\n  repository_url: \"{0}\"\n  repository_branch: main\n  license: MIT\n  enabled: true\n",
            repo.url()
        ));
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let err = execute_sync_with(sync_args(&file, None), &Config::default(), mock(), opts)
            .await
            .expect_err("rejected source must surface");
        assert!(err.to_string().contains("a-bad"), "got {err}");
        assert_eq!(
            list_cached_bundles_in(cache.path()).len(),
            1,
            "b-good still synced"
        );
    }

    #[tokio::test]
    async fn test_execute_sync_with_denied_licence_succeeds_and_records_denied_bundle() {
        let work = tmp();
        let cache = tmp();
        let repo = TestRepo::init(&work.path().join("repo"), "main").expect("init");
        repo.commit(
            &[
                ("LICENSE", "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n"),
                ("r.yaml", RULE),
            ],
            "init",
        )
        .expect("commit");
        let file = sources_for(&repo, "");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        execute_sync_with(sync_args(&file, None), &Config::default(), mock(), opts)
            .await
            .expect("denied licence is not a command failure");
        let bundles = list_cached_bundles_in(cache.path());
        assert!(!bundles[0].manifest.allowed_by_policy);
    }

    // ------------------------------------------------------------------
    // doctor
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn test_execute_doctor_with_missing_sources_file_returns_ok() {
        let cache = tmp();
        let args = RulesetDoctorArgs {
            sources_file: Some(PathBuf::from(
                "/tmp/xzardgz_test_missing_doctor_sources_8675309.yaml",
            )),
        };
        let result = execute_doctor_with(args, &Config::default(), mock(), cache.path()).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_execute_doctor_with_valid_disabled_sources_does_not_contact_network() {
        let cache = tmp();
        let file = disabled_sources();
        let fetcher = mock();
        let args = RulesetDoctorArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        execute_doctor_with(args, &Config::default(), fetcher.clone(), cache.path())
            .await
            .expect("ok");
        assert_eq!(fetcher.total_operations(), 0);
    }

    #[tokio::test]
    async fn test_execute_doctor_with_reachable_local_repo_succeeds_and_resolves_branch() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = sources_for(&repo, "");
        let fetcher = mock();
        let args = RulesetDoctorArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        execute_doctor_with(args, &Config::default(), fetcher.clone(), cache.path())
            .await
            .expect("ok");
        assert_eq!(fetcher.resolve_count(), 1);
        assert_eq!(fetcher.fetch_git_count(), 0, "doctor never clones");
    }

    #[tokio::test]
    async fn test_execute_doctor_with_missing_branch_warns_but_succeeds() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = write_yaml(&format!(
            "x:\n  repository_url: \"{}\"\n  repository_branch: nope\n  enabled: true\n",
            repo.url()
        ));
        let args = RulesetDoctorArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        let result = execute_doctor_with(args, &Config::default(), mock(), cache.path()).await;
        assert!(result.is_ok(), "staleness is a warning: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_execute_doctor_with_http_url_returns_config_error() {
        let cache = tmp();
        let file = write_yaml(
            "x:\n  repository_url: http://example.com/r\n  repository_branch: main\n  enabled: true\n",
        );
        let args = RulesetDoctorArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        let err = execute_doctor_with(args, &Config::default(), mock(), cache.path())
            .await
            .expect_err("config error");
        assert!(matches!(err, PipelineError::Config(_)));
    }

    #[tokio::test]
    async fn test_execute_doctor_with_bad_pinned_commit_returns_config_error() {
        let cache = tmp();
        let file = write_yaml(
            "x:\n  repository_url: https://example.com/r\n  repository_branch: main\n  repository_commit: abc123\n",
        );
        let args = RulesetDoctorArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        assert!(
            execute_doctor_with(args, &Config::default(), mock(), cache.path())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_execute_doctor_with_unreachable_scripted_host_warns_but_succeeds() {
        let cache = tmp();
        let file = write_yaml(
            "x:\n  repository_url: https://example.com/r\n  repository_branch: main\n  enabled: true\n",
        );
        let fetcher = Arc::new(MockFetcher::new(Git2Fetcher::new()).fail_url(
            "https://example.com/r",
            ScriptedFailure::Unreachable("dns".into()),
        ));
        let args = RulesetDoctorArgs {
            sources_file: Some(file.path().to_path_buf()),
        };
        assert!(
            execute_doctor_with(args, &Config::default(), fetcher, cache.path())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_execute_doctor_reports_divergence_for_cached_bundle_without_failing() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        // First sync with declared MIT (matches), then doctor with a manifest
        // that now declares GPL-3.0: divergence is a warning.
        let file = sources_for(&repo, "");
        let opts = SyncOptions::new(cache.path().to_path_buf());
        execute_sync_with(sync_args(&file, None), &Config::default(), mock(), opts)
            .await
            .expect("sync");
        let changed = write_yaml(&format!(
            "local:\n  repository_url: \"{}\"\n  repository_branch: main\n  license: GPL-3.0\n  enabled: true\n",
            repo.url()
        ));
        let args = RulesetDoctorArgs {
            sources_file: Some(changed.path().to_path_buf()),
        };
        assert!(
            execute_doctor_with(args, &Config::default(), mock(), cache.path())
                .await
                .is_ok()
        );
    }

    // ------------------------------------------------------------------
    // assess
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn test_execute_assess_with_nonexistent_source_id_returns_err() {
        let cache = tmp();
        let file = disabled_sources();
        let args = RulesetAssessArgs {
            source: "nonexistent-source-id".to_string(),
            sources_file: Some(file.path().to_path_buf()),
        };
        let opts = SyncOptions::new(cache.path().to_path_buf());
        let err = execute_assess_with(args, &Config::default(), mock(), opts)
            .await
            .expect_err("missing source");
        assert!(err.to_string().contains("nonexistent-source-id"));
    }

    #[tokio::test]
    async fn test_execute_assess_with_local_repo_succeeds_and_uses_cache() {
        let work = tmp();
        let cache = tmp();
        let (repo, _sha) = local_repo(&work.path().join("repo"));
        let file = sources_for(&repo, "");
        let fetcher = mock();
        for _ in 0..2 {
            let args = RulesetAssessArgs {
                source: "local".to_string(),
                sources_file: Some(file.path().to_path_buf()),
            };
            let opts = SyncOptions::new(cache.path().to_path_buf());
            execute_assess_with(args, &Config::default(), fetcher.clone(), opts)
                .await
                .expect("assess");
        }
        assert_eq!(
            fetcher.fetch_git_count(),
            1,
            "second assess reuses the cache"
        );
    }

    #[tokio::test]
    async fn test_execute_assess_with_stale_source_prints_reason_and_succeeds() {
        let cache = tmp();
        let file = write_yaml(
            "x:\n  repository_url: https://example.com/gone\n  repository_branch: main\n",
        );
        let fetcher = Arc::new(
            MockFetcher::new(Git2Fetcher::new())
                .fail_url("https://example.com/gone", ScriptedFailure::NotFound(404)),
        );
        let args = RulesetAssessArgs {
            source: "x".to_string(),
            sources_file: Some(file.path().to_path_buf()),
        };
        let opts = SyncOptions::new(cache.path().to_path_buf());
        assert!(
            execute_assess_with(args, &Config::default(), fetcher, opts)
                .await
                .is_ok()
        );
    }

    #[test]
    fn test_render_report_skipped_contains_reason_and_skip_marker() {
        let r = SyncReport {
            source_id: "s".to_string(),
            status: SyncStatus::Skipped {
                reason: AcquisitionError::NotFound {
                    url: "https://x".into(),
                    status: 404,
                },
            },
            warnings: vec![],
        };
        let lines = render_report(&r);
        assert!(lines[0].starts_with("[SKIP]"));
        assert!(lines[0].contains("404"));
    }

    #[test]
    fn test_short_truncates_to_twelve_characters() {
        assert_eq!(short("0123456789abcdef"), "0123456789ab");
        assert_eq!(short("abc"), "abc");
    }
}
