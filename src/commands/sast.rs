//! SAST security scan command handler.
//!
//! Implements the `xzardgz sast scan` subcommand. The entry point is
//! [`execute`], which loads configuration and delegates to [`execute_with`].
//! Use [`execute_with`] directly in tests or programmatic callers that supply
//! a pre-built [`Config`].
//!
//! # Execution flow
//!
//! 1. Merge CLI rulesets with project configuration to build a [`ResolveConfig`].
//! 2. Resolve rules via [`resolve_rules_in`] (embedded and/or filesystem
//!    sources); warnings about skipped sources are logged to stderr.
//! 3. Configure and initialise [`SastEngine`].
//! 4. Run `engine.scan(root)`.
//! 5. Rules are loaded into the engine under their namespaced id, so every
//!    match already carries `<ruleset_id>::<rule_id>`; the ruleset id is then
//!    stamped on each match.
//! 6. Filter by severity threshold, then cap at `max_findings`.
//! 7. Serialise and write output (stdout or file).
//! 8. Log a one-line summary via `tracing::info!`.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use crate::cli::{SastCommands, SastOutputFormat, SastScanArgs};
use crate::config::Config;
use crate::error::{PipelineError, Result};
use crate::scanner::sast::config::SastEngineConfig;
use crate::scanner::sast::output::cyclonedx::render_cyclonedx;
use crate::scanner::sast::output::sarif::render_sarif;
use crate::scanner::sast::rule::metadata::Severity;
use crate::scanner::sast::rule::resolve::{ResolveConfig, SearchPaths, resolve_rules_in};
use crate::scanner::sast::{SastEngine, SastScanReport};

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Execute the SAST command group.
///
/// Loads [`Config`] from the default path (`config.yaml`) and dispatches to
/// the appropriate subcommand handler. Use [`execute_with`] when you need to
/// inject a configuration for testing or programmatic use.
///
/// # Arguments
///
/// * `command` - SAST subcommand variant parsed from the CLI.
///
/// # Errors
///
/// Returns [`PipelineError::Config`] if the configuration file exists but
/// cannot be parsed. See [`execute_with`] for further error conditions.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::cli::{SastCommands, SastOutputFormat, SastScanArgs, SastSeverityArg};
/// use xzardgz::commands::sast::execute;
///
/// # #[tokio::main]
/// # async fn main() {
/// let args = SastScanArgs {
///     path: std::path::PathBuf::from("."),
///     ruleset: vec![],
///     ruleset_path: vec![],
///     format: SastOutputFormat::Json,
///     output: None,
///     jobs: 0,
///     severity: SastSeverityArg::Warning,
/// };
/// // execute(SastCommands::Scan(args)).await.unwrap();
/// # }
/// ```
pub async fn execute(command: SastCommands) -> Result<()> {
    let config = Config::load()?;
    match command {
        SastCommands::Scan(args) => execute_with(args, config),
    }
}

/// Execute the SAST scan subcommand with an explicit configuration.
///
/// Writes to stdout unless `args.output` is set. This is a thin wrapper over
/// [`execute_with_writer`].
///
/// # Arguments
///
/// * `args` - Parsed CLI arguments for the `sast scan` subcommand.
/// * `config` - Fully-loaded pipeline configuration.
///
/// # Errors
///
/// Returns [`PipelineError::Scanner`] if rule resolution or the SAST engine
/// encounters a hard error. Returns [`PipelineError::Io`] if the output file
/// cannot be written. Returns [`PipelineError::Sast`] if output serialisation
/// fails.
///
/// # Examples
///
/// ```no_run
/// use std::path::PathBuf;
/// use xzardgz::cli::{SastOutputFormat, SastScanArgs, SastSeverityArg};
/// use xzardgz::commands::sast::execute_with;
/// use xzardgz::config::Config;
///
/// let args = SastScanArgs {
///     path: PathBuf::from("."),
///     ruleset: vec!["builtin:crypto".to_string()],
///     ruleset_path: vec![],
///     format: SastOutputFormat::Json,
///     output: None,
///     jobs: 0,
///     severity: SastSeverityArg::Warning,
/// };
/// let config = Config::default();
/// // execute_with(args, config).unwrap();
/// ```
pub fn execute_with(args: SastScanArgs, config: Config) -> Result<()> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    execute_with_writer(args, config, &mut handle)
}

/// Execute the SAST scan subcommand, writing report output to `out`.
///
/// When `args.output` is `Some`, the report is written to that file and `out`
/// is left untouched. Otherwise the report is written to `out`, which lets
/// tests capture what would be printed to stdout.
///
/// # Arguments
///
/// * `args` - Parsed CLI arguments for the `sast scan` subcommand.
/// * `config` - Fully-loaded pipeline configuration.
/// * `out` - Destination used when no `--output` file is given.
///
/// # Errors
///
/// Same as [`execute_with`].
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use xzardgz::cli::{SastOutputFormat, SastScanArgs, SastSeverityArg};
/// use xzardgz::commands::sast::execute_with_writer;
/// use xzardgz::config::Config;
///
/// let dir = tempfile::tempdir().unwrap();
/// let args = SastScanArgs {
///     path: dir.path().to_path_buf(),
///     ruleset: vec!["builtin:crypto".to_string()],
///     ruleset_path: vec![],
///     format: SastOutputFormat::Json,
///     output: None,
///     jobs: 0,
///     severity: SastSeverityArg::Warning,
/// };
/// let mut buf: Vec<u8> = Vec::new();
/// execute_with_writer(args, Config::default(), &mut buf).unwrap();
/// let findings: serde_json::Value = serde_json::from_slice(&buf).unwrap();
/// assert_eq!(findings, serde_json::json!([]));
/// ```
pub fn execute_with_writer<W: Write>(
    args: SastScanArgs,
    config: Config,
    out: &mut W,
) -> Result<()> {
    // 1. Build ResolveConfig: CLI args take priority over config file.
    let cli_rulesets = if !args.ruleset.is_empty() {
        args.ruleset.clone()
    } else if !config.sast_scan.rulesets.is_empty() {
        config.sast_scan.rulesets.clone()
    } else {
        // resolve_rules_in will fall back to the embedded defaults.
        Vec::new()
    };

    let resolve_config = ResolveConfig {
        cli_rulesets,
        cli_ruleset_paths: args.ruleset_path.clone(),
    };

    // 2. Resolve rules from the four-level search path. Warnings (missing
    //    paths, builtin fallback) are logged by the resolver and echoed to
    //    stderr so a user running without a tracing subscriber still sees them.
    let outcome = resolve_rules_in(&resolve_config, &SearchPaths::from_environment())?;
    for warning in &outcome.warnings {
        eprintln!("warning: {warning}");
    }
    let namespaced_rules = outcome.rules;

    // 3. Lookup table: namespaced id -> ruleset id. Rules are handed to the
    //    engine under their namespaced id so that two rulesets defining the
    //    same base id can never be confused in the results.
    let ruleset_of: HashMap<String, String> = namespaced_rules
        .iter()
        .map(|nr| (nr.namespaced_id.clone(), nr.ruleset_id.clone()))
        .collect();

    // 4. Build engine configuration; allow CLI --jobs to override config.
    let mut engine_config: SastEngineConfig = config.sast.clone();
    if args.jobs > 0 {
        engine_config.jobs = args.jobs;
    }

    // 5. Initialise the engine.
    let mut engine = SastEngine::new(engine_config)?;

    // 6. Load compiled rules into the engine under their namespaced ids.
    let rules = namespaced_rules
        .into_iter()
        .map(|mut nr| {
            nr.rule.id = nr.namespaced_id;
            nr.rule
        })
        .collect();
    engine.with_rules(rules)?;

    // 7. Run the scan.
    let mut report = engine.scan(&args.path)?;

    // 8. Post-process: stamp each match with its ruleset id.
    for m in &mut report.matches {
        if let Some(rs_id) = ruleset_of.get(&m.rule_id) {
            m.ruleset_id = rs_id.clone();
        }
    }

    // 9. Apply severity threshold filter.
    let threshold = args.severity.to_engine();
    report
        .matches
        .retain(|m| severity_passes_threshold(&m.severity, &threshold));

    // 10. Cap total findings at the configured maximum.
    report.matches.truncate(config.sast_scan.max_findings);

    // 11. Serialise and write output.
    write_output(&report, args.format, args.output.as_deref(), out)?;

    // 12. Emit a summary line to the structured log.
    tracing::info!(
        findings = report.matches.len(),
        scanned_files = report.scanned_file_count,
        skipped_files = report.skipped_file_count,
        duration_ms = report.duration_ms,
        "SAST scan complete"
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Severity filtering
// ---------------------------------------------------------------------------

/// Returns `true` when `match_severity` meets or exceeds `threshold`.
///
/// The engine severity scale is `Info < Warning < Error`. The threshold is a
/// typed [`Severity`] (obtained from the validated `--severity` argument via
/// [`SastSeverityArg::to_engine`](crate::cli::SastSeverityArg::to_engine)), so
/// no unrecognised value can reach this function.
///
/// # Arguments
///
/// * `match_severity` - The severity level reported by the matched rule.
/// * `threshold` - Minimum severity to keep.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Severity;
/// use xzardgz::commands::sast::severity_passes_threshold;
///
/// assert!(severity_passes_threshold(&Severity::Error, &Severity::Info));
/// assert!(!severity_passes_threshold(&Severity::Info, &Severity::Warning));
/// ```
pub fn severity_passes_threshold(match_severity: &Severity, threshold: &Severity) -> bool {
    fn rank(s: &Severity) -> u8 {
        match s {
            Severity::Info => 0,
            Severity::Warning => 1,
            Severity::Error => 2,
        }
    }
    rank(match_severity) >= rank(threshold)
}

// ---------------------------------------------------------------------------
// Output projection
// ---------------------------------------------------------------------------

/// Serialise `report` in `format` and write to `output` (or to `out`).
///
/// | `format`                       | Description                                  |
/// |--------------------------------|----------------------------------------------|
/// | [`SastOutputFormat::Sarif`]    | SARIF 2.1.0 JSON via [`render_sarif`]        |
/// | [`SastOutputFormat::Cyclonedx`]| CycloneDX 1.7 BOM JSON via [`render_cyclonedx`] |
/// | [`SastOutputFormat::Json`]     | JSON array of [`SastMatch`] entries          |
///
/// # Arguments
///
/// * `report` - The completed scan report.
/// * `format` - Output format.
/// * `output` - Optional file path; when `None` the content goes to `out`.
/// * `out` - Writer used when `output` is `None` (stdout in production).
///
/// # Errors
///
/// Returns [`PipelineError::Sast`] if JSON serialisation fails.
/// Returns [`PipelineError::Io`] if the file or writer cannot be written.
///
/// # Examples
///
/// ```
/// use xzardgz::cli::SastOutputFormat;
/// use xzardgz::commands::sast::write_output;
/// use xzardgz::scanner::sast::SastScanReport;
///
/// let report = SastScanReport {
///     matches: vec![],
///     skipped_rules: vec![],
///     scanned_file_count: 0,
///     skipped_file_count: 0,
///     parse_error_count: 0,
///     truncated_rule_file_pairs: 0,
///     duration_ms: 0,
/// };
/// let mut buf = Vec::new();
/// write_output(&report, SastOutputFormat::Sarif, None, &mut buf).unwrap();
/// let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
/// assert_eq!(v["version"], "2.1.0");
/// ```
///
/// [`SastMatch`]: crate::scanner::sast::match_model::SastMatch
pub fn write_output<W: Write>(
    report: &SastScanReport,
    format: SastOutputFormat,
    output: Option<&Path>,
    out: &mut W,
) -> Result<()> {
    let content = match format {
        SastOutputFormat::Sarif => {
            let log = render_sarif(report);
            serde_json::to_string_pretty(&log)
                .map_err(|e| PipelineError::Sast(format!("SARIF serialisation failed: {e}")))?
        }
        SastOutputFormat::Cyclonedx => {
            let bom = render_cyclonedx(report);
            serde_json::to_string_pretty(&bom)
                .map_err(|e| PipelineError::Sast(format!("CycloneDX serialisation failed: {e}")))?
        }
        SastOutputFormat::Json => serde_json::to_string_pretty(&report.matches)
            .map_err(|e| PipelineError::Sast(format!("JSON serialisation failed: {e}")))?,
    };

    if let Some(path) = output {
        std::fs::write(path, content.as_bytes())?;
    } else {
        writeln!(out, "{content}")?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::SastSeverityArg;
    use crate::scanner::sast::rule::metadata::Severity;

    fn args_for(path: &Path, format: SastOutputFormat) -> SastScanArgs {
        SastScanArgs {
            path: path.to_path_buf(),
            ruleset: vec!["builtin:crypto".to_string()],
            ruleset_path: vec![],
            format,
            output: None,
            jobs: 0,
            severity: SastSeverityArg::Warning,
        }
    }

    // ------------------------------------------------------------------
    // severity_passes_threshold
    // ------------------------------------------------------------------

    #[test]
    fn test_severity_passes_threshold_info_passes_all_levels() {
        for s in [Severity::Info, Severity::Warning, Severity::Error] {
            assert!(severity_passes_threshold(&s, &Severity::Info));
        }
    }

    #[test]
    fn test_severity_passes_threshold_warning_blocks_info() {
        assert!(!severity_passes_threshold(
            &Severity::Info,
            &Severity::Warning
        ));
        assert!(severity_passes_threshold(
            &Severity::Warning,
            &Severity::Warning
        ));
        assert!(severity_passes_threshold(
            &Severity::Error,
            &Severity::Warning
        ));
    }

    #[test]
    fn test_severity_passes_threshold_error_blocks_warning() {
        assert!(!severity_passes_threshold(
            &Severity::Info,
            &Severity::Error
        ));
        assert!(!severity_passes_threshold(
            &Severity::Warning,
            &Severity::Error
        ));
        assert!(severity_passes_threshold(
            &Severity::Error,
            &Severity::Error
        ));
    }

    // ------------------------------------------------------------------
    // execute_with_writer
    // ------------------------------------------------------------------

    #[test]
    fn test_execute_sast_scan_on_empty_directory_returns_ok() {
        let dir = tempfile::tempdir()
            // SAFETY: tempdir creation in test environment; failure is unrecoverable test setup.
            .expect("tempdir creation failed");
        let output_file = dir.path().join("output.json");
        let mut args = args_for(dir.path(), SastOutputFormat::Json);
        args.ruleset = vec![];
        args.output = Some(output_file.clone());
        let result = execute_with(args, crate::config::Config::default());
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
        assert!(
            output_file.exists(),
            "output file must be written even for an empty directory"
        );
    }

    #[test]
    fn test_execute_with_writer_default_json_goes_to_writer_as_array() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.rs"),
            "fn f() { md5::compute(b\"x\"); }\n",
        )
        .expect("write fixture");
        let mut buf: Vec<u8> = Vec::new();
        execute_with_writer(
            args_for(dir.path(), SastOutputFormat::Json),
            crate::config::Config::default(),
            &mut buf,
        )
        .expect("scan must succeed");
        let v: serde_json::Value = serde_json::from_slice(&buf).expect("stdout must be JSON");
        let arr = v.as_array().expect("default format is a JSON array");
        assert!(!arr.is_empty(), "md5 usage must produce a finding");
        let id = arr[0]["rule_id"].as_str().expect("rule_id string");
        assert!(id.starts_with("builtin:crypto::"), "namespaced id: {id}");
        assert_eq!(arr[0]["ruleset_id"], "builtin:crypto");
    }

    #[test]
    fn test_execute_with_writer_output_file_leaves_writer_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_file = dir.path().join("report.json");
        let mut args = args_for(dir.path(), SastOutputFormat::Json);
        args.output = Some(out_file.clone());
        let mut buf: Vec<u8> = Vec::new();
        execute_with_writer(args, crate::config::Config::default(), &mut buf)
            .expect("scan must succeed");
        assert!(buf.is_empty(), "writer must be untouched with --output");
        let content = std::fs::read_to_string(&out_file).expect("output file");
        serde_json::from_str::<serde_json::Value>(&content).expect("file must be JSON");
    }

    #[test]
    fn test_execute_with_writer_severity_error_filters_out_warnings() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.rs"),
            "fn f() { md5::compute(b\"x\"); }\n",
        )
        .expect("write fixture");
        let mut warn_args = args_for(dir.path(), SastOutputFormat::Json);
        warn_args.severity = SastSeverityArg::Info;
        let mut all: Vec<u8> = Vec::new();
        execute_with_writer(warn_args, crate::config::Config::default(), &mut all).expect("ok");
        let all: Vec<serde_json::Value> = serde_json::from_slice(&all).expect("json");

        let mut crit_args = args_for(dir.path(), SastOutputFormat::Json);
        crit_args.severity = SastSeverityArg::Critical;
        let mut crit: Vec<u8> = Vec::new();
        execute_with_writer(crit_args, crate::config::Config::default(), &mut crit).expect("ok");
        let crit: Vec<serde_json::Value> = serde_json::from_slice(&crit).expect("json");

        assert!(crit.len() <= all.len());
        assert!(crit.iter().all(|m| m["severity"] == "ERROR"));
    }

    #[test]
    fn test_execute_with_writer_missing_ruleset_falls_back_to_builtin_findings() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.rs"),
            "fn f() { md5::compute(b\"x\"); }\n",
        )
        .expect("write fixture");
        let mut args = args_for(dir.path(), SastOutputFormat::Json);
        args.ruleset = vec!["/nonexistent/xzardgz/ruleset".to_string()];
        let mut buf: Vec<u8> = Vec::new();
        execute_with_writer(args, crate::config::Config::default(), &mut buf).expect("ok");
        let v: Vec<serde_json::Value> = serde_json::from_slice(&buf).expect("json");
        assert!(!v.is_empty(), "builtin fallback must still find md5 usage");
    }

    // ------------------------------------------------------------------
    // Embedded fallback with an empty search path (plan 6.6)
    // ------------------------------------------------------------------

    #[test]
    fn test_embedded_fallback_with_empty_search_path_yields_crypto_finding() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.rs"),
            "fn f() { md5::compute(b\"x\"); }\n",
        )
        .expect("write fixture");

        let outcome = resolve_rules_in(&ResolveConfig::default(), &SearchPaths::default())
            .expect("resolve must succeed");
        assert!(!outcome.rules.is_empty());

        let mut engine = SastEngine::new(SastEngineConfig::new()).expect("engine");
        engine
            .with_rules(outcome.rules.into_iter().map(|nr| nr.rule).collect())
            .expect("load rules");
        let report = engine.scan(dir.path()).expect("scan");
        assert!(
            report.matches.iter().any(|m| m.rule_id.contains("md5")),
            "expected a crypto finding, got: {:?}",
            report
                .matches
                .iter()
                .map(|m| &m.rule_id)
                .collect::<Vec<_>>()
        );
    }
}
