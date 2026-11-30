//! `SastScanPlugin` implementation.
//!
//! This module contains [`SastScanPlugin`], the built-in plugin that runs the
//! SAST engine against the workspace repository and produces a Markdown report.
//!
//! # Execution Flow
//!
//! 1. Read [`SastScanConfig`] from the pipeline configuration; return early if
//!    `enabled` is `false`.
//! 2. Build a [`ResolveConfig`] from `config.rulesets` and call
//!    [`resolve_rules`] to load the full compiled rule set.
//! 3. Construct a [`SastEngine`] from `config.sast` and load the rules.
//! 4. Determine the scan root from the workspace (`repo_dir()`).
//! 5. Run [`SastEngine::scan`] to obtain the raw [`SastScanReport`].
//! 6. Apply the severity threshold filter and the `max_findings` cap.
//! 7. Score each remaining match individually with [`ConfidenceScorer`]
//!    (a one-match [`SastScanResult`] per match; `review_violations` is
//!    `false`).
//! 8. Apply the per-finding confidence filter with `retain`: a match is kept
//!    when its result `has_violations()` or its blended score is at least
//!    `confidence_threshold`.
//! 9. Rebuild the aggregate [`SastScanResult`] from the retained matches and
//!    render the Markdown report with [`build_sast_markdown_report`]. A run
//!    whose matches are all below the threshold still writes a report with
//!    zero matches; the summary states how many were dropped.
//! 10. Write `{reports_dir}/sast_scan.md` and, for each entry in
//!     `report_formats`, `sast_scan.json` (`json`), `sast_scan.sarif`
//!     (`sarif`), or `sast_scan.cdx.json` (`cyclonedx`). Unknown formats add a
//!     diagnostic warning and are skipped.
//! 11. Populate the [`PluginOutput`]: a one-line `summary`, the written files,
//!     report paths keyed by format, one `PluginFinding` per retained match,
//!     the risk band, and scores. `PluginOutput` has no field for the report
//!     body, so consumers read the Markdown from the `markdown` report path.

use std::collections::HashSet;
use std::path::PathBuf;

use async_trait::async_trait;

use crate::diagnostics::DiagnosticCategory;
use crate::error::Result;
use crate::plugins::context::{PluginContext, ToolAccessLevel};
use crate::plugins::output::PluginOutput;
use crate::plugins::trait_def::{PluginMetadata, WorkflowPlugin};
use crate::reports::findings::{PluginFinding, PluginFindings};
use crate::scanner::findings::FindingSeverity;
use crate::scanner::sast::match_model::SastMatch;
use crate::scanner::sast::output::cyclonedx::render_cyclonedx;
use crate::scanner::sast::output::sarif::render_sarif;
use crate::scanner::sast::rule::metadata::Severity;
use crate::scanner::sast::rule::resolve::{ResolveConfig, resolve_rules};
use crate::scanner::sast::{SastEngine, SastScanReport};
use crate::scanner::scoring::{ConfidenceScorer, ScoringConfig, ScoringResult};

use super::report::build_sast_markdown_report;
use super::scoring::SastScanResult;

// ---------------------------------------------------------------------------
// SastScanPlugin
// ---------------------------------------------------------------------------

/// SAST scan workflow plugin.
///
/// Runs the full SAST engine pipeline and produces a scored Markdown report.
/// No AI provider call is made in Phase 7; the blended score equals the static
/// score unless `ai_analysis_enabled` is explicitly set to `true` in the
/// plugin configuration.
///
/// # Examples
///
/// ```no_run
/// use xzardgz::plugins::sast_scan::SastScanPlugin;
/// use xzardgz::plugins::trait_def::WorkflowPlugin;
///
/// let plugin = SastScanPlugin;
/// assert_eq!(plugin.name(), "sast_scan");
/// ```
pub struct SastScanPlugin;

#[async_trait]
impl WorkflowPlugin for SastScanPlugin {
    /// Returns `"sast_scan"`.
    fn name(&self) -> &str {
        "sast_scan"
    }

    /// Returns metadata for the SAST scan plugin.
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata::new(
            "sast_scan",
            "1.0.0",
            "Runs the SAST engine against the repository, scores matches with the \
             confidence scorer, and produces Markdown, JSON, and SARIF reports.",
        )
    }

    /// Returns `["markdown", "json", "sarif"]`.
    fn supported_formats(&self) -> Vec<String> {
        vec![
            "markdown".to_string(),
            "json".to_string(),
            "sarif".to_string(),
        ]
    }

    /// Returns [`ToolAccessLevel::ReadOnly`].
    fn required_tool_access(&self) -> ToolAccessLevel {
        ToolAccessLevel::ReadOnly
    }

    /// Runs the SAST scan pipeline.
    ///
    /// See [module-level documentation][self] for the detailed execution flow.
    ///
    /// # Errors
    ///
    /// Returns `Ok(PluginOutput::failure(_))` for all recoverable pipeline
    /// errors (rule resolution, engine construction, scan failure). The only
    /// hard error path is an I/O failure writing the final report to disk.
    async fn run(&self, ctx: PluginContext) -> Result<PluginOutput> {
        // Step 1: Read configuration and check enabled flag.
        let config = ctx.config.sast_scan.clone();
        if !config.enabled {
            return Ok(PluginOutput::success("sast_scan: disabled"));
        }

        // Step 2: Resolve rules from the configured rulesets.
        let resolve_cfg = ResolveConfig {
            cli_rulesets: config.rulesets.clone(),
            cli_ruleset_paths: vec![],
        };
        let resolved = match resolve_rules(&resolve_cfg) {
            Ok(r) => r,
            Err(e) => {
                return Ok(PluginOutput::failure(format!(
                    "sast_scan: rule resolution failed: {e}"
                )));
            }
        };

        // Step 3: Extract rules and collect unique ruleset identifiers.
        let mut seen_rulesets: HashSet<String> = HashSet::new();
        let mut ruleset_ids: Vec<String> = Vec::new();
        let rules = resolved
            .into_iter()
            .map(|nr| {
                if !nr.ruleset_id.is_empty() && seen_rulesets.insert(nr.ruleset_id.clone()) {
                    ruleset_ids.push(nr.ruleset_id.clone());
                }
                nr.rule
            })
            .collect::<Vec<_>>();
        ruleset_ids.sort();

        // Step 4: Build and configure the SAST engine.
        let engine_config = ctx.config.sast.clone();
        let mut engine = match SastEngine::new(engine_config) {
            Ok(e) => e,
            Err(e) => {
                return Ok(PluginOutput::failure(format!(
                    "sast_scan: engine initialisation failed: {e}"
                )));
            }
        };

        if let Err(e) = engine.with_rules(rules) {
            return Ok(PluginOutput::failure(format!(
                "sast_scan: failed to load rules: {e}"
            )));
        }

        // Step 5: Determine the scan root and run the engine.
        let root: PathBuf = ctx.workspace.paths.repo_dir();
        let raw_report: SastScanReport = match engine.scan(&root) {
            Ok(r) => r,
            Err(e) => {
                return Ok(PluginOutput::failure(format!(
                    "sast_scan: scan failed: {e}"
                )));
            }
        };

        // Step 6: Apply severity threshold filter and max_findings cap.
        let raw_duration_ms = raw_report.duration_ms;
        let mut report = raw_report;
        report
            .matches
            .retain(|m| severity_passes_threshold(&m.severity, &config.severity_threshold));
        report.matches.truncate(config.max_findings);

        // Step 7: Score each match individually so the confidence threshold
        // can be applied per finding. `SastScanResult` carries the
        // `ScoringInput` implementation; a one-match result scores exactly
        // that match's signal.
        let scorer = ConfidenceScorer::new(ScoringConfig {
            ai_confidence_weight: config.ai_confidence_weight,
            ai_analysis_enabled: config.ai_analysis_enabled,
            // review_violations stays false: a CWE-326/327/328 Error match is
            // a deterministic rule breach and must reach reviewers unqualified.
            review_violations: false,
        });
        let mut scored: Vec<(SastMatch, ScoringResult)> = report
            .matches
            .iter()
            .map(|m| {
                let single = SastScanResult {
                    matches: vec![m.clone()],
                    ruleset_ids: Vec::new(),
                    scan_root: root.clone(),
                    duration_ms: raw_duration_ms,
                };
                // Phase 7: no AI provider call; pass None for the AI score.
                let result = scorer.score(&single, None);
                (m.clone(), result)
            })
            .collect();
        let scored_total = scored.len();

        // Step 8: Apply the confidence threshold filter.
        // AbsoluteViolation findings bypass the threshold via has_violations().
        scored.retain(|(_, result)| {
            result.has_violations() || result.blended_score >= config.confidence_threshold
        });
        let below_threshold = scored_total - scored.len();

        // Step 9: Rebuild the report and the aggregate result from the
        // retained matches. A run in which every match is below the
        // threshold still writes a report (with zero matches) so downstream
        // consumers always find the artifacts.
        report.matches = scored.iter().map(|(m, _)| m.clone()).collect();
        let scan_result = SastScanResult {
            matches: report.matches.clone(),
            ruleset_ids,
            scan_root: root,
            duration_ms: raw_duration_ms,
        };
        let scoring_result = scorer.score(&scan_result, None);
        let markdown = build_sast_markdown_report(&scan_result, &scoring_result);

        // Step 10: Write the reports to disk and build the PluginOutput.
        let reports_dir = ctx.workspace.paths.reports_dir();
        if let Err(e) = std::fs::create_dir_all(&reports_dir) {
            return Ok(PluginOutput::failure(format!(
                "sast_scan: failed to create reports directory: {e}"
            )));
        }
        let report_path = reports_dir.join("sast_scan.md");
        if let Err(e) = std::fs::write(&report_path, &markdown) {
            return Ok(PluginOutput::failure(format!(
                "sast_scan: failed to write report: {e}"
            )));
        }

        let match_count = scored.len();
        let summary = if below_threshold > 0 {
            format!(
                "sast_scan: {} finding(s) ({} below confidence threshold {:.2})",
                match_count, below_threshold, config.confidence_threshold
            )
        } else {
            format!("sast_scan: {} finding(s)", match_count)
        };
        let mut output = PluginOutput::success(summary);
        output.add_written_file(report_path.to_string_lossy().to_string());
        output.add_report_path("markdown", report_path.to_string_lossy().to_string());

        // Step 11: Write the additional machine-readable formats requested in
        // `report_formats`. "markdown" is always written above.
        for format in &config.report_formats {
            let (key, file_name, rendered) = match format.to_lowercase().as_str() {
                "markdown" => continue,
                "json" => (
                    "json",
                    "sast_scan.json",
                    serde_json::to_string_pretty(&report.matches),
                ),
                "sarif" => (
                    "sarif",
                    "sast_scan.sarif",
                    serde_json::to_string_pretty(&render_sarif(&report)),
                ),
                "cyclonedx" => (
                    "cyclonedx",
                    "sast_scan.cdx.json",
                    serde_json::to_string_pretty(&render_cyclonedx(&report)),
                ),
                other => {
                    output.diagnostics.push_warning(
                        DiagnosticCategory::Plugin,
                        format!("sast_scan: unsupported report format '{other}' ignored"),
                    );
                    continue;
                }
            };
            let body = match rendered {
                Ok(b) => b,
                Err(e) => {
                    return Ok(PluginOutput::failure(format!(
                        "sast_scan: failed to serialise {key} report: {e}"
                    )));
                }
            };
            let path = reports_dir.join(file_name);
            if let Err(e) = std::fs::write(&path, body) {
                return Ok(PluginOutput::failure(format!(
                    "sast_scan: failed to write {key} report: {e}"
                )));
            }
            output.add_written_file(path.to_string_lossy().to_string());
            output.add_report_path(key, path.to_string_lossy().to_string());
        }

        // Step 12: Surface each retained match as a PluginFinding. PluginOutput
        // has no field for the Markdown body; consumers read it from the
        // `markdown` report path, and `summary` stays a one-line digest.
        let mut plugin_findings = PluginFindings::new();
        for (m, result) in &scored {
            let finding = sast_match_to_plugin_finding(m).with_scoring(result);
            plugin_findings.push(finding.clone());
            output.add_finding(finding);
        }
        output.risk_band = plugin_findings.to_risk_band();

        output.set_score("match_count", match_count as f64);
        output.set_score("static_score", scoring_result.static_score);
        output.set_score("blended_score", scoring_result.blended_score);

        Ok(output)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Converts a SAST match into a [`PluginFinding`] for [`PluginOutput`].
///
/// Severity maps Error to High, Warning to Medium, and Info to Low. The
/// finding kind is the rule id and the tags carry the CWE identifiers.
/// Confidence audit fields are set later with
/// [`PluginFinding::with_scoring`].
fn sast_match_to_plugin_finding(m: &SastMatch) -> PluginFinding {
    let severity = match m.severity {
        Severity::Error => FindingSeverity::High,
        Severity::Warning => FindingSeverity::Medium,
        Severity::Info => FindingSeverity::Low,
    };
    let message = m.message.split_whitespace().collect::<Vec<_>>().join(" ");
    PluginFinding::new(
        m.rule_id.clone(),
        format!("{}: {}", severity.label(), m.rule_id),
        message,
        severity,
        1.0,
    )
    .with_location(m.path.to_string_lossy().to_string(), Some(m.start.line))
    .with_tags(m.metadata.cwe.clone().unwrap_or_default())
}

/// Returns `true` when `severity` meets or exceeds the configured threshold.
///
/// Threshold values are compared by numeric level:
///
/// | Threshold string | Minimum level accepted |
/// |------------------|------------------------|
/// | `"info"`         | Info, Warning, Error   |
/// | `"warning"`      | Warning, Error         |
/// | `"error"`        | Error only             |
///
/// Unknown threshold strings default to `"warning"` behaviour.
///
/// # Arguments
///
/// * `severity`  - Severity of the SAST match to test.
/// * `threshold` - Case-insensitive threshold string from the plugin config.
///
/// # Returns
///
/// `true` if `severity` is at or above the threshold level.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Severity;
/// // (The function is private to the plugin module; this is illustrative.)
/// ```
fn severity_passes_threshold(severity: &Severity, threshold: &str) -> bool {
    let threshold_level = match threshold.to_lowercase().as_str() {
        "info" => 0u8,
        "warning" => 1,
        "error" => 2,
        _ => 1,
    };
    let match_level = match severity {
        Severity::Info => 0u8,
        Severity::Warning => 1,
        Severity::Error => 2,
    };
    match_level >= threshold_level
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    use chrono::Utc;

    use crate::config::{Config, GovernanceConfig};
    use crate::governance::GovernanceChecker;
    use crate::plugins::context::PluginContext;
    use crate::providers::base::MockProvider;
    use crate::scanner::result::{PluginPreselection, SCAN_RESULT_VERSION, ScanResult};
    use crate::tools::registry::ToolRegistry;
    use crate::workspace::WorkspaceManager;

    // ------------------------------------------------------------------
    // Static method tests
    // ------------------------------------------------------------------

    #[test]
    fn test_sast_scan_plugin_name_returns_sast_scan() {
        assert_eq!(SastScanPlugin.name(), "sast_scan");
    }

    #[test]
    fn test_sast_scan_plugin_supported_formats_includes_markdown_json_sarif() {
        let formats = SastScanPlugin.supported_formats();
        assert!(formats.contains(&"markdown".to_string()));
        assert!(formats.contains(&"json".to_string()));
        assert!(formats.contains(&"sarif".to_string()));
    }

    #[test]
    fn test_sast_scan_plugin_required_tool_access_is_read_only() {
        assert_eq!(
            SastScanPlugin.required_tool_access(),
            ToolAccessLevel::ReadOnly
        );
    }

    // ------------------------------------------------------------------
    // severity_passes_threshold tests
    // ------------------------------------------------------------------

    #[test]
    fn test_severity_passes_threshold_error_passes_warning_threshold() {
        assert!(severity_passes_threshold(&Severity::Error, "warning"));
    }

    #[test]
    fn test_severity_passes_threshold_info_does_not_pass_warning_threshold() {
        assert!(!severity_passes_threshold(&Severity::Info, "warning"));
    }

    #[test]
    fn test_severity_passes_threshold_info_passes_info_threshold() {
        assert!(severity_passes_threshold(&Severity::Info, "info"));
    }

    #[test]
    fn test_severity_passes_threshold_warning_does_not_pass_error_threshold() {
        assert!(!severity_passes_threshold(&Severity::Warning, "error"));
    }

    #[test]
    fn test_severity_passes_threshold_unknown_string_defaults_to_warning() {
        // "unknown" defaults to warning (level 1); Info (level 0) should fail.
        assert!(!severity_passes_threshold(&Severity::Info, "unknown"));
        // Warning (level 1) should pass.
        assert!(severity_passes_threshold(&Severity::Warning, "unknown"));
    }

    // ------------------------------------------------------------------
    // run() integration tests
    // ------------------------------------------------------------------

    fn empty_scan() -> ScanResult {
        ScanResult {
            version: SCAN_RESULT_VERSION.to_string(),
            repository_url: Some("https://github.com/org/test-repo".to_string()),
            repository_name: Some("test-repo".to_string()),
            head_commit: None,
            scan_timestamp: Utc::now(),
            repository_structure: vec![],
            language_statistics: HashMap::new(),
            primary_language: Some("Rust".to_string()),
            frameworks: vec![],
            documentation_inventory: vec![],
            governance_rules: vec![],
            cli_commands: vec![],
            public_apis: vec![],
            entrypoints: vec![],
            config_surface: vec![],
            key_files: vec![],
            dependency_manifests: vec![],
            test_files: vec![],
            build_files: vec![],
            security_relevant_files: vec![],
            findings: vec![],
            plugin_preselection: PluginPreselection::default(),
        }
    }

    fn make_context(root: &str, config_override: Option<Config>) -> PluginContext {
        // SAFETY: WorkspaceManager::create only fails on I/O errors; temp dirs
        // are always writable.
        let manager = WorkspaceManager::create(root, "test://repo", None, None, None).unwrap();
        let state = manager.state.clone();
        let workspace = Arc::new(manager);

        let config = Arc::new(config_override.unwrap_or_default());

        let tool_registry = ToolRegistry::new();
        let governance_cfg = GovernanceConfig {
            enabled: false,
            rules_path: String::new(),
            fail_on_violation: false,
        };
        // SAFETY: disabled governance with an empty rules_path cannot fail.
        let governance = GovernanceChecker::from_config(&governance_cfg).unwrap();

        // SastScanPlugin does not call any provider methods, so a bare mock
        // with no expectations is sufficient.
        let provider: Arc<dyn crate::providers::base::Provider + Send + Sync> =
            Arc::new(MockProvider::new());

        PluginContext::new(
            config,
            workspace,
            state,
            empty_scan(),
            provider,
            tool_registry,
            governance,
        )
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_disabled_returns_success() {
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let mut config = Config::default();
        config.sast_scan.enabled = false;
        let ctx = make_context(tmp.path().to_str().unwrap(), Some(config));
        let output = SastScanPlugin.run(ctx).await.unwrap();
        assert!(output.completed, "disabled plugin must report completed");
        assert!(
            output.summary.contains("disabled"),
            "summary must mention disabled"
        );
    }

    /// Builds a context whose workspace repo directory contains `files`.
    ///
    /// `mutate` adjusts the default [`Config`] before the context is built.
    /// The provider is a bare mock with no expectations, so any provider call
    /// panics and fails the test.
    fn ctx_with_fixture(
        tmp: &tempfile::TempDir,
        files: &[(&str, &str)],
        mutate: impl FnOnce(&mut Config),
    ) -> PluginContext {
        // SAFETY: WorkspaceManager::create only fails on I/O errors; temp
        // dirs are writable.
        let manager = WorkspaceManager::create(
            tmp.path().to_str().unwrap(),
            "test://repo",
            None,
            None,
            None,
        )
        .unwrap();
        let repo_dir = manager.paths.repo_dir();
        std::fs::create_dir_all(&repo_dir).unwrap();
        for (name, body) in files {
            std::fs::write(repo_dir.join(name), body).unwrap();
        }
        let state = manager.state.clone();
        let workspace = Arc::new(manager);

        let mut config = Config::default();
        config.sast_scan.enabled = true;
        config.sast_scan.rulesets = vec!["builtin:crypto".to_string()];
        config.sast_scan.ai_analysis_enabled = false;
        mutate(&mut config);

        let governance_cfg = GovernanceConfig {
            enabled: false,
            rules_path: String::new(),
            fail_on_violation: false,
        };
        // SAFETY: disabled governance with empty rules cannot fail.
        let governance = GovernanceChecker::from_config(&governance_cfg).unwrap();
        let provider: Arc<dyn crate::providers::base::Provider + Send + Sync> =
            Arc::new(MockProvider::new());

        PluginContext::new(
            Arc::new(config),
            workspace,
            state,
            empty_scan(),
            provider,
            ToolRegistry::new(),
            governance,
        )
    }

    const MD5_FIXTURE: &str =
        "pub fn digest(data: &[u8]) {\n    let h = md5::compute(data);\n    let _ = h;\n}\n";
    /// `Des::new` is an ERROR / CWE-327 rule: an AbsoluteViolation.
    const DES_FIXTURE: &str =
        "pub fn cipher(key: &[u8]) {\n    let c = Des::new(key);\n    let _ = c;\n}\n";
    /// The hardcoded-secret regex rule is WARNING / LOW confidence.
    const LOW_CONFIDENCE_FIXTURE: &str =
        "pub fn f() {\n    let password = \"hunter2hunter2\";\n}\n";

    fn read_report(output: &PluginOutput) -> String {
        let path = output
            .report_paths
            .get("markdown")
            .and_then(|v| v.first())
            .expect("markdown report path must be recorded");
        std::fs::read_to_string(path).expect("report file must be readable")
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_on_fixture_workspace_report_has_rule_id_and_message() {
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", MD5_FIXTURE)], |_| {});

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert!(output.completed, "plugin must report completed");
        assert!(
            !output.written_files.is_empty(),
            "plugin must write at least one report file"
        );
        let content = read_report(&output);
        assert!(
            content.contains("rust-md5-usage"),
            "report must contain the full rule id; got:\n{content}"
        );
        assert!(
            content.contains("cryptographically broken hash function"),
            "report must contain the rule message text; got:\n{content}"
        );
        assert!(
            content.contains("lib.rs"),
            "report must reference the file path"
        );
        assert_eq!(output.findings.len(), 1, "one PluginFinding per match");
        assert_eq!(output.findings[0].kind, "rust-md5-usage");
    }

    #[tokio::test]
    async fn test_absolute_violation_passes_filter_regardless_of_threshold() {
        // A Des::new match is Error severity with CWE-327: an AbsoluteViolation.
        // With confidence_threshold = 1.0 nothing can pass on score alone, so
        // the finding is retained only through `has_violations()` in the
        // plugin's real per-finding `retain` filter.
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", DES_FIXTURE)], |c| {
            c.sast_scan.confidence_threshold = 1.0;
        });

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert!(output.completed);
        assert_eq!(
            output.findings.len(),
            1,
            "violation must be retained at threshold 1.0; summary: {}",
            output.summary
        );
        assert!(
            output.findings[0].static_score.abs() < f64::EPSILON,
            "AbsoluteViolation floors static_score to 0.0"
        );
        assert!(read_report(&output).contains("rust-des-cipher"));
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_low_confidence_match_below_threshold_is_dropped_but_report_written()
     {
        // A LOW-confidence match scores 0.8 (one Negative(0.2) signal), which
        // is below a threshold of 1.0 and is not a violation.
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", LOW_CONFIDENCE_FIXTURE)], |c| {
            c.sast_scan.rulesets = vec!["builtin:security".to_string()];
            c.sast_scan.confidence_threshold = 1.0;
        });

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert!(output.completed);
        assert!(output.findings.is_empty(), "below-threshold match dropped");
        assert!(
            output.summary.contains("below confidence threshold"),
            "summary must report the dropped matches: {}",
            output.summary
        );
        let content = read_report(&output);
        assert!(
            content.contains("No matches found"),
            "report must still be written, with zero matches; got:\n{content}"
        );
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_low_confidence_match_at_default_threshold_is_retained() {
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", LOW_CONFIDENCE_FIXTURE)], |c| {
            c.sast_scan.rulesets = vec!["builtin:security".to_string()];
        });

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert_eq!(output.findings.len(), 1, "summary: {}", output.summary);
        assert!((output.findings[0].static_score - 0.8).abs() < 1e-9);
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_with_json_and_sarif_formats_writes_both_files() {
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", MD5_FIXTURE)], |c| {
            c.sast_scan.report_formats = vec!["json".to_string(), "sarif".to_string()];
        });

        let output = SastScanPlugin.run(ctx).await.unwrap();

        let json_path = output
            .report_paths
            .get("json")
            .and_then(|v| v.first())
            .expect("json report path");
        let sarif_path = output
            .report_paths
            .get("sarif")
            .and_then(|v| v.first())
            .expect("sarif report path");
        assert!(json_path.ends_with("sast_scan.json"));
        assert!(sarif_path.ends_with("sast_scan.sarif"));
        assert!(output.written_files.contains(json_path));
        assert!(output.written_files.contains(sarif_path));

        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(json_path).unwrap()).unwrap();
        let arr = json.as_array().expect("json report is an array of matches");
        assert_eq!(arr.len(), 1);
        assert!(
            arr[0]["rule_id"]
                .as_str()
                .unwrap()
                .contains("rust-md5-usage")
        );

        let sarif: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(sarif_path).unwrap()).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_with_default_formats_writes_json_not_sarif() {
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", MD5_FIXTURE)], |_| {});

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert!(output.report_paths.contains_key("json"));
        assert!(!output.report_paths.contains_key("sarif"));
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_with_unsupported_format_adds_diagnostic() {
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", MD5_FIXTURE)], |c| {
            c.sast_scan.report_formats = vec!["yaml".to_string()];
        });

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert!(output.completed);
        assert!(!output.diagnostics.is_empty(), "must warn about 'yaml'");
        assert!(!output.report_paths.contains_key("yaml"));
    }

    #[tokio::test]
    async fn test_sast_scan_plugin_run_honours_sast_engine_config_from_context() {
        // Two md5 calls in one file; max_matches_per_file = 1 must cap the
        // engine output, proving ctx.config.sast reaches the engine.
        let tmp = tempfile::TempDir::new().unwrap(); // SAFETY: only fails on OS error.
        let two = "pub fn d(a: &[u8], b: &[u8]) {\n    let x = md5::compute(a);\n    let y = md5::compute(b);\n}\n";
        let ctx = ctx_with_fixture(&tmp, &[("lib.rs", two)], |c| {
            c.sast.max_matches_per_file = 1;
        });

        let output = SastScanPlugin.run(ctx).await.unwrap();

        assert_eq!(output.findings.len(), 1, "summary: {}", output.summary);
    }
}
