# Phase 7 SAST Scan Plugin Implementation

## Overview

Phase 7 wires the SAST engine built in earlier phases into the plugin subsystem.
The result is a fully-registered `WorkflowPlugin` that the pipeline runner can
invoke through `PluginRegistry::with_builtins()`.

## Files Changed

| File                                                  | Change                                                   |
| ----------------------------------------------------- | -------------------------------------------------------- |
| `src/plugins/sast_scan/scoring.rs`                    | New: `SastScanResult` implementing `ScoringInput`        |
| `src/plugins/sast_scan/report.rs`                     | New: Markdown report builder                             |
| `src/plugins/sast_scan/plugin.rs`                     | New: `SastScanPlugin` implementing `WorkflowPlugin`      |
| `src/plugins/sast_scan/mod.rs`                        | Updated: exports the three new modules                   |
| `src/plugins/registry.rs`                             | Updated: registers `SastScanPlugin` in `with_builtins()` |
| `docs/explanation/sast_scan_phase7_implementation.md` | New: this document                                       |

## Design

### Scoring (`scoring.rs`)

`SastScanResult` aggregates the SAST matches, ruleset identifiers, scan root,
and duration from a completed scan. It implements `ScoringInput` with the
following signal rules (one signal per `SastMatch`):

1. `AbsoluteViolation` when `severity == Error` AND `metadata.cwe` contains
   `CWE-326`, `CWE-327`, or `CWE-328`. The match emits no further signal.
2. `Positive { weight: 0.3 }` for `Confidence::High` matches that did not
   trigger a violation.
3. `Negative { weight: 0.2 }` for `Confidence::Low` matches.
4. `Confidence::Medium` and `Confidence::Unknown` produce no signal; the
   starting score of `1.0` passes through unchanged.

`review_violations` is `false`. An `AbsoluteViolation` always floors the static
score to `0.0` and bypasses the confidence threshold check in `run()`.

### Report (`report.rs`)

`build_sast_markdown_report` renders a `SastScanResult` and its `ScoringResult`
into a Markdown document with three sections:

1. Header block with scan root, duration, match count, and confidence scores.
2. Summary table (sorted by severity: Error, Warning, Info) with file, rule ID,
   severity, confidence, and message columns.
3. Detailed findings per match, grouped in severity order, each showing file
   location, message, snippet, and metavariable bindings.

### Plugin (`plugin.rs`)

`SastScanPlugin` follows the standard `WorkflowPlugin` execution contract:

```text
enabled? -> resolve_rules -> SastEngine::new(ctx.config.sast) -> with_rules
         -> scan -> severity filter -> max_findings cap
         -> score each match (ConfidenceScorer, ai_score = None)
         -> scored.retain(has_violations() || blended >= confidence_threshold)
         -> aggregate SastScanResult -> build_sast_markdown_report
         -> write sast_scan.md plus requested json / sarif / cyclonedx files
         -> PluginOutput
```

The confidence filter is per finding and uses the exact `retain` shape from
`src/plugins/AGENTS.md`. When every match falls below the threshold the plugin
still writes a report with zero matches, and the summary states how many matches
were dropped. `report_formats` is honoured: `json` writes `sast_scan.json` (the
serialised matches), `sarif` writes `sast_scan.sarif`, and `cyclonedx` writes
`sast_scan.cdx.json`; unknown values add a diagnostic and are skipped. All files
are listed in `written_files` and `report_paths`.

`PluginOutput` has no report-body field, so `summary` is a one-line digest and
the Markdown is read from the `markdown` report path. One `PluginFinding` per
retained match is added to `findings`, and `risk_band` is set from them.

Soft failures (`PluginOutput::failure`) are returned for all recoverable errors
(rule resolution, engine construction, scan failure, I/O). The plugin does not
make AI provider calls.

### Registry (`registry.rs`)

`PluginRegistry::with_builtins()` now registers three plugins:

- `technical-review` (`TechnicalReviewPlugin`)
- `security-review` (`SecurityReviewPlugin`)
- `sast_scan` (`SastScanPlugin`)

## Confidence Scoring Integration

See `docs/reference/confidence_scoring.md` for the full signal catalog. The
`sast_scan` section documents every signal the plugin can emit, the conditions
that trigger each one, and the filter logic used in `run()`.

## Tests Added

### `scoring.rs`

- `test_sast_scan_result_high_confidence_emits_positive_signal`
- `test_sast_scan_result_low_confidence_emits_negative_signal`
- `test_sast_scan_result_medium_confidence_emits_no_signal`
- `test_sast_scan_result_cwe327_error_emits_absolute_violation`
- `test_sast_scan_result_cwe327_warning_does_not_emit_absolute_violation`
- `test_sast_scan_result_cwe326_error_scores_has_violations_and_floors_static`
- `test_signal_for_match_matches_signals_for_single_match_result`
- `test_signal_for_match_cwe_error_without_cwe_list_falls_back_to_confidence`
- `test_sast_scan_result_plugin_name_is_sast_scan`
- `test_sast_scan_result_context_for_ai_contains_match_count`
- `test_ai_confidence_weight_shifts_blended_score`
- `test_ai_analysis_disabled_yields_none_ai_score_and_blended_equals_static`

### `report.rs` (5 tests)

- `test_build_sast_markdown_report_contains_rule_id`
- `test_build_sast_markdown_report_with_zero_matches_has_summary`
- `test_build_sast_markdown_report_contains_scan_root`
- `test_build_sast_markdown_report_metavariables_appear_when_present`
- `test_build_sast_markdown_report_error_severity_appears_before_warning`

### `plugin.rs`

- `test_absolute_violation_passes_filter_regardless_of_threshold` - runs the
  plugin with `confidence_threshold = 1.0` on a `Des::new` fixture (Error,
  CWE-327) and asserts the finding is retained with static score `0.0`.
- `test_sast_scan_plugin_run_on_fixture_workspace_report_has_rule_id_and_message`
- `test_sast_scan_plugin_run_low_confidence_match_below_threshold_is_dropped_but_report_written`
- `test_sast_scan_plugin_run_low_confidence_match_at_default_threshold_is_retained`
- `test_sast_scan_plugin_run_with_json_and_sarif_formats_writes_both_files`
- `test_sast_scan_plugin_run_with_default_formats_writes_json_not_sarif`
- `test_sast_scan_plugin_run_with_unsupported_format_adds_diagnostic`
- `test_sast_scan_plugin_run_honours_sast_engine_config_from_context`
- `test_sast_scan_plugin_run_disabled_returns_success`
- static metadata tests and the `severity_passes_threshold` tests

## Limitations and Follow-up

- The AI score leg is wired but always receives `None`. Set
  `ai_analysis_enabled: true` and wire a real provider call to activate it.
- The plugin uses `SastEngine::scan` on the whole repository directory; scoped
  scanning of specific files is not used yet.
