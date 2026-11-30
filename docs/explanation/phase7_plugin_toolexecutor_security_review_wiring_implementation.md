# Phase 7: Plugin, Tool Executor, and Security Review Wiring Implementation

## Overview

Phase 7 adds three integration surfaces that expose the SAST engine to the rest
of the system:

1. **SastScanPlugin** (`src/plugins/sast_scan/`) - a standalone `WorkflowPlugin`
   that scans the workspace repository, scores each match, and writes Markdown,
   JSON, SARIF, and CycloneDX reports.
2. **SastTool** (`src/tools/sast_tool.rs`) - a `ToolExecutor` named `sast_scan`
   that lets an agent run a scan during a tool-calling session.
3. **Security review SAST pre-pass** (`src/plugins/security_review/plugin.rs`) -
   an optional, synchronous, deterministic pass that turns SAST matches into
   `security_review` findings. It needs no AI provider.

Both plugins import only from `src/scanner/sast/`; neither `sast_tool.rs` nor
the plugins import from `src/clients/`.

## SastScanPlugin

### Configuration

`SastScanConfig` (`src/plugins/sast_scan/config.rs`, wired as
`Config::sast_scan`) has exactly these fields:

| Field                  | Type          | Default                                  |
| ---------------------- | ------------- | ---------------------------------------- |
| `enabled`              | `bool`        | `true`                                   |
| `rulesets`             | `Vec<String>` | `["builtin:crypto", "builtin:security"]` |
| `severity_threshold`   | `String`      | `"warning"`                              |
| `max_findings`         | `usize`       | `500`                                    |
| `report_formats`       | `Vec<String>` | `["json"]`                               |
| `ai_confidence_weight` | `f64`         | `0.5`                                    |
| `ai_analysis_enabled`  | `bool`        | `false`                                  |
| `confidence_threshold` | `f64`         | `0.5`                                    |

`ai_confidence_weight` defaults to `0.5`, the same value every other scoring
plugin uses. It has no effect unless `ai_analysis_enabled` is `true`. Engine
behaviour (timeouts, `jobs`, file-size and per-file match limits) comes from the
separate top-level `sast:` block (`Config::sast`, a `SastEngineConfig`).

### Execution flow

```text
enabled? -> resolve_rules(config.rulesets) -> SastEngine::new(ctx.config.sast)
         -> with_rules -> scan(workspace repo_dir)
         -> severity filter -> max_findings cap
         -> score each match (one-match SastScanResult, ai_score = None)
         -> scored.retain(has_violations() || blended >= confidence_threshold)
         -> aggregate SastScanResult from retained matches
         -> write sast_scan.md (+ json / sarif / cyclonedx) -> PluginOutput
```

The confidence filter is the per-finding `retain` shape required by
`src/plugins/AGENTS.md`. A run in which every match is below the threshold still
writes a report with zero matches; the summary then reads
`sast_scan: 0 finding(s) (N below confidence threshold X)`.

### Outputs

- `sast_scan.md` is always written and registered under report key `markdown`.
- Each entry of `report_formats` adds a file: `json` writes `sast_scan.json`
  (the serialised retained `SastMatch` list), `sarif` writes `sast_scan.sarif`
  (via `scanner::sast::output::sarif::render_sarif`), and `cyclonedx` writes
  `sast_scan.cdx.json`. Unknown formats add a diagnostic warning and are
  skipped. Every written file is listed in `written_files` and `report_paths`.
- `PluginOutput` has no field that holds a report body, so `summary` stays a
  one-line digest and the Markdown is read from the `markdown` report path. One
  `PluginFinding` per retained match is added to `findings` (kind = rule id,
  tags = CWE ids, scoring audit fields set) and `risk_band` is derived from
  them.
- Scores `match_count`, `static_score`, and `blended_score` are recorded.

Recoverable failures (rule resolution, engine construction, scan, I/O) return
`PluginOutput::failure`. The plugin makes no AI provider call.

## SastScanResult scoring

`SastScanResult` (`src/plugins/sast_scan/scoring.rs`) has the fields `matches`,
`ruleset_ids`, `scan_root`, and `duration_ms`, and implements `ScoringInput`.
Per-match signal derivation lives in the public function `signal_for_match`,
which `SastScanResult::signals()` maps over its matches and which the
`security_review` pre-pass reuses so both plugins score a match identically:

| Condition                                                  | Signal                          |
| ---------------------------------------------------------- | ------------------------------- |
| `severity == Error` and CWE-326, CWE-327, or CWE-328 found | `AbsoluteViolation`             |
| otherwise `confidence == High`                             | `Positive { weight: 0.3 }`      |
| otherwise `confidence == Low`                              | `Negative { weight: 0.2 }`      |
| `Medium` or `Unknown` confidence                           | none (static score stays `1.0`) |

`context_for_ai()` returns a one-line summary (duration, match count, error and
warning counts, rulesets, scan root) and `plugin_name()` returns `"sast_scan"`.
`review_violations` is `false`; see `docs/reference/confidence_scoring.md`.

## SastTool

`SastTool` is a unit struct registered in `build_read_only_registry`
(`src/tools/registry.rs`), so the read-write and subagent registries include it.
It accepts `path` (required), `rulesets`, `format` (`json`, `sarif`,
`cyclonedx`), `severity_threshold`, and `jobs`. `execute` returns
`ToolResult::failure` (never `Err`) when `path` is missing, when `path` does not
exist or is not a directory, or when rule resolution, engine setup, scan, or
serialisation fails. Results are capped at 500 matches. See
`docs/explanation/sast_tool_implementation.md`.

## Security review SAST pre-pass

### SecurityReviewConfig fields

| Field                     | Type          | Default                                  |
| ------------------------- | ------------- | ---------------------------------------- |
| `sast_enabled`            | `bool`        | `false`                                  |
| `sast_rulesets`           | `Vec<String>` | `["builtin:crypto", "builtin:security"]` |
| `sast_severity_threshold` | `String`      | `"warning"`                              |

`sast_severity_threshold` accepts `info`, `warning`, or `error` and is validated
only when `sast_enabled` is `true`.

### Behaviour

`run_sast_prepass(ctx, config)` is a plain synchronous `fn`. It builds the
engine from a clone of `ctx.config.sast` (so the user's `sast:` block applies),
resolves `sast_rulesets`, scans `ctx.workspace.paths.repo_dir()`, and keeps
matches at or above `sast_severity_threshold`. Any failure logs a
`tracing::warn!` and yields no matches; the run is never failed.

Each match is converted with `SecurityReviewFinding::from_sast_match`:

| `SastMatch`                       | `SecurityReviewFinding`                          |
| --------------------------------- | ------------------------------------------------ |
| `rule_id`                         | `sarif_rule_id`, `sast.rule_id`, evidence prefix |
| `message`                         | `evidence`, `impact` (whitespace collapsed)      |
| `severity` Error / Warning / Info | `High` / `Medium` / `Low`                        |
| `confidence`                      | finding `confidence` 0.9 / 0.7 / 0.5 / 0.6       |
| `path`, `start.line`              | `file`, `line`                                   |
| first `metadata.cwe` / `owasp`    | `cwe`, `owasp`                                   |
| `fix`                             | `remediation` (when present)                     |
| `signal_for_match`                | `sast: Some(SastOrigin { rule_id, signals })`    |

The category is always `"sast"`. A finding with `sast` set emits only its SAST
signals from `ScoringInput::signals()` (the severity heuristic calibrated for AI
findings is skipped) and is scored with no AI leg, so blended equals static.
SAST findings are placed ahead of AI findings, then pass through the same
confidence filter (`AbsoluteViolation` bypasses it), `severity_threshold`, and
`max_findings` steps as AI findings. They therefore appear in the Markdown,
JSON, and SARIF reports and in `PluginOutput.findings`. The conversion happens
before the single-session / batched-session split, so both execution paths
report SAST findings identically.

In single-session mode the AI prompt also receives a note that N SAST findings
were already recorded.

### SAST-only mode

When `sast_enabled` is `true` and `ai_analysis_enabled` is `false`, the AI
session is skipped entirely: no provider method is called and the tool-support
check is not made. The report contains only SAST findings. With `sast_enabled`
set to `false`, `ai_analysis_enabled = false` keeps its prior meaning (the AI
session still runs and only the confidence blend is disabled).

`ScanResult.findings` (the pattern registry) is not consumed by the
`security_review` plugin, so "alongside" means alongside AI findings.

## Tests

### `src/plugins/sast_scan/scoring.rs`

- `test_sast_scan_result_high_confidence_emits_positive_signal`
- `test_sast_scan_result_low_confidence_emits_negative_signal`
- `test_sast_scan_result_medium_confidence_emits_no_signal`
- `test_sast_scan_result_cwe327_error_emits_absolute_violation`
- `test_sast_scan_result_cwe327_warning_does_not_emit_absolute_violation`
- `test_sast_scan_result_cwe326_error_scores_has_violations_and_floors_static`
- `test_signal_for_match_matches_signals_for_single_match_result`
- `test_signal_for_match_cwe_error_without_cwe_list_falls_back_to_confidence`
- `test_ai_confidence_weight_shifts_blended_score`
- `test_ai_analysis_disabled_yields_none_ai_score_and_blended_equals_static`
- plus `plugin_name` and `context_for_ai` tests

### `src/plugins/sast_scan/plugin.rs`

- `test_absolute_violation_passes_filter_regardless_of_threshold` (runs the
  plugin with `confidence_threshold = 1.0` on a `Des::new` fixture)
- `test_sast_scan_plugin_run_on_fixture_workspace_report_has_rule_id_and_message`
- `test_sast_scan_plugin_run_low_confidence_match_below_threshold_is_dropped_but_report_written`
- `test_sast_scan_plugin_run_low_confidence_match_at_default_threshold_is_retained`
- `test_sast_scan_plugin_run_with_json_and_sarif_formats_writes_both_files`
- `test_sast_scan_plugin_run_with_default_formats_writes_json_not_sarif`
- `test_sast_scan_plugin_run_with_unsupported_format_adds_diagnostic`
- `test_sast_scan_plugin_run_honours_sast_engine_config_from_context`
- static metadata, disabled-run, and `severity_passes_threshold` tests

### `src/tools/sast_tool.rs`

See `docs/explanation/sast_tool_implementation.md`.

### `src/plugins/security_review/`

- `finding.rs`: `test_from_sast_match_maps_location_rule_id_cwe_and_message`,
  `test_from_sast_match_severity_mapping_error_high_info_low`,
  `test_sast_finding_signals_use_only_sast_signals_not_severity_heuristic`,
  `test_sast_finding_with_cwe327_error_emits_absolute_violation`,
  `test_ai_finding_has_no_sast_origin_and_keeps_severity_signal`
- `plugin.rs`:
  `test_security_review_plugin_run_sast_only_mode_reports_sast_finding_without_provider_call`,
  `test_security_review_plugin_run_sast_finding_appears_alongside_ai_finding`,
  `test_security_review_plugin_run_batched_session_includes_sast_finding`,
  `test_security_review_plugin_run_sast_disabled_produces_no_sast_findings`,
  `test_security_review_plugin_run_sast_absolute_violation_bypasses_confidence_threshold`,
  `test_security_review_plugin_run_sast_finding_below_severity_threshold_is_dropped`,
  `test_run_sast_prepass_uses_engine_config_from_ctx_config_sast`,
  `test_run_sast_prepass_with_error_threshold_filters_warning_matches`
- `config.rs`: the `sast_severity_threshold` validation tests.

## Deliverables

| File                                                          | Status   |
| ------------------------------------------------------------- | -------- |
| `src/plugins/sast_scan/{mod,plugin,config,report,scoring}.rs` | new      |
| `src/tools/sast_tool.rs`                                      | new      |
| `src/tools/registry.rs`, `src/plugins/registry.rs`            | modified |
| `src/plugins/security_review/{plugin,finding}.rs`             | modified |
| `src/config.rs`                                               | modified |
| `docs/reference/confidence_scoring.md`                        | modified |
