# Phase 7: SAST Pre-pass Implementation

## Overview

Phase 7 wires the deterministic SAST engine into the `SecurityReviewPlugin` as a
synchronous pre-pass. SAST matches are converted into `SecurityReviewFinding`
values that carry their `ScoringSignal`s, are scored by the plugin's
`ConfidenceScorer`, and appear in the Markdown, JSON, and SARIF reports next to
the AI findings. The pre-pass needs no AI provider.

## Changes

### `src/config.rs` - `SecurityReviewConfig`

Three new fields were added to `SecurityReviewConfig`:

| Field                     | Type          | Default                                  | Purpose                                     |
| ------------------------- | ------------- | ---------------------------------------- | ------------------------------------------- |
| `sast_enabled`            | `bool`        | `false`                                  | Master switch for the SAST pre-pass         |
| `sast_rulesets`           | `Vec<String>` | `["builtin:crypto", "builtin:security"]` | Ruleset identifiers loaded for the scan     |
| `sast_severity_threshold` | `String`      | `"warning"`                              | Minimum severity for signals to be included |

Two private serde default helpers were added:

- `default_sast_rulesets()` - returns `["builtin:crypto", "builtin:security"]`
- `default_sast_severity_threshold()` - returns `"warning"`

### `src/plugins/security_review/config.rs` - Validation

`validate_security_review_config` was extended to validate
`sast_severity_threshold` when `sast_enabled` is `true`. The accepted values are
`"info"`, `"warning"`, and `"error"` (case-insensitive), which map directly to
the `Severity` enum used by the SAST engine. This set is intentionally distinct
from the AI-review `severity_threshold` values (`"info"`, `"low"`, `"medium"`,
`"high"`, `"critical"`).

The validation is skipped entirely when `sast_enabled` is `false` to avoid
forcing users who do not use the pre-pass to supply a threshold value.

### `src/plugins/security_review/plugin.rs` - SAST Pre-pass

`run_sast_prepass(ctx, config)` is a plain synchronous `fn` returning
`Vec<SastMatch>`. It:

1. Calls `resolve_rules` with `sast_rulesets`.
2. Builds the engine from a clone of `ctx.config.sast`, so the user's `sast:`
   block (timeouts, `jobs`, size and per-file match limits) applies. (An earlier
   version used `SastEngineConfig::new()` and ignored it.)
3. Scans `ctx.workspace.paths.repo_dir()`.
4. Keeps matches at or above `sast_severity_threshold`.
5. Logs a `tracing::warn!` and returns an empty `Vec` on any error.

The core is `run_sast_prepass_with(root, engine_config, config)`, which tests
call directly.

In `run`, Step 2a converts each match with
`SecurityReviewFinding::from_sast_match` and merges the result ahead of the AI
findings. The merge happens before the single-session / batched-session split,
so both paths report SAST findings. All findings are scored by the same
`ConfidenceScorer` (`review_violations = false`); a finding with `sast` set is
scored with `ai_score = None`, so blended equals static. AI findings keep their
AI leg.

When `sast_enabled` is `true` and `ai_analysis_enabled` is `false`, the AI
session is skipped (SAST-only mode): no provider method is called and the
tool-calling capability check is not made. With `sast_enabled = false` the
behaviour of `ai_analysis_enabled = false` is unchanged.

### `src/plugins/security_review/finding.rs` - SAST Finding Conversion

- New `SastOrigin { rule_id, signals }` and
  `SecurityReviewFinding::sast: Option<SastOrigin>`
  (`serde(default, skip_serializing_if)`).
- New `SecurityReviewFinding::from_sast_match` (category `"sast"`; Error,
  Warning, Info map to High, Medium, Low; `sarif_rule_id` is the SAST rule id).
- `ScoringInput::signals` returns only the SAST signals when `sast` is set.

### `config.example.yaml`

Three new fields were added under `security_review:`:

```yaml
sast_enabled: false
sast_rulesets:
  - builtin:crypto
  - builtin:security
sast_severity_threshold: warning
```

The `sast_scan:` block was updated to include the AI analysis fields introduced
in Phase 7:

```yaml
ai_confidence_weight: 0.5
ai_analysis_enabled: false
confidence_threshold: 0.5
```

## Signal Mapping Rationale

Signals come from `sast_scan::scoring::signal_for_match`, shared with the
`sast_scan` plugin.

| SAST match type                   | Signal emitted             | Rationale                                  |
| --------------------------------- | -------------------------- | ------------------------------------------ |
| CWE-326/327/328 at Error severity | `AbsoluteViolation`        | Broken crypto is a deterministic violation |
| High confidence                   | `Positive { weight: 0.3 }` | High confidence reduces uncertainty        |
| Low confidence                    | `Negative { weight: 0.2 }` | Heuristic matches increase uncertainty     |
| Medium/Unknown confidence         | None                       | Neutral contribution; no distortion        |

Unlike the earlier design, a Medium/Unknown match is not discarded: it is still
reported as a finding, with a static score of `1.0` (no signal).

## Tests Added

### `src/config.rs`

- `test_security_review_config_sast_enabled_defaults_to_false`
- `test_security_review_config_sast_rulesets_defaults_to_builtin`
- `test_security_review_config_sast_severity_threshold_defaults_to_warning`

### `src/plugins/security_review/config.rs`

- `test_validate_security_review_config_with_valid_sast_threshold_returns_ok`
- `test_validate_security_review_config_with_invalid_sast_threshold_returns_plugin_error`
- `test_validate_security_review_config_sast_threshold_only_validated_when_enabled`

### `src/plugins/security_review/finding.rs`

- `test_from_sast_match_maps_location_rule_id_cwe_and_message`
- `test_from_sast_match_severity_mapping_error_high_info_low`
- `test_sast_finding_signals_use_only_sast_signals_not_severity_heuristic`
- `test_sast_finding_with_cwe327_error_emits_absolute_violation`
- `test_ai_finding_has_no_sast_origin_and_keeps_severity_signal`

### `src/plugins/security_review/plugin.rs`

The former smoke test was replaced by end-to-end tests on a fixture workspace
containing `md5::compute(data)` (rule `rust-md5-usage`):

- `test_security_review_plugin_run_sast_only_mode_reports_sast_finding_without_provider_call` -
  a provider whose `metadata()` and `complete()` are `never()` guards against
  any call; asserts the finding in the Markdown, JSON, and SARIF reports.
- `test_security_review_plugin_run_sast_finding_appears_alongside_ai_finding`
- `test_security_review_plugin_run_batched_session_includes_sast_finding`
- `test_security_review_plugin_run_sast_disabled_produces_no_sast_findings`
- `test_security_review_plugin_run_sast_absolute_violation_bypasses_confidence_threshold`
- `test_security_review_plugin_run_sast_finding_below_severity_threshold_is_dropped`
- `test_run_sast_prepass_uses_engine_config_from_ctx_config_sast` (sets
  `ctx.config.sast.max_matches_per_file = 1` and asserts 2 matches become 1)
- `test_run_sast_prepass_with_error_threshold_filters_warning_matches`

## Notes

The pattern registry (`ScanResult.findings`) is not consumed by the
`security_review` plugin, so SAST findings appear alongside AI findings, not
alongside pattern findings.
