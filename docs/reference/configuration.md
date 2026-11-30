# Configuration Reference

## Configuration File

Create a `config.yaml` file in your project root or pass a file with `--config`.
XZardgz uses `.yaml` files and rejects legacy sections that are not part of the
workflow harness configuration model.

```yaml
provider:
  default: "openai"

provider_defaults:
  temperature: 0.2
  timeout_seconds: 120
  max_retries: 2

openai:
  api_key_env: "OPENAI_API_KEY"
  model: "gpt-4.1-mini"
  endpoint: "https://api.openai.com/v1"
  allow_insecure_endpoint: false

scanner:
  include_hidden: false
  ignore_patterns:
    - "target"
    - ".git"
    - "node_modules"

workspace:
  root: ".xzardgz/workspaces"
  resume: true

plugins:
  enabled:
    - "technical-review"
    - "security-review"

reports:
  output_dir: ".xzardgz/reports"
  formats:
    - "markdown"
    - "json"
```

See [config.example.yaml](../../config.example.yaml) for a broader example.

## Top-Level Sections

### `provider`

Selects the default provider and high-level provider behavior.

Common fields:

- `default`: Provider name. The first-release default is `openai`.
- `allow_fallback`: Whether model selection can use fallback providers.

### `provider_defaults`

Defines settings shared by provider-specific sections.

Common fields:

- `temperature`
- `timeout_seconds`
- `max_retries`
- `max_tokens`

### Provider Sections

Provider-specific sections include `openai`, `anthropic`, `ollama`, and
`copilot`.

Common fields:

- `model`: Default model for the provider.
- `api_key_env`: Environment variable that contains the API key, when needed.
- `endpoint`: API endpoint or host.
- `allow_insecure_endpoint`: Explicit opt-in for insecure endpoints.

### `scanner`

Controls repository scanning.

Common fields:

- `include_hidden`: Include hidden files outside ignored paths.
- `follow_symlinks`: Follow symlinks when scanning.
- `max_file_size_bytes`: Skip files above a configured size.
- `ignore_patterns`: Glob-like ignore patterns.

### `git`

Controls repository checkout behavior.

Common fields:

- `clone_depth`: Shallow clone depth.
- `fetch_tags`: Whether tags are fetched.
- `clean_before_run`: Whether to reset workspace repository state before a run.

### `workspace`

Controls workspace storage and resume behavior.

Common fields:

- `root`: Workspace root directory.
- `resume`: Resume existing workspace state when possible.
- `keep_failed`: Preserve failed workspaces for debugging.

### `plugins`

Defines enabled plugins.

Common fields:

- `enabled`: Ordered list of plugin identifiers.
- `default`: Default plugin for direct `run` invocations.

Built-in plugin identifiers:

- `technical-review`
- `security-review`

### `technical_review`

Configures the technical review plugin.

Common fields:

- `max_findings`
- `severity_threshold`
- `focus_areas`
- `report_formats`

### `security_review`

Configures the security review plugin.

Common fields:

- `max_findings`
- `severity_threshold`
- `include_sarif`
- `report_formats`

SAST pre-pass fields. When `sast_enabled` is `true`, the plugin runs the SAST
engine (configured by the top-level `sast` section) over the workspace before
the AI completion call and folds each match into the plugin's findings and
scoring signals.

| Key                       | Type   | Default                              | Description                                                                                          |
| ------------------------- | ------ | ------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `sast_enabled`            | bool   | `false`                              | Run the deterministic SAST pre-pass.                                                                 |
| `sast_rulesets`           | list   | `[builtin:crypto, builtin:security]` | Ruleset ids or directories to load for the pre-pass.                                                 |
| `sast_severity_threshold` | string | `warning`                            | Minimum severity kept: `info`, `warning`, or `error` (case-insensitive). Validated only when enabled |

### `sast`

Engine-wide settings for the SAST scanner, shared by `xzardgz sast scan`, the
`sast_scan` plugin, the `security_review` pre-pass, and the agent tool. The
engine is offline and never fetches rulesets.

| Key                    | Type    | Default           | Description                                                                          |
| ---------------------- | ------- | ----------------- | ------------------------------------------------------------------------------------ |
| `max_file_bytes`       | integer | `5242880` (5 MiB) | Files larger than this are skipped. Also bounds the size of rule files.              |
| `rule_timeout_ms`      | integer | `5000`            | Per-rule, per-file evaluation timeout. A timeout records a truncation, not an error. |
| `max_matches_per_file` | integer | `100`             | Cap on matches one rule may produce in one file. Hitting the cap records truncation. |
| `jobs`                 | integer | `0`               | Worker threads. `0` means the available parallelism. `sast scan --jobs` overrides it |
| `ruleset_sources_file` | path    | unset             | Sources manifest read by the `ruleset` subcommands. Unset uses the platform default  |

When `ruleset_sources_file` is unset, `xzardgz ruleset` looks for
`xzardgz/sources.yaml` in the platform configuration directory (`~/.config` on
Linux, `~/Library/Application Support` on macOS) if it exists.

### `sast_scan`

Configures the `sast_scan` workflow plugin and supplies the default rulesets and
finding cap for `xzardgz sast scan`.

| Key                    | Type    | Default                              | Description                                                                                                    |
| ---------------------- | ------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| `enabled`              | bool    | `true`                               | When `false`, the plugin run is skipped.                                                                       |
| `rulesets`             | list    | `[builtin:crypto, builtin:security]` | Ruleset ids or directories. Used by `sast scan` when no `--ruleset` flag is given.                             |
| `severity_threshold`   | string  | `warning`                            | Minimum severity for the plugin: `info`, `warning`, or `error`. An unrecognized value is treated as `warning`. |
| `max_findings`         | integer | `500`                                | Maximum findings reported by `sast scan` and the plugin.                                                       |
| `report_formats`       | list    | `[json]`                             | Extra files written by the plugin: `json`, `sarif`, `cyclonedx`. The Markdown report is always written.        |
| `ai_confidence_weight` | float   | `0.5`                                | Weight of the AI leg when blending scores. Consistent with the other plugins.                                  |
| `ai_analysis_enabled`  | bool    | `false`                              | Enable the AI confidence leg. The engine is deterministic, so it is opt-in.                                    |
| `confidence_threshold` | float   | `0.5`                                | Findings with a blended score below this are dropped unless they carry an absolute violation.                  |

With `ai_analysis_enabled: false` the blended score equals the static score
regardless of `ai_confidence_weight`.

Example:

```yaml
sast:
  max_file_bytes: 5242880
  rule_timeout_ms: 5000
  max_matches_per_file: 100
  jobs: 0
  ruleset_sources_file: ".xzardgz/sources.yaml"

sast_scan:
  enabled: true
  rulesets:
    - builtin:crypto
    - builtin:security
    - ./rules/internal
  severity_threshold: warning
  max_findings: 500
  report_formats:
    - json
    - sarif

security_review:
  sast_enabled: true
  sast_rulesets:
    - builtin:crypto
  sast_severity_threshold: warning
```

### `governance`

Controls repository policy checks.

Common fields:

- `enabled`
- `rules_path`
- `fail_on_violation`

### `watcher`

Controls watcher mode.

Common fields:

- `enabled`
- `max_concurrent_tasks`
- `result_publish_enabled`
- `once`

### `kafka`

Controls Kafka connectivity for watcher mode.

Common fields:

- `brokers`
- `group_id`
- `security_protocol`
- `sasl_mechanism`
- `sasl_username_env`
- `sasl_password_env`
- `ssl_ca_location`

### `topics`

Defines watcher topics.

Common fields:

- `task`: Input topic for task messages.
- `result`: Output topic for result messages.

### `matcher`

Restricts watcher task acceptance. Empty matcher configuration rejects all
messages.

Common fields:

- `event_types`
- `repositories`
- `plugins`
- `platforms`
- `metadata`

### `prompts`

Controls prompt template lookup.

Common fields:

- `directories`: Additional prompt template directories.
- `allow_overrides`: Allow project prompts to override built-ins.

### `mcp`

Configures MCP servers and allowed tools.

Common fields:

- `servers`: Named server definitions.
- `allowed_tools`: Explicit allow list per server.
- `timeout_seconds`: Tool discovery and invocation timeout.

### `model_metadata`

Controls model capability metadata.

Common fields:

- `cache_path`
- `refresh_on_start`
- `allow_degraded_metadata`

### `model_selection`

Controls automatic model selection.

Common fields:

- `enabled`
- `auto_fallback`
- `require_tools`
- `require_structured_output`
- `min_context_tokens`
- `preferred_models`
- `fallback_models`

### `scan_output`

Controls scan artifact writing.

Common fields:

- `path`
- `format`
- `overwrite`

### `reports`

Controls report writing.

Common fields:

- `output_dir`
- `formats`
- `overwrite`
- `include_diagnostics`

### `trace_transcript`

Controls transcript capture.

Common fields:

- `enabled`
- `redact_secrets`
- `output_dir`

### `project`

Stores project metadata for reports and watcher results.

Common fields:

- `name`
- `owner`
- `tags`

## Environment Variables

Common environment variables:

- `OPENAI_API_KEY`: OpenAI API key.
- `ANTHROPIC_API_KEY`: Anthropic API key.
- `XZARDGZ_CONFIG`: Default config path.
- `XZARDGZ_PROVIDER`: Provider override.
- `XZARDGZ_MODEL`: Model override.
- `XZARDGZ_WORKSPACE`: Workspace root override.
- `RUST_LOG`: Logging level, such as `info` or `debug`.

SAST environment variables are applied after the configuration file is parsed. A
value that cannot be parsed logs a warning and the current value is kept. Zero
is rejected for every numeric limit except `jobs`.

| Variable                               | Overrides                      | Notes                                                                                 |
| -------------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------- |
| `XZARDGZ_SAST_MAX_FILE_BYTES`          | `sast.max_file_bytes`          | Positive integer.                                                                     |
| `XZARDGZ_SAST_RULE_TIMEOUT_MS`         | `sast.rule_timeout_ms`         | Positive integer.                                                                     |
| `XZARDGZ_SAST_MAX_MATCHES_PER_FILE`    | `sast.max_matches_per_file`    | Positive integer.                                                                     |
| `XZARDGZ_SAST_JOBS`                    | `sast.jobs`                    | Integer; `0` means automatic.                                                         |
| `XZARDGZ_SAST_RULESET_SOURCES_FILE`    | `sast.ruleset_sources_file`    | Non-empty path.                                                                       |
| `XZARDGZ_SAST_SCAN_ENABLED`            | `sast_scan.enabled`            | `true`/`1`/`yes`/`on` or `false`/`0`/`no`/`off`.                                      |
| `XZARDGZ_SAST_SCAN_RULESETS`           | `sast_scan.rulesets`           | Comma-separated list; an empty list is ignored.                                       |
| `XZARDGZ_SAST_SCAN_SEVERITY_THRESHOLD` | `sast_scan.severity_threshold` | `info`/`low`, `warning`/`medium`, `error`/`high`/`critical`; stored as the base name. |
| `XZARDGZ_SAST_SCAN_MAX_FINDINGS`       | `sast_scan.max_findings`       | Positive integer.                                                                     |
| `XZARDGZ_SAST_RULESET_PATHS`           | (ruleset search path level 2)  | Path-list of directories (`:` on Unix), read by the resolver, not the config loader.  |

There are no environment overrides for `ai_confidence_weight`,
`ai_analysis_enabled`, `confidence_threshold`, `report_formats`, or the
`security_review.sast_*` keys.

## Validation Rules

- Configuration files must use the `.yaml` extension.
- Unknown top-level sections are rejected.
- Provider endpoints must pass security validation.
- Insecure endpoints require explicit opt-in.
- Empty watcher matcher configuration rejects all messages.
- MCP tools must be explicitly allowed before plugin use.
- SAST numeric limits set through environment variables must be greater than
  zero (`jobs` may be zero). Values in the YAML file are not range-checked.
- `security_review.sast_severity_threshold` must be `info`, `warning`, or
  `error` when `sast_enabled` is `true`; otherwise the plugin reports a
  configuration error.
- `sast_scan.severity_threshold` is not validated at load time; an unrecognized
  value behaves as `warning`.
- A missing or unusable SAST ruleset never fails a run; resolution warns and
  falls back to the builtin rulesets.
- Provider secrets must be referenced indirectly and must not be written to
  reports or transcripts.
