# CLI Reference

## Overview

The XZardgz CLI exposes a workflow harness command surface. Commands are grouped
around local workflow execution, scan artifact creation, plugin operations,
structural SAST scanning and ruleset management, watcher processing, provider
authentication, prompt management, and MCP inspection.

## Global Options

Common options may be accepted by multiple commands:

- `--config <PATH>`: Load configuration from a `.yaml` file.
- `--provider <NAME>`: Override the configured provider.
- `--model <NAME>`: Override the configured model.
- `--workspace <PATH>`: Use a specific workspace root or workspace instance.
- `--dry-run`: Validate and plan work without performing external side effects.
- `--trace-transcript`: Persist provider and tool transcripts when supported.

## Commands

### `run`

Run a local workflow plan or direct plugin invocation.

```bash
xzardgz run \
  --repository <PATH_OR_URL> \
  --plugin <PLUGIN> \
  --config <CONFIG_FILE> \
  --output <OUTPUT_DIR>
```

Important options:

- `--plan <PLAN_FILE>`: Load workflow settings from a plan file.
- `--repository <PATH_OR_URL>`: Repository path or clone URL.
- `--branch <BRANCH>`: Target branch.
- `--plugin <PLUGIN>`: Plugin identifier, such as `technical-review` or
  `security-review`.
- `--scan-artifact <PATH>`: Reuse an existing scan artifact.
- `--max-findings <N>`: Limit findings returned by a plugin.
- `--report-format <FORMAT>`: Request report formats such as `markdown`, `json`,
  or `sarif`.
- `--output <PATH>`: Report output directory.

### `scan`

Run repository scanning only and write a structured scan artifact.

```bash
xzardgz scan --repository <PATH_OR_URL> --output <SCAN_ARTIFACT>
```

Typical uses:

- CI preflight checks.
- Plugin development.
- Debugging matcher or ignore rules.
- Producing reusable input for `plugin run`.

### `plugin`

Inspect, validate, and run plugins.

```bash
xzardgz plugin list
xzardgz plugin schema <PLUGIN>
xzardgz plugin validate <PLUGIN> --config <CONFIG_FILE>
xzardgz plugin run <PLUGIN> --workspace <WORKSPACE>
xzardgz plugin run <PLUGIN> --scan-artifact <SCAN_ARTIFACT>
```

Subcommands:

- `list`: Show available plugin identifiers and metadata.
- `schema <PLUGIN>`: Print a plugin configuration schema.
- `validate <PLUGIN>`: Validate plugin-specific configuration.
- `run <PLUGIN>`: Run a plugin against a workspace or scan artifact.
- `formats <PLUGIN>`: Show supported report formats.

### `sast`

Run structural static analysis (SAST) over a local source tree. The engine is
offline: it never fetches rulesets or touches the network.

```bash
xzardgz sast scan <PATH> \
  [--ruleset <ID|PATH>]... \
  [--ruleset-path <DIR>]... \
  [--format json|sarif|cyclonedx] \
  [--output <FILE>] \
  [--jobs <N>] \
  [--severity <LEVEL>]
```

Arguments and options:

- `<PATH>`: Directory to scan. Required; omitting it is a usage error.
- `--ruleset <ID|PATH>`: Repeatable. A builtin id (`builtin:crypto`,
  `builtin:security`), a synced ruleset source id installed by `ruleset sync`,
  or a directory of YAML rule files. When given, it replaces the default set.
  When omitted, `sast_scan.rulesets` from the configuration is used, which
  defaults to both builtin rulesets.
- `--ruleset-path <DIR>`: Repeatable. Extra directory searched for rule files,
  loaded in addition to the `--ruleset` entries.
- `--format <FORMAT>`: Output projection, case-insensitive. `json` (default) is
  an array of match records, `sarif` is a SARIF 2.1.0 log, and `cyclonedx` is a
  CycloneDX 1.7 BOM with a `vulnerabilities` array. Any other value is a usage
  error.
- `--output <FILE>`: Write the report to a file instead of stdout.
- `--jobs <N>`: Worker threads. `0` (default) defers to `sast.jobs`, which
  itself defaults to automatic parallelism. A nonzero value overrides the
  configured `sast.jobs`.
- `--severity <LEVEL>`: Minimum severity to report. Default `warning`.

Severity levels and their mapping to the three engine severities:

| `--severity` value  | Engine severity | Reports                  |
| ------------------- | --------------- | ------------------------ |
| `info`, `low`       | `Info`          | Info, Warning, and Error |
| `medium`, `warning` | `Warning`       | Warning and Error        |
| `high`, `critical`  | `Error`         | Error only               |
| `error` (alias)     | `Error`         | Error only               |

Rule severities from Semgrep-dialect rules are mapped the same way (`ERROR`,
`HIGH`, `CRITICAL` to `Error`; `WARNING`, `MEDIUM` to `Warning`; `INFO`, `LOW`
to `Info`). An unrecognized rule severity falls back to `Warning`.

Examples:

```bash
# Scan with the default builtin rulesets and print JSON
xzardgz sast scan .

# Only the crypto rules, SARIF written to a file
xzardgz sast scan ./src --ruleset builtin:crypto --format sarif --output sast.sarif

# Builtin rules plus a directory of project-local rules, errors only
xzardgz sast scan . --ruleset builtin:crypto --ruleset-path ./rules --severity high

# CycloneDX vulnerabilities, eight workers
xzardgz sast scan . --format cyclonedx --jobs 8 --output sast.cdx.json
```

Behavior notes:

- Rule resolution warnings (a missing ruleset path, a fallback to the builtin
  set) are printed to stderr as `warning: ...` and never fail the run. See
  [Supply SAST Rulesets](../how-to/supply_sast_rulesets.md) for the search path.
- Findings are filtered by `--severity`, then capped at `sast_scan.max_findings`
  (default 500).
- Each match carries a namespaced rule id of the form `<ruleset_id>::<rule_id>`.

Exit codes:

- `0`: The scan completed, whether or not findings were reported. Findings do
  not change the exit status.
- Nonzero: Usage error (missing path, invalid `--format` or `--severity`),
  configuration error, an unreadable scan root, a rule file that fails to parse,
  or a failure writing the output file.

### `ruleset`

Manage external SAST ruleset sources. Fetching is explicit and happens only
through these commands; `sast scan` never uses the network. All subcommands
except `list` contact remote hosts as described below.

```bash
xzardgz ruleset list [--sources-file <FILE>]
xzardgz ruleset sync [<SOURCE>] [--sources-file <FILE>]
xzardgz ruleset doctor [--sources-file <FILE>]
xzardgz ruleset assess <SOURCE> [--sources-file <FILE>]
```

The sources manifest is chosen in this order: `--sources-file`,
`sast.ruleset_sources_file` from the configuration, then `xzardgz/sources.yaml`
inside the platform configuration directory (as reported by the `dirs` crate:
`~/.config` on Linux, `~/Library/Application Support` on macOS) when that file
exists. A missing manifest is not an error; the command reports that there is
nothing to do. A manifest that exists but is malformed (bad YAML, unknown field,
non-string source id) is a configuration error.

Subcommands:

- `list`: Show installed bundles (source id, pinned commit, rule count, licence
  class, policy verdict, source kind, whether it is the latest pin, observed
  licence) and the manifest sources (enabled, installed, declared licence, URL).
  Builtin rulesets are embedded in the binary and are not listed.
- `sync [<SOURCE>]`: For each enabled, non-ignored source (or the single named
  source, even if not enabled), fetch, pin the resolved commit SHA, observe and
  classify the licence, and write the bundle and `bundle_manifest.yaml` to
  `<cache_dir>/xzardgz/rulesets/<source_id>/<resolved_commit>/`. A commit that
  is already cached is not fetched again.
- `doctor`: Validate without scanning. An invalid source entry or malformed
  manifest is an error. An unreachable URL, a missing branch, or a digest
  mismatch on a contacted source is a warning, as is licence divergence or a
  policy-denied bundle in the cache. Disabled and ignored sources are not
  contacted.
- `assess <SOURCE>`: Fetch the source (or reuse the cache) and print a rule
  census: rule files, rules, unparseable files, language and `mode` histograms,
  per-construct counts, and an approximate likely-supported versus likely-gated
  split. The census is a YAML analysis in the acquisition layer, not a run of
  the engine parser; the engine's compile step remains the authoritative gate.

Source kinds in the manifest (`kind` field):

- `git` (default): shallow clone of `repository_branch`, optional
  `repository_commit` pin and `subdir`. Submodules are never fetched.
- `url`: a single YAML rule file over HTTPS, verified against a required SHA-256
  `digest`. Archives are not supported and `subdir` is not allowed.
- `oci`: declared but not implemented. `sync` and `doctor` report it as skipped
  or unimplemented.

Exit behavior:

- `sync`: A stale source (HTTP 404, redirect, unreachable host, missing branch,
  unreachable pin) or an `oci` source is reported as a warning and skipped, and
  the remaining sources are processed. A rejected source (traversing `subdir`,
  escaping symlink, digest mismatch, invalid entry) makes the command exit
  nonzero after all sources were processed.
- `doctor`: Only configuration errors produce a nonzero exit.
- `list` and `assess`: Report and exit `0`. `assess` of a skipped source prints
  the reason and still exits `0`.

See [Supply SAST Rulesets](../how-to/supply_sast_rulesets.md) for the manifest
format and the licence policy.

### `watch`

Start Kafka-backed watcher mode.

```bash
xzardgz watch --config <CONFIG_FILE>
```

Important options:

- `--kafka-brokers <BROKERS>`: Override configured Kafka brokers.
- `--input-topic <TOPIC>`: Override the task topic.
- `--output-topic <TOPIC>`: Override the result topic.
- `--matcher <PATH>`: Override matcher configuration.
- `--once`: Process a bounded batch for tests or scheduled jobs.
- `--max-concurrent-tasks <N>`: Limit concurrent task execution.
- `--no-publish-results`: Disable result publishing for local validation.

### `auth`

Manage provider authentication.

```bash
xzardgz auth login openai
xzardgz auth login anthropic
xzardgz auth login copilot
xzardgz auth login ollama
xzardgz auth status
xzardgz auth validate
xzardgz auth set-key openai
xzardgz auth remove-key openai
xzardgz auth logout openai
```

Supported provider names are `openai`, `anthropic`, `copilot`, and `ollama`.

### `prompts`

Manage prompt templates.

```bash
xzardgz prompts export --output ./prompts
xzardgz prompts validate --dir ./prompts
xzardgz prompts resolution-order
xzardgz prompts list --plugin technical-review
xzardgz prompts render --template technical-review/summary --context context.json
```

Typical uses:

- Export built-in templates for review.
- Validate custom prompt directories.
- Inspect prompt resolution order.
- Render a prompt with test context before plugin execution.

### `mcp`

Validate MCP client configuration and inspect available tools.

```bash
xzardgz mcp validate --config <CONFIG_FILE>
xzardgz mcp servers --config <CONFIG_FILE>
xzardgz mcp tools <SERVER> --config <CONFIG_FILE>
xzardgz mcp test-tool <SERVER> <TOOL> --config <CONFIG_FILE>
```

MCP tools must be explicitly allowed in configuration before plugins can use
them.

## Exit Behavior

Commands should return a nonzero status for invalid configuration,
authentication failure, repository access failure, plugin failure, report write
failure, and watcher validation failure. Plugin findings may also produce a
nonzero status when configured by workflow policy.
