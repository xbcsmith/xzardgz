# Phase 6 Gap Closure Implementation

This document records the audit fixes applied to Phase 6 of the SAST scanning
tool plan (`docs/explanation/sast_scanning_tool_plan.md`): ruleset resolution,
the CLI surface, environment overrides and the engine boundary (Decision 1 and
Phase 1.2).

## Engine boundary

`src/scanner/sast/rule/resolve.rs` previously called
`crate::clients::rulesets::cache`. The engine must not depend on `src/clients/`,
so the resolver now reads the cache layout itself:

```text
<cache_root>/<source_id>/<resolved_commit>/bundle_manifest.yaml
```

- A private `CachedManifestView` deserialises only `allowed_by_policy` and
  `license_class`. Unknown manifest fields are ignored, and a missing
  `allowed_by_policy` fails closed (not allowed).
- The cache root is a parameter (`Option<&Path>`); `None` selects
  `default_cache_root()` (`<cache_dir>/xzardgz/rulesets`). Tests inject
  tempdirs.
- Source ids and commits must be a single normal path component, which blocks
  path traversal.
- `bundle_manifest.yaml` is never parsed as a rule file.
- Denial is typed: `load_cached_ruleset` returns a `ResolveOutcome` whose
  `skipped` list holds `SkippedRuleset { ruleset_id, reason }` with
  `RulesetSkipReason::{NotCached, ManifestUnreadable, NotAllowedByPolicy, InvalidCacheKey, ...}`.

`tests/sast_boundary.rs` enforces the boundary. It scans non-comment code in
`src/scanner/sast/**` for `use` statements and fully-qualified paths that
reference `clients`, `tools`, `plugins`, `reqwest` or `git2`; scans
`src/clients/rulesets/**` for `crate::scanner` and `scanner::sast`; and checks
that `src/tools/sast_tool.rs` and `src/plugins/sast_scan/` do not reference
`crate::clients`. Comments and string literals (for example rule text in
`embedded.rs`) do not trip it. Two further tests write manifests with the real
`BundleManifest` type and read them back through the engine reader, so the two
sides cannot drift apart silently.

## Search path (plan 6.1)

| Level | Source                                                                |
| ----- | --------------------------------------------------------------------- |
| 1     | `cli_rulesets` (builtin ids or directories), then `cli_ruleset_paths` |
| 2     | `XZARDGZ_SAST_RULESET_PATHS` (platform path-list separator)           |
| 3     | `<home>/.config/xzardgz/rulesets`                                     |
| 4     | Embedded `builtin:crypto` and `builtin:security`                      |

- Level 3 is built from `dirs::home_dir()` so it is `~/.config/xzardgz/rulesets`
  on every platform, not `dirs::config_dir()` (which is
  `~/Library/Application Support` on macOS). A missing level 3 directory is
  skipped silently because it is normally absent.
- A `--ruleset` entry that does not exist, or an unknown `builtin:` id, is
  recorded as a `SkippedRuleset`, produces a warning, and falls back to the
  builtin set instead of yielding zero rules.
- Precedence: the shadowing key is the base rule id (`rule.id`) compared across
  levels. A rule whose base id was already supplied by a higher level is dropped
  and listed in `ResolveOutcome::shadowed`; duplicates are never concatenated.
  Within one level, different rulesets keep distinct namespaced ids
  (`<ruleset_id>::<rule_id>`) and coexist.
- `resolve_rules_in(config, &SearchPaths)` returns a `ResolveOutcome` with
  `rules`, `skipped`, `shadowed` and `warnings`, so warnings are assertable.
  `resolve_rules(config)` keeps its previous signature for the tool and plugins.
- The `sast scan` command hands rules to the engine under their namespaced id,
  so two rulesets that define the same base id cannot be confused in results.

## CLI (plan 6.4)

- `--format` is a `ValueEnum` (`json`, `sarif`, `cyclonedx`; default `json`).
- `--severity` accepts `info`, `low`, `medium`, `high`, `critical` plus the
  aliases `warning` and `error`. Mapping: info and low to Info; medium and
  warning to Warning; high, critical and error to Error. Any other value is a
  clap usage error, as is a missing positional path.
- `execute_with_writer` takes an output writer so tests can capture what would
  be printed to stdout. `severity_passes_threshold` now takes a typed `Severity`
  threshold.

## Environment overrides

`Config::apply_env_overrides` handles `XZARDGZ_SAST_MAX_FILE_BYTES`,
`XZARDGZ_SAST_RULE_TIMEOUT_MS`, `XZARDGZ_SAST_MAX_MATCHES_PER_FILE`,
`XZARDGZ_SAST_JOBS`, `XZARDGZ_SAST_RULESET_SOURCES_FILE`,
`XZARDGZ_SAST_SCAN_ENABLED`, `XZARDGZ_SAST_SCAN_RULESETS` (comma-separated),
`XZARDGZ_SAST_SCAN_SEVERITY_THRESHOLD` and `XZARDGZ_SAST_SCAN_MAX_FINDINGS`. An
invalid value logs a warning and keeps the current value; zero is rejected for
every limit except `jobs`. The severity threshold accepts the plan levels and is
stored normalised as `info`, `warning` or `error`. `XZARDGZ_SAST_RULESET_PATHS`
remains owned by the resolver.

## Tests added

- `resolve.rs`: precedence across three levels, env over user level, external
  rule shadowing a builtin, same base id in two rulesets giving two namespaced
  ids, missing ruleset warning plus builtin fallback, unknown builtin, user
  directory handling, `SearchPaths::from_environment`, cache reader cases
  (allowed, denied, missing flag, unreadable, traversal, not cached).
- `commands/sast.rs`: stdout capture, `--output`, severity filtering, missing
  ruleset fallback, and the embedded fallback finding on an empty search path
  (plan 6.6).
- `cli.rs` and `tests/unit/cli_tests.rs`: parse-time validation, each format
  producing parseable JSON, SARIF and CycloneDX validated against the vendored
  schemas, and a self-scan of `src/scanner/sast` validated as SARIF.
- `config.rs`: environment overrides (valid, invalid, unset) and a YAML round
  trip of the `sast` and `sast_scan` blocks.
- `tests/sast_boundary.rs`: boundary checks and checker self-tests.
