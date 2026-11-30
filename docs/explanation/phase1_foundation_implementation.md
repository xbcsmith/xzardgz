# Phase 1: SAST Foundation

## Overview

Phase 1 builds the types and front-end that every later SAST phase uses:
language detection, AST parsing and diagnostics, errors, configuration, rule
schema and metadata, the structural compiler, the compatibility gate, and the
first-party rules. All code lives under `src/scanner/sast/` and does not import
from `src/clients/`, `src/tools/`, or `src/plugins/`.

## ast/lang.rs

`Language` has three variants: `Rust` (tree-sitter AST), and `Regex` and
`Generic` (text-only, no AST).

- `from_extension` is case-insensitive and recognises only `rs`.
- `from_path` resolves in this order: a recognised extension; an unrecognised
  extension returns `Generic` without consulting the shebang; with no extension,
  at most the first 256 bytes are read (`File` plus `take`) and decoded with
  `String::from_utf8_lossy`, so a multi-byte character cut at the 256-byte
  boundary or invalid bytes after the first line do not prevent detection. A
  first line `#!` naming `rust-script`, `cargo`, `cargo-script`, `rust`, or
  `rustc` (directly or through `env`, including `env -S`) yields `Rust`.
  Everything else, including unreadable files, defaults to `Generic`.
- `from_semgrep_name` maps `rust`, `regex`, `generic` (case-insensitive).

## ast/parse.rs and ast/diagnostics.rs

`ParseCache` parses a file at most once per path and enforces the configured
maximum file size. `ErrorNodeDensity` counts `ERROR` and `MISSING` nodes in a
tree. `ratio()` is `error_nodes / total_nodes`, `0.0` for an empty tree.
`is_degraded(threshold)` is strictly `ratio() > threshold`: a ratio equal to the
threshold is not degraded, threshold `0.0` flags any file with at least one
error node, and `1.0` flags nothing. It only reports; the caller decides whether
to skip a file.

## error.rs

- `RuleParseError`: `MissingField`, `InvalidValue`, `InvalidId`,
  `UnsupportedConstruct`, `Invariant`, `MisplacedConstruct` (new), `Schema`,
  `Yaml`.
- `SkipReason` now derives `PartialEq` and `Eq` and implements `Display` through
  `thiserror`.
- `SastError` converts into `PipelineError::Scanner` through
  `From<SastError> for PipelineError`; `src/error.rs` has a test for that
  conversion.

## config.rs

`SastEngineConfig` holds `max_file_bytes` (default 5 MiB), `rule_timeout_ms`
(default 5000), `max_matches_per_file` (default 100), and `jobs` (default 0,
meaning available parallelism). It is wired into `Config` in a later phase.

## First-party rules

Apache-2.0 rules authored in-house live in `src/scanner/sast/rules/crypto/` and
`src/scanner/sast/rules/security/` and are embedded in the binary. None use a
`/` in the rule id.

## Rule metadata (rule/metadata.rs)

- `cwe`, `owasp`, `references`, and `technology` accept a string or a list in
  YAML. The public field type stays `Option<Vec<String>>`, so consumers
  (outputs, scoring) are unchanged; a `deserialize_with` function normalises
  through `StringOrVec`.
- `Confidence`, `Likelihood`, `Impact`, and `Category` are closed enums with an
  `Unknown` variant and a case-insensitive custom deserializer. An unrecognised
  value, or a non-string value, becomes `Unknown` and never fails the parse.
  `Category::Other` was renamed to `Category::Unknown`; the legacy spelling
  `other` deserializes to `Unknown`. `best-practice`, `best_practice`, and
  `bestpractice` are accepted.
- `Severity` has deliberately no `Unknown` variant: adding one would break the
  exhaustive matches in SARIF output, scoring, and the plugin reports. Instead a
  custom deserializer is case-insensitive, folds Semgrep's extended vocabulary
  (`CRITICAL` and `HIGH` to `Error`; `MEDIUM` to `Warning`; `LOW`, `INVENTORY`,
  and `EXPERIMENT` to `Info`), and maps any unrecognised or non-string value to
  `Warning`. `Warning` is chosen because it neither hides a finding nor
  escalates it to a blocking error.
- New `RuleMetadata` fields: `likelihood`, `impact`, and `source_rule_url` (YAML
  key `source-rule-url`). `license` is retained.

## Rule schema, parse, and compat gate

`RuleSchema` gained an `extra` map (serde `flatten`) that captures unmodelled
root keys so misplaced constructs can be rejected instead of dropped. The
compiler's invariants, the gate's skip reasons, and the textual detectors'
limits are documented in `sast_rule_parse_compat_implementation.md`. In short:
id validation and structural invariants run first and are errors even for rules
that would be gated; the gate then skips unsupported rules entirely.

## Tests

Run `cargo test --lib scanner::sast::rule`, `scanner::sast::ast`, and
`scanner::sast::error`, plus `cargo test --lib error::`. Tests cover each
language-detection case (uppercase extension, split UTF-8 at the probe boundary,
non-Rust shebang), every `SkipReason` the gate emits plus negative cases, every
parse invariant with valid and invalid inputs, and metadata string-or-list and
unknown-value handling.
