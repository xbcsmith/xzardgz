# Phase 4: Targeting, Prefilter, and Parallel Execution

This document describes the audit fixes applied to the Phase 4 file targeting,
prefilter, and `SastEngine` facade code.

## Prefilter soundness

`src/scanner/sast/target/prefilter.rs` now derives one predicate tree per rule:
`Idents | Regexp | And | Or`, with no `Not`.

- A pattern with no usable identifier yields `None` ("must analyse").
- `And` drops `None` children, because every remaining conjunct is still
  required. It is `None` only if all children are `None`.
- `Or` is `None` when any alternative is `None`. Previously a literal from one
  branch was merged in, so a file matching only a signal-less branch such as
  `$Y` would have been skipped wrongly.
- `Inside` contributes its inner predicate. Negations, conditions, and focus
  never contribute.
- A file passes if any rule predicate holds. If any rule is `None`, every file
  passes.

One `AhoCorasick` automaton and one `RegexSet` are built over the union of all
rules. A single overlapping pass produces hit sets, and each rule predicate is
evaluated against them.

### Literal soundness

Literals are maximal ASCII identifier runs of at least three characters that
start with a letter or underscore. Whitespace and formatting cannot split them.
Runs touching `$` are dropped. Rust keywords are dropped, because the engine
matches with relaxed strictness and may skip optional unnamed keyword tokens
such as `move` or `unsafe`. Regex-mode rules use the same first-regex selection
as the regex-mode scanner.

### Build failures

An automaton or regex-set build failure, or an invalid or oversized per-rule
regex, never causes files to be skipped. The prefilter falls back to analysing
every file and logs a warning. Regexes are validated one by one with 10 MiB size
limits, and the set is built with `RegexSetBuilder` using the same limits. The
engine builds the prefilter only over rules that will actually run, so a regex
rule skipped at scan time does not disable filtering for the others.

### The negation assertion

The plan asks for an assertion that `SkipReason::NegationInPrefilter` is never
produced. That variant does not exist, so the assertion holds structurally.
Tests instead show that negations never enter the predicate, the literal table,
or the regex table.

## Discovery

The `ignore` crate does not skip `.git` once `hidden(false)` is set, so `.git`
was being walked. A `filter_entry` now prunes any entry named `.git`, covering
both directories and worktree pointer files. A single walk error is recorded and
the walk continues. `discover_files_detailed` returns a `DiscoveryOutcome` with
`skipped_binary`, `skipped_too_large`, and `walk_errors`. `discover_files` is a
wrapper that returns only the paths.

## Engine facade

- File size is checked from metadata before reading, and the read is bounded.
- `skipped_file_count` includes binary and oversized files rejected at
  discovery.
- `with_prefilter(bool)` toggles the prefilter for differential testing.
- `jobs == 0` is resolved with `resolve_jobs` (`available_parallelism`).
- `scan_files(root, files)` scans an explicit file list. Entries with `..`,
  outside `root`, or escaping through symlinks are rejected. Missing files are
  recorded as errors. The list is de-duplicated and sorted.
- A recovered panic becomes a `ScanError` of kind `Panic` with its message. It
  is counted in `panic_count`, not as scanned, skipped, or parse-error.
- `ParseCache` reads files itself and fails on non-UTF-8 input, so it was not
  wired in. An engine-level parse counter (`parse_count`) is exposed instead.

`SastScanReport` is unchanged, because its fields are constructed literally in
the SARIF and CycloneDX tests. New diagnostics are returned by `scan_detailed`
and `scan_files_detailed` as `SastScanDetail` (`report`, `errors`,
`panic_count`, `prefiltered_file_count`, `parse_count`). `scan` and `scan_files`
return the plain report.

## Tests

- Prefilter: `Or` with a bare branch is `None`, `And` drops `None`, negation
  never contributes, `Inside` contributes its inner predicate, build-failure
  fallbacks, overlapping literals, reformatted source.
- Differential: Or, regex, negation, and Inside rules over a multi-file tree
  with the prefilter on and off. The serialised JSON must be identical.
  Prefiltered files must never be parsed (`parse_count` assertions).
- Determinism across `jobs` of 1, 4, and 0.
- Real panic isolation through a test-only fault hook.
- Discovery: a real `.git/config` is never returned, binary and oversized
  counts, walk-error isolation.
- `scan_files`: subset scan, outside-root rejection, symlink escape, missing
  file, de-duplication.
