# Phase 3 Robustness Implementation

## Overview

This document records the audit fixes applied to the SAST engine's
`metavariable-comparison` evaluator, the regex-mode scanner, and regex
compilation. They implement the Phase 1 regex limits, the Phase 3 never-panic
requirement, and the Threat Model entries for `metavariable-comparison` used as
a general eval and for ReDoS via rule-supplied regexes in
`docs/explanation/sast_scanning_tool_plan.md`.

## Files Changed

| File                                      | Change                                                     |
| ----------------------------------------- | ---------------------------------------------------------- |
| `src/scanner/sast/engine/compare.rs`      | Base validation, length and depth caps, strip handling     |
| `src/scanner/sast/engine/regex_limits.rs` | New shared size-limited regex builder and cache            |
| `src/scanner/sast/engine/regex_mode.rs`   | Union of `pattern-either`, rejection of unsupported shapes |
| `src/scanner/sast/engine/conditions.rs`   | `metavariable-regex` uses the shared cached builder        |
| `src/scanner/sast/engine/mod.rs`          | Module docs refreshed; new module and re-exports           |

## Comparison Evaluator

- **Panic on bad base.** `i64::from_str_radix` (and `char::is_digit`) panic when
  the radix is outside `2..=36`, and the base comes from rule YAML. The new
  public `validate_options(base)` returns `CompareError::UnsupportedConstruct`
  for such a base. `eval_comparison` calls it before doing anything else and
  `resolve_to_f64` re-checks it. The rule compatibility gate should call
  `validate_options` at compile time so the rule is skipped rather than failing
  per match.
- **Unbounded recursion.** `not` parsing was recursive, one frame per keyword.
  It is now iterative with a cap of `MAX_NOT_DEPTH` (64). Expressions longer
  than `MAX_EXPR_CHARS` (4096) are rejected before tokenisation. No other parse
  function recurses (grouping is not in the grammar).
- **Non-finite numbers.** Numeric literals that overflow `f64` and bound text
  such as `inf`, `nan`, or `1e999` are rejected, so comparisons never run on
  `inf` or `NaN`.
- **No partial evaluation.** `eval_comparison` validates the whole syntax before
  resolving any metavariable, so a malformed expression reports a syntax error
  even if an earlier operand is unbound or non-numeric.
- **`strip` semantics.** With `strip: true`, whitespace is trimmed, one Rust
  numeric suffix (`u8`..`u128`, `usize`, `i8`..`i128`, `isize`, `f32`, `f64`) is
  removed, trailing non-digit alphabetic characters are removed, and underscores
  between digits are dropped (`2048u32`, `2048_u32`, `1_024`, `1_000_000u64`).
  Suffix and alphabetic stripping are base-aware, so hex text such as `ff` or
  `1f32` under `base: 16` keeps its digits. A misplaced underscore is a
  `TypeMismatch`. The grammar stays closed: no `0x` prefixes or other literal
  forms are interpreted.
- **Division by zero.** Division is outside the grammar and rejected by the
  lexer as `UnsupportedConstruct`; a dedicated test records that there is no
  division-by-zero path.
- **Success criterion test.** A deterministic xorshift64 generator (no new
  dependencies) produces 2000 expressions mixing valid tokens, garbage, long
  `not` chains, huge numbers, long inputs, and invalid bases. Each is evaluated
  under `std::panic::catch_unwind`; the test asserts no panic, deterministic
  results, a `bool` or typed error every time, syntax errors always surfaced,
  and bad bases always rejected.

`CompareError` gained no new variants so the exhaustive match in `conditions.rs`
is unaffected; resource-limit and base failures use `UnsupportedConstruct`.

## Shared Regex Builder

`regex_limits.rs` is the single place rule-supplied regexes are compiled:

- `build_regex(pattern)` and `build_regex_set(patterns)` apply
  `REGEX_SIZE_LIMIT` (`size_limit`) and `REGEX_DFA_SIZE_LIMIT`
  (`dfa_size_limit`), both 10 MiB.
- `build_regex_cached(pattern)` memoises compilations by pattern text in a
  process-wide `Mutex<HashMap<String, Arc<Regex>>>`, bounded at 1024 entries
  (cleared when full) and not caching failures. `metavariable-regex` used to
  rebuild its anchored regex for every range of every condition; it now goes
  through this cache. Compilation occurs outside the lock.
- `regex_mode.rs` no longer holds a private limit constant.

Tests cover the constants, valid and invalid patterns, an oversized literal and
oversized nested repetition returning `CompiledTooBig`, a combined `RegexSet`
over the limit, anchors not being added, matching a large haystack under the DFA
limit, and cache sharing, distinctness, failure handling, and capacity overflow.
The `dfa_size_limit` is a runtime cache bound with no deterministic compile-time
failure at 10 MiB, so it is verified by constant assertion and by matching
succeeding on a large input.

## Regex Mode Shape Handling

The old `extract_regex_pattern` returned the first regex leaf it found and, for
`Or`, only the first alternative. That partially evaluated `pattern-either`
rules and ignored negations and conditions attached to a `patterns:` block.
`collect_regex_patterns` now returns all regexes of an `Or` (evaluated as a
union, ordered by position, identical ranges deduplicated) and a typed
`RegexShapeError` (`NoRegexLeaf` or `Unsupported`) for anything it cannot
evaluate faithfully: multi-conjunct `And`, negations, conditions, focus,
`Inside`, `Or` mixed with AST patterns, more than 256 alternatives, or nesting
deeper than 32. `RegexModeScanner::new` maps these to `SastError::Internal`, so
callers already report the rule as skipped. Tests assert regex mode does not use
the AST layer (plan 1.6).

## Verification

```text
cargo test --lib scanner::sast::engine::compare
cargo test --lib scanner::sast::engine::regex
cargo clippy --all-targets --all-features -- -D warnings
```
