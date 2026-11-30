# Regex Mode Engine Implementation

## Overview

The regex mode scanner is the first functional scanning engine in the SAST
pipeline. It handles rules whose `languages` field is set to `regex` or
`generic`. Unlike the AST-based engine, regex mode applies a `pattern-regex`
expression directly over raw file bytes without invoking any language parser.

This document describes the design decisions, data flow, and security properties
of `src/scanner/sast/engine/regex_mode.rs`.

## Scope

This implementation is Phase 1 of the SAST scanning tool plan. It delivers:

- `src/scanner/sast/engine/regex_mode.rs` - the regex-mode scanner
- `src/scanner/sast/engine/regex_limits.rs` - shared size-limited regex builder
- `src/scanner/sast/engine/mod.rs` - engine module declarations and re-exports
- `src/scanner/sast/error.rs` - `SastError` and `RuleParseError`
- `src/scanner/sast/rule/ir.rs` - compiled rule IR (`RuleIr`, `Formula`, `Leaf`)
- `src/scanner/sast/rule/metadata.rs` - `Severity`, `Confidence`, `RuleMetadata`
- `src/scanner/sast/rule/mod.rs` - rule submodule declarations
- `src/scanner/sast/mod.rs` - SAST module declarations

## Data Flow

```text
RuleIr (formula: Formula::Leaf(Leaf::Regex("..."))
    |
    v
RegexModeScanner::new()
    |-- collect_regex_patterns() walks formula tree -> Vec<&str>
    |       (typed RegexShapeError for shapes it cannot honour)
    |-- regex_limits::build_regex(pattern) for each alternative
    |       .size_limit(10_485_760)      <- NFA limit
    |       .dfa_size_limit(10_485_760) <- DFA cache limit
    v
RegexModeScanner { rule_id, compiled: Vec<regex::Regex> }
    |
    v
scan_bytes(content: &[u8], max_matches: usize)
    |-- String::from_utf8_lossy(content)  -> Cow<str>
    |-- build line_starts[] from content  -> Vec<usize>
    |-- for each compiled regex: captures_iter(text).take(max_matches)
    |       for each Captures:
    |           byte_start, byte_end from caps.get(0)
    |           snippet = text[byte_start..byte_end]
    |           line_start = partition_point(|s| s <= byte_start)
    |           line_end   = partition_point(|s| s <= byte_end - 1)
    |           metavariables: {$NAME -> value} for each named group
    |-- if more than one alternative: stable sort by (start, end),
    |       dedup identical ranges, truncate to max_matches
    v
Vec<RegexMatch>
```

## Formula Shapes

`collect_regex_patterns` returns every `pattern-regex` string the rule needs, or
a typed `RegexShapeError`. Regex mode never evaluates a subset of a formula: a
shape it cannot honour is rejected, the rule is reported as skipped, and nothing
is partially evaluated.

| Formula shape                                                 | Behaviour                        |
| ------------------------------------------------------------- | -------------------------------- |
| `Leaf(Regex(p))`                                              | One regex                        |
| `Or(alts)` of supported shapes (`pattern-either`)             | Union of every alternative       |
| `And` with exactly one conjunct and nothing else              | Same as that conjunct            |
| `And` with several conjuncts, negations, conditions, or focus | Rejected (`Unsupported`)         |
| `Inside(_)`                                                   | Rejected (needs AST containment) |
| `Or` containing an AST `pattern` leaf                         | Rejected (`Unsupported`)         |
| Formula with no regex leaf anywhere                           | Rejected (`NoRegexLeaf`)         |
| More than 256 alternatives or nesting deeper than 32          | Rejected (`Unsupported`)         |

Earlier versions searched for the first regex leaf and, for `Or`, only the first
alternative. That silently dropped later alternatives of a `pattern-either`
rule, which is partial evaluation. The union semantics above replace it: each
alternative is applied to the content, results are ordered by position, matches
covering exactly the same byte range are reported once (the earlier alternative
wins and supplies the named-capture metavariables), and `max_matches` is applied
after the union.

Regex mode never touches the AST layer. The module imports nothing from
`sast::ast`, `tree_sitter`, or `ast_grep`; two tests assert this (one
structurally over the module source, one by checking a `ParseCache` that is
never consulted keeps `parse_count() == 0`).

## ReDoS Mitigation

All regexes are compiled through the single shared builder in
`src/scanner/sast/engine/regex_limits.rs`, which `metavariable-regex` also uses:

```rust
pub const REGEX_SIZE_LIMIT: usize = 10_485_760; // 10 MiB
pub const REGEX_DFA_SIZE_LIMIT: usize = 10_485_760;

RegexBuilder::new(pattern)
    .size_limit(REGEX_SIZE_LIMIT)
    .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
    .build()
```

`regex_limits` also exposes `build_regex_set` (same limits on `RegexSet`) and
`build_regex_cached`, a bounded (1024 entries) pattern-keyed cache used by
`metavariable-regex` so the anchored regex is compiled once rather than once per
candidate range.

The `size_limit` bounds the NFA instruction count. The `dfa_size_limit` bounds
the lazy DFA cache. Any pattern whose compiled representation would exceed 10
MiB is rejected at rule-load time with `SastError::RegexCompile`, not at scan
time. This means the cost of a pathological regex is paid once during startup,
not once per scanned file.

The `regex` crate uses a Thompson NFA that does not exhibit catastrophic
backtracking. However, patterns with very large alternations can still produce
enormous automata that consume significant memory and CPU during DFA
construction. The 10 MiB limit prevents this class of resource exhaustion.

## UTF-8 Handling

`scan_bytes` accepts raw `&[u8]`. Invalid UTF-8 sequences are replaced with the
Unicode replacement character (U+FFFD) via `String::from_utf8_lossy` before
matching. This means:

- The scanner never panics on arbitrary file content.
- Byte offsets reported in `RegexMatch` refer to positions in the lossy-decoded
  string, which may differ from positions in the original bytes when invalid
  sequences are present.
- For files that are expected to be valid UTF-8 (Rust, YAML, JSON source), the
  offsets are exact.

## Line Number Calculation

Line numbers are computed by maintaining a sorted `Vec<usize>` (`line_starts`)
of the byte offsets at which each line begins. The first entry is always `0`. A
newline at byte `i` causes `i + 1` to be appended.

Given a byte offset, the 1-based line number is found with a binary search:

```rust
line_starts.partition_point(|&s| s <= byte_offset)
```

`partition_point` returns the count of elements satisfying the predicate, which
equals the 1-based line number. This is O(log n) in the number of lines.

The `line_end` of a match uses `byte_end.saturating_sub(1)` as the lookup
offset. This prevents a match that ends exactly at the start of a new line from
being reported as ending on that next line.

## Metavariable Binding

Named capture groups in the regex are bound as `$NAME` metavariables. The group
name is uppercased unconditionally so that `(?P<token>...)` and `(?P<TOKEN>...)`
both produce the key `$TOKEN`. This matches Semgrep's convention.

Unnamed groups (positional groups) are not exposed as metavariables.

## Error Types

| Error variant             | Condition                                                                                                          |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `SastError::Internal`     | No `Leaf::Regex`, or a formula shape regex mode cannot evaluate faithfully (message carries the `RegexShapeError`) |
| `SastError::RegexCompile` | Regex syntax error or compiled size exceeds 10 MiB                                                                 |

## Testing

The unit test suite covers:

| Test category       | Tests                                                                                                                                                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Constructor success | valid regex, rule_id propagated                                                                                                                                                                                                               |
| Constructor failure | no regex leaf, invalid syntax, oversized pattern                                                                                                                                                                                              |
| Basic matching      | simple match, no-match, byte offsets, snippet content                                                                                                                                                                                         |
| Metavariables       | single group, multiple groups, uppercase normalisation                                                                                                                                                                                        |
| max_matches limit   | limit=3 from 8 matches, limit=0 returns empty                                                                                                                                                                                                 |
| UTF-8 handling      | purely invalid bytes produce no matches without panicking                                                                                                                                                                                     |
| Line numbers        | single-line match, multi-line span, first-line match                                                                                                                                                                                          |
| Formula shapes      | Or union (order, dedup, max_matches, nested, per-alternative named groups); single-conjunct And; rejection of Or with a pattern leaf, multi-conjunct And, negations, conditions, focus, Inside, empty Or, too many alternatives, deep nesting |
| No AST parsing      | `ParseCache` parse count stays 0; module source has no AST references                                                                                                                                                                         |
| Shared limits       | oversized pattern rejected through the shared builder                                                                                                                                                                                         |
| byte_to_line helper | offset 0, mid-line, line boundary, past last known line                                                                                                                                                                                       |

All tests follow the `test_<function>_<condition>_<expected>` naming convention.
