# SAST Rule Parse and Compatibility Gate Implementation

## Overview

This document describes the two modules that form the front-end of the SAST rule
compilation pipeline:

- `src/scanner/sast/rule/compat.rs` -- the compatibility gate
- `src/scanner/sast/rule/parse.rs` -- the rule schema compiler

Together they convert a deserialized `RuleSchema` (produced by serde from a
semgrep-dialect YAML file) into a `CompileOutcome`: either a typed intermediate
representation (`RuleIr`) ready for the engine, or a `Skipped` record explaining
why the rule cannot be executed by this engine version.

## Order of operations

`compile_rule` runs in this order:

1. Validate the rule id against `^[a-zA-Z0-9._-]+$`. A bad id is an error even
   for rules that would otherwise be gated.
2. Reject `patterns:`-only constructs at the rule root.
3. Reject an unknown `mode` value.
4. Reject more than one formula root.
5. Validate and compile the formula tree (all tree invariants below). Errors
   here are returned even when the rule would later be gated.
6. Run the compatibility gate; return `Skipped` if any reason is found.
7. Require a formula root. This check is deliberately after the gate because
   `mode: taint`, `join`, and `extract` rules legitimately have no
   `pattern`/`patterns` root and must be skipped, not rejected.
8. Assemble the `RuleIr`.

## compat.rs

The gate is a pure inspection pass. It takes a `RuleSchema` and returns
`Vec<SkipReason>`. An empty vec means the rule is supported. Any non-empty vec
causes the entire rule to be skipped; a gated rule is never partially evaluated.

| Construct                                                        | Skip reason             |
| ---------------------------------------------------------------- | ----------------------- |
| `mode: taint`                                                    | `TaintMode`             |
| `mode: join`                                                     | `JoinMode`              |
| `mode: extract`                                                  | `ExtractMode`           |
| `mode: step`                                                     | `StepMode`              |
| `fix-regex`                                                      | `FixRegex`              |
| `pattern-propagators` (root or any term)                         | `PatternPropagators`    |
| Deep expression `<... ...>` in a pattern string                  | `DeepExpression`        |
| Typed metavariable `(Type $X)` in a pattern string               | `TypedMetavariable`     |
| `metavariable-analysis`                                          | `MetavariableAnalysis`  |
| `metavariable-comparison` outside the closed grammar or bad base | `UnsupportedComparison` |
| No language in `languages` that the engine supports              | `NoSupportedLanguage`   |

`RecursionLimitExceeded` is a runtime reason produced by the engine, not by the
gate. Mode matching is case-insensitive. `mode: search` is the default and is
not gated.

Every pattern string in the formula tree is scanned: the root `pattern`, and for
each term in `patterns` or `pattern-either` (recursing through nested
`pattern-either`) the `pattern`, `pattern-inside`, `pattern-not`,
`pattern-not-inside`, and the `pattern` of `metavariable-pattern`. Regex strings
(`pattern-regex`, `metavariable-regex`) are never scanned for pattern syntax.

A `base` option on `metavariable-comparison` outside `2..=36` is reported as
`UnsupportedComparison`, because `i64::from_str_radix` panics for such bases.

Reasons are deduplicated by equality: `SkipReason` derives `PartialEq` and `Eq`,
so `NoSupportedLanguage` values with different language lists are distinct.
`SkipReason` implements `Display` through `thiserror`.

### Limits of the textual detectors

- Contents of double-quoted string literals are blanked before detection, so
  `log("<... $X ...>")` is not flagged.
- Deep expression: an opening `<...` followed later by a closing `...>`. The
  type-argument ellipsis `Foo<...>` is not a deep expression and is not flagged.
- Typed metavariable: only the `(Type $X)` form, where `Type` is an identifier
  path that may contain `::`, `<`, and `>`. Rust keywords such as `mut`, `ref`,
  `dyn`, and `move` are excluded so `(mut $X)` is not flagged. The `($X : Type)`
  form is not detected because it is indistinguishable from a one-parameter
  function signature such as `fn f($X: Type)`. The detector may miss some typed
  metavariables; it is tuned to avoid false positives that would hide valid
  rules.

## parse.rs

### Invariants enforced

- Rule id matches `^[a-zA-Z0-9._-]+$` exactly. `/` is rejected (no embedded rule
  or fixture uses it).
- At most one formula root; exactly one for any rule that passes the gate.
- `pattern-not`, `pattern-not-inside`, `pattern-inside`, `metavariable-regex`,
  `metavariable-pattern`, `metavariable-comparison`, `metavariable-analysis`,
  and `focus-metavariable` are legal only as terms of a `patterns:` list. At the
  rule root (captured through `RuleSchema::extra`) or as an item of any
  `pattern-either` list they return `RuleParseError::MisplacedConstruct`.
- A single pattern term carries at most one positive construct (`pattern`,
  `pattern-inside`, `pattern-regex`, `pattern-either`); more is an `Invariant`
  error rather than silently dropping the extras.
- `patterns:` is non-empty and has at least one positive term.
- `pattern-either:` is non-empty and each item has exactly one positive
  construct.
- `mode`, if present, is one of `search`, `taint`, `join`, `extract`, `step`.

Note that real Semgrep also accepts `pattern-inside` as an item of a
`pattern-either` nested in `patterns:`. This engine rejects it by design (a
typed error rather than silent handling); rules that need it will surface as
parse errors.

Unknown keys inside a pattern term (for example `pattern-not-regex`) are still
ignored by serde and are not diagnosed; only unknown keys at the rule root that
are on the misplaced-construct list are rejected.

### Formula compilation

- `pattern` -> `Formula::Leaf(Leaf::Pattern)`
- `pattern-regex` -> `Formula::Leaf(Leaf::Regex)`
- `pattern-either` -> `Formula::Or`
- `patterns` -> `Formula::And { conjuncts, negations, conditions, focus }`

Terms in `patterns:` contribute additively: a term may carry one positive
construct together with `metavariable-*` conditions.

## Test coverage

compat.rs has one test per `SkipReason` variant the gate emits, asserting that
the exact reason is returned (not merely that the call succeeds), plus negative
tests: a normal multi-term rule, `mode: search`, a plain `fix`, type-argument
ellipsis, deep-expression text inside a string literal, regex strings, `base`
values 2/10/16/36 accepted and 0/1/37/100 gated, and ordinary Rust with
metavariables that must not be flagged as typed.

parse.rs has a valid and an invalid test for each invariant: id charset
(including `/`), misplaced constructs at the root and in `pattern-either`
(including nested), single positive construct per term, empty `pattern-either`,
unknown `mode`, and gate ordering (bad id and misplaced construct are errors for
gated rules; taint rule without a root is skipped).

## Related modules

`metadata.rs` deserialization behavior is described in
`phase1_foundation_implementation.md`.
