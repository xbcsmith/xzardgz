# Compare Module Implementation

## Overview

This document describes the implementation of
`src/scanner/sast/engine/compare.rs`, the closed-grammar comparison expression
evaluator added as part of Phase 3 of the SAST engine. It also records the
coordinated changes to `range.rs` and `formula.rs` needed to introduce the
`MetavarValue` type.

## Files Created or Updated

| File                                 | Status  | Description                                            |
| ------------------------------------ | ------- | ------------------------------------------------------ |
| `src/scanner/sast/engine/compare.rs` | Created | Comparison expression evaluator and public API         |
| `src/scanner/sast/engine/range.rs`   | Updated | Added `MetavarValue` struct; updated `MetavarBindings` |
| `src/scanner/sast/engine/formula.rs` | Updated | Updated binding collection to produce `MetavarValue`   |
| `src/scanner/sast/engine/mod.rs`     | Updated | Exports `compare` module and new `MetavarValue` type   |

## Motivation

Phase 3 of the SAST engine adds support for `metavariable-comparison`, a Semgrep
rule condition that numerically compares a bound metavariable against a literal
or another metavariable. To make this safe and auditable, the engine uses a
closed grammar: only a strict subset of expressions is accepted. Any expression
that falls outside the grammar causes the parent rule to be skipped rather than
failing silently or panicking.

## MetavarValue Type Change

Previously `MetavarBindings` mapped metavariable names to plain `String` values.
Phase 3 requires the engine to know not only the bound text but also the byte
offsets of the matched node in the source file (for future `focus-metavariable`
and span-reporting features). `MetavarValue` captures all three:

```rust
pub struct MetavarValue {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

pub type MetavarBindings = BTreeMap<String, MetavarValue>;
```

The `intersect` function in `range.rs` now compares only the `text` field when
checking binding compatibility. This preserves the original semantic (two
bindings are compatible when they agree on the captured text) while
accommodating the new positional metadata.

## Supported Grammar

```text
expr     := or_expr EOF
or_expr  := and_expr ('or' and_expr)*
and_expr := not_expr ('and' not_expr)*
not_expr := 'not' not_expr | cmp_expr
cmp_expr := value (cmp_op value)?
cmp_op   := '<' | '<=' | '>' | '>=' | '==' | '!='
value    := METAVAR | NUMBER
METAVAR  := '$' [A-Z_][A-Z0-9_]*
NUMBER   := decimal integer or float literal
```

Everything outside this grammar produces `CompareError::UnsupportedConstruct`,
including arithmetic operators (`+`, `-`, `*`, `/`), parentheses, brackets,
string literals, and unknown identifiers.

## Architecture

### Lexer (`tokenize`)

The lexer is a single-pass character iterator that emits tokens or returns
`CompareError::UnsupportedConstruct` on the first rejected character. The token
set is minimal:

- `Token::MetaVar(String)` — `$[A-Z_][A-Z0-9_]*`
- `Token::Number(f64)` — decimal integer or float
- `Token::And`, `Token::Or`, `Token::Not` — lowercase keywords
- `Token::Lt`, `Token::Lte`, `Token::Gt`, `Token::Gte`, `Token::Eq`,
  `Token::Neq` — comparison operators

### Recursive-Descent Parser (`Parser`)

The parser implements the grammar directly as a set of mutually recursive
methods on the `Parser<'a>` struct. Parsing and evaluation are fused in a single
pass: each parse method returns the `bool` result of evaluating its
sub-expression rather than building an intermediate AST.

Two modes are supported:

- **Evaluation mode** (`Parser::for_eval`): metavariable names are resolved from
  the supplied `MetavarBindings`.
- **Validation mode** (`Parser::for_validate`): every metavariable reference
  returns dummy `0.0`; no bindings are needed. Used at rule compile time.

### Metavariable Resolution (`resolve_to_f64`)

Conversion of bound text to `f64` follows the `CompareOptions`:

0. `base` is validated first; a value outside `2..=36` returns
   `CompareError::UnsupportedConstruct` (see Robustness Limits).
1. If `strip` is `true`, the text is normalised in this order:
   1. surrounding ASCII whitespace is trimmed;
   2. one trailing Rust numeric suffix (`u8`..`u128`, `usize`, `i8`..`i128`,
      `isize`, `f32`, `f64`) is removed when it follows a digit or `_` and its
      leading letter is not a digit in the active base (so `f32` is kept as hex
      digits under `base: 16`); underscores directly before the suffix
      (`2048_u32`) are dropped;
   3. trailing alphabetic characters and ASCII whitespace that are not digits in
      the active base are removed (`"1024k"` becomes `"1024"`; under `base: 16`
      `"ff"` is left intact);
   4. underscores between digits are removed (`1_024` becomes `1024`); a
      leading, trailing, or otherwise unpaired underscore is a `TypeMismatch`.
2. If `base` is `Some(b)`, the text is parsed as a signed integer in base `b`
   via `i64::from_str_radix`, then cast to `f64`.
3. Otherwise the text is parsed as a decimal float via `str::parse::<f64>()`.
   Non-finite results (`inf`, `nan`, `1e999`) are rejected.

Failure at any step returns `CompareError::TypeMismatch`. Without `strip`,
suffixes and underscores are not interpreted (`"2048u32"` is a `TypeMismatch`).

### Robustness Limits

The expression and options come from rule YAML, so `metavariable-comparison`
must not behave as a general eval or crash the scan:

| Limit                             | Value / behaviour                                       |
| --------------------------------- | ------------------------------------------------------- |
| `MAX_EXPR_CHARS`                  | 4096 characters; longer is `UnsupportedConstruct`       |
| `MAX_NOT_DEPTH`                   | 64 chained `not`; more is `UnsupportedConstruct`        |
| `not` parsing                     | Iterative, so no stack growth regardless of the cap     |
| Numeric literal overflowing `f64` | `UnsupportedConstruct`                                  |
| `base` outside `2..=36`           | `UnsupportedConstruct` from `validate_options` and eval |
| Division / any arithmetic         | `UnsupportedConstruct` (outside grammar)                |
| Evaluation order                  | Full syntax validation before any metavar is resolved   |

`validate_options(base)` is public so the rule compatibility gate can reject a
bad `base` at rule compile time. `i64::from_str_radix` and `char::is_digit`
panic for a radix outside `2..=36`; the base is validated both up front in
`eval_comparison` and again inside `resolve_to_f64` (defence in depth).

Division by zero cannot occur: `/` is rejected by the lexer, which the
`test_eval_comparison_division_by_zero_returns_unsupported_construct` test pins.

### Operator Precedence

Precedence is encoded structurally in the grammar:

```text
not  >  and  >  or
```

`not` binds most tightly (prefix unary), followed by `and` (left-to-right), then
`or` (left-to-right). This matches Python's operator precedence, which Semgrep
uses as a reference.

## Error Handling

`CompareError` has three variants (the robustness limits above reuse
`UnsupportedConstruct` so downstream exhaustive matches are unaffected):

| Variant                | Meaning                                        | Caller action  |
| ---------------------- | ---------------------------------------------- | -------------- |
| `UnsupportedConstruct` | Expression outside supported grammar           | Skip the rule  |
| `UnboundMetavar`       | Metavar referenced but not present in bindings | Skip the match |
| `TypeMismatch`         | Bound text could not be parsed as a number     | Skip the match |

None of these variants are fatal; the engine continues scanning with other rules
and matches.

## Testing

The test suite in `compare.rs` covers all 16 required cases:

- All six comparison operators (`<`, `<=`, `>`, `>=`, `==`, `!=`) at true and
  false boundaries
- `and`-higher-than-`or` operator precedence (bindings chosen to produce
  different results under the two interpretations)
- `strip` option removing a trailing alphabetic suffix
- `base` option parsing hexadecimal text (`"1000"` as `0x1000 = 4096`)
- `TypeMismatch` for non-numeric bound text
- `UnsupportedConstruct` for division, addition, and parentheses
- `validate_comparison` accepting a valid expression
- `validate_comparison` rejecting an arithmetic expression

Robustness tests added later cover: base validation (`validate_options`, eval
with bases 0, 1, 37, `u32::MAX`, with and without `strip`), base 36, the `not`
depth cap (at and over the limit), 1000-`not` input not overflowing the stack,
expression length limits, huge numeric literals, non-finite bound text, syntax
errors taking precedence over unbound metavariables, division by zero, `strip`
with Rust suffixes / underscores / hex digits, and a deterministic xorshift64
test generating 2000 expressions (valid tokens, garbage, nested `not`, huge
numbers, bad bases). It asserts via `catch_unwind` that nothing panics, that
results are deterministic, that every result is a `bool` or a typed error, that
a validated syntax error is always the reported error, and that an invalid base
is always an error.

The updated `range.rs` test suite verifies that `MetavarValue` bindings compare
correctly in `intersect`, `union`, and the `RangeWithMetavars` struct.
