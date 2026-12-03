# SAST Conformance Fix: Hardcoded IV and Salt Rules

## Root Cause

Two first-party rules in `builtin:crypto` failed conformance in
`tests/sast_conformance.rs`
(`first_party_tests::test_first_party_rules_with_fixtures_all_pass` and
`first_party_tests::test_first_party_baseline_has_no_regressions`):

- `rust-hardcoded-iv` (`src/scanner/sast/rules/crypto/rust_hardcoded_iv.yaml`)
- `rust-hardcoded-salt`
  (`src/scanner/sast/rules/crypto/rust_hardcoded_salt.yaml`)

Both rules previously updated their `pattern-regex` to exclude zero-filled
repeat expressions such as `[0u8; 16]` so that mutable buffer allocations like
`let mut iv = [0u8; 16];` followed by `OsRng.fill_bytes(&mut iv);` (tested by
`testdata/sast/builtin/hardcoded_iv_negative.rs` and
`testdata/sast/builtin/hardcoded_salt_negative.rs`) would not trigger false
positives.

However, applying that exclusion uniformly across `let`, `let mut`, and `const`
also stopped matching immutable zero-filled arrays (`let iv = [0u8; 16];` and
`let salt = [0u8; 16];`) on line 2 of
`testdata/sast/conformance/rust-hardcoded-iv.rs` and
`testdata/sast/conformance/rust-hardcoded-salt.rs`. Because an immutable `let`
binding or `const` cannot be mutated by `OsRng.fill_bytes`, an immutable
zero-filled array literal is genuinely a hardcoded IV or salt.

## Solution

Updated the `pattern-regex` in both
`src/scanner/sast/rules/crypto/rust_hardcoded_iv.yaml` and
`src/scanner/sast/rules/crypto/rust_hardcoded_salt.yaml` to split immutable
bindings from mutable bindings within a single regex leaf:

1. **Immutable `let` or `const` (`(?:let|const)\s+...`)**: matches any array
   literal `[...]` (including `[0u8; 16]`, `[0x00; 16]`, `[42u8; 32]`, and
   comma-separated literals).
2. **Mutable `let mut` (`let\s+mut\s+...`)**: matches only comma-separated array
   literals or non-zero repeat literals, allowing zero-initialized mutable
   buffers (`let mut iv = [0u8; 16];`, `let mut salt = [0u8; 32];`) that are
   populated later from a CSPRNG.

Using a single `pattern-regex` alternation rather than `pattern-either` also
preserves single-leaf prefilter evaluation in
`src/scanner/sast/target/prefilter.rs`.

## Verification

Added regression tests in `tests/sast_conformance.rs` verifying both rules flag
immutable zero arrays, `const` zero arrays, and mutable non-zero or
comma-separated arrays while allowing mutable zero-initialized buffers:

- `first_party_tests::test_hardcoded_iv_distinguishes_immutable_and_nonzero_from_mutable_zero_buffer`
- `first_party_tests::test_hardcoded_salt_distinguishes_immutable_and_nonzero_from_mutable_zero_buffer`
