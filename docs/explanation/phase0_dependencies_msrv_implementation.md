# Phase 0: Dependencies, MSRV, Schemas, and Test Helper

## Overview

Phase 0 of the SAST scanning tool plan
(`docs/explanation/sast_scanning_tool_plan.md`) establishes the build and test
foundation that later phases depend on. It adds no scanning behavior of its own.

## Dependencies added

Runtime dependencies in `Cargo.toml`:

| Crate               | Version | Notes                                                                   |
| ------------------- | ------- | ----------------------------------------------------------------------- |
| `ast-grep-core`     | `0.45`  | Pattern matching over tree-sitter trees                                 |
| `ast-grep-language` | `0.45`  | `default-features = false`, only the `tree-sitter-rust` feature enabled |
| `aho-corasick`      | `1`     | Multi-pattern literal prefilter                                         |
| `regex`             | `1`     | Rule-supplied regexes, with size limits applied by the engine           |
| `blake2`            | `0.10`  | Finding fingerprints                                                    |
| `rayon`             | `1`     | Parallel file scanning                                                  |
| `globset`           | `0.4`   | Include/exclude path globbing                                           |
| `dirs`              | `5`     | User rule directory resolution                                          |

Development dependencies: `jsonschema = "0.29"` (schema validity checks) and
`tempfile` (already present).

The feature `sast-integration-tests = []` gates tests that need an external
`semgrep-rules` checkout.

## Single grammar crate

Disabling the default features of `ast-grep-language` and enabling only
`tree-sitter-rust` keeps exactly one tree-sitter grammar in the dependency
graph. `tests/sast_phase0.rs` enforces this by scanning `Cargo.lock` as plain
text (no extra dependency): the only `tree-sitter*` packages allowed are the
core `tree-sitter`, the `tree-sitter-language` ABI crate, and exactly one
grammar, `tree-sitter-rust`. Adding a second grammar fails the test.

## MSRV

`Cargo.toml` declares `rust-version = "1.88.0"` and edition 2024. The code uses
`let` chains and `std::sync::LazyLock`, which require this toolchain level.
`tests/sast_phase0.rs` asserts the declared value, and also asserts that every
`FROM rust:<version>` line in the `Dockerfile` is at least 1.88.

## Dockerfile

The builder stage image was `rust:1.87-slim`, which is older than the MSRV and
cannot compile the crate. It is now `rust:1.88-slim`. No other Dockerfile or
YAML file in the repository pins a `rust:1.x` image.

## Vendored schemas

- `testdata/cyclonedx/bom-1.7.schema.json` -- CycloneDX 1.7 JSON Schema. It has
  external `$ref`s (`spdx.schema.json`, `jsf-0.82.schema.json`,
  `cryptography-defs.schema.json`) that are not vendored, so the test checks
  structural validity only with `jsonschema::meta::validate`.
- `testdata/sarif/sarif-2.1.0.schema.json` -- SARIF 2.1.0 JSON Schema. It
  declares the JSON Schema 2020-12 `$schema`, has no `$id`, keeps definitions
  under `definitions`, and uses only in-document `$ref`s. See
  `testdata/sarif/README.md` for provenance and the limits of that claim.

`tests/sast_phase0.rs` verifies both files parse as JSON and are valid JSON
Schema documents.

## Corpus test helper

`tests/helpers/sast_corpus.rs` provides `semgrep_rules_dir()`. It reads
`XZARDGZ_SEMGREP_RULES_DIR`; when the variable is unset or does not point to a
directory it prints a skip reason and returns `None`, so corpus tests return
early rather than fail. Corpus tests are additionally gated behind the
`sast-integration-tests` feature.

## Tests

`cargo test --test sast_phase0` runs: the two schema validity tests, the
`Cargo.lock` single-grammar test (with a unit test of the parser), the MSRV
manifest test, and the Dockerfile base-image test (with a version-ordering unit
test).
