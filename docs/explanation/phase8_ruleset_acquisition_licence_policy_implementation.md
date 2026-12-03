# Phase 8: Ruleset Acquisition and Licence Policy Implementation

## Overview

Phase 8 builds the acquisition layer in `src/clients/rulesets/` and the
`xzardgz ruleset` subcommand. External rule content is untrusted input, so the
layer enforces a deny-by-default licence policy, pins commits, and rejects path
traversal and escaping symlinks. See `phase8_sync_pipeline_implementation.md`
for the end-to-end flow.

## Module structure

| File          | Role                                                    |
| ------------- | ------------------------------------------------------- |
| `error.rs`    | `AcquisitionError`                                      |
| `source.rs`   | `RulesetSource`, `Sha256Digest`                         |
| `sources.rs`  | manifest parsing, entry validation                      |
| `license.rs`  | classification, detection, divergence                   |
| `manifest.rs` | `BundleManifest`                                        |
| `fetch.rs`    | `Fetcher`, `Git2Fetcher`, `MockFetcher`, licence reads  |
| `bundle.rs`   | subdir resolution, symlink policy, staging, rule counts |
| `cache.rs`    | content-addressed cache, `latest.yaml`                  |
| `sync.rs`     | the sync pipeline                                       |
| `assess.rs`   | rule census                                             |
| `testing.rs`  | local git repository builder for tests                  |

## Boundary contract

The module never imports the scanner; a unit test enforces it over every source
file, including comments.

## Licence policy

Classes: `Permissive`, `WeakCopyleft`, `StrongCopyleft`, `NetworkCopyleft`,
`NonCommercial`, `Restricted`, `Unknown`. The default policy allows `Permissive`
and `WeakCopyleft` and denies everything else, including `Unknown`. A Commons
Clause rider classifies as `Restricted`. Policy override is not supported.

The effective licence is observed, not declared. During sync the licence files
of the fetched content are read and up to 50 rule files are sampled for
`metadata.license`; the most restrictive recognised value wins. If nothing is
observed the class is `Unknown` and the bundle is denied even when the manifest
declares MIT. Both values are recorded, and a declared/observed class mismatch
is reported as a `LicenseDivergence` in the manifest and in the sync output. A
denied bundle is still written to the cache with `allowed_by_policy: false`, so
the scanner skips it with a reason instead of loading it silently.

## Cache and pinning

Layout `<cache_dir>/xzardgz/rulesets/<source_id>/<resolved_commit>/` with
`bundle_manifest.yaml` inside. Every git bundle records a 40-hex
`resolved_commit`; url bundles record their 64-hex content digest. A commit that
is already cached is never fetched again.

`src/scanner/sast/rule/resolve.rs` resolves synced source ids via
`<cache_dir>/xzardgz/rulesets/<source_id>/latest.yaml` and skips
`bundle_manifest.yaml` and `latest.yaml` when walking directories, enforcing
`allowed_by_policy` without importing `src/clients/rulesets/`.

## CLI

| Command               | Behaviour                                                     |
| --------------------- | ------------------------------------------------------------- |
| `ruleset list`        | installed bundles (rules, class, policy) and manifest sources |
| `ruleset sync [<id>]` | run the pipeline for the named or all enabled, non-ignored    |
| `ruleset doctor`      | config errors fail; reachability and divergence warn          |
| `ruleset assess <id>` | sync or reuse the cache, then print a rule census             |

`list` does not enumerate builtin rulesets: they are embedded in the scanner,
which this module may not import.

## Configuration

`sast.ruleset_sources_file` points at a user-maintained manifest. The bundled
template `src/clients/rulesets/assets/sources.example.yaml` lists 14 sources,
all disabled.

## Not implemented

- `Oci` sources: declared; syncing reports a `NotImplemented` skip.
- `Url` sources fetch a single YAML file only; gzip and zip payloads are skipped
  as `NotImplemented` because `flate2` and `tar` are not dependencies.
- The real HTTP transport is not exercised against a network in tests.
