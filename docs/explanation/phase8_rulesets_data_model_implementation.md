# Phase 8 Rulesets Data Model Implementation

## Overview

This document describes the data-model files of `src/clients/rulesets/` and the
decisions behind them. The fetch, sync, and cache behaviour built on top of them
is described in `phase8_sync_pipeline_implementation.md`.

## Module boundary

`src/clients/rulesets/` never imports from the scanner. It operates on bytes,
paths, `serde_yaml::Value`, and its own types. The unit test
`test_charter_no_file_in_rulesets_imports_the_scanner` in `mod.rs` walks every
`.rs` file in the module and fails if a forbidden path appears, in code or in
comments. The scanner reads the cache layout independently.

## File breakdown

### `error.rs`: `AcquisitionError`

A flat `thiserror` enum with named fields. Besides `Git`, `Http`, `Io`,
`LicenceDenied`, `ManifestParse`, `SourceNotFound`, and `DigestMismatch`, it
carries typed variants for the sync pipeline: `NonStringKey`, `InvalidConfig`,
`SubdirRejected`, `SymlinkEscape`, `CommitUnreachable`, `BranchNotFound`,
`NotFound`, `Redirected`, `Unreachable`, and `NotImplemented`.

`is_stale()` is true for `NotFound`, `Redirected`, `Unreachable`,
`BranchNotFound`, and `CommitUnreachable`. `is_skip()` adds `NotImplemented`.
Skips are warnings; every other error rejects the source.

### `source.rs`: `RulesetSource` and `Sha256Digest`

Four acquisition modes: `Path`, `Git`, `Url`, and `Oci`. `Url` carries a
validated `Sha256Digest` newtype (64 hex characters, optional `sha256:` prefix,
normalised to lowercase). URLs remain `String`: the `url` crate is not a direct
dependency, and scheme validation happens in `RulesetSourceEntry::to_source`.
`Oci` is declared only and always yields `NotImplemented`.

### `sources.rs`: `SourcesManifest` and `RulesetSourceEntry`

The semgrep-rules-manager v1 format with `deny_unknown_fields`, plus additive
optional fields `enabled`, `repository_commit`, `subdir`, `kind`
(`git`/`url`/`oci`), and `digest`. `to_source` validates an entry: safe source
id, URL scheme (https, ssh, file, scp-like, or an absolute path; plain `http`
and `git` are rejected), non-empty branch, a full 40-hex pinned commit, a safe
`subdir`, and for url sources an https URL plus a valid digest.

#### Non-string keys

Experiment result with serde_yaml 0.9: parsed into a `serde_yaml::Value`, an
unquoted `0xdea` becomes the integer 3562, while deserialising directly into a
`String` key returns the text `"0xdea"`. Both readings are legal, so a naive
parse silently depends on the target type. `parse_sources_manifest` therefore
parses a `Value` first and rejects every non-string top-level key with
`AcquisitionError::NonStringKey`, which matches the plan. Quoted keys parse
normally. The earlier test that asserted the unquoted key parsed as a string,
and an integer-key test that could pass vacuously, were replaced by tests for
the typed error (`0xdea`, `12345`, `true`).

### `license.rs`: classification

`classify_license` is token based. The input is lower-cased and split on
non-alphanumeric characters; a family matches only on a whole token or on the
family name plus a version suffix (`gpl3`, `mplv2`). The earlier substring
matching classified words such as "Example", "Simple", and "Miscellaneous" as
weak copyleft or permissive; negative tests now pin them to `Unknown`.
Precedence stays most restrictive first, with the Commons Clause check first. An
expression such as `MIT OR GPL-3.0` classifies as the most restrictive
recognised class.

`detect_license_id` infers an SPDX-style identifier from licence file text,
using the title block for the GNU family so a GPL footer that mentions the LGPL
is not misread. `LicenseDivergence::detect` compares declared and observed
classes; a declared licence with nothing observed counts as divergent.

### `manifest.rs`: `BundleManifest`

The stable fields are `source_id`, `resolved_commit`, `declared_license`,
`observed_license`, `license_class`, `content_digest`, `rule_count`,
`allowed_by_policy`, and `fetched_at`. Additive fields (all defaulted, omitted
when empty): `source_kind`, `rule_licenses`, and `license_divergence`.

`BundleManifest::new` keeps its legacy behaviour of falling back to the declared
licence. The sync pipeline uses `BundleManifest::verified`, which classifies
from the observed licence only, so a declared licence can never launder an
unverified bundle. `validate_pinned` requires a 40-hex pin for git bundles and a
64-hex digest for url bundles. `Path` bundles may have no pin.

## Test coverage

Unit tests cover every module; run `cargo test --lib clients::rulesets`. The
manifest round-trip tests parse and re-serialise both
`testdata/sast/semgrep_rules_sources.yaml` (5 entries) and
`src/clients/rulesets/assets/sources.example.yaml` (14 entries). The testdata
file is not a copy of the 14-entry reference manifest; it is kept as is, and the
14 entries are covered by the asset file.
