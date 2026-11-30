# Phase 8: Sync Pipeline Implementation

## Overview

`src/clients/rulesets/sync.rs` turns a sources-manifest entry into a
content-addressed cache entry. `sync_entry` handles one source and never returns
an error; it classifies the result in a `SyncReport` as `Synced`, `Skipped`, or
`Failed`. `sync_all` runs the enabled, non-ignored sources (or the one named) in
order, independently.

## Git flow

1. Validate the entry (`to_source`).
2. Choose the target commit: the pinned `repository_commit`, or the branch tip
   from `Fetcher::resolve_git_ref`.
3. If `<cache>/<id>/<commit>/bundle_manifest.yaml` exists, finish as a cache hit
   with zero clone operations. A test asserts exactly one fetch for two syncs of
   the same commit, and zero network operations for a cached pin.
4. Otherwise fetch into `<cache>/.work/<ulid>/clone` (shallow, no submodules),
   verify the full SHA (and that it equals the pin if set), re-check the cache
   in case the branch moved.
5. Resolve `subdir`, reject escaping symlinks, stage rule and licence files,
   observe the licence, hash the staged content, build the manifest with
   `BundleManifest::verified`, check the pin format, and rename the staging
   directory into place. The work directory is removed on drop.
6. Update `<cache>/<id>/latest.yaml`. If the previous pointer was for the same
   branch and had a different commit, report `ChangedSha` and log a warning.

## Url flow

Requires `kind: url` and a `digest`. The cache key is the digest. Bytes are
fetched through `Fetcher::fetch_url`, SHA-256 verified (mismatch is a rejected
`DigestMismatch`), and written as a single YAML file named from the URL. gzip or
zip payloads are skipped as `NotImplemented`; `subdir` is not allowed.
`resolved_commit` holds the 64-hex digest.

## Staleness

The fetch layer returns `NotFound`, `Redirected`, `Unreachable`,
`BranchNotFound`, or `CommitUnreachable`; each yields `Skipped`. Tests simulate
a missing branch and an unreachable path with local repositories, and 404,
redirect, and unreachable hosts with `MockFetcher` scripted failures.

## Decisions

- The sync pipeline classifies from the observed licence only.
- Only YAML that parses and contains `id:` rules is copied into the cache. The
  scanner loads every `.yaml` under a cache directory, and
  `bundle_manifest.yaml` and `latest.yaml` are the only non-rule YAML files
  there; the scanner side must tolerate them.
- Rule counts are rule ids, not files. The earlier `rule_count` documentation
  said files.
- Tests use `testing::TestRepo` (git2) for local repositories. Whether libgit2's
  local transport honours `depth` was not verified separately; the fetch code
  retries with full history if a transport reports shallow fetch as unsupported.

## Tests

`cargo test --lib clients::rulesets` and `cargo test --test sast_rulesets`.
