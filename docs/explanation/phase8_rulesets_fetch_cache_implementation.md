# Phase 8 Rulesets Fetch and Cache Implementation

## Overview

This document covers `fetch.rs`, `bundle.rs`, and `cache.rs`. The pipeline that
ties them together is in `phase8_sync_pipeline_implementation.md`.

## Boundary contract

No file imports the scanner. The network is reached only through the `Fetcher`
trait, and only by explicit `ruleset sync`, `assess`, or `doctor` runs.

## `fetch.rs`

`Fetcher` has three operations: `resolve_git_ref` (an ls-remote style tip
lookup, no clone), `fetch_git` (shallow fetch and checkout into a directory,
returning the full SHA), and `fetch_url` (bytes, redirects never followed).

- `Git2Fetcher` is the production implementation. It initialises a throwaway
  repository, writes `submodule.recurse=false` and
  `fetch.recurseSubmodules=false`, fetches the branch with `depth = 1` and no
  tags, and checks out the commit. libgit2 does not recurse submodules, so none
  are fetched.
- A pinned commit that is not the branch tip is reached by deepening the branch
  fetch (50, 500, full) and finally by requesting the object id; failure is
  `CommitUnreachable`.
- libgit2 errors are mapped to typed errors: a missing remote ref is
  `BranchNotFound`; network, HTTP, TLS, SSH, and OS-level failures are
  `Unreachable`.
- `HttpClient` is the HTTP abstraction; `ReqwestHttpClient` uses the async
  `reqwest` already in the tree, on a scoped thread with a current-thread
  runtime, with redirects disabled (3xx becomes `Redirected`, 4xx `NotFound`,
  5xx and transport failures `Unreachable`) and a 10 MiB cap. It is not
  exercised against the network in tests.
- `MockFetcher` wraps any fetcher, counts `resolve`, `fetch_git`, and
  `fetch_url` calls, serves canned URL bodies, and returns scripted typed
  failures per URL. It is public so integration tests can use it.
- `read_license_files` finds `LICENSE`, `LICENCE`, and `COPYING` files
  case-insensitively with extension or `-`/`_`/`.` suffix variants, never
  following symlinks, up to 1 MiB each.

The earlier `fetch_git_source` function, which was never called, was removed.

## `bundle.rs`

`resolve_bundle_dir` validates `subdir` lexically (no `..`, no absolute path),
canonicalises it, and requires the result to stay inside the canonical clone and
be a directory. `stage_bundle` walks the bundle without following symlinks:

- a symlink whose target resolves outside the bundle fails the source with
  `SymlinkEscape`;
- a symlink that stays inside is ignored (not copied, counted, or hashed);
- only YAML files with at least one `id:` under `rules:` are copied (`.yml`
  becomes `.yaml`; `*.test.yaml` and `*.fixed.yaml` are skipped), so the cache
  holds no test fixtures or arbitrary repository content;
- rule files over 2 MiB are skipped; `metadata.license` is sampled from at most
  50 rule files;
- licence files at the bundle root are copied; if there are none, the repository
  root's licence files are used (the usual `subdir` case).

## `cache.rs`

The layout is unchanged: `<cache_dir>/xzardgz/rulesets/<source_id>/<commit>/`
holds the rule files and `bundle_manifest.yaml`. Every function has an `_in`
form taking an explicit root. Additions:

- `install_stage_in` writes the manifest into a staging directory and renames it
  into place; an existing entry wins a race.
- `LatestPointer` and `<source_id>/latest.yaml` record the last synced commit
  and branch, used to report a changed SHA.
- `list_cached_bundles_in` enumerates installed bundles for `ruleset list` and
  `doctor`, skipping hidden directories such as `.work`.
- `compute_directory_digest` hashes sorted relative paths and contents and
  ignores symlinks.

## Test coverage

Unit tests use local repositories built with `testing::TestRepo` (git2, no
network). Run `cargo test --lib clients::rulesets`.
