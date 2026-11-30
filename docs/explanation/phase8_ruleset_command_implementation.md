# Phase 8: Ruleset Command Implementation

## Overview

`src/commands/ruleset.rs` implements the four `xzardgz ruleset` subcommands on
the acquisition layer. Each public `execute_*` function uses the production
fetcher and the default cache; a matching `execute_*_with` (or `_in`) function
takes an injected `Fetcher` and cache root so tests run against local
repositories and a temporary cache.

## Exit-status contract

- `sync`: a stale source (404, redirect, unreachable host, missing branch,
  unreachable pin) or an OCI source is printed as `[SKIP]` and the command still
  succeeds. A rejected source (traversing `subdir`, escaping symlink, digest
  mismatch, invalid entry) prints `[FAIL]`, the other sources are still
  processed, and the command then returns an error naming them. A denied licence
  is not a failure.
- `doctor`: only configuration errors (an invalid entry or a malformed manifest)
  return an error; reachability and licence findings are warnings.
- `list` and `assess` succeed unless the manifest is malformed or the requested
  source is unknown or rejected.
- A manifest path that does not exist yields an empty manifest with a warning; a
  file that exists but is invalid (including an unquoted `0xdea` key) is a
  configuration error.

## Subcommands

- `list` prints installed bundles (id, pin, rules, class, policy, kind, latest)
  and manifest sources. Builtin rulesets are not listed because they live in the
  scanner.
- `sync` calls `sync_all`, prints one line per source plus indented warnings
  (changed SHA, licence divergence, denied licence), and a summary.
- `doctor` validates every entry, then for each enabled source runs an ls-remote
  style check (git) or a download with digest check (url), and reports
  divergence and denied bundles from the cache.
- `assess` syncs or reuses the cache and prints a census from
  `serde_yaml::Value`: rules, language and mode histograms, per-construct rule
  counts, and an approximate supported/gated split.

## Deviation: assess

The plan says `assess` runs the Phase 1 parser. That parser is in the scanner,
which the acquisition layer must not import, so the split is an approximation
(search-mode rules in `rust`, `regex`, or `generic` count as supported). The
engine's compile step remains the authoritative gate.

## Other files

`src/cli.rs` only has doc comments updated for the `Ruleset` subcommands.
`src/main.rs` dispatches to `commands::ruleset::execute`. `sync_source` and
`SyncResult`, which only validated a scheme and branch, were removed.

## Testing

`cargo test --lib commands::ruleset` covers list, sync (cache hit, stale
sources, rejected subdir, denied licence), doctor (config errors versus
warnings, no network for disabled sources), and assess. No test uses the
network.
