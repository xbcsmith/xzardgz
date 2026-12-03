# How to Supply SAST Rulesets

## Overview

xzardgz ships 25 built-in SAST rules (15 crypto, 10 security) embedded directly
in the binary. These rules run without any configuration or network access. This
guide has two parts:

1. **Search path and precedence**: where the scanner looks for rules, which rule
   wins when the same rule id appears twice, and what happens when a ruleset is
   missing. Everything in this part is offline.
2. **Acquiring external rulesets**: how to add, configure, sync, and verify an
   external ruleset source, including the licence policy and the `ruleset`
   subcommands. External rulesets require explicit configuration and licence
   approval before use.

## Prerequisites

- `git` installed and available on `PATH` (acquisition only)
- `xzardgz` v0.1.0 or later installed and configured
- Network access to the ruleset repository host (sync only; scans are offline)

## Search Path and Precedence

`xzardgz sast scan` resolves rules from a fixed, ordered, offline search path.
Nothing is fetched during a scan.

| Level | Source                                                                    | Notes                                          |
| ----: | ------------------------------------------------------------------------- | ---------------------------------------------- |
|     1 | `--ruleset <ID or PATH>` and `--ruleset-path <DIR>` (or the config value) | Per-invocation override                        |
|     2 | `XZARDGZ_SAST_RULESET_PATHS` environment variable                         | Path list of directories (`:` on Unix)         |
|     3 | `~/.config/xzardgz/rulesets/`                                             | Per-user; this exact path on every OS          |
|     4 | Embedded `builtin:crypto` and `builtin:security`                          | Always-available fallback; see the rules below |

Level 3 is built from the home directory, so it is `~/.config/xzardgz/rulesets/`
on macOS as well as Linux. It is deliberately not the platform configuration
directory (`~/Library/Application Support` on macOS). A missing level 3
directory is skipped silently.

### What counts as a ruleset

- A builtin id: `builtin:crypto` or `builtin:security`.
- A synced ruleset id installed by `xzardgz ruleset sync <source_id>` (resolved
  via `<cache_dir>/xzardgz/rulesets/<source_id>/latest.yaml` and gated by
  `bundle_manifest.yaml` licence policy).
- A directory of rule files. The directory is walked recursively and only files
  with the `.yaml` extension are read (`.yml` is ignored). Each directory is one
  ruleset whose id is the path you gave. Files must have a top-level `rules:`
  list. Rules that use constructs the engine does not support (for example
  `mode: taint`) are skipped with a logged warning and never partially
  evaluated. A rule file that cannot be parsed, or a rule with an invalid id
  (ids must match `^[a-zA-Z0-9._-]+$`, so `/` is not allowed), is a hard error
  and fails the scan.

At level 1, `--ruleset` takes builtin ids, synced source ids, or directories and
is repeatable. `--ruleset-path` takes directories only, is repeatable, and loads
those directories in addition to the `--ruleset` entries. When no `--ruleset`
flag is given, the `sast_scan.rulesets` configuration value is used instead, and
it defaults to both builtin rulesets. Any cached bundle directory whose
`bundle_manifest.yaml` records `allowed_by_policy: false` is skipped with a
warning and never loaded.

### Precedence and shadowing

- Rule ids are namespaced as `<ruleset_id>::<rule_id>`, for example
  `builtin:crypto::rust-weak-rsa-key`. Findings always report the namespaced id.
- Shadowing compares the **base rule id**, the `id:` field in the YAML. If a
  higher level already supplied a rule with the same base id, the lower level
  rule is dropped. Duplicates are never concatenated.
- Within a single level, two different rulesets that define the same base id
  coexist, because their namespaced ids differ. An identical namespaced id seen
  twice at one level keeps the first.
- Inside level 1, the order is the `--ruleset` entries in the order given, then
  the `--ruleset-path` directories.

### Builtin fallback and missing rulesets

A missing ruleset never fails a run. Each of these is reported as a warning
(printed to stderr by `sast scan` as `warning: ...` and logged):

- a `--ruleset` or `--ruleset-path` directory that does not exist or is not a
  directory,
- an unknown `builtin:` id,
- a directory listed in `XZARDGZ_SAST_RULESET_PATHS` that does not exist.

When none of the explicit `--ruleset` entries resolves and levels 2 and 3
supplied no rules, the scan falls back to the embedded builtin rulesets and adds
the warning
`none of the requested rulesets could be resolved; falling back to the builtin ruleset`.
The builtin set is also used when no rulesets are requested at all and nothing
is found at levels 2 and 3.

Be aware that the fallback is all or nothing. If at least one explicit ruleset
resolves, or levels 2 or 3 supplied rules, the builtin rulesets are not added
implicitly. Name them explicitly (`--ruleset builtin:crypto`) to keep them. With
the default configuration the builtin ids are the explicit level 1 entries, so
they take precedence over a same-id rule found at level 2 or 3.

### Examples

Scan with only the crypto rules:

```bash
xzardgz sast scan . --ruleset builtin:crypto
```

Add a project-local directory of rules to the default builtin set:

```bash
xzardgz sast scan . --ruleset builtin:crypto --ruleset builtin:security \
  --ruleset-path ./security/rules
```

Provide deployment-wide rules through the environment (level 2):

```bash
export XZARDGZ_SAST_RULESET_PATHS=/opt/xzardgz/rules:/srv/team-rules
xzardgz sast scan .
```

Provide per-user rules (level 3):

```bash
mkdir -p ~/.config/xzardgz/rulesets
cp my_rules.yaml ~/.config/xzardgz/rulesets/
xzardgz sast scan .
```

A missing path warns and falls back to the builtin rulesets, and the scan still
succeeds:

```bash
xzardgz sast scan . --ruleset ./does-not-exist
# warning: ruleset './does-not-exist' skipped: path does not exist or is not a directory: ./does-not-exist
# warning: none of the requested rulesets could be resolved; falling back to the builtin ruleset
```

## Acquiring External Rulesets

The remaining sections describe how external rulesets are fetched, pinned, and
licence-checked into a local cache.

<!-- BEGIN acquisition, licence, and ruleset subcommand sections -->

## Step 1: Create a Sources Manifest

Copy the bundled example manifest to a location of your choice:

```bash
cp src/clients/rulesets/assets/sources.example.yaml .xzardgz/sources.yaml
```

Each entry has these fields:

| Field               | Required    | Description                                                 |
| ------------------- | ----------- | ----------------------------------------------------------- |
| `description`       | No          | Human-readable label                                        |
| `repository_url`    | Yes         | `https://`, `ssh://`, `file://`, scp-like, or absolute path |
| `repository_branch` | Yes (git)   | Branch to fetch                                             |
| `repository_commit` | No          | Full 40-character commit SHA to pin                         |
| `subdir`            | No          | Relative directory inside the repository holding the rules  |
| `license`           | No          | Declared licence (recorded, never trusted)                  |
| `enabled`           | No          | `true` to include in `ruleset sync` (default `false`)       |
| `ignored`           | No          | `true` to exclude even if enabled                           |
| `kind`              | No          | `git` (default), `url`, or `oci`                            |
| `digest`            | Yes (`url`) | SHA-256 of the file, with or without a `sha256:` prefix     |

Plain `http://` and `git://` URLs are rejected. Unknown fields are rejected.

Quote source ids that look like numbers: an unquoted `0xdea:` key is read by the
YAML parser as an integer and the manifest is rejected with a typed error naming
the key. Write `"0xdea":`.

## Step 2: Configure the Manifest Path

```yaml
sast:
  ruleset_sources_file: ".xzardgz/sources.yaml"
```

If this is omitted, xzardgz looks for `~/.config/xzardgz/sources.yaml`. Every
`ruleset` subcommand also accepts `--sources-file`.

## Step 3: Understand the Licence Policy

The licence that counts is the one observed in the fetched content, not the
declared one. Sync reads the repository's `LICENSE`, `LICENCE`, or `COPYING`
files (case-insensitive, with extension variants; the repository root is used
when `subdir` has none) and samples `metadata.license` from up to 50 rule files.
The most restrictive recognised value wins. Both the declared and the observed
values are recorded, and a mismatch is reported as a licence divergence.

| Class           | Examples                      | Default policy |
| --------------- | ----------------------------- | -------------- |
| Permissive      | MIT, Apache-2.0, BSD-\*, ISC  | Allowed        |
| WeakCopyleft    | LGPL, MPL-2.0, EPL            | Allowed        |
| StrongCopyleft  | GPL-2.0, GPL-3.0              | Denied         |
| NetworkCopyleft | AGPL-3.0                      | Denied         |
| NonCommercial   | CC-BY-NC-\*                   | Denied         |
| Restricted      | "Commons Clause", proprietary | Denied         |
| Unknown         | No licence observed           | Denied         |

A source with no observable licence is `Unknown` and denied even if the manifest
declares MIT. A denied bundle is still recorded in the cache with
`allowed_by_policy: false` so it is visible to `ruleset list`; the scanner does
not load it. Policy override is not supported.

## Step 4: Sync Rulesets

```bash
xzardgz ruleset sync            # all enabled, non-ignored sources
xzardgz ruleset sync 0xdea      # one source, even if not enabled
```

For each source, sync:

1. shallow-fetches the pinned branch (depth 1; submodules are never fetched);
   with `repository_commit` set it deepens the history as needed and fails with
   a typed error if the commit is unreachable;
2. resolves and records the full 40-character commit SHA;
3. applies `subdir` (no `..`, no absolute path, must stay inside the clone);
4. rejects the source if a symlink points outside the bundle (symlinks that stay
   inside are ignored);
5. copies only YAML files that contain rules, counts rules by `id:`, observes
   the licence, and classifies it;
6. writes the bundle and `bundle_manifest.yaml` to
   `<cache_dir>/xzardgz/rulesets/<source_id>/<resolved_commit>/`.

A commit that is already cached is not fetched again. If a re-sync of the same
branch resolves a different SHA, sync prints a `changed SHA` warning (the
previous commit is kept in `<source_id>/latest.yaml`).

Stale sources are skipped with a warning and do not fail the command: an HTTP
404, a redirect, an unreachable host, a missing branch, or an unreachable pinned
commit. Other sources still sync. Rejected sources (bad `subdir`, escaping
symlink, digest mismatch, invalid entry) are reported as `[FAIL]` and the
command exits with an error after all sources were processed.

### `url` and `oci` sources

- `kind: url` downloads one YAML rule file over HTTPS (redirects are not
  followed), verifies its SHA-256 `digest`, and rejects a mismatch. The digest
  is the cache key. Archives (`.tar.gz`, `.zip`) are not supported and are
  skipped with a warning. `subdir` is not allowed.
- `kind: oci` is declared but not implemented; sync skips it with a warning.

## Step 5: Verify and Scan

```bash
xzardgz ruleset list
xzardgz ruleset doctor
xzardgz ruleset assess 0xdea
xzardgz sast scan . --ruleset builtin:crypto --ruleset 0xdea
```

- `list` shows installed bundles (id, pin, rule count, licence class, policy
  verdict) and the manifest sources. Builtin rulesets are embedded in the
  scanner and are not listed; they are `builtin:crypto` and `builtin:security`.
- `doctor` validates every entry (invalid entries are errors and give a non-zero
  exit), checks that each enabled git source is reachable and has the branch,
  and warns about licence divergence and denied bundles in the cache. Staleness
  only warns.
- `assess <source>` syncs (or reuses the cache) and prints a rule census: rule
  count, languages, `mode` histogram, and constructs such as `pattern-either`
  and `pattern-inside`, with an approximate supported/gated split. The
  authoritative gate is the engine's compile step, which reports exact skip
  reasons; `assess` does not run the scanner's parser.

## Troubleshooting

| Issue                    | Solution                                                                                                   |
| ------------------------ | ---------------------------------------------------------------------------------------------------------- |
| `DENIED by policy`       | The observed licence is not permissive or weak copyleft, or none was found. Choose another source.         |
| `licence divergence`     | The declared licence differs from the repository. Fix the manifest or drop the source.                     |
| `not a string` for a key | Quote the source id (`"0xdea":`).                                                                          |
| `[SKIP] ... branch`      | The branch does not exist at the remote. Fix `repository_branch`.                                          |
| `subdir ... rejected`    | Use a relative path inside the repository without `..`.                                                    |
| No rules found           | Rules in a subdirectory need `subdir`; files must be YAML with a top-level `rules:` list of `id:` entries. |

## Offline Operation

After a sync, scans are offline. Fetching happens only on explicit
`ruleset sync`, `ruleset assess`, and `ruleset doctor` runs, never as a side
effect of scanning.

<!-- END acquisition, licence, and ruleset subcommand sections -->
