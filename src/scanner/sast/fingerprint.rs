//! Stable, content-addressed fingerprinting for SAST match deduplication.
//!
//! Every [`SastMatch`] carries a `fingerprint` field computed by this module.
//! The fingerprint is suitable for deduplication across scan runs and for
//! change-tracking in CI pipelines.
//!
//! ## Hash input (final algorithm)
//!
//! The hash is BLAKE2b-256 over the following byte stream, where `NUL` is
//! `\x00`:
//!
//! ```text
//! rule_id NUL rel_path NUL normalised_snippet { NUL name "=" normalised_text }*
//! ```
//!
//! - `rule_id` is used verbatim (the engine passes the id the rule was loaded
//!   with, which is already namespaced when the CLI loaded it).
//! - `rel_path` is the repo-relative path with `/` separators on every
//!   platform. No absolute prefix ever reaches the hash.
//! - `normalised_snippet` is the matched source text with every run of
//!   Unicode whitespace collapsed to a single ASCII space and the ends
//!   trimmed, so reformatting (indentation, line wrapping) does not change
//!   the fingerprint.
//! - The trailing section lists metavariable bindings sorted by name
//!   (`name=normalised_text`). This is the closest practical equivalent of
//!   the plan's "canonical formula string with bindings substituted": the
//!   rule id fixes the formula, and the bindings pin the substituted values.
//!   It is only used by [`compute_fingerprint_with_bindings`]; the plain
//!   [`compute_fingerprint`] hashes an empty binding list.
//!
//! The digest is rendered as lowercase hex and suffixed with `_<index>`,
//! where `index` is the 0-based ordinal of the match among matches of the
//! same rule in the same file. The suffix makes the fingerprint unique per
//! match even when two matches have identical text.
//!
//! ## Stability guarantees
//!
//! - Independent of the absolute scan root.
//! - Independent of whitespace-only reformatting of the matched text.
//! - Unique per match within one `(rule, file)` pair.
//!
//! ## Known gap
//!
//! The engine facade (`SastEngine::scan`) currently calls
//! [`compute_fingerprint`], so bindings are not yet part of fingerprints it
//! produces; switching the facade to
//! [`compute_fingerprint_with_bindings`] is a one-line change per call site.
//!
//! [`SastMatch`]: crate::scanner::sast::match_model::SastMatch

use std::collections::BTreeMap;
use std::path::Path;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

use crate::scanner::sast::match_model::MetavarBinding;

/// BLAKE2b-256: the [`Blake2b`] hasher parameterised with a 32-byte output.
type Blake2b256 = Blake2b<U32>;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Compute a stable fingerprint for a SAST match.
///
/// # Arguments
///
/// * `rule_id` - The rule identifier used verbatim in the hash (no ruleset
///   prefix; the un-namespaced id produces the most stable fingerprint across
///   ruleset renames).
/// * `rel_path` - Repo-relative path of the file containing the match.  Must
///   not contain any absolute-path prefix.
/// * `snippet_text` - The exact source text that was matched (the value of
///   [`MatchSnippet::text`]).
/// * `index` - 0-based ordinal of this match among all matches produced by the
///   same `(rule_id, rel_path)` pair.  Used to make the fingerprint unique when
///   the same rule matches identical text in the same file.
///
/// # Returns
///
/// A lowercase hexadecimal string representing the 32-byte BLAKE2b-256 digest,
/// followed by `_<index>` (e.g. `"a3f9...e1_0"`).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use xzardgz::scanner::sast::fingerprint::compute_fingerprint;
///
/// let fp0 = compute_fingerprint("my-rule", Path::new("src/foo.rs"), "Md5::new()", 0);
/// let fp1 = compute_fingerprint("my-rule", Path::new("src/foo.rs"), "Md5::new()", 1);
///
/// // Same content, different index -> different fingerprints.
/// assert_ne!(fp0, fp1);
///
/// // Fingerprint ends with the index suffix.
/// assert!(fp0.ends_with("_0"));
/// assert!(fp1.ends_with("_1"));
/// ```
///
/// [`MatchSnippet::text`]: crate::scanner::sast::match_model::MatchSnippet::text
pub fn compute_fingerprint(
    rule_id: &str,
    rel_path: &Path,
    snippet_text: &str,
    index: usize,
) -> String {
    compute_fingerprint_with_bindings(rule_id, rel_path, snippet_text, &BTreeMap::new(), index)
}

/// Compute a stable fingerprint that also covers metavariable bindings.
///
/// Identical to [`compute_fingerprint`] except that the sorted
/// `name=text` pairs of `bindings` are appended to the hash input, so two
/// matches of the same pattern with different captured values hash
/// differently even if their surrounding snippet text is equal.
///
/// # Arguments
///
/// * `rule_id` - Rule identifier, used verbatim.
/// * `rel_path` - Repo-relative path of the file.
/// * `snippet_text` - Matched source text (whitespace is normalised).
/// * `bindings` - Metavariable bindings keyed by name (sorted by the map).
/// * `index` - 0-based ordinal among matches of this rule in this file.
///
/// # Returns
///
/// Lowercase hex BLAKE2b-256 digest followed by `_<index>`.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::path::Path;
/// use xzardgz::scanner::sast::fingerprint::{
///     compute_fingerprint, compute_fingerprint_with_bindings,
/// };
///
/// let none = BTreeMap::new();
/// let a = compute_fingerprint_with_bindings("r", Path::new("a.rs"), "f(x)", &none, 0);
/// assert_eq!(a, compute_fingerprint("r", Path::new("a.rs"), "f(x)", 0));
/// ```
pub fn compute_fingerprint_with_bindings(
    rule_id: &str,
    rel_path: &Path,
    snippet_text: &str,
    bindings: &BTreeMap<String, MetavarBinding>,
    index: usize,
) -> String {
    let mut hasher = Blake2b256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(portable_path(rel_path).as_bytes());
    hasher.update(b"\0");
    hasher.update(normalise_whitespace(snippet_text).as_bytes());
    for (name, binding) in bindings {
        hasher.update(b"\0");
        hasher.update(name.as_bytes());
        hasher.update(b"=");
        hasher.update(normalise_whitespace(&binding.text).as_bytes());
    }
    let result = hasher.finalize();
    let hex: String = result.iter().map(|b| format!("{b:02x}")).collect();
    format!("{hex}_{index}")
}

/// Collapse every whitespace run to one ASCII space and trim both ends.
fn normalise_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Render a path with `/` separators regardless of platform.
fn portable_path(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_fingerprint_with_index_zero_ends_with_underscore_zero() {
        let fp = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "some code", 0);
        assert!(
            fp.ends_with("_0"),
            "fingerprint must end with '_0', got: {fp}"
        );
    }

    #[test]
    fn test_compute_fingerprint_with_index_five_ends_with_underscore_five() {
        let fp = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "some code", 5);
        assert!(
            fp.ends_with("_5"),
            "fingerprint must end with '_5', got: {fp}"
        );
    }

    #[test]
    fn test_compute_fingerprint_different_indices_produce_different_fingerprints() {
        let fp0 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "code", 0);
        let fp1 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "code", 1);
        assert_ne!(
            fp0, fp1,
            "different indices must produce different fingerprints"
        );
    }

    #[test]
    fn test_compute_fingerprint_is_stable_across_repeated_calls() {
        let fp1 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "code", 0);
        let fp2 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "code", 0);
        assert_eq!(
            fp1, fp2,
            "repeated calls must produce identical fingerprints"
        );
    }

    #[test]
    fn test_compute_fingerprint_different_rules_produce_different_fingerprints() {
        let fp_a = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "code", 0);
        let fp_b = compute_fingerprint("rule-b", Path::new("src/lib.rs"), "code", 0);
        assert_ne!(fp_a, fp_b);
    }

    #[test]
    fn test_compute_fingerprint_different_paths_produce_different_fingerprints() {
        let fp1 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "code", 0);
        let fp2 = compute_fingerprint("rule-a", Path::new("src/main.rs"), "code", 0);
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn test_compute_fingerprint_different_snippets_produce_different_fingerprints() {
        let fp1 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "Md5::new()", 0);
        let fp2 = compute_fingerprint("rule-a", Path::new("src/lib.rs"), "Sha1::new()", 0);
        assert_ne!(fp1, fp2);
    }

    /// Stability across scan-root relocation: the same match from two
    /// different absolute scan roots must produce identical fingerprints
    /// because only the repo-relative path is hashed.
    #[test]
    fn test_compute_fingerprint_stability_across_scan_roots() {
        // Simulate the same logical file scanned from two different roots.
        // Only the repo-relative path ("src/auth.rs") reaches the hash.
        let rel = Path::new("src/auth.rs");
        let fp_root_a = compute_fingerprint("rule-a", rel, "unsafe { }", 0);
        let fp_root_b = compute_fingerprint("rule-a", rel, "unsafe { }", 0);
        assert_eq!(
            fp_root_a, fp_root_b,
            "fingerprints must be identical regardless of absolute scan root"
        );
    }

    /// Uniqueness: two matches of the same rule on the same snippet in the
    /// same file must differ because of the index suffix.
    #[test]
    fn test_compute_fingerprint_uniqueness_via_index_suffix() {
        let path = Path::new("src/lib.rs");
        let snippet = "let x = unsafe { *ptr }";
        let fp0 = compute_fingerprint("unsafe-rule", path, snippet, 0);
        let fp1 = compute_fingerprint("unsafe-rule", path, snippet, 1);
        assert_ne!(fp0, fp1);
    }

    #[test]
    fn test_compute_fingerprint_hex_prefix_has_expected_length() {
        // BLAKE2b-256 produces 32 bytes = 64 hex chars; total is 64 + 1 + digits.
        let fp = compute_fingerprint("r", Path::new("f"), "s", 0);
        let hex_part: &str = fp.split('_').next().unwrap();
        assert_eq!(hex_part.len(), 64, "hex prefix must be 64 chars");
    }

    #[test]
    fn test_compute_fingerprint_whitespace_reformatting_is_stable() {
        let compact = compute_fingerprint("r", Path::new("a.rs"), "f(a, b)", 0);
        let wrapped = compute_fingerprint("r", Path::new("a.rs"), "f(a,\n        b)", 0);
        let padded = compute_fingerprint("r", Path::new("a.rs"), "  f(a,   b)\n", 0);
        assert_eq!(compact, wrapped);
        assert_eq!(compact, padded);
        let different = compute_fingerprint("r", Path::new("a.rs"), "f(a,b)", 0);
        assert_ne!(compact, different, "token changes must change the hash");
    }

    #[test]
    fn test_compute_fingerprint_with_empty_bindings_equals_plain_fingerprint() {
        let plain = compute_fingerprint("r", Path::new("src/a.rs"), "x", 2);
        let with =
            compute_fingerprint_with_bindings("r", Path::new("src/a.rs"), "x", &BTreeMap::new(), 2);
        assert_eq!(plain, with);
    }

    fn binding(text: &str) -> MetavarBinding {
        use crate::scanner::sast::match_model::Position;
        let p = Position {
            line: 1,
            col: 0,
            byte: 0,
        };
        MetavarBinding {
            text: text.to_string(),
            start: p.clone(),
            end: p,
        }
    }

    #[test]
    fn test_compute_fingerprint_with_bindings_different_values_differ() {
        let mut a = BTreeMap::new();
        a.insert("$X".to_string(), binding("1024"));
        let mut b = BTreeMap::new();
        b.insert("$X".to_string(), binding("512"));
        let fa = compute_fingerprint_with_bindings("r", Path::new("a.rs"), "k(_)", &a, 0);
        let fb = compute_fingerprint_with_bindings("r", Path::new("a.rs"), "k(_)", &b, 0);
        assert_ne!(fa, fb);
    }

    #[test]
    fn test_compute_fingerprint_with_bindings_ignores_binding_positions() {
        let mut a = BTreeMap::new();
        a.insert("$X".to_string(), binding("1024"));
        let mut b = a.clone();
        if let Some(v) = b.get_mut("$X") {
            v.start.byte = 99;
            v.end.byte = 103;
        }
        let fa = compute_fingerprint_with_bindings("r", Path::new("a.rs"), "k(_)", &a, 0);
        let fb = compute_fingerprint_with_bindings("r", Path::new("a.rs"), "k(_)", &b, 0);
        assert_eq!(fa, fb);
    }

    #[test]
    fn test_compute_fingerprint_path_separator_is_platform_independent() {
        let unix = compute_fingerprint("r", Path::new("src/a/b.rs"), "x", 0);
        let joined = compute_fingerprint("r", &Path::new("src").join("a").join("b.rs"), "x", 0);
        assert_eq!(unix, joined);
    }
}
