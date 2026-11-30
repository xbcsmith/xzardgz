//! Shared, size-limited regex construction for rule-supplied patterns.
//!
//! Every regular expression that originates from a rule file (`pattern-regex`
//! leaves, `metavariable-regex` conditions, prefilter predicates) must be
//! compiled through this module so that a hostile or careless rule cannot
//! exhaust memory or compile time. The `regex` crate guarantees linear-time
//! matching (no catastrophic backtracking), so the remaining ReDoS-adjacent
//! risk is the size of the compiled program and of the lazy DFA cache; both are
//! bounded here at 10 MiB.
//!
//! # Limits
//!
//! - [`REGEX_SIZE_LIMIT`] is passed to `size_limit`, bounding the compiled
//!   program (NFA) size. A pattern that would compile to something larger fails
//!   with [`regex::Error::CompiledTooBig`].
//! - [`REGEX_DFA_SIZE_LIMIT`] is passed to `dfa_size_limit`, bounding the
//!   memory the lazy DFA may use during matching.
//!
//! # Caching
//!
//! [`build_regex_cached`] memoises compiled regexes by pattern text, which is
//! what `metavariable-regex` needs because the same condition is evaluated for
//! every candidate range. The cache is bounded at [`CACHE_CAPACITY`] entries
//! and is cleared wholesale when full; only successful compilations are cached.

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Compiled-program (NFA) size limit applied to every rule regex (10 MiB).
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::regex_limits::REGEX_SIZE_LIMIT;
///
/// assert_eq!(REGEX_SIZE_LIMIT, 10_485_760);
/// ```
pub const REGEX_SIZE_LIMIT: usize = 10_485_760;

/// Lazy-DFA cache size limit applied to every rule regex (10 MiB).
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::regex_limits::REGEX_DFA_SIZE_LIMIT;
///
/// assert_eq!(REGEX_DFA_SIZE_LIMIT, 10_485_760);
/// ```
pub const REGEX_DFA_SIZE_LIMIT: usize = 10_485_760;

/// Maximum number of entries held by the [`build_regex_cached`] cache.
pub const CACHE_CAPACITY: usize = 1024;

/// Compile a single regex with the shared size limits.
///
/// The pattern is compiled exactly as given; no anchors are added. Callers
/// that need anchoring (for example `metavariable-regex`) wrap the pattern
/// themselves before calling.
///
/// # Arguments
///
/// * `pattern` - The regular expression source.
///
/// # Returns
///
/// The compiled [`Regex`].
///
/// # Errors
///
/// Returns [`regex::Error`] if `pattern` is syntactically invalid or compiles
/// to a program larger than [`REGEX_SIZE_LIMIT`].
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::regex_limits::build_regex;
///
/// let re = build_regex(r"^\d+$").unwrap();
/// assert!(re.is_match("123"));
/// assert!(build_regex("(unclosed").is_err());
/// assert!(build_regex(&"a".repeat(2_000_000)).is_err());
/// ```
pub fn build_regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
}

/// Compile a set of regexes with the shared size limits.
///
/// The limits apply to the combined set program, so many individually small
/// patterns cannot be used to bypass the bound.
///
/// # Arguments
///
/// * `patterns` - The regular expression sources.
///
/// # Returns
///
/// The compiled [`RegexSet`].
///
/// # Errors
///
/// Returns [`regex::Error`] if any pattern is invalid or the combined program
/// exceeds [`REGEX_SIZE_LIMIT`].
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::regex_limits::build_regex_set;
///
/// let set = build_regex_set(["foo", r"\d+"]).unwrap();
/// assert!(set.is_match("abc 42"));
/// assert!(build_regex_set(["ok", "("]).is_err());
/// ```
pub fn build_regex_set<I, S>(patterns: I) -> Result<RegexSet, regex::Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    RegexSetBuilder::new(patterns)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
}

// Process-wide cache of compiled regexes keyed by pattern text.
fn cache() -> &'static Mutex<HashMap<String, Arc<Regex>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<Regex>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Compile a regex with the shared size limits, memoising by pattern text.
///
/// Behaves like [`build_regex`] but returns a shared handle and avoids
/// recompiling a pattern that was compiled before. Compilation happens outside
/// the cache lock so a slow compile never blocks other threads' lookups. If the
/// cache holds [`CACHE_CAPACITY`] entries it is cleared before inserting.
///
/// # Arguments
///
/// * `pattern` - The regular expression source (compiled as given).
///
/// # Returns
///
/// A shared handle to the compiled regex.
///
/// # Errors
///
/// Returns [`regex::Error`] under the same conditions as [`build_regex`].
/// Failures are not cached.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use xzardgz::scanner::sast::engine::regex_limits::build_regex_cached;
///
/// let a = build_regex_cached("^abc$").unwrap();
/// let b = build_regex_cached("^abc$").unwrap();
/// assert!(Arc::ptr_eq(&a, &b));
/// assert!(a.is_match("abc"));
/// ```
pub fn build_regex_cached(pattern: &str) -> Result<Arc<Regex>, regex::Error> {
    {
        let guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = guard.get(pattern) {
            return Ok(Arc::clone(found));
        }
    }
    let compiled = Arc::new(build_regex(pattern)?);
    let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= CACHE_CAPACITY {
        guard.clear();
    }
    // Another thread may have inserted the same pattern meanwhile; prefer the
    // existing entry so all callers share one handle.
    let entry = guard
        .entry(pattern.to_owned())
        .or_insert_with(|| Arc::clone(&compiled));
    Ok(Arc::clone(entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_limit_constants_are_ten_mebibytes() {
        assert_eq!(REGEX_SIZE_LIMIT, 10 * 1024 * 1024);
        assert_eq!(REGEX_DFA_SIZE_LIMIT, 10 * 1024 * 1024);
    }

    #[test]
    fn test_build_regex_valid_pattern_compiles_and_matches() {
        let re = build_regex(r"secret\s*=\s*\S+").unwrap();
        assert!(re.is_match("secret = abc"));
    }

    #[test]
    fn test_build_regex_invalid_pattern_returns_error() {
        assert!(build_regex("(unclosed").is_err());
        assert!(build_regex("[").is_err());
    }

    #[test]
    fn test_build_regex_oversized_pattern_returns_compiled_too_big() {
        let err = build_regex(&"a".repeat(2_000_000)).unwrap_err();
        assert!(
            matches!(err, regex::Error::CompiledTooBig(limit) if limit == REGEX_SIZE_LIMIT),
            "expected CompiledTooBig({REGEX_SIZE_LIMIT}), got {err:?}"
        );
    }

    #[test]
    fn test_build_regex_oversized_repetition_returns_error() {
        // Nested bounded repetition explodes the program size without a long
        // pattern string.
        let err = build_regex(r"((a{100}){100}){100}").unwrap_err();
        assert!(matches!(err, regex::Error::CompiledTooBig(_)), "{err:?}");
    }

    #[test]
    fn test_build_regex_does_not_add_anchors() {
        let re = build_regex("foo").unwrap();
        assert!(re.is_match("xxfooxx"), "unanchored substring must match");
        let anchored = build_regex("^(?:foo)$").unwrap();
        assert!(!anchored.is_match("xxfooxx"));
        assert!(anchored.is_match("foo"));
    }

    #[test]
    fn test_build_regex_matching_with_dfa_limit_still_works_on_large_input() {
        // Matching a moderately complex pattern over a large haystack must
        // succeed under the 10 MiB DFA cache limit (the lazy DFA falls back
        // gracefully rather than failing).
        let re = build_regex(r"(?i)(?:password|secret|token)\s*[:=]\s*\S+").unwrap();
        let haystack = "x".repeat(1_000_000) + " password = hunter2";
        assert!(re.is_match(&haystack));
    }

    #[test]
    fn test_build_regex_set_valid_patterns_compile() {
        let set = build_regex_set(["foo", r"\d+"]).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set.matches("foo 1").into_iter().count(), 2);
    }

    #[test]
    fn test_build_regex_set_invalid_pattern_returns_error() {
        assert!(build_regex_set(["ok", "("]).is_err());
    }

    #[test]
    fn test_build_regex_set_oversized_combined_program_returns_error() {
        let big = "a".repeat(2_000_000);
        let err = build_regex_set([big.as_str()]).unwrap_err();
        assert!(matches!(err, regex::Error::CompiledTooBig(_)), "{err:?}");
    }

    #[test]
    fn test_build_regex_set_many_small_patterns_exceeding_limit_returns_error() {
        // Each pattern is individually well under the limit; combined they are
        // not.
        let patterns: Vec<String> = (0..200)
            .map(|i| format!("{}{i}", "b".repeat(20_000)))
            .collect();
        let err = build_regex_set(&patterns).unwrap_err();
        assert!(matches!(err, regex::Error::CompiledTooBig(_)), "{err:?}");
    }

    #[test]
    fn test_build_regex_cached_returns_shared_handle_for_same_pattern() {
        let a = build_regex_cached("^cache-test-shared$").unwrap();
        let b = build_regex_cached("^cache-test-shared$").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn test_build_regex_cached_distinct_patterns_are_distinct() {
        let a = build_regex_cached("^cache-test-one$").unwrap();
        let b = build_regex_cached("^cache-test-two$").unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(a.is_match("cache-test-one"));
        assert!(!a.is_match("cache-test-two"));
    }

    #[test]
    fn test_build_regex_cached_invalid_pattern_returns_error_each_time() {
        assert!(build_regex_cached("(cache-test-bad").is_err());
        assert!(build_regex_cached("(cache-test-bad").is_err());
    }

    #[test]
    fn test_build_regex_cached_oversized_pattern_returns_error() {
        assert!(build_regex_cached(&"c".repeat(2_000_000)).is_err());
    }

    #[test]
    fn test_build_regex_cached_beyond_capacity_still_returns_correct_regex() {
        for i in 0..(CACHE_CAPACITY + 10) {
            let pat = format!("^cache-cap-{i}$");
            let re = build_regex_cached(&pat).unwrap();
            assert!(re.is_match(&format!("cache-cap-{i}")));
        }
    }
}
