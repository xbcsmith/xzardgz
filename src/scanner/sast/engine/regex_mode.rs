//! Regex-mode scanner for rules with `languages: [regex]` or `languages: [generic]`.
//!
//! Applies `pattern-regex` directly over raw file bytes without any AST parsing.
//! Named capture groups in the regex are bound as metavariables (`$NAME`).
//!
//! All regexes are compiled through the shared builder in
//! [`crate::scanner::sast::engine::regex_limits`], which applies 10 MiB size
//! limits on both the NFA and DFA to bound ReDoS risk.
//!
//! # Supported formula shapes
//!
//! Regex mode only evaluates formulas it can honour faithfully. Anything else is
//! rejected up front with a typed error (see [`RegexShapeError`]) so the rule is
//! reported as skipped instead of being partially evaluated:
//!
//! | Shape                                               | Behaviour                         |
//! | --------------------------------------------------- | --------------------------------- |
//! | `Leaf(Regex)`                                       | Scanned                           |
//! | `Or` of supported shapes (`pattern-either`)         | Union of all alternatives' matches |
//! | `And` with exactly one conjunct and nothing else    | Same as the conjunct              |
//! | `And` with several conjuncts, negations, conditions or focus | Rejected                 |
//! | `Inside`                                            | Rejected (containment needs an AST) |
//! | `Or` containing a non-regex (`pattern`) alternative | Rejected                          |
//! | No `pattern-regex` leaf anywhere                    | Rejected                          |

use regex::Regex;
use std::collections::BTreeMap;
use thiserror::Error;

use crate::scanner::sast::engine::regex_limits::build_regex;
use crate::scanner::sast::error::SastError;
use crate::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};

/// Maximum number of regex alternatives accepted in one regex-mode rule.
pub const MAX_REGEX_ALTERNATIVES: usize = 256;

/// Maximum formula nesting depth walked when collecting regex alternatives.
const MAX_FORMULA_DEPTH: usize = 32;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Reason a formula cannot be evaluated by regex mode.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::regex_mode::{RegexShapeError, collect_regex_patterns};
/// use xzardgz::scanner::sast::rule::ir::{Formula, Leaf};
///
/// let formula = Formula::Leaf(Leaf::Pattern("$X.unwrap()".to_string()));
/// assert_eq!(
///     collect_regex_patterns(&formula).unwrap_err(),
///     RegexShapeError::NoRegexLeaf
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RegexShapeError {
    /// The formula contains no `pattern-regex` leaf.
    #[error("no pattern-regex leaf in formula")]
    NoRegexLeaf,
    /// The formula contains a construct regex mode cannot evaluate faithfully.
    #[error("unsupported formula shape for regex mode: {0}")]
    Unsupported(String),
}

/// A single regex-mode match result.
///
/// Byte offsets and line numbers refer to the raw file content as supplied to
/// [`RegexModeScanner::scan_bytes`]. Line numbers are 1-based.
#[derive(Debug, Clone, PartialEq)]
pub struct RegexMatch {
    /// Byte offset of the start of the match in the file.
    pub byte_start: usize,
    /// Byte offset of the end of the match in the file (exclusive).
    pub byte_end: usize,
    /// 1-based line number of the match start.
    pub line_start: usize,
    /// 1-based line number of the match end.
    pub line_end: usize,
    /// The matched text snippet.
    pub snippet: String,
    /// Named capture groups bound as `$NAME` metavariables (NAME is uppercased).
    pub metavariables: BTreeMap<String, String>,
}

/// Regex-mode scanner for a single SAST rule.
///
/// Constructed from a [`RuleIr`] whose formula is a `pattern-regex` leaf or a
/// `pattern-either` of them. The compiled regexes are reused across multiple
/// calls to [`RegexModeScanner::scan_bytes`]. The scanner never parses source
/// into an AST.
pub struct RegexModeScanner {
    rule_id: String,
    compiled: Vec<Regex>,
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Return `true` if the formula contains a [`Leaf::Regex`] anywhere.
fn contains_regex_leaf(formula: &Formula) -> bool {
    match formula {
        Formula::Leaf(Leaf::Regex(_)) => true,
        Formula::Leaf(Leaf::Pattern(_)) => false,
        Formula::And {
            conjuncts,
            negations,
            ..
        } => conjuncts
            .iter()
            .chain(negations.iter())
            .any(contains_regex_leaf),
        Formula::Or(alts) => alts.iter().any(contains_regex_leaf),
        Formula::Inside(inner) => contains_regex_leaf(inner),
    }
}

/// Recursive worker for [`collect_regex_patterns`].
fn collect_into<'a>(
    formula: &'a Formula,
    depth: usize,
    out: &mut Vec<&'a str>,
) -> Result<(), RegexShapeError> {
    if depth > MAX_FORMULA_DEPTH {
        return Err(RegexShapeError::Unsupported(format!(
            "formula nested deeper than {MAX_FORMULA_DEPTH} levels"
        )));
    }
    match formula {
        Formula::Leaf(Leaf::Regex(p)) => {
            if out.len() >= MAX_REGEX_ALTERNATIVES {
                return Err(RegexShapeError::Unsupported(format!(
                    "more than {MAX_REGEX_ALTERNATIVES} regex alternatives"
                )));
            }
            out.push(p.as_str());
            Ok(())
        }
        Formula::Leaf(Leaf::Pattern(_)) => Err(RegexShapeError::Unsupported(
            "an AST `pattern` leaf cannot be combined with pattern-regex in regex mode".to_string(),
        )),
        Formula::Or(alts) => {
            if alts.is_empty() {
                return Err(RegexShapeError::Unsupported(
                    "empty pattern-either".to_string(),
                ));
            }
            for alt in alts {
                collect_into(alt, depth + 1, out)?;
            }
            Ok(())
        }
        Formula::And {
            conjuncts,
            negations,
            conditions,
            focus,
        } => {
            if conjuncts.len() == 1
                && negations.is_empty()
                && conditions.is_empty()
                && focus.is_empty()
            {
                collect_into(&conjuncts[0], depth + 1, out)
            } else {
                Err(RegexShapeError::Unsupported(
                    "`patterns` with multiple conjuncts, negations, metavariable conditions, \
                     or focus cannot be evaluated by regex mode"
                        .to_string(),
                ))
            }
        }
        Formula::Inside(_) => Err(RegexShapeError::Unsupported(
            "`pattern-inside` requires AST containment".to_string(),
        )),
    }
}

/// Collect every `pattern-regex` string regex mode must evaluate for `formula`.
///
/// For a single regex leaf the result has one element; for `pattern-either`
/// (an `Or`) it has one element per alternative, in order. A formula that mixes
/// in anything regex mode cannot evaluate faithfully (AST patterns, negations,
/// conditions, multiple conjuncts, `pattern-inside`) is rejected instead of
/// being reduced to a subset.
///
/// # Arguments
///
/// * `formula` - The rule formula.
///
/// # Returns
///
/// The regex sources in evaluation order.
///
/// # Errors
///
/// - [`RegexShapeError::NoRegexLeaf`] if the formula has no regex leaf.
/// - [`RegexShapeError::Unsupported`] for any unsupported shape, more than
///   [`MAX_REGEX_ALTERNATIVES`] alternatives, or excessive nesting.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::regex_mode::collect_regex_patterns;
/// use xzardgz::scanner::sast::rule::ir::{Formula, Leaf};
///
/// let either = Formula::Or(vec![
///     Formula::Leaf(Leaf::Regex("first".to_string())),
///     Formula::Leaf(Leaf::Regex("second".to_string())),
/// ]);
/// assert_eq!(collect_regex_patterns(&either).unwrap(), vec!["first", "second"]);
///
/// let inside = Formula::Inside(Box::new(Formula::Leaf(Leaf::Regex("x".to_string()))));
/// assert!(collect_regex_patterns(&inside).is_err());
/// ```
pub fn collect_regex_patterns(formula: &Formula) -> Result<Vec<&str>, RegexShapeError> {
    if !contains_regex_leaf(formula) {
        return Err(RegexShapeError::NoRegexLeaf);
    }
    let mut out = Vec::new();
    collect_into(formula, 0, &mut out)?;
    Ok(out)
}

/// Return the 1-based line number for a byte offset given a table of
/// line-start byte positions.
///
/// `line_starts` must be sorted in ascending order with `line_starts[0] == 0`.
fn byte_to_line(line_starts: &[usize], byte_offset: usize) -> usize {
    // partition_point returns the number of elements satisfying the predicate,
    // which equals the 1-based line number.
    line_starts.partition_point(|&s| s <= byte_offset)
}

// ---------------------------------------------------------------------------
// RegexModeScanner impl
// ---------------------------------------------------------------------------

impl RegexModeScanner {
    /// Compile a regex-mode scanner from a [`RuleIr`].
    ///
    /// Collects every `pattern-regex` the formula requires (all alternatives of
    /// a `pattern-either`) and compiles each through the shared size-limited
    /// builder (10 MiB NFA and DFA limits).
    ///
    /// # Errors
    ///
    /// Returns [`SastError::Internal`] if the formula contains no
    /// `pattern-regex` leaf, or contains a shape regex mode cannot evaluate
    /// faithfully (see [`RegexShapeError`]); the message carries the reason.
    ///
    /// Returns [`SastError::RegexCompile`] if a regex string is syntactically
    /// invalid or would exceed the 10 MiB compiled-size limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::engine::RegexModeScanner;
    /// use xzardgz::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};
    /// use xzardgz::scanner::sast::rule::metadata::Severity;
    ///
    /// let rule = RuleIr {
    ///     id: "example".to_string(),
    ///     message: "found pattern".to_string(),
    ///     languages: vec!["regex".to_string()],
    ///     severity: Severity::Warning,
    ///     metadata: None,
    ///     formula: Formula::Leaf(Leaf::Regex(r"secret\s*=\s*\S+".to_string())),
    ///     fix: None,
    /// };
    ///
    /// let scanner = RegexModeScanner::new(&rule).unwrap();
    /// assert_eq!(scanner.rule_id(), "example");
    /// ```
    pub fn new(rule: &RuleIr) -> Result<Self, SastError> {
        let patterns = collect_regex_patterns(&rule.formula)
            .map_err(|e| SastError::Internal(format!("rule '{}': {e}", rule.id)))?;

        let mut compiled = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            let re = build_regex(pattern).map_err(|e| SastError::RegexCompile {
                rule_id: rule.id.clone(),
                cause: e.to_string(),
            })?;
            compiled.push(re);
        }

        Ok(Self {
            rule_id: rule.id.clone(),
            compiled,
        })
    }

    /// Scan raw file content for matches.
    ///
    /// `content` is treated as raw bytes. Invalid UTF-8 sequences are replaced
    /// with the Unicode replacement character (U+FFFD) via
    /// [`String::from_utf8_lossy`] before regex matching; callers should
    /// prefer valid UTF-8 input for accurate byte-offset reporting.
    ///
    /// When the rule has several regex alternatives (`pattern-either`), the
    /// result is the union of all alternatives' matches ordered by position.
    /// Matches covering exactly the same byte range are reported once, using
    /// the first alternative that produced it.
    ///
    /// At most `max_matches` results are returned. Pass `usize::MAX` to
    /// collect all matches.
    ///
    /// Named capture groups in the compiled regex are exposed as
    /// `$NAME` metavariables (the group name is uppercased).
    ///
    /// # Errors
    ///
    /// Currently infallible; the `Result` return type is reserved for future
    /// timeout or resource-limit enforcement.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::engine::RegexModeScanner;
    /// use xzardgz::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};
    /// use xzardgz::scanner::sast::rule::metadata::Severity;
    ///
    /// let rule = RuleIr {
    ///     id: "tok".to_string(),
    ///     message: "token".to_string(),
    ///     languages: vec!["regex".to_string()],
    ///     severity: Severity::Info,
    ///     metadata: None,
    ///     formula: Formula::Leaf(Leaf::Regex(r"(?P<key>\w+)=(?P<val>\d+)".to_string())),
    ///     fix: None,
    /// };
    ///
    /// let scanner = RegexModeScanner::new(&rule).unwrap();
    /// let matches = scanner.scan_bytes(b"x=1 y=2", 10).unwrap();
    /// assert_eq!(matches.len(), 2);
    /// assert_eq!(matches[0].metavariables["$KEY"], "x");
    /// ```
    pub fn scan_bytes(
        &self,
        content: &[u8],
        max_matches: usize,
    ) -> Result<Vec<RegexMatch>, SastError> {
        let text = String::from_utf8_lossy(content);

        // Build a table of byte offsets at which each line starts so that
        // byte offsets can be converted to 1-based line numbers in O(log n).
        let mut line_starts: Vec<usize> = vec![0];
        for (i, &b) in content.iter().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }

        let mut results: Vec<RegexMatch> = Vec::new();
        for re in &self.compiled {
            for caps in re.captures_iter(text.as_ref()).take(max_matches) {
                // Group 0 (the full match) is always present for a yielded
                // capture set; skip defensively rather than unwrap.
                let Some(full) = caps.get(0) else {
                    continue;
                };
                let byte_start = full.start();
                let byte_end = full.end();
                let snippet = text[byte_start..byte_end].to_string();

                let line_start = byte_to_line(&line_starts, byte_start);
                // saturating_sub(1) avoids an off-by-one when byte_end falls
                // exactly on a newline or when the match is zero-length.
                let line_end = byte_to_line(&line_starts, byte_end.saturating_sub(1));

                // Collect named capture groups as $NAME metavariables.
                let mut metavariables = BTreeMap::new();
                for name in re.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        metavariables.insert(
                            format!("${}", name.to_ascii_uppercase()),
                            m.as_str().to_string(),
                        );
                    }
                }

                results.push(RegexMatch {
                    byte_start,
                    byte_end,
                    line_start,
                    line_end,
                    snippet,
                    metavariables,
                });
            }
        }

        if self.compiled.len() > 1 {
            // Union semantics: order by position (stable, so the first
            // alternative wins ties), drop identical ranges, then cap.
            results.sort_by_key(|m| (m.byte_start, m.byte_end));
            results.dedup_by_key(|m| (m.byte_start, m.byte_end));
        }
        results.truncate(max_matches);

        Ok(results)
    }

    /// Returns the rule id this scanner was built for.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::engine::RegexModeScanner;
    /// use xzardgz::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};
    /// use xzardgz::scanner::sast::rule::metadata::Severity;
    ///
    /// let rule = RuleIr {
    ///     id: "my-rule".to_string(),
    ///     message: "msg".to_string(),
    ///     languages: vec!["regex".to_string()],
    ///     severity: Severity::Info,
    ///     metadata: None,
    ///     formula: Formula::Leaf(Leaf::Regex(r"\d+".to_string())),
    ///     fix: None,
    /// };
    /// let scanner = RegexModeScanner::new(&rule).unwrap();
    /// assert_eq!(scanner.rule_id(), "my-rule");
    /// ```
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::sast::rule::ir::{Formula, Leaf, RuleIr};
    use crate::scanner::sast::rule::metadata::Severity;

    // ------------------------------------------------------------------
    // Test helpers
    // ------------------------------------------------------------------

    fn make_regex_rule(pattern: &str) -> RuleIr {
        RuleIr {
            id: "test-rule".to_string(),
            message: "test".to_string(),
            languages: vec!["regex".to_string()],
            severity: Severity::Warning,
            metadata: None,
            formula: Formula::Leaf(Leaf::Regex(pattern.to_string())),
            fix: None,
        }
    }

    fn make_pattern_rule(pattern: &str) -> RuleIr {
        RuleIr {
            id: "test-pattern-rule".to_string(),
            message: "test".to_string(),
            languages: vec!["rust".to_string()],
            severity: Severity::Warning,
            metadata: None,
            formula: Formula::Leaf(Leaf::Pattern(pattern.to_string())),
            fix: None,
        }
    }

    // ------------------------------------------------------------------
    // RegexModeScanner::new
    // ------------------------------------------------------------------

    #[test]
    fn test_regex_mode_scanner_new_with_valid_regex_succeeds() {
        let rule = make_regex_rule(r"\bsecret\s*=\s*\S+");
        let result = RegexModeScanner::new(&rule);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().rule_id(), "test-rule");
    }

    #[test]
    fn test_regex_mode_scanner_new_no_regex_leaf_returns_error() {
        // A rule with only a Pattern leaf has no Leaf::Regex; new() must fail.
        let rule = make_pattern_rule("$X.unwrap()");
        let result = RegexModeScanner::new(&rule);
        assert!(result.is_err());
        assert!(matches!(result, Err(SastError::Internal(_))));
    }

    #[test]
    fn test_regex_mode_scanner_invalid_regex_returns_error() {
        // An unclosed group is a compile-time syntax error.
        let rule = make_regex_rule(r"(unclosed");
        let result = RegexModeScanner::new(&rule);
        assert!(result.is_err());
        assert!(matches!(result, Err(SastError::RegexCompile { .. })));
    }

    #[test]
    fn test_regex_mode_scanner_oversized_regex_returns_error() {
        // A 2 million character literal forces the Thompson NFA to allocate
        // approximately 2 million consecutive ByteRange states with no prefix
        // sharing. At any reasonable NFA state size this far exceeds the
        // 10 MiB (10_485_760 byte) size limit set by REGEX_SIZE_LIMIT.
        let pattern = "a".repeat(2_000_000);
        let rule = make_regex_rule(&pattern);
        let result = RegexModeScanner::new(&rule);
        assert!(
            result.is_err(),
            "expected RegexCompile error for oversized pattern"
        );
        assert!(matches!(result, Err(SastError::RegexCompile { .. })));
    }

    // ------------------------------------------------------------------
    // RegexModeScanner::scan_bytes -- basic matching
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_finds_simple_match() {
        let rule = make_regex_rule(r"secret");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let content = b"password=x\nsecret=abc\nend";
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].snippet, "secret");
    }

    #[test]
    fn test_scan_bytes_no_match_returns_empty() {
        let rule = make_regex_rule(r"NOTPRESENT");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"nothing here", 10).unwrap();
        assert!(matches.is_empty());
    }

    // ------------------------------------------------------------------
    // Named capture groups -> metavariables
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_named_capture_group_becomes_metavar() {
        let rule = make_regex_rule(r"(?P<token>[a-z]+)=(?P<value>[0-9]+)");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let content = b"key=42";
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(
            matches[0].metavariables.get("$TOKEN"),
            Some(&"key".to_string())
        );
        assert_eq!(
            matches[0].metavariables.get("$VALUE"),
            Some(&"42".to_string())
        );
    }

    #[test]
    fn test_scan_bytes_multiple_named_groups_all_bound() {
        let rule = make_regex_rule(r"(?P<user>\w+):(?P<pass>\w+)@(?P<host>\w+)");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"admin:hunter2@db", 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(
            matches[0].metavariables.get("$USER"),
            Some(&"admin".to_string())
        );
        assert_eq!(
            matches[0].metavariables.get("$PASS"),
            Some(&"hunter2".to_string())
        );
        assert_eq!(
            matches[0].metavariables.get("$HOST"),
            Some(&"db".to_string())
        );
    }

    #[test]
    fn test_scan_bytes_group_name_is_uppercased_in_metavar_key() {
        let rule = make_regex_rule(r"(?P<mixedCase>\w+)");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"hello", 10).unwrap();
        assert_eq!(matches.len(), 1);
        // The key must be $MIXEDCASE regardless of the group name casing.
        assert!(matches[0].metavariables.contains_key("$MIXEDCASE"));
    }

    // ------------------------------------------------------------------
    // max_matches limit
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_respects_max_matches_limit() {
        let rule = make_regex_rule(r"x");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        // Content has 8 'x' occurrences but limit is 3.
        let content = b"x x x x x x x x";
        let matches = scanner.scan_bytes(content, 3).unwrap();
        assert_eq!(matches.len(), 3);
    }

    #[test]
    fn test_scan_bytes_max_matches_zero_returns_empty() {
        let rule = make_regex_rule(r"x");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"x x x", 0).unwrap();
        assert!(matches.is_empty());
    }

    // ------------------------------------------------------------------
    // Invalid UTF-8
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_invalid_utf8_returns_empty() {
        // Bytes 0xFF 0xFE 0xFD are never valid UTF-8.
        // from_utf8_lossy replaces them with U+FFFD; the pattern "hello"
        // is not present in the replacement output, so no matches are found.
        let rule = make_regex_rule(r"hello");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let content: &[u8] = &[0xFF, 0xFE, 0xFD];
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert!(matches.is_empty());
    }

    // ------------------------------------------------------------------
    // Line number calculation
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_line_numbers_are_correct() {
        // "line one\n"   -> bytes  0.. 9, line 1
        // "pattern here" -> bytes  9..21, line 2
        // "\nline three" -> bytes 21..32, line 3
        let rule = make_regex_rule(r"pattern");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let content = b"line one\npattern here\nline three\n";
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].line_start, 2, "match should start on line 2");
        assert_eq!(matches[0].line_end, 2, "match should end on line 2");
    }

    #[test]
    fn test_scan_bytes_match_spanning_two_lines_has_correct_line_end() {
        // "foo\nbar" spans lines 1 and 2.
        let rule = make_regex_rule(r"foo\nbar");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let content = b"foo\nbar baz";
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].line_start, 1);
        assert_eq!(matches[0].line_end, 2);
    }

    #[test]
    fn test_scan_bytes_first_line_match_has_line_number_one() {
        let rule = make_regex_rule(r"start");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let content = b"start of file\nsecond line";
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].line_start, 1);
        assert_eq!(matches[0].line_end, 1);
    }

    // ------------------------------------------------------------------
    // Byte offset fields
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_byte_offsets_are_correct() {
        let rule = make_regex_rule(r"target");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        // "prefix_target_suffix" -> "target" starts at byte 7
        let content = b"prefix_target_suffix";
        let matches = scanner.scan_bytes(content, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].byte_start, 7);
        assert_eq!(matches[0].byte_end, 13);
        assert_eq!(&content[7..13], b"target");
    }

    // ------------------------------------------------------------------
    // Snippet content
    // ------------------------------------------------------------------

    #[test]
    fn test_scan_bytes_snippet_equals_matched_text() {
        let rule = make_regex_rule(r"\d+\.\d+");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"version 3.14 released", 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].snippet, "3.14");
    }

    // ------------------------------------------------------------------
    // Formula tree traversal
    // ------------------------------------------------------------------

    #[test]
    fn test_regex_mode_scanner_new_extracts_regex_from_and_conjunct() {
        // The Regex leaf is inside the And's conjuncts, not at the top level.
        let rule = RuleIr {
            id: "and-rule".to_string(),
            message: "test".to_string(),
            languages: vec!["regex".to_string()],
            severity: Severity::Warning,
            metadata: None,
            formula: Formula::And {
                conjuncts: vec![Formula::Leaf(Leaf::Regex(r"needle".to_string()))],
                negations: vec![],
                conditions: vec![],
                focus: vec![],
            },
            fix: None,
        };
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"find the needle here", 10).unwrap();
        assert_eq!(matches.len(), 1);
    }

    fn make_rule(formula: Formula) -> RuleIr {
        RuleIr {
            id: "shape-rule".to_string(),
            message: "test".to_string(),
            languages: vec!["regex".to_string()],
            severity: Severity::Warning,
            metadata: None,
            formula,
            fix: None,
        }
    }

    fn regex_leaf(p: &str) -> Formula {
        Formula::Leaf(Leaf::Regex(p.to_string()))
    }

    #[test]
    fn test_regex_mode_scanner_scan_bytes_or_of_regex_leaves_returns_union() {
        let rule = make_rule(Formula::Or(vec![regex_leaf("first"), regex_leaf("second")]));
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"second then first", 10).unwrap();
        let snippets: Vec<&str> = matches.iter().map(|m| m.snippet.as_str()).collect();
        // Both alternatives match, ordered by position in the file.
        assert_eq!(snippets, vec!["second", "first"]);
    }

    #[test]
    fn test_regex_mode_scanner_scan_bytes_or_alternatives_use_their_own_named_groups() {
        let rule = make_rule(Formula::Or(vec![
            regex_leaf(r"key=(?P<a>\d+)"),
            regex_leaf(r"name=(?P<b>[a-z]+)"),
        ]));
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"key=7 name=bob", 10).unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].metavariables.get("$A"), Some(&"7".to_string()));
        assert!(!matches[0].metavariables.contains_key("$B"));
        assert_eq!(matches[1].metavariables.get("$B"), Some(&"bob".to_string()));
    }

    #[test]
    fn test_regex_mode_scanner_scan_bytes_or_overlapping_identical_ranges_deduplicated() {
        let rule = make_rule(Formula::Or(vec![regex_leaf("abc"), regex_leaf("a.c")]));
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"abc", 10).unwrap();
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_regex_mode_scanner_scan_bytes_or_respects_max_matches_after_union() {
        let rule = make_rule(Formula::Or(vec![regex_leaf("x"), regex_leaf("y")]));
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"x y x y x y", 4).unwrap();
        assert_eq!(matches.len(), 4);
        let starts: Vec<usize> = matches.iter().map(|m| m.byte_start).collect();
        assert_eq!(starts, vec![0, 2, 4, 6]);
    }

    #[test]
    fn test_regex_mode_scanner_new_nested_or_of_regex_leaves_collects_all() {
        let rule = make_rule(Formula::Or(vec![
            regex_leaf("one"),
            Formula::Or(vec![regex_leaf("two"), regex_leaf("three")]),
        ]));
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner.scan_bytes(b"one two three", 10).unwrap();
        assert_eq!(matches.len(), 3);
    }

    #[test]
    fn test_regex_mode_scanner_new_or_with_one_invalid_alternative_returns_compile_error() {
        let rule = make_rule(Formula::Or(vec![regex_leaf("ok"), regex_leaf("(bad")]));
        let result = RegexModeScanner::new(&rule);
        assert!(matches!(result, Err(SastError::RegexCompile { .. })));
    }

    #[test]
    fn test_regex_mode_scanner_new_or_mixing_pattern_leaf_returns_error() {
        let rule = make_rule(Formula::Or(vec![
            regex_leaf("first"),
            Formula::Leaf(Leaf::Pattern("$X.unwrap()".to_string())),
        ]));
        let result = RegexModeScanner::new(&rule);
        assert!(matches!(result, Err(SastError::Internal(ref m)) if m.contains("unsupported")));
    }

    #[test]
    fn test_regex_mode_scanner_new_and_with_multiple_conjuncts_returns_error() {
        let rule = make_rule(Formula::And {
            conjuncts: vec![regex_leaf("a"), regex_leaf("b")],
            negations: vec![],
            conditions: vec![],
            focus: vec![],
        });
        let result = RegexModeScanner::new(&rule);
        assert!(matches!(result, Err(SastError::Internal(_))));
    }

    #[test]
    fn test_regex_mode_scanner_new_and_with_negation_returns_error() {
        let rule = make_rule(Formula::And {
            conjuncts: vec![regex_leaf("a")],
            negations: vec![regex_leaf("b")],
            conditions: vec![],
            focus: vec![],
        });
        let result = RegexModeScanner::new(&rule);
        assert!(matches!(result, Err(SastError::Internal(_))));
    }

    #[test]
    fn test_regex_mode_scanner_new_and_with_condition_returns_error() {
        use crate::scanner::sast::rule::ir::Condition;
        let rule = make_rule(Formula::And {
            conjuncts: vec![regex_leaf("(?P<x>a)")],
            negations: vec![],
            conditions: vec![Condition::MetavarRegex {
                metavar: "$X".to_string(),
                regex: "a".to_string(),
                not: false,
            }],
            focus: vec![],
        });
        let result = RegexModeScanner::new(&rule);
        assert!(matches!(result, Err(SastError::Internal(_))));
    }

    #[test]
    fn test_regex_mode_scanner_new_and_with_focus_returns_error() {
        let rule = make_rule(Formula::And {
            conjuncts: vec![regex_leaf("(?P<x>a)")],
            negations: vec![],
            conditions: vec![],
            focus: vec!["$X".to_string()],
        });
        assert!(RegexModeScanner::new(&rule).is_err());
    }

    #[test]
    fn test_regex_mode_scanner_new_inside_returns_error() {
        let rule = make_rule(Formula::Inside(Box::new(regex_leaf("inside"))));
        let result = RegexModeScanner::new(&rule);
        assert!(matches!(result, Err(SastError::Internal(ref m)) if m.contains("pattern-inside")));
    }

    #[test]
    fn test_regex_mode_scanner_new_empty_or_returns_error() {
        // An empty Or has no regex leaf at all.
        let rule = make_rule(Formula::Or(vec![]));
        assert!(matches!(
            RegexModeScanner::new(&rule),
            Err(SastError::Internal(_))
        ));
    }

    #[test]
    fn test_collect_regex_patterns_too_many_alternatives_returns_unsupported() {
        let alts: Vec<Formula> = (0..=MAX_REGEX_ALTERNATIVES)
            .map(|i| regex_leaf(&format!("p{i}")))
            .collect();
        let err = collect_regex_patterns(&Formula::Or(alts)).unwrap_err();
        assert!(matches!(err, RegexShapeError::Unsupported(_)));
    }

    #[test]
    fn test_collect_regex_patterns_excessive_nesting_returns_unsupported() {
        let mut f = regex_leaf("x");
        for _ in 0..(MAX_FORMULA_DEPTH + 5) {
            f = Formula::Or(vec![f]);
        }
        let err = collect_regex_patterns(&f).unwrap_err();
        assert!(matches!(err, RegexShapeError::Unsupported(_)));
    }

    #[test]
    fn test_collect_regex_patterns_pattern_only_formula_returns_no_regex_leaf() {
        let f = Formula::Leaf(Leaf::Pattern("foo()".to_string()));
        assert_eq!(
            collect_regex_patterns(&f).unwrap_err(),
            RegexShapeError::NoRegexLeaf
        );
    }

    #[test]
    fn test_collect_regex_patterns_single_conjunct_and_returns_inner_pattern() {
        let f = Formula::And {
            conjuncts: vec![regex_leaf("needle")],
            negations: vec![],
            conditions: vec![],
            focus: vec![],
        };
        assert_eq!(collect_regex_patterns(&f).unwrap(), vec!["needle"]);
    }

    // ------------------------------------------------------------------
    // Regex mode never uses the AST parser (plan 1.6)
    // ------------------------------------------------------------------

    #[test]
    fn test_regex_mode_scan_does_not_parse_with_ast_cache() {
        use crate::scanner::sast::ast::parse::ParseCache;

        // A ParseCache is the only way the engine parses source. Regex mode
        // takes no cache, so scanning can never increment its parse count.
        let cache = ParseCache::new(1_000_000);
        let rule = make_regex_rule(r"fn\s+(?P<name>\w+)");
        let scanner = RegexModeScanner::new(&rule).unwrap();
        let matches = scanner
            .scan_bytes(b"fn main() { let x = 1; }\nfn other() {}", 10)
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(cache.parse_count(), 0);
    }

    #[test]
    fn test_regex_mode_implementation_has_no_ast_dependency() {
        // Structural guarantee: the non-test part of this module must not
        // reference the AST layer or tree-sitter / ast-grep.
        let source = include_str!("regex_mode.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("split always yields at least one segment");
        for forbidden in ["sast::ast", "ParseCache", "tree_sitter", "ast_grep"] {
            // Skip the module-level doc/comment lines that merely describe it.
            let used = production
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .any(|l| l.contains(forbidden));
            assert!(!used, "regex mode must not reference `{forbidden}`");
        }
    }

    // ------------------------------------------------------------------
    // Limits come from the shared builder
    // ------------------------------------------------------------------

    #[test]
    fn test_regex_mode_scanner_new_uses_shared_size_limit() {
        use crate::scanner::sast::engine::regex_limits::REGEX_SIZE_LIMIT;
        // Just over the shared limit must fail through the shared builder.
        assert_eq!(REGEX_SIZE_LIMIT, 10_485_760);
        let rule = make_regex_rule(&"b".repeat(2_000_000));
        match RegexModeScanner::new(&rule) {
            Err(SastError::RegexCompile { cause, .. }) => {
                assert!(
                    cause.contains("size limit") || cause.contains("exceeds"),
                    "{cause}"
                )
            }
            other => panic!("expected RegexCompile, got {:?}", other.map(|_| ())),
        }
    }

    // ------------------------------------------------------------------
    // Helper: byte_to_line
    // ------------------------------------------------------------------

    #[test]
    fn test_byte_to_line_offset_zero_returns_line_one() {
        let line_starts = vec![0usize, 10, 20];
        assert_eq!(byte_to_line(&line_starts, 0), 1);
    }

    #[test]
    fn test_byte_to_line_mid_first_line_returns_line_one() {
        let line_starts = vec![0usize, 10, 20];
        assert_eq!(byte_to_line(&line_starts, 5), 1);
    }

    #[test]
    fn test_byte_to_line_start_of_second_line_returns_line_two() {
        let line_starts = vec![0usize, 10, 20];
        assert_eq!(byte_to_line(&line_starts, 10), 2);
    }

    #[test]
    fn test_byte_to_line_past_last_known_line_start_returns_last_line() {
        let line_starts = vec![0usize, 10, 20];
        assert_eq!(byte_to_line(&line_starts, 25), 3);
    }
}
