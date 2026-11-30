//! Compatibility gate for the SAST engine.
//!
//! Inspects a parsed `RuleSchema` and returns every reason the rule cannot be
//! executed by this engine version. A non-empty reasons list means the rule is
//! skipped entirely; a gated rule is never partially evaluated.
//!
//! Constructs detected by this gate, and the [`SkipReason`] each produces:
//!
//! | Construct                                              | Reason                                   |
//! | ------------------------------------------------------ | ---------------------------------------- |
//! | `mode: taint`                                          | [`SkipReason::TaintMode`]                |
//! | `mode: join`                                           | [`SkipReason::JoinMode`]                 |
//! | `mode: extract`                                        | [`SkipReason::ExtractMode`]              |
//! | `mode: step`                                           | [`SkipReason::StepMode`]                 |
//! | `fix-regex`                                            | [`SkipReason::FixRegex`]                 |
//! | `pattern-propagators` (root or any term)               | [`SkipReason::PatternPropagators`]       |
//! | `metavariable-analysis`                                | [`SkipReason::MetavariableAnalysis`]     |
//! | `<... ...>` in a pattern string                        | [`SkipReason::DeepExpression`]           |
//! | `(Type $X)` in a pattern string                        | [`SkipReason::TypedMetavariable`]        |
//! | `metavariable-comparison` outside the closed grammar, or `base` outside `2..=36` | [`SkipReason::UnsupportedComparison`] |
//! | no language in `languages` supported by the engine     | [`SkipReason::NoSupportedLanguage`]      |
//!
//! Every pattern string in the formula tree is inspected: the rule-root
//! `pattern`, and for each term (recursing through nested `pattern-either`)
//! `pattern`, `pattern-inside`, `pattern-not`, `pattern-not-inside`, and the
//! `pattern` of `metavariable-pattern`. Regex strings (`pattern-regex`,
//! `metavariable-regex`) are never scanned for pattern syntax.
//!
//! # Limits of the textual detectors
//!
//! Deep-expression and typed-metavariable detection is lexical, not a full
//! parse. Contents of double-quoted string literals are ignored. The typed
//! metavariable detector matches only the `(Type $X)` form where `Type` is an
//! identifier path that may include `::`, `<`, and `>`, and is not a Rust
//! keyword (`mut`, `ref`, `dyn`, ...), so ordinary Rust such as `(mut $X)` or
//! `foo($A, $B)` is not flagged. The `($X : Type)` form is intentionally not
//! detected because it is indistinguishable from a one-parameter Rust function
//! signature such as `fn f($X: Type)`. The detector may therefore miss some
//! typed metavariables; it is tuned to avoid false positives that would hide
//! valid rules.

use std::sync::LazyLock;

use regex::Regex;

use crate::scanner::sast::ast::lang::Language;
use crate::scanner::sast::engine::compare::validate_comparison;
use crate::scanner::sast::error::SkipReason;
use crate::scanner::sast::rule::schema::{PatternTerm, RuleSchema};

/// Rust keywords (and keyword-like words) that may legally precede a
/// metavariable inside parentheses and must not be read as a type name.
const NON_TYPE_WORDS: &[&str] = &[
    "mut", "ref", "move", "dyn", "impl", "const", "static", "unsafe", "async", "await", "return",
    "break", "continue", "in", "as", "let", "box", "yield", "where", "for", "if", "while", "match",
    "loop", "else", "fn", "pub", "use", "mod", "crate", "self", "super", "type", "struct", "enum",
    "trait",
];

/// Matches the `(Type $X)` typed-metavariable form.
static TYPED_METAVAR_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    // The pattern is a compile-time constant; `.ok()` converts the (impossible)
    // failure into a detector that never fires rather than a panic.
    Regex::new(r"\(\s*([A-Za-z_][A-Za-z0-9_:<>]*)\s+\$[A-Z_][A-Z0-9_]*\s*\)").ok()
});

/// Replace the contents of double-quoted string literals with spaces.
///
/// Backslash escapes are honoured so `\"` does not terminate a literal. The
/// result has the same length as the input in bytes only for ASCII content; it
/// is used purely for substring/regex detection.
fn blank_string_literals(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut escaped = false;
    for c in s.chars() {
        if in_str {
            if escaped {
                escaped = false;
                out.push(' ');
            } else if c == '\\' {
                escaped = true;
                out.push(' ');
            } else if c == '"' {
                in_str = false;
                out.push('"');
            } else {
                out.push(' ');
            }
        } else {
            if c == '"' {
                in_str = true;
            }
            out.push(c);
        }
    }
    out
}

/// Return `true` if `pattern` contains deep-expression syntax `<... ... ...>`.
///
/// The opening `<...` must be followed later by a closing `...>`; the bare
/// type-argument ellipsis `Foo<...>` is not a deep expression and is not
/// matched.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::compat::has_deep_expression;
///
/// assert!(has_deep_expression("<... $X ...>"));
/// assert!(!has_deep_expression("Foo<...>"));
/// assert!(!has_deep_expression("foo($X)"));
/// ```
pub fn has_deep_expression(pattern: &str) -> bool {
    let p = blank_string_literals(pattern);
    match p.find("<...") {
        Some(i) => p[i + 4..].contains("...>"),
        None => false,
    }
}

/// Return `true` if `pattern` contains a typed metavariable of the form
/// `(Type $X)`.
///
/// See the module documentation for the detector's limits.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::compat::has_typed_metavariable;
///
/// assert!(has_typed_metavariable("foo((String $X))"));
/// assert!(has_typed_metavariable("(Vec<u8> $BUF)"));
/// assert!(!has_typed_metavariable("foo($A, $B)"));
/// assert!(!has_typed_metavariable("let (mut $X) = 1;"));
/// ```
pub fn has_typed_metavariable(pattern: &str) -> bool {
    let Some(re) = TYPED_METAVAR_RE.as_ref() else {
        return false;
    };
    let p = blank_string_literals(pattern);
    re.captures_iter(&p).any(|c| {
        c.get(1)
            .map(|m| !NON_TYPE_WORDS.contains(&m.as_str()))
            .unwrap_or(false)
    })
}

/// Push `new_reason` onto `reasons` only if no equal entry exists.
///
/// Deduplication preserves insertion order (first occurrence wins). Two
/// reasons are duplicates when they are equal, so `NoSupportedLanguage` values
/// carrying different language lists are distinct.
///
/// # Arguments
///
/// * `reasons` - The accumulating list of skip reasons.
/// * `new_reason` - The candidate reason to append if not already present.
fn add_reason(reasons: &mut Vec<SkipReason>, new_reason: SkipReason) {
    if !reasons.contains(&new_reason) {
        reasons.push(new_reason);
    }
}

/// Inspect one pattern string for deep-expression and typed-metavariable syntax.
///
/// # Arguments
///
/// * `pattern` - A leaf pattern string (never a regex).
/// * `reasons` - Mutable reference to the accumulating reasons list.
fn scan_pattern_string(pattern: &str, reasons: &mut Vec<SkipReason>) {
    if has_deep_expression(pattern) {
        add_reason(reasons, SkipReason::DeepExpression);
    }
    if has_typed_metavariable(pattern) {
        add_reason(reasons, SkipReason::TypedMetavariable);
    }
}

/// Recursively inspect a `PatternTerm` and append any unsupported-feature reasons.
///
/// Checks for `pattern-propagators`, `metavariable-analysis`, comparison
/// expressions and bases, and every pattern string on the term, and recurses
/// into any nested `pattern-either` sub-terms.
///
/// # Arguments
///
/// * `term` - The pattern term to inspect.
/// * `reasons` - Mutable reference to the accumulating reasons list.
fn scan_term_for_unsupported(term: &PatternTerm, reasons: &mut Vec<SkipReason>) {
    if term.pattern_propagators.is_some() {
        add_reason(reasons, SkipReason::PatternPropagators);
    }
    if term.metavariable_analysis.is_some() {
        add_reason(reasons, SkipReason::MetavariableAnalysis);
    }
    // Validate metavariable-comparison expressions at compile time.
    // Any expression outside the closed grammar, or a base that
    // `i64::from_str_radix` would reject (outside 2..=36), produces
    // UnsupportedComparison.
    if let Some(c) = &term.metavariable_comparison {
        let bad_base = c.base.is_some_and(|b| !(2..=36).contains(&b));
        if bad_base || validate_comparison(&c.comparison).is_err() {
            add_reason(reasons, SkipReason::UnsupportedComparison);
        }
    }
    // Pattern strings anywhere on the term.
    for s in [
        &term.pattern,
        &term.pattern_inside,
        &term.pattern_not,
        &term.pattern_not_inside,
    ]
    .into_iter()
    .flatten()
    {
        scan_pattern_string(s, reasons);
    }
    if let Some(mp) = &term.metavariable_pattern
        && let Some(p) = &mp.pattern
    {
        scan_pattern_string(p, reasons);
    }
    // Recurse into nested pattern-either sub-terms
    if let Some(inner_terms) = &term.pattern_either {
        for inner in inner_terms {
            scan_term_for_unsupported(inner, reasons);
        }
    }
}

/// Inspect a rule schema and return all reasons it cannot be executed.
///
/// Returns an empty `Vec` if the rule is fully supported. Returns one or more
/// `SkipReason` values if the rule must be skipped. The entire rule is skipped
/// if ANY reason is present. Reasons are deduplicated; the first occurrence is
/// kept and insertion order is preserved.
///
/// Checks performed in order:
/// 1. `mode`: `taint`, `join`, `extract`, `step` produce `TaintMode`,
///    `JoinMode`, `ExtractMode`, `StepMode` (case-insensitive)
/// 2. `fix-regex` -- produces `FixRegex`
/// 3. Top-level `pattern-propagators` -- produces `PatternPropagators`
/// 4. The root `pattern` string -- `DeepExpression` / `TypedMetavariable`
/// 5. Every term in `patterns` and `pattern-either` (recursively):
///    `pattern-propagators`, `metavariable-analysis`, unsupported comparison
///    expression or `base` outside `2..=36`, and every pattern string
/// 6. No supported language in the `languages` list -- `NoSupportedLanguage`
///
/// # Arguments
///
/// * `rule` - The parsed rule schema to inspect.
///
/// # Returns
///
/// A `Vec<SkipReason>` that is empty when the rule is supported, or non-empty
/// when the rule must be skipped entirely.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::error::SkipReason;
/// use xzardgz::scanner::sast::rule::compat::check_compat;
/// use xzardgz::scanner::sast::rule::schema::RuleFile;
///
/// let yaml = r#"
/// rules:
///   - id: r
///     message: m
///     languages: [rust]
///     severity: INFO
///     mode: join
///     pattern: "foo()"
/// "#;
/// let file: RuleFile = serde_yaml::from_str(yaml).unwrap();
/// let reasons = check_compat(&file.rules[0]);
/// assert_eq!(reasons, vec![SkipReason::JoinMode]);
/// ```
pub fn check_compat(rule: &RuleSchema) -> Vec<SkipReason> {
    let mut reasons: Vec<SkipReason> = Vec::new();

    // Gate on every non-search mode.
    if let Some(mode) = &rule.mode {
        let m = mode.trim().to_ascii_lowercase();
        match m.as_str() {
            "taint" => add_reason(&mut reasons, SkipReason::TaintMode),
            "join" => add_reason(&mut reasons, SkipReason::JoinMode),
            "extract" => add_reason(&mut reasons, SkipReason::ExtractMode),
            "step" => add_reason(&mut reasons, SkipReason::StepMode),
            _ => {}
        }
    }

    if rule.fix_regex.is_some() {
        add_reason(&mut reasons, SkipReason::FixRegex);
    }

    // Check pattern-propagators at top level
    if rule.pattern_propagators.is_some() {
        add_reason(&mut reasons, SkipReason::PatternPropagators);
    }

    // Root-level pattern string
    if let Some(p) = &rule.pattern {
        scan_pattern_string(p, &mut reasons);
    }

    // Scan patterns list items
    if let Some(terms) = &rule.patterns {
        for term in terms {
            scan_term_for_unsupported(term, &mut reasons);
        }
    }

    // Scan pattern-either list items
    if let Some(terms) = &rule.pattern_either {
        for term in terms {
            scan_term_for_unsupported(term, &mut reasons);
        }
    }

    // Require at least one engine-supported language (Rust, regex, or generic)
    let has_supported = rule
        .languages
        .iter()
        .any(|l| Language::from_semgrep_name(l).is_some());
    if !has_supported {
        add_reason(
            &mut reasons,
            SkipReason::NoSupportedLanguage(rule.languages.clone()),
        );
    }

    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::sast::rule::metadata::Severity;
    use crate::scanner::sast::rule::schema::{
        MetavarComparisonCondition, MetavarPatternCondition, PatternTerm, RuleSchema,
    };

    /// Build a minimal `RuleSchema` with a trivial valid pattern and the given languages.
    fn make_rule(languages: Vec<&str>) -> RuleSchema {
        RuleSchema {
            id: "test-rule".to_string(),
            message: "test message".to_string(),
            languages: languages.into_iter().map(|s| s.to_string()).collect(),
            severity: Severity::Warning,
            metadata: None,
            pattern: Some("$X".to_string()),
            patterns: None,
            pattern_either: None,
            pattern_regex: None,
            mode: None,
            fix: None,
            fix_regex: None,
            pattern_propagators: None,
            options: None,
            extra: Default::default(),
        }
    }

    /// Build a rule whose single `patterns:` term is `term`.
    fn rule_with_term(term: PatternTerm) -> RuleSchema {
        RuleSchema {
            pattern: None,
            patterns: Some(vec![term]),
            ..make_rule(vec!["rust"])
        }
    }

    fn pat(s: &str) -> PatternTerm {
        PatternTerm {
            pattern: Some(s.to_string()),
            ..PatternTerm::default()
        }
    }

    fn rule_with_mode(mode: &str) -> RuleSchema {
        RuleSchema {
            mode: Some(mode.to_string()),
            ..make_rule(vec!["rust"])
        }
    }

    #[test]
    fn test_compat_taint_mode_skipped() {
        let reasons = check_compat(&rule_with_mode("taint"));
        assert_eq!(reasons, vec![SkipReason::TaintMode]);
    }

    #[test]
    fn test_compat_join_mode_skipped() {
        let reasons = check_compat(&rule_with_mode("join"));
        assert_eq!(reasons, vec![SkipReason::JoinMode]);
    }

    #[test]
    fn test_compat_extract_mode_skipped() {
        let reasons = check_compat(&rule_with_mode("extract"));
        assert_eq!(reasons, vec![SkipReason::ExtractMode]);
    }

    #[test]
    fn test_compat_step_mode_skipped() {
        let reasons = check_compat(&rule_with_mode("step"));
        assert_eq!(reasons, vec![SkipReason::StepMode]);
    }

    #[test]
    fn test_compat_mode_is_case_insensitive() {
        let reasons = check_compat(&rule_with_mode("JOIN"));
        assert_eq!(reasons, vec![SkipReason::JoinMode]);
    }

    #[test]
    fn test_compat_search_mode_not_skipped() {
        let reasons = check_compat(&rule_with_mode("search"));
        assert!(
            reasons.is_empty(),
            "mode: search is the default engine mode"
        );
    }

    #[test]
    fn test_compat_no_mode_not_skipped() {
        let rule = make_rule(vec!["rust"]);
        let reasons = check_compat(&rule);
        assert!(
            reasons.is_empty(),
            "a rule with no mode and a supported language must have no skip reasons"
        );
    }

    #[test]
    fn test_compat_fix_regex_skipped() {
        let rule = RuleSchema {
            fix_regex: Some(serde_yaml::Value::String(".*".to_string())),
            ..make_rule(vec!["rust"])
        };
        assert_eq!(check_compat(&rule), vec![SkipReason::FixRegex]);
    }

    #[test]
    fn test_compat_plain_fix_not_skipped() {
        let rule = RuleSchema {
            fix: Some("bar()".to_string()),
            ..make_rule(vec!["rust"])
        };
        assert!(check_compat(&rule).is_empty(), "plain fix is supported");
    }

    #[test]
    fn test_compat_pattern_propagators_top_level_skipped() {
        let rule = RuleSchema {
            pattern_propagators: Some(serde_yaml::Value::Null),
            ..make_rule(vec!["rust"])
        };
        assert_eq!(check_compat(&rule), vec![SkipReason::PatternPropagators]);
    }

    #[test]
    fn test_compat_pattern_propagators_in_term_skipped() {
        let term = PatternTerm {
            pattern_propagators: Some(serde_yaml::Value::Null),
            ..pat("$X")
        };
        assert_eq!(
            check_compat(&rule_with_term(term)),
            vec![SkipReason::PatternPropagators]
        );
    }

    #[test]
    fn test_compat_deep_expression_in_pattern_skipped() {
        let rule = RuleSchema {
            pattern: Some("<... $X ...>".to_string()),
            ..make_rule(vec!["rust"])
        };
        assert_eq!(check_compat(&rule), vec![SkipReason::DeepExpression]);
    }

    #[test]
    fn test_compat_deep_expression_in_patterns_term_skipped() {
        let rule = rule_with_term(pat("foo(<... $X ...>)"));
        assert_eq!(check_compat(&rule), vec![SkipReason::DeepExpression]);
    }

    #[test]
    fn test_compat_deep_expression_in_nested_pattern_either_skipped() {
        let nested = PatternTerm {
            pattern_either: Some(vec![pat("ok()"), pat("<... bad() ...>")]),
            ..PatternTerm::default()
        };
        let rule = rule_with_term(nested);
        assert_eq!(check_compat(&rule), vec![SkipReason::DeepExpression]);
    }

    #[test]
    fn test_compat_deep_expression_in_pattern_not_inside_and_metavar_pattern_skipped() {
        let t1 = PatternTerm {
            pattern_not: Some("<... x ...>".to_string()),
            ..pat("$X")
        };
        assert_eq!(
            check_compat(&rule_with_term(t1)),
            vec![SkipReason::DeepExpression]
        );
        let t2 = PatternTerm {
            pattern_inside: Some("<... x ...>".to_string()),
            ..PatternTerm::default()
        };
        assert_eq!(
            check_compat(&rule_with_term(t2)),
            vec![SkipReason::DeepExpression]
        );
        let t3 = PatternTerm {
            pattern_not_inside: Some("<... x ...>".to_string()),
            ..pat("$X")
        };
        assert_eq!(
            check_compat(&rule_with_term(t3)),
            vec![SkipReason::DeepExpression]
        );
        let t4 = PatternTerm {
            metavariable_pattern: Some(MetavarPatternCondition {
                metavariable: "$X".to_string(),
                pattern: Some("<... y ...>".to_string()),
                pattern_regex: None,
                language: None,
            }),
            ..pat("$X")
        };
        assert_eq!(
            check_compat(&rule_with_term(t4)),
            vec![SkipReason::DeepExpression]
        );
    }

    #[test]
    fn test_compat_type_argument_ellipsis_is_not_deep_expression() {
        let rule = RuleSchema {
            pattern: Some("Vec<...>::new()".to_string()),
            ..make_rule(vec!["rust"])
        };
        assert!(check_compat(&rule).is_empty());
    }

    #[test]
    fn test_compat_deep_expression_inside_string_literal_not_skipped() {
        let rule = RuleSchema {
            pattern: Some("log(\"<... $X ...>\")".to_string()),
            ..make_rule(vec!["rust"])
        };
        assert!(check_compat(&rule).is_empty());
    }

    #[test]
    fn test_compat_pattern_regex_is_not_scanned_for_pattern_syntax() {
        let rule = RuleSchema {
            pattern: None,
            pattern_regex: Some("<...x...>|(String $X)".to_string()),
            ..make_rule(vec!["regex"])
        };
        assert!(check_compat(&rule).is_empty());
    }

    #[test]
    fn test_compat_typed_metavar_skipped() {
        let rule = RuleSchema {
            pattern: Some("foo((String $X))".to_string()),
            ..make_rule(vec!["rust"])
        };
        assert_eq!(check_compat(&rule), vec![SkipReason::TypedMetavariable]);
    }

    #[test]
    fn test_compat_typed_metavar_with_generic_type_skipped() {
        let rule = rule_with_term(pat("( Vec<u8> $BUF )"));
        assert_eq!(check_compat(&rule), vec![SkipReason::TypedMetavariable]);
    }

    #[test]
    fn test_compat_typed_metavar_in_metavariable_pattern_skipped() {
        let term = PatternTerm {
            metavariable_pattern: Some(MetavarPatternCondition {
                metavariable: "$X".to_string(),
                pattern: Some("(int $Y)".to_string()),
                pattern_regex: None,
                language: None,
            }),
            ..pat("$X")
        };
        assert_eq!(
            check_compat(&rule_with_term(term)),
            vec![SkipReason::TypedMetavariable]
        );
    }

    #[test]
    fn test_compat_ordinary_rust_with_metavariables_not_flagged_as_typed() {
        for p in [
            "foo($A, $B)",
            "let (mut $X) = $Y;",
            "match v { Some(ref $X) => 1 }",
            "($X, $Y)",
            "fn f($X: String) {}",
            "RsaPrivateKey::new(&mut $RNG, $BITS)",
            "(&mut $X)",
            "$X.unwrap()",
        ] {
            assert!(
                !has_typed_metavariable(p),
                "pattern must not be flagged as typed metavariable: {p}"
            );
        }
    }

    #[test]
    fn test_compat_metavariable_analysis_skipped() {
        let term = PatternTerm {
            metavariable_analysis: Some(serde_yaml::Value::Null),
            ..pat("$X")
        };
        assert_eq!(
            check_compat(&rule_with_term(term)),
            vec![SkipReason::MetavariableAnalysis]
        );
    }

    #[test]
    fn test_compat_no_supported_language_skipped() {
        let rule = make_rule(vec!["cobol"]);
        assert_eq!(
            check_compat(&rule),
            vec![SkipReason::NoSupportedLanguage(vec!["cobol".to_string()])]
        );
    }

    #[test]
    fn test_compat_rust_language_supported() {
        assert!(check_compat(&make_rule(vec!["rust"])).is_empty());
    }

    #[test]
    fn test_compat_regex_language_supported() {
        assert!(check_compat(&make_rule(vec!["regex"])).is_empty());
    }

    #[test]
    fn test_compat_generic_language_supported() {
        assert!(check_compat(&make_rule(vec!["generic"])).is_empty());
    }

    #[test]
    fn test_compat_reasons_are_deduplicated() {
        let mk = |p: &str| PatternTerm {
            metavariable_analysis: Some(serde_yaml::Value::Null),
            ..pat(p)
        };
        let rule = RuleSchema {
            pattern: None,
            patterns: Some(vec![mk("$X"), mk("$Y")]),
            ..make_rule(vec!["rust"])
        };
        let reasons = check_compat(&rule);
        assert_eq!(reasons, vec![SkipReason::MetavariableAnalysis]);
    }

    #[test]
    fn test_compat_multiple_distinct_reasons_all_reported_in_order() {
        let rule = RuleSchema {
            mode: Some("taint".to_string()),
            fix_regex: Some(serde_yaml::Value::Null),
            pattern: Some("<... $X ...>".to_string()),
            ..make_rule(vec!["cobol"])
        };
        assert_eq!(
            check_compat(&rule),
            vec![
                SkipReason::TaintMode,
                SkipReason::FixRegex,
                SkipReason::DeepExpression,
                SkipReason::NoSupportedLanguage(vec!["cobol".to_string()]),
            ]
        );
    }

    fn comparison_term(comparison: &str, base: Option<u32>) -> PatternTerm {
        PatternTerm {
            metavariable_comparison: Some(MetavarComparisonCondition {
                metavariable: "$X".to_string(),
                comparison: comparison.to_string(),
                base,
                strip: None,
            }),
            ..pat("$X")
        }
    }

    #[test]
    fn test_compat_unsupported_comparison_expression_produces_skip_reason() {
        // An expression with `+` (arithmetic) is outside the closed grammar.
        let rule = rule_with_term(comparison_term("$X + 1 < 2048", None));
        assert_eq!(check_compat(&rule), vec![SkipReason::UnsupportedComparison]);
    }

    #[test]
    fn test_compat_valid_comparison_expression_produces_no_skip_reason() {
        let rule = rule_with_term(comparison_term("$X < 2048", None));
        assert!(check_compat(&rule).is_empty());
    }

    #[test]
    fn test_compat_comparison_base_out_of_range_skipped() {
        for base in [0u32, 1, 37, 100] {
            let rule = rule_with_term(comparison_term("$X < 2048", Some(base)));
            assert_eq!(
                check_compat(&rule),
                vec![SkipReason::UnsupportedComparison],
                "base {base} must be gated"
            );
        }
    }

    #[test]
    fn test_compat_comparison_base_in_range_not_skipped() {
        for base in [2u32, 10, 16, 36] {
            let rule = rule_with_term(comparison_term("$X < 2048", Some(base)));
            assert!(
                check_compat(&rule).is_empty(),
                "base {base} must be accepted"
            );
        }
    }

    #[test]
    fn test_compat_normal_multi_term_rule_not_gated() {
        let rule = RuleSchema {
            pattern: None,
            patterns: Some(vec![
                pat("RsaPrivateKey::new(&mut $RNG, $BITS)"),
                PatternTerm {
                    pattern_not: Some("RsaPrivateKey::new(&mut $RNG, 4096)".to_string()),
                    ..PatternTerm::default()
                },
                comparison_term("$X < 2048", Some(10)),
            ]),
            fix: Some("RsaPrivateKey::new(&mut $RNG, 2048)".to_string()),
            mode: Some("search".to_string()),
            ..make_rule(vec!["rust"])
        };
        assert!(check_compat(&rule).is_empty());
    }

    #[test]
    fn test_has_deep_expression_detects_only_balanced_form() {
        assert!(has_deep_expression("<... $X ...>"));
        assert!(!has_deep_expression("<... $X"));
        assert!(!has_deep_expression("$X ...>"));
        assert!(!has_deep_expression("Foo<...>"));
    }
}
