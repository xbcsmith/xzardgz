//! Rule schema compiler: `RuleSchema` -> `CompileOutcome`.
//!
//! Enforces structural invariants on the rule before compiling to IR:
//! 1. Rule id matches `^[a-zA-Z0-9._-]+$`
//! 2. At most one formula root: `pattern`, `patterns`, `pattern-either`, or
//!    `pattern-regex` (exactly one for rules that pass the compatibility gate)
//! 3. `pattern-not*`, `pattern-inside`, `metavariable-*`, and
//!    `focus-metavariable` are only legal as terms of a `patterns:` list. They
//!    are rejected with [`RuleParseError::MisplacedConstruct`] at the rule root
//!    and as items of any `pattern-either:` list, never silently dropped
//! 4. A single pattern term carries at most one positive construct
//!    (`pattern`, `pattern-inside`, `pattern-regex`, `pattern-either`)
//! 5. `patterns:` must have at least one positive term; `pattern-either:` must
//!    be non-empty and each item must have exactly one positive construct
//! 6. `mode`, when present, is one of `search`, `taint`, `join`, `extract`,
//!    `step`
//!
//! Order of operations in [`compile_rule`]: id validation, root-level
//! structure and formula-tree invariants (all return `Err`, even for rules
//! that would later be gated), then the compatibility gate (returns
//! `Skipped`), then the check that a formula root exists (deferred until after
//! the gate because `mode: taint`, `join`, and `extract` rules legitimately have
//! no `pattern`/`patterns` root), then IR assembly.

use crate::scanner::sast::error::RuleParseError;
use crate::scanner::sast::rule::compat;
use crate::scanner::sast::rule::ir::{CompileOutcome, Condition, Formula, Leaf, RuleIr};
use crate::scanner::sast::rule::schema::{PatternTerm, RuleFile, RuleSchema};

/// Root-level keys that are only legal inside a `patterns:` list.
const ROOT_ILLEGAL_KEYS: &[&str] = &[
    "pattern-not",
    "pattern-not-inside",
    "pattern-inside",
    "metavariable-regex",
    "metavariable-pattern",
    "metavariable-comparison",
    "metavariable-analysis",
    "focus-metavariable",
];

/// Accepted values for the `mode` key.
const KNOWN_MODES: &[&str] = &["search", "taint", "join", "extract", "step"];

/// Return `true` if `id` is a valid rule identifier.
///
/// A valid identifier is non-empty and contains only ASCII alphanumeric
/// characters, dots (`.`), underscores (`_`), or hyphens (`-`). This is
/// equivalent to matching `^[a-zA-Z0-9._-]+$` without requiring the `regex`
/// crate. Path separators such as `/` are rejected.
///
/// # Arguments
///
/// * `id` - The candidate rule identifier.
///
/// # Returns
///
/// `true` when the identifier is valid.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::parse::is_valid_rule_id;
///
/// assert!(is_valid_rule_id("my-rule.v2_alpha"));
/// assert!(!is_valid_rule_id("invalid rule"));
/// assert!(!is_valid_rule_id("a/b"));
/// assert!(!is_valid_rule_id(""));
/// ```
pub fn is_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

/// Count the positive constructs (`pattern`, `pattern-inside`,
/// `pattern-regex`, `pattern-either`) present on a term.
fn positive_count(term: &PatternTerm) -> usize {
    [
        term.pattern.is_some(),
        term.pattern_inside.is_some(),
        term.pattern_regex.is_some(),
        term.pattern_either.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count()
}

/// Return the name of the first construct on `term` that is only legal as a
/// direct term of a `patterns:` list, if any.
fn patterns_only_construct(term: &PatternTerm) -> Option<&'static str> {
    if term.pattern_not.is_some() {
        Some("pattern-not")
    } else if term.pattern_not_inside.is_some() {
        Some("pattern-not-inside")
    } else if term.pattern_inside.is_some() {
        Some("pattern-inside")
    } else if term.metavariable_regex.is_some() {
        Some("metavariable-regex")
    } else if term.metavariable_pattern.is_some() {
        Some("metavariable-pattern")
    } else if term.metavariable_comparison.is_some() {
        Some("metavariable-comparison")
    } else if term.metavariable_analysis.is_some() {
        Some("metavariable-analysis")
    } else if term.focus_metavariable.is_some() {
        Some("focus-metavariable")
    } else {
        None
    }
}

/// Reject a term that carries more than one positive construct.
fn check_single_positive(rule_id: &str, term: &PatternTerm) -> Result<(), RuleParseError> {
    let n = positive_count(term);
    if n > 1 {
        return Err(RuleParseError::Invariant {
            rule_id: rule_id.to_string(),
            reason: format!(
                "a pattern term must have exactly one positive construct (pattern, \
                 pattern-inside, pattern-regex, or pattern-either); found {n}"
            ),
        });
    }
    Ok(())
}

/// Compile a single `PatternTerm` that is an item of a `pattern-either` list.
///
/// Only positive constructs are legal here: `pattern`, `pattern-regex`, or a
/// nested `pattern-either`. Negations, `pattern-inside`, metavariable
/// conditions, and focus directives belong in `patterns:` and are rejected.
///
/// # Arguments
///
/// * `rule_id` - The enclosing rule identifier, used in error messages.
/// * `term` - The pattern term to compile.
///
/// # Returns
///
/// `Ok(Formula)` when the term contains exactly one recognised positive
/// construct.
///
/// # Errors
///
/// Returns `RuleParseError::MisplacedConstruct` when the term carries a
/// `patterns:`-only construct, and `RuleParseError::Invariant` when it has no
/// positive construct or more than one.
fn compile_term(rule_id: &str, term: &PatternTerm) -> Result<Formula, RuleParseError> {
    if let Some(construct) = patterns_only_construct(term) {
        return Err(RuleParseError::MisplacedConstruct {
            construct: construct.to_string(),
            rule_id: rule_id.to_string(),
            context: "as an item of pattern-either".to_string(),
        });
    }
    check_single_positive(rule_id, term)?;
    if let Some(s) = &term.pattern {
        return Ok(Formula::Leaf(Leaf::Pattern(s.clone())));
    }
    if let Some(s) = &term.pattern_regex {
        return Ok(Formula::Leaf(Leaf::Regex(s.clone())));
    }
    if let Some(inner_terms) = &term.pattern_either {
        return compile_either(rule_id, inner_terms);
    }
    Err(RuleParseError::Invariant {
        rule_id: rule_id.to_string(),
        reason: "pattern-either item has no positive construct (pattern, pattern-regex, \
             or pattern-either)"
            .to_string(),
    })
}

/// Compile the items of a `pattern-either` list into a `Formula::Or`.
///
/// # Errors
///
/// Returns `RuleParseError::Invariant` when the list is empty, and propagates
/// any error from [`compile_term`].
fn compile_either(rule_id: &str, items: &[PatternTerm]) -> Result<Formula, RuleParseError> {
    if items.is_empty() {
        return Err(RuleParseError::Invariant {
            rule_id: rule_id.to_string(),
            reason: "pattern-either list must not be empty".to_string(),
        });
    }
    let branches = items
        .iter()
        .map(|t| compile_term(rule_id, t))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Formula::Or(branches))
}

/// Compile a `patterns` list into a `Formula::And`.
///
/// Distributes each `PatternTerm` into the appropriate bucket. A single term
/// may contribute to multiple buckets simultaneously (for example, a term can
/// have a positive `pattern` field and a `metavariable-regex` condition), but
/// it may carry at most one positive construct:
///
/// - **conjuncts**: terms with `pattern`, `pattern-inside`, `pattern-regex`,
///   or `pattern-either`
/// - **negations**: terms with `pattern-not` or `pattern-not-inside`
/// - **conditions**: terms with `metavariable-regex`, `metavariable-pattern`,
///   or `metavariable-comparison`
/// - **focus**: metavariable identifiers from `focus-metavariable`
///
/// # Arguments
///
/// * `rule_id` - The enclosing rule identifier, used in error messages.
/// * `terms` - The slice of pattern terms from the `patterns` list.
///
/// # Returns
///
/// `Ok(Formula::And { .. })` when the list is valid.
///
/// # Errors
///
/// Returns `RuleParseError::Invariant` when the list is empty, contains no
/// positive term, or a term has more than one positive construct. Propagates
/// errors from nested `pattern-either` items.
fn compile_patterns(rule_id: &str, terms: &[PatternTerm]) -> Result<Formula, RuleParseError> {
    if terms.is_empty() {
        return Err(RuleParseError::Invariant {
            rule_id: rule_id.to_string(),
            reason: "patterns list must not be empty".to_string(),
        });
    }

    let mut conjuncts: Vec<Formula> = Vec::new();
    let mut negations: Vec<Formula> = Vec::new();
    let mut conditions: Vec<Condition> = Vec::new();
    let mut focus: Vec<String> = Vec::new();

    for term in terms {
        // At most one positive construct per term; extras are an error, not
        // silently dropped.
        check_single_positive(rule_id, term)?;

        if let Some(s) = &term.pattern {
            conjuncts.push(Formula::Leaf(Leaf::Pattern(s.clone())));
        } else if let Some(s) = &term.pattern_inside {
            conjuncts.push(Formula::Inside(Box::new(Formula::Leaf(Leaf::Pattern(
                s.clone(),
            )))));
        } else if let Some(s) = &term.pattern_regex {
            conjuncts.push(Formula::Leaf(Leaf::Regex(s.clone())));
        } else if let Some(inner_terms) = &term.pattern_either {
            conjuncts.push(compile_either(rule_id, inner_terms)?);
        }

        // Negations (do not conflict with positive constructs above)
        if let Some(s) = &term.pattern_not {
            negations.push(Formula::Leaf(Leaf::Pattern(s.clone())));
        }
        if let Some(s) = &term.pattern_not_inside {
            negations.push(Formula::Inside(Box::new(Formula::Leaf(Leaf::Pattern(
                s.clone(),
            )))));
        }

        // Metavariable conditions (may coexist with a positive construct)
        if let Some(c) = &term.metavariable_regex {
            conditions.push(Condition::MetavarRegex {
                metavar: c.metavariable.clone(),
                regex: c.regex.clone(),
                not: c.not,
            });
        }
        if let Some(c) = &term.metavariable_pattern {
            // Prefer the pattern field; fall back to pattern_regex; default to empty.
            let pattern = c
                .pattern
                .clone()
                .or_else(|| c.pattern_regex.clone())
                .unwrap_or_default();
            conditions.push(Condition::MetavarPattern {
                metavar: c.metavariable.clone(),
                pattern,
                language: c.language.clone(),
            });
        }
        if let Some(c) = &term.metavariable_comparison {
            conditions.push(Condition::MetavarComparison {
                metavar: c.metavariable.clone(),
                comparison: c.comparison.clone(),
                strip: c.strip.unwrap_or(false),
                base: c.base,
            });
        }

        // Focus metavariable identifiers
        if let Some(f) = &term.focus_metavariable {
            focus.extend(f.as_slice().iter().cloned());
        }
    }

    if conjuncts.is_empty() {
        return Err(RuleParseError::Invariant {
            rule_id: rule_id.to_string(),
            reason: "patterns must contain at least one positive term (pattern, pattern-inside, \
                 pattern-regex, or pattern-either)"
                .to_string(),
        });
    }

    Ok(Formula::And {
        conjuncts,
        negations,
        conditions,
        focus,
    })
}

/// Compile the single formula root of `schema` into a [`Formula`].
///
/// Returns `Ok(None)` when no formula root is present. The caller is
/// responsible for ensuring at most one root is set.
fn compile_formula(schema: &RuleSchema) -> Result<Option<Formula>, RuleParseError> {
    if let Some(s) = &schema.pattern {
        Ok(Some(Formula::Leaf(Leaf::Pattern(s.clone()))))
    } else if let Some(s) = &schema.pattern_regex {
        Ok(Some(Formula::Leaf(Leaf::Regex(s.clone()))))
    } else if let Some(terms) = &schema.patterns {
        compile_patterns(&schema.id, terms).map(Some)
    } else if let Some(terms) = &schema.pattern_either {
        compile_either(&schema.id, terms).map(Some)
    } else {
        Ok(None)
    }
}

/// Compile a parsed `RuleSchema` into a `CompileOutcome`.
///
/// Structural validation runs first: a bad id, a misplaced construct, an
/// ambiguous formula root, or a malformed pattern tree is an `Err` even when
/// the rule would also be gated. Rules that are structurally valid are then
/// passed through the compatibility gate; if the rule is unsupported this
/// returns `Ok(CompileOutcome::Skipped)`. A rule that passes the gate and has
/// no formula root is a schema error. Otherwise returns
/// `Ok(CompileOutcome::Compiled(RuleIr))`.
///
/// Invariants enforced (in order):
/// 1. Rule id matches `^[a-zA-Z0-9._-]+$`
/// 2. No `patterns:`-only construct (`pattern-not*`, `pattern-inside`,
///    `metavariable-*`, `focus-metavariable`) at the rule root
/// 3. `mode`, if present, is a known value
/// 4. At most one formula root is present
/// 5. The formula tree is valid: one positive construct per term, no
///    `patterns:`-only constructs inside `pattern-either`, `patterns` has a
///    positive term
/// 6. Compatibility gate passes (otherwise `Skipped`)
/// 7. Exactly one formula root is present
///
/// # Arguments
///
/// * `schema` - The parsed rule schema to compile.
///
/// # Returns
///
/// `Ok(CompileOutcome)` on success. The outcome may be either `Compiled` or
/// `Skipped` depending on the compatibility gate result.
///
/// # Errors
///
/// Returns `RuleParseError` when the rule has a structural or schema violation.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::ir::CompileOutcome;
/// use xzardgz::scanner::sast::rule::parse::compile_rule;
/// use xzardgz::scanner::sast::rule::schema::RuleFile;
///
/// let yaml = r#"
/// rules:
///   - id: my-rule
///     message: m
///     languages: [rust]
///     severity: WARNING
///     pattern: "foo($X)"
/// "#;
/// let file: RuleFile = serde_yaml::from_str(yaml).unwrap();
/// let outcome = compile_rule(&file.rules[0]).unwrap();
/// assert!(matches!(outcome, CompileOutcome::Compiled(_)));
/// ```
pub fn compile_rule(schema: &RuleSchema) -> Result<CompileOutcome, RuleParseError> {
    // Step 1: validate rule id (an error even for rules that would be gated)
    if !is_valid_rule_id(&schema.id) {
        return Err(RuleParseError::InvalidId {
            id: schema.id.clone(),
            reason: "rule id must match ^[a-zA-Z0-9._-]+$ (ASCII alphanumeric characters, \
                     dots, underscores, or hyphens only)"
                .to_string(),
        });
    }

    // Step 2: patterns-only constructs must not appear at the rule root
    for key in ROOT_ILLEGAL_KEYS {
        if schema.extra.contains_key(*key) {
            return Err(RuleParseError::MisplacedConstruct {
                construct: (*key).to_string(),
                rule_id: schema.id.clone(),
                context: "at the rule root (only legal inside patterns:)".to_string(),
            });
        }
    }

    // Step 3: mode must be a known value
    if let Some(mode) = &schema.mode
        && !KNOWN_MODES.contains(&mode.trim().to_ascii_lowercase().as_str())
    {
        return Err(RuleParseError::InvalidValue {
            message: format!(
                "rule '{}': unknown mode '{mode}' (expected one of search, taint, join, \
                 extract, step)",
                schema.id
            ),
        });
    }

    // Step 4: at most one formula root
    let root_count = [
        schema.pattern.is_some(),
        schema.patterns.is_some(),
        schema.pattern_either.is_some(),
        schema.pattern_regex.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count();

    if root_count > 1 {
        return Err(RuleParseError::Schema {
            rule_id: schema.id.clone(),
            reason: format!(
                "exactly one formula root required (pattern, patterns, pattern-either, \
                 or pattern-regex); found {root_count}"
            ),
        });
    }

    // Step 5: validate and compile the formula tree (before the gate so that
    // structural errors are never masked by a skip)
    let formula = compile_formula(schema)?;

    // Step 6: compatibility gate
    let skip_reasons = compat::check_compat(schema);
    if !skip_reasons.is_empty() {
        return Ok(CompileOutcome::Skipped {
            rule_id: schema.id.clone(),
            reasons: skip_reasons,
        });
    }

    // Step 7: a supported rule must have a formula root
    let Some(formula) = formula else {
        return Err(RuleParseError::Schema {
            rule_id: schema.id.clone(),
            reason: "exactly one formula root required (pattern, patterns, pattern-either, \
                     or pattern-regex); found 0"
                .to_string(),
        });
    };

    // Step 8: assemble and return the IR node
    Ok(CompileOutcome::Compiled(RuleIr {
        id: schema.id.clone(),
        message: schema.message.clone(),
        languages: schema.languages.clone(),
        severity: schema.severity.clone(),
        metadata: schema.metadata.clone(),
        formula,
        fix: schema.fix.clone(),
    }))
}

/// Compile all rules from a `RuleFile`.
///
/// Each rule is compiled independently. A parse error from one rule does not
/// prevent other rules from being compiled.
///
/// # Arguments
///
/// * `file` - The parsed rule file containing one or more rule schemas.
///
/// # Returns
///
/// A `Vec` with one entry per rule. Each entry is `Ok(CompileOutcome)` on
/// success or `Err(RuleParseError)` when a structural invariant is violated.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::parse::compile_rule_file;
/// use xzardgz::scanner::sast::rule::schema::RuleFile;
///
/// let yaml = r#"
/// rules:
///   - id: good
///     message: m
///     languages: [rust]
///     severity: INFO
///     pattern: "foo()"
///   - id: "bad id"
///     message: m
///     languages: [rust]
///     severity: INFO
///     pattern: "foo()"
/// "#;
/// let file: RuleFile = serde_yaml::from_str(yaml).unwrap();
/// let outcomes = compile_rule_file(&file);
/// assert!(outcomes[0].is_ok());
/// assert!(outcomes[1].is_err());
/// ```
pub fn compile_rule_file(file: &RuleFile) -> Vec<Result<CompileOutcome, RuleParseError>> {
    file.rules.iter().map(compile_rule).collect()
}

/// Parse a YAML string as a semgrep rule file and compile all rules.
///
/// Combines YAML parsing with rule compilation in a single step. A failure to
/// parse the YAML returns `Err`; individual rule compile failures appear as
/// `Err` entries inside the returned `Vec`.
///
/// # Arguments
///
/// * `yaml` - A YAML string conforming to the semgrep rule file format.
///
/// # Returns
///
/// `Ok(Vec<Result<CompileOutcome, RuleParseError>>)` when the YAML is
/// structurally valid. Each inner `Result` corresponds to one rule.
///
/// # Errors
///
/// Returns `RuleParseError::Yaml` when the YAML is malformed or cannot be
/// deserialized into a `RuleFile`.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::parse::parse_and_compile;
///
/// let yaml = r#"
/// rules:
///   - id: my-rule
///     message: m
///     languages: [rust]
///     severity: INFO
///     pattern: "foo()"
/// "#;
/// let results = parse_and_compile(yaml).unwrap();
/// assert_eq!(results.len(), 1);
/// assert!(results[0].is_ok());
/// ```
pub fn parse_and_compile(
    yaml: &str,
) -> Result<Vec<Result<CompileOutcome, RuleParseError>>, RuleParseError> {
    let file: RuleFile =
        serde_yaml::from_str(yaml).map_err(|e| RuleParseError::Yaml(e.to_string()))?;
    Ok(compile_rule_file(&file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::sast::error::{RuleParseError, SkipReason};
    use crate::scanner::sast::rule::ir::{CompileOutcome, Formula, Leaf};
    use crate::scanner::sast::rule::metadata::{Severity, StringOrVec};
    use crate::scanner::sast::rule::schema::{MetavarRegexCondition, PatternTerm, RuleSchema};

    /// Build a base `RuleSchema` with no formula root set.
    ///
    /// Individual tests add exactly the formula fields they need.
    fn make_rule_schema(id: &str, languages: Vec<&str>) -> RuleSchema {
        RuleSchema {
            id: id.to_string(),
            message: "test message".to_string(),
            languages: languages.into_iter().map(|s| s.to_string()).collect(),
            severity: Severity::Warning,
            metadata: None,
            pattern: None,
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

    /// Build a `PatternTerm` with all fields set to `None`.
    fn empty_term() -> PatternTerm {
        PatternTerm {
            pattern: None,
            pattern_inside: None,
            pattern_either: None,
            pattern_regex: None,
            pattern_not: None,
            pattern_not_inside: None,
            metavariable_regex: None,
            metavariable_pattern: None,
            metavariable_comparison: None,
            metavariable_analysis: None,
            focus_metavariable: None,
            pattern_propagators: None,
        }
    }

    #[test]
    fn test_compile_rule_simple_pattern() {
        let schema = RuleSchema {
            pattern: Some("fn $F() {}".to_string()),
            ..make_rule_schema("test-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must succeed");
        match result {
            CompileOutcome::Compiled(ir) => {
                assert_eq!(ir.id, "test-rule");
                assert!(
                    matches!(ir.formula, Formula::Leaf(Leaf::Pattern(_))),
                    "expected Leaf::Pattern formula"
                );
            }
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_compile_rule_pattern_regex() {
        let schema = RuleSchema {
            pattern_regex: Some(".*secret.*".to_string()),
            ..make_rule_schema("regex-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must succeed");
        match result {
            CompileOutcome::Compiled(ir) => {
                assert!(
                    matches!(ir.formula, Formula::Leaf(Leaf::Regex(_))),
                    "expected Leaf::Regex formula"
                );
            }
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_compile_rule_patterns_with_pattern_not() {
        let positive = PatternTerm {
            pattern: Some("fn $F() {}".to_string()),
            ..empty_term()
        };
        let negative = PatternTerm {
            pattern_not: Some("fn test_$F() {}".to_string()),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![positive, negative]),
            ..make_rule_schema("patterns-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must succeed");
        match result {
            CompileOutcome::Compiled(ir) => match ir.formula {
                Formula::And {
                    conjuncts,
                    negations,
                    conditions,
                    focus,
                } => {
                    assert_eq!(conjuncts.len(), 1, "one positive conjunct expected");
                    assert_eq!(negations.len(), 1, "one negation expected");
                    assert!(conditions.is_empty(), "no conditions expected");
                    assert!(focus.is_empty(), "no focus expected");
                }
                other => panic!("expected Formula::And, got {other:?}"),
            },
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_compile_rule_pattern_either() {
        let branch_a = PatternTerm {
            pattern: Some("$X.unwrap()".to_string()),
            ..empty_term()
        };
        let branch_b = PatternTerm {
            pattern: Some("$X.expect($MSG)".to_string()),
            ..empty_term()
        };
        let schema = RuleSchema {
            pattern_either: Some(vec![branch_a, branch_b]),
            ..make_rule_schema("either-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must succeed");
        match result {
            CompileOutcome::Compiled(ir) => {
                assert!(
                    matches!(ir.formula, Formula::Or(_)),
                    "expected Formula::Or for pattern-either"
                );
                if let Formula::Or(branches) = ir.formula {
                    assert_eq!(branches.len(), 2);
                }
            }
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_compile_rule_no_formula_root_returns_error() {
        // make_rule_schema leaves all formula fields as None
        let schema = make_rule_schema("no-root-rule", vec!["rust"]);
        let result = compile_rule(&schema);
        assert!(
            matches!(result, Err(RuleParseError::Schema { .. })),
            "expected Schema error when no formula root is present"
        );
    }

    #[test]
    fn test_compile_rule_multiple_formula_roots_returns_error() {
        let schema = RuleSchema {
            pattern: Some("$X".to_string()),
            pattern_regex: Some(".*".to_string()),
            ..make_rule_schema("multi-root-rule", vec!["rust"])
        };
        let result = compile_rule(&schema);
        assert!(
            matches!(result, Err(RuleParseError::Schema { .. })),
            "expected Schema error when multiple formula roots are present"
        );
    }

    #[test]
    fn test_compile_rule_invalid_id_returns_error() {
        let schema = RuleSchema {
            pattern: Some("$X".to_string()),
            ..make_rule_schema("invalid rule id", vec!["rust"])
        };
        let result = compile_rule(&schema);
        assert!(
            matches!(result, Err(RuleParseError::InvalidId { .. })),
            "expected InvalidId error for id containing spaces"
        );
    }

    #[test]
    fn test_compile_rule_empty_id_returns_error() {
        let schema = RuleSchema {
            pattern: Some("$X".to_string()),
            ..make_rule_schema("", vec!["rust"])
        };
        let result = compile_rule(&schema);
        assert!(
            matches!(result, Err(RuleParseError::InvalidId { .. })),
            "expected InvalidId error for empty id"
        );
    }

    #[test]
    fn test_compile_rule_taint_mode_skipped() {
        let schema = RuleSchema {
            mode: Some("taint".to_string()),
            pattern: Some("$X".to_string()),
            ..make_rule_schema("taint-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must return Ok for skipped rules");
        assert!(
            matches!(result, CompileOutcome::Skipped { .. }),
            "taint mode must produce a Skipped outcome"
        );
        if let CompileOutcome::Skipped { reasons, .. } = result {
            assert!(
                reasons.iter().any(|r| matches!(r, SkipReason::TaintMode)),
                "TaintMode must appear in skip reasons"
            );
        }
    }

    #[test]
    fn test_compile_rule_empty_patterns_list_returns_error() {
        let schema = RuleSchema {
            patterns: Some(vec![]),
            ..make_rule_schema("empty-patterns-rule", vec!["rust"])
        };
        let result = compile_rule(&schema);
        assert!(
            matches!(result, Err(RuleParseError::Invariant { .. })),
            "expected Invariant error for empty patterns list"
        );
    }

    #[test]
    fn test_compile_rule_patterns_no_positive_term_returns_error() {
        // A patterns list containing only a pattern-not and no positive term
        let negative_only = PatternTerm {
            pattern_not: Some("fn test_$F() {}".to_string()),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![negative_only]),
            ..make_rule_schema("no-positive-rule", vec!["rust"])
        };
        let result = compile_rule(&schema);
        assert!(
            matches!(result, Err(RuleParseError::Invariant { .. })),
            "expected Invariant error when patterns contains no positive term"
        );
    }

    #[test]
    fn test_compile_rule_focus_metavariable_collected() {
        let term = PatternTerm {
            pattern: Some("$X + $Y".to_string()),
            focus_metavariable: Some(StringOrVec(vec!["$X".to_string()])),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![term]),
            ..make_rule_schema("focus-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must succeed");
        match result {
            CompileOutcome::Compiled(ir) => match ir.formula {
                Formula::And { focus, .. } => {
                    assert_eq!(
                        focus,
                        vec!["$X".to_string()],
                        "focus metavar must be collected"
                    );
                }
                other => panic!("expected Formula::And, got {other:?}"),
            },
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_compile_rule_conditions_collected() {
        let term = PatternTerm {
            pattern: Some("$X".to_string()),
            metavariable_regex: Some(MetavarRegexCondition {
                metavariable: "$X".to_string(),
                regex: ".*secret.*".to_string(),
                not: false,
            }),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![term]),
            ..make_rule_schema("condition-rule", vec!["rust"])
        };
        let result = compile_rule(&schema).expect("compile_rule must succeed");
        match result {
            CompileOutcome::Compiled(ir) => match ir.formula {
                Formula::And {
                    conjuncts,
                    conditions,
                    ..
                } => {
                    assert_eq!(conjuncts.len(), 1, "one positive conjunct expected");
                    assert_eq!(conditions.len(), 1, "one metavar-regex condition expected");
                }
                other => panic!("expected Formula::And, got {other:?}"),
            },
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_parse_and_compile_valid_yaml() {
        let yaml = r#"
rules:
  - id: test-rule
    message: "test message"
    languages:
      - rust
    severity: WARNING
    pattern: "$X"
"#;
        let result = parse_and_compile(yaml).expect("valid YAML must parse successfully");
        assert_eq!(result.len(), 1, "one rule expected");
        assert!(
            result[0].is_ok(),
            "the single rule must compile without error"
        );
        match result[0].as_ref().unwrap() {
            CompileOutcome::Compiled(ir) => {
                assert_eq!(ir.id, "test-rule");
            }
            CompileOutcome::Skipped { .. } => panic!("expected Compiled, got Skipped"),
        }
    }

    #[test]
    fn test_parse_and_compile_invalid_yaml() {
        let yaml = ": {{this is not valid yaml";
        let result = parse_and_compile(yaml);
        assert!(
            matches!(result, Err(RuleParseError::Yaml(_))),
            "malformed YAML must return RuleParseError::Yaml"
        );
    }

    // ------------------------------------------------------------------
    // Helpers for invariant tests
    // ------------------------------------------------------------------

    /// Compile a single rule given the YAML lines that follow the common header.
    fn compile_body(body: &str) -> Result<CompileOutcome, RuleParseError> {
        let yaml = format!(
            "rules:\n  - id: inv-rule\n    message: m\n    languages: [rust]\n    severity: INFO\n{body}"
        );
        let file: RuleFile = serde_yaml::from_str(&yaml).expect("test YAML must be valid");
        compile_rule(&file.rules[0])
    }

    fn is_compiled(r: &Result<CompileOutcome, RuleParseError>) -> bool {
        matches!(r, Ok(CompileOutcome::Compiled(_)))
    }

    fn is_misplaced(r: &Result<CompileOutcome, RuleParseError>, name: &str) -> bool {
        matches!(r, Err(RuleParseError::MisplacedConstruct { construct, .. }) if construct == name)
    }

    // ------------------------------------------------------------------
    // Invariant: rule id regex
    // ------------------------------------------------------------------

    #[test]
    fn test_is_valid_rule_id_accepts_documented_charset() {
        assert!(is_valid_rule_id("rust.lang.security-md5_usage.v2"));
        assert!(is_valid_rule_id("A-z_0.9"));
    }

    #[test]
    fn test_is_valid_rule_id_rejects_slash_space_and_empty() {
        assert!(!is_valid_rule_id("a/b"));
        assert!(!is_valid_rule_id("a b"));
        assert!(!is_valid_rule_id(""));
        assert!(!is_valid_rule_id("a$b"));
    }

    #[test]
    fn test_compile_rule_slash_in_id_returns_invalid_id() {
        let schema = RuleSchema {
            pattern: Some("$X".to_string()),
            ..make_rule_schema("ns/rule", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Err(RuleParseError::InvalidId { .. })
        ));
    }

    #[test]
    fn test_compile_rule_invalid_id_is_error_even_for_gated_rule() {
        let schema = RuleSchema {
            mode: Some("taint".to_string()),
            pattern: Some("$X".to_string()),
            ..make_rule_schema("bad id", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Err(RuleParseError::InvalidId { .. })
        ));
    }

    #[test]
    fn test_compile_rule_valid_dotted_id_compiles() {
        let schema = RuleSchema {
            pattern: Some("$X".to_string()),
            ..make_rule_schema("rust.lang.my-rule_1", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Ok(CompileOutcome::Compiled(_))
        ));
    }

    // ------------------------------------------------------------------
    // Invariant: patterns-only constructs not at the rule root
    // ------------------------------------------------------------------

    #[test]
    fn test_compile_rule_root_pattern_not_returns_misplaced_construct() {
        let r = compile_body("    pattern: foo()\n    pattern-not: bar()\n");
        assert!(is_misplaced(&r, "pattern-not"));
    }

    #[test]
    fn test_compile_rule_root_pattern_inside_returns_misplaced_construct() {
        let r = compile_body("    pattern: foo()\n    pattern-inside: fn $F() {}\n");
        assert!(is_misplaced(&r, "pattern-inside"));
    }

    #[test]
    fn test_compile_rule_root_pattern_not_inside_returns_misplaced_construct() {
        let r = compile_body("    pattern: foo()\n    pattern-not-inside: fn $F() {}\n");
        assert!(is_misplaced(&r, "pattern-not-inside"));
    }

    #[test]
    fn test_compile_rule_root_metavariable_regex_returns_misplaced_construct() {
        let r = compile_body(
            "    pattern: foo($X)\n    metavariable-regex:\n      metavariable: $X\n      regex: a\n",
        );
        assert!(is_misplaced(&r, "metavariable-regex"));
    }

    #[test]
    fn test_compile_rule_root_focus_metavariable_returns_misplaced_construct() {
        let r = compile_body("    pattern: foo($X)\n    focus-metavariable: $X\n");
        assert!(is_misplaced(&r, "focus-metavariable"));
    }

    #[test]
    fn test_compile_rule_same_constructs_inside_patterns_are_valid() {
        let r = compile_body(
            "    patterns:\n      - pattern: foo($X)\n      - pattern-not: foo(0)\n      - pattern-not-inside: fn t() {}\n      - metavariable-regex:\n          metavariable: $X\n          regex: a\n      - focus-metavariable: $X\n",
        );
        assert!(is_compiled(&r), "got {r:?}");
    }

    #[test]
    fn test_compile_rule_misplaced_root_construct_is_error_even_for_gated_rule() {
        let r = compile_body("    mode: taint\n    pattern: foo()\n    pattern-not: bar()\n");
        assert!(is_misplaced(&r, "pattern-not"));
    }

    // ------------------------------------------------------------------
    // Invariant: patterns-only constructs not inside pattern-either
    // ------------------------------------------------------------------

    #[test]
    fn test_compile_rule_pattern_either_item_with_pattern_not_returns_misplaced() {
        let r =
            compile_body("    pattern-either:\n      - pattern: a()\n      - pattern-not: b()\n");
        assert!(is_misplaced(&r, "pattern-not"));
    }

    #[test]
    fn test_compile_rule_pattern_either_item_with_pattern_inside_returns_misplaced() {
        let r = compile_body(
            "    pattern-either:\n      - pattern: a()\n      - pattern-inside: fn $F() {}\n",
        );
        assert!(is_misplaced(&r, "pattern-inside"));
    }

    #[test]
    fn test_compile_rule_pattern_either_item_with_metavariable_condition_returns_misplaced() {
        let r = compile_body(
            "    pattern-either:\n      - pattern: a($X)\n        metavariable-regex:\n          metavariable: $X\n          regex: a\n",
        );
        assert!(is_misplaced(&r, "metavariable-regex"));
    }

    #[test]
    fn test_compile_rule_pattern_either_item_with_focus_returns_misplaced() {
        let r = compile_body(
            "    pattern-either:\n      - pattern: a($X)\n        focus-metavariable: $X\n",
        );
        assert!(is_misplaced(&r, "focus-metavariable"));
    }

    #[test]
    fn test_compile_rule_nested_pattern_either_in_patterns_rejects_misplaced_items() {
        let r = compile_body(
            "    patterns:\n      - pattern: a()\n      - pattern-either:\n          - pattern: b()\n          - pattern-not: c()\n",
        );
        assert!(is_misplaced(&r, "pattern-not"));
    }

    #[test]
    fn test_compile_rule_valid_pattern_either_compiles_to_or() {
        let r = compile_body(
            "    pattern-either:\n      - pattern: a()\n      - pattern-regex: 'b\\(\\)'\n      - pattern-either:\n          - pattern: c()\n",
        );
        match r {
            Ok(CompileOutcome::Compiled(ir)) => assert!(matches!(ir.formula, Formula::Or(_))),
            other => panic!("expected Compiled, got {other:?}"),
        }
    }

    #[test]
    fn test_compile_rule_empty_pattern_either_returns_invariant() {
        let r = compile_body("    pattern-either: []\n");
        assert!(matches!(r, Err(RuleParseError::Invariant { .. })));
    }

    // ------------------------------------------------------------------
    // Invariant: one positive construct per term
    // ------------------------------------------------------------------

    #[test]
    fn test_compile_rule_patterns_term_with_pattern_and_regex_returns_invariant() {
        let term = PatternTerm {
            pattern: Some("foo()".to_string()),
            pattern_regex: Some("foo".to_string()),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![term]),
            ..make_rule_schema("two-positive", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Err(RuleParseError::Invariant { .. })
        ));
    }

    #[test]
    fn test_compile_rule_patterns_term_with_pattern_and_pattern_inside_returns_invariant() {
        let term = PatternTerm {
            pattern: Some("foo()".to_string()),
            pattern_inside: Some("fn $F() {}".to_string()),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![term]),
            ..make_rule_schema("two-positive-inside", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Err(RuleParseError::Invariant { .. })
        ));
    }

    #[test]
    fn test_compile_rule_patterns_term_with_single_positive_and_condition_is_valid() {
        let term = PatternTerm {
            pattern: Some("foo($X)".to_string()),
            metavariable_regex: Some(MetavarRegexCondition {
                metavariable: "$X".to_string(),
                regex: "a".to_string(),
                not: false,
            }),
            ..empty_term()
        };
        let schema = RuleSchema {
            patterns: Some(vec![term]),
            ..make_rule_schema("one-positive", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Ok(CompileOutcome::Compiled(_))
        ));
    }

    #[test]
    fn test_compile_rule_pattern_either_item_with_two_positives_returns_invariant() {
        let item = PatternTerm {
            pattern: Some("a()".to_string()),
            pattern_regex: Some("a".to_string()),
            ..empty_term()
        };
        let schema = RuleSchema {
            pattern_either: Some(vec![item]),
            ..make_rule_schema("either-two-positive", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Err(RuleParseError::Invariant { .. })
        ));
    }

    // ------------------------------------------------------------------
    // Invariant: gate ordering and mode
    // ------------------------------------------------------------------

    #[test]
    fn test_compile_rule_taint_without_formula_root_is_skipped_not_error() {
        let schema = RuleSchema {
            mode: Some("taint".to_string()),
            ..make_rule_schema("taint-no-root", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Ok(CompileOutcome::Skipped { .. })
        ));
    }

    #[test]
    fn test_compile_rule_join_mode_skipped_with_join_reason() {
        let schema = RuleSchema {
            mode: Some("join".to_string()),
            pattern: Some("$X".to_string()),
            ..make_rule_schema("join-rule", vec!["rust"])
        };
        match compile_rule(&schema) {
            Ok(CompileOutcome::Skipped { reasons, .. }) => {
                assert_eq!(reasons, vec![SkipReason::JoinMode])
            }
            other => panic!("expected Skipped, got {other:?}"),
        }
    }

    #[test]
    fn test_compile_rule_unknown_mode_returns_invalid_value() {
        let schema = RuleSchema {
            mode: Some("frobnicate".to_string()),
            pattern: Some("$X".to_string()),
            ..make_rule_schema("odd-mode", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Err(RuleParseError::InvalidValue { .. })
        ));
    }

    #[test]
    fn test_compile_rule_search_mode_compiles() {
        let schema = RuleSchema {
            mode: Some("search".to_string()),
            pattern: Some("$X".to_string()),
            ..make_rule_schema("search-mode", vec!["rust"])
        };
        assert!(matches!(
            compile_rule(&schema),
            Ok(CompileOutcome::Compiled(_))
        ));
    }
}
