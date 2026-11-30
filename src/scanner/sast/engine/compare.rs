//! Closed-grammar comparison expression evaluator for `metavariable-comparison` conditions.
//!
//! This module implements a strict subset of Python-like boolean/comparison
//! expressions used by Semgrep's `metavariable-comparison` condition key.
//! Only the constructs listed in the supported grammar below are accepted; all
//! others produce [`CompareError::UnsupportedConstruct`] at tokenisation or
//! parse time.  The parent rule is skipped rather than silently accepting
//! unsafe expressions or panicking.
//!
//! # Supported Grammar
//!
//! ```text
//! expr     := or_expr EOF
//! or_expr  := and_expr ('or' and_expr)*
//! and_expr := not_expr ('and' not_expr)*
//! not_expr := 'not' not_expr | cmp_expr
//! cmp_expr := value (cmp_op value)?
//! cmp_op   := '<' | '<=' | '>' | '>=' | '==' | '!='
//! value    := METAVAR | NUMBER
//! METAVAR  := '$' [A-Z_][A-Z0-9_]*
//! NUMBER   := decimal integer or float literal
//! ```
//!
//! The keywords `and`, `or`, and `not` are lowercase only.  Metavariable
//! names must start with an uppercase letter or underscore and contain only
//! uppercase letters, digits, and underscores after the `$` sigil.
//!
//! # Unsupported Constructs
//!
//! The following produce [`CompareError::UnsupportedConstruct`] and cause the
//! parent rule to be skipped rather than aborting the scan:
//!
//! - Arithmetic operators (`+`, `-`, `*`, `/`)
//! - Grouping (`(`, `)`, `[`, `]`, `{`, `}`)
//! - String literals (any quote character)
//! - Function calls and arbitrary identifiers
//! - Any character not present in the grammar above
//!
//! Division is deliberately outside the grammar. An expression such as
//! `$X / 0 == 0` is rejected at tokenisation time with
//! [`CompareError::UnsupportedConstruct`], so division by zero can never be
//! evaluated (there is no arithmetic of any kind, hence no arithmetic panic or
//! `inf`/`NaN` production). This is covered by the
//! `test_eval_comparison_division_by_zero_returns_unsupported_construct` test.
//!
//! # Resource Limits
//!
//! The evaluator must never be usable as a general-purpose eval or a denial of
//! service vector, because both the expression and the options come from rule
//! YAML. The following bounds are enforced and violations produce
//! [`CompareError::UnsupportedConstruct`] (the rule is skipped, nothing panics):
//!
//! - Expressions longer than [`MAX_EXPR_CHARS`] (4096) characters are rejected
//!   before tokenisation.
//! - A run of more than [`MAX_NOT_DEPTH`] (64) chained `not` keywords is
//!   rejected. The `not` chain is parsed iteratively, so it cannot overflow the
//!   stack regardless of the limit.
//! - Numeric literals that overflow `f64` (non-finite) are rejected.
//! - A `base` outside `2..=36` is rejected by [`validate_options`] and by
//!   [`eval_comparison`] (it would otherwise panic inside
//!   `i64::from_str_radix`).
//! - `inf`, `nan`, and other non-finite bound values are rejected as
//!   [`CompareError::TypeMismatch`].
//!
//! Syntax is always validated in full before any metavariable is resolved, so
//! an expression is either evaluated completely or rejected; there is no
//! partial evaluation.
//!
//! # Metavariable Resolution
//!
//! Metavariable names are looked up in the supplied [`MetavarBindings`] map.
//! The bound text is converted to `f64` for comparison according to
//! [`CompareOptions`]:
//!
//! - If `strip` is `true`, the bound text is normalised in this order:
//!   1. Surrounding ASCII whitespace is trimmed.
//!   2. One trailing Rust numeric type suffix (`u8`, `u16`, `u32`, `u64`,
//!      `u128`, `usize`, `i8`, `i16`, `i32`, `i64`, `i128`, `isize`, `f32`,
//!      `f64`) is removed when it immediately follows a digit or `_`. The
//!      suffix is only recognised when its leading letter is not a valid digit
//!      in the active base (so `f32` is kept as hex digits under `base: 16`).
//!      Underscores directly before a removed suffix (`2048_u32`) are dropped.
//!   3. Trailing alphabetic characters and ASCII whitespace that are not valid
//!      digits in the active base are removed (e.g. `"1024k"` becomes
//!      `"1024"`; under `base: 16`, `"ff"` is left intact).
//!   4. Underscores that sit between two digits are removed (`1_024` becomes
//!      `1024`). A leading, trailing, or otherwise unpaired underscore is a
//!      [`CompareError::TypeMismatch`].
//!
//!   No other characters (no `0x` prefixes, no exponents beyond what `f64`
//!   parsing accepts) are interpreted, keeping the grammar closed.
//! - If `base` is `Some(b)`, the (optionally stripped) text is parsed as a
//!   signed integer in base `b` (e.g. `base: Some(16)` treats `"1000"` as
//!   `0x1000 = 4096`).
//! - Otherwise the text is parsed as a decimal integer or float.

use std::fmt;

use crate::scanner::sast::engine::range::{MetavarBindings, MetavarValue};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Options controlling how metavariable text is parsed in comparisons.
///
/// These options mirror the `strip` and `base` keys in a Semgrep
/// `metavariable-comparison` condition.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::compare::CompareOptions;
///
/// let defaults = CompareOptions::default();
/// assert!(!defaults.strip);
/// assert!(defaults.base.is_none());
///
/// let hex = CompareOptions { strip: false, base: Some(16) };
/// assert_eq!(hex.base, Some(16));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareOptions {
    /// When `true`, the bound text is normalised before parsing: a trailing
    /// Rust numeric suffix (`u32`, `usize`, ...) and trailing alphabetic
    /// characters that are not digits in the active base are removed, and
    /// digit-separating underscores are dropped.  For example `"1024k"` and
    /// `"2048u32"` become `"1024"` and `"2048"`, and `"1_024"` becomes
    /// `"1024"`.  See the module documentation for the exact order.
    pub strip: bool,
    /// Optional numeric base for parsing metavariable text (e.g. `16` for
    /// hexadecimal).  When `None`, decimal (base 10) is used.  Must be in
    /// `2..=36`; see [`validate_options`].
    pub base: Option<u32>,
}

impl Default for CompareOptions {
    /// Returns `CompareOptions` with `strip: false` and `base: None`.
    fn default() -> Self {
        Self {
            strip: false,
            base: None,
        }
    }
}

/// Error from the comparison expression evaluator.
///
/// Each variant represents a distinct failure mode.  Callers should treat
/// [`CompareError::UnsupportedConstruct`] as a signal to skip the containing
/// rule rather than as a hard error; the expression is syntactically outside
/// the supported grammar.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::compare::{CompareError, validate_comparison};
///
/// let err = validate_comparison("$X + $Y < 10").unwrap_err();
/// assert!(matches!(err, CompareError::UnsupportedConstruct { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareError {
    /// The expression uses constructs outside the supported grammar.
    ///
    /// The `detail` field contains a human-readable description of the
    /// unsupported construct.  This variant causes the parent rule to be
    /// skipped; it is never a fatal engine error.
    UnsupportedConstruct {
        /// Human-readable description of the unsupported construct.
        detail: String,
    },
    /// A referenced metavariable was not bound in the current match.
    UnboundMetavar(String),
    /// The bound metavariable text could not be parsed as a number.
    TypeMismatch(String),
}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedConstruct { detail } => {
                write!(
                    f,
                    "unsupported construct in comparison expression: {detail}"
                )
            }
            Self::UnboundMetavar(name) => {
                write!(f, "metavar '{name}' is not bound in this match")
            }
            Self::TypeMismatch(msg) => {
                write!(f, "type mismatch: {msg}")
            }
        }
    }
}

impl std::error::Error for CompareError {}

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Maximum accepted length, in characters, of a comparison expression.
///
/// Longer expressions are rejected with
/// [`CompareError::UnsupportedConstruct`] before tokenisation.
pub const MAX_EXPR_CHARS: usize = 4096;

/// Maximum number of consecutive `not` keywords accepted in one operand.
///
/// A longer chain is rejected with [`CompareError::UnsupportedConstruct`].
pub const MAX_NOT_DEPTH: usize = 64;

/// Smallest numeric base accepted by [`CompareOptions::base`].
const MIN_BASE: u32 = 2;

/// Largest numeric base accepted by [`CompareOptions::base`].
const MAX_BASE: u32 = 36;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Validate the numeric `base` option of a `metavariable-comparison`.
///
/// `i64::from_str_radix` panics for a radix outside `2..=36`, and the base
/// originates from untrusted rule YAML, so it must be checked before use.
/// [`eval_comparison`] calls this function itself; the rule compatibility gate
/// should call it at rule compile time so a bad base skips the rule instead of
/// failing per match.
///
/// # Arguments
///
/// * `base` - The optional base from the rule.
///
/// # Returns
///
/// `Ok(())` if `base` is `None` or within `2..=36`.
///
/// # Errors
///
/// [`CompareError::UnsupportedConstruct`] if `base` is outside `2..=36`.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::compare::validate_options;
///
/// assert!(validate_options(None).is_ok());
/// assert!(validate_options(Some(16)).is_ok());
/// assert!(validate_options(Some(1)).is_err());
/// assert!(validate_options(Some(37)).is_err());
/// ```
pub fn validate_options(base: Option<u32>) -> Result<(), CompareError> {
    match base {
        Some(b) if !(MIN_BASE..=MAX_BASE).contains(&b) => Err(CompareError::UnsupportedConstruct {
            detail: format!("base {b} is outside the supported range {MIN_BASE}..={MAX_BASE}"),
        }),
        _ => Ok(()),
    }
}

/// Evaluate a comparison expression against metavariable bindings.
///
/// Parses and evaluates `expr` within the supported grammar (see module
/// docs).  Metavariable references are resolved from `bindings` and converted
/// to `f64` values according to `options`.
///
/// # Arguments
///
/// * `expr` - The comparison expression string to evaluate.
/// * `bindings` - Metavariable bindings from the current pattern match.
/// * `options` - Options controlling how metavariable text is parsed.
///
/// # Returns
///
/// `Ok(true)` if the expression evaluates to `true`; `Ok(false)` otherwise.
///
/// # Errors
///
/// - [`CompareError::UnsupportedConstruct`] if `expr` contains syntax outside
///   the supported grammar, exceeds [`MAX_EXPR_CHARS`] or [`MAX_NOT_DEPTH`], or
///   `options.base` is outside `2..=36`.
/// - [`CompareError::UnboundMetavar`] if a referenced metavariable is absent
///   from `bindings`.
/// - [`CompareError::TypeMismatch`] if a bound metavariable text cannot be
///   parsed as a number under the current `options`.
///
/// # Panics
///
/// Never panics on any input.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use xzardgz::scanner::sast::engine::compare::{CompareOptions, eval_comparison};
/// use xzardgz::scanner::sast::engine::range::MetavarValue;
///
/// let mut bindings = BTreeMap::new();
/// bindings.insert(
///     "$BITS".to_string(),
///     MetavarValue { text: "1024".to_string(), start: 0, end: 4 },
/// );
/// let options = CompareOptions::default();
/// assert!(eval_comparison("$BITS < 2048", &bindings, &options).unwrap());
/// ```
pub fn eval_comparison(
    expr: &str,
    bindings: &MetavarBindings,
    options: &CompareOptions,
) -> Result<bool, CompareError> {
    validate_options(options.base)?;
    let tokens = tokenize(expr)?;
    // Validate the complete syntax before resolving any metavariable so a
    // malformed expression is never partially evaluated.
    Parser::for_validate(&tokens).parse_expr()?;
    Parser::for_eval(&tokens, bindings, options).parse_expr()
}

/// Validate a comparison expression string without evaluating it.
///
/// Parses `expr` according to the supported grammar, treating every
/// `$METAVAR` reference as a placeholder with value `0.0`.  No bindings are
/// required.
///
/// Intended for use at rule compile time by the compatibility gate to catch
/// unsupported syntax before any match is attempted.
///
/// # Arguments
///
/// * `expr` - The comparison expression string to validate.
///
/// # Returns
///
/// `Ok(())` if the expression conforms to the supported grammar.
///
/// # Errors
///
/// [`CompareError::UnsupportedConstruct`] if `expr` uses syntax outside the
/// supported grammar.
///
/// # Panics
///
/// Never panics on any input.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::engine::compare::validate_comparison;
///
/// assert!(validate_comparison("$BITS < 2048").is_ok());
/// assert!(validate_comparison("$A < 5 and $B > 3 or not $C == 0").is_ok());
/// assert!(validate_comparison("$X + $Y < 10").is_err());
/// assert!(validate_comparison("($X < 2048)").is_err());
/// ```
pub fn validate_comparison(expr: &str) -> Result<(), CompareError> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser::for_validate(&tokens);
    parser.parse_expr().map(|_| ())
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

// Tokens produced by the comparison expression lexer.
#[derive(Debug, Clone, PartialEq)]
enum Token {
    // Metavariable name including the '$' prefix, e.g. "$BITS".
    MetaVar(String),
    // Numeric literal parsed as f64.
    Number(f64),
    // Keyword 'and'.
    And,
    // Keyword 'or'.
    Or,
    // Keyword 'not'.
    Not,
    // Operator '<'.
    Lt,
    // Operator '<='.
    Lte,
    // Operator '>'.
    Gt,
    // Operator '>='.
    Gte,
    // Operator '=='.
    Eq,
    // Operator '!='.
    Neq,
}

// Convert the expression string into a flat list of tokens.
//
// Returns `CompareError::UnsupportedConstruct` on the first unsupported
// character or construct encountered.
fn tokenize(expr: &str) -> Result<Vec<Token>, CompareError> {
    // Bound the work done on untrusted rule text before allocating anything.
    if expr.chars().take(MAX_EXPR_CHARS + 1).count() > MAX_EXPR_CHARS {
        return Err(CompareError::UnsupportedConstruct {
            detail: format!("expression is longer than {MAX_EXPR_CHARS} characters"),
        });
    }
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0usize;
    let mut tokens: Vec<Token> = Vec::new();

    while i < chars.len() {
        let c = chars[i];

        // Skip ASCII whitespace.
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Metavariable: '$' [A-Z_][A-Z0-9_]*
        if c == '$' {
            i += 1;
            if i >= chars.len() {
                return Err(CompareError::UnsupportedConstruct {
                    detail: "bare '$' at end of expression".to_owned(),
                });
            }
            let first = chars[i];
            if !first.is_ascii_uppercase() && first != '_' {
                return Err(CompareError::UnsupportedConstruct {
                    detail: format!("metavar name must start with [A-Z_] after '$', got '{first}'"),
                });
            }
            let name_start = i;
            while i < chars.len()
                && (chars[i].is_ascii_uppercase() || chars[i].is_ascii_digit() || chars[i] == '_')
            {
                i += 1;
            }
            let name: String = std::iter::once('$')
                .chain(chars[name_start..i].iter().copied())
                .collect();
            tokens.push(Token::MetaVar(name));
            continue;
        }

        // Numeric literal: [0-9]+ ('.' [0-9]+)?
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            if i < chars.len() && chars[i] == '.' {
                i += 1;
                if i >= chars.len() || !chars[i].is_ascii_digit() {
                    return Err(CompareError::UnsupportedConstruct {
                        detail: "numeric literal: digits expected after decimal point".to_owned(),
                    });
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num_str: String = chars[start..i].iter().collect();
            // SAFETY: The character sequence was validated to be ASCII digits
            // with at most one decimal point, so parse::<f64>() cannot fail.
            let num: f64 = num_str
                .parse()
                .map_err(|_| CompareError::UnsupportedConstruct {
                    detail: format!("internal: failed to parse validated numeral '{num_str}'"),
                })?;
            if !num.is_finite() {
                return Err(CompareError::UnsupportedConstruct {
                    detail: "numeric literal is too large to represent".to_owned(),
                });
            }
            tokens.push(Token::Number(num));
            continue;
        }

        // Lowercase identifiers: only 'and', 'or', 'not' are allowed.
        if c.is_ascii_lowercase() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_alphabetic() {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            match word.as_str() {
                "and" => tokens.push(Token::And),
                "or" => tokens.push(Token::Or),
                "not" => tokens.push(Token::Not),
                other => {
                    return Err(CompareError::UnsupportedConstruct {
                        detail: format!(
                            "identifier '{other}' is not allowed; \
                             only 'and', 'or', 'not' are supported"
                        ),
                    });
                }
            }
            continue;
        }

        // Comparison operators and everything else.
        match c {
            '<' => {
                i += 1;
                if i < chars.len() && chars[i] == '=' {
                    i += 1;
                    tokens.push(Token::Lte);
                } else {
                    tokens.push(Token::Lt);
                }
            }
            '>' => {
                i += 1;
                if i < chars.len() && chars[i] == '=' {
                    i += 1;
                    tokens.push(Token::Gte);
                } else {
                    tokens.push(Token::Gt);
                }
            }
            '=' => {
                i += 1;
                if i < chars.len() && chars[i] == '=' {
                    i += 1;
                    tokens.push(Token::Eq);
                } else {
                    return Err(CompareError::UnsupportedConstruct {
                        detail: "single '=' is not valid; use '==' for equality".to_owned(),
                    });
                }
            }
            '!' => {
                i += 1;
                if i < chars.len() && chars[i] == '=' {
                    i += 1;
                    tokens.push(Token::Neq);
                } else {
                    return Err(CompareError::UnsupportedConstruct {
                        detail: "bare '!' is not supported; use '!=' for not-equal".to_owned(),
                    });
                }
            }
            other => {
                return Err(CompareError::UnsupportedConstruct {
                    detail: format!("character '{other}' is not part of the supported grammar"),
                });
            }
        }
    }

    Ok(tokens)
}

// ---------------------------------------------------------------------------
// Comparison operator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Lt,
    Lte,
    Gt,
    Gte,
    Eq,
    Neq,
}

// ---------------------------------------------------------------------------
// Recursive-descent parser / evaluator
// ---------------------------------------------------------------------------

// Fused parse-and-evaluate parser for comparison expressions.
//
// Two modes are supported, set at construction time:
//
// - Evaluation mode (Parser::for_eval): metavariable names are looked up in
//   the supplied MetavarBindings and resolved to f64 values.
// - Validation mode (Parser::for_validate): every metavariable is treated as
//   0.0 without consulting any bindings map.
struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    // Bindings and options for evaluation mode; None in validation mode.
    resolver: Option<(&'a MetavarBindings, &'a CompareOptions)>,
}

impl<'a> Parser<'a> {
    // Create a parser in evaluation mode.
    fn for_eval(
        tokens: &'a [Token],
        bindings: &'a MetavarBindings,
        options: &'a CompareOptions,
    ) -> Self {
        Self {
            tokens,
            pos: 0,
            resolver: Some((bindings, options)),
        }
    }

    // Create a parser in validation mode (no bindings needed).
    fn for_validate(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            resolver: None,
        }
    }

    // Return a reference to the current token without consuming it.
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    // Advance past the current token.
    fn advance(&mut self) {
        self.pos += 1;
    }

    // expr := or_expr EOF
    fn parse_expr(&mut self) -> Result<bool, CompareError> {
        let result = self.parse_or_expr()?;
        if let Some(tok) = self.peek() {
            let detail = format!("unexpected token {:?} after expression", tok);
            return Err(CompareError::UnsupportedConstruct { detail });
        }
        Ok(result)
    }

    // or_expr := and_expr ('or' and_expr)*
    fn parse_or_expr(&mut self) -> Result<bool, CompareError> {
        let mut lhs = self.parse_and_expr()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.advance();
            let rhs = self.parse_and_expr()?;
            lhs = lhs || rhs;
        }
        Ok(lhs)
    }

    // and_expr := not_expr ('and' not_expr)*
    fn parse_and_expr(&mut self) -> Result<bool, CompareError> {
        let mut lhs = self.parse_not_expr()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.advance();
            let rhs = self.parse_not_expr()?;
            lhs = lhs && rhs;
        }
        Ok(lhs)
    }

    // not_expr := 'not' not_expr | cmp_expr
    //
    // Parsed iteratively: the run of 'not' keywords is counted (and capped at
    // MAX_NOT_DEPTH) and the result negated once per keyword, so adversarial
    // input cannot grow the call stack.
    fn parse_not_expr(&mut self) -> Result<bool, CompareError> {
        let mut negations = 0usize;
        while matches!(self.peek(), Some(Token::Not)) {
            self.advance();
            negations += 1;
            if negations > MAX_NOT_DEPTH {
                return Err(CompareError::UnsupportedConstruct {
                    detail: format!("more than {MAX_NOT_DEPTH} chained 'not' keywords"),
                });
            }
        }
        let value = self.parse_cmp_expr()?;
        Ok(if negations % 2 == 1 { !value } else { value })
    }

    // cmp_expr := value (cmp_op value)?
    fn parse_cmp_expr(&mut self) -> Result<bool, CompareError> {
        let lhs = self.parse_value()?;

        let op = match self.peek() {
            Some(Token::Lt) => CmpOp::Lt,
            Some(Token::Lte) => CmpOp::Lte,
            Some(Token::Gt) => CmpOp::Gt,
            Some(Token::Gte) => CmpOp::Gte,
            Some(Token::Eq) => CmpOp::Eq,
            Some(Token::Neq) => CmpOp::Neq,
            // No comparison operator: treat the value as truthy if non-zero.
            _ => return Ok(lhs != 0.0),
        };

        self.advance();
        let rhs = self.parse_value()?;
        Ok(apply_cmp(lhs, op, rhs))
    }

    // value := METAVAR | NUMBER
    fn parse_value(&mut self) -> Result<f64, CompareError> {
        let next = self.peek().cloned();
        match next {
            Some(Token::Number(n)) => {
                self.advance();
                Ok(n)
            }
            Some(Token::MetaVar(name)) => {
                self.advance();
                let Some((bindings, options)) = self.resolver else {
                    // Validation mode: dummy 0.0 without consulting bindings.
                    return Ok(0.0);
                };
                let mv: &MetavarValue = bindings
                    .get(&name)
                    .ok_or_else(|| CompareError::UnboundMetavar(name.clone()))?;
                resolve_to_f64(&mv.text, options, &name)
            }
            Some(tok) => Err(CompareError::UnsupportedConstruct {
                detail: format!("expected value (metavar or number), got {:?}", tok),
            }),
            None => Err(CompareError::UnsupportedConstruct {
                detail: "expected value (metavar or number) but expression ended".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// Apply a binary comparison operator to two f64 operands.
fn apply_cmp(lhs: f64, op: CmpOp, rhs: f64) -> bool {
    match op {
        CmpOp::Lt => lhs < rhs,
        CmpOp::Lte => lhs <= rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Gte => lhs >= rhs,
        CmpOp::Eq => lhs == rhs,
        CmpOp::Neq => lhs != rhs,
    }
}

// Rust numeric literal type suffixes recognised when `strip` is enabled.
const NUMERIC_SUFFIXES: [&str; 14] = [
    "u128", "i128", "usize", "isize", "u16", "u32", "u64", "i16", "i32", "i64", "f32", "f64", "u8",
    "i8",
];

// Remove one trailing Rust numeric type suffix, if present.
//
// The suffix must follow a digit (valid in `radix`) or '_' and its leading
// letter must not itself be a digit in `radix`; otherwise the characters are
// part of the number (for example "f32" under base 16). Returns the remaining
// text and whether a suffix was removed.
fn strip_numeric_suffix(text: &str, radix: u32) -> (&str, bool) {
    for suffix in NUMERIC_SUFFIXES {
        let Some(rest) = text.strip_suffix(suffix) else {
            continue;
        };
        let leading_is_digit = suffix.chars().next().is_some_and(|c| c.is_digit(radix));
        let follows_digit = rest
            .chars()
            .next_back()
            .is_some_and(|c| c == '_' || c.is_digit(radix));
        if !leading_is_digit && follows_digit {
            return (rest, true);
        }
    }
    (text, false)
}

// Remove digit-separating underscores. Every underscore must have a digit
// (valid in `radix`) on both sides; otherwise None is returned.
fn remove_digit_underscores(text: &str, radix: u32) -> Option<String> {
    if !text.contains('_') {
        return Some(text.to_owned());
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            // A run of underscores is allowed (Rust permits `1__0`), but the
            // run must be bracketed by digits.
            let before = chars[..i].iter().rev().find(|&&x| x != '_');
            let after = chars[i + 1..].iter().find(|&&x| x != '_');
            let ok = matches!(before, Some(b) if b.is_digit(radix))
                && matches!(after, Some(a) if a.is_digit(radix));
            if !ok {
                return None;
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

// Convert metavar bound text to f64 according to the supplied options.
//
// 1. If options.strip is true, the text is normalised: whitespace trimmed, one
//    Rust numeric suffix removed, trailing non-digit alphabetic characters and
//    whitespace removed, and digit-separating underscores dropped.
// 2. If options.base is Some(b), the text is parsed as a signed integer in
//    base b (b must already be validated to 2..=36).
// 3. Otherwise the text is parsed as a finite decimal float.
fn resolve_to_f64(text: &str, options: &CompareOptions, name: &str) -> Result<f64, CompareError> {
    // Defence in depth: from_str_radix and char::is_digit panic for a radix
    // outside 2..=36, so never reach them with an unvalidated base.
    validate_options(options.base)?;
    let radix = options.base.unwrap_or(10);

    let mismatch = |what: &str| {
        CompareError::TypeMismatch(format!("metavar {name} bound to '{text}': {what}"))
    };

    let mut working: String = text.trim().to_owned();
    if options.strip {
        let (rest, removed_suffix) = strip_numeric_suffix(&working, radix);
        let mut rest = rest;
        if removed_suffix {
            rest = rest.trim_end_matches('_');
        }
        let rest = rest.trim_end_matches(|c: char| {
            c.is_ascii_whitespace() || (c.is_alphabetic() && !c.is_digit(radix))
        });
        working = remove_digit_underscores(rest, radix)
            .ok_or_else(|| mismatch("misplaced '_' digit separator"))?;
    }
    let trimmed = working.trim();

    if let Some(base) = options.base {
        i64::from_str_radix(trimmed, base)
            .map(|n| n as f64)
            .map_err(|_| {
                mismatch(&format!(
                    "cannot parse '{trimmed}' as an integer in base {base}"
                ))
            })
    } else {
        let n = trimmed
            .parse::<f64>()
            .map_err(|_| mismatch(&format!("cannot parse '{trimmed}' as a number")))?;
        if n.is_finite() {
            Ok(n)
        } else {
            Err(mismatch("value is not a finite number"))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::sast::engine::range::{MetavarBindings, MetavarValue};

    // Build a MetavarValue with the text as content and dummy byte offsets.
    fn mv(text: &str) -> MetavarValue {
        MetavarValue {
            text: text.to_owned(),
            start: 0,
            end: text.len(),
        }
    }

    // Build a MetavarBindings map from (name, text) pairs.
    fn make_bindings(pairs: &[(&str, &str)]) -> MetavarBindings {
        pairs.iter().map(|(k, v)| (k.to_string(), mv(v))).collect()
    }

    // Return CompareOptions with no stripping and decimal (base 10) parsing.
    fn default_opts() -> CompareOptions {
        CompareOptions {
            strip: false,
            base: None,
        }
    }

    #[test]
    fn test_eval_comparison_less_than_with_true_operands_returns_true() {
        let bindings = make_bindings(&[("$BITS", "1024")]);
        let result = eval_comparison("$BITS < 2048", &bindings, &default_opts()).unwrap();
        assert!(result);
    }

    #[test]
    fn test_eval_comparison_less_than_with_false_operands_returns_false() {
        let bindings = make_bindings(&[("$BITS", "1024")]);
        let result = eval_comparison("$BITS < 1024", &bindings, &default_opts()).unwrap();
        assert!(!result);
    }

    #[test]
    fn test_eval_comparison_less_than_equal_boundary_returns_true() {
        let bindings = make_bindings(&[("$BITS", "2048")]);
        let result = eval_comparison("$BITS <= 2048", &bindings, &default_opts()).unwrap();
        assert!(result);
    }

    #[test]
    fn test_eval_comparison_greater_than_returns_true() {
        let bindings = make_bindings(&[("$BITS", "1024")]);
        let result = eval_comparison("$BITS > 512", &bindings, &default_opts()).unwrap();
        assert!(result);
    }

    #[test]
    fn test_eval_comparison_greater_than_equal_boundary_returns_true() {
        let bindings = make_bindings(&[("$BITS", "2048")]);
        let result = eval_comparison("$BITS >= 2048", &bindings, &default_opts()).unwrap();
        assert!(result);
    }

    #[test]
    fn test_eval_comparison_equal_returns_true() {
        let bindings = make_bindings(&[("$BITS", "1024")]);
        let result = eval_comparison("$BITS == 1024", &bindings, &default_opts()).unwrap();
        assert!(result);
    }

    #[test]
    fn test_eval_comparison_not_equal_returns_true() {
        let bindings = make_bindings(&[("$BITS", "1024")]);
        let result = eval_comparison("$BITS != 2048", &bindings, &default_opts()).unwrap();
        assert!(result);
    }

    #[test]
    fn test_eval_comparison_and_precedence_over_or() {
        // Expression: "$A < 5 and $B < 5 or $C < 5"
        //
        // With and-higher-than-or precedence this parses as:
        //   ($A < 5 and $B < 5) or $C < 5
        //
        // Bindings chosen so the two interpretations produce different results:
        //   $A = 10 (fails < 5), $B = 3 (passes < 5), $C = 3 (passes < 5)
        //
        //   and-higher (correct): (false and true) or true = false or true = true
        //   or-higher  (wrong):   false and (true or true)  = false and true = false
        //
        // Asserting true verifies that 'and' binds tighter than 'or'.
        let bindings = make_bindings(&[("$A", "10"), ("$B", "3"), ("$C", "3")]);
        let result =
            eval_comparison("$A < 5 and $B < 5 or $C < 5", &bindings, &default_opts()).unwrap();
        assert!(result, "'and' must bind tighter than 'or'");
    }

    #[test]
    fn test_eval_comparison_strip_option_removes_suffix() {
        // "1024k" with strip=true strips the trailing 'k', leaving 1024.
        let bindings = make_bindings(&[("$X", "1024k")]);
        let opts = CompareOptions {
            strip: true,
            base: None,
        };
        let result = eval_comparison("$X < 2048", &bindings, &opts).unwrap();
        assert!(
            result,
            "strip=true must remove trailing 'k', leaving 1024 < 2048"
        );
    }

    #[test]
    fn test_eval_comparison_base_option_parses_hex() {
        // "1000" in base 16 equals 0x1000 = 4096; 4096 < 4097 is true.
        let bindings = make_bindings(&[("$X", "1000")]);
        let opts = CompareOptions {
            strip: false,
            base: Some(16),
        };
        let result = eval_comparison("$X < 4097", &bindings, &opts).unwrap();
        assert!(result, "base=16 must parse '1000' as 0x1000 = 4096 < 4097");
    }

    #[test]
    fn test_eval_comparison_type_mismatch_returns_error() {
        let bindings = make_bindings(&[("$X", "abc")]);
        let err = eval_comparison("$X < 1024", &bindings, &default_opts()).unwrap_err();
        assert!(
            matches!(err, CompareError::TypeMismatch(_)),
            "non-numeric bound text must produce TypeMismatch, got: {err:?}"
        );
    }

    #[test]
    fn test_eval_comparison_unsupported_construct_division_returns_error() {
        let bindings = make_bindings(&[("$X", "1")]);
        let err = eval_comparison("$X / 0 == 0", &bindings, &default_opts()).unwrap_err();
        assert!(
            matches!(err, CompareError::UnsupportedConstruct { .. }),
            "division must produce UnsupportedConstruct, got: {err:?}"
        );
    }

    #[test]
    fn test_eval_comparison_unsupported_construct_plus_returns_error() {
        let bindings = make_bindings(&[("$X", "1")]);
        let err = eval_comparison("$X + 1 < 2048", &bindings, &default_opts()).unwrap_err();
        assert!(
            matches!(err, CompareError::UnsupportedConstruct { .. }),
            "addition must produce UnsupportedConstruct, got: {err:?}"
        );
    }

    #[test]
    fn test_eval_comparison_unsupported_construct_parens_returns_error() {
        let bindings = make_bindings(&[("$X", "1")]);
        let err = eval_comparison("($X < 2048)", &bindings, &default_opts()).unwrap_err();
        assert!(
            matches!(err, CompareError::UnsupportedConstruct { .. }),
            "parentheses must produce UnsupportedConstruct, got: {err:?}"
        );
    }

    #[test]
    fn test_validate_comparison_valid_expression_returns_ok() {
        assert!(validate_comparison("$BITS < 2048").is_ok());
    }

    #[test]
    fn test_validate_comparison_unsupported_expression_returns_error() {
        let err = validate_comparison("$X + $Y < 10").unwrap_err();
        assert!(
            matches!(err, CompareError::UnsupportedConstruct { .. }),
            "arithmetic must produce UnsupportedConstruct, got: {err:?}"
        );
    }

    // ------------------------------------------------------------------
    // Base validation
    // ------------------------------------------------------------------

    #[test]
    fn test_validate_options_valid_bases_return_ok() {
        assert!(validate_options(None).is_ok());
        assert!(validate_options(Some(2)).is_ok());
        assert!(validate_options(Some(10)).is_ok());
        assert!(validate_options(Some(36)).is_ok());
    }

    #[test]
    fn test_validate_options_out_of_range_bases_return_error() {
        for base in [0u32, 1, 37, 100, u32::MAX] {
            let err = validate_options(Some(base)).unwrap_err();
            assert!(
                matches!(err, CompareError::UnsupportedConstruct { .. }),
                "base {base} must be rejected, got {err:?}"
            );
        }
    }

    #[test]
    fn test_eval_comparison_out_of_range_base_returns_error_without_panic() {
        let bindings = make_bindings(&[("$X", "10")]);
        for base in [0u32, 1, 37, u32::MAX] {
            let opts = CompareOptions {
                strip: false,
                base: Some(base),
            };
            let result = std::panic::catch_unwind(|| eval_comparison("$X < 5", &bindings, &opts));
            let inner = result.expect("eval_comparison must not panic for a bad base");
            assert!(
                matches!(inner, Err(CompareError::UnsupportedConstruct { .. })),
                "base {base} must yield a typed error, got {inner:?}"
            );
        }
    }

    #[test]
    fn test_eval_comparison_out_of_range_base_with_strip_returns_error_without_panic() {
        // strip=true calls char::is_digit(radix), which also panics for bad radix.
        let bindings = make_bindings(&[("$X", "10k")]);
        let opts = CompareOptions {
            strip: true,
            base: Some(99),
        };
        let result = std::panic::catch_unwind(|| eval_comparison("$X < 5", &bindings, &opts));
        assert!(matches!(
            result.expect("must not panic"),
            Err(CompareError::UnsupportedConstruct { .. })
        ));
    }

    #[test]
    fn test_eval_comparison_base_36_parses_alphanumeric() {
        let bindings = make_bindings(&[("$X", "zz")]);
        let opts = CompareOptions {
            strip: false,
            base: Some(36),
        };
        // zz in base 36 = 35 * 36 + 35 = 1295
        assert!(eval_comparison("$X == 1295", &bindings, &opts).unwrap());
    }

    // ------------------------------------------------------------------
    // Resource limits
    // ------------------------------------------------------------------

    #[test]
    fn test_eval_comparison_not_chain_at_limit_succeeds() {
        let bindings = make_bindings(&[("$X", "1")]);
        let expr = format!("{}$X == 1", "not ".repeat(MAX_NOT_DEPTH));
        // An even number of negations leaves the value unchanged.
        assert!(eval_comparison(&expr, &bindings, &default_opts()).unwrap());
    }

    #[test]
    fn test_eval_comparison_not_chain_over_limit_returns_error() {
        let bindings = make_bindings(&[("$X", "1")]);
        let expr = format!("{}$X == 1", "not ".repeat(MAX_NOT_DEPTH + 1));
        let err = eval_comparison(&expr, &bindings, &default_opts()).unwrap_err();
        assert!(matches!(err, CompareError::UnsupportedConstruct { .. }));
    }

    #[test]
    fn test_validate_comparison_deeply_nested_not_does_not_overflow_stack() {
        // 4000 'not' keywords fit within MAX_EXPR_CHARS and must be rejected by
        // the depth cap rather than recursing 4000 frames.
        let expr = format!("{}$X", "not ".repeat(1000));
        let err = validate_comparison(&expr).unwrap_err();
        assert!(matches!(err, CompareError::UnsupportedConstruct { .. }));
    }

    #[test]
    fn test_eval_comparison_expression_over_length_limit_returns_error() {
        let bindings = make_bindings(&[("$X", "1")]);
        let expr = format!("$X == 1{}", " ".repeat(MAX_EXPR_CHARS));
        let err = eval_comparison(&expr, &bindings, &default_opts()).unwrap_err();
        assert!(matches!(err, CompareError::UnsupportedConstruct { .. }));
        assert!(validate_comparison(&expr).is_err());
    }

    #[test]
    fn test_eval_comparison_expression_at_length_limit_is_accepted() {
        let bindings = make_bindings(&[("$X", "1")]);
        let base = "$X == 1";
        let expr = format!("{base}{}", " ".repeat(MAX_EXPR_CHARS - base.len()));
        assert_eq!(expr.chars().count(), MAX_EXPR_CHARS);
        assert!(eval_comparison(&expr, &bindings, &default_opts()).unwrap());
    }

    #[test]
    fn test_eval_comparison_huge_numeric_literal_returns_error() {
        let bindings = make_bindings(&[("$X", "1")]);
        let expr = format!("$X < {}", "9".repeat(400));
        let err = eval_comparison(&expr, &bindings, &default_opts()).unwrap_err();
        assert!(matches!(err, CompareError::UnsupportedConstruct { .. }));
    }

    #[test]
    fn test_eval_comparison_non_finite_bound_text_returns_type_mismatch() {
        for text in ["inf", "NaN", "infinity", "1e999"] {
            let bindings = make_bindings(&[("$X", text)]);
            let err = eval_comparison("$X < 5", &bindings, &default_opts()).unwrap_err();
            assert!(
                matches!(err, CompareError::TypeMismatch(_)),
                "'{text}' must be a TypeMismatch, got {err:?}"
            );
        }
    }

    #[test]
    fn test_eval_comparison_syntax_error_takes_precedence_over_unbound_metavar() {
        // The trailing '<' is a syntax error; the unbound $MISSING must not be
        // reported first because the expression is validated before evaluation.
        let bindings = make_bindings(&[]);
        let err = eval_comparison("$MISSING < <", &bindings, &default_opts()).unwrap_err();
        assert!(matches!(err, CompareError::UnsupportedConstruct { .. }));
    }

    // ------------------------------------------------------------------
    // Division by zero (outside grammar)
    // ------------------------------------------------------------------

    #[test]
    fn test_eval_comparison_division_by_zero_returns_unsupported_construct() {
        // Division is not part of the closed grammar, so `/ 0` can never be
        // evaluated; it is rejected at tokenisation. This documents that there
        // is no division-by-zero code path (no inf/NaN, no panic).
        let bindings = make_bindings(&[("$X", "1")]);
        for expr in ["$X / 0 == 0", "1 / 0 < 1", "$X / $X == 1", "$X % 0 == 0"] {
            let err = eval_comparison(expr, &bindings, &default_opts()).unwrap_err();
            assert!(
                matches!(err, CompareError::UnsupportedConstruct { .. }),
                "'{expr}' must be UnsupportedConstruct, got {err:?}"
            );
        }
    }

    // ------------------------------------------------------------------
    // strip: suffixes and underscores
    // ------------------------------------------------------------------

    fn strip_opts() -> CompareOptions {
        CompareOptions {
            strip: true,
            base: None,
        }
    }

    #[test]
    fn test_eval_comparison_strip_removes_rust_integer_suffixes() {
        for text in [
            "2048u32",
            "2048usize",
            "2048u8",
            "2048i64",
            "2048isize",
            "2048u128",
        ] {
            let bindings = make_bindings(&[("$X", text)]);
            assert!(
                eval_comparison("$X == 2048", &bindings, &strip_opts()).unwrap(),
                "'{text}' must strip to 2048"
            );
        }
    }

    #[test]
    fn test_eval_comparison_strip_removes_float_suffix_and_underscore_before_suffix() {
        let bindings = make_bindings(&[("$X", "1.5f32"), ("$Y", "2048_u32")]);
        assert!(eval_comparison("$X == 1.5", &bindings, &strip_opts()).unwrap());
        assert!(eval_comparison("$Y == 2048", &bindings, &strip_opts()).unwrap());
    }

    #[test]
    fn test_eval_comparison_strip_removes_digit_underscores() {
        let bindings = make_bindings(&[("$X", "1_024"), ("$Y", "1_000_000u64")]);
        assert!(eval_comparison("$X == 1024", &bindings, &strip_opts()).unwrap());
        assert!(eval_comparison("$Y == 1000000", &bindings, &strip_opts()).unwrap());
    }

    #[test]
    fn test_eval_comparison_strip_rejects_misplaced_underscores() {
        for text in ["_1024", "1024_", "1_.5", "_"] {
            let bindings = make_bindings(&[("$X", text)]);
            let err = eval_comparison("$X == 1", &bindings, &strip_opts()).unwrap_err();
            assert!(
                matches!(err, CompareError::TypeMismatch(_)),
                "'{text}' must be TypeMismatch, got {err:?}"
            );
        }
    }

    #[test]
    fn test_eval_comparison_without_strip_underscore_and_suffix_are_mismatch() {
        let bindings = make_bindings(&[("$X", "1_024"), ("$Y", "2048u32")]);
        for expr in ["$X == 1024", "$Y == 2048"] {
            let err = eval_comparison(expr, &bindings, &default_opts()).unwrap_err();
            assert!(matches!(err, CompareError::TypeMismatch(_)));
        }
    }

    #[test]
    fn test_eval_comparison_strip_hex_keeps_hex_digits() {
        // Under base 16 'ff' consists of digits and must not be stripped, and
        // 'f32' must not be treated as a float suffix.
        let opts = CompareOptions {
            strip: true,
            base: Some(16),
        };
        let bindings = make_bindings(&[("$X", "ff"), ("$Y", "1f32"), ("$Z", "ffu32")]);
        assert!(eval_comparison("$X == 255", &bindings, &opts).unwrap());
        assert!(eval_comparison("$Y == 7986", &bindings, &opts).unwrap());
        assert!(eval_comparison("$Z == 255", &bindings, &opts).unwrap());
    }

    #[test]
    fn test_eval_comparison_strip_does_not_strip_suffix_without_leading_digit() {
        // "u32" alone has no digit before the suffix; the alphabetic strip
        // reduces "u32" to... nothing is removed because it ends in a digit.
        let bindings = make_bindings(&[("$X", "u32")]);
        let err = eval_comparison("$X == 32", &bindings, &strip_opts()).unwrap_err();
        assert!(matches!(err, CompareError::TypeMismatch(_)));
    }

    // ------------------------------------------------------------------
    // Pseudo-random robustness (plan 3.4 success criterion)
    // ------------------------------------------------------------------

    // Tiny deterministic xorshift64 PRNG; avoids adding rand/proptest.
    struct XorShift64(u64);

    impl XorShift64 {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const FRAGMENTS: &[&str] = &[
        "$A", "$B", "$X_1", "$MISSING", "$", "$a", "0", "1", "1024", "2048u32", "1_024", "1.5",
        "1.", "007", "<", "<=", ">", ">=", "==", "!=", "=", "!", "and", "or", "not", "(", ")", "[",
        "]", "+", "-", "*", "/", "%", "'", "\"", "foo", "AND", "\u{e9}", "\u{0}", "\t", "\n",
        "1e5", "0x10",
    ];

    fn random_expression(rng: &mut XorShift64) -> String {
        match rng.below(8) {
            // Deeply nested not chain, sometimes over the cap.
            0 => format!("{}$A < 5", "not ".repeat(rng.below(200))),
            // Huge numeric literal.
            1 => format!("$A < {}", "9".repeat(1 + rng.below(500))),
            // Very long expression, sometimes over MAX_EXPR_CHARS.
            2 => {
                let mut s = String::from("$A < 5");
                for _ in 0..rng.below(1200) {
                    s.push_str(" or $B > 1");
                }
                s
            }
            // Well-formed binary comparison from valid tokens.
            3 => {
                let ops = ["<", "<=", ">", ">=", "==", "!="];
                let vals = ["$A", "$B", "$C", "10", "1024", "2048u32", "0"];
                format!(
                    "{} {} {}",
                    vals[rng.below(vals.len())],
                    ops[rng.below(ops.len())],
                    vals[rng.below(vals.len())]
                )
            }
            // Random fragment soup (mostly garbage).
            _ => {
                let n = 1 + rng.below(12);
                let mut parts: Vec<&str> = Vec::with_capacity(n);
                for _ in 0..n {
                    parts.push(FRAGMENTS[rng.below(FRAGMENTS.len())]);
                }
                parts.join(if rng.below(2) == 0 { " " } else { "" })
            }
        }
    }

    #[test]
    fn test_eval_comparison_random_expressions_never_panic_and_never_partially_evaluate() {
        let bindings = make_bindings(&[
            ("$A", "1024k"),
            ("$B", "0x10"),
            ("$C", "1_024"),
            ("$X_1", "abc"),
        ]);
        let bases: [Option<u32>; 8] = [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(16),
            Some(36),
            Some(37),
            Some(u32::MAX),
        ];
        let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
        let mut n_true = 0usize;
        let mut n_false = 0usize;
        let mut n_err = 0usize;
        let total = 2000usize;

        for _ in 0..total {
            let expr = random_expression(&mut rng);
            let options = CompareOptions {
                strip: rng.below(2) == 0,
                base: bases[rng.below(bases.len())],
            };

            let outcome = std::panic::catch_unwind(|| {
                let first = eval_comparison(&expr, &bindings, &options);
                let again = eval_comparison(&expr, &bindings, &options);
                let validated = validate_comparison(&expr);
                (first, again, validated)
            });
            let (first, again, validated) =
                outcome.unwrap_or_else(|_| panic!("panic on expression {expr:?} {options:?}"));

            // Deterministic.
            assert_eq!(first, again, "non-deterministic result for {expr:?}");

            // Result is a bool or a typed error; never anything partial.
            match &first {
                Ok(true) => n_true += 1,
                Ok(false) => n_false += 1,
                Err(e) => {
                    n_err += 1;
                    assert!(!e.to_string().is_empty());
                }
            }

            // A syntax error is always reported as such, even when metavar
            // lookup or numeric parsing would also fail.
            if let (Err(syntax), true) = (&validated, validate_options(options.base).is_ok()) {
                assert_eq!(
                    first.as_ref().err(),
                    Some(syntax),
                    "syntax error not surfaced for {expr:?}"
                );
            }

            // A bad base is always an error regardless of the expression.
            if validate_options(options.base).is_err() {
                assert!(first.is_err(), "bad base accepted for {expr:?}");
            }
        }

        assert_eq!(n_true + n_false + n_err, total);
        assert!(n_true > 0, "generator should produce some true results");
        assert!(n_false > 0, "generator should produce some false results");
        assert!(n_err > 0, "generator should produce some errors");
    }
}
