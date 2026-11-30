//! SAST matching engine modules.
//!
//! The engine evaluates compiled rule formulas ([`crate::scanner::sast::rule::ir`])
//! against source files. It is split into the following modules:
//!
//! - [`pattern`]: compiles and caches ast-grep structural patterns.
//! - [`range`]: range algebra (intersection, union, containment) and the
//!   metavariable binding types ([`MetavarBindings`], [`MetavarValue`]).
//! - [`formula`]: evaluates a [`crate::scanner::sast::rule::ir::Formula`] tree
//!   against a parsed file and applies resource limits ([`TruncationReason`]).
//! - [`conditions`]: `metavariable-regex`, `metavariable-pattern`, and
//!   `metavariable-comparison` conditions.
//! - [`compare`]: the closed-grammar comparison evaluator used by
//!   `metavariable-comparison`, with bounded expression length, `not` depth, and
//!   validated numeric base.
//! - [`regex_limits`]: the single size-limited regex builder (10 MiB NFA and
//!   DFA) shared by regex mode and `metavariable-regex`, plus a pattern-keyed
//!   compile cache.
//! - [`regex_mode`]: scans `languages: [regex, generic]` rules over raw bytes
//!   with no AST parsing. It evaluates only formula shapes it can honour
//!   faithfully (a regex leaf, or an `Or` of them) and rejects the rest.
//!
//! Prefiltering lives outside this module, in `crate::scanner::sast::target::prefilter`.

pub mod compare;
pub mod conditions;
pub mod formula;
pub mod pattern;
pub mod range;
pub mod regex_limits;
pub mod regex_mode;

pub use compare::{
    CompareError, CompareOptions, eval_comparison, validate_comparison, validate_options,
};
pub use formula::{TruncationReason, eval_formula, scan_rule};
pub use pattern::PatternCompiler;
pub use range::{MetavarBindings, MetavarValue, RangeWithMetavars};
pub use regex_limits::{REGEX_DFA_SIZE_LIMIT, REGEX_SIZE_LIMIT, build_regex, build_regex_set};
pub use regex_mode::{RegexMatch, RegexModeScanner};
