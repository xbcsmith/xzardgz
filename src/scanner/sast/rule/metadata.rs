//! Rule metadata types for SAST rules.
//!
//! These types model the structured metadata attached to each rule, including
//! severity, confidence, and categorisation fields. They are used by both the
//! rule parser and the match output projections.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

// ---------------------------------------------------------------------------
// StringOrVec
// ---------------------------------------------------------------------------

/// A collection that deserializes from either a single YAML string or a
/// sequence of strings.
///
/// Rule YAML files frequently express single-element lists as bare strings:
///
/// ```yaml
/// cwe: "CWE-326"           # string form  -> vec!["CWE-326"]
/// owasp: ["A02:2021"]      # list form    -> vec!["A02:2021"]
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct StringOrVec(pub Vec<String>);

impl<'de> Deserialize<'de> for StringOrVec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = StringOrVec;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or a list of strings")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<StringOrVec, E> {
                Ok(StringOrVec(vec![v.to_owned()]))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<StringOrVec, E> {
                Ok(StringOrVec(vec![v]))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<StringOrVec, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<String>()? {
                    items.push(item);
                }
                Ok(StringOrVec(items))
            }
        }
        d.deserialize_any(V)
    }
}

impl StringOrVec {
    /// Returns the contents as a borrowed slice.
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    /// Returns `true` if the collection contains no strings.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Lenient enum deserialization helper
// ---------------------------------------------------------------------------

/// Deserialize a closed enum from a string leniently.
///
/// Any string is passed (trimmed) to `parse`. Any non-string scalar, null, or
/// compound value is consumed and mapped to `unknown`, so a malformed metadata
/// value can never fail the parse of an otherwise valid rule.
fn deserialize_lenient<'de, D, T>(
    d: D,
    parse: fn(&str) -> T,
    unknown: fn() -> T,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
{
    struct V<T> {
        parse: fn(&str) -> T,
        unknown: fn() -> T,
    }
    impl<'de, T> serde::de::Visitor<'de> for V<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
            Ok((self.parse)(v.trim()))
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<T, E> {
            Ok((self.unknown)())
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<T, E> {
            Ok((self.unknown)())
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<T, E> {
            Ok((self.unknown)())
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<T, E> {
            Ok((self.unknown)())
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<T, E> {
            Ok((self.unknown)())
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<T, E> {
            Ok((self.unknown)())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<T, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok((self.unknown)())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<T, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok((self.unknown)())
        }
    }
    d.deserialize_any(V { parse, unknown })
}

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

/// Severity level assigned to a SAST rule.
///
/// Mirrors the `severity` field in Semgrep rule YAML.
///
/// Deserialization is case-insensitive and never fails on an unrecognised
/// value. Semgrep's extended vocabulary is folded onto the three engine levels:
///
/// | Input (any case)                        | Result    |
/// | --------------------------------------- | --------- |
/// | `ERROR`, `CRITICAL`, `HIGH`             | `Error`   |
/// | `WARNING`, `MEDIUM`                     | `Warning` |
/// | `INFO`, `LOW`, `INVENTORY`, `EXPERIMENT`| `Info`    |
/// | anything else (or a non-string)         | `Warning` |
///
/// `Warning` is the deliberate fallback for unknown values: it neither
/// suppresses a finding (as `Info` could) nor escalates it to a blocking
/// `Error`. The enum deliberately has no `Unknown` variant so that exhaustive
/// `match` arms in output and scoring code remain total.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Severity;
///
/// let s: Severity = serde_yaml::from_str("error").unwrap();
/// assert_eq!(s, Severity::Error);
/// let s: Severity = serde_yaml::from_str("SOMETHING_NEW").unwrap();
/// assert_eq!(s, Severity::Warning);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Definite security defect or crash; must be fixed before merge.
    Error,
    /// Probable issue that warrants review.
    Warning,
    /// Informational note; not necessarily a defect.
    Info,
}

impl Severity {
    fn from_str_lenient(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "ERROR" | "CRITICAL" | "HIGH" => Severity::Error,
            "WARNING" | "MEDIUM" => Severity::Warning,
            "INFO" | "LOW" | "INVENTORY" | "EXPERIMENT" => Severity::Info,
            _ => Severity::Warning,
        }
    }
}

impl<'de> Deserialize<'de> for Severity {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_lenient(d, Severity::from_str_lenient, || Severity::Warning)
    }
}

// ---------------------------------------------------------------------------
// Confidence
// ---------------------------------------------------------------------------

/// Confidence level indicating how certain the rule author is that a match
/// represents a true positive.
///
/// Deserialization is case-insensitive; unrecognised values become
/// [`Confidence::Unknown`] rather than failing the parse.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Confidence;
///
/// let c: Confidence = serde_yaml::from_str("high").unwrap();
/// assert_eq!(c, Confidence::High);
/// let c: Confidence = serde_yaml::from_str("certain").unwrap();
/// assert_eq!(c, Confidence::Unknown);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    /// Rule has a low false-positive rate on the target codebase.
    High,
    /// Rule has a moderate false-positive rate.
    Medium,
    /// Rule is heuristic and may produce many false positives.
    Low,
    /// Unknown or unspecified confidence.
    Unknown,
}

impl Confidence {
    fn from_str_lenient(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "HIGH" => Confidence::High,
            "MEDIUM" => Confidence::Medium,
            "LOW" => Confidence::Low,
            _ => Confidence::Unknown,
        }
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_lenient(d, Confidence::from_str_lenient, || Confidence::Unknown)
    }
}

// ---------------------------------------------------------------------------
// Likelihood
// ---------------------------------------------------------------------------

/// Likelihood that a weakness flagged by a rule is exploitable in practice
/// (Semgrep `metadata.likelihood`).
///
/// Deserialization is case-insensitive; unrecognised values become
/// [`Likelihood::Unknown`] rather than failing the parse.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Likelihood;
///
/// let l: Likelihood = serde_yaml::from_str("Medium").unwrap();
/// assert_eq!(l, Likelihood::Medium);
/// let l: Likelihood = serde_yaml::from_str("bogus").unwrap();
/// assert_eq!(l, Likelihood::Unknown);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Likelihood {
    /// Exploitation is likely.
    High,
    /// Exploitation is plausible.
    Medium,
    /// Exploitation is unlikely.
    Low,
    /// Unknown or unspecified likelihood.
    Unknown,
}

impl Likelihood {
    fn from_str_lenient(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "HIGH" => Likelihood::High,
            "MEDIUM" => Likelihood::Medium,
            "LOW" => Likelihood::Low,
            _ => Likelihood::Unknown,
        }
    }
}

impl<'de> Deserialize<'de> for Likelihood {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_lenient(d, Likelihood::from_str_lenient, || Likelihood::Unknown)
    }
}

// ---------------------------------------------------------------------------
// Impact
// ---------------------------------------------------------------------------

/// Impact of a successfully exploited weakness flagged by a rule
/// (Semgrep `metadata.impact`).
///
/// Deserialization is case-insensitive; unrecognised values become
/// [`Impact::Unknown`] rather than failing the parse.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Impact;
///
/// let i: Impact = serde_yaml::from_str("LOW").unwrap();
/// assert_eq!(i, Impact::Low);
/// let i: Impact = serde_yaml::from_str("catastrophic").unwrap();
/// assert_eq!(i, Impact::Unknown);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Impact {
    /// Severe consequences.
    High,
    /// Moderate consequences.
    Medium,
    /// Minor consequences.
    Low,
    /// Unknown or unspecified impact.
    Unknown,
}

impl Impact {
    fn from_str_lenient(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "HIGH" => Impact::High,
            "MEDIUM" => Impact::Medium,
            "LOW" => Impact::Low,
            _ => Impact::Unknown,
        }
    }
}

impl<'de> Deserialize<'de> for Impact {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_lenient(d, Impact::from_str_lenient, || Impact::Unknown)
    }
}

// ---------------------------------------------------------------------------
// Category
// ---------------------------------------------------------------------------

/// Broad category for a SAST rule.
///
/// Deserialization is case-insensitive and accepts `best-practice`,
/// `best_practice`, and `bestpractice`. Unrecognised values (including the
/// legacy spelling `other`) become [`Category::Unknown`] rather than failing
/// the parse.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::Category;
///
/// let c: Category = serde_yaml::from_str("Best-Practice").unwrap();
/// assert_eq!(c, Category::BestPractice);
/// let c: Category = serde_yaml::from_str("other").unwrap();
/// assert_eq!(c, Category::Unknown);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// Security-focused rule.
    Security,
    /// Correctness rule (logic errors, misuse of APIs).
    Correctness,
    /// Performance rule.
    Performance,
    /// Best-practice or style rule.
    #[serde(rename = "best-practice")]
    BestPractice,
    /// Maintainability rule.
    Maintainability,
    /// Portability rule.
    Portability,
    /// Uncategorised or unrecognised category (formerly `Other`).
    Unknown,
}

impl Category {
    fn from_str_lenient(s: &str) -> Self {
        match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "security" => Category::Security,
            "correctness" => Category::Correctness,
            "performance" => Category::Performance,
            "best-practice" | "bestpractice" => Category::BestPractice,
            "maintainability" => Category::Maintainability,
            "portability" => Category::Portability,
            _ => Category::Unknown,
        }
    }
}

impl<'de> Deserialize<'de> for Category {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_lenient(d, Category::from_str_lenient, || Category::Unknown)
    }
}

// ---------------------------------------------------------------------------
// RuleMetadata
// ---------------------------------------------------------------------------

/// Deserialize `null | string | [string, ...]` into `Option<Vec<String>>`.
///
/// Used by `RuleMetadata` so that the public field type stays
/// `Option<Vec<String>>` for downstream consumers while the YAML may use
/// either the scalar or the list form.
fn deserialize_opt_string_or_vec<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<StringOrVec>::deserialize(d)?.map(|s| s.0))
}

/// Optional structured metadata attached to a SAST rule.
///
/// All fields are optional; rules that omit metadata entirely set this to
/// `None` in [`crate::scanner::sast::rule::ir::RuleIr`].
///
/// `technology`, `cwe`, `owasp`, and `references` accept either a single
/// string or a list of strings in YAML and are always exposed as
/// `Option<Vec<String>>`. The enum fields (`category`, `confidence`,
/// `likelihood`, `impact`) are case-insensitive and fall back to their
/// `Unknown` variant on unrecognised input; metadata can never fail a rule
/// parse because of an unexpected enum value.
///
/// The `Default` implementation produces a `RuleMetadata` with all fields
/// set to `None`, representing a rule with no declared metadata.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::rule::metadata::RuleMetadata;
///
/// let m: RuleMetadata = serde_yaml::from_str("cwe: CWE-327\nowasp: [A02:2021]").unwrap();
/// assert_eq!(m.cwe, Some(vec!["CWE-327".to_string()]));
/// assert_eq!(m.owasp, Some(vec!["A02:2021".to_string()]));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetadata {
    /// Free-text description of what the rule detects.
    #[serde(default)]
    pub description: Option<String>,

    /// Broad category of the rule (security, correctness, etc.).
    #[serde(default)]
    pub category: Option<Category>,

    /// Confidence level assigned by the rule author.
    #[serde(default)]
    pub confidence: Option<Confidence>,

    /// Likelihood that the flagged weakness is exploitable.
    #[serde(default)]
    pub likelihood: Option<Likelihood>,

    /// Impact if the flagged weakness is exploited.
    #[serde(default)]
    pub impact: Option<Impact>,

    /// Affected technology stacks (e.g. `["rust", "tokio"]`).
    #[serde(default, deserialize_with = "deserialize_opt_string_or_vec")]
    pub technology: Option<Vec<String>>,

    /// CWE identifiers (e.g. `["CWE-327"]`).
    #[serde(default, deserialize_with = "deserialize_opt_string_or_vec")]
    pub cwe: Option<Vec<String>>,

    /// OWASP identifiers (e.g. `["A02:2021"]`).
    #[serde(default, deserialize_with = "deserialize_opt_string_or_vec")]
    pub owasp: Option<Vec<String>>,

    /// External references (URLs to advisories, documentation, etc.).
    #[serde(default, deserialize_with = "deserialize_opt_string_or_vec")]
    pub references: Option<Vec<String>>,

    /// SPDX license expression for the rule source.
    #[serde(default)]
    pub license: Option<String>,

    /// URL of the upstream rule this rule was derived from (provenance).
    #[serde(default, rename = "source-rule-url")]
    pub source_rule_url: Option<String>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_severity_equality_same_variant() {
        assert_eq!(Severity::Warning, Severity::Warning);
    }

    #[test]
    fn test_severity_inequality_different_variants() {
        assert_ne!(Severity::Error, Severity::Info);
    }

    #[test]
    fn test_severity_clone_produces_equal_value() {
        let s = Severity::Error;
        assert_eq!(s.clone(), Severity::Error);
    }

    #[test]
    fn test_confidence_unknown_variant_exists() {
        let c = Confidence::Unknown;
        assert_eq!(c, Confidence::Unknown);
    }

    #[test]
    fn test_rule_metadata_all_none_is_default_constructible() {
        let m = RuleMetadata::default();
        assert!(m.description.is_none());
        assert!(m.likelihood.is_none());
        assert!(m.impact.is_none());
        assert!(m.source_rule_url.is_none());
    }

    #[test]
    fn test_rule_metadata_with_fields_is_accessible() {
        let m = RuleMetadata {
            description: Some("detects weak RSA keys".to_string()),
            category: Some(Category::Security),
            confidence: Some(Confidence::High),
            technology: Some(vec!["rust".to_string()]),
            cwe: Some(vec!["CWE-327".to_string()]),
            owasp: Some(vec!["A02:2021".to_string()]),
            license: Some("Apache-2.0".to_string()),
            ..RuleMetadata::default()
        };
        assert_eq!(m.description.as_deref(), Some("detects weak RSA keys"));
        assert_eq!(m.category, Some(Category::Security));
        assert_eq!(m.confidence, Some(Confidence::High));
    }

    fn parse_meta(yaml: &str) -> RuleMetadata {
        // SAFETY: test-only helper; failure means the test YAML is invalid.
        serde_yaml::from_str(yaml).expect("metadata YAML must parse")
    }

    #[test]
    fn test_rule_metadata_cwe_string_form_parses_to_single_element_vec() {
        let m = parse_meta("cwe: \"CWE-327\"");
        assert_eq!(m.cwe, Some(vec!["CWE-327".to_string()]));
    }

    #[test]
    fn test_rule_metadata_cwe_list_form_parses_to_vec() {
        let m = parse_meta("cwe:\n  - CWE-327\n  - CWE-326");
        assert_eq!(
            m.cwe,
            Some(vec!["CWE-327".to_string(), "CWE-326".to_string()])
        );
    }

    #[test]
    fn test_rule_metadata_owasp_references_technology_accept_string_or_list() {
        let m = parse_meta(
            "owasp: A02:2021\nreferences: https://example.com/a\ntechnology: [rust, tokio]",
        );
        assert_eq!(m.owasp, Some(vec!["A02:2021".to_string()]));
        assert_eq!(
            m.references,
            Some(vec!["https://example.com/a".to_string()])
        );
        assert_eq!(
            m.technology,
            Some(vec!["rust".to_string(), "tokio".to_string()])
        );
        let m2 = parse_meta("owasp: [A01:2021, A02:2021]\nreferences: [a, b]\ntechnology: rust");
        assert_eq!(m2.owasp.map(|v| v.len()), Some(2));
        assert_eq!(m2.references.map(|v| v.len()), Some(2));
        assert_eq!(m2.technology, Some(vec!["rust".to_string()]));
    }

    #[test]
    fn test_rule_metadata_missing_and_null_vec_fields_are_none() {
        let m = parse_meta("description: x");
        assert!(m.cwe.is_none());
        let m = parse_meta("cwe: null");
        assert!(m.cwe.is_none());
    }

    #[test]
    fn test_rule_metadata_unknown_confidence_does_not_fail_parse() {
        let m = parse_meta("confidence: CERTAIN");
        assert_eq!(m.confidence, Some(Confidence::Unknown));
    }

    #[test]
    fn test_rule_metadata_confidence_is_case_insensitive() {
        assert_eq!(
            parse_meta("confidence: high").confidence,
            Some(Confidence::High)
        );
        assert_eq!(
            parse_meta("confidence: Medium").confidence,
            Some(Confidence::Medium)
        );
        assert_eq!(
            parse_meta("confidence: LOW").confidence,
            Some(Confidence::Low)
        );
    }

    #[test]
    fn test_rule_metadata_unknown_category_does_not_fail_parse() {
        assert_eq!(
            parse_meta("category: audit").category,
            Some(Category::Unknown)
        );
        assert_eq!(
            parse_meta("category: other").category,
            Some(Category::Unknown)
        );
    }

    #[test]
    fn test_rule_metadata_category_known_values_parse() {
        assert_eq!(
            parse_meta("category: Security").category,
            Some(Category::Security)
        );
        assert_eq!(
            parse_meta("category: best-practice").category,
            Some(Category::BestPractice)
        );
        assert_eq!(
            parse_meta("category: best_practice").category,
            Some(Category::BestPractice)
        );
    }

    #[test]
    fn test_rule_metadata_likelihood_and_impact_parse_case_insensitively() {
        let m = parse_meta("likelihood: high\nimpact: Medium");
        assert_eq!(m.likelihood, Some(Likelihood::High));
        assert_eq!(m.impact, Some(Impact::Medium));
    }

    #[test]
    fn test_rule_metadata_unknown_likelihood_and_impact_do_not_fail_parse() {
        let m = parse_meta("likelihood: maybe\nimpact: 7");
        assert_eq!(m.likelihood, Some(Likelihood::Unknown));
        assert_eq!(m.impact, Some(Impact::Unknown));
    }

    #[test]
    fn test_rule_metadata_non_string_enum_values_map_to_unknown() {
        let m = parse_meta("confidence: [a, b]\ncategory: {x: y}");
        assert_eq!(m.confidence, Some(Confidence::Unknown));
        assert_eq!(m.category, Some(Category::Unknown));
    }

    #[test]
    fn test_rule_metadata_source_rule_url_and_license_parse() {
        let m = parse_meta("source-rule-url: https://example.com/rule\nlicense: Apache-2.0");
        assert_eq!(
            m.source_rule_url.as_deref(),
            Some("https://example.com/rule")
        );
        assert_eq!(m.license.as_deref(), Some("Apache-2.0"));
    }

    #[test]
    fn test_severity_unknown_string_falls_back_to_warning() {
        let s: Severity = serde_yaml::from_str("SOMETHING_NEW").expect("must not fail");
        assert_eq!(s, Severity::Warning);
    }

    #[test]
    fn test_severity_extended_vocabulary_is_folded() {
        let p = |y: &str| -> Severity { serde_yaml::from_str(y).expect("must parse") };
        assert_eq!(p("error"), Severity::Error);
        assert_eq!(p("CRITICAL"), Severity::Error);
        assert_eq!(p("High"), Severity::Error);
        assert_eq!(p("WARNING"), Severity::Warning);
        assert_eq!(p("MEDIUM"), Severity::Warning);
        assert_eq!(p("INFO"), Severity::Info);
        assert_eq!(p("low"), Severity::Info);
    }

    #[test]
    fn test_severity_non_string_value_falls_back_to_warning() {
        let s: Severity = serde_yaml::from_str("42").expect("must not fail");
        assert_eq!(s, Severity::Warning);
    }

    #[test]
    fn test_severity_serializes_uppercase() {
        let y = serde_yaml::to_string(&Severity::Error).expect("serialize");
        assert_eq!(y.trim(), "ERROR");
    }
}
