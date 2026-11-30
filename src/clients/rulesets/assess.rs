//! Rule census for `xzardgz ruleset assess`.
//!
//! The plan describes `assess` as running the Phase 1 rule parser and
//! reporting the supported/gated split. That parser lives in the scanner, and
//! this module must never import the scanner, so the census here is derived
//! purely from `serde_yaml::Value`: rule counts, a language histogram, the
//! `mode` histogram, and per-construct rule counts. The "likely supported"
//! versus "likely gated" split is an **approximation**: the authoritative gate
//! is the engine's compile step, which reports exact skip reasons for every
//! rule it cannot run.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::clients::rulesets::bundle::rule_items;

/// Languages the v1 engine is scoped to; used only for the approximate split.
pub const IN_SCOPE_LANGUAGES: &[&str] = &["rust", "regex", "generic"];

/// Rule keys whose presence is counted per rule.
const TRACKED_CONSTRUCTS: &[&str] = &[
    "pattern",
    "patterns",
    "pattern-either",
    "pattern-not",
    "pattern-inside",
    "pattern-not-inside",
    "pattern-regex",
    "pattern-not-regex",
    "metavariable-pattern",
    "metavariable-comparison",
    "metavariable-regex",
    "metavariable-analysis",
    "focus-metavariable",
    "pattern-sources",
    "pattern-sinks",
    "pattern-sanitizers",
    "pattern-propagators",
    "join",
    "fix",
    "fix-regex",
];

/// Result of [`census_dir`].
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::assess::census_value;
///
/// let doc: serde_yaml::Value = serde_yaml::from_str(
///     "rules:\n  - id: a\n    languages: [rust]\n    pattern: foo()\n",
/// ).unwrap();
/// let mut census = Default::default();
/// census_value(&doc, &mut census);
/// assert_eq!(census.rules, 1);
/// assert_eq!(census.likely_supported, 1);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Census {
    /// YAML files that contained at least one rule.
    pub rule_files: usize,
    /// YAML files that could not be parsed.
    pub unparseable_files: usize,
    /// Total rules (`id:` entries under `rules:`).
    pub rules: usize,
    /// Rules per declared language (a rule listing two languages counts in both).
    pub languages: BTreeMap<String, usize>,
    /// Rules per `mode` (`search` when unspecified, `taint`, `join`, ...).
    pub modes: BTreeMap<String, usize>,
    /// Rules using each tracked construct.
    pub constructs: BTreeMap<String, usize>,
    /// Rules in `mode: search` that target an in-scope language.
    pub likely_supported: usize,
    /// All other rules: out-of-scope language, or taint/join/extract mode.
    pub likely_gated: usize,
}

/// Fold one parsed rule document into `census`.
///
/// # Arguments
///
/// * `doc` - A parsed YAML document.
/// * `census` - Accumulator updated in place.
///
/// # Examples
///
/// See [`Census`].
pub fn census_value(doc: &serde_yaml::Value, census: &mut Census) {
    let mut any = false;
    for rule in rule_items(doc) {
        if !rule.get("id").is_some_and(serde_yaml::Value::is_string) {
            continue;
        }
        any = true;
        census.rules += 1;

        let langs: Vec<String> = rule
            .get("languages")
            .and_then(serde_yaml::Value::as_sequence)
            .map(|s| {
                s.iter()
                    .filter_map(|v| v.as_str())
                    .map(|l| l.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        for l in &langs {
            *census.languages.entry(l.clone()).or_default() += 1;
        }

        let mode = rule
            .get("mode")
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or("search")
            .to_lowercase();
        *census.modes.entry(mode.clone()).or_default() += 1;

        let mut found = std::collections::BTreeSet::new();
        collect_constructs(rule, &mut found);
        for c in found {
            *census.constructs.entry(c.to_string()).or_default() += 1;
        }

        let in_scope = langs
            .iter()
            .any(|l| IN_SCOPE_LANGUAGES.contains(&l.as_str()));
        if in_scope && mode == "search" {
            census.likely_supported += 1;
        } else {
            census.likely_gated += 1;
        }
    }
    if any {
        census.rule_files += 1;
    }
}

/// Collect tracked construct keys anywhere inside a rule value.
fn collect_constructs(v: &serde_yaml::Value, out: &mut std::collections::BTreeSet<&'static str>) {
    match v {
        serde_yaml::Value::Mapping(m) => {
            for (k, child) in m {
                if let Some(key) = k.as_str()
                    && let Some(tracked) = TRACKED_CONSTRUCTS.iter().find(|t| **t == key)
                {
                    out.insert(tracked);
                }
                collect_constructs(child, out);
            }
        }
        serde_yaml::Value::Sequence(s) => {
            for child in s {
                collect_constructs(child, out);
            }
        }
        _ => {}
    }
}

/// Build a [`Census`] over every `.yaml`/`.yml` file under `dir`.
///
/// Symlinks are not followed. Unparseable files are counted in
/// [`Census::unparseable_files`]; non-rule YAML files are ignored.
///
/// # Arguments
///
/// * `dir` - Directory to walk (typically a cached bundle directory).
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::assess::census_dir;
///
/// let census = census_dir(std::path::Path::new("/nonexistent/xzardgz-doc"));
/// assert_eq!(census.rules, 0);
/// ```
pub fn census_dir(dir: &Path) -> Census {
    let mut census = Census::default();
    for entry in WalkDir::new(dir).follow_links(false).sort_by_file_name() {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry.path().extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("yaml") | Some("yml")) {
            continue;
        }
        if entry.file_name() == "bundle_manifest.yaml" || entry.file_name() == "latest.yaml" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            census.unparseable_files += 1;
            continue;
        };
        match serde_yaml::from_str::<serde_yaml::Value>(&text) {
            Ok(doc) => census_value(&doc, &mut census),
            Err(_) => census.unparseable_files += 1,
        }
    }
    census
}

#[cfg(test)]
mod tests {
    use super::*;

    fn census_of(yaml: &str) -> Census {
        let doc: serde_yaml::Value = serde_yaml::from_str(yaml).expect("yaml");
        let mut c = Census::default();
        census_value(&doc, &mut c);
        c
    }

    #[test]
    fn test_census_value_counts_rules_languages_and_modes() {
        let c = census_of(
            "rules:\n  - id: a\n    languages: [rust, python]\n    pattern: x\n  - id: b\n    languages: [go]\n    mode: taint\n    pattern-sources: []\n",
        );
        assert_eq!(c.rules, 2);
        assert_eq!(c.languages["rust"], 1);
        assert_eq!(c.languages["python"], 1);
        assert_eq!(c.languages["go"], 1);
        assert_eq!(c.modes["search"], 1);
        assert_eq!(c.modes["taint"], 1);
        assert_eq!(c.constructs["pattern-sources"], 1);
    }

    #[test]
    fn test_census_value_splits_supported_and_gated_approximately() {
        let c = census_of(
            "rules:\n  - id: a\n    languages: [rust]\n    pattern: x\n  - id: b\n    languages: [rust]\n    mode: taint\n  - id: c\n    languages: [java]\n    pattern: y\n  - id: d\n    languages: [regex]\n    pattern-regex: z\n",
        );
        assert_eq!(c.likely_supported, 2);
        assert_eq!(c.likely_gated, 2);
    }

    #[test]
    fn test_census_value_counts_nested_constructs_once_per_rule() {
        let c = census_of(
            "rules:\n  - id: a\n    languages: [rust]\n    patterns:\n      - pattern-either:\n          - pattern: a\n          - pattern: b\n      - pattern-inside: fn $F() {...}\n      - pattern-inside: impl $T {...}\n",
        );
        assert_eq!(c.constructs["pattern-either"], 1);
        assert_eq!(
            c.constructs["pattern-inside"], 1,
            "once per rule, not per occurrence"
        );
        assert_eq!(c.constructs["pattern"], 1);
    }

    #[test]
    fn test_census_value_ignores_items_without_id() {
        let c = census_of("rules:\n  - languages: [rust]\n");
        assert_eq!(c.rules, 0);
        assert_eq!(c.rule_files, 0);
    }

    #[test]
    fn test_census_dir_walks_yaml_and_counts_unparseable() {
        // SAFETY: test setup; failure is unrecoverable.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.yaml"),
            "rules:\n  - id: a\n    languages: [rust]\n    pattern: x\n",
        )
        .expect("w");
        std::fs::write(dir.path().join("bad.yaml"), "rules: [unclosed\n").expect("w");
        std::fs::write(dir.path().join("bundle_manifest.yaml"), "source_id: s\n").expect("w");
        let c = census_dir(dir.path());
        assert_eq!(c.rules, 1);
        assert_eq!(c.rule_files, 1);
        assert_eq!(c.unparseable_files, 1);
    }
}
