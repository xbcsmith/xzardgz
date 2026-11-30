//! Fixture-driven tests for every embedded (builtin) SAST rule.
//!
//! For each rule returned by `embedded_rules()` this suite asserts that:
//!
//! 1. the YAML parses and every rule in it compiles (no `Skipped` outcome and
//!    no parse error);
//! 2. a `<stem>_positive.rs` and a `<stem>_negative.rs` fixture exist under
//!    `testdata/sast/builtin/`;
//! 3. scanning a directory that contains only the positive fixture yields at
//!    least one match for that rule, and scanning only the negative fixture
//!    yields none;
//! 4. no fixture file lacks a corresponding rule.
//!
//! The fixture stem is the YAML file stem with a leading `rust_` or `regex_`
//! removed and then one trailing `_cipher`, `_mode`, or `_usage` removed
//! (for example `rust_md5_usage.yaml` maps to `md5`).

use std::fs;
use std::path::{Path, PathBuf};

use xzardgz::scanner::sast::SastEngine;
use xzardgz::scanner::sast::config::SastEngineConfig;
use xzardgz::scanner::sast::embedded::embedded_rules;
use xzardgz::scanner::sast::rule::ir::{CompileOutcome, RuleIr};
use xzardgz::scanner::sast::rule::parse::parse_and_compile;

/// Rules that are known to fail their fixtures because of an engine
/// limitation, as `(rule_id, reason)`. Every entry must carry a justification.
///
/// This list is intentionally empty: all builtin rules pass their fixtures.
const ENGINE_LIMITATION_ALLOWLIST: &[(&str, &str)] = &[];

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/sast/builtin")
}

/// Derive the fixture stem from an embedded key such as
/// `builtin:crypto/rust_md5_usage.yaml`.
fn fixture_stem(key: &str) -> String {
    let file = key.rsplit('/').next().unwrap_or(key);
    let stem = file.strip_suffix(".yaml").unwrap_or(file);
    let stem = stem
        .strip_prefix("rust_")
        .or_else(|| stem.strip_prefix("regex_"))
        .unwrap_or(stem);
    for suffix in ["_cipher", "_mode", "_usage"] {
        if let Some(s) = stem.strip_suffix(suffix) {
            return s.to_string();
        }
    }
    stem.to_string()
}

/// Compile every rule in `yaml`, panicking on any skip or error.
fn compile_all(key: &str, yaml: &str) -> Vec<RuleIr> {
    let outcomes =
        parse_and_compile(yaml).unwrap_or_else(|e| panic!("{key}: YAML parse failed: {e}"));
    assert!(!outcomes.is_empty(), "{key}: produced no rules");
    let mut rules = Vec::new();
    for outcome in outcomes {
        match outcome {
            Ok(CompileOutcome::Compiled(ir)) => rules.push(ir),
            Ok(CompileOutcome::Skipped { rule_id, reasons }) => {
                panic!("{key}: rule {rule_id} was skipped/gated: {reasons:?}")
            }
            Err(e) => panic!("{key}: rule failed to compile: {e}"),
        }
    }
    rules
}

/// Scan a temporary tree holding only `fixture` and return the match count
/// for `rule`.
fn match_count(rule: &RuleIr, fixture: &Path) -> usize {
    let tmp = tempfile::tempdir().expect("tempdir must be creatable");
    let dir = tmp.path().join("src");
    fs::create_dir_all(&dir).expect("create src dir");
    let dest = dir.join(fixture.file_name().expect("fixture has a file name"));
    fs::copy(fixture, &dest).expect("copy fixture");

    let mut engine = SastEngine::new(SastEngineConfig::new()).expect("engine must build");
    engine
        .with_rules(vec![rule.clone()])
        .expect("with_rules must succeed");
    let report = engine.scan(tmp.path()).expect("scan must succeed");
    assert!(
        report.skipped_rules.is_empty(),
        "rule {} was skipped at scan time: {:?}",
        rule.id,
        report.skipped_rules
    );
    report
        .matches
        .iter()
        .filter(|m| m.rule_id == rule.id)
        .count()
}

fn allowlisted(rule_id: &str) -> Option<&'static str> {
    ENGINE_LIMITATION_ALLOWLIST
        .iter()
        .find(|(id, _)| *id == rule_id)
        .map(|(_, reason)| *reason)
}

#[test]
fn test_embedded_rules_all_compile_without_skips() {
    for (key, yaml) in embedded_rules() {
        let rules = compile_all(key, yaml);
        for r in &rules {
            let meta = r
                .metadata
                .as_ref()
                .unwrap_or_else(|| panic!("{key}: rule {} has no metadata", r.id));
            assert_eq!(
                meta.license.as_deref(),
                Some("Apache-2.0"),
                "{key}: licence"
            );
            assert!(
                meta.source_rule_url.is_some(),
                "{key}: source-rule-url missing"
            );
        }
    }
}

#[test]
fn test_embedded_rules_every_rule_has_positive_and_negative_fixture() {
    let dir = fixture_dir();
    let mut missing = Vec::new();
    for key in embedded_rules().keys() {
        let stem = fixture_stem(key);
        for kind in ["positive", "negative"] {
            let p = dir.join(format!("{stem}_{kind}.rs"));
            if !p.is_file() {
                missing.push(format!("{key}: expected {}", p.display()));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "rules lacking fixtures:\n{}",
        missing.join("\n")
    );
}

#[test]
fn test_fixture_directory_has_no_orphan_fixtures() {
    let stems: Vec<String> = embedded_rules().keys().map(|k| fixture_stem(k)).collect();
    let mut orphans = Vec::new();
    for entry in fs::read_dir(fixture_dir()).expect("fixture dir must exist") {
        let name = entry
            .expect("dir entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        let base = name
            .strip_suffix("_positive.rs")
            .or_else(|| name.strip_suffix("_negative.rs"));
        match base {
            Some(b) if stems.iter().any(|s| s == b) => {}
            _ => orphans.push(name),
        }
    }
    assert!(orphans.is_empty(), "orphan fixtures: {orphans:?}");
}

#[test]
fn test_embedded_rules_positive_fixture_matches_and_negative_does_not() {
    let dir = fixture_dir();
    let mut failures = Vec::new();
    for (key, yaml) in embedded_rules() {
        let stem = fixture_stem(key);
        for rule in compile_all(key, yaml) {
            if let Some(reason) = allowlisted(&rule.id) {
                eprintln!("allowlisted {}: {reason}", rule.id);
                continue;
            }
            let pos = match_count(&rule, &dir.join(format!("{stem}_positive.rs")));
            if pos == 0 {
                failures.push(format!("{}: positive fixture produced no match", rule.id));
            }
            let neg = match_count(&rule, &dir.join(format!("{stem}_negative.rs")));
            if neg != 0 {
                failures.push(format!(
                    "{}: negative fixture produced {neg} match(es)",
                    rule.id
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "fixture failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn test_engine_limitation_allowlist_entries_are_justified_and_known_rules() {
    let ids: Vec<String> = embedded_rules()
        .iter()
        .flat_map(|(k, y)| compile_all(k, y))
        .map(|r| r.id)
        .collect();
    for (id, reason) in ENGINE_LIMITATION_ALLOWLIST {
        assert!(
            ids.iter().any(|i| i == id),
            "allowlist names unknown rule {id}"
        );
        assert!(reason.len() > 20, "allowlist reason for {id} is too terse");
    }
}
