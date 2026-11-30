//! Architectural boundary tests for the SAST engine (plan Phase 1.2).
//!
//! The engine (`src/scanner/sast/`) must stay free of network, git, tool,
//! plugin and ruleset-client dependencies. The ruleset client
//! (`src/clients/rulesets/`) must not depend on the engine, and the SAST tool
//! and plugin must not reach into the client directly.
//!
//! The checks scan source text. Comment lines are ignored, and only code
//! references are flagged: `use` statements, fully-qualified `crate::` paths,
//! `extern crate`, and `reqwest::` / `git2::` paths outside string literals.
//! Rule ids and YAML strings such as `reqwest` inside embedded rule text are
//! therefore allowed.

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

/// Crate-root-relative path helper.
fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

/// Collect every `.rs` file under `rel` (a file or directory).
fn rust_files(rel: &str) -> Vec<PathBuf> {
    let root = repo_path(rel);
    if root.is_file() {
        return vec![root];
    }
    WalkDir::new(&root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("rs"))
        .collect()
}

/// Return the non-comment code lines of `src` with 1-based line numbers.
///
/// Lines whose first non-blank characters are `//` (including `///` and
/// `//!`) or that are block-comment bodies are dropped; a trailing `//`
/// comment is removed when no string literal opens before it.
fn code_lines(src: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
            continue;
        }
        let code = match t.find("//") {
            Some(pos) if !t[..pos].contains('"') => t[..pos].trim_end(),
            _ => t,
        };
        out.push((idx + 1, code.to_string()));
    }
    out
}

/// True if `haystack` contains `word` delimited by non-identifier characters.
fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let i = start + pos;
        let j = i + word.len();
        let before_ok = i == 0 || !is_ident(bytes[i - 1]);
        let after_ok = j >= bytes.len() || !is_ident(bytes[j]);
        if before_ok && after_ok {
            return true;
        }
        start = i + 1;
    }
    false
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Join multi-line `use` statements and `extern crate` items into single
/// strings paired with their starting line number.
fn use_statements(lines: &[(usize, String)]) -> Vec<(usize, String)> {
    let mut stmts = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (n, line) in lines {
        match current.as_mut() {
            Some((_, buf)) => {
                buf.push(' ');
                buf.push_str(line);
            }
            None => {
                let t = line.trim_start();
                let t = t
                    .strip_prefix("pub(crate) ")
                    .or_else(|| t.strip_prefix("pub(super) "))
                    .or_else(|| t.strip_prefix("pub "))
                    .unwrap_or(t);
                if t.starts_with("use ") || t.starts_with("extern crate ") {
                    current = Some((*n, line.clone()));
                }
            }
        }
        if let Some((_, buf)) = &current
            && buf.contains(';')
            && let Some(done) = current.take()
        {
            stmts.push(done);
        }
    }
    stmts
}

/// Violations for engine source: forbidden dependencies in code.
fn engine_violations(src: &str) -> Vec<(usize, String)> {
    const FORBIDDEN_WORDS: [&str; 5] = ["clients", "tools", "plugins", "reqwest", "git2"];
    const FORBIDDEN_PATHS: [&str; 3] = ["crate::clients", "crate::tools", "crate::plugins"];
    let lines = code_lines(src);
    let mut found = Vec::new();

    for (n, stmt) in use_statements(&lines) {
        if FORBIDDEN_WORDS.iter().any(|w| contains_word(&stmt, w)) {
            found.push((n, stmt));
        }
    }
    for (n, line) in &lines {
        let has_string = line.contains('"');
        let forbidden_path = FORBIDDEN_PATHS.iter().any(|p| line.contains(p));
        let network_path = line.contains("reqwest::") || line.contains("git2::");
        if !has_string && (forbidden_path || network_path) {
            found.push((*n, line.clone()));
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Violations for client source: any reference to the SAST engine.
fn client_violations(src: &str) -> Vec<(usize, String)> {
    code_lines(src)
        .into_iter()
        .filter(|(_, l)| l.contains("crate::scanner") || l.contains("scanner::sast"))
        .collect()
}

/// Violations for tool/plugin source: any reference to the ruleset client.
fn client_reference_violations(src: &str) -> Vec<(usize, String)> {
    code_lines(src)
        .into_iter()
        .filter(|(_, l)| l.contains("crate::clients"))
        .collect()
}

fn assert_no_violations(rel: &str, check: fn(&str) -> Vec<(usize, String)>, what: &str) -> usize {
    let files = rust_files(rel);
    let mut failures = Vec::new();
    for file in &files {
        let src = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", file.display()));
        for (n, line) in check(&src) {
            failures.push(format!("{}:{n}: {line}", file.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "{what} boundary violations:\n{}",
        failures.join("\n")
    );
    files.len()
}

#[test]
fn test_sast_engine_has_no_forbidden_dependencies() {
    let n = assert_no_violations("src/scanner/sast", engine_violations, "SAST engine");
    assert!(n > 10, "expected to scan the engine tree, found {n} files");
}

#[test]
fn test_ruleset_client_does_not_depend_on_sast_engine() {
    let n = assert_no_violations(
        "src/clients/rulesets",
        client_violations,
        "ruleset client -> engine",
    );
    assert!(n >= 5, "expected to scan the client tree, found {n} files");
}

#[test]
fn test_sast_tool_does_not_reference_ruleset_client() {
    let n = assert_no_violations(
        "src/tools/sast_tool.rs",
        client_reference_violations,
        "sast tool -> client",
    );
    assert_eq!(n, 1);
}

#[test]
fn test_sast_scan_plugin_does_not_reference_ruleset_client() {
    let n = assert_no_violations(
        "src/plugins/sast_scan",
        client_reference_violations,
        "sast_scan plugin -> client",
    );
    assert!(n >= 3, "expected to scan the plugin tree, found {n} files");
}

// ---------------------------------------------------------------------------
// Checker self-tests: comments and strings must not trip the rule.
// ---------------------------------------------------------------------------

#[test]
fn test_engine_violations_comment_mentions_do_not_trip() {
    let src = "//! uses crate::clients in docs\n/// see reqwest and git2\n// use crate::tools::x;\nfn f() {} // crate::plugins\n";
    assert!(engine_violations(src).is_empty());
}

#[test]
fn test_engine_violations_string_literals_do_not_trip() {
    let src = "const S: &str = \"use reqwest; crate::clients\";\nconst R: &str = \"reqwest::Client::new()\";\n";
    assert!(engine_violations(src).is_empty());
}

#[test]
fn test_engine_violations_use_statements_trip() {
    for src in [
        "use crate::clients::rulesets::cache;\n",
        "use reqwest::Client;\n",
        "pub use git2::Repository;\n",
        "use crate::{\n    tools::Tool,\n    error::E,\n};\n",
        "use crate::plugins::registry;\n",
        "extern crate reqwest;\n",
    ] {
        assert!(!engine_violations(src).is_empty(), "must trip: {src}");
    }
}

#[test]
fn test_engine_violations_fully_qualified_paths_trip() {
    assert!(!engine_violations("let x = crate::clients::foo();\n").is_empty());
    assert!(!engine_violations("let c = reqwest::Client::new();\n").is_empty());
    assert!(!engine_violations("let r = git2::Repository::open(p);\n").is_empty());
}

#[test]
fn test_engine_violations_unrelated_use_statements_pass() {
    let src = "use std::path::PathBuf;\nuse crate::scanner::sast::error::SastError;\n";
    assert!(engine_violations(src).is_empty());
}

#[test]
fn test_client_violations_detects_engine_import_but_not_comments() {
    assert!(client_violations("// crate::scanner::sast\n//! scanner::sast\n").is_empty());
    assert!(!client_violations("use crate::scanner::sast::rule::ir::RuleIr;\n").is_empty());
}

// ---------------------------------------------------------------------------
// Cache layout compatibility between client writer and engine reader.
// ---------------------------------------------------------------------------

mod cache_layout {
    use xzardgz::clients::rulesets::manifest::BundleManifest;
    use xzardgz::scanner::sast::rule::resolve::{RulesetSkipReason, load_cached_ruleset};

    const RULE: &str = "rules:\n  - id: cached-rule\n    message: cached\n    languages:\n      - regex\n    severity: WARNING\n    pattern-regex: \"TODO\"\n";

    fn write_entry(root: &std::path::Path, manifest: &BundleManifest, commit: &str) {
        let dir = root.join(&manifest.source_id).join(commit);
        std::fs::create_dir_all(&dir).expect("create cache dir");
        let yaml = serde_yaml::to_string(manifest).expect("serialise manifest");
        std::fs::write(dir.join("bundle_manifest.yaml"), yaml).expect("write manifest");
        std::fs::write(dir.join("rule.yaml"), RULE).expect("write rule");
    }

    #[test]
    fn test_load_cached_ruleset_reads_manifest_written_by_client_allowed() {
        let root = tempfile::tempdir().expect("tempdir");
        let m = BundleManifest::new(
            "src-a",
            Some("c0ffee".to_string()),
            Some("MIT".to_string()),
            None,
            "digest",
            1,
            "2024-01-01T00:00:00Z",
        );
        assert!(m.allowed_by_policy);
        write_entry(root.path(), &m, "c0ffee");
        let out = load_cached_ruleset("src-a", "c0ffee", Some(root.path())).expect("load");
        assert!(out.skipped.is_empty(), "{:?}", out.skipped);
        assert_eq!(out.rules.len(), 1);
        assert_eq!(out.rules[0].namespaced_id, "src-a::cached-rule");
    }

    #[test]
    fn test_load_cached_ruleset_reads_manifest_written_by_client_denied() {
        let root = tempfile::tempdir().expect("tempdir");
        let m = BundleManifest::new(
            "src-b",
            Some("c0ffee".to_string()),
            Some("GPL-3.0".to_string()),
            None,
            "digest",
            1,
            "2024-01-01T00:00:00Z",
        );
        assert!(!m.allowed_by_policy);
        write_entry(root.path(), &m, "c0ffee");
        let out = load_cached_ruleset("src-b", "c0ffee", Some(root.path())).expect("load");
        assert!(out.rules.is_empty());
        assert!(matches!(
            out.skipped[0].reason,
            RulesetSkipReason::NotAllowedByPolicy { .. }
        ));
    }
}
