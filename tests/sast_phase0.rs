//! Phase 0 SAST implementation tests.
//!
//! Validates the Phase 0 deliverables:
//! - Vendored JSON Schema files (CycloneDX 1.7 and SARIF 2.1.0) parse as valid
//!   JSON Schema documents.
//! - The `sast_corpus` helper behaves correctly with and without the
//!   `XZARDGZ_SEMGREP_RULES_DIR` environment variable.
//! - The dependency graph contains exactly one tree-sitter grammar crate
//!   (`tree-sitter-rust`), so no second grammar can be pulled in silently.
//! - The declared MSRV is `1.88.0` and the Dockerfile builder image is not older.

#[path = "helpers/sast_corpus.rs"]
mod sast_corpus;

#[cfg(test)]
mod schema_tests {
    /// Assert that the vendored CycloneDX 1.7 JSON Schema is well-formed and
    /// is a valid JSON Schema document according to the `jsonschema` crate.
    ///
    /// The schema contains external `$ref`s (`spdx.schema.json`,
    /// `jsf-0.82.schema.json`, `cryptography-defs.schema.json`) that are not
    /// vendored alongside it. `jsonschema::meta::validate` checks structural
    /// validity without resolving external references, which is the correct
    /// scope for this test.
    #[test]
    fn test_cyclonedx_schema_is_valid_json_schema() {
        let schema_str = include_str!("../testdata/cyclonedx/bom-1.7.schema.json");
        let schema_value: serde_json::Value = serde_json::from_str(schema_str)
            .expect("testdata/cyclonedx/bom-1.7.schema.json must be valid JSON");
        jsonschema::meta::validate(&schema_value).unwrap_or_else(|e| {
            panic!("testdata/cyclonedx/bom-1.7.schema.json must be a valid JSON Schema: {e}")
        });
    }

    /// Assert that the vendored SARIF 2.1.0 JSON Schema is well-formed and
    /// is a valid JSON Schema document according to the `jsonschema` crate.
    #[test]
    fn test_sarif_schema_is_valid_json_schema() {
        let schema_str = include_str!("../testdata/sarif/sarif-2.1.0.schema.json");
        let schema_value: serde_json::Value = serde_json::from_str(schema_str)
            .expect("testdata/sarif/sarif-2.1.0.schema.json must be valid JSON");
        jsonschema::meta::validate(&schema_value).unwrap_or_else(|e| {
            panic!("testdata/sarif/sarif-2.1.0.schema.json must be a valid JSON Schema: {e}")
        });
    }
}

#[cfg(test)]
mod dependency_and_msrv_tests {
    use std::path::PathBuf;

    fn repo_file(name: &str) -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} must be readable: {e}", path.display()))
    }

    /// Return every `[[package]]` name in a Cargo.lock that starts with
    /// `tree-sitter`, in file order.
    fn tree_sitter_packages(lock: &str) -> Vec<String> {
        lock.lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("name = \"")
                    .and_then(|r| r.strip_suffix('"'))
            })
            .filter(|n| n.starts_with("tree-sitter"))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn test_tree_sitter_packages_ignores_unrelated_names() {
        let lock = "name = \"serde\"\nname = \"tree-sitter\"\n  name = \"tree-sitter-rust\"\n";
        assert_eq!(
            tree_sitter_packages(lock),
            vec!["tree-sitter".to_string(), "tree-sitter-rust".to_string()]
        );
    }

    /// Exactly one tree-sitter grammar crate may be in the lock file. The core
    /// `tree-sitter` runtime and the `tree-sitter-language` ABI crate are not
    /// grammars and are allowed.
    #[test]
    fn test_cargo_lock_has_exactly_one_tree_sitter_grammar_crate() {
        let lock = repo_file("Cargo.lock");
        let grammars: Vec<String> = tree_sitter_packages(&lock)
            .into_iter()
            .filter(|n| n != "tree-sitter" && n != "tree-sitter-language")
            .collect();
        assert_eq!(
            grammars,
            vec!["tree-sitter-rust".to_string()],
            "exactly one grammar crate (tree-sitter-rust) is allowed"
        );
    }

    fn parse_version(v: &str) -> (u64, u64) {
        let mut it = v.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        (it.next().unwrap_or(0), it.next().unwrap_or(0))
    }

    #[test]
    fn test_cargo_toml_declares_msrv_1_88_0() {
        let manifest = repo_file("Cargo.toml");
        assert!(
            manifest
                .lines()
                .any(|l| l.trim().replace(' ', "") == "rust-version=\"1.88.0\""),
            "Cargo.toml must declare rust-version = \"1.88.0\""
        );
    }

    #[test]
    fn test_dockerfile_rust_base_image_is_at_least_msrv() {
        let dockerfile = repo_file("Dockerfile");
        let mut seen = 0;
        for line in dockerfile.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("FROM rust:") else {
                continue;
            };
            seen += 1;
            let tag = rest.split_whitespace().next().unwrap_or("");
            let version = tag.split('-').next().unwrap_or("");
            assert!(
                parse_version(version) >= (1, 88),
                "Dockerfile base image rust:{tag} is older than the 1.88 MSRV"
            );
        }
        assert!(
            seen > 0,
            "Dockerfile must pin a rust:<version> builder image"
        );
    }

    #[test]
    fn test_parse_version_orders_minor_versions_numerically() {
        assert!(parse_version("1.100") > parse_version("1.88"));
        assert!(parse_version("1.87") < (1, 88));
        assert_eq!(parse_version("1.88.0"), (1, 88));
    }
}
