//! Ruleset acquisition and licence policy for the SAST scanner.
//!
//! # Sub-modules
//!
//! | Module     | Purpose                                                          |
//! |------------|------------------------------------------------------------------|
//! | `error`    | [`AcquisitionError`], the single typed error of this layer       |
//! | `license`  | [`license::LicenseClass`], classification, divergence detection  |
//! | `manifest` | [`manifest::BundleManifest`], the post-fetch cache record        |
//! | `source`   | [`source::RulesetSource`] acquisition modes, [`source::Sha256Digest`] |
//! | `sources`  | [`SourcesManifest`] and [`RulesetSourceEntry`] parsing/validation |
//! | `fetch`    | the [`fetch::Fetcher`] network boundary, libgit2 and HTTP impls |
//! | `bundle`   | subdir resolution, symlink policy, rule counting, staging        |
//! | `cache`    | content-addressed cache and the `latest.yaml` pointer            |
//! | `sync`     | the sync pipeline behind `xzardgz ruleset sync`                  |
//! | `assess`   | rule census for `xzardgz ruleset assess`                         |
//! | `testing`  | local git repository builder for tests                           |
//!
//! # Component-boundary contract
//!
//! This module operates only on bytes, paths, `serde_yaml::Value`, and its own
//! types. It must never import anything from the scanner crate module; the
//! scanner reads the cache layout independently. A unit test in this file
//! walks every source file here and fails on a violation.
//!
//! # Network contract
//!
//! The network is touched only through [`fetch::Fetcher`], and only by
//! explicit `ruleset sync`, `ruleset assess`, or `ruleset doctor`
//! invocations; scanning never fetches.

pub mod assess;
pub mod bundle;
pub mod cache;
pub mod error;
pub mod fetch;
pub mod license;
pub mod manifest;
pub mod source;
pub mod sources;
pub mod sync;
pub mod testing;

pub use error::AcquisitionError;
pub use sources::{RulesetSourceEntry, SourcesManifest};

use std::path::Path;

use crate::error::{PipelineError, Result};

/// Load a sources manifest from a YAML file on disk.
///
/// This is a wrapper around [`sources::load_sources_manifest`] that converts
/// [`AcquisitionError`] into [`PipelineError::Sast`] so that
/// `commands::ruleset` can use `crate::error::Result`.
///
/// # Arguments
///
/// * `path` - Filesystem path to the sources manifest YAML file.
///
/// # Errors
///
/// Returns [`PipelineError::Sast`] if the file cannot be read, a source id is
/// not a string, or the YAML is malformed.
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use xzardgz::clients::rulesets::load_manifest;
///
/// let manifest = load_manifest(Path::new("sources.yaml")).unwrap();
/// println!("loaded {} sources", manifest.len());
/// ```
pub fn load_manifest(path: &Path) -> Result<SourcesManifest> {
    sources::load_sources_manifest(path).map_err(|e| PipelineError::Sast(e.to_string()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_sources_yaml(enabled: bool) -> NamedTempFile {
        let yaml = format!(
            "example:\n  description: \"Example rules\"\n  repository_url: \"https://github.com/example/rules\"\n  repository_branch: \"main\"\n  author: \"Example\"\n  license: \"MIT\"\n  enabled: {enabled}\n"
        );
        let mut f = NamedTempFile::new()
            // SAFETY: test setup; failure is unrecoverable.
            .expect("tempfile creation must succeed");
        f.write_all(yaml.as_bytes())
            .expect("write to tempfile must succeed");
        f
    }

    #[test]
    fn test_load_manifest_with_valid_yaml_returns_sources() {
        let f = write_sources_yaml(false);
        let manifest = load_manifest(f.path()).expect("load_manifest must succeed");
        assert!(manifest.contains_key("example"));
        assert_eq!(manifest["example"].license.as_deref(), Some("MIT"));
    }

    #[test]
    fn test_load_manifest_with_missing_file_returns_error() {
        let result = load_manifest(Path::new(
            "/tmp/xzardgz_test_nonexistent_manifest_8675309.yaml",
        ));
        assert!(result.is_err(), "missing file must return an error");
    }

    #[test]
    fn test_load_manifest_with_unquoted_hex_key_returns_error_naming_the_key() {
        let mut f = NamedTempFile::new().expect("tempfile");
        f.write_all(b"0xdea:\n  repository_url: https://example.com\n")
            .expect("write");
        let err = load_manifest(f.path()).expect_err("must fail").to_string();
        assert!(err.contains("3562") || err.contains("0xdea"), "got: {err}");
    }

    /// Charter test: no source file in this module may reference the scanner.
    ///
    /// The needles are assembled at run time so that this file does not
    /// itself contain the forbidden text.
    #[test]
    fn test_charter_no_file_in_rulesets_imports_the_scanner() {
        let needles = [
            ["scanner", "::", "sast"].concat(),
            ["crate", "::", "scanner"].concat(),
            ["super", "::", "super", "::", "scanner"].concat(),
        ];
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/clients/rulesets");
        let mut checked = 0usize;
        for entry in walkdir::WalkDir::new(&dir) {
            let entry = entry.expect("walk");
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(path).expect("read source");
            for needle in &needles {
                assert!(
                    !text.contains(needle.as_str()),
                    "{} must not reference '{needle}'",
                    path.display()
                );
            }
            checked += 1;
        }
        assert!(
            checked >= 10,
            "charter test must scan the module; scanned {checked}"
        );
    }
}
