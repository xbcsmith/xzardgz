//! Bundle manifest: the persistent record of a successful ruleset fetch.
//!
//! One [`BundleManifest`] is written per source after `xzardgz ruleset sync`.
//! It is used by the resolver to verify cache freshness and by the licence
//! policy enforcer to gate which rulesets may load.

use serde::{Deserialize, Serialize};

use crate::clients::rulesets::error::AcquisitionError;
use crate::clients::rulesets::license::{self, LicenseClass, LicenseDivergence};
use crate::clients::rulesets::sources::is_full_sha;

/// Persistent record written to the cache after every successful ruleset fetch.
///
/// One `BundleManifest` is stored per `(source_id, resolved_commit)` pair.
/// Consumers read this record to decide whether a re-fetch is necessary and
/// to verify that licence policy was checked at fetch time.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::manifest::BundleManifest;
/// use xzardgz::clients::rulesets::license::LicenseClass;
///
/// let m = BundleManifest::new(
///     "my-source",
///     None,
///     Some("MIT".to_string()),
///     None,
///     "deadbeef00112233",
///     42,
///     "2024-01-01T00:00:00Z",
/// );
/// assert_eq!(m.license_class, LicenseClass::Permissive);
/// assert!(m.allowed_by_policy);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BundleManifest {
    /// Identifier of the source as it appears in the sources manifest.
    pub source_id: String,

    /// Resolved pin: the 40-char git commit SHA for git sources, the 64-char
    /// SHA-256 content digest for url sources, `None` only for path sources.
    pub resolved_commit: Option<String>,

    /// Licence declared in the source entry (`metadata.license` field).
    pub declared_license: Option<String>,

    /// Licence observed in the fetched repository (`LICENSE` / `COPYING` file content).
    pub observed_license: Option<String>,

    /// Classification of the effective licence (`observed_license` takes precedence
    /// over `declared_license`; `Unknown` when both are absent).
    pub license_class: LicenseClass,

    /// SHA-256 hex digest of the fetched content tree.
    pub content_digest: String,

    /// Number of YAML rule files found in the fetched content.
    pub rule_count: usize,

    /// ISO-8601 UTC timestamp of this manifest creation.
    pub fetched_at: String,

    /// Whether the default licence policy allows this source to load.
    pub allowed_by_policy: bool,

    /// Acquisition mode that produced this bundle (`"git"` or `"url"`).
    ///
    /// Additive field. When present, [`BundleManifest::validate_pinned`]
    /// enforces the matching pin format. Absent in manifests written by
    /// earlier versions and for path sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<String>,

    /// Distinct `metadata.license` values sampled from rule files (at most
    /// 50 files are sampled). Additive field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_licenses: Vec<String>,

    /// Set when the declared and observed licence classes differ. Additive
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_divergence: Option<LicenseDivergence>,
}

impl BundleManifest {
    /// Constructs a new `BundleManifest`, computing `license_class` and
    /// `allowed_by_policy` from the provided licence strings.
    ///
    /// Classification precedence:
    /// 1. `observed_license` — the licence text found in the fetched repo.
    /// 2. `declared_license` — the SPDX identifier from the manifest entry.
    /// 3. `LicenseClass::Unknown` when both are `None`.
    ///
    /// # Arguments
    ///
    /// * `source_id`         - Source identifier from the manifest.
    /// * `resolved_commit`   - Resolved git SHA, or `None` for non-git sources.
    /// * `declared_license`  - Licence declared in the sources manifest entry.
    /// * `observed_license`  - Licence text found in the fetched repository.
    /// * `content_digest`    - SHA-256 hex digest of the content tree.
    /// * `rule_count`        - Number of YAML rule files found.
    /// * `fetched_at`        - ISO-8601 UTC timestamp.
    ///
    /// # Returns
    ///
    /// A fully populated [`BundleManifest`] with `license_class` and
    /// `allowed_by_policy` derived from the effective licence.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::manifest::BundleManifest;
    /// use xzardgz::clients::rulesets::license::LicenseClass;
    ///
    /// // Observed licence takes precedence over declared.
    /// let m = BundleManifest::new(
    ///     "hashicorp",
    ///     Some("abc123".to_string()),
    ///     Some("MPL-2.0".to_string()),      // declared
    ///     Some("MIT".to_string()),           // observed (wins)
    ///     "cafebabe",
    ///     10,
    ///     "2024-06-01T12:00:00Z",
    /// );
    /// assert_eq!(m.license_class, LicenseClass::Permissive);
    /// assert!(m.allowed_by_policy);
    /// ```
    pub fn new(
        source_id: impl Into<String>,
        resolved_commit: Option<String>,
        declared_license: Option<String>,
        observed_license: Option<String>,
        content_digest: impl Into<String>,
        rule_count: usize,
        fetched_at: impl Into<String>,
    ) -> Self {
        let effective = observed_license.as_deref().or(declared_license.as_deref());
        let license_class = match effective {
            Some(text) => license::classify_license(text),
            None => LicenseClass::Unknown,
        };
        let allowed_by_policy = license_class.is_allowed_by_default_policy();

        BundleManifest {
            source_id: source_id.into(),
            resolved_commit,
            declared_license,
            observed_license,
            license_class,
            content_digest: content_digest.into(),
            rule_count,
            fetched_at: fetched_at.into(),
            allowed_by_policy,
            source_kind: None,
            rule_licenses: Vec::new(),
            license_divergence: None,
        }
    }

    /// Constructs a `BundleManifest` whose class depends **only** on what was
    /// observed in the fetched content.
    ///
    /// Unlike [`BundleManifest::new`], the declared licence is recorded but
    /// never used for classification: with no observed licence the class is
    /// `Unknown` and the bundle is denied. This is the constructor the sync
    /// pipeline uses, because trusting a manifest-declared licence would
    /// allow licence laundering.
    ///
    /// # Arguments
    ///
    /// * `source_id`        - Source identifier from the manifest.
    /// * `source_kind`      - `"git"` or `"url"`.
    /// * `resolved_commit`  - Pin (40-hex git SHA, or 64-hex digest for url).
    /// * `declared_license` - Licence declared in the sources manifest.
    /// * `observed_license` - Licence observed in the fetched content.
    /// * `content_digest`   - SHA-256 hex digest of the content tree.
    /// * `rule_count`       - Number of rules found.
    /// * `fetched_at`       - ISO-8601 UTC timestamp.
    ///
    /// # Returns
    ///
    /// A manifest with `license_divergence` populated when the declared and
    /// observed classes differ.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::license::LicenseClass;
    /// use xzardgz::clients::rulesets::manifest::BundleManifest;
    ///
    /// // Declared MIT but nothing observed: denied, with a divergence record.
    /// let m = BundleManifest::verified(
    ///     "s", "git", Some("a".repeat(40)), Some("MIT".into()), None,
    ///     "digest", 3, "2024-01-01T00:00:00Z",
    /// );
    /// assert_eq!(m.license_class, LicenseClass::Unknown);
    /// assert!(!m.allowed_by_policy);
    /// assert!(m.license_divergence.is_some());
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn verified(
        source_id: impl Into<String>,
        source_kind: &str,
        resolved_commit: Option<String>,
        declared_license: Option<String>,
        observed_license: Option<String>,
        content_digest: impl Into<String>,
        rule_count: usize,
        fetched_at: impl Into<String>,
    ) -> Self {
        let license_class = observed_license
            .as_deref()
            .map_or(LicenseClass::Unknown, license::classify_license);
        let license_divergence =
            LicenseDivergence::detect(declared_license.as_deref(), observed_license.as_deref());
        BundleManifest {
            source_id: source_id.into(),
            resolved_commit,
            declared_license,
            observed_license,
            license_class,
            content_digest: content_digest.into(),
            rule_count,
            fetched_at: fetched_at.into(),
            allowed_by_policy: license_class.is_allowed_by_default_policy(),
            source_kind: Some(source_kind.to_string()),
            rule_licenses: Vec::new(),
            license_divergence,
        }
    }

    /// Verify that the recorded pin has the format required by the source kind.
    ///
    /// * `git` requires a 40-character hex SHA.
    /// * `url` requires a 64-character hex SHA-256 digest.
    /// * any other kind (or none, as for path sources) imposes no pin.
    ///
    /// # Errors
    ///
    /// Returns [`AcquisitionError::InvalidConfig`] when the pin is missing or
    /// malformed.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::manifest::BundleManifest;
    ///
    /// let ok = BundleManifest::verified(
    ///     "s", "git", Some("a".repeat(40)), None, Some("MIT".into()),
    ///     "d", 1, "2024-01-01T00:00:00Z",
    /// );
    /// assert!(ok.validate_pinned().is_ok());
    ///
    /// let bad = BundleManifest::verified(
    ///     "s", "git", None, None, Some("MIT".into()), "d", 1, "2024-01-01T00:00:00Z",
    /// );
    /// assert!(bad.validate_pinned().is_err());
    /// ```
    pub fn validate_pinned(&self) -> Result<(), AcquisitionError> {
        let want = match self.source_kind.as_deref() {
            Some("git") => 40usize,
            Some("url") => 64usize,
            _ => return Ok(()),
        };
        let kind = self.source_kind.as_deref().unwrap_or("");
        let pin = self.resolved_commit.as_deref().unwrap_or("");
        let hex = pin.len() == want && pin.chars().all(|c| c.is_ascii_hexdigit());
        if hex && (want != 40 || is_full_sha(pin)) {
            Ok(())
        } else {
            Err(AcquisitionError::InvalidConfig {
                source_id: self.source_id.clone(),
                reason: format!(
                    "{kind} bundle must record a {want}-character hex pin, got '{pin}'"
                ),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> BundleManifest {
        BundleManifest {
            source_id: "test-source".to_string(),
            resolved_commit: Some("abc123def456".to_string()),
            declared_license: Some("MIT".to_string()),
            observed_license: None,
            license_class: LicenseClass::Permissive,
            content_digest: "deadbeef".to_string(),
            rule_count: 42,
            fetched_at: "2024-01-01T00:00:00Z".to_string(),
            allowed_by_policy: true,
            source_kind: None,
            rule_licenses: Vec::new(),
            license_divergence: None,
        }
    }

    // ------------------------------------------------------------------
    // BundleManifest::new: spec-required tests
    // ------------------------------------------------------------------

    #[test]
    fn test_bundle_manifest_new_permissive_observed_license_is_allowed() {
        let m = BundleManifest::new(
            "example",
            None,
            None,
            Some("MIT".to_string()),
            "aabbcc",
            5,
            "2024-01-01T00:00:00Z",
        );
        assert_eq!(m.license_class, LicenseClass::Permissive);
        assert!(
            m.allowed_by_policy,
            "Permissive licence must be allowed by default policy"
        );
    }

    #[test]
    fn test_bundle_manifest_new_strong_copyleft_observed_license_is_denied() {
        let m = BundleManifest::new(
            "example",
            None,
            None,
            Some("GPL-3.0".to_string()),
            "aabbcc",
            5,
            "2024-01-01T00:00:00Z",
        );
        assert_eq!(m.license_class, LicenseClass::StrongCopyleft);
        assert!(
            !m.allowed_by_policy,
            "StrongCopyleft licence must be denied by default policy"
        );
    }

    #[test]
    fn test_bundle_manifest_new_no_license_produces_unknown_and_denied() {
        let m = BundleManifest::new(
            "example",
            None,
            None, // no declared
            None, // no observed
            "aabbcc",
            0,
            "2024-01-01T00:00:00Z",
        );
        assert_eq!(
            m.license_class,
            LicenseClass::Unknown,
            "both licences absent must produce Unknown class"
        );
        assert!(
            !m.allowed_by_policy,
            "Unknown licence must be denied by default policy"
        );
    }

    #[test]
    fn test_bundle_manifest_new_observed_takes_precedence_over_declared() {
        let m = BundleManifest::new(
            "example",
            None,
            Some("MPL-2.0".to_string()),  // declared: WeakCopyleft
            Some("AGPL-3.0".to_string()), // observed: NetworkCopyleft (wins)
            "aabbcc",
            3,
            "2024-01-01T00:00:00Z",
        );
        assert_eq!(
            m.license_class,
            LicenseClass::NetworkCopyleft,
            "observed_license must take precedence over declared_license"
        );
        assert!(!m.allowed_by_policy);
    }

    #[test]
    fn test_bundle_manifest_serialization_roundtrip() {
        let manifest = BundleManifest::new(
            "roundtrip-source",
            Some("deadbeef12345678".to_string()),
            Some("Apache-2.0".to_string()),
            None,
            "cafebabe99887766",
            100,
            "2024-06-15T08:30:00Z",
        );
        let yaml = serde_yaml::to_string(&manifest)
            // SAFETY: BundleManifest is always serializable.
            .expect("serialization must succeed");
        let restored: BundleManifest =
            serde_yaml::from_str(&yaml).expect("deserialization must succeed");
        assert_eq!(
            manifest, restored,
            "roundtrip must produce identical manifest"
        );
    }

    #[test]
    fn test_bundle_manifest_new_commons_clause_observed_is_restricted_and_denied() {
        let m = BundleManifest::new(
            "example",
            None,
            None,
            Some("MIT WITH Commons Clause".to_string()),
            "aabbcc",
            7,
            "2024-01-01T00:00:00Z",
        );
        assert_eq!(
            m.license_class,
            LicenseClass::Restricted,
            "Commons Clause must classify as Restricted, not WeakCopyleft"
        );
        assert!(
            !m.allowed_by_policy,
            "Restricted licence must be denied by default policy"
        );
    }

    // ------------------------------------------------------------------
    // Pre-existing tests (preserved)
    // ------------------------------------------------------------------

    #[test]
    fn test_bundle_manifest_roundtrips_via_serde_yaml() {
        let manifest = sample_manifest();
        let yaml = serde_yaml::to_string(&manifest).unwrap();
        let restored: BundleManifest = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(restored.source_id, manifest.source_id);
        assert_eq!(restored.resolved_commit, manifest.resolved_commit);
        assert_eq!(restored.declared_license, manifest.declared_license);
        assert_eq!(restored.rule_count, manifest.rule_count);
        assert_eq!(restored.content_digest, manifest.content_digest);
        assert_eq!(restored.allowed_by_policy, manifest.allowed_by_policy);
    }

    #[test]
    fn test_bundle_manifest_with_no_commit_roundtrips_via_serde_yaml() {
        let mut manifest = sample_manifest();
        manifest.resolved_commit = None;
        let yaml = serde_yaml::to_string(&manifest).unwrap();
        let restored: BundleManifest = serde_yaml::from_str(&yaml).unwrap();
        assert!(restored.resolved_commit.is_none());
    }

    #[test]
    fn test_bundle_manifest_license_class_serializes_as_string() {
        let manifest = sample_manifest();
        let yaml = serde_yaml::to_string(&manifest).unwrap();
        assert!(yaml.contains("Permissive"));
    }

    // ------------------------------------------------------------------
    // verified / validate_pinned / additive fields
    // ------------------------------------------------------------------

    fn verified_git(commit: Option<String>) -> BundleManifest {
        BundleManifest::verified(
            "src",
            "git",
            commit,
            Some("MIT".to_string()),
            Some("MIT".to_string()),
            "digest",
            4,
            "2024-01-01T00:00:00Z",
        )
    }

    #[test]
    fn test_bundle_manifest_verified_without_observed_is_unknown_even_if_declared_mit() {
        let m = BundleManifest::verified(
            "src",
            "git",
            Some("a".repeat(40)),
            Some("MIT".to_string()),
            None,
            "d",
            1,
            "2024-01-01T00:00:00Z",
        );
        assert_eq!(m.license_class, LicenseClass::Unknown);
        assert!(!m.allowed_by_policy);
        assert!(m.license_divergence.is_some());
    }

    #[test]
    fn test_bundle_manifest_verified_matching_licences_has_no_divergence() {
        let m = verified_git(Some("b".repeat(40)));
        assert_eq!(m.license_class, LicenseClass::Permissive);
        assert!(m.allowed_by_policy);
        assert!(m.license_divergence.is_none());
    }

    #[test]
    fn test_bundle_manifest_verified_divergent_licences_record_both() {
        let m = BundleManifest::verified(
            "src",
            "git",
            Some("c".repeat(40)),
            Some("MIT".to_string()),
            Some("AGPL-3.0".to_string()),
            "d",
            1,
            "2024-01-01T00:00:00Z",
        );
        let d = m.license_divergence.expect("must diverge");
        assert_eq!(d.declared_class, LicenseClass::Permissive);
        assert_eq!(d.observed_class, LicenseClass::NetworkCopyleft);
        assert!(!m.allowed_by_policy);
    }

    #[test]
    fn test_validate_pinned_git_requires_40_hex() {
        assert!(verified_git(Some("d".repeat(40))).validate_pinned().is_ok());
        assert!(verified_git(None).validate_pinned().is_err());
        assert!(
            verified_git(Some("d".repeat(39)))
                .validate_pinned()
                .is_err()
        );
        assert!(
            verified_git(Some("z".repeat(40)))
                .validate_pinned()
                .is_err()
        );
    }

    #[test]
    fn test_validate_pinned_url_requires_64_hex() {
        let mut m = verified_git(Some("e".repeat(64)));
        m.source_kind = Some("url".to_string());
        assert!(m.validate_pinned().is_ok());
        m.resolved_commit = Some("e".repeat(40));
        assert!(m.validate_pinned().is_err());
    }

    #[test]
    fn test_validate_pinned_path_source_allows_none() {
        let mut m = verified_git(None);
        m.source_kind = None;
        assert!(m.validate_pinned().is_ok());
    }

    #[test]
    fn test_bundle_manifest_old_yaml_without_additive_fields_still_parses() {
        let yaml = "source_id: s\nresolved_commit: abc\ndeclared_license: MIT\nobserved_license: null\nlicense_class: Permissive\ncontent_digest: d\nrule_count: 1\nfetched_at: t\nallowed_by_policy: true\n";
        let m: BundleManifest = serde_yaml::from_str(yaml).expect("old manifest must parse");
        assert!(m.source_kind.is_none());
        assert!(m.rule_licenses.is_empty());
    }

    #[test]
    fn test_bundle_manifest_serialized_keeps_stable_field_names() {
        let yaml = serde_yaml::to_string(&verified_git(Some("f".repeat(40)))).expect("ser");
        for key in [
            "source_id:",
            "resolved_commit:",
            "declared_license:",
            "observed_license:",
            "license_class:",
            "content_digest:",
            "rule_count:",
            "allowed_by_policy:",
            "fetched_at:",
        ] {
            assert!(yaml.contains(key), "missing stable field {key} in:\n{yaml}");
        }
    }
}
