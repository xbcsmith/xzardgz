//! Sources manifest: the YAML file listing known ruleset repositories.
//!
//! The sources manifest is a flat YAML mapping whose top-level keys are
//! source identifiers (e.g. `"0xdea"`, `"hashicorp"`) and whose values are
//! [`RulesetSourceEntry`] records.
//!
//! # Key coercion
//!
//! serde_yaml 0.9 resolves an unquoted scalar such as `0xdea` to the integer
//! 3562 when it is read into a [`serde_yaml::Value`], although deserialising
//! straight into a `String` key would hand back the original text `"0xdea"`.
//! Silently accepting either reading would let a source id change identity
//! depending on how it was parsed, so [`parse_sources_manifest`] first parses
//! the document as a `Value` and rejects every mapping key that is not a
//! string with [`AcquisitionError::NonStringKey`]. Quote hex-like and numeric
//! ids in the manifest (`"0xdea":`).
//!
//! # Format version
//!
//! This file implements the **semgrep-rules-manager v1** manifest format.
//! See `src/clients/rulesets/assets/sources.example.yaml` for an example.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::clients::rulesets::error::AcquisitionError;
use crate::clients::rulesets::source::{RulesetSource, Sha256Digest};

// ---------------------------------------------------------------------------
// SourceKind
// ---------------------------------------------------------------------------

/// Acquisition mode of a manifest entry (additive `kind` field).
///
/// Entries without a `kind` are git sources, matching the
/// semgrep-rules-manager format.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::sources::SourceKind;
///
/// let k: SourceKind = serde_yaml::from_str("url").unwrap();
/// assert_eq!(k, SourceKind::Url);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// A git repository (default).
    Git,
    /// A single YAML rule file fetched over HTTPS and verified by `digest`.
    Url,
    /// An OCI artifact; declared but not implemented.
    Oci,
}

// ---------------------------------------------------------------------------
// RulesetSourceEntry
// ---------------------------------------------------------------------------

/// A single entry in a semgrep-rules-manager v1 sources manifest.
///
/// Uses `deny_unknown_fields` to reject unrecognised YAML keys and prevent
/// silent misconfiguration.  Optional fields carry a serde `default` so that
/// manifests which omit them still deserialise correctly.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::sources::RulesetSourceEntry;
///
/// let entry = RulesetSourceEntry {
///     description: "Security rules".to_string(),
///     repository_url: "https://github.com/example/rules".to_string(),
///     repository_branch: Some("main".to_string()),
///     repository_commit: None,
///     ignored: None,
///     author: Some("Example Author".to_string()),
///     license: Some("MIT".to_string()),
///     preprocessors: None,
///     enabled: Some(true),
///     subdir: None,
///     kind: None,
///     digest: None,
/// };
/// assert!(entry.is_enabled());
/// assert!(!entry.is_ignored());
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RulesetSourceEntry {
    /// Human-readable description of the ruleset collection.
    /// Defaults to an empty string when absent in the manifest.
    #[serde(default)]
    pub description: String,

    /// Remote repository URL (HTTPS).
    pub repository_url: String,

    /// Branch name to fetch when syncing.
    #[serde(default)]
    pub repository_branch: Option<String>,

    /// Pinned commit SHA to check out.
    #[serde(default)]
    pub repository_commit: Option<String>,

    /// When `true`, the source is excluded even if `enabled: true`.
    #[serde(default)]
    pub ignored: Option<bool>,

    /// Maintainer or organisation name.
    #[serde(default)]
    pub author: Option<String>,

    /// SPDX licence identifier declared by the source.
    #[serde(default)]
    pub license: Option<String>,

    /// Optional list of pre-processing steps applied before rule loading.
    #[serde(default)]
    pub preprocessors: Option<Vec<String>>,

    /// Whether to fetch and use this source.  Default: `false`.
    #[serde(default)]
    pub enabled: Option<bool>,

    /// Optional sub-directory within the repository containing the rules.
    #[serde(default)]
    pub subdir: Option<String>,

    /// Acquisition mode: `git` (default), `url`, or `oci`. Additive field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<SourceKind>,

    /// Expected SHA-256 digest (`sha256:<hex>` or bare hex) for `url`
    /// sources. Required for `kind: url`. Additive field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

impl RulesetSourceEntry {
    /// Returns `true` when the source has `enabled: true`.
    ///
    /// Sources with no `enabled` key default to `false`.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::sources::RulesetSourceEntry;
    ///
    /// let entry = RulesetSourceEntry {
    ///     description: String::new(),
    ///     repository_url: "https://example.com".to_string(),
    ///     repository_branch: None,
    ///     repository_commit: None,
    ///     ignored: None,
    ///     author: None,
    ///     license: None,
    ///     preprocessors: None,
    ///     enabled: Some(true),
    ///     subdir: None,
    ///     kind: None,
    ///     digest: None,
    /// };
    /// assert!(entry.is_enabled());
    /// ```
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(false)
    }

    /// Returns `true` when the source has `ignored: true`.
    ///
    /// Sources with no `ignored` key default to `false`.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::sources::RulesetSourceEntry;
    ///
    /// let entry = RulesetSourceEntry {
    ///     description: String::new(),
    ///     repository_url: "https://example.com".to_string(),
    ///     repository_branch: None,
    ///     repository_commit: None,
    ///     ignored: Some(true),
    ///     author: None,
    ///     license: None,
    ///     preprocessors: None,
    ///     enabled: None,
    ///     subdir: None,
    ///     kind: None,
    ///     digest: None,
    /// };
    /// assert!(entry.is_ignored());
    /// ```
    pub fn is_ignored(&self) -> bool {
        self.ignored.unwrap_or(false)
    }

    /// Returns the effective acquisition mode (`git` when `kind` is absent).
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::sources::{RulesetSourceEntry, SourceKind};
    ///
    /// let entry = RulesetSourceEntry::default();
    /// assert_eq!(entry.effective_kind(), SourceKind::Git);
    /// ```
    pub fn effective_kind(&self) -> SourceKind {
        self.kind.unwrap_or(SourceKind::Git)
    }

    /// Validate this entry and convert it to a [`RulesetSource`].
    ///
    /// Checks performed:
    ///
    /// * the source id is a safe single path component
    ///   ([`validate_source_id`]);
    /// * git: the URL scheme is `https`, `ssh`, `file`, scp-like, or an
    ///   absolute local path (plain `http` and `git` are rejected), the
    ///   branch is non-empty, and `repository_commit`, when set, is a full
    ///   40-character hex SHA (normalised to lowercase);
    /// * url: the URL is `https` and `digest` is a valid SHA-256 digest;
    /// * `subdir`, when set, passes [`validate_subdir`].
    ///
    /// # Arguments
    ///
    /// * `id` - The manifest key of this entry.
    ///
    /// # Errors
    ///
    /// Returns [`AcquisitionError::InvalidConfig`] or
    /// [`AcquisitionError::SubdirRejected`] describing the first problem.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::source::RulesetSource;
    /// use xzardgz::clients::rulesets::sources::RulesetSourceEntry;
    ///
    /// let entry = RulesetSourceEntry {
    ///     repository_url: "https://github.com/example/rules".to_string(),
    ///     repository_branch: Some("main".to_string()),
    ///     ..Default::default()
    /// };
    /// assert!(matches!(entry.to_source("example"), Ok(RulesetSource::Git { .. })));
    ///
    /// let http = RulesetSourceEntry {
    ///     repository_url: "http://example.com/rules".to_string(),
    ///     repository_branch: Some("main".to_string()),
    ///     ..Default::default()
    /// };
    /// assert!(http.to_source("example").is_err());
    /// ```
    pub fn to_source(&self, id: &str) -> Result<RulesetSource, AcquisitionError> {
        validate_source_id(id)?;
        let bad = |reason: String| AcquisitionError::InvalidConfig {
            source_id: id.to_string(),
            reason,
        };
        if let Some(sub) = &self.subdir {
            validate_subdir(id, sub)?;
        }
        match self.effective_kind() {
            SourceKind::Git => {
                if !is_acceptable_git_url(&self.repository_url) {
                    return Err(bad(format!(
                        "repository_url '{}' must be https://, ssh://, file://, scp-like, or an absolute local path",
                        self.repository_url
                    )));
                }
                let branch = self.repository_branch.as_deref().unwrap_or("").trim();
                if branch.is_empty() {
                    return Err(bad("repository_branch must not be empty".to_string()));
                }
                let commit = match self.repository_commit.as_deref() {
                    None => None,
                    Some(c) => Some(normalize_commit_sha(c).ok_or_else(|| {
                        bad(format!(
                            "repository_commit '{c}' must be a full 40-character hex SHA"
                        ))
                    })?),
                };
                Ok(RulesetSource::Git {
                    url: self.repository_url.clone(),
                    branch: branch.to_string(),
                    commit,
                })
            }
            SourceKind::Url => {
                if !self.repository_url.starts_with("https://") {
                    return Err(bad(format!(
                        "url sources must use https://, got '{}'",
                        self.repository_url
                    )));
                }
                let raw = self
                    .digest
                    .as_deref()
                    .ok_or_else(|| bad("kind: url requires a 'digest' field".to_string()))?;
                let digest = Sha256Digest::parse(raw).map_err(|e| bad(e.to_string()))?;
                Ok(RulesetSource::Url {
                    url: self.repository_url.clone(),
                    digest,
                })
            }
            SourceKind::Oci => Ok(RulesetSource::Oci {
                reference: self.repository_url.clone(),
                digest: self.digest.clone().unwrap_or_default(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Returns `true` when `s` is a full 40-character hexadecimal git SHA.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::sources::is_full_sha;
///
/// assert!(is_full_sha(&"a".repeat(40)));
/// assert!(!is_full_sha("abc123"));
/// ```
pub fn is_full_sha(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Normalise a pinned commit to lowercase, or `None` if it is not a full SHA.
fn normalize_commit_sha(s: &str) -> Option<String> {
    let t = s.trim();
    is_full_sha(t).then(|| t.to_ascii_lowercase())
}

/// Returns `true` for repository URLs the sync pipeline will clone.
///
/// Accepts `https://`, `ssh://`, `file://`, scp-like `user@host:path`, and
/// absolute local paths. Plain `http://` and `git://` are rejected because
/// they provide no integrity or confidentiality.
fn is_acceptable_git_url(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() {
        return false;
    }
    if u.starts_with("https://") || u.starts_with("ssh://") || u.starts_with("file://") {
        return true;
    }
    if u.contains("://") {
        return false;
    }
    if u.starts_with('/') {
        return true;
    }
    // scp-like: user@host:path
    u.contains('@') && u.contains(':')
}

/// Validate that a source id is safe to use as a single cache path component.
///
/// Rejects the empty string, `.` and `..`, a leading dot, path separators,
/// NUL, and whitespace-only ids.
///
/// # Errors
///
/// Returns [`AcquisitionError::InvalidConfig`] when the id is unsafe.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::sources::validate_source_id;
///
/// assert!(validate_source_id("0xdea").is_ok());
/// assert!(validate_source_id("../evil").is_err());
/// assert!(validate_source_id("a/b").is_err());
/// ```
pub fn validate_source_id(id: &str) -> Result<(), AcquisitionError> {
    let bad = id.trim().is_empty()
        || id.starts_with('.')
        || id.contains(['/', '\\', '\0'])
        || id.chars().any(char::is_control);
    if bad {
        return Err(AcquisitionError::InvalidConfig {
            source_id: id.to_string(),
            reason: "source id must be a non-empty single path component without separators, control characters, or a leading dot".to_string(),
        });
    }
    Ok(())
}

/// Lexically validate a manifest `subdir` and return it normalised.
///
/// Rejects absolute paths, drive prefixes, any `..` component, NUL bytes, and
/// the empty string. `.` components are dropped; a value that normalises to
/// nothing (for example `.`) yields an empty path meaning the repository root.
/// The pipeline additionally canonicalises the joined path and asserts it
/// stays inside the clone, which catches symlinked components.
///
/// # Arguments
///
/// * `source_id` - Used in the error value.
/// * `subdir` - The raw manifest value.
///
/// # Errors
///
/// Returns [`AcquisitionError::SubdirRejected`] when the value is unsafe.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::sources::validate_subdir;
///
/// assert_eq!(validate_subdir("s", "rules/./go").unwrap().to_str(), Some("rules/go"));
/// assert!(validate_subdir("s", "../x").is_err());
/// assert!(validate_subdir("s", "/etc").is_err());
/// assert!(validate_subdir("s", "a/../../b").is_err());
/// ```
pub fn validate_subdir(source_id: &str, subdir: &str) -> Result<PathBuf, AcquisitionError> {
    let reject = |reason: &str| AcquisitionError::SubdirRejected {
        source_id: source_id.to_string(),
        subdir: subdir.to_string(),
        reason: reason.to_string(),
    };
    if subdir.is_empty() {
        return Err(reject("subdir must not be empty"));
    }
    if subdir.contains('\0') {
        return Err(reject("subdir contains a NUL byte"));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(subdir).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => return Err(reject("'..' components are not allowed")),
            Component::RootDir | Component::Prefix(_) => {
                return Err(reject("absolute paths are not allowed"));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// SourcesManifest type alias
// ---------------------------------------------------------------------------

/// Top-level sources manifest: a map of source ID to entry.
///
/// Source IDs are always strings (e.g. `"0xdea"`). Non-string keys are
/// rejected by [`parse_sources_manifest`].
///
/// `BTreeMap` gives deterministic key ordering, which simplifies testing and
/// diff-friendly YAML serialization.
pub type SourcesManifest = BTreeMap<String, RulesetSourceEntry>;

// ---------------------------------------------------------------------------
// parse_sources_manifest
// ---------------------------------------------------------------------------

/// Parse a sources manifest from a YAML string.
///
/// The document is parsed twice. The first pass reads a
/// [`serde_yaml::Value`] and rejects every top-level key that is not a string
/// (see the module documentation on key coercion). The second pass
/// deserialises into the typed map, so string keys keep their exact text.
/// An empty document yields an empty manifest.
///
/// # Arguments
///
/// * `yaml` - Raw YAML text of the sources manifest.
///
/// # Returns
///
/// A [`SourcesManifest`] (`BTreeMap<String, RulesetSourceEntry>`) on success.
///
/// # Errors
///
/// Returns [`AcquisitionError::NonStringKey`] for an unquoted `0xdea`, `123`,
/// `true`, and similar keys. Returns [`AcquisitionError::ManifestParse`] if the
/// YAML is invalid or does not conform to the schema (including unknown
/// fields in an entry).
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::error::AcquisitionError;
/// use xzardgz::clients::rulesets::sources::parse_sources_manifest;
///
/// let yaml = r#"
/// my-rules:
///   description: "My ruleset"
///   repository_url: "https://github.com/example/rules"
///   repository_branch: "main"
///   license: "MIT"
///   enabled: true
/// "#;
///
/// let manifest = parse_sources_manifest(yaml).unwrap();
/// assert!(manifest.contains_key("my-rules"));
///
/// // An unquoted hex-like key is a typed error.
/// let bad = "0xdea:\n  repository_url: https://example.com\n";
/// assert!(matches!(
///     parse_sources_manifest(bad),
///     Err(AcquisitionError::NonStringKey { .. })
/// ));
/// ```
pub fn parse_sources_manifest(yaml: &str) -> Result<SourcesManifest, AcquisitionError> {
    let value: serde_yaml::Value =
        serde_yaml::from_str(yaml).map_err(|e| AcquisitionError::ManifestParse(e.to_string()))?;
    match &value {
        serde_yaml::Value::Null => return Ok(SourcesManifest::new()),
        serde_yaml::Value::Mapping(map) => {
            for key in map.keys() {
                if !key.is_string() {
                    return Err(AcquisitionError::NonStringKey {
                        key: render_key(key),
                    });
                }
            }
        }
        _ => {
            return Err(AcquisitionError::ManifestParse(
                "sources manifest must be a YAML mapping of source id to entry".to_string(),
            ));
        }
    }
    serde_yaml::from_str(yaml).map_err(|e| AcquisitionError::ManifestParse(e.to_string()))
}

/// Render a non-string YAML key for an error message.
fn render_key(key: &serde_yaml::Value) -> String {
    serde_yaml::to_string(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("{key:?}"))
}

// ---------------------------------------------------------------------------
// load_sources_manifest
// ---------------------------------------------------------------------------

/// Load a sources manifest from a YAML file on disk.
///
/// # Arguments
///
/// * `path` - Filesystem path to the sources manifest YAML file.
///
/// # Returns
///
/// A [`SourcesManifest`] on success.
///
/// # Errors
///
/// Returns [`AcquisitionError::Io`] if the file cannot be read, otherwise any
/// error of [`parse_sources_manifest`].
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use xzardgz::clients::rulesets::sources::load_sources_manifest;
///
/// let manifest = load_sources_manifest(Path::new("sources.yaml")).unwrap();
/// for (id, entry) in &manifest {
///     println!("{}: {}", id, entry.repository_url);
/// }
/// ```
pub fn load_sources_manifest(path: &Path) -> Result<SourcesManifest, AcquisitionError> {
    let content = std::fs::read_to_string(path).map_err(|e| AcquisitionError::Io {
        path: path.display().to_string(),
        cause: e.to_string(),
    })?;
    parse_sources_manifest(&content)
}

// ---------------------------------------------------------------------------
// enabled_sources
// ---------------------------------------------------------------------------

/// Returns all enabled, non-ignored source entries from a manifest.
///
/// A source is included when `is_enabled()` returns `true` AND
/// `is_ignored()` returns `false`.  The returned slice is in `BTreeMap`
/// iteration order (ascending lexicographic by source ID).
///
/// # Arguments
///
/// * `manifest` - A parsed [`SourcesManifest`].
///
/// # Returns
///
/// A `Vec<(&str, &RulesetSourceEntry)>` of `(source_id, entry)` pairs.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::sources::{parse_sources_manifest, enabled_sources};
///
/// let yaml = r#"
/// alpha:
///   description: "Alpha rules"
///   repository_url: "https://github.com/a/rules"
///   enabled: true
/// beta:
///   description: "Beta rules"
///   repository_url: "https://github.com/b/rules"
///   enabled: false
/// "#;
///
/// let manifest = parse_sources_manifest(yaml).unwrap();
/// let active = enabled_sources(&manifest);
/// assert_eq!(active.len(), 1);
/// assert_eq!(active[0].0, "alpha");
/// ```
pub fn enabled_sources(manifest: &SourcesManifest) -> Vec<(&str, &RulesetSourceEntry)> {
    manifest
        .iter()
        .filter(|(_, e)| e.is_enabled() && !e.is_ignored())
        .map(|(id, e)| (id.as_str(), e))
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // parse_sources_manifest
    // ------------------------------------------------------------------

    #[test]
    fn test_parse_sources_manifest_with_valid_yaml_returns_entries() {
        let yaml = "my-source:\n  description: \"Security rules\"\n  repository_url: \"https://github.com/example/rules\"\n  enabled: true\n";
        let result = parse_sources_manifest(yaml);
        assert!(
            result.is_ok(),
            "valid yaml must parse; got: {:?}",
            result.err()
        );
        let manifest = result.unwrap();
        assert!(
            manifest.contains_key("my-source"),
            "manifest must contain 'my-source'"
        );
        let entry = &manifest["my-source"];
        assert_eq!(entry.repository_url, "https://github.com/example/rules");
    }

    #[test]
    fn test_parse_sources_manifest_quoted_0xdea_key_deserializes_as_string() {
        let yaml = "\"0xdea\":\n  description: test\n  repository_url: https://example.com\n";
        let manifest = parse_sources_manifest(yaml).expect("quoted key must parse");
        assert!(manifest.contains_key("0xdea"));
        assert_eq!(manifest["0xdea"].description, "test");
    }

    #[test]
    fn test_parse_sources_manifest_unquoted_0xdea_key_returns_non_string_key_error() {
        // serde_yaml 0.9 reads an unquoted 0xdea as the integer 3562 in a
        // Value, so the typed first pass must reject it.
        let yaml = "0xdea:\n  description: test\n  repository_url: https://example.com\n";
        let err = parse_sources_manifest(yaml).expect_err("unquoted 0xdea must be rejected");
        assert!(
            matches!(err, AcquisitionError::NonStringKey { ref key } if key == "3562"),
            "expected NonStringKey(3562), got: {err:?}"
        );
    }

    #[test]
    fn test_parse_sources_manifest_integer_key_returns_non_string_key_error() {
        let yaml = "12345:\n  description: int-key\n  repository_url: https://example.com\n";
        let err = parse_sources_manifest(yaml).expect_err("integer key must be rejected");
        assert!(
            matches!(err, AcquisitionError::NonStringKey { ref key } if key == "12345"),
            "got: {err:?}"
        );
    }

    #[test]
    fn test_parse_sources_manifest_bool_key_returns_non_string_key_error() {
        let yaml = "true:\n  description: b\n  repository_url: https://example.com\n";
        assert!(matches!(
            parse_sources_manifest(yaml),
            Err(AcquisitionError::NonStringKey { .. })
        ));
    }

    #[test]
    fn test_parse_sources_manifest_empty_document_returns_empty_manifest() {
        assert!(parse_sources_manifest("").expect("empty ok").is_empty());
    }

    #[test]
    fn test_parse_sources_manifest_sequence_root_returns_manifest_parse_error() {
        assert!(matches!(
            parse_sources_manifest("- a\n- b\n"),
            Err(AcquisitionError::ManifestParse(_))
        ));
    }

    #[test]
    fn test_parse_sources_manifest_with_deny_unknown_fields_rejects_extra_keys() {
        // unknown_field is not in RulesetSourceEntry; deny_unknown_fields must reject it.
        let yaml = "my-source:\n  description: test\n  repository_url: https://example.com\n  unknown_field: value\n";
        let result = parse_sources_manifest(yaml);
        assert!(
            result.is_err(),
            "unknown field must be rejected by deny_unknown_fields"
        );
    }

    #[test]
    fn test_enabled_sources_returns_only_enabled_non_ignored() {
        let yaml = "\
alpha:\n  description: alpha\n  repository_url: https://example.com/a\n  enabled: true\n\
beta:\n  description: beta\n  repository_url: https://example.com/b\n  enabled: false\n\
gamma:\n  description: gamma\n  repository_url: https://example.com/c\n  enabled: true\n  ignored: true\n\
delta:\n  description: delta\n  repository_url: https://example.com/d\n  enabled: true\n";
        let manifest = parse_sources_manifest(yaml).expect("must parse");
        let active = enabled_sources(&manifest);
        assert_eq!(
            active.len(),
            2,
            "only alpha and delta should be active; got: {:?}",
            active.iter().map(|(id, _)| *id).collect::<Vec<_>>()
        );
        let ids: Vec<&str> = active.iter().map(|(id, _)| *id).collect();
        assert!(ids.contains(&"alpha"), "alpha must be active");
        assert!(ids.contains(&"delta"), "delta must be active");
        assert!(!ids.contains(&"beta"), "beta is disabled");
        assert!(!ids.contains(&"gamma"), "gamma is ignored");
    }

    #[test]
    fn test_ruleset_source_entry_is_enabled_defaults_to_false() {
        let yaml = "my-source:\n  description: test\n  repository_url: https://example.com\n";
        let manifest = parse_sources_manifest(yaml).expect("must parse");
        let entry = &manifest["my-source"];
        assert!(
            !entry.is_enabled(),
            "entry with no 'enabled' key must default to false"
        );
    }

    #[test]
    fn test_parse_sources_manifest_with_multiple_entries() {
        let yaml = "\
source1:\n  description: first\n  repository_url: https://example.com/1\n\
source2:\n  description: second\n  repository_url: https://example.com/2\n\
source3:\n  description: third\n  repository_url: https://example.com/3\n";
        let manifest = parse_sources_manifest(yaml).expect("must parse three entries");
        assert_eq!(manifest.len(), 3, "manifest must contain exactly 3 entries");
        assert!(manifest.contains_key("source1"));
        assert!(manifest.contains_key("source2"));
        assert!(manifest.contains_key("source3"));
    }

    // ------------------------------------------------------------------
    // load_sources_manifest
    // ------------------------------------------------------------------

    #[test]
    fn test_load_sources_manifest_from_missing_file_returns_io_error() {
        let result =
            load_sources_manifest(Path::new("/nonexistent/xzardgz-test-sources-98765.yaml"));
        assert!(
            matches!(result, Err(AcquisitionError::Io { .. })),
            "missing file must return Io error; got: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_load_sources_manifest_from_invalid_yaml_returns_manifest_parse_error() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut f = NamedTempFile::new()
            // SAFETY: test setup; failure is unrecoverable.
            .expect("tempfile creation must succeed");
        f.write_all(b"not: valid: yaml: ::: !!!")
            .expect("write must succeed");
        let result = load_sources_manifest(f.path());
        assert!(
            matches!(result, Err(AcquisitionError::ManifestParse(_))),
            "invalid yaml must return ManifestParse; got: {:?}",
            result.err()
        );
    }

    // ------------------------------------------------------------------
    // is_enabled / is_ignored helpers
    // ------------------------------------------------------------------

    #[test]
    fn test_ruleset_source_entry_is_ignored_defaults_to_false() {
        let yaml = "src:\n  description: x\n  repository_url: https://example.com\n";
        let manifest = parse_sources_manifest(yaml).expect("must parse");
        assert!(!manifest["src"].is_ignored());
    }

    #[test]
    fn test_ruleset_source_entry_is_ignored_true_when_set() {
        let yaml =
            "src:\n  description: x\n  repository_url: https://example.com\n  ignored: true\n";
        let manifest = parse_sources_manifest(yaml).expect("must parse");
        assert!(manifest["src"].is_ignored());
    }

    // ------------------------------------------------------------------
    // to_source / validation
    // ------------------------------------------------------------------

    fn git_entry(url: &str, branch: Option<&str>) -> RulesetSourceEntry {
        RulesetSourceEntry {
            repository_url: url.to_string(),
            repository_branch: branch.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn test_to_source_with_https_git_entry_returns_git_source() {
        let src = git_entry("https://github.com/e/r", Some("main"))
            .to_source("e")
            .expect("valid");
        assert!(matches!(src, RulesetSource::Git { commit: None, .. }));
    }

    #[test]
    fn test_to_source_with_http_url_returns_invalid_config() {
        let err = git_entry("http://github.com/e/r", Some("main"))
            .to_source("e")
            .expect_err("http must be rejected");
        assert!(matches!(err, AcquisitionError::InvalidConfig { .. }));
    }

    #[test]
    fn test_to_source_with_git_scheme_returns_invalid_config() {
        assert!(
            git_entry("git://github.com/e/r", Some("main"))
                .to_source("e")
                .is_err()
        );
    }

    #[test]
    fn test_to_source_accepts_file_ssh_scp_and_absolute_path_urls() {
        for url in [
            "file:///tmp/repo",
            "ssh://git@host/repo.git",
            "git@host:org/repo.git",
            "/tmp/repo",
        ] {
            assert!(
                git_entry(url, Some("main")).to_source("e").is_ok(),
                "{url} must be accepted"
            );
        }
    }

    #[test]
    fn test_to_source_with_missing_or_empty_branch_returns_invalid_config() {
        assert!(git_entry("https://x/y", None).to_source("e").is_err());
        assert!(git_entry("https://x/y", Some("  ")).to_source("e").is_err());
    }

    #[test]
    fn test_to_source_with_short_commit_returns_invalid_config() {
        let mut e = git_entry("https://x/y", Some("main"));
        e.repository_commit = Some("abc123".to_string());
        assert!(matches!(
            e.to_source("e"),
            Err(AcquisitionError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn test_to_source_with_uppercase_full_commit_normalises_to_lowercase() {
        let mut e = git_entry("https://x/y", Some("main"));
        e.repository_commit = Some("A".repeat(40));
        match e.to_source("e").expect("valid") {
            RulesetSource::Git { commit, .. } => assert_eq!(commit, Some("a".repeat(40))),
            other => panic!("expected git source, got {other:?}"),
        }
    }

    #[test]
    fn test_to_source_url_kind_requires_valid_digest() {
        let mut e = git_entry("https://x/rules.yaml", None);
        e.kind = Some(SourceKind::Url);
        assert!(e.to_source("u").is_err(), "missing digest must fail");
        e.digest = Some("zz".to_string());
        assert!(e.to_source("u").is_err(), "bad digest must fail");
        e.digest = Some(format!("sha256:{}", "a".repeat(64)));
        assert!(matches!(e.to_source("u"), Ok(RulesetSource::Url { .. })));
    }

    #[test]
    fn test_to_source_url_kind_rejects_non_https() {
        let mut e = git_entry("http://x/rules.yaml", None);
        e.kind = Some(SourceKind::Url);
        e.digest = Some("a".repeat(64));
        assert!(e.to_source("u").is_err());
    }

    #[test]
    fn test_to_source_oci_kind_returns_oci_source() {
        let mut e = git_entry("registry.example.com/rules:v1", None);
        e.kind = Some(SourceKind::Oci);
        assert!(matches!(e.to_source("o"), Ok(RulesetSource::Oci { .. })));
    }

    #[test]
    fn test_to_source_with_traversing_subdir_returns_subdir_rejected() {
        let mut e = git_entry("https://x/y", Some("main"));
        e.subdir = Some("../x".to_string());
        assert!(matches!(
            e.to_source("e"),
            Err(AcquisitionError::SubdirRejected { .. })
        ));
    }

    #[test]
    fn test_validate_subdir_rejects_parent_absolute_and_empty() {
        for bad in ["..", "../x", "a/../../b", "a/..", "/etc", "", "a\0b"] {
            assert!(
                matches!(
                    validate_subdir("s", bad),
                    Err(AcquisitionError::SubdirRejected { .. })
                ),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn test_validate_subdir_normalises_current_dir_components() {
        assert_eq!(
            validate_subdir("s", "./rules/./go").expect("ok"),
            PathBuf::from("rules/go")
        );
        assert_eq!(validate_subdir("s", ".").expect("ok"), PathBuf::new());
    }

    #[test]
    fn test_validate_source_id_rejects_unsafe_ids() {
        for bad in ["", " ", "..", ".hidden", "a/b", "a\\b", "../x"] {
            assert!(validate_source_id(bad).is_err(), "{bad:?} must be rejected");
        }
        for good in ["0xdea", "trailofbits", "custom-permissive-enabled", "a.b"] {
            assert!(
                validate_source_id(good).is_ok(),
                "{good:?} must be accepted"
            );
        }
    }

    #[test]
    fn test_is_full_sha_requires_40_hex_chars() {
        assert!(is_full_sha("0123456789abcdef0123456789abcdef01234567"));
        assert!(!is_full_sha("0123456789abcdef"));
        assert!(!is_full_sha(&"g".repeat(40)));
    }

    // ------------------------------------------------------------------
    // Fixture round trips
    // ------------------------------------------------------------------

    fn read_repo_file(rel: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        std::fs::read_to_string(&path)
            // SAFETY: fixture files are checked into the repository.
            .unwrap_or_else(|e| panic!("cannot read fixture {}: {e}", path.display()))
    }

    fn assert_round_trips(rel: &str, expected_entries: usize) {
        let yaml = read_repo_file(rel);
        let manifest = parse_sources_manifest(&yaml).expect("fixture must parse");
        assert_eq!(manifest.len(), expected_entries, "entry count of {rel}");
        let out = serde_yaml::to_string(&manifest).expect("serialize");
        let again = parse_sources_manifest(&out).expect("re-parse of serialized manifest");
        assert_eq!(manifest, again, "round trip must be lossless for {rel}");
    }

    #[test]
    fn test_testdata_semgrep_rules_sources_round_trips_without_loss() {
        assert_round_trips("testdata/sast/semgrep_rules_sources.yaml", 5);
    }

    #[test]
    fn test_assets_sources_example_round_trips_without_loss() {
        assert_round_trips("src/clients/rulesets/assets/sources.example.yaml", 14);
    }

    #[test]
    fn test_assets_sources_example_has_every_source_disabled() {
        let manifest = parse_sources_manifest(&read_repo_file(
            "src/clients/rulesets/assets/sources.example.yaml",
        ))
        .expect("parse");
        assert!(manifest.values().all(|e| !e.is_enabled()));
        assert!(manifest.contains_key("0xdea"));
    }

    #[test]
    fn test_fixture_entries_all_convert_to_sources() {
        for rel in [
            "testdata/sast/semgrep_rules_sources.yaml",
            "src/clients/rulesets/assets/sources.example.yaml",
        ] {
            let manifest = parse_sources_manifest(&read_repo_file(rel)).expect("parse");
            for (id, entry) in &manifest {
                entry
                    .to_source(id)
                    .unwrap_or_else(|e| panic!("{rel}: {id} must validate: {e}"));
            }
        }
    }
}
