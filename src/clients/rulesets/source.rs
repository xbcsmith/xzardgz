//! Ruleset source descriptors.
//!
//! [`RulesetSource`] is the canonical type for describing where a ruleset
//! originates.  It is consumed by the fetch layer and stored in the bundle
//! manifest cache.

use std::path::PathBuf;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when a string is not a valid SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "invalid sha256 digest '{0}': expected 64 hexadecimal characters, optionally prefixed with 'sha256:'"
)]
pub struct DigestParseError(pub String);

/// A validated, lowercase, 64-character hexadecimal SHA-256 digest.
///
/// Parsing accepts an optional `sha256:` prefix and any letter case, and
/// normalises to lowercase hex without the prefix.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::source::Sha256Digest;
///
/// let hex = "A".repeat(64);
/// let d: Sha256Digest = format!("sha256:{hex}").parse().unwrap();
/// assert_eq!(d.as_hex(), "a".repeat(64));
/// assert!("deadbeef".parse::<Sha256Digest>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Validate and normalise a digest string.
    ///
    /// # Arguments
    ///
    /// * `s` - 64 hex characters, optionally prefixed with `sha256:`.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] when the length or alphabet is wrong.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::source::Sha256Digest;
    ///
    /// assert!(Sha256Digest::parse(&"0".repeat(64)).is_ok());
    /// assert!(Sha256Digest::parse("xyz").is_err());
    /// ```
    pub fn parse(s: &str) -> Result<Self, DigestParseError> {
        let hex = s.trim().strip_prefix("sha256:").unwrap_or(s.trim());
        if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(Sha256Digest(hex.to_ascii_lowercase()))
        } else {
            Err(DigestParseError(s.to_string()))
        }
    }

    /// Returns the lowercase hex digest without any prefix.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::source::Sha256Digest;
    ///
    /// let d = Sha256Digest::parse(&"b".repeat(64)).unwrap();
    /// assert_eq!(d.as_hex().len(), 64);
    /// ```
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

impl FromStr for Sha256Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Sha256Digest::parse(s)
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = DigestParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Sha256Digest::parse(&s)
    }
}

impl From<Sha256Digest> for String {
    fn from(d: Sha256Digest) -> String {
        d.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// Describes the origin of a ruleset bundle.
///
/// Each variant maps to a distinct fetch strategy in the acquisition layer.
/// `Git` is the primary mode. `Url` fetches a single YAML rule file over HTTPS
/// and verifies its SHA-256 digest. `Oci` is declared but not implemented and
/// always yields a typed `NotImplemented` error. `Path` is resolved in place
/// and needs no sync.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use xzardgz::clients::rulesets::source::RulesetSource;
///
/// let local = RulesetSource::Path(PathBuf::from("/opt/rules"));
/// assert_eq!(local.source_kind(), "path");
///
/// let remote = RulesetSource::Git {
///     url: "https://github.com/example/rules.git".to_string(),
///     branch: "main".to_string(),
///     commit: None,
/// };
/// assert_eq!(remote.source_kind(), "git");
/// assert!(remote.display_location().contains("https://github.com/example/rules.git"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RulesetSource {
    /// A directory on the local filesystem containing YAML rule files.
    Path(PathBuf),

    /// A git repository reachable over HTTPS or SSH.
    Git {
        /// Remote repository URL (HTTPS or SSH).
        url: String,
        /// Branch to check out.
        branch: String,
        /// Optional pinned commit SHA.  When `None`, the tip of `branch` is used.
        commit: Option<String>,
    },

    /// A compressed archive served over HTTPS, identified by its SHA-256 digest.
    Url {
        /// Download URL for the archive.
        url: String,
        /// Expected SHA-256 digest of the downloaded content.
        digest: Sha256Digest,
    },

    /// An OCI image layer containing rule files.
    Oci {
        /// OCI image reference (e.g. `registry.example.com/rules:v1.2.3`).
        reference: String,
        /// Expected OCI digest of the image manifest.
        digest: String,
    },
}

impl RulesetSource {
    /// Returns a short static string identifying the acquisition strategy.
    ///
    /// # Returns
    ///
    /// One of `"path"`, `"git"`, `"url"`, or `"oci"`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use xzardgz::clients::rulesets::source::RulesetSource;
    ///
    /// assert_eq!(RulesetSource::Path(PathBuf::from("/tmp")).source_kind(), "path");
    /// assert_eq!(
    ///     RulesetSource::Git {
    ///         url: "https://github.com/x/y.git".to_string(),
    ///         branch: "main".to_string(),
    ///         commit: None,
    ///     }.source_kind(),
    ///     "git"
    /// );
    /// ```
    pub fn source_kind(&self) -> &'static str {
        match self {
            RulesetSource::Path(_) => "path",
            RulesetSource::Git { .. } => "git",
            RulesetSource::Url { .. } => "url",
            RulesetSource::Oci { .. } => "oci",
        }
    }

    /// Returns a human-readable string identifying where this source originates.
    ///
    /// For `Path`, the filesystem path is returned.
    /// For `Git`, the URL and branch are combined as `url@branch`; if a commit
    /// is pinned, the first 12 characters are appended as `url@branch#commit`.
    /// For `Url`, the download URL is returned.
    /// For `Oci`, the image reference is returned.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use xzardgz::clients::rulesets::source::RulesetSource;
    ///
    /// let src = RulesetSource::Git {
    ///     url: "https://github.com/example/rules.git".to_string(),
    ///     branch: "main".to_string(),
    ///     commit: Some("abc123".to_string()),
    /// };
    /// let loc = src.display_location();
    /// assert!(loc.contains("https://github.com/example/rules.git"));
    /// assert!(loc.contains("main"));
    /// assert!(loc.contains("abc123"));
    /// ```
    pub fn display_location(&self) -> String {
        match self {
            RulesetSource::Path(p) => p.display().to_string(),
            RulesetSource::Git {
                url,
                branch,
                commit,
            } => match commit {
                Some(sha) => format!("{url}@{branch}#{sha}"),
                None => format!("{url}@{branch}"),
            },
            RulesetSource::Url { url, .. } => url.clone(),
            RulesetSource::Oci { reference, .. } => reference.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // source_kind
    // ------------------------------------------------------------------

    #[test]
    fn test_ruleset_source_path_kind_is_path() {
        let src = RulesetSource::Path(PathBuf::from("/opt/rules"));
        assert_eq!(src.source_kind(), "path");
    }

    #[test]
    fn test_ruleset_source_git_kind_is_git() {
        let src = RulesetSource::Git {
            url: "https://github.com/example/rules.git".to_string(),
            branch: "main".to_string(),
            commit: None,
        };
        assert_eq!(src.source_kind(), "git");
    }

    #[test]
    fn test_ruleset_source_url_kind_is_url() {
        let src = RulesetSource::Url {
            url: "https://example.com/rules.tar.gz".to_string(),
            digest: Sha256Digest::parse(&"d".repeat(64)).unwrap(),
        };
        assert_eq!(src.source_kind(), "url");
    }

    #[test]
    fn test_ruleset_source_oci_kind_is_oci() {
        let src = RulesetSource::Oci {
            reference: "registry.example.com/rules:v1.0.0".to_string(),
            digest: "sha256:deadbeef".to_string(),
        };
        assert_eq!(src.source_kind(), "oci");
    }

    // ------------------------------------------------------------------
    // display_location
    // ------------------------------------------------------------------

    #[test]
    fn test_ruleset_source_git_display_location_contains_url() {
        let url = "https://github.com/example/rules.git";
        let src = RulesetSource::Git {
            url: url.to_string(),
            branch: "main".to_string(),
            commit: None,
        };
        assert!(
            src.display_location().contains(url),
            "display_location must contain the URL; got: {}",
            src.display_location()
        );
    }

    #[test]
    fn test_ruleset_source_git_display_location_with_commit_contains_sha() {
        let src = RulesetSource::Git {
            url: "https://github.com/example/rules.git".to_string(),
            branch: "main".to_string(),
            commit: Some("abc123def456".to_string()),
        };
        let loc = src.display_location();
        assert!(
            loc.contains("abc123def456"),
            "must include commit SHA; got: {loc}"
        );
    }

    #[test]
    fn test_ruleset_source_path_display_location_contains_path_string() {
        let src = RulesetSource::Path(PathBuf::from("/opt/rules/rust"));
        assert!(src.display_location().contains("opt/rules/rust"));
    }

    #[test]
    fn test_ruleset_source_url_display_location_returns_url() {
        let url = "https://cdn.example.com/rules.tar.gz";
        let src = RulesetSource::Url {
            url: url.to_string(),
            digest: Sha256Digest::parse(&"d".repeat(64)).unwrap(),
        };
        assert_eq!(src.display_location(), url);
    }

    #[test]
    fn test_ruleset_source_oci_display_location_returns_reference() {
        let reference = "registry.example.com/rules:v2.0.0";
        let src = RulesetSource::Oci {
            reference: reference.to_string(),
            digest: "sha256:deadbeef".to_string(),
        };
        assert_eq!(src.display_location(), reference);
    }

    // ------------------------------------------------------------------
    // serialization roundtrip
    // ------------------------------------------------------------------

    #[test]
    fn test_ruleset_source_path_serialization_roundtrip() {
        let src = RulesetSource::Path(PathBuf::from("/tmp/rules"));
        let yaml = serde_yaml::to_string(&src)
            // SAFETY: Path(PathBuf) is always serializable.
            .expect("serialization must succeed");
        let restored: RulesetSource =
            serde_yaml::from_str(&yaml).expect("deserialization must succeed for valid yaml");
        assert_eq!(src, restored);
    }

    #[test]
    fn test_ruleset_source_git_serialization_roundtrip() {
        let src = RulesetSource::Git {
            url: "https://github.com/example/rules.git".to_string(),
            branch: "main".to_string(),
            commit: Some("abc123def456789".to_string()),
        };
        let yaml = serde_yaml::to_string(&src).expect("serialization must succeed");
        let restored: RulesetSource =
            serde_yaml::from_str(&yaml).expect("deserialization must succeed for valid yaml");
        assert_eq!(src, restored);
    }

    #[test]
    fn test_ruleset_source_git_with_no_commit_serialization_roundtrip() {
        let src = RulesetSource::Git {
            url: "https://github.com/example/rules.git".to_string(),
            branch: "main".to_string(),
            commit: None,
        };
        let yaml = serde_yaml::to_string(&src).expect("serialization must succeed");
        let restored: RulesetSource =
            serde_yaml::from_str(&yaml).expect("deserialization must succeed");
        assert_eq!(src, restored);
    }

    // ------------------------------------------------------------------
    // Sha256Digest
    // ------------------------------------------------------------------

    #[test]
    fn test_sha256_digest_parse_with_prefix_and_uppercase_normalises() {
        let d = Sha256Digest::parse(&format!("sha256:{}", "AB".repeat(32))).unwrap();
        assert_eq!(d.as_hex(), "ab".repeat(32));
        assert_eq!(d.to_string(), format!("sha256:{}", "ab".repeat(32)));
    }

    #[test]
    fn test_sha256_digest_parse_with_bad_length_returns_error() {
        assert!(Sha256Digest::parse("deadbeef").is_err());
        assert!(Sha256Digest::parse(&"a".repeat(63)).is_err());
        assert!(Sha256Digest::parse(&"a".repeat(65)).is_err());
    }

    #[test]
    fn test_sha256_digest_parse_with_non_hex_returns_error() {
        assert!(Sha256Digest::parse(&"g".repeat(64)).is_err());
        assert!(Sha256Digest::parse("").is_err());
    }

    #[test]
    fn test_sha256_digest_serde_roundtrip_validates_on_deserialize() {
        let d = Sha256Digest::parse(&"c".repeat(64)).unwrap();
        let yaml = serde_yaml::to_string(&d).unwrap();
        let back: Sha256Digest = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(d, back);
        assert!(serde_yaml::from_str::<Sha256Digest>("nothex").is_err());
    }

    #[test]
    fn test_ruleset_source_url_serialization_roundtrip() {
        let src = RulesetSource::Url {
            url: "https://example.com/rules.yaml".to_string(),
            digest: Sha256Digest::parse(&"e".repeat(64)).unwrap(),
        };
        let yaml = serde_yaml::to_string(&src).unwrap();
        let back: RulesetSource = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(src, back);
    }
}
