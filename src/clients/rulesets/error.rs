//! Error types for the ruleset acquisition layer.
//!
//! [`AcquisitionError`] is the single error type returned by every function in
//! `src/clients/rulesets/`.  Callers that surface errors to the user should
//! convert to [`crate::error::PipelineError`] via `.map_err(|e| PipelineError::Sast(e.to_string()))`.

use thiserror::Error;

use crate::clients::rulesets::license::LicenseClass;

/// All errors that can occur while acquiring a ruleset from any source.
///
/// Each variant captures the information needed to give the operator an
/// actionable diagnosis without requiring them to read a stack trace.
#[derive(Error, Debug)]
pub enum AcquisitionError {
    /// A git operation (clone, fetch, resolve) failed.
    #[error("git operation failed for '{source_id}': {cause}")]
    Git {
        /// The source identifier that triggered the git operation.
        source_id: String,
        /// Human-readable description of the git failure.
        cause: String,
    },

    /// An HTTP request to a URL source failed.
    #[error("HTTP fetch failed for '{url}': {cause}")]
    Http {
        /// The URL that was being fetched.
        url: String,
        /// Human-readable description of the failure.
        cause: String,
    },

    /// A filesystem I/O operation failed.
    #[error("I/O error for '{path}': {cause}")]
    Io {
        /// The path that was being accessed.
        path: String,
        /// Human-readable description of the I/O failure.
        cause: String,
    },

    /// The source's licence class is not permitted by the active policy.
    #[error("licence denied for '{source_id}': class {class:?} \u{2014} {reason}")]
    LicenceDenied {
        /// The source identifier whose licence was denied.
        source_id: String,
        /// The licence class that triggered the denial.
        class: LicenseClass,
        /// Human-readable reason for the denial.
        reason: String,
    },

    /// A sources manifest or bundle manifest could not be parsed.
    #[error("manifest parse error: {0}")]
    ManifestParse(String),

    /// No entry with the given ID exists in the sources manifest.
    #[error("source '{source_id}' not found in manifest")]
    SourceNotFound {
        /// The source identifier that could not be found.
        source_id: String,
    },

    /// The downloaded content's SHA-256 digest did not match the expected value.
    #[error("digest mismatch for '{source_id}': expected {expected}, got {actual}")]
    DigestMismatch {
        /// The source identifier whose content digest failed verification.
        source_id: String,
        /// The expected hex-encoded SHA-256 digest.
        expected: String,
        /// The actual hex-encoded SHA-256 digest computed from the fetched content.
        actual: String,
    },

    /// A source ID in the sources manifest is not a string scalar.
    ///
    /// serde_yaml resolves an unquoted `0xdea` to the integer 3562; such keys
    /// are rejected so that they cannot silently change identity.
    #[error("source id '{key}' is not a string; quote it in the manifest (for example \"{key}\")")]
    NonStringKey {
        /// Textual rendering of the offending key.
        key: String,
    },

    /// A source entry is structurally valid YAML but semantically unusable.
    #[error("invalid configuration for '{source_id}': {reason}")]
    InvalidConfig {
        /// The source identifier with the bad configuration.
        source_id: String,
        /// Why the configuration is rejected.
        reason: String,
    },

    /// A `subdir` value escapes, or cannot be resolved inside, the bundle.
    #[error("subdir '{subdir}' rejected for '{source_id}': {reason}")]
    SubdirRejected {
        /// The source identifier whose `subdir` was rejected.
        source_id: String,
        /// The offending `subdir` value.
        subdir: String,
        /// Why it was rejected.
        reason: String,
    },

    /// A symlink in the fetched content points outside the bundle directory.
    #[error("symlink escape in '{source_id}': '{path}' points to '{target}'")]
    SymlinkEscape {
        /// The source identifier whose content contains the symlink.
        source_id: String,
        /// Bundle-relative path of the symlink.
        path: String,
        /// The symlink target as stored.
        target: String,
    },

    /// A pinned commit could not be reached from the pinned branch.
    #[error("commit '{commit}' is not reachable from the pinned branch for '{source_id}'")]
    CommitUnreachable {
        /// The source identifier with the unreachable pin.
        source_id: String,
        /// The pinned commit SHA.
        commit: String,
    },

    /// The remote repository does not have the requested branch.
    #[error("branch '{branch}' not found at '{url}' for '{source_id}'")]
    BranchNotFound {
        /// The source identifier.
        source_id: String,
        /// The repository URL.
        url: String,
        /// The missing branch.
        branch: String,
    },

    /// The server answered HTTP 404 (or another not-found status).
    #[error("not found (HTTP {status}) at '{url}'")]
    NotFound {
        /// The URL that was requested.
        url: String,
        /// The HTTP status code.
        status: u16,
    },

    /// The server answered with a redirect; redirects are never followed.
    #[error("'{url}' redirected to '{location}'; update the manifest URL")]
    Redirected {
        /// The URL that was requested.
        url: String,
        /// The redirect target reported by the server.
        location: String,
    },

    /// The remote could not be reached at all (DNS, connect, TLS, timeout).
    #[error("'{url}' is unreachable: {cause}")]
    Unreachable {
        /// The URL or path that was requested.
        url: String,
        /// Underlying failure description.
        cause: String,
    },

    /// The requested acquisition mode is declared but not implemented.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// Description of the unimplemented feature.
        what: String,
    },
}

impl AcquisitionError {
    /// Returns `true` for errors that mean the remote has gone stale or is
    /// unavailable: an HTTP 404, a redirect, an unreachable host, a missing
    /// branch, or an unreachable pinned commit.
    ///
    /// Stale sources are warned about and skipped; they never fail a sync.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::error::AcquisitionError;
    ///
    /// let e = AcquisitionError::NotFound { url: "https://x".into(), status: 404 };
    /// assert!(e.is_stale());
    /// let e = AcquisitionError::DigestMismatch {
    ///     source_id: "s".into(), expected: "a".into(), actual: "b".into(),
    /// };
    /// assert!(!e.is_stale());
    /// ```
    pub fn is_stale(&self) -> bool {
        matches!(
            self,
            AcquisitionError::NotFound { .. }
                | AcquisitionError::Redirected { .. }
                | AcquisitionError::Unreachable { .. }
                | AcquisitionError::BranchNotFound { .. }
                | AcquisitionError::CommitUnreachable { .. }
        )
    }

    /// Returns `true` when the source should be skipped with a warning
    /// rather than reported as rejected: stale remotes and unimplemented modes.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::error::AcquisitionError;
    ///
    /// let e = AcquisitionError::NotImplemented { what: "oci".into() };
    /// assert!(e.is_skip());
    /// ```
    pub fn is_skip(&self) -> bool {
        self.is_stale() || matches!(self, AcquisitionError::NotImplemented { .. })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_acquisition_error_git_display_contains_source_id() {
        let err = AcquisitionError::Git {
            source_id: "hashicorp".to_string(),
            cause: "network unreachable".to_string(),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("hashicorp"),
            "display must contain the source_id; got: {msg}"
        );
        assert!(msg.contains("network unreachable"));
    }

    #[test]
    fn test_acquisition_error_licence_denied_display_contains_class() {
        let err = AcquisitionError::LicenceDenied {
            source_id: "some-source".to_string(),
            class: LicenseClass::StrongCopyleft,
            reason: "GPL not allowed by policy".to_string(),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("StrongCopyleft"),
            "display must contain the LicenseClass debug name; got: {msg}"
        );
        assert!(msg.contains("some-source"));
        assert!(msg.contains("GPL not allowed by policy"));
    }

    #[test]
    fn test_acquisition_error_digest_mismatch_display_contains_both_digests() {
        let err = AcquisitionError::DigestMismatch {
            source_id: "elttam".to_string(),
            expected: "aabbccddeeff0011".to_string(),
            actual: "1100ffeeddccbbaa".to_string(),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("aabbccddeeff0011"),
            "display must contain expected digest; got: {msg}"
        );
        assert!(
            msg.contains("1100ffeeddccbbaa"),
            "display must contain actual digest; got: {msg}"
        );
        assert!(msg.contains("elttam"), "display must contain source_id");
    }

    #[test]
    fn test_acquisition_error_http_display_contains_url() {
        let err = AcquisitionError::Http {
            url: "https://example.com/rules.tar.gz".to_string(),
            cause: "connection timeout".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("https://example.com/rules.tar.gz"));
        assert!(msg.contains("connection timeout"));
    }

    #[test]
    fn test_acquisition_error_io_display_contains_path_and_cause() {
        let err = AcquisitionError::Io {
            path: "/var/cache/xzardgz/rules".to_string(),
            cause: "permission denied".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("/var/cache/xzardgz/rules"));
        assert!(msg.contains("permission denied"));
    }

    #[test]
    fn test_acquisition_error_manifest_parse_display_contains_message() {
        let err = AcquisitionError::ManifestParse("unexpected token at line 3".to_string());
        let msg = err.to_string();
        assert!(msg.contains("manifest parse error"));
        assert!(msg.contains("unexpected token at line 3"));
    }

    #[test]
    fn test_acquisition_error_source_not_found_display_contains_source_id() {
        let err = AcquisitionError::SourceNotFound {
            source_id: "unknown-source".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("unknown-source"));
    }

    #[test]
    fn test_acquisition_error_is_stale_covers_remote_failures() {
        let stale = [
            AcquisitionError::NotFound {
                url: "u".into(),
                status: 404,
            },
            AcquisitionError::Redirected {
                url: "u".into(),
                location: "v".into(),
            },
            AcquisitionError::Unreachable {
                url: "u".into(),
                cause: "c".into(),
            },
            AcquisitionError::BranchNotFound {
                source_id: "s".into(),
                url: "u".into(),
                branch: "b".into(),
            },
            AcquisitionError::CommitUnreachable {
                source_id: "s".into(),
                commit: "c".into(),
            },
        ];
        for e in &stale {
            assert!(e.is_stale(), "{e} must be stale");
            assert!(e.is_skip(), "{e} must be skipped");
        }
    }

    #[test]
    fn test_acquisition_error_rejections_are_not_stale() {
        let hard = [
            AcquisitionError::SubdirRejected {
                source_id: "s".into(),
                subdir: "../x".into(),
                reason: "r".into(),
            },
            AcquisitionError::SymlinkEscape {
                source_id: "s".into(),
                path: "p".into(),
                target: "t".into(),
            },
            AcquisitionError::DigestMismatch {
                source_id: "s".into(),
                expected: "a".into(),
                actual: "b".into(),
            },
            AcquisitionError::InvalidConfig {
                source_id: "s".into(),
                reason: "r".into(),
            },
        ];
        for e in &hard {
            assert!(!e.is_skip(), "{e} must not be a skip");
        }
    }

    #[test]
    fn test_acquisition_error_not_implemented_is_skip_but_not_stale() {
        let e = AcquisitionError::NotImplemented { what: "oci".into() };
        assert!(e.is_skip());
        assert!(!e.is_stale());
    }

    #[test]
    fn test_acquisition_error_non_string_key_display_mentions_key() {
        let e = AcquisitionError::NonStringKey { key: "3562".into() };
        assert!(e.to_string().contains("3562"));
    }

    #[test]
    fn test_acquisition_error_redirected_display_contains_location() {
        let e = AcquisitionError::Redirected {
            url: "https://a".into(),
            location: "https://b".into(),
        };
        assert!(e.to_string().contains("https://b"));
    }
}
