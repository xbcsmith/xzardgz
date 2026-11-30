# Security Review Report

Generated at: 2026-11-30T14:41:54Z

Repository: test-repo (https://github.com/org/test-repo)

Workspace: 01M8PEFFJH8TQFVD5H4SAGCJM1

Risk band: MEDIUM

## Summary

Primary language: Rust

Frameworks: None detected

Total findings: 1

Findings by severity:

- MEDIUM: 1

## Findings by Category

### sast

| Severity | CWE | OWASP | File | Symbol | Evidence | Impact | Remediation |
|----------|-----|-------|------|--------|----------|--------|-------------|
| MEDIUM | CWE-327 | A02:2021 - Cryptographic Failures | lib.rs:2 |  | SAST rule rust-md5-usage: MD5 is a cryptographically broken hash function (CWE-327, CWE-328) with known collision vulnerabilities. Use SHA-256 (sha2 crate) or SHA-3 (sha3 crate) for security-sensitive hashing. (matched `md5::compute(data)`) | MD5 is a cryptographically broken hash function (CWE-327, CWE-328) with known collision vulnerabilities. Use SHA-256 (sha2 crate) or SHA-3 (sha3 crate) for security-sensitive hashing. | Review the flagged code against rule rust-md5-usage and replace the insecure construct. |

## Confidence

Average confidence: 0.90

