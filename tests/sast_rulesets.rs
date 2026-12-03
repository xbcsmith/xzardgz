//! Integration tests for the ruleset acquisition pipeline.
//!
//! All repositories are local git repositories created in temporary
//! directories; no network is used. The library entry point
//! (`clients::rulesets::sync`) is exercised, not the binary.

use xzardgz::clients::rulesets::cache::{list_cached_bundles_in, read_latest_in};
use xzardgz::clients::rulesets::error::AcquisitionError;
use xzardgz::clients::rulesets::fetch::{Git2Fetcher, MockFetcher};
use xzardgz::clients::rulesets::license::LicenseClass;
use xzardgz::clients::rulesets::sources::{RulesetSourceEntry, SourcesManifest};
use xzardgz::clients::rulesets::sync::{
    SyncOptions, SyncStatus, SyncWarning, sync_all, sync_entry,
};
use xzardgz::clients::rulesets::testing::TestRepo;

const MIT: &str = "MIT License\n\nPermission is hereby granted, free of charge, to any person\n";
const RULE: &str = "rules:\n  - id: r1\n    message: m\n    languages: [regex]\n    severity: WARNING\n    pattern-regex: TODO\n  - id: r2\n    message: m\n    languages: [regex]\n    severity: WARNING\n    pattern-regex: FIXME\n";

fn entry(repo: &TestRepo, branch: &str) -> RulesetSourceEntry {
    RulesetSourceEntry {
        repository_url: repo.url(),
        repository_branch: Some(branch.to_string()),
        license: Some("MIT".to_string()),
        enabled: Some(true),
        ..Default::default()
    }
}

fn fetcher() -> MockFetcher<Git2Fetcher> {
    MockFetcher::new(Git2Fetcher::new())
}

#[test]
fn test_sync_permissive_repo_records_sha_licence_and_allows() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    let sha = repo
        .commit(&[("LICENSE", MIT), ("rules/a.yaml", RULE)], "init")
        .expect("commit");
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let report = sync_entry("perm", &entry(&repo, "main"), &fetcher(), &opts);
    let m = report.manifest().expect("synced");
    assert_eq!(m.resolved_commit.as_deref(), Some(sha.as_str()));
    assert_eq!(m.observed_license.as_deref(), Some("MIT"));
    assert_eq!(m.declared_license.as_deref(), Some("MIT"));
    assert_eq!(m.license_class, LicenseClass::Permissive);
    assert!(m.allowed_by_policy);
    assert_eq!(m.rule_count, 2);
    assert!(
        cache
            .path()
            .join("perm")
            .join(&sha)
            .join("bundle_manifest.yaml")
            .is_file()
    );
}

#[test]
fn test_second_sync_of_same_commit_performs_exactly_one_fetch() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    repo.commit(&[("LICENSE", MIT), ("a.yaml", RULE)], "init")
        .expect("commit");
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let f = fetcher();
    let e = entry(&repo, "main");
    sync_entry("s", &e, &f, &opts);
    let second = sync_entry("s", &e, &f, &opts);
    assert!(matches!(
        second.status,
        SyncStatus::Synced {
            cache_hit: true,
            ..
        }
    ));
    assert_eq!(f.fetch_git_count(), 1);
}

#[test]
fn test_commons_clause_repo_is_denied_but_recorded() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    let lic = format!("{MIT}\n\"Commons Clause\" License Condition v1.0\n");
    repo.commit(&[("LICENSE", lic.as_str()), ("a.yaml", RULE)], "init")
        .expect("commit");
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let report = sync_entry("cc", &entry(&repo, "main"), &fetcher(), &opts);
    let m = report.manifest().expect("recorded");
    assert_eq!(m.license_class, LicenseClass::Restricted);
    assert!(!m.allowed_by_policy);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, SyncWarning::LicenseDenied { .. }))
    );
    assert_eq!(list_cached_bundles_in(cache.path()).len(), 1);
}

#[test]
fn test_subdir_with_parent_traversal_is_rejected() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    repo.commit(&[("LICENSE", MIT), ("a.yaml", RULE)], "init")
        .expect("commit");
    let mut e = entry(&repo, "main");
    e.subdir = Some("../x".to_string());
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let report = sync_entry("t", &e, &fetcher(), &opts);
    assert!(matches!(
        report.status,
        SyncStatus::Failed {
            error: AcquisitionError::SubdirRejected { .. }
        }
    ));
}

#[cfg(unix)]
#[test]
fn test_repo_with_escaping_symlink_is_rejected() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    repo.commit(&[("LICENSE", MIT), ("a.yaml", RULE)], "init")
        .expect("commit");
    repo.commit_symlink("escape.yaml", "/etc/passwd", "link")
        .expect("symlink");
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let report = sync_entry("sl", &entry(&repo, "main"), &fetcher(), &opts);
    assert!(
        matches!(
            report.status,
            SyncStatus::Failed {
                error: AcquisitionError::SymlinkEscape { .. }
            }
        ),
        "got {:?}",
        report.status
    );
    assert!(list_cached_bundles_in(cache.path()).is_empty());
}

#[test]
fn test_missing_branch_warns_and_skips_without_failing_other_sources() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    repo.commit(&[("LICENSE", MIT), ("a.yaml", RULE)], "init")
        .expect("commit");
    let mut manifest = SourcesManifest::new();
    manifest.insert("a-nobranch".to_string(), entry(&repo, "nope"));
    manifest.insert("b-ok".to_string(), entry(&repo, "main"));
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let reports = sync_all(&manifest, None, &fetcher(), &opts).expect("sync_all");
    assert!(matches!(
        reports[0].status,
        SyncStatus::Skipped {
            reason: AcquisitionError::BranchNotFound { .. }
        }
    ));
    assert!(matches!(reports[1].status, SyncStatus::Synced { .. }));
}

#[test]
fn test_resync_after_new_commit_reports_changed_sha_and_updates_pointer() {
    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");
    let repo = TestRepo::init(&work.path().join("r"), "main").expect("init");
    let first = repo
        .commit(&[("LICENSE", MIT), ("a.yaml", RULE)], "one")
        .expect("c1");
    let opts = SyncOptions::new(cache.path().to_path_buf());
    let e = entry(&repo, "main");
    sync_entry("c", &e, &fetcher(), &opts);
    let second = repo.commit(&[("b.yaml", RULE)], "two").expect("c2");
    let report = sync_entry("c", &e, &fetcher(), &opts);
    let changed = report.changed_sha().expect("changed SHA");
    assert_eq!(
        (changed.previous.as_str(), changed.current.as_str()),
        (first.as_str(), second.as_str())
    );
    assert_eq!(
        read_latest_in(cache.path(), "c")
            .expect("pointer")
            .resolved_commit,
        second
    );
}

#[test]
fn test_sync_then_resolve_loads_allowed_and_skips_denied() {
    use xzardgz::scanner::sast::rule::resolve::{
        ResolveConfig, RulesetSkipReason, SearchPaths, resolve_rules_in,
    };

    let work = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("tempdir");

    let allowed_repo = TestRepo::init(&work.path().join("allowed"), "main").expect("init");
    allowed_repo
        .commit(&[("LICENSE", MIT), ("rules/a.yaml", RULE)], "init")
        .expect("commit");

    let denied_rule = "rules:\n  - id: denied-r1\n    message: m\n    languages: [regex]\n    severity: WARNING\n    pattern-regex: TODO\n";
    let denied_repo = TestRepo::init(&work.path().join("denied"), "main").expect("init");
    denied_repo
        .commit(
            &[
                ("LICENSE", "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n"),
                ("rules/a.yaml", denied_rule),
            ],
            "init",
        )
        .expect("commit");

    let opts = SyncOptions::new(cache.path().to_path_buf());
    let ok_report = sync_entry(
        "allowed-src",
        &entry(&allowed_repo, "main"),
        &fetcher(),
        &opts,
    );
    assert!(ok_report.manifest().expect("synced").allowed_by_policy);

    let mut denied_entry = entry(&denied_repo, "main");
    denied_entry.license = Some("AGPL-3.0".to_string());
    let denied_report = sync_entry("denied-src", &denied_entry, &fetcher(), &opts);
    assert!(!denied_report.manifest().expect("synced").allowed_by_policy);

    // 1. Resolving by synced source id via cache_root loads allowed and skips denied.
    let cfg = ResolveConfig {
        cli_rulesets: vec!["allowed-src".to_string(), "denied-src".to_string()],
        cli_ruleset_paths: vec![],
    };
    let search = SearchPaths {
        env_dirs: vec![],
        user_dir: None,
        cache_root: Some(cache.path().to_path_buf()),
    };
    let out = resolve_rules_in(&cfg, &search).expect("resolve");
    assert_eq!(out.rules.len(), 2);
    assert!(out.rules.iter().all(|r| r.ruleset_id == "allowed-src"));
    assert_eq!(out.skipped.len(), 1);
    assert_eq!(out.skipped[0].ruleset_id, "denied-src");
    assert_eq!(
        out.skipped[0].reason,
        RulesetSkipReason::NotAllowedByPolicy {
            license_class: "NetworkCopyleft".to_string(),
        }
    );

    // 2. Passing the cache root as a ruleset path skips latest.yaml,
    //    bundle_manifest.yaml, and the denied bundle directory.
    let path_cfg = ResolveConfig {
        cli_rulesets: vec![],
        cli_ruleset_paths: vec![cache.path().to_path_buf()],
    };
    let path_out = resolve_rules_in(&path_cfg, &SearchPaths::default()).expect("resolve path");
    assert!(path_out.rules.iter().any(|r| r.rule.id == "r1"));
    assert!(path_out.rules.iter().any(|r| r.rule.id == "r2"));
    assert!(
        !path_out.rules.iter().any(|r| r.rule.id == "denied-r1"),
        "denied bundle rules must never load via directory walk"
    );
}
