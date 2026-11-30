//! Test support: build throwaway local git repositories with `git2`.
//!
//! This module is public so that both the unit tests and the integration test
//! in `tests/sast_rulesets.rs` can create repositories without a network and
//! without shelling out to `git`. It is not used by production code paths.

use std::path::{Path, PathBuf};

/// A local git repository whose history is built programmatically.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::testing::TestRepo;
///
/// let dir = std::env::temp_dir().join("xzardgz-doc-testrepo");
/// if dir.exists() {
///     std::fs::remove_dir_all(&dir).unwrap();
/// }
/// let repo = TestRepo::init(&dir, "main").unwrap();
/// let sha = repo.commit(&[("rules/a.yaml", "rules:\n  - id: a\n")], "first").unwrap();
/// assert_eq!(sha.len(), 40);
/// ```
pub struct TestRepo {
    /// Working directory of the repository (also usable as a clone URL).
    pub path: PathBuf,
    repo: git2::Repository,
}

impl TestRepo {
    /// Initialise a repository at `path` whose initial branch is `branch`.
    ///
    /// # Errors
    ///
    /// Returns the underlying [`git2::Error`].
    pub fn init(path: &Path, branch: &str) -> Result<Self, git2::Error> {
        let mut opts = git2::RepositoryInitOptions::new();
        opts.initial_head(branch);
        opts.mkpath(true);
        let repo = git2::Repository::init_opts(path, &opts)?;
        Ok(TestRepo {
            path: path.to_path_buf(),
            repo,
        })
    }

    /// Write `files` (relative path, content), stage everything, and commit
    /// on the current branch. Returns the full commit SHA.
    ///
    /// # Errors
    ///
    /// Returns the underlying [`git2::Error`]; file-system failures are
    /// converted into one.
    pub fn commit(&self, files: &[(&str, &str)], message: &str) -> Result<String, git2::Error> {
        for (rel, content) in files {
            let p = self.path.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| git2::Error::from_str(&e.to_string()))?;
            }
            std::fs::write(&p, content).map_err(|e| git2::Error::from_str(&e.to_string()))?;
        }
        self.commit_all(message)
    }

    /// Create a symlink `link` -> `target` in the working tree (unix only)
    /// and commit it. Returns the full commit SHA.
    ///
    /// # Errors
    ///
    /// Returns the underlying [`git2::Error`].
    #[cfg(unix)]
    pub fn commit_symlink(
        &self,
        link: &str,
        target: &str,
        message: &str,
    ) -> Result<String, git2::Error> {
        let p = self.path.join(link);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| git2::Error::from_str(&e.to_string()))?;
        }
        std::os::unix::fs::symlink(target, &p)
            .map_err(|e| git2::Error::from_str(&e.to_string()))?;
        self.commit_all(message)
    }

    /// Stage the whole working tree and commit it.
    fn commit_all(&self, message: &str) -> Result<String, git2::Error> {
        let mut index = self.repo.index()?;
        index.add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)?;
        index.write()?;
        let tree_id = index.write_tree()?;
        let tree = self.repo.find_tree(tree_id)?;
        let sig = git2::Signature::now("xzardgz-test", "test@example.invalid")?;
        let parent = match self.repo.head() {
            Ok(h) => Some(h.peel_to_commit()?),
            Err(_) => None,
        };
        let parents: Vec<&git2::Commit<'_>> = parent.iter().collect();
        let oid = self
            .repo
            .commit(Some("HEAD"), &sig, &sig, message, &tree, &parents)?;
        Ok(oid.to_string())
    }

    /// Create (or move) another branch to the current HEAD commit.
    ///
    /// # Errors
    ///
    /// Returns the underlying [`git2::Error`].
    pub fn branch_here(&self, name: &str) -> Result<(), git2::Error> {
        let head = self.repo.head()?.peel_to_commit()?;
        self.repo.branch(name, &head, true)?;
        Ok(())
    }

    /// The repository location as a string usable as a manifest
    /// `repository_url` (an absolute local path).
    pub fn url(&self) -> String {
        self.path.display().to_string()
    }
}
