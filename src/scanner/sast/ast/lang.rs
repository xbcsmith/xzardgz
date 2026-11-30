//! Language enum for the SAST engine.
//!
//! [`Language`] discriminates between AST-backed parsing (Rust via
//! tree-sitter) and the two text-only scanning modes (Regex and Generic).
//! Only `Language::Rust` requires an AST parse; the other variants operate
//! directly on raw file bytes.

use ast_grep_language::SupportLang;
use std::io::Read;
use std::path::Path;

// ---------------------------------------------------------------------------
// Language enum
// ---------------------------------------------------------------------------

/// Language discriminant for the SAST engine.
///
/// Only [`Language::Rust`] has AST-backed matching in Phase 1 of the engine.
/// [`Language::Regex`] and [`Language::Generic`] operate on raw file bytes
/// and do not require a tree-sitter parse.
///
/// # Examples
///
/// ```
/// use xzardgz::scanner::sast::ast::lang::Language;
///
/// assert_eq!(Language::from_extension("rs"), Some(Language::Rust));
/// assert!(Language::Rust.requires_ast());
/// assert!(!Language::Generic.requires_ast());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    /// Rust source code, backed by tree-sitter-rust.
    Rust,
    /// Regex / line-based scanning mode.  No AST parsing.
    Regex,
    /// Generic text scanning mode.  No AST parsing.
    Generic,
}

// ---------------------------------------------------------------------------
// Shebang helpers
// ---------------------------------------------------------------------------

/// Maximum number of bytes read from an extensionless file when probing for a
/// shebang.
pub const SHEBANG_PROBE_BYTES: u64 = 256;

/// Read at most `limit` bytes from the start of `path`.
///
/// Returns `None` if the file cannot be opened or read.
fn read_prefix(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Return `true` if the first line of `text` is a shebang naming a Rust
/// interpreter or runner.
///
/// Recognised interpreter names (the final path component, or the program
/// after `env` and any `-S` flag): `rust-script`, `cargo`, `cargo-script`,
/// `rust`, `rustc`.
fn is_rust_shebang(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("#!") else {
        return false;
    };
    let first_line = rest.lines().next().unwrap_or("");
    let mut words = first_line.split_whitespace();
    let Some(program) = words.next() else {
        return false;
    };
    let base = |p: &str| p.rsplit('/').next().unwrap_or("").to_string();
    let mut name = base(program);
    if name == "env" {
        // Skip env flags such as `-S`, then take the program name.
        name = words
            .find(|w| !w.starts_with('-'))
            .map(base)
            .unwrap_or_default();
    }
    matches!(
        name.as_str(),
        "rust-script" | "cargo" | "cargo-script" | "rust" | "rustc"
    )
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

impl Language {
    /// Detect a language from a file extension (case-insensitive).
    ///
    /// Returns `None` if the extension is not recognised by this engine
    /// version.  Unknown extensions are intentionally left as `None` so
    /// callers can decide whether to fall back to [`Language::Generic`].
    ///
    /// # Arguments
    ///
    /// * `ext` - File extension without a leading dot (e.g. `"rs"`).
    ///
    /// # Returns
    ///
    /// `Some(Language)` when the extension is recognised, `None` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::ast::lang::Language;
    ///
    /// assert_eq!(Language::from_extension("rs"), Some(Language::Rust));
    /// assert_eq!(Language::from_extension("RS"), Some(Language::Rust));
    /// assert_eq!(Language::from_extension("py"), None);
    /// ```
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_lowercase().as_str() {
            "rs" => Some(Language::Rust),
            _ => None,
        }
    }

    /// Detect a language from a full file path.
    ///
    /// The detection strategy is applied in this order:
    ///
    /// 1. If the path has a file extension, attempt [`Language::from_extension`]
    ///    (case-insensitive). A path whose extension is present but not
    ///    recognised is [`Language::Generic`]; the shebang is not consulted.
    /// 2. If the path has no extension, read at most the first
    ///    [`SHEBANG_PROBE_BYTES`] (256) bytes of the file and check whether the
    ///    first line is a shebang that names a Rust interpreter or runner
    ///    (`rust-script`, `cargo` / `cargo-script`, `rust`, or `rustc`, either
    ///    directly or via `/usr/bin/env`). The probe is decoded lossily, so a
    ///    multi-byte UTF-8 sequence cut by the 256-byte boundary does not
    ///    prevent detection.
    /// 3. Default to [`Language::Generic`] if nothing matched. This includes
    ///    extensionless files without a Rust shebang and files that cannot be
    ///    read.
    ///
    /// IO errors during shebang detection are silently ignored and cause the
    /// function to fall through to the `Generic` default. Only the Rust AST and
    /// the Regex/Generic text modes exist in this engine, so no other shebang
    /// is recognised.
    ///
    /// # Arguments
    ///
    /// * `path` - Full or relative path to the file.
    ///
    /// # Returns
    ///
    /// A [`Language`] variant.  Never fails; returns `Generic` as a safe
    /// fallback.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use xzardgz::scanner::sast::ast::lang::Language;
    ///
    /// assert_eq!(Language::from_path(Path::new("src/main.rs")), Language::Rust);
    /// assert_eq!(Language::from_path(Path::new("SRC/MAIN.RS")), Language::Rust);
    /// assert_eq!(Language::from_path(Path::new("script.py")), Language::Generic);
    /// ```
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        if let Some(ext) = path.extension() {
            let ext_str = ext.to_string_lossy();
            if let Some(lang) = Self::from_extension(&ext_str) {
                return lang;
            }
            // Extension exists but is not recognised; fall through to Generic.
            return Language::Generic;
        }

        // No extension: attempt shebang detection on a bounded prefix.
        if let Some(prefix) = read_prefix(path, SHEBANG_PROBE_BYTES) {
            let text = String::from_utf8_lossy(&prefix);
            if is_rust_shebang(&text) {
                return Language::Rust;
            }
        }

        Language::Generic
    }

    /// Map this language to the corresponding ast-grep [`SupportLang`].
    ///
    /// Returns `None` for [`Language::Regex`] and [`Language::Generic`]
    /// because those modes do not use the tree-sitter AST.
    ///
    /// # Returns
    ///
    /// `Some(SupportLang)` for AST-backed languages, `None` for text-only
    /// modes.
    ///
    /// # Examples
    ///
    /// ```
    /// use ast_grep_language::SupportLang;
    /// use xzardgz::scanner::sast::ast::lang::Language;
    ///
    /// assert!(Language::Rust.to_ast_grep().is_some());
    /// assert!(Language::Generic.to_ast_grep().is_none());
    /// ```
    #[must_use]
    pub fn to_ast_grep(self) -> Option<SupportLang> {
        match self {
            Language::Rust => Some(SupportLang::Rust),
            Language::Regex | Language::Generic => None,
        }
    }

    /// Returns `true` if this language variant requires an AST parse.
    ///
    /// Only [`Language::Rust`] returns `true` in Phase 1.
    ///
    /// # Returns
    ///
    /// `true` when the engine must call the tree-sitter parser for this
    /// language; `false` for text-only modes.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::ast::lang::Language;
    ///
    /// assert!(Language::Rust.requires_ast());
    /// assert!(!Language::Regex.requires_ast());
    /// assert!(!Language::Generic.requires_ast());
    /// ```
    #[must_use]
    pub fn requires_ast(self) -> bool {
        self.to_ast_grep().is_some()
    }

    /// Parse a language name as used in Semgrep rule `languages:` lists.
    ///
    /// Matching is case-insensitive.  Returns `None` for names not recognised
    /// by this engine version.
    ///
    /// # Arguments
    ///
    /// * `name` - Language name string from a Semgrep rule YAML file.
    ///
    /// # Returns
    ///
    /// `Some(Language)` when the name is recognised, `None` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::scanner::sast::ast::lang::Language;
    ///
    /// assert_eq!(Language::from_semgrep_name("rust"), Some(Language::Rust));
    /// assert_eq!(Language::from_semgrep_name("RUST"), Some(Language::Rust));
    /// assert_eq!(Language::from_semgrep_name("generic"), Some(Language::Generic));
    /// assert_eq!(Language::from_semgrep_name("java"), None);
    /// ```
    #[must_use]
    pub fn from_semgrep_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "rust" => Some(Language::Rust),
            "regex" => Some(Language::Regex),
            "generic" => Some(Language::Generic),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_from_extension_rust_lower() {
        assert_eq!(Language::from_extension("rs"), Some(Language::Rust));
    }

    #[test]
    fn test_from_extension_uppercase_returns_rust() {
        assert_eq!(Language::from_extension("RS"), Some(Language::Rust));
    }

    #[test]
    fn test_from_extension_unknown_returns_none() {
        assert_eq!(Language::from_extension("py"), None);
    }

    #[test]
    fn test_from_extension_empty_string_returns_none() {
        assert_eq!(Language::from_extension(""), None);
    }

    #[test]
    fn test_from_path_rs_file_detects_rust() {
        let path = Path::new("src/main.rs");
        assert_eq!(Language::from_path(path), Language::Rust);
    }

    #[test]
    fn test_from_path_extensionless_defaults_to_generic() {
        let mut file = tempfile::Builder::new()
            .prefix("sast_lang_test_")
            .suffix("")
            .tempfile()
            .expect("tempfile creation must succeed in tests");
        write!(file, "hello world").expect("write must succeed in tests");
        let lang = Language::from_path(file.path());
        assert_eq!(lang, Language::Generic);
    }

    #[test]
    fn test_from_path_extensionless_with_rust_shebang_detects_rust() {
        let mut file = tempfile::Builder::new()
            .prefix("sast_lang_shebang_")
            .suffix("")
            .tempfile()
            .expect("tempfile creation must succeed in tests");
        write!(file, "#!/usr/bin/env rust\nfn main() {{}}").expect("write must succeed in tests");
        let lang = Language::from_path(file.path());
        assert_eq!(lang, Language::Rust);
    }

    fn extensionless_file_with(content: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::Builder::new()
            .prefix("sast_lang_probe_")
            .suffix("")
            .tempfile()
            .expect("tempfile creation must succeed in tests");
        file.write_all(content)
            .expect("write must succeed in tests");
        file
    }

    #[test]
    fn test_from_path_rust_script_shebang_detects_rust() {
        let f = extensionless_file_with(
            b"#!/usr/bin/env rust-script
fn main() {}
",
        );
        assert_eq!(Language::from_path(f.path()), Language::Rust);
        let f = extensionless_file_with(
            b"#!/usr/bin/env -S cargo +nightly -Zscript
",
        );
        assert_eq!(Language::from_path(f.path()), Language::Rust);
    }

    #[test]
    fn test_from_path_non_rust_shebang_defaults_to_generic() {
        let f = extensionless_file_with(
            b"#!/bin/sh
echo rust
",
        );
        assert_eq!(Language::from_path(f.path()), Language::Generic);
        let f = extensionless_file_with(
            b"#!/usr/bin/env python3
",
        );
        assert_eq!(Language::from_path(f.path()), Language::Generic);
    }

    #[test]
    fn test_from_path_shebang_with_multibyte_char_split_at_probe_boundary_detects_rust() {
        // Place a 3-byte UTF-8 character so that it straddles byte 256, then
        // confirm the lossy decode of the cut prefix still allows detection.
        let mut content = b"#!/usr/bin/env rust-script
// "
        .to_vec();
        while content.len() < 255 {
            content.push(b'a');
        }
        content.extend_from_slice("\u{20AC}".as_bytes()); // bytes 255..258
        content.extend_from_slice(b"\nfn main() {}\n");
        let f = extensionless_file_with(&content);
        assert_eq!(Language::from_path(f.path()), Language::Rust);
    }

    #[test]
    fn test_from_path_invalid_utf8_after_shebang_line_still_detects_rust() {
        let mut content = b"#!/usr/bin/rust\n".to_vec();
        content.extend_from_slice(&[0xff, 0xfe, 0xfd]);
        let f = extensionless_file_with(&content);
        assert_eq!(Language::from_path(f.path()), Language::Rust);
    }

    #[test]
    fn test_from_path_only_reads_probe_prefix_of_large_file() {
        // A shebang beyond the 256-byte probe is not a shebang at all; a large
        // file of non-shebang content stays Generic without being fully read.
        let mut content = vec![b'x'; 1_000_000];
        content.extend_from_slice(b"\n#!/usr/bin/rust\n");
        let f = extensionless_file_with(&content);
        assert_eq!(Language::from_path(f.path()), Language::Generic);
    }

    #[test]
    fn test_from_path_uppercase_extension_detects_rust() {
        assert_eq!(
            Language::from_path(Path::new("lib/MAIN.RS")),
            Language::Rust
        );
        assert_eq!(Language::from_path(Path::new("lib/mod.Rs")), Language::Rust);
    }

    #[test]
    fn test_from_path_uppercase_unknown_extension_defaults_to_generic() {
        assert_eq!(Language::from_path(Path::new("a.PY")), Language::Generic);
    }

    #[test]
    fn test_is_rust_shebang_requires_leading_shebang() {
        assert!(!is_rust_shebang(
            "rust-script
"
        ));
        assert!(!is_rust_shebang(""));
        assert!(!is_rust_shebang("#!\n"));
        assert!(is_rust_shebang("#!/usr/bin/env rust\n"));
        assert!(is_rust_shebang("#!/usr/bin/env rustc"));
    }

    #[test]
    fn test_from_path_nonexistent_extensionless_defaults_to_generic() {
        let path = Path::new("/nonexistent/no_extension_file");
        assert_eq!(Language::from_path(path), Language::Generic);
    }

    #[test]
    fn test_from_path_unknown_extension_defaults_to_generic() {
        let path = Path::new("script.py");
        assert_eq!(Language::from_path(path), Language::Generic);
    }

    #[test]
    fn test_to_ast_grep_rust_returns_some() {
        let result = Language::Rust.to_ast_grep();
        assert!(result.is_some());
        assert_eq!(result, Some(SupportLang::Rust));
    }

    #[test]
    fn test_to_ast_grep_regex_returns_none() {
        assert_eq!(Language::Regex.to_ast_grep(), None);
    }

    #[test]
    fn test_to_ast_grep_generic_returns_none() {
        assert_eq!(Language::Generic.to_ast_grep(), None);
    }

    #[test]
    fn test_requires_ast_rust_is_true() {
        assert!(Language::Rust.requires_ast());
    }

    #[test]
    fn test_requires_ast_generic_is_false() {
        assert!(!Language::Generic.requires_ast());
    }

    #[test]
    fn test_requires_ast_regex_is_false() {
        assert!(!Language::Regex.requires_ast());
    }

    #[test]
    fn test_from_semgrep_name_all_variants() {
        assert_eq!(Language::from_semgrep_name("rust"), Some(Language::Rust));
        assert_eq!(Language::from_semgrep_name("RUST"), Some(Language::Rust));
        assert_eq!(Language::from_semgrep_name("Rust"), Some(Language::Rust));
        assert_eq!(Language::from_semgrep_name("regex"), Some(Language::Regex));
        assert_eq!(Language::from_semgrep_name("REGEX"), Some(Language::Regex));
        assert_eq!(
            Language::from_semgrep_name("generic"),
            Some(Language::Generic)
        );
        assert_eq!(
            Language::from_semgrep_name("GENERIC"),
            Some(Language::Generic)
        );
        assert_eq!(Language::from_semgrep_name("java"), None);
        assert_eq!(Language::from_semgrep_name("python"), None);
        assert_eq!(Language::from_semgrep_name(""), None);
    }
}
