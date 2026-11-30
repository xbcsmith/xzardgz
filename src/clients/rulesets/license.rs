//! Licence classification for ruleset sources.
//!
//! Provides a conservative heuristic classifier that maps SPDX identifiers,
//! free-text licence strings, or the text of a `LICENSE` / `COPYING` file into
//! a broad [`LicenseClass`]. The default policy built into
//! [`LicenseClass::is_allowed_by_default_policy`] and the free function
//! [`default_policy_allows`] permits `Permissive` and `WeakCopyleft` classes
//! and blocks everything else, including `Unknown`.
//!
//! # Matching strategy
//!
//! Identifier matching is token based, never raw substring based. The input is
//! lower-cased and split on every non-alphanumeric character; a licence family
//! matches only when a whole token equals the family name (`mit`, `isc`) or is
//! the family name followed by a version suffix (`gpl3`, `mplv2`). Words such
//! as "Example", "Simple" or "Miscellaneous" therefore never match `mpl`,
//! `epl` or `isc`.
//!
//! When an expression names several licences (for example `MIT OR GPL-3.0`)
//! the most restrictive recognised class wins. This is deliberately
//! conservative: it can only deny more, never allow more.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// LicenseClass
// ---------------------------------------------------------------------------

/// Broad classification of a software licence for policy enforcement.
///
/// The ordering from most to least permissive is:
/// `Permissive` > `WeakCopyleft` > `StrongCopyleft` > `NetworkCopyleft`
/// > `NonCommercial` > `Restricted` > `Unknown`.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::LicenseClass;
///
/// assert!(LicenseClass::Permissive.is_allowed_by_default_policy());
/// assert!(LicenseClass::WeakCopyleft.is_allowed_by_default_policy());
/// assert!(!LicenseClass::StrongCopyleft.is_allowed_by_default_policy());
/// assert!(!LicenseClass::Unknown.is_allowed_by_default_policy());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LicenseClass {
    /// MIT, Apache-2.0, BSD-*, ISC, 0BSD, and similar open licences.
    Permissive,
    /// LGPL-*, MPL-2.0, EPL, CDDL, and similar file-level copyleft licences.
    WeakCopyleft,
    /// GPL-2.0, GPL-3.0, and similar project-level copyleft licences.
    StrongCopyleft,
    /// AGPL-3.0 and similar network-use copyleft licences.
    NetworkCopyleft,
    /// CC-BY-NC and similar licences that prohibit commercial use.
    NonCommercial,
    /// Proprietary, "Commons Clause", "All Rights Reserved", SSPL.
    Restricted,
    /// The licence could not be determined from available information.
    Unknown,
}

impl LicenseClass {
    /// Returns `true` when the **default policy** allows this licence class.
    ///
    /// Default policy: allow `Permissive` and `WeakCopyleft`; deny everything
    /// else, including `Unknown` (to prevent use of unreviewed licences).
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::license::LicenseClass;
    ///
    /// assert!(LicenseClass::Permissive.is_allowed_by_default_policy());
    /// assert!(LicenseClass::WeakCopyleft.is_allowed_by_default_policy());
    /// assert!(!LicenseClass::StrongCopyleft.is_allowed_by_default_policy());
    /// assert!(!LicenseClass::NetworkCopyleft.is_allowed_by_default_policy());
    /// assert!(!LicenseClass::NonCommercial.is_allowed_by_default_policy());
    /// assert!(!LicenseClass::Restricted.is_allowed_by_default_policy());
    /// assert!(!LicenseClass::Unknown.is_allowed_by_default_policy());
    /// ```
    pub fn is_allowed_by_default_policy(&self) -> bool {
        matches!(self, LicenseClass::Permissive | LicenseClass::WeakCopyleft)
    }

    /// Returns a human-readable policy decision string for this class.
    ///
    /// Returns `"allowed"` when [`is_allowed_by_default_policy`] is `true`,
    /// otherwise returns `"denied"`.
    ///
    /// [`is_allowed_by_default_policy`]: LicenseClass::is_allowed_by_default_policy
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::license::LicenseClass;
    ///
    /// assert_eq!(LicenseClass::Permissive.policy_verdict(), "allowed");
    /// assert_eq!(LicenseClass::StrongCopyleft.policy_verdict(), "denied");
    /// assert_eq!(LicenseClass::Unknown.policy_verdict(), "denied");
    /// ```
    pub fn policy_verdict(&self) -> &'static str {
        if self.is_allowed_by_default_policy() {
            "allowed"
        } else {
            "denied"
        }
    }

    /// Returns the restrictiveness rank of a *recognised* class, or `None`
    /// for [`LicenseClass::Unknown`].
    ///
    /// Higher is more restrictive: `Permissive` is 0 and `Restricted` is 5.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::license::LicenseClass;
    ///
    /// assert!(
    ///     LicenseClass::StrongCopyleft.restrictiveness()
    ///         > LicenseClass::Permissive.restrictiveness()
    /// );
    /// assert_eq!(LicenseClass::Unknown.restrictiveness(), None);
    /// ```
    pub fn restrictiveness(&self) -> Option<u8> {
        match self {
            LicenseClass::Permissive => Some(0),
            LicenseClass::WeakCopyleft => Some(1),
            LicenseClass::StrongCopyleft => Some(2),
            LicenseClass::NetworkCopyleft => Some(3),
            LicenseClass::NonCommercial => Some(4),
            LicenseClass::Restricted => Some(5),
            LicenseClass::Unknown => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Split a lower-cased string into alphanumeric tokens.
fn tokens(lower: &str) -> Vec<&str> {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Returns `true` when `token` is `base` optionally followed by a version
/// suffix: nothing, digits (`gpl3`), or `v` plus digits (`gplv3`).
fn token_is_family(token: &str, base: &str) -> bool {
    match token.strip_prefix(base) {
        None => false,
        Some("") => true,
        Some(rest) => {
            let digits = rest.strip_prefix('v').unwrap_or(rest);
            !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
        }
    }
}

/// Returns `true` when the token list contains the consecutive tokens `a`, `b`.
fn has_sequence(toks: &[&str], a: &str, b: &str) -> bool {
    toks.windows(2).any(|w| w[0] == a && w[1] == b)
}

// ---------------------------------------------------------------------------
// classify_license
// ---------------------------------------------------------------------------

/// Classify a licence from its SPDX identifier or free-text licence string.
///
/// The comparison is case-insensitive and token based (see the module
/// documentation). Precedence, checked top to bottom with the first match
/// winning, is deliberately ordered most restrictive first:
///
/// 1. `Restricted`: "commons clause", "proprietary", "all rights reserved",
///    SSPL, BUSL, "elastic license"
/// 2. `NonCommercial`: the tokens `noncommercial`, `non commercial`, or `nc`
/// 3. `NetworkCopyleft`: `agpl*`, `affero`
/// 4. `StrongCopyleft`: `gpl*` (not `lgpl*`), "general public license"
/// 5. `WeakCopyleft`: `lgpl*`, `mpl*`, `mozilla`, `epl*`, `eclipse`,
///    `cddl*`, `eupl*`
/// 6. `Permissive`: `mit`, `apache`, `bsd*`, `isc`, `zlib`, `boost`/`bsl`,
///    `0bsd`, `unlicense`, `cc0`
/// 7. `Unknown` (fallback)
///
/// # Arguments
///
/// * `text` - An SPDX licence identifier or free-text string.
///
/// # Returns
///
/// The [`LicenseClass`] that best describes the licence.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::{LicenseClass, classify_license};
///
/// assert_eq!(classify_license("MIT"), LicenseClass::Permissive);
/// assert_eq!(classify_license("GPL-3.0"), LicenseClass::StrongCopyleft);
/// assert_eq!(classify_license("AGPL-3.0"), LicenseClass::NetworkCopyleft);
/// assert_eq!(classify_license("MIT WITH Commons Clause"), LicenseClass::Restricted);
/// assert_eq!(classify_license("UNKNOWN-9.9"), LicenseClass::Unknown);
/// // Substrings of ordinary words never match a licence family.
/// assert_eq!(classify_license("Example"), LicenseClass::Unknown);
/// assert_eq!(classify_license("Miscellaneous"), LicenseClass::Unknown);
/// ```
pub fn classify_license(text: &str) -> LicenseClass {
    let lower = text.trim().to_lowercase();
    if lower.is_empty() {
        return LicenseClass::Unknown;
    }

    // 1. Restricted. The Commons Clause check must stay first so that
    //    "MIT WITH Commons Clause" never reaches the permissive branch.
    if lower.contains("commons clause")
        || lower.contains("commons-clause")
        || lower.contains("proprietary")
        || lower.contains("all rights reserved")
        || lower.contains("server side public")
        || lower.contains("business source")
        || lower.contains("elastic license")
    {
        return LicenseClass::Restricted;
    }

    let toks = tokens(&lower);
    let has = |t: &str| toks.contains(&t);
    let family = |base: &str| toks.iter().any(|x| token_is_family(x, base));

    if has("sspl") || has("busl") || has("elv2") {
        return LicenseClass::Restricted;
    }

    // 2. NonCommercial: whole-token "nc" (CC-BY-NC-4.0) or the spelled forms.
    if has("noncommercial") || has("nc") || has_sequence(&toks, "non", "commercial") {
        return LicenseClass::NonCommercial;
    }

    // 3. NetworkCopyleft precedes StrongCopyleft because AGPL text also
    //    mentions the GPL.
    if family("agpl") || has("affero") {
        return LicenseClass::NetworkCopyleft;
    }

    let lesser = family("lgpl")
        || lower.contains("lesser general public")
        || lower.contains("library general public");

    // 4. StrongCopyleft.
    if family("gpl") || (lower.contains("general public licen") && !lesser) {
        return LicenseClass::StrongCopyleft;
    }

    // 5. WeakCopyleft.
    if lesser
        || family("mpl")
        || has("mozilla")
        || family("epl")
        || has("eclipse")
        || family("cddl")
        || family("eupl")
        || lower.contains("european union public licen")
    {
        return LicenseClass::WeakCopyleft;
    }

    // 6. Permissive.
    if has("mit")
        || has("apache")
        || family("bsd")
        || has("0bsd")
        || has("isc")
        || has("zlib")
        || has("boost")
        || has("bsl")
        || has("unlicense")
        || has("cc0")
    {
        return LicenseClass::Permissive;
    }

    // 7. Fallback.
    LicenseClass::Unknown
}

// ---------------------------------------------------------------------------
// detect_license_id / classify_license_file
// ---------------------------------------------------------------------------

/// Return the first `n` bytes of `s`, cut on a character boundary.
fn head_of(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Infer an SPDX-style identifier from the text of a `LICENSE` or `COPYING`
/// file.
///
/// Returns `None` when no known licence text is recognised. The returned
/// identifier is chosen so that `classify_license(&id)` yields the class of
/// the text. Detection order is most restrictive first: Commons Clause,
/// SSPL/BUSL/Elastic, Creative Commons NonCommercial, the GNU family (using the
/// title block so that the footer of a GPL file that mentions the LGPL is not
/// mistaken for the LGPL), MPL/EPL/CDDL/EUPL, Apache, BSD, MIT/ISC, and the
/// remaining public-domain style licences. Text that mentions "all rights
/// reserved" or "proprietary" without matching any known licence yields
/// `Proprietary`.
///
/// # Arguments
///
/// * `content` - Full text of a licence file.
///
/// # Returns
///
/// `Some(identifier)` for a recognised licence, otherwise `None`.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::detect_license_id;
///
/// let mit = "MIT License\n\nPermission is hereby granted, free of charge, to any person";
/// assert_eq!(detect_license_id(mit).as_deref(), Some("MIT"));
///
/// let clause = "MIT License\n\"Commons Clause\" License Condition v1.0";
/// assert_eq!(detect_license_id(clause).as_deref(), Some("Commons-Clause"));
///
/// assert_eq!(detect_license_id("hello world"), None);
/// ```
pub fn detect_license_id(content: &str) -> Option<String> {
    let squashed = content
        .to_uppercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if squashed.is_empty() {
        return None;
    }
    let all = squashed.as_str();
    let head = head_of(all, 1200);
    let id = |s: &str| Some(s.to_string());

    // Restrictive riders and source-available licences first.
    if all.contains("COMMONS CLAUSE") {
        return id("Commons-Clause");
    }
    if all.contains("SERVER SIDE PUBLIC LICENSE") {
        return id("SSPL-1.0");
    }
    if all.contains("BUSINESS SOURCE LICENSE") {
        return id("BUSL-1.1");
    }
    if all.contains("ELASTIC LICENSE") {
        return id("Elastic-2.0");
    }
    if all.contains("POLYFORM NONCOMMERCIAL") {
        return id("PolyForm-Noncommercial-1.0.0");
    }
    if all.contains("CREATIVE COMMONS")
        && (all.contains("NONCOMMERCIAL") || all.contains("NON-COMMERCIAL"))
    {
        return if all.contains("4.0") {
            id("CC-BY-NC-4.0")
        } else {
            id("CC-BY-NC")
        };
    }

    // GNU family, title block only. The earliest title in the head wins, so
    // that a GPL file whose footer mentions the LGPL stays a GPL.
    let pos = |needles: &[&str]| needles.iter().filter_map(|n| head.find(n)).min();
    let affero = pos(&["AFFERO GENERAL PUBLIC"]);
    let lesser = pos(&["LESSER GENERAL PUBLIC", "LIBRARY GENERAL PUBLIC"]);
    let gpl = pos(&["GNU GENERAL PUBLIC LICENSE"]);
    let first = [affero, lesser, gpl].into_iter().flatten().min();
    if first.is_some() {
        if first == affero {
            return id("AGPL-3.0");
        }
        if first == lesser {
            return if head.contains("VERSION 2.1") {
                id("LGPL-2.1")
            } else if head.contains("VERSION 2") {
                id("LGPL-2.0")
            } else {
                id("LGPL-3.0")
            };
        }
        return if head.contains("VERSION 2") {
            id("GPL-2.0")
        } else {
            id("GPL-3.0")
        };
    }

    // Other copyleft families.
    if all.contains("MOZILLA PUBLIC LICENSE") {
        return if all.contains("2.0") {
            id("MPL-2.0")
        } else {
            id("MPL-1.1")
        };
    }
    if all.contains("ECLIPSE PUBLIC LICENSE") {
        return if all.contains("2.0") {
            id("EPL-2.0")
        } else {
            id("EPL-1.0")
        };
    }
    if all.contains("COMMON DEVELOPMENT AND DISTRIBUTION LICENSE") {
        return id("CDDL-1.0");
    }
    if all.contains("EUROPEAN UNION PUBLIC LICEN") {
        return id("EUPL-1.2");
    }

    // Permissive families.
    if all.contains("APACHE LICENSE") {
        return if all.contains("VERSION 2.0") {
            id("Apache-2.0")
        } else {
            id("Apache-1.1")
        };
    }
    if all.contains("REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS") {
        return if all.contains("ADVERTISING MATERIALS") {
            id("BSD-4-Clause")
        } else if all.contains("NEITHER THE NAME")
            || all.contains("NAMES OF ITS CONTRIBUTORS")
            || all.contains("MAY BE USED TO ENDORSE")
        {
            id("BSD-3-Clause")
        } else {
            id("BSD-2-Clause")
        };
    }
    if all.contains("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE") || head.contains("MIT LICENSE")
    {
        return id("MIT");
    }
    if all.contains("PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE THIS SOFTWARE") {
        return id("ISC");
    }
    if all.contains("UNENCUMBERED SOFTWARE") {
        return id("Unlicense");
    }
    if all.contains("CC0 1.0") || all.contains("CREATIVE COMMONS ZERO") {
        return id("CC0-1.0");
    }
    if all.contains("BOOST SOFTWARE LICENSE") {
        return id("BSL-1.0");
    }
    if all.contains("ALTERED SOURCE VERSIONS MUST BE PLAINLY MARKED")
        || head.contains("ZLIB LICENSE")
    {
        return id("Zlib");
    }

    // Title block missing: fall back to the whole text for the GNU family.
    if all.contains("AFFERO GENERAL PUBLIC") {
        return id("AGPL-3.0");
    }
    if all.contains("GNU GENERAL PUBLIC LICENSE") {
        return id("GPL-3.0");
    }
    if all.contains("LESSER GENERAL PUBLIC") {
        return id("LGPL-3.0");
    }
    if all.contains("NONCOMMERCIAL") || all.contains("NON-COMMERCIAL") {
        return id("LicenseRef-NonCommercial");
    }
    if all.contains("ALL RIGHTS RESERVED") || all.contains("PROPRIETARY") {
        return id("Proprietary");
    }
    None
}

/// Classify a licence from the raw text of a `LICENSE` or `COPYING` file.
///
/// Equivalent to [`detect_license_id`] followed by [`classify_license`];
/// returns [`LicenseClass::Unknown`] when no licence text is recognised.
///
/// # Arguments
///
/// * `content` - The full text of a licence file.
///
/// # Returns
///
/// The [`LicenseClass`] inferred from the file content.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::{LicenseClass, classify_license_file};
///
/// let mit_text = "Permission is hereby granted, free of charge";
/// assert_eq!(classify_license_file(mit_text), LicenseClass::Permissive);
/// ```
pub fn classify_license_file(content: &str) -> LicenseClass {
    match detect_license_id(content) {
        Some(id) => classify_license(&id),
        None => LicenseClass::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Observation helpers
// ---------------------------------------------------------------------------

/// Choose the most restrictive recognised licence string from `candidates`.
///
/// Candidates that classify as [`LicenseClass::Unknown`] are ignored unless
/// every candidate is unknown, in which case the first candidate is returned
/// so that the raw string is still recorded. Returns `None` for an empty
/// slice.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::select_observed_license;
///
/// let picked = select_observed_license(&["MIT", "GPL-3.0", "Custom"]);
/// assert_eq!(picked.as_deref(), Some("GPL-3.0"));
/// assert_eq!(select_observed_license(&["Custom"]).as_deref(), Some("Custom"));
/// assert_eq!(select_observed_license(&[]), None);
/// ```
pub fn select_observed_license(candidates: &[&str]) -> Option<String> {
    let mut best: Option<(&str, u8)> = None;
    for c in candidates {
        if let Some(rank) = classify_license(c).restrictiveness()
            && best.is_none_or(|(_, r)| rank > r)
        {
            best = Some((c, rank));
        }
    }
    match best {
        Some((s, _)) => Some(s.to_string()),
        None => candidates.first().map(|s| s.to_string()),
    }
}

/// A mismatch between the licence declared in a sources manifest and the
/// licence actually observed in the fetched repository.
///
/// Raised when the two classify differently, including the case where a
/// licence is declared but nothing could be observed (observed class
/// `Unknown`). This is the "licence laundering" signal from the threat model.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::{LicenseClass, LicenseDivergence};
///
/// let d = LicenseDivergence::detect(Some("MIT"), Some("AGPL-3.0")).unwrap();
/// assert_eq!(d.declared_class, LicenseClass::Permissive);
/// assert_eq!(d.observed_class, LicenseClass::NetworkCopyleft);
/// assert!(LicenseDivergence::detect(Some("MIT"), Some("Apache-2.0")).is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseDivergence {
    /// Licence string declared in the sources manifest.
    pub declared: String,
    /// Class of the declared licence.
    pub declared_class: LicenseClass,
    /// Licence string observed in the repository, or `None` if none was found.
    pub observed: Option<String>,
    /// Class of the observed licence (`Unknown` when nothing was observed).
    pub observed_class: LicenseClass,
}

impl LicenseDivergence {
    /// Compare a declared and an observed licence.
    ///
    /// Returns `None` when nothing is declared or the classes agree.
    ///
    /// # Arguments
    ///
    /// * `declared` - Licence from the sources manifest, if any.
    /// * `observed` - Licence observed in the fetched content, if any.
    ///
    /// # Returns
    ///
    /// `Some(LicenseDivergence)` when the declared and observed classes differ.
    ///
    /// # Examples
    ///
    /// ```
    /// use xzardgz::clients::rulesets::license::LicenseDivergence;
    ///
    /// assert!(LicenseDivergence::detect(None, Some("MIT")).is_none());
    /// // Declared MIT but no licence text found at all: unverifiable.
    /// assert!(LicenseDivergence::detect(Some("MIT"), None).is_some());
    /// ```
    pub fn detect(declared: Option<&str>, observed: Option<&str>) -> Option<Self> {
        let declared = declared?;
        let declared_class = classify_license(declared);
        let observed_class = observed.map_or(LicenseClass::Unknown, classify_license);
        if declared_class == observed_class {
            return None;
        }
        Some(LicenseDivergence {
            declared: declared.to_string(),
            declared_class,
            observed: observed.map(str::to_string),
            observed_class,
        })
    }
}

impl std::fmt::Display for LicenseDivergence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "declared licence '{}' ({:?}) differs from observed '{}' ({:?})",
            self.declared,
            self.declared_class,
            self.observed.as_deref().unwrap_or("none found"),
            self.observed_class
        )
    }
}

// ---------------------------------------------------------------------------
// default_policy_allows (free function, kept for backward compatibility)
// ---------------------------------------------------------------------------

/// Returns `true` when the given licence class is permitted by the default policy.
///
/// The default policy allows [`LicenseClass::Permissive`] and
/// [`LicenseClass::WeakCopyleft`]. All other classes, including
/// [`LicenseClass::Unknown`], are denied to avoid accidental use of
/// incompatible or unreviewed licences.
///
/// Prefer [`LicenseClass::is_allowed_by_default_policy`] on new code.
///
/// # Arguments
///
/// * `class` - The licence class to evaluate.
///
/// # Returns
///
/// `true` if the class is allowed, `false` if it is denied.
///
/// # Examples
///
/// ```
/// use xzardgz::clients::rulesets::license::{LicenseClass, default_policy_allows};
///
/// assert!(default_policy_allows(&LicenseClass::Permissive));
/// assert!(default_policy_allows(&LicenseClass::WeakCopyleft));
/// assert!(!default_policy_allows(&LicenseClass::StrongCopyleft));
/// assert!(!default_policy_allows(&LicenseClass::NetworkCopyleft));
/// assert!(!default_policy_allows(&LicenseClass::Unknown));
/// ```
pub fn default_policy_allows(class: &LicenseClass) -> bool {
    class.is_allowed_by_default_policy()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // classify_license: spec-required tests
    // ------------------------------------------------------------------

    #[test]
    fn test_classify_license_mit_is_permissive() {
        assert_eq!(classify_license("MIT"), LicenseClass::Permissive);
    }

    #[test]
    fn test_classify_license_apache_is_permissive() {
        assert_eq!(classify_license("Apache-2.0"), LicenseClass::Permissive);
    }

    #[test]
    fn test_classify_license_bsd_is_permissive() {
        assert_eq!(classify_license("BSD"), LicenseClass::Permissive);
    }

    #[test]
    fn test_classify_license_lgpl_is_weak_copyleft() {
        assert_eq!(classify_license("LGPL-3.0"), LicenseClass::WeakCopyleft);
    }

    #[test]
    fn test_classify_license_mpl_is_weak_copyleft() {
        assert_eq!(classify_license("MPL-2.0"), LicenseClass::WeakCopyleft);
    }

    #[test]
    fn test_classify_license_gpl_is_strong_copyleft() {
        assert_eq!(classify_license("GPL-3.0"), LicenseClass::StrongCopyleft);
    }

    #[test]
    fn test_classify_license_agpl_is_network_copyleft() {
        assert_eq!(classify_license("AGPL-3.0"), LicenseClass::NetworkCopyleft);
    }

    #[test]
    fn test_classify_license_commons_clause_is_restricted() {
        // "Commons Clause" is a licence restriction, not a copyleft.
        // It must NOT be classified as WeakCopyleft.
        assert_eq!(
            classify_license("MIT WITH Commons Clause"),
            LicenseClass::Restricted
        );
        assert_eq!(classify_license("Commons Clause"), LicenseClass::Restricted);
    }

    #[test]
    fn test_classify_license_proprietary_is_restricted() {
        assert_eq!(classify_license("Proprietary"), LicenseClass::Restricted);
    }

    #[test]
    fn test_classify_license_non_commercial_is_nonccommercial() {
        assert_eq!(
            classify_license("CC-BY-NC-4.0"),
            LicenseClass::NonCommercial
        );
        assert_eq!(
            classify_license("non-commercial"),
            LicenseClass::NonCommercial
        );
    }

    #[test]
    fn test_classify_license_empty_string_is_unknown() {
        assert_eq!(classify_license(""), LicenseClass::Unknown);
    }

    #[test]
    fn test_classify_license_unrecognised_string_is_unknown() {
        assert_eq!(classify_license("CUSTOM-9.9"), LicenseClass::Unknown);
        assert_eq!(
            classify_license("my-special-licence"),
            LicenseClass::Unknown
        );
    }

    // ------------------------------------------------------------------
    // LicenseClass::is_allowed_by_default_policy: spec-required tests
    // ------------------------------------------------------------------

    #[test]
    fn test_license_class_permissive_is_allowed_by_default_policy() {
        assert!(LicenseClass::Permissive.is_allowed_by_default_policy());
    }

    #[test]
    fn test_license_class_weak_copyleft_is_allowed_by_default_policy() {
        assert!(LicenseClass::WeakCopyleft.is_allowed_by_default_policy());
    }

    #[test]
    fn test_license_class_strong_copyleft_is_denied_by_default_policy() {
        assert!(!LicenseClass::StrongCopyleft.is_allowed_by_default_policy());
    }

    #[test]
    fn test_license_class_network_copyleft_is_denied_by_default_policy() {
        assert!(!LicenseClass::NetworkCopyleft.is_allowed_by_default_policy());
    }

    #[test]
    fn test_license_class_nonccommercial_is_denied_by_default_policy() {
        assert!(!LicenseClass::NonCommercial.is_allowed_by_default_policy());
    }

    #[test]
    fn test_license_class_restricted_is_denied_by_default_policy() {
        assert!(!LicenseClass::Restricted.is_allowed_by_default_policy());
    }

    #[test]
    fn test_license_class_unknown_is_denied_by_default_policy() {
        assert!(!LicenseClass::Unknown.is_allowed_by_default_policy());
    }

    // ------------------------------------------------------------------
    // LicenseClass::policy_verdict
    // ------------------------------------------------------------------

    #[test]
    fn test_policy_verdict_permissive_returns_allowed() {
        assert_eq!(LicenseClass::Permissive.policy_verdict(), "allowed");
    }

    #[test]
    fn test_policy_verdict_strong_copyleft_returns_denied() {
        assert_eq!(LicenseClass::StrongCopyleft.policy_verdict(), "denied");
    }

    #[test]
    fn test_policy_verdict_unknown_returns_denied() {
        assert_eq!(LicenseClass::Unknown.policy_verdict(), "denied");
    }

    // ------------------------------------------------------------------
    // classify_license: additional SPDX coverage
    // ------------------------------------------------------------------

    #[test]
    fn test_classify_license_bsd3_returns_permissive() {
        assert_eq!(classify_license("BSD-3-Clause"), LicenseClass::Permissive);
    }

    #[test]
    fn test_classify_license_gpl2_returns_strong_copyleft() {
        assert_eq!(classify_license("GPL-2.0"), LicenseClass::StrongCopyleft);
    }

    #[test]
    fn test_classify_license_lgpl3_returns_weak_copyleft() {
        assert_eq!(classify_license("LGPL-3.0"), LicenseClass::WeakCopyleft);
    }

    #[test]
    fn test_classify_license_mpl2_returns_weak_copyleft() {
        assert_eq!(classify_license("MPL-2.0"), LicenseClass::WeakCopyleft);
    }

    #[test]
    fn test_classify_license_agpl3_returns_network_copyleft() {
        assert_eq!(classify_license("AGPL-3.0"), LicenseClass::NetworkCopyleft);
    }

    #[test]
    fn test_classify_license_cc_by_nc_returns_non_commercial() {
        assert_eq!(
            classify_license("CC-BY-NC-4.0"),
            LicenseClass::NonCommercial
        );
    }

    #[test]
    fn test_classify_license_unknown_spdx_returns_unknown() {
        assert_eq!(classify_license("CUSTOM-9.9"), LicenseClass::Unknown);
    }

    #[test]
    fn test_classify_license_is_case_insensitive() {
        assert_eq!(classify_license("mit"), LicenseClass::Permissive);
        assert_eq!(classify_license("gpl-3.0"), LicenseClass::StrongCopyleft);
    }

    // ------------------------------------------------------------------
    // classify_license_file: text heuristics
    // ------------------------------------------------------------------

    #[test]
    fn test_classify_license_file_mit_text_returns_permissive() {
        let text = "MIT License\nPermission is hereby granted, free of charge, to any person";
        assert_eq!(classify_license_file(text), LicenseClass::Permissive);
    }

    #[test]
    fn test_classify_license_file_apache_text_returns_permissive() {
        let text = "Apache License\nVersion 2.0, January 2004";
        assert_eq!(classify_license_file(text), LicenseClass::Permissive);
    }

    #[test]
    fn test_classify_license_file_gpl3_text_returns_strong_copyleft() {
        let text = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007";
        assert_eq!(classify_license_file(text), LicenseClass::StrongCopyleft);
    }

    #[test]
    fn test_classify_license_file_agpl3_text_returns_network_copyleft() {
        let text = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007";
        assert_eq!(classify_license_file(text), LicenseClass::NetworkCopyleft);
    }

    #[test]
    fn test_classify_license_file_mpl2_text_returns_weak_copyleft() {
        let text = "Mozilla Public License Version 2.0";
        assert_eq!(classify_license_file(text), LicenseClass::WeakCopyleft);
    }

    #[test]
    fn test_classify_license_file_empty_returns_unknown() {
        assert_eq!(classify_license_file(""), LicenseClass::Unknown);
    }

    // ------------------------------------------------------------------
    // default_policy_allows (free function)
    // ------------------------------------------------------------------

    #[test]
    fn test_default_policy_allows_permissive_returns_true() {
        assert!(default_policy_allows(&LicenseClass::Permissive));
    }

    #[test]
    fn test_default_policy_allows_weak_copyleft_returns_true() {
        assert!(default_policy_allows(&LicenseClass::WeakCopyleft));
    }

    #[test]
    fn test_default_policy_allows_strong_copyleft_returns_false() {
        assert!(!default_policy_allows(&LicenseClass::StrongCopyleft));
    }

    #[test]
    fn test_default_policy_allows_network_copyleft_returns_false() {
        assert!(!default_policy_allows(&LicenseClass::NetworkCopyleft));
    }

    #[test]
    fn test_default_policy_allows_non_commercial_returns_false() {
        assert!(!default_policy_allows(&LicenseClass::NonCommercial));
    }

    #[test]
    fn test_default_policy_allows_restricted_returns_false() {
        assert!(!default_policy_allows(&LicenseClass::Restricted));
    }

    #[test]
    fn test_default_policy_allows_unknown_returns_false() {
        assert!(!default_policy_allows(&LicenseClass::Unknown));
    }

    // ------------------------------------------------------------------
    // Token matching: negative tests for substring false positives
    // ------------------------------------------------------------------

    #[test]
    fn test_classify_license_example_is_unknown() {
        assert_eq!(classify_license("Example"), LicenseClass::Unknown);
    }

    #[test]
    fn test_classify_license_simple_is_unknown() {
        assert_eq!(classify_license("Simple"), LicenseClass::Unknown);
    }

    #[test]
    fn test_classify_license_miscellaneous_is_unknown() {
        assert_eq!(classify_license("Miscellaneous"), LicenseClass::Unknown);
    }

    #[test]
    fn test_classify_license_words_containing_licence_substrings_are_unknown() {
        for word in [
            "Permit",
            "Submit",
            "Admit",
            "Epley",
            "Mplayer",
            "Disciple",
            "Emitter",
            "Cddlike",
            "Gplanet",
            "Bsdish-ish",
            "Transmit",
        ] {
            assert_eq!(
                classify_license(word),
                LicenseClass::Unknown,
                "'{word}' must not match any licence family"
            );
        }
    }

    #[test]
    fn test_classify_license_spdx_variants_match_by_token() {
        assert_eq!(
            classify_license("GPL-3.0-or-later"),
            LicenseClass::StrongCopyleft
        );
        assert_eq!(classify_license("GPLv3"), LicenseClass::StrongCopyleft);
        assert_eq!(
            classify_license("LGPL-2.1-only"),
            LicenseClass::WeakCopyleft
        );
        assert_eq!(classify_license("EPL-2.0"), LicenseClass::WeakCopyleft);
        assert_eq!(classify_license("CDDL-1.0"), LicenseClass::WeakCopyleft);
        assert_eq!(classify_license("ISC"), LicenseClass::Permissive);
        assert_eq!(classify_license("0BSD"), LicenseClass::Permissive);
        assert_eq!(classify_license("BSL-1.0"), LicenseClass::Permissive);
        assert_eq!(
            classify_license("CC-BY-NC-SA-4.0"),
            LicenseClass::NonCommercial
        );
        assert_eq!(classify_license("SSPL-1.0"), LicenseClass::Restricted);
    }

    #[test]
    fn test_classify_license_ncsa_is_not_non_commercial() {
        // NCSA is a permissive licence; the "nc" token rule must not match it.
        assert_ne!(classify_license("NCSA"), LicenseClass::NonCommercial);
    }

    #[test]
    fn test_classify_license_dual_expression_takes_most_restrictive() {
        assert_eq!(
            classify_license("MIT OR GPL-3.0"),
            LicenseClass::StrongCopyleft
        );
        assert_eq!(
            classify_license("MIT OR Apache-2.0"),
            LicenseClass::Permissive
        );
    }

    #[test]
    fn test_classify_license_commons_clause_hyphenated_is_restricted() {
        assert_eq!(classify_license("Commons-Clause"), LicenseClass::Restricted);
    }

    // ------------------------------------------------------------------
    // detect_license_id / classify_license_file
    // ------------------------------------------------------------------

    #[test]
    fn test_detect_license_id_commons_clause_over_mit_returns_commons_clause() {
        let text = "MIT License\n\nPermission is hereby granted, free of charge, to any person\n\n\"Commons Clause\" License Condition v1.0\nthe right to Sell the Software";
        assert_eq!(detect_license_id(text).as_deref(), Some("Commons-Clause"));
        assert_eq!(classify_license_file(text), LicenseClass::Restricted);
    }

    #[test]
    fn test_detect_license_id_gpl_footer_mentioning_lgpl_stays_gpl() {
        let text = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n...\nuse the GNU Lesser General Public License instead of this License.";
        assert_eq!(detect_license_id(text).as_deref(), Some("GPL-3.0"));
        assert_eq!(classify_license_file(text), LicenseClass::StrongCopyleft);
    }

    #[test]
    fn test_detect_license_id_lgpl_title_returns_lgpl() {
        let text = "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999";
        assert_eq!(detect_license_id(text).as_deref(), Some("LGPL-2.1"));
        assert_eq!(classify_license_file(text), LicenseClass::WeakCopyleft);
    }

    #[test]
    fn test_detect_license_id_cc_noncommercial_returns_non_commercial() {
        let text = "Attribution-NonCommercial 4.0 International\nCreative Commons Corporation";
        assert_eq!(detect_license_id(text).as_deref(), Some("CC-BY-NC-4.0"));
        assert_eq!(classify_license_file(text), LicenseClass::NonCommercial);
    }

    #[test]
    fn test_detect_license_id_apache_wrapped_lines_returns_apache() {
        let text =
            "                                 Apache\n License\n   Version 2.0, January 2004";
        assert_eq!(detect_license_id(text).as_deref(), Some("Apache-2.0"));
    }

    #[test]
    fn test_detect_license_id_bsd_3_clause_returns_bsd3() {
        let text = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that ... Neither the name of the copyright holder nor the names of its contributors may be used";
        assert_eq!(detect_license_id(text).as_deref(), Some("BSD-3-Clause"));
        assert_eq!(classify_license_file(text), LicenseClass::Permissive);
    }

    #[test]
    fn test_detect_license_id_mit_with_all_rights_reserved_is_still_mit() {
        let text = "Copyright (c) 2024 Someone. All rights reserved.\n\nPermission is hereby granted, free of charge, to any person";
        assert_eq!(detect_license_id(text).as_deref(), Some("MIT"));
    }

    #[test]
    fn test_detect_license_id_all_rights_reserved_only_returns_proprietary() {
        assert_eq!(
            detect_license_id("Copyright 2024 Acme. All rights reserved.").as_deref(),
            Some("Proprietary")
        );
    }

    #[test]
    fn test_detect_license_id_unrecognised_text_returns_none() {
        assert_eq!(detect_license_id("just a readme about rules"), None);
        assert_eq!(detect_license_id(""), None);
    }

    // ------------------------------------------------------------------
    // select_observed_license / LicenseDivergence
    // ------------------------------------------------------------------

    #[test]
    fn test_select_observed_license_prefers_most_restrictive_known() {
        assert_eq!(
            select_observed_license(&["MIT", "AGPL-3.0"]).as_deref(),
            Some("AGPL-3.0")
        );
    }

    #[test]
    fn test_select_observed_license_ignores_unknown_when_known_present() {
        assert_eq!(
            select_observed_license(&["Semgrep Rules License", "MIT"]).as_deref(),
            Some("MIT")
        );
    }

    #[test]
    fn test_select_observed_license_all_unknown_returns_first() {
        assert_eq!(
            select_observed_license(&["Custom-A", "Custom-B"]).as_deref(),
            Some("Custom-A")
        );
    }

    #[test]
    fn test_select_observed_license_empty_returns_none() {
        assert_eq!(select_observed_license(&[]), None);
    }

    #[test]
    fn test_license_divergence_detect_same_class_returns_none() {
        assert!(LicenseDivergence::detect(Some("MIT"), Some("Apache-2.0")).is_none());
    }

    #[test]
    fn test_license_divergence_detect_different_class_returns_some() {
        let d = LicenseDivergence::detect(Some("MIT"), Some("GPL-3.0"))
            .expect("MIT vs GPL must diverge");
        assert_eq!(d.declared_class, LicenseClass::Permissive);
        assert_eq!(d.observed_class, LicenseClass::StrongCopyleft);
        assert!(d.to_string().contains("GPL-3.0"));
    }

    #[test]
    fn test_license_divergence_detect_declared_but_nothing_observed_returns_some() {
        let d = LicenseDivergence::detect(Some("MIT"), None).expect("unverifiable declared MIT");
        assert_eq!(d.observed_class, LicenseClass::Unknown);
        assert!(d.observed.is_none());
    }

    #[test]
    fn test_license_divergence_detect_nothing_declared_returns_none() {
        assert!(LicenseDivergence::detect(None, Some("GPL-3.0")).is_none());
    }

    #[test]
    fn test_license_class_restrictiveness_orders_classes() {
        assert!(
            LicenseClass::Restricted.restrictiveness()
                > LicenseClass::NonCommercial.restrictiveness()
        );
        assert_eq!(LicenseClass::Unknown.restrictiveness(), None);
    }
}
