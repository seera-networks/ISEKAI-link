//! The usage statistics explainer (`docs/usage-stats.*.md`), and the version
//! a choice to share them is recorded against (`docs/usage_stats_plan.md`
//! §4.5, decision D14).
//!
//! **Its own version, apart from the policy's [`crate::VERSION`].** The
//! policy says *that* the applications may share usage statistics (its
//! section 3.7); this document lists *what* they share. Counting something new
//! changes this document and moves this version, which asks again only those
//! who chose to share -- not everyone, as moving the policy's would.
//!
//! What the documents list is held to what is counted by
//! `isekai-stats/tests/explainer.rs`; this module holds the documents to this
//! version.

use crate::Language;

/// Which version of the explainer this build carries.
///
/// Bump it whenever what is sent changes: a value or a group added, a label
/// value added, anything a person who chose to share would want to know
/// about. A recorded choice to share holds for this version only.
pub const VERSION: &str = "2026-12-19";

/// Where the current Japanese text lives; see [`crate::URL_JA`] for why `main`.
pub const URL_JA: &str =
    "https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.ja.md";
/// The same for the English text.
pub const URL_EN: &str =
    "https://github.com/seera-networks/ISEKAI-link/blob/main/docs/usage-stats.en.md";

/// The explainer in Japanese.
pub const TEXT_JA: &str = include_str!("../../../docs/usage-stats.ja.md");
/// The explainer in English.
pub const TEXT_EN: &str = include_str!("../../../docs/usage-stats.en.md");

/// The explainer in `language`.
pub fn text(language: Language) -> &'static str {
    match language {
        Language::Japanese => TEXT_JA,
        Language::English => TEXT_EN,
    }
}

/// Where the current copy of the explainer in `language` lives.
pub fn url(language: Language) -> &'static str {
    match language {
        Language::Japanese => URL_JA,
        Language::English => URL_EN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The documents say which version they are**, so the applications never
    /// record a choice against a text that calls itself something else.
    #[test]
    fn the_documents_and_the_constant_agree_on_the_version() {
        for (name, text, line) in [
            ("ja", TEXT_JA, format!("版: {VERSION}")),
            ("en", TEXT_EN, format!("Version: {VERSION}")),
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "usage-stats.{name}.md does not state version {VERSION}",
            );
        }
    }

    /// Published, not a draft: nothing left to decide, and no draft banner.
    #[test]
    fn nothing_is_left_undecided() {
        for (name, text, marks) in [
            ("ja", TEXT_JA, ["未定", "下書き"]),
            ("en", TEXT_EN, ["to be decided", "Draft"]),
        ] {
            for mark in marks {
                assert!(
                    !text.contains(mark),
                    "usage-stats.{name}.md still says {mark:?}",
                );
            }
        }
    }

    /// **The policy links this document by its full address**, in the
    /// reader's language. The policy is read outside the repository -- in the
    /// applications, on a terminal -- where a path like `docs/...` leads
    /// nowhere.
    #[test]
    fn the_policy_links_this_document_by_its_full_address() {
        for language in [Language::Japanese, Language::English] {
            let url = url(language);
            assert!(url.starts_with("https://"));
            assert!(
                language.text().contains(url),
                "the policy does not link {url}",
            );
            assert!(text(language).len() > 1000);
            // And back: the explainer links the policy in the same language.
            assert!(
                text(language).contains(language.url()),
                "the explainer does not link {}",
                language.url(),
            );
        }
    }
}
