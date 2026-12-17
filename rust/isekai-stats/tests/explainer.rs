//! The explainer lists exactly what is counted (`docs/usage_stats_plan.md` §7).
//!
//! `docs/usage-stats.en.md` and `.ja.md` are what a person reads before
//! choosing to share, so a value counted here and missing there -- or listed
//! there and not counted -- is a promise broken one way or the other. Each
//! group's table in each document has to name the same values as the group,
//! in the same order.
//!
//! **Names only.** What each value means is written for people, in two
//! languages, and is checked by reading it; what can drift silently is the
//! list.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// Groups the explainer already lists that this crate does not count yet.
/// Empty since stage S2 (`docs/usage_stats_plan.md` §9); a group drafted in
/// the explainer ahead of its code goes here until it lands.
const PLANNED: &[&str] = &[];

/// Each group's values, in the order the document's tables list them.
///
/// A group is a `### ` heading naming it in backticks, and its values are the
/// first backticked cell of each table row under it.
fn listed(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("## ") {
            current = None;
        } else if let Some(heading) = line.strip_prefix("### ") {
            current = backticked(heading);
            if let Some(group) = &current {
                assert!(
                    groups.insert(group.clone(), Vec::new()).is_none(),
                    "`{group}` has two headings"
                );
            }
        } else if let (Some(group), Some(row)) = (&current, line.strip_prefix("| "))
            && let Some(name) = row.strip_prefix('`').and_then(|r| r.split('`').next())
        {
            groups
                .get_mut(group)
                .expect("inserted")
                .push(name.to_owned());
        }
    }
    groups
}

fn backticked(text: &str) -> Option<String> {
    let mut parts = text.split('`');
    parts.next()?;
    parts.next().map(str::to_owned)
}

fn counted() -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for info in isekai_stats::describe() {
        groups
            .entry(info.group.to_owned())
            .or_default()
            .push(info.name.to_owned());
    }
    groups
}

fn check(name: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs")
        .join(name);
    // A packaged copy of this crate has no `docs/` beside it; the check is the
    // repository's, and runs there.
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not here; nothing to check", path.display());
        return;
    };
    let mut listed = listed(&text);
    for group in PLANNED {
        assert!(
            listed.remove(*group).is_some(),
            "{name} no longer lists `{group}`: if it is counted now, take it out of PLANNED"
        );
    }
    assert_eq!(
        listed,
        counted(),
        "{name} and isekai_stats::describe() disagree"
    );
}

#[test]
fn the_english_explainer_lists_what_is_counted() {
    check("usage-stats.en.md");
}

#[test]
fn the_japanese_explainer_lists_what_is_counted() {
    check("usage-stats.ja.md");
}

#[test]
fn planned_groups_are_not_counted_yet() {
    let counted = counted();
    for group in PLANNED {
        assert!(
            !counted.contains_key(*group),
            "`{group}` is counted: take it out of PLANNED"
        );
    }
}
