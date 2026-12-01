//! The README is a map of this crate's modules, so it has to list all of them.
//!
//! **A map rots by omission.** The page was written with one module missing
//! from its table -- `https`, the only control-plane transport a default build
//! has -- and nothing could have noticed: a table is prose, and a reader who
//! does not already know what is in the crate cannot tell a complete one from
//! a short one. A module added later would have gone the same way.
//!
//! Textual on purpose: it reads `src/lib.rs` rather than asking the compiler,
//! so the modules behind a feature are checked whether or not the feature is
//! on.
#![allow(clippy::manual_strip)]

/// Every `pub mod` the crate declares, and every name the README puts in the
/// first column of a table, have to be the same set.
#[test]
fn the_readme_lists_every_module_and_invents_none() {
    let declared: Vec<&str> = include_str!("../src/lib.rs")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub mod "))
        .filter_map(|rest| rest.strip_suffix(';'))
        .collect();
    assert!(declared.len() > 5, "no modules found -- has lib.rs moved?");

    let page = include_str!("../README.md");
    // The first cell of a table row, which is where the module names are.
    let listed: Vec<&str> = page
        .lines()
        .filter(|line| line.starts_with("| `"))
        .flat_map(|line| line.split('|').nth(1).unwrap_or("").split(", "))
        .map(|cell| cell.trim().trim_matches('`'))
        .collect();

    for module in &declared {
        assert!(
            listed.contains(module),
            "`{module}` is a module of this crate and is not in the README's tables",
        );
    }
    for name in &listed {
        assert!(
            declared.contains(name),
            "the README's tables name `{name}`, which is not a module of this crate",
        );
    }
}
