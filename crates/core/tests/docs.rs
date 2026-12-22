//! Keeps `docs/security/crypto.md` from going stale.
//!
//! - Every `sanctum/v2/...` label of `src/` is in the document, and the
//!   document names none that the code does not have.
//! - The same holds for the salt and the info of the Sanctum v1 import, in the
//!   section about it.
//! - Every test that the document cites, written `` `tests/file.rs::name` `` or
//!   `` `src/file.rs::name` `` (relative to the crate), is a `#[test]` of that
//!   file, and every section cites at least one.
//!
//! It checks names, not prose: what the document *says* still needs a reader.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

/// Sections that describe no behaviour of their own.
const SECTIONS_WITHOUT_TESTS: &[&str] = &["Reading this document"];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn document() -> String {
    let path = crate_dir().join("../../docs/security/crypto.md");
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn labels(text: &str) -> BTreeSet<String> {
    // The bare prefix `sanctum/v2/` is not a label.
    let label = Regex::new(r"sanctum/v2/[a-z0-9]+(?:[/-][a-z0-9]+)*").unwrap();
    label
        .find_iter(text)
        .map(|found| found.as_str().to_owned())
        .collect()
}

fn source_labels(dir: &Path, found: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            source_labels(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.extend(labels(&fs::read_to_string(&path).unwrap()));
        }
    }
}

#[test]
fn every_label_of_the_code_is_documented() {
    let mut code = BTreeSet::new();
    source_labels(&crate_dir().join("src"), &mut code);
    let documented = labels(&document());

    assert!(!code.is_empty(), "found no label in src/");
    let missing: Vec<_> = code.difference(&documented).collect();
    assert!(missing.is_empty(), "not in crypto.md: {missing:?}");
    let stale: Vec<_> = documented.difference(&code).collect();
    assert!(
        stale.is_empty(),
        "in crypto.md but not in the code: {stale:?}"
    );
}

#[test]
fn the_v1_import_strings_are_documented() {
    let source = fs::read_to_string(crate_dir().join("src/import/sanctum_v1.rs")).unwrap();
    let document = document();
    let section = document
        .split("\n## ")
        .find(|section| section.starts_with("Sanctum v1 import"))
        .expect("crypto.md has no section on the Sanctum v1 import");

    // The byte strings of the module are its HKDF salt and info.
    let literal = Regex::new(r#"\bb"([^"\n]+)""#).unwrap();
    let code: BTreeSet<&str> = literal
        .captures_iter(&source)
        .map(|found| found.get(1).unwrap().as_str())
        .collect();
    assert_eq!(code.len(), 2, "expected one salt and one info: {code:?}");
    for text in &code {
        assert!(
            section.contains(&format!("`{text}`")),
            "not in the v1 section: {text}"
        );
    }
    // Quoted, unlike the link to the section.
    let v1_label = Regex::new(r#"[`"](sanctum-v1-[^`"\n]+)[`"]"#).unwrap();
    for found in v1_label.captures_iter(&document) {
        let text = &found[1];
        assert!(
            code.contains(text),
            "in crypto.md but not in the code: {text}"
        );
    }
}

#[test]
fn every_cited_test_exists() {
    let cited = Regex::new(r"`([^`\n]*\.rs::[^`\n]*)`").unwrap();
    let form = Regex::new(r"^((?:tests|src)/[a-z0-9_/]+\.rs)::([a-z0-9_]+)$").unwrap();
    let document = document();

    let mut checked = 0;
    for citation in cited.captures_iter(&document) {
        let citation = &citation[1];
        let parts = form
            .captures(citation)
            .unwrap_or_else(|| panic!("badly written test citation: {citation}"));
        let source = fs::read_to_string(crate_dir().join(&parts[1]))
            .unwrap_or_else(|e| panic!("{citation}: cannot read the file: {e}"));
        // A `#[test]`, then only attributes and comments, then the function.
        let test = Regex::new(&format!(
            r"#\[test\]\s*(?:(?:#\[[^\n]*\]|//[^\n]*)\s*)*fn {}\b",
            &parts[2]
        ))
        .unwrap();
        assert!(test.is_match(&source), "no such test: {citation}");
        checked += 1;
    }
    assert!(checked > 0, "crypto.md cites no test");
}

#[test]
fn every_section_cites_a_test() {
    let document = document();
    let bare: Vec<&str> = document
        .split("\n## ")
        .skip(1)
        .filter_map(|section| {
            let title = section.lines().next()?.trim();
            (!SECTIONS_WITHOUT_TESTS.contains(&title) && !section.contains(".rs::"))
                .then_some(title)
        })
        .collect();
    assert!(bare.is_empty(), "sections that name no test: {bare:?}");
}
