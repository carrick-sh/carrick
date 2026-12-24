//! Every file of tests with a machine runs on arm64 Linux too, or a list says why not. Otherwise a new one would be
//! missing there, and nobody would hear of it.
use carrick_ladder::soft_arm64::{NOT_YET, RUN, TestFile};
use std::{collections::BTreeSet, fs, path::Path};

/// The packages that have such files, those of one CPU's own aside.
const PACKAGES: [&str; 3] = ["carrick", "carrick-bare", "carrick-ladder"];

/// What only a Mac runs on arm64, if not we, says so: the whole file at its top, or a part of it further down.
fn has_a_machine(text: &str) -> bool {
    text.contains(r#"target_os = "macos""#) && text.contains(r#"target_arch = "aarch64""#)
}
fn files() -> Vec<(TestFile, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut all = Vec::new();
    for package in PACKAGES {
        for entry in fs::read_dir(crates.join(package).join("tests")).expect("its tests") {
            let path = entry.expect("a file").path();
            if path.extension().is_some_and(|it| it == "rs") {
                let name = path.file_stem().expect("a name").to_str().expect("UTF-8");
                // This file only looks for the words.
                if name == "soft_arm64" {
                    continue;
                }
                let name = name.to_owned().leak();
                all.push((
                    TestFile { package, name },
                    fs::read_to_string(&path).expect("text"),
                ));
            }
        }
    }
    all
}

#[test]
fn each_file_with_a_machine_is_on_one_list() {
    let listed: Vec<TestFile> = RUN
        .into_iter()
        .chain(NOT_YET.map(|(file, _)| file))
        .collect();
    let once: BTreeSet<TestFile> = listed.iter().copied().collect();
    assert_eq!(once.len(), listed.len(), "one is there twice: {listed:?}");
    let there = files().into_iter().filter(|(_, text)| has_a_machine(text));
    let there: BTreeSet<TestFile> = there.map(|(file, _)| file).collect();
    let missing: Vec<_> = there.difference(&once).collect();
    assert!(
        missing.is_empty(),
        "on neither list of `src/soft_arm64.rs`: {missing:?}"
    );
    let gone: Vec<_> = once.difference(&there).collect();
    assert!(gone.is_empty(), "listed, and has no machine: {gone:?}");
}

/// Each CPU but the soft arm64 one, in the words that `linux.rs` once had. A test that says so in a file that runs there is
/// green without having started a machine.
#[test]
fn no_test_leaves_it_out() {
    let but_ours = r#"cfg(any(target_os = "macos", target_arch = "x86_64"))"#;
    for (file, text) in files() {
        let mut lines = text.lines().zip(1..);
        let left_out = lines.find(|(line, _)| line.contains(but_ours));
        if RUN.contains(&file) {
            assert_eq!(left_out, None, "{file:?} doesn't run all of it");
        }
    }
}
