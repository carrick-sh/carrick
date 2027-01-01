//! `scripts/before-push.sh`: format, list tests, and touched planted mistakes before pushing.
//! `tests/before_push/` has stand-ins for `git`, `cargo`, and `rustfmt`, so no machine or build
//! starts here.
#![cfg(not(target_os = "none"))]

use carrick_ladder::folder::Folder;
use std::{env, fs, path::Path, process::Command};

fn ran(envs: &[(&str, &str)], args: &[&str]) -> (bool, String, String) {
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = env::var("PATH").expect("PATH");
    let room = Folder::new("before-push").expect("a folder");
    let mut cmd = Command::new("sh");
    cmd.arg(ladder.join("../../scripts/before-push.sh"))
        .args(args)
        .env(
            "PATH",
            format!("{}:{path}", ladder.join("tests/before_push").display()),
        )
        .env("ROOM", &*room);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("sh");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("text");
    let calls = fs::read_to_string(room.join("calls")).unwrap_or_default();
    (out.status.success(), said, calls)
}

#[test]
fn text_only_change_skips_rust_and_says_what_it_did_not_try() {
    let (ok, said, calls) = ran(&[("FAKE_DIFF", "M\tdocs/linux.md")], &[]);
    assert!(ok, "{said}");
    assert!(
        !calls.contains("cargo "),
        "should not invoke cargo: {calls}"
    );
    assert!(
        !calls.contains("rustfmt "),
        "should not invoke rustfmt: {calls}"
    );
    assert!(said.contains("did not try:"), "{said}");
}

#[test]
fn unknown_base_stops_immediately() {
    let (ok, said, calls) = ran(&[("FAKE_BAD_BASE", "1")], &["no-such-ref"]);
    assert!(!ok, "{said}");
    assert!(
        calls.contains("git rev-parse --verify no-such-ref"),
        "{calls}"
    );
    assert!(!calls.contains("cargo "), "{calls}");
    assert!(!calls.contains("rustfmt "), "{calls}");
}

#[test]
fn cargo_fmt_failure_stops_before_list_tests() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            ("FAKE_FMT_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(calls.contains("cargo fmt --all --check"), "{calls}");
    assert!(!calls.contains("cargo test "), "{calls}");
}

#[test]
fn rustfmt_failure_stops_before_list_tests() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            ("FAKE_RUSTFMT_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(calls.contains("rustfmt "), "{calls}");
    assert!(!calls.contains("cargo test "), "{calls}");
}

#[test]
fn list_test_failure_stops_before_mistakes() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            ("FAKE_LIST_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(calls.contains("cargo test "), "{calls}");
    assert!(!calls.contains("--bin mistakes"), "{calls}");
}

#[test]
fn records_check_failure_stops_before_mistakes() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-ladder/src/facts.rs"),
            ("FAKE_RECORDS_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        calls.contains("--bin take_records -- --records "),
        "{calls}"
    );
    assert!(!calls.contains("--bin mistakes"), "{calls}");
}

#[test]
fn mistakes_list_failure_is_not_swallowed() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            ("FAKE_MISTAKES_LIST_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        calls.contains("--bin mistakes -- list --since origin/main --near"),
        "{calls}"
    );
}

#[test]
fn touched_mistake_runs_mistakes_and_propagates_failure() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            (
                "FAKE_MISTAKES_LIST",
                "try     carrick_kernel::Example: touched",
            ),
            ("FAKE_MISTAKES_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        calls.contains("--bin mistakes -- list --since origin/main --near"),
        "{calls}"
    );
    assert!(
        calls.contains("--bin mistakes -- --since origin/main --near"),
        "{calls}"
    );
}

#[test]
fn new_case_also_triggers_mistakes_run() {
    let (ok, said, calls) = ran(
        &[
            (
                "FAKE_DIFF",
                "M\tcrates/carrick-ladder/programs/facts/foo.rs",
            ),
            ("FAKE_MISTAKES_LIST", "new     slice3, foo"),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains("--bin mistakes -- --since origin/main --near"),
        "{calls}"
    );
}

#[test]
fn untracked_files_are_included_in_tier_check() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tdocs/linux.md"),
            ("FAKE_UNTRACKED", "crates/carrick-ladder/src/new.rs"),
            ("FAKE_MISTAKES_LIST", "leave   carrick_kernel::Example"),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(calls.contains("cargo fmt --all --check"), "{calls}");
    assert!(
        calls.contains("--bin take_records -- --records "),
        "{calls}"
    );
}

#[test]
fn renamed_files_pass_both_names_to_tier_check() {
    // Alongside a text-only file, a rename out of crates/carrick-ladder/ into docs/ must still
    // trigger Rust checks and records (if the rename is dropped, only docs/linux.md remains).
    let (ok, said, calls) = ran(
        &[
            (
                "FAKE_DIFF",
                "M\tdocs/linux.md\nR100\tcrates/carrick-ladder/src/old.rs\tdocs/other.md",
            ),
            ("FAKE_MISTAKES_LIST", "leave   carrick_kernel::Example"),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(calls.contains("cargo fmt --all --check"), "{calls}");
    assert!(
        calls.contains("--bin take_records -- --records "),
        "{calls}"
    );
}

#[test]
fn custom_base_uses_merge_base_and_runs_all_expected_checks() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-ladder/src/facts.rs"),
            ("FAKE_MERGE_BASE", "abc1234"),
            ("FAKE_MISTAKES_LIST", "leave   carrick_kernel::Example"),
        ],
        &["custom/base"],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains("git rev-parse --verify custom/base"),
        "{calls}"
    );
    assert!(calls.contains("git merge-base custom/base HEAD"), "{calls}");
    assert!(calls.contains("git diff --name-status abc1234"), "{calls}");
    assert!(calls.contains("cargo fmt --all --check"), "{calls}");
    assert!(
        calls.lines().any(|l| {
            l.starts_with("rustfmt --edition 2024 --check crates/carrick-ladder/programs/")
                && !l.contains("programs/std/")
        }),
        "missing rustfmt for programs/*.rs: {calls}"
    );
    assert!(
        calls.lines().any(|l| l
            .starts_with("rustfmt --edition 2024 --check crates/carrick-ladder/programs/std/src/")),
        "missing rustfmt for programs/std/src: {calls}"
    );
    assert!(
        calls.contains("cargo test --locked -p carrick-ladder --test facts --test soft_arm64 --test plant --test workflows"),
        "{calls}"
    );
    assert!(
        calls.contains("--bin take_records -- --records "),
        "{calls}"
    );
    assert!(
        calls.contains("--bin mistakes -- list --since custom/base --near"),
        "{calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- --since custom/base --near"),
        "{calls}"
    );
    assert!(said.contains("did not try:"), "{said}");
}
