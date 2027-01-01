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
    assert!(calls.is_empty(), "should not invoke cargo/rustfmt: {calls}");
    assert!(said.contains("did not try:"), "{said}");
}

#[test]
fn format_failure_stops_before_list_tests() {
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
fn clean_ladder_change_runs_records_skips_untouched_mistakes_and_reports_omissions() {
    let (ok, said, calls) = ran(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-ladder/src/facts.rs"),
            ("FAKE_MISTAKES_LIST", "leave   carrick_kernel::Example"),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains("--bin take_records -- --records "),
        "{calls}"
    );
    assert!(
        calls.contains("--bin mistakes -- list --since origin/main --near"),
        "{calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- --since origin/main --near"),
        "{calls}"
    );
    assert!(said.contains("did not try:"), "{said}");
}
