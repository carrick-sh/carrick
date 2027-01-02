//! `scripts/before-push.sh`: format, list tests, and touched planted mistakes before pushing.
//! `tests/before_push/` has stand-ins for `git`, `cargo`, and `rustfmt`, so no machine or build
//! starts here.
#![cfg(not(target_os = "none"))]

use carrick_ladder::folder::Folder;
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_wire::wrong;
use std::{env, fs, path::Path, process::Command};

fn ran_full(envs: &[(&str, &str)], args: &[&str]) -> (bool, String, String, String) {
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
    let receipt =
        fs::read_to_string(room.join("git-common/carrick-before-push")).unwrap_or_default();
    (out.status.success(), said, calls, receipt)
}

fn ran(envs: &[(&str, &str)], args: &[&str]) -> (bool, String, String) {
    let (ok, said, calls, _) = ran_full(envs, args);
    (ok, said, calls)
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
    assert!(!calls.contains("--bin mistakes -- check"), "{calls}");
    assert!(!calls.contains("--bin mistakes -- --since"), "{calls}");
    assert!(!calls.contains("cargo clippy "), "{calls}");
    assert!(said.contains("FAILED at step [2/5 list tests]"), "{said}");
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
    assert!(!calls.contains("--bin mistakes -- check"), "{calls}");
    assert!(!calls.contains("--bin mistakes -- --since"), "{calls}");
    assert!(!calls.contains("cargo clippy "), "{calls}");
    assert!(
        said.contains("FAILED at step [2/5 records check]"),
        "{said}"
    );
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
        calls.contains("--bin mistakes -- check --since origin/main --near"),
        "{calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- list "),
        "must read the tree once (via check), not list + check: {calls}"
    );
    assert!(
        !calls.contains("cargo clippy "),
        "mistakes check failure must stop before clippy: {calls}"
    );
    assert!(
        said.contains("FAILED at step [3/5 mistakes check]"),
        "must name failing step: {said}"
    );
}

#[test]
fn witness_check_failure_stops_before_clippy_and_mistakes() {
    let (ok, said, calls, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            (
                "FAKE_MISTAKES_LIST",
                "try     carrick_kernel::Example: touched",
            ),
            ("FAKE_MISTAKES_CHECK_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        calls.contains("--bin mistakes -- check --since origin/main --near"),
        "{calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- list "),
        "must read the tree once: {calls}"
    );
    assert!(
        !calls.contains("cargo clippy "),
        "witness check failure must stop before clippy: {calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- --since"),
        "witness check failure must stop before running mistakes: {calls}"
    );
    assert!(receipt.is_empty(), "{receipt}");
    assert!(
        said.contains("FAILED at step [3/5 mistakes check]"),
        "must name failing step: {said}"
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
        calls.contains("--bin mistakes -- check --since origin/main --near"),
        "{calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- list "),
        "must read the tree once: {calls}"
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
            (
                "FAKE_MISTAKES_LIST",
                "new     carrick-ladder memory_may_run_out_anywhere_since_slice_5, foo",
            ),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains("--bin mistakes -- --since origin/main --near"),
        "{calls}"
    );
    for part in [
        "CARGO_TARGET_DIR=target/planted",
        "--cfg carrick_planted",
        "CARRICK_CASE=foo",
        "CARRICK_ALONE=1",
        "cargo test --locked -p carrick-ladder --test stumble -- --exact memory_may_run_out_anywhere_since_slice_5",
    ] {
        assert!(
            said.contains(part),
            "expected `{part}` in fast stumble hint: {said}"
        );
    }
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
        calls.contains("--bin mistakes -- check --since custom/base --near"),
        "{calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- list "),
        "must read the tree once: {calls}"
    );
    assert!(
        !calls.contains("--bin mistakes -- --since custom/base --near"),
        "{calls}"
    );
    assert!(said.contains("did not try:"), "{said}");
}

#[test]
fn dirty_tree_writes_no_receipt() {
    let (ok, said, _, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tdocs/linux.md"),
            ("FAKE_DIRTY", " M docs/linux.md"),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        receipt.is_empty(),
        "must not write a receipt while dirty: {receipt:?}\n{said}"
    );
    assert!(said.contains("working tree is dirty"), "{said}");
}

#[test]
fn head_changed_during_run_writes_no_receipt() {
    let first = "1111111111111111111111111111111111111111";
    let second = if wrong!(ReceiptOnMovedHead) {
        first
    } else {
        "2222222222222222222222222222222222222222"
    };
    let (ok, said, _, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tdocs/linux.md"),
            ("FAKE_HEAD", first),
            ("FAKE_HEAD_SECOND", second),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        receipt.is_empty(),
        "must not write a receipt when HEAD moved: {receipt:?}\n{said}"
    );
    assert!(said.contains("HEAD changed while checks ran"), "{said}");
}

#[test]
fn text_only_change_writes_all_receipt() {
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let (ok, said, _, receipt) = ran_full(
        &[("FAKE_DIFF", "M\tdocs/linux.md"), ("FAKE_HEAD", sha)],
        &[],
    );
    assert!(ok, "{said}");
    assert_eq!(receipt.trim(), format!("{sha} all origin/main"), "{said}");
}

#[test]
fn over_cap_skips_mistakes_run_and_writes_not_tried_receipt() {
    let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let (ok, said, calls, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-kernel/src/lib.rs"),
            ("FAKE_HEAD", sha),
            ("CARRICK_BEFORE_PUSH_CAP", "2"),
            (
                "FAKE_MISTAKES_LIST",
                "try     carrick_kernel::A: touched\ntry     carrick_kernel::B: touched\nnew     carrick_kernel::C: added",
            ),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains("--bin mistakes -- check --since origin/main --near"),
        "{calls}"
    );
    assert!(!calls.contains("--bin mistakes -- list "), "{calls}");
    assert!(
        !calls.contains("--bin mistakes -- --since origin/main --near"),
        "should skip full run over cap: {calls}"
    );
    assert!(said.contains("3 --near mistakes (over cap 2)"), "{said}");
    assert_eq!(
        receipt.trim(),
        format!("{sha} 3-not-tried origin/main"),
        "{said}"
    );
}

fn git_in(dir: &Path, envs: &[(&str, &str)], args: &[&str]) -> (bool, String) {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir).args(args).env_remove("FOR_ASK");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("git");
    let text = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    (out.status.success(), text)
}

fn make_repo_with_hook(room: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let hooks = ladder.join("../../scripts/hooks");
    let remote = room.join("remote.git");
    let work = room.join("work");
    assert!(git_in(room, &[], &["init", "--bare", remote.to_str().unwrap()]).0);
    assert!(
        git_in(
            room,
            &[],
            &["clone", remote.to_str().unwrap(), work.to_str().unwrap()]
        )
        .0
    );
    assert!(git_in(&work, &[], &["config", "user.email", "t@example.com"]).0);
    assert!(git_in(&work, &[], &["config", "user.name", "Test"]).0);
    fs::write(work.join("a.txt"), "one\n").expect("write");
    assert!(git_in(&work, &[], &["add", "a.txt"]).0);
    assert!(git_in(&work, &[], &["commit", "-m", "initial"]).0);
    assert!(git_in(&work, &[], &["push", "-u", "origin", "HEAD:main"]).0);
    assert!(
        git_in(
            &work,
            &[],
            &["config", "core.hooksPath", hooks.to_str().unwrap()]
        )
        .0
    );
    (remote, work)
}

#[test]
fn pre_push_refuses_new_commit_without_receipt_and_allows_with_receipt() {
    let room = Folder::new("pre-push-hook").expect("a folder");
    let (_remote, work) = make_repo_with_hook(&room);

    fs::write(work.join("a.txt"), "two\n").expect("write");
    assert!(git_in(&work, &[], &["commit", "-am", "second"]).0);
    let (_, sha1_raw) = git_in(&work, &[], &["rev-parse", "HEAD"]);
    let sha1 = sha1_raw.trim().to_string();

    // Refused without a receipt.
    let (ok, out) = git_in(&work, &[], &["push", "origin", "HEAD:work/test"]);
    assert!(!ok, "push without receipt must fail: {out}");
    assert!(out.contains("scripts/before-push.sh"), "{out}");

    // Write `all` receipt into git-common-dir and push succeeds.
    let (_, common_raw) = git_in(&work, &[], &["rev-parse", "--git-common-dir"]);
    let receipt = work.join(common_raw.trim()).join("carrick-before-push");
    fs::write(&receipt, format!("{sha1} all\n")).expect("write receipt");
    let (ok, out) = git_in(&work, &[], &["push", "origin", "HEAD:work/test"]);
    assert!(ok, "push with all receipt must succeed: {out}");

    // A new commit invalidates the old receipt.
    fs::write(work.join("a.txt"), "three\n").expect("write");
    assert!(git_in(&work, &[], &["commit", "-am", "third"]).0);
    let (_, sha2_raw) = git_in(&work, &[], &["rev-parse", "HEAD"]);
    let sha2 = sha2_raw.trim().to_string();
    let (ok, out) = git_in(&work, &[], &["push", "origin", "HEAD:work/test"]);
    assert!(!ok, "new commit without receipt must fail: {out}");

    // Write `N-not-tried` receipt with non-default base: push succeeds and prints both notes.
    fs::write(
        &receipt,
        format!("{sha1} all origin/main\n{sha2} 25-not-tried work/base\n"),
    )
    .expect("write receipt");
    let (ok, out) = git_in(&work, &[], &["push", "origin", "HEAD:work/test"]);
    assert!(ok, "push with N-not-tried receipt must succeed: {out}");
    assert!(out.contains("25-not-tried"), "{out}");
    assert!(out.contains("checked against work/base"), "{out}");

    // Pushing two unreceipted refs in one push names both refused commits.
    assert!(git_in(&work, &[], &["checkout", "-b", "br1"]).0);
    fs::write(work.join("a.txt"), "four\n").expect("write");
    assert!(git_in(&work, &[], &["commit", "-am", "four"]).0);
    let (_, s_br1) = git_in(&work, &[], &["rev-parse", "HEAD"]);
    assert!(git_in(&work, &[], &["checkout", "-b", "br2", "HEAD~1"]).0);
    fs::write(work.join("a.txt"), "five\n").expect("write");
    assert!(git_in(&work, &[], &["commit", "-am", "five"]).0);
    let (_, s_br2) = git_in(&work, &[], &["rev-parse", "HEAD"]);
    let (ok, out) = git_in(&work, &[], &["push", "origin", "br1", "br2"]);
    assert!(!ok, "multi-ref push without receipts must fail: {out}");
    assert!(out.contains(s_br1.trim()), "missing br1 sha: {out}");
    assert!(out.contains(s_br2.trim()), "missing br2 sha: {out}");
}

#[test]
fn pre_push_allows_worktree_for_ask_existing_commit_tag_and_delete() {
    let room = Folder::new("pre-push-cases").expect("a folder");
    let (_remote, work) = make_repo_with_hook(&room);

    // Existing remote commit pushed under a new branch name passes without a receipt.
    let (ok, out) = git_in(&work, &[], &["push", "origin", "HEAD:work/alias"]);
    assert!(ok, "existing commit on new branch must pass: {out}");

    // Tag passes without a receipt.
    assert!(git_in(&work, &[], &["tag", "v0"]).0);
    let (ok, out) = git_in(&work, &[], &["push", "origin", "v0"]);
    assert!(ok, "tag push must pass: {out}");

    // Delete push passes without a receipt.
    let (ok, out) = git_in(&work, &[], &["push", "origin", ":work/alias"]);
    assert!(ok, "delete push must pass: {out}");

    // FOR_ASK=1 passes without a receipt and prints the commit + reminder.
    fs::write(work.join("a.txt"), "ask\n").expect("write");
    assert!(git_in(&work, &[], &["commit", "-am", "ask"]).0);
    let (_, ask_sha_raw) = git_in(&work, &[], &["rev-parse", "HEAD"]);
    let ask_sha = ask_sha_raw.trim().to_string();
    let (ok, out) = git_in(
        &work,
        &[("FOR_ASK", "1")],
        &["push", "origin", "HEAD:work/ask"],
    );
    assert!(ok, "FOR_ASK=1 push must pass: {out}");
    assert!(out.contains(&ask_sha), "{out}");
    assert!(out.contains("still needs a receipt"), "{out}");

    // Receipt in --git-common-dir works across worktrees.
    let wt = room.join("wt");
    assert!(
        git_in(
            &work,
            &[],
            &["worktree", "add", "-b", "wt-br", wt.to_str().unwrap()]
        )
        .0
    );
    fs::write(wt.join("a.txt"), "wt\n").expect("write");
    assert!(git_in(&wt, &[], &["commit", "-am", "wt"]).0);
    let (_, wt_sha_raw) = git_in(&wt, &[], &["rev-parse", "HEAD"]);
    let wt_sha = wt_sha_raw.trim().to_string();
    let (ok, out) = git_in(&wt, &[], &["push", "origin", "HEAD:work/wt"]);
    assert!(!ok, "worktree push without receipt must fail: {out}");

    let (_, common_raw) = git_in(&work, &[], &["rev-parse", "--git-common-dir"]);
    let receipt = work.join(common_raw.trim()).join("carrick-before-push");
    fs::write(&receipt, format!("{wt_sha} all\n")).expect("write receipt");
    let (ok, out) = git_in(&wt, &[], &["push", "origin", "HEAD:work/wt"]);
    assert!(ok, "worktree push with common-dir receipt must pass: {out}");
}

#[test]
fn clippy_runs_plain_and_planted_for_touched_crate() {
    let (ok, said, calls) = ran(
        &[("FAKE_DIFF", "M\tcrates/carrick-ladder/tests/fake_names.rs")],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains("cargo clippy --locked --no-deps -p carrick-ladder --all-targets"),
        "expected plain clippy for carrick-ladder: {calls}"
    );
    assert!(
        calls.contains("cargo [planted,dir=target/planted] clippy --locked --no-deps -p carrick-ladder --all-targets"),
        "expected planted clippy in target/planted for carrick-ladder: {calls}"
    );
    assert!(
        !calls.contains("-p carrick-kernel "),
        "should not clippy untouched crates: {calls}"
    );
}

#[test]
fn clippy_runs_bare_metal_kernel_targets_and_lse_for_personality_crate() {
    let (ok, said, calls) = ran(
        &[("FAKE_DIFF", "M\tcrates/carrick-guest-linux/src/paths.rs")],
        &[],
    );
    assert!(ok, "{said}");
    for expected in [
        "cargo clippy --locked --no-deps -p carrick-guest-linux --all-targets",
        "cargo [planted,dir=target/planted] clippy --locked --no-deps -p carrick-guest-linux --all-targets",
        "cargo clippy --locked --no-deps --lib --bins --target ",
        "cargo clippy --locked --no-deps --target x86_64-unknown-none -p carrick-guest-linux -- -D warnings",
        "cargo [planted,dir=target/planted] clippy --locked --no-deps --target x86_64-unknown-none -p carrick-guest-linux -- -D warnings",
        "cargo clippy --locked --no-deps --target aarch64-unknown-none-softfloat -p carrick-guest-linux -- -D warnings",
        "cargo [planted,+lse,dir=target/planted] clippy --locked --no-deps --target aarch64-unknown-none-softfloat -p carrick-guest-linux -- -D warnings",
        "-W clippy::large_stack_frames -W clippy::arithmetic_side_effects -W clippy::disallowed_types",
    ] {
        assert!(
            calls.contains(expected),
            "missing `{expected}` in:\n{calls}"
        );
    }
}

#[test]
fn clippy_batches_multiple_touched_crates_and_covers_all_roles() {
    let (ok, said, calls) = ran(
        &[(
            "FAKE_DIFF",
            "M\tcrates/carrick-kernel/src/lib.rs\nM\tcrates/carrick-wire/src/lib.rs\nM\tcrates/carrick-cpu-x86/src/lib.rs\nM\tcrates/carrick/src/lib.rs\nM\tcrates/carrick-oci/src/lib.rs",
        )],
        &[],
    );
    assert!(ok, "{said}");
    // All touched crates (plus carrick-guest-linux because carrick-kernel changed) batched into one host --all-targets call.
    assert!(
        calls.contains(
            "-p carrick-kernel -p carrick-wire -p carrick-cpu-x86 -p carrick -p carrick-oci -p carrick-guest-linux --all-targets"
        ),
        "expected batched host clippy call: {calls}"
    );
    // kernel role (carrick-kernel + carrick-guest-linux)
    assert!(
        calls.contains("--target x86_64-unknown-none -p carrick-kernel -- -D warnings")
            || calls.contains(
                "--target x86_64-unknown-none -p carrick-kernel -p carrick-guest-linux -- -D warnings"
            )
            || calls.contains(
                "--target x86_64-unknown-none -p carrick-guest-linux -p carrick-kernel -- -D warnings"
            ),
        "missing kernel role: {calls}"
    );
    // guest role (carrick-wire)
    assert!(
        calls.contains("--target x86_64-unknown-none -p carrick-wire -- -D warnings"),
        "missing guest role: {calls}"
    );
    // leaf role (carrick-cpu-x86)
    assert!(
        calls.contains("--target x86_64-unknown-none -p carrick-cpu-x86 -- -D warnings")
            && calls.contains("-A clippy::indexing_slicing"),
        "missing leaf role: {calls}"
    );
    // embedder role (carrick-wire) and batched library role (carrick-oci, carrick)
    assert!(
        calls.contains(
            "-p carrick-wire -- -D warnings -A clippy::todo -W clippy::arithmetic_side_effects"
        ),
        "missing embedder role: {calls}"
    );
    assert!(
        calls.contains("-p carrick-oci -p carrick -- -D warnings -A clippy::todo -W clippy::arithmetic_side_effects -W clippy::expect_used"),
        "missing batched library role: {calls}"
    );
}

#[test]
fn clippy_plain_failure_stops_before_mistakes_and_writes_no_receipt() {
    let (ok, said, calls, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-ladder/tests/fake_names.rs"),
            (
                "FAKE_MISTAKES_LIST",
                "try     carrick_ladder::Example: touched",
            ),
            ("FAKE_CLIPPY_PLAIN_FAIL", "1"),
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(calls.contains("cargo clippy "), "{calls}");
    assert!(
        !calls.contains("--bin mistakes -- --since"),
        "should stop before running mistakes: {calls}"
    );
    assert!(
        receipt.is_empty(),
        "must not write receipt when clippy fails: {receipt}"
    );
    assert!(
        said.contains("FAILED at step [4/5 clippy]"),
        "must name failing step: {said}"
    );
}

#[test]
fn top_level_clippy_toml_change_warns_without_crate_edit() {
    let (ok, said, calls) = ran(&[("FAKE_DIFF", "M\tclippy.toml")], &[]);
    assert!(ok, "{said}");
    assert!(!calls.contains("cargo clippy "), "{calls}");
    assert!(
        said.contains("top-level workspace/lint config changed (clippy.toml)"),
        "expected warning for top-level clippy.toml: {said}"
    );
}

#[test]
fn guest_linux_src_runs_any_calls_and_native_early_checks() {
    let (ok, said, calls) = ran(
        &[("FAKE_DIFF", "M\tcrates/carrick-guest-linux/src/door.rs")],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        calls.contains(
            "cargo test --locked -p carrick-ladder --test any_calls -- --exact the_source_says_what_each_call_takes a_seed_is_a_list_and_no_call_is_left_out"
        ),
        "expected any_calls source check: {calls}"
    );
    assert!(
        calls.contains(
            "cargo test --locked -p carrick-ladder --test native -- --exact early::the_lists_are_the_page"
        ) && calls.contains("early::a_slice_whose_calls_are_here_isnt_early"),
        "expected native early list checks: {calls}"
    );
    assert!(
        !calls.contains("early::the_records_are_what_linux_says")
            && !calls.contains("early::a_case_ends_as_its_facts_say")
            && !calls.contains("early::the_early_programs_are_built_from_their_source"),
        "must not run slow or program-starting native tests: {calls}"
    );
}

#[test]
fn facts_change_runs_native_early_checks_without_any_calls() {
    let (ok, said, calls) = ran(
        &[(
            "FAKE_DIFF",
            "M\tcrates/carrick-ladder/programs/facts/hello.rs",
        )],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        !calls.contains("--test any_calls"),
        "facts-only edit should not run any_calls: {calls}"
    );
    assert!(
        calls.contains("--test native -- --exact")
            && calls.contains("early::a_slice_whose_calls_are_here_isnt_early"),
        "facts edit must run native early checks: {calls}"
    );
}

#[test]
fn unrelated_crate_skips_any_calls_and_native_early_checks() {
    let (ok, said, calls) = ran(&[("FAKE_DIFF", "M\tcrates/carrick-mem/src/lib.rs")], &[]);
    assert!(ok, "{said}");
    assert!(
        !calls.contains("--test any_calls") && !calls.contains("--test native"),
        "unrelated crate should skip both checks: {calls}"
    );
}

#[test]
fn clippy_includes_guest_linux_when_core_kernel_crate_changes() {
    for core in [
        "carrick-mem",
        "carrick-files",
        "carrick-net",
        "carrick-kernel",
    ] {
        let diff = format!("M\tcrates/{core}/src/lib.rs");
        let (ok, said, calls) = ran(&[("FAKE_DIFF", &diff)], &[]);
        assert!(ok, "{core}: {said}");
        assert!(
            calls.contains("-p carrick-guest-linux --all-targets"),
            "{core} change must also clippy carrick-guest-linux: {calls}"
        );
        assert!(
            calls.lines().any(|line| {
                line.contains("--target x86_64-unknown-none")
                    && line.contains("-p carrick-guest-linux")
            }),
            "{core} change must clippy carrick-guest-linux on bare-metal targets: {calls}"
        );
    }
    // Touching an unrelated crate (e.g. carrick-ladder) does not pull in carrick-guest-linux.
    let (ok, said, calls) = ran(&[("FAKE_DIFF", "M\tcrates/carrick-ladder/src/lib.rs")], &[]);
    assert!(ok, "{said}");
    assert!(
        !calls.contains("-p carrick-guest-linux"),
        "carrick-ladder-only change must not clippy carrick-guest-linux: {calls}"
    );
}
