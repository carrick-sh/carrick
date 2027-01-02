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
    assert!(
        said.contains("FAILED at step [2/2 source and list tests]"),
        "{said}"
    );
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
        said.contains("FAILED at step [2/2 records check]"),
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
        &["deep"],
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
        &["deep"],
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
        &["deep"],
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
        &["deep"],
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
        &["deep", "custom/base"],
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
        calls.contains("cargo test --locked -p carrick-linux-abi --test every_number --test features")
            && calls.contains("cargo test --locked -p carrick-guest-linux --test door --test order")
            && calls.contains("cargo test --locked -p carrick-ladder --bin sort_probes --test bare --test facts --test layers --test limits --test plant --test soft_arm64 --test tiers --test workflows"),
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
        &["deep"],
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
        &["deep"],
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
        &["deep"],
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
        &["deep"],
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
        &["deep"],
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
    let (ok, said, calls) = ran(&[("FAKE_DIFF", "M\tclippy.toml")], &["deep"]);
    assert!(ok, "{said}");
    assert!(!calls.contains("cargo clippy "), "{calls}");
    assert!(
        said.contains("top-level workspace/lint config changed (clippy.toml)"),
        "expected warning for top-level clippy.toml: {said}"
    );
}

#[test]
fn default_mode_runs_format_and_source_list_tests_without_clippy_or_mistakes() {
    let sha = "cccccccccccccccccccccccccccccccccccccccc";
    let (ok, said, calls, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-guest-linux/src/door.rs"),
            ("FAKE_HEAD", sha),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(calls.contains("cargo fmt --all --check"), "{calls}");
    assert!(
        calls.contains("cargo test --locked -p carrick-linux-abi --test every_number --test features")
            && calls.contains("cargo test --locked -p carrick-guest-linux --test door --test order")
            && calls.contains("cargo test --locked -p carrick-ladder --bin sort_probes --test bare --test facts --test layers --test limits --test plant --test soft_arm64 --test tiers --test workflows")
            && calls.contains("cargo test --locked -p carrick-ladder --test any_calls -- --exact the_source_says_what_each_call_takes a_seed_is_a_list_and_no_call_is_left_out")
            && calls.contains("cargo test --locked -p carrick-ladder --test native -- --exact early::the_lists_are_the_page"),
        "missing source/list tests in default fast mode: {calls}"
    );
    assert!(
        !calls.contains("cargo clippy "),
        "default mode must skip clippy: {calls}"
    );
    assert!(
        !calls.contains("--bin mistakes "),
        "default mode must skip planted mistakes: {calls}"
    );
    assert_eq!(receipt.trim(), format!("{sha} fast origin/main"), "{said}");
    assert!(said.contains("before-push.sh deep"), "{said}");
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
        let (ok, said, calls) = ran(&[("FAKE_DIFF", &diff)], &["deep"]);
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
    let (ok, said, calls) = ran(
        &[("FAKE_DIFF", "M\tcrates/carrick-ladder/src/lib.rs")],
        &["deep"],
    );
    assert!(ok, "{said}");
    assert!(
        !calls
            .lines()
            .any(|line| line.contains("clippy") && line.contains("-p carrick-guest-linux")),
        "carrick-ladder-only change must not clippy carrick-guest-linux: {calls}"
    );
}

#[test]
fn low_disk_space_warns_without_failing() {
    // 20 GiB free (under 40 GiB threshold): warns, but exit code stays 0.
    let avail = if wrong!(LowDiskWarningSilenced) {
        "104857600"
    } else {
        "20971520"
    };
    let (ok, said, _) = ran(
        &[
            ("FAKE_DIFF", "M\tdocs/linux.md"),
            ("FAKE_DF_AVAIL_KB", avail),
        ],
        &[],
    );
    assert!(ok, "low disk space must only warn, not fail: {said}");
    assert!(
        said.contains("warning: only ") && said.contains("under 40 GB"),
        "expected low-disk warning under 40 GB: {said}"
    );

    // 100 GiB free: no warning.
    let (ok, said, _) = ran(
        &[
            ("FAKE_DIFF", "M\tdocs/linux.md"),
            ("FAKE_DF_AVAIL_KB", "104857600"),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        !said.contains("under 40 GB"),
        "should not warn when >= 40 GB free: {said}"
    );
}

/// Strips `//` line comments so prose mentions (e.g. `// as in Docker`) do not hide a test file.
fn strip_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let code = match line.find("//") {
            Some(pos) => &line[..pos],
            None => line,
        };
        out.push_str(code);
        out.push('\n');
    }
    out
}

/// Returns whether a test file's code (excluding `//` comments) looks like a source- or list-only
/// test (no VM, Docker, or loom/fake model, and reads source/lists).
fn is_source_or_list_test(src: &str) -> bool {
    let code = strip_line_comments(src);
    let has_vm = [
        "build_kernel",
        "Machine::",
        "carrick_bare::alone",
        "carrick_soft",
        "carrick_kvm",
        "on_carrick",
        "launch_case",
        "ForCarrick",
    ]
    .iter()
    .any(|k| code.contains(k));
    let has_docker = code.to_ascii_lowercase().contains("docker")
        || code.contains("on_linux")
        || code.contains("NativeRecord");
    let has_model = code.contains("loom::")
        || code.contains("carrick_model")
        || code.contains("Fake::")
        || code.contains("fake_cpu");
    let reads_source_or_lists = [
        "read_to_string",
        "include_str!",
        "read_dir",
        "CARGO_MANIFEST_DIR",
        "Feature::ALL",
        "SYS_",
    ]
    .iter()
    .any(|k| code.contains(k));
    !has_vm && !has_docker && !has_model && reads_source_or_lists
}

/// Parses `cargo test ... -p <crate> ... --test <name> ... [-- --exact <fn>...]` commands from a
/// shell script (joining backslash-continued lines), returning `(crate, target, exact_names)`.
fn parse_script_cargo_tests(script: &str) -> Vec<(String, String, Vec<String>)> {
    let mut logical = Vec::new();
    let mut buf = String::new();
    for raw in script.lines() {
        let trimmed = raw.trim_end();
        if let Some(prefix) = trimmed.strip_suffix('\\') {
            buf.push_str(prefix);
            buf.push(' ');
        } else {
            buf.push_str(trimmed);
            logical.push(std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        logical.push(buf);
    }

    let mut found = Vec::new();
    for line in logical {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first().copied() == Some("run_exact_tests") && tokens.len() >= 4 {
            let exact = tokens[3..].iter().map(|s| (*s).to_owned()).collect();
            found.push((tokens[1].to_owned(), tokens[2].to_owned(), exact));
            continue;
        }
        if tokens.first().copied() != Some("cargo") || tokens.get(1).copied() != Some("test") {
            continue;
        }
        let mut crate_name: Option<&str> = None;
        let mut targets = Vec::new();
        let mut exact = Vec::new();
        let mut i = 2;
        while i < tokens.len() {
            match tokens[i] {
                "-p" | "--package" if i + 1 < tokens.len() => {
                    crate_name = Some(tokens[i + 1]);
                    i += 2;
                }
                "--test" if i + 1 < tokens.len() => {
                    targets.push(tokens[i + 1]);
                    i += 2;
                }
                "--" => {
                    if tokens.get(i + 1).copied() == Some("--exact") {
                        exact.extend(tokens[i + 2..].iter().map(|s| (*s).to_owned()));
                    }
                    break;
                }
                _ => i += 1,
            }
        }
        if let Some(c) = crate_name {
            for t in targets {
                found.push((c.to_owned(), t.to_owned(), exact.clone()));
            }
        }
    }
    found
}

/// Verifies that every `--exact` test name in a `cargo test` command exists as `fn <name>(` in the
/// corresponding test target's source file(s).
fn missing_exact_tests(root: &Path, parsed: &[(String, String, Vec<String>)]) -> Vec<String> {
    let mut missing = Vec::new();
    for (crate_name, target, exact) in parsed {
        if exact.is_empty() {
            continue;
        }
        let tests_dir = root.join("crates").join(crate_name).join("tests");
        for name in exact {
            let (file_path, fn_name) = if let Some((module, short)) = name.split_once("::") {
                (tests_dir.join(target).join(format!("{module}.rs")), short)
            } else {
                (tests_dir.join(format!("{target}.rs")), name.as_str())
            };
            let needle = format!("fn {fn_name}(");
            let exists = fs::read_to_string(&file_path)
                .map(|src| strip_line_comments(&src).contains(&needle))
                .unwrap_or(false);
            if !exists {
                missing.push(format!("{crate_name} --test {target} -- --exact {name}"));
            }
        }
    }
    missing
}

/// Every workspace test target that only reads source, docs, workflows, Cargo metadata, or ABI/call
/// lists (without starting a VM, Docker, loom/fake model, or kernel build) must be run by
/// `scripts/before-push.sh` or explicitly exempted below with a reason, and every `--exact` test
/// name in `scripts/before-push.sh` must still exist.
#[test]
fn every_source_and_list_test_is_in_before_push() {
    // Test files that match the static heuristic but are intentionally outside default `before-push.sh`.
    const EXEMPT: &[(&str, &str)] = &[
        // Helper script / tool self-tests (not checking repo-wide source or lists).
        ("carrick-ladder", "ask_linux"),
        ("carrick-ladder", "before_push"),
        ("carrick-ladder", "many_times"),
        ("carrick-ladder", "rebalance"),
        ("carrick-ladder", "run_bg"),
        ("carrick-ladder", "stumble_script"),
        ("carrick-ladder", "to_facts"),
        // Runs `cargo clippy` on synthetic examples (~135s on CI).
        ("carrick-ladder", "habits"),
        // Builds the release kernel via `carrick_frames::build`.
        ("carrick-ladder", "reasons"),
        // Unit tests of individual ABI/host types rather than cross-file source/list checks.
        ("carrick-guest-linux", "linux"),
        ("carrick-linux", "pack"),
        ("carrick-linux-abi", "about"),
        ("carrick-linux-abi", "flags"),
        ("carrick-linux-abi", "payload"),
        ("carrick-linux-abi", "time"),
        ("carrick-linux-abi", "who"),
        ("carrick-machine", "ram"),
    ];

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = fs::read_to_string(root.join("scripts/before-push.sh")).expect("before-push.sh");
    let parsed = parse_script_cargo_tests(&script);
    let crates_dir = root.join("crates");
    let mut missing = Vec::new();

    for entry in fs::read_dir(&crates_dir).expect("crates/") {
        let crate_dir = entry.expect("entry").path();
        if !crate_dir.is_dir() {
            continue;
        }
        let crate_name = crate_dir.file_name().unwrap().to_str().unwrap().to_owned();
        let tests_dir = crate_dir.join("tests");
        if !tests_dir.is_dir() {
            continue;
        }
        for file in fs::read_dir(&tests_dir).expect("tests/") {
            let path = file.expect("test entry").path();
            let (target_name, src_path) = if path.extension().and_then(|e| e.to_str()) == Some("rs")
            {
                (path.file_stem().unwrap().to_str().unwrap().to_owned(), path)
            } else if path.is_dir() && path.join("main.rs").is_file() {
                (
                    path.file_name().unwrap().to_str().unwrap().to_owned(),
                    path.join("main.rs"),
                )
            } else {
                continue;
            };
            let text = fs::read_to_string(&src_path).expect("read test");
            if !is_source_or_list_test(&text) {
                continue;
            }
            if EXEMPT.contains(&(crate_name.as_str(), target_name.as_str())) {
                continue;
            }
            let is_present = parsed
                .iter()
                .any(|(c, t, _)| c == &crate_name && t == &target_name)
                && !(wrong!(MissingSourceTestGoesUnnoticed) && target_name == "layers");
            if !is_present {
                missing.push(format!("{crate_name} --test {target_name}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "source/list test missing from scripts/before-push.sh (add it there or exempt with a reason): {missing:?}"
    );

    let bad_exact = missing_exact_tests(&root, &parsed);
    assert!(
        bad_exact.is_empty(),
        "--exact test name in scripts/before-push.sh does not exist: {bad_exact:?}"
    );

    // Self-checks for the parser and comment-stripping heuristic.
    assert!(
        is_source_or_list_test("// as in Docker\nlet _ = include_str!(\"x\");\n"),
        "a comment mentioning Docker must not hide a source/list test"
    );
    let sample = parse_script_cargo_tests(
        "cargo test --locked -p carrick-ladder --test limits --test facts\n",
    );
    assert!(
        !sample
            .iter()
            .any(|(c, t, _)| c == "carrick-ladder" && t == "limit"),
        "prefix `--test limit` must not match `--test limits`"
    );
    assert!(
        !sample
            .iter()
            .any(|(c, t, _)| c == "carrick-linux-abi" && t == "facts"),
        "matching `--test` in another crate must not satisfy a different crate"
    );
    let bogus =
        parse_script_cargo_tests("run_exact_tests carrick-ladder native early::no_such_test\n");
    assert!(
        !missing_exact_tests(&root, &bogus).is_empty(),
        "misspelled --exact test name must be reported"
    );
}

#[test]
fn exact_test_running_fewer_than_named_fails_and_writes_no_receipt() {
    let short = if wrong!(ShortExactTestCountIgnored) {
        "0"
    } else {
        "1"
    };
    let (ok, said, _, receipt) = ran_full(
        &[
            ("FAKE_DIFF", "M\tcrates/carrick-ladder/src/lib.rs"),
            ("FAKE_EXACT_SHORT", short),
        ],
        &[],
    );
    assert!(!ok, "fewer exact tests than named must fail: {said}");
    assert!(
        said.contains("ran ") && said.contains("named test(s)"),
        "expected mismatch count diagnostic: {said}"
    );
    assert!(
        receipt.is_empty(),
        "short exact test run must write no receipt: {receipt:?}"
    );
}
