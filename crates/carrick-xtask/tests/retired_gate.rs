#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-end: the built `retired-tests` command over a real git history.

use carrick_xtask::accept::AcceptReceipt;
use carrick_xtask::ci_receipt::{
    RETIRED_TESTS_DIR, diff_with_retired, parse_retired_test, retired_test_filename,
};
use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn write(root: &Path, path: &str, body: &str) {
    let full = root.join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, body).unwrap();
}

fn remove(root: &Path, path: &str) {
    std::fs::remove_file(root.join(path)).unwrap();
}

fn commit(root: &Path, message: &str) -> String {
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", message]);
    git(root, &["rev-parse", "HEAD"])
}

fn manifest(lanes: &str, extra: &str) -> String {
    format!(
        "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n[package.metadata.carrick.test-lanes]\n{lanes}\n{extra}"
    )
}

fn repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    dir
}

/// The built command: exit code and combined output.
fn check(root: &Path, base: &str, head: &str) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .args(["retired-tests", "--base", base, "--head", head])
        .env_remove("CARRICK_AUTHORITY_BASE")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap(), text)
}

#[test]
fn a_renamed_kvm_test_fails_until_a_retired_entry_is_added() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn old_name() {}\n#[test]\nfn kept() {}\n",
    );
    let base = commit(root, "base");

    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn new_name() {}\n#[test]\nfn kept() {}\n",
    );
    let renamed = commit(root, "rename");

    let (code, err) = check(root, &base, &renamed);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("test = \"kvm_witness::old_name\""), "{err}");
    assert!(
        err.contains(".github/retired-tests/kvm_witness--old_name.toml"),
        "{err}"
    );
    assert!(err.contains("(lane kvm)"), "{err}");
    assert!(!err.contains("kept"), "{err}");

    write(
        root,
        ".github/retired-tests/kvm_witness--old_name.toml",
        "test = \"kvm_witness::old_name\"\nreason = \"renamed\"\nreplaced_by = \"kvm_witness::new_name\"\npr = 1\n",
    );
    let declared = commit(root, "declare");
    assert_eq!(check(root, &base, &declared).0, 0);
}

/// A helper module moved out of its test binary's root file is still that
/// binary's test, with the same name.
#[test]
fn a_module_moved_to_its_own_file_is_the_same_test() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/witness.rs",
        "mod common { #[test] fn kept() {} }\n",
    );
    let base = commit(root, "base");

    write(root, "crates/demo/tests/witness.rs", "mod common;\n");
    write(
        root,
        "crates/demo/tests/common/mod.rs",
        "#[test]\nfn kept() {}\n",
    );
    let moved = commit(root, "move the module out");
    let (code, out) = check(root, &base, &moved);
    assert_eq!(code, 0, "{out}");
}

/// The file's directory names no binary: a helper module of `witness` (kvm)
/// is not the independent `common` target (manual), so deleting its test is
/// seen, in the lane of the binary that runs it.
#[test]
fn a_helper_module_test_takes_its_owning_targets_lane() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest(
            "witness = \"kvm\"\ncommon = \"manual\"",
            "[[test]]\nname = \"common\"\npath = \"tests/manual.rs\"\n",
        ),
    );
    write(root, "crates/demo/tests/witness.rs", "mod common;\n");
    write(
        root,
        "crates/demo/tests/common/mod.rs",
        "#[test]\nfn kept() {}\n",
    );
    write(root, "crates/demo/tests/manual.rs", "#[test]\nfn hw() {}\n");
    let base = commit(root, "base");

    remove(root, "crates/demo/tests/common/mod.rs");
    write(root, "crates/demo/tests/common/mod.rs", "// emptied\n");
    let dropped = commit(root, "drop the helper's test");
    let (code, out) = check(root, &base, &dropped);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("test = \"witness::common::kept\""), "{out}");
    assert!(out.contains("(lane kvm)"), "{out}");
    assert!(!out.contains("hw"), "{out}");
}

const NESTED_OLD: &str =
    "pub fn lib() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn old() {}\n}\n";

/// The printed entry is the one the receipt gate consumes: nested module path
/// included, accepted by the PR check and by `diff_with_retired`.
#[test]
fn the_printed_entry_for_a_nested_test_is_the_one_the_receipt_gate_consumes() {
    let dir = repo();
    let root = dir.path();
    write(root, "crates/demo/Cargo.toml", &manifest("", ""));
    write(root, "crates/demo/src/lib.rs", NESTED_OLD);
    let base = commit(root, "base");
    write(root, "crates/demo/src/lib.rs", "#[test]\nfn kept() {}\n");
    let removed = commit(root, "remove the test");

    let (code, out) = check(root, &base, &removed);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("test = \"demo::tests::old\""), "{out}");
    let printed = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("test = "))
        .unwrap();

    let toml = format!("test = {printed}\nreason = \"removed\"\npr = 1\n");
    let entry_rel = format!(
        "{RETIRED_TESTS_DIR}/{}",
        retired_test_filename("demo::tests::old")
    );
    write(root, &entry_rel, &toml);
    let declared = commit(root, "declare");
    let (code, out) = check(root, &base, &declared);
    assert_eq!(code, 0, "{out}");

    // The receipt gate reads the same entry as retiring the test.
    let trees = tempfile::tempdir().unwrap();
    let tree = |name: &str, rev: &str| {
        let path = trees.path().join(name);
        std::fs::create_dir_all(&path).unwrap();
        let archive = Command::new("git")
            .args(["archive", rev])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(archive.status.success());
        let mut tar = Command::new("tar")
            .args(["-x", "-C"])
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut tar.stdin.take().unwrap(), &archive.stdout).unwrap();
        assert!(tar.wait().unwrap().success());
        path
    };
    let (base_tree, cand_tree) = (tree("base", &base), tree("cand", &declared));
    let receipt = |started: &[&str]| -> AcceptReceipt {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "timestamp": "20261010-000000",
            "head": "a".repeat(40),
            "clean_tree": true,
            "phase": "host",
            "profile": "no-docker",
            "overall": "PASS", "failures": [],
            "steps": [{
                "name": "unit", "command": "just unit", "exit_code": 0, "log_path": "unit.log", "duration_s": 1.0, "passed": true,
                "started_tests": started, "finished_binaries": ["demo"],
            }],
        }))
        .unwrap()
    };
    let retired = vec![parse_retired_test(&toml, Path::new(&entry_rel)).unwrap()];
    let diff = diff_with_retired(
        &receipt(&["demo::kept", "demo::tests::old"]),
        &receipt(&["demo::kept"]),
        &retired,
        &base_tree,
        &cand_tree,
    )
    .unwrap();
    assert!(diff.new.is_empty(), "{:?}", diff.new);
}

#[test]
fn an_unrelated_follow_on_pr_after_a_declared_retirement_passes_with_warning() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn old_name() {}\n#[test]\nfn kept() {}\n",
    );
    let base = commit(root, "base");

    // R1: rename the KVM-lane test and declare the retirement.
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn new_name() {}\n#[test]\nfn kept() {}\n",
    );
    write(
        root,
        ".github/retired-tests/kvm_witness--old_name.toml",
        "test = \"kvm_witness::old_name\"\nreason = \"renamed in R1\"\nreplaced_by = \"kvm_witness::new_name\"\npr = 9999\n",
    );
    let r1 = commit(root, "R1: rename and declare");
    let (code, out) = check(root, &base, &r1);
    assert_eq!(code, 0, "R1 must pass: {out}");
    assert!(!out.contains("stale retired-test declaration"), "{out}");

    // R2: an unrelated follow-on PR whose base contains R1 must pass
    // (stale declaration warns without failing ci-ok, matching ci_receipt).
    write(root, "README.md", "unrelated follow-on change\n");
    let r2 = commit(root, "R2: unrelated follow-on");
    let (code, out) = check(root, &r1, &r2);
    assert_eq!(code, 0, "R2 must pass with stale warning: {out}");
    assert!(
        out.contains("WARNING: stale retired-test declaration"),
        "{out}"
    );
    assert!(out.contains("kvm_witness::old_name"), "{out}");

    // Also verify through `lint-source` (the exact `ci-ok` entry point).
    let lint_out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env("CARRICK_AUTHORITY_BASE", &r1)
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        // No probe range in this fixture; the opt-out names that deliberately.
        .env("CARRICK_LINT_NO_BASE", "1")
        .output()
        .unwrap();
    let lint_stdout = String::from_utf8_lossy(&lint_out.stdout);
    assert!(
        lint_stdout.contains("lint-source: retired-tests: ok"),
        "expected lint-source retired-tests to pass on R2:\nstdout: {lint_stdout}\nstderr: {}",
        String::from_utf8_lossy(&lint_out.stderr)
    );
    assert!(
        lint_stdout.contains("WARNING: stale retired-test declaration"),
        "expected stale warning in lint-source stdout:\n{lint_stdout}"
    );
}

#[test]
fn a_retroactive_declaration_warns_without_failing_and_undeclared_deletion_still_fails() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn kept() {}\n",
    );
    let base = commit(root, "base");

    // Retroactive declaration (like #3685): test is absent in both base and head
    // (still needed against an older receipted main ancestor). Must warn, not fail.
    write(
        root,
        ".github/retired-tests/kvm_witness--already_gone.toml",
        "test = \"kvm_witness::already_gone\"\nreason = \"old rename still in receipted baseline\"\npr = 3685\n",
    );
    let declared = commit(root, "add retroactive declaration");

    let (code, out) = check(root, &base, &declared);
    assert_eq!(
        code, 0,
        "retroactive/stale declaration must warn, not fail: {out}"
    );
    assert!(
        out.contains("WARNING: stale retired-test declaration"),
        "{out}"
    );
    assert!(out.contains("kvm_witness::already_gone"), "{out}");

    // A later undeclared deletion beside that carried declaration must still fail.
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "// dropped kept without declaring\n",
    );
    let dropped = commit(root, "drop kept without declaration");
    let (code, err) = check(root, &declared, &dropped);
    assert_eq!(
        code, 1,
        "undeclared deletion must fail even beside stale declarations: {err}"
    );
    assert!(err.contains("kvm_witness::kept"), "{err}");
    assert!(err.contains("(lane kvm)"), "{err}");
    assert!(
        err.contains("WARNING: stale retired-test declaration"),
        "{err}"
    );

    // Pruning the declaration once baselines roll past removes the warning.
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn kept() {}\n",
    );
    remove(root, ".github/retired-tests/kvm_witness--already_gone.toml");
    let cleaned = commit(root, "prune stale declaration");
    let (code, out) = check(root, &base, &cleaned);
    assert_eq!(code, 0, "cleaned tree must pass: {out}");
    assert!(!out.contains("stale retired-test declaration"), "{out}");
}

#[test]
fn a_retired_declaration_for_a_still_present_test_fails() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn still_here() {}\n",
    );
    let base = commit(root, "base");

    write(
        root,
        ".github/retired-tests/kvm_witness--still_here.toml",
        "test = \"kvm_witness::still_here\"\nreason = \"premature\"\npr = 42\n",
    );
    let bad = commit(root, "retire existing test");

    let (code, err) = check(root, &base, &bad);
    assert_eq!(code, 1, "still-present retired test must fail: {err}");
    assert!(err.contains("kvm_witness::still_here"), "{err}");
    assert!(err.contains("still exist"), "{err}");
}

#[test]
fn soft_x86_lane_tests_are_not_receipt_gated() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("soft_witness = \"soft-x86\"", ""),
    );
    write(
        root,
        "crates/demo/tests/soft_witness.rs",
        "#[test]\nfn soft_only() {}\n",
    );
    let base = commit(root, "base");

    write(
        root,
        "crates/demo/tests/soft_witness.rs",
        "// removed soft-x86 test\n",
    );
    let removed = commit(root, "drop soft-x86 test");

    let (code, out) = check(root, &base, &removed);
    assert_eq!(code, 0, "soft-x86 is not a receipt lane: {out}");
}

#[test]
fn lint_source_runs_retired_tests_with_authority_base() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn dropped_kvm_test() {}\n#[test]\nfn kept() {}\n",
    );
    let base = commit(root, "base");

    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn kept() {}\n",
    );
    let _dropped = commit(root, "drop kvm test");

    let run_lint_source = |base_rev: &str| {
        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(root)
            .arg("lint-source")
            .env("CARRICK_AUTHORITY_BASE", base_rev)
            .env_remove("CARRICK_PROBE_COVERAGE_BASE")
            // No probe range in this fixture; the opt-out names that deliberately.
            .env("CARRICK_LINT_NO_BASE", "1")
            .output()
            .unwrap()
    };

    let undeclared_out = run_lint_source(&base);
    let undeclared_stdout = String::from_utf8_lossy(&undeclared_out.stdout);
    assert!(
        undeclared_stdout.contains("lint-source: retired-tests: FAIL"),
        "expected lint-source to fail retired-tests on undeclared KVM deletion:\nstdout: {undeclared_stdout}\nstderr: {}",
        String::from_utf8_lossy(&undeclared_out.stderr)
    );
    assert!(
        undeclared_stdout.contains("kvm_witness::dropped_kvm_test"),
        "stdout: {undeclared_stdout}"
    );

    write(
        root,
        ".github/retired-tests/kvm_witness--dropped_kvm_test.toml",
        "test = \"kvm_witness::dropped_kvm_test\"\nreason = \"declared\"\npr = 3681\n",
    );
    let _declared = commit(root, "declare retired kvm test");

    let declared_out = run_lint_source(&base);
    let declared_stdout = String::from_utf8_lossy(&declared_out.stdout);
    assert!(
        declared_stdout.contains("lint-source: retired-tests: ok"),
        "expected lint-source retired-tests to pass once declared:\nstdout: {declared_stdout}\nstderr: {}",
        String::from_utf8_lossy(&declared_out.stderr)
    );
}

#[test]
fn malformed_retired_test_entry_fails_retired_tests_and_lint_source() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn kept() {}\n",
    );
    let base = commit(root, "base");

    write(
        root,
        ".github/retired-tests/malformed.toml",
        "test = \"kvm_witness::gone\"\npr = 0\n",
    );
    let bad = commit(root, "add malformed retired-test entry");

    let (code, err) = check(root, &base, &bad);
    assert_eq!(code, 1, "malformed entry must fail retired-tests: {err}");
    assert!(
        err.contains("malformed.toml") && err.contains("missing field"),
        "{err}"
    );

    let lint_out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env("CARRICK_AUTHORITY_BASE", &base)
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        .env("CARRICK_LINT_NO_BASE", "1")
        .output()
        .unwrap();
    let lint_stdout = String::from_utf8_lossy(&lint_out.stdout);
    assert!(
        lint_stdout.contains("lint-source: retired-tests: FAIL"),
        "expected lint-source retired-tests to fail on malformed entry:\nstdout: {lint_stdout}\nstderr: {}",
        String::from_utf8_lossy(&lint_out.stderr)
    );
}

#[test]
fn legacy_single_file_retired_tests_toml_is_rejected_by_retired_tests() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_witness = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_witness.rs",
        "#[test]\nfn kept() {}\n",
    );
    let base = commit(root, "base");

    write(
        root,
        ".github/retired-tests.toml",
        "[[retired]]\ntest = \"kvm_witness::gone\"\nreason = \"legacy\"\npr = 1\n",
    );
    let legacy = commit(root, "restore legacy single file");

    let (code, err) = check(root, &base, &legacy);
    assert_eq!(code, 1, "legacy single file must be rejected: {err}");
    assert!(
        err.contains(".github/retired-tests.toml") && err.contains(".github/retired-tests"),
        "{err}"
    );
}

#[test]
fn two_prs_retiring_different_tests_merge_without_conflict() {
    let dir = repo();
    let root = dir.path();
    write(
        root,
        "crates/demo/Cargo.toml",
        &manifest("kvm_a = \"kvm\"\nkvm_b = \"kvm\"", ""),
    );
    write(
        root,
        "crates/demo/tests/kvm_a.rs",
        "#[test]\nfn retire_a() {}\n#[test]\nfn kept_a() {}\n",
    );
    write(
        root,
        "crates/demo/tests/kvm_b.rs",
        "#[test]\nfn retire_b() {}\n#[test]\nfn kept_b() {}\n",
    );
    let base = commit(root, "base");

    git(root, &["checkout", "-q", "-b", "pr-a"]);
    write(
        root,
        "crates/demo/tests/kvm_a.rs",
        "#[test]\nfn kept_a() {}\n",
    );
    write(
        root,
        ".github/retired-tests/kvm_a--retire_a.toml",
        "test = \"kvm_a::retire_a\"\nreason = \"retired in PR A\"\npr = 1001\n",
    );
    let _pr_a = commit(root, "PR A retires kvm_a::retire_a");

    git(root, &["checkout", "-q", "-b", "pr-b", &base]);
    write(
        root,
        "crates/demo/tests/kvm_b.rs",
        "#[test]\nfn kept_b() {}\n",
    );
    write(
        root,
        ".github/retired-tests/kvm_b--retire_b.toml",
        "test = \"kvm_b::retire_b\"\nreason = \"retired in PR B\"\npr = 1002\n",
    );
    let pr_b = commit(root, "PR B retires kvm_b::retire_b");

    git(root, &["checkout", "-q", "pr-a"]);
    git(root, &["merge", "-q", "--no-edit", &pr_b]);
    let merged = git(root, &["rev-parse", "HEAD"]);

    let (code, out) = check(root, &base, &merged);
    assert_eq!(code, 0, "merged PRs must pass retired-tests cleanly: {out}");
}
