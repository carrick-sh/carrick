//! Copy-on-write rootfs semantics against the native Docker oracle (#3573).
//!
//! The probe mutates entries that ship in the image (the lower layer) and
//! reports one `row=value` line per observation. This red-first contract case
//! stays draft until phase 2 closes every diverging row and blesses the native
//! ARM64 Docker oracle on a hosted `ubuntu-24.04-arm` runner. Director-ruled
//! semantic rows and row-level diffs assert before the `status == "blessed"`
//! check so the test goes red for semantic row failures independently of the
//! pending bless.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod common;
use carrick_conformance_next::{PullPolicy, ResultAssert, TestContainer};

const IMAGE: &str =
    "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016";

fn rows(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .collect()
}

#[test]
fn case_vfs_cow_upper_semantics() {
    let _guard = common::guest_lock();
    let root = common::repo_root();
    let fixture = root.join("crates/carrick-conformance-next/tests/fixtures/vfs-cow-upper");
    let hash = carrick_xtask::provision::compute_sha256(&fixture.join("src/main.rs")).unwrap();
    let probe = root.join("target/vfs-cow-upper/aarch64-unknown-linux-musl/release/vfs-cow-upper");
    let binary = carrick_xtask::provision::compute_sha256(&probe)
        .expect("signed runner builds vfs-cow-upper");
    eprintln!("VFS_COW_UPPER source_sha256={hash} binary_sha256={binary}");
    let (result, _) = common::run_or_fail(
        TestContainer::new(IMAGE)
            .pull_policy(PullPolicy::Missing)
            .mount_readonly(probe.display().to_string(), "/opt/vfs-cow-upper")
            .run_with_audit(["/opt/vfs-cow-upper"]),
    );
    let observed = result.stdout_utf8();
    eprintln!("VFS_COW_UPPER observed:\n{observed}");
    let oracle: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/vfs-cow-upper/oracle.json")).unwrap();
    let expected = oracle["stdout"].as_str().unwrap();
    let observed_rows = rows(&observed);
    let row_val = |key: &str| -> Option<&str> {
        observed_rows
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    };
    let mut mismatches = Vec::new();
    for (key, value) in rows(expected) {
        let got = row_val(key);
        if got != Some(value) {
            let line = format!("{key}: oracle={value} carrick={got:?}");
            eprintln!("VFS_COW_UPPER row {line}");
            mismatches.push(line);
        }
    }
    assert!(observed.starts_with(&format!("source_sha256={hash}\n")));
    result.assert_success();
    assert!(!result.trap_limit_hit);
    assert_eq!(result.signal, None);
    assert_eq!(result.terminal_reason, None);
    assert!(result.stderr.is_empty(), "{}", result.stderr_utf8());
    // Director rulings (2026-12-03, #3573/#3574): assert independently of the
    // ARM64 oracle bless so semantic divergences fail first, never hidden
    // behind `status == "pending"`.
    assert_eq!(
        row_val("rename_lower_dir_errno"),
        Some("18"),
        "director ruling: lower-directory rename must return EXDEV (18); mismatches:\n{}",
        mismatches.join("\n")
    );
    assert_eq!(
        row_val("rename_lower_dir_child_stat_errno"),
        Some("2"),
        "director ruling: failed lower-directory rename target child must be ENOENT (2); mismatches:\n{}",
        mismatches.join("\n")
    );
    assert_eq!(
        row_val("rename_lower_dir_source_child_stat_errno"),
        Some("0"),
        "director ruling: lower-directory rename must keep source children intact; mismatches:\n{}",
        mismatches.join("\n")
    );
    assert_eq!(
        row_val("dir_nlink_after_mkdir"),
        Some("1"),
        "director ruling: merged directory st_nlink must be 1; mismatches:\n{}",
        mismatches.join("\n")
    );
    assert_eq!(oracle["source_sha256"].as_str(), Some(hash.as_str()));
    assert!(
        mismatches.is_empty(),
        "vfs-cow-upper row mismatches ({}):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    assert_eq!(observed, expected);
    // ARM64 acceptance also requires the hosted ubuntu-24.04-arm Docker bless.
    assert_eq!(oracle["status"].as_str(), Some("blessed"));
}
