//! Copy-on-write rootfs semantics against the native Docker oracle (#3573).
//!
//! The probe mutates entries that ship in the image (the lower layer) and
//! reports one `row=value` line per observation. The contract is red until
//! the director blesses the native ARM64 Docker output in `oracle.json`; the
//! test prints Carrick's observed rows and every row that differs from the
//! cached oracle first, so a pending bless never hides which row diverged.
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
    for (key, value) in rows(expected) {
        let got = observed_rows
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v);
        if got != Some(value) {
            eprintln!("VFS_COW_UPPER row {key}: oracle={value} carrick={got:?}");
        }
    }
    assert!(observed.starts_with(&format!("source_sha256={hash}\n")));
    result.assert_success();
    assert!(!result.trap_limit_hit);
    assert_eq!(result.signal, None);
    assert_eq!(result.terminal_reason, None);
    assert!(result.stderr.is_empty(), "{}", result.stderr_utf8());
    // Acceptance requires the director's exact native ARM64 Docker output.
    // Until then this case stays red; the native x86_64 diagnostic in the
    // oracle file is not the authority.
    assert_eq!(oracle["source_sha256"].as_str(), Some(hash.as_str()));
    assert_eq!(oracle["status"].as_str(), Some("blessed"));
    assert_eq!(observed, expected);
}
