//! Production-entry witness for #4085: the standalone `carrick-vmm-bhyve`
//! binary refuses `run-elf` on every host and architecture without opening or
//! mutating its argument, and directs callers to `carrick run`.
#![allow(clippy::expect_used)]

#[test]
fn standalone_bhyve_binary_refuses_run_elf_without_touching_its_input() {
    let dir = std::env::temp_dir().join(format!(
        "carrick-bhyve-standalone-refusal-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let marker = dir.join("untouched");
    std::fs::write(&marker, b"keep-me").expect("write marker");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_carrick-vmm-bhyve"))
        .args(["run-elf"])
        .arg(&marker)
        .output()
        .expect("spawn carrick-vmm-bhyve binary");

    let after = std::fs::read(&marker).expect("read marker after refusal");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        output.status.code(),
        Some(1),
        "standalone carrick-vmm-bhyve must refuse with exit 1; stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        output.stdout.is_empty(),
        "refusal must not write to stdout: {:?}",
        String::from_utf8_lossy(&output.stdout),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("retired") && stderr.contains("carrick run"),
        "refusal stderr must name retirement and carrick run: {stderr:?}",
    );
    assert_eq!(
        after, b"keep-me",
        "refused invocation must leave input untouched",
    );
}
