//! Production CLI witnesses for the soft AArch64 CPU on a Linux arm64 host
//! (#3711): the `carrick` binary's `debug soft-run` runs one static AArch64
//! process through the production EL1 image and the production kernel
//! dispatcher, and exits with the guest's status.
//!
//! Lane `soft-a64`: `just test-soft-a64-runtime` on a Linux arm64 host
//! (GitHub's hosted runner through `soft-a64-dispatch.yml`, `suite: runtime`).
//! The recipe builds the production EL1 image and exports `CARRICK_A64_ELF`;
//! a run without it fails rather than skips.
#![cfg(all(
    target_os = "linux",
    target_arch = "aarch64",
    feature = "platform-linux"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;

fn el1_elf() -> PathBuf {
    let path = std::env::var_os("CARRICK_A64_ELF")
        .map(PathBuf::from)
        .expect(
            "CARRICK_A64_ELF must name the production EL1 ELF (run `just test-soft-a64-runtime`)",
        );
    assert!(
        path.is_file(),
        "CARRICK_A64_ELF {} is not a file",
        path.display()
    );
    path
}

/// A rootfs holding the static `a64_hello.S` fixture at `/hello`.
fn hello_rootfs() -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/a64_hello.S");
    let elf = rootfs.path().join("hello");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        compile.status.success(),
        "compile a64_hello.S: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    rootfs
}

fn soft_run(rootfs: &Path, command: &str) -> std::process::Output {
    Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .args(["--", command])
        .output()
        .expect("run carrick debug soft-run")
}

#[test]
fn soft_run_hello_exits_with_the_guest_status_and_stdout() {
    let rootfs = hello_rootfs();
    let out = soft_run(rootfs.path(), "/hello");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"soft a64 hello\n".as_slice()),
        "carrick debug soft-run /hello; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The refusal side: a command the rootfs lacks never reaches the soft CPU,
/// and exits as a shell's lookup would (127), with no guest output.
#[test]
fn soft_run_refuses_a_missing_command_with_127() {
    let rootfs = hello_rootfs();
    let out = soft_run(rootfs.path(), "/absent");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(127), b"".as_slice()),
        "carrick debug soft-run /absent; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
