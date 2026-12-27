//! A process that becomes another program, on this machine's real CPUs: `kernel/row_tests/exec.rs` says what each test
//! does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod machine;

use carrick_bare::TestKernel;
use carrick_ladder::kernels::ROWS;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));

#[test]
fn a_program_becomes_another() {
    machine::passes(&KERNEL, "a_program_becomes_another", 200);
}
#[test]
fn a_process_keeps_its_peak() {
    machine::passes(&KERNEL, "a_process_keeps_its_peak", 200);
}
#[test]
fn a_kill_beside_a_commit() {
    machine::passes(&KERNEL, "a_kill_beside_a_commit", 200);
}
#[test]
fn a_program_changes_2000_times() {
    machine::passes(&KERNEL, "a_program_changes_2000_times", 2_000);
}
#[test]
fn an_old_space_goes_from_every_cpu() {
    machine::passes(&KERNEL, "an_old_space_goes_from_every_cpu", 200);
}
#[test]
fn an_old_space_has_to_be_released() {
    let crash = machine::stops(&KERNEL, "an_old_space_has_to_be_released", 2);
    let says = "LEAVE: nobody released an old space";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn a_process_has_to_be_reopened() {
    let crash = machine::stops(&KERNEL, "a_process_has_to_be_reopened", 2);
    let says = "LEAVE: nobody reopened a process";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn a_sole_is_only_its_own_threads() {
    let crash = machine::stops(&KERNEL, "a_sole_is_only_its_own_threads", 2);
    let says = "LEAVE: this `Sole` is another thread's";
    assert!(crash.why.contains(says), "{crash:?}");
}
