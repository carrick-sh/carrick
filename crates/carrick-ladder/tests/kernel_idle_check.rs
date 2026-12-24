//! The idle check on this machine's real CPUs: `kernel/row_tests/idle_check.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::ROWS;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn nobody_leaves_idle_during_the_check() {
    let end = passes("nobody_leaves_idle_during_the_check", 500);
    println!(
        "both alarms rang during the check {} times of 500",
        end.out[1]
    );
}
#[test]
fn a_late_nudge_waits_for_the_check() {
    passes("a_late_nudge_waits_for_the_check", 500);
}
#[test]
fn the_idle_check_names_a_lost_wake() {
    let crash = machine::stops(&KERNEL, "the_idle_check_names_a_lost_wake", 2);
    let says = "a thread sleeps that should have gone on: thread 1 waits for what nobody tells it of (()), which is there";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_counts_every_object() {
    let crash = machine::stops(&KERNEL, "the_idle_check_counts_every_object", 2);
    let says = "objects wait that nobody shows: 1 wait, and 0 were shown";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_counts_no_object_twice() {
    let crash = machine::stops(&KERNEL, "the_idle_check_counts_no_object_twice", 2);
    let says = "somebody shows an object twice: 1 wait, and 2 were shown";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_asks_each_process() {
    let crash = machine::stops(&KERNEL, "the_idle_check_asks_each_process", 2);
    let says = "a law of this process's own doesn't hold: (in a process of the rows')";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_looks_at_the_memory() {
    let crash = machine::stops(&KERNEL, "the_idle_check_looks_at_the_memory", 2);
    let says = "STACK: a thread used more than 12 KiB of its stack";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_measures_each_cpus_own_stack() {
    let name = "the_idle_check_measures_each_cpus_own_stack";
    let crash = machine::stops(&KERNEL, name, 2);
    let deep = 1 - crash.cpu.0;
    let says = format!("STACK: a CPU's own stack is nearly full: CPU {deep} has used ");
    assert!(crash.why.contains(&says), "{crash:?}");
}
