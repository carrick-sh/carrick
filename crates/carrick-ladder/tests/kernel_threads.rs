//! Threads and processes on this machine's real CPUs: `kernel/row_tests/threads.rs` says what each test does.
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
fn each_cpu_ran_a_thread() {
    passes("each_cpu_ran_a_thread", 1_000);
}
#[test]
fn two_threads_pass_a_token() {
    let end = passes("two_threads_pass_a_token", 1_000_000);
    let [_, _, switches, wakes, asleep, awake, ..] = end.out;
    println!("{switches} switches, and {wakes} times a CPU was woken for a thread");
    println!(
        "the token came {asleep} times just after a thread had gone to sleep, {awake} just before"
    );
    // It's half and half. But a busy host may take one of the two CPUs away again and again.
    assert!(asleep.min(awake) > 1_000, "they never met in between");
}
#[test]
fn a_sleeping_cpu_is_woken_once() {
    passes("a_sleeping_cpu_is_woken_once", 10_000);
}
#[test]
fn a_load_that_fails_ends_the_process() {
    passes("a_load_that_fails_ends_the_process", 1_000);
}
#[test]
fn a_launch_without_memory() {
    passes("a_launch_without_memory", 1);
}
#[test]
fn a_process_ends_in_order() {
    passes("a_process_ends_in_order", 1_000);
}
#[test]
fn a_wait_ends_in_time_on_an_idle_cpu() {
    let end = passes("a_wait_ends_in_time_on_an_idle_cpu", 2_000);
    println!("at most {} us late", end.out[1]);
}
#[test]
fn an_earlier_time_moves_the_alarm() {
    let end = passes("an_earlier_time_moves_the_alarm", 200);
    println!(
        "{} of 200 times, and once only {} us late",
        end.out[1], end.out[4]
    );
}
#[test]
fn a_busy_lock_is_left_to_whoever_waits() {
    a_busy_lock(2)
}
/// With one other CPU, a number is always our own.
#[test]
fn a_lock_that_three_others_want_is_left_to_whoever_waits() {
    a_busy_lock(4)
}
fn a_busy_lock(cpus: u32) {
    let end = machine::passes_with(&KERNEL, "a_busy_lock_is_left_to_whoever_waits", cpus, 1_000);
    println!(
        "others have had it again at most {} times, and {} if each keeps it for 5 us",
        end.out[1], end.out[4]
    );
}
#[test]
fn a_time_that_is_taken_back_keeps_nobody() {
    let end = passes("a_time_that_is_taken_back_keeps_nobody", 1);
    println!("over {} us after that", end.out[1]);
}
/// No CPU can set another's alarm, so nobody would hear of that time.
#[test]
fn a_time_on_another_cpus_clock() {
    let crash = machine::stops(&KERNEL, "a_time_on_another_cpus_clock", 2);
    assert!(
        crash
            .why
            .contains("TIME: somebody waits for a time on another CPU's clock"),
        "{crash:?}"
    );
}
#[test]
fn an_idle_machine_fills_stock_and_rests() {
    let end = passes("an_idle_machine_fills_stock_and_rests", 1);
    println!(
        "filled {} stocked pages in {} steps, then stayed at rest",
        end.out[4], end.out[1]
    );
}
#[test]
fn allocations_wake_a_sleeping_cpu_to_refill() {
    let end = passes("allocations_wake_a_sleeping_cpu_to_refill", 1);
    println!(
        "refilled in {} steps ({} stocked pages)",
        end.out[1], end.out[4]
    );
}
#[test]
fn stock_changes_no_refusal_limit() {
    let end = passes("stock_changes_no_refusal_limit", 1);
    println!("refusal parity exact at {} frames (0 lost)", end.out[1]);
}
#[test]
fn ready_memory_zero_does_no_stock_work() {
    let end = machine::run_told(&KERNEL, "ready_memory_zero_does_no_stock_work", 2, |rec| {
        rec.ready_memory = 0;
    });
    assert_eq!(end.halt, carrick_machine::HaltCode::DONE, "{end}");
    println!(
        "ready_memory(0): allocated and freed {} frames with 0 stock steps and 0 wakes",
        end.out[1]
    );
}
