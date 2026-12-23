//! Threads and processes on this machine's real CPUs: `kernel/row_tests.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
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
fn nothing_is_left_after_a_program() {
    passes("nothing_is_left_after_a_program", 1_000);
}
#[test]
fn an_idle_cpu_keeps_no_space() {
    let end = passes("an_idle_cpu_keeps_no_space", 1);
    println!("after {} programs", end.out[1]);
}
#[test]
fn a_wait_ends_in_time_on_an_idle_cpu() {
    let end = passes("a_wait_ends_in_time_on_an_idle_cpu", 2_000);
    println!("at most {} us late", end.out[1]);
}
#[test]
fn an_earlier_time_moves_the_alarm() {
    let end = passes("an_earlier_time_moves_the_alarm", 200);
    println!("{} of 200 times", end.out[1]);
}
#[test]
fn a_busy_lock_is_left_to_whoever_waits() {
    a_busy_lock(2)
}
/// With one other CPU, a question is always our own.
#[test]
fn a_lock_that_three_others_want_is_left_to_whoever_waits() {
    a_busy_lock(4)
}
fn a_busy_lock(cpus: u32) {
    let end = machine::passes_with(&KERNEL, "a_busy_lock_is_left_to_whoever_waits", cpus, 5_000);
    println!("others have had it again at most {} times", end.out[1]);
}
#[test]
fn two_programs_pass_a_token() {
    passes("two_programs_pass_a_token", 1_000_000);
}
#[test]
fn a_fault_ends_only_its_program() {
    passes("a_fault_ends_only_its_program", 100_000);
}
#[test]
fn a_program_keeps_its_registers() {
    passes("a_program_keeps_its_registers", 400_000);
}
#[test]
fn a_deadline_passes_while_a_program_runs() {
    let end = passes("a_deadline_passes_while_a_program_runs", 500);
    println!(
        "after {} programs, and at most {} us late",
        end.out[1], end.out[4]
    );
}
#[test]
fn a_call_sets_a_time() {
    passes("a_call_sets_a_time", 20);
}
/// The machine's first thread has number 1. It launches this program after the two that show that every CPU
/// runs one.
#[test]
fn a_panic_is_recorded() {
    let crash = machine::stops(&KERNEL, "a_panic_is_recorded", 2);
    assert!(
        crash.why.contains("a program's thread gives up"),
        "{crash:?}"
    );
    assert_eq!(crash.thread, 4, "{crash:?}");
}

fn spike(test: &str, cpus: u32) {
    let rounds = std::env::var("SPIKE_ROUNDS").map_or(200_000, |r| r.parse().unwrap());
    let [_, longest, _, _, many, asked, since, seen] =
        machine::passes_with(&KERNEL, test, cpus, rounds).out;
    let two = |n: u64| (n as u32, n >> 32);
    let ((asked_at_all, over_10), (after, questions)) = (two(many), two(asked));
    let ((ns, looks), (seen_ns, seen_taken)) = (two(since), two(seen));
    println!(
        "SPIKE {test} cpus={cpus} waits={rounds} longest_wait={longest} | waits_that_asked={asked_at_all} \
         more_than_10_times_after_asking={over_10} | worst_after_asking: again={after} questions={questions} \
         ns={ns} looks={looks} | longest_until_seen: ns={seen_ns} taken_meanwhile={seen_taken}"
    );
}
#[test]
fn spike_as_it_is() {
    [2, 4]
        .into_iter()
        .for_each(|cpus| spike("spike_as_it_is", cpus));
}
#[test]
fn spike_until_seen() {
    [2, 4]
        .into_iter()
        .for_each(|cpus| spike("spike_until_seen", cpus));
}
