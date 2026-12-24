//! Programs on this machine's real CPUs: `kernel/row_tests/programs.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::ROWS;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));
fn passes(test: &str, rounds: u32) -> End {
    let few = std::env::var("TRIAL_ROUNDS").ok();
    let rounds = few.map_or(rounds, |few| few.parse().expect("a number"));
    let begin = std::time::Instant::now();
    let end = passes_(test, rounds);
    println!("ROUNDS {test}: {rounds} rounds, {:?}, out {:?}", begin.elapsed(), &end.out[..6]);
    end
}
fn passes_(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn nothing_is_left_after_a_program() {
    passes("nothing_is_left_after_a_program", 1_000);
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
fn a_kill_ends_a_program() {
    passes("a_kill_ends_a_program", 1_000);
}
#[test]
fn a_kill_finds_a_program_at_its_new_cpu() {
    let end = passes("a_kill_finds_a_program_at_its_new_cpu", 1_000);
    println!("it took {} programs", end.out[1]);
}
#[test]
fn killed_programs_leave_the_token() {
    passes("killed_programs_leave_the_token", 2_000);
}
#[test]
fn a_call_ends_its_own_program() {
    passes("a_call_ends_its_own_program", 1_000);
}
#[test]
fn the_first_to_end_a_process_wins() {
    let end = passes("the_first_to_end_a_process_wins", 2_000);
    let [_, killed, _, _, left, ..] = end.out;
    println!("the kill came first {killed} times, and the program's own exit {left} times");
    assert!(killed.min(left) > 0, "they never met");
}
#[test]
fn an_alert_reaches_a_program() {
    passes("an_alert_reaches_a_program", 1_000);
}
#[test]
fn a_call_sets_a_time() {
    passes("a_call_sets_a_time", 20);
}
