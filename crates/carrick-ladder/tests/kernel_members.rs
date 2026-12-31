//! Processes with several threads, on this machine's real CPUs: `kernel/row_tests/members.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_bare::TestKernel;
use carrick_ladder::kernels::ROWS;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));

/// No mistake: real-CPU witness for thread creation, register/TLS setup, and clean exit.
#[test]
fn a_new_thread_has_what_its_maker_gives_it() {
    machine::passes(&KERNEL, "a_new_thread_has_what_its_maker_gives_it", 200);
}
#[test]
fn the_last_thread_says_how_its_process_has_ended() {
    let test = "the_last_thread_says_how_its_process_has_ended";
    machine::passes(&KERNEL, test, 200);
}
#[test]
fn a_kill_comes_after_the_last_farewell() {
    let test = "a_kill_comes_after_the_last_farewell";
    machine::passes(&KERNEL, test, 200);
}
/// No mistake: real-CPU counterpart of model::threads::ships::an_end_in_portions on 2 CPUs.
#[test]
fn each_thread_hears_of_an_end() {
    machine::passes(&KERNEL, "each_thread_hears_of_an_end", 60);
}
/// More CPUs than one end and one program need.
/// No mistake: real-CPU counterpart of model::threads::ships::an_end_in_portions on 4 CPUs.
#[test]
fn each_thread_hears_of_an_end_on_four_cpus() {
    machine::passes_with(&KERNEL, "each_thread_hears_of_an_end", 4, 60);
}
#[test]
fn a_container_ends_in_small_holds() {
    machine::passes(&KERNEL, "a_container_ends_in_small_holds", 50);
}
#[test]
fn a_thread_is_alone_and_makes_others_again() {
    machine::passes(&KERNEL, "a_thread_is_alone_and_makes_others_again", 60);
}
/// The idle check looks for whoever hasn't heard of this, as it does at an end. Its own words have to come: without them the row would only
/// run out of time.
#[test]
fn sleepers_hear_that_one_wants_to_be_alone() {
    machine::passes(&KERNEL, "sleepers_hear_that_one_wants_to_be_alone", 60);
}
/// The idle check leaves out the thread that waits to be alone. The row goes on only once that check has looked, so it can't miss it.
#[test]
fn one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone() {
    let row = "one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone";
    machine::passes(&KERNEL, row, 60);
}
/// No mistake: checks that dropping an uncommitted SiblingReady leaves no frames, pieces, or stacks behind.
#[test]
fn an_abandoned_thread_leaves_nothing() {
    machine::passes(&KERNEL, "an_abandoned_thread_leaves_nothing", 200);
}
/// No mistake: checks that failing Cx::sibling at each of its 4 allocation points leaves nothing behind.
#[test]
fn a_thread_without_memory_leaves_nothing() {
    let end = machine::passes(&KERNEL, "a_thread_without_memory_leaves_nothing", 1);
    let places = end.out[1];
    println!("a new thread can fail at {places} places");
    // Its role, its vector state, its place in the process, and its record. Its stack comes last of all, and has none of its own here.
    assert_eq!(places, 4, "at so many places a new thread can fail")
}
/// Its program's last thread has gone, and it sleeps. Without a word it would sleep for ever, and the idle check says so.
#[test]
fn a_hidden_thread_goes_after_the_last_one() {
    machine::passes(&KERNEL, "a_hidden_thread_goes_after_the_last_one", 200);
}
#[test]
fn a_hidden_thread_goes_after_the_last_one_on_four_cpus() {
    let row = "a_hidden_thread_goes_after_the_last_one";
    machine::passes_with(&KERNEL, row, 4, 200);
}
#[test]
fn a_hidden_thread_and_a_kill_after_the_last_farewell() {
    let row = "a_hidden_thread_and_a_kill_after_the_last_farewell";
    machine::passes(&KERNEL, row, 200);
}
#[test]
fn a_kill_ends_a_hidden_thread_that_works() {
    machine::passes(&KERNEL, "a_kill_ends_a_hidden_thread_that_works", 200);
}
#[test]
fn nobody_counts_a_hidden_thread() {
    machine::passes(&KERNEL, "nobody_counts_a_hidden_thread", 60);
}
#[test]
fn an_exec_ends_a_hidden_thread() {
    machine::passes(&KERNEL, "an_exec_ends_a_hidden_thread", 200);
}
#[test]
fn a_child_has_no_hidden_thread() {
    machine::passes(&KERNEL, "a_child_has_no_hidden_thread", 200);
}
#[test]
fn two_threads_want_the_first_hidden_one() {
    machine::passes(&KERNEL, "two_threads_want_the_first_hidden_one", 200);
}
#[test]
fn a_hidden_thread_without_memory_never_was() {
    let end = machine::passes(&KERNEL, "a_hidden_thread_without_memory_never_was", 1);
    let places = end.out[1];
    println!("a hidden thread can fail at {places} places");
    // Its role, its place in the process, and its record.
    assert_eq!(places, 3, "at so many places a hidden thread can fail")
}
#[test]
fn a_hidden_thread_comes_and_goes_2000_times() {
    machine::passes(&KERNEL, "a_hidden_thread_comes_and_goes_2000_times", 2_000);
}
