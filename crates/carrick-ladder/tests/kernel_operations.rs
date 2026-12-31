//! Operations that go on after their call has returned, on this machine's real CPUs: `kernel/row_tests/operations.rs` says what each test does.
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

#[test]
fn an_operation_goes_on_after_its_call() {
    machine::passes(&KERNEL, "an_operation_goes_on_after_its_call", 100);
}
#[test]
fn a_read_of_nothing_waits_for_a_byte() {
    machine::passes(&KERNEL, "a_read_of_nothing_waits_for_a_byte", 100);
}
#[test]
fn a_cancel_beside_the_try() {
    machine::passes(&KERNEL, "a_cancel_beside_the_try", 100);
}
#[test]
fn the_last_handle_beside_the_try() {
    machine::passes(&KERNEL, "the_last_handle_beside_the_try", 100);
}
#[test]
fn the_last_handle_beside_a_first_try() {
    machine::passes(&KERNEL, "the_last_handle_beside_a_first_try", 100);
}
#[test]
fn the_program_ends_beside_the_copy() {
    machine::passes(&KERNEL, "the_program_ends_beside_the_copy", 100);
}
#[test]
fn the_program_ends_beside_a_first_try() {
    machine::passes(&KERNEL, "the_program_ends_beside_a_first_try", 100);
}
/// No mistake: the call's place in the row matters only beside another thread, and `model/operations.rs` has that.
#[test]
fn a_long_write_and_another_one() {
    machine::passes(&KERNEL, "a_long_write_and_another_one", 100);
}
#[test]
fn somebody_else_is_faster() {
    machine::passes(&KERNEL, "somebody_else_is_faster", 100);
}
#[test]
fn two_wait_as_the_last_handle_goes() {
    machine::passes(&KERNEL, "two_wait_as_the_last_handle_goes", 100);
}
#[test]
fn two_programs_at_one_side() {
    machine::passes(&KERNEL, "two_programs_at_one_side", 100);
}
/// No mistake: which of the two is faster is chance here. `model/operations.rs` tries all orders.
#[test]
fn two_first_ones_at_once() {
    machine::passes(&KERNEL, "two_first_ones_at_once", 100);
}
#[test]
fn an_exec_ends_all_operations() {
    machine::passes(&KERNEL, "an_exec_ends_all_operations", 100);
}
/// No mistake: whatever stays would be out as the machine ends, and each row looks for that.
#[test]
fn a_program_goes_with_its_operations() {
    machine::passes(&KERNEL, "a_program_goes_with_its_operations", 100);
}
#[test]
fn a_call_beside_the_way_out() {
    machine::passes(&KERNEL, "a_call_beside_the_way_out", 100);
}
#[test]
fn a_first_operation_without_memory_never_was() {
    let end = machine::passes(&KERNEL, "a_first_operation_without_memory_never_was", 1);
    let places = end.out[1];
    println!("a first operation can fail at {places} places");
    // The pipe and its two sides, the program's operations with their lookout and their thread, the operation, its row and its entry.
    assert!(
        places >= 10,
        "only at {places} places a first operation can fail"
    )
}
#[test]
fn operations_come_and_go_2000_times() {
    machine::passes(&KERNEL, "operations_come_and_go_2000_times", 2_000);
}
