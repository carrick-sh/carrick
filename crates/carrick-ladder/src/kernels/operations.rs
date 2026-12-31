//! The rows of `kernel/row_tests/operations.rs`.
use super::in_all;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    in_all("an_operation_goes_on_after_its_call"),
    in_all("a_read_of_nothing_waits_for_a_byte"),
    in_all("a_cancel_beside_the_try"),
    in_all("the_last_handle_beside_the_try"),
    in_all("the_last_handle_beside_a_first_try"),
    in_all("the_program_ends_beside_the_copy"),
    in_all("the_program_ends_beside_a_first_try"),
    in_all("a_long_write_and_another_one"),
    in_all("somebody_else_is_faster"),
    in_all("two_wait_as_the_last_handle_goes"),
    in_all("two_programs_at_one_side"),
    in_all("two_first_ones_at_once"),
    in_all("an_exec_ends_all_operations"),
    in_all("a_program_goes_with_its_operations"),
    in_all("a_call_beside_the_way_out"),
    in_all("a_first_operation_without_memory_never_was"),
    in_all("operations_come_and_go_2000_times"),
];
