//! The rows of `kernel/row_tests/threads.rs`.
use super::{each_cpu, fatal, in_all};
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("each_cpu_ran_a_thread"),
    in_all("two_threads_pass_a_token"),
    in_all("a_sleeping_cpu_is_woken_once"),
    in_all("a_load_that_fails_ends_the_process"),
    in_all("a_launch_without_memory"),
    in_all("a_process_ends_in_order"),
    fatal("a_panic_is_recorded"),
    fatal("a_panic_before_the_kernel_exists_is_recorded"),
    in_all("a_wait_ends_in_time_on_an_idle_cpu"),
    in_all("an_earlier_time_moves_the_alarm"),
    in_all("a_busy_lock_is_left_to_whoever_waits"),
    in_all("a_time_that_is_taken_back_keeps_nobody"),
    fatal("a_time_on_another_cpus_clock"),
    in_all("an_idle_machine_fills_stock_and_rests"),
    in_all("allocations_wake_a_sleeping_cpu_to_refill"),
    in_all("stock_changes_no_refusal_limit"),
    in_all("ready_memory_zero_does_no_stock_work"),
];
