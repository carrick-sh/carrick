//! The rows of `kernel/load_tests.rs`.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("a_segment_that_starts_inside_a_page"),
    each_cpu("a_stack_ends_at_a_hole"),
    each_cpu("a_program_too_big_for_memory_is_not_started"),
    each_cpu("a_file_that_is_no_program_is_refused"),
];
