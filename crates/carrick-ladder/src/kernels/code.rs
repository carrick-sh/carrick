//! The rows of `kernel/code_tests.rs`.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("code_runs_once_it_may"),
    each_cpu("code_runs_whichever_way_it_comes"),
    each_cpu("moved_code_runs"),
    each_cpu("a_big_space_is_written_again"),
    each_cpu("a_page_mapped_just_now"),
];
