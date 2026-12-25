//! The rows of `kernel/code_tests.rs`, and the code that the image for them has.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("code_runs_once_it_may"),
    each_cpu("code_runs_whichever_way_it_comes"),
    each_cpu("moved_code_runs"),
    each_cpu("a_big_space_is_written_again"),
    each_cpu("a_page_mapped_just_now"),
    each_cpu("different_code_at_one_address"),
];

/// In the image of `tests/code.rs`, this file has code: each page [`says`] its own number, from 0 on.
pub const TEXT: &str = "text";
pub const PAGES_OF_TEXT: u16 = 16;
/// A program that puts `n` in a register and calls the kernel.
///
/// Bare: machine code.
pub fn says(n: u16) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return 0xb8 | u64::from(n) << 8 | 0x050f << 40; // mov eax, n; syscall
    #[cfg(target_arch = "aarch64")]
    return 0xd280_0000 | u64::from(n) << 5 | 0xd400_0001 << 32; // movz x0, n; svc 0
}
