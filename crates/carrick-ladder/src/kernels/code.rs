//! The rows of `kernel/code_tests.rs`, and the code that the image for them has.
use super::each_cpu;
use carrick_bare::TestSpec;
use carrick_wire::image::BLOCK;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("code_runs_once_it_may"),
    each_cpu("code_runs_whichever_way_it_comes"),
    each_cpu("moved_code_runs"),
    each_cpu("a_big_space_is_written_again"),
    each_cpu("a_page_mapped_just_now"),
    each_cpu("different_code_at_one_address"),
    each_cpu("a_files_pages_stay_out_of_a_move"),
];

/// In the image of `tests/code.rs`, this file has code: each page [`says`] its own number, from 0 on.
pub const TEXT: &str = "text";
pub const PAGES_OF_TEXT: u16 = 16;
/// Another file of that image. It has no code, and is longer than 4 MiB. Each page [`begins`] with a byte of its own.
pub const LONG: &str = "long";
pub const PAGES_OF_LONG: usize = 3 * 512;
/// All bytes of the image.
///
/// Bare: a count of bytes.
pub const IMAGE: u64 = 4 * BLOCK;
/// No two pages that are close together begin alike, or a few times 2 MiB apart. None begins with 0.
pub fn begins(page: usize) -> u8 {
    (page % 251) as u8 + 1
}
/// A program that puts `n` in a register and calls the kernel.
///
/// Bare: machine code.
pub fn says(n: u16) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return 0xb8 | u64::from(n) << 8 | 0x050f << 40; // mov eax, n; syscall
    #[cfg(target_arch = "aarch64")]
    return 0xd280_0000 | u64::from(n) << 5 | 0xd400_0001 << 32; // movz x0, n; svc 0
}
