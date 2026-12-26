//! The rows of `kernel/load_tests.rs`, and the image that they need.
use super::each_cpu;
use carrick_bare::TestSpec;

pub(super) const ROWS: &[TestSpec] = &[
    each_cpu("a_segment_that_starts_inside_a_page"),
    each_cpu("a_stack_ends_at_a_hole"),
    each_cpu("a_program_too_big_for_memory_is_not_started"),
];

/// The image has one of the ladder's programs, under this name.
pub const HELLO: &str = "hello";
/// And it has [`CODE_BYTES`].
pub const CODE: &str = "code";
/// The end of a program that a test makes up: it has another head each time, and only the test knows that. This is what
/// the program shows: zeros, and behind them something that it pushes on its stack until there is no more.
///
/// Bare: a file's bytes.
pub const CODE_BYTES: &[u8; PUSHES_AT + PUSHES.len()] = &{
    let mut all = [0; _];
    let (_, end) = all.split_at_mut(PUSHES_AT);
    end.copy_from_slice(PUSHES);
    all
};
/// Bare: a place in [`CODE_BYTES`].
pub const PUSHES_AT: usize = 1024;
#[cfg(target_arch = "x86_64")]
const PUSHES: &[u8] = b"\x50\xeb\xfd"; // push rax; jmp -3
#[cfg(target_arch = "aarch64")]
const PUSHES: &[u8] = b"\xe0\x0f\x1f\xf8\xff\xff\xff\x17"; // str x0, [sp, -16]!; b -4
