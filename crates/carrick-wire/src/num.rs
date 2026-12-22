//! Numbers that both sides convert at the same width.

const _: () = assert!(usize::BITS == 64, "both sides are 64-bit");

/// The low half of a register. A call that wants 32 bits looks at no others.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the high half is meant to be discarded"
)]
pub const fn low_half(n: u64) -> u32 {
    n as u32
}

/// Converts a 64-bit guest/wire offset or count into a host/kernel `usize`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "asserted usize::BITS == 64"
)]
pub const fn index(n: u64) -> usize {
    n as usize
}

/// The lowest byte of a register.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the upper bytes are meant to be discarded"
)]
pub const fn low_byte(n: u64) -> u8 {
    n as u8
}
