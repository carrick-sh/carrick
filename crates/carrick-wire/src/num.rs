//! From a 64-bit number to a shorter one, where the rest is meant to go or can't be there.
use crate::check;

const _: () = check(usize::BITS == 64, "both sides are 64-bit");

/// A length or a place, to use as an index. Nothing is lost.
#[expect(clippy::cast_possible_truncation, reason = "the check above")]
pub const fn index(n: u64) -> usize {
    n as usize
}
/// Bits 0 to 31. A call that wants 32 bits looks at no others.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the other half is meant to go"
)]
pub const fn low_half(n: u64) -> u32 {
    n as u32
}
/// Bits 0 to 7.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the other bytes are meant to go"
)]
pub const fn low_byte(n: u64) -> u8 {
    n as u8
}
