//! Numbers that both sides use.

/// A point on the machine's counter, which every CPU and the host share.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticks(pub u64);

const _: () = assert!(usize::BITS == 64, "both sides are 64-bit");
/// The low half of a register. A call that wants 32 bits looks at no others.
#[expect(clippy::cast_possible_truncation, reason = "the other half is meant to go")]
pub const fn low_half(n: u64) -> u32 {
    n as u32
}
#[expect(clippy::cast_possible_truncation, reason = "the assertion above")]
pub const fn index(n: u64) -> usize {
    n as usize
}
/// The lowest byte.
#[expect(clippy::cast_possible_truncation, reason = "the others are meant to go")]
pub const fn low_byte(n: u64) -> u8 {
    n as u8
}
