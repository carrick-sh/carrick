//! What the compiler calls to move and fill memory, and how whole frames are cleared.
//!
//! The compiler brings `memcpy`, `memmove` and `memset` too. But the kernel leaves the vector registers to programs, and
//! without them the compiler's own go a word at a time. An M4 cleared 16 KiB in 491 ns that way, in 222 with eight words for
//! each turn of the loop, and in 137 with `DC ZVA` (#4821). The linker takes ours, because the others are weak.
//!
//! All memory that these see is ordinary and `SCTLR_EL1.A` is off, so an access may begin at any byte. What reads or writes is
//! assembly: the compiler would turn such a loop in Rust into a call of the function that it is in.
use super::window;
use crate::zeros::ZeroBlock;
use carrick_arch::{Frame, PAGE, Pages};
use carrick_wire::{low_byte, wrong};
use core::arch::asm;

/// What one turn of a loop moves.
const TURN: usize = 64;

/// Loads one value, or stores it. `$instruction` says how many bytes that is.
macro_rules! load {
    ($instruction:literal, $from:expr) => {{
        let value: u64;
        asm!(concat!($instruction, ", [{}]"), out(reg) value, in(reg) $from, options(nostack, readonly, preserves_flags));
        value
    }};
}
macro_rules! store {
    ($instruction:literal, $value:expr, $to:expr) => {
        asm!(concat!($instruction, ", [{}]"), in(reg) $value, in(reg) $to, options(nostack, preserves_flags))
    };
}
/// 16 bytes, in two registers. Never an array of them: to move that, the compiler could call the function that it is in.
#[derive(Clone, Copy)]
struct Pair(u64, u64);
impl Pair {
    /// # Safety
    /// 16 bytes may be read there.
    #[inline(always)]
    unsafe fn load(from: *const u8) -> Pair {
        let (one, two);
        // SAFETY: the caller's.
        unsafe {
            asm!("ldp {}, {}, [{}]", out(reg) one, out(reg) two, in(reg) from, options(nostack, readonly, preserves_flags))
        };
        Pair(one, two)
    }
    /// # Safety
    /// 16 bytes may be written there.
    #[inline(always)]
    unsafe fn store(self, to: *mut u8) {
        // SAFETY: the caller's.
        unsafe {
            asm!("stp {}, {}, [{}]", in(reg) self.0, in(reg) self.1, in(reg) to, options(nostack, preserves_flags))
        }
    }
}

/// Moves `len` bytes, as if all of them were read before the first is written.
///
/// Up to 64 bytes really are. What is longer goes 64 at a time, from the end that no write reaches too early. The last ones,
/// where fewer are left, are read before all others and written after them.
///
/// # Safety
/// They may be read there, and written here.
#[inline(always)]
unsafe fn move_bytes(to: *mut u8, from: *const u8, len: usize) {
    // SAFETY: the caller's, for each of these: no offset is greater than `len` less what is read or written there.
    unsafe {
        match len {
            0 => {}
            1..4 => {
                let one = load!("ldrb {:w}", from);
                let two = load!("ldrb {:w}", from.add(len / 2));
                let last = load!("ldrb {:w}", from.add(len - 1));
                store!("strb {:w}", one, to);
                store!("strb {:w}", two, to.add(len / 2));
                store!("strb {:w}", last, to.add(len - 1))
            }
            4..8 => {
                let one = load!("ldr {:w}", from);
                let last = load!("ldr {:w}", from.add(len - 4));
                store!("str {:w}", one, to);
                store!("str {:w}", last, to.add(len - 4))
            }
            8..16 => {
                let one = load!("ldr {}", from);
                let last = load!("ldr {}", from.add(len - 8));
                store!("str {}", one, to);
                store!("str {}", last, to.add(len - 8))
            }
            16..=32 => {
                let one = Pair::load(from);
                let last = Pair::load(from.add(len - 16));
                one.store(to);
                last.store(to.add(len - 16))
            }
            33..=TURN => {
                let one = Pair::load(from);
                let two = Pair::load(from.add(16));
                let three = Pair::load(from.add(len - 32));
                let last = Pair::load(from.add(len - 16));
                one.store(to);
                two.store(to.add(16));
                three.store(to.add(len - 32));
                last.store(to.add(len - 16))
            }
            _ => {
                // It begins inside of what is still to be read.
                let reaches = to.addr().wrapping_sub(from.addr()) < len;
                let up = !reaches || wrong!(AMoveOnlyGoesUp);
                let rest = if up { len - TURN } else { 0 };
                let one = Pair::load(from.add(rest));
                let two = Pair::load(from.add(rest + 16));
                let three = Pair::load(from.add(rest + 32));
                let four = Pair::load(from.add(rest + 48));
                if up {
                    turns_up(to, from, to.add(rest));
                } else {
                    turns_down(to.add(len), from.add(len), to.add(TURN));
                }
                one.store(to.add(rest));
                two.store(to.add(rest + 16));
                three.store(to.add(rest + 32));
                if !wrong!(ACopyLosesItsEnd) {
                    four.store(to.add(rest + 48))
                }
            }
        }
    }
}
/// Moves 64 bytes, and the next 64, until it has come to `end` or behind it. At least once.
///
/// # Safety
/// As for [`move_bytes`], up to 63 bytes behind `end`. `to` is before `from`, or behind all that is read.
#[inline(always)]
unsafe fn turns_up(to: *mut u8, from: *const u8, end: *mut u8) {
    // SAFETY: the caller's. No write reaches what a later turn reads, nor what is read later in the same one.
    unsafe {
        asm!(
            "2:",
            "ldp {a}, {b}, [{from}]",
            "ldp {c}, {d}, [{from}, #16]",
            "stp {a}, {b}, [{to}]",
            "stp {c}, {d}, [{to}, #16]",
            "ldp {a}, {b}, [{from}, #32]",
            "ldp {c}, {d}, [{from}, #48]",
            "stp {a}, {b}, [{to}, #32]",
            "stp {c}, {d}, [{to}, #48]",
            "add {from}, {from}, #64",
            "add {to}, {to}, #64",
            "cmp {to}, {end}",
            "b.lo 2b",
            a = out(reg) _, b = out(reg) _, c = out(reg) _, d = out(reg) _,
            from = inout(reg) from => _, to = inout(reg) to => _, end = in(reg) end,
            options(nostack),
        )
    }
}
/// The same from the other end: `to` and `from` are behind the last byte, and it goes on down to `end` or before it.
///
/// # Safety
/// As for [`move_bytes`], down to 63 bytes before `end`. `to` is behind `from`.
#[inline(always)]
unsafe fn turns_down(to: *mut u8, from: *const u8, end: *mut u8) {
    // SAFETY: the caller's. No write reaches what a later turn reads, nor what is read later in the same one.
    unsafe {
        asm!(
            "2:",
            "ldp {a}, {b}, [{from}, #-16]",
            "ldp {c}, {d}, [{from}, #-32]",
            "stp {a}, {b}, [{to}, #-16]",
            "stp {c}, {d}, [{to}, #-32]",
            "ldp {a}, {b}, [{from}, #-48]",
            "ldp {c}, {d}, [{from}, #-64]",
            "stp {a}, {b}, [{to}, #-48]",
            "stp {c}, {d}, [{to}, #-64]",
            "sub {from}, {from}, #64",
            "sub {to}, {to}, #64",
            "cmp {to}, {end}",
            "b.hi 2b",
            a = out(reg) _, b = out(reg) _, c = out(reg) _, d = out(reg) _,
            from = inout(reg) from => _, to = inout(reg) to => _, end = in(reg) end,
            options(nostack),
        )
    }
}
/// Writes this byte `len` times.
///
/// # Safety
/// All of that may be written.
#[inline(always)]
unsafe fn fill(to: *mut u8, byte: u8, len: usize) {
    let word = u64::from(byte) * 0x0101_0101_0101_0101;
    let pair = Pair(word, word);
    // SAFETY: the caller's, for each of these: no offset is greater than `len` less what is written there.
    unsafe {
        match len {
            0 => {}
            1..4 => {
                store!("strb {:w}", word, to);
                store!("strb {:w}", word, to.add(len / 2));
                store!("strb {:w}", word, to.add(len - 1))
            }
            4..8 => {
                store!("str {:w}", word, to);
                store!("str {:w}", word, to.add(len - 4))
            }
            8..16 => {
                store!("str {}", word, to);
                store!("str {}", word, to.add(len - 8))
            }
            16..=32 => {
                pair.store(to);
                pair.store(to.add(len - 16))
            }
            33..=TURN => {
                pair.store(to);
                pair.store(to.add(16));
                pair.store(to.add(len - 32));
                pair.store(to.add(len - 16))
            }
            _ => {
                let rest = len - TURN;
                asm!(
                    "2:",
                    "stp {word}, {word}, [{to}]",
                    "stp {word}, {word}, [{to}, #16]",
                    "stp {word}, {word}, [{to}, #32]",
                    "stp {word}, {word}, [{to}, #48]",
                    "add {to}, {to}, #64",
                    "cmp {to}, {end}",
                    "b.lo 2b",
                    word = in(reg) word, to = inout(reg) to => _, end = in(reg) to.add(rest),
                    options(nostack),
                );
                pair.store(to.add(rest));
                pair.store(to.add(rest + 16));
                pair.store(to.add(rest + 32));
                if !wrong!(AFillLosesItsEnd) {
                    pair.store(to.add(rest + 48))
                }
            }
        }
    }
}

/// # Safety
/// As the C standard has it, and the two may overlap.
#[unsafe(no_mangle)]
unsafe extern "C" fn memmove(to: *mut u8, from: *const u8, len: usize) -> *mut u8 {
    // SAFETY: the caller's.
    unsafe { move_bytes(to, from, len) };
    to
}
/// # Safety
/// As the C standard has it.
#[unsafe(no_mangle)]
unsafe extern "C" fn memcpy(to: *mut u8, from: *const u8, len: usize) -> *mut u8 {
    // SAFETY: the caller's.
    unsafe { move_bytes(to, from, len) };
    to
}
/// # Safety
/// As the C standard has it. Only the lowest byte of `byte` counts.
#[unsafe(no_mangle)]
unsafe extern "C" fn memset(to: *mut u8, byte: i32, len: usize) -> *mut u8 {
    let byte = low_byte(u64::from(byte.cast_unsigned()));
    // SAFETY: the caller's.
    unsafe { fill(to, byte, len) };
    to
}

/// Clears frames with the CPU's own instruction for it. For all who look, it writes these bytes like any other store.
///
/// # Safety
/// As for [`Arch::clear`](carrick_arch::Arch::clear), and the block is this CPU's.
pub(super) unsafe fn clear_by_blocks(first: Frame, Pages(pages): Pages, block: ZeroBlock) {
    let start = window(first.start()).as_ptr();
    let step = block.bytes() * if wrong!(ABlockIsTakenForTwo) { 2 } else { 1 };
    let len = pages * PAGE
        - if wrong!(TheLastBlockIsLeftOut) {
            block.bytes()
        } else {
            0
        };
    // SAFETY: the caller's. Frames begin and end where a block does.
    unsafe {
        asm!(
            "2:",
            "dc zva, {at}",
            "add {at}, {at}, {step}",
            "cmp {at}, {end}",
            "b.lo 2b",
            at = inout(reg) start => _, step = in(reg) step, end = in(reg) start.add(len),
            options(nostack),
        )
    }
}
/// The same without it.
///
/// # Safety
/// As for [`Arch::clear`](carrick_arch::Arch::clear).
pub(crate) unsafe fn clear_by_words(first: Frame, Pages(pages): Pages) {
    // SAFETY: the caller's.
    unsafe { fill(window(first.start()).as_ptr(), 0, pages * PAGE) }
}
