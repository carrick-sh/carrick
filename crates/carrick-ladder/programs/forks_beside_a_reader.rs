#![no_std]
#![no_main]

//! A process reads one byte of memory that nobody has used, far from everything else it has, and waits. Its parent forks another one
//! beside it. So while that fork goes on, somebody else has a page in which nobody has written anything, and page tables for it alone.
//! If the kernel has no memory for the fork just then, it can take all of that back (#6012).
//!
//! Then the first one reads its byte again, and it's still 0.

mod shared;
use shared::*;

const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
/// What one page table of the last level is for.
const TWO_MIB: u64 = 2 << 20;

/// A byte with as much unused memory on both sides of it that it shares no page table.
fn alone() -> *const u8 {
    let args = [0, 3 * TWO_MIB, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let from = must(call(MMAP, args));
    ((from + TWO_MIB).next_multiple_of(TWO_MIB) + TWO_MIB / 2) as *const u8
}
pub fn main(_: Start) {
    let (has_read, goes_on) = (Pipe::new(), Pipe::new());
    let reader = fork();
    if reader == 0 {
        let (tells, hears) = (has_read.writer(), goes_on.reader());
        let byte = alone();
        // SAFETY: nobody else knows this mapping, and nobody writes to it.
        let look = || i64::from(unsafe { byte.read_volatile() });
        tells.give(look());
        hears.take();
        tells.give(look());
        exit(0)
    }
    let (hears, tells) = (has_read.reader(), goes_on.writer());
    say(b"before the fork: ", hears.take());
    let child = fork();
    if child == 0 {
        exit(0)
    }
    ended(child, 0);
    tells.give(0);
    say(b"after the fork: ", hears.take());
    ended(reader, 0);
}
