#![no_std]
#![no_main]

//! A child writes to 18 MiB while its parent waits, and then the parent writes to a few new pages of its own: fork(2), mmap(2), wait(2).
//!
//! `tests/ladder.rs` runs this with far less memory than that. Only the child may end for it, however often the two want a page at the same
//! moment.

mod shared;
use shared::*;

/// The child writes to so many pages.
const TOO_MANY: usize = (18 << 20) / PAGE;
/// And so many its parent.
const FEW: usize = 32;

/// Writes to so many new pages, and says how many of them have what was written.
fn fills(count: usize) -> i64 {
    const READ_WRITE: u64 = 3;
    /// Private, anonymous, and without a promise that there is memory for all of it.
    const PRIVATE: u64 = 0x4022;
    let args = [0, (count * PAGE) as u64, READ_WRITE, PRIVATE, u64::MAX, 0];
    let first = must(call(MMAP, args)) as usize;
    let at = |page| core::ptr::with_exposed_provenance_mut::<u8>(first + page * PAGE);
    // Never 0.
    let byte = |page: usize| (page % 251) as u8 | 1;
    // SAFETY: pages of ours.
    (0..count).for_each(|page| unsafe { at(page).write_volatile(byte(page)) });
    // SAFETY: as above.
    let is_there = |page: &usize| unsafe { at(*page).read_volatile() } == byte(*page);
    (0..count).filter(is_there).count() as i64
}

fn main(_: Start) {
    title(b"a child writes to 18 MiB, and its parent waits");
    let child = fork();
    if child == 0 {
        let all_there = fills(TOO_MANY) == TOO_MANY as i64;
        exit(u64::from(!all_there))
    }
    // It ends by itself with 0, or with the number of a signal.
    say(b"  how the child has ended ", end_of(child).into());
    say(b"  new pages of its parent ", fills(FEW));
}
