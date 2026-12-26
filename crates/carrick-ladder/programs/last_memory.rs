#![no_std]
#![no_main]

//! A program has written to a few pages here and there, and has a child. While both live, the child writes to so many new pages that a small
//! machine has hardly any others: fork(2), mmap(2).
//!
//! On carrick a touch in order brings pages along that nobody has asked for, and here those are 2,100. `tests/forms.rs` runs this with memory
//! for all that the two have written to, and not for those too. So they have to go back before the child is refused a page.

mod shared;
use shared::*;

/// The parent writes to the first pages of each 2 MiB, in order.
const PLACES: usize = 300;
const IN_EACH: usize = 9;
const APART: usize = (2 << 20) / PAGE;
/// It has as many as a touch brings along, in all: 16 for the 9.
const AROUND: usize = 16;
/// And so many the child.
const NEW: usize = 8_000;

struct Pages(u64);
impl Pages {
    fn new(count: usize) -> Pages {
        const READ_WRITE: u64 = 3;
        /// Private, anonymous, and without a promise that there is memory for all of it.
        const PRIVATE: u64 = 0x4022;
        let args = [0, (count * PAGE) as u64, READ_WRITE, PRIVATE, u64::MAX, 0];
        Pages(must(call(MMAP, args)))
    }
    fn at(&self, page: usize) -> *mut u8 {
        core::ptr::with_exposed_provenance_mut(self.0 as usize + page * PAGE)
    }
    fn write(&self, page: usize) {
        // SAFETY: a page of ours.
        unsafe { self.at(page).write_volatile(byte(page)) }
    }
    fn read(&self, page: usize) -> u8 {
        // SAFETY: as above.
        unsafe { self.at(page).read_volatile() }
    }
}
/// Never 0.
fn byte(page: usize) -> u8 {
    (page % 251) as u8 | 1
}
fn count(pages: impl Iterator<Item = bool>) -> i64 {
    pages.filter(|is_right| *is_right).count() as i64
}

fn main(_: Start) {
    title(b"a child needs nearly all memory, and its parent lives");
    let old = Pages::new(PLACES * APART);
    let places = || (0..PLACES).map(|place| place * APART);
    let written = || places().flat_map(|first| first..first + IN_EACH);
    written().for_each(|page| old.write(page));
    let child = fork();
    if child == 0 {
        let new = Pages::new(NEW);
        (0..NEW).for_each(|page| new.write(page));
        let there = |page| new.read(page) == byte(page);
        say(b"  new pages of the child ", count((0..NEW).map(there)));
        let there = |page| old.read(page) == byte(page);
        say(b"  and those of its parent ", count(written().map(there)));
        exit(0)
    }
    ended(child, 0);
    let there = |page| old.read(page) == byte(page);
    say(b"  the parent has its own ", count(written().map(there)));
    let behind = places().flat_map(|first| first + IN_EACH..first + AROUND);
    let is_empty = behind.map(|page| old.read(page) == 0);
    say(b"  and nothing in those behind them ", count(is_empty));
}
