#![no_std]
#![no_main]

//! ioctl(2), `FIONREAD` of an input that comes through a pipe. A program asks how much is there until there is enough, and reads nothing
//! before that. So the number has to grow while nobody reads.
//!
//! It wants 200,000 bytes on its descriptor 0, and then the end: more than any pipe holds. Each byte is its place modulo 251. How much is
//! there at any moment is for the kernel to say, so nobody prints that.

mod shared;
use shared::*;

const IOCTL: u64 = number(16, 29);
const FIONREAD: u64 = 0x541b;
const ALL: u64 = 200_000;
const ROOM: usize = 16 * PAGE;
/// A pipe of Linux holds 64 KiB: pipe(7).
const NEARLY_A_PIPE: u32 = 60 << 10;

static mut PAGES: Memory<ROOM> = Memory([0; ROOM]);

/// How many bytes are there now.
fn count() -> u32 {
    let mut there = u32::MAX;
    must(call(IOCTL, [0, FIONREAD, &raw mut there as u64]));
    there
}
/// Asks until so many are there, and says whether the number ever got smaller meanwhile.
fn waits_for(enough: u32) -> bool {
    let (mut last, mut only_grows) = (0, true);
    while last < enough {
        let now = count();
        only_grows &= now >= last;
        last = now
    }
    only_grows
}

pub fn main(_: Start) {
    // SAFETY: nobody else has it.
    let memory = unsafe { &mut (*(&raw mut PAGES)).0 };
    let mut read = |len: usize| must(call(READ, [0, memory.as_mut_ptr() as u64, len as u64]));

    title(b"nobody reads, until so many are there");
    for enough in [1, PAGE as u32, 32 << 10, NEARLY_A_PIPE] {
        say(b"  so many ", enough.into());
        say(b"    and it only got more ", waits_for(enough).into())
    }
    title(b"after a read of 1000");
    let before = count();
    say(b"  it reads ", read(1000) as i64);
    say(
        b"  not more than 1000 less are there ",
        (count() >= before - 1000).into(),
    );
    title(b"to the end");
    let mut all = 1000;
    loop {
        match read(ROOM) {
            0 => break,
            more => all += more,
        }
    }
    say(b"  all came ", (all == ALL).into());
    say(b"  so many are there ", count().into())
}
